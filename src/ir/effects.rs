use crate::diagnostics::{Diagnostic, ErrorCode};
use crate::ir::hir::HirModule;
use crate::source_map::SourceMap;
use ruff_python_ast::{Expr, ModModule, Stmt};
use ruff_text_size::Ranged;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EffectKind {
    Pure,
    FsRead,
    FsWrite,
    Net,
    Env,
    Subprocess,
    FfiCtypes,
    DynamicExec,
}

impl EffectKind {
    pub fn from_label(s: &str) -> Option<Self> {
        match s {
            "pure" => Some(EffectKind::Pure),
            "fs_read" => Some(EffectKind::FsRead),
            "fs_write" => Some(EffectKind::FsWrite),
            "net" => Some(EffectKind::Net),
            "env" => Some(EffectKind::Env),
            "subprocess" => Some(EffectKind::Subprocess),
            "ffi_ctypes" => Some(EffectKind::FfiCtypes),
            "dynamic_exec" => Some(EffectKind::DynamicExec),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            EffectKind::Pure => "pure",
            EffectKind::FsRead => "fs_read",
            EffectKind::FsWrite => "fs_write",
            EffectKind::Net => "net",
            EffectKind::Env => "env",
            EffectKind::Subprocess => "subprocess",
            EffectKind::FfiCtypes => "ffi_ctypes",
            EffectKind::DynamicExec => "dynamic_exec",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FunctionEffects {
    pub direct: BTreeSet<EffectKind>,
    pub transitive: BTreeSet<EffectKind>,
    /// Maps each transitive effect to a human-readable source cause (e.g. `helper_a -> os.environ`).
    pub origins: BTreeMap<EffectKind, String>,
}

impl FunctionEffects {
    pub fn is_pure(&self) -> bool {
        self.transitive.is_empty()
            || (self.transitive.len() == 1 && self.transitive.contains(&EffectKind::Pure))
    }

    pub fn effective_labels(&self) -> Vec<String> {
        if self.is_pure() {
            vec!["pure".to_string()]
        } else {
            self.transitive
                .iter()
                .filter(|e| !matches!(e, EffectKind::Pure))
                .map(|e| e.as_str().to_string())
                .collect()
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EffectReport {
    pub module_effects: BTreeSet<EffectKind>,
    pub functions: BTreeMap<String, FunctionEffects>,
}

/// Statically infer direct + transitive effects across the call graph,
/// and enforce `@pure` and `@allow(...)` capability contracts (`E011 CapabilityViolation`).
pub fn analyze_effects(
    hir: &HirModule,
    module: &ModModule,
    original_source: &str,
) -> (EffectReport, Vec<Diagnostic>) {
    let sm = SourceMap::from_source(original_source);
    let mut report = EffectReport::default();
    let mut diags = Vec::new();

    // Detect imported sensitive modules at module scope
    let mut imported_modules: BTreeSet<String> = BTreeSet::new();
    for imp in &hir.imports {
        imported_modules.insert(imp.module.clone());
        match imp.module.as_str() {
            "ctypes" | "_ctypes" | "cffi" => {
                report.module_effects.insert(EffectKind::FfiCtypes);
            }
            "subprocess" => {
                report.module_effects.insert(EffectKind::Subprocess);
            }
            "socket" | "urllib" | "urllib.request" | "http" | "http.client" | "requests"
            | "httpx" | "aiohttp" => {
                report.module_effects.insert(EffectKind::Net);
            }
            _ => {}
        }
    }

    // Step 1: Collect direct effects per function (including methods & nested defs)
    for stmt in &module.body {
        match stmt {
            Stmt::FunctionDef(f) => {
                let mut fe = FunctionEffects::default();
                let mut aliases = HashMap::new();
                scan_stmts_for_effects(&f.body, &mut fe.direct, &mut fe.origins, &mut aliases);
                if fe.direct.is_empty() {
                    fe.direct.insert(EffectKind::Pure);
                }
                fe.transitive = fe.direct.clone();
                report.functions.insert(f.name.to_string(), fe);
            }
            Stmt::ClassDef(cls) => {
                for inner in &cls.body {
                    if let Stmt::FunctionDef(m) = inner {
                        let mut fe = FunctionEffects::default();
                        let mut aliases = HashMap::new();
                        scan_stmts_for_effects(
                            &m.body,
                            &mut fe.direct,
                            &mut fe.origins,
                            &mut aliases,
                        );
                        if fe.direct.is_empty() {
                            fe.direct.insert(EffectKind::Pure);
                        }
                        fe.transitive = fe.direct.clone();
                        report
                            .functions
                            .insert(format!("{}.{}", cls.name, m.name), fe);
                    }
                }
            }
            _ => {}
        }
    }

    // Seed cross-module imported function effects from `hir.imported_fn_effects`
    for hf in &hir.functions {
        for callee in &hf.callees {
            if let Some(labels) = hir.imported_fn_effects.get(callee) {
                if let Some(caller_fx) = report.functions.get_mut(&hf.name) {
                    for lbl in labels {
                        if let Some(eff) = EffectKind::from_label(lbl) {
                            if eff != EffectKind::Pure {
                                caller_fx.transitive.insert(eff);
                                caller_fx.transitive.remove(&EffectKind::Pure);
                                caller_fx
                                    .origins
                                    .entry(eff)
                                    .or_insert_with(|| format!("imported {callee}()"));
                            }
                        }
                    }
                }
            }
        }
    }

    // Step 2: Transitive fixed-point propagation over call graph
    let mut changed = true;
    while changed {
        changed = false;
        for hf in &hir.functions {
            let mut inherited: Vec<(EffectKind, String)> = Vec::new();
            for callee in &hf.callees {
                if let Some(callee_fx) = report.functions.get(callee) {
                    for &eff in &callee_fx.transitive {
                        if eff != EffectKind::Pure {
                            let origin = callee_fx
                                .origins
                                .get(&eff)
                                .cloned()
                                .unwrap_or_else(|| callee.clone());
                            inherited.push((eff, format!("{} -> {}", callee, origin)));
                        }
                    }
                }
            }
            if let Some(caller_fx) = report.functions.get_mut(&hf.name) {
                for (eff, origin) in inherited {
                    if caller_fx.transitive.insert(eff) {
                        caller_fx.transitive.remove(&EffectKind::Pure);
                        caller_fx.origins.entry(eff).or_insert(origin);
                        changed = true;
                    }
                }
            }
        }
    }

    for fx in report.functions.values() {
        for &eff in &fx.transitive {
            if eff != EffectKind::Pure {
                report.module_effects.insert(eff);
            }
        }
    }
    if report.module_effects.is_empty() {
        report.module_effects.insert(EffectKind::Pure);
    }

    // Step 3: Enforce `@pure` and `@allow(...)` compile-time contracts (`E011`)
    for hf in &hir.functions {
        let Some(fx) = report.functions.get(&hf.name) else {
            continue;
        };
        let pos = sm.byte_to_pos(original_source, hf.start_byte);

        if hf.is_pure_contract {
            for &eff in &fx.transitive {
                if eff != EffectKind::Pure {
                    let cause = fx
                        .origins
                        .get(&eff)
                        .cloned()
                        .unwrap_or_else(|| "side effect".to_string());
                    diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E011,
                        format!(
                            "Capability violation in @pure function '{}': disallowed effect '{}' via {}",
                            hf.name,
                            eff.as_str(),
                            cause
                        ),
                        Some(format!(
                            "Remove '{}' operation or replace @pure with @allow(\"{}\")",
                            eff.as_str(),
                            eff.as_str()
                        )),
                    ));
                }
            }
        } else if let Some(allowed) = &hf.allowed_effects {
            for &eff in &fx.transitive {
                if eff != EffectKind::Pure && !allowed.contains(eff.as_str()) {
                    let cause = fx
                        .origins
                        .get(&eff)
                        .cloned()
                        .unwrap_or_else(|| "side effect".to_string());
                    diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E011,
                        format!(
                            "Capability violation in '{}': effect '{}' (via {}) is not permitted by @allow(...)",
                            hf.name,
                            eff.as_str(),
                            cause
                        ),
                        Some(format!(
                            "Add \"{}\" to @allow(...) or remove the side-effecting call",
                            eff.as_str()
                        )),
                    ));
                }
            }
        }
    }

    (report, diags)
}

pub(crate) fn scan_stmts_for_effects(
    stmts: &[Stmt],
    out: &mut BTreeSet<EffectKind>,
    origins: &mut BTreeMap<EffectKind, String>,
    aliases: &mut HashMap<String, String>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::Expr(e) => scan_expr(&e.value, out, origins, aliases),
            Stmt::Assign(a) => {
                // Track local callable aliases like `f = eval` / `s = os.system`
                if let Some(rhs_dotted) = expr_dotted_name(&a.value) {
                    let resolved = aliases.get(&rhs_dotted).cloned().unwrap_or(rhs_dotted);
                    for t in &a.targets {
                        if let Expr::Name(n) = t {
                            aliases.insert(n.id.to_string(), resolved.clone());
                        }
                    }
                }
                scan_expr(&a.value, out, origins, aliases);
            }
            Stmt::AnnAssign(a) => {
                if let Some(v) = &a.value {
                    if let (Expr::Name(n), Some(rhs_dotted)) =
                        (a.target.as_ref(), expr_dotted_name(v))
                    {
                        let resolved = aliases.get(&rhs_dotted).cloned().unwrap_or(rhs_dotted);
                        aliases.insert(n.id.to_string(), resolved);
                    }
                    scan_expr(v, out, origins, aliases);
                }
            }
            Stmt::AugAssign(a) => scan_expr(&a.value, out, origins, aliases),
            Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    scan_expr(v, out, origins, aliases);
                }
            }
            Stmt::Assert(a) => {
                scan_expr(&a.test, out, origins, aliases);
                if let Some(msg) = &a.msg {
                    scan_expr(msg, out, origins, aliases);
                }
            }
            Stmt::Raise(r) => {
                if let Some(exc) = &r.exc {
                    scan_expr(exc, out, origins, aliases);
                }
            }
            Stmt::If(i) => {
                scan_expr(&i.test, out, origins, aliases);
                scan_stmts_for_effects(&i.body, out, origins, aliases);
                for clause in &i.elif_else_clauses {
                    if let Some(t) = &clause.test {
                        scan_expr(t, out, origins, aliases);
                    }
                    scan_stmts_for_effects(&clause.body, out, origins, aliases);
                }
            }
            Stmt::For(f) => {
                scan_expr(&f.iter, out, origins, aliases);
                scan_stmts_for_effects(&f.body, out, origins, aliases);
                scan_stmts_for_effects(&f.orelse, out, origins, aliases);
            }
            Stmt::While(w) => {
                scan_expr(&w.test, out, origins, aliases);
                scan_stmts_for_effects(&w.body, out, origins, aliases);
                scan_stmts_for_effects(&w.orelse, out, origins, aliases);
            }
            Stmt::With(w) => {
                for item in &w.items {
                    scan_expr(&item.context_expr, out, origins, aliases);
                }
                scan_stmts_for_effects(&w.body, out, origins, aliases);
            }
            Stmt::Try(t) => {
                scan_stmts_for_effects(&t.body, out, origins, aliases);
                for h in &t.handlers {
                    let ruff_python_ast::ExceptHandler::ExceptHandler(eh) = h;
                    scan_stmts_for_effects(&eh.body, out, origins, aliases);
                }
                scan_stmts_for_effects(&t.orelse, out, origins, aliases);
                scan_stmts_for_effects(&t.finalbody, out, origins, aliases);
            }
            Stmt::Match(m) => {
                scan_expr(&m.subject, out, origins, aliases);
                for case in &m.cases {
                    if let Some(g) = &case.guard {
                        scan_expr(g, out, origins, aliases);
                    }
                    scan_stmts_for_effects(&case.body, out, origins, aliases);
                }
            }
            Stmt::FunctionDef(nested) => {
                let mut sub_aliases = aliases.clone();
                scan_stmts_for_effects(&nested.body, out, origins, &mut sub_aliases);
            }
            Stmt::ClassDef(cls) => {
                let mut sub_aliases = aliases.clone();
                scan_stmts_for_effects(&cls.body, out, origins, &mut sub_aliases);
            }
            Stmt::Import(imp) => {
                for alias in &imp.names {
                    let name = alias.name.as_str();
                    if let Some(asname) = &alias.asname {
                        aliases.insert(asname.to_string(), name.to_string());
                    }
                    classify_module_import(name, out, origins);
                }
            }
            Stmt::ImportFrom(imp) => {
                if let Some(m) = &imp.module {
                    let mod_name = m.as_str();
                    for alias in &imp.names {
                        let bind = alias
                            .asname
                            .as_ref()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| alias.name.to_string());
                        aliases.insert(bind, format!("{mod_name}.{}", alias.name));
                    }
                    classify_module_import(mod_name, out, origins);
                }
            }
            _ => {}
        }
    }
}

fn classify_module_import(
    name: &str,
    out: &mut BTreeSet<EffectKind>,
    origins: &mut BTreeMap<EffectKind, String>,
) {
    let base = name.split('.').next().unwrap_or(name);
    match base {
        "ctypes" | "_ctypes" | "cffi" => {
            out.insert(EffectKind::FfiCtypes);
            origins
                .entry(EffectKind::FfiCtypes)
                .or_insert_with(|| format!("import {name}"));
        }
        "subprocess" => {
            out.insert(EffectKind::Subprocess);
            origins
                .entry(EffectKind::Subprocess)
                .or_insert_with(|| format!("import {name}"));
        }
        "socket" | "urllib" | "http" | "requests" | "httpx" | "aiohttp" => {
            out.insert(EffectKind::Net);
            origins
                .entry(EffectKind::Net)
                .or_insert_with(|| format!("import {name}"));
        }
        _ => {}
    }
}

fn expr_dotted_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Name(n) => Some(n.id.to_string()),
        Expr::Attribute(a) => {
            let base = expr_dotted_name(&a.value)?;
            Some(format!("{base}.{}", a.attr))
        }
        _ => None,
    }
}

fn resolve_dotted_alias(dotted: &str, aliases: &HashMap<String, String>) -> String {
    if let Some(full) = aliases.get(dotted) {
        return full.clone();
    }
    if let Some((head, tail)) = dotted.split_once('.') {
        if let Some(full_head) = aliases.get(head) {
            return format!("{full_head}.{tail}");
        }
    }
    dotted.to_string()
}

fn scan_expr(
    expr: &Expr,
    out: &mut BTreeSet<EffectKind>,
    origins: &mut BTreeMap<EffectKind, String>,
    aliases: &HashMap<String, String>,
) {
    match expr {
        Expr::Call(c) => {
            if let Some(dotted) = expr_dotted_name(&c.func) {
                let resolved = resolve_dotted_alias(&dotted, aliases);
                classify_call(&resolved, c, out, origins);
            }
            scan_expr(&c.func, out, origins, aliases);
            for arg in &c.arguments.args {
                scan_expr(arg, out, origins, aliases);
            }
            for kw in &c.arguments.keywords {
                scan_expr(&kw.value, out, origins, aliases);
            }
        }
        Expr::Attribute(a) => {
            if matches!(
                a.attr.as_str(),
                "__subclasses__" | "__globals__" | "__builtins__" | "__code__" | "__closure__"
            ) {
                out.insert(EffectKind::DynamicExec);
                origins
                    .entry(EffectKind::DynamicExec)
                    .or_insert_with(|| format!(".{}", a.attr));
            }
            if let Some(dotted) = expr_dotted_name(expr) {
                let resolved = resolve_dotted_alias(&dotted, aliases);
                if resolved == "os.environ" || resolved.starts_with("os.environ.") {
                    out.insert(EffectKind::Env);
                    origins
                        .entry(EffectKind::Env)
                        .or_insert_with(|| resolved.clone());
                }
            }
            scan_expr(&a.value, out, origins, aliases);
        }
        Expr::BinOp(b) => {
            scan_expr(&b.left, out, origins, aliases);
            scan_expr(&b.right, out, origins, aliases);
        }
        Expr::UnaryOp(u) => scan_expr(&u.operand, out, origins, aliases),
        Expr::BoolOp(b) => {
            for v in &b.values {
                scan_expr(v, out, origins, aliases);
            }
        }
        Expr::Compare(c) => {
            for op in &c.operands {
                scan_expr(op, out, origins, aliases);
            }
        }
        Expr::Subscript(s) => {
            scan_expr(&s.value, out, origins, aliases);
            scan_expr(&s.slice, out, origins, aliases);
        }
        Expr::List(l) => {
            for e in &l.elts {
                scan_expr(e, out, origins, aliases);
            }
        }
        Expr::Set(s) => {
            for e in &s.elts {
                scan_expr(e, out, origins, aliases);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                scan_expr(e, out, origins, aliases);
            }
        }
        Expr::Dict(d) => {
            for item in &d.items {
                if let Some(k) = &item.key {
                    scan_expr(k, out, origins, aliases);
                }
                scan_expr(&item.value, out, origins, aliases);
            }
        }
        Expr::Starred(st) => scan_expr(&st.value, out, origins, aliases),
        Expr::Await(aw) => scan_expr(&aw.value, out, origins, aliases),
        Expr::Named(ne) => scan_expr(&ne.value, out, origins, aliases),
        Expr::FString(fs) => {
            for el in fs.value.elements() {
                if let ruff_python_ast::InterpolatedStringElement::Interpolation(ip) = el {
                    scan_expr(&ip.expression, out, origins, aliases);
                }
            }
        }
        Expr::ListComp(lc) => {
            scan_expr(&lc.elt, out, origins, aliases);
            for g in &lc.generators {
                scan_expr(&g.iter, out, origins, aliases);
                for c in &g.ifs {
                    scan_expr(c, out, origins, aliases);
                }
            }
        }
        Expr::SetComp(sc) => {
            scan_expr(&sc.elt, out, origins, aliases);
            for g in &sc.generators {
                scan_expr(&g.iter, out, origins, aliases);
                for c in &g.ifs {
                    scan_expr(c, out, origins, aliases);
                }
            }
        }
        Expr::Generator(ge) => {
            scan_expr(&ge.elt, out, origins, aliases);
            for g in &ge.generators {
                scan_expr(&g.iter, out, origins, aliases);
                for c in &g.ifs {
                    scan_expr(c, out, origins, aliases);
                }
            }
        }
        Expr::DictComp(dc) => {
            if let Some(k) = &dc.key {
                scan_expr(k, out, origins, aliases);
            }
            scan_expr(&dc.value, out, origins, aliases);
            for g in &dc.generators {
                scan_expr(&g.iter, out, origins, aliases);
                for c in &g.ifs {
                    scan_expr(c, out, origins, aliases);
                }
            }
        }
        Expr::Lambda(lam) => scan_expr(&lam.body, out, origins, aliases),
        Expr::If(i) => {
            scan_expr(&i.test, out, origins, aliases);
            scan_expr(&i.body, out, origins, aliases);
            scan_expr(&i.orelse, out, origins, aliases);
        }
        Expr::Yield(y) => {
            if let Some(v) = &y.value {
                scan_expr(v, out, origins, aliases);
            }
        }
        Expr::YieldFrom(yf) => scan_expr(&yf.value, out, origins, aliases),
        Expr::Slice(sl) => {
            if let Some(lo) = &sl.lower {
                scan_expr(lo, out, origins, aliases);
            }
            if let Some(hi) = &sl.upper {
                scan_expr(hi, out, origins, aliases);
            }
            if let Some(st) = &sl.step {
                scan_expr(st, out, origins, aliases);
            }
        }
        _ => {}
    }
    let _ = expr.range();
}

fn classify_call(
    dotted: &str,
    call: &ruff_python_ast::ExprCall,
    out: &mut BTreeSet<EffectKind>,
    origins: &mut BTreeMap<EffectKind, String>,
) {
    match dotted {
        "eval"
        | "exec"
        | "__import__"
        | "compile"
        | "globals"
        | "importlib.import_module"
        | "builtins.eval"
        | "builtins.exec"
        | "builtins.__import__"
        | "builtins.compile" => {
            out.insert(EffectKind::DynamicExec);
            origins
                .entry(EffectKind::DynamicExec)
                .or_insert_with(|| format!("{dotted}()"));
        }
        "getattr" => {
            if let Some(Expr::StringLiteral(sl)) = call.arguments.args.get(1) {
                if matches!(
                    sl.value.to_str(),
                    "open"
                        | "eval"
                        | "exec"
                        | "__import__"
                        | "compile"
                        | "system"
                        | "popen"
                        | "__subclasses__"
                        | "__globals__"
                        | "__builtins__"
                ) {
                    out.insert(EffectKind::DynamicExec);
                    origins
                        .entry(EffectKind::DynamicExec)
                        .or_insert_with(|| format!("getattr(..., {:?})", sl.value.to_str()));
                }
            }
        }
        "open" | "builtins.open" => {
            let mut is_write = false;
            let mut is_dynamic_mode = false;
            if let Some(mode_arg) = call.arguments.args.get(1) {
                if let Expr::StringLiteral(sl) = mode_arg {
                    let mode = sl.value.to_str();
                    if mode.contains('w')
                        || mode.contains('a')
                        || mode.contains('x')
                        || mode.contains('+')
                    {
                        is_write = true;
                    }
                } else {
                    is_dynamic_mode = true;
                }
            }
            for kw in &call.arguments.keywords {
                if kw.arg.as_deref() == Some("mode") {
                    if let Expr::StringLiteral(sl) = &kw.value {
                        let mode = sl.value.to_str();
                        if mode.contains('w')
                            || mode.contains('a')
                            || mode.contains('x')
                            || mode.contains('+')
                        {
                            is_write = true;
                        }
                    } else {
                        is_dynamic_mode = true;
                    }
                }
            }
            if is_dynamic_mode {
                out.insert(EffectKind::FsRead);
                out.insert(EffectKind::FsWrite);
                origins
                    .entry(EffectKind::FsRead)
                    .or_insert_with(|| "open(dynamic mode)".to_string());
                origins
                    .entry(EffectKind::FsWrite)
                    .or_insert_with(|| "open(dynamic mode)".to_string());
            } else {
                let kind = if is_write {
                    EffectKind::FsWrite
                } else {
                    EffectKind::FsRead
                };
                out.insert(kind);
                origins.entry(kind).or_insert_with(|| "open()".to_string());
            }
        }
        "os.getenv" | "os.environ.get" | "os.environ.setdefault" => {
            out.insert(EffectKind::Env);
            origins
                .entry(EffectKind::Env)
                .or_insert_with(|| format!("{dotted}()"));
        }
        "os.system" | "os.popen" | "os.fork" | "os.forkpty" | "os.posix_spawn"
        | "os.posix_spawnp" => {
            out.insert(EffectKind::Subprocess);
            origins
                .entry(EffectKind::Subprocess)
                .or_insert_with(|| format!("{dotted}()"));
        }
        _ if dotted.starts_with("os.exec") || dotted.starts_with("os.spawn") => {
            out.insert(EffectKind::Subprocess);
            origins
                .entry(EffectKind::Subprocess)
                .or_insert_with(|| format!("{dotted}()"));
        }
        "os.open" | "os.remove" | "os.unlink" | "os.replace" | "os.mkdir" | "os.makedirs"
        | "os.rmdir" | "os.rename" | "os.chmod" | "os.chown" | "os.symlink" | "os.link"
        | "os.truncate" | "shutil.rmtree" | "shutil.copy" | "shutil.copy2" | "shutil.copytree"
        | "shutil.move" | "sqlite3.connect" => {
            out.insert(EffectKind::FsWrite);
            origins
                .entry(EffectKind::FsWrite)
                .or_insert_with(|| format!("{dotted}()"));
        }
        _ if dotted.starts_with("tempfile.") => {
            out.insert(EffectKind::FsWrite);
            origins
                .entry(EffectKind::FsWrite)
                .or_insert_with(|| format!("{dotted}()"));
        }
        _ if dotted.starts_with("subprocess.") => {
            out.insert(EffectKind::Subprocess);
            origins
                .entry(EffectKind::Subprocess)
                .or_insert_with(|| format!("{dotted}()"));
        }
        _ if dotted.starts_with("socket.")
            || dotted.starts_with("urllib.")
            || dotted.starts_with("requests.")
            || dotted.starts_with("httpx.")
            || dotted.starts_with("http.") =>
        {
            out.insert(EffectKind::Net);
            origins
                .entry(EffectKind::Net)
                .or_insert_with(|| format!("{dotted}()"));
        }
        _ if dotted.starts_with("ctypes.")
            || dotted.starts_with("_ctypes.")
            || dotted.starts_with("cffi.") =>
        {
            out.insert(EffectKind::FfiCtypes);
            origins
                .entry(EffectKind::FfiCtypes)
                .or_insert_with(|| format!("{dotted}()"));
        }
        _ if dotted.ends_with(".write_text") || dotted.ends_with(".write_bytes") => {
            out.insert(EffectKind::FsWrite);
            origins
                .entry(EffectKind::FsWrite)
                .or_insert_with(|| format!("{dotted}()"));
        }
        _ if dotted.ends_with(".read_text") || dotted.ends_with(".read_bytes") => {
            out.insert(EffectKind::FsRead);
            origins
                .entry(EffectKind::FsRead)
                .or_insert_with(|| format!("{dotted}()"));
        }
        _ => {}
    }
}
