use crate::diagnostics::{Diagnostic, ErrorCode, FixPatch};
use crate::frontend::match_check::{
    check_match_exhaustiveness, collect_pattern_bindings, narrow_subject_for_pattern,
};
use crate::frontend::narrowing::extract_narrowing;
use crate::frontend::stubs::{ModuleExportStub, StubLoader};
use crate::frontend::types::{
    FieldSig, FunctionSig, LiteralValue, MethodKind, ObjectShape, ParamSig, ProtocolShape, PysType,
    TypeEnv, VarBinding,
};
use crate::ir::hir::{
    CallTrust, HirCallSite, HirClass, HirClassField, HirClassMethod, HirFunction, HirImport,
    HirModule, InlineShapeSpan, InterfaceSpan, ModuleHashes,
};
use crate::project::cache_db::{compute_transitive_key, sha256_hex};
use crate::source_map::SourceMap;
use ruff_python_ast::{self as ast, Expr, ModModule, Operator, Stmt, UnaryOp};
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub fn check_and_build_hir(
    file: &str,
    original_source: &str,
    module: &ModModule,
    interface_offsets: &HashSet<u32>,
    is_pys: bool,
    strict_mode: bool,
    stub_loader: &StubLoader,
) -> (HirModule, Vec<Diagnostic>) {
    let mut checker = TypeChecker {
        file: file.to_string(),
        source: original_source,
        sm: SourceMap::from_source(original_source),
        interface_offsets,
        is_pys,
        strict_mode,
        stub_loader,
        env: TypeEnv::with_prelude(),
        diags: Vec::new(),
        interface_spans: Vec::new(),
        inline_shape_spans: Vec::new(),
        imports: Vec::new(),
        imported_sig_hashes: BTreeMap::new(),
        call_sites: Vec::new(),
        top_level_vars: BTreeMap::new(),
        current_fn_name: "<module>".to_string(),
        current_fn_callees: BTreeSet::new(),
        current_fn_has_loop: false,
        current_fn_has_par_range: false,
        current_fn_return_types: Vec::new(),
        active_type_params: Vec::new(),
        current_fn_expected_ret: None,
        imported_fn_effects: BTreeMap::new(),
        module_stubs: BTreeMap::new(),
        exhaustive_match_starts: HashSet::new(),
        noreturn_stmt_starts: HashSet::new(),
        narrowed_orig_stack: vec![BTreeMap::new()],
    };
    let hir = checker.run(module);
    let lines: Vec<&str> = original_source.lines().collect();
    checker.diags.retain(|d| {
        d.line == 0
            || lines
                .get(d.line - 1)
                .is_none_or(|l| !line_has_type_ignore(l))
    });
    (hir, checker.diags)
}

fn line_has_type_ignore(line: &str) -> bool {
    let bytes = line.as_bytes();
    let mut i = 0usize;
    let mut in_quote: Option<(u8, bool)> = None;
    let mut comment_start = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some((q, triple)) = in_quote {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if triple
                && i + 2 < bytes.len()
                && bytes[i] == q
                && bytes[i + 1] == q
                && bytes[i + 2] == q
            {
                in_quote = None;
                i += 3;
                continue;
            }
            if !triple && b == q {
                in_quote = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            comment_start = Some(i + 1);
            break;
        }
        if b == b'"' || b == b'\'' {
            if i + 2 < bytes.len() && bytes[i + 1] == b && bytes[i + 2] == b {
                in_quote = Some((b, true));
                i += 3;
                continue;
            }
            in_quote = Some((b, false));
        }
        i += 1;
    }
    let Some(start) = comment_start else {
        return false;
    };
    let mut rest = line[start..].trim_start();
    if let Some(after) = rest.strip_prefix("type") {
        rest = after.trim_start();
        if let Some(after) = rest.strip_prefix(':') {
            rest = after.trim_start();
            if let Some(after) = rest.strip_prefix("ignore") {
                return after.is_empty()
                    || after.starts_with('[')
                    || after.starts_with(|c: char| c.is_whitespace());
            }
        }
    }
    false
}

struct TypeChecker<'a> {
    file: String,
    source: &'a str,
    sm: SourceMap,
    interface_offsets: &'a HashSet<u32>,
    is_pys: bool,
    strict_mode: bool,
    stub_loader: &'a StubLoader,
    env: TypeEnv,
    diags: Vec<Diagnostic>,
    interface_spans: Vec<InterfaceSpan>,
    inline_shape_spans: Vec<InlineShapeSpan>,
    imports: Vec<HirImport>,
    imported_sig_hashes: BTreeMap<String, String>,
    call_sites: Vec<HirCallSite>,
    top_level_vars: BTreeMap<String, PysType>,
    current_fn_name: String,
    current_fn_callees: BTreeSet<String>,
    current_fn_has_loop: bool,
    current_fn_has_par_range: bool,
    current_fn_return_types: Vec<(PysType, usize)>,
    active_type_params: Vec<String>,
    current_fn_expected_ret: Option<PysType>,
    imported_fn_effects: BTreeMap<String, BTreeSet<String>>,
    module_stubs: BTreeMap<String, ModuleExportStub>,
    exhaustive_match_starts: HashSet<u32>,
    noreturn_stmt_starts: HashSet<u32>,
    narrowed_orig_stack: Vec<BTreeMap<String, PysType>>,
}

impl<'a> TypeChecker<'a> {
    fn run(&mut self, module: &ModModule) -> HirModule {
        // Pass 1: Collect imports (including conditional/try/with/match blocks, excluding nested defs/classes),
        // interfaces, classes, type aliases, TypeVar/NewType declarations, and function signatures
        self.collect_nested_imports(&module.body);
        let mut pass1_stmts: Vec<&Stmt> = Vec::new();
        fn collect_pass1_stmts<'s>(stmts: &'s [Stmt], out: &mut Vec<&'s Stmt>) {
            for s in stmts {
                out.push(s);
                match s {
                    Stmt::Try(t) => collect_pass1_stmts(&t.body, out),
                    Stmt::If(if_s) => {
                        let is_tc = match if_s.test.as_ref() {
                            Expr::Name(n) => n.id.as_str() == "TYPE_CHECKING",
                            Expr::Attribute(a) => a.attr.as_str() == "TYPE_CHECKING",
                            _ => false,
                        };
                        if is_tc {
                            collect_pass1_stmts(&if_s.body, out);
                        }
                    }
                    _ => {}
                }
            }
        }
        collect_pass1_stmts(&module.body, &mut pass1_stmts);
        for stmt in pass1_stmts {
            match stmt {
                Stmt::ClassDef(cls) => self.register_class_or_interface(cls),
                Stmt::TypeAlias(ta) => {
                    if let Expr::Name(n) = ta.name.as_ref() {
                        let prev_tps = std::mem::take(&mut self.active_type_params);
                        let mut params = Vec::new();
                        if let Some(tp_clause) = &ta.type_params {
                            for tp in &tp_clause.type_params {
                                let pname = self.register_pep695_type_param(tp);
                                if let Some(pn) = pname {
                                    params.push(pn);
                                }
                            }
                        }
                        let resolved = self.resolve_type_expr(&ta.value);
                        self.active_type_params = prev_tps;
                        let aname = n.id.to_string();
                        self.env.type_alias_params.insert(aname.clone(), params);
                        self.env.type_aliases.insert(aname.clone(), resolved);
                        self.env.define(
                            aname,
                            VarBinding {
                                ty: PysType::Any,
                                is_explicit_annotation: true,
                                is_final: true,
                            },
                        );
                    }
                }
                Stmt::AnnAssign(aa) => {
                    if is_type_alias_annotation(&aa.annotation) {
                        if let (Expr::Name(n), Some(val)) = (aa.target.as_ref(), &aa.value) {
                            let resolved = self.resolve_type_expr(val);
                            let mut params = Vec::new();
                            resolved.collect_free_type_vars(&mut params);
                            let aname = n.id.to_string();
                            self.env.type_alias_params.insert(aname.clone(), params);
                            self.env.type_aliases.insert(aname.clone(), resolved);
                            self.env.define(
                                aname,
                                VarBinding {
                                    ty: PysType::Any,
                                    is_explicit_annotation: true,
                                    is_final: true,
                                },
                            );
                        }
                    }
                }
                Stmt::Assign(a) if a.targets.len() == 1 => {
                    if let Expr::Name(lhs_name) = &a.targets[0] {
                        if let Expr::Call(call) = a.value.as_ref() {
                            let helper_name = match call.func.as_ref() {
                                Expr::Name(n) => Some(n.id.as_str()),
                                Expr::Attribute(at) => Some(at.attr.as_str()),
                                _ => None,
                            };
                            if matches!(helper_name, Some("TypeVar" | "ParamSpec" | "TypeVarTuple"))
                            {
                                let tv = self.register_legacy_type_var(
                                    lhs_name.id.as_str(),
                                    helper_name.unwrap_or("TypeVar"),
                                    call,
                                    usize::from(call.range().start()),
                                );
                                self.env
                                    .type_aliases
                                    .insert(lhs_name.id.to_string(), tv.clone());
                                self.env.define(
                                    lhs_name.id.to_string(),
                                    VarBinding {
                                        ty: tv,
                                        is_explicit_annotation: true,
                                        is_final: false,
                                    },
                                );
                            } else if helper_name == Some("TypeAliasType")
                                && call.arguments.args.len() >= 2
                            {
                                let aname = lhs_name.id.to_string();
                                if self.strict_mode {
                                    if let Some(Expr::StringLiteral(sl)) =
                                        call.arguments.args.first()
                                    {
                                        if sl.value.to_str() != aname {
                                            let pos = self.sm.byte_to_pos(
                                                self.source,
                                                usize::from(call.range().start()),
                                            );
                                            self.diags.push(Diagnostic::error(
                                                pos.line,
                                                pos.column,
                                                ErrorCode::E001,
                                                format!(
                                                    "TypeAliasType name '{}' does not match variable name '{aname}'",
                                                    sl.value.to_str()
                                                ),
                                                None,
                                            ));
                                        }
                                    } else {
                                        let pos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(call.arguments.args[0].range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            pos.line,
                                            pos.column,
                                            ErrorCode::E001,
                                            "TypeAliasType name must be a string literal"
                                                .to_string(),
                                            None,
                                        ));
                                    }
                                }
                                let mut params = Vec::new();
                                for kw in &call.arguments.keywords {
                                    if kw.arg.as_deref() == Some("type_params") {
                                        if let Expr::Tuple(t) = &kw.value {
                                            for elt in &t.elts {
                                                if let Expr::Name(tn) = elt {
                                                    params.push(tn.id.to_string());
                                                } else if self.strict_mode {
                                                    let pos = self.sm.byte_to_pos(
                                                        self.source,
                                                        usize::from(elt.range().start()),
                                                    );
                                                    self.diags.push(Diagnostic::error(
                                                        pos.line,
                                                        pos.column,
                                                        ErrorCode::E001,
                                                        "TypeAliasType type_params must contain TypeVar/ParamSpec/TypeVarTuple names".to_string(),
                                                        None,
                                                    ));
                                                }
                                            }
                                        } else if self.strict_mode {
                                            let pos = self.sm.byte_to_pos(
                                                self.source,
                                                usize::from(kw.value.range().start()),
                                            );
                                            self.diags.push(Diagnostic::error(
                                                pos.line,
                                                pos.column,
                                                ErrorCode::E001,
                                                "TypeAliasType type_params must be a tuple"
                                                    .to_string(),
                                                None,
                                            ));
                                        }
                                    }
                                }
                                let resolved = self.resolve_type_expr(&call.arguments.args[1]);
                                self.env.type_alias_params.insert(aname.clone(), params);
                                self.env.type_aliases.insert(aname.clone(), resolved);
                                self.env.define(
                                    aname,
                                    VarBinding {
                                        ty: PysType::Any,
                                        is_explicit_annotation: true,
                                        is_final: true,
                                    },
                                );
                            } else if helper_name == Some("NewType")
                                && call.arguments.args.len() == 2
                            {
                                let nt_name = lhs_name.id.to_string();
                                if self.strict_mode {
                                    if let Some(Expr::StringLiteral(sl)) =
                                        call.arguments.args.first()
                                    {
                                        if sl.value.to_str() != nt_name {
                                            let pos = self.sm.byte_to_pos(
                                                self.source,
                                                usize::from(call.range().start()),
                                            );
                                            self.diags.push(Diagnostic::error(
                                                pos.line,
                                                pos.column,
                                                ErrorCode::E001,
                                                format!(
                                                    "NewType name '{}' does not match variable name '{nt_name}'",
                                                    sl.value.to_str()
                                                ),
                                                None,
                                            ));
                                        }
                                    }
                                }
                                let base = self.resolve_type_expr(&call.arguments.args[1]);
                                if self.strict_mode {
                                    let bad_base = matches!(
                                        &base,
                                        PysType::Any
                                            | PysType::Union(_)
                                            | PysType::Literal(_)
                                            | PysType::Protocol(_)
                                            | PysType::Object(_)
                                            | PysType::TypeVar(_)
                                            | PysType::ParamSpec(_)
                                            | PysType::Callable { .. }
                                    ) || matches!(
                                        &call.arguments.args[1],
                                        Expr::Subscript(sub) if matches!(
                                            sub.value.as_ref(),
                                            Expr::Name(wn) if matches!(
                                                wn.id.as_str(),
                                                "Final" | "ClassVar" | "Annotated" | "Required" | "NotRequired" | "ReadOnly"
                                            )
                                        )
                                    );
                                    if bad_base {
                                        let pos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(call.arguments.args[1].range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            pos.line,
                                            pos.column,
                                            ErrorCode::E001,
                                            format!("Invalid base type '{base}' for NewType '{nt_name}'"),
                                            None,
                                        ));
                                    }
                                }
                                let nt = PysType::NewType(nt_name.clone(), Box::new(base.clone()));
                                self.env.type_aliases.insert(nt_name.clone(), nt.clone());
                                self.env.functions.insert(
                                    nt_name.clone(),
                                    FunctionSig {
                                        name: nt_name.clone(),
                                        params: vec![ParamSig {
                                            name: "x".to_string(),
                                            ty: base,
                                            has_default: false,
                                            is_kwonly: false,
                                        }],
                                        return_type: nt,
                                        is_variadic: false,
                                        has_kwargs: false,
                                        vararg_ty: None,
                                        kwarg_ty: None,
                                        method_kind: MethodKind::Instance,
                                    },
                                );
                                self.env.define(
                                    nt_name,
                                    VarBinding {
                                        ty: PysType::Any,
                                        is_explicit_annotation: true,
                                        is_final: true,
                                    },
                                );
                            } else if helper_name == Some("TypedDict")
                                && call.arguments.args.len() == 2
                            {
                                let td_name = lhs_name.id.to_string();
                                let total_false = call.arguments.keywords.iter().any(|kw| {
                                    kw.arg.as_deref() == Some("total")
                                        && matches!(&kw.value, Expr::BooleanLiteral(b) if !b.value)
                                });
                                let closed = call.arguments.keywords.iter().any(|kw| {
                                    kw.arg.as_deref() == Some("closed")
                                        && matches!(&kw.value, Expr::BooleanLiteral(b) if b.value)
                                });
                                let extra_items = call.arguments.keywords.iter().find_map(|kw| {
                                    if kw.arg.as_deref() == Some("extra_items") {
                                        Some(self.resolve_type_expr(&kw.value))
                                    } else {
                                        None
                                    }
                                });
                                if self.strict_mode && closed && extra_items.is_some() {
                                    let pos = self.sm.byte_to_pos(
                                        self.source,
                                        usize::from(call.range().start()),
                                    );
                                    self.diags.push(Diagnostic::error(
                                        pos.line,
                                        pos.column,
                                        ErrorCode::E001,
                                        format!("TypedDict '{td_name}' cannot specify both 'closed=True' and 'extra_items'"),
                                        None,
                                    ));
                                }
                                let mut td_fields = Vec::new();
                                if let Expr::Dict(d) = &call.arguments.args[1] {
                                    for item in &d.items {
                                        if let Some(Expr::StringLiteral(sl)) = &item.key {
                                            let fty = self.resolve_type_expr(&item.value);
                                            let is_readonly = matches!(
                                                &item.value,
                                                Expr::Subscript(sub) if matches!(sub.value.as_ref(), Expr::Name(wn) if wn.id.as_str() == "ReadOnly")
                                            );
                                            let (mut has_default, is_required) =
                                                if let Expr::Subscript(sub) = &item.value {
                                                    if let Expr::Name(wn) = sub.value.as_ref() {
                                                        match wn.id.as_str() {
                                                            "Required" => (false, true),
                                                            "NotRequired" => (true, false),
                                                            _ => (total_false, false),
                                                        }
                                                    } else {
                                                        (total_false, false)
                                                    }
                                                } else {
                                                    (total_false, false)
                                                };
                                            if total_false && is_required {
                                                has_default = false;
                                            }
                                            td_fields.push(FieldSig {
                                                name: sl.value.to_str().to_string(),
                                                ty: fty,
                                                has_default,
                                                is_readonly,
                                                is_required,
                                                doc: None,
                                            });
                                        }
                                    }
                                }
                                let shape = ObjectShape {
                                    name: td_name.clone(),
                                    is_inline: false,
                                    fields: td_fields,
                                };
                                self.env.typed_dict_meta.insert(
                                    td_name.clone(),
                                    crate::frontend::types::TypedDictMeta {
                                        total: !total_false,
                                        closed,
                                        extra_items,
                                    },
                                );
                                self.env.interfaces.insert(td_name.clone(), shape.clone());
                                self.env.define(
                                    td_name,
                                    VarBinding {
                                        ty: PysType::Object(shape),
                                        is_explicit_annotation: true,
                                        is_final: true,
                                    },
                                );
                            } else if helper_name == Some("NamedTuple")
                                && call.arguments.args.len() == 2
                            {
                                let nt_name = lhs_name.id.to_string();
                                let mut nt_fields = Vec::new();
                                let mut attrs = BTreeMap::new();
                                if let Expr::List(l) = &call.arguments.args[1] {
                                    for elt in &l.elts {
                                        if let Expr::Tuple(pair) = elt {
                                            if pair.elts.len() == 2 {
                                                if let Expr::StringLiteral(sl) = &pair.elts[0] {
                                                    let fname = sl.value.to_str().to_string();
                                                    let fty = self.resolve_type_expr(&pair.elts[1]);
                                                    attrs.insert(fname.clone(), fty.clone());
                                                    nt_fields.push(FieldSig {
                                                        name: fname,
                                                        ty: fty,
                                                        has_default: false,
                                                        is_readonly: true,
                                                        is_required: true,
                                                        doc: None,
                                                    });
                                                }
                                            }
                                        }
                                    }
                                }
                                let shape = ObjectShape {
                                    name: nt_name.clone(),
                                    is_inline: false,
                                    fields: nt_fields.clone(),
                                };
                                self.env.named_tuples.insert(nt_name.clone(), shape);
                                self.env.classes.insert(nt_name.clone(), attrs);
                                self.env.class_parents.insert(
                                    nt_name.clone(),
                                    vec!["NamedTuple".to_string(), "tuple".to_string()],
                                );
                                self.env.functions.insert(
                                    nt_name.clone(),
                                    FunctionSig {
                                        name: nt_name.clone(),
                                        params: nt_fields
                                            .into_iter()
                                            .map(|f| ParamSig {
                                                name: f.name,
                                                ty: f.ty,
                                                has_default: f.has_default,
                                                is_kwonly: false,
                                            })
                                            .collect(),
                                        return_type: PysType::Class(nt_name.clone()),
                                        is_variadic: false,
                                        has_kwargs: false,
                                        vararg_ty: None,
                                        kwarg_ty: None,
                                        method_kind: MethodKind::Instance,
                                    },
                                );
                                self.env.define(
                                    nt_name.clone(),
                                    VarBinding {
                                        ty: PysType::Class(nt_name),
                                        is_explicit_annotation: true,
                                        is_final: true,
                                    },
                                );
                            }
                        } else if is_likely_type_alias_expr_for_name(lhs_name.id.as_str(), &a.value)
                        {
                            let resolved = self.resolve_type_expr(&a.value);
                            let mut params = Vec::new();
                            resolved.collect_free_type_vars(&mut params);
                            self.env
                                .type_alias_params
                                .insert(lhs_name.id.to_string(), params);
                            self.env
                                .type_aliases
                                .insert(lhs_name.id.to_string(), resolved);
                            self.env.define(
                                lhs_name.id.to_string(),
                                VarBinding {
                                    ty: PysType::Any,
                                    is_explicit_annotation: true,
                                    is_final: false,
                                },
                            );
                        } else if let Expr::Attribute(at) = a.value.as_ref() {
                            if let Expr::Name(m) = at.value.as_ref() {
                                if matches!(
                                    self.env.lookup(m.id.as_str()).map(|b| &b.ty),
                                    Some(PysType::Module(_))
                                ) && (at
                                    .attr
                                    .as_str()
                                    .chars()
                                    .next()
                                    .is_some_and(|c| c.is_ascii_uppercase())
                                    || matches!(
                                        at.attr.as_str(),
                                        "defaultdict" | "deque" | "dict" | "list"
                                    ))
                                {
                                    self.env.type_aliases.insert(
                                        lhs_name.id.to_string(),
                                        PysType::Class(at.attr.to_string()),
                                    );
                                }
                            }
                        }
                    }
                }
                Stmt::Expr(e) => {
                    // PEP 3119: `BaseABC.register(SubClass)`
                    if let Expr::Call(call) = e.value.as_ref() {
                        if call.arguments.args.len() == 1 {
                            if let (Expr::Attribute(a), Expr::Name(sub)) =
                                (call.func.as_ref(), &call.arguments.args[0])
                            {
                                if a.attr.as_str() == "register" {
                                    if let Expr::Name(base) = a.value.as_ref() {
                                        self.env
                                            .class_parents
                                            .entry(sub.id.to_string())
                                            .or_default()
                                            .push(base.id.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        let mut overloaded_impls = std::collections::HashSet::new();
        for stmt in &module.body {
            if let Stmt::FunctionDef(f) = stmt {
                if !is_overload_decorated(&f.decorator_list) {
                    overloaded_impls.insert(f.name.to_string());
                }
                self.register_function_sig(f);
            }
        }
        // Validate top-level @overload consistency in non-.pyi files
        if self.strict_mode && !self.file.ends_with(".pyi") {
            for (ov_name, ovs) in &self.env.overloads {
                // Only check overloads defined in this module (skip imported ones)
                let is_local = module.body.iter().any(|s| {
                    matches!(s, Stmt::FunctionDef(f) if f.name.as_str() == ov_name && is_overload_decorated(&f.decorator_list))
                });
                if !is_local {
                    continue;
                }
                let def_pos = module
                    .body
                    .iter()
                    .find_map(|s| match s {
                        Stmt::FunctionDef(f)
                            if f.name.as_str() == ov_name
                                && is_overload_decorated(&f.decorator_list) =>
                        {
                            Some(
                                self.sm
                                    .byte_to_pos(self.source, usize::from(f.range().start())),
                            )
                        }
                        _ => None,
                    })
                    .unwrap_or(crate::source_map::SourcePos { line: 1, column: 1 });
                if ovs.len() < 2 {
                    self.diags.push(Diagnostic::error(
                        def_pos.line,
                        def_pos.column,
                        ErrorCode::E001,
                        format!("Function '{ov_name}' has only one @overload definition; at least two are required"),
                        None,
                    ));
                }
                if !overloaded_impls.contains(ov_name) {
                    self.diags.push(Diagnostic::error(
                        def_pos.line,
                        def_pos.column,
                        ErrorCode::E001,
                        format!("Overloaded function '{ov_name}' is missing a non-@overload implementation"),
                        None,
                    ));
                }
            }
        }
        // Pre-define module-level globals (constants, singletons) so functions/methods defined above them never emit false E005
        for stmt in &module.body {
            match stmt {
                Stmt::Assign(a) => {
                    for t in &a.targets {
                        if let Expr::Name(n) = t {
                            let name = n.id.to_string();
                            if self.env.lookup_current_scope(&name).is_none() {
                                self.env.define(
                                    name,
                                    VarBinding {
                                        ty: PysType::Any,
                                        is_explicit_annotation: false,
                                        is_final: false,
                                    },
                                );
                            }
                        }
                    }
                }
                Stmt::AnnAssign(aa) => {
                    if let Expr::Name(n) = aa.target.as_ref() {
                        let name = n.id.to_string();
                        if self.env.lookup_current_scope(&name).is_none() {
                            self.env.define(
                                name,
                                VarBinding {
                                    ty: PysType::Any,
                                    is_explicit_annotation: false,
                                    is_final: false,
                                },
                            );
                        }
                    }
                }
                _ => {}
            }
        }

        // Pass 2: Check function bodies & top-level statements
        let mut hir_functions = Vec::new();
        let mut hir_classes = Vec::new();
        for stmt in &module.body {
            match stmt {
                Stmt::FunctionDef(f) => {
                    let hf = self.check_function(f);
                    hir_functions.push(hf);
                }
                Stmt::ClassDef(cls) => {
                    let start_u32 = u32::from(cls.range().start());
                    if !self.interface_offsets.contains(&start_u32) {
                        self.check_class_methods(cls);
                        hir_classes.push(self.build_hir_class(cls));
                    }
                }
                Stmt::TypeAlias(_) => {}
                other => {
                    self.current_fn_name = "<module>".to_string();
                    self.check_stmt(other, true);
                }
            }
        }

        // Determine per-function CallTrust (VerifiedInternal if strict `.pys` and all known call sites are verified)
        for hf in &mut hir_functions {
            let called_from_untrusted = self
                .call_sites
                .iter()
                .any(|cs| cs.callee == hf.name && cs.trust == CallTrust::UntrustedBoundary);
            hf.internal_entry_trust = if self.is_pys && !called_from_untrusted {
                CallTrust::VerifiedInternal
            } else {
                CallTrust::UntrustedBoundary
            };
        }

        // Compute sig_sha256 (interfaces + function signatures ONLY) vs body_sha256
        let mut sig_buf = String::new();
        for (name, shape) in &self.env.interfaces {
            if !shape.is_inline {
                sig_buf.push_str(&format!("interface {}:", name));
                for f in &shape.fields {
                    sig_buf.push_str(&format!("{}:{}={};", f.name, f.ty, f.has_default));
                }
            }
        }
        for hf in &hir_functions {
            sig_buf.push_str(&format!("def {}(", hf.name));
            for p in &hf.sig.params {
                sig_buf.push_str(&format!("{}:{},", p.name, p.ty));
            }
            sig_buf.push_str(&format!(")->{};", hf.sig.return_type));
        }

        let source_sha256 = sha256_hex(self.source.as_bytes());
        let sig_sha256 = sha256_hex(sig_buf.as_bytes());
        let body_sha256 = sha256_hex(format!("{}|{}", source_sha256, sig_sha256).as_bytes());
        let transitive_key =
            compute_transitive_key(&source_sha256, &self.imported_sig_hashes, "hir-v8");

        HirModule {
            file: self.file.clone(),
            is_pys: self.is_pys,
            strict_mode: self.strict_mode,
            hashes: ModuleHashes {
                source_sha256,
                sig_sha256,
                body_sha256,
                imported_sig_hashes: self.imported_sig_hashes.clone(),
                transitive_key,
            },
            interfaces: self.env.interfaces.clone(),
            interface_spans: self.interface_spans.clone(),
            inline_shape_spans: self.inline_shape_spans.clone(),
            functions: hir_functions,
            classes: hir_classes,
            call_sites: self.call_sites.clone(),
            imports: self.imports.clone(),
            top_level_vars: self.top_level_vars.clone(),
            imported_fn_effects: self.imported_fn_effects.clone(),
        }
    }

    fn collect_nested_imports(&mut self, stmts: &[Stmt]) {
        for stmt in stmts {
            match stmt {
                Stmt::Import(imp) => self.register_import(imp),
                Stmt::ImportFrom(imp) => self.register_import_from(imp),
                Stmt::If(if_stmt) => {
                    self.collect_nested_imports(&if_stmt.body);
                    for clause in &if_stmt.elif_else_clauses {
                        self.collect_nested_imports(&clause.body);
                    }
                }
                Stmt::Try(t) => {
                    self.collect_nested_imports(&t.body);
                    for h in &t.handlers {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        self.collect_nested_imports(&eh.body);
                    }
                    self.collect_nested_imports(&t.orelse);
                    self.collect_nested_imports(&t.finalbody);
                }
                Stmt::With(w) => self.collect_nested_imports(&w.body),
                Stmt::For(f) => {
                    self.collect_nested_imports(&f.body);
                    self.collect_nested_imports(&f.orelse);
                }
                Stmt::While(w) => {
                    self.collect_nested_imports(&w.body);
                    self.collect_nested_imports(&w.orelse);
                }
                Stmt::Match(m) => {
                    for case in &m.cases {
                        self.collect_nested_imports(&case.body);
                    }
                }
                _ => {}
            }
        }
    }

    fn register_import(&mut self, imp: &ast::StmtImport) {
        let pos = self
            .sm
            .byte_to_pos(self.source, usize::from(imp.range().start()));
        for alias in &imp.names {
            let mod_name = alias.name.to_string();
            let bind_name = alias
                .asname
                .as_ref()
                .map(|a| a.to_string())
                .unwrap_or_else(|| mod_name.split('.').next().unwrap_or(&mod_name).to_string());
            if let Some(stub) = self.stub_loader.load_module_stub(&mod_name) {
                self.imported_sig_hashes
                    .insert(mod_name.clone(), stub.sig_sha256.clone());
                for (fname, effs) in &stub.function_effects {
                    self.imported_fn_effects
                        .insert(format!("{bind_name}.{fname}"), effs.clone());
                    self.imported_fn_effects
                        .insert(format!("{mod_name}.{fname}"), effs.clone());
                }
                for (cname, attrs) in &stub.classes {
                    self.env
                        .classes
                        .entry(cname.clone())
                        .or_insert_with(|| attrs.clone());
                }
                for (cname, ms) in &stub.class_methods {
                    self.env
                        .class_methods
                        .entry(cname.clone())
                        .or_insert_with(|| ms.clone());
                }
                self.module_stubs.insert(mod_name.clone(), stub);
            }
            self.env.define(
                bind_name,
                VarBinding {
                    ty: PysType::Module(mod_name.clone()),
                    is_explicit_annotation: false,
                    is_final: false,
                },
            );
            self.imports.push(HirImport {
                module: mod_name,
                names: Vec::new(),
                line: pos.line,
                level: 0,
            });
        }
    }

    fn register_import_from(&mut self, imp: &ast::StmtImportFrom) {
        let pos = self
            .sm
            .byte_to_pos(self.source, usize::from(imp.range().start()));
        let mod_name = imp
            .module
            .as_ref()
            .map(|m| m.to_string())
            .unwrap_or_default();
        let stub = if !mod_name.is_empty() || imp.level > 0 {
            self.stub_loader
                .load_module_stub_with_level(&mod_name, imp.level)
        } else {
            None
        };
        if let Some(st) = &stub {
            self.imported_sig_hashes
                .insert(mod_name.clone(), st.sig_sha256.clone());
            for (pn, pr) in &st.protocols {
                self.env
                    .protocols
                    .entry(pn.clone())
                    .or_insert_with(|| pr.clone());
            }
            for (an, at) in &st.type_aliases {
                self.env
                    .type_aliases
                    .entry(an.clone())
                    .or_insert_with(|| at.clone());
            }
            for (pc, pp) in &st.class_parents {
                self.env
                    .class_parents
                    .entry(pc.clone())
                    .or_insert_with(|| pp.clone());
            }
            for ((cn, mn), ovs) in &st.class_method_overloads {
                self.env
                    .class_method_overloads
                    .entry((cn.clone(), mn.clone()))
                    .or_insert_with(|| ovs.clone());
            }
            for (cn, attrs) in &st.classes {
                self.env
                    .classes
                    .entry(cn.clone())
                    .or_insert_with(|| attrs.clone());
            }
            for (cn, ms) in &st.class_methods {
                self.env
                    .class_methods
                    .entry(cn.clone())
                    .or_insert_with(|| ms.clone());
            }
            for (cn, tps) in &st.class_type_params {
                self.env
                    .class_type_params
                    .entry(cn.clone())
                    .or_insert_with(|| tps.clone());
            }
        }

        let mut imported_names = Vec::new();
        for alias in &imp.names {
            let orig = alias.name.to_string();
            let bind = alias
                .asname
                .as_ref()
                .map(|a| a.to_string())
                .unwrap_or_else(|| orig.clone());
            imported_names.push(orig.clone());

            if let Some(st) = &stub {
                if orig == "*" {
                    for (k, fn_sig) in &st.functions {
                        if k.starts_with('_') {
                            continue;
                        }
                        let mut resolved_sig = fn_sig.clone();
                        for p in &mut resolved_sig.params {
                            p.ty = self.resolve_imported_type(&p.ty);
                        }
                        resolved_sig.return_type =
                            self.resolve_imported_type(&resolved_sig.return_type);
                        self.env.functions.insert(k.clone(), resolved_sig.clone());
                        self.env.define(
                            k.clone(),
                            VarBinding {
                                ty: PysType::Callable {
                                    params: resolved_sig
                                        .params
                                        .iter()
                                        .map(|p| p.ty.clone())
                                        .collect(),
                                    ret: Box::new(resolved_sig.return_type.clone()),
                                    min_params: if resolved_sig.is_variadic {
                                        None
                                    } else {
                                        Some(
                                            resolved_sig
                                                .params
                                                .iter()
                                                .filter(|p| !p.has_default && !p.is_kwonly)
                                                .count(),
                                        )
                                    },
                                },
                                is_explicit_annotation: true,
                                is_final: false,
                            },
                        );
                    }
                    for (k, ovs) in &st.overloads {
                        if !k.starts_with('_') {
                            self.env.overloads.insert(k.clone(), ovs.clone());
                        }
                    }
                    for (k, iface) in &st.interfaces {
                        if !k.starts_with('_') {
                            self.env.interfaces.insert(k.clone(), iface.clone());
                            self.env.define(
                                k.clone(),
                                VarBinding {
                                    ty: PysType::Object(iface.clone()),
                                    is_explicit_annotation: true,
                                    is_final: false,
                                },
                            );
                        }
                    }
                    for (k, proto) in &st.protocols {
                        if !k.starts_with('_') {
                            self.env.protocols.insert(k.clone(), proto.clone());
                            self.env.define(
                                k.clone(),
                                VarBinding {
                                    ty: PysType::Protocol(proto.clone()),
                                    is_explicit_annotation: true,
                                    is_final: false,
                                },
                            );
                        }
                    }
                    for (k, dc) in &st.dataclasses {
                        if !k.starts_with('_') {
                            self.env.dataclasses.insert(k.clone(), dc.clone());
                        }
                    }
                    for (k, al) in &st.type_aliases {
                        if !k.starts_with('_') {
                            let resolved = self.resolve_imported_type(al);
                            self.env.type_aliases.insert(k.clone(), resolved);
                            self.env.define(
                                k.clone(),
                                VarBinding {
                                    ty: PysType::Any,
                                    is_explicit_annotation: true,
                                    is_final: true,
                                },
                            );
                        }
                    }
                    for (k, attrs) in &st.classes {
                        if !k.starts_with('_') {
                            self.env.classes.insert(k.clone(), attrs.clone());
                            if let Some(ms) = st.class_methods.get(k) {
                                self.env.class_methods.insert(k.clone(), ms.clone());
                            }
                            if let Some(enum_val_ty) = st.enums.get(k) {
                                self.env.enums.insert(k.clone(), enum_val_ty.clone());
                            }
                            self.env.define(
                                k.clone(),
                                VarBinding {
                                    ty: PysType::Class(k.clone()),
                                    is_explicit_annotation: true,
                                    is_final: false,
                                },
                            );
                        }
                    }
                    for (k, vt) in &st.variables {
                        if !k.starts_with('_') {
                            let resolved_vt = self.resolve_imported_type(vt);
                            self.env.define(
                                k.clone(),
                                VarBinding {
                                    ty: resolved_vt,
                                    is_explicit_annotation: true,
                                    is_final: false,
                                },
                            );
                        }
                    }
                    continue;
                }
                if let Some(effs) = st.function_effects.get(&orig) {
                    self.imported_fn_effects.insert(bind.clone(), effs.clone());
                }
                if let Some(ovs) = st.overloads.get(&orig) {
                    let resolved_ovs: Vec<FunctionSig> = ovs
                        .iter()
                        .map(|o| {
                            let mut r = o.clone();
                            for p in &mut r.params {
                                p.ty = self.resolve_imported_type(&p.ty);
                            }
                            r.return_type = self.resolve_imported_type(&r.return_type);
                            r
                        })
                        .collect();
                    self.env
                        .overloads
                        .insert(bind.clone(), resolved_ovs.clone());
                    if !st.functions.contains_key(&orig) {
                        if let Some(first) = resolved_ovs.first() {
                            self.env.functions.insert(bind.clone(), first.clone());
                            self.env.define(
                                bind,
                                VarBinding {
                                    ty: PysType::Callable {
                                        params: first.params.iter().map(|p| p.ty.clone()).collect(),
                                        ret: Box::new(first.return_type.clone()),
                                        min_params: if first.is_variadic {
                                            None
                                        } else {
                                            Some(
                                                first
                                                    .params
                                                    .iter()
                                                    .filter(|p| !p.has_default && !p.is_kwonly)
                                                    .count(),
                                            )
                                        },
                                    },
                                    is_explicit_annotation: true,
                                    is_final: false,
                                },
                            );
                        }
                        continue;
                    }
                }
                if let Some(fn_sig) = st.functions.get(&orig) {
                    let mut resolved_sig = fn_sig.clone();
                    for p in &mut resolved_sig.params {
                        p.ty = self.resolve_imported_type(&p.ty);
                    }
                    resolved_sig.return_type =
                        self.resolve_imported_type(&resolved_sig.return_type);
                    self.env
                        .functions
                        .insert(bind.clone(), resolved_sig.clone());
                    self.env.define(
                        bind,
                        VarBinding {
                            ty: PysType::Callable {
                                params: resolved_sig.params.iter().map(|p| p.ty.clone()).collect(),
                                ret: Box::new(resolved_sig.return_type.clone()),
                                min_params: if resolved_sig.is_variadic {
                                    None
                                } else {
                                    Some(
                                        resolved_sig
                                            .params
                                            .iter()
                                            .filter(|p| !p.has_default && !p.is_kwonly)
                                            .count(),
                                    )
                                },
                            },
                            is_explicit_annotation: true,
                            is_final: false,
                        },
                    );
                    continue;
                }
                if let Some(iface) = st.interfaces.get(&orig) {
                    self.env.interfaces.insert(bind.clone(), iface.clone());
                    self.env.define(
                        bind,
                        VarBinding {
                            ty: PysType::Object(iface.clone()),
                            is_explicit_annotation: true,
                            is_final: false,
                        },
                    );
                    continue;
                }
                if let Some(proto) = st.protocols.get(&orig) {
                    self.env.protocols.insert(bind.clone(), proto.clone());
                    self.env.define(
                        bind,
                        VarBinding {
                            ty: PysType::Protocol(proto.clone()),
                            is_explicit_annotation: true,
                            is_final: false,
                        },
                    );
                    continue;
                }
                if let Some(dc) = st.dataclasses.get(&orig) {
                    self.env.dataclasses.insert(bind.clone(), dc.clone());
                    if bind != orig {
                        self.env
                            .type_aliases
                            .insert(bind.clone(), PysType::Class(orig.clone()));
                    }
                    let ctor = FunctionSig {
                        name: bind.clone(),
                        params: dc
                            .fields
                            .iter()
                            .map(|f| ParamSig {
                                name: f.name.clone(),
                                ty: f.ty.clone(),
                                has_default: f.has_default,
                                is_kwonly: false,
                            })
                            .collect(),
                        return_type: PysType::Class(orig.clone()),
                        is_variadic: false,
                        has_kwargs: false,
                        vararg_ty: None,
                        kwarg_ty: None,
                        method_kind: MethodKind::Instance,
                    };
                    self.env.functions.insert(bind.clone(), ctor);
                    if let Some(attrs) = st.classes.get(&orig) {
                        self.env.classes.insert(bind.clone(), attrs.clone());
                    }
                    if let Some(ms) = st.class_methods.get(&orig) {
                        self.env.class_methods.insert(bind.clone(), ms.clone());
                    }
                    self.env.define(
                        bind,
                        VarBinding {
                            ty: PysType::Class(orig),
                            is_explicit_annotation: true,
                            is_final: false,
                        },
                    );
                    continue;
                }
                if let Some(alias_ty) = st.type_aliases.get(&orig) {
                    let resolved = self.resolve_imported_type(alias_ty);
                    self.env.type_aliases.insert(bind.clone(), resolved.clone());
                    if let PysType::NewType(_, base) = &resolved {
                        self.env.functions.insert(
                            bind.clone(),
                            FunctionSig {
                                name: bind.clone(),
                                params: vec![ParamSig {
                                    name: "x".to_string(),
                                    ty: (**base).clone(),
                                    has_default: false,
                                    is_kwonly: false,
                                }],
                                return_type: resolved,
                                is_variadic: false,
                                has_kwargs: false,
                                vararg_ty: None,
                                kwarg_ty: None,
                                method_kind: MethodKind::Instance,
                            },
                        );
                    }
                    self.env.define(
                        bind,
                        VarBinding {
                            ty: PysType::Any,
                            is_explicit_annotation: true,
                            is_final: true,
                        },
                    );
                    continue;
                }
                if let Some(attrs) = st.classes.get(&orig) {
                    if let Some(enum_val_ty) = st.enums.get(&orig) {
                        self.env.enums.insert(bind.clone(), enum_val_ty.clone());
                    }
                    if let Some(parents) = st.class_parents.get(&orig) {
                        self.env.class_parents.insert(bind.clone(), parents.clone());
                        if bind != orig {
                            self.env
                                .class_parents
                                .entry(orig.clone())
                                .or_insert_with(|| parents.clone());
                        }
                    }
                    if bind != orig {
                        self.env
                            .type_aliases
                            .insert(bind.clone(), PysType::Class(orig.clone()));
                    }
                    for (pc, pp) in &st.class_parents {
                        self.env
                            .class_parents
                            .entry(pc.clone())
                            .or_insert_with(|| pp.clone());
                    }
                    self.env.classes.insert(bind.clone(), attrs.clone());
                    if let Some(ms) = st.class_methods.get(&orig) {
                        self.env.class_methods.insert(bind.clone(), ms.clone());
                    }
                    self.env.define(
                        bind,
                        VarBinding {
                            ty: PysType::Class(orig),
                            is_explicit_annotation: true,
                            is_final: false,
                        },
                    );
                    continue;
                }
                if let Some(vt) = st.variables.get(&orig) {
                    let resolved_vt = self.resolve_imported_type(vt);
                    self.env.define(
                        bind,
                        VarBinding {
                            ty: resolved_vt,
                            is_explicit_annotation: true,
                            is_final: false,
                        },
                    );
                    continue;
                }
            }

            self.env.define(
                bind,
                VarBinding {
                    ty: PysType::Any,
                    is_explicit_annotation: false,
                    is_final: false,
                },
            );
        }

        self.imports.push(HirImport {
            module: mod_name,
            names: imported_names,
            line: pos.line,
            level: imp.level,
        });
    }

    fn resolve_imported_type(&self, ty: &PysType) -> PysType {
        let mut seen = HashSet::new();
        self.resolve_imported_type_inner(ty, &mut seen, 0)
    }

    fn resolve_imported_type_inner(
        &self,
        ty: &PysType,
        seen: &mut HashSet<String>,
        depth: usize,
    ) -> PysType {
        if depth > 2 {
            return ty.clone();
        }
        match ty {
            PysType::Class(name) => {
                if let Some(sh) = self.env.interfaces.get(name) {
                    PysType::Object(sh.clone())
                } else if let Some(pr) = self.env.protocols.get(name) {
                    PysType::Protocol(pr.clone())
                } else if let Some(al) = self.env.type_aliases.get(name) {
                    if seen.insert(name.clone()) {
                        let res = self.resolve_imported_type_inner(al, seen, depth + 1);
                        seen.remove(name);
                        res
                    } else {
                        ty.clone()
                    }
                } else {
                    ty.clone()
                }
            }
            PysType::List(t) => PysType::List(Box::new(self.resolve_imported_type_inner(
                t,
                seen,
                depth + 1,
            ))),
            PysType::Sequence(t) => PysType::Sequence(Box::new(self.resolve_imported_type_inner(
                t,
                seen,
                depth + 1,
            ))),
            PysType::Set(t) => PysType::Set(Box::new(self.resolve_imported_type_inner(
                t,
                seen,
                depth + 1,
            ))),
            PysType::Dict(k, v) => PysType::Dict(
                Box::new(self.resolve_imported_type_inner(k, seen, depth + 1)),
                Box::new(self.resolve_imported_type_inner(v, seen, depth + 1)),
            ),
            PysType::Tuple(ts) => PysType::Tuple(
                ts.iter()
                    .map(|t| self.resolve_imported_type_inner(t, seen, depth + 1))
                    .collect(),
            ),
            PysType::GenericClass(name, args) => PysType::GenericClass(
                name.clone(),
                args.iter()
                    .map(|t| self.resolve_imported_type_inner(t, seen, depth + 1))
                    .collect(),
            ),
            PysType::VarTuple(t) => PysType::VarTuple(Box::new(self.resolve_imported_type_inner(
                t,
                seen,
                depth + 1,
            ))),
            PysType::Union(ts) => PysType::union(
                ts.iter()
                    .map(|t| self.resolve_imported_type_inner(t, seen, depth + 1))
                    .collect(),
            ),
            PysType::Awaitable(t) => PysType::Awaitable(Box::new(
                self.resolve_imported_type_inner(t, seen, depth + 1),
            )),
            PysType::Callable {
                params,
                ret,
                min_params,
            } => PysType::Callable {
                params: params
                    .iter()
                    .map(|p| self.resolve_imported_type_inner(p, seen, depth + 1))
                    .collect(),
                ret: Box::new(self.resolve_imported_type_inner(ret, seen, depth + 1)),
                min_params: *min_params,
            },
            other => other.clone(),
        }
    }

    fn register_class_or_interface(&mut self, cls: &ast::StmtClassDef) {
        let start_byte = usize::from(cls.range().start());
        let end_byte = usize::from(cls.range().end());
        let is_interface = self.interface_offsets.contains(&(start_byte as u32));
        fn base_head_name(a: &Expr) -> Option<&str> {
            match a {
                Expr::Name(n) => Some(n.id.as_str()),
                Expr::Attribute(at) => Some(at.attr.as_str()),
                Expr::Subscript(sub) => match sub.value.as_ref() {
                    Expr::Name(n) => Some(n.id.as_str()),
                    Expr::Attribute(at) => Some(at.attr.as_str()),
                    _ => None,
                },
                _ => None,
            }
        }
        let is_typed_dict = cls.arguments.as_ref().is_some_and(|args| {
            args.args
                .iter()
                .any(|a| base_head_name(a) == Some("TypedDict"))
        });
        let is_protocol = cls.arguments.as_ref().is_some_and(|args| {
            args.args
                .iter()
                .any(|a| base_head_name(a) == Some("Protocol"))
        });
        let is_dataclass = cls.decorator_list.iter().any(|d| match &d.expression {
            Expr::Name(n) => n.id.as_str() == "dataclass",
            Expr::Attribute(a) => a.attr.as_str() == "dataclass",
            Expr::Call(call) => match call.func.as_ref() {
                Expr::Name(n) => n.id.as_str() == "dataclass",
                Expr::Attribute(a) => a.attr.as_str() == "dataclass",
                _ => false,
            },
            _ => false,
        });
        let is_named_tuple = cls.arguments.as_ref().is_some_and(|args| {
            args.args
                .iter()
                .any(|a| base_head_name(a) == Some("NamedTuple"))
        });
        let is_final_class = cls.decorator_list.iter().any(|d| match &d.expression {
            Expr::Name(n) => n.id.as_str() == "final",
            Expr::Attribute(a) => a.attr.as_str() == "final",
            _ => false,
        });
        let is_runtime_checkable = cls.decorator_list.iter().any(|d| match &d.expression {
            Expr::Name(n) => n.id.as_str() == "runtime_checkable",
            Expr::Attribute(a) => a.attr.as_str() == "runtime_checkable",
            _ => false,
        });
        // Extract @dataclass(...) options
        let mut dc_frozen = false;
        let mut dc_kw_only = false;
        let mut dc_init = true;
        let mut dc_order = false;
        if is_dataclass {
            for d in &cls.decorator_list {
                if let Expr::Call(call) = &d.expression {
                    let is_dc_call = match call.func.as_ref() {
                        Expr::Name(n) => n.id.as_str() == "dataclass",
                        Expr::Attribute(a) => a.attr.as_str() == "dataclass",
                        _ => false,
                    };
                    if is_dc_call {
                        for kw in &call.arguments.keywords {
                            match kw.arg.as_deref() {
                                Some("frozen") => {
                                    dc_frozen =
                                        matches!(&kw.value, Expr::BooleanLiteral(b) if b.value);
                                }
                                Some("kw_only") => {
                                    dc_kw_only =
                                        matches!(&kw.value, Expr::BooleanLiteral(b) if b.value);
                                }
                                Some("init") => {
                                    dc_init =
                                        !matches!(&kw.value, Expr::BooleanLiteral(b) if !b.value);
                                }
                                Some("order") => {
                                    dc_order =
                                        matches!(&kw.value, Expr::BooleanLiteral(b) if b.value);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }

        let mut fields = Vec::new();
        let mut parents = Vec::new();
        // Inherit fields from parent interface/TypedDict/class if listed in bases
        if let Some(args) = &cls.arguments {
            for base in &args.args {
                let raw_name = match base {
                    Expr::Name(bn) => Some(bn.id.as_str()),
                    Expr::Attribute(a) => Some(a.attr.as_str()),
                    Expr::Subscript(sub) => match sub.value.as_ref() {
                        Expr::Name(bn) => Some(bn.id.as_str()),
                        Expr::Attribute(a) => Some(a.attr.as_str()),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(bname) = raw_name {
                    if bname != "TypedDict" && bname != "Protocol" {
                        parents.push(bname.to_string());
                        if let Some(al) = self.env.type_aliases.get(bname) {
                            match al {
                                PysType::Class(t) | PysType::GenericClass(t, _) => {
                                    if t != bname && !parents.contains(t) {
                                        parents.push(t.clone());
                                    }
                                }
                                PysType::Dict(_, _) if !parents.iter().any(|p| p == "dict") => {
                                    parents.push("dict".to_string());
                                }
                                _ => {}
                            }
                        }
                    }
                    if let Some(parent_shape) = self.env.interfaces.get(bname).cloned() {
                        fields.extend(parent_shape.fields);
                    }
                }
            }
        }
        if cls.type_params.is_some() && !parents.iter().any(|p| p == "Generic") {
            parents.push("Generic".to_string());
        }

        let prev_tps = std::mem::take(&mut self.active_type_params);
        if let Some(tp_clause) = &cls.type_params {
            for tp in &tp_clause.type_params {
                let _ = self.register_pep695_type_param(tp);
            }
        }
        if let Some(args) = &cls.arguments {
            for a in &args.args {
                if let Expr::Subscript(sub) = a {
                    let head = match sub.value.as_ref() {
                        Expr::Name(n) => Some(n.id.as_str()),
                        Expr::Attribute(at) => Some(at.attr.as_str()),
                        _ => None,
                    };
                    if matches!(head, Some("Generic" | "Protocol")) {
                        match sub.slice.as_ref() {
                            Expr::Name(n) => {
                                let s = n.id.to_string();
                                if !self.active_type_params.contains(&s) {
                                    self.active_type_params.push(s);
                                }
                            }
                            Expr::Tuple(tup) => {
                                for elt in &tup.elts {
                                    if let Expr::Name(n) = elt {
                                        let s = n.id.to_string();
                                        if !self.active_type_params.contains(&s) {
                                            self.active_type_params.push(s);
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        let enum_base = cls.arguments.as_ref().and_then(|args| {
            args.args.iter().find_map(|a| match a {
                Expr::Name(n) if n.id.as_str() == "StrEnum" => Some(PysType::Str),
                Expr::Name(n) if n.id.as_str() == "IntEnum" => Some(PysType::Int),
                Expr::Name(n) if n.id.as_str() == "Enum" => Some(PysType::Any),
                _ => None,
            })
        });

        let mut class_attrs = BTreeMap::new();
        let mut class_methods = BTreeMap::new();
        if let Some(val_ty) = &enum_base {
            class_attrs.insert("name".to_string(), PysType::Str);
            class_attrs.insert("value".to_string(), val_ty.clone());
        }
        let cname_tmp = cls.name.to_string();
        let td_total_false = is_typed_dict
            && cls.arguments.as_ref().is_some_and(|args| {
                args.keywords.iter().any(|kw| {
                    kw.arg.as_ref().is_some_and(|a| a.as_str() == "total")
                        && matches!(&kw.value, Expr::BooleanLiteral(b) if !b.value)
                })
            });
        let td_closed = is_typed_dict
            && cls.arguments.as_ref().is_some_and(|args| {
                args.keywords.iter().any(|kw| {
                    kw.arg.as_ref().is_some_and(|a| a.as_str() == "closed")
                        && matches!(&kw.value, Expr::BooleanLiteral(b) if b.value)
                })
            });
        let td_extra_items = if is_typed_dict {
            cls.arguments.as_ref().and_then(|args| {
                args.keywords.iter().find_map(|kw| {
                    if kw.arg.as_deref() == Some("extra_items") {
                        Some(self.resolve_type_expr(&kw.value))
                    } else {
                        None
                    }
                })
            })
        } else {
            None
        };
        if is_typed_dict && self.strict_mode {
            let cls_pos = self
                .sm
                .byte_to_pos(self.source, usize::from(cls.range().start()));
            if let Some(args) = &cls.arguments {
                for kw in &args.keywords {
                    if let Some(k) = kw.arg.as_deref() {
                        if !matches!(k, "total" | "closed" | "extra_items") {
                            let kpos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(kw.range().start()));
                            self.diags.push(Diagnostic::error(
                                kpos.line,
                                kpos.column,
                                ErrorCode::E001,
                                format!("Invalid keyword argument '{k}' in TypedDict class '{cname_tmp}'"),
                                None,
                            ));
                        }
                    }
                }
            }
            if td_closed && td_extra_items.is_some() {
                self.diags.push(Diagnostic::error(
                    cls_pos.line,
                    cls_pos.column,
                    ErrorCode::E001,
                    format!("TypedDict '{cname_tmp}' cannot specify both 'closed=True' and 'extra_items'"),
                    None,
                ));
            }
            for body_s in &cls.body {
                if let Stmt::FunctionDef(m) = body_s {
                    let mpos = self
                        .sm
                        .byte_to_pos(self.source, usize::from(m.range().start()));
                    self.diags.push(Diagnostic::error(
                        mpos.line,
                        mpos.column,
                        ErrorCode::E001,
                        format!("Methods are not allowed in TypedDict class '{cname_tmp}'"),
                        None,
                    ));
                }
            }
        }
        // Check @final class subclassing, Protocol base validity, TypedDict base validity, dataclass frozen mismatch
        if self.strict_mode {
            let cls_pos = self
                .sm
                .byte_to_pos(self.source, usize::from(cls.range().start()));
            for p in &parents {
                if self.env.final_classes.contains(p) {
                    self.diags.push(Diagnostic::error(
                        cls_pos.line,
                        cls_pos.column,
                        ErrorCode::E001,
                        format!("Cannot subclass @final class '{p}'"),
                        None,
                    ));
                }
                if self.env.enums.contains_key(p) {
                    let has_members = self.env.classes.get(p).is_some_and(|a| a.len() > 2);
                    if has_members {
                        self.diags.push(Diagnostic::error(
                            cls_pos.line,
                            cls_pos.column,
                            ErrorCode::E001,
                            format!("Cannot subclass Enum '{p}' because it has members"),
                            None,
                        ));
                    }
                }
                if is_named_tuple && p != "NamedTuple" && p != "Generic" {
                    self.diags.push(Diagnostic::error(
                        cls_pos.line,
                        cls_pos.column,
                        ErrorCode::E001,
                        format!("NamedTuple '{cname_tmp}' cannot inherit from '{p}'"),
                        None,
                    ));
                }
                if is_protocol
                    && p != "Generic"
                    && p != "Protocol"
                    && p != "object"
                    && !self.env.protocols.contains_key(p)
                    && self.env.classes.contains_key(p)
                {
                    self.diags.push(Diagnostic::error(
                        cls_pos.line,
                        cls_pos.column,
                        ErrorCode::E001,
                        format!(
                            "Protocol '{cname_tmp}' cannot inherit from non-Protocol class '{p}'"
                        ),
                        None,
                    ));
                }
                if is_typed_dict
                    && p != "Generic"
                    && p != "TypedDict"
                    && !self.env.interfaces.contains_key(p)
                    && self.env.classes.contains_key(p)
                {
                    self.diags.push(Diagnostic::error(
                        cls_pos.line,
                        cls_pos.column,
                        ErrorCode::E001,
                        format!(
                            "TypedDict '{cname_tmp}' cannot inherit from non-TypedDict class '{p}'"
                        ),
                        None,
                    ));
                }
                if is_dataclass {
                    if let Some(pinfo) = self.env.dataclass_infos.get(p) {
                        if pinfo.frozen != dc_frozen {
                            self.diags.push(Diagnostic::error(
                                cls_pos.line,
                                cls_pos.column,
                                ErrorCode::E001,
                                format!(
                                    "Cannot inherit {} dataclass '{cname_tmp}' from {} dataclass '{p}'",
                                    if dc_frozen { "frozen" } else { "non-frozen" },
                                    if pinfo.frozen { "frozen" } else { "non-frozen" }
                                ),
                                None,
                            ));
                        }
                    }
                }
            }
        }
        let mut dc_fields: Vec<crate::frontend::types::DataclassField> = Vec::new();
        let mut seen_kw_only_sentinel = false;
        let mut seen_pos_default = false;
        let mut readonly_attrs = std::collections::BTreeSet::new();
        let mut cls_final_attrs = std::collections::HashSet::new();
        let mut cls_class_vars = std::collections::HashSet::new();
        let mut cls_abstract_methods = std::collections::HashSet::new();
        // Inherit abstract methods from parent classes
        for p in &parents {
            if let Some(pabs) = self.env.abstract_methods.get(p) {
                cls_abstract_methods.extend(pabs.iter().cloned());
            }
        }
        for stmt in &cls.body {
            match stmt {
                Stmt::AnnAssign(aa) => {
                    if let Expr::Name(n) = aa.target.as_ref() {
                        let fname = n.id.to_string();
                        let is_kw_only_sentinel = matches!(
                            aa.annotation.as_ref(),
                            Expr::Name(an) if an.id.as_str() == "KW_ONLY"
                        ) || matches!(
                            aa.annotation.as_ref(),
                            Expr::Attribute(at) if at.attr.as_str() == "KW_ONLY"
                        );
                        if is_dataclass && is_kw_only_sentinel {
                            seen_kw_only_sentinel = true;
                            continue;
                        }
                        let is_classvar = matches!(
                            aa.annotation.as_ref(),
                            Expr::Subscript(sub) if matches!(sub.value.as_ref(), Expr::Name(wn) if wn.id.as_str() == "ClassVar")
                        ) || matches!(
                            aa.annotation.as_ref(),
                            Expr::Name(an) if an.id.as_str() == "ClassVar"
                        );
                        let is_initvar = matches!(
                            aa.annotation.as_ref(),
                            Expr::Subscript(sub) if matches!(sub.value.as_ref(), Expr::Name(wn) if wn.id.as_str() == "InitVar")
                        );
                        let is_final_field = is_final_type_expr(&aa.annotation);
                        if is_classvar {
                            cls_class_vars.insert(fname.clone());
                        }
                        if is_final_field {
                            cls_final_attrs.insert(fname.clone());
                        }
                        if self.strict_mode {
                            for p in &parents {
                                if self
                                    .env
                                    .final_attrs
                                    .get(p)
                                    .is_some_and(|fa| fa.contains(&fname))
                                {
                                    let fpos = self
                                        .sm
                                        .byte_to_pos(self.source, usize::from(aa.range().start()));
                                    self.diags.push(Diagnostic::error(
                                        fpos.line,
                                        fpos.column,
                                        ErrorCode::E001,
                                        format!("Cannot override Final attribute '{fname}' from class '{p}'"),
                                        None,
                                    ));
                                }
                            }
                        }
                        let ty = self.resolve_type_expr(&aa.annotation);
                        let doc = self.extract_trailing_comment(usize::from(aa.range().end()));
                        let mut has_default = aa.value.is_some() || td_total_false;
                        let mut is_readonly = false;
                        let mut is_required = false;
                        if let Expr::Subscript(sub) = aa.annotation.as_ref() {
                            if let Expr::Name(wn) = sub.value.as_ref() {
                                match wn.id.as_str() {
                                    "Required" => {
                                        has_default = aa.value.is_some();
                                        is_required = true;
                                    }
                                    "NotRequired" => has_default = true,
                                    "ReadOnly" => is_readonly = true,
                                    _ => {}
                                }
                            }
                        }
                        // Parse dataclass `field(...)` options
                        let mut f_init = true;
                        let mut f_kw_only = dc_kw_only || seen_kw_only_sentinel;
                        let mut f_alias = None;
                        if is_dataclass {
                            if let Some(Expr::Call(fc)) = aa.value.as_deref() {
                                let is_dc_field = match fc.func.as_ref() {
                                    Expr::Name(fn_) => fn_.id.as_str() == "field",
                                    Expr::Attribute(at) => at.attr.as_str() == "field",
                                    _ => false,
                                };
                                if is_dc_field {
                                    let mut has_def = false;
                                    let mut has_factory = false;
                                    for kw in &fc.arguments.keywords {
                                        match kw.arg.as_deref() {
                                            Some("default") => {
                                                has_def = true;
                                                has_default = true;
                                            }
                                            Some("default_factory") => {
                                                has_factory = true;
                                                has_default = true;
                                            }
                                            Some("init") => {
                                                f_init = !matches!(&kw.value, Expr::BooleanLiteral(b) if !b.value);
                                            }
                                            Some("kw_only") => {
                                                f_kw_only = matches!(&kw.value, Expr::BooleanLiteral(b) if b.value);
                                            }
                                            Some("alias") => {
                                                if let Expr::StringLiteral(sl) = &kw.value {
                                                    f_alias = Some(sl.value.to_str().to_string());
                                                }
                                            }
                                            _ => {}
                                        }
                                    }
                                    if has_def && has_factory && self.strict_mode {
                                        let fpos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(fc.range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            fpos.line,
                                            fpos.column,
                                            ErrorCode::E001,
                                            format!("Dataclass field '{fname}' cannot specify both 'default' and 'default_factory'"),
                                            None,
                                        ));
                                    }
                                }
                            }
                            if !is_classvar && !is_initvar && f_init && !f_kw_only {
                                if has_default {
                                    seen_pos_default = true;
                                } else if seen_pos_default && self.strict_mode {
                                    let fpos = self
                                        .sm
                                        .byte_to_pos(self.source, usize::from(aa.range().start()));
                                    self.diags.push(Diagnostic::error(
                                        fpos.line,
                                        fpos.column,
                                        ErrorCode::E001,
                                        format!("Non-default dataclass field '{fname}' cannot follow a field with a default"),
                                        None,
                                    ));
                                }
                            }
                            if !is_classvar {
                                dc_fields.push(crate::frontend::types::DataclassField {
                                    name: fname.clone(),
                                    ty: ty.clone(),
                                    has_default,
                                    init: f_init,
                                    kw_only: f_kw_only,
                                    alias: f_alias,
                                    is_classvar,
                                    is_initvar,
                                });
                            }
                        }
                        if is_named_tuple && self.strict_mode {
                            if fname.starts_with('_') {
                                let fpos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(aa.range().start()));
                                self.diags.push(Diagnostic::error(
                                    fpos.line,
                                    fpos.column,
                                    ErrorCode::E001,
                                    format!(
                                        "NamedTuple field name '{fname}' cannot start with '_'"
                                    ),
                                    None,
                                ));
                            }
                            if has_default {
                                seen_pos_default = true;
                            } else if seen_pos_default {
                                let fpos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(aa.range().start()));
                                self.diags.push(Diagnostic::error(
                                    fpos.line,
                                    fpos.column,
                                    ErrorCode::E001,
                                    format!("Non-default NamedTuple field '{fname}' cannot follow a field with a default"),
                                    None,
                                ));
                            }
                        }
                        if is_classvar && self.strict_mode && ty.contains_type_var() {
                            let fpos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(aa.range().start()));
                            self.diags.push(Diagnostic::error(
                                fpos.line,
                                fpos.column,
                                ErrorCode::E001,
                                format!("ClassVar '{fname}' cannot contain a TypeVar: '{ty}'"),
                                None,
                            ));
                        }
                        fields.push(FieldSig {
                            name: fname.clone(),
                            ty: ty.clone(),
                            has_default,
                            is_readonly: is_readonly || is_named_tuple,
                            is_required,
                            doc,
                        });
                        class_attrs.insert(fname, ty);
                    }
                }
                Stmt::Assign(a) if enum_base.is_some() => {
                    for t in &a.targets {
                        if let Expr::Name(n) = t {
                            class_attrs.insert(n.id.to_string(), PysType::Class(cname_tmp.clone()));
                        }
                    }
                }
                Stmt::FunctionDef(m) => {
                    let mut method_kind = MethodKind::Instance;
                    let mut m_is_final = false;
                    let mut m_is_override = false;
                    let mut m_is_abstract = false;
                    for dec in &m.decorator_list {
                        let dname = match &dec.expression {
                            Expr::Name(n) => Some(n.id.as_str()),
                            Expr::Attribute(a) => Some(a.attr.as_str()),
                            _ => None,
                        };
                        match dname {
                            Some("property") => method_kind = MethodKind::Property,
                            Some("classmethod") => method_kind = MethodKind::ClassMethod,
                            Some("staticmethod") => method_kind = MethodKind::StaticMethod,
                            Some("final") => m_is_final = true,
                            Some("override") => m_is_override = true,
                            Some("abstractmethod") => m_is_abstract = true,
                            _ => {}
                        }
                    }
                    let mname_str = m.name.to_string();
                    if m_is_final {
                        self.env
                            .final_methods
                            .insert((cname_tmp.clone(), mname_str.clone()));
                    }
                    if m_is_abstract {
                        cls_abstract_methods.insert(mname_str.clone());
                    } else {
                        cls_abstract_methods.remove(&mname_str);
                    }
                    if method_kind == MethodKind::Property {
                        readonly_attrs.insert(mname_str.clone());
                    }
                    if self.strict_mode {
                        let mpos = self
                            .sm
                            .byte_to_pos(self.source, usize::from(m.range().start()));
                        for p in &parents {
                            if self
                                .env
                                .final_methods
                                .contains(&(p.clone(), mname_str.clone()))
                            {
                                self.diags.push(Diagnostic::error(
                                    mpos.line,
                                    mpos.column,
                                    ErrorCode::E001,
                                    format!("Cannot override @final method '{mname_str}' from class '{p}'"),
                                    None,
                                ));
                            }
                        }
                        if m_is_override {
                            let found_in_base = parents.iter().any(|p| {
                                self.env.lookup_class_method(p, &mname_str).is_some()
                                    || self.env.lookup_class_attr(p, &mname_str).is_some()
                            });
                            if !found_in_base {
                                self.diags.push(Diagnostic::error(
                                    mpos.line,
                                    mpos.column,
                                    ErrorCode::E001,
                                    format!("Method '{mname_str}' is marked @override but no base class defines it"),
                                    None,
                                ));
                            }
                        }
                    }
                    if matches!(m.name.as_str(), "__class_getitem__" | "__init_subclass__")
                        && method_kind == MethodKind::Instance
                    {
                        method_kind = MethodKind::ClassMethod;
                    }
                    let m_pos_count = m.parameters.posonlyargs.len() + m.parameters.args.len();
                    let m_params: Vec<ParamSig> = m
                        .parameters
                        .posonlyargs
                        .iter()
                        .chain(m.parameters.args.iter())
                        .chain(m.parameters.kwonlyargs.iter())
                        .enumerate()
                        .map(|(idx, p)| {
                            let pname = p.parameter.name.to_string();
                            let ty = if idx == 0
                                && method_kind != MethodKind::StaticMethod
                                && p.parameter.annotation.is_none()
                                && (pname == "self"
                                    || (method_kind == MethodKind::ClassMethod && pname == "cls"))
                            {
                                PysType::Class(cls.name.to_string())
                            } else {
                                p.parameter
                                    .annotation
                                    .as_deref()
                                    .map(|a| self.resolve_type_expr(a))
                                    .unwrap_or(PysType::Any)
                            };
                            ParamSig {
                                name: pname,
                                ty,
                                has_default: p.default.is_some(),
                                is_kwonly: idx >= m_pos_count,
                            }
                        })
                        .collect();
                    let m_vararg_ty = m.parameters.vararg.as_ref().map(|v| {
                        v.annotation
                            .as_deref()
                            .map(|a| self.resolve_type_expr(a))
                            .unwrap_or(PysType::Any)
                    });
                    let m_kwarg_ty = m.parameters.kwarg.as_ref().map(|k| {
                        k.annotation
                            .as_deref()
                            .map(|a| self.resolve_type_expr(a))
                            .unwrap_or(PysType::Any)
                    });
                    let m_ret = m
                        .returns
                        .as_deref()
                        .map(|r| {
                            let rt = self.resolve_type_expr(r);
                            if m.is_async && !matches!(rt, PysType::AsyncIterable(_)) {
                                PysType::Awaitable(Box::new(rt))
                            } else {
                                rt
                            }
                        })
                        .unwrap_or(PysType::Unknown);
                    if method_kind == MethodKind::Property {
                        let prop_ty = if m_ret == PysType::Unknown {
                            PysType::Any
                        } else {
                            m_ret.clone()
                        };
                        class_attrs.insert(m.name.to_string(), prop_ty);
                    }
                    if m.name.as_str() == "__init__" {
                        if self.strict_mode
                            && !matches!(m_ret, PysType::NoneType | PysType::Unknown | PysType::Any)
                        {
                            let rpos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(m.range().start()));
                            self.diags.push(Diagnostic::error(
                                rpos.line,
                                rpos.column,
                                ErrorCode::E001,
                                format!("'__init__' must return 'None', got '{m_ret}'"),
                                None,
                            ));
                        }
                        let param_tys: std::collections::HashMap<String, PysType> = m_params
                            .iter()
                            .filter(|p| p.name != "self")
                            .map(|p| (p.name.clone(), p.ty.clone()))
                            .collect();
                        self.extract_init_self_attrs(&m.body, &param_tys, &mut class_attrs);
                    }
                    let m_sig = FunctionSig {
                        name: m.name.to_string(),
                        params: m_params,
                        return_type: m_ret,
                        is_variadic: m.parameters.vararg.is_some(),
                        has_kwargs: m.parameters.kwarg.is_some(),
                        vararg_ty: m_vararg_ty,
                        kwarg_ty: m_kwarg_ty,
                        method_kind,
                    };
                    if is_overload_decorated(&m.decorator_list) {
                        self.env
                            .class_method_overloads
                            .entry((cls.name.to_string(), m.name.to_string()))
                            .or_default()
                            .push(m_sig.clone());
                    }
                    class_methods.insert(m.name.to_string(), m_sig);
                }
                _ => {}
            }
        }
        let mut cls_tps = std::mem::replace(&mut self.active_type_params, prev_tps);

        let name = cls.name.to_string();
        // Check subclassing NewType or PEP 695 type alias
        if self.strict_mode {
            let cls_pos = self
                .sm
                .byte_to_pos(self.source, usize::from(cls.range().start()));
            for p in &parents {
                if matches!(self.env.type_aliases.get(p), Some(PysType::NewType(_, _))) {
                    self.diags.push(Diagnostic::error(
                        cls_pos.line,
                        cls_pos.column,
                        ErrorCode::E001,
                        format!("Cannot subclass NewType '{p}'"),
                        None,
                    ));
                } else if self.env.type_alias_params.contains_key(p)
                    && !self.env.classes.contains_key(p)
                    && !self.env.interfaces.contains_key(p)
                    && !self.env.protocols.contains_key(p)
                {
                    self.diags.push(Diagnostic::error(
                        cls_pos.line,
                        cls_pos.column,
                        ErrorCode::E001,
                        format!("Cannot subclass type alias '{p}'"),
                        None,
                    ));
                }
            }
        }
        if !parents.is_empty() {
            self.env.class_parents.insert(name.clone(), parents);
        }
        // Record generic base instantiations (e.g. `class IntBox(Box[int])`)
        if let Some(args) = &cls.arguments {
            let mut gen_bases = Vec::new();
            for base in &args.args {
                if let Expr::Subscript(sub) = base {
                    let head = match sub.value.as_ref() {
                        Expr::Name(bn) => Some(bn.id.as_str()),
                        Expr::Attribute(a) => Some(a.attr.as_str()),
                        _ => None,
                    };
                    if let Some(bname) = head {
                        if matches!(bname, "Generic" | "Protocol") {
                            // Detect duplicate TypeVars in `Generic[T, T]` or `Protocol[T, T]`
                            if self.strict_mode {
                                let mut seen_tv = std::collections::HashSet::new();
                                let elts: Vec<&Expr> = match sub.slice.as_ref() {
                                    Expr::Tuple(t) => t.elts.iter().collect(),
                                    single => vec![single],
                                };
                                for elt in elts {
                                    if let Expr::Name(n) = elt {
                                        if !seen_tv.insert(n.id.as_str()) {
                                            let pos = self.sm.byte_to_pos(
                                                self.source,
                                                usize::from(elt.range().start()),
                                            );
                                            self.diags.push(Diagnostic::error(
                                                pos.line,
                                                pos.column,
                                                ErrorCode::E001,
                                                format!(
                                                    "Duplicate type parameter '{}' in {bname}[...]",
                                                    n.id
                                                ),
                                                None,
                                            ));
                                        }
                                    }
                                }
                            }
                        } else {
                            let bargs: Vec<PysType> = match sub.slice.as_ref() {
                                Expr::Tuple(t) => {
                                    t.elts.iter().map(|e| self.resolve_type_expr(e)).collect()
                                }
                                single => vec![self.resolve_type_expr(single)],
                            };
                            if cls_tps.is_empty() {
                                for ba in &bargs {
                                    ba.collect_free_type_vars(&mut cls_tps);
                                }
                            }
                            gen_bases.push((bname.to_string(), bargs));
                        }
                    }
                }
            }
            if !gen_bases.is_empty() {
                self.env.class_generic_bases.insert(name.clone(), gen_bases);
            }
        }
        if !cls_tps.is_empty() {
            // Run Pyrefly-inspired structural variance inference & validation
            let (inferred_vars, var_errs) =
                crate::frontend::variance::infer_and_check_class_variance(
                    &name,
                    &cls_tps,
                    &class_attrs,
                    &class_methods,
                    &readonly_attrs,
                    dc_frozen || is_named_tuple,
                    &self.env,
                );
            if self.strict_mode {
                let cls_pos = self
                    .sm
                    .byte_to_pos(self.source, usize::from(cls.range().start()));
                for msg in var_errs {
                    self.diags.push(Diagnostic::error(
                        cls_pos.line,
                        cls_pos.column,
                        ErrorCode::E001,
                        msg,
                        None,
                    ));
                }
            }
            self.env
                .class_param_variances
                .insert(name.clone(), inferred_vars);
            self.env.class_type_params.insert(name.clone(), cls_tps);
        }
        if is_final_class {
            self.env.final_classes.insert(name.clone());
        }
        if !cls_final_attrs.is_empty() {
            self.env.final_attrs.insert(name.clone(), cls_final_attrs);
        }
        if !cls_class_vars.is_empty() {
            self.env.class_vars.insert(name.clone(), cls_class_vars);
        }
        if !cls_abstract_methods.is_empty() {
            self.env
                .abstract_methods
                .insert(name.clone(), cls_abstract_methods);
        }
        if is_interface || is_typed_dict {
            let shape = ObjectShape {
                name: name.clone(),
                is_inline: false,
                fields,
            };
            if is_typed_dict {
                self.env.typed_dict_meta.insert(
                    name.clone(),
                    crate::frontend::types::TypedDictMeta {
                        total: !td_total_false,
                        closed: td_closed,
                        extra_items: td_extra_items,
                    },
                );
            }
            self.env.interfaces.insert(name.clone(), shape.clone());
            self.env.define(
                name.clone(),
                VarBinding {
                    ty: PysType::Object(shape),
                    is_explicit_annotation: true,
                    is_final: true,
                },
            );
            if is_interface {
                let p1 = self.sm.byte_to_pos(self.source, start_byte);
                let p2 = self.sm.byte_to_pos(self.source, end_byte);
                self.interface_spans.push(InterfaceSpan {
                    name,
                    start_byte,
                    end_byte,
                    start_line: p1.line,
                    end_line: p2.line,
                });
            }
        } else if is_protocol {
            let proto = ProtocolShape {
                name: name.clone(),
                methods: class_methods,
                attrs: class_attrs,
                is_runtime_checkable,
                readonly_attrs,
            };
            self.env.protocols.insert(name.clone(), proto.clone());
            self.env.define(
                name,
                VarBinding {
                    ty: PysType::Protocol(proto),
                    is_explicit_annotation: true,
                    is_final: true,
                },
            );
        } else {
            if is_named_tuple {
                let shape = ObjectShape {
                    name: name.clone(),
                    is_inline: false,
                    fields: fields.clone(),
                };
                self.env.named_tuples.insert(name.clone(), shape);
                if !class_methods.contains_key("__init__") {
                    self.env.functions.insert(
                        name.clone(),
                        FunctionSig {
                            name: name.clone(),
                            params: fields
                                .iter()
                                .map(|f| ParamSig {
                                    name: f.name.clone(),
                                    ty: f.ty.clone(),
                                    has_default: f.has_default,
                                    is_kwonly: false,
                                })
                                .collect(),
                            return_type: PysType::Class(name.clone()),
                            is_variadic: false,
                            has_kwargs: false,
                            vararg_ty: None,
                            kwarg_ty: None,
                            method_kind: MethodKind::Instance,
                        },
                    );
                }
            }
            if is_dataclass {
                let shape = ObjectShape {
                    name: name.clone(),
                    is_inline: false,
                    fields: fields.clone(),
                };
                self.env.dataclasses.insert(name.clone(), shape);
                self.env.dataclass_infos.insert(
                    name.clone(),
                    crate::frontend::types::DataclassInfo {
                        frozen: dc_frozen,
                        kw_only: dc_kw_only,
                        init: dc_init,
                        order: dc_order,
                        fields: dc_fields.clone(),
                    },
                );
                // Only synthesize constructor if user didn't define custom `__init__` and `init=True`
                if dc_init && !class_methods.contains_key("__init__") {
                    self.env.functions.insert(
                        name.clone(),
                        FunctionSig {
                            name: name.clone(),
                            params: dc_fields
                                .into_iter()
                                .filter(|f| f.init)
                                .map(|f| ParamSig {
                                    name: f.alias.unwrap_or(f.name),
                                    ty: f.ty,
                                    has_default: f.has_default,
                                    is_kwonly: f.kw_only,
                                })
                                .collect(),
                            return_type: PysType::Class(name.clone()),
                            is_variadic: false,
                            has_kwargs: false,
                            vararg_ty: None,
                            kwarg_ty: None,
                            method_kind: MethodKind::Instance,
                        },
                    );
                }
            }
            if let Some(val_ty) = enum_base {
                self.env.enums.insert(name.clone(), val_ty);
            }
            self.env.classes.insert(name.clone(), class_attrs);
            self.env.class_methods.insert(name.clone(), class_methods);
            self.env.define(
                name.clone(),
                VarBinding {
                    ty: PysType::Class(name),
                    is_explicit_annotation: true,
                    is_final: false,
                },
            );
        }
    }

    fn lookup_method_overloads(&self, cname: &str, mname: &str) -> Option<Vec<FunctionSig>> {
        let mut visited = HashSet::new();
        self.lookup_method_overloads_inner(cname, mname, &mut visited)
    }

    fn lookup_method_overloads_inner(
        &self,
        cname: &str,
        mname: &str,
        visited: &mut HashSet<String>,
    ) -> Option<Vec<FunctionSig>> {
        if !visited.insert(cname.to_string()) {
            return None;
        }
        if let Some(v) = self
            .env
            .class_method_overloads
            .get(&(cname.to_string(), mname.to_string()))
        {
            return Some(v.clone());
        }
        if let Some(parents) = self.env.class_parents.get(cname) {
            for p in parents {
                if let Some(v) = self.lookup_method_overloads_inner(p, mname, visited) {
                    return Some(v);
                }
            }
        }
        None
    }

    /// Resolve a call against `@overload` variants (first matching variant wins).
    fn resolve_overload_call(
        &mut self,
        ovs: &[FunctionSig],
        c: &ast::ExprCall,
        receiver: Option<&PysType>,
        name: &str,
        line: usize,
        col: usize,
    ) -> PysType {
        let arg_tys: Vec<PysType> = c
            .arguments
            .args
            .iter()
            .map(|a| self.infer_expr(a, None))
            .collect();
        let arg_lits: Vec<Option<LiteralValue>> =
            c.arguments.args.iter().map(literal_of_expr).collect();
        let kw_tys: Vec<(Option<String>, PysType)> = c
            .arguments
            .keywords
            .iter()
            .map(|kw| {
                (
                    kw.arg.as_ref().map(|k| k.to_string()),
                    self.infer_expr(&kw.value, None),
                )
            })
            .collect();
        let kw_lits: Vec<Option<LiteralValue>> = c
            .arguments
            .keywords
            .iter()
            .map(|kw| literal_of_expr(&kw.value))
            .collect();
        let has_unpack = c
            .arguments
            .args
            .iter()
            .any(|a| matches!(a, Expr::Starred(_)))
            || c.arguments.keywords.iter().any(|kw| kw.arg.is_none());

        let try_match = |arg_tys: &[PysType],
                         arg_lits: &[Option<LiteralValue>],
                         kw_tys: &[(Option<String>, PysType)],
                         kw_lits: &[Option<LiteralValue>]|
         -> Option<PysType> {
            for sig in ovs {
                let params: Vec<&ParamSig> = sig
                    .params
                    .iter()
                    .enumerate()
                    .filter(|(i, p)| {
                        !(receiver.is_some()
                            && sig.method_kind != MethodKind::StaticMethod
                            && *i == 0
                            && (p.name == "self" || p.name == "cls"))
                    })
                    .map(|(_, p)| p)
                    .collect();
                if !has_unpack && !sig.is_variadic && arg_tys.len() > params.len() {
                    continue;
                }
                let mut bound: HashSet<&str> = HashSet::new();
                for i in 0..arg_tys.len() {
                    if let Some(p) = params.get(i) {
                        bound.insert(p.name.as_str());
                    }
                }
                let mut ok = true;
                for (k, _) in kw_tys {
                    if let Some(k) = k {
                        if !params.iter().any(|p| p.name == *k) {
                            if !sig.has_kwargs {
                                ok = false;
                            }
                        } else if !bound.insert(k.as_str()) {
                            ok = false;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                if !has_unpack
                    && params
                        .iter()
                        .any(|p| !p.has_default && !bound.contains(p.name.as_str()))
                {
                    continue;
                }
                let mut bindings: std::collections::HashMap<String, PysType> =
                    std::collections::HashMap::new();
                let check = |exp: &PysType,
                             at: &PysType,
                             lit: Option<LiteralValue>,
                             env: &TypeEnv,
                             bindings: &mut std::collections::HashMap<String, PysType>|
                 -> bool {
                    PysType::unify_type_vars(exp, at, bindings);
                    let e = exp.substitute(bindings);
                    if let (PysType::Literal(vals), Some(v)) = (&e, &lit) {
                        return vals.contains(v);
                    }
                    env.is_assignable(at, &e)
                };
                for (i, at) in arg_tys.iter().enumerate() {
                    if matches!(c.arguments.args[i], Expr::Starred(_)) {
                        continue;
                    }
                    let exp = params.get(i).map(|p| &p.ty).or(sig.vararg_ty.as_ref());
                    if let Some(exp) = exp {
                        if !check(exp, at, arg_lits[i].clone(), &self.env, &mut bindings) {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                for (idx, (k, at)) in kw_tys.iter().enumerate() {
                    let exp = k
                        .as_ref()
                        .and_then(|k| params.iter().find(|p| p.name == *k).map(|p| &p.ty))
                        .or(sig.kwarg_ty.as_ref());
                    if let Some(exp) = exp {
                        if !check(exp, at, kw_lits[idx].clone(), &self.env, &mut bindings) {
                            ok = false;
                            break;
                        }
                    }
                }
                if !ok {
                    continue;
                }
                let mut ret = sig.return_type.substitute(&bindings);
                if let Some(recv) = receiver {
                    ret = subst_self(&ret, recv);
                }
                return Some(
                    if matches!(
                        ret,
                        PysType::Unknown | PysType::TypeVar(_) | PysType::SelfType
                    ) {
                        PysType::Any
                    } else {
                        ret
                    },
                );
            }
            None
        };

        if let Some(ret) = try_match(&arg_tys, &arg_lits, &kw_tys, &kw_lits) {
            return ret;
        }
        // PEP 484 union-splitting: if one positional or keyword arg is a Union, retry per member.
        for i in 0..arg_tys.len() {
            if let PysType::Union(variants) = &arg_tys[i] {
                let mut rets = Vec::new();
                let mut all_ok = true;
                for v in variants {
                    let mut mod_args = arg_tys.clone();
                    mod_args[i] = v.clone();
                    if let Some(r) = try_match(&mod_args, &arg_lits, &kw_tys, &kw_lits) {
                        rets.push(r);
                    } else {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok && !rets.is_empty() {
                    return PysType::union(rets);
                }
            }
        }
        for i in 0..kw_tys.len() {
            if let PysType::Union(variants) = &kw_tys[i].1 {
                let mut rets = Vec::new();
                let mut all_ok = true;
                for v in variants {
                    let mut mod_kws = kw_tys.clone();
                    mod_kws[i].1 = v.clone();
                    if let Some(r) = try_match(&arg_tys, &arg_lits, &mod_kws, &kw_lits) {
                        rets.push(r);
                    } else {
                        all_ok = false;
                        break;
                    }
                }
                if all_ok && !rets.is_empty() {
                    return PysType::union(rets);
                }
            }
        }
        if self.strict_mode {
            self.diags.push(Diagnostic::error(
                line,
                col,
                ErrorCode::E001,
                format!("No overload variant of '{name}' matches the provided arguments"),
                None,
            ));
        }
        PysType::Any
    }

    fn extract_trailing_comment(&self, end_byte: usize) -> Option<String> {
        let pos = self.sm.byte_to_pos(self.source, end_byte);
        let line = self.sm.line_text(self.source, pos.line)?;
        let (_, comment) = line.split_once('#')?;
        let trimmed = comment.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        }
    }

    fn register_function_sig(&mut self, f: &ast::StmtFunctionDef) {
        let prev_tps = std::mem::take(&mut self.active_type_params);
        if let Some(tp_clause) = &f.type_params {
            for tp in &tp_clause.type_params {
                let _ = self.register_pep695_type_param(tp);
            }
        }
        let mut params = Vec::new();
        let pos_count = f.parameters.posonlyargs.len() + f.parameters.args.len();
        for (idx, p) in f
            .parameters
            .posonlyargs
            .iter()
            .chain(f.parameters.args.iter())
            .chain(f.parameters.kwonlyargs.iter())
            .enumerate()
        {
            let pname = p.parameter.name.to_string();
            if self.strict_mode {
                if let Some(ann) = &p.parameter.annotation {
                    let bad_qual = match ann.as_ref() {
                        Expr::Name(n) if matches!(n.id.as_str(), "Final" | "ClassVar") => {
                            Some(n.id.as_str())
                        }
                        Expr::Subscript(sub) => match sub.value.as_ref() {
                            Expr::Name(n) if matches!(n.id.as_str(), "Final" | "ClassVar") => {
                                Some(n.id.as_str())
                            }
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(q) = bad_qual {
                        let pos = self
                            .sm
                            .byte_to_pos(self.source, usize::from(ann.range().start()));
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E001,
                            format!("{q} is not allowed in function parameter annotation"),
                            None,
                        ));
                    }
                }
            }
            let ty = if let Some(ann) = &p.parameter.annotation {
                self.resolve_type_expr(ann)
            } else {
                if self.strict_mode && pname != "self" && pname != "cls" {
                    let start = usize::from(p.parameter.name.range().start());
                    let end = usize::from(p.parameter.name.range().end());
                    let p1 = self.sm.byte_to_pos(self.source, start);
                    let p2 = self.sm.byte_to_pos(self.source, end);
                    self.diags.push(
                        Diagnostic::error(
                            p1.line,
                            p1.column,
                            ErrorCode::E003,
                            format!(
                                "Missing type annotation for parameter '{}' in function '{}'",
                                pname, f.name
                            ),
                            Some(format!("Add explicit type annotation, e.g. '{pname}: int' or '{pname}: Any'")),
                        )
                        .with_end(p2.line, p2.column)
                        .with_fix_patch(FixPatch {
                            start_line: p1.line,
                            start_col: p1.column,
                            end_line: p2.line,
                            end_col: p2.column,
                            replacement: format!("{pname}: Any"),
                            confidence: "medium".to_string(),
                        }),
                    );
                }
                PysType::Any
            };
            params.push(ParamSig {
                name: pname,
                ty,
                has_default: p.default.is_some(),
                is_kwonly: idx >= pos_count,
            });
        }

        let return_type = if let Some(ret) = &f.returns {
            if self.strict_mode {
                let bad_qual = match ret.as_ref() {
                    Expr::Name(n) if matches!(n.id.as_str(), "Final" | "ClassVar") => {
                        Some(n.id.as_str())
                    }
                    Expr::Subscript(sub) => match sub.value.as_ref() {
                        Expr::Name(n) if matches!(n.id.as_str(), "Final" | "ClassVar") => {
                            Some(n.id.as_str())
                        }
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(q) = bad_qual {
                    let pos = self
                        .sm
                        .byte_to_pos(self.source, usize::from(ret.range().start()));
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        format!("{q} is not allowed in function return annotation"),
                        None,
                    ));
                }
            }
            let resolved = self.resolve_type_expr(ret);
            if self.strict_mode {
                if let PysType::TypeIs(ref inner) = resolved {
                    if let Some(first_p) = params.first() {
                        if !self.env.is_assignable(inner, &first_p.ty)
                            && !matches!(first_p.ty, PysType::Any | PysType::Unknown)
                        {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(ret.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E001,
                                format!(
                                    "TypeIs[{inner}] is not assignable to input parameter type '{}'",
                                    first_p.ty
                                ),
                                None,
                            ));
                        }
                    }
                }
            }
            if f.is_async && !matches!(resolved, PysType::AsyncIterable(_)) {
                PysType::Awaitable(Box::new(resolved))
            } else {
                resolved
            }
        } else {
            PysType::Unknown
        };
        self.active_type_params = prev_tps;

        let vararg_ty = f.parameters.vararg.as_ref().map(|v| {
            v.annotation
                .as_deref()
                .map(|a| self.resolve_type_expr(a))
                .unwrap_or(PysType::Any)
        });
        let kwarg_ty = f.parameters.kwarg.as_ref().map(|k| {
            k.annotation
                .as_deref()
                .map(|a| self.resolve_type_expr(a))
                .unwrap_or(PysType::Any)
        });
        let sig = FunctionSig {
            name: f.name.to_string(),
            params: params.clone(),
            return_type: return_type.clone(),
            is_variadic: f.parameters.vararg.is_some(),
            has_kwargs: f.parameters.kwarg.is_some(),
            vararg_ty,
            kwarg_ty,
            method_kind: MethodKind::Instance,
        };
        self.env.functions.insert(f.name.to_string(), sig.clone());
        if is_overload_decorated(&f.decorator_list) {
            self.env
                .overloads
                .entry(f.name.to_string())
                .or_default()
                .push(sig);
        }
        self.env.define(
            f.name.to_string(),
            VarBinding {
                ty: PysType::Callable {
                    min_params: if f.parameters.vararg.is_some() {
                        None
                    } else {
                        Some(
                            params
                                .iter()
                                .filter(|p| !p.has_default && !p.is_kwonly)
                                .count(),
                        )
                    },
                    params: params.into_iter().map(|p| p.ty).collect(),
                    ret: Box::new(return_type),
                },
                is_explicit_annotation: true,
                is_final: true,
            },
        );
    }

    fn build_hir_class(&mut self, cls: &ast::StmtClassDef) -> HirClass {
        let name = cls.name.to_string();
        let start_byte = usize::from(cls.range().start());
        let end_byte = usize::from(cls.range().end());
        let start_line = self.sm.byte_to_pos(self.source, start_byte).line;
        let end_line = self
            .sm
            .byte_to_pos(self.source, end_byte.saturating_sub(1).max(start_byte))
            .line;

        let bases: Vec<String> = cls
            .arguments
            .as_ref()
            .map(|args| {
                args.args
                    .iter()
                    .map(|e| match e {
                        Expr::Name(n) => n.id.to_string(),
                        Expr::Attribute(a) => a.attr.to_string(),
                        _ => "<expr>".to_string(),
                    })
                    .collect()
            })
            .unwrap_or_default();

        let mut decorators = Vec::new();
        let mut is_dataclass = false;
        for dec in &cls.decorator_list {
            let dname = match &dec.expression {
                Expr::Name(n) => n.id.to_string(),
                Expr::Attribute(a) => a.attr.to_string(),
                Expr::Call(c) => match c.func.as_ref() {
                    Expr::Name(n) => n.id.to_string(),
                    Expr::Attribute(a) => a.attr.to_string(),
                    _ => "<expr>".to_string(),
                },
                _ => "<expr>".to_string(),
            };
            if dname == "dataclass" {
                is_dataclass = true;
            }
            decorators.push(dname);
        }

        // Preserve declared field order from class annotations first, then any extra __init__ self.<attr> fields
        let mut field_names = Vec::new();
        let mut field_defaults: BTreeMap<String, bool> = BTreeMap::new();
        let mut field_tys: BTreeMap<String, PysType> = BTreeMap::new();

        for stmt in &cls.body {
            if let Stmt::AnnAssign(aa) = stmt {
                if let Expr::Name(n) = aa.target.as_ref() {
                    let fname = n.id.to_string();
                    if !field_names.contains(&fname) {
                        field_names.push(fname.clone());
                    }
                    field_defaults.insert(fname.clone(), aa.value.is_some());
                    let ty = self.resolve_type_expr(&aa.annotation);
                    field_tys.insert(fname, ty);
                }
            }
        }
        let class_attrs = self.env.classes.get(&name);
        if let Some(attrs) = class_attrs {
            // Also include fields assigned in __init__ (in AST order if possible)
            for stmt in &cls.body {
                if let Stmt::FunctionDef(f) = stmt {
                    if f.name.as_str() == "__init__" {
                        for body_stmt in &f.body {
                            if let Stmt::Assign(a) = body_stmt {
                                for tgt in &a.targets {
                                    if let Expr::Attribute(attr) = tgt {
                                        if matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self")
                                        {
                                            let fname = attr.attr.to_string();
                                            if !field_names.contains(&fname) {
                                                field_names.push(fname.clone());
                                            }
                                        }
                                    }
                                }
                            } else if let Stmt::AnnAssign(aa) = body_stmt {
                                if let Expr::Attribute(attr) = aa.target.as_ref() {
                                    if matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self")
                                    {
                                        let fname = attr.attr.to_string();
                                        if !field_names.contains(&fname) {
                                            field_names.push(fname.clone());
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            for (fname, fty) in attrs {
                if !field_tys.contains_key(fname) && field_names.contains(fname) {
                    field_tys.insert(fname.clone(), fty.clone());
                }
            }
        }

        let fields: Vec<HirClassField> = field_names
            .into_iter()
            .filter_map(|fname| {
                let ty = field_tys
                    .get(&fname)
                    .cloned()
                    .or_else(|| class_attrs.and_then(|m| m.get(&fname).cloned()))?;
                // Skip method/property names accidentally added to class_attrs
                if matches!(ty, PysType::Callable { .. }) {
                    return None;
                }
                let has_default = field_defaults.get(&fname).copied().unwrap_or(false);
                Some(HirClassField {
                    name: fname,
                    ty,
                    has_default,
                })
            })
            .collect();

        let class_methods_map = self.env.class_methods.get(&name);
        let mut methods = Vec::new();
        for stmt in &cls.body {
            if let Stmt::FunctionDef(f) = stmt {
                let mname = f.name.to_string();
                let msb = usize::from(f.range().start());
                let meb = usize::from(f.range().end());
                let mstart_line = self.sm.byte_to_pos(self.source, msb).line;
                let mend_line = self
                    .sm
                    .byte_to_pos(self.source, meb.saturating_sub(1).max(msb))
                    .line;
                let mut is_static = false;
                let mut is_classmethod = false;
                let mut is_property = false;
                for dec in &f.decorator_list {
                    if let Expr::Name(n) = &dec.expression {
                        match n.id.as_str() {
                            "staticmethod" => is_static = true,
                            "classmethod" => is_classmethod = true,
                            "property" => is_property = true,
                            _ => {}
                        }
                    }
                }
                let sig = class_methods_map
                    .and_then(|m| m.get(&mname).cloned())
                    .unwrap_or_else(|| FunctionSig {
                        name: mname.clone(),
                        params: Vec::new(),
                        return_type: PysType::Unknown,
                        is_variadic: false,
                        has_kwargs: false,
                        vararg_ty: None,
                        kwarg_ty: None,
                        method_kind: if is_static {
                            MethodKind::StaticMethod
                        } else if is_classmethod {
                            MethodKind::ClassMethod
                        } else if is_property {
                            MethodKind::Property
                        } else {
                            MethodKind::Instance
                        },
                    });
                methods.push(HirClassMethod {
                    name: mname,
                    sig,
                    start_line: mstart_line,
                    end_line: mend_line,
                    is_static,
                    is_classmethod,
                    is_property,
                });
            }
        }

        HirClass {
            name,
            start_byte,
            end_byte,
            start_line,
            end_line,
            bases,
            decorators,
            is_dataclass,
            fields,
            methods,
        }
    }

    fn check_class_methods(&mut self, cls: &ast::StmtClassDef) {
        for stmt in &cls.body {
            if let Stmt::FunctionDef(f) = stmt {
                let mut method_kind = MethodKind::Instance;
                for dec in &f.decorator_list {
                    if let Expr::Name(n) = &dec.expression {
                        match n.id.as_str() {
                            "property" => method_kind = MethodKind::Property,
                            "classmethod" => method_kind = MethodKind::ClassMethod,
                            "staticmethod" => method_kind = MethodKind::StaticMethod,
                            _ => {}
                        }
                    }
                }
                if matches!(f.name.as_str(), "__class_getitem__" | "__init_subclass__")
                    && method_kind == MethodKind::Instance
                {
                    method_kind = MethodKind::ClassMethod;
                }
                let prev_rets = std::mem::take(&mut self.current_fn_return_types);
                let prev_exp_ret = self.current_fn_expected_ret.clone();
                let exp_ret = f.returns.as_deref().map(|r| {
                    let rt = self.resolve_type_expr(r);
                    if f.is_async && !matches!(rt, PysType::AsyncIterable(_)) {
                        PysType::Awaitable(Box::new(rt))
                    } else {
                        rt
                    }
                });
                self.current_fn_expected_ret = if f.is_async {
                    exp_ret.as_ref().and_then(|rt| match rt {
                        PysType::Awaitable(inner) => Some((**inner).clone()),
                        other if !matches!(other, PysType::Unknown | PysType::Any) => {
                            Some(other.clone())
                        }
                        _ => None,
                    })
                } else {
                    exp_ret
                        .as_ref()
                        .filter(|rt| !matches!(rt, PysType::Unknown | PysType::Any))
                        .cloned()
                };

                self.env.push_scope();
                self.narrowed_orig_stack.push(BTreeMap::new());
                if method_kind != MethodKind::StaticMethod {
                    let first_p = f
                        .parameters
                        .posonlyargs
                        .iter()
                        .chain(f.parameters.args.iter())
                        .next();
                    let self_name = first_p
                        .map(|p| p.parameter.name.to_string())
                        .unwrap_or_else(|| {
                            if method_kind == MethodKind::ClassMethod {
                                "cls".to_string()
                            } else {
                                "self".to_string()
                            }
                        });
                    let explicit_self_ty = first_p
                        .and_then(|p| p.parameter.annotation.as_deref())
                        .map(|a| {
                            if method_kind == MethodKind::ClassMethod {
                                if let Expr::Subscript(sub) = a {
                                    if matches!(
                                        sub.value.as_ref(),
                                        Expr::Name(n) if matches!(n.id.as_str(), "Type" | "type")
                                    ) {
                                        return self.resolve_type_expr(&sub.slice);
                                    }
                                }
                            }
                            self.resolve_type_expr(a)
                        });
                    self.env.define(
                        self_name,
                        VarBinding {
                            ty: explicit_self_ty
                                .unwrap_or_else(|| PysType::Class(cls.name.to_string())),
                            is_explicit_annotation: true,
                            is_final: true,
                        },
                    );
                }
                for (idx, p) in f
                    .parameters
                    .posonlyargs
                    .iter()
                    .chain(f.parameters.args.iter())
                    .chain(f.parameters.kwonlyargs.iter())
                    .enumerate()
                {
                    let pname = p.parameter.name.to_string();
                    if idx == 0
                        && method_kind != MethodKind::StaticMethod
                        && (pname == "self" || pname == "cls")
                    {
                        continue;
                    }
                    let ty = p
                        .parameter
                        .annotation
                        .as_deref()
                        .map(|a| self.resolve_type_expr(a))
                        .unwrap_or(PysType::Any);
                    self.env.define(
                        pname,
                        VarBinding {
                            ty,
                            is_explicit_annotation: p.parameter.annotation.is_some(),
                            is_final: false,
                        },
                    );
                }
                if let Some(va) = &f.parameters.vararg {
                    let vt = va
                        .annotation
                        .as_deref()
                        .map(|a| self.resolve_type_expr(a))
                        .unwrap_or(PysType::Any);
                    self.env.define(
                        va.name.to_string(),
                        VarBinding {
                            ty: PysType::List(Box::new(vt)),
                            is_explicit_annotation: va.annotation.is_some(),
                            is_final: false,
                        },
                    );
                }
                if let Some(kw) = &f.parameters.kwarg {
                    let kt = kw
                        .annotation
                        .as_deref()
                        .map(|a| self.resolve_type_expr(a))
                        .unwrap_or(PysType::Any);
                    let bound_ty = match kt {
                        PysType::Object(_) => kt,
                        other => PysType::Dict(Box::new(PysType::Str), Box::new(other)),
                    };
                    self.env.define(
                        kw.name.to_string(),
                        VarBinding {
                            ty: bound_ty,
                            is_explicit_annotation: kw.annotation.is_some(),
                            is_final: false,
                        },
                    );
                }
                self.collect_nested_imports(&f.body);
                let mut deferred_fns: Vec<(&ast::StmtFunctionDef, Option<FunctionSig>)> =
                    Vec::new();
                for body_stmt in &f.body {
                    if let Stmt::FunctionDef(nf) = body_stmt {
                        let prev = self.register_nested_fn_sig_only(nf);
                        deferred_fns.push((nf, prev));
                    } else {
                        self.check_stmt(body_stmt, false);
                    }
                }
                for (nf, prev) in deferred_fns {
                    self.check_nested_fn_body(nf);
                    let nname = nf.name.to_string();
                    if let Some(old) = prev {
                        self.env.functions.insert(nname, old);
                    } else {
                        self.env.functions.remove(&nname);
                    }
                }
                self.env.pop_scope();
                self.narrowed_orig_stack.pop();

                if self.strict_mode {
                    let m_is_gen = body_contains_yield(&f.body);
                    if let Some(expected_ret) = self.current_fn_expected_ret.clone() {
                        for (rt, ret_offset) in &self.current_fn_return_types {
                            if m_is_gen && *rt == PysType::NoneType {
                                continue;
                            }
                            if let Err(msg) = self.check_assignable_reason(rt, &expected_ret) {
                                let pos = self.sm.byte_to_pos(self.source, *ret_offset);
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    format!(
                                        "Return type mismatch in '{}.{}': {}",
                                        cls.name, f.name, msg
                                    ),
                                    Some(format!(
                                        "Update return annotation to '{}' or return a '{}' value",
                                        rt, expected_ret
                                    )),
                                ));
                            }
                        }
                    }
                }
                self.current_fn_return_types = prev_rets;
                self.current_fn_expected_ret = prev_exp_ret;
            }
        }
    }

    fn check_function(&mut self, f: &ast::StmtFunctionDef) -> HirFunction {
        let fn_name = f.name.to_string();
        let prev_fn = std::mem::replace(&mut self.current_fn_name, fn_name.clone());
        let prev_callees = std::mem::take(&mut self.current_fn_callees);
        let prev_loop = std::mem::replace(&mut self.current_fn_has_loop, false);
        let prev_par = std::mem::replace(&mut self.current_fn_has_par_range, false);
        let prev_rets = std::mem::take(&mut self.current_fn_return_types);
        let prev_exp_ret = self.current_fn_expected_ret.clone();

        let mut decorators = Vec::new();
        let mut is_pure_contract = false;
        let mut allowed_effects: Option<BTreeSet<String>> = None;
        let mut is_fast_math = false;

        for dec in &f.decorator_list {
            match &dec.expression {
                Expr::Name(n) => {
                    decorators.push(n.id.to_string());
                    if n.id.as_str() == "pure" {
                        is_pure_contract = true;
                    } else if n.id.as_str() == "fast_math" {
                        is_fast_math = true;
                    }
                }
                Expr::Call(c) => {
                    if let Expr::Name(n) = c.func.as_ref() {
                        decorators.push(n.id.to_string());
                        if n.id.as_str() == "allow" {
                            let mut set = BTreeSet::new();
                            for arg in &c.arguments.args {
                                if let Expr::StringLiteral(sl) = arg {
                                    set.insert(sl.value.to_str().to_string());
                                }
                            }
                            allowed_effects = Some(set);
                        }
                    }
                }
                _ => {}
            }
        }

        let docstring = f.body.first().and_then(|s| match s {
            Stmt::Expr(e) => match e.value.as_ref() {
                Expr::StringLiteral(sl) => Some(sl.value.to_str().trim().to_string()),
                _ => None,
            },
            _ => None,
        });

        let sig = self
            .env
            .functions
            .get(&fn_name)
            .cloned()
            .unwrap_or(FunctionSig {
                name: fn_name.clone(),
                params: Vec::new(),
                return_type: PysType::Unknown,
                is_variadic: false,
                has_kwargs: false,
                vararg_ty: None,
                kwarg_ty: None,
                method_kind: MethodKind::Instance,
            });
        self.current_fn_expected_ret = if f.is_async {
            match &sig.return_type {
                PysType::Awaitable(inner) => Some((**inner).clone()),
                other if !matches!(other, PysType::Unknown | PysType::Any) => Some(other.clone()),
                _ => None,
            }
        } else if !matches!(sig.return_type, PysType::Unknown | PysType::Any) {
            Some(sig.return_type.clone())
        } else {
            None
        };

        self.env.push_scope();
        self.narrowed_orig_stack.push(BTreeMap::new());
        let mut boundary_guarded_params = Vec::new();
        for p in &sig.params {
            if !matches!(p.ty, PysType::Any | PysType::Unknown) {
                boundary_guarded_params.push((p.name.clone(), p.ty.clone()));
            }
            self.env.define(
                p.name.clone(),
                VarBinding {
                    ty: p.ty.clone(),
                    is_explicit_annotation: true,
                    is_final: false,
                },
            );
        }
        if let Some(va) = &f.parameters.vararg {
            let vt = sig.vararg_ty.clone().unwrap_or(PysType::Any);
            self.env.define(
                va.name.to_string(),
                VarBinding {
                    ty: PysType::List(Box::new(vt)),
                    is_explicit_annotation: va.annotation.is_some(),
                    is_final: false,
                },
            );
        }
        if let Some(kw) = &f.parameters.kwarg {
            let kt = sig.kwarg_ty.clone().unwrap_or(PysType::Any);
            let bound_ty = match kt {
                PysType::Object(_) => kt,
                other => PysType::Dict(Box::new(PysType::Str), Box::new(other)),
            };
            self.env.define(
                kw.name.to_string(),
                VarBinding {
                    ty: bound_ty,
                    is_explicit_annotation: kw.annotation.is_some(),
                    is_final: false,
                },
            );
        }

        self.collect_nested_imports(&f.body);
        let mut deferred_fns: Vec<(&ast::StmtFunctionDef, Option<FunctionSig>)> = Vec::new();
        for stmt in &f.body {
            if let Stmt::FunctionDef(nf) = stmt {
                let prev = self.register_nested_fn_sig_only(nf);
                deferred_fns.push((nf, prev));
            } else {
                self.check_stmt(stmt, false);
            }
        }
        for (nf, prev) in deferred_fns {
            self.check_nested_fn_body(nf);
            let nname = nf.name.to_string();
            if let Some(old) = prev {
                self.env.functions.insert(nname, old);
            } else {
                self.env.functions.remove(&nname);
            }
        }

        self.env.pop_scope();
        self.narrowed_orig_stack.pop();

        // Infer return type if omitted (`Unknown`) or verify explicit return annotation
        let mut final_sig = sig;
        if final_sig.return_type == PysType::Unknown {
            let inferred = if self.current_fn_return_types.is_empty() {
                PysType::NoneType
            } else {
                PysType::union(
                    self.current_fn_return_types
                        .iter()
                        .map(|(ty, _)| ty.clone())
                        .collect(),
                )
            };
            final_sig.return_type = if f.is_async {
                PysType::Awaitable(Box::new(inferred))
            } else {
                inferred
            };
            self.env
                .functions
                .insert(fn_name.clone(), final_sig.clone());
        } else if self.strict_mode {
            let expected_ret = if f.is_async {
                match &final_sig.return_type {
                    PysType::Awaitable(inner) => (**inner).clone(),
                    other => other.clone(),
                }
            } else {
                final_sig.return_type.clone()
            };
            let is_gen =
                matches!(expected_ret, PysType::AsyncIterable(_)) || body_contains_yield(&f.body);
            for (rt, ret_offset) in &self.current_fn_return_types {
                if is_gen && *rt == PysType::NoneType {
                    continue;
                }
                if let Err(msg) = self.check_assignable_reason(rt, &expected_ret) {
                    let pos = self.sm.byte_to_pos(self.source, *ret_offset);
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        format!("Return type mismatch in '{}': {}", fn_name, msg),
                        Some(format!(
                            "Update return annotation to '{}' or return a '{}' value",
                            rt, expected_ret
                        )),
                    ));
                }
            }
            // Definite-return verification: non-None/non-Any functions must return on every path
            if !is_gen
                && !matches!(
                    expected_ret,
                    PysType::NoneType | PysType::Any | PysType::Unknown | PysType::Never
                )
                && !is_stub_body(&f.body)
                && !stmts_always_return(
                    &f.body,
                    &self.exhaustive_match_starts,
                    &self.noreturn_stmt_starts,
                )
            {
                let pos = self
                    .sm
                    .byte_to_pos(self.source, usize::from(f.range().start()));
                self.diags.push(Diagnostic::error(
                    pos.line,
                    pos.column,
                    ErrorCode::E001,
                    format!(
                        "Function '{}' with return type '{}' may exit without returning a value",
                        fn_name, expected_ret
                    ),
                    Some(
                        "Add a return statement on every branch or widen return type with `| None`"
                            .to_string(),
                    ),
                ));
            }
        }

        let start_byte = usize::from(f.range().start());
        let end_byte = usize::from(f.range().end());
        let p1 = self.sm.byte_to_pos(self.source, start_byte);
        let p2 = self.sm.byte_to_pos(self.source, end_byte);

        let hf = HirFunction {
            name: fn_name,
            sig: final_sig,
            start_byte,
            end_byte,
            start_line: p1.line,
            end_line: p2.line,
            decorators,
            docstring,
            is_pure_contract,
            allowed_effects,
            is_fast_math,
            has_loop: self.current_fn_has_loop,
            has_par_range: self.current_fn_has_par_range,
            callees: std::mem::replace(&mut self.current_fn_callees, prev_callees),
            internal_entry_trust: CallTrust::VerifiedInternal,
            boundary_guarded_params,
        };

        self.current_fn_name = prev_fn;
        self.current_fn_has_loop = prev_loop;
        self.current_fn_has_par_range = prev_par;
        self.current_fn_return_types = prev_rets;
        self.current_fn_expected_ret = prev_exp_ret;
        hf
    }

    fn register_nested_fn_sig_only(&mut self, f: &ast::StmtFunctionDef) -> Option<FunctionSig> {
        let fn_name = f.name.to_string();
        let prev_fn = self.env.functions.get(&fn_name).cloned();
        self.register_function_sig(f);
        if let Some(ns) = self.env.functions.get(&fn_name).cloned() {
            let callable_ty = PysType::Callable {
                params: ns.params.iter().map(|p| p.ty.clone()).collect(),
                ret: Box::new(ns.return_type.clone()),
                min_params: if ns.is_variadic {
                    None
                } else {
                    Some(
                        ns.params
                            .iter()
                            .filter(|p| !p.has_default && !p.is_kwonly)
                            .count(),
                    )
                },
            };
            self.env.define(
                fn_name,
                VarBinding {
                    ty: callable_ty,
                    is_explicit_annotation: false,
                    is_final: false,
                },
            );
        }
        prev_fn
    }

    fn check_nested_fn_body(&mut self, f: &ast::StmtFunctionDef) {
        let prev_name = self.current_fn_name.clone();
        let prev_callees = std::mem::take(&mut self.current_fn_callees);
        let prev_loop = self.current_fn_has_loop;
        let prev_par = self.current_fn_has_par_range;
        let prev_rets = std::mem::take(&mut self.current_fn_return_types);
        let prev_exp = self.current_fn_expected_ret.clone();
        let _ = self.check_function(f);
        self.current_fn_name = prev_name;
        self.current_fn_callees = prev_callees;
        self.current_fn_has_loop = prev_loop;
        self.current_fn_has_par_range = prev_par;
        self.current_fn_return_types = prev_rets;
        self.current_fn_expected_ret = prev_exp;
    }

    fn check_stmt(&mut self, stmt: &Stmt, is_top_level: bool) {
        match stmt {
            Stmt::AnnAssign(aa) => {
                if is_type_alias_annotation(&aa.annotation) {
                    if let (Expr::Name(n), Some(val)) = (aa.target.as_ref(), &aa.value) {
                        let resolved = self.resolve_type_expr(val);
                        self.env.type_aliases.insert(n.id.to_string(), resolved);
                        self.env.define(
                            n.id.to_string(),
                            VarBinding {
                                ty: PysType::Any,
                                is_explicit_annotation: true,
                                is_final: true,
                            },
                        );
                    }
                    return;
                }
                let is_bare_final =
                    matches!(aa.annotation.as_ref(), Expr::Name(n) if n.id.as_str() == "Final");
                let is_final_ann = is_final_type_expr(&aa.annotation);
                if self.strict_mode {
                    let bad_qual = match aa.annotation.as_ref() {
                        Expr::Name(n)
                            if matches!(
                                n.id.as_str(),
                                "ClassVar" | "Required" | "NotRequired" | "ReadOnly"
                            ) =>
                        {
                            Some(n.id.as_str())
                        }
                        Expr::Subscript(sub) => match sub.value.as_ref() {
                            Expr::Name(n)
                                if matches!(
                                    n.id.as_str(),
                                    "ClassVar" | "Required" | "NotRequired" | "ReadOnly"
                                ) =>
                            {
                                Some(n.id.as_str())
                            }
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(q) = bad_qual {
                        let pos = self
                            .sm
                            .byte_to_pos(self.source, usize::from(aa.annotation.range().start()));
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E001,
                            format!("{q} is not allowed in this variable annotation"),
                            None,
                        ));
                    }
                }
                let declared = if is_bare_final {
                    if let Some(val) = &aa.value {
                        self.infer_expr(val, None)
                    } else {
                        PysType::Any
                    }
                } else {
                    let dec = self.resolve_type_expr(&aa.annotation);
                    if let Some(val) = &aa.value {
                        let val_ty = self.infer_expr(val, Some(&dec));
                        if self.strict_mode {
                            self.validate_assignment_value(
                                val,
                                &val_ty,
                                &dec,
                                usize::from(val.range().start()),
                            );
                        }
                    }
                    dec
                };
                if let Expr::Name(n) = aa.target.as_ref() {
                    let name = n.id.to_string();
                    if self.strict_mode {
                        if let Some(existing) = self.env.lookup_current_scope(&name) {
                            if existing.is_final {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(n.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E002,
                                    format!("Cannot reassign Final variable '{}'", name),
                                    Some(
                                        "Remove `Final` annotation or declare a new variable"
                                            .to_string(),
                                    ),
                                ));
                            }
                        }
                    }
                    if is_top_level {
                        self.top_level_vars.insert(name.clone(), declared.clone());
                    }
                    self.env.define(
                        name,
                        VarBinding {
                            ty: declared,
                            is_explicit_annotation: true,
                            is_final: is_final_ann,
                        },
                    );
                }
            }
            Stmt::Assign(a) => {
                // Recognize `T = TypeVar("T")` and `Id = NewType("Id", int)` declarations
                if let Expr::Call(call) = a.value.as_ref() {
                    if a.targets.len() == 1 {
                        if let Expr::Name(lhs_name) = &a.targets[0] {
                            let helper_name = match call.func.as_ref() {
                                Expr::Name(n) => Some(n.id.as_str()),
                                Expr::Attribute(at) => Some(at.attr.as_str()),
                                _ => None,
                            };
                            if matches!(helper_name, Some("TypeVar" | "ParamSpec" | "TypeVarTuple"))
                            {
                                let tv = if helper_name == Some("ParamSpec") {
                                    PysType::ParamSpec(lhs_name.id.to_string())
                                } else {
                                    PysType::TypeVar(lhs_name.id.to_string())
                                };
                                self.env
                                    .type_aliases
                                    .insert(lhs_name.id.to_string(), tv.clone());
                                self.env.define(
                                    lhs_name.id.to_string(),
                                    VarBinding {
                                        ty: tv,
                                        is_explicit_annotation: true,
                                        is_final: true,
                                    },
                                );
                                return;
                            }
                            if helper_name == Some("NewType") && call.arguments.args.len() == 2 {
                                return;
                            }
                        }
                    }
                }
                let expected_ty = if a.targets.len() == 1 {
                    if let Expr::Name(n) = &a.targets[0] {
                        self.narrowed_orig_stack
                            .iter()
                            .rev()
                            .find_map(|m| m.get(n.id.as_str()))
                            .cloned()
                    } else {
                        None
                    }
                } else {
                    None
                };
                let val_ty = self.infer_expr(&a.value, expected_ty.as_ref());
                for target in &a.targets {
                    self.bind_assign_target(
                        target,
                        &val_ty,
                        is_top_level,
                        usize::from(a.value.range().start()),
                    );
                }
            }
            Stmt::AugAssign(aa) => {
                let rhs_ty = self.infer_expr(&aa.value, None);
                let lhs_ty = self.infer_expr(&aa.target, None);
                if self.strict_mode {
                    if let Expr::Name(n) = aa.target.as_ref() {
                        if let Some(existing) = self.env.lookup(n.id.as_str()) {
                            if existing.is_final {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(aa.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E002,
                                    format!("Cannot reassign Final variable '{}'", n.id),
                                    Some(
                                        "Remove `Final` annotation or use a mutable variable"
                                            .to_string(),
                                    ),
                                ));
                            }
                        }
                    }
                    let res =
                        self.check_binop(&lhs_ty, aa.op, &rhs_ty, usize::from(aa.range().start()));
                    if !res.is_assignable_to(&lhs_ty)
                        && !matches!(lhs_ty, PysType::Any | PysType::Unknown)
                    {
                        let widened_num = if let Expr::Name(n) = aa.target.as_ref() {
                            if let Some(existing) = self.env.lookup(n.id.as_str()) {
                                let can_widen = !existing.is_explicit_annotation
                                    && !existing.is_final
                                    && ((existing.ty == PysType::Int && res == PysType::Float)
                                        || (existing.ty == PysType::Bool && res == PysType::Int));
                                if can_widen {
                                    let target_ty = res.clone();
                                    self.env.update_existing_var(n.id.as_str(), target_ty)
                                } else {
                                    false
                                }
                            } else {
                                false
                            }
                        } else {
                            false
                        };
                        if !widened_num {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(aa.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E002,
                                format!("Incompatible augmented assignment: cannot assign '{}' back to '{}'", res, lhs_ty),
                                None,
                            ));
                        }
                    }
                }
            }
            Stmt::Return(r) => {
                let exp = self.current_fn_expected_ret.clone();
                let rt = match &r.value {
                    Some(v) => self.infer_expr(v, exp.as_ref()),
                    None => PysType::NoneType,
                };
                self.current_fn_return_types
                    .push((rt, usize::from(r.range().start())));
            }
            Stmt::Expr(e) => {
                let ty = self.infer_expr(&e.value, None);
                if ty == PysType::Never {
                    self.noreturn_stmt_starts
                        .insert(u32::from(stmt.range().start()));
                }
            }
            Stmt::If(if_stmt) => {
                if let Some(tc_val) = is_type_checking_expr(&if_stmt.test) {
                    if tc_val {
                        for s in &if_stmt.body {
                            self.check_stmt(s, is_top_level);
                        }
                    } else if let Some(else_clause) =
                        if_stmt.elif_else_clauses.iter().find(|c| c.test.is_none())
                    {
                        for s in &else_clause.body {
                            self.check_stmt(s, is_top_level);
                        }
                    }
                    return;
                }
                self.infer_expr(&if_stmt.test, None);
                let facts = extract_narrowing(&if_stmt.test, &self.env);
                let mut hoisted: std::collections::HashMap<String, VarBinding> =
                    std::collections::HashMap::new();

                self.env.push_scope();
                let mut branch_narrowed: std::collections::HashSet<String> =
                    std::collections::HashSet::new();
                let mut orig_map: BTreeMap<String, PysType> = BTreeMap::new();
                for (var, narrowed_ty) in &facts.when_true {
                    if let Some(outer_b) = self.env.lookup(var) {
                        orig_map.insert(var.clone(), outer_b.ty.clone());
                    }
                    branch_narrowed.insert(var.clone());
                    self.env.define(
                        var.clone(),
                        VarBinding {
                            ty: narrowed_ty.clone(),
                            is_explicit_annotation: false,
                            is_final: false,
                        },
                    );
                }
                self.narrowed_orig_stack.push(orig_map);
                let mut deferred_fns: Vec<(&ast::StmtFunctionDef, Option<FunctionSig>)> =
                    Vec::new();
                for s in &if_stmt.body {
                    if let Stmt::FunctionDef(f) = s {
                        let prev = self.register_nested_fn_sig_only(f);
                        deferred_fns.push((f, prev));
                    } else {
                        self.check_stmt(s, false);
                    }
                }
                for (f, prev) in deferred_fns {
                    self.check_nested_fn_body(f);
                    let fn_name = f.name.to_string();
                    if let Some(old) = prev {
                        self.env.functions.insert(fn_name, old);
                    } else {
                        self.env.functions.remove(&fn_name);
                    }
                }
                let orig_map = self.narrowed_orig_stack.pop().unwrap_or_default();
                let popped = self.env.pop_scope_returning();
                let mut reassigned_non_none: Vec<(String, PysType)> = Vec::new();
                for (k, b) in popped {
                    let is_none_narrow = facts
                        .when_true
                        .iter()
                        .any(|(v, t)| v == &k && *t == PysType::NoneType)
                        || facts.when_false.iter().any(|(v, _)| v == &k);
                    if branch_narrowed.contains(&k) {
                        if if_stmt.elif_else_clauses.is_empty() {
                            if let Some((_, target_ty)) =
                                facts.when_false.iter().find(|(v, _)| v == &k)
                            {
                                if self.env.is_assignable(&b.ty, target_ty) {
                                    reassigned_non_none.push((k, target_ty.clone()));
                                    continue;
                                }
                            }
                            if is_none_narrow && b.ty != PysType::NoneType && !b.ty.is_optional() {
                                if let Some(orig_ty) = orig_map.get(&k) {
                                    reassigned_non_none.push((
                                        k,
                                        PysType::union(vec![orig_ty.strip_none(), b.ty]),
                                    ));
                                }
                            }
                        }
                        continue;
                    }
                    if self.env.lookup(&k).is_some() {
                        if if_stmt.elif_else_clauses.is_empty() {
                            if let Some((_, target_ty)) =
                                facts.when_false.iter().find(|(v, _)| v == &k)
                            {
                                if self.env.is_assignable(&b.ty, target_ty) {
                                    reassigned_non_none.push((k, target_ty.clone()));
                                    continue;
                                }
                            }
                            if is_none_narrow && b.ty != PysType::NoneType && !b.ty.is_optional() {
                                let orig_ty = self
                                    .env
                                    .lookup(&k)
                                    .map(|ob| ob.ty.clone())
                                    .unwrap_or(PysType::Any);
                                reassigned_non_none
                                    .push((k, PysType::union(vec![orig_ty.strip_none(), b.ty])));
                            }
                        }
                        continue;
                    }
                    hoisted
                        .entry(k)
                        .and_modify(|prev| {
                            prev.ty = PysType::union(vec![prev.ty.clone(), b.ty.clone()]);
                            prev.is_explicit_annotation =
                                prev.is_explicit_annotation && b.is_explicit_annotation;
                            prev.is_final = false;
                        })
                        .or_insert(b);
                }

                // Early-return narrowing: `if x is None: return ...` / `if not isinstance(x, T): return`
                let body_always_returns = stmts_always_return(
                    &if_stmt.body,
                    &self.exhaustive_match_starts,
                    &self.noreturn_stmt_starts,
                );
                if body_always_returns && if_stmt.elif_else_clauses.is_empty() {
                    for (var, narrowed_ty) in &facts.when_false {
                        if let Some(outer_b) = self.env.lookup(var) {
                            let orig_ty = outer_b.ty.clone();
                            if let Some(top) = self.narrowed_orig_stack.last_mut() {
                                top.entry(var.clone()).or_insert(orig_ty);
                            }
                        }
                        self.env.define(
                            var.clone(),
                            VarBinding {
                                ty: narrowed_ty.clone(),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                } else if !body_always_returns && if_stmt.elif_else_clauses.is_empty() {
                    for (var, new_ty) in &reassigned_non_none {
                        if let Some(outer_b) = self.env.lookup(var) {
                            let orig_ty = outer_b.ty.clone();
                            if let Some(top) = self.narrowed_orig_stack.last_mut() {
                                top.entry(var.clone()).or_insert(orig_ty);
                            }
                        }
                        self.env.define(
                            var.clone(),
                            VarBinding {
                                ty: new_ty.clone(),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                }

                let mut prev_neg = facts.when_false;
                for clause in &if_stmt.elif_else_clauses {
                    self.env.push_scope();
                    let mut clause_narrowed: std::collections::HashSet<String> =
                        std::collections::HashSet::new();
                    let mut clause_orig: BTreeMap<String, PysType> = BTreeMap::new();
                    for (var, narrowed_ty) in &prev_neg {
                        if let Some(outer_b) = self.env.lookup(var) {
                            clause_orig.entry(var.clone()).or_insert(outer_b.ty.clone());
                        }
                        clause_narrowed.insert(var.clone());
                        self.env.define(
                            var.clone(),
                            VarBinding {
                                ty: narrowed_ty.clone(),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                    let clause_facts = if let Some(t) = &clause.test {
                        self.infer_expr(t, None);
                        Some(extract_narrowing(t, &self.env))
                    } else {
                        None
                    };
                    if let Some(cf) = &clause_facts {
                        for (var, narrowed_ty) in &cf.when_true {
                            if let Some(outer_b) = self.env.lookup(var) {
                                clause_orig.entry(var.clone()).or_insert(outer_b.ty.clone());
                            }
                            clause_narrowed.insert(var.clone());
                            self.env.define(
                                var.clone(),
                                VarBinding {
                                    ty: narrowed_ty.clone(),
                                    is_explicit_annotation: false,
                                    is_final: false,
                                },
                            );
                        }
                    }
                    self.narrowed_orig_stack.push(clause_orig);
                    for s in &clause.body {
                        self.check_stmt(s, false);
                    }
                    self.narrowed_orig_stack.pop();
                    let popped = self.env.pop_scope_returning();
                    for (k, b) in popped {
                        if clause_narrowed.contains(&k) || self.env.lookup(&k).is_some() {
                            continue;
                        }
                        hoisted
                            .entry(k)
                            .and_modify(|prev| {
                                prev.ty = PysType::union(vec![prev.ty.clone(), b.ty.clone()]);
                                prev.is_explicit_annotation =
                                    prev.is_explicit_annotation && b.is_explicit_annotation;
                                prev.is_final = false;
                            })
                            .or_insert(b);
                    }
                    if let Some(cf) = clause_facts {
                        prev_neg.extend(cf.when_false);
                    }
                }

                // Python function scoping: variables newly bound inside if/elif/else remain visible afterwards
                for (k, b) in hoisted {
                    self.env.define(k, b);
                }
            }
            Stmt::For(f) => {
                self.current_fn_has_loop = true;
                if let Expr::Call(c) = f.iter.as_ref() {
                    if matches!(c.func.as_ref(), Expr::Name(n) if n.id.as_str() == "par_range") {
                        self.current_fn_has_par_range = true;
                    }
                }
                let iter_ty = self.infer_expr(&f.iter, None);
                let elem_ty = if f.is_async {
                    match &iter_ty {
                        PysType::AsyncIterable(t) => (**t).clone(),
                        PysType::Class(cname) => self
                            .env
                            .lookup_class_method(cname, "__aiter__")
                            .map(|m| match &m.return_type {
                                PysType::AsyncIterable(t) => (**t).clone(),
                                other => other.clone(),
                            })
                            .unwrap_or(PysType::Any),
                        _ => PysType::Any,
                    }
                } else {
                    match iter_ty {
                        PysType::List(t) | PysType::Sequence(t) | PysType::Set(t) => *t,
                        PysType::I64Array => PysType::Int,
                        PysType::F64Array => PysType::Float,
                        PysType::Str => PysType::Str,
                        PysType::Dict(k, _) => *k,
                        _ => PysType::Any,
                    }
                };
                self.bind_loop_target(&f.target, &elem_ty);
                for s in &f.body {
                    self.check_stmt(s, false);
                }
                for s in &f.orelse {
                    self.check_stmt(s, false);
                }
            }
            Stmt::While(w) => {
                self.current_fn_has_loop = true;
                self.infer_expr(&w.test, None);
                for s in &w.body {
                    self.check_stmt(s, false);
                }
                for s in &w.orelse {
                    self.check_stmt(s, false);
                }
            }
            Stmt::With(w) => {
                for item in &w.items {
                    let ctx_ty = self.infer_expr(&item.context_expr, None);
                    let enter_ty = match &ctx_ty {
                        PysType::Class(cname) if w.is_async => self
                            .env
                            .lookup_class_method(cname, "__aenter__")
                            .map(|m| match &m.return_type {
                                PysType::Awaitable(inner) => (**inner).clone(),
                                other => other.clone(),
                            })
                            .filter(|rt| !matches!(rt, PysType::Unknown | PysType::Any))
                            .unwrap_or_else(|| ctx_ty.clone()),
                        PysType::Class(cname) => self
                            .env
                            .lookup_class_method(cname, "__enter__")
                            .map(|m| m.return_type.clone())
                            .filter(|rt| !matches!(rt, PysType::Unknown | PysType::Any))
                            .unwrap_or_else(|| ctx_ty.clone()),
                        _ => ctx_ty,
                    };
                    if let Some(opt) = &item.optional_vars {
                        self.bind_loop_target(opt, &enter_ty);
                    }
                }
                let mut deferred_fns: Vec<(&ast::StmtFunctionDef, Option<FunctionSig>)> =
                    Vec::new();
                for s in &w.body {
                    if let Stmt::FunctionDef(nf) = s {
                        let prev = self.register_nested_fn_sig_only(nf);
                        deferred_fns.push((nf, prev));
                    } else {
                        self.check_stmt(s, false);
                    }
                }
                for (nf, prev) in deferred_fns {
                    self.check_nested_fn_body(nf);
                    let nname = nf.name.to_string();
                    if let Some(old) = prev {
                        self.env.functions.insert(nname, old);
                    } else {
                        self.env.functions.remove(&nname);
                    }
                }
            }
            Stmt::Try(t) => {
                for s in &t.body {
                    self.check_stmt(s, false);
                }
                let mut hoisted: std::collections::HashMap<String, VarBinding> =
                    std::collections::HashMap::new();
                for h in &t.handlers {
                    let ast::ExceptHandler::ExceptHandler(eh) = h;
                    self.env.push_scope();
                    let exc_var = eh.name.as_ref().map(|n| n.to_string());
                    if let Some(name) = &eh.name {
                        let exc_ty = match eh.type_.as_deref() {
                            Some(Expr::Tuple(tup)) => {
                                let tys: Vec<PysType> =
                                    tup.elts.iter().map(|e| self.resolve_type_expr(e)).collect();
                                PysType::union(tys)
                            }
                            Some(single) => self.resolve_type_expr(single),
                            None => PysType::Class("Exception".to_string()),
                        };
                        self.env.define(
                            name.to_string(),
                            VarBinding {
                                ty: exc_ty,
                                is_explicit_annotation: eh.type_.is_some(),
                                is_final: false,
                            },
                        );
                    }
                    for s in &eh.body {
                        self.check_stmt(s, false);
                    }
                    let popped = self.env.pop_scope_returning();
                    for (k, b) in popped {
                        if exc_var.as_deref() == Some(k.as_str()) || self.env.lookup(&k).is_some() {
                            continue;
                        }
                        hoisted
                            .entry(k)
                            .and_modify(|prev| {
                                prev.ty = PysType::union(vec![prev.ty.clone(), b.ty.clone()]);
                                prev.is_explicit_annotation =
                                    prev.is_explicit_annotation && b.is_explicit_annotation;
                                prev.is_final = false;
                            })
                            .or_insert(b);
                    }
                }
                for (k, b) in hoisted {
                    self.env.define(k, b);
                }
                for s in &t.orelse {
                    self.check_stmt(s, false);
                }
                for s in &t.finalbody {
                    self.check_stmt(s, false);
                }
            }
            Stmt::Match(m) => {
                let subj_ty = self.infer_expr(&m.subject, None);
                let subj_var = match m.subject.as_ref() {
                    Expr::Name(n) => Some(n.id.to_string()),
                    _ => None,
                };
                if check_match_exhaustiveness(
                    m,
                    &subj_ty,
                    &self.env,
                    self.strict_mode,
                    self.source,
                    &self.sm,
                    &mut self.diags,
                ) {
                    self.exhaustive_match_starts
                        .insert(u32::from(m.range().start()));
                }
                for case in &m.cases {
                    self.env.push_scope();
                    let mut bindings = Vec::new();
                    collect_pattern_bindings(&case.pattern, &subj_ty, &self.env, &mut bindings);
                    for (name, ty) in bindings {
                        self.env.define(
                            name,
                            VarBinding {
                                ty,
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                    if let Some(sv) = &subj_var {
                        let narrowed =
                            narrow_subject_for_pattern(&case.pattern, &subj_ty, &self.env);
                        if narrowed != subj_ty {
                            self.env.define(
                                sv.clone(),
                                VarBinding {
                                    ty: narrowed,
                                    is_explicit_annotation: false,
                                    is_final: false,
                                },
                            );
                        }
                    }
                    if let Some(guard) = &case.guard {
                        self.infer_expr(guard, None);
                        let gfacts = extract_narrowing(guard, &self.env);
                        for (v, t) in gfacts.when_true {
                            self.env.define(
                                v,
                                VarBinding {
                                    ty: t,
                                    is_explicit_annotation: false,
                                    is_final: false,
                                },
                            );
                        }
                    }
                    for s in &case.body {
                        self.check_stmt(s, false);
                    }
                    self.env.pop_scope();
                }
            }
            Stmt::Assert(a) => {
                self.infer_expr(&a.test, None);
                if let Some(msg) = &a.msg {
                    self.infer_expr(msg, None);
                }
                let facts = extract_narrowing(&a.test, &self.env);
                for (var, narrowed_ty) in facts.when_true {
                    self.env.define(
                        var,
                        VarBinding {
                            ty: narrowed_ty,
                            is_explicit_annotation: false,
                            is_final: false,
                        },
                    );
                }
            }
            Stmt::Raise(r) => {
                if let Some(exc) = &r.exc {
                    self.infer_expr(exc, None);
                }
            }
            Stmt::Delete(del) => {
                for target in &del.targets {
                    if let Expr::Subscript(s) = target {
                        let obj_ty = self.infer_expr(&s.value, None);
                        if self.strict_mode {
                            if let (PysType::Object(shape), Expr::StringLiteral(sl)) =
                                (&obj_ty, s.slice.as_ref())
                            {
                                let key = sl.value.to_str();
                                if let Some(f) = shape.get_field(key) {
                                    if f.is_readonly {
                                        let pos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(s.range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            pos.line,
                                            pos.column,
                                            ErrorCode::E002,
                                            format!("Cannot delete ReadOnly TypedDict key '{key}' on '{}'", shape.name),
                                            None,
                                        ));
                                    } else if !f.has_default {
                                        let pos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(s.range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            pos.line,
                                            pos.column,
                                            ErrorCode::E002,
                                            format!("Cannot delete required TypedDict key '{key}' on '{}'", shape.name),
                                            None,
                                        ));
                                    }
                                }
                            }
                        }
                    } else {
                        self.infer_expr(target, None);
                    }
                }
            }
            Stmt::FunctionDef(f) => {
                let prev = self.register_nested_fn_sig_only(f);
                self.check_nested_fn_body(f);
                let fn_name = f.name.to_string();
                if let Some(old) = prev {
                    self.env.functions.insert(fn_name, old);
                } else {
                    self.env.functions.remove(&fn_name);
                }
            }
            Stmt::ClassDef(cls) => {
                self.register_class_or_interface(cls);
                self.env.define(
                    cls.name.to_string(),
                    VarBinding {
                        ty: PysType::Class(cls.name.to_string()),
                        is_explicit_annotation: false,
                        is_final: false,
                    },
                );
            }
            _ => {}
        }
    }

    fn bind_loop_target(&mut self, target: &Expr, elem_ty: &PysType) {
        match target {
            Expr::Name(n) => {
                self.env.define(
                    n.id.to_string(),
                    VarBinding {
                        ty: elem_ty.clone(),
                        is_explicit_annotation: false,
                        is_final: false,
                    },
                );
            }
            Expr::Tuple(t) => {
                let elem_fallback = match elem_ty {
                    PysType::List(t)
                    | PysType::Sequence(t)
                    | PysType::Set(t)
                    | PysType::VarTuple(t) => (**t).clone(),
                    PysType::Tuple(ts) => PysType::union(ts.clone()),
                    _ => PysType::Any,
                };
                for (i, elt) in t.elts.iter().enumerate() {
                    if let Expr::Starred(st) = elt {
                        self.bind_loop_target(
                            &st.value,
                            &PysType::List(Box::new(elem_fallback.clone())),
                        );
                    } else {
                        let sub_ty = match elem_ty {
                            PysType::Tuple(ts) => {
                                ts.get(i).cloned().unwrap_or_else(|| elem_fallback.clone())
                            }
                            _ => elem_fallback.clone(),
                        };
                        self.bind_loop_target(elt, &sub_ty);
                    }
                }
            }
            _ => {}
        }
    }

    fn bind_assign_target(
        &mut self,
        target: &Expr,
        val_ty: &PysType,
        is_top_level: bool,
        val_byte: usize,
    ) {
        match target {
            Expr::Name(n) => {
                let name = n.id.to_string();
                if let Some(existing) = self.env.lookup_current_scope(&name).cloned() {
                    let narrowed_orig = self
                        .narrowed_orig_stack
                        .iter()
                        .rev()
                        .find_map(|m| m.get(&name))
                        .cloned();
                    if let Some(orig_ty) = narrowed_orig {
                        if self.env.is_assignable(val_ty, &orig_ty) {
                            self.env.define(
                                name,
                                VarBinding {
                                    ty: val_ty.clone(),
                                    is_explicit_annotation: false,
                                    is_final: false,
                                },
                            );
                            return;
                        }
                    }
                    if existing.ty == PysType::NoneType
                        && !existing.is_explicit_annotation
                        && !existing.is_final
                        && *val_ty != PysType::NoneType
                    {
                        if let Some(top) = self.narrowed_orig_stack.last_mut() {
                            top.entry(name.clone())
                                .or_insert_with(|| PysType::optional(val_ty.clone()));
                        }
                        if is_top_level {
                            self.top_level_vars
                                .insert(name.clone(), PysType::optional(val_ty.clone()));
                        }
                        self.env.define(
                            name,
                            VarBinding {
                                ty: val_ty.clone(),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                        return;
                    }
                    if existing.ty == PysType::Any && !existing.is_explicit_annotation {
                        if is_top_level {
                            self.top_level_vars.insert(name.clone(), val_ty.clone());
                        }
                        self.env.define(
                            name,
                            VarBinding {
                                ty: val_ty.clone(),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    } else if self.strict_mode && existing.is_final {
                        let pos = self.sm.byte_to_pos(self.source, val_byte);
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E002,
                            format!("Cannot reassign Final variable '{}'", name),
                            Some("Remove `Final` annotation or declare a new variable".to_string()),
                        ));
                    } else if self.strict_mode && !self.env.is_assignable(val_ty, &existing.ty) {
                        let pos = self.sm.byte_to_pos(self.source, val_byte);
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E002,
                            format!(
                                "Incompatible reassignment to '{}': expected '{}', got '{}'",
                                name, existing.ty, val_ty
                            ),
                            Some(format!(
                                "Annotate '{}: {} | {}' on declaration or keep value type '{}'",
                                name, existing.ty, val_ty, existing.ty
                            )),
                        ));
                    } else if !matches!(val_ty, PysType::Any | PysType::Unknown)
                        && *val_ty != existing.ty
                        && !self.env.is_assignable(&existing.ty, val_ty)
                    {
                        // Standard assignment narrowing: keep wider type in `narrowed_orig_stack`
                        // so subsequent valid reassignments to the declared type remain accepted.
                        if let Some(top) = self.narrowed_orig_stack.last_mut() {
                            top.entry(name.clone()).or_insert(existing.ty.clone());
                        }
                        self.env.define(
                            name,
                            VarBinding {
                                ty: val_ty.clone(),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                } else {
                    if is_top_level {
                        self.top_level_vars.insert(name.clone(), val_ty.clone());
                    }
                    self.env.define(
                        name,
                        VarBinding {
                            ty: val_ty.clone(),
                            is_explicit_annotation: false,
                            is_final: false,
                        },
                    );
                }
            }
            Expr::Tuple(t) => {
                let elem_fallback = match val_ty {
                    PysType::List(t)
                    | PysType::Sequence(t)
                    | PysType::Set(t)
                    | PysType::VarTuple(t) => (**t).clone(),
                    PysType::Tuple(ts) => PysType::union(ts.clone()),
                    _ => PysType::Any,
                };
                for (i, elt) in t.elts.iter().enumerate() {
                    if let Expr::Starred(st) = elt {
                        self.bind_assign_target(
                            &st.value,
                            &PysType::List(Box::new(elem_fallback.clone())),
                            is_top_level,
                            val_byte,
                        );
                    } else {
                        let sub_ty = match val_ty {
                            PysType::Tuple(ts) => {
                                ts.get(i).cloned().unwrap_or_else(|| elem_fallback.clone())
                            }
                            _ => elem_fallback.clone(),
                        };
                        self.bind_assign_target(elt, &sub_ty, is_top_level, val_byte);
                    }
                }
            }
            Expr::Attribute(a) => {
                if self.strict_mode {
                    let obj_ty = self.infer_expr(&a.value, None);
                    let attr_name = a.attr.as_str();
                    if let PysType::Class(ref cname) | PysType::GenericClass(ref cname, _) = obj_ty
                    {
                        let is_frozen_dc = self.env.is_frozen_dataclass(cname);
                        let is_nt = self.env.named_tuples.contains_key(cname);
                        let is_cls_var = self.env.has_class_var(cname, attr_name);
                        let is_final_attr = self.env.has_final_attr(cname, attr_name);
                        let is_class_obj =
                            matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() == cname);
                        if is_frozen_dc && self.current_fn_name != "__init__" {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(a.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E002,
                                format!("Cannot assign to field '{attr_name}' of frozen dataclass '{cname}'"),
                                None,
                            ));
                        } else if is_nt {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(a.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E002,
                                format!("Cannot assign to attribute '{attr_name}' of immutable NamedTuple '{cname}'"),
                                None,
                            ));
                        } else if is_cls_var && !is_class_obj {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(a.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E002,
                                format!("Cannot assign to ClassVar '{attr_name}' through instance of '{cname}'"),
                                None,
                            ));
                        } else if is_final_attr && self.current_fn_name != "__init__" {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(a.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E002,
                                format!(
                                    "Cannot reassign Final attribute '{attr_name}' of '{cname}'"
                                ),
                                None,
                            ));
                        }
                    }
                }
                if let Expr::Name(vn) = a.value.as_ref() {
                    if vn.id.as_str() == "self" {
                        let key = format!("self.{}", a.attr.as_str());
                        self.env.define(
                            key,
                            VarBinding {
                                ty: val_ty.clone(),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                }
            }
            Expr::Subscript(s) if self.strict_mode => {
                let obj_ty = self.infer_expr(&s.value, None);
                if let (PysType::Object(shape), Expr::StringLiteral(sl)) =
                    (&obj_ty, s.slice.as_ref())
                {
                    let key = sl.value.to_str();
                    if let Some(f) = shape.get_field(key) {
                        if f.is_readonly {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(s.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E002,
                                format!(
                                    "Cannot mutate ReadOnly TypedDict key '{key}' on '{}'",
                                    shape.name
                                ),
                                None,
                            ));
                        } else if !self.env.is_assignable(val_ty, &f.ty) {
                            let pos = self.sm.byte_to_pos(self.source, val_byte);
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E001,
                                format!(
                                    "Type mismatch for TypedDict key '{key}' on '{}': expected '{}', got '{val_ty}'",
                                    shape.name, f.ty
                                ),
                                None,
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn check_assignable_reason(&self, actual: &PysType, expected: &PysType) -> Result<(), String> {
        if self.env.is_assignable(actual, expected) {
            return Ok(());
        }
        let act_res = self.resolve_imported_type(actual);
        let exp_res = self.resolve_imported_type(expected);
        let actual = &act_res;
        let expected = &exp_res;
        if matches!(actual, PysType::Any | PysType::Unknown | PysType::Never)
            || matches!(expected, PysType::Any | PysType::Unknown)
        {
            return Ok(());
        }
        if let (PysType::Class(cname), PysType::Protocol(proto)) = (actual, expected) {
            return match self.env.missing_protocol_member(cname, proto) {
                None => Ok(()),
                Some(reason) => Err(format!(
                    "class '{}' does not satisfy Protocol '{}': {}",
                    cname, proto.name, reason
                )),
            };
        }
        if let (PysType::Class(sub), PysType::Class(sup)) = (actual, expected) {
            if self.env.is_subclass(sub, sup) {
                return Ok(());
            }
        }
        if let PysType::Union(src_items) = actual {
            if src_items
                .iter()
                .all(|s| self.check_assignable_reason(s, expected).is_ok())
            {
                return Ok(());
            }
        }
        if let PysType::Union(exp_items) = expected {
            if exp_items
                .iter()
                .any(|e| self.check_assignable_reason(actual, e).is_ok())
            {
                return Ok(());
            }
        }
        if self.env.is_assignable(actual, expected) {
            Ok(())
        } else {
            Err(format!("expected '{}', got '{}'", expected, actual))
        }
    }

    fn validate_assignment_value(
        &mut self,
        val_expr: &Expr,
        val_ty: &PysType,
        expected: &PysType,
        byte_offset: usize,
    ) {
        // Detailed structural validation when assigning a dict literal to an ObjectShape
        if let (Expr::Dict(dict_lit), PysType::Object(exp_shape)) = (val_expr, expected) {
            self.validate_dict_literal_against_shape(dict_lit, exp_shape);
            return;
        }
        if let Err(msg) = self.check_assignable_reason(val_ty, expected) {
            let pos = self.sm.byte_to_pos(self.source, byte_offset);
            self.diags.push(Diagnostic::error(
                pos.line,
                pos.column,
                ErrorCode::E001,
                format!("Type mismatch: {msg}"),
                Some(format!(
                    "Convert value to '{}' or update type annotation to '{}'",
                    expected, val_ty
                )),
            ));
        }
    }

    fn validate_dict_literal_against_shape(
        &mut self,
        dict_lit: &ast::ExprDict,
        exp_shape: &ObjectShape,
    ) {
        let mut provided: BTreeMap<String, (&Expr, PysType)> = BTreeMap::new();
        for item in &dict_lit.items {
            if let Some(Expr::StringLiteral(sl)) = &item.key {
                let k = sl.value.to_str().to_string();
                let exp_field_ty = exp_shape.get_field(&k).map(|f| &f.ty);
                let vt = self.infer_expr(&item.value, exp_field_ty);
                provided.insert(k, (&item.value, vt));
            }
        }

        let dict_pos = self
            .sm
            .byte_to_pos(self.source, usize::from(dict_lit.range().start()));

        for field in &exp_shape.fields {
            match provided.get(&field.name) {
                Some((v_expr, v_ty)) => {
                    if !self.env.is_assignable(v_ty, &field.ty) {
                        let vpos = self
                            .sm
                            .byte_to_pos(self.source, usize::from(v_expr.range().start()));
                        self.diags.push(Diagnostic::error(
                            vpos.line,
                            vpos.column,
                            ErrorCode::E004,
                            format!(
                                "Field '{}' of '{}' expects '{}', got '{}'",
                                field.name, exp_shape.name, field.ty, v_ty
                            ),
                            Some(format!(
                                "Provide a '{}' value for key '{}'",
                                field.ty, field.name
                            )),
                        ));
                    }
                }
                None => {
                    if !field.has_default && !field.ty.is_optional() {
                        self.diags.push(Diagnostic::error(
                            dict_pos.line,
                            dict_pos.column,
                            ErrorCode::E004,
                            format!(
                                "Missing required field '{}' (type '{}') for '{}'",
                                field.name, field.ty, exp_shape.name
                            ),
                            Some(format!(
                                "Add \"{}\": <{}> to the object literal",
                                field.name, field.ty
                            )),
                        ));
                    }
                }
            }
        }
        // Check extra keys on TypedDicts (`closed=True` or standard TypedDict without `extra_items`)
        if let Some(meta) = self.env.typed_dict_meta.get(&exp_shape.name) {
            for (k, (v_expr, v_ty)) in &provided {
                if exp_shape.get_field(k).is_none() {
                    let vpos = self
                        .sm
                        .byte_to_pos(self.source, usize::from(v_expr.range().start()));
                    if let Some(extra_ty) = &meta.extra_items {
                        if !self.env.is_assignable(v_ty, extra_ty) {
                            self.diags.push(Diagnostic::error(
                                vpos.line,
                                vpos.column,
                                ErrorCode::E004,
                                format!(
                                    "Extra key '{k}' of TypedDict '{}' expects '{extra_ty}', got '{v_ty}'",
                                    exp_shape.name
                                ),
                                None,
                            ));
                        }
                    } else if meta.closed {
                        self.diags.push(Diagnostic::error(
                            vpos.line,
                            vpos.column,
                            ErrorCode::E004,
                            format!(
                                "Extra key '{k}' is not allowed on closed TypedDict '{}'",
                                exp_shape.name
                            ),
                            None,
                        ));
                    }
                }
            }
        }
    }

    fn infer_expr(&mut self, expr: &Expr, expected: Option<&PysType>) -> PysType {
        let expects_literal = matches!(expected, Some(PysType::Literal(_)))
            || matches!(expected, Some(PysType::Union(ts)) if ts.iter().any(|t| matches!(t, PysType::Literal(_))));
        match expr {
            Expr::NumberLiteral(n) => match &n.value {
                ast::Number::Int(i) => {
                    if expects_literal {
                        if let Some(v) = i.as_i64() {
                            return PysType::Literal(vec![LiteralValue::Int(v)]);
                        }
                    }
                    PysType::Int
                }
                ast::Number::Float(_) => PysType::Float,
                ast::Number::Complex { .. } => PysType::Any,
            },
            Expr::BooleanLiteral(b) => {
                if expects_literal {
                    PysType::Literal(vec![LiteralValue::Bool(b.value)])
                } else {
                    PysType::Bool
                }
            }
            Expr::StringLiteral(s) => {
                if expects_literal {
                    PysType::Literal(vec![LiteralValue::Str(s.value.to_str().to_string())])
                } else {
                    PysType::Str
                }
            }
            Expr::FString(_) => PysType::Str,
            Expr::BytesLiteral(_) => PysType::Bytes,
            Expr::NoneLiteral(_) => PysType::NoneType,
            Expr::Name(n) => {
                if let Some(b) = self.env.lookup(n.id.as_str()) {
                    b.ty.clone()
                } else {
                    if self.strict_mode {
                        let pos = self
                            .sm
                            .byte_to_pos(self.source, usize::from(n.range().start()));
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E005,
                            format!("Undefined symbol '{}'", n.id),
                            Some(format!("Declare '{}' before use or import it", n.id)),
                        ));
                    }
                    PysType::Any
                }
            }
            Expr::List(l) => {
                if l.elts.is_empty() {
                    if let Some(PysType::List(inner)) = expected {
                        PysType::List(inner.clone())
                    } else if let Some(PysType::Sequence(inner)) = expected {
                        PysType::List(inner.clone())
                    } else {
                        PysType::List(Box::new(PysType::Any))
                    }
                } else {
                    let elem_tys: Vec<PysType> = l
                        .elts
                        .iter()
                        .map(|e| match e {
                            Expr::Starred(st) => {
                                let it = self.infer_expr(&st.value, None);
                                self.iter_elem_type(&it)
                            }
                            other => self.infer_expr(other, None),
                        })
                        .collect();
                    PysType::List(Box::new(PysType::union(elem_tys)))
                }
            }
            Expr::Set(s) => {
                if s.elts.is_empty() {
                    if let Some(PysType::Set(inner)) = expected {
                        PysType::Set(inner.clone())
                    } else {
                        PysType::Set(Box::new(PysType::Any))
                    }
                } else {
                    let elem_tys: Vec<PysType> = s
                        .elts
                        .iter()
                        .map(|e| match e {
                            Expr::Starred(st) => {
                                let it = self.infer_expr(&st.value, None);
                                self.iter_elem_type(&it)
                            }
                            other => self.infer_expr(other, None),
                        })
                        .collect();
                    PysType::Set(Box::new(PysType::union(elem_tys)))
                }
            }
            Expr::Tuple(t) => {
                let has_star = t.elts.iter().any(|e| matches!(e, Expr::Starred(_)));
                let exp_tuple: Option<&[PysType]> = expected.and_then(|ex| match ex {
                    PysType::Tuple(ts) if ts.len() == t.elts.len() => Some(ts.as_slice()),
                    PysType::Union(items) => items.iter().find_map(|it| match it {
                        PysType::Tuple(ts) if ts.len() == t.elts.len() => Some(ts.as_slice()),
                        _ => None,
                    }),
                    _ => None,
                });
                let ts: Vec<PysType> = t
                    .elts
                    .iter()
                    .enumerate()
                    .map(|(idx, e)| match e {
                        Expr::Starred(st) => {
                            let it = self.infer_expr(&st.value, None);
                            self.iter_elem_type(&it)
                        }
                        other => self.infer_expr(other, exp_tuple.and_then(|s| s.get(idx))),
                    })
                    .collect();
                if has_star {
                    PysType::VarTuple(Box::new(PysType::union(ts)))
                } else {
                    PysType::Tuple(ts)
                }
            }
            Expr::Dict(d) => {
                if let Some(PysType::Object(exp_shape)) = expected {
                    self.validate_dict_literal_against_shape(d, exp_shape);
                    return PysType::Object(exp_shape.clone());
                }
                if d.items.is_empty() {
                    if let Some(PysType::Dict(ek, ev)) = expected {
                        return PysType::Dict(ek.clone(), ev.clone());
                    }
                    return PysType::Dict(Box::new(PysType::Any), Box::new(PysType::Any));
                }
                let mut fields = Vec::new();
                let mut all_str_keys = !d.items.is_empty();
                let mut k_tys = Vec::new();
                let mut v_tys = Vec::new();
                for item in &d.items {
                    let vt = self.infer_expr(&item.value, None);
                    if let Some(k) = &item.key {
                        v_tys.push(vt.clone());
                        let kt = self.infer_expr(k, None);
                        k_tys.push(kt);
                        if let Expr::StringLiteral(sl) = k {
                            fields.push(FieldSig {
                                name: sl.value.to_str().to_string(),
                                ty: vt,
                                has_default: false,
                                is_readonly: false,
                                is_required: false,
                                doc: None,
                            });
                        } else {
                            all_str_keys = false;
                        }
                    } else {
                        // Dict unpacking `{**other}`
                        all_str_keys = false;
                        match vt {
                            PysType::Dict(dk, dv) => {
                                k_tys.push(*dk);
                                v_tys.push(*dv);
                            }
                            PysType::Object(sh) => {
                                k_tys.push(PysType::Str);
                                for f in sh.fields {
                                    v_tys.push(f.ty);
                                }
                            }
                            _ => {
                                k_tys.push(PysType::Any);
                                v_tys.push(PysType::Any);
                            }
                        }
                    }
                }
                if all_str_keys {
                    PysType::Object(ObjectShape {
                        name: "<dict-literal>".to_string(),
                        is_inline: true,
                        fields,
                    })
                } else {
                    PysType::Dict(
                        Box::new(PysType::union(k_tys)),
                        Box::new(PysType::union(v_tys)),
                    )
                }
            }
            Expr::BinOp(b) => {
                let lt = self.infer_expr(&b.left, None);
                let rt = self.infer_expr(&b.right, None);
                self.check_binop(&lt, b.op, &rt, usize::from(b.range().start()))
            }
            Expr::UnaryOp(u) => {
                if u.op == UnaryOp::USub {
                    if let Expr::NumberLiteral(nl) = u.operand.as_ref() {
                        if let ast::Number::Int(i) = &nl.value {
                            if let Some(neg) = i.as_i64().and_then(|v| v.checked_neg()) {
                                let matches_lit = |t: &PysType| {
                                    match t {
                                    PysType::Literal(vs) => vs.contains(&LiteralValue::Int(neg)),
                                    PysType::Union(items) => items.iter().any(|it| {
                                        matches!(it, PysType::Literal(vs) if vs.contains(&LiteralValue::Int(neg)))
                                    }),
                                    _ => false,
                                }
                                };
                                if expected.is_some_and(matches_lit) {
                                    return PysType::Literal(vec![LiteralValue::Int(neg)]);
                                }
                            }
                        }
                    }
                }
                let ot = self.infer_expr(&u.operand, None);
                match u.op {
                    UnaryOp::Not => PysType::Bool,
                    UnaryOp::USub | UnaryOp::UAdd | UnaryOp::Invert => ot,
                }
            }
            Expr::BoolOp(b) => {
                self.env.push_scope();
                let mut ts = Vec::with_capacity(b.values.len());
                let last_idx = b.values.len().saturating_sub(1);
                for (idx, v) in b.values.iter().enumerate() {
                    let vt = self.infer_expr(v, None);
                    let facts = extract_narrowing(v, &self.env);
                    match b.op {
                        ast::BoolOp::And => {
                            ts.push(vt);
                            for (var, nty) in facts.when_true {
                                self.env.define(
                                    var,
                                    VarBinding {
                                        ty: nty,
                                        is_explicit_annotation: false,
                                        is_final: false,
                                    },
                                );
                            }
                        }
                        ast::BoolOp::Or => {
                            if idx < last_idx {
                                ts.push(vt.strip_none());
                            } else {
                                ts.push(vt);
                            }
                            for (var, nty) in facts.when_false {
                                self.env.define(
                                    var,
                                    VarBinding {
                                        ty: nty,
                                        is_explicit_annotation: false,
                                        is_final: false,
                                    },
                                );
                            }
                        }
                    }
                }
                let mut walrus_names: HashSet<String> = HashSet::new();
                for v in &b.values {
                    collect_walrus_names(v, &mut walrus_names);
                }
                let popped = self.env.pop_scope_returning();
                for (k, binding) in popped {
                    if walrus_names.contains(&k) {
                        self.env.define(k, binding);
                    }
                }
                if ts.iter().all(|t| matches!(t, PysType::Bool)) {
                    PysType::Bool
                } else {
                    PysType::union(ts)
                }
            }
            Expr::Compare(c) => {
                for op in &c.operands {
                    self.infer_expr(op, None);
                }
                PysType::Bool
            }
            Expr::If(i) => {
                self.infer_expr(&i.test, None);
                let facts = extract_narrowing(&i.test, &self.env);
                self.env.push_scope();
                for (var, nty) in facts.when_true {
                    self.env.define(
                        var,
                        VarBinding {
                            ty: nty,
                            is_explicit_annotation: false,
                            is_final: false,
                        },
                    );
                }
                let bt = self.infer_expr(&i.body, expected);
                self.env.pop_scope();
                self.env.push_scope();
                for (var, nty) in facts.when_false {
                    self.env.define(
                        var,
                        VarBinding {
                            ty: nty,
                            is_explicit_annotation: false,
                            is_final: false,
                        },
                    );
                }
                let et = self.infer_expr(&i.orelse, expected);
                self.env.pop_scope();
                PysType::union(vec![bt, et])
            }
            Expr::Subscript(s) => {
                // Handle generic call targets like `parse_json[User]` or `schema_of[User]`
                if let Expr::Name(n) = s.value.as_ref() {
                    if n.id.as_str() == "parse_json" {
                        let target = self.resolve_type_expr(&s.slice);
                        return PysType::Callable {
                            params: vec![PysType::Str],
                            ret: Box::new(target),
                            min_params: None,
                        };
                    }
                    if n.id.as_str() == "schema_of" {
                        let _target = self.resolve_type_expr(&s.slice);
                        return PysType::Callable {
                            params: vec![],
                            ret: Box::new(PysType::Dict(
                                Box::new(PysType::Str),
                                Box::new(PysType::Any),
                            )),
                            min_params: None,
                        };
                    }
                }
                let val_ty = self.infer_expr(&s.value, None);
                let is_slice = matches!(s.slice.as_ref(), Expr::Slice(_));
                let slice_ty = self.infer_expr(&s.slice, None);
                match val_ty {
                    PysType::List(t) => {
                        if is_slice {
                            PysType::List(t)
                        } else {
                            *t
                        }
                    }
                    PysType::Sequence(t) => {
                        if is_slice {
                            PysType::Sequence(t)
                        } else {
                            *t
                        }
                    }
                    PysType::VarTuple(t) => {
                        if is_slice {
                            PysType::VarTuple(t)
                        } else {
                            *t
                        }
                    }
                    PysType::Tuple(ts) => {
                        if is_slice {
                            PysType::VarTuple(Box::new(PysType::union(ts)))
                        } else if let Expr::NumberLiteral(nl) = s.slice.as_ref() {
                            if let ruff_python_ast::Number::Int(i) = &nl.value {
                                if let Some(idx) = i.as_i64() {
                                    let norm = if idx < 0 {
                                        (ts.len() as i64 + idx) as usize
                                    } else {
                                        idx as usize
                                    };
                                    ts.get(norm).cloned().unwrap_or(PysType::Any)
                                } else {
                                    PysType::union(ts)
                                }
                            } else {
                                PysType::union(ts)
                            }
                        } else {
                            PysType::union(ts)
                        }
                    }
                    PysType::I64Array => {
                        if is_slice {
                            PysType::I64Array
                        } else {
                            PysType::Int
                        }
                    }
                    PysType::F64Array => {
                        if is_slice {
                            PysType::F64Array
                        } else {
                            PysType::Float
                        }
                    }
                    PysType::Str => PysType::Str,
                    PysType::Bytes => {
                        if is_slice {
                            PysType::Bytes
                        } else {
                            PysType::Int
                        }
                    }
                    PysType::Dict(_, v) => *v,
                    PysType::Object(shape) => {
                        if let Expr::StringLiteral(sl) = s.slice.as_ref() {
                            let key = sl.value.to_str();
                            if let Some(field) = shape.get_field(key) {
                                field.ty.clone()
                            } else {
                                if self.strict_mode {
                                    let pos = self.sm.byte_to_pos(
                                        self.source,
                                        usize::from(s.slice.range().start()),
                                    );
                                    let avail: Vec<&str> =
                                        shape.fields.iter().map(|f| f.name.as_str()).collect();
                                    self.diags.push(Diagnostic::error(
                                        pos.line,
                                        pos.column,
                                        ErrorCode::E007,
                                        format!("Key '{}' does not exist on '{}'", key, shape.name),
                                        Some(format!("Available keys: {}", avail.join(", "))),
                                    ));
                                }
                                PysType::Any
                            }
                        } else {
                            if self.strict_mode && !slice_ty.is_assignable_to(&PysType::Str) {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.slice.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E007,
                                    format!(
                                        "Expected 'str' key for '{}', got '{}'",
                                        shape.name, slice_ty
                                    ),
                                    None,
                                ));
                            }
                            PysType::Any
                        }
                    }
                    PysType::Class(cname) => {
                        const SUBSCRIPTABLE_CLASSES: &[&str] = &[
                            "dict",
                            "list",
                            "tuple",
                            "bytes",
                            "bytearray",
                            "memoryview",
                            "str",
                            "range",
                            "defaultdict",
                            "OrderedDict",
                            "Counter",
                            "ChainMap",
                            "UserDict",
                            "deque",
                            "UserList",
                            "Mapping",
                            "MutableMapping",
                            "Sequence",
                            "MutableSequence",
                            "MappingView",
                            "ItemsView",
                            "KeysView",
                            "ValuesView",
                            "os._Environ",
                            "_Environ",
                            "Morsel",
                            "BaseCookie",
                            "SimpleCookie",
                            "Match",
                            "Element",
                            "ConfigParser",
                            "SectionProxy",
                            "Message",
                            "HTTPMessage",
                            "CaseInsensitiveDict",
                            "Row",
                            "NamedTuple",
                            "Generic",
                            "List",
                            "Dict",
                            "Tuple",
                        ];
                        if let Some(nt_shape) = self.env.named_tuples.get(&cname) {
                            if let Expr::NumberLiteral(nl) = s.slice.as_ref() {
                                if let ast::Number::Int(i) = &nl.value {
                                    if let Some(idx) = i.as_i64() {
                                        let len = nt_shape.fields.len() as i64;
                                        let norm = if idx < 0 { len + idx } else { idx };
                                        if norm >= 0 && (norm as usize) < nt_shape.fields.len() {
                                            return nt_shape.fields[norm as usize].ty.clone();
                                        } else if self.strict_mode {
                                            let pos = self.sm.byte_to_pos(
                                                self.source,
                                                usize::from(s.slice.range().start()),
                                            );
                                            self.diags.push(Diagnostic::error(
                                                pos.line,
                                                pos.column,
                                                ErrorCode::E007,
                                                format!("Index {idx} out of range for NamedTuple '{cname}' (len {len})"),
                                                None,
                                            ));
                                            return PysType::Any;
                                        }
                                    }
                                }
                            } else if let Expr::UnaryOp(u) = s.slice.as_ref() {
                                if u.op == UnaryOp::USub {
                                    if let Expr::NumberLiteral(nl) = u.operand.as_ref() {
                                        if let ast::Number::Int(i) = &nl.value {
                                            if let Some(pos_idx) = i.as_i64() {
                                                let len = nt_shape.fields.len() as i64;
                                                let norm = len - pos_idx;
                                                if norm >= 0
                                                    && (norm as usize) < nt_shape.fields.len()
                                                {
                                                    return nt_shape.fields[norm as usize]
                                                        .ty
                                                        .clone();
                                                } else if self.strict_mode {
                                                    let pos = self.sm.byte_to_pos(
                                                        self.source,
                                                        usize::from(s.slice.range().start()),
                                                    );
                                                    self.diags.push(Diagnostic::error(
                                                        pos.line,
                                                        pos.column,
                                                        ErrorCode::E007,
                                                        format!("Index -{pos_idx} out of range for NamedTuple '{cname}' (len {len})"),
                                                        None,
                                                    ));
                                                    return PysType::Any;
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        if let Some(ovs) = self.lookup_method_overloads(&cname, "__getitem__") {
                            let idx_ty = if is_slice {
                                PysType::Class("slice".to_string())
                            } else {
                                slice_ty.clone()
                            };
                            for ov in &ovs {
                                if let Some(p) = ov.params.iter().find(|p| p.name != "self") {
                                    if self.env.is_assignable(&idx_ty, &p.ty) {
                                        return ov.return_type.clone();
                                    }
                                }
                            }
                        }
                        if let Some(al) = self.env.type_aliases.get(&cname).cloned() {
                            if self.is_subscriptable_type(&al) {
                                return self.subscript_elem_type(&al, is_slice);
                            }
                        }
                        let is_class_ref = matches!(
                            s.value.as_ref(),
                            Expr::Name(n)
                                if self.env.classes.contains_key(n.id.as_str())
                                    || self.env.dataclasses.contains_key(n.id.as_str())
                        );
                        if is_class_ref && self.env.is_subclass(&cname, "Generic") {
                            let targs: Vec<PysType> = match s.slice.as_ref() {
                                Expr::Tuple(t) => {
                                    t.elts.iter().map(|e| self.resolve_type_expr(e)).collect()
                                }
                                single => vec![self.resolve_type_expr(single)],
                            };
                            return PysType::GenericClass(cname, targs);
                        }
                        if let Some(sig) = self.env.lookup_class_method(&cname, "__getitem__") {
                            sig.return_type.clone()
                        } else if SUBSCRIPTABLE_CLASSES
                            .iter()
                            .any(|b| cname == *b || self.env.is_subclass(&cname, b))
                        {
                            PysType::Any
                        } else {
                            if self.strict_mode {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E007,
                                    format!("Type '{}' is not subscriptable", cname),
                                    None,
                                ));
                            }
                            PysType::Any
                        }
                    }
                    PysType::Protocol(proto) => {
                        if let Some(sig) = proto.methods.get("__getitem__") {
                            sig.return_type.clone()
                        } else {
                            if self.strict_mode {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E007,
                                    format!("Type '{}' is not subscriptable", proto.name),
                                    None,
                                ));
                            }
                            PysType::Any
                        }
                    }
                    PysType::Union(items)
                        if items.iter().all(|it| self.is_subscriptable_type(it)) =>
                    {
                        let elems: Vec<PysType> = items
                            .iter()
                            .map(|it| self.subscript_elem_type(it, is_slice))
                            .collect();
                        PysType::union(elems)
                    }
                    PysType::Any | PysType::Unknown => PysType::Any,
                    other => {
                        if self.strict_mode {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(s.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E007,
                                format!("Type '{}' is not subscriptable", other),
                                None,
                            ));
                        }
                        PysType::Any
                    }
                }
            }
            Expr::Await(aw) => {
                let inner_ty = self.infer_expr(&aw.value, None);
                match inner_ty {
                    PysType::Awaitable(t) => *t,
                    PysType::Union(items)
                        if items.iter().all(|it| {
                            matches!(it, PysType::Awaitable(_) | PysType::Any | PysType::Unknown)
                        }) =>
                    {
                        let elems: Vec<PysType> = items
                            .iter()
                            .map(|it| match it {
                                PysType::Awaitable(t) => (**t).clone(),
                                _ => PysType::Any,
                            })
                            .collect();
                        PysType::union(elems)
                    }
                    PysType::Any | PysType::Unknown => PysType::Any,
                    other => {
                        if self.strict_mode {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(aw.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E001,
                                format!("Cannot await non-awaitable type '{}'", other),
                                Some(
                                    "Only await coroutines/async functions returning Awaitable[T]"
                                        .to_string(),
                                ),
                            ));
                        }
                        PysType::Any
                    }
                }
            }
            Expr::Call(c) => self.check_call(c),
            Expr::Attribute(a) => {
                if let Expr::Name(vn) = a.value.as_ref() {
                    let key = format!("{}.{}", vn.id.as_str(), a.attr.as_str());
                    if let Some(nb) = self.env.lookup(&key) {
                        return nb.ty.clone();
                    }
                }
                let base_ty = self.infer_expr(&a.value, None);
                match base_ty {
                    PysType::Class(cname) => {
                        if let Some(t) = self.env.lookup_class_attr(&cname, a.attr.as_str()) {
                            return t.clone();
                        }
                    }
                    PysType::GenericClass(cname, targs) => {
                        if let Some(t) = self.env.lookup_class_attr(&cname, a.attr.as_str()) {
                            let sm = self.env.generic_subst_map(&cname, &targs);
                            return t.substitute(&sm);
                        }
                    }
                    PysType::Module(mname) => {
                        if mname == "math"
                            && matches!(a.attr.as_str(), "pi" | "e" | "tau" | "inf" | "nan")
                        {
                            return PysType::Float;
                        }
                        if let Some(st) = self.module_stubs.get(&mname) {
                            if let Some(vty) = st.variables.get(a.attr.as_str()) {
                                return vty.clone();
                            }
                            if st.classes.contains_key(a.attr.as_str()) {
                                return PysType::Class(a.attr.to_string());
                            }
                        }
                    }
                    _ => {}
                }
                PysType::Any
            }
            Expr::ListComp(lc) => {
                self.current_fn_has_loop = true;
                self.env.push_scope();
                for gen in &lc.generators {
                    let it = self.infer_expr(&gen.iter, None);
                    let elem = self.iter_elem_type(&it);
                    self.bind_loop_target(&gen.target, &elem);
                    for cond in &gen.ifs {
                        self.infer_expr(cond, None);
                    }
                }
                let elt_ty = self.infer_expr(&lc.elt, None);
                self.env.pop_scope();
                PysType::List(Box::new(elt_ty))
            }
            Expr::SetComp(sc) => {
                self.env.push_scope();
                for gen in &sc.generators {
                    let it = self.infer_expr(&gen.iter, None);
                    let elem = self.iter_elem_type(&it);
                    self.bind_loop_target(&gen.target, &elem);
                    for cond in &gen.ifs {
                        self.infer_expr(cond, None);
                    }
                }
                let elt_ty = self.infer_expr(&sc.elt, None);
                self.env.pop_scope();
                PysType::Set(Box::new(elt_ty))
            }
            Expr::Generator(ge) => {
                self.env.push_scope();
                for gen in &ge.generators {
                    let it = self.infer_expr(&gen.iter, None);
                    let elem = self.iter_elem_type(&it);
                    self.bind_loop_target(&gen.target, &elem);
                    for cond in &gen.ifs {
                        self.infer_expr(cond, None);
                    }
                }
                let elt_ty = self.infer_expr(&ge.elt, None);
                self.env.pop_scope();
                PysType::List(Box::new(elt_ty))
            }
            Expr::DictComp(dc) => {
                self.env.push_scope();
                for gen in &dc.generators {
                    let it = self.infer_expr(&gen.iter, None);
                    let elem = self.iter_elem_type(&it);
                    self.bind_loop_target(&gen.target, &elem);
                    for cond in &gen.ifs {
                        self.infer_expr(cond, None);
                    }
                }
                let kt = dc
                    .key
                    .as_deref()
                    .map(|k| self.infer_expr(k, None))
                    .unwrap_or(PysType::Any);
                let vt = self.infer_expr(&dc.value, None);
                self.env.pop_scope();
                PysType::Dict(Box::new(kt), Box::new(vt))
            }
            Expr::Named(nm) => {
                let vt = self.infer_expr(&nm.value, expected);
                if let Expr::Name(n) = nm.target.as_ref() {
                    self.env.define(
                        n.id.to_string(),
                        VarBinding {
                            ty: vt.clone(),
                            is_explicit_annotation: false,
                            is_final: false,
                        },
                    );
                }
                vt
            }
            Expr::Lambda(lam) => {
                self.env.push_scope();
                if let Some(params) = &lam.parameters {
                    for p in params
                        .posonlyargs
                        .iter()
                        .chain(params.args.iter())
                        .chain(params.kwonlyargs.iter())
                    {
                        self.env.define(
                            p.parameter.name.to_string(),
                            VarBinding {
                                ty: PysType::Any,
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                    if let Some(va) = &params.vararg {
                        self.env.define(
                            va.name.to_string(),
                            VarBinding {
                                ty: PysType::VarTuple(Box::new(PysType::Any)),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                    if let Some(kw) = &params.kwarg {
                        self.env.define(
                            kw.name.to_string(),
                            VarBinding {
                                ty: PysType::Dict(Box::new(PysType::Str), Box::new(PysType::Any)),
                                is_explicit_annotation: false,
                                is_final: false,
                            },
                        );
                    }
                }
                let rt = self.infer_expr(&lam.body, None);
                self.env.pop_scope();
                PysType::Callable {
                    params: vec![],
                    ret: Box::new(rt),
                    min_params: None,
                }
            }
            _ => PysType::Any,
        }
    }

    fn extract_init_self_attrs(
        &mut self,
        stmts: &[Stmt],
        param_tys: &std::collections::HashMap<String, PysType>,
        attrs: &mut BTreeMap<String, PysType>,
    ) {
        for stmt in stmts {
            match stmt {
                Stmt::AnnAssign(aa) => {
                    if let Expr::Attribute(a) = aa.target.as_ref() {
                        if matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self") {
                            let ty = self.resolve_type_expr(&aa.annotation);
                            attrs.entry(a.attr.to_string()).or_insert(ty);
                        }
                    }
                }
                Stmt::Assign(asgn) => {
                    let rhs_ty = match asgn.value.as_ref() {
                        Expr::Name(vn) => param_tys.get(vn.id.as_str()).cloned(),
                        Expr::BooleanLiteral(_) => Some(PysType::Bool),
                        Expr::StringLiteral(_) => Some(PysType::Str),
                        Expr::NoneLiteral(_) => Some(PysType::Any),
                        Expr::NumberLiteral(nl) => match &nl.value {
                            ast::Number::Int(_) => Some(PysType::Int),
                            ast::Number::Float(_) => Some(PysType::Float),
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(ty) = rhs_ty {
                        for t in &asgn.targets {
                            if let Expr::Attribute(a) = t {
                                if matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self")
                                {
                                    attrs
                                        .entry(a.attr.to_string())
                                        .or_insert_with(|| ty.clone());
                                }
                            }
                        }
                    }
                }
                Stmt::If(if_s) => {
                    self.extract_init_self_attrs(&if_s.body, param_tys, attrs);
                    for c in &if_s.elif_else_clauses {
                        self.extract_init_self_attrs(&c.body, param_tys, attrs);
                    }
                }
                _ => {}
            }
        }
    }

    fn is_subscriptable_type(&self, ty: &PysType) -> bool {
        const SUBSCRIPTABLE_CLASSES: &[&str] = &[
            "dict",
            "list",
            "tuple",
            "bytes",
            "bytearray",
            "memoryview",
            "str",
            "range",
            "defaultdict",
            "OrderedDict",
            "Counter",
            "ChainMap",
            "UserDict",
            "deque",
            "UserList",
            "Mapping",
            "MutableMapping",
            "Sequence",
            "MutableSequence",
            "MappingView",
            "ItemsView",
            "KeysView",
            "ValuesView",
            "os._Environ",
            "_Environ",
            "Morsel",
            "BaseCookie",
            "SimpleCookie",
            "Match",
            "Element",
            "ConfigParser",
            "SectionProxy",
            "Message",
            "HTTPMessage",
            "CaseInsensitiveDict",
            "Row",
            "NamedTuple",
            "Generic",
            "List",
            "Dict",
            "Tuple",
        ];
        match ty {
            PysType::List(_)
            | PysType::Sequence(_)
            | PysType::Tuple(_)
            | PysType::VarTuple(_)
            | PysType::Dict(_, _)
            | PysType::Str
            | PysType::Bytes
            | PysType::I64Array
            | PysType::F64Array
            | PysType::Any
            | PysType::Unknown => true,
            PysType::Class(cname) => {
                self.env.lookup_class_method(cname, "__getitem__").is_some()
                    || SUBSCRIPTABLE_CLASSES
                        .iter()
                        .any(|b| cname == *b || self.env.is_subclass(cname, b))
                    || self
                        .env
                        .type_aliases
                        .get(cname)
                        .is_some_and(|al| self.is_subscriptable_type(al))
            }
            PysType::Protocol(proto) => proto.methods.contains_key("__getitem__"),
            PysType::Union(items) => items.iter().all(|it| self.is_subscriptable_type(it)),
            _ => false,
        }
    }

    fn subscript_elem_type(&self, ty: &PysType, is_slice: bool) -> PysType {
        match ty {
            PysType::List(t) => {
                if is_slice {
                    PysType::List(t.clone())
                } else {
                    (**t).clone()
                }
            }
            PysType::Sequence(t) => {
                if is_slice {
                    PysType::Sequence(t.clone())
                } else {
                    (**t).clone()
                }
            }
            PysType::VarTuple(t) => {
                if is_slice {
                    PysType::VarTuple(t.clone())
                } else {
                    (**t).clone()
                }
            }
            PysType::Tuple(ts) => PysType::union(ts.clone()),
            PysType::Dict(_, v) => (**v).clone(),
            PysType::Str => PysType::Str,
            PysType::Bytes | PysType::I64Array => PysType::Int,
            PysType::F64Array => PysType::Float,
            PysType::Class(cname) => {
                if let Some(ovs) = self.lookup_method_overloads(cname, "__getitem__") {
                    if is_slice {
                        for ov in &ovs {
                            if let Some(p) = ov.params.iter().find(|p| p.name != "self") {
                                if matches!(&p.ty, PysType::Class(c) if c == "slice") {
                                    return ov.return_type.clone();
                                }
                            }
                        }
                    } else {
                        for ov in &ovs {
                            if let Some(p) = ov.params.iter().find(|p| p.name != "self") {
                                if self.env.is_assignable(&PysType::Int, &p.ty) {
                                    return ov.return_type.clone();
                                }
                            }
                        }
                    }
                }
                if let Some(sig) = self.env.lookup_class_method(cname, "__getitem__") {
                    sig.return_type.clone()
                } else {
                    PysType::Any
                }
            }
            PysType::Protocol(proto) => proto
                .methods
                .get("__getitem__")
                .map(|s| s.return_type.clone())
                .unwrap_or(PysType::Any),
            PysType::Union(items) => PysType::union(
                items
                    .iter()
                    .map(|it| self.subscript_elem_type(it, is_slice))
                    .collect(),
            ),
            _ => PysType::Any,
        }
    }

    fn iter_elem_type(&self, it: &PysType) -> PysType {
        match it {
            PysType::List(t) | PysType::Sequence(t) | PysType::Set(t) | PysType::VarTuple(t) => {
                (**t).clone()
            }
            PysType::Tuple(ts) => PysType::union(ts.clone()),
            PysType::Dict(k, _) => (**k).clone(),
            PysType::Str => PysType::Str,
            PysType::Bytes => PysType::Int,
            PysType::I64Array => PysType::Int,
            PysType::F64Array => PysType::Float,
            PysType::Object(_) => PysType::Str,
            _ => PysType::Any,
        }
    }

    fn check_call(&mut self, c: &ast::ExprCall) -> PysType {
        let call_pos = self
            .sm
            .byte_to_pos(self.source, usize::from(c.range().start()));

        // Handle `parse_json[T](raw)` and `schema_of[T]()`
        if let Expr::Subscript(s) = c.func.as_ref() {
            if let Expr::Name(n) = s.value.as_ref() {
                if n.id.as_str() == "parse_json" {
                    let target_ty = self.resolve_type_expr(&s.slice);
                    for arg in &c.arguments.args {
                        let at = self.infer_expr(arg, Some(&PysType::Str));
                        if self.strict_mode && !at.is_assignable_to(&PysType::Str) {
                            let apos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(arg.range().start()));
                            self.diags.push(Diagnostic::error(
                                apos.line,
                                apos.column,
                                ErrorCode::E001,
                                format!("parse_json expects 'str', got '{}'", at),
                                Some("Pass a JSON string to parse_json[T](...)".to_string()),
                            ));
                        }
                    }
                    return target_ty;
                }
                if n.id.as_str() == "schema_of" {
                    let _ = self.resolve_type_expr(&s.slice);
                    return PysType::Dict(Box::new(PysType::Str), Box::new(PysType::Any));
                }
                // Specialized generic class constructor call: `Box[int](42)`, `Property[str]("", 3.1)`
                let cname = n.id.as_str();
                if self.env.class_type_params.contains_key(cname) {
                    let targs: Vec<PysType> = match s.slice.as_ref() {
                        Expr::Tuple(t) => {
                            t.elts.iter().map(|e| self.resolve_type_expr(e)).collect()
                        }
                        single => vec![self.resolve_type_expr(single)],
                    };
                    if let Some(cparams) = self.env.class_type_params.get(cname).cloned() {
                        if self.strict_mode {
                            self.validate_type_params_args(
                                cname,
                                &cparams,
                                &targs,
                                usize::from(s.range().start()),
                            );
                        }
                    }
                    let sm = self.env.generic_subst_map(cname, &targs);
                    let ctor_sig = self
                        .env
                        .lookup_class_method(cname, "__init__")
                        .cloned()
                        .or_else(|| self.env.lookup_class_method(cname, "__new__").cloned())
                        .or_else(|| self.env.functions.get(cname).cloned());
                    if let Some(sig) = ctor_sig {
                        let pos_params: Vec<ParamSig> = sig
                            .params
                            .iter()
                            .filter(|p| p.name != "self" && p.name != "cls" && !p.is_kwonly)
                            .cloned()
                            .collect();
                        for (i, arg) in c.arguments.args.iter().enumerate() {
                            let exp_ty = pos_params.get(i).map(|p| p.ty.substitute(&sm));
                            let at = self.infer_expr(arg, exp_ty.as_ref());
                            if self.strict_mode {
                                if let Some(exp) = exp_ty {
                                    self.validate_assignment_value(
                                        arg,
                                        &at,
                                        &exp,
                                        usize::from(arg.range().start()),
                                    );
                                }
                            }
                        }
                        for kw in &c.arguments.keywords {
                            let exp_ty = kw.arg.as_ref().and_then(|k| {
                                sig.params
                                    .iter()
                                    .find(|p| p.name == k.as_str())
                                    .map(|p| p.ty.substitute(&sm))
                            });
                            let at = self.infer_expr(&kw.value, exp_ty.as_ref());
                            if self.strict_mode {
                                if let Some(exp) = exp_ty {
                                    self.validate_assignment_value(
                                        &kw.value,
                                        &at,
                                        &exp,
                                        usize::from(kw.value.range().start()),
                                    );
                                }
                            }
                        }
                    } else {
                        for arg in &c.arguments.args {
                            self.infer_expr(arg, None);
                        }
                        for kw in &c.arguments.keywords {
                            self.infer_expr(&kw.value, None);
                        }
                    }
                    return PysType::GenericClass(cname.to_string(), targs);
                }
            }
        }

        if let Expr::Name(fn_name) = c.func.as_ref() {
            let name = fn_name.id.as_str();
            self.current_fn_callees.insert(name.to_string());

            // Builtin typed return inference
            match name {
                "range" | "par_range" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, Some(&PysType::Int));
                    }
                    return PysType::List(Box::new(PysType::Int));
                }
                "len" | "int" | "ord" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return PysType::Int;
                }
                "float" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return PysType::Float;
                }
                "str" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return PysType::Str;
                }
                "bool" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return PysType::Bool;
                }
                "list" => {
                    let arg_tys: Vec<PysType> = c
                        .arguments
                        .args
                        .iter()
                        .map(|arg| self.infer_expr(arg, None))
                        .collect();
                    let elem = arg_tys
                        .first()
                        .filter(|_| arg_tys.len() == 1)
                        .map(|t| self.iter_elem_type(t))
                        .unwrap_or(PysType::Any);
                    return PysType::List(Box::new(elem));
                }
                "set" | "frozenset" => {
                    let arg_tys: Vec<PysType> = c
                        .arguments
                        .args
                        .iter()
                        .map(|arg| self.infer_expr(arg, None))
                        .collect();
                    let elem = arg_tys
                        .first()
                        .filter(|_| arg_tys.len() == 1)
                        .map(|t| self.iter_elem_type(t))
                        .unwrap_or(PysType::Any);
                    return PysType::Set(Box::new(elem));
                }
                "tuple" => {
                    let arg_tys: Vec<PysType> = c
                        .arguments
                        .args
                        .iter()
                        .map(|arg| self.infer_expr(arg, None))
                        .collect();
                    let elem = arg_tys
                        .first()
                        .filter(|_| arg_tys.len() == 1)
                        .map(|t| self.iter_elem_type(t))
                        .unwrap_or(PysType::Any);
                    return PysType::VarTuple(Box::new(elem));
                }
                "i64_array" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return PysType::I64Array;
                }
                "f64_array" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return PysType::F64Array;
                }
                "bytes" | "bytearray" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return PysType::Bytes;
                }
                "assert_never" if c.arguments.args.len() == 1 => {
                    let actual = self.infer_expr(&c.arguments.args[0], None);
                    if self.strict_mode
                        && !matches!(actual, PysType::Never | PysType::Any | PysType::Unknown)
                    {
                        self.diags.push(Diagnostic::error(
                            call_pos.line,
                            call_pos.column,
                            ErrorCode::E001,
                            format!(
                                "assert_never failed: argument has type '{actual}' instead of 'Never'"
                            ),
                            None,
                        ));
                    }
                    return PysType::Never;
                }
                "assert_type" if c.arguments.args.len() == 2 => {
                    let actual = self.infer_expr(&c.arguments.args[0], None);
                    let expected = self.resolve_type_expr(&c.arguments.args[1]);
                    if !self.env.is_equivalent(&actual, &expected) {
                        self.diags.push(Diagnostic::error(
                            call_pos.line,
                            call_pos.column,
                            ErrorCode::E001,
                            format!(
                                "assert_type failed: inferred '{actual}', expected '{expected}'"
                            ),
                            None,
                        ));
                    }
                    return expected;
                }
                "reveal_type" if !c.arguments.args.is_empty() => {
                    let actual = self.infer_expr(&c.arguments.args[0], None);
                    return actual;
                }
                "cast" if c.arguments.args.len() == 2 => {
                    let target_ty = self.resolve_type_expr(&c.arguments.args[0]);
                    self.infer_expr(&c.arguments.args[1], None);
                    return target_ty;
                }
                "abs" => {
                    if let Some(arg) = c.arguments.args.first() {
                        return self.infer_expr(arg, None);
                    }
                    return PysType::Int;
                }
                "round" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return if c.arguments.args.len() <= 1 {
                        PysType::Int
                    } else {
                        PysType::Float
                    };
                }
                "print" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    return PysType::NoneType;
                }
                "open" => {
                    let mut is_binary = false;
                    if let Some(Expr::StringLiteral(sl)) = c.arguments.args.get(1) {
                        is_binary = sl.value.to_str().contains('b');
                    }
                    for kw in &c.arguments.keywords {
                        if kw.arg.as_ref().is_some_and(|k| k.as_str() == "mode") {
                            if let Expr::StringLiteral(sl) = &kw.value {
                                is_binary = sl.value.to_str().contains('b');
                            }
                        }
                    }
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    return PysType::Class(if is_binary {
                        "BinaryIO".to_string()
                    } else {
                        "TextIO".to_string()
                    });
                }
                _ => {}
            }

            // Protocol / ABC instantiation checks
            if self.strict_mode {
                if let Some(proto) = self.env.protocols.get(name).cloned() {
                    self.diags.push(Diagnostic::error(
                        call_pos.line,
                        call_pos.column,
                        ErrorCode::E001,
                        format!("Cannot instantiate Protocol class '{}'", proto.name),
                        None,
                    ));
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    return PysType::Protocol(proto.clone());
                }
                if let Some(abs) = self.env.abstract_methods.get(name) {
                    if !abs.is_empty() {
                        let mut sorted: Vec<&str> = abs.iter().map(|s| s.as_str()).collect();
                        sorted.sort();
                        self.diags.push(Diagnostic::error(
                            call_pos.line,
                            call_pos.column,
                            ErrorCode::E001,
                            format!(
                                "Cannot instantiate abstract class '{}' with abstract method(s): {}",
                                name,
                                sorted.join(", ")
                            ),
                            None,
                        ));
                    }
                }
            }
            // isinstance(x, NonRuntimeProtocol) check
            if self.strict_mode && name == "isinstance" && c.arguments.args.len() == 2 {
                if let Expr::Name(tn) = &c.arguments.args[1] {
                    if let Some(proto) = self.env.protocols.get(tn.id.as_str()) {
                        if !proto.is_runtime_checkable {
                            self.diags.push(Diagnostic::error(
                                call_pos.line,
                                call_pos.column,
                                ErrorCode::E001,
                                format!(
                                    "Protocol '{}' cannot be used with isinstance() without @runtime_checkable",
                                    proto.name
                                ),
                                None,
                            ));
                        }
                    }
                }
            }
            // Interface constructor call: `User(name="Ada", age=30)`
            if let Some(shape) = self.env.interfaces.get(name).cloned() {
                for kw in &c.arguments.keywords {
                    if let Some(kname) = &kw.arg {
                        let exp = shape.get_field(kname.as_str()).map(|f| f.ty.clone());
                        let vt = self.infer_expr(&kw.value, exp.as_ref());
                        if self.strict_mode {
                            if let Some(exp_ty) = exp {
                                if !vt.is_assignable_to(&exp_ty) {
                                    let pos = self.sm.byte_to_pos(
                                        self.source,
                                        usize::from(kw.value.range().start()),
                                    );
                                    self.diags.push(Diagnostic::error(
                                        pos.line,
                                        pos.column,
                                        ErrorCode::E004,
                                        format!(
                                            "Field '{}' of '{}' expects '{}', got '{}'",
                                            kname, shape.name, exp_ty, vt
                                        ),
                                        None,
                                    ));
                                }
                            } else {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(kw.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E004,
                                    format!(
                                        "Unknown field '{}' for interface '{}'",
                                        kname, shape.name
                                    ),
                                    None,
                                ));
                            }
                        }
                    }
                }
                for arg in &c.arguments.args {
                    self.infer_expr(arg, None);
                }
                return PysType::Object(shape);
            }

            // User-defined function call (with `@overload` dispatch)
            if let Some(ovs) = self.env.overloads.get(name).cloned() {
                self.call_sites.push(HirCallSite {
                    caller: self.current_fn_name.clone(),
                    callee: name.to_string(),
                    line: call_pos.line,
                    trust: CallTrust::UntrustedBoundary,
                });
                return self.resolve_overload_call(
                    &ovs,
                    c,
                    None,
                    name,
                    call_pos.line,
                    call_pos.column,
                );
            }
            if let Some(sig) = self.env.functions.get(name).cloned() {
                let pos_params: Vec<&ParamSig> =
                    sig.params.iter().filter(|p| !p.is_kwonly).collect();
                let has_kw_unpack = c.arguments.keywords.iter().any(|kw| kw.arg.is_none());
                let has_pos_unpack = c
                    .arguments
                    .args
                    .iter()
                    .any(|a| matches!(a, Expr::Starred(_)));
                if self.strict_mode {
                    let mut bound: std::collections::HashSet<&str> =
                        std::collections::HashSet::new();
                    for i in 0..c.arguments.args.len() {
                        if let Some(p) = pos_params.get(i) {
                            bound.insert(p.name.as_str());
                        }
                    }
                    if !sig.is_variadic
                        && !has_pos_unpack
                        && c.arguments.args.len() > pos_params.len()
                    {
                        self.diags.push(Diagnostic::error(
                            call_pos.line,
                            call_pos.column,
                            ErrorCode::E006,
                            format!(
                                "Function '{}' expects at most {} positional argument(s), got {}",
                                name,
                                pos_params.len(),
                                c.arguments.args.len()
                            ),
                            None,
                        ));
                    }
                    for kw in &c.arguments.keywords {
                        if let Some(k) = &kw.arg {
                            let kname = k.as_str();
                            let kw_pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(kw.range().start()));
                            if !sig.params.iter().any(|p| p.name == kname) {
                                if !sig.has_kwargs {
                                    self.diags.push(Diagnostic::error(
                                        kw_pos.line,
                                        kw_pos.column,
                                        ErrorCode::E006,
                                        format!(
                                            "Unexpected keyword argument '{}' for function '{}'",
                                            kname, name
                                        ),
                                        None,
                                    ));
                                }
                            } else if !bound.insert(kname) {
                                self.diags.push(Diagnostic::error(
                                    kw_pos.line,
                                    kw_pos.column,
                                    ErrorCode::E006,
                                    format!(
                                        "Multiple values for argument '{}' in call to '{}'",
                                        kname, name
                                    ),
                                    None,
                                ));
                            }
                        }
                    }
                    if !has_kw_unpack && !has_pos_unpack {
                        for p in &sig.params {
                            if !p.has_default && !bound.contains(p.name.as_str()) {
                                self.diags.push(Diagnostic::error(
                                    call_pos.line,
                                    call_pos.column,
                                    ErrorCode::E006,
                                    format!(
                                        "Missing required argument '{}' in call to '{}'",
                                        p.name, name
                                    ),
                                    None,
                                ));
                            }
                        }
                    }
                    // Validate `**kwargs: Unpack[TypedDict]` call sites
                    if let Some(PysType::Object(td_shape)) = sig.kwarg_ty.as_ref() {
                        let mut td_provided: std::collections::HashSet<String> =
                            bound.iter().map(|s| s.to_string()).collect();
                        for kw in &c.arguments.keywords {
                            let kw_pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(kw.range().start()));
                            if let Some(k) = &kw.arg {
                                let kname = k.as_str();
                                td_provided.insert(kname.to_string());
                                if td_shape.get_field(kname).is_none()
                                    && !sig.params.iter().any(|p| p.name == kname)
                                {
                                    if let Some(meta) = self.env.typed_dict_meta.get(&td_shape.name)
                                    {
                                        if meta.closed
                                            || matches!(meta.extra_items, Some(PysType::Never))
                                        {
                                            self.diags.push(Diagnostic::error(
                                                kw_pos.line,
                                                kw_pos.column,
                                                ErrorCode::E006,
                                                format!(
                                                    "Unexpected keyword argument '{kname}' for TypedDict kwargs '{}'",
                                                    td_shape.name
                                                ),
                                                None,
                                            ));
                                        }
                                    }
                                }
                            } else {
                                // `**expr` unpacking
                                let u_ty = self.infer_expr(&kw.value, None);
                                match &u_ty {
                                    PysType::Object(src_td) => {
                                        for sf in &src_td.fields {
                                            if !sf.has_default
                                                && !td_provided.insert(sf.name.clone())
                                            {
                                                self.diags.push(Diagnostic::error(
                                                    kw_pos.line,
                                                    kw_pos.column,
                                                    ErrorCode::E006,
                                                    format!(
                                                        "Multiple values for keyword argument '{}' in call to '{}'",
                                                        sf.name, name
                                                    ),
                                                    None,
                                                ));
                                            } else if let Some(ef) = td_shape.get_field(&sf.name) {
                                                if !self.env.is_assignable(&sf.ty, &ef.ty) {
                                                    self.diags.push(Diagnostic::error(
                                                        kw_pos.line,
                                                        kw_pos.column,
                                                        ErrorCode::E001,
                                                        format!(
                                                            "Unpacked key '{}' expects '{}', got '{}'",
                                                            sf.name, ef.ty, sf.ty
                                                        ),
                                                        None,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                    PysType::Dict(dk, dv) => {
                                        if !self.env.is_assignable(dk, &PysType::Str) {
                                            self.diags.push(Diagnostic::error(
                                                kw_pos.line,
                                                kw_pos.column,
                                                ErrorCode::E001,
                                                format!(
                                                    "Unpacked dict keys must be 'str', got '{dk}'"
                                                ),
                                                None,
                                            ));
                                        }
                                        for ef in &td_shape.fields {
                                            if !self.env.is_assignable(dv, &ef.ty) {
                                                self.diags.push(Diagnostic::error(
                                                    kw_pos.line,
                                                    kw_pos.column,
                                                    ErrorCode::E001,
                                                    format!(
                                                        "Unpacked dict value type '{dv}' is incompatible with TypedDict field '{}' ('{}')",
                                                        ef.name, ef.ty
                                                    ),
                                                    None,
                                                ));
                                                break;
                                            }
                                        }
                                        // Unknown dynamic keys prevent checking missing required fields strictly
                                        for ef in &td_shape.fields {
                                            td_provided.insert(ef.name.clone());
                                        }
                                    }
                                    _ => {
                                        for ef in &td_shape.fields {
                                            td_provided.insert(ef.name.clone());
                                        }
                                    }
                                }
                            }
                        }
                        for ef in &td_shape.fields {
                            if !ef.has_default && !td_provided.contains(&ef.name) {
                                self.diags.push(Diagnostic::error(
                                    call_pos.line,
                                    call_pos.column,
                                    ErrorCode::E006,
                                    format!(
                                        "Missing required keyword argument '{}' (from Unpack[{}]) in call to '{}'",
                                        ef.name, td_shape.name, name
                                    ),
                                    None,
                                ));
                            }
                        }
                    }
                }

                let mut any_untrusted_arg = false;
                let has_generics = sig.params.iter().any(|p| p.ty.contains_type_var())
                    || sig.return_type.contains_type_var();
                let mut tv_bindings = std::collections::HashMap::new();
                let mut arg_types = Vec::with_capacity(c.arguments.args.len());
                for (i, arg) in c.arguments.args.iter().enumerate() {
                    let exp = pos_params.get(i).map(|p| &p.ty).or(sig.vararg_ty.as_ref());
                    let at = self.infer_expr(arg, exp);
                    if has_generics {
                        if let Some(exp_ty) = exp {
                            PysType::unify_type_vars(exp_ty, &at, &mut tv_bindings);
                        }
                    }
                    arg_types.push(at);
                }
                for (i, arg) in c.arguments.args.iter().enumerate() {
                    if matches!(arg, Expr::Starred(_)) {
                        any_untrusted_arg = true;
                        continue;
                    }
                    let at = &arg_types[i];
                    if matches!(at, PysType::Any | PysType::Unknown) {
                        any_untrusted_arg = true;
                    }
                    if self.strict_mode {
                        let raw_exp = pos_params.get(i).map(|p| &p.ty).or(sig.vararg_ty.as_ref());
                        if let Some(raw_exp) = raw_exp {
                            let exp_ty = if has_generics {
                                raw_exp.substitute(&tv_bindings)
                            } else {
                                raw_exp.clone()
                            };
                            self.validate_assignment_value(
                                arg,
                                at,
                                &exp_ty,
                                usize::from(arg.range().start()),
                            );
                        }
                    }
                }
                for kw in &c.arguments.keywords {
                    let raw_exp = kw.arg.as_ref().and_then(|k| {
                        sig.params
                            .iter()
                            .find(|p| p.name == k.as_str())
                            .map(|p| &p.ty)
                            .or_else(|| match sig.kwarg_ty.as_ref() {
                                Some(PysType::Object(shape)) => {
                                    shape.get_field(k.as_str()).map(|f| &f.ty)
                                }
                                other => other,
                            })
                    });
                    let resolved_kw_exp = raw_exp.map(|e| self.resolve_imported_type(e));
                    let at = self.infer_expr(&kw.value, resolved_kw_exp.as_ref());
                    if has_generics {
                        if let Some(exp_ty) = raw_exp {
                            PysType::unify_type_vars(exp_ty, &at, &mut tv_bindings);
                        }
                    }
                    if matches!(at, PysType::Any | PysType::Unknown) {
                        any_untrusted_arg = true;
                    }
                    if self.strict_mode {
                        if let Some(exp_ty) = raw_exp {
                            let sub_exp = if has_generics {
                                exp_ty.substitute(&tv_bindings)
                            } else {
                                exp_ty.clone()
                            };
                            self.validate_assignment_value(
                                &kw.value,
                                &at,
                                &sub_exp,
                                usize::from(kw.value.range().start()),
                            );
                        }
                    }
                }

                let trust = if self.strict_mode && !any_untrusted_arg {
                    CallTrust::VerifiedInternal
                } else {
                    CallTrust::UntrustedBoundary
                };
                self.call_sites.push(HirCallSite {
                    caller: self.current_fn_name.clone(),
                    callee: name.to_string(),
                    line: call_pos.line,
                    trust,
                });

                // Validate unified TypeVar bindings against bounds/constraints
                if has_generics && self.strict_mode {
                    for (tv_name, bound_ty) in &tv_bindings {
                        if let Some(tv_def) = self.env.type_vars.get(tv_name) {
                            if let Err(reason) = self.env.check_type_var_satisfies(bound_ty, tv_def)
                            {
                                self.diags.push(Diagnostic::error(
                                    call_pos.line,
                                    call_pos.column,
                                    ErrorCode::E001,
                                    reason,
                                    None,
                                ));
                            }
                        }
                    }
                }

                let ret = if has_generics {
                    sig.return_type.substitute(&tv_bindings)
                } else {
                    sig.return_type
                };
                // Specialize generic class constructor return type (e.g. `Box(1)` -> `Box[int]`)
                let ret = if let PysType::Class(ref cname) = ret {
                    if let Some(cls_tps) = self.env.class_type_params.get(cname) {
                        if !cls_tps.is_empty() && !tv_bindings.is_empty() {
                            let inferred: Vec<PysType> = cls_tps
                                .iter()
                                .map(|tp| {
                                    tv_bindings
                                        .get(tp)
                                        .cloned()
                                        .or_else(|| {
                                            self.env
                                                .type_vars
                                                .get(tp)
                                                .and_then(|tv| tv.default.clone())
                                        })
                                        .unwrap_or(PysType::Any)
                                })
                                .collect();
                            PysType::GenericClass(cname.clone(), inferred)
                        } else {
                            ret
                        }
                    } else {
                        ret
                    }
                } else {
                    ret
                };
                return if ret == PysType::Unknown || matches!(ret, PysType::TypeVar(_)) {
                    PysType::Any
                } else {
                    ret
                };
            }
        }

        // Method & module calls (`obj.method(args)` / `math.sqrt(x)`)
        if let Expr::Attribute(attr) = c.func.as_ref() {
            let receiver_ty = self.infer_expr(&attr.value, None);
            let mname = attr.attr.as_str();

            // Module attribute calls (`math.sqrt(x)`, `os.getcwd()`, `io_mod.read_secret()`)
            if let PysType::Module(m) = &receiver_ty {
                if matches!(m.as_str(), "typing" | "typing_extensions") {
                    if mname == "assert_never" && c.arguments.args.len() == 1 {
                        let actual = self.infer_expr(&c.arguments.args[0], None);
                        if self.strict_mode
                            && !matches!(actual, PysType::Never | PysType::Any | PysType::Unknown)
                        {
                            self.diags.push(Diagnostic::error(
                                call_pos.line,
                                call_pos.column,
                                ErrorCode::E001,
                                format!(
                                    "assert_never failed: argument has type '{actual}' instead of 'Never'"
                                ),
                                None,
                            ));
                        }
                        return PysType::Never;
                    }
                    if mname == "assert_type" && c.arguments.args.len() == 2 {
                        let actual = self.infer_expr(&c.arguments.args[0], None);
                        let expected = self.resolve_type_expr(&c.arguments.args[1]);
                        if !self.env.is_equivalent(&actual, &expected) {
                            self.diags.push(Diagnostic::error(
                                call_pos.line,
                                call_pos.column,
                                ErrorCode::E001,
                                format!(
                                    "assert_type failed: inferred '{actual}', expected '{expected}'"
                                ),
                                None,
                            ));
                        }
                        return expected;
                    }
                    if mname == "reveal_type" && !c.arguments.args.is_empty() {
                        return self.infer_expr(&c.arguments.args[0], None);
                    }
                    if mname == "cast" && c.arguments.args.len() == 2 {
                        let target_ty = self.resolve_type_expr(&c.arguments.args[0]);
                        self.infer_expr(&c.arguments.args[1], None);
                        return target_ty;
                    }
                }
                let qualified = format!("{m}.{mname}");
                self.current_fn_callees.insert(qualified);
                if m == "array" && mname == "array" {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    if let Some(Expr::StringLiteral(sl)) = c.arguments.args.first() {
                        match sl.value.to_str() {
                            "q" | "l" => return PysType::I64Array,
                            "d" | "f" => return PysType::F64Array,
                            _ => {}
                        }
                    }
                    return PysType::Class("array".to_string());
                }
                if let Some(stub_sig) = self
                    .module_stubs
                    .get(m)
                    .and_then(|st| st.functions.get(mname))
                    .cloned()
                {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    return stub_sig.return_type;
                }
                if m == "math" {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    return match mname {
                        "sqrt" | "exp" | "log" | "log2" | "log10" | "sin" | "cos" | "tan"
                        | "asin" | "acos" | "atan" | "atan2" | "fabs" | "pow" | "hypot"
                        | "fmod" | "degrees" | "radians" => PysType::Float,
                        "floor" | "ceil" | "trunc" | "factorial" | "gcd" | "lcm" => PysType::Int,
                        "isnan" | "isinf" | "isfinite" | "isclose" => PysType::Bool,
                        _ => PysType::Any,
                    };
                }
            }

            // Built-in container/string method types
            match &receiver_ty {
                PysType::Object(shape) => {
                    let arg_tys: Vec<PysType> = c
                        .arguments
                        .args
                        .iter()
                        .map(|a| self.infer_expr(a, None))
                        .collect();
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    if self.strict_mode && mname == "pop" {
                        if let Some(Expr::StringLiteral(sl)) = c.arguments.args.first() {
                            let key = sl.value.to_str();
                            if let Some(f) = shape.get_field(key) {
                                if f.is_readonly || !f.has_default {
                                    self.diags.push(Diagnostic::error(
                                        call_pos.line,
                                        call_pos.column,
                                        ErrorCode::E002,
                                        format!(
                                            "Cannot pop {} key '{key}' from TypedDict '{}'",
                                            if f.is_readonly {
                                                "ReadOnly"
                                            } else {
                                                "required"
                                            },
                                            shape.name
                                        ),
                                        None,
                                    ));
                                }
                                return f.ty.clone();
                            }
                        }
                    } else if self.strict_mode && mname == "clear" {
                        if shape.fields.iter().any(|f| f.is_readonly || !f.has_default) {
                            self.diags.push(Diagnostic::error(
                                call_pos.line,
                                call_pos.column,
                                ErrorCode::E002,
                                format!(
                                    "Cannot clear TypedDict '{}' with required or ReadOnly keys",
                                    shape.name
                                ),
                                None,
                            ));
                        }
                        return PysType::NoneType;
                    } else if mname == "update" {
                        if self.strict_mode {
                            if let Some(Expr::Dict(d)) = c.arguments.args.first() {
                                for item in &d.items {
                                    if let Some(Expr::StringLiteral(sl)) = &item.key {
                                        let key = sl.value.to_str();
                                        if let Some(f) = shape.get_field(key) {
                                            if f.is_readonly {
                                                let kpos = self.sm.byte_to_pos(
                                                    self.source,
                                                    usize::from(item.value.range().start()),
                                                );
                                                self.diags.push(Diagnostic::error(
                                                    kpos.line,
                                                    kpos.column,
                                                    ErrorCode::E002,
                                                    format!("Cannot update ReadOnly key '{key}' on TypedDict '{}'", shape.name),
                                                    None,
                                                ));
                                            } else {
                                                let vt = self.infer_expr(&item.value, Some(&f.ty));
                                                if !self.env.is_assignable(&vt, &f.ty) {
                                                    let kpos = self.sm.byte_to_pos(
                                                        self.source,
                                                        usize::from(item.value.range().start()),
                                                    );
                                                    self.diags.push(Diagnostic::error(
                                                        kpos.line,
                                                        kpos.column,
                                                        ErrorCode::E001,
                                                        format!(
                                                            "TypedDict '{}' key '{key}' expects '{}', got '{vt}'",
                                                            shape.name, f.ty
                                                        ),
                                                        None,
                                                    ));
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        return PysType::NoneType;
                    } else if mname == "get" {
                        if let Some(Expr::StringLiteral(sl)) = c.arguments.args.first() {
                            if let Some(f) = shape.get_field(sl.value.to_str()) {
                                return if let Some(def_ty) = arg_tys.get(1) {
                                    PysType::union(vec![f.ty.clone(), def_ty.clone()])
                                } else if f.has_default {
                                    PysType::optional(f.ty.clone())
                                } else {
                                    f.ty.clone()
                                };
                            }
                        }
                    }
                }
                PysType::Dict(k_ty, v_ty) => {
                    let arg_tys: Vec<PysType> = c
                        .arguments
                        .args
                        .iter()
                        .map(|a| self.infer_expr(a, None))
                        .collect();
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    match mname {
                        "get" => {
                            return if let Some(default_ty) = arg_tys.get(1) {
                                PysType::union(vec![(**v_ty).clone(), default_ty.clone()])
                            } else {
                                PysType::optional((**v_ty).clone())
                            };
                        }
                        "pop" => {
                            return if let Some(default_ty) = arg_tys.get(1) {
                                PysType::union(vec![(**v_ty).clone(), default_ty.clone()])
                            } else {
                                (**v_ty).clone()
                            };
                        }
                        "keys" => return PysType::List(k_ty.clone()),
                        "values" => return PysType::List(v_ty.clone()),
                        "items" => {
                            return PysType::List(Box::new(PysType::Tuple(vec![
                                (**k_ty).clone(),
                                (**v_ty).clone(),
                            ])))
                        }
                        "copy" => return PysType::Dict(k_ty.clone(), v_ty.clone()),
                        "clear" | "update" => return PysType::NoneType,
                        _ => {}
                    }
                }
                PysType::List(elem_ty) => {
                    if mname == "append" {
                        if let Some(arg) = c.arguments.args.first() {
                            let at = self.infer_expr(arg, Some(elem_ty));
                            if self.strict_mode {
                                self.validate_assignment_value(
                                    arg,
                                    &at,
                                    elem_ty,
                                    usize::from(arg.range().start()),
                                );
                            }
                        }
                        return PysType::NoneType;
                    }
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    match mname {
                        "pop" => return (**elem_ty).clone(),
                        "copy" => return PysType::List(elem_ty.clone()),
                        "count" | "index" => return PysType::Int,
                        "clear" | "sort" | "reverse" | "extend" | "insert" | "remove" => {
                            return PysType::NoneType
                        }
                        _ => {}
                    }
                }
                PysType::Str => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    match mname {
                        "strip" | "lstrip" | "rstrip" | "lower" | "upper" | "title"
                        | "capitalize" | "replace" | "join" | "format" => return PysType::Str,
                        "split" | "rsplit" | "splitlines" => {
                            return PysType::List(Box::new(PysType::Str))
                        }
                        "startswith" | "endswith" | "isdigit" | "isalpha" | "isalnum"
                        | "isspace" | "islower" | "isupper" => return PysType::Bool,
                        "find" | "rfind" | "index" | "rindex" | "count" => return PysType::Int,
                        "encode" => return PysType::Bytes,
                        _ => {}
                    }
                }
                PysType::Set(elem_ty) => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    match mname {
                        "pop" => return (**elem_ty).clone(),
                        "copy" => return PysType::Set(elem_ty.clone()),
                        "add" | "discard" | "remove" | "clear" | "update" => {
                            return PysType::NoneType
                        }
                        _ => {}
                    }
                }
                PysType::Class(cname) if cname == "TextIO" || cname == "BinaryIO" => {
                    for arg in &c.arguments.args {
                        self.infer_expr(arg, None);
                    }
                    for kw in &c.arguments.keywords {
                        self.infer_expr(&kw.value, None);
                    }
                    let is_bin = cname == "BinaryIO";
                    match mname {
                        "read" | "readline" => {
                            return if is_bin { PysType::Bytes } else { PysType::Str }
                        }
                        "readlines" => {
                            return PysType::List(Box::new(if is_bin {
                                PysType::Bytes
                            } else {
                                PysType::Str
                            }))
                        }
                        "write" => return PysType::Int,
                        "close" | "flush" => return PysType::NoneType,
                        _ => {}
                    }
                }
                _ => {}
            }

            if let Some(cname) = receiver_ty.class_name() {
                if let Some(ovs) = self.lookup_method_overloads(cname, mname) {
                    return self.resolve_overload_call(
                        &ovs,
                        c,
                        Some(&receiver_ty),
                        mname,
                        call_pos.line,
                        call_pos.column,
                    );
                }
            }
            let is_class_receiver = matches!(
                attr.value.as_ref(),
                Expr::Name(n)
                    if self.env.classes.contains_key(n.id.as_str())
                        || self.env.dataclasses.contains_key(n.id.as_str())
            );
            let method_subst = match &receiver_ty {
                PysType::GenericClass(cname, targs) => self.env.generic_subst_map(cname, targs),
                _ => std::collections::HashMap::new(),
            };
            let method_sig = match &receiver_ty {
                PysType::Class(cname) | PysType::GenericClass(cname, _) => self
                    .env
                    .lookup_class_method(cname, mname)
                    .filter(|sig| sig.method_kind != MethodKind::Property)
                    .cloned(),
                PysType::Protocol(proto) => proto
                    .methods
                    .get(mname)
                    .filter(|sig| sig.method_kind != MethodKind::Property)
                    .cloned(),
                _ => None,
            };
            if let Some(mut sig) = method_sig {
                if !method_subst.is_empty() {
                    for p in &mut sig.params {
                        p.ty = p.ty.substitute(&method_subst);
                    }
                    if let Some(vt) = sig.vararg_ty.as_mut() {
                        *vt = vt.substitute(&method_subst);
                    }
                    if let Some(kt) = sig.kwarg_ty.as_mut() {
                        *kt = kt.substitute(&method_subst);
                    }
                    sig.return_type = sig.return_type.substitute(&method_subst);
                }
                let non_self: Vec<&ParamSig> = sig
                    .params
                    .iter()
                    .enumerate()
                    .filter(|(idx, p)| {
                        let strip_first = sig.method_kind == MethodKind::ClassMethod
                            || (!is_class_receiver && sig.method_kind == MethodKind::Instance);
                        !(strip_first && *idx == 0 && (p.name == "self" || p.name == "cls"))
                    })
                    .map(|(_, p)| p)
                    .collect();
                let pos_params: Vec<&ParamSig> =
                    non_self.iter().copied().filter(|p| !p.is_kwonly).collect();
                let has_kw_unpack = c.arguments.keywords.iter().any(|kw| kw.arg.is_none());
                let has_pos_unpack = c
                    .arguments
                    .args
                    .iter()
                    .any(|a| matches!(a, Expr::Starred(_)));
                if self.strict_mode {
                    let mut bound: std::collections::HashSet<&str> =
                        std::collections::HashSet::new();
                    for i in 0..c.arguments.args.len() {
                        if let Some(p) = pos_params.get(i) {
                            bound.insert(p.name.as_str());
                        }
                    }
                    if !sig.is_variadic
                        && !has_pos_unpack
                        && c.arguments.args.len() > pos_params.len()
                    {
                        self.diags.push(Diagnostic::error(
                            call_pos.line,
                            call_pos.column,
                            ErrorCode::E006,
                            format!(
                                "Method '{}' expects at most {} positional argument(s), got {}",
                                mname,
                                pos_params.len(),
                                c.arguments.args.len()
                            ),
                            None,
                        ));
                    }
                    for kw in &c.arguments.keywords {
                        if let Some(k) = &kw.arg {
                            let kname = k.as_str();
                            let kw_pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(kw.range().start()));
                            if !non_self.iter().any(|p| p.name == kname) {
                                if !sig.has_kwargs {
                                    self.diags.push(Diagnostic::error(
                                        kw_pos.line,
                                        kw_pos.column,
                                        ErrorCode::E006,
                                        format!(
                                            "Unexpected keyword argument '{}' for method '{}'",
                                            kname, mname
                                        ),
                                        None,
                                    ));
                                }
                            } else if !bound.insert(kname) {
                                self.diags.push(Diagnostic::error(
                                    kw_pos.line,
                                    kw_pos.column,
                                    ErrorCode::E006,
                                    format!(
                                        "Multiple values for argument '{}' in method '{}'",
                                        kname, mname
                                    ),
                                    None,
                                ));
                            }
                        }
                    }
                    if !has_kw_unpack && !has_pos_unpack {
                        for p in &non_self {
                            if !p.has_default && !bound.contains(p.name.as_str()) {
                                self.diags.push(Diagnostic::error(
                                    call_pos.line,
                                    call_pos.column,
                                    ErrorCode::E006,
                                    format!(
                                        "Missing required argument '{}' in method '{}'",
                                        p.name, mname
                                    ),
                                    None,
                                ));
                            }
                        }
                    }
                }
                for (i, arg) in c.arguments.args.iter().enumerate() {
                    let exp = pos_params.get(i).map(|p| &p.ty).or(sig.vararg_ty.as_ref());
                    let at = self.infer_expr(arg, exp);
                    if self.strict_mode && !matches!(arg, Expr::Starred(_)) {
                        if let Some(exp_ty) = exp {
                            self.validate_assignment_value(
                                arg,
                                &at,
                                exp_ty,
                                usize::from(arg.range().start()),
                            );
                        }
                    }
                }
                for kw in &c.arguments.keywords {
                    let exp = kw.arg.as_ref().and_then(|k| {
                        non_self
                            .iter()
                            .find(|p| p.name == k.as_str())
                            .map(|p| &p.ty)
                            .or_else(|| match sig.kwarg_ty.as_ref() {
                                Some(PysType::Object(shape)) => {
                                    shape.get_field(k.as_str()).map(|f| &f.ty)
                                }
                                other => other,
                            })
                    });
                    let resolved_m_kw_exp = exp.map(|e| self.resolve_imported_type(e));
                    let at = self.infer_expr(&kw.value, resolved_m_kw_exp.as_ref());
                    if self.strict_mode {
                        if let Some(exp_ty) = exp {
                            self.validate_assignment_value(
                                &kw.value,
                                &at,
                                exp_ty,
                                usize::from(kw.value.range().start()),
                            );
                        }
                    }
                }
                return if sig.return_type == PysType::Unknown {
                    PysType::Any
                } else if matches!(receiver_ty, PysType::Class(_)) {
                    subst_self(&sig.return_type, &receiver_ty)
                } else {
                    sig.return_type
                };
            }
        }

        // General callable expression (including strict `Callable[[A, B], R]` checking)
        let callee_ty = self.infer_expr(&c.func, None);
        if let PysType::Callable {
            params,
            ret,
            min_params,
        } = callee_ty
        {
            let has_pos_unpack = c
                .arguments
                .args
                .iter()
                .any(|a| matches!(a, Expr::Starred(_)));
            let got = c.arguments.args.len();
            let bad_arity = match min_params {
                Some(min_p) => got < min_p || got > params.len(),
                None => got != params.len(),
            };
            if self.strict_mode && !params.is_empty() && !has_pos_unpack && bad_arity {
                self.diags.push(Diagnostic::error(
                    call_pos.line,
                    call_pos.column,
                    ErrorCode::E006,
                    format!(
                        "Callable expects {} argument(s), got {}",
                        params.len(),
                        c.arguments.args.len()
                    ),
                    None,
                ));
            }
            for (i, arg) in c.arguments.args.iter().enumerate() {
                let exp = params.get(i);
                let at = self.infer_expr(arg, exp);
                if self.strict_mode {
                    if let Some(exp_ty) = exp {
                        self.validate_assignment_value(
                            arg,
                            &at,
                            exp_ty,
                            usize::from(arg.range().start()),
                        );
                    }
                }
            }
            for kw in &c.arguments.keywords {
                self.infer_expr(&kw.value, None);
            }
            return *ret;
        }
        let arg_types: Vec<PysType> = c
            .arguments
            .args
            .iter()
            .map(|arg| self.infer_expr(arg, None))
            .collect();
        for kw in &c.arguments.keywords {
            self.infer_expr(&kw.value, None);
        }
        match callee_ty {
            PysType::GenericClass(cname, targs) => {
                let is_sub_ctor = matches!(c.func.as_ref(), Expr::Subscript(_));
                let sm = self.env.generic_subst_map(&cname, &targs);
                if is_sub_ctor {
                    if self.strict_mode {
                        if let Some(init_sig) =
                            self.env.lookup_class_method(&cname, "__init__").cloned()
                        {
                            let non_self: Vec<&ParamSig> = init_sig
                                .params
                                .iter()
                                .enumerate()
                                .filter(|(idx, p)| !(*idx == 0 && p.name == "self"))
                                .map(|(_, p)| p)
                                .collect();
                            for (i, at) in arg_types.iter().enumerate() {
                                if let Some(p) = non_self.get(i) {
                                    let exp = p.ty.substitute(&sm);
                                    self.validate_assignment_value(
                                        &c.arguments.args[i],
                                        at,
                                        &exp,
                                        usize::from(c.arguments.args[i].range().start()),
                                    );
                                }
                            }
                        }
                    }
                    return PysType::GenericClass(cname, targs);
                }
                if let Some(sig) = self.env.lookup_class_method(&cname, "__call__") {
                    if sig.return_type != PysType::Unknown {
                        return subst_self(
                            &sig.return_type.substitute(&sm),
                            &PysType::GenericClass(cname, targs),
                        );
                    }
                }
                PysType::GenericClass(cname, targs)
            }
            PysType::Class(cname) => {
                let is_ctor = match c.func.as_ref() {
                    Expr::Name(n) => {
                        self.env.classes.contains_key(n.id.as_str())
                            || self.env.dataclasses.contains_key(n.id.as_str())
                            || self.env.enums.contains_key(n.id.as_str())
                    }
                    Expr::Attribute(a) => matches!(
                        a.value.as_ref(),
                        Expr::Name(m) if matches!(self.env.lookup(m.id.as_str()).map(|b| &b.ty), Some(PysType::Module(_)))
                    ),
                    _ => false,
                };
                if is_ctor {
                    if let Some(tps) = self.env.class_type_params.get(&cname).cloned() {
                        if let Some(init_sig) = self.env.lookup_class_method(&cname, "__init__") {
                            let non_self: Vec<&ParamSig> = init_sig
                                .params
                                .iter()
                                .enumerate()
                                .filter(|(idx, p)| !(*idx == 0 && p.name == "self"))
                                .map(|(_, p)| p)
                                .collect();
                            let mut tv_binds = std::collections::HashMap::new();
                            for (i, at) in arg_types.iter().enumerate() {
                                if let Some(p) = non_self.get(i) {
                                    PysType::unify_type_vars(&p.ty, at, &mut tv_binds);
                                }
                            }
                            if !tv_binds.is_empty() {
                                let inferred: Vec<PysType> = tps
                                    .iter()
                                    .map(|tp| tv_binds.get(tp).cloned().unwrap_or(PysType::Any))
                                    .collect();
                                return PysType::GenericClass(cname, inferred);
                            }
                        }
                    }
                } else if let Some(sig) = self.env.lookup_class_method(&cname, "__call__") {
                    if sig.return_type != PysType::Unknown {
                        return subst_self(&sig.return_type, &PysType::Class(cname));
                    }
                }
                PysType::Class(cname)
            }
            _ => PysType::Any,
        }
    }

    fn lookup_binop_dunder(
        &self,
        lt: &PysType,
        rt: &PysType,
        fwd: &str,
        rev: &str,
    ) -> Option<PysType> {
        if let PysType::Class(c) = lt {
            if let Some(sig) = self.env.lookup_class_method(c, fwd) {
                return Some(sig.return_type.clone());
            }
        }
        if let PysType::Class(rc) = rt {
            if let Some(sig) = self.env.lookup_class_method(rc, rev) {
                return Some(sig.return_type.clone());
            }
        }
        None
    }

    fn check_binop(
        &mut self,
        lt: &PysType,
        op: Operator,
        rt: &PysType,
        byte_offset: usize,
    ) -> PysType {
        let lt_u = match lt {
            PysType::NewType(_, b) => b.as_ref(),
            PysType::TypeVar(name) => self
                .env
                .type_vars
                .get(name)
                .and_then(|tv| tv.bound.as_ref())
                .unwrap_or(lt),
            other => other,
        };
        let rt_u = match rt {
            PysType::NewType(_, b) => b.as_ref(),
            PysType::TypeVar(name) => self
                .env
                .type_vars
                .get(name)
                .and_then(|tv| tv.bound.as_ref())
                .unwrap_or(rt),
            other => other,
        };
        let (lt, rt) = (lt_u, rt_u);
        if type_contains_any(lt) || type_contains_any(rt) {
            return PysType::Any;
        }
        let is_int_enum = |t: &PysType| -> bool {
            matches!(t, PysType::Class(c) if self.env.enums.get(c) == Some(&PysType::Int))
        };
        let is_num = |t: &PysType| -> bool { t.is_numeric() || is_int_enum(t) };
        let is_int_like =
            |t: &PysType| -> bool { matches!(t, PysType::Int | PysType::Bool) || is_int_enum(t) };
        match op {
            Operator::Add => {
                if is_num(lt) && is_num(rt) {
                    if lt.contains_float() || rt.contains_float() {
                        PysType::Float
                    } else {
                        PysType::Int
                    }
                } else if *lt == PysType::Str && *rt == PysType::Str {
                    PysType::Str
                } else if *lt == PysType::Bytes && *rt == PysType::Bytes {
                    PysType::Bytes
                } else if let (Some(a), Some(b)) =
                    (list_elem_if_all_lists(lt), list_elem_if_all_lists(rt))
                {
                    PysType::List(Box::new(PysType::union(vec![a, b])))
                } else if let (PysType::Tuple(a), PysType::Tuple(b)) = (lt, rt) {
                    let mut out = a.clone();
                    out.extend(b.iter().cloned());
                    PysType::Tuple(out)
                } else if let (PysType::VarTuple(a), PysType::VarTuple(b)) = (lt, rt) {
                    PysType::VarTuple(Box::new(PysType::union(vec![(**a).clone(), (**b).clone()])))
                } else if let (PysType::Tuple(a), PysType::VarTuple(b)) = (lt, rt) {
                    let mut elems = a.clone();
                    elems.push((**b).clone());
                    PysType::VarTuple(Box::new(PysType::union(elems)))
                } else if let (PysType::VarTuple(a), PysType::Tuple(b)) = (lt, rt) {
                    let mut elems = vec![(**a).clone()];
                    elems.extend(b.iter().cloned());
                    PysType::VarTuple(Box::new(PysType::union(elems)))
                } else if let Some(ret) = self.lookup_binop_dunder(lt, rt, "__add__", "__radd__") {
                    ret
                } else {
                    if self.strict_mode {
                        let pos = self.sm.byte_to_pos(self.source, byte_offset);
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E001,
                            format!("Unsupported operand types for '+': '{}' and '{}'", lt, rt),
                            Some(
                                "Convert operands to compatible types (e.g. str(...) or int(...))"
                                    .to_string(),
                            ),
                        ));
                    }
                    PysType::Any
                }
            }
            Operator::Sub | Operator::Mult | Operator::FloorDiv | Operator::Mod | Operator::Pow => {
                if op == Operator::Mult {
                    if (*lt == PysType::Str && matches!(rt, PysType::Int | PysType::Bool))
                        || (matches!(lt, PysType::Int | PysType::Bool) && *rt == PysType::Str)
                    {
                        return PysType::Str;
                    }
                    if (*lt == PysType::Bytes && matches!(rt, PysType::Int | PysType::Bool))
                        || (matches!(lt, PysType::Int | PysType::Bool) && *rt == PysType::Bytes)
                    {
                        return PysType::Bytes;
                    }
                    if let (PysType::List(inner), PysType::Int | PysType::Bool) = (lt, rt) {
                        return PysType::List(inner.clone());
                    }
                    if let (PysType::Int | PysType::Bool, PysType::List(inner)) = (lt, rt) {
                        return PysType::List(inner.clone());
                    }
                }
                if op == Operator::Mod && *lt == PysType::Str {
                    return PysType::Str;
                }
                if op == Operator::Mod && *lt == PysType::Bytes {
                    return PysType::Bytes;
                }
                if op == Operator::Sub {
                    if let (PysType::Set(a), PysType::Set(_)) = (lt, rt) {
                        return PysType::Set(a.clone());
                    }
                }
                if is_num(lt) && is_num(rt) {
                    if lt.contains_float() || rt.contains_float() {
                        PysType::Float
                    } else {
                        PysType::Int
                    }
                } else if let Some((fwd, rev)) = match op {
                    Operator::Sub => Some(("__sub__", "__rsub__")),
                    Operator::Mult => Some(("__mul__", "__rmul__")),
                    Operator::FloorDiv => Some(("__floordiv__", "__rfloordiv__")),
                    Operator::Mod => Some(("__mod__", "__rmod__")),
                    Operator::Pow => Some(("__pow__", "__rpow__")),
                    _ => None,
                } {
                    if let Some(ret) = self.lookup_binop_dunder(lt, rt, fwd, rev) {
                        return ret;
                    }
                    if self.strict_mode {
                        let pos = self.sm.byte_to_pos(self.source, byte_offset);
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E001,
                            format!("Unsupported numeric operands: '{}' and '{}'", lt, rt),
                            None,
                        ));
                    }
                    PysType::Any
                } else {
                    PysType::Any
                }
            }
            Operator::Div => {
                if is_num(lt) && is_num(rt) {
                    PysType::Float
                } else if matches!(
                    lt,
                    PysType::Class(ref c)
                        if (matches!(
                            c.as_str(),
                            "Path"
                                | "PurePath"
                                | "PosixPath"
                                | "WindowsPath"
                                | "PurePosixPath"
                                | "PureWindowsPath"
                        ) || self.env.is_subclass(c, "PurePath")
                            || self.env.is_subclass(c, "Path"))
                            && matches!(
                                rt,
                                PysType::Str | PysType::Any | PysType::Unknown | PysType::Class(_)
                            )
                ) {
                    lt.clone()
                } else if let PysType::Class(ref c) = lt {
                    if let Some(sig) = self.env.lookup_class_method(c, "__truediv__") {
                        sig.return_type.clone()
                    } else if let PysType::Class(ref rc) = rt {
                        if let Some(rsig) = self.env.lookup_class_method(rc, "__rtruediv__") {
                            rsig.return_type.clone()
                        } else {
                            if self.strict_mode {
                                let pos = self.sm.byte_to_pos(self.source, byte_offset);
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    format!("Unsupported operands for '/': '{}' and '{}'", lt, rt),
                                    None,
                                ));
                            }
                            PysType::Float
                        }
                    } else {
                        if self.strict_mode {
                            let pos = self.sm.byte_to_pos(self.source, byte_offset);
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E001,
                                format!("Unsupported operands for '/': '{}' and '{}'", lt, rt),
                                None,
                            ));
                        }
                        PysType::Float
                    }
                } else if let PysType::Class(ref rc) = rt {
                    if let Some(rsig) = self.env.lookup_class_method(rc, "__rtruediv__") {
                        rsig.return_type.clone()
                    } else {
                        if self.strict_mode {
                            let pos = self.sm.byte_to_pos(self.source, byte_offset);
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E001,
                                format!("Unsupported operands for '/': '{}' and '{}'", lt, rt),
                                None,
                            ));
                        }
                        PysType::Float
                    }
                } else {
                    if self.strict_mode {
                        let pos = self.sm.byte_to_pos(self.source, byte_offset);
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E001,
                            format!("Unsupported operands for '/': '{}' and '{}'", lt, rt),
                            None,
                        ));
                    }
                    PysType::Float
                }
            }
            Operator::LShift
            | Operator::RShift
            | Operator::BitAnd
            | Operator::BitOr
            | Operator::BitXor => {
                if is_int_like(lt) && is_int_like(rt) {
                    PysType::Int
                } else if matches!(op, Operator::BitAnd | Operator::BitOr | Operator::BitXor)
                    && matches!((lt, rt), (PysType::Set(_), PysType::Set(_)))
                {
                    if let (PysType::Set(a), PysType::Set(b)) = (lt, rt) {
                        PysType::Set(Box::new(PysType::union(vec![(**a).clone(), (**b).clone()])))
                    } else {
                        PysType::Any
                    }
                } else if let Some((fwd, rev)) = match op {
                    Operator::LShift => Some(("__lshift__", "__rlshift__")),
                    Operator::RShift => Some(("__rshift__", "__rrshift__")),
                    Operator::BitAnd => Some(("__and__", "__rand__")),
                    Operator::BitOr => Some(("__or__", "__ror__")),
                    Operator::BitXor => Some(("__xor__", "__rxor__")),
                    _ => None,
                } {
                    if let Some(ret) = self.lookup_binop_dunder(lt, rt, fwd, rev) {
                        ret
                    } else {
                        if self.strict_mode {
                            let pos = self.sm.byte_to_pos(self.source, byte_offset);
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E001,
                                format!(
                                    "Bitwise operation requires 'int', got '{}' and '{}'",
                                    lt, rt
                                ),
                                None,
                            ));
                        }
                        PysType::Int
                    }
                } else {
                    PysType::Int
                }
            }
            Operator::MatMult => PysType::Any,
        }
    }

    fn register_pep695_type_param(&mut self, tp: &ruff_python_ast::TypeParam) -> Option<String> {
        use crate::frontend::types::{TypeVarDef, Variance};
        match tp {
            ruff_python_ast::TypeParam::TypeVar(tv) => {
                let name = tv.name.to_string();
                let bound = tv.bound.as_deref().map(|b| self.resolve_type_expr(b));
                let default = tv.default.as_deref().map(|d| self.resolve_type_expr(d));
                let mut constraints = Vec::new();
                let actual_bound = match bound {
                    Some(PysType::Tuple(elts)) if elts.len() >= 2 => {
                        constraints = elts;
                        None
                    }
                    other => other,
                };
                self.env.type_vars.insert(
                    name.clone(),
                    TypeVarDef {
                        name: name.clone(),
                        bound: actual_bound,
                        constraints,
                        variance: Variance::Invariant,
                        infer_variance: true,
                        default,
                        is_param_spec: false,
                        is_tuple: false,
                    },
                );
                self.active_type_params.push(name.clone());
                Some(name)
            }
            ruff_python_ast::TypeParam::ParamSpec(ps) => {
                let name = ps.name.to_string();
                let default = ps.default.as_deref().map(|d| self.resolve_type_expr(d));
                self.env.type_vars.insert(
                    name.clone(),
                    TypeVarDef {
                        name: name.clone(),
                        bound: None,
                        constraints: Vec::new(),
                        variance: Variance::Invariant,
                        infer_variance: false,
                        default,
                        is_param_spec: true,
                        is_tuple: false,
                    },
                );
                self.active_type_params.push(name.clone());
                Some(name)
            }
            ruff_python_ast::TypeParam::TypeVarTuple(tvt) => {
                let name = tvt.name.to_string();
                let default = tvt.default.as_deref().map(|d| self.resolve_type_expr(d));
                self.env.type_vars.insert(
                    name.clone(),
                    TypeVarDef {
                        name: name.clone(),
                        bound: None,
                        constraints: Vec::new(),
                        variance: Variance::Invariant,
                        infer_variance: false,
                        default,
                        is_param_spec: false,
                        is_tuple: true,
                    },
                );
                self.active_type_params.push(name.clone());
                Some(name)
            }
        }
    }

    fn register_legacy_type_var(
        &mut self,
        lhs_name: &str,
        helper_name: &str,
        call: &ast::ExprCall,
        byte_offset: usize,
    ) -> PysType {
        use crate::frontend::types::{TypeVarDef, Variance};
        let pos = self.sm.byte_to_pos(self.source, byte_offset);
        let is_param_spec = helper_name == "ParamSpec";
        let is_tuple = helper_name == "TypeVarTuple";

        if self.strict_mode {
            if let Some(Expr::StringLiteral(sl)) = call.arguments.args.first() {
                if sl.value.to_str() != lhs_name {
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        format!(
                            "{helper_name} name '{}' does not match variable name '{lhs_name}'",
                            sl.value.to_str()
                        ),
                        None,
                    ));
                }
            }
        }

        let constraints: Vec<PysType> = if helper_name == "TypeVar" && call.arguments.args.len() > 1
        {
            call.arguments.args[1..]
                .iter()
                .map(|a| self.resolve_type_expr(a))
                .collect()
        } else {
            Vec::new()
        };

        let mut bound = None;
        let mut default = None;
        let mut covariant = false;
        let mut contravariant = false;
        let mut infer_variance = false;
        for kw in &call.arguments.keywords {
            match kw.arg.as_deref() {
                Some("bound") => bound = Some(self.resolve_type_expr(&kw.value)),
                Some("default") => default = Some(self.resolve_type_expr(&kw.value)),
                Some("covariant") => {
                    covariant = matches!(&kw.value, Expr::BooleanLiteral(b) if b.value);
                }
                Some("contravariant") => {
                    contravariant = matches!(&kw.value, Expr::BooleanLiteral(b) if b.value);
                }
                Some("infer_variance") => {
                    infer_variance = matches!(&kw.value, Expr::BooleanLiteral(b) if b.value);
                }
                _ => {}
            }
        }

        if self.strict_mode && helper_name == "TypeVar" {
            for c in &constraints {
                if c.contains_type_var() {
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        format!("TypeVar '{lhs_name}' constraint cannot contain a TypeVar: '{c}'"),
                        None,
                    ));
                }
            }
            if bound.is_some() && !constraints.is_empty() {
                self.diags.push(Diagnostic::error(
                    pos.line,
                    pos.column,
                    ErrorCode::E001,
                    format!("TypeVar '{lhs_name}' cannot specify both 'bound' and constraints"),
                    None,
                ));
            }
            if constraints.len() == 1 {
                self.diags.push(Diagnostic::error(
                    pos.line,
                    pos.column,
                    ErrorCode::E001,
                    format!("TypeVar '{lhs_name}' must have at least 2 type constraints"),
                    None,
                ));
            }
            if covariant && contravariant {
                self.diags.push(Diagnostic::error(
                    pos.line,
                    pos.column,
                    ErrorCode::E001,
                    format!("TypeVar '{lhs_name}' cannot be both covariant and contravariant"),
                    None,
                ));
            }
        }
        if self.strict_mode && is_tuple && (bound.is_some() || covariant || contravariant) {
            self.diags.push(Diagnostic::error(
                pos.line,
                pos.column,
                ErrorCode::E001,
                format!(
                    "TypeVarTuple '{lhs_name}' cannot specify bound, covariant, or contravariant"
                ),
                None,
            ));
        }

        let variance = if covariant {
            Variance::Covariant
        } else if contravariant {
            Variance::Contravariant
        } else {
            Variance::Invariant
        };

        let tv_def = TypeVarDef {
            name: lhs_name.to_string(),
            bound,
            constraints,
            variance,
            infer_variance,
            default: default.clone(),
            is_param_spec,
            is_tuple,
        };
        if self.strict_mode {
            if let Some(def_ty) = &default {
                if let Err(reason) = self.env.check_type_var_satisfies(def_ty, &tv_def) {
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        format!("Invalid default for TypeVar '{lhs_name}': {reason}"),
                        None,
                    ));
                }
            }
        }
        self.env.type_vars.insert(lhs_name.to_string(), tv_def);
        if is_param_spec {
            PysType::ParamSpec(lhs_name.to_string())
        } else {
            PysType::TypeVar(lhs_name.to_string())
        }
    }

    fn validate_type_params_args(
        &mut self,
        name: &str,
        params: &[String],
        args: &[PysType],
        byte_offset: usize,
    ) {
        let pos = self.sm.byte_to_pos(self.source, byte_offset);
        let has_tuple = params
            .iter()
            .any(|p| self.env.type_vars.get(p).is_some_and(|tv| tv.is_tuple));
        if !has_tuple {
            let min_required = params
                .iter()
                .filter(|p| {
                    self.env
                        .type_vars
                        .get(p.as_str())
                        .is_none_or(|tv| tv.default.is_none())
                })
                .count();
            if args.len() > params.len() || args.len() < min_required {
                self.diags.push(Diagnostic::error(
                    pos.line,
                    pos.column,
                    ErrorCode::E001,
                    format!(
                        "'{name}' expects {} type argument(s), got {}",
                        params.len(),
                        args.len()
                    ),
                    None,
                ));
                return;
            }
        }
        for (p, a) in params.iter().zip(args.iter()) {
            if let Some(tv_def) = self.env.type_vars.get(p) {
                if let Err(reason) = self.env.check_type_var_satisfies(a, tv_def) {
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        reason,
                        None,
                    ));
                }
            }
        }
    }

    /// Resolve any Python/Sabik type annotation expression, including native `Expr::Dict` inline shapes
    /// (`{ name: str, age: int }` and `{"from": str, "class": str}`)!
    fn resolve_type_expr(&mut self, expr: &Expr) -> PysType {
        self.resolve_type_expr_d(expr, 0)
    }

    fn resolve_type_expr_d(&mut self, expr: &Expr, depth: usize) -> PysType {
        if depth > 16 {
            return PysType::Any;
        }
        match expr {
            Expr::StringLiteral(sl) => {
                let txt = sl.value.to_str();
                if let Ok(parsed) = crate::frontend::parser::parse_module_py314(txt, txt) {
                    if parsed.module.body.len() == 1 {
                        if let Stmt::Expr(e) = &parsed.module.body[0] {
                            return self.resolve_type_expr_d(&e.value, depth + 1);
                        }
                    }
                }
                if self.strict_mode {
                    let pos = self
                        .sm
                        .byte_to_pos(self.source, usize::from(sl.range().start()));
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        format!("Invalid forward reference type expression: {txt:?}"),
                        None,
                    ));
                }
                PysType::Any
            }
            Expr::Name(n) => match n.id.as_str() {
                "int" => PysType::Int,
                "float" => PysType::Float,
                "bool" => PysType::Bool,
                "str" => PysType::Str,
                "LiteralString" => PysType::Str,
                "bytes" | "bytearray" => PysType::Bytes,
                "None" => PysType::NoneType,
                "NoReturn" | "Never" => PysType::Never,
                "Any" => PysType::Any,
                "AnyStr" => PysType::TypeVar("AnyStr".to_string()),
                "Self" => PysType::SelfType,
                "i64_array" => PysType::I64Array,
                "f64_array" => PysType::F64Array,
                "list" | "List" => PysType::List(Box::new(PysType::Any)),
                "set" | "Set" | "frozenset" | "FrozenSet" | "AbstractSet" | "MutableSet" => {
                    PysType::Set(Box::new(PysType::Any))
                }
                "dict" | "Dict" | "Mapping" | "MutableMapping" => {
                    PysType::Dict(Box::new(PysType::Any), Box::new(PysType::Any))
                }
                "tuple" | "Tuple" => PysType::VarTuple(Box::new(PysType::Any)),
                "Sequence" | "MutableSequence" | "Iterable" | "Iterator" | "Collection"
                | "Reversible" | "Generator" => PysType::Sequence(Box::new(PysType::Any)),
                "Callable" => PysType::Callable {
                    params: vec![],
                    ret: Box::new(PysType::Any),
                    min_params: None,
                },
                "Generic" => {
                    if self.strict_mode {
                        let pos = self
                            .sm
                            .byte_to_pos(self.source, usize::from(n.range().start()));
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E001,
                            "Generic is not valid in a type annotation".to_string(),
                            None,
                        ));
                    }
                    PysType::Any
                }
                other => {
                    if self.active_type_params.iter().any(|t| t == other) {
                        PysType::TypeVar(other.to_string())
                    } else if let Some(alias) = self.env.type_aliases.get(other) {
                        alias.clone()
                    } else if let Some(b) = self.env.lookup(other) {
                        if matches!(b.ty, PysType::TypeVar(_) | PysType::ParamSpec(_)) {
                            b.ty.clone()
                        } else if let Some(shape) = self.env.interfaces.get(other) {
                            PysType::Object(shape.clone())
                        } else if let Some(proto) = self.env.protocols.get(other) {
                            PysType::Protocol(proto.clone())
                        } else if self.env.classes.contains_key(other)
                            || self.env.dataclasses.contains_key(other)
                            || self.env.named_tuples.contains_key(other)
                            || self.env.enums.contains_key(other)
                        {
                            PysType::Class(other.to_string())
                        } else if self.strict_mode
                            && matches!(
                                b.ty,
                                PysType::Module(_)
                                    | PysType::Int
                                    | PysType::Float
                                    | PysType::Bool
                                    | PysType::Str
                                    | PysType::Bytes
                                    | PysType::List(_)
                                    | PysType::Dict(_, _)
                                    | PysType::Set(_)
                                    | PysType::Tuple(_)
                                    | PysType::Literal(_)
                            )
                            && !matches!(other, "object" | "type" | "complex" | "slice")
                        {
                            let pos = self
                                .sm
                                .byte_to_pos(self.source, usize::from(n.range().start()));
                            self.diags.push(Diagnostic::error(
                                pos.line,
                                pos.column,
                                ErrorCode::E001,
                                format!(
                                    "'{other}' is a runtime value, not a valid type expression"
                                ),
                                None,
                            ));
                            PysType::Any
                        } else {
                            PysType::Class(other.to_string())
                        }
                    } else if let Some(shape) = self.env.interfaces.get(other) {
                        PysType::Object(shape.clone())
                    } else if let Some(proto) = self.env.protocols.get(other) {
                        PysType::Protocol(proto.clone())
                    } else {
                        PysType::Class(other.to_string())
                    }
                }
            },
            Expr::NoneLiteral(_) => PysType::NoneType,
            Expr::BinOp(b) if b.op == Operator::BitOr => {
                if self.strict_mode
                    && (matches!(b.left.as_ref(), Expr::StringLiteral(_))
                        || matches!(b.right.as_ref(), Expr::StringLiteral(_)))
                {
                    let pos = self
                        .sm
                        .byte_to_pos(self.source, usize::from(b.range().start()));
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        "Cannot use '|' union operator directly with string forward reference"
                            .to_string(),
                        Some("Quote the entire union expression, e.g. \"A | int\"".to_string()),
                    ));
                }
                let l = self.resolve_type_expr_d(&b.left, depth + 1);
                let r = self.resolve_type_expr_d(&b.right, depth + 1);
                PysType::union(vec![l, r])
            }
            Expr::BinOp(b) if self.strict_mode => {
                let pos = self
                    .sm
                    .byte_to_pos(self.source, usize::from(b.range().start()));
                self.diags.push(Diagnostic::error(
                    pos.line,
                    pos.column,
                    ErrorCode::E001,
                    "Invalid binary operator in type annotation".to_string(),
                    None,
                ));
                PysType::Any
            }
            Expr::Subscript(s) => {
                if let Expr::Name(base) = s.value.as_ref() {
                    match base.id.as_str() {
                        "list" | "List" | "Deque" | "deque" => {
                            PysType::List(Box::new(self.resolve_type_expr_d(&s.slice, depth + 1)))
                        }
                        "Sequence" | "MutableSequence" | "Collection" | "Reversible" => {
                            PysType::Sequence(Box::new(
                                self.resolve_type_expr_d(&s.slice, depth + 1),
                            ))
                        }
                        "set" | "Set" | "frozenset" | "FrozenSet" | "AbstractSet"
                        | "MutableSet" => {
                            PysType::Set(Box::new(self.resolve_type_expr_d(&s.slice, depth + 1)))
                        }
                        "Optional" => {
                            if self.strict_mode && matches!(s.slice.as_ref(), Expr::Tuple(_)) {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    "Optional[...] accepts exactly 1 type argument".to_string(),
                                    None,
                                ));
                            }
                            PysType::optional(self.resolve_type_expr_d(&s.slice, depth + 1))
                        }
                        "Final" | "Required" | "NotRequired" | "ReadOnly" | "Unpack"
                        | "ClassVar" | "InitVar" => {
                            if self.strict_mode
                                && matches!(s.slice.as_ref(), Expr::Tuple(_))
                                && !matches!(base.id.as_str(), "Unpack")
                            {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    format!("{}[...] accepts exactly 1 type argument", base.id),
                                    None,
                                ));
                            }
                            self.resolve_type_expr_d(&s.slice, depth + 1)
                        }
                        "Annotated" => {
                            if self.strict_mode
                                && !matches!(s.slice.as_ref(), Expr::Tuple(t) if t.elts.len() >= 2)
                            {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    "Annotated[...] requires at least 2 arguments".to_string(),
                                    None,
                                ));
                            }
                            match s.slice.as_ref() {
                                Expr::Tuple(t) if !t.elts.is_empty() => {
                                    self.resolve_type_expr_d(&t.elts[0], depth + 1)
                                }
                                other => self.resolve_type_expr_d(other, depth + 1),
                            }
                        }
                        "AsyncGenerator" | "AsyncIterable" | "AsyncIterator" => {
                            let y = match s.slice.as_ref() {
                                Expr::Tuple(t) if !t.elts.is_empty() => {
                                    self.resolve_type_expr_d(&t.elts[0], depth + 1)
                                }
                                other => self.resolve_type_expr_d(other, depth + 1),
                            };
                            PysType::AsyncIterable(Box::new(y))
                        }
                        "Generator" | "Iterable" | "Iterator" => {
                            let y = match s.slice.as_ref() {
                                Expr::Tuple(t) if !t.elts.is_empty() => {
                                    self.resolve_type_expr_d(&t.elts[0], depth + 1)
                                }
                                other => self.resolve_type_expr_d(other, depth + 1),
                            };
                            PysType::Sequence(Box::new(y))
                        }
                        "TypeGuard" => {
                            if self.strict_mode && matches!(s.slice.as_ref(), Expr::Tuple(_)) {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    "TypeGuard[...] accepts exactly 1 type argument".to_string(),
                                    None,
                                ));
                            }
                            PysType::TypeGuard(Box::new(
                                self.resolve_type_expr_d(&s.slice, depth + 1),
                            ))
                        }
                        "TypeIs" => {
                            if self.strict_mode && matches!(s.slice.as_ref(), Expr::Tuple(_)) {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    "TypeIs[...] accepts exactly 1 type argument".to_string(),
                                    None,
                                ));
                            }
                            PysType::TypeIs(Box::new(self.resolve_type_expr_d(&s.slice, depth + 1)))
                        }
                        "Generic" => {
                            if self.strict_mode {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    "Generic[...] is not valid in a type annotation".to_string(),
                                    None,
                                ));
                            }
                            PysType::Any
                        }
                        "Concatenate" => {
                            if self.strict_mode {
                                match s.slice.as_ref() {
                                    Expr::Tuple(t) if t.elts.len() >= 2 => {
                                        let last = t.elts.last().unwrap();
                                        let last_is_ps = matches!(last, Expr::Name(n) if self.env.type_vars.get(n.id.as_str()).is_some_and(|tv| tv.is_param_spec) || matches!(self.env.type_aliases.get(n.id.as_str()), Some(PysType::ParamSpec(_))));
                                        if !last_is_ps {
                                            let pos = self.sm.byte_to_pos(
                                                self.source,
                                                usize::from(last.range().start()),
                                            );
                                            self.diags.push(Diagnostic::error(
                                                pos.line,
                                                pos.column,
                                                ErrorCode::E001,
                                                "Last argument to Concatenate[...] must be a ParamSpec".to_string(),
                                                None,
                                            ));
                                        }
                                    }
                                    _ => {
                                        let pos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(s.range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            pos.line,
                                            pos.column,
                                            ErrorCode::E001,
                                            "Concatenate[...] requires at least 2 arguments"
                                                .to_string(),
                                            None,
                                        ));
                                    }
                                }
                            }
                            PysType::Any
                        }
                        "Literal" => {
                            let parse_lit = |e: &Expr| -> Option<LiteralValue> {
                                match e {
                                    Expr::StringLiteral(sl) => {
                                        Some(LiteralValue::Str(sl.value.to_str().to_string()))
                                    }
                                    Expr::BooleanLiteral(bl) => Some(LiteralValue::Bool(bl.value)),
                                    Expr::NumberLiteral(nl) => match &nl.value {
                                        ast::Number::Int(i) => i.as_i64().map(LiteralValue::Int),
                                        _ => None,
                                    },
                                    Expr::UnaryOp(u) if u.op == UnaryOp::USub => {
                                        if let Expr::NumberLiteral(nl) = u.operand.as_ref() {
                                            if let ast::Number::Int(i) = &nl.value {
                                                return i
                                                    .as_i64()
                                                    .and_then(|v| v.checked_neg())
                                                    .map(LiteralValue::Int);
                                            }
                                        }
                                        None
                                    }
                                    _ => None,
                                }
                            };
                            let raw_elts: Vec<&Expr> = match s.slice.as_ref() {
                                Expr::Tuple(t) => t.elts.iter().collect(),
                                other => vec![other],
                            };
                            let mut vals = Vec::new();
                            for elt in raw_elts {
                                if let Some(lv) = parse_lit(elt) {
                                    vals.push(lv);
                                } else if matches!(
                                    elt,
                                    Expr::NoneLiteral(_)
                                        | Expr::BytesLiteral(_)
                                        | Expr::Attribute(_)
                                ) || matches!(elt, Expr::Subscript(sub) if matches!(sub.value.as_ref(), Expr::Name(n) if n.id.as_str() == "Literal"))
                                {
                                    // Allowed in Python typing Literal (None, bytes, enum members, nested Literal)
                                } else if self.strict_mode {
                                    let is_known_alias = matches!(elt, Expr::Name(n) if self.env.type_aliases.contains_key(n.id.as_str()));
                                    if !is_known_alias {
                                        let pos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(elt.range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            pos.line,
                                            pos.column,
                                            ErrorCode::E001,
                                            "Invalid argument inside Literal[...]".to_string(),
                                            Some("Literal accepts int, bool, str, bytes, None, or Enum members".to_string()),
                                        ));
                                    }
                                }
                            }
                            if vals.is_empty() {
                                PysType::Any
                            } else {
                                PysType::Literal(vals)
                            }
                        }
                        "Union" => {
                            if let Expr::Tuple(t) = s.slice.as_ref() {
                                let ts = t
                                    .elts
                                    .iter()
                                    .map(|e| self.resolve_type_expr_d(e, depth + 1))
                                    .collect();
                                PysType::union(ts)
                            } else {
                                self.resolve_type_expr_d(&s.slice, depth + 1)
                            }
                        }
                        "dict" | "Dict" | "Mapping" | "MutableMapping" | "DefaultDict"
                        | "defaultdict" => {
                            if let Expr::Tuple(t) = s.slice.as_ref() {
                                if t.elts.len() == 2 {
                                    let k = self.resolve_type_expr_d(&t.elts[0], depth + 1);
                                    let v = self.resolve_type_expr_d(&t.elts[1], depth + 1);
                                    return PysType::Dict(Box::new(k), Box::new(v));
                                }
                            }
                            PysType::Dict(Box::new(PysType::Any), Box::new(PysType::Any))
                        }
                        "tuple" | "Tuple" => {
                            let is_unpack = |e: &Expr| -> bool {
                                matches!(e, Expr::Starred(_))
                                    || matches!(e, Expr::Subscript(sub) if matches!(sub.value.as_ref(), Expr::Name(n) if n.id.as_str() == "Unpack"))
                            };
                            if let Expr::Tuple(t) = s.slice.as_ref() {
                                if t.elts.len() == 2
                                    && matches!(t.elts[1], Expr::EllipsisLiteral(_))
                                {
                                    let inner = self.resolve_type_expr_d(&t.elts[0], depth + 1);
                                    return PysType::VarTuple(Box::new(inner));
                                }
                                if t.elts.iter().filter(|e| {
                                    match e {
                                        Expr::Subscript(sub) => {
                                            if matches!(sub.value.as_ref(), Expr::Name(n) if n.id.as_str() == "Unpack") {
                                                matches!(sub.slice.as_ref(), Expr::Subscript(inner) if matches!(inner.slice.as_ref(), Expr::Tuple(it) if it.elts.len() == 2 && matches!(it.elts[1], Expr::EllipsisLiteral(_))))
                                            } else {
                                                false
                                            }
                                        }
                                        Expr::Starred(st) => {
                                            matches!(st.value.as_ref(), Expr::Subscript(inner) if matches!(inner.slice.as_ref(), Expr::Tuple(it) if it.elts.len() == 2 && matches!(it.elts[1], Expr::EllipsisLiteral(_))))
                                        }
                                        _ => false,
                                    }
                                }).count() > 1 && self.strict_mode {
                                    let pos = self.sm.byte_to_pos(self.source, usize::from(s.range().start()));
                                    self.diags.push(Diagnostic::error(
                                        pos.line,
                                        pos.column,
                                        ErrorCode::E001,
                                        "Multiple unbounded unpacked tuples are not allowed in tuple[...]".to_string(),
                                        None,
                                    ));
                                }
                                if t.elts.iter().any(is_unpack) {
                                    return PysType::VarTuple(Box::new(PysType::Any));
                                }
                                let ts = t
                                    .elts
                                    .iter()
                                    .map(|e| self.resolve_type_expr_d(e, depth + 1))
                                    .collect();
                                PysType::Tuple(ts)
                            } else if is_unpack(s.slice.as_ref()) {
                                PysType::VarTuple(Box::new(PysType::Any))
                            } else {
                                PysType::Tuple(vec![self.resolve_type_expr_d(&s.slice, depth + 1)])
                            }
                        }
                        "Callable" => {
                            if let Expr::Tuple(t) = s.slice.as_ref() {
                                if t.elts.len() == 2 {
                                    let first = &t.elts[0];
                                    let valid_first = matches!(
                                        first,
                                        Expr::List(_) | Expr::EllipsisLiteral(_)
                                    ) || matches!(first, Expr::Name(n) if self.env.type_vars.get(n.id.as_str()).is_some_and(|tv| tv.is_param_spec) || matches!(self.env.type_aliases.get(n.id.as_str()), Some(PysType::ParamSpec(_))))
                                        || matches!(first, Expr::Subscript(sub) if matches!(sub.value.as_ref(), Expr::Name(n) if n.id.as_str() == "Concatenate"));
                                    if self.strict_mode && !valid_first {
                                        let pos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(first.range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            pos.line,
                                            pos.column,
                                            ErrorCode::E001,
                                            "First argument to Callable[...] must be a parameter list, '...', ParamSpec, or Concatenate[...]".to_string(),
                                            None,
                                        ));
                                    }
                                    let params = match first {
                                        Expr::List(l) => l
                                            .elts
                                            .iter()
                                            .map(|e| {
                                                if self.strict_mode
                                                    && matches!(e, Expr::EllipsisLiteral(_))
                                                {
                                                    let pos = self.sm.byte_to_pos(
                                                        self.source,
                                                        usize::from(e.range().start()),
                                                    );
                                                    self.diags.push(Diagnostic::error(
                                                        pos.line,
                                                        pos.column,
                                                        ErrorCode::E001,
                                                        "'...' is not allowed inside Callable parameter list".to_string(),
                                                        None,
                                                    ));
                                                }
                                                self.resolve_type_expr_d(e, depth + 1)
                                            })
                                            .collect(),
                                        Expr::Subscript(sub) if matches!(sub.value.as_ref(), Expr::Name(n) if n.id.as_str() == "Concatenate") => {
                                            let _ = self.resolve_type_expr_d(first, depth + 1);
                                            vec![]
                                        }
                                        _ => vec![],
                                    };
                                    let ret = self.resolve_type_expr_d(&t.elts[1], depth + 1);
                                    return PysType::Callable {
                                        params,
                                        ret: Box::new(ret),
                                        min_params: None,
                                    };
                                } else if self.strict_mode {
                                    let pos = self
                                        .sm
                                        .byte_to_pos(self.source, usize::from(s.range().start()));
                                    self.diags.push(Diagnostic::error(
                                        pos.line,
                                        pos.column,
                                        ErrorCode::E001,
                                        "Callable[...] requires exactly 2 arguments".to_string(),
                                        None,
                                    ));
                                }
                            } else if self.strict_mode {
                                let pos = self
                                    .sm
                                    .byte_to_pos(self.source, usize::from(s.range().start()));
                                self.diags.push(Diagnostic::error(
                                    pos.line,
                                    pos.column,
                                    ErrorCode::E001,
                                    "Callable[...] requires exactly 2 arguments".to_string(),
                                    None,
                                ));
                            }
                            PysType::Callable {
                                params: vec![],
                                ret: Box::new(PysType::Any),
                                min_params: None,
                            }
                        }
                        "Type" | "type" => PysType::Class("type".to_string()),
                        other => {
                            let targs: Vec<PysType> = match s.slice.as_ref() {
                                Expr::Tuple(t) => t
                                    .elts
                                    .iter()
                                    .map(|e| self.resolve_type_expr_d(e, depth + 1))
                                    .collect(),
                                single => vec![self.resolve_type_expr_d(single, depth + 1)],
                            };
                            if let Some(aparams) = self.env.type_alias_params.get(other).cloned() {
                                if self.strict_mode {
                                    if aparams.is_empty() {
                                        let pos = self.sm.byte_to_pos(
                                            self.source,
                                            usize::from(s.range().start()),
                                        );
                                        self.diags.push(Diagnostic::error(
                                            pos.line,
                                            pos.column,
                                            ErrorCode::E001,
                                            format!(
                                                "Type alias '{other}' is not generic and cannot be subscripted"
                                            ),
                                            None,
                                        ));
                                    } else {
                                        self.validate_type_params_args(
                                            other,
                                            &aparams,
                                            &targs,
                                            usize::from(s.range().start()),
                                        );
                                    }
                                }
                                if let Some(al) = self.env.type_aliases.get(other).cloned() {
                                    let sm = self.env.alias_subst_map(other, &targs);
                                    return al.substitute(&sm);
                                }
                            }
                            if let Some(cparams) = self.env.class_type_params.get(other).cloned() {
                                if self.strict_mode {
                                    self.validate_type_params_args(
                                        other,
                                        &cparams,
                                        &targs,
                                        usize::from(s.range().start()),
                                    );
                                }
                            }
                            if self.env.classes.contains_key(other)
                                || self.env.dataclasses.contains_key(other)
                                || self.env.class_type_params.contains_key(other)
                            {
                                PysType::GenericClass(other.to_string(), targs)
                            } else if let Some(al) = self.env.type_aliases.get(other).cloned() {
                                if al.contains_type_var() {
                                    al
                                } else {
                                    PysType::GenericClass(other.to_string(), targs)
                                }
                            } else {
                                PysType::GenericClass(other.to_string(), targs)
                            }
                        }
                    }
                } else if let Expr::Attribute(at) = s.value.as_ref() {
                    let attr_name = at.attr.as_str();
                    let targs: Vec<PysType> = match s.slice.as_ref() {
                        Expr::Tuple(t) => t
                            .elts
                            .iter()
                            .map(|e| self.resolve_type_expr_d(e, depth + 1))
                            .collect(),
                        single => vec![self.resolve_type_expr_d(single, depth + 1)],
                    };
                    match attr_name {
                        "List" | "list" | "Deque" | "deque" if targs.len() == 1 => {
                            PysType::List(Box::new(targs[0].clone()))
                        }
                        "Sequence" | "MutableSequence" | "Iterable" | "Iterator" | "Collection"
                        | "Reversible" | "Generator"
                            if !targs.is_empty() =>
                        {
                            PysType::Sequence(Box::new(targs[0].clone()))
                        }
                        "Set" | "set" | "FrozenSet" | "frozenset" | "AbstractSet"
                        | "MutableSet"
                            if targs.len() == 1 =>
                        {
                            PysType::Set(Box::new(targs[0].clone()))
                        }
                        "Dict" | "dict" | "Mapping" | "MutableMapping" if targs.len() == 2 => {
                            PysType::Dict(Box::new(targs[0].clone()), Box::new(targs[1].clone()))
                        }
                        "Optional" if targs.len() == 1 => PysType::optional(targs[0].clone()),
                        "Union" => PysType::union(targs),
                        "Final" | "ClassVar" | "Required" | "NotRequired" | "ReadOnly"
                        | "Unpack" | "InitVar"
                            if !targs.is_empty() =>
                        {
                            targs[0].clone()
                        }
                        "Annotated" if !targs.is_empty() => targs[0].clone(),
                        "Type" | "type" => PysType::Class("type".to_string()),
                        other => PysType::GenericClass(other.to_string(), targs),
                    }
                } else {
                    if self.strict_mode {
                        let pos = self
                            .sm
                            .byte_to_pos(self.source, usize::from(s.range().start()));
                        self.diags.push(Diagnostic::error(
                            pos.line,
                            pos.column,
                            ErrorCode::E001,
                            "Invalid subscript base in type annotation".to_string(),
                            None,
                        ));
                    }
                    PysType::Any
                }
            }
            // Native `.pys` inline structural object type: `{ name: str, age: int }` or `{"from": str}`!
            Expr::Dict(d) => {
                if !self.is_pys && self.strict_mode {
                    let pos = self
                        .sm
                        .byte_to_pos(self.source, usize::from(d.range().start()));
                    self.diags.push(Diagnostic::error(
                        pos.line,
                        pos.column,
                        ErrorCode::E001,
                        "Dict literal is not a valid type annotation in Python".to_string(),
                        Some(
                            "Use TypedDict, dict[K, V], or a .pys file for inline shapes"
                                .to_string(),
                        ),
                    ));
                    return PysType::Any;
                }
                let mut fields = Vec::new();
                let mut key_sig = String::new();
                for item in &d.items {
                    let field_name = match &item.key {
                        Some(Expr::Name(n)) => n.id.to_string(),
                        Some(Expr::StringLiteral(sl)) => sl.value.to_str().to_string(),
                        _ => continue,
                    };
                    let field_ty = self.resolve_type_expr_d(&item.value, depth + 1);
                    key_sig.push_str(&format!("{}:{};", field_name, field_ty));
                    fields.push(FieldSig {
                        name: field_name,
                        ty: field_ty,
                        has_default: false,
                        is_readonly: false,
                        is_required: false,
                        doc: None,
                    });
                }
                let shape_name = format!("_PysObj_{}", &sha256_hex(key_sig.as_bytes())[..8]);
                let shape = ObjectShape {
                    name: shape_name.clone(),
                    is_inline: true,
                    fields,
                };
                self.env
                    .interfaces
                    .insert(shape_name.clone(), shape.clone());
                self.inline_shape_spans.push(InlineShapeSpan {
                    start_byte: usize::from(d.range().start()),
                    end_byte: usize::from(d.range().end()),
                    shape_name,
                    shape: shape.clone(),
                });
                PysType::Object(shape)
            }
            Expr::NumberLiteral(_)
            | Expr::BooleanLiteral(_)
            | Expr::BytesLiteral(_)
            | Expr::FString(_)
            | Expr::List(_)
            | Expr::Tuple(_)
            | Expr::Set(_)
            | Expr::ListComp(_)
            | Expr::SetComp(_)
            | Expr::DictComp(_)
            | Expr::Generator(_)
            | Expr::Lambda(_)
            | Expr::If(_)
            | Expr::BoolOp(_)
            | Expr::UnaryOp(_)
            | Expr::Compare(_)
            | Expr::Call(_)
            | Expr::Named(_)
            | Expr::Await(_)
            | Expr::Yield(_)
            | Expr::YieldFrom(_)
                if self.strict_mode =>
            {
                let pos = self
                    .sm
                    .byte_to_pos(self.source, usize::from(expr.range().start()));
                self.diags.push(Diagnostic::error(
                    pos.line,
                    pos.column,
                    ErrorCode::E001,
                    "Invalid expression in type annotation".to_string(),
                    None,
                ));
                PysType::Any
            }
            _ => PysType::Any,
        }
    }
}

fn is_final_type_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Name(n) => n.id.as_str() == "Final",
        Expr::Subscript(s) => matches!(s.value.as_ref(), Expr::Name(n) if n.id.as_str() == "Final"),
        _ => false,
    }
}

fn literal_of_expr(e: &Expr) -> Option<LiteralValue> {
    match e {
        Expr::StringLiteral(sl) => Some(LiteralValue::Str(sl.value.to_str().to_string())),
        Expr::BooleanLiteral(bl) => Some(LiteralValue::Bool(bl.value)),
        Expr::NumberLiteral(nl) => match &nl.value {
            ast::Number::Int(i) => i.as_i64().map(LiteralValue::Int),
            _ => None,
        },
        _ => None,
    }
}

fn subst_self(t: &PysType, recv: &PysType) -> PysType {
    match t {
        PysType::SelfType => recv.clone(),
        PysType::List(a) => PysType::List(Box::new(subst_self(a, recv))),
        PysType::Sequence(a) => PysType::Sequence(Box::new(subst_self(a, recv))),
        PysType::Set(a) => PysType::Set(Box::new(subst_self(a, recv))),
        PysType::Dict(k, v) => {
            PysType::Dict(Box::new(subst_self(k, recv)), Box::new(subst_self(v, recv)))
        }
        PysType::Tuple(ts) => PysType::Tuple(ts.iter().map(|x| subst_self(x, recv)).collect()),
        PysType::GenericClass(name, args) => PysType::GenericClass(
            name.clone(),
            args.iter().map(|x| subst_self(x, recv)).collect(),
        ),
        PysType::Union(ts) => PysType::union(ts.iter().map(|x| subst_self(x, recv)).collect()),
        PysType::Awaitable(a) => PysType::Awaitable(Box::new(subst_self(a, recv))),
        other => other.clone(),
    }
}

fn is_overload_decorated(decs: &[ast::Decorator]) -> bool {
    decs.iter().any(|d| match &d.expression {
        Expr::Name(n) => n.id.as_str() == "overload",
        Expr::Attribute(a) => a.attr.as_str() == "overload",
        _ => false,
    })
}

fn body_contains_yield(stmts: &[Stmt]) -> bool {
    for stmt in stmts {
        match stmt {
            Stmt::Expr(e) if matches!(e.value.as_ref(), Expr::Yield(_) | Expr::YieldFrom(_)) => {
                return true;
            }
            Stmt::If(i) => {
                if body_contains_yield(&i.body)
                    || i.elif_else_clauses
                        .iter()
                        .any(|c| body_contains_yield(&c.body))
                {
                    return true;
                }
            }
            Stmt::For(f) => {
                if body_contains_yield(&f.body) || body_contains_yield(&f.orelse) {
                    return true;
                }
            }
            Stmt::While(w) => {
                if body_contains_yield(&w.body) || body_contains_yield(&w.orelse) {
                    return true;
                }
            }
            Stmt::With(w) => {
                if body_contains_yield(&w.body) {
                    return true;
                }
            }
            Stmt::Try(t) => {
                if body_contains_yield(&t.body)
                    || t.handlers.iter().any(|h| {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        body_contains_yield(&eh.body)
                    })
                    || body_contains_yield(&t.orelse)
                    || body_contains_yield(&t.finalbody)
                {
                    return true;
                }
            }
            Stmt::Match(m) if m.cases.iter().any(|c| body_contains_yield(&c.body)) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn stmts_contain_direct_break(stmts: &[Stmt]) -> bool {
    for stmt in stmts {
        match stmt {
            Stmt::Break(_) => return true,
            Stmt::If(i) => {
                if stmts_contain_direct_break(&i.body)
                    || i.elif_else_clauses
                        .iter()
                        .any(|c| stmts_contain_direct_break(&c.body))
                {
                    return true;
                }
            }
            Stmt::With(w) => {
                if stmts_contain_direct_break(&w.body) {
                    return true;
                }
            }
            Stmt::Try(t) => {
                if stmts_contain_direct_break(&t.body)
                    || t.handlers.iter().any(|h| {
                        let ast::ExceptHandler::ExceptHandler(eh) = h;
                        stmts_contain_direct_break(&eh.body)
                    })
                    || stmts_contain_direct_break(&t.orelse)
                    || stmts_contain_direct_break(&t.finalbody)
                {
                    return true;
                }
            }
            Stmt::Match(m) if m.cases.iter().any(|c| stmts_contain_direct_break(&c.body)) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn is_stub_body(stmts: &[Stmt]) -> bool {
    stmts.iter().all(|s| match s {
        Stmt::Pass(_) => true,
        Stmt::Expr(e) => matches!(
            e.value.as_ref(),
            Expr::EllipsisLiteral(_) | Expr::StringLiteral(_)
        ),
        _ => false,
    })
}

fn stmts_always_return(
    stmts: &[Stmt],
    exhaustive_matches: &HashSet<u32>,
    noreturn_stmts: &HashSet<u32>,
) -> bool {
    for stmt in stmts {
        match stmt {
            Stmt::Return(_) | Stmt::Raise(_) => return true,
            Stmt::Expr(_) if noreturn_stmts.contains(&u32::from(stmt.range().start())) => {
                return true
            }
            Stmt::With(w) if stmts_always_return(&w.body, exhaustive_matches, noreturn_stmts) => {
                return true
            }
            Stmt::While(w)
                if matches!(w.test.as_ref(), Expr::BooleanLiteral(b) if b.value)
                    && !stmts_contain_direct_break(&w.body) =>
            {
                return true
            }
            Stmt::If(if_s) => {
                let has_else = if_s.elif_else_clauses.iter().any(|c| c.test.is_none());
                if has_else
                    && stmts_always_return(&if_s.body, exhaustive_matches, noreturn_stmts)
                    && if_s
                        .elif_else_clauses
                        .iter()
                        .all(|c| stmts_always_return(&c.body, exhaustive_matches, noreturn_stmts))
                {
                    return true;
                }
            }
            Stmt::Try(t) => {
                if stmts_always_return(&t.finalbody, exhaustive_matches, noreturn_stmts) {
                    return true;
                }
                let handlers_ret = t.handlers.iter().all(|h| {
                    let ast::ExceptHandler::ExceptHandler(eh) = h;
                    stmts_always_return(&eh.body, exhaustive_matches, noreturn_stmts)
                });
                if (stmts_always_return(&t.body, exhaustive_matches, noreturn_stmts)
                    || stmts_always_return(&t.orelse, exhaustive_matches, noreturn_stmts))
                    && handlers_ret
                {
                    return true;
                }
            }
            Stmt::Match(m) => {
                let is_exh = exhaustive_matches.contains(&u32::from(m.range().start()))
                    || m.cases.iter().any(|c| {
                        c.guard.is_none()
                            && crate::frontend::match_check::is_irrefutable_pattern(&c.pattern)
                    });
                if is_exh
                    && m.cases
                        .iter()
                        .all(|c| stmts_always_return(&c.body, exhaustive_matches, noreturn_stmts))
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn type_contains_any(ty: &PysType) -> bool {
    match ty {
        PysType::Any | PysType::Unknown => true,
        PysType::Union(items) => items.iter().any(type_contains_any),
        _ => false,
    }
}

fn is_type_alias_annotation(ann: &Expr) -> bool {
    match ann {
        Expr::Name(n) => n.id.as_str() == "TypeAlias",
        Expr::Attribute(a) => a.attr.as_str() == "TypeAlias",
        _ => false,
    }
}

fn is_type_checking_expr(expr: &Expr) -> Option<bool> {
    match expr {
        Expr::Name(n) if n.id.as_str() == "TYPE_CHECKING" => Some(true),
        Expr::Attribute(a) if a.attr.as_str() == "TYPE_CHECKING" => Some(true),
        Expr::UnaryOp(u) if u.op == UnaryOp::Not => is_type_checking_expr(&u.operand).map(|v| !v),
        _ => None,
    }
}

fn list_elem_if_all_lists(t: &PysType) -> Option<PysType> {
    match t {
        PysType::List(a) => Some((**a).clone()),
        PysType::Union(items) if !items.is_empty() => {
            let mut elems = Vec::with_capacity(items.len());
            for it in items {
                elems.push(list_elem_if_all_lists(it)?);
            }
            Some(PysType::union(elems))
        }
        _ => None,
    }
}

fn collect_walrus_names(expr: &Expr, out: &mut HashSet<String>) {
    match expr {
        Expr::Named(nm) => {
            if let Expr::Name(n) = nm.target.as_ref() {
                out.insert(n.id.to_string());
            }
            collect_walrus_names(&nm.value, out);
        }
        Expr::BoolOp(b) => {
            for v in &b.values {
                collect_walrus_names(v, out);
            }
        }
        Expr::UnaryOp(u) => collect_walrus_names(&u.operand, out),
        Expr::Compare(c) => {
            for o in &c.operands {
                collect_walrus_names(o, out);
            }
        }
        Expr::Call(c) => {
            collect_walrus_names(&c.func, out);
            for a in &c.arguments.args {
                collect_walrus_names(a, out);
            }
            for kw in &c.arguments.keywords {
                collect_walrus_names(&kw.value, out);
            }
        }
        _ => {}
    }
}

fn is_likely_type_alias_expr_for_name(lhs: &str, expr: &Expr) -> bool {
    if lhs.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        if let Expr::Name(rhs) = expr {
            if matches!(
                rhs.id.as_str(),
                "int"
                    | "float"
                    | "bool"
                    | "str"
                    | "bytes"
                    | "bytearray"
                    | "list"
                    | "dict"
                    | "set"
                    | "frozenset"
                    | "tuple"
                    | "object"
                    | "Any"
            ) {
                return true;
            }
        }
    }
    is_likely_type_alias_expr(expr)
}

fn is_likely_type_alias_expr(expr: &Expr) -> bool {
    match expr {
        Expr::Subscript(s) => match s.value.as_ref() {
            Expr::Name(n) => matches!(
                n.id.as_str(),
                "Union"
                    | "Optional"
                    | "Callable"
                    | "Literal"
                    | "list"
                    | "List"
                    | "dict"
                    | "Dict"
                    | "set"
                    | "Set"
                    | "frozenset"
                    | "FrozenSet"
                    | "tuple"
                    | "Tuple"
                    | "Sequence"
                    | "MutableSequence"
                    | "Mapping"
                    | "MutableMapping"
                    | "Iterable"
                    | "Iterator"
                    | "Generator"
                    | "Awaitable"
                    | "Type"
                    | "type"
                    | "Annotated"
            ),
            Expr::Attribute(a) => matches!(
                a.attr.as_str(),
                "Union" | "Optional" | "Callable" | "Literal" | "Sequence" | "Mapping" | "Iterable"
            ),
            _ => false,
        },
        Expr::BinOp(b) if b.op == Operator::BitOr => {
            let is_type_atom = |e: &Expr| -> bool {
                match e {
                    Expr::NoneLiteral(_) => true,
                    Expr::Name(n) => {
                        let s = n.id.as_str();
                        matches!(
                            s,
                            "int"
                                | "float"
                                | "bool"
                                | "str"
                                | "bytes"
                                | "bytearray"
                                | "object"
                                | "Any"
                                | "None"
                        ) || s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    }
                    Expr::Subscript(_) => is_likely_type_alias_expr(e),
                    Expr::BinOp(inner) if inner.op == Operator::BitOr => {
                        is_likely_type_alias_expr(e)
                    }
                    _ => false,
                }
            };
            is_type_atom(&b.left) && is_type_atom(&b.right)
        }
        _ => false,
    }
}
