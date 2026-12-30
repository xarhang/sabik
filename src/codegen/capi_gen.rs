use crate::codegen::abi::{NativeFuncSpec, NativeType, RegionKind, CPP_PREAMBLE};
use crate::codegen::cpp_gen::{cpp_ident, cpp_string_literal, GeneratedCppRegion};
use crate::ir::hir::HirFunction;
use ruff_python_ast::{self as ast, BoolOp, CmpOp, Expr, Operator, Stmt, UnaryOp};
use std::collections::{BTreeMap, BTreeSet};

/// Check whether a function AST fits cleanly within Sabik's general CPython C-API
/// compiled tier (`ExecTier::CompiledCapi`).
pub fn is_capi_eligible(f: &ast::StmtFunctionDef) -> bool {
    if f.is_async {
        return false;
    }
    if f.parameters.vararg.is_some()
        || f.parameters.kwarg.is_some()
        || !f.parameters.kwonlyargs.is_empty()
        || !f.parameters.posonlyargs.is_empty()
    {
        return false;
    }
    // Keep default arguments simple: functions with defaults still work via Python fallback on short arity
    let mut ok = true;
    check_stmts_eligible(&f.body, &mut ok);
    ok
}

fn check_stmts_eligible(stmts: &[Stmt], ok: &mut bool) {
    for s in stmts {
        if !*ok {
            return;
        }
        match s {
            Stmt::Pass(_) | Stmt::Break(_) | Stmt::Continue(_) => {}
            Stmt::Expr(e) => check_expr_eligible(&e.value, ok),
            Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    check_expr_eligible(v, ok);
                }
            }
            Stmt::Assign(a) => {
                check_expr_eligible(&a.value, ok);
                for t in &a.targets {
                    check_target_eligible(t, ok);
                }
            }
            Stmt::AnnAssign(aa) => {
                if let Some(v) = &aa.value {
                    check_expr_eligible(v, ok);
                }
                check_target_eligible(&aa.target, ok);
            }
            Stmt::AugAssign(aa) => {
                check_target_eligible(&aa.target, ok);
                check_expr_eligible(&aa.value, ok);
            }
            Stmt::If(if_s) => {
                check_expr_eligible(&if_s.test, ok);
                check_stmts_eligible(&if_s.body, ok);
                for c in &if_s.elif_else_clauses {
                    if let Some(t) = &c.test {
                        check_expr_eligible(t, ok);
                    }
                    check_stmts_eligible(&c.body, ok);
                }
            }
            Stmt::For(f) => {
                if f.is_async || !f.orelse.is_empty() {
                    *ok = false;
                    return;
                }
                check_target_eligible(&f.target, ok);
                check_expr_eligible(&f.iter, ok);
                check_stmts_eligible(&f.body, ok);
            }
            Stmt::While(w) => {
                if !w.orelse.is_empty() {
                    *ok = false;
                    return;
                }
                check_expr_eligible(&w.test, ok);
                check_stmts_eligible(&w.body, ok);
            }
            Stmt::Raise(r) => {
                if r.cause.is_some() {
                    *ok = false;
                    return;
                }
                if let Some(exc) = &r.exc {
                    check_expr_eligible(exc, ok);
                }
            }
            Stmt::Assert(a) => {
                check_expr_eligible(&a.test, ok);
                if let Some(msg) = &a.msg {
                    check_expr_eligible(msg, ok);
                }
            }
            _ => *ok = false,
        }
    }
}

fn check_target_eligible(target: &Expr, ok: &mut bool) {
    if !*ok {
        return;
    }
    match target {
        Expr::Name(_) => {}
        Expr::Tuple(t) => {
            for e in &t.elts {
                if !matches!(e, Expr::Name(_)) {
                    *ok = false;
                    return;
                }
            }
        }
        Expr::Subscript(s) => {
            check_expr_eligible(&s.value, ok);
            check_expr_eligible(&s.slice, ok);
        }
        Expr::Attribute(a) => {
            check_expr_eligible(&a.value, ok);
        }
        _ => *ok = false,
    }
}

fn check_expr_eligible(expr: &Expr, ok: &mut bool) {
    if !*ok {
        return;
    }
    match expr {
        Expr::NumberLiteral(n) => {
            if matches!(n.value, ast::Number::Complex { .. }) {
                *ok = false;
            } else if let ast::Number::Int(iv) = &n.value {
                if iv.to_string().parse::<i64>().is_err() {
                    *ok = false;
                }
            }
        }
        Expr::BooleanLiteral(_) | Expr::NoneLiteral(_) | Expr::StringLiteral(_) => {}
        Expr::Name(n) => {
            if matches!(
                n.id.as_str(),
                "exec" | "eval" | "locals" | "vars" | "super" | "globals"
            ) {
                *ok = false;
            }
        }
        Expr::UnaryOp(u) => check_expr_eligible(&u.operand, ok),
        Expr::BinOp(b) => {
            if b.op == Operator::MatMult {
                *ok = false;
                return;
            }
            check_expr_eligible(&b.left, ok);
            check_expr_eligible(&b.right, ok);
        }
        Expr::BoolOp(b) => {
            for v in &b.values {
                check_expr_eligible(v, ok);
            }
        }
        Expr::If(ie) => {
            check_expr_eligible(&ie.test, ok);
            check_expr_eligible(&ie.body, ok);
            check_expr_eligible(&ie.orelse, ok);
        }
        Expr::Compare(c) => {
            if c.ops.len() != 1 || c.operands.len() != 2 {
                *ok = false;
                return;
            }
            check_expr_eligible(&c.operands[0], ok);
            check_expr_eligible(&c.operands[1], ok);
        }
        Expr::List(l) => {
            for e in &l.elts {
                if matches!(e, Expr::Starred(_)) {
                    *ok = false;
                    return;
                }
                check_expr_eligible(e, ok);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                if matches!(e, Expr::Starred(_)) {
                    *ok = false;
                    return;
                }
                check_expr_eligible(e, ok);
            }
        }
        Expr::Dict(d) => {
            for it in &d.items {
                let Some(k) = &it.key else {
                    *ok = false;
                    return;
                };
                check_expr_eligible(k, ok);
                check_expr_eligible(&it.value, ok);
            }
        }
        Expr::Subscript(s) => {
            check_expr_eligible(&s.value, ok);
            check_expr_eligible(&s.slice, ok);
        }
        Expr::Slice(s) => {
            if let Some(l) = &s.lower {
                check_expr_eligible(l, ok);
            }
            if let Some(u) = &s.upper {
                check_expr_eligible(u, ok);
            }
            if let Some(st) = &s.step {
                check_expr_eligible(st, ok);
            }
        }
        Expr::Attribute(a) => check_expr_eligible(&a.value, ok),
        Expr::Call(c) => {
            if !c.arguments.keywords.is_empty() {
                *ok = false;
                return;
            }
            if let Expr::Name(n) = c.func.as_ref() {
                if matches!(
                    n.id.as_str(),
                    "exec" | "eval" | "locals" | "vars" | "super" | "globals"
                ) {
                    *ok = false;
                    return;
                }
            }
            check_expr_eligible(&c.func, ok);
            for a in &c.arguments.args {
                if matches!(a, Expr::Starred(_)) {
                    *ok = false;
                    return;
                }
                check_expr_eligible(a, ok);
            }
        }
        _ => *ok = false,
    }
}

fn collect_locals(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    for s in stmts {
        match s {
            Stmt::Assign(a) => {
                for t in &a.targets {
                    match t {
                        Expr::Name(n) => {
                            out.insert(n.id.to_string());
                        }
                        Expr::Tuple(tup) => {
                            for e in &tup.elts {
                                if let Expr::Name(n) = e {
                                    out.insert(n.id.to_string());
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Stmt::AnnAssign(aa) => {
                if let Expr::Name(n) = aa.target.as_ref() {
                    out.insert(n.id.to_string());
                }
            }
            Stmt::AugAssign(aa) => {
                if let Expr::Name(n) = aa.target.as_ref() {
                    out.insert(n.id.to_string());
                }
            }
            Stmt::If(if_s) => {
                collect_locals(&if_s.body, out);
                for c in &if_s.elif_else_clauses {
                    collect_locals(&c.body, out);
                }
            }
            Stmt::For(f) => {
                match f.target.as_ref() {
                    Expr::Name(n) => {
                        out.insert(n.id.to_string());
                    }
                    Expr::Tuple(tup) => {
                        for e in &tup.elts {
                            if let Expr::Name(n) = e {
                                out.insert(n.id.to_string());
                            }
                        }
                    }
                    _ => {}
                }
                collect_locals(&f.body, out);
            }
            Stmt::While(w) => {
                collect_locals(&w.body, out);
            }
            _ => {}
        }
    }
}

struct CapiEmitter {
    locals: BTreeSet<String>,
    accumulators: BTreeSet<String>,
    unboxed_i64_vars: BTreeMap<String, String>,
    borrowed_loop_vars: BTreeMap<String, String>,
    hoisted_globals: BTreeMap<String, String>,
    str_consts: BTreeMap<String, usize>,
    int_consts: BTreeMap<i64, usize>,
    float_consts: BTreeMap<u64, (f64, usize)>,
    tmp_id: usize,
    ok: bool,
}

impl CapiEmitter {
    fn new(locals: BTreeSet<String>, accumulators: BTreeSet<String>) -> Self {
        Self {
            locals,
            accumulators,
            unboxed_i64_vars: BTreeMap::new(),
            borrowed_loop_vars: BTreeMap::new(),
            hoisted_globals: BTreeMap::new(),
            str_consts: BTreeMap::new(),
            int_consts: BTreeMap::new(),
            float_consts: BTreeMap::new(),
            tmp_id: 0,
            ok: true,
        }
    }

    fn emit_materialize_acc(&self, name: &str, pad: &str, out: &mut String) {
        if self.accumulators.contains(name) {
            let cid = cpp_ident(name);
            out.push_str(&format!(
                "{pad}if (_acc_{cid}_unboxed) {{ v_{cid} = PyRef(PyLong_FromLongLong(_acc_{cid})); if (!v_{cid}.get()) return nullptr; _acc_{cid}_unboxed = false; }}\n"
            ));
        }
    }

    fn emit_borrowed_leaf(&mut self, expr: &Expr, pad: &str, out: &mut String) -> Option<String> {
        match expr {
            Expr::NoneLiteral(_) => Some("Py_None".to_string()),
            Expr::BooleanLiteral(b) => {
                Some(if b.value { "Py_True" } else { "Py_False" }.to_string())
            }
            Expr::NumberLiteral(n) => match &n.value {
                ast::Number::Int(iv) => {
                    let v: i64 = iv.to_string().parse().ok()?;
                    Some(self.intern_int(v))
                }
                ast::Number::Float(fv) => Some(self.intern_float(*fv)),
                ast::Number::Complex { .. } => None,
            },
            Expr::StringLiteral(sl) => Some(self.intern_str(sl.value.to_str())),
            Expr::Name(n) => {
                let name = n.id.as_str();
                if let Some(bl_var) = self.borrowed_loop_vars.get(name) {
                    return Some(bl_var.clone());
                }
                if let Some(raw_i) = self.unboxed_i64_vars.get(name).cloned() {
                    let cid = cpp_ident(name);
                    let raw_i = raw_i.clone();
                    let t = self.next_tmp("bi");
                    out.push_str(&format!(
                        "{pad}PyRef {t}(PyLong_FromLongLong({raw_i}));\n{pad}if (!{t}.get()) return nullptr;\n"
                    ));
                    let _ = cid;
                    return Some(format!("{t}.get()"));
                }
                if self.accumulators.contains(name) {
                    self.emit_materialize_acc(name, pad, out);
                    let vname = format!("v_{}", cpp_ident(name));
                    let lit = cpp_string_literal(name);
                    out.push_str(&format!(
                        "{pad}if (!{vname}.get()) {{ PyErr_Format(PyExc_UnboundLocalError, \"cannot access local variable '%s'\", {lit}); return nullptr; }}\n"
                    ));
                    return Some(format!("{vname}.get()"));
                }
                if self.locals.contains(name) {
                    let vname = format!("v_{}", cpp_ident(name));
                    let lit = cpp_string_literal(name);
                    out.push_str(&format!(
                        "{pad}if (!{vname}.get()) {{ PyErr_Format(PyExc_UnboundLocalError, \"cannot access local variable '%s'\", {lit}); return nullptr; }}\n"
                    ));
                    return Some(format!("{vname}.get()"));
                }
                if let Some(hg) = self.hoisted_globals.get(name) {
                    return Some(hg.clone());
                }
                let kn = self.intern_str(name);
                let lit = cpp_string_literal(name);
                let t = self.next_tmp("gl");
                out.push_str(&format!(
                    "{pad}PyObject* {t} = PyDict_GetItemWithError(_globals, {kn});\n{pad}if (!{t}) {{\n{pad}    if (PyErr_Occurred()) return nullptr;\n{pad}    {t} = PyDict_GetItemWithError(_builtins, {kn});\n{pad}    if (!{t}) {{ if (!PyErr_Occurred()) PyErr_Format(PyExc_NameError, \"name '%s' is not defined\", {lit}); return nullptr; }}\n{pad}}}\n"
                ));
                Some(t)
            }
            _ => None,
        }
    }

    /// Emit a fast-path i64 evaluation for `expr`, returning `(ok_bool_var, i64_val_var)`.
    /// Also tracks any `PyObject*` fallback value fetched (e.g. from `Subscript`) in `cleanup_refs`
    /// so custom `__getitem__` is NEVER called twice!
    fn try_emit_i64_rhs(
        &mut self,
        expr: &Expr,
        indent: usize,
        out: &mut String,
        cleanup_refs: &mut Vec<String>,
    ) -> Option<(String, String, Option<String>)> {
        let pad = "    ".repeat(indent);
        match expr {
            Expr::NumberLiteral(n) => {
                if let ast::Number::Int(iv) = &n.value {
                    let v: i64 = iv.to_string().parse().ok()?;
                    let ok_v = self.next_tmp("iok");
                    let val_v = self.next_tmp("iv");
                    out.push_str(&format!(
                        "{pad}bool {ok_v} = true;\n{pad}int64_t {val_v} = {v}LL;\n"
                    ));
                    return Some((ok_v, val_v, None));
                }
                None
            }
            Expr::Name(n) => {
                let name = n.id.as_str();
                if let Some(raw_i) = self.unboxed_i64_vars.get(name).cloned() {
                    let ok_v = self.next_tmp("iok");
                    let val_v = self.next_tmp("iv");
                    out.push_str(&format!(
                        "{pad}bool {ok_v} = true;\n{pad}int64_t {val_v} = static_cast<int64_t>({raw_i});\n"
                    ));
                    return Some((ok_v, val_v, None));
                }
                if self.accumulators.contains(name) {
                    let cid = cpp_ident(name);
                    let ok_v = self.next_tmp("iok");
                    let val_v = self.next_tmp("iv");
                    out.push_str(&format!(
                        "{pad}int64_t {val_v} = 0;\n{pad}bool {ok_v} = _acc_{cid}_unboxed ? ({val_v} = _acc_{cid}, true) : (v_{cid}.get() && _sabik_try_i64(v_{cid}.get(), {val_v}));\n"
                    ));
                    return Some((ok_v, val_v, None));
                }
                let ptr = self.emit_borrowed_leaf(expr, &pad, out)?;
                let ok_v = self.next_tmp("iok");
                let val_v = self.next_tmp("iv");
                out.push_str(&format!(
                    "{pad}int64_t {val_v} = 0;\n{pad}bool {ok_v} = _sabik_try_i64({ptr}, {val_v});\n"
                ));
                Some((ok_v, val_v, Some(ptr)))
            }
            Expr::Subscript(s) => {
                let obj_ptr = if let Some(p) = self.emit_borrowed_leaf(&s.value, &pad, out) {
                    p
                } else {
                    let r = self.emit_expr(&s.value, indent, out)?;
                    format!("{r}.get()")
                };
                let key_ptr = if let Some(p) = self.emit_borrowed_leaf(&s.slice, &pad, out) {
                    p
                } else {
                    let r = self.emit_expr(&s.slice, indent, out)?;
                    format!("{r}.get()")
                };
                let ok_v = self.next_tmp("iok");
                let val_v = self.next_tmp("iv");
                let ptr_v = self.next_tmp("sp");
                out.push_str(&format!(
                    "{pad}PyObject* {ptr_v} = nullptr;\n{pad}int64_t {val_v} = 0;\n{pad}bool {ok_v} = false;\n{pad}if (PyDict_CheckExact({obj_ptr})) {{\n{pad}    {ptr_v} = PyDict_GetItemWithError({obj_ptr}, {key_ptr});\n{pad}    if (!{ptr_v}) {{ if (!PyErr_Occurred()) PyErr_SetObject(PyExc_KeyError, {key_ptr}); return nullptr; }}\n{pad}    {ok_v} = _sabik_try_i64({ptr_v}, {val_v});\n{pad}}}\n"
                ));
                let _ = cleanup_refs;
                Some((ok_v, val_v, None))
            }
            Expr::BinOp(b) if matches!(b.op, Operator::Add | Operator::Sub | Operator::Mult) => {
                let (lok, lv, lptr) = self.try_emit_i64_rhs(&b.left, indent, out, cleanup_refs)?;
                let (rok, rv, rptr) = self.try_emit_i64_rhs(&b.right, indent, out, cleanup_refs)?;
                let builtin = match b.op {
                    Operator::Add => "__builtin_add_overflow",
                    Operator::Sub => "__builtin_sub_overflow",
                    Operator::Mult => "__builtin_mul_overflow",
                    _ => unreachable!(),
                };
                let ok_v = self.next_tmp("iok");
                let val_v = self.next_tmp("iv");
                out.push_str(&format!(
                    "{pad}int64_t {val_v} = 0;\n{pad}bool {ok_v} = ({lok} && {rok} && !{builtin}({lv}, {rv}, &{val_v}));\n"
                ));
                let _ = (lptr, rptr);
                Some((ok_v, val_v, None))
            }
            _ => None,
        }
    }

    fn emit_hoist_globals(
        &mut self,
        body: &[Stmt],
        pad: &str,
        out: &mut String,
    ) -> BTreeMap<String, String> {
        let prev = self.hoisted_globals.clone();
        if !loop_body_cannot_mutate_globals(body) {
            return prev;
        }
        let mut globals_used = BTreeSet::new();
        collect_free_globals_in_stmts(body, &self.locals, &mut globals_used);
        for gname in globals_used {
            if self.hoisted_globals.contains_key(&gname) {
                continue;
            }
            let kn = self.intern_str(&gname);
            let lit = cpp_string_literal(&gname);
            let hv = self.next_tmp(&format!("hg_{}", cpp_ident(&gname)));
            out.push_str(&format!(
                "{pad}PyObject* {hv} = PyDict_GetItemWithError(_globals, {kn});\n{pad}if (!{hv}) {{\n{pad}    if (PyErr_Occurred()) return nullptr;\n{pad}    {hv} = PyDict_GetItemWithError(_builtins, {kn});\n{pad}    if (!{hv}) {{ if (!PyErr_Occurred()) PyErr_Format(PyExc_NameError, \"name '%s' is not defined\", {lit}); return nullptr; }}\n{pad}}}\n"
            ));
            self.hoisted_globals.insert(gname, hv);
        }
        prev
    }

    fn next_tmp(&mut self, prefix: &str) -> String {
        let id = self.tmp_id;
        self.tmp_id += 1;
        format!("_{prefix}_{id}")
    }

    fn intern_str(&mut self, s: &str) -> String {
        if let Some(&idx) = self.str_consts.get(s) {
            return format!("_sc_{idx}");
        }
        let idx = self.str_consts.len();
        self.str_consts.insert(s.to_string(), idx);
        format!("_sc_{idx}")
    }

    fn intern_int(&mut self, v: i64) -> String {
        if let Some(&idx) = self.int_consts.get(&v) {
            return format!("_ic_{idx}");
        }
        let idx = self.int_consts.len();
        self.int_consts.insert(v, idx);
        format!("_ic_{idx}")
    }

    fn intern_float(&mut self, v: f64) -> String {
        let bits = v.to_bits();
        if let Some(&(_, idx)) = self.float_consts.get(&bits) {
            return format!("_fc_{idx}");
        }
        let idx = self.float_consts.len();
        self.float_consts.insert(bits, (v, idx));
        format!("_fc_{idx}")
    }

    fn emit_stmt(&mut self, stmt: &Stmt, indent: usize, out: &mut String) {
        let pad = "    ".repeat(indent);
        match stmt {
            Stmt::Pass(_) => {}
            Stmt::Break(_) => out.push_str(&format!("{pad}break;\n")),
            Stmt::Continue(_) => out.push_str(&format!("{pad}continue;\n")),
            Stmt::Expr(e) => {
                if matches!(e.value.as_ref(), Expr::StringLiteral(_)) {
                    return;
                }
                let Some(val) = self.emit_expr(&e.value, indent, out) else {
                    self.ok = false;
                    return;
                };
                out.push_str(&format!("{pad}(void){val};\n"));
            }
            Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    if let Expr::Name(n) = v.as_ref() {
                        if self.accumulators.contains(n.id.as_str()) {
                            let cid = cpp_ident(n.id.as_str());
                            let lit = cpp_string_literal(n.id.as_str());
                            out.push_str(&format!(
                                "{pad}if (_acc_{cid}_unboxed) return PyLong_FromLongLong(_acc_{cid});\n{pad}if (!v_{cid}.get()) {{ PyErr_Format(PyExc_UnboundLocalError, \"cannot access local variable '%s'\", {lit}); return nullptr; }}\n{pad}return v_{cid}.release();\n"
                            ));
                            return;
                        }
                    }
                    let Some(val) = self.emit_expr(v, indent, out) else {
                        self.ok = false;
                        return;
                    };
                    out.push_str(&format!("{pad}return {val}.release();\n"));
                } else {
                    out.push_str(&format!("{pad}Py_RETURN_NONE;\n"));
                }
            }
            Stmt::Assign(a) => {
                // Fast unboxed int accumulator initialization: `total = 0`
                if a.targets.len() == 1 {
                    if let (Expr::Name(n), Expr::NumberLiteral(nl)) =
                        (&a.targets[0], a.value.as_ref())
                    {
                        if self.accumulators.contains(n.id.as_str()) {
                            if let ast::Number::Int(iv) = &nl.value {
                                if let Ok(v) = iv.to_string().parse::<i64>() {
                                    let cid = cpp_ident(n.id.as_str());
                                    out.push_str(&format!(
                                        "{pad}_acc_{cid} = {v}LL;\n{pad}_acc_{cid}_unboxed = true;\n{pad}v_{cid} = PyRef();\n"
                                    ));
                                    return;
                                }
                            }
                        }
                    }
                }
                let Some(val) = self.emit_expr(&a.value, indent, out) else {
                    self.ok = false;
                    return;
                };
                for (i, tgt) in a.targets.iter().enumerate() {
                    if i + 1 < a.targets.len() {
                        let dup = self.next_tmp("dup");
                        out.push_str(&format!("{pad}PyRef {dup}(Py_NewRef({val}.get()));\n"));
                        self.emit_assign_target(tgt, &dup, indent, out);
                    } else {
                        self.emit_assign_target(tgt, &val, indent, out);
                    }
                }
            }
            Stmt::AnnAssign(aa) => {
                if let Some(v) = &aa.value {
                    if let (Expr::Name(n), Expr::NumberLiteral(nl)) =
                        (aa.target.as_ref(), v.as_ref())
                    {
                        if self.accumulators.contains(n.id.as_str()) {
                            if let ast::Number::Int(iv) = &nl.value {
                                if let Ok(val_i) = iv.to_string().parse::<i64>() {
                                    let cid = cpp_ident(n.id.as_str());
                                    out.push_str(&format!(
                                        "{pad}_acc_{cid} = {val_i}LL;\n{pad}_acc_{cid}_unboxed = true;\n{pad}v_{cid} = PyRef();\n"
                                    ));
                                    return;
                                }
                            }
                        }
                    }
                    let Some(val) = self.emit_expr(v, indent, out) else {
                        self.ok = false;
                        return;
                    };
                    self.emit_assign_target(&aa.target, &val, indent, out);
                }
            }
            Stmt::AugAssign(aa) => {
                // Fast unboxed int64_t accumulator path for `total += ...` / `total -= ...`!
                if matches!(aa.op, Operator::Add | Operator::Sub) {
                    if let Expr::Name(n) = aa.target.as_ref() {
                        if self.accumulators.contains(n.id.as_str()) {
                            let cid = cpp_ident(n.id.as_str());
                            let builtin = if aa.op == Operator::Add {
                                "__builtin_add_overflow"
                            } else {
                                "__builtin_sub_overflow"
                            };
                            let api = if aa.op == Operator::Add {
                                "PyNumber_InPlaceAdd"
                            } else {
                                "PyNumber_InPlaceSubtract"
                            };
                            let mut cleanup = Vec::new();
                            let mut fast_buf = String::new();
                            if let Some((ok_v, val_v, rhs_ptr_opt)) = self.try_emit_i64_rhs(
                                &aa.value,
                                indent + 1,
                                &mut fast_buf,
                                &mut cleanup,
                            ) {
                                let nxt = self.next_tmp("nxt");
                                out.push_str(&format!("{pad}{{\n{fast_buf}"));
                                out.push_str(&format!(
                                    "{pad}    int64_t {nxt} = 0;\n{pad}    if (_acc_{cid}_unboxed && {ok_v} && !{builtin}(_acc_{cid}, {val_v}, &{nxt})) {{\n{pad}        _acc_{cid} = {nxt};\n{pad}    }} else {{\n"
                                ));
                                self.emit_materialize_acc(
                                    n.id.as_str(),
                                    &format!("{pad}        "),
                                    out,
                                );
                                let nm_lit = cpp_string_literal(n.id.as_str());
                                out.push_str(&format!(
                                    "{pad}        if (!v_{cid}.get()) {{ PyErr_Format(PyExc_UnboundLocalError, \"cannot access local variable '%s'\", {nm_lit}); return nullptr; }}\n"
                                ));
                                if let Some(rhs_fast) = rhs_ptr_opt {
                                    let res = self.next_tmp("aug");
                                    out.push_str(&format!(
                                        "{pad}        PyRef {res}({api}(v_{cid}.get(), {rhs_fast}));\n{pad}        if (!{res}.get()) return nullptr;\n{pad}        v_{cid} = std::move({res});\n"
                                    ));
                                } else {
                                    let Some(rhs) = self.emit_expr(&aa.value, indent + 2, out)
                                    else {
                                        self.ok = false;
                                        return;
                                    };
                                    let res = self.next_tmp("aug");
                                    out.push_str(&format!(
                                        "{pad}        PyRef {res}({api}(v_{cid}.get(), {rhs}.get()));\n{pad}        if (!{res}.get()) return nullptr;\n{pad}        v_{cid} = std::move({res});\n"
                                    ));
                                }
                                out.push_str(&format!("{pad}    }}\n{pad}}}\n"));
                                return;
                            }
                        }
                    }
                }
                if let Expr::Name(n) = aa.target.as_ref() {
                    self.emit_materialize_acc(n.id.as_str(), &pad, out);
                }
                let Some(rhs) = self.emit_expr(&aa.value, indent, out) else {
                    self.ok = false;
                    return;
                };
                let api = match aa.op {
                    Operator::Add => "PyNumber_InPlaceAdd",
                    Operator::Sub => "PyNumber_InPlaceSubtract",
                    Operator::Mult => "PyNumber_InPlaceMultiply",
                    Operator::Div => "PyNumber_InPlaceTrueDivide",
                    Operator::FloorDiv => "PyNumber_InPlaceFloorDivide",
                    Operator::Mod => "PyNumber_InPlaceRemainder",
                    Operator::LShift => "PyNumber_InPlaceLshift",
                    Operator::RShift => "PyNumber_InPlaceRshift",
                    Operator::BitOr => "PyNumber_InPlaceOr",
                    Operator::BitXor => "PyNumber_InPlaceXor",
                    Operator::BitAnd => "PyNumber_InPlaceAnd",
                    Operator::Pow => "PyNumber_InPlacePower",
                    _ => {
                        self.ok = false;
                        return;
                    }
                };
                let cur = self.next_tmp("cur");
                let res = self.next_tmp("aug");
                match aa.target.as_ref() {
                    Expr::Name(n) => {
                        let vname = format!("v_{}", cpp_ident(n.id.as_str()));
                        let nm_lit = cpp_string_literal(n.id.as_str());
                        out.push_str(&format!(
                            "{pad}if (!{vname}.get()) {{ PyErr_Format(PyExc_UnboundLocalError, \"cannot access local variable '%s'\", {nm_lit}); return nullptr; }}\n"
                        ));
                        let call = if aa.op == Operator::Pow {
                            format!("{api}({vname}.get(), {rhs}.get(), Py_None)")
                        } else {
                            format!("{api}({vname}.get(), {rhs}.get())")
                        };
                        out.push_str(&format!(
                            "{pad}PyRef {res}({call});\n{pad}if (!{res}.get()) return nullptr;\n{pad}{vname} = std::move({res});\n"
                        ));
                    }
                    Expr::Subscript(s) => {
                        let Some(obj) = self.emit_expr(&s.value, indent, out) else {
                            self.ok = false;
                            return;
                        };
                        let Some(idx) = self.emit_expr(&s.slice, indent, out) else {
                            self.ok = false;
                            return;
                        };
                        let call = if aa.op == Operator::Pow {
                            format!("{api}({cur}.get(), {rhs}.get(), Py_None)")
                        } else {
                            format!("{api}({cur}.get(), {rhs}.get())")
                        };
                        out.push_str(&format!(
                            "{pad}PyRef {cur}(PyObject_GetItem({obj}.get(), {idx}.get()));\n{pad}if (!{cur}.get()) return nullptr;\n{pad}PyRef {res}({call});\n{pad}if (!{res}.get()) return nullptr;\n{pad}if (PyObject_SetItem({obj}.get(), {idx}.get(), {res}.get()) < 0) return nullptr;\n"
                        ));
                    }
                    Expr::Attribute(a) => {
                        let Some(obj) = self.emit_expr(&a.value, indent, out) else {
                            self.ok = false;
                            return;
                        };
                        let an = self.intern_str(a.attr.as_str());
                        let call = if aa.op == Operator::Pow {
                            format!("{api}({cur}.get(), {rhs}.get(), Py_None)")
                        } else {
                            format!("{api}({cur}.get(), {rhs}.get())")
                        };
                        out.push_str(&format!(
                            "{pad}PyRef {cur}(PyObject_GetAttr({obj}.get(), {an}));\n{pad}if (!{cur}.get()) return nullptr;\n{pad}PyRef {res}({call});\n{pad}if (!{res}.get()) return nullptr;\n{pad}if (PyObject_SetAttr({obj}.get(), {an}, {res}.get()) < 0) return nullptr;\n"
                        ));
                    }
                    _ => self.ok = false,
                }
            }
            Stmt::If(if_s) => {
                let Some(cond) = self.emit_expr(&if_s.test, indent, out) else {
                    self.ok = false;
                    return;
                };
                let tr = self.next_tmp("tr");
                out.push_str(&format!(
                    "{pad}int {tr} = PyObject_IsTrue({cond}.get());\n{pad}if ({tr} < 0) return nullptr;\n{pad}if ({tr}) {{\n"
                ));
                for s in &if_s.body {
                    self.emit_stmt(s, indent + 1, out);
                }
                if !if_s.elif_else_clauses.is_empty() {
                    self.emit_elif_chain(&if_s.elif_else_clauses, 0, indent, out);
                } else {
                    out.push_str(&format!("{pad}}}\n"));
                }
            }
            Stmt::While(w) => {
                let saved_hg = self.emit_hoist_globals(&w.body, &pad, out);
                out.push_str(&format!("{pad}for (;;) {{\n"));
                let Some(cond) = self.emit_expr(&w.test, indent + 1, out) else {
                    self.ok = false;
                    return;
                };
                let tr = self.next_tmp("wtr");
                out.push_str(&format!(
                    "{pad}    int {tr} = PyObject_IsTrue({cond}.get());\n{pad}    if ({tr} < 0) return nullptr;\n{pad}    if (!{tr}) break;\n"
                ));
                for s in &w.body {
                    self.emit_stmt(s, indent + 1, out);
                }
                out.push_str(&format!("{pad}}}\n"));
                self.hoisted_globals = saved_hg;
            }
            Stmt::For(f) => {
                let saved_hg = self.emit_hoist_globals(&f.body, &pad, out);
                // Fast unboxed range(n) path when single exact int argument (lazy loop-var boxing!)
                if let Expr::Call(call) = f.iter.as_ref() {
                    if let Expr::Name(fn_n) = call.func.as_ref() {
                        if fn_n.id.as_str() == "range"
                            && call.arguments.args.len() == 1
                            && call.arguments.keywords.is_empty()
                        {
                            if let Expr::Name(lv) = f.target.as_ref() {
                                let Some(nv) = self.emit_expr(&call.arguments.args[0], indent, out)
                                else {
                                    self.ok = false;
                                    return;
                                };
                                let lv_name = lv.id.to_string();
                                let vname = format!("v_{}", cpp_ident(&lv_name));
                                let ovf = self.next_tmp("ovf");
                                let lim = self.next_tmp("lim");
                                let idx = self.next_tmp("ri");
                                let lv_reassigned = stmts_reassign_var(&f.body, &lv_name);
                                out.push_str(&format!(
                                    "{pad}if (PyLong_CheckExact({nv}.get())) {{\n{pad}    int {ovf} = 0;\n{pad}    long long {lim} = PyLong_AsLongLongAndOverflow({nv}.get(), &{ovf});\n{pad}    if ({ovf} == 0 && !PyErr_Occurred()) {{\n{pad}        for (long long {idx} = 0; {idx} < {lim}; ++{idx}) {{\n"
                                ));
                                let prev_unb = self.unboxed_i64_vars.clone();
                                if !lv_reassigned {
                                    self.unboxed_i64_vars.insert(lv_name.clone(), idx.clone());
                                } else {
                                    out.push_str(&format!(
                                        "{pad}            PyRef _lvo(PyLong_FromLongLong({idx}));\n{pad}            if (!_lvo.get()) return nullptr;\n{pad}            {vname} = std::move(_lvo);\n"
                                    ));
                                }
                                for s in &f.body {
                                    self.emit_stmt(s, indent + 3, out);
                                }
                                self.unboxed_i64_vars = prev_unb;
                                out.push_str(&format!(
                                    "{pad}        }}\n{pad}    }} else {{\n{pad}        PyErr_Clear();\n{pad}        PyObject* _rfn = PyDict_GetItemWithError(_builtins, _rn_str);\n{pad}        if (!_rfn) {{ PyErr_SetString(PyExc_NameError, \"name 'range' is not defined\"); return nullptr; }}\n{pad}        PyObject* _rargs[1] = {{{nv}.get()}};\n{pad}        PyRef _robj(PyObject_Vectorcall(_rfn, _rargs, 1, nullptr));\n{pad}        if (!_robj.get()) return nullptr;\n{pad}        PyRef _rit(PyObject_GetIter(_robj.get()));\n{pad}        if (!_rit.get()) return nullptr;\n{pad}        for (;;) {{\n{pad}            PyRef _item(PyIter_Next(_rit.get()));\n{pad}            if (!_item.get()) {{ if (PyErr_Occurred()) return nullptr; break; }}\n{pad}            {vname} = std::move(_item);\n"
                                ));
                                for s in &f.body {
                                    self.emit_stmt(s, indent + 3, out);
                                }
                                out.push_str(&format!(
                                    "{pad}        }}\n{pad}    }}\n{pad}}} else {{\n{pad}    PyErr_SetString(PyExc_TypeError, \"range() integer end argument expected\");\n{pad}    return nullptr;\n{pad}}}\n"
                                ));
                                self.intern_str("range");
                                self.hoisted_globals = saved_hg;
                                return;
                            }
                        }
                    }
                }
                // General iterable loop with PyList fast path (borrowed item ref when safe!)
                let Some(iter_expr) = self.emit_expr(&f.iter, indent, out) else {
                    self.ok = false;
                    return;
                };
                let it_var = self.next_tmp("it");
                let li_var = self.next_tmp("li");
                let item_var = self.next_tmp("item");
                let can_borrow_list_item = match (f.target.as_ref(), f.iter.as_ref()) {
                    (Expr::Name(lv), Expr::Name(seq_n)) => {
                        !stmts_reassign_var(&f.body, lv.id.as_str())
                            && loop_body_cannot_mutate_seq(&f.body, seq_n.id.as_str())
                    }
                    _ => false,
                };
                if can_borrow_list_item {
                    let Expr::Name(lv) = f.target.as_ref() else {
                        unreachable!()
                    };
                    let lv_name = lv.id.to_string();
                    let bl_var = self.next_tmp(&format!("bl_{}", cpp_ident(&lv_name)));
                    let prev_bl = self.borrowed_loop_vars.clone();
                    self.borrowed_loop_vars.insert(lv_name, bl_var.clone());
                    out.push_str(&format!(
                        "{pad}if (PyList_CheckExact({iter_expr}.get())) {{\n{pad}    Py_ssize_t _ln_{li_var} = PyList_GET_SIZE({iter_expr}.get());\n{pad}    PyObject** _ld_{li_var} = PyList_CheckExact({iter_expr}.get()) ? ((PyListObject*){iter_expr}.get())->ob_item : nullptr;\n{pad}    for (Py_ssize_t {li_var} = 0; {li_var} < _ln_{li_var}; ++{li_var}) {{\n{pad}        PyObject* {bl_var} = _ld_{li_var}[{li_var}];\n"
                    ));
                    for s in &f.body {
                        self.emit_stmt(s, indent + 2, out);
                    }
                    self.borrowed_loop_vars = prev_bl;
                } else {
                    out.push_str(&format!(
                        "{pad}if (PyList_CheckExact({iter_expr}.get())) {{\n{pad}    for (Py_ssize_t {li_var} = 0; {li_var} < PyList_GET_SIZE({iter_expr}.get()); ++{li_var}) {{\n{pad}        PyRef {item_var}(Py_NewRef(PyList_GET_ITEM({iter_expr}.get(), {li_var})));\n"
                    ));
                    self.emit_assign_target(&f.target, &item_var, indent + 2, out);
                    for s in &f.body {
                        self.emit_stmt(s, indent + 2, out);
                    }
                }
                out.push_str(&format!(
                    "{pad}    }}\n{pad}}} else {{\n{pad}    PyRef {it_var}(PyObject_GetIter({iter_expr}.get()));\n{pad}    if (!{it_var}.get()) return nullptr;\n{pad}    for (;;) {{\n{pad}        PyRef {item_var}(PyIter_Next({it_var}.get()));\n{pad}        if (!{item_var}.get()) {{ if (PyErr_Occurred()) return nullptr; break; }}\n"
                ));
                self.emit_assign_target(&f.target, &item_var, indent + 2, out);
                for s in &f.body {
                    self.emit_stmt(s, indent + 2, out);
                }
                out.push_str(&format!("{pad}    }}\n{pad}}}\n"));
                self.hoisted_globals = saved_hg;
            }
            Stmt::Raise(r) => {
                if let Some(exc) = &r.exc {
                    let Some(ev) = self.emit_expr(exc, indent, out) else {
                        self.ok = false;
                        return;
                    };
                    out.push_str(&format!(
                        "{pad}PyErr_SetObject(PyExceptionInstance_Check({ev}.get()) ? (PyObject*)Py_TYPE({ev}.get()) : {ev}.get(), {ev}.get());\n{pad}return nullptr;\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "{pad}PyErr_SetString(PyExc_RuntimeError, \"No active exception to reraise\");\n{pad}return nullptr;\n"
                    ));
                }
            }
            Stmt::Assert(a) => {
                let Some(cond) = self.emit_expr(&a.test, indent, out) else {
                    self.ok = false;
                    return;
                };
                let tr = self.next_tmp("atr");
                out.push_str(&format!(
                    "{pad}int {tr} = PyObject_IsTrue({cond}.get());\n{pad}if ({tr} < 0) return nullptr;\n{pad}if (!{tr}) {{\n"
                ));
                if let Some(msg) = &a.msg {
                    let Some(mv) = self.emit_expr(msg, indent + 1, out) else {
                        self.ok = false;
                        return;
                    };
                    out.push_str(&format!(
                        "{pad}    PyErr_SetObject(PyExc_AssertionError, {mv}.get());\n"
                    ));
                } else {
                    out.push_str(&format!("{pad}    PyErr_SetNone(PyExc_AssertionError);\n"));
                }
                out.push_str(&format!("{pad}    return nullptr;\n{pad}}}\n"));
            }
            _ => self.ok = false,
        }
    }

    fn emit_elif_chain(
        &mut self,
        clauses: &[ast::ElifElseClause],
        idx: usize,
        indent: usize,
        out: &mut String,
    ) {
        let pad = "    ".repeat(indent);
        if idx >= clauses.len() {
            out.push_str(&format!("{pad}}}\n"));
            return;
        }
        let c = &clauses[idx];
        if let Some(test) = &c.test {
            out.push_str(&format!("{pad}}} else {{\n"));
            let Some(cond) = self.emit_expr(test, indent + 1, out) else {
                self.ok = false;
                return;
            };
            let tr = self.next_tmp("etr");
            out.push_str(&format!(
                "{pad}    int {tr} = PyObject_IsTrue({cond}.get());\n{pad}    if ({tr} < 0) return nullptr;\n{pad}    if ({tr}) {{\n"
            ));
            for s in &c.body {
                self.emit_stmt(s, indent + 2, out);
            }
            self.emit_elif_chain(clauses, idx + 1, indent + 1, out);
            out.push_str(&format!("{pad}}}\n"));
        } else {
            out.push_str(&format!("{pad}}} else {{\n"));
            for s in &c.body {
                self.emit_stmt(s, indent + 1, out);
            }
            out.push_str(&format!("{pad}}}\n"));
        }
    }

    fn emit_assign_target(&mut self, target: &Expr, val: &str, indent: usize, out: &mut String) {
        let pad = "    ".repeat(indent);
        match target {
            Expr::Name(n) => {
                let vname = format!("v_{}", cpp_ident(n.id.as_str()));
                out.push_str(&format!("{pad}{vname} = std::move({val});\n"));
            }
            Expr::Tuple(t) => {
                let seq = self.next_tmp("seq");
                let n = t.elts.len();
                out.push_str(&format!(
                    "{pad}PyRef {seq}(PySequence_Fast({val}.get(), \"cannot unpack non-iterable object\"));\n{pad}if (!{seq}.get()) return nullptr;\n{pad}if (PySequence_Fast_GET_SIZE({seq}.get()) != {n}) {{ PyErr_SetString(PyExc_ValueError, \"wrong number of values to unpack\"); return nullptr; }}\n"
                ));
                for (i, e) in t.elts.iter().enumerate() {
                    if let Expr::Name(en) = e {
                        let vname = format!("v_{}", cpp_ident(en.id.as_str()));
                        out.push_str(&format!(
                            "{pad}{vname} = PyRef(Py_NewRef(PySequence_Fast_GET_ITEM({seq}.get(), {i})));\n"
                        ));
                    } else {
                        self.ok = false;
                    }
                }
            }
            Expr::Subscript(s) => {
                let Some(obj) = self.emit_expr(&s.value, indent, out) else {
                    self.ok = false;
                    return;
                };
                let Some(idx) = self.emit_expr(&s.slice, indent, out) else {
                    self.ok = false;
                    return;
                };
                out.push_str(&format!(
                    "{pad}if (PyObject_SetItem({obj}.get(), {idx}.get(), {val}.get()) < 0) return nullptr;\n"
                ));
            }
            Expr::Attribute(a) => {
                let Some(obj) = self.emit_expr(&a.value, indent, out) else {
                    self.ok = false;
                    return;
                };
                let an = self.intern_str(a.attr.as_str());
                out.push_str(&format!(
                    "{pad}if (PyObject_SetAttr({obj}.get(), {an}, {val}.get()) < 0) return nullptr;\n"
                ));
            }
            _ => self.ok = false,
        }
    }

    fn emit_expr(&mut self, expr: &Expr, indent: usize, out: &mut String) -> Option<String> {
        let pad = "    ".repeat(indent);
        match expr {
            Expr::NoneLiteral(_) => {
                let t = self.next_tmp("none");
                out.push_str(&format!("{pad}PyRef {t}(Py_NewRef(Py_None));\n"));
                Some(t)
            }
            Expr::BooleanLiteral(b) => {
                let t = self.next_tmp("bool");
                let sym = if b.value { "Py_True" } else { "Py_False" };
                out.push_str(&format!("{pad}PyRef {t}(Py_NewRef({sym}));\n"));
                Some(t)
            }
            Expr::NumberLiteral(n) => match &n.value {
                ast::Number::Int(iv) => {
                    let v: i64 = iv.to_string().parse().ok()?;
                    let c = self.intern_int(v);
                    let t = self.next_tmp("int");
                    out.push_str(&format!("{pad}PyRef {t}(Py_NewRef({c}));\n"));
                    Some(t)
                }
                ast::Number::Float(fv) => {
                    let c = self.intern_float(*fv);
                    let t = self.next_tmp("flt");
                    out.push_str(&format!("{pad}PyRef {t}(Py_NewRef({c}));\n"));
                    Some(t)
                }
                ast::Number::Complex { .. } => None,
            },
            Expr::StringLiteral(sl) => {
                let c = self.intern_str(sl.value.to_str());
                let t = self.next_tmp("str");
                out.push_str(&format!("{pad}PyRef {t}(Py_NewRef({c}));\n"));
                Some(t)
            }
            Expr::Name(n) => {
                let name = n.id.as_str();
                let t = self.next_tmp("nm");
                if let Some(bl_var) = self.borrowed_loop_vars.get(name) {
                    out.push_str(&format!("{pad}PyRef {t}(Py_NewRef({bl_var}));\n"));
                    return Some(t);
                }
                if let Some(raw_i) = self.unboxed_i64_vars.get(name).cloned() {
                    out.push_str(&format!(
                        "{pad}PyRef {t}(PyLong_FromLongLong({raw_i}));\n{pad}if (!{t}.get()) return nullptr;\n"
                    ));
                    return Some(t);
                }
                if self.accumulators.contains(name) {
                    self.emit_materialize_acc(name, &pad, out);
                }
                if self.locals.contains(name) {
                    let vname = format!("v_{}", cpp_ident(name));
                    let lit = cpp_string_literal(name);
                    out.push_str(&format!(
                        "{pad}if (!{vname}.get()) {{ PyErr_Format(PyExc_UnboundLocalError, \"cannot access local variable '%s'\", {lit}); return nullptr; }}\n{pad}PyRef {t}(Py_NewRef({vname}.get()));\n"
                    ));
                } else if let Some(hg) = self.hoisted_globals.get(name) {
                    out.push_str(&format!("{pad}PyRef {t}(Py_NewRef({hg}));\n"));
                } else {
                    let kn = self.intern_str(name);
                    let lit = cpp_string_literal(name);
                    out.push_str(&format!(
                        "{pad}PyObject* {t}_b = PyDict_GetItemWithError(_globals, {kn});\n{pad}if (!{t}_b) {{\n{pad}    if (PyErr_Occurred()) return nullptr;\n{pad}    {t}_b = PyDict_GetItemWithError(_builtins, {kn});\n{pad}    if (!{t}_b) {{ if (!PyErr_Occurred()) PyErr_Format(PyExc_NameError, \"name '%s' is not defined\", {lit}); return nullptr; }}\n{pad}}}\n{pad}PyRef {t}(Py_NewRef({t}_b));\n"
                    ));
                }
                Some(t)
            }
            Expr::UnaryOp(u) => {
                let inner = self.emit_expr(&u.operand, indent, out)?;
                let t = self.next_tmp("un");
                match u.op {
                    UnaryOp::USub => {
                        out.push_str(&format!("{pad}PyRef {t}(PyNumber_Negative({inner}.get()));\n{pad}if (!{t}.get()) return nullptr;\n"));
                    }
                    UnaryOp::UAdd => {
                        out.push_str(&format!("{pad}PyRef {t}(PyNumber_Positive({inner}.get()));\n{pad}if (!{t}.get()) return nullptr;\n"));
                    }
                    UnaryOp::Invert => {
                        out.push_str(&format!("{pad}PyRef {t}(PyNumber_Invert({inner}.get()));\n{pad}if (!{t}.get()) return nullptr;\n"));
                    }
                    UnaryOp::Not => {
                        out.push_str(&format!("{pad}int {t}_i = PyObject_Not({inner}.get());\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong({t}_i));\n"));
                    }
                }
                Some(t)
            }
            Expr::BinOp(b) => {
                let lhs = self.emit_expr(&b.left, indent, out)?;
                let rhs = self.emit_expr(&b.right, indent, out)?;
                let api = match b.op {
                    Operator::Add => "PyNumber_Add",
                    Operator::Sub => "PyNumber_Subtract",
                    Operator::Mult => "PyNumber_Multiply",
                    Operator::Div => "PyNumber_TrueDivide",
                    Operator::FloorDiv => "PyNumber_FloorDivide",
                    Operator::Mod => "PyNumber_Remainder",
                    Operator::LShift => "PyNumber_Lshift",
                    Operator::RShift => "PyNumber_Rshift",
                    Operator::BitOr => "PyNumber_Or",
                    Operator::BitXor => "PyNumber_Xor",
                    Operator::BitAnd => "PyNumber_And",
                    Operator::Pow => "PyNumber_Power",
                    _ => return None,
                };
                let t = self.next_tmp("bin");
                let call = if b.op == Operator::Pow {
                    format!("{api}({lhs}.get(), {rhs}.get(), Py_None)")
                } else {
                    format!("{api}({lhs}.get(), {rhs}.get())")
                };
                out.push_str(&format!(
                    "{pad}PyRef {t}({call});\n{pad}if (!{t}.get()) return nullptr;\n"
                ));
                Some(t)
            }
            Expr::BoolOp(b) => {
                if b.values.is_empty() {
                    return None;
                }
                let t = self.next_tmp("bo");
                let first = self.emit_expr(&b.values[0], indent, out)?;
                out.push_str(&format!("{pad}PyRef {t}(std::move({first}));\n"));
                for v in &b.values[1..] {
                    let tr = self.next_tmp("btr");
                    let cond = if b.op == BoolOp::And {
                        tr.to_string()
                    } else {
                        format!("!{tr}")
                    };
                    out.push_str(&format!(
                        "{pad}int {tr} = PyObject_IsTrue({t}.get());\n{pad}if ({tr} < 0) return nullptr;\n{pad}if ({cond}) {{\n"
                    ));
                    let next = self.emit_expr(v, indent + 1, out)?;
                    out.push_str(&format!("{pad}    {t} = std::move({next});\n{pad}}}\n"));
                }
                Some(t)
            }
            Expr::If(ie) => {
                let cond = self.emit_expr(&ie.test, indent, out)?;
                let tr = self.next_tmp("itr");
                let t = self.next_tmp("ife");
                out.push_str(&format!(
                    "{pad}int {tr} = PyObject_IsTrue({cond}.get());\n{pad}if ({tr} < 0) return nullptr;\n{pad}PyRef {t};\n{pad}if ({tr}) {{\n"
                ));
                let th = self.emit_expr(&ie.body, indent + 1, out)?;
                out.push_str(&format!(
                    "{pad}    {t} = std::move({th});\n{pad}}} else {{\n"
                ));
                let el = self.emit_expr(&ie.orelse, indent + 1, out)?;
                out.push_str(&format!("{pad}    {t} = std::move({el});\n{pad}}}\n"));
                Some(t)
            }
            Expr::Compare(c) => {
                if c.ops.len() != 1 || c.operands.len() != 2 {
                    return None;
                }
                let lhs = self.emit_expr(&c.operands[0], indent, out)?;
                let rhs = self.emit_expr(&c.operands[1], indent, out)?;
                let t = self.next_tmp("cmp");
                match c.ops[0] {
                    CmpOp::Eq => out.push_str(&format!("{pad}int {t}_i = PyObject_RichCompareBool({lhs}.get(), {rhs}.get(), Py_EQ);\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong({t}_i));\n")),
                    CmpOp::NotEq => out.push_str(&format!("{pad}int {t}_i = PyObject_RichCompareBool({lhs}.get(), {rhs}.get(), Py_NE);\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong({t}_i));\n")),
                    CmpOp::Lt => out.push_str(&format!("{pad}int {t}_i = PyObject_RichCompareBool({lhs}.get(), {rhs}.get(), Py_LT);\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong({t}_i));\n")),
                    CmpOp::LtE => out.push_str(&format!("{pad}int {t}_i = PyObject_RichCompareBool({lhs}.get(), {rhs}.get(), Py_LE);\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong({t}_i));\n")),
                    CmpOp::Gt => out.push_str(&format!("{pad}int {t}_i = PyObject_RichCompareBool({lhs}.get(), {rhs}.get(), Py_GT);\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong({t}_i));\n")),
                    CmpOp::GtE => out.push_str(&format!("{pad}int {t}_i = PyObject_RichCompareBool({lhs}.get(), {rhs}.get(), Py_GE);\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong({t}_i));\n")),
                    CmpOp::In => out.push_str(&format!("{pad}int {t}_i = PySequence_Contains({rhs}.get(), {lhs}.get());\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong({t}_i));\n")),
                    CmpOp::NotIn => out.push_str(&format!("{pad}int {t}_i = PySequence_Contains({rhs}.get(), {lhs}.get());\n{pad}if ({t}_i < 0) return nullptr;\n{pad}PyRef {t}(PyBool_FromLong(!{t}_i));\n")),
                    CmpOp::Is => out.push_str(&format!("{pad}PyRef {t}(PyBool_FromLong({lhs}.get() == {rhs}.get()));\n")),
                    CmpOp::IsNot => out.push_str(&format!("{pad}PyRef {t}(PyBool_FromLong({lhs}.get() != {rhs}.get()));\n")),
                }
                Some(t)
            }
            Expr::List(l) => {
                let t = self.next_tmp("lst");
                out.push_str(&format!(
                    "{pad}PyRef {t}(PyList_New({}));\n{pad}if (!{t}.get()) return nullptr;\n",
                    l.elts.len()
                ));
                for (i, e) in l.elts.iter().enumerate() {
                    let ev = self.emit_expr(e, indent, out)?;
                    out.push_str(&format!(
                        "{pad}PyList_SET_ITEM({t}.get(), {i}, {ev}.release());\n"
                    ));
                }
                Some(t)
            }
            Expr::Tuple(tup) => {
                let t = self.next_tmp("tup");
                out.push_str(&format!(
                    "{pad}PyRef {t}(PyTuple_New({}));\n{pad}if (!{t}.get()) return nullptr;\n",
                    tup.elts.len()
                ));
                for (i, e) in tup.elts.iter().enumerate() {
                    let ev = self.emit_expr(e, indent, out)?;
                    out.push_str(&format!(
                        "{pad}PyTuple_SET_ITEM({t}.get(), {i}, {ev}.release());\n"
                    ));
                }
                Some(t)
            }
            Expr::Dict(d) => {
                let t = self.next_tmp("dct");
                out.push_str(&format!(
                    "{pad}PyRef {t}(PyDict_New());\n{pad}if (!{t}.get()) return nullptr;\n"
                ));
                for it in &d.items {
                    let k = it.key.as_ref()?;
                    let kv = self.emit_expr(k, indent, out)?;
                    let vv = self.emit_expr(&it.value, indent, out)?;
                    out.push_str(&format!(
                        "{pad}if (PyDict_SetItem({t}.get(), {kv}.get(), {vv}.get()) < 0) return nullptr;\n"
                    ));
                }
                Some(t)
            }
            Expr::Subscript(s) => {
                let obj_ptr = if let Some(p) = self.emit_borrowed_leaf(&s.value, &pad, out) {
                    p
                } else {
                    let obj = self.emit_expr(&s.value, indent, out)?;
                    format!("{obj}.get()")
                };
                let idx_ptr = if let Some(p) = self.emit_borrowed_leaf(&s.slice, &pad, out) {
                    p
                } else {
                    let idx = self.emit_expr(&s.slice, indent, out)?;
                    format!("{idx}.get()")
                };
                let own_v = self.next_tmp("sown");
                let sp = self.next_tmp("sp");
                let t = self.next_tmp("sub");
                out.push_str(&format!(
                    "{pad}bool {own_v} = false;\n{pad}PyObject* {sp} = _sabik_fast_getitem_borrowed({obj_ptr}, {idx_ptr}, {own_v});\n{pad}if (!{sp}) return nullptr;\n{pad}PyRef {t}({own_v} ? {sp} : Py_NewRef({sp}));\n"
                ));
                Some(t)
            }
            Expr::Slice(s) => {
                let lo = if let Some(l) = &s.lower {
                    self.emit_expr(l, indent, out)?
                } else {
                    let t = self.next_tmp("sn");
                    out.push_str(&format!("{pad}PyRef {t}(Py_NewRef(Py_None));\n"));
                    t
                };
                let hi = if let Some(u) = &s.upper {
                    self.emit_expr(u, indent, out)?
                } else {
                    let t = self.next_tmp("sn");
                    out.push_str(&format!("{pad}PyRef {t}(Py_NewRef(Py_None));\n"));
                    t
                };
                let st = if let Some(st) = &s.step {
                    self.emit_expr(st, indent, out)?
                } else {
                    let t = self.next_tmp("sn");
                    out.push_str(&format!("{pad}PyRef {t}(Py_NewRef(Py_None));\n"));
                    t
                };
                let t = self.next_tmp("sl");
                out.push_str(&format!(
                    "{pad}PyRef {t}(PySlice_New({lo}.get(), {hi}.get(), {st}.get()));\n{pad}if (!{t}.get()) return nullptr;\n"
                ));
                Some(t)
            }
            Expr::Attribute(a) => {
                let obj = self.emit_expr(&a.value, indent, out)?;
                let an = self.intern_str(a.attr.as_str());
                let t = self.next_tmp("attr");
                out.push_str(&format!(
                    "{pad}PyRef {t}(PyObject_GetAttr({obj}.get(), {an}));\n{pad}if (!{t}.get()) return nullptr;\n"
                ));
                Some(t)
            }
            Expr::Call(c) => {
                // Fast len(x) when not shadowed locally
                if let Expr::Name(fn_n) = c.func.as_ref() {
                    if fn_n.id.as_str() == "len"
                        && c.arguments.args.len() == 1
                        && !self.locals.contains("len")
                    {
                        let a0 = self.emit_expr(&c.arguments.args[0], indent, out)?;
                        let t = self.next_tmp("len");
                        out.push_str(&format!(
                            "{pad}Py_ssize_t {t}_s = PyObject_Size({a0}.get());\n{pad}if ({t}_s < 0) return nullptr;\n{pad}PyRef {t}(PyLong_FromSsize_t({t}_s));\n{pad}if (!{t}.get()) return nullptr;\n"
                        ));
                        return Some(t);
                    }
                }
                // Method call fast path via PyObject_VectorcallMethod
                if let Expr::Attribute(attr) = c.func.as_ref() {
                    let obj = self.emit_expr(&attr.value, indent, out)?;
                    let mn = self.intern_str(attr.attr.as_str());
                    let mut arg_vars = Vec::with_capacity(c.arguments.args.len() + 1);
                    arg_vars.push(format!("{obj}.get()"));
                    for a in &c.arguments.args {
                        let av = self.emit_expr(a, indent, out)?;
                        arg_vars.push(format!("{av}.get()"));
                    }
                    let arr = self.next_tmp("ma");
                    let t = self.next_tmp("mc");
                    let nargs = c.arguments.args.len() + 1;
                    out.push_str(&format!(
                        "{pad}PyObject* {arr}[{nargs}] = {{{}}};\n{pad}PyRef {t}(PyObject_VectorcallMethod({mn}, {arr}, {nargs}, nullptr));\n{pad}if (!{t}.get()) return nullptr;\n",
                        arg_vars.join(", ")
                    ));
                    return Some(t);
                }
                let fobj = self.emit_expr(&c.func, indent, out)?;
                let mut arg_vars = Vec::with_capacity(c.arguments.args.len());
                for a in &c.arguments.args {
                    let av = self.emit_expr(a, indent, out)?;
                    arg_vars.push(format!("{av}.get()"));
                }
                let t = self.next_tmp("cl");
                if arg_vars.is_empty() {
                    out.push_str(&format!(
                        "{pad}PyRef {t}(PyObject_Vectorcall({fobj}.get(), nullptr, 0, nullptr));\n{pad}if (!{t}.get()) return nullptr;\n"
                    ));
                } else {
                    let arr = self.next_tmp("ca");
                    out.push_str(&format!(
                        "{pad}PyObject* {arr}[{}] = {{{}}};\n{pad}PyRef {t}(PyObject_Vectorcall({fobj}.get(), {arr}, {}, nullptr));\n{pad}if (!{t}.get()) return nullptr;\n",
                        arg_vars.len(),
                        arg_vars.join(", "),
                        arg_vars.len()
                    ));
                }
                Some(t)
            }
            _ => None,
        }
    }
}

fn find_i64_accumulators(stmts: &[Stmt], params: &BTreeSet<String>) -> BTreeSet<String> {
    let mut init_int = BTreeSet::new();
    let mut disqualified = params.clone();
    fn walk(stmts: &[Stmt], init_int: &mut BTreeSet<String>, disqualified: &mut BTreeSet<String>) {
        for s in stmts {
            match s {
                Stmt::Assign(a) => {
                    if a.targets.len() == 1 {
                        if let Expr::Name(n) = &a.targets[0] {
                            let is_int_lit = matches!(
                                a.value.as_ref(),
                                Expr::NumberLiteral(nl) if matches!(nl.value, ast::Number::Int(_))
                            );
                            if is_int_lit {
                                init_int.insert(n.id.to_string());
                            } else {
                                disqualified.insert(n.id.to_string());
                            }
                        } else if let Expr::Tuple(t) = &a.targets[0] {
                            for e in &t.elts {
                                if let Expr::Name(n) = e {
                                    disqualified.insert(n.id.to_string());
                                }
                            }
                        }
                    } else {
                        for t in &a.targets {
                            if let Expr::Name(n) = t {
                                disqualified.insert(n.id.to_string());
                            }
                        }
                    }
                }
                Stmt::AnnAssign(aa) => {
                    if let Expr::Name(n) = aa.target.as_ref() {
                        let is_int_lit = aa.value.as_ref().is_some_and(|v| {
                            matches!(
                                v.as_ref(),
                                Expr::NumberLiteral(nl) if matches!(nl.value, ast::Number::Int(_))
                            )
                        });
                        if is_int_lit {
                            init_int.insert(n.id.to_string());
                        } else {
                            disqualified.insert(n.id.to_string());
                        }
                    }
                }
                Stmt::AugAssign(aa) => {
                    if let Expr::Name(n) = aa.target.as_ref() {
                        if !matches!(aa.op, Operator::Add | Operator::Sub) {
                            disqualified.insert(n.id.to_string());
                        }
                    }
                }
                Stmt::For(f) => {
                    if let Expr::Name(n) = f.target.as_ref() {
                        disqualified.insert(n.id.to_string());
                    } else if let Expr::Tuple(t) = f.target.as_ref() {
                        for e in &t.elts {
                            if let Expr::Name(n) = e {
                                disqualified.insert(n.id.to_string());
                            }
                        }
                    }
                    walk(&f.body, init_int, disqualified);
                }
                Stmt::If(if_s) => {
                    walk(&if_s.body, init_int, disqualified);
                    for c in &if_s.elif_else_clauses {
                        walk(&c.body, init_int, disqualified);
                    }
                }
                Stmt::While(w) => walk(&w.body, init_int, disqualified),
                _ => {}
            }
        }
    }
    walk(stmts, &mut init_int, &mut disqualified);
    init_int.difference(&disqualified).cloned().collect()
}

fn loop_body_cannot_mutate_globals(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::Pass(_) | Stmt::Break(_) | Stmt::Continue(_) => {}
            Stmt::Assign(a) => {
                if !expr_cannot_mutate_globals(&a.value) {
                    return false;
                }
                for t in &a.targets {
                    if matches!(t, Expr::Attribute(_)) {
                        return false;
                    }
                }
            }
            Stmt::AnnAssign(aa) => {
                if matches!(aa.target.as_ref(), Expr::Attribute(_)) {
                    return false;
                }
                if let Some(v) = &aa.value {
                    if !expr_cannot_mutate_globals(v) {
                        return false;
                    }
                }
            }
            Stmt::AugAssign(aa) => {
                if matches!(aa.target.as_ref(), Expr::Attribute(_))
                    || !expr_cannot_mutate_globals(&aa.value)
                {
                    return false;
                }
            }
            Stmt::Expr(e) => {
                if !expr_cannot_mutate_globals(&e.value) {
                    return false;
                }
            }
            Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    if !expr_cannot_mutate_globals(v) {
                        return false;
                    }
                }
            }
            Stmt::If(if_s) => {
                if !expr_cannot_mutate_globals(&if_s.test)
                    || !loop_body_cannot_mutate_globals(&if_s.body)
                    || if_s.elif_else_clauses.iter().any(|c| {
                        c.test
                            .as_ref()
                            .is_some_and(|t| !expr_cannot_mutate_globals(t))
                            || !loop_body_cannot_mutate_globals(&c.body)
                    })
                {
                    return false;
                }
            }
            Stmt::For(f) => {
                if !expr_cannot_mutate_globals(&f.iter) || !loop_body_cannot_mutate_globals(&f.body)
                {
                    return false;
                }
            }
            Stmt::While(w) => {
                if !expr_cannot_mutate_globals(&w.test) || !loop_body_cannot_mutate_globals(&w.body)
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn expr_cannot_mutate_globals(expr: &Expr) -> bool {
    match expr {
        Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_)
        | Expr::StringLiteral(_)
        | Expr::Name(_) => true,
        Expr::UnaryOp(u) => expr_cannot_mutate_globals(&u.operand),
        Expr::BinOp(b) => {
            expr_cannot_mutate_globals(&b.left) && expr_cannot_mutate_globals(&b.right)
        }
        Expr::BoolOp(b) => b.values.iter().all(expr_cannot_mutate_globals),
        Expr::If(ie) => {
            expr_cannot_mutate_globals(&ie.test)
                && expr_cannot_mutate_globals(&ie.body)
                && expr_cannot_mutate_globals(&ie.orelse)
        }
        Expr::Compare(c) => c.operands.iter().all(expr_cannot_mutate_globals),
        Expr::Subscript(s) => {
            expr_cannot_mutate_globals(&s.value) && expr_cannot_mutate_globals(&s.slice)
        }
        Expr::List(l) => l.elts.iter().all(expr_cannot_mutate_globals),
        Expr::Tuple(t) => t.elts.iter().all(expr_cannot_mutate_globals),
        Expr::Call(c) => {
            let ok_fn = match c.func.as_ref() {
                Expr::Name(n) => matches!(
                    n.id.as_str(),
                    "len" | "abs" | "min" | "max" | "int" | "float" | "range"
                ),
                Expr::Attribute(a) => {
                    a.attr.as_str() == "append" && expr_cannot_mutate_globals(&a.value)
                }
                _ => false,
            };
            ok_fn && c.arguments.args.iter().all(expr_cannot_mutate_globals)
        }
        _ => false,
    }
}

fn stmts_reassign_var(stmts: &[Stmt], name: &str) -> bool {
    stmts.iter().any(|s| match s {
        Stmt::Assign(a) => a.targets.iter().any(|t| match t {
            Expr::Name(n) => n.id.as_str() == name,
            Expr::Tuple(tup) => tup
                .elts
                .iter()
                .any(|e| matches!(e, Expr::Name(n) if n.id.as_str() == name)),
            _ => false,
        }),
        Stmt::AnnAssign(aa) => matches!(aa.target.as_ref(), Expr::Name(n) if n.id.as_str() == name),
        Stmt::AugAssign(aa) => matches!(aa.target.as_ref(), Expr::Name(n) if n.id.as_str() == name),
        Stmt::If(if_s) => {
            stmts_reassign_var(&if_s.body, name)
                || if_s
                    .elif_else_clauses
                    .iter()
                    .any(|c| stmts_reassign_var(&c.body, name))
        }
        Stmt::For(f) => {
            matches!(f.target.as_ref(), Expr::Name(n) if n.id.as_str() == name)
                || stmts_reassign_var(&f.body, name)
        }
        Stmt::While(w) => stmts_reassign_var(&w.body, name),
        _ => false,
    })
}

fn loop_body_cannot_mutate_seq(stmts: &[Stmt], seq_name: &str) -> bool {
    if stmts_reassign_var(stmts, seq_name) {
        return false;
    }
    for s in stmts {
        match s {
            Stmt::Pass(_) | Stmt::Break(_) | Stmt::Continue(_) => {}
            Stmt::Assign(a) => {
                for t in &a.targets {
                    if let Expr::Subscript(sub) = t {
                        if matches!(sub.value.as_ref(), Expr::Name(n) if n.id.as_str() == seq_name)
                        {
                            return false;
                        }
                    }
                }
                if !expr_cannot_mutate_seq(&a.value, seq_name) {
                    return false;
                }
            }
            Stmt::AugAssign(aa) => {
                if let Expr::Subscript(sub) = aa.target.as_ref() {
                    if matches!(sub.value.as_ref(), Expr::Name(n) if n.id.as_str() == seq_name) {
                        return false;
                    }
                }
                if !expr_cannot_mutate_seq(&aa.value, seq_name) {
                    return false;
                }
            }
            Stmt::Expr(e) => {
                if !expr_cannot_mutate_seq(&e.value, seq_name) {
                    return false;
                }
            }
            Stmt::If(if_s) => {
                if !expr_cannot_mutate_seq(&if_s.test, seq_name)
                    || !loop_body_cannot_mutate_seq(&if_s.body, seq_name)
                    || if_s.elif_else_clauses.iter().any(|c| {
                        c.test
                            .as_ref()
                            .is_some_and(|t| !expr_cannot_mutate_seq(t, seq_name))
                            || !loop_body_cannot_mutate_seq(&c.body, seq_name)
                    })
                {
                    return false;
                }
            }
            Stmt::For(f) => {
                if !expr_cannot_mutate_seq(&f.iter, seq_name)
                    || !loop_body_cannot_mutate_seq(&f.body, seq_name)
                {
                    return false;
                }
            }
            Stmt::While(w) => {
                if !expr_cannot_mutate_seq(&w.test, seq_name)
                    || !loop_body_cannot_mutate_seq(&w.body, seq_name)
                {
                    return false;
                }
            }
            Stmt::Return(r) => {
                if r.value
                    .as_ref()
                    .is_some_and(|v| !expr_cannot_mutate_seq(v, seq_name))
                {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}

fn expr_cannot_mutate_seq(expr: &Expr, seq_name: &str) -> bool {
    match expr {
        Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_)
        | Expr::StringLiteral(_)
        | Expr::Name(_) => true,
        Expr::UnaryOp(u) => expr_cannot_mutate_seq(&u.operand, seq_name),
        Expr::BinOp(b) => {
            expr_cannot_mutate_seq(&b.left, seq_name) && expr_cannot_mutate_seq(&b.right, seq_name)
        }
        Expr::BoolOp(b) => b.values.iter().all(|v| expr_cannot_mutate_seq(v, seq_name)),
        Expr::If(ie) => {
            expr_cannot_mutate_seq(&ie.test, seq_name)
                && expr_cannot_mutate_seq(&ie.body, seq_name)
                && expr_cannot_mutate_seq(&ie.orelse, seq_name)
        }
        Expr::Compare(c) => c
            .operands
            .iter()
            .all(|o| expr_cannot_mutate_seq(o, seq_name)),
        Expr::Subscript(s) => {
            expr_cannot_mutate_seq(&s.value, seq_name) && expr_cannot_mutate_seq(&s.slice, seq_name)
        }
        Expr::List(l) => l.elts.iter().all(|e| expr_cannot_mutate_seq(e, seq_name)),
        Expr::Tuple(t) => t.elts.iter().all(|e| expr_cannot_mutate_seq(e, seq_name)),
        Expr::Call(c) => match c.func.as_ref() {
            Expr::Name(n) => {
                matches!(
                    n.id.as_str(),
                    "len" | "abs" | "min" | "max" | "int" | "float" | "range"
                ) && c
                    .arguments
                    .args
                    .iter()
                    .all(|a| expr_cannot_mutate_seq(a, seq_name))
            }
            Expr::Attribute(a) if a.attr.as_str() == "append" => {
                !matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() == seq_name)
                    && c.arguments
                        .args
                        .iter()
                        .all(|arg| expr_cannot_mutate_seq(arg, seq_name))
            }
            _ => false,
        },
        _ => false,
    }
}

fn collect_free_globals_in_stmts(
    stmts: &[Stmt],
    locals: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    for s in stmts {
        match s {
            Stmt::Assign(a) => collect_free_globals_in_expr(&a.value, locals, out),
            Stmt::AnnAssign(aa) => {
                if let Some(v) = &aa.value {
                    collect_free_globals_in_expr(v, locals, out);
                }
            }
            Stmt::AugAssign(aa) => collect_free_globals_in_expr(&aa.value, locals, out),
            Stmt::Expr(e) => collect_free_globals_in_expr(&e.value, locals, out),
            Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    collect_free_globals_in_expr(v, locals, out);
                }
            }
            Stmt::If(if_s) => {
                collect_free_globals_in_expr(&if_s.test, locals, out);
                collect_free_globals_in_stmts(&if_s.body, locals, out);
                for c in &if_s.elif_else_clauses {
                    if let Some(t) = &c.test {
                        collect_free_globals_in_expr(t, locals, out);
                    }
                    collect_free_globals_in_stmts(&c.body, locals, out);
                }
            }
            Stmt::For(f) => {
                collect_free_globals_in_expr(&f.iter, locals, out);
                collect_free_globals_in_stmts(&f.body, locals, out);
            }
            Stmt::While(w) => {
                collect_free_globals_in_expr(&w.test, locals, out);
                collect_free_globals_in_stmts(&w.body, locals, out);
            }
            _ => {}
        }
    }
}

fn collect_free_globals_in_expr(
    expr: &Expr,
    locals: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        Expr::Name(n) => {
            if !locals.contains(n.id.as_str()) {
                out.insert(n.id.to_string());
            }
        }
        Expr::UnaryOp(u) => collect_free_globals_in_expr(&u.operand, locals, out),
        Expr::BinOp(b) => {
            collect_free_globals_in_expr(&b.left, locals, out);
            collect_free_globals_in_expr(&b.right, locals, out);
        }
        Expr::BoolOp(b) => {
            for v in &b.values {
                collect_free_globals_in_expr(v, locals, out);
            }
        }
        Expr::If(ie) => {
            collect_free_globals_in_expr(&ie.test, locals, out);
            collect_free_globals_in_expr(&ie.body, locals, out);
            collect_free_globals_in_expr(&ie.orelse, locals, out);
        }
        Expr::Compare(c) => {
            for o in &c.operands {
                collect_free_globals_in_expr(o, locals, out);
            }
        }
        Expr::Subscript(s) => {
            collect_free_globals_in_expr(&s.value, locals, out);
            collect_free_globals_in_expr(&s.slice, locals, out);
        }
        Expr::List(l) => {
            for e in &l.elts {
                collect_free_globals_in_expr(e, locals, out);
            }
        }
        Expr::Tuple(t) => {
            for e in &t.elts {
                collect_free_globals_in_expr(e, locals, out);
            }
        }
        Expr::Call(c) => {
            if !matches!(c.func.as_ref(), Expr::Name(n) if matches!(n.id.as_str(), "len" | "abs" | "min" | "max" | "int" | "float" | "range"))
            {
                collect_free_globals_in_expr(&c.func, locals, out);
            }
            for a in &c.arguments.args {
                collect_free_globals_in_expr(a, locals, out);
            }
        }
        _ => {}
    }
}

/// Generate a standalone CPython C-API compiled module for a dynamic function (`ExecTier::CompiledCapi`).
pub fn generate_capi_region(
    hf: &HirFunction,
    ast_fn: &ast::StmtFunctionDef,
    region_sha256: &str,
) -> Option<GeneratedCppRegion> {
    if !is_capi_eligible(ast_fn) {
        return None;
    }
    let param_names: Vec<String> = ast_fn
        .parameters
        .args
        .iter()
        .map(|p| p.parameter.name.to_string())
        .collect();
    let param_set: BTreeSet<String> = param_names.iter().cloned().collect();
    let mut locals: BTreeSet<String> = param_set.clone();
    collect_locals(&ast_fn.body, &mut locals);
    let accumulators = find_i64_accumulators(&ast_fn.body, &param_set);

    let mut em = CapiEmitter::new(locals.clone(), accumulators.clone());
    // Ensure `range` string constant is available for fallback range loops
    let rn_sym = em.intern_str("range");
    let mut body = String::new();
    for s in &ast_fn.body {
        em.emit_stmt(s, 1, &mut body);
        if !em.ok {
            return None;
        }
    }
    body = body.replace("_rn_str", &rn_sym);

    let c_symbol = format!("pys_capi_{}", cpp_ident(&hf.name));
    let mod_name = format!("pys_capi_{c_symbol}");

    let mut statics = String::new();
    let mut init_code = String::new();
    for (s, idx) in &em.str_consts {
        statics.push_str(&format!("static PyObject* _sc_{idx} = nullptr;\n"));
        let lit = cpp_string_literal(s);
        init_code.push_str(&format!(
            "    if (!_sc_{idx}) {{ _sc_{idx} = PyUnicode_InternFromString({lit}); if (!_sc_{idx}) return nullptr; }}\n"
        ));
    }
    for (v, idx) in &em.int_consts {
        statics.push_str(&format!("static PyObject* _ic_{idx} = nullptr;\n"));
        init_code.push_str(&format!(
            "    if (!_ic_{idx}) {{ _ic_{idx} = PyLong_FromLongLong({v}LL); if (!_ic_{idx}) return nullptr; }}\n"
        ));
    }
    for (v, idx) in em.float_consts.values() {
        statics.push_str(&format!("static PyObject* _fc_{idx} = nullptr;\n"));
        init_code.push_str(&format!(
            "    if (!_fc_{idx}) {{ _fc_{idx} = PyFloat_FromDouble({v:?}); if (!_fc_{idx}) return nullptr; }}\n"
        ));
    }

    let mut local_decls = String::new();
    for loc in &locals {
        local_decls.push_str(&format!("    PyRef v_{};\n", cpp_ident(loc)));
    }
    for acc in &accumulators {
        let cid = cpp_ident(acc);
        local_decls.push_str(&format!(
            "    int64_t _acc_{cid} = 0;\n    bool _acc_{cid}_unboxed = false;\n"
        ));
    }
    let mut param_binds = String::new();
    for (i, pn) in param_names.iter().enumerate() {
        param_binds.push_str(&format!(
            "    v_{} = PyRef(Py_NewRef(args[{i}]));\n",
            cpp_ident(pn)
        ));
    }

    let args_param = if param_names.is_empty() {
        "PyObject* const* /*args*/"
    } else {
        "PyObject* const* args"
    };

    let cpp = format!(
        r#"{CPP_PREAMBLE}
#ifdef SABIK_HAS_PYTHON_H
struct PyRef {{
    PyObject* p = nullptr;
    PyRef() = default;
    explicit PyRef(PyObject* ptr) : p(ptr) {{}}
    PyRef(const PyRef&) = delete;
    PyRef& operator=(const PyRef&) = delete;
    PyRef(PyRef&& o) noexcept : p(o.p) {{ o.p = nullptr; }}
    PyRef& operator=(PyRef&& o) noexcept {{
        if (this != &o) {{ Py_XDECREF(p); p = o.p; o.p = nullptr; }}
        return *this;
    }}
    ~PyRef() {{ Py_XDECREF(p); }}
    PyObject* get() const {{ return p; }}
    PyObject* release() {{ PyObject* r = p; p = nullptr; return r; }}
}};

[[maybe_unused]] static inline bool _sabik_try_i64(PyObject* o, int64_t& out) {{
    if (!PyLong_CheckExact(o)) return false;
    int ovf = 0;
    long long v = PyLong_AsLongLongAndOverflow(o, &ovf);
    if (ovf != 0) return false;
    out = static_cast<int64_t>(v);
    return true;
}}

[[maybe_unused]] static inline PyObject* _sabik_fast_getitem_borrowed(PyObject* obj, PyObject* key, bool& owned) {{
    if (PyDict_CheckExact(obj)) {{
        owned = false;
        PyObject* v = PyDict_GetItemWithError(obj, key);
        if (!v && !PyErr_Occurred()) PyErr_SetObject(PyExc_KeyError, key);
        return v;
    }}
    owned = true;
    return PyObject_GetItem(obj, key);
}}

{statics}
static PyObject* _sabik_impl_{c_symbol}(PyObject* _globals, {args_param}, Py_ssize_t nargs) {{
    (void)_globals;
    if (nargs != {nparams}) {{
        Py_RETURN_NOTIMPLEMENTED;
    }}
    PyObject* _builtins = PyEval_GetBuiltins();
    (void)_builtins;
{local_decls}{param_binds}{body}    Py_RETURN_NONE;
}}

static PyMethodDef _sabik_bound_{c_symbol} = {{
    "{py_name}",
    reinterpret_cast<PyCFunction>(reinterpret_cast<void(*)()>(_sabik_impl_{c_symbol})),
    METH_FASTCALL,
    "Sabik C-API compiled function"
}};

static PyObject* _sabik_bind_{c_symbol}(PyObject* /*self*/, PyObject* globals_dict) {{
    if (!PyDict_Check(globals_dict)) {{
        PyErr_SetString(PyExc_TypeError, "globals must be a dict");
        return nullptr;
    }}
    return PyCFunction_NewEx(&_sabik_bound_{c_symbol}, globals_dict, nullptr);
}}

static PyMethodDef _sabik_mod_methods_{c_symbol}[] = {{
    {{"bind", _sabik_bind_{c_symbol}, METH_O, "Bind globals dict to compiled C-API function"}},
    {{nullptr, nullptr, 0, nullptr}}
}};

static struct PyModuleDef _sabik_mod_{c_symbol} = {{
    PyModuleDef_HEAD_INIT,
    "{mod_name}",
    nullptr,
    -1,
    _sabik_mod_methods_{c_symbol},
    nullptr,
    nullptr,
    nullptr,
    nullptr
}};

PyMODINIT_FUNC PyInit_{mod_name}(void) {{
{init_code}    return PyModule_Create(&_sabik_mod_{c_symbol});
}}
#endif
"#,
        nparams = param_names.len(),
        py_name = hf.name,
    );

    Some(GeneratedCppRegion {
        spec: NativeFuncSpec {
            py_name: hf.name.clone(),
            c_symbol,
            params: Vec::new(),
            ret: NativeType::Void,
            region_sha256: region_sha256.to_string(),
            fast_math: false,
            kind: RegionKind::CapiFunction,
            requires_python_h: true,
        },
        cpp_source: cpp,
    })
}
