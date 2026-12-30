use crate::codegen::abi::{NativeFuncSpec, NativeType, RegionKind, CPP_PREAMBLE};
use crate::codegen::cpp_gen::{cpp_ident, cpp_string_literal, GeneratedCppRegion};
use crate::frontend::parser::parse_module_py314;
use crate::frontend::types::PysType;
use crate::ir::hir::{HirClass, HirModule};
use crate::project::cache_db::sha256_hex;
use crate::source_map::SourceMap;
use ruff_python_ast::{self as ast, BoolOp, CmpOp, Expr, Operator, Stmt, UnaryOp};
use ruff_text_size::Ranged;
use std::collections::{BTreeSet, HashMap};

#[derive(Debug, Clone, PartialEq, Eq)]
enum FieldRepr {
    I64,
    F64,
    Bool,
    PyObj,
}

impl FieldRepr {
    fn from_pys(ty: &PysType) -> Self {
        match ty {
            PysType::Int => Self::I64,
            PysType::Float => Self::F64,
            PysType::Bool => Self::Bool,
            _ => Self::PyObj,
        }
    }

    fn c_type(&self) -> &'static str {
        match self {
            Self::I64 => "int64_t",
            Self::F64 => "double",
            Self::Bool => "bool",
            Self::PyObj => "PyObject*",
        }
    }

    fn is_scalar(&self) -> bool {
        !matches!(self, Self::PyObj)
    }
}

#[derive(Debug, Clone)]
struct ClassFieldInfo {
    name: String,
    cname: String,
    repr: FieldRepr,
    default_expr: Option<ConstDefault>,
}

#[derive(Debug, Clone)]
enum ConstDefault {
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(String),
    NoneVal,
}

fn parse_const_default(expr: &Expr) -> Option<ConstDefault> {
    match expr {
        Expr::NumberLiteral(nl) => match &nl.value {
            ast::Number::Int(iv) => iv.to_string().parse::<i64>().ok().map(ConstDefault::Int),
            ast::Number::Float(fv) => Some(ConstDefault::Float(*fv)),
            _ => None,
        },
        Expr::UnaryOp(u) if u.op == UnaryOp::USub => {
            if let Expr::NumberLiteral(nl) = u.operand.as_ref() {
                match &nl.value {
                    ast::Number::Int(iv) => {
                        let s = format!("-{}", iv);
                        s.parse::<i64>().ok().map(ConstDefault::Int)
                    }
                    ast::Number::Float(fv) => Some(ConstDefault::Float(-*fv)),
                    _ => None,
                }
            } else {
                None
            }
        }
        Expr::BooleanLiteral(b) => Some(ConstDefault::Bool(b.value)),
        Expr::StringLiteral(s) => Some(ConstDefault::Str(s.value.to_str().to_string())),
        Expr::NoneLiteral(_) => Some(ConstDefault::NoneVal),
        _ => None,
    }
}

fn cls_uses_dynamic_dict(stmts: &[Stmt]) -> bool {
    for s in stmts {
        match s {
            Stmt::FunctionDef(f) => {
                if f.is_async || cls_uses_dynamic_dict(&f.body) {
                    return true;
                }
            }
            Stmt::Expr(e) => {
                if expr_uses_dynamic_dict(&e.value) {
                    return true;
                }
            }
            Stmt::Assign(a) => {
                if expr_uses_dynamic_dict(&a.value) || a.targets.iter().any(expr_uses_dynamic_dict)
                {
                    return true;
                }
            }
            Stmt::AnnAssign(aa) => {
                if expr_uses_dynamic_dict(&aa.target)
                    || aa.value.as_ref().is_some_and(|v| expr_uses_dynamic_dict(v))
                {
                    return true;
                }
            }
            Stmt::AugAssign(aa) => {
                if expr_uses_dynamic_dict(&aa.target) || expr_uses_dynamic_dict(&aa.value) {
                    return true;
                }
            }
            Stmt::Return(r) => {
                if r.value.as_ref().is_some_and(|v| expr_uses_dynamic_dict(v)) {
                    return true;
                }
            }
            Stmt::If(if_s) => {
                if expr_uses_dynamic_dict(&if_s.test)
                    || cls_uses_dynamic_dict(&if_s.body)
                    || if_s.elif_else_clauses.iter().any(|c| {
                        c.test.as_ref().is_some_and(expr_uses_dynamic_dict)
                            || cls_uses_dynamic_dict(&c.body)
                    })
                {
                    return true;
                }
            }
            Stmt::For(f) => {
                if expr_uses_dynamic_dict(&f.iter) || cls_uses_dynamic_dict(&f.body) {
                    return true;
                }
            }
            Stmt::While(w) if expr_uses_dynamic_dict(&w.test) || cls_uses_dynamic_dict(&w.body) => {
                return true;
            }
            _ => {}
        }
    }
    false
}

fn expr_uses_dynamic_dict(expr: &Expr) -> bool {
    match expr {
        Expr::Attribute(a) => a.attr.as_str() == "__dict__" || expr_uses_dynamic_dict(&a.value),
        Expr::Call(c) => {
            if let Expr::Name(n) = c.func.as_ref() {
                if matches!(
                    n.id.as_str(),
                    "setattr" | "delattr" | "getattr" | "vars" | "super"
                ) {
                    return true;
                }
            }
            expr_uses_dynamic_dict(&c.func)
                || c.arguments.args.iter().any(expr_uses_dynamic_dict)
                || c.arguments
                    .keywords
                    .iter()
                    .any(|k| expr_uses_dynamic_dict(&k.value))
        }
        Expr::BinOp(b) => expr_uses_dynamic_dict(&b.left) || expr_uses_dynamic_dict(&b.right),
        Expr::UnaryOp(u) => expr_uses_dynamic_dict(&u.operand),
        Expr::Yield(_) | Expr::YieldFrom(_) | Expr::Await(_) => true,
        _ => false,
    }
}

fn dataclass_has_unsupported_args(cls: &ast::StmtClassDef) -> bool {
    for dec in &cls.decorator_list {
        match &dec.expression {
            Expr::Name(n) if n.id.as_str() == "dataclass" => {}
            Expr::Attribute(a) if a.attr.as_str() == "dataclass" => {}
            Expr::Call(c) => {
                let is_dc = match c.func.as_ref() {
                    Expr::Name(n) => n.id.as_str() == "dataclass",
                    Expr::Attribute(a) => a.attr.as_str() == "dataclass",
                    _ => false,
                };
                if !is_dc {
                    return true;
                }
                // Reject frozen=True, order=True, eq=True (unless default), slots=True is fine
                for kw in &c.arguments.keywords {
                    let Some(arg) = &kw.arg else {
                        return true;
                    };
                    if arg.as_str() == "slots" {
                        continue;
                    }
                    if arg.as_str() == "frozen" {
                        if matches!(&kw.value, Expr::BooleanLiteral(b) if b.value) {
                            return true;
                        }
                        continue;
                    }
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}

fn is_dunder_name(name: &str) -> bool {
    name.starts_with("__") && name.ends_with("__") && name.len() >= 4
}

fn is_native_class_eligible(hc: &HirClass, cls: &ast::StmtClassDef) -> bool {
    if hc.fields.is_empty() {
        return false;
    }
    if !hc.bases.is_empty() && !(hc.bases.len() == 1 && hc.bases[0] == "object") {
        return false;
    }
    if dataclass_has_unsupported_args(cls) {
        return false;
    }
    if cls_uses_dynamic_dict(&cls.body) {
        return false;
    }
    // Reject classes defining lifecycle/attribute-dispatch dunders that change object creation or access semantics
    if hc.methods.iter().any(|m| {
        matches!(
            m.name.as_str(),
            "__new__"
                | "__del__"
                | "__getattr__"
                | "__getattribute__"
                | "__setattr__"
                | "__delattr__"
        )
    }) {
        return false;
    }
    // Reject if any field name collides with a method name
    let method_names: BTreeSet<&str> = hc.methods.iter().map(|m| m.name.as_str()).collect();
    if hc
        .fields
        .iter()
        .any(|f| method_names.contains(f.name.as_str()))
    {
        return false;
    }
    // Reject if there are unannotated class-level assignments (like class variables) other than dataclass/field defaults
    for s in &cls.body {
        if let Stmt::Assign(_) = s {
            return false;
        }
    }
    // At least one scalar field or at least one compilable non-dunder method
    let has_scalar = hc
        .fields
        .iter()
        .any(|f| FieldRepr::from_pys(&f.ty).is_scalar());
    let has_compilable_method = hc
        .methods
        .iter()
        .any(|m| !is_dunder_name(&m.name) && !m.is_classmethod && !m.is_property);
    has_scalar || has_compilable_method
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ClsValTy {
    I64,
    F64,
    Bool,
    Void,
    SelfObj,
}

impl ClsValTy {
    fn from_pys(ty: &PysType, class_name: &str) -> Option<Self> {
        match ty {
            PysType::Int => Some(Self::I64),
            PysType::Float => Some(Self::F64),
            PysType::Bool => Some(Self::Bool),
            PysType::NoneType => Some(Self::Void),
            PysType::Class(c) if c == class_name => Some(Self::SelfObj),
            PysType::Object(sh) if sh.name == class_name => Some(Self::SelfObj),
            _ => None,
        }
    }

    fn is_scalar(&self) -> bool {
        matches!(self, Self::I64 | Self::F64 | Self::Bool)
    }

    fn c_type(&self, struct_name: &str) -> String {
        match self {
            Self::I64 => "int64_t".to_string(),
            Self::F64 => "double".to_string(),
            Self::Bool => "bool".to_string(),
            Self::Void => "void".to_string(),
            Self::SelfObj => format!("{struct_name}*"),
        }
    }
}

struct MethodEmitter<'a> {
    class_name: &'a str,
    struct_name: &'a str,
    type_name: &'a str,
    fields: &'a HashMap<String, ClassFieldInfo>,
    field_order: &'a [ClassFieldInfo],
    sibling_methods: &'a HashMap<String, (Vec<ClsValTy>, ClsValTy, bool)>,
    source: &'a str,
    sm: &'a SourceMap,
    vars: HashMap<String, ClsValTy>,
    ret_ty: ClsValTy,
    is_static: bool,
    ok: bool,
}

impl<'a> MethodEmitter<'a> {
    fn pos(&self, range: ruff_text_size::TextRange) -> (u32, u32) {
        let p = self.sm.byte_to_pos(self.source, usize::from(range.start()));
        (p.line as u32, p.column as u32)
    }

    fn trap_ret(&self) -> &'static str {
        if self.ret_ty == ClsValTy::Void {
            "return;"
        } else {
            "return {};"
        }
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
                let Some((code, _)) = self.emit_expr(&e.value) else {
                    self.ok = false;
                    return;
                };
                out.push_str(&format!(
                    "{pad}(void)({code});\n{pad}if (_pys_trap->status != PYS_OK) {}\n",
                    self.trap_ret()
                ));
            }
            Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    if self.ret_ty == ClsValTy::SelfObj {
                        if let Some(alloc_code) = self.emit_self_ctor(v) {
                            out.push_str(&format!(
                                "{pad}{}* _ret_obj = {alloc_code};\n{pad}if (_pys_trap->status != PYS_OK || _ret_obj == nullptr) return nullptr;\n{pad}return _ret_obj;\n",
                                self.struct_name
                            ));
                            return;
                        }
                        if let Some(call_code) = self.emit_direct_self_sibling_call(v) {
                            out.push_str(&format!(
                                "{pad}{}* _ret_obj = {call_code};\n{pad}if (_pys_trap->status != PYS_OK || _ret_obj == nullptr) return nullptr;\n{pad}return _ret_obj;\n",
                                self.struct_name
                            ));
                            return;
                        }
                    }
                    let Some((code, val_ty)) = self.emit_expr(v) else {
                        self.ok = false;
                        return;
                    };
                    if self.ret_ty == ClsValTy::SelfObj {
                        if val_ty != ClsValTy::SelfObj {
                            self.ok = false;
                            return;
                        }
                        out.push_str(&format!(
                            "{pad}auto _ret_v = ({code});\n{pad}if (_pys_trap->status != PYS_OK) return nullptr;\n{pad}if (_ret_v != nullptr) Py_INCREF(reinterpret_cast<PyObject*>(_ret_v));\n{pad}return _ret_v;\n"
                        ));
                    } else {
                        if !val_ty.is_scalar() {
                            self.ok = false;
                            return;
                        }
                        let cast = format!(
                            "static_cast<{}>({code})",
                            self.ret_ty.c_type(self.struct_name)
                        );
                        out.push_str(&format!(
                            "{pad}auto _ret_v = ({cast});\n{pad}if (_pys_trap->status != PYS_OK) {}\n{pad}return _ret_v;\n",
                            self.trap_ret()
                        ));
                    }
                } else {
                    out.push_str(&format!("{pad}return;\n"));
                }
            }
            Stmt::Assign(a) => {
                if a.targets.len() != 1 {
                    self.ok = false;
                    return;
                }
                let Some((val_code, val_ty)) = self.emit_expr(&a.value) else {
                    self.ok = false;
                    return;
                };
                match &a.targets[0] {
                    Expr::Attribute(attr) => {
                        let Some((obj_c, f)) = self.resolve_field_target(attr) else {
                            self.ok = false;
                            return;
                        };
                        let ct = f.repr.c_type();
                        if !f.repr.is_scalar() || !val_ty.is_scalar() {
                            self.ok = false;
                            return;
                        }
                        out.push_str(&format!(
                            "{pad}{obj_c}->{} = static_cast<{ct}>({val_code});\n{pad}if (_pys_trap->status != PYS_OK) {}\n",
                            f.cname,
                            self.trap_ret()
                        ));
                    }
                    Expr::Name(n) => {
                        let name = n.id.to_string();
                        let cname = cpp_ident(&name);
                        if !self.vars.contains_key(&name) {
                            let ct = val_ty.c_type(self.struct_name);
                            self.vars.insert(name, val_ty);
                            out.push_str(&format!(
                                "{pad}{ct} {cname} = ({val_code});\n{pad}if (_pys_trap->status != PYS_OK) {}\n",
                                self.trap_ret()
                            ));
                        } else {
                            out.push_str(&format!(
                                "{pad}{cname} = ({val_code});\n{pad}if (_pys_trap->status != PYS_OK) {}\n",
                                self.trap_ret()
                            ));
                        }
                    }
                    _ => self.ok = false,
                }
            }
            Stmt::AnnAssign(aa) => {
                let Some(val) = &aa.value else {
                    self.ok = false;
                    return;
                };
                let Some((val_code, val_ty)) = self.emit_expr(val) else {
                    self.ok = false;
                    return;
                };
                match aa.target.as_ref() {
                    Expr::Attribute(attr) => {
                        let Some((obj_c, f)) = self.resolve_field_target(attr) else {
                            self.ok = false;
                            return;
                        };
                        if !f.repr.is_scalar() || !val_ty.is_scalar() {
                            self.ok = false;
                            return;
                        }
                        out.push_str(&format!(
                            "{pad}{obj_c}->{} = static_cast<{}>({val_code});\n{pad}if (_pys_trap->status != PYS_OK) {}\n",
                            f.cname,
                            f.repr.c_type(),
                            self.trap_ret()
                        ));
                    }
                    Expr::Name(n) => {
                        let name = n.id.to_string();
                        let cname = cpp_ident(&name);
                        let ct = val_ty.c_type(self.struct_name);
                        self.vars.insert(name, val_ty);
                        out.push_str(&format!(
                            "{pad}{ct} {cname} = ({val_code});\n{pad}if (_pys_trap->status != PYS_OK) {}\n",
                            self.trap_ret()
                        ));
                    }
                    _ => self.ok = false,
                }
            }
            Stmt::AugAssign(aa) => {
                let (line, col) = self.pos(aa.range());
                let Some((rhs_code, rhs_ty)) = self.emit_expr(&aa.value) else {
                    self.ok = false;
                    return;
                };
                match aa.target.as_ref() {
                    Expr::Attribute(attr) => {
                        let Some((obj_c, f)) = self.resolve_field_target(attr) else {
                            self.ok = false;
                            return;
                        };
                        let lhs_ty = match f.repr {
                            FieldRepr::I64 => ClsValTy::I64,
                            FieldRepr::F64 => ClsValTy::F64,
                            FieldRepr::Bool => ClsValTy::Bool,
                            FieldRepr::PyObj => {
                                self.ok = false;
                                return;
                            }
                        };
                        let lhs_c = format!("{obj_c}->{}", f.cname);
                        let Some((expr_c, _)) = emit_scalar_binop(
                            &lhs_c, &lhs_ty, aa.op, &rhs_code, &rhs_ty, line, col,
                        ) else {
                            self.ok = false;
                            return;
                        };
                        out.push_str(&format!(
                            "{pad}{lhs_c} = static_cast<{}>({expr_c});\n{pad}if (_pys_trap->status != PYS_OK) {}\n",
                            f.repr.c_type(),
                            self.trap_ret()
                        ));
                    }
                    Expr::Name(n) => {
                        let Some(lhs_ty) = self.vars.get(n.id.as_str()).cloned() else {
                            self.ok = false;
                            return;
                        };
                        let cname = cpp_ident(n.id.as_str());
                        let Some((expr_c, _)) = emit_scalar_binop(
                            &cname, &lhs_ty, aa.op, &rhs_code, &rhs_ty, line, col,
                        ) else {
                            self.ok = false;
                            return;
                        };
                        out.push_str(&format!(
                            "{pad}{cname} = ({expr_c});\n{pad}if (_pys_trap->status != PYS_OK) {}\n",
                            self.trap_ret()
                        ));
                    }
                    _ => self.ok = false,
                }
            }
            Stmt::If(if_s) => {
                let Some((cond, ct)) = self.emit_expr(&if_s.test) else {
                    self.ok = false;
                    return;
                };
                if !ct.is_scalar() {
                    self.ok = false;
                    return;
                }
                out.push_str(&format!("{pad}if ({cond}) {{\n"));
                for s in &if_s.body {
                    self.emit_stmt(s, indent + 1, out);
                }
                out.push_str(&format!("{pad}}}"));
                for clause in &if_s.elif_else_clauses {
                    if let Some(t) = &clause.test {
                        let Some((c2, c2t)) = self.emit_expr(t) else {
                            self.ok = false;
                            return;
                        };
                        if !c2t.is_scalar() {
                            self.ok = false;
                            return;
                        }
                        out.push_str(&format!(" else if ({c2}) {{\n"));
                    } else {
                        out.push_str(" else {\n");
                    }
                    for s in &clause.body {
                        self.emit_stmt(s, indent + 1, out);
                    }
                    out.push_str(&format!("{pad}}}"));
                }
                out.push('\n');
            }
            Stmt::While(w) => {
                let Some((cond, ct)) = self.emit_expr(&w.test) else {
                    self.ok = false;
                    return;
                };
                if !ct.is_scalar() {
                    self.ok = false;
                    return;
                }
                out.push_str(&format!("{pad}while ({cond}) {{\n"));
                for s in &w.body {
                    self.emit_stmt(s, indent + 1, out);
                }
                out.push_str(&format!("{pad}}}\n"));
            }
            Stmt::For(f) => {
                let Expr::Name(iv) = f.target.as_ref() else {
                    self.ok = false;
                    return;
                };
                let Expr::Call(call) = f.iter.as_ref() else {
                    self.ok = false;
                    return;
                };
                let Expr::Name(fn_n) = call.func.as_ref() else {
                    self.ok = false;
                    return;
                };
                if fn_n.id.as_str() != "range" {
                    self.ok = false;
                    return;
                }
                let (st_c, sp_c, step_c) = match call.arguments.args.len() {
                    1 => {
                        let Some((sp, spt)) = self.emit_expr(&call.arguments.args[0]) else {
                            self.ok = false;
                            return;
                        };
                        if !spt.is_scalar() {
                            self.ok = false;
                            return;
                        }
                        ("int64_t(0)".to_string(), sp, "int64_t(1)".to_string())
                    }
                    2 => {
                        let Some((st, stt)) = self.emit_expr(&call.arguments.args[0]) else {
                            self.ok = false;
                            return;
                        };
                        let Some((sp, spt)) = self.emit_expr(&call.arguments.args[1]) else {
                            self.ok = false;
                            return;
                        };
                        if !stt.is_scalar() || !spt.is_scalar() {
                            self.ok = false;
                            return;
                        }
                        (st, sp, "int64_t(1)".to_string())
                    }
                    3 => {
                        let Some((st, stt)) = self.emit_expr(&call.arguments.args[0]) else {
                            self.ok = false;
                            return;
                        };
                        let Some((sp, spt)) = self.emit_expr(&call.arguments.args[1]) else {
                            self.ok = false;
                            return;
                        };
                        let Some((step, stept)) = self.emit_expr(&call.arguments.args[2]) else {
                            self.ok = false;
                            return;
                        };
                        if !stt.is_scalar() || !spt.is_scalar() || !stept.is_scalar() {
                            self.ok = false;
                            return;
                        }
                        (st, sp, step)
                    }
                    _ => {
                        self.ok = false;
                        return;
                    }
                };
                let raw = iv.id.to_string();
                let vname = cpp_ident(&raw);
                let saved = self.vars.clone();
                self.vars.insert(raw, ClsValTy::I64);
                let (line, col) = self.pos(f.iter.range());
                out.push_str(&format!(
                    "{pad}{{\n{pad}    int64_t _step_{vname} = ({step_c});\n{pad}    if (_step_{vname} == 0) {{ pys_set_trap(_pys_trap, PYS_TRAP_VALUE_ERR, {line}, {col}); {} }}\n{pad}    for (int64_t {vname} = ({st_c}), _end_{vname} = ({sp_c}); _step_{vname} > 0 ? ({vname} < _end_{vname}) : ({vname} > _end_{vname}); {vname} += _step_{vname}) {{\n",
                    self.trap_ret()
                ));
                for s in &f.body {
                    self.emit_stmt(s, indent + 2, out);
                }
                out.push_str(&format!("{pad}    }}\n{pad}}}\n"));
                self.vars = saved;
            }
            _ => self.ok = false,
        }
    }

    fn resolve_field_target(&self, attr: &ast::ExprAttribute) -> Option<(String, ClassFieldInfo)> {
        let Expr::Name(obj_n) = attr.value.as_ref() else {
            return None;
        };
        let is_self_or_same = (obj_n.id.as_str() == "self" && !self.is_static)
            || matches!(self.vars.get(obj_n.id.as_str()), Some(ClsValTy::SelfObj));
        if !is_self_or_same {
            return None;
        }
        let f = self.fields.get(attr.attr.as_str())?.clone();
        let obj_c = if obj_n.id.as_str() == "self" && !self.is_static {
            "_self".to_string()
        } else {
            cpp_ident(obj_n.id.as_str())
        };
        Some((obj_c, f))
    }

    fn emit_direct_self_sibling_call(&mut self, expr: &Expr) -> Option<String> {
        let Expr::Call(c) = expr else {
            return None;
        };
        if !c.arguments.keywords.is_empty() {
            return None;
        }
        let Expr::Attribute(attr) = c.func.as_ref() else {
            return None;
        };
        let Expr::Name(n) = attr.value.as_ref() else {
            return None;
        };
        if !((n.id.as_str() == "self" && !self.is_static)
            || matches!(self.vars.get(n.id.as_str()), Some(ClsValTy::SelfObj)))
        {
            return None;
        }
        let (ptys, ret_ty, is_st) = self.sibling_methods.get(attr.attr.as_str())?.clone();
        if is_st || ret_ty != ClsValTy::SelfObj || c.arguments.args.len() != ptys.len() {
            return None;
        }
        let mut cargs = Vec::with_capacity(ptys.len() + 2);
        cargs.push(if n.id.as_str() == "self" {
            "_self".to_string()
        } else {
            cpp_ident(n.id.as_str())
        });
        for (i, a) in c.arguments.args.iter().enumerate() {
            let (ac, at) = self.emit_expr(a)?;
            if ptys[i] == ClsValTy::SelfObj {
                if at != ClsValTy::SelfObj {
                    return None;
                }
            } else if !at.is_scalar() {
                return None;
            }
            cargs.push(ac);
        }
        cargs.push("_pys_trap".to_string());
        Some(format!(
            "_sabik_m_{}({})",
            cpp_ident(attr.attr.as_str()),
            cargs.join(", ")
        ))
    }

    fn emit_self_ctor(&mut self, expr: &Expr) -> Option<String> {
        let Expr::Call(c) = expr else {
            return None;
        };
        let Expr::Name(n) = c.func.as_ref() else {
            return None;
        };
        if n.id.as_str() != self.class_name || !c.arguments.keywords.is_empty() {
            return None;
        }
        if c.arguments.args.len() != self.field_order.len() {
            return None;
        }
        // Only direct-alloc when all fields are scalar (safe without Py_INCREF wiring)
        if !self.field_order.iter().all(|f| f.repr.is_scalar()) {
            return None;
        }
        let mut assigns = Vec::new();
        for (i, arg) in c.arguments.args.iter().enumerate() {
            let f = &self.field_order[i];
            let (ac, _) = self.emit_expr(arg)?;
            assigns.push(format!(
                "_no->{} = static_cast<{}>({ac});",
                f.cname,
                f.repr.c_type()
            ));
        }
        let alloc_ty = if !self.is_static {
            "Py_TYPE(reinterpret_cast<PyObject*>(_self))".to_string()
        } else {
            format!("&{}", self.type_name)
        };
        Some(format!(
            "[&]() -> {sn}* {{ PyTypeObject* _tp = {alloc_ty}; PyObject* _po = _tp->tp_alloc(_tp, 0); if (!_po) {{ pys_set_trap(_pys_trap, PYS_TRAP_VALUE_ERR, 0, 0); return nullptr; }} {sn}* _no = reinterpret_cast<{sn}*>(_po); {assigns} return _no; }}()",
            sn = self.struct_name,
            assigns = assigns.join(" ")
        ))
    }

    fn emit_expr(&mut self, expr: &Expr) -> Option<(String, ClsValTy)> {
        let (line, col) = self.pos(expr.range());
        match expr {
            Expr::NumberLiteral(n) => match &n.value {
                ast::Number::Int(iv) => {
                    let s = iv.to_string();
                    s.parse::<i64>().ok()?;
                    Some((format!("int64_t({s}LL)"), ClsValTy::I64))
                }
                ast::Number::Float(fv) => Some((format!("double({fv:?})"), ClsValTy::F64)),
                ast::Number::Complex { .. } => None,
            },
            Expr::BooleanLiteral(b) => Some((
                if b.value { "true" } else { "false" }.to_string(),
                ClsValTy::Bool,
            )),
            Expr::Name(n) => {
                if n.id.as_str() == "self" && !self.is_static {
                    return Some(("_self".to_string(), ClsValTy::SelfObj));
                }
                let ty = self.vars.get(n.id.as_str())?.clone();
                Some((cpp_ident(n.id.as_str()), ty))
            }
            Expr::Attribute(attr) => {
                let (obj_c, f) = self.resolve_field_target(attr)?;
                let vty = match f.repr {
                    FieldRepr::I64 => ClsValTy::I64,
                    FieldRepr::F64 => ClsValTy::F64,
                    FieldRepr::Bool => ClsValTy::Bool,
                    FieldRepr::PyObj => return None,
                };
                Some((format!("{obj_c}->{}", f.cname), vty))
            }
            Expr::UnaryOp(u) => {
                let (inner, ty) = self.emit_expr(&u.operand)?;
                match u.op {
                    UnaryOp::USub => {
                        if ty == ClsValTy::I64 {
                            Some((
                                format!("pys_sub_i64(0, ({inner}), _pys_trap, {line}, {col})"),
                                ClsValTy::I64,
                            ))
                        } else if ty == ClsValTy::F64 {
                            Some((format!("(-({inner}))"), ClsValTy::F64))
                        } else {
                            None
                        }
                    }
                    UnaryOp::UAdd if ty.is_scalar() => Some((format!("(+({inner}))"), ty)),
                    UnaryOp::Not if ty.is_scalar() => {
                        Some((format!("(!({inner}))"), ClsValTy::Bool))
                    }
                    UnaryOp::Invert if ty == ClsValTy::I64 => {
                        Some((format!("(~({inner}))"), ClsValTy::I64))
                    }
                    _ => None,
                }
            }
            Expr::BinOp(b) => {
                let (lc, lt) = self.emit_expr(&b.left)?;
                let (rc, rt) = self.emit_expr(&b.right)?;
                emit_scalar_binop(&lc, &lt, b.op, &rc, &rt, line, col)
            }
            Expr::BoolOp(b) => {
                let op = match b.op {
                    BoolOp::And => " && ",
                    BoolOp::Or => " || ",
                };
                let mut parts = Vec::new();
                for v in &b.values {
                    let (c, vt) = self.emit_expr(v)?;
                    if !vt.is_scalar() {
                        return None;
                    }
                    parts.push(format!("({c})"));
                }
                Some((parts.join(op), ClsValTy::Bool))
            }
            Expr::If(ie) => {
                let (cc, ct) = self.emit_expr(&ie.test)?;
                if !ct.is_scalar() {
                    return None;
                }
                let (tc, tt) = self.emit_expr(&ie.body)?;
                let (ec, et) = self.emit_expr(&ie.orelse)?;
                let rt = if tt == ClsValTy::SelfObj && et == ClsValTy::SelfObj {
                    ClsValTy::SelfObj
                } else if tt.is_scalar() && et.is_scalar() {
                    if tt == ClsValTy::F64 || et == ClsValTy::F64 {
                        ClsValTy::F64
                    } else {
                        tt
                    }
                } else {
                    return None;
                };
                Some((format!("(({cc}) ? ({tc}) : ({ec}))"), rt))
            }
            Expr::Compare(c) => {
                if c.ops.len() != 1 || c.operands.len() != 2 {
                    return None;
                }
                let (lc, lt) = self.emit_expr(&c.operands[0])?;
                let (rc, rt) = self.emit_expr(&c.operands[1])?;
                if !lt.is_scalar() || !rt.is_scalar() {
                    return None;
                }
                let op = match c.ops[0] {
                    CmpOp::Eq => "==",
                    CmpOp::NotEq => "!=",
                    CmpOp::Lt => "<",
                    CmpOp::LtE => "<=",
                    CmpOp::Gt => ">",
                    CmpOp::GtE => ">=",
                    _ => return None,
                };
                Some((format!("(({lc}) {op} ({rc}))"), ClsValTy::Bool))
            }
            Expr::Call(c) => {
                if !c.arguments.keywords.is_empty() {
                    return None;
                }
                if let Expr::Attribute(attr) = c.func.as_ref() {
                    if let Expr::Name(n) = attr.value.as_ref() {
                        if n.id.as_str() == "math" {
                            return self.emit_math_call(
                                attr.attr.as_str(),
                                &c.arguments.args,
                                line,
                                col,
                            );
                        }
                        if (n.id.as_str() == "self" && !self.is_static)
                            || matches!(self.vars.get(n.id.as_str()), Some(ClsValTy::SelfObj))
                        {
                            if let Some((ptys, ret_ty, is_st)) =
                                self.sibling_methods.get(attr.attr.as_str()).cloned()
                            {
                                // Reject SelfObj-returning sibling calls inside general expressions
                                // so owned (+1) references can never leak; return-position calls are
                                // handled by `emit_direct_self_sibling_call`.
                                if is_st
                                    || ret_ty == ClsValTy::SelfObj
                                    || c.arguments.args.len() != ptys.len()
                                {
                                    return None;
                                }
                                let mut cargs = Vec::with_capacity(ptys.len() + 2);
                                cargs.push(if n.id.as_str() == "self" {
                                    "_self".to_string()
                                } else {
                                    cpp_ident(n.id.as_str())
                                });
                                for (i, a) in c.arguments.args.iter().enumerate() {
                                    let (ac, at) = self.emit_expr(a)?;
                                    if ptys[i] == ClsValTy::SelfObj {
                                        if at != ClsValTy::SelfObj {
                                            return None;
                                        }
                                    } else if !at.is_scalar() {
                                        return None;
                                    }
                                    cargs.push(ac);
                                }
                                cargs.push("_pys_trap".to_string());
                                return Some((
                                    format!(
                                        "_sabik_m_{}({})",
                                        cpp_ident(attr.attr.as_str()),
                                        cargs.join(", ")
                                    ),
                                    ret_ty,
                                ));
                            }
                        }
                    }
                    return None;
                }
                if let Expr::Name(fn_n) = c.func.as_ref() {
                    match fn_n.id.as_str() {
                        "abs" if c.arguments.args.len() == 1 => {
                            let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                            if !at.is_scalar() {
                                return None;
                            }
                            if at == ClsValTy::F64 {
                                return Some((format!("std::fabs({ac})"), ClsValTy::F64));
                            }
                            return Some((
                                format!("pys_abs_i64(static_cast<int64_t>({ac}), _pys_trap, {line}, {col})"),
                                ClsValTy::I64,
                            ));
                        }
                        "min" if c.arguments.args.len() == 2 => {
                            let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                            let (bc, bt) = self.emit_expr(&c.arguments.args[1])?;
                            if !at.is_scalar() || !bt.is_scalar() {
                                return None;
                            }
                            if at == ClsValTy::F64 || bt == ClsValTy::F64 {
                                return Some((
                                    format!("pys_min_f64(static_cast<double>({ac}), static_cast<double>({bc}))"),
                                    ClsValTy::F64,
                                ));
                            }
                            return Some((
                                format!("pys_min_i64(static_cast<int64_t>({ac}), static_cast<int64_t>({bc}))"),
                                ClsValTy::I64,
                            ));
                        }
                        "max" if c.arguments.args.len() == 2 => {
                            let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                            let (bc, bt) = self.emit_expr(&c.arguments.args[1])?;
                            if !at.is_scalar() || !bt.is_scalar() {
                                return None;
                            }
                            if at == ClsValTy::F64 || bt == ClsValTy::F64 {
                                return Some((
                                    format!("pys_max_f64(static_cast<double>({ac}), static_cast<double>({bc}))"),
                                    ClsValTy::F64,
                                ));
                            }
                            return Some((
                                format!("pys_max_i64(static_cast<int64_t>({ac}), static_cast<int64_t>({bc}))"),
                                ClsValTy::I64,
                            ));
                        }
                        "int" if c.arguments.args.len() == 1 => {
                            let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                            if !at.is_scalar() {
                                return None;
                            }
                            if at == ClsValTy::F64 {
                                return Some((
                                    format!("pys_cast_f64_to_i64(static_cast<double>({ac}), _pys_trap, {line}, {col})"),
                                    ClsValTy::I64,
                                ));
                            }
                            return Some((format!("static_cast<int64_t>({ac})"), ClsValTy::I64));
                        }
                        "float" if c.arguments.args.len() == 1 => {
                            let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                            if !at.is_scalar() {
                                return None;
                            }
                            return Some((format!("static_cast<double>({ac})"), ClsValTy::F64));
                        }
                        "round" if c.arguments.args.len() == 1 => {
                            let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                            if !at.is_scalar() {
                                return None;
                            }
                            return Some((
                                format!("pys_round_f64(static_cast<double>({ac}), _pys_trap, {line}, {col})"),
                                ClsValTy::I64,
                            ));
                        }
                        _ => {}
                    }
                }
                None
            }
            _ => None,
        }
    }

    fn emit_math_call(
        &mut self,
        name: &str,
        args: &[Expr],
        line: u32,
        col: u32,
    ) -> Option<(String, ClsValTy)> {
        match (name, args.len()) {
            ("sqrt", 1) => {
                let (x, xt) = self.emit_expr(&args[0])?;
                if !xt.is_scalar() {
                    return None;
                }
                Some((
                    format!("pys_math_sqrt(static_cast<double>({x}), _pys_trap, {line}, {col})"),
                    ClsValTy::F64,
                ))
            }
            ("sin", 1) | ("cos", 1) | ("tan", 1) | ("fabs", 1) => {
                let (x, xt) = self.emit_expr(&args[0])?;
                if !xt.is_scalar() {
                    return None;
                }
                Some((
                    format!("std::{name}(static_cast<double>({x}))"),
                    ClsValTy::F64,
                ))
            }
            ("pow", 2) | ("hypot", 2) => {
                let (x, xt) = self.emit_expr(&args[0])?;
                let (y, yt) = self.emit_expr(&args[1])?;
                if !xt.is_scalar() || !yt.is_scalar() {
                    return None;
                }
                Some((
                    format!("std::{name}(static_cast<double>({x}), static_cast<double>({y}))"),
                    ClsValTy::F64,
                ))
            }
            ("floor", 1) | ("ceil", 1) => {
                let (x, xt) = self.emit_expr(&args[0])?;
                if !xt.is_scalar() {
                    return None;
                }
                Some((
                    format!("pys_math_{name}(static_cast<double>({x}), _pys_trap, {line}, {col})"),
                    ClsValTy::I64,
                ))
            }
            ("log", 1) | ("log2", 1) | ("log10", 1) | ("exp", 1) | ("asin", 1) | ("acos", 1) => {
                let (x, xt) = self.emit_expr(&args[0])?;
                if !xt.is_scalar() {
                    return None;
                }
                Some((
                    format!("pys_math_{name}(static_cast<double>({x}), _pys_trap, {line}, {col})"),
                    ClsValTy::F64,
                ))
            }
            ("atan", 1) => {
                let (x, xt) = self.emit_expr(&args[0])?;
                if !xt.is_scalar() {
                    return None;
                }
                Some((
                    format!("pys_math_atan(static_cast<double>({x}))"),
                    ClsValTy::F64,
                ))
            }
            ("atan2", 2) => {
                let (y, yt) = self.emit_expr(&args[0])?;
                let (x, xt) = self.emit_expr(&args[1])?;
                if !yt.is_scalar() || !xt.is_scalar() {
                    return None;
                }
                Some((
                    format!("pys_math_atan2(static_cast<double>({y}), static_cast<double>({x}))"),
                    ClsValTy::F64,
                ))
            }
            _ => None,
        }
    }
}

fn emit_scalar_binop(
    lc: &str,
    lt: &ClsValTy,
    op: Operator,
    rc: &str,
    rt: &ClsValTy,
    line: u32,
    col: u32,
) -> Option<(String, ClsValTy)> {
    if matches!(lt, ClsValTy::SelfObj | ClsValTy::Void)
        || matches!(rt, ClsValTy::SelfObj | ClsValTy::Void)
    {
        return None;
    }
    let is_float = *lt == ClsValTy::F64 || *rt == ClsValTy::F64 || op == Operator::Div;
    if is_float {
        let l = format!("static_cast<double>({lc})");
        let r = format!("static_cast<double>({rc})");
        let code = match op {
            Operator::Add => format!("({l} + {r})"),
            Operator::Sub => format!("({l} - {r})"),
            Operator::Mult => format!("({l} * {r})"),
            Operator::Div => format!("pys_div_f64({l}, {r}, _pys_trap, {line}, {col})"),
            Operator::FloorDiv => {
                format!("std::floor(pys_div_f64({l}, {r}, _pys_trap, {line}, {col}))")
            }
            Operator::Mod => format!("pys_pymod_f64({l}, {r}, _pys_trap, {line}, {col})"),
            Operator::Pow => format!("std::pow({l}, {r})"),
            _ => return None,
        };
        Some((code, ClsValTy::F64))
    } else {
        let code = match op {
            Operator::Add => format!("pys_add_i64({lc}, {rc}, _pys_trap, {line}, {col})"),
            Operator::Sub => format!("pys_sub_i64({lc}, {rc}, _pys_trap, {line}, {col})"),
            Operator::Mult => format!("pys_mul_i64({lc}, {rc}, _pys_trap, {line}, {col})"),
            Operator::FloorDiv => {
                format!("pys_floordiv_i64({lc}, {rc}, _pys_trap, {line}, {col})")
            }
            Operator::Mod => format!("pys_pymod_i64({lc}, {rc}, _pys_trap, {line}, {col})"),
            Operator::LShift => format!("pys_shl_i64({lc}, {rc}, _pys_trap, {line}, {col})"),
            Operator::RShift => format!("pys_shr_i64({lc}, {rc}, _pys_trap, {line}, {col})"),
            Operator::Pow => format!("pys_pow_i64({lc}, {rc}, _pys_trap, {line}, {col})"),
            Operator::BitAnd => format!("(({lc}) & ({rc}))"),
            Operator::BitOr => format!("(({lc}) | ({rc}))"),
            Operator::BitXor => format!("(({lc}) ^ ({rc}))"),
            _ => return None,
        };
        Some((code, ClsValTy::I64))
    }
}

fn check_simple_init_body(
    init_fn: &ast::StmtFunctionDef,
    field_map: &HashMap<String, ClassFieldInfo>,
) -> Option<Vec<(String, String)>> {
    // Verify __init__ only contains direct `self.<field> = <param>` (or constant default) assignments!
    // Otherwise keep the class safely in Python to guarantee 100% semantic equivalence.
    let mut param_names: BTreeSet<String> = BTreeSet::new();
    for p in init_fn.parameters.args.iter().skip(1) {
        param_names.insert(p.parameter.name.to_string());
    }
    let mut assignments = Vec::new();
    for s in &init_fn.body {
        match s {
            Stmt::Pass(_) => {}
            Stmt::Expr(e) if matches!(e.value.as_ref(), Expr::StringLiteral(_)) => {}
            Stmt::Assign(a) if a.targets.len() == 1 => {
                let Expr::Attribute(attr) = &a.targets[0] else {
                    return None;
                };
                if !matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self") {
                    return None;
                }
                let fname = attr.attr.to_string();
                if !field_map.contains_key(&fname) {
                    return None;
                }
                let rhs = match a.value.as_ref() {
                    Expr::Name(n) if param_names.contains(n.id.as_str()) => n.id.to_string(),
                    _ => return None,
                };
                assignments.push((fname, rhs));
            }
            Stmt::AnnAssign(aa) => {
                let Expr::Attribute(attr) = aa.target.as_ref() else {
                    return None;
                };
                if !matches!(attr.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self") {
                    return None;
                }
                let fname = attr.attr.to_string();
                if !field_map.contains_key(&fname) {
                    return None;
                }
                let Some(val) = &aa.value else {
                    return None;
                };
                let rhs = match val.as_ref() {
                    Expr::Name(n) if param_names.contains(n.id.as_str()) => n.id.to_string(),
                    _ => return None,
                };
                assignments.push((fname, rhs));
            }
            _ => return None,
        }
    }
    Some(assignments)
}

/// Single-source-of-truth C struct field layout shared by `class_gen`, `cpp_gen`, and `top_loop`
/// so external direct field reads/writes always match `SabikObj_<Name>` byte offsets verbatim.
#[derive(Debug, Clone)]
pub struct NativeClassFieldLayout {
    pub name: String,
    pub cname: String,
    pub ty: PysType,
    pub c_type: &'static str,
    pub is_scalar: bool,
}

#[derive(Debug, Clone)]
pub struct NativeClassLayout {
    pub name: String,
    pub struct_name: String,
    pub fields: Vec<NativeClassFieldLayout>,
}

/// Emit the exact C++ struct definition for a compiled `PyTypeObject` class (single source of truth).
pub fn emit_native_class_struct_def(layout: &NativeClassLayout) -> String {
    let mut s = format!("struct {} {{\n    PyObject_HEAD\n", layout.struct_name);
    for f in &layout.fields {
        s.push_str(&format!("    {} {};\n", f.c_type, f.cname));
    }
    s.push_str("};\n");
    s
}

/// Collect exact C struct layouts for every class eligible for native `PyTypeObject` compilation.
pub fn collect_native_class_layouts(
    hir: &HirModule,
    original_source: &str,
    lowered_parse_source: &str,
) -> std::collections::BTreeMap<String, NativeClassLayout> {
    let mut out = std::collections::BTreeMap::new();
    if hir.classes.is_empty() {
        return out;
    }
    let Ok(parsed) = parse_module_py314(lowered_parse_source, original_source) else {
        return out;
    };
    let mut ast_classes: HashMap<String, &ast::StmtClassDef> = HashMap::new();
    for s in &parsed.module.body {
        if let Stmt::ClassDef(cls) = s {
            ast_classes.insert(cls.name.to_string(), cls);
        }
    }
    for hc in &hir.classes {
        let Some(&cls_ast) = ast_classes.get(&hc.name) else {
            continue;
        };
        if !is_native_class_eligible(hc, cls_ast) {
            continue;
        }
        if let Some(layout) = build_native_class_layout(hc, cls_ast) {
            out.insert(hc.name.clone(), layout);
        }
    }
    out
}

fn build_native_class_layout(
    hc: &HirClass,
    cls_ast: &ast::StmtClassDef,
) -> Option<NativeClassLayout> {
    // Run the exact same default & __init__ checks as `emit_native_class`
    let mut cls_defaults: HashMap<String, ConstDefault> = HashMap::new();
    for s in &cls_ast.body {
        if let Stmt::AnnAssign(aa) = s {
            if let (Expr::Name(n), Some(v)) = (aa.target.as_ref(), aa.value.as_ref()) {
                let cd = parse_const_default(v)?;
                cls_defaults.insert(n.id.to_string(), cd);
            }
        }
    }
    let mut field_map = HashMap::new();
    let mut fields = Vec::with_capacity(hc.fields.len());
    for f in &hc.fields {
        let repr = FieldRepr::from_pys(&f.ty);
        let cname = format!("f_{}", cpp_ident(&f.name));
        field_map.insert(
            f.name.clone(),
            ClassFieldInfo {
                name: f.name.clone(),
                cname: cname.clone(),
                repr: repr.clone(),
                default_expr: cls_defaults.get(&f.name).cloned(),
            },
        );
        fields.push(NativeClassFieldLayout {
            name: f.name.clone(),
            cname,
            ty: f.ty.clone(),
            c_type: repr.c_type(),
            is_scalar: repr.is_scalar(),
        });
    }
    let mut init_ast = None;
    for s in &cls_ast.body {
        if let Stmt::FunctionDef(f) = s {
            if f.name.as_str() == "__init__" {
                init_ast = Some(f);
                break;
            }
        }
    }
    if let Some(init_fn) = init_ast {
        if init_fn.parameters.vararg.is_some()
            || init_fn.parameters.kwarg.is_some()
            || !init_fn.parameters.kwonlyargs.is_empty()
            || !init_fn.parameters.posonlyargs.is_empty()
        {
            return None;
        }
        let simple_assigns = check_simple_init_body(init_fn, &field_map)?;
        let mut param_to_field: HashMap<String, String> = HashMap::new();
        for (fname, pname) in &simple_assigns {
            param_to_field.insert(pname.clone(), fname.clone());
        }
        for p in init_fn.parameters.args.iter().skip(1) {
            let pname = p.parameter.name.to_string();
            let _ = param_to_field.get(&pname)?;
            if let Some(d) = &p.default {
                let _ = parse_const_default(d)?;
            }
        }
        let assigned_fields: BTreeSet<&str> =
            simple_assigns.iter().map(|(f, _)| f.as_str()).collect();
        for f in field_map.values() {
            if !assigned_fields.contains(f.name.as_str()) && f.default_expr.is_none() {
                return None;
            }
        }
    } else if !hc.is_dataclass {
        for f in field_map.values() {
            if f.default_expr.is_none() && !f.repr.is_scalar() {
                return None;
            }
        }
    }
    Some(NativeClassLayout {
        name: hc.name.clone(),
        struct_name: format!("SabikObj_{}", cpp_ident(&hc.name)),
        fields,
    })
}

/// Generate full C `PyTypeObject` native class regions (zero `__dict__`, direct C struct
/// fields, `tp_getset` type-checked getters/setters, GC support when `PyObject*` fields exist,
/// and direct `METH_FASTCALL` compiled methods) for eligible top-level classes.
pub fn generate_class_regions(
    hir: &HirModule,
    original_source: &str,
    lowered_parse_source: &str,
) -> Vec<GeneratedCppRegion> {
    if hir.classes.is_empty() {
        return Vec::new();
    }
    let Ok(parsed) = parse_module_py314(lowered_parse_source, original_source) else {
        return Vec::new();
    };
    let sm = SourceMap::from_source(original_source);

    let mut ast_classes: HashMap<String, &ast::StmtClassDef> = HashMap::new();
    for s in &parsed.module.body {
        if let Stmt::ClassDef(cls) = s {
            ast_classes.insert(cls.name.to_string(), cls);
        }
    }

    let mut regions = Vec::new();
    for hc in &hir.classes {
        let Some(&cls_ast) = ast_classes.get(&hc.name) else {
            continue;
        };
        if !is_native_class_eligible(hc, cls_ast) {
            continue;
        }
        if let Some(region) = emit_native_class(hc, cls_ast, original_source, &sm) {
            regions.push(region);
        }
    }
    regions
}

fn emit_native_class(
    hc: &HirClass,
    cls_ast: &ast::StmtClassDef,
    original_source: &str,
    sm: &SourceMap,
) -> Option<GeneratedCppRegion> {
    let cls_ident = cpp_ident(&hc.name);
    let c_symbol = format!("pys_cls_{cls_ident}");
    let mod_name = format!("pys_cls_{c_symbol}");
    let struct_name = format!("SabikObj_{cls_ident}");
    let type_name = format!("SabikType_{cls_ident}");

    // Collect constant defaults from class-level AnnAssign statements
    let mut cls_defaults: HashMap<String, ConstDefault> = HashMap::new();
    for s in &cls_ast.body {
        if let Stmt::AnnAssign(aa) = s {
            if let (Expr::Name(n), Some(v)) = (aa.target.as_ref(), aa.value.as_ref()) {
                let cd = parse_const_default(v)?;
                cls_defaults.insert(n.id.to_string(), cd);
            }
        }
    }

    let mut field_order = Vec::with_capacity(hc.fields.len());
    let mut field_map = HashMap::new();
    let mut has_pyobj_field = false;
    for f in &hc.fields {
        let repr = FieldRepr::from_pys(&f.ty);
        if !repr.is_scalar() {
            has_pyobj_field = true;
        }
        let info = ClassFieldInfo {
            name: f.name.clone(),
            cname: format!("f_{}", cpp_ident(&f.name)),
            repr,
            default_expr: cls_defaults.get(&f.name).cloned(),
        };
        field_map.insert(f.name.clone(), info.clone());
        field_order.push(info);
    }

    // Index AST methods
    let mut ast_methods: HashMap<String, &ast::StmtFunctionDef> = HashMap::new();
    for s in &cls_ast.body {
        if let Stmt::FunctionDef(f) = s {
            ast_methods.insert(f.name.to_string(), f);
        }
    }

    // Build __init__ parameter specification
    #[derive(Clone)]
    struct InitParam {
        name: String,
        target_field: String,
        repr: FieldRepr,
        default: Option<ConstDefault>,
    }
    let mut init_params: Vec<InitParam> = Vec::new();
    if let Some(&init_ast) = ast_methods.get("__init__") {
        if init_ast.parameters.vararg.is_some()
            || init_ast.parameters.kwarg.is_some()
            || !init_ast.parameters.kwonlyargs.is_empty()
            || !init_ast.parameters.posonlyargs.is_empty()
        {
            return None;
        }
        let simple_assigns = check_simple_init_body(init_ast, &field_map)?;
        let mut param_to_field: HashMap<String, String> = HashMap::new();
        for (fname, pname) in &simple_assigns {
            param_to_field.insert(pname.clone(), fname.clone());
        }
        for p in init_ast.parameters.args.iter().skip(1) {
            let pname = p.parameter.name.to_string();
            let target_field = param_to_field.get(&pname)?.clone();
            let f_info = field_map.get(&target_field)?;
            let def = match &p.default {
                Some(d) => Some(parse_const_default(d)?),
                None => None,
            };
            init_params.push(InitParam {
                name: pname,
                target_field,
                repr: f_info.repr.clone(),
                default: def,
            });
        }
        // Reject if any dataclass/class field wasn't initialized by __init__ without a class default
        let assigned_fields: BTreeSet<&str> =
            simple_assigns.iter().map(|(f, _)| f.as_str()).collect();
        for f in &field_order {
            if !assigned_fields.contains(f.name.as_str()) && f.default_expr.is_none() {
                return None;
            }
        }
    } else if hc.is_dataclass {
        for f in &field_order {
            init_params.push(InitParam {
                name: f.name.clone(),
                target_field: f.name.clone(),
                repr: f.repr.clone(),
                default: f.default_expr.clone(),
            });
        }
    } else {
        // Default zero-arg __init__ if all fields have defaults or scalar zero-init
        for f in &field_order {
            if f.default_expr.is_none() && !f.repr.is_scalar() {
                return None;
            }
        }
    }

    // Determine eligible sibling method signatures for direct C++ calls
    let mut sibling_methods: HashMap<String, (Vec<ClsValTy>, ClsValTy, bool)> = HashMap::new();
    for hm in &hc.methods {
        // Keep all dunder methods (__radd__, __float__, __repr__, __eq__, etc.) in Python
        // so CPython populates tp_as_number/tp_richcompare/etc. accurately.
        if is_dunder_name(&hm.name) || hm.is_classmethod || hm.is_property {
            continue;
        }
        let Some(&m_ast) = ast_methods.get(&hm.name) else {
            continue;
        };
        if m_ast.is_async
            || m_ast.parameters.vararg.is_some()
            || m_ast.parameters.kwarg.is_some()
            || !m_ast.parameters.kwonlyargs.is_empty()
            || !m_ast.parameters.posonlyargs.is_empty()
        {
            continue;
        }
        let skip_n = if hm.is_static { 0 } else { 1 };
        let mut ptys = Vec::new();
        let mut ok = true;
        for p in hm.sig.params.iter().skip(skip_n) {
            if let Some(vt) = ClsValTy::from_pys(&p.ty, &hc.name) {
                ptys.push(vt);
            } else {
                ok = false;
                break;
            }
        }
        let Some(rty) = ClsValTy::from_pys(&hm.sig.return_type, &hc.name) else {
            continue;
        };
        if ok && ptys.len() == m_ast.parameters.args.len().saturating_sub(skip_n) {
            sibling_methods.insert(hm.name.clone(), (ptys, rty, hm.is_static));
        }
    }

    // Emit native C++ methods
    let mut compiled_methods = Vec::new();
    let mut uncompiled_methods = Vec::new();
    let mut method_impls = String::new();
    let mut method_defs = String::new();
    let mut compiled_method_sigs: HashMap<String, (Vec<ClsValTy>, ClsValTy, bool)> = HashMap::new();

    for hm in &hc.methods {
        if hm.name == "__init__" {
            continue;
        }
        let Some(&m_ast) = ast_methods.get(&hm.name) else {
            uncompiled_methods.push(hm.name.clone());
            continue;
        };
        let Some((ptys, rty, is_static)) = sibling_methods.get(&hm.name).cloned() else {
            uncompiled_methods.push(hm.name.clone());
            continue;
        };
        if m_ast.parameters.args.iter().any(|p| p.default.is_some()) {
            uncompiled_methods.push(hm.name.clone());
            continue;
        }
        let mut em = MethodEmitter {
            class_name: &hc.name,
            struct_name: &struct_name,
            type_name: &type_name,
            fields: &field_map,
            field_order: &field_order,
            sibling_methods: &compiled_method_sigs,
            source: original_source,
            sm,
            vars: HashMap::new(),
            ret_ty: rty.clone(),
            is_static,
            ok: true,
        };
        let skip_n = if is_static { 0 } else { 1 };
        let mut c_params = Vec::new();
        let mut pnames = Vec::new();
        if !is_static {
            c_params.push(format!("{struct_name}* _self"));
        }
        for (i, p_ast) in m_ast.parameters.args.iter().skip(skip_n).enumerate() {
            let pn = p_ast.parameter.name.to_string();
            let pty = ptys[i].clone();
            em.vars.insert(pn.clone(), pty.clone());
            c_params.push(format!("{} {}", pty.c_type(&struct_name), cpp_ident(&pn)));
            pnames.push((pn, pty));
        }
        c_params.push("PysTrapInfo* _pys_trap".to_string());

        let mut body = String::new();
        for s in &m_ast.body {
            em.emit_stmt(s, 1, &mut body);
            if !em.ok {
                break;
            }
        }
        if !em.ok {
            uncompiled_methods.push(hm.name.clone());
            continue;
        }

        let m_ident = cpp_ident(&hm.name);
        let ret_ct = rty.c_type(&struct_name);
        let mut unused_silences = String::from("    (void)_pys_trap;\n");
        if !is_static {
            unused_silences.push_str("    (void)_self;\n");
        }
        for (pn, _) in &pnames {
            unused_silences.push_str(&format!("    (void){};\n", cpp_ident(pn)));
        }
        method_impls.push_str(&format!(
            "\nstatic {ret_ct} _sabik_m_{m_ident}({}) {{\n{unused_silences}{}",
            c_params.join(", "),
            body
        ));
        if rty == ClsValTy::SelfObj {
            method_impls.push_str("    return nullptr;\n");
        } else if rty != ClsValTy::Void {
            method_impls.push_str(&format!("    return {ret_ct}{{}};\n"));
        }
        method_impls.push_str("}\n");

        // METH_FASTCALL Python wrapper for this method
        let mut fc_args = Vec::new();
        if !is_static {
            fc_args.push(format!("reinterpret_cast<{struct_name}*>(_self_obj)"));
        }
        let mut unpack = String::new();
        for (i, (_pn, pty)) in pnames.iter().enumerate() {
            match pty {
                ClsValTy::I64 => {
                    unpack.push_str(&format!(
                        "    if (!PyLong_CheckExact(args[{i}]) && !PyBool_Check(args[{i}])) {{ PyErr_SetString(PyExc_TypeError, \"expected int\"); return nullptr; }}\n    int _ovf_{i} = 0;\n    long long _a_{i} = PyLong_AsLongLongAndOverflow(args[{i}], &_ovf_{i});\n    if (_ovf_{i} != 0 || PyErr_Occurred()) {{ if (!PyErr_Occurred()) PyErr_SetString(PyExc_OverflowError, \"int too large for i64\"); return nullptr; }}\n"
                    ));
                    fc_args.push(format!("static_cast<int64_t>(_a_{i})"));
                }
                ClsValTy::F64 => {
                    unpack.push_str(&format!(
                        "    if (!PyFloat_CheckExact(args[{i}]) && !PyLong_CheckExact(args[{i}])) {{ PyErr_SetString(PyExc_TypeError, \"expected float\"); return nullptr; }}\n    double _a_{i} = PyFloat_AsDouble(args[{i}]);\n    if (PyErr_Occurred()) return nullptr;\n"
                    ));
                    fc_args.push(format!("_a_{i}"));
                }
                ClsValTy::Bool => {
                    unpack.push_str(&format!(
                        "    if (!PyBool_Check(args[{i}])) {{ PyErr_SetString(PyExc_TypeError, \"expected bool\"); return nullptr; }}\n    bool _a_{i} = (args[{i}] == Py_True);\n"
                    ));
                    fc_args.push(format!("_a_{i}"));
                }
                ClsValTy::SelfObj => {
                    unpack.push_str(&format!(
                        "    if (!PyObject_TypeCheck(args[{i}], &{type_name})) {{ PyErr_SetString(PyExc_TypeError, \"expected {cls_name} instance\"); return nullptr; }}\n",
                        cls_name = hc.name
                    ));
                    fc_args.push(format!("reinterpret_cast<{struct_name}*>(args[{i}])"));
                }
                ClsValTy::Void => return None,
            }
        }
        fc_args.push("&_trap".to_string());
        let args_param = if pnames.is_empty() {
            "PyObject* const* /*args*/"
        } else {
            "PyObject* const* args"
        };
        let self_param = if is_static {
            "PyObject* /*self*/"
        } else {
            "PyObject* _self_obj"
        };
        let call_line = if rty == ClsValTy::Void {
            format!("    _sabik_m_{m_ident}({});\n", fc_args.join(", "))
        } else {
            format!(
                "    auto _res = _sabik_m_{m_ident}({});\n",
                fc_args.join(", ")
            )
        };
        let ret_line = match rty {
            ClsValTy::I64 => "    return PyLong_FromLongLong(static_cast<long long>(_res));\n",
            ClsValTy::F64 => "    return PyFloat_FromDouble(_res);\n",
            ClsValTy::Bool => "    return PyBool_FromLong(_res ? 1 : 0);\n",
            ClsValTy::Void => "    Py_RETURN_NONE;\n",
            ClsValTy::SelfObj => "    return _res ? reinterpret_cast<PyObject*>(_res) : nullptr;\n",
        };
        method_impls.push_str(&format!(
            "\nstatic PyObject* _sabik_fc_{m_ident}({self_param}, {args_param}, Py_ssize_t nargs) {{\n    if (nargs != {n}) {{ PyErr_Format(PyExc_TypeError, \"{name}() takes exactly {n} argument(s) (%zd given)\", nargs); return nullptr; }}\n{unpack}    PysTrapInfo _trap{{0, 0, 0}};\n{call_line}    if (_trap.status == 1) {{ PyErr_SetString(PyExc_OverflowError, \"integer overflow in native method\"); return nullptr; }}\n    if (_trap.status == 2) {{ PyErr_SetString(PyExc_ZeroDivisionError, \"division by zero\"); return nullptr; }}\n    if (_trap.status == 3) {{ PyErr_SetString(PyExc_IndexError, \"index out of range\"); return nullptr; }}\n    if (_trap.status == 4) {{ PyErr_SetString(PyExc_ValueError, \"invalid value\"); return nullptr; }}\n{ret_line}}}\n",
            n = pnames.len(),
            name = hm.name,
        ));
        let flags = if is_static {
            "METH_STATIC | METH_FASTCALL"
        } else {
            "METH_FASTCALL"
        };
        method_defs.push_str(&format!(
            "    {{{lit}, reinterpret_cast<PyCFunction>(reinterpret_cast<void(*)()>(_sabik_fc_{m_ident})), {flags}, \"Sabik native method\"}},\n",
            lit = cpp_string_literal(&hm.name),
        ));
        compiled_method_sigs.insert(hm.name.clone(), (ptys, rty, is_static));
        compiled_methods.push(hm.name.clone());
    }

    if !field_order.iter().any(|f| f.repr.is_scalar()) && compiled_methods.is_empty() {
        return None;
    }

    // Build C struct definition
    let mut struct_fields = String::new();
    for f in &field_order {
        struct_fields.push_str(&format!("    {} {};\n", f.repr.c_type(), f.cname));
    }

    // Build tp_traverse / tp_clear / tp_dealloc
    let gc_funcs = if has_pyobj_field {
        let mut visits = String::new();
        let mut clears = String::new();
        for f in &field_order {
            if !f.repr.is_scalar() {
                visits.push_str(&format!("    Py_VISIT(self->{});\n", f.cname));
                clears.push_str(&format!("    Py_CLEAR(self->{});\n", f.cname));
            }
        }
        format!(
            r#"
static int _sabik_traverse_{cls_ident}({struct_name}* self, visitproc visit, void* arg) {{
{visits}    return 0;
}}

static int _sabik_clear_{cls_ident}({struct_name}* self) {{
{clears}    return 0;
}}

static void _sabik_dealloc_{cls_ident}({struct_name}* self) {{
    PyObject_GC_UnTrack(self);
    _sabik_clear_{cls_ident}(self);
    Py_TYPE(self)->tp_free(reinterpret_cast<PyObject*>(self));
}}
"#
        )
    } else {
        format!(
            r#"
static void _sabik_dealloc_{cls_ident}({struct_name}* self) {{
    Py_TYPE(self)->tp_free(reinterpret_cast<PyObject*>(self));
}}
"#
        )
    };

    // Helper to assign default into field inside tp_new
    let mut new_inits = String::new();
    for f in &field_order {
        match (&f.repr, &f.default_expr) {
            (FieldRepr::I64, Some(ConstDefault::Int(v))) => {
                new_inits.push_str(&format!("    self->{} = {v}LL;\n", f.cname));
            }
            (FieldRepr::F64, Some(ConstDefault::Float(v))) => {
                new_inits.push_str(&format!("    self->{} = {v:?};\n", f.cname));
            }
            (FieldRepr::F64, Some(ConstDefault::Int(v))) => {
                new_inits.push_str(&format!(
                    "    self->{} = static_cast<double>({v}LL);\n",
                    f.cname
                ));
            }
            (FieldRepr::Bool, Some(ConstDefault::Bool(v))) => {
                new_inits.push_str(&format!(
                    "    self->{} = {};\n",
                    f.cname,
                    if *v { "true" } else { "false" }
                ));
            }
            (FieldRepr::PyObj, Some(ConstDefault::Str(s))) => {
                let lit = cpp_string_literal(s);
                new_inits.push_str(&format!(
                    "    self->{} = PyUnicode_FromString({lit});\n",
                    f.cname
                ));
            }
            (FieldRepr::PyObj, Some(ConstDefault::Int(v))) => {
                new_inits.push_str(&format!(
                    "    self->{} = PyLong_FromLongLong({v}LL);\n",
                    f.cname
                ));
            }
            (FieldRepr::PyObj, Some(ConstDefault::Float(v))) => {
                new_inits.push_str(&format!(
                    "    self->{} = PyFloat_FromDouble({v:?});\n",
                    f.cname
                ));
            }
            (FieldRepr::PyObj, Some(ConstDefault::Bool(v))) => {
                new_inits.push_str(&format!(
                    "    self->{} = Py_NewRef({});\n",
                    f.cname,
                    if *v { "Py_True" } else { "Py_False" }
                ));
            }
            (FieldRepr::PyObj, _) => {
                new_inits.push_str(&format!("    self->{} = Py_NewRef(Py_None);\n", f.cname));
            }
            (FieldRepr::I64, _) => new_inits.push_str(&format!("    self->{} = 0;\n", f.cname)),
            (FieldRepr::F64, _) => new_inits.push_str(&format!("    self->{} = 0.0;\n", f.cname)),
            (FieldRepr::Bool, _) => {
                new_inits.push_str(&format!("    self->{} = false;\n", f.cname))
            }
        }
    }

    // Build tp_init supporting positional and keyword args!
    let mut init_body = String::new();
    let n_init = init_params.len();
    let init_self_param = if n_init == 0 {
        format!("{struct_name}* /*self*/")
    } else {
        format!("{struct_name}* self")
    };
    if n_init == 0 {
        init_body.push_str("    if ((args && PyTuple_GET_SIZE(args) > 0) || (kwds && PyDict_Size(kwds) > 0)) { PyErr_SetString(PyExc_TypeError, \"takes no arguments\"); return -1; }\n    return 0;\n");
    } else {
        init_body.push_str(&format!(
            "    Py_ssize_t _npos = args ? PyTuple_GET_SIZE(args) : 0;\n    if (_npos > {n_init}) {{ PyErr_Format(PyExc_TypeError, \"{name}() takes at most {n_init} positional arguments (%zd given)\", _npos); return -1; }}\n    PyObject* _vals[{n_init}] = {{}};\n    for (Py_ssize_t _i = 0; _i < _npos; ++_i) {{ _vals[_i] = PyTuple_GET_ITEM(args, _i); }}\n",
            name = hc.name
        ));
        init_body.push_str("    if (kwds && PyDict_Size(kwds) > 0) {\n        PyObject* _k = nullptr; PyObject* _v = nullptr; Py_ssize_t _pos = 0;\n        while (PyDict_Next(kwds, &_pos, &_k, &_v)) {\n            const char* _ks = PyUnicode_AsUTF8(_k);\n            if (!_ks) return -1;\n");
        for (i, ip) in init_params.iter().enumerate() {
            let lit = cpp_string_literal(&ip.name);
            let branch = if i == 0 { "if" } else { "else if" };
            init_body.push_str(&format!(
                "            {branch} (std::strcmp(_ks, {lit}) == 0) {{ if (_vals[{i}]) {{ PyErr_Format(PyExc_TypeError, \"multiple values for argument %s\", {lit}); return -1; }} _vals[{i}] = _v; }}\n"
            ));
        }
        init_body.push_str("            else { PyErr_Format(PyExc_TypeError, \"unexpected keyword argument '%s'\", _ks); return -1; }\n        }\n    }\n");

        for (i, ip) in init_params.iter().enumerate() {
            let fc = &field_map[&ip.target_field].cname;
            init_body.push_str(&format!("    if (_vals[{i}] != nullptr) {{\n"));
            match ip.repr {
                FieldRepr::I64 => init_body.push_str(&format!(
                    "        if (!PyLong_CheckExact(_vals[{i}]) && !PyBool_Check(_vals[{i}])) {{ PyErr_SetString(PyExc_TypeError, \"expected int for field '{}'\"); return -1; }}\n        int _ovf_{i} = 0;\n        long long _lv_{i} = PyLong_AsLongLongAndOverflow(_vals[{i}], &_ovf_{i});\n        if (_ovf_{i} != 0 || PyErr_Occurred()) {{ if (!PyErr_Occurred()) PyErr_SetString(PyExc_OverflowError, \"int too large for i64\"); return -1; }}\n        self->{fc} = static_cast<int64_t>(_lv_{i});\n",
                    ip.name
                )),
                FieldRepr::F64 => init_body.push_str(&format!(
                    "        if (!PyFloat_CheckExact(_vals[{i}]) && !PyLong_CheckExact(_vals[{i}])) {{ PyErr_SetString(PyExc_TypeError, \"expected float for field '{}'\"); return -1; }}\n        double _dv_{i} = PyFloat_AsDouble(_vals[{i}]);\n        if (PyErr_Occurred()) return -1;\n        self->{fc} = _dv_{i};\n",
                    ip.name
                )),
                FieldRepr::Bool => init_body.push_str(&format!(
                    "        if (!PyBool_Check(_vals[{i}])) {{ PyErr_SetString(PyExc_TypeError, \"expected bool for field '{}'\"); return -1; }}\n        self->{fc} = (_vals[{i}] == Py_True);\n",
                    ip.name
                )),
                FieldRepr::PyObj => init_body.push_str(&format!(
                    "        Py_XSETREF(self->{fc}, Py_NewRef(_vals[{i}]));\n"
                )),
            }
            if let Some(def) = &ip.default {
                init_body.push_str("    } else {\n");
                match (&ip.repr, def) {
                    (FieldRepr::I64, ConstDefault::Int(v)) => {
                        init_body.push_str(&format!("        self->{fc} = {v}LL;\n"))
                    }
                    (FieldRepr::F64, ConstDefault::Float(v)) => {
                        init_body.push_str(&format!("        self->{fc} = {v:?};\n"))
                    }
                    (FieldRepr::F64, ConstDefault::Int(v)) => init_body.push_str(&format!(
                        "        self->{fc} = static_cast<double>({v}LL);\n"
                    )),
                    (FieldRepr::Bool, ConstDefault::Bool(v)) => init_body.push_str(&format!(
                        "        self->{fc} = {};\n",
                        if *v { "true" } else { "false" }
                    )),
                    (FieldRepr::PyObj, ConstDefault::Str(s)) => {
                        let lit = cpp_string_literal(s);
                        init_body.push_str(&format!(
                            "        Py_XSETREF(self->{fc}, PyUnicode_FromString({lit}));\n"
                        ))
                    }
                    (FieldRepr::PyObj, ConstDefault::Int(v)) => init_body.push_str(&format!(
                        "        Py_XSETREF(self->{fc}, PyLong_FromLongLong({v}LL));\n"
                    )),
                    (FieldRepr::PyObj, ConstDefault::Float(v)) => init_body.push_str(&format!(
                        "        Py_XSETREF(self->{fc}, PyFloat_FromDouble({v:?}));\n"
                    )),
                    (FieldRepr::PyObj, ConstDefault::Bool(v)) => init_body.push_str(&format!(
                        "        Py_XSETREF(self->{fc}, Py_NewRef({}));\n",
                        if *v { "Py_True" } else { "Py_False" }
                    )),
                    (FieldRepr::PyObj, ConstDefault::NoneVal) => init_body.push_str(&format!(
                        "        Py_XSETREF(self->{fc}, Py_NewRef(Py_None));\n"
                    )),
                    _ => {}
                }
                init_body.push_str("    }\n");
            } else {
                init_body.push_str(&format!(
                    "    }} else {{ PyErr_Format(PyExc_TypeError, \"{cls}() missing required argument: '{arg}'\"); return -1; }}\n",
                    cls = hc.name,
                    arg = ip.name
                ));
            }
        }
        init_body.push_str("    return 0;\n");
    }

    // Build direct PyMemberDef slots (tp_members) for every field
    let mut member_defs = String::new();
    for f in &field_order {
        let mtype = match f.repr {
            FieldRepr::I64 => "Py_T_LONGLONG",
            FieldRepr::F64 => "Py_T_DOUBLE",
            FieldRepr::Bool => "Py_T_BOOL",
            FieldRepr::PyObj => "Py_T_OBJECT_EX",
        };
        member_defs.push_str(&format!(
            "    {{{lit}, {mtype}, static_cast<Py_ssize_t>(offsetof({struct_name}, {cname})), 0, nullptr}},\n",
            lit = cpp_string_literal(&f.name),
            cname = f.cname,
        ));
    }

    let tp_flags = if has_pyobj_field {
        "Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE | Py_TPFLAGS_HAVE_GC"
    } else {
        "Py_TPFLAGS_DEFAULT | Py_TPFLAGS_BASETYPE"
    };
    let gc_slot_assign = if has_pyobj_field {
        format!(
            "    {type_name}.tp_traverse = reinterpret_cast<traverseproc>(_sabik_traverse_{cls_ident});\n    {type_name}.tp_clear = reinterpret_cast<inquiry>(_sabik_clear_{cls_ident});\n"
        )
    } else {
        String::new()
    };

    let layout = NativeClassLayout {
        name: hc.name.clone(),
        struct_name: struct_name.clone(),
        fields: field_order
            .iter()
            .zip(hc.fields.iter())
            .map(|(f, hf)| NativeClassFieldLayout {
                name: f.name.clone(),
                cname: f.cname.clone(),
                ty: hf.ty.clone(),
                c_type: f.repr.c_type(),
                is_scalar: f.repr.is_scalar(),
            })
            .collect(),
    };
    let struct_def = emit_native_class_struct_def(&layout);
    let _ = struct_fields;

    let cpp = format!(
        r#"{CPP_PREAMBLE}
#ifdef SABIK_HAS_PYTHON_H
#ifndef Py_T_LONGLONG
#include <structmember.h>
#define Py_T_LONGLONG T_LONGLONG
#define Py_T_DOUBLE T_DOUBLE
#define Py_T_BOOL T_BOOL
#define Py_T_OBJECT_EX T_OBJECT_EX
#endif
static_assert(sizeof(bool) == 1, "Py_T_BOOL requires 1-byte bool");

{struct_def}
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#endif
static PyTypeObject {type_name} = {{
    PyVarObject_HEAD_INIT(nullptr, 0)
}};
#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
{gc_funcs}
static PyObject* _sabik_new_{cls_ident}(PyTypeObject* type, PyObject* /*args*/, PyObject* /*kwds*/) {{
    {struct_name}* self = reinterpret_cast<{struct_name}*>(type->tp_alloc(type, 0));
    if (!self) return nullptr;
{new_inits}    return reinterpret_cast<PyObject*>(self);
}}

static int _sabik_init_{cls_ident}({init_self_param}, PyObject* args, PyObject* kwds) {{
{init_body}}}

static PyMemberDef _sabik_members_{cls_ident}[] = {{
{member_defs}    {{nullptr, 0, 0, 0, nullptr}}
}};
{method_impls}
static PyMethodDef _sabik_methods_{cls_ident}[] = {{
{method_defs}    {{nullptr, nullptr, 0, nullptr}}
}};

static struct PyModuleDef _sabik_mod_{c_symbol} = {{
    PyModuleDef_HEAD_INIT,
    "{mod_name}",
    nullptr,
    -1,
    nullptr,
    nullptr,
    nullptr,
    nullptr,
    nullptr
}};

PyMODINIT_FUNC PyInit_{mod_name}(void) {{
    {type_name}.tp_name = {tp_name_lit};
    {type_name}.tp_basicsize = sizeof({struct_name});
    {type_name}.tp_itemsize = 0;
    {type_name}.tp_dictoffset = 0;
    {type_name}.tp_flags = {tp_flags};
    {type_name}.tp_new = _sabik_new_{cls_ident};
    {type_name}.tp_init = reinterpret_cast<initproc>(_sabik_init_{cls_ident});
    {type_name}.tp_dealloc = reinterpret_cast<destructor>(_sabik_dealloc_{cls_ident});
{gc_slot_assign}    {type_name}.tp_members = _sabik_members_{cls_ident};
    {type_name}.tp_methods = _sabik_methods_{cls_ident};
    if (PyType_Ready(&{type_name}) < 0) return nullptr;
    PyObject* m = PyModule_Create(&_sabik_mod_{c_symbol});
    if (!m) return nullptr;
    Py_INCREF(&{type_name});
    if (PyModule_AddObject(m, {cls_lit}, reinterpret_cast<PyObject*>(&{type_name})) < 0) {{
        Py_DECREF(&{type_name});
        Py_DECREF(m);
        return nullptr;
    }}
    return m;
}}
#endif
"#,
        tp_name_lit = cpp_string_literal(&hc.name),
        cls_lit = cpp_string_literal(&hc.name),
    );

    let slice = &original_source
        [hc.start_byte.min(original_source.len())..hc.end_byte.min(original_source.len())];
    let region_sha256 = sha256_hex(slice.as_bytes())[..16].to_string();

    Some(GeneratedCppRegion {
        spec: NativeFuncSpec {
            py_name: hc.name.clone(),
            c_symbol,
            params: Vec::new(),
            ret: NativeType::Void,
            region_sha256,
            fast_math: false,
            kind: RegionKind::NativeClass {
                class_name: hc.name.clone(),
                end_line: hc.end_line,
                compiled_methods,
                uncompiled_methods,
            },
            requires_python_h: true,
        },
        cpp_source: cpp,
    })
}
