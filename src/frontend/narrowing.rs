use crate::frontend::types::{PysType, TypeEnv};
use ruff_python_ast::{BoolOp, CmpOp, Expr, UnaryOp};

/// Flow-sensitive narrowing facts extracted from a boolean condition expression.
#[derive(Debug, Default, Clone)]
pub struct NarrowingFacts {
    /// Variable narrowings guaranteed when the condition evaluates to `True`.
    pub when_true: Vec<(String, PysType)>,
    /// Variable narrowings guaranteed when the condition evaluates to `False`.
    pub when_false: Vec<(String, PysType)>,
}

fn resolve_builtin_type_name(name: &str, env: &TypeEnv) -> PysType {
    match name {
        "int" => PysType::Int,
        "float" => PysType::Float,
        "bool" => PysType::Bool,
        "str" => PysType::Str,
        "bytes" => PysType::Bytes,
        "list" => PysType::List(Box::new(PysType::Any)),
        "dict" => PysType::Dict(Box::new(PysType::Any), Box::new(PysType::Any)),
        "set" => PysType::Set(Box::new(PysType::Any)),
        "tuple" => PysType::VarTuple(Box::new(PysType::Any)),
        other => {
            if let Some(shape) = env.interfaces.get(other) {
                PysType::Object(shape.clone())
            } else {
                PysType::Class(other.to_string())
            }
        }
    }
}

fn lookup_attr_key_type(key: &str, env: &TypeEnv) -> Option<PysType> {
    if let Some(b) = env.lookup(key) {
        return Some(b.ty.clone());
    }
    let (obj_name, attr_name) = key.split_once('.')?;
    let obj_ty = env.lookup(obj_name)?.ty.clone();
    match obj_ty {
        PysType::Class(cname) => env.lookup_class_attr(&cname, attr_name).cloned(),
        PysType::Object(shape) => shape.get_field(attr_name).map(|f| f.ty.clone()),
        PysType::Protocol(proto) => proto.attrs.get(attr_name).cloned(),
        _ => None,
    }
}

fn target_key(e: &Expr) -> Option<String> {
    match e {
        Expr::Name(n) => Some(n.id.to_string()),
        Expr::Named(nm) => match nm.target.as_ref() {
            Expr::Name(n) => Some(n.id.to_string()),
            _ => None,
        },
        Expr::Attribute(a) => match a.value.as_ref() {
            Expr::Name(vn) => Some(format!("{}.{}", vn.id.as_str(), a.attr.as_str())),
            _ => None,
        },
        _ => None,
    }
}

/// Extract positive (`when_true`) and negative (`when_false`) narrowings from a condition expression.
/// Supports:
/// - `x is not None` / `x is None`
/// - `isinstance(x, T)` / `isinstance(x, (T1, T2))`
/// - `not expr` (flips positive & negative facts)
/// - `a and b` (combines `when_true` facts)
/// - `a or b` (combines `when_false` facts)
pub fn extract_narrowing(expr: &Expr, env: &TypeEnv) -> NarrowingFacts {
    match expr {
        Expr::UnaryOp(u) if u.op == UnaryOp::Not => {
            let inner = extract_narrowing(&u.operand, env);
            NarrowingFacts {
                when_true: inner.when_false,
                when_false: inner.when_true,
            }
        }
        Expr::BoolOp(b) => {
            let mut out = NarrowingFacts::default();
            match b.op {
                BoolOp::And => {
                    for v in &b.values {
                        let sub = extract_narrowing(v, env);
                        out.when_true.extend(sub.when_true);
                    }
                }
                BoolOp::Or => {
                    for v in &b.values {
                        let sub = extract_narrowing(v, env);
                        out.when_false.extend(sub.when_false);
                    }
                }
            }
            out
        }
        Expr::Compare(c) if c.ops.len() == 1 && c.operands.len() == 2 => {
            let var_name_owned = match (&c.operands[0], &c.operands[1]) {
                (lhs, Expr::NoneLiteral(_)) => target_key(lhs),
                (Expr::NoneLiteral(_), rhs) => target_key(rhs),
                _ => None,
            };
            let Some(vname) = var_name_owned.as_deref() else {
                return NarrowingFacts::default();
            };
            let Some(bty) = lookup_attr_key_type(vname, env) else {
                return NarrowingFacts::default();
            };
            let stripped = bty.strip_none();
            match c.ops[0] {
                CmpOp::IsNot => NarrowingFacts {
                    when_true: vec![(vname.to_string(), stripped)],
                    when_false: vec![(vname.to_string(), PysType::NoneType)],
                },
                CmpOp::Is => NarrowingFacts {
                    when_true: vec![(vname.to_string(), PysType::NoneType)],
                    when_false: vec![(vname.to_string(), stripped)],
                },
                _ => NarrowingFacts::default(),
            }
        }
        Expr::Call(c) => {
            if let Expr::Name(callee) = c.func.as_ref() {
                let cname = callee.id.as_str();
                if cname != "isinstance" && !c.arguments.args.is_empty() {
                    if let (Some(sig), Expr::Name(var_n)) =
                        (env.functions.get(cname), &c.arguments.args[0])
                    {
                        let vname = var_n.id.as_str();
                        if let Some(binding) = env.lookup(vname) {
                            match &sig.return_type {
                                PysType::TypeGuard(target) => {
                                    return NarrowingFacts {
                                        when_true: vec![(vname.to_string(), (**target).clone())],
                                        when_false: vec![],
                                    };
                                }
                                PysType::TypeIs(target) => {
                                    return NarrowingFacts {
                                        when_true: vec![(vname.to_string(), (**target).clone())],
                                        when_false: vec![(
                                            vname.to_string(),
                                            binding.ty.subtract(target),
                                        )],
                                    };
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
            let is_isinstance =
                matches!(c.func.as_ref(), Expr::Name(n) if n.id.as_str() == "isinstance");
            if !is_isinstance || c.arguments.args.len() != 2 {
                return NarrowingFacts::default();
            }
            let Some(vname_owned) = target_key(&c.arguments.args[0]) else {
                return NarrowingFacts::default();
            };
            let vname = vname_owned.as_str();
            let Some(bty) = lookup_attr_key_type(vname, env) else {
                return NarrowingFacts::default();
            };
            let target_ty = match &c.arguments.args[1] {
                Expr::Name(tn) => resolve_builtin_type_name(tn.id.as_str(), env),
                Expr::Tuple(tup) => {
                    let parts: Vec<PysType> = tup
                        .elts
                        .iter()
                        .filter_map(|e| match e {
                            Expr::Name(tn) => Some(resolve_builtin_type_name(tn.id.as_str(), env)),
                            _ => None,
                        })
                        .collect();
                    if parts.is_empty() {
                        return NarrowingFacts::default();
                    }
                    PysType::union(parts)
                }
                _ => return NarrowingFacts::default(),
            };
            let mut rem = bty;
            match &target_ty {
                PysType::Union(parts) => {
                    for p in parts {
                        rem = rem.subtract(p);
                    }
                }
                single => {
                    rem = rem.subtract(single);
                }
            }
            NarrowingFacts {
                when_true: vec![(vname.to_string(), target_ty)],
                when_false: vec![(vname.to_string(), rem)],
            }
        }
        Expr::Attribute(a) => {
            if let Expr::Name(vn) = a.value.as_ref() {
                let key = format!("{}.{}", vn.id.as_str(), a.attr.as_str());
                if let Some(ty) = lookup_attr_key_type(&key, env) {
                    if ty.is_optional() {
                        return NarrowingFacts {
                            when_true: vec![(key, ty.strip_none())],
                            when_false: vec![],
                        };
                    }
                }
            }
            NarrowingFacts::default()
        }
        Expr::Name(n) => {
            if let Some(binding) = env.lookup(n.id.as_str()) {
                if binding.ty.is_optional() {
                    return NarrowingFacts {
                        when_true: vec![(n.id.to_string(), binding.ty.strip_none())],
                        when_false: vec![],
                    };
                }
            }
            NarrowingFacts::default()
        }
        Expr::Named(nm) => {
            if let Expr::Name(n) = nm.target.as_ref() {
                if let Some(binding) = env.lookup(n.id.as_str()) {
                    if binding.ty.is_optional() {
                        return NarrowingFacts {
                            when_true: vec![(n.id.to_string(), binding.ty.strip_none())],
                            when_false: vec![],
                        };
                    }
                }
            }
            NarrowingFacts::default()
        }
        _ => NarrowingFacts::default(),
    }
}
