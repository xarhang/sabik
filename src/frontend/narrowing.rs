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
            fn unwrap_name(e: &Expr) -> Option<&str> {
                match e {
                    Expr::Name(n) => Some(n.id.as_str()),
                    Expr::Named(nm) => match nm.target.as_ref() {
                        Expr::Name(n) => Some(n.id.as_str()),
                        _ => None,
                    },
                    _ => None,
                }
            }
            let attr_key = |e: &Expr| -> Option<String> {
                match e {
                    Expr::Name(n) => Some(n.id.to_string()),
                    Expr::Named(nm) => match nm.target.as_ref() {
                        Expr::Name(n) => Some(n.id.to_string()),
                        _ => None,
                    },
                    Expr::Attribute(a) => match a.value.as_ref() {
                        Expr::Name(vn) if vn.id.as_str() == "self" => {
                            Some(format!("self.{}", a.attr.as_str()))
                        }
                        _ => None,
                    },
                    _ => None,
                }
            };
            let _ = unwrap_name;
            let var_name_owned = match (&c.operands[0], &c.operands[1]) {
                (lhs, Expr::NoneLiteral(_)) => attr_key(lhs),
                (Expr::NoneLiteral(_), rhs) => attr_key(rhs),
                _ => None,
            };
            let Some(vname) = var_name_owned.as_deref() else {
                return NarrowingFacts::default();
            };
            let binding_ty = env.lookup(vname).map(|b| b.ty.clone()).or_else(|| {
                let attr = vname.strip_prefix("self.")?;
                let self_ty = env.lookup("self")?.ty.clone();
                if let PysType::Class(cname) = self_ty {
                    env.lookup_class_attr(&cname, attr).cloned()
                } else {
                    None
                }
            });
            let Some(bty) = binding_ty else {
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
            let target_expr = match &c.arguments.args[0] {
                Expr::Named(nm) => nm.target.as_ref(),
                other => other,
            };
            let Expr::Name(var_n) = target_expr else {
                return NarrowingFacts::default();
            };
            let vname = var_n.id.as_str();
            let Some(binding) = env.lookup(vname) else {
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
            let mut rem = binding.ty.clone();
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
                if vn.id.as_str() == "self" {
                    let key = format!("self.{}", a.attr.as_str());
                    let bty = env.lookup(&key).map(|b| b.ty.clone()).or_else(|| {
                        let self_ty = env.lookup("self")?.ty.clone();
                        if let PysType::Class(cname) = self_ty {
                            env.lookup_class_attr(&cname, a.attr.as_str()).cloned()
                        } else {
                            None
                        }
                    });
                    if let Some(ty) = bty {
                        if ty.is_optional() {
                            return NarrowingFacts {
                                when_true: vec![(key, ty.strip_none())],
                                when_false: vec![],
                            };
                        }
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
