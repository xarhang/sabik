use crate::frontend::types::{LiteralValue, PysType, TypeEnv};
use ruff_python_ast::{BoolOp, CmpOp, Expr, Number, UnaryOp};
use std::collections::{HashMap, HashSet};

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
        PysType::GenericClass(cname, args) => {
            let sm = env.generic_subst_map(&cname, &args);
            env.lookup_class_attr(&cname, attr_name)
                .map(|t| t.substitute(&sm))
        }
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

fn small_nonneg_int(e: &Expr) -> Option<usize> {
    if let Expr::NumberLiteral(nl) = e {
        if let Number::Int(i) = &nl.value {
            if let Some(v) = i.as_i64() {
                if (0..=8).contains(&v) {
                    return Some(v as usize);
                }
            }
        }
    }
    None
}

fn literal_value(e: &Expr) -> Option<LiteralValue> {
    match e {
        Expr::StringLiteral(s) => Some(LiteralValue::Str(s.value.to_str().to_string())),
        Expr::BooleanLiteral(b) => Some(LiteralValue::Bool(b.value)),
        Expr::NumberLiteral(n) => match &n.value {
            Number::Int(i) => i.as_i64().map(LiteralValue::Int),
            _ => None,
        },
        Expr::UnaryOp(u) if u.op == UnaryOp::USub => {
            if let Expr::NumberLiteral(n) = u.operand.as_ref() {
                if let Number::Int(i) = &n.value {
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
}

fn tuple_index_target(e: &Expr) -> Option<(String, usize)> {
    let Expr::Subscript(s) = e else {
        return None;
    };
    let Expr::Name(n) = s.value.as_ref() else {
        return None;
    };
    let idx = small_nonneg_int(&s.slice)?;
    Some((n.id.to_string(), idx))
}

fn resolve_isinstance_type_arg(e: &Expr, env: &TypeEnv) -> Option<PysType> {
    match e {
        Expr::Name(tn) => Some(resolve_builtin_type_name(tn.id.as_str(), env)),
        Expr::Tuple(tup) => {
            let parts: Vec<PysType> = tup
                .elts
                .iter()
                .filter_map(|el| match el {
                    Expr::Name(tn) => Some(resolve_builtin_type_name(tn.id.as_str(), env)),
                    _ => None,
                })
                .collect();
            if parts.is_empty() {
                None
            } else {
                Some(PysType::union(parts))
            }
        }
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
                    let mut tuple_vars: HashSet<String> = HashSet::new();
                    let mut tuple_lens: HashMap<String, usize> = HashMap::new();
                    let mut tuple_elem_tys: HashMap<(String, usize), PysType> = HashMap::new();

                    for v in &b.values {
                        let sub = extract_narrowing(v, env);
                        for (vn, vt) in &sub.when_true {
                            if matches!(vt, PysType::Tuple(_) | PysType::VarTuple(_)) {
                                tuple_vars.insert(vn.clone());
                            }
                        }
                        out.when_true.extend(sub.when_true);

                        match v {
                            Expr::Compare(c) if c.ops.len() == 1 && c.operands.len() == 2 => {
                                let (lhs, rhs) = (&c.operands[0], &c.operands[1]);
                                match c.ops[0] {
                                    CmpOp::Eq => {
                                        let len_fact = match (lhs, rhs) {
                                            (Expr::Call(fc), k)
                                                if matches!(fc.func.as_ref(), Expr::Name(n) if n.id.as_str() == "len")
                                                    && fc.arguments.args.len() == 1 =>
                                            {
                                                if let (Expr::Name(vn), Some(len_k)) =
                                                    (&fc.arguments.args[0], small_nonneg_int(k))
                                                {
                                                    Some((vn.id.to_string(), len_k))
                                                } else {
                                                    None
                                                }
                                            }
                                            (k, Expr::Call(fc))
                                                if matches!(fc.func.as_ref(), Expr::Name(n) if n.id.as_str() == "len")
                                                    && fc.arguments.args.len() == 1 =>
                                            {
                                                if let (Expr::Name(vn), Some(len_k)) =
                                                    (&fc.arguments.args[0], small_nonneg_int(k))
                                                {
                                                    Some((vn.id.to_string(), len_k))
                                                } else {
                                                    None
                                                }
                                            }
                                            _ => None,
                                        };
                                        if let Some((vn, len_k)) = len_fact {
                                            tuple_lens.insert(vn, len_k);
                                        } else if let (Some(target), Some(lit)) =
                                            (tuple_index_target(lhs), literal_value(rhs))
                                        {
                                            tuple_elem_tys
                                                .insert(target, PysType::Literal(vec![lit]));
                                        } else if let (Some(lit), Some(target)) =
                                            (literal_value(lhs), tuple_index_target(rhs))
                                        {
                                            tuple_elem_tys
                                                .insert(target, PysType::Literal(vec![lit]));
                                        }
                                    }
                                    CmpOp::In => {
                                        if let Some(target) = tuple_index_target(lhs) {
                                            let elts: Option<&[Expr]> = match rhs {
                                                Expr::Tuple(t) => Some(&t.elts),
                                                Expr::List(l) => Some(&l.elts),
                                                Expr::Set(s) => Some(&s.elts),
                                                _ => None,
                                            };
                                            if let Some(elts) = elts {
                                                let lits: Option<Vec<LiteralValue>> =
                                                    elts.iter().map(literal_value).collect();
                                                if let Some(vals) = lits {
                                                    if !vals.is_empty() {
                                                        tuple_elem_tys
                                                            .insert(target, PysType::Literal(vals));
                                                    }
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                            Expr::Call(c)
                                if matches!(c.func.as_ref(), Expr::Name(n) if n.id.as_str() == "isinstance")
                                    && c.arguments.args.len() == 2 =>
                            {
                                if let Some(target) = tuple_index_target(&c.arguments.args[0]) {
                                    if let Some(ty) =
                                        resolve_isinstance_type_arg(&c.arguments.args[1], env)
                                    {
                                        tuple_elem_tys.insert(target, ty);
                                    }
                                }
                            }
                            _ => {}
                        }
                    }

                    for (vname, len_k) in tuple_lens {
                        let known_tuple = tuple_vars.contains(&vname)
                            || env.lookup(&vname).is_some_and(|b| {
                                matches!(b.ty, PysType::Tuple(_) | PysType::VarTuple(_))
                            });
                        if known_tuple {
                            let elems: Vec<PysType> = (0..len_k)
                                .map(|idx| {
                                    tuple_elem_tys
                                        .get(&(vname.clone(), idx))
                                        .cloned()
                                        .unwrap_or(PysType::Any)
                                })
                                .collect();
                            out.when_true.retain(|(k, _)| k != &vname);
                            out.when_true.push((vname, PysType::Tuple(elems)));
                        }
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
            // Literal narrowing: `x in ("full", "short")` / `x == "full"`
            match c.ops[0] {
                CmpOp::In => {
                    if let Some(key) = target_key(&c.operands[0]) {
                        if lookup_attr_key_type(&key, env).is_some() {
                            let elts: Option<&[Expr]> = match &c.operands[1] {
                                Expr::Tuple(t) => Some(&t.elts),
                                Expr::List(l) => Some(&l.elts),
                                Expr::Set(s) => Some(&s.elts),
                                _ => None,
                            };
                            if let Some(elts) = elts {
                                if let Some(vals) =
                                    elts.iter().map(literal_value).collect::<Option<Vec<_>>>()
                                {
                                    if !vals.is_empty() {
                                        return NarrowingFacts {
                                            when_true: vec![(key, PysType::Literal(vals))],
                                            when_false: vec![],
                                        };
                                    }
                                }
                            }
                        }
                    }
                }
                CmpOp::Eq => {
                    let lit_eq = match (&c.operands[0], &c.operands[1]) {
                        (lhs, rhs) if !matches!(rhs, Expr::NoneLiteral(_)) => {
                            if let (Some(key), Some(lit)) = (target_key(lhs), literal_value(rhs)) {
                                Some((key, lit))
                            } else if let (Some(lit), Some(key)) =
                                (literal_value(lhs), target_key(rhs))
                            {
                                Some((key, lit))
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    if let Some((key, lit)) = lit_eq {
                        if lookup_attr_key_type(&key, env).is_some() {
                            return NarrowingFacts {
                                when_true: vec![(key, PysType::Literal(vec![lit]))],
                                when_false: vec![],
                            };
                        }
                    }
                }
                _ => {}
            }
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
