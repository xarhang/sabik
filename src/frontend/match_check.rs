use crate::diagnostics::{Diagnostic, ErrorCode};
use crate::frontend::types::{LiteralValue, PysType, TypeEnv};
use crate::source_map::SourceMap;
use ruff_python_ast::{Expr, Pattern, StmtMatch, UnaryOp};
use ruff_text_size::Ranged;
use std::collections::BTreeSet;

/// Collect variable bindings and narrowed subject type produced by a `match`/`case` pattern.
pub fn collect_pattern_bindings(
    pattern: &Pattern,
    subject_ty: &PysType,
    env: &TypeEnv,
    out: &mut Vec<(String, PysType)>,
) {
    match pattern {
        Pattern::MatchAs(ma) => {
            let bound_ty = if let Some(inner) = ma.pattern.as_deref() {
                let mut inner_binds = Vec::new();
                collect_pattern_bindings(inner, subject_ty, env, &mut inner_binds);
                out.extend(inner_binds);
                narrow_subject_for_pattern(inner, subject_ty, env)
            } else {
                subject_ty.clone()
            };
            if let Some(name) = &ma.name {
                if name.as_str() != "_" {
                    out.push((name.to_string(), bound_ty));
                }
            }
        }
        Pattern::MatchSequence(ms) => {
            let elem_ty = match subject_ty {
                PysType::List(t)
                | PysType::Sequence(t)
                | PysType::Set(t)
                | PysType::VarTuple(t) => (**t).clone(),
                PysType::Tuple(ts) => PysType::union(ts.clone()),
                PysType::I64Array => PysType::Int,
                PysType::F64Array => PysType::Float,
                _ => PysType::Any,
            };
            for (i, pat) in ms.patterns.iter().enumerate() {
                let slot_ty = match subject_ty {
                    PysType::Tuple(ts) => ts.get(i).cloned().unwrap_or_else(|| elem_ty.clone()),
                    _ => elem_ty.clone(),
                };
                if let Pattern::MatchStar(star) = pat {
                    if let Some(name) = &star.name {
                        if name.as_str() != "_" {
                            out.push((name.to_string(), PysType::List(Box::new(elem_ty.clone()))));
                        }
                    }
                } else {
                    collect_pattern_bindings(pat, &slot_ty, env, out);
                }
            }
        }
        Pattern::MatchMapping(mm) => {
            let val_ty = match subject_ty {
                PysType::Dict(_, v) => (**v).clone(),
                _ => PysType::Any,
            };
            for (k, vpat) in mm.keys.iter().zip(mm.patterns.iter()) {
                let slot_ty = match (subject_ty, k) {
                    (PysType::Object(shape), Expr::StringLiteral(sl)) => shape
                        .get_field(sl.value.to_str())
                        .map(|f| f.ty.clone())
                        .unwrap_or_else(|| val_ty.clone()),
                    _ => val_ty.clone(),
                };
                collect_pattern_bindings(vpat, &slot_ty, env, out);
            }
            if let Some(rest) = &mm.rest {
                if rest.as_str() != "_" {
                    out.push((
                        rest.to_string(),
                        PysType::Dict(Box::new(PysType::Str), Box::new(val_ty)),
                    ));
                }
            }
        }
        Pattern::MatchClass(mc) => {
            let cls_name = match mc.cls.as_ref() {
                Expr::Name(n) => Some(n.id.as_str()),
                _ => None,
            };
            for p in &mc.arguments.patterns {
                collect_pattern_bindings(p, &PysType::Any, env, out);
            }
            for kw in &mc.arguments.keywords {
                let attr_ty = cls_name
                    .and_then(|cn| env.lookup_class_attr(cn, kw.attr.as_str()).cloned())
                    .unwrap_or(PysType::Any);
                collect_pattern_bindings(&kw.pattern, &attr_ty, env, out);
            }
        }
        Pattern::MatchOr(mo) => {
            for sub in &mo.patterns {
                collect_pattern_bindings(sub, subject_ty, env, out);
            }
        }
        _ => {}
    }
}

/// Compute the narrowed subject type for a `match` case pattern.
pub fn narrow_subject_for_pattern(
    pattern: &Pattern,
    subject_ty: &PysType,
    env: &TypeEnv,
) -> PysType {
    match pattern {
        Pattern::MatchSingleton(ms) => match ms.value {
            ruff_python_ast::Singleton::None => PysType::NoneType,
            ruff_python_ast::Singleton::True | ruff_python_ast::Singleton::False => PysType::Bool,
        },
        Pattern::MatchClass(mc) => {
            if let Expr::Name(n) = mc.cls.as_ref() {
                match n.id.as_str() {
                    "int" => PysType::Int,
                    "float" => PysType::Float,
                    "bool" => PysType::Bool,
                    "str" => PysType::Str,
                    "bytes" => PysType::Bytes,
                    "list" => PysType::List(Box::new(PysType::Any)),
                    "dict" => PysType::Dict(Box::new(PysType::Any), Box::new(PysType::Any)),
                    "set" => PysType::Set(Box::new(PysType::Any)),
                    other => {
                        if let Some(sh) = env.interfaces.get(other) {
                            PysType::Object(sh.clone())
                        } else {
                            PysType::Class(other.to_string())
                        }
                    }
                }
            } else {
                subject_ty.clone()
            }
        }
        Pattern::MatchAs(ma) => {
            if let Some(inner) = ma.pattern.as_deref() {
                narrow_subject_for_pattern(inner, subject_ty, env)
            } else {
                subject_ty.clone()
            }
        }
        Pattern::MatchOr(mo) => {
            let tys: Vec<PysType> = mo
                .patterns
                .iter()
                .map(|p| narrow_subject_for_pattern(p, subject_ty, env))
                .collect();
            if tys.is_empty() {
                subject_ty.clone()
            } else {
                PysType::union(tys)
            }
        }
        _ => subject_ty.clone(),
    }
}

pub fn is_irrefutable_pattern(pattern: &Pattern) -> bool {
    match pattern {
        Pattern::MatchAs(ma) => match ma.pattern.as_deref() {
            None => true,
            Some(inner) => is_irrefutable_pattern(inner),
        },
        Pattern::MatchOr(mo) => mo.patterns.iter().any(is_irrefutable_pattern),
        _ => false,
    }
}

fn extract_covered_variants(
    pattern: &Pattern,
    enum_name: Option<&str>,
    covered: &mut BTreeSet<String>,
) {
    match pattern {
        Pattern::MatchOr(mo) => {
            for p in &mo.patterns {
                extract_covered_variants(p, enum_name, covered);
            }
        }
        Pattern::MatchAs(ma) => {
            if let Some(inner) = ma.pattern.as_deref() {
                extract_covered_variants(inner, enum_name, covered);
            }
        }
        Pattern::MatchValue(mv) => match mv.value.as_ref() {
            Expr::Attribute(attr) => {
                if let Expr::Name(n) = attr.value.as_ref() {
                    if enum_name.is_some_and(|en| en == n.id.as_str()) {
                        covered.insert(attr.attr.to_string());
                    }
                }
            }
            Expr::StringLiteral(sl) => {
                covered.insert(format!("{:?}", sl.value.to_str()));
            }
            Expr::NumberLiteral(nl) => {
                if let ruff_python_ast::Number::Int(i) = &nl.value {
                    if let Some(v) = i.as_i64() {
                        covered.insert(v.to_string());
                    }
                }
            }
            Expr::UnaryOp(u) if u.op == UnaryOp::USub => {
                if let Expr::NumberLiteral(nl) = u.operand.as_ref() {
                    if let ruff_python_ast::Number::Int(i) = &nl.value {
                        if let Some(v) = i.as_i64() {
                            covered.insert(format!("-{v}"));
                        }
                    }
                }
            }
            Expr::BooleanLiteral(b) => {
                covered.insert(if b.value { "True" } else { "False" }.to_string());
            }
            _ => {}
        },
        Pattern::MatchSingleton(ms) => match ms.value {
            ruff_python_ast::Singleton::True => {
                covered.insert("True".to_string());
            }
            ruff_python_ast::Singleton::False => {
                covered.insert("False".to_string());
            }
            ruff_python_ast::Singleton::None => {
                covered.insert("None".to_string());
            }
        },
        _ => {}
    }
}

/// Check exhaustiveness of a `match` statement over `Enum`/`StrEnum`/`IntEnum` or `Literal[...]` subjects.
/// Returns `true` when the `match` is statically proven exhaustive (either via wildcard or covering all variants).
pub fn check_match_exhaustiveness(
    m: &StmtMatch,
    subject_ty: &PysType,
    env: &TypeEnv,
    strict_mode: bool,
    source: &str,
    sm: &SourceMap,
    diags: &mut Vec<Diagnostic>,
) -> bool {
    let has_wildcard = m
        .cases
        .iter()
        .any(|c| c.guard.is_none() && is_irrefutable_pattern(&c.pattern));
    if has_wildcard {
        return true;
    }

    let mut expected: Vec<String> = Vec::new();
    let mut enum_name: Option<&str> = None;

    match subject_ty {
        PysType::Class(cname) if env.enums.contains_key(cname) => {
            enum_name = Some(cname.as_str());
            if let Some(attrs) = env.classes.get(cname) {
                for (k, v) in attrs {
                    if k != "name" && k != "value" && matches!(v, PysType::Class(c) if c == cname) {
                        expected.push(k.clone());
                    }
                }
            }
        }
        PysType::Literal(vals) => {
            for v in vals {
                match v {
                    LiteralValue::Str(s) => expected.push(format!("{s:?}")),
                    LiteralValue::Int(i) => expected.push(i.to_string()),
                    LiteralValue::Bool(b) => {
                        expected.push(if *b { "True" } else { "False" }.to_string())
                    }
                }
            }
        }
        PysType::Union(parts) => {
            let all_lits = parts
                .iter()
                .all(|p| matches!(p, PysType::Literal(_) | PysType::NoneType));
            if all_lits {
                for p in parts {
                    match p {
                        PysType::Literal(vals) => {
                            for v in vals {
                                match v {
                                    LiteralValue::Str(s) => expected.push(format!("{s:?}")),
                                    LiteralValue::Int(i) => expected.push(i.to_string()),
                                    LiteralValue::Bool(b) => {
                                        expected.push(if *b { "True" } else { "False" }.to_string())
                                    }
                                }
                            }
                        }
                        PysType::NoneType => expected.push("None".to_string()),
                        _ => {}
                    }
                }
            }
        }
        _ => {}
    }

    if expected.is_empty() {
        return false;
    }

    let mut covered = BTreeSet::new();
    for c in &m.cases {
        if c.guard.is_none() {
            extract_covered_variants(&c.pattern, enum_name, &mut covered);
        }
    }

    let missing: Vec<String> = expected
        .into_iter()
        .filter(|v| !covered.contains(v))
        .collect();
    if !missing.is_empty() {
        let pos = sm.byte_to_pos(source, usize::from(m.range().start()));
        let msg = format!(
            "Non-exhaustive match on '{}': missing case(s): {}",
            subject_ty,
            missing.join(", ")
        );
        let hint = Some("Add the missing case(s) or a wildcard `case _:` branch".to_string());
        if strict_mode {
            diags.push(Diagnostic::error(
                pos.line,
                pos.column,
                ErrorCode::E001,
                msg,
                hint,
            ));
        } else {
            diags.push(Diagnostic::warning(
                pos.line,
                pos.column,
                ErrorCode::E001,
                msg,
                hint,
            ));
        }
        return false;
    }
    true
}
