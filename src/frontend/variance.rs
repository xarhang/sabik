//! Pyrefly-inspired structural variance inference and validation for generic classes.
//!
//! Tracks directional polarity (`Covariant`, `Contravariant`, `Invariant`) through
//! method parameters, return types, data attributes, read-only properties, generic bases,
//! containers, tuples, unions, and callables.

use crate::frontend::types::{FunctionSig, MethodKind, PysType, TypeEnv, Variance};
use std::collections::{BTreeMap, BTreeSet};

/// Combine two variance observations for the same type parameter.
pub fn combine_variance(a: Variance, b: Variance) -> Variance {
    match (a, b) {
        (Variance::Invariant, _) | (_, Variance::Invariant) => Variance::Invariant,
        (Variance::Covariant, Variance::Contravariant)
        | (Variance::Contravariant, Variance::Covariant) => Variance::Invariant,
        (Variance::Covariant, Variance::Covariant) => Variance::Covariant,
        (Variance::Contravariant, Variance::Contravariant) => Variance::Contravariant,
    }
}

/// Flip variance polarity (used when entering contravariant parameter positions).
pub fn flip_variance(v: Variance) -> Variance {
    match v {
        Variance::Covariant => Variance::Contravariant,
        Variance::Contravariant => Variance::Covariant,
        Variance::Invariant => Variance::Invariant,
    }
}

/// Compose an outer position variance with an inner parameter's variance.
fn compose_position(outer: Variance, inner: Variance) -> Variance {
    match outer {
        Variance::Covariant => inner,
        Variance::Contravariant => flip_variance(inner),
        Variance::Invariant => Variance::Invariant,
    }
}

/// Walk a type expression at `position` polarity, recording occurrences of tracked `TypeVar`s.
pub fn collect_type_var_variances(
    ty: &PysType,
    position: Variance,
    env: &TypeEnv,
    tracked: &BTreeSet<String>,
    out: &mut BTreeMap<String, Option<Variance>>,
) {
    match ty {
        PysType::TypeVar(name) | PysType::ParamSpec(name) => {
            if tracked.contains(name) {
                out.entry(name.clone())
                    .and_modify(|slot| {
                        *slot = Some(match *slot {
                            None => position,
                            Some(prev) => combine_variance(prev, position),
                        });
                    })
                    .or_insert(Some(position));
            }
        }
        PysType::List(inner) | PysType::Set(inner) => {
            // Mutable containers are invariant in their element type.
            collect_type_var_variances(inner, Variance::Invariant, env, tracked, out);
        }
        PysType::Dict(k, v) => {
            // Mutable dicts are invariant in both key and value types.
            collect_type_var_variances(k, Variance::Invariant, env, tracked, out);
            collect_type_var_variances(v, Variance::Invariant, env, tracked, out);
        }
        PysType::Sequence(inner)
        | PysType::VarTuple(inner)
        | PysType::Awaitable(inner)
        | PysType::AsyncIterable(inner)
        | PysType::TypeGuard(inner)
        | PysType::TypeIs(inner) => {
            // Immutable/read-only wrappers preserve outer polarity.
            collect_type_var_variances(inner, position, env, tracked, out);
        }
        PysType::Tuple(elems) | PysType::Union(elems) => {
            for e in elems {
                collect_type_var_variances(e, position, env, tracked, out);
            }
        }
        PysType::Callable { params, ret, .. } => {
            let flipped = flip_variance(position);
            for p in params {
                collect_type_var_variances(p, flipped, env, tracked, out);
            }
            collect_type_var_variances(ret, position, env, tracked, out);
        }
        PysType::GenericClass(cname, args) => {
            let tparams = env.class_type_params.get(cname);
            for (i, arg) in args.iter().enumerate() {
                let param_var = tparams
                    .and_then(|ps| ps.get(i))
                    .and_then(|pn| env.type_vars.get(pn))
                    .map(|tv| tv.variance)
                    .unwrap_or_else(|| {
                        env.class_param_variances
                            .get(cname)
                            .and_then(|vs| vs.get(i).copied())
                            .unwrap_or(Variance::Invariant)
                    });
                let child_pos = compose_position(position, param_var);
                collect_type_var_variances(arg, child_pos, env, tracked, out);
            }
        }
        PysType::Object(shape) => {
            for f in &shape.fields {
                let fpos = if f.is_readonly {
                    position
                } else {
                    Variance::Invariant
                };
                collect_type_var_variances(&f.ty, fpos, env, tracked, out);
            }
        }
        _ => {}
    }
}

/// Infer the variance of each type parameter of a class and return any mismatches
/// against explicitly declared `covariant=True` / `contravariant=True` `TypeVar`s.
pub fn infer_and_check_class_variance(
    class_name: &str,
    type_params: &[String],
    attrs: &BTreeMap<String, PysType>,
    methods: &BTreeMap<String, FunctionSig>,
    readonly_attrs: &BTreeSet<String>,
    is_frozen: bool,
    env: &TypeEnv,
) -> (Vec<Variance>, Vec<String>) {
    let tracked: BTreeSet<String> = type_params.iter().cloned().collect();
    let mut observed: BTreeMap<String, Option<Variance>> =
        type_params.iter().map(|p| (p.clone(), None)).collect();

    // 1. Inspect class attributes (mutable -> Invariant; Final / frozen / @property -> Covariant)
    for (aname, aty) in attrs {
        let is_ro = is_frozen
            || readonly_attrs.contains(aname)
            || env
                .final_attrs
                .get(class_name)
                .is_some_and(|s| s.contains(aname));
        let pos = if is_ro {
            Variance::Covariant
        } else {
            Variance::Invariant
        };
        collect_type_var_variances(aty, pos, env, &tracked, &mut observed);
    }

    // 2. Inspect methods (skip `__init__` and `__new__` parameter positions per PEP 484/typing spec)
    for (mname, sig) in methods {
        if mname.starts_with('_') && mname.ends_with('_') && mname == "__init__" {
            continue;
        }
        if sig.method_kind == MethodKind::Property {
            collect_type_var_variances(
                &sig.return_type,
                Variance::Covariant,
                env,
                &tracked,
                &mut observed,
            );
            continue;
        }
        for p in &sig.params {
            if p.name == "self" || p.name == "cls" {
                continue;
            }
            collect_type_var_variances(
                &p.ty,
                Variance::Contravariant,
                env,
                &tracked,
                &mut observed,
            );
        }
        collect_type_var_variances(
            &sig.return_type,
            Variance::Covariant,
            env,
            &tracked,
            &mut observed,
        );
    }

    // 3. Compare inferred variances with explicitly declared `TypeVar` variances
    let mut final_variances = Vec::with_capacity(type_params.len());
    let mut errors = Vec::new();
    for pname in type_params {
        let inferred = observed
            .get(pname)
            .copied()
            .flatten()
            .unwrap_or(Variance::Covariant);
        if let Some(tv_def) = env.type_vars.get(pname) {
            match tv_def.variance {
                Variance::Covariant if inferred != Variance::Covariant => {
                    errors.push(format!(
                        "Covariant TypeVar '{pname}' in class '{class_name}' is used in {:?} position",
                        inferred
                    ));
                }
                Variance::Contravariant if inferred != Variance::Contravariant => {
                    errors.push(format!(
                        "Contravariant TypeVar '{pname}' in class '{class_name}' is used in {:?} position",
                        inferred
                    ));
                }
                _ => {}
            }
            let effective = if tv_def.infer_variance && !tv_def.is_param_spec && !tv_def.is_tuple {
                if observed.get(pname).copied().flatten().is_some() {
                    inferred
                } else {
                    Variance::Covariant
                }
            } else {
                tv_def.variance
            };
            final_variances.push(effective);
        } else {
            final_variances.push(inferred);
        }
    }
    (final_variances, errors)
}
