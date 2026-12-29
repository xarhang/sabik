use crate::codegen::abi::{
    tuple_c_tag, NativeFuncSpec, NativeParam, NativeType, RegionKind, CPP_PREAMBLE,
};
use crate::codegen::cpp_gen::{
    c_return_type_name, c_type_name, cpp_ident, emit_cpython_fastcall_shim, FnCppEmitter,
    GeneratedCppRegion,
};
use crate::frontend::parser::parse_module_py314;
use crate::frontend::types::{ObjectShape, PysType};
use crate::ir::hir::HirModule;
use crate::project::cache_db::sha256_hex;
use crate::source_map::SourceMap;
use ruff_python_ast::{self as ast, Expr, Stmt};
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// Collect variable names read or written inside statements.
fn collect_stmts_vars(
    stmts: &[Stmt],
    reads: &mut BTreeSet<String>,
    writes: &mut BTreeSet<String>,
    mutated_bufs: &mut BTreeSet<String>,
    pure_ok: &mut bool,
) {
    for s in stmts {
        if !*pure_ok {
            return;
        }
        match s {
            Stmt::Pass(_) | Stmt::Break(_) | Stmt::Continue(_) => {}
            Stmt::Assign(a) => {
                collect_expr_vars(&a.value, reads, pure_ok);
                for t in &a.targets {
                    match t {
                        Expr::Name(n) => {
                            writes.insert(n.id.to_string());
                        }
                        Expr::Attribute(attr) => {
                            if let Expr::Name(n) = attr.value.as_ref() {
                                reads.insert(n.id.to_string());
                                mutated_bufs.insert(n.id.to_string());
                            } else {
                                *pure_ok = false;
                            }
                        }
                        Expr::Subscript(sub) => {
                            collect_expr_vars(&sub.slice, reads, pure_ok);
                            if let Expr::Name(n) = sub.value.as_ref() {
                                reads.insert(n.id.to_string());
                                mutated_bufs.insert(n.id.to_string());
                            } else {
                                *pure_ok = false;
                            }
                        }
                        _ => *pure_ok = false,
                    }
                }
            }
            Stmt::AnnAssign(aa) => {
                if let Some(v) = &aa.value {
                    collect_expr_vars(v, reads, pure_ok);
                } else {
                    *pure_ok = false;
                }
                if let Expr::Name(n) = aa.target.as_ref() {
                    writes.insert(n.id.to_string());
                } else {
                    *pure_ok = false;
                }
            }
            Stmt::AugAssign(aa) => {
                collect_expr_vars(&aa.value, reads, pure_ok);
                match aa.target.as_ref() {
                    Expr::Name(n) => {
                        let name = n.id.to_string();
                        reads.insert(name.clone());
                        writes.insert(name);
                    }
                    Expr::Attribute(attr) => {
                        if let Expr::Name(n) = attr.value.as_ref() {
                            reads.insert(n.id.to_string());
                            mutated_bufs.insert(n.id.to_string());
                        } else {
                            *pure_ok = false;
                        }
                    }
                    Expr::Subscript(sub) => {
                        collect_expr_vars(&sub.slice, reads, pure_ok);
                        if let Expr::Name(n) = sub.value.as_ref() {
                            reads.insert(n.id.to_string());
                            mutated_bufs.insert(n.id.to_string());
                        } else {
                            *pure_ok = false;
                        }
                    }
                    _ => *pure_ok = false,
                }
            }
            Stmt::If(if_s) => {
                collect_expr_vars(&if_s.test, reads, pure_ok);
                collect_stmts_vars(&if_s.body, reads, writes, mutated_bufs, pure_ok);
                for c in &if_s.elif_else_clauses {
                    if let Some(t) = &c.test {
                        collect_expr_vars(t, reads, pure_ok);
                    }
                    collect_stmts_vars(&c.body, reads, writes, mutated_bufs, pure_ok);
                }
            }
            Stmt::While(w) => {
                collect_expr_vars(&w.test, reads, pure_ok);
                collect_stmts_vars(&w.body, reads, writes, mutated_bufs, pure_ok);
                if !w.orelse.is_empty() {
                    *pure_ok = false;
                }
            }
            Stmt::For(f) => {
                if !f.orelse.is_empty() || f.is_async {
                    *pure_ok = false;
                    return;
                }
                collect_expr_vars(&f.iter, reads, pure_ok);
                if let Expr::Name(n) = f.target.as_ref() {
                    writes.insert(n.id.to_string());
                } else {
                    *pure_ok = false;
                }
                collect_stmts_vars(&f.body, reads, writes, mutated_bufs, pure_ok);
            }
            Stmt::Expr(e) => {
                if let Expr::Call(c) = e.value.as_ref() {
                    if let Expr::Attribute(attr) = c.func.as_ref() {
                        if attr.attr.as_str() == "append" {
                            if let Expr::Name(n) = attr.value.as_ref() {
                                reads.insert(n.id.to_string());
                                mutated_bufs.insert(n.id.to_string());
                                for a in &c.arguments.args {
                                    collect_expr_vars(a, reads, pure_ok);
                                }
                                continue;
                            }
                        }
                    }
                }
                *pure_ok = false;
            }
            _ => *pure_ok = false,
        }
    }
}

fn collect_expr_vars(expr: &Expr, reads: &mut BTreeSet<String>, pure_ok: &mut bool) {
    if !*pure_ok {
        return;
    }
    match expr {
        Expr::NumberLiteral(_) | Expr::BooleanLiteral(_) | Expr::StringLiteral(_) => {}
        Expr::Name(n) => {
            reads.insert(n.id.to_string());
        }
        Expr::UnaryOp(u) => collect_expr_vars(&u.operand, reads, pure_ok),
        Expr::BinOp(b) => {
            collect_expr_vars(&b.left, reads, pure_ok);
            collect_expr_vars(&b.right, reads, pure_ok);
        }
        Expr::BoolOp(b) => {
            for v in &b.values {
                collect_expr_vars(v, reads, pure_ok);
            }
        }
        Expr::If(ie) => {
            collect_expr_vars(&ie.test, reads, pure_ok);
            collect_expr_vars(&ie.body, reads, pure_ok);
            collect_expr_vars(&ie.orelse, reads, pure_ok);
        }
        Expr::Compare(c) => {
            for opnd in &c.operands {
                collect_expr_vars(opnd, reads, pure_ok);
            }
        }
        Expr::Subscript(s) => {
            collect_expr_vars(&s.value, reads, pure_ok);
            collect_expr_vars(&s.slice, reads, pure_ok);
        }
        Expr::Attribute(a) => {
            if let Expr::Name(n) = a.value.as_ref() {
                if n.id.as_str() != "math" {
                    reads.insert(n.id.to_string());
                }
            } else {
                *pure_ok = false;
            }
        }
        Expr::Call(c) => {
            if !c.arguments.keywords.is_empty() {
                *pure_ok = false;
                return;
            }
            let allowed = match c.func.as_ref() {
                Expr::Name(n) => matches!(
                    n.id.as_str(),
                    "range"
                        | "par_range"
                        | "len"
                        | "abs"
                        | "min"
                        | "max"
                        | "int"
                        | "float"
                        | "round"
                ),
                Expr::Attribute(a) => matches!(
                    (a.value.as_ref(), a.attr.as_str()),
                    (Expr::Name(m), "sqrt" | "sin" | "cos" | "tan" | "log" | "log2" | "log10" | "exp" | "fabs" | "floor" | "ceil" | "pow" | "hypot" | "asin" | "acos" | "atan" | "atan2" | "isnan" | "isinf" | "isfinite")
                        if m.id.as_str() == "math"
                ),
                _ => false,
            };
            if !allowed {
                *pure_ok = false;
                return;
            }
            for a in &c.arguments.args {
                collect_expr_vars(a, reads, pure_ok);
            }
        }
        _ => *pure_ok = false,
    }
}

fn stmt_mentions_name(stmt: &Stmt, target: &str) -> bool {
    match stmt {
        Stmt::Expr(e) => expr_mentions_name(&e.value, target),
        Stmt::Assign(a) => {
            expr_mentions_name(&a.value, target)
                || a.targets.iter().any(|t| expr_mentions_name(t, target))
        }
        Stmt::AnnAssign(aa) => {
            expr_mentions_name(&aa.target, target)
                || aa
                    .value
                    .as_ref()
                    .is_some_and(|v| expr_mentions_name(v, target))
        }
        Stmt::AugAssign(aa) => {
            expr_mentions_name(&aa.target, target) || expr_mentions_name(&aa.value, target)
        }
        Stmt::Return(r) => r
            .value
            .as_ref()
            .is_some_and(|v| expr_mentions_name(v, target)),
        Stmt::If(if_s) => {
            expr_mentions_name(&if_s.test, target)
                || if_s.body.iter().any(|s| stmt_mentions_name(s, target))
                || if_s.elif_else_clauses.iter().any(|c| {
                    c.test
                        .as_ref()
                        .is_some_and(|t| expr_mentions_name(t, target))
                        || c.body.iter().any(|s| stmt_mentions_name(s, target))
                })
        }
        Stmt::For(f) => {
            if expr_mentions_name(&f.iter, target)
                || f.orelse.iter().any(|s| stmt_mentions_name(s, target))
            {
                return true;
            }
            if matches!(f.target.as_ref(), Expr::Name(n) if n.id.as_str() == target) {
                return false;
            }
            expr_mentions_name(&f.target, target)
                || f.body.iter().any(|s| stmt_mentions_name(s, target))
        }
        Stmt::While(w) => {
            expr_mentions_name(&w.test, target)
                || w.body.iter().any(|s| stmt_mentions_name(s, target))
                || w.orelse.iter().any(|s| stmt_mentions_name(s, target))
        }
        Stmt::Assert(a) => {
            expr_mentions_name(&a.test, target)
                || a.msg
                    .as_ref()
                    .is_some_and(|m| expr_mentions_name(m, target))
        }
        Stmt::Raise(r) => r
            .exc
            .as_ref()
            .is_some_and(|e| expr_mentions_name(e, target)),
        Stmt::Try(t) => {
            t.body.iter().any(|s| stmt_mentions_name(s, target))
                || t.handlers.iter().any(|h| match h {
                    ast::ExceptHandler::ExceptHandler(eh) => {
                        eh.type_
                            .as_ref()
                            .is_some_and(|e| expr_mentions_name(e, target))
                            || eh.body.iter().any(|s| stmt_mentions_name(s, target))
                    }
                })
                || t.orelse.iter().any(|s| stmt_mentions_name(s, target))
                || t.finalbody.iter().any(|s| stmt_mentions_name(s, target))
        }
        Stmt::FunctionDef(_) | Stmt::ClassDef(_) => false,
        _ => true, // conservative for unknown statements
    }
}

fn expr_mentions_name(expr: &Expr, target: &str) -> bool {
    match expr {
        Expr::Name(n) => n.id.as_str() == target,
        Expr::UnaryOp(u) => expr_mentions_name(&u.operand, target),
        Expr::BinOp(b) => {
            expr_mentions_name(&b.left, target) || expr_mentions_name(&b.right, target)
        }
        Expr::BoolOp(b) => b.values.iter().any(|v| expr_mentions_name(v, target)),
        Expr::If(ie) => {
            expr_mentions_name(&ie.test, target)
                || expr_mentions_name(&ie.body, target)
                || expr_mentions_name(&ie.orelse, target)
        }
        Expr::Compare(c) => c.operands.iter().any(|o| expr_mentions_name(o, target)),
        Expr::Call(c) => {
            expr_mentions_name(&c.func, target)
                || c.arguments
                    .args
                    .iter()
                    .any(|a| expr_mentions_name(a, target))
                || c.arguments
                    .keywords
                    .iter()
                    .any(|k| expr_mentions_name(&k.value, target))
        }
        Expr::Attribute(a) => expr_mentions_name(&a.value, target),
        Expr::Subscript(s) => {
            expr_mentions_name(&s.value, target) || expr_mentions_name(&s.slice, target)
        }
        Expr::Tuple(t) => t.elts.iter().any(|e| expr_mentions_name(e, target)),
        Expr::List(l) => l.elts.iter().any(|e| expr_mentions_name(e, target)),
        Expr::Dict(d) => d.items.iter().any(|it| {
            it.key
                .as_ref()
                .is_some_and(|k| expr_mentions_name(k, target))
                || expr_mentions_name(&it.value, target)
        }),
        Expr::FString(fs) => fs.value.elements().any(|el| match el {
            ast::InterpolatedStringElement::Interpolation(ip) => {
                expr_mentions_name(&ip.expression, target)
            }
            ast::InterpolatedStringElement::Literal(_) => false,
        }),
        Expr::Slice(s) => {
            s.lower
                .as_ref()
                .is_some_and(|e| expr_mentions_name(e, target))
                || s.upper
                    .as_ref()
                    .is_some_and(|e| expr_mentions_name(e, target))
                || s.step
                    .as_ref()
                    .is_some_and(|e| expr_mentions_name(e, target))
        }
        _ => false,
    }
}

fn is_main_guard(stmt: &Stmt) -> Option<&[Stmt]> {
    let Stmt::If(if_s) = stmt else { return None };
    if !if_s.elif_else_clauses.is_empty() {
        return None;
    }
    let Expr::Compare(cmp) = if_s.test.as_ref() else {
        return None;
    };
    if cmp.ops.len() != 1 || cmp.ops[0] != ast::CmpOp::Eq || cmp.operands.len() != 2 {
        return None;
    }
    let left_ok = matches!(&cmp.operands[0], Expr::Name(n) if n.id.as_str() == "__name__");
    let right_ok =
        matches!(&cmp.operands[1], Expr::StringLiteral(s) if s.value.to_str() == "__main__");
    if left_ok && right_ok {
        Some(&if_s.body)
    } else {
        None
    }
}

fn resolve_top_var_native_type(
    name: &str,
    hir: &HirModule,
    inferred: &HashMap<String, NativeType>,
    native_classes: &BTreeMap<String, crate::codegen::class_gen::NativeClassLayout>,
) -> Option<NativeType> {
    if let Some(ty) = inferred.get(name) {
        return Some(ty.clone());
    }
    match hir.top_level_vars.get(name)? {
        PysType::Int => Some(NativeType::I64),
        PysType::Float => Some(NativeType::F64),
        PysType::Bool => Some(NativeType::Bool),
        PysType::I64Array => Some(NativeType::SliceI64),
        PysType::F64Array => Some(NativeType::SliceF64),
        PysType::Class(cname) if native_classes.contains_key(cname) => {
            Some(NativeType::NativeClassPtr(cname.clone()))
        }
        PysType::List(inner) => match inner.as_ref() {
            PysType::Int => Some(NativeType::ListI64),
            PysType::Float => Some(NativeType::ListF64),
            _ => None,
        },
        _ => None,
    }
}

fn infer_literal_native_types(
    stmts: &[Stmt],
    native_classes: &BTreeMap<String, crate::codegen::class_gen::NativeClassLayout>,
    out: &mut HashMap<String, NativeType>,
) {
    for s in stmts {
        match s {
            Stmt::Assign(a) if a.targets.len() == 1 => {
                if let Expr::Name(n) = &a.targets[0] {
                    let nt = match a.value.as_ref() {
                        Expr::NumberLiteral(nl) => match &nl.value {
                            ast::Number::Int(_) => Some(NativeType::I64),
                            ast::Number::Float(_) => Some(NativeType::F64),
                            _ => None,
                        },
                        Expr::BooleanLiteral(_) => Some(NativeType::Bool),
                        Expr::Call(c) => match c.func.as_ref() {
                            Expr::Name(cn) if native_classes.contains_key(cn.id.as_str()) => {
                                Some(NativeType::NativeClassPtr(cn.id.to_string()))
                            }
                            _ => None,
                        },
                        _ => None,
                    };
                    if let Some(ty) = nt {
                        out.insert(n.id.to_string(), ty);
                    }
                }
            }
            Stmt::AnnAssign(aa) => {
                if let (Expr::Name(n), Some(v)) = (aa.target.as_ref(), aa.value.as_ref()) {
                    let nt = match v.as_ref() {
                        Expr::NumberLiteral(nl) => match &nl.value {
                            ast::Number::Int(_) => Some(NativeType::I64),
                            ast::Number::Float(_) => Some(NativeType::F64),
                            _ => None,
                        },
                        Expr::BooleanLiteral(_) => Some(NativeType::Bool),
                        _ => None,
                    };
                    if let Some(ty) = nt {
                        out.insert(n.id.to_string(), ty);
                    }
                }
            }
            _ => {}
        }
    }
}

fn is_range_below_threshold(for_stmt: &ast::StmtFor) -> bool {
    let Expr::Call(c) = for_stmt.iter.as_ref() else {
        return true;
    };
    let Expr::Name(fn_n) = c.func.as_ref() else {
        return true;
    };
    if !matches!(fn_n.id.as_str(), "range" | "par_range") {
        return true;
    }
    if c.arguments.args.len() == 1 {
        if let Expr::NumberLiteral(nl) = &c.arguments.args[0] {
            if let ast::Number::Int(iv) = &nl.value {
                if let Ok(val) = iv.to_string().parse::<i64>() {
                    return val < 1024;
                }
            }
        }
    }
    false
}

/// Discover and compile eligible top-level `for` loops (including directly inside
/// `if __name__ == "__main__":`) into standalone C++20 `extern "C"` regions with
/// automatic `METH_FASTCALL` + `ctypes` fallback shims.
pub fn generate_top_loop_regions(
    hir: &HirModule,
    original_source: &str,
    lowered_parse_source: &str,
    native_classes: &BTreeMap<String, crate::codegen::class_gen::NativeClassLayout>,
) -> Vec<GeneratedCppRegion> {
    let Ok(parsed) = parse_module_py314(lowered_parse_source, original_source) else {
        return Vec::new();
    };
    let sm = SourceMap::from_source(original_source);
    let orig_lines: Vec<&str> = original_source.lines().collect();
    let mut regions = Vec::new();
    let mut loop_idx = 0usize;

    let mut blocks: Vec<(&[Stmt], &str)> = Vec::new();
    blocks.push((&parsed.module.body, ""));
    for stmt in &parsed.module.body {
        if let Some(main_body) = is_main_guard(stmt) {
            blocks.push((main_body, "    "));
        }
    }

    let mut inferred_types: HashMap<String, NativeType> = HashMap::new();
    infer_literal_native_types(&parsed.module.body, native_classes, &mut inferred_types);

    for (stmts, _default_indent) in blocks {
        let mut local_inferred = inferred_types.clone();
        for (idx, stmt) in stmts.iter().enumerate() {
            if let Stmt::For(for_stmt) = stmt {
                let Some(region) = try_outline_loop(
                    for_stmt,
                    &stmts[idx + 1..],
                    hir,
                    &sm,
                    original_source,
                    &orig_lines,
                    &local_inferred,
                    native_classes,
                    loop_idx,
                ) else {
                    continue;
                };
                regions.push(region);
                loop_idx += 1;
            } else {
                infer_literal_native_types(
                    std::slice::from_ref(stmt),
                    native_classes,
                    &mut local_inferred,
                );
            }
        }
    }

    regions
}

#[allow(clippy::too_many_arguments)]
fn try_outline_loop(
    for_stmt: &ast::StmtFor,
    trailing_stmts: &[Stmt],
    hir: &HirModule,
    sm: &SourceMap,
    original_source: &str,
    orig_lines: &[&str],
    inferred_types: &HashMap<String, NativeType>,
    native_classes: &BTreeMap<String, crate::codegen::class_gen::NativeClassLayout>,
    loop_idx: usize,
) -> Option<GeneratedCppRegion> {
    if for_stmt.is_async || !for_stmt.orelse.is_empty() {
        return None;
    }
    let Expr::Name(iter_var_node) = for_stmt.target.as_ref() else {
        return None;
    };
    let loop_var = iter_var_node.id.to_string();
    let Expr::Call(call) = for_stmt.iter.as_ref() else {
        return None;
    };
    let Expr::Name(fn_n) = call.func.as_ref() else {
        return None;
    };
    if !matches!(fn_n.id.as_str(), "range" | "par_range") || !call.arguments.keywords.is_empty() {
        return None;
    }
    if is_range_below_threshold(for_stmt) {
        return None;
    }

    // Preserve exact zero-iteration unbound-loop-var semantics: reject if loop_var is used after loop.
    if trailing_stmts
        .iter()
        .any(|s| stmt_mentions_name(s, &loop_var))
    {
        return None;
    }

    let mut reads = BTreeSet::new();
    let mut writes = BTreeSet::new();
    let mut mutated_bufs = BTreeSet::new();
    let mut pure_ok = true;
    for a in &call.arguments.args {
        collect_expr_vars(a, &mut reads, &mut pure_ok);
    }
    collect_stmts_vars(
        &for_stmt.body,
        &mut reads,
        &mut writes,
        &mut mutated_bufs,
        &mut pure_ok,
    );
    if !pure_ok {
        return None;
    }

    // Exclude the loop induction variable itself from inputs/outputs
    let mut inputs_set: BTreeSet<String> = reads.clone();
    inputs_set.remove(&loop_var);
    let mut outputs_set: BTreeSet<String> = BTreeSet::new();
    for w in &writes {
        if w == &loop_var {
            continue;
        }
        // Only variables that already exist before the loop OR are referenced in trailing statements
        // are externally visible outputs (conservative: include all live-out or pre-existing writes).
        if reads.contains(w)
            || trailing_stmts.iter().any(|s| stmt_mentions_name(s, w))
            || hir.top_level_vars.contains_key(w)
        {
            outputs_set.insert(w.clone());
        }
    }
    // Any variable written before being defined must be passed in as an input
    for o in &outputs_set {
        if !reads.contains(o)
            && resolve_top_var_native_type(o, hir, inferred_types, native_classes).is_none()
        {
            return None;
        }
    }
    inputs_set.retain(|n| n != "math");

    // Ensure every input variable has a supported native type
    let mut params: Vec<NativeParam> = Vec::new();
    let mut input_names: Vec<String> = Vec::new();
    let mut used_native_classes: BTreeSet<String> = BTreeSet::new();
    for iname in &inputs_set {
        let ty = resolve_top_var_native_type(iname, hir, inferred_types, native_classes)?;
        if let NativeType::NativeClassPtr(ref cname) = ty {
            used_native_classes.insert(cname.clone());
        } else if !matches!(
            ty,
            NativeType::I64
                | NativeType::F64
                | NativeType::Bool
                | NativeType::SliceI64
                | NativeType::SliceF64
                | NativeType::ListI64
                | NativeType::ListF64
        ) {
            return None;
        }
        params.push(NativeParam {
            name: iname.clone(),
            ty,
            mutates: mutated_bufs.contains(iname),
        });
        input_names.push(iname.clone());
    }

    let output_names: Vec<String> = outputs_set.into_iter().collect();
    if output_names.len() > 8 {
        return None;
    }
    let mut output_tys: Vec<NativeType> = Vec::new();
    for oname in &output_names {
        let ty = resolve_top_var_native_type(oname, hir, inferred_types, native_classes)?;
        if !matches!(ty, NativeType::I64 | NativeType::F64 | NativeType::Bool) {
            // Non-scalar mutated buffers are updated in-place via parameter mutability, not returned
            if mutated_bufs.contains(oname) {
                continue;
            }
            return None;
        }
        output_tys.push(ty);
    }
    let scalar_outputs: Vec<String> = output_names
        .iter()
        .filter(|oname| {
            matches!(
                resolve_top_var_native_type(oname, hir, inferred_types, native_classes),
                Some(NativeType::I64 | NativeType::F64 | NativeType::Bool)
            )
        })
        .cloned()
        .collect();
    if scalar_outputs.is_empty() && mutated_bufs.is_empty() {
        return None;
    }

    let ret_ty = match scalar_outputs.len() {
        0 => NativeType::Void,
        1 => output_tys[0].clone(),
        _ => NativeType::Tuple(output_tys.clone()),
    };

    let start_byte = usize::from(for_stmt.range().start());
    let end_byte = usize::from(for_stmt.range().end());
    let start_line = sm.byte_to_pos(original_source, start_byte).line;
    let end_line = sm
        .byte_to_pos(original_source, end_byte.saturating_sub(1).max(start_byte))
        .line;
    if start_line == 0 || end_line < start_line || end_line > orig_lines.len() {
        return None;
    }
    let first_line = orig_lines[start_line - 1];
    let indent_len = first_line.len() - first_line.trim_start().len();
    let indent = first_line[..indent_len].to_string();

    let empty_helpers = HashMap::new();
    let empty_structs: BTreeMap<String, ObjectShape> = BTreeMap::new();
    let mut ctx = FnCppEmitter {
        source: original_source,
        sm,
        vars: HashMap::new(),
        ret_ty: ret_ty.clone(),
        inlined_helpers: &empty_helpers,
        structs: &empty_structs,
        native_classes,
        ok: true,
        trap_var: "_pys_trap",
        loop_depth: 0,
        in_par_body: false,
    };
    for p in &params {
        ctx.vars.insert(p.name.clone(), p.ty.clone());
    }
    // Any scalar output not in params is declared at function entry with default 0
    let mut pre_decls = String::new();
    for (oname, oty) in scalar_outputs.iter().zip(output_tys.iter()) {
        if !ctx.vars.contains_key(oname) {
            let ct = c_type_name(oty);
            let cname = cpp_ident(oname);
            pre_decls.push_str(&format!("    {ct} {cname}{{}};\n"));
            ctx.vars.insert(oname.clone(), oty.clone());
        }
    }

    let mut body_code = String::new();
    ctx.emit_stmt(&Stmt::For(for_stmt.clone()), 1, &mut body_code);
    if !ctx.ok {
        return None;
    }

    let c_symbol = format!("pys_toploop_{loop_idx}");
    let mut cpp = String::from(CPP_PREAMBLE);
    cpp.push('\n');
    if let NativeType::Tuple(ref elems) = ret_ty {
        let tag = tuple_c_tag(elems);
        cpp.push_str(&format!("extern \"C\" struct PysTuple_{tag} {{\n"));
        for (fi, e) in elems.iter().enumerate() {
            cpp.push_str(&format!("    {} f{fi};\n", c_type_name(e)));
        }
        cpp.push_str("};\n");
    }

    let mut c_params: Vec<String> = params
        .iter()
        .map(|p| format!("{} {}", c_type_name(&p.ty), cpp_ident(&p.name)))
        .collect();
    c_params.push("PysTrapInfo* _pys_trap".to_string());

    let uses_cls_abi = !used_native_classes.is_empty();
    let fn_linkage = if uses_cls_abi {
        "static"
    } else {
        "extern \"C\""
    };
    if uses_cls_abi {
        cpp.push_str("\n#ifdef SABIK_HAS_PYTHON_H\n");
        for cname in &used_native_classes {
            if let Some(layout) = native_classes.get(cname) {
                cpp.push_str(&crate::codegen::class_gen::emit_native_class_struct_def(
                    layout,
                ));
            }
        }
    }

    cpp.push_str(&format!(
        "\n{fn_linkage} {} {}({}) {{\n{}{}",
        c_return_type_name(&ret_ty),
        c_symbol,
        c_params.join(", "),
        pre_decls,
        body_code
    ));
    match &ret_ty {
        NativeType::Void => {}
        NativeType::Tuple(elems) => {
            let tag = tuple_c_tag(elems);
            let fields: Vec<String> = scalar_outputs.iter().map(|n| cpp_ident(n)).collect();
            cpp.push_str(&format!(
                "    return PysTuple_{tag}{{{}}};\n",
                fields.join(", ")
            ));
        }
        _ => {
            let out_name = cpp_ident(&scalar_outputs[0]);
            cpp.push_str(&format!("    return {out_name};\n"));
        }
    }
    cpp.push_str("}\n");
    if uses_cls_abi {
        cpp.push_str("#endif\n");
    }

    cpp.push_str(&emit_cpython_fastcall_shim(&c_symbol, &params, &ret_ty));

    let slice = &original_source
        [start_byte.min(original_source.len())..end_byte.min(original_source.len())];
    let region_sha256 = sha256_hex(slice.as_bytes())[..16].to_string();

    Some(GeneratedCppRegion {
        spec: NativeFuncSpec {
            py_name: format!("__sabik_toploop_{loop_idx}"),
            c_symbol,
            params,
            ret: ret_ty,
            region_sha256,
            fast_math: false,
            kind: RegionKind::TopLoop {
                start_line,
                end_line,
                indent,
                inputs: input_names,
                outputs: scalar_outputs,
            },
            requires_python_h: uses_cls_abi,
        },
        cpp_source: cpp,
    })
}
