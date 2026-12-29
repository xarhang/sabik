use crate::codegen::abi::{
    tuple_c_tag, NativeFuncSpec, NativeParam, NativeType, RegionKind, CPP_PREAMBLE,
};
use crate::frontend::parser::parse_module_py314;
use crate::frontend::types::{ObjectShape, PysType};
use crate::ir::analysis::{ExecTier, RegionAnalysis};
use crate::ir::hir::HirModule;
use crate::source_map::SourceMap;
use ruff_python_ast::{self as ast, BoolOp, CmpOp, Expr, Operator, Stmt, UnaryOp};
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone)]
pub struct GeneratedCppRegion {
    pub spec: NativeFuncSpec,
    pub cpp_source: String,
}

pub(crate) fn pys_to_native_type(ty: &PysType) -> Option<NativeType> {
    match ty {
        PysType::Int => Some(NativeType::I64),
        PysType::Float => Some(NativeType::F64),
        PysType::Bool => Some(NativeType::Bool),
        PysType::NoneType => Some(NativeType::Void),
        PysType::Str => Some(NativeType::StrView),
        PysType::Bytes => Some(NativeType::SliceU8),
        PysType::I64Array => Some(NativeType::SliceI64),
        PysType::F64Array => Some(NativeType::SliceF64),
        PysType::Dict(k, v) => match (k.as_ref(), v.as_ref()) {
            (PysType::Int, PysType::Int) => Some(NativeType::DictI64I64),
            (PysType::Int, PysType::Float) => Some(NativeType::DictI64F64),
            (PysType::Str, PysType::Int) => Some(NativeType::DictStrI64),
            (PysType::Str, PysType::Float) => Some(NativeType::DictStrF64),
            _ => None,
        },
        PysType::Tuple(ts) if (1..=8).contains(&ts.len()) => {
            let mut elems = Vec::with_capacity(ts.len());
            for t in ts {
                match t {
                    PysType::Int => elems.push(NativeType::I64),
                    PysType::Float => elems.push(NativeType::F64),
                    PysType::Bool => elems.push(NativeType::Bool),
                    _ => return None,
                }
            }
            Some(NativeType::Tuple(elems))
        }
        PysType::Object(shape) if shape.is_all_native_scalars() => {
            Some(NativeType::Struct(shape.clone()))
        }
        PysType::List(inner) => match inner.as_ref() {
            PysType::Int => Some(NativeType::ListI64),
            PysType::Float => Some(NativeType::ListF64),
            PysType::Object(shape) if shape.is_all_native_scalars() => {
                Some(NativeType::SliceStruct(shape.clone()))
            }
            _ => None,
        },
        _ => None,
    }
}

fn pys_to_native_ret_type(ty: &PysType) -> Option<NativeType> {
    match ty {
        PysType::Str => Some(NativeType::OwnedStr),
        PysType::Bytes => Some(NativeType::VecU8),
        PysType::List(inner) => match inner.as_ref() {
            PysType::Int => Some(NativeType::VecI64),
            PysType::Float => Some(NativeType::VecF64),
            _ => None,
        },
        other => pys_to_native_type(other),
    }
}

pub(crate) fn c_return_type_name(ty: &NativeType) -> String {
    match ty {
        NativeType::VecI64 => "PysOwnedI64".to_string(),
        NativeType::VecF64 => "PysOwnedF64".to_string(),
        NativeType::VecU8 | NativeType::OwnedStr => "PysOwnedU8".to_string(),
        other => c_type_name(other),
    }
}

pub(crate) fn c_type_name(ty: &NativeType) -> String {
    match ty {
        NativeType::I64 => "int64_t".to_string(),
        NativeType::F64 => "double".to_string(),
        NativeType::Bool => "bool".to_string(),
        NativeType::Void => "void".to_string(),
        NativeType::StrView => "PysStrView".to_string(),
        NativeType::OwnedStr => "std::string".to_string(),
        NativeType::SliceU8 => "PysSliceU8".to_string(),
        NativeType::SliceI64 | NativeType::ListI64 => "PysSliceI64".to_string(),
        NativeType::SliceF64 | NativeType::ListF64 => "PysSliceF64".to_string(),
        NativeType::VecI64 => "std::vector<int64_t>".to_string(),
        NativeType::VecF64 => "std::vector<double>".to_string(),
        NativeType::VecU8 => "std::vector<uint8_t>".to_string(),
        NativeType::DictI64I64 => "std::unordered_map<int64_t, int64_t>".to_string(),
        NativeType::DictI64F64 => "std::unordered_map<int64_t, double>".to_string(),
        NativeType::DictStrI64 => "std::unordered_map<std::string, int64_t>".to_string(),
        NativeType::DictStrF64 => "std::unordered_map<std::string, double>".to_string(),
        NativeType::Tuple(elems) => format!("PysTuple_{}", tuple_c_tag(elems)),
        NativeType::Struct(s) | NativeType::StructVal(s) => {
            format!("PysStruct_{}", cpp_ident(&s.name))
        }
        NativeType::SliceStruct(s) => format!("PysSliceStruct_{}", cpp_ident(&s.name)),
        NativeType::NativeClassPtr(name) => format!("SabikObj_{}*", cpp_ident(name)),
    }
}

/// Escape C++20 reserved keywords and internal codegen identifiers so any valid Python
/// variable, parameter, or interface field name compiles cleanly with `g++`/`clang++`.
fn emit_range_i64_reduction_hoisted(
    pad: &str,
    vars: (&str, &str),
    bounds: (&str, &str),
    red: &SafeI64Reduction<'_>,
    checked_body: &str,
    out: &mut String,
) {
    let (vname, raw_vname) = vars;
    let (st_expr, sp_expr) = bounds;
    let mut counter = 0usize;
    let mut bstmts = Vec::new();
    let mut guards = Vec::new();
    let max_i_var = format!("_mi_{vname}");
    let rhs_bound = emit_abs_bound_u128(
        red.rhs,
        raw_vname,
        &max_i_var,
        &mut counter,
        &mut bstmts,
        &mut guards,
    );
    let fast_rhs = emit_unchecked_i64_expr(red.rhs);
    let acc_cpp = &red.acc_cpp;
    let op = if red.op_is_sub { "-=" } else { "+=" };

    out.push_str(&format!("{pad}{{\n"));
    out.push_str(&format!("{pad}    int64_t _st_{vname} = ({st_expr});\n"));
    out.push_str(&format!("{pad}    int64_t _sp_{vname} = ({sp_expr});\n"));
    out.push_str(&format!("{pad}#if defined(__SIZEOF_INT128__)\n"));
    out.push_str(&format!(
        "{pad}    unsigned __int128 _n_{vname} = (_sp_{vname} > _st_{vname}) ? static_cast<unsigned __int128>(static_cast<__int128>(_sp_{vname}) - static_cast<__int128>(_st_{vname})) : static_cast<unsigned __int128>(0);\n"
    ));
    out.push_str(&format!(
        "{pad}    __int128 _s128_{vname} = static_cast<__int128>(_st_{vname});\n"
    ));
    out.push_str(&format!(
        "{pad}    __int128 _e128_{vname} = static_cast<__int128>(_sp_{vname}) - 1;\n"
    ));
    out.push_str(&format!(
        "{pad}    unsigned __int128 _sa_{vname} = (_s128_{vname} < 0) ? static_cast<unsigned __int128>(-_s128_{vname}) : static_cast<unsigned __int128>(_s128_{vname});\n"
    ));
    out.push_str(&format!(
        "{pad}    unsigned __int128 _ea_{vname} = (_e128_{vname} < 0) ? static_cast<unsigned __int128>(-_e128_{vname}) : static_cast<unsigned __int128>(_e128_{vname});\n"
    ));
    out.push_str(&format!(
        "{pad}    unsigned __int128 {max_i_var} = (_n_{vname} == 0) ? static_cast<unsigned __int128>(0) : ((_sa_{vname} > _ea_{vname}) ? _sa_{vname} : _ea_{vname});\n"
    ));
    out.push_str(&format!(
        "{pad}    __int128 _a128_{vname} = static_cast<__int128>({acc_cpp});\n"
    ));
    out.push_str(&format!(
        "{pad}    unsigned __int128 _aa_{vname} = (_a128_{vname} < 0) ? static_cast<unsigned __int128>(-_a128_{vname}) : static_cast<unsigned __int128>(_a128_{vname});\n"
    ));
    for bs in &bstmts {
        out.push_str(&format!("{pad}    {bs}\n"));
    }
    let mut cond_parts = vec![
        format!("_aa_{vname} <= 9223372036854775807ULL"),
        format!("_n_{vname} <= 9223372036854775807ULL"),
        format!("{rhs_bound} <= 9223372036854775807ULL"),
    ];
    cond_parts.extend(guards);
    // Both `_n` and `rhs_bound` are already guarded `<= INT64_MAX < 2^63`,
    // so `_n * rhs_bound < 2^126 < 2^128` never overflows and avoids 128-bit
    // division (`__udivti3` dependency in `libgcc_s_seh-1.dll` on Windows).
    cond_parts.push(format!(
        "(_n_{vname} * {rhs_bound}) <= (static_cast<unsigned __int128>(9223372036854775807ULL) - _aa_{vname})"
    ));
    out.push_str(&format!(
        "{pad}    if (_n_{vname} == 0) {{\n{pad}    }} else if ({}) {{\n",
        cond_parts.join(" && ")
    ));
    out.push_str(&format!("{pad}        int64_t _acc_{vname} = {acc_cpp};\n"));
    out.push_str(&format!(
        "{pad}        for (int64_t {vname} = _st_{vname}; {vname} < _sp_{vname}; ++{vname}) {{\n"
    ));
    out.push_str(&format!(
        "{pad}            _acc_{vname} {op} ({fast_rhs});\n"
    ));
    out.push_str(&format!("{pad}        }}\n"));
    out.push_str(&format!("{pad}        {acc_cpp} = _acc_{vname};\n"));
    out.push_str(&format!("{pad}    }} else {{\n"));
    out.push_str(&format!(
        "{pad}        for (int64_t {vname} = _st_{vname}; {vname} < _sp_{vname}; ++{vname}) {{\n{checked_body}{pad}        }}\n"
    ));
    out.push_str(&format!("{pad}    }}\n"));
    out.push_str(&format!("{pad}#else\n"));
    out.push_str(&format!(
        "{pad}    for (int64_t {vname} = _st_{vname}; {vname} < _sp_{vname}; ++{vname}) {{\n{checked_body}{pad}    }}\n"
    ));
    out.push_str(&format!("{pad}#endif\n"));
    out.push_str(&format!("{pad}}}\n"));
}

struct SafeI64Reduction<'a> {
    acc_cpp: String,
    op_is_sub: bool,
    rhs: &'a Expr,
}

fn is_pure_i64_bound_expr(
    expr: &Expr,
    raw_iter_var: &str,
    raw_acc: &str,
    vars: &HashMap<String, NativeType>,
) -> bool {
    match expr {
        Expr::Name(n) => {
            let id = n.id.as_str();
            id == raw_iter_var || (id != raw_acc && vars.get(id) == Some(&NativeType::I64))
        }
        Expr::NumberLiteral(num) => {
            matches!(&num.value, ast::Number::Int(i) if i.as_i64().is_some())
        }
        Expr::UnaryOp(u) => {
            matches!(u.op, UnaryOp::USub | UnaryOp::UAdd)
                && is_pure_i64_bound_expr(&u.operand, raw_iter_var, raw_acc, vars)
        }
        Expr::BinOp(b) => {
            matches!(b.op, Operator::Add | Operator::Sub | Operator::Mult)
                && is_pure_i64_bound_expr(&b.left, raw_iter_var, raw_acc, vars)
                && is_pure_i64_bound_expr(&b.right, raw_iter_var, raw_acc, vars)
        }
        _ => false,
    }
}

fn analyze_safe_i64_reduction<'a>(
    body: &'a [Stmt],
    raw_iter_var: &str,
    vars: &HashMap<String, NativeType>,
) -> Option<SafeI64Reduction<'a>> {
    if body.len() != 1 {
        return None;
    }
    match &body[0] {
        Stmt::AugAssign(aa) if matches!(aa.op, Operator::Add | Operator::Sub) => {
            let Expr::Name(acc) = aa.target.as_ref() else {
                return None;
            };
            let raw_acc = acc.id.as_str();
            if raw_acc == raw_iter_var || vars.get(raw_acc) != Some(&NativeType::I64) {
                return None;
            }
            if !is_pure_i64_bound_expr(&aa.value, raw_iter_var, raw_acc, vars) {
                return None;
            }
            Some(SafeI64Reduction {
                acc_cpp: cpp_ident(raw_acc),
                op_is_sub: aa.op == Operator::Sub,
                rhs: &aa.value,
            })
        }
        Stmt::Assign(a) if a.targets.len() == 1 => {
            let Expr::Name(acc) = &a.targets[0] else {
                return None;
            };
            let raw_acc = acc.id.as_str();
            if raw_acc == raw_iter_var || vars.get(raw_acc) != Some(&NativeType::I64) {
                return None;
            }
            let Expr::BinOp(b) = a.value.as_ref() else {
                return None;
            };
            let (op_is_sub, rhs) = match (b.op, b.left.as_ref(), b.right.as_ref()) {
                (Operator::Add, Expr::Name(l), r) if l.id.as_str() == raw_acc => (false, r),
                (Operator::Add, l, Expr::Name(r)) if r.id.as_str() == raw_acc => (false, l),
                (Operator::Sub, Expr::Name(l), r) if l.id.as_str() == raw_acc => (true, r),
                _ => return None,
            };
            if !is_pure_i64_bound_expr(rhs, raw_iter_var, raw_acc, vars) {
                return None;
            }
            Some(SafeI64Reduction {
                acc_cpp: cpp_ident(raw_acc),
                op_is_sub,
                rhs,
            })
        }
        _ => None,
    }
}

fn emit_unchecked_i64_expr(expr: &Expr) -> String {
    match expr {
        Expr::Name(n) => cpp_ident(n.id.as_str()),
        Expr::NumberLiteral(num) => match &num.value {
            ast::Number::Int(i) => {
                let v = i.as_i64().unwrap_or(0);
                if v == i64::MIN {
                    "static_cast<int64_t>(-9223372036854775807LL - 1LL)".to_string()
                } else {
                    format!("int64_t({v}LL)")
                }
            }
            _ => "int64_t(0LL)".to_string(),
        },
        Expr::UnaryOp(u) => {
            let op = emit_unchecked_i64_expr(&u.operand);
            if u.op == UnaryOp::USub {
                format!("(-({op}))")
            } else {
                format!("({op})")
            }
        }
        Expr::BinOp(b) => {
            let l = emit_unchecked_i64_expr(&b.left);
            let r = emit_unchecked_i64_expr(&b.right);
            let sym = match b.op {
                Operator::Add => "+",
                Operator::Sub => "-",
                Operator::Mult => "*",
                _ => "+",
            };
            format!("(({l}) {sym} ({r}))")
        }
        _ => "int64_t(0LL)".to_string(),
    }
}

fn emit_abs_bound_u128(
    expr: &Expr,
    raw_iter_var: &str,
    max_i_var: &str,
    counter: &mut usize,
    stmts: &mut Vec<String>,
    guards: &mut Vec<String>,
) -> String {
    match expr {
        Expr::Name(n) if n.id.as_str() == raw_iter_var => max_i_var.to_string(),
        Expr::Name(n) => {
            let id = *counter;
            *counter += 1;
            let cv = cpp_ident(n.id.as_str());
            let bv = format!("_bnd_{id}");
            stmts.push(format!(
                "__int128 _bv_{id} = static_cast<__int128>({cv}); unsigned __int128 {bv} = (_bv_{id} < 0) ? static_cast<unsigned __int128>(-_bv_{id}) : static_cast<unsigned __int128>(_bv_{id});"
            ));
            bv
        }
        Expr::NumberLiteral(num) => match &num.value {
            ast::Number::Int(i) => match i.as_i64() {
                Some(v) if v == i64::MIN => {
                    guards.push("false".to_string());
                    "static_cast<unsigned __int128>(0)".to_string()
                }
                Some(v) => format!("static_cast<unsigned __int128>({}ULL)", v.unsigned_abs()),
                None => {
                    guards.push("false".to_string());
                    "static_cast<unsigned __int128>(0)".to_string()
                }
            },
            _ => "static_cast<unsigned __int128>(0)".to_string(),
        },
        Expr::UnaryOp(u) => {
            emit_abs_bound_u128(&u.operand, raw_iter_var, max_i_var, counter, stmts, guards)
        }
        Expr::BinOp(b) => {
            let bl = emit_abs_bound_u128(&b.left, raw_iter_var, max_i_var, counter, stmts, guards);
            let br = emit_abs_bound_u128(&b.right, raw_iter_var, max_i_var, counter, stmts, guards);
            let id = *counter;
            *counter += 1;
            let bv = format!("_bnd_{id}");
            match b.op {
                Operator::Mult => {
                    guards.push(format!("({bl} <= 3037000499ULL && {br} <= 3037000499ULL)"));
                    stmts.push(format!("unsigned __int128 {bv} = ({bl}) * ({br});"));
                }
                Operator::Add | Operator::Sub => {
                    guards.push(format!(
                        "({bl} <= 9223372036854775807ULL && {br} <= 9223372036854775807ULL)"
                    ));
                    stmts.push(format!("unsigned __int128 {bv} = ({bl}) + ({br});"));
                    guards.push(format!("({bv} <= 9223372036854775807ULL)"));
                }
                _ => {
                    guards.push("false".to_string());
                    stmts.push(format!("unsigned __int128 {bv} = 0;"));
                }
            }
            bv
        }
        _ => {
            guards.push("false".to_string());
            "static_cast<unsigned __int128>(0)".to_string()
        }
    }
}

pub(crate) fn cpp_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for b in s.bytes() {
        match b {
            b'\\' => out.push_str("\\\\"),
            b'"' => out.push_str("\\\""),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03o}")),
        }
    }
    out.push('"');
    out
}

pub(crate) fn cpp_ident(name: &str) -> String {
    let bytes = name.as_bytes();
    let is_safe_ascii = !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if !is_safe_ascii {
        return format!(
            "pys_u_{}",
            crate::project::cache_db::short_hash(name.as_bytes())
        );
    }
    let reserved_prefix = name.starts_with("__")
        || (bytes.len() >= 2 && bytes[0] == b'_' && bytes[1].is_ascii_uppercase())
        || name.starts_with("_pys_")
        || name.starts_with("_sabik_");
    if reserved_prefix {
        return format!("pys_v_{name}");
    }
    match name {
        "alignas" | "alignof" | "and" | "and_eq" | "asm" | "auto" | "bitand" | "bitor" | "bool"
        | "break" | "case" | "catch" | "char" | "char8_t" | "char16_t" | "char32_t" | "class"
        | "compl" | "concept" | "const" | "consteval" | "constexpr" | "constinit"
        | "const_cast" | "continue" | "co_await" | "co_return" | "co_yield" | "decltype"
        | "default" | "delete" | "do" | "double" | "dynamic_cast" | "else" | "enum"
        | "explicit" | "export" | "extern" | "false" | "float" | "for" | "friend" | "goto"
        | "if" | "inline" | "int" | "long" | "mutable" | "namespace" | "new" | "noexcept"
        | "not" | "not_eq" | "nullptr" | "operator" | "or" | "or_eq" | "private" | "protected"
        | "public" | "register" | "reinterpret_cast" | "requires" | "return" | "short"
        | "signed" | "sizeof" | "static" | "static_assert" | "static_cast" | "struct"
        | "switch" | "template" | "this" | "thread_local" | "throw" | "true" | "try"
        | "typedef" | "typeid" | "typename" | "union" | "unsigned" | "using" | "virtual"
        | "void" | "volatile" | "wchar_t" | "while" | "xor" | "xor_eq" | "std" | "_pys_trap"
        | "_local_trap" => format!("pys_v_{name}"),
        _ => name.to_string(),
    }
}

fn collect_mutated_buffers(stmts: &[Stmt], out: &mut BTreeSet<String>) {
    crate::ir::analysis::collect_mutated_buffer_names(stmts, out);
}

fn emit_struct_def(shape: &ObjectShape) -> String {
    let sn = cpp_ident(&shape.name);
    let mut out = format!("extern \"C\" struct PysStruct_{sn} {{\n");
    for f in &shape.fields {
        let ct = match f.ty {
            PysType::Int => "int64_t",
            PysType::Float => "double",
            PysType::Bool => "bool",
            _ => "int64_t",
        };
        out.push_str(&format!("    {} {};\n", ct, cpp_ident(&f.name)));
    }
    out.push_str("};\n");
    out.push_str(&format!(
        "extern \"C\" struct PysSliceStruct_{sn} {{\n    PysStruct_{sn}* data;\n    size_t len;\n}};\n"
    ));
    out
}

/// Generate standalone, headerless C++20 `extern "C"` regions for every native-eligible function:
/// - Whole-call-graph lowering: inlines called pure helper functions as `static inline` inside the same unit,
/// - Real multi-core `std::thread` chunking for `par_range(n)` when `n >= 16384`,
/// - Per-region independent SHA-256 so editing `main()` never triggers recompilation.
pub fn generate_cpp_regions(
    hir: &HirModule,
    analysis: &RegionAnalysis,
    original_source: &str,
    lowered_parse_source: &str,
) -> Vec<GeneratedCppRegion> {
    let Ok(parsed) = parse_module_py314(lowered_parse_source, original_source) else {
        return Vec::new();
    };
    let sm = SourceMap::from_source(original_source);
    let native_classes = crate::codegen::class_gen::collect_native_class_layouts(
        hir,
        original_source,
        lowered_parse_source,
    );
    let mut regions = Vec::new();

    // Index all AST functions by name for whole-call-graph `static inline` helper emission
    let mut ast_fns: HashMap<String, &ast::StmtFunctionDef> = HashMap::new();
    for s in &parsed.module.body {
        if let Stmt::FunctionDef(f) = s {
            ast_fns.insert(f.name.to_string(), f);
        }
    }

    for rinfo in &analysis.functions {
        if rinfo.tier == ExecTier::CompiledCapi {
            if let (Some(hf), Some(&ast_fn)) =
                (hir.get_function(&rinfo.name), ast_fns.get(&rinfo.name))
            {
                if let Some(capi_reg) =
                    crate::codegen::capi_gen::generate_capi_region(hf, ast_fn, &rinfo.region_sha256)
                {
                    regions.push(capi_reg);
                }
            }
            continue;
        }
        if !matches!(
            rinfo.tier,
            ExecTier::NativeScalar | ExecTier::NativeSimdNogil
        ) {
            continue;
        }
        let Some(hf) = hir.get_function(&rinfo.name) else {
            continue;
        };
        let Some(&ast_fn) = ast_fns.get(&rinfo.name) else {
            continue;
        };

        let mut mutated_params = BTreeSet::new();
        collect_mutated_buffers(&ast_fn.body, &mut mutated_params);

        let mut params = Vec::new();
        let mut ok = true;
        let mut structs: BTreeMap<String, ObjectShape> = BTreeMap::new();
        let mut used_native_classes: BTreeSet<String> = BTreeSet::new();
        for p in &hf.sig.params {
            if let Some(nt) = pys_to_native_type(&p.ty) {
                if let NativeType::Struct(ref sh)
                | NativeType::StructVal(ref sh)
                | NativeType::SliceStruct(ref sh) = nt
                {
                    structs.insert(sh.name.clone(), sh.clone());
                }
                params.push(NativeParam {
                    name: p.name.clone(),
                    ty: nt,
                    mutates: mutated_params.contains(&p.name),
                });
            } else if let PysType::Class(ref cname) = p.ty {
                if native_classes.contains_key(cname) {
                    used_native_classes.insert(cname.clone());
                    params.push(NativeParam {
                        name: p.name.clone(),
                        ty: NativeType::NativeClassPtr(cname.clone()),
                        mutates: mutated_params.contains(&p.name),
                    });
                } else {
                    ok = false;
                    break;
                }
            } else {
                ok = false;
                break;
            }
        }
        let Some(ret_ty) = pys_to_native_ret_type(&hf.sig.return_type) else {
            continue;
        };
        let mut tuples: BTreeMap<String, Vec<NativeType>> = BTreeMap::new();
        if let NativeType::Struct(ref sh) = ret_ty {
            structs.insert(sh.name.clone(), sh.clone());
        } else if let NativeType::Tuple(ref elems) = ret_ty {
            tuples.insert(tuple_c_tag(elems), elems.clone());
        }
        if !ok {
            continue;
        }

        // Collect transitive pure helper callees to emit as `static inline` C++20 functions
        let mut helper_names: Vec<String> = Vec::new();
        let mut visited: BTreeSet<String> = BTreeSet::new();
        visited.insert(hf.name.clone());
        let mut queue: Vec<String> = hf.callees.iter().cloned().collect();
        while let Some(cname) = queue.pop() {
            if !visited.insert(cname.clone()) {
                continue;
            }
            if let Some(chf) = hir.get_function(&cname) {
                if ast_fns.contains_key(&cname) {
                    helper_names.push(cname.clone());
                    for sub in &chf.callees {
                        if !visited.contains(sub) {
                            queue.push(sub.clone());
                        }
                    }
                }
            }
        }
        // Emit deepest callees first
        helper_names.reverse();

        let mut inlined_helpers: HashMap<String, (Vec<NativeType>, NativeType)> = HashMap::new();
        let mut helper_cpp = String::new();

        for hname in &helper_names {
            let Some(chf) = hir.get_function(hname) else {
                continue;
            };
            let Some(&cast_fn) = ast_fns.get(hname) else {
                continue;
            };
            let mut hparams = Vec::new();
            let mut hparam_tys = Vec::new();
            let mut hok = true;
            for p in &chf.sig.params {
                if let Some(nt) = pys_to_native_type(&p.ty) {
                    if let NativeType::Struct(ref sh)
                    | NativeType::StructVal(ref sh)
                    | NativeType::SliceStruct(ref sh) = nt
                    {
                        structs.insert(sh.name.clone(), sh.clone());
                    }
                    hparam_tys.push(nt.clone());
                    hparams.push(NativeParam {
                        name: p.name.clone(),
                        ty: nt,
                        mutates: false,
                    });
                } else {
                    hok = false;
                    break;
                }
            }
            let Some(hret) = pys_to_native_type(&chf.sig.return_type) else {
                continue;
            };
            if let NativeType::Struct(ref sh) | NativeType::StructVal(ref sh) = hret {
                structs.insert(sh.name.clone(), sh.clone());
            }
            if !hok {
                continue;
            }
            let hret_val = match &hret {
                NativeType::Struct(sh) => NativeType::StructVal(sh.clone()),
                other => other.clone(),
            };
            let mut hctx = FnCppEmitter {
                source: original_source,
                sm: &sm,
                vars: HashMap::new(),
                ret_ty: hret_val.clone(),
                inlined_helpers: &inlined_helpers,
                structs: &structs,
                native_classes: &native_classes,
                ok: true,
                trap_var: "_pys_trap",
                loop_depth: 0,
                in_par_body: false,
            };
            for p in &hparams {
                let local_ty = match &p.ty {
                    NativeType::Struct(sh) => NativeType::StructVal(sh.clone()),
                    other => other.clone(),
                };
                hctx.vars.insert(p.name.clone(), local_ty);
            }
            let mut hbody = String::new();
            for s in &cast_fn.body {
                hctx.emit_stmt(s, 1, &mut hbody);
                if !hctx.ok {
                    break;
                }
            }
            if hctx.ok {
                let mut hc_params: Vec<String> = hparams
                    .iter()
                    .map(|p| match &p.ty {
                        NativeType::Struct(_) => {
                            format!("const {}& {}", c_type_name(&p.ty), cpp_ident(&p.name))
                        }
                        _ => format!("{} {}", c_type_name(&p.ty), cpp_ident(&p.name)),
                    })
                    .collect();
                hc_params.push("PysTrapInfo* _pys_trap".to_string());
                helper_cpp.push_str(&format!(
                    "\nstatic inline {} pys_helper_{}({}) {{\n{}",
                    c_type_name(&hret_val),
                    hname,
                    hc_params.join(", "),
                    hbody
                ));
                if hret_val != NativeType::Void {
                    helper_cpp.push_str(&format!("    return {}{{}};\n", c_type_name(&hret_val)));
                }
                helper_cpp.push_str("}\n");
                inlined_helpers.insert(hname.clone(), (hparam_tys, hret_val));
            }
        }

        let c_symbol = format!("pys_native_{}", cpp_ident(&hf.name));
        let mut ctx = FnCppEmitter {
            source: original_source,
            sm: &sm,
            vars: HashMap::new(),
            ret_ty: ret_ty.clone(),
            inlined_helpers: &inlined_helpers,
            structs: &structs,
            native_classes: &native_classes,
            ok: true,
            trap_var: "_pys_trap",
            loop_depth: 0,
            in_par_body: false,
        };
        for p in &params {
            ctx.vars.insert(p.name.clone(), p.ty.clone());
        }

        let mut body_code = String::new();
        for stmt in &ast_fn.body {
            ctx.emit_stmt(stmt, 1, &mut body_code);
            if !ctx.ok {
                break;
            }
        }
        if !ctx.ok {
            continue;
        }

        let mut cpp = String::from(CPP_PREAMBLE);
        cpp.push('\n');
        for sh in structs.values() {
            cpp.push_str(&emit_struct_def(sh));
        }
        for (tag, elems) in &tuples {
            cpp.push_str(&format!("extern \"C\" struct PysTuple_{tag} {{\n"));
            for (fi, e) in elems.iter().enumerate() {
                cpp.push_str(&format!("    {} f{fi};\n", c_type_name(e)));
            }
            cpp.push_str("};\n");
        }
        cpp.push_str(&helper_cpp);

        let uses_cls_abi = !used_native_classes.is_empty();
        let uses_dict_abi = params.iter().any(|p| {
            matches!(
                p.ty,
                NativeType::DictI64I64
                    | NativeType::DictI64F64
                    | NativeType::DictStrI64
                    | NativeType::DictStrF64
            )
        }) || matches!(
            ret_ty,
            NativeType::DictI64I64
                | NativeType::DictI64F64
                | NativeType::DictStrI64
                | NativeType::DictStrF64
        );
        let capi_only_abi = uses_dict_abi || uses_cls_abi;
        let c_ret_str = if capi_only_abi {
            "void".to_string()
        } else {
            c_return_type_name(&ret_ty)
        };
        let mut c_params: Vec<String> = params
            .iter()
            .map(|p| match &p.ty {
                NativeType::Struct(_) => {
                    format!("const {}* {}", c_type_name(&p.ty), cpp_ident(&p.name))
                }
                NativeType::DictI64I64
                | NativeType::DictI64F64
                | NativeType::DictStrI64
                | NativeType::DictStrF64 => {
                    format!("const {}& {}", c_type_name(&p.ty), cpp_ident(&p.name))
                }
                _ => format!("{} {}", c_type_name(&p.ty), cpp_ident(&p.name)),
            })
            .collect();
        c_params.push("PysTrapInfo* _pys_trap".to_string());

        let fn_linkage = if capi_only_abi {
            "static"
        } else {
            "extern \"C\""
        };
        let fn_ret_actual = if capi_only_abi {
            c_type_name(&ret_ty)
        } else {
            c_ret_str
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
            "\n{fn_linkage} {fn_ret_actual} {}({}) {{\n",
            c_symbol,
            c_params.join(", ")
        ));
        cpp.push_str(&body_code);
        if ret_ty != NativeType::Void {
            cpp.push_str(&format!("    return {}{{}};\n", fn_ret_actual));
        }
        cpp.push_str("}\n");
        if uses_cls_abi {
            cpp.push_str("#endif\n");
        }

        // Optional CPython C-API `METH_FASTCALL` shim (~40-60ns vs ~939ns ctypes)
        let supports_fastcall = params.iter().all(|p| {
            matches!(
                p.ty,
                NativeType::I64
                    | NativeType::F64
                    | NativeType::Bool
                    | NativeType::StrView
                    | NativeType::SliceU8
                    | NativeType::SliceI64
                    | NativeType::SliceF64
                    | NativeType::ListI64
                    | NativeType::ListF64
                    | NativeType::DictI64I64
                    | NativeType::DictI64F64
                    | NativeType::DictStrI64
                    | NativeType::DictStrF64
                    | NativeType::Struct(_)
                    | NativeType::StructVal(_)
                    | NativeType::NativeClassPtr(_)
            )
        }) && matches!(
            ret_ty,
            NativeType::I64
                | NativeType::F64
                | NativeType::Bool
                | NativeType::Void
                | NativeType::OwnedStr
                | NativeType::VecI64
                | NativeType::VecF64
                | NativeType::VecU8
                | NativeType::DictI64I64
                | NativeType::DictI64F64
                | NativeType::DictStrI64
                | NativeType::DictStrF64
                | NativeType::Tuple(_)
                | NativeType::Struct(_)
                | NativeType::StructVal(_)
        );
        if supports_fastcall {
            cpp.push_str(&emit_cpython_fastcall_shim(&c_symbol, &params, &ret_ty));
        }

        regions.push(GeneratedCppRegion {
            spec: NativeFuncSpec {
                py_name: hf.name.clone(),
                c_symbol,
                params,
                ret: ret_ty,
                region_sha256: rinfo.region_sha256.clone(),
                fast_math: hf.is_fast_math,
                kind: RegionKind::PureFunction,
                requires_python_h: capi_only_abi,
            },
            cpp_source: cpp,
        });
    }

    // Track 1: Full C PyTypeObject compiled classes (zero __dict__)
    regions.extend(crate::codegen::class_gen::generate_class_regions(
        hir,
        original_source,
        lowered_parse_source,
    ));

    // Track 2: Top-level loop auto-outlining (supports direct NativeClassPtr field access)
    regions.extend(crate::codegen::top_loop::generate_top_loop_regions(
        hir,
        original_source,
        lowered_parse_source,
        &native_classes,
    ));

    regions
}

enum ParReduction {
    AddI64(String),
    AddF64(String),
    MinI64(String),
    MinF64(String),
    MaxI64(String),
    MaxF64(String),
}

fn detect_par_reduction(body: &[Stmt], vars: &HashMap<String, NativeType>) -> Option<ParReduction> {
    for s in body {
        match s {
            Stmt::AugAssign(aa) if aa.op == Operator::Add => {
                if let Expr::Name(n) = aa.target.as_ref() {
                    let cname = cpp_ident(n.id.as_str());
                    match vars.get(n.id.as_str()) {
                        Some(NativeType::I64) => return Some(ParReduction::AddI64(cname)),
                        Some(NativeType::F64) => return Some(ParReduction::AddF64(cname)),
                        _ => {}
                    }
                }
            }
            Stmt::Assign(a) if a.targets.len() == 1 => {
                if let Expr::Name(target_n) = &a.targets[0] {
                    let tname = target_n.id.as_str();
                    let Some(tty) = vars.get(tname) else {
                        continue;
                    };
                    if let Expr::Call(c) = a.value.as_ref() {
                        if let Expr::Name(fn_n) = c.func.as_ref() {
                            if c.arguments.args.len() == 2
                                && (matches!(&c.arguments.args[0], Expr::Name(n) if n.id.as_str() == tname)
                                    || matches!(&c.arguments.args[1], Expr::Name(n) if n.id.as_str() == tname))
                            {
                                let cname = cpp_ident(tname);
                                return match (fn_n.id.as_str(), tty) {
                                    ("min", NativeType::I64) => Some(ParReduction::MinI64(cname)),
                                    ("min", NativeType::F64) => Some(ParReduction::MinF64(cname)),
                                    ("max", NativeType::I64) => Some(ParReduction::MaxI64(cname)),
                                    ("max", NativeType::F64) => Some(ParReduction::MaxF64(cname)),
                                    _ => None,
                                };
                            }
                        }
                    }
                }
            }
            Stmt::If(if_s) if if_s.elif_else_clauses.is_empty() && if_s.body.len() == 1 => {
                if let Stmt::Assign(a) = &if_s.body[0] {
                    if a.targets.len() == 1 {
                        if let Expr::Name(target_n) = &a.targets[0] {
                            let tname = target_n.id.as_str();
                            let Some(tty) = vars.get(tname) else {
                                continue;
                            };
                            if let Expr::Compare(cmp) = if_s.test.as_ref() {
                                if cmp.ops.len() == 1 && cmp.operands.len() == 2 {
                                    let lhs_is_t = matches!(&cmp.operands[0], Expr::Name(n) if n.id.as_str() == tname);
                                    let rhs_is_t = matches!(&cmp.operands[1], Expr::Name(n) if n.id.as_str() == tname);
                                    let cname = cpp_ident(tname);
                                    let is_min = (rhs_is_t
                                        && matches!(cmp.ops[0], CmpOp::Lt | CmpOp::LtE))
                                        || (lhs_is_t
                                            && matches!(cmp.ops[0], CmpOp::Gt | CmpOp::GtE));
                                    let is_max = (rhs_is_t
                                        && matches!(cmp.ops[0], CmpOp::Gt | CmpOp::GtE))
                                        || (lhs_is_t
                                            && matches!(cmp.ops[0], CmpOp::Lt | CmpOp::LtE));
                                    if is_min {
                                        return match tty {
                                            NativeType::I64 => Some(ParReduction::MinI64(cname)),
                                            NativeType::F64 => Some(ParReduction::MinF64(cname)),
                                            _ => None,
                                        };
                                    } else if is_max {
                                        return match tty {
                                            NativeType::I64 => Some(ParReduction::MaxI64(cname)),
                                            NativeType::F64 => Some(ParReduction::MaxF64(cname)),
                                            _ => None,
                                        };
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    None
}

pub(crate) struct FnCppEmitter<'a> {
    pub(crate) source: &'a str,
    pub(crate) sm: &'a SourceMap,
    pub(crate) vars: HashMap<String, NativeType>,
    pub(crate) ret_ty: NativeType,
    pub(crate) inlined_helpers: &'a HashMap<String, (Vec<NativeType>, NativeType)>,
    pub(crate) structs: &'a BTreeMap<String, ObjectShape>,
    pub(crate) native_classes: &'a BTreeMap<String, crate::codegen::class_gen::NativeClassLayout>,
    pub(crate) ok: bool,
    pub(crate) trap_var: &'static str,
    pub(crate) loop_depth: usize,
    pub(crate) in_par_body: bool,
}

impl<'a> FnCppEmitter<'a> {
    fn pos(&self, range: ruff_text_size::TextRange) -> (u32, u32) {
        let p = self.sm.byte_to_pos(self.source, usize::from(range.start()));
        (p.line as u32, p.column as u32)
    }

    fn trap_ret(&self) -> &'static str {
        if self.trap_var != "_pys_trap" {
            // Inside a parallel worker lambda returning void
            "return;"
        } else if self.ret_ty == NativeType::Void {
            "return;"
        } else {
            "return {};"
        }
    }

    pub(crate) fn emit_stmt(&mut self, stmt: &Stmt, indent: usize, out: &mut String) {
        let pad = "    ".repeat(indent);
        let tv = self.trap_var;
        match stmt {
            Stmt::Pass(_) => {}
            Stmt::Expr(e) => {
                if matches!(e.value.as_ref(), Expr::StringLiteral(_)) {
                    return;
                }
                // `out.append(val)` on local `std::vector<int64_t>` / `std::vector<double>`
                if let Expr::Call(c) = e.value.as_ref() {
                    if let Expr::Attribute(attr) = c.func.as_ref() {
                        if attr.attr.as_str() == "append" && c.arguments.args.len() == 1 {
                            if let Expr::Name(vec_n) = attr.value.as_ref() {
                                if let Some(vt) = self.vars.get(vec_n.id.as_str()).cloned() {
                                    if matches!(vt, NativeType::VecI64 | NativeType::VecF64) {
                                        let Some((ac, _)) = self.emit_expr(&c.arguments.args[0])
                                        else {
                                            self.ok = false;
                                            return;
                                        };
                                        let elem_ct = if vt == NativeType::VecF64 {
                                            "double"
                                        } else {
                                            "int64_t"
                                        };
                                        let vc = cpp_ident(vec_n.id.as_str());
                                        out.push_str(&format!(
                                            "{pad}{{\n{pad}    auto _ap_v = ({ac});\n{pad}    if ({tv}->status != PYS_OK) {}\n{pad}    {vc}.push_back(static_cast<{elem_ct}>(_ap_v));\n{pad}}}\n",
                                            self.trap_ret()
                                        ));
                                        return;
                                    }
                                }
                            }
                        }
                    }
                }
                let Some((code, _)) = self.emit_expr(&e.value) else {
                    self.ok = false;
                    return;
                };
                out.push_str(&format!("{pad}(void)({code});\n"));
            }
            Stmt::Return(r) => {
                if let Some(v) = &r.value {
                    if self.ret_ty == NativeType::OwnedStr {
                        let Some((code, vt)) = self.emit_expr(v) else {
                            self.ok = false;
                            return;
                        };
                        let str_conv = match vt {
                            NativeType::OwnedStr => code,
                            NativeType::StrView => {
                                format!("std::string({code}.data ? {code}.data : \"\", {code}.len)")
                            }
                            _ => {
                                self.ok = false;
                                return;
                            }
                        };
                        out.push_str(&format!(
                            "{pad}{{\n{pad}    std::string _rs = ({str_conv});\n{pad}    if ({tv}->status != PYS_OK) {}\n{pad}    if (_rs.empty()) return PysOwnedU8{{nullptr, 0}};\n{pad}    uint8_t* _op = new uint8_t[_rs.size()];\n{pad}    std::memcpy(_op, _rs.data(), _rs.size());\n{pad}    return PysOwnedU8{{_op, _rs.size()}};\n{pad}}}\n",
                            self.trap_ret()
                        ));
                        return;
                    }
                    if matches!(
                        self.ret_ty,
                        NativeType::VecI64 | NativeType::VecF64 | NativeType::VecU8
                    ) {
                        let Some((code, vt)) = self.emit_expr(v) else {
                            self.ok = false;
                            return;
                        };
                        let (owned_ty, elem_ct, compatible) = match &self.ret_ty {
                            NativeType::VecI64 => {
                                ("PysOwnedI64", "int64_t", vt == NativeType::VecI64)
                            }
                            NativeType::VecF64 => {
                                ("PysOwnedF64", "double", vt == NativeType::VecF64)
                            }
                            NativeType::VecU8 => (
                                "PysOwnedU8",
                                "uint8_t",
                                matches!(vt, NativeType::VecU8 | NativeType::SliceU8),
                            ),
                            _ => unreachable!(),
                        };
                        if !compatible {
                            self.ok = false;
                            return;
                        }
                        if matches!(vt, NativeType::SliceU8) {
                            out.push_str(&format!(
                                "{pad}{{\n{pad}    auto _rs = ({code});\n{pad}    if ({tv}->status != PYS_OK) {}\n{pad}    if (_rs.len == 0 || _rs.data == nullptr) return {owned_ty}{{nullptr, 0}};\n{pad}    {elem_ct}* _op = new {elem_ct}[_rs.len];\n{pad}    std::memcpy(_op, _rs.data, _rs.len * sizeof({elem_ct}));\n{pad}    return {owned_ty}{{_op, _rs.len}};\n{pad}}}\n",
                                self.trap_ret()
                            ));
                        } else {
                            out.push_str(&format!(
                                "{pad}{{\n{pad}    auto _rv = ({code});\n{pad}    if ({tv}->status != PYS_OK) {}\n{pad}    if (_rv.empty()) return {owned_ty}{{nullptr, 0}};\n{pad}    {elem_ct}* _op = new {elem_ct}[_rv.size()];\n{pad}    std::memcpy(_op, _rv.data(), _rv.size() * sizeof({elem_ct}));\n{pad}    return {owned_ty}{{_op, _rv.size()}};\n{pad}}}\n",
                                self.trap_ret()
                            ));
                        }
                        return;
                    }
                    if let (NativeType::Tuple(ref elems), Expr::Tuple(tup)) =
                        (self.ret_ty.clone(), v.as_ref())
                    {
                        if tup.elts.len() == elems.len() {
                            let mut parts = Vec::with_capacity(elems.len());
                            for (elem_expr, elem_ty) in tup.elts.iter().zip(elems.iter()) {
                                let Some((ec, _)) = self.emit_expr(elem_expr) else {
                                    self.ok = false;
                                    return;
                                };
                                parts.push(format!("static_cast<{}>({ec})", c_type_name(elem_ty)));
                            }
                            let tag = tuple_c_tag(elems);
                            out.push_str(&format!(
                                "{pad}PysTuple_{tag} _ret_val{{{}}};\n{pad}if ({tv}->status != PYS_OK) {}\n{pad}return _ret_val;\n",
                                parts.join(", "),
                                self.trap_ret()
                            ));
                            return;
                        }
                    }
                    let expected = match &self.ret_ty {
                        NativeType::Struct(sh) | NativeType::StructVal(sh) => Some(sh.clone()),
                        _ => None,
                    };
                    let emitted = if let Some(sh) = expected {
                        self.emit_struct_literal(v, &sh)
                            .map(|c| (c, NativeType::StructVal(sh)))
                            .or_else(|| self.emit_expr(v))
                    } else {
                        self.emit_expr(v)
                    };
                    let Some((code, _)) = emitted else {
                        self.ok = false;
                        return;
                    };
                    out.push_str(&format!(
                        "{pad}auto _ret_val = ({code});\n{pad}if ({tv}->status != PYS_OK) {}\n{pad}return _ret_val;\n",
                        self.trap_ret()
                    ));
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
                    Expr::Name(n) => {
                        let name = n.id.to_string();
                        let cname = cpp_ident(&name);
                        if let std::collections::hash_map::Entry::Vacant(e) = self.vars.entry(name)
                        {
                            let ct = c_type_name(&val_ty);
                            e.insert(val_ty);
                            out.push_str(&format!(
                                "{pad}{ct} {cname} = ({val_code});\n{pad}if ({tv}->status != PYS_OK) {}\n",
                                self.trap_ret()
                            ));
                        } else {
                            out.push_str(&format!(
                                "{pad}{cname} = ({val_code});\n{pad}if ({tv}->status != PYS_OK) {}\n",
                                self.trap_ret()
                            ));
                        }
                    }
                    Expr::Attribute(attr) => {
                        if let Expr::Name(obj_n) = attr.value.as_ref() {
                            if let Some(NativeType::NativeClassPtr(cls_name)) =
                                self.vars.get(obj_n.id.as_str()).cloned()
                            {
                                if let Some(layout) = self.native_classes.get(&cls_name) {
                                    if let Some(f) = layout
                                        .fields
                                        .iter()
                                        .find(|f| f.name == attr.attr.as_str() && f.is_scalar)
                                    {
                                        let oc = cpp_ident(obj_n.id.as_str());
                                        out.push_str(&format!(
                                            "{pad}{oc}->{} = static_cast<{}>({val_code});\n{pad}if ({tv}->status != PYS_OK) {}\n",
                                            f.cname,
                                            f.c_type,
                                            self.trap_ret()
                                        ));
                                        return;
                                    }
                                }
                            }
                        }
                        self.ok = false;
                    }
                    Expr::Subscript(s) => {
                        if let Expr::Name(arr) = s.value.as_ref() {
                            let arr_name = cpp_ident(arr.id.as_str());
                            let arr_ty = self.vars.get(arr.id.as_str()).cloned();
                            // Native dict[K, V] assignment: `d[k] = v`
                            if matches!(
                                arr_ty,
                                Some(
                                    NativeType::DictI64I64
                                        | NativeType::DictI64F64
                                        | NativeType::DictStrI64
                                        | NativeType::DictStrF64
                                )
                            ) {
                                let Some((key_code, key_ty)) = self.emit_expr(&s.slice) else {
                                    self.ok = false;
                                    return;
                                };
                                let key_expr = match (arr_ty.as_ref().unwrap(), &key_ty) {
                                    (
                                        NativeType::DictStrI64 | NativeType::DictStrF64,
                                        NativeType::StrView,
                                    ) => {
                                        format!("std::string({key_code}.data ? {key_code}.data : \"\", {key_code}.len)")
                                    }
                                    (
                                        NativeType::DictStrI64 | NativeType::DictStrF64,
                                        NativeType::OwnedStr,
                                    ) => key_code,
                                    (
                                        NativeType::DictI64I64 | NativeType::DictI64F64,
                                        NativeType::I64 | NativeType::Bool,
                                    ) => {
                                        format!("static_cast<int64_t>({key_code})")
                                    }
                                    _ => {
                                        self.ok = false;
                                        return;
                                    }
                                };
                                let val_ct = match arr_ty.as_ref().unwrap() {
                                    NativeType::DictI64F64 | NativeType::DictStrF64 => "double",
                                    _ => "int64_t",
                                };
                                out.push_str(&format!(
                                    "{pad}{{\n{pad}    auto _dk = ({key_expr});\n{pad}    auto _dv = static_cast<{val_ct}>({val_code});\n{pad}    if ({tv}->status != PYS_OK) {}\n{pad}    {arr_name}[std::move(_dk)] = _dv;\n{pad}}}\n",
                                    self.trap_ret()
                                ));
                                return;
                            }
                            let Some((idx_code, _)) = self.emit_expr(&s.slice) else {
                                self.ok = false;
                                return;
                            };
                            let (line, col) = self.pos(s.range());
                            let is_vec = matches!(
                                arr_ty,
                                Some(NativeType::VecI64 | NativeType::VecF64 | NativeType::VecU8)
                            );
                            let is_u8 =
                                matches!(arr_ty, Some(NativeType::SliceU8 | NativeType::VecU8));
                            let len_expr = if is_vec {
                                format!("{arr_name}.size()")
                            } else {
                                format!("{arr_name}.len")
                            };
                            let null_guard = if is_vec {
                                String::new()
                            } else {
                                format!(
                                    "{pad}    if ({arr_name}.data == nullptr) {{ pys_set_trap({tv}, PYS_TRAP_INDEX_OOB, {line}, {col}); {} }}\n",
                                    self.trap_ret()
                                )
                            };
                            let elem_access = if is_vec {
                                format!("{arr_name}[_idx]")
                            } else {
                                format!("{arr_name}.data[_idx]")
                            };
                            if is_u8 {
                                out.push_str(&format!(
                                    "{pad}{{\n{null_guard}{pad}    size_t _idx = pys_bounds_idx({idx_code}, {len_expr}, {tv}, {line}, {col});\n{pad}    if ({tv}->status != PYS_OK) {}\n{pad}    int64_t _bv = static_cast<int64_t>({val_code});\n{pad}    if (_bv < 0 || _bv > 255) {{ pys_set_trap({tv}, PYS_TRAP_VALUE_ERR, {line}, {col}); {} }}\n{pad}    {elem_access} = static_cast<uint8_t>(_bv);\n{pad}}}\n",
                                    self.trap_ret(),
                                    self.trap_ret()
                                ));
                            } else {
                                out.push_str(&format!(
                                    "{pad}{{\n{null_guard}{pad}    size_t _idx = pys_bounds_idx({idx_code}, {len_expr}, {tv}, {line}, {col});\n{pad}    if ({tv}->status != PYS_OK) {}\n{pad}    {elem_access} = ({val_code});\n{pad}}}\n",
                                    self.trap_ret()
                                ));
                            }
                        } else {
                            self.ok = false;
                        }
                    }
                    _ => {
                        self.ok = false;
                    }
                }
            }
            Stmt::AnnAssign(aa) => {
                let Some(val) = &aa.value else {
                    self.ok = false;
                    return;
                };
                // Empty typed dict literal: `d: dict[int, int] = {}` / `dict[str, int]` / etc.
                if let (Expr::Name(n), Expr::Dict(dct)) = (aa.target.as_ref(), val.as_ref()) {
                    if dct.items.is_empty() {
                        if let Expr::Subscript(sub) = aa.annotation.as_ref() {
                            if let Expr::Name(base) = sub.value.as_ref() {
                                if matches!(base.id.as_str(), "dict" | "Dict") {
                                    if let Expr::Tuple(tup) = sub.slice.as_ref() {
                                        if tup.elts.len() == 2 {
                                            let dty = match (&tup.elts[0], &tup.elts[1]) {
                                                (Expr::Name(k), Expr::Name(v)) => {
                                                    match (k.id.as_str(), v.id.as_str()) {
                                                        ("int", "int") => {
                                                            Some(NativeType::DictI64I64)
                                                        }
                                                        ("int", "float") => {
                                                            Some(NativeType::DictI64F64)
                                                        }
                                                        ("str", "int") => {
                                                            Some(NativeType::DictStrI64)
                                                        }
                                                        ("str", "float") => {
                                                            Some(NativeType::DictStrF64)
                                                        }
                                                        _ => None,
                                                    }
                                                }
                                                _ => None,
                                            };
                                            if let Some(dt) = dty {
                                                let name = n.id.to_string();
                                                let cname = cpp_ident(&name);
                                                let ct = c_type_name(&dt);
                                                self.vars.insert(name, dt);
                                                out.push_str(&format!("{pad}{ct} {cname}{{}};\n"));
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                // Empty typed list literal: `out: list[int] = []` / `out: list[float] = []`
                if let (Expr::Name(n), Expr::List(lst)) = (aa.target.as_ref(), val.as_ref()) {
                    if lst.elts.is_empty() {
                        if let Expr::Subscript(sub) = aa.annotation.as_ref() {
                            if let Expr::Name(base) = sub.value.as_ref() {
                                if matches!(base.id.as_str(), "list" | "List") {
                                    if let Expr::Name(elem) = sub.slice.as_ref() {
                                        let vty = match elem.id.as_str() {
                                            "int" => Some(NativeType::VecI64),
                                            "float" => Some(NativeType::VecF64),
                                            _ => None,
                                        };
                                        if let Some(vt) = vty {
                                            let name = n.id.to_string();
                                            let cname = cpp_ident(&name);
                                            let ct = c_type_name(&vt);
                                            self.vars.insert(name, vt);
                                            out.push_str(&format!("{pad}{ct} {cname}{{}};\n"));
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let Some((val_code, val_ty)) = self.emit_expr(val) else {
                    self.ok = false;
                    return;
                };
                if let Expr::Name(n) = aa.target.as_ref() {
                    let name = n.id.to_string();
                    let cname = cpp_ident(&name);
                    let ct = c_type_name(&val_ty);
                    self.vars.insert(name, val_ty);
                    out.push_str(&format!(
                        "{pad}{ct} {cname} = ({val_code});\n{pad}if ({tv}->status != PYS_OK) {}\n",
                        self.trap_ret()
                    ));
                } else {
                    self.ok = false;
                }
            }
            Stmt::AugAssign(aa) => {
                if let Expr::Attribute(attr) = aa.target.as_ref() {
                    if let Expr::Name(obj_n) = attr.value.as_ref() {
                        if let Some(NativeType::NativeClassPtr(cls_name)) =
                            self.vars.get(obj_n.id.as_str()).cloned()
                        {
                            if let Some(layout) = self.native_classes.get(&cls_name) {
                                if let Some(f) = layout
                                    .fields
                                    .iter()
                                    .find(|f| f.name == attr.attr.as_str() && f.is_scalar)
                                    .cloned()
                                {
                                    let lhs_ty = match f.ty {
                                        PysType::Int => NativeType::I64,
                                        PysType::Float => NativeType::F64,
                                        PysType::Bool => NativeType::Bool,
                                        _ => {
                                            self.ok = false;
                                            return;
                                        }
                                    };
                                    let Some((rhs_code, rhs_ty)) = self.emit_expr(&aa.value) else {
                                        self.ok = false;
                                        return;
                                    };
                                    let (line, col) = self.pos(aa.range());
                                    let lhs_c =
                                        format!("{}->{}", cpp_ident(obj_n.id.as_str()), f.cname);
                                    let Some((expr_c, _)) = self.emit_binop_code(
                                        &lhs_c, &lhs_ty, aa.op, &rhs_code, &rhs_ty, line, col,
                                    ) else {
                                        self.ok = false;
                                        return;
                                    };
                                    out.push_str(&format!(
                                        "{pad}{lhs_c} = static_cast<{}>({expr_c});\n{pad}if ({tv}->status != PYS_OK) {}\n",
                                        f.c_type,
                                        self.trap_ret()
                                    ));
                                    return;
                                }
                            }
                        }
                    }
                    self.ok = false;
                    return;
                }
                if let Expr::Subscript(s) = aa.target.as_ref() {
                    if let Expr::Name(dname) = s.value.as_ref() {
                        if let Some(dty) = self.vars.get(dname.id.as_str()).cloned() {
                            if matches!(
                                dty,
                                NativeType::DictI64I64
                                    | NativeType::DictI64F64
                                    | NativeType::DictStrI64
                                    | NativeType::DictStrF64
                            ) {
                                let Some((key_code, key_ty)) = self.emit_expr(&s.slice) else {
                                    self.ok = false;
                                    return;
                                };
                                let Some((rhs_code, rhs_ty)) = self.emit_expr(&aa.value) else {
                                    self.ok = false;
                                    return;
                                };
                                let (line, col) = self.pos(aa.range());
                                let cname = cpp_ident(dname.id.as_str());
                                let key_expr = match (&dty, &key_ty) {
                                    (
                                        NativeType::DictStrI64 | NativeType::DictStrF64,
                                        NativeType::StrView,
                                    ) => {
                                        format!("std::string({key_code}.data ? {key_code}.data : \"\", {key_code}.len)")
                                    }
                                    (
                                        NativeType::DictStrI64 | NativeType::DictStrF64,
                                        NativeType::OwnedStr,
                                    ) => key_code,
                                    (
                                        NativeType::DictI64I64 | NativeType::DictI64F64,
                                        NativeType::I64 | NativeType::Bool,
                                    ) => {
                                        format!("static_cast<int64_t>({key_code})")
                                    }
                                    _ => {
                                        self.ok = false;
                                        return;
                                    }
                                };
                                let val_nt = match dty {
                                    NativeType::DictI64F64 | NativeType::DictStrF64 => {
                                        NativeType::F64
                                    }
                                    _ => NativeType::I64,
                                };
                                let Some((expr_c, _)) = self.emit_binop_code(
                                    "_dit->second",
                                    &val_nt,
                                    aa.op,
                                    &rhs_code,
                                    &rhs_ty,
                                    line,
                                    col,
                                ) else {
                                    self.ok = false;
                                    return;
                                };
                                out.push_str(&format!(
                                    "{pad}{{\n{pad}    auto _dk = ({key_expr});\n{pad}    auto _dit = {cname}.find(_dk);\n{pad}    if (_dit == {cname}.end()) {{ pys_set_trap({tv}, PYS_TRAP_KEY_ERR, {line}, {col}); {} }}\n{pad}    _dit->second = ({expr_c});\n{pad}    if ({tv}->status != PYS_OK) {}\n{pad}}}\n",
                                    self.trap_ret(),
                                    self.trap_ret()
                                ));
                                return;
                            }
                        }
                    }
                }
                if let Expr::Name(n) = aa.target.as_ref() {
                    let name = n.id.as_str();
                    let cname = cpp_ident(name);
                    let Some(lhs_ty) = self.vars.get(name).cloned() else {
                        self.ok = false;
                        return;
                    };
                    let Some((rhs_code, rhs_ty)) = self.emit_expr(&aa.value) else {
                        self.ok = false;
                        return;
                    };
                    if lhs_ty == NativeType::OwnedStr && aa.op == Operator::Add {
                        let rhs_s = match rhs_ty {
                            NativeType::OwnedStr => rhs_code,
                            NativeType::StrView => {
                                format!("std::string({rhs_code}.data ? {rhs_code}.data : \"\", {rhs_code}.len)")
                            }
                            _ => {
                                self.ok = false;
                                return;
                            }
                        };
                        out.push_str(&format!("{pad}{cname} += ({rhs_s});\n"));
                        return;
                    }
                    let (line, col) = self.pos(aa.range());
                    let Some((expr_code, _)) =
                        self.emit_binop_code(&cname, &lhs_ty, aa.op, &rhs_code, &rhs_ty, line, col)
                    else {
                        self.ok = false;
                        return;
                    };
                    out.push_str(&format!(
                        "{pad}{cname} = ({expr_code});\n{pad}if ({tv}->status != PYS_OK) {}\n",
                        self.trap_ret()
                    ));
                } else {
                    self.ok = false;
                }
            }
            Stmt::If(if_stmt) => {
                let Some((cond, _)) = self.emit_expr(&if_stmt.test) else {
                    self.ok = false;
                    return;
                };
                out.push_str(&format!("{pad}if ({cond}) {{\n"));
                for s in &if_stmt.body {
                    self.emit_stmt(s, indent + 1, out);
                }
                out.push_str(&format!("{pad}}}"));
                for clause in &if_stmt.elif_else_clauses {
                    if let Some(t) = &clause.test {
                        let Some((c2, _)) = self.emit_expr(t) else {
                            self.ok = false;
                            return;
                        };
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
            Stmt::Break(_) => {
                if self.in_par_body && self.loop_depth == 0 {
                    // Reject top-level `break` inside `par_range` chunk so exit order matches Python
                    self.ok = false;
                } else {
                    out.push_str(&format!("{pad}break;\n"));
                }
            }
            Stmt::Continue(_) => {
                out.push_str(&format!("{pad}continue;\n"));
            }
            Stmt::While(w) => {
                let Some((cond, _)) = self.emit_expr(&w.test) else {
                    self.ok = false;
                    return;
                };
                out.push_str(&format!("{pad}while ({cond}) {{\n"));
                self.loop_depth += 1;
                for s in &w.body {
                    self.emit_stmt(s, indent + 1, out);
                }
                self.loop_depth -= 1;
                out.push_str(&format!("{pad}}}\n"));
            }
            Stmt::For(f) => {
                // Native dict iteration: `for k, v in d.items():`
                if let Expr::Tuple(kt) = f.target.as_ref() {
                    if kt.elts.len() == 2 {
                        if let (Expr::Name(kvar), Expr::Name(vvar)) = (&kt.elts[0], &kt.elts[1]) {
                            if let Expr::Call(call) = f.iter.as_ref() {
                                if let Expr::Attribute(attr) = call.func.as_ref() {
                                    if attr.attr.as_str() == "items"
                                        && call.arguments.args.is_empty()
                                    {
                                        if let Some((dc, dty)) = self.emit_expr(&attr.value) {
                                            if let Some((kty, vty)) = match dty {
                                                NativeType::DictI64I64 => {
                                                    Some((NativeType::I64, NativeType::I64))
                                                }
                                                NativeType::DictI64F64 => {
                                                    Some((NativeType::I64, NativeType::F64))
                                                }
                                                NativeType::DictStrI64 => {
                                                    Some((NativeType::OwnedStr, NativeType::I64))
                                                }
                                                NativeType::DictStrF64 => {
                                                    Some((NativeType::OwnedStr, NativeType::F64))
                                                }
                                                _ => None,
                                            } {
                                                let kn = cpp_ident(kvar.id.as_str());
                                                let vn = cpp_ident(vvar.id.as_str());
                                                let saved = self.vars.clone();
                                                self.vars.insert(kvar.id.to_string(), kty);
                                                self.vars.insert(vvar.id.to_string(), vty);
                                                out.push_str(&format!("{pad}for (const auto& [{kn}, {vn}] : ({dc})) {{\n"));
                                                self.loop_depth += 1;
                                                for s in &f.body {
                                                    self.emit_stmt(s, indent + 1, out);
                                                }
                                                self.loop_depth -= 1;
                                                out.push_str(&format!("{pad}}}\n"));
                                                self.vars = saved;
                                                return;
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                let Expr::Name(iter_var) = f.target.as_ref() else {
                    self.ok = false;
                    return;
                };
                // Native dict `.values()` iteration
                if let Expr::Call(call) = f.iter.as_ref() {
                    if let Expr::Attribute(attr) = call.func.as_ref() {
                        if attr.attr.as_str() == "values" && call.arguments.args.is_empty() {
                            if let Some((dc, dty)) = self.emit_expr(&attr.value) {
                                if let Some(vty) = match dty {
                                    NativeType::DictI64I64 | NativeType::DictStrI64 => {
                                        Some(NativeType::I64)
                                    }
                                    NativeType::DictI64F64 | NativeType::DictStrF64 => {
                                        Some(NativeType::F64)
                                    }
                                    _ => None,
                                } {
                                    let vn = cpp_ident(iter_var.id.as_str());
                                    let saved = self.vars.clone();
                                    self.vars.insert(iter_var.id.to_string(), vty);
                                    out.push_str(&format!(
                                        "{pad}for (const auto& [_dk_{vn}, {vn}] : ({dc})) {{\n"
                                    ));
                                    self.loop_depth += 1;
                                    for s in &f.body {
                                        self.emit_stmt(s, indent + 1, out);
                                    }
                                    self.loop_depth -= 1;
                                    out.push_str(&format!("{pad}}}\n"));
                                    self.vars = saved;
                                    return;
                                }
                            }
                        }
                    }
                }
                // Direct buffer/struct-slice iteration: `for x in arr:`
                let is_range_call = matches!(
                    f.iter.as_ref(),
                    Expr::Call(call) if matches!(call.func.as_ref(), Expr::Name(n) if n.id.as_str() == "range" || n.id.as_str() == "par_range")
                );
                if !is_range_call {
                    let Some((arr_code, arr_ty)) = self.emit_expr(&f.iter) else {
                        self.ok = false;
                        return;
                    };
                    if let Some(kty) = match arr_ty {
                        NativeType::DictI64I64 | NativeType::DictI64F64 => Some(NativeType::I64),
                        NativeType::DictStrI64 | NativeType::DictStrF64 => {
                            Some(NativeType::OwnedStr)
                        }
                        _ => None,
                    } {
                        let kn = cpp_ident(iter_var.id.as_str());
                        let saved = self.vars.clone();
                        self.vars.insert(iter_var.id.to_string(), kty);
                        out.push_str(&format!(
                            "{pad}for (const auto& [{kn}, _dv_{kn}] : ({arr_code})) {{\n"
                        ));
                        self.loop_depth += 1;
                        for s in &f.body {
                            self.emit_stmt(s, indent + 1, out);
                        }
                        self.loop_depth -= 1;
                        out.push_str(&format!("{pad}}}\n"));
                        self.vars = saved;
                        return;
                    }
                    let elem_ty = match arr_ty {
                        NativeType::SliceU8
                        | NativeType::VecU8
                        | NativeType::SliceI64
                        | NativeType::ListI64
                        | NativeType::VecI64 => NativeType::I64,
                        NativeType::SliceF64 | NativeType::ListF64 | NativeType::VecF64 => {
                            NativeType::F64
                        }
                        NativeType::SliceStruct(ref sh) => NativeType::StructVal(sh.clone()),
                        _ => {
                            self.ok = false;
                            return;
                        }
                    };
                    let raw_vname = iter_var.id.to_string();
                    let vname = cpp_ident(&raw_vname);
                    let elem_ct = c_type_name(&elem_ty);
                    let arr_ct = c_type_name(&arr_ty);
                    let is_vec = matches!(
                        arr_ty,
                        NativeType::VecI64 | NativeType::VecF64 | NativeType::VecU8
                    );
                    let len_expr = if is_vec {
                        format!("_iter_{vname}.size()")
                    } else {
                        format!("_iter_{vname}.len")
                    };
                    let cast_elem = if arr_ty == NativeType::SliceU8 {
                        format!("static_cast<int64_t>(_iter_{vname}.data[_ii_{vname}])")
                    } else if arr_ty == NativeType::VecU8 {
                        format!("static_cast<int64_t>(_iter_{vname}[_ii_{vname}])")
                    } else if is_vec {
                        format!("_iter_{vname}[_ii_{vname}]")
                    } else {
                        format!("_iter_{vname}.data[_ii_{vname}]")
                    };
                    let saved_vars = self.vars.clone();
                    self.vars.insert(raw_vname, elem_ty);
                    out.push_str(&format!("{pad}{{\n"));
                    out.push_str(&format!(
                        "{pad}    {arr_ct} _iter_{vname} = ({arr_code});\n"
                    ));
                    out.push_str(&format!(
                        "{pad}    for (size_t _ii_{vname} = 0; _ii_{vname} < {len_expr}; ++_ii_{vname}) {{\n"
                    ));
                    out.push_str(&format!("{pad}        {elem_ct} {vname} = {cast_elem};\n"));
                    self.loop_depth += 1;
                    for s in &f.body {
                        self.emit_stmt(s, indent + 2, out);
                    }
                    self.loop_depth -= 1;
                    out.push_str(&format!("{pad}    }}\n{pad}}}\n"));
                    self.vars = saved_vars;
                    return;
                }
                let Expr::Call(call) = f.iter.as_ref() else {
                    self.ok = false;
                    return;
                };
                let Expr::Name(fn_n) = call.func.as_ref() else {
                    self.ok = false;
                    return;
                };
                let is_par = fn_n.id.as_str() == "par_range";
                if fn_n.id.as_str() != "range" && !is_par {
                    self.ok = false;
                    return;
                }
                let (start_code, stop_code, step_code) = match call.arguments.args.len() {
                    1 => {
                        let Some((stop, _)) = self.emit_expr(&call.arguments.args[0]) else {
                            self.ok = false;
                            return;
                        };
                        ("int64_t(0)".to_string(), stop, "int64_t(1)".to_string())
                    }
                    2 => {
                        let Some((st, _)) = self.emit_expr(&call.arguments.args[0]) else {
                            self.ok = false;
                            return;
                        };
                        let Some((sp, _)) = self.emit_expr(&call.arguments.args[1]) else {
                            self.ok = false;
                            return;
                        };
                        (st, sp, "int64_t(1)".to_string())
                    }
                    3 => {
                        let Some((st, _)) = self.emit_expr(&call.arguments.args[0]) else {
                            self.ok = false;
                            return;
                        };
                        let Some((sp, _)) = self.emit_expr(&call.arguments.args[1]) else {
                            self.ok = false;
                            return;
                        };
                        let Some((step, _)) = self.emit_expr(&call.arguments.args[2]) else {
                            self.ok = false;
                            return;
                        };
                        (st, sp, step)
                    }
                    _ => {
                        self.ok = false;
                        return;
                    }
                };
                let raw_vname = iter_var.id.to_string();
                let vname = cpp_ident(&raw_vname);
                let safe_red = analyze_safe_i64_reduction(&f.body, &raw_vname, &self.vars);
                self.vars.insert(raw_vname.clone(), NativeType::I64);

                // Real multi-core `std::thread` emission for 1-arg `par_range(n)` when `n >= 16384`!
                if is_par && call.arguments.args.len() == 1 && self.trap_var == "_pys_trap" {
                    let outer_red = detect_par_reduction(&f.body, &self.vars);

                    let saved_vars = self.vars.clone();
                    let mut seq_body = String::new();
                    for s in &f.body {
                        self.emit_stmt(s, indent + 2, &mut seq_body);
                    }

                    // Emit parallel worker body using `_local_trap` (and thread-local accumulator if reducing)
                    self.vars = saved_vars.clone();
                    let prev_tv = self.trap_var;
                    let prev_par = self.in_par_body;
                    let prev_ld = self.loop_depth;
                    self.trap_var = "_local_trap";
                    self.in_par_body = true;
                    self.loop_depth = 0;
                    let mut par_body = String::new();
                    for s in &f.body {
                        self.emit_stmt(s, indent + 4, &mut par_body);
                    }
                    self.trap_var = prev_tv;
                    self.in_par_body = prev_par;
                    self.loop_depth = prev_ld;
                    self.vars = saved_vars;

                    let (line, col) = self.pos(f.range());
                    out.push_str(&format!("{pad}{{\n"));
                    out.push_str(&format!("{pad}    int64_t _par_n = ({stop_code});\n"));
                    out.push_str(&format!("{pad}    if (_par_n < 16384) {{\n"));
                    if let Some(ref red) = safe_red {
                        emit_range_i64_reduction_hoisted(
                            &format!("{pad}        "),
                            (&vname, &raw_vname),
                            ("int64_t(0)", "_par_n"),
                            red,
                            &seq_body,
                            out,
                        );
                    } else {
                        out.push_str(&format!(
                            "{pad}        for (int64_t {vname} = 0; {vname} < _par_n; ++{vname}) {{\n{seq_body}{pad}        }}\n"
                        ));
                    }
                    out.push_str(&format!("{pad}    }} else {{\n"));
                    out.push_str(&format!(
                        "{pad}        size_t _nthreads = std::min<size_t>(std::max<unsigned>(1u, std::thread::hardware_concurrency()), 16u);\n"
                    ));
                    out.push_str(&format!(
                        "{pad}        std::vector<std::thread> _workers;\n{pad}        _workers.reserve(_nthreads);\n"
                    ));
                    out.push_str(&format!(
                        "{pad}        std::vector<PysTrapInfo> _traps(_nthreads, PysTrapInfo{{0, 0, 0}});\n"
                    ));
                    match &outer_red {
                        Some(ParReduction::AddI64(red_var)) => {
                            out.push_str(&format!(
                                "{pad}        std::vector<int64_t> _partials(_nthreads, 0);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}        for (size_t _t = 0; _t < _nthreads; ++_t) {{\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            int64_t _c0 = (_par_n * static_cast<int64_t>(_t)) / static_cast<int64_t>(_nthreads);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            int64_t _c1 = (_par_n * static_cast<int64_t>(_t + 1)) / static_cast<int64_t>(_nthreads);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            _workers.emplace_back([&, _t, _c0, _c1]() {{\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                PysTrapInfo* _local_trap = &_traps[_t];\n"
                            ));
                            out.push_str(&format!("{pad}                int64_t {red_var} = 0;\n"));
                            if let Some(ref red) = safe_red {
                                emit_range_i64_reduction_hoisted(
                                    &format!("{pad}                "),
                                    (&vname, &raw_vname),
                                    ("_c0", "_c1"),
                                    red,
                                    &par_body,
                                    out,
                                );
                            } else {
                                out.push_str(&format!(
                                    "{pad}                for (int64_t {vname} = _c0; {vname} < _c1; ++{vname}) {{\n{par_body}{pad}                }}\n"
                                ));
                            }
                            out.push_str(&format!(
                                "{pad}                _partials[_t] = {red_var};\n"
                            ));
                            out.push_str(&format!("{pad}            }});\n"));
                            out.push_str(&format!("{pad}        }}\n"));
                            out.push_str(&format!(
                                "{pad}        for (auto& _w : _workers) _w.join();\n"
                            ));
                            out.push_str(&format!(
                                "{pad}        for (size_t _t = 0; _t < _nthreads; ++_t) {{\n{pad}            if (_traps[_t].status != PYS_OK) {{ *_pys_trap = _traps[_t]; {} }}\n{pad}            {red_var} = pys_add_i64({red_var}, _partials[_t], _pys_trap, {line}, {col});\n{pad}            if (_pys_trap->status != PYS_OK) {}\n{pad}        }}\n",
                                self.trap_ret(),
                                self.trap_ret()
                            ));
                        }
                        Some(ParReduction::AddF64(red_var)) => {
                            out.push_str(&format!(
                                "{pad}        std::vector<double> _partials(_nthreads, 0.0);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}        for (size_t _t = 0; _t < _nthreads; ++_t) {{\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            int64_t _c0 = (_par_n * static_cast<int64_t>(_t)) / static_cast<int64_t>(_nthreads);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            int64_t _c1 = (_par_n * static_cast<int64_t>(_t + 1)) / static_cast<int64_t>(_nthreads);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            _workers.emplace_back([&, _t, _c0, _c1]() {{\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                PysTrapInfo* _local_trap = &_traps[_t];\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                double {red_var} = 0.0;\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                for (int64_t {vname} = _c0; {vname} < _c1; ++{vname}) {{\n{par_body}{pad}                }}\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                _partials[_t] = {red_var};\n"
                            ));
                            out.push_str(&format!("{pad}            }});\n"));
                            out.push_str(&format!("{pad}        }}\n"));
                            out.push_str(&format!(
                                "{pad}        for (auto& _w : _workers) _w.join();\n"
                            ));
                            out.push_str(&format!(
                                "{pad}        for (size_t _t = 0; _t < _nthreads; ++_t) {{\n{pad}            if (_traps[_t].status != PYS_OK) {{ *_pys_trap = _traps[_t]; {} }}\n{pad}            {red_var} += _partials[_t];\n{pad}        }}\n",
                                self.trap_ret()
                            ));
                        }
                        Some(
                            ParReduction::MinI64(red_var)
                            | ParReduction::MinF64(red_var)
                            | ParReduction::MaxI64(red_var)
                            | ParReduction::MaxF64(red_var),
                        ) => {
                            let (ct, merge_fn) = match outer_red.as_ref().unwrap() {
                                ParReduction::MinI64(_) => ("int64_t", "pys_min_i64"),
                                ParReduction::MinF64(_) => ("double", "pys_min_f64"),
                                ParReduction::MaxI64(_) => ("int64_t", "pys_max_i64"),
                                ParReduction::MaxF64(_) => ("double", "pys_max_f64"),
                                _ => unreachable!(),
                            };
                            out.push_str(&format!(
                                "{pad}        {ct} _init_{red_var} = {red_var};\n"
                            ));
                            out.push_str(&format!(
                                "{pad}        std::vector<{ct}> _partials(_nthreads, _init_{red_var});\n"
                            ));
                            out.push_str(&format!(
                                "{pad}        for (size_t _t = 0; _t < _nthreads; ++_t) {{\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            int64_t _c0 = (_par_n * static_cast<int64_t>(_t)) / static_cast<int64_t>(_nthreads);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            int64_t _c1 = (_par_n * static_cast<int64_t>(_t + 1)) / static_cast<int64_t>(_nthreads);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            _workers.emplace_back([&, _t, _c0, _c1]() {{\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                PysTrapInfo* _local_trap = &_traps[_t];\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                {ct} {red_var} = _init_{red_var};\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                for (int64_t {vname} = _c0; {vname} < _c1; ++{vname}) {{\n{par_body}{pad}                }}\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                _partials[_t] = {red_var};\n"
                            ));
                            out.push_str(&format!("{pad}            }});\n"));
                            out.push_str(&format!("{pad}        }}\n"));
                            out.push_str(&format!(
                                "{pad}        for (auto& _w : _workers) _w.join();\n"
                            ));
                            out.push_str(&format!(
                                "{pad}        for (size_t _t = 0; _t < _nthreads; ++_t) {{\n{pad}            if (_traps[_t].status != PYS_OK) {{ *_pys_trap = _traps[_t]; {} }}\n{pad}            {red_var} = {merge_fn}({red_var}, _partials[_t]);\n{pad}        }}\n",
                                self.trap_ret()
                            ));
                        }
                        None => {
                            out.push_str(&format!(
                                "{pad}        for (size_t _t = 0; _t < _nthreads; ++_t) {{\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            int64_t _c0 = (_par_n * static_cast<int64_t>(_t)) / static_cast<int64_t>(_nthreads);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            int64_t _c1 = (_par_n * static_cast<int64_t>(_t + 1)) / static_cast<int64_t>(_nthreads);\n"
                            ));
                            out.push_str(&format!(
                                "{pad}            _workers.emplace_back([&, _t, _c0, _c1]() {{\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                PysTrapInfo* _local_trap = &_traps[_t];\n"
                            ));
                            out.push_str(&format!(
                                "{pad}                for (int64_t {vname} = _c0; {vname} < _c1; ++{vname}) {{\n{par_body}{pad}                }}\n"
                            ));
                            out.push_str(&format!("{pad}            }});\n"));
                            out.push_str(&format!("{pad}        }}\n"));
                            out.push_str(&format!(
                                "{pad}        for (auto& _w : _workers) _w.join();\n"
                            ));
                            out.push_str(&format!(
                                "{pad}        for (size_t _t = 0; _t < _nthreads; ++_t) {{ if (_traps[_t].status != PYS_OK) {{ *_pys_trap = _traps[_t]; {} }} }}\n",
                                self.trap_ret()
                            ));
                        }
                    }
                    out.push_str(&format!("{pad}    }}\n{pad}}}\n"));
                } else if !is_par && call.arguments.args.len() <= 2 && safe_red.is_some() {
                    let red = safe_red.unwrap();
                    let mut checked_body = String::new();
                    for s in &f.body {
                        self.emit_stmt(s, indent + 2, &mut checked_body);
                    }
                    emit_range_i64_reduction_hoisted(
                        &pad,
                        (&vname, &raw_vname),
                        (&start_code, &stop_code),
                        &red,
                        &checked_body,
                        out,
                    );
                } else {
                    let (line, col) = self.pos(f.iter.range());
                    out.push_str(&format!(
                        "{pad}{{\n{pad}    int64_t _step_{vname} = ({step_code});\n{pad}    if (_step_{vname} == 0) {{ pys_set_trap({tv}, PYS_TRAP_VALUE_ERR, {line}, {col}); {} }}\n{pad}    for (int64_t {vname} = ({start_code}), _end_{vname} = ({stop_code}); _step_{vname} > 0 ? ({vname} < _end_{vname}) : ({vname} > _end_{vname}); {vname} += _step_{vname}) {{\n",
                        self.trap_ret()
                    ));
                    for s in &f.body {
                        self.emit_stmt(s, indent + 2, out);
                    }
                    out.push_str(&format!("{pad}    }}\n{pad}}}\n"));
                }
            }
            _ => {
                self.ok = false;
            }
        }
    }

    fn emit_expr(&mut self, expr: &Expr) -> Option<(String, NativeType)> {
        let (line, col) = self.pos(expr.range());
        let tv = self.trap_var;
        match expr {
            Expr::NumberLiteral(n) => match &n.value {
                ast::Number::Int(iv) => {
                    let s = iv.to_string();
                    if s.parse::<i64>().is_ok() {
                        Some((format!("int64_t({s}LL)"), NativeType::I64))
                    } else {
                        Some((
                            format!("(pys_set_trap({tv}, PYS_TRAP_OVERFLOW, {line}, {col}), int64_t(0))"),
                            NativeType::I64,
                        ))
                    }
                }
                ast::Number::Float(fv) => Some((format!("double({fv:?})"), NativeType::F64)),
                ast::Number::Complex { .. } => None,
            },
            Expr::BooleanLiteral(b) => Some((
                if b.value { "true" } else { "false" }.to_string(),
                NativeType::Bool,
            )),
            Expr::StringLiteral(sl) => {
                let s = sl.value.to_str();
                if !s.is_ascii() {
                    return None;
                }
                let lit = cpp_string_literal(s);
                Some((
                    format!("std::string({lit}, {})", s.len()),
                    NativeType::OwnedStr,
                ))
            }
            Expr::Name(n) => {
                let ty = self.vars.get(n.id.as_str())?.clone();
                Some((cpp_ident(n.id.as_str()), ty))
            }
            Expr::UnaryOp(u) => {
                if u.op == UnaryOp::USub {
                    if let Expr::NumberLiteral(nl) = u.operand.as_ref() {
                        if let ast::Number::Int(iv) = &nl.value {
                            if iv.to_string() == "9223372036854775808" {
                                return Some(("INT64_MIN".to_string(), NativeType::I64));
                            }
                        }
                    }
                }
                let (inner, ty) = self.emit_expr(&u.operand)?;
                match u.op {
                    UnaryOp::USub => {
                        if ty == NativeType::I64 {
                            Some((
                                format!("pys_sub_i64(0, ({inner}), {tv}, {line}, {col})"),
                                NativeType::I64,
                            ))
                        } else {
                            Some((format!("(-({inner}))"), ty))
                        }
                    }
                    UnaryOp::UAdd => Some((format!("(+({inner}))"), ty)),
                    UnaryOp::Not => Some((format!("(!({inner}))"), NativeType::Bool)),
                    UnaryOp::Invert => Some((format!("(~({inner}))"), NativeType::I64)),
                }
            }
            Expr::BinOp(b) => {
                let (lc, lt) = self.emit_expr(&b.left)?;
                let (rc, rt) = self.emit_expr(&b.right)?;
                self.emit_binop_code(&lc, &lt, b.op, &rc, &rt, line, col)
            }
            Expr::BoolOp(b) => {
                let op_str = match b.op {
                    BoolOp::And => " && ",
                    BoolOp::Or => " || ",
                };
                let mut parts = Vec::new();
                for v in &b.values {
                    let (c, _) = self.emit_expr(v)?;
                    parts.push(format!("({c})"));
                }
                Some((parts.join(op_str), NativeType::Bool))
            }
            Expr::If(ie) => {
                let (cond_c, _) = self.emit_expr(&ie.test)?;
                let (then_c, then_t) = self.emit_expr(&ie.body)?;
                let (else_c, else_t) = self.emit_expr(&ie.orelse)?;
                let res_ty = if then_t == NativeType::F64 || else_t == NativeType::F64 {
                    NativeType::F64
                } else {
                    then_t
                };
                let tc = if res_ty == NativeType::F64 {
                    format!("static_cast<double>({then_c})")
                } else {
                    then_c
                };
                let ec = if res_ty == NativeType::F64 {
                    format!("static_cast<double>({else_c})")
                } else {
                    else_c
                };
                Some((format!("(({cond_c}) ? ({tc}) : ({ec}))"), res_ty))
            }
            Expr::Compare(c) => {
                if c.ops.is_empty() || c.operands.len() != c.ops.len() + 1 {
                    return None;
                }
                let op_str = |op: CmpOp| -> Option<&'static str> {
                    match op {
                        CmpOp::Eq => Some("=="),
                        CmpOp::NotEq => Some("!="),
                        CmpOp::Lt => Some("<"),
                        CmpOp::LtE => Some("<="),
                        CmpOp::Gt => Some(">"),
                        CmpOp::GtE => Some(">="),
                        _ => None,
                    }
                };
                if c.ops.len() == 1 {
                    let (lc, lt) = self.emit_expr(&c.operands[0])?;
                    let (rc, rt) = self.emit_expr(&c.operands[1])?;
                    // Native `in` / `not in` for dict and str
                    if matches!(c.ops[0], CmpOp::In | CmpOp::NotIn) {
                        let neg = if c.ops[0] == CmpOp::NotIn { "!" } else { "" };
                        match &rt {
                            NativeType::DictI64I64 | NativeType::DictI64F64 => {
                                return Some((
                                    format!("({neg}(({rc}).find(static_cast<int64_t>({lc})) != ({rc}).end()))"),
                                    NativeType::Bool,
                                ));
                            }
                            NativeType::DictStrI64 | NativeType::DictStrF64 => {
                                let lk = match lt {
                                    NativeType::StrView => {
                                        format!(
                                            "std::string({lc}.data ? {lc}.data : \"\", {lc}.len)"
                                        )
                                    }
                                    NativeType::OwnedStr => lc,
                                    _ => return None,
                                };
                                return Some((
                                    format!("({neg}(({rc}).find({lk}) != ({rc}).end()))"),
                                    NativeType::Bool,
                                ));
                            }
                            NativeType::OwnedStr | NativeType::StrView => {
                                let ls = match lt {
                                    NativeType::StrView => {
                                        format!(
                                            "std::string({lc}.data ? {lc}.data : \"\", {lc}.len)"
                                        )
                                    }
                                    NativeType::OwnedStr => lc,
                                    _ => return None,
                                };
                                let rs = match rt {
                                    NativeType::StrView => {
                                        format!(
                                            "std::string({rc}.data ? {rc}.data : \"\", {rc}.len)"
                                        )
                                    }
                                    NativeType::OwnedStr => rc,
                                    _ => return None,
                                };
                                return Some((
                                    format!("({neg}(({rs}).find({ls}) != std::string::npos))"),
                                    NativeType::Bool,
                                ));
                            }
                            _ => return None,
                        }
                    }
                    // String == / != comparison between StrView and OwnedStr
                    if matches!(c.ops[0], CmpOp::Eq | CmpOp::NotEq)
                        && matches!(lt, NativeType::StrView | NativeType::OwnedStr)
                        && matches!(rt, NativeType::StrView | NativeType::OwnedStr)
                    {
                        let op = op_str(c.ops[0])?;
                        let ls = match lt {
                            NativeType::StrView => {
                                format!("std::string({lc}.data ? {lc}.data : \"\", {lc}.len)")
                            }
                            _ => lc,
                        };
                        let rs = match rt {
                            NativeType::StrView => {
                                format!("std::string({rc}.data ? {rc}.data : \"\", {rc}.len)")
                            }
                            _ => rc,
                        };
                        return Some((format!("(({ls}) {op} ({rs}))"), NativeType::Bool));
                    }
                    let op = op_str(c.ops[0])?;
                    return Some((format!("(({lc}) {op} ({rc}))"), NativeType::Bool));
                }
                // Chained comparison `a < b < c`: evaluate each operand at most once with short-circuiting
                let mut body = String::from("[&]() -> bool { ");
                let (first_c, _) = self.emit_expr(&c.operands[0])?;
                body.push_str(&format!("auto _cmp0 = ({first_c}); "));
                for (i, op_tok) in c.ops.iter().enumerate() {
                    let op = op_str(*op_tok)?;
                    let (next_c, _) = self.emit_expr(&c.operands[i + 1])?;
                    let prev_v = format!("_cmp{i}");
                    let next_v = format!("_cmp{}", i + 1);
                    body.push_str(&format!(
                        "auto {next_v} = ({next_c}); if (!({prev_v} {op} {next_v})) return false; "
                    ));
                }
                body.push_str("return true; }()");
                Some((body, NativeType::Bool))
            }
            Expr::ListComp(lc) => {
                if lc.generators.len() != 1 {
                    return None;
                }
                let gen = &lc.generators[0];
                let Expr::Name(iter_var) = &gen.target else {
                    return None;
                };
                let Expr::Call(call) = &gen.iter else {
                    return None;
                };
                let Expr::Name(fn_n) = call.func.as_ref() else {
                    return None;
                };
                if fn_n.id.as_str() != "range" {
                    return None;
                }
                let (st_c, sp_c, step_c) = match call.arguments.args.len() {
                    1 => (
                        "int64_t(0)".to_string(),
                        self.emit_expr(&call.arguments.args[0])?.0,
                        "int64_t(1)".to_string(),
                    ),
                    2 => (
                        self.emit_expr(&call.arguments.args[0])?.0,
                        self.emit_expr(&call.arguments.args[1])?.0,
                        "int64_t(1)".to_string(),
                    ),
                    3 => (
                        self.emit_expr(&call.arguments.args[0])?.0,
                        self.emit_expr(&call.arguments.args[1])?.0,
                        self.emit_expr(&call.arguments.args[2])?.0,
                    ),
                    _ => return None,
                };
                let raw_vname = iter_var.id.to_string();
                let vname = cpp_ident(&raw_vname);
                let prev_trap = self.trap_var;
                let saved_vars = self.vars.clone();
                self.vars.insert(raw_vname, NativeType::I64);
                let mut cond_parts = Vec::with_capacity(gen.ifs.len());
                for cond_expr in &gen.ifs {
                    let Some((cc, _)) = self.emit_expr(cond_expr) else {
                        self.vars = saved_vars;
                        self.trap_var = prev_trap;
                        return None;
                    };
                    cond_parts.push(format!("({cc})"));
                }
                let elt_res = self.emit_expr(&lc.elt);
                self.vars = saved_vars;
                self.trap_var = prev_trap;
                let (elt_c, elt_ty) = elt_res?;
                let (vec_ty, elem_ct) = match elt_ty {
                    NativeType::F64 => (NativeType::VecF64, "double"),
                    NativeType::I64 | NativeType::Bool => (NativeType::VecI64, "int64_t"),
                    _ => return None,
                };
                let (line, col) = self.pos(lc.range());
                let body_push = if cond_parts.is_empty() {
                    format!(
                        "auto _ev = ({elt_c}); if ({tv}->status != PYS_OK) return _out; _out.push_back(static_cast<{elem_ct}>(_ev));"
                    )
                } else {
                    let cstr = cond_parts.join(" && ");
                    format!(
                        "bool _cf = ({cstr}); if ({tv}->status != PYS_OK) return _out; if (_cf) {{ auto _ev = ({elt_c}); if ({tv}->status != PYS_OK) return _out; _out.push_back(static_cast<{elem_ct}>(_ev)); }}"
                    )
                };
                let lambda = format!(
                    "[&]() -> std::vector<{elem_ct}> {{ std::vector<{elem_ct}> _out; int64_t _st = ({st_c}); int64_t _sp = ({sp_c}); int64_t _step = ({step_c}); if ({tv}->status != PYS_OK) return _out; if (_step == 0) {{ pys_set_trap({tv}, PYS_TRAP_VALUE_ERR, {line}, {col}); return _out; }} if (_step > 0) {{ for (int64_t {vname} = _st; {vname} < _sp; ) {{ {body_push} int64_t _nx = 0; if (__builtin_add_overflow({vname}, _step, &_nx)) break; {vname} = _nx; }} }} else {{ for (int64_t {vname} = _st; {vname} > _sp; ) {{ {body_push} int64_t _nx = 0; if (__builtin_add_overflow({vname}, _step, &_nx)) break; {vname} = _nx; }} }} return _out; }}()"
                );
                Some((lambda, vec_ty))
            }
            Expr::Subscript(s) => {
                let (vc, vt) = self.emit_expr(&s.value)?;
                match vt {
                    NativeType::SliceU8 => {
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!("static_cast<int64_t>(pys_load_elem({vc}.data, {vc}.len, ({ic}), {tv}, {line}, {col}))"),
                            NativeType::I64,
                        ))
                    }
                    NativeType::VecU8 => {
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!("static_cast<int64_t>(pys_load_elem({vc}.data(), {vc}.size(), ({ic}), {tv}, {line}, {col}))"),
                            NativeType::I64,
                        ))
                    }
                    NativeType::VecI64 => {
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!("pys_load_elem({vc}.data(), {vc}.size(), ({ic}), {tv}, {line}, {col})"),
                            NativeType::I64,
                        ))
                    }
                    NativeType::VecF64 => {
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!("pys_load_elem({vc}.data(), {vc}.size(), ({ic}), {tv}, {line}, {col})"),
                            NativeType::F64,
                        ))
                    }
                    NativeType::SliceI64 | NativeType::ListI64 => {
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!(
                                "pys_load_elem({vc}.data, {vc}.len, ({ic}), {tv}, {line}, {col})"
                            ),
                            NativeType::I64,
                        ))
                    }
                    NativeType::SliceF64 | NativeType::ListF64 => {
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!(
                                "pys_load_elem({vc}.data, {vc}.len, ({ic}), {tv}, {line}, {col})"
                            ),
                            NativeType::F64,
                        ))
                    }
                    NativeType::StrView => {
                        if let Expr::Slice(sl) = s.slice.as_ref() {
                            if sl.step.is_some() {
                                return None;
                            }
                            let lo = if let Some(l) = &sl.lower {
                                self.emit_expr(l)?.0
                            } else {
                                "int64_t(0)".to_string()
                            };
                            let hi = if let Some(u) = &sl.upper {
                                self.emit_expr(u)?.0
                            } else {
                                format!("static_cast<int64_t>({vc}.len)")
                            };
                            return Some((
                                format!(
                                    "[&]() -> std::string {{ auto _s = ({vc}); int64_t _n = static_cast<int64_t>(_s.len); int64_t _a = ({lo}); int64_t _b = ({hi}); if (_a < 0) _a += _n; if (_b < 0) _b += _n; if (_a < 0) _a = 0; if (_b > _n) _b = _n; if (_b <= _a || !_s.data) return {{}}; return std::string(_s.data + _a, static_cast<size_t>(_b - _a)); }}()"
                                ),
                                NativeType::OwnedStr,
                            ));
                        }
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!("static_cast<int64_t>(static_cast<unsigned char>(pys_load_elem({vc}.data, {vc}.len, ({ic}), {tv}, {line}, {col})))"),
                            NativeType::I64,
                        ))
                    }
                    NativeType::OwnedStr => {
                        if let Expr::Slice(sl) = s.slice.as_ref() {
                            if sl.step.is_some() {
                                return None;
                            }
                            let lo = if let Some(l) = &sl.lower {
                                self.emit_expr(l)?.0
                            } else {
                                "int64_t(0)".to_string()
                            };
                            let hi = if let Some(u) = &sl.upper {
                                self.emit_expr(u)?.0
                            } else {
                                format!("static_cast<int64_t>({vc}.size())")
                            };
                            return Some((
                                format!(
                                    "[&]() -> std::string {{ const auto& _s = ({vc}); int64_t _n = static_cast<int64_t>(_s.size()); int64_t _a = ({lo}); int64_t _b = ({hi}); if (_a < 0) _a += _n; if (_b < 0) _b += _n; if (_a < 0) _a = 0; if (_b > _n) _b = _n; if (_b <= _a) return {{}}; return _s.substr(static_cast<size_t>(_a), static_cast<size_t>(_b - _a)); }}()"
                                ),
                                NativeType::OwnedStr,
                            ));
                        }
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!("std::string(1, pys_load_elem({vc}.data(), {vc}.size(), ({ic}), {tv}, {line}, {col}))"),
                            NativeType::OwnedStr,
                        ))
                    }
                    NativeType::DictI64I64
                    | NativeType::DictI64F64
                    | NativeType::DictStrI64
                    | NativeType::DictStrF64 => {
                        let (kc, kt) = self.emit_expr(&s.slice)?;
                        let key_expr = match (&vt, &kt) {
                            (
                                NativeType::DictStrI64 | NativeType::DictStrF64,
                                NativeType::StrView,
                            ) => {
                                format!("std::string({kc}.data ? {kc}.data : \"\", {kc}.len)")
                            }
                            (
                                NativeType::DictStrI64 | NativeType::DictStrF64,
                                NativeType::OwnedStr,
                            ) => kc,
                            (
                                NativeType::DictI64I64 | NativeType::DictI64F64,
                                NativeType::I64 | NativeType::Bool,
                            ) => {
                                format!("static_cast<int64_t>({kc})")
                            }
                            _ => return None,
                        };
                        let val_nt = match vt {
                            NativeType::DictI64F64 | NativeType::DictStrF64 => NativeType::F64,
                            _ => NativeType::I64,
                        };
                        let val_ct = c_type_name(&val_nt);
                        Some((
                            format!(
                                "[&]() -> {val_ct} {{ auto _it = ({vc}).find({key_expr}); if (_it == ({vc}).end()) {{ pys_set_trap({tv}, PYS_TRAP_KEY_ERR, {line}, {col}); return {val_ct}{{}}; }} return _it->second; }}()"
                            ),
                            val_nt,
                        ))
                    }
                    NativeType::Struct(shape) => {
                        if let Expr::StringLiteral(sl) = s.slice.as_ref() {
                            let fname = sl.value.to_str();
                            let field = shape.get_field(fname)?;
                            let fnt = pys_to_native_type(&field.ty)?;
                            Some((format!("({vc}->{})", cpp_ident(fname)), fnt))
                        } else {
                            None
                        }
                    }
                    NativeType::StructVal(shape) => {
                        if let Expr::StringLiteral(sl) = s.slice.as_ref() {
                            let fname = sl.value.to_str();
                            let field = shape.get_field(fname)?;
                            let fnt = pys_to_native_type(&field.ty)?;
                            Some((format!("({vc}.{})", cpp_ident(fname)), fnt))
                        } else {
                            None
                        }
                    }
                    NativeType::SliceStruct(shape) => {
                        let (ic, _) = self.emit_expr(&s.slice)?;
                        Some((
                            format!(
                                "pys_load_elem({vc}.data, {vc}.len, ({ic}), {tv}, {line}, {col})"
                            ),
                            NativeType::StructVal(shape),
                        ))
                    }
                    _ => None,
                }
            }
            Expr::Attribute(attr) => {
                if let Expr::Name(mod_n) = attr.value.as_ref() {
                    if mod_n.id.as_str() == "math" {
                        return match attr.attr.as_str() {
                            "pi" => {
                                Some(("double(3.141592653589793)".to_string(), NativeType::F64))
                            }
                            "e" => Some(("double(2.718281828459045)".to_string(), NativeType::F64)),
                            "tau" => {
                                Some(("double(6.283185307179586)".to_string(), NativeType::F64))
                            }
                            _ => None,
                        };
                    }
                }
                if let Some((vc, NativeType::NativeClassPtr(cls_name))) =
                    self.emit_expr(&attr.value)
                {
                    if let Some(layout) = self.native_classes.get(&cls_name) {
                        if let Some(f) = layout
                            .fields
                            .iter()
                            .find(|f| f.name == attr.attr.as_str() && f.is_scalar)
                        {
                            let nt = match f.ty {
                                PysType::Int => NativeType::I64,
                                PysType::Float => NativeType::F64,
                                PysType::Bool => NativeType::Bool,
                                _ => return None,
                            };
                            return Some((format!("({vc}->{})", f.cname), nt));
                        }
                    }
                }
                None
            }
            Expr::Call(c) => {
                if let Expr::Attribute(attr) = c.func.as_ref() {
                    if let Expr::Name(mod_n) = attr.value.as_ref() {
                        if mod_n.id.as_str() == "math" {
                            match (attr.attr.as_str(), c.arguments.args.len()) {
                                ("sqrt", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_sqrt(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::F64,
                                    ));
                                }
                                ("log", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_log(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::F64,
                                    ));
                                }
                                ("log2", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_log2(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::F64,
                                    ));
                                }
                                ("log10", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_log10(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::F64,
                                    ));
                                }
                                ("exp", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_exp(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::F64,
                                    ));
                                }
                                ("sin", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("std::sin(static_cast<double>({x}))"),
                                        NativeType::F64,
                                    ));
                                }
                                ("cos", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("std::cos(static_cast<double>({x}))"),
                                        NativeType::F64,
                                    ));
                                }
                                ("tan", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("std::tan(static_cast<double>({x}))"),
                                        NativeType::F64,
                                    ));
                                }
                                ("fabs", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("std::fabs(static_cast<double>({x}))"),
                                        NativeType::F64,
                                    ));
                                }
                                ("floor", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_floor(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::I64,
                                    ));
                                }
                                ("ceil", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_ceil(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::I64,
                                    ));
                                }
                                ("pow", 2) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    let (y, _) = self.emit_expr(&c.arguments.args[1])?;
                                    return Some((
                                        format!("std::pow(static_cast<double>({x}), static_cast<double>({y}))"),
                                        NativeType::F64,
                                    ));
                                }
                                ("hypot", 2) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    let (y, _) = self.emit_expr(&c.arguments.args[1])?;
                                    return Some((
                                        format!("std::hypot(static_cast<double>({x}), static_cast<double>({y}))"),
                                        NativeType::F64,
                                    ));
                                }
                                ("asin", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_asin(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::F64,
                                    ));
                                }
                                ("acos", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_acos(static_cast<double>({x}), {tv}, {line}, {col})"),
                                        NativeType::F64,
                                    ));
                                }
                                ("atan", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_atan(static_cast<double>({x}))"),
                                        NativeType::F64,
                                    ));
                                }
                                ("atan2", 2) => {
                                    let (y, _) = self.emit_expr(&c.arguments.args[0])?;
                                    let (x, _) = self.emit_expr(&c.arguments.args[1])?;
                                    return Some((
                                        format!("pys_math_atan2(static_cast<double>({y}), static_cast<double>({x}))"),
                                        NativeType::F64,
                                    ));
                                }
                                ("isnan", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_isnan(static_cast<double>({x}))"),
                                        NativeType::Bool,
                                    ));
                                }
                                ("isinf", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_isinf(static_cast<double>({x}))"),
                                        NativeType::Bool,
                                    ));
                                }
                                ("isfinite", 1) => {
                                    let (x, _) = self.emit_expr(&c.arguments.args[0])?;
                                    return Some((
                                        format!("pys_math_isfinite(static_cast<double>({x}))"),
                                        NativeType::Bool,
                                    ));
                                }
                                _ => return None,
                            }
                        }
                    }
                    // Native `str` & `dict[K, V]` methods
                    let (recv_c, recv_t) = self.emit_expr(&attr.value)?;
                    match (&recv_t, attr.attr.as_str()) {
                        (
                            NativeType::StrView | NativeType::OwnedStr,
                            "startswith" | "endswith" | "find" | "count",
                        ) if c.arguments.args.len() == 1 => {
                            let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                            let rs = match recv_t {
                                NativeType::StrView => {
                                    format!("std::string({recv_c}.data ? {recv_c}.data : \"\", {recv_c}.len)")
                                }
                                _ => recv_c,
                            };
                            let needle = match at {
                                NativeType::StrView => {
                                    format!("std::string({ac}.data ? {ac}.data : \"\", {ac}.len)")
                                }
                                NativeType::OwnedStr => ac,
                                _ => return None,
                            };
                            return match attr.attr.as_str() {
                                "startswith" => Some((
                                    format!("[&]() -> bool {{ std::string _rs = ({rs}); std::string _nd = ({needle}); return _rs.size() >= _nd.size() && _rs.compare(0, _nd.size(), _nd) == 0; }}()"),
                                    NativeType::Bool,
                                )),
                                "endswith" => Some((
                                    format!("[&]() -> bool {{ std::string _rs = ({rs}); std::string _nd = ({needle}); return _rs.size() >= _nd.size() && _rs.compare(_rs.size() - _nd.size(), _nd.size(), _nd) == 0; }}()"),
                                    NativeType::Bool,
                                )),
                                "find" => Some((
                                    format!("[&]() -> int64_t {{ std::string _rs = ({rs}); std::string _nd = ({needle}); size_t _p = _rs.find(_nd); return _p == std::string::npos ? int64_t(-1) : static_cast<int64_t>(_p); }}()"),
                                    NativeType::I64,
                                )),
                                "count" => Some((
                                    format!("[&]() -> int64_t {{ std::string _rs = ({rs}); std::string _nd = ({needle}); if (_nd.empty()) return static_cast<int64_t>(_rs.size() + 1); int64_t _cnt = 0; size_t _pos = 0; while ((_pos = _rs.find(_nd, _pos)) != std::string::npos) {{ ++_cnt; _pos += _nd.size(); }} return _cnt; }}()"),
                                    NativeType::I64,
                                )),
                                _ => unreachable!(),
                            };
                        }
                        (
                            NativeType::DictI64I64
                            | NativeType::DictI64F64
                            | NativeType::DictStrI64
                            | NativeType::DictStrF64,
                            "get",
                        ) if c.arguments.args.len() == 2 => {
                            let (kc, kt) = self.emit_expr(&c.arguments.args[0])?;
                            let (dc, _) = self.emit_expr(&c.arguments.args[1])?;
                            let key_expr = match (&recv_t, &kt) {
                                (
                                    NativeType::DictStrI64 | NativeType::DictStrF64,
                                    NativeType::StrView,
                                ) => {
                                    format!("std::string({kc}.data ? {kc}.data : \"\", {kc}.len)")
                                }
                                (
                                    NativeType::DictStrI64 | NativeType::DictStrF64,
                                    NativeType::OwnedStr,
                                ) => kc,
                                (
                                    NativeType::DictI64I64 | NativeType::DictI64F64,
                                    NativeType::I64 | NativeType::Bool,
                                ) => {
                                    format!("static_cast<int64_t>({kc})")
                                }
                                _ => return None,
                            };
                            let val_nt = match recv_t {
                                NativeType::DictI64F64 | NativeType::DictStrF64 => NativeType::F64,
                                _ => NativeType::I64,
                            };
                            let val_ct = c_type_name(&val_nt);
                            return Some((
                                format!("[&]() -> {val_ct} {{ auto _it = ({recv_c}).find({key_expr}); return _it != ({recv_c}).end() ? _it->second : static_cast<{val_ct}>({dc}); }}()"),
                                val_nt,
                            ));
                        }
                        _ => {}
                    }
                    return None;
                }
                let Expr::Name(fn_n) = c.func.as_ref() else {
                    return None;
                };
                // Interface struct constructor call: `Point(x=a, y=b)` or `Point(a, b)`
                if let Some(sh) = self.structs.get(fn_n.id.as_str()).cloned() {
                    if let Some(init_code) = self.emit_struct_literal(&Expr::Call(c.clone()), &sh) {
                        return Some((init_code, NativeType::StructVal(sh)));
                    }
                }
                // Whole-call-graph `static inline` helper call!
                if let Some((ptys, ret_ty)) = self.inlined_helpers.get(fn_n.id.as_str()) {
                    let mut cargs = Vec::new();
                    for (i, a) in c.arguments.args.iter().enumerate() {
                        let (ac, at) = self.emit_expr(a)?;
                        if matches!(ptys.get(i), Some(NativeType::Struct(_)))
                            && matches!(at, NativeType::Struct(_))
                        {
                            cargs.push(format!("(*({ac}))"));
                        } else {
                            cargs.push(ac);
                        }
                    }
                    cargs.push(tv.to_string());
                    let call_ret = match ret_ty {
                        NativeType::Struct(sh) => NativeType::StructVal(sh.clone()),
                        other => other.clone(),
                    };
                    return Some((
                        format!("pys_helper_{}({})", fn_n.id, cargs.join(", ")),
                        call_ret,
                    ));
                }
                match fn_n.id.as_str() {
                    "len" if c.arguments.args.len() == 1 => {
                        let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                        if matches!(
                            at,
                            NativeType::SliceU8
                                | NativeType::SliceI64
                                | NativeType::SliceF64
                                | NativeType::ListI64
                                | NativeType::ListF64
                                | NativeType::StrView
                                | NativeType::SliceStruct(_)
                        ) {
                            Some((format!("static_cast<int64_t>({ac}.len)"), NativeType::I64))
                        } else if matches!(
                            at,
                            NativeType::VecI64
                                | NativeType::VecF64
                                | NativeType::VecU8
                                | NativeType::OwnedStr
                                | NativeType::DictI64I64
                                | NativeType::DictI64F64
                                | NativeType::DictStrI64
                                | NativeType::DictStrF64
                        ) {
                            Some((
                                format!("static_cast<int64_t>({ac}.size())"),
                                NativeType::I64,
                            ))
                        } else {
                            None
                        }
                    }
                    "chr" if c.arguments.args.len() == 1 => {
                        let (ac, _) = self.emit_expr(&c.arguments.args[0])?;
                        Some((
                            format!("[&]() -> std::string {{ int64_t _c = static_cast<int64_t>({ac}); if (_c < 0 || _c > 127) {{ pys_set_trap({tv}, PYS_TRAP_OVERFLOW, {line}, {col}); return {{}}; }} return std::string(1, static_cast<char>(_c)); }}()"),
                            NativeType::OwnedStr,
                        ))
                    }
                    "str" if c.arguments.args.len() == 1 => {
                        let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                        match at {
                            NativeType::I64 => Some((
                                format!("std::to_string(static_cast<int64_t>({ac}))"),
                                NativeType::OwnedStr,
                            )),
                            NativeType::OwnedStr => Some((ac, NativeType::OwnedStr)),
                            NativeType::StrView => Some((
                                format!("std::string({ac}.data ? {ac}.data : \"\", {ac}.len)"),
                                NativeType::OwnedStr,
                            )),
                            _ => None,
                        }
                    }
                    "bytearray" if c.arguments.args.len() == 1 => {
                        let (nc, _) = self.emit_expr(&c.arguments.args[0])?;
                        let lambda = format!(
                            "[&]() -> std::vector<uint8_t> {{ int64_t _n = static_cast<int64_t>({nc}); if ({tv}->status != PYS_OK) return {{}}; if (_n < 0) {{ pys_set_trap({tv}, PYS_TRAP_VALUE_ERR, {line}, {col}); return {{}}; }} if (_n > 1073741824LL) {{ pys_set_trap({tv}, PYS_TRAP_OVERFLOW, {line}, {col}); return {{}}; }} return std::vector<uint8_t>(static_cast<size_t>(_n), 0); }}()"
                        );
                        Some((lambda, NativeType::VecU8))
                    }
                    "bytes" if c.arguments.args.len() == 1 => {
                        let (bc, bt) = self.emit_expr(&c.arguments.args[0])?;
                        match bt {
                            NativeType::VecU8 => Some((bc, NativeType::VecU8)),
                            NativeType::SliceU8 => {
                                let lambda = format!(
                                    "[&]() -> std::vector<uint8_t> {{ auto _bs = ({bc}); if (_bs.data == nullptr || _bs.len == 0) return {{}}; return std::vector<uint8_t>(_bs.data, _bs.data + _bs.len); }}()"
                                );
                                Some((lambda, NativeType::VecU8))
                            }
                            _ => None,
                        }
                    }
                    "abs" if c.arguments.args.len() == 1 => {
                        let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                        if at == NativeType::F64 {
                            Some((format!("std::fabs({ac})"), NativeType::F64))
                        } else {
                            Some((
                                format!(
                                    "pys_abs_i64(static_cast<int64_t>({ac}), {tv}, {line}, {col})"
                                ),
                                NativeType::I64,
                            ))
                        }
                    }
                    "round" if c.arguments.args.len() == 1 => {
                        let (ac, _) = self.emit_expr(&c.arguments.args[0])?;
                        Some((
                            format!(
                                "pys_round_f64(static_cast<double>({ac}), {tv}, {line}, {col})"
                            ),
                            NativeType::I64,
                        ))
                    }
                    "float" if c.arguments.args.len() == 1 => {
                        let (ac, _) = self.emit_expr(&c.arguments.args[0])?;
                        Some((format!("static_cast<double>({ac})"), NativeType::F64))
                    }
                    "int" if c.arguments.args.len() == 1 => {
                        let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                        if at == NativeType::F64 {
                            Some((
                                format!("pys_cast_f64_to_i64(static_cast<double>({ac}), {tv}, {line}, {col})"),
                                NativeType::I64,
                            ))
                        } else {
                            Some((format!("static_cast<int64_t>({ac})"), NativeType::I64))
                        }
                    }
                    "min" if c.arguments.args.len() == 2 => {
                        let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                        let (bc, bt) = self.emit_expr(&c.arguments.args[1])?;
                        if at == NativeType::F64 || bt == NativeType::F64 {
                            Some((
                                format!("pys_min_f64(static_cast<double>({ac}), static_cast<double>({bc}))"),
                                NativeType::F64,
                            ))
                        } else {
                            Some((
                                format!("pys_min_i64(static_cast<int64_t>({ac}), static_cast<int64_t>({bc}))"),
                                NativeType::I64,
                            ))
                        }
                    }
                    "max" if c.arguments.args.len() == 2 => {
                        let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                        let (bc, bt) = self.emit_expr(&c.arguments.args[1])?;
                        if at == NativeType::F64 || bt == NativeType::F64 {
                            Some((
                                format!("pys_max_f64(static_cast<double>({ac}), static_cast<double>({bc}))"),
                                NativeType::F64,
                            ))
                        } else {
                            Some((
                                format!("pys_max_i64(static_cast<int64_t>({ac}), static_cast<int64_t>({bc}))"),
                                NativeType::I64,
                            ))
                        }
                    }
                    "ord" if c.arguments.args.len() == 1 => {
                        let (ac, at) = self.emit_expr(&c.arguments.args[0])?;
                        match at {
                            NativeType::OwnedStr => Some((
                                format!("[&]() -> int64_t {{ auto _s = ({ac}); if (_s.size() != 1) {{ pys_set_trap({tv}, PYS_TRAP_VALUE_ERR, {line}, {col}); return 0; }} return static_cast<int64_t>(static_cast<unsigned char>(_s[0])); }}()"),
                                NativeType::I64,
                            )),
                            NativeType::StrView => Some((
                                format!("[&]() -> int64_t {{ auto _s = ({ac}); if (_s.len != 1 || !_s.data) {{ pys_set_trap({tv}, PYS_TRAP_VALUE_ERR, {line}, {col}); return 0; }} return static_cast<int64_t>(static_cast<unsigned char>(_s.data[0])); }}()"),
                                NativeType::I64,
                            )),
                            _ => Some((format!("static_cast<int64_t>({ac})"), NativeType::I64)),
                        }
                    }
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn emit_struct_literal(&mut self, expr: &Expr, shape: &ObjectShape) -> Option<String> {
        let mut field_vals: HashMap<String, String> = HashMap::new();
        match expr {
            Expr::Dict(d) => {
                for item in &d.items {
                    let key_expr = item.key.as_ref()?;
                    let Expr::StringLiteral(sl) = key_expr else {
                        return None;
                    };
                    let (vc, _) = self.emit_expr(&item.value)?;
                    field_vals.insert(sl.value.to_str().to_string(), vc);
                }
            }
            Expr::Call(c) => {
                let Expr::Name(n) = c.func.as_ref() else {
                    return None;
                };
                if n.id.as_str() != shape.name {
                    return None;
                }
                for (i, arg) in c.arguments.args.iter().enumerate() {
                    let f = shape.fields.get(i)?;
                    let (vc, _) = self.emit_expr(arg)?;
                    field_vals.insert(f.name.clone(), vc);
                }
                for kw in &c.arguments.keywords {
                    let k = kw.arg.as_ref()?;
                    let (vc, _) = self.emit_expr(&kw.value)?;
                    field_vals.insert(k.to_string(), vc);
                }
            }
            _ => return None,
        }
        let mut ordered = Vec::with_capacity(shape.fields.len());
        for f in &shape.fields {
            let v = field_vals.get(&f.name)?;
            let fnt = pys_to_native_type(&f.ty)?;
            ordered.push(format!("static_cast<{}>({v})", c_type_name(&fnt)));
        }
        Some(format!(
            "PysStruct_{}{{{}}}",
            cpp_ident(&shape.name),
            ordered.join(", ")
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_binop_code(
        &self,
        lc: &str,
        lt: &NativeType,
        op: Operator,
        rc: &str,
        rt: &NativeType,
        line: u32,
        col: u32,
    ) -> Option<(String, NativeType)> {
        let tv = self.trap_var;
        if op == Operator::Add
            && matches!(lt, NativeType::OwnedStr | NativeType::StrView)
            && matches!(rt, NativeType::OwnedStr | NativeType::StrView)
        {
            let l = match lt {
                NativeType::StrView => {
                    format!("std::string({lc}.data ? {lc}.data : \"\", {lc}.len)")
                }
                _ => lc.to_string(),
            };
            let r = match rt {
                NativeType::StrView => {
                    format!("std::string({rc}.data ? {rc}.data : \"\", {rc}.len)")
                }
                _ => rc.to_string(),
            };
            return Some((format!("(({l}) + ({r}))"), NativeType::OwnedStr));
        }
        let is_float = *lt == NativeType::F64 || *rt == NativeType::F64 || op == Operator::Div;
        if is_float {
            let l = format!("static_cast<double>({lc})");
            let r = format!("static_cast<double>({rc})");
            let code = match op {
                Operator::Add => format!("({l} + {r})"),
                Operator::Sub => format!("({l} - {r})"),
                Operator::Mult => format!("({l} * {r})"),
                Operator::Div => format!("pys_div_f64({l}, {r}, {tv}, {line}, {col})"),
                Operator::FloorDiv => {
                    format!("std::floor(pys_div_f64({l}, {r}, {tv}, {line}, {col}))")
                }
                Operator::Mod => format!("pys_pymod_f64({l}, {r}, {tv}, {line}, {col})"),
                Operator::Pow => format!("std::pow({l}, {r})"),
                _ => return None,
            };
            Some((code, NativeType::F64))
        } else {
            let code = match op {
                Operator::Add => format!("pys_add_i64({lc}, {rc}, {tv}, {line}, {col})"),
                Operator::Sub => format!("pys_sub_i64({lc}, {rc}, {tv}, {line}, {col})"),
                Operator::Mult => format!("pys_mul_i64({lc}, {rc}, {tv}, {line}, {col})"),
                Operator::FloorDiv => {
                    format!("pys_floordiv_i64({lc}, {rc}, {tv}, {line}, {col})")
                }
                Operator::Mod => format!("pys_pymod_i64({lc}, {rc}, {tv}, {line}, {col})"),
                Operator::LShift => format!("pys_shl_i64({lc}, {rc}, {tv}, {line}, {col})"),
                Operator::RShift => format!("pys_shr_i64({lc}, {rc}, {tv}, {line}, {col})"),
                Operator::Pow => format!("pys_pow_i64({lc}, {rc}, {tv}, {line}, {col})"),
                Operator::BitAnd => format!("(({lc}) & ({rc}))"),
                Operator::BitOr => format!("(({lc}) | ({rc}))"),
                Operator::BitXor => format!("(({lc}) ^ ({rc}))"),
                _ => return None,
            };
            Some((code, NativeType::I64))
        }
    }
}

pub(crate) fn emit_cpython_fastcall_shim(
    c_symbol: &str,
    params: &[NativeParam],
    ret_ty: &NativeType,
) -> String {
    let mod_name = format!("pys_ext_{c_symbol}");
    let has_buf = params.iter().any(|p| {
        matches!(
            p.ty,
            NativeType::SliceU8 | NativeType::SliceI64 | NativeType::SliceF64
        )
    });
    let has_owned = matches!(
        ret_ty,
        NativeType::VecI64 | NativeType::VecF64 | NativeType::VecU8 | NativeType::OwnedStr
    );
    let mut ref_classes: BTreeSet<String> = BTreeSet::new();
    for p in params {
        if let NativeType::NativeClassPtr(ref cname) = p.ty {
            ref_classes.insert(cname.clone());
        }
    }
    let args_param = if params.is_empty() {
        "PyObject* const* /*args*/"
    } else {
        "PyObject* const* args"
    };
    let mut s = String::new();
    s.push_str("\n#ifdef SABIK_HAS_PYTHON_H\n");
    for cname in &ref_classes {
        let cid = cpp_ident(cname);
        s.push_str(&format!(
            "static PyTypeObject* _sabik_cls_type_{cid} = nullptr;\n"
        ));
    }
    if has_owned {
        let (owned_ty, free_fn) = match ret_ty {
            NativeType::VecI64 => ("PysOwnedI64", "pys_free_i64"),
            NativeType::VecF64 => ("PysOwnedF64", "pys_free_f64"),
            NativeType::VecU8 | NativeType::OwnedStr => ("PysOwnedU8", "pys_free_u8"),
            _ => unreachable!(),
        };
        s.push_str(&format!(
            r#"
struct _SabikOwnedGuard_{c_symbol} {{
    {owned_ty} val{{nullptr, 0}};
    ~_SabikOwnedGuard_{c_symbol}() {{ if (val.data != nullptr) {free_fn}(val.data); }}
}};
"#
        ));
    }
    if has_buf {
        s.push_str(&format!(
            r#"
struct _SabikBufGuard_{c_symbol} {{
    Py_buffer buf{{}};
    bool active = false;
    ~_SabikBufGuard_{c_symbol}() {{ if (active) PyBuffer_Release(&buf); }}
}};

static inline bool _sabik_fmt_ok_{c_symbol}(const char* fmt, int kind) {{
    if (kind == 2) {{
        if (fmt == nullptr) return true;
        while (*fmt == '@' || *fmt == '=' || *fmt == '<' || *fmt == '>' || *fmt == '!') ++fmt;
        return (fmt[0] == 'B' || fmt[0] == 'b' || fmt[0] == 'c') && fmt[1] == '\0';
    }}
    if (fmt == nullptr) return false;
    while (*fmt == '@' || *fmt == '=' || *fmt == '<' || *fmt == '>' || *fmt == '!') ++fmt;
    if (kind == 1) return fmt[0] == 'd' && fmt[1] == '\0';
    return (fmt[0] == 'q' || fmt[0] == 'l') && fmt[1] == '\0';
}}
"#
        ));
    }
    s.push_str(&format!(
        r#"
static PyObject* _sabik_fc_{c_symbol}(PyObject* /*self*/, {args_param}, Py_ssize_t nargs) {{
    if (nargs != {}) {{
        Py_RETURN_NOTIMPLEMENTED;
    }}
"#,
        params.len()
    ));
    let mut call_args = Vec::with_capacity(params.len() + 1);
    for (i, p) in params.iter().enumerate() {
        match p.ty {
            NativeType::I64 => {
                s.push_str(&format!(
                    "    if (!PyLong_CheckExact(args[{i}]) && !PyBool_Check(args[{i}])) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    int _ovf_{i} = 0;\n    long long _a_{i} = PyLong_AsLongLongAndOverflow(args[{i}], &_ovf_{i});\n    if (_ovf_{i} != 0 || PyErr_Occurred()) {{ PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }}\n"
                ));
                call_args.push(format!("static_cast<int64_t>(_a_{i})"));
            }
            NativeType::F64 => {
                s.push_str(&format!(
                    "    if (!PyFloat_CheckExact(args[{i}]) && !PyLong_CheckExact(args[{i}])) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    double _a_{i} = PyFloat_AsDouble(args[{i}]);\n    if (PyErr_Occurred()) {{ PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }}\n"
                ));
                call_args.push(format!("_a_{i}"));
            }
            NativeType::Bool => {
                s.push_str(&format!(
                    "    if (!PyBool_Check(args[{i}])) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    bool _a_{i} = (args[{i}] == Py_True);\n"
                ));
                call_args.push(format!("_a_{i}"));
            }
            NativeType::StrView => {
                s.push_str(&format!(
                    "    if (!PyUnicode_CheckExact(args[{i}]) || !PyUnicode_IS_ASCII(args[{i}])) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    Py_ssize_t _sl_len_{i} = 0;\n    const char* _sl_ptr_{i} = PyUnicode_AsUTF8AndSize(args[{i}], &_sl_len_{i});\n    if (!_sl_ptr_{i}) {{ PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }}\n    PysStrView _sv_{i}{{_sl_ptr_{i}, static_cast<size_t>(_sl_len_{i})}};\n"
                ));
                call_args.push(format!("_sv_{i}"));
            }
            NativeType::DictI64I64
            | NativeType::DictI64F64
            | NativeType::DictStrI64
            | NativeType::DictStrF64 => {
                let d_ct = c_type_name(&p.ty);
                let k_str = matches!(p.ty, NativeType::DictStrI64 | NativeType::DictStrF64);
                let v_f64 = matches!(p.ty, NativeType::DictI64F64 | NativeType::DictStrF64);
                s.push_str(&format!(
                    "    if (!PyDict_CheckExact(args[{i}])) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    {d_ct} _dc_{i};\n    _dc_{i}.reserve(static_cast<size_t>(PyDict_GET_SIZE(args[{i}])));\n    {{\n        PyObject* _dk = nullptr; PyObject* _dv = nullptr; Py_ssize_t _dpos = 0;\n        while (PyDict_Next(args[{i}], &_dpos, &_dk, &_dv)) {{\n"
                ));
                if k_str {
                    s.push_str("            if (!PyUnicode_CheckExact(_dk) || !PyUnicode_IS_ASCII(_dk)) { Py_RETURN_NOTIMPLEMENTED; }\n            Py_ssize_t _dkl = 0;\n            const char* _dkp = PyUnicode_AsUTF8AndSize(_dk, &_dkl);\n            if (!_dkp) { PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }\n            std::string _kv(_dkp, static_cast<size_t>(_dkl));\n");
                } else {
                    s.push_str("            if (!PyLong_CheckExact(_dk) && !PyBool_Check(_dk)) { Py_RETURN_NOTIMPLEMENTED; }\n            int _dkovf = 0;\n            long long _kv = PyLong_AsLongLongAndOverflow(_dk, &_dkovf);\n            if (_dkovf != 0 || PyErr_Occurred()) { PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }\n");
                }
                if v_f64 {
                    s.push_str("            if (!PyFloat_CheckExact(_dv) && !PyLong_CheckExact(_dv)) { Py_RETURN_NOTIMPLEMENTED; }\n            double _vv = PyFloat_AsDouble(_dv);\n            if (PyErr_Occurred()) { PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }\n");
                } else {
                    s.push_str("            if (!PyLong_CheckExact(_dv) && !PyBool_Check(_dv)) { Py_RETURN_NOTIMPLEMENTED; }\n            int _dvovf = 0;\n            long long _vv = PyLong_AsLongLongAndOverflow(_dv, &_dvovf);\n            if (_dvovf != 0 || PyErr_Occurred()) { PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }\n");
                }
                let k_push = if k_str {
                    "std::move(_kv)"
                } else {
                    "static_cast<int64_t>(_kv)"
                };
                let v_push = if v_f64 {
                    "_vv"
                } else {
                    "static_cast<int64_t>(_vv)"
                };
                s.push_str(&format!(
                    "            _dc_{i}.emplace({k_push}, {v_push});\n        }}\n    }}\n"
                ));
                call_args.push(format!("_dc_{i}"));
            }
            NativeType::SliceU8 | NativeType::SliceI64 | NativeType::SliceF64 => {
                let (kind_id, item_sz, slice_ty, elem_ty, kind_label) = match p.ty {
                    NativeType::SliceU8 => (2, 1, "PysSliceU8", "uint8_t", "byte (itemsize=1)"),
                    NativeType::SliceF64 => (1, 8, "PysSliceF64", "double", "float (itemsize=8)"),
                    _ => (
                        0,
                        8,
                        "PysSliceI64",
                        "int64_t",
                        "signed integer (itemsize=8)",
                    ),
                };
                let flags = if p.mutates {
                    "PyBUF_WRITABLE | PyBUF_FORMAT | PyBUF_STRIDES"
                } else {
                    "PyBUF_FORMAT | PyBUF_STRIDES"
                };
                let mutate_err = if p.mutates {
                    format!(
                        "        if (PyObject_CheckBuffer(args[{i}])) {{ PyErr_Clear(); PyErr_SetString(PyExc_TypeError, \"Cannot pass read-only buffer to a mutating native function\"); return nullptr; }}\n"
                    )
                } else {
                    String::new()
                };
                s.push_str(&format!(
                    "    _SabikBufGuard_{c_symbol} _bg_{i};\n    if (PyObject_GetBuffer(args[{i}], &_bg_{i}.buf, {flags}) != 0) {{\n{mutate_err}        PyErr_Clear();\n        Py_RETURN_NOTIMPLEMENTED;\n    }}\n    _bg_{i}.active = true;\n    if (_bg_{i}.buf.ndim != 1) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    if (_bg_{i}.buf.itemsize != {item_sz} || !_sabik_fmt_ok_{c_symbol}(_bg_{i}.buf.format, {kind_id})) {{\n        PyErr_Format(PyExc_TypeError, \"Expected {kind_label} buffer, got format=%s itemsize=%zd\", _bg_{i}.buf.format ? _bg_{i}.buf.format : \"B\", _bg_{i}.buf.itemsize);\n        return nullptr;\n    }}\n    if (!PyBuffer_IsContiguous(&_bg_{i}.buf, 'C')) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    {slice_ty} _sl_{i}{{reinterpret_cast<{elem_ty}*>(_bg_{i}.buf.buf), static_cast<size_t>(_bg_{i}.buf.len / {item_sz})}};\n"
                ));
                call_args.push(format!("_sl_{i}"));
            }
            NativeType::ListI64 | NativeType::ListF64 => {
                let is_f64 = p.ty == NativeType::ListF64;
                let (slice_ty, elem_ty) = if is_f64 {
                    ("PysSliceF64", "double")
                } else {
                    ("PysSliceI64", "int64_t")
                };
                s.push_str(&format!(
                    "    if (!PyList_CheckExact(args[{i}])) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    Py_ssize_t _ln_{i} = PyList_GET_SIZE(args[{i}]);\n    std::vector<{elem_ty}> _lv_{i}(static_cast<size_t>(_ln_{i}));\n    for (Py_ssize_t _li_{i} = 0; _li_{i} < _ln_{i}; ++_li_{i}) {{\n        PyObject* _it_{i} = PyList_GET_ITEM(args[{i}], _li_{i});\n"
                ));
                if is_f64 {
                    s.push_str(&format!(
                        "        if (!PyFloat_CheckExact(_it_{i}) && !PyLong_CheckExact(_it_{i})) {{ Py_RETURN_NOTIMPLEMENTED; }}\n        double _dv_{i} = PyFloat_AsDouble(_it_{i});\n        if (PyErr_Occurred()) {{ PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }}\n        _lv_{i}[static_cast<size_t>(_li_{i})] = _dv_{i};\n    }}\n"
                    ));
                } else {
                    s.push_str(&format!(
                        "        if (!PyLong_CheckExact(_it_{i}) && !PyBool_Check(_it_{i})) {{ Py_RETURN_NOTIMPLEMENTED; }}\n        int _lovf_{i} = 0;\n        long long _iv_{i} = PyLong_AsLongLongAndOverflow(_it_{i}, &_lovf_{i});\n        if (_lovf_{i} != 0 || PyErr_Occurred()) {{ PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }}\n        _lv_{i}[static_cast<size_t>(_li_{i})] = static_cast<int64_t>(_iv_{i});\n    }}\n"
                    ));
                }
                s.push_str(&format!(
                    "    {slice_ty} _sl_{i}{{_lv_{i}.empty() ? nullptr : _lv_{i}.data(), _lv_{i}.size()}};\n"
                ));
                call_args.push(format!("_sl_{i}"));
            }
            NativeType::Struct(ref sh) | NativeType::StructVal(ref sh) => {
                let is_ptr = matches!(p.ty, NativeType::Struct(_));
                s.push_str(&format!(
                    "    if (!PyDict_CheckExact(args[{i}])) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    PysStruct_{sn} _st_{i}{{}};\n",
                    sn = cpp_ident(&sh.name)
                ));
                for (fi, f) in sh.fields.iter().enumerate() {
                    let k_lit = cpp_string_literal(&f.name);
                    let fn_id = cpp_ident(&f.name);
                    s.push_str(&format!(
                        "    PyObject* _f_{i}_{fi} = PyDict_GetItemString(args[{i}], {k_lit});\n    if (_f_{i}_{fi} == nullptr) {{ Py_RETURN_NOTIMPLEMENTED; }}\n"
                    ));
                    match f.ty {
                        PysType::Int => {
                            s.push_str(&format!(
                                "    if (!PyLong_CheckExact(_f_{i}_{fi}) && !PyBool_Check(_f_{i}_{fi})) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    int _ovf_{i}_{fi} = 0;\n    long long _fv_{i}_{fi} = PyLong_AsLongLongAndOverflow(_f_{i}_{fi}, &_ovf_{i}_{fi});\n    if (_ovf_{i}_{fi} != 0 || PyErr_Occurred()) {{ PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }}\n    _st_{i}.{fn_id} = static_cast<int64_t>(_fv_{i}_{fi});\n"
                            ));
                        }
                        PysType::Float => {
                            s.push_str(&format!(
                                "    if (!PyFloat_CheckExact(_f_{i}_{fi}) && !PyLong_CheckExact(_f_{i}_{fi})) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    double _fv_{i}_{fi} = PyFloat_AsDouble(_f_{i}_{fi});\n    if (PyErr_Occurred()) {{ PyErr_Clear(); Py_RETURN_NOTIMPLEMENTED; }}\n    _st_{i}.{fn_id} = _fv_{i}_{fi};\n"
                            ));
                        }
                        PysType::Bool => {
                            s.push_str(&format!(
                                "    if (!PyBool_Check(_f_{i}_{fi})) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    _st_{i}.{fn_id} = (_f_{i}_{fi} == Py_True);\n"
                            ));
                        }
                        _ => unreachable!(),
                    }
                }
                if is_ptr {
                    call_args.push(format!("&_st_{i}"));
                } else {
                    call_args.push(format!("_st_{i}"));
                }
            }
            NativeType::NativeClassPtr(ref cname) => {
                let cid = cpp_ident(cname);
                s.push_str(&format!(
                    "    if (_sabik_cls_type_{cid} == nullptr || Py_TYPE(args[{i}]) != _sabik_cls_type_{cid}) {{ Py_RETURN_NOTIMPLEMENTED; }}\n    auto* _cls_{i} = reinterpret_cast<SabikObj_{cid}*>(args[{i}]);\n"
                ));
                call_args.push(format!("_cls_{i}"));
            }
            _ => unreachable!(),
        }
    }
    call_args.push("&_trap".to_string());
    s.push_str("    PysTrapInfo _trap{0, 0, 0};\n");
    if *ret_ty == NativeType::Void {
        s.push_str(&format!("    {c_symbol}({});\n", call_args.join(", ")));
    } else if has_owned {
        s.push_str(&format!(
            "    _SabikOwnedGuard_{c_symbol} _og;\n    _og.val = {c_symbol}({});\n    auto _res = _og.val;\n",
            call_args.join(", ")
        ));
    } else {
        s.push_str(&format!(
            "    auto _res = {c_symbol}({});\n",
            call_args.join(", ")
        ));
    }
    s.push_str(
        r#"    if (_trap.status == 1) { Py_RETURN_NOTIMPLEMENTED; }
    if (_trap.status == 2) { PyErr_SetString(PyExc_ZeroDivisionError, "division by zero"); return nullptr; }
    if (_trap.status == 3) { PyErr_SetString(PyExc_IndexError, "index out of range"); return nullptr; }
    if (_trap.status == 4) { PyErr_SetString(PyExc_ValueError, "invalid value"); return nullptr; }
    if (_trap.status == 5) { PyErr_SetString(PyExc_KeyError, "key not found"); return nullptr; }
"#,
    );
    for (i, p) in params.iter().enumerate() {
        if p.mutates && matches!(p.ty, NativeType::ListI64 | NativeType::ListF64) {
            let is_f64 = p.ty == NativeType::ListF64;
            let make_obj = if is_f64 {
                format!("PyFloat_FromDouble(_lv_{i}[static_cast<size_t>(_wb_{i})])")
            } else {
                format!("PyLong_FromLongLong(static_cast<long long>(_lv_{i}[static_cast<size_t>(_wb_{i})]))")
            };
            s.push_str(&format!(
                "    if (PyList_GET_SIZE(args[{i}]) != _ln_{i}) {{ PyErr_SetString(PyExc_RuntimeError, \"list mutated concurrently during native call\"); return nullptr; }}\n    for (Py_ssize_t _wb_{i} = 0; _wb_{i} < _ln_{i}; ++_wb_{i}) {{\n        PyObject* _nv_{i} = {make_obj};\n        if (_nv_{i} == nullptr) return nullptr;\n        if (PyList_SetItem(args[{i}], _wb_{i}, _nv_{i}) < 0) return nullptr;\n    }}\n"
            ));
        }
    }
    match ret_ty {
        NativeType::I64 => {
            s.push_str("    return PyLong_FromLongLong(static_cast<long long>(_res));\n");
        }
        NativeType::F64 => s.push_str("    return PyFloat_FromDouble(_res);\n"),
        NativeType::Bool => s.push_str("    return PyBool_FromLong(_res ? 1 : 0);\n"),
        NativeType::Void => s.push_str("    Py_RETURN_NONE;\n"),
        NativeType::VecU8 => {
            s.push_str("    if (_res.len == 0 || _res.data == nullptr) return PyBytes_FromStringAndSize(\"\", 0);\n");
            s.push_str("    return PyBytes_FromStringAndSize(reinterpret_cast<const char*>(_res.data), static_cast<Py_ssize_t>(_res.len));\n");
        }
        NativeType::OwnedStr => {
            s.push_str("    if (_res.len == 0 || _res.data == nullptr) return PyUnicode_FromStringAndSize(\"\", 0);\n");
            s.push_str("    return PyUnicode_FromStringAndSize(reinterpret_cast<const char*>(_res.data), static_cast<Py_ssize_t>(_res.len));\n");
        }
        NativeType::DictI64I64
        | NativeType::DictI64F64
        | NativeType::DictStrI64
        | NativeType::DictStrF64 => {
            let k_str = matches!(ret_ty, NativeType::DictStrI64 | NativeType::DictStrF64);
            let v_f64 = matches!(ret_ty, NativeType::DictI64F64 | NativeType::DictStrF64);
            let mk_k = if k_str {
                "PyUnicode_FromStringAndSize(_kv.first.data(), static_cast<Py_ssize_t>(_kv.first.size()))"
            } else {
                "PyLong_FromLongLong(static_cast<long long>(_kv.first))"
            };
            let mk_v = if v_f64 {
                "PyFloat_FromDouble(_kv.second)"
            } else {
                "PyLong_FromLongLong(static_cast<long long>(_kv.second))"
            };
            s.push_str(&format!(
                "    PyObject* _od = PyDict_New();\n    if (!_od) return nullptr;\n    for (const auto& _kv : _res) {{\n        PyObject* _ko = {mk_k};\n        if (!_ko) {{ Py_DECREF(_od); return nullptr; }}\n        PyObject* _vo = {mk_v};\n        if (!_vo) {{ Py_DECREF(_ko); Py_DECREF(_od); return nullptr; }}\n        if (PyDict_SetItem(_od, _ko, _vo) < 0) {{ Py_DECREF(_ko); Py_DECREF(_vo); Py_DECREF(_od); return nullptr; }}\n        Py_DECREF(_ko); Py_DECREF(_vo);\n    }}\n    return _od;\n"
            ));
        }
        NativeType::VecI64 => {
            s.push_str("    PyObject* _ol = PyList_New(static_cast<Py_ssize_t>(_res.len));\n    if (_ol == nullptr) return nullptr;\n    for (size_t _oi = 0; _oi < _res.len; ++_oi) {\n        PyObject* _ov = PyLong_FromLongLong(static_cast<long long>(_res.data[_oi]));\n        if (_ov == nullptr) { Py_DECREF(_ol); return nullptr; }\n        PyList_SET_ITEM(_ol, static_cast<Py_ssize_t>(_oi), _ov);\n    }\n    return _ol;\n");
        }
        NativeType::VecF64 => {
            s.push_str("    PyObject* _ol = PyList_New(static_cast<Py_ssize_t>(_res.len));\n    if (_ol == nullptr) return nullptr;\n    for (size_t _oi = 0; _oi < _res.len; ++_oi) {\n        PyObject* _ov = PyFloat_FromDouble(_res.data[_oi]);\n        if (_ov == nullptr) { Py_DECREF(_ol); return nullptr; }\n        PyList_SET_ITEM(_ol, static_cast<Py_ssize_t>(_oi), _ov);\n    }\n    return _ol;\n");
        }
        NativeType::Tuple(elems) => {
            s.push_str(&format!(
                "    PyObject* _tup = PyTuple_New({});\n    if (_tup == nullptr) return nullptr;\n",
                elems.len()
            ));
            for (fi, e) in elems.iter().enumerate() {
                let expr = match e {
                    NativeType::I64 => {
                        format!("PyLong_FromLongLong(static_cast<long long>(_res.f{fi}))")
                    }
                    NativeType::F64 => format!("PyFloat_FromDouble(_res.f{fi})"),
                    NativeType::Bool => format!("PyBool_FromLong(_res.f{fi} ? 1 : 0)"),
                    _ => unreachable!(),
                };
                s.push_str(&format!(
                    "    PyObject* _tv_{fi} = {expr};\n    if (_tv_{fi} == nullptr) {{ Py_DECREF(_tup); return nullptr; }}\n    PyTuple_SET_ITEM(_tup, {fi}, _tv_{fi});\n"
                ));
            }
            s.push_str("    return _tup;\n");
        }
        NativeType::Struct(sh) | NativeType::StructVal(sh) => {
            if sh.fields.is_empty() {
                s.push_str("    (void)_res;\n");
            }
            s.push_str(
                "    PyObject* _d = PyDict_New();\n    if (_d == nullptr) return nullptr;\n",
            );
            for (fi, f) in sh.fields.iter().enumerate() {
                let k_lit = cpp_string_literal(&f.name);
                let fn_id = cpp_ident(&f.name);
                let expr = match f.ty {
                    PysType::Int => {
                        format!("PyLong_FromLongLong(static_cast<long long>(_res.{fn_id}))")
                    }
                    PysType::Float => format!("PyFloat_FromDouble(_res.{fn_id})"),
                    PysType::Bool => format!("PyBool_FromLong(_res.{fn_id} ? 1 : 0)"),
                    _ => unreachable!(),
                };
                s.push_str(&format!(
                    "    PyObject* _rv_{fi} = {expr};\n    if (_rv_{fi} == nullptr || PyDict_SetItemString(_d, {k_lit}, _rv_{fi}) < 0) {{ Py_XDECREF(_rv_{fi}); Py_DECREF(_d); return nullptr; }}\n    Py_DECREF(_rv_{fi});\n"
                ));
            }
            s.push_str("    return _d;\n");
        }
        _ => unreachable!(),
    }
    s.push_str("}\n");
    if !ref_classes.is_empty() {
        s.push_str(&format!(
            "\nstatic PyObject* _sabik_bind_types_{c_symbol}(PyObject* /*self*/, PyObject* globals_dict) {{\n    if (!PyDict_Check(globals_dict)) Py_RETURN_NONE;\n"
        ));
        for cname in &ref_classes {
            let cid = cpp_ident(cname);
            let key_lit = cpp_string_literal(&format!("_PYS_NATIVE_CLS_{cname}"));
            s.push_str(&format!(
                "    {{\n        PyObject* _to = PyDict_GetItemString(globals_dict, {key_lit});\n        if (_to != nullptr && PyType_Check(_to)) {{\n            auto* _tp = reinterpret_cast<PyTypeObject*>(_to);\n            if (_tp->tp_basicsize == static_cast<Py_ssize_t>(sizeof(SabikObj_{cid})) && _tp->tp_dictoffset == 0 && (_tp->tp_members != nullptr || (_tp->tp_base != nullptr && _tp->tp_base->tp_members != nullptr))) {{\n                _sabik_cls_type_{cid} = _tp;\n            }}\n        }}\n    }}\n"
            ));
        }
        s.push_str("    Py_RETURN_NONE;\n}\n");
    }
    let bind_method_line = if !ref_classes.is_empty() {
        format!(
            "    {{\"bind_types\", _sabik_bind_types_{c_symbol}, METH_O, \"Bind exact PyTypeObject* pointers\"}},\n"
        )
    } else {
        String::new()
    };
    s.push_str(&format!(
        r#"
static PyMethodDef _sabik_methods_{c_symbol}[] = {{
    {{"call", reinterpret_cast<PyCFunction>(reinterpret_cast<void(*)()>(_sabik_fc_{c_symbol})), METH_FASTCALL, "Sabik fast native call"}},
{bind_method_line}    {{nullptr, nullptr, 0, nullptr}}
}};

static struct PyModuleDef _sabik_mod_{c_symbol} = {{
    PyModuleDef_HEAD_INIT,
    "{mod_name}",
    nullptr,
    -1,
    _sabik_methods_{c_symbol},
    nullptr,
    nullptr,
    nullptr,
    nullptr
}};

PyMODINIT_FUNC PyInit_{mod_name}(void) {{
    return PyModule_Create(&_sabik_mod_{c_symbol});
}}
#endif
"#
    ));
    s
}
