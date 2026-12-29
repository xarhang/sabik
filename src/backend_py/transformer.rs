use crate::frontend::types::{ObjectShape, PysType};
use crate::ir::hir::{CallTrust, HirModule};
use crate::source_map::SourceMap;

#[derive(Debug, Clone)]
pub struct TransformedPython {
    pub python_source: String,
    pub header_line_count: usize,
    pub source_map: SourceMap,
}

fn is_python_keyword(s: &str) -> bool {
    matches!(
        s,
        "False"
            | "None"
            | "True"
            | "and"
            | "as"
            | "assert"
            | "async"
            | "await"
            | "break"
            | "class"
            | "continue"
            | "def"
            | "del"
            | "elif"
            | "else"
            | "except"
            | "finally"
            | "for"
            | "from"
            | "global"
            | "if"
            | "import"
            | "in"
            | "is"
            | "lambda"
            | "nonlocal"
            | "not"
            | "or"
            | "pass"
            | "raise"
            | "return"
            | "try"
            | "while"
            | "with"
            | "yield"
    )
}

fn type_to_aot_schema_descriptor(ty: &PysType) -> String {
    match ty {
        PysType::Int => "\"int\"".to_string(),
        PysType::Float => "\"float\"".to_string(),
        PysType::Bool => "\"bool\"".to_string(),
        PysType::Str => "\"str\"".to_string(),
        PysType::Bytes => "\"bytes\"".to_string(),
        PysType::NoneType => "\"none\"".to_string(),
        PysType::I64Array => "\"i64_array\"".to_string(),
        PysType::F64Array => "\"f64_array\"".to_string(),
        PysType::List(inner) => format!("(\"list\", {})", type_to_aot_schema_descriptor(inner)),
        PysType::Dict(k, v) => format!(
            "(\"dict\", {}, {})",
            type_to_aot_schema_descriptor(k),
            type_to_aot_schema_descriptor(v)
        ),
        PysType::Union(ts) => {
            let parts: Vec<String> = ts.iter().map(type_to_aot_schema_descriptor).collect();
            format!("(\"union\", ({},))", parts.join(", "))
        }
        PysType::Literal(vals) => {
            let parts: Vec<String> = vals.iter().map(|v| v.python_repr()).collect();
            format!("(\"literal\", ({},))", parts.join(", "))
        }
        PysType::Object(shape) => format!("(\"obj\", \"{}\")", shape.name),
        PysType::NewType(_, base) => type_to_aot_schema_descriptor(base),
        _ => "\"any\"".to_string(),
    }
}

fn is_safe_python_class_field(s: &str) -> bool {
    if s.is_empty() || is_python_keyword(s) {
        return false;
    }
    let bytes = s.as_bytes();
    if !(bytes[0].is_ascii_alphabetic() || bytes[0] == b'_') {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

fn emit_typed_dict_def(shape: &ObjectShape) -> String {
    let has_unsafe = shape
        .fields
        .iter()
        .any(|f| !is_safe_python_class_field(&f.name));
    if has_unsafe || shape.fields.is_empty() {
        let items: Vec<String> = shape
            .fields
            .iter()
            .map(|f| format!("{:?}: {}", f.name, f.ty.canonical_python_annotation()))
            .collect();
        format!(
            "{} = TypedDict({:?}, {{{}}}, total=False)\n",
            shape.name,
            shape.name,
            items.join(", ")
        )
    } else {
        let mut s = format!("class {}(TypedDict, total=False):\n", shape.name);
        for f in &shape.fields {
            s.push_str(&format!(
                "    {}: {}\n",
                f.name,
                f.ty.canonical_python_annotation()
            ));
        }
        s
    }
}

fn emit_fast_validator(idx: usize, shape: &ObjectShape) -> String {
    let mut s = format!("def _pys_val_{idx}(val):\n");
    s.push_str("    if type(val) is not dict:\n");
    let msg_prefix = format!(
        "E009 RuntimeValidationError: {}: expected {} dict, got ",
        shape.name, shape.name
    );
    s.push_str(&format!(
        "        raise TypeError({msg_prefix:?} + type(val).__name__)\n"
    ));
    s.push_str("    _g = val.get\n");
    s.push_str("    _m = _PYS_MISSING\n");
    for f in &shape.fields {
        let req = !f.has_default && !f.ty.is_optional();
        s.push_str(&format!("    _v = _g({:?}, _m)\n", f.name));
        if req {
            let missing_msg = format!(
                "E009 RuntimeValidationError: {}.{}: missing required field for {}",
                shape.name, f.name, shape.name
            );
            s.push_str("    if _v is _m:\n");
            s.push_str(&format!("        raise TypeError({missing_msg:?})\n"));
            emit_field_check(&mut s, &shape.name, &f.name, &f.ty, "    ");
        } else {
            s.push_str("    if _v is not _m:\n");
            emit_field_check(&mut s, &shape.name, &f.name, &f.ty, "        ");
        }
    }
    s.push_str("    return val\n");
    s
}

fn emit_field_check(out: &mut String, sname: &str, fname: &str, ty: &PysType, indent: &str) {
    match ty {
        PysType::Int => {
            let prefix =
                format!("E009 RuntimeValidationError: {sname}.{fname}: expected int, got ");
            out.push_str(&format!("{indent}if type(_v) is not int:\n"));
            out.push_str(&format!(
                "{indent}    raise TypeError({prefix:?} + type(_v).__name__)\n"
            ));
        }
        PysType::Str => {
            let prefix =
                format!("E009 RuntimeValidationError: {sname}.{fname}: expected str, got ");
            out.push_str(&format!("{indent}if type(_v) is not str:\n"));
            out.push_str(&format!(
                "{indent}    raise TypeError({prefix:?} + type(_v).__name__)\n"
            ));
        }
        PysType::Bool => {
            let prefix =
                format!("E009 RuntimeValidationError: {sname}.{fname}: expected bool, got ");
            out.push_str(&format!("{indent}if type(_v) is not bool:\n"));
            out.push_str(&format!(
                "{indent}    raise TypeError({prefix:?} + type(_v).__name__)\n"
            ));
        }
        PysType::Bytes => {
            let prefix =
                format!("E009 RuntimeValidationError: {sname}.{fname}: expected bytes, got ");
            out.push_str(&format!("{indent}if type(_v) is not bytes:\n"));
            out.push_str(&format!(
                "{indent}    raise TypeError({prefix:?} + type(_v).__name__)\n"
            ));
        }
        PysType::NoneType => {
            let prefix =
                format!("E009 RuntimeValidationError: {sname}.{fname}: expected None, got ");
            out.push_str(&format!("{indent}if _v is not None:\n"));
            out.push_str(&format!(
                "{indent}    raise TypeError({prefix:?} + type(_v).__name__)\n"
            ));
        }
        PysType::Float => {
            let prefix =
                format!("E009 RuntimeValidationError: {sname}.{fname}: expected float, got ");
            out.push_str(&format!("{indent}_t = type(_v)\n"));
            out.push_str(&format!("{indent}if _t is not float:\n"));
            out.push_str(&format!("{indent}    if _t is int:\n"));
            out.push_str(&format!("{indent}        val[{fname:?}] = float(_v)\n"));
            out.push_str(&format!("{indent}    else:\n"));
            out.push_str(&format!(
                "{indent}        raise TypeError({prefix:?} + _t.__name__)\n"
            ));
        }
        PysType::Any => {}
        other => {
            let desc = type_to_aot_schema_descriptor(other);
            let path_lit = format!("{sname}.{fname}");
            out.push_str(&format!("{indent}_pys_check(_v, {desc}, {path_lit:?})\n"));
        }
    }
}

fn emit_json_schema_literal(shape: &ObjectShape) -> String {
    let mut props = Vec::new();
    let mut required = Vec::new();
    for f in &shape.fields {
        let mut desc = if let PysType::Literal(vals) = &f.ty {
            let enums: Vec<String> = vals.iter().map(|v| v.python_repr()).collect();
            format!("{{\"enum\": [{}]}}", enums.join(", "))
        } else {
            let jty = match &f.ty {
                PysType::Int => "\"integer\"".to_string(),
                PysType::Float => "\"number\"".to_string(),
                PysType::Bool => "\"boolean\"".to_string(),
                PysType::Str => "\"string\"".to_string(),
                PysType::NewType(_, base) => match base.as_ref() {
                    PysType::Int => "\"integer\"".to_string(),
                    PysType::Float => "\"number\"".to_string(),
                    PysType::Bool => "\"boolean\"".to_string(),
                    _ => "\"string\"".to_string(),
                },
                PysType::List(_) | PysType::I64Array | PysType::F64Array => "\"array\"".to_string(),
                PysType::Object(_) | PysType::Dict(_, _) => "\"object\"".to_string(),
                _ => "\"string\"".to_string(),
            };
            format!("{{\"type\": {}}}", jty)
        };
        if let Some(d) = &f.doc {
            desc = format!("{}, \"description\": {:?}}}", &desc[..desc.len() - 1], d);
        }
        props.push(format!("{:?}: {}", f.name, desc));
        if !f.has_default && !f.ty.is_optional() {
            required.push(format!("{:?}", f.name));
        }
    }
    format!(
        "{{\"type\": \"object\", \"properties\": {{{}}}, \"required\": [{}], \"additionalProperties\": False}}",
        props.join(", "),
        required.join(", ")
    )
}

/// Emit executable Python 3.14 code from `HirModule`:
/// - For standard `.py` files without `.pys` extensions, returns unmodified source (100% legacy compat).
/// - For `.pys` files:
///   1. Injects zero-reflection AOT prelude (`TypedDict`, `i64_array`, `f64_array`, `par_range`,
///      `parse_json[T]`, `schema_of[T]`, `@pure`, `@allow`, `@fast_math`),
///   2. Rewrites `interface Name:` -> `class Name(TypedDict, total=False):` (preserving line alignment!),
///   3. Rewrites inline `{ name: str }` / `{"from": str}` spans -> `_PysObj_<hash8>` (PEP 649 safe!),
///   4. Erases runtime checks on `CallTrust::VerifiedInternal` functions (`0%` internal tax) and
///      injects AOT boundary validators only on `UntrustedBoundary` entrypoints.
pub fn emit_runtime_python(
    hir: &HirModule,
    original_source: &str,
    lowered_parse_source: &str,
) -> TransformedPython {
    let mut sm = SourceMap::from_source(original_source);

    // Pure `.py` files execute 100% unmodified unless they use `pys` prelude helpers
    if !hir.is_pys {
        for i in 1..=sm.line_count() {
            sm.record_generated_line(i, i);
        }
        return TransformedPython {
            python_source: original_source.to_string(),
            header_line_count: 0,
            source_map: sm,
        };
    }

    // Build compile-time AOT schema tables (0ms runtime reflection!)
    let mut header = String::new();
    header.push_str("from __future__ import annotations\n");
    header.push_str("import array as _pys_array, json as _pys_json, types as _pys_types, typing as _pys_typing\n");
    header.push_str("def _pys_reject_json_const(_c):\n    raise ValueError(f\"Non-standard JSON constant not allowed: {_c}\")\n");
    header.push_str("try:\n    import pys_native as _pys_native_mod\n    _pys_json_loads = _pys_native_mod.json_loads\nexcept ImportError:\n    def _pys_json_loads(_raw):\n        return _pys_json.loads(_raw, parse_constant=_pys_reject_json_const)\n");
    header.push_str("from dataclasses import dataclass\n");
    header.push_str("from enum import Enum, IntEnum, StrEnum\n");
    header.push_str("from typing import Annotated, Any, AsyncGenerator, AsyncIterable, AsyncIterator, Callable, ClassVar, Concatenate, Final, Generic, Literal, NewType, NotRequired, Optional, ParamSpec, Protocol, Required, Self, TypedDict, TypeGuard, TypeVar, TypeVarTuple, Union, Unpack, overload\n");
    header.push_str(
        "try:\n    from typing import TypeIs\nexcept ImportError:\n    TypeIs = TypeGuard\n",
    );
    header.push_str(
        "try:\n    from typing import override, dataclass_transform\nexcept ImportError:\n    def override(fn): return fn\n    def dataclass_transform(*_a, **_kw): return lambda fn: fn\n",
    );
    header.push_str("par_range = range\n");
    header.push_str("def i64_array(xs=()): return _pys_array.array('q', xs)\n");
    header.push_str("def f64_array(xs=()): return _pys_array.array('d', xs)\n");
    header.push_str("def pure(fn): return fn\n");
    header.push_str("def fast_math(fn): return fn\n");
    header.push_str("def allow(*_caps): return lambda fn: fn\n");

    // Emit inline `_PysObj_*` TypedDicts first so PEP 649 `typing.get_type_hints()` resolves cleanly
    for shape in hir.interfaces.values() {
        if shape.is_inline {
            header.push_str(&emit_typed_dict_def(shape));
        }
    }

    // Emit flat AOT validation schema dictionary + JSON Schema dictionary
    header.push_str("_PYS_SCHEMAS = {\n");
    for (name, shape) in &hir.interfaces {
        let fields_repr: Vec<String> = shape
            .fields
            .iter()
            .map(|f| {
                format!(
                    "({:?}, {}, {})",
                    f.name,
                    type_to_aot_schema_descriptor(&f.ty),
                    if f.has_default || f.ty.is_optional() {
                        "False"
                    } else {
                        "True"
                    }
                )
            })
            .collect();
        header.push_str(&format!("    {:?}: [{}],\n", name, fields_repr.join(", ")));
    }
    header.push_str("}\n");

    header.push_str("_PYS_JSON_SCHEMAS = {\n");
    for (name, shape) in &hir.interfaces {
        header.push_str(&format!(
            "    {:?}: {},\n",
            name,
            emit_json_schema_literal(shape)
        ));
    }
    header.push_str("}\n");

    header.push_str(
        r#"_PYS_MISSING = object()
def _pys_check(val, spec, path="value"):
    if spec == "any": return val
    if spec == "int":
        if type(val) is int: return val
        raise TypeError(f"E009 RuntimeValidationError: {path}: expected int, got {type(val).__name__}")
    if spec == "float":
        if type(val) is float: return val
        if type(val) is int: return float(val)
        raise TypeError(f"E009 RuntimeValidationError: {path}: expected float, got {type(val).__name__}")
    if spec == "bool":
        if type(val) is bool: return val
        raise TypeError(f"E009 RuntimeValidationError: {path}: expected bool, got {type(val).__name__}")
    if spec == "str":
        if type(val) is str: return val
        raise TypeError(f"E009 RuntimeValidationError: {path}: expected str, got {type(val).__name__}")
    if spec == "bytes":
        if type(val) is bytes: return val
        raise TypeError(f"E009 RuntimeValidationError: {path}: expected bytes, got {type(val).__name__}")
    if spec == "none":
        if val is None: return None
        raise TypeError(f"E009 RuntimeValidationError: {path}: expected None, got {type(val).__name__}")
    if spec == "i64_array":
        if isinstance(val, _pys_array.array):
            if val.itemsize == 8 and val.typecode in ("q", "l"): return val
            raise TypeError(f"E009 RuntimeValidationError: {path}: expected 64-bit int array, got typecode={val.typecode!r} itemsize={val.itemsize}")
        if isinstance(val, (memoryview, bytearray)) or hasattr(val, "__array_interface__"): return val
        raise TypeError(f"E009 RuntimeValidationError: {path}: expected i64_array, got {type(val).__name__}")
    if spec == "f64_array":
        if isinstance(val, _pys_array.array):
            if val.itemsize == 8 and val.typecode == "d": return val
            raise TypeError(f"E009 RuntimeValidationError: {path}: expected 64-bit float array, got typecode={val.typecode!r} itemsize={val.itemsize}")
        if isinstance(val, (memoryview, bytearray)) or hasattr(val, "__array_interface__"): return val
        raise TypeError(f"E009 RuntimeValidationError: {path}: expected f64_array, got {type(val).__name__}")
    if isinstance(spec, tuple):
        tag = spec[0]
        if tag == "list":
            if not isinstance(val, list):
                raise TypeError(f"E009 RuntimeValidationError: {path}: expected list, got {type(val).__name__}")
            inner = spec[1]
            if inner == "int":
                for x in val:
                    if type(x) is not int: raise TypeError(f"E009 RuntimeValidationError: {path}: expected int, got {type(x).__name__}")
                return val
            if inner == "str":
                for x in val:
                    if type(x) is not str: raise TypeError(f"E009 RuntimeValidationError: {path}: expected str, got {type(x).__name__}")
                return val
            return [_pys_check(x, inner, path) for x in val]
        if tag == "dict":
            if not isinstance(val, dict):
                raise TypeError(f"E009 RuntimeValidationError: {path}: expected dict, got {type(val).__name__}")
            ks, vs = spec[1], spec[2]
            for k, v in val.items():
                if ks == "str":
                    if type(k) is not str: raise TypeError(f"E009 RuntimeValidationError: {path}: expected str key, got {type(k).__name__}")
                else:
                    _pys_check(k, ks, path)
                if vs == "int":
                    if type(v) is not int: raise TypeError(f"E009 RuntimeValidationError: {path}: expected int value, got {type(v).__name__}")
                elif vs == "str":
                    if type(v) is not str: raise TypeError(f"E009 RuntimeValidationError: {path}: expected str value, got {type(v).__name__}")
                else:
                    _pys_check(v, vs, path)
            return val
        if tag == "literal":
            for opt in spec[1]:
                if type(val) is type(opt) and val == opt:
                    return val
            raise TypeError(f"E009 RuntimeValidationError: {path}: value {val!r} not in Literal{spec[1]!r}")
        if tag == "union":
            for opt in spec[1]:
                try: return _pys_check(val, opt, path)
                except TypeError: pass
            raise TypeError(f"E009 RuntimeValidationError: {path}: value {val!r} matched no union variant")
        if tag == "obj":
            name = spec[1]
            fv = _PYS_FAST_VALIDATORS.get(name)
            if fv is not None:
                return fv(val)
            if type(val) is not dict:
                raise TypeError(f"E009 RuntimeValidationError: {path}: expected {name} dict, got {type(val).__name__}")
            for fname, fspec, req in _PYS_SCHEMAS.get(name, []):
                if fname not in val:
                    if req:
                        raise TypeError(f"E009 RuntimeValidationError: {path}.{fname}: missing required field for {name}")
                else:
                    _pys_check(val[fname], fspec, f"{path}.{fname}")
            return val
    return val
"#,
    );
    let mut fast_map = Vec::new();
    for (idx, (name, shape)) in hir.interfaces.iter().enumerate() {
        header.push_str(&emit_fast_validator(idx, shape));
        fast_map.push(format!("{:?}: _pys_val_{}", name, idx));
    }
    header.push_str(&format!(
        "_PYS_FAST_VALIDATORS = {{{}}}\n",
        fast_map.join(", ")
    ));
    header.push_str(
        r#"def _pys_type_to_spec(target):
    if target is int: return "int"
    if target is float: return "float"
    if target is bool: return "bool"
    if target is str: return "str"
    if target is bytes: return "bytes"
    if target is None or target is type(None): return "none"
    origin = _pys_typing.get_origin(target)
    args = _pys_typing.get_args(target)
    if origin is list:
        return ("list", _pys_type_to_spec(args[0]) if args else "any")
    if origin is dict:
        k_spec = _pys_type_to_spec(args[0]) if len(args) >= 1 else "any"
        v_spec = _pys_type_to_spec(args[1]) if len(args) >= 2 else "any"
        return ("dict", k_spec, v_spec)
    if origin is _pys_typing.Union or origin is _pys_types.UnionType:
        return ("union", tuple(_pys_type_to_spec(a) for a in args))
    if origin is Literal:
        return ("literal", args)
    tname = getattr(target, "__name__", str(target))
    if tname in _PYS_SCHEMAS:
        return ("obj", tname)
    return "any"
_PYS_PARSE_CACHE = {}
class _PysParseJson:
    def __class_getitem__(cls, target):
        cached = _PYS_PARSE_CACHE.get(target)
        if cached is not None:
            return cached
        tname = getattr(target, "__name__", repr(target))
        fv = _PYS_FAST_VALIDATORS.get(tname)
        if fv is not None:
            def _parse(raw: str, _loads=_pys_json_loads, _val=fv):
                return _val(_loads(raw))
        else:
            spec = _pys_type_to_spec(target)
            def _parse(raw: str, _loads=_pys_json_loads, _chk=_pys_check, _spec=spec, _tn=tname):
                return _chk(_loads(raw), _spec, _tn)
        _PYS_PARSE_CACHE[target] = _parse
        return _parse
parse_json = _PysParseJson
class _PysSchemaOf:
    def __class_getitem__(cls, target):
        tname = getattr(target, "__name__", str(target))
        def _get():
            return _PYS_JSON_SCHEMAS.get(tname, {"type": "object"})
        return _get
schema_of = _PysSchemaOf
"#,
    );

    let header_line_count = header.bytes().filter(|&b| b == b'\n').count();

    // Rewrite user body:
    // 1. Replace inline `{ k: T }` spans with `_PysObj_<hash8>` (PEP 649 safe)
    // 2. Replace `class     Name:` (from `interface Name:`) with `class Name(TypedDict, total=False):`
    let mut body = lowered_parse_source.to_string();
    let mut edits: Vec<(usize, usize, String)> = Vec::new();

    for span in &hir.inline_shape_spans {
        edits.push((span.start_byte, span.end_byte, span.shape_name.clone()));
    }

    for ispan in &hir.interface_spans {
        // Find the ':' ending the `class     Name:` header line
        if let Some(rel_colon) = body[ispan.start_byte..ispan.end_byte].find(':') {
            let colon_idx = ispan.start_byte + rel_colon;
            let header_text = &body[ispan.start_byte..colon_idx];
            if header_text.contains('(') {
                // Already has base class e.g. `class     Admin(User)` -> append `, TypedDict, total=False`
                if let Some(rparen) = header_text.rfind(')') {
                    edits.push((
                        ispan.start_byte + rparen,
                        ispan.start_byte + rparen + 1,
                        ", TypedDict, total=False)".to_string(),
                    ));
                }
            } else {
                edits.push((
                    colon_idx,
                    colon_idx + 1,
                    "(TypedDict, total=False):".to_string(),
                ));
            }
        }
    }

    // Apply edits in reverse byte order (non-overlapping)
    edits.sort_by(|a, b| b.0.cmp(&a.0).then(b.1.cmp(&a.1)));
    let mut last_start = usize::MAX;
    for (s, e, rep) in edits {
        if e <= last_start && e <= body.len() {
            body.replace_range(s..e, &rep);
            last_start = s;
        }
    }

    // Record exact 1:1 line mapping from generated Python lines back to `.pys` lines
    let orig_lines = sm.line_count();
    for orig_line in 1..=orig_lines {
        sm.record_generated_line(header_line_count + orig_line, orig_line);
    }

    // Selective Boundary Guard Footer (Moat #2):
    // VerifiedInternal functions get ZERO runtime wrapper (`0 ns` internal tax).
    // Only UntrustedBoundary functions with typed parameters get wrapped if called externally.
    let mut footer = String::new();
    for hf in &hir.functions {
        if hf.internal_entry_trust == CallTrust::UntrustedBoundary
            && !hf.boundary_guarded_params.is_empty()
        {
            let mut checks = Vec::new();
            for (idx, (pname, pty)) in hf.boundary_guarded_params.iter().enumerate() {
                let spec = type_to_aot_schema_descriptor(pty);
                if spec != "\"any\"" {
                    checks.push(format!(
                        "    if len(_a) > {idx}: _pys_check(_a[{idx}], {spec}, '{}.{pname}')\n    elif '{pname}' in _kw: _pys_check(_kw['{pname}'], {spec}, '{}.{pname}')\n",
                        hf.name, hf.name
                    ));
                }
            }
            if !checks.is_empty() {
                footer.push_str(&format!(
                    "\n_pys_orig_{name} = {name}\ndef {name}(*_a, **_kw):\n{checks}    return _pys_orig_{name}(*_a, **_kw)\n",
                    name = hf.name,
                    checks = checks.join("")
                ));
            }
        }
    }

    let mut python_source = header;
    python_source.push_str(&body);
    if !python_source.ends_with('\n') {
        python_source.push('\n');
    }
    python_source.push_str(&footer);

    TransformedPython {
        python_source,
        header_line_count,
        source_map: sm,
    }
}
