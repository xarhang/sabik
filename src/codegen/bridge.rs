use crate::backend_py::transformer::TransformedPython;
use crate::codegen::abi::{tuple_c_tag, NativeFuncSpec, NativeType};
use crate::codegen::compiler::CompiledArtifact;
use crate::ir::hir::HirModule;
use crate::source_map::SourceMap;
use std::collections::BTreeSet;

fn py_safe_ident(name: &str) -> String {
    let bytes = name.as_bytes();
    let ok = !bytes.is_empty()
        && (bytes[0].is_ascii_alphabetic() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'_');
    if ok {
        name.to_string()
    } else {
        format!(
            "u_{}",
            crate::project::cache_db::short_hash(name.as_bytes())
        )
    }
}

fn ctypes_for_param(ty: &NativeType) -> String {
    match ty {
        NativeType::I64 => "_pys_ct.c_int64".to_string(),
        NativeType::F64 => "_pys_ct.c_double".to_string(),
        NativeType::Bool => "_pys_ct.c_bool".to_string(),
        NativeType::Void => "None".to_string(),
        NativeType::StrView => "_PysStrView".to_string(),
        NativeType::SliceU8 => "_PysSliceU8".to_string(),
        NativeType::SliceI64 | NativeType::ListI64 => "_PysSliceI64".to_string(),
        NativeType::SliceF64 | NativeType::ListF64 => "_PysSliceF64".to_string(),
        NativeType::VecI64 => "_PysOwnedI64".to_string(),
        NativeType::VecF64 => "_PysOwnedF64".to_string(),
        NativeType::VecU8 => "_PysOwnedU8".to_string(),
        NativeType::Tuple(elems) => format!("_PysTuple_{}", tuple_c_tag(elems)),
        NativeType::Struct(sh) | NativeType::StructVal(sh) => {
            format!("_pys_ct.POINTER(_PysStruct_{})", py_safe_ident(&sh.name))
        }
        NativeType::SliceStruct(sh) => format!("_PysSliceStruct_{}", py_safe_ident(&sh.name)),
    }
}

fn ctypes_for_return(ty: &NativeType) -> String {
    match ty {
        NativeType::VecI64 => "_PysOwnedI64".to_string(),
        NativeType::VecF64 => "_PysOwnedF64".to_string(),
        NativeType::VecU8 => "_PysOwnedU8".to_string(),
        NativeType::Struct(sh) | NativeType::StructVal(sh) => {
            format!("_PysStruct_{}", py_safe_ident(&sh.name))
        }
        other => ctypes_for_param(other),
    }
}

#[derive(Debug, Clone)]
pub struct NativeBridgeInjection {
    /// Header code placed before user code (defines `_PysTrapInfo`, structs, and `_pys_wrap_<fn>`).
    pub header_code: String,
    /// One-line binding statements `(py_name, "<name> = _pys_wrap_<name>(<name>)")` to place right after each `def`.
    pub post_def_bindings: Vec<(String, String)>,
}

/// Build Python ctypes bridge code binding compiled C++20 `.so` regions right after each `def`
/// so both top-level script calls and nested calls immediately execute native C++20!
pub fn build_native_bridge(
    file_display: &str,
    compiled_pairs: &[(NativeFuncSpec, CompiledArtifact)],
) -> NativeBridgeInjection {
    if compiled_pairs.is_empty() {
        return NativeBridgeInjection {
            header_code: String::new(),
            post_def_bindings: Vec::new(),
        };
    }

    let mut out = String::new();
    out.push_str("import ctypes as _pys_ct\n");
    out.push_str(
        r#"_PYS_BR_MISSING = object()
class _PysTrapInfo(_pys_ct.Structure):
    _fields_ = [("status", _pys_ct.c_int32), ("pys_line", _pys_ct.c_uint32), ("pys_col", _pys_ct.c_uint32)]
class _PysStrView(_pys_ct.Structure):
    _fields_ = [("data", _pys_ct.c_void_p), ("len", _pys_ct.c_size_t)]
class _PysSliceU8(_pys_ct.Structure):
    _fields_ = [("data", _pys_ct.c_void_p), ("len", _pys_ct.c_size_t)]
class _PysSliceI64(_pys_ct.Structure):
    _fields_ = [("data", _pys_ct.c_void_p), ("len", _pys_ct.c_size_t)]
class _PysSliceF64(_pys_ct.Structure):
    _fields_ = [("data", _pys_ct.c_void_p), ("len", _pys_ct.c_size_t)]
class _PysOwnedI64(_pys_ct.Structure):
    _fields_ = [("data", _pys_ct.c_void_p), ("len", _pys_ct.c_size_t)]
class _PysOwnedF64(_pys_ct.Structure):
    _fields_ = [("data", _pys_ct.c_void_p), ("len", _pys_ct.c_size_t)]
class _PysOwnedU8(_pys_ct.Structure):
    _fields_ = [("data", _pys_ct.c_void_p), ("len", _pys_ct.c_size_t)]
_pys_as_utf8 = _pys_ct.pythonapi.PyUnicode_AsUTF8AndSize
_pys_as_utf8.argtypes = [_pys_ct.py_object, _pys_ct.POINTER(_pys_ct.c_ssize_t)]
_pys_as_utf8.restype = _pys_ct.c_void_p
def _pys_make_str_view(s):
    if type(s) is not str or not s.isascii():
        return None
    sz = _pys_ct.c_ssize_t(0)
    ptr = _pys_as_utf8(s, _pys_ct.byref(sz))
    return _PysStrView(ptr, sz.value)
_pys_arr_t = __import__("array").array
def _pys_buf_ptr(obj, slice_cls, expected_kind, writable):
    if type(obj) is _pys_arr_t:
        tc = obj.typecode
        if expected_kind == "i64":
            if obj.itemsize != 8 or tc not in ("q", "l"):
                raise TypeError(f"Expected 64-bit signed integer buffer (itemsize=8), got format={tc!r} itemsize={obj.itemsize}")
        elif expected_kind == "f64":
            if obj.itemsize != 8 or tc != "d":
                raise TypeError(f"Expected 64-bit float buffer (itemsize=8), got format={tc!r} itemsize={obj.itemsize}")
        elif expected_kind == "u8":
            if obj.itemsize != 1 or tc not in ("B", "b", "c"):
                raise TypeError(f"Expected byte buffer (itemsize=1), got format={tc!r} itemsize={obj.itemsize}")
        ptr, n = obj.buffer_info()
        return slice_cls(ptr, n), obj
    mv = memoryview(obj)
    if mv.ndim != 1:
        return None, None
    fmt = mv.format.lstrip("@=<>!")
    if expected_kind == "i64":
        if mv.itemsize != 8 or fmt not in ("q", "l"):
            raise TypeError(f"Expected 64-bit signed integer buffer (itemsize=8), got format={mv.format!r} itemsize={mv.itemsize}")
    elif expected_kind == "f64":
        if mv.itemsize != 8 or fmt != "d":
            raise TypeError(f"Expected 64-bit float buffer (itemsize=8), got format={mv.format!r} itemsize={mv.itemsize}")
    elif expected_kind == "u8":
        if mv.itemsize != 1 or fmt not in ("B", "b", "c"):
            raise TypeError(f"Expected byte buffer (itemsize=1), got format={mv.format!r} itemsize={mv.itemsize}")
    if writable and mv.readonly:
        raise TypeError("Cannot pass read-only buffer to a mutating native function")
    if not mv.c_contiguous:
        return None, None
    if hasattr(obj, "buffer_info"):
        ptr, n = obj.buffer_info()
        return slice_cls(ptr, n), (obj, mv)
    if hasattr(obj, "__array_interface__"):
        ai = obj.__array_interface__
        if ai.get("strides") is not None:
            return None, None
        if writable and ai["data"][1]:
            raise TypeError("Cannot pass read-only array to a mutating native function")
        return slice_cls(ai["data"][0], len(obj)), (obj, mv)
    if mv.nbytes == 0:
        return slice_cls(0, 0), mv
    if not mv.readonly:
        c_arr = (_pys_ct.c_char * mv.nbytes).from_buffer(mv)
        return slice_cls(_pys_ct.addressof(c_arr), len(mv)), (mv, c_arr)
    c_arr = (_pys_ct.c_char * mv.nbytes).from_buffer_copy(mv)
    return slice_cls(_pys_ct.addressof(c_arr), len(mv)), (mv, c_arr)
def _pys_list_to_slice(obj, slice_cls, expected_kind):
    if type(obj) is not list:
        return None, None
    try:
        if expected_kind == "i64":
            for _v in obj:
                if (type(_v) is not int and type(_v) is not bool) or _v > 9223372036854775807 or _v < -9223372036854775808:
                    return None, None
            arr = _pys_arr_t("q", obj)
        else:
            for _v in obj:
                if type(_v) is not float and type(_v) is not int:
                    return None, None
            arr = _pys_arr_t("d", obj)
    except (TypeError, OverflowError):
        return None, None
    ptr, n = arr.buffer_info()
    return slice_cls(ptr, n), arr
"#,
    );

    let mut emitted_structs = BTreeSet::new();
    let mut emitted_tuples = BTreeSet::new();
    for (spec, _) in compiled_pairs {
        let mut type_refs: Vec<&NativeType> = spec.params.iter().map(|p| &p.ty).collect();
        type_refs.push(&spec.ret);
        for ty in type_refs {
            if let NativeType::Struct(sh)
            | NativeType::StructVal(sh)
            | NativeType::SliceStruct(sh) = ty
            {
                if emitted_structs.insert(sh.name.clone()) {
                    let sn = py_safe_ident(&sh.name);
                    let fields: Vec<String> = sh
                        .fields
                        .iter()
                        .enumerate()
                        .map(|(fi, f)| {
                            let ct = match f.ty {
                                crate::frontend::types::PysType::Int => "_pys_ct.c_int64",
                                crate::frontend::types::PysType::Float => "_pys_ct.c_double",
                                crate::frontend::types::PysType::Bool => "_pys_ct.c_bool",
                                _ => "_pys_ct.c_int64",
                            };
                            format!("(\"_f{fi}\", {ct})")
                        })
                        .collect();
                    out.push_str(&format!(
                        "class _PysStruct_{sn}(_pys_ct.Structure):\n    _fields_ = [{fs}]\nclass _PysSliceStruct_{sn}(_pys_ct.Structure):\n    _fields_ = [(\"data\", _pys_ct.c_void_p), (\"len\", _pys_ct.c_size_t)]\n",
                        fs = fields.join(", ")
                    ));
                }
            } else if let NativeType::Tuple(elems) = ty {
                let tag = tuple_c_tag(elems);
                if emitted_tuples.insert(tag.clone()) {
                    let fields: Vec<String> = elems
                        .iter()
                        .enumerate()
                        .map(|(fi, e)| {
                            let ct = match e {
                                NativeType::I64 => "_pys_ct.c_int64",
                                NativeType::F64 => "_pys_ct.c_double",
                                NativeType::Bool => "_pys_ct.c_bool",
                                _ => "_pys_ct.c_int64",
                            };
                            format!("(\"_f{fi}\", {ct})")
                        })
                        .collect();
                    out.push_str(&format!(
                        "class _PysTuple_{tag}(_pys_ct.Structure):\n    _fields_ = [{}]\n",
                        fields.join(", ")
                    ));
                }
            }
        }
    }

    let mut bindings = Vec::new();
    for (spec, art) in compiled_pairs {
        let mut argtypes: Vec<String> = spec
            .params
            .iter()
            .map(|p| ctypes_for_param(&p.ty))
            .collect();
        argtypes.push("_pys_ct.POINTER(_PysTrapInfo)".to_string());
        let restype = ctypes_for_return(&spec.ret);
        let param_names: Vec<&str> = spec.params.iter().map(|p| p.name.as_str()).collect();
        let all_params = param_names.join(", ");

        let supports_fastcall = spec.params.iter().all(|p| {
            matches!(
                p.ty,
                NativeType::I64
                    | NativeType::F64
                    | NativeType::Bool
                    | NativeType::SliceU8
                    | NativeType::SliceI64
                    | NativeType::SliceF64
                    | NativeType::ListI64
                    | NativeType::ListF64
                    | NativeType::Struct(_)
                    | NativeType::StructVal(_)
            )
        }) && matches!(
            spec.ret,
            NativeType::I64
                | NativeType::F64
                | NativeType::Bool
                | NativeType::Void
                | NativeType::VecI64
                | NativeType::VecF64
                | NativeType::VecU8
                | NativeType::Tuple(_)
                | NativeType::Struct(_)
                | NativeType::StructVal(_)
        );
        let owned_free_sym = match &spec.ret {
            NativeType::VecI64 => Some("pys_free_i64"),
            NativeType::VecF64 => Some("pys_free_f64"),
            NativeType::VecU8 => Some("pys_free_u8"),
            _ => None,
        };
        let free_setup = if let Some(free_sym) = owned_free_sym {
            format!(
                "    _free_fn = getattr(_lib, {free_sym:?})\n    _free_fn.argtypes = [_pys_ct.c_void_p]\n    _free_fn.restype = None\n"
            )
        } else {
            String::new()
        };
        if supports_fastcall {
            out.push_str(&format!(
                "def _pys_wrap_{py}(_fb):\n    try:\n        import importlib.util as _iu\n        _sp = _iu.spec_from_file_location(\"pys_ext_{sym}\", {so:?})\n        if _sp is not None and _sp.loader is not None:\n            _mod = _iu.module_from_spec(_sp)\n            _sp.loader.exec_module(_mod)\n            _fc = _mod.call\n            def _fast_w({all_params}):\n                _r = _fc({all_params})\n                if _r is NotImplemented: return _fb({all_params})\n                return _r\n            _fast_w.__name__ = _fb.__name__\n            _fast_w.__doc__ = _fb.__doc__\n            return _fast_w\n    except (ImportError, OSError, AttributeError):\n        pass\n    try:\n        _lib = _pys_ct.CDLL({so:?})\n    except OSError:\n        try:\n            _lib = _pys_ct.CDLL({so:?}, winmode=0)\n        except (OSError, TypeError):\n            return _fb\n    _cfn = getattr(_lib, {sym:?})\n    _cfn.argtypes = [{args}]\n    _cfn.restype = {ret}\n{free_setup}    def _wrapper({all_params}):\n        _trap = _PysTrapInfo(0, 0, 0)\n        _keepalive = []\n",
                py = spec.py_name,
                so = art.so_path.display().to_string(),
                sym = art.c_symbol,
                args = argtypes.join(", "),
                ret = restype,
                free_setup = free_setup,
                all_params = all_params,
            ));
        } else {
            out.push_str(&format!(
                "def _pys_wrap_{py}(_fb):\n    try:\n        _lib = _pys_ct.CDLL({so:?})\n    except OSError:\n        try:\n            _lib = _pys_ct.CDLL({so:?}, winmode=0)\n        except (OSError, TypeError):\n            return _fb\n    _cfn = getattr(_lib, {sym:?})\n    _cfn.argtypes = [{args}]\n    _cfn.restype = {ret}\n{free_setup}    def _wrapper({all_params}):\n        _trap = _PysTrapInfo(0, 0, 0)\n        _keepalive = []\n",
                py = spec.py_name,
                so = art.so_path.display().to_string(),
                sym = art.c_symbol,
                args = argtypes.join(", "),
                ret = restype,
                free_setup = free_setup,
                all_params = all_params,
            ));
        }

        let mut call_args = Vec::new();
        for p in &spec.params {
            match &p.ty {
                NativeType::I64 => {
                    out.push_str(&format!(
                        "        if {n} > 9223372036854775807 or {n} < -9223372036854775808: return _fb({all_params})\n",
                        n = p.name
                    ));
                    call_args.push(p.name.clone());
                }
                NativeType::F64 | NativeType::Bool => {
                    call_args.push(p.name.clone());
                }
                NativeType::StrView => {
                    out.push_str(&format!(
                        "        _sv_{n} = _pys_make_str_view({n})\n        if _sv_{n} is None: return _fb({all_params})\n        _keepalive.append({n})\n",
                        n = p.name
                    ));
                    call_args.push(format!("_sv_{}", p.name));
                }
                NativeType::SliceU8 => {
                    let writable = if p.mutates { "True" } else { "False" };
                    out.push_str(&format!(
                        "        _sl_{n}, _ka_{n} = _pys_buf_ptr({n}, _PysSliceU8, \"u8\", {writable})\n        if _sl_{n} is None: return _fb({all_params})\n        _keepalive.append(_ka_{n})\n",
                        n = p.name
                    ));
                    call_args.push(format!("_sl_{}", p.name));
                }
                NativeType::SliceI64 => {
                    let writable = if p.mutates { "True" } else { "False" };
                    out.push_str(&format!(
                        "        _sl_{n}, _ka_{n} = _pys_buf_ptr({n}, _PysSliceI64, \"i64\", {writable})\n        if _sl_{n} is None: return _fb({all_params})\n        _keepalive.append(_ka_{n})\n",
                        n = p.name
                    ));
                    call_args.push(format!("_sl_{}", p.name));
                }
                NativeType::SliceF64 => {
                    let writable = if p.mutates { "True" } else { "False" };
                    out.push_str(&format!(
                        "        _sl_{n}, _ka_{n} = _pys_buf_ptr({n}, _PysSliceF64, \"f64\", {writable})\n        if _sl_{n} is None: return _fb({all_params})\n        _keepalive.append(_ka_{n})\n",
                        n = p.name
                    ));
                    call_args.push(format!("_sl_{}", p.name));
                }
                NativeType::ListI64 => {
                    out.push_str(&format!(
                        "        _sl_{n}, _ka_{n} = _pys_list_to_slice({n}, _PysSliceI64, \"i64\")\n        if _sl_{n} is None: return _fb({all_params})\n        _keepalive.append(_ka_{n})\n",
                        n = p.name
                    ));
                    call_args.push(format!("_sl_{}", p.name));
                }
                NativeType::ListF64 => {
                    out.push_str(&format!(
                        "        _sl_{n}, _ka_{n} = _pys_list_to_slice({n}, _PysSliceF64, \"f64\")\n        if _sl_{n} is None: return _fb({all_params})\n        _keepalive.append(_ka_{n})\n",
                        n = p.name
                    ));
                    call_args.push(format!("_sl_{}", p.name));
                }
                NativeType::Struct(sh) | NativeType::StructVal(sh) => {
                    let sn = py_safe_ident(&sh.name);
                    out.push_str(&format!(
                        "        if type({n}) is not dict: return _fb({all_params})\n",
                        n = p.name
                    ));
                    let mut field_vals = Vec::with_capacity(sh.fields.len());
                    for (fi, f) in sh.fields.iter().enumerate() {
                        let fv = format!("_fv_{n}_{fi}", n = p.name);
                        out.push_str(&format!(
                            "        {fv} = {n}.get({k:?}, _PYS_BR_MISSING)\n        if {fv} is _PYS_BR_MISSING: return _fb({all_params})\n",
                            n = p.name,
                            k = f.name,
                        ));
                        match f.ty {
                            crate::frontend::types::PysType::Int => {
                                out.push_str(&format!(
                                    "        if (type({fv}) is not int and type({fv}) is not bool) or {fv} > 9223372036854775807 or {fv} < -9223372036854775808: return _fb({all_params})\n"
                                ));
                            }
                            crate::frontend::types::PysType::Float => {
                                out.push_str(&format!(
                                    "        if type({fv}) is not float and type({fv}) is not int: return _fb({all_params})\n"
                                ));
                            }
                            crate::frontend::types::PysType::Bool => {
                                out.push_str(&format!(
                                    "        if type({fv}) is not bool: return _fb({all_params})\n"
                                ));
                            }
                            _ => {}
                        }
                        field_vals.push(fv);
                    }
                    out.push_str(&format!(
                        "        _st_{n} = _PysStruct_{sn}({fv})\n",
                        n = p.name,
                        fv = field_vals.join(", ")
                    ));
                    call_args.push(format!("_pys_ct.byref(_st_{})", p.name));
                }
                NativeType::SliceStruct(sh) => {
                    let sn = py_safe_ident(&sh.name);
                    let field_vals: Vec<String> = sh
                        .fields
                        .iter()
                        .map(|f| format!("_it[{:?}]", f.name))
                        .collect();
                    out.push_str(&format!(
                        "        _arr_{n} = (_PysStruct_{sn} * len({n}))(*(_PysStruct_{sn}({fv}) for _it in {n}))\n        _keepalive.append(_arr_{n})\n        _slst_{n} = _PysSliceStruct_{sn}(_pys_ct.addressof(_arr_{n}) if len({n}) else 0, len({n}))\n",
                        n = p.name,
                        fv = field_vals.join(", ")
                    ));
                    call_args.push(format!("_slst_{}", p.name));
                }
                NativeType::Void
                | NativeType::Tuple(_)
                | NativeType::VecI64
                | NativeType::VecF64
                | NativeType::VecU8 => {}
            }
        }
        call_args.push("_pys_ct.byref(_trap)".to_string());

        let file_disp_esc = file_display.replace('\\', "\\\\").replace('"', "\\\"");
        if owned_free_sym.is_some() {
            out.push_str(&format!(
                "        _res = _cfn({})\n        try:\n",
                call_args.join(", ")
            ));
            out.push_str(&format!(
                "            if _trap.status == 1: return _fb({all_params})\n"
            ));
            out.push_str(&format!(
                "            if _trap.status == 2: raise ZeroDivisionError(f\"division by zero at {file_disp_esc}:{{_trap.pys_line}}:{{_trap.pys_col}}\")\n"
            ));
            out.push_str(&format!(
                "            if _trap.status == 3: raise IndexError(f\"index out of range at {file_disp_esc}:{{_trap.pys_line}}:{{_trap.pys_col}}\")\n"
            ));
            out.push_str(&format!(
                "            if _trap.status == 4: raise ValueError(f\"invalid value at {file_disp_esc}:{{_trap.pys_line}}:{{_trap.pys_col}}\")\n"
            ));
            for p in &spec.params {
                if p.mutates && matches!(p.ty, NativeType::ListI64 | NativeType::ListF64) {
                    out.push_str(&format!("            {n}[:] = _ka_{n}\n", n = p.name));
                }
            }
            match &spec.ret {
                NativeType::VecI64 => {
                    out.push_str("            if _res.len == 0 or not _res.data: return []\n");
                    out.push_str("            _a = _pys_arr_t(\"q\")\n");
                    out.push_str("            _a.frombytes((_pys_ct.c_char * (_res.len * 8)).from_address(_res.data))\n");
                    out.push_str("            return _a.tolist()\n");
                }
                NativeType::VecF64 => {
                    out.push_str("            if _res.len == 0 or not _res.data: return []\n");
                    out.push_str("            _a = _pys_arr_t(\"d\")\n");
                    out.push_str("            _a.frombytes((_pys_ct.c_char * (_res.len * 8)).from_address(_res.data))\n");
                    out.push_str("            return _a.tolist()\n");
                }
                NativeType::VecU8 => {
                    out.push_str("            if _res.len == 0 or not _res.data: return b\"\"\n");
                    out.push_str("            return _pys_ct.string_at(_res.data, _res.len)\n");
                }
                _ => unreachable!(),
            }
            out.push_str("        finally:\n            if _res.data: _free_fn(_res.data)\n");
            out.push_str("    _wrapper.__name__ = _fb.__name__\n    _wrapper.__doc__ = _fb.__doc__\n    return _wrapper\n");
        } else {
            out.push_str(&format!("        _res = _cfn({})\n", call_args.join(", ")));
            out.push_str(&format!(
                "        if _trap.status == 1: return _fb({all_params})\n"
            ));
            out.push_str(&format!(
                "        if _trap.status == 2: raise ZeroDivisionError(f\"division by zero at {file_disp_esc}:{{_trap.pys_line}}:{{_trap.pys_col}}\")\n"
            ));
            out.push_str(&format!(
                "        if _trap.status == 3: raise IndexError(f\"index out of range at {file_disp_esc}:{{_trap.pys_line}}:{{_trap.pys_col}}\")\n"
            ));
            out.push_str(&format!(
                "        if _trap.status == 4: raise ValueError(f\"invalid value at {file_disp_esc}:{{_trap.pys_line}}:{{_trap.pys_col}}\")\n"
            ));
            for p in &spec.params {
                if p.mutates && matches!(p.ty, NativeType::ListI64 | NativeType::ListF64) {
                    out.push_str(&format!("        {n}[:] = _ka_{n}\n", n = p.name));
                }
            }
            if let NativeType::Struct(sh) | NativeType::StructVal(sh) = &spec.ret {
                let entries: Vec<String> = sh
                    .fields
                    .iter()
                    .enumerate()
                    .map(|(fi, f)| format!("{:?}: _res._f{fi}", f.name))
                    .collect();
                out.push_str(&format!(
                    "        return {{{}}}\n    _wrapper.__name__ = _fb.__name__\n    _wrapper.__doc__ = _fb.__doc__\n    return _wrapper\n",
                    entries.join(", ")
                ));
            } else if let NativeType::Tuple(elems) = &spec.ret {
                let entries: Vec<String> =
                    (0..elems.len()).map(|fi| format!("_res._f{fi}")).collect();
                let tup_expr = if entries.len() == 1 {
                    format!("({},)", entries[0])
                } else {
                    format!("({})", entries.join(", "))
                };
                out.push_str(&format!(
                    "        return {tup_expr}\n    _wrapper.__name__ = _fb.__name__\n    _wrapper.__doc__ = _fb.__doc__\n    return _wrapper\n"
                ));
            } else {
                out.push_str("        return _res\n    _wrapper.__name__ = _fb.__name__\n    _wrapper.__doc__ = _fb.__doc__\n    return _wrapper\n");
            }
        }

        bindings.push((
            spec.py_name.clone(),
            format!("{n} = _pys_wrap_{n}({n})", n = spec.py_name),
        ));
    }

    NativeBridgeInjection {
        header_code: out,
        post_def_bindings: bindings,
    }
}

/// Merge generated native ctypes bridge header and post-`def` bindings into transformed Python
/// while updating the `SourceMap` generated-line coordinates so traceback line numbers stay exact.
pub fn merge_native_bridge_into_python(
    hir: &HirModule,
    transformed: &TransformedPython,
    bridge: &NativeBridgeInjection,
) -> (String, SourceMap) {
    if bridge.post_def_bindings.is_empty() {
        return (
            transformed.python_source.clone(),
            transformed.source_map.clone(),
        );
    }

    let has_future = transformed
        .python_source
        .starts_with("from __future__ import annotations\n");
    let body_no_future = transformed
        .python_source
        .strip_prefix("from __future__ import annotations\n")
        .unwrap_or(&transformed.python_source);

    let mut merged = String::new();
    if has_future {
        merged.push_str("from __future__ import annotations\n");
    }
    merged.push_str(&bridge.header_code);
    let bridge_header_lines = bridge.header_code.bytes().filter(|&b| b == b'\n').count();

    let mut lines: Vec<String> = body_no_future.lines().map(|l| l.to_string()).collect();
    let header_offset = transformed
        .header_line_count
        .saturating_sub(usize::from(has_future));

    let mut insertions: Vec<(usize, String)> = Vec::new();
    for (py_name, bind_stmt) in &bridge.post_def_bindings {
        if let Some(hf) = hir.get_function(py_name) {
            let insert_idx = (header_offset + hf.end_line).min(lines.len());
            insertions.push((insert_idx, bind_stmt.clone()));
        }
    }
    insertions.sort_by_key(|a| std::cmp::Reverse(a.0));
    let sorted_insert_indices: Vec<usize> = insertions.iter().map(|(idx, _)| *idx).collect();

    for (idx, stmt) in insertions {
        lines.insert(idx, stmt);
    }
    merged.push_str(&lines.join("\n"));
    if !merged.ends_with('\n') {
        merged.push('\n');
    }

    let mut updated_sm = transformed.source_map.clone();
    let pre_insert_line_shift = bridge_header_lines;
    let body_start_line_1based = transformed.header_line_count + 1;
    let orig_lines = updated_sm.line_count();
    for orig_line in 1..=orig_lines {
        let old_gen_line = transformed.header_line_count + orig_line;
        let body_idx_0based = old_gen_line - body_start_line_1based;
        let prior_post_defs = sorted_insert_indices
            .iter()
            .filter(|&&ins_idx| ins_idx <= header_offset + body_idx_0based)
            .count();
        updated_sm.record_generated_line(
            old_gen_line + pre_insert_line_shift + prior_post_defs,
            orig_line,
        );
    }

    (merged, updated_sm)
}
