use crate::backend_py::transformer::TransformedPython;
use crate::codegen::abi::{tuple_c_tag, NativeFuncSpec, NativeType, RegionKind};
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
        NativeType::VecU8 | NativeType::OwnedStr => "_PysOwnedU8".to_string(),
        NativeType::DictI64I64
        | NativeType::DictI64F64
        | NativeType::DictStrI64
        | NativeType::DictStrF64
        | NativeType::NativeClassPtr(_) => "None".to_string(),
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
        NativeType::VecU8 | NativeType::OwnedStr => "_PysOwnedU8".to_string(),
        NativeType::DictI64I64
        | NativeType::DictI64F64
        | NativeType::DictStrI64
        | NativeType::DictStrF64
        | NativeType::NativeClassPtr(_) => "None".to_string(),
        NativeType::Struct(sh) | NativeType::StructVal(sh) => {
            format!("_PysStruct_{}", py_safe_ident(&sh.name))
        }
        other => ctypes_for_param(other),
    }
}

#[derive(Debug, Clone)]
pub struct TopLoopReplacement {
    pub idx: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub indent: String,
    pub inputs: Vec<String>,
    pub outputs: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct NativeBridgeInjection {
    /// Header code placed before user code (defines `_PysTrapInfo`, structs, and `_pys_wrap_<fn>`).
    pub header_code: String,
    /// Binding statements `(py_name, line_override, "<name> = _pys_wrap_<name>(<name>)")` to place right after each `def`/`class`.
    pub post_def_bindings: Vec<(String, String)>,
    /// Optional explicit end-line overrides for `post_def_bindings` (e.g. `NativeClass`).
    pub explicit_bind_lines: Vec<(String, usize, String)>,
    /// Top-level `for` loop replacements emitted by Track 2 auto-outlining.
    pub top_loop_replacements: Vec<TopLoopReplacement>,
}

impl NativeBridgeInjection {
    pub fn has_injections(&self) -> bool {
        !self.post_def_bindings.is_empty()
            || !self.explicit_bind_lines.is_empty()
            || !self.top_loop_replacements.is_empty()
    }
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
            explicit_bind_lines: Vec::new(),
            top_loop_replacements: Vec::new(),
        };
    }

    let mut out = String::new();
    out.push_str("import ctypes as _pys_ct\n");
    out.push_str(
        r#"_PYS_BR_MISSING = object()
_PYS_TL_FALLBACK = object()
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
    let mut explicit_bind_lines = Vec::new();
    let mut top_loop_replacements = Vec::new();
    let mut tl_counter = 0usize;
    for (spec, art) in compiled_pairs {
        // Track 1: Full C PyTypeObject compiled class
        if let RegionKind::NativeClass {
            class_name,
            end_line,
            uncompiled_methods,
            ..
        } = &spec.kind
        {
            let so_str = art.so_path.display().to_string();
            let mod_name = format!("pys_cls_{}", art.c_symbol);
            let cls_id = py_safe_ident(class_name);
            let reg_key = format!("_PYS_NATIVE_CLS_{class_name}");
            out.push_str(&format!(
                "def _pys_wrap_cls_{cls_id}(_fb_cls, _g):\n    try:\n        import importlib.util as _iu\n        _sp = _iu.spec_from_file_location({mod_name:?}, {so_str:?})\n        if _sp is not None and _sp.loader is not None:\n            _mod = _iu.module_from_spec(_sp)\n            _sp.loader.exec_module(_mod)\n            _nc = getattr(_mod, {class_name:?})\n"
            ));
            let uncompiled_lit = format!(
                "({})",
                uncompiled_methods
                    .iter()
                    .map(|m| format!("{m:?},"))
                    .collect::<Vec<_>>()
                    .join(" ")
            );
            out.push_str(&format!(
                "            _is_dc = '__dataclass_fields__' in _fb_cls.__dict__\n            _extra_names = list({uncompiled_lit})\n            if _is_dc:\n                _extra_names.extend(('__repr__', '__eq__', '__match_args__', '__dataclass_fields__', '__dataclass_params__'))\n            if not _extra_names:\n                try:\n                    _nc.__module__ = _fb_cls.__module__\n                    _nc.__doc__ = _fb_cls.__doc__\n                except (TypeError, AttributeError):\n                    pass\n                _g[{reg_key:?}] = _nc\n                return _nc\n            class _SabikCls(_nc):\n                __slots__ = ()\n            for _mn in _extra_names:\n                if _mn in _fb_cls.__dict__:\n                    setattr(_SabikCls, _mn, _fb_cls.__dict__[_mn])\n            _SabikCls.__name__ = _fb_cls.__name__\n            _SabikCls.__qualname__ = _fb_cls.__qualname__\n            _SabikCls.__module__ = _fb_cls.__module__\n            _SabikCls.__doc__ = _fb_cls.__doc__\n            _g[{reg_key:?}] = _SabikCls\n            return _SabikCls\n"
            ));
            out.push_str("    except (ImportError, OSError, AttributeError):\n        pass\n    return _fb_cls\n");
            explicit_bind_lines.push((
                class_name.clone(),
                *end_line,
                format!("{class_name} = _pys_wrap_cls_{cls_id}({class_name}, globals())"),
            ));
            continue;
        }

        // Track 4: General C-API compiled function (`ExecTier::CompiledCapi`)
        if spec.kind == RegionKind::CapiFunction {
            let so_str = art.so_path.display().to_string();
            let mod_name = format!("pys_capi_{}", art.c_symbol);
            let py = &spec.py_name;
            out.push_str(&format!(
                "def _pys_wrap_{py}(_fb):\n    try:\n        import importlib.util as _iu\n        _sp = _iu.spec_from_file_location({mod_name:?}, {so_str:?})\n        if _sp is not None and _sp.loader is not None:\n            _mod = _iu.module_from_spec(_sp)\n            _sp.loader.exec_module(_mod)\n            _cf = _mod.bind(_fb.__globals__)\n            def _capi_w(*_args, **_kwargs):\n                if _kwargs:\n                    return _fb(*_args, **_kwargs)\n                _r = _cf(*_args)\n                if _r is NotImplemented:\n                    return _fb(*_args)\n                return _r\n            _capi_w.__name__ = _fb.__name__\n            _capi_w.__doc__ = _fb.__doc__\n            _capi_w.__module__ = _fb.__module__\n            return _capi_w\n    except (ImportError, OSError, AttributeError):\n        pass\n    return _fb\n"
            ));
            bindings.push((py.clone(), format!("{py} = _pys_wrap_{py}({py})")));
            continue;
        }

        // Exact PyTypeObject* ABI (NativeClassPtr) for PureFunction and TopLoop: C-API METH_FASTCALL only with lazy bind_types(globals())
        let uses_cls_abi = spec
            .params
            .iter()
            .any(|p| matches!(p.ty, NativeType::NativeClassPtr(_)));
        if uses_cls_abi {
            let param_names: Vec<&str> = spec.params.iter().map(|p| p.name.as_str()).collect();
            let all_params = param_names.join(", ");
            out.push_str(&format!(
                "def _pys_wrap_{py}(_fb):\n    try:\n        import importlib.util as _iu\n        _sp = _iu.spec_from_file_location(\"pys_ext_{sym}\", {so:?})\n        if _sp is not None and _sp.loader is not None:\n            _mod = _iu.module_from_spec(_sp)\n            _sp.loader.exec_module(_mod)\n            _fc = _mod.call\n            _bt = _mod.bind_types\n            _bound = [False]\n            def _fast_w({all_params}):\n                if not _bound[0]:\n                    _bt(_fb.__globals__)\n                    _bound[0] = True\n                _r = _fc({all_params})\n                if _r is NotImplemented: return _fb({all_params})\n                return _r\n            _fast_w.__name__ = _fb.__name__\n            _fast_w.__doc__ = _fb.__doc__\n            return _fast_w\n    except (ImportError, OSError, AttributeError):\n        pass\n    return _fb\n",
                py = spec.py_name,
                so = art.so_path.display().to_string(),
                sym = art.c_symbol,
                all_params = all_params,
            ));
            if let RegionKind::TopLoop {
                start_line,
                end_line,
                indent,
                inputs,
                outputs,
            } = &spec.kind
            {
                let tl_idx = tl_counter;
                tl_counter += 1;
                out.push_str(&format!(
                    "def _pys_tl_fb_{tl_idx}({all_params}): return _PYS_TL_FALLBACK\n_pys_tl_call_{tl_idx} = _pys_wrap_{py}(_pys_tl_fb_{tl_idx})\n",
                    py = spec.py_name
                ));
                top_loop_replacements.push(TopLoopReplacement {
                    idx: tl_idx,
                    start_line: *start_line,
                    end_line: *end_line,
                    indent: indent.clone(),
                    inputs: inputs.clone(),
                    outputs: outputs.clone(),
                });
            } else {
                bindings.push((
                    spec.py_name.clone(),
                    format!("{n} = _pys_wrap_{n}({n})", n = spec.py_name),
                ));
            }
            continue;
        }

        // Track 3 dict ABI: C-API METH_FASTCALL only (no ctypes fallback)
        let uses_dict_abi = spec.params.iter().any(|p| {
            matches!(
                p.ty,
                NativeType::DictI64I64
                    | NativeType::DictI64F64
                    | NativeType::DictStrI64
                    | NativeType::DictStrF64
            )
        }) || matches!(
            spec.ret,
            NativeType::DictI64I64
                | NativeType::DictI64F64
                | NativeType::DictStrI64
                | NativeType::DictStrF64
        );
        if uses_dict_abi && spec.kind == RegionKind::PureFunction {
            let param_names: Vec<&str> = spec.params.iter().map(|p| p.name.as_str()).collect();
            let all_params = param_names.join(", ");
            out.push_str(&format!(
                "def _pys_wrap_{py}(_fb):\n    try:\n        import importlib.util as _iu\n        _sp = _iu.spec_from_file_location(\"pys_ext_{sym}\", {so:?})\n        if _sp is not None and _sp.loader is not None:\n            _mod = _iu.module_from_spec(_sp)\n            _sp.loader.exec_module(_mod)\n            _fc = _mod.call\n            def _fast_w({all_params}):\n                _r = _fc({all_params})\n                if _r is NotImplemented: return _fb({all_params})\n                return _r\n            _fast_w.__name__ = _fb.__name__\n            _fast_w.__doc__ = _fb.__doc__\n            return _fast_w\n    except (ImportError, OSError, AttributeError):\n        pass\n    return _fb\n",
                py = spec.py_name,
                so = art.so_path.display().to_string(),
                sym = art.c_symbol,
                all_params = all_params,
            ));
            bindings.push((
                spec.py_name.clone(),
                format!("{n} = _pys_wrap_{n}({n})", n = spec.py_name),
            ));
            continue;
        }

        // Check if this is a Track 2 TopLoop region
        let top_loop_info = if let RegionKind::TopLoop {
            start_line,
            end_line,
            indent,
            inputs,
            outputs,
        } = &spec.kind
        {
            let cur_idx = tl_counter;
            tl_counter += 1;
            Some((cur_idx, start_line, end_line, indent, inputs, outputs))
        } else {
            None
        };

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
                    | NativeType::StrView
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
                | NativeType::OwnedStr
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
            NativeType::VecU8 | NativeType::OwnedStr => Some("pys_free_u8"),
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
                | NativeType::OwnedStr
                | NativeType::DictI64I64
                | NativeType::DictI64F64
                | NativeType::DictStrI64
                | NativeType::DictStrF64
                | NativeType::NativeClassPtr(_)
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
            out.push_str("            if _trap.status == 5: raise KeyError(\"key not found\")\n");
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
                NativeType::OwnedStr => {
                    out.push_str("            if _res.len == 0 or not _res.data: return \"\"\n");
                    out.push_str("            return _pys_ct.string_at(_res.data, _res.len).decode(\"utf-8\")\n");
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
            out.push_str("        if _trap.status == 5: raise KeyError(\"key not found\")\n");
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

        if let Some((tl_idx, start_line, end_line, indent, inputs, outputs)) = top_loop_info {
            out.push_str(&format!(
                "def _pys_tl_fb_{tl_idx}({all_params}): return _PYS_TL_FALLBACK\n_pys_tl_call_{tl_idx} = _pys_wrap_{py}(_pys_tl_fb_{tl_idx})\n",
                py = spec.py_name
            ));
            top_loop_replacements.push(TopLoopReplacement {
                idx: tl_idx,
                start_line: *start_line,
                end_line: *end_line,
                indent: indent.clone(),
                inputs: inputs.clone(),
                outputs: outputs.clone(),
            });
        } else {
            bindings.push((
                spec.py_name.clone(),
                format!("{n} = _pys_wrap_{n}({n})", n = spec.py_name),
            ));
        }
    }

    NativeBridgeInjection {
        header_code: out,
        post_def_bindings: bindings,
        explicit_bind_lines,
        top_loop_replacements,
    }
}

/// Return the 0-based line index immediately after the last `from __future__ import ...`
/// statement in the file prologue (skipping blank lines, `#` comments, and an optional
/// single-line or multi-line module docstring). Returns `0` when there are no `__future__` imports.
fn find_future_prologue_end(lines: &[String]) -> usize {
    let mut i = 0;
    let mut seen_docstring = false;
    let mut last_future_end: Option<usize> = None;

    while i < lines.len() {
        let trimmed = lines[i].trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        if !seen_docstring
            && (trimmed.starts_with("\"\"\"")
                || trimmed.starts_with("'''")
                || trimmed.starts_with("r\"\"\"")
                || trimmed.starts_with("r'''")
                || trimmed.starts_with("R\"\"\"")
                || trimmed.starts_with("R'''"))
        {
            let rest = if trimmed.starts_with('r') || trimmed.starts_with('R') {
                &trimmed[1..]
            } else {
                trimmed
            };
            let quote = &rest[..3];
            let after_open = &rest[3..];
            if after_open.contains(quote) {
                seen_docstring = true;
                i += 1;
                continue;
            }
            i += 1;
            while i < lines.len() {
                if lines[i].contains(quote) {
                    i += 1;
                    break;
                }
                i += 1;
            }
            seen_docstring = true;
            continue;
        }
        if trimmed.starts_with("from __future__ import") {
            let mut paren_depth: isize = 0;
            for ch in trimmed.chars() {
                if ch == '(' {
                    paren_depth += 1;
                } else if ch == ')' {
                    paren_depth -= 1;
                }
            }
            i += 1;
            while paren_depth > 0 && i < lines.len() {
                for ch in lines[i].chars() {
                    if ch == '(' {
                        paren_depth += 1;
                    } else if ch == ')' {
                        paren_depth -= 1;
                    }
                }
                i += 1;
            }
            last_future_end = Some(i);
            seen_docstring = true;
            continue;
        }
        break;
    }

    last_future_end.unwrap_or(0)
}

/// Merge generated native ctypes bridge header, post-`def`/`class` bindings, and top-level
/// loop replacements into transformed Python while updating the `SourceMap` generated-line
/// coordinates so traceback line numbers stay exact.
pub fn merge_native_bridge_into_python(
    hir: &HirModule,
    transformed: &TransformedPython,
    bridge: &NativeBridgeInjection,
) -> (String, SourceMap) {
    if !bridge.has_injections() {
        return (
            transformed.python_source.clone(),
            transformed.source_map.clone(),
        );
    }

    let mut lines: Vec<String> = transformed
        .python_source
        .lines()
        .map(|l| l.to_string())
        .collect();
    let bridge_insert_idx = find_future_prologue_end(&lines);
    let bridge_header_lines = bridge.header_code.bytes().filter(|&b| b == b'\n').count();
    let header_offset = transformed.header_line_count;

    // Collect unified edits: either a 0-line insertion (end_idx < start_idx) or a line-range replacement
    enum BodyEdit {
        Insert {
            idx: usize,
            line: String,
        },
        Replace {
            start: usize,
            end: usize,
            new_lines: Vec<String>,
        },
    }
    impl BodyEdit {
        fn sort_key(&self) -> usize {
            match self {
                BodyEdit::Insert { idx, .. } => *idx,
                BodyEdit::Replace { start, .. } => *start,
            }
        }
    }

    let mut edits: Vec<BodyEdit> = Vec::new();
    for (py_name, bind_stmt) in &bridge.post_def_bindings {
        if let Some(hf) = hir.get_function(py_name) {
            let insert_idx = (header_offset + hf.end_line).min(lines.len());
            edits.push(BodyEdit::Insert {
                idx: insert_idx,
                line: bind_stmt.clone(),
            });
        }
    }
    for (_cls_name, end_line, bind_stmt) in &bridge.explicit_bind_lines {
        let insert_idx = (header_offset + *end_line).min(lines.len());
        edits.push(BodyEdit::Insert {
            idx: insert_idx,
            line: bind_stmt.clone(),
        });
    }
    for tl in &bridge.top_loop_replacements {
        let start_idx = header_offset + tl.start_line.saturating_sub(1);
        let end_idx = (header_offset + tl.end_line).min(lines.len());
        if start_idx >= end_idx || start_idx >= lines.len() {
            continue;
        }
        let orig_block: Vec<String> = lines[start_idx..end_idx].to_vec();
        let mut rep = Vec::with_capacity(orig_block.len() + 4);
        let ind = &tl.indent;
        let args = tl.inputs.join(", ");
        rep.push(format!(
            "{ind}_pys_tl_r_{} = _pys_tl_call_{}({args})",
            tl.idx, tl.idx
        ));
        rep.push(format!(
            "{ind}if _pys_tl_r_{} is not _PYS_TL_FALLBACK:",
            tl.idx
        ));
        match tl.outputs.len() {
            0 => rep.push(format!("{ind}    pass")),
            1 => rep.push(format!("{ind}    {} = _pys_tl_r_{}", tl.outputs[0], tl.idx)),
            _ => rep.push(format!(
                "{ind}    {} = _pys_tl_r_{}",
                tl.outputs.join(", "),
                tl.idx
            )),
        }
        rep.push(format!("{ind}else:"));
        for ol in orig_block {
            rep.push(format!("    {ol}"));
        }
        edits.push(BodyEdit::Replace {
            start: start_idx,
            end: end_idx,
            new_lines: rep,
        });
    }

    // Record line-delta shifts for SourceMap before mutating lines bottom-up
    let mut shifts: Vec<(usize, isize)> = Vec::new();
    for ed in &edits {
        match ed {
            BodyEdit::Insert { idx, .. } => shifts.push((*idx, 1)),
            BodyEdit::Replace {
                start,
                end,
                new_lines,
            } => {
                let delta = new_lines.len() as isize - (*end - *start) as isize;
                // Fallback loop lines shift down by 4 header lines (`_pys_tl_r_`, `if`, `assign`, `else`)
                shifts.push((*start, 4));
                let after_delta = delta - 4;
                if after_delta != 0 {
                    shifts.push((*end, after_delta));
                }
            }
        }
    }

    edits.sort_by_key(|e| std::cmp::Reverse(e.sort_key()));
    for ed in edits {
        match ed {
            BodyEdit::Insert { idx, line } => lines.insert(idx, line),
            BodyEdit::Replace {
                start,
                end,
                new_lines,
            } => {
                lines.splice(start..end, new_lines);
            }
        }
    }

    let mut merged = String::new();
    for line in &lines[..bridge_insert_idx] {
        merged.push_str(line);
        merged.push('\n');
    }
    merged.push_str(&bridge.header_code);
    for line in &lines[bridge_insert_idx..] {
        merged.push_str(line);
        merged.push('\n');
    }

    let mut updated_sm = transformed.source_map.clone();
    let orig_lines = updated_sm.line_count();
    for orig_line in 1..=orig_lines {
        let orig_idx = transformed.header_line_count + orig_line - 1;
        let bridge_shift = if bridge_insert_idx <= orig_idx {
            bridge_header_lines as isize
        } else {
            0
        };
        let body_delta: isize = shifts
            .iter()
            .filter(|(pos, _)| *pos <= orig_idx)
            .map(|(_, d)| *d)
            .sum();
        let new_gen_line = (orig_idx as isize + 1 + bridge_shift + body_delta).max(1) as usize;
        updated_sm.record_generated_line(new_gen_line, orig_line);
    }

    (merged, updated_sm)
}
