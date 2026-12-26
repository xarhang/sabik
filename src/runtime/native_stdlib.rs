use crate::backend_py::transformer::emit_runtime_python;
use crate::codegen::bridge::{build_native_bridge, merge_native_bridge_into_python};
use crate::codegen::compiler::compile_regions_parallel;
use crate::codegen::cpp_gen::generate_cpp_regions;
use crate::diagnostics::Severity;
use crate::frontend::compile_source;
use crate::project::cache_db::sha256_hex;
use crate::project::config::discover_project;
use pyo3::exceptions::{PyRuntimeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyDict, PyFloat, PyInt, PyList, PyNone, PyString};
use serde::de::{DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use std::fmt;
use std::path::Path;

/// Single-pass `serde::de::DeserializeSeed` constructing native Python objects
/// directly during JSON parsing (zero intermediate `serde_json::Value` tree).
#[derive(Clone, Copy)]
struct PyJsonSeed<'py> {
    py: Python<'py>,
}

impl<'de, 'py> DeserializeSeed<'de> for PyJsonSeed<'py> {
    type Value = Bound<'py, PyAny>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de, 'py> Visitor<'de> for PyJsonSeed<'py> {
    type Value = Bound<'py, PyAny>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(PyNone::get(self.py).to_owned().into_any())
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(PyBool::new(self.py, v).to_owned().into_any())
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(PyInt::new(self.py, v).into_any())
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(PyInt::new(self.py, v).into_any())
    }

    fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
        Ok(PyFloat::new(self.py, v).into_any())
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(PyString::new(self.py, v).into_any())
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(PyString::new(self.py, &v).into_any())
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let list = PyList::empty(self.py);
        while let Some(item) = seq.next_element_seed(self)? {
            list.append(item).map_err(serde::de::Error::custom)?;
        }
        Ok(list.into_any())
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let dict = PyDict::new(self.py);
        while let Some((k, v)) = map.next_entry_seed(PyStrSeed { py: self.py }, self)? {
            dict.set_item(k, v).map_err(serde::de::Error::custom)?;
        }
        Ok(dict.into_any())
    }
}

struct PyStrSeed<'py> {
    py: Python<'py>,
}

impl<'de, 'py> DeserializeSeed<'de> for PyStrSeed<'py> {
    type Value = Bound<'py, PyString>;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(self)
    }
}

impl<'de, 'py> Visitor<'de> for PyStrSeed<'py> {
    type Value = Bound<'py, PyString>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON string key")
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(PyString::new(self.py, v))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(PyString::new(self.py, &v))
    }
}

/// Rust-accelerated SHA-256 hex digest (`pys_native.sha256_hex`).
#[pyfunction]
fn sha256_hex_py(data: &str) -> String {
    sha256_hex(data.as_bytes())
}

/// Detect integers outside JSON string literals with >= 19 digits (no `.`/`e`/`E`),
/// which `serde_json` would silently widen to `f64` instead of arbitrary-precision Python `int`.
fn has_huge_json_int(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let mut i = 0usize;
    let mut in_str = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == b'"' {
                in_str = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_str = true;
            i += 1;
            continue;
        }
        if b.is_ascii_digit() {
            let start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let is_float = i < bytes.len() && matches!(bytes[i], b'.' | b'e' | b'E');
            if !is_float && (i - start) >= 19 {
                return true;
            }
            continue;
        }
        i += 1;
    }
    false
}

/// Single-pass Rust JSON parser (`serde_json`) returning native Python objects directly.
/// Falls back to RFC-8259 strict `json.loads` when encountering integers exceeding `i64`/`u64`
/// so huge integers remain exact arbitrary-precision Python `int` objects.
#[pyfunction]
fn json_loads<'py>(py: Python<'py>, raw: &str) -> PyResult<Bound<'py, PyAny>> {
    if has_huge_json_int(raw) {
        let json_mod = py.import("json")?;
        let kwargs = PyDict::new(py);
        let globals = PyDict::new(py);
        py.run(
            c"def _rc(c): raise ValueError(f'Non-standard JSON constant not allowed: {c}')",
            Some(&globals),
            None,
        )?;
        kwargs.set_item("parse_constant", globals.get_item("_rc")?)?;
        return json_mod.call_method("loads", (raw,), Some(&kwargs));
    }
    let mut de = serde_json::Deserializer::from_str(raw);
    let val = PyJsonSeed { py }
        .deserialize(&mut de)
        .map_err(|e| PyValueError::new_err(format!("JSON decode error: {e}")))?;
    de.end()
        .map_err(|e| PyValueError::new_err(format!("JSON trailing characters: {e}")))?;
    Ok(val)
}

/// Rust-accelerated UTF-8 file read (`std::fs::read_to_string`).
#[pyfunction]
fn read_text(path: &str) -> PyResult<String> {
    std::fs::read_to_string(path).map_err(|e| PyRuntimeError::new_err(e.to_string()))
}

/// Compile a sibling `.pys` module on demand for the `sys.meta_path` import hook.
#[pyfunction]
fn compile_pys_module(path: &str) -> PyResult<String> {
    let p = Path::new(path);
    let source = std::fs::read_to_string(p)
        .map_err(|e| PyRuntimeError::new_err(format!("Cannot read '{}': {e}", path)))?;
    let compiled = compile_source(p, &source, false);
    if compiled
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error)
    {
        let msgs: Vec<String> = compiled
            .diagnostics
            .iter()
            .map(|d| format!("{}:{}: {} {}", d.line, d.column, d.code.as_str(), d.message))
            .collect();
        return Err(PyRuntimeError::new_err(format!(
            "Sabik compile error in '{}':\n{}",
            path,
            msgs.join("\n")
        )));
    }
    let (_, cfg) = discover_project(p);
    let hir = compiled
        .hir
        .ok_or_else(|| PyRuntimeError::new_err("Missing HIR"))?;
    let analysis = compiled.analysis.unwrap_or_default();
    let transformed = emit_runtime_python(&hir, &source, &compiled.lowered_parse_source);

    let regions = generate_cpp_regions(&hir, &analysis, &source, &compiled.lowered_parse_source);
    let compiled_pairs = compile_regions_parallel(&regions, cfg.target_cpu);
    let bridge = build_native_bridge(path, &compiled_pairs);
    let (final_py, _) = merge_native_bridge_into_python(&hir, &transformed, &bridge);
    Ok(final_py)
}

#[pymodule]
pub fn pys_native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(sha256_hex_py, m)?)?;
    m.add_function(wrap_pyfunction!(json_loads, m)?)?;
    m.add_function(wrap_pyfunction!(read_text, m)?)?;
    m.add_function(wrap_pyfunction!(compile_pys_module, m)?)?;
    Ok(())
}
