use crate::backend_py::transformer::emit_runtime_python;
use crate::frontend::compile_source;
use crate::frontend::types::PysType;
use crate::ir::hir::HirClass;
use crate::project::config::{discover_project, resolve_python_interpreter};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzFailure {
    pub function: String,
    pub inputs: String,
    pub error: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub verified: bool,
    #[serde(default)]
    pub repro_runs: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub poc_dir: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzReport {
    pub file: String,
    pub functions_fuzzed: usize,
    pub cases_executed: usize,
    #[serde(default)]
    pub flaky_filtered: usize,
    pub failures: Vec<FuzzFailure>,
}

fn boundary_values_for_type(
    ty: &PysType,
    classes: &[HirClass],
    depth: usize,
) -> Option<Vec<String>> {
    if depth >= 4 {
        return None;
    }
    match ty {
        PysType::Int => Some(vec![
            "0".into(),
            "1".into(),
            "-1".into(),
            "42".into(),
            "1000000".into(),
            "-1000000".into(),
        ]),
        PysType::Float => Some(vec![
            "0.0".into(),
            "-0.0".into(),
            "1.0".into(),
            "-1.5".into(),
            "1e-9".into(),
            "1e9".into(),
        ]),
        PysType::Bool => Some(vec!["True".into(), "False".into()]),
        PysType::Str => Some(vec![
            "\"\"".into(),
            "\"a\"".into(),
            "\"ພາສາລາວ\"".into(),
            "\"hello\\nworld\"".into(),
        ]),
        PysType::Bytes => Some(vec!["b\"\"".into(), "b\"abc\"".into()]),
        PysType::NoneType => Some(vec!["None".into()]),
        PysType::I64Array => Some(vec!["i64_array([])".into(), "i64_array([0, -1, 7])".into()]),
        PysType::F64Array => Some(vec![
            "f64_array([])".into(),
            "f64_array([0.0, -1.5, 2.5])".into(),
        ]),
        PysType::List(inner) => {
            let elem = boundary_values_for_type(inner, classes, depth + 1)?
                .into_iter()
                .next()?;
            Some(vec!["[]".into(), format!("[{elem}]")])
        }
        PysType::Dict(k, v) => {
            let kvals = boundary_values_for_type(k, classes, depth + 1)?;
            let vvals = boundary_values_for_type(v, classes, depth + 1)?;
            let mut out = vec!["{}".into()];
            if let (Some(k0), Some(v0)) = (kvals.first(), vvals.first()) {
                out.push(format!("{{{k0}: {v0}}}"));
                if let (Some(k1), Some(v1)) = (kvals.get(1), vvals.get(1)) {
                    out.push(format!("{{{k0}: {v0}, {k1}: {v1}}}"));
                }
            }
            Some(out)
        }
        PysType::Tuple(ts) => {
            let mut elems = Vec::with_capacity(ts.len());
            for t in ts {
                let e = boundary_values_for_type(t, classes, depth + 1)?
                    .into_iter()
                    .next()?;
                elems.push(e);
            }
            if elems.len() == 1 {
                Some(vec![format!("({},)", elems[0])])
            } else {
                Some(vec![format!("({})", elems.join(", "))])
            }
        }
        PysType::Union(ts) => {
            let mut vals = Vec::new();
            for t in ts {
                if let Some(v) = boundary_values_for_type(t, classes, depth + 1)
                    .and_then(|vs| vs.into_iter().next())
                {
                    vals.push(v);
                }
            }
            if vals.is_empty() {
                None
            } else {
                Some(vals)
            }
        }
        PysType::Object(shape) => {
            let mut fields = Vec::with_capacity(shape.fields.len());
            for f in &shape.fields {
                let v = boundary_values_for_type(&f.ty, classes, depth + 1)?
                    .into_iter()
                    .next()?;
                fields.push(format!("{:?}: {}", f.name, v));
            }
            Some(vec![format!("{{{}}}", fields.join(", "))])
        }
        PysType::Class(cname) => {
            let hc = classes.iter().find(|c| &c.name == cname)?;
            let ctor_param_tys: Vec<PysType> =
                if let Some(init) = hc.methods.iter().find(|m| m.name == "__init__") {
                    init.sig
                        .params
                        .iter()
                        .skip(1)
                        .map(|p| p.ty.clone())
                        .collect()
                } else if hc.is_dataclass {
                    hc.fields.iter().map(|f| f.ty.clone()).collect()
                } else if hc.fields.iter().all(|f| f.has_default) {
                    Vec::new()
                } else {
                    return None;
                };
            let mut per_param = Vec::with_capacity(ctor_param_tys.len());
            for pt in &ctor_param_tys {
                per_param.push(boundary_values_for_type(pt, classes, depth + 1)?);
            }
            if per_param.is_empty() {
                return Some(vec![format!("{cname}()")]);
            }
            let c0: Vec<String> = per_param.iter().map(|vs| vs[0].clone()).collect();
            let c1: Vec<String> = per_param
                .iter()
                .map(|vs| vs.get(1).unwrap_or(&vs[0]).clone())
                .collect();
            let mut out = vec![format!("{cname}({})", c0.join(", "))];
            if c1 != c0 {
                out.push(format!("{cname}({})", c1.join(", ")));
            }
            Some(out)
        }
        PysType::Literal(vals) => {
            if vals.is_empty() {
                None
            } else {
                Some(vals.iter().map(|v| v.python_repr()).collect())
            }
        }
        PysType::NewType(_, base) => boundary_values_for_type(base, classes, depth + 1),
        PysType::VarTuple(inner) => {
            let elem = boundary_values_for_type(inner, classes, depth + 1)?
                .into_iter()
                .next()?;
            Some(vec![
                "()".into(),
                format!("({elem},)"),
                format!("({elem}, {elem})"),
            ])
        }
        PysType::Any | PysType::Unknown | PysType::TypeVar(_) | PysType::Callable { .. } => None,
        _ => None,
    }
}

/// Deterministic type-directed boundary fuzzer (`sabik test --fuzz`):
/// Automatically bombards pure typed functions with edge-case vectors (`0`, `-1`, `""`, `None`, Lao UTF-8, empty arrays),
/// replays every candidate failure twice in isolated subprocesses to eliminate false positives/flakiness.
pub fn run_type_directed_fuzzer(file: &Path) -> Result<FuzzReport> {
    run_type_directed_fuzzer_with_poc(file, None)
}

fn sanitize_slug(s: &str) -> String {
    let out: String = s
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if out.is_empty() {
        "fn".to_string()
    } else {
        out
    }
}

fn build_repro_script(transformed_py: &str, native_py: &str, cand: &FuzzFailure) -> String {
    let err_json = serde_json::to_string(&cand.error).unwrap_or_else(|_| "\"\"".into());
    if cand.kind == "differential_mismatch" {
        let py_json = serde_json::to_string(transformed_py).unwrap_or_else(|_| "\"\"".into());
        let nat_json = serde_json::to_string(native_py).unwrap_or_else(|_| "\"\"".into());
        let fn_json = serde_json::to_string(&cand.function).unwrap_or_else(|_| "\"\"".into());
        format!(
            r#"import math as _fmath, sys
_py_ns = {{}}
exec({py_json}, _py_ns)
_nat_ns = {{}}
exec({nat_json}, _nat_ns)
def _eq(a, b):
    if type(a) is float and type(b) is float and _fmath.isnan(a) and _fmath.isnan(b):
        return True
    return a == b
try:
    _pr = _py_ns[{fn_json}](*eval({args_tuple:?}, _py_ns))
    _pe = None
except Exception as _e:
    _pr = None
    _pe = type(_e).__name__
try:
    _nr = _nat_ns[{fn_json}](*eval({args_tuple:?}, _nat_ns))
    _ne = None
except Exception as _e:
    _nr = None
    _ne = type(_e).__name__
if _pe != _ne or (_pe is None and not _eq(_pr, _nr)):
    _msg = f"Differential mismatch: py=({{_pr!r}}, {{_pe}}) vs native=({{_nr!r}}, {{_ne}})"
    print(f"POC_CONFIRMED: {{_msg}}")
    sys.exit(0)
print("POC_NOT_REPRODUCED")
sys.exit(1)
"#,
            args_tuple = format!("({},)", cand.inputs)
        )
    } else {
        format!(
            r#"{transformed_py}
import sys as _repro_sys
_expected_err = {err_json}
try:
    {fname}({inputs})
except Exception as _fe:
    _actual_err = f"{{type(_fe).__name__}}: {{_fe}}"
    if _actual_err == _expected_err:
        print(f"POC_CONFIRMED: {{_actual_err}}")
        _repro_sys.exit(0)
    print(f"POC_CHANGED: expected={{_expected_err!r}} actual={{_actual_err!r}}")
    _repro_sys.exit(1)
print("POC_NOT_REPRODUCED")
_repro_sys.exit(1)
"#,
            fname = cand.function,
            inputs = cand.inputs
        )
    }
}

fn verify_repro_twice(python_bin: &Path, repro_script: &str, tag: &str) -> bool {
    let tmp = std::env::temp_dir().join(format!(
        "sabik_repro_{}_{}.py",
        std::process::id(),
        sanitize_slug(tag)
    ));
    if std::fs::write(&tmp, repro_script).is_err() {
        return false;
    }
    let mut confirmed_lines: Vec<String> = Vec::with_capacity(2);
    for _ in 0..2 {
        let Ok(out) = Command::new(python_bin).arg(&tmp).output() else {
            let _ = std::fs::remove_file(&tmp);
            return false;
        };
        if !out.status.success() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let Some(line) = stdout
            .lines()
            .find(|l| l.starts_with("POC_CONFIRMED: "))
            .map(str::to_string)
        else {
            let _ = std::fs::remove_file(&tmp);
            return false;
        };
        confirmed_lines.push(line);
    }
    let _ = std::fs::remove_file(&tmp);
    confirmed_lines.len() == 2 && confirmed_lines[0] == confirmed_lines[1]
}

fn write_poc_bundle(
    poc_root: &Path,
    idx: usize,
    file: &Path,
    cand: &FuzzFailure,
    repro_script: &str,
) -> Result<PathBuf> {
    let bundle_dir = poc_root.join(format!("{idx:02}_{}", sanitize_slug(&cand.function)));
    std::fs::create_dir_all(&bundle_dir)?;
    let repro_path = bundle_dir.join("repro.py");
    std::fs::write(&repro_path, repro_script)?;

    let verify_sh = "#!/bin/sh\nset -eu\nDIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\nif command -v python3 >/dev/null 2>&1; then\n  exec python3 \"$DIR/repro.py\"\nelse\n  exec python \"$DIR/repro.py\"\nfi\n";
    let verify_path = bundle_dir.join("verify.sh");
    std::fs::write(&verify_path, verify_sh)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&verify_path, std::fs::Permissions::from_mode(0o755));
    }

    let report = serde_json::json!({
        "file": file.display().to_string(),
        "function": cand.function,
        "inputs": cand.inputs,
        "kind": cand.kind,
        "error": cand.error,
        "verified": true,
        "repro_runs": 2,
        "poc_script": "repro.py",
        "verify_cmd": "sh verify.sh",
    });
    std::fs::write(
        bundle_dir.join("report.json"),
        serde_json::to_string_pretty(&report).unwrap_or_default(),
    )?;
    Ok(bundle_dir)
}

/// Deterministic type-directed boundary fuzzer with 2x isolated replay verification,
/// false-positive/flakiness filtering, and optional standalone PoC bundle export (`--poc-dir`).
pub fn run_type_directed_fuzzer_with_poc(
    file: &Path,
    poc_dir: Option<&Path>,
) -> Result<FuzzReport> {
    let source = std::fs::read_to_string(file)?;
    let compiled = compile_source(file, &source, false);
    let Some(hir) = compiled.hir else {
        return Ok(FuzzReport {
            file: file.display().to_string(),
            functions_fuzzed: 0,
            cases_executed: 0,
            flaky_filtered: 0,
            failures: vec![FuzzFailure {
                function: "<module>".into(),
                inputs: String::new(),
                error: "File has syntax/compile errors".into(),
                kind: "compile_error".into(),
                verified: true,
                repro_runs: 1,
                poc_dir: None,
            }],
        });
    };
    let effects = compiled.effects.unwrap_or_default();
    let analysis = compiled.analysis.unwrap_or_default();
    let transformed = emit_runtime_python(&hir, &source, &compiled.lowered_parse_source);
    let regions = crate::codegen::cpp_gen::generate_cpp_regions(
        &hir,
        &analysis,
        &source,
        &compiled.lowered_parse_source,
    );
    let compiled_pairs = crate::codegen::compiler::compile_regions_parallel(
        &regions,
        crate::project::config::TargetCpu::Portable,
    );
    let bridge =
        crate::codegen::bridge::build_native_bridge(&file.display().to_string(), &compiled_pairs);
    let (native_py, _) =
        crate::codegen::bridge::merge_native_bridge_into_python(&hir, &transformed, &bridge);
    let native_fn_names: std::collections::BTreeSet<String> = compiled_pairs
        .iter()
        .map(|(s, _)| s.py_name.clone())
        .collect();

    let mut script = transformed.python_source.clone();
    script.push_str("\nimport json as _fjson, math as _fmath\n_fuzz_fails = []\n_fuzz_cases = 0\n");

    let mut functions_fuzzed = 0usize;
    let mut diff_checks = Vec::new();
    for hf in &hir.functions {
        if hf.name.starts_with('_') || hf.name.starts_with("test_") || hf.sig.params.is_empty() {
            continue;
        }
        let is_pure = effects
            .functions
            .get(&hf.name)
            .map(|e| e.is_pure())
            .unwrap_or(false);
        if !is_pure {
            continue;
        }
        let param_vecs: Option<Vec<Vec<String>>> = hf
            .sig
            .params
            .iter()
            .map(|p| boundary_values_for_type(&p.ty, &hir.classes, 0))
            .collect();
        let Some(param_vecs) = param_vecs else {
            continue;
        };
        functions_fuzzed += 1;
        let max_len = param_vecs.iter().map(|v| v.len()).max().unwrap_or(1);

        // Generate deterministic zipped + diagonal edge-case vectors (capped per function for <50ms speed)
        for idx in 0..max_len.min(12) {
            let args: Vec<String> = param_vecs
                .iter()
                .map(|v| v[idx % v.len()].clone())
                .collect();
            let args_str = args.join(", ");
            script.push_str(&format!(
                "_fuzz_cases += 1\ntry:\n    {fname}({args_str})\nexcept Exception as _fe:\n    _fuzz_fails.append({{\"function\": \"{fname}\", \"inputs\": {inputs:?}, \"error\": f\"{{type(_fe).__name__}}: {{_fe}}\"}})\n",
                fname = hf.name,
                args_str = args_str,
                inputs = args_str
            ));
            if native_fn_names.contains(&hf.name) {
                diff_checks.push((hf.name.clone(), args_str));
            }
        }
    }

    script.push_str(
        "print('__PYS_FUZZ__' + _fjson.dumps({'cases': _fuzz_cases, 'failures': _fuzz_fails}))\n",
    );

    let (project_root, _) = discover_project(file);
    let python_bin = resolve_python_interpreter(&project_root);
    let tmp = std::env::temp_dir().join(format!(
        "pys_fuzz_{}_{}.py",
        std::process::id(),
        &hir.hashes.source_sha256[..8]
    ));
    std::fs::write(&tmp, &script)?;
    let out = Command::new(&python_bin).arg(&tmp).output()?;
    let _ = std::fs::remove_file(&tmp);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut cases_executed = 0usize;
    let mut candidates = Vec::new();
    for line in stdout.lines() {
        if let Some(payload) = line.strip_prefix("__PYS_FUZZ__") {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(payload) {
                cases_executed = v["cases"].as_u64().unwrap_or(0) as usize;
                if let Some(arr) = v["failures"].as_array() {
                    for item in arr {
                        candidates.push(FuzzFailure {
                            function: item["function"].as_str().unwrap_or("").to_string(),
                            inputs: item["inputs"].as_str().unwrap_or("").to_string(),
                            error: item["error"].as_str().unwrap_or("").to_string(),
                            kind: "runtime_exception".into(),
                            verified: false,
                            repro_runs: 0,
                            poc_dir: None,
                        });
                    }
                }
            }
        }
    }

    // Differential C++20 vs CPython parity check on native-compiled functions
    if !diff_checks.is_empty() {
        let mut diff_script = format!(
            "import json as _fjson, math as _fmath\n_py_ns = {{}}\nexec({:?}, _py_ns)\n_nat_ns = {{}}\nexec({:?}, _nat_ns)\n_diff_fails = []\ndef _eq(a, b):\n    if type(a) is float and type(b) is float and _fmath.isnan(a) and _fmath.isnan(b): return True\n    return a == b\n",
            transformed.python_source,
            native_py
        );
        for (fname, args_str) in &diff_checks {
            let args_tup = format!("({args_str},)");
            diff_script.push_str(&format!(
                "try:\n    _pr = _py_ns[{fname:?}](*eval({args_tup:?}, _py_ns)); _pe = None\nexcept Exception as _e:\n    _pr = None; _pe = type(_e).__name__\ntry:\n    _nr = _nat_ns[{fname:?}](*eval({args_tup:?}, _nat_ns)); _ne = None\nexcept Exception as _e:\n    _nr = None; _ne = type(_e).__name__\nif _pe != _ne or (_pe is None and not _eq(_pr, _nr)):\n    _diff_fails.append({{\"function\": {fname:?}, \"inputs\": {args_str:?}, \"error\": f\"Differential mismatch: py=({{_pr!r}}, {{_pe}}) vs native=({{_nr!r}}, {{_ne}})\"}})\n"
            ));
        }
        diff_script.push_str("print('__PYS_DIFF__' + _fjson.dumps(_diff_fails))\n");
        let dtmp = std::env::temp_dir().join(format!(
            "pys_diff_fuzz_{}_{}.py",
            std::process::id(),
            &hir.hashes.source_sha256[..8]
        ));
        if std::fs::write(&dtmp, &diff_script).is_ok() {
            if let Ok(dout) = Command::new(&python_bin).arg(&dtmp).output() {
                for line in String::from_utf8_lossy(&dout.stdout).lines() {
                    if let Some(payload) = line.strip_prefix("__PYS_DIFF__") {
                        if let Ok(arr) = serde_json::from_str::<Vec<serde_json::Value>>(payload) {
                            for item in arr {
                                candidates.push(FuzzFailure {
                                    function: item["function"].as_str().unwrap_or("").to_string(),
                                    inputs: item["inputs"].as_str().unwrap_or("").to_string(),
                                    error: item["error"].as_str().unwrap_or("").to_string(),
                                    kind: "differential_mismatch".into(),
                                    verified: false,
                                    repro_runs: 0,
                                    poc_dir: None,
                                });
                            }
                        }
                    }
                }
            }
            let _ = std::fs::remove_file(&dtmp);
        }
    }

    // Independent 2x isolated replay verification to filter false positives & flakiness
    let mut verified_failures = Vec::new();
    let mut flaky_filtered = 0usize;
    for (idx, mut cand) in candidates.into_iter().enumerate() {
        let repro_script = build_repro_script(&transformed.python_source, &native_py, &cand);
        let tag = format!("{}_{idx}_{}", &hir.hashes.source_sha256[..6], cand.function);
        if verify_repro_twice(&python_bin, &repro_script, &tag) {
            cand.verified = true;
            cand.repro_runs = 2;
            if let Some(root) = poc_dir {
                if let Ok(bundle) = write_poc_bundle(root, idx, file, &cand, &repro_script) {
                    cand.poc_dir = Some(bundle.display().to_string());
                }
            }
            verified_failures.push(cand);
        } else {
            flaky_filtered += 1;
        }
    }

    Ok(FuzzReport {
        file: file.display().to_string(),
        functions_fuzzed,
        cases_executed,
        flaky_filtered,
        failures: verified_failures,
    })
}
