use crate::backend_py::transformer::emit_runtime_python;
use crate::codegen::bridge::{build_native_bridge, merge_native_bridge_into_python};
use crate::codegen::compiler::compile_regions_parallel;
use crate::codegen::cpp_gen::generate_cpp_regions;
use crate::diagnostics::{CheckReport, Severity};
use crate::frontend::compile_source;
use crate::frontend::stubs::StubLoader;
use crate::ir::hir::HirImport;
use crate::project::config::{discover_project, resolve_python_interpreter, TargetCpu};
use crate::source_map::SourceMap;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static EXEC_NONCE: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Remap generated temp-file traceback lines back to exact original `.pys` file & line numbers.
pub fn remap_traceback(stderr: &str, temp_path: &str, orig_path: &str, sm: &SourceMap) -> String {
    let mut out = String::with_capacity(stderr.len());
    for line in stderr.lines() {
        if line.contains(temp_path) {
            let replaced = line.replace(temp_path, orig_path);
            if let Some(pos) = replaced.find(", line ") {
                let after = &replaced[pos + 7..];
                let num_end = after
                    .find(|c: char| !c.is_ascii_digit())
                    .unwrap_or(after.len());
                if let Ok(gen_line) = after[..num_end].parse::<usize>() {
                    if let Some(orig_line) = sm.map_generated_line(gen_line) {
                        let mut fixed = String::new();
                        fixed.push_str(&replaced[..pos + 7]);
                        fixed.push_str(&orig_line.to_string());
                        fixed.push_str(&after[num_end..]);
                        out.push_str(&fixed);
                        out.push('\n');
                        continue;
                    }
                }
            }
            out.push_str(&replaced);
            out.push('\n');
        } else {
            out.push_str(line);
            out.push('\n');
        }
    }
    out
}

/// Recursively compile local imported `.pys` modules (including their C++20 native bridges)
/// into a temporary staging directory mirroring Python module paths so `pys run main.pys`
/// supports full multi-file `.pys` projects without requiring `--embedded`.
fn stage_local_pys_deps(
    entry_file: &Path,
    project_root: &Path,
    target_cpu: TargetCpu,
    initial_imports: &[HirImport],
    force_strict: bool,
) -> Result<Option<PathBuf>> {
    let entry_dir = entry_file
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut visited = HashSet::new();
    if let Ok(canon) = std::fs::canonicalize(entry_file) {
        visited.insert(canon);
    }

    let mut stage_dir: Option<PathBuf> = None;
    let mut queue: Vec<(PathBuf, Vec<String>, String, u32)> = initial_imports
        .iter()
        .map(|imp| (entry_dir.clone(), Vec::new(), imp.module.clone(), imp.level))
        .collect();

    while let Some((cur_dir, cur_pkg_parts, mod_name, level)) = queue.pop() {
        if mod_name.is_empty() && level == 0 {
            continue;
        }
        let loader = StubLoader::new(cur_dir, project_root.to_path_buf());
        let Some(dep_path) = loader.find_local_pys_file_with_level(&mod_name, level) else {
            continue;
        };
        let canon = std::fs::canonicalize(&dep_path).unwrap_or_else(|_| dep_path.clone());
        if !visited.insert(canon) {
            continue;
        }

        let dep_src = std::fs::read_to_string(&dep_path)
            .with_context(|| format!("Failed reading imported module '{}'", dep_path.display()))?;
        let compiled = compile_source(&dep_path, &dep_src, force_strict);
        if compiled
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
        {
            let rep = CheckReport::new(dep_path.display().to_string(), compiled.diagnostics);
            if let Some(dir) = &stage_dir {
                let _ = std::fs::remove_dir_all(dir);
            }
            anyhow::bail!("{}", rep.format_human(Some(&dep_src)));
        }

        let dep_hir = compiled.hir.expect("HIR exists for valid dep");
        let dep_analysis = compiled.analysis.unwrap_or_default();
        let dep_transformed =
            emit_runtime_python(&dep_hir, &dep_src, &compiled.lowered_parse_source);
        let dep_regions = generate_cpp_regions(
            &dep_hir,
            &dep_analysis,
            &dep_src,
            &compiled.lowered_parse_source,
        );
        let dep_pairs = compile_regions_parallel(&dep_regions, target_cpu);
        let dep_bridge = build_native_bridge(&dep_path.display().to_string(), &dep_pairs);
        let (mut dep_py, _) =
            merge_native_bridge_into_python(&dep_hir, &dep_transformed, &dep_bridge);
        if !dep_py.ends_with('\n') {
            dep_py.push('\n');
        }

        let root_stage = match &stage_dir {
            Some(d) => d.clone(),
            None => {
                let seq = EXEC_NONCE.fetch_add(1, Ordering::Relaxed);
                let d =
                    std::env::temp_dir().join(format!("pys_deps_{}_{}", std::process::id(), seq));
                std::fs::create_dir_all(&d)?;
                stage_dir = Some(d.clone());
                d
            }
        };

        let is_pkg_init = dep_path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "__init__.pys");

        let mut rel_parts: Vec<String> = if level >= 1 {
            let mut base = cur_pkg_parts.clone();
            for _ in 0..(level - 1) {
                base.pop();
            }
            if !mod_name.is_empty() {
                base.extend(mod_name.split('.').map(|s| s.to_string()));
            }
            base
        } else {
            mod_name.split('.').map(|s| s.to_string()).collect()
        };
        if rel_parts.is_empty() {
            if let Some(stem) = dep_path.file_stem().and_then(|s| s.to_str()) {
                rel_parts.push(stem.to_string());
            }
        }

        let out_file = if is_pkg_init {
            let mut p = root_stage.clone();
            for part in &rel_parts {
                p.push(part);
                std::fs::create_dir_all(&p)?;
                let init_py = p.join("__init__.py");
                if !init_py.exists() {
                    std::fs::write(&init_py, "")?;
                }
            }
            p.join("__init__.py")
        } else {
            let mut p = root_stage.clone();
            for part in &rel_parts[..rel_parts.len() - 1] {
                p.push(part);
                std::fs::create_dir_all(&p)?;
                let init_py = p.join("__init__.py");
                if !init_py.exists() {
                    std::fs::write(&init_py, "")?;
                }
            }
            p.join(format!("{}.py", rel_parts[rel_parts.len() - 1]))
        };
        std::fs::write(&out_file, &dep_py)?;

        let next_pkg_parts = if is_pkg_init {
            rel_parts
        } else {
            rel_parts[..rel_parts.len() - 1].to_vec()
        };
        let next_dir = dep_path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| PathBuf::from("."));
        for sub in &dep_hir.imports {
            queue.push((
                next_dir.clone(),
                next_pkg_parts.clone(),
                sub.module.clone(),
                sub.level,
            ));
        }
    }

    Ok(stage_dir)
}

/// Compile and execute a `.pys` or `.py` file via the discovered `.venv` or system `python3`.
pub fn execute_file(file: &Path, args: &[String], force_strict: bool) -> Result<ExecOutput> {
    execute_file_with_options(file, args, force_strict, false)
}

/// Compile and execute a `.pys` or `.py` file, optionally enabling pure-Python 3rd-party
/// package AOT caching and `sys.meta_path` hot-patching (`--opt-deps`).
pub fn execute_file_with_options(
    file: &Path,
    args: &[String],
    force_strict: bool,
    opt_deps: bool,
) -> Result<ExecOutput> {
    let source = std::fs::read_to_string(file)
        .with_context(|| format!("Failed to read '{}'", file.display()))?;
    let compiled = compile_source(file, &source, force_strict);

    let has_errors = compiled
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error);
    if has_errors {
        let report = CheckReport::new(file.display().to_string(), compiled.diagnostics);
        return Ok(ExecOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: report.format_human(Some(&source)),
        });
    }

    let (project_root, cfg) = discover_project(file);
    let python_bin = resolve_python_interpreter(&project_root);

    let hir = compiled.hir.expect("HIR must exist when 0 errors");
    let analysis = compiled.analysis.unwrap_or_default();
    let transformed = emit_runtime_python(&hir, &source, &compiled.lowered_parse_source);

    // Phase 2 Hybrid Router: compile/load per-region C++20 `.so` artifacts in parallel for BOTH `.pys` and `.py`!
    let regions = generate_cpp_regions(&hir, &analysis, &source, &compiled.lowered_parse_source);
    let compiled_pairs = compile_regions_parallel(&regions, cfg.target_cpu);

    let bridge = build_native_bridge(&file.display().to_string(), &compiled_pairs);
    let has_native_bridge = bridge.has_injections();
    let use_opt_deps = opt_deps || std::env::var("SABIK_OPT_DEPS").as_deref() == Ok("1");

    let exec_path: PathBuf;
    let mut temp_file_guard: Option<PathBuf> = None;
    let mut active_sm = transformed.source_map.clone();

    if hir.is_pys || has_native_bridge || use_opt_deps {
        let (mut final_py, shifted_sm) =
            merge_native_bridge_into_python(&hir, &transformed, &bridge);
        active_sm = shifted_sm;
        if use_opt_deps {
            let mut dep_pkgs: Vec<String> = Vec::new();
            for imp in &hir.imports {
                if imp.level == 0 && !imp.module.is_empty() {
                    let top = imp.module.split('.').next().unwrap_or("").to_string();
                    if !top.is_empty() && !dep_pkgs.contains(&top) {
                        dep_pkgs.push(top);
                    }
                }
            }
            if !dep_pkgs.is_empty() {
                let _ = crate::runtime::pkg_aot::optimize_packages(
                    &project_root,
                    &dep_pkgs,
                    cfg.target_cpu,
                );
            }
            let aot_dir = crate::runtime::pkg_aot::pkg_aot_cache_dir(&python_bin);
            let hook_code = crate::runtime::pkg_aot::build_pkg_aot_hook_code(&aot_dir);
            let hook_lines = hook_code.bytes().filter(|&b| b == b'\n').count();
            let has_future = final_py.starts_with("from __future__ import annotations\n");
            if has_future {
                let rest = final_py
                    .strip_prefix("from __future__ import annotations\n")
                    .unwrap_or(&final_py);
                final_py = format!("from __future__ import annotations\n{hook_code}{rest}");
            } else {
                final_py = format!("{hook_code}{final_py}");
            }
            let mut re_sm = SourceMap::from_source(&source);
            for orig_line in 1..=active_sm.line_count() {
                // Shift previously recorded lines by hook_lines
                if let Some((gen_line, _)) = (1..=active_sm.line_count() + 4096)
                    .filter_map(|gl| active_sm.map_generated_line(gl).map(|ol| (gl, ol)))
                    .find(|(_, ol)| *ol == orig_line)
                {
                    re_sm.record_generated_line(gen_line + hook_lines, orig_line);
                }
            }
            active_sm = re_sm;
        }
        if !final_py.ends_with('\n') {
            final_py.push('\n');
        }

        let seq = EXEC_NONCE.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            "pys_run_{}_{}_{}.py",
            std::process::id(),
            seq,
            &hir.hashes.source_sha256[..10]
        );
        let tmp_path = std::env::temp_dir().join(tmp_name);
        std::fs::write(&tmp_path, &final_py)?;
        exec_path = tmp_path.clone();
        temp_file_guard = Some(tmp_path);
    } else {
        exec_path = file.to_path_buf();
    }

    let dep_stage_dir = stage_local_pys_deps(
        file,
        &project_root,
        cfg.target_cpu,
        &hir.imports,
        force_strict,
    );
    let dep_stage_dir = match dep_stage_dir {
        Ok(d) => d,
        Err(err) => {
            return Ok(ExecOutput {
                exit_code: 1,
                stdout: String::new(),
                stderr: err.to_string(),
            });
        }
    };

    let mut cmd = Command::new(&python_bin);
    cmd.env("PYTHONUTF8", "1");
    cmd.arg(&exec_path);
    cmd.args(args);
    {
        let sep = if cfg!(windows) { ";" } else { ":" };
        let mut parts: Vec<String> = Vec::new();
        if let Some(stage) = &dep_stage_dir {
            parts.push(stage.display().to_string());
        }
        if let Some(parent) = file.parent() {
            if !parent.as_os_str().is_empty() {
                parts.push(parent.display().to_string());
            } else {
                parts.push(".".to_string());
            }
        }
        let existing_pp = std::env::var("PYTHONPATH").unwrap_or_default();
        if !existing_pp.is_empty() {
            parts.push(existing_pp);
        }
        if !parts.is_empty() {
            cmd.env("PYTHONPATH", parts.join(sep));
        }
    }

    let output = cmd
        .output()
        .with_context(|| format!("Failed to execute '{}'", python_bin.display()))?;

    if let Some(stage) = &dep_stage_dir {
        let _ = std::fs::remove_dir_all(stage);
    }

    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let raw_stderr = String::from_utf8_lossy(&output.stderr).to_string();
    let stderr = if let Some(tmp) = &temp_file_guard {
        let remapped = remap_traceback(
            &raw_stderr,
            &tmp.display().to_string(),
            &file.display().to_string(),
            &active_sm,
        );
        let _ = std::fs::remove_file(tmp);
        remapped
    } else {
        raw_stderr
    };

    Ok(ExecOutput {
        exit_code: output.status.code().unwrap_or(1),
        stdout,
        stderr,
    })
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestCaseResult {
    pub file: String,
    pub name: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestSuiteReport {
    pub status: String,
    pub passed: usize,
    pub failed: usize,
    pub type_errors: Vec<CheckReport>,
    pub results: Vec<TestCaseResult>,
}

/// Contract-first, mock-safe `pys test` runner:
/// 1. Statically type-checks every discovered test file BEFORE executing a single test.
/// 2. Runs every `def test_*()` function cleanly in Python (preserving `unittest.mock` compatibility).
pub fn run_test_suite(target: &Path) -> Result<TestSuiteReport> {
    let mut files = Vec::new();
    if target.is_file() {
        files.push(target.to_path_buf());
    } else if target.is_dir() {
        collect_test_files(target, &mut files);
    }
    files.sort();

    let mut type_errors = Vec::new();
    let mut results = Vec::new();
    let mut passed = 0usize;
    let mut failed = 0usize;

    let (project_root, _) = discover_project(target);
    let python_bin = resolve_python_interpreter(&project_root);

    for f in &files {
        let src = std::fs::read_to_string(f)?;
        let compiled = compile_source(f, &src, false);
        if compiled
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
        {
            type_errors.push(CheckReport::new(
                f.display().to_string(),
                compiled.diagnostics,
            ));
            failed += 1;
            continue;
        }

        let hir = compiled.hir.expect("HIR exists");
        let transformed = emit_runtime_python(&hir, &src, &compiled.lowered_parse_source);
        let test_fns: Vec<String> = hir
            .functions
            .iter()
            .filter(|func| func.name.starts_with("test_"))
            .map(|func| func.name.clone())
            .collect();

        if test_fns.is_empty() {
            continue;
        }

        let mut harness = transformed.python_source.clone();
        harness.push_str("\nimport json as _tjson, traceback as _ttb\n_tres = []\n");
        for tname in &test_fns {
            harness.push_str(&format!(
                "try:\n    {tname}()\n    _tres.append({{\"name\": \"{tname}\", \"status\": \"passed\", \"error\": None}})\nexcept Exception as _e:\n    _tres.append({{\"name\": \"{tname}\", \"status\": \"failed\", \"error\": f\"{{type(_e).__name__}}: {{_e}}\"}})\n"
            ));
        }
        harness.push_str("print('__PYS_TEST_JSON__' + _tjson.dumps(_tres))\n");

        let tmp = std::env::temp_dir().join(format!(
            "pys_test_{}_{}.py",
            std::process::id(),
            &hir.hashes.source_sha256[..10]
        ));
        std::fs::write(&tmp, &harness)?;
        let out = Command::new(&python_bin).arg(&tmp).output()?;
        let _ = std::fs::remove_file(&tmp);

        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut parsed_any = false;
        for line in stdout.lines() {
            if let Some(payload) = line.strip_prefix("__PYS_TEST_JSON__") {
                if let Ok(entries) = serde_json::from_str::<Vec<serde_json::Value>>(payload) {
                    parsed_any = true;
                    for entry in entries {
                        let name = entry["name"].as_str().unwrap_or("").to_string();
                        let st = entry["status"].as_str().unwrap_or("failed").to_string();
                        let err = entry["error"].as_str().map(|s| s.to_string());
                        if st == "passed" {
                            passed += 1;
                        } else {
                            failed += 1;
                        }
                        results.push(TestCaseResult {
                            file: f.display().to_string(),
                            name,
                            status: st,
                            error: err,
                        });
                    }
                }
            }
        }
        if !parsed_any && !out.status.success() {
            failed += 1;
            results.push(TestCaseResult {
                file: f.display().to_string(),
                name: "<module>".to_string(),
                status: "failed".to_string(),
                error: Some(String::from_utf8_lossy(&out.stderr).trim().to_string()),
            });
        }
    }

    Ok(TestSuiteReport {
        status: if failed == 0 && type_errors.is_empty() {
            "ok".to_string()
        } else {
            "error".to_string()
        },
        passed,
        failed,
        type_errors,
        results,
    })
}

fn collect_test_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                let name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if !matches!(name, "target" | ".venv" | "venv" | ".git" | "__pycache__") {
                    collect_test_files(&p, out);
                }
            } else if let Some(fname) = p.file_name().and_then(|n| n.to_str()) {
                if fname.starts_with("test_") && (fname.ends_with(".pys") || fname.ends_with(".py"))
                {
                    out.push(p);
                }
            }
        }
    }
}
