use crate::ai::context_slicer::slice_symbol_context;
use crate::ai::fuzzer::run_type_directed_fuzzer_with_poc;
use crate::ai::mcp_server::run_mcp_stdio_server;
use crate::ai::schema_gen::{synthesize_module_schemas, SchemaTarget};
use crate::backend_py::emitter_py::emit_distributable_py_and_pyi;
use crate::backend_py::formatter::format_pys_source;
use crate::codegen::bundler::build_standalone;
use crate::codegen::cpp_gen::generate_cpp_regions;
use crate::diagnostics::{apply_fix_patches, format_sarif, CheckReport, FixPatch, Severity};
use crate::frontend::compile_source;
use crate::ir::explain::{build_explain_report, format_explain_human, format_explain_json};
use crate::lsp::server::run_lsp_stdio_server;
use crate::project::cache_db::{sha256_hex, IncrementalCache, ModuleCacheRecord};
use crate::project::config::TargetCpu;
use crate::project::scaffold::init_project;
use crate::runtime::embedded_py::execute_embedded;
use crate::runtime::executor::{execute_file_with_options, run_test_suite};
use crate::runtime::pkg_manager::add_packages;
use crate::runtime::sandbox::{execute_in_sandbox, SandboxPolicy};
use crate::{LLMS_FULL_SPEC, LLMS_SPEC};
use clap::{Parser, Subcommand};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser, Debug)]
#[command(
    name = "sabik",
    version,
    about = "Sabik — AI-Native Strict-Typed Python Superset (.pys), Hybrid C++20 Compiler & Capability Sandbox"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Statically type-check a `.pys` or `.py` file (supports `--json`, `--fix`, and `--stdin --as`)
    Check {
        /// File path to check (omit if using `--stdin`)
        file: Option<PathBuf>,
        /// Output machine-readable JSON diagnostics
        #[arg(long)]
        json: bool,
        /// Output format (`human`, `json`, or `sarif`)
        #[arg(long, default_value = "human")]
        format: String,
        /// Apply deterministic `FixPatch` edits in-place
        #[arg(long)]
        fix: bool,
        /// Read source from stdin for in-memory virtual checking
        #[arg(long)]
        stdin: bool,
        /// Virtual file path when using `--stdin` (e.g. `app.pys`)
        #[arg(long = "as")]
        as_path: Option<PathBuf>,
        /// Force strict checking even on `.py` files
        #[arg(long)]
        strict: bool,
    },
    /// Compile and execute a `.pys` or `.py` file (with optional kernel `--sandbox`)
    Run {
        /// File path to run
        file: PathBuf,
        /// Force strict checking even on `.py` files
        #[arg(long)]
        strict: bool,
        /// Execute in-process via embedded PyO3 CPython + `pys_native` shims + `.pys` import hook
        #[arg(long)]
        embedded: bool,
        /// AOT-compile and hot-patch imported pure-Python 3rd-party packages
        #[arg(long = "opt-deps")]
        opt_deps: bool,
        /// Execute inside child-isolated Linux Landlock + Seccomp-BPF + env_clear sandbox
        #[arg(long)]
        sandbox: bool,
        /// Additional read-only path allowed inside `--sandbox`
        #[arg(long = "allow-read")]
        allow_read: Vec<PathBuf>,
        /// Additional read-write path allowed inside `--sandbox`
        #[arg(long = "allow-write")]
        allow_write: Vec<PathBuf>,
        /// Permit network sockets inside `--sandbox`
        #[arg(long = "allow-net")]
        allow_net: bool,
        /// Permit specific environment variable name inside `--sandbox`
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        /// Max CPU time in ms inside `--sandbox`
        #[arg(long = "max-time-ms", default_value_t = 5000)]
        max_time_ms: u64,
        /// Max memory in MB inside `--sandbox`
        #[arg(long = "max-mem-mb", default_value_t = 512)]
        max_mem_mb: u64,
        /// Arguments forwarded to the Python script
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Contract-first, mock-safe test runner (`test_*.pys` and `test_*.py`) with optional `--fuzz`
    Test {
        /// File or directory to test (defaults to current directory)
        #[arg(default_value = ".")]
        target: PathBuf,
        /// Output structured JSON test results
        #[arg(long)]
        json: bool,
        /// Run deterministic type-directed edge-case fuzzer on pure typed functions
        #[arg(long)]
        fuzz: bool,
        /// Directory to write verified standalone PoC bundles for --fuzz failures
        #[arg(long)]
        poc_dir: Option<PathBuf>,
    },
    /// Extract token-saving AST symbol slice, dependency signatures, and caller blast radius (`.py` & `.pys`)
    Context {
        /// Target in `file` or `file:symbol` format
        target: String,
        #[arg(long)]
        json: bool,
    },
    /// Synthesize provider-strict JSON Schemas for `interface`s and functions (`mcp`, `openai`, `gemini`)
    Schema {
        file: PathBuf,
        #[arg(long, default_value = "mcp")]
        target: String,
    },
    /// Start built-in JSON-RPC 2.0 stdio MCP server for AI coding agents
    Mcp,
    /// Explain execution tiers, static effects, marshaling costs, and fallback reasons
    Explain {
        file: PathBuf,
        #[arg(long)]
        json: bool,
    },
    /// Inspect exact generated Python or C++20 code (zero black-box transparency)
    Inspect {
        file: PathBuf,
        /// Output target (`py` or `cpp`)
        #[arg(long, default_value = "py")]
        target: String,
    },
    /// Emit clean zero-dependency standard `.py` + `.pyi` files for PyPI distribution
    EmitPy {
        file: PathBuf,
        /// Output directory (defaults to alongside input file)
        #[arg(long)]
        out_dir: Option<PathBuf>,
    },
    /// Scaffold `sabik.toml`, `.vscode/settings.json`, `.mcp.json`, and `AGENTS.md`
    Init {
        #[arg(default_value = ".")]
        dir: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Print language & CLI documentation (`--llm` emits concise `<2,000`-token `llms.txt`; `--llm-full` emits full reference)
    Docs {
        #[arg(long)]
        llm: bool,
        #[arg(long = "llm-full")]
        llm_full: bool,
    },
    /// Deterministic canonical formatter for `.pys` and `.py`
    Fmt {
        file: PathBuf,
        /// Check formatting without modifying file
        #[arg(long)]
        check: bool,
    },
    /// Install Python packages cleanly into `.venv` via `uv` or `pip`
    Add { packages: Vec<String> },
    /// Build a portable standalone executable (`--target-cpu=portable|native`)
    Build {
        file: PathBuf,
        #[arg(short = 'o', long = "out")]
        output: Option<PathBuf>,
        #[arg(long = "target-cpu", default_value = "portable")]
        target_cpu: String,
    },
    /// Start built-in incremental stdio Language Server Protocol (`sabik lsp`)
    Lsp,
    /// Audit static capability effects (`fs_read`, `fs_write`, `net`, `env`, `subprocess`, `ffi_ctypes`, `dynamic_exec`)
    Audit {
        /// File or directory to audit
        target: PathBuf,
        /// Output machine-readable JSON report
        #[arg(long)]
        json: bool,
    },
    /// Suggest or apply inferred type annotations to migrate `.py` files toward strict `.pys`
    Migrate {
        /// File or directory to analyze
        target: PathBuf,
        /// Apply inferred `FixPatch` annotations in-place
        #[arg(long)]
        write: bool,
        /// Output structured JSON migration plan
        #[arg(long)]
        json: bool,
    },
    /// Watch a file or directory and re-check incrementally on save
    Watch {
        /// File or directory to watch (defaults to current directory)
        #[arg(default_value = ".")]
        target: PathBuf,
        /// Enforce strict `.pys` rules on `.py` files
        #[arg(long)]
        strict: bool,
        /// Polling interval in milliseconds
        #[arg(long, default_value_t = 300)]
        interval_ms: u64,
        /// Run a single check pass and exit immediately (useful for CI/scripts)
        #[arg(long)]
        once: bool,
    },
    /// AOT-compile pure-Python 3rd-party packages into ~/.sabik/cache/pkg_aot/ for `sabik run --opt-deps`
    OptimizeDeps {
        /// Top-level package names to optimize (e.g. packaging jinja2 markdown_it)
        packages: Vec<String>,
        /// Output JSON summary report
        #[arg(long)]
        json: bool,
    },
}

pub fn run_cli() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Watch {
            target,
            strict,
            interval_ms,
            once,
        } => {
            let poll = std::time::Duration::from_millis(interval_ms.max(50));
            let snapshot = |root: &Path| -> std::collections::BTreeMap<
                PathBuf,
                (std::time::SystemTime, u64),
            > {
                let mut map = std::collections::BTreeMap::new();
                let files = if root.is_file() {
                    vec![root.to_path_buf()]
                } else {
                    let mut fs = Vec::new();
                    collect_project_sources(root, strict, &mut fs);
                    fs.sort();
                    fs
                };
                for fp in files {
                    if let Ok(meta) = std::fs::metadata(&fp) {
                        let mtime = meta.modified().unwrap_or(std::time::UNIX_EPOCH);
                        map.insert(fp, (mtime, meta.len()));
                    }
                }
                map
            };
            let run_pass = |snap: &std::collections::BTreeMap<
                PathBuf,
                (std::time::SystemTime, u64),
            >|
             -> usize {
                let mut cache = IncrementalCache::load_default();
                let mut errs = 0usize;
                for fp in snap.keys() {
                    let Ok(src) = std::fs::read_to_string(fp) else {
                        continue;
                    };
                    let key = fp.display().to_string();
                    let sha = crate::project::cache_db::sha256_hex(src.as_bytes());
                    let tkey = format!("watch|strict={strict}|{sha}");
                    let diags = if let Some(prev) = cache.modules.get(&key) {
                        if prev.source_sha256 == sha && prev.transitive_key == tkey {
                            prev.diagnostics.clone()
                        } else {
                            let res = compile_source(fp, &src, strict);
                            let (sig, body_h) = res
                                .hir
                                .as_ref()
                                .map(|h| {
                                    (h.hashes.sig_sha256.clone(), h.hashes.body_sha256.clone())
                                })
                                .unwrap_or_default();
                            cache.modules.insert(
                                key.clone(),
                                ModuleCacheRecord {
                                    source_sha256: sha,
                                    sig_sha256: sig,
                                    body_sha256: body_h,
                                    transitive_key: tkey,
                                    diagnostics: res.diagnostics.clone(),
                                },
                            );
                            res.diagnostics
                        }
                    } else {
                        let res = compile_source(fp, &src, strict);
                        let (sig, body_h) = res
                            .hir
                            .as_ref()
                            .map(|h| (h.hashes.sig_sha256.clone(), h.hashes.body_sha256.clone()))
                            .unwrap_or_default();
                        cache.modules.insert(
                            key.clone(),
                            ModuleCacheRecord {
                                source_sha256: sha,
                                sig_sha256: sig,
                                body_sha256: body_h,
                                transitive_key: tkey,
                                diagnostics: res.diagnostics.clone(),
                            },
                        );
                        res.diagnostics
                    };
                    let report = CheckReport::new(key, diags);
                    if report.has_errors() {
                        errs += 1;
                        print!("{}", report.format_human(Some(&src)));
                    }
                }
                let _ = cache.save_default();
                println!(
                    "[sabik watch] checked {} file(s): {} with error(s)",
                    snap.len(),
                    errs
                );
                errs
            };

            let mut prev_snap = snapshot(&target);
            let errs = run_pass(&prev_snap);
            if once {
                return if errs == 0 {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                };
            }
            loop {
                std::thread::sleep(poll);
                let cur_snap = snapshot(&target);
                if cur_snap != prev_snap {
                    prev_snap = cur_snap;
                    run_pass(&prev_snap);
                }
            }
        }
        Commands::Check {
            file,
            json,
            format,
            fix,
            stdin,
            as_path,
            strict,
        } => {
            let eff_format = if json { "json" } else { format.as_str() };
            let (virtual_path, source) = if stdin {
                let mut buf = String::new();
                if let Err(e) = std::io::stdin().read_to_string(&mut buf) {
                    eprintln!("error: failed to read stdin: {e}");
                    return ExitCode::from(2);
                }
                let p = as_path
                    .or(file)
                    .unwrap_or_else(|| PathBuf::from("<stdin>.pys"));
                (p, buf)
            } else {
                let Some(path) = file else {
                    eprintln!("error: provide a <file> or <dir>, or pass --stdin --as <path>");
                    return ExitCode::from(2);
                };
                if path.is_dir() {
                    let mut files = Vec::new();
                    collect_project_sources(&path, strict, &mut files);
                    files.sort();
                    let mut cache = if !fix {
                        IncrementalCache::load_default()
                    } else {
                        IncrementalCache::default()
                    };
                    let mut reports_and_src: Vec<(CheckReport, String, Option<ModuleCacheRecord>)> =
                        std::thread::scope(|s| {
                            let handles: Vec<_> = files
                                .iter()
                                .map(|fp| {
                                    let prev_rec = if !fix {
                                        cache.modules.get(&fp.display().to_string()).cloned()
                                    } else {
                                        None
                                    };
                                    s.spawn(move || {
                                        let src = std::fs::read_to_string(fp).unwrap_or_default();
                                        let src_hash = sha256_hex(src.as_bytes());
                                        if let Some(ref prev) = prev_rec {
                                            if !fix && prev.source_sha256 == src_hash {
                                                return (
                                                    CheckReport::new(
                                                        fp.display().to_string(),
                                                        prev.diagnostics.clone(),
                                                    ),
                                                    src,
                                                    None,
                                                );
                                            }
                                        }
                                        let mut compiled = compile_source(fp, &src, strict);
                                        let mut active_src = src;
                                        if fix {
                                            let (patched, count) = apply_fix_patches(
                                                &active_src,
                                                &compiled.diagnostics,
                                            );
                                            if count > 0 && std::fs::write(fp, &patched).is_ok() {
                                                active_src = patched;
                                                compiled = compile_source(fp, &active_src, strict);
                                            }
                                        }
                                        let rec =
                                            compiled.hir.as_ref().map(|h| ModuleCacheRecord {
                                                source_sha256: h.hashes.source_sha256.clone(),
                                                sig_sha256: h.hashes.sig_sha256.clone(),
                                                body_sha256: h.hashes.body_sha256.clone(),
                                                transitive_key: h.hashes.transitive_key.clone(),
                                                diagnostics: compiled.diagnostics.clone(),
                                            });
                                        let rep = CheckReport::new(
                                            fp.display().to_string(),
                                            compiled.diagnostics,
                                        );
                                        (rep, active_src, rec)
                                    })
                                })
                                .collect();
                            handles.into_iter().filter_map(|h| h.join().ok()).collect()
                        });
                    reports_and_src.sort_by(|a, b| a.0.file.cmp(&b.0.file));

                    let mut cache_dirty = false;
                    let mut reports = Vec::with_capacity(reports_and_src.len());
                    let mut total_errors = 0usize;
                    for (rep, active_src, maybe_rec) in reports_and_src {
                        if let Some(rec) = maybe_rec {
                            cache.modules.insert(rep.file.clone(), rec);
                            cache_dirty = true;
                        }
                        total_errors += rep
                            .diagnostics
                            .iter()
                            .filter(|d| d.severity == Severity::Error)
                            .count();
                        if eff_format == "human" {
                            print!("{}", rep.format_human(Some(&active_src)));
                            if !rep.has_errors() {
                                println!();
                            }
                        }
                        reports.push(rep);
                    }
                    if !fix && cache_dirty {
                        let _ = cache.save_default();
                    }
                    if eff_format == "sarif" {
                        println!("{}", format_sarif(&reports));
                    } else if eff_format == "json" {
                        let status = if total_errors > 0 { "error" } else { "ok" };
                        let payload = serde_json::json!({
                            "status": status,
                            "directory": path.display().to_string(),
                            "files_checked": files.len(),
                            "total_errors": total_errors,
                            "files": reports,
                        });
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&payload).unwrap_or_default()
                        );
                    }
                    return if total_errors > 0 {
                        ExitCode::from(1)
                    } else {
                        ExitCode::SUCCESS
                    };
                }
                match std::fs::read_to_string(&path) {
                    Ok(s) => (path, s),
                    Err(e) => {
                        eprintln!("error: cannot read '{}': {e}", path.display());
                        return ExitCode::from(2);
                    }
                }
            };

            let mut compiled = compile_source(&virtual_path, &source, strict);
            let mut active_source = source;

            if fix && !stdin {
                let (patched, count) = apply_fix_patches(&active_source, &compiled.diagnostics);
                if count > 0 {
                    if let Err(e) = std::fs::write(&virtual_path, &patched) {
                        eprintln!("error: failed writing fixes: {e}");
                        return ExitCode::from(2);
                    }
                    active_source = patched;
                    compiled = compile_source(&virtual_path, &active_source, strict);
                }
            }

            let report = CheckReport::new(virtual_path.display().to_string(), compiled.diagnostics);
            if eff_format == "sarif" {
                println!("{}", format_sarif(std::slice::from_ref(&report)));
            } else if eff_format == "json" {
                println!("{}", report.format_json());
            } else {
                print!("{}", report.format_human(Some(&active_source)));
                if !report.has_errors() {
                    println!();
                }
            }
            if report.has_errors() {
                ExitCode::from(1)
            } else {
                ExitCode::SUCCESS
            }
        }

        Commands::Run {
            file,
            strict,
            embedded,
            sandbox,
            opt_deps,
            allow_read,
            allow_write,
            allow_net,
            allow_env,
            max_time_ms,
            max_mem_mb,
            args,
        } => {
            let res = if sandbox {
                let policy = SandboxPolicy {
                    allow_read,
                    allow_write,
                    allow_net,
                    allow_env,
                    max_time_ms,
                    max_mem_mb,
                };
                execute_in_sandbox(&file, &args, &policy, strict)
            } else if embedded {
                execute_embedded(&file, strict)
            } else {
                execute_file_with_options(&file, &args, strict, opt_deps)
            };
            match res {
                Ok(out) => {
                    print!("{}", out.stdout);
                    eprint!("{}", out.stderr);
                    ExitCode::from(out.exit_code.clamp(0, 255) as u8)
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(2)
                }
            }
        }

        Commands::Test {
            target,
            json,
            fuzz,
            poc_dir,
        } => {
            if fuzz {
                match run_type_directed_fuzzer_with_poc(&target, poc_dir.as_deref()) {
                    Ok(frep) => {
                        if json {
                            println!(
                                "{}",
                                serde_json::to_string_pretty(&frep).unwrap_or_default()
                            );
                        } else {
                            println!(
                                "Fuzz {}: {} functions, {} cases, {} verified failures ({} flaky filtered)",
                                frep.file,
                                frep.functions_fuzzed,
                                frep.cases_executed,
                                frep.failures.len(),
                                frep.flaky_filtered
                            );
                            for fail in &frep.failures {
                                println!(
                                    "  FAIL [{} | verified={}x] {}({}) -> {}",
                                    fail.kind,
                                    fail.repro_runs,
                                    fail.function,
                                    fail.inputs,
                                    fail.error
                                );
                                if let Some(pd) = &fail.poc_dir {
                                    println!("    PoC: {pd}/repro.py (run: sh {pd}/verify.sh)");
                                }
                            }
                        }
                        if frep.failures.is_empty() {
                            return ExitCode::SUCCESS;
                        } else {
                            return ExitCode::from(1);
                        }
                    }
                    Err(e) => {
                        eprintln!("error: {e}");
                        return ExitCode::from(2);
                    }
                }
            }
            match run_test_suite(&target) {
                Ok(rep) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        for te in &rep.type_errors {
                            eprintln!("{}", te.format_human(None));
                        }
                        for r in &rep.results {
                            if r.status == "passed" {
                                println!("  PASS  {}::{}", r.file, r.name);
                            } else {
                                println!(
                                    "  FAIL  {}::{} -> {}",
                                    r.file,
                                    r.name,
                                    r.error.as_deref().unwrap_or("")
                                );
                            }
                        }
                        println!(
                            "\nSummary: {} passed, {} failed (status={})",
                            rep.passed, rep.failed, rep.status
                        );
                    }
                    if rep.status == "ok" {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(2)
                }
            }
        }

        Commands::Context { target, json } => {
            let (file_str, symbol) = match target.rsplit_once(':') {
                Some((f, s)) if !f.is_empty() && !s.is_empty() => (f, Some(s)),
                _ => (target.as_str(), None),
            };
            let file = PathBuf::from(file_str);
            let source = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: cannot read '{}': {e}", file.display());
                    return ExitCode::from(2);
                }
            };
            let compiled = compile_source(&file, &source, false);
            let Some(hir) = compiled.hir else {
                let rep = CheckReport::new(file.display().to_string(), compiled.diagnostics);
                eprintln!("{}", rep.format_human(Some(&source)));
                return ExitCode::from(1);
            };
            let slice = slice_symbol_context(&file, symbol, &source, &hir);
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&slice).unwrap_or_default()
                );
            } else {
                println!(
                    "Context: {} (symbol={:?}, ~{}% tokens saved)",
                    slice.file, slice.target_symbol, slice.estimated_token_savings_pct
                );
                if !slice.dependency_signatures.is_empty() {
                    println!("Dependencies:");
                    for d in &slice.dependency_signatures {
                        println!("  L{}: {}", d.line, d.signature);
                    }
                }
                if !slice.caller_blast_radius.is_empty() {
                    println!("Callers (blast radius):");
                    for c in &slice.caller_blast_radius {
                        println!("  {}:L{} ({})", c.file, c.line, c.caller);
                    }
                }
                println!("---\n{}", slice.target_source);
            }
            ExitCode::SUCCESS
        }

        Commands::Schema { file, target } => {
            let source = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: cannot read '{}': {e}", file.display());
                    return ExitCode::from(2);
                }
            };
            let compiled = compile_source(&file, &source, false);
            let Some(hir) = compiled.hir else {
                let rep = CheckReport::new(file.display().to_string(), compiled.diagnostics);
                eprintln!("{}", rep.format_human(Some(&source)));
                return ExitCode::from(1);
            };
            let val = synthesize_module_schemas(&hir, SchemaTarget::parse(&target));
            println!("{}", serde_json::to_string_pretty(&val).unwrap_or_default());
            ExitCode::SUCCESS
        }

        Commands::Mcp => match run_mcp_stdio_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: mcp server failed: {e}");
                ExitCode::from(2)
            }
        },

        Commands::Explain { file, json } => {
            let source = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: cannot read '{}': {e}", file.display());
                    return ExitCode::from(2);
                }
            };
            let compiled = compile_source(&file, &source, false);
            let (Some(hir), Some(effects), Some(analysis)) =
                (compiled.hir, compiled.effects, compiled.analysis)
            else {
                let rep = CheckReport::new(file.display().to_string(), compiled.diagnostics);
                eprintln!("{}", rep.format_human(Some(&source)));
                return ExitCode::from(1);
            };
            let report = build_explain_report(&hir, &effects, &analysis);
            if json {
                println!("{}", format_explain_json(&report));
            } else {
                print!("{}", format_explain_human(&report));
            }
            ExitCode::SUCCESS
        }

        Commands::Inspect { file, target } => {
            let source = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: cannot read '{}': {e}", file.display());
                    return ExitCode::from(2);
                }
            };
            let compiled = compile_source(&file, &source, false);
            let Some(hir) = compiled.hir else {
                let rep = CheckReport::new(file.display().to_string(), compiled.diagnostics);
                eprintln!("{}", rep.format_human(Some(&source)));
                return ExitCode::from(1);
            };
            match target.as_str() {
                "py" => {
                    let pkg = emit_distributable_py_and_pyi(
                        &hir,
                        &source,
                        &compiled.lowered_parse_source,
                    );
                    println!("{}", pkg.py_source);
                    ExitCode::SUCCESS
                }
                "cpp" => {
                    let analysis = compiled.analysis.unwrap_or_default();
                    let regions = generate_cpp_regions(
                        &hir,
                        &analysis,
                        &source,
                        &compiled.lowered_parse_source,
                    );
                    if regions.is_empty() {
                        println!(
                            "// No native C++20 eligible loop regions in {}",
                            file.display()
                        );
                    } else {
                        for r in regions {
                            println!(
                                "// === Region: {} (sha={}) ===\n{}",
                                r.spec.py_name, r.spec.region_sha256, r.cpp_source
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                other => {
                    eprintln!(
                        "error: unsupported inspect target '{}' (use 'py' or 'cpp')",
                        other
                    );
                    ExitCode::from(2)
                }
            }
        }

        Commands::EmitPy { file, out_dir } => {
            if file.is_dir() {
                let mut pys_files = Vec::new();
                collect_pys_only(&file, &mut pys_files);
                pys_files.sort();
                let dest_root = out_dir.unwrap_or_else(|| file.clone());
                let mut had_err = false;
                for fp in &pys_files {
                    let Ok(source) = std::fs::read_to_string(fp) else {
                        eprintln!("error: cannot read '{}'", fp.display());
                        return ExitCode::from(2);
                    };
                    let compiled = compile_source(fp, &source, false);
                    if compiled
                        .diagnostics
                        .iter()
                        .any(|d| d.severity == Severity::Error)
                    {
                        let rep = CheckReport::new(fp.display().to_string(), compiled.diagnostics);
                        eprintln!("{}", rep.format_human(Some(&source)));
                        had_err = true;
                        continue;
                    }
                    let hir = compiled.hir.expect("HIR must exist");
                    let pkg = emit_distributable_py_and_pyi(
                        &hir,
                        &source,
                        &compiled.lowered_parse_source,
                    );
                    let rel = fp.strip_prefix(&file).unwrap_or(fp);
                    let out_base = dest_root.join(rel);
                    let py_out = out_base.with_extension("py");
                    let pyi_out = out_base.with_extension("pyi");
                    if let Some(parent) = py_out.parent() {
                        if let Err(e) = std::fs::create_dir_all(parent) {
                            eprintln!("error: failed creating output directory: {e}");
                            return ExitCode::from(2);
                        }
                    }
                    if let Err(e) = std::fs::write(&py_out, &pkg.py_source) {
                        eprintln!("error: failed writing '{}': {e}", py_out.display());
                        return ExitCode::from(2);
                    }
                    if let Err(e) = std::fs::write(&pyi_out, &pkg.pyi_stub) {
                        eprintln!("error: failed writing '{}': {e}", pyi_out.display());
                        return ExitCode::from(2);
                    }
                    println!("emitted: {}, {}", py_out.display(), pyi_out.display());
                }
                return if had_err {
                    ExitCode::from(1)
                } else {
                    ExitCode::SUCCESS
                };
            }
            let source = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: cannot read '{}': {e}", file.display());
                    return ExitCode::from(2);
                }
            };
            let compiled = compile_source(&file, &source, false);
            if compiled
                .diagnostics
                .iter()
                .any(|d| d.severity == Severity::Error)
            {
                let rep = CheckReport::new(file.display().to_string(), compiled.diagnostics);
                eprintln!("{}", rep.format_human(Some(&source)));
                return ExitCode::from(1);
            }
            let hir = compiled.hir.expect("HIR must exist");
            let pkg = emit_distributable_py_and_pyi(&hir, &source, &compiled.lowered_parse_source);
            let stem = file
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or("module");
            let dest_dir = out_dir.unwrap_or_else(|| {
                file.parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            if let Err(e) = std::fs::create_dir_all(&dest_dir) {
                eprintln!("error: failed creating output directory: {e}");
                return ExitCode::from(2);
            }
            let py_out = dest_dir.join(format!("{stem}.py"));
            let pyi_out = dest_dir.join(format!("{stem}.pyi"));
            if let Err(e) = std::fs::write(&py_out, &pkg.py_source) {
                eprintln!("error: failed writing '{}': {e}", py_out.display());
                return ExitCode::from(2);
            }
            if let Err(e) = std::fs::write(&pyi_out, &pkg.pyi_stub) {
                eprintln!("error: failed writing '{}': {e}", pyi_out.display());
                return ExitCode::from(2);
            }
            println!("emitted: {}, {}", py_out.display(), pyi_out.display());
            ExitCode::SUCCESS
        }

        Commands::Init { dir, force } => match init_project(&dir, force) {
            Ok(files) => {
                for f in files {
                    println!("created: {}", f.display());
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: init failed: {e}");
                ExitCode::from(2)
            }
        },

        Commands::Docs { llm, llm_full } => {
            if llm_full {
                print!("{}", LLMS_FULL_SPEC);
            } else if llm {
                print!("{}", LLMS_SPEC);
            } else {
                println!("Sabik (`sabik`) CLI Reference:\n");
                print!("{}", LLMS_SPEC);
            }
            ExitCode::SUCCESS
        }

        Commands::Fmt { file, check } => {
            let src = match std::fs::read_to_string(&file) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: cannot read '{}': {e}", file.display());
                    return ExitCode::from(2);
                }
            };
            let formatted = format_pys_source(&src);
            if check {
                if formatted == src {
                    println!("ok: {} is formatted", file.display());
                    return ExitCode::SUCCESS;
                } else {
                    eprintln!("needs formatting: {}", file.display());
                    return ExitCode::from(1);
                }
            }
            if let Err(e) = std::fs::write(&file, &formatted) {
                eprintln!("error: failed writing '{}': {e}", file.display());
                return ExitCode::from(2);
            }
            println!("formatted: {}", file.display());
            ExitCode::SUCCESS
        }

        Commands::Add { packages } => match add_packages(std::path::Path::new("."), &packages) {
            Ok(msg) => {
                println!("{msg}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },

        Commands::OptimizeDeps { packages, json } => {
            let cwd = std::path::Path::new(".");
            let (_, cfg) = crate::project::config::discover_project(cwd);
            match crate::runtime::pkg_aot::optimize_packages(cwd, &packages, cfg.target_cpu) {
                Ok(rep) => {
                    if json {
                        println!(
                            "{}",
                            serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".to_string())
                        );
                    } else {
                        println!(
                            "Optimized {} package(s): {} scanned, {} compiled, {} cached, {} function(s) ready in {}",
                            rep.packages.len(),
                            rep.modules_scanned,
                            rep.modules_compiled,
                            rep.modules_cached,
                            rep.functions_compiled,
                            rep.cache_dir
                        );
                        if !rep.skipped.is_empty() {
                            println!(
                                "Skipped (stdlib/native/not found): {}",
                                rep.skipped.join(", ")
                            );
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Build {
            file,
            output,
            target_cpu,
        } => {
            let out_path = output.unwrap_or_else(|| {
                let stem = file
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("pys_app");
                PathBuf::from(format!("./{stem}"))
            });
            let cpu = if target_cpu.eq_ignore_ascii_case("native") {
                TargetCpu::Native
            } else {
                TargetCpu::Portable
            };
            match build_standalone(&file, &out_path, cpu) {
                Ok(p) => {
                    println!("built: {} (target_cpu={:?})", p.display(), cpu);
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::from(1)
                }
            }
        }

        Commands::Lsp => match run_lsp_stdio_server() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("error: lsp failed: {e}");
                ExitCode::from(2)
            }
        },

        Commands::Audit { target, json } => run_audit_cmd(&target, json),

        Commands::Migrate {
            target,
            write,
            json,
        } => run_migrate_cmd(&target, write, json),
    }
}

fn run_audit_cmd(target: &Path, json: bool) -> ExitCode {
    let mut files = Vec::new();
    if target.is_dir() {
        collect_project_sources(target, true, &mut files);
        files.sort();
    } else if target.is_file() {
        files.push(target.to_path_buf());
    } else {
        eprintln!("error: target '{}' not found", target.display());
        return ExitCode::from(2);
    }

    let mut findings = Vec::new();
    for fp in &files {
        let Ok(src) = std::fs::read_to_string(fp) else {
            continue;
        };
        let compiled = compile_source(fp, &src, false);
        if let Some(effects) = compiled.effects {
            for (fname, fe) in &effects.functions {
                for eff in &fe.transitive {
                    if *eff != crate::ir::effects::EffectKind::Pure {
                        let cause = fe
                            .origins
                            .get(eff)
                            .cloned()
                            .unwrap_or_else(|| "direct".to_string());
                        findings.push(serde_json::json!({
                            "file": fp.display().to_string(),
                            "function": fname,
                            "capability": eff.as_str(),
                            "origin": cause
                        }));
                    }
                }
            }
        }
    }

    if json {
        let out = serde_json::json!({
            "target": target.display().to_string(),
            "files_scanned": files.len(),
            "findings_count": findings.len(),
            "findings": findings
        });
        println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
    } else {
        println!(
            "Sabik Audit — scanned {} file(s), found {} capability edge(s):",
            files.len(),
            findings.len()
        );
        for f in &findings {
            println!(
                "  [{}] {}:{} via {}",
                f["capability"].as_str().unwrap_or(""),
                f["file"].as_str().unwrap_or(""),
                f["function"].as_str().unwrap_or(""),
                f["origin"].as_str().unwrap_or("")
            );
        }
    }
    ExitCode::SUCCESS
}

fn run_migrate_cmd(target: &Path, write: bool, json: bool) -> ExitCode {
    let mut files = Vec::new();
    if target.is_dir() {
        collect_project_sources(target, true, &mut files);
        files.sort();
    } else if target.is_file() {
        files.push(target.to_path_buf());
    } else {
        eprintln!("error: target '{}' not found", target.display());
        return ExitCode::from(2);
    }

    let mut summary = Vec::new();
    for fp in &files {
        let Ok(src) = std::fs::read_to_string(fp) else {
            continue;
        };
        let compiled = compile_source(fp, &src, true);
        let mut patches: Vec<FixPatch> = Vec::new();
        let mut diags_with_fix = Vec::new();
        for d in &compiled.diagnostics {
            if let Some(p) = &d.fix_patch {
                patches.push(p.clone());
                diags_with_fix.push(d.clone());
            }
        }
        let applied_count = if write && !diags_with_fix.is_empty() {
            let (patched, count) = apply_fix_patches(&src, &diags_with_fix);
            if count > 0 {
                let _ = std::fs::write(fp, patched);
            }
            count
        } else {
            0
        };
        summary.push(serde_json::json!({
            "file": fp.display().to_string(),
            "patches_suggested": patches.len(),
            "patches_applied": applied_count,
            "patches": patches
        }));
    }

    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&serde_json::json!({
                "target": target.display().to_string(),
                "write": write,
                "files": summary
            }))
            .unwrap_or_default()
        );
    } else {
        for item in &summary {
            println!(
                "{}: {} patch(es) suggested{}",
                item["file"].as_str().unwrap_or(""),
                item["patches_suggested"].as_u64().unwrap_or(0),
                if write {
                    format!(
                        ", {} applied",
                        item["patches_applied"].as_u64().unwrap_or(0)
                    )
                } else {
                    " (pass --write to apply)".to_string()
                }
            );
        }
    }
    ExitCode::SUCCESS
}

fn should_skip_dir(name: &str) -> bool {
    matches!(
        name,
        ".git" | ".venv" | "target" | "__pycache__" | "node_modules" | ".pys"
    )
}

fn collect_project_sources(dir: &Path, include_all_py: bool, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let skip = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(should_skip_dir);
            if !skip {
                collect_project_sources(&p, include_all_py, out);
            }
        } else if let Some(ext) = p.extension().and_then(|e| e.to_str()) {
            if ext.eq_ignore_ascii_case("pys") {
                out.push(p);
            } else if ext.eq_ignore_ascii_case("py") {
                if include_all_py {
                    out.push(p);
                } else if let Ok(src) = std::fs::read_to_string(&p) {
                    if crate::project::config::has_strict_pragma(&src) {
                        out.push(p);
                    }
                }
            }
        }
    }
}

fn collect_pys_only(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            let skip = p
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(should_skip_dir);
            if !skip {
                collect_pys_only(&p, out);
            }
        } else if p
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("pys"))
        {
            out.push(p);
        }
    }
}
