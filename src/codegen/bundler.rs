use crate::backend_py::transformer::emit_runtime_python;
use crate::codegen::bridge::{build_native_bridge, merge_native_bridge_into_python};
use crate::codegen::compiler::compile_regions_parallel;
use crate::codegen::cpp_gen::generate_cpp_regions;
use crate::diagnostics::{CheckReport, Severity};
use crate::frontend::compile_source;
use crate::frontend::stubs::StubLoader;
use crate::ir::hir::HirImport;
use crate::project::cache_db::sha256_hex;
use crate::project::config::{discover_project, TargetCpu};
use anyhow::{bail, Context, Result};
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn shared_lib_ext(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            if cfg!(windows) {
                "dll".to_string()
            } else if cfg!(target_os = "macos") {
                "dylib".to_string()
            } else {
                "so".to_string()
            }
        })
}

fn register_and_rewrite_blobs(
    py_source: &mut String,
    blobs: &mut Vec<(String, String, String, String)>,
    seen_orig: &mut HashSet<String>,
    compiled_pairs: &[(
        crate::codegen::abi::NativeFuncSpec,
        crate::codegen::compiler::CompiledArtifact,
    )],
) {
    for (_, art) in compiled_pairs {
        let orig_path_str = art.so_path.display().to_string();
        if let Ok(so_bytes) = std::fs::read(&art.so_path) {
            let so_sha = sha256_hex(&so_bytes)[..16].to_string();
            let ext = shared_lib_ext(&art.so_path);
            let b64 = base64_encode(&so_bytes);
            if seen_orig.insert(orig_path_str.clone()) {
                blobs.push((
                    orig_path_str.clone(),
                    so_sha.clone(),
                    ext.clone(),
                    b64.clone(),
                ));
            }
            let quoted_orig = format!("{:?}", orig_path_str);
            let replacement = format!("_pys_extract_so({:?}, {:?}, {:?})", so_sha, ext, b64);
            *py_source = py_source.replace(&quoted_orig, &replacement);
        }
    }
}

fn collect_bundled_local_pys_deps(
    entry_file: &Path,
    project_root: &Path,
    target_cpu: TargetCpu,
    initial_imports: &[HirImport],
    blobs: &mut Vec<(String, String, String, String)>,
    seen_orig: &mut HashSet<String>,
) -> Result<BTreeMap<String, (bool, String)>> {
    let entry_dir = entry_file
        .parent()
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));
    let mut visited = HashSet::new();
    if let Ok(canon) = std::fs::canonicalize(entry_file) {
        visited.insert(canon);
    }

    let mut modules: BTreeMap<String, (bool, String)> = BTreeMap::new();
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
        let compiled = compile_source(&dep_path, &dep_src, false);
        if compiled
            .diagnostics
            .iter()
            .any(|d| d.severity == Severity::Error)
        {
            let rep = CheckReport::new(dep_path.display().to_string(), compiled.diagnostics);
            bail!(
                "Build aborted due to compile errors in '{}':\n{}",
                dep_path.display(),
                rep.format_human(Some(&dep_src))
            );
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
        register_and_rewrite_blobs(&mut dep_py, blobs, seen_orig, &dep_pairs);
        if !dep_py.ends_with('\n') {
            dep_py.push('\n');
        }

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

        // Synthesize empty parent package entries if not yet present
        let parent_len = rel_parts.len().saturating_sub(1);
        for i in 1..=parent_len {
            let pkg_name = rel_parts[..i].join(".");
            modules
                .entry(pkg_name)
                .or_insert_with(|| (true, String::new()));
        }

        let full_mod_name = rel_parts.join(".");
        modules.insert(full_mod_name, (is_pkg_init, dep_py));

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

    Ok(modules)
}

/// Build a portable, self-contained executable (`sabik build <file> -o <out>`).
/// - Defaults to `TargetCpu::Portable` SIMD so deployed binaries never `SIGILL` on older CPUs.
/// - Embeds compiled native libraries (`.so`/`.dylib`/`.dll`) directly inside the output artifact,
///   extracting atomically into `~/.sabik/runtime/sabik_lib_<sha>.<ext>` on target machines.
/// - Recursively bundles local imported `.pys` modules (and packages) via an in-memory `sys.meta_path` loader.
pub fn build_standalone(file: &Path, output: &Path, target_cpu: TargetCpu) -> Result<PathBuf> {
    let source = std::fs::read_to_string(file)
        .with_context(|| format!("Failed to read '{}'", file.display()))?;
    let (project_root, _) = discover_project(file);
    let compiled = compile_source(file, &source, false);
    if compiled
        .diagnostics
        .iter()
        .any(|d| d.severity == Severity::Error)
    {
        let rep = CheckReport::new(file.display().to_string(), compiled.diagnostics);
        bail!(
            "Build aborted due to compile errors:\n{}",
            rep.format_human(Some(&source))
        );
    }

    let hir = compiled.hir.expect("HIR exists");
    let analysis = compiled.analysis.unwrap_or_default();
    let transformed = emit_runtime_python(&hir, &source, &compiled.lowered_parse_source);

    let regions = generate_cpp_regions(&hir, &analysis, &source, &compiled.lowered_parse_source);
    let compiled_pairs = compile_regions_parallel(&regions, target_cpu);
    let bridge = build_native_bridge(&file.display().to_string(), &compiled_pairs);

    let mut embedded_blobs: Vec<(String, String, String, String)> = Vec::new();
    let mut seen_orig = HashSet::new();
    let mut portable_bridge_header = bridge.header_code;
    register_and_rewrite_blobs(
        &mut portable_bridge_header,
        &mut embedded_blobs,
        &mut seen_orig,
        &compiled_pairs,
    );

    let bundled_modules = collect_bundled_local_pys_deps(
        file,
        &project_root,
        target_cpu,
        &hir.imports,
        &mut embedded_blobs,
        &mut seen_orig,
    )?;

    let mut embed_prelude = String::new();
    if !embedded_blobs.is_empty() {
        embed_prelude.push_str(
            r#"import base64 as _pys_b64, hashlib as _pys_hl, os as _pys_os, stat as _pys_stat, tempfile as _pys_tmp, threading as _pys_thr
def _pys_extract_so(sha, ext, b64_data):
    rt_dir = _pys_os.path.join(_pys_os.path.expanduser('~'), '.sabik', 'runtime')
    try:
        _pys_os.makedirs(rt_dir, mode=0o700, exist_ok=True)
    except OSError:
        uid = getattr(_pys_os, 'getuid', lambda: 0)()
        rt_dir = _pys_os.path.join(_pys_tmp.gettempdir(), f'sabik-runtime-{uid}')
        try:
            _pys_os.makedirs(rt_dir, mode=0o700, exist_ok=True)
        except OSError:
            rt_dir = _pys_tmp.mkdtemp(prefix='sabik-rt-')
        if hasattr(_pys_os, 'getuid'):
            st = _pys_os.lstat(rt_dir)
            if not _pys_stat.S_ISDIR(st.st_mode) or st.st_uid != uid:
                rt_dir = _pys_tmp.mkdtemp(prefix='sabik-rt-')
    so_path = _pys_os.path.join(rt_dir, f'sabik_lib_{sha}.{ext}')
    need_write = not _pys_os.path.isfile(so_path)
    if not need_write:
        try:
            with open(so_path, 'rb') as _ef:
                need_write = (_pys_hl.sha256(_ef.read()).hexdigest()[:16] != sha)
        except OSError:
            need_write = True
    if need_write:
        tmp_path = f'{so_path}.{_pys_os.getpid()}.{_pys_thr.get_ident()}.tmp'
        with open(tmp_path, 'wb') as f:
            f.write(_pys_b64.b64decode(b64_data))
        try:
            _pys_os.replace(tmp_path, so_path)
        except OSError:
            try: _pys_os.remove(tmp_path)
            except OSError: pass
            if not _pys_os.path.isfile(so_path): raise
    return so_path
"#,
        );
    }

    if !bundled_modules.is_empty() {
        embed_prelude.push_str(
            "import importlib.abc as _pys_iabc, importlib.util as _pys_iutil, sys as _pys_sys\n",
        );
        embed_prelude.push_str("_PYS_BUNDLED_MODULES = {\n");
        for (mod_name, (is_pkg, mod_src)) in &bundled_modules {
            let py_bool = if *is_pkg { "True" } else { "False" };
            let src_b64 = base64_encode(mod_src.as_bytes());
            embed_prelude.push_str(&format!("    {mod_name:?}: ({py_bool}, {src_b64:?}),\n"));
        }
        embed_prelude.push_str("}\n");
        let has_extract = !embedded_blobs.is_empty();
        embed_prelude.push_str(
            r#"class _PysBundleLoader(_pys_iabc.Loader):
    def __init__(self, fullname, is_pkg, src_b64):
        self._fullname = fullname
        self._is_pkg = is_pkg
        self._src_b64 = src_b64
    def create_module(self, spec):
        return None
    def exec_module(self, module):
"#,
        );
        if has_extract {
            embed_prelude
                .push_str("        module.__dict__['_pys_extract_so'] = _pys_extract_so\n");
        }
        embed_prelude.push_str(
            r#"        if self._is_pkg:
            module.__path__ = [f'<sabik-bundle:{self._fullname}>']
        src = __import__('base64').b64decode(self._src_b64).decode('utf-8')
        exec(compile(src, f'<sabik-bundle:{self._fullname}>', 'exec'), module.__dict__)
class _PysBundleFinder(_pys_iabc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):
        entry = _PYS_BUNDLED_MODULES.get(fullname)
        if entry is None:
            return None
        is_pkg, src_b64 = entry
        return _pys_iutil.spec_from_loader(fullname, _PysBundleLoader(fullname, is_pkg, src_b64), is_package=is_pkg)
_pys_sys.meta_path.insert(0, _PysBundleFinder())
"#,
        );
    }

    let mut payload = String::from("#!/usr/bin/env python3\n");
    let body_no_future = transformed
        .python_source
        .strip_prefix("from __future__ import annotations\n")
        .unwrap_or(&transformed.python_source);
    if transformed
        .python_source
        .starts_with("from __future__ import annotations\n")
    {
        payload.push_str("from __future__ import annotations\n");
    }
    payload.push_str(&embed_prelude);
    payload.push_str(&portable_bridge_header);

    if !bridge.post_def_bindings.is_empty() {
        let mut lines: Vec<String> = body_no_future.lines().map(|l| l.to_string()).collect();
        let header_offset = transformed.header_line_count.saturating_sub(
            if transformed
                .python_source
                .starts_with("from __future__ import annotations\n")
            {
                1
            } else {
                0
            },
        );
        let mut insertions: Vec<(usize, String)> = Vec::new();
        for (py_name, bind_stmt) in &bridge.post_def_bindings {
            if let Some(hf) = hir.get_function(py_name) {
                let idx = (header_offset + hf.end_line).min(lines.len());
                insertions.push((idx, bind_stmt.clone()));
            }
        }
        insertions.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (idx, stmt) in insertions {
            lines.insert(idx, stmt);
        }
        payload.push_str(&lines.join("\n"));
        payload.push('\n');
    } else {
        payload.push_str(body_no_future);
    }

    if let Some(parent) = output.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(output, &payload)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(output)?.permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(output, perms)?;
    }

    Ok(output.to_path_buf())
}
