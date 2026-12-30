use crate::codegen::cpp_gen::GeneratedCppRegion;
use crate::project::cache_db::{sha256_hex, IncrementalCache};
use crate::project::config::TargetCpu;
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(unix)]
use std::sync::OnceLock;

static BUILD_NONCE: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
pub fn detect_python_include_dirs() -> Vec<PathBuf> {
    if std::env::var("SABIK_NO_CAPI").as_deref() == Ok("1") {
        return Vec::new();
    }
    if let Ok(raw) = std::env::var("SABIK_PYTHON_INCLUDE") {
        let dirs: Vec<PathBuf> = std::env::split_paths(&raw)
            .filter(|p| !p.as_os_str().is_empty() && p.is_dir())
            .collect();
        if dirs.iter().any(|d| d.join("Python.h").is_file()) {
            return dirs;
        }
        return Vec::new();
    }
    static INC: OnceLock<Vec<PathBuf>> = OnceLock::new();
    INC.get_or_init(|| {
        let py = std::env::var("PYO3_PYTHON").unwrap_or_else(|_| "python3".to_string());
        let out = match Command::new(&py)
            .args([
                "-c",
                "import sysconfig; print(sysconfig.get_path('include') or ''); print(sysconfig.get_path('platinclude') or '')",
            ])
            .output()
        {
            Ok(o) if o.status.success() => o,
            _ => return Vec::new(),
        };
        let mut dirs: Vec<PathBuf> = Vec::new();
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let p = PathBuf::from(trimmed);
            if p.is_dir() && !dirs.contains(&p) {
                dirs.push(p);
            }
        }
        if dirs.iter().any(|d| d.join("Python.h").is_file()) {
            dirs
        } else {
            Vec::new()
        }
    })
    .clone()
}

#[cfg(not(unix))]
pub fn detect_python_include_dirs() -> Vec<PathBuf> {
    Vec::new()
}

/// Returns `true` when CPython development headers (`Python.h`) are available for
/// compiling `METH_FASTCALL` shims, native `PyTypeObject` classes, `dict[K, V]`
/// boundaries, and general C-API compiled functions.
pub fn has_python_headers() -> bool {
    !detect_python_include_dirs().is_empty()
}

#[derive(Debug, Clone)]
pub struct CppToolchain {
    pub program: String,
    pub extra_args: Vec<String>,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompiledArtifact {
    pub py_name: String,
    pub c_symbol: String,
    pub so_path: PathBuf,
    pub cache_hit: bool,
    pub compiler_id: String,
}

/// Auto-detect C++20 compiler in empirically measured speed order:
/// `SABIK_CXX`/`PYS_CXX` env override -> `g++` (130ms) -> `clang++` (280ms) -> `zig c++`.
/// Returns `None` if `SABIK_NO_CXX=1`, `PYS_NO_CXX=1`, or no compiler is installed (graceful Tier-3 Python fallback!).
pub fn detect_cxx() -> Option<CppToolchain> {
    if std::env::var("SABIK_NO_CXX").as_deref() == Ok("1")
        || std::env::var("PYS_NO_CXX").as_deref() == Ok("1")
    {
        return None;
    }
    if let Ok(custom) = std::env::var("SABIK_CXX").or_else(|_| std::env::var("PYS_CXX")) {
        if !custom.trim().is_empty() {
            return Some(CppToolchain {
                program: custom.clone(),
                extra_args: vec![],
                id: custom,
            });
        }
    }
    for (prog, extra) in [
        ("g++", vec![]),
        ("clang++", vec![]),
        ("zig", vec!["c++".to_string()]),
    ] {
        let mut cmd = Command::new(prog);
        cmd.args(&extra).arg("--version");
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                let first_line = String::from_utf8_lossy(&out.stdout)
                    .lines()
                    .next()
                    .unwrap_or(prog)
                    .to_string();
                return Some(CppToolchain {
                    program: prog.to_string(),
                    extra_args: extra,
                    id: first_line,
                });
            }
        }
    }
    None
}

fn cpu_fingerprint(target: TargetCpu) -> String {
    match target {
        TargetCpu::Portable => "portable-x86_64".to_string(),
        TargetCpu::Native => format!("native-{}", std::env::consts::ARCH),
    }
}

/// Compile or load cached `.so` artifact for a single native region (`~/.sabik/cache/<cpu_fp>_<sha256>/`).
/// Per-region caching guarantees `0ms` recompilation when caller glue (`main()`) changes!
pub fn compile_or_load_region(
    region: &GeneratedCppRegion,
    target_cpu: TargetCpu,
) -> Result<Option<CompiledArtifact>> {
    let cpu_fp = cpu_fingerprint(target_cpu);
    let compiler = detect_cxx();
    let compiler_id = compiler
        .as_ref()
        .map(|c| c.id.as_str())
        .unwrap_or("prebuilt-only");

    let py_includes = detect_python_include_dirs();
    if region.spec.requires_python_h && py_includes.is_empty() {
        return Ok(None);
    }
    let capi_tag = if !py_includes.is_empty() {
        "capi"
    } else {
        "nocapi"
    };
    let key_input = format!(
        "v19|{}|{}|{}|{}|{}",
        cpu_fp,
        capi_tag,
        if region.spec.fast_math {
            "fast"
        } else {
            "strict-fp"
        },
        compiler_id,
        region.cpp_source
    );
    let hash = sha256_hex(key_input.as_bytes());
    let dir = IncrementalCache::cache_root().join(format!("{}_{}", cpu_fp, &hash[..24]));
    let lib_name = if cfg!(windows) {
        "libregion.dll"
    } else {
        "libregion.so"
    };
    let so_path = dir.join(lib_name);

    // Tier 1: Cached precompiled `.so` exists -> instant load even on compiler-less hosts!
    if so_path.is_file() {
        return Ok(Some(CompiledArtifact {
            py_name: region.spec.py_name.clone(),
            c_symbol: region.spec.c_symbol.clone(),
            so_path,
            cache_hit: true,
            compiler_id: compiler_id.to_string(),
        }));
    }

    // Tier 3: No C++ compiler installed -> graceful zero-error fallback to Python!
    let Some(cxx) = compiler else {
        return Ok(None);
    };

    // Tier 2: Compile C++20 shared library with `-ffp-contract=off` (unless `@fast_math`)
    // Write to unique per-process/thread temp paths and atomically rename to `so_path`
    // so concurrent readers/processes never `dlopen()` a partially-linked ELF binary.
    std::fs::create_dir_all(&dir)?;
    let seq = BUILD_NONCE.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let cpp_path = dir.join(format!("region.{pid}.{seq}.cpp"));
    let tmp_ext = if cfg!(windows) { "dll.tmp" } else { "so.tmp" };
    let tmp_so_path = dir.join(format!("libregion.{pid}.{seq}.{tmp_ext}"));
    std::fs::write(&cpp_path, &region.cpp_source)?;

    let mut cmd = Command::new(&cxx.program);
    cmd.args(&cxx.extra_args)
        .arg("-std=c++20")
        .arg("-O3")
        .arg("-pthread")
        .arg("-shared")
        .arg("-fPIC");

    if target_cpu == TargetCpu::Native {
        cmd.arg("-march=native");
    }
    if !region.spec.fast_math {
        cmd.arg("-ffp-contract=off");
    }
    if cfg!(windows) {
        cmd.arg("-static-libgcc").arg("-static-libstdc++");
    }
    if !py_includes.is_empty() {
        cmd.arg("-DSABIK_HAS_PYTHON_H");
        for inc_dir in &py_includes {
            cmd.arg(format!("-I{}", inc_dir.display()));
        }
        if cfg!(target_os = "macos") {
            cmd.arg("-undefined").arg("dynamic_lookup");
        }
    }

    cmd.arg(&cpp_path).arg("-o").arg(&tmp_so_path);

    let out = cmd.output()?;
    let _ = std::fs::remove_file(&cpp_path);
    if !out.status.success() {
        let _ = std::fs::remove_file(&tmp_so_path);
        return Ok(None);
    }

    if let Err(err) = std::fs::rename(&tmp_so_path, &so_path) {
        let _ = std::fs::remove_file(&tmp_so_path);
        if !so_path.is_file() {
            return Err(err.into());
        }
    }

    Ok(Some(CompiledArtifact {
        py_name: region.spec.py_name.clone(),
        c_symbol: region.spec.c_symbol.clone(),
        so_path,
        cache_hit: false,
        compiler_id: cxx.id,
    }))
}

/// Compile or load multiple C++20 regions concurrently using a bounded worker pool
/// (`available_parallelism().clamp(1, 8)`), preserving input region order.
/// Safe because `compile_or_load_region` writes to unique `pid.seq` temp paths and
/// atomically renames into `libregion.so`. Bounding workers prevents OOM spikes when
/// compiling large uncached files with dozens or hundreds of native regions.
pub fn compile_regions_parallel(
    regions: &[GeneratedCppRegion],
    target_cpu: TargetCpu,
) -> Vec<(crate::codegen::abi::NativeFuncSpec, CompiledArtifact)> {
    if regions.len() <= 1 {
        return regions
            .iter()
            .filter_map(|r| {
                compile_or_load_region(r, target_cpu)
                    .ok()
                    .flatten()
                    .map(|art| (r.spec.clone(), art))
            })
            .collect();
    }
    let workers = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .clamp(1, 8)
        .min(regions.len());
    let next_idx = std::sync::atomic::AtomicUsize::new(0);
    let slots: Vec<
        std::sync::Mutex<Option<(crate::codegen::abi::NativeFuncSpec, CompiledArtifact)>>,
    > = (0..regions.len())
        .map(|_| std::sync::Mutex::new(None))
        .collect();
    std::thread::scope(|s| {
        for _ in 0..workers {
            s.spawn(|| loop {
                let idx = next_idx.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if idx >= regions.len() {
                    break;
                }
                let r = &regions[idx];
                if let Some(art) = compile_or_load_region(r, target_cpu).ok().flatten() {
                    if let Ok(mut guard) = slots[idx].lock() {
                        *guard = Some((r.spec.clone(), art));
                    }
                }
            });
        }
    });
    slots
        .into_iter()
        .filter_map(|m| m.into_inner().ok().flatten())
        .collect()
}
