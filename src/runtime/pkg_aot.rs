use crate::codegen::abi::RegionKind;
use crate::codegen::compiler::compile_regions_parallel;
use crate::codegen::cpp_gen::generate_cpp_regions;
use crate::frontend::compile_source;
use crate::project::cache_db::{sha256_hex, IncrementalCache};
use crate::project::config::{resolve_python_interpreter, TargetCpu};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkgAotEntry {
    pub py_name: String,
    pub kind: String, // "pure" | "capi"
    pub c_symbol: String,
    pub so_path: String,
    pub param_count: usize,
    pub param_names: Vec<String>,
    pub requires_python_h: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkgAotManifest {
    pub module_name: String,
    pub orig_path: String,
    pub orig_sha256: String,
    pub entries: Vec<PkgAotEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PkgAotReport {
    pub cache_dir: String,
    pub packages: Vec<String>,
    pub modules_scanned: usize,
    pub modules_cached: usize,
    pub modules_compiled: usize,
    pub functions_compiled: usize,
    pub skipped: Vec<String>,
}

/// Detect the Python major.minor version tag (e.g. `py314`) for ABI-safe package AOT caching.
pub fn python_abi_tag(python_bin: &Path) -> String {
    let out = Command::new(python_bin)
        .args([
            "-c",
            "import sys; print(f'py{sys.version_info.major}{sys.version_info.minor}')",
        ])
        .output();
    match out {
        Ok(o) if o.status.success() => {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if s.is_empty() {
                "py3".to_string()
            } else {
                s
            }
        }
        _ => "py3".to_string(),
    }
}

pub fn pkg_aot_cache_dir(python_bin: &Path) -> PathBuf {
    let capi_tag = if crate::codegen::compiler::has_python_headers() {
        "capi"
    } else {
        "nocapi"
    };
    IncrementalCache::cache_root()
        .join("pkg_aot")
        .join(format!("{}_v2_{capi_tag}", python_abi_tag(python_bin)))
}

/// Locate pure-Python `.py` files belonging to `pkg_name` via the active Python interpreter.
/// Skips stdlib packages and C/Rust extension modules (`.so` / `.pyd`).
fn discover_package_py_files(python_bin: &Path, pkg_name: &str) -> Result<Vec<(String, PathBuf)>> {
    let script = r#"
import importlib.util, json, os, sys
pkg = sys.argv[1]
spec = importlib.util.find_spec(pkg)
if spec is None:
    print(json.dumps({"error": "not_found"}))
    sys.exit(0)
origin = spec.origin
if not origin or origin in ("built-in", "frozen"):
    print(json.dumps({"error": "builtin"}))
    sys.exit(0)
if origin.endswith((".so", ".pyd", ".dylib")):
    print(json.dumps({"error": "native_ext"}))
    sys.exit(0)
stdlib = os.path.realpath(os.path.dirname(os.__file__))
orig_real = os.path.realpath(origin)
# Skip stdlib modules (allow site-packages / dist-packages)
if orig_real.startswith(stdlib + os.sep) and "site-packages" not in orig_real and "dist-packages" not in orig_real:
    print(json.dumps({"error": "stdlib"}))
    sys.exit(0)
out = []
if spec.submodule_search_locations:
    root = os.path.dirname(origin)
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in ("__pycache__", "tests", "test")]
        for fn in sorted(filenames):
            if not fn.endswith(".py"):
                continue
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, root)
            parts = rel[:-3].split(os.sep)
            if parts[-1] == "__init__":
                parts = parts[:-1]
            mod = pkg if not parts else pkg + "." + ".".join(parts)
            out.append([mod, fp])
elif origin.endswith(".py"):
    out.append([pkg, origin])
print(json.dumps({"files": out}))
"#;
    let out = Command::new(python_bin)
        .args(["-c", script, pkg_name])
        .output()?;
    if !out.status.success() {
        return Ok(Vec::new());
    }
    let val: serde_json::Value = match serde_json::from_slice(&out.stdout) {
        Ok(v) => v,
        Err(_) => return Ok(Vec::new()),
    };
    let Some(arr) = val.get("files").and_then(|v| v.as_array()) else {
        return Ok(Vec::new());
    };
    let mut files = Vec::with_capacity(arr.len());
    for item in arr {
        if let (Some(m), Some(p)) = (
            item.get(0).and_then(|v| v.as_str()),
            item.get(1).and_then(|v| v.as_str()),
        ) {
            files.push((m.to_string(), PathBuf::from(p)));
        }
    }
    Ok(files)
}

fn manifest_path(cache_dir: &Path, mod_name: &str) -> PathBuf {
    let safe: String = mod_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '.' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    cache_dir.join(format!("{safe}.json"))
}

/// AOT-compile pure-Python functions (both `PureFunction` and `CapiFunction`) across one
/// or more packages into `~/.sabik/cache/pkg_aot/<py_ver>/`, keyed by source SHA-256.
/// Third-party `TopLoop` and `NativeClass` replacements are intentionally skipped so
/// module-init side effects, `isinstance`, metaclasses, and subclassing remain 100% intact.
pub fn optimize_packages(
    project_root: &Path,
    packages: &[String],
    target_cpu: TargetCpu,
) -> Result<PkgAotReport> {
    let python_bin = resolve_python_interpreter(project_root);
    let cache_dir = pkg_aot_cache_dir(&python_bin);
    std::fs::create_dir_all(&cache_dir)?;

    let mut report = PkgAotReport {
        cache_dir: cache_dir.display().to_string(),
        packages: packages.to_vec(),
        modules_scanned: 0,
        modules_cached: 0,
        modules_compiled: 0,
        functions_compiled: 0,
        skipped: Vec::new(),
    };

    let mut seen_mods = BTreeSet::new();
    for pkg in packages {
        let pkg_clean = pkg.trim();
        if pkg_clean.is_empty() {
            continue;
        }
        let files = discover_package_py_files(&python_bin, pkg_clean)?;
        if files.is_empty() {
            report.skipped.push(pkg_clean.to_string());
            continue;
        }
        for (mod_name, py_path) in files {
            if !seen_mods.insert(mod_name.clone()) {
                continue;
            }
            report.modules_scanned += 1;
            let Ok(src) = std::fs::read_to_string(&py_path) else {
                continue;
            };
            let orig_sha = sha256_hex(src.as_bytes());
            let mpath = manifest_path(&cache_dir, &mod_name);

            // Instant cache hit when source SHA-256 and all `.so` files still match
            if mpath.is_file() {
                if let Ok(raw) = std::fs::read_to_string(&mpath) {
                    if let Ok(existing) = serde_json::from_str::<PkgAotManifest>(&raw) {
                        if existing.orig_sha256 == orig_sha
                            && existing
                                .entries
                                .iter()
                                .all(|e| Path::new(&e.so_path).is_file())
                        {
                            report.modules_cached += 1;
                            report.functions_compiled += existing.entries.len();
                            continue;
                        }
                    }
                }
            }

            // Compile module non-strictly solely to extract HIR + region analysis
            let compiled = compile_source(&py_path, &src, false);
            let Some(hir) = compiled.hir else {
                continue;
            };
            let analysis = compiled.analysis.unwrap_or_default();
            let all_regions =
                generate_cpp_regions(&hir, &analysis, &src, &compiled.lowered_parse_source);

            // Keep ONLY safe function regions (`PureFunction` + `CapiFunction`).
            // Skip `TopLoop` (module-init side effects) and `NativeClass` (safe `isinstance`/subclassing).
            let safe_regions: Vec<_> = all_regions
                .into_iter()
                .filter(|r| {
                    matches!(
                        r.spec.kind,
                        RegionKind::PureFunction | RegionKind::CapiFunction
                    ) && !r.spec.params.iter().any(|p| p.mutates)
                        && !r.spec.py_name.starts_with("__")
                })
                .collect();

            if safe_regions.is_empty() {
                // Still record empty manifest so repeated runs skip scanning cleanly
                let manifest = PkgAotManifest {
                    module_name: mod_name,
                    orig_path: py_path.display().to_string(),
                    orig_sha256: orig_sha,
                    entries: Vec::new(),
                };
                let _ = std::fs::write(&mpath, serde_json::to_string(&manifest)?);
                continue;
            }

            let compiled_pairs = compile_regions_parallel(&safe_regions, target_cpu);
            let mut entries = Vec::with_capacity(compiled_pairs.len());
            for (spec, art) in compiled_pairs {
                let kind_str = match spec.kind {
                    RegionKind::CapiFunction => "capi",
                    _ => "pure",
                };
                // Skip pure functions that only have ctypes ABI and require struct/tuple/vec marshaling
                // unless they are C-API fastcall compatible
                if kind_str == "pure"
                    && spec
                        .params
                        .iter()
                        .any(|p| matches!(p.ty, crate::codegen::abi::NativeType::SliceStruct(_)))
                {
                    continue;
                }
                entries.push(PkgAotEntry {
                    py_name: spec.py_name.clone(),
                    kind: kind_str.to_string(),
                    c_symbol: art.c_symbol.clone(),
                    so_path: art.so_path.display().to_string(),
                    param_count: spec.params.len(),
                    param_names: spec.params.iter().map(|p| p.name.clone()).collect(),
                    requires_python_h: spec.requires_python_h,
                });
            }

            report.modules_compiled += 1;
            report.functions_compiled += entries.len();
            let manifest = PkgAotManifest {
                module_name: mod_name,
                orig_path: py_path.display().to_string(),
                orig_sha256: orig_sha,
                entries,
            };
            std::fs::write(&mpath, serde_json::to_string(&manifest)?)?;
        }
    }

    Ok(report)
}

/// Emit a safe `sys.meta_path` hot-patching import hook that executes each module's original
/// Python loader first (preserving 100% of `__file__`, `__package__`, `__spec__`, relative imports,
/// metaclasses, and `inspect.getsource`), verifies SHA-256 freshness, and then patches only
/// compiled pure/C-API functions onto `module.__dict__` with full fallback to the original function.
pub fn build_pkg_aot_hook_code(cache_dir: &Path) -> String {
    let dir_str = cache_dir.display().to_string();
    format!(
        r#"
def _sabik_install_pkg_aot():
    import hashlib as _hl, importlib.abc as _iabc, importlib.machinery as _imach, importlib.util as _iu, json as _json, os as _os, sys as _sys
    _cdir = {dir_str:?}
    if not _os.path.isdir(_cdir):
        return
    def _safe_mpath(fullname):
        _s = "".join(c if (c.isalnum() or c in "_.-") else "_" for c in fullname)
        return _os.path.join(_cdir, _s + ".json")
    def _sha256_file(path):
        try:
            with open(path, "rb") as _f:
                return _hl.sha256(_f.read()).hexdigest()
        except OSError:
            return None
    def _patch_module(mod, manifest):
        for _ent in manifest.get("entries", ()):
            _fn_name = _ent.get("py_name")
            _so = _ent.get("so_path")
            _sym = _ent.get("c_symbol")
            _kind = _ent.get("kind")
            if not _fn_name or not _so or not _sym or not _os.path.isfile(_so):
                continue
            _fb = mod.__dict__.get(_fn_name)
            if not callable(_fb) or getattr(_fb, "_sabik_aot", False):
                continue
            try:
                if _kind == "capi":
                    _mname = "pys_capi_" + _sym
                    _sp = _iu.spec_from_file_location(_mname, _so)
                    if _sp is None or _sp.loader is None:
                        continue
                    _ext = _iu.module_from_spec(_sp)
                    _sp.loader.exec_module(_ext)
                    _cf = _ext.bind(mod.__dict__)
                    def _mk_capi(_orig, _compiled):
                        def _w(*_a, **_kw):
                            if _kw:
                                return _orig(*_a, **_kw)
                            _r = _compiled(*_a)
                            if _r is NotImplemented:
                                return _orig(*_a)
                            return _r
                        _w.__name__ = getattr(_orig, "__name__", _fn_name)
                        _w.__doc__ = getattr(_orig, "__doc__", None)
                        _w.__qualname__ = getattr(_orig, "__qualname__", _fn_name)
                        _w.__module__ = getattr(_orig, "__module__", mod.__name__)
                        _w._sabik_aot = True
                        return _w
                    mod.__dict__[_fn_name] = _mk_capi(_fb, _cf)
                else:
                    _mname = "pys_ext_" + _sym
                    _sp = _iu.spec_from_file_location(_mname, _so)
                    if _sp is None or _sp.loader is None:
                        continue
                    _ext = _iu.module_from_spec(_sp)
                    _sp.loader.exec_module(_ext)
                    _fc = _ext.call
                    def _mk_pure(_orig, _compiled):
                        def _w(*_a, **_kw):
                            if _kw:
                                return _orig(*_a, **_kw)
                            _r = _compiled(*_a)
                            if _r is NotImplemented:
                                return _orig(*_a)
                            return _r
                        _w.__name__ = getattr(_orig, "__name__", _fn_name)
                        _w.__doc__ = getattr(_orig, "__doc__", None)
                        _w.__qualname__ = getattr(_orig, "__qualname__", _fn_name)
                        _w.__module__ = getattr(_orig, "__module__", mod.__name__)
                        _w._sabik_aot = True
                        return _w
                    mod.__dict__[_fn_name] = _mk_pure(_fb, _fc)
            except (ImportError, OSError, AttributeError, TypeError):
                pass
    class _SabikPkgAotLoader(_iabc.Loader):
        def __init__(self, orig_loader, manifest):
            self._orig = orig_loader
            self._manifest = manifest
        def create_module(self, spec):
            if hasattr(self._orig, "create_module"):
                return self._orig.create_module(spec)
            return None
        def exec_module(self, module):
            self._orig.exec_module(module)
            _patch_module(module, self._manifest)
        def get_source(self, fullname):
            if hasattr(self._orig, "get_source"):
                return self._orig.get_source(fullname)
            return None
    class _SabikPkgAotFinder(_iabc.MetaPathFinder):
        def __init__(self):
            self._busy = False
        def find_spec(self, fullname, path, target=None):
            if self._busy:
                return None
            _mp = _safe_mpath(fullname)
            if not _os.path.isfile(_mp):
                return None
            self._busy = True
            try:
                _spec = _imach.PathFinder.find_spec(fullname, path, target)
                if _spec is None or _spec.loader is None or not _spec.origin:
                    return _spec
                with open(_mp, "r", encoding="utf-8") as _f:
                    _man = _json.load(_f)
                if not _man.get("entries"):
                    return _spec
                if _sha256_file(_spec.origin) != _man.get("orig_sha256"):
                    return _spec
                _spec.loader = _SabikPkgAotLoader(_spec.loader, _man)
                return _spec
            except (OSError, ValueError, KeyError):
                return None
            finally:
                self._busy = False
    if not any(type(f).__name__ == "_SabikPkgAotFinder" for f in _sys.meta_path):
        _sys.meta_path.insert(0, _SabikPkgAotFinder())
_sabik_install_pkg_aot()
"#
    )
}
