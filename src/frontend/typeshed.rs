use crate::frontend::stubs::{parse_stub_source, ModuleExportStub};
use crate::frontend::types::PysType;
use flate2::read::GzDecoder;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};
use tar::Archive;

static TYPESHED_ARCHIVE: &[u8] = include_bytes!("../../assets/typeshed_stdlib.tar.gz");

static TYPESHED_SOURCES: OnceLock<HashMap<String, (String, bool)>> = OnceLock::new();
static TYPESHED_STUB_CACHE: OnceLock<Mutex<HashMap<String, Option<ModuleExportStub>>>> =
    OnceLock::new();

fn sources_map() -> &'static HashMap<String, (String, bool)> {
    TYPESHED_SOURCES.get_or_init(|| {
        let mut map = HashMap::new();
        let gz = GzDecoder::new(TYPESHED_ARCHIVE);
        let mut archive = Archive::new(gz);
        let Ok(entries) = archive.entries() else {
            return map;
        };
        for entry in entries.flatten() {
            let Ok(path) = entry.path() else {
                continue;
            };
            let rel = path.to_string_lossy().replace('\\', "/");
            if !rel.ends_with(".pyi") {
                continue;
            }
            let (mod_name, is_pkg) = if let Some(stripped) = rel.strip_suffix("/__init__.pyi") {
                (stripped.replace('/', "."), true)
            } else if let Some(stripped) = rel.strip_suffix(".pyi") {
                (stripped.replace('/', "."), false)
            } else {
                continue;
            };
            let mut content = String::new();
            let mut reader = entry;
            if reader.read_to_string(&mut content).is_ok() {
                map.insert(mod_name, (content, is_pkg));
            }
        }
        map
    })
}

fn stub_cache() -> &'static Mutex<HashMap<String, Option<ModuleExportStub>>> {
    TYPESHED_STUB_CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Return raw `.pyi` source for a stdlib module from bundled `python/typeshed`.
pub fn get_typeshed_source(module_name: &str) -> Option<&'static str> {
    sources_map().get(module_name).map(|(s, _)| s.as_str())
}

fn is_typeshed_package(module_name: &str) -> bool {
    sources_map().get(module_name).is_some_and(|(_, pkg)| *pkg)
}

/// Number of `.pyi` stdlib modules bundled in the archive.
pub fn bundled_module_count() -> usize {
    sources_map().len()
}

/// Check if a stdlib module exists in the bundled `python/typeshed` archive.
pub fn has_typeshed_module(module_name: &str) -> bool {
    sources_map().contains_key(module_name)
}

/// Parse and cache a bundled `python/typeshed` stdlib stub, resolving shallow re-exports.
pub fn load_typeshed_stub(module_name: &str) -> Option<ModuleExportStub> {
    if let Ok(guard) = stub_cache().lock() {
        if let Some(cached) = guard.get(module_name) {
            return cached.clone();
        }
    }
    let mut visited = HashSet::new();
    let result = load_typeshed_stub_inner(module_name, &mut visited, 0);
    if let Ok(mut guard) = stub_cache().lock() {
        guard.insert(module_name.to_string(), result.clone());
    }
    result
}

fn load_typeshed_stub_inner(
    module_name: &str,
    visited: &mut HashSet<String>,
    depth: usize,
) -> Option<ModuleExportStub> {
    if depth > 2 || !visited.insert(module_name.to_string()) {
        return None;
    }
    let raw = get_typeshed_source(module_name)?;
    let vpath = PathBuf::from(format!("<typeshed>/{}.pyi", module_name.replace('.', "/")));
    let mut stub = parse_stub_source(vpath, raw, false)?;

    // Resolve shallow re-exports from other typeshed modules (e.g. `from _typeshed import ...`,
    // `from collections.abc import ...`, `from os import path`).
    if depth < 2 && !stub.raw_imports.is_empty() {
        let imports = stub.raw_imports.clone();
        for (dep_name, dep_level, names) in imports {
            let resolved_dep = if dep_level == 0 {
                dep_name
            } else {
                // Relative import inside a package stub
                let mut parts: Vec<&str> = module_name.split('.').collect();
                let is_pkg = is_typeshed_package(module_name);
                let pops = if dep_level > 1 {
                    (dep_level - 1) as usize
                } else {
                    0
                };
                if !is_pkg && !parts.is_empty() {
                    parts.pop();
                }
                for _ in 0..pops {
                    if !parts.is_empty() {
                        parts.pop();
                    }
                }
                if dep_name.is_empty() {
                    parts.join(".")
                } else if parts.is_empty() {
                    dep_name
                } else {
                    format!("{}.{}", parts.join("."), dep_name)
                }
            };
            if resolved_dep.is_empty() || !has_typeshed_module(&resolved_dep) {
                continue;
            }
            let Some(dep_stub) = load_typeshed_stub_inner(&resolved_dep, visited, depth + 1) else {
                continue;
            };
            for (orig, bind) in names {
                if orig == "*" {
                    for (k, v) in &dep_stub.functions {
                        if !k.starts_with('_') {
                            stub.functions.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.classes {
                        if !k.starts_with('_') {
                            stub.classes.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.class_methods {
                        if !k.starts_with('_') {
                            stub.class_methods
                                .entry(k.clone())
                                .or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.class_parents {
                        if !k.starts_with('_') {
                            stub.class_parents
                                .entry(k.clone())
                                .or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.class_type_params {
                        if !k.starts_with('_') {
                            stub.class_type_params
                                .entry(k.clone())
                                .or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.protocols {
                        if !k.starts_with('_') {
                            stub.protocols.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.interfaces {
                        if !k.starts_with('_') {
                            stub.interfaces
                                .entry(k.clone())
                                .or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.type_aliases {
                        if !k.starts_with('_') {
                            stub.type_aliases
                                .entry(k.clone())
                                .or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.enums {
                        if !k.starts_with('_') {
                            stub.enums.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                    for (k, v) in &dep_stub.variables {
                        if !k.starts_with('_') {
                            stub.variables.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                    continue;
                }
                if let Some(f) = dep_stub.functions.get(&orig) {
                    stub.functions
                        .entry(bind.clone())
                        .or_insert_with(|| f.clone());
                }
                if let Some(ov) = dep_stub.overloads.get(&orig) {
                    stub.overloads
                        .entry(bind.clone())
                        .or_insert_with(|| ov.clone());
                }
                if let Some(c) = dep_stub.classes.get(&orig) {
                    stub.classes
                        .entry(bind.clone())
                        .or_insert_with(|| c.clone());
                    if let Some(cm) = dep_stub.class_methods.get(&orig) {
                        stub.class_methods
                            .entry(bind.clone())
                            .or_insert_with(|| cm.clone());
                    }
                    if let Some(cp) = dep_stub.class_parents.get(&orig) {
                        stub.class_parents
                            .entry(bind.clone())
                            .or_insert_with(|| cp.clone());
                    }
                    if let Some(tp) = dep_stub.class_type_params.get(&orig) {
                        stub.class_type_params
                            .entry(bind.clone())
                            .or_insert_with(|| tp.clone());
                    }
                    if orig != bind {
                        stub.type_aliases
                            .entry(bind.clone())
                            .or_insert_with(|| PysType::Class(orig.clone()));
                    }
                }
                if let Some(sh) = dep_stub.interfaces.get(&orig) {
                    stub.interfaces
                        .entry(bind.clone())
                        .or_insert_with(|| sh.clone());
                }
                if let Some(pr) = dep_stub.protocols.get(&orig) {
                    stub.protocols
                        .entry(bind.clone())
                        .or_insert_with(|| pr.clone());
                }
                if let Some(dc) = dep_stub.dataclasses.get(&orig) {
                    stub.dataclasses
                        .entry(bind.clone())
                        .or_insert_with(|| dc.clone());
                }
                if let Some(al) = dep_stub.type_aliases.get(&orig) {
                    stub.type_aliases
                        .entry(bind.clone())
                        .or_insert_with(|| al.clone());
                }
                if let Some(ev) = dep_stub.enums.get(&orig) {
                    stub.enums.entry(bind.clone()).or_insert_with(|| ev.clone());
                }
                if let Some(v) = dep_stub.variables.get(&orig) {
                    stub.variables
                        .entry(bind.clone())
                        .or_insert_with(|| v.clone());
                }
            }
        }
    }
    visited.remove(module_name);
    Some(stub)
}

/// Merge missing symbols from a typeshed stub into an existing curated stdlib stub.
pub fn merge_missing_from_typeshed(base: &mut ModuleExportStub, module_name: &str) {
    let Some(ts) = load_typeshed_stub(module_name) else {
        return;
    };
    for (k, v) in ts.functions {
        base.functions.entry(k).or_insert(v);
    }
    for (k, v) in ts.overloads {
        base.overloads.entry(k).or_insert(v);
    }
    for (k, v) in ts.interfaces {
        base.interfaces.entry(k).or_insert(v);
    }
    for (k, v) in ts.protocols {
        base.protocols.entry(k).or_insert(v);
    }
    for (k, v) in ts.dataclasses {
        base.dataclasses.entry(k).or_insert(v);
    }
    for (k, v) in ts.classes {
        base.classes.entry(k).or_insert(v);
    }
    for (k, v) in ts.class_methods {
        match base.class_methods.entry(k) {
            std::collections::btree_map::Entry::Vacant(e) => {
                e.insert(v);
            }
            std::collections::btree_map::Entry::Occupied(mut e) => {
                for (mn, ms) in v {
                    e.get_mut().entry(mn).or_insert(ms);
                }
            }
        }
    }
    for (k, v) in ts.class_parents {
        base.class_parents.entry(k).or_insert(v);
    }
    for (k, v) in ts.class_type_params {
        base.class_type_params.entry(k).or_insert(v);
    }
    for (k, v) in ts.variables {
        base.variables.entry(k).or_insert(v);
    }
    for (k, v) in ts.type_aliases {
        base.type_aliases.entry(k).or_insert(v);
    }
    for (k, v) in ts.enums {
        base.enums.entry(k).or_insert(v);
    }
}
