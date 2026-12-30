use crate::frontend::parser::parse_module_py314;
use crate::frontend::preprocessor::preprocess_pys;
use crate::frontend::types::{
    FieldSig, FunctionSig, LiteralValue, MethodKind, ObjectShape, ParamSig, ProtocolShape, PysType,
};
use crate::project::cache_db::sha256_hex;
use crate::project::config::resolve_site_packages;
use ruff_python_ast::{Expr, Stmt};
use ruff_text_size::Ranged;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};

pub type RawImport = (String, u32, Vec<(String, String)>);
type DepEdge = (PathBuf, Vec<(String, String)>);

#[derive(Debug, Clone, Default)]
pub struct ModuleExportStub {
    pub path: PathBuf,
    pub sig_sha256: String,
    pub functions: BTreeMap<String, FunctionSig>,
    pub interfaces: BTreeMap<String, ObjectShape>,
    pub protocols: BTreeMap<String, ProtocolShape>,
    pub dataclasses: BTreeMap<String, ObjectShape>,
    pub classes: BTreeMap<String, BTreeMap<String, PysType>>,
    pub class_methods: BTreeMap<String, BTreeMap<String, FunctionSig>>,
    pub class_parents: BTreeMap<String, Vec<String>>,
    pub class_type_params: BTreeMap<String, Vec<String>>,
    pub variables: BTreeMap<String, PysType>,
    pub type_aliases: BTreeMap<String, PysType>,
    pub enums: BTreeMap<String, PysType>,
    pub function_effects: BTreeMap<String, BTreeSet<String>>,
    pub overloads: BTreeMap<String, Vec<FunctionSig>>,
    pub class_method_overloads: BTreeMap<(String, String), Vec<FunctionSig>>,
    pub raw_imports: Vec<RawImport>,
}

static RAW_STUB_CACHE: std::sync::OnceLock<
    std::sync::Mutex<HashMap<(PathBuf, u128), ModuleExportStub>>,
> = std::sync::OnceLock::new();

static RESOLVED_STUB_CACHE: std::sync::OnceLock<
    std::sync::Mutex<HashMap<(PathBuf, u128), ModuleExportStub>>,
> = std::sync::OnceLock::new();

fn raw_stub_cache() -> &'static std::sync::Mutex<HashMap<(PathBuf, u128), ModuleExportStub>> {
    RAW_STUB_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn resolved_stub_cache() -> &'static std::sync::Mutex<HashMap<(PathBuf, u128), ModuleExportStub>> {
    RESOLVED_STUB_CACHE.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

const MAX_SITE_STUB_BYTES: u64 = 512 * 1024;

/// On-demand `.pys` / `.py` / `.pyi` & `.venv` site-packages signature resolver.
#[derive(Debug, Clone)]
pub struct StubLoader {
    current_dir: PathBuf,
    project_root: PathBuf,
    site_packages: Vec<PathBuf>,
}

impl StubLoader {
    pub fn new(current_dir: PathBuf, project_root: PathBuf) -> Self {
        let site_packages = resolve_site_packages(&project_root);
        Self {
            current_dir,
            project_root,
            site_packages,
        }
    }

    /// Resolve an imported module name (e.g., `models` or `pkg.models`) to a `.pys`, `.pyi`, or `.py` file.
    pub fn find_module_file(&self, module_name: &str) -> Option<PathBuf> {
        self.find_module_file_with_level(module_name, 0)
    }

    /// Resolve a module import supporting relative imports (`level >= 1`).
    pub fn find_module_file_with_level(&self, module_name: &str, level: u32) -> Option<PathBuf> {
        let rel_path = module_name.replace('.', "/");
        if level >= 1 {
            let mut base = self.current_dir.clone();
            for _ in 0..(level - 1) {
                if !base.pop() {
                    return None;
                }
            }
            for ext in ["pys", "pyi", "py"] {
                if rel_path.is_empty() {
                    let pkg_init = base.join(format!("__init__.{ext}"));
                    if pkg_init.is_file() {
                        return Some(pkg_init);
                    }
                } else {
                    let candidate = base.join(format!("{rel_path}.{ext}"));
                    if candidate.is_file() {
                        return Some(candidate);
                    }
                    let pkg_init = base.join(&rel_path).join(format!("__init__.{ext}"));
                    if pkg_init.is_file() {
                        return Some(pkg_init);
                    }
                }
            }
            return None;
        }

        let mut local_roots = vec![self.current_dir.clone(), self.project_root.clone()];
        // Package-root discovery: walk up while parent dirs are Python packages (`__init__.{py,pys,pyi}`)
        let mut pkg_dir = self.current_dir.clone();
        while pkg_dir.join("__init__.py").is_file()
            || pkg_dir.join("__init__.pys").is_file()
            || pkg_dir.join("__init__.pyi").is_file()
        {
            if let Some(parent) = pkg_dir.parent() {
                let pbuf = parent.to_path_buf();
                if !local_roots.contains(&pbuf) {
                    local_roots.push(pbuf.clone());
                }
                if pbuf == pkg_dir {
                    break;
                }
                pkg_dir = pbuf;
            } else {
                break;
            }
        }
        for root in local_roots {
            for ext in ["pys", "pyi", "py"] {
                let candidate = root.join(format!("{rel_path}.{ext}"));
                if candidate.is_file() {
                    return Some(candidate);
                }
                let pkg_init = root.join(&rel_path).join(format!("__init__.{ext}"));
                if pkg_init.is_file() {
                    return Some(pkg_init);
                }
            }
        }

        // PEP 561 precedence for `.venv` / `site-packages`:
        // 1. `<site>/<pkg>-stubs/<sub_or___init__>.pyi`
        // 2. `<site>/<pkg>/<sub_or___init__>.pyi` (or `<site>/<rel>.pyi`)
        // 3. `<site>/<pkg>/<sub_or___init__>.py` when `<pkg>/py.typed` exists
        // 4. Fallback untyped `<site>/<rel>.py` / `<site>/<rel>/__init__.py`
        let (top_pkg, sub_rel) = match module_name.split_once('.') {
            Some((p, rest)) => (p, Some(rest.replace('.', "/"))),
            None => (module_name, None),
        };
        let mut fallback_untyped: Option<PathBuf> = None;
        for site in &self.site_packages {
            // 1. `<pkg>-stubs` package
            let stubs_dir = site.join(format!("{top_pkg}-stubs"));
            if stubs_dir.is_dir() {
                if let Some(ref sub) = sub_rel {
                    let c1 = stubs_dir.join(format!("{sub}.pyi"));
                    if c1.is_file() {
                        return Some(c1);
                    }
                    let c2 = stubs_dir.join(sub).join("__init__.pyi");
                    if c2.is_file() {
                        return Some(c2);
                    }
                } else {
                    let c = stubs_dir.join("__init__.pyi");
                    if c.is_file() {
                        return Some(c);
                    }
                }
            }
            // 2. Inline `.pyi` inside `site-packages`
            let c_pyi = site.join(format!("{rel_path}.pyi"));
            if c_pyi.is_file() {
                return Some(c_pyi);
            }
            let p_pyi = site.join(&rel_path).join("__init__.pyi");
            if p_pyi.is_file() {
                return Some(p_pyi);
            }
            // 3. `.py` inside a `py.typed` package
            let has_py_typed = site.join(top_pkg).join("py.typed").is_file();
            let c_py = site.join(format!("{rel_path}.py"));
            let p_py = site.join(&rel_path).join("__init__.py");
            if has_py_typed {
                if c_py.is_file() {
                    return Some(c_py);
                }
                if p_py.is_file() {
                    return Some(p_py);
                }
            } else if fallback_untyped.is_none() {
                if c_py.is_file() {
                    fallback_untyped = Some(c_py);
                } else if p_py.is_file() {
                    fallback_untyped = Some(p_py);
                }
            }
        }
        fallback_untyped
    }

    /// Resolve a local workspace module (ignoring `.venv` site-packages) for multi-file `.pys` execution.
    pub fn find_local_pys_file(&self, module_name: &str) -> Option<PathBuf> {
        self.find_local_pys_file_with_level(module_name, 0)
    }

    /// Resolve a local workspace `.pys` module supporting relative imports (`level >= 1`).
    pub fn find_local_pys_file_with_level(&self, module_name: &str, level: u32) -> Option<PathBuf> {
        let rel_path = module_name.replace('.', "/");
        if level >= 1 {
            let mut base = self.current_dir.clone();
            for _ in 0..(level - 1) {
                if !base.pop() {
                    return None;
                }
            }
            if rel_path.is_empty() {
                let pkg_init = base.join("__init__.pys");
                if pkg_init.is_file() {
                    return Some(pkg_init);
                }
            } else {
                let candidate = base.join(format!("{rel_path}.pys"));
                if candidate.is_file() {
                    return Some(candidate);
                }
                let pkg_init = base.join(&rel_path).join("__init__.pys");
                if pkg_init.is_file() {
                    return Some(pkg_init);
                }
            }
            return None;
        }

        for root in [&self.current_dir, &self.project_root] {
            let candidate = root.join(format!("{rel_path}.pys"));
            if candidate.is_file() {
                return Some(candidate);
            }
            let pkg_init = root.join(&rel_path).join("__init__.pys");
            if pkg_init.is_file() {
                return Some(pkg_init);
            }
        }
        None
    }

    /// Parse only top-level exported signatures (functions, interfaces, protocols, dataclasses, classes, enums, aliases, vars).
    pub fn load_module_stub(&self, module_name: &str) -> Option<ModuleExportStub> {
        self.load_module_stub_with_level(module_name, 0)
    }

    /// Parse exported signatures with support for relative imports (`level >= 1`).
    /// Uses an O(V+E) single-file `RAW_STUB_CACHE` + bounded BFS + 2-pass alias resolver
    /// so mutual import cycles never truncate and never re-parse exponentially.
    pub fn load_module_stub_with_level(
        &self,
        module_name: &str,
        level: u32,
    ) -> Option<ModuleExportStub> {
        const MAX_BFS_DEPTH: usize = 6;
        const MAX_BFS_MODULES: usize = 64;

        let Some(root_path) = self.find_module_file_with_level(module_name, level) else {
            return if level == 0 {
                if let Some(mut base) =
                    crate::frontend::stdlib_stubs::builtin_stdlib_stub(module_name)
                {
                    crate::frontend::typeshed::merge_missing_from_typeshed(&mut base, module_name);
                    Some(base)
                } else {
                    crate::frontend::typeshed::load_typeshed_stub(module_name)
                }
            } else {
                None
            };
        };
        let root_canon = std::fs::canonicalize(&root_path).unwrap_or_else(|_| root_path.clone());
        let root_mtime = std::fs::metadata(&root_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        if let Ok(guard) = resolved_stub_cache().lock() {
            if let Some(cached) = guard.get(&(root_canon.clone(), root_mtime)) {
                return Some(cached.clone());
            }
        }

        let mut raw_map: HashMap<PathBuf, ModuleExportStub> = HashMap::new();
        let mut dep_edges: HashMap<PathBuf, Vec<DepEdge>> = HashMap::new();
        let mut queue: VecDeque<(PathBuf, usize)> = VecDeque::new();
        let mut enqueued: HashSet<PathBuf> = HashSet::new();
        enqueued.insert(root_canon.clone());
        queue.push_back((root_canon.clone(), 0));

        while let Some((cur_path, depth)) = queue.pop_front() {
            let Some(raw) = self.parse_raw_stub(&cur_path) else {
                continue;
            };
            if depth < MAX_BFS_DEPTH && raw_map.len() + 1 < MAX_BFS_MODULES {
                let child_dir = cur_path
                    .parent()
                    .map(|p| p.to_path_buf())
                    .unwrap_or_else(|| self.current_dir.clone());
                let child_loader = StubLoader::new(child_dir, self.project_root.clone());
                let mut edges = Vec::new();
                for (dep_name, dep_level, names) in &raw.raw_imports {
                    if let Some(dp) = child_loader.find_module_file_with_level(dep_name, *dep_level)
                    {
                        let dep_canon = std::fs::canonicalize(&dp).unwrap_or(dp);
                        edges.push((dep_canon.clone(), names.clone()));
                        if enqueued.len() < MAX_BFS_MODULES && enqueued.insert(dep_canon.clone()) {
                            queue.push_back((dep_canon, depth + 1));
                        }
                    }
                }
                dep_edges.insert(cur_path.clone(), edges);
            }
            raw_map.insert(cur_path, raw);
        }

        if !raw_map.contains_key(&root_canon) {
            return None;
        }

        // Pass 1: 2 iterations over BFS modules to resolve chained/cyclic type aliases
        // (e.g. `console.py` -> `RenderableType`, `padding.py` -> `PaddingDimensions`).
        let keys: Vec<PathBuf> = raw_map.keys().cloned().collect();
        for _ in 0..2 {
            let mut next_aliases: HashMap<PathBuf, BTreeMap<String, PysType>> = HashMap::new();
            for p in &keys {
                let Some(cur) = raw_map.get(p) else {
                    continue;
                };
                let mut ifaces = BTreeMap::new();
                let mut protos = BTreeMap::new();
                let mut aliases = BTreeMap::new();
                if let Some(edges) = dep_edges.get(p) {
                    for (dp, names) in edges {
                        if let Some(dep) = raw_map.get(dp) {
                            for (orig, bind) in names {
                                if orig == "*" {
                                    for (k, sh) in &dep.interfaces {
                                        if !k.starts_with('_') {
                                            ifaces.insert(k.clone(), sh.clone());
                                        }
                                    }
                                    for (k, pr) in &dep.protocols {
                                        if !k.starts_with('_') {
                                            protos.insert(k.clone(), pr.clone());
                                        }
                                    }
                                    for (k, al) in &dep.type_aliases {
                                        if !k.starts_with('_') {
                                            aliases.insert(k.clone(), al.clone());
                                        }
                                    }
                                    continue;
                                }
                                if let Some(sh) = dep.interfaces.get(orig) {
                                    ifaces.insert(bind.clone(), sh.clone());
                                }
                                if let Some(pr) = dep.protocols.get(orig) {
                                    protos.insert(bind.clone(), pr.clone());
                                }
                                if let Some(al) = dep.type_aliases.get(orig) {
                                    aliases.insert(bind.clone(), al.clone());
                                }
                                if orig != bind
                                    && (dep.classes.contains_key(orig)
                                        || dep.dataclasses.contains_key(orig)
                                        || dep.enums.contains_key(orig))
                                {
                                    aliases.insert(bind.clone(), PysType::Class(orig.clone()));
                                }
                            }
                        }
                    }
                }
                for (k, v) in &cur.interfaces {
                    ifaces.insert(k.clone(), v.clone());
                }
                for (k, v) in &cur.protocols {
                    protos.insert(k.clone(), v.clone());
                }
                for (k, v) in &cur.type_aliases {
                    aliases.insert(k.clone(), v.clone());
                }
                let mut resolved_cur = BTreeMap::new();
                for (k, v) in &cur.type_aliases {
                    let mut seen = HashSet::new();
                    seen.insert(k.clone());
                    let rv = resolve_intra_stub_type(v, &ifaces, &protos, &aliases, &mut seen);
                    resolved_cur.insert(k.clone(), rv);
                }
                next_aliases.insert(p.clone(), resolved_cur);
            }
            for (p, res) in next_aliases {
                if let Some(cur) = raw_map.get_mut(&p) {
                    cur.type_aliases = res;
                }
            }
        }

        // Pass 2: Build final resolved stub for `root_canon`
        let mut stub = raw_map.get(&root_canon)?.clone();
        let mut imported_ifaces: BTreeMap<String, ObjectShape> = BTreeMap::new();
        let mut imported_protos: BTreeMap<String, ProtocolShape> = BTreeMap::new();
        let mut imported_aliases: BTreeMap<String, PysType> = BTreeMap::new();
        let mut imported_classes: BTreeMap<String, BTreeMap<String, PysType>> = BTreeMap::new();
        let mut imported_class_methods: BTreeMap<String, BTreeMap<String, FunctionSig>> =
            BTreeMap::new();
        let mut imported_class_parents: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut imported_class_type_params: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut imported_class_method_overloads: BTreeMap<(String, String), Vec<FunctionSig>> =
            BTreeMap::new();

        if let Some(edges) = dep_edges.get(&root_canon) {
            for (dp, names) in edges {
                if let Some(dep_stub) = raw_map.get(dp) {
                    for (orig, bind) in names {
                        if orig == "*" {
                            for (k, sh) in &dep_stub.interfaces {
                                if !k.starts_with('_') {
                                    imported_ifaces.insert(k.clone(), sh.clone());
                                }
                            }
                            for (k, pr) in &dep_stub.protocols {
                                if !k.starts_with('_') {
                                    imported_protos.insert(k.clone(), pr.clone());
                                }
                            }
                            for (k, al) in &dep_stub.type_aliases {
                                if !k.starts_with('_') {
                                    imported_aliases.insert(k.clone(), al.clone());
                                }
                            }
                            for (k, ca) in &dep_stub.classes {
                                if !k.starts_with('_') {
                                    imported_classes.insert(k.clone(), ca.clone());
                                    if let Some(cm) = dep_stub.class_methods.get(k) {
                                        imported_class_methods.insert(k.clone(), cm.clone());
                                    }
                                    if let Some(cp) = dep_stub.class_parents.get(k) {
                                        imported_class_parents.insert(k.clone(), cp.clone());
                                    }
                                    if let Some(tp) = dep_stub.class_type_params.get(k) {
                                        imported_class_type_params.insert(k.clone(), tp.clone());
                                    }
                                }
                            }
                            for (k, fs) in &dep_stub.functions {
                                if !k.starts_with('_') {
                                    stub.functions
                                        .entry(k.clone())
                                        .or_insert_with(|| fs.clone());
                                }
                            }
                            for (k, ovs) in &dep_stub.overloads {
                                if !k.starts_with('_') {
                                    stub.overloads
                                        .entry(k.clone())
                                        .or_insert_with(|| ovs.clone());
                                }
                            }
                            for (k, vt) in &dep_stub.variables {
                                if !k.starts_with('_') {
                                    stub.variables
                                        .entry(k.clone())
                                        .or_insert_with(|| vt.clone());
                                }
                            }
                            for (k, dc) in &dep_stub.dataclasses {
                                if !k.starts_with('_') {
                                    stub.dataclasses
                                        .entry(k.clone())
                                        .or_insert_with(|| dc.clone());
                                }
                            }
                            for (k, ev) in &dep_stub.enums {
                                if !k.starts_with('_') {
                                    stub.enums.entry(k.clone()).or_insert_with(|| ev.clone());
                                }
                            }
                            continue;
                        }
                        if let Some(sh) = dep_stub.interfaces.get(orig) {
                            imported_ifaces.insert(bind.clone(), sh.clone());
                        }
                        if let Some(pr) = dep_stub.protocols.get(orig) {
                            imported_protos.insert(bind.clone(), pr.clone());
                        }
                        if let Some(al) = dep_stub.type_aliases.get(orig) {
                            imported_aliases.insert(bind.clone(), al.clone());
                        }
                        if orig != bind
                            && (dep_stub.classes.contains_key(orig)
                                || dep_stub.dataclasses.contains_key(orig)
                                || dep_stub.enums.contains_key(orig))
                        {
                            imported_aliases.insert(bind.clone(), PysType::Class(orig.clone()));
                        }
                        if let Some(ca) = dep_stub.classes.get(orig) {
                            imported_classes.insert(orig.clone(), ca.clone());
                            if let Some(cm) = dep_stub.class_methods.get(orig) {
                                imported_class_methods.insert(orig.clone(), cm.clone());
                            }
                            if let Some(cp) = dep_stub.class_parents.get(orig) {
                                imported_class_parents.insert(orig.clone(), cp.clone());
                            }
                            if let Some(tp) = dep_stub.class_type_params.get(orig) {
                                imported_class_type_params.insert(orig.clone(), tp.clone());
                            }
                            for ((cn, mn), ovs) in &dep_stub.class_method_overloads {
                                if cn == orig {
                                    imported_class_method_overloads
                                        .insert((cn.clone(), mn.clone()), ovs.clone());
                                }
                            }
                        }
                    }
                }
            }
        }

        let mut ifaces = imported_ifaces;
        for (k, v) in &stub.interfaces {
            ifaces.insert(k.clone(), v.clone());
        }
        let mut protos = imported_protos;
        for (k, v) in &stub.protocols {
            protos.insert(k.clone(), v.clone());
        }
        let mut aliases = imported_aliases;
        for (k, v) in &stub.type_aliases {
            aliases.insert(k.clone(), v.clone());
        }
        for (k, v) in stub.type_aliases.iter_mut() {
            let mut seen = HashSet::new();
            seen.insert(k.clone());
            *v = resolve_intra_stub_type(v, &ifaces, &protos, &aliases, &mut seen);
        }
        for (k, v) in &stub.type_aliases {
            aliases.insert(k.clone(), v.clone());
        }
        for f in stub.functions.values_mut() {
            for p in &mut f.params {
                let mut seen = HashSet::new();
                p.ty = resolve_intra_stub_type(&p.ty, &ifaces, &protos, &aliases, &mut seen);
            }
            if let Some(vt) = f.vararg_ty.as_mut() {
                let mut seen = HashSet::new();
                *vt = resolve_intra_stub_type(vt, &ifaces, &protos, &aliases, &mut seen);
            }
            if let Some(kt) = f.kwarg_ty.as_mut() {
                let mut seen = HashSet::new();
                *kt = resolve_intra_stub_type(kt, &ifaces, &protos, &aliases, &mut seen);
            }
            let mut seen = HashSet::new();
            f.return_type =
                resolve_intra_stub_type(&f.return_type, &ifaces, &protos, &aliases, &mut seen);
        }
        for shape in stub.interfaces.values_mut() {
            for fd in &mut shape.fields {
                let mut seen = HashSet::new();
                fd.ty = resolve_intra_stub_type(&fd.ty, &ifaces, &protos, &aliases, &mut seen);
            }
        }
        for dc in stub.dataclasses.values_mut() {
            for fd in &mut dc.fields {
                let mut seen = HashSet::new();
                fd.ty = resolve_intra_stub_type(&fd.ty, &ifaces, &protos, &aliases, &mut seen);
            }
        }
        for attrs in stub.classes.values_mut() {
            for ty in attrs.values_mut() {
                let mut seen = HashSet::new();
                *ty = resolve_intra_stub_type(ty, &ifaces, &protos, &aliases, &mut seen);
            }
        }
        for ms in stub.class_methods.values_mut() {
            for m in ms.values_mut() {
                for p in &mut m.params {
                    let mut seen = HashSet::new();
                    p.ty = resolve_intra_stub_type(&p.ty, &ifaces, &protos, &aliases, &mut seen);
                }
                if let Some(vt) = m.vararg_ty.as_mut() {
                    let mut seen = HashSet::new();
                    *vt = resolve_intra_stub_type(vt, &ifaces, &protos, &aliases, &mut seen);
                }
                if let Some(kt) = m.kwarg_ty.as_mut() {
                    let mut seen = HashSet::new();
                    *kt = resolve_intra_stub_type(kt, &ifaces, &protos, &aliases, &mut seen);
                }
                let mut seen = HashSet::new();
                m.return_type =
                    resolve_intra_stub_type(&m.return_type, &ifaces, &protos, &aliases, &mut seen);
            }
        }
        for v in stub.variables.values_mut() {
            let mut seen = HashSet::new();
            *v = resolve_intra_stub_type(v, &ifaces, &protos, &aliases, &mut seen);
        }
        for ovs in stub.overloads.values_mut() {
            for f in ovs.iter_mut() {
                for p in &mut f.params {
                    let mut seen = HashSet::new();
                    p.ty = resolve_intra_stub_type(&p.ty, &ifaces, &protos, &aliases, &mut seen);
                }
                let mut seen = HashSet::new();
                f.return_type =
                    resolve_intra_stub_type(&f.return_type, &ifaces, &protos, &aliases, &mut seen);
            }
        }
        for ovs in stub.class_method_overloads.values_mut() {
            for f in ovs.iter_mut() {
                for p in &mut f.params {
                    let mut seen = HashSet::new();
                    p.ty = resolve_intra_stub_type(&p.ty, &ifaces, &protos, &aliases, &mut seen);
                }
                let mut seen = HashSet::new();
                f.return_type =
                    resolve_intra_stub_type(&f.return_type, &ifaces, &protos, &aliases, &mut seen);
            }
        }
        // Selectively propagate imported class definitions referenced in exported signatures
        // (e.g. `Console.render_str -> Text`) so downstream protocol/method checks stay accurate.
        let mut referenced_classes = HashSet::new();
        for f in stub.functions.values() {
            collect_referenced_classes(&f.return_type, &mut referenced_classes);
            for p in &f.params {
                collect_referenced_classes(&p.ty, &mut referenced_classes);
            }
        }
        for ms in stub.class_methods.values() {
            for m in ms.values() {
                collect_referenced_classes(&m.return_type, &mut referenced_classes);
                for p in &m.params {
                    collect_referenced_classes(&p.ty, &mut referenced_classes);
                }
            }
        }
        for cname in referenced_classes {
            if !stub.classes.contains_key(&cname) {
                if let Some(ca) = imported_classes.remove(&cname) {
                    stub.classes.insert(cname.clone(), ca);
                    if let Some(cm) = imported_class_methods.remove(&cname) {
                        stub.class_methods.insert(cname.clone(), cm);
                    }
                    if let Some(cp) = imported_class_parents.remove(&cname) {
                        stub.class_parents.insert(cname.clone(), cp);
                    }
                    if let Some(tp) = imported_class_type_params.remove(&cname) {
                        stub.class_type_params.insert(cname.clone(), tp);
                    }
                    for ((cn, mn), ovs) in &imported_class_method_overloads {
                        if cn == &cname {
                            stub.class_method_overloads
                                .entry((cn.clone(), mn.clone()))
                                .or_insert_with(|| ovs.clone());
                        }
                    }
                }
            }
        }
        for (an, al) in &aliases {
            stub.type_aliases
                .entry(an.clone())
                .or_insert_with(|| al.clone());
        }
        for (pn, pr) in &protos {
            stub.protocols
                .entry(pn.clone())
                .or_insert_with(|| pr.clone());
        }

        if let Ok(mut guard) = resolved_stub_cache().lock() {
            guard.insert((root_canon, root_mtime), stub.clone());
        }
        Some(stub)
    }

    fn parse_raw_stub(&self, path: &Path) -> Option<ModuleExportStub> {
        let is_site_pkg = self.site_packages.iter().any(|sp| path.starts_with(sp));
        let canon = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mtime_ns = if let Ok(meta) = std::fs::metadata(path) {
            if is_site_pkg && meta.len() > MAX_SITE_STUB_BYTES {
                return None;
            }
            meta.modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        } else {
            return None;
        };
        if let Ok(guard) = raw_stub_cache().lock() {
            if let Some(cached) = guard.get(&(canon.clone(), mtime_ns)) {
                return Some(cached.clone());
            }
        }

        let raw = std::fs::read_to_string(path).ok()?;
        let is_pys = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.eq_ignore_ascii_case("pys"))
            .unwrap_or(false);
        let stub = parse_stub_source(canon.clone(), &raw, is_pys)?;
        if let Ok(mut guard) = raw_stub_cache().lock() {
            guard.insert((canon, mtime_ns), stub.clone());
        }
        Some(stub)
    }

    pub fn current_dir(&self) -> &Path {
        &self.current_dir
    }
}

/// Evaluate `sys.version_info` / `sys.platform` / `TYPE_CHECKING` conditions in `.pyi` stubs.
fn eval_stub_condition(test: &Expr) -> Option<bool> {
    const TARGET_VERSION: (i64, i64) = (3, 13);
    let target_platform = if cfg!(target_os = "macos") {
        "darwin"
    } else if cfg!(target_os = "windows") {
        "win32"
    } else {
        "linux"
    };
    match test {
        Expr::Name(n) if n.id.as_str() == "TYPE_CHECKING" => Some(true),
        Expr::Attribute(a) if a.attr.as_str() == "TYPE_CHECKING" => Some(true),
        Expr::UnaryOp(u) if u.op == ruff_python_ast::UnaryOp::Not => {
            eval_stub_condition(&u.operand).map(|b| !b)
        }
        Expr::BoolOp(b) => {
            let mut acc = match b.op {
                ruff_python_ast::BoolOp::And => true,
                ruff_python_ast::BoolOp::Or => false,
            };
            let mut all_known = true;
            for v in &b.values {
                match (b.op, eval_stub_condition(v)) {
                    (ruff_python_ast::BoolOp::And, Some(false)) => return Some(false),
                    (ruff_python_ast::BoolOp::Or, Some(true)) => return Some(true),
                    (_, Some(bv)) => acc = bv,
                    (_, None) => all_known = false,
                }
            }
            if all_known {
                Some(acc)
            } else {
                None
            }
        }
        Expr::Compare(c) if c.ops.len() == 1 && c.operands.len() == 2 => {
            let lhs = &c.operands[0];
            let rhs_expr = &c.operands[1];
            let is_ver = matches!(
                lhs,
                Expr::Attribute(a) if a.attr.as_str() == "version_info"
            );
            if is_ver {
                if let Expr::Tuple(t) = rhs_expr {
                    let major = t.elts.first().and_then(expr_int_lit)?;
                    let minor = t.elts.get(1).and_then(expr_int_lit).unwrap_or(0);
                    let rhs = (major, minor);
                    let res = match c.ops[0] {
                        ruff_python_ast::CmpOp::GtE => TARGET_VERSION >= rhs,
                        ruff_python_ast::CmpOp::Gt => TARGET_VERSION > rhs,
                        ruff_python_ast::CmpOp::LtE => TARGET_VERSION <= rhs,
                        ruff_python_ast::CmpOp::Lt => TARGET_VERSION < rhs,
                        ruff_python_ast::CmpOp::Eq => TARGET_VERSION == rhs,
                        ruff_python_ast::CmpOp::NotEq => TARGET_VERSION != rhs,
                        _ => return None,
                    };
                    return Some(res);
                }
            }
            let is_plat = matches!(
                lhs,
                Expr::Attribute(a) if a.attr.as_str() == "platform"
            );
            if is_plat {
                match c.ops[0] {
                    ruff_python_ast::CmpOp::Eq => {
                        if let Expr::StringLiteral(sl) = rhs_expr {
                            return Some(sl.value.to_str() == target_platform);
                        }
                    }
                    ruff_python_ast::CmpOp::NotEq => {
                        if let Expr::StringLiteral(sl) = rhs_expr {
                            return Some(sl.value.to_str() != target_platform);
                        }
                    }
                    ruff_python_ast::CmpOp::In | ruff_python_ast::CmpOp::NotIn => {
                        let elts = match rhs_expr {
                            Expr::Tuple(t) => Some(t.elts.as_slice()),
                            Expr::List(l) => Some(l.elts.as_slice()),
                            Expr::Set(s) => Some(s.elts.as_slice()),
                            _ => None,
                        }?;
                        let found = elts.iter().any(|e| {
                            matches!(e, Expr::StringLiteral(sl) if sl.value.to_str() == target_platform)
                        });
                        return Some(if c.ops[0] == ruff_python_ast::CmpOp::In {
                            found
                        } else {
                            !found
                        });
                    }
                    _ => {}
                }
            }
            None
        }
        _ => None,
    }
}

fn expr_int_lit(e: &Expr) -> Option<i64> {
    match e {
        Expr::NumberLiteral(nl) => match &nl.value {
            ruff_python_ast::Number::Int(i) => i.as_i64(),
            _ => None,
        },
        _ => None,
    }
}

/// Parse exported signatures from raw `.pys`, `.pyi`, or `.py` source text.
pub(crate) fn parse_stub_source(
    virtual_path: PathBuf,
    raw: &str,
    is_pys: bool,
) -> Option<ModuleExportStub> {
    let pre = if is_pys {
        preprocess_pys(raw)
    } else {
        crate::frontend::preprocessor::PreprocessOutput::identity(raw)
    };
    let parsed = parse_module_py314(&pre.lowered_source, raw).ok()?;

    let mut stub = ModuleExportStub {
        path: virtual_path,
        ..Default::default()
    };
    let mut sig_buf = String::new();
    let mut flat_stmts: Vec<&Stmt> = Vec::new();
    fn collect_stub_stmts<'a>(stmts: &'a [Stmt], out: &mut Vec<&'a Stmt>) {
        for stmt in stmts {
            match stmt {
                Stmt::If(if_stmt) => match eval_stub_condition(&if_stmt.test) {
                    Some(true) => collect_stub_stmts(&if_stmt.body, out),
                    Some(false) => {
                        for clause in &if_stmt.elif_else_clauses {
                            match &clause.test {
                                None => {
                                    collect_stub_stmts(&clause.body, out);
                                    break;
                                }
                                Some(cond) => match eval_stub_condition(cond) {
                                    Some(true) => {
                                        collect_stub_stmts(&clause.body, out);
                                        break;
                                    }
                                    Some(false) => continue,
                                    None => {
                                        collect_stub_stmts(&clause.body, out);
                                    }
                                },
                            }
                        }
                    }
                    None => {
                        collect_stub_stmts(&if_stmt.body, out);
                        for clause in &if_stmt.elif_else_clauses {
                            collect_stub_stmts(&clause.body, out);
                        }
                    }
                },
                Stmt::Try(t) => {
                    collect_stub_stmts(&t.body, out);
                    for h in &t.handlers {
                        let ruff_python_ast::ExceptHandler::ExceptHandler(eh) = h;
                        collect_stub_stmts(&eh.body, out);
                    }
                    collect_stub_stmts(&t.orelse, out);
                    collect_stub_stmts(&t.finalbody, out);
                }
                other => out.push(other),
            }
        }
    }
    collect_stub_stmts(&parsed.module.body, &mut flat_stmts);

    for stmt in &flat_stmts {
        match stmt {
            Stmt::Import(imp) => {
                for alias in &imp.names {
                    let mod_name = alias.name.to_string();
                    let bind = alias
                        .asname
                        .as_ref()
                        .map(|a| a.to_string())
                        .unwrap_or_else(|| {
                            mod_name.split('.').next().unwrap_or(&mod_name).to_string()
                        });
                    stub.variables
                        .entry(bind)
                        .or_insert(PysType::Module(mod_name));
                }
            }
            Stmt::ImportFrom(imp) => {
                let dep_name = imp
                    .module
                    .as_ref()
                    .map(|m| m.to_string())
                    .unwrap_or_default();
                if !dep_name.is_empty() || imp.level > 0 {
                    let names: Vec<(String, String)> = imp
                        .names
                        .iter()
                        .map(|alias| {
                            let orig = alias.name.to_string();
                            let bind = alias
                                .asname
                                .as_ref()
                                .map(|a| a.to_string())
                                .unwrap_or_else(|| orig.clone());
                            (orig, bind)
                        })
                        .collect();
                    stub.raw_imports.push((dep_name, imp.level, names));
                }
            }
            Stmt::TypeAlias(ta) => {
                if let Expr::Name(n) = ta.name.as_ref() {
                    let ty = quick_resolve_type(&ta.value, &[]);
                    sig_buf.push_str(&format!("type {}={};", n.id, ty));
                    stub.type_aliases.insert(n.id.to_string(), ty);
                }
            }
            Stmt::AnnAssign(aa) if is_type_alias_ann(&aa.annotation) => {
                if let (Expr::Name(n), Some(val)) = (aa.target.as_ref(), &aa.value) {
                    let ty = quick_resolve_type(val, &[]);
                    sig_buf.push_str(&format!("type {}={};", n.id, ty));
                    stub.type_aliases.insert(n.id.to_string(), ty);
                }
            }
            Stmt::Assign(a) => {
                if a.targets.len() == 1 {
                    if let Expr::Name(n) = &a.targets[0] {
                        if let Expr::Call(call) = a.value.as_ref() {
                            let helper_name = match call.func.as_ref() {
                                Expr::Name(fn_n) => Some(fn_n.id.as_str()),
                                Expr::Attribute(at) => Some(at.attr.as_str()),
                                _ => None,
                            };
                            if helper_name == Some("NewType") && call.arguments.args.len() == 2 {
                                let base = quick_resolve_type(&call.arguments.args[1], &[]);
                                let nt = PysType::NewType(n.id.to_string(), Box::new(base));
                                sig_buf.push_str(&format!("newtype {}={};", n.id, nt));
                                stub.type_aliases.insert(n.id.to_string(), nt);
                            } else if matches!(
                                helper_name,
                                Some("ParamSpec" | "TypeVar" | "TypeVarTuple")
                            ) {
                                let tv = if helper_name == Some("ParamSpec") {
                                    PysType::ParamSpec(n.id.to_string())
                                } else {
                                    PysType::TypeVar(n.id.to_string())
                                };
                                stub.type_aliases.insert(n.id.to_string(), tv);
                            }
                        } else if is_likely_type_alias_rhs_for_name(n.id.as_str(), &a.value) {
                            let ty = quick_resolve_type(&a.value, &[]);
                            sig_buf.push_str(&format!("type {}={};", n.id, ty));
                            stub.type_aliases.insert(n.id.to_string(), ty);
                        } else {
                            stub.variables
                                .entry(n.id.to_string())
                                .or_insert(PysType::Any);
                        }
                    }
                }
            }
            Stmt::FunctionDef(f) => {
                let type_params: Vec<String> = f
                    .type_params
                    .as_ref()
                    .map(|tp| {
                        tp.type_params
                            .iter()
                            .filter_map(|t| match t {
                                ruff_python_ast::TypeParam::TypeVar(tv) => {
                                    Some(tv.name.to_string())
                                }
                                ruff_python_ast::TypeParam::ParamSpec(ps) => {
                                    Some(ps.name.to_string())
                                }
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                let is_overload = is_overload_decorator(&f.decorator_list);
                let sig = extract_fn_sig(f, &type_params);
                if is_overload {
                    sig_buf.push_str(&format!("overload {}->{};", f.name, sig.return_type));
                    stub.overloads
                        .entry(f.name.to_string())
                        .or_default()
                        .push(sig);
                } else {
                    sig_buf.push_str(&format!("def {}->{};", f.name, sig.return_type));
                    stub.functions.insert(f.name.to_string(), sig);
                }
            }
            Stmt::ClassDef(c) => {
                let start = usize::from(c.range().start()) as u32;
                let is_iface = pre.interface_offsets.contains(&start);
                fn base_name_of(a: &Expr) -> Option<&str> {
                    match a {
                        Expr::Name(n) => Some(n.id.as_str()),
                        Expr::Attribute(at) => Some(at.attr.as_str()),
                        Expr::Subscript(sub) => match sub.value.as_ref() {
                            Expr::Name(n) => Some(n.id.as_str()),
                            Expr::Attribute(at) => Some(at.attr.as_str()),
                            _ => None,
                        },
                        _ => None,
                    }
                }
                let is_typed_dict = c.arguments.as_ref().is_some_and(|args| {
                    args.args
                        .iter()
                        .any(|a| base_name_of(a) == Some("TypedDict"))
                });
                let is_protocol = c.arguments.as_ref().is_some_and(|args| {
                    args.args
                        .iter()
                        .any(|a| base_name_of(a) == Some("Protocol"))
                });
                let mut cls_type_params: Vec<String> = c
                    .type_params
                    .as_ref()
                    .map(|tp| {
                        tp.type_params
                            .iter()
                            .filter_map(|t| match t {
                                ruff_python_ast::TypeParam::TypeVar(tv) => {
                                    Some(tv.name.to_string())
                                }
                                ruff_python_ast::TypeParam::ParamSpec(ps) => {
                                    Some(ps.name.to_string())
                                }
                                _ => None,
                            })
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(args) = &c.arguments {
                    for a in &args.args {
                        if let Expr::Subscript(sub) = a {
                            let head = match sub.value.as_ref() {
                                Expr::Name(n) => Some(n.id.as_str()),
                                Expr::Attribute(at) => Some(at.attr.as_str()),
                                _ => None,
                            };
                            if matches!(head, Some("Generic" | "Protocol")) {
                                match sub.slice.as_ref() {
                                    Expr::Name(n) => {
                                        let s = n.id.to_string();
                                        if !cls_type_params.contains(&s) {
                                            cls_type_params.push(s);
                                        }
                                    }
                                    Expr::Tuple(tup) => {
                                        for elt in &tup.elts {
                                            if let Expr::Name(n) = elt {
                                                let s = n.id.to_string();
                                                if !cls_type_params.contains(&s) {
                                                    cls_type_params.push(s);
                                                }
                                            }
                                        }
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                let is_dataclass = c.decorator_list.iter().any(|d| match &d.expression {
                    Expr::Name(n) => n.id.as_str() == "dataclass",
                    Expr::Call(call) => {
                        matches!(call.func.as_ref(), Expr::Name(n) if n.id.as_str() == "dataclass")
                    }
                    _ => false,
                });

                let enum_base = c.arguments.as_ref().and_then(|args| {
                    args.args.iter().find_map(|a| match a {
                        Expr::Name(n) if n.id.as_str() == "StrEnum" => Some(PysType::Str),
                        Expr::Name(n) if n.id.as_str() == "IntEnum" => Some(PysType::Int),
                        Expr::Name(n) if n.id.as_str() == "Enum" => Some(PysType::Any),
                        _ => None,
                    })
                });

                let mut fields = Vec::new();
                let mut attrs = BTreeMap::new();
                let mut methods = BTreeMap::new();
                let cname_tmp = c.name.to_string();
                if let Some(val_ty) = &enum_base {
                    attrs.insert("name".to_string(), PysType::Str);
                    attrs.insert("value".to_string(), val_ty.clone());
                }
                let is_typed_dict_total_false = c.arguments.as_ref().is_some_and(|args| {
                    args.keywords.iter().any(|kw| {
                        kw.arg.as_deref() == Some("total")
                            && matches!(
                                &kw.value,
                                Expr::BooleanLiteral(b) if !b.value
                            )
                    })
                });
                for body_stmt in &c.body {
                    match body_stmt {
                        Stmt::AnnAssign(aa) => {
                            if let Expr::Name(n) = aa.target.as_ref() {
                                let (ty, has_default) = unwrap_required_not_required(
                                    &aa.annotation,
                                    aa.value.is_some() || is_typed_dict_total_false,
                                    &cls_type_params,
                                );
                                let is_readonly = matches!(
                                    aa.annotation.as_ref(),
                                    Expr::Subscript(sub)
                                        if matches!(sub.value.as_ref(), Expr::Name(wn) if wn.id.as_str() == "ReadOnly")
                                );
                                let is_required = matches!(
                                    aa.annotation.as_ref(),
                                    Expr::Subscript(sub)
                                        if matches!(sub.value.as_ref(), Expr::Name(wn) if wn.id.as_str() == "Required")
                                );
                                fields.push(FieldSig {
                                    name: n.id.to_string(),
                                    ty: ty.clone(),
                                    has_default,
                                    is_readonly,
                                    is_required,
                                    doc: None,
                                });
                                attrs.insert(n.id.to_string(), ty);
                            }
                        }
                        Stmt::Assign(a) if enum_base.is_some() => {
                            for t in &a.targets {
                                if let Expr::Name(n) = t {
                                    attrs.insert(
                                        n.id.to_string(),
                                        PysType::Class(cname_tmp.clone()),
                                    );
                                }
                            }
                        }
                        Stmt::FunctionDef(m) => {
                            let sig = extract_fn_sig(m, &cls_type_params);
                            if sig.method_kind == MethodKind::Property {
                                attrs.insert(m.name.to_string(), sig.return_type.clone());
                            }
                            if is_overload_decorator(&m.decorator_list) {
                                stub.class_method_overloads
                                    .entry((cname_tmp.clone(), m.name.to_string()))
                                    .or_default()
                                    .push(sig.clone());
                            }
                            if m.name.as_str() == "__init__" {
                                let param_tys: HashMap<String, PysType> = sig
                                    .params
                                    .iter()
                                    .filter(|p| p.name != "self")
                                    .map(|p| (p.name.clone(), p.ty.clone()))
                                    .collect();
                                extract_init_self_attrs_stub(&m.body, &param_tys, &mut attrs);
                            }
                            methods.insert(m.name.to_string(), sig);
                        }
                        _ => {}
                    }
                }

                let cname = cname_tmp;
                if is_iface || is_typed_dict {
                    let shape = ObjectShape {
                        name: cname.clone(),
                        is_inline: false,
                        fields,
                    };
                    sig_buf.push_str(&format!("iface {}:{};", cname, shape.fields.len()));
                    stub.interfaces.insert(cname, shape);
                } else if is_protocol {
                    let proto = ProtocolShape {
                        name: cname.clone(),
                        methods,
                        attrs,
                        is_runtime_checkable: c.decorator_list.iter().any(|d| {
                            match &d.expression {
                                Expr::Name(n) => n.id.as_str() == "runtime_checkable",
                                Expr::Attribute(a) => a.attr.as_str() == "runtime_checkable",
                                _ => false,
                            }
                        }),
                        readonly_attrs: std::collections::BTreeSet::new(),
                    };
                    sig_buf.push_str(&format!("proto {}:{};", cname, proto.methods.len()));
                    stub.protocols.insert(cname, proto);
                } else {
                    if let Some(val_ty) = enum_base {
                        stub.enums.insert(cname.clone(), val_ty);
                        sig_buf.push_str(&format!("enum {}:{};", cname, attrs.len()));
                    } else if is_dataclass {
                        let shape = ObjectShape {
                            name: cname.clone(),
                            is_inline: false,
                            fields,
                        };
                        sig_buf.push_str(&format!("dc {}:{};", cname, shape.fields.len()));
                        stub.dataclasses.insert(cname.clone(), shape);
                    } else {
                        sig_buf.push_str(&format!("class {}:{};", cname, attrs.len()));
                    }
                    stub.classes.insert(cname.clone(), attrs);
                    stub.class_methods.insert(cname.clone(), methods);
                    let mut parents: Vec<String> = c
                        .bases()
                        .iter()
                        .filter_map(extract_base_class_name)
                        .collect();
                    if c.type_params.is_some() && !parents.iter().any(|p| p == "Generic") {
                        parents.push("Generic".to_string());
                    }
                    if !parents.is_empty() {
                        stub.class_parents.insert(cname.clone(), parents);
                    }
                    if !cls_type_params.is_empty() {
                        stub.class_type_params.insert(cname, cls_type_params);
                    }
                }
            }
            Stmt::Expr(e) => {
                // PEP 3119: `BaseABC.register(SubClass)`
                if let Expr::Call(call) = e.value.as_ref() {
                    if call.arguments.args.len() == 1 {
                        if let (Expr::Attribute(a), Expr::Name(sub)) =
                            (call.func.as_ref(), &call.arguments.args[0])
                        {
                            if a.attr.as_str() == "register" {
                                if let Expr::Name(base) = a.value.as_ref() {
                                    stub.class_parents
                                        .entry(sub.id.to_string())
                                        .or_default()
                                        .push(base.id.to_string());
                                }
                            }
                        }
                    }
                }
            }
            Stmt::AnnAssign(aa) => {
                if let Expr::Name(n) = aa.target.as_ref() {
                    let ty = quick_resolve_type(&aa.annotation, &[]);
                    sig_buf.push_str(&format!("var {}:{};", n.id, ty));
                    stub.variables.insert(n.id.to_string(), ty);
                }
            }
            _ => {}
        }
    }

    // Collect direct + transitive function effects for cross-module @pure/@allow checks
    let mut mod_aliases: HashMap<String, String> = HashMap::new();
    for stmt in &parsed.module.body {
        match stmt {
            Stmt::Import(imp) => {
                for alias in &imp.names {
                    if let Some(asname) = &alias.asname {
                        mod_aliases.insert(asname.to_string(), alias.name.to_string());
                    }
                }
            }
            Stmt::ImportFrom(imp) => {
                if let Some(m) = &imp.module {
                    for alias in &imp.names {
                        let bind = alias
                            .asname
                            .as_ref()
                            .map(|a| a.to_string())
                            .unwrap_or_else(|| alias.name.to_string());
                        mod_aliases.insert(bind, format!("{m}.{}", alias.name));
                    }
                }
            }
            _ => {}
        }
    }
    for stmt in &parsed.module.body {
        if let Stmt::FunctionDef(f) = stmt {
            let mut direct = BTreeSet::new();
            let mut origins = BTreeMap::new();
            let mut fn_aliases = mod_aliases.clone();
            crate::ir::effects::scan_stmts_for_effects(
                &f.body,
                &mut direct,
                &mut origins,
                &mut fn_aliases,
            );
            let labels: BTreeSet<String> = direct
                .into_iter()
                .filter(|e| *e != crate::ir::effects::EffectKind::Pure)
                .map(|e| e.as_str().to_string())
                .collect();
            if !labels.is_empty() {
                stub.function_effects.insert(f.name.to_string(), labels);
            }
        }
    }

    stub.sig_sha256 = sha256_hex(sig_buf.as_bytes());
    Some(stub)
}

fn resolve_intra_stub_type(
    ty: &PysType,
    ifaces: &BTreeMap<String, ObjectShape>,
    protos: &BTreeMap<String, ProtocolShape>,
    aliases: &BTreeMap<String, PysType>,
    seen: &mut HashSet<String>,
) -> PysType {
    match ty {
        PysType::Class(name) => {
            if let Some(sh) = ifaces.get(name) {
                PysType::Object(sh.clone())
            } else if let Some(pr) = protos.get(name) {
                PysType::Protocol(pr.clone())
            } else if let Some(al) = aliases.get(name) {
                if seen.insert(name.clone()) {
                    let res = resolve_intra_stub_type(al, ifaces, protos, aliases, seen);
                    seen.remove(name);
                    res
                } else {
                    ty.clone()
                }
            } else {
                ty.clone()
            }
        }
        PysType::List(t) => PysType::List(Box::new(resolve_intra_stub_type(
            t, ifaces, protos, aliases, seen,
        ))),
        PysType::Sequence(t) => PysType::Sequence(Box::new(resolve_intra_stub_type(
            t, ifaces, protos, aliases, seen,
        ))),
        PysType::Set(t) => PysType::Set(Box::new(resolve_intra_stub_type(
            t, ifaces, protos, aliases, seen,
        ))),
        PysType::Dict(k, v) => PysType::Dict(
            Box::new(resolve_intra_stub_type(k, ifaces, protos, aliases, seen)),
            Box::new(resolve_intra_stub_type(v, ifaces, protos, aliases, seen)),
        ),
        PysType::Tuple(ts) => PysType::Tuple(
            ts.iter()
                .map(|t| resolve_intra_stub_type(t, ifaces, protos, aliases, seen))
                .collect(),
        ),
        PysType::GenericClass(name, args) => PysType::GenericClass(
            name.clone(),
            args.iter()
                .map(|t| resolve_intra_stub_type(t, ifaces, protos, aliases, seen))
                .collect(),
        ),
        PysType::VarTuple(t) => PysType::VarTuple(Box::new(resolve_intra_stub_type(
            t, ifaces, protos, aliases, seen,
        ))),
        PysType::Union(ts) => PysType::union(
            ts.iter()
                .map(|t| resolve_intra_stub_type(t, ifaces, protos, aliases, seen))
                .collect(),
        ),
        PysType::Awaitable(t) => PysType::Awaitable(Box::new(resolve_intra_stub_type(
            t, ifaces, protos, aliases, seen,
        ))),
        PysType::AsyncIterable(t) => PysType::AsyncIterable(Box::new(resolve_intra_stub_type(
            t, ifaces, protos, aliases, seen,
        ))),
        PysType::Callable {
            params,
            ret,
            min_params,
        } => PysType::Callable {
            params: params
                .iter()
                .map(|p| resolve_intra_stub_type(p, ifaces, protos, aliases, seen))
                .collect(),
            ret: Box::new(resolve_intra_stub_type(ret, ifaces, protos, aliases, seen)),
            min_params: *min_params,
        },
        other => other.clone(),
    }
}

fn extract_fn_sig(f: &ruff_python_ast::StmtFunctionDef, type_params: &[String]) -> FunctionSig {
    let mut method_kind = MethodKind::Instance;
    for dec in &f.decorator_list {
        if let Expr::Name(n) = &dec.expression {
            match n.id.as_str() {
                "property" => method_kind = MethodKind::Property,
                "classmethod" => method_kind = MethodKind::ClassMethod,
                "staticmethod" => method_kind = MethodKind::StaticMethod,
                _ => {}
            }
        }
    }
    if matches!(f.name.as_str(), "__class_getitem__" | "__init_subclass__")
        && method_kind == MethodKind::Instance
    {
        method_kind = MethodKind::ClassMethod;
    }
    let params: Vec<ParamSig> = f
        .parameters
        .posonlyargs
        .iter()
        .chain(f.parameters.args.iter())
        .map(|p| ParamSig {
            name: p.parameter.name.to_string(),
            ty: p
                .parameter
                .annotation
                .as_deref()
                .map(|e| quick_resolve_type(e, type_params))
                .unwrap_or(PysType::Any),
            has_default: p.default.is_some(),
            is_kwonly: false,
        })
        .chain(f.parameters.kwonlyargs.iter().map(|p| {
            ParamSig {
                name: p.parameter.name.to_string(),
                ty: p
                    .parameter
                    .annotation
                    .as_deref()
                    .map(|e| quick_resolve_type(e, type_params))
                    .unwrap_or(PysType::Any),
                has_default: p.default.is_some(),
                is_kwonly: true,
            }
        }))
        .collect();
    let vararg_ty = f.parameters.vararg.as_ref().map(|v| {
        v.annotation
            .as_deref()
            .map(|e| quick_resolve_type(e, type_params))
            .unwrap_or(PysType::Any)
    });
    let kwarg_ty = f.parameters.kwarg.as_ref().map(|k| {
        k.annotation
            .as_deref()
            .map(|e| quick_resolve_type(e, type_params))
            .unwrap_or(PysType::Any)
    });
    let ret = f
        .returns
        .as_deref()
        .map(|e| quick_resolve_type(e, type_params))
        .unwrap_or(PysType::Any);
    FunctionSig {
        name: f.name.to_string(),
        params,
        return_type: ret,
        is_variadic: f.parameters.vararg.is_some(),
        has_kwargs: f.parameters.kwarg.is_some(),
        vararg_ty,
        kwarg_ty,
        method_kind,
    }
}

fn quick_literal_value(expr: &Expr) -> Option<LiteralValue> {
    match expr {
        Expr::StringLiteral(s) => Some(LiteralValue::Str(s.value.to_str().to_string())),
        Expr::BooleanLiteral(b) => Some(LiteralValue::Bool(b.value)),
        Expr::NumberLiteral(n) => match &n.value {
            ruff_python_ast::Number::Int(i) => i.as_i64().map(LiteralValue::Int),
            _ => None,
        },
        Expr::UnaryOp(u) if u.op == ruff_python_ast::UnaryOp::USub => {
            if let Expr::NumberLiteral(n) = u.operand.as_ref() {
                if let ruff_python_ast::Number::Int(i) = &n.value {
                    return i
                        .as_i64()
                        .and_then(|v| v.checked_neg())
                        .map(LiteralValue::Int);
                }
            }
            None
        }
        _ => None,
    }
}

fn quick_resolve_type(expr: &Expr, type_params: &[String]) -> PysType {
    quick_resolve_type_d(expr, type_params, 0)
}

fn quick_resolve_type_d(expr: &Expr, type_params: &[String], depth: usize) -> PysType {
    if depth > 4 {
        return PysType::Any;
    }
    match expr {
        Expr::StringLiteral(s) => {
            let txt = s.value.to_str();
            if let Ok(parsed) = parse_module_py314(txt, txt) {
                if parsed.module.body.len() == 1 {
                    if let Stmt::Expr(e) = &parsed.module.body[0] {
                        return quick_resolve_type_d(&e.value, type_params, depth + 1);
                    }
                }
            }
            PysType::Any
        }
        Expr::Name(n) => {
            if type_params.iter().any(|t| t == n.id.as_str()) {
                return PysType::TypeVar(n.id.to_string());
            }
            match n.id.as_str() {
                "int" => PysType::Int,
                "float" => PysType::Float,
                "bool" => PysType::Bool,
                "str" => PysType::Str,
                "LiteralString" => PysType::Str,
                "bytes" | "bytearray" => PysType::Bytes,
                "None" => PysType::NoneType,
                "NoReturn" | "Never" => PysType::Never,
                "i64_array" => PysType::I64Array,
                "f64_array" => PysType::F64Array,
                "Any" => PysType::Any,
                "AnyStr" => PysType::TypeVar("AnyStr".to_string()),
                "Self" => PysType::SelfType,
                "list" | "List" => PysType::List(Box::new(PysType::Any)),
                "set" | "Set" | "frozenset" | "FrozenSet" | "AbstractSet" | "MutableSet" => {
                    PysType::Set(Box::new(PysType::Any))
                }
                "dict" | "Dict" | "Mapping" | "MutableMapping" => {
                    PysType::Dict(Box::new(PysType::Any), Box::new(PysType::Any))
                }
                "tuple" | "Tuple" => PysType::VarTuple(Box::new(PysType::Any)),
                "Sequence" | "MutableSequence" | "Iterable" | "Iterator" | "Collection"
                | "Reversible" | "Generator" => PysType::Sequence(Box::new(PysType::Any)),
                "Callable" => PysType::Callable {
                    params: vec![],
                    ret: Box::new(PysType::Any),
                    min_params: None,
                },
                other => PysType::Class(other.to_string()),
            }
        }
        Expr::NoneLiteral(_) => PysType::NoneType,
        Expr::BinOp(b) => PysType::union(vec![
            quick_resolve_type_d(&b.left, type_params, depth + 1),
            quick_resolve_type_d(&b.right, type_params, depth + 1),
        ]),
        Expr::Subscript(s) => {
            if let Expr::Name(base) = s.value.as_ref() {
                match base.id.as_str() {
                    "Required" | "NotRequired" | "ReadOnly" | "Final" | "ClassVar" | "InitVar"
                    | "Unpack" => quick_resolve_type_d(&s.slice, type_params, depth + 1),
                    "Annotated" => match s.slice.as_ref() {
                        Expr::Tuple(t) if !t.elts.is_empty() => {
                            quick_resolve_type_d(&t.elts[0], type_params, depth + 1)
                        }
                        other => quick_resolve_type_d(other, type_params, depth + 1),
                    },
                    "TypeGuard" => PysType::TypeGuard(Box::new(quick_resolve_type_d(
                        &s.slice,
                        type_params,
                        depth + 1,
                    ))),
                    "TypeIs" => PysType::TypeIs(Box::new(quick_resolve_type_d(
                        &s.slice,
                        type_params,
                        depth + 1,
                    ))),
                    "list" | "List" | "Deque" | "deque" => PysType::List(Box::new(
                        quick_resolve_type_d(&s.slice, type_params, depth + 1),
                    )),
                    "Sequence" | "MutableSequence" | "Collection" | "Reversible" => {
                        PysType::Sequence(Box::new(quick_resolve_type_d(
                            &s.slice,
                            type_params,
                            depth + 1,
                        )))
                    }
                    "Iterable" | "Iterator" | "Generator" => {
                        let y = match s.slice.as_ref() {
                            Expr::Tuple(t) if !t.elts.is_empty() => {
                                quick_resolve_type_d(&t.elts[0], type_params, depth + 1)
                            }
                            other => quick_resolve_type_d(other, type_params, depth + 1),
                        };
                        PysType::Sequence(Box::new(y))
                    }
                    "AsyncIterable" | "AsyncIterator" | "AsyncGenerator" => {
                        let y = match s.slice.as_ref() {
                            Expr::Tuple(t) if !t.elts.is_empty() => {
                                quick_resolve_type_d(&t.elts[0], type_params, depth + 1)
                            }
                            other => quick_resolve_type_d(other, type_params, depth + 1),
                        };
                        PysType::AsyncIterable(Box::new(y))
                    }
                    "set" | "Set" | "frozenset" | "FrozenSet" | "AbstractSet" | "MutableSet" => {
                        PysType::Set(Box::new(quick_resolve_type_d(
                            &s.slice,
                            type_params,
                            depth + 1,
                        )))
                    }
                    "dict" | "Dict" | "Mapping" | "MutableMapping" | "DefaultDict"
                    | "defaultdict" => {
                        if let Expr::Tuple(t) = s.slice.as_ref() {
                            if t.elts.len() == 2 {
                                return PysType::Dict(
                                    Box::new(quick_resolve_type_d(
                                        &t.elts[0],
                                        type_params,
                                        depth + 1,
                                    )),
                                    Box::new(quick_resolve_type_d(
                                        &t.elts[1],
                                        type_params,
                                        depth + 1,
                                    )),
                                );
                            }
                        }
                        PysType::Dict(Box::new(PysType::Any), Box::new(PysType::Any))
                    }
                    "tuple" | "Tuple" => {
                        if let Expr::Tuple(t) = s.slice.as_ref() {
                            if t.elts.len() == 2 && matches!(t.elts[1], Expr::EllipsisLiteral(_)) {
                                return PysType::VarTuple(Box::new(quick_resolve_type_d(
                                    &t.elts[0],
                                    type_params,
                                    depth + 1,
                                )));
                            }
                            PysType::Tuple(
                                t.elts
                                    .iter()
                                    .map(|e| quick_resolve_type_d(e, type_params, depth + 1))
                                    .collect(),
                            )
                        } else {
                            PysType::Tuple(vec![quick_resolve_type_d(
                                &s.slice,
                                type_params,
                                depth + 1,
                            )])
                        }
                    }
                    "Callable" => {
                        if let Expr::Tuple(t) = s.slice.as_ref() {
                            if t.elts.len() == 2 {
                                let params = match &t.elts[0] {
                                    Expr::List(l) => l
                                        .elts
                                        .iter()
                                        .map(|e| quick_resolve_type_d(e, type_params, depth + 1))
                                        .collect(),
                                    _ => Vec::new(),
                                };
                                let ret = quick_resolve_type_d(&t.elts[1], type_params, depth + 1);
                                return PysType::Callable {
                                    params,
                                    ret: Box::new(ret),
                                    min_params: None,
                                };
                            }
                        }
                        PysType::Callable {
                            params: Vec::new(),
                            ret: Box::new(PysType::Any),
                            min_params: None,
                        }
                    }
                    "Union" => {
                        if let Expr::Tuple(t) = s.slice.as_ref() {
                            PysType::union(
                                t.elts
                                    .iter()
                                    .map(|e| quick_resolve_type_d(e, type_params, depth + 1))
                                    .collect(),
                            )
                        } else {
                            quick_resolve_type_d(&s.slice, type_params, depth + 1)
                        }
                    }
                    "Optional" => {
                        PysType::optional(quick_resolve_type_d(&s.slice, type_params, depth + 1))
                    }
                    "Literal" => {
                        let vals: Vec<LiteralValue> = match s.slice.as_ref() {
                            Expr::Tuple(t) => {
                                t.elts.iter().filter_map(quick_literal_value).collect()
                            }
                            other => quick_literal_value(other).into_iter().collect(),
                        };
                        if vals.is_empty() {
                            PysType::Any
                        } else {
                            PysType::Literal(vals)
                        }
                    }
                    "Type" | "type" => PysType::Class("type".to_string()),
                    other => {
                        let targs: Vec<PysType> = match s.slice.as_ref() {
                            Expr::Tuple(t) => t
                                .elts
                                .iter()
                                .map(|e| quick_resolve_type_d(e, type_params, depth + 1))
                                .collect(),
                            single => vec![quick_resolve_type_d(single, type_params, depth + 1)],
                        };
                        PysType::GenericClass(other.to_string(), targs)
                    }
                }
            } else {
                PysType::Any
            }
        }
        _ => PysType::Any,
    }
}

fn extract_base_class_name(base: &Expr) -> Option<String> {
    let raw = match base {
        Expr::Name(n) => n.id.as_str(),
        Expr::Attribute(a) => a.attr.as_str(),
        Expr::Subscript(s) => match s.value.as_ref() {
            Expr::Name(n) => n.id.as_str(),
            Expr::Attribute(a) => a.attr.as_str(),
            _ => return None,
        },
        _ => return None,
    };
    if matches!(raw, "TypedDict" | "Protocol") {
        None
    } else {
        Some(raw.to_string())
    }
}

fn collect_referenced_classes(ty: &PysType, out: &mut HashSet<String>) {
    match ty {
        PysType::Class(c) => {
            out.insert(c.clone());
        }
        PysType::List(t)
        | PysType::Sequence(t)
        | PysType::Set(t)
        | PysType::VarTuple(t)
        | PysType::Awaitable(t)
        | PysType::AsyncIterable(t) => collect_referenced_classes(t, out),
        PysType::Dict(k, v) => {
            collect_referenced_classes(k, out);
            collect_referenced_classes(v, out);
        }
        PysType::Tuple(ts) | PysType::Union(ts) | PysType::GenericClass(_, ts) => {
            for t in ts {
                collect_referenced_classes(t, out);
            }
        }
        _ => {}
    }
}

fn extract_init_self_attrs_stub(
    stmts: &[Stmt],
    param_tys: &HashMap<String, PysType>,
    attrs: &mut BTreeMap<String, PysType>,
) {
    for stmt in stmts {
        match stmt {
            Stmt::AnnAssign(aa) => {
                if let Expr::Attribute(a) = aa.target.as_ref() {
                    if matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self") {
                        attrs
                            .entry(a.attr.to_string())
                            .or_insert_with(|| quick_resolve_type(&aa.annotation, &[]));
                    }
                }
            }
            Stmt::Assign(asgn) => {
                let rhs_ty = match asgn.value.as_ref() {
                    Expr::Name(vn) => param_tys.get(vn.id.as_str()).cloned(),
                    Expr::BooleanLiteral(_) => Some(PysType::Bool),
                    Expr::StringLiteral(_) => Some(PysType::Str),
                    Expr::NoneLiteral(_) => Some(PysType::Any),
                    Expr::NumberLiteral(nl) => match &nl.value {
                        ruff_python_ast::Number::Int(_) => Some(PysType::Int),
                        ruff_python_ast::Number::Float(_) => Some(PysType::Float),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(ty) = rhs_ty {
                    for t in &asgn.targets {
                        if let Expr::Attribute(a) = t {
                            if matches!(a.value.as_ref(), Expr::Name(n) if n.id.as_str() == "self")
                            {
                                attrs
                                    .entry(a.attr.to_string())
                                    .or_insert_with(|| ty.clone());
                            }
                        }
                    }
                }
            }
            Stmt::If(if_s) => {
                extract_init_self_attrs_stub(&if_s.body, param_tys, attrs);
                for c in &if_s.elif_else_clauses {
                    extract_init_self_attrs_stub(&c.body, param_tys, attrs);
                }
            }
            _ => {}
        }
    }
}

fn is_overload_decorator(decs: &[ruff_python_ast::Decorator]) -> bool {
    decs.iter().any(|d| match &d.expression {
        Expr::Name(n) => n.id.as_str() == "overload",
        Expr::Attribute(a) => a.attr.as_str() == "overload",
        _ => false,
    })
}

fn unwrap_required_not_required(
    ann: &Expr,
    default_has_default: bool,
    type_params: &[String],
) -> (PysType, bool) {
    if let Expr::Subscript(s) = ann {
        if let Expr::Name(n) = s.value.as_ref() {
            if n.id.as_str() == "Required" {
                return (quick_resolve_type(&s.slice, type_params), false);
            }
            if n.id.as_str() == "NotRequired" {
                return (quick_resolve_type(&s.slice, type_params), true);
            }
        }
    }
    (quick_resolve_type(ann, type_params), default_has_default)
}

fn is_type_alias_ann(ann: &Expr) -> bool {
    match ann {
        Expr::Name(n) => n.id.as_str() == "TypeAlias",
        Expr::Attribute(a) => a.attr.as_str() == "TypeAlias",
        _ => false,
    }
}

fn is_likely_type_alias_rhs_for_name(lhs: &str, expr: &Expr) -> bool {
    if lhs.chars().next().is_some_and(|c| c.is_ascii_uppercase()) {
        if let Expr::Name(rhs) = expr {
            if matches!(
                rhs.id.as_str(),
                "int"
                    | "float"
                    | "bool"
                    | "str"
                    | "bytes"
                    | "bytearray"
                    | "list"
                    | "dict"
                    | "set"
                    | "frozenset"
                    | "tuple"
                    | "object"
                    | "Any"
            ) {
                return true;
            }
        }
    }
    is_likely_type_alias_rhs(expr)
}

fn is_likely_type_alias_rhs(expr: &Expr) -> bool {
    match expr {
        Expr::Subscript(s) => match s.value.as_ref() {
            Expr::Name(n) => matches!(
                n.id.as_str(),
                "Union"
                    | "Optional"
                    | "Callable"
                    | "Literal"
                    | "list"
                    | "List"
                    | "dict"
                    | "Dict"
                    | "set"
                    | "Set"
                    | "frozenset"
                    | "FrozenSet"
                    | "tuple"
                    | "Tuple"
                    | "Sequence"
                    | "MutableSequence"
                    | "Mapping"
                    | "MutableMapping"
                    | "Iterable"
                    | "Iterator"
                    | "Generator"
                    | "Awaitable"
                    | "Type"
                    | "type"
                    | "Annotated"
            ),
            Expr::Attribute(a) => matches!(
                a.attr.as_str(),
                "Union" | "Optional" | "Callable" | "Literal" | "Sequence" | "Mapping" | "Iterable"
            ),
            _ => false,
        },
        Expr::BinOp(b) if b.op == ruff_python_ast::Operator::BitOr => {
            let is_type_atom = |e: &Expr| -> bool {
                match e {
                    Expr::NoneLiteral(_) => true,
                    Expr::Name(n) => {
                        let s = n.id.as_str();
                        matches!(
                            s,
                            "int"
                                | "float"
                                | "bool"
                                | "str"
                                | "bytes"
                                | "bytearray"
                                | "object"
                                | "Any"
                                | "None"
                        ) || s.chars().next().is_some_and(|c| c.is_ascii_uppercase())
                    }
                    Expr::Subscript(_) => is_likely_type_alias_rhs(e),
                    Expr::BinOp(inner) if inner.op == ruff_python_ast::Operator::BitOr => {
                        is_likely_type_alias_rhs(e)
                    }
                    _ => false,
                }
            };
            is_type_atom(&b.left) && is_type_atom(&b.right)
        }
        _ => false,
    }
}
