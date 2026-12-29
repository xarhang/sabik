use crate::frontend::types::{FunctionSig, ObjectShape, PysType};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleHashes {
    pub source_sha256: String,
    pub sig_sha256: String,
    pub body_sha256: String,
    pub imported_sig_hashes: BTreeMap<String, String>,
    pub transitive_key: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CallTrust {
    /// Statically verified `.pys` -> `.pys` internal edge: ZERO runtime checks emitted.
    VerifiedInternal,
    /// Crosses from untyped `.py`, `Any`, `parse_json`, or public module entrypoint: emit AOT boundary guard.
    UntrustedBoundary,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InlineShapeSpan {
    pub start_byte: usize,
    pub end_byte: usize,
    pub shape_name: String,
    pub shape: ObjectShape,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InterfaceSpan {
    pub name: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HirFunction {
    pub name: String,
    pub sig: FunctionSig,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub decorators: Vec<String>,
    pub docstring: Option<String>,
    pub is_pure_contract: bool,
    pub allowed_effects: Option<BTreeSet<String>>,
    pub is_fast_math: bool,
    pub has_loop: bool,
    pub has_par_range: bool,
    pub callees: BTreeSet<String>,
    /// True if function is called only from statically verified `.pys` sites (candidates for internal erasure).
    pub internal_entry_trust: CallTrust,
    /// Parameter types that require boundary validation when called from untrusted callers.
    pub boundary_guarded_params: Vec<(String, PysType)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HirCallSite {
    pub caller: String,
    pub callee: String,
    pub line: usize,
    pub trust: CallTrust,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HirImport {
    pub module: String,
    pub names: Vec<String>,
    pub line: usize,
    #[serde(default)]
    pub level: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HirClassField {
    pub name: String,
    pub ty: PysType,
    #[serde(default)]
    pub has_default: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HirClassMethod {
    pub name: String,
    pub sig: FunctionSig,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(default)]
    pub is_static: bool,
    #[serde(default)]
    pub is_classmethod: bool,
    #[serde(default)]
    pub is_property: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HirClass {
    pub name: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(default)]
    pub bases: Vec<String>,
    #[serde(default)]
    pub decorators: Vec<String>,
    #[serde(default)]
    pub is_dataclass: bool,
    #[serde(default)]
    pub fields: Vec<HirClassField>,
    #[serde(default)]
    pub methods: Vec<HirClassMethod>,
}

/// Unified Typed High-Level Intermediate Representation shared across all backends:
/// Python transformer, `pys emit-py`, `pys explain`, `pys context`, `pys schema`, C++20 codegen, and LSP/MCP.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HirModule {
    pub file: String,
    pub is_pys: bool,
    pub strict_mode: bool,
    pub hashes: ModuleHashes,
    pub interfaces: BTreeMap<String, ObjectShape>,
    pub interface_spans: Vec<InterfaceSpan>,
    pub inline_shape_spans: Vec<InlineShapeSpan>,
    pub functions: Vec<HirFunction>,
    #[serde(default)]
    pub classes: Vec<HirClass>,
    pub call_sites: Vec<HirCallSite>,
    pub imports: Vec<HirImport>,
    pub top_level_vars: BTreeMap<String, PysType>,
    #[serde(default)]
    pub imported_fn_effects: BTreeMap<String, BTreeSet<String>>,
}

impl HirModule {
    pub fn get_function(&self, name: &str) -> Option<&HirFunction> {
        self.functions.iter().find(|f| f.name == name)
    }
}
