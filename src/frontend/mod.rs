pub mod match_check;
pub mod narrowing;
pub mod parser;
pub mod preprocessor;
pub mod stdlib_stubs;
pub mod stubs;
pub mod type_checker;
pub mod types;
pub mod typeshed;
pub mod variance;

use crate::diagnostics::Diagnostic;
use crate::ir::analysis::{analyze_hir_regions, RegionAnalysis};
use crate::ir::effects::{analyze_effects, EffectReport};
use crate::ir::hir::HirModule;
use crate::project::config::{discover_project, has_strict_pragma};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct FrontendCompileResult {
    pub file: String,
    pub original_source: String,
    pub lowered_parse_source: String,
    pub is_pys: bool,
    pub strict_mode: bool,
    pub hir: Option<HirModule>,
    pub effects: Option<EffectReport>,
    pub analysis: Option<RegionAnalysis>,
    pub diagnostics: Vec<Diagnostic>,
}

/// Compile a file or virtual buffer (`--stdin --as <path>`) through:
/// Preprocessor -> PY314 Parser -> Strict/Compat Type Checker -> HirModule -> Effect Verifier -> Region Analyzer.
pub fn compile_source(
    virtual_path: &Path,
    source: &str,
    force_strict: bool,
) -> FrontendCompileResult {
    let file_str = virtual_path.display().to_string();
    let ext = virtual_path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("");
    let is_pys = ext.eq_ignore_ascii_case("pys");
    let (project_root, cfg) = discover_project(virtual_path);
    let strict_mode = force_strict
        || (is_pys && cfg.strict_pys)
        || (!is_pys && (cfg.strict_py || has_strict_pragma(source)));

    let pre = if is_pys {
        preprocessor::preprocess_pys(source)
    } else {
        preprocessor::PreprocessOutput::identity(source)
    };

    let parsed = match parser::parse_module_py314(&pre.lowered_source, source) {
        Ok(p) => p,
        Err(diags) => {
            return FrontendCompileResult {
                file: file_str,
                original_source: source.to_string(),
                lowered_parse_source: pre.lowered_source,
                is_pys,
                strict_mode,
                hir: None,
                effects: None,
                analysis: None,
                diagnostics: diags,
            };
        }
    };

    let stub_loader = stubs::StubLoader::new(
        virtual_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf(),
        project_root,
    );

    let (hir, mut diags) = type_checker::check_and_build_hir(
        &file_str,
        source,
        &parsed.module,
        &pre.interface_offsets,
        is_pys,
        strict_mode,
        &stub_loader,
    );

    let (effects, effect_diags) = analyze_effects(&hir, &parsed.module, source);
    diags.extend(effect_diags);

    let (analysis, analysis_diags) = analyze_hir_regions(&hir, &parsed.module, &effects, source);
    diags.extend(analysis_diags);

    // Deterministic diagnostic ordering by (line, column, code)
    diags.sort_by(|a, b| {
        a.line
            .cmp(&b.line)
            .then(a.column.cmp(&b.column))
            .then(a.code.as_str().cmp(b.code.as_str()))
    });

    FrontendCompileResult {
        file: file_str,
        original_source: source.to_string(),
        lowered_parse_source: pre.lowered_source,
        is_pys,
        strict_mode,
        hir: Some(hir),
        effects: Some(effects),
        analysis: Some(analysis),
        diagnostics: diags,
    }
}
