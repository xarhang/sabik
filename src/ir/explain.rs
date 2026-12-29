use crate::ir::analysis::{ExecTier, RegionAnalysis};
use crate::ir::effects::EffectReport;
use crate::ir::hir::HirModule;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExplainReport {
    pub file: String,
    pub strict_mode: bool,
    pub sig_sha256: String,
    pub transitive_key: String,
    pub module_effects: Vec<String>,
    pub functions: Vec<crate::ir::analysis::FunctionRegionInfo>,
}

pub fn build_explain_report(
    hir: &HirModule,
    effects: &EffectReport,
    analysis: &RegionAnalysis,
) -> ExplainReport {
    let module_effects = effects
        .module_effects
        .iter()
        .map(|e| e.as_str().to_string())
        .collect();
    ExplainReport {
        file: hir.file.clone(),
        strict_mode: hir.strict_mode,
        sig_sha256: hir.hashes.sig_sha256.clone(),
        transitive_key: hir.hashes.transitive_key.clone(),
        module_effects,
        functions: analysis.functions.clone(),
    }
}

pub fn format_explain_json(report: &ExplainReport) -> String {
    serde_json::to_string_pretty(report).unwrap_or_else(|_| "{}".to_string())
}

pub fn format_explain_human(report: &ExplainReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "Sabik Explain: {} (strict={}, effects=[{}])\n",
        report.file,
        report.strict_mode,
        report.module_effects.join(", ")
    ));
    out.push_str(&format!(
        "  sig_sha256: {}  transitive_key: {}\n",
        &report.sig_sha256[..12.min(report.sig_sha256.len())],
        &report.transitive_key[..12.min(report.transitive_key.len())]
    ));
    for f in &report.functions {
        let badge = match f.tier {
            ExecTier::NativeSimdNogil => "NATIVE-SIMD-NOGIL",
            ExecTier::NativeScalar => "NATIVE-SCALAR",
            ExecTier::CompiledCapi => "COMPILED-CAPI",
            ExecTier::PythonZeroCost => "PYTHON-ZERO-COST",
            ExecTier::PythonFallback => "PYTHON-FALLBACK",
        };
        out.push_str(&format!(
            "  - L{:<4} {:<24} [{}] effects=[{}] region={}\n",
            f.line,
            f.name,
            badge,
            f.effects.join(","),
            f.region_sha256
        ));
        for w in &f.marshaling_warnings {
            out.push_str(&format!("      ! perf: {}\n", w));
        }
        if let Some(fb) = &f.fallback {
            out.push_str(&format!("      * fallback (L{}): {}\n", fb.line, fb.reason));
            out.push_str(&format!("      = hint: {}\n", fb.hint));
        }
    }
    out
}
