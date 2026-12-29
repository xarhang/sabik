#![no_main]

use libfuzzer_sys::fuzz_target;
use sabik::ai::schema_gen::{synthesize_module_schemas, SchemaTarget};
use sabik::backend_py::transformer::emit_runtime_python;
use sabik::frontend::compile_source;
use sabik::ir::explain::build_explain_report;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if let Ok(src) = std::str::from_utf8(data) {
        if src.len() > 8192 {
            return;
        }
        let compiled = compile_source(Path::new("fuzz.pys"), src, true);
        if let Some(ref hir) = compiled.hir {
            // 1. Transformer & AOT validator safety: never interpolate field names into Python f-strings
            let tf = emit_runtime_python(hir, src, &compiled.lowered_parse_source);
            if let Some(after_val) = tf.python_source.split("def _pys_val_").nth(1) {
                let val_section = after_val
                    .split("\n_PYS_FAST_VALIDATORS")
                    .next()
                    .unwrap_or(after_val);
                assert!(
                    !val_section.contains("raise TypeError(f\"E009"),
                    "validator interpolated raw field name into Python f-string"
                );
            }

            // 2. Effects + region analysis explain report (never panic)
            if let (Some(ref effects), Some(ref analysis)) = (&compiled.effects, &compiled.analysis)
            {
                let _ = build_explain_report(hir, effects, analysis);
            }

            // 3. Schema synthesis across all 3 targets (must return valid JSON objects)
            for target in [SchemaTarget::Mcp, SchemaTarget::OpenAi, SchemaTarget::Gemini] {
                let schema = synthesize_module_schemas(hir, target);
                assert!(schema.is_object(), "schema output must be JSON object");
            }
        }
    }
});
