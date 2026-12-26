#![no_main]

use libfuzzer_sys::fuzz_target;
use sabik::backend_py::formatter::format_pys_source;
use sabik::diagnostics::apply_fix_patches;
use sabik::frontend::compile_source;
use sabik::frontend::preprocessor::preprocess_pys;
use sabik::source_map::SourceMap;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    // 1. Preprocessor must never panic and must preserve exact line count
    let pre = preprocess_pys(s);
    assert_eq!(
        s.split('\n').count(),
        pre.lowered_source.split('\n').count(),
        "preprocess_pys line-count drift"
    );

    // 2. SourceMap coordinate round-trips must never panic on char boundaries
    let sm = SourceMap::from_source(s);
    let step = (s.len() / 8 + 1).max(1);
    for (bi, _) in s.char_indices().step_by(step) {
        let pos = sm.byte_to_pos(s, bi);
        let _ = sm.pos_to_byte(s, pos);
    }

    // 3. Frontend (.pys strict + .py compat) and FixPatch application must never panic
    let res_pys = compile_source(Path::new("fuzz.pys"), s, true);
    let _ = apply_fix_patches(s, &res_pys.diagnostics);
    let _ = compile_source(Path::new("fuzz.py"), s, false);

    // 4. Formatter must never panic and must be strictly idempotent
    let f1 = format_pys_source(s);
    let f2 = format_pys_source(&f1);
    assert_eq!(f1, f2, "format_pys_source is not idempotent");
});
