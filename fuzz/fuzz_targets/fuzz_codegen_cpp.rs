#![no_main]

use libfuzzer_sys::fuzz_target;
use sabik::codegen::cpp_gen::generate_cpp_regions;
use sabik::frontend::compile_source;
use std::path::Path;

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    let res = compile_source(Path::new("fuzz.pys"), s, false);
    if let (Some(hir), Some(analysis)) = (&res.hir, &res.analysis) {
        let regions = generate_cpp_regions(hir, analysis, s, &res.lowered_parse_source);
        for reg in regions {
            assert!(
                !reg.cpp_source.is_empty(),
                "generated C++20 region must not be empty"
            );
        }
    }
});
