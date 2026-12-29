#![no_main]

use libfuzzer_sys::fuzz_target;
use sabik::backend_py::transformer::emit_runtime_python;
use sabik::codegen::bridge::{build_native_bridge, merge_native_bridge_into_python};
use sabik::codegen::compiler::CompiledArtifact;
use sabik::codegen::cpp_gen::generate_cpp_regions;
use sabik::frontend::compile_source;
use std::path::{Path, PathBuf};

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    // Exercise both strict `.pys` and non-strict `.py` (unlocking NativeClass, TopLoop,
    // native str/dict, and CompiledCapi codegen + bridge + SourceMap paths).
    for vpath in ["fuzz.pys", "fuzz.py"] {
        let res = compile_source(Path::new(vpath), s, false);
        if let (Some(hir), Some(analysis)) = (&res.hir, &res.analysis) {
            let regions = generate_cpp_regions(hir, analysis, s, &res.lowered_parse_source);
            for reg in &regions {
                assert!(
                    !reg.cpp_source.is_empty(),
                    "generated C++20 region must not be empty"
                );
            }
            if !regions.is_empty() {
                let dummy_pairs: Vec<_> = regions
                    .iter()
                    .map(|reg| {
                        (
                            reg.spec.clone(),
                            CompiledArtifact {
                                py_name: reg.spec.py_name.clone(),
                                c_symbol: reg.spec.c_symbol.clone(),
                                so_path: PathBuf::from("/tmp/fuzz_dummy.so"),
                                cache_hit: true,
                                compiler_id: "fuzz".to_string(),
                            },
                        )
                    })
                    .collect();
                let bridge = build_native_bridge(vpath, &dummy_pairs);
                let transformed = emit_runtime_python(hir, s, &res.lowered_parse_source);
                let (merged, _sm) = merge_native_bridge_into_python(hir, &transformed, &bridge);
                assert!(!merged.is_empty(), "merged bridge Python must not be empty");
            }
        }
    }
});
