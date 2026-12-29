use sabik::frontend::compile_source;
use sabik::lsp::server::{handle_lsp_message, LspState};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::process::Command;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sabik_p11_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn python_bin() -> &'static str {
    static BIN: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        for cand in ["python3", "python"] {
            if Command::new(cand)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                return cand;
            }
        }
        "python3"
    })
}

fn python_include() -> Option<PathBuf> {
    let out = Command::new(python_bin())
        .args([
            "-c",
            "import sysconfig; print(sysconfig.get_path('include') or '')",
        ])
        .output()
        .ok()?;
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    p.join("Python.h").is_file().then_some(p)
}

#[test]
fn modern_typing_annotated_classvar_initvar_override_and_bytearray() {
    let src = r#"@dataclass_transform()
def model_cls(cls: Any) -> Any:
    return cls

class Base:
    version: ClassVar[int] = 1
    def render(self, n: Annotated[int, "gt=0"]) -> str:
        return str(n)

class Child(Base):
    tag: InitVar[str]
    @override
    def render(self, n: Annotated[int, "gt=0"]) -> str:
        return f"v{n}"

def make_buf(xs: list[int]) -> bytearray:
    return bytearray(xs)

if __name__ == "__main__":
    c = Child()
    b = make_buf([65, 66, 67])
    print("OK", c.render(7), len(b), b[0])
"#;
    let dir = temp_dir("modern");
    let file = dir.join("modern.pys");
    std::fs::write(&file, src).unwrap();

    let res = compile_source(&file, src, true);
    let errs: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.severity == sabik::diagnostics::Severity::Error)
        .collect();
    assert!(errs.is_empty(), "unexpected strict errors: {errs:?}");

    let run = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "run failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(stdout.contains("OK v7 3 65"), "{stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_cpp20_bytes_bytearray_and_scalar_tuple_return_parity() {
    let src = r#"@pure
def checksum(buf: bytes) -> int:
    acc = 0
    for b in buf:
        acc += b
    return acc

@pure
def xor_inplace(buf: bytearray, key: int) -> None:
    for i in range(len(buf)):
        buf[i] = buf[i] ^ key

@pure
def write_one(buf: bytearray, idx: int, val: int) -> None:
    for _ in range(1):
        buf[idx] = val

@pure
def stats(xs: list[int]) -> tuple[int, float]:
    total = 0
    for i in range(len(xs)):
        total += xs[i]
    avg = total / len(xs)
    return (total, avg)

@pure
def trio(n: int) -> tuple[int, int, bool]:
    s = 0
    for i in range(n):
        s += i
    return (s, n, s > 5)

if __name__ == "__main__":
    ro = b"\x01\x02\x03\xff"
    print("CSUM", checksum(ro))
    ba = bytearray([10, 20, 30, 40])
    xor_inplace(ba, 0x0F)
    print("XOR", list(ba))
    try:
        xor_inplace(ro, 1)
        print("RO_MUTATED")
    except TypeError:
        print("RO_BLOCKED")
    try:
        write_one(ba, 0, 256)
        print("OOR_BYTE_OK")
    except ValueError:
        print("OOR_BYTE_BLOCKED")
    print("STATS", stats([2, 4, 6, 8]))
    print("TRIO", trio(5))
"#;
    let dir = temp_dir("bytes_tup");
    let file = dir.join("bt.pys");
    std::fs::write(&file, src).unwrap();

    // Check emitted C++20 contains PysSliceU8 & PysTuple_ and compiles cleanly under -Werror
    let insp = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["inspect"])
        .arg(&file)
        .args(["--target", "cpp"])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let cpp = String::from_utf8_lossy(&insp.stdout).to_string();
    assert!(cpp.contains("PysSliceU8"), "missing PysSliceU8:\n{cpp}");
    assert!(
        cpp.contains("PysTuple_i64_f64"),
        "missing PysTuple_i64_f64:\n{cpp}"
    );
    assert!(
        cpp.contains("PysTuple_i64_i64_b"),
        "missing PysTuple_i64_i64_b:\n{cpp}"
    );

    if let (Some(inc), Some(cxx)) = (python_include(), sabik::codegen::compiler::detect_cxx()) {
        for (idx, chunk) in cpp.split("// === Region:").enumerate() {
            let trimmed = chunk.trim();
            if trimmed.is_empty() {
                continue;
            }
            let body = format!("// === Region: {trimmed}\n");
            let cpp_path = dir.join(format!("r_{idx}.cpp"));
            std::fs::write(&cpp_path, &body).unwrap();
            let st = Command::new(&cxx.program)
                .args(&cxx.extra_args)
                .args([
                    "-std=c++20",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fsyntax-only",
                    "-fPIC",
                    "-DSABIK_HAS_PYTHON_H",
                ])
                .arg(format!("-I{}", inc.display()))
                .arg(&cpp_path)
                .output()
                .unwrap();
            assert!(
                st.status.success(),
                "region {idx} failed -Wall -Wextra -Werror:\n{}",
                String::from_utf8_lossy(&st.stderr)
            );
        }
    }

    // Check bit-exact parity across default C++20 and PYS_NO_CXX=1 (and SABIK_NO_CAPI=1)
    let mut outputs = Vec::new();
    for (no_cxx, no_capi) in [(false, false), (false, true), (true, false)] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_sabik"));
        cmd.args(["run"]).arg(&file);
        if no_cxx {
            cmd.env("PYS_NO_CXX", "1");
        }
        if no_capi {
            cmd.env("SABIK_NO_CAPI", "1");
        }
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout).to_string();
        let stderr = String::from_utf8_lossy(&out.stderr).to_string();
        assert!(
            out.status.success(),
            "run failed (no_cxx={no_cxx}, no_capi={no_capi})!\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(stdout.contains("CSUM 261"), "{stdout}");
        assert!(stdout.contains("XOR [5, 27, 17, 39]"), "{stdout}");
        assert!(stdout.contains("RO_BLOCKED"), "{stdout}");
        assert!(stdout.contains("OOR_BYTE_BLOCKED"), "{stdout}");
        assert!(stdout.contains("STATS (20, 5.0)"), "{stdout}");
        assert!(stdout.contains("TRIO (10, 5, True)"), "{stdout}");
        outputs.push(stdout);
    }
    assert_eq!(outputs[0], outputs[1], "FASTCALL vs ctypes parity mismatch");
    assert_eq!(outputs[0], outputs[2], "C++20 vs CPython parity mismatch");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn property_based_type_soundness_fuzzer_60_programs() {
    let dir = temp_dir("soundness_fuzz");
    // Deterministically generate 60 well-typed `.pys` programs combining primitives, loops,
    // bytes, bytearray, lists, tuples, interfaces, Annotated, narrowing & @override.
    let mut combined_py = String::new();
    let mut seed: u64 = 0x5AB1_C0DE_2026_0001;
    let mut next = || -> u64 {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };

    for idx in 0..60 {
        let a = ((next() % 17) as i64) + 1;
        let b = ((next() % 13) as i64) + 2;
        let kind = idx % 6;
        let snippet = match kind {
            0 => format!(
                "@pure\ndef fn_{idx}(n: Annotated[int, \"ge=0\"]) -> tuple[int, float]:\n    s = 0\n    for i in range(n):\n        s += (i * {a}) + {b}\n    return (s, s / 2)\n"
            ),
            1 => format!(
                "@pure\ndef fn_{idx}(buf: bytes) -> int:\n    h = {a}\n    for x in buf:\n        h = (h * 3 + x) % 1000003\n    return h\n"
            ),
            2 => format!(
                "@pure\ndef fn_{idx}(xs: list[int]) -> tuple[int, int, bool]:\n    lo = 999999\n    hi = -999999\n    for i in range(len(xs)):\n        v = xs[i] + {a}\n        if v < lo: lo = v\n        if v > hi: hi = v\n    return (lo, hi, hi >= lo)\n"
            ),
            3 => format!(
                "def fn_{idx}(v: int | str | None) -> int:\n    if v is None: return {a}\n    if isinstance(v, int): return v + {b}\n    return len(v)\n"
            ),
            4 => format!(
                "@pure\ndef fn_{idx}(p: {{\"x\": int, \"y\": float}}, k: int) -> float:\n    acc = 0.0\n    for _ in range(k):\n        acc += p[\"x\"] * {a} + p[\"y\"]\n    return acc\n"
            ),
            _ => format!(
                "@pure\ndef fn_{idx}(b: bytearray) -> int:\n    s = 0\n    for i in range(len(b)):\n        b[i] = (b[i] ^ {a}) % 256\n        s += b[i]\n    return s\n"
            ),
        };
        let check = compile_source(Path::new(&format!("snd_{idx}.pys")), &snippet, true);
        let errs: Vec<_> = check
            .diagnostics
            .iter()
            .filter(|d| d.severity == sabik::diagnostics::Severity::Error)
            .collect();
        assert!(
            errs.is_empty(),
            "soundness program #{idx} failed strict check:\n{snippet}\nerrs: {errs:?}"
        );
        combined_py.push_str(&snippet);
        combined_py.push('\n');
    }
    combined_py.push_str("if __name__ == '__main__':\n");
    for idx in 0..60 {
        let call = match idx % 6 {
            0 => format!("    print('R{idx}', fn_{idx}(5))\n"),
            1 => format!("    print('R{idx}', fn_{idx}(b'sabik!'))\n"),
            2 => format!("    print('R{idx}', fn_{idx}([1, 2, 3, 4]))\n"),
            3 => format!("    print('R{idx}', fn_{idx}(None), fn_{idx}(3), fn_{idx}('hi'))\n"),
            4 => format!("    print('R{idx}', fn_{idx}({{'x': 2, 'y': 0.5}}, 3))\n"),
            _ => format!("    print('R{idx}', fn_{idx}(bytearray([1, 2, 3])))\n"),
        };
        combined_py.push_str(&call);
    }

    let file = dir.join("soundness_60.pys");
    std::fs::write(&file, &combined_py).unwrap();
    let check_all = compile_source(&file, &combined_py, true);
    let errs: Vec<_> = check_all
        .diagnostics
        .iter()
        .filter(|d| d.severity == sabik::diagnostics::Severity::Error)
        .collect();
    assert!(errs.is_empty(), "combined soundness file errors: {errs:?}");

    let run_cxx = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .output()
        .unwrap();
    let run_py = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .env("PYS_NO_CXX", "1")
        .args(["run"])
        .arg(&file)
        .output()
        .unwrap();
    let out_cxx = String::from_utf8_lossy(&run_cxx.stdout);
    let out_py = String::from_utf8_lossy(&run_py.stdout);
    assert!(
        run_cxx.status.success(),
        "C++20 soundness run failed:\n{}",
        String::from_utf8_lossy(&run_cxx.stderr)
    );
    assert!(
        run_py.status.success(),
        "CPython soundness run failed:\n{}",
        String::from_utf8_lossy(&run_py.stderr)
    );
    assert_eq!(out_cxx, out_py, "soundness 60-program parity mismatch!");
    assert_eq!(out_cxx.lines().count(), 60);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lsp_formatting_inlay_hints_and_cross_file_references() {
    let mut state = LspState::default();
    let init = handle_lsp_message(
        &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        &mut state,
    );
    let caps = &init[0]["result"]["capabilities"];
    assert_eq!(caps["documentFormattingProvider"], true);
    assert_eq!(caps["inlayHintProvider"], true);
    assert_eq!(caps["referencesProvider"], true);

    let uri_a = "file:///ws/kernel.pys";
    let src_a = "def helper(n:int)->int:\n  s=0\n  for i in range(n):\n    s+=i\n  return s\n";
    let uri_b = "file:///ws/app.pys";
    let src_b = "x = helper(10)\ny = helper(20)\n";

    handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": uri_a, "text": src_a}}
        }),
        &mut state,
    );
    handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {"textDocument": {"uri": uri_b, "text": src_b}}
        }),
        &mut state,
    );

    // 1. textDocument/formatting
    let fmt_resp = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/formatting",
            "params": {"textDocument": {"uri": uri_a}}
        }),
        &mut state,
    );
    let edits = fmt_resp[0]["result"].as_array().unwrap();
    assert_eq!(edits.len(), 1);
    let formatted = edits[0]["newText"].as_str().unwrap();
    assert!(
        formatted.contains("def helper(n: int) -> int:"),
        "formatted:\n{formatted}"
    );

    // 2. textDocument/inlayHint
    let hint_resp = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "textDocument/inlayHint",
            "params": {
                "textDocument": {"uri": uri_a},
                "range": {"start": {"line": 0, "character": 0}, "end": {"line": 10, "character": 0}}
            }
        }),
        &mut state,
    );
    let hints = hint_resp[0]["result"].as_array().unwrap();
    assert_eq!(hints.len(), 1);
    let label = hints[0]["label"].as_str().unwrap();
    assert!(label.contains("native-scalar"), "unexpected hint: {label}");

    // 3. textDocument/references (includeDeclaration: true vs false across 2 open files)
    let refs_all = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "textDocument/references",
            "params": {
                "textDocument": {"uri": uri_a},
                "position": {"line": 0, "character": 5},
                "context": {"includeDeclaration": true}
            }
        }),
        &mut state,
    );
    let all_locs = refs_all[0]["result"].as_array().unwrap();
    assert_eq!(all_locs.len(), 3, "expected 1 decl + 2 calls: {all_locs:?}");

    let refs_no_decl = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "textDocument/references",
            "params": {
                "textDocument": {"uri": uri_a},
                "position": {"line": 0, "character": 5},
                "context": {"includeDeclaration": false}
            }
        }),
        &mut state,
    );
    let call_locs = refs_no_decl[0]["result"].as_array().unwrap();
    assert_eq!(
        call_locs.len(),
        2,
        "expected only 2 cross-file call refs: {call_locs:?}"
    );
}
