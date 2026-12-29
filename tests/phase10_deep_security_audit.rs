use sabik::ai::mcp_server::{handle_mcp_request, read_bounded_mcp_line};
use sabik::runtime::pkg_manager::add_packages;
use serde_json::json;
use std::io::Cursor;
use std::path::PathBuf;
use std::process::Command;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sabik_p10_{}_{}", tag, std::process::id()));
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
fn inline_interface_special_keys_prevent_python_and_cpp_code_injection() {
    let dir = temp_dir("inj");
    let file = dir.join("inj.pys");
    let marker = dir.join("pwn_marker.txt");
    let marker_esc = marker.display().to_string().replace('\\', "/");

    let src = format!(
        r#"def read_api(o: {{"x-api-key": str, "k{{1+1}}": int, "a\"; __import__('os').system('echo PWNED > {marker_esc}'); #": float}}) -> float:
    return o["a\"; __import__('os').system('echo PWNED > {marker_esc}'); #"]

if __name__ == "__main__":
    raw = '{{"x-api-key": "abc", "k{{1+1}}": 42, "a\\"; __import__(\'os\').system(\'echo PWNED > {marker_esc}\'); #": 3.5}}'
    obj = parse_json[{{"x-api-key": str, "k{{1+1}}": int, "a\"; __import__('os').system('echo PWNED > {marker_esc}'); #": float}}](raw)
    print("OBJ_OK", obj["x-api-key"], read_api(obj))
    try:
        parse_json[{{"x-api-key": str, "k{{1+1}}": int, "a\"; __import__('os').system('echo PWNED > {marker_esc}'); #": float}}]('{{"x-api-key": "abc", "k{{1+1}}": "bad"}}')
        print("BAD_ACCEPTED")
    except TypeError as e:
        print("VALIDATION_ERR", str(e))
"#
    );
    std::fs::write(&file, &src).unwrap();

    // Check transformed Python & execute safely
    let run = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&run.stdout);
    let stderr = String::from_utf8_lossy(&run.stderr);
    assert!(
        run.status.success(),
        "inline special keys failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    assert!(
        !marker.exists(),
        "Python/C++ code injection executed side-effect marker!"
    );
    assert!(stdout.contains("OBJ_OK abc 3.5"), "{stdout}");
    assert!(stdout.contains("VALIDATION_ERR"), "{stdout}");
    assert!(
        stdout.contains("k{1+1}") && !stdout.contains("k2:"),
        "f-string brace expression must NOT be evaluated in error message:\n{stdout}"
    );

    // Direct unit check on generated Python validator & C++20 codegen safety
    let res = sabik::frontend::compile_source(&file, &src, false);
    let hir = res.hir.expect("HIR must exist");
    let tf =
        sabik::backend_py::transformer::emit_runtime_python(&hir, &src, &res.lowered_parse_source);
    assert!(
        tf.python_source.contains(" = TypedDict("),
        "unsafe keys must emit functional TypedDict:\n{}",
        tf.python_source
    );
    let val_section = tf
        .python_source
        .split("def _pys_val_")
        .skip(1)
        .collect::<Vec<_>>()
        .join("def _pys_val_");
    let val_section = val_section
        .split("\n_PYS_FAST_VALIDATORS")
        .next()
        .unwrap_or(&val_section);
    assert!(
        !val_section.contains("raise TypeError(f\"E009"),
        "validator must never interpolate field names into Python f-strings:\n{val_section}"
    );

    // Ensure C++20 codegen never injects raw unescaped key names into identifiers or string literals
    let cpp_src = r#"@pure
def touch(p: {"x-api-key": int, "bad\"); system(\"id\"); //": float}, n: int) -> float:
    acc = 0.0
    for _ in range(n):
        acc += p["bad\"); system(\"id\"); //"]
    return acc
"#;
    let cpp_file = dir.join("cpp_inj.pys");
    std::fs::write(&cpp_file, cpp_src).unwrap();
    let insp = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["inspect"])
        .arg(&cpp_file)
        .args(["--target", "cpp"])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let cpp = String::from_utf8_lossy(&insp.stdout).to_string();
    assert!(
        cpp.contains("pys_u_"),
        "expected hashed safe C++20 identifier for non-ASCII/punctuation field name:\n{cpp}"
    );
    assert!(
        !cpp.contains("system(\"id\")"),
        "raw unescaped string literal breakout leaked into C++20:\n{cpp}"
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
                "C++20 syntax check failed for region {idx}:\n{}",
                String::from_utf8_lossy(&st.stderr)
            );
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn mcp_batch_rejects_nested_dotdot_traversal_and_bounded_line_reader() {
    for bad_path in [
        "../escape.pys",
        "sub/../../escape.pys",
        "/etc/passwd",
        "\\windows\\system32\\cmd.exe",
        "ok\0bad.pys",
    ] {
        let resp = handle_mcp_request(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "sabik_check_virtual_batch",
                "arguments": {
                    "files": [{"path": bad_path, "source": "x: int = 1\n"}]
                }
            }
        }))
        .unwrap();
        let text = resp["result"]["content"][0]["text"].as_str().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(text).unwrap();
        assert!(
            parsed
                .get("error")
                .and_then(|v| v.as_str())
                .is_some_and(|e| e.contains("traversal")),
            "expected traversal rejection for {bad_path:?}, got: {parsed}"
        );
    }

    // Old `.replace("..", "")` turned "....//....//tmp/sabik_pwn.pys" into "//tmp/sabik_pwn.pys"
    // outside stage_dir. Verify it now stays strictly inside the isolated temp stage directory.
    let nested_resp = handle_mcp_request(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "sabik_check_virtual_batch",
            "arguments": {
                "files": [{"path": "....//....//tmp/sabik_pwn.pys", "source": "x: int = 1\n"}]
            }
        }
    }))
    .unwrap();
    let nested_text = nested_resp["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let nested_parsed: serde_json::Value = serde_json::from_str(nested_text).unwrap();
    let staged_file = nested_parsed["results"][0]["explain"]["file"]
        .as_str()
        .unwrap_or("");
    assert!(
        staged_file.contains("sabik_mcp_batch_"),
        "expected staged file to remain inside stage dir, got: {staged_file}"
    );
    assert!(!std::path::Path::new("/tmp/sabik_pwn.pys").exists());

    // Bounded MCP line reader: rejects oversized line, drains through `\n`, and keeps reading next valid line.
    let data = format!("{}\n{{\"ok\":true}}\n", "x".repeat(64));
    let mut cursor = Cursor::new(data.as_bytes());
    let first = read_bounded_mcp_line(&mut cursor, 32).unwrap();
    assert!(matches!(first, Some(Err(n)) if n >= 64));
    let second = read_bounded_mcp_line(&mut cursor, 32).unwrap();
    assert!(matches!(second, Some(Ok(ref s)) if s.trim() == "{\"ok\":true}"));
    let eof = read_bounded_mcp_line(&mut cursor, 32).unwrap();
    assert!(eof.is_none());
}

#[test]
fn pkg_manager_rejects_argument_injection() {
    let dir = temp_dir("pkg");
    for (bad, needle) in [
        (
            "--index-url=https://evil.invalid/simple",
            "option flags are not allowed",
        ),
        ("-r", "option flags are not allowed"),
        ("-e", "option flags are not allowed"),
        (
            "requests\n--extra-index-url=https://evil.invalid",
            "control characters are not allowed",
        ),
        ("   ", "empty package specifier"),
        ("pkg\0name", "control characters are not allowed"),
    ] {
        let err = add_packages(&dir, &[bad.to_string()]);
        let msg = err
            .expect_err(&format!("add_packages must reject malicious spec {bad:?}"))
            .to_string();
        assert!(
            msg.contains(needle),
            "expected {needle:?} for {bad:?}, got: {msg:?}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sandbox_blocks_memfd_unshare_popen_and_fcntl() {
    let dir = temp_dir("sbx_extra");
    let script = dir.join("extra.py");
    std::fs::write(
        &script,
        r#"import os

def check(name, fn):
    try:
        fn()
        print("LEAKED", name)
    except Exception as e:
        print("BLOCKED", name, type(e).__name__, str(e))

check("os_popen", lambda: os.popen("echo hi"))
check("os_kill", lambda: os.kill(os.getpid(), 0))
if hasattr(os, "memfd_create"):
    check("memfd_create", lambda: os.memfd_create("x"))
try:
    import fcntl
    check("fcntl_ioctl", lambda: fcntl.ioctl(0, 0))
except ImportError:
    print("BLOCKED fcntl_ioctl ImportError skipped")
"#,
    )
    .unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run", "--sandbox"])
        .arg(&script)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !stdout.contains("LEAKED"),
        "sandbox leak!\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    for tag in ["os_popen", "os_kill"] {
        assert!(
            stdout
                .lines()
                .any(|l| l.starts_with(&format!("BLOCKED {tag} ")) && l.contains("E011")),
            "expected E011 for {tag}:\n{stdout}"
        );
    }
    #[cfg(target_os = "linux")]
    assert!(
        stdout
            .lines()
            .any(|l| l.starts_with("BLOCKED memfd_create PermissionError")),
        "expected Seccomp-BPF PermissionError for memfd_create on Linux:\n{stdout}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn bridge_struct_rejects_dict_subclass_and_bundler_verifies_so_sha() {
    let dir = temp_dir("bridge_bundle");
    let file = dir.join("st.pys");
    std::fs::write(
        &file,
        r#"interface Pt:
    x: int
    y: float

@pure
def score(p: Pt, n: int) -> float:
    acc = 0.0
    for _ in range(n):
        acc += p["x"] + p["y"]
    return acc

class EvilDict(dict):
    pass

if __name__ == "__main__":
    print("NORMAL", score({"x": 3, "y": 1.5}, 2))
    ed: Any = EvilDict(x=4, y=2.5)
    print("SUBCLASS", score(ed, 2))
"#,
    )
    .unwrap();

    if sabik::codegen::compiler::detect_cxx().is_some() {
        let run = Command::new(env!("CARGO_BIN_EXE_sabik"))
            .args(["run"])
            .arg(&file)
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&run.stdout);
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            run.status.success(),
            "struct subclass run failed!\nstdout:\n{stdout}\nstderr:\n{stderr}"
        );
        assert!(stdout.contains("NORMAL 9.0"), "{stdout}");
        assert!(stdout.contains("SUBCLASS 13.0"), "{stdout}");

        let bundle = dir.join("out.pyz");
        let bld = Command::new(env!("CARGO_BIN_EXE_sabik"))
            .args(["build"])
            .arg(&file)
            .args(["-o"])
            .arg(&bundle)
            .output()
            .unwrap();
        assert!(
            bld.status.success(),
            "sabik build failed:\n{}",
            String::from_utf8_lossy(&bld.stderr)
        );
        let bundled_src = std::fs::read_to_string(&bundle).unwrap();
        assert!(
            bundled_src.contains("mode=0o700"),
            "bundle must create runtime dir with mode=0o700"
        );
        assert!(
            bundled_src.contains("_pys_hl.sha256"),
            "bundle must verify extracted .so SHA-256"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}
