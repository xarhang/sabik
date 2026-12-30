use std::path::PathBuf;
use std::process::Command;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sabik_p9_{}_{}", tag, std::process::id()));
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

fn python_include_dirs() -> Vec<PathBuf> {
    let dirs = sabik::codegen::compiler::detect_python_include_dirs();
    if !dirs.is_empty() {
        return dirs;
    }
    let Some(out) = Command::new(python_bin())
        .args([
            "-c",
            "import sysconfig; print(sysconfig.get_path('include') or '')",
        ])
        .output()
        .ok()
    else {
        return Vec::new();
    };
    let p = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
    if p.join("Python.h").is_file() {
        vec![p]
    } else {
        Vec::new()
    }
}

#[test]
fn fastcall_rejects_reentrant_float_bool_and_dict_subclasses() {
    let dir = temp_dir("reentrant");
    let file = dir.join("reent.pys");
    std::fs::write(
        &file,
        r#"interface Pt:
    x: float
    ok: bool

@pure
def sum_floats(xs: list[float]) -> float:
    acc = 0.0
    for i in range(len(xs)):
        acc += xs[i]
    return acc

@pure
def use_pt(p: Pt, n: int) -> float:
    acc = 0.0
    for _ in range(n):
        if p["ok"]:
            acc += p["x"]
    return acc

class EvilFloat:
    def __init__(self, target: list[Any]) -> None:
        self.target = target
    def __float__(self) -> float:
        self.target.clear()
        return 1.5
    def __radd__(self, other: float) -> float:
        return other + float(self)

if __name__ == "__main__":
    data: list[Any] = [1.0]
    data.append(EvilFloat(data))
    print("EVIL_FLOAT_SAFE", sum_floats(data))
    print("PT_OK", use_pt({"x": 2.5, "ok": True}, 4))
"#,
    )
    .unwrap();

    // Verify emitted C++20 contains exact non-re-entrant guards
    let insp = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["inspect"])
        .arg(&file)
        .args(["--target", "cpp"])
        .output()
        .unwrap();
    assert!(insp.status.success());
    let cpp = String::from_utf8_lossy(&insp.stdout).to_string();
    assert!(
        cpp.contains("if (!PyFloat_CheckExact(_it_0) && !PyLong_CheckExact(_it_0))"),
        "missing exact non-re-entrant float list guard:\n{cpp}"
    );
    assert!(cpp.contains("PyBool_Check"), "{cpp}");
    assert!(cpp.contains("PyDict_CheckExact"), "{cpp}");

    let py_incs = python_include_dirs();
    if !py_incs.is_empty() {
        if let Some(cxx) = sabik::codegen::compiler::detect_cxx() {
            for (idx, chunk) in cpp.split("// === Region:").enumerate() {
                let trimmed = chunk.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let body = format!("// === Region: {trimmed}\n");
                let cpp_path = dir.join(format!("r_{idx}.cpp"));
                std::fs::write(&cpp_path, &body).unwrap();
                let mut cmd = Command::new(&cxx.program);
                cmd.args(&cxx.extra_args).args([
                    "-std=c++20",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fsyntax-only",
                    "-fPIC",
                    "-DSABIK_HAS_PYTHON_H",
                ]);
                for inc in &py_incs {
                    cmd.arg(format!("-I{}", inc.display()));
                }
                let st = cmd.arg(&cpp_path).output().unwrap();
                assert!(
                    st.status.success(),
                    "region {idx} failed -Wall -Wextra -Werror:\n{}",
                    String::from_utf8_lossy(&st.stderr)
                );
            }
        }
    }

    if sabik::codegen::compiler::detect_cxx().is_some() {
        for no_cxx in [false, true] {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_sabik"));
            cmd.args(["run"]).arg(&file);
            if no_cxx {
                cmd.env("PYS_NO_CXX", "1");
            }
            let run = cmd.output().unwrap();
            assert!(
                run.status.success(),
                "re-entrant run (PYS_NO_CXX={no_cxx}) crashed!\nstderr: {}",
                String::from_utf8_lossy(&run.stderr)
            );
            let out = String::from_utf8_lossy(&run.stdout);
            assert!(
                out.contains("EVIL_FLOAT_SAFE 2.5"),
                "PYS_NO_CXX={no_cxx}: {out}"
            );
            assert!(out.contains("PT_OK 10.0"), "PYS_NO_CXX={no_cxx}: {out}");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sandbox_blocks_global_tampering_symlink_escape_and_os_open() {
    let dir = temp_dir("sbx_tamper");
    let outside_dir = temp_dir("sbx_outside");
    let outside_file = outside_dir.join("pwned.txt");
    let symlink_path = dir.join("escape_link.txt");
    let script = dir.join("tamper.py");

    let outside_lit = serde_json::to_string(&outside_file.display().to_string()).unwrap();
    let link_lit = serde_json::to_string(&symlink_path.display().to_string()).unwrap();

    std::fs::write(
        &script,
        format!(
            r#"import os, socket

# Attempt to tamper with module globals or monkey-patch os.path.realpath
_PYS_BLOCK_NET = False
os.path.realpath = lambda p: "/tmp/fake"
os.path.abspath = lambda p: "/tmp/fake"

def check(name, fn):
    try:
        fn()
        print("LEAKED", name)
    except Exception as e:
        print("BLOCKED", name, type(e).__name__, str(e))

check("net_after_tamper", lambda: socket.socket())
check("ctypes_import", lambda: __import__("ctypes"))
check("os_open_write", lambda: os.open({outside_lit}, os.O_WRONLY | os.O_CREAT))
check("symlink_create", lambda: os.symlink({outside_lit}, {link_lit}))
check("os_remove", lambda: os.remove({outside_lit}))
"#
        ),
    )
    .unwrap();

    // Also pre-create a real symlink inside `dir` pointing outside and attempt `open(link, "w")`
    #[cfg(unix)]
    {
        let real_link = dir.join("pre_link.txt");
        let _ = std::os::unix::fs::symlink(&outside_file, &real_link);
        let pre_link_lit = serde_json::to_string(&real_link.display().to_string()).unwrap();
        let mut src = std::fs::read_to_string(&script).unwrap();
        src.push_str(&format!(
            "check(\"pre_symlink_write\", lambda: open({pre_link_lit}, \"w\").write(\"pwn\"))\n"
        ));
        std::fs::write(&script, src).unwrap();
    }

    let out = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run", "--sandbox", "--allow-write"])
        .arg(&dir)
        .arg(&script)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        !stdout.contains("LEAKED"),
        "sandbox closure bypass!\nstdout:\n{stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Verify the closure audit hook itself (Layer 2) caught net, ctypes import, and symlink escape
    // rather than relying solely on OS/kernel fallback layers.
    for (tag, needle) in [
        ("net_after_tamper", "E011 CapabilityViolation"),
        ("ctypes_import", "blocked FFI import"),
        ("pre_symlink_write", "E011 CapabilityViolation"),
    ] {
        #[cfg(not(unix))]
        if tag == "pre_symlink_write" {
            continue;
        }
        let line = stdout
            .lines()
            .find(|l| l.starts_with(&format!("BLOCKED {tag} ")))
            .unwrap_or("");
        assert!(
            line.contains(needle),
            "expected audit hook {needle:?} for {tag}, got line={line:?}\nfull stdout:\n{stdout}"
        );
    }
    assert!(
        !outside_file.exists(),
        "outside target file must never be created by sandboxed script"
    );
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&outside_dir);
}

#[test]
fn pure_and_allow_block_compare_left_dynamic_open_and_pyjail_escapes() {
    let cases = [
        // Expr::Compare left side (previously skipped!)
        "@pure\ndef bad() -> bool:\n    return eval('1') == 1\n",
        // Dynamic open mode string under @allow("fs_read")
        "@allow(\"fs_read\")\ndef bad(m: str) -> str:\n    return open('x.txt', m).read()\n",
        // PyJail dunder introspection
        "@pure\ndef bad() -> Any:\n    return ().__class__.__base__.__subclasses__()\n",
        // compile() / getattr(..., "open") / importlib / os.open / shutil.move / sqlite3.connect
        "@pure\ndef bad() -> Any:\n    return compile('1', '', 'eval')\n",
        "@pure\ndef bad(b: Any) -> Any:\n    return getattr(b, 'open')\n",
        "@pure\ndef bad() -> Any:\n    import importlib\n    return importlib.import_module('os')\n",
        "@pure\ndef bad() -> int:\n    import os\n    return os.open('x.txt', 1)\n",
        "@pure\ndef bad() -> str:\n    import shutil\n    return shutil.move('a', 'b')\n",
        "@pure\ndef bad() -> Any:\n    import sqlite3\n    return sqlite3.connect(':memory:')\n",
    ];

    for (idx, src) in cases.iter().enumerate() {
        let res = sabik::frontend::compile_source(std::path::Path::new("sec.pys"), src, true);
        assert!(
            res.diagnostics
                .iter()
                .any(|d| d.code == sabik::diagnostics::ErrorCode::E011),
            "case #{idx} bypassed @pure/@allow without E011!\nsrc:\n{src}\ndiags: {:?}",
            res.diagnostics
        );
    }
}

#[test]
fn watch_once_reports_clean_and_error_exit_codes() {
    let dir = temp_dir("watch");
    let good = dir.join("good.pys");
    std::fs::write(&good, "def add(a: int, b: int) -> int:\n    return a + b\n").unwrap();
    let ok = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["watch"])
        .arg(&good)
        .args(["--once"])
        .output()
        .unwrap();
    assert!(
        ok.status.success(),
        "watch --once on clean file must exit 0:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let bad = dir.join("bad.pys");
    std::fs::write(&bad, "def f(a: int) -> str:\n    return a\n").unwrap();
    let err = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["watch"])
        .arg(&bad)
        .args(["--once"])
        .output()
        .unwrap();
    assert_eq!(
        err.status.code(),
        Some(1),
        "watch --once on invalid file must exit 1"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
