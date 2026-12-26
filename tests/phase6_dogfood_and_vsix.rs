use std::path::PathBuf;
use std::process::{Command, Output};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sabik_p6_{}_{}", tag, std::process::id()));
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

fn have_cxx() -> bool {
    sabik::codegen::compiler::detect_cxx().is_some()
}

fn check_strict(dir: &std::path::Path, name: &str, src: &str) -> Output {
    let path = dir.join(name);
    std::fs::write(&path, src).unwrap();
    Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["check"])
        .arg(&path)
        .args(["--strict", "--json"])
        .output()
        .expect("run sabik check")
}

#[test]
fn dogfood_path_div_and_truediv_strict_checks() {
    let dir = temp_dir("path_div");

    let ok_src = r#"from pathlib import Path

class Ratio:
    def __init__(self, v: float) -> None:
        self.v = v

    def __truediv__(self, other: float) -> float:
        return self.v / other

def join_paths(base: Path, name: str) -> Path:
    return base / name / "child"

def divide_ratio(r: Ratio, d: float) -> float:
    return r / d
"#;
    let ok = check_strict(&dir, "ok.py", ok_src);
    assert!(
        ok.status.success(),
        "expected Path / str and __truediv__ to pass --strict:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let bad_src = r#"def bad(a: str, b: str) -> float:
    return a / b
"#;
    let bad = check_strict(&dir, "bad.py", bad_src);
    assert!(!bad.status.success(), "str / str must still fail --strict");
    let out = String::from_utf8_lossy(&bad.stdout);
    assert!(out.contains("E001"), "expected E001 for str / str: {out}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dogfood_subscriptable_classes_and_getitem_strict_checks() {
    let dir = temp_dir("subscript");

    let ok_src = r#"from collections import Counter, OrderedDict, defaultdict, deque

class Box:
    def __getitem__(self, idx: int) -> str:
        return str(idx)

class MyDict(dict):
    pass

def use_containers(
    dd: defaultdict,
    od: OrderedDict,
    ct: Counter,
    dq: deque,
    bx: Box,
    md: MyDict,
) -> str:
    a = dd["k"]
    b = od["k"]
    c = ct["k"]
    d = dq[0]
    e: str = bx[0]
    f = md["k"]
    return e + str(a) + str(b) + str(c) + str(d) + str(f)
"#;
    let ok = check_strict(&dir, "ok.py", ok_src);
    assert!(
        ok.status.success(),
        "expected subscriptable stdlib containers & __getitem__ to pass --strict:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let bad_src = r#"class Plain:
    pass

def bad(p: Plain) -> int:
    return p[0]
"#;
    let bad = check_strict(&dir, "bad.py", bad_src);
    assert!(
        !bad.status.success(),
        "non-subscriptable class must still fail --strict"
    );
    let out = String::from_utf8_lossy(&bad.stdout);
    assert!(out.contains("E007"), "expected E007: {out}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn dogfood_nested_and_conditional_imports_strict_and_scoped() {
    let dir = temp_dir("imports");

    let ok_src = r#"import sys

if sys.platform != "none":
    import os

try:
    import json
except Exception:
    import math

def work(flag: bool) -> str:
    import warnings
    if flag:
        import shutil
        return str(shutil) + str(warnings) + str(os) + str(json)
    try:
        import hashlib
        return str(hashlib) + str(warnings) + str(os)
    except Exception:
        return str(warnings) + str(os)

class Helper:
    def run(self) -> str:
        import platform
        return platform.system()
"#;
    let ok = check_strict(&dir, "ok.py", ok_src);
    assert!(
        ok.status.success(),
        "expected nested/conditional imports to pass --strict:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ok.stdout),
        String::from_utf8_lossy(&ok.stderr)
    );

    let leak_src = r#"def first() -> str:
    import shutil
    return str(shutil)

def second() -> str:
    return str(shutil)
"#;
    let leak = check_strict(&dir, "leak.py", leak_src);
    assert!(
        !leak.status.success(),
        "function-local import must not leak to sibling function"
    );
    let out = String::from_utf8_lossy(&leak.stdout);
    assert!(
        out.contains("E005"),
        "expected E005 for leaked local import: {out}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn package_vsix_produces_valid_archive() {
    let dir = temp_dir("vsix");
    let out = Command::new(python_bin())
        .args(["scripts/package_vsix.py", "--out"])
        .arg(&dir)
        .output()
        .expect("run scripts/package_vsix.py");
    assert!(
        out.status.success(),
        "package_vsix.py failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let verify_py = r#"
import json, sys, zipfile
from pathlib import Path

out_dir = Path(sys.argv[1])
pkg = json.loads(Path("editors/vscode/package.json").read_text(encoding="utf-8"))
vsix = out_dir / f"{pkg['name']}-{pkg['version']}.vsix"
assert vsix.is_file(), f"missing {vsix}"
with zipfile.ZipFile(vsix, "r") as zf:
    names = set(zf.namelist())
    required = {
        "[Content_Types].xml",
        "extension.vsixmanifest",
        "extension/package.json",
        "extension/extension.js",
        "extension/README.md",
    }
    missing = required - names
    assert not missing, f"missing archive entries: {missing}"
    packed_pkg = json.loads(zf.read("extension/package.json").decode("utf-8"))
    assert packed_pkg["version"] == pkg["version"]
    manifest = zf.read("extension.vsixmanifest").decode("utf-8")
    assert pkg["version"] in manifest and pkg["name"] in manifest
print("VSIX_OK", vsix.name, len(names))
"#;
    let check = Command::new(python_bin())
        .args(["-c", verify_py])
        .arg(&dir)
        .output()
        .expect("verify vsix zip");
    assert!(
        check.status.success(),
        "vsix verification failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&check.stdout),
        String::from_utf8_lossy(&check.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

const STRUCT_SRC: &str = r#"interface Point:
    x: int
    y: int
    scale: float
    active: bool

@pure
def weighted_sum(p: Point, n: int) -> int:
    acc = 0
    for i in range(n):
        if p["active"]:
            acc += p["x"] + p["y"] + i
    return acc

@pure
def step_point(p: Point, n: int) -> Point:
    rx = p["x"]
    ry = p["y"]
    rs = p["scale"]
    for i in range(n):
        rx += 1
        ry += i
        rs += 0.5
    return {"x": rx, "y": ry, "scale": rs, "active": p["active"]}

pt: Point = {"x": 10, "y": 20, "scale": 1.5, "active": True}
print("wsum_on", weighted_sum(pt, 5))
pt_off: Point = {"x": 10, "y": 20, "scale": 1.5, "active": False}
print("wsum_off", weighted_sum(pt_off, 5))
res = step_point(pt, 4)
print("step", res["x"], res["y"], res["scale"], res["active"])

big: Point = {"x": 2**70, "y": 1, "scale": 1.0, "active": True}
print("big", weighted_sum(big, 2))

try:
    bad: Any = {"x": 1}
    weighted_sum(bad, 2)
    print("missing NO ERROR")
except KeyError:
    print("missing KeyError")
"#;

#[test]
fn fastcall_scalar_struct_matches_ctypes_and_handles_edge_cases() {
    if !have_cxx() {
        return;
    }
    let dir = temp_dir("fc_struct_run");
    let file = dir.join("st.pys");
    std::fs::write(&file, STRUCT_SRC).unwrap();

    let fast = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .output()
        .expect("run sabik fastcall");
    let slow = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .env("SABIK_NO_CAPI", "1")
        .output()
        .expect("run sabik ctypes");

    let fo = String::from_utf8_lossy(&fast.stdout).to_string();
    let so = String::from_utf8_lossy(&slow.stdout).to_string();
    assert!(
        fast.status.success(),
        "fastcall struct run failed: {}",
        String::from_utf8_lossy(&fast.stderr)
    );
    assert!(
        slow.status.success(),
        "ctypes struct run failed: {}",
        String::from_utf8_lossy(&slow.stderr)
    );
    assert_eq!(
        fo, so,
        "METH_FASTCALL and ctypes struct outputs must match bit-for-bit"
    );
    assert!(fo.contains("wsum_on 160"), "{fo}");
    assert!(fo.contains("wsum_off 0"), "{fo}");
    assert!(fo.contains("step 14 26 3.5 True"), "{fo}");
    assert!(fo.contains("big 2361183241434822606851"), "{fo}");
    assert!(fo.contains("missing KeyError"), "{fo}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fastcall_struct_shim_emitted_and_compiles_warning_free() {
    let dir = temp_dir("fc_struct_cpp");
    let file = dir.join("st.pys");
    std::fs::write(&file, STRUCT_SRC).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["inspect"])
        .arg(&file)
        .args(["--target", "cpp"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "inspect --target cpp failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let cpp = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(
        cpp.contains("METH_FASTCALL"),
        "missing METH_FASTCALL:\n{cpp}"
    );
    assert!(cpp.contains("PyDict_Check"), "missing PyDict_Check:\n{cpp}");
    assert!(
        cpp.contains("PyDict_GetItemString"),
        "missing PyDict_GetItemString:\n{cpp}"
    );
    assert!(cpp.contains("PyDict_New"), "missing PyDict_New:\n{cpp}");

    let (Some(inc), Some(cxx)) = (python_include(), sabik::codegen::compiler::detect_cxx()) else {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };

    let mut regions_checked = 0usize;
    for (idx, chunk) in cpp.split("// === Region:").enumerate() {
        let trimmed = chunk.trim();
        if trimmed.is_empty() {
            continue;
        }
        let body = format!("// === Region: {trimmed}\n");
        let cpp_path = dir.join(format!("region_{idx}.cpp"));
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
            "struct region {idx} shim must compile with -Wall -Wextra -Werror:\n{}",
            String::from_utf8_lossy(&st.stderr)
        );
        regions_checked += 1;
    }
    assert!(
        regions_checked >= 2,
        "expected >= 2 generated C++20 struct regions"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
