use std::path::PathBuf;
use std::process::Command;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sabik_p8_{}_{}", tag, std::process::id()));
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

const LIST_SRC: &str = r#"@pure
def sum_ints(xs: list[int]) -> int:
    acc = 0
    for i in range(len(xs)):
        acc += xs[i]
    return acc

@pure
def scale_floats(xs: list[float], factor: float) -> float:
    acc = 0.0
    for i in range(len(xs)):
        xs[i] = xs[i] * factor
        acc += xs[i]
    return acc

@pure
def bump_ints(xs: list[int], delta: int) -> int:
    for i in range(len(xs)):
        xs[i] = xs[i] + delta
    return len(xs)

print("sum_basic", sum_ints([1, -2, 3, 10]))
print("sum_empty", sum_ints([]))
print("sum_big", sum_ints([2**70, 5]))
vals_f = [1.5, 2.0, -3.5]
print("scale", scale_floats(vals_f, 2.0), vals_f)
vals_i = [10, 20, 30]
print("bump", bump_ints(vals_i, 7), vals_i)
"#;

#[test]
fn native_list_int_and_float_match_ctypes_and_cpython_bit_for_bit() {
    if sabik::codegen::compiler::detect_cxx().is_none() {
        return;
    }
    let dir = temp_dir("list_run");
    let file = dir.join("lists.pys");
    std::fs::write(&file, LIST_SRC).unwrap();

    let fast = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .output()
        .expect("run native fastcall");
    let ct = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .env("SABIK_NO_CAPI", "1")
        .output()
        .expect("run native ctypes");
    let cpy = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .env("PYS_NO_CXX", "1")
        .output()
        .expect("run cpython");

    assert!(
        fast.status.success(),
        "fast failed: {}",
        String::from_utf8_lossy(&fast.stderr)
    );
    assert!(
        ct.status.success(),
        "ctypes failed: {}",
        String::from_utf8_lossy(&ct.stderr)
    );
    assert!(
        cpy.status.success(),
        "cpython failed: {}",
        String::from_utf8_lossy(&cpy.stderr)
    );

    let fo = String::from_utf8_lossy(&fast.stdout);
    let co = String::from_utf8_lossy(&ct.stdout);
    let po = String::from_utf8_lossy(&cpy.stdout);
    assert_eq!(fo, po, "native fastcall vs CPython mismatch");
    assert_eq!(co, po, "native ctypes vs CPython mismatch");
    assert!(fo.contains("sum_basic 12"), "{fo}");
    assert!(fo.contains("sum_empty 0"), "{fo}");
    assert!(fo.contains("sum_big 1180591620717411303429"), "{fo}");
    assert!(fo.contains("scale 0.0 [3.0, 4.0, -7.0]"), "{fo}");
    assert!(fo.contains("bump 3 [17, 27, 37]"), "{fo}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn native_list_fastcall_shim_emitted_and_compiles_warning_free() {
    let dir = temp_dir("list_cpp");
    let file = dir.join("lists.pys");
    std::fs::write(&file, LIST_SRC).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["inspect"])
        .arg(&file)
        .args(["--target", "cpp"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let cpp = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(cpp.contains("PyList_CheckExact"), "{cpp}");
    assert!(cpp.contains("PyList_GET_ITEM"), "{cpp}");
    assert!(cpp.contains("PyList_SetItem"), "{cpp}");

    let (Some(inc), Some(cxx)) = (python_include(), sabik::codegen::compiler::detect_cxx()) else {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    };

    let mut checked = 0usize;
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
            "list region {idx} failed -Wall -Wextra -Werror:\n{}",
            String::from_utf8_lossy(&st.stderr)
        );
        checked += 1;
    }
    assert!(checked >= 3, "expected >= 3 regions");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn expanded_31_stdlib_stubs_strict_check_cleanly() {
    let dir = temp_dir("stdlib31");
    let file = dir.join("use_stdlib.py");
    std::fs::write(
        &file,
        r#"import asyncio
import base64
import copy
import csv
import dataclasses
import decimal
import http
import http.client
import io
import logging
import shutil
import sqlite3
import subprocess
import tempfile
import urllib.parse
import urllib.request
import uuid

def use_all() -> str:
    logger = logging.getLogger("sabik")
    logger.info("hi")
    buf = io.StringIO("abc")
    s: str = buf.getvalue()
    raw: bytes = base64.b64encode(b"hi")
    td: str = tempfile.gettempdir()
    w: str | None = shutil.which("python3")
    u = uuid.uuid4()
    d = decimal.Decimal("1.5")
    q: str = urllib.parse.quote("a b")
    c = sqlite3.connect(":memory:")
    cur = c.execute("SELECT 1")
    rows: list[Any] = cur.fetchall()
    c.close()
    cp = subprocess.run(["true"])
    rc: int = cp.returncode
    cp2 = copy.deepcopy(rows)
    return f"{s}{len(raw)}{td}{w}{u}{d}{q}{rc}{len(cp2)}{csv}{dataclasses}{http}{http.client}{urllib.request}{asyncio}"
"#,
    )
    .unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["check"])
        .arg(&file)
        .args(["--strict", "--json"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "31 stdlib stubs check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn async_for_async_with_async_generator_and_typevartuple_unpack() {
    let dir = temp_dir("async_unpack");
    let file = dir.join("modern.pys");
    std::fs::write(
        &file,
        r#"import asyncio

Ts = TypeVarTuple("Ts")

class AsyncCtx:
    async def __aenter__(self) -> int:
        return 42

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        return None

async def gen_nums(n: int) -> AsyncGenerator[int, None]:
    for i in range(n):
        yield i

def pack_shape(xs: tuple[Unpack[Ts]]) -> int:
    return len(xs)

async def main() -> int:
    total = 0
    async with AsyncCtx() as base:
        total += base
    async for v in gen_nums(4):
        total += v
    total += pack_shape((1, 2, 3))
    return total

print("ASYNC_TOTAL", asyncio.run(main()))
"#,
    )
    .unwrap();

    let chk = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["check"])
        .arg(&file)
        .args(["--json"])
        .output()
        .unwrap();
    assert!(
        chk.status.success(),
        "modern async/Unpack check failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&chk.stdout),
        String::from_utf8_lossy(&chk.stderr)
    );

    let run = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "modern async/Unpack run failed: {}",
        String::from_utf8_lossy(&run.stderr)
    );
    let stdout = String::from_utf8_lossy(&run.stdout);
    assert!(stdout.contains("ASYNC_TOTAL 51"), "got: {stdout}");
    let _ = std::fs::remove_dir_all(&dir);
}
