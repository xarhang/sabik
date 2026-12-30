use sabik::backend_py::emitter_py::emit_distributable_py_and_pyi;
use sabik::backend_py::transformer::emit_runtime_python;
use sabik::diagnostics::{apply_fix_patches, ErrorCode};
use sabik::frontend::compile_source;
use sabik::ir::analysis::ExecTier;
use sabik::project::scaffold::init_project;
use sabik::runtime::executor::{execute_file, run_test_suite};
use std::path::Path;
use std::process::Command;

#[test]
fn valid_pys_checks_and_runs_end_to_end() {
    let path = Path::new("examples/valid.pys");
    let src = std::fs::read_to_string(path).unwrap();
    let res = compile_source(path, &src, false);
    assert!(
        res.diagnostics.is_empty(),
        "Expected 0 diagnostics for valid.pys, got: {:?}",
        res.diagnostics
    );

    let out = execute_file(path, &[], false).unwrap();
    assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("Somsak (28)"));
    assert!(out.stdout.contains("Boun (31)"));
    assert!(out.stdout.contains("ສະບາຍດີ ພາສາລາວ"));
    assert!(out.stdout.contains("sum_sq: 285"));
    assert!(out.stdout.contains("dot: 16.0"));
    assert!(out.stdout.contains("iface_var: eth0"));
}

#[test]
fn type_error_pys_emits_expected_codes_and_fix_patch() {
    let path = Path::new("examples/type_error.pys");
    let src = std::fs::read_to_string(path).unwrap();
    let res = compile_source(path, &src, false);
    let codes: Vec<ErrorCode> = res.diagnostics.iter().map(|d| d.code).collect();

    assert!(
        codes.contains(&ErrorCode::E003),
        "missing E003: {:?}",
        codes
    );
    assert!(
        codes.contains(&ErrorCode::E001),
        "missing E001: {:?}",
        codes
    );
    assert!(
        codes.contains(&ErrorCode::E002),
        "missing E002: {:?}",
        codes
    );
    assert!(
        codes.contains(&ErrorCode::E004),
        "missing E004: {:?}",
        codes
    );
    assert!(
        codes.contains(&ErrorCode::E007),
        "missing E007: {:?}",
        codes
    );
    assert!(
        codes.contains(&ErrorCode::E011),
        "missing E011: {:?}",
        codes
    );

    // Verify FixPatch on E003 applies cleanly
    let (patched, applied) = apply_fix_patches(&src, &res.diagnostics);
    assert!(applied >= 1);
    assert!(patched.contains("def missing_param_type(x: Any, y: int) -> int:"));
}

#[test]
fn legacy_py_runs_and_qualifies_for_native_region() {
    let path = Path::new("examples/legacy.py");
    let src = std::fs::read_to_string(path).unwrap();
    let res = compile_source(path, &src, false);
    assert!(res.diagnostics.is_empty(), "got: {:?}", res.diagnostics);

    let analysis = res.analysis.unwrap();
    let hot = analysis
        .functions
        .iter()
        .find(|f| f.name == "typed_hot_sum")
        .unwrap();
    assert_eq!(hot.tier, ExecTier::NativeScalar);

    let out = execute_file(path, &[], false).unwrap();
    assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("legacy: dynamic 3 sum: 4950"));
}

#[test]
fn pep649_get_type_hints_works_on_inline_and_reserved_keys() {
    let src = r#"
def process(msg: {"from": str, "class": str}, u: {name: str, age: int}) -> str:
    return f"{msg['from']}:{u['name']}"

import typing
hints = typing.get_type_hints(process)
assert "msg" in hints and "u" in hints
print("PEP649_OK", process({"from": "a@b.c", "class": "vip"}, {"name": "Ada", "age": 30}))
"#;
    let tmp = std::env::temp_dir().join("pys_test_pep649.pys");
    std::fs::write(&tmp, src).unwrap();
    let out = execute_file(&tmp, &[], false).unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("PEP649_OK a@b.c:Ada"));
}

#[test]
fn transitive_pure_capability_violation_caught_at_compile_time() {
    let src = r#"
import os

def read_secret() -> str:
    return os.getenv("SECRET") or ""

def middle() -> str:
    return read_secret()

@pure
def outer() -> str:
    return middle()
"#;
    let res = compile_source(Path::new("cap_test.pys"), src, false);
    assert!(
        res.diagnostics.iter().any(|d| d.code == ErrorCode::E011
            && d.message.contains("outer")
            && d.message.contains("env")),
        "Expected transitive E011 env violation, got: {:?}",
        res.diagnostics
    );
}

#[test]
fn par_range_parallel_safety_catches_races_and_float_reduction() {
    let src = r#"
def bad_par(out: f64_array, n: int, total: float) -> float:
    for i in par_range(n):
        out[i + 1] = 1.0
        total += 1.0
    return total
"#;
    let res = compile_source(Path::new("par_test.pys"), src, false);
    let e012_count = res
        .diagnostics
        .iter()
        .filter(|d| d.code == ErrorCode::E012)
        .count();
    assert!(
        e012_count >= 2,
        "Expected >=2 E012 diagnostics, got: {:?}",
        res.diagnostics
    );
}

#[test]
fn lao_utf8_column_and_emit_py_and_test_runner() {
    let src = "x = \"ພາສາລາວ\"\ny: int = \"bad\"\n";
    let res = compile_source(Path::new("lao_col.pys"), src, false);
    assert_eq!(res.diagnostics.len(), 1);
    assert_eq!(res.diagnostics[0].line, 2);
    assert_eq!(res.diagnostics[0].column, 10); // `"bad"` starts at Unicode col 10 on line 2

    // Verify emit-py produces standalone runnable Python
    let valid_path = Path::new("examples/valid.pys");
    let valid_src = std::fs::read_to_string(valid_path).unwrap();
    let compiled = compile_source(valid_path, &valid_src, false);
    let hir = compiled.hir.unwrap();
    let pkg = emit_distributable_py_and_pyi(&hir, &valid_src, &compiled.lowered_parse_source);
    assert!(pkg.pyi_stub.contains("class User(TypedDict"));
    assert!(pkg.pyi_stub.contains("def sum_squares(n: int) -> int: ..."));

    let tmp_py = std::env::temp_dir().join("pys_emitted_valid.py");
    std::fs::write(&tmp_py, &pkg.py_source).unwrap();
    let py_bin = if cfg!(windows) { "python" } else { "python3" };
    let py_out = Command::new(py_bin)
        .env("PYTHONUTF8", "1")
        .arg(&tmp_py)
        .output()
        .unwrap();
    let _ = std::fs::remove_file(&tmp_py);
    assert!(
        py_out.status.success(),
        "emitted .py failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );

    // Verify `pys test` runs test_*.pys
    let test_file = std::env::temp_dir().join("test_pys_sample.pys");
    std::fs::write(
        &test_file,
        "def add(a: int, b: int) -> int:\n    return a + b\n\ndef test_add() -> None:\n    assert add(2, 3) == 5\n",
    )
    .unwrap();
    let trep = run_test_suite(&test_file).unwrap();
    let _ = std::fs::remove_file(&test_file);
    assert_eq!(trep.status, "ok");
    assert_eq!(trep.passed, 1);
    assert_eq!(trep.failed, 0);
}

#[test]
fn init_scaffold_and_llms_spec_budget() {
    let dir = std::env::temp_dir().join(format!("pys_init_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let created = init_project(&dir, true).unwrap();
    assert_eq!(created.len(), 4);
    assert!(dir.join("sabik.toml").is_file());
    assert!(dir.join(".vscode/settings.json").is_file());
    assert!(dir.join(".mcp.json").is_file());
    assert!(dir.join("AGENTS.md").is_file());
    let _ = std::fs::remove_dir_all(&dir);

    // Verify llms.txt stays well under 2,000 tokens (~8,000 chars)
    assert!(sabik::LLMS_SPEC.len() < 6000);
    assert!(sabik::LLMS_SPEC.contains("E012"));
}

#[test]
fn runtime_boundary_validation_rejects_bad_json_with_e009() {
    let src = r#"
interface User:
    name: str
    age: int

try:
    bad = parse_json[User]('{"name": "Ada", "age": "not-an-int"}')
    print("UNEXPECTED")
except TypeError as e:
    print("CAUGHT:", e)
"#;
    let tmp = std::env::temp_dir().join("pys_test_e009.pys");
    std::fs::write(&tmp, src).unwrap();
    let out = execute_file(&tmp, &[], false).unwrap();
    let _ = std::fs::remove_file(&tmp);
    assert_eq!(out.exit_code, 0, "stderr: {}", out.stderr);
    assert!(out.stdout.contains("E009 RuntimeValidationError"));
    assert!(out.stdout.contains("User.age"));

    // Verify internal erasure: VerifiedInternal functions are NOT wrapped in `_pys_orig_`
    let pure_src = "def helper(x: int) -> int:\n    return x + 1\ny = helper(5)\n";
    let compiled = compile_source(Path::new("internal.pys"), pure_src, false);
    let transformed = emit_runtime_python(
        compiled.hir.as_ref().unwrap(),
        pure_src,
        &compiled.lowered_parse_source,
    );
    assert!(!transformed.python_source.contains("_pys_orig_helper"));
}

#[test]
fn isinstance_narrowing_and_async_await_type_checking() {
    let valid_src = r#"
def describe(val: int | str) -> int:
    if isinstance(val, str):
        return len(val)
    return val + 1

async def fetch_num(x: int) -> int:
    return x * 2

async def main_async() -> int:
    v: int = await fetch_num(21)
    return v
"#;
    let ok_res = compile_source(Path::new("narrow_async.pys"), valid_src, false);
    assert!(
        ok_res.diagnostics.is_empty(),
        "Expected 0 diagnostics, got: {:?}",
        ok_res.diagnostics
    );

    let bad_await = "async def bad() -> int:\n    x: int = await 123\n    return x\n";
    let err_res = compile_source(Path::new("bad_await.pys"), bad_await, false);
    assert!(
        err_res
            .diagnostics
            .iter()
            .any(|d| d.code == ErrorCode::E001 && d.message.contains("non-awaitable")),
        "Expected E001 on awaiting int, got: {:?}",
        err_res.diagnostics
    );
}
