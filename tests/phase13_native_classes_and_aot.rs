use sabik::codegen::abi::RegionKind;
use sabik::codegen::compiler::has_python_headers;
use sabik::codegen::cpp_gen::generate_cpp_regions;
use sabik::frontend::compile_source;
use sabik::ir::analysis::ExecTier;
use sabik::project::config::TargetCpu;
use sabik::runtime::executor::{execute_file, execute_file_with_options};
use sabik::runtime::pkg_aot::optimize_packages;
use std::path::Path;
use std::process::Command;

fn run_python3(file: &Path, extra_pythonpath: Option<&Path>) -> (i32, String, String) {
    let mut cmd = Command::new("python3");
    cmd.arg(file);
    cmd.env("PYTHONUTF8", "1");
    if let Some(pp) = extra_pythonpath {
        let existing = std::env::var("PYTHONPATH").unwrap_or_default();
        if existing.is_empty() {
            cmd.env("PYTHONPATH", pp);
        } else {
            cmd.env("PYTHONPATH", format!("{}:{existing}", pp.display()));
        }
    }
    let out = cmd.output().expect("python3 must run");
    (
        out.status.code().unwrap_or(1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!(
        "sabik_p13_{name}_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn track1_native_pytypeobject_classes_and_gc() {
    let dir = temp_dir("track1");
    let script = dir.join("classes.py");
    let has_capi = has_python_headers();
    let src = format!(
        r#"from __future__ import annotations
from dataclasses import dataclass
import gc

class Vec2:
    x: float
    y: float

    def __init__(self, x: float, y: float) -> None:
        self.x = x
        self.y = y

    def add(self, other: Vec2) -> Vec2:
        return Vec2(self.x + other.x, self.y + other.y)

    def norm2(self) -> float:
        return self.x * self.x + self.y * self.y

class Particle:
    x: float
    vx: float

    def __init__(self, x: float, vx: float) -> None:
        self.x = x
        self.vx = vx

    def step(self, n: int, dt: float) -> float:
        for _ in range(n):
            self.x += self.vx * dt
        return self.x

@dataclass
class Config:
    count: int = 10
    label: str = "ok"

class Hybrid:
    val: int
    active: bool

    def __init__(self, val: int, active: bool = True) -> None:
        self.val = val
        self.active = active

    def bump(self, n: int) -> int:
        for i in range(n):
            self.val += i
        return self.val

    def describe(self) -> str:
        return f"val={{self.val}}"

v1 = Vec2(3.0, 4.0)
v2 = Vec2(x=1.0, y=2.0)
v3 = v1.add(v2)
assert v3.x == 4.0 and v3.y == 6.0, (v3.x, v3.y)
assert v1.norm2() == 25.0

p = Particle(0.0, 0.5)
end_x = p.step(1000, 0.1)
assert abs(end_x - 50.0) < 1e-6, end_x

if {expect_no_dict}:
    # Type check & overflow errors enforced natively by C PyMemberDef slots
    bad_ok = False
    try:
        p.x = "nope"  # type: ignore
    except TypeError:
        bad_ok = True
    assert bad_ok

    ovf_ok = False
    try:
        h_ovf = Hybrid(1)
        h_ovf.val = 10 ** 30
    except OverflowError:
        ovf_ok = True
    assert ovf_ok

# GC-safe class with PyObject* field
c = Config(label="hi")
assert c.count == 10 and c.label == "hi"
for i in range(5000):
    tmp = Config(i, f"s{{i}}")
    assert tmp.count == i
gc.collect()

# Hybrid class with compiled method + uncompiled method + bool Py_T_BOOL field
h = Hybrid(5)
assert isinstance(h, Hybrid)
assert h.active is True
h.active = False
assert h.active is False
assert h.bump(10) == 50
assert h.describe() == "val=50"

if {expect_no_dict}:
    assert not hasattr(v1, "__dict__"), "Vec2 should have zero __dict__"
    assert not hasattr(p, "__dict__"), "Particle should have zero __dict__"
    assert not hasattr(c, "__dict__"), "Config should have zero __dict__"
    assert not hasattr(h, "__dict__"), "Hybrid should have zero __dict__"

print("TRACK1_OK", int(v3.x), int(v3.y), int(round(end_x)), h.val)
"#,
        expect_no_dict = if has_capi { "True" } else { "False" }
    );
    std::fs::write(&script, &src).unwrap();

    let comp = compile_source(&script, &src, false);
    let regions = generate_cpp_regions(
        comp.hir.as_ref().unwrap(),
        comp.analysis.as_ref().unwrap(),
        &src,
        &comp.lowered_parse_source,
    );
    let cls_names: Vec<String> = regions
        .iter()
        .filter_map(|r| match &r.spec.kind {
            RegionKind::NativeClass { class_name, .. } => Some(class_name.clone()),
            _ => None,
        })
        .collect();
    assert!(
        cls_names.contains(&"Vec2".to_string()) && cls_names.contains(&"Particle".to_string()),
        "Expected NativeClass regions for Vec2 & Particle, got {cls_names:?}"
    );
    assert!(
        cls_names.contains(&"Hybrid".to_string()),
        "Expected NativeClass region for Hybrid, got {cls_names:?}"
    );
    assert_regions_werror_clean("track1", &regions);

    let out = execute_file(&script, &[], false).unwrap();
    assert_eq!(
        out.exit_code, 0,
        "sabik failed:\nstdout={}\nstderr={}",
        out.stdout, out.stderr
    );
    assert_eq!(out.stdout.trim(), "TRACK1_OK 4 6 50 50");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track2_top_level_loop_auto_outlining_and_sourcemap() {
    let dir = temp_dir("track2");
    let script = dir.join("top_loop.py");
    let src = r#"total = 0
for i in range(100000):
    total = total + (i * i) % 97

main_total = 0
if __name__ == "__main__":
    for j in range(50000):
        main_total = main_total + (j * 3) % 89

# Tiny loop must NOT outline
tiny = 0
for k in range(5):
    tiny += k

# Loop whose target var is used after loop must NOT outline
last = 0
for m in range(2000):
    last += 1
used_m = m

print("TRACK2_OK", total, main_total, tiny, last, used_m)
"#;
    std::fs::write(&script, src).unwrap();

    let comp = compile_source(&script, src, false);
    let regions = generate_cpp_regions(
        comp.hir.as_ref().unwrap(),
        comp.analysis.as_ref().unwrap(),
        src,
        &comp.lowered_parse_source,
    );
    let tl_count = regions
        .iter()
        .filter(|r| matches!(r.spec.kind, RegionKind::TopLoop { .. }))
        .count();
    assert_eq!(
        tl_count, 2,
        "Expected exactly 2 outlined TopLoop regions (top-level + __main__), got {tl_count}"
    );

    let (py_rc, py_out, py_err) = run_python3(&script, None);
    assert_eq!(py_rc, 0, "python3 failed: {py_err}");
    let sb = execute_file(&script, &[], false).unwrap();
    assert_eq!(sb.exit_code, 0, "sabik failed: {}", sb.stderr);
    assert_eq!(sb.stdout.trim(), py_out.trim());

    // SourceMap traceback line after outlined top-level loop
    let err_script = dir.join("top_loop_err.py");
    let err_src = "total = 0\nfor i in range(2000):\n    total += i\nraise RuntimeError('boom')\n";
    std::fs::write(&err_script, err_src).unwrap();
    let eout = execute_file(&err_script, &[], false).unwrap();
    assert_eq!(eout.exit_code, 1);
    assert!(
        eout.stderr.contains(", line 4"),
        "Expected traceback mapped back to line 4, got:\n{}",
        eout.stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track3_native_str_and_dict_lowering() {
    let dir = temp_dir("track3");
    let script = dir.join("str_dict.py");
    let src = r#"def build_tag(prefix: str, n: int) -> str:
    s: str = ""
    for i in range(n):
        if i > 0:
            s += "-"
        s += prefix + str(i)
    return s

def scan_str(hay: str, needle: str) -> int:
    c: int = hay.count(needle)
    p: int = hay.find(needle)
    if hay.startswith("ab") and hay.endswith("yz"):
        return c * 100 + p
    return c + p

def count_ints(n: int) -> dict[int, int]:
    d: dict[int, int] = {}
    for i in range(n):
        k: int = i % 7
        d[k] = d.get(k, 0) + 1
    return d

def sum_dict_items(d: dict[int, int]) -> int:
    s: int = 0
    for k, v in d.items():
        if k in d:
            s += k * v
    return s + len(d)

def count_str_lookup(d: dict[str, int], key: str) -> int:
    if key in d:
        return d[key]
    return -1

t_ascii = build_tag("x", 4)
t_uni = build_tag("ກ", 2)
sc = scan_str("ab__hi__hi__yz", "hi")
d = count_ints(100)
sd = sum_dict_items(d)
sv = count_str_lookup({"a": 11, "b": 22}, "b")
sm = count_str_lookup({"a": 11}, "z")

def must_get(d: dict[str, int], k: str) -> int:
    return d[k]

ke_direct = False
try:
    _ = must_get({"a": 1}, "missing")
except KeyError:
    ke_direct = True
assert ke_direct

print("TRACK3_OK", t_ascii, t_uni, sc, sd, sv, sm, ke_direct)
"#;
    std::fs::write(&script, src).unwrap();

    let (py_rc, py_out, py_err) = run_python3(&script, None);
    assert_eq!(py_rc, 0, "python3 failed: {py_err}");
    let sb = execute_file(&script, &[], false).unwrap();
    assert_eq!(sb.exit_code, 0, "sabik failed: {}", sb.stderr);
    assert_eq!(sb.stdout.trim(), py_out.trim());

    let comp = compile_source(&script, src, false);
    let regions = generate_cpp_regions(
        comp.hir.as_ref().unwrap(),
        comp.analysis.as_ref().unwrap(),
        src,
        &comp.lowered_parse_source,
    );
    assert_regions_werror_clean("track3", &regions);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track4_compiled_capi_tier_semantics_and_refcounts() {
    let dir = temp_dir("track4");
    let script = dir.join("capi_dyn.py");
    let src = r#"FACTOR = 3

def dyn_process(items, mapping):
    out = []
    total = 0
    for x in items:
        v = mapping[x]
        total += v * FACTOR
        out.append(v)
    return (total, len(out))

def dyn_sum_range(n, bonus=1):
    acc = 0
    for i in range(n):
        acc += i * bonus
    return acc

def dyn_div(a, b):
    acc = 0
    for _ in range(2):
        acc += a / b
    return acc

res1 = dyn_process(["a", "b", "a"], {"a": 10, "b": 25})
res2 = dyn_sum_range(20, 2)
res3 = dyn_sum_range(10)
# BigInt overflow + float fallback out of unboxed int64 accumulator
res_big = dyn_process(["a", "big", "a"], {"a": 10, "big": 10 ** 30})
res_flt = dyn_process(["a", "f"], {"a": 10, "f": 1.5})

class CustomNum:
    def __init__(self, v):
        self.v = v
    def __mul__(self, other):
        return self.v * other + 1

res_obj = dyn_process(["c", "a"], {"c": CustomNum(5), "a": 2})

err_key = False
try:
    dyn_process(["missing"], {"a": 1})
except KeyError:
    err_key = True

err_div = False
try:
    dyn_div(10, 0)
except ZeroDivisionError:
    err_div = True

for _ in range(1000):
    _ = dyn_process(["a", "b"], {"a": 1, "b": 2})

print("TRACK4_OK", res1, res2, res3, res_big, res_flt, res_obj, err_key, err_div)
"#;
    std::fs::write(&script, src).unwrap();

    let comp = compile_source(&script, src, false);
    let analysis = comp.analysis.as_ref().unwrap();
    let dp = analysis
        .functions
        .iter()
        .find(|f| f.name == "dyn_process")
        .expect("dyn_process present");
    assert_eq!(
        dp.tier,
        ExecTier::CompiledCapi,
        "Expected dyn_process to classify as CompiledCapi, got {:?}",
        dp.tier
    );

    let (py_rc, py_out, py_err) = run_python3(&script, None);
    assert_eq!(py_rc, 0, "python3 failed: {py_err}");
    let sb = execute_file(&script, &[], false).unwrap();
    assert_eq!(sb.exit_code, 0, "sabik failed: {}", sb.stderr);
    assert_eq!(sb.stdout.trim(), py_out.trim());

    let regions = generate_cpp_regions(
        comp.hir.as_ref().unwrap(),
        analysis,
        src,
        &comp.lowered_parse_source,
    );
    assert_regions_werror_clean("track4", &regions);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track5_pkg_aot_synthetic_and_invalidation() {
    let dir = temp_dir("track5");
    let pkg_dir = dir.join("my_aot_pkg");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    std::fs::write(
        pkg_dir.join("__init__.py"),
        "from .math_ops import heavy_sum\n__all__ = ['heavy_sum']\n",
    )
    .unwrap();
    let math_ops = pkg_dir.join("math_ops.py");
    std::fs::write(
        &math_ops,
        r#"def heavy_sum(n: int) -> int:
    total = 0
    for i in range(n):
        total += (i * i) % 97
    return total

def pkg_meta() -> tuple[str, str]:
    return (__package__ or "", __file__ or "")
"#,
    )
    .unwrap();

    let app = dir.join("app.py");
    std::fs::write(
        &app,
        r#"import my_aot_pkg
from my_aot_pkg import math_ops
p, f = math_ops.pkg_meta()
assert p == "my_aot_pkg", p
assert f.endswith("math_ops.py"), f
print("TRACK5_OK", my_aot_pkg.heavy_sum(5000))
"#,
    )
    .unwrap();

    let prev_pp = std::env::var("PYTHONPATH").unwrap_or_default();
    let new_pp = if prev_pp.is_empty() {
        dir.display().to_string()
    } else {
        format!("{}:{prev_pp}", dir.display())
    };
    let old_pp = std::env::var_os("PYTHONPATH");
    unsafe { std::env::set_var("PYTHONPATH", &new_pp) };

    let rep1 = optimize_packages(&dir, &["my_aot_pkg".to_string()], TargetCpu::Portable).unwrap();
    assert!(rep1.modules_scanned >= 2, "{rep1:?}");
    let rep2 = optimize_packages(&dir, &["my_aot_pkg".to_string()], TargetCpu::Portable).unwrap();
    assert_eq!(
        rep2.modules_cached, rep1.modules_scanned,
        "Second run should hit cache: {rep2:?}"
    );

    let (py_rc, py_out, py_err) = run_python3(&app, Some(&dir));
    assert_eq!(py_rc, 0, "python3 failed: {py_err}");
    let sb = execute_file_with_options(&app, &[], false, true).unwrap();
    assert_eq!(sb.exit_code, 0, "sabik --opt-deps failed: {}", sb.stderr);
    assert_eq!(sb.stdout.trim(), py_out.trim());

    // Modify source -> cache must invalidate and return updated value
    std::fs::write(
        &math_ops,
        r#"def heavy_sum(n: int) -> int:
    total = 42
    for i in range(n):
        total += (i * i) % 97
    return total

def pkg_meta() -> tuple[str, str]:
    return (__package__ or "", __file__ or "")
"#,
    )
    .unwrap();
    let (_, py_out2, _) = run_python3(&app, Some(&dir));
    let sb2 = execute_file_with_options(&app, &[], false, true).unwrap();
    assert_eq!(
        sb2.exit_code, 0,
        "sabik --opt-deps after edit failed: {}",
        sb2.stderr
    );
    assert_eq!(sb2.stdout.trim(), py_out2.trim());

    unsafe {
        if let Some(v) = old_pp {
            std::env::set_var("PYTHONPATH", v);
        } else {
            std::env::remove_var("PYTHONPATH");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track5_real_packaging_opt_deps() {
    let dir = temp_dir("track5_packaging");
    let app = dir.join("use_packaging.py");
    std::fs::write(
        &app,
        r#"from packaging.version import Version
from packaging.specifiers import SpecifierSet
v = Version("2.1.0rc1")
assert str(v) == "2.1.0rc1"
assert v.is_prerelease
assert v in SpecifierSet(">=2.0,<3.0", prereleases=True)
print("PACKAGING_AOT_OK", v)
"#,
    )
    .unwrap();

    let probe = Command::new("python3")
        .args(["-c", "import packaging"])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !probe {
        let _ = std::fs::remove_dir_all(&dir);
        return;
    }

    let rep = optimize_packages(&dir, &["packaging".to_string()], TargetCpu::Portable).unwrap();
    assert!(rep.modules_scanned > 0, "{rep:?}");
    if has_python_headers() {
        assert!(
            rep.functions_compiled >= 1,
            "Expected at least 1 compiled function in packaging with Python.h: {rep:?}"
        );
        assert!(
            rep.cache_dir.contains("_v2_capi"),
            "Expected capi-isolated cache dir, got {}",
            rep.cache_dir
        );
    }

    let out = execute_file_with_options(&app, &[], false, true).unwrap();
    assert_eq!(
        out.exit_code, 0,
        "sabik --opt-deps packaging failed:\nstdout={}\nstderr={}",
        out.stdout, out.stderr
    );
    assert_eq!(out.stdout.trim(), "PACKAGING_AOT_OK 2.1.0rc1");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track1_native_class_external_loops_and_abi_safety() {
    let dir = temp_dir("track1_ext_abi");
    let script = dir.join("ext_cls.py");
    let src = r#"class Particle:
    x: float
    vx: float

    def __init__(self, x: float, vx: float) -> None:
        self.x = x
        self.vx = vx

def read_sum(p: Particle, n: int) -> float:
    acc: float = 0.0
    for _ in range(n):
        acc += p.x
    return acc

def advance_p(p: Particle, n: int, dt: float) -> None:
    for _ in range(n):
        p.x += p.vx * dt

p = Particle(2.5, 0.5)
s_fn = read_sum(p, 5000)
advance_p(p, 2000, 0.1)

# Top-level loop directly reading NativeClassPtr field
acc = 0.0
for _ in range(50000):
    acc += p.x

# Top-level loop mutating NativeClassPtr field
for _ in range(1000):
    p.x += p.vx * 0.25

# Adversarial ABI safety 1: fake duck-typed object must fall back cleanly
class FakeParticle:
    def __init__(self, x: float, vx: float) -> None:
        self.x = x
        self.vx = vx

fake = FakeParticle(3.0, 1.0)
s_fake = read_sum(fake, 100)  # type: ignore

# Adversarial ABI safety 2: subclass overriding @property must NOT bypass @property
class SubP(Particle):
    __slots__ = ()
    @property
    def x(self) -> float:
        return 999.0
    @x.setter
    def x(self, val: float) -> None:
        pass

sub = SubP(1.0, 2.0)
s_sub = read_sum(sub, 10)

# Adversarial ABI safety 3: None must raise AttributeError cleanly (never segfault)
none_err = False
try:
    read_sum(None, 5)  # type: ignore
except AttributeError:
    none_err = True

print("EXT_ABI_OK", round(s_fn, 3), round(p.x, 3), round(acc, 3), round(s_fake, 3), round(s_sub, 3), none_err)
"#;
    std::fs::write(&script, src).unwrap();

    let comp = compile_source(&script, src, false);
    let regions = generate_cpp_regions(
        comp.hir.as_ref().unwrap(),
        comp.analysis.as_ref().unwrap(),
        src,
        &comp.lowered_parse_source,
    );
    let has_cls_fn = regions.iter().any(|r| {
        r.spec.py_name == "read_sum"
            && r.spec
                .params
                .iter()
                .any(|p| matches!(p.ty, sabik::codegen::abi::NativeType::NativeClassPtr(ref n) if n == "Particle"))
    });
    assert!(
        has_cls_fn,
        "Expected read_sum to use NativeClassPtr(\"Particle\") ABI"
    );
    let has_cls_tl = regions.iter().any(|r| {
        matches!(r.spec.kind, RegionKind::TopLoop { .. })
            && r.spec
                .params
                .iter()
                .any(|p| matches!(p.ty, sabik::codegen::abi::NativeType::NativeClassPtr(ref n) if n == "Particle"))
    });
    assert!(
        has_cls_tl,
        "Expected top-level loop over p.x to outline with NativeClassPtr(\"Particle\")"
    );
    assert_regions_werror_clean("track1_ext", &regions);
    if has_python_headers() {
        let compiled_pairs =
            sabik::codegen::compiler::compile_regions_parallel(&regions, TargetCpu::Portable);
        assert!(
            compiled_pairs.iter().any(|(s, _)| s.py_name == "read_sum"),
            "Expected read_sum to ACTUALLY compile with g++ + Python.h (no silent fallback)"
        );
        assert!(
            compiled_pairs
                .iter()
                .any(|(s, _)| matches!(s.kind, RegionKind::TopLoop { .. })),
            "Expected TopLoop over p.x to ACTUALLY compile with g++ + Python.h (no silent fallback)"
        );
    }

    let (py_rc, py_out, py_err) = run_python3(&script, None);
    assert_eq!(py_rc, 0, "python3 failed: {py_err}");
    let sb = execute_file(&script, &[], false).unwrap();
    assert_eq!(
        sb.exit_code, 0,
        "sabik failed:\nstdout={}\nstderr={}",
        sb.stdout, sb.stderr
    );
    assert_eq!(sb.stdout.trim(), py_out.trim());
    let _ = std::fs::remove_dir_all(&dir);
}

fn assert_regions_werror_clean(tag: &str, regions: &[sabik::codegen::cpp_gen::GeneratedCppRegion]) {
    let py_incs = sabik::codegen::compiler::detect_python_include_dirs();
    if py_incs.is_empty() {
        return;
    }
    let Some(cxx) = sabik::codegen::compiler::detect_cxx() else {
        return;
    };
    let dir = temp_dir(&format!("werror_{tag}"));
    for (idx, r) in regions.iter().enumerate() {
        let cpp_path = dir.join(format!("r_{idx}.cpp"));
        std::fs::write(&cpp_path, &r.cpp_source).unwrap();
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
            "{tag} region {idx} ({}) failed -Wall -Wextra -Werror:\n{}",
            r.spec.py_name,
            String::from_utf8_lossy(&st.stderr)
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_fuzzer_synthesizes_native_classes_without_false_positives() {
    let seed = Path::new("fuzz/seeds/codegen_native_tracks.py");
    let rep = sabik::ai::fuzzer::run_type_directed_fuzzer(seed).expect("run fuzzer");
    assert_eq!(
        rep.functions_fuzzed, 3,
        "Expected sum_x, count_ints, scan_text (skipping untyped dyn_process): {rep:?}"
    );
    assert!(
        rep.failures.is_empty(),
        "Expected 0 false-positive failures on valid seed, got: {:?}",
        rep.failures
    );
}

#[test]
fn regression_selfobj_refcounts_and_dataclass_dunders() {
    let dir = temp_dir("reg_selfobj_dc");
    let script = dir.join("selfobj_dc.py");
    let has_capi = has_python_headers();
    let src = r#"from __future__ import annotations
from dataclasses import asdict, dataclass, is_dataclass
import sys

class Vec:
    x: float
    y: float

    def __init__(self, x: float, y: float) -> None:
        self.x = x
        self.y = y

    def __repr__(self) -> str:
        return f"Vec({self.x}, {self.y})"

    def __eq__(self, o: object) -> bool:
        return isinstance(o, Vec) and self.x == o.x and self.y == o.y

    def __add__(self, o: Vec) -> Vec:
        return Vec(self.x + o.x, self.y + o.y)

    def me(self) -> Vec:
        return self

    def pick(self, other: Vec, take_self: bool) -> Vec:
        return self if take_self else other

    def scaled(self, k: float) -> Vec:
        return Vec(self.x * k, self.y * k)

    def double_scaled(self, k: float) -> Vec:
        return self.scaled(k)

@dataclass
class Box:
    n: int = 1
    tag: str = "init"

a = Vec(1.0, 2.0)
b = Vec(3.0, 4.0)
assert (a + b) == Vec(4.0, 6.0)
assert repr(a + b) == "Vec(4.0, 6.0)"
assert a.me() is a
assert a.me() is a
assert a.pick(b, True) is a
assert a.pick(b, False) is b
assert repr(a.double_scaled(2.0)) == "Vec(2.0, 4.0)"

r_a = sys.getrefcount(a)
r_b = sys.getrefcount(b)
for _ in range(1500):
    _ = a.me()
    _ = a.pick(b, True)
    _ = a.pick(b, False)
    _ = a.double_scaled(1.5)
assert sys.getrefcount(a) == r_a, (sys.getrefcount(a), r_a)
assert sys.getrefcount(b) == r_b, (sys.getrefcount(b), r_b)
assert a.x == 1.0 and b.y == 4.0

b1 = Box(7, "ok")
b2 = Box(7, "ok")
b3 = Box(8, "ok")
assert b1 == b2
assert b1 != b3
assert repr(b1) == "Box(n=7, tag='ok')", repr(b1)
assert is_dataclass(b1)
assert asdict(b1) == {"n": 7, "tag": "ok"}

if len(sys.argv) > 1 and sys.argv[1] == "--expect-native":
    assert not hasattr(a, "__dict__"), "Vec should have zero __dict__"
    assert not hasattr(b1, "__dict__"), "Box dataclass should have zero __dict__"

print("SELFOBJ_DC_OK", repr(a + b), repr(b1))
"#;
    std::fs::write(&script, src).unwrap();

    let comp = compile_source(&script, src, false);
    let regions = generate_cpp_regions(
        comp.hir.as_ref().unwrap(),
        comp.analysis.as_ref().unwrap(),
        src,
        &comp.lowered_parse_source,
    );
    assert_regions_werror_clean("reg_selfobj_dc", &regions);

    let (py_rc, py_out, py_err) = run_python3(&script, None);
    assert_eq!(py_rc, 0, "python3 failed: {py_err}");
    let sb_args: Vec<String> = if has_capi {
        vec!["--expect-native".to_string()]
    } else {
        vec![]
    };
    let sb = execute_file(&script, &sb_args, false).unwrap();
    assert_eq!(
        sb.exit_code, 0,
        "sabik failed:\nstdout={}\nstderr={}",
        sb.stdout, sb.stderr
    );
    assert_eq!(sb.stdout.trim(), py_out.trim());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn regression_future_annotations_prologue_offsets_and_sourcemap() {
    let dir = temp_dir("reg_future");
    let has_capi = has_python_headers();

    // Case 1: `from __future__ import annotations` at line 1, NO blank line after class, + top-level loop
    let s1 = dir.join("future_direct.py");
    let src1 = r#"from __future__ import annotations
import sys
class V:
    x: float
    y: float
    def __init__(self, x: float, y: float) -> None:
        self.x = x
        self.y = y
    def me(self) -> V:
        return self
a = V(1.0, 2.0)
assert a.me() is a
if len(sys.argv) > 1 and sys.argv[1] == "--expect-native":
    assert not hasattr(a, "__dict__"), "class V must bind right after class body (no off-by-1)"
tot = 0
for i in range(2000):
    tot += i * 2
print("F1_OK", tot, a.x)
"#;
    std::fs::write(&s1, src1).unwrap();
    let (py_rc1, py_out1, py_err1) = run_python3(&s1, None);
    assert_eq!(py_rc1, 0, "python3 s1 failed: {py_err1}");
    let sb1_args: Vec<String> = if has_capi {
        vec!["--expect-native".to_string()]
    } else {
        vec![]
    };
    let sb1 = execute_file(&s1, &sb1_args, false).unwrap();
    assert_eq!(
        sb1.exit_code, 0,
        "sabik s1 failed:\nstdout={}\nstderr={}",
        sb1.stdout, sb1.stderr
    );
    assert_eq!(sb1.stdout.trim(), py_out1.trim());

    // Case 2: leading comment + multi-line docstring before `from __future__ import annotations`
    let s2 = dir.join("future_after_doc.py");
    let src2 = r#"# leading comment
"""Module docstring
spanning two lines.
"""
from __future__ import annotations

def sum_to(n: int) -> int:
    s: int = 0
    for i in range(n):
        s += i
    return s

tot = 0
for i in range(2000):
    tot += i
print("F2_OK", sum_to(100), tot)
"#;
    std::fs::write(&s2, src2).unwrap();
    let (py_rc2, py_out2, py_err2) = run_python3(&s2, None);
    assert_eq!(py_rc2, 0, "python3 s2 failed: {py_err2}");
    let sb2 = execute_file(&s2, &[], false).unwrap();
    assert_eq!(
        sb2.exit_code, 0,
        "sabik s2 failed:\nstdout={}\nstderr={}",
        sb2.stdout, sb2.stderr
    );
    assert_eq!(sb2.stdout.trim(), py_out2.trim());

    // Case 3: exact SourceMap traceback line after prologue + outlined top-level loop
    let s3 = dir.join("future_err.py");
    let src3 = r#"# header
"""Doc."""
from __future__ import annotations
tot = 0
for i in range(2000):
    tot += i
raise RuntimeError("boom_future")
"#;
    std::fs::write(&s3, src3).unwrap();
    let e3 = execute_file(&s3, &[], false).unwrap();
    assert_eq!(e3.exit_code, 1);
    assert!(
        e3.stderr.contains(", line 7"),
        "Expected traceback mapped back to line 7, got:\n{}",
        e3.stderr
    );

    let _ = std::fs::remove_dir_all(&dir);
}
