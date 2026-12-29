use sabik::codegen::cpp_gen::generate_cpp_regions;
use sabik::frontend::compile_source;
use sabik::lsp::server::{handle_lsp_message, path_to_uri, LspState};
use serde_json::json;
use std::path::PathBuf;
use std::process::Command;

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sabik_p12_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn sabik_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_sabik"))
}

fn detect_cxx() -> Option<&'static str> {
    ["g++", "clang++"].into_iter().find(|c| {
        Command::new(c)
            .arg("--version")
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false)
    })
}

#[test]
fn track_b_dogfood_typing_and_branch_hoisting() {
    let src = r#"from typing import Any, TypeAlias

class Style:
    color: str
    def __init__(self, color: str) -> None:
        self.color = color
    def __add__(self, other: object) -> Style:
        return self
    def __radd__(self, other: object) -> Style:
        return self

StyleType: TypeAlias = Style | str
ImplicitAlias = int | str

def accept_obj(x: object) -> object:
    if isinstance(x, int):
        return x
    return NotImplemented

def make_frozen(items: list[str]) -> frozenset[str]:
    return frozenset(items)

def check_exceptions() -> bool:
    try:
        raise ExceptionGroup("eg", [ValueError("bad")])
    except Exception:
        return True

def branch_hoist(flag: bool, n: int) -> str:
    if flag:
        label = "yes"
        val = n
    else:
        label = "no"
        val = "none"
    _ = val
    return label

def union_any_binop(x: int | Any) -> Any:
    return x + 5

def style_add(a: Style, b: StyleType) -> Style:
    if isinstance(b, Style):
        return a + b
    return a

def alias_fn(v: ImplicitAlias) -> object:
    return accept_obj(v)

def check_object_top() -> object:
    a: object = 42
    b: object = "hi"
    c: object = [1, 2]
    _ = (a, b, c)
    return a
"#;
    let dir = temp_dir("track_b");
    let file = dir.join("dogfood.py");
    std::fs::write(&file, src).unwrap();
    let res = compile_source(&file, src, true);
    let errs: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.severity == sabik::diagnostics::Severity::Error)
        .collect();
    assert!(errs.is_empty(), "expected 0 strict errors, got: {errs:#?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track_b_round2_kwonly_walrus_nested_subclass_forward_and_gen() {
    let src = r#"from collections import defaultdict
from typing import Any, Callable, NoReturn, cast

class BaseErr(Exception):
    pass

class CustomErr(BaseErr):
    pass

class Animal:
    name: str

class Dog(Animal):
    pass

def fail_now(msg: str) -> NoReturn:
    raise CustomErr(msg)

def takes_kwonly(x: int, *, flag: bool = False, label: str = "ok") -> str:
    return label if flag else str(x)

def takes_varargs(*items: int, sep: str = ",") -> str:
    return sep

def use_calls() -> str:
    a = takes_kwonly(1, flag=True)
    b = takes_varargs(1, 2, 3, sep=";")
    return a + b

def walrus_narrow(data: dict[str, int]) -> int:
    if (value := data.get("k")) is None:
        return 0
    return value + 1

def if_none_reassign(x: int | None, fallback: int) -> int:
    if x is None:
        x = fallback
    return x + 1

def nested_helper_hoist(flag: bool) -> str:
    if flag:
        def fmt(s: str) -> str:
            return s
        out = fmt("hi")
    else:
        out = "no"
    return out

def forward_global_use() -> str:
    return LATE_GLOBAL

LATE_GLOBAL = "ready"

def use_subclass_and_containers(dogs: list[Dog], err: CustomErr) -> BaseErr:
    _animals: list[Animal] = dogs
    _ex: Exception = err
    _ = (_animals, _ex)
    return err

def use_defaultdict() -> dict[str, int]:
    d = defaultdict(int)
    return d

def gen_with_bare_return(n: int) -> list[int]:
    if n <= 0:
        return
    yield n

def use_cast(x: object) -> str:
    return cast("str", x)

def takes_cb(fn: Callable[[int], Animal]) -> Animal:
    return fn(1)

def pass_ctor() -> Animal:
    return takes_cb(Dog)
"#;
    let dir = temp_dir("track_b_r2");
    let file = dir.join("round2.py");
    std::fs::write(&file, src).unwrap();
    let res = compile_source(&file, src, true);
    let errs: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.severity == sabik::diagnostics::Severity::Error)
        .collect();
    assert!(errs.is_empty(), "expected 0 strict errors, got: {errs:#?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track_b_round3_sound_protocols_unions_unpack_and_narrowing() {
    let src = r#"import re
from collections import deque
from typing import Callable, Final, Literal, NoReturn, Protocol, TypedDict, Unpack

class Renderable(Protocol):
    def render(self) -> str: ...

class Widget:
    def render(self) -> str:
        return "ok"

class Opts(TypedDict):
    label: str
    count: int

def fail_hard(msg: str) -> NoReturn:
    raise RuntimeError(msg)

def with_opts(**kwargs: Unpack[Opts]) -> str:
    return kwargs["label"]

def call_opts() -> str:
    return with_opts(label="go", count=3)

def union_proto(flag: bool) -> Renderable | str:
    if flag:
        return Widget()
    return "plain"

ITEMS: Final = [1, 2, 3]

def use_exceptions() -> Exception:
    try:
        raise KeyError("missing")
    except Exception as e:
        return e

def match_group(pat: re.Pattern[str], text: str) -> str:
    m = pat.search(text)
    if m:
        return m.group(1)
    return ""

def opt_or_default(x: str | None) -> str:
    return x or "fallback"

def opt_ternary(x: int | None) -> int:
    return x + 1 if x is not None else 0

def opt_elif(x: int | None, flag: bool) -> int:
    if x is None:
        return 0
    elif flag:
        return x + 1
    else:
        return x

def coerce_int(x: int | str) -> int:
    if not isinstance(x, int):
        x = int(x)
    return x + 1

def with_noreturn(flag: bool) -> int:
    if flag:
        fail_hard("boom")
    return 42

def make_empty() -> dict[str, int]:
    return {}

def use_deque(xs: deque[int]) -> int:
    return xs[0]

def use_union_sub(u: list[int] | tuple[int, int]) -> int:
    return u[0]

def with_default(x: int, y: int = 10) -> int:
    return x + y

def call_alias() -> int:
    fn = with_default
    return fn(1) + fn(1, 2)

class Holder:
    val: int | None
    def __init__(self, v: int | None) -> None:
        self.val = v
    def get_val(self) -> int:
        if self.val is not None:
            return self.val + 1
        self.val = 9
        return self.val

def deferred_nested_in_with() -> str:
    def inner() -> str:
        return late_name
    late_name = "done"
    return inner()
"#;
    let dir = temp_dir("track_b_r3");
    let file = dir.join("round3.py");
    std::fs::write(&file, src).unwrap();
    let res = compile_source(&file, src, true);
    let errs: Vec<_> = res
        .diagnostics
        .iter()
        .filter(|d| d.severity == sabik::diagnostics::Severity::Error)
        .collect();
    assert!(errs.is_empty(), "expected 0 strict errors, got: {errs:#?}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track_c_cpp20_bytes_list_comp_append_parity_and_traps() {
    let src = r#"@pure
def bytes_xor(data: bytes, key: int) -> bytes:
    out = bytearray(len(data))
    for i in range(len(data)):
        out[i] = data[i] ^ key
    return bytes(out)

@pure
def make_squares(n: int) -> list[int]:
    out: list[int] = []
    for i in range(n):
        out.append(i * i)
    return out

@pure
def make_scaled(n: int) -> list[float]:
    out: list[float] = []
    for i in range(n):
        out.append(float(i) * 0.5)
    return out

@pure
def even_squares(n: int) -> list[int]:
    return [i * i for i in range(n) if i % 2 == 0]

@pure
def bad_bytearray(n: int) -> bytes:
    buf = bytearray(n)
    for i in range(len(buf)):
        buf[i] = i & 255
    return bytes(buf)

@pure
def bad_byte_val(n: int, v: int) -> bytes:
    buf = bytearray(n)
    for i in range(n):
        buf[i] = v
    return bytes(buf)

if __name__ == "__main__":
    print("XOR", list(bytes_xor(b"\x00\x01\xff", 0x5a)))
    print("XOR_EMPTY", list(bytes_xor(b"", 0x5a)))
    print("SQ", make_squares(5))
    print("SQ_EMPTY", make_squares(0))
    print("SC", make_scaled(4))
    print("LC", even_squares(8))
    print("LC_EMPTY", even_squares(0))
    try:
        bad_bytearray(-1)
        print("NEG_ERR", "NONE")
    except ValueError:
        print("NEG_ERR", "ValueError")
    try:
        bad_byte_val(2, 300)
        print("OOB_BYTE", "NONE")
    except ValueError:
        print("OOB_BYTE", "ValueError")
"#;
    let dir = temp_dir("track_c");
    let file = dir.join("returns.pys");
    std::fs::write(&file, src).unwrap();

    // Verify explain lowers all 6 functions to native C++20 tier
    let exp_out = Command::new(sabik_bin())
        .args(["explain", file.to_str().unwrap(), "--json"])
        .output()
        .expect("run sabik explain");
    assert!(
        exp_out.status.success(),
        "explain failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exp_json: serde_json::Value = serde_json::from_slice(&exp_out.stdout).unwrap();
    for fname in [
        "bytes_xor",
        "make_squares",
        "make_scaled",
        "even_squares",
        "bad_bytearray",
        "bad_byte_val",
    ] {
        let tier = exp_json["functions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == fname)
            .and_then(|f| f["tier"].as_str())
            .unwrap_or("missing");
        assert!(
            matches!(tier, "native-scalar" | "native-simd-nogil"),
            "expected {fname} to be native, got tier={tier}"
        );
    }

    // Run under default, SABIK_NO_CAPI=1 (ctypes), and PYS_NO_CXX=1 (pure Python)
    let run_mode = |envs: &[(&str, &str)]| -> String {
        let mut cmd = Command::new(sabik_bin());
        cmd.args(["run", file.to_str().unwrap()]);
        for (k, v) in envs {
            cmd.env(k, v);
        }
        let out = cmd.output().expect("run sabik");
        assert!(
            out.status.success(),
            "sabik run failed (envs={envs:?}):\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).to_string()
    };

    let out_default = run_mode(&[]);
    let out_nocapi = run_mode(&[("SABIK_NO_CAPI", "1")]);
    let out_nocxx = run_mode(&[("PYS_NO_CXX", "1")]);

    assert_eq!(out_default, out_nocxx, "default vs pure Python mismatch");
    assert_eq!(out_nocapi, out_nocxx, "ctypes vs pure Python mismatch");
    assert!(out_default.contains("XOR [90, 91, 165]"));
    assert!(out_default.contains("XOR_EMPTY []"));
    assert!(out_default.contains("SQ [0, 1, 4, 9, 16]"));
    assert!(out_default.contains("SC [0.0, 0.5, 1.0, 1.5]"));
    assert!(out_default.contains("LC [0, 4, 16, 36]"));
    assert!(out_default.contains("NEG_ERR ValueError"));
    assert!(out_default.contains("OOB_BYTE ValueError"));

    // Compile generated C++20 region directly with -Wall -Wextra -Werror (+ ASan/LSan smoke test on Linux)
    if let Some(cxx) = detect_cxx() {
        let compiled = compile_source(&file, src, false);
        let hir = compiled.hir.expect("hir");
        let analysis = compiled.analysis.expect("analysis");
        let regions = generate_cpp_regions(&hir, &analysis, src, &compiled.lowered_parse_source);
        assert!(regions.len() >= 4, "expected generated C++20 regions");
        for reg in &regions {
            let cpp_path = dir.join(format!("{}.cpp", reg.spec.c_symbol));
            let so_path = dir.join(format!("{}.so", reg.spec.c_symbol));
            std::fs::write(&cpp_path, &reg.cpp_source).unwrap();
            let o = Command::new(cxx)
                .args([
                    "-std=c++20",
                    "-O2",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-Wno-unused-parameter",
                    "-shared",
                    "-fPIC",
                ])
                .arg(&cpp_path)
                .arg("-o")
                .arg(&so_path)
                .output()
                .expect("run cxx");
            assert!(
                o.status.success(),
                "C++20 -Werror failed for {}:\n{}",
                reg.spec.c_symbol,
                String::from_utf8_lossy(&o.stderr)
            );
        }

        #[cfg(target_os = "linux")]
        if let Some(xor_reg) = regions.iter().find(|r| r.spec.py_name == "bytes_xor") {
            let lc_reg = regions
                .iter()
                .find(|r| r.spec.py_name == "even_squares")
                .expect("even_squares region");
            let driver = dir.join("asan_driver.cpp");
            let driver_bin = dir.join("asan_driver");
            let code = format!(
                "{}\n{}\n{}",
                xor_reg.cpp_source,
                lc_reg
                    .cpp_source
                    .split("extern \"C\" PysOwnedI64 pys_native_even_squares")
                    .nth(1)
                    .map(|rest| format!("extern \"C\" PysOwnedI64 pys_native_even_squares{rest}"))
                    .unwrap_or_default(),
                r#"
#include <cassert>
int main() {
    PysTrapInfo trap{0, 0, 0};
    uint8_t in_buf[3] = {0x00, 0x01, 0xff};
    PysSliceU8 sl{in_buf, 3};
    PysOwnedU8 out = pys_native_bytes_xor(sl, 0x5a, &trap);
    assert(trap.status == 0 && out.len == 3 && out.data[0] == 0x5a && out.data[2] == 0xa5);
    pys_free_u8(out.data);
    PysOwnedI64 sq = pys_native_even_squares(8, &trap);
    assert(trap.status == 0 && sq.len == 4 && sq.data[3] == 36);
    pys_free_i64(sq.data);
    return 0;
}
"#
            );
            std::fs::write(&driver, code).unwrap();
            let build = Command::new(cxx)
                .args([
                    "-std=c++20",
                    "-g",
                    "-O1",
                    "-fsanitize=address,leak",
                    "-fno-omit-frame-pointer",
                ])
                .arg(&driver)
                .arg("-o")
                .arg(&driver_bin)
                .output();
            if let Ok(b) = build {
                if b.status.success() {
                    let run = Command::new(&driver_bin).output().expect("run asan driver");
                    assert!(
                        run.status.success(),
                        "ASan/LSan failed:\n{}",
                        String::from_utf8_lossy(&run.stderr)
                    );
                }
            }
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn track_d_lsp_workspace_symbols_open_and_disk() {
    let dir = temp_dir("track_d_lsp");
    let disk_file = dir.join("math_utils.pys");
    std::fs::write(
        &disk_file,
        "class VectorCalc:\n    def compute_norm(self, x: float) -> float:\n        return x\n\ndef disk_helper_fn(n: int) -> int:\n    return n\n",
    )
    .unwrap();
    let open_file = dir.join("app.pys");
    let open_uri = path_to_uri(&open_file);
    let root_uri = path_to_uri(&dir);

    let mut state = LspState::default();
    let init_resp = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "rootUri": root_uri }
        }),
        &mut state,
    );
    assert_eq!(
        init_resp[0]["result"]["capabilities"]["workspaceSymbolProvider"],
        json!(true)
    );

    handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": open_uri,
                    "languageId": "sabik",
                    "version": 1,
                    "text": "type MyAlias = int | str\n\ndef open_compute(x: int) -> int:\n    return x + 1\n"
                }
            }
        }),
        &mut state,
    );

    let all_resp = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "workspace/symbol",
            "params": { "query": "" }
        }),
        &mut state,
    );
    let syms = all_resp[0]["result"].as_array().expect("symbol array");
    let find_sym = |name: &str| syms.iter().find(|s| s["name"] == name);
    assert_eq!(find_sym("open_compute").unwrap()["kind"], json!(12));
    assert_eq!(find_sym("MyAlias").unwrap()["kind"], json!(13));
    assert_eq!(find_sym("VectorCalc").unwrap()["kind"], json!(5));
    assert_eq!(find_sym("compute_norm").unwrap()["kind"], json!(6));
    assert_eq!(
        find_sym("compute_norm").unwrap()["containerName"],
        json!("VectorCalc")
    );
    assert_eq!(find_sym("disk_helper_fn").unwrap()["kind"], json!(12));
    assert!(find_sym("disk_helper_fn").unwrap()["location"]["uri"]
        .as_str()
        .unwrap()
        .ends_with("math_utils.pys"));

    // Case-insensitive query filtering
    let q_resp = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "workspace/symbol",
            "params": { "query": "COMPUTE" }
        }),
        &mut state,
    );
    let q_syms = q_resp[0]["result"].as_array().expect("filtered symbols");
    assert_eq!(q_syms.len(), 2);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn round4_pep484_typing_refinements_and_soundness() {
    let dir = temp_dir("round4_typing");

    // 1. Positive test: covers all Round 4 PEP 484/561 typing features together
    let pos_src = r#"from typing import Any, Callable, Iterable, List, Literal, Optional, Protocol, Sequence, Type, Union, overload

# PEP 484 # type: ignore (bare and [code])
a = missing_sym_bare  # type: ignore
b = missing_sym_code  # type: ignore[name-defined]

# General obj.attr narrowing
class Col:
    def __init__(self, width: Optional[int] = None) -> None:
        self.width = width

def col_plus_one(col: Col) -> int:
    if col.width is not None:
        return col.width + 1
    return 0

# Sequence / Iterable covariance without weakening mutable list[T]
def take_seq(xs: Sequence[int]) -> int:
    return len(xs)

def take_iter(xs: Iterable[str]) -> int:
    return len(list(xs))

seq_ok1: int = take_seq((1, 2, 3))
seq_ok2: int = take_iter("abc")
abis: list[str] = list(("cp314", "abi3"))

# Subscripted base classes
class IntStack(List[int]):
    pass

def peek_stack(s: IntStack) -> int:
    return s[0]

# Class instance __call__ return type
class Highlighter:
    def __call__(self, s: str) -> str:
        return s

hl = Highlighter()
hl_out: str = hl("hello")

# lambda *args, **kwargs
fn_var = lambda *args, **kwargs: (args, kwargs)

# try/except variable hoisting
def parse_style(raw: str) -> str:
    try:
        int(raw)
    except ValueError:
        style = "fallback"
    else:
        style = "ok"
    return style

# while True definite return without break
def bsearch(n: int) -> int:
    lo = 0
    hi = n
    while True:
        mid = (lo + hi) // 2
        if mid == 0:
            return mid
        hi = mid

# __init__ self.<attr> satisfying a Protocol
class Edge(Protocol):
    size: Optional[int]
    ratio: int

class Layout:
    def __init__(self, size: Optional[int] = None, ratio: int = 1) -> None:
        self.size = size
        self.ratio = ratio

def resolve_edges(edges: Sequence[Edge]) -> int:
    return len(edges)

edge_ok: int = resolve_edges([Layout()])

# Early-return narrowing + global reassignment
_cached: Optional[int] = None

def get_cached() -> int:
    global _cached
    if _cached is not None:
        return _cached
    _cached = 42
    return _cached

# Assignment narrowing (width = width or 80) + narrowed literal expected type
def pick_width(width: Optional[int]) -> int:
    width = width or 80
    return width + 1

def pick_mode(mode: Optional[Literal["ignore", "fold"]]) -> str:
    if mode is None:
        mode = "ignore"
    return mode

# Explicit self: Proto and cls: Type["Cls"] annotations
class Renderable(Protocol):
    def render(self) -> str: ...

class BaseBox:
    def __init__(self, text: str) -> None:
        self.text = text

    def as_renderable(self: Renderable) -> Renderable:
        return self

    @classmethod
    def make(cls: Type["BaseBox"], s: str) -> "BaseBox":
        return cls(s)

# @overload __getitem__ + union-splitting overload call
class Lines:
    @overload
    def __getitem__(self, idx: int) -> str: ...
    @overload
    def __getitem__(self, idx: slice) -> list[str]: ...
    def __getitem__(self, idx: Union[int, slice]) -> Union[str, list[str]]:
        if isinstance(idx, int):
            return ""
        return []

def first_line(ls: Lines) -> str:
    return ls[0]

@overload
def open_mode(mode: Literal["r"]) -> str: ...
@overload
def open_mode(mode: Literal["rb"]) -> bytes: ...
def open_mode(mode: Union[Literal["r"], Literal["rb"]]) -> Union[str, bytes]:
    if mode == "r":
        return ""
    return b""

def call_union_mode(m: Union[Literal["r"], Literal["rb"]]) -> Union[str, bytes]:
    return open_mode(m)
"#;
    let pos_file = dir.join("round4_pos.py");
    std::fs::write(&pos_file, pos_src).unwrap();
    let res = compile_source(&pos_file, pos_src, true);
    assert!(
        res.diagnostics.is_empty(),
        "expected zero strict errors in round4_pos.py, got:\n{:#?}",
        res.diagnostics
    );

    // 2. Negative soundness tests: `# type: ignore` inside a string literal must NOT suppress,
    //    and mutable `list[int]` must STILL reject `tuple[int, int]`.
    let neg_ignore = "s: str = '# type: ignore'\nx: int = 'oops' + s\n";
    let neg_ignore_file = dir.join("neg_ignore.py");
    std::fs::write(&neg_ignore_file, neg_ignore).unwrap();
    let r_ign = compile_source(&neg_ignore_file, neg_ignore, true);
    assert!(
        !r_ign.diagnostics.is_empty(),
        "expected error when `# type: ignore` appears only inside a string literal"
    );

    let neg_list =
        "def take_list(xs: list[int]) -> int:\n    return len(xs)\ny = take_list((1, 2))\n";
    let neg_list_file = dir.join("neg_list.py");
    std::fs::write(&neg_list_file, neg_list).unwrap();
    let r_list = compile_source(&neg_list_file, neg_list, true);
    assert!(
        !r_list.diagnostics.is_empty(),
        "expected mutable list[int] to reject tuple[int, int]"
    );

    let neg_narrow = "def bad_reassign() -> int:\n    x: Optional[int] = None\n    x = 5\n    x = 'bad'\n    return x\n";
    let neg_narrow_file = dir.join("neg_narrow.py");
    std::fs::write(&neg_narrow_file, neg_narrow).unwrap();
    let r_nar = compile_source(&neg_narrow_file, neg_narrow, true);
    assert!(
        !r_nar.diagnostics.is_empty(),
        "expected assignment narrowing to still reject incompatible reassignment"
    );

    // 3. Cyclic cross-module type alias resolution (pkg_a <-> pkg_b via package root)
    let pkg = dir.join("cycpkg");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join("__init__.py"), "").unwrap();
    std::fs::write(
        pkg.join("pad.py"),
        "from typing import Tuple, Union\nPadDim = Union[int, Tuple[int, int]]\n",
    )
    .unwrap();
    std::fs::write(
        pkg.join("tbl.py"),
        "from .pad import PadDim\nclass Tbl:\n    def __init__(self, padding: PadDim = 0) -> None:\n        self.padding = padding\n",
    )
    .unwrap();
    std::fs::write(
        pkg.join("con.py"),
        "from .tbl import Tbl\nclass Con:\n    def show(self, t: Tbl) -> int:\n        return 1\n",
    )
    .unwrap();
    let use_src = "from cycpkg.con import Con\nfrom cycpkg.tbl import Tbl\nt = Tbl(padding=(0, 1))\nc = Con()\nn: int = c.show(t)\n";
    let use_file = pkg.join("app.py");
    std::fs::write(&use_file, use_src).unwrap();
    let r_cyc = compile_source(&use_file, use_src, true);
    assert!(
        r_cyc.diagnostics.is_empty(),
        "expected cyclic cross-module alias resolution to succeed, got:\n{:#?}",
        r_cyc.diagnostics
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn round5_coinductive_recursive_aliases_and_tuple_narrowing() {
    let dir = temp_dir("round5_coinductive");

    // 1. Positive: recursive MarkerList <: MarkerAtom + tuple-length/index narrowing
    let pos_src = r#"from typing import List, Literal, Sequence, Tuple, Union

class Var:
    pass

class Op:
    pass

MarkerLogical = Literal["and", "or"]
MarkerItem = Tuple[Var, Op, Var]
MarkerAtom = Union[MarkerItem, Sequence["MarkerAtom"]]
MarkerList = List[Union["MarkerList", MarkerAtom, MarkerLogical]]

def take_atom(a: MarkerAtom) -> MarkerAtom:
    return a

def use_marker_list(ml: MarkerList) -> MarkerAtom:
    return take_atom(ml)

def validate_pre(value: object, /) -> tuple[Literal["a", "b", "rc"], int] | None:
    if value is None:
        return value
    if (
        isinstance(value, tuple)
        and len(value) == 2
        and value[0] in ("a", "b", "rc")
        and isinstance(value[1], int)
        and value[1] >= 0
    ):
        return value
    return None

def validate_exact_lit(value: object) -> tuple[Literal["post"], int] | None:
    if (
        isinstance(value, tuple)
        and len(value) == 2
        and value[0] == "post"
        and isinstance(value[1], int)
    ):
        return value
    return None
"#;
    let pos_file = dir.join("round5_pos.py");
    std::fs::write(&pos_file, pos_src).unwrap();
    let r_pos = compile_source(&pos_file, pos_src, true);
    assert!(
        r_pos.diagnostics.is_empty(),
        "expected zero strict errors in round5_pos.py, got:\n{:#?}",
        r_pos.diagnostics
    );

    // 2. Negative soundness tests: every invalid case MUST fail with E001
    let neg_cases = [
        (
            "int_not_marker_atom.py",
            r#"from typing import Sequence, Tuple, Union
MarkerItem = Tuple[str, str, str]
MarkerAtom = Union[MarkerItem, Sequence["MarkerAtom"]]
def f(x: int) -> MarkerAtom:
    return x
"#,
        ),
        (
            "list_int_not_marker_atom.py",
            r#"from typing import Sequence, Tuple, Union
MarkerItem = Tuple[str, str, str]
MarkerAtom = Union[MarkerItem, Sequence["MarkerAtom"]]
def f(x: list[int]) -> MarkerAtom:
    return x
"#,
        ),
        (
            "wrong_tuple_elem_type.py",
            r#"from typing import Literal
def f(v: object) -> tuple[Literal["a", "b", "rc"], int] | None:
    if isinstance(v, tuple) and len(v) == 2 and v[0] in ("a", "b", "rc") and isinstance(v[1], str):
        return v
    return None
"#,
        ),
        (
            "wrong_tuple_len.py",
            r#"from typing import Literal
def f(v: object) -> tuple[Literal["a", "b", "rc"], int] | None:
    if isinstance(v, tuple) and len(v) == 3 and v[0] in ("a", "b", "rc") and isinstance(v[1], int):
        return v
    return None
"#,
        ),
        (
            "wrong_tuple_literal.py",
            r#"from typing import Literal
def f(v: object) -> tuple[Literal["a", "b", "rc"], int] | None:
    if isinstance(v, tuple) and len(v) == 2 and v[0] in ("a", "b", "x") and isinstance(v[1], int):
        return v
    return None
"#,
        ),
        (
            "missing_isinstance_tuple.py",
            r#"from typing import Literal
def f(v: object) -> tuple[Literal["a", "b", "rc"], int] | None:
    if len(v) == 2 and v[0] in ("a", "b", "rc") and isinstance(v[1], int):
        return v
    return None
"#,
        ),
    ];

    for (fname, src) in neg_cases {
        let p = dir.join(fname);
        std::fs::write(&p, src).unwrap();
        let r = compile_source(&p, src, true);
        assert!(
            !r.diagnostics.is_empty(),
            "expected strict error for negative soundness case {fname}, got none"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn round6_big_package_typing_improvements_and_soundness() {
    let dir = temp_dir("round6_big_pkgs");

    // Helper module for `from helpers import Option as CoreOption` and `from helpers import *`
    std::fs::write(
        dir.join("helpers.py"),
        r#"class Option:
    def __init__(self, name: str) -> None:
        self.name = name

class PublicWidget:
    pass

def public_fn(x: int) -> int:
    return x + 1
"#,
    )
    .unwrap();

    // 1. Positive test covering all Round 6 PEP-standard improvements
    let pos_src = r#"import typing as t
from enum import IntEnum
from typing import Callable, Generic, Optional, Union
from helpers import Option as CoreOption
from helpers import *

# Bare builtin generics
def take_dict(d: dict) -> int:
    return len(d)

def take_tup(x: tuple) -> int:
    return len(x)

def make_pair() -> tuple[tuple, bytes]:
    return ((1, 2), b"ok")

# Union numeric arithmetic + bytes % formatting + IntEnum bitwise ops
def div_num(a: int, b: Union[float, int]) -> float:
    return a / b

def fmt_bytes(n: int) -> bytes:
    return b"val=%d" % (n,)

class Flags(IntEnum):
    A = 1
    B = 2

def combine_flags(x: Flags, y: Flags) -> int:
    return x | y

# Generic[T] runtime subscripting
T = t.TypeVar("T")

class Ruler(Generic[T]):
    pass

def make_ruler() -> Ruler:
    return Ruler[int]()

# Cross-module import alias + star import
def use_alias(o: CoreOption) -> str:
    return o.name

w: PublicWidget = PublicWidget()
v: int = public_fn(1)

# Dict literal -> dict[str, BaseClass]
class BaseCurve:
    pass

class CurveA(BaseCurve):
    pass

class CurveB(BaseCurve):
    pass

CURVES: dict[str, BaseCurve] = {"a": CurveA(), "b": CurveB()}

# Unannotated x = None placeholder widening
def build_frame(flag: bool) -> Optional[CoreOption]:
    frame = None
    if flag:
        frame = CoreOption("ok")
    return frame

# Builtins & exceptions
def check_builtins() -> bool:
    try:
        if __debug__ and __package__ is not None:
            return True
    except (EOFError, ModuleNotFoundError, RecursionError):
        return False
    return False

# PEP 3119 ABC.register(Sub)
class PaddingCtx:
    pass

class PKCS7Ctx:
    pass

PaddingCtx.register(PKCS7Ctx)

def get_ctx() -> PaddingCtx:
    return PKCS7Ctx()

# Calling a @property that returns a Callable
class Opts:
    @property
    def highlight(self) -> Optional[Callable[[str, str, str], str]]:
        return None

def use_highlight(opts: Opts) -> str:
    if opts.highlight:
        return opts.highlight("code", "py", "")
    return ""
"#;
    let pos_file = dir.join("round6_pos.py");
    std::fs::write(&pos_file, pos_src).unwrap();
    let r_pos = compile_source(&pos_file, pos_src, true);
    assert!(
        r_pos.diagnostics.is_empty(),
        "expected zero strict errors in round6_pos.py, got:\n{:#?}",
        r_pos.diagnostics
    );

    // 2. Negative soundness tests
    let neg_cases = [
        (
            "bare_dict_rejects_int.py",
            "def f(d: dict) -> int:\n    return len(d)\nx = f(42)\n",
        ),
        (
            "union_int_str_add.py",
            "from typing import Union\ndef f(a: int, b: Union[int, str]) -> int:\n    return a + b\n",
        ),
        (
            "plain_class_not_subscriptable.py",
            "class Plain:\n    pass\nx = Plain[int]()\n",
        ),
        (
            "dict_wrong_subclass.py",
            "class Base:\n    pass\nclass Other:\n    pass\nD: dict[str, Base] = {'bad': Other()}\n",
        ),
        (
            "explicit_none_not_widened.py",
            "def f() -> int:\n    x: None = None\n    x = 5\n    return 0\n",
        ),
        (
            "none_widened_rejects_wrong_type.py",
            "class Foo:\n    pass\ndef f() -> None:\n    x = None\n    x = Foo()\n    x = 'bad'\n",
        ),
    ];

    for (fname, src) in neg_cases {
        let p = dir.join(fname);
        std::fs::write(&p, src).unwrap();
        let r = compile_source(&p, src, true);
        assert!(
            !r.diagnostics.is_empty(),
            "expected strict error for negative soundness case {fname}, got none"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn round7_generic_specialization_and_real_world_fixes() {
    let dir = temp_dir("round7_generics");

    // 1. Positive test: Generic[T] + PEP 695 class specialization + all 10 Round 7 fixes
    let pos_src = r#"import re
import typing as t
from typing import Generic, Literal, Optional, TypeVar

T = TypeVar("T")

class Box(Generic[T]):
    value: T

    def __init__(self, value: T) -> None:
        self.value = value

    def get(self) -> T:
        return self.value

    def put(self, v: T) -> None:
        self.value = v

class Pair[A, B]:
    first: A
    second: B

    def __init__(self, first: A, second: B) -> None:
        self.first = first
        self.second = second

    def get_first(self) -> A:
        return self.first

b = Box[int](42)
got_i: int = b.get()
attr_i: int = b.value
b.put(7)

b2 = Box(99)
got_i2: int = b2.get()
b2.put(100)

p = Pair[str, int]("hi", 1)
ps: str = p.get_first()

# Unbound method call on a class + implicit cls in __class_getitem__
class BaseFilter:
    def __init__(self, mode: str) -> None:
        self.mode = mode

    def __class_getitem__(cls, item: object) -> type:
        return cls

class SubFilter(BaseFilter):
    def __init__(self, mode: str) -> None:
        BaseFilter.__init__(self, mode)

# Unannotated int += float widening
def accumulate(n: int) -> float:
    total = 0
    for i in range(n):
        total += float(i) * 0.5
    return total

# Uppercase builtin aliases + NewType arithmetic
Config = dict
Pos = t.NewType("Pos", int)

def step_pos(p: Pos) -> int:
    return p + 1

def read_cfg(cfg: Config) -> int:
    return len(cfg)

# typing.TypedDict attribute base + TYPE_CHECKING alias
if t.TYPE_CHECKING:
    AliasInt = int

class SockOpts(t.TypedDict):
    host: str

# Negative Literal[-1, 0, 1] + literal narrowing
def push_dir(d: Literal[-1, 0, 1]) -> int:
    return d

neg_lit_ok: int = push_dir(-1)

def take_fmt(fmt: Literal["full", "short"]) -> str:
    return fmt

def use_fmt(fmt: str) -> str:
    if fmt in ("full", "short"):
        return take_fmt(fmt)
    return "short"

# Walrus surviving BoolOp::And
def find_group(text: str) -> str:
    if (m := re.search("a+", text)) and m.group(0):
        return m.group(0)
    return ""
"#;
    let pos_file = dir.join("round7_pos.py");
    std::fs::write(&pos_file, pos_src).unwrap();
    let r_pos = compile_source(&pos_file, pos_src, true);
    assert!(
        r_pos.diagnostics.is_empty(),
        "expected zero strict errors in round7_pos.py, got:\n{:#?}",
        r_pos.diagnostics
    );

    // 2. Negative soundness tests for generic specialization and Round 7 guards
    let neg_cases = [
        (
            "generic_put_wrong_type.py",
            r#"from typing import Generic, TypeVar
T = TypeVar("T")
class Box(Generic[T]):
    value: T
    def __init__(self, value: T) -> None:
        self.value = value
    def put(self, v: T) -> None:
        self.value = v
b = Box[int](1)
b.put("bad")
"#,
        ),
        (
            "generic_get_wrong_type.py",
            r#"from typing import Generic, TypeVar
T = TypeVar("T")
class Box(Generic[T]):
    value: T
    def __init__(self, value: T) -> None:
        self.value = value
    def get(self) -> T:
        return self.value
b = Box[int](1)
s: str = b.get()
"#,
        ),
        (
            "generic_box_int_not_box_str.py",
            r#"from typing import Generic, TypeVar
T = TypeVar("T")
class Box(Generic[T]):
    value: T
    def __init__(self, value: T) -> None:
        self.value = value
def take_str_box(x: Box[str]) -> str:
    return x.value
b = Box[int](1)
take_str_box(b)
"#,
        ),
        (
            "generic_ctor_inferred_put_bad.py",
            r#"from typing import Generic, TypeVar
T = TypeVar("T")
class Box(Generic[T]):
    value: T
    def __init__(self, value: T) -> None:
        self.value = value
    def put(self, v: T) -> None:
        self.value = v
b = Box(42)
b.put("bad")
"#,
        ),
        (
            "generic_attr_wrong_type.py",
            r#"from typing import Generic, TypeVar
T = TypeVar("T")
class Box(Generic[T]):
    value: T
    def __init__(self, value: T) -> None:
        self.value = value
b = Box[int](1)
s: str = b.value
"#,
        ),
        (
            "explicit_int_augassign_float.py",
            "def f() -> int:\n    x: int = 0\n    x += 0.5\n    return x\n",
        ),
        (
            "negative_literal_out_of_range.py",
            "from typing import Literal\ndef f(d: Literal[-1, 0, 1]) -> int:\n    return d\nf(-2)\n",
        ),
    ];

    for (fname, src) in neg_cases {
        let p = dir.join(fname);
        std::fs::write(&p, src).unwrap();
        let r = compile_source(&p, src, true);
        assert!(
            !r.diagnostics.is_empty(),
            "expected strict error for negative soundness case {fname}, got none"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn round8_principled_real_world_polish_and_soundness() {
    let dir = temp_dir("round8_polish");

    // 2-hop star re-export package: core.py -> mid.py (`from .core import *`) -> app.py
    let pkg = dir.join("star_pkg");
    std::fs::create_dir_all(&pkg).unwrap();
    std::fs::write(pkg.join("__init__.py"), "").unwrap();
    std::fs::write(
        pkg.join("core.py"),
        "import warnings\nQUOTED = 'q'\ndef make_val(x: int) -> int:\n    return x + 1\n",
    )
    .unwrap();
    std::fs::write(pkg.join("mid.py"), "from .core import *\n").unwrap();

    let pos_src = r#"import collections
import datetime
from typing import AnyStr, TYPE_CHECKING, get_args
from star_pkg.mid import *

# Outer-scope unannotated int += float and bool += int widening
def score(flag: bool) -> float:
    total = 0
    if flag:
        total += 0.5
    count = False
    if flag:
        count += 1
    return total + count

# PEP 484 static evaluation of `if TYPE_CHECKING:` skips runtime `else:` branch
if TYPE_CHECKING:
    Word = str
else:
    class Word:
        pass

def take_word(w: Word) -> str:
    return w

w_ok: str = take_word("hello")

# datetime.now(tz=None), AnyStr, get_args
now = datetime.datetime.now(datetime.timezone.utc)

def id_anystr(s: AnyStr) -> AnyStr:
    return s

anystr_ok: str = id_anystr("abc")
_args = get_args(int)

# Standard binary ops: str * bool, VarTuple + VarTuple, list + (list | list)
def binop_helpers(b: bool, t1: tuple[str, ...], t2: tuple[str, ...], a: list[str], c: list[int] | list[str]) -> int:
    s: str = "x" * b
    t3: tuple[str, ...] = t1 + t2
    xs = a + c
    return len(s) + len(t3) + len(xs)

# Attribute base class & alias base class
class FreezableDict(collections.defaultdict):
    pass

_DictBase = collections.UserDict

class PdfDict(_DictBase):
    pass

def read_sub(fd: FreezableDict, pd: PdfDict) -> object:
    return (fd["k"], pd["k"])

# 2-hop star re-export (constant, function, imported module)
def use_star() -> int:
    _w = warnings
    _q = QUOTED
    return make_val(41)
"#;
    let pos_file = pkg.join("app.py");
    std::fs::write(&pos_file, pos_src).unwrap();
    let r_pos = compile_source(&pos_file, pos_src, true);
    assert!(
        r_pos.diagnostics.is_empty(),
        "expected zero strict errors in round8 app.py, got:\n{:#?}",
        r_pos.diagnostics
    );

    // Negative soundness tests
    let neg_cases = [
        (
            "explicit_int_inner_augassign_float.py",
            "def f(flag: bool) -> int:\n    x: int = 0\n    if flag:\n        x += 0.5\n    return x\n",
        ),
        (
            "explicit_bool_inner_augassign_int.py",
            "def f(flag: bool) -> bool:\n    b: bool = False\n    if flag:\n        b += 1\n    return b\n",
        ),
        (
            "list_add_list_or_none.py",
            "def f(a: list[int], b: list[int] | None) -> list[int]:\n    return a + b\n",
        ),
        (
            "plain_class_subscript_still_rejected.py",
            "class Plain:\n    pass\ndef f(p: Plain) -> object:\n    return p['k']\n",
        ),
    ];
    for (fname, src) in neg_cases {
        let p = dir.join(fname);
        std::fs::write(&p, src).unwrap();
        let r = compile_source(&p, src, true);
        assert!(
            !r.diagnostics.is_empty(),
            "expected strict error for negative soundness case {fname}, got none"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}
