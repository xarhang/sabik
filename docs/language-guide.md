# Sabik (`.pys`) Language Guide

Sabik is a strict-typed superset of Python 3.12+ (parsed with `ruff_python_parser` targeting Python 3.14). Standard `.py` files run unchanged; `.pys` files (and `.py` files with `# sabik: strict` / `# pys: strict` in the top 10 lines) enable strict static checking and ergonomic type syntax.

---

## 1. `interface` Declarations

Use `interface` to define structural record shapes:

```python
interface User:
    name: str
    age: int
    email: str | None = None
```

- Lowered at parse time with 0-byte offset shifting so line and column numbers in diagnostics and tracebacks remain exact.
- Exported as PEP-649-compatible `TypedDict` definitions in generated Python (`sabik emit-py`).
- Lowered to packed C++20 structs when passed to native-compiled numeric functions (including `list[User]` contiguous struct slices).
- `interface` is a contextual keyword only at statement start (`interface Name:`), so using `interface` as a variable name (`interface: str = "eth0"`) still works.

---

## 2. Inline Object Type Annotations

Annotate structured dictionaries inline without boilerplate:

```python
def format_user(u: { name: str, age: int }) -> str:
    return f"{u['name']} ({u['age']})"
```

Reserved Python keywords and special punctuation keys are supported safely:

```python
def route(msg: { "from": str, "x-api-key": str }) -> str:
    return f"{msg['from']}:{msg['x-api-key']}"
```

Non-identifier keys emit functional `TypedDict(...)` definitions and never interpolate raw field names into Python f-strings or C++20 identifiers (preventing CWE-94 injection).

---

## 3. Built-in Prelude, Modern Typing & Strict Rules

In `.pys` files, common typing and contract names are available automatically without `from typing import ...` (with Python 3.12-safe prelude fallbacks for `TypeIs`, `override`, and `dataclass_transform`):
- `Any`, `Optional`, `Union`, `Callable`, `Final`, `Annotated`, `ClassVar`, `InitVar`, `Awaitable`, `AsyncGenerator`, `AsyncIterable`, `AsyncIterator`, `Generator`, `Iterable`, `Iterator`, `Literal`, `Protocol`, `Generic`, `TypeVar`, `TypeVarTuple`, `Unpack`, `ParamSpec`, `Concatenate`, `Required`, `NotRequired`, `Self`, `TypeGuard`, `TypeIs`, `overload`, `override`, `dataclass_transform`, `NewType`, `Enum`, `StrEnum`, `IntEnum`, `TypedDict`, `dataclass`
- `i64_array`, `f64_array`, `memoryview`, `bytearray`
- `par_range`, `parse_json`, `schema_of`, `@pure`, `@allow`, `@fast_math`

Strict checking rules:
- All function parameters and return types must be annotated (or explicitly `Any`). Missing annotations emit `E003` with a deterministic `FixPatch`.
- Reassigning a variable (or `Final[T]`) to an incompatible type emits `E002`.
- Non-optional typed functions enforce definite-return paths across branches and exhaustive `match` statements.
- Flow-sensitive union narrowing covers `if x is not None:` / `if x is None:`, `isinstance(x, T)`, `not`, `and`/`or` compound guards, `assert`, and `match`/`case` patterns (`Enum`/`Literal` exhaustiveness).
- `Annotated[T, ...]` unwraps to `T`; `ClassVar[T]` and `InitVar[T]` unwrap cleanly; `@override` and `@dataclass_transform()` are recognized in strict mode.
- `tuple[T, ...]` variadic homogeneous tuples, `TypeVarTuple`/`Unpack` (`*Ts`), strict `Callable[[A, B], R]` signature checks, and dict/list/tuple/starred unpacking checks are enforced statically.
- **31 bundled stdlib stubs** (no external typeshed needed): `json`, `math`, `os`, `os.path`, `pathlib`, `re`, `time`, `datetime`, `hashlib`, `sys`, `collections`, `itertools`, `functools`, `asyncio`, `logging`, `csv`, `sqlite3`, `tempfile`, `shutil`, `io`, `uuid`, `decimal`, `base64`, `urllib.parse`, `urllib.request`, `http`, `http.client`, `subprocess`, `dataclasses`, `copy`, `random`.
- Third-party `.venv`/`venv`/`PYTHONPATH` site-packages follow PEP 561 precedence (`<pkg>-stubs/*.pyi` → `.pyi` → `py.typed` `.py`) with an in-memory `(path, mtime)` cache and a 512 KB cap per file.
- Advanced typing: `@overload` (functions, methods, cross-module imports), `Self`, `TypeGuard[T]` vs `TypeIs[T]`, `ParamSpec` / `Concatenate` / PEP 695 `def wrap[**P, R]`, and `TypedDict(total=False)` with `Required[T]` / `NotRequired[T]`.
- `Literal[...]` restricts values to constants statically, validates at runtime (`E009`), and emits JSON Schema `"enum"` lists.
- PEP 695 `type Alias = ...`, `NewType("Id", int)`, and `Enum` / `StrEnum` / `IntEnum`.
- Strict keyword arguments (`E006`), `TypeVar`/`Generic`/PEP 695 `def first[T]`, structural `Protocol`, `@dataclass` constructors/inheritance.
- `async def` returns `Awaitable[T]`, `await expr` unwraps `T`, `async for` checks `AsyncIterable[T]` (`__aiter__`), `async with` unwraps `Awaitable[T]` from `__aenter__`, and `async def` generators support `AsyncGenerator[Y, S]`.

### Multi-File `.pys` Projects & Relative Imports
Local `.pys` packages support both absolute and relative imports (`from .models import Order`, `from ..shared import Pair`) across files (`examples/multi_file_app/`, `examples/ai_order_pipeline/`):
- `sabik check examples/multi_file_app` checks every module with cross-module stub resolution.
- `sabik run examples/multi_file_app/main.pys` recursively stages and compiles imported local `.pys` modules (including C++20 native bridges) automatically, with or without `--embedded`.
- `sabik emit-py examples/multi_file_app --out-dir dist/` exports standard `.py` and `.pyi` files.

---

## 4. Boundary Validation & JSON Parsing

Internal calls between statically verified `.pys` functions skip redundant runtime type checks. For untrusted external data, use `parse_json[T](raw)`:

```python
interface Order:
    id: int
    total: float

order: Order = parse_json[Order]('{"id": 42, "total": 19.5}')
```

- Validates fields and types against compile-time schema tables; rejects `bool` for `int` and non-RFC-8259 `NaN`/`Infinity`/`-Infinity` in both default and `--embedded` modes.
- In `sabik run --embedded` mode, `parse_json[T]` routes through Rust `serde_json` (`pys_native.json_loads`) while keeping >=19-digit JSON integers exact.
- `schema_of[Order]()` returns the JSON Schema dictionary at runtime.

---

## 5. Static Capability Annotations (`@pure` / `@allow`)

Annotate functions to enforce side-effect boundaries transitively (`E011`):

```python
@pure
def compute(x: int) -> int:
    return x * 2

@allow("fs_read")
def load_config(path: str) -> str:
    return open(path, "r").read()
```

Effect analysis scans `match`/`assert`/`raise`/nested defs/comprehensions/lambdas/f-strings/`yield`/`yield from`/slices/`Compare` operands, tracks local callable aliases, propagates cross-module effects, treats dynamic `open(p, mode_var)` conservatively as `fs_read`+`fs_write`, and blocks `eval`/`exec`/`compile`/`globals`/`importlib.import_module`/`builtins.*`/dangerous `getattr`, PyJail dunder introspection (`__subclasses__`, `__globals__`, `__builtins__`, `__code__`, `__closure__`), `_ctypes`/`cffi`, `os.open`/`fork`/`posix_spawn`/`exec*`/`spawn*`/`replace`/`rmdir`/`chmod`/`chown`/`symlink`/`link`/`truncate`, `shutil.copy*`/`move`, `sqlite3.connect`, and `tempfile.*` inside `@pure`.

---

## 6. Native C++20 Loops & `par_range`

Pure typed functions with numeric or byte `for` loops qualify for C++20 shared-library compilation cached per region under `~/.sabik/cache/`:

```python
@pure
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
def stats(xs: list[float]) -> tuple[float, float, bool]:
    total = 0.0
    for i in range(len(xs)):
        total += xs[i]
    avg = total / len(xs)
    return (total, avg, avg > 0.0)
```

Supported native types & features:
- **Inputs:** `int`, `float`, `bool`, ASCII `str`, `bytes`/`bytearray` (`uint8_t*` zero-copy `Py_buffer`, read-only mutation `TypeError`, `0..255` `ValueError` trap), `i64_array`/`f64_array`/`memoryview` (`itemsize=8`, C-contiguous), plain `list[int]`/`list[float]` (with write-back + post-call size check), scalar `interface`, and `list[Interface]`.
- **Returns:** `int`, `float`, `bool`, `None`, `bytes` (via `bytearray(n)` / `bytes(buf)` → `PysOwnedU8`), `list[int]` / `list[float]` (via `out: list[int] = []` + `out.append(...)` or single-generator `range` list comprehension → `PysOwnedI64`/`PysOwnedF64`), scalar `interface`, and fixed-arity scalar `tuple[...]` (`1..=8` elements of `int`/`float`/`bool`).
- **Control flow & math:** `break`/`continue`, ternary `a if c else b`, chained comparisons, direct `for x in arr:`, extended `math.*`, 2-arg `min`/`max`, nested loops, and `par_range` (`+=`, `@fast_math` float `+=`, `min`/`max`, 1D `out[i]`, 2D row-disjoint `out[i * cols + j]`).
- **Non-re-entrant ABI (`v16`):** Exact CPython type checks (`PyLong_CheckExact`/`PyBool_Check`, `PyFloat_CheckExact`, `PyDict_CheckExact`, `PyList_CheckExact`, `PyTuple_New`) in `METH_FASTCALL` (disable with `SABIK_NO_CAPI=1`), RAII `_SabikOwnedGuard_*` cleanup for owned returns (`PyBytes_FromStringAndSize` / `PyList_New`), and matching `ctypes.CDLL` fallback with `try ... finally: pys_free_*`.

### Native `PyMemberDef` Classes, Top-Level Outlining, `dict`/`str`, `CompiledCapi` & `--opt-deps`

- **`PyMemberDef` native classes (`tp_dictoffset = 0`):** Eligible classes (including `@dataclass` with constant defaults) compile to full C `PyTypeObject` structs with direct `PyMemberDef` slots (`Py_T_LONGLONG`, `Py_T_DOUBLE`, `Py_T_BOOL`, `Py_T_OBJECT_EX`, plus `<structmember.h>` compatibility shim for Python `< 3.12`), GC `tp_traverse`/`tp_clear` for `PyObject*` fields, `METH_FASTCALL` methods, and direct `NativeClassPtr` field reads/writes from standalone functions and loops (guarded by exact `Py_TYPE` + `tp_basicsize`/`tp_dictoffset == 0`/`tp_members` checks). Note that native `int` fields store `int64_t` (`Py_T_LONGLONG`) and raise `OverflowError` beyond `±2^63 - 1` (never silently wrapping). Uncompiled methods, `@dataclass` synthesized dunders/metadata (`__repr__`, `__eq__`, `__match_args__`, `__dataclass_fields__`, `__dataclass_params__`), and all dunder overrides (`__radd__`, `__float__`, etc.) stay on a hybrid `__slots__ = ()` Python subclass so CPython semantics remain exact. Classes using `__new__`, `__del__`, `__getattr__`, `__getattribute__`, `__setattr__`, `__delattr__`, or dynamic `__dict__` stay in Python.
- **Top-level loop auto-outlining:** Top-level and `if __name__ == "__main__":` `for` loops (`range(N >= 1024)`, runtime `range(var)`, or `par_range`) automatically outline to native C++20 regions supporting scalars, buffers, lists, and `NativeClassPtr` field reads/writes, while preserving exact traceback line numbers via `SourceMap`. Loops whose target variable is read after the loop stay in Python.
- **Native `str` & `dict[int|str, int|float]`:** `StrView` (`METH_FASTCALL`) and `OwnedStr` (`std::string`) support `startswith`, `endswith`, `find`, `count`, `in`, slicing, and concatenation (falling back safely on non-ASCII). Native `dict` lowers to `std::unordered_map` with `d[k]`, `d.get`, `in`, `len`, `.items()`, `.values()`, and exact `KeyError` parity.
- **Turbo `CompiledCapi` tier:** General dynamic functions over `list`/`dict`/`range` lower to `ExecTier::CompiledCapi` with RAII `PyRef`, interned constants, `PyCFunction_NewEx` globals binding, `PyObject_Vectorcall`/`PyObject_VectorcallMethod`, loop-invariant global hoisting, borrowed `PyDict_CheckExact`/`PyList` reads, lazy `range(n)` boxing, and unboxed `int64_t` accumulators with exact BigInt/float/custom-object fallback.
- **Third-party dependency AOT:** `sabik optimize-deps <pkg...>` pre-compiles eligible pure-Python packages into ABI-isolated `~/.sabik/cache/pkg_aot/<py_ver>_v2_<capi|nocapi>/` with SHA-256 invalidation; `sabik run --opt-deps <file>` attaches them via a `sys.meta_path` hot-patching hook.

---

## 7. Everyday Python Classes, Contexts & Pro LSP

- Real-world Python compatibility includes `object` top-type assignability, PEP 484 `TypeAlias` & implicit module-level aliases, function-scoped `if`/`elif`/`else` branch variable hoisting, dunder binary operators (`__add__`/`__radd__`, etc.), `Union` with `Any`, and `frozenset`/`ExceptionGroup`/`NotImplemented` builtins.
- Classes support `@property`, `@classmethod`, `@staticmethod`, return-type checking on methods, and variadic `*args: T` / `**kwargs: V`.
- Comprehensions (`list`, `dict`, `set`) and generator expressions preserve element types.
- `with expr as x:` infers `x` from `__enter__` (plus `TextIO`/`BinaryIO` for `open(...)`), and `try ... except (A, B) as e:` types `e` as `A | B`.
- `sabik lsp` provides 12 capabilities: incremental diagnostics, rich `hover`, `codeAction` (`FixPatch`), local/cross-file `definition`, `completion`, `documentSymbol`, `workspace/symbol`, `signatureHelp`, UTF-16-safe `prepareRename`/`rename`, `formatting` (`sabik fmt`), `inlayHint` (tier + effects badges), and cross-file `references`.
