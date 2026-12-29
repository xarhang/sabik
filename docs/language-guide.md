# Sabik (`.pys`) Language Guide

Sabik is a strict-typed superset of Python 3.12+ (parsed with a Python 3.14 grammar). Standard `.py` files run unchanged; `.pys` files (and `.py` files with `# sabik: strict` at the top) enable strict static checking and ergonomic type syntax.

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

Reserved Python keywords are supported as quoted keys:

```python
def route(msg: { "from": str, "class": str }) -> str:
    return f"{msg['from']}:{msg['class']}"
```

---

## 3. Built-in Prelude & Strict Rules

In `.pys` files, common typing names are available automatically without `from typing import ...`:
- `Any`, `Optional`, `Union`, `Callable`, `Final`, `Awaitable`, `Literal`, `Protocol`, `Generic`, `TypeVar`, `NewType`, `Enum`, `StrEnum`, `IntEnum`, `TypedDict`
- `i64_array`, `f64_array` (typed contiguous numeric arrays)
- `par_range` (parallel integer range for pure loops)
- `parse_json`, `schema_of`

Strict checking rules:
- All function parameters and return types must be annotated (or explicitly `Any`). Missing annotations emit `E003` with a deterministic `FixPatch`.
- Reassigning a variable to an incompatible type emits `E002`.
- `Final[T]` variables reject reassignment (`E002`); non-optional typed functions enforce definite-return paths across branches and exhaustive `match` statements.
- Flow-sensitive union narrowing covers `if x is not None:` / `if x is None:`, `isinstance(x, T)`, `not`, `and`/`or` compound guards, `assert` statements, and `match`/`case` patterns (including `Enum`/`Literal` exhaustiveness checking).
- `tuple[T, ...]` variadic homogeneous tuples, strict `Callable[[A, B], R]` signature checks, and dict/list/tuple/starred unpacking checks are enforced statically.
- Bundled stubs cover 15 common stdlib modules (`json`, `math`, `os`, `os.path`, `pathlib`, `re`, `time`, `datetime`, `hashlib`, `sys`, `collections`, `itertools`, `functools`, `asyncio`, `random`) without requiring external typeshed. `.venv`/`venv`/`PYTHONPATH` site-packages follow PEP 561 precedence (`<pkg>-stubs/*.pyi` → `.pyi` → `py.typed` `.py`) with an in-memory `(path, mtime)` cache and a 512 KB cap on third-party files.
- Advanced typing: `@overload` (functions, methods, cross-module imports), `Self` (returns concrete subclass on inherited methods), `TypeGuard[T]` (positive narrowing) vs `TypeIs[T]` (positive + negative narrowing, Python 3.12-safe prelude fallback), `ParamSpec` / `Concatenate` / PEP 695 `def wrap[**P, R]`, and `TypedDict(total=False)` with `Required[T]` / `NotRequired[T]`.
- `Literal[...]` restricts values to specific constants statically, validates at runtime (`E009`), and emits JSON Schema `"enum"` lists.
- PEP 695 `type Alias = ...`, `NewType("Id", int)` (distinct subtype assignable to base), and `Enum` / `StrEnum` / `IntEnum` (members, `.name`, `.value`, subtyping).
- Strict keyword arguments (`E006` on unexpected kwarg, duplicate positional+kwarg, or missing required argument) and built-in `dict`/`list`/`str`/`set`/`math` method return types.
- `TypeVar("T")`, `Generic`, and PEP 695 type parameters (`def first[T](xs: list[T]) -> T`) infer and unify across call sites.
- `Protocol` classes are checked structurally against matching concrete classes and methods.
- `@dataclass` classes synthesize typed constructors, preserve inheritance, and check instance methods.
- `async def` functions return `Awaitable[T]`, and `await expr` checks that `expr` is awaitable and unwraps `T`.

### Multi-File `.pys` Projects & Relative Imports
Local `.pys` packages support both absolute and relative imports (`from .models import Order`, `from ..shared import Pair`) across files (see `examples/multi_file_app/` and `examples/ai_order_pipeline/`):
- `sabik check examples/multi_file_app` checks every module in the directory with cross-module stub resolution.
- `sabik run examples/multi_file_app/main.pys` recursively stages and compiles imported local `.pys` modules (including C++20 native bridges) automatically, with or without `--embedded`.
- `sabik emit-py examples/multi_file_app --out-dir dist/` exports standard `.py` and `.pyi` files for the directory.

---

## 4. Boundary Validation & JSON Parsing

Internal calls between statically verified `.pys` functions skip redundant runtime type checks. For untrusted external data (such as JSON strings or API payloads), use `parse_json[T](raw)`:

```python
interface Order:
    id: int
    total: float

order: Order = parse_json[Order]('{"id": 42, "total": 19.5}')
```

- Validates fields and types against compile-time schema tables; invalid payloads raise a runtime validation error.
- In `sabik run --embedded` mode, `parse_json[T]` automatically routes JSON parsing through Rust's `serde_json` (`pys_native.json_loads`).
- `schema_of[Order]()` returns the JSON Schema dictionary at runtime.

---

## 5. Static Capability Annotations (`@pure` / `@allow`)

Annotate functions to enforce side-effect boundaries across the entire call graph at compile time (`E011`):

```python
@pure
def compute(x: int) -> int:
    return x * 2

@allow("fs_read")
def load_config(path: str) -> str:
    return open(path).read()
```

If a `@pure` function transitively calls another function that reads files, accesses environment variables, opens sockets, or runs subprocesses, `sabik check` reports `E011` with the call chain. Effect analysis also inspects `match`/`assert`/`raise`/nested defs/comprehensions/lambdas/f-strings, tracks local callable aliases (`f = eval`, `o = open`, `s = os.system`), and propagates cross-module imported function effects.

---

## 6. Native C++20 Loops & `par_range`

Pure typed functions with numeric `for` loops over `range(...)`, `par_range(...)`, `i64_array`, `f64_array`, `memoryview`, scalar `interface`, or `list[Interface]` — including `break`/`continue` (top-level `break` inside `par_range` is rejected), ternary `a if c else b`, single-eval chained comparisons (`a < b < c`), direct `for x in arr:` iteration, extended `math.*` functions (`sqrt`, `exp`, `log`, `log2`, `log10`, `sin`, `cos`, `tan`, `asin`, `acos`, `atan`, `atan2`, `fabs`, `floor`, `ceil`, `pow`, `hypot`, `isnan`, `isinf`, `isfinite`), nested loops, and disjoint `out[i] = ...` writes inside `par_range` — are compiled automatically to C++20 shared libraries and cached per region under `~/.sabik/cache/`:

```python
def sum_sq(n: int) -> int:
    total: int = 0
    for i in range(n):
        total = total + i * i
    return total

def par_sum_sq(n: int) -> int:
    total: int = 0
    for i in par_range(n):
        total += i * i
    return total
```

- Use `sabik explain <file>` to inspect which execution tier each function receives (`native-simd-nogil`, `native-scalar`, `python-zero-cost`, or `python-fallback`) and why.
- Use `sabik inspect <file> --target cpp` to view the exact C++20 code generated.
- Pure `static inline` helpers can take buffers or `interface` structs and return `interface` structs by value (including top-level native functions returning scalar `interface` structs).
- `par_range` supports `+=` (integer and `@fast_math` float), `min`/`max` reductions, 1D `out[i]`, and 2D row-disjoint `out[i * cols + j]` writes.
- Scalar, `i64_array`/`f64_array` buffer, plain `list[int]`/`list[float]`, and scalar `interface` struct native functions automatically try CPython C-API `METH_FASTCALL` (`Py_buffer` / `PyList_GET_ITEM` / `PyDict_*`) bindings when `Python.h` is detected at compile time (transparently falling back to `ctypes.CDLL` with a direct `array.array` fast-path and `i64` field overflow guards; set `SABIK_NO_CAPI=1` to disable).
- Non-reductive shared mutations, `outer_vars` overwrites, and mutating helper calls inside `par_range` are rejected at compile time with `E012`.
- Without a C++ compiler (or with `SABIK_NO_CXX=1`), functions fall back cleanly to CPython with identical semantics.

---

## 7. Everyday Python Classes, Contexts & LSP

- Classes support `@property` (attribute access typing), `@classmethod` (`cls`), `@staticmethod`, return-type checking on methods, and variadic `*args: T` / `**kwargs: V`.
- Comprehensions (`list`, `dict`, `set`) and generator expressions preserve element types.
- `with expr as x:` infers `x` from `__enter__` (plus built-in `TextIO` / `BinaryIO` for `open(...)`), and `try ... except (A, B) as e:` types `e` as `A | B`.
- `sabik lsp` provides incremental diagnostics, rich `hover` (all symbols: `def`/`interface`/`class`/`Enum`/vars/params), `documentSymbol`, `signatureHelp`, `prepareRename`/`rename` (including open dependents), `codeAction` Quick Fixes (`FixPatch`), local/cross-file `definition`, and `completion` (`.` / `["..."]` / prelude).
