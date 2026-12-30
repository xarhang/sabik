---
name: sabik
description: Use when writing, checking, debugging, optimizing, or sandboxing `.pys` or `.py` files with Sabik (`sabik`)—including `interface` declarations, inline `{ key: type }` annotations, `parse_json[T]`, `@pure`/`@allow` capabilities, `par_range` parallel C++20 loops, `sabik check --json`/`--stdin`, `sabik mcp`, and `sabik run --sandbox`.
---

# Sabik (`sabik`) Agent Skill

You are working with **Sabik (`sabik`)**, a strict-typed Python superset (`.pys`) and shared-HIR toolchain (`HirModule`) that runs alongside standard `.py`, `.venv`, `uv`, NumPy, and FastAPI without lock-in.

> **Important:** AI coding agents do **not** need the VS Code extension to catch errors or analyze performance. Use `sabik` CLI (`--json`, `--stdin`, `--fix`) or `sabik mcp` (`sabik_check_virtual`) directly.

---

## 1. Core Scope & Decision Rules

- **Use `.pys` (or `# sabik: strict` on line 1 of `.py`) when:** writing new compute/AI-tool/pipeline modules that benefit from strict static types, `interface` contracts shared across static checking + `parse_json[T]` + `sabik schema`, transitive `@pure`/`@allow` capability guards, or BigInt-safe C++20 numeric loops.
- **Keep standard `.py` untouched when:** running existing scripts or I/O-bound framework code (FastAPI/Django handlers); `sabik run <file.py>` executes standard `.py` normally.
- **Zero lock-in:** Export any `.pys` module back to standard Python + stubs anytime with `sabik emit-py <file.pys> --out-dir dist/`.
- **Avoid hype or wrong assumptions:** Sabik is **not** a blanket JIT for untyped framework code, does not accelerate I/O/network calls, and restricts `Seccomp-BPF`+`Landlock` to Linux (`x86_64`/`aarch64`) — macOS uses tightened Seatbelt + `setrlimit` + RSS/timeout watchdog, and Windows uses kernel AppContainer (w/ fallback) + Full Job Object (`PROCESS_MEMORY`/`JOB_MEMORY`/`ACTIVE_PROCESS`/`UI_RESTRICTIONS`) + timeout watchdog.

---

## 2. Recommended AI Agent Workflow

1. **Load language spec once if unfamiliar:**
   ```bash
   sabik docs --llm          # compact (<2,000 tokens)
   sabik docs --llm-full     # complete single-file spec
   ```
2. **Slice minimal AST context instead of reading large files whole:**
   ```bash
   sabik context <file>:<symbol> --json
   ```
3. **Validate candidate edits in memory BEFORE writing to disk:**
   - Via MCP (`sabik mcp`): call `check_virtual` (or `sabik_check_virtual_batch` for multi-file virtual edits) to get unified **Type + `FixPatch` + `@pure` Effects + C++20 Execution Tier** feedback in RAM.
   - Or via CLI:
     ```bash
     sabik check --stdin --as path/to/file.pys --json < candidate.pys
     sabik check <dir> --format sarif    # parallel cached check + SARIF 2.1.0
     sabik audit <dir> --json            # transitive capability report
     sabik migrate <file.py> [--write]   # annotate .py toward strict .pys
     ```
4. **Apply deterministic fixes & re-check:**
   ```bash
   sabik check <file> --fix
   sabik check <file> --json
   ```
5. **Verify native C++20 compilation tiers & spot marshaling cliffs:**
   ```bash
   sabik explain <file> --json
   ```
   Look for unintended drops from `native-simd-nogil` / `native-scalar` down to `python-fallback`.
6. **Run safely or fuzz boundaries:**
   ```bash
   sabik run --sandbox --max-time-ms 3000 --max-mem-mb 256 <file>
   sabik optimize-deps packaging --json
   sabik run --opt-deps app.py
   sabik test <file> --fuzz --json
   ```

---

## 3. `.pys` Syntax & Auto-Prelude Rules

No `from typing import ...` is required in `.pys`. The built-in prelude provides:
`Any`, `Optional`, `Union`, `Callable`, `Final`, `Awaitable`, `Literal`, `Protocol`, `Generic`, `TypeVar`, `NewType`, `Enum`, `StrEnum`, `IntEnum`, `TypedDict`, `i64_array`, `f64_array`, `memoryview`, `bytearray`, `par_range`, `parse_json`, `schema_of`, `@pure`, `@allow`, `@fast_math`.

- **`interface` declarations** (contextual statement keyword; `interface` still works as a regular variable name):
  ```python
  interface User:
      name: str
      age: int
      email: str | None = None
  ```
- **Inline structural object types** (quote Python reserved keywords):
  ```python
  def format_user(u: { name: str, age: int }) -> str:
      return f"{u['name']} ({u['age']})"

  def route(msg: { "from": str, "class": str }) -> str:
      return f"{msg['from']}:{msg['class']}"
  ```
- **Strict typing & narrowing:**
  - Annotate all function parameters and return types (`E003` otherwise; auto-fixable with `--fix`), keep `Final[T]` immutable (`E002`), and ensure definite-return paths (including exhaustive `match`).
  - Do not reassign variables to incompatible types (`E002`).
  - Narrow unions cleanly with `if x is None: return ...`, `if x is not None:`, `if isinstance(x, T):`, `TypeGuard[T]`/`TypeIs[T]`, `not`/`and`/`or`, `assert`, and `match`/`case`.
  - Supports `Literal[...]`, PEP 695 `type Alias[T] = ...`, `NewType`, `Enum`/`StrEnum`/`IntEnum`, `TypeVar("T", bound=..., covariant=...)` / `Generic` / `ParamSpec` / `Concatenate` / PEP 695 `def f[T]`, `@overload`, `Self`, `TypedDict` (`total=False`/`Required`/`NotRequired`/`ReadOnly`/`closed`), `@final`/`Final`/`ClassVar`/`@override`, structural `Protocol` (`@runtime_checkable`), `@dataclass` (`frozen`/`kw_only`/`KW_ONLY`/`field()`), `NamedTuple`, `ABC`/`@abstractmethod`, `assert_type`/`reveal_type`/`assert_never`, `tuple[T, ...]`, strict `Callable[[A, B], R]`, full bundled `python/typeshed/stdlib` (`753` `.pyi` files), and PEP 561 `.venv`/`PYTHONPATH` `-stubs`/`py.typed` resolution.
  - `async def` functions produce `Awaitable[T]`; `await expr` unwraps `T`.
- **Multi-file `.pys` projects:**
  - Supports relative imports (`from .models import Order`, `from ..shared import Pair`) across nested `.pys` packages.
  - `sabik check <dir>` checks all `.pys` (and strict `.py`) files in a project with cross-module `interface` and `Protocol` stub resolution.
  - `sabik run main.pys` automatically stages and compiles imported local `.pys` modules (including C++20 native bridges) with or without `--embedded`.
  - `sabik emit-py <dir> --out-dir dist/` exports plain `.py` + `.pyi` files across a directory.
- **Untrusted boundary validation & JSON Schema:**
  ```python
  user: User = parse_json[User](raw_json_str)     # validates recursively (E009 on mismatch)
  tool_schema = schema_of[User]()                 # or `sabik schema <file> --target mcp|openai|gemini`
  ```
- **Static capabilities (`@pure` / `@allow`):**
  - `@pure` forbids transitive `fs_read`, `fs_write`, `net`, `env`, `subprocess`, `ffi_ctypes`, `dynamic_exec` (`E011`).
  - `@allow("fs_read")` limits allowed side effects across the entire call chain.

---

## 4. Keeping Compute Loops in Native C++20 (`native-simd-nogil` / `native-scalar`)

When a pure typed loop unexpectedly reports `python-fallback` in `sabik explain`:
- Ensure the function is pure (no `print`, file I/O, globals, `eval`, or `ctypes`) and actually contains a `for` or `while` loop over concrete scalar types (`int`, `float`, `bool`, ASCII `str`), `range`, `par_range`, `i64_array`, `f64_array`, 64-bit C-contiguous `memoryview`/NumPy buffers, scalar `interface`, or `list[Interface]`.
- Replace boxed `list[int]` / `list[float]` loop parameters with `i64_array([...])` / `f64_array([...])` when avoiding per-element Python boxing overhead.
- Inside `for i in par_range(n):`, loop-local nested `for j in range(...):` loops, 1D `out[i]`, 2D row-disjoint `out[i * cols + j]`, `min`/`max` reductions, and `@fast_math` float `+=` reductions are supported; avoid shared container mutations and `out[j]` writes (`E012`).
- Pure numeric loops support `break`/`continue`, ternary `a if c else b`, single-eval chained comparisons, direct `for x in arr:`, extended `math.*` (`asin`/`acos`/`atan`/`atan2`/`isnan`/`isinf`/`isfinite`), 2-arg `min`/`max`, `static inline` helpers taking buffers/structs, scalar `interface` struct returns, and optional CPython C-API `METH_FASTCALL` (`Py_buffer` + scalars) bindings (`SABIK_NO_CAPI=1` disables; `ctypes` fallback uses a direct `array.array` fast-path).
- With `Python.h` (or `SABIK_PYTHON_INCLUDE`), Sabik also compiles: (1) **`PyMemberDef` native classes** (`tp_dictoffset = 0`, GC `tp_traverse`/`tp_clear`, hybrid `__slots__ = ()` subclass for uncompiled methods/dunders, direct `NativeClassPtr` field loops), (2) **top-level & `__main__` loop auto-outlining** (`range(N >= 1024)` / runtime `range` / `par_range` with `SourceMap`), (3) **native `str` (`StrView`/`OwnedStr`) & `dict[int|str, int|float]` (`std::unordered_map`)**, (4) **Turbo `CompiledCapi`** for dynamic `list`/`dict`/`range` functions with BigInt/float/custom-object fallback, and (5) **dependency AOT** via `sabik optimize-deps <pkg...>` + `sabik run --opt-deps`.
- Note on math parity: native loops use `-ffp-contract=off`, Python floor division/modulo (`-7 // 2 == -4`), banker's `round(2.5) == 2`, and trap `int64` overflow back to Python arbitrary-precision `int`.

---

## 5. Diagnostic Quick Reference (`E001`–`E012`)

| Code | Meaning | Typical Fix |
|---|---|---|
| `E001` | `TypeMismatch` | Match return/arg/binary/`await` type |
| `E002` | `IncompatibleReassignment` | Keep variable type consistent or widen annotation (`int \| None`) |
| `E003` | `MissingTypeAnnotation` | Add parameter/return annotation or run `sabik check <file> --fix` |
| `E004` | `InterfaceFieldError` | Supply missing required `interface` field or fix field type |
| `E005` | `UndefinedSymbol` | Define variable/import or fix typo |
| `E006` | `ArityMismatch` | Pass exact positional argument count |
| `E007` | `InvalidSubscript` | Use valid `interface` field key or valid index type |
| `E008` | `SyntaxError` | Fix Python 3.14 syntax error |
| `E009` | `RuntimeValidationError` | External payload failed `parse_json[T]` schema check |
| `E010` | `ImportResolutionError` | Check module path or `.venv` install (`sabik add`) |
| `E011` | `CapabilityViolation` | Remove side effect from `@pure` call chain or annotate `@allow(...)` |
| `E012` | `ParallelSafetyError` | Make `par_range` accumulation a pure local reduction (add `@fast_math` only if float rounding drift is acceptable) |
