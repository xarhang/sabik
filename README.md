# Sabik (`sabik`)

[![CI](https://github.com/xarhang/sabik/actions/workflows/ci.yml/badge.svg)](https://github.com/xarhang/sabik/actions/workflows/ci.yml)
[![Crates.io](https://img.shields.io/crates/v/sabik.svg)](https://crates.io/crates/sabik)
[![PyPI](https://img.shields.io/pypi/v/sabik.svg)](https://pypi.org/project/sabik/)
[![Open VSX](https://img.shields.io/open-vsx/v/xarhang/sabik-vscode.svg)](https://open-vsx.org/extension/xarhang/sabik-vscode)
[![Docs](https://img.shields.io/badge/Docs-GitHub%20Pages-0284c7.svg)](https://xarhang.github.io/sabik/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)

A Rust-based CLI, static type checker, hybrid C++20 hot-loop compiler, and Linux kernel sandbox built for **AI engineering teams and Python production compute modules**.

*Named after **Sabik** (Eta Ophiuchi), a bright star in the constellation Ophiuchus ("the serpent-bearer") — carrying Python forward with strict contracts and native speed.*

Rather than acting as an untyped drop-in JIT or forcing a rewrite away from Python, Sabik runs alongside your existing `.venv`, `uv`, NumPy, PyTorch, and FastAPI setup. Existing `.py` files execute unchanged (zero lock-in), while `.pys` modules add `interface` declarations, inline `{ key: type }` annotations, and an auto-imported typing prelude—all backed by one shared typed HIR (`HirModule`) and exportable back to plain `.py` + `.pyi` via `sabik emit-py`.

### Why One Shared HIR?
Because Sabik keeps type, effect, and loop information inside a single `HirModule`, it handles four workflows that separate stacked tools cannot share cleanly:
1. **`interface` & `list[Interface]` in C++20 loops with BigInt safety:** Unlike Numba (which rejects `TypedDict`/Pydantic) or Cython (silent `int64` overflow in `.pyx`), scalar `interface` and `list[Interface]` loops compile to C++20 and trap integer overflow cleanly back to Python `int`.
2. **One type definition across three boundaries:** Static checks, zero-cost verified internal calls, recursive `parse_json[T]` validation on untrusted inputs, and `sabik schema --target mcp|openai|gemini` all read the same type table.
3. **Compile-time `@pure`/`@allow` + `<5ms` Linux kernel sandbox:** Capability contracts (`E011`) and child-process `Landlock` + `Seccomp-BPF` isolation protect untrusted tool execution without Docker overhead.
4. **In-RAM AI verification (`sabik mcp`):** Agents run `check_virtual` without writing temporary files and receive type errors, `FixPatch` edits, `@pure` violations, and C++→Python tier regressions in a single JSON response.

### Where Sabik Fits in the Ecosystem
In practice, Sabik does not try to replace `uv`, `PyTorch`, or `FastAPI`, nor does it act as a blanket JIT for untyped legacy frameworks. Its real-world alternative is a stacked pipeline of separate tools (`Pyright/ty + Pydantic + Cython/Numba + Docker`):

| Category | Existing Tools | Where They Excel | What Sabik (`sabik`) Connects |
|---|---|---|---|
| **Type Checkers** | `Pyright`, `Mypy`, `ty` | Large legacy repos, `typeshed`, `ParamSpec`/`@overload` | Keeps types alive after checking to drive C++20 loops, boundary checks & `@pure` |
| **Schemas** | `Pydantic v2`, `instructor` | FastAPI integration & rich Python validators | Zero-cost internal calls + `parse_json[T]` + `sabik schema` + compilable `interface` loops |
| **CPU Loops** | `Numba`, `Cython`, `Codon` | Mature NumPy JIT / low-level `.pyx` C extensions | Compiles `interface` & `list[Interface]` loops with CPython BigInt overflow fallback |
| **Sandboxes** | `Docker`, `E2B` (Firecracker) | Multi-tenant cloud VM isolation | `<5ms` Linux kernel `Landlock` + `Seccomp-BPF` isolation locally with compile-time `@pure` |
| **Superset** | `Mojo` | Low-level GPU/AI kernel authoring | MIT single Rust binary on CPython/PyPI with clean exit back to `.py`/`.pyi` (`sabik emit-py`) |

---

## What it does

- **Static checking for `.pys` and `.py` (`sabik check`):** Uses `ruff_python_parser` (`Python 3.14` target) to check annotations, variable reassignment, `Final[T]` immutability, definite-return paths, structural `interface` / inline object shapes, `TypedDict(total=False)` with `Required[T]`/`NotRequired[T]`, `Annotated[T, ...]`, `ClassVar[T]`, `InitVar[T]`, `@override`, `@dataclass_transform`, `Literal[...]` values, `Generic` / `TypeVar` / `TypeVarTuple` / `Unpack` / `ParamSpec` / `Concatenate` / PEP 695 `def f[T]` / `def f[**P, R]`, `@overload` (functions, methods, cross-module), `Self`, PEP 695 `type Alias = ...`, `NewType`, `Enum`/`StrEnum`/`IntEnum`, `Protocol` structural conformance, `@dataclass` constructors/inheritance, class methods, `tuple[T, ...]`, strict `Callable[[A, B], R]`, dict/list/tuple/starred unpacking, strict keyword arguments (`E006`), built-in & bundled **31-module stdlib stubs**, `.venv`/`PYTHONPATH` PEP 561 `-stubs`/`py.typed` stub resolution (with `(path, mtime)` cache), flow-sensitive `None`/`isinstance()`/`TypeGuard[T]`/`TypeIs[T]`/`assert`/compound narrowing, `match`/`case` narrowing & exhaustiveness, and `async def`/`await`/`async for`/`async with`/`AsyncGenerator` types. Supports parallel incremental directory checks (`sabik check <dir>`), `sabik watch <path>`, relative/cross-module local `.pys` stubs, human/JSON/SARIF 2.1.0 output (`--format human|json|sarif`), in-place fixes (`--fix`), and in-memory checking (`--stdin --as <path>`).
- **Selective C++20 compilation for numeric, class, top-level & dynamic workloads (`sabik run`):**
  - **Typed hot loops:** Pure functions containing numeric loops (`break`/`continue`, ternary `a if c else b`, single-eval chained comparisons, direct `for x in arr:`), contiguous typed arrays (`i64_array`, `f64_array`, `memoryview`, NumPy buffers), `bytes`/`bytearray` (`uint8_t*` zero-copy `Py_buffer`), scalar `interface` or `list[Interface]` parameters, fixed-arity scalar `tuple[...]` returns, extended `math.*` calls, nested loops, or `par_range` loops (including disjoint `out[i] = ...` and 2D `out[i * cols + j]` writes) compile to C++20 shared libraries (`g++` / `clang++` / `zig c++`) cached per function region under `~/.sabik/cache/`. Scalar, `bytes`/`bytearray`, `i64_array`/`f64_array` buffer, plain `list[int]`/`list[float]`, and scalar `interface` struct functions automatically use non-re-entrant CPython C-API `METH_FASTCALL` bindings when `Python.h` is present (falling back cleanly to `ctypes.CDLL`; disable with `SABIK_NO_CAPI=1`).
  - **Native `PyMemberDef` classes (`tp_dictoffset = 0`):** Eligible classes (including `@dataclass` with defaults and hybrid `__slots__ = ()` subclasses for uncompiled methods/dunders) compile to full C `PyTypeObject` structs with zero `__dict__`, direct `PyMemberDef` slots (`Py_T_LONGLONG`/`Py_T_DOUBLE`/`Py_T_BOOL`/`Py_T_OBJECT_EX`), GC `tp_traverse`/`tp_clear` for `PyObject*` fields, `METH_FASTCALL` methods, and direct `NativeClassPtr` field reads/writes inside external functions and loops.
  - **Top-level loop auto-outlining:** Hot top-level and `if __name__ == "__main__":` `for` loops (`range(N >= 1024)`, runtime `range(var)`, or `par_range`) automatically outline to native C++20 regions with `SourceMap`-accurate traceback line numbers.
  - **Native `str` & `dict[int|str, int|float]` ops:** `StrView`/`OwnedStr` (`startswith`, `endswith`, `find`, `count`, `in`, slice, concat, non-ASCII fallback) and `std::unordered_map` `dict` (`d[k]`, `d.get`, `in`, `len`, `.items()`, `.values()`, `KeyError` parity).
  - **Turbo `CompiledCapi` tier:** General dynamic functions over `list`/`dict`/`range` lower to CPython C-API with RAII `PyRef`, interned constants, `PyObject_Vectorcall`/`PyObject_VectorcallMethod`, loop-invariant global hoisting, borrowed exact lookups, and unboxed `int64_t` accumulators with exact BigInt/float/custom-object fallback.
  - **Dependency AOT (`sabik optimize-deps` / `--opt-deps`):** Pre-compile pure-Python third-party packages into ABI-isolated `~/.sabik/cache/pkg_aot/<py_ver>_v2_<capi|nocapi>/` with SHA-256 invalidation and load them seamlessly via `sys.meta_path` hot-patching.
- **Python-compatible math semantics in compiled loops:**
  - Uses `-ffp-contract=off` by default so floating-point arithmetic matches CPython IEEE-754 rounding (`0.1 * 10 + -1 == 0.0`).
  - Matches Python negative floor division and modulo (`-7 // 2 == -4`, `-7 % 2 == 1`) and ties-to-even `round(2.5) == 2`.
  - Checks `int64` arithmetic with `__builtin_*_overflow` and falls back to Python's arbitrary-precision `int` on overflow (including `INT64_MIN // -1` and large left shifts).
  - Translates division by zero, out-of-bounds indexing, and negative bit-shifts into standard Python `ZeroDivisionError`, `IndexError`, and `ValueError` exceptions instead of crashing.
- **Boundary validation & schema generation:** Statically verified internal `.pys` calls skip redundant runtime type wrappers; untrusted entrypoints and `parse_json[User](raw)` validate against flat AOT-specialized compile-time schema tables (`Literal` emits JSON Schema `"enum"`, and `--embedded` mode streams via Rust `serde_json` / `pys_native.json_loads`). `sabik schema` exports JSON Schema definitions for `mcp`, `openai`, and `gemini` tool/structured-output formats.
- **Static capability annotations & cross-OS sandbox:** Functions marked `@pure` or `@allow("fs_read")` are checked transitively across the call graph (`E011`), including local callable alias tracking and cross-module effects. On Linux, `sabik run --sandbox` isolates code with scrubbed env, POSIX `rlimit`, Landlock filesystem/TCP rules, Seccomp-BPF socket filtering, and an audit hook. On macOS, it applies a tightened Seatbelt (`sandbox-exec`, blocking `$HOME`, non-Python `process-exec`, and network) + `setrlimit` (`CPU`/`FSIZE`/`NOFILE`) + parent wall-clock (`124`) & RSS memory (`137`) watchdog + env scrubbing and audit hooks. On Windows, it runs inside a kernel **AppContainer** (automatic fallback if host Python lacks ACLs) + Full **Job Object** (`PROCESS_MEMORY` + `JOB_MEMORY` + `ACTIVE_PROCESS=4` + `UI_RESTRICTIONS` + `KILL_ON_JOB_CLOSE`) + timeout watchdog (`124`) + env scrubbing and audit hooks.
- **Editor, security audit & coding-agent tooling:** Includes a stdio LSP server (`sabik lsp` with rich `hover`, `documentSymbol`, `signatureHelp`, `prepareRename`/`rename`, `formatting`, `inlayHint` tier badges, cross-file `references`, `codeAction`, `definition`, `completion`), a stdio MCP server (`sabik mcp` including `sabik_check_virtual_batch`, bounded 16 MiB line reader, and strict traversal rejection), static capability auditing (`sabik audit`), incremental watching (`sabik watch`), gradual migration (`sabik migrate`), AST/signature context slicing (`sabik context <file:symbol>`), code inspection (`sabik inspect --target py|cpp`), 5-layer differential/sanitizer fuzzing + 5 `cargo-fuzz` targets + `18/18` security mutation audit (`sabik test --fuzz --poc-dir <dir>`), an idempotent scanner-aware formatter (`sabik fmt`), and a SHA-256-verified standalone bundler (`sabik build`).

---

## Benchmarks

Reproducible locally with `python3 benchmarks/bench.py` after building the release binary.
Measured on Linux `x86_64` (AVX2) against `CPython 3.14.4` (warm `.pys` cache, comparing `ctypes` fallback w/ `array.frombytes().tolist()` and CPython C-API `METH_FASTCALL` via `Python.h` 3.14.4):

| Workload | CPython 3.14.4 | `ctypes` (`SABIK_NO_CAPI=1`) | `METH_FASTCALL` | Speedup (FASTCALL) |
|---|---:|---:|---:|---:|
| `sum_sq` (checked `int64` loop, 2M) | `152.91 ms` | `0.84 ms` (`182.0x`) | `0.79 ms` | **`193.6x`** |
| `par_sum_sq` (`par_range` multi-thread, 2M) | `157.98 ms` | `1.09 ms` (`144.9x`) | `0.83 ms` | **`190.3x`** |
| `dot_f64` (`f64_array` buffer, 2M) | `194.37 ms` | `4.56 ms` (`42.6x`) | `2.97 ms` | **`65.4x`** |
| `struct_loop` (`interface Point` loop, 2M) | `508.84 ms` | `2.30 ms` (`221.2x`) | `2.21 ms` | **`230.2x`** |
| `bytes_xor` (`bytes`/`bytearray` return, 500K) | `45.70 ms` | `0.99 ms` (`46.2x`) | `0.64 ms` | **`71.4x`** |
| `tuple_stats` (2M → 3-tuple return) | `201.51 ms` | `2.54 ms` (`79.3x`) | `2.38 ms` | **`84.7x`** |
| `list_comp` (500K even sq → `list[int]`) | `47.89 ms` | `9.43 ms` (`5.1x`) | `8.65 ms` | **`5.5x`** |
| `50k x dot_f64[64]` (small-call FFI) | `276.69 ms` | `212.76 ms` (`1.3x`) | `11.21 ms` | **`24.7x`** |

Additional measured tracks (`CPython 3.14.4` vs `sabik run` with `SABIK_PYTHON_INCLUDE`):

| Track / Workload | CPython 3.14.4 | Sabik (`METH_FASTCALL` / C-API) | Speedup |
|---|---:|---:|---:|
| `Particle.step(2M)` (`PyMemberDef` class, zero `__dict__`) | `61.92 ms` | `1.44 ms` | **`43.0x`** |
| Top-level `for _ in range(1M): acc += p.x` (`NativeClassPtr`) | `53.44 ms` | `0.71 ms` | **`75.3x`** |
| Standalone `sum_x(p, 1M)` (`NativeClassPtr`) | `21.10 ms` | `0.72 ms` | **`29.3x`** |
| Top-level loop 10M (no `def`, auto-outlined) | `952.27 ms` | `10.97 ms` | **`86.8x`** |
| Native `dict[int, int]` count loop | `36.07 ms` | `3.34 ms` | **`10.8x`** |
| Native `str.count` scan | `5.39 ms` | `3.52 ms` | **`1.53x`** |
| Turbo `CompiledCapi` dynamic `dict`/`list` | `8.19 ms` | `2.07 ms` | **`4.0x`** |
| Turbo `CompiledCapi` dynamic `range` | `17.23 ms` | `1.30 ms` | **`13.3x`** |

`sabik optimize-deps packaging` + `sabik run --opt-deps` accelerates real third-party pure-Python packages (`3` functions compiled, `0` breakage).

Note: These benchmarks measure CPU-bound loops, native `PyMemberDef` classes, native `dict`/`str`, and Turbo `CompiledCapi` kernels where C++20 codegen applies. Hosts with `Python.h` (or `SABIK_PYTHON_INCLUDE`) automatically load the CPython C-API `METH_FASTCALL` module (`PyInit_*`, `24.7x` on small calls vs `1.3x` for `ctypes`); hosts without `Python.h` fall back cleanly to `ctypes.CDLL` using fast `array.frombytes(...).tolist()` boxing (`list_comp` improved from `45.98 ms` → `9.43 ms`). I/O-bound or reflection-heavy Python workloads run at normal CPython speed.

---

## Installation & Usage

Standalone PyPI wheels and GitHub Release binaries are built with `--no-default-features` (zero `libpython` dependency), so a single binary works across Python 3.12–3.15. Optionally install `g++`, `clang++`, or `zig c++` for native C++20 loop compilation (without a C++ compiler, `sabik` falls back cleanly to Python).

```bash
# Recommended: PyPI (pip / uv)
pip install sabik
# or:
uv tool install sabik

# One-liner (Linux / macOS) — downloads binary + verifies SHA-256
curl -fsSL https://raw.githubusercontent.com/xarhang/sabik/main/install.sh | sh

# One-liner (Windows PowerShell) — downloads binary + verifies SHA-256
irm https://raw.githubusercontent.com/xarhang/sabik/main/install.ps1 | iex

# Build from source via Cargo (standalone, or add --features embedded for in-process PyO3)
cargo install sabik
# or standalone without libpython:
cargo install sabik --no-default-features
```

From a local clone, `./install.sh` builds `sabik` from source and installs it into `~/.local/bin/sabik` (`cargo build --release` builds with the default `embedded` PyO3 feature).

For optional `.pys` syntax highlighting and real-time LSP diagnostics in VS Code / Cursor / Antigravity / VSCodium (`xarhang.sabik-vscode`), install directly from [Open VSX Registry](https://open-vsx.org/extension/xarhang/sabik-vscode), or install the `.vsix` (`code --install-extension sabik-vscode-0.2.0.vsix` from GitHub Releases, or build locally with `python3 scripts/package_vsix.py --out dist/`) — see [editors/vscode/README.md](./editors/vscode/README.md). A native Rust-WASM extension for **Zed** lives under [editors/zed/](./editors/zed/README.md) (`zed: install dev extension`). Using an editor extension is **optional**—CLI workflows (`sabik check --json`) and AI coding agents (`sabik mcp`) work directly without any editor extension.

### AI Agent Skill (`SKILL.md`)

Install the cross-agent Sabik skill ([skills/sabik/SKILL.md](./skills/sabik/SKILL.md)) for Antigravity, Claude Code, Cursor, Codex, or OpenCode:

```bash
npx skills add xarhang/sabik
# Or copy skills/sabik/ manually into .agents/skills/sabik/ (or ~/.gemini/antigravity/skills/sabik/)
```

Common commands:

```bash
# Type-check a file or directory (human, JSON, or SARIF 2.1.0)
sabik check examples/valid.pys --json
sabik check examples/multi_file_app --format sarif
sabik check examples/type_error.pys --json

# Audit static capabilities & migrate .py toward strict .pys
sabik audit examples/multi_file_app --json
sabik migrate examples/legacy.py --json

# Run .pys (including multi-file local .pys imports with C++20 acceleration) or standard .py files
sabik run examples/valid.pys
sabik run examples/multi_file_app/main.pys
sabik run examples/ai_order_pipeline/main.pys
sabik run examples/hot_loop.pys
sabik run examples/legacy.py

# Run in-process with embedded CPython (PyO3, requires `--features embedded`)
sabik run --embedded examples/valid.pys

# Run inside the Linux child-process sandbox
sabik run --sandbox examples/valid.pys

# AOT-compile pure-Python 3rd-party dependencies and run with --opt-deps
sabik optimize-deps packaging --json
sabik run --opt-deps app.py

# Inspect execution tiers, effects, and generated code
sabik explain examples/hot_loop.pys
sabik inspect examples/hot_loop.pys --target cpp

# Export plain .py and .pyi files (single file or directory)
sabik emit-py examples/valid.pys --out-dir dist/
sabik emit-py examples/multi_file_app --out-dir dist/

# Build a self-contained executable (embeds compiled .so regions)
sabik build examples/valid.pys -o ./valid_app

# Coding-agent utilities
sabik docs --llm
sabik context examples/valid.pys:format_user
sabik schema examples/valid.pys --target openai
sabik test examples/valid.pys --fuzz
```

---

## Current Limitations (`v0.2.0`)

- **Sandbox platform support:** Unprivileged syscall filtering (`Seccomp-BPF` + `Landlock`) is Linux-only (`x86_64` and `aarch64`). macOS applies tightened Seatbelt (`sandbox-exec`, blocks `$HOME` & non-Python exec) + `setrlimit` + RSS/timeout watchdog; Windows applies kernel AppContainer (with fallback if Python lacks ACLs) + Full Job Object (`PROCESS_MEMORY`/`JOB_MEMORY`/`ACTIVE_PROCESS=4`/`UI_RESTRICTIONS`/`KILL_ON_JOB_CLOSE`) + timeout watchdog.
- **Package management:** `sabik add` delegates to `uv` or `python3 -m pip` inside `.venv` rather than implementing a separate dependency resolver.
- **Dynamic Python constructs:** Reflection-heavy code (`eval()`, dynamic `__dict__` mutation, `setattr`/`getattr`), `async` generators, and custom dunder overrides (`__radd__`, `__float__`, `__getattr__`, etc.) stay on CPython (`1x` speed) while keeping full compatibility. Classes without `Python.h` headers fall back cleanly to Python objects.

---

## Documentation

- **Website & Searchable Docs:** https://xarhang.github.io/sabik/
- [docs/language-guide.md](./docs/language-guide.md) — `.pys` syntax, capabilities, and native loop guide.
- [docs/cli-reference.md](./docs/cli-reference.md) — CLI commands and flags.
- [docs/error-codes.md](./docs/error-codes.md) — `E001`–`E012` diagnostic reference.
- [SECURITY.md](./SECURITY.md) — Vulnerability reporting and `--sandbox` threat model.
- [CONTRIBUTING.md](./CONTRIBUTING.md) — Local development setup, guidelines, and PR checklist.
- [CHANGELOG.md](./CHANGELOG.md) — Version history.
- [PLAN.md](./PLAN.md) — Architecture, design trade-offs, and roadmap.
- [PROJECT_INDEX.md](./PROJECT_INDEX.md) — File/symbol registry and verification log.
- [llms.txt](./llms.txt) — Compact CLI and `.pys` syntax reference (`sabik docs --llm`).
- [llms-full.txt](./llms-full.txt) — Complete single-file reference for AI coding agents (`sabik docs --llm-full`).
- [skills/sabik/SKILL.md](./skills/sabik/SKILL.md) — Portable Agent Skill for Antigravity, Claude Code, Cursor, Codex, and OpenCode.
- [LICENSE](./LICENSE) — MIT License.
