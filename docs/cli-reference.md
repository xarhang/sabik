# Sabik (`sabik`) CLI, Config & Environment Reference

## `sabik check`
Statically type-check a `.pys` or `.py` file or directory (parallel threads + `IncrementalCache` for directories without `--fix`).

```bash
sabik check <file|dir> [--json] [--format human|json|sarif] [--fix] [--strict]
sabik check --stdin --as <virtual_path.pys> [--json] [--format human|json|sarif] [--strict]
```

- `--json` — emit structured JSON diagnostics (`status`, `file`, `diagnostics[]` with `line`, `column`, `code`, `message`, `suggested_fix`, `fix_patch`).
- `--format <human|json|sarif>` — select output format, including SARIF 2.1.0 for code-scanning CI pipelines.
- `--fix` — apply deterministic `FixPatch` edits in-place.
- `--stdin --as <path>` — check source from stdin without writing a temporary file.
- `--strict` — enforce strict `.pys` rules on a `.py` file even without `# sabik: strict`.

---

## `sabik run`
Compile and execute a `.pys` or `.py` file.

```bash
sabik run <file> [--strict] [--embedded] [--opt-deps] [--sandbox [SANDBOX FLAGS]] [-- <script args>]
```

- `--embedded` — run in-process via embedded CPython (`PyO3`), enabling the `sys.meta_path` multi-file `.pys` import hook and `pys_native` Rust stdlib shims.
- `--opt-deps` — attach AOT-compiled third-party package regions from `~/.sabik/cache/pkg_aot/<py_ver>_v2_<capi|nocapi>/` via a `sys.meta_path` hot-patching hook.
- `--sandbox` — execute in an isolated child process:
  - **Linux (`x86_64` / `aarch64`):** Landlock LSM + Seccomp-BPF (12 denied syscalls incl. `memfd_create`/`execveat`/`unshare`/`mount`/`bpf`, plus `socket`/`socketpair` when `--allow-net` is omitted) + `setrlimit` + `env_clear` + closure-isolated audit hook.
  - **macOS:** Tightened Seatbelt (`sandbox-exec`, blocks `$HOME`, non-Python `process-exec`, network) + `setrlimit` + parent wall-clock (`124`) & RSS (`137`) watchdog + `env_clear` + closure-isolated audit hook.
  - **Windows:** Kernel AppContainer (w/ fallback if host Python lacks ACLs) + Full Job Object (`PROCESS_MEMORY`/`JOB_MEMORY`/`ACTIVE_PROCESS=4`/`UI_RESTRICTIONS`/`KILL_ON_JOB_CLOSE`) + timeout watchdog (`124`) + `env_clear` + closure-isolated audit hook.
  - Flags: `--allow-read <path>` (repeatable), `--allow-write <path>` (repeatable), `--allow-net`, `--allow-env <VAR>` (repeatable), `--max-time-ms <ms>` (default `5000`), `--max-mem-mb <mb>` (default `512`).

---

## `sabik test`
Discover and run `test_*.pys` and `test_*.py` suites, or run the deterministic differential fuzzer with 2× isolated replay verification.

```bash
sabik test [target] [--json] [--fuzz] [--poc-dir <dir>]
```

- `--fuzz` — generate edge-case inputs (`0`, `-1`, `INT64_MAX`, `NaN`, empty strings, Unicode, `Literal`/`NewType`/`VarTuple` boundaries) for pure typed functions and run differential C++20-vs-CPython parity checks. Candidate failures are replayed twice in isolated subprocesses to filter flaky reports.
- `--poc-dir <dir>` — emit standalone runnable PoC bundles (`repro.py`, `verify.sh`, `report.json`) for each verified `--fuzz` failure.

---

## `sabik watch`
Watch a `.pys` / `.py` file or directory and re-check incrementally on save via `IncrementalCache`.

```bash
sabik watch [target] [--strict] [--interval-ms <ms>] [--once]
```

---

## `sabik explain` & `sabik inspect`
Inspect compilation decisions and generated Python or C++20 code.

```bash
sabik explain <file> [--json]
sabik inspect <file> --target py|cpp
```

---

## `sabik emit-py` & `sabik build`
Export plain Python or bundle a self-contained executable.

```bash
sabik emit-py <file|dir> [--out-dir <dir>]
sabik build <file> [-o <output>] [--target-cpu portable|native]
```

`sabik build` embeds compiled native libraries inside the output artifact, extracts into a `mode=0o700` runtime directory (verifying POSIX ownership on temp fallback), and checks the SHA-256 prefix of cached extracted `.so` files before reuse.

---

## `sabik audit` & `sabik migrate`
Audit static capabilities across a codebase and gradually annotate `.py` files toward strict `.pys`.

```bash
sabik audit <file|dir> [--json]
sabik migrate <file|dir> [--write] [--json]
```

---

## `sabik context`, `sabik schema`, `sabik mcp`, `sabik docs`
Tooling for editors and coding agents.

```bash
sabik context <file>[:<symbol>] [--json]
sabik schema <file> --target mcp|openai|gemini
sabik mcp                         # 6 tools, 16 MiB line limit, CWE-22 path guard
sabik docs [--llm | --llm-full]
```

---

## `sabik optimize-deps`
AOT-compile pure-Python third-party packages into ABI- and header-isolated cache directories (`~/.sabik/cache/pkg_aot/<py_ver>_v2_<capi|nocapi>/`) with SHA-256 source invalidation, ready for `sabik run --opt-deps`.

```bash
sabik optimize-deps <pkg1> [pkg2...] [--json]
```

Uses `target_cpu` from `sabik.toml` (`native` or `portable`).

---

## `sabik lsp`, `sabik fmt`, `sabik add`, `sabik init`
Project workflow utilities.

```bash
sabik lsp                         # 12-capability incremental stdio Language Server
sabik fmt <file> [--check]        # Scanner-aware idempotent 4-space formatter
sabik add <pkg1> [pkg2...]        # Install into .venv via uv/pip (rejects flags, uses `--`)
sabik init [dir] [--force]        # Scaffold sabik.toml, .vscode/settings.json, .mcp.json, AGENTS.md
```

---

## `sabik.toml` Configuration Schema
Sabik searches upward for `sabik.toml` (falling back to legacy `pys.toml`):

```toml
name = "sabik-project"
python_version = "3.14"
strict_pys = true
strict_py = false
target_cpu = "native"   # "native" or "portable"
fast_math = false
extra_paths = []
```

---

## Environment Variables

| Variable | Values | Effect |
| --- | --- | --- |
| `SABIK_NO_CXX` / `PYS_NO_CXX` | `1` | Disable C++20 compilation and force Tier-3 Python fallback |
| `SABIK_NO_CAPI` | `1` | Disable optional CPython C-API `METH_FASTCALL` bindings and always use `ctypes.CDLL` |
| `SABIK_PYTHON_INCLUDE` | path list | Override `Python.h` include dirs (`:` on POSIX, `;` on Windows; e.g. `<inc>/python3.14:<inc>`) |
| `SABIK_CXX` / `PYS_CXX` | path | Override auto-detected C++20 compiler (`g++`/`clang++`/`zig c++`) |
| `SABIK_CACHE_DIR` / `PYS_CACHE_DIR` | path | Override `~/.sabik/cache` location |
| `PYO3_PYTHON` | path | Python interpreter for `Python.h` lookup & `--features embedded` builds |
| `VIRTUAL_ENV` | path | Highest-precedence interpreter & PEP 561 `site-packages` root |
| `PYTHONPATH` | path list | Extra PEP 561 stub search paths |
| `SABIK_FUZZ_SCALE` | integer | Scale factor for `tests/phase7_five_layer_fuzz.rs` |
| `SABIK_FUZZ_SEED` | u64 | Deterministic seed override for 5-layer fuzzing |
| `SABIK_FUZZ_POC_DIR` | path | Output directory for 5-layer minimized PoC bundles |
