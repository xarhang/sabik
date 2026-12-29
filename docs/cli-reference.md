# Sabik (`sabik`) CLI Reference

## `sabik check`
Statically type-check a `.pys` or `.py` file or directory (uses parallel threads and `IncrementalCache` when checking directories without `--fix`).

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
sabik run <file> [--strict] [--embedded] [--sandbox [SANDBOX FLAGS]] [-- <script args>]
```

- `--embedded` — run in-process via embedded CPython (`PyO3`), enabling the `sys.meta_path` multi-file `.pys` import hook and `pys_native` Rust stdlib shims.
- `--sandbox` — execute in an isolated child process (Linux: Landlock + Seccomp-BPF + `env_clear` + `rlimit` + audit hook; macOS: tightened Seatbelt `sandbox-exec` + `setrlimit` + RSS/timeout watchdog `124`/`137` + `env_clear` + audit hook; Windows: kernel AppContainer [w/ fallback] + Full Job Object [`PROCESS_MEMORY`/`JOB_MEMORY`/`ACTIVE_PROCESS`/`UI_RESTRICTIONS`/`KILL_ON_JOB_CLOSE`] + timeout watchdog `124` + `env_clear` + audit hook).
  - `--allow-read <path>` (repeatable)
  - `--allow-write <path>` (repeatable)
  - `--allow-net` (permit network sockets; blocked by Seccomp-BPF / audit hook when omitted)
  - `--allow-env <VAR>` (repeatable)
  - `--max-time-ms <ms>` (default `5000`)
  - `--max-mem-mb <mb>` (default `512`)

Environment variables:
- `SABIK_NO_CXX=1` — disable C++20 compilation and force Tier-3 Python fallback.
- `SABIK_NO_CAPI=1` — disable optional CPython C-API `METH_FASTCALL` bindings and always use `ctypes.CDLL`.

---

## `sabik test`
Discover and run `test_*.pys` and `test_*.py` suites, or run the deterministic type-directed fuzzer.

```bash
sabik test [target] [--json] [--fuzz] [--poc-dir <dir>]
```

- `--fuzz` — generate edge-case inputs (`0`, `-1`, `INT64_MAX`, `NaN`, empty strings, Unicode, and `Literal`/`NewType`/`VarTuple` boundaries) for pure typed functions and run differential C++20-vs-CPython parity checks. Every candidate failure is replayed twice in isolated subprocesses to filter flaky/false-positive reports.
- `--poc-dir <dir>` — write standalone runnable PoC bundles (`repro.py`, `verify.sh`, `report.json`) for each verified `--fuzz` failure.

---

## `sabik watch`
Watch a `.pys` / `.py` file or directory and re-check incrementally on save via `IncrementalCache`.

```bash
sabik watch [target] [--strict] [--interval-ms <ms>] [--once]
```

---

## `sabik explain` & `sabik inspect`
Inspect compilation decisions and generated code.

```bash
sabik explain <file> [--json]
sabik inspect <file> --target py|cpp
```

---

## `sabik emit-py`
Export plain `.py` and `.pyi` files with zero Sabik runtime dependency.

```bash
sabik emit-py <file> [--out-dir <dir>]
```

---

## `sabik build`
Bundle a `.pys` or `.py` script (and any compiled native `.so` regions) into a self-contained executable.

```bash
sabik build <file> [-o <output>] [--target-cpu portable|native]
```

---

## `sabik context`, `sabik schema`, `sabik mcp`, `sabik docs`
Tooling for editors and coding agents.

```bash
sabik context <file>[:<symbol>] [--json]
sabik schema <file> --target mcp|openai|gemini
sabik mcp
sabik docs [--llm]
```

---

## `sabik audit` & `sabik migrate`
Audit static capabilities across a codebase and gradually annotate `.py` files toward strict `.pys`.

```bash
sabik audit <file|dir> [--json]
sabik migrate <file|dir> [--write] [--json]
```

- `sabik audit` — report transitive capability effects (`fs_read`, `fs_write`, `net`, `env`, `subprocess`, `ffi_ctypes`, `dynamic_exec`) per file/function.
- `sabik migrate` — suggest or apply (`--write`) deterministic `FixPatch` annotations to move legacy `.py` files toward strict `.pys`.

---

## `sabik lsp`, `sabik fmt`, `sabik add`, `sabik init`
Project workflow utilities.

```bash
sabik lsp                         # Start incremental stdio Language Server
sabik fmt <file> [--check]        # Format .pys / .py source (scanner-aware, idempotent)
sabik add <pkg1> [pkg2...]        # Install packages into .venv via uv or pip
sabik init [dir] [--force]        # Scaffold sabik.toml, .vscode/settings.json, .mcp.json, AGENTS.md
```
