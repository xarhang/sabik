# Sabik

[![Open VSX](https://img.shields.io/open-vsx/v/xarhang/sabik-vscode.svg)](https://open-vsx.org/extension/xarhang/sabik-vscode)
[![PyPI](https://img.shields.io/pypi/v/sabik.svg)](https://pypi.org/project/sabik/)
[![Crates.io](https://img.shields.io/crates/v/sabik.svg)](https://crates.io/crates/sabik)
[![Docs](https://img.shields.io/badge/Docs-GitHub%20Pages-0284c7.svg)](https://xarhang.github.io/sabik/)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](https://github.com/xarhang/sabik/blob/main/LICENSE)

Strict-typed Python superset (`.pys` / `.py`), transitive `@pure`/`@allow` capability checker, selective C++20 / C-API compiler, and cross-OS sandbox — powered by the built-in **`sabik lsp`** language server.

![Sabik Editor Demo](https://raw.githubusercontent.com/xarhang/sabik/main/editors/vscode/media/demo.gif)

---

## Quickstart (2 Steps)

1. **Install the `sabik` CLI** (standalone binary, Python 3.12+ for execution, no Rust required):
   ```bash
   pip install sabik          # or: uv tool install sabik
   ```
   *(Also available via [crates.io](https://crates.io/crates/sabik) or one-liner `install.sh` / `install.ps1`.)*
2. **Install this extension** from the [Open VSX Registry](https://open-vsx.org/extension/xarhang/sabik-vscode) (Cursor, Antigravity, VSCodium, Windsurf) or from a `.vsix` on [GitHub Releases](https://github.com/xarhang/sabik/releases):
   ```bash
   code --install-extension sabik-vscode-0.2.2.vsix
   ```

Zero runtime dependencies — no `npm install` required.

---

## 12-Capability Pro LSP Features (`sabik lsp`)

| Feature | What You Get |
| --- | --- |
| **Live Diagnostics** | Real-time `E001`–`E012` type, arity, capability (`@pure`/`@allow`), and `par_range` race checks |
| **Quick Fix (`codeAction`)** | Deterministic byte-exact `FixPatch` edits (e.g. `E003` missing annotation fixes) |
| **Rich Hover** | Inferred types, execution tier (`native-simd-nogil`, `CompiledCapi`, `python-fallback`), and transitive effects |
| **Inlay Hints** | Inline tier & `@pure` / effect badges right beside function definitions |
| **Autocomplete** | Context-aware completion across `.`, `[`, quotes, `interface` fields, and 31 stdlib stubs |
| **Go to Definition** | Local and cross-module jump to definitions |
| **Find References** | Cross-file symbol reference lookup |
| **Document & Workspace Symbols** | Outline tree (`documentSymbol`) and fast project-wide symbol search (`workspace/symbol`) |
| **Signature Help** | Parameter hints triggered on `(` and `,` |
| **Rename Symbol** | UTF-16-safe `prepareRename` / `rename` |
| **Document Formatting** | Scanner-aware idempotent 4-space formatter (`sabik fmt`) |
| **Syntax Highlighting** | TextMate grammar for `.pys` (`interface`, `i64_array`, `f64_array`, `par_range`, `parse_json`, `schema_of`, `@pure`, `@allow`, `@fast_math`) + Python 3.14 syntax |

---

## Example (`.pys`)

```python
interface Order:
    id: int
    total: float
    note: str | None = None

@pure
@fast_math
def par_dot(a: f64_array, b: f64_array) -> float:
    total = 0.0
    for i in par_range(len(a)):
        total += a[i] * b[i]
    return total

order: Order = parse_json[Order]('{"id": 42, "total": 19.5}')
```

- **Zero lock-in:** Export any `.pys` module back to plain `.py` + `.pyi` anytime with `sabik emit-py`.
- **Measured speedups (Linux `x86_64`, CPython 3.14.4 + `Python.h`):** `4x–230x` on CPU-bound numeric/buffer/`interface` loops, `PyMemberDef` classes (`43.0x` method, `75.3x` top-level field read), auto-outlined top-level loops (`86.8x`), native `dict[int, int]` (`10.8x`), and Turbo `CompiledCapi` (`4.0x–13.3x`). I/O-bound, reflection-heavy, and GPU workloads stay on CPython (`1x`).

---

## Configuration

```json
{
  "sabik.lsp.enable": true,
  "sabik.lsp.path": "sabik"
}
```

If `sabik` is installed inside a virtual environment or custom location not on `PATH`, point `sabik.lsp.path` to the full executable path.

---

## Other Editors & Resources

- **Zed Editor (Rust-WASM):** See [`editors/zed/`](https://github.com/xarhang/sabik/tree/main/editors/zed) (`zed: install dev extension`).
- **Documentation:** [xarhang.github.io/sabik](https://xarhang.github.io/sabik/) · **Source & Issues:** [github.com/xarhang/sabik](https://github.com/xarhang/sabik) · **Changelog:** [CHANGELOG.md](https://github.com/xarhang/sabik/blob/main/editors/vscode/CHANGELOG.md)
- **Local Dev Symlink:** `ln -s "$(pwd)/editors/vscode" ~/.vscode/extensions/sabik-vscode-0.2.2`

## Publishing (Open VSX & VS Code Marketplace)

Publisher ID is **`xarhang`** (`xarhang.sabik-vscode`). `.github/workflows/release.yml` supports Open VSX **Trusted Publishing (OIDC)** (`id-token: write`, `--trusted-publishing`) as well as optional `OVSX_PAT` and `VSCE_PAT` secrets.
