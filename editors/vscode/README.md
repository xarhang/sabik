# Sabik VS Code / Cursor Extension

Provides `.pys` syntax highlighting (`interface`, `i64_array`, `f64_array`, `par_range`, `parse_json`, `schema_of`, `@pure`, `@allow`, `@fast_math`, plus full Python 3.14 syntax), indentation rules, and a zero-dependency LSP client wired to `sabik lsp` for live type/capability diagnostics and execution-tier hover info.

## Install from `.vsix`

1. Install `sabik` (e.g. via `pip install sabik`, `./install.sh`, or `cargo install sabik` so `sabik` is on your `PATH`).
2. Download `sabik-vscode-0.2.0.vsix` from [GitHub Releases](https://github.com/xarhang/sabik/releases) (or package it locally with zero dependencies via Python stdlib: `python3 scripts/package_vsix.py --out dist/`).
3. Install the archive into VS Code / Cursor:
   ```bash
   code --install-extension sabik-vscode-0.2.0.vsix
   ```
4. Reload the editor window (`Developer: Reload Window`).

## Local Dev Symlink

```bash
ln -s "$(pwd)/editors/vscode" ~/.vscode/extensions/sabik-vscode-0.2.0
```

If `sabik` is not on your `PATH`, set `"sabik.lsp.path": "/path/to/sabik"` in your editor `settings.json`.

## Publishing (Open VSX & VS Code Marketplace)

Publisher ID is **`xarhang`** (`xarhang.sabik-vscode`). Setting GitHub Actions secrets `OVSX_PAT` (Open VSX) and/or `VSCE_PAT` (VS Code Marketplace) enables automatic publishing inside `.github/workflows/release.yml` on every `v*` tag.
