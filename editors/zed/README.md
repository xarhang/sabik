# Sabik Extension for Zed

Rust-based Zed extension (`zed_extension_api` / WASM) providing `.pys` syntax highlighting (Tree-sitter Python grammar + Sabik prelude/capability highlights) and automatic **`sabik lsp`** integration.

The extension first uses any `sabik` executable found on `PATH` (from `pip install sabik`, `uv tool install sabik`, `cargo install sabik`, or `install.sh`). If not found, it automatically downloads the matching standalone binary from [GitHub Releases](https://github.com/xarhang/sabik/releases).

## Local Dev Install

1. Open Zed.
2. Run **`zed: install dev extension`** from the command palette.
3. Select this `editors/zed/` directory.

## Publishing to the Zed Extensions Store

Zed extensions are published via a PR to [`zed-industries/extensions`](https://github.com/zed-industries/extensions) pointing to a dedicated repository (e.g. `xarhang/zed-sabik`) containing this directory's contents.
