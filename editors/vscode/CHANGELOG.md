# Changelog

All notable changes to the **Sabik** VS Code / Open VSX extension (`xarhang.sabik-vscode`) are documented here.

## [0.2.2] - 2026-12-30

- Simplified extension `displayName` to **`Sabik`** (supporting both `.pys` and `.py` files).
- Added animated IDE demo GIF (`media/demo.gif`), dark `galleryBanner`, search `keywords`, `CHANGELOG.md`, and upgraded README documentation.

## [0.2.1] - 2026-12-30

- Added crisp `256×256` PNG extension icon matching the Sabik brand mark and embedded `<Icon>` / `Icons.Default` metadata in `.vsix`.

## [0.2.0] - 2026-12-30

- Switched publisher namespace to **`xarhang`** (`xarhang.sabik-vscode`), added `LICENSE` asset, and added GitHub Actions support for Open VSX **Trusted Publishing (OIDC)** and optional `VSCE_PAT`.
- Synced with Sabik CLI **`v0.2.0`** (Tracks 1–5: `PyMemberDef` native classes, top-level loop auto-outlining, native `str`/`dict`, Turbo `CompiledCapi`, and `sabik optimize-deps` / `--opt-deps`).

## [0.1.3] - 2026-12-19

- Added zero-dependency `.vsix` packager (`scripts/package_vsix.py`), 12-capability Pro LSP client (`formatting`, `inlayHint`, cross-file `references`, `workspace/symbol`), and live diagnostics/Quick Fix support.
