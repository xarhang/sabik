# Sabik Coverage-Guided Fuzzing (`cargo-fuzz` / `libFuzzer`)

This directory is a standalone Cargo workspace (`default-features = false`, no `PyO3`/`libpython` dependency) excluded from `Cargo.toml` packaging so it never affects stable `cargo test`, `cargo publish`, or `maturin`.

## Targets
- `fuzz_frontend_fmt` — `preprocess_pys` (line-count invariant), `SourceMap`, `compile_source` (`.pys` strict + `.py` compat), `apply_fix_patches`, and `format_pys_source` idempotency.
- `fuzz_codegen_cpp` — `compile_source` → `generate_cpp_regions` C++20 lowering.
- `fuzz_lsp_stateful` — `percent_decode_uri`, `uri_to_path`, and stateful `handle_lsp_message` sessions.
- `fuzz_mcp_jsonrpc` — `handle_mcp_request` JSON-RPC 2.0 envelope safety across raw and virtual-file payloads.

## Local Usage (requires Rust nightly + `cargo-fuzz`)
```bash
cargo install cargo-fuzz
cargo +nightly fuzz run fuzz_frontend_fmt -- -dict=fuzz/sabik.dict -max_total_time=120 -rss_limit_mb=2048 -timeout=15 -max_len=8192

# Replay a crash artifact
cargo +nightly fuzz run fuzz_frontend_fmt fuzz/artifacts/fuzz_frontend_fmt/<crash>

# Minimize a crash artifact into a tiny PoC
cargo +nightly fuzz tmin fuzz_frontend_fmt fuzz/artifacts/fuzz_frontend_fmt/<crash> -- -timeout=15 -rss_limit_mb=2048
```

## GitHub Actions
`.github/workflows/fuzz.yml` runs automatically once per night at `18:37 UTC` (`01:37 AM` Laos — 15 hours separated from `xarhang/bareJS` at `03:23 UTC`), capped at `max-parallel: 2` on `ubuntu-latest` only (never touches macOS runners), with cached & `-merge=1` compacted corpora. Any crash is replayed 2× to rule out flakiness, minimized via `cargo fuzz tmin`, uploaded as a PoC artifact, and reported in a `[Fuzz-Hunter]` GitHub Issue.
