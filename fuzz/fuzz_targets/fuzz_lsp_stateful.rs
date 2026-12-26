#![no_main]

use libfuzzer_sys::fuzz_target;
use sabik::lsp::server::{handle_lsp_message, percent_decode_uri, uri_to_path, LspState};
use serde_json::{json, Value};

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };

    let _ = percent_decode_uri(s);
    let _ = uri_to_path(s);

    let line = data.first().copied().unwrap_or(0) as usize % 32;
    let ch = data.get(1).copied().unwrap_or(0) as usize % 64;
    let uri = "file:///tmp/sabik_fuzz_ສະບາຍດີ.pys";

    let mut state = LspState::default();
    let _ = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }),
        &mut state,
    );
    let _ = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "pys",
                    "version": 1,
                    "text": s
                }
            }
        }),
        &mut state,
    );

    for (id, method) in [
        (2, "textDocument/hover"),
        (3, "textDocument/definition"),
        (4, "textDocument/completion"),
        (5, "textDocument/codeAction"),
        (6, "textDocument/documentSymbol"),
        (7, "textDocument/signatureHelp"),
        (8, "textDocument/prepareRename"),
        (9, "textDocument/rename"),
    ] {
        let _ = handle_lsp_message(
            &json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": method,
                "params": {
                    "textDocument": { "uri": uri },
                    "position": { "line": line, "character": ch },
                    "newName": "renamed",
                    "range": {
                        "start": { "line": 0, "character": 0 },
                        "end": { "line": line, "character": ch }
                    },
                    "context": { "diagnostics": [] }
                }
            }),
            &mut state,
        );
    }

    if let Ok(raw_msg) = serde_json::from_str::<Value>(s) {
        let _ = handle_lsp_message(&raw_msg, &mut state);
    }
});
