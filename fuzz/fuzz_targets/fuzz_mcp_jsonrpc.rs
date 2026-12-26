#![no_main]

use libfuzzer_sys::fuzz_target;
use sabik::ai::mcp_server::handle_mcp_request;
use serde_json::{json, Value};

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }

    if let Ok(raw) = serde_json::from_slice::<Value>(data) {
        if let Some(resp) = handle_mcp_request(&raw) {
            assert_eq!(resp["jsonrpc"], "2.0", "invalid jsonrpc envelope");
        }
    }

    if let Ok(s) = std::str::from_utf8(data) {
        for req in [
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "sabik_check_virtual",
                    "arguments": {
                        "filename": "fuzz.pys",
                        "code": s
                    }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "sabik_check_virtual_batch",
                    "arguments": {
                        "files": [{ "filename": "a.pys", "code": s }]
                    }
                }
            }),
        ] {
            if let Some(resp) = handle_mcp_request(&req) {
                assert_eq!(resp["jsonrpc"], "2.0", "invalid jsonrpc envelope");
            }
        }
    }
});
