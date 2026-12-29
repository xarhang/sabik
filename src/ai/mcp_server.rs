use crate::ai::context_slicer::slice_symbol_context;
use crate::ai::schema_gen::{synthesize_module_schemas, SchemaTarget};
use crate::diagnostics::CheckReport;
use crate::frontend::compile_source;
use crate::ir::explain::build_explain_report;
use crate::runtime::sandbox::{execute_in_sandbox, SandboxPolicy};
use serde_json::{json, Value};
use std::io::{self, BufRead, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;
static MCP_SBX_NONCE: AtomicU64 = AtomicU64::new(0);

/// Validate a virtual relative path strictly from `Component::Normal` segments,
/// rejecting NUL bytes, leading slashes, drive prefixes, and `..` traversal.
fn sanitize_virtual_rel_path(rel: &str) -> Option<PathBuf> {
    if rel.is_empty() || rel.contains('\0') || rel.starts_with('/') || rel.starts_with('\\') {
        return None;
    }
    let mut out = PathBuf::new();
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(seg) => {
                let s = seg.to_str()?;
                if s.is_empty() || s.contains('\\') || s.contains("..") && s == ".." {
                    return None;
                }
                out.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if out.as_os_str().is_empty() {
        return None;
    }
    Some(out)
}

/// Read a single newline-delimited MCP JSON-RPC line bounded to `max_bytes`.
/// Returns:
/// - `Ok(None)` on EOF before any byte is read,
/// - `Ok(Some(Ok(line)))` for a line within `max_bytes`,
/// - `Ok(Some(Err(skipped)))` after draining the rest of an oversized line to `\n`/EOF.
pub fn read_bounded_mcp_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> io::Result<Option<Result<String, usize>>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut oversized = false;
    let mut total_len = 0usize;
    loop {
        let avail = reader.fill_buf()?;
        if avail.is_empty() {
            if total_len == 0 {
                return Ok(None);
            }
            break;
        }
        if let Some(nl_idx) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=nl_idx];
            total_len += chunk.len();
            if !oversized && buf.len() + chunk.len() <= max_bytes {
                buf.extend_from_slice(chunk);
            } else {
                oversized = true;
                buf.clear();
            }
            let take = nl_idx + 1;
            reader.consume(take);
            break;
        } else {
            let take = avail.len();
            total_len += take;
            if !oversized && buf.len() + take <= max_bytes {
                buf.extend_from_slice(avail);
            } else {
                oversized = true;
                buf.clear();
            }
            reader.consume(take);
        }
    }
    if oversized {
        Ok(Some(Err(total_len)))
    } else {
        let s = String::from_utf8(buf)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        Ok(Some(Ok(s)))
    }
}

/// Process a single JSON-RPC 2.0 MCP request and return an optional JSON-RPC response.
/// Exposed as a pure function for deterministic integration testing AND called by the stdio loop.
pub fn handle_mcp_request(req: &Value) -> Option<Value> {
    let id = req.get("id").cloned();
    let method = req.get("method").and_then(|m| m.as_str()).unwrap_or("");

    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": "2024-11-05",
                "serverInfo": {
                    "name": "sabik-mcp",
                    "version": env!("CARGO_PKG_VERSION")
                },
                "capabilities": {
                    "tools": {}
                }
            }
        })),
        "notifications/initialized" => None,
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {
                        "name": "sabik_check_virtual",
                        "description": "Validate candidate .pys or .py code in RAM (<5ms, zero disk writes) returning unified [Type + Security Effects + Execution Tier] diagnostics.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string"},
                                "source": {"type": "string"},
                                "strict": {"type": "boolean"}
                            },
                            "required": ["path", "source"]
                        }
                    },
                    {
                        "name": "sabik_check_virtual_batch",
                        "description": "Validate multiple candidate .pys/.py files together with cross-file resolution, returning diagnostics, effects, execution tiers, and perf upgrade hints.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "files": {
                                    "type": "array",
                                    "items": {
                                        "type": "object",
                                        "properties": {
                                            "path": {"type": "string"},
                                            "source": {"type": "string"}
                                        },
                                        "required": ["path", "source"]
                                    }
                                },
                                "strict": {"type": "boolean"}
                            },
                            "required": ["files"]
                        }
                    },
                    {
                        "name": "sabik_context",
                        "description": "Return token-efficient AST symbol slice + dependency signatures + caller blast radius (works on .py and .pys).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "file": {"type": "string"},
                                "symbol": {"type": "string"}
                            },
                            "required": ["file"]
                        }
                    },
                    {
                        "name": "sabik_explain",
                        "description": "Explain native C++20 execution tiers, boxed-list marshaling costs, static effects, and fallback lines.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "file": {"type": "string"}
                            },
                            "required": ["file"]
                        }
                    },
                    {
                        "name": "sabik_schema",
                        "description": "Synthesize strict JSON Schemas for interfaces and functions targeting mcp, openai, or gemini.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "file": {"type": "string"},
                                "target": {"type": "string"}
                            },
                            "required": ["file"]
                        }
                    },
                    {
                        "name": "sabik_sandbox_run",
                        "description": "Execute untrusted .pys/.py code inside an isolated child Linux Landlock + Seccomp-BPF + env_clear sandbox (never restricts the MCP server).",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "path": {"type": "string"},
                                "source": {"type": "string"},
                                "allow_net": {"type": "boolean"}
                            },
                            "required": ["path", "source"]
                        }
                    }
                ]
            }
        })),
        "tools/call" => {
            let params = req.get("params").cloned().unwrap_or_else(|| json!({}));
            let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let payload = dispatch_mcp_tool(tool_name, &args);
            Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": serde_json::to_string_pretty(&payload).unwrap_or_default()
                        }
                    ]
                }
            }))
        }
        _ => id.map(|req_id| {
            json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {}", method)
                }
            })
        }),
    }
}

fn dispatch_mcp_tool(tool: &str, args: &Value) -> Value {
    match tool {
        // Moat #4: Unified <5ms RAM [Type + Security Effect + Performance Tier] check!
        "sabik_check_virtual" => {
            let path = PathBuf::from(args["path"].as_str().unwrap_or("virtual.pys"));
            let source = args["source"].as_str().unwrap_or("");
            let strict = args["strict"].as_bool().unwrap_or(false);
            let compiled = compile_source(&path, source, strict);
            let check = CheckReport::new(path.display().to_string(), compiled.diagnostics);
            let explain = match (&compiled.hir, &compiled.effects, &compiled.analysis) {
                (Some(h), Some(e), Some(a)) => Some(build_explain_report(h, e, a)),
                _ => None,
            };
            json!({
                "check": check,
                "explain": explain
            })
        }
        "sabik_check_virtual_batch" => {
            let strict = args["strict"].as_bool().unwrap_or(false);
            let Some(files) = args["files"].as_array() else {
                return json!({"error": "Missing 'files' array"});
            };
            let stage_dir = std::env::temp_dir().join(format!(
                "sabik_mcp_batch_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos())
                    .unwrap_or(0)
            ));
            if let Err(e) = std::fs::create_dir_all(&stage_dir) {
                return json!({"error": e.to_string()});
            }
            let mut staged = Vec::new();
            for item in files {
                let rel = item["path"].as_str().unwrap_or("virtual.pys");
                let Some(rel_clean) = sanitize_virtual_rel_path(rel) else {
                    let _ = std::fs::remove_dir_all(&stage_dir);
                    return json!({"error": format!("Invalid virtual path (path traversal rejected): {rel}")});
                };
                let src = item["source"].as_str().unwrap_or("");
                let dst = stage_dir.join(&rel_clean);
                if let Some(parent) = dst.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                if std::fs::write(&dst, src).is_ok() {
                    staged.push((rel.to_string(), dst, src.to_string()));
                }
            }
            let mut results = Vec::new();
            let mut total_errors = 0usize;
            for (display_path, full_path, src) in &staged {
                let compiled = compile_source(full_path, src, strict);
                let check = CheckReport::new(display_path.clone(), compiled.diagnostics);
                total_errors += check
                    .diagnostics
                    .iter()
                    .filter(|d| d.severity == crate::diagnostics::Severity::Error)
                    .count();
                let explain = match (&compiled.hir, &compiled.effects, &compiled.analysis) {
                    (Some(h), Some(e), Some(a)) => Some(build_explain_report(h, e, a)),
                    _ => None,
                };
                let mut upgrade_hints = Vec::new();
                if let Some(ref ex) = explain {
                    for f in &ex.functions {
                        if let Some(fb) = &f.fallback {
                            upgrade_hints.push(format!("{}: {}", f.name, fb.hint));
                        }
                    }
                }
                results.push(json!({
                    "path": display_path,
                    "check": check,
                    "explain": explain,
                    "upgrade_hints": upgrade_hints
                }));
            }
            let _ = std::fs::remove_dir_all(&stage_dir);
            json!({
                "status": if total_errors > 0 { "error" } else { "ok" },
                "files_checked": results.len(),
                "total_errors": total_errors,
                "results": results
            })
        }
        "sabik_context" => {
            let file = PathBuf::from(args["file"].as_str().unwrap_or(""));
            let symbol = args["symbol"].as_str();
            let Ok(src) = std::fs::read_to_string(&file) else {
                return json!({"error": format!("Cannot read '{}'", file.display())});
            };
            let compiled = compile_source(&file, &src, false);
            match compiled.hir {
                Some(hir) => serde_json::to_value(slice_symbol_context(&file, symbol, &src, &hir))
                    .unwrap_or_else(|_| json!({})),
                None => json!({"error": "Parse failed", "diagnostics": compiled.diagnostics}),
            }
        }
        "sabik_explain" => {
            let file = PathBuf::from(args["file"].as_str().unwrap_or(""));
            let Ok(src) = std::fs::read_to_string(&file) else {
                return json!({"error": format!("Cannot read '{}'", file.display())});
            };
            let compiled = compile_source(&file, &src, false);
            match (compiled.hir, compiled.effects, compiled.analysis) {
                (Some(h), Some(e), Some(a)) => {
                    serde_json::to_value(build_explain_report(&h, &e, &a))
                        .unwrap_or_else(|_| json!({}))
                }
                _ => json!({"error": "Parse failed", "diagnostics": compiled.diagnostics}),
            }
        }
        "sabik_schema" => {
            let file = PathBuf::from(args["file"].as_str().unwrap_or(""));
            let target = SchemaTarget::parse(args["target"].as_str().unwrap_or("mcp"));
            let Ok(src) = std::fs::read_to_string(&file) else {
                return json!({"error": format!("Cannot read '{}'", file.display())});
            };
            let compiled = compile_source(&file, &src, false);
            match compiled.hir {
                Some(hir) => synthesize_module_schemas(&hir, target),
                None => json!({"error": "Parse failed", "diagnostics": compiled.diagnostics}),
            }
        }
        "sabik_sandbox_run" => {
            let virtual_name = args["path"].as_str().unwrap_or("snippet.pys");
            let source = args["source"].as_str().unwrap_or("");
            let allow_net = args["allow_net"].as_bool().unwrap_or(false);
            let ext = if virtual_name.ends_with(".py") {
                "py"
            } else {
                "pys"
            };
            let seq = MCP_SBX_NONCE.fetch_add(1, Ordering::Relaxed);
            let ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let sbx_tmp_dir = std::env::temp_dir().join(format!(
                "sabik_mcp_sbx_{}_{}_{}",
                std::process::id(),
                seq,
                ts
            ));
            if let Err(e) = std::fs::create_dir(&sbx_tmp_dir) {
                return json!({"error": e.to_string()});
            }
            let tmp = sbx_tmp_dir.join(format!("snippet.{ext}"));
            if let Err(e) = std::fs::write(&tmp, source) {
                let _ = std::fs::remove_dir_all(&sbx_tmp_dir);
                return json!({"error": e.to_string()});
            }
            let policy = SandboxPolicy {
                allow_net,
                ..SandboxPolicy::default()
            };
            let res = execute_in_sandbox(&tmp, &[], &policy, false);
            let _ = std::fs::remove_dir_all(&sbx_tmp_dir);
            match res {
                Ok(out) => json!({
                    "exit_code": out.exit_code,
                    "stdout": out.stdout,
                    "stderr": out.stderr
                }),
                Err(e) => json!({"error": e.to_string()}),
            }
        }
        other => json!({"error": format!("Unknown tool '{}'", other)}),
    }
}

/// Run the newline-delimited JSON-RPC 2.0 MCP server on stdin/stdout (`pys mcp`).
pub fn run_mcp_stdio_server() -> io::Result<()> {
    let stdin = io::stdin();
    let mut reader = stdin.lock();
    let mut stdout = io::stdout();
    while let Some(res) = read_bounded_mcp_line(&mut reader, MAX_MCP_LINE_BYTES)? {
        match res {
            Ok(line) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(req) = serde_json::from_str::<Value>(trimmed) {
                    if let Some(resp) = handle_mcp_request(&req) {
                        writeln!(
                            stdout,
                            "{}",
                            serde_json::to_string(&resp).unwrap_or_default()
                        )?;
                        stdout.flush()?;
                    }
                }
            }
            Err(_) => {
                let err_resp = json!({
                    "jsonrpc": "2.0",
                    "id": null,
                    "error": {
                        "code": -32600,
                        "message": "Request line exceeds 16 MiB limit"
                    }
                });
                writeln!(
                    stdout,
                    "{}",
                    serde_json::to_string(&err_resp).unwrap_or_default()
                )?;
                stdout.flush()?;
            }
        }
    }
    Ok(())
}
