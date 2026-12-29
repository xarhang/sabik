"use strict";

const vscode = require("vscode");
const { spawn } = require("child_process");

let clientProc = null;
let diagnostics = null;
let nextId = 1;
const pending = new Map();
let recvBuffer = Buffer.alloc(0);
let warnedMissing = false;

function encodeLspMessage(payload) {
  const json = JSON.stringify(payload);
  const byteLen = Buffer.byteLength(json, "utf8");
  return Buffer.concat([
    Buffer.from(`Content-Length: ${byteLen}\r\n\r\n`, "ascii"),
    Buffer.from(json, "utf8"),
  ]);
}

function sendNotification(method, params) {
  if (!clientProc || !clientProc.stdin || clientProc.stdin.destroyed) {
    return;
  }
  clientProc.stdin.write(encodeLspMessage({ jsonrpc: "2.0", method, params }));
}

function sendRequest(method, params) {
  return new Promise((resolve) => {
    if (!clientProc || !clientProc.stdin || clientProc.stdin.destroyed) {
      resolve(null);
      return;
    }
    const id = nextId++;
    pending.set(id, resolve);
    clientProc.stdin.write(
      encodeLspMessage({ jsonrpc: "2.0", id, method, params })
    );
    setTimeout(() => {
      if (pending.has(id)) {
        pending.delete(id);
        resolve(null);
      }
    }, 3000);
  });
}

function handleRpcMessage(msg) {
  if (Object.prototype.hasOwnProperty.call(msg, "id") && msg.id !== null) {
    const resolve = pending.get(msg.id);
    if (resolve) {
      pending.delete(msg.id);
      resolve(msg.result ?? null);
    }
    return;
  }

  if (msg.method === "textDocument/publishDiagnostics" && msg.params && diagnostics) {
    const uri = vscode.Uri.parse(msg.params.uri);
    const items = (msg.params.diagnostics || []).map((d) => {
      const s = d.range?.start || { line: 0, character: 0 };
      const e = d.range?.end || { line: s.line, character: s.character + 1 };
      const range = new vscode.Range(s.line, s.character, e.line, e.character);
      const sev =
        d.severity === 2
          ? vscode.DiagnosticSeverity.Warning
          : vscode.DiagnosticSeverity.Error;
      const diag = new vscode.Diagnostic(range, d.message || "Sabik error", sev);
      diag.source = d.source || "sabik";
      if (d.code) {
        diag.code = d.code;
      }
      return diag;
    });
    diagnostics.set(uri, items);
  }
}

function consumeBuffer() {
  while (true) {
    const headerEnd = recvBuffer.indexOf("\r\n\r\n");
    if (headerEnd === -1) {
      return;
    }
    const header = recvBuffer.slice(0, headerEnd).toString("ascii");
    const match = /Content-Length:\s*(\d+)/i.exec(header);
    if (!match) {
      recvBuffer = recvBuffer.slice(headerEnd + 4);
      continue;
    }
    const contentLen = Number.parseInt(match[1], 10);
    const msgStart = headerEnd + 4;
    if (recvBuffer.length < msgStart + contentLen) {
      return;
    }
    const body = recvBuffer.slice(msgStart, msgStart + contentLen).toString("utf8");
    recvBuffer = recvBuffer.slice(msgStart + contentLen);
    try {
      handleRpcMessage(JSON.parse(body));
    } catch (_) {
      // Ignore malformed JSON frames from stderr/stdout boundaries
    }
  }
}

function startLsp(context) {
  const cfg = vscode.workspace.getConfiguration("sabik");
  if (!cfg.get("lsp.enable", true)) {
    return;
  }
  const pysPath = cfg.get("lsp.path", "sabik");
  try {
    clientProc = spawn(pysPath, ["lsp"], { stdio: ["pipe", "pipe", "pipe"] });
  } catch (err) {
    if (!warnedMissing) {
      warnedMissing = true;
      vscode.window.showWarningMessage(
        `Sabik LSP could not start '${pysPath}': ${err.message}`
      );
    }
    clientProc = null;
    return;
  }

  clientProc.on("error", (err) => {
    if (!warnedMissing) {
      warnedMissing = true;
      vscode.window.showWarningMessage(
        `Sabik binary '${pysPath}' not found for LSP diagnostics (${err.message}). Configure 'sabik.lsp.path' or add 'sabik' to PATH.`
      );
    }
    clientProc = null;
  });

  clientProc.stdout.on("data", (chunk) => {
    recvBuffer = Buffer.concat([recvBuffer, chunk]);
    consumeBuffer();
  });

  clientProc.on("exit", () => {
    for (const resolve of pending.values()) {
      resolve(null);
    }
    pending.clear();
    clientProc = null;
  });

  const rootUri =
    vscode.workspace.workspaceFolders && vscode.workspace.workspaceFolders[0]
      ? vscode.workspace.workspaceFolders[0].uri.toString()
      : null;

  sendRequest("initialize", {
    processId: process.pid,
    rootUri,
    capabilities: {},
  }).then(() => {
    sendNotification("initialized", {});
    for (const doc of vscode.workspace.textDocuments) {
      if (doc.languageId === "sabik") {
        sendNotification("textDocument/didOpen", {
          textDocument: {
            uri: doc.uri.toString(),
            languageId: "sabik",
            version: doc.version,
            text: doc.getText(),
          },
        });
      }
    }
  });

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => {
      if (doc.languageId === "sabik") {
        sendNotification("textDocument/didOpen", {
          textDocument: {
            uri: doc.uri.toString(),
            languageId: "sabik",
            version: doc.version,
            text: doc.getText(),
          },
        });
      }
    }),
    vscode.workspace.onDidChangeTextDocument((event) => {
      if (event.document.languageId === "sabik") {
        sendNotification("textDocument/didChange", {
          textDocument: {
            uri: event.document.uri.toString(),
            version: event.document.version,
          },
          contentChanges: [{ text: event.document.getText() }],
        });
      }
    }),
    vscode.workspace.onDidSaveTextDocument((doc) => {
      if (doc.languageId === "sabik") {
        sendNotification("textDocument/didSave", {
          textDocument: { uri: doc.uri.toString() },
        });
      }
    }),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      if (doc.languageId === "sabik") {
        sendNotification("textDocument/didClose", {
          textDocument: { uri: doc.uri.toString() },
        });
        if (diagnostics) {
          diagnostics.delete(doc.uri);
        }
      }
    }),
    vscode.languages.registerHoverProvider("sabik", {
      async provideHover(doc, position) {
        const res = await sendRequest("textDocument/hover", {
          textDocument: { uri: doc.uri.toString() },
          position: { line: position.line, character: position.character },
        });
        if (!res || !res.contents) {
          return null;
        }
        const value =
          typeof res.contents === "string"
            ? res.contents
            : res.contents.value || "";
        return value ? new vscode.Hover(new vscode.MarkdownString(value)) : null;
      },
    }),
    vscode.languages.registerCodeActionsProvider("sabik", {
      async provideCodeActions(doc, range) {
        const res = await sendRequest("textDocument/codeAction", {
          textDocument: { uri: doc.uri.toString() },
          range: {
            start: { line: range.start.line, character: range.start.character },
            end: { line: range.end.line, character: range.end.character },
          },
          context: { diagnostics: [] },
        });
        if (!Array.isArray(res)) {
          return [];
        }
        return res.map((a) => {
          const action = new vscode.CodeAction(
            a.title || "Sabik fix",
            vscode.CodeActionKind.QuickFix
          );
          if (a.isPreferred) {
            action.isPreferred = true;
          }
          if (a.edit && a.edit.changes) {
            const edit = new vscode.WorkspaceEdit();
            for (const [targetUri, edits] of Object.entries(a.edit.changes)) {
              const uriObj = vscode.Uri.parse(targetUri);
              for (const te of edits || []) {
                const s = te.range?.start || { line: 0, character: 0 };
                const e = te.range?.end || s;
                edit.replace(
                  uriObj,
                  new vscode.Range(s.line, s.character, e.line, e.character),
                  te.newText || ""
                );
              }
            }
            action.edit = edit;
          }
          return action;
        });
      },
    }),
    vscode.languages.registerDefinitionProvider("sabik", {
      async provideDefinition(doc, position) {
        const res = await sendRequest("textDocument/definition", {
          textDocument: { uri: doc.uri.toString() },
          position: { line: position.line, character: position.character },
        });
        if (!res || !res.uri || !res.range) {
          return null;
        }
        const s = res.range.start || { line: 0, character: 0 };
        const e = res.range.end || s;
        return new vscode.Location(
          vscode.Uri.parse(res.uri),
          new vscode.Range(s.line, s.character, e.line, e.character)
        );
      },
    }),
    vscode.languages.registerCompletionItemProvider(
      "sabik",
      {
        async provideCompletionItems(doc, position) {
          const res = await sendRequest("textDocument/completion", {
            textDocument: { uri: doc.uri.toString() },
            position: { line: position.line, character: position.character },
          });
          const list = Array.isArray(res) ? res : res?.items || [];
          return list.map((it) => {
            const item = new vscode.CompletionItem(
              it.label,
              typeof it.kind === "number" ? it.kind - 1 : vscode.CompletionItemKind.Text
            );
            if (it.detail) {
              item.detail = it.detail;
            }
            return item;
          });
        },
      },
      ".",
      "[",
      '"',
      "'"
    ),
    vscode.languages.registerDocumentSymbolProvider("sabik", {
      async provideDocumentSymbols(doc) {
        const res = await sendRequest("textDocument/documentSymbol", {
          textDocument: { uri: doc.uri.toString() },
        });
        if (!Array.isArray(res)) {
          return [];
        }
        const toSym = (s) => {
          const r = s.range || { start: { line: 0, character: 0 }, end: { line: 0, character: 0 } };
          const sr = s.selectionRange || r;
          const ds = new vscode.DocumentSymbol(
            s.name || "symbol",
            s.detail || "",
            typeof s.kind === "number" ? s.kind - 1 : vscode.SymbolKind.Variable,
            new vscode.Range(r.start.line, r.start.character, r.end.line, r.end.character),
            new vscode.Range(sr.start.line, sr.start.character, sr.end.line, sr.end.character)
          );
          if (Array.isArray(s.children)) {
            ds.children = s.children.map(toSym);
          }
          return ds;
        };
        return res.map(toSym);
      },
    }),
    vscode.languages.registerSignatureHelpProvider(
      "sabik",
      {
        async provideSignatureHelp(doc, position) {
          const res = await sendRequest("textDocument/signatureHelp", {
            textDocument: { uri: doc.uri.toString() },
            position: { line: position.line, character: position.character },
          });
          if (!res || !Array.isArray(res.signatures) || res.signatures.length === 0) {
            return null;
          }
          const help = new vscode.SignatureHelp();
          help.signatures = res.signatures.map((sig) => {
            const si = new vscode.SignatureInformation(sig.label || "");
            si.parameters = (sig.parameters || []).map(
              (p) => new vscode.ParameterInformation(p.label || "")
            );
            return si;
          });
          help.activeSignature = res.activeSignature || 0;
          help.activeParameter = res.activeParameter || 0;
          return help;
        },
      },
      "(",
      ","
    ),
    vscode.languages.registerRenameProvider("sabik", {
      async prepareRename(doc, position) {
        const res = await sendRequest("textDocument/prepareRename", {
          textDocument: { uri: doc.uri.toString() },
          position: { line: position.line, character: position.character },
        });
        if (!res || !res.range) {
          throw new Error("Cannot rename this symbol");
        }
        return {
          range: new vscode.Range(
            res.range.start.line,
            res.range.start.character,
            res.range.end.line,
            res.range.end.character
          ),
          placeholder: res.placeholder || "",
        };
      },
      async provideRenameEdits(doc, position, newName) {
        const res = await sendRequest("textDocument/rename", {
          textDocument: { uri: doc.uri.toString() },
          position: { line: position.line, character: position.character },
          newName,
        });
        if (!res || !res.changes) {
          return null;
        }
        const edit = new vscode.WorkspaceEdit();
        for (const [targetUri, edits] of Object.entries(res.changes)) {
          const uriObj = vscode.Uri.parse(targetUri);
          for (const te of edits || []) {
            edit.replace(
              uriObj,
              new vscode.Range(
                te.range.start.line,
                te.range.start.character,
                te.range.end.line,
                te.range.end.character
              ),
              te.newText || ""
            );
          }
        }
        return edit;
      },
    }),
    vscode.languages.registerDocumentFormattingEditProvider("sabik", {
      async provideDocumentFormattingEdits(doc) {
        const res = await sendRequest("textDocument/formatting", {
          textDocument: { uri: doc.uri.toString() },
          options: { tabSize: 4, insertSpaces: true },
        });
        if (!Array.isArray(res)) {
          return [];
        }
        return res.map(
          (te) =>
            new vscode.TextEdit(
              new vscode.Range(
                te.range.start.line,
                te.range.start.character,
                te.range.end.line,
                te.range.end.character
              ),
              te.newText || ""
            )
        );
      },
    }),
    vscode.languages.registerInlayHintsProvider("sabik", {
      async provideInlayHints(doc, range) {
        const res = await sendRequest("textDocument/inlayHint", {
          textDocument: { uri: doc.uri.toString() },
          range: {
            start: { line: range.start.line, character: range.start.character },
            end: { line: range.end.line, character: range.end.character },
          },
        });
        if (!Array.isArray(res)) {
          return [];
        }
        return res.map((h) => {
          const hint = new vscode.InlayHint(
            new vscode.Position(h.position.line, h.position.character),
            h.label || "",
            vscode.InlayHintKind.Type
          );
          hint.paddingLeft = Boolean(h.paddingLeft);
          return hint;
        });
      },
    }),
    vscode.languages.registerReferenceProvider("sabik", {
      async provideReferences(doc, position, context) {
        const res = await sendRequest("textDocument/references", {
          textDocument: { uri: doc.uri.toString() },
          position: { line: position.line, character: position.character },
          context: { includeDeclaration: Boolean(context?.includeDeclaration) },
        });
        if (!Array.isArray(res)) {
          return [];
        }
        return res.map(
          (loc) =>
            new vscode.Location(
              vscode.Uri.parse(loc.uri),
              new vscode.Range(
                loc.range.start.line,
                loc.range.start.character,
                loc.range.end.line,
                loc.range.end.character
              )
            )
        );
      },
    }),
    vscode.languages.registerWorkspaceSymbolProvider({
      async provideWorkspaceSymbols(query) {
        const res = await sendRequest("workspace/symbol", {
          query: query || "",
        });
        if (!Array.isArray(res)) {
          return [];
        }
        return res.map(
          (sym) =>
            new vscode.SymbolInformation(
              sym.name || "",
              sym.kind === 5
                ? vscode.SymbolKind.Class
                : sym.kind === 6
                ? vscode.SymbolKind.Method
                : sym.kind === 13
                ? vscode.SymbolKind.Variable
                : vscode.SymbolKind.Function,
              sym.containerName || "",
              new vscode.Location(
                vscode.Uri.parse(sym.location.uri),
                new vscode.Range(
                  sym.location.range.start.line,
                  sym.location.range.start.character,
                  sym.location.range.end.line,
                  sym.location.range.end.character
                )
              )
            )
        );
      },
    })
  );
}

function activate(context) {
  diagnostics = vscode.languages.createDiagnosticCollection("sabik");
  context.subscriptions.push(diagnostics);
  startLsp(context);
}

function deactivate() {
  if (clientProc) {
    try {
      sendRequest("shutdown", {});
      sendNotification("exit", {});
      clientProc.kill();
    } catch (_) {
      // Ignore shutdown errors
    }
    clientProc = null;
  }
}

module.exports = { activate, deactivate };
