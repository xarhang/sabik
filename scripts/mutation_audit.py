#!/usr/bin/env python3
"""Zero-dependency Mutation Audit harness for Sabik's security & soundness core.

Inspired by bareJS Layer 5 mutation testing: copies source files into an isolated
temporary directory (NEVER mutates the working tree), applies targeted security/
soundness mutations one by one, runs the matching regression test suite, and
computes the Mutation Score (killed / total).
"""
from __future__ import annotations

import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Mutant:
    id: str
    file: str
    target: str
    replacement: str
    test_target: str
    description: str


MUTANTS: list[Mutant] = [
    Mutant(
        id="M01_effects_compare_operands",
        file="src/ir/effects.rs",
        target="        Expr::Compare(c) => {\n            for op in &c.operands {\n                scan_expr(op, out, origins, aliases);\n            }\n        }",
        replacement="        Expr::Compare(_c) => {}",
        test_target="phase9_security_hardening_and_watch",
        description="Drop operand scan inside Expr::Compare (eval('1') == 1 bypass)",
    ),
    Mutant(
        id="M02_effects_dynamic_open_mode",
        file="src/ir/effects.rs",
        target="            if is_dynamic_mode {\n                out.insert(EffectKind::FsRead);\n                out.insert(EffectKind::FsWrite);",
        replacement="            if is_dynamic_mode {\n                out.insert(EffectKind::FsRead);",
        test_target="phase9_security_hardening_and_watch",
        description="Stop flagging dynamic open(p, m) mode strings as FsWrite",
    ),
    Mutant(
        id="M03_effects_subclasses",
        file="src/ir/effects.rs",
        target='"__subclasses__" | "__globals__" | "__builtins__" | "__code__" | "__closure__"',
        replacement='"__never_match_mut__"',
        test_target="phase9_security_hardening_and_watch",
        description="Allow PyJail dunder introspection attributes inside @pure",
    ),
    Mutant(
        id="M04_effects_eval_exec",
        file="src/ir/effects.rs",
        target='        "eval"\n        | "exec"',
        replacement='        "__disabled_eval__"\n        | "__disabled_exec__"',
        test_target="phase9_security_hardening_and_watch",
        description="Allow eval()/exec() inside @pure",
    ),
    Mutant(
        id="M05_sandbox_blocked_imports",
        file="src/runtime/sandbox.rs",
        target='_blocked_imports = _tuple(("ctypes", "_ctypes", "cffi", "_winapi"))',
        replacement='_blocked_imports = _tuple(())',
        test_target="phase9_security_hardening_and_watch",
        description="Allow importing ctypes/_ctypes/cffi inside sandbox",
    ),
    Mutant(
        id="M06_sandbox_block_net",
        file="src/runtime/sandbox.rs",
        target="if _block_net and event in _net_events:",
        replacement="if False and event in _net_events:",
        test_target="phase9_security_hardening_and_watch",
        description="Disable audit-hook network blocking inside sandbox",
    ),
    Mutant(
        id="M07_sandbox_symlink_realpath",
        file="src/runtime/sandbox.rs",
        target="_rp = _realpath(_abspath(_p))",
        replacement="_rp = _abspath(_p)",
        test_target="phase9_security_hardening_and_watch",
        description="Disable symlink realpath resolution in sandbox write check",
    ),
    Mutant(
        id="M08_types_is_subclass_cycle",
        file="src/frontend/types.rs",
        target="        if !visited.insert(sub) {\n            return false;\n        }",
        replacement="        let _ = visited.insert(sub);",
        test_target="phase7_five_layer_fuzz",
        description="Remove cycle guard from Env::is_subclass (SIGABRT stack overflow)",
    ),
    Mutant(
        id="M09_fmt_trailing_cr",
        file="src/backend_py/formatter.rs",
        target="let trimmed_end = raw_line.trim_end_matches([' ', '\\t', '\\r']);",
        replacement="let trimmed_end = raw_line.trim_end_matches([' ', '\\t']);",
        test_target="phase7_five_layer_fuzz",
        description="Revert trailing CR strip in formatter (non-idempotency)",
    ),
    Mutant(
        id="M10_fmt_top_decl_formatted",
        file="src/backend_py/formatter.rs",
        target='&& (formatted_content.starts_with("def ")',
        replacement='&& (content.starts_with("def ")',
        test_target="phase7_five_layer_fuzz",
        description="Check raw content instead of formatted_content for PEP 8 blank lines",
    ),
    Mutant(
        id="M11_fastcall_list_float_exact",
        file="src/codegen/cpp_gen.rs",
        target="if (!PyFloat_CheckExact(_it_{i}) && !PyLong_CheckExact(_it_{i}))",
        replacement="if (PyBool_Check(_it_{i}))",
        test_target="phase9_security_hardening_and_watch",
        description="Weaken PyFloat_CheckExact re-entrancy guard on list[float] METH_FASTCALL",
    ),
    Mutant(
        id="M12_lsp_max_body_cap",
        file="src/lsp/server.rs",
        target="if content_len > MAX_LSP_BODY_BYTES {",
        replacement="if false && content_len > MAX_LSP_BODY_BYTES {",
        test_target="phase7_five_layer_fuzz",
        description="Disable 16 MiB Content-Length frame cap in sabik lsp",
    ),
    Mutant(
        id="M13_transformer_field_ident_guard",
        file="src/backend_py/transformer.rs",
        target="    let has_unsafe = shape\n        .fields\n        .iter()\n        .any(|f| !is_safe_python_class_field(&f.name));",
        replacement="    let has_unsafe = shape\n        .fields\n        .iter()\n        .any(|f| is_python_keyword(&f.name));",
        test_target="phase10_deep_security_audit",
        description="Revert safe Python TypedDict field check to keyword-only (CWE-94)",
    ),
    Mutant(
        id="M14_cpp_ident_non_ascii_guard",
        file="src/codegen/cpp_gen.rs",
        target="    if !is_safe_ascii {\n        return format!(\n            \"pys_u_{}\",\n            crate::project::cache_db::short_hash(name.as_bytes())\n        );\n    }",
        replacement="    let _ = is_safe_ascii;",
        test_target="phase10_deep_security_audit",
        description="Disable hashed identifier mangling for non-ASCII/punctuation C++20 names",
    ),
    Mutant(
        id="M15_cpp_string_literal_escape",
        file="src/codegen/cpp_gen.rs",
        target="            b'\"' => out.push_str(\"\\\\\\\"\"),",
        replacement="            b'\"' => out.push('\"'),",
        test_target="phase10_deep_security_audit",
        description="Stop escaping quotes in C++20 string literals (CWE-94 breakout)",
    ),
    Mutant(
        id="M16_mcp_path_traversal_guard",
        file="src/ai/mcp_server.rs",
        target="Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,",
        replacement="Component::ParentDir | Component::RootDir | Component::Prefix(_) => {}",
        test_target="phase10_deep_security_audit",
        description="Disable path traversal rejection in sabik_check_virtual_batch (CWE-22)",
    ),
    Mutant(
        id="M17_pkg_manager_flag_injection",
        file="src/runtime/pkg_manager.rs",
        target="    if spec.starts_with('-') {\n        bail!(\"Invalid package specifier '{spec}': option flags are not allowed\");\n    }",
        replacement="    let _ = spec;",
        test_target="phase10_deep_security_audit",
        description="Disable option-flag injection guard in sabik add (CWE-88)",
    ),
    Mutant(
        id="M18_sandbox_seccomp_memfd",
        file="src/runtime/sandbox.rs",
        target="        SYS_MEMFD_CREATE,\n",
        replacement="",
        test_target="phase10_deep_security_audit",
        description="Remove SYS_MEMFD_CREATE from Linux Seccomp-BPF deny list",
    ),
]


def copy_workspace(src_root: Path, dst_root: Path) -> None:
    dst_root.mkdir(parents=True, exist_ok=True)
    for item in ("Cargo.toml", "Cargo.lock", "llms.txt", "llms-full.txt", "README.md"):
        p = src_root / item
        if p.is_file():
            shutil.copy2(p, dst_root / item)
    for d in ("src", "tests", "examples", "scripts", "editors"):
        p = src_root / d
        if p.is_dir():
            shutil.copytree(p, dst_root / d)


def run_test(work_dir: Path, target_dir: Path, test_target: str, timeout_s: int) -> bool:
    env = os.environ.copy()
    env["CARGO_TARGET_DIR"] = str(target_dir)
    cmd = [
        "cargo",
        "test",
        "--no-default-features",
        "--test",
        test_target,
    ]
    if test_target == "phase7_five_layer_fuzz":
        env["SABIK_FUZZ_SCALE"] = "1"
    try:
        proc = subprocess.run(
            cmd,
            cwd=work_dir,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_s,
            check=False,
        )
        return proc.returncode != 0
    except subprocess.TimeoutExpired:
        # Timeout counts as killed (e.g. infinite loop / stack overflow / hang)
        return True


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run Sabik security/soundness mutation audit.")
    parser.add_argument("--min-score", type=float, default=80.0, help="Minimum mutation score %%")
    parser.add_argument("--timeout", type=int, default=90, help="Per-mutant test timeout (seconds)")
    parser.add_argument("--report", type=Path, default=None, help="Optional Markdown report path")
    args = parser.parse_args(argv)

    repo_root = Path(__file__).resolve().parent.parent
    tmp_root = Path(tempfile.mkdtemp(prefix="sabik_mut_"))
    target_dir = repo_root / "target" / "mut_cache"
    target_dir.mkdir(parents=True, exist_ok=True)

    results: list[tuple[Mutant, str]] = []
    try:
        work_dir = tmp_root / "repo"
        copy_workspace(repo_root, work_dir)
        for m in MUTANTS:
            fpath = work_dir / m.file
            original = fpath.read_text(encoding="utf-8")
            if m.target not in original:
                print(f"[SKIP] {m.id}: target snippet not found in {m.file}")
                results.append((m, "SKIP"))
                continue
            mutated = original.replace(m.target, m.replacement, 1)
            fpath.write_text(mutated, encoding="utf-8")
            try:
                killed = run_test(work_dir, target_dir, m.test_target, args.timeout)
            finally:
                fpath.write_text(original, encoding="utf-8")
            status = "KILLED" if killed else "SURVIVED"
            print(f"[{status:8}] {m.id}: {m.description}")
            results.append((m, status))
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)

    tested = [r for r in results if r[1] in ("KILLED", "SURVIVED")]
    killed_n = sum(1 for r in tested if r[1] == "KILLED")
    score = (100.0 * killed_n / len(tested)) if tested else 0.0
    print(f"\nMutation Score: {killed_n}/{len(tested)} ({score:.1f}%) — threshold {args.min_score:.1f}%")

    if args.report:
        args.report.parent.mkdir(parents=True, exist_ok=True)
        lines = [
            "# Sabik Mutation Audit Report",
            "",
            f"- Score: **{killed_n}/{len(tested)} ({score:.1f}%)** (min `{args.min_score:.1f}%`)",
            "",
            "| Mutant | Status | File | Description |",
            "|---|---|---|---|",
        ]
        for m, st in results:
            lines.append(f"| `{m.id}` | **{st}** | `{m.file}` | {m.description} |")
        args.report.write_text("\n".join(lines) + "\n", encoding="utf-8")

    return 0 if score >= args.min_score and len(tested) > 0 else 1


if __name__ == "__main__":
    sys.exit(main())
