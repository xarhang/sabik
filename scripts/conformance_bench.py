#!/usr/bin/env python3
"""Benchmark Sabik against the official python/typing conformance test suite."""
from __future__ import annotations

import argparse
import collections
import json
import pathlib
import re
import subprocess
import sys

ERROR_RE = re.compile(r"#\s*E(\?)?(?:\[([^\]]+)\])?(?:\s|$|:)")


def parse_expected(path: pathlib.Path):
    """Return (required_lines: set[int], optional_lines: set[int], tagged_groups: dict[str, set[int]])."""
    required: set[int] = set()
    optional: set[int] = set()
    groups: dict[str, set[int]] = collections.defaultdict(set)
    for lineno, line in enumerate(path.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
        m = ERROR_RE.search(line)
        if not m:
            continue
        is_opt = m.group(1) == "?"
        tag = m.group(2)
        if is_opt:
            optional.add(lineno)
        elif tag:
            groups[tag].add(lineno)
        else:
            required.add(lineno)
    return required, optional, groups


def category_of(filename: str) -> str:
    return filename.split("_", 1)[0]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="/tmp/py_typing_conf", help="Path to python/typing clone")
    ap.add_argument("--bin", default="./target/release/sabik", help="Path to sabik binary")
    ap.add_argument("--category", default="", help="Optional single category filter")
    args = ap.parse_args()

    repo = pathlib.Path(args.repo)
    if not (repo / "conformance" / "tests").is_dir():
        print(f"Cloning https://github.com/python/typing.git into {repo} ...", file=sys.stderr)
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/python/typing.git", str(repo)],
            check=True,
        )

    sabik_bin = pathlib.Path(args.bin)
    if not sabik_bin.is_file():
        print(f"Error: sabik binary not found at {sabik_bin}", file=sys.stderr)
        return 1

    tests_dir = repo / "conformance" / "tests"
    files = sorted(tests_dir.glob("*.py"))
    if args.category:
        files = [f for f in files if category_of(f.name) == args.category]

    total_req = 0
    total_caught = 0
    total_fp = 0
    total_e003_fp = 0
    panics: list[str] = []
    fp_by_code: collections.Counter[str] = collections.Counter()
    cat_stats: dict[str, list[int]] = collections.defaultdict(lambda: [0, 0, 0])  # caught, req, fp

    for f in files:
        cat = category_of(f.name)
        required, optional, groups = parse_expected(f)
        # Treat each tagged group as 1 required error (satisfied if any line in group fires)
        group_lines = set().union(*groups.values()) if groups else set()
        allowed = required | optional | group_lines

        proc = subprocess.run(
            [str(sabik_bin), "check", "--strict", "--json", str(f)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if proc.returncode not in (0, 1):
            panics.append(f"{f.name}: exit={proc.returncode} stderr={proc.stderr.strip()[:200]}")
            total_req += len(required) + len(groups)
            cat_stats[cat][1] += len(required) + len(groups)
            continue

        try:
            payload = json.loads(proc.stdout)
            diags = payload.get("diagnostics", [])
        except Exception as exc:
            panics.append(f"{f.name}: bad JSON ({exc})")
            continue

        err_lines: set[int] = set()
        for d in diags:
            if d.get("severity") != "error":
                continue
            ln = int(d.get("line", 0))
            code = str(d.get("code", ""))
            err_lines.add(ln)
            if ln not in allowed:
                if code == "E003":
                    total_e003_fp += 1
                else:
                    total_fp += 1
                    cat_stats[cat][2] += 1
                fp_by_code[code] += 1

        caught_req = len(required & err_lines)
        caught_grp = sum(1 for lines in groups.values() if lines & err_lines)
        file_req = len(required) + len(groups)
        file_caught = caught_req + caught_grp

        total_req += file_req
        total_caught += file_caught
        cat_stats[cat][0] += file_caught
        cat_stats[cat][1] += file_req

    pct = (100.0 * total_caught / total_req) if total_req else 0.0
    print(f"Files tested : {len(files)}")
    print(f"Panics       : {len(panics)}")
    print(f"Required #E  : {total_caught} / {total_req} ({pct:.1f}%)")
    print(f"Non-E003 FP  : {total_fp} ({dict(fp_by_code.most_common())})")
    print(f"E003 FP      : {total_e003_fp}")
    if panics:
        print("\nPANICS:")
        for p in panics:
            print("  ", p)
    print("\nBy category (caught/req %, miss, FP):")
    for cat, (c, r, fp) in sorted(cat_stats.items(), key=lambda kv: -(kv[1][1] - kv[1][0])):
        cp = (100.0 * c / r) if r else 0.0
        print(f"  {cat:<15} {c:>3}/{r:<3} ({cp:>5.1f}%)  miss={r-c:<3}  FP={fp}")
    return 0 if not panics else 2


if __name__ == "__main__":
    raise SystemExit(main())
