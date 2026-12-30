#!/usr/bin/env python3
"""Pack python/typeshed/stdlib into a deterministic gzipped tar archive for bundling."""
from __future__ import annotations

import argparse
import gzip
import io
import pathlib
import subprocess
import sys
import tarfile


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--repo", default="/tmp/typeshed", help="Path to python/typeshed clone")
    ap.add_argument(
        "--out",
        default="assets/typeshed_stdlib.tar.gz",
        help="Output .tar.gz path relative to repo root",
    )
    args = ap.parse_args()

    repo = pathlib.Path(args.repo)
    stdlib_dir = repo / "stdlib"
    if not stdlib_dir.is_dir():
        print(f"Cloning https://github.com/python/typeshed.git into {repo} ...", file=sys.stderr)
        subprocess.run(
            ["git", "clone", "--depth", "1", "https://github.com/python/typeshed.git", str(repo)],
            check=True,
        )

    out_path = pathlib.Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    entries: list[tuple[str, pathlib.Path]] = []
    for p in sorted(stdlib_dir.rglob("*.pyi")):
        rel = p.relative_to(stdlib_dir).as_posix()
        entries.append((rel, p))
    for extra in ("VERSIONS",):
        ep = stdlib_dir / extra
        if ep.is_file():
            entries.append((extra, ep))
    lic = repo / "LICENSE"
    if lic.is_file():
        entries.append(("LICENSE", lic))

    # Deterministic tar.gz (sorted paths, zero mtime/uid/gid)
    raw_tar = io.BytesIO()
    with tarfile.open(fileobj=raw_tar, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for arcname, src in entries:
            data = src.read_bytes()
            ti = tarfile.TarInfo(name=arcname)
            ti.size = len(data)
            ti.mtime = 0
            ti.uid = 0
            ti.gid = 0
            ti.uname = ""
            ti.gname = ""
            ti.mode = 0o644
            tf.addfile(ti, io.BytesIO(data))

    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0, compresslevel=9) as gz:
        gz.write(raw_tar.getvalue())

    out_bytes = buf.getvalue()
    out_path.write_bytes(out_bytes)
    pyi_count = sum(1 for name, _ in entries if name.endswith(".pyi"))
    print(f"Wrote {out_path} ({len(out_bytes):,} bytes, {pyi_count} .pyi files, {len(entries)} total entries)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
