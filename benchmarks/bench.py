#!/usr/bin/env python3
"""Reproducible benchmark comparing Sabik (`sabik run`, warm cache) vs CPython (`python3`)."""
import os
import subprocess
import sys
import tempfile
import time

PYS_BIN = os.environ.get("PYS_BIN", "./target/release/sabik")

BENCH_PYS = """
import time

interface Point:
    x: float
    y: float
    weight: int

@pure
def sum_sq(n: int) -> int:
    acc = 0
    for i in range(n):
        acc += i * i
    return acc

@pure
def par_sum_sq(n: int) -> int:
    acc = 0
    for i in par_range(n):
        acc += i * i
    return acc

@pure
def dot_f64(a: f64_array, b: f64_array) -> float:
    acc = 0.0
    for i in range(len(a)):
        acc += a[i] * b[i]
    return acc

@pure
def struct_loop(p: Point, reps: int) -> float:
    acc = 0.0
    for i in range(reps):
        acc += (p["x"] * p["x"] + p["y"] * p["y"]) * float(p["weight"])
    return acc

@pure
def bytes_xor(data: bytes, key: int) -> bytes:
    out = bytearray(len(data))
    for i in range(len(data)):
        out[i] = data[i] ^ key
    return bytes(out)

@pure
def list_comp(n: int) -> list[int]:
    return [i * i for i in range(n) if i % 2 == 0]

@pure
def tuple_stats(a: f64_array) -> tuple[float, float, int]:
    s = 0.0
    mx = a[0]
    for i in range(len(a)):
        v = a[i]
        s += v
        if v > mx:
            mx = v
    return (s, mx, len(a))

def run_bench() -> None:
    a = f64_array([0.5] * 2000000)
    b = f64_array([2.0] * 2000000)
    raw = bytes([i & 255 for i in range(500000)])
    pt: Point = {"x": 3.0, "y": 4.0, "weight": 2}

    t0 = time.perf_counter(); r1 = sum_sq(2000000); t1 = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter(); r2 = par_sum_sq(2000000); t2 = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter(); r3 = dot_f64(a, b); t3 = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter(); r4 = struct_loop(pt, 2000000); t4 = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter(); r6 = bytes_xor(raw, 0x5A); t6 = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter(); r7 = list_comp(500000); t7 = (time.perf_counter() - t0) * 1000
    t0 = time.perf_counter(); r8 = tuple_stats(a); t8 = (time.perf_counter() - t0) * 1000
    sa = f64_array([0.5] * 64)
    sb = f64_array([2.0] * 64)
    t0 = time.perf_counter()
    for _ in range(50000):
        dot_f64(sa, sb)
    t5 = (time.perf_counter() - t0) * 1000
    assert r1 == r2
    assert len(r6) == len(raw) and len(r7) == 250000 and r8[2] == len(a)
    print(f"RESULT sum_sq={t1:.2f} par_sum_sq={t2:.2f} dot_f64={t3:.2f} struct_loop={t4:.2f} bytes_xor={t6:.2f} list_comp={t7:.2f} tuple_stats={t8:.2f} small_calls={t5:.2f}")

run_bench()
"""

BENCH_PY = """
import array, time

def sum_sq(n: int) -> int:
    acc = 0
    for i in range(n):
        acc += i * i
    return acc

def dot_f64(a, b) -> float:
    acc = 0.0
    for i in range(len(a)):
        acc += a[i] * b[i]
    return acc

def struct_loop(p, reps: int) -> float:
    acc = 0.0
    for i in range(reps):
        acc += (p["x"] * p["x"] + p["y"] * p["y"]) * float(p["weight"])
    return acc

def bytes_xor(data: bytes, key: int) -> bytes:
    out = bytearray(len(data))
    for i in range(len(data)):
        out[i] = data[i] ^ key
    return bytes(out)

def list_comp(n: int) -> list:
    return [i * i for i in range(n) if i % 2 == 0]

def tuple_stats(a):
    s = 0.0
    mx = a[0]
    for i in range(len(a)):
        v = a[i]
        s += v
        if v > mx:
            mx = v
    return (s, mx, len(a))

a = array.array("d", [0.5] * 2000000)
b = array.array("d", [2.0] * 2000000)
raw = bytes([i & 255 for i in range(500000)])
pt = {"x": 3.0, "y": 4.0, "weight": 2}

t0 = time.perf_counter(); r1 = sum_sq(2000000); t1 = (time.perf_counter() - t0) * 1000
t0 = time.perf_counter(); r2 = sum_sq(2000000); t2 = (time.perf_counter() - t0) * 1000
t0 = time.perf_counter(); r3 = dot_f64(a, b); t3 = (time.perf_counter() - t0) * 1000
t0 = time.perf_counter(); r4 = struct_loop(pt, 2000000); t4 = (time.perf_counter() - t0) * 1000
t0 = time.perf_counter(); r6 = bytes_xor(raw, 0x5A); t6 = (time.perf_counter() - t0) * 1000
t0 = time.perf_counter(); r7 = list_comp(500000); t7 = (time.perf_counter() - t0) * 1000
t0 = time.perf_counter(); r8 = tuple_stats(a); t8 = (time.perf_counter() - t0) * 1000
sa = array.array("d", [0.5] * 64)
sb = array.array("d", [2.0] * 64)
t0 = time.perf_counter()
for _ in range(50000):
    dot_f64(sa, sb)
t5 = (time.perf_counter() - t0) * 1000
print(f"RESULT sum_sq={t1:.2f} par_sum_sq={t2:.2f} dot_f64={t3:.2f} struct_loop={t4:.2f} bytes_xor={t6:.2f} list_comp={t7:.2f} tuple_stats={t8:.2f} small_calls={t5:.2f}")
"""

def parse_result(stdout: str) -> dict[str, float]:
    for line in stdout.splitlines():
        if line.startswith("RESULT "):
            out = {}
            for tok in line.split()[1:]:
                k, v = tok.split("=")
                out[k] = float(v)
            return out
    raise RuntimeError(f"Missing RESULT line in output:\n{stdout}")

def main():
    with tempfile.TemporaryDirectory() as td:
        pys_file = os.path.join(td, "bench.pys")
        py_file = os.path.join(td, "bench.py")
        with open(pys_file, "w") as f:
            f.write(BENCH_PYS)
        with open(py_file, "w") as f:
            f.write(BENCH_PY)

        # Warm up `~/.sabik/cache/`
        warm = subprocess.run([PYS_BIN, "run", pys_file], capture_output=True, text=True, check=True)
        # Measure warm `sabik run`
        pys_run = subprocess.run([PYS_BIN, "run", pys_file], capture_output=True, text=True, check=True)
        nocapi_env = dict(os.environ, SABIK_NO_CAPI="1")
        subprocess.run([PYS_BIN, "run", pys_file], capture_output=True, text=True, check=True, env=nocapi_env)
        ctypes_run = subprocess.run([PYS_BIN, "run", pys_file], capture_output=True, text=True, check=True, env=nocapi_env)
        py_run = subprocess.run([sys.executable, py_file], capture_output=True, text=True, check=True)

        pys_ms = parse_result(pys_run.stdout)
        ctypes_ms = parse_result(ctypes_run.stdout)
        py_ms = parse_result(py_run.stdout)

        print(f"Python: {sys.version.splitlines()[0]}")
        print(f"{'Workload (2M iters)':<24} | {'CPython (ms)':>12} | {'Sabik (ms)':>13} | {'Speedup':>10}")
        print("-" * 68)
        for key, label in [
            ("sum_sq", "sum_sq (checked i64)"),
            ("par_sum_sq", "par_sum_sq (par_range)"),
            ("dot_f64", "dot_f64 (f64_array O(1))"),
            ("struct_loop", "struct_loop (interface)"),
            ("bytes_xor", "bytes_xor (500K bytes)"),
            ("list_comp", "list_comp (500K even sq)"),
            ("tuple_stats", "tuple_stats (2M -> 3-tup)"),
            ("small_calls", "50k x dot_f64[64] calls"),
        ]:
            sp = py_ms[key] / max(pys_ms[key], 0.001)
            print(f"{label:<24} | {py_ms[key]:12.2f} | {pys_ms[key]:13.2f} | {sp:9.1f}x")
        print()
        print(
            f"Small-call FFI overhead (50k calls, 64-elem f64_array): "
            f"METH_FASTCALL {pys_ms['small_calls']:.2f} ms vs ctypes (SABIK_NO_CAPI=1) {ctypes_ms['small_calls']:.2f} ms "
            f"vs CPython {py_ms['small_calls']:.2f} ms"
        )

if __name__ == "__main__":
    main()
