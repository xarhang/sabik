from dataclasses import dataclass

FACTOR = 3

class Particle:
    x: float
    vx: float
    active: bool

    def __init__(self, x: float, vx: float, active: bool = True) -> None:
        self.x = x
        self.vx = vx
        self.active = active

    def step(self, n: int, dt: float) -> float:
        for _ in range(n):
            self.x += self.vx * dt
        return self.x

def sum_x(p: Particle, n: int) -> float:
    acc: float = 0.0
    for _ in range(n):
        acc += p.x
    return acc

def count_ints(n: int) -> dict[int, int]:
    d: dict[int, int] = {}
    for i in range(n):
        k: int = i % 17
        d[k] = d.get(k, 0) + 1
    return d

def scan_text(s: str, needle: str) -> int:
    if s.startswith("ab") and s.endswith("yz"):
        return s.count(needle) + s.find(needle)
    return len(s)

def dyn_process(items, mapping):
    total = 0
    for x in items:
        total += mapping[x] * FACTOR
    return total

p = Particle(1.0, 0.5)
acc = 0.0
if __name__ == "__main__":
    for _ in range(2000):
        acc += p.x
