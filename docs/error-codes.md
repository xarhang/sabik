# Sabik (`sabik`) Error Codes (`E001`–`E012`)

Use `sabik check <file> --json` for structured diagnostics (including byte-exact `fix_patch` edits), `--format sarif` for GitHub Code Scanning, or `--fix` to apply deterministic patches in place.

| Code | Name | Description |
| --- | --- | --- |
| `E001` | `TypeMismatch` | Return value, call argument, binary operation, or `await` operand does not match expected type |
| `E002` | `IncompatibleReassignment` | Reassigning an existing typed or `Final[T]` variable incompatibly |
| `E003` | `MissingTypeAnnotation` | Missing parameter or return annotation in strict mode (auto-fixable via `--fix`) |
| `E004` | `InterfaceFieldError` | Missing required field or wrong field type on an `interface` or inline object |
| `E005` | `UndefinedSymbol` | Reference to an undeclared variable, function, or type |
| `E006` | `ArityMismatch` | Wrong positional argument count, unexpected keyword argument, or duplicate arg in strict call |
| `E007` | `InvalidSubscript` | Invalid key name or subscript on an `interface` or non-subscriptable object |
| `E008` | `SyntaxError` | Syntax error reported by the Python 3.14 parser |
| `E009` | `RuntimeValidationError` | Runtime payload mismatch in `parse_json[T]` or untrusted entrypoint boundary |
| `E010` | `ImportResolutionError` | Imported module or stub could not be resolved |
| `E011` | `CapabilityViolation` | `@pure` or `@allow(...)` function directly or transitively performs a disallowed side effect |
| `E012` | `ParallelSafetyError` | `par_range` loop performs shared mutation, top-level `break`, or non-`@fast_math` float reduction |

---

## Troubleshooting Recipes (Broken → Fixed)

### `E001` — `TypeMismatch`
```python
# Broken
def add_one(x: int) -> int:
    return x + "1"

# Fixed
def add_one(x: int) -> int:
    return x + 1
```

### `E002` — `IncompatibleReassignment` (`Final[T]`)
```python
# Broken
LIMIT: Final[int] = 10
LIMIT = 20

# Fixed
LIMIT: Final[int] = 10
current: int = 20
```

### `E003` — `MissingTypeAnnotation`
```bash
# Auto-fix in place:
sabik check app.pys --fix
```
```python
# Broken
def greet(name) -> str:
    return f"hi {name}"

# Fixed
def greet(name: str) -> str:
    return f"hi {name}"
```

### `E004` — `InterfaceFieldError`
```python
interface Item:
    id: int
    note: str | None = None

# Broken: missing required field `id`
bad: Item = {"note": "x"}

# Fixed
good: Item = {"id": 1}
```

### `E006` — `ArityMismatch` (Unexpected Kwarg)
```python
def scale(x: int, factor: int = 2) -> int:
    return x * factor

# Broken: unknown keyword `factr`
scale(3, factr=4)

# Fixed
scale(3, factor=4)
```

### `E009` — `RuntimeValidationError`
Triggered at runtime when `parse_json[T](raw)` receives invalid JSON, non-RFC-8259 `NaN`/`Infinity`, missing required keys, wrong types, or `bool` (`True`/`False`) where `int` is required. Wrap untrusted calls in `try ... except (TypeError, ValueError):`.

### `E011` — `CapabilityViolation`
```python
# Broken
@pure
def load(path: str) -> str:
    return open(path, "r").read()

# Fixed: declare the capability explicitly, or move I/O out of @pure
@allow("fs_read")
def load(path: str) -> str:
    return open(path, "r").read()
```

### `E012` — `ParallelSafetyError`
```python
# Broken: parallel float += without @fast_math (rounding depends on thread order)
@pure
def par_dot(a: f64_array, b: f64_array) -> float:
    total = 0.0
    for i in par_range(len(a)):
        total += a[i] * b[i]
    return total

# Fixed: opt into @fast_math (or use disjoint out[i] = ... writes)
@pure
@fast_math
def par_dot(a: f64_array, b: f64_array) -> float:
    total = 0.0
    for i in par_range(len(a)):
        total += a[i] * b[i]
    return total
```
