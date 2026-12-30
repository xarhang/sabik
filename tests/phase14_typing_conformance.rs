use sabik::frontend::compile_source;
use std::path::Path;

fn error_codes(src: &str, filename: &str) -> Vec<(usize, String, String)> {
    let res = compile_source(Path::new(filename), src, true);
    res.diagnostics
        .into_iter()
        .filter(|d| format!("{:?}", d.severity).eq_ignore_ascii_case("error"))
        .map(|d| (d.line, d.code.as_str().to_string(), d.message))
        .collect()
}

#[test]
fn recursive_protocol_does_not_stack_overflow() {
    let src = r#"
from typing import Protocol

class TreeLike(Protocol):
    value: int
    def children(self) -> list["TreeLike"]: ...

class Node:
    value: int = 1
    def children(self) -> list["Node"]:
        return []

def walk(t: TreeLike) -> int:
    return t.value

x: int = walk(Node())
"#;
    let errs = error_codes(src, "rec_proto.py");
    assert!(
        errs.is_empty(),
        "expected no errors on recursive protocol, got: {errs:?}"
    );
}

#[test]
fn assert_type_checks_exact_equivalence() {
    let src = r#"
from typing import Any, Literal, assert_type, reveal_type

a: int = 1
assert_type(a, int)
assert_type(a, bool)
assert_type(a, float)
assert_type(a, Any)

b: Any = 1
assert_type(b, Any)
assert_type(b, int)

c: Literal[1] = 1
assert_type(c, Literal[1])
assert_type(c, int)

r = reveal_type(a)
assert_type(r, int)
"#;
    let errs = error_codes(src, "test_assert_type.py");
    let lines: Vec<usize> = errs.iter().map(|(l, _, _)| *l).collect();
    assert!(
        lines.contains(&6),
        "bool should fail assert_type(int): {errs:?}"
    );
    assert!(
        lines.contains(&7),
        "float should fail assert_type(int): {errs:?}"
    );
    assert!(
        lines.contains(&8),
        "Any should fail assert_type(int): {errs:?}"
    );
    assert!(
        lines.contains(&12),
        "int should fail assert_type(Any): {errs:?}"
    );
    assert!(
        lines.contains(&16),
        "int should fail assert_type(Literal[1]): {errs:?}"
    );
    assert!(
        !lines.contains(&5),
        "assert_type(int, int) should pass: {errs:?}"
    );
    assert!(
        !lines.contains(&11),
        "assert_type(Any, Any) should pass: {errs:?}"
    );
    assert!(
        !lines.contains(&15),
        "assert_type(Literal[1], Literal[1]) should pass: {errs:?}"
    );
    assert!(
        !lines.contains(&19),
        "reveal_type should preserve int: {errs:?}"
    );
}

#[test]
fn bundled_typeshed_resolves_stdlib_modules() {
    use sabik::frontend::typeshed;
    assert!(
        typeshed::bundled_module_count() >= 700,
        "expected >=700 bundled typeshed modules, got {}",
        typeshed::bundled_module_count()
    );
    for mod_name in [
        "ast",
        "inspect",
        "bisect",
        "heapq",
        "struct",
        "weakref",
        "contextlib",
        "fractions",
        "statistics",
        "zlib",
        "gzip",
        "tarfile",
        "zipfile",
        "socket",
        "threading",
        "unittest",
        "xml.etree.ElementTree",
    ] {
        let stub = typeshed::load_typeshed_stub(mod_name);
        assert!(
            stub.is_some(),
            "expected bundled typeshed stub for '{mod_name}'"
        );
        let s = stub.unwrap();
        assert!(
            !s.functions.is_empty() || !s.classes.is_empty() || !s.protocols.is_empty(),
            "expected non-empty symbols for '{mod_name}'"
        );
    }

    let src = r#"
import bisect
import heapq
import struct
import zlib
import fractions
from typing import assert_type

data: bytes = zlib.compress(b"hello")
assert_type(data, bytes)
packed: bytes = struct.pack("i", 42)
assert_type(packed, bytes)
idx: int = bisect.bisect_left([1, 2, 3], 2)
assert_type(idx, int)
"#;
    let errs = error_codes(src, "test_typeshed.py");
    assert!(
        errs.is_empty(),
        "expected no errors with bundled typeshed stubs, got: {errs:?}"
    );
}

#[test]
fn phase3_typevar_bounds_constraints_variance_and_aliases() {
    let src = r#"
from typing import Callable, Generic, Literal, Optional, TypeVar, assert_type

T = TypeVar("T", bound=int)
C = TypeVar("C", int, str)
T_co = TypeVar("T_co", covariant=True)
Bad = TypeVar("Bad", int)
BadName = TypeVar("WrongName")

def take_num(x: T) -> T:
    return x

def take_choice(x: C) -> C:
    return x

class Box(Generic[T]):
    value: T
    def __init__(self, value: T) -> None:
        self.value = value
    def get(self) -> T:
        return self.value

class ReadBox(Generic[T_co]):
    pass

type Pair[A] = tuple[A, A]

ok_n: int = take_num(1)
bad_n = take_num("oops")

ok_c: int = take_choice(1)
bad_c = take_choice(3.14)

b_ok: Box[int] = Box(42)
b_bad: Box[str]

r_sub: ReadBox[bool] = ReadBox()
r_sup: ReadBox[int] = r_sub

def call_int(x: int) -> bool:
    return True

cb: Callable[[bool], int] = call_int
bad_cb: Callable[int, str]
bad_opt: Optional[int, str]
bad_lit: Literal[3.14]
"#;
    let errs = error_codes(src, "test_phase3.py");
    let has_line = |ln: usize| errs.iter().any(|(l, _, _)| *l == ln);
    assert!(
        has_line(7),
        "single-constraint TypeVar should error: {errs:?}"
    );
    assert!(
        has_line(8),
        "mismatched TypeVar name should error: {errs:?}"
    );
    assert!(
        has_line(29),
        "take_num('oops') violates bound=int: {errs:?}"
    );
    assert!(
        has_line(32),
        "take_choice(3.14) violates constraints: {errs:?}"
    );
    assert!(has_line(35), "Box[str] violates bound=int: {errs:?}");
    assert!(
        !has_line(37),
        "covariant ReadBox[bool] -> ReadBox[int] should pass: {errs:?}"
    );
    assert!(
        !has_line(38),
        "covariant ReadBox[bool] -> ReadBox[int] should pass: {errs:?}"
    );
    assert!(!has_line(43), "contravariant/covariant Callable[[int]->bool] -> Callable[[bool]->int] should pass: {errs:?}");
    assert!(has_line(44), "Callable[int, str] should error: {errs:?}");
    assert!(has_line(45), "Optional[int, str] should error: {errs:?}");
    assert!(has_line(46), "Literal[3.14] should error: {errs:?}");
}

#[test]
fn phase4_qualifiers_typeddict_dataclass_protocol_namedtuple_abc() {
    let src = r#"
from abc import ABC, abstractmethod
from dataclasses import KW_ONLY, dataclass, field
from typing import ClassVar, Final, NamedTuple, Protocol, ReadOnly, TypedDict, final, override, runtime_checkable

@final
class Sealed:
    pass

class BadSub(Sealed):
    pass

class Base:
    x: Final[int] = 1
    cv: ClassVar[int] = 2
    @final
    def locked(self) -> int:
        return 1

class Child(Base):
    x: int = 2
    def locked(self) -> int:
        return 2
    @override
    def nonexistent(self) -> int:
        return 3

c = Child()
c.cv = 9

class ROUser(TypedDict):
    name: ReadOnly[str]
    age: int

u: ROUser = {"name": "Ada", "age": 30}
u["name"] = "Bob"

@dataclass(frozen=True)
class Point:
    x: int
    _: KW_ONLY
    y: int = 0
    tag: str = field(init=False, default="p")

p = Point(1, y=2)
p.x = 9

class NotRT(Protocol):
    def run(self) -> None: ...

nr = NotRT()
isinstance(1, NotRT)

class BadNT(NamedTuple):
    a: int = 1
    b: str

class GoodNT(NamedTuple):
    a: int
    b: str = "x"

g = GoodNT(1)
g.a = 2

class Shape(ABC):
    @abstractmethod
    def area(self) -> float: ...

sh = Shape()
"#;
    let errs = error_codes(src, "test_phase4.py");
    let has_line = |ln: usize| errs.iter().any(|(l, _, _)| *l == ln);
    assert!(has_line(10), "subclass @final should error: {errs:?}");
    assert!(has_line(21), "override Final attr should error: {errs:?}");
    assert!(
        has_line(22),
        "override @final method should error: {errs:?}"
    );
    assert!(has_line(24), "@override nonexistent should error: {errs:?}");
    assert!(
        has_line(29),
        "assign ClassVar on instance should error: {errs:?}"
    );
    assert!(
        has_line(36),
        "mutate ReadOnly TypedDict key should error: {errs:?}"
    );
    assert!(
        !has_line(45),
        "KW_ONLY + init=False dataclass call should pass: {errs:?}"
    );
    assert!(
        has_line(46),
        "mutate frozen dataclass should error: {errs:?}"
    );
    assert!(has_line(51), "instantiate Protocol should error: {errs:?}");
    assert!(
        has_line(52),
        "isinstance non-runtime_checkable Protocol should error: {errs:?}"
    );
    assert!(
        has_line(56),
        "NamedTuple non-default after default should error: {errs:?}"
    );
    assert!(has_line(63), "mutate NamedTuple should error: {errs:?}");
    assert!(
        has_line(69),
        "instantiate abstract class should error: {errs:?}"
    );
}

#[test]
fn phase5_overloads_constructors_enums_tuples_typeddict_del_and_annotations() {
    let src = r#"
from enum import Enum
from typing import ClassVar, Final, NamedTuple, Never, ReadOnly, TypedDict, TypeIs, assert_never, assert_type, overload

@overload
def single_ov(x: int) -> int: ...

class BadInit:
    def __init__(self) -> int:
        return 1

class Color(Enum):
    RED = 1
    GREEN = 2

class BadColor(Color):
    BLUE = 3

class Pair(NamedTuple):
    x: int
    y: str

pt = Pair(1, "hi")
assert_type(pt[0], int)
assert_type(pt[1], str)

class ClosedTD(TypedDict, closed=True):
    a: int
    b: ReadOnly[str]

td: ClosedTD = {"a": 1, "b": "ok", "extra": 2}
del td["a"]
del td["b"]
td.pop("b")

def bad_final_param(x: Final[int]) -> ClassVar[str]:
    return "x"

def bad_type_is(x: int) -> TypeIs[str]:
    return False

bad_ann: 123 = 1
bad_call_ann: Pair = pt
bad_tuple: tuple[*tuple[int, ...], *tuple[str, ...]]

def check_never(x: int) -> Never:
    assert_never(x)
"#;
    let errs = error_codes(src, "test_phase5.py");
    let has_line = |ln: usize| errs.iter().any(|(l, _, _)| *l == ln);
    assert!(
        has_line(5),
        "single @overload without impl should error: {errs:?}"
    );
    assert!(has_line(9), "__init__ returning int should error: {errs:?}");
    assert!(
        has_line(16),
        "subclassing non-empty Enum should error: {errs:?}"
    );
    assert!(!has_line(24), "Pair[0] should be int: {errs:?}");
    assert!(!has_line(25), "Pair[1] should be str: {errs:?}");
    assert!(
        has_line(31),
        "extra key on closed TypedDict should error: {errs:?}"
    );
    assert!(
        has_line(32),
        "del required key on TypedDict should error: {errs:?}"
    );
    assert!(
        has_line(33),
        "del ReadOnly key on TypedDict should error: {errs:?}"
    );
    assert!(
        has_line(34),
        "pop ReadOnly key on TypedDict should error: {errs:?}"
    );
    assert!(
        has_line(36),
        "Final/ClassVar in function sig should error: {errs:?}"
    );
    assert!(
        has_line(39),
        "TypeIs[str] on int param should error: {errs:?}"
    );
    assert!(
        has_line(42),
        "literal 123 as type annotation should error: {errs:?}"
    );
    assert!(
        has_line(44),
        "multiple unbounded unpacks in tuple should error: {errs:?}"
    );
    assert!(has_line(47), "assert_never(int) should error: {errs:?}");
}

#[test]
fn waves1_to_4_pyrefly_variance_aliases_unpack_kwargs_typeddict_namedtuple() {
    let src = r#"
from typing import Generic, NamedTuple, NewType, NotRequired, Required, ReadOnly, TypeAliasType, TypeVar, TypedDict, Unpack, ClassVar, final

T = TypeVar("T")
T_co = TypeVar("T_co", covariant=True)
BadNT = NewType("Wrong", int)
BadBase = NewType("BadBase", int | str)
BadAlias = TypeAliasType("WrongAlias", list[T], type_params=(T,))

class BadCo(Generic[T_co]):
    def take(self, x: T_co) -> None:
        pass

class GoodBox(Generic[T]):
    def __init__(self, x: T) -> None:
        self.x = x

GoodBox[int]("wrong")

class TD(TypedDict):
    v1: Required[int]
    v2: NotRequired[str]

class BadTDMethod(TypedDict):
    a: int
    def foo(self) -> int:
        return 1

def kw_fn(**kwargs: Unpack[TD]) -> None:
    pass

kw_fn()
kw_fn(v1=1, v2="ok")
td_val: TD = {"v1": 2}
kw_fn(v1=1, **td_val)

class BadNTUnderscore(NamedTuple):
    _hidden: int

class BadNTMixin(NamedTuple, object):
    x: int

class P2(NamedTuple):
    x: int
    y: str

p = P2(1, "a")
bad_idx = p[5]
bad_neg = p[-5]

class BadCV(Generic[T]):
    c: ClassVar[T]

NonGen = int | str
bad_sub: NonGen[int]
bad_dict_ann: {"a": int}
"#;
    let errs = error_codes(src, "test_waves1_4.py");
    let has_line = |ln: usize| errs.iter().any(|(l, _, _)| *l == ln);
    assert!(has_line(6), "NewType name mismatch should error: {errs:?}");
    assert!(has_line(7), "NewType union base should error: {errs:?}");
    assert!(
        has_line(8),
        "TypeAliasType name mismatch should error: {errs:?}"
    );
    assert!(
        has_line(10),
        "covariant TypeVar in contravariant param should error: {errs:?}"
    );
    assert!(has_line(18), "GoodBox[int]('wrong') should error: {errs:?}");
    assert!(has_line(26), "method in TypedDict should error: {errs:?}");
    assert!(
        has_line(32),
        "kw_fn() missing required v1 should error: {errs:?}"
    );
    assert!(!has_line(33), "kw_fn(v1=1, v2='ok') should pass: {errs:?}");
    assert!(
        has_line(35),
        "kw_fn(v1=1, **td_val) duplicate key should error: {errs:?}"
    );
    assert!(
        has_line(38),
        "NamedTuple _hidden field should error: {errs:?}"
    );
    assert!(
        has_line(40),
        "NamedTuple mixin with object should error: {errs:?}"
    );
    assert!(has_line(48), "P2[5] OOB should error: {errs:?}");
    assert!(has_line(49), "P2[-5] OOB should error: {errs:?}");
    assert!(has_line(52), "ClassVar[T] should error: {errs:?}");
    assert!(has_line(55), "NonGen[int] should error: {errs:?}");
    assert!(
        has_line(56),
        "dict literal annotation in .py should error: {errs:?}"
    );
}
