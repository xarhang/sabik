use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LiteralValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

impl LiteralValue {
    pub fn primitive_type(&self) -> PysType {
        match self {
            LiteralValue::Str(_) => PysType::Str,
            LiteralValue::Int(_) => PysType::Int,
            LiteralValue::Bool(_) => PysType::Bool,
        }
    }

    pub fn python_repr(&self) -> String {
        match self {
            LiteralValue::Str(s) => format!("{s:?}"),
            LiteralValue::Int(i) => i.to_string(),
            LiteralValue::Bool(b) => if *b { "True" } else { "False" }.to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProtocolShape {
    pub name: String,
    pub methods: BTreeMap<String, FunctionSig>,
    pub attrs: BTreeMap<String, PysType>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FieldSig {
    pub name: String,
    pub ty: PysType,
    pub has_default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub doc: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ObjectShape {
    /// Named `interface` (e.g. `User`) or synthesized inline ID (`_PysObj_<hash8>`).
    pub name: String,
    pub is_inline: bool,
    pub fields: Vec<FieldSig>,
}

impl ObjectShape {
    pub fn get_field(&self, key: &str) -> Option<&FieldSig> {
        self.fields.iter().find(|f| f.name == key)
    }

    pub fn is_all_native_scalars(&self) -> bool {
        !self.fields.is_empty()
            && self
                .fields
                .iter()
                .all(|f| matches!(f.ty, PysType::Int | PysType::Float | PysType::Bool))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ParamSig {
    pub name: String,
    pub ty: PysType,
    pub has_default: bool,
    #[serde(default)]
    pub is_kwonly: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MethodKind {
    #[default]
    Instance,
    ClassMethod,
    StaticMethod,
    Property,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FunctionSig {
    pub name: String,
    pub params: Vec<ParamSig>,
    pub return_type: PysType,
    pub is_variadic: bool,
    pub has_kwargs: bool,
    #[serde(default)]
    pub vararg_ty: Option<PysType>,
    #[serde(default)]
    pub kwarg_ty: Option<PysType>,
    #[serde(default)]
    pub method_kind: MethodKind,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum PysType {
    Int,
    Float,
    Bool,
    Str,
    Bytes,
    NoneType,
    Any,
    Unknown,
    Never,
    I64Array,
    F64Array,
    List(Box<PysType>),
    Sequence(Box<PysType>),
    Set(Box<PysType>),
    Dict(Box<PysType>, Box<PysType>),
    Tuple(Vec<PysType>),
    VarTuple(Box<PysType>),
    Union(Vec<PysType>),
    Callable {
        params: Vec<PysType>,
        ret: Box<PysType>,
        #[serde(default)]
        min_params: Option<usize>,
    },
    Awaitable(Box<PysType>),
    AsyncIterable(Box<PysType>),
    Literal(Vec<LiteralValue>),
    Protocol(ProtocolShape),
    Object(ObjectShape),
    Class(String),
    GenericClass(String, Vec<PysType>),
    NewType(String, Box<PysType>),
    Module(String),
    TypeVar(String),
    SelfType,
    ParamSpec(String),
    TypeGuard(Box<PysType>),
    TypeIs(Box<PysType>),
}

impl PysType {
    pub fn optional(inner: PysType) -> Self {
        Self::union(vec![inner, PysType::NoneType])
    }

    pub fn union(items: Vec<PysType>) -> Self {
        let mut flat: Vec<PysType> = Vec::new();
        for item in items {
            match item {
                PysType::Union(sub) => {
                    for s in sub {
                        if !flat.contains(&s) {
                            flat.push(s);
                        }
                    }
                }
                PysType::Never => {}
                other => {
                    if !flat.contains(&other) {
                        flat.push(other);
                    }
                }
            }
        }
        if flat.is_empty() {
            PysType::NoneType
        } else if flat.len() == 1 {
            flat.remove(0)
        } else {
            PysType::Union(flat)
        }
    }

    pub fn class_name(&self) -> Option<&str> {
        match self {
            PysType::Class(c) | PysType::GenericClass(c, _) => Some(c.as_str()),
            _ => None,
        }
    }

    pub fn is_optional(&self) -> bool {
        match self {
            PysType::NoneType => true,
            PysType::Union(items) => items.contains(&PysType::NoneType),
            _ => false,
        }
    }

    /// Remove `NoneType` after a `if x is not None:` narrowing check.
    pub fn strip_none(&self) -> PysType {
        self.subtract(&PysType::NoneType)
    }

    /// Remove a narrowed type variant from a Union (used for `else` / early-return narrowing).
    pub fn subtract(&self, removed: &PysType) -> PysType {
        match self {
            PysType::Union(items) => {
                let remaining: Vec<PysType> =
                    items.iter().filter(|t| *t != removed).cloned().collect();
                if remaining.is_empty() {
                    self.clone()
                } else {
                    PysType::union(remaining)
                }
            }
            other => other.clone(),
        }
    }

    pub fn is_numeric(&self) -> bool {
        match self {
            PysType::Int | PysType::Float | PysType::Bool => true,
            PysType::Literal(vals) => {
                !vals.is_empty()
                    && vals
                        .iter()
                        .all(|v| matches!(v, LiteralValue::Int(_) | LiteralValue::Bool(_)))
            }
            PysType::Union(items) => !items.is_empty() && items.iter().all(|t| t.is_numeric()),
            _ => false,
        }
    }

    pub fn contains_float(&self) -> bool {
        match self {
            PysType::Float => true,
            PysType::Union(items) => items.iter().any(|t| t.contains_float()),
            _ => false,
        }
    }

    pub fn is_native_scalar(&self) -> bool {
        matches!(self, PysType::Int | PysType::Float | PysType::Bool)
    }

    pub fn substitute(&self, bindings: &HashMap<String, PysType>) -> PysType {
        match self {
            PysType::TypeVar(name) => bindings.get(name).cloned().unwrap_or_else(|| self.clone()),
            PysType::GenericClass(name, args) => PysType::GenericClass(
                name.clone(),
                args.iter().map(|a| a.substitute(bindings)).collect(),
            ),
            PysType::List(a) => PysType::List(Box::new(a.substitute(bindings))),
            PysType::Sequence(a) => PysType::Sequence(Box::new(a.substitute(bindings))),
            PysType::Set(a) => PysType::Set(Box::new(a.substitute(bindings))),
            PysType::Dict(k, v) => PysType::Dict(
                Box::new(k.substitute(bindings)),
                Box::new(v.substitute(bindings)),
            ),
            PysType::Tuple(ts) => {
                PysType::Tuple(ts.iter().map(|t| t.substitute(bindings)).collect())
            }
            PysType::VarTuple(t) => PysType::VarTuple(Box::new(t.substitute(bindings))),
            PysType::Union(ts) => {
                PysType::union(ts.iter().map(|t| t.substitute(bindings)).collect())
            }
            PysType::Awaitable(a) => PysType::Awaitable(Box::new(a.substitute(bindings))),
            PysType::AsyncIterable(a) => PysType::AsyncIterable(Box::new(a.substitute(bindings))),
            PysType::TypeGuard(a) => PysType::TypeGuard(Box::new(a.substitute(bindings))),
            PysType::TypeIs(a) => PysType::TypeIs(Box::new(a.substitute(bindings))),
            PysType::Callable {
                params,
                ret,
                min_params,
            } => PysType::Callable {
                params: params.iter().map(|p| p.substitute(bindings)).collect(),
                ret: Box::new(ret.substitute(bindings)),
                min_params: *min_params,
            },
            other => other.clone(),
        }
    }

    /// Infer `TypeVar` bindings by matching a parameter type against a concrete argument type.
    pub fn unify_type_vars(
        param: &PysType,
        arg: &PysType,
        bindings: &mut HashMap<String, PysType>,
    ) {
        if matches!(arg, PysType::Any | PysType::Unknown | PysType::Never) {
            return;
        }
        match (param, arg) {
            (PysType::TypeVar(tv), concrete) => {
                if !bindings.contains_key(tv) {
                    bindings.insert(tv.clone(), concrete.clone());
                }
            }
            (PysType::List(p), PysType::List(a)) => Self::unify_type_vars(p, a, bindings),
            (PysType::Sequence(p), PysType::Sequence(a))
            | (PysType::Sequence(p), PysType::List(a))
            | (PysType::Sequence(p), PysType::Set(a))
            | (PysType::Sequence(p), PysType::VarTuple(a)) => Self::unify_type_vars(p, a, bindings),
            (PysType::Sequence(p), PysType::Tuple(as_)) => {
                for a in as_ {
                    Self::unify_type_vars(p, a, bindings);
                }
            }
            (PysType::Sequence(p), PysType::Str) => {
                Self::unify_type_vars(p, &PysType::Str, bindings);
            }
            (PysType::Sequence(p), PysType::Bytes) | (PysType::Sequence(p), PysType::I64Array) => {
                Self::unify_type_vars(p, &PysType::Int, bindings);
            }
            (PysType::Sequence(p), PysType::F64Array) => {
                Self::unify_type_vars(p, &PysType::Float, bindings);
            }
            (PysType::Sequence(p), PysType::Dict(ak, _)) => Self::unify_type_vars(p, ak, bindings),
            (PysType::Set(p), PysType::Set(a)) => Self::unify_type_vars(p, a, bindings),
            (PysType::Dict(pk, pv), PysType::Dict(ak, av)) => {
                Self::unify_type_vars(pk, ak, bindings);
                Self::unify_type_vars(pv, av, bindings);
            }
            (PysType::Tuple(ps), PysType::Tuple(as_)) if ps.len() == as_.len() => {
                for (p, a) in ps.iter().zip(as_.iter()) {
                    Self::unify_type_vars(p, a, bindings);
                }
            }
            (PysType::VarTuple(p), PysType::VarTuple(a)) => Self::unify_type_vars(p, a, bindings),
            (PysType::VarTuple(p), PysType::Tuple(as_)) => {
                for a in as_ {
                    Self::unify_type_vars(p, a, bindings);
                }
            }
            (PysType::GenericClass(p, pa), PysType::GenericClass(a, aa))
                if p == a && pa.len() == aa.len() =>
            {
                for (px, ax) in pa.iter().zip(aa.iter()) {
                    Self::unify_type_vars(px, ax, bindings);
                }
            }
            (PysType::Awaitable(p), PysType::Awaitable(a)) => Self::unify_type_vars(p, a, bindings),
            (PysType::AsyncIterable(p), PysType::AsyncIterable(a)) => {
                Self::unify_type_vars(p, a, bindings)
            }
            (PysType::Union(ps), a) => {
                for p in ps {
                    if matches!(p, PysType::TypeVar(_)) && !matches!(a, PysType::NoneType) {
                        Self::unify_type_vars(p, a, bindings);
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    pub fn contains_type_var(&self) -> bool {
        match self {
            PysType::TypeVar(_) => true,
            PysType::List(t)
            | PysType::Sequence(t)
            | PysType::Set(t)
            | PysType::VarTuple(t)
            | PysType::Awaitable(t)
            | PysType::AsyncIterable(t)
            | PysType::TypeGuard(t)
            | PysType::TypeIs(t) => t.contains_type_var(),
            PysType::Dict(k, v) => k.contains_type_var() || v.contains_type_var(),
            PysType::Tuple(ts) | PysType::Union(ts) | PysType::GenericClass(_, ts) => {
                ts.iter().any(|t| t.contains_type_var())
            }
            PysType::Callable { params, ret, .. } => {
                params.iter().any(|p| p.contains_type_var()) || ret.contains_type_var()
            }
            _ => false,
        }
    }

    /// Check whether a value of type `self` can be assigned/passed where `expected` is required.
    pub fn is_assignable_to(&self, expected: &PysType) -> bool {
        if matches!(self, PysType::Any | PysType::Unknown | PysType::Never)
            || matches!(expected, PysType::Any | PysType::Unknown)
            || matches!(expected, PysType::Class(c) if c == "object")
        {
            return true;
        }
        if self == expected {
            return true;
        }
        // Python subtyping: bool <: int, int <: float
        if matches!(self, PysType::Bool) && matches!(expected, PysType::Int | PysType::Float) {
            return true;
        }
        if matches!(self, PysType::Int) && matches!(expected, PysType::Float) {
            return true;
        }
        if matches!(
            expected,
            PysType::TypeVar(_) | PysType::ParamSpec(_) | PysType::SelfType
        ) || matches!(
            self,
            PysType::TypeVar(_) | PysType::ParamSpec(_) | PysType::SelfType
        ) {
            return true;
        }
        if matches!(self, PysType::TypeGuard(_) | PysType::TypeIs(_))
            && matches!(expected, PysType::Bool)
        {
            return true;
        }
        if matches!(self, PysType::Bool)
            && matches!(expected, PysType::TypeGuard(_) | PysType::TypeIs(_))
        {
            return true;
        }
        if let PysType::Union(exp_items) = expected {
            if let PysType::Union(src_items) = self {
                return src_items.iter().all(|s| s.is_assignable_to(expected));
            }
            return exp_items.iter().any(|e| self.is_assignable_to(e));
        }
        if let PysType::Union(src_items) = self {
            return src_items.iter().all(|s| s.is_assignable_to(expected));
        }

        match (self, expected) {
            (PysType::List(a), PysType::List(b)) => a.is_assignable_to(b),
            (PysType::Sequence(a), PysType::Sequence(b))
            | (PysType::List(a), PysType::Sequence(b))
            | (PysType::Set(a), PysType::Sequence(b))
            | (PysType::VarTuple(a), PysType::Sequence(b)) => a.is_assignable_to(b),
            (PysType::Tuple(elems), PysType::Sequence(b)) => {
                elems.iter().all(|e| e.is_assignable_to(b))
            }
            (PysType::Str, PysType::Sequence(b)) => PysType::Str.is_assignable_to(b),
            (PysType::Literal(vals), PysType::Sequence(b))
                if !vals.is_empty() && vals.iter().all(|v| matches!(v, LiteralValue::Str(_))) =>
            {
                PysType::Str.is_assignable_to(b)
            }
            (PysType::Bytes, PysType::Sequence(b)) | (PysType::I64Array, PysType::Sequence(b)) => {
                PysType::Int.is_assignable_to(b)
            }
            (PysType::F64Array, PysType::Sequence(b)) => PysType::Float.is_assignable_to(b),
            (PysType::Dict(k, _), PysType::Sequence(b)) => k.is_assignable_to(b),
            (PysType::Set(a), PysType::Set(b)) => a.is_assignable_to(b),
            (PysType::Dict(k1, v1), PysType::Dict(k2, v2)) => {
                k1.is_assignable_to(k2) && v1.is_assignable_to(v2)
            }
            (PysType::VarTuple(_), PysType::Tuple(b)) | (PysType::Tuple(_), PysType::Tuple(b))
                if b.len() == 1 && matches!(b[0], PysType::TypeVar(_)) =>
            {
                true
            }
            (PysType::Tuple(a), PysType::Tuple(b)) => {
                a.len() == b.len() && a.iter().zip(b.iter()).all(|(x, y)| x.is_assignable_to(y))
            }
            (PysType::VarTuple(a), PysType::VarTuple(b)) => a.is_assignable_to(b),
            (PysType::Tuple(elems), PysType::VarTuple(t)) => {
                elems.iter().all(|e| e.is_assignable_to(t))
            }
            // Structural compatibility between two ObjectShapes (interface or inline {k: T})
            (PysType::Object(src), PysType::Object(exp)) => {
                for f in &exp.fields {
                    match src.get_field(&f.name) {
                        Some(sf) => {
                            if !sf.ty.is_assignable_to(&f.ty) {
                                return false;
                            }
                        }
                        None => {
                            if !f.has_default && !f.ty.is_optional() {
                                return false;
                            }
                        }
                    }
                }
                true
            }
            // ObjectShape is structurally compatible with Dict[str, V] when all field types match V
            (PysType::Object(src), PysType::Dict(k, v)) => {
                matches!(**k, PysType::Str | PysType::Any)
                    && (matches!(**v, PysType::Any | PysType::Unknown)
                        || src.fields.iter().all(|f| f.ty.is_assignable_to(v)))
            }
            (PysType::Literal(src), PysType::Literal(exp)) => src.iter().all(|v| exp.contains(v)),
            (PysType::Literal(src), PysType::Str) => {
                src.iter().all(|v| matches!(v, LiteralValue::Str(_)))
            }
            (PysType::Literal(src), PysType::Int) => {
                src.iter().all(|v| matches!(v, LiteralValue::Int(_)))
            }
            (PysType::Literal(src), PysType::Float) => src
                .iter()
                .all(|v| matches!(v, LiteralValue::Int(_) | LiteralValue::Bool(_))),
            (PysType::Literal(src), PysType::Bool) => {
                src.iter().all(|v| matches!(v, LiteralValue::Bool(_)))
            }
            (PysType::Protocol(a), PysType::Protocol(b)) => a.name == b.name,
            (PysType::Callable { .. }, PysType::Callable { .. }) => true,
            (PysType::Class(_), PysType::Callable { .. })
            | (PysType::GenericClass(_, _), PysType::Callable { .. }) => true,
            (PysType::Awaitable(a), PysType::Awaitable(b)) => a.is_assignable_to(b),
            (PysType::AsyncIterable(a), PysType::AsyncIterable(b)) => a.is_assignable_to(b),
            (PysType::NewType(a, _), PysType::NewType(b, _)) => a == b,
            (PysType::NewType(_, base), other) => base.is_assignable_to(other),
            (PysType::Class(a), PysType::Class(b)) => a == b || b == "object" || b == "type",
            (PysType::GenericClass(a, aa), PysType::GenericClass(b, ba)) => {
                (a == b || b == "object")
                    && aa.len() == ba.len()
                    && aa.iter().zip(ba.iter()).all(|(x, y)| x.is_assignable_to(y))
            }
            (PysType::GenericClass(a, _), PysType::Class(b)) => {
                a == b || b == "object" || b == "type"
            }
            (PysType::Class(a), PysType::GenericClass(b, _)) => a == b,
            (PysType::Protocol(_), PysType::Class(b)) if b == "type" => true,
            _ => false,
        }
    }

    pub fn canonical_python_annotation(&self) -> String {
        match self {
            PysType::Int => "int".to_string(),
            PysType::Float => "float".to_string(),
            PysType::Bool => "bool".to_string(),
            PysType::Str => "str".to_string(),
            PysType::Bytes => "bytes".to_string(),
            PysType::NoneType => "None".to_string(),
            PysType::Any | PysType::Unknown => "Any".to_string(),
            PysType::Never => "Never".to_string(),
            PysType::I64Array => "array".to_string(),
            PysType::F64Array => "array".to_string(),
            PysType::List(t) => format!("list[{}]", t.canonical_python_annotation()),
            PysType::Sequence(t) => format!("Sequence[{}]", t.canonical_python_annotation()),
            PysType::Set(t) => format!("set[{}]", t.canonical_python_annotation()),
            PysType::Dict(k, v) => format!(
                "dict[{}, {}]",
                k.canonical_python_annotation(),
                v.canonical_python_annotation()
            ),
            PysType::Tuple(ts) => {
                let inner: Vec<String> =
                    ts.iter().map(|t| t.canonical_python_annotation()).collect();
                format!("tuple[{}]", inner.join(", "))
            }
            PysType::VarTuple(t) => format!("tuple[{}, ...]", t.canonical_python_annotation()),
            PysType::Union(ts) => {
                let inner: Vec<String> =
                    ts.iter().map(|t| t.canonical_python_annotation()).collect();
                inner.join(" | ")
            }
            PysType::Callable { params, ret, .. } => {
                let ps: Vec<String> = params
                    .iter()
                    .map(|p| p.canonical_python_annotation())
                    .collect();
                format!(
                    "Callable[[{}], {}]",
                    ps.join(", "),
                    ret.canonical_python_annotation()
                )
            }
            PysType::Awaitable(inner) => {
                format!("Awaitable[{}]", inner.canonical_python_annotation())
            }
            PysType::AsyncIterable(inner) => {
                format!("AsyncIterator[{}]", inner.canonical_python_annotation())
            }
            PysType::Literal(vals) => {
                let parts: Vec<String> = vals.iter().map(|v| v.python_repr()).collect();
                format!("Literal[{}]", parts.join(", "))
            }
            PysType::Protocol(proto) => proto.name.clone(),
            PysType::Object(shape) => shape.name.clone(),
            PysType::Class(name) => name.clone(),
            PysType::GenericClass(name, args) => {
                let inner: Vec<String> = args
                    .iter()
                    .map(|a| a.canonical_python_annotation())
                    .collect();
                format!("{name}[{}]", inner.join(", "))
            }
            PysType::NewType(name, _) => name.clone(),
            PysType::Module(_) => "Any".to_string(),
            PysType::TypeVar(name) => name.clone(),
            PysType::SelfType => "Self".to_string(),
            PysType::ParamSpec(name) => name.clone(),
            PysType::TypeGuard(inner) => {
                format!("TypeGuard[{}]", inner.canonical_python_annotation())
            }
            PysType::TypeIs(inner) => format!("TypeIs[{}]", inner.canonical_python_annotation()),
        }
    }
}

impl fmt::Display for PysType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PysType::I64Array => write!(f, "i64_array"),
            PysType::F64Array => write!(f, "f64_array"),
            PysType::Object(shape) if shape.is_inline => {
                let fields: Vec<String> = shape
                    .fields
                    .iter()
                    .map(|fd| format!("{}: {}", fd.name, fd.ty))
                    .collect();
                write!(f, "{{ {} }}", fields.join(", "))
            }
            other => write!(f, "{}", other.canonical_python_annotation()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct VarBinding {
    pub ty: PysType,
    pub is_explicit_annotation: bool,
    pub is_final: bool,
}

/// Lexical scope stack for type checking.
#[derive(Debug, Clone)]
pub struct TypeEnv {
    scopes: Vec<HashMap<String, VarBinding>>,
    pub interfaces: BTreeMap<String, ObjectShape>,
    pub functions: BTreeMap<String, FunctionSig>,
    pub classes: BTreeMap<String, BTreeMap<String, PysType>>,
    pub class_methods: BTreeMap<String, BTreeMap<String, FunctionSig>>,
    pub class_parents: BTreeMap<String, Vec<String>>,
    pub class_type_params: BTreeMap<String, Vec<String>>,
    pub protocols: BTreeMap<String, ProtocolShape>,
    pub dataclasses: BTreeMap<String, ObjectShape>,
    pub type_aliases: BTreeMap<String, PysType>,
    pub enums: BTreeMap<String, PysType>,
    pub overloads: HashMap<String, Vec<FunctionSig>>,
    pub class_method_overloads: HashMap<(String, String), Vec<FunctionSig>>,
}

impl TypeEnv {
    pub fn with_prelude() -> Self {
        let mut root = HashMap::new();
        // Auto-prelude builtins & typing constructs
        for builtin_fn in [
            "object",
            "NotImplemented",
            "Ellipsis",
            "print",
            "len",
            "range",
            "par_range",
            "enumerate",
            "zip",
            "min",
            "max",
            "sum",
            "abs",
            "round",
            "int",
            "float",
            "complex",
            "str",
            "bool",
            "bytes",
            "bytearray",
            "memoryview",
            "slice",
            "frozenset",
            "list",
            "dict",
            "set",
            "tuple",
            "isinstance",
            "issubclass",
            "type",
            "property",
            "classmethod",
            "staticmethod",
            "sorted",
            "reversed",
            "any",
            "all",
            "map",
            "filter",
            "open",
            "input",
            "repr",
            "ascii",
            "id",
            "hash",
            "ord",
            "chr",
            "hex",
            "bin",
            "oct",
            "pow",
            "divmod",
            "hasattr",
            "getattr",
            "setattr",
            "delattr",
            "callable",
            "iter",
            "next",
            "super",
            "globals",
            "locals",
            "vars",
            "dir",
            "format",
            "eval",
            "exec",
            "compile",
            "ValueError",
            "TypeError",
            "KeyError",
            "IndexError",
            "RuntimeError",
            "Exception",
            "BaseException",
            "ExceptionGroup",
            "BaseExceptionGroup",
            "ZeroDivisionError",
            "ArithmeticError",
            "OverflowError",
            "LookupError",
            "PermissionError",
            "FileNotFoundError",
            "OSError",
            "IOError",
            "ImportError",
            "ModuleNotFoundError",
            "AssertionError",
            "StopIteration",
            "StopAsyncIteration",
            "AttributeError",
            "NotImplementedError",
            "NameError",
            "UnboundLocalError",
            "SyntaxError",
            "UnicodeError",
            "UnicodeDecodeError",
            "UnicodeEncodeError",
            "MemoryError",
            "SystemExit",
            "KeyboardInterrupt",
            "GeneratorExit",
            "SystemError",
            "__import__",
            "Deque",
            "deque",
            "Warning",
            "UserWarning",
            "DeprecationWarning",
            "PendingDeprecationWarning",
            "SyntaxWarning",
            "RuntimeWarning",
            "FutureWarning",
            "ImportWarning",
            "UnicodeWarning",
            "BytesWarning",
            "EncodingWarning",
            "ResourceWarning",
            "EOFError",
            "UnicodeTranslateError",
            "BlockingIOError",
            "ChildProcessError",
            "BrokenPipeError",
            "ConnectionError",
            "ConnectionAbortedError",
            "ConnectionRefusedError",
            "ConnectionResetError",
            "ProcessLookupError",
            "FileExistsError",
            "IsADirectoryError",
            "NotADirectoryError",
            "PermissionError",
            "TimeoutError",
            "InterruptedError",
            "FloatingPointError",
            "IndentationError",
            "TabError",
            "UnboundLocalError",
            "ModuleNotFoundError",
            "RecursionError",
            "NotImplementedError",
            "ReferenceError",
            "BufferError",
            "EnvironmentError",
            "WindowsError",
            "__doc__",
            "__package__",
            "__spec__",
            "__loader__",
            "__builtins__",
            "__annotations__",
            "Any",
            "Optional",
            "Union",
            "Callable",
            "Final",
            "TypedDict",
            "Literal",
            "LiteralString",
            "NoReturn",
            "Protocol",
            "Generic",
            "TypeVar",
            "ParamSpec",
            "Concatenate",
            "Required",
            "NotRequired",
            "Self",
            "TypeGuard",
            "TypeIs",
            "TypeAlias",
            "TypeAliasType",
            "overload",
            "NewType",
            "Enum",
            "StrEnum",
            "IntEnum",
            "Awaitable",
            "AsyncGenerator",
            "AsyncIterable",
            "AsyncIterator",
            "Generator",
            "Iterable",
            "Iterator",
            "Sequence",
            "MutableSequence",
            "Mapping",
            "MutableMapping",
            "AbstractSet",
            "MutableSet",
            "FrozenSet",
            "Collection",
            "Container",
            "Hashable",
            "Sized",
            "Reversible",
            "SupportsInt",
            "SupportsFloat",
            "SupportsBytes",
            "SupportsAbs",
            "SupportsIndex",
            "TextIO",
            "BinaryIO",
            "IO",
            "Pattern",
            "Match",
            "cast",
            "assert_type",
            "reveal_type",
            "AnyStr",
            "get_args",
            "get_origin",
            "get_type_hints",
            "is_typeddict",
            "assert_never",
            "NamedTuple",
            "SupportsRound",
            "SupportsComplex",
            "TYPE_CHECKING",
            "TypeVarTuple",
            "Unpack",
            "Annotated",
            "ClassVar",
            "InitVar",
            "override",
            "dataclass_transform",
            "dataclass",
            "i64_array",
            "f64_array",
            "parse_json",
            "schema_of",
            "pure",
            "allow",
            "fast_math",
            "__name__",
            "__file__",
            "True",
            "False",
            "None",
        ] {
            root.insert(
                builtin_fn.to_string(),
                VarBinding {
                    ty: PysType::Any,
                    is_explicit_annotation: false,
                    is_final: false,
                },
            );
        }

        root.insert(
            "__debug__".to_string(),
            VarBinding {
                ty: PysType::Bool,
                is_explicit_annotation: true,
                is_final: true,
            },
        );
        root.insert(
            "__package__".to_string(),
            VarBinding {
                ty: PysType::optional(PysType::Str),
                is_explicit_annotation: true,
                is_final: false,
            },
        );
        root.insert(
            "__doc__".to_string(),
            VarBinding {
                ty: PysType::optional(PysType::Str),
                is_explicit_annotation: true,
                is_final: false,
            },
        );

        let mut class_parents: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (child, parent) in [
            ("Exception", "BaseException"),
            ("SystemExit", "BaseException"),
            ("KeyboardInterrupt", "BaseException"),
            ("GeneratorExit", "BaseException"),
            ("BaseExceptionGroup", "BaseException"),
            ("ValueError", "Exception"),
            ("TypeError", "Exception"),
            ("RuntimeError", "Exception"),
            ("AttributeError", "Exception"),
            ("AssertionError", "Exception"),
            ("StopIteration", "Exception"),
            ("StopAsyncIteration", "Exception"),
            ("NameError", "Exception"),
            ("SyntaxError", "Exception"),
            ("MemoryError", "Exception"),
            ("SystemError", "Exception"),
            ("LookupError", "Exception"),
            ("ArithmeticError", "Exception"),
            ("OSError", "Exception"),
            ("IOError", "OSError"),
            ("ImportError", "Exception"),
            ("ExceptionGroup", "Exception"),
            ("Warning", "Exception"),
            ("KeyError", "LookupError"),
            ("IndexError", "LookupError"),
            ("ZeroDivisionError", "ArithmeticError"),
            ("OverflowError", "ArithmeticError"),
            ("FileNotFoundError", "OSError"),
            ("PermissionError", "OSError"),
            ("ModuleNotFoundError", "ImportError"),
            ("NotImplementedError", "RuntimeError"),
            ("UnboundLocalError", "NameError"),
            ("UnicodeError", "ValueError"),
            ("UnicodeDecodeError", "UnicodeError"),
            ("UnicodeEncodeError", "UnicodeError"),
            ("UserWarning", "Warning"),
            ("DeprecationWarning", "Warning"),
            ("PendingDeprecationWarning", "Warning"),
            ("SyntaxWarning", "Warning"),
            ("RuntimeWarning", "Warning"),
            ("FutureWarning", "Warning"),
            ("ImportWarning", "Warning"),
            ("UnicodeWarning", "Warning"),
            ("BytesWarning", "Warning"),
            ("EncodingWarning", "Warning"),
            ("ResourceWarning", "Warning"),
            ("TextIO", "IO"),
            ("BinaryIO", "IO"),
            ("TextIO", "TextIOBase"),
            ("BinaryIO", "BufferedIOBase"),
            ("TextIOBase", "IOBase"),
            ("BufferedIOBase", "IOBase"),
            ("IOBase", "IO"),
            ("EOFError", "Exception"),
            ("FloatingPointError", "ArithmeticError"),
            ("UnboundLocalError", "NameError"),
            ("IndentationError", "SyntaxError"),
            ("TabError", "IndentationError"),
            ("ModuleNotFoundError", "ImportError"),
            ("RecursionError", "RuntimeError"),
            ("NotImplementedError", "RuntimeError"),
            ("ReferenceError", "Exception"),
            ("BufferError", "Exception"),
            ("ConnectionError", "OSError"),
            ("ConnectionAbortedError", "ConnectionError"),
            ("ConnectionRefusedError", "ConnectionError"),
            ("ConnectionResetError", "ConnectionError"),
            ("BrokenPipeError", "ConnectionError"),
            ("BlockingIOError", "OSError"),
            ("ChildProcessError", "OSError"),
            ("FileExistsError", "OSError"),
            ("IsADirectoryError", "OSError"),
            ("NotADirectoryError", "OSError"),
            ("PermissionError", "OSError"),
            ("ProcessLookupError", "OSError"),
            ("TimeoutError", "OSError"),
            ("InterruptedError", "OSError"),
            ("UnicodeTranslateError", "UnicodeError"),
        ] {
            class_parents.insert(child.to_string(), vec![parent.to_string()]);
        }

        Self {
            scopes: vec![root],
            interfaces: BTreeMap::new(),
            functions: BTreeMap::new(),
            classes: BTreeMap::new(),
            class_methods: BTreeMap::new(),
            class_parents,
            class_type_params: BTreeMap::new(),
            protocols: BTreeMap::new(),
            dataclasses: BTreeMap::new(),
            type_aliases: BTreeMap::new(),
            enums: BTreeMap::new(),
            overloads: HashMap::new(),
            class_method_overloads: HashMap::new(),
        }
    }

    /// Build a `TypeVar -> concrete_arg` substitution map for a specialized `GenericClass`.
    pub fn generic_subst_map(
        &self,
        class_name: &str,
        args: &[PysType],
    ) -> HashMap<String, PysType> {
        let mut map = HashMap::new();
        if let Some(params) = self.class_type_params.get(class_name) {
            for (p, a) in params.iter().zip(args.iter()) {
                map.insert(p.clone(), a.clone());
            }
        }
        map
    }

    /// Check assignability taking `StrEnum` / `IntEnum`, class inheritance, nested containers,
    /// and coinductive recursive type aliases into account.
    pub fn is_assignable(&self, actual: &PysType, expected: &PysType) -> bool {
        let mut seen = std::collections::HashSet::new();
        self.is_assignable_inner(actual, expected, &mut seen, 0)
    }

    fn coinductive_lhs_key(ty: &PysType) -> String {
        match ty {
            PysType::Str => "str".to_string(),
            PysType::Literal(vals) if vals.iter().all(|v| matches!(v, LiteralValue::Str(_))) => {
                "str".to_string()
            }
            PysType::Class(c) => format!("cls:{c}"),
            other => other.canonical_python_annotation(),
        }
    }

    fn is_assignable_inner(
        &self,
        actual: &PysType,
        expected: &PysType,
        seen: &mut std::collections::HashSet<(String, String)>,
        depth: usize,
    ) -> bool {
        if depth > 12 {
            return true;
        }
        if actual.is_assignable_to(expected) {
            return true;
        }
        if let PysType::Class(name) = expected {
            if let Some(proto) = self.protocols.get(name) {
                if self.is_assignable_inner(
                    actual,
                    &PysType::Protocol(proto.clone()),
                    seen,
                    depth + 1,
                ) {
                    return true;
                }
            }
            if let Some(al) = self.type_aliases.get(name) {
                let pair = (Self::coinductive_lhs_key(actual), format!("e:{name}"));
                if !seen.insert(pair.clone()) {
                    return true;
                }
                let ok = self.is_assignable_inner(actual, al, seen, depth + 1);
                seen.remove(&pair);
                if ok {
                    return true;
                }
            }
        }
        if let PysType::GenericClass(name, args) = expected {
            if let Some(al) = self.type_aliases.get(name) {
                let sm = self.generic_subst_map(name, args);
                let unfolded = al.substitute(&sm);
                let pair = (Self::coinductive_lhs_key(actual), format!("e:{name}"));
                if !seen.insert(pair.clone()) {
                    return true;
                }
                let ok = self.is_assignable_inner(actual, &unfolded, seen, depth + 1);
                seen.remove(&pair);
                if ok {
                    return true;
                }
            }
        }
        if let PysType::Class(name) = actual {
            if let Some(al) = self.type_aliases.get(name) {
                let pair = (format!("a:{name}"), expected.canonical_python_annotation());
                if !seen.insert(pair.clone()) {
                    return true;
                }
                let ok = self.is_assignable_inner(al, expected, seen, depth + 1);
                seen.remove(&pair);
                if ok {
                    return true;
                }
            }
            if let Some(val_ty) = self.enums.get(name) {
                return self.is_assignable_inner(val_ty, expected, seen, depth + 1);
            }
        }
        if let PysType::Union(src_items) = actual {
            return src_items
                .iter()
                .all(|s| self.is_assignable_inner(s, expected, seen, depth + 1));
        }
        if let PysType::Union(items) = expected {
            return items
                .iter()
                .any(|e| self.is_assignable_inner(actual, e, seen, depth + 1));
        }
        match (actual, expected) {
            (PysType::Class(cname), PysType::Protocol(proto)) => {
                self.missing_protocol_member(cname, proto).is_none()
            }
            (PysType::GenericClass(cname, _), PysType::Protocol(proto)) => {
                self.missing_protocol_member(cname, proto).is_none()
            }
            (PysType::Class(a), PysType::Class(b)) => self.is_subclass(a, b),
            (PysType::GenericClass(a, aa), PysType::GenericClass(b, ba)) => {
                if !self.is_subclass(a, b) {
                    return false;
                }
                if a == b && aa.len() == ba.len() {
                    aa.iter()
                        .zip(ba.iter())
                        .all(|(x, y)| self.is_assignable_inner(x, y, seen, depth + 1))
                } else {
                    aa.len() != ba.len()
                        || aa
                            .iter()
                            .zip(ba.iter())
                            .all(|(x, y)| self.is_assignable_inner(x, y, seen, depth + 1))
                }
            }
            (PysType::GenericClass(a, _), PysType::Class(b)) => self.is_subclass(a, b),
            (PysType::Class(a), PysType::GenericClass(b, _)) => self.is_subclass(a, b),
            (PysType::GenericClass(cname, args), PysType::Sequence(b)) => {
                if self.is_subclass(cname, "Sequence")
                    || self.is_subclass(cname, "Iterable")
                    || self.is_subclass(cname, "List")
                    || self.is_subclass(cname, "list")
                {
                    if let Some(first) = args.first() {
                        return self.is_assignable_inner(first, b, seen, depth + 1);
                    }
                    return true;
                }
                if let Some(iter_sig) = self.lookup_class_method(cname, "__iter__") {
                    let sm = self.generic_subst_map(cname, args);
                    let rt = iter_sig.return_type.substitute(&sm);
                    let elem = match &rt {
                        PysType::Sequence(a)
                        | PysType::List(a)
                        | PysType::Set(a)
                        | PysType::VarTuple(a) => (**a).clone(),
                        PysType::Any | PysType::Unknown => PysType::Any,
                        _ => return false,
                    };
                    return self.is_assignable_inner(&elem, b, seen, depth + 1);
                }
                false
            }
            (PysType::Class(a), PysType::Dict(_, _))
                if matches!(a.as_str(), "defaultdict" | "OrderedDict" | "Counter") =>
            {
                true
            }
            (PysType::List(a), PysType::List(b)) => self.is_assignable_inner(a, b, seen, depth + 1),
            (PysType::Sequence(a), PysType::Sequence(b))
            | (PysType::List(a), PysType::Sequence(b))
            | (PysType::Set(a), PysType::Sequence(b))
            | (PysType::VarTuple(a), PysType::Sequence(b)) => {
                self.is_assignable_inner(a, b, seen, depth + 1)
            }
            (PysType::Tuple(elems), PysType::Sequence(b)) => elems
                .iter()
                .all(|e| self.is_assignable_inner(e, b, seen, depth + 1)),
            (PysType::Str, PysType::Sequence(b)) => {
                self.is_assignable_inner(&PysType::Str, b, seen, depth + 1)
            }
            (PysType::Literal(vals), PysType::Sequence(b))
                if !vals.is_empty() && vals.iter().all(|v| matches!(v, LiteralValue::Str(_))) =>
            {
                self.is_assignable_inner(&PysType::Str, b, seen, depth + 1)
            }
            (PysType::Bytes, PysType::Sequence(b)) | (PysType::I64Array, PysType::Sequence(b)) => {
                self.is_assignable_inner(&PysType::Int, b, seen, depth + 1)
            }
            (PysType::F64Array, PysType::Sequence(b)) => {
                self.is_assignable_inner(&PysType::Float, b, seen, depth + 1)
            }
            (PysType::Dict(k, _), PysType::Sequence(b)) => {
                self.is_assignable_inner(k, b, seen, depth + 1)
            }
            (PysType::Class(cname), PysType::Sequence(b)) => {
                if self.is_subclass(cname, "Sequence")
                    || self.is_subclass(cname, "Iterable")
                    || self.is_subclass(cname, "List")
                    || self.is_subclass(cname, "list")
                {
                    return true;
                }
                if let Some(iter_sig) = self.lookup_class_method(cname, "__iter__") {
                    let elem = match &iter_sig.return_type {
                        PysType::Sequence(a)
                        | PysType::List(a)
                        | PysType::Set(a)
                        | PysType::VarTuple(a) => (**a).clone(),
                        PysType::Any | PysType::Unknown => PysType::Any,
                        _ => return false,
                    };
                    return self.is_assignable_inner(&elem, b, seen, depth + 1);
                }
                false
            }
            (PysType::Set(a), PysType::Set(b)) => self.is_assignable_inner(a, b, seen, depth + 1),
            (PysType::Dict(k1, v1), PysType::Dict(k2, v2)) => {
                self.is_assignable_inner(k1, k2, seen, depth + 1)
                    && self.is_assignable_inner(v1, v2, seen, depth + 1)
            }
            (PysType::Object(src), PysType::Dict(k, v)) => {
                self.is_assignable_inner(&PysType::Str, k, seen, depth + 1)
                    && src
                        .fields
                        .iter()
                        .all(|f| self.is_assignable_inner(&f.ty, v, seen, depth + 1))
            }
            (PysType::Object(src), PysType::Object(exp)) => {
                for f in &exp.fields {
                    match src.get_field(&f.name) {
                        Some(sf) => {
                            if !self.is_assignable_inner(&sf.ty, &f.ty, seen, depth + 1) {
                                return false;
                            }
                        }
                        None => {
                            if !f.has_default && !f.ty.is_optional() {
                                return false;
                            }
                        }
                    }
                }
                true
            }
            (PysType::VarTuple(_), PysType::Tuple(b)) | (PysType::Tuple(_), PysType::Tuple(b))
                if b.len() == 1 && matches!(b[0], PysType::TypeVar(_)) =>
            {
                true
            }
            (PysType::Tuple(a), PysType::Tuple(b)) => {
                a.len() == b.len()
                    && a.iter()
                        .zip(b.iter())
                        .all(|(x, y)| self.is_assignable_inner(x, y, seen, depth + 1))
            }
            (PysType::VarTuple(a), PysType::VarTuple(b)) => {
                self.is_assignable_inner(a, b, seen, depth + 1)
            }
            (PysType::Tuple(elems), PysType::VarTuple(t)) => elems
                .iter()
                .all(|e| self.is_assignable_inner(e, t, seen, depth + 1)),
            (PysType::Awaitable(a), PysType::Awaitable(b)) => {
                self.is_assignable_inner(a, b, seen, depth + 1)
            }
            (PysType::AsyncIterable(a), PysType::AsyncIterable(b)) => {
                self.is_assignable_inner(a, b, seen, depth + 1)
            }
            _ => false,
        }
    }

    pub fn is_subclass(&self, sub: &str, sup: &str) -> bool {
        let mut visited = std::collections::HashSet::new();
        self.is_subclass_inner(sub, sup, &mut visited)
    }

    fn is_subclass_inner<'a, 'b>(
        &'a self,
        sub: &'b str,
        sup: &str,
        visited: &mut std::collections::HashSet<&'b str>,
    ) -> bool
    where
        'a: 'b,
    {
        if sub == sup || sup == "object" {
            return true;
        }
        if !visited.insert(sub) {
            return false;
        }
        if let Some(parents) = self.class_parents.get(sub) {
            return parents
                .iter()
                .any(|p| self.is_subclass_inner(p, sup, visited));
        }
        false
    }

    pub fn lookup_class_method(&self, class_name: &str, method: &str) -> Option<&FunctionSig> {
        let mut visited = std::collections::HashSet::new();
        self.lookup_class_method_inner(class_name, method, &mut visited)
    }

    fn lookup_class_method_inner<'a, 'b>(
        &'a self,
        class_name: &'b str,
        method: &str,
        visited: &mut std::collections::HashSet<&'b str>,
    ) -> Option<&'a FunctionSig>
    where
        'a: 'b,
    {
        if !visited.insert(class_name) {
            return None;
        }
        if let Some(sig) = self
            .class_methods
            .get(class_name)
            .and_then(|m| m.get(method))
        {
            return Some(sig);
        }
        if let Some(parents) = self.class_parents.get(class_name) {
            for p in parents {
                if let Some(sig) = self.lookup_class_method_inner(p, method, visited) {
                    return Some(sig);
                }
            }
        }
        None
    }

    pub fn lookup_class_attr(&self, class_name: &str, attr: &str) -> Option<&PysType> {
        let mut visited = std::collections::HashSet::new();
        self.lookup_class_attr_inner(class_name, attr, &mut visited)
    }

    fn lookup_class_attr_inner<'a, 'b>(
        &'a self,
        class_name: &'b str,
        attr: &str,
        visited: &mut std::collections::HashSet<&'b str>,
    ) -> Option<&'a PysType>
    where
        'a: 'b,
    {
        if !visited.insert(class_name) {
            return None;
        }
        if let Some(ty) = self.classes.get(class_name).and_then(|m| m.get(attr)) {
            return Some(ty);
        }
        if let Some(parents) = self.class_parents.get(class_name) {
            for p in parents {
                if let Some(ty) = self.lookup_class_attr_inner(p, attr, visited) {
                    return Some(ty);
                }
            }
        }
        None
    }

    pub fn missing_protocol_member(
        &self,
        class_name: &str,
        proto: &ProtocolShape,
    ) -> Option<String> {
        for (attr, exp_ty) in &proto.attrs {
            match self.lookup_class_attr(class_name, attr) {
                Some(actual) if self.is_assignable(actual, exp_ty) => {}
                Some(actual) => {
                    return Some(format!(
                        "attribute '{attr}' has type '{actual}', expected '{exp_ty}'"
                    ));
                }
                None => return Some(format!("missing required attribute '{attr}: {exp_ty}'")),
            }
        }
        for (mname, msig) in &proto.methods {
            match self.lookup_class_method(class_name, mname) {
                Some(actual) => {
                    // Compare non-self params count & return type
                    let exp_p: Vec<&ParamSig> =
                        msig.params.iter().filter(|p| p.name != "self").collect();
                    let act_p: Vec<&ParamSig> =
                        actual.params.iter().filter(|p| p.name != "self").collect();
                    if act_p.len() < exp_p.len() {
                        return Some(format!(
                            "method '{mname}' accepts {} arg(s), Protocol '{}' requires {}",
                            act_p.len(),
                            proto.name,
                            exp_p.len()
                        ));
                    }
                    if !self.is_assignable(&actual.return_type, &msig.return_type) {
                        return Some(format!(
                            "method '{mname}' returns '{}', expected '{}'",
                            actual.return_type, msig.return_type
                        ));
                    }
                }
                None => return Some(format!("missing required method '{mname}'")),
            }
        }
        None
    }

    pub fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    pub fn pop_scope(&mut self) {
        if self.scopes.len() > 1 {
            self.scopes.pop();
        }
    }

    pub fn pop_scope_returning(&mut self) -> HashMap<String, VarBinding> {
        if self.scopes.len() > 1 {
            self.scopes.pop().unwrap_or_default()
        } else {
            HashMap::new()
        }
    }

    pub fn define(&mut self, name: impl Into<String>, binding: VarBinding) {
        if let Some(top) = self.scopes.last_mut() {
            top.insert(name.into(), binding);
        }
    }

    pub fn lookup(&self, name: &str) -> Option<&VarBinding> {
        for scope in self.scopes.iter().rev() {
            if let Some(b) = scope.get(name) {
                return Some(b);
            }
        }
        None
    }

    pub fn lookup_current_scope(&self, name: &str) -> Option<&VarBinding> {
        self.scopes.last().and_then(|s| s.get(name))
    }

    pub fn update_existing_var(&mut self, name: &str, new_ty: PysType) -> bool {
        for scope in self.scopes.iter_mut().rev() {
            if let Some(b) = scope.get_mut(name) {
                b.ty = new_ty;
                return true;
            }
        }
        false
    }
}
