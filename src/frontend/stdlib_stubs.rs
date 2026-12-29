use crate::frontend::stubs::ModuleExportStub;
use crate::frontend::types::{FunctionSig, MethodKind, ParamSig, PysType};
use std::collections::BTreeMap;

fn p(name: &str, ty: PysType, has_default: bool) -> ParamSig {
    ParamSig {
        name: name.to_string(),
        ty,
        has_default,
        is_kwonly: false,
    }
}

fn fn_sig(
    name: &str,
    params: Vec<ParamSig>,
    ret: PysType,
    is_variadic: bool,
    has_kwargs: bool,
) -> FunctionSig {
    FunctionSig {
        name: name.to_string(),
        params,
        return_type: ret,
        is_variadic,
        has_kwargs,
        vararg_ty: None,
        kwarg_ty: None,
        method_kind: MethodKind::Instance,
    }
}

fn insert_fn(
    stub: &mut ModuleExportStub,
    name: &str,
    params: Vec<ParamSig>,
    ret: PysType,
    is_variadic: bool,
    has_kwargs: bool,
) {
    stub.functions.insert(
        name.to_string(),
        fn_sig(name, params, ret, is_variadic, has_kwargs),
    );
}

fn insert_method(
    methods: &mut BTreeMap<String, FunctionSig>,
    name: &str,
    params: Vec<ParamSig>,
    ret: PysType,
    method_kind: MethodKind,
) {
    let mut sig = fn_sig(name, params, ret, false, false);
    sig.method_kind = method_kind;
    methods.insert(name.to_string(), sig);
}

/// Built-in compact stdlib stubs for 31 common Python standard library modules.
/// Local project files (`.pys`/`.pyi`/`.py`) always take precedence over these fallbacks.
pub fn builtin_stdlib_stub(module_name: &str) -> Option<ModuleExportStub> {
    let mut stub = ModuleExportStub::default();
    match module_name {
        "json" => {
            insert_fn(
                &mut stub,
                "loads",
                vec![p(
                    "s",
                    PysType::Union(vec![PysType::Str, PysType::Bytes]),
                    false,
                )],
                PysType::Any,
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "dumps",
                vec![p("obj", PysType::Any, false)],
                PysType::Str,
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "load",
                vec![p("fp", PysType::Any, false)],
                PysType::Any,
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "dump",
                vec![p("obj", PysType::Any, false), p("fp", PysType::Any, false)],
                PysType::NoneType,
                false,
                true,
            );
        }
        "math" => {
            for f in [
                "sqrt", "exp", "log", "log2", "log10", "sin", "cos", "tan", "asin", "acos", "atan",
                "fabs", "fmod", "degrees", "radians", "sinh", "cosh", "tanh",
            ] {
                insert_fn(
                    &mut stub,
                    f,
                    vec![p("x", PysType::Float, false)],
                    PysType::Float,
                    false,
                    false,
                );
            }
            for f in ["pow", "atan2", "hypot", "copysign"] {
                insert_fn(
                    &mut stub,
                    f,
                    vec![p("x", PysType::Float, false), p("y", PysType::Float, false)],
                    PysType::Float,
                    false,
                    false,
                );
            }
            for f in ["floor", "ceil", "trunc", "factorial"] {
                insert_fn(
                    &mut stub,
                    f,
                    vec![p("x", PysType::Float, false)],
                    PysType::Int,
                    false,
                    false,
                );
            }
            for f in ["gcd", "lcm"] {
                insert_fn(&mut stub, f, vec![], PysType::Int, true, false);
            }
            for f in ["isnan", "isinf", "isfinite"] {
                insert_fn(
                    &mut stub,
                    f,
                    vec![p("x", PysType::Float, false)],
                    PysType::Bool,
                    false,
                    false,
                );
            }
            insert_fn(
                &mut stub,
                "isclose",
                vec![p("a", PysType::Float, false), p("b", PysType::Float, false)],
                PysType::Bool,
                false,
                true,
            );
            for c in ["pi", "e", "tau", "inf", "nan"] {
                stub.variables.insert(c.to_string(), PysType::Float);
            }
        }
        "os" => {
            insert_fn(&mut stub, "getcwd", vec![], PysType::Str, false, false);
            insert_fn(
                &mut stub,
                "getenv",
                vec![
                    p("key", PysType::Str, false),
                    p(
                        "default",
                        PysType::Union(vec![PysType::Str, PysType::NoneType]),
                        true,
                    ),
                ],
                PysType::Union(vec![PysType::Str, PysType::NoneType]),
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "listdir",
                vec![p("path", PysType::Str, true)],
                PysType::List(Box::new(PysType::Str)),
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "makedirs",
                vec![
                    p("name", PysType::Str, false),
                    p("exist_ok", PysType::Bool, true),
                ],
                PysType::NoneType,
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "remove",
                vec![p("path", PysType::Str, false)],
                PysType::NoneType,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "rename",
                vec![p("src", PysType::Str, false), p("dst", PysType::Str, false)],
                PysType::NoneType,
                false,
                false,
            );
            insert_fn(&mut stub, "getpid", vec![], PysType::Int, false, false);
            insert_fn(
                &mut stub,
                "cpu_count",
                vec![],
                PysType::Union(vec![PysType::Int, PysType::NoneType]),
                false,
                false,
            );
            stub.variables.insert(
                "environ".to_string(),
                PysType::Dict(Box::new(PysType::Str), Box::new(PysType::Str)),
            );
            stub.variables.insert("sep".to_string(), PysType::Str);
            stub.variables.insert("linesep".to_string(), PysType::Str);
        }
        "os.path" => {
            insert_fn(
                &mut stub,
                "join",
                vec![p("a", PysType::Str, false)],
                PysType::Str,
                true,
                false,
            );
            insert_fn(
                &mut stub,
                "exists",
                vec![p("path", PysType::Str, false)],
                PysType::Bool,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "isfile",
                vec![p("path", PysType::Str, false)],
                PysType::Bool,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "isdir",
                vec![p("path", PysType::Str, false)],
                PysType::Bool,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "basename",
                vec![p("p", PysType::Str, false)],
                PysType::Str,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "dirname",
                vec![p("p", PysType::Str, false)],
                PysType::Str,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "abspath",
                vec![p("p", PysType::Str, false)],
                PysType::Str,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "splitext",
                vec![p("p", PysType::Str, false)],
                PysType::Tuple(vec![PysType::Str, PysType::Str]),
                false,
                false,
            );
        }
        "pathlib" => {
            let mut attrs = BTreeMap::new();
            attrs.insert("name".to_string(), PysType::Str);
            attrs.insert("stem".to_string(), PysType::Str);
            attrs.insert("suffix".to_string(), PysType::Str);
            attrs.insert("parent".to_string(), PysType::Class("Path".to_string()));
            attrs.insert(
                "suffixes".to_string(),
                PysType::List(Box::new(PysType::Str)),
            );
            let mut methods = BTreeMap::new();
            insert_method(
                &mut methods,
                "read_text",
                vec![
                    p("self", PysType::Class("Path".to_string()), false),
                    p("encoding", PysType::Str, true),
                ],
                PysType::Str,
                MethodKind::Instance,
            );
            insert_method(
                &mut methods,
                "write_text",
                vec![
                    p("self", PysType::Class("Path".to_string()), false),
                    p("data", PysType::Str, false),
                    p("encoding", PysType::Str, true),
                ],
                PysType::Int,
                MethodKind::Instance,
            );
            insert_method(
                &mut methods,
                "read_bytes",
                vec![p("self", PysType::Class("Path".to_string()), false)],
                PysType::Bytes,
                MethodKind::Instance,
            );
            insert_method(
                &mut methods,
                "write_bytes",
                vec![
                    p("self", PysType::Class("Path".to_string()), false),
                    p("data", PysType::Bytes, false),
                ],
                PysType::Int,
                MethodKind::Instance,
            );
            for b in ["exists", "is_file", "is_dir"] {
                insert_method(
                    &mut methods,
                    b,
                    vec![p("self", PysType::Class("Path".to_string()), false)],
                    PysType::Bool,
                    MethodKind::Instance,
                );
            }
            insert_method(
                &mut methods,
                "resolve",
                vec![p("self", PysType::Class("Path".to_string()), false)],
                PysType::Class("Path".to_string()),
                MethodKind::Instance,
            );
            insert_method(
                &mut methods,
                "mkdir",
                vec![
                    p("self", PysType::Class("Path".to_string()), false),
                    p("parents", PysType::Bool, true),
                    p("exist_ok", PysType::Bool, true),
                ],
                PysType::NoneType,
                MethodKind::Instance,
            );
            stub.classes.insert("Path".to_string(), attrs);
            stub.class_methods.insert("Path".to_string(), methods);
            insert_fn(
                &mut stub,
                "Path",
                vec![],
                PysType::Class("Path".to_string()),
                true,
                false,
            );
        }
        "re" => {
            let mut m_methods = BTreeMap::new();
            m_methods.insert(
                "group".to_string(),
                FunctionSig {
                    name: "group".to_string(),
                    params: vec![p("self", PysType::Class("Match".to_string()), false)],
                    return_type: PysType::Str,
                    is_variadic: true,
                    has_kwargs: false,
                    vararg_ty: Some(PysType::Any),
                    kwarg_ty: None,
                    method_kind: MethodKind::Instance,
                },
            );
            insert_method(
                &mut m_methods,
                "groups",
                vec![p("self", PysType::Class("Match".to_string()), false)],
                PysType::VarTuple(Box::new(PysType::Str)),
                MethodKind::Instance,
            );
            insert_method(
                &mut m_methods,
                "start",
                vec![p("self", PysType::Class("Match".to_string()), false)],
                PysType::Int,
                MethodKind::Instance,
            );
            insert_method(
                &mut m_methods,
                "end",
                vec![p("self", PysType::Class("Match".to_string()), false)],
                PysType::Int,
                MethodKind::Instance,
            );
            stub.classes.insert("Match".to_string(), BTreeMap::new());
            stub.class_methods.insert("Match".to_string(), m_methods);

            let opt_match =
                PysType::Union(vec![PysType::Class("Match".to_string()), PysType::NoneType]);
            insert_fn(
                &mut stub,
                "match",
                vec![
                    p("pattern", PysType::Str, false),
                    p("string", PysType::Str, false),
                ],
                opt_match.clone(),
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "search",
                vec![
                    p("pattern", PysType::Str, false),
                    p("string", PysType::Str, false),
                ],
                opt_match,
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "findall",
                vec![
                    p("pattern", PysType::Str, false),
                    p("string", PysType::Str, false),
                ],
                PysType::List(Box::new(PysType::Any)),
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "sub",
                vec![
                    p("pattern", PysType::Str, false),
                    p("repl", PysType::Any, false),
                    p("string", PysType::Str, false),
                ],
                PysType::Str,
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "split",
                vec![
                    p("pattern", PysType::Str, false),
                    p("string", PysType::Str, false),
                ],
                PysType::List(Box::new(PysType::Str)),
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "compile",
                vec![p("pattern", PysType::Str, false)],
                PysType::Class("Pattern".to_string()),
                false,
                true,
            );
            stub.classes.insert("Pattern".to_string(), BTreeMap::new());
            stub.class_methods
                .insert("Pattern".to_string(), BTreeMap::new());
        }
        "time" => {
            for f in ["time", "monotonic", "perf_counter", "process_time"] {
                insert_fn(&mut stub, f, vec![], PysType::Float, false, false);
            }
            for f in ["time_ns", "monotonic_ns", "perf_counter_ns"] {
                insert_fn(&mut stub, f, vec![], PysType::Int, false, false);
            }
            insert_fn(
                &mut stub,
                "sleep",
                vec![p("secs", PysType::Float, false)],
                PysType::NoneType,
                false,
                false,
            );
        }
        "datetime" => {
            for cls in ["datetime", "date", "timedelta", "timezone"] {
                stub.classes.insert(cls.to_string(), BTreeMap::new());
                stub.class_methods.insert(cls.to_string(), BTreeMap::new());
            }
            let mut dt_methods = BTreeMap::new();
            insert_method(
                &mut dt_methods,
                "now",
                vec![
                    p("cls", PysType::Class("datetime".to_string()), false),
                    p("tz", PysType::Any, true),
                ],
                PysType::Class("datetime".to_string()),
                MethodKind::ClassMethod,
            );
            insert_method(
                &mut dt_methods,
                "isoformat",
                vec![p("self", PysType::Class("datetime".to_string()), false)],
                PysType::Str,
                MethodKind::Instance,
            );
            insert_method(
                &mut dt_methods,
                "timestamp",
                vec![p("self", PysType::Class("datetime".to_string()), false)],
                PysType::Float,
                MethodKind::Instance,
            );
            stub.class_methods
                .insert("datetime".to_string(), dt_methods);
        }
        "hashlib" => {
            let mut h_methods = BTreeMap::new();
            insert_method(
                &mut h_methods,
                "hexdigest",
                vec![p("self", PysType::Class("Hash".to_string()), false)],
                PysType::Str,
                MethodKind::Instance,
            );
            insert_method(
                &mut h_methods,
                "digest",
                vec![p("self", PysType::Class("Hash".to_string()), false)],
                PysType::Bytes,
                MethodKind::Instance,
            );
            insert_method(
                &mut h_methods,
                "update",
                vec![
                    p("self", PysType::Class("Hash".to_string()), false),
                    p("data", PysType::Bytes, false),
                ],
                PysType::NoneType,
                MethodKind::Instance,
            );
            stub.classes.insert("Hash".to_string(), BTreeMap::new());
            stub.class_methods.insert("Hash".to_string(), h_methods);
            for f in ["sha256", "sha512", "sha1", "md5", "blake2b"] {
                insert_fn(
                    &mut stub,
                    f,
                    vec![p("data", PysType::Bytes, true)],
                    PysType::Class("Hash".to_string()),
                    false,
                    true,
                );
            }
        }
        "sys" => {
            stub.variables
                .insert("argv".to_string(), PysType::List(Box::new(PysType::Str)));
            stub.variables
                .insert("path".to_string(), PysType::List(Box::new(PysType::Str)));
            stub.variables.insert("platform".to_string(), PysType::Str);
            stub.variables.insert("version".to_string(), PysType::Str);
            insert_fn(
                &mut stub,
                "exit",
                vec![p("code", PysType::Any, true)],
                PysType::Never,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "getsizeof",
                vec![p("obj", PysType::Any, false)],
                PysType::Int,
                false,
                false,
            );
        }
        "collections" => {
            for cls in [
                "defaultdict",
                "Counter",
                "deque",
                "OrderedDict",
                "namedtuple",
            ] {
                stub.classes.insert(cls.to_string(), BTreeMap::new());
                stub.class_methods.insert(cls.to_string(), BTreeMap::new());
            }
        }
        "itertools" => {
            for f in [
                "chain",
                "product",
                "permutations",
                "combinations",
                "islice",
                "groupby",
                "repeat",
                "cycle",
                "count",
            ] {
                insert_fn(&mut stub, f, vec![], PysType::Any, true, true);
            }
        }
        "functools" => {
            for f in [
                "lru_cache",
                "cache",
                "wraps",
                "partial",
                "reduce",
                "cmp_to_key",
            ] {
                insert_fn(&mut stub, f, vec![], PysType::Any, true, true);
            }
        }
        "asyncio" => {
            insert_fn(
                &mut stub,
                "run",
                vec![p("main", PysType::Any, false)],
                PysType::Any,
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "sleep",
                vec![p("delay", PysType::Float, false)],
                PysType::Awaitable(Box::new(PysType::NoneType)),
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "gather",
                vec![],
                PysType::Awaitable(Box::new(PysType::List(Box::new(PysType::Any)))),
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "create_task",
                vec![p("coro", PysType::Any, false)],
                PysType::Class("Task".to_string()),
                false,
                true,
            );
            insert_fn(
                &mut stub,
                "wait_for",
                vec![
                    p("fut", PysType::Any, false),
                    p("timeout", PysType::optional(PysType::Float), true),
                ],
                PysType::Awaitable(Box::new(PysType::Any)),
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "to_thread",
                vec![p("func", PysType::Any, false)],
                PysType::Awaitable(Box::new(PysType::Any)),
                true,
                true,
            );
            for cls in ["Task", "Queue", "Lock", "Event", "Semaphore"] {
                stub.classes.insert(cls.to_string(), BTreeMap::new());
                insert_fn(
                    &mut stub,
                    cls,
                    vec![],
                    PysType::Class(cls.to_string()),
                    true,
                    true,
                );
            }
        }
        "logging" => {
            for fn_name in [
                "debug",
                "info",
                "warning",
                "error",
                "critical",
                "exception",
                "basicConfig",
            ] {
                insert_fn(&mut stub, fn_name, vec![], PysType::NoneType, true, true);
            }
            insert_fn(
                &mut stub,
                "getLogger",
                vec![p("name", PysType::optional(PysType::Str), true)],
                PysType::Class("Logger".to_string()),
                false,
                false,
            );
            let mut lm = BTreeMap::new();
            for m in ["debug", "info", "warning", "error", "critical", "exception"] {
                lm.insert(
                    m.to_string(),
                    fn_sig(
                        m,
                        vec![p("self", PysType::Class("Logger".to_string()), false)],
                        PysType::NoneType,
                        true,
                        true,
                    ),
                );
            }
            stub.classes.insert("Logger".to_string(), BTreeMap::new());
            stub.class_methods.insert("Logger".to_string(), lm);
        }
        "csv" => {
            insert_fn(
                &mut stub,
                "reader",
                vec![p("csvfile", PysType::Any, false)],
                PysType::Any,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "writer",
                vec![p("csvfile", PysType::Any, false)],
                PysType::Any,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "DictReader",
                vec![p("f", PysType::Any, false)],
                PysType::Any,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "DictWriter",
                vec![
                    p("f", PysType::Any, false),
                    p("fieldnames", PysType::Any, false),
                ],
                PysType::Any,
                true,
                true,
            );
        }
        "sqlite3" => {
            insert_fn(
                &mut stub,
                "connect",
                vec![p("database", PysType::Any, false)],
                PysType::Class("Connection".to_string()),
                true,
                true,
            );
            let mut cm = BTreeMap::new();
            insert_method(
                &mut cm,
                "execute",
                vec![
                    p("self", PysType::Class("Connection".to_string()), false),
                    p("sql", PysType::Str, false),
                ],
                PysType::Class("Cursor".to_string()),
                MethodKind::Instance,
            );
            insert_method(
                &mut cm,
                "commit",
                vec![p("self", PysType::Class("Connection".to_string()), false)],
                PysType::NoneType,
                MethodKind::Instance,
            );
            insert_method(
                &mut cm,
                "close",
                vec![p("self", PysType::Class("Connection".to_string()), false)],
                PysType::NoneType,
                MethodKind::Instance,
            );
            insert_method(
                &mut cm,
                "cursor",
                vec![p("self", PysType::Class("Connection".to_string()), false)],
                PysType::Class("Cursor".to_string()),
                MethodKind::Instance,
            );
            stub.classes
                .insert("Connection".to_string(), BTreeMap::new());
            stub.class_methods.insert("Connection".to_string(), cm);

            let mut cur_m = BTreeMap::new();
            insert_method(
                &mut cur_m,
                "fetchone",
                vec![p("self", PysType::Class("Cursor".to_string()), false)],
                PysType::Any,
                MethodKind::Instance,
            );
            insert_method(
                &mut cur_m,
                "fetchall",
                vec![p("self", PysType::Class("Cursor".to_string()), false)],
                PysType::List(Box::new(PysType::Any)),
                MethodKind::Instance,
            );
            insert_method(
                &mut cur_m,
                "execute",
                vec![
                    p("self", PysType::Class("Cursor".to_string()), false),
                    p("sql", PysType::Str, false),
                ],
                PysType::Class("Cursor".to_string()),
                MethodKind::Instance,
            );
            stub.classes.insert("Cursor".to_string(), BTreeMap::new());
            stub.class_methods.insert("Cursor".to_string(), cur_m);
        }
        "tempfile" => {
            insert_fn(&mut stub, "gettempdir", vec![], PysType::Str, false, false);
            insert_fn(&mut stub, "mkdtemp", vec![], PysType::Str, true, true);
            insert_fn(
                &mut stub,
                "TemporaryDirectory",
                vec![],
                PysType::Any,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "NamedTemporaryFile",
                vec![],
                PysType::Any,
                true,
                true,
            );
        }
        "shutil" => {
            for fn_name in ["copy", "copy2", "copytree", "move"] {
                insert_fn(
                    &mut stub,
                    fn_name,
                    vec![p("src", PysType::Any, false), p("dst", PysType::Any, false)],
                    PysType::Str,
                    true,
                    true,
                );
            }
            insert_fn(
                &mut stub,
                "rmtree",
                vec![p("path", PysType::Any, false)],
                PysType::NoneType,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "which",
                vec![p("cmd", PysType::Str, false)],
                PysType::optional(PysType::Str),
                true,
                true,
            );
        }
        "io" => {
            for cls in ["StringIO", "BytesIO"] {
                stub.classes.insert(cls.to_string(), BTreeMap::new());
                insert_fn(
                    &mut stub,
                    cls,
                    vec![p("initial_value", PysType::Any, true)],
                    PysType::Class(cls.to_string()),
                    false,
                    false,
                );
                let mut ms = BTreeMap::new();
                let val_ty = if cls == "StringIO" {
                    PysType::Str
                } else {
                    PysType::Bytes
                };
                insert_method(
                    &mut ms,
                    "getvalue",
                    vec![p("self", PysType::Class(cls.to_string()), false)],
                    val_ty.clone(),
                    MethodKind::Instance,
                );
                insert_method(
                    &mut ms,
                    "read",
                    vec![
                        p("self", PysType::Class(cls.to_string()), false),
                        p("size", PysType::Int, true),
                    ],
                    val_ty,
                    MethodKind::Instance,
                );
                insert_method(
                    &mut ms,
                    "write",
                    vec![
                        p("self", PysType::Class(cls.to_string()), false),
                        p("s", PysType::Any, false),
                    ],
                    PysType::Int,
                    MethodKind::Instance,
                );
                insert_method(
                    &mut ms,
                    "close",
                    vec![p("self", PysType::Class(cls.to_string()), false)],
                    PysType::NoneType,
                    MethodKind::Instance,
                );
                stub.class_methods.insert(cls.to_string(), ms);
            }
        }
        "uuid" => {
            stub.classes.insert("UUID".to_string(), BTreeMap::new());
            for fn_name in ["uuid1", "uuid4"] {
                insert_fn(
                    &mut stub,
                    fn_name,
                    vec![],
                    PysType::Class("UUID".to_string()),
                    true,
                    true,
                );
            }
            insert_fn(
                &mut stub,
                "UUID",
                vec![p("hex", PysType::optional(PysType::Str), true)],
                PysType::Class("UUID".to_string()),
                false,
                true,
            );
        }
        "decimal" => {
            stub.classes.insert("Decimal".to_string(), BTreeMap::new());
            insert_fn(
                &mut stub,
                "Decimal",
                vec![p("value", PysType::Any, true)],
                PysType::Class("Decimal".to_string()),
                false,
                false,
            );
            insert_fn(&mut stub, "getcontext", vec![], PysType::Any, false, false);
        }
        "base64" => {
            for fn_name in [
                "b64encode",
                "b64decode",
                "urlsafe_b64encode",
                "urlsafe_b64decode",
            ] {
                insert_fn(
                    &mut stub,
                    fn_name,
                    vec![p("s", PysType::Any, false)],
                    PysType::Bytes,
                    true,
                    true,
                );
            }
        }
        "urllib.parse" => {
            for fn_name in ["quote", "quote_plus", "unquote", "unquote_plus"] {
                insert_fn(
                    &mut stub,
                    fn_name,
                    vec![p("string", PysType::Str, false)],
                    PysType::Str,
                    true,
                    true,
                );
            }
            insert_fn(
                &mut stub,
                "urlencode",
                vec![p("query", PysType::Any, false)],
                PysType::Str,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "urlparse",
                vec![p("url", PysType::Str, false)],
                PysType::Any,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "urljoin",
                vec![
                    p("base", PysType::Str, false),
                    p("url", PysType::Str, false),
                ],
                PysType::Str,
                true,
                false,
            );
            insert_fn(
                &mut stub,
                "parse_qs",
                vec![p("qs", PysType::Str, false)],
                PysType::Dict(
                    Box::new(PysType::Str),
                    Box::new(PysType::List(Box::new(PysType::Str))),
                ),
                true,
                true,
            );
        }
        "urllib.request" => {
            insert_fn(
                &mut stub,
                "urlopen",
                vec![p("url", PysType::Any, false)],
                PysType::Any,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "Request",
                vec![p("url", PysType::Str, false)],
                PysType::Any,
                true,
                true,
            );
        }
        "http" => {
            stub.classes
                .insert("HTTPStatus".to_string(), BTreeMap::new());
            stub.classes
                .insert("HTTPMethod".to_string(), BTreeMap::new());
        }
        "http.client" => {
            stub.classes
                .insert("HTTPConnection".to_string(), BTreeMap::new());
            stub.classes
                .insert("HTTPSConnection".to_string(), BTreeMap::new());
            stub.classes
                .insert("HTTPResponse".to_string(), BTreeMap::new());
            insert_fn(
                &mut stub,
                "HTTPConnection",
                vec![p("host", PysType::Str, false)],
                PysType::Class("HTTPConnection".to_string()),
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "HTTPSConnection",
                vec![p("host", PysType::Str, false)],
                PysType::Class("HTTPSConnection".to_string()),
                true,
                true,
            );
        }
        "subprocess" => {
            insert_fn(
                &mut stub,
                "run",
                vec![p("args", PysType::Any, false)],
                PysType::Class("CompletedProcess".to_string()),
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "check_output",
                vec![p("args", PysType::Any, false)],
                PysType::Any,
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "call",
                vec![p("args", PysType::Any, false)],
                PysType::Int,
                true,
                true,
            );
            let mut cp_attrs = BTreeMap::new();
            cp_attrs.insert("returncode".to_string(), PysType::Int);
            cp_attrs.insert("stdout".to_string(), PysType::Any);
            cp_attrs.insert("stderr".to_string(), PysType::Any);
            stub.classes
                .insert("CompletedProcess".to_string(), cp_attrs);
        }
        "dataclasses" => {
            insert_fn(
                &mut stub,
                "dataclass",
                vec![p("cls", PysType::Any, true)],
                PysType::Any,
                true,
                true,
            );
            insert_fn(&mut stub, "field", vec![], PysType::Any, true, true);
            insert_fn(
                &mut stub,
                "asdict",
                vec![p("obj", PysType::Any, false)],
                PysType::Dict(Box::new(PysType::Str), Box::new(PysType::Any)),
                true,
                true,
            );
            insert_fn(
                &mut stub,
                "fields",
                vec![p("class_or_instance", PysType::Any, false)],
                PysType::VarTuple(Box::new(PysType::Any)),
                false,
                false,
            );
        }
        "copy" => {
            insert_fn(
                &mut stub,
                "copy",
                vec![p("x", PysType::Any, false)],
                PysType::Any,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "deepcopy",
                vec![p("x", PysType::Any, false)],
                PysType::Any,
                true,
                true,
            );
        }
        "random" => {
            insert_fn(&mut stub, "random", vec![], PysType::Float, false, false);
            insert_fn(
                &mut stub,
                "uniform",
                vec![p("a", PysType::Float, false), p("b", PysType::Float, false)],
                PysType::Float,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "randint",
                vec![p("a", PysType::Int, false), p("b", PysType::Int, false)],
                PysType::Int,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "seed",
                vec![p("a", PysType::Any, true)],
                PysType::NoneType,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "choice",
                vec![p("seq", PysType::Any, false)],
                PysType::Any,
                false,
                false,
            );
            insert_fn(
                &mut stub,
                "shuffle",
                vec![p("x", PysType::Any, false)],
                PysType::NoneType,
                false,
                false,
            );
        }
        _ => return None,
    }
    stub.sig_sha256 =
        crate::project::cache_db::sha256_hex(format!("stdlib:{module_name}").as_bytes());
    Some(stub)
}
