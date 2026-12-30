; Identifiers and Sabik-specific keywords/prelude
(identifier) @variable

((identifier) @keyword
 (#eq? @keyword "interface"))

((identifier) @type.builtin
 (#any-of? @type.builtin
   "i64_array" "f64_array" "memoryview" "bytearray"
   "Any" "Optional" "Union" "Callable" "Final" "Annotated"
   "ClassVar" "InitVar" "Awaitable" "AsyncGenerator"
   "Literal" "Protocol" "Generic" "TypeVar" "TypeVarTuple" "Unpack"
   "ParamSpec" "Concatenate" "Required" "NotRequired" "Self"
   "TypeGuard" "TypeIs" "NewType" "Enum" "StrEnum" "IntEnum" "TypedDict"))

((identifier) @function.builtin
 (#any-of? @function.builtin
   "par_range" "parse_json" "schema_of"
   "abs" "all" "any" "bool" "bytes" "dict" "enumerate" "float"
   "int" "isinstance" "len" "list" "max" "min" "print" "range"
   "round" "set" "sorted" "str" "sum" "tuple" "type" "zip"))

((decorator
  (identifier) @attribute)
 (#any-of? @attribute "pure" "allow" "fast_math" "override" "overload" "dataclass" "dataclass_transform"))

(decorator
  "@" @attribute
  (identifier) @attribute)

(decorator
  "@" @attribute
  (call
    function: (identifier) @attribute))

; Function and class definitions
(function_definition
  name: (identifier) @function)

(class_definition
  name: (identifier) @type)

(call
  function: (identifier) @function)

(call
  function: (attribute
    attribute: (identifier) @function.method))

(type
  (identifier) @type)

(attribute
  attribute: (identifier) @property)

; Literals & comments
(comment) @comment
(string) @string
(integer) @number
(float) @number
(true) @boolean
(false) @boolean
(none) @constant.builtin

; Python keywords & operators
[
  "and"
  "as"
  "assert"
  "async"
  "await"
  "break"
  "case"
  "class"
  "continue"
  "def"
  "del"
  "elif"
  "else"
  "except"
  "finally"
  "for"
  "from"
  "global"
  "if"
  "import"
  "in"
  "is"
  "lambda"
  "match"
  "nonlocal"
  "not"
  "or"
  "pass"
  "raise"
  "return"
  "try"
  "while"
  "with"
  "yield"
] @keyword

[
  "+"
  "-"
  "*"
  "/"
  "//"
  "%"
  "**"
  "=="
  "!="
  "<"
  ">"
  "<="
  ">="
  "="
  "+="
  "-="
  "*="
  "/="
  "|"
  "&"
  "^"
  "~"
  "<<"
  ">>"
  "->"
  ":="
] @operator

[
  "("
  ")"
  "["
  "]"
  "{"
  "}"
] @punctuation.bracket

[
  ","
  "."
  ":"
  ";"
] @punctuation.delimiter
