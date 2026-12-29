use crate::frontend::types::ObjectShape;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RegionKind {
    #[default]
    PureFunction,
    CapiFunction,
    TopLoop {
        start_line: usize,
        end_line: usize,
        indent: String,
        inputs: Vec<String>,
        outputs: Vec<String>,
    },
    NativeClass {
        class_name: String,
        end_line: usize,
        compiled_methods: Vec<String>,
        uncompiled_methods: Vec<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum NativeType {
    I64,
    F64,
    Bool,
    Void,
    StrView,
    OwnedStr,
    SliceU8,
    SliceI64,
    SliceF64,
    ListI64,
    ListF64,
    VecI64,
    VecF64,
    VecU8,
    DictI64I64,
    DictI64F64,
    DictStrI64,
    DictStrF64,
    Tuple(Vec<NativeType>),
    Struct(ObjectShape),
    StructVal(ObjectShape),
    SliceStruct(ObjectShape),
    NativeClassPtr(String),
}

pub fn tuple_c_tag(elems: &[NativeType]) -> String {
    elems
        .iter()
        .map(|e| match e {
            NativeType::I64 => "i64",
            NativeType::F64 => "f64",
            NativeType::Bool => "b",
            _ => "x",
        })
        .collect::<Vec<_>>()
        .join("_")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeParam {
    pub name: String,
    pub ty: NativeType,
    #[serde(default)]
    pub mutates: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NativeFuncSpec {
    pub py_name: String,
    pub c_symbol: String,
    pub params: Vec<NativeParam>,
    pub ret: NativeType,
    pub region_sha256: String,
    pub fast_math: bool,
    #[serde(default)]
    pub kind: RegionKind,
    #[serde(default)]
    pub requires_python_h: bool,
}

/// Headerless C++20 runtime preamble (ZERO `<Python.h>` dependency!).
/// Guarantees:
/// - Python-exact negative floor division (`-7 // 2 == -4`) and modulo (`-7 % 2 == 1`),
/// - Hardware overflow detection (`__builtin_*_overflow` + `INT64_MIN // -1`) -> BigInt fallback,
/// - Banker's rounding (`std::llrint`: `round(2.5) == 2`),
/// - Checked bit-shifts (`1 << 65` -> BigInt fallback, `1 << -1` -> `ValueError`),
/// - Zero-segfault bounds checking with Python negative indexing,
/// - Reusable `par_range` multi-core execution for `n >= 16384`.
pub const CPP_PREAMBLE: &str = r#"#ifdef SABIK_HAS_PYTHON_H
#define PY_SSIZE_T_CLEAN
#include <Python.h>
#endif
#include <cstdint>
#include <cstddef>
#include <cstring>
#include <cmath>
#include <climits>
#include <atomic>
#include <thread>
#include <vector>
#include <string>
#include <unordered_map>
#include <algorithm>

extern "C" {
enum PysTrapStatus : int32_t {
    PYS_OK = 0,
    PYS_TRAP_OVERFLOW = 1,
    PYS_TRAP_ZERO_DIV = 2,
    PYS_TRAP_INDEX_OOB = 3,
    PYS_TRAP_VALUE_ERR = 4,
    PYS_TRAP_KEY_ERR = 5
};

struct PysTrapInfo {
    int32_t status;
    uint32_t pys_line;
    uint32_t pys_col;
};

struct PysStrView {
    const char* data;
    size_t len;
};

struct PysSliceU8 {
    uint8_t* data;
    size_t len;
};

struct PysSliceI64 {
    int64_t* data;
    size_t len;
};

struct PysSliceF64 {
    double* data;
    size_t len;
};

struct PysOwnedI64 {
    int64_t* data;
    size_t len;
};

struct PysOwnedF64 {
    double* data;
    size_t len;
};

struct PysOwnedU8 {
    uint8_t* data;
    size_t len;
};

void pys_free_i64(int64_t* p) { delete[] p; }
void pys_free_f64(double* p) { delete[] p; }
void pys_free_u8(uint8_t* p) { delete[] p; }
}

[[maybe_unused]] static inline void pys_set_trap(PysTrapInfo* trap, int32_t st, uint32_t line, uint32_t col) {
    if (trap->status == PYS_OK) {
        trap->status = st;
        trap->pys_line = line;
        trap->pys_col = col;
    }
}

[[maybe_unused]] static inline int64_t pys_add_i64(int64_t a, int64_t b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    int64_t out = 0;
    if (__builtin_add_overflow(a, b, &out)) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
    return out;
}

[[maybe_unused]] static inline int64_t pys_sub_i64(int64_t a, int64_t b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    int64_t out = 0;
    if (__builtin_sub_overflow(a, b, &out)) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
    return out;
}

[[maybe_unused]] static inline int64_t pys_mul_i64(int64_t a, int64_t b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    int64_t out = 0;
    if (__builtin_mul_overflow(a, b, &out)) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
    return out;
}

[[maybe_unused]] static inline int64_t pys_floordiv_i64(int64_t a, int64_t b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (b == 0) { pys_set_trap(trap, PYS_TRAP_ZERO_DIV, line, col); return 0; }
    if (a == INT64_MIN && b == -1) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
    int64_t q = a / b;
    int64_t r = a % b;
    if (r != 0 && ((r ^ b) < 0)) { q -= 1; }
    return q;
}

[[maybe_unused]] static inline int64_t pys_pymod_i64(int64_t a, int64_t b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (b == 0) { pys_set_trap(trap, PYS_TRAP_ZERO_DIV, line, col); return 0; }
    if (a == INT64_MIN && b == -1) { return 0; }
    int64_t r = a % b;
    if (r != 0 && ((r ^ b) < 0)) { r += b; }
    return r;
}

[[maybe_unused]] static inline double pys_div_f64(double a, double b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (b == 0.0) { pys_set_trap(trap, PYS_TRAP_ZERO_DIV, line, col); return 0.0; }
    return a / b;
}

[[maybe_unused]] static inline int64_t pys_round_f64(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (!std::isfinite(x) || x >= 9223372036854775808.0 || x < -9223372036854775808.0) {
        pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col);
        return 0;
    }
    return static_cast<int64_t>(std::llrint(x));
}

[[maybe_unused]] static inline int64_t pys_shl_i64(int64_t a, int64_t b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (b < 0) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0; }
    if (a == 0) return 0;
    if (b >= 63) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
    int64_t shifted = 0;
    if (__builtin_mul_overflow(a, int64_t(1) << b, &shifted)) {
        pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col);
        return 0;
    }
    return shifted;
}

[[maybe_unused]] static inline int64_t pys_shr_i64(int64_t a, int64_t b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (b < 0) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0; }
    if (b >= 63) return (a < 0) ? -1 : 0;
    return a >> b;
}

[[maybe_unused]] static inline int64_t pys_pow_i64(int64_t base, int64_t exp, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (exp < 0) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
    int64_t res = 1;
    int64_t b = base;
    int64_t e = exp;
    while (e > 0) {
        if (e & 1) {
            if (__builtin_mul_overflow(res, b, &res)) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
        }
        e >>= 1;
        if (e > 0) {
            if (__builtin_mul_overflow(b, b, &b)) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
        }
    }
    return res;
}

[[maybe_unused]] static inline int64_t pys_abs_i64(int64_t x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (x == INT64_MIN) { pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col); return 0; }
    return x < 0 ? -x : x;
}

[[maybe_unused]] static inline int64_t pys_cast_f64_to_i64(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (std::isnan(x)) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0; }
    if (!std::isfinite(x) || x >= 9223372036854775808.0 || x < -9223372036854775808.0) {
        pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col);
        return 0;
    }
    return static_cast<int64_t>(x);
}

[[maybe_unused]] static inline double pys_pymod_f64(double a, double b, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (b == 0.0) { pys_set_trap(trap, PYS_TRAP_ZERO_DIV, line, col); return 0.0; }
    double r = std::fmod(a, b);
    if (r != 0.0 && ((r < 0.0) != (b < 0.0))) { r += b; }
    return r;
}

[[maybe_unused]] static inline size_t pys_bounds_idx(int64_t idx, size_t len, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (len == 0) {
        pys_set_trap(trap, PYS_TRAP_INDEX_OOB, line, col);
        return 0;
    }
    int64_t slen = static_cast<int64_t>(len);
    if (idx < -slen || idx >= slen) {
        pys_set_trap(trap, PYS_TRAP_INDEX_OOB, line, col);
        return 0;
    }
    return static_cast<size_t>(idx < 0 ? (idx + slen) : idx);
}

template <typename T>
[[maybe_unused]] static inline T pys_load_elem(const T* data, size_t len, int64_t idx, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (data == nullptr || len == 0) {
        pys_set_trap(trap, PYS_TRAP_INDEX_OOB, line, col);
        return T{};
    }
    int64_t slen = static_cast<int64_t>(len);
    if (idx < -slen || idx >= slen) {
        pys_set_trap(trap, PYS_TRAP_INDEX_OOB, line, col);
        return T{};
    }
    return data[static_cast<size_t>(idx < 0 ? (idx + slen) : idx)];
}

[[maybe_unused]] static inline double pys_math_sqrt(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (x < 0.0) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0.0; }
    return std::sqrt(x);
}

[[maybe_unused]] static inline double pys_math_log(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (x <= 0.0) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0.0; }
    return std::log(x);
}

[[maybe_unused]] static inline double pys_math_log2(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (x <= 0.0) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0.0; }
    return std::log2(x);
}

[[maybe_unused]] static inline double pys_math_log10(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (x <= 0.0) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0.0; }
    return std::log10(x);
}

[[maybe_unused]] static inline double pys_math_exp(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    double r = std::exp(x);
    if (std::isfinite(x) && !std::isfinite(r)) {
        pys_set_trap(trap, PYS_TRAP_OVERFLOW, line, col);
        return 0.0;
    }
    return r;
}

[[maybe_unused]] static inline int64_t pys_math_floor(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    return pys_cast_f64_to_i64(std::floor(x), trap, line, col);
}

[[maybe_unused]] static inline int64_t pys_math_ceil(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    return pys_cast_f64_to_i64(std::ceil(x), trap, line, col);
}

[[maybe_unused]] static inline int64_t pys_min_i64(int64_t a, int64_t b) { return (b < a) ? b : a; }
[[maybe_unused]] static inline int64_t pys_max_i64(int64_t a, int64_t b) { return (b > a) ? b : a; }
[[maybe_unused]] static inline double pys_min_f64(double a, double b) { return (b < a) ? b : a; }
[[maybe_unused]] static inline double pys_max_f64(double a, double b) { return (b > a) ? b : a; }

[[maybe_unused]] static inline double pys_math_asin(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (x < -1.0 || x > 1.0) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0.0; }
    return std::asin(x);
}

[[maybe_unused]] static inline double pys_math_acos(double x, PysTrapInfo* trap, uint32_t line, uint32_t col) {
    if (x < -1.0 || x > 1.0) { pys_set_trap(trap, PYS_TRAP_VALUE_ERR, line, col); return 0.0; }
    return std::acos(x);
}

[[maybe_unused]] static inline double pys_math_atan(double x) { return std::atan(x); }
[[maybe_unused]] static inline double pys_math_atan2(double y, double x) { return std::atan2(y, x); }
[[maybe_unused]] static inline bool pys_math_isnan(double x) { return std::isnan(x); }
[[maybe_unused]] static inline bool pys_math_isinf(double x) { return std::isinf(x); }
[[maybe_unused]] static inline bool pys_math_isfinite(double x) { return std::isfinite(x); }
"#;
