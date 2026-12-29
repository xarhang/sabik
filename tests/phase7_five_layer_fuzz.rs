use sabik::ai::mcp_server::handle_mcp_request;
use sabik::backend_py::formatter::format_pys_source;
use sabik::codegen::cpp_gen::generate_cpp_regions;
use sabik::diagnostics::{apply_fix_patches, Diagnostic, ErrorCode, FixPatch};
use sabik::frontend::compile_source;
use sabik::frontend::preprocessor::preprocess_pys;
use sabik::lsp::server::{handle_lsp_message, LspState};
use sabik::source_map::SourceMap;
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn seeded(salt: u64) -> Self {
        let base = std::env::var("SABIK_FUZZ_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x5AB1_C0DE_2026_0007);
        Self(base ^ salt.wrapping_mul(0x9E37_79B9_7F4A_7C15))
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() as usize) % n
        }
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }

    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

fn fuzz_scale() -> usize {
    std::env::var("SABIK_FUZZ_SCALE")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&v| v > 0)
        .unwrap_or(1)
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("sabik_p7_{}_{}", tag, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn python_bin() -> &'static str {
    static BIN: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();
    BIN.get_or_init(|| {
        for cand in ["python3", "python"] {
            if Command::new(cand)
                .arg("--version")
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false)
            {
                return cand;
            }
        }
        "python3"
    })
}

fn py_compile_ok(path: &Path) -> Result<(), String> {
    let out = Command::new(python_bin())
        .args(["-m", "py_compile"])
        .arg(path)
        .output()
        .map_err(|e| e.to_string())?;
    if out.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&out.stderr).into_owned())
    }
}

// ============================================================================
// LAYER 0 — Deterministic Replay, False-Positive Filtering, Minimizer & PoC
// ============================================================================

fn fuzz_seed_value() -> u64 {
    std::env::var("SABIK_FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0x5AB1_C0DE_2026_0007)
}

fn delta_minimize_source<F: Fn(&str) -> Option<String>>(src: &str, check: &F) -> String {
    let mut current = src.to_string();

    // Phase A: line-level ddmin
    let mut lines: Vec<String> = current.split('\n').map(str::to_string).collect();
    let mut granularity = 2usize;
    while lines.len() >= 2 && granularity <= lines.len() * 2 {
        let chunk = lines.len().div_ceil(granularity).max(1);
        let mut reduced = false;
        let mut idx = 0usize;
        while idx < lines.len() {
            let end = (idx + chunk).min(lines.len());
            if idx == 0 && end == lines.len() {
                break;
            }
            let mut trial: Vec<String> = Vec::with_capacity(lines.len() - (end - idx));
            trial.extend_from_slice(&lines[..idx]);
            trial.extend_from_slice(&lines[end..]);
            let cand = trial.join("\n");
            if check(&cand).is_some() {
                lines = trial;
                current = cand;
                reduced = true;
                break;
            }
            idx = end;
        }
        if !reduced {
            granularity *= 2;
        }
    }

    // Phase B: char-level greedy shrink when small
    if current.chars().count() <= 400 {
        let mut changed = true;
        while changed && !current.is_empty() {
            changed = false;
            let chars: Vec<(usize, char)> = current.char_indices().collect();
            for (pos, &(byte_start, ch)) in chars.iter().enumerate() {
                let byte_end = if pos + 1 < chars.len() {
                    chars[pos + 1].0
                } else {
                    current.len()
                };
                if ch == '\n' && chars.len() == 1 {
                    continue;
                }
                let mut cand = String::with_capacity(current.len() - (byte_end - byte_start));
                cand.push_str(&current[..byte_start]);
                cand.push_str(&current[byte_end..]);
                if check(&cand).is_some() {
                    current = cand;
                    changed = true;
                    break;
                }
            }
        }
    }

    current
}

fn verify_and_emit_poc<F: Fn(&str) -> Option<String>>(
    poc_root: &Path,
    layer: &str,
    seed: u64,
    iter: usize,
    input: &str,
    check: &F,
) -> Option<PathBuf> {
    // Double-replay filter: non-reproducible / flaky candidates are NEVER reported as bugs
    let r1 = check(input)?;
    let r2 = check(input)?;
    let cat1 = r1.split(':').next().unwrap_or(&r1);
    let cat2 = r2.split(':').next().unwrap_or(&r2);
    if cat1 != cat2 {
        return None;
    }

    let minimized = delta_minimize_source(input, check);
    // Post-shrink double-replay confirmation
    let m1 = check(&minimized)?;
    let m2 = check(&minimized)?;
    if m1.split(':').next().unwrap_or(&m1) != m2.split(':').next().unwrap_or(&m2) {
        return None;
    }

    let bundle_dir = poc_root.join(format!("{layer}_s{seed}_i{iter}"));
    std::fs::create_dir_all(&bundle_dir).ok()?;
    std::fs::write(bundle_dir.join("repro.pys"), &minimized).ok()?;

    let verify_sh = format!(
        "#!/bin/sh\nset -eu\nDIR=$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\necho \"Replaying verified PoC ({layer}, seed={seed}, iter={iter})\"\nSABIK_FUZZ_SEED={seed} cargo test --test phase7_five_layer_fuzz -- --nocapture\n# Minimal input saved at: $DIR/repro.pys\n"
    );
    let vpath = bundle_dir.join("verify.sh");
    std::fs::write(&vpath, verify_sh).ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&vpath, std::fs::Permissions::from_mode(0o755));
    }

    let report = json!({
        "layer": layer,
        "seed": seed,
        "iteration": iter,
        "verified": true,
        "repro_runs": 2,
        "original_bytes": input.len(),
        "minimized_bytes": minimized.len(),
        "error": m1,
        "poc_file": "repro.pys",
        "verify_script": "verify.sh",
    });
    std::fs::write(
        bundle_dir.join("report.json"),
        serde_json::to_string_pretty(&report).unwrap_or_default(),
    )
    .ok()?;
    Some(bundle_dir)
}

#[test]
fn layer0_poc_minimizer_repro_and_false_positive_filter_verified() {
    let dir = temp_dir("l0_poc");

    // 1. False-positive rejection: flaky predicate triggers only on 1st call
    let flaky_count = std::cell::Cell::new(0usize);
    let flaky_res = verify_and_emit_poc(&dir, "layer_flaky", 42, 7, "x = 1\ny = 2\n", &|_| {
        let n = flaky_count.get() + 1;
        flaky_count.set(n);
        if n == 1 {
            Some("transient: blip".into())
        } else {
            None
        }
    });
    assert!(
        flaky_res.is_none(),
        "flaky non-reproducible candidate must be filtered out"
    );
    assert_eq!(
        std::fs::read_dir(&dir).map(|it| it.count()).unwrap_or(0),
        0,
        "filtered false positive must not write PoC bundle"
    );

    // 2. Deterministic bug minimization + 2x replay + PoC bundle verification
    let mut noisy = String::new();
    for i in 0..24 {
        noisy.push_str(&format!("# padding line {i} to be stripped by ddmin\n"));
    }
    noisy.push_str("def bad() -> int:\n    # BUG_TRIGGER\n    return 0\n");

    let check = |src: &str| -> Option<String> {
        src.contains("BUG_TRIGGER")
            .then(|| "deterministic: found BUG_TRIGGER".to_string())
    };
    let bundle = verify_and_emit_poc(&dir, "layer_det", 99, 12, &noisy, &check)
        .expect("deterministic trigger must emit verified PoC bundle");
    let repro_src = std::fs::read_to_string(bundle.join("repro.pys")).unwrap();
    let report: Value =
        serde_json::from_str(&std::fs::read_to_string(bundle.join("report.json")).unwrap())
            .unwrap();
    assert!(bundle.join("verify.sh").is_file());
    assert_eq!(report["verified"], true);
    assert_eq!(report["repro_runs"], 2);
    assert!(
        repro_src.len() < noisy.len() / 2,
        "expected ddmin shrink: {} vs {}",
        repro_src.len(),
        noisy.len()
    );
    assert!(
        check(&repro_src).is_some(),
        "minimized PoC must still trigger the exact bug: {repro_src:?}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn layer0_cli_fuzz_poc_dir_generates_runnable_verified_poc() {
    let dir = temp_dir("l0_cli_poc");

    // 1. Real edge-case bug (`1.0 / 0` -> ZeroDivisionError)
    let bad_file = dir.join("inv.pys");
    std::fs::write(
        &bad_file,
        "@pure\ndef inv(n: int) -> float:\n    return 1.0 / n\n",
    )
    .unwrap();
    let poc_out = dir.join("pocs_bad");
    let out = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["test"])
        .arg(&bad_file)
        .args(["--fuzz", "--json", "--poc-dir"])
        .arg(&poc_out)
        .output()
        .expect("run sabik test --fuzz --poc-dir");
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit code 1 for verified fuzz failure:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let rep: Value = serde_json::from_slice(&out.stdout).expect("valid fuzz json");
    assert_eq!(rep["flaky_filtered"], 0);
    let fail = rep["failures"][0].clone();
    assert_eq!(fail["verified"], true);
    assert_eq!(fail["repro_runs"], 2);
    let bundle = PathBuf::from(fail["poc_dir"].as_str().expect("poc_dir set"));
    assert!(bundle.join("repro.py").is_file());
    assert!(bundle.join("verify.sh").is_file());
    assert!(bundle.join("report.json").is_file());

    // Independently execute generated standalone PoC bundle
    let repro = Command::new(python_bin())
        .arg(bundle.join("repro.py"))
        .output()
        .expect("run standalone repro.py");
    let repro_stdout = String::from_utf8_lossy(&repro.stdout);
    assert!(
        repro.status.success() && repro_stdout.contains("POC_CONFIRMED"),
        "standalone PoC failed to confirm bug:\nstdout: {repro_stdout}\nstderr: {}",
        String::from_utf8_lossy(&repro.stderr)
    );

    // 2. Clean safe function -> ZERO failures and ZERO PoC bundles (no false positives)
    let ok_file = dir.join("safe.pys");
    std::fs::write(
        &ok_file,
        "@pure\ndef add_one(n: int) -> int:\n    return n + 1\n",
    )
    .unwrap();
    let poc_ok = dir.join("pocs_ok");
    let ok_out = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["test"])
        .arg(&ok_file)
        .args(["--fuzz", "--json", "--poc-dir"])
        .arg(&poc_ok)
        .output()
        .expect("run sabik test --fuzz on clean file");
    assert!(ok_out.status.success(), "clean file must pass --fuzz");
    let ok_rep: Value = serde_json::from_slice(&ok_out.stdout).expect("valid clean json");
    assert_eq!(ok_rep["failures"].as_array().unwrap().len(), 0);
    assert_eq!(ok_rep["flaky_filtered"], 0);
    assert!(!poc_ok.exists(), "clean file must not create PoC bundles");

    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// LAYER 1 — Frontend Mutation & Property Fuzzing
// ============================================================================

#[test]
fn layer1_mutation_fuzz_preprocessor_parser_sourcemap_formatter() {
    let seeds = [
        "interface User:\n    name: str\n    age: int\n    email: str | None = None\n",
        "def f(u: { name: str, age: int }) -> str:\n    return f\"{u['name']}:{u['age']:02d}\"\n",
        "def g(x: {\"from\": str, \"class\": int}) -> dict:\n    return {\"a\": x[\"from\"]}\n",
        "type Alias = int | str\n@overload\ndef h(x: int) -> int: ...\n@overload\ndef h(x: str) -> str: ...\ndef h(x: int | str) -> int | str:\n    return x\n",
        "@pure\ndef loop(n: int) -> int:\n    acc = 0\n    for i in par_range(n):\n        acc += i\n    return acc\n",
        "def utf8() -> str:\n    s = \"ສະບາຍດີ🚀🇱🇦\"\n    match s:\n        case \"a\":\n            return s\n        case _:\n            return f\"\"\"{s}\"\"\"\n",
        "interface A:\r\n    x: int\r\ndef p(raw: str) -> A:\r\n    return parse_json[A](raw)\r\n",
        "xs = {i: i * 2 for i in range(5)}\nys = {i for i in range(5)}\n",
        // Explicit regressions caught by 5-layer fuzzer:
        // (1) trailing standalone CR after CRLF shuffling, (2) `def-> str:` spacing before blank-line pass
        "interface A:\r\n    x: int\r",
        "    s = \"ສະບາຍດີ🚀🇱🇦\"\ndef-> str:\n    match s:\n        ca\n",
    ];
    let tokens = [
        "interface ",
        "def ",
        "class ",
        "match ",
        "case ",
        "{ ",
        " }",
        "[",
        "]",
        "(",
        ")",
        ": ",
        " -> ",
        " | ",
        "=",
        "\"\"\"",
        "'''",
        "f\"{",
        "}\"",
        "ສະບາຍດີ",
        "🚀",
        "🇱🇦",
        "\r\n",
        "\n    ",
        "\n",
        "\t",
        "\0",
        "\\",
        "# comment\n",
        "{\"from\": str}",
        "par_range(10)",
        "parse_json[User](s)",
        "schema_of[User]()",
        "type X = list[X]\n",
        "@pure\n",
        "@allow(\"net\")\n",
    ];

    let mut rng = Rng::seeded(0x1111);
    let iterations = 1500 * fuzz_scale();

    for it in 0..iterations {
        let mut s = (*rng.pick(&seeds)).to_string();
        let ops = 1 + rng.gen_range(6);
        for _ in 0..ops {
            let chars: Vec<(usize, char)> = s.char_indices().collect();
            match rng.gen_range(5) {
                0 => {
                    // Insert random token at char boundary
                    let tok = *rng.pick(&tokens);
                    let pos = if chars.is_empty() {
                        0
                    } else {
                        chars[rng.gen_range(chars.len())].0
                    };
                    s.insert_str(pos, tok);
                }
                1 => {
                    // Delete char span
                    if !chars.is_empty() {
                        let a = rng.gen_range(chars.len());
                        let b = (a + 1 + rng.gen_range(8)).min(chars.len());
                        let start = chars[a].0;
                        let end = if b < chars.len() { chars[b].0 } else { s.len() };
                        s.replace_range(start..end, "");
                    }
                }
                2 => {
                    // Shuffle two lines
                    let mut lines: Vec<&str> = s.split('\n').collect();
                    if lines.len() >= 2 {
                        let a = rng.gen_range(lines.len());
                        let b = rng.gen_range(lines.len());
                        lines.swap(a, b);
                        s = lines.join("\n");
                    }
                }
                3 => {
                    // Truncate at char boundary
                    if !chars.is_empty() {
                        let k = rng.gen_range(chars.len());
                        s.truncate(chars[k].0);
                    }
                }
                _ => {
                    // Splice with another seed
                    let other = *rng.pick(&seeds);
                    let o_chars: Vec<(usize, char)> = other.char_indices().collect();
                    if !o_chars.is_empty() {
                        let k = rng.gen_range(o_chars.len());
                        s.push_str(&other[..o_chars[k].0]);
                    }
                }
            }
        }

        // 1. Preprocessor must never panic and must preserve exact line count
        let pre = preprocess_pys(&s);
        assert_eq!(
            s.split('\n').count(),
            pre.lowered_source.split('\n').count(),
            "line count drift at iter {it}:\nSRC: {s:?}\nOUT: {:?}",
            pre.lowered_source
        );

        // 2. SourceMap must never panic on char boundaries
        let sm = SourceMap::from_source(&s);
        for (bi, _) in s.char_indices().step_by(7.max(s.len() / 8 + 1)) {
            let p = sm.byte_to_pos(&s, bi);
            let _ = sm.pos_to_byte(&s, p);
        }

        // 3. Frontend compile_source (.pys strict + .py compat) must never panic
        let res_pys = compile_source(Path::new("fuzz.pys"), &s, true);
        let _ = apply_fix_patches(&s, &res_pys.diagnostics);
        let _ = compile_source(Path::new("fuzz.py"), &s, false);

        // 4. Formatter must never panic and must be strictly idempotent
        let f1 = format_pys_source(&s);
        let f2 = format_pys_source(&f1);
        if f1 != f2 {
            let poc_note = if let Ok(poc_root) = std::env::var("SABIK_FUZZ_POC_DIR") {
                let seed = fuzz_seed_value();
                verify_and_emit_poc(Path::new(&poc_root), "layer1_fmt", seed, it, &s, &|cand| {
                    let a = format_pys_source(cand);
                    let b = format_pys_source(&a);
                    (a != b).then(|| "fmt_non_idempotent: format(format(x)) != format(x)".into())
                })
                .map(|p| format!("\nVerified minimized PoC saved to: {}", p.display()))
                .unwrap_or_default()
            } else {
                String::new()
            };
            assert_eq!(
                f1, f2,
                "formatter not idempotent at iter {it} (seed={}):{poc_note}\nSRC:\n{s}\nF1:\n{f1}\nF2:\n{f2}",
                fuzz_seed_value()
            );
        }
    }
}

#[test]
fn layer1_inline_object_vs_dict_and_comprehension_adversarial() {
    let cases = [
        // Inline object annotation with runtime dict default and return
        r#"def echo(u: { name: str, age: int } = {"name": "a", "age": 1}) -> { name: str, age: int }:
    return {"name": u["name"], "age": u["age"] + 1}
"#,
        // Nested inline object + list + dict/set comprehensions + PEP 701 f-string
        r#"def build(x: { user: { id: int }, tags: list[str] }) -> dict[str, int]:
    d = {t: x["user"]["id"] for t in x["tags"]}
    s = {len(t) for t in x["tags"]}
    msg = f"count={len(s)} uid={x['user']['id']:04d}"
    assert len(msg) > 0
    return d
"#,
        // String-keyed inline object with Python keywords
        r#"def parse_kw(payload: {"from": str, "class": int}) -> str:
    return f"{payload['from']}:{payload['class']}"
"#,
        // Multiline inline object annotation
        r#"def multi(
    p: {
        x: int,
        y: int,
    },
) -> int:
    return p["x"] + p["y"]
"#,
    ];

    let dir = temp_dir("l1_adv");
    for (idx, src) in cases.iter().enumerate() {
        let pre = preprocess_pys(src);
        assert_eq!(
            src.split('\n').count(),
            pre.lowered_source.split('\n').count(),
            "case {idx} line count drift"
        );
        let res = compile_source(Path::new("adv.pys"), src, true);
        let errs: Vec<_> = res
            .diagnostics
            .iter()
            .filter(|d| d.severity == sabik::diagnostics::Severity::Error)
            .collect();
        assert!(
            errs.is_empty(),
            "case {idx} unexpected errors: {errs:?}\nsrc:\n{src}"
        );
        let f1 = format_pys_source(src);
        let f2 = format_pys_source(&f1);
        assert_eq!(f1, f2, "case {idx} fmt not idempotent");

        let emit_path = dir.join(format!("adv_{idx}.py"));
        std::fs::write(&emit_path, &pre.lowered_source).unwrap();
        py_compile_ok(&emit_path).unwrap_or_else(|e| {
            panic!(
                "case {idx} emitted invalid Python: {e}\n{}",
                pre.lowered_source
            )
        });
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// LAYER 2 — Grammar-Guided Type Checker, Cyclic Types & Soundness Fuzzing
// ============================================================================

#[test]
fn layer2_cyclic_types_and_deep_nesting_never_overflow_stack() {
    let cyclic_cases = [
        // Self-inheriting class
        r#"class A(A):
    x: int = 1

def f(a: A) -> int:
    b = isinstance(a, object)
    c = a.missing_attr
    return a[0] + int(b) + int(c)
"#,
        // Mutual 2-cycle inheritance
        r#"class A(B):
    pass

class B(A):
    pass

def f(a: A, b: B) -> int:
    x = a.foo()
    y = b / 2
    z = a[0]
    w: A = b
    return 0
"#,
        // 3-cycle inheritance with overload & method lookup
        r#"class A(B):
    pass

class B(C):
    pass

class C(A):
    pass

def f(a: A) -> int:
    return a.bar(1)
"#,
        // Cyclic PEP 695 type aliases
        r#"type A = B
type B = A
type SelfList = list[SelfList]
type Tree = int | list[Tree] | dict[str, Tree]

def f(x: A, y: SelfList, t: Tree) -> int:
    return 1
"#,
        // Cyclic interface / TypedDict / Protocol
        r#"interface Node:
    value: int
    next: Node | None = None

class P(Protocol):
    def clone(self) -> P: ...

class TD(TypedDict):
    self_ref: TD | None

def f(n: Node, p: P, td: TD) -> int:
    return n["value"]
"#,
        // Deeply nested generic annotation
        &format!(
            "def deep(x: {}int{}) -> int:\n    return 0\n",
            "list[".repeat(40),
            "]".repeat(40)
        ),
    ];

    for (idx, src) in cyclic_cases.iter().enumerate() {
        let src_owned = src.to_string();
        let handle = std::thread::Builder::new()
            .name(format!("cyclic-{idx}"))
            .stack_size(2 * 1024 * 1024)
            .spawn(move || {
                let res = compile_source(Path::new("cyclic.pys"), &src_owned, true);
                let _ = res.diagnostics.len();
            })
            .expect("spawn cyclic test thread");
        handle
            .join()
            .unwrap_or_else(|_| panic!("cyclic case {idx} panicked or overflowed stack"));
    }
}

#[test]
fn layer2_grammar_guided_soundness_effects_and_par_range_fuzz() {
    let mut rng = Rng::seeded(0x2222);
    let scale = fuzz_scale();

    // 1. Grammar-guided valid/semi-valid strict programs
    let mut types = vec![
        "int",
        "float",
        "str",
        "bool",
        "int | None",
        "list[int]",
        "dict[str, int]",
    ];
    types.push("Literal['a', 'b']");
    for i in 0..(200 * scale) {
        let t1 = *rng.pick(&types);
        let t2 = *rng.pick(&types);
        let body = match rng.gen_range(6) {
            0 => format!(
                "def fn_{i}(x: {t1}, y: {t2}) -> Any:\n    if x is None:\n        return y\n    if isinstance(x, int):\n        return x + 1\n    return x\n"
            ),
            1 => format!(
                "class Color(Enum):\n    R = 1\n    G = 2\ndef fn_{i}(c: Color) -> int:\n    match c:\n        case Color.R:\n            return 1\n        case Color.G:\n            return 2\n"
            ),
            2 => format!(
                "class Base:\n    def me(self) -> Self:\n        return self\nclass Sub(Base):\n    pass\ndef fn_{i}(s: Sub) -> Sub:\n    return s.me()\n"
            ),
            3 => format!(
                "def is_i(v: Any) -> TypeIs[int]:\n    return isinstance(v, int)\ndef fn_{i}(v: int | str) -> int:\n    if is_i(v):\n        return v + 1\n    return len(v)\n"
            ),
            4 => format!(
                "class Cfg(TypedDict, total=False):\n    host: Required[str]\n    port: NotRequired[int]\ndef fn_{i}(c: Cfg) -> str:\n    return c['host']\n"
            ),
            _ => format!(
                "@overload\ndef ov_{i}(x: int) -> int: ...\n@overload\ndef ov_{i}(x: str) -> str: ...\ndef ov_{i}(x: int | str) -> int | str:\n    return x\ndef fn_{i}(a: int, b: str) -> int:\n    return ov_{i}(a) + len(ov_{i}(b))\n"
            ),
        };
        let res = compile_source(Path::new("g.pys"), &body, true);
        let _ = format_pys_source(&body);
        if res.diagnostics.is_empty() {
            // Valid programs must preprocess cleanly
            let pre = preprocess_pys(&body);
            assert_eq!(body.lines().count(), pre.lowered_source.lines().count());
        }
    }

    // 2. Adversarial @pure bypass fuzz — EVERY case must emit E011!
    let pure_bypasses = [
        "@pure\ndef bad() -> str:\n    f = open\n    return f('x').read()\n",
        "@pure\ndef bad() -> None:\n    import os\n    _ = [os.getenv('PATH') for _ in range(1)]\n",
        "@pure\ndef bad() -> str:\n    import os\n    return f\"{os.getenv('HOME')}\"\n",
        "@pure\ndef bad() -> int:\n    return eval('1+1')\n",
        "def h3() -> str:\n    import os\n    return os.environ.get('X', '')\ndef h2() -> str:\n    return h3()\ndef h1() -> str:\n    return h2()\n@pure\ndef bad() -> str:\n    return h1()\n",
        "@allow(\"fs_read\")\ndef bad() -> None:\n    import socket\n    socket.socket()\n",
        "@pure\ndef bad() -> int:\n    import subprocess\n    return subprocess.call(['true'])\n",
        "@pure\ndef bad() -> int:\n    import ctypes\n    return ctypes.sizeof(ctypes.c_int)\n",
        "@pure\ndef bad() -> str:\n    fn = lambda: open('x').read()\n    return fn()\n",
    ];
    for (idx, src) in pure_bypasses.iter().enumerate() {
        let res = compile_source(Path::new("pure_bypass.pys"), src, true);
        assert!(
            res.diagnostics.iter().any(|d| d.code == ErrorCode::E011),
            "pure bypass #{idx} failed to emit E011!\nsrc:\n{src}\ndiags: {:?}",
            res.diagnostics
        );
    }

    // 3. Adversarial par_range race fuzz — EVERY case must emit E012!
    let par_races = [
        "@pure\ndef bad(out: i64_array, n: int) -> int:\n    for i in par_range(n):\n        out[i + 1] = i\n    return 0\n",
        "@pure\ndef bad(out: i64_array, n: int) -> int:\n    j = 0\n    for i in par_range(n):\n        out[j] = i\n    return 0\n",
        "@pure\ndef bad(n: int) -> float:\n    acc = 0.0\n    for i in par_range(n):\n        acc += float(i)\n    return acc\n",
        "@pure\ndef bad(n: int) -> int:\n    total = 0\n    for i in par_range(n):\n        match i:\n            case 0:\n                total = 1\n            case _:\n                total = 2\n    return total\n",
        "@pure\ndef bad(n: int) -> int:\n    k = 0\n    for i in par_range(n):\n        while k < 1:\n            k = 1\n    return k\n",
        "def mutate(a: i64_array, i: int) -> int:\n    a[0] = i\n    return i\n@pure\ndef bad(out: i64_array, n: int) -> int:\n    for i in par_range(n):\n        mutate(out, i)\n    return 0\n",
        "@pure\ndef bad(n: int) -> int:\n    acc = 0\n    for i in par_range(n):\n        acc = acc * 2 + i\n    return acc\n",
    ];
    for (idx, src) in par_races.iter().enumerate() {
        let res = compile_source(Path::new("par_race.pys"), src, true);
        assert!(
            res.diagnostics.iter().any(|d| d.code == ErrorCode::E012),
            "par_range race #{idx} failed to emit E012!\nsrc:\n{src}\ndiags: {:?}",
            res.diagnostics
        );
    }
}

// ============================================================================
// LAYER 3 — Differential C++20 Codegen + Dual-Compiler Sanitizers
// ============================================================================

#[test]
fn layer3_differential_cpp20_vs_cpython_extended_fuzz() {
    if sabik::codegen::compiler::detect_cxx().is_none() {
        return;
    }
    let dir = temp_dir("l3_diff");
    let mut rng = Rng::seeded(0x3333);
    let n_fns = 24 * fuzz_scale();

    let mut src = String::from(
        "import math, array\n\ninterface Pair:\n    a: int\n    b: int\n    w: float\n\n",
    );
    let mut calls = Vec::new();

    for i in 0..n_fns {
        match i % 4 {
            0 => {
                // Integer arithmetic + break/continue + ternary + chained cmp
                let c1 = 1 + rng.gen_range(9) as i64;
                let c2 = 2 + rng.gen_range(7) as i64;
                let op = *rng.pick(&["+", "-", "*"]);
                src.push_str(&format!(
                    "@pure\ndef f_int_{i}(x: int, y: int, n: int) -> int:\n    acc = 0\n    for k in range(n):\n        v = (x {op} k) // {c1} + (y % {c2})\n        if 0 <= v < 5:\n            continue\n        if v > 50:\n            break\n        acc += v if (k & 1) == 0 else -v\n    return acc\n\n"
                ));
                for (x, y, n) in [(0, 1, 10), (-7, -3, 12), (20, -11, 8), (1i64 << 62, 5, 3)] {
                    calls.push(format!("print('f_int_{i}', f_int_{i}({x}, {y}, {n}))"));
                }
            }
            1 => {
                // Float math + min/max + isnan/isinf/isfinite
                src.push_str(&format!(
                    "@pure\ndef f_flt_{i}(x: float, y: float, n: int) -> float:\n    acc = 0.0\n    for k in range(n):\n        t = math.fabs(x) + math.floor(y) + float(k)\n        acc += min(max(t, -5.0), 10.0)\n    if math.isnan(acc) or math.isinf(acc):\n        return -1.0\n    return math.sqrt(math.fabs(acc))\n\n"
                ));
                for (x, y, n) in [
                    ("0.0", "-0.0", "5"),
                    ("1.5", "-2.5", "6"),
                    ("float('nan')", "1.0", "3"),
                    ("float('inf')", "2.0", "3"),
                ] {
                    calls.push(format!(
                        "_r = f_flt_{i}({x}, {y}, {n}); print('f_flt_{i}', 'NAN' if math.isnan(_r) else round(_r, 10))"
                    ));
                }
            }
            2 => {
                // Buffer ops + negative indexing
                src.push_str(&format!(
                    "@pure\ndef f_buf_{i}(arr: i64_array) -> int:\n    acc = 0\n    for k in range(len(arr)):\n        acc += arr[k] + arr[-1]\n    return acc\n\n"
                ));
                calls.push(format!(
                    "print('f_buf_{i}', f_buf_{i}(array.array('q', [1, -2, 3, 4])))"
                ));
                calls.push(format!(
                    "print('f_buf_{i}_empty', f_buf_{i}(array.array('q', [])))"
                ));
            }
            _ => {
                // Scalar interface struct param & return
                src.push_str(&format!(
                    "@pure\ndef f_st_{i}(p: Pair, n: int) -> Pair:\n    a = p['a']\n    b = p['b']\n    w = p['w']\n    for k in range(n):\n        a += k\n        b -= 1\n        w += 0.25\n    return {{'a': a, 'b': b, 'w': w}}\n\n"
                ));
                calls.push(format!(
                    "_p = f_st_{i}({{'a': -3, 'b': 9, 'w': 1.5}}, 5); print('f_st_{i}', _p['a'], _p['b'], _p['w'])"
                ));
                calls.push(format!(
                    "_p = f_st_{i}({{'a': 2**70, 'b': 1, 'w': 0.5}}, 2); print('f_st_{i}_big', _p['a'], _p['b'], _p['w'])"
                ));
            }
        }
    }

    // Explicit edge trap checks
    src.push_str(
        "@pure\ndef div_edge(a: int, b: int, n: int) -> int:\n    r = 0\n    for _ in range(n):\n        r = a // b\n    return r\n\n",
    );
    src.push_str(
        "@pure\ndef mod_edge(a: int, b: int, n: int) -> int:\n    r = 0\n    for _ in range(n):\n        r = a % b\n    return r\n\n",
    );
    src.push_str(
        "@pure\ndef shl_edge(a: int, b: int, n: int) -> int:\n    r = 0\n    for _ in range(n):\n        r = a << b\n    return r\n\n",
    );
    calls.push("print('div_min', div_edge(-9223372036854775808, -1, 1))".to_string());
    calls.push("print('div_neg', div_edge(-7, 2, 1))".to_string());
    calls.push("print('mod_neg', mod_edge(-7, 2, 1))".to_string());
    calls.push("print('shl_big', shl_edge(1, 65, 1))".to_string());
    calls.push(
        "try:\n    div_edge(1, 0, 1)\nexcept ZeroDivisionError:\n    print('div_zero ZDE')"
            .to_string(),
    );
    calls.push(
        "try:\n    shl_edge(1, -1, 1)\nexcept ValueError:\n    print('shl_neg VE')".to_string(),
    );

    src.push_str(&calls.join("\n"));
    src.push('\n');

    let file = dir.join("diff_fuzz.pys");
    std::fs::write(&file, &src).unwrap();

    let native = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .output()
        .expect("run native");
    let cpy = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .env("PYS_NO_CXX", "1")
        .output()
        .expect("run cpython");

    let n_out = String::from_utf8_lossy(&native.stdout);
    let c_out = String::from_utf8_lossy(&cpy.stdout);
    assert!(
        native.status.success(),
        "native failed:\nstderr: {}\nstdout: {n_out}",
        String::from_utf8_lossy(&native.stderr)
    );
    assert!(
        cpy.status.success(),
        "cpython failed:\nstderr: {}\nstdout: {c_out}",
        String::from_utf8_lossy(&cpy.stderr)
    );
    assert_eq!(n_out, c_out, "differential C++20 vs CPython mismatch!");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn layer3_dual_compiler_asan_ubsan_tsan_fuzz() {
    let src = r#"import math

interface Vec2:
    x: int
    y: int
    w: float

@pure
def traps_and_ops(a: int, b: int, n: int) -> int:
    acc = 0
    for i in range(n):
        acc += (a // b) + (a % b) + (i << 2)
    return acc

@pure
def vec_sum(v: Vec2, n: int) -> float:
    acc = v["w"]
    for i in range(n):
        acc += float(v["x"] + v["y"] + i)
    return math.fabs(acc)

@pure
def par_sum(n: int) -> int:
    acc = 0
    for i in par_range(n):
        acc += i
    return acc
"#;
    let comp = compile_source(Path::new("san_fuzz.pys"), src, false);
    let hir = comp.hir.as_ref().expect("hir");
    let analysis = comp.analysis.as_ref().expect("analysis");
    let regions = generate_cpp_regions(hir, analysis, src, &comp.lowered_parse_source);
    assert!(regions.len() >= 3, "expected >= 3 regions");

    let dir = temp_dir("l3_san");
    for compiler in ["g++", "clang++"] {
        if Command::new(compiler).arg("--version").output().is_err() {
            continue;
        }
        // ASan + UBSan per region with a real driver calling edge traps
        for (idx, reg) in regions.iter().enumerate() {
            let driver = match reg.spec.py_name.as_str() {
                "traps_and_ops" => format!(
                    r#"
#include <climits>
int main() {{
    PysTrapInfo t{{0,0,0}};
    (void){sym}(INT64_MIN, -1, 1, &t);
    t = {{0,0,0}};
    (void){sym}(1, 0, 1, &t);
    t = {{0,0,0}};
    (void){sym}(-7, 2, 10, &t);
    return 0;
}}
"#,
                    sym = reg.spec.c_symbol
                ),
                "vec_sum" => format!(
                    r#"
int main() {{
    PysTrapInfo t{{0,0,0}};
    PysStruct_Vec2 v{{10, -20, 1.5}};
    (void){sym}(&v, 10, &t);
    return 0;
}}
"#,
                    sym = reg.spec.c_symbol
                ),
                "par_sum" => format!(
                    r#"
int main() {{
    PysTrapInfo t{{0,0,0}};
    auto r = {sym}(32768, &t);
    return (t.status == 0 && r == 536854528LL) ? 0 : 1;
}}
"#,
                    sym = reg.spec.c_symbol
                ),
                _ => continue,
            };

            let cpp_path = dir.join(format!("{compiler}_{idx}.cpp"));
            let bin_path = dir.join(format!("{compiler}_{idx}_bin"));
            std::fs::write(&cpp_path, format!("{}\n{driver}", reg.cpp_source)).unwrap();

            let compile = Command::new(compiler)
                .args([
                    "-std=c++20",
                    "-O1",
                    "-g",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    "-fsanitize=address,undefined",
                    "-fno-omit-frame-pointer",
                    "-pthread",
                ])
                .arg(&cpp_path)
                .args(["-o"])
                .arg(&bin_path)
                .output()
                .unwrap();
            if !compile.status.success() {
                let stderr = String::from_utf8_lossy(&compile.stderr);
                if stderr.contains("cannot find -lasan")
                    || stderr.contains("cannot find -lubsan")
                    || stderr.contains("libclang_rt.asan")
                {
                    continue;
                }
                panic!(
                    "{compiler} ASan/UBSan compile failed for {}:\n{stderr}",
                    reg.spec.py_name
                );
            }
            let run = Command::new(&bin_path).output().unwrap();
            assert!(
                run.status.success(),
                "{compiler} ASan/UBSan runtime failure for {}:\n{}",
                reg.spec.py_name,
                String::from_utf8_lossy(&run.stderr)
            );
            // Also run ThreadSanitizer on multi-core `par_range` region
            if reg.spec.py_name == "par_sum" {
                let tsan_bin = dir.join(format!("{compiler}_{idx}_tsan"));
                let tc = Command::new(compiler)
                    .args([
                        "-std=c++20",
                        "-O1",
                        "-g",
                        "-Wall",
                        "-Wextra",
                        "-Werror",
                        "-fsanitize=thread",
                        "-fno-omit-frame-pointer",
                        "-pthread",
                    ])
                    .arg(&cpp_path)
                    .args(["-o"])
                    .arg(&tsan_bin)
                    .output()
                    .unwrap();
                if tc.status.success() {
                    let tr = Command::new(&tsan_bin).output().unwrap();
                    assert!(
                        tr.status.success(),
                        "{compiler} TSan runtime failure for par_sum:\n{}",
                        String::from_utf8_lossy(&tr.stderr)
                    );
                }
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// LAYER 4 — Runtime Boundary & Security Fuzzing
// ============================================================================

#[test]
fn layer4_parse_json_differential_fuzz_embedded_vs_python() {
    let dir = temp_dir("l4_json");
    let script = r#"import json

interface Item:
    id: int
    score: float
    ok: bool
    note: str | None = None

interface Envelope:
    name: str
    items: list[Item]
    meta: dict[str, int]

payloads = [
    '{"name":"ok","items":[{"id":1,"score":1.5,"ok":true,"note":"ສະບາຍດີ🚀"}],"meta":{"a":1}}',
    '{"name":"ok","items":[{"id":1,"score":2,"ok":false}],"meta":{}}',
    '{"name":"bool_as_int","items":[{"id":true,"score":1.0,"ok":true}],"meta":{}}',
    '{"name":"float_as_int","items":[{"id":1.0,"score":1.0,"ok":true}],"meta":{}}',
    '{"name":"null_float","items":[{"id":1,"score":null,"ok":true}],"meta":{}}',
    '{"name":"bool_meta","items":[],"meta":{"a":false}}',
    '{"name":"missing_items","meta":{}}',
    '{"name":"bad_esc","items":[],"meta":{}}',
    '{"name":"quote\\"\\\\\\u0041","items":[],"meta":{"x":-99}}',
    '{"name":"huge","items":[{"id":' + '9'*200 + ',"score":1.0,"ok":true}],"meta":{}}',
    'not-json',
    '[]',
    'null',
    '{"name":"nan","items":[{"id":1,"score":NaN,"ok":true}],"meta":{}}',
    '{"name":"deep","items":[],"meta":{}}' + ' ',
    '{"name":"str_in_meta","items":[],"meta":{"k":"v"}}',
    '{"name":"wrong_note","items":[{"id":1,"score":1.0,"ok":true,"note":123}],"meta":{}}',
    '{"name":"dup","items":[],"meta":{"a":1,"a":2}}',
    '{"name":"null_byte\\u0000x","items":[],"meta":{}}',
    '{"name":"empty_str","items":[{"id":0,"score":-0.0,"ok":false,"note":""}],"meta":{}}',
]

results = []
for idx, raw in enumerate(payloads):
    try:
        v = parse_json[Envelope](raw)
        results.append((idx, "OK", v["name"], len(v["items"]), len(v["meta"])))
    except Exception as e:
        results.append((idx, "ERR", type(e).__name__))
for r in results:
    print(r)
"#;
    let file = dir.join("pj.pys");
    std::fs::write(&file, script).unwrap();

    let default_run = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run"])
        .arg(&file)
        .output()
        .expect("run default parse_json");
    assert!(
        default_run.status.success(),
        "default parse_json failed: {}",
        String::from_utf8_lossy(&default_run.stderr)
    );
    let d_out = String::from_utf8_lossy(&default_run.stdout);
    assert!(d_out.contains("(0, 'OK'"), "{d_out}");
    assert!(
        d_out.contains("(2, 'ERR'"),
        "bool as int must fail: {d_out}"
    );
    assert!(
        d_out.contains("(3, 'ERR'"),
        "float as int must fail: {d_out}"
    );
    assert!(
        d_out.contains("(4, 'ERR'"),
        "null as float must fail: {d_out}"
    );

    if cfg!(feature = "embedded") {
        let emb_run = Command::new(env!("CARGO_BIN_EXE_sabik"))
            .args(["run", "--embedded"])
            .arg(&file)
            .output()
            .expect("run embedded parse_json");
        assert!(
            emb_run.status.success(),
            "embedded parse_json failed: {}",
            String::from_utf8_lossy(&emb_run.stderr)
        );
        let e_out = String::from_utf8_lossy(&emb_run.stdout);
        // Compare OK/ERR parity on every payload index
        let d_states: Vec<&str> = d_out.lines().filter_map(|l| l.split(", ").nth(1)).collect();
        let e_states: Vec<&str> = e_out.lines().filter_map(|l| l.split(", ").nth(1)).collect();
        assert_eq!(
            d_states, e_states,
            "parse_json default vs --embedded OK/ERR parity mismatch!\ndefault:\n{d_out}\nembedded:\n{e_out}"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn layer4_bridge_and_sandbox_adversarial_fuzz() {
    let dir = temp_dir("l4_bridge");
    if sabik::codegen::compiler::detect_cxx().is_some() {
        let bsrc = r#"import array

interface S:
    k: int
    v: float

@pure
def sum_i(a: i64_array) -> int:
    acc = 0
    for i in range(len(a)):
        acc += a[i]
    return acc

@pure
def write_i(a: i64_array, n: int) -> int:
    for i in range(n):
        a[i] = i
    return n

@pure
def use_s(s: S, n: int) -> int:
    acc = 0
    for i in range(n):
        acc += s["k"] + i
    return acc

for tc in ['b', 'h', 'i', 'f']:
    try:
        sum_i(array.array(tc, [1, 2, 3]))
        print("tc_ok", tc)
    except Exception as e:
        print("tc_err", tc, type(e).__name__)

try:
    ro_raw: Any = bytes(32)
    write_i(ro_raw, 4)
    print("ro_bytes_ok")
except Exception as e:
    print("ro_bytes_err", type(e).__name__)

try:
    write_i(memoryview(bytes(32)).cast('q'), 4)
    print("ro_mv_ok")
except Exception as e:
    print("ro_mv_err", type(e).__name__)

mv = memoryview(array.array('q', [10, 20, 30, 40, 50, 60]))
print("strided", sum_i(mv[::2]))
print("reversed", sum_i(mv[::-1]))
print("empty", sum_i(array.array('q', [])))
print("big_s", use_s({"k": 2**80, "v": 1.0}, 2))
"#;
        let bfile = dir.join("bridge.pys");
        std::fs::write(&bfile, bsrc).unwrap();
        let nat = Command::new(env!("CARGO_BIN_EXE_sabik"))
            .args(["run"])
            .arg(&bfile)
            .output()
            .unwrap();
        let cpy = Command::new(env!("CARGO_BIN_EXE_sabik"))
            .args(["run"])
            .arg(&bfile)
            .env("PYS_NO_CXX", "1")
            .output()
            .unwrap();
        assert!(
            nat.status.success(),
            "bridge native failed: {}",
            String::from_utf8_lossy(&nat.stderr)
        );
        assert!(
            cpy.status.success(),
            "bridge cpython failed: {}",
            String::from_utf8_lossy(&cpy.stderr)
        );
        let no = String::from_utf8_lossy(&nat.stdout);
        assert!(no.contains("strided 90"), "{no}");
        assert!(no.contains("reversed 210"), "{no}");
        assert!(no.contains("empty 0"), "{no}");
        assert!(no.contains("ro_mv_err TypeError"), "{no}");
    }

    // Sandbox adversarial payloads
    let sbx = dir.join("sbx_fuzz.pys");
    std::fs::write(
        &sbx,
        r#"import socket, subprocess, ctypes, _ctypes, os

def try_it(name: str, fn: Any) -> None:
    try:
        fn()
        print("ALLOWED", name)
    except Exception:
        print("BLOCKED", name)

try_it("net", lambda: socket.socket())
try_it("subproc", lambda: subprocess.Popen(["echo", "x"]))
try_it("ctypes", lambda: ctypes.CDLL(None))
try_it("uctypes", lambda: _ctypes.dlopen(None))
try_it("write", lambda: open("sabik_fuzz_escape.txt", "w").write("x"))
try_it("traversal", lambda: open("../../../etc/passwd", "r").read(1))
"#,
    )
    .unwrap();
    let s_out = Command::new(env!("CARGO_BIN_EXE_sabik"))
        .args(["run", "--sandbox"])
        .arg(&sbx)
        .output()
        .unwrap();
    let txt = String::from_utf8_lossy(&s_out.stdout);
    assert!(
        !txt.contains("ALLOWED"),
        "sandbox leaked capability!\nstdout:\n{txt}\nstderr:\n{}",
        String::from_utf8_lossy(&s_out.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// ============================================================================
// LAYER 5 — Stateful Protocol & Tooling Fuzzing (LSP, MCP, FixPatch)
// ============================================================================

#[test]
fn layer5_stateful_lsp_protocol_fuzz() {
    let mut state = LspState::default();
    let mut rng = Rng::seeded(0x5555);
    let uri = "file:///tmp/sabik_lsp_fuzz_ສະບາຍດີ.pys";

    // Explicit UTF-16 surrogate pair hover check:
    // 5 emojis before `value` shift UTF-16 offset by +5 relative to Rust char index.
    let utf16_doc =
        "msg = \"🚀🔥🎉🌟💡\"; value = 123\ndef greet(name: str) -> str:\n    return name\n";
    let _ = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        }),
        &mut state,
    );
    let _ = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "method": "textDocument/didOpen",
            "params": {
                "textDocument": {
                    "uri": uri,
                    "languageId": "pys",
                    "version": 1,
                    "text": utf16_doc
                }
            }
        }),
        &mut state,
    );
    // Compute UTF-16 column of `value`
    let first_line = utf16_doc.lines().next().unwrap();
    let byte_off = first_line.find("value").unwrap();
    let utf16_col = first_line[..byte_off].encode_utf16().count();
    let ren = handle_lsp_message(
        &json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "textDocument/prepareRename",
            "params": {
                "textDocument": {"uri": uri},
                "position": {"line": 0, "character": utf16_col}
            }
        }),
        &mut state,
    );
    assert!(
        ren.iter()
            .any(|v| v["result"]["placeholder"].as_str() == Some("value")),
        "LSP UTF-16 position bug: expected placeholder 'value' at UTF-16 col {utf16_col}, got: {ren:?}"
    );

    // Stateful random message sequence
    let methods = [
        "textDocument/didChange",
        "textDocument/hover",
        "textDocument/definition",
        "textDocument/completion",
        "textDocument/codeAction",
        "textDocument/documentSymbol",
        "textDocument/signatureHelp",
        "textDocument/prepareRename",
        "textDocument/rename",
        "unknown/method",
    ];
    let snippets = [
        "def foo(x: int) -> int:\n    return x + 1\n",
        "msg = \"🚀🇱🇦ສະບາຍດີ\"\ndef bar(y):\n    return y\n",
        "interface U:\n    a: int\nx: U = {\"a\": \"bad\"}\n",
        "def broken(:\n",
        "",
    ];
    let uris = [
        uri,
        "file:///%ZZ/bad.pys",
        "file:///C:/tmp/a%20b.pys",
        "not-a-uri",
    ];

    for id in 10..(10 + 300 * fuzz_scale()) {
        let m = *rng.pick(&methods);
        let u = *rng.pick(&uris);
        let line = if rng.bool() {
            rng.gen_range(5) as i64
        } else {
            9999
        };
        let ch = if rng.bool() {
            rng.gen_range(40) as i64
        } else {
            9999
        };
        let msg = if m == "textDocument/didChange" {
            json!({
                "jsonrpc": "2.0",
                "method": m,
                "params": {
                    "textDocument": {"uri": u, "version": id},
                    "contentChanges": [{"text": *rng.pick(&snippets)}]
                }
            })
        } else {
            json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": m,
                "params": {
                    "textDocument": {"uri": u},
                    "position": {"line": line, "character": ch},
                    "newName": "renamed",
                    "range": {"start": {"line": 0, "character": 0}, "end": {"line": 0, "character": 5}},
                    "context": {"diagnostics": []}
                }
            })
        };
        let _ = handle_lsp_message(&msg, &mut state);
    }

    // Malformed framing test against real `sabik lsp` stdio process
    let framing_payloads: [&[u8]; 4] = [
        b"Content-Length: -5\r\n\r\n{}",
        b"Content-Length: abc\r\n\r\n{}",
        b"Content-Length: 999999999\r\n\r\n{}",
        b"Garbage-Header: foo\r\n\r\nnot-json",
    ];
    for payload in framing_payloads {
        let mut child = Command::new(env!("CARGO_BIN_EXE_sabik"))
            .arg("lsp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn sabik lsp");
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(payload);
        }
        let out = child.wait_with_output().expect("wait sabik lsp");
        assert!(
            out.status.success(),
            "sabik lsp crashed on malformed header {payload:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        if payload.starts_with(b"Content-Length: 999999999") {
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("oversized LSP message"),
                "expected 16 MiB Content-Length guard to reject frame, stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}

#[test]
fn layer5_mcp_jsonrpc_and_fix_patch_fuzz() {
    let mut rng = Rng::seeded(0x6666);
    let tools = [
        "sabik_check_virtual",
        "sabik_check_virtual_batch",
        "sabik_context",
        "sabik_explain",
        "sabik_schema",
        "sabik_sandbox_run",
        "nonexistent_tool",
    ];

    for id in 0..(250 * fuzz_scale()) {
        let req: Value = match rng.gen_range(5) {
            0 => json!({"jsonrpc": "2.0", "id": id, "method": "initialize", "params": {}}),
            1 => json!({"jsonrpc": "2.0", "id": id, "method": "tools/list"}),
            2 => {
                let tool = *rng.pick(&tools);
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "method": "tools/call",
                    "params": {
                        "name": tool,
                        "arguments": {
                            "filename": "fuzz.pys",
                            "code": "def f(x: int) -> int:\n    return x\n",
                            "files": [{"filename": "a.pys", "code": "x: int = 1\n"}],
                            "target": "mcp",
                            "path": "/nonexistent_sabik_fuzz_path.pys",
                            "allow_read": []
                        }
                    }
                })
            }
            3 => {
                json!({"jsonrpc": "2.0", "id": id, "method": "tools/call", "params": {"name": 123, "arguments": "bad"}})
            }
            _ => json!({"weird": [1, 2, null], "method": 42}),
        };
        if let Some(resp) = handle_mcp_request(&req) {
            assert_eq!(resp["jsonrpc"], "2.0", "invalid jsonrpc envelope: {resp}");
        }
    }

    // FixPatch fuzz with overlapping, reversed, OOB, and Lao/emoji multi-byte text
    let base_sources = [
        "def f(x):\n    return x\n",
        "ສະບາຍດີ = \"🚀\"\ndef g(a, b):\n    return a\n",
        "a\r\nb\r\nc\r\n",
        "",
    ];
    for _ in 0..(300 * fuzz_scale()) {
        let src = *rng.pick(&base_sources);
        let n_patches = rng.gen_range(8);
        let mut diags = Vec::new();
        for _ in 0..n_patches {
            let sl = 1 + rng.gen_range(5);
            let sc = 1 + rng.gen_range(20);
            let el = if rng.bool() { sl } else { rng.gen_range(6) };
            let ec = if rng.bool() {
                sc + rng.gen_range(5)
            } else {
                1 + rng.gen_range(25)
            };
            let rep = *rng.pick(&[": Any", "ລາວ", "🚀", "", "\n    "]);
            diags.push(
                Diagnostic::error(sl, sc, ErrorCode::E003, "fuzz", None).with_fix_patch(FixPatch {
                    start_line: sl,
                    start_col: sc,
                    end_line: el,
                    end_col: ec,
                    replacement: rep.to_string(),
                    confidence: "high".to_string(),
                }),
            );
        }
        let (out, _applied) = apply_fix_patches(src, &diags);
        // Must always be valid UTF-8 (Rust String invariant) and never panic
        assert!(out.len() <= src.len() + 256);
    }
}

#[test]
fn layer3_differential_tracks1to4_classes_toploop_dict_str_capi_fuzz() {
    let dir = temp_dir("tracks1to5_diff_fuzz");
    let mut rng = Rng::seeded(0x71A2_C501);
    let scale = fuzz_scale();

    let run_pair = |path: &Path, src: &str, opt_deps: bool, extra_pp: Option<&Path>| {
        std::fs::write(path, src).expect("write fuzz script");
        let mut py_cmd = Command::new(python_bin());
        py_cmd.arg(path);
        if let Some(pp) = extra_pp {
            let existing = std::env::var("PYTHONPATH").unwrap_or_default();
            if existing.is_empty() {
                py_cmd.env("PYTHONPATH", pp);
            } else {
                py_cmd.env("PYTHONPATH", format!("{}:{existing}", pp.display()));
            }
        }
        let py_out = py_cmd.output().expect("run python3");
        let py_rc = py_out.status.code().unwrap_or(1);
        let py_stdout = String::from_utf8_lossy(&py_out.stdout).to_string();

        let sb_out =
            sabik::runtime::executor::execute_file_with_options(path, &[], false, opt_deps)
                .expect("run sabik");
        assert_eq!(
            sb_out.exit_code,
            py_rc,
            "exit mismatch on {}:\nsrc:\n{src}\npython3 stderr:\n{}\nsabik stderr:\n{}",
            path.display(),
            String::from_utf8_lossy(&py_out.stderr),
            sb_out.stderr
        );
        assert_eq!(
            sb_out.stdout.trim(),
            py_stdout.trim(),
            "stdout mismatch on {}:\nsrc:\n{src}\npython3: {py_stdout:?}\nsabik: {:?}",
            path.display(),
            sb_out.stdout
        );
    };

    // 1. Track 1: PyMemberDef NativeClass + NativeClassPtr external loops/fns + adversarial ABI safety
    for idx in 0..(6 * scale) {
        let init_x = (rng.gen_range(50) as f64) - 25.0;
        let init_v = ((rng.gen_range(10) as f64) + 1.0) * 0.25;
        let n_step = rng.gen_range(200) + 1;
        let n_ext = 1100 + rng.gen_range(800);
        let dt = *rng.pick(&["0.1", "0.25", "0.5", "-0.125"]);
        let flag = if rng.bool() { "True" } else { "False" };
        let src = format!(
            r#"class Particle:
    x: float
    vx: float
    n: int
    active: bool

    def __init__(self, x: float, vx: float, n: int, active: bool = {flag}) -> None:
        self.x = x
        self.vx = vx
        self.n = n
        self.active = active

    def step(self, count: int, dt: float) -> float:
        for _ in range(count):
            self.x += self.vx * dt
            self.n += 1
        return self.x

def ext_read(p: Particle, count: int) -> float:
    acc: float = 0.0
    for _ in range(count):
        acc += p.x
    return acc

def ext_mut(p: Particle, count: int, dt: float) -> None:
    for _ in range(count):
        p.x += p.vx * dt

p = Particle({init_x:?}, {init_v:?}, {idx}, {flag})
r1 = p.step({n_step}, {dt})
r2 = ext_read(p, {n_ext})
ext_mut(p, {n_step}, {dt})

top_acc = 0.0
for _ in range({n_ext}):
    top_acc += p.x

for _ in range({n_ext}):
    p.x += p.vx * 0.0625

class FakeP:
    def __init__(self, x: float, vx: float) -> None:
        self.x = x
        self.vx = vx

class SubP(Particle):
    __slots__ = ()
    @property
    def x(self) -> float:
        return 123.5
    @x.setter
    def x(self, v: float) -> None:
        pass

r_fake = ext_read(FakeP(2.5, 1.0), 10)  # type: ignore
r_sub = ext_read(SubP(1.0, 2.0, 0), 7)
none_ok = False
try:
    ext_read(None, 2)  # type: ignore
except AttributeError:
    none_ok = True
print(round(r1, 4), round(r2, 4), round(top_acc, 4), round(p.x, 4), p.n, p.active, round(r_fake, 2), round(r_sub, 2), none_ok)
"#
        );
        run_pair(&dir.join(format!("t1_{idx}.py")), &src, false, None);
    }

    // 2. Track 2: TopLoop auto-outlining across boundary bounds, steps, and __main__
    for idx in 0..(6 * scale) {
        let bound = *rng.pick(&[0usize, 1, 1024, 1500, 2400, 3100]);
        let step = *rng.pick(&[1i64, 2, 3, -1, -2]);
        let start = if step > 0 {
            rng.gen_range(5) as i64
        } else {
            bound as i64
        };
        let stop = if step > 0 { bound as i64 } else { 0 };
        let mod_v = (rng.gen_range(80) + 7) as i64;
        let src = format!(
            r#"total = 0
even_cnt = 0
for i in range({start}, {stop}, {step}):
    if i % 2 == 0:
        even_cnt += 1
    total += (i * i) % {mod_v}

main_acc = 0
if __name__ == "__main__":
    for j in range({bound}):
        main_acc += (j * 5) % {mod_v}

print(total, even_cnt, main_acc)
"#
        );
        run_pair(&dir.join(format!("t2_{idx}.py")), &src, false, None);
    }

    // 3. Track 3: Native str (ASCII + non-ASCII Lao) & dict[int, int] / dict[str, int]
    for idx in 0..(6 * scale) {
        let n = 10 + rng.gen_range(120);
        let mod_k = 2 + rng.gen_range(9);
        let hay = *rng.pick(&[
            "ab__hi__hi__yz",
            "ab_sabik_yz",
            "prefix_ສະບາຍດີ_suffix",
            "alpha_beta_beta_gamma",
        ]);
        let needle = *rng.pick(&["hi", "sabik", "beta", "ສະ", "zzz"]);
        let src = format!(
            r#"def build_tag(prefix: str, n: int) -> str:
    s: str = ""
    for i in range(n):
        if i > 0:
            s += ":"
        s += prefix + str(i)
    return s

def scan_str(h: str, nd: str) -> int:
    c: int = h.count(nd)
    p: int = h.find(nd)
    if h.startswith("ab") and h.endswith("yz"):
        return c * 10 + p
    return c + p + len(h)

def count_ints(n: int) -> dict[int, int]:
    d: dict[int, int] = {{}}
    for i in range(n):
        k: int = i % {mod_k}
        d[k] = d.get(k, 0) + 1
    return d

def sum_items(d: dict[int, int]) -> int:
    s: int = 0
    for k, v in d.items():
        if k in d:
            s += k * v
    return s + len(d)

def str_lookup(d: dict[str, int], key: str) -> int:
    return d[key]

tag_a = build_tag("k", {n_tag})
tag_u = build_tag("ລ", 3)
sc = scan_str({hay:?}, {needle:?})
dc = count_ints({n})
si = sum_items(dc)
lv = str_lookup({{"a": 7, "b": 13}}, "b")
ke = False
try:
    str_lookup({{"a": 7}}, "miss")
except KeyError:
    ke = True
print(tag_a, tag_u, sc, si, lv, ke)
"#,
            n_tag = 1 + rng.gen_range(5)
        );
        run_pair(&dir.join(format!("t3_{idx}.py")), &src, false, None);
    }

    // 4. Track 4: Turbo CompiledCapi (unboxed int64, BigInt 10**30, float, ZeroDivisionError, KeyError, custom __mul__)
    for idx in 0..(6 * scale) {
        let factor = (rng.gen_range(7) as i64) - 3;
        let big_mode = rng.gen_range(4);
        let extra_val = match big_mode {
            0 => "10 ** 30",
            1 => "1.5",
            2 => "-42",
            _ => "CustomVal(5)",
        };
        let n_rng = 5 + rng.gen_range(40);
        let src = format!(
            r#"FACTOR = {factor}

class CustomVal:
    def __init__(self, v):
        self.v = v
    def __mul__(self, other):
        return self.v * other + 2

def dyn_sum(items, mapping):
    total = 0
    for x in items:
        total += mapping[x] * FACTOR
    return total

def dyn_range(n, bonus):
    acc = 0
    for i in range(n):
        acc += i * bonus
    return acc

def dyn_div(a, b):
    acc = 0
    for _ in range(2):
        acc += a / b
    return acc

r_ok = dyn_sum(["a", "b", "a"], {{"a": 10, "b": -3}})
r_ex = dyn_sum(["a", "x"], {{"a": 5, "x": {extra_val}}})
r_empty = dyn_sum([], {{"a": 1}})
r_rng = dyn_range({n_rng}, 3)
k_err = False
try:
    dyn_sum(["missing"], {{"a": 1}})
except KeyError:
    k_err = True
z_err = False
try:
    dyn_div(10, 0)
except ZeroDivisionError:
    z_err = True
print(r_ok, r_ex, r_empty, r_rng, k_err, z_err)
"#
        );
        run_pair(&dir.join(format!("t4_{idx}.py")), &src, false, None);
    }

    // 5. Track 5: pkg_aot safety parity check
    let pkg_dir = dir.join("fuzz_aot_pkg");
    std::fs::create_dir_all(&pkg_dir).unwrap();
    let mult = 2 + rng.gen_range(9);
    std::fs::write(
        pkg_dir.join("__init__.py"),
        "from .ops import compute\n__all__ = ['compute']\n",
    )
    .unwrap();
    std::fs::write(
        pkg_dir.join("ops.py"),
        format!(
            "def compute(n: int) -> int:\n    s = 0\n    for i in range(n):\n        s += (i * {mult}) % 97\n    return s\ndef meta() -> tuple[str, str]:\n    return (__package__ or '', __file__ or '')\n"
        ),
    )
    .unwrap();
    let prev_pp = std::env::var("PYTHONPATH").unwrap_or_default();
    let new_pp = if prev_pp.is_empty() {
        dir.display().to_string()
    } else {
        format!("{}:{prev_pp}", dir.display())
    };
    let old_pp = std::env::var_os("PYTHONPATH");
    unsafe { std::env::set_var("PYTHONPATH", &new_pp) };
    let _ = sabik::runtime::pkg_aot::optimize_packages(
        &dir,
        &["fuzz_aot_pkg".to_string()],
        sabik::project::config::TargetCpu::Portable,
    )
    .expect("optimize fuzz_aot_pkg");
    let app = dir.join("t5_app.py");
    let app_src = "import fuzz_aot_pkg\nfrom fuzz_aot_pkg import ops\np, f = ops.meta()\nassert p == 'fuzz_aot_pkg' and f.endswith('ops.py')\nprint(fuzz_aot_pkg.compute(1200))\n";
    run_pair(&app, app_src, true, Some(&dir));
    unsafe {
        if let Some(v) = old_pp {
            std::env::set_var("PYTHONPATH", v);
        } else {
            std::env::remove_var("PYTHONPATH");
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}
