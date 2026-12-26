/// Deterministic canonical source formatter for `.pys` and `.py`:
/// - Normalizes CRLF -> LF and expands leading tab indentation to 4 spaces,
/// - Strips trailing spaces/tabs per line,
/// - Normalizes spacing around `->`, `, `, and annotation/dict colons (preserving slices `a[1:3]`,
///   strings, f-strings, and comments verbatim),
/// - Enforces PEP 8 top-level blank lines (2 blank lines before top-level `def`/`class`/`interface`),
/// - Strictly idempotent (`format_pys_source(&format_pys_source(s)) == format_pys_source(s)`),
/// - Preserves import order untouched so side-effecting imports never reorder.
pub fn format_pys_source(source: &str) -> String {
    let normalized = source.replace("\r\n", "\n");
    let mut formatted_lines: Vec<String> = Vec::new();
    let mut in_triple: Option<&'static str> = None;
    let mut blank_run = 0usize;

    for raw_line in normalized.lines() {
        let trimmed_end = raw_line.trim_end_matches([' ', '\t', '\r']);
        if trimmed_end.is_empty() {
            if in_triple.is_some() {
                formatted_lines.push(String::new());
            } else {
                blank_run += 1;
                if blank_run <= 2 {
                    formatted_lines.push(String::new());
                }
            }
            continue;
        }
        blank_run = 0;

        if let Some(delim) = in_triple {
            formatted_lines.push(trimmed_end.to_string());
            if count_unescaped_triple(trimmed_end, delim) % 2 == 1 {
                in_triple = None;
            }
            continue;
        }

        // Expand leading tabs to 4 spaces
        let mut indent_spaces = 0usize;
        let mut rest_idx = 0usize;
        for (idx, ch) in trimmed_end.char_indices() {
            match ch {
                ' ' => {
                    indent_spaces += 1;
                    rest_idx = idx + 1;
                }
                '\t' => {
                    indent_spaces += 4;
                    rest_idx = idx + 1;
                }
                _ => break,
            }
        }
        let content = &trimmed_end[rest_idx..];

        // Check if this line opens a triple-quoted string that stays open
        let opens_triple = detect_unclosed_triple(content);
        let formatted_content = if opens_triple.is_some() {
            content.to_string()
        } else {
            format_code_segment(content)
        };
        if let Some(d) = opens_triple {
            in_triple = Some(d);
        }

        // Enforce 2 blank lines before top-level `def`/`async def`/`class`/`interface`
        let is_top_decl = indent_spaces == 0
            && (formatted_content.starts_with("def ")
                || formatted_content.starts_with("async def ")
                || formatted_content.starts_with("class ")
                || formatted_content.starts_with("interface "));
        if is_top_decl && !formatted_lines.is_empty() {
            let prev_is_decorator = formatted_lines
                .iter()
                .rev()
                .find(|l| !l.is_empty())
                .is_some_and(|l| l.starts_with('@'));
            if !prev_is_decorator {
                let mut trailing_blanks = 0usize;
                for l in formatted_lines.iter().rev() {
                    if l.is_empty() {
                        trailing_blanks += 1;
                    } else {
                        break;
                    }
                }
                while trailing_blanks < 2 {
                    formatted_lines.push(String::new());
                    trailing_blanks += 1;
                }
            }
        }

        let mut line = String::with_capacity(indent_spaces + formatted_content.len());
        for _ in 0..indent_spaces {
            line.push(' ');
        }
        line.push_str(&formatted_content);
        formatted_lines.push(line);
    }

    while formatted_lines.last().is_some_and(|l| l.is_empty()) {
        formatted_lines.pop();
    }

    let mut out = formatted_lines.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    out
}

fn count_unescaped_triple(line: &str, delim: &str) -> usize {
    let mut count = 0usize;
    let bytes = line.as_bytes();
    let d = delim.as_bytes();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        if bytes[i] == b'\\' {
            i += 2;
            continue;
        }
        if &bytes[i..i + 3] == d {
            count += 1;
            i += 3;
        } else {
            i += 1;
        }
    }
    count
}

fn detect_unclosed_triple(line: &str) -> Option<&'static str> {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_single: Option<u8> = None;
    let mut in_tri: Option<&'static str> = None;
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(d) = in_tri {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if i + 3 <= bytes.len() && &bytes[i..i + 3] == d.as_bytes() {
                in_tri = None;
                i += 3;
            } else {
                i += 1;
            }
            continue;
        }
        if let Some(q) = in_single {
            if b == b'\\' {
                i += 2;
                continue;
            }
            if b == q {
                in_single = None;
            }
            i += 1;
            continue;
        }
        if b == b'#' {
            break;
        }
        if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"\"\"\"" {
            in_tri = Some("\"\"\"");
            i += 3;
            continue;
        }
        if i + 3 <= bytes.len() && &bytes[i..i + 3] == b"'''" {
            in_tri = Some("'''");
            i += 3;
            continue;
        }
        if b == b'"' || b == b'\'' {
            in_single = Some(b);
        }
        i += 1;
    }
    in_tri
}

fn format_code_segment(line: &str) -> String {
    let chars: Vec<char> = line.chars().collect();
    let mut out = String::with_capacity(line.len() + 8);
    let mut in_str: Option<char> = None;
    let mut bracket_depth: i32 = 0;
    let mut i = 0;

    while i < chars.len() {
        let ch = chars[i];
        if let Some(q) = in_str {
            out.push(ch);
            if ch == '\\' && i + 1 < chars.len() {
                i += 1;
                out.push(chars[i]);
            } else if ch == q {
                in_str = None;
            }
            i += 1;
            continue;
        }
        if ch == '#' {
            for &rc in &chars[i..] {
                out.push(rc);
            }
            break;
        }
        if ch == '"' || ch == '\'' {
            in_str = Some(ch);
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == '[' {
            bracket_depth += 1;
            out.push(ch);
            i += 1;
            continue;
        }
        if ch == ']' {
            bracket_depth = (bracket_depth - 1).max(0);
            out.push(ch);
            i += 1;
            continue;
        }
        // Normalize `->` return arrow spacing
        if ch == '-' && i + 1 < chars.len() && chars[i + 1] == '>' {
            while out.ends_with(' ') {
                out.pop();
            }
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str("->");
            i += 2;
            while i < chars.len() && chars[i] == ' ' {
                i += 1;
            }
            if i < chars.len() {
                out.push(' ');
            }
            continue;
        }
        // Ensure single space after `,` (unless trailing comma at EOL or before closer)
        if ch == ',' {
            while out.ends_with(' ') {
                out.pop();
            }
            out.push(',');
            i += 1;
            while i < chars.len() && chars[i] == ' ' {
                i += 1;
            }
            if i < chars.len() && !matches!(chars[i], ')' | ']' | '}') {
                out.push(' ');
            }
            continue;
        }
        // Ensure space after `:` outside slice brackets `[a:b]` and before EOL
        if ch == ':' && bracket_depth == 0 {
            let next_is_eq = i + 1 < chars.len() && chars[i + 1] == '=';
            if next_is_eq {
                out.push_str(":=");
                i += 2;
                continue;
            }
            out.push(':');
            i += 1;
            while i < chars.len() && chars[i] == ' ' {
                i += 1;
            }
            if i < chars.len() && chars[i] != '\n' {
                out.push(' ');
            }
            continue;
        }
        out.push(ch);
        i += 1;
    }

    out.trim_end_matches([' ', '\t']).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_pys_deterministically() {
        let raw = "interface User:   \r\n    name: str  \r\n\r\n\r\n\r\ndef f(u:{name:str})->str:  \r\n\treturn u[\"name\"]\t\r\n\r\n";
        let fmt = format_pys_source(raw);
        assert_eq!(
            fmt,
            "interface User:\n    name: str\n\n\ndef f(u: {name: str}) -> str:\n    return u[\"name\"]\n"
        );
        // Strictly idempotent
        assert_eq!(format_pys_source(&fmt), fmt);
    }

    #[test]
    fn preserves_slices_strings_and_comments() {
        let raw = "s: str = \"a:b,c->d\"  # keep:me,ok\nxs = arr[1:3]\n";
        let fmt = format_pys_source(raw);
        assert_eq!(fmt, "s: str = \"a:b,c->d\"  # keep:me,ok\nxs = arr[1:3]\n");
        assert_eq!(format_pys_source(&fmt), fmt);
    }
}
