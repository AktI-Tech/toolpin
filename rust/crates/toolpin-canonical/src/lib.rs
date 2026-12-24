//! Canonical JSON and SHA-256 fingerprints (port of `toolpin.canonical`).
//!
//! The byte-exact format is defined in `docs/formats.md`:
//!
//! * object keys sorted by Unicode code point (Rust `str` order is UTF-8 byte order,
//!   which is identical to code-point order),
//! * no whitespace, `,` and `:` separators,
//! * strings as UTF-8 with only `"`, `\` and C0 control characters escaped
//!   (short forms `\b \t \n \f \r`, otherwise `\u00XX`, lowercase hex); DEL and
//!   U+2028/U+2029 are emitted raw,
//! * integers in plain decimal; floats in Python `repr`/`json.dumps` style
//!   (shortest round-trip digits, fixed notation for decimal exponents -4..=15,
//!   otherwise `e+NN`/`e-NN` with at least two exponent digits),
//! * `NaN` / `Infinity` are written the way Python writes them, but standard JSON
//!   parsers (including this crate's [`parse`]) never produce them.
//!
//! Parsing uses `serde_json` with `arbitrary_precision`, so integers larger than
//! 64 bits and the int/float distinction (`1` vs `1.0`) are preserved exactly as
//! Python's `json.loads` does.

use serde_json::Value;
use sha2::{Digest, Sha256};

/// Errors from canonicalisation or parsing.
#[derive(Debug, thiserror::Error)]
pub enum CanonicalError {
    /// The input is not valid JSON.
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
}

/// Parse JSON text the way `json.loads` does for standard JSON.
///
/// Differences from Python (see `rust/README.md`): Python also accepts the
/// non-standard constants `NaN`, `Infinity`, `-Infinity` and lone surrogate
/// escapes such as `"\ud800"`; both are rejected here.
pub fn parse(text: &str) -> Result<Value, CanonicalError> {
    Ok(serde_json::from_str(text)?)
}

/// Canonical JSON text of `value` (identical to `toolpin.canonical.canonical_json`).
pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    write_value(value, &mut out);
    out
}

/// Lowercase hex SHA-256 of `data`.
pub fn sha256_hex_bytes(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push(char::from_digit((b >> 4) as u32, 16).unwrap_or('0'));
        s.push(char::from_digit((b & 0x0f) as u32, 16).unwrap_or('0'));
    }
    s
}

/// SHA-256 hex digest of the canonical JSON of `value`
/// (`toolpin.canonical.sha256_hex(value)` for non-string values).
pub fn sha256_hex(value: &Value) -> String {
    sha256_hex_bytes(canonical_json(value).as_bytes())
}

/// Tool fields covered by a tool fingerprint, in the Python module's order.
pub const PINNED_TOOL_FIELDS: [&str; 6] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
];

/// `sha256:<hex>` fingerprint of the security-relevant parts of a tool definition.
pub fn tool_fingerprint(tool: &Value) -> String {
    let mut subset = serde_json::Map::new();
    if let Some(obj) = tool.as_object() {
        for k in PINNED_TOOL_FIELDS {
            if let Some(v) = obj.get(k) {
                subset.insert(k.to_string(), v.clone());
            }
        }
    }
    format!("sha256:{}", sha256_hex(&Value::Object(subset)))
}

fn write_value(value: &Value, out: &mut String) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&canonical_number(n.as_str())),
        Value::String(s) => write_string(s, out),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(item, out);
            }
            out.push(']');
        }
        Value::Object(map) => {
            // serde_json::Map is a BTreeMap (preserve_order is off): sorted by code point.
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort_unstable();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(k, out);
                out.push(':');
                if let Some(v) = map.get(*k) {
                    write_value(v, out);
                }
            }
            out.push('}');
        }
    }
}

fn write_string(s: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if (c as u32) < 0x20 => {
                let n = c as u32 as usize;
                out.push_str("\\u00");
                out.push(HEX[n >> 4] as char);
                out.push(HEX[n & 0x0f] as char);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Canonical text of a JSON number token as produced by the parser.
pub fn canonical_number(token: &str) -> String {
    let is_float = token.contains(['.', 'e', 'E']);
    if !is_float {
        // Python: json.loads("-0") == 0.
        return if token == "-0" {
            "0".to_string()
        } else {
            token.to_string()
        };
    }
    match token.parse::<f64>() {
        Ok(f) => python_float_repr(f),
        // Unreachable for parser output; keep the token rather than panic.
        Err(_) => token.to_string(),
    }
}

/// Format a float exactly like Python's `repr(float)` (which `json.dumps` uses).
pub fn python_float_repr(f: f64) -> String {
    if f.is_nan() {
        return "NaN".to_string();
    }
    if f.is_infinite() {
        return if f > 0.0 { "Infinity" } else { "-Infinity" }.to_string();
    }
    // serde_json (ryu) gives the same shortest round-trip digits as Python; only the
    // layout differs (exponent zero padding and fixed/scientific choice).
    let shortest = serde_json::Number::from_f64(f)
        .map(|n| n.to_string())
        .unwrap_or_else(|| f.to_string());
    reformat_float(&shortest)
}

fn reformat_float(s: &str) -> String {
    let (neg, rest) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let (mantissa, exp_part) = match rest.find(['e', 'E']) {
        Some(i) => (&rest[..i], rest[i + 1..].parse::<i32>().unwrap_or(0)),
        None => (rest, 0),
    };
    let (int_part, frac_part) = match mantissa.split_once('.') {
        Some((a, b)) => (a, b),
        None => (mantissa, ""),
    };
    let all: String = format!("{int_part}{frac_part}");
    let leading = all.len() - all.trim_start_matches('0').len();
    let digits_all = all.trim_start_matches('0');
    let mut out = String::new();
    if digits_all.is_empty() {
        out.push_str(if neg { "-0.0" } else { "0.0" });
        return out;
    }
    let digits = digits_all.trim_end_matches('0');
    // value = 0.<digits_all> * 10^decpt
    let decpt = int_part.len() as i32 + exp_part - leading as i32;
    if neg {
        out.push('-');
    }
    if decpt <= -4 || decpt > 16 {
        out.push(digits.as_bytes()[0] as char);
        if digits.len() > 1 {
            out.push('.');
            out.push_str(&digits[1..]);
        }
        let e = decpt - 1;
        out.push('e');
        out.push(if e < 0 { '-' } else { '+' });
        let mag = e.unsigned_abs();
        if mag < 10 {
            out.push('0');
        }
        out.push_str(&mag.to_string());
    } else if decpt <= 0 {
        out.push_str("0.");
        for _ in 0..(-decpt) {
            out.push('0');
        }
        out.push_str(digits);
    } else if (decpt as usize) >= digits.len() {
        out.push_str(digits);
        for _ in 0..(decpt as usize - digits.len()) {
            out.push('0');
        }
        out.push_str(".0");
    } else {
        out.push_str(&digits[..decpt as usize]);
        out.push('.');
        out.push_str(&digits[decpt as usize..]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn floats_match_python_repr() {
        let cases = [
            (1.0, "1.0"),
            (0.1, "0.1"),
            (1e100, "1e+100"),
            (-0.0, "-0.0"),
            (1e-7, "1e-07"),
            (1.2345678901234568e20, "1.2345678901234568e+20"),
            (2.5e-300, "2.5e-300"),
            (1e16, "1e+16"),
            (1e15, "1000000000000000.0"),
            (1e-4, "0.0001"),
            (1e-5, "1e-05"),
            (5e-324, "5e-324"),
            (1.5e-5, "1.5e-05"),
            (123.456, "123.456"),
            (-2.5, "-2.5"),
        ];
        for (f, want) in cases {
            assert_eq!(python_float_repr(f), want, "{f:?}");
        }
    }

    #[test]
    fn numbers_int_float_distinction() {
        assert_eq!(canonical_number("-0"), "0");
        assert_eq!(canonical_number("-0.0"), "-0.0");
        assert_eq!(canonical_number("1e2"), "100.0");
        assert_eq!(
            canonical_number("9223372036854775808"),
            "9223372036854775808"
        );
        assert_eq!(canonical_number("1e400"), "Infinity");
        assert_eq!(canonical_number("-1e-400"), "-0.0");
    }
}
