//! The JSON Canonicalization Scheme (JCS, RFC 8785), the canonical form
//! did:webvh hashes and eddsa-jcs-2022 signs.

pub use crate::json::NotIJson;
use crate::json::{self, Json, Object};

/// Returns the JCS form of the I-JSON text `text`.
///
/// # Errors
///
/// Returns [`NotIJson`] if `text` is not one I-JSON value (RFC 7493):
/// malformed JSON, a duplicate member name, a lone surrogate, a
/// noncharacter, a number beyond a double's range, or an integer beyond
/// ±(2^53 − 1).
pub fn canonicalize(text: &str) -> Result<String, NotIJson> {
    json::parse(text).map(|value| to_string(&value))
}

/// Returns the JCS form of `value`.
pub(crate) fn to_string(value: &Json) -> String {
    let mut out = String::new();
    write(value, &mut out);
    out
}

/// Returns the JCS form of the object with `members`.
pub(crate) fn object_to_string(members: &Object) -> String {
    let mut out = String::new();
    write_object(members, &mut out);
    out
}

/// Appends the JCS form of `value` to `out` (RFC 8785 §3.2).
fn write(value: &Json, out: &mut String) {
    match value {
        Json::Null => out.push_str("null"),
        Json::Bool(true) => out.push_str("true"),
        Json::Bool(false) => out.push_str("false"),
        Json::Number(n) => write_number(n.value, out),
        Json::String(s) => write_string(s, out),
        Json::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write(item, out);
            }
            out.push(']');
        }
        Json::Object(members) => write_object(members, out),
    }
}

/// Appends the JCS form of the object with `members` to `out`, its
/// members sorted by their names' UTF-16 code units (§3.2.3).
fn write_object(members: &Object, out: &mut String) {
    let mut sorted: Vec<_> = members.iter().collect();
    sorted.sort_by(|a, b| a.0.encode_utf16().cmp(b.0.encode_utf16()));
    out.push('{');
    for (i, (name, member)) in sorted.into_iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        write_string(name, out);
        out.push(':');
        write(member, out);
    }
    out.push('}');
}

/// Appends a string as §3.2.2.2 serializes it: ECMAScript
/// `JSON.stringify`, which escapes only `"`, `\` and controls.
fn write_string(s: &str, out: &mut String) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c < ' ' => {
                out.push_str("\\u00");
                out.push(hex_digit(u32::from(c) >> 4));
                out.push(hex_digit(u32::from(c) & 0xf));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Returns the lowercase hexadecimal digit for `value`, below 16.
fn hex_digit(value: u32) -> char {
    char::from_digit(value, 16).expect("a nibble is a hexadecimal digit")
}

/// Appends a finite number as §3.2.2.3 serializes it: ECMAScript
/// `Number.prototype.toString` (ECMA-262 §6.1.6.1.20).
///
/// ECMAScript takes the shortest decimal digits that round-trip to the
/// same double, the closest such digits, and of two equally close the
/// even one. Rust's `{:e}` gives the shortest closest digits but may
/// break that tie the other way, so [`even_tie`] corrects it.
fn write_number(value: f64, out: &mut String) {
    if value == 0.0 {
        // Both zeros are "0".
        out.push('0');
        return;
    }
    if value < 0.0 {
        out.push('-');
    }
    let scientific = format!("{:e}", value.abs());
    let (mantissa, exponent) = scientific.split_once('e').expect("{:e} writes an exponent");
    let exponent: i32 = exponent.parse().expect("{:e} writes an integer exponent");
    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    // The value is 0.digits × 10^n, with k digits.
    let n = exponent + 1;
    let digits = even_tie(digits, n, value.abs());
    let k = i32::try_from(digits.len()).expect("a double has at most 17 significant digits");
    let zeros = |count: i32| "0".repeat(usize::try_from(count).expect("a positive count"));
    if k <= n && n <= 21 {
        out.push_str(&digits);
        out.push_str(&zeros(n - k));
    } else if 0 < n && n <= 21 {
        let (whole, fraction) = digits.split_at(usize::try_from(n).expect("n is positive"));
        out.push_str(whole);
        out.push('.');
        out.push_str(fraction);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.push_str(&zeros(-n));
        out.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at(1);
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        out.push(if n > 0 { '+' } else { '-' });
        out.push_str(&(n - 1).unsigned_abs().to_string());
    }
}

/// Returns `digits` (the shortest digits of `value`, which is
/// 0.`digits` × 10^`n`), or the other string of as many digits that is as
/// close to `value` and also round-trips, if that one ends in an even
/// digit (ECMA-262 §6.1.6.1.20 step 5).
///
/// Two such strings exist only when `value` lies exactly halfway between
/// them, so its exact decimal expansion is one digit longer, ending in 5.
fn even_tie(digits: String, n: i32, value: f64) -> String {
    if !may_tie(value) {
        return digits;
    }
    // may_tie bounds the exact expansion to 41 significant digits.
    let exact = format!("{value:.50e}");
    let (mantissa, exponent) = exact.split_once('e').expect("{:e} writes an exponent");
    let exact_n = exponent
        .parse::<i32>()
        .expect("{:e} writes an integer exponent")
        + 1;
    let exact_digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    let exact_digits = exact_digits.trim_end_matches('0');
    if exact_n != n || exact_digits.len() != digits.len() + 1 || !exact_digits.ends_with('5') {
        return digits;
    }
    let lower = exact_digits[..digits.len()].to_owned();
    let Some(upper) = increment(&lower) else {
        return digits;
    };
    if digits != lower && digits != upper {
        return digits;
    }
    let even = if lower.ends_with(['0', '2', '4', '6', '8']) {
        lower
    } else {
        upper
    };
    if format!("0.{even}e{n}").parse::<f64>() == Ok(value) {
        even
    } else {
        digits
    }
}

/// Returns whether the nonzero `value`'s exact decimal expansion may be
/// short enough for [`even_tie`]: at most 18 significant digits, one more
/// than the shortest form's 17.
///
/// Write `value` as m × 2^e with m odd. For e < 0 its expansion is
/// m × 5^-e significant digits, at least 5^-e > 10^18 once -e > 25; for
/// e ≥ 0 it is m × 2^e, which ends in at most 22 zeros (5^22 is the
/// largest power of five below 2^53), so it has at least 2^(e-22) as its
/// significant part, more than 10^18 once e > 82. Inside the bound the
/// expansion has at most 41 significant digits (m < 2^53 times 2^82 or
/// 5^25), where an unbounded value has up to 767, whose formatting is
/// costly.
fn may_tie(value: f64) -> bool {
    let bits = value.to_bits();
    let biased = i32::try_from((bits >> 52) & 0x7ff).expect("an 11-bit exponent");
    let fraction = bits & ((1 << 52) - 1);
    let (m, e) = if biased == 0 {
        (fraction, -1074)
    } else {
        (fraction | (1 << 52), biased - 1075)
    };
    let e = e + i32::try_from(m.trailing_zeros()).expect("at most 64");
    (-25..=82).contains(&e)
}

/// Returns the decimal digit string `digits` plus one, or `None` if that
/// needs another digit.
fn increment(digits: &str) -> Option<String> {
    let mut bytes = digits.as_bytes().to_vec();
    for byte in bytes.iter_mut().rev() {
        if *byte == b'9' {
            *byte = b'0';
        } else {
            *byte += 1;
            return String::from_utf8(bytes).ok();
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the JCS form of the double with IEEE 754 bits `bits`.
    fn number(bits: u64) -> String {
        let mut out = String::new();
        write_number(f64::from_bits(bits), &mut out);
        out
    }

    /// RFC 8785 Appendix B: the serialization of every sample double,
    /// covering each ECMAScript layout and the closest-digits choice.
    #[test]
    fn rfc8785_appendix_b_numbers() {
        let samples: [(u64, &str); 24] = [
            (0x0000_0000_0000_0000, "0"),
            (0x8000_0000_0000_0000, "0"),
            (0x0000_0000_0000_0001, "5e-324"),
            (0x8000_0000_0000_0001, "-5e-324"),
            (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
            (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
            (0x4340_0000_0000_0000, "9007199254740992"),
            (0xc340_0000_0000_0000, "-9007199254740992"),
            (0x4430_0000_0000_0000, "295147905179352830000"),
            (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
            (0x44b5_2d02_c7e1_4af6, "1e+23"),
            (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
            (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
            (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
            (0x444b_1ae4_d6e2_ef50, "1e+21"),
            (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
            (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
            (0x41b3_de43_5555_5553, "333333333.3333332"),
            (0x41b3_de43_5555_5554, "333333333.33333325"),
            (0x41b3_de43_5555_5555, "333333333.3333333"),
            (0x41b3_de43_5555_5556, "333333333.3333334"),
            (0x41b3_de43_5555_5557, "333333333.33333343"),
            (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
            (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
        ];
        for (bits, expected) in samples {
            assert_eq!(number(bits), expected, "{bits:#018x}");
        }
    }

    /// A double exactly halfway between two shortest digit strings takes
    /// the even one, as ECMAScript (Node) writes these, where Rust's `{:e}`
    /// gives the odd one.
    #[test]
    fn ties_take_the_even_digits() {
        assert_eq!(number(0x42eb_dac0_2547_4844), "245010723912258.12");
        assert_eq!(number(0xc269_c6f4_95aa_b900), "-885696802133.7812");
    }

    /// The digits the bound in [`may_tie`] lets through, with a 51-digit
    /// expansion, are those an unbounded expansion gives, over the
    /// exponents on both sides of the bound and doubles that tie.
    #[test]
    fn the_tie_bound_keeps_every_tie() {
        /// [`even_tie`] without the bound, as it was.
        fn reference(digits: String, n: i32, value: f64) -> String {
            let exact = format!("{value:.800e}");
            let (mantissa, exponent) = exact.split_once('e').expect("an exponent");
            let exact_n = exponent.parse::<i32>().expect("an integer") + 1;
            let exact_digits: String = mantissa.chars().filter(|&c| c != '.').collect();
            let exact_digits = exact_digits.trim_end_matches('0');
            if exact_n != n
                || exact_digits.len() != digits.len() + 1
                || !exact_digits.ends_with('5')
            {
                return digits;
            }
            let lower = exact_digits[..digits.len()].to_owned();
            let Some(upper) = increment(&lower) else {
                return digits;
            };
            if digits != lower && digits != upper {
                return digits;
            }
            let even = if lower.ends_with(['0', '2', '4', '6', '8']) {
                lower
            } else {
                upper
            };
            if format!("0.{even}e{n}").parse::<f64>() == Ok(value) {
                even
            } else {
                digits
            }
        }
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut ties = 0;
        for i in 0..200_000_u32 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            // Mantissas with few low bits set, so that many values are
            // short, at every exponent from 2^-120 to 2^120.
            let mantissa = (state >> 11) & !((1 << (state % 52)) - 1) & ((1 << 52) - 1);
            let exponent = 1023 - 120 + u64::from(i % 241);
            let value = f64::from_bits((exponent << 52) | mantissa);
            let (mantissa, exponent) = format!("{value:e}")
                .split_once('e')
                .map(|(m, e)| {
                    (
                        m.replace('.', ""),
                        e.parse::<i32>().expect("an integer") + 1,
                    )
                })
                .expect("an exponent");
            let ours = even_tie(mantissa.clone(), exponent, value);
            ties += usize::from(ours != mantissa);
            assert_eq!(ours, reference(mantissa, exponent, value), "{value:e}");
        }
        assert!(ties > 0, "the sample holds ties");
        assert!(!may_tie(5e-324) && !may_tie(1e-300) && !may_tie(1e300));
        assert!(may_tie(1.0) && may_tie(0.375) && may_tie(1e22));
    }

    /// RFC 8785 §3.2.2: the sample input's canonical form, whitespace
    /// removed, members sorted, strings and numbers normalized.
    #[test]
    fn rfc8785_section_3_2_2_example() {
        let input = r#"{
  "numbers": [333333333.33333329, 1E30, 4.50,
              2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}"#;
        assert_eq!(
            canonicalize(input).expect("I-JSON"),
            r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}"#
        );
    }

    /// RFC 8785 §3.2.3: member names sort by UTF-16 code units, so U+1F600
    /// (surrogates 0xD83D 0xDE00) sorts before U+FB33, unlike in UTF-8.
    #[test]
    fn rfc8785_section_3_2_3_sorting() {
        let input = r#"{
  "\u20ac": "Euro Sign",
  "\r": "Carriage Return",
  "\ufb33": "Hebrew Letter Dalet With Dagesh",
  "1": "One",
  "\ud83d\ude00": "Emoji: Grinning Face",
  "\u0080": "Control",
  "\u00f6": "Latin Small Letter O With Diaeresis"
}"#;
        assert_eq!(
            canonicalize(input).expect("I-JSON"),
            "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\
             \"\u{f6}\":\"Latin Small Letter O With Diaeresis\",\"\u{20ac}\":\"Euro Sign\",\
             \"\u{1f600}\":\"Emoji: Grinning Face\",\"\u{fb33}\":\"Hebrew Letter Dalet With Dagesh\"}"
        );
    }

    /// Controls without a short escape are `\u00xx` in lowercase; DEL,
    /// U+2028 and `/` are written as they are.
    #[test]
    fn string_escapes() {
        assert_eq!(
            canonicalize("\"\\u0000\\u001F\\u007f\\u2028/\\b\\f\\t\"").expect("I-JSON"),
            "\"\\u0000\\u001f\u{7f}\u{2028}/\\b\\f\\t\""
        );
    }

    /// A text that is not I-JSON has no canonical form.
    #[test]
    fn refuses_non_i_json() {
        assert!(canonicalize("{\"a\":1,\"a\":2}").is_err());
        assert!(canonicalize("1e999").is_err());
    }
}
