//! A strict parser for I-JSON (RFC 7493), the profile's encoding of log
//! entries and the witness file.
//!
//! It accepts exactly RFC 8259 JSON texts and then refuses what RFC 7493
//! §2 rules out or the profile adds: duplicate member names, escaped lone
//! surrogates, noncharacters, and numbers beyond a double's range. Other
//! numbers are read as the nearest double, as the profile reads them.

use alloc::collections::BTreeMap;

/// The deepest nesting of arrays and objects accepted, so that parsing
/// never exhausts the stack.
const MAX_DEPTH: usize = 128;

/// A JSON value.
#[derive(Debug, Clone, PartialEq)]
pub(crate) enum Json {
    /// `null`.
    Null,
    /// `true` or `false`.
    Bool(bool),
    /// A number.
    Number(Number),
    /// A string.
    String(String),
    /// An array.
    Array(Vec<Json>),
    /// An object, its member names unique.
    Object(Object),
}

/// A JSON object's members by name.
pub(crate) type Object = BTreeMap<String, Json>;

/// A JSON number.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct Number {
    /// The value, rounded to the nearest double.
    pub(crate) value: f64,
}

impl Json {
    /// Returns the string, if this is one.
    pub(crate) fn as_str(&self) -> Option<&str> {
        match self {
            Self::String(s) => Some(s),
            _ => None,
        }
    }
}

/// A text that is not I-JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotIJson {
    /// The byte offset at which parsing stopped.
    offset: usize,
    /// What is wrong there.
    reason: &'static str,
}

impl NotIJson {
    /// Returns the byte offset in the text at which the violation was
    /// found.
    #[must_use]
    pub fn offset(&self) -> usize {
        self.offset
    }

    /// Returns what the violation is.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl core::fmt::Display for NotIJson {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "not I-JSON at byte {}: {}", self.offset, self.reason)
    }
}

impl core::error::Error for NotIJson {}

/// Parses `text`, one I-JSON value with optional surrounding whitespace.
pub(crate) fn parse(text: &str) -> Result<Json, NotIJson> {
    let mut parser = Parser {
        text,
        bytes: text.as_bytes(),
        pos: 0,
        depth: 0,
    };
    parser.skip_whitespace();
    let value = parser.value()?;
    parser.skip_whitespace();
    if parser.pos != parser.bytes.len() {
        return Err(parser.error("characters after the JSON value"));
    }
    Ok(value)
}

/// Returns whether `c` is a Unicode noncharacter, which RFC 7493 §2.1
/// rules out: U+FDD0 to U+FDEF and the last two code points of every
/// plane.
fn is_noncharacter(c: char) -> bool {
    let c = u32::from(c);
    (0xfdd0..=0xfdef).contains(&c) || c & 0xfffe == 0xfffe
}

/// The parser's position in a text.
struct Parser<'a> {
    /// The text.
    text: &'a str,
    /// The text's bytes.
    bytes: &'a [u8],
    /// The offset of the next byte.
    pos: usize,
    /// The number of arrays and objects open.
    depth: usize,
}

impl Parser<'_> {
    /// Returns an error at the current offset.
    fn error(&self, reason: &'static str) -> NotIJson {
        NotIJson {
            offset: self.pos,
            reason,
        }
    }

    /// Returns the next byte without consuming it.
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    /// Consumes `byte` if it is next.
    fn eat(&mut self, byte: u8) -> bool {
        let next = self.peek() == Some(byte);
        if next {
            self.pos += 1;
        }
        next
    }

    /// Consumes RFC 8259 whitespace: space, tab, LF and CR.
    fn skip_whitespace(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    /// Parses a value starting at the current offset.
    fn value(&mut self) -> Result<Json, NotIJson> {
        match self.peek() {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::String),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            _ => Err(self.error("not a JSON value")),
        }
    }

    /// Parses the literal `word`.
    fn literal(&mut self, word: &str, value: Json) -> Result<Json, NotIJson> {
        if self.bytes[self.pos..].starts_with(word.as_bytes()) {
            self.pos += word.len();
            Ok(value)
        } else {
            Err(self.error("not a JSON value"))
        }
    }

    /// Opens an array or object.
    fn enter(&mut self) -> Result<(), NotIJson> {
        self.depth += 1;
        if self.depth > MAX_DEPTH {
            return Err(self.error("arrays and objects nested more than 128 deep"));
        }
        self.pos += 1;
        self.skip_whitespace();
        Ok(())
    }

    /// Parses an object.
    fn object(&mut self) -> Result<Json, NotIJson> {
        self.enter()?;
        let mut members = Object::new();
        if !self.eat(b'}') {
            loop {
                if self.peek() != Some(b'"') {
                    return Err(self.error("not a member name"));
                }
                let start = self.pos;
                let name = self.string()?;
                self.skip_whitespace();
                if !self.eat(b':') {
                    return Err(self.error("no ':' after a member name"));
                }
                self.skip_whitespace();
                let value = self.value()?;
                if members.insert(name, value).is_some() {
                    return Err(NotIJson {
                        offset: start,
                        reason: "a duplicate member name",
                    });
                }
                self.skip_whitespace();
                if self.eat(b'}') {
                    break;
                }
                if !self.eat(b',') {
                    return Err(self.error("no ',' or '}' after an object member"));
                }
                self.skip_whitespace();
            }
        }
        self.depth -= 1;
        Ok(Json::Object(members))
    }

    /// Parses an array.
    fn array(&mut self) -> Result<Json, NotIJson> {
        self.enter()?;
        let mut items = Vec::new();
        if !self.eat(b']') {
            loop {
                items.push(self.value()?);
                self.skip_whitespace();
                if self.eat(b']') {
                    break;
                }
                if !self.eat(b',') {
                    return Err(self.error("no ',' or ']' after an array element"));
                }
                self.skip_whitespace();
            }
        }
        self.depth -= 1;
        Ok(Json::Array(items))
    }

    /// Parses a string.
    fn string(&mut self) -> Result<String, NotIJson> {
        let start = self.pos;
        self.pos += 1;
        let mut out = String::new();
        loop {
            let run = self.pos;
            while self
                .peek()
                .is_some_and(|b| b != b'"' && b != b'\\' && b >= 0x20)
            {
                self.pos += 1;
            }
            // The run stops only at an ASCII byte or the end, so both ends
            // are character boundaries.
            out.push_str(&self.text[run..self.pos]);
            match self.peek() {
                Some(b'"') => {
                    self.pos += 1;
                    break;
                }
                Some(b'\\') => {
                    self.pos += 1;
                    let c = self.escape()?;
                    out.push(c);
                }
                Some(_) => return Err(self.error("an unescaped control character in a string")),
                None => return Err(self.error("an unterminated string")),
            }
        }
        if out.chars().any(is_noncharacter) {
            return Err(NotIJson {
                offset: start,
                reason: "a string holding a Unicode noncharacter",
            });
        }
        Ok(out)
    }

    /// Parses the escape after a backslash.
    fn escape(&mut self) -> Result<char, NotIJson> {
        let c = match self.peek() {
            Some(b'"') => '"',
            Some(b'\\') => '\\',
            Some(b'/') => '/',
            Some(b'b') => '\u{8}',
            Some(b'f') => '\u{c}',
            Some(b'n') => '\n',
            Some(b'r') => '\r',
            Some(b't') => '\t',
            Some(b'u') => {
                self.pos += 1;
                return self.unicode_escape();
            }
            _ => return Err(self.error("an invalid escape")),
        };
        self.pos += 1;
        Ok(c)
    }

    /// Parses the code point after `\u`, joining a surrogate pair.
    fn unicode_escape(&mut self) -> Result<char, NotIJson> {
        let high = self.hex4()?;
        let code = match high {
            0xd800..=0xdbff => {
                if !(self.eat(b'\\') && self.eat(b'u')) {
                    return Err(self.error("an escaped lone surrogate"));
                }
                let low = self.hex4()?;
                if !(0xdc00..=0xdfff).contains(&low) {
                    return Err(self.error("an escaped lone surrogate"));
                }
                0x10000 + ((high - 0xd800) << 10) + (low - 0xdc00)
            }
            0xdc00..=0xdfff => return Err(self.error("an escaped lone surrogate")),
            _ => high,
        };
        Ok(char::from_u32(code).expect("a non-surrogate below 0x110000 is a char"))
    }

    /// Parses four hexadecimal digits.
    fn hex4(&mut self) -> Result<u32, NotIJson> {
        let digits = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| self.error("a short \\u escape"))?;
        let mut value = 0;
        for &d in digits {
            let v = char::from(d)
                .to_digit(16)
                .ok_or_else(|| self.error("a non-hexadecimal \\u escape"))?;
            value = value * 16 + v;
        }
        self.pos += 4;
        Ok(value)
    }

    /// Consumes ASCII digits, returning how many.
    fn digits(&mut self) -> usize {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        self.pos - start
    }

    /// Parses a number.
    fn number(&mut self) -> Result<Json, NotIJson> {
        let start = self.pos;
        self.eat(b'-');
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                self.digits();
            }
            _ => return Err(self.error("a malformed number")),
        }
        if self.eat(b'.') && self.digits() == 0 {
            return Err(self.error("a malformed number"));
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if !self.eat(b'+') {
                self.eat(b'-');
            }
            if self.digits() == 0 {
                return Err(self.error("a malformed number"));
            }
        }
        let value: f64 = self.text[start..self.pos]
            .parse()
            .map_err(|_| self.error("a malformed number"))?;
        if !value.is_finite() {
            return Err(NotIJson {
                offset: start,
                reason: "a number beyond the range of a double",
            });
        }
        Ok(Json::Number(Number { value }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the reason `text` is not I-JSON.
    fn refusal(text: &str) -> &'static str {
        parse(text).expect_err(text).reason()
    }

    /// Every JSON value type parses, with escapes decoded, surrogate
    /// pairs joined and insignificant whitespace ignored.
    #[test]
    fn parses_json() {
        let value = parse(
            " {\"a\" : [1, -0.5e1, true, false, null, \"\\u00e9\\ud83d\\ude00\\n\\/\"] }\r\n",
        )
        .expect("valid JSON");
        let Json::Object(members) = value else {
            panic!("an object")
        };
        assert_eq!(
            members["a"],
            Json::Array(vec![
                Json::Number(Number { value: 1.0 }),
                Json::Number(Number { value: -5.0 }),
                Json::Bool(true),
                Json::Bool(false),
                Json::Null,
                Json::String("\u{e9}\u{1f600}\n/".to_owned()),
            ])
        );
    }

    /// RFC 7493 §2.3: member names are unique.
    #[test]
    fn refuses_duplicate_member_names() {
        assert_eq!(refusal("{\"a\":1,\"a\":1}"), "a duplicate member name");
        // Equal after unescaping is a duplicate too.
        assert_eq!(
            refusal("{\"a\":1,\"\\u0061\":2}"),
            "a duplicate member name"
        );
    }

    /// RFC 7493 §2.1: no surrogates and no noncharacters, escaped or not.
    #[test]
    fn refuses_surrogates_and_noncharacters() {
        assert_eq!(refusal("\"\\ud800\""), "an escaped lone surrogate");
        assert_eq!(refusal("\"\\udc00\\ud800\""), "an escaped lone surrogate");
        assert_eq!(refusal("\"\\ud800\\u0041\""), "an escaped lone surrogate");
        for text in [
            "\"\\ufdd0\"",
            "\"\u{fdef}\"",
            "\"\\uffff\"",
            "\"\u{10fffe}\"",
        ] {
            assert_eq!(refusal(text), "a string holding a Unicode noncharacter");
        }
        assert_eq!(
            refusal("{\"\\ufffe\":1}"),
            "a string holding a Unicode noncharacter"
        );
    }

    /// A number is read as the nearest double, whatever its literal's
    /// form, and only one beyond a double's range is refused: the
    /// profile's rule, which leaves no other limit.
    #[test]
    fn number_limits() {
        let value = |text| match parse(text) {
            Ok(Json::Number(n)) => n.value,
            other => panic!("{text}: {other:?}"),
        };
        assert_eq!(value("9007199254740993"), 9_007_199_254_740_992.0);
        assert_eq!(
            value("-18446744073709551616"),
            -18_446_744_073_709_551_616.0
        );
        assert_eq!(value("60"), value("60.0"));
        assert_eq!(value("6e1"), 60.0);
        assert_eq!(value("1E30"), 1e30);
        assert_eq!(refusal("1e400"), "a number beyond the range of a double");
        assert_eq!(refusal("-1e400"), "a number beyond the range of a double");
    }

    /// Texts outside RFC 8259's grammar do not parse.
    #[test]
    fn refuses_malformed_json() {
        for text in [
            "",
            "{",
            "{\"a\"}",
            "{\"a\":1,}",
            "[1,]",
            "01",
            "1.",
            ".5",
            "+1",
            "1e",
            "tru",
            "NaN",
            "\"a\tb\"",
            "\"\\x\"",
            "\"\\u12\"",
            "{} {}",
            "\u{feff}{}",
            "'a'",
        ] {
            assert!(parse(text).is_err(), "{text:?}");
        }
    }

    /// Nesting is limited to 128 levels.
    #[test]
    fn nesting_limit() {
        let deep = |n| "[".repeat(n) + &"]".repeat(n);
        assert!(parse(&deep(128)).is_ok());
        assert_eq!(
            refusal(&deep(129)),
            "arrays and objects nested more than 128 deep"
        );
    }
}
