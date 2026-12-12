//! Error types for encoding and decoding.

/// The reason a decode failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// The input ended before the value was complete.
    #[error("the input ended before the value was complete")]
    UnexpectedEnd,
    /// A variable-length integer started with the reserved prefix `0b11`.
    #[error("a variable-length integer has the reserved prefix 0b11")]
    InvalidVarintPrefix,
    /// A variable-length integer used more bytes than its value needs
    /// (RFC 9420 §2.1.2 requires treating this as malformed).
    #[error("a variable-length integer is not minimally encoded")]
    NonMinimalVarint,
    /// Bytes were left over after a value that had to fill its input.
    #[error("bytes are left over after the value")]
    TrailingBytes,
    /// A vector element consumed no bytes.
    #[error("a vector element is empty")]
    EmptyElement,
    /// A type code has no registered handler, so its encoding (which has no
    /// length prefix) cannot be parsed.
    #[error("unsupported {what} {code}")]
    Unsupported {
        /// The kind of type code, such as `"proposal type"`.
        what: &'static str,
        /// The type code.
        code: u16,
    },
    /// A field held a value its type does not allow, such as an
    /// `optional<T>` tag other than 0 or 1.
    #[error("invalid {what}")]
    InvalidValue {
        /// The field or type whose value was invalid.
        what: &'static str,
    },
}

/// A failure to decode, with the input offset at which it was detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("malformed encoding at byte {offset}: {kind}")]
pub struct DecodeError {
    /// What was wrong with the input.
    pub kind: DecodeErrorKind,
    /// The offset into the outermost input where the problem was found.
    pub offset: usize,
}

/// A failure to encode: a vector too long for the MLS length encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("vector of {len} bytes exceeds the MLS maximum of 2^30 - 1")]
pub struct EncodeError {
    /// The encoded length of the vector that was too long.
    pub len: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    /// A decode error's message names the offset and the reason in words,
    /// with no Rust syntax.
    #[test]
    fn a_decode_error_reads_as_words() {
        let error = DecodeError {
            kind: DecodeErrorKind::Unsupported {
                what: "proposal type",
                code: 10,
            },
            offset: 3,
        };
        assert_eq!(
            error.to_string(),
            "malformed encoding at byte 3: unsupported proposal type 10"
        );
    }
}
