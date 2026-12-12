//! How much zero padding a member adds to the content of a PrivateMessage
//! (RFC 9420 §6.3.1).
//!
//! The ciphertext of a PrivateMessage is as long as its content plus the
//! padding, so without padding it tells anyone who sees it the exact
//! length of the application data or proposal inside. RFC 9420 §15.1
//! leaves the scheme to the application. [`Padding`] offers an explicit
//! byte count and two schemes that derive the count from the content's
//! length: a step function, which agrees with mls-rs's default, and
//! Padmé.
//!
//! Padding concerns only the sender. A receiver accepts any amount of
//! zero padding and refuses a nonzero byte in it (§6.3.1), whichever
//! scheme, if any, the sender used.

/// The zero padding a member adds to a PrivateMessage.
///
/// The length a scheme pads is that of the `PrivateMessageContent`
/// without padding (RFC 9420 §6.3.1): the content, its signature and, for
/// a commit, the confirmation tag. The AEAD tag and the message's other
/// fields come on top, and are the same for every message of a group's
/// suite.
///
/// The default is no padding. An integer converts to [`Padding::Bytes`],
/// so a byte count can be passed wherever a `Padding` is taken.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Padding {
    /// Exactly this many zero bytes, whatever the content's length.
    Bytes(usize),
    /// Pads to the next of four evenly spaced sizes between consecutive
    /// powers of two, and to a multiple of 32 bytes below 256: the scheme
    /// mls-rs uses by default (mls-rs 0.58, `PaddingMode::StepFunction`),
    /// so padded messages of the same content length have the same
    /// length from either implementation.
    ///
    /// A content of length `L` is padded to the least multiple of
    /// `B = max(32, P / 8)` greater than `L`, where `P` is the least power
    /// of two greater than `L`. At least one byte is always added. A
    /// receiver learns `L` only to within `B`. The overhead is at most `B`:
    /// 32 bytes below 256, and at most a quarter of `L` from 128 up.
    StepFunction,
    /// Padmé, from Algorithm 1 of K. Nikitin, L. Barman, W. Lueks,
    /// M. Underwood, J.-P. Hubaux and B. Ford, "Reducing Metadata Leakage
    /// from Encrypted Files and Communication with PURBs", Proceedings on
    /// Privacy Enhancing Technologies 2019(4), pp. 6-33,
    /// <https://doi.org/10.2478/popets-2019-0056>.
    ///
    /// A content of length `L`, at least 2, whose highest set bit is
    /// `E`, is rounded up to a multiple of `2^(E - S)`, where `S` is the
    /// number of bits needed to write `E`. The padded length reveals
    /// O(log log L) bits about `L`, and adds at most 11.11% of `L`
    /// (`L = 9` becomes 10). Lengths 0 and 1 are left as they are, and so
    /// are powers of two. mls-rs offers the same scheme
    /// (`PaddingMode::Padme`).
    Padme,
}

impl Padding {
    /// No padding: zero bytes.
    pub const NONE: Self = Self::Bytes(0);

    /// Returns how many zero bytes to add to a `PrivateMessageContent` of
    /// `content_len` bytes, without padding, under this scheme.
    ///
    /// A length so large that its padded length would not fit in a
    /// `usize` is not padded by [`Padding::StepFunction`] or
    /// [`Padding::Padme`]; no message that long can be held in memory.
    #[must_use]
    pub const fn padding_len(self, content_len: usize) -> usize {
        match self {
            Self::Bytes(n) => n,
            Self::StepFunction => match step_function(content_len) {
                Some(padded) => padded - content_len,
                None => 0,
            },
            Self::Padme => match padme(content_len) {
                Some(padded) => padded - content_len,
                None => 0,
            },
        }
    }
}

impl Default for Padding {
    /// No padding, [`Padding::NONE`].
    fn default() -> Self {
        Self::NONE
    }
}

impl From<usize> for Padding {
    /// Pads by exactly `bytes` zero bytes.
    fn from(bytes: usize) -> Self {
        Self::Bytes(bytes)
    }
}

/// Returns the length [`Padding::StepFunction`] pads `len` to, or `None`
/// if it does not fit in a `usize`.
const fn step_function(len: usize) -> Option<usize> {
    // `P`, the least power of two greater than `len`, but at least 256,
    // so that the block `P / 8` is at least 32 bytes.
    let Some(above) = len.checked_add(1) else {
        return None;
    };
    let Some(power) = above.checked_next_power_of_two() else {
        return None;
    };
    let power = if power < 256 { 256 } else { power };
    let block = power >> 3;
    // Setting the bits below the block and adding one yields the least
    // multiple of the block greater than `len`.
    (len | (block - 1)).checked_add(1)
}

/// Returns the length [`Padding::Padme`] pads `len` to, or `None` if it
/// does not fit in a `usize`.
const fn padme(len: usize) -> Option<usize> {
    if len < 2 {
        // log2(0) is undefined, and the algorithm leaves 1 as it is.
        return Some(len);
    }
    // E, the exponent of `len`'s highest bit, is at least 1, so S, the
    // bits needed to write E, is at most E.
    let exponent = len.ilog2();
    let exponent_bits = exponent.ilog2() + 1;
    let mask = (1usize << (exponent - exponent_bits)) - 1;
    match len.checked_add(mask) {
        Some(sum) => Some(sum & !mask),
        None => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    /// Returns the length `scheme` pads `len` to.
    fn padded(scheme: Padding, len: usize) -> usize {
        len + scheme.padding_len(len)
    }

    /// An explicit count is added whatever the length, and the default
    /// and an integer are such counts.
    #[test]
    fn bytes_adds_the_count() {
        for len in [0, 1, 100, 10_000] {
            assert_eq!(Padding::Bytes(7).padding_len(len), 7);
            assert_eq!(Padding::NONE.padding_len(len), 0);
        }
        assert_eq!(Padding::default(), Padding::NONE);
        assert_eq!(Padding::from(12), Padding::Bytes(12));
    }

    /// The step function gives the sizes mls-rs 0.58's own tests expect
    /// of its `PaddingMode::StepFunction` (`src/group/padding.rs`).
    #[test]
    fn step_function_agrees_with_mls_rs() {
        for (len, expected) in [
            (0, 32),
            (63, 64),
            (64, 96),
            (65, 96),
            (127, 128),
            (128, 160),
            (129, 160),
            (260, 320),
            (330, 384),
            (390, 448),
            (490, 512),
        ] {
            assert_eq!(padded(Padding::StepFunction, len), expected, "{len}");
        }
    }

    /// Padmé gives the sizes of the paper's reference implementation, as
    /// mls-rs 0.58's tests list them (`src/group/padding.rs`), including
    /// its exceptions for 0 and 1.
    #[test]
    fn padme_agrees_with_the_reference() {
        assert_eq!(padded(Padding::Padme, 0), 0);
        assert_eq!(padded(Padding::Padme, 1), 1);
        for i in 0..usize::BITS {
            assert_eq!(padded(Padding::Padme, 1 << i), 1 << i);
        }
        let mut power = 1usize;
        for expected in [1, 10, 104, 1024, 10240, 100_352, 1_015_808, 10_223_616] {
            assert_eq!(padded(Padding::Padme, power), expected, "{power}");
            power *= 10;
        }
        for (len, expected) in [
            (441_181_141, 444_596_224),
            (942_823_001, 956_301_312),
            (1_017_891_638, 1_023_410_176),
            (1_045_008_200, 1_056_964_608),
            (2_068_479_553, 2_080_374_784),
            (2_096_246_256, 2_113_929_216),
        ] {
            assert_eq!(padded(Padding::Padme, len), expected, "{len}");
        }
    }

    /// A length whose padded length would overflow is left unpadded
    /// rather than panicking.
    #[test]
    fn overflowing_lengths_are_not_padded() {
        assert_eq!(Padding::StepFunction.padding_len(usize::MAX), 0);
        assert_eq!(Padding::StepFunction.padding_len(usize::MAX - 1), 0);
        assert_eq!(Padding::Padme.padding_len(usize::MAX), 0);
        assert_eq!(Padding::Padme.padding_len(usize::MAX - 2), 0);
    }

    proptest! {
        /// The step function adds between one byte and a block, where a
        /// block is an eighth of the least power of two above the length
        /// and at least 32, and lands on a multiple of the block.
        #[test]
        fn step_function_pads_to_the_next_block(len in 0usize..1 << 24) {
            let block = (len + 1).next_power_of_two().max(256) / 8;
            let out = padded(Padding::StepFunction, len);
            prop_assert!(out > len && out - len <= block);
            prop_assert_eq!(out % block, 0);
        }

        /// Padmé never shrinks a length, adds at most a ninth of it, and
        /// rounds it to a multiple of 2^(E - S).
        #[test]
        fn padme_bounds_its_overhead(len in 2usize..1 << 30) {
            let out = padded(Padding::Padme, len);
            prop_assert!(out >= len);
            prop_assert!((out - len) * 9 <= len);
            let exponent = len.ilog2();
            let kept = exponent.ilog2() + 1;
            prop_assert!(out.trailing_zeros() >= exponent - kept);
        }
    }
}
