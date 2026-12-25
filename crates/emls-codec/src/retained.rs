//! A decoded value together with the exact bytes it was decoded from.

use crate::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use alloc::vec::Vec;
use core::ops::Deref;

/// A value paired with its encoding.
///
/// When decoded, the bytes are exactly the input the value was read from;
/// when built with [`Retained::new`], they are the value's own encoding.
/// Encoding a `Retained<T>` writes the stored bytes unchanged, so a
/// signature or hash computed over a received structure covers the bytes
/// the sender sent, whatever this implementation would have produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Retained<T> {
    /// The decoded value.
    value: T,
    /// The bytes `value` was decoded from, or its encoding.
    bytes: Vec<u8>,
}

impl<T: Encode> Retained<T> {
    /// Encodes `value` and keeps the result alongside it.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if `value` cannot be encoded.
    pub fn new(value: T) -> Result<Self, EncodeError> {
        let bytes = value.to_bytes()?;
        Ok(Self { value, bytes })
    }
}

impl<T> Retained<T> {
    /// Builds a retained value from a value and its exact encoding.
    #[must_use]
    #[cfg(feature = "std")]
    pub(crate) const fn from_parts(value: T, bytes: Vec<u8>) -> Self {
        Self { value, bytes }
    }

    /// Returns the stored encoding.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the value.
    #[must_use]
    pub const fn value(&self) -> &T {
        &self.value
    }

    /// Returns the value, discarding the stored encoding.
    #[must_use]
    pub fn into_value(self) -> T {
        self.value
    }

    /// Splits the value into the decoded value and its stored encoding.
    #[must_use]
    pub fn into_parts(self) -> (T, Vec<u8>) {
        (self.value, self.bytes)
    }
}

impl<T> Deref for Retained<T> {
    type Target = T;

    fn deref(&self) -> &T {
        &self.value
    }
}

impl<T> Encode for Retained<T> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.bytes(&self.bytes);
        Ok(())
    }
}

impl<T: Decode> Decode for Retained<T> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let start = r.offset();
        let value = T::decode(r)?;
        Ok(Self {
            value,
            bytes: r.consumed_since(start)?.to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Retained;
    use crate::{Encode, decode_exact};
    use alloc::vec::Vec;

    /// A decoded `Retained` re-encodes to exactly its input bytes.
    #[test]
    fn keeps_input_bytes() {
        let input = [3u8, 9, 8, 7];
        let r: Retained<Vec<u8>> = decode_exact(&input).unwrap();
        assert_eq!(r.value(), &[9, 8, 7]);
        assert_eq!(r.bytes(), input);
        assert_eq!(r.to_bytes().unwrap(), input);
    }

    /// A `Retained` decoded inside a larger structure keeps only its own
    /// bytes.
    #[test]
    fn keeps_only_its_bytes() {
        let input = [1u8, 0xaa, 2, 5, 6];
        let (a, b): (Retained<Vec<u8>>, Retained<Vec<u8>>) = {
            let mut r = crate::Reader::new(&input);
            let a = crate::Decode::decode(&mut r).unwrap();
            let b = crate::Decode::decode(&mut r).unwrap();
            r.finish().unwrap();
            (a, b)
        };
        assert_eq!(a.bytes(), [1, 0xaa]);
        assert_eq!(b.bytes(), [2, 5, 6]);
    }
}
