//! An output buffer for encoding.

use crate::{EncodeError, varint::varint_len};
use alloc::vec::Vec;

/// An append-only buffer that values are encoded into.
#[derive(Debug, Default, Clone)]
pub struct Writer {
    /// The bytes written so far.
    buf: Vec<u8>,
}

impl Writer {
    /// Returns an empty writer.
    #[must_use]
    pub const fn new() -> Self {
        Self { buf: Vec::new() }
    }

    /// Returns the bytes written so far.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Returns the bytes written so far without consuming the writer.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Appends raw bytes with no length prefix.
    pub fn bytes(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// Appends one byte.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// Appends a big-endian `uint16`.
    pub fn u16(&mut self, v: u16) {
        self.bytes(&v.to_be_bytes());
    }

    /// Appends a big-endian `uint32`.
    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes());
    }

    /// Appends a big-endian `uint64`.
    pub fn u64(&mut self, v: u64) {
        self.bytes(&v.to_be_bytes());
    }

    /// Appends `value` as a minimally encoded MLS variable-length integer.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if `value` exceeds
    /// [`MAX_VARINT`](crate::MAX_VARINT).
    pub fn varint(&mut self, value: usize) -> Result<(), EncodeError> {
        let (header, n) = varint_header(value)?;
        self.bytes(&header[..n]);
        Ok(())
    }

    /// Appends `bytes` as an `opaque<V>` vector.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if `bytes` is longer than
    /// [`MAX_VARINT`](crate::MAX_VARINT).
    pub fn opaque(&mut self, bytes: &[u8]) -> Result<(), EncodeError> {
        self.varint(bytes.len())?;
        self.bytes(bytes);
        Ok(())
    }

    /// Appends a variable-length vector whose body `f` writes.
    ///
    /// The body is written in place and the length header inserted before
    /// it afterwards, so no temporary buffer is needed.
    ///
    /// # Errors
    ///
    /// Returns the error from `f`, or an [`EncodeError`] if the body is
    /// longer than [`MAX_VARINT`](crate::MAX_VARINT).
    pub fn vector(
        &mut self,
        f: impl FnOnce(&mut Self) -> Result<(), EncodeError>,
    ) -> Result<(), EncodeError> {
        let start = self.buf.len();
        f(self)?;
        let (header, n) = varint_header(self.buf.len() - start)?;
        self.buf.splice(start..start, header[..n].iter().copied());
        Ok(())
    }
}

/// Returns the variable-length integer header for `value` (RFC 9420
/// §2.1.2) in the first `n` bytes of the array, with `n`.
///
/// # Errors
///
/// Returns an [`EncodeError`] if `value` exceeds
/// [`MAX_VARINT`](crate::MAX_VARINT).
fn varint_header(value: usize) -> Result<([u8; 4], usize), EncodeError> {
    let v = u32::try_from(value).map_err(|_| EncodeError { len: value })?;
    let header = match varint_len(v) {
        Some(1) => ([v as u8, 0, 0, 0], 1),
        Some(2) => {
            let [a, b] = (0x4000 | v as u16).to_be_bytes();
            ([a, b, 0, 0], 2)
        }
        Some(_) => ((0x8000_0000 | v).to_be_bytes(), 4),
        None => return Err(EncodeError { len: value }),
    };
    Ok(header)
}
