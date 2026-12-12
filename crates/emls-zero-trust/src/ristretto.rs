//! The ristretto255 group (RFC 9496) as the ballot, veto and deal
//! profiles use it. Public are the wire forms of an Element and a
//! Scalar; the decoding, hashing, random Scalars and the proof of
//! knowledge of a key that the profiles share are private to the crate.

use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use emls::error::Refusal;
use emls_crypto::RandomSource;
use sha2::{Digest, Sha512};
use zeroize::Zeroize;

use crate::Error;

/// An Element on the wire: the 32-byte RFC 9496 encoding.
pub type Element = [u8; 32];

/// A Scalar on the wire: 32 little-endian bytes, less than the group
/// order.
pub type ScalarBytes = [u8; 32];

/// Decodes an Element.
pub(crate) fn point(e: &Element) -> Result<RistrettoPoint, Refusal> {
    CompressedRistretto(*e)
        .decompress()
        .ok_or_else(|| "an Element that does not decode".into())
}

/// Decodes a Scalar, refusing one not less than the group order.
pub(crate) fn scalar(s: &ScalarBytes) -> Result<Scalar, Refusal> {
    Option::from(Scalar::from_canonical_bytes(*s))
        .ok_or_else(|| "a Scalar not less than the group order".into())
}

/// Encodes an Element.
pub(crate) fn element(p: &RistrettoPoint) -> Element {
    p.compress().to_bytes()
}

/// The identity Element.
pub(crate) fn identity() -> RistrettoPoint {
    RistrettoPoint::identity()
}

/// The 64-byte SHA-512 hash of `prefix`, `label` and `data`.
fn hash(prefix: &[u8], label: &[u8], data: &[u8]) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(prefix);
    h.update(label);
    h.update(data);
    h.finalize().into()
}

/// `HashToScalar(label, data)` with the profile's `prefix`: the hash
/// reduced as in RFC 9496 §4.4.
pub(crate) fn hash_to_scalar(prefix: &[u8], label: &[u8], data: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(&hash(prefix, label, data))
}

/// `HashToElement(label, data)` with the profile's `prefix`: the element
/// derivation of RFC 9496 §4.3.4 of the hash.
pub(crate) fn hash_to_element(prefix: &[u8], label: &[u8], data: &[u8]) -> RistrettoPoint {
    RistrettoPoint::from_uniform_bytes(&hash(prefix, label, data))
}

/// A uniformly random Scalar: 64 random bytes reduced as in RFC 9496
/// §4.4.
pub(crate) fn random_scalar(rng: &mut dyn RandomSource) -> Result<Scalar, Error> {
    let mut b = [0; 64];
    rng.fill(&mut b).map_err(|_| Error::Randomness)?;
    let s = Scalar::from_bytes_mod_order_wide(&b);
    b.zeroize();
    Ok(s)
}

/// A uniformly random nonzero Scalar. A zero comes with probability
/// 2^-252, so one means the source is broken.
pub(crate) fn random_nonzero(rng: &mut dyn RandomSource) -> Result<Scalar, Error> {
    let s = random_scalar(rng)?;
    if s == Scalar::ZERO {
        return Err(Error::Randomness);
    }
    Ok(s)
}

/// A key `x * G` with its proof of knowledge of `x` under the profile's
/// `prefix` and context `ctx`: `(X, c, z)` with `c = HashToScalar("key",
/// ctx || X || r * G)` and `z = r + c * x`, as the ballot, veto and deal
/// profiles define it.
pub(crate) fn prove_key(
    rng: &mut dyn RandomSource,
    prefix: &[u8],
    ctx: &[u8],
    x: &Scalar,
) -> Result<(Element, ScalarBytes, ScalarBytes), Error> {
    let key = element(&(x * G));
    let r = random_scalar(rng)?;
    let c = hash_to_scalar(prefix, b"key", &[ctx, &key, &element(&(r * G))].concat());
    Ok((key, c.to_bytes(), (r + c * x).to_bytes()))
}

/// Checks a key's proof of knowledge under `prefix` and context `ctx`,
/// refusing the identity, and returns the key.
pub(crate) fn check_key(
    prefix: &[u8],
    ctx: &[u8],
    key: &Element,
    c: &ScalarBytes,
    z: &ScalarBytes,
) -> Result<RistrettoPoint, Refusal> {
    let x = point(key)?;
    let (c, z) = (scalar(c)?, scalar(z)?);
    if x == identity() {
        return Err("a key that is the identity".into());
    }
    if c != hash_to_scalar(
        prefix,
        b"key",
        &[ctx, key, &element(&(z * G - c * x))].concat(),
    ) {
        return Err("a key proof that does not verify".into());
    }
    Ok(x)
}
