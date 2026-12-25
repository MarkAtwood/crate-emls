//! The ristretto255 group (RFC 9496) as the ballot, veto and deal
//! profiles use it. Public are the wire forms of an Element and a
//! Scalar; the decoding, hashing, random Scalars and the proof of
//! knowledge of a key that the profiles share are private to the crate.

use alloc::vec::Vec;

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

/// The RFC 9380 suite ID for ristretto255, which names XMD with SHA-512.
const SUITE_ID: &[u8] = b"ristretto255_XMD:SHA-512_R255MAP_RO_";

/// The domain separation tag for one use: `MLS-ZT-v1-<label>-with-<suite>`,
/// with the profile's `prefix` in front of the label.
///
/// Fixed ASCII. It carries no `group_id`, no `run_id` and nothing else a
/// member chooses, so it cannot exceed the 255 bytes `expand_message`
/// allows and never reaches RFC 9380 §5.3.3's oversize-tag rule. What
/// separates one run from another rides in the message instead.
fn dst(prefix: &[u8], label: &[u8]) -> Vec<u8> {
    [b"MLS-ZT-v1-", prefix, label, b"-with-", SUITE_ID].concat()
}

/// `expand_message_xmd` with SHA-512, RFC 9380 §5.3.1.
fn expand_message_xmd(msg: &[u8], tag: &[u8], length: usize) -> Vec<u8> {
    const B_IN: usize = 64;
    const S_IN: usize = 128;
    let ell = length.div_ceil(B_IN);
    // RFC 9380 section 5.3.1 step 2. Unreachable from this crate, whose
    // only lengths are 48 and 64 under a fixed tag, so this is an
    // assertion and not an error in the signature; it is not a
    // debug_assert, because a caller that reaches it in release has
    // produced a value no other implementation would agree with.
    assert!(
        ell <= 255 && length <= 65535 && tag.len() <= 255,
        "expand_message_xmd outside the range RFC 9380 allows"
    );
    let tag_prime = [tag, &[tag.len() as u8]].concat();

    let mut h = Sha512::new();
    h.update([0u8; S_IN]);
    h.update(msg);
    h.update(
        u16::try_from(length)
            .expect("length fits in two octets")
            .to_be_bytes(),
    );
    h.update([0u8]);
    h.update(&tag_prime);
    let b_0: [u8; B_IN] = h.finalize().into();

    let mut h = Sha512::new();
    h.update(b_0);
    h.update([1u8]);
    h.update(&tag_prime);
    let mut b_i: [u8; B_IN] = h.finalize().into();

    let mut out = Vec::with_capacity(ell * B_IN);
    out.extend_from_slice(&b_i);
    for i in 2..=ell {
        let mut h = Sha512::new();
        h.update(core::array::from_fn::<u8, B_IN, _>(|j| b_0[j] ^ b_i[j]));
        h.update([i as u8]);
        h.update(&tag_prime);
        b_i = h.finalize().into();
        out.extend_from_slice(&b_i);
    }
    out.truncate(length);
    out
}

/// `HashToScalar(label, data)` with the profile's `prefix`: `hash_to_field`
/// of RFC 9380 with m = 1, over the integers modulo the group order.
///
/// L = ceil((253 + 128) / 8) = 48 for ristretto255.
pub(crate) fn hash_to_scalar(prefix: &[u8], label: &[u8], data: &[u8]) -> Scalar {
    let mut wide = [0u8; 64];
    wide[16..].copy_from_slice(&expand_message_xmd(data, &dst(prefix, label), 48));
    wide.reverse(); // the expansion is big-endian; the reduction is not
    Scalar::from_bytes_mod_order_wide(&wide)
}

/// `HashToElement(label, data)` with the profile's `prefix`: `hash_to_curve`
/// of RFC 9380 for ristretto255, which is the one-way map of 64 bytes of
/// `expand_message_xmd` and not of a bare SHA-512.
pub(crate) fn hash_to_element(prefix: &[u8], label: &[u8], data: &[u8]) -> RistrettoPoint {
    let mut wide = [0u8; 64];
    wide.copy_from_slice(&expand_message_xmd(data, &dst(prefix, label), 64));
    RistrettoPoint::from_uniform_bytes(&wide)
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;

    /// RFC 9380 Appendix K.3, `expand_message_xmd(SHA-512)`.
    ///
    /// Everything the profiles hash goes through this function. Agreement
    /// with the Python reference is no evidence that either matches RFC
    /// 9380, so these are the RFC's own vectors.
    ///
    /// They also cover the only case the protocol never reaches:
    /// `hash_to_scalar` asks for 48 bytes and `hash_to_element` for 64,
    /// both one SHA-512 block, so `ell` is always 1 and the loop never
    /// runs in anger. The 128-byte cases are the only thing that drives
    /// it.
    const DST: &[u8] = b"QUUX-V01-CS02-with-expander-SHA512-256";

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    #[test]
    fn expand_message_xmd_matches_rfc_9380() {
        let q128: String = core::iter::once("q128_")
            .chain(core::iter::repeat_n("q", 128))
            .collect();
        let a512: String = core::iter::once("a512_")
            .chain(core::iter::repeat_n("a", 512))
            .collect();
        let cases: &[(&str, usize, &str)] = &[
            (
                "",
                32,
                "6b9a7312411d92f921c6f68ca0b6380730a1a4d982c507211a90964c394179ba",
            ),
            (
                "abc",
                32,
                "0da749f12fbe5483eb066a5f595055679b976e93abe9be6f0f6318bce7aca8dc",
            ),
            (
                "abcdef0123456789",
                32,
                "087e45a86e2939ee8b91100af1583c4938e0f5fc6c9db4b107b83346bc967f58",
            ),
            (
                &q128,
                32,
                "7336234ee9983902440f6bc35b348352013becd88938d2afec44311caf8356b3",
            ),
            (
                &a512,
                32,
                "57b5f7e766d5be68a6bfe1768e3c2b7f1228b3e4b3134956dd73a59b954c66f4",
            ),
            (
                "",
                128,
                "41b037d1734a5f8df225dd8c7de38f851efdb45c372887be655212d07251b921b052b62eaed99b46f72f2ef4cc96bfaf254ebbbec091e1a3b9e4fb5e5b619d2e0c5414800a1d882b62bb5cd1778f098b8eb6cb399d5d9d18f5d5842cf5d13d7eb00a7cff859b605da678b318bd0e65ebff70bec88c753b159a805d2c89c55961",
            ),
            (
                "abc",
                128,
                "7f1dddd13c08b543f2e2037b14cefb255b44c83cc397c1786d975653e36a6b11bdd7732d8b38adb4a0edc26a0cef4bb45217135456e58fbca1703cd6032cb1347ee720b87972d63fbf232587043ed2901bce7f22610c0419751c065922b488431851041310ad659e4b23520e1772ab29dcdeb2002222a363f0c2b1c972b3efe1",
            ),
            (
                "abcdef0123456789",
                128,
                "3f721f208e6199fe903545abc26c837ce59ac6fa45733f1baaf0222f8b7acb0424814fcb5eecf6c1d38f06e9d0a6ccfbf85ae612ab8735dfdf9ce84c372a77c8f9e1c1e952c3a61b7567dd0693016af51d2745822663d0c2367e3f4f0bed827feecc2aaf98c949b5ed0d35c3f1023d64ad1407924288d366ea159f46287e61ac",
            ),
            (
                &q128,
                128,
                "b799b045a58c8d2b4334cf54b78260b45eec544f9f2fb5bd12fb603eaee70db7317bf807c406e26373922b7b8920fa29142703dd52bdf280084fb7ef69da78afdf80b3586395b433dc66cde048a258e476a561e9deba7060af40adf30c64249ca7ddea79806ee5beb9a1422949471d267b21bc88e688e4014087a0b592b695ed",
            ),
            (
                &a512,
                128,
                "05b0bfef265dcee87654372777b7c44177e2ae4c13a27f103340d9cd11c86cb2426ffcad5bd964080c2aee97f03be1ca18e30a1f14e27bc11ebbd650f305269cc9fb1db08bf90bfc79b42a952b46daf810359e7bc36452684784a64952c343c52e5124cd1f71d474d5197fefc571a92929c9084ffe1112cf5eea5192ebff330b",
            ),
        ];
        for (msg, length, want) in cases {
            assert_eq!(
                hex(&expand_message_xmd(msg.as_bytes(), DST, *length)),
                *want,
                "msg of {} bytes, length {length}",
                msg.len()
            );
        }
    }

    #[test]
    fn the_lengths_this_crate_asks_for_are_one_block() {
        // Why the loop needs vectors of its own: neither real caller
        // reaches it.
        for length in [48usize, 64] {
            assert_eq!(length.div_ceil(64), 1);
        }
    }

    #[test]
    #[should_panic(expected = "outside the range RFC 9380 allows")]
    fn a_tag_over_255_bytes_is_refused() {
        expand_message_xmd(b"x", &[b'd'; 256], 32);
    }

    #[test]
    #[should_panic(expected = "outside the range RFC 9380 allows")]
    fn an_ell_over_255_is_refused() {
        expand_message_xmd(b"x", DST, 256 * 64);
    }

    /// The domain separation tag this crate builds is fixed ASCII, so it
    /// can never reach the oversize-tag rule however long a `group_id` or
    /// `run_id` is.
    #[test]
    fn the_tag_carries_nothing_a_member_chooses() {
        let tag = dst(b"deal-", b"card");
        assert!(tag.len() < 255);
        assert!(tag.iter().all(|c| (32..127).contains(c)));
        assert_eq!(
            tag,
            b"MLS-ZT-v1-deal-card-with-ristretto255_XMD:SHA-512_R255MAP_RO_"
        );
    }

    /// With the label concatenated onto the message rather than placed in
    /// the tag, `("gen", "2" || x)` and `("gen2", x)` were the same
    /// element. `expand_message_xmd` appends the tag's length, so they are
    /// not.
    #[test]
    fn a_label_cannot_be_read_as_the_start_of_another() {
        assert_ne!(
            hash_to_element(b"deal-", b"gen", b"2\xaa\xbb"),
            hash_to_element(b"deal-", b"gen2", b"\xaa\xbb")
        );
    }
}
