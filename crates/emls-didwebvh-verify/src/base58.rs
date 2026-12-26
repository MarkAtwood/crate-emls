//! base58btc (draft-msporny-base58-03) and the multiformats built on it:
//! SHA-256 multihashes and Ed25519 multikeys.

use sha2::{Digest, Sha256};

/// The Bitcoin base58 alphabet.
const ALPHABET: &[u8; 58] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

/// The multihash prefix of a SHA-256 digest: code 0x12, length 32.
const SHA256_MULTIHASH: [u8; 2] = [0x12, 0x20];

/// The multicodec prefix of an Ed25519 public key, `ed25519-pub` (0xed)
/// as an unsigned varint.
const ED25519_MULTICODEC: [u8; 2] = [0xed, 0x01];

/// Returns the base58btc encoding of `bytes`: each leading zero byte as
/// `1`, the rest as a base-58 number.
pub(crate) fn encode(bytes: &[u8]) -> String {
    let zeros = bytes.iter().take_while(|&&b| b == 0).count();
    // Base-58 digits of the number, least significant first.
    let mut digits: Vec<u8> = Vec::with_capacity(bytes.len() * 138 / 100 + 1);
    for &byte in &bytes[zeros..] {
        let mut carry = u32::from(byte);
        for digit in &mut digits {
            carry += u32::from(*digit) << 8;
            *digit = (carry % 58) as u8;
            carry /= 58;
        }
        while carry > 0 {
            digits.push((carry % 58) as u8);
            carry /= 58;
        }
    }
    let mut out = String::with_capacity(zeros + digits.len());
    out.extend(core::iter::repeat_n('1', zeros));
    out.extend(
        digits
            .iter()
            .rev()
            .map(|&d| char::from(ALPHABET[usize::from(d)])),
    );
    out
}

/// Returns the value of a base58btc character.
fn digit_value(c: u8) -> Option<u8> {
    ALPHABET
        .iter()
        .position(|&a| a == c)
        .map(|p| u8::try_from(p).expect("the alphabet has 58 characters"))
}

/// The longest base58btc text [`decode`] takes. Decoding is quadratic in
/// the length, and logs are attacker-supplied and verified again at every
/// epoch; the longest text a valid log holds is a multikey, an ML-DSA-87
/// one (a 2592-byte key, FIPS 204) being some 3,540 characters.
// ponytail: a length cap, not a subquadratic decoder; at the cap a decode
// is about 1.5 million multiply-adds on 32-bit limbs.
const MAX_TEXT: usize = 4096;

/// Decodes base58btc `text`, or returns `None` if it holds a character
/// outside the alphabet or is longer than [`MAX_TEXT`]. Decoding then
/// encoding gives `text` back.
pub(crate) fn decode(text: &str) -> Option<Vec<u8>> {
    if text.len() > MAX_TEXT {
        return None;
    }
    let zeros = text.bytes().take_while(|&b| b == b'1').count();
    // Base-2^32 digits of the number, least significant first.
    let mut limbs: Vec<u32> = Vec::with_capacity(text.len() / 5 + 1);
    for c in text.bytes().skip(zeros) {
        let mut carry = u64::from(digit_value(c)?);
        for limb in &mut limbs {
            carry += u64::from(*limb) * 58;
            *limb = (carry & 0xffff_ffff) as u32;
            carry >>= 32;
        }
        if carry > 0 {
            limbs.push((carry & 0xffff_ffff) as u32);
        }
    }
    let mut out = vec![0; zeros];
    out.extend(
        limbs
            .iter()
            .rev()
            .flat_map(|l| l.to_be_bytes())
            .skip_while(|&b| b == 0),
    );
    Some(out)
}

/// Returns `base58btc(multihash(data))` with SHA-256, the form of every
/// did:webvh v1.0 hash: SCIDs, entry hashes and pre-rotation hashes.
pub(crate) fn sha256_multihash(data: &[u8]) -> String {
    let mut multihash = SHA256_MULTIHASH.to_vec();
    multihash.extend_from_slice(&Sha256::digest(data));
    encode(&multihash)
}

/// Returns whether `text` is a base58btc SHA-256 multihash, the only hash
/// did:webvh:1.0 permits (§did:webvh DID Method Parameters, `method`).
pub(crate) fn is_sha256_multihash(text: &str) -> bool {
    decode(text).is_some_and(|b| b.len() == 34 && b[..2] == SHA256_MULTIHASH)
}

/// Returns whether `text` has the form of a multikey (W3C CID §2.2.2):
/// `z`, then the base58btc encoding of a multicodec header, an unsigned
/// varint of at most 9 bytes, and at least one byte of key, whose
/// multicodec is not `sha2-256` and whose key is the right length if the
/// multicodec is `ed25519-pub`.
///
/// The shape alone does not say a multicodec names a key, and this does
/// not hold the header to a list of the codecs that do: a key type the
/// list lacks would be refused, and a log one resolver refuses and
/// another accepts forks the group that reads it. It refuses only what a
/// code point it already knows proves is not a key:
///
/// - `sha2-256`, the one code point did:webvh puts beside its keys,
///   whose digest otherwise decodes as a multikey with a one-byte
///   header.
/// - `ed25519-pub` with other than 32 bytes, which [`ed25519_multikey`]
///   would not take.
///
/// A wrong length under any other key codec still passes, since this
/// knows no length for one. Such an entry is inert: it cannot sign, as
/// signing goes through [`ed25519_multikey`], and `nextKeyHashes`
/// commits to the text of an update key, not to a key it decodes to.
pub(crate) fn is_multikey(text: &str) -> bool {
    let Some(bytes) = text.strip_prefix('z').and_then(decode) else {
        return false;
    };
    if bytes.first() == Some(&SHA256_MULTIHASH[0]) {
        return false;
    }
    if bytes.starts_with(&ED25519_MULTICODEC) && bytes.len() != ED25519_MULTICODEC.len() + 32 {
        return false;
    }
    match bytes.iter().take(9).position(|b| b & 0x80 == 0) {
        Some(last) => bytes.len() > last + 1,
        None => false,
    }
}

/// Returns the public key of an Ed25519 multikey: `z`, then the base58btc
/// encoding of 0xed 0x01 and the 32-byte key.
pub(crate) fn ed25519_multikey(multikey: &str) -> Option<[u8; 32]> {
    let bytes = decode(multikey.strip_prefix('z')?)?;
    if bytes.len() != 34 || bytes[..2] != ED25519_MULTICODEC {
        return None;
    }
    bytes[2..].try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Text longer than [`MAX_TEXT`] does not decode, though every
    /// character is in the alphabet, so a long multikey in a log is not a
    /// multikey; text of exactly that length decodes.
    #[test]
    fn overlong_text_does_not_decode() {
        let longest = "2".repeat(MAX_TEXT);
        assert!(decode(&longest).is_some());
        assert_eq!(decode(&format!("{longest}2")), None);
        assert!(!is_multikey(&format!("z{longest}2")));
    }

    /// A SHA-256 multihash is not a multikey, though its 0x12 header is a
    /// terminating varint followed by 32 bytes and so has the shape of
    /// one. did:webvh §Parameters wants public keys in `updateKeys`, and
    /// `nextKeyHashes` puts exactly this encoding next to them.
    #[test]
    fn a_multihash_is_not_a_multikey() {
        let multihash = sha256_multihash(b"a key, hashed");
        assert!(is_sha256_multihash(&multihash));
        assert!(!is_multikey(&format!("z{multihash}")));
    }

    /// A key whose multicodec is not Ed25519 is still a multikey, at any
    /// length: the header is not held to a list of the codecs that name
    /// keys, and no length is known for one it does not parse. P-256 is
    /// `p256-pub` (0x1200).
    #[test]
    fn another_curves_key_is_a_multikey() {
        for len in [1, 33, 49] {
            let mut bytes = vec![0x80, 0x24];
            bytes.extend((0..len).map(|i: u8| i.wrapping_mul(7)));
            let text = format!("z{}", encode(&bytes));
            assert!(is_multikey(&text), "{len} bytes");
            assert_eq!(ed25519_multikey(&text), None);
        }
    }

    /// An `ed25519-pub` multikey of other than 32 bytes is not a multikey:
    /// the code point names a length, and a key that length refutes is no
    /// more a key than a multihash is.
    #[test]
    fn a_truncated_ed25519_key_is_not_a_multikey() {
        for len in [31, 32, 33] {
            let mut bytes = ED25519_MULTICODEC.to_vec();
            bytes.extend((0..len).map(|i: u8| i.wrapping_mul(7)));
            let text = format!("z{}", encode(&bytes));
            assert_eq!(is_multikey(&text), len == 32, "{len} bytes");
            assert_eq!(ed25519_multikey(&text).is_some(), len == 32, "{len} bytes");
        }
    }

    /// An ML-DSA-87-sized multikey, longer than any classical key's, is a
    /// multikey, and its bytes decode back.
    #[test]
    fn a_post_quantum_multikey_decodes() {
        let mut bytes = vec![0x92, 0x24];
        bytes.extend((0..2592_u32).map(|i| (i.wrapping_mul(2_654_435_761) >> 24) as u8));
        let text = encode(&bytes);
        assert!(text.len() > 3500, "{}", text.len());
        assert_eq!(decode(&text), Some(bytes));
        assert!(is_multikey(&format!("z{text}")));
    }

    /// Decoding inverts encoding for byte strings of every length up to a
    /// few limbs, with and without leading zeros.
    #[test]
    fn decode_inverts_encode() {
        for len in 0..40_u8 {
            for lead in 0..3 {
                let mut bytes = vec![0; lead];
                bytes.extend((0..len).map(|i| i.wrapping_mul(37).wrapping_add(len)));
                assert_eq!(decode(&encode(&bytes)), Some(bytes.clone()), "{bytes:?}");
            }
        }
    }

    /// The examples of draft-msporny-base58-03 §5 encode and decode as
    /// the draft gives them, leading zero bytes included.
    #[test]
    fn draft_examples() {
        let examples: [(&[u8], &str); 3] = [
            (b"Hello World!", "2NEpo7TZRRrLZSi2U"),
            (
                b"The quick brown fox jumps over the lazy dog.",
                "USm3fpXnKG5EUBx2ndxBDMPVciP5hGey2Jh4NDv6gmeo1LkMeiKrLJUUBk6Z",
            ),
            (&[0x00, 0x00, 0x28, 0x7f, 0xb4, 0xcd], "11233QC4"),
        ];
        for (bytes, text) in examples {
            assert_eq!(encode(bytes), text);
            assert_eq!(decode(text).as_deref(), Some(bytes));
        }
        assert_eq!(encode(&[]), "");
        assert_eq!(decode(""), Some(vec![]));
    }

    /// Characters outside the alphabet (0, O, I, l) do not decode.
    #[test]
    fn rejects_characters_outside_the_alphabet() {
        for text in ["0", "O", "I", "l", "2NEpo7TZRRrLZSi2U+"] {
            assert_eq!(decode(text), None, "{text}");
        }
    }

    /// A did:webvh SCID from the DIF test suite is a SHA-256 multihash, and
    /// a multikey from it decodes to a 32-byte Ed25519 key.
    #[test]
    fn multiformats() {
        assert!(is_sha256_multihash(
            "QmZTne7vT227kcwn27tt1rSPvPKy1iQs6SgJA8dhwJBnbS"
        ));
        assert!(!is_sha256_multihash("2NEpo7TZRRrLZSi2U"));
        assert!(ed25519_multikey("z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG").is_some());
        assert_eq!(
            ed25519_multikey("6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG"),
            None
        );
        // Other key types are multikeys too, but not Ed25519 ones.
        let p256 = "zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169";
        assert!(is_multikey(p256));
        assert!(ed25519_multikey(p256).is_none());
        assert!(!is_multikey("not a multikey"));
        assert!(!is_multikey("z"));
        // A header with no key bytes after it.
        assert!(!is_multikey(&format!("z{}", encode(&[0xed, 0x01]))));
        // A SHA-256 multihash is 34 bytes but not an Ed25519 multikey.
        assert_eq!(
            ed25519_multikey("zQmZTne7vT227kcwn27tt1rSPvPKy1iQs6SgJA8dhwJBnbS"),
            None
        );
    }
}
