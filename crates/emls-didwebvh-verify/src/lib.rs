//! A did:webvh v1.0 log verifier for [`emls_didwebvh`]: the
//! [`LogVerifier`] that checks a `did_webvh` credential's log as
//! draft-atwood-mls-didwebvh-credential §Log Verification and §did:webvh
//! Profile require, written from the did:webvh v1.0 specification
//! ("the spec" below; section names are its own unless marked "draft").
//!
//! It is a second verifier, written independently of another verifier to
//! cross-check it and the specification, and is not published: applications bring
//! their own `LogVerifier`, and this crate makes no compatibility promise.
//!
//! [`Verifier`] runs §Read (Resolve) over every entry of `did_log` and
//! then checks `witness_file`, using only the bytes the credential
//! carries: no I/O, no clock, no randomness. It checks:
//!
//! - the encoding: UTF-8 JSON Lines, each line ending in a single LF,
//!   each entry and the witness file I-JSON (RFC 7493);
//! - each entry's members, its `versionId` (`<n>-<entryHash>`, `n`
//!   counting from 1) and the entry-hash chain, over JCS (RFC 8785) with
//!   SHA-256 multihashes;
//! - the first entry's SCID, and that every DID document's `id` is a
//!   `did:webvh` DID with that SCID;
//! - `versionTime`: the profile's form, strictly increasing;
//! - the parameters: names, JSON types and values, `method`
//!   `did:webvh:1.0`, `scid` only first, `portable` and moves, no
//!   deactivation;
//! - one `eddsa-jcs-2022` Data Integrity proof per entry by an active
//!   update key, and pre-rotation (`nextKeyHashes`);
//! - witness thresholds, from the proofs in `witness_file`.
//!
//! It then reports the head's authorized keys, as the draft defines them.
//!
//! # Interpretations
//!
//! Where the spec or the draft leaves a choice, this crate makes the
//! following one.
//!
//! - **Whitespace.** §The DID Log File says controllers remove extra
//!   whitespace, but hashes and proofs cover the JCS form, so JSON
//!   whitespace inside a line is accepted (several implementations in
//!   the DIF test suite write it). A CR before the LF is not: the draft
//!   profile's "each line ending in a single LF" rules out CR LF.
//! - **Numbers.** The MLS profile reads a number as RFC 8785 does, as the
//!   nearest IEEE 754 double, refuses one beyond a double's range, and
//!   sets no other limit, so RFC 7493 §2.2's SHOULD on integers beyond
//!   ±(2^53 − 1) is not applied. A literal's form does not count: `60`,
//!   `60.0` and `6e1` are one value, with one JCS form. Nesting deeper
//!   than 128 is refused.
//! - **Entry members.** §The DID Log File says an entry "consist\[s\] of"
//!   `versionId`, `versionTime`, `parameters`, `state` and `proof`; any
//!   other member is refused, since it would be signed. A witness file
//!   record needs a `versionId`, and a `proof`, if present, is an array;
//!   a record without one holds no proofs (§The Witness Proofs File: such
//!   records "SHOULD be removed", which a controller may not do). The
//!   section forbids no other member and no proof covers one, so others
//!   are ignored. A `witness` parameter is exactly `threshold` and `witnesses`, each witness exactly `id` (§The
//!   `witness` Parameter). The `weight` in §Generate Entry Hash's example
//!   is from v0.5 and is refused.
//! - **Parameter values.** §did:webvh DID Method Parameters, "Allowed
//!   Values": each `updateKeys` element must be a multikey (`z`, then
//!   base58btc of a multicodec varint and key bytes); one of another key
//!   type is accepted though only an Ed25519 key can sign under
//!   `eddsa-jcs-2022`. `nextKeyHashes` elements may be
//!   any strings ("MAY include extra entries (for keys or just random
//!   strings)", §Pre-Rotation Key Hash Generation and Verification);
//!   `watchers` must be strings, not checked as URLs; `ttl` must be a
//!   whole number from 0 to 2^31, and a witness `threshold` a whole
//!   number from 1, by value, since numbers are doubles.
//! - **Pre-rotation hashes** are `base58btc(multihash(sha256(multikey)))`
//!   over the multikey string's UTF-8, per §Pre-Rotation Key Hash
//!   Generation and Verification step 3. The base32 value in the
//!   parameters example is from an earlier version.
//! - **SCID text replacement.** §Verify SCID step 6 replaces the SCID
//!   "treat\[ing\] the resulting log entry as a string" without saying
//!   which string. This crate replaces it in the JCS text of the entry
//!   (proof removed, `versionId` set to `{SCID}`), parses the result
//!   again and hashes its JCS, so that an SCID in a member name re-sorts.
//! - **Verification method.** §Authorized Keys requires the
//!   `verificationMethod` to "resolve to a multikey that appears verbatim
//!   in the active `updateKeys`". Only the `did:key:<mk>#<mk>` form is
//!   accepted, body and fragment equal (§Witness DIDs and Reputation),
//!   with `<mk>` compared to `updateKeys` as strings.
//! - **Proof details** (Data Integrity EdDSA Cryptosuites v1.0 §3.3):
//!   `created`, if present, must be an XML Schema `dateTime` (VC Data
//!   Integrity §2.1; eddsa-jcs-2022 §3.3.5 step 3) but is compared with
//!   nothing; a proof with `@context` is refused because neither a log
//!   entry nor a witnessed document has one (eddsa-jcs-2022 §3.3.2 step
//!   4.1); other proof
//!   members are signed but not interpreted. Ed25519 signatures are
//!   verified strictly (RFC 8032 §5.1.7 with canonical `S`, rejecting
//!   small-order keys and non-canonical `R`), since the profile does not
//!   fix a verification equation.
//! - **Witness documents.** §The Witness Proofs File says witness proofs
//!   "use the `versionId` as input data"; the document signed is
//!   `{"versionId": "<versionId>"}`, as the DIF test suite's witness
//!   files have it.
//! - **Which witnesses approve an entry.** By §Witness Lists and the
//!   `witness` parameter rules: a non-empty `witness` set while none is
//!   active applies to its own entry; one set while another is active
//!   (including `{}`) applies from the next entry, the entry itself
//!   needing the old list's threshold. A valid proof for an entry
//!   counts for it and every earlier entry (§Verifying Witness Proofs
//!   During Resolution step 5).
//! - **Malformed witness proofs** are ignored like failed ones (draft
//!   profile, Witnesses: "A witness proof that fails verification is
//!   ignored"), but a witness file that is not I-JSON, or whose records
//!   are not `versionId`/`proof` pairs, refuses the credential.
//! - **Portability.** A move is any change of the document `id` between
//!   entries, byte for byte. It needs `portable` still true after the
//!   moving entry's own parameters apply, so an entry cannot set
//!   `portable: false` and move at once, and the moving entry's document
//!   must list the previous `id` in `alsoKnownAs` (§DID Portability).
//!   Later entries need not keep it listed.
//! - **The DID syntax** is §Method-Specific Identifier narrowed by the
//!   draft profile's Domain item: the domain component holds only ASCII
//!   letters, digits, hyphens and dots, so no `%3A` port; each label is
//!   an RFC 1123 LDH label; a last label of digits, or `0x` and hex
//!   digits, is an IPv4 address to a URL parser and is refused. Path
//!   segments are DID Core `idchar`s, checked after percent-decoding as
//!   §Method-Specific Identifier lists.
//! - **`versionTime`** must name a real instant: a valid calendar date,
//!   with seconds from 00 to 59. The draft profile refuses a leap second.
//! - **Authorized keys** (draft §Conventions and Definitions): a
//!   reference in `authentication` resolves when it is a DID URL or a
//!   fragment (`#...`, against the document `id`) and exactly one
//!   verification method in the document, in `verificationMethod` or
//!   embedded in any verification relationship, has that absolute `id`
//!   (relative method ids are resolved the same way). Other relative
//!   references resolve to nothing. Resolving into methods embedded in
//!   other relationships follows W3C CID §3.3 (the fragment is
//!   dereferenced in the whole document; step 11 needs only association
//!   by reference); another verifier resolves into `verificationMethod`
//!   only, which CID Example 12's non-normative comment favours. The key's
//!   bytes are not checked to be a curve point.
//! - **The witness file rule** of draft §The did:webvh Credential ("MUST
//!   be empty if no carried entry has active witnesses") is checked
//!   here, since it is about the bytes the verifier sees.
//!
//! # Limits
//!
//! The spec's resolver steps that need the network or a clock
//! (retrieval, DID-to-HTTPS, watchers, the future `versionTime`
//! tolerance) do not apply, as the draft says. Literal `{SCID}` text left
//! in a published first entry is not refused: §Create step 5.2 makes it
//! impossible for an honest controller, but SCID verification still
//! succeeds for such an entry, and no step refuses it.
//!
//! Base58btc text longer than 4,096 characters, which decodes in time
//! quadratic in its length, is refused: an update key, SCID or hash that
//! long is not a multikey or hash. The longest key in use, ML-DSA-87, is
//! some 3,540 characters as a multikey. Neither did:webvh nor the MLS
//! profile sets a limit, so another verifier may accept a longer key.

extern crate alloc;

// The crate whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same version.
pub use emls_didwebvh;

mod base58;
mod did;
mod error;
pub mod jcs;
mod json;
mod keys;
mod log;
mod proof;
mod time;
mod witness;

use emls_didwebvh::emls::error::Refusal;
use emls_didwebvh::{DidWebvhCredential, LogVerifier, VerifiedLog};

pub use error::{ErrorKind, LogError};

/// Verifies `credential`'s log and witness file (draft §Log Verification
/// and §did:webvh Profile).
///
/// # Errors
///
/// Returns a [`LogError`] naming the first rule the log or witness file
/// breaks; its [`ErrorKind`]s list the rules.
pub fn verify(credential: &DidWebvhCredential) -> Result<VerifiedLog, LogError> {
    log::verify(credential)
}

/// The did:webvh v1.0 [`LogVerifier`]: [`verify`], with its [`LogError`]
/// as the refusal. The refusal's message is the error's; to act on the
/// rule or the line, take the error back with
/// `refusal.downcast_ref::<LogError>()` and read [`LogError::kind`] and
/// [`LogError::line`]. It has no rule about time, so its
/// [`LogVerifier::verify_at`] is the default, which ignores the time.
#[derive(Debug, Default, Clone, Copy)]
pub struct Verifier;

impl LogVerifier for Verifier {
    fn verify(&self, credential: &DidWebvhCredential) -> Result<VerifiedLog, Refusal> {
        verify(credential).map_err(Refusal::new)
    }
}
