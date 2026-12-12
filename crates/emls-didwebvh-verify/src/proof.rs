//! `eddsa-jcs-2022` Data Integrity proofs (W3C Data Integrity EdDSA
//! Cryptosuites v1.0 §3.3) by `did:key` verification methods, as log
//! entries and witness proofs carry them.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::base58;
use crate::jcs;
use crate::json::{Json, Object};
use crate::time;

/// A proof of the form did:webvh v1.0 permits, not yet verified.
#[derive(Debug)]
pub(crate) struct Proof {
    /// The proof options: the proof without `proofValue`.
    options: Object,
    /// The multikey the `verificationMethod` names.
    pub(crate) multikey: String,
    /// The Ed25519 public key it encodes.
    key: [u8; 32],
    /// The signature.
    signature: [u8; 64],
}

/// Returns the member `name` of `object` if it is a string.
fn string<'a>(object: &'a Object, name: &str) -> Option<&'a str> {
    object.get(name).and_then(Json::as_str)
}

/// Returns the multikey of a `did:key` DID URL `did:key:<mk>#<mk>`, whose
/// body and fragment did:webvh v1.0 §Witness DIDs and Reputation requires
/// to be byte-equal, if `<mk>` is an Ed25519 multikey.
fn did_key_method(verification_method: &str) -> Option<(&str, [u8; 32])> {
    let (body, fragment) = verification_method
        .strip_prefix("did:key:")?
        .split_once('#')?;
    if body != fragment {
        return None;
    }
    base58::ed25519_multikey(body).map(|key| (body, key))
}

/// Parses `value` as a proof: a `DataIntegrityProof` with the
/// `eddsa-jcs-2022` cryptosuite and the `assertionMethod` purpose
/// (did:webvh v1.0 §Authorized Keys), by a `did:key` verification method,
/// with a base58btc signature of 64 bytes.
pub(crate) fn parse(value: &Json) -> Result<Proof, &'static str> {
    let Json::Object(proof) = value else {
        return Err("a proof that is not a JSON object");
    };
    if string(proof, "type") != Some("DataIntegrityProof") {
        return Err("a proof whose type is not DataIntegrityProof");
    }
    if string(proof, "cryptosuite") != Some("eddsa-jcs-2022") {
        return Err("a proof whose cryptosuite is not eddsa-jcs-2022");
    }
    if string(proof, "proofPurpose") != Some("assertionMethod") {
        return Err("a proof whose proofPurpose is not assertionMethod");
    }
    // eddsa-jcs-2022 §3.3.2 step 4: a proof @context must prefix the
    // document's, and neither a log entry nor a witnessed versionId has
    // one.
    if proof.contains_key("@context") {
        return Err("a proof with an @context the signed document lacks");
    }
    // §3.3.5 step 3: created, if present, is a dateTime.
    if let Some(created) = proof.get("created")
        && !created.as_str().is_some_and(time::is_xsd_date_time)
    {
        return Err("a proof whose created is not a dateTime");
    }
    let (multikey, key) = string(proof, "verificationMethod")
        .and_then(did_key_method)
        .ok_or("a proof whose verificationMethod is not did:key:<multikey>#<multikey> for an Ed25519 key")?;
    let signature = string(proof, "proofValue")
        .and_then(|v| v.strip_prefix('z'))
        .and_then(base58::decode)
        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
        .ok_or("a proof whose proofValue is not a base58btc Ed25519 signature")?;
    let mut options = proof.clone();
    options.remove("proofValue");
    Ok(Proof {
        options,
        multikey: multikey.to_owned(),
        key,
        signature,
    })
}

/// Returns whether `proof` signs `document` (eddsa-jcs-2022 §3.3.2): the
/// Ed25519 signature, verified strictly, over the SHA-256 of the JCS
/// proof options followed by the SHA-256 of the JCS document.
pub(crate) fn verifies(proof: &Proof, document: &Object) -> bool {
    let mut hash_data = Vec::with_capacity(64);
    hash_data.extend_from_slice(&Sha256::digest(jcs::object_to_string(&proof.options)));
    hash_data.extend_from_slice(&Sha256::digest(jcs::object_to_string(document)));
    let Ok(key) = VerifyingKey::from_bytes(&proof.key) else {
        return false;
    };
    key.verify_strict(&hash_data, &Signature::from_bytes(&proof.signature))
        .is_ok()
}
