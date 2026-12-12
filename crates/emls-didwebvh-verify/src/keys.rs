//! The authorized keys of a DID document (draft §Conventions and
//! Definitions, "Authorized key").

use alloc::collections::{BTreeMap, BTreeSet};

use crate::base58;
use crate::json::{Json, Object};

/// The DID Core verification relationships, in each of which a
/// verification method may be embedded.
const RELATIONSHIPS: [&str; 5] = [
    "authentication",
    "assertionMethod",
    "keyAgreement",
    "capabilityInvocation",
    "capabilityDelegation",
];

/// Returns `reference` in a form equal for every spelling of one DID URL
/// relative to the document's `id`: the fragment, `#...`, for a
/// fragment-only reference or a DID URL that is `id` with a fragment, and
/// any other DID URL as is. Other relative references resolve to nothing.
///
/// Borrowed rather than made absolute: a DID's path has no length limit,
/// so copying `id` once per method lets a log of many methods and a long
/// DID allocate their product. The two forms cannot collide, since one
/// starts with `#` and the other with `did:`.
fn normalized<'a>(id: &str, reference: &'a str) -> Option<&'a str> {
    if reference.starts_with('#') {
        Some(reference)
    } else if reference.starts_with("did:") {
        Some(
            reference
                .strip_prefix(id)
                .filter(|fragment| fragment.starts_with('#'))
                .unwrap_or(reference),
        )
    } else {
        None
    }
}

/// Returns the Ed25519 public key `method` gives, if it is a `Multikey`
/// controlled by `id` whose `publicKeyMultibase` is an Ed25519 multikey.
fn key_of(method: &Object, id: &str) -> Option<[u8; 32]> {
    let field = |name| method.get(name).and_then(Json::as_str);
    if field("type") != Some("Multikey") || field("controller") != Some(id) {
        return None;
    }
    field("publicKeyMultibase").and_then(base58::ed25519_multikey)
}

/// Returns the 32-byte keys of every authorized key in `document`, whose
/// `id` is `id`: every verification method in its `authentication`
/// relationship, embedded there or referenced, that [`key_of`] accepts.
///
/// A reference resolves to the one verification method in the document
/// with that `id`, made absolute, in `verificationMethod` or embedded in a
/// verification relationship; with none or several it resolves to
/// nothing. Methods that fail authorize nothing and invalidate nothing.
pub(crate) fn authorized_keys(document: &Object, id: &str) -> BTreeSet<[u8; 32]> {
    let mut methods: BTreeMap<&str, Vec<&Object>> = BTreeMap::new();
    let embedded = RELATIONSHIPS
        .iter()
        .chain(core::iter::once(&"verificationMethod"))
        .filter_map(|name| match document.get(*name) {
            Some(Json::Array(items)) => Some(items),
            _ => None,
        })
        .flatten();
    for item in embedded {
        if let Json::Object(method) = item
            && let Some(method_id) = method.get("id").and_then(Json::as_str)
            && let Some(method_id) = normalized(id, method_id)
        {
            methods.entry(method_id).or_default().push(method);
        }
    }
    let Some(Json::Array(authentication)) = document.get("authentication") else {
        return BTreeSet::new();
    };
    authentication
        .iter()
        .filter_map(|item| match item {
            Json::Object(method) => Some(method),
            Json::String(reference) => match normalized(id, reference)
                .and_then(|r| methods.get(r))
                .map(Vec::as_slice)
            {
                Some([method]) => Some(*method),
                _ => None,
            },
            _ => None,
        })
        .filter_map(|method| key_of(method, id))
        .collect()
}
