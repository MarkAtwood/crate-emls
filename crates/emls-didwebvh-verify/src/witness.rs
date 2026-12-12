//! did:webvh witnesses (§DID Witnesses): the `witness` parameter and the
//! witness proofs file.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;

use crate::base58;
use crate::error::{ErrorKind, LogError};
use crate::json::{self, Json, Object};
use crate::proof;

/// An active witness configuration: `threshold` of the `witnesses` must
/// approve an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Witnesses {
    /// How many distinct witnesses must approve, from 1 to `ids.len()`.
    threshold: usize,
    /// The witnesses' `did:key` DIDs, distinct.
    ids: Vec<String>,
}

/// Parses a `witness` parameter (§The `witness` Parameter): `{}` for no
/// witnesses, or an object of exactly `threshold`, an integer from 1 to
/// the number of witnesses, and `witnesses`, a non-empty list of objects
/// of exactly `id`, distinct `did:key` DIDs of Ed25519 keys.
pub(crate) fn parse_parameter(value: &Json) -> Result<Option<Witnesses>, &'static str> {
    let Json::Object(witness) = value else {
        return Err("a witness parameter that is not an object");
    };
    if witness.is_empty() {
        return Ok(None);
    }
    let (Some(threshold), Some(Json::Array(list)), 2) = (
        witness.get("threshold"),
        witness.get("witnesses"),
        witness.len(),
    ) else {
        return Err("a witness parameter that is not {} or exactly threshold and witnesses");
    };
    let threshold = match threshold {
        Json::Number(n) if n.value.fract() == 0.0 && n.value >= 1.0 => n.value,
        _ => return Err("a witness threshold that is not a positive integer"),
    };
    let mut ids = Vec::with_capacity(list.len());
    let mut seen = BTreeSet::new();
    for item in list {
        let id = match item {
            Json::Object(w) if w.len() == 1 => w.get("id").and_then(Json::as_str),
            _ => None,
        }
        .ok_or("a witness that is not an object of exactly id")?;
        let key = id
            .strip_prefix("did:key:")
            .and_then(base58::ed25519_multikey);
        if key.is_none() {
            return Err("a witness id that is not the did:key DID of an Ed25519 key");
        }
        if !seen.insert(id) {
            return Err("a witness listed twice");
        }
        ids.push(id.to_owned());
    }
    if ids.is_empty() {
        return Err("a witness parameter with no witnesses");
    }
    // ids.len() is far below 2^53, so the conversion is exact.
    if threshold > ids.len() as f64 {
        return Err("a witness threshold above the number of witnesses");
    }
    Ok(Some(Witnesses {
        threshold: threshold as usize,
        ids,
    }))
}

/// Returns an error about the witness file as a whole.
const fn file_error(kind: ErrorKind, reason: &'static str) -> LogError {
    LogError::new(kind, None, reason)
}

/// Returns the records of a witness file: `(versionId, proofs)` pairs.
fn records(file: &[u8]) -> Result<Vec<(String, Vec<Json>)>, LogError> {
    let text = core::str::from_utf8(file)
        .map_err(|_| file_error(ErrorKind::Json, "a witness_file that is not UTF-8"))?;
    let Json::Array(items) =
        json::parse(text).map_err(|e| file_error(ErrorKind::Json, e.reason()))?
    else {
        return Err(file_error(
            ErrorKind::WitnessFile,
            "a witness_file that is not a JSON array",
        ));
    };
    items
        .into_iter()
        .map(|item| match item {
            // §The Witness Proofs File gives the record's two members and
            // no rule against others, which no proof covers: ignored. A
            // record without proofs, "containing only the versionId", is
            // one the controller SHOULD remove, not one it must: it holds
            // no proofs.
            Json::Object(mut record) => {
                match (record.remove("versionId"), record.remove("proof")) {
                    (Some(Json::String(version_id)), Some(Json::Array(proofs))) => {
                        Ok((version_id, proofs))
                    }
                    (Some(Json::String(version_id)), None) => Ok((version_id, Vec::new())),
                    _ => Err(()),
                }
            }
            _ => Err(()),
        })
        .collect::<Result<_, ()>>()
        .map_err(|()| {
            file_error(
                ErrorKind::WitnessFile,
                "a witness_file record without a versionId string, or with a proof that is not an array",
            )
        })
}

/// Checks the witness proofs in `file` for a log whose entries have the
/// `version_ids` and need approval from `required` (`None` for an entry
/// without active witnesses): §Verifying Witness Proofs During
/// Resolution, with the draft's §Log Verification change 4 and its
/// profile's Witnesses item.
///
/// A proof verifies if it is an `eddsa-jcs-2022` proof of the document
/// `{"versionId": <versionId>}` by a `did:key` verification method; it
/// approves its entry and every earlier one for the witness with that
/// `did:key`. Proofs that fail, and records for versionIds not in the
/// log, are ignored.
pub(crate) fn check(
    required: &[Option<Arc<Witnesses>>],
    version_ids: &[String],
    file: &[u8],
) -> Result<(), LogError> {
    let needed = required.iter().any(Option::is_some);
    if file.is_empty() && !needed {
        return Ok(());
    }
    if !needed {
        return Err(file_error(
            ErrorKind::WitnessFile,
            "a witness_file although no entry has active witnesses",
        ));
    }
    let records = if file.is_empty() {
        Vec::new()
    } else {
        records(file)?
    };
    let entries: BTreeMap<&str, usize> = version_ids
        .iter()
        .enumerate()
        .map(|(i, v)| (v.as_str(), i))
        .collect();
    // For each witness, the last entry a valid proof of it names: it
    // approves that entry and every earlier one.
    let mut last: BTreeMap<String, usize> = BTreeMap::new();
    for (version_id, proofs) in &records {
        let Some(&index) = entries.get(version_id.as_str()) else {
            continue;
        };
        let document = Object::from([("versionId".to_owned(), Json::String(version_id.clone()))]);
        for candidate in proofs {
            if let Ok(proof) = proof::parse(candidate)
                && proof::verifies(&proof, &document)
            {
                let latest = last
                    .entry(format!("did:key:{}", proof.multikey))
                    .or_insert(index);
                *latest = (*latest).max(index);
            }
        }
    }
    // The last entries a witness set's witnesses approved, sorted, for
    // the set the entries just checked share: a set applies to a run of
    // consecutive entries, so each is sorted once.
    let mut reach: Option<(&Arc<Witnesses>, Vec<usize>)> = None;
    for (index, witnesses) in required.iter().enumerate() {
        let Some(witnesses) = witnesses else {
            continue;
        };
        if !reach
            .as_ref()
            .is_some_and(|(set, _)| Arc::ptr_eq(set, witnesses))
        {
            let mut lasts: Vec<usize> = witnesses
                .ids
                .iter()
                .filter_map(|id| last.get(id).copied())
                .collect();
            lasts.sort_unstable();
            reach = Some((witnesses, lasts));
        }
        let (_, lasts) = reach.as_ref().expect("set just above");
        let approving = lasts.len() - lasts.partition_point(|&l| l < index);
        if approving < witnesses.threshold {
            return Err(LogError::new(
                ErrorKind::Witnesses,
                Some(index + 1),
                "an entry without a threshold of witness approvals",
            ));
        }
    }
    Ok(())
}
