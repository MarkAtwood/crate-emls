//! did:webvh v1.0 §Read (Resolve) over a whole log, with the draft's
//! §Log Verification changes and §did:webvh Profile.

use emls_didwebvh::{DidWebvhCredential, MAX_LOG_LENGTH, VerifiedLog};

use alloc::collections::BTreeSet;
use alloc::sync::Arc;

use crate::base58;
use crate::did;
use crate::error::{ErrorKind, Fail, LogError};
use crate::jcs;
use crate::json::{self, Json, Object};
use crate::keys;
use crate::proof;
use crate::time;
use crate::witness::{self, Witnesses};

/// The only `method` the draft admits (§Log Verification change 2).
const METHOD: &str = "did:webvh:1.0";

/// The members of a log entry (§The DID Log File).
const ENTRY_MEMBERS: [&str; 5] = ["versionId", "versionTime", "parameters", "state", "proof"];

/// The largest `ttl`, 2^31 (§did:webvh DID Method Parameters).
const MAX_TTL: f64 = 2_147_483_648.0;

/// The placeholder for the SCID in the preliminary first entry.
const SCID_PLACEHOLDER: &str = "{SCID}";

/// Verifies `credential`'s log and witness file.
pub(crate) fn verify(credential: &DidWebvhCredential) -> Result<VerifiedLog, LogError> {
    if credential.did_log.len() > MAX_LOG_LENGTH || credential.witness_file.len() > MAX_LOG_LENGTH {
        return Err(LogError::new(
            ErrorKind::TooLong,
            None,
            "a did_log or witness_file over 1,048,576 bytes",
        ));
    }
    let mut walk = Walk::default();
    for (index, line) in lines(&credential.did_log)?.into_iter().enumerate() {
        let number = index + 1;
        let entry = json::parse(line)
            .map_err(|e| LogError::new(ErrorKind::Json, Some(number), e.reason()))?;
        walk.entry(number, entry)
            .map_err(|(kind, reason)| LogError::new(kind, Some(number), reason))?;
    }
    witness::check(
        &walk.witnessed_by,
        &walk.version_ids,
        &credential.witness_file,
    )?;
    let authorized_keys = keys::authorized_keys(&walk.state, &walk.id);
    Ok(VerifiedLog {
        scid: walk.scid,
        version_ids: walk.version_ids,
        did: walk.id,
        authorized_keys,
    })
}

/// Splits `log` into its lines: UTF-8, each ending in a single LF, none
/// blank, nothing after the last LF (draft §did:webvh Profile, Encoding).
fn lines(log: &[u8]) -> Result<Vec<&str>, LogError> {
    if log.is_empty() {
        return Err(LogError::new(ErrorKind::Empty, None, "an empty did_log"));
    }
    let text = core::str::from_utf8(log)
        .map_err(|_| LogError::new(ErrorKind::LineFormat, None, "a did_log that is not UTF-8"))?;
    let Some(body) = text.strip_suffix('\n') else {
        return Err(LogError::new(
            ErrorKind::LineFormat,
            Some(text.split('\n').count()),
            "a did_log whose last line does not end in LF",
        ));
    };
    body.split('\n')
        .enumerate()
        .map(|(index, line)| {
            let fail = |reason| {
                Err(LogError::new(
                    ErrorKind::LineFormat,
                    Some(index + 1),
                    reason,
                ))
            };
            if line.is_empty() {
                fail("a blank line")
            } else if line.ends_with('\r') {
                fail("a line ending in CR LF")
            } else {
                Ok(line)
            }
        })
        .collect()
}

/// Returns `value` as a list of strings, if it is one.
fn strings(value: &Json) -> Option<Vec<String>> {
    match value {
        Json::Array(items) => items
            .iter()
            .map(|item| item.as_str().map(str::to_owned))
            .collect(),
        _ => None,
    }
}

/// Returns `value` as a boolean, or the parameter error `reason`.
fn boolean(value: &Json, reason: &'static str) -> Result<bool, Fail> {
    match value {
        Json::Bool(b) => Ok(*b),
        _ => Err((ErrorKind::Parameter, reason)),
    }
}

/// The parameters one entry sets (§did:webvh DID Method Parameters), each
/// of its JSON type and allowed values; `None` for one not set.
#[derive(Debug, Default)]
struct Parameters {
    /// `method`.
    method: Option<String>,
    /// `scid`.
    scid: Option<String>,
    /// `updateKeys`, multikeys.
    update_keys: Option<Vec<String>>,
    /// `nextKeyHashes`.
    next_key_hashes: Option<Vec<String>>,
    /// `witness`: `Some(None)` for `{}`.
    witness: Option<Option<Witnesses>>,
    /// `portable`.
    portable: Option<bool>,
    /// `deactivated`.
    deactivated: Option<bool>,
}

impl Parameters {
    /// Parses an entry's `parameters`. `watchers` and `ttl` are checked
    /// but not kept, since they do not affect verification.
    fn parse(parameters: &Object) -> Result<Self, Fail> {
        let invalid = |reason| (ErrorKind::Parameter, reason);
        let mut set = Self::default();
        for (name, value) in parameters {
            if *value == Json::Null {
                return Err(invalid("a parameter whose value is null"));
            }
            match name.as_str() {
                "method" => {
                    let method = value
                        .as_str()
                        .ok_or(invalid("a method that is not a string"))?;
                    set.method = Some(method.to_owned());
                }
                "scid" => {
                    let scid = value
                        .as_str()
                        .ok_or(invalid("an scid that is not a string"))?;
                    set.scid = Some(scid.to_owned());
                }
                "updateKeys" => {
                    let keys = strings(value)
                        .ok_or(invalid("updateKeys that is not an array of strings"))?;
                    if !keys.iter().all(|k| base58::is_multikey(k)) {
                        return Err(invalid("an update key that is not a multikey"));
                    }
                    set.update_keys = Some(keys);
                }
                "nextKeyHashes" => {
                    let hashes = strings(value)
                        .ok_or(invalid("nextKeyHashes that is not an array of strings"))?;
                    set.next_key_hashes = Some(hashes);
                }
                "witness" => set.witness = Some(witness::parse_parameter(value).map_err(invalid)?),
                "watchers" => {
                    strings(value).ok_or(invalid("watchers that is not an array of strings"))?;
                }
                "portable" => {
                    set.portable = Some(boolean(value, "a portable that is not a boolean")?)
                }
                "deactivated" => {
                    set.deactivated = Some(boolean(value, "a deactivated that is not a boolean")?);
                }
                "ttl" => match value {
                    Json::Number(n)
                        if n.value.fract() == 0.0 && (0.0..=MAX_TTL).contains(&n.value) => {}
                    _ => return Err(invalid("a ttl that is not an integer from 0 to 2^31")),
                },
                _ => return Err(invalid("a parameter did:webvh 1.0 does not define")),
            }
        }
        Ok(set)
    }
}

/// The state carried from entry to entry: the active parameters and what
/// the verified entries so far show.
#[derive(Debug, Default)]
struct Walk {
    /// The SCID, from the first entry.
    scid: String,
    /// Every verified entry's `versionId`.
    version_ids: Vec<String>,
    /// The last entry's `versionTime`.
    version_time: String,
    /// The last entry's DID document `id`.
    id: String,
    /// The active `updateKeys`.
    update_keys: Arc<Vec<String>>,
    /// The active `nextKeyHashes`; non-empty while pre-rotation is active.
    next_key_hashes: Vec<String>,
    /// The active witnesses.
    witness: Option<Arc<Witnesses>>,
    /// Whether the DID may still move.
    portable: bool,
    /// For each entry, the witnesses that must approve it.
    witnessed_by: Vec<Option<Arc<Witnesses>>>,
    /// The last entry's DID document.
    state: Object,
}

impl Walk {
    /// Verifies entry `number` (1-based) against the entries before it and
    /// makes it the head.
    fn entry(&mut self, number: usize, entry: Json) -> Result<(), Fail> {
        let first = number == 1;
        let shape = |reason| (ErrorKind::EntryShape, reason);
        let Json::Object(mut entry) = entry else {
            return Err(shape("an entry that is not a JSON object"));
        };
        if entry.len() != ENTRY_MEMBERS.len()
            || !ENTRY_MEMBERS.iter().all(|m| entry.contains_key(*m))
        {
            return Err(shape(
                "an entry without exactly the members versionId, versionTime, parameters, state and proof",
            ));
        }
        let Some(Json::Array(proofs)) = entry.remove("proof") else {
            return Err(shape("a proof member that is not an array"));
        };
        let field = |name| entry.get(name).and_then(Json::as_str).map(str::to_owned);
        let version_id = field("versionId").ok_or(shape("a versionId that is not a string"))?;
        let version_time =
            field("versionTime").ok_or(shape("a versionTime that is not a string"))?;
        let Some(Json::Object(parameters)) = entry.get("parameters") else {
            return Err(shape("parameters that is not an object"));
        };
        let Some(Json::Object(state)) = entry.get("state") else {
            return Err(shape("a state that is not an object"));
        };
        let state = state.clone();

        // §Read (Resolve) step 3: <number>-<entryHash>, the number counting
        // from 1 without leading zeros.
        let (version_number, entry_hash) = version_id
            .split_once('-')
            .ok_or((ErrorKind::VersionId, "a versionId without a '-'"))?;
        if version_number != number.to_string() {
            return Err((
                ErrorKind::VersionId,
                "a versionId whose number is not the entry's position, counting from 1",
            ));
        }
        if entry_hash.contains('-') {
            return Err((ErrorKind::VersionId, "a versionId with more than one '-'"));
        }
        if !base58::is_sha256_multihash(entry_hash) {
            return Err((
                ErrorKind::EntryHash,
                "an entryHash that is not a base58btc SHA-256 multihash",
            ));
        }

        // Step 4, without the clock (§Log Verification change 3).
        if !time::is_version_time(&version_time) {
            return Err((
                ErrorKind::VersionTime,
                "a versionTime that is not YYYY-MM-DDTHH:MM:SSZ",
            ));
        }
        if !first && version_time <= self.version_time {
            return Err((
                ErrorKind::VersionTime,
                "a versionTime not later than the previous entry's",
            ));
        }

        // Step 1: the parameters.
        let set = Parameters::parse(parameters)?;
        let invalid = |reason| (ErrorKind::Parameter, reason);
        match &set.method {
            Some(method) if method != METHOD => {
                return Err(invalid("a method other than did:webvh:1.0"));
            }
            None if first => return Err(invalid("a first entry without method")),
            _ => {}
        }
        let scid = match (first, set.scid) {
            (true, Some(scid)) => scid,
            (true, None) => return Err(invalid("a first entry without scid")),
            (false, Some(_)) => return Err(invalid("scid in an entry after the first")),
            (false, None) => self.scid.clone(),
        };
        if first && !base58::is_sha256_multihash(&scid) {
            return Err((
                ErrorKind::Scid,
                "an scid that is not a base58btc SHA-256 multihash",
            ));
        }
        if first && set.update_keys.is_none() {
            return Err(invalid("a first entry without updateKeys"));
        }
        if !first && set.portable == Some(true) {
            return Err(invalid("portable set to true after the first entry"));
        }
        if set.deactivated == Some(true) {
            return Err((ErrorKind::Deactivated, "an entry that deactivates the DID"));
        }

        // Step 7: pre-rotation, active while the previous entry left
        // nextKeyHashes non-empty.
        let pre_rotation = !self.next_key_hashes.is_empty();
        if pre_rotation {
            let rotation = |reason| (ErrorKind::PreRotation, reason);
            let keys = set.update_keys.as_ref().ok_or(rotation(
                "an entry without updateKeys while pre-rotation is active",
            ))?;
            if set.next_key_hashes.is_none() {
                return Err(rotation(
                    "an entry without nextKeyHashes while pre-rotation is active",
                ));
            }
            let hashes: BTreeSet<&str> = self.next_key_hashes.iter().map(String::as_str).collect();
            let committed =
                |key: &String| hashes.contains(base58::sha256_multihash(key.as_bytes()).as_str());
            if !keys.iter().all(committed) {
                return Err(rotation(
                    "an update key whose hash the previous entry's nextKeyHashes lacks",
                ));
            }
        }

        // §Authorized Keys: the first entry and pre-rotated entries are
        // signed by their own updateKeys, others by the previous ones.
        // The lists are shared, not copied, between the entries they
        // apply to: a log may hold many entries and long lists.
        let new_keys = set.update_keys.map(Arc::new);
        let signers = match &new_keys {
            Some(keys) if first || pre_rotation => Arc::clone(keys),
            _ => Arc::clone(&self.update_keys),
        };
        // §Witness Lists: a new list from {} applies at once; a list
        // replacing an active one applies after this entry.
        let new_witness = set.witness.map(|w| w.map(Arc::new));
        let witnessed_by = match (&self.witness, &new_witness) {
            (Some(active), _) => Some(Arc::clone(active)),
            (None, Some(Some(new))) => Some(Arc::clone(new)),
            _ => None,
        };
        if let Some(keys) = new_keys {
            self.update_keys = keys;
        }
        if let Some(hashes) = set.next_key_hashes {
            self.next_key_hashes = hashes;
        }
        if let Some(witnesses) = new_witness {
            self.witness = witnesses;
        }
        if first {
            self.portable = set.portable.unwrap_or(false);
        } else if set.portable == Some(false) {
            self.portable = false;
        }

        // Step 6: the DID document's id, and §DID Portability.
        let id = state
            .get("id")
            .and_then(Json::as_str)
            .ok_or((ErrorKind::DocumentId, "a DID document without a string id"))?
            .to_owned();
        match did::scid(&id) {
            None => {
                return Err((
                    ErrorKind::DocumentId,
                    "a DID document id that is not a did:webvh DID the profile admits",
                ));
            }
            Some(id_scid) if id_scid != scid => {
                return Err((
                    ErrorKind::DocumentId,
                    "a DID document id whose SCID is not the log's",
                ));
            }
            Some(_) => {}
        }
        if !first && id != self.id {
            if !self.portable {
                return Err((ErrorKind::Move, "a DID that moved without portability"));
            }
            let listed = match state.get("alsoKnownAs") {
                Some(Json::Array(names)) => names.iter().any(|n| n.as_str() == Some(&self.id)),
                _ => false,
            };
            if !listed {
                return Err((
                    ErrorKind::Move,
                    "a moved DID whose document does not list the previous DID in alsoKnownAs",
                ));
            }
        }

        // Step 5: the SCID (§Verify SCID).
        if first {
            let mut preliminary = entry.clone();
            preliminary.insert(
                "versionId".to_owned(),
                Json::String(SCID_PLACEHOLDER.to_owned()),
            );
            let text = jcs::object_to_string(&preliminary).replace(&scid, SCID_PLACEHOLDER);
            let preliminary = json::parse(&text).map_err(|_| {
                (
                    ErrorKind::Scid,
                    "a first entry that is not I-JSON once its SCID is replaced by {SCID}",
                )
            })?;
            if base58::sha256_multihash(jcs::to_string(&preliminary).as_bytes()) != scid {
                return Err((
                    ErrorKind::Scid,
                    "an scid that is not the first entry's hash",
                ));
            }
        }

        // Step 3: the entry hash (§Verify The Entry Hash).
        let predecessor = self.version_ids.last().unwrap_or(&scid).clone();
        let mut chained = entry.clone();
        chained.insert("versionId".to_owned(), Json::String(predecessor));
        if base58::sha256_multihash(jcs::object_to_string(&chained).as_bytes()) != entry_hash {
            return Err((
                ErrorKind::EntryHash,
                "an entryHash that is not the hash of the entry chained to its predecessor",
            ));
        }

        // Step 2: one proof by an active update key.
        let [proof] = proofs.as_slice() else {
            return Err((
                ErrorKind::Proof,
                "a proof member that is not exactly one proof",
            ));
        };
        let proof = proof::parse(proof).map_err(|reason| (ErrorKind::Proof, reason))?;
        if !signers.contains(&proof.multikey) {
            return Err((
                ErrorKind::Unauthorized,
                "a proof by a key that is not an active update key",
            ));
        }
        if !proof::verifies(&proof, &entry) {
            return Err((ErrorKind::Proof, "a proof whose signature does not verify"));
        }

        self.scid = scid;
        self.version_ids.push(version_id);
        self.version_time = version_time;
        self.id = id;
        self.witnessed_by.push(witnessed_by);
        self.state = state;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// did:webvh v1.0 §Generate Entry Hash's example: the JCS of its
    /// preliminary entry hashes to the entryHash the spec gives.
    #[test]
    fn spec_entry_hash_example() {
        let entry = r#"{"versionId": "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE", "versionTime": "2025-04-01T17:39:50Z", "parameters": {"witness": {"threshold": 2, "witnesses": [{"id": "did:key:z6Mkkc51mg2vpQzKWAbWQZupeGYhowaBjYkmvcKMTqteqHB4", "weight": 1}, {"id": "did:key:z6MkuDdJdKLCgwZuQuEi9xG6LVgJJ9Tebr74CXPYPSumqgJs", "weight": 1}, {"id": "did:key:z6MkoSWmQyp4fTk4ZQy4KUsss9dFX51XfEUzKKKj1J1JUsrF", "weight": 1}]}, "updateKeys": ["z6MkgzBDcBFV3sk4ypPE5YXMZHmS213A3HpYY2LmcVKV15jr"], "nextKeyHashes": ["QmZreDcjvWEpyRFznQeExWNCsvMLk5i59AcRJJuQC8UodJ"], "method": "did:webvh:0.5", "scid": "QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE"}, "state": {"@context": ["https://www.w3.org/ns/did/v1"], "id": "did:webvh:QmdmPkUdYzbr9txmx8gM2rsHPgr5L6m3gHjJGAf4vUFoGE:domain.example"}}"#;
        let canonical = jcs::canonicalize(entry).expect("I-JSON");
        assert_eq!(
            base58::sha256_multihash(canonical.as_bytes()),
            "QmQ6FJ4fk2xheSSQoEjVpTgx9AQPKhJgtR9hn1nr4EeCrZ"
        );
    }
}
