//! Builds did:webvh v1.0 logs for tests, as a controller would (did:webvh
//! v1.0 §Create (Register) and §Update (Rotate)): Ed25519 keys from a
//! deterministic RNG, entries hashed over JCS and signed with
//! `eddsa-jcs-2022`, and the means to alter an entry and seal it again,
//! so that a test can break exactly one rule.
//!
//! Hashes use `bs58` and `sha2` directly; JCS is the crate's, which the
//! RFC 8785 examples and the spec's entry-hash example check, and the DIF
//! test suite's logs check against six other implementations.
//!
//! This file is also compiled into the interop tests with an independent
//! implementation by `#[path]`, so it uses only what both have.

#![allow(dead_code, unreachable_pub)]

pub mod corpus;

use ed25519_dalek::{Signer, SigningKey};
use emls_crypto::RandomSource;
use emls_didwebvh::DidWebvhCredential;
use emls_test_vectors::TestRng;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

/// Returns `base58btc(multihash(data))` with SHA-256.
pub fn multihash(data: &[u8]) -> String {
    let mut bytes = vec![0x12, 0x20];
    bytes.extend_from_slice(&Sha256::digest(data));
    bs58::encode(bytes).into_string()
}

/// Returns the JCS form of `value`.
///
/// # Panics
///
/// Panics if `value` holds an integer beyond ±(2^53 − 1), which has no
/// I-JSON form.
pub fn jcs(value: &Value) -> String {
    emls_didwebvh_verify::jcs::canonicalize(&value.to_string()).expect("a test value is I-JSON")
}

/// Returns the multikey of an Ed25519 public key.
pub fn multikey(public: &[u8; 32]) -> String {
    let mut bytes = vec![0xed, 0x01];
    bytes.extend_from_slice(public);
    format!("z{}", bs58::encode(bytes).into_string())
}

/// Returns `value` with `from` replaced by `to` in every string and
/// member name: the spec's text replacement, done on the value so that
/// numbers are not parsed again (serde_json's default float parsing does
/// not always round to the nearest double).
pub fn replace(value: &Value, from: &str, to: &str) -> Value {
    match value {
        Value::String(s) => Value::String(s.replace(from, to)),
        Value::Array(items) => Value::Array(items.iter().map(|v| replace(v, from, to)).collect()),
        Value::Object(members) => Value::Object(
            members
                .iter()
                .map(|(name, v)| (name.replace(from, to), replace(v, from, to)))
                .collect(),
        ),
        other => other.clone(),
    }
}

/// An Ed25519 key: an update key, a device or a witness.
#[derive(Debug, Clone)]
pub struct Key(SigningKey);

impl Key {
    /// Returns a key drawn from `rng`.
    pub fn generate(rng: &mut TestRng) -> Self {
        let mut seed = [0; 32];
        rng.fill(&mut seed).expect("TestRng never fails");
        Self(SigningKey::from_bytes(&seed))
    }

    /// Returns the public key.
    pub fn public(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    /// Returns the public key as a multikey, as `updateKeys` lists it.
    pub fn multikey(&self) -> String {
        multikey(&self.public())
    }

    /// Returns the key's `did:key` DID, as a witness `id`.
    pub fn did_key(&self) -> String {
        format!("did:key:{}", self.multikey())
    }

    /// Returns the key's pre-rotation hash, as `nextKeyHashes` lists it.
    pub fn key_hash(&self) -> String {
        multihash(self.multikey().as_bytes())
    }

    /// Returns an `eddsa-jcs-2022` proof of `document` by this key.
    pub fn proof(&self, document: &Value) -> Value {
        let method = self.multikey();
        let mut proof = json!({
            "type": "DataIntegrityProof",
            "cryptosuite": "eddsa-jcs-2022",
            "verificationMethod": format!("did:key:{method}#{method}"),
            "created": "2026-01-01T00:00:00Z",
            "proofPurpose": "assertionMethod",
        });
        self.sign_proof(&mut proof, document);
        proof
    }

    /// Sets `proof`'s `proofValue` to this key's signature of `document`
    /// under `proof`'s other members.
    pub fn sign_proof(&self, proof: &mut Value, document: &Value) {
        let mut options = proof.clone();
        options
            .as_object_mut()
            .expect("a proof is an object")
            .remove("proofValue");
        let mut hash_data = Sha256::digest(jcs(&options).as_bytes()).to_vec();
        hash_data.extend_from_slice(&Sha256::digest(jcs(document).as_bytes()));
        let signature = self.0.sign(&hash_data).to_bytes();
        proof["proofValue"] = format!("z{}", bs58::encode(signature).into_string()).into();
    }
}

/// Returns `count` keys drawn from `rng`.
pub fn keys(rng: &mut TestRng, count: usize) -> Vec<Key> {
    (0..count).map(|_| Key::generate(rng)).collect()
}

/// Returns the `versionTime` `seconds` seconds after 2026-01-01T00:00:00Z,
/// below one day.
pub fn time(seconds: u32) -> String {
    format!(
        "2026-01-01T{:02}:{:02}:{:02}Z",
        seconds / 3600,
        seconds / 60 % 60,
        seconds % 60
    )
}

/// Returns a DID document for `did` whose authorized keys are `devices`:
/// each a `Multikey` controlled by `did`, referenced from `authentication`.
pub fn document(did: &str, devices: &[[u8; 32]]) -> Value {
    let methods: Vec<Value> = devices
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "id": format!("{did}#key-{i}"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": multikey(key),
            })
        })
        .collect();
    let authentication: Vec<Value> = (0..devices.len())
        .map(|i| format!("{did}#key-{i}").into())
        .collect();
    json!({
        "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
        "id": did,
        "verificationMethod": methods,
        "authentication": authentication,
    })
}

/// The placeholder DID of a new log at `example.com`.
pub const PLACEHOLDER_DID: &str = "did:webvh:{SCID}:example.com";

/// A log: its entries, each with its proof.
#[derive(Debug, Clone)]
pub struct Log {
    /// The entries, first to head.
    pub entries: Vec<Value>,
    /// The witness file.
    pub witness_file: Vec<u8>,
}

impl Log {
    /// Returns a one-entry log (§Create (Register) steps 4 to 6) with
    /// `parameters`, to which `method` and the `scid` placeholder are
    /// added, and `state`, both with `{SCID}` where the SCID goes,
    /// signed by `signer`.
    pub fn create(parameters: Value, state: Value, version_time: &str, signer: &Key) -> Self {
        let mut parameters = parameters;
        let set = parameters
            .as_object_mut()
            .expect("parameters are an object");
        set.entry("method").or_insert("did:webvh:1.0".into());
        set.entry("scid").or_insert("{SCID}".into());
        Self::create_exactly(parameters, state, version_time, signer)
    }

    /// As [`Log::create`], with `parameters` as given.
    pub fn create_exactly(
        parameters: Value,
        state: Value,
        version_time: &str,
        signer: &Key,
    ) -> Self {
        let preliminary = json!({
            "versionId": "{SCID}",
            "versionTime": version_time,
            "parameters": parameters,
            "state": state,
        });
        let scid = multihash(jcs(&preliminary).as_bytes());
        let mut entry = replace(&preliminary, "{SCID}", &scid);
        entry["versionId"] = scid.into();
        let mut log = Self {
            entries: vec![entry],
            witness_file: Vec::new(),
        };
        log.seal(0, signer);
        log
    }

    /// Returns a one-entry log at `example.com` whose document lists
    /// `devices`, with `parameters` and `updateKeys: [signer]` unless
    /// `parameters` sets it.
    pub fn simple(parameters: Value, devices: &[[u8; 32]], signer: &Key) -> Self {
        let mut parameters = parameters;
        parameters
            .as_object_mut()
            .expect("parameters are an object")
            .entry("updateKeys")
            .or_insert(json!([signer.multikey()]));
        Self::create(
            parameters,
            document(PLACEHOLDER_DID, devices),
            &time(0),
            signer,
        )
    }

    /// Appends an entry (§Update (Rotate)) with `parameters` and `state`,
    /// signed by `signer`.
    pub fn append(&mut self, parameters: Value, state: Value, version_time: &str, signer: &Key) {
        self.entries.push(json!({
            "versionId": "",
            "versionTime": version_time,
            "parameters": parameters,
            "state": state,
        }));
        self.seal(self.entries.len() - 1, signer);
    }

    /// Appends an entry whose document is the head's DID with `devices`,
    /// one second after the head.
    pub fn update(&mut self, parameters: Value, devices: &[[u8; 32]], signer: &Key) {
        let did = self.did();
        let seconds = u32::try_from(self.entries.len()).expect("a short test log");
        self.append(parameters, document(&did, devices), &time(seconds), signer);
    }

    /// Sets entry `index`'s `versionId` from its content and its
    /// predecessor (§Entry Hash Generation and Verification), and signs it
    /// with `signer`: after altering an entry, this makes it consistent
    /// again apart from the alteration.
    pub fn seal(&mut self, index: usize, signer: &Key) {
        let predecessor = match index {
            0 => self.scid(),
            _ => self.entries[index - 1]["versionId"]
                .as_str()
                .expect("a versionId")
                .to_owned(),
        };
        let entry = &mut self.entries[index];
        entry
            .as_object_mut()
            .expect("an entry is an object")
            .remove("proof");
        entry["versionId"] = predecessor.into();
        let hash = multihash(jcs(entry).as_bytes());
        entry["versionId"] = format!("{}-{hash}", index + 1).into();
        self.sign(index, signer);
    }

    /// Replaces entry `index`'s proof with one by `signer` over the entry
    /// as it is.
    pub fn sign(&mut self, index: usize, signer: &Key) {
        let entry = &mut self.entries[index];
        entry
            .as_object_mut()
            .expect("an entry is an object")
            .remove("proof");
        let proof = signer.proof(entry);
        entry["proof"] = json!([proof]);
    }

    /// Returns the SCID, or "" if the first entry has none.
    pub fn scid(&self) -> String {
        self.entries[0]["parameters"]["scid"]
            .as_str()
            .unwrap_or_default()
            .to_owned()
    }

    /// Returns the head's DID.
    pub fn did(&self) -> String {
        self.entries.last().expect("a log has an entry")["state"]["id"]
            .as_str()
            .expect("a DID")
            .to_owned()
    }

    /// Returns every entry's `versionId`.
    pub fn version_ids(&self) -> Vec<String> {
        self.entries
            .iter()
            .map(|e| e["versionId"].as_str().expect("a versionId").to_owned())
            .collect()
    }

    /// Returns the `did.jsonl` bytes: each entry on a line ending in LF.
    pub fn bytes(&self) -> Vec<u8> {
        self.entries
            .iter()
            .flat_map(|e| format!("{e}\n").into_bytes())
            .collect()
    }

    /// Sets the witness file to proofs by each record's witnesses of the
    /// record's `versionId`.
    pub fn witness(&mut self, records: &[(&str, &[&Key])]) {
        let file: Vec<Value> = records
            .iter()
            .map(|(version_id, witnesses)| {
                let document = json!({ "versionId": version_id });
                let proofs: Vec<Value> = witnesses.iter().map(|w| w.proof(&document)).collect();
                json!({ "versionId": version_id, "proof": proofs })
            })
            .collect();
        self.witness_file = Value::Array(file).to_string().into_bytes();
    }

    /// Returns the credential carrying this log and witness file.
    pub fn credential(&self) -> DidWebvhCredential {
        DidWebvhCredential {
            did_log: self.bytes(),
            witness_file: self.witness_file.clone(),
        }
    }
}
