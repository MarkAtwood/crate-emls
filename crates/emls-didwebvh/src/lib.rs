//! The `did_webvh` MLS credential of draft-atwood-mls-didwebvh-credential-01
//! ("User-Controlled Device Authorization for MLS using did:webvh
//! Credentials") as an emls add-on.
//!
//! A `did_webvh` credential carries a user's whole did:webvh log; the
//! user's devices are the authorized keys of the log's head DID document.
//! This crate provides:
//!
//! - [`DidWebvhCredential`] and its [`Credential`] form;
//! - [`DidWebvhHeads`], the `did_webvh_heads` component of the group's
//!   `app_data_dictionary`, which remembers each user's newest log;
//! - the draft's rules, registered with [`register`]: §Binding to the
//!   LeafNode for every leaf, and §Group Consistency Rules for every epoch
//!   a group is created in, joined at, or committed to.
//!
//! Verifying the log itself (§Log Verification, §did:webvh Profile) is
//! the caller's [`LogVerifier`]: did:webvh needs JSON, JCS and Data
//! Integrity proofs, which this `no_std` crate leaves to the application.
//! The verifier sees only the bytes the credential carries and the
//! caller's time ([`LogVerifier::verify_at`]); nothing here performs I/O
//! or reads a clock.
//!
//! # Interpretations
//!
//! - Until IANA assigns them, the credential type and the component are
//!   both 0xF013, private-use values in their two registries
//!   ([`CodePoints::DRAFT`]). -01's credential type table suggested
//!   0x0008, an unassigned Specification Required value that the next
//!   revision forbids before assignment; a peer that still sends it is
//!   reached by building [`CodePoints`] with it.
//! - §Expected Heads and §Rules state the consistency rule against the
//!   reference entry R. For an SCID new to the group there is no R; every
//!   credential with that SCID must then be a prefix of the newest one, L,
//!   as if R's version were 0, so that two forks of one log cannot both
//!   enter a group.
//!
//! - A `did_webvh` credential replaced by an Update or a commit's path
//!   must keep its SCID and extend its log (§Successor Credentials), and
//!   may not be replaced by a credential of another type: the draft
//!   speaks only of did_webvh successors, and dropping the log would drop
//!   the identity it binds. Nor do these rules
//!   [vouch](emls::registry::ExtensionHandler::accepts_credential_type_change)
//!   for another type's credential replaced by a `did_webvh` one, so a
//!   registry with its default identity rule refuses that too.
//! - A `did_webvh` credential may not be bound in a `multi` or
//!   `weak-multi` credential (emls-extensions), in a leaf or in
//!   `external_senders`: the draft does not speak of multi-credentials,
//!   and the group consistency rules, which keep a revoked device's old
//!   log out, see only a leaf's own credential.
//!
//! # Limits
//!
//! - Every check verifies every `did_webvh` log in the tree again; a
//!   verifier that caches its results by log bytes avoids the cost.
//! - Only a log's SCID is authenticated. Its DID's domain and path are the
//!   controller's claim: nothing here fetches the log from that domain,
//!   as a did:webvh resolver would, so a log naming any domain verifies.
//!   An application that shows the DID as a name must first match the
//!   SCID against one it trusts for that user.
#![no_std]

extern crate alloc;

// The crates whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same versions.
pub use emls;
pub use emls_extensions;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use emls::Timestamp;
use emls::error::Check;
use emls::messages::{
    Bytes, CipherSuite, Credential, CredentialType, ExtensionType, Extensions, LeafNode, Sender,
};
use emls::registry::{EpochCheck, ExtensionHandler, LeafCheck, Registry};
use emls::tree::PublicTree;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_extensions::multi::{MULTI, WEAK_MULTI};
use emls_extensions::{APP_COMPONENTS, AppDataDictionary, Component, ComponentId};

/// The longest `did_log` or `witness_file` a credential may carry.
pub const MAX_LOG_LENGTH: usize = 1_048_576;

/// The code points the credential and the component use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CodePoints {
    /// The `did_webvh` credential type.
    pub credential_type: CredentialType,
    /// The `did_webvh_heads` component.
    pub heads_component: ComponentId,
}

impl CodePoints {
    /// The values implementations use until IANA assigns them: 0xF013
    /// for both, in each registry's private-use range.
    pub const DRAFT: Self = Self {
        credential_type: CredentialType(0xf013),
        heads_component: ComponentId(0xf013),
    };
}

/// Whether `credential_type` is `multi` or `weak-multi`.
fn is_multi(credential_type: CredentialType) -> bool {
    credential_type == MULTI || credential_type == WEAK_MULTI
}

/// Returns a [`Check::AddOnRule`] error.
fn rule(reason: impl Into<emls::error::Refusal>) -> emls::Error {
    emls::Error::Check(Check::AddOnRule(reason.into()))
}

/// A `DIDWebVHCredential` (§The did:webvh Credential).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DidWebvhCredential {
    /// The DID log in `did.jsonl` form, first entry to head.
    pub did_log: Bytes,
    /// The `did-witness.json` content, or empty.
    pub witness_file: Bytes,
}

impl Encode for DidWebvhCredential {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.opaque(&self.did_log)?;
        w.opaque(&self.witness_file)
    }
}

impl Decode for DidWebvhCredential {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let did_log = r.opaque()?;
        let witness_file = r.opaque()?;
        if did_log.len() > MAX_LOG_LENGTH || witness_file.len() > MAX_LOG_LENGTH {
            return Err(r.invalid("a did_webvh log or witness file over 1,048,576 bytes"));
        }
        Ok(Self {
            did_log: did_log.to_vec(),
            witness_file: witness_file.to_vec(),
        })
    }
}

impl DidWebvhCredential {
    /// Returns the credential as an MLS [`Credential`]: its encoding
    /// inside the `opaque did_webvh<V>` field.
    ///
    /// # Errors
    ///
    /// Returns an encode error if a field is too long to encode.
    pub fn to_credential(&self, code_points: CodePoints) -> Result<Credential, EncodeError> {
        let mut w = Writer::new();
        w.opaque(&self.to_bytes()?)?;
        Ok(Credential::Other {
            credential_type: code_points.credential_type,
            body: w.into_bytes(),
        })
    }

    /// Returns the `did_webvh` credential in `credential`: `None` for a
    /// credential of another type.
    ///
    /// # Errors
    ///
    /// Returns a decode error for a malformed `did_webvh` credential.
    pub fn from_credential(
        credential: &Credential,
        code_points: CodePoints,
    ) -> Result<Option<Self>, DecodeError> {
        let Credential::Other {
            credential_type,
            body,
        } = credential
        else {
            return Ok(None);
        };
        if *credential_type != code_points.credential_type {
            return Ok(None);
        }
        let mut r = Reader::new(body);
        let inner = r.opaque()?;
        r.finish()?;
        emls_codec::decode_exact(inner).map(Some)
    }
}

/// What a [`LogVerifier`] learns from a log that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLog {
    /// The SCID, the first entry's `scid` parameter: the credential's
    /// identity.
    pub scid: String,
    /// Every entry's `versionId`, first entry first.
    pub version_ids: Vec<String>,
    /// The `id` of the head's DID document, as the log's controller wrote
    /// it. Only [`Self::scid`] identifies the user: verification is
    /// offline, so nothing ties the DID's domain and path to the log, and
    /// anyone can make a log naming any domain. Compare the SCID with one
    /// the application already trusts for the user before showing this,
    /// or its domain, as the user's name.
    pub did: String,
    /// The 32-byte Ed25519 public keys of every authorized key in the
    /// head's DID document.
    pub authorized_keys: BTreeSet<[u8; 32]>,
}

impl VerifiedLog {
    /// Returns the head's `versionId`.
    #[must_use]
    pub fn head_version_id(&self) -> &str {
        self.version_ids.last().map_or("", String::as_str)
    }

    /// Returns the head's version number, the integer before the first
    /// `-` of its `versionId`.
    #[must_use]
    pub fn head_version_number(&self) -> Option<u64> {
        version_number(self.head_version_id())
    }

    /// Returns whether some entry has `version_id`.
    #[must_use]
    pub fn contains(&self, version_id: &[u8]) -> bool {
        self.version_ids.iter().any(|v| v.as_bytes() == version_id)
    }

    /// Returns whether this log's entries are the first entries of
    /// `other`.
    #[must_use]
    pub fn is_prefix_of(&self, other: &Self) -> bool {
        other.version_ids.starts_with(&self.version_ids)
    }

    /// Returns the heads-record entry for this log's head.
    #[must_use]
    pub fn head(&self) -> DidWebvhHead {
        DidWebvhHead {
            scid: self.scid.as_bytes().to_vec(),
            version_id: self.head_version_id().as_bytes().to_vec(),
            authorized_keys: self.authorized_keys.iter().map(|k| k.to_vec()).collect(),
        }
    }
}

/// Returns the version number of a `versionId`, the decimal integer
/// before its first `-`.
fn version_number(version_id: &str) -> Option<u64> {
    let (number, _) = version_id.split_once('-')?;
    if number.is_empty() || number.starts_with('0') || !number.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    number.parse().ok()
}

/// Verifies did:webvh logs for the rules: §Log Verification and
/// §did:webvh Profile, over the bytes a credential carries.
///
/// The rules call [`verify_at`](Self::verify_at), with the time of the
/// check; a verifier with no use for the time implements only
/// [`verify`](Self::verify).
pub trait LogVerifier: core::fmt::Debug + Send + Sync {
    /// Verifies `credential`'s log and witness file.
    ///
    /// # Errors
    ///
    /// Returns the reason the log does not verify, which rejects the
    /// credential.
    fn verify(
        &self,
        credential: &DidWebvhCredential,
    ) -> core::result::Result<VerifiedLog, emls::error::Refusal>;

    /// Verifies `credential`'s log and witness file at time `now`: the
    /// caller's [`Env::now`](emls::Env::now) of the operation whose leaf,
    /// successor or epoch check verifies the log, in seconds since the
    /// Unix epoch. The default ignores `now` and calls
    /// [`verify`](Self::verify).
    ///
    /// Members that verify one log at different times may reach different
    /// verdicts, and a commit some members refuse forks the group, as
    /// [`LeafCheck::now`] cautions.
    ///
    /// # Errors
    ///
    /// Returns the reason the log does not verify at `now`, which rejects
    /// the credential.
    fn verify_at(
        &self,
        credential: &DidWebvhCredential,
        now: Timestamp,
    ) -> core::result::Result<VerifiedLog, emls::error::Refusal> {
        let _ = now;
        self.verify(credential)
    }
}

/// A `DIDWebVHHead`: one user's recorded head.
#[derive(Debug, Clone, PartialEq, Eq, Encode, Decode)]
pub struct DidWebvhHead {
    /// The SCID, in ASCII.
    pub scid: Bytes,
    /// The recorded head's `versionId`.
    pub version_id: Bytes,
    /// The head's authorized keys, sorted, without duplicates.
    pub authorized_keys: Vec<Bytes>,
}

impl DidWebvhHead {
    /// Returns the head's version number.
    fn version_number(&self) -> Option<u64> {
        core::str::from_utf8(&self.version_id)
            .ok()
            .and_then(version_number)
    }

    /// Returns whether `key` is one of the head's authorized keys.
    fn authorizes(&self, key: &[u8]) -> bool {
        self.authorized_keys.iter().any(|k| k.as_slice() == key)
    }
}

/// A `DIDWebVHHeads`, the data of the `did_webvh_heads` component and of
/// its AppDataUpdate proposals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
pub struct DidWebvhHeads {
    /// The entries, sorted by `scid`, at most one per `scid`.
    pub heads: Vec<DidWebvhHead>,
}

impl DidWebvhHeads {
    /// Decodes a record and checks its order: entries sorted by `scid`
    /// without duplicates, and each entry's keys sorted without
    /// duplicates, 32 bytes each, with a version number in its
    /// `version_id`.
    ///
    /// # Errors
    ///
    /// Returns a decode error for a malformed record.
    pub fn decode_checked(bytes: &[u8]) -> Result<Self, DecodeError> {
        let record: Self = emls_codec::decode_exact(bytes)?;
        let invalid = |reason| Err(Reader::new(bytes).invalid(reason));
        if record.heads.windows(2).any(|w| w[0].scid >= w[1].scid) {
            return invalid("did_webvh_heads entries out of order");
        }
        for head in &record.heads {
            if head.version_number().is_none() {
                return invalid("a did_webvh_heads version_id with no version number");
            }
            if head.authorized_keys.iter().any(|k| k.len() != 32)
                || head.authorized_keys.windows(2).any(|w| w[0] >= w[1])
            {
                return invalid("did_webvh_heads authorized keys malformed or out of order");
            }
        }
        Ok(record)
    }

    /// Returns the entry for `scid`.
    #[must_use]
    pub fn get(&self, scid: &[u8]) -> Option<&DidWebvhHead> {
        self.heads
            .binary_search_by(|h| h.scid.as_slice().cmp(scid))
            .ok()
            .map(|i| &self.heads[i])
    }

    /// Replaces the entry with `head`'s `scid`, or inserts `head` in
    /// order.
    pub fn insert(&mut self, head: DidWebvhHead) {
        match self
            .heads
            .binary_search_by(|h| h.scid.as_slice().cmp(&head.scid))
        {
            Ok(i) => self.heads[i] = head,
            Err(i) => self.heads.insert(i, head),
        }
    }

    /// Returns the record in a group context's dictionary, if any.
    ///
    /// # Errors
    ///
    /// Returns a decode error for a malformed dictionary or record.
    pub fn from_extensions(
        extensions: &Extensions,
        code_points: CodePoints,
    ) -> Result<Option<Self>, DecodeError> {
        let Some(dictionary) = dictionary(extensions)? else {
            return Ok(None);
        };
        dictionary
            .0
            .get(&code_points.heads_component)
            .map(|b| Self::decode_checked(b))
            .transpose()
    }
}

/// Returns the `app_data_dictionary` in `extensions`.
fn dictionary(extensions: &Extensions) -> Result<Option<AppDataDictionary>, DecodeError> {
    AppDataDictionary::from_extensions(extensions).map_err(|e| match e {
        emls::Error::Decode(d) => d,
        _ => Reader::new(&[]).invalid("a malformed app_data_dictionary"),
    })
}

/// The `did_webvh_heads` component's logic (§The Heads Component): updates
/// replace or insert entries in commit order, and the component is never
/// removed.
#[derive(Debug)]
pub struct HeadsComponent;

impl Component for HeadsComponent {
    fn update(
        &self,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
    ) -> core::result::Result<Bytes, emls::error::Refusal> {
        let mut record = current
            .map(DidWebvhHeads::decode_checked)
            .transpose()
            .map_err(|_| "a malformed did_webvh_heads")?
            .unwrap_or_default();
        for (_, update) in updates {
            let update = DidWebvhHeads::decode_checked(update)
                .map_err(|_| "a malformed did_webvh_heads update")?;
            for head in update.heads {
                record.insert(head);
            }
        }
        record
            .to_bytes()
            .map_err(|_| "did_webvh_heads too long to encode".into())
    }

    fn remove(&self, _sender: Sender) -> core::result::Result<(), emls::error::Refusal> {
        Err("did_webvh_heads is never removed".into())
    }
}

/// The logic of [`HeadsComponent`], to list with other components in
/// [`emls_extensions::register`].
pub static HEADS_COMPONENT: HeadsComponent = HeadsComponent;

/// Whether `suite`'s signature scheme is Ed25519, the only one the draft
/// supports: the RFC 9420 suites 0x0001 and 0x0003 and the
/// draft-ietf-mls-pq-ciphersuites suites 0x0010, 0x0011 and 0x0015.
const fn ed25519_suite(suite: CipherSuite) -> bool {
    matches!(suite.0, 0x0001 | 0x0003 | 0x0010 | 0x0011 | 0x0015)
}

/// The draft's rules, as an [`ExtensionHandler`].
#[derive(Debug)]
struct Rules {
    /// The code points in use.
    code_points: CodePoints,
    /// The caller's log verifier.
    verifier: Arc<dyn LogVerifier>,
}

/// A `did_webvh` leaf of a tree, verified.
struct WebvhLeaf {
    /// The leaf's signature key.
    signature_key: Bytes,
    /// Its verified log.
    log: VerifiedLog,
}

impl Rules {
    /// Verifies `leaf`'s `did_webvh` credential, if it has one, at time
    /// `now`, and binds it to the leaf (§Binding to the LeafNode).
    fn verify_leaf(
        &self,
        leaf: &LeafNode,
        now: Timestamp,
    ) -> core::result::Result<Option<VerifiedLog>, emls::error::Refusal> {
        let Some(credential) =
            DidWebvhCredential::from_credential(&leaf.credential, self.code_points)
                .map_err(|_| "a malformed did_webvh credential")?
        else {
            return Ok(None);
        };
        let log = self.verifier.verify_at(&credential, now)?;
        if log.head_version_number().is_none() {
            return Err("a did:webvh head versionId with no version number".into());
        }
        let key: [u8; 32] = leaf
            .signature_key
            .as_slice()
            .try_into()
            .map_err(|_| "a did_webvh leaf's signature key is not 32 bytes")?;
        if !log.authorized_keys.contains(&key) {
            return Err("a did_webvh leaf's signature key is not authorized by its log".into());
        }
        Ok(Some(log))
    }

    /// Checks that a leaf listing `did_webvh` among its credentials also
    /// lists `did_webvh_heads` among its components (§The Heads
    /// Component).
    fn check_capabilities(
        &self,
        leaf: &LeafNode,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if !leaf
            .capabilities
            .credentials
            .contains(&self.code_points.credential_type)
        {
            return Ok(());
        }
        let listed = dictionary(&leaf.extensions)
            .map_err(|_| "a malformed leaf app_data_dictionary")?
            .unwrap_or_default()
            .components(APP_COMPONENTS)
            .map_err(|_| "a malformed leaf app_components")?;
        if !listed.contains(&self.code_points.heads_component) {
            return Err("a leaf supporting did_webvh does not list did_webvh_heads".into());
        }
        Ok(())
    }

    /// Checks that no external sender has a `did_webvh` credential, or a
    /// multi-credential binding one.
    ///
    /// The list is walked by hand rather than decoded, since decoding a
    /// credential of another add-on's type needs the registry, which a
    /// handler does not see. Each credential's body after its type is
    /// taken to be one vector, as every type RFC 9420 and the drafts
    /// define is.
    fn check_external_senders(&self, extensions: &Extensions) -> emls::Result<()> {
        let Some(data) = extensions.get(ExtensionType::EXTERNAL_SENDERS) else {
            return Ok(());
        };
        let mut outer = Reader::new(data);
        let mut list = outer.vector()?;
        outer.finish()?;
        while !list.is_empty() {
            let _signature_key = list.opaque()?;
            let credential_type = CredentialType(u16::decode(&mut list)?);
            let body = list.vector()?;
            if credential_type == self.code_points.credential_type
                || (is_multi(credential_type) && self.binds_did_webvh(body)?)
            {
                return Err(rule("a did_webvh credential in external_senders"));
            }
        }
        Ok(())
    }

    /// Returns whether the `bindings` of a `multi` or `weak-multi`
    /// credential, the contents of its body's one vector, bind a
    /// `did_webvh` credential, walking them by hand as
    /// [`Self::check_external_senders`] walks its list.
    fn binds_did_webvh(&self, mut bindings: Reader<'_>) -> Result<bool, DecodeError> {
        while !bindings.is_empty() {
            let _cipher_suite = u16::decode(&mut bindings)?;
            let bound = CredentialType(u16::decode(&mut bindings)?);
            let _body = bindings.opaque()?;
            let _credential_key = bindings.opaque()?;
            let _signature = bindings.opaque()?;
            if bound == self.code_points.credential_type {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Returns the tree's `did_webvh` leaves, by SCID, verified at time
    /// `now`.
    fn leaves(
        &self,
        tree: &PublicTree,
        now: Timestamp,
    ) -> emls::Result<BTreeMap<Bytes, Vec<WebvhLeaf>>> {
        let mut by_scid: BTreeMap<Bytes, Vec<WebvhLeaf>> = BTreeMap::new();
        for (_, leaf) in tree.leaves() {
            if let Some(log) = self.verify_leaf(leaf, now).map_err(rule)? {
                by_scid
                    .entry(log.scid.as_bytes().to_vec())
                    .or_default()
                    .push(WebvhLeaf {
                        signature_key: leaf.signature_key.clone(),
                        log,
                    });
            }
        }
        Ok(by_scid)
    }

    /// §Group Consistency Rules for one epoch.
    fn check_epoch(&self, epoch: &EpochCheck<'_>) -> emls::Result<()> {
        self.check_external_senders(epoch.extensions)?;
        let by_scid = self.leaves(epoch.tree, epoch.now)?;
        let record = DidWebvhHeads::from_extensions(epoch.extensions, self.code_points)?;
        if by_scid.is_empty() && record.is_none() {
            return Ok(());
        }
        if !by_scid.is_empty() && !ed25519_suite(epoch.cipher_suite) {
            return Err(rule("a did_webvh credential in a suite without Ed25519"));
        }
        let Some(record) = record else {
            return Err(rule(
                "a group with did_webvh credentials has no did_webvh_heads",
            ));
        };
        let required = dictionary(epoch.extensions)?
            .unwrap_or_default()
            .components(APP_COMPONENTS)?;
        if !required.contains(&self.code_points.heads_component) {
            return Err(rule(
                "the group's app_components does not name did_webvh_heads",
            ));
        }
        match epoch.previous {
            Some(previous) => {
                let previous =
                    DidWebvhHeads::from_extensions(previous, self.code_points)?.unwrap_or_default();
                check_commit(&by_scid, &previous, &record)
            }
            None => check_join(&by_scid, &record),
        }
    }
}

/// Returns the newest log among `leaves`, L.
fn newest(leaves: &[WebvhLeaf]) -> &VerifiedLog {
    leaves
        .iter()
        .map(|l| &l.log)
        .max_by_key(|l| l.head_version_number())
        .expect("an SCID in the tree has a leaf")
}

/// The consistency rule: against the reference entry `reference` (R),
/// every credential at least as new as R contains R's head, and every
/// credential newer than R is a prefix of the newest, `newest` (L). With
/// no R, every credential is a prefix of L.
fn check_consistency(
    leaves: &[WebvhLeaf],
    reference: Option<&DidWebvhHead>,
    newest: &VerifiedLog,
) -> emls::Result<()> {
    let reference_version = reference
        .and_then(DidWebvhHead::version_number)
        .unwrap_or(0);
    for leaf in leaves {
        let version = leaf.log.head_version_number().unwrap_or(0);
        if let Some(r) = reference
            && version >= reference_version
            && !leaf.log.contains(&r.version_id)
        {
            return Err(rule(
                "a did_webvh log that does not contain the recorded head",
            ));
        }
        if version > reference_version && !leaf.log.is_prefix_of(newest) {
            return Err(rule("did_webvh logs of one SCID that have forked"));
        }
    }
    Ok(())
}

/// The authorization rule: every leaf's key is in the recorded head's
/// `authorized_keys`.
fn check_authorized(leaves: &[WebvhLeaf], recorded: &DidWebvhHead) -> emls::Result<()> {
    if leaves.iter().all(|l| recorded.authorizes(&l.signature_key)) {
        Ok(())
    } else {
        Err(rule(
            "a did_webvh leaf whose key the recorded head does not authorize",
        ))
    }
}

/// The rules for an epoch a commit produced, from the `previous` record
/// (§Expected Heads, §Rules).
fn check_commit(
    by_scid: &BTreeMap<Bytes, Vec<WebvhLeaf>>,
    previous: &DidWebvhHeads,
    record: &DidWebvhHeads,
) -> emls::Result<()> {
    let mut expected = previous.clone();
    for (scid, leaves) in by_scid {
        let reference = previous.get(scid);
        let newest = newest(leaves);
        let head = match reference {
            Some(r) if newest.head_version_number() <= r.version_number() => r.clone(),
            Some(r) => {
                if !newest.contains(&r.version_id) {
                    return Err(rule(
                        "a newer did_webvh log that does not contain the recorded head",
                    ));
                }
                newest.head()
            }
            None => newest.head(),
        };
        expected.insert(head);
        check_consistency(leaves, reference, newest)?;
    }
    if *record != expected {
        return Err(rule("did_webvh_heads does not hold the expected heads"));
    }
    for (scid, leaves) in by_scid {
        let recorded = record
            .get(scid)
            .expect("the expected record has every SCID in the tree");
        check_authorized(leaves, recorded)?;
    }
    Ok(())
}

/// The rules for an epoch joined, observed or created, against the
/// record it carries (§Rules, the paragraph on members joining by
/// Welcome).
fn check_join(
    by_scid: &BTreeMap<Bytes, Vec<WebvhLeaf>>,
    record: &DidWebvhHeads,
) -> emls::Result<()> {
    for (scid, leaves) in by_scid {
        let recorded = record
            .get(scid)
            .ok_or(rule("did_webvh_heads lacks an SCID in the tree"))?;
        let recorded_version = recorded.version_number();
        if leaves
            .iter()
            .any(|l| l.log.head_version_number() > recorded_version)
        {
            return Err(rule("a did_webvh log newer than the recorded head"));
        }
        check_consistency(leaves, Some(recorded), newest(leaves))?;
        check_authorized(leaves, recorded)?;
        for leaf in leaves {
            if leaf.log.head_version_id().as_bytes() == recorded.version_id
                && leaf.log.head() != *recorded
            {
                return Err(rule(
                    "did_webvh_heads keys differ from the head's DID document",
                ));
            }
        }
    }
    Ok(())
}

impl ExtensionHandler for Rules {
    fn validate_leaf(
        &self,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if let Credential::Other {
            credential_type,
            body,
        } = &leaf.credential
            && is_multi(*credential_type)
            && Reader::new(body)
                .vector()
                .and_then(|bindings| self.binds_did_webvh(bindings))
                .map_err(|_| "a malformed multi-credential")?
        {
            return Err("a did_webvh credential bound in a multi-credential".into());
        }
        self.check_capabilities(leaf)?;
        self.verify_leaf(leaf, check.now).map(|_| ())
    }

    fn validate_change(&self, _old: &Extensions, new: &Extensions) -> emls::Result<()> {
        self.check_external_senders(new)
    }

    /// §Successor Credentials: a `did_webvh` credential succeeds an
    /// earlier one with the same SCID whose log is a prefix of its own.
    /// A `did_webvh` credential may not be replaced by one of another
    /// type, which would drop the identity the log binds; what may
    /// replace another type's credential is that type's policy.
    fn validate_successor(
        &self,
        old: &LeafNode,
        new: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let Some(old) = self.verify_leaf(old, check.now)? else {
            return Ok(());
        };
        let new = self
            .verify_leaf(new, check.now)?
            .ok_or("a did_webvh credential replaced by another type")?;
        if new.scid != old.scid {
            return Err("a did_webvh credential replaced by one with another SCID".into());
        }
        if !old.is_prefix_of(&new) {
            return Err(
                "a did_webvh credential replaced by one whose log does not extend it".into(),
            );
        }
        Ok(())
    }

    fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> emls::Result<()> {
        self.check_epoch(epoch)
    }
}

/// Registers the credential and its rules with `registry`, with
/// `verifier` checking logs.
///
/// The component's logic is registered through
/// [`emls_extensions::register`], which this function calls with
/// `components`, every other component the application uses, and the
/// heads component; do not call `emls_extensions::register` again. The
/// rules are registered as the handler of credential type
/// `code_points.credential_type`.
///
/// # Panics
///
/// Panics if `emls_extensions::register` was already called for
/// `registry`.
pub fn register(
    registry: &mut Registry,
    code_points: CodePoints,
    verifier: Arc<dyn LogVerifier>,
    components: impl IntoIterator<Item = (ComponentId, Arc<dyn Component>)>,
) {
    let heads: Arc<dyn Component> = Arc::new(HeadsComponent);
    emls_extensions::register(
        registry,
        components
            .into_iter()
            .chain([(code_points.heads_component, heads)]),
    );
    registry.register_credential(code_points.credential_type, |r| r.opaque().map(|_| ()));
    registry.register_credential_handler(
        code_points.credential_type,
        Arc::new(Rules {
            code_points,
            verifier,
        }),
    );
}
