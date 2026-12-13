//! The polyfill's operations: one method of [`Polyfill`] per operation of
//! Firefox's `MLS` and `MLSGroupView`, on bytes.
//!
//! Every method runs as a transaction on the [`Store`] mirror: on error
//! the mirror is rolled back, on success its writes are queued for
//! [`Polyfill::take_writes`]. Each group operation loads the group from
//! the mirror, as Firefox loads it from its database on each call.

use crate::{
    Error,
    random::WebRandom,
    store::{HeldKeyPackage, Identity, Secret, Store},
};
use emls::{
    Env,
    group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, Received as CoreReceived},
    key_package::{KeyPackageParams, create_key_package},
    messages::{
        Bytes, Capabilities, CipherSuite, Credential, Extensions, KeyPackage, Lifetime, MlsMessage,
        MlsMessageBody, Proposal, ProtocolVersion, WireFormat,
    },
    padding::Padding,
    registry::Registry,
    state::Policy,
    step::{KeySigner, drive},
    tree::LeafIndex,
};
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, RandomSource, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use std::sync::LazyLock;
use wasm_bindgen::prelude::*;

/// Firefox's only cipher suite,
/// `MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519`
/// (`mls-platform-api`'s `GroupConfig::default`).
const CIPHER_SUITE: CipherSuite = CipherSuite(0x0001);

/// The epoch Firefox reports for a group the client has left or deleted.
const CLOSED_EPOCH: [u8; 8] = [0xFF; 8];

/// How long before `now` a new leaf's lifetime starts, so that a peer
/// whose clock is behind ours accepts it.
const LIFETIME_SKEW: u64 = 60 * 60;

/// How long a new leaf is valid: mls-rs's default of one year, which
/// Firefox keeps.
const LIFETIME: u64 = 365 * 24 * 60 * 60;

/// The crypto backend.
static CRYPTO: RustCryptoProvider = RustCryptoProvider;

/// The registry: RFC 9420 alone, as Firefox's mls-rs configuration.
static REGISTRY: LazyLock<Registry> = LazyLock::new(Registry::new);

/// Returns the environment of an operation at `now`.
fn env(now: u64) -> Env<'static> {
    Env {
        crypto: &CRYPTO,
        registry: &REGISTRY,
        now,
    }
}

/// Returns the backend's operations for `suite`.
fn suite(suite: CipherSuite) -> Result<&'static dyn SuiteOps, Error> {
    CRYPTO
        .suite(suite)
        .ok_or(Error::Protocol(emls::Error::UnsupportedCipherSuite(suite)))
}

/// Encodes an epoch as Firefox returns it: eight bytes, little-endian.
fn epoch_bytes(epoch: u64) -> Vec<u8> {
    epoch.to_le_bytes().to_vec()
}

/// Decodes an `MLSMessage`.
fn decode_message(bytes: &[u8]) -> Result<MlsMessage, Error> {
    Ok(REGISTRY.decode::<MlsMessage>(bytes)?)
}

/// Encodes `body` as an MLS 1.0 `MLSMessage`.
fn encode_message(body: MlsMessageBody) -> Result<Vec<u8>, Error> {
    Ok(MlsMessage {
        version: ProtocolVersion::MLS10,
        body,
    }
    .to_bytes()?)
}

/// Returns the group ID and epoch a message names: a PublicMessage's,
/// PrivateMessage's or GroupInfo's, the messages mls-rs's
/// `MlsMessage::group_id` reads one from.
fn group_and_epoch(message: &MlsMessage) -> Result<(&[u8], u64), Error> {
    match &message.body {
        MlsMessageBody::PublicMessage(m) => Ok((&m.content.group_id, m.content.epoch)),
        MlsMessageBody::PrivateMessage(m) => Ok((&m.group_id, m.epoch)),
        MlsMessageBody::GroupInfo(gi) => Ok((&gi.group_context.group_id, gi.group_context.epoch)),
        _ => Err(Error::InvalidArgument(
            "the message names no group: not a PublicMessage, PrivateMessage or GroupInfo",
        )),
    }
}

/// A commit for the page to send, as Firefox's `MLSCommitOutput` holds
/// it (the wrapper adds `type` and `groupId`). Firefox's `groupInfo`,
/// `ratchetTree` and `clientId` are never set by the operations it
/// exposes, and are left out.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitOutput {
    /// The commit, an `MLSMessage` (PublicMessage).
    pub commit: Vec<u8>,
    /// The Welcome for the members it adds, an `MLSMessage`.
    pub welcome: Option<Vec<u8>>,
}

pub use kind::ReceivedKind;

/// The home of [`ReceivedKind`], where the items wasm-bindgen generates
/// for it, which cannot carry docs, are allowed to go undocumented.
#[allow(
    missing_docs,
    reason = "wasm-bindgen adds an undocumented catch-all variant and conversion to a string enum"
)]
mod kind {
    use wasm_bindgen::prelude::*;

    /// The `MLSObjectType` of a [`Received`](super::Received), which
    /// reaches JavaScript as the type's string.
    #[wasm_bindgen]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ReceivedKind {
        /// Application data was decrypted.
        ApplicationMessagePlaintext = "application-message-plaintext",
        /// A commit was applied.
        CommitProcessed = "commit-processed",
        /// A received proposal was committed by this client.
        CommitOutput = "commit-output",
    }
}

/// What [`Polyfill::receive`] and [`Polyfill::apply_pending_commit`]
/// produced, as Firefox's `MLSReceived` holds it (the wrapper adds
/// `groupId`).
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The `MLSObjectType` of the result.
    pub kind: ReceivedKind,
    /// For `commit-processed`, the new epoch; `ff…ff` if the commit
    /// removed the client, whose group state is then deleted.
    pub epoch: Option<Vec<u8>>,
    /// For `application-message-plaintext`, the application data.
    pub content: Option<Vec<u8>>,
    /// For `commit-output`, the commit this client made of a received
    /// proposal.
    pub commit: Option<CommitOutput>,
}

/// One member of a group, as Firefox's `MLSGroupMember` holds it.
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// The member's client identifier: the hash of its signature key.
    #[wasm_bindgen(js_name = clientId)]
    pub client_id: Vec<u8>,
    /// Its encoded `Credential`.
    pub credential: Vec<u8>,
}

/// A group's epoch and members, as Firefox's `MLSGroupDetails` holds them
/// (the wrapper adds `type` and `groupId`).
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Details {
    /// The epoch, eight bytes little-endian.
    pub epoch: Vec<u8>,
    /// The members, in leaf order.
    pub members: Vec<Member>,
}

/// An exported secret, as Firefox's `MLSExporterOutput` holds it (the
/// wrapper adds `type`, `groupId`, `label` and `context`).
#[wasm_bindgen(getter_with_clone)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Exported {
    /// The epoch it was exported in, eight bytes little-endian.
    pub epoch: Vec<u8>,
    /// The secret.
    pub secret: Vec<u8>,
}

/// One record write for the page's backend: `value` stored under `key`,
/// or the key deleted when `value` is absent. The value, often a secret,
/// is wiped when the write is dropped (`free()` from JavaScript).
#[wasm_bindgen]
#[derive(Clone, PartialEq, Eq)]
pub struct Write {
    /// The record's key.
    pub(crate) key: Vec<u8>,
    /// Its new value; absent to delete it.
    pub(crate) value: Option<Secret>,
}

impl core::fmt::Debug for Write {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Write")
            .field("key", &self.key)
            .field("deletes", &self.value.is_none())
            .finish_non_exhaustive()
    }
}

#[wasm_bindgen]
impl Write {
    /// The record's key.
    #[wasm_bindgen(getter)]
    pub fn key(&self) -> Vec<u8> {
        self.key.clone()
    }

    /// Its new value, copied straight out of wasm memory, so that no
    /// unwiped copy is left behind; absent to delete the key.
    #[wasm_bindgen(getter)]
    pub fn value(&self) -> Option<js_sys::Uint8Array> {
        self.value
            .as_deref()
            .map(|v| js_sys::Uint8Array::from(v.as_slice()))
    }
}

/// The origin's MLS state and the operations of Firefox's WebMLS API.
///
/// The wrapper makes one per page and runs one operation at a time on
/// it: restore the backend's records, then after each operation take its
/// writes and store them before handing the result to the page.
///
/// # Errors
///
/// Every group operation (a method taking `group` and `client`) loads the
/// group first, and so may return [`Error::UnknownClient`] if the client
/// has no identity, [`Error::UnknownGroup`] if it holds no state for the
/// group, [`Error::InvalidArgument`] for an identifier longer than 65 535
/// bytes, and [`Error::Decode`] for a damaged stored record. Each
/// method's own `# Errors` section lists only the errors besides these.
#[wasm_bindgen]
pub struct Polyfill {
    /// The origin's records.
    store: Store,
    /// Where randomness comes from.
    rng: Box<dyn RandomSource>,
    /// Returns the current time in seconds since the Unix epoch.
    clock: fn() -> u64,
}

impl core::fmt::Debug for Polyfill {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Polyfill").finish_non_exhaustive()
    }
}

/// Returns the time from `Date.now()`, in seconds.
fn web_clock() -> u64 {
    // ponytail: `as` saturates; a clock before 1970 or past 2^64 s
    // reads as 0 or u64::MAX, which every lifetime check then refuses.
    (js_sys::Date::now() / 1000.0) as u64
}

impl Polyfill {
    /// Returns an empty polyfill drawing randomness from `rng` and time
    /// from `clock`; the tests use it with their own sources.
    pub(crate) fn with(rng: Box<dyn RandomSource>, clock: fn() -> u64) -> Self {
        Self {
            store: Store::default(),
            rng,
            clock,
        }
    }

    /// Runs `op` as a transaction on the mirror: rolls its writes back if
    /// it fails, queues them for the backend if it succeeds.
    fn run<T>(&mut self, op: impl FnOnce(&mut Self) -> Result<T, Error>) -> Result<T, Error> {
        match op(self) {
            Ok(out) => {
                self.store.commit();
                Ok(out)
            }
            Err(e) => {
                self.store.rollback();
                Err(e)
            }
        }
    }

    /// Returns the identity of `client`.
    fn identity(&self, client: &[u8]) -> Result<Identity, Error> {
        self.store.identity(client)?.ok_or(Error::UnknownClient)
    }

    /// Loads `group` as `client` holds it, with the client's identity.
    ///
    /// ponytail: decodes the whole group state on every operation, as
    /// Firefox reads it from its database on every call; the ceiling is
    /// O(group state) per message. Upgrade: cache decoded groups by
    /// (client, group), dropping an entry when its operation fails.
    fn load(&self, group: &[u8], client: &[u8]) -> Result<(Group, Identity), Error> {
        let identity = self.identity(client)?;
        let parts = self.store.group_parts(client, group)?;
        if parts.is_empty() {
            return Err(Error::UnknownGroup);
        }
        let loaded = Group::from_parts(parts.iter().map(|(k, v)| (k, *v)), &REGISTRY)?;
        Ok((loaded, identity))
    }

    /// Checks that `client` has an identity and holds state for `group`,
    /// with the errors of [`Self::load`] but without decoding the group,
    /// for the operations that work on its records alone.
    fn check_held(&self, group: &[u8], client: &[u8]) -> Result<(), Error> {
        self.identity(client)?;
        if self.store.group_parts(client, group)?.is_empty() {
            return Err(Error::UnknownGroup);
        }
        Ok(())
    }

    /// Returns the leaf of the member of `group` whose client identifier
    /// is `client`.
    fn find_member(group: &Group, client: &[u8]) -> Result<LeafIndex, Error> {
        let ops = suite(group.state().context().cipher_suite)?;
        group
            .state()
            .tree()
            .leaves()
            .find(|(_, leaf)| ops.hash(&leaf.signature_key) == client)
            .map(|(index, _)| index)
            .ok_or(Error::UnknownMember)
    }

    /// Commits `proposals` and the cached ones in `group`, stages the
    /// commit and keeps it as the client's pending commit.
    fn commit_in(
        &mut self,
        mut group: Group,
        identity: &Identity,
        client: &[u8],
        proposals: Vec<Proposal>,
    ) -> Result<CommitOutput, Error> {
        let env = env((self.clock)());
        let ops = suite(group.state().context().cipher_suite)?;
        let signer = KeySigner {
            ops,
            key: &identity.private_key,
        };
        let options = CommitOptions {
            proposals,
            ..CommitOptions::default()
        };
        let step = group.commit(&env, &mut *self.rng, options, &NoPsks)?;
        let out = drive(step, &env, &mut *self.rng, &signer)?;
        let changes = group.stage(&out.staged)?;
        let group_id = group.state().context().group_id.clone();
        self.store.write_group(client, &group_id, &changes)?;
        let commit = out.message.to_bytes()?;
        self.store
            .put_pending_commit(client, &group_id, commit.clone())?;
        Ok(CommitOutput {
            commit,
            welcome: out.welcome.as_ref().map(Encode::to_bytes).transpose()?,
        })
    }

    /// Frames, signs and sends `content` in `group` as `client`: a
    /// proposal as a PublicMessage, application data as a PrivateMessage.
    fn send_in(
        &mut self,
        group_id: &[u8],
        client: &[u8],
        content: Content,
    ) -> Result<Vec<u8>, Error> {
        let (mut group, identity) = self.load(group_id, client)?;
        let env = env((self.clock)());
        let unsigned = match content {
            Content::Proposal(p) => {
                group.frame_proposal(&env, p, WireFormat::PUBLIC_MESSAGE, Vec::new())?
            }
            Content::Remove(removed) => {
                let leaf = Self::find_member(&group, &removed)?;
                let remove = Proposal::Remove(leaf);
                group.frame_proposal(&env, remove, WireFormat::PUBLIC_MESSAGE, Vec::new())?
            }
            Content::Application(data) => group.frame_application(&env, data, Vec::new())?,
        };
        let ops = suite(group.state().context().cipher_suite)?;
        let signature = ops.sign(&identity.private_key, &unsigned.request().content)?;
        let sent = group.send(&env, &mut *self.rng, unsigned, signature, Padding::NONE)?;
        self.store.write_group(client, group_id, &sent.changes)?;
        Ok(sent.message.to_bytes()?)
    }
}

/// What [`Polyfill::send_in`] sends.
enum Content {
    /// A proposal.
    Proposal(Proposal),
    /// A proposal to remove the member with this client identifier, found
    /// in the group `send_in` loads, so that it is decoded once.
    Remove(Bytes),
    /// Application data.
    Application(Bytes),
}

#[wasm_bindgen]
impl Polyfill {
    /// Returns an empty polyfill drawing randomness from
    /// `crypto.getRandomValues` and time from `Date.now()`.
    #[wasm_bindgen(constructor)]
    #[expect(
        clippy::new_without_default,
        reason = "a JavaScript constructor; Default would hide that it needs the Web Crypto API"
    )]
    pub fn new() -> Self {
        Self::with(Box::new(WebRandom), web_clock)
    }

    /// Puts a record the backend stored back into the mirror, before the
    /// first operation.
    pub fn restore(&mut self, key: Vec<u8>, value: Vec<u8>) {
        self.store.restore(key, value);
    }

    /// Returns the writes of the operations that succeeded since the last
    /// call, in order, for the backend to apply as one transaction.
    #[wasm_bindgen(js_name = takeWrites)]
    pub fn take_writes(&mut self) -> Vec<Write> {
        self.store.take_writes()
    }

    /// `MLS.deleteState()`: deletes every identity, KeyPackage and group.
    #[wasm_bindgen(js_name = deleteState)]
    pub fn delete_state(&mut self) {
        // Clearing cannot fail; `run` only queues its writes.
        let _ = self.run(|s| {
            s.store.clear();
            Ok(())
        });
    }

    /// `MLS.generateIdentity()`: makes and stores a signature key pair,
    /// and returns its client identifier, the hash of the public key.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Crypto`] if the key cannot be generated.
    #[wasm_bindgen(js_name = generateIdentity)]
    pub fn generate_identity(&mut self) -> Result<Vec<u8>, Error> {
        self.run(|s| {
            let ops = suite(CIPHER_SUITE)?;
            let (private_key, public_key) = ops.signature_key_pair(&mut *s.rng)?;
            let client = ops.hash(&public_key);
            let identity = Identity {
                cipher_suite: CIPHER_SUITE.0,
                private_key,
                public_key,
            };
            s.store.put_identity(&client, &identity)?;
            Ok(client)
        })
    }

    /// `MLS.generateCredential(content)`: returns the basic credential
    /// whose identity is `content`, encoded.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for empty content.
    #[wasm_bindgen(js_name = generateCredential)]
    pub fn generate_credential(content: Vec<u8>) -> Result<Vec<u8>, Error> {
        if content.is_empty() {
            return Err(Error::InvalidArgument("the credential content is empty"));
        }
        Ok(Credential::Basic { identity: content }.to_bytes()?)
    }

    /// `MLS.generateKeyPackage(clientId, credential)`: makes a KeyPackage
    /// for `client` with `credential` (an encoded `Credential`), stores
    /// its private keys, and returns it as an `MLSMessage`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownClient`], and [`Error::Decode`] for a
    /// malformed credential.
    #[wasm_bindgen(js_name = generateKeyPackage)]
    pub fn generate_key_package(
        &mut self,
        client: Vec<u8>,
        credential: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        self.run(|s| {
            let identity = s.identity(&client)?;
            let now = (s.clock)();
            let env = env(now);
            let ops = suite(CipherSuite(identity.cipher_suite))?;
            let params = KeyPackageParams {
                cipher_suite: CipherSuite(identity.cipher_suite),
                credential: REGISTRY.decode::<Credential>(&credential)?,
                signature_key: identity.public_key.clone(),
                capabilities: Capabilities::default(),
                lifetime: lifetime(now),
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            };
            let signer = KeySigner {
                ops,
                key: &identity.private_key,
            };
            let step = create_key_package(&env, &mut *s.rng, params)?;
            let new = drive(step, &env, &mut *s.rng, &signer)?;
            let held = HeldKeyPackage {
                key_package: new.key_package,
                private: new.private,
            };
            s.store.put_key_package(&client, &new.reference.0, &held)?;
            encode_message(MlsMessageBody::KeyPackage(held.key_package))
        })
    }

    /// `MLS.groupCreate(clientId, credential)`: creates a one-member
    /// group with a random ID and returns the ID.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownClient`], and [`Error::Decode`] for a
    /// malformed credential.
    #[wasm_bindgen(js_name = groupCreate)]
    pub fn group_create(&mut self, client: Vec<u8>, credential: Vec<u8>) -> Result<Vec<u8>, Error> {
        self.run(|s| {
            let identity = s.identity(&client)?;
            let now = (s.clock)();
            let env = env(now);
            let suite_id = CipherSuite(identity.cipher_suite);
            let ops = suite(suite_id)?;
            let mut group_id = vec![0; ops.hash_len()];
            s.rng
                .fill(&mut group_id)
                .map_err(emls_crypto::CryptoError::from)?;
            let params = CreateParams {
                group_id: group_id.clone(),
                cipher_suite: suite_id,
                credential: REGISTRY.decode::<Credential>(&credential)?,
                signature_key: identity.public_key.clone(),
                capabilities: Capabilities::default(),
                lifetime: lifetime(now),
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
                policy: Policy::default(),
            };
            let signer = KeySigner {
                ops,
                key: &identity.private_key,
            };
            let step = Group::create(&env, &mut *s.rng, params)?;
            let created = drive(step, &env, &mut *s.rng, &signer)?;
            s.store.write_group(&client, &group_id, &created.changes)?;
            Ok(group_id)
        })
    }

    /// Whether `client` holds state for `group`: `MLS.groupGet` resolves
    /// to a view of it if so.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for an identifier longer than
    /// 65 535 bytes, and [`Error::Decode`] for a damaged stored record.
    #[wasm_bindgen(js_name = groupExists)]
    pub fn group_exists(&self, group: Vec<u8>, client: Vec<u8>) -> Result<bool, Error> {
        Ok(!self.store.group_parts(&client, &group)?.is_empty())
    }

    /// `MLS.groupJoin(clientId, welcome)`: joins the group of `welcome`
    /// (an `MLSMessage`) with the KeyPackage of `client` it is for,
    /// deletes that KeyPackage, and returns the group ID.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] if `welcome` is not a Welcome,
    /// [`Error::NoKeyPackage`], [`Error::GroupExists`], and
    /// [`Error::Protocol`] for a Welcome that fails a check.
    #[wasm_bindgen(js_name = groupJoin)]
    pub fn group_join(&mut self, client: Vec<u8>, welcome: Vec<u8>) -> Result<Vec<u8>, Error> {
        self.run(|s| {
            s.identity(&client)?;
            let MlsMessageBody::Welcome(welcome) = decode_message(&welcome)?.body else {
                return Err(Error::InvalidArgument("the message is not a Welcome"));
            };
            let mut held = None;
            for secrets in &welcome.secrets {
                if let Some(kp) = s
                    .store
                    .key_package(&REGISTRY, &client, &secrets.new_member.0)?
                {
                    held = Some(kp);
                    break;
                }
            }
            let held = held.ok_or(Error::NoKeyPackage)?;
            let input = JoinInput {
                key_package: &held.key_package,
                private: &held.private,
                ratchet_tree: None,
                policy: Policy::default(),
            };
            let joined = Group::join(&env((s.clock)()), &welcome, input, &NoPsks)?;
            let group_id = joined.group.state().context().group_id.clone();
            if !s.store.group_parts(&client, &group_id)?.is_empty() {
                return Err(Error::GroupExists);
            }
            s.store.write_group(&client, &group_id, &joined.changes)?;
            if let Some(consumed) = &joined.consumed {
                s.store.delete_key_package(&client, &consumed.0)?;
            }
            Ok(group_id)
        })
    }

    /// `MLSGroupView.deleteState()`: deletes the state `client` holds for
    /// `group`; nothing to delete is no error.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for an identifier longer than
    /// 65 535 bytes.
    #[wasm_bindgen(js_name = deleteGroup)]
    pub fn delete_group(&mut self, group: Vec<u8>, client: Vec<u8>) -> Result<(), Error> {
        self.run(|s| s.store.delete_group(&client, &group))
    }

    /// `MLSGroupView.add(keyPackage)`: commits an Add of `key_package`
    /// (an `MLSMessage`), with any cached proposals.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] if `key_package` is not a
    /// KeyPackage, and [`Error::Protocol`] if emls refuses the commit.
    pub fn add(
        &mut self,
        group: Vec<u8>,
        client: Vec<u8>,
        key_package: Vec<u8>,
    ) -> Result<CommitOutput, Error> {
        self.run(|s| {
            let kp = decode_key_package(&key_package)?;
            let (loaded, identity) = s.load(&group, &client)?;
            s.commit_in(
                loaded,
                &identity,
                &client,
                vec![Proposal::Add(Box::new(kp))],
            )
        })
    }

    /// `MLSGroupView.proposeAdd(keyPackage)`: proposes adding
    /// `key_package` (an `MLSMessage`) and returns the proposal, a
    /// PublicMessage.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] if `key_package` is not a
    /// KeyPackage, and [`Error::Protocol`] if emls refuses the proposal.
    #[wasm_bindgen(js_name = proposeAdd)]
    pub fn propose_add(
        &mut self,
        group: Vec<u8>,
        client: Vec<u8>,
        key_package: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        self.run(|s| {
            let kp = decode_key_package(&key_package)?;
            s.send_in(
                &group,
                &client,
                Content::Proposal(Proposal::Add(Box::new(kp))),
            )
        })
    }

    /// `MLSGroupView.remove(clientId)`: commits removing the member whose
    /// client identifier is `removed`, with any cached proposals.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownMember`], and [`Error::Protocol`] if emls
    /// refuses the commit, as for the client's own leaf.
    pub fn remove(
        &mut self,
        group: Vec<u8>,
        client: Vec<u8>,
        removed: Vec<u8>,
    ) -> Result<CommitOutput, Error> {
        self.run(|s| {
            let (loaded, identity) = s.load(&group, &client)?;
            let leaf = Self::find_member(&loaded, &removed)?;
            s.commit_in(loaded, &identity, &client, vec![Proposal::Remove(leaf)])
        })
    }

    /// `MLSGroupView.proposeRemove(clientId)`: proposes removing the
    /// member whose client identifier is `removed`, and returns the
    /// proposal, a PublicMessage.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnknownMember`], and [`Error::Protocol`] if emls
    /// refuses the proposal.
    #[wasm_bindgen(js_name = proposeRemove)]
    pub fn propose_remove(
        &mut self,
        group: Vec<u8>,
        client: Vec<u8>,
        removed: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        self.run(|s| s.send_in(&group, &client, Content::Remove(removed)))
    }

    /// `MLSGroupView.close()`: commits removing every other member. As in
    /// Firefox, the client's own state stays until it deletes it.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if emls refuses the commit.
    pub fn close(&mut self, group: Vec<u8>, client: Vec<u8>) -> Result<CommitOutput, Error> {
        self.run(|s| {
            let (loaded, identity) = s.load(&group, &client)?;
            let own = loaded.own_leaf();
            let removes = loaded
                .state()
                .tree()
                .leaves()
                .filter(|(index, _)| *index != own)
                .map(|(index, _)| Proposal::Remove(index))
                .collect();
            s.commit_in(loaded, &identity, &client, removes)
        })
    }

    /// `MLSGroupView.details()`: returns the group's epoch and members.
    ///
    /// # Errors
    ///
    /// Only the errors common to group operations (see [`Polyfill`]).
    pub fn details(&self, group: Vec<u8>, client: Vec<u8>) -> Result<Details, Error> {
        let (loaded, _) = self.load(&group, &client)?;
        let state = loaded.state();
        let ops = suite(state.context().cipher_suite)?;
        let members = state
            .tree()
            .leaves()
            .map(|(_, leaf)| {
                Ok(Member {
                    client_id: ops.hash(&leaf.signature_key),
                    credential: leaf.credential.to_bytes()?,
                })
            })
            .collect::<Result<_, Error>>()?;
        Ok(Details {
            epoch: epoch_bytes(state.epoch()),
            members,
        })
    }

    /// `MLSGroupView.send(message)`: encrypts application data and
    /// returns the PrivateMessage.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Protocol`] if emls refuses, as while proposals
    /// wait for a commit.
    pub fn send(
        &mut self,
        group: Vec<u8>,
        client: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<Vec<u8>, Error> {
        self.run(|s| s.send_in(&group, &client, Content::Application(message)))
    }

    /// `MLSGroupView.receive(message)`: processes a PublicMessage or
    /// PrivateMessage of `group`.
    ///
    /// Application data is returned. A commit, the client's own echoed
    /// back included, moves the group to its epoch, which is returned;
    /// one that removes the client deletes its state and returns epoch
    /// `ff…ff`. A proposal is cached and, as Firefox does, committed at
    /// once with every cached proposal: the commit is returned, pending.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for a message of another group
    /// or of another kind, and [`Error::Protocol`] if emls refuses it.
    pub fn receive(
        &mut self,
        group: Vec<u8>,
        client: Vec<u8>,
        message: Vec<u8>,
    ) -> Result<Received, Error> {
        self.run(|s| s.receive_in(&group, &client, &message))
    }

    /// `MLSGroupView.hasPendingProposals()`: whether proposals wait for a
    /// commit.
    ///
    /// # Errors
    ///
    /// Only the errors common to group operations (see [`Polyfill`]).
    #[wasm_bindgen(js_name = hasPendingProposals)]
    pub fn has_pending_proposals(&self, group: Vec<u8>, client: Vec<u8>) -> Result<bool, Error> {
        let (loaded, _) = self.load(&group, &client)?;
        Ok(loaded.state().proposals().len() != 0)
    }

    /// `MLSGroupView.clearPendingProposals()`: forgets the cached
    /// proposals, and returns `true` as Firefox does.
    ///
    /// # Errors
    ///
    /// Only the errors common to group operations (see [`Polyfill`]).
    #[wasm_bindgen(js_name = clearPendingProposals)]
    pub fn clear_pending_proposals(
        &mut self,
        group: Vec<u8>,
        client: Vec<u8>,
    ) -> Result<bool, Error> {
        self.run(|s| {
            s.check_held(&group, &client)?;
            // ponytail: emls has no operation that empties the proposal
            // cache, but each cached proposal is a part of its own, and
            // the group rebuilt without them has an empty cache. Upgrade
            // to a core operation if one appears.
            s.store.delete_proposals(&client, &group)?;
            Ok(true)
        })
    }

    /// `MLSGroupView.hasPendingCommit()`: whether the client made a
    /// commit in the current epoch that it has not yet received back or
    /// applied.
    ///
    /// # Errors
    ///
    /// Only the errors common to group operations (see [`Polyfill`]).
    #[wasm_bindgen(js_name = hasPendingCommit)]
    pub fn has_pending_commit(&self, group: Vec<u8>, client: Vec<u8>) -> Result<bool, Error> {
        self.check_held(&group, &client)?;
        Ok(self.store.pending_commit(&client, &group)?.is_some())
    }

    /// `MLSGroupView.clearPendingCommit()`: forgets the pending commit,
    /// and returns `true` as Firefox does.
    ///
    /// Unlike mls-rs, emls keeps a staged commit's secrets until the
    /// epoch ends, so the commit is still followed if the delivery
    /// service echoes it after all; `applyPendingCommit` no longer
    /// applies it.
    ///
    /// # Errors
    ///
    /// Only the errors common to group operations (see [`Polyfill`]).
    #[wasm_bindgen(js_name = clearPendingCommit)]
    pub fn clear_pending_commit(&mut self, group: Vec<u8>, client: Vec<u8>) -> Result<bool, Error> {
        self.run(|s| {
            s.check_held(&group, &client)?;
            s.store.delete_pending_commit(&client, &group)?;
            Ok(true)
        })
    }

    /// `MLSGroupView.applyPendingCommit()`: moves the group into the epoch
    /// of the client's pending commit, as receiving it back would, and
    /// returns the new epoch.
    ///
    /// # Errors
    ///
    /// Returns [`Error::NoPendingCommit`], and [`Error::Protocol`] if emls
    /// refuses the commit.
    #[wasm_bindgen(js_name = applyPendingCommit)]
    pub fn apply_pending_commit(
        &mut self,
        group: Vec<u8>,
        client: Vec<u8>,
    ) -> Result<Received, Error> {
        self.run(|s| {
            let commit = s
                .store
                .pending_commit(&client, &group)?
                .ok_or(Error::NoPendingCommit)?
                .to_vec();
            s.receive_in(&group, &client, &commit)
        })
    }

    /// `MLSGroupView.exportSecret(label, context, length)`: returns the
    /// MLS exporter's secret (RFC 9420 §8.5) of the current epoch.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidArgument`] for a zero length, as Firefox
    /// does, and [`Error::Protocol`] for one the suite's KDF cannot
    /// produce.
    #[wasm_bindgen(js_name = exportSecret)]
    pub fn export_secret(
        &self,
        group: Vec<u8>,
        client: Vec<u8>,
        label: Vec<u8>,
        context: Vec<u8>,
        length: u64,
    ) -> Result<Exported, Error> {
        if length == 0 {
            return Err(Error::InvalidArgument("the length is zero"));
        }
        let length = usize::try_from(length)
            .map_err(|_| Error::InvalidArgument("the length exceeds the address space"))?;
        let (loaded, _) = self.load(&group, &client)?;
        let secret = loaded.export(&env((self.clock)()), &label, &context, length)?;
        Ok(Exported {
            epoch: epoch_bytes(loaded.state().epoch()),
            secret: secret.as_bytes().to_vec(),
        })
    }

    /// `MLS.getGroupIdFromMessage(message)`: returns the group ID of a
    /// PublicMessage, PrivateMessage or GroupInfo.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Decode`] for a malformed message, and
    /// [`Error::InvalidArgument`] for one that names no group.
    #[wasm_bindgen(js_name = groupIdFromMessage)]
    pub fn group_id_from_message(message: Vec<u8>) -> Result<Vec<u8>, Error> {
        let message = decode_message(&message)?;
        Ok(group_and_epoch(&message)?.0.to_vec())
    }

    /// `MLS.getGroupEpochFromMessage(message)`: returns the epoch of a
    /// PublicMessage, PrivateMessage or GroupInfo, eight bytes
    /// little-endian.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Decode`] for a malformed message, and
    /// [`Error::InvalidArgument`] for one that names no group.
    #[wasm_bindgen(js_name = groupEpochFromMessage)]
    pub fn group_epoch_from_message(message: Vec<u8>) -> Result<Vec<u8>, Error> {
        let message = decode_message(&message)?;
        Ok(epoch_bytes(group_and_epoch(&message)?.1))
    }
}

impl Polyfill {
    /// [`Self::receive`], inside its transaction.
    fn receive_in(
        &mut self,
        group: &[u8],
        client: &[u8],
        message: &[u8],
    ) -> Result<Received, Error> {
        let message = decode_message(message)?;
        if !matches!(
            message.body,
            MlsMessageBody::PublicMessage(_) | MlsMessageBody::PrivateMessage(_)
        ) {
            return Err(Error::InvalidArgument(
                "the message is not a PublicMessage or PrivateMessage",
            ));
        }
        if group_and_epoch(&message)?.0 != group {
            return Err(Error::InvalidArgument("the message is for another group"));
        }
        let (mut loaded, identity) = self.load(group, client)?;
        let (received, changes) = loaded.process(&env((self.clock)()), &message, &NoPsks)?;
        let of = |kind| Received {
            kind,
            epoch: None,
            content: None,
            commit: None,
        };
        match received {
            CoreReceived::Application { data, .. } => {
                self.store.write_group(client, group, &changes)?;
                Ok(Received {
                    content: Some(data),
                    ..of(ReceivedKind::ApplicationMessagePlaintext)
                })
            }
            CoreReceived::Proposal { .. } => {
                self.store.write_group(client, group, &changes)?;
                let commit = self.commit_in(loaded, &identity, client, Vec::new())?;
                Ok(Received {
                    commit: Some(commit),
                    ..of(ReceivedKind::CommitOutput)
                })
            }
            CoreReceived::Commit { epoch, .. } => {
                self.store.write_group(client, group, &changes)?;
                self.store.delete_pending_commit(client, group)?;
                Ok(Received {
                    epoch: Some(epoch_bytes(epoch)),
                    ..of(ReceivedKind::CommitProcessed)
                })
            }
            CoreReceived::Removed { .. } => {
                self.store.delete_group(client, group)?;
                Ok(Received {
                    epoch: Some(CLOSED_EPOCH.to_vec()),
                    ..of(ReceivedKind::CommitProcessed)
                })
            }
            _ => Err(Error::InvalidArgument(
                "the message produced nothing this API reports",
            )),
        }
    }
}

/// Decodes an `MLSMessage` that must carry a KeyPackage.
fn decode_key_package(bytes: &[u8]) -> Result<KeyPackage, Error> {
    match decode_message(bytes)?.body {
        MlsMessageBody::KeyPackage(kp) => Ok(kp),
        _ => Err(Error::InvalidArgument("the message is not a KeyPackage")),
    }
}

/// Returns the lifetime of a leaf made at `now`.
const fn lifetime(now: u64) -> Lifetime {
    Lifetime {
        not_before: now.saturating_sub(LIFETIME_SKEW),
        not_after: now.saturating_add(LIFETIME),
    }
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
