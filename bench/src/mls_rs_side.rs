//! mls-rs 0.58 with a RustCrypto or an AWS-LC crypto provider, writing
//! every operation's state to a counting in-memory store.
//!
//! mls-rs keeps a group's changes in memory until the caller calls
//! [`Group::write_to_storage`], which writes a whole snapshot of the
//! group state plus the new or changed prior-epoch records. A persisting
//! client must do that after every operation before it acts on the
//! result, as the emls driver and OpenMLS do on their own, so this side
//! calls it inside every measured operation.
//!
//! Settings chosen to match emls (see the README): handshake messages as
//! PrivateMessages, an UpdatePath on every commit, no padding, the ratchet
//! tree in Welcomes, 2 prior epochs kept, KeyPackage lifetimes checked
//! against a fixed time. The sender ratchet's limits are fixed in mls-rs
//! (out-of-order keys kept up to 1024 generations back), and rayon is
//! off, so every side runs on one thread.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard};

use mls_rs::client_builder::{
    BaseConfig, IntoConfigOutput, PaddingMode, WithCryptoProvider, WithGroupStateStorage,
    WithIdentityProvider, WithMlsRules,
};
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::mls_rules::{CommitOptions, DefaultMlsRules, EncryptionOptions};
use mls_rs::time::MlsTime;
use mls_rs::{CipherSuite, CipherSuiteProvider as _, Client, CryptoProvider, Group, MlsMessage};
use mls_rs_core::group::{EpochRecord, GroupState, GroupStateStorage};

use crate::{PAYLOAD, Side, StoreView, Who};

/// RFC 9420 suite 1.
const SUITE: CipherSuite = CipherSuite::CURVE25519_AES128;

/// The fixed time every operation is given, in seconds since the Unix
/// epoch, so that no mls-rs call reads the clock.
const NOW: u64 = 1_700_000_000;

/// Prior epochs whose records the store keeps, as emls and OpenMLS keep
/// 2 past epochs (mls-rs's in-memory store keeps 3 by default).
const PAST_EPOCHS: usize = 2;

/// A crypto provider for mls-rs, with its label in reports.
pub trait Backend: CryptoProvider + Clone + Default + 'static {
    /// The side's label in reports.
    const NAME: &'static str;
}

impl Backend for mls_rs_crypto_rustcrypto::RustCryptoProvider {
    const NAME: &'static str = "mls-rs";
}

impl Backend for mls_rs_crypto_awslc::AwsLcCryptoProvider {
    const NAME: &'static str = "mls-rs-awslc";
}

/// The entries of a [`CountingStore`] and its count of bytes written.
#[derive(Debug, Default)]
struct StoreInner {
    /// The group state under `s` + group ID, and each prior-epoch record
    /// under `e` + group ID + big-endian epoch ID.
    entries: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The value bytes of every write so far.
    written: usize,
}

/// An in-memory [`GroupStateStorage`] that counts the bytes written and
/// keeps [`PAST_EPOCHS`] prior-epoch records per group. Clones share the
/// same entries, so the fixture can look into the store its client uses.
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::disallowed_types,
    reason = "mls-rs requires a Send + Sync store, and the fixture shares it with the client"
)]
pub struct CountingStore(Arc<Mutex<StoreInner>>);

impl CountingStore {
    /// Locks the entries.
    ///
    /// # Panics
    ///
    /// Panics if a thread panicked while holding the lock.
    fn lock(&self) -> MutexGuard<'_, StoreInner> {
        self.0.lock().expect("the store lock is not poisoned")
    }

    /// The key of `group_id`'s state.
    fn state_key(group_id: &[u8]) -> Vec<u8> {
        [b"s", group_id].concat()
    }

    /// The key prefix of `group_id`'s prior-epoch records.
    fn epoch_prefix(group_id: &[u8]) -> Vec<u8> {
        [b"e", group_id].concat()
    }

    /// The key of `group_id`'s record of epoch `id`.
    fn epoch_key(group_id: &[u8], id: u64) -> Vec<u8> {
        [&Self::epoch_prefix(group_id)[..], &id.to_be_bytes()].concat()
    }

    /// The epoch IDs of `group_id`'s stored records, in ascending order.
    fn epoch_ids(inner: &StoreInner, group_id: &[u8]) -> Vec<u64> {
        let prefix = Self::epoch_prefix(group_id);
        inner
            .entries
            .range(prefix.clone()..)
            .take_while(|(k, _)| k.starts_with(&prefix))
            .filter(|(k, _)| k.len() == prefix.len() + 8)
            .map(|(k, _)| {
                u64::from_be_bytes(k[prefix.len()..].try_into().expect("an 8-byte suffix"))
            })
            .collect()
    }

    /// A view of every entry and of the bytes written so far.
    fn view(&self) -> StoreView {
        let inner = self.lock();
        StoreView {
            entries: inner.entries.clone(),
            bytes_written: Some(inner.written),
        }
    }
}

impl GroupStateStorage for CountingStore {
    type Error = Infallible;

    fn state(&self, group_id: &[u8]) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, Infallible> {
        Ok(self
            .lock()
            .entries
            .get(&Self::state_key(group_id))
            .map(|v| v.clone().into()))
    }

    fn epoch(
        &self,
        group_id: &[u8],
        epoch_id: u64,
    ) -> Result<Option<zeroize::Zeroizing<Vec<u8>>>, Infallible> {
        Ok(self
            .lock()
            .entries
            .get(&Self::epoch_key(group_id, epoch_id))
            .map(|v| v.clone().into()))
    }

    fn write(
        &mut self,
        state: GroupState,
        epoch_inserts: Vec<EpochRecord>,
        epoch_updates: Vec<EpochRecord>,
    ) -> Result<(), Infallible> {
        let mut inner = self.lock();
        let id = state.id;
        inner.written += state.data.len();
        inner
            .entries
            .insert(Self::state_key(&id), state.data.to_vec());
        for e in epoch_inserts {
            inner.written += e.data.len();
            inner
                .entries
                .insert(Self::epoch_key(&id, e.id), e.data.to_vec());
        }
        for e in epoch_updates {
            let key = Self::epoch_key(&id, e.id);
            if inner.entries.contains_key(&key) {
                inner.written += e.data.len();
                inner.entries.insert(key, e.data.to_vec());
            }
        }
        let ids = Self::epoch_ids(&inner, &id);
        for old in ids.iter().take(ids.len().saturating_sub(PAST_EPOCHS)) {
            inner.entries.remove(&Self::epoch_key(&id, *old));
        }
        Ok(())
    }

    fn max_epoch_id(&self, group_id: &[u8]) -> Result<Option<u64>, Infallible> {
        Ok(Self::epoch_ids(&self.lock(), group_id).last().copied())
    }
}

/// The client configuration for crypto provider `P`.
type Config<P> = IntoConfigOutput<
    WithIdentityProvider<
        BasicIdentityProvider,
        WithCryptoProvider<
            P,
            WithMlsRules<DefaultMlsRules, WithGroupStateStorage<CountingStore, BaseConfig>>,
        >,
    >,
>;

/// The rules every client follows: an UpdatePath on every commit, the
/// ratchet tree in the Welcome, handshake messages encrypted, no padding.
fn rules() -> DefaultMlsRules {
    DefaultMlsRules::new()
        .with_commit_options(
            CommitOptions::new()
                .with_path_required(true)
                .with_ratchet_tree_extension(true),
        )
        .with_encryption_options(EncryptionOptions::new(true, PaddingMode::None))
}

/// An mls-rs client and the store its groups are written to.
pub struct Member<P: Backend> {
    /// The client: identity, signature key, KeyPackage store.
    client: Client<Config<P>>,
    /// The group state store, shared with `client`.
    store: CountingStore,
}

impl<P: Backend> Member<P> {
    /// A new client named `name` with a fresh signature key.
    fn new(name: &str) -> Self {
        let crypto = P::default();
        let cs = crypto
            .cipher_suite_provider(SUITE)
            .expect("suite 1 is implemented");
        let (secret, public) = cs.signature_key_generate().expect("key generation");
        let identity = SigningIdentity::new(
            BasicCredential::new(name.as_bytes().to_vec()).into_credential(),
            public,
        );
        let store = CountingStore::default();
        let client = Client::builder()
            .group_state_storage(store.clone())
            .mls_rules(rules())
            .crypto_provider(crypto)
            .identity_provider(BasicIdentityProvider)
            .signing_identity(identity, secret, SUITE)
            .build();
        Self { client, store }
    }

    /// A KeyPackage, encoded; its private keys go to the client's
    /// KeyPackage store.
    fn key_package(&self) -> Vec<u8> {
        self.client
            .generate_key_package_message(
                Default::default(),
                Default::default(),
                Some(MlsTime::from(NOW)),
            )
            .expect("mls-rs creates a KeyPackage")
            .to_bytes()
            .expect("mls-rs encodes")
    }

    /// Decodes a Welcome, joins and writes the new group to storage.
    fn join(&self, welcome: &[u8]) -> Group<Config<P>> {
        let (mut g, _) = self
            .client
            .join_group(None, &decode(welcome), Some(MlsTime::from(NOW)))
            .expect("mls-rs joins");
        g.write_to_storage().expect("mls-rs writes");
        g
    }
}

/// Decodes a message.
fn decode(bytes: &[u8]) -> MlsMessage {
    MlsMessage::from_bytes(bytes).expect("mls-rs decodes")
}

/// Encodes a message.
fn encode(m: &MlsMessage) -> Vec<u8> {
    m.to_bytes().expect("mls-rs encodes")
}

/// The mls-rs fixture, with crypto provider `P`.
pub struct MlsRs<P: Backend> {
    /// The committer and sender.
    a: Member<P>,
    /// A's group.
    ga: Group<Config<P>>,
    /// The receiver.
    b: Member<P>,
    /// B's group.
    gb: Group<Config<P>>,
    /// The number of members.
    n: usize,
}

impl<P: Backend> MlsRs<P> {
    /// Decodes a handshake or application message as B, processes it and
    /// writes B's group; returns what it was.
    fn receive(&mut self, bytes: &[u8]) -> ReceivedMessage {
        let r = self
            .gb
            .process_incoming_message_with_time(decode(bytes), MlsTime::from(NOW))
            .expect("mls-rs processes");
        self.gb.write_to_storage().expect("mls-rs writes");
        r
    }

    /// A applies the commit it just built and writes its group; returns
    /// the encoded commit and Welcome, if any.
    fn finish_commit(&mut self, out: mls_rs::group::CommitOutput) -> (Vec<u8>, Option<Vec<u8>>) {
        self.ga.apply_pending_commit().expect("mls-rs merges");
        self.ga.write_to_storage().expect("mls-rs writes");
        (
            encode(&out.commit_message),
            out.welcome_messages.first().map(encode),
        )
    }
}

impl<P: Backend> Side for MlsRs<P> {
    type Joiner = Member<P>;
    type Joined = (Member<P>, Group<Config<P>>);

    const NAME: &'static str = P::NAME;

    fn build(n: usize) -> Self {
        let a = Member::<P>::new("a");
        let b = Member::<P>::new("b");
        let mut ga = a
            .client
            .create_group(
                Default::default(),
                Default::default(),
                Some(MlsTime::from(NOW)),
            )
            .expect("mls-rs creates");
        let mut builder = ga
            .commit_builder()
            .add_member(decode(&b.key_package()))
            .expect("adds");
        for i in 2..n {
            // The fillers' private keys stay in their own clients, dropped
            // here; they never join.
            let filler = Member::<P>::new(&format!("filler-{i}"));
            builder = builder
                .add_member(decode(&filler.key_package()))
                .expect("adds");
        }
        let out = builder
            .commit_time(MlsTime::from(NOW))
            .build()
            .expect("mls-rs commits");
        ga.apply_pending_commit().expect("merges");
        ga.write_to_storage().expect("writes");
        let gb = b.join(&encode(&out.welcome_messages[0]));
        Self { a, ga, b, gb, n }
    }

    fn encrypt(&mut self) -> Vec<u8> {
        let m = self
            .ga
            .encrypt_application_message(&PAYLOAD, vec![])
            .expect("mls-rs encrypts");
        self.ga.write_to_storage().expect("mls-rs writes");
        encode(&m)
    }

    fn decrypt(&mut self, message: &[u8]) {
        assert!(matches!(
            self.receive(message),
            ReceivedMessage::ApplicationMessage(_)
        ));
    }

    fn commit(&mut self) -> Vec<u8> {
        let out = self
            .ga
            .commit_builder()
            .commit_time(MlsTime::from(NOW))
            .build()
            .expect("mls-rs commits");
        self.finish_commit(out).0
    }

    fn process(&mut self, commit: &[u8]) {
        assert!(matches!(self.receive(commit), ReceivedMessage::Commit(_)));
    }

    fn new_joiner(&mut self) -> (Vec<u8>, Member<P>) {
        let m = Member::new("joiner");
        (m.key_package(), m)
    }

    fn add(&mut self, key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let out = self
            .ga
            .commit_builder()
            .add_member(decode(key_package))
            .expect("mls-rs accepts the KeyPackage")
            .commit_time(MlsTime::from(NOW))
            .build()
            .expect("mls-rs adds");
        let (c, w) = self.finish_commit(out);
        (c, w.expect("a Welcome"))
    }

    fn join(&mut self, joiner: Member<P>, welcome: &[u8]) -> (Member<P>, Group<Config<P>>) {
        let g = joiner.join(welcome);
        (joiner, g)
    }

    fn remove_last(&mut self) -> Vec<u8> {
        let leaf = u32::try_from(self.n).expect("small");
        let out = self
            .ga
            .commit_builder()
            .remove_member(leaf)
            .expect("mls-rs removes")
            .commit_time(MlsTime::from(NOW))
            .build()
            .expect("mls-rs commits");
        self.finish_commit(out).0
    }

    fn view(&self, who: Who) -> Option<StoreView> {
        Some(match who {
            Who::A => self.a.store.view(),
            Who::B => self.b.store.view(),
        })
    }

    fn joiner_view(joiner: &Member<P>) -> Option<StoreView> {
        Some(joiner.store.view())
    }

    fn joined_view(joined: &(Member<P>, Group<Config<P>>)) -> Option<StoreView> {
        Some(joined.0.store.view())
    }

    fn load_b(&mut self) -> Box<dyn std::any::Any> {
        Box::new(
            self.b
                .client
                .load_group(self.gb.group_id())
                .expect("B's group is stored"),
        )
    }
}
