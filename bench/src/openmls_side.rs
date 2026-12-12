//! OpenMLS with its RustCrypto provider and in-memory storage
//! ([`OpenMlsRustCrypto`]), which every OpenMLS operation writes through.
//!
//! Settings chosen to match emls (see the README): handshake messages as
//! PrivateMessages (OpenMLS's default pure-ciphertext policy), sender
//! ratchet tolerance 5 and maximum forward distance 1000, 2 past epochs
//! kept for late messages, 3 resumption PSKs (the current epoch and 2
//! past, as emls keeps), no padding, and the ratchet tree in Welcomes.

use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage, LeafNodeIndex, LeafNodeParameters,
    MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn, MlsMessageIn,
    MlsMessageOut, OpenMlsProvider as _, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY,
    ProcessedMessageContent, ProtocolVersion, SenderRatchetConfiguration, StagedWelcome,
    tls_codec::{Deserialize as _, Serialize as _},
};
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;

use crate::{PAYLOAD, Side, StoreView, Who};

/// RFC 9420 suite 1.
const SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// Past epochs whose message secrets are kept for late messages.
const PAST_EPOCHS: usize = 2;

/// Resumption PSKs kept: the current epoch's and the past epochs'.
const RESUMPTION_PSKS: usize = PAST_EPOCHS + 1;

/// The sender ratchet limits: out-of-order tolerance, maximum forward
/// distance.
fn ratchet() -> SenderRatchetConfiguration {
    SenderRatchetConfiguration::new(5, 1000)
}

/// The configuration of the group's creator.
fn create_config() -> MlsGroupCreateConfig {
    MlsGroupCreateConfig::builder()
        .ciphersuite(SUITE)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(0)
        .max_past_epochs(PAST_EPOCHS)
        .number_of_resumption_psks(RESUMPTION_PSKS)
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(ratchet())
        .build()
}

/// The configuration of members joining by Welcome.
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .padding_size(0)
        .max_past_epochs(PAST_EPOCHS)
        .number_of_resumption_psks(RESUMPTION_PSKS)
        .use_ratchet_tree_extension(true)
        .sender_ratchet_configuration(ratchet())
        .build()
}

/// Encodes a message.
fn encode(m: &MlsMessageOut) -> Vec<u8> {
    m.tls_serialize_detached().expect("OpenMLS encodes")
}

/// Decodes a message.
fn decode(bytes: &[u8]) -> MlsMessageIn {
    MlsMessageIn::tls_deserialize_exact(bytes).expect("OpenMLS decodes")
}

/// An OpenMLS client: its provider (crypto, randomness, storage) and
/// signature keys.
pub struct Client {
    /// Crypto, randomness and storage.
    provider: OpenMlsRustCrypto,
    /// The signature key pair.
    signer: SignatureKeyPair,
    /// The credential and signature public key.
    credential: CredentialWithKey,
}

impl Client {
    /// A new client named `name`, with a provider of its own.
    fn new(name: &str) -> Self {
        Self::with_provider(OpenMlsRustCrypto::default(), name)
    }

    /// A new identity named `name` using `provider`.
    fn with_provider(provider: OpenMlsRustCrypto, name: &str) -> Self {
        let signer = SignatureKeyPair::new(SUITE.signature_algorithm()).expect("keys");
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            provider,
            signer,
            credential,
        }
    }

    /// A KeyPackage, encoded; its private keys go to the provider.
    fn key_package(&self) -> Vec<u8> {
        let bundle = KeyPackage::builder()
            .build(SUITE, &self.provider, &self.signer, self.credential.clone())
            .expect("OpenMLS creates a KeyPackage");
        encode(&MlsMessageOut::from(bundle.key_package().clone()))
    }

    /// A view of the client's storage.
    fn view(&self) -> StoreView {
        let values = self
            .provider
            .storage()
            .values
            .read()
            .expect("the storage lock is not poisoned");
        StoreView {
            entries: values.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
            bytes_written: None,
        }
    }
}

/// The OpenMLS fixture.
pub struct Openmls {
    /// The committer and sender.
    a: Client,
    /// A's group.
    ga: MlsGroup,
    /// The receiver.
    b: Client,
    /// B's group.
    gb: MlsGroup,
    /// The number of members.
    n: usize,
}

impl Openmls {
    /// Decodes and validates a KeyPackage as A.
    fn validate(&self, bytes: &[u8]) -> KeyPackage {
        let MlsMessageBodyIn::KeyPackage(kp) = decode(bytes).extract() else {
            panic!("expected a KeyPackage")
        };
        kp.validate(self.a.provider.crypto(), ProtocolVersion::Mls10)
            .expect("OpenMLS accepts the KeyPackage")
    }

    /// Processes a commit as B and merges it.
    fn process_commit(&mut self, bytes: &[u8]) {
        let protocol = decode(bytes)
            .try_into_protocol_message()
            .expect("a protocol message");
        let processed = self
            .gb
            .process_message(&self.b.provider, protocol)
            .expect("OpenMLS processes");
        let ProcessedMessageContent::StagedCommitMessage(c) = processed.into_content() else {
            panic!("expected a commit")
        };
        self.gb
            .merge_staged_commit(&self.b.provider, *c)
            .expect("OpenMLS merges");
    }
}

/// Joins from an encoded Welcome with `client`'s stored KeyPackage.
fn join(client: &Client, bytes: &[u8]) -> MlsGroup {
    let MlsMessageBodyIn::Welcome(w) = decode(bytes).extract() else {
        panic!("expected a Welcome")
    };
    StagedWelcome::new_from_welcome(&client.provider, &join_config(), w, None)
        .expect("OpenMLS stages the Welcome")
        .into_group(&client.provider)
        .expect("OpenMLS joins")
}

impl Side for Openmls {
    type Joiner = Client;
    type Joined = (Client, MlsGroup);

    const NAME: &'static str = "openmls";

    fn build(n: usize) -> Self {
        let a = Client::new("a");
        let b = Client::new("b");
        let mut ga = MlsGroup::new(
            &a.provider,
            &a.signer,
            &create_config(),
            a.credential.clone(),
        )
        .expect("OpenMLS creates");
        let mut s_kps = vec![b.key_package()];
        // The fillers' private keys go to one provider; they never join.
        let fillers = OpenMlsRustCrypto::default();
        for i in 2..n {
            let id = Client::with_provider(OpenMlsRustCrypto::default(), &format!("filler-{i}"));
            let bundle = KeyPackage::builder()
                .build(SUITE, &fillers, &id.signer, id.credential.clone())
                .expect("OpenMLS creates a KeyPackage");
            s_kps.push(encode(&MlsMessageOut::from(bundle.key_package().clone())));
        }
        let kps: Vec<KeyPackage> = s_kps
            .iter()
            .map(|bytes| {
                let MlsMessageBodyIn::KeyPackage(kp) = decode(bytes).extract() else {
                    panic!("expected a KeyPackage")
                };
                kp.validate(a.provider.crypto(), ProtocolVersion::Mls10)
                    .expect("valid")
            })
            .collect();
        let (_, welcome, _) = ga
            .add_members(&a.provider, &a.signer, &kps)
            .expect("OpenMLS adds");
        ga.merge_pending_commit(&a.provider).expect("merges");
        let gb = join(&b, &encode(&welcome));
        Self { a, ga, b, gb, n }
    }

    fn encrypt(&mut self) -> Vec<u8> {
        let m = self
            .ga
            .create_message(&self.a.provider, &self.a.signer, &PAYLOAD)
            .expect("encrypts");
        encode(&m)
    }

    fn decrypt(&mut self, message: &[u8]) {
        let protocol = decode(message)
            .try_into_protocol_message()
            .expect("a protocol message");
        let processed = self
            .gb
            .process_message(&self.b.provider, protocol)
            .expect("OpenMLS decrypts");
        assert!(matches!(
            processed.into_content(),
            ProcessedMessageContent::ApplicationMessage(_)
        ));
    }

    fn commit(&mut self) -> Vec<u8> {
        let bundle = self
            .ga
            .self_update(
                &self.a.provider,
                &self.a.signer,
                LeafNodeParameters::default(),
            )
            .expect("OpenMLS commits");
        self.ga
            .merge_pending_commit(&self.a.provider)
            .expect("merges");
        encode(bundle.commit())
    }

    fn process(&mut self, commit: &[u8]) {
        self.process_commit(commit);
    }

    fn new_joiner(&mut self) -> (Vec<u8>, Client) {
        let c = Client::new("joiner");
        (c.key_package(), c)
    }

    fn add(&mut self, key_package: &[u8]) -> (Vec<u8>, Vec<u8>) {
        let kp = self.validate(key_package);
        let (c, w, _) = self
            .ga
            .add_members(&self.a.provider, &self.a.signer, &[kp])
            .expect("OpenMLS adds");
        self.ga
            .merge_pending_commit(&self.a.provider)
            .expect("merges");
        (encode(&c), encode(&w))
    }

    fn join(&mut self, joiner: Client, welcome: &[u8]) -> (Client, MlsGroup) {
        let g = join(&joiner, welcome);
        (joiner, g)
    }

    fn remove_last(&mut self) -> Vec<u8> {
        let leaf = LeafNodeIndex::new(u32::try_from(self.n).expect("small"));
        let (c, _, _) = self
            .ga
            .remove_members(&self.a.provider, &self.a.signer, &[leaf])
            .expect("OpenMLS removes");
        self.ga
            .merge_pending_commit(&self.a.provider)
            .expect("merges");
        encode(&c)
    }

    fn view(&self, who: Who) -> Option<StoreView> {
        Some(match who {
            Who::A => self.a.view(),
            Who::B => self.b.view(),
        })
    }

    fn joiner_view(joiner: &Client) -> Option<StoreView> {
        Some(joiner.view())
    }

    fn joined_view(joined: &(Client, MlsGroup)) -> Option<StoreView> {
        Some(joined.0.view())
    }

    fn load_b(&mut self) -> Box<dyn std::any::Any> {
        Box::new(
            MlsGroup::load(self.b.provider.storage(), self.gb.group_id())
                .expect("loads")
                .expect("B's group is stored"),
        )
    }
}
