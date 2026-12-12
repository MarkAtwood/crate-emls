//! Schemas of the individual vector files, as documented in the
//! mls-implementations `test-vectors.md`.

use crate::Hex;
use serde::Deserialize;

/// One case of `deserialization.json`: a vector length header.
#[derive(Debug, Deserialize)]
pub struct Deserialization {
    /// The encoded header.
    pub vlbytes_header: Hex,
    /// The length it encodes.
    pub length: u32,
}

/// One case of `tree-math.json`: every relation for a tree of `n_leaves`.
#[derive(Debug, Deserialize)]
pub struct TreeMath {
    /// Number of leaves.
    pub n_leaves: u32,
    /// Number of nodes, `2 * n_leaves - 1`.
    pub n_nodes: u32,
    /// Index of the root node.
    pub root: u32,
    /// `left[i]`: the left child of node `i`, or `None` for a leaf.
    pub left: Vec<Option<u32>>,
    /// `right[i]`: the right child of node `i`, or `None` for a leaf.
    pub right: Vec<Option<u32>>,
    /// `parent[i]`: the parent of node `i`, or `None` for the root.
    pub parent: Vec<Option<u32>>,
    /// `sibling[i]`: the sibling of node `i`, or `None` for the root.
    pub sibling: Vec<Option<u32>>,
}

/// One case of `crypto-basics.json`: the labeled operations for one suite.
#[derive(Debug, Deserialize)]
pub struct CryptoBasics {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// `RefHash(label, value) == out`.
    pub ref_hash: RefHashCase,
    /// `ExpandWithLabel(secret, label, context, length) == out`.
    pub expand_with_label: ExpandWithLabelCase,
    /// `DeriveSecret(secret, label) == out`.
    pub derive_secret: DeriveSecretCase,
    /// `DeriveTreeSecret(secret, label, generation, length) == out`.
    pub derive_tree_secret: DeriveTreeSecretCase,
    /// A signature over `content` with `label` that verifies under `pub`.
    pub sign_with_label: SignWithLabelCase,
    /// A ciphertext that decrypts under `priv` to `plaintext`.
    pub encrypt_with_label: EncryptWithLabelCase,
}

/// `RefHash` inputs and output.
#[derive(Debug, Deserialize)]
pub struct RefHashCase {
    /// The label, used as given.
    pub label: String,
    /// The value hashed.
    pub value: Hex,
    /// The expected hash.
    pub out: Hex,
}

/// `ExpandWithLabel` inputs and output.
#[derive(Debug, Deserialize)]
pub struct ExpandWithLabelCase {
    /// The PRK.
    pub secret: Hex,
    /// The label, without the `"MLS 1.0 "` prefix.
    pub label: String,
    /// The context.
    pub context: Hex,
    /// The output length.
    pub length: u16,
    /// The expected output.
    pub out: Hex,
}

/// `DeriveSecret` inputs and output.
#[derive(Debug, Deserialize)]
pub struct DeriveSecretCase {
    /// The PRK.
    pub secret: Hex,
    /// The label, without the prefix.
    pub label: String,
    /// The expected output.
    pub out: Hex,
}

/// `DeriveTreeSecret` inputs and output.
#[derive(Debug, Deserialize)]
pub struct DeriveTreeSecretCase {
    /// The PRK.
    pub secret: Hex,
    /// The label, without the prefix.
    pub label: String,
    /// The generation.
    pub generation: u32,
    /// The output length.
    pub length: u16,
    /// The expected output.
    pub out: Hex,
}

/// `SignWithLabel` key pair, inputs and a valid signature.
#[derive(Debug, Deserialize)]
pub struct SignWithLabelCase {
    /// The signature private key.
    #[serde(rename = "priv")]
    pub private: Hex,
    /// The signature public key.
    #[serde(rename = "pub")]
    pub public: Hex,
    /// The content signed.
    pub content: Hex,
    /// The label, without the prefix.
    pub label: String,
    /// A valid signature.
    pub signature: Hex,
}

/// `EncryptWithLabel` key pair, inputs and a valid ciphertext.
#[derive(Debug, Deserialize)]
pub struct EncryptWithLabelCase {
    /// The HPKE private key.
    #[serde(rename = "priv")]
    pub private: Hex,
    /// The HPKE public key.
    #[serde(rename = "pub")]
    pub public: Hex,
    /// The label, without the prefix.
    pub label: String,
    /// The context.
    pub context: Hex,
    /// The plaintext.
    pub plaintext: Hex,
    /// The KEM output.
    pub kem_output: Hex,
    /// The AEAD ciphertext.
    pub ciphertext: Hex,
}

/// One case of `messages.json`: an encoding of each message structure.
#[derive(Debug, Deserialize)]
pub struct Messages {
    /// An `MLSMessage` carrying a Welcome.
    pub mls_welcome: Hex,
    /// An `MLSMessage` carrying a GroupInfo.
    pub mls_group_info: Hex,
    /// An `MLSMessage` carrying a KeyPackage.
    pub mls_key_package: Hex,
    /// A `ratchet_tree` extension body.
    pub ratchet_tree: Hex,
    /// A `GroupSecrets`.
    pub group_secrets: Hex,
    /// An `Add` proposal body.
    pub add_proposal: Hex,
    /// An `Update` proposal body.
    pub update_proposal: Hex,
    /// A `Remove` proposal body.
    pub remove_proposal: Hex,
    /// A `PreSharedKey` proposal body.
    pub pre_shared_key_proposal: Hex,
    /// A `ReInit` proposal body.
    pub re_init_proposal: Hex,
    /// An `ExternalInit` proposal body.
    pub external_init_proposal: Hex,
    /// A `GroupContextExtensions` proposal body.
    pub group_context_extensions_proposal: Hex,
    /// A `Commit`.
    pub commit: Hex,
    /// An `MLSMessage` carrying a PublicMessage with application data.
    pub public_message_application: Hex,
    /// An `MLSMessage` carrying a PublicMessage with a proposal.
    pub public_message_proposal: Hex,
    /// An `MLSMessage` carrying a PublicMessage with a commit.
    pub public_message_commit: Hex,
    /// An `MLSMessage` carrying a PrivateMessage.
    pub private_message: Hex,
}

/// One case of `key-schedule.json`: a chain of epochs for one suite.
#[derive(Debug, Deserialize)]
pub struct KeySchedule {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// The group ID.
    pub group_id: Hex,
    /// The init secret before the first epoch.
    pub initial_init_secret: Hex,
    /// The epochs, in order.
    pub epochs: Vec<KeyScheduleEpoch>,
}

/// One epoch of a key-schedule case.
#[derive(Debug, Deserialize)]
pub struct KeyScheduleEpoch {
    /// Input: the tree hash.
    pub tree_hash: Hex,
    /// Input: the commit secret.
    pub commit_secret: Hex,
    /// Input: the PSK secret.
    pub psk_secret: Hex,
    /// Input: the confirmed transcript hash.
    pub confirmed_transcript_hash: Hex,
    /// The encoded group context.
    pub group_context: Hex,
    /// Expected joiner secret.
    pub joiner_secret: Hex,
    /// Expected welcome secret.
    pub welcome_secret: Hex,
    /// Expected init secret.
    pub init_secret: Hex,
    /// Expected sender data secret.
    pub sender_data_secret: Hex,
    /// Expected encryption secret.
    pub encryption_secret: Hex,
    /// Expected exporter secret.
    pub exporter_secret: Hex,
    /// Expected epoch authenticator.
    pub epoch_authenticator: Hex,
    /// Expected external secret.
    pub external_secret: Hex,
    /// Expected confirmation key.
    pub confirmation_key: Hex,
    /// Expected membership key.
    pub membership_key: Hex,
    /// Expected resumption PSK.
    pub resumption_psk: Hex,
    /// Expected external public key.
    pub external_pub: Hex,
    /// An exporter invocation and its expected output.
    pub exporter: ExporterCase,
}

/// An `MLS-Exporter` invocation.
#[derive(Debug, Deserialize)]
pub struct ExporterCase {
    /// The label.
    pub label: String,
    /// The context.
    pub context: Hex,
    /// The output length.
    pub length: u32,
    /// The expected output.
    pub secret: Hex,
}

/// One case of `psk_secret.json`.
#[derive(Debug, Deserialize)]
pub struct PskSecret {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// The external PSKs injected, in order.
    pub psks: Vec<PskEntry>,
    /// The expected `psk_secret`.
    pub psk_secret: Hex,
}

/// One external PSK of a `psk_secret.json` case.
#[derive(Debug, Deserialize)]
pub struct PskEntry {
    /// The PSK ID.
    pub psk_id: Hex,
    /// The PSK value.
    pub psk: Hex,
    /// The nonce.
    pub psk_nonce: Hex,
}

/// One case of `secret-tree.json`.
#[derive(Debug, Deserialize)]
pub struct SecretTreeCase {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// A sender-data key derivation.
    pub sender_data: SenderDataCase,
    /// The root of the secret tree.
    pub encryption_secret: Hex,
    /// For each leaf, keys at some generations.
    pub leaves: Vec<Vec<RatchetGeneration>>,
}

/// A sender-data key and nonce derivation.
#[derive(Debug, Deserialize)]
pub struct SenderDataCase {
    /// The sender data secret.
    pub sender_data_secret: Hex,
    /// The content ciphertext sampled.
    pub ciphertext: Hex,
    /// The expected key.
    pub key: Hex,
    /// The expected nonce.
    pub nonce: Hex,
}

/// The keys of both ratchets of one leaf at one generation.
#[derive(Debug, Deserialize)]
pub struct RatchetGeneration {
    /// The generation.
    pub generation: u32,
    /// Handshake key.
    pub handshake_key: Hex,
    /// Handshake nonce.
    pub handshake_nonce: Hex,
    /// Application key.
    pub application_key: Hex,
    /// Application nonce.
    pub application_nonce: Hex,
}

/// One case of `message-protection.json`.
#[derive(Debug, Deserialize)]
pub struct MessageProtection {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// Group ID for the group context.
    pub group_id: Hex,
    /// Epoch for the group context.
    pub epoch: u64,
    /// Tree hash for the group context.
    pub tree_hash: Hex,
    /// Confirmed transcript hash for the group context.
    pub confirmed_transcript_hash: Hex,
    /// The sender's signature private key.
    pub signature_priv: Hex,
    /// The sender's signature public key.
    pub signature_pub: Hex,
    /// The root of the secret tree (two leaves; the sender is leaf 1).
    pub encryption_secret: Hex,
    /// The sender data secret.
    pub sender_data_secret: Hex,
    /// The membership key.
    pub membership_key: Hex,
    /// A raw `Proposal`.
    pub proposal: Hex,
    /// The proposal as a PrivateMessage `MLSMessage`.
    pub proposal_priv: Hex,
    /// The proposal as a PublicMessage `MLSMessage`.
    pub proposal_pub: Hex,
    /// A raw `Commit`.
    pub commit: Hex,
    /// The commit as a PrivateMessage `MLSMessage`.
    pub commit_priv: Hex,
    /// The commit as a PublicMessage `MLSMessage`.
    pub commit_pub: Hex,
    /// Raw application data.
    pub application: Hex,
    /// The application data as a PrivateMessage `MLSMessage`.
    pub application_priv: Hex,
}

/// One case of `transcript-hashes.json`.
#[derive(Debug, Deserialize)]
pub struct TranscriptHashesCase {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// The confirmation key of the new epoch.
    pub confirmation_key: Hex,
    /// An encoded `AuthenticatedContent` carrying a commit.
    pub authenticated_content: Hex,
    /// The interim transcript hash before the commit.
    pub interim_transcript_hash_before: Hex,
    /// The expected confirmed transcript hash after it.
    pub confirmed_transcript_hash_after: Hex,
    /// The expected interim transcript hash after it.
    pub interim_transcript_hash_after: Hex,
}

/// One case of `welcome.json`.
#[derive(Debug, Deserialize)]
pub struct WelcomeCase {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// The private key of the KeyPackage's init key.
    pub init_priv: Hex,
    /// An `MLSMessage` carrying the KeyPackage the Welcome is for.
    pub key_package: Hex,
    /// The GroupInfo signer's signature public key.
    pub signer_pub: Hex,
    /// An `MLSMessage` carrying the Welcome.
    pub welcome: Hex,
}

/// One case of `treekem.json`.
#[derive(Debug, Deserialize)]
pub struct TreeKemCase {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// Group ID for the group context.
    pub group_id: Hex,
    /// Epoch for the group context.
    pub epoch: u64,
    /// Confirmed transcript hash for the group context.
    pub confirmed_transcript_hash: Hex,
    /// The encoded ratchet tree before any UpdatePath.
    pub ratchet_tree: Hex,
    /// Private state of some members.
    pub leaves_private: Vec<TreeKemLeafPrivate>,
    /// UpdatePaths from various senders.
    pub update_paths: Vec<TreeKemUpdatePath>,
}

/// A member's private TreeKEM state.
#[derive(Debug, Deserialize)]
pub struct TreeKemLeafPrivate {
    /// The member's leaf index.
    pub index: u32,
    /// The leaf's HPKE private key.
    pub encryption_priv: Hex,
    /// The leaf's signature private key.
    pub signature_priv: Hex,
    /// Path secrets the member knows, by node index.
    pub path_secrets: Vec<TreeKemPathSecret>,
}

/// A path secret for one node.
#[derive(Debug, Deserialize)]
pub struct TreeKemPathSecret {
    /// The node index.
    pub node: u32,
    /// The path secret.
    pub path_secret: Hex,
}

/// An UpdatePath and what each member derives from it.
#[derive(Debug, Deserialize)]
pub struct TreeKemUpdatePath {
    /// The sender's leaf index.
    pub sender: u32,
    /// The encoded UpdatePath.
    pub update_path: Hex,
    /// For each leaf, the path secret it decrypts; `None` for the sender
    /// and blank leaves.
    pub path_secrets: Vec<Option<Hex>>,
    /// The commit secret.
    pub commit_secret: Hex,
    /// The tree hash after merging the path.
    pub tree_hash_after: Hex,
}

/// One case of the `passive-client-*.json` files.
#[derive(Debug, Deserialize)]
pub struct PassiveClient {
    /// The cipher suite.
    pub cipher_suite: u16,
    /// External PSKs the client holds.
    pub external_psks: Vec<ExternalPsk>,
    /// An `MLSMessage` carrying the client's KeyPackage.
    pub key_package: Hex,
    /// The client's signature private key.
    pub signature_priv: Hex,
    /// The private key of the KeyPackage leaf's encryption key.
    pub encryption_priv: Hex,
    /// The private key of the KeyPackage's init key.
    pub init_priv: Hex,
    /// An `MLSMessage` carrying the Welcome.
    pub welcome: Hex,
    /// The ratchet tree, when the Welcome does not carry it.
    pub ratchet_tree: Option<Hex>,
    /// The epoch authenticator after joining.
    pub initial_epoch_authenticator: Hex,
    /// The epochs that follow.
    pub epochs: Vec<PassiveEpoch>,
}

/// An external PSK.
#[derive(Debug, Deserialize)]
pub struct ExternalPsk {
    /// Its ID.
    pub psk_id: Hex,
    /// Its value.
    pub psk: Hex,
}

/// One epoch of a passive-client scenario.
#[derive(Debug, Deserialize)]
pub struct PassiveEpoch {
    /// `MLSMessage`s carrying proposals the commit may reference.
    pub proposals: Vec<Hex>,
    /// An `MLSMessage` carrying the commit.
    pub commit: Hex,
    /// The epoch authenticator after the commit.
    pub epoch_authenticator: Hex,
}
