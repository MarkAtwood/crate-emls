//! Tests of the engine: one per rule of RFC 9420 §12.2, named after the
//! rule, plus the §12.3 application order, path requirements, add-on
//! proposal types and the public half of commit processing; and, with
//! the group's secrets at hand, a member's refusal of PrivateMessages
//! that fail authentication or name a blank sender leaf.

use super::*;
use crate::messages::ProposalRef;
use crate::{
    Error,
    key_package::{KeyPackageParams, NewKeyPackage, create_key_package},
    messages::{
        Capabilities, CipherSuite, Credential, CredentialType, Extension, FramedContent,
        FramedContentAuthData, Lifetime, Node, ParentNode, ProtocolVersion, UpdatePath, WireFormat,
    },
    registry::{ProposalHandler, Registry},
    schedule,
    secret_tree::SecretTree,
    state::{Core, EpochKeys, EpochState, Policy},
    step::{KeySigner, drive},
    tree::{NodeIndex, TreeError},
};
use alloc::{boxed::Box, collections::BTreeMap, vec};
use emls_crypto::{CryptoProvider, Secret, SignaturePrivateKey};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The suite of every test group.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// An add-on proposal type that removes the leaf its 4-byte body names.
const KICK_TYPE: ProposalType = ProposalType(0xff0a);

/// The handler of [`KICK_TYPE`].
#[derive(Debug)]
struct Kick;

impl Kick {
    /// Parses the body.
    fn leaf(body: &[u8]) -> Result<LeafIndex> {
        let b: [u8; 4] = body
            .try_into()
            .map_err(|_| Check::AddOnRule("kick body".into()))?;
        Ok(LeafIndex(u32::from_be_bytes(b)))
    }
}

impl ProposalHandler for Kick {
    fn validate(&self, _: Sender, body: &[u8], _: &GroupContext, tree: &PublicTree) -> Result<()> {
        if tree.leaf(Self::leaf(body)?).is_none() {
            return Err(Check::AddOnRule("kick of a blank leaf".into()).into());
        }
        Ok(())
    }

    fn apply(
        &self,
        _: Sender,
        body: &[u8],
        tree: &mut PublicTree,
        _: &mut Extensions,
    ) -> Result<()> {
        tree.remove_leaf(Self::leaf(body)?)?;
        Ok(())
    }
}

/// A group context extension type whose [`Listed`] handler checks leaves.
const LISTED_TYPE: ExtensionType = ExtensionType(0xff03);

/// While the group context extensions a leaf is checked against hold
/// [`LISTED_TYPE`], refuses a leaf whose capabilities do not list it: a
/// handler's rule on leaves that depends on the group's extensions.
#[derive(Debug)]
struct Listed;

impl crate::registry::ExtensionHandler for Listed {
    fn validate_leaf(
        &self,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), crate::error::Refusal> {
        let in_force = check
            .extensions
            .is_some_and(|e| e.types().any(|t| t == LISTED_TYPE));
        if in_force && !leaf.capabilities.extensions.contains(&LISTED_TYPE) {
            return Err("leaf does not list the listed type".into());
        }
        Ok(())
    }
}

/// A registry knowing [`KICK_TYPE`] and [`LISTED_TYPE`].
fn registry() -> Registry {
    let mut r = Registry::new();
    r.register_extension_handler(LISTED_TYPE, alloc::sync::Arc::new(Listed));
    r.register_proposal_handler(KICK_TYPE, alloc::sync::Arc::new(Kick));
    r.register_proposal(KICK_TYPE, |r| {
        <u32 as emls_codec::Decode>::decode(r).map(|_| ())
    });
    r
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements the mandatory-to-implement suite")
}

/// A client: its signature key and a fresh KeyPackage.
struct Client {
    /// The signature private key.
    sig: SignaturePrivateKey,
    /// The KeyPackage and its private keys.
    kp: NewKeyPackage,
}

/// Makes a client whose capabilities also list `proposals`, reusing
/// `sig` when given.
fn client(
    rng: &mut TestRng,
    name: u8,
    proposals: &[ProposalType],
    sig: Option<(SignaturePrivateKey, Vec<u8>)>,
) -> Client {
    let capabilities = Capabilities {
        proposals: proposals.to_vec(),
        ..Capabilities::default()
    };
    client_with(rng, name, capabilities, sig)
}

/// Makes a client whose leaf lists `capabilities`, reusing `sig` when
/// given.
fn client_with(
    rng: &mut TestRng,
    name: u8,
    capabilities: Capabilities,
    sig: Option<(SignaturePrivateKey, Vec<u8>)>,
) -> Client {
    let credential = Credential::Basic {
        identity: alloc::vec![name],
    };
    client_as(rng, credential, capabilities, sig)
}

/// Makes a client with `credential` whose leaf lists `capabilities`,
/// reusing `sig` when given.
fn client_as(
    rng: &mut TestRng,
    credential: Credential,
    capabilities: Capabilities,
    sig: Option<(SignaturePrivateKey, Vec<u8>)>,
) -> Client {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let (sig, public) = sig.unwrap_or_else(|| ops().signature_key_pair(rng).unwrap());
    let params = KeyPackageParams {
        cipher_suite: SUITE,
        credential,
        signature_key: public,
        capabilities,
        lifetime: Lifetime {
            not_before: 0,
            not_after: crate::state::DEFAULT_MAX_LEAF_LIFETIME,
        },
        leaf_extensions: Extensions::default(),
        extensions: Extensions::default(),
    };
    let step = create_key_package(&env, rng, params).unwrap();
    let kp = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .unwrap();
    Client { sig, kp }
}

/// A group of `n` members, seen by member 0, whose leaves list
/// `proposals`.
fn group(rng: &mut TestRng, n: u8, proposals: &[ProposalType]) -> (GroupState, Vec<Client>) {
    let clients: Vec<Client> = (0..n).map(|i| client(rng, i, proposals, None)).collect();
    let mut tree = PublicTree::with_first_leaf(clients[0].kp.key_package.leaf_node.clone());
    for c in &clients[1..] {
        tree.add_leaf(c.kp.key_package.leaf_node.clone()).unwrap();
    }
    let size = tree.size();
    let context = GroupContext {
        version: ProtocolVersion::MLS10,
        cipher_suite: SUITE,
        group_id: b"group".to_vec(),
        epoch: 5,
        tree_hash: tree.tree_hash(ops()).unwrap(),
        confirmed_transcript_hash: alloc::vec![1; 32],
        extensions: Extensions::default(),
    };
    let secrets = schedule::from_joiner(
        ops(),
        Secret::new(alloc::vec![2; 32]),
        &schedule::zero_secret(ops()),
        &context.to_bytes().unwrap(),
    )
    .unwrap();
    let (keys, encryption, export_tree) = EpochKeys::retain(secrets);
    let mut epochs = crate::vec_map::VecMap::new();
    epochs.insert(
        5,
        alloc::boxed::Box::new(EpochState {
            keys,
            secret_tree: SecretTree::new(size, encryption),
            export_tree,
            context: None,
            signature_keys: crate::state::PastSignatureKeys::default(),
            credentials: Some(crate::state::PastCredentials::default()),
            ended: None,
        }),
    );
    let state = GroupState {
        core: Core {
            context,
            tree_size: size,
            own_leaf: Some(LeafIndex(0)),
            interim_transcript_hash: alloc::vec![3; 32],
            confirmation_tag: alloc::vec![4; 32],
            policy: Policy::default(),
            reinit: None,
            forgotten: false,
        },
        tree,
        private: Some(crate::treekem::PrivateTree::new(
            LeafIndex(0),
            clients[0].kp.private.encryption_key.clone(),
        )),
        epochs,
        proposals: crate::vec_map::VecMap::new(),
        group_info: None,
        unmerged: Vec::new(),
        pending_updates: Vec::new(),
        verifying_keys: crate::state::VerifyingKeys::default(),
        version: 0,
    };
    (state, clients)
}

/// A proposal from member `from`.
fn by(from: u32, proposal: Proposal) -> CommittedProposal {
    CommittedProposal {
        sender: Sender::Member(LeafIndex(from)),
        proposal,
        reference: None,
    }
}

/// Applies `list` committed by member 0.
fn apply(state: &GroupState, list: &[CommittedProposal]) -> Result<AppliedProposals> {
    apply_as(state, list, Committer::Member(LeafIndex(0)))
}

/// Applies `list` with the given committer.
fn apply_as(
    state: &GroupState,
    list: &[CommittedProposal],
    committer: Committer,
) -> Result<AppliedProposals> {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    apply_proposals(&env, state, list, committer)
}

/// Asserts that applying `list` fails with `check`.
#[track_caller]
fn rejects(state: &GroupState, list: &[CommittedProposal], check: Check) {
    assert_eq!(apply(state, list).unwrap_err(), Error::Check(check));
}

/// A PSK proposal for an external PSK named `id`, with a nonce of `len`
/// bytes.
fn psk(id: u8, len: usize) -> Proposal {
    Proposal::Psk(PreSharedKeyId {
        psk: Psk::External {
            psk_id: alloc::vec![id],
        },
        psk_nonce: alloc::vec![7; len],
    })
}

/// An Update leaf for member `at` with a fresh encryption key.
fn update_leaf(state: &GroupState, clients: &[Client], at: u32) -> Proposal {
    update_leaf_from(state, clients, at, LeafNodeSourceData::Update)
}

/// An Update of member `at`'s leaf with a fresh encryption key and
/// `source` as its `leaf_node_source`, signed by the member.
fn update_leaf_from(
    state: &GroupState,
    clients: &[Client],
    at: u32,
    source: LeafNodeSourceData,
) -> Proposal {
    update_leaf_with(state, clients, at, |leaf| leaf.source = source)
}

/// An Update of member `at`'s leaf with a fresh encryption key and the
/// `update` source, then changed by `edit`, and signed by the member.
fn update_leaf_with(
    state: &GroupState,
    clients: &[Client],
    at: u32,
    edit: impl FnOnce(&mut LeafNode),
) -> Proposal {
    let mut leaf = state.tree().leaf(LeafIndex(at)).unwrap().clone();
    let (_, public) = ops().kem_derive_key_pair(&[at as u8 + 100; 32]).unwrap();
    leaf.encryption_key = public;
    leaf.source = LeafNodeSourceData::Update;
    edit(&mut leaf);
    let tbs = leaf.tbs(&state.context().group_id, LeafIndex(at)).unwrap();
    let content = labeled::sign_content(crate::key_package::LEAF_NODE_LABEL, &tbs).unwrap();
    leaf.signature = ops().sign(&clients[at as usize].sig, &content).unwrap();
    Proposal::Update(Box::new(leaf))
}

/// §12.2: "It contains an individual proposal that is invalid as
/// specified in Section 12.1."
#[test]
fn rule_invalid_individual_proposal() {
    let mut rng = TestRng::new(1);
    let (state, clients) = group(&mut rng, 3, &[]);
    let newcomer = client(&mut rng, 9, &[], None);

    let mut forged = newcomer.kp.key_package.clone();
    forged.signature[0] ^= 1;
    rejects(
        &state,
        &[by(0, Proposal::Add(Box::new(forged)))],
        Check::KeyPackageSignature,
    );
    // §10: the KeyPackage's version must be that of the message carrying
    // the Add, which is the group's.
    let mut other_version = newcomer.kp.key_package.clone();
    other_version.version = ProtocolVersion(2);
    rejects(
        &state,
        &[by(0, Proposal::Add(Box::new(other_version)))],
        Check::KeyPackageSuite,
    );
    // §12.1.1: so must its cipher suite, even for a KeyPackage that lists
    // the group's suite and is signed with a key of the same algorithm.
    rejects(
        &state,
        &[by(0, Proposal::Add(Box::new(key_package_of_suite_3())))],
        Check::KeyPackageSuite,
    );

    let mut with_hole = state.clone();
    with_hole.tree.set_node(LeafIndex(1).node(), None).unwrap();
    rejects(
        &with_hole,
        &[by(0, Proposal::Remove(LeafIndex(1)))],
        Check::RemoveBlank,
    );

    rejects(&state, &[by(0, psk(1, 5))], Check::PskNonce);
    let reinit_psk = Proposal::Psk(PreSharedKeyId {
        psk: Psk::Resumption {
            usage: ResumptionPskUsage::Reinit,
            psk_group_id: b"group".to_vec(),
            psk_epoch: 4,
        },
        psk_nonce: alloc::vec![0; 32],
    });
    rejects(&state, &[by(0, reinit_psk)], Check::PskUsage);

    let reinit = Proposal::ReInit(ReInit {
        group_id: b"g2".to_vec(),
        version: ProtocolVersion(0),
        cipher_suite: SUITE,
        extensions: Extensions::default(),
    });
    rejects(&state, &[by(0, reinit)], Check::ReInitVersion);

    let mut same_key = state.tree().leaf(LeafIndex(1)).unwrap().clone();
    same_key.source = LeafNodeSourceData::Update;
    rejects(
        &state,
        &[by(1, Proposal::Update(Box::new(same_key)))],
        Check::UpdateKeyUnchanged,
    );
    // §12.1.2: an Update's leaf has the `update` source, even when its
    // member signed it with another.
    rejects(
        &state,
        &[by(
            1,
            update_leaf_from(&state, &clients, 1, LeafNodeSourceData::Commit(vec![0; 32])),
        )],
        Check::LeafSource,
    );
    let mut bad_sig = update_leaf(&state, &clients, 1);
    if let Proposal::Update(l) = &mut bad_sig {
        l.signature[0] ^= 1;
    }
    assert_eq!(
        apply(&state, &[by(1, bad_sig)]).unwrap_err(),
        Error::Tree(TreeError::LeafSignature(LeafIndex(1)))
    );
}

/// §12.2: "It contains an Update proposal generated by the committer."
#[test]
fn rule_update_by_committer() {
    let mut rng = TestRng::new(2);
    let (state, clients) = group(&mut rng, 2, &[]);
    rejects(
        &state,
        &[by(0, update_leaf(&state, &clients, 0))],
        Check::CommitterUpdate,
    );
}

/// §12.2: "It contains a Remove proposal that removes the committer."
#[test]
fn rule_remove_committer() {
    let mut rng = TestRng::new(3);
    let (state, _) = group(&mut rng, 2, &[]);
    rejects(
        &state,
        &[by(1, Proposal::Remove(LeafIndex(0)))],
        Check::CommitterRemoved,
    );
}

/// §12.2: "It contains multiple Update and/or Remove proposals that apply
/// to the same leaf."
#[test]
fn rule_multiple_changes_to_one_leaf() {
    let mut rng = TestRng::new(4);
    let (state, clients) = group(&mut rng, 3, &[]);
    rejects(
        &state,
        &[
            by(1, update_leaf(&state, &clients, 1)),
            by(0, Proposal::Remove(LeafIndex(1))),
        ],
        Check::DuplicateLeafChange,
    );
    rejects(
        &state,
        &[
            by(0, Proposal::Remove(LeafIndex(2))),
            by(1, Proposal::Remove(LeafIndex(2))),
        ],
        Check::DuplicateLeafChange,
    );
}

/// §12.2: "It contains multiple Add proposals that contain KeyPackages
/// that represent the same client."
#[test]
fn rule_duplicate_add() {
    let mut rng = TestRng::new(5);
    let (state, _) = group(&mut rng, 2, &[]);
    let a = client(&mut rng, 9, &[], None);
    let pk = a.kp.key_package.leaf_node.signature_key.clone();
    let b = client(&mut rng, 9, &[], Some((a.sig.clone(), pk)));
    rejects(
        &state,
        &[
            by(0, Proposal::Add(Box::new(a.kp.key_package))),
            by(0, Proposal::Add(Box::new(b.kp.key_package))),
        ],
        Check::DuplicateAdd,
    );
}

/// §12.2: "It contains an Add proposal with a KeyPackage that represents a
/// client already in the group ..., unless there is a Remove proposal in
/// the list removing the matching client from the group."
#[test]
fn rule_add_existing_member() {
    let mut rng = TestRng::new(6);
    let (state, clients) = group(&mut rng, 3, &[]);
    let pk = clients[2].kp.key_package.leaf_node.signature_key.clone();
    let again = client(&mut rng, 2, &[], Some((clients[2].sig.clone(), pk)));
    let add = by(0, Proposal::Add(Box::new(again.kp.key_package)));
    rejects(
        &state,
        core::slice::from_ref(&add),
        Check::AddExistingMember,
    );
    let applied = apply(&state, &[by(0, Proposal::Remove(LeafIndex(2))), add]).unwrap();
    assert_eq!(
        applied.added[0].0,
        LeafIndex(2),
        "the re-added client fills the freed leaf"
    );
}

/// §12.2: "It contains multiple PreSharedKey proposals that reference the
/// same PreSharedKeyID."
#[test]
fn rule_duplicate_psk() {
    let mut rng = TestRng::new(7);
    let (state, _) = group(&mut rng, 2, &[]);
    rejects(
        &state,
        &[by(0, psk(1, 32)), by(1, psk(1, 32))],
        Check::DuplicatePsk,
    );
    apply(&state, &[by(0, psk(1, 32)), by(1, psk(2, 32))]).unwrap();
}

/// §12.2: "It contains multiple GroupContextExtensions proposals."
#[test]
fn rule_multiple_group_context_extensions() {
    let mut rng = TestRng::new(8);
    let (state, _) = group(&mut rng, 2, &[]);
    let gce = || by(0, Proposal::GroupContextExtensions(Extensions::default()));
    rejects(
        &state,
        &[gce(), gce()],
        Check::MultipleGroupContextExtensions,
    );
}

/// §12.2: "It contains a ReInit proposal together with any other
/// proposal."
#[test]
fn rule_reinit_not_alone() {
    let mut rng = TestRng::new(9);
    let (state, _) = group(&mut rng, 2, &[]);
    let reinit = by(
        0,
        Proposal::ReInit(ReInit {
            group_id: b"g2".to_vec(),
            version: ProtocolVersion::MLS10,
            cipher_suite: SUITE,
            extensions: Extensions::default(),
        }),
    );
    rejects(
        &state,
        &[reinit.clone(), by(0, psk(1, 32))],
        Check::ReInitNotAlone,
    );
    assert!(apply(&state, &[reinit]).unwrap().reinit.is_some());
}

/// §12.2: "It contains an ExternalInit proposal" (in a regular commit).
#[test]
fn rule_external_init_in_regular_commit() {
    let mut rng = TestRng::new(10);
    let (state, _) = group(&mut rng, 2, &[]);
    rejects(
        &state,
        &[by(0, Proposal::ExternalInit(alloc::vec![1; 32]))],
        Check::ExternalInitInRegularCommit,
    );
}

/// §12.2: "It contains a Proposal with a non-default proposal type that is
/// not supported by some members of the group" (members being removed
/// need not support it).
#[test]
fn rule_unsupported_proposal_type() {
    let mut rng = TestRng::new(11);
    let kick = |leaf: u32| {
        by(
            0,
            Proposal::Other {
                proposal_type: KICK_TYPE,
                body: leaf.to_be_bytes().to_vec(),
            },
        )
    };
    let (state, _) = group(&mut rng, 3, &[]);
    rejects(&state, &[kick(1)], Check::UnsupportedProposal);

    let (mut state, _) = group(&mut rng, 3, &[KICK_TYPE]);
    let lacking = client(&mut rng, 7, &[], None);
    state
        .tree
        .set_node(
            LeafIndex(2).node(),
            Some(Node::Leaf(Box::new(lacking.kp.key_package.leaf_node))),
        )
        .unwrap();
    rejects(&state, &[kick(1)], Check::UnsupportedProposal);
    apply(&state, &[kick(1), by(0, Proposal::Remove(LeafIndex(2)))]).unwrap();

    let unknown = by(
        0,
        Proposal::Other {
            proposal_type: ProposalType(0xff0b),
            body: vec![],
        },
    );
    let (state, _) = group(&mut rng, 2, &[ProposalType(0xff0b)]);
    rejects(&state, &[unknown], Check::UnsupportedProposal);
}

/// §12.2: "After processing the Commit the ratchet tree is invalid", here
/// because a new group context extension is unknown to the members, a
/// new required capability is unmet, two leaves share an encryption key
/// (§7.3, checked only on the whole tree), or a new member's credential
/// type is one the others do not support (§7.3, likewise).
#[test]
fn rule_resulting_tree_invalid() {
    let mut rng = TestRng::new(12);
    let (state, clients) = group(&mut rng, 2, &[]);
    let custom = Extensions(vec![Extension {
        extension_type: ExtensionType(0xff00),
        extension_data: vec![],
    }]);
    rejects(
        &state,
        &[by(0, Proposal::GroupContextExtensions(custom))],
        Check::ExtensionNotSupported,
    );

    let required = RequiredCapabilities {
        extension_types: vec![],
        proposal_types: vec![KICK_TYPE],
        credential_types: vec![],
    };
    let gce = Extensions(vec![Extension {
        extension_type: ExtensionType::REQUIRED_CAPABILITIES,
        extension_data: required.to_bytes().unwrap(),
    }]);
    assert!(matches!(
        apply(&state, &[by(0, Proposal::GroupContextExtensions(gce))]).unwrap_err(),
        Error::Tree(TreeError::Capability(_))
    ));

    let taken = state
        .tree()
        .leaf(LeafIndex(0))
        .unwrap()
        .encryption_key
        .clone();
    let sharing = update_leaf_with(&state, &clients, 1, |leaf| leaf.encryption_key = taken);
    assert_eq!(
        apply(&state, &[by(1, sharing)]).unwrap_err(),
        Error::Tree(TreeError::DuplicateEncryptionKey(NodeIndex(2)))
    );

    let x509 = client_as(
        &mut rng,
        Credential::X509 {
            certificates: vec![],
        },
        Capabilities {
            credentials: vec![CredentialType::BASIC],
            ..Capabilities::default()
        },
        None,
    );
    assert_eq!(
        apply(
            &state,
            &[by(0, Proposal::Add(Box::new(x509.kp.key_package)))]
        )
        .unwrap_err(),
        Error::Tree(TreeError::CredentialType(LeafIndex(0)))
    );
}

/// Group context extensions holding a required_capabilities extension that
/// names [`KICK_TYPE`].
fn requiring_kick() -> Extensions {
    let required = RequiredCapabilities {
        extension_types: vec![],
        proposal_types: vec![KICK_TYPE],
        credential_types: vec![],
    };
    Extensions(vec![Extension {
        extension_type: ExtensionType::REQUIRED_CAPABILITIES,
        extension_data: required.to_bytes().unwrap(),
    }])
}

/// §12.3: a GroupContextExtensions proposal is applied first, and "the new
/// extensions MUST be used when evaluating other proposals in this list".
/// An Add whose KeyPackage lacks a capability the old extensions require
/// is admitted once a proposal in the same list drops the requirement,
/// whichever comes first in the list, and an Add lacking a capability the
/// new extensions require is refused.
#[test]
fn new_extensions_govern_the_proposals_of_their_commit() {
    let mut rng = TestRng::new(30);
    let lacking = client(&mut rng, 9, &[], None);
    let add = || by(0, Proposal::Add(Box::new(lacking.kp.key_package.clone())));
    let gce = |e: Extensions| by(0, Proposal::GroupContextExtensions(e));

    let (mut required, _) = group(&mut rng, 2, &[KICK_TYPE]);
    required.core.context.extensions = requiring_kick();
    assert!(matches!(
        apply(&required, &[add()]).unwrap_err(),
        Error::Tree(TreeError::Capability(_))
    ));
    apply(&required, &[gce(Extensions::default()), add()]).unwrap();
    apply(&required, &[add(), gce(Extensions::default())]).unwrap();

    let (unrequired, _) = group(&mut rng, 2, &[KICK_TYPE]);
    apply(&unrequired, &[add()]).unwrap();
    assert!(matches!(
        apply(&unrequired, &[add(), gce(requiring_kick())]).unwrap_err(),
        Error::Tree(TreeError::Capability(_))
    ));

    // An add-on handler's leaf rules see the new extensions too: the Add
    // is refused by the handler, before the check of the resulting tree
    // would refuse it for not listing the new extension.
    let listed = Extensions(vec![Extension {
        extension_type: LISTED_TYPE,
        extension_data: vec![],
    }]);
    assert_eq!(
        apply(&unrequired, &[gce(listed), add()]).unwrap_err(),
        Error::Tree(TreeError::Rejected {
            leaf: LeafIndex(0),
            reason: "leaf does not list the listed type".into(),
        })
    );
}

/// §13.4: "the adding member MUST verify that the new member's LeafNode is
/// compatible with the group's extensions". With a non-default group
/// context extension in force, an Add of a KeyPackage whose capabilities
/// do not list it is refused, and one that lists it is admitted.
#[test]
fn an_add_must_support_the_group_context_extensions() {
    let mut rng = TestRng::new(31);
    let custom = ExtensionType(0xff00);
    let (mut state, _) = group(&mut rng, 2, &[]);
    for i in 0..2 {
        let mut leaf = state.tree().leaf(LeafIndex(i)).unwrap().clone();
        leaf.capabilities.extensions.push(custom);
        state
            .tree
            .set_node(LeafIndex(i).node(), Some(Node::Leaf(Box::new(leaf))))
            .unwrap();
    }
    state.core.context.extensions = Extensions(vec![Extension {
        extension_type: custom,
        extension_data: vec![],
    }]);
    let lacking = client(&mut rng, 9, &[], None);
    rejects(
        &state,
        &[by(0, Proposal::Add(Box::new(lacking.kp.key_package)))],
        Check::ExtensionNotSupported,
    );
    let listing = client_with(
        &mut rng,
        10,
        Capabilities {
            extensions: vec![custom],
            ..Capabilities::default()
        },
        None,
    );
    apply(
        &state,
        &[by(0, Proposal::Add(Box::new(listing.kp.key_package)))],
    )
    .unwrap();
}

/// §12.2, external commits: exactly one ExternalInit, at most one Remove,
/// any PSKs, and nothing else.
#[test]
fn rule_external_commit_proposals() {
    let mut rng = TestRng::new(13);
    let (state, _) = group(&mut rng, 3, &[]);
    let ext = |p| CommittedProposal {
        sender: Sender::NewMemberCommit,
        proposal: p,
        reference: None,
    };
    let init = || ext(Proposal::ExternalInit(alloc::vec![1; 32]));
    let external = |list: &[CommittedProposal]| apply_as(&state, list, Committer::External);
    assert!(
        external(&[init(), ext(Proposal::Remove(LeafIndex(1))), ext(psk(1, 32))])
            .unwrap()
            .path_required
    );
    for bad in [
        alloc::vec![],
        alloc::vec![init(), init()],
        alloc::vec![
            init(),
            ext(Proposal::Remove(LeafIndex(1))),
            ext(Proposal::Remove(LeafIndex(2)))
        ],
        alloc::vec![
            init(),
            ext(Proposal::GroupContextExtensions(Extensions::default()))
        ],
    ] {
        assert_eq!(
            external(&bad).unwrap_err(),
            Error::Check(Check::ExternalCommitProposals)
        );
    }
}

/// §11.2, §11.3: reinit and branch PSKs "MUST NOT be used in other
/// contexts" than a new group's first commit by a member of the old
/// group, whose Welcome the joiners check. In epoch 0, where
/// [`check_psk`] admits them, an external commit carrying one is refused
/// with [`Check::PskUsage`], by its joiner and by the members alike; a
/// member's commit carrying one is not.
#[test]
fn rule_no_linking_psk_in_an_external_commit() {
    let mut rng = TestRng::new(13);
    let (mut state, _) = group(&mut rng, 2, &[]);
    state.core.context.epoch = 0;
    let ext = |p| CommittedProposal {
        sender: Sender::NewMemberCommit,
        proposal: p,
        reference: None,
    };
    for usage in [ResumptionPskUsage::Reinit, ResumptionPskUsage::Branch] {
        let linking = Proposal::Psk(PreSharedKeyId {
            psk: Psk::Resumption {
                usage,
                psk_group_id: b"old".to_vec(),
                psk_epoch: 3,
            },
            psk_nonce: vec![7; 32],
        });
        assert_eq!(
            apply_as(
                &state,
                &[
                    ext(Proposal::ExternalInit(vec![1; 32])),
                    ext(linking.clone())
                ],
                Committer::External
            )
            .unwrap_err(),
            Error::Check(Check::PskUsage),
            "{usage:?}"
        );
        apply(&state, &[by(0, linking)]).unwrap();
    }
}

/// §12.4.3.2: the path leaf of an external commit removing a leaf meets
/// the criteria of an Update for that leaf, so it must not keep the
/// removed leaf's encryption key; a removed blank leaf is refused.
#[test]
fn rule_resync_leaf() {
    let mut rng = TestRng::new(19);
    let (state, _) = group(&mut rng, 2, &[]);
    let removed = state.tree().leaf(LeafIndex(1)).unwrap();
    let mut leaf = removed.clone();
    let check = crate::registry::LeafCheck {
        origin: crate::registry::LeafOrigin::ExternalCommit,
        now: 1,
        extensions: None,
    };
    assert_eq!(
        check_resync_leaf(&registry(), state.tree(), LeafIndex(1), &leaf, &check).unwrap_err(),
        Error::Check(Check::UpdateKeyUnchanged)
    );
    leaf.encryption_key[0] ^= 1;
    check_resync_leaf(&registry(), state.tree(), LeafIndex(1), &leaf, &check)
        .expect("a fresh key under the same credential succeeds the leaf");
    assert_eq!(
        check_resync_leaf(&registry(), state.tree(), LeafIndex(2), &leaf, &check).unwrap_err(),
        Error::Check(Check::RemoveBlank)
    );
}

/// §12.4.3.2: an external commit naming a proposal by reference is
/// refused even when the reference is in the cache, while a member's
/// commit resolves the same reference.
#[test]
fn rule_external_commit_by_reference() {
    let mut rng = TestRng::new(18);
    let (mut state, _) = group(&mut rng, 2, &[]);
    let reference = ProposalRef(vec![7; 32]);
    state.proposals.insert(
        reference.clone(),
        crate::state::CachedProposal {
            sender: Sender::Member(LeafIndex(1)),
            proposal: Proposal::Remove(LeafIndex(1)),
            arrival: 1,
        },
    );
    let commit = Commit {
        proposals: vec![ProposalOrRef::Reference(reference)],
        path: None,
    };
    assert_eq!(
        resolve_proposals(&registry(), &state, &commit, Committer::External).unwrap_err(),
        Error::Check(Check::ExternalCommitProposals)
    );
    let resolved = resolve_proposals(
        &registry(),
        &state,
        &commit,
        Committer::Member(LeafIndex(0)),
    )
    .unwrap();
    assert_eq!(resolved[0].proposal, Proposal::Remove(LeafIndex(1)));
}

/// A commit listing one cached proposal's reference twice is refused while
/// its references are resolved, so a long list of one large proposal
/// costs no more than the cache; two references to distinct proposals
/// resolve.
#[test]
fn rule_repeated_reference() {
    let mut rng = TestRng::new(19);
    let (mut state, _) = group(&mut rng, 3, &[]);
    let refs = [ProposalRef(vec![7; 32]), ProposalRef(vec![8; 32])];
    for (r, leaf) in refs.iter().zip([1, 2]) {
        state.proposals.insert(
            r.clone(),
            crate::state::CachedProposal {
                sender: Sender::Member(LeafIndex(leaf)),
                proposal: Proposal::Remove(LeafIndex(leaf)),
                arrival: leaf,
            },
        );
    }
    let resolve = |list: &[&ProposalRef]| {
        let commit = Commit {
            proposals: list
                .iter()
                .map(|r| ProposalOrRef::Reference((*r).clone()))
                .collect(),
            path: None,
        };
        resolve_proposals(
            &registry(),
            &state,
            &commit,
            Committer::Member(LeafIndex(0)),
        )
    };
    assert_eq!(resolve(&[&refs[0], &refs[1]]).unwrap().len(), 2);
    assert_eq!(
        resolve(&[&refs[0], &refs[1], &refs[0]]).unwrap_err(),
        Error::Check(Check::DuplicateProposalRef)
    );
}

/// §12.3: Updates, then Removes, then Adds in list order; an Add fills the
/// leftmost blank leaf, including one a Remove in the same commit freed.
#[test]
fn application_order() {
    let mut rng = TestRng::new(14);
    let (state, clients) = group(&mut rng, 4, &[]);
    let a = client(&mut rng, 20, &[], None);
    let b = client(&mut rng, 21, &[], None);
    let applied = apply(
        &state,
        &[
            by(0, Proposal::Add(Box::new(a.kp.key_package.clone()))),
            by(0, Proposal::Remove(LeafIndex(1))),
            by(2, update_leaf(&state, &clients, 2)),
            by(0, Proposal::Add(Box::new(b.kp.key_package.clone()))),
        ],
    )
    .unwrap();
    let at: Vec<u32> = applied.added.iter().map(|(l, _)| l.0).collect();
    assert_eq!(at, [1, 4]);
    assert_eq!(applied.removed, [LeafIndex(1)]);
    assert_eq!(
        applied.tree.leaf(LeafIndex(1)).unwrap().signature_key,
        a.kp.key_package.leaf_node.signature_key
    );
    assert!(matches!(
        applied.tree.leaf(LeafIndex(2)).unwrap().source,
        LeafNodeSourceData::Update
    ));
    assert!(applied.path_required);
}

/// §12.4: a path is required for an empty list and for Updates, Removes
/// and GroupContextExtensions, but not for Adds and PSKs alone; an add-on
/// type requires one by default.
#[test]
fn path_requirement() {
    let mut rng = TestRng::new(15);
    let (state, _) = group(&mut rng, 3, &[KICK_TYPE]);
    let a = client(&mut rng, 20, &[KICK_TYPE], None);
    assert!(apply(&state, &[]).unwrap().path_required);
    let add = by(0, Proposal::Add(Box::new(a.kp.key_package)));
    assert!(
        !apply(&state, &[add, by(0, psk(1, 32))])
            .unwrap()
            .path_required
    );
    assert!(
        apply(&state, &[by(0, Proposal::Remove(LeafIndex(2)))])
            .unwrap()
            .path_required
    );
    let kick = by(
        0,
        Proposal::Other {
            proposal_type: KICK_TYPE,
            body: 2u32.to_be_bytes().to_vec(),
        },
    );
    assert!(apply(&state, &[kick]).unwrap().path_required);
}

/// A registered add-on proposal type takes part in a commit: its handler
/// validates it and its effect lands in the resulting tree.
#[test]
fn add_on_proposal_is_applied() {
    let mut rng = TestRng::new(16);
    let (state, _) = group(&mut rng, 3, &[KICK_TYPE]);
    let kick = |leaf: u32| {
        by(
            0,
            Proposal::Other {
                proposal_type: KICK_TYPE,
                body: leaf.to_be_bytes().to_vec(),
            },
        )
    };
    let applied = apply(&state, &[kick(1)]).unwrap();
    assert!(applied.tree.leaf(LeafIndex(1)).is_none());
    let mut with_hole = state.clone();
    with_hole.tree.set_node(LeafIndex(1).node(), None).unwrap();
    rejects(
        &with_hole,
        &[kick(1)],
        Check::AddOnRule("kick of a blank leaf".into()),
    );
}

/// Builds the authenticated content of a commit by member 0. The
/// signature and confirmation tag are placeholders: the public half of
/// commit processing checks neither.
fn commit_content(state: &GroupState, commit: Commit) -> AuthenticatedContent {
    AuthenticatedContent {
        wire_format: WireFormat::PUBLIC_MESSAGE,
        content: FramedContent {
            group_id: state.context().group_id.clone(),
            epoch: state.epoch(),
            sender: Sender::Member(LeafIndex(0)),
            authenticated_data: vec![],
            content: Content::Commit(commit),
        },
        auth: FramedContentAuthData {
            signature: vec![0; 64],
            confirmation_tag: Some(vec![5; 32]),
        },
    }
}

/// The public half of commit processing advances the epoch, installs the
/// new tree with its hash and updates both transcript hashes; a commit
/// lacking a required path is refused.
#[test]
fn public_commit_processing() {
    let mut rng = TestRng::new(17);
    let (state, _) = group(&mut rng, 2, &[]);
    let a = client(&mut rng, 20, &[], None);
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let add = commit_content(
        &state,
        Commit {
            proposals: vec![ProposalOrRef::Proposal(Proposal::Add(Box::new(
                a.kp.key_package,
            )))],
            path: None,
        },
    );
    let pc = process_commit_public(&env, &state, &add).unwrap();
    assert_eq!(pc.context.epoch, state.epoch() + 1);
    assert_eq!(pc.tree.leaves().count(), 3);
    assert_eq!(pc.context.tree_hash, pc.tree.tree_hash(ops()).unwrap());
    let confirmed =
        protect::confirmed_transcript_hash(ops(), &state.core.interim_transcript_hash, &add)
            .unwrap();
    assert_eq!(pc.context.confirmed_transcript_hash, confirmed);
    assert_eq!(
        pc.interim_transcript_hash,
        protect::interim_transcript_hash(ops(), &confirmed, &[5; 32]).unwrap()
    );

    let remove = commit_content(
        &state,
        Commit {
            proposals: vec![ProposalOrRef::Proposal(Proposal::Remove(LeafIndex(1)))],
            path: None,
        },
    );
    assert_eq!(
        process_commit_public(&env, &state, &remove).unwrap_err(),
        Error::Check(Check::PathRequired)
    );
    let by_ref = commit_content(
        &state,
        Commit {
            proposals: vec![ProposalOrRef::Reference(ProposalRef(vec![9; 32]))],
            path: None,
        },
    );
    assert_eq!(
        process_commit_public(&env, &state, &by_ref).unwrap_err(),
        Error::Check(Check::UnknownProposal)
    );
}

/// RFC 9420 §7.6: "The length of the encrypted_path_secret vector MUST be
/// equal to the length of the resolution of the copath node (excluding new
/// leaf nodes)". Members and hubs both process a commit here, so each
/// refuses a path that has one ciphertext too few or too many for any of
/// its nodes, or that encrypts to the leaf its own Add adds, whichever
/// node the receiver sits below. The leaves to skip may come in any order.
#[test]
fn path_ciphertext_counts() {
    let mut rng = TestRng::new(23);
    let (state, clients) = group(&mut rng, 3, &[]);
    let newcomer = client(&mut rng, 9, &[], None);
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    // Leaf 0's filtered direct path is node 1 (copath: leaf 1) and the
    // root (copath: node 5, whose resolution is leaf 2 and the new leaf 3).
    let mut with_newcomer = state.tree().clone();
    let new_leaf = with_newcomer
        .add_leaf(newcomer.kp.key_package.leaf_node.clone())
        .unwrap();
    assert_eq!(new_leaf, LeafIndex(3));
    let mut path = |exclude: &[LeafIndex]| {
        let mut pending = treekem::new_path(
            ops(),
            &with_newcomer,
            LeafIndex(0),
            with_newcomer.leaf(LeafIndex(0)).unwrap().clone(),
            &mut rng,
        )
        .unwrap();
        let tbs = pending
            .leaf_signature_content(&state.context().group_id)
            .unwrap();
        pending.sign(ops().sign(&clients[0].sig, &tbs).unwrap());
        pending
            .encrypt(ops(), b"provisional context", exclude, &mut rng)
            .unwrap()
            .update_path
    };
    let process = |path: UpdatePath| {
        let commit = commit_content(
            &state,
            Commit {
                proposals: vec![ProposalOrRef::Proposal(Proposal::Add(Box::new(
                    newcomer.kp.key_package.clone(),
                )))],
                path: Some(path),
            },
        );
        process_commit_public(&env, &state, &commit).map(|_| ())
    };

    // Excluded leaves are skipped whatever order they come in: leaves 2
    // and 1, given descending, leave node 1's copath empty and the root's
    // copath only the new leaf.
    let counts = |path: &UpdatePath| {
        path.nodes
            .iter()
            .map(|n| n.encrypted_path_secret.len())
            .collect::<Vec<_>>()
    };
    assert_eq!(counts(&path(&[LeafIndex(2), LeafIndex(1)])), [0, 1]);

    let valid = path(&[new_leaf]);
    assert_eq!(
        valid
            .nodes
            .iter()
            .map(|n| n.encrypted_path_secret.len())
            .collect::<Vec<_>>(),
        [1, 1]
    );
    process(valid.clone()).unwrap();

    let refused = Err(Error::Check(Check::UpdatePathShape));
    assert_eq!(process(path(&[])), refused, "encrypted to the new leaf");
    for node in 0..valid.nodes.len() {
        let mut short = valid.clone();
        short.nodes[node].encrypted_path_secret.pop();
        assert_eq!(process(short), refused, "no ciphertext for node {node}");
        let mut long = valid.clone();
        let extra = long.nodes[node].encrypted_path_secret[0].clone();
        long.nodes[node].encrypted_path_secret.push(extra);
        assert_eq!(process(long), refused, "two ciphertexts for node {node}");
    }
}

/// RFC 9420 §5.1.2: a leaf's signature is verified with the group cipher
/// suite's signature scheme. An Update whose leaf carries a P-256 key and
/// a valid P-256 signature, in a group of an Ed25519 suite, is refused as
/// a bad leaf signature.
#[test]
fn leaf_signed_under_another_algorithm() {
    let mut rng = TestRng::new(24);
    let (state, _) = group(&mut rng, 2, &[]);
    let p256 = RustCryptoProvider
        .suite(CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256)
        .unwrap();
    let (sig, public) = p256.signature_key_pair(&mut rng).unwrap();
    let mut leaf = state.tree().leaf(LeafIndex(1)).unwrap().clone();
    let (_, encryption_key) = ops().kem_derive_key_pair(&[101; 32]).unwrap();
    leaf.encryption_key = encryption_key;
    leaf.signature_key = public;
    leaf.source = LeafNodeSourceData::Update;
    let tbs = leaf.tbs(&state.context().group_id, LeafIndex(1)).unwrap();
    let content = labeled::sign_content(crate::key_package::LEAF_NODE_LABEL, &tbs).unwrap();
    leaf.signature = p256.sign(&sig, &content).unwrap();
    assert_eq!(
        apply(&state, &[by(1, Proposal::Update(Box::new(leaf)))]).unwrap_err(),
        Error::Tree(TreeError::LeafSignature(LeafIndex(1)))
    );
}

/// Member 0's group over `state`, rebuilt from the parts it stores.
fn member_group(state: &GroupState, registry: &Registry) -> crate::group::Group {
    let mut store = BTreeMap::new();
    state.to_parts().unwrap().apply_to(&mut store);
    crate::group::Group::from_parts(store.iter().map(|(k, v)| (k, v.as_slice())), registry).unwrap()
}

/// A PrivateMessage of `content` that leaf `from` sends in `state`'s
/// epoch, signed with `sig`, its auth data then passed to `alter`. A
/// commit carries a placeholder confirmation tag before `alter` runs.
fn private_from(
    state: &GroupState,
    from: u32,
    sig: &SignaturePrivateKey,
    content: Content,
    alter: impl FnOnce(&mut FramedContentAuthData),
) -> crate::messages::MlsMessage {
    let is_commit = matches!(content, Content::Commit(_));
    let fc = FramedContent {
        group_id: state.context().group_id.clone(),
        epoch: state.epoch(),
        sender: Sender::Member(LeafIndex(from)),
        authenticated_data: vec![],
        content,
    };
    let tbs =
        protect::signature_content(WireFormat::PRIVATE_MESSAGE, &fc, state.context()).unwrap();
    let mut auth = FramedContentAuthData {
        signature: ops().sign(sig, &tbs).unwrap(),
        confirmation_tag: is_commit.then(|| vec![0; ops().hash_len()]),
    };
    alter(&mut auth);
    let epoch = &state.epochs[&state.epoch()];
    let (pm, _) = protect::protect_private(
        ops(),
        &fc,
        &auth,
        crate::padding::Padding::NONE,
        &epoch.secret_tree,
        epoch.keys.sender_data_secret.as_bytes(),
        None,
        &mut TestRng::new(u64::from(from)),
    )
    .unwrap();
    crate::messages::MlsMessage {
        version: ProtocolVersion::MLS10,
        body: crate::messages::MlsMessageBody::PrivateMessage(pm),
    }
}

/// RFC 9420 §6.3.1 and §12.1: a member checks the FramedContentAuthData
/// of a decrypted PrivateMessage. A proposal or application data whose
/// signature has a flipped bit is refused with `Signature`, and a commit
/// with a wrong confirmation tag with `ConfirmationTag`, each leaving the
/// member unchanged; the same proposal correctly signed is cached.
#[test]
fn private_messages_are_authenticated() {
    let mut rng = TestRng::new(25);
    let (state, clients) = group(&mut rng, 3, &[]);
    let newcomer = client(&mut rng, 9, &[], None);
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let mut member = member_group(&state, &registry);
    let before = member.state().clone();
    let flip = |auth: &mut FramedContentAuthData| auth.signature[0] ^= 1;
    let refused = |member: &mut crate::group::Group, message, check| {
        assert_eq!(
            member
                .process(&env, &message, &crate::group::NoPsks)
                .unwrap_err(),
            Error::Check(check)
        );
        assert_eq!(member.state(), &before);
    };

    let remove = Content::Proposal(Proposal::Remove(LeafIndex(2)));
    let forged = private_from(&state, 1, &clients[1].sig, remove.clone(), flip);
    refused(&mut member, forged, Check::Signature);
    let data = Content::Application(b"hello".to_vec());
    let forged = private_from(&state, 1, &clients[1].sig, data, flip);
    refused(&mut member, forged, Check::Signature);
    let add = Content::Commit(Commit {
        proposals: vec![ProposalOrRef::Proposal(Proposal::Add(Box::new(
            newcomer.kp.key_package,
        )))],
        path: None,
    });
    let mistagged = private_from(&state, 1, &clients[1].sig, add, |_| ());
    refused(&mut member, mistagged, Check::ConfirmationTag);

    let genuine = private_from(&state, 1, &clients[1].sig, remove, |_| ());
    assert!(matches!(
        member
            .process(&env, &genuine, &crate::group::NoPsks)
            .unwrap()
            .0,
        crate::group::Received::Proposal { .. }
    ));
}

/// RFC 9420 §6.3.2: the leaf a PrivateMessage's SenderData names must not
/// be blank. In a three-member group, whose tree has a fourth, blank
/// leaf, application data that decrypts with that leaf's ratchet is
/// refused with `SenderLeaf` and leaves the member, its secret tree
/// included, unchanged.
#[test]
fn blank_sender_leaf_is_refused() {
    let mut rng = TestRng::new(26);
    let (state, clients) = group(&mut rng, 3, &[]);
    assert!(state.tree().leaf(LeafIndex(3)).is_none());
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let mut member = member_group(&state, &registry);
    let before = member.state().clone();
    let message = private_from(
        &state,
        3,
        &clients[2].sig,
        Content::Application(b"hello".to_vec()),
        |_| (),
    );
    assert_eq!(
        member
            .process(&env, &message, &crate::group::NoPsks)
            .unwrap_err(),
        Error::Check(Check::SenderLeaf)
    );
    assert_eq!(member.state(), &before);
}

/// Re-signs `leaf` as member 0's leaf in `state`'s group, so that a test
/// changing a signed field breaks only the rule it targets.
fn resign_own_leaf(state: &GroupState, clients: &[Client], leaf: &mut LeafNode) {
    let tbs = leaf.tbs(&state.context().group_id, LeafIndex(0)).unwrap();
    let content = labeled::sign_content(crate::key_package::LEAF_NODE_LABEL, &tbs).unwrap();
    leaf.signature = ops().sign(&clients[0].sig, &content).unwrap();
}

/// Builds member 0's signed UpdatePath over `state`'s tree with `leaf` as
/// its new leaf: the leaf's encryption key and parent hash are replaced,
/// the rest of it is kept. The commit is taken to add no member.
fn own_path(
    state: &GroupState,
    clients: &[Client],
    leaf: LeafNode,
    rng: &mut TestRng,
) -> UpdatePath {
    own_path_signed(state, &clients[0].sig, leaf, rng)
}

/// [`own_path`] with the leaf signed by `sig`.
fn own_path_signed(
    state: &GroupState,
    sig: &SignaturePrivateKey,
    leaf: LeafNode,
    rng: &mut TestRng,
) -> UpdatePath {
    let mut pending = treekem::new_path(ops(), state.tree(), LeafIndex(0), leaf, rng).unwrap();
    let tbs = pending
        .leaf_signature_content(&state.context().group_id)
        .unwrap();
    pending.sign(ops().sign(sig, &tbs).unwrap());
    pending
        .encrypt(ops(), b"provisional context", &[], rng)
        .unwrap()
        .update_path
}

/// Runs the public half of processing member 0's commit of no proposals
/// with `path`.
fn process_own_path(state: &GroupState, path: UpdatePath) -> Result<()> {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let commit = commit_content(
        state,
        Commit {
            proposals: vec![],
            path: Some(path),
        },
    );
    process_commit_public(&env, state, &commit).map(|_| ())
}

/// RFC 9420 §12.4.2 steps 8 and §7.9.2: a receiver refuses a commit whose
/// UpdatePath leaf is not a valid commit leaf (wrong `leaf_node_source`,
/// wrong parent hash, bad signature, an extension or its own credential
/// type left out of its capabilities, or its old encryption key), or
/// whose path has the wrong number of nodes or a leaf or node key already
/// in the tree. The same path unchanged is accepted.
#[test]
fn commit_path_rules() {
    let mut rng = TestRng::new(29);
    let (state, clients) = group(&mut rng, 3, &[]);
    let current = state.tree().leaf(LeafIndex(0)).unwrap().clone();
    let valid = own_path(&state, &clients, current.clone(), &mut rng);
    process_own_path(&state, valid.clone()).unwrap();
    let refuses = |path: UpdatePath, want: Error, what: &str| {
        assert_eq!(process_own_path(&state, path).unwrap_err(), want, "{what}");
    };

    // §12.4.2: "Verify that the leaf_node_source field of the LeafNode is
    // set to commit."
    for source in [
        LeafNodeSourceData::Update,
        LeafNodeSourceData::KeyPackage(Lifetime {
            not_before: 0,
            not_after: crate::state::DEFAULT_MAX_LEAF_LIFETIME,
        }),
    ] {
        let mut path = valid.clone();
        path.leaf_node.source = source;
        resign_own_leaf(&state, &clients, &mut path.leaf_node);
        refuses(path, Error::Check(Check::LeafSource), "leaf source");
    }

    // §7.9.2: the leaf's parent hash must be the one the path implies.
    let mut path = valid.clone();
    let LeafNodeSourceData::Commit(parent_hash) = &mut path.leaf_node.source else {
        panic!("a new path leaf is a commit leaf")
    };
    parent_hash[0] ^= 1;
    resign_own_leaf(&state, &clients, &mut path.leaf_node);
    refuses(path, Error::Check(Check::ParentHash), "parent hash");

    // §7.3, via §12.4.2: the leaf's signature.
    let mut path = valid.clone();
    path.leaf_node.signature[0] ^= 1;
    refuses(
        path,
        Error::Tree(TreeError::LeafSignature(LeafIndex(0))),
        "signature",
    );

    // §7.2: a non-default leaf extension must be listed in capabilities.
    let mut leaf = current.clone();
    leaf.extensions.0.push(Extension {
        extension_type: ExtensionType(0xff01),
        extension_data: vec![],
    });
    refuses(
        own_path(&state, &clients, leaf, &mut rng),
        Error::Tree(TreeError::UnlistedExtension(LeafIndex(0))),
        "unlisted extension",
    );
    // §7.2: so must the leaf's own credential type.
    let mut leaf = current.clone();
    leaf.capabilities.credentials.clear();
    refuses(
        own_path(&state, &clients, leaf, &mut rng),
        Error::Tree(TreeError::CredentialType(LeafIndex(0))),
        "unlisted credential type",
    );

    // §12.4.2: "the encryption_key field of the LeafNode [must differ
    // from] the committer's current leaf node".
    let mut path = valid.clone();
    path.leaf_node.encryption_key = current.encryption_key.clone();
    resign_own_leaf(&state, &clients, &mut path.leaf_node);
    refuses(
        path,
        Error::Check(Check::UpdateKeyUnchanged),
        "same leaf key",
    );

    // §12.4.2: no public key in the UpdatePath may already be in the
    // tree, even the key of the committer's old parent, which the merge
    // replaces and so leaves the resulting tree's keys distinct. The path
    // is otherwise consistent, its parent hashes included.
    // Path keys come from the generator alone, so a clone of it gives the
    // same keys over either tree.
    let key = own_path(&state, &clients, current.clone(), &mut rng.clone()).nodes[0]
        .encryption_key
        .clone();
    let mut with_parent = state.clone();
    with_parent
        .tree
        .set_node(
            NodeIndex(1),
            Some(Node::Parent(Box::new(ParentNode {
                encryption_key: key.clone(),
                parent_hash: vec![],
                unmerged_leaves: vec![],
            }))),
        )
        .unwrap();
    let reusing = own_path(&with_parent, &clients, current.clone(), &mut rng.clone());
    assert_eq!(reusing.nodes[0].encryption_key, key);
    assert_eq!(
        process_own_path(&with_parent, reusing).unwrap_err(),
        Error::Check(Check::PathKeyReused),
        "reused key of a replaced node"
    );
    // So may the path's leaf key, which the merge puts at the leaf while
    // replacing the parent that held it.
    let key = own_path(&state, &clients, current.clone(), &mut rng.clone())
        .leaf_node
        .encryption_key;
    let mut with_parent = state.clone();
    with_parent
        .tree
        .set_node(
            NodeIndex(1),
            Some(Node::Parent(Box::new(ParentNode {
                encryption_key: key.clone(),
                parent_hash: vec![],
                unmerged_leaves: vec![],
            }))),
        )
        .unwrap();
    let reusing = own_path(&with_parent, &clients, current.clone(), &mut rng.clone());
    assert_eq!(reusing.leaf_node.encryption_key, key);
    assert_eq!(
        process_own_path(&with_parent, reusing).unwrap_err(),
        Error::Check(Check::PathKeyReused),
        "leaf key reusing the key of a replaced node"
    );

    // §7.3: a leaf's signature key is unique in the tree, so the path's
    // leaf may not take another member's, even signed with that member's
    // key. Only the check of the tree after the merge sees it.
    let mut leaf = current.clone();
    leaf.signature_key = state
        .tree()
        .leaf(LeafIndex(1))
        .unwrap()
        .signature_key
        .clone();
    refuses(
        own_path_signed(&state, &clients[1].sig, leaf, &mut rng),
        Error::Tree(TreeError::DuplicateSignatureKey(LeafIndex(1))),
        "another member's signature key",
    );

    // §7.5: one path node per node of the filtered direct path.
    let mut short = valid.clone();
    short.nodes.pop();
    refuses(short, Error::Check(Check::UpdatePathShape), "node missing");
    let mut long = valid.clone();
    long.nodes.push(valid.nodes[0].clone());
    refuses(long, Error::Check(Check::UpdatePathShape), "node added");
}

/// RFC 9420 §10: an Add whose KeyPackage leaf has a `leaf_node_source`
/// other than `key_package` is refused, even with both the leaf and the
/// KeyPackage signed over the changed source.
#[test]
fn key_package_leaf_source() {
    let mut rng = TestRng::new(31);
    let (state, _) = group(&mut rng, 2, &[]);
    let newcomer = client(&mut rng, 9, &[], None);
    for source in [
        LeafNodeSourceData::Update,
        LeafNodeSourceData::Commit(vec![0; 32]),
    ] {
        let mut kp = newcomer.kp.key_package.clone();
        kp.leaf_node.source = source;
        // A KeyPackage's leaf is verified as if at leaf 0.
        let tbs = kp
            .leaf_node
            .tbs(&state.context().group_id, LeafIndex(0))
            .unwrap();
        let content = labeled::sign_content(crate::key_package::LEAF_NODE_LABEL, &tbs).unwrap();
        kp.leaf_node.signature = ops().sign(&newcomer.sig, &content).unwrap();
        let content =
            labeled::sign_content(crate::key_package::KEY_PACKAGE_LABEL, &kp.tbs().unwrap())
                .unwrap();
        kp.signature = ops().sign(&newcomer.sig, &content).unwrap();
        rejects(
            &state,
            &[by(0, Proposal::Add(Box::new(kp)))],
            Check::LeafSource,
        );
    }
    apply(
        &state,
        &[by(0, Proposal::Add(Box::new(newcomer.kp.key_package)))],
    )
    .unwrap();
}

/// A KeyPackage of a fresh client whose leaf lives for `lifetime`.
fn key_package_living(lifetime: Lifetime) -> KeyPackage {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: lifetime.not_before,
    };
    let rng = &mut TestRng::new(28);
    let (sig, signature_key) = ops().signature_key_pair(rng).unwrap();
    let params = KeyPackageParams {
        cipher_suite: SUITE,
        credential: Credential::Basic {
            identity: alloc::vec![10],
        },
        signature_key,
        capabilities: Capabilities::default(),
        lifetime,
        leaf_extensions: Extensions::default(),
        extensions: Extensions::default(),
    };
    let step = create_key_package(&env, rng, params).unwrap();
    drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .unwrap()
    .key_package
}

/// A KeyPackage of cipher suite 3, whose leaf also lists the group's suite
/// 1; both use Ed25519, so it is signed and verifies as a suite-1 one
/// would.
fn key_package_of_suite_3() -> KeyPackage {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(32);
    let (sig, signature_key) = ops().signature_key_pair(rng).unwrap();
    let params = KeyPackageParams {
        cipher_suite: CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519,
        credential: Credential::Basic {
            identity: alloc::vec![11],
        },
        signature_key,
        capabilities: Capabilities {
            cipher_suites: alloc::vec![SUITE],
            ..Capabilities::default()
        },
        lifetime: Lifetime {
            not_before: 0,
            not_after: crate::state::DEFAULT_MAX_LEAF_LIFETIME,
        },
        leaf_extensions: Extensions::default(),
        extensions: Extensions::default(),
    };
    let step = create_key_package(&env, rng, params).unwrap();
    drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .unwrap()
    .key_package
}

/// The proposals of `state`'s group that break one of RFC 9420 §12.1's
/// rules for a proposal on its own, each with the error it is refused
/// with; member 1 (`clients[1]`) sends each, and `newcomer` is the subject
/// of the Add.
fn individually_invalid(
    state: &GroupState,
    clients: &[Client],
    newcomer: &Client,
) -> Vec<(&'static str, Proposal, Error)> {
    let mut forged = newcomer.kp.key_package.clone();
    forged.signature[0] ^= 1;
    let mut other_version = newcomer.kp.key_package.clone();
    other_version.version = ProtocolVersion(2);
    let not_yet = key_package_living(Lifetime {
        not_before: 10,
        not_after: 20,
    });
    let reinit_psk = Proposal::Psk(PreSharedKeyId {
        psk: Psk::Resumption {
            usage: ResumptionPskUsage::Reinit,
            psk_group_id: b"group".to_vec(),
            psk_epoch: 4,
        },
        psk_nonce: alloc::vec![0; 32],
    });
    let old_version = Proposal::ReInit(ReInit {
        group_id: b"g2".to_vec(),
        version: ProtocolVersion(0),
        cipher_suite: SUITE,
        extensions: Extensions::default(),
    });
    let mut same_key = state.tree().leaf(LeafIndex(1)).unwrap().clone();
    same_key.source = LeafNodeSourceData::Update;
    let mut bad_signature = update_leaf(state, clients, 1);
    if let Proposal::Update(l) = &mut bad_signature {
        l.signature[0] ^= 1;
    }
    let duplicated = Extension {
        extension_type: ExtensionType(0xff01),
        extension_data: vec![],
    };
    vec![
        (
            "an Add of a forged KeyPackage",
            Proposal::Add(Box::new(forged)),
            Error::Check(Check::KeyPackageSignature),
        ),
        (
            "an Add of a KeyPackage of another version",
            Proposal::Add(Box::new(other_version)),
            Error::Check(Check::KeyPackageSuite),
        ),
        (
            "an Add of a KeyPackage of another cipher suite",
            Proposal::Add(Box::new(key_package_of_suite_3())),
            Error::Check(Check::KeyPackageSuite),
        ),
        (
            "an Add of a KeyPackage not yet valid",
            Proposal::Add(Box::new(not_yet)),
            Error::Tree(TreeError::Lifetime(LeafIndex(0))),
        ),
        (
            "a Remove of a blank leaf",
            Proposal::Remove(LeafIndex(3)),
            Error::Check(Check::RemoveBlank),
        ),
        (
            "a PSK with a short nonce",
            psk(1, 5),
            Error::Check(Check::PskNonce),
        ),
        (
            "a reinit PSK outside a reinitialization",
            reinit_psk,
            Error::Check(Check::PskUsage),
        ),
        (
            "a ReInit to an older version",
            old_version,
            Error::Check(Check::ReInitVersion),
        ),
        (
            "an Update keeping its encryption key",
            Proposal::Update(Box::new(same_key)),
            Error::Check(Check::UpdateKeyUnchanged),
        ),
        (
            "an Update leaf of the commit source",
            update_leaf_from(state, clients, 1, LeafNodeSourceData::Commit(vec![0; 32])),
            Error::Check(Check::LeafSource),
        ),
        (
            "an Update leaf with a bad signature",
            bad_signature,
            Error::Tree(TreeError::LeafSignature(LeafIndex(1))),
        ),
        (
            "GroupContextExtensions listing a type twice",
            Proposal::GroupContextExtensions(Extensions(vec![
                duplicated.clone(),
                duplicated.clone(),
            ])),
            Error::Check(Check::DuplicateExtension),
        ),
        (
            "a ReInit listing an extension type twice",
            Proposal::ReInit(ReInit {
                group_id: b"g2".to_vec(),
                version: ProtocolVersion::MLS10,
                cipher_suite: SUITE,
                extensions: Extensions(vec![duplicated.clone(), duplicated]),
            }),
            Error::Check(Check::DuplicateExtension),
        ),
        (
            "a ReInit with a ratchet_tree, which no group context holds",
            Proposal::ReInit(ReInit {
                group_id: b"g2".to_vec(),
                version: ProtocolVersion::MLS10,
                cipher_suite: SUITE,
                extensions: Extensions(vec![Extension {
                    extension_type: ExtensionType::RATCHET_TREE,
                    extension_data: vec![],
                }]),
            }),
            Error::Check(Check::ExtensionPlacement),
        ),
        (
            "an add-on proposal its handler refuses",
            Proposal::Other {
                proposal_type: KICK_TYPE,
                body: 3u32.to_be_bytes().to_vec(),
            },
            Error::Check(Check::AddOnRule("kick of a blank leaf".into())),
        ),
    ]
}

/// RFC 9420 §12.1, OpenMLS #812 and #1550: a member checks each
/// proposal's own rules when it receives one, not only when a commit
/// covers it, and refuses an invalid one with the rule it breaks, leaving
/// itself unchanged. Member 1, the sender, would have learned the same
/// when framing it. The rules that depend on the rest of a commit's list
/// wait for the commit: an Add of a member's own signature key is cached,
/// since a Remove of that member may accompany it.
#[test]
fn invalid_proposals_are_refused_on_framing_and_receipt() {
    let mut rng = TestRng::new(27);
    let (state, clients) = group(&mut rng, 3, &[KICK_TYPE]);
    let newcomer = client(&mut rng, 9, &[], None);
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let mut member = member_group(&state, &registry);
    let before = member.state().clone();
    let mut sender_state = state.clone();
    sender_state.core.own_leaf = Some(LeafIndex(1));
    sender_state.private = Some(crate::treekem::PrivateTree::new(
        LeafIndex(1),
        clients[1].kp.private.encryption_key.clone(),
    ));
    let sender = member_group(&sender_state, &registry);

    for (what, proposal, error) in individually_invalid(&state, &clients, &newcomer) {
        assert_eq!(
            sender
                .frame_proposal(&env, proposal.clone(), WireFormat::PRIVATE_MESSAGE, vec![])
                .map(|_| ())
                .unwrap_err(),
            error,
            "framing {what}"
        );
        let message = private_from(
            &state,
            1,
            &clients[1].sig,
            Content::Proposal(proposal),
            |_| (),
        );
        assert_eq!(
            member
                .process(&env, &message, &crate::group::NoPsks)
                .unwrap_err(),
            error,
            "receiving {what}"
        );
        assert_eq!(member.state(), &before, "receiving {what}");
    }

    let own_key = state
        .tree()
        .leaf(LeafIndex(2))
        .unwrap()
        .signature_key
        .clone();
    let rejoin = client(&mut rng, 2, &[], Some((clients[2].sig.clone(), own_key)));
    let valid = [
        Proposal::Update(Box::new(match update_leaf(&state, &clients, 1) {
            Proposal::Update(l) => *l,
            _ => unreachable!("update_leaf makes an Update"),
        })),
        Proposal::Add(Box::new(newcomer.kp.key_package.clone())),
        Proposal::Add(Box::new(rejoin.kp.key_package.clone())),
        Proposal::Remove(LeafIndex(2)),
    ];
    for proposal in valid {
        let message = private_from(
            &state,
            1,
            &clients[1].sig,
            Content::Proposal(proposal),
            |_| (),
        );
        assert!(matches!(
            reload(&env, &before).process(&env, &message, &crate::group::NoPsks),
            Ok((crate::group::Received::Proposal { .. }, _))
        ));
    }
}

/// A group rebuilt from the parts of `state`, as a restart rebuilds it.
fn reload(env: &Env<'_>, state: &crate::state::GroupState) -> crate::group::Group {
    let parts = state.to_parts().expect("a group's state encodes");
    crate::group::Group::from_parts(
        parts.put.iter().map(|(k, v)| (k, v.as_slice())),
        env.registry,
    )
    .expect("a group's own parts rebuild it")
}

/// Builds member 0's UpdatePath over `tree` with `leaf` as its new leaf,
/// signed by `sig` over leaf index `at`, as a sender naming itself `at`
/// would sign it. emls builds paths only for a leaf in the tree, so the
/// path is built for leaf 0 and its leaf signed again.
fn path_as(
    state: &GroupState,
    tree: &PublicTree,
    sig: &SignaturePrivateKey,
    leaf: LeafNode,
    at: LeafIndex,
    rng: &mut TestRng,
) -> UpdatePath {
    let pending = treekem::new_path(ops(), tree, LeafIndex(0), leaf, rng).unwrap();
    let mut path = pending
        .encrypt(ops(), b"provisional context", &[], rng)
        .unwrap()
        .update_path;
    let tbs = path.leaf_node.tbs(&state.context().group_id, at).unwrap();
    let content = labeled::sign_content(crate::key_package::LEAF_NODE_LABEL, &tbs).unwrap();
    path.leaf_node.signature = ops().sign(sig, &content).unwrap();
    path
}

/// Runs the public half of processing `commit` sent by leaf `at`.
fn process_as(state: &GroupState, at: LeafIndex, commit: Commit) -> Result<PublicCommit> {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let mut content = commit_content(state, commit);
    content.content.sender = Sender::Member(at);
    process_commit_public(&env, state, &content)
}

/// RFC 9420 §6: a member sender's leaf index must be that of a member. A
/// commit from member 0 sent as leaf 2^31, whose node index wraps to leaf
/// 0's, is refused, as are its signature key lookup and an aliased Remove,
/// while the same commit from leaf 0 is accepted. With the alias, a commit
/// removing the committer and adding a victim would otherwise judge the
/// committer's path leaf as the victim's successor, so the committer
/// could put its own key under the victim's identity: the same commit
/// from leaf 0 is refused as removing its committer.
#[test]
fn a_sender_index_past_the_tree_is_refused() {
    let mut rng = TestRng::new(29);
    let (state, clients) = group(&mut rng, 3, &[]);
    let alias = LeafIndex(1 << 31);
    let current = state.tree().leaf(LeafIndex(0)).unwrap().clone();
    for (at, accepted) in [(LeafIndex(0), true), (alias, false)] {
        let path = path_as(
            &state,
            state.tree(),
            &clients[0].sig,
            current.clone(),
            at,
            &mut rng,
        );
        let commit = Commit {
            proposals: vec![],
            path: Some(path),
        };
        let result = process_as(&state, at, commit);
        if accepted {
            result.unwrap();
        } else {
            assert_eq!(result.unwrap_err(), Error::Check(Check::SenderLeaf));
        }
    }
    let mut content = commit_content(
        &state,
        Commit {
            proposals: vec![],
            path: None,
        },
    );
    content.content.sender = Sender::Member(alias);
    assert_eq!(
        sender_signature_key(&registry(), &state, &content).unwrap_err(),
        Error::Check(Check::SenderLeaf)
    );
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry(),
        now: 0,
    };
    assert!(
        check_proposal(
            &env,
            &state,
            Sender::Member(LeafIndex(1)),
            &Proposal::Remove(alias)
        )
        .is_err()
    );

    let victim = client(&mut rng, 77, &[], None);
    for at in [LeafIndex(0), alias] {
        let mut tree = state.tree().clone();
        tree.remove_leaf(LeafIndex(0)).unwrap();
        tree.add_leaf(victim.kp.key_package.leaf_node.clone())
            .unwrap();
        let mut leaf = victim.kp.key_package.leaf_node.clone();
        leaf.signature_key = current.signature_key.clone();
        let path = path_as(&state, &tree, &clients[0].sig, leaf, at, &mut rng);
        let commit = Commit {
            proposals: vec![
                ProposalOrRef::Proposal(Proposal::Remove(LeafIndex(0))),
                ProposalOrRef::Proposal(Proposal::Add(Box::new(victim.kp.key_package.clone()))),
            ],
            path: Some(path),
        };
        let want = if at == alias {
            Check::SenderLeaf
        } else {
            Check::CommitterRemoved
        };
        assert_eq!(
            process_as(&state, at, commit).unwrap_err(),
            Error::Check(want),
            "{at:?}"
        );
    }
}

/// A commit in a group at the largest epoch, which its creator may
/// choose, is refused with `LastEpoch` instead of overflowing; one epoch
/// earlier the commit is accepted and starts the largest epoch.
#[test]
fn a_commit_at_the_largest_epoch_is_refused() {
    let mut rng = TestRng::new(31);
    let (mut state, clients) = group(&mut rng, 2, &[]);
    let leaf = state.tree().leaf(LeafIndex(0)).unwrap().clone();
    let mut commit = |state: &GroupState| Commit {
        proposals: vec![],
        path: Some(path_as(
            state,
            state.tree(),
            &clients[0].sig,
            leaf.clone(),
            LeafIndex(0),
            &mut rng,
        )),
    };
    state.core.context.epoch = u64::MAX - 1;
    let accepted = process_as(&state, LeafIndex(0), commit(&state)).unwrap();
    assert_eq!(accepted.context.epoch, u64::MAX);
    state.core.context.epoch = u64::MAX;
    assert_eq!(
        process_as(&state, LeafIndex(0), commit(&state)).unwrap_err(),
        Error::Check(Check::LastEpoch)
    );
}

/// A commit whose UpdatePath carries a parent key that cannot be
/// encrypted to (X25519's all-zero point, RFC 9180 §7.1.4) is refused,
/// where the same path with its own keys is accepted: such a key in the
/// tree would fail every later commit encrypting to it.
#[test]
fn a_path_with_an_unusable_parent_key_is_refused() {
    let mut rng = TestRng::new(31);
    let (state, clients) = group(&mut rng, 3, &[]);
    let current = state.tree().leaf(LeafIndex(0)).unwrap().clone();
    let path = path_as(
        &state,
        state.tree(),
        &clients[0].sig,
        current,
        LeafIndex(0),
        &mut rng,
    );
    let commit = |path| Commit {
        proposals: vec![],
        path: Some(path),
    };
    process_as(&state, LeafIndex(0), commit(path.clone())).unwrap();
    let mut bad = path;
    bad.nodes[0].encryption_key = alloc::vec![0; 32];
    assert_eq!(
        process_as(&state, LeafIndex(0), commit(bad)).unwrap_err(),
        Error::Check(Check::UnusableKey)
    );
}

/// The duplicate-PSK rule costs a set lookup per proposal: among 100,000
/// distinct PSK proposals, a copy of the first placed last is found, and
/// without it the list passes the rule. Kept by a linear scan per
/// proposal, this list would take billions of comparisons.
#[test]
fn a_duplicate_psk_is_found_in_a_long_list() {
    let mut rng = TestRng::new(71);
    let (state, _) = group(&mut rng, 2, &[]);
    let distinct: Vec<CommittedProposal> = (0..100_000u32)
        .map(|i| {
            by(
                0,
                Proposal::Psk(PreSharedKeyId {
                    psk: Psk::External {
                        psk_id: i.to_be_bytes().to_vec(),
                    },
                    psk_nonce: vec![7; 32],
                }),
            )
        })
        .collect();
    let mut list = distinct.clone();
    list.push(distinct[0].clone());
    assert_eq!(
        check_list_rules(&registry(), &state, &list, Committer::Member(LeafIndex(0))),
        Err(Error::Check(Check::DuplicatePsk))
    );
    check_list_rules(
        &registry(),
        &state,
        &distinct,
        Committer::Member(LeafIndex(0)),
    )
    .expect("distinct PSKs pass the list rules");
}
