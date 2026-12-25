//! What emls refuses to sign, before it asks for the signature: leaves
//! whose capabilities list RFC 9420's default types (§7.2), GREASE values
//! where an unknown value makes receivers refuse the message (§13.5), and
//! a KeyPackage outside its lifetime in a proposal or commit it sends
//! (§7.3), whatever the group's lifetime policy for received leaves.

extern crate alloc;

mod common;

use common::{MAX_LIFETIME, SUITE, create, credential, ops};
use emls::group::{CommitOptions, CreateParams, ExternalJoinParams, Group, LeafChange, NoPsks};
use emls::hub::HubGroup;
use emls::key_package::{KeyPackageParams, LifetimePolicy, create_key_package};
use emls::messages::{
    Capabilities, Credential, CredentialType, Extension, ExtensionType, Extensions, ExternalSender,
    Lifetime, Proposal, ProposalType, RequiredCapabilities, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::TreeError;
use emls::{Check, Env, Error};
use emls_codec::Encode;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The error for a default type listed in capabilities.
const DEFAULT_LISTED: Error = Error::Check(Check::DefaultCapability);

/// The error for a GREASE value where GREASE may not be sent.
const GREASE_SENT: Error = Error::Check(Check::GreaseValue);

/// A GREASE extension type.
const GREASE_EXTENSION: ExtensionType = ExtensionType(0x0a0a);

/// The test environment, at time 1.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Capabilities that list a default proposal type, and ones that list a
/// default extension type.
fn listing_defaults() -> [Capabilities; 2] {
    [
        Capabilities {
            proposals: vec![ProposalType::ADD],
            ..Capabilities::default()
        },
        Capabilities {
            extensions: vec![ExtensionType::RATCHET_TREE],
            ..Capabilities::default()
        },
    ]
}

/// A credential of a GREASE type.
fn grease_credential() -> Credential {
    Credential::Other {
        credential_type: CredentialType(0x1a1a),
        body: vec![0],
    }
}

/// Starts a KeyPackage for `credential` listing `capabilities`, valid
/// during `lifetime`.
fn start_key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    credential: Credential,
    capabilities: Capabilities,
    lifetime: Lifetime,
) -> emls::Result<Step> {
    let (_, public) = ops().signature_key_pair(rng).expect("key generation");
    create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential,
            signature_key: public,
            capabilities,
            lifetime,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .map(|_| Step)
}

/// A started operation; what it waits for does not matter here.
#[derive(Debug, PartialEq, Eq)]
struct Step;

/// Starts creating a group whose creator has `credential` and
/// `capabilities` and whose context carries `context`.
fn start_group(
    env: &Env<'_>,
    rng: &mut TestRng,
    credential: Credential,
    capabilities: Capabilities,
    context: Extensions,
) -> emls::Result<Step> {
    let (_, public) = ops().signature_key_pair(rng).expect("key generation");
    Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"signed".to_vec(),
            cipher_suite: SUITE,
            credential,
            signature_key: public,
            capabilities,
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: context,
            policy: Policy::default(),
        },
    )
    .map(|_| Step)
}

/// A context or GroupContextExtensions list with one extension of type
/// `ty`.
fn one(ty: ExtensionType) -> Extensions {
    Extensions(vec![Extension {
        extension_type: ty,
        extension_data: vec![0],
    }])
}

/// RFC 9420 §7.2: the default proposal and extension types "MUST NOT be
/// listed". A KeyPackage, a new group's leaf, an external joiner's leaf,
/// a commit's path leaf and an Update leaf listing one are refused.
#[test]
fn leaves_do_not_list_default_types() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let alice = create(&env, rng, b"defaults", "alice", Extensions::default());
    let gi = common::group_info(&env, &alice, true);
    for caps in listing_defaults() {
        let kp = start_key_package(&env, rng, credential("bob"), caps.clone(), MAX_LIFETIME);
        assert_eq!(kp, Err(DEFAULT_LISTED), "KeyPackage {caps:?}");
        let created = start_group(
            &env,
            rng,
            credential("carol"),
            caps.clone(),
            Extensions::default(),
        );
        assert_eq!(created, Err(DEFAULT_LISTED), "group {caps:?}");
        let (_, public) = ops().signature_key_pair(rng).expect("key generation");
        let joined = Group::join_external(
            &env,
            rng,
            &gi,
            None,
            ExternalJoinParams {
                credential: credential("dave"),
                signature_key: public,
                capabilities: caps.clone(),
                leaf_extensions: Extensions::default(),
                resync: None,
                authenticated_data: Vec::new(),
                policy: Policy::default(),
                pending: Vec::new(),
                psks: Vec::new(),
                encryption_key_seed: None,
                first_path_secret: None,
                external_init: None,
                proposals: Vec::new(),
            },
            &NoPsks,
        )
        .map(|_| ());
        assert_eq!(joined, Err(DEFAULT_LISTED), "external join {caps:?}");
        let change = || LeafChange {
            capabilities: Some(caps.clone()),
            ..LeafChange::default()
        };
        let committed = alice
            .group
            .commit(
                &env,
                rng,
                CommitOptions {
                    leaf: Some(change()),
                    ..CommitOptions::default()
                },
                &NoPsks,
            )
            .map(|_| ());
        assert_eq!(committed, Err(DEFAULT_LISTED), "commit {caps:?}");
        let updated = alice
            .group
            .frame_update(&env, rng, change(), WireFormat::PUBLIC_MESSAGE, Vec::new())
            .map(|_| ());
        assert_eq!(updated, Err(DEFAULT_LISTED), "Update {caps:?}");
    }
}

/// RFC 9420 §13.5: "GREASE values MUST NOT be sent in the following
/// fields": a credential's type, in a KeyPackage, a new group's leaf or a
/// commit's path leaf; a proposal's type; a new group's context
/// extensions; and a GroupContextExtensions proposal's extensions, framed
/// by a member or a hub or committed by value. Listing GREASE values in
/// capabilities stays allowed.
#[test]
fn grease_is_not_sent_where_receivers_refuse_unknown_values() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let lists_grease = Capabilities {
        extensions: vec![GREASE_EXTENSION],
        credentials: vec![CredentialType::BASIC, CredentialType(0x1a1a)],
        proposals: vec![ProposalType(0x2a2a)],
        ..Capabilities::default()
    };
    start_key_package(
        &env,
        rng,
        credential("bob"),
        lists_grease.clone(),
        MAX_LIFETIME,
    )
    .expect("capabilities may list GREASE values");
    let kp = start_key_package(
        &env,
        rng,
        grease_credential(),
        lists_grease.clone(),
        MAX_LIFETIME,
    );
    assert_eq!(kp, Err(GREASE_SENT), "KeyPackage credential");
    let created = start_group(
        &env,
        rng,
        grease_credential(),
        lists_grease.clone(),
        Extensions::default(),
    );
    assert_eq!(created, Err(GREASE_SENT), "group credential");
    let created = start_group(
        &env,
        rng,
        credential("carol"),
        lists_grease.clone(),
        one(GREASE_EXTENSION),
    );
    assert_eq!(created, Err(GREASE_SENT), "group context");

    // Alice's leaf lists the GREASE types, as every leaf would need to for
    // a group context carrying one.
    let (_, hub_key) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: hub_key,
        credential: credential("hub"),
    }];
    let (alice_sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"grease".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: lists_grease,
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions(vec![Extension {
                extension_type: ExtensionType::EXTERNAL_SENDERS,
                extension_data: senders.to_bytes().expect("encodes"),
            }]),
            policy: Policy::default(),
        },
    )
    .expect("starts");
    let alice = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice_sig,
        },
    )
    .expect("creates")
    .group;
    let grease_proposal = Proposal::Other {
        proposal_type: ProposalType(0x2a2a),
        body: Vec::new(),
    };
    let grease_context = Proposal::GroupContextExtensions(one(GREASE_EXTENSION));
    for proposal in [grease_proposal, grease_context.clone()] {
        let framed = alice
            .frame_proposal(
                &env,
                proposal.clone(),
                WireFormat::PUBLIC_MESSAGE,
                Vec::new(),
            )
            .map(|_| ());
        assert_eq!(framed, Err(GREASE_SENT), "{proposal:?}");
    }
    let committed = alice
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![grease_context.clone()],
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .map(|_| ());
    assert_eq!(committed, Err(GREASE_SENT), "committed by value");
    let gi = drive(
        alice
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("frames"),
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice_sig,
        },
    )
    .expect("signs");
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let framed = hub
        .frame_proposal(&env, 0, grease_context, Vec::new())
        .map(|_| ());
    assert_eq!(framed, Err(GREASE_SENT), "hub");

    let change = LeafChange {
        credential: Some(grease_credential()),
        ..LeafChange::default()
    };
    let committed = alice
        .commit(
            &env,
            rng,
            CommitOptions {
                leaf: Some(change),
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .map(|_| ());
    assert_eq!(committed, Err(GREASE_SENT), "path leaf credential");
}

/// A GroupContextExtensions proposal a member frames lists each type
/// once (§13.4).
#[test]
fn a_framed_group_context_extensions_proposal_lists_each_type_once() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let alice = create(&env, rng, b"twice", "alice", Extensions::default());
    let required = Extension {
        extension_type: ExtensionType::REQUIRED_CAPABILITIES,
        extension_data: emls::messages::RequiredCapabilities::default()
            .to_bytes()
            .expect("encodes"),
    };
    let twice = Extensions(vec![required.clone(), required]);
    let framed = alice
        .group
        .frame_proposal(
            &env,
            Proposal::GroupContextExtensions(twice),
            WireFormat::PUBLIC_MESSAGE,
            Vec::new(),
        )
        .map(|_| ());
    assert_eq!(framed, Err(Error::Check(Check::DuplicateExtension)));
}

/// RFC 9420 §7.3: "If the LeafNode appears in a message being sent by
/// the client, e.g., a Proposal or a Commit, then the client MUST verify
/// that the current time is within the range of the lifetime field." A
/// member refuses to propose or commit by value the Add of a KeyPackage
/// that is not yet valid or no longer valid, and so does a hub; one that
/// is valid is accepted. A caller that chooses [`LifetimePolicy::Skip`],
/// because it supplies no real time, takes the check upon itself.
#[test]
fn a_sender_checks_the_lifetime_of_key_packages_it_sends() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(4);
    let (_, hub_key) = ops().signature_key_pair(rng).expect("key generation");
    let senders = vec![ExternalSender {
        signature_key: hub_key,
        credential: credential("hub"),
    }];
    let mut alice = create(
        &env,
        rng,
        b"lifetime",
        "alice",
        Extensions(vec![Extension {
            extension_type: ExtensionType::EXTERNAL_SENDERS,
            extension_data: senders.to_bytes().expect("encodes"),
        }]),
    );
    let gi = common::group_info(&env, &alice, true);
    let later = Lifetime {
        not_before: 100,
        not_after: 200,
    };
    let ended = Lifetime {
        not_before: 0,
        not_after: 0,
    };
    let skip = Policy {
        lifetime: LifetimePolicy::Skip,
        ..Policy::default()
    };
    // Made at time 0, so the one that has ended since was valid then.
    let made = Env { now: 0, ..env };
    for lifetime in [later, ended] {
        let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
        let step = create_key_package(
            &made,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: credential("bob"),
                signature_key: public,
                capabilities: Capabilities::default(),
                lifetime,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("starts");
        let bob = drive(
            step,
            &made,
            rng,
            &KeySigner {
                ops: ops(),
                key: &sig,
            },
        )
        .expect("a KeyPackage outside its lifetime now is made all the same");
        let add = Proposal::Add(Box::new(bob.key_package));
        let outside = Error::Tree(TreeError::Lifetime(emls::tree::LeafIndex(0)));
        for policy in [Policy::default(), skip] {
            let expected = if policy == skip {
                Ok(())
            } else {
                Err(outside.clone())
            };
            let changes = alice.group.set_policy(policy).expect("sets the policy");
            alice.persist(&changes, env.registry);
            let framed = alice
                .group
                .frame_proposal(&env, add.clone(), WireFormat::PUBLIC_MESSAGE, Vec::new())
                .map(|_| ());
            assert_eq!(framed, expected, "proposed {lifetime:?} under {policy:?}");
            let committed = alice
                .group
                .commit(
                    &env,
                    rng,
                    CommitOptions {
                        proposals: vec![add.clone()],
                        ..CommitOptions::default()
                    },
                    &NoPsks,
                )
                .map(|_| ());
            assert_eq!(
                committed, expected,
                "committed {lifetime:?} under {policy:?}"
            );
            let (hub, _) = HubGroup::from_group_info(&env, &gi, None, policy).expect("follows");
            let framed = hub
                .frame_proposal(&env, 0, add.clone(), Vec::new())
                .map(|_| ());
            assert_eq!(framed, expected, "hub {lifetime:?} under {policy:?}");
        }
    }

    let changes = alice
        .group
        .set_policy(Policy::default())
        .expect("sets the policy");
    alice.persist(&changes, env.registry);
    let (carol, _) = common::key_package(&env, rng, "carol");
    common::commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(carol.key_package))],
            ..CommitOptions::default()
        },
    );
}

/// Context extensions whose bodies carry a GREASE value: a
/// `required_capabilities` with one in each of its three lists, and an
/// `external_senders` list whose second entry's credential has a GREASE
/// type.
fn grease_inside_context_extensions() -> Vec<Extensions> {
    let required = |caps: RequiredCapabilities| {
        Extensions(vec![Extension {
            extension_type: ExtensionType::REQUIRED_CAPABILITIES,
            extension_data: caps.to_bytes().expect("encodes"),
        }])
    };
    let (_, hub_key) = ops()
        .signature_key_pair(&mut TestRng::new(5))
        .expect("key generation");
    let senders = vec![
        ExternalSender {
            signature_key: hub_key.clone(),
            credential: credential("hub"),
        },
        ExternalSender {
            signature_key: hub_key,
            credential: grease_credential(),
        },
    ];
    vec![
        required(RequiredCapabilities {
            extension_types: vec![GREASE_EXTENSION],
            ..RequiredCapabilities::default()
        }),
        required(RequiredCapabilities {
            proposal_types: vec![ProposalType(0x2a2a)],
            ..RequiredCapabilities::default()
        }),
        required(RequiredCapabilities {
            credential_types: vec![CredentialType(0x1a1a)],
            ..RequiredCapabilities::default()
        }),
        Extensions(vec![Extension {
            extension_type: ExtensionType::EXTERNAL_SENDERS,
            extension_data: senders.to_bytes().expect("encodes"),
        }]),
    ]
}

/// RFC 9420 §13.5: GREASE values "MUST only appear in the fields listed
/// above". A `required_capabilities` list or an external sender's
/// credential type is not among them, so a new group's context, and a
/// GroupContextExtensions proposal framed by a member or a hub or
/// committed by value, carrying one there is refused; the same
/// extensions without GREASE are accepted.
#[test]
fn grease_is_not_sent_inside_context_extensions() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(4);
    let lists_grease = Capabilities {
        extensions: vec![GREASE_EXTENSION],
        credentials: vec![CredentialType::BASIC, CredentialType(0x1a1a)],
        proposals: vec![ProposalType(0x2a2a)],
        ..Capabilities::default()
    };
    let plain = Extensions(vec![Extension {
        extension_type: ExtensionType::REQUIRED_CAPABILITIES,
        extension_data: RequiredCapabilities {
            credential_types: vec![CredentialType::BASIC],
            ..RequiredCapabilities::default()
        }
        .to_bytes()
        .expect("encodes"),
    }]);
    let created = start_group(
        &env,
        rng,
        credential("carol"),
        lists_grease.clone(),
        plain.clone(),
    );
    assert_eq!(created, Ok(Step), "without GREASE");
    let (_, hub_key) = ops().signature_key_pair(rng).expect("key generation");
    let hub_listed = Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: vec![ExternalSender {
            signature_key: hub_key,
            credential: credential("hub"),
        }]
        .to_bytes()
        .expect("encodes"),
    }]);
    let member = create(&env, rng, b"inside", "alice", hub_listed);
    let gi = common::group_info(&env, &member, true);
    let alice = member.group;
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let framed = hub
        .frame_proposal(
            &env,
            0,
            Proposal::GroupContextExtensions(plain.clone()),
            Vec::new(),
        )
        .map(|_| ());
    assert_eq!(framed, Ok(()), "hub without GREASE");
    for context in grease_inside_context_extensions() {
        let created = start_group(
            &env,
            rng,
            credential("carol"),
            lists_grease.clone(),
            context.clone(),
        );
        assert_eq!(created, Err(GREASE_SENT), "group context {context:?}");
        let proposal = Proposal::GroupContextExtensions(context.clone());
        let framed = alice
            .frame_proposal(
                &env,
                proposal.clone(),
                WireFormat::PUBLIC_MESSAGE,
                Vec::new(),
            )
            .map(|_| ());
        assert_eq!(framed, Err(GREASE_SENT), "framed {context:?}");
        let framed = hub
            .frame_proposal(&env, 0, proposal.clone(), Vec::new())
            .map(|_| ());
        assert_eq!(framed, Err(GREASE_SENT), "hub {context:?}");
        let committed = alice
            .commit(
                &env,
                rng,
                CommitOptions {
                    proposals: vec![proposal],
                    ..CommitOptions::default()
                },
                &NoPsks,
            )
            .map(|_| ());
        assert_eq!(committed, Err(GREASE_SENT), "committed {context:?}");
    }
}
