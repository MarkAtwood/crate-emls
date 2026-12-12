//! Ratchet tree options, source domains and PartialGroupInfo: encodings
//! round-trip, tree URLs are checked against the group's domains, and a
//! hub rebuilds and verifies a committer's GroupInfo from its partial
//! form.

use emls::Env;
use emls::Error;
use emls::error::Check;
use emls::group::{CommitOptions, CreateParams, Group, NoPsks};
use emls::hub::{HubGroup, Verdict};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extension, ExtensionType, Extensions, GroupInfo,
    Lifetime, MlsMessage, MlsMessageBody, Proposal, ProtocolVersion,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_ratchet_tree_options::{
    DomainList, PARTIAL_GROUP_INFO, PartialGroupInfo, RATCHET_TREE_SOURCE_DOMAINS,
    RatchetTreeExtension, RatchetTreeOption, RatchetTreePresence, check_tree_url,
};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// A registry with the add-on.
fn registry() -> Registry {
    let mut registry = Registry::new();
    emls_ratchet_tree_options::register(&mut registry);
    registry
}

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// Alice's one-member group with context `extensions`.
fn create(
    env: &Env<'_>,
    rng: &mut TestRng,
    extensions: Extensions,
) -> emls::Result<(Group, SignaturePrivateKey)> {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"rto".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: Capabilities {
                extensions: vec![RATCHET_TREE_SOURCE_DOMAINS],
                ..Capabilities::default()
            },
            lifetime: Lifetime {
                not_before: 0,
                not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
            },
            leaf_extensions: Extensions::default(),
            extensions,
            policy: Policy::default(),
        },
    )?;
    let group = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )?
    .group;
    Ok((group, sig))
}

/// Alice's signed GroupInfo for her current epoch. Signing a GroupInfo
/// draws no randomness, so the generator is a fixed one.
fn group_info(
    env: &Env<'_>,
    group: &Group,
    sig: &SignaturePrivateKey,
    with_tree: bool,
) -> GroupInfo {
    drive(
        group
            .frame_group_info(
                env,
                if with_tree {
                    emls::group::RatchetTreeExtension::Included
                } else {
                    emls::group::RatchetTreeExtension::Omitted
                },
            )
            .expect("frames"),
        env,
        &mut TestRng::new(0),
        &KeySigner {
            ops: ops(),
            key: sig,
        },
    )
    .expect("signs")
}

/// Every representation round-trips through its encoding.
#[test]
fn ratchet_tree_options_round_trip() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(1);
    let (alice, _) = create(&env, rng, Extensions::default()).expect("creates");
    for option in [
        RatchetTreeOption::Full(alice.state().tree().to_message()),
        RatchetTreeOption::HttpsUrl(b"https://trees.example/g/1".to_vec()),
        RatchetTreeOption::OutOfBand,
        RatchetTreeOption::DistributionService,
    ] {
        let bytes = option.to_bytes().expect("encodes");
        assert_eq!(
            decode_exact::<RatchetTreeOption>(&bytes).expect("decodes"),
            option
        );
    }
    assert!(decode_exact::<RatchetTreeOption>(&[0]).is_err());
}

/// Tree URLs must be `https:`, without user information, and, when the
/// group lists source domains, on one of them; a group cannot list none.
#[test]
fn tree_urls_follow_the_source_domains() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(2);
    let (open, _) = create(&env, rng, Extensions::default()).expect("creates");
    assert!(check_tree_url(open.state().context(), b"https://anywhere.example/t").is_ok());
    assert_eq!(
        check_tree_url(open.state().context(), b"http://anywhere.example/t"),
        Err(emls::Error::Check(emls::error::Check::AddOnRule(
            "a ratchet tree URL must use https".into()
        )))
    );

    let domains = DomainList(vec![b"trees.example".to_vec()]);
    let (limited, _) = create(
        &env,
        rng,
        Extensions(vec![domains.to_extension().expect("encodes")]),
    )
    .expect("creates");
    let context = limited.state().context();
    for ok in [
        &b"https://trees.example/g"[..],
        b"HTTPS://Trees.Example:8443/g?x",
        b"https://trees.example",
    ] {
        assert!(
            check_tree_url(context, ok).is_ok(),
            "{}",
            String::from_utf8_lossy(ok)
        );
    }
    for bad in [
        &b"https://other.example/g"[..],
        b"https://trees.example.evil/g",
        b"https://user@trees.example/g",
        b"https:///g",
        b"ftp://trees.example/g",
    ] {
        assert!(
            matches!(
                check_tree_url(context, bad),
                Err(Error::Check(Check::AddOnRule(_)))
            ),
            "{}",
            String::from_utf8_lossy(bad)
        );
    }

    let empty = DomainList(Vec::new()).to_extension().expect("encodes");
    assert!(matches!(
        create(&env, rng, Extensions(vec![empty])).expect_err("refused"),
        Error::Check(Check::AddOnRule(_))
    ));
}

/// A hub that follows a group rebuilds the committer's GroupInfo, with or
/// without the tree, from its partial form sent as an MLSMessage, against
/// the staged commit's new state before applying it, and keeps it; it
/// refuses a wrong signature or a presence that contradicts the previous
/// epoch while the commit can still be refused.
#[test]
fn hubs_rebuild_partial_group_infos() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(3);
    let (mut alice, sig) = create(&env, rng, Extensions::default()).expect("creates");
    let (mut hub, _) = HubGroup::from_group_info(
        &env,
        &group_info(&env, &alice, &sig, true),
        None,
        Policy::default(),
    )
    .expect("follows");
    let mut previous_had_tree = true;

    for with_tree in [true, false, true] {
        let (bob_sig, bob_pub) = ops().signature_key_pair(rng).expect("key generation");
        let step = create_key_package(
            &env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: credential("bob"),
                signature_key: bob_pub,
                capabilities: Capabilities::default(),
                lifetime: Lifetime {
                    not_before: 0,
                    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
                },
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("starts");
        let kp = drive(
            step,
            &env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &bob_sig,
            },
        )
        .expect("creates");
        let options = CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package))],
            ..CommitOptions::default()
        };
        let signer = KeySigner {
            ops: ops(),
            key: &sig,
        };
        let out = drive(
            alice.commit(&env, rng, options, &NoPsks).expect("starts"),
            &env,
            rng,
            &signer,
        )
        .expect("commits");
        let _ = alice.merge(out.staged).expect("merges");
        let gi = group_info(&env, &alice, &sig, with_tree);
        assert!(
            gi.extensions
                .0
                .last()
                .is_some_and(|e| e.extension_type == ExtensionType::RATCHET_TREE)
                == with_tree,
            "the core puts ratchet_tree last"
        );

        let partial =
            PartialGroupInfo::from_group_info(&gi, extension(previous_had_tree)).expect("partial");
        assert_eq!(
            partial.ratchet_tree_presence,
            match (previous_had_tree, with_tree) {
                (false, false) => RatchetTreePresence::NoRatchetTree,
                (true, true) => RatchetTreePresence::Present,
                (true, false) => RatchetTreePresence::Removed,
                (false, true) => RatchetTreePresence::Added,
            }
        );
        let message = MlsMessage {
            version: ProtocolVersion::MLS10,
            body: MlsMessageBody::Other {
                wire_format: PARTIAL_GROUP_INFO,
                body: partial.to_bytes().expect("encodes"),
            },
        };
        let message: MlsMessage = registry
            .decode(&message.to_bytes().expect("encodes"))
            .expect("decodes");
        let MlsMessageBody::Other { body, .. } = &message.body else {
            panic!("an add-on body")
        };
        let received: PartialGroupInfo = decode_exact(body).expect("decodes");

        let mut staged = hub.validate(&env, &out.message, None).expect("valid");
        let Verdict::Commit { committer, .. } = staged.verdict else {
            panic!("a commit")
        };
        let next = staged.state().expect("a commit's new state");
        assert!(matches!(
            received.reconstruct(ops(), next, committer, extension(!previous_had_tree)),
            Err(Error::Check(Check::AddOnRule(_)))
        ));
        let mut forged = received.clone();
        forged.signature[0] ^= 1;
        assert_eq!(
            forged
                .reconstruct(ops(), next, committer, extension(previous_had_tree))
                .expect_err("forged"),
            Error::Check(Check::GroupInfoSignature)
        );
        let rebuilt = received
            .reconstruct(ops(), next, committer, extension(previous_had_tree))
            .expect("rebuilds");
        assert_eq!(rebuilt, gi);
        let mut other_epoch = rebuilt.clone();
        other_epoch.group_context.epoch += 1;
        assert_eq!(
            staged
                .set_group_info(&env, other_epoch)
                .expect_err("another epoch's"),
            Error::Check(Check::GroupInfoMismatch)
        );
        staged.set_group_info(&env, rebuilt).expect("the commit's");
        let _ = hub.apply(staged).expect("applies");
        assert_eq!(hub.state().group_info(), Some(&gi));
        previous_had_tree = with_tree;
    }
}

/// A PartialGroupInfo that carries `ratchet_tree` is refused, and a
/// GroupInfo whose `ratchet_tree` is not its last extension has no partial
/// form.
#[test]
fn ratchet_tree_placement_is_enforced() {
    let registry = registry();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(4);
    let (alice, sig) = create(&env, rng, Extensions::default()).expect("creates");
    let mut gi = group_info(&env, &alice, &sig, true);
    let tree = gi.extensions.0.pop().expect("the tree is last");
    let other = Extension {
        extension_type: ExtensionType(0xff00),
        extension_data: Vec::new(),
    };
    let misplaced = GroupInfo {
        extensions: Extensions(vec![tree.clone(), other]),
        ..gi.clone()
    };
    assert!(matches!(
        PartialGroupInfo::from_group_info(&misplaced, RatchetTreeExtension::Included),
        Err(Error::Check(Check::AddOnRule(_)))
    ));

    let with_tree = PartialGroupInfo {
        ratchet_tree_presence: RatchetTreePresence::Present,
        group_info_extensions: Extensions(vec![tree]),
        signature: Vec::new(),
    };
    assert!(decode_exact::<PartialGroupInfo>(&with_tree.to_bytes().expect("encodes")).is_err());
}

/// The tree option for a GroupInfo that carries the tree if `included`.
fn extension(included: bool) -> RatchetTreeExtension {
    if included {
        RatchetTreeExtension::Included
    } else {
        RatchetTreeExtension::Omitted
    }
}
