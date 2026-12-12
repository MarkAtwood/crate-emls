//! The fixture the fuzz targets share: a three-member group built once and
//! deterministically, a hub following it, valid messages to mutate, and a
//! Welcome with the KeyPackage it is for; and the group-evolution model
//! the `group` target runs ([`group`]).

pub mod group;

use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::hub::HubGroup;
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use std::sync::OnceLock;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// Everything a fuzz target starts from.
pub struct Fixture {
    /// The registry, with no add-ons.
    pub registry: &'static Registry,
    /// Alice's group (leaf 0), after the messages in `messages` were made
    /// but before she processed any of them.
    pub alice: Group,
    /// Alice's group's parts, to rebuild a copy from.
    alice_parts: Vec<(emls::state::PartKey, Vec<u8>)>,
    /// A hub following the group at the same point.
    pub hub: HubGroup,
    /// Valid encoded messages for Alice: application data, a proposal and
    /// a commit from Bob, each public and private where it applies.
    pub messages: Vec<Vec<u8>>,
    /// A valid encoded Welcome for `key_package`.
    pub welcome: Vec<u8>,
    /// The KeyPackage the Welcome is for, with its private keys.
    pub key_package: NewKeyPackage,
}

impl Fixture {
    /// The environment.
    pub fn env(&self) -> Env<'static> {
        Env {
            crypto: &RustCryptoProvider,
            registry: self.registry,
            now: 1,
        }
    }

    /// A copy of Alice's group to process with, rebuilt from her parts:
    /// `Group` is not `Clone`.
    pub fn alice_copy(&self) -> Group {
        Group::from_parts(
            self.alice_parts.iter().map(|(k, v)| (k, v.as_slice())),
            self.registry,
        )
        .expect("Alice's own parts rebuild her group")
    }
}

/// Reads the `parts` target's input: a sequence of `[key length][key]
/// [value length (2)][value]`, value lengths cut to the bytes left. Parts
/// whose key does not decode are dropped, and a truncated header ends it.
pub fn parse_parts(data: &[u8]) -> Vec<(emls::state::PartKey, Vec<u8>)> {
    let mut parts = Vec::new();
    let mut rest = data;
    while let [klen, tail @ ..] = rest {
        let k = usize::from(*klen);
        if tail.len() < k + 2 {
            break;
        }
        let (key, tail) = tail.split_at(k);
        let vlen = usize::from(u16::from_be_bytes([tail[0], tail[1]]));
        let tail = &tail[2..];
        let v = vlen.min(tail.len());
        let (value, tail) = tail.split_at(v);
        if let Ok(key) = emls::state::PartKey::from_bytes(key) {
            parts.push((key, value.to_vec()));
        }
        rest = tail;
    }
    parts
}

/// Loads and validates a decoded ratchet tree as the `decode` target
/// does, for the fixture's group and suite 1: `None` if it does not load
/// as a tree, else the validation's result. Its tree hash is computed too.
pub fn check_tree(
    registry: &Registry,
    t: &emls::messages::RatchetTree,
) -> Option<emls::Result<()>> {
    let tree = emls::tree::PublicTree::from_message(t).ok()?;
    let ops = ops();
    let result = tree.validate(
        ops,
        &emls::tree::LeafPolicy {
            group_id: b"fuzz",
            cipher_suite: SUITE,
            required: None,
            lifetime_at: None,
            max_lifetime: None,
            registry,
            check: emls::registry::LeafCheck {
                origin: emls::registry::LeafOrigin::Tree,
                now: 0,
                extensions: None,
            },
        },
    );
    let _ = tree.tree_hash(ops);
    Some(result.map_err(Into::into))
}

/// A registry with every add-on registered that needs no trust
/// configuration: emls-extensions, emls-semiprivate, emls-targeted and
/// emls-ratchet-tree-options. Messages decoded with it reach their wire
/// formats, proposals and extensions. emls-didwebvh and emls-x509 need a
/// verifier to register; [`round_trip_add_on`] reaches their parsers.
pub fn add_on_registry() -> &'static Registry {
    static REGISTRY: OnceLock<Registry> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut registry = Registry::new();
        emls_extensions::register(&mut registry, []);
        emls_semiprivate::register(&mut registry);
        emls_targeted::register(&mut registry);
        emls_ratchet_tree_options::register(&mut registry);
        registry
    })
}

/// Asserts that `bytes`, if they decode as a `T`, re-encode to exactly
/// themselves: the add-on encodings are canonical.
fn round_trip<T: emls_codec::Decode + Encode>(bytes: &[u8]) {
    if let Ok(value) = emls_codec::decode_exact::<T>(bytes) {
        assert_eq!(value.to_bytes().expect("a decoded value encodes"), bytes);
    }
}

/// Decodes `bytes` as the add-on type `which` selects (modulo their
/// number), the structures add-ons carry inside opaque fields, and
/// asserts the canonical round trip. Type 0 is a credential, which is
/// also read as an X.509 chain and as a did:webvh credential.
pub fn round_trip_add_on(which: u8, bytes: &[u8]) {
    use emls_extensions as ext;
    let types: [fn(&[u8]); 20] = [
        credential,
        round_trip::<ext::content::MessageRange>,
        round_trip::<ext::content::AppAck>,
        round_trip::<ext::content::MediaTypeList>,
        round_trip::<ext::content::ApplicationFraming>,
        round_trip::<ext::multi::MultiCredential>,
        round_trip::<ext::AppDataDictionary>,
        round_trip::<ext::ComponentsList>,
        round_trip::<ext::AppDataUpdate>,
        round_trip::<ext::AppEphemeral>,
        round_trip::<ext::WireFormats>,
        round_trip::<emls_semiprivate::ExternalReceiver>,
        round_trip::<emls_semiprivate::SemiPrivateMessage>,
        round_trip::<emls_targeted::TargetedMessage>,
        round_trip::<emls_ratchet_tree_options::RatchetTreeOption>,
        round_trip::<emls_ratchet_tree_options::DomainList>,
        round_trip::<emls_ratchet_tree_options::PartialGroupInfo>,
        round_trip::<emls_didwebvh::DidWebvhCredential>,
        round_trip::<emls_didwebvh::DidWebvhHeads>,
        |bytes| {
            let _ = emls_extensions::SafeAad::for_extensions(
                &emls::messages::Extensions::default(),
                bytes,
            );
        },
    ];
    types[usize::from(which) % types.len()](bytes);
}

/// Round-trips a credential, and reads an X.509 one as a chain: its
/// names, URIs and key binding.
fn credential(bytes: &[u8]) {
    round_trip::<emls::messages::Credential>(bytes);
    if let Ok(c) = emls_codec::decode_exact::<emls::messages::Credential>(bytes)
        && let Ok(Some(chain)) = emls_x509::X509Credential::from_credential(&c)
    {
        let _ = chain.identifiers();
        let _ = chain.uris();
        let _ = chain.check_binding(b"key");
    }
}

/// Reads the `didwebvh` target's input: a two-byte witness file length,
/// the witness file, then the log.
pub fn didwebvh_credential(data: &[u8]) -> Option<emls_didwebvh::DidWebvhCredential> {
    let [a, b, rest @ ..] = data else {
        return None;
    };
    let len = usize::from(u16::from_be_bytes([*a, *b])).min(rest.len());
    let (witness, log) = rest.split_at(len);
    Some(emls_didwebvh::DidWebvhCredential {
        did_log: log.to_vec(),
        witness_file: witness.to_vec(),
    })
}

/// The curated seeds of the `parts` target: Alice's parts in its input
/// format, `[key length][key][value length (2)][value]` per part, so the
/// fuzzer starts from a state that loads and reaches the round trip.
///
/// # Panics
///
/// Panics if a part's key or value is too long for that format.
pub fn parts_seeds(fixture: &Fixture) -> Vec<Vec<u8>> {
    let mut seed = Vec::new();
    for (key, value) in &fixture.alice_parts {
        let key = key.to_bytes();
        seed.push(u8::try_from(key.len()).expect("a part key fits a length byte"));
        seed.extend_from_slice(&key);
        let len = u16::try_from(value.len()).expect("a fixture part fits two length bytes");
        seed.extend_from_slice(&len.to_be_bytes());
        seed.extend_from_slice(value);
    }
    vec![seed]
}

/// The curated seeds of the `decode` target: each of the fixture's
/// messages without add-ons (kind byte 0) and with them (kind byte 2),
/// and Alice's ratchet tree (kind byte 1), whose leaf signatures verify,
/// so tree validation runs past the first leaf.
///
/// # Panics
///
/// Panics if Alice's ratchet tree does not encode.
pub fn decode_seeds(fixture: &Fixture) -> Vec<Vec<u8>> {
    let mut seeds: Vec<Vec<u8>> = fixture
        .messages
        .iter()
        .chain([&fixture.welcome])
        .flat_map(|m| [[&[0][..], m].concat(), [&[2][..], m].concat()])
        .collect();
    let tree = fixture
        .alice
        .state()
        .tree()
        .to_message()
        .to_bytes()
        .expect("Alice's tree encodes");
    seeds.push([&[1][..], &tree].concat());
    seeds
}

/// The curated seeds of the `didwebvh` target: the logs, and witness
/// files, of the DIF interoperability fixtures, valid and refused, in
/// the target's input format, by fixture path.
///
/// # Panics
///
/// Panics if the fixtures cannot be read, or a witness file is too long
/// for the format.
pub fn didwebvh_seeds() -> Vec<(String, Vec<u8>)> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../crates/emls-didwebvh-verify/tests/fixtures/dif");
    let mut seeds = Vec::new();
    let mut cases: Vec<_> = std::fs::read_dir(&root)
        .expect("reads the DIF fixtures")
        .map(|e| e.expect("reads an entry").path())
        .filter(|p| p.is_dir())
        .collect();
    cases.sort();
    for case in cases {
        let mut sources: Vec<_> = std::fs::read_dir(&case)
            .expect("reads a case")
            .map(|e| e.expect("reads an entry").path())
            .collect();
        sources.sort();
        for dir in sources {
            let log = std::fs::read(dir.join("did.jsonl")).expect("reads a log");
            let witness = std::fs::read(dir.join("did-witness.json")).unwrap_or_default();
            let len = u16::try_from(witness.len()).expect("a witness file fits the format");
            let name = dir
                .strip_prefix(&root)
                .expect("under the root")
                .to_string_lossy()
                .replace('/', "-");
            seeds.push((name, [&len.to_be_bytes()[..], &witness, &log].concat()));
        }
    }
    seeds
}

/// Returns the fixture, building it on first use.
pub fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(build)
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements suite 1")
}

/// A KeyPackage for `name` and its signature key.
fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    name: &str,
) -> (NewKeyPackage, SignaturePrivateKey) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: Credential::Basic {
                identity: name.as_bytes().to_vec(),
            },
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("starts");
    let kp = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("completes");
    (kp, sig)
}

/// Builds the fixture.
fn build() -> Fixture {
    let registry: &'static Registry = Box::leak(Box::new(Registry::new()));
    let env = Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    };
    let rng = &mut TestRng::new(0xF022);
    let (alice_sig, alice_pub) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"fuzz".to_vec(),
            cipher_suite: SUITE,
            credential: Credential::Basic {
                identity: b"alice".to_vec(),
            },
            signature_key: alice_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .expect("starts");
    let alice_signer = KeySigner {
        ops: ops(),
        key: &alice_sig,
    };
    let mut alice = drive(step, &env, rng, &alice_signer)
        .expect("creates")
        .group;
    let (bob_kp, bob_sig) = key_package(&env, rng, "bob");
    let (carol_kp, _) = key_package(&env, rng, "carol");
    let options = CommitOptions {
        proposals: vec![
            Proposal::Add(Box::new(bob_kp.key_package.clone())),
            Proposal::Add(Box::new(carol_kp.key_package.clone())),
        ],
        ..CommitOptions::default()
    };
    let out = drive(
        alice.commit(&env, rng, options, &NoPsks).expect("starts"),
        &env,
        rng,
        &alice_signer,
    )
    .expect("commits");
    let _ = alice.merge(out.staged).expect("merges");
    let welcome_message = out.welcome.expect("a Welcome");
    let MlsMessageBody::Welcome(welcome) = &welcome_message.body else {
        unreachable!("a commit with adds produces a Welcome")
    };
    let mut bob = Group::join(
        &env,
        welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("joins")
    .group;
    let gi = drive(
        alice
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("frames"),
        &env,
        rng,
        &alice_signer,
    )
    .expect("signs");
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");

    let bob_signer = KeySigner {
        ops: ops(),
        key: &bob_sig,
    };
    let mut messages = Vec::new();
    let mut push = |m: &MlsMessage| messages.push(m.to_bytes().expect("encodes"));
    // Application data first: once Bob holds a proposal, he must commit
    // before he sends any (RFC 9420 §12.4).
    let unsigned = bob
        .frame_application(&env, b"data".to_vec(), b"aad".to_vec())
        .expect("frames");
    let signature =
        emls::step::Signer::sign(&bob_signer, &unsigned.request().content).expect("signs");
    push(
        &bob.send(&env, rng, unsigned, signature, 8)
            .expect("sends")
            .message,
    );
    for wire_format in [WireFormat::PUBLIC_MESSAGE, WireFormat::PRIVATE_MESSAGE] {
        let unsigned = bob
            .frame_proposal(
                &env,
                Proposal::Remove(LeafIndex(2)),
                wire_format,
                b"aad".to_vec(),
            )
            .expect("frames");
        let signature =
            emls::step::Signer::sign(&bob_signer, &unsigned.request().content).expect("signs");
        push(
            &bob.send(&env, rng, unsigned, signature, 8)
                .expect("sends")
                .message,
        );
        let options = CommitOptions {
            wire_format,
            include_cached: false,
            ..CommitOptions::default()
        };
        let commit = drive(
            bob.commit(&env, rng, options, &NoPsks).expect("starts"),
            &env,
            rng,
            &bob_signer,
        )
        .expect("commits");
        push(&commit.message);
    }

    let welcome = welcome_message.to_bytes().expect("encodes");
    let alice_parts = alice.state().to_parts().expect("encodes").put;
    Fixture {
        registry,
        alice,
        alice_parts,
        hub,
        messages,
        welcome,
        key_package: carol_kp,
    }
}

/// Applies `data` to one of `seeds` as a mutation: the first byte picks the
/// seed, and the rest are XORed onto it from a position the next two bytes
/// give. Inputs too short to pick a seed return `None`.
pub fn mutate(seeds: &[Vec<u8>], data: &[u8]) -> Option<Vec<u8>> {
    let (&pick, rest) = data.split_first()?;
    let mut out = seeds.get(usize::from(pick) % seeds.len())?.clone();
    let (at, mask) = match rest {
        [hi, lo, mask @ ..] => (usize::from(u16::from_be_bytes([*hi, *lo])), mask),
        _ => (0, rest),
    };
    if out.is_empty() {
        return Some(out);
    }
    for (i, m) in mask.iter().enumerate() {
        let n = out.len();
        out[(at + i) % n] ^= m;
    }
    Some(out)
}
