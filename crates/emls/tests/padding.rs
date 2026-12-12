//! A member pads a PrivateMessage by a byte count or by a scheme that
//! derives the count from the content's length (RFC 9420 §6.3.1, §15.1),
//! and receivers read it whatever the scheme.

extern crate alloc;

mod common;

use common::{Member, agree, commit, deliver, ops, three};
use emls::Env;
use emls::group::{CommitOptions, Received};
use emls::messages::{MlsMessage, MlsMessageBody, WireFormat};
use emls::padding::Padding;
use emls::registry::Registry;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The length of the AEAD tag of the tests' suite, AES-128-GCM.
const TAG_LEN: usize = 16;

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Sends `data` from `member` padded by `padding`, persisting the send.
fn send_padded(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    data: &[u8],
    padding: Padding,
) -> MlsMessage {
    let unsigned = member
        .group
        .frame_application(env, data.to_vec(), Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, padding)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    sent.message
}

/// Returns the length of a PrivateMessage's ciphertext.
#[track_caller]
fn ciphertext_len(m: &MlsMessage) -> usize {
    let MlsMessageBody::PrivateMessage(pm) = &m.body else {
        panic!("expected a PrivateMessage")
    };
    pm.ciphertext.len()
}

/// Each scheme pads a message's content by what [`Padding::padding_len`]
/// gives for the content's length, which an unpadded message of the same
/// data reveals, and the receiver reads the data whatever the padding.
#[test]
fn schemes_pad_by_the_content_length() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1090);
    let [mut alice, mut bob, _] = three(&env, rng);
    for n in [0, 1, 30, 100, 255, 1000, 5000] {
        let data = vec![7; n];
        let plain = send_padded(&env, rng, &mut alice, &data, Padding::NONE);
        let content_len = ciphertext_len(&plain) - TAG_LEN;
        for padding in [
            Padding::NONE,
            Padding::Bytes(13),
            Padding::StepFunction,
            Padding::Padme,
        ] {
            let m = send_padded(&env, rng, &mut alice, &data, padding);
            assert_eq!(
                ciphertext_len(&m),
                ciphertext_len(&plain) + padding.padding_len(content_len),
                "{padding:?}, {n} bytes"
            );
            match deliver(&env, &mut bob, &m) {
                Received::Application { data: got, .. } => assert_eq!(got, data),
                other => panic!("expected application data, got {other:?}"),
            }
        }
    }
}

/// A commit sent as a PrivateMessage with a scheme's padding is followed
/// by every member, and an explicit byte count still pads by exactly that
/// count.
#[test]
fn padded_commits_are_followed() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1091);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let mut lengths = Vec::new();
    for padding in [
        Padding::NONE,
        Padding::Bytes(100),
        Padding::StepFunction,
        Padding::Padme,
    ] {
        let (m, _) = commit(
            &env,
            rng,
            &mut alice,
            CommitOptions {
                wire_format: WireFormat::PRIVATE_MESSAGE,
                padding,
                ..CommitOptions::default()
            },
        );
        lengths.push(ciphertext_len(&m));
        deliver(&env, &mut bob, &m);
        deliver(&env, &mut carol, &m);
        agree(&env, &[&alice, &bob, &carol]);
    }
    // Every commit here is a path-only commit in a three-member group, so
    // the unpadded ones are equally long.
    assert_eq!(lengths[1], lengths[0] + 100);
    let content_len = lengths[0] - TAG_LEN;
    assert_eq!(
        lengths[2],
        lengths[0] + Padding::StepFunction.padding_len(content_len)
    );
    assert_eq!(
        lengths[3],
        lengths[0] + Padding::Padme.padding_len(content_len)
    );
}
