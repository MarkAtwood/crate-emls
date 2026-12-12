//! Joining from a corrupted Welcome never panics, and any Welcome that is
//! accepted yields exactly the group the original Welcome does.
#![no_main]

use emls::group::{Group, JoinInput, NoPsks};
use emls::messages::{MlsMessage, MlsMessageBody};
use emls::state::Policy;
use emls_codec::decode_exact_with;
use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

/// Joins from `bytes` with the fixture's KeyPackage.
fn join(bytes: &[u8]) -> Option<Group> {
    let fixture = emls_fuzz::fixture();
    let message = decode_exact_with::<MlsMessage>(bytes, fixture.registry).ok()?;
    let MlsMessageBody::Welcome(welcome) = &message.body else {
        return None;
    };
    Group::join(
        &fixture.env(),
        welcome,
        JoinInput {
            key_package: &fixture.key_package.key_package,
            private: &fixture.key_package.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .ok()
    .map(|j| j.group)
}

fuzz_target!(|data: &[u8]| {
    static REFERENCE: OnceLock<Group> = OnceLock::new();
    let fixture = emls_fuzz::fixture();
    let reference =
        REFERENCE.get_or_init(|| join(&fixture.welcome).expect("the fixture's Welcome joins"));
    let Some(bytes) = emls_fuzz::mutate(core::slice::from_ref(&fixture.welcome), data) else {
        return;
    };
    if let Some(group) = join(&bytes) {
        assert!(
            group == *reference,
            "a corrupted Welcome produced a different group"
        );
    }
});
