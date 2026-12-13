//! Tests of the binding API as a foreign caller sees it: through the
//! exported functions and objects, with a store and signers implemented
//! outside the crate.
#![expect(
    clippy::disallowed_types,
    reason = "the test store is shared with the bindings, which require Sync"
)]

use emls_uniffi::{
    CallbackError, ChangeSet, ChangeWriter, CommitOptions, Credential, CredentialRules,
    DEFAULT_CIPHER_SUITE, EmlsError, ExternalJoinParams, Group, GroupEvent, GroupPolicy, KeySigner,
    LeafParams, Lifetime, Padding, Part, Received, SELF_REMOVE_PROPOSAL, Sender, SentApplication,
    Signer, WireFormat, create_group, create_key_package, default_policy, join_group,
    join_group_external, load_group, welcome_key_package_refs,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

/// The time every operation runs at.
const NOW: u64 = 1_800_000_000;

/// The stored parts of one group, by key.
type Parts = BTreeMap<Vec<u8>, Vec<u8>>;

/// An in-memory store of every group's parts, applying change sets as a
/// database would, and recording the events written with them.
#[derive(Default)]
struct MemoryStore {
    /// The parts of each group, by group ID.
    groups: Mutex<BTreeMap<Vec<u8>, Parts>>,
    /// Every event written, in order.
    events: Mutex<Vec<GroupEvent>>,
    /// Whether writes fail.
    failing: Mutex<bool>,
}

impl MemoryStore {
    /// Returns the stored parts of `group_id`.
    fn parts(&self, group_id: &[u8]) -> Vec<Part> {
        self.groups
            .lock()
            .unwrap()
            .get(group_id)
            .map(|parts| {
                parts
                    .iter()
                    .map(|(key, value)| Part {
                        key: key.clone(),
                        value: value.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Returns the last event written.
    fn last_event(&self) -> GroupEvent {
        self.events
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("an event was written")
    }

    /// Makes writes fail, or succeed again.
    fn set_failing(&self, failing: bool) {
        *self.failing.lock().unwrap() = failing;
    }
}

impl ChangeWriter for MemoryStore {
    fn write(&self, changes: ChangeSet, event: GroupEvent) -> Result<(), CallbackError> {
        if *self.failing.lock().unwrap() {
            return Err(CallbackError::Failed {
                reason: "disk full".into(),
            });
        }
        let mut groups = self.groups.lock().unwrap();
        if changes.create && groups.contains_key(&changes.group_id) {
            return Err(CallbackError::AlreadyExists);
        }
        let parts = groups.entry(changes.group_id.clone()).or_default();
        if changes.replace {
            parts.clear();
        }
        for change in changes.changes {
            match change.value {
                Some(value) => parts.insert(change.key, value),
                None => parts.remove(&change.key),
            };
        }
        if parts.is_empty() {
            groups.remove(&changes.group_id);
        }
        self.events.lock().unwrap().push(event);
        Ok(())
    }
}

/// A signer that always fails.
struct BrokenSigner {
    /// Whether the failure is transient (`Unavailable`), not permanent.
    transient: bool,
}

impl Signer for BrokenSigner {
    fn sign(&self, _: Vec<u8>) -> Result<Vec<u8>, CallbackError> {
        let reason = "key unavailable".into();
        Err(if self.transient {
            CallbackError::Unavailable { reason }
        } else {
            CallbackError::Failed { reason }
        })
    }

    fn public_key(&self) -> Result<Option<Vec<u8>>, CallbackError> {
        Ok(None)
    }
}

/// A signer implemented outside the crate, as a Kotlin one would be: it
/// signs with `key` and reports `reported` as its public key, which need
/// not be `key`'s.
struct ForeignSigner {
    /// The key it signs with.
    key: Arc<KeySigner>,
    /// The public key it reports.
    reported: Option<Vec<u8>>,
}

impl Signer for ForeignSigner {
    fn sign(&self, content: Vec<u8>) -> Result<Vec<u8>, CallbackError> {
        self.key.sign(content)
    }

    fn public_key(&self) -> Result<Option<Vec<u8>>, CallbackError> {
        Ok(self.reported.clone())
    }
}

/// A client: its signer and store.
struct Client {
    /// The client's name, its basic credential.
    name: &'static str,
    /// Its signer.
    signer: Arc<KeySigner>,
    /// Its store.
    store: Arc<MemoryStore>,
}

impl Client {
    /// Creates a client with a fresh signature key.
    fn new(name: &'static str) -> Self {
        Self {
            name,
            signer: KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported"),
            store: Arc::default(),
        }
    }

    /// Returns the leaf parameters of the client, supporting SelfRemove.
    fn leaf(&self) -> LeafParams {
        LeafParams {
            cipher_suite: DEFAULT_CIPHER_SUITE,
            credential: Credential::Basic {
                identity: self.name.as_bytes().to_vec(),
            },
            signature_key: self.signer.signature_key(),
            capabilities: emls_uniffi::Capabilities {
                proposals: vec![SELF_REMOVE_PROPOSAL],
                ..Default::default()
            },
            lifetime: Lifetime {
                not_before: NOW - 3600,
                not_after: NOW + 30 * 86_400,
            },
        }
    }

    /// Returns the client's signer as a trait object.
    fn signer(&self) -> Arc<dyn Signer> {
        self.signer.clone()
    }

    /// Returns the client's store as a writer.
    fn writer(&self) -> Arc<dyn ChangeWriter> {
        self.store.clone()
    }

    /// Asserts that the client's store holds exactly the parts of `group`.
    #[track_caller]
    fn assert_stored(&self, group: &Group) {
        let mut expected = group.parts().expect("the group encodes");
        expected.sort_by(|a, b| a.key.cmp(&b.key));
        assert_eq!(self.store.parts(&group.group_id()), expected);
    }

    /// Sends application data and returns the message.
    fn send(&self, group: &Group, data: &[u8]) -> Vec<u8> {
        self.send_reporting(group, data).message
    }

    /// Sends application data and returns what sending reported.
    fn send_reporting(&self, group: &Group, data: &[u8]) -> SentApplication {
        group
            .send_application(
                NOW,
                data.to_vec(),
                Vec::new(),
                None,
                self.signer(),
                self.writer(),
            )
            .expect("the client sends in its group")
    }

    /// Processes a message.
    fn process(&self, group: &Group, message: &[u8]) -> Received {
        group
            .process(NOW, message.to_vec(), self.writer())
            .expect("the client processes the message")
    }
}

/// Commit options with a PublicMessage commit and the defaults otherwise.
fn options() -> CommitOptions {
    CommitOptions {
        add: Vec::new(),
        remove: Vec::new(),
        include_cached: true,
        force_path: true,
        wire_format: WireFormat::PublicMessage,
        ratchet_tree_in_welcome: true,
        welcome_per_joiner: false,
        authenticated_data: Vec::new(),
        padding: None,
    }
}

/// Creates Alice's group and adds Bob through a KeyPackage and Welcome.
fn alice_and_bob(alice: &Client, bob: &Client) -> (Arc<Group>, Arc<Group>) {
    let alice_group = create_group(
        NOW,
        b"group".to_vec(),
        alice.leaf(),
        default_policy(),
        CredentialRules::unverified(),
        alice.signer(),
        alice.writer(),
    )
    .expect("Alice creates her group");
    let kp = create_key_package(NOW, bob.leaf(), CredentialRules::unverified(), bob.signer())
        .expect("Bob's KeyPackage is created");
    let commit = alice_group
        .commit(
            NOW,
            CommitOptions {
                add: vec![kp.key_package.clone()],
                ..options()
            },
            alice.signer(),
            alice.writer(),
        )
        .expect("Alice commits Bob's Add");
    assert_eq!(
        alice.store.last_event(),
        GroupEvent::CommitStaged {
            commit: commit.commit.clone(),
            welcome: commit.welcome.clone(),
            joiner_welcomes: Vec::new(),
        }
    );
    alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    let welcome = commit.welcome.expect("an Add makes a Welcome");
    assert_eq!(
        welcome_key_package_refs(welcome.clone()).expect("the Welcome decodes"),
        vec![kp.reference.clone()]
    );
    let joined = join_group(
        NOW,
        welcome,
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        CredentialRules::unverified(),
        bob.writer(),
    )
    .expect("Bob joins");
    assert_eq!(joined.consumed_key_package, Some(kp.reference));
    (alice_group, joined.group)
}

/// Alice and Bob exchange application messages, each reported with its
/// sender and generation; a Bob reloaded from the parts his writer stored
/// commits an update that Alice follows, after which both share the epoch
/// authenticator and exported secrets, and each store holds exactly the
/// group's parts.
#[test]
fn members_exchange_messages_commit_and_reload_from_stored_parts() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);
    assert_eq!(bob_group.epoch(), 1);
    assert_eq!(
        alice_group.epoch_authenticator(),
        bob_group.epoch_authenticator()
    );

    for expected in 0..2 {
        let hello = alice.send_reporting(&alice_group, b"hello bob");
        assert_eq!(hello.generation, expected);
        assert_eq!(
            alice.store.last_event(),
            GroupEvent::MessageSent {
                message: hello.message.clone(),
                generation: Some(expected),
            }
        );
        match bob.process(&bob_group, &hello.message) {
            Received::Application {
                data,
                sender,
                generation,
                ..
            } => {
                assert_eq!(data, b"hello bob");
                assert_eq!(sender, alice_group.own_leaf());
                assert_eq!(generation, Some(expected));
            }
            other => panic!("expected application data, got {other:?}"),
        }
    }
    let reply = bob.send(&bob_group, b"hello alice");
    assert!(matches!(
        alice.process(&alice_group, &reply),
        Received::Application { data, .. } if data == b"hello alice"
    ));
    alice.assert_stored(&alice_group);
    bob.assert_stored(&bob_group);

    // Bob restarts: the group comes back from what the writer stored.
    let bob_group = load_group(bob.store.parts(b"group"), CredentialRules::unverified())
        .expect("Bob's stored group loads");
    let update = bob_group
        .commit(NOW, options(), bob.signer(), bob.writer())
        .expect("Bob commits an update");
    bob_group
        .merge(update.staged, bob.writer())
        .expect("Bob merges his update");
    assert!(matches!(
        alice.process(&alice_group, &update.commit),
        Received::Commit { epoch: 2, ref uncommitted, .. } if uncommitted.is_empty()
    ));
    assert_eq!(bob_group.epoch(), 2);
    assert_eq!(
        alice_group.epoch_authenticator(),
        bob_group.epoch_authenticator()
    );
    assert_eq!(
        alice_group
            .export_secret(b"label".to_vec(), b"ctx".to_vec(), 32)
            .expect("32 bytes are in range"),
        bob_group
            .export_secret(b"label".to_vec(), b"ctx".to_vec(), 32)
            .expect("32 bytes are in range")
    );
    let after = bob.send(&bob_group, b"after the update");
    assert!(matches!(
        alice.process(&alice_group, &after),
        Received::Application { epoch: 2, .. }
    ));
    alice.assert_stored(&alice_group);
    bob.assert_stored(&bob_group);
}

/// When the writer fails, sending and committing return
/// `StoreFailed` with the writer's reason and leave the group's parts as
/// they were; once the store works again the group sends normally.
#[test]
fn a_failed_write_leaves_the_group_unchanged() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);
    let before = alice_group.parts().expect("Alice's group encodes");

    alice.store.set_failing(true);
    let failed = alice_group.send_application(
        NOW,
        b"lost".to_vec(),
        Vec::new(),
        None,
        alice.signer(),
        alice.writer(),
    );
    assert!(matches!(failed, Err(EmlsError::StoreFailed { reason }) if reason == "disk full"));
    assert_eq!(alice_group.parts().expect("Alice's group encodes"), before);
    let failed = alice_group.commit(NOW, options(), alice.signer(), alice.writer());
    assert!(matches!(failed, Err(EmlsError::StoreFailed { .. })));
    assert_eq!(alice_group.parts().expect("Alice's group encodes"), before);

    alice.store.set_failing(false);
    let sent = alice.send(&alice_group, b"kept");
    assert!(matches!(
        bob.process(&bob_group, &sent),
        Received::Application { data, .. } if data == b"kept"
    ));
    alice.assert_stored(&alice_group);
}

/// A signer that fails, or one holding a key other than the member's
/// leaf names, makes sending and committing return `SignerFailed`; one
/// that cannot sign for now makes them return `SignerUnavailable`; the
/// group's parts are unchanged.
#[test]
fn a_failed_or_wrong_signer_is_reported_as_a_signer_error() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, _) = alice_and_bob(&alice, &bob);
    let failed = alice_group.send_application(
        NOW,
        b"x".to_vec(),
        Vec::new(),
        None,
        Arc::new(BrokenSigner { transient: false }),
        alice.writer(),
    );
    assert!(
        matches!(failed, Err(EmlsError::SignerFailed { reason }) if reason == "key unavailable")
    );
    let before = alice_group.parts().expect("Alice's group encodes");
    let unavailable = Arc::new(BrokenSigner { transient: true });
    let failed = alice_group.commit(NOW, options(), unavailable, alice.writer());
    assert!(
        matches!(failed, Err(EmlsError::SignerUnavailable { ref reason }) if reason == "key unavailable"),
        "{failed:?}"
    );
    assert_eq!(alice_group.parts().expect("Alice's group encodes"), before);

    // A signer holding another key than Alice's leaf names.
    let other = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let before = alice_group.parts().expect("Alice's group encodes");
    let failed = alice_group.send_application(
        NOW,
        b"x".to_vec(),
        Vec::new(),
        None,
        other.clone(),
        alice.writer(),
    );
    assert!(
        matches!(failed, Err(EmlsError::SignerFailed { .. })),
        "{failed:?}"
    );
    let failed = alice_group.commit(NOW, options(), other, alice.writer());
    assert!(
        matches!(failed, Err(EmlsError::SignerFailed { .. })),
        "{failed:?}"
    );
    assert_eq!(alice_group.parts().expect("Alice's group encodes"), before);
}

/// Sends `data` from `group` with `signer` and Alice's writer.
fn send_with(
    alice: &Client,
    group: &Group,
    signer: ForeignSigner,
    data: &[u8],
) -> Result<Vec<u8>, EmlsError> {
    group
        .send_application(
            NOW,
            data.to_vec(),
            Vec::new(),
            None,
            Arc::new(signer),
            alice.writer(),
        )
        .map(|sent| sent.message)
}

/// With `welcome_per_joiner`, a commit adding two members returns a
/// Welcome for each, naming only its joiner, in the staged event too;
/// each joins from its own at the leaf listed.
#[test]
fn each_joiner_gets_its_own_welcome() {
    let alice = Client::new("alice");
    let alice_group = create_group(
        NOW,
        b"group".to_vec(),
        alice.leaf(),
        default_policy(),
        CredentialRules::unverified(),
        alice.signer(),
        alice.writer(),
    )
    .expect("Alice creates her group");
    let joiners = [Client::new("bob"), Client::new("carol")];
    let kps: Vec<_> = joiners
        .iter()
        .map(|c| {
            create_key_package(NOW, c.leaf(), CredentialRules::unverified(), c.signer())
                .expect("the joiner's KeyPackage is created")
        })
        .collect();
    let commit = alice_group
        .commit(
            NOW,
            CommitOptions {
                add: kps.iter().map(|kp| kp.key_package.clone()).collect(),
                welcome_per_joiner: true,
                ..options()
            },
            alice.signer(),
            alice.writer(),
        )
        .expect("Alice commits both Adds");
    assert_eq!(commit.welcome, None);
    assert_eq!(
        alice.store.last_event(),
        GroupEvent::CommitStaged {
            commit: commit.commit.clone(),
            welcome: None,
            joiner_welcomes: commit.joiner_welcomes.clone(),
        }
    );
    alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    assert_eq!(commit.joiner_welcomes.len(), 2);
    for (((entry, kp), client), leaf) in commit
        .joiner_welcomes
        .into_iter()
        .zip(kps)
        .zip(&joiners)
        .zip(1..)
    {
        assert_eq!(entry.leaf, leaf);
        assert_eq!(entry.key_package_ref, kp.reference);
        assert_eq!(
            welcome_key_package_refs(entry.welcome.clone()).expect("the Welcome decodes"),
            vec![kp.reference.clone()]
        );
        let joined = join_group(
            NOW,
            entry.welcome,
            kp.key_package,
            kp.private,
            None,
            default_policy(),
            CredentialRules::unverified(),
            client.writer(),
        )
        .expect("each joiner joins");
        assert_eq!(
            joined.group.epoch_authenticator(),
            alice_group.epoch_authenticator()
        );
    }
}

/// The generation read before sending is the one the message uses, and
/// starts again at 0 in a new epoch.
#[test]
fn the_next_application_generation_is_read_before_sending() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);
    for expected in 0..2 {
        assert_eq!(alice_group.next_application_generation(), expected);
        let sent = alice.send_reporting(&alice_group, b"hi");
        assert_eq!(sent.generation, expected);
        bob.process(&bob_group, &sent.message);
    }
    let commit = bob_group
        .commit(NOW, options(), bob.signer(), bob.writer())
        .expect("Bob commits");
    bob_group
        .merge(commit.staged, bob.writer())
        .expect("Bob merges his commit");
    alice.process(&alice_group, &commit.commit);
    assert_eq!(alice_group.next_application_generation(), 0);
}

/// A padding scheme hides the data's length: under the step function, 1
/// and 20 bytes of data give messages of one length, longer than the
/// unpadded message, and a byte count adds exactly that many bytes. Bob
/// reads each, and a commit sent padded as a PrivateMessage is followed.
#[test]
fn padding_hides_the_data_length() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);
    let send = |data: &[u8], padding| {
        let message = alice_group
            .send_application(
                NOW,
                data.to_vec(),
                Vec::new(),
                padding,
                alice.signer(),
                alice.writer(),
            )
            .expect("Alice sends padded data")
            .message;
        assert!(matches!(
            bob.process(&bob_group, &message),
            Received::Application { data: got, .. } if got == data
        ));
        message.len()
    };
    let plain = send(b"x", None);
    assert_eq!(send(b"x", Some(Padding::Bytes { count: 10 })), plain + 10);
    let short = send(b"x", Some(Padding::StepFunction));
    assert!(short > plain, "{short} > {plain}");
    assert_eq!(send(&[b'x'; 20], Some(Padding::StepFunction)), short);
    assert!(send(&[b'x'; 2000], Some(Padding::Padme)) > send(&[b'x'; 2000], None));

    let commit = alice_group
        .commit(
            NOW,
            CommitOptions {
                wire_format: WireFormat::PrivateMessage,
                padding: Some(Padding::Padme),
                ..options()
            },
            alice.signer(),
            alice.writer(),
        )
        .expect("Alice commits padded");
    alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    bob.process(&bob_group, &commit.commit);
    assert_eq!(alice_group.epoch(), bob_group.epoch());
    assert_eq!(
        alice_group.epoch_authenticator(),
        bob_group.epoch_authenticator()
    );
}

/// A signer whose signature is the member's but whose reported key is
/// another's is refused with `SignerFailed`, with nothing written and the
/// group unchanged; the same key reported honestly sends.
#[test]
fn a_signer_reporting_another_key_cannot_send_application_data() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);
    let before = alice_group.parts().expect("Alice's group encodes");
    let writes = alice.store.events.lock().unwrap().len();

    // The signature is Alice's and verifies; the reported key is not.
    let other = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let lying = ForeignSigner {
        key: alice.signer.clone(),
        reported: Some(other.signature_key()),
    };
    let failed = send_with(&alice, &alice_group, lying, b"x");
    assert!(
        matches!(failed, Err(EmlsError::SignerFailed { .. })),
        "{failed:?}"
    );
    assert_eq!(alice_group.parts().expect("Alice's group encodes"), before);
    assert_eq!(alice.store.events.lock().unwrap().len(), writes);
    alice.assert_stored(&alice_group);

    // The group still sends with the right key.
    let honest = ForeignSigner {
        key: alice.signer.clone(),
        reported: Some(alice.signer.signature_key()),
    };
    let sent =
        send_with(&alice, &alice_group, honest, b"hi").expect("Alice sends with her own key");
    assert!(matches!(
        bob.process(&bob_group, &sent),
        Received::Application { data, .. } if data == b"hi"
    ));
}

/// A signer that reports no key has its signature verified: another
/// key's signature is refused with `SignerFailed` and the group is
/// unchanged, and the member's own key's is sent and received.
#[test]
fn a_signer_reporting_no_key_is_verified_in_full() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);
    let before = alice_group.parts().expect("Alice's group encodes");

    // Another key's signature, caught only by verifying it.
    let other = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let silent = ForeignSigner {
        key: other,
        reported: None,
    };
    let failed = send_with(&alice, &alice_group, silent, b"x");
    assert!(
        matches!(failed, Err(EmlsError::SignerFailed { .. })),
        "{failed:?}"
    );
    assert_eq!(alice_group.parts().expect("Alice's group encodes"), before);

    let silent = ForeignSigner {
        key: alice.signer.clone(),
        reported: None,
    };
    let sent =
        send_with(&alice, &alice_group, silent, b"hi").expect("Alice sends with her own key");
    assert!(matches!(
        bob.process(&bob_group, &sent),
        Received::Application { data, .. } if data == b"hi"
    ));
}

/// A signer that reports the member's key but signs with another passes
/// the sender's key comparison, as documented, and the receiver refuses
/// the message with the `Signature` check, its group unchanged.
#[test]
fn a_bad_signature_under_the_right_reported_key_is_refused_by_receivers() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);
    let bob_before = bob_group.parts().expect("Bob's group encodes");

    // The documented trade-off: the key comparison passes and the message
    // is sent, but its signature is another key's.
    let other = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let forging = ForeignSigner {
        key: other,
        reported: Some(alice.signer.signature_key()),
    };
    let sent = send_with(&alice, &alice_group, forging, b"x")
        .expect("the reported key passes the sender's comparison");
    let refused = bob_group.process(NOW, sent, bob.writer());
    assert!(
        matches!(&refused, Err(EmlsError::Check { check, .. }) if check == "Signature"),
        "{refused:?}"
    );
    assert_eq!(bob_group.parts().expect("Bob's group encodes"), bob_before);
}

/// A message from the epoch after the receiver's is a `FutureEpoch`
/// error; after the commit that starts that epoch it is received, and the
/// commit received again is the `DuplicateCommit` check.
#[test]
fn a_message_from_the_next_epoch_is_a_future_epoch_error() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);
    let commit = alice_group
        .commit(NOW, options(), alice.signer(), alice.writer())
        .expect("Alice commits");
    alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    let early = alice.send(&alice_group, b"from epoch 2");

    let result = bob_group.process(NOW, early.clone(), bob.writer());
    assert!(matches!(result, Err(EmlsError::FutureEpoch)));
    bob.process(&bob_group, &commit.commit);
    assert!(matches!(
        bob.process(&bob_group, &early),
        Received::Application { epoch: 2, .. }
    ));
    let again = bob_group.process(NOW, commit.commit, bob.writer());
    assert!(
        matches!(&again, Err(EmlsError::Check { check, .. }) if check == "DuplicateCommit"),
        "{again:?}"
    );
}

/// A staged commit from an epoch the group has left is refused with
/// `EpochChanged`, one already merged or discarded with `InvalidState`.
#[test]
fn a_staged_commit_is_merged_once_and_only_in_its_epoch() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);

    let lost = alice_group
        .commit(NOW, options(), alice.signer(), alice.writer())
        .expect("Alice commits in epoch 1");
    let won = bob_group
        .commit(NOW, options(), bob.signer(), bob.writer())
        .expect("Bob commits in epoch 1");
    bob_group
        .merge(won.staged, bob.writer())
        .expect("Bob merges his commit");
    alice.process(&alice_group, &won.commit);
    let stale = alice_group.merge(lost.staged.clone(), alice.writer());
    assert!(matches!(&stale, Err(EmlsError::EpochChanged)), "{stale:?}");

    let next = alice_group
        .commit(NOW, options(), alice.signer(), alice.writer())
        .expect("Alice commits in epoch 2");
    alice_group
        .merge(next.staged.clone(), alice.writer())
        .expect("Alice merges her commit");
    let twice = alice_group.merge(next.staged, alice.writer());
    assert!(matches!(twice, Err(EmlsError::InvalidState { .. })));

    let discarded = alice_group
        .commit(NOW, options(), alice.signer(), alice.writer())
        .expect("Alice commits in epoch 3");
    discarded.staged.discard();
    let merged = alice_group.merge(discarded.staged, alice.writer());
    assert!(matches!(merged, Err(EmlsError::InvalidState { .. })));
}

/// A member whose SelfRemove is committed receives `Removed`, naming
/// itself as the remover and the other member as the committer, and its
/// stored group parts are deleted; the committer's group has one member
/// left.
#[test]
fn a_self_removed_member_is_told_to_delete_the_group() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);

    let proposal = bob_group
        .propose_self_remove(NOW, bob.signer(), bob.writer())
        .expect("Bob proposes to remove himself");
    assert!(matches!(
        alice.process(&alice_group, &proposal.message),
        Received::Proposal { reference, .. } if reference == proposal.reference
    ));
    let commit = alice_group
        .commit(NOW, options(), alice.signer(), alice.writer())
        .expect("Alice commits Bob's SelfRemove");
    alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    assert_eq!(
        bob.process(&bob_group, &commit.commit),
        Received::Removed {
            remover: Sender::Member { leaf: 1 },
            committer: Sender::Member { leaf: 0 },
            authenticated_data: vec![],
        }
    );
    assert!(bob.store.parts(b"group").is_empty());
    assert_eq!(alice_group.members().len(), 1);
}

/// Add and Update proposals by reference, and later a Remove, are
/// committed by another member: the commit reports both proposals with
/// their sender and RFC 9420 encoding, the added member joins into the
/// same epoch, and the removed member receives `Removed`.
#[test]
fn proposals_by_reference_are_committed() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let carol = Client::new("carol");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);

    let kp = create_key_package(
        NOW,
        carol.leaf(),
        CredentialRules::unverified(),
        carol.signer(),
    )
    .expect("Carol's KeyPackage is created");
    let add = bob_group
        .propose_add(
            NOW,
            kp.key_package.clone(),
            WireFormat::PrivateMessage,
            bob.signer(),
            bob.writer(),
        )
        .expect("Bob proposes adding Carol");
    alice.process(&alice_group, &add.message);
    let update = bob_group
        .propose_update(NOW, WireFormat::PublicMessage, bob.signer(), bob.writer())
        .expect("Bob proposes an Update");
    alice.process(&alice_group, &update.message);
    let commit = alice_group
        .commit(NOW, options(), alice.signer(), alice.writer())
        .expect("Alice commits Bob's proposals");
    alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    let Received::Commit {
        committer,
        external,
        proposals,
        added,
        ..
    } = bob.process(&bob_group, &commit.commit)
    else {
        panic!("expected a commit")
    };
    assert_eq!((committer, external, added.len()), (0, false, 1));
    // Bob's Add and Update, each as the RFC 9420 encoding of the proposal.
    assert_eq!(proposals.len(), 2);
    assert!(
        proposals
            .iter()
            .all(|p| p.sender == Sender::Member { leaf: 1 })
    );
    assert!(proposals.iter().any(|p| p.proposal[..2] == [0, 1]));
    assert!(proposals.iter().any(|p| p.proposal[..2] == [0, 2]));
    let carol_group = join_group(
        NOW,
        commit.welcome.expect("an Add makes a Welcome"),
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        CredentialRules::unverified(),
        carol.writer(),
    )
    .expect("Carol joins")
    .group;
    assert_eq!(
        carol_group.epoch_authenticator(),
        bob_group.epoch_authenticator()
    );

    let remove = alice_group
        .propose_remove(
            NOW,
            carol_group.own_leaf(),
            WireFormat::PublicMessage,
            alice.signer(),
            alice.writer(),
        )
        .expect("Alice proposes removing Carol");
    bob.process(&bob_group, &remove.message);
    carol.process(&carol_group, &remove.message);
    let commit = bob_group
        .commit(NOW, options(), bob.signer(), bob.writer())
        .expect("Bob commits the Remove");
    bob_group
        .merge(commit.staged, bob.writer())
        .expect("Bob merges his commit");
    alice.process(&alice_group, &commit.commit);
    assert_eq!(
        carol.process(&carol_group, &commit.commit),
        Received::Removed {
            remover: Sender::Member { leaf: 0 },
            committer: Sender::Member { leaf: 1 },
            authenticated_data: vec![],
        }
    );
    assert_eq!(
        alice_group.epoch_authenticator(),
        bob_group.epoch_authenticator()
    );
}

/// Bob's Update proposal, left out of Alice's commit, is reported to
/// both of them with its reference, its sender and its encoding, so that
/// Bob can propose it again.
#[test]
fn a_commit_reports_the_proposals_it_left_out() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);

    let update = bob_group
        .propose_update(NOW, WireFormat::PublicMessage, bob.signer(), bob.writer())
        .expect("Bob proposes an Update");
    alice.process(&alice_group, &update.message);
    let commit = alice_group
        .commit(
            NOW,
            CommitOptions {
                include_cached: false,
                ..options()
            },
            alice.signer(),
            alice.writer(),
        )
        .expect("Alice commits without Bob's Update");
    let merged = alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    let processed = bob.process(&bob_group, &commit.commit);
    assert_eq!(merged, processed);
    let Received::Commit { uncommitted, .. } = processed else {
        panic!("expected a commit, got {processed:?}");
    };
    assert_eq!(
        uncommitted
            .iter()
            .map(|p| (&p.reference, &p.sender))
            .collect::<Vec<_>>(),
        [(
            &update.reference,
            &Sender::Member {
                leaf: bob_group.own_leaf()
            }
        )]
    );
    // An RFC 9420 Proposal begins with its type: 0x0002 is Update.
    assert_eq!(uncommitted[0].proposal[..2], [0, 2]);
}

/// A client joins from a signed GroupInfo by external commit, which the
/// members process: nothing is stored before it is accepted, it is
/// accepted once, and the joiner shares the members' epoch and sends to
/// them.
#[test]
fn a_client_joins_by_external_commit() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let carol = Client::new("carol");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);

    let group_info = alice_group
        .group_info(true, alice.signer())
        .expect("Alice signs a GroupInfo");
    let join = join_group_external(
        NOW,
        group_info,
        None,
        ExternalJoinParams {
            credential: Credential::Basic {
                identity: b"carol".to_vec(),
            },
            signature_key: carol.signer.signature_key(),
            capabilities: carol.leaf().capabilities,
            resync_leaf: None,
            authenticated_data: Vec::new(),
            policy: default_policy(),
        },
        CredentialRules::unverified(),
        carol.signer(),
    )
    .expect("Carol starts an external join");
    assert!(carol.store.parts(b"group").is_empty());
    alice.process(&alice_group, &join.commit());
    bob.process(&bob_group, &join.commit());
    let carol_group = join
        .accept(carol.writer())
        .expect("Carol's join is accepted");
    assert!(matches!(
        join.accept(carol.writer()),
        Err(EmlsError::InvalidState { .. })
    ));
    carol.assert_stored(&carol_group);
    assert_eq!(
        carol_group.epoch_authenticator(),
        alice_group.epoch_authenticator()
    );
    let hi = carol.send(&carol_group, b"hi");
    assert!(matches!(
        bob.process(&bob_group, &hi),
        Received::Application { data, .. } if data == b"hi"
    ));
}

/// A key signer rebuilt from its key pair reports the same signature
/// key; a pair whose public key is another's is `InvalidArgument`, and an
/// unknown cipher suite is `UnsupportedCipherSuite`.
#[test]
fn a_key_signer_round_trips_and_refuses_a_mismatched_pair() {
    let a = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let b = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let restored =
        KeySigner::from_key_pair(DEFAULT_CIPHER_SUITE, a.private_key(), a.signature_key())
            .expect("a key signer's own pair restores it");
    assert_eq!(restored.signature_key(), a.signature_key());
    assert_eq!(
        Signer::public_key(&*restored).expect("a key signer reports its key"),
        Some(a.signature_key())
    );
    let mismatched =
        KeySigner::from_key_pair(DEFAULT_CIPHER_SUITE, a.private_key(), b.signature_key());
    assert!(matches!(mismatched, Err(EmlsError::InvalidArgument { .. })));
    assert!(matches!(
        KeySigner::generate(0xfff0),
        Err(EmlsError::UnsupportedCipherSuite {
            cipher_suite: 0xfff0
        })
    ));
}

/// A malformed message, and a stored part with an unknown key, are
/// `Decode` errors; loading from no parts is `InvalidState`.
#[test]
fn malformed_input_is_a_decode_error() {
    let alice = Client::new("alice");
    let group = create_group(
        NOW,
        b"g".to_vec(),
        alice.leaf(),
        default_policy(),
        CredentialRules::unverified(),
        alice.signer(),
        alice.writer(),
    )
    .expect("Alice creates her group");
    let result = group.process(NOW, vec![0, 1, 0xff], alice.writer());
    assert!(matches!(result, Err(EmlsError::Decode { .. })));
    let result = load_group(
        vec![Part {
            key: vec![0xff],
            value: vec![],
        }],
        CredentialRules::unverified(),
    );
    assert!(matches!(result, Err(EmlsError::Decode { .. })));
    assert!(matches!(
        load_group(Vec::new(), CredentialRules::unverified()),
        Err(EmlsError::InvalidState { .. })
    ));
}

/// A group keeps the policy it was created with, the bounds on total leaf
/// lifetimes and on past epochs' age and the member cap included, through
/// its stored parts; the default lifetime bound is emls's, by default past
/// epochs are kept by count alone, and there is no member cap.
#[test]
fn a_group_keeps_its_policy() {
    let alice = Client::new("alice");
    assert_eq!(
        default_policy().max_leaf_lifetime,
        emls::state::DEFAULT_MAX_LEAF_LIFETIME
    );
    assert_eq!(default_policy().past_epoch_max_age, None);
    assert_eq!(default_policy().max_members, None);
    let policy = GroupPolicy {
        max_leaf_lifetime: 40 * 86_400,
        past_epoch_max_age: Some(7 * 86_400),
        max_members: Some(2),
        ..default_policy()
    };
    let group = create_group(
        NOW,
        b"policy".to_vec(),
        alice.leaf(),
        policy,
        CredentialRules::unverified(),
        alice.signer(),
        alice.writer(),
    )
    .expect("Alice creates her group");
    assert_eq!(group.policy(), policy);
    let reloaded = load_group(alice.store.parts(b"policy"), CredentialRules::unverified())
        .expect("Alice's stored group loads");
    assert_eq!(reloaded.policy(), policy);
}

/// A group capped at two members commits a second member but refuses a
/// third with the check `MemberCap`.
#[test]
fn a_member_cap_refuses_a_third_member() {
    let alice = Client::new("alice");
    let group = create_group(
        NOW,
        b"dm".to_vec(),
        alice.leaf(),
        GroupPolicy {
            max_members: Some(2),
            ..default_policy()
        },
        CredentialRules::unverified(),
        alice.signer(),
        alice.writer(),
    )
    .expect("Alice creates her group");
    let add = |name: &'static str| {
        let client = Client::new(name);
        let kp = create_key_package(
            NOW,
            client.leaf(),
            CredentialRules::unverified(),
            client.signer(),
        )
        .expect("the joiner's KeyPackage is created");
        group.commit(
            NOW,
            CommitOptions {
                add: vec![kp.key_package],
                ..options()
            },
            alice.signer(),
            alice.writer(),
        )
    };
    let commit = add("bob").expect("two members are within the cap");
    group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges Bob's Add");
    let refused = add("carol").expect_err("a third member is refused");
    assert!(
        matches!(&refused, EmlsError::Check { check, .. } if check == "MemberCap"),
        "{refused:?}"
    );
}

/// Bob rotates his signature key in an Update that Alice commits, and
/// Alice rotates hers in her own commit: each new signer signs the new
/// leaf, the old one the message that carries it, and after the commit
/// each signs with the new key, also from a group reloaded from its
/// store. A new signer that reports no key cannot be rotated to.
#[test]
fn members_rotate_their_signature_keys() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);

    assert!(matches!(
        bob_group.propose_update_with_new_key(
            NOW,
            WireFormat::PublicMessage,
            bob.signer(),
            Arc::new(BrokenSigner { transient: false }),
            bob.writer(),
        ),
        Err(EmlsError::InvalidArgument { .. })
    ));
    let bob_next = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let update = bob_group
        .propose_update_with_new_key(
            NOW,
            WireFormat::PrivateMessage,
            bob.signer(),
            bob_next.clone(),
            bob.writer(),
        )
        .expect("Bob proposes his new key");
    alice.process(&alice_group, &update.message);
    let commit = alice_group
        .commit(NOW, options(), alice.signer(), alice.writer())
        .expect("Alice commits the Update");
    alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    bob.process(&bob_group, &commit.commit);
    let bob_group =
        load_group(bob.store.parts(b"group"), CredentialRules::unverified()).expect("Bob reloads");
    let hi = bob_group
        .send_application(
            NOW,
            b"hi".to_vec(),
            Vec::new(),
            None,
            bob_next,
            bob.writer(),
        )
        .expect("Bob sends with his new key");
    assert!(matches!(
        alice.process(&alice_group, &hi.message),
        Received::Application { data, .. } if data == b"hi"
    ));

    let alice_next = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let commit = alice_group
        .commit_with_new_key(
            NOW,
            options(),
            alice.signer(),
            alice_next.clone(),
            alice.writer(),
        )
        .expect("Alice commits her new key");
    alice_group
        .merge(commit.staged, alice.writer())
        .expect("Alice merges her commit");
    bob.process(&bob_group, &commit.commit);
    let alice_group = load_group(alice.store.parts(b"group"), CredentialRules::unverified())
        .expect("Alice reloads");
    let hello = alice_group
        .send_application(
            NOW,
            b"hello".to_vec(),
            Vec::new(),
            None,
            alice_next,
            alice.writer(),
        )
        .expect("Alice sends with her new key");
    assert!(matches!(
        bob.process(&bob_group, &hello.message),
        Received::Application { data, .. } if data == b"hello"
    ));
    assert!(
        alice_group
            .send_application(
                NOW,
                b"old".to_vec(),
                Vec::new(),
                None,
                alice.signer(),
                alice.writer()
            )
            .is_err(),
        "Alice's old key no longer signs"
    );
}

/// Under a policy that keeps past epochs for a day, Alice erases those
/// that have outlived it, writing the erasures first; nothing is written
/// while none has. Bob rejoins by external commit, removing his old leaf,
/// and adopts his former group's epochs, so that what Alice sent before
/// the rejoin opens.
#[test]
fn past_epochs_expire_and_are_adopted() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let (alice_group, bob_group) = alice_and_bob(&alice, &bob);

    let late = alice.send(&alice_group, b"before the rejoin");
    let group_info = alice_group
        .group_info(true, alice.signer())
        .expect("Alice signs a GroupInfo");
    let join = join_group_external(
        NOW,
        group_info,
        None,
        ExternalJoinParams {
            credential: Credential::Basic {
                identity: b"bob".to_vec(),
            },
            signature_key: bob.signer.signature_key(),
            capabilities: bob.leaf().capabilities,
            resync_leaf: Some(bob_group.own_leaf()),
            authenticated_data: Vec::new(),
            policy: default_policy(),
        },
        CredentialRules::unverified(),
        bob.signer(),
    )
    .expect("Bob starts his rejoin");
    alice.process(&alice_group, &join.commit());
    let rejoined = join.accept(bob.writer()).expect("Bob's rejoin is accepted");
    assert!(matches!(
        rejoined.process(NOW, late.clone(), bob.writer()),
        Err(EmlsError::PastEpoch)
    ));
    rejoined
        .adopt_past_epochs(NOW, bob_group, bob.writer())
        .expect("Bob adopts his former group's epochs");
    assert_eq!(bob.store.last_event(), GroupEvent::PastEpochsAdopted);
    bob.assert_stored(&rejoined);
    assert!(matches!(
        bob.process(&rejoined, &late),
        Received::Application { data, .. } if data == b"before the rejoin"
    ));

    let carol = Client::new("carol");
    let policy = GroupPolicy {
        past_epoch_max_age: Some(86_400),
        ..default_policy()
    };
    let group = create_group(
        NOW,
        b"aging".to_vec(),
        carol.leaf(),
        policy,
        CredentialRules::unverified(),
        carol.signer(),
        carol.writer(),
    )
    .expect("Carol creates her group");
    let commit = group
        .commit(NOW, options(), carol.signer(), carol.writer())
        .expect("Carol commits");
    group
        .merge(commit.staged, carol.writer())
        .expect("Carol merges her commit");
    let writes = carol.store.events.lock().unwrap().len();
    group
        .expire_past_epochs(NOW + 60, carol.writer())
        .expect("nothing has expired");
    assert_eq!(carol.store.events.lock().unwrap().len(), writes);
    group
        .expire_past_epochs(NOW + 2 * 86_400, carol.writer())
        .expect("Carol's old epochs expire");
    assert_eq!(carol.store.last_event(), GroupEvent::PastEpochsExpired);
    carol.assert_stored(&group);
}

/// A Welcome to another group that reuses the ID of a group the member
/// is in is refused with `AlreadyExists`, and the member's stored group
/// is kept as it was, part for part.
#[test]
fn a_welcome_reusing_a_stored_group_id_is_refused() {
    let alice = Client::new("alice");
    let bob = Client::new("bob");
    let mallory = Client::new("mallory");
    let (_alice_group, bob_group) = alice_and_bob(&alice, &bob);
    let stored = bob.store.parts(b"group");

    // Mallory makes her own group under the same ID and adds Bob.
    let impostor = create_group(
        NOW,
        b"group".to_vec(),
        mallory.leaf(),
        default_policy(),
        CredentialRules::unverified(),
        mallory.signer(),
        mallory.writer(),
    )
    .expect("Mallory creates her group");
    let kp = create_key_package(NOW, bob.leaf(), CredentialRules::unverified(), bob.signer())
        .expect("Bob's KeyPackage is created");
    let commit = impostor
        .commit(
            NOW,
            CommitOptions {
                add: vec![kp.key_package.clone()],
                ..options()
            },
            mallory.signer(),
            mallory.writer(),
        )
        .expect("Mallory commits Bob's Add");
    let refused = join_group(
        NOW,
        commit.welcome.expect("an Add makes a Welcome"),
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        CredentialRules::unverified(),
        bob.writer(),
    );
    assert!(
        matches!(refused, Err(EmlsError::AlreadyExists)),
        "{:?}",
        refused.err()
    );
    assert_eq!(bob.store.parts(b"group"), stored);
    bob.assert_stored(&bob_group);
}

/// The `Debug` forms of `Part`, `PartChange` and so `ChangeSet` show a
/// value's length, never its bytes: values hold epoch secrets, ratchets
/// and private keys, and an application may log a change set it failed to
/// write.
#[test]
fn stored_parts_print_no_values() {
    let secret = vec![0x5e_u8; 32];
    let listed = format!("{secret:?}");
    let part = emls_uniffi::Part {
        key: vec![1],
        value: secret.clone(),
    };
    let change = emls_uniffi::PartChange {
        key: vec![2],
        value: Some(secret.clone()),
    };
    let set = emls_uniffi::ChangeSet {
        group_id: b"g".to_vec(),
        create: false,
        replace: false,
        base_version: Some(3),
        changes: vec![change.clone()],
    };
    for printed in [
        format!("{part:?}"),
        format!("{change:?}"),
        format!("{set:?}"),
    ] {
        assert!(!printed.contains(&listed), "{printed}");
        assert!(printed.contains("32"), "{printed}");
    }
}
