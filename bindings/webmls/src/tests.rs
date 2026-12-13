//! Tests of the polyfill's operations between clients in separate
//! polyfills, as two browsers would hold them. They run natively and,
//! under wasm-bindgen-test, in Node, where randomness comes from
//! `crypto.getRandomValues`.

use super::*;
use std::collections::BTreeMap;

/// The time every test runs at: lifetimes are checked against it.
const NOW: u64 = 1_800_000_000;

/// Returns an empty polyfill at [`NOW`].
fn polyfill() -> Polyfill {
    #[cfg(target_arch = "wasm32")]
    let rng: Box<dyn RandomSource> = Box::new(WebRandom);
    #[cfg(not(target_arch = "wasm32"))]
    let rng: Box<dyn RandomSource> = Box::new(OsRandom);
    Polyfill::with(rng, || NOW)
}

/// Randomness from the operating system, for the native tests.
#[cfg(not(target_arch = "wasm32"))]
struct OsRandom;

#[cfg(not(target_arch = "wasm32"))]
impl RandomSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), emls_crypto::RandomError> {
        getrandom::fill(buf).map_err(|_| emls_crypto::RandomError)
    }
}

/// A client in a polyfill of its own, with an identity and a credential.
struct Client {
    /// Its polyfill.
    mls: Polyfill,
    /// Its client identifier.
    id: Vec<u8>,
    /// Its encoded credential.
    credential: Vec<u8>,
}

impl Client {
    /// Returns a client whose credential's identity is `name`.
    fn new(name: &str) -> Self {
        let mut mls = polyfill();
        let id = mls
            .generate_identity()
            .expect("the polyfill generates an identity");
        let credential = Polyfill::generate_credential(name.as_bytes().to_vec())
            .expect("a non-empty name makes a credential");
        Self {
            mls,
            id,
            credential,
        }
    }

    /// Returns a new KeyPackage of this client.
    fn key_package(&mut self) -> Vec<u8> {
        self.mls
            .generate_key_package(self.id.clone(), self.credential.clone())
            .expect("the client's KeyPackage is generated")
    }

    /// Creates a group and returns its ID.
    fn create(&mut self) -> Vec<u8> {
        self.mls
            .group_create(self.id.clone(), self.credential.clone())
            .expect("the client creates a group")
    }

    /// Processes `message` in `group`.
    fn receive(&mut self, group: &[u8], message: &[u8]) -> Result<Received, Error> {
        self.mls
            .receive(group.to_vec(), self.id.clone(), message.to_vec())
    }

    /// Sends `data` in `group` and returns the PrivateMessage.
    fn send(&mut self, group: &[u8], data: &[u8]) -> Vec<u8> {
        self.mls
            .send(group.to_vec(), self.id.clone(), data.to_vec())
            .expect("the client sends in its group")
    }

    /// Exports a 32-byte secret of `group` under a fixed label and
    /// context.
    fn export(&self, group: &[u8]) -> Exported {
        self.mls
            .export_secret(
                group.to_vec(),
                self.id.clone(),
                b"label".to_vec(),
                b"context".to_vec(),
                32,
            )
            .expect("32 bytes export from a held group")
    }

    /// Returns the group's epoch as Firefox encodes it.
    fn epoch(&self, group: &[u8]) -> Vec<u8> {
        self.mls
            .details(group.to_vec(), self.id.clone())
            .expect("the client holds the group")
            .epoch
    }
}

/// Returns the epoch `n` as Firefox encodes it.
fn epoch(n: u64) -> Vec<u8> {
    n.to_le_bytes().to_vec()
}

/// Alice creates a group, adds Bob and receives her commit back; Bob
/// joins from the Welcome. Returns both clients and the group ID.
fn alice_and_bob() -> (Client, Client, Vec<u8>) {
    let mut alice = Client::new("alice");
    let mut bob = Client::new("bob");
    let kp = bob.key_package();
    let group = alice.create();
    let out = alice
        .mls
        .add(group.clone(), alice.id.clone(), kp)
        .expect("Alice adds Bob");
    let echo = alice
        .receive(&group, &out.commit)
        .expect("Alice processes her own commit");
    assert_eq!(echo.kind, ReceivedKind::CommitProcessed);
    assert_eq!(echo.epoch, Some(epoch(1)));
    let joined = bob
        .mls
        .group_join(bob.id.clone(), out.welcome.expect("an Add makes a Welcome"))
        .expect("Bob joins");
    assert_eq!(joined, group);
    (alice, bob, group)
}

/// Two clients in separate polyfills agree on the group after a join:
/// application messages decrypt both ways and the exporter gives both the
/// same secret in the same epoch, as Firefox's send-receive and
/// derive-exporter tests check.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn two_clients_create_join_message_and_export() {
    let (mut alice, mut bob, group) = alice_and_bob();
    assert_eq!(group.len(), 32, "a group ID is as long as the suite's hash");

    let ct = bob.send(&group, b"Hello World !");
    let pt = alice
        .receive(&group, &ct)
        .expect("Alice decrypts Bob's message");
    assert_eq!(pt.kind, ReceivedKind::ApplicationMessagePlaintext);
    assert_eq!(pt.content.as_deref(), Some(&b"Hello World !"[..]));

    let ct = alice.send(&group, b"hi bob");
    assert_eq!(
        bob.receive(&group, &ct)
            .expect("Bob decrypts Alice's message")
            .content
            .as_deref(),
        Some(&b"hi bob"[..])
    );

    let a = alice.export(&group);
    let b = bob.export(&group);
    assert_eq!(a, b);
    assert_eq!(a.epoch, epoch(1));
    assert_eq!(a.secret.len(), 32);
}

/// A commit stays pending until applied: Firefox's pending test, with
/// the add made again after the first is cleared, and the second
/// applied with `applyPendingCommit` instead of being received.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn pending_commit_is_cleared_or_applied() {
    let mut alice = Client::new("alice");
    let mut bob = Client::new("bob");
    let kp = bob.key_package();
    let group = alice.create();
    let (g, a) = (group.clone(), alice.id.clone());

    alice
        .mls
        .add(g.clone(), a.clone(), kp.clone())
        .expect("Alice adds Bob");
    assert!(
        alice
            .mls
            .has_pending_commit(g.clone(), a.clone())
            .expect("Alice holds the group")
    );
    assert_eq!(
        alice.epoch(&group),
        epoch(0),
        "a pending commit is not applied"
    );
    assert!(
        alice
            .mls
            .clear_pending_commit(g.clone(), a.clone())
            .expect("Alice holds the group")
    );
    assert!(
        !alice
            .mls
            .has_pending_commit(g.clone(), a.clone())
            .expect("Alice holds the group")
    );
    assert!(matches!(
        alice.mls.apply_pending_commit(g.clone(), a.clone()),
        Err(Error::NoPendingCommit)
    ));

    let out = alice
        .mls
        .add(g.clone(), a.clone(), kp)
        .expect("Alice adds Bob again");
    let applied = alice
        .mls
        .apply_pending_commit(g.clone(), a.clone())
        .expect("Alice applies her pending commit");
    assert_eq!(applied.kind, ReceivedKind::CommitProcessed);
    assert_eq!(applied.epoch, Some(epoch(1)));
    assert!(
        !alice
            .mls
            .has_pending_commit(g, a)
            .expect("Alice holds the group")
    );

    bob.mls
        .group_join(bob.id.clone(), out.welcome.expect("an Add makes a Welcome"))
        .expect("Bob joins");
    assert_eq!(alice.export(&group), bob.export(&group));
}

/// A received proposal is cached and committed at once, as Firefox
/// does: the commit comes back as `commit-output`, pending, with the
/// Welcome for the proposed member, who then joins.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn received_proposal_is_committed() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let mut carol = Client::new("carol");
    let kp = carol.key_package();

    let proposal = bob
        .mls
        .propose_add(group.clone(), bob.id.clone(), kp)
        .expect("Bob proposes adding Carol");
    assert!(
        bob.mls
            .has_pending_proposals(group.clone(), bob.id.clone())
            .expect("Bob holds the group")
    );

    let received = alice
        .receive(&group, &proposal)
        .expect("Alice commits Bob's proposal");
    assert_eq!(received.kind, ReceivedKind::CommitOutput);
    let out = received
        .commit
        .expect("Alice commits the received proposal");
    assert!(
        alice
            .mls
            .has_pending_commit(group.clone(), alice.id.clone())
            .expect("Alice holds the group")
    );
    assert_eq!(
        alice
            .receive(&group, &out.commit)
            .expect("Alice applies her commit")
            .epoch,
        Some(epoch(2))
    );
    assert_eq!(
        bob.receive(&group, &out.commit)
            .expect("Bob processes Alice's commit")
            .epoch,
        Some(epoch(2))
    );
    assert!(
        !bob.mls
            .has_pending_proposals(group.clone(), bob.id.clone())
            .expect("Bob holds the group")
    );
    carol
        .mls
        .group_join(
            carol.id.clone(),
            out.welcome.expect("an Add makes a Welcome"),
        )
        .expect("Carol joins");
    let secret = alice.export(&group);
    assert_eq!(bob.export(&group), secret);
    assert_eq!(carol.export(&group), secret);
}

/// Removing a member by client identifier: the remaining member moves
/// on, and the removed one learns it from epoch `ff…ff` and loses its
/// state, as Firefox's remove test checks.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn removed_member_loses_its_state() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let out = alice
        .mls
        .remove(group.clone(), alice.id.clone(), bob.id.clone())
        .expect("Alice removes Bob");
    assert!(out.welcome.is_none());
    assert_eq!(
        alice
            .receive(&group, &out.commit)
            .expect("Alice applies her commit")
            .epoch,
        Some(epoch(2))
    );

    let removed = bob
        .receive(&group, &out.commit)
        .expect("Bob processes his removal");
    assert_eq!(removed.kind, ReceivedKind::CommitProcessed);
    assert_eq!(removed.epoch, Some(vec![0xFF; 8]));
    assert!(
        !bob.mls
            .group_exists(group.clone(), bob.id.clone())
            .expect("the IDs make a valid store key")
    );
    assert_eq!(
        alice
            .mls
            .details(group, alice.id.clone())
            .expect("Alice holds the group")
            .members
            .len(),
        1
    );
}

/// An unknown member is reported as such, before anything is framed.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn removing_a_non_member_is_refused() {
    let (mut alice, _bob, group) = alice_and_bob();
    let stranger = Client::new("stranger");
    assert!(matches!(
        alice
            .mls
            .remove(group.clone(), alice.id.clone(), stranger.id.clone()),
        Err(Error::UnknownMember)
    ));
    assert!(matches!(
        alice
            .mls
            .propose_remove(group, alice.id.clone(), stranger.id),
        Err(Error::UnknownMember)
    ));
}

/// Closing commits removing every other member.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn close_removes_everyone_else() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let out = alice
        .mls
        .close(group.clone(), alice.id.clone())
        .expect("Alice closes the group");
    alice
        .receive(&group, &out.commit)
        .expect("Alice applies her commit");
    assert_eq!(
        bob.receive(&group, &out.commit)
            .expect("Bob processes Alice's commit")
            .epoch,
        Some(vec![0xFF; 8])
    );
    let details = alice
        .mls
        .details(group, alice.id.clone())
        .expect("Alice holds the group");
    assert_eq!(details.members.len(), 1);
    assert_eq!(details.members[0].client_id, alice.id);
}

/// Details list every member by client identifier with its encoded
/// credential, in leaf order.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn details_list_members() {
    let (alice, bob, group) = alice_and_bob();
    let details = bob
        .mls
        .details(group, bob.id.clone())
        .expect("Bob holds the group");
    assert_eq!(details.epoch, epoch(1));
    assert_eq!(
        details.members,
        vec![
            Member {
                client_id: alice.id.clone(),
                credential: alice.credential.clone(),
            },
            Member {
                client_id: bob.id.clone(),
                credential: bob.credential.clone(),
            },
        ]
    );
}

/// The client identifier is the SHA-256 hash of the signature key, as
/// Firefox's `mls_generate_identity` makes it, and a credential is an
/// encoded basic `Credential` (type 1, then the identity as a
/// variable-length vector).
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn identity_and_credential_encodings() {
    let alice = Client::new("alice");
    let identity = alice
        .mls
        .store
        .identity(&alice.id)
        .expect("Alice's identity record decodes")
        .expect("Alice's identity is stored");
    assert_eq!(
        alice.id,
        suite(CIPHER_SUITE)
            .expect("the suite is supported")
            .hash(&identity.public_key)
    );
    assert_eq!(alice.credential, b"\x00\x01\x05alice");
    assert!(matches!(
        Polyfill::generate_credential(Vec::new()),
        Err(Error::InvalidArgument(_))
    ));
}

/// The group ID and epoch are read from a PublicMessage and a
/// PrivateMessage without any state; a KeyPackage names no group.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn group_and_epoch_are_read_from_messages() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let ct = alice.send(&group, b"x");
    assert_eq!(
        Polyfill::group_id_from_message(ct.clone()).expect("a PrivateMessage names its group"),
        group
    );
    assert_eq!(
        Polyfill::group_epoch_from_message(ct).expect("a PrivateMessage names its epoch"),
        epoch(1)
    );
    let commit = alice
        .mls
        .remove(group.clone(), alice.id.clone(), bob.id.clone())
        .expect("Alice removes Bob")
        .commit;
    assert_eq!(
        Polyfill::group_id_from_message(commit.clone()).expect("the commit names its group"),
        group
    );
    assert_eq!(
        Polyfill::group_epoch_from_message(commit).expect("the commit names its epoch"),
        epoch(1)
    );
    assert!(matches!(
        Polyfill::group_id_from_message(bob.key_package()),
        Err(Error::InvalidArgument(_))
    ));
}

/// The state restored from the writes an earlier polyfill handed out,
/// deletions included, carries on: the restored client decrypts, sends
/// and exports as the original would.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn state_survives_a_restore() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let ct = alice.send(&group, b"before");
    let mut backend = BTreeMap::new();
    for w in bob.mls.take_writes() {
        match &w.value {
            Some(v) => backend.insert(w.key.clone(), v.to_vec()),
            None => backend.remove(&w.key),
        };
    }
    assert!(
        !backend.keys().any(|k| k[0] == 2),
        "the KeyPackage used to join was deleted"
    );
    let mut restored = polyfill();
    for (k, v) in backend {
        restored.restore(k, v);
    }
    let mut bob = Client {
        mls: restored,
        ..bob
    };
    assert_eq!(
        bob.receive(&group, &ct)
            .expect("the restored Bob decrypts Alice's message")
            .content
            .as_deref(),
        Some(&b"before"[..])
    );
    let ct = bob.send(&group, b"after");
    assert_eq!(
        alice
            .receive(&group, &ct)
            .expect("Alice decrypts the restored Bob's message")
            .content
            .as_deref(),
        Some(&b"after"[..])
    );
    assert_eq!(alice.export(&group), bob.export(&group));
}

/// A failed operation writes nothing, and the client carries on: a
/// replayed application message is refused (its key is erased) without
/// queuing a write.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn failed_operation_writes_nothing() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let ct = alice.send(&group, b"once");
    bob.receive(&group, &ct)
        .expect("Bob decrypts Alice's message");
    bob.mls.take_writes();
    assert!(matches!(bob.receive(&group, &ct), Err(Error::Protocol(_))));
    assert!(bob.mls.take_writes().is_empty());
    let ct = alice.send(&group, b"twice");
    assert_eq!(
        bob.receive(&group, &ct)
            .expect("Bob decrypts Alice's next message")
            .content
            .as_deref(),
        Some(&b"twice"[..])
    );
}

/// A message is processed only by the view of its own group.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn message_of_another_group_is_refused() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let other = bob.create();
    let ct = alice.send(&group, b"x");
    assert!(matches!(
        bob.receive(&other, &ct),
        Err(Error::InvalidArgument(_))
    ));
}

/// Clearing cached proposals lets the member send again: application
/// data is refused while proposals wait for a commit.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn cleared_proposals_unblock_sending() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let kp = Client::new("carol").key_package();
    bob.mls
        .propose_add(group.clone(), bob.id.clone(), kp)
        .expect("Bob proposes adding Carol");
    assert!(matches!(
        bob.mls.send(group.clone(), bob.id.clone(), b"x".to_vec()),
        Err(Error::Protocol(_))
    ));
    assert!(
        bob.mls
            .clear_pending_proposals(group.clone(), bob.id.clone())
            .expect("Bob holds the group")
    );
    assert!(
        !bob.mls
            .has_pending_proposals(group.clone(), bob.id.clone())
            .expect("Bob holds the group")
    );
    let ct = bob.send(&group, b"unblocked");
    assert_eq!(
        alice
            .receive(&group, &ct)
            .expect("Alice decrypts Bob's message")
            .content
            .as_deref(),
        Some(&b"unblocked"[..])
    );
}

/// A Welcome joins once: its KeyPackage is consumed by the first join.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn welcome_joins_once() {
    let mut alice = Client::new("alice");
    let mut bob = Client::new("bob");
    let kp = bob.key_package();
    let group = alice.create();
    let out = alice
        .mls
        .add(group, alice.id.clone(), kp)
        .expect("Alice adds Bob");
    let welcome = out.welcome.expect("an Add makes a Welcome");
    bob.mls
        .group_join(bob.id.clone(), welcome.clone())
        .expect("Bob joins");
    assert!(matches!(
        bob.mls.group_join(bob.id.clone(), welcome),
        Err(Error::NoKeyPackage)
    ));
}

/// Deleting the state forgets identities and groups; deleting one group
/// forgets that group only.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn delete_state_and_delete_group() {
    let mut alice = Client::new("alice");
    let first = alice.create();
    let second = alice.create();
    alice
        .mls
        .delete_group(first.clone(), alice.id.clone())
        .expect("Alice holds the first group");
    assert!(
        !alice
            .mls
            .group_exists(first, alice.id.clone())
            .expect("the IDs make a valid store key")
    );
    assert!(
        alice
            .mls
            .group_exists(second.clone(), alice.id.clone())
            .expect("the IDs make a valid store key")
    );
    alice.mls.delete_state();
    assert!(
        !alice
            .mls
            .group_exists(second, alice.id.clone())
            .expect("the IDs make a valid store key")
    );
    assert!(matches!(
        alice
            .mls
            .generate_key_package(alice.id.clone(), alice.credential.clone()),
        Err(Error::UnknownClient)
    ));
}

/// Operations for a client without an identity, or a group it does not
/// hold, are refused by name.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn unknown_client_and_group_are_refused() {
    let mut alice = Client::new("alice");
    assert!(matches!(
        alice
            .mls
            .group_create(vec![1; 32], alice.credential.clone()),
        Err(Error::UnknownClient)
    ));
    assert!(matches!(
        alice.mls.details(vec![1; 32], alice.id.clone()),
        Err(Error::UnknownGroup)
    ));
    assert!(matches!(
        alice
            .mls
            .export_secret(vec![1; 32], alice.id.clone(), b"l".to_vec(), Vec::new(), 0),
        Err(Error::InvalidArgument(_))
    ));
}

/// A Welcome for a group the client already holds is refused with
/// `GroupExists`, and the refused join leaves the mirror as it was: the
/// KeyPackage it would have used is still held. Here the client holds the
/// KeyPackage again because its record was restored, as from a backup.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn a_welcome_for_a_held_group_is_refused() {
    let mut alice = Client::new("alice");
    let mut bob = Client::new("bob");
    let _ = bob.mls.take_writes();
    let kp = bob.key_package();
    let held: Vec<(Vec<u8>, Vec<u8>)> = bob
        .mls
        .take_writes()
        .into_iter()
        .filter_map(|w| Some((w.key.clone(), w.value.as_ref()?.to_vec())))
        .collect();
    let group = alice.create();
    let out = alice
        .mls
        .add(group.clone(), alice.id.clone(), kp)
        .expect("Alice adds Bob");
    let welcome = out.welcome.expect("an Add makes a Welcome");
    bob.mls
        .group_join(bob.id.clone(), welcome.clone())
        .expect("Bob joins");
    let _ = bob.mls.take_writes();
    for (key, value) in held {
        bob.mls.restore(key, value);
    }

    for _ in 0..2 {
        let refused = bob.mls.group_join(bob.id.clone(), welcome.clone());
        assert!(matches!(refused, Err(Error::GroupExists)), "{refused:?}");
        assert!(bob.mls.take_writes().is_empty());
    }
    assert_eq!(bob.epoch(&group), epoch(1));
}

/// The operations on a group's pending state refuse a client without an
/// identity and a group the client does not hold, as every group
/// operation does, though they never decode the group.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn pending_state_operations_refuse_unknown_clients_and_groups() {
    let (mut alice, _bob, group) = alice_and_bob();
    let stranger = vec![7; 32];
    let other_group = vec![9; 16];
    let id = alice.id.clone();
    let mls = &mut alice.mls;
    for (g, c, unknown_client) in [(&group, &stranger, true), (&other_group, &id, false)] {
        let results = [
            mls.has_pending_commit(g.clone(), c.clone()),
            mls.clear_pending_commit(g.clone(), c.clone()),
            mls.clear_pending_proposals(g.clone(), c.clone()),
        ];
        for result in results {
            if unknown_client {
                assert!(matches!(result, Err(Error::UnknownClient)), "{result:?}");
            } else {
                assert!(matches!(result, Err(Error::UnknownGroup)), "{result:?}");
            }
        }
    }
}

/// A proposal to remove a member is framed for the member named by its
/// client identifier, and the proposer caches it.
#[cfg_attr(not(target_arch = "wasm32"), test)]
#[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
fn propose_remove_names_the_member() {
    let (mut alice, mut bob, group) = alice_and_bob();
    let proposal = alice
        .mls
        .propose_remove(group.clone(), alice.id.clone(), bob.id.clone())
        .expect("Alice proposes removing Bob");
    assert!(
        alice
            .mls
            .has_pending_proposals(group.clone(), alice.id.clone())
            .expect("Alice holds the group")
    );
    bob.receive(&group, &proposal)
        .expect("Bob caches Alice's proposal");
    assert!(
        bob.mls
            .has_pending_proposals(group.clone(), bob.id.clone())
            .expect("Bob holds the group")
    );
}
