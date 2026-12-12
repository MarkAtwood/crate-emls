//! The MLS WG `treekem.json` vectors, and UpdatePath creation.

use emls::key_package::verify_leaf_signature;
use emls::messages::{
    CipherSuite, Extensions, GroupContext, LeafNodeSourceData, ProtocolVersion, RatchetTree,
    UpdatePath,
};
use emls::tree::{LeafIndex, NodeIndex, PublicTree};
use emls::treekem::{PrivateTree, decrypt_update_path, merge_update_path, new_path};
use emls::{Check, Error};
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider, HpkePrivateKey, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{TestRng, TreeKemCase, load};

/// Builds the encoded group context the case specifies for a tree.
fn context(ops: &dyn SuiteOps, case: &TreeKemCase, tree: &PublicTree) -> Vec<u8> {
    GroupContext {
        version: ProtocolVersion::MLS10,
        cipher_suite: CipherSuite(case.cipher_suite),
        group_id: case.group_id.to_vec(),
        epoch: case.epoch,
        tree_hash: tree.tree_hash(ops).expect("vector trees hash"),
        confirmed_transcript_hash: case.confirmed_transcript_hash.to_vec(),
        extensions: Extensions::default(),
    }
    .to_bytes()
    .expect("group contexts encode")
}

/// Builds a member's private state from the case's path secrets: each path
/// secret is set for its node alone.
fn private_state(ops: &dyn SuiteOps, case: &TreeKemCase, index: u32) -> PrivateTree {
    let leaf = case
        .leaves_private
        .iter()
        .find(|l| l.index == index)
        .expect("every non-blank leaf has private state");
    let mut p = PrivateTree::new(
        LeafIndex(index),
        HpkePrivateKey::new(leaf.encryption_priv.to_vec()),
    );
    for ps in &leaf.path_secrets {
        p.set_path_secret(ops, &[NodeIndex(ps.node)], &ps.path_secret)
            .expect("path secrets derive keys");
    }
    p
}

/// Each member's private state matches the tree; each UpdatePath merges to
/// the expected tree hash and decrypts to the expected path and commit
/// secrets for every other member; and a fresh UpdatePath from the same
/// sender gives every other member the same commit secret as the sender.
#[test]
fn treekem_json() {
    let cases: Vec<TreeKemCase> = load("treekem.json");
    let mut tested = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let tree =
            PublicTree::from_message(&decode_exact::<RatchetTree>(&case.ratchet_tree).unwrap())
                .unwrap();
        for l in &case.leaves_private {
            private_state(ops, case, l.index).check(ops, &tree).unwrap();
        }
        let members: Vec<u32> = tree.leaves().map(|(i, _)| i.0).collect();

        for up in &case.update_paths {
            let sender = LeafIndex(up.sender);
            let path: UpdatePath = decode_exact(&up.update_path).unwrap();
            let merged = merge_update_path(ops, &tree, sender, &path, &[]).unwrap();
            assert_eq!(merged.tree_hash(ops).unwrap(), *up.tree_hash_after);
            let ctx = context(ops, case, &merged);
            for &j in members.iter().filter(|&&j| j != up.sender) {
                let private = private_state(ops, case, j);
                let got =
                    decrypt_update_path(ops, &tree, sender, &path, &private, &ctx, &[]).unwrap();
                let want = up.path_secrets[j as usize].as_ref().unwrap();
                assert_eq!(got.path_secret.as_bytes(), &want[..]);
                assert_eq!(got.commit_secret.as_bytes(), &up.commit_secret[..]);
            }

            let signer = case
                .leaves_private
                .iter()
                .find(|l| l.index == up.sender)
                .unwrap();
            let mut rng = TestRng::new(u64::from(up.sender));
            let mut pending = new_path(
                ops,
                &tree,
                sender,
                tree.leaf(sender).unwrap().clone(),
                &mut rng,
            )
            .unwrap();
            let tbs = pending.leaf_signature_content(&case.group_id).unwrap();
            pending.sign(
                ops.sign(
                    &SignaturePrivateKey::new(signer.signature_priv.to_vec()),
                    &tbs,
                )
                .unwrap(),
            );
            let ctx = context(ops, case, pending.tree());
            let created = pending.encrypt(ops, &ctx, &[], &mut rng).unwrap();
            verify_leaf_signature(ops, &created.update_path.leaf_node, &case.group_id, sender)
                .unwrap();
            let merged = merge_update_path(ops, &tree, sender, &created.update_path, &[]).unwrap();
            assert_eq!(merged, created.tree);
            created.tree.verify_parent_hashes(ops).unwrap();
            for &j in members.iter().filter(|&&j| j != up.sender) {
                let private = private_state(ops, case, j);
                let got = decrypt_update_path(
                    ops,
                    &tree,
                    sender,
                    &created.update_path,
                    &private,
                    &ctx,
                    &[],
                )
                .unwrap();
                assert_eq!(got.commit_secret, created.commit_secret);
            }
        }
        tested += 1;
    }
    assert_eq!(tested, 77);
}

/// RFC 9420 §7.6: "The length of the encrypted_path_secret vector MUST be
/// equal to the length of the resolution of the copath node". In every
/// vector tree, an UpdatePath with one ciphertext fewer or more for any
/// one of its nodes is refused.
#[test]
fn ciphertext_counts_are_checked_for_every_node() {
    let cases: Vec<TreeKemCase> = load("treekem.json");
    let mut changed = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let tree =
            PublicTree::from_message(&decode_exact::<RatchetTree>(&case.ratchet_tree).unwrap())
                .unwrap();
        for up in &case.update_paths {
            let sender = LeafIndex(up.sender);
            let path: UpdatePath = decode_exact(&up.update_path).unwrap();
            for node in 0..path.nodes.len() {
                let mut short = path.clone();
                short.nodes[node].encrypted_path_secret.pop();
                let mut long = path.clone();
                let extra = long.nodes[node].encrypted_path_secret[0].clone();
                long.nodes[node].encrypted_path_secret.push(extra);
                for changed_path in [short, long] {
                    assert_eq!(
                        merge_update_path(ops, &tree, sender, &changed_path, &[]).unwrap_err(),
                        Error::Check(Check::UpdatePathShape)
                    );
                    changed += 1;
                }
            }
        }
    }
    assert!(changed >= 100, "only {changed} paths changed");
}

/// RFC 9420 §7.5, §7.9.2 and §12.4.2: in every vector tree, merging an
/// UpdatePath with a node too few or too many is refused, as is one whose
/// leaf is not a commit leaf or carries the wrong parent hash.
#[test]
fn misshapen_paths_are_not_merged() {
    let cases: Vec<TreeKemCase> = load("treekem.json");
    let mut changed = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let tree =
            PublicTree::from_message(&decode_exact::<RatchetTree>(&case.ratchet_tree).unwrap())
                .unwrap();
        for up in &case.update_paths {
            let sender = LeafIndex(up.sender);
            let path: UpdatePath = decode_exact(&up.update_path).unwrap();
            let refuses = |changed_path: &UpdatePath, check: Check| {
                assert_eq!(
                    merge_update_path(ops, &tree, sender, changed_path, &[]).unwrap_err(),
                    Error::Check(check)
                );
            };
            let mut short = path.clone();
            short.nodes.pop();
            refuses(&short, Check::UpdatePathShape);
            let mut long = path.clone();
            long.nodes.push(path.nodes[0].clone());
            refuses(&long, Check::UpdatePathShape);
            let mut update = path.clone();
            update.leaf_node.source = LeafNodeSourceData::Update;
            refuses(&update, Check::LeafSource);
            let mut wrong_hash = path.clone();
            let LeafNodeSourceData::Commit(parent_hash) = &mut wrong_hash.leaf_node.source else {
                panic!("vector paths have commit leaves")
            };
            parent_hash[0] ^= 1;
            refuses(&wrong_hash, Check::ParentHash);
            changed += 4;
        }
    }
    assert!(changed >= 100, "only {changed} paths changed");
}

/// RFC 9420 §12.4.2: in every vector tree, a member refuses an UpdatePath
/// whose top node's public key is not the one its path secret derives,
/// wherever in the tree the member sits, and refuses a path with a node
/// too few. The sender, who holds no key in any copath resolution of its
/// own path, finds none to decrypt with.
#[test]
fn decrypted_paths_must_match_their_keys() {
    let cases: Vec<TreeKemCase> = load("treekem.json");
    let mut refused = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let tree =
            PublicTree::from_message(&decode_exact::<RatchetTree>(&case.ratchet_tree).unwrap())
                .unwrap();
        let members: Vec<u32> = tree.leaves().map(|(i, _)| i.0).collect();
        for up in &case.update_paths {
            let sender = LeafIndex(up.sender);
            let path: UpdatePath = decode_exact(&up.update_path).unwrap();
            let merged = merge_update_path(ops, &tree, sender, &path, &[]).unwrap();
            let ctx = context(ops, case, &merged);
            let mut wrong_key = path.clone();
            let top = wrong_key.nodes.last_mut().expect("vector paths have nodes");
            top.encryption_key[0] ^= 1;
            let mut short = path.clone();
            short.nodes.pop();
            for &j in members.iter().filter(|&&j| j != up.sender) {
                let private = private_state(ops, case, j);
                let decrypt = |p: &UpdatePath| {
                    decrypt_update_path(ops, &tree, sender, p, &private, &ctx, &[]).unwrap_err()
                };
                assert_eq!(decrypt(&wrong_key), Error::Check(Check::PathKeyMismatch));
                assert_eq!(decrypt(&short), Error::Check(Check::UpdatePathShape));
                refused += 1;
            }
            let own = private_state(ops, case, up.sender);
            assert_eq!(
                decrypt_update_path(ops, &tree, sender, &path, &own, &ctx, &[]).unwrap_err(),
                Error::Check(Check::NoPathKey)
            );
        }
    }
    assert!(refused >= 100, "only {refused} receivers refused");
}
