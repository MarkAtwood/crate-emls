//! The MLS WG `message-protection.json` and `transcript-hashes.json`
//! vectors.

use emls::messages::{
    CipherSuite, Commit, Content, ContentType, Extensions, FramedContent, FramedContentAuthData,
    GroupContext, MlsMessage, MlsMessageBody, PrivateMessage, PrivateMessageContent, Proposal,
    ProtocolVersion, PublicMessage, Sender, SenderData, WireFormat, framed_content_tbs,
};
use emls::padding::Padding;
use emls::protect::{self, AuthenticatedContent};
use emls::registry::Registry;
use emls::secret_tree::{RatchetConfig, RatchetKind, SecretTree, sender_data_key_nonce};
use emls::tree::{LeafIndex, TreeSize};
use emls::{Check, Error};
use emls_codec::{DecodeError, DecodeErrorKind, Encode, Writer, decode_exact};
use emls_crypto::{CryptoProvider, Secret, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{MessageProtection, TestRng, TranscriptHashesCase, load};

/// The state a case's messages are protected under.
struct Epoch<'a> {
    /// The suite's operations.
    ops: &'a dyn SuiteOps,
    /// The case.
    case: &'a MessageProtection,
    /// The group context built from the case.
    context: GroupContext,
}

impl Epoch<'_> {
    /// A fresh two-leaf secret tree.
    fn tree(&self) -> SecretTree {
        SecretTree::new(
            TreeSize::new(2).expect("2 is a power of two"),
            Secret::new(self.case.encryption_secret.to_vec()),
        )
    }

    /// Checks a decoded PublicMessage and returns its content.
    fn open_public(&self, bytes: &[u8]) -> Content {
        let m: MlsMessage = decode_exact(bytes).expect("vector message decodes");
        let MlsMessageBody::PublicMessage(pm) = m.body else {
            panic!("expected a PublicMessage")
        };
        let ac = protect::unprotect_public(
            self.ops,
            &pm,
            &self.context,
            Some(&self.case.membership_key),
        )
        .expect("membership tag verifies");
        protect::verify_signature(self.ops, &ac, &self.context, &self.case.signature_pub)
            .expect("signature verifies");
        ac.content.content
    }

    /// Decrypts a PrivateMessage and returns its content.
    fn open_private(&self, bytes: &[u8]) -> Content {
        let m: MlsMessage = decode_exact(bytes).expect("vector message decodes");
        let MlsMessageBody::PrivateMessage(pm) = m.body else {
            panic!("expected a PrivateMessage")
        };
        let (ac, _) = protect::unprotect_private(
            self.ops,
            &pm,
            &self.context,
            &self.tree(),
            &self.case.sender_data_secret,
            RatchetConfig::default(),
            &Registry::new(),
        )
        .expect("decrypts");
        assert_eq!(ac.content.sender, Sender::Member(LeafIndex(1)));
        protect::verify_signature(self.ops, &ac, &self.context, &self.case.signature_pub)
            .expect("signature verifies");
        ac.content.content
    }

    /// Frames and signs `content` as leaf 1 for `wire_format`.
    fn sign(
        &self,
        content: Content,
        wire_format: WireFormat,
    ) -> (FramedContent, FramedContentAuthData) {
        let is_commit = matches!(content, Content::Commit(_));
        let fc = FramedContent {
            group_id: self.case.group_id.to_vec(),
            epoch: self.case.epoch,
            sender: Sender::Member(LeafIndex(1)),
            authenticated_data: b"aad".to_vec(),
            content,
        };
        let tbs = protect::signature_content(wire_format, &fc, &self.context).expect("encodes");
        let signature = self
            .ops
            .sign(
                &SignaturePrivateKey::new(self.case.signature_priv.to_vec()),
                &tbs,
            )
            .expect("vector key signs");
        let auth = FramedContentAuthData {
            signature,
            confirmation_tag: is_commit.then(|| vec![0xcc; self.ops.hash_len()]),
        };
        (fc, auth)
    }

    /// Encodes `SenderDataAAD` for application data (§6.3.2).
    fn sender_data_aad(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.opaque(&self.case.group_id).expect("short");
        w.u64(self.case.epoch);
        ContentType::Application.encode(&mut w).expect("encodes");
        w.into_bytes()
    }

    /// Encrypts `plaintext`, an encoded `PrivateMessageContent` of
    /// application data, as leaf 1's first application message under a
    /// zero reuse guard, without the checks [`protect::protect_private`]
    /// makes of what it encrypts.
    fn seal_application(&self, plaintext: &[u8]) -> PrivateMessage {
        let (kn, _) = self
            .tree()
            .encryption_key(self.ops, LeafIndex(1), RatchetKind::Application)
            .expect("generation 0 is available");
        let mut aad = Writer::new();
        aad.opaque(&self.case.group_id).expect("short");
        aad.u64(self.case.epoch);
        ContentType::Application.encode(&mut aad).expect("encodes");
        aad.opaque(b"aad").expect("short");
        let ciphertext = self
            .ops
            .aead_seal(
                kn.key.as_bytes(),
                kn.nonce.as_bytes(),
                &aad.into_bytes(),
                plaintext,
            )
            .expect("seals");
        let sender_data = SenderData {
            leaf_index: LeafIndex(1),
            generation: kn.generation,
            reuse_guard: [0; 4],
        }
        .to_bytes()
        .expect("encodes");
        let (key, nonce) =
            sender_data_key_nonce(self.ops, &self.case.sender_data_secret, &ciphertext)
                .expect("derives");
        let encrypted_sender_data = self
            .ops
            .aead_seal(
                key.as_bytes(),
                nonce.as_bytes(),
                &self.sender_data_aad(),
                &sender_data,
            )
            .expect("seals");
        PrivateMessage {
            group_id: self.case.group_id.to_vec(),
            epoch: self.case.epoch,
            content_type: ContentType::Application,
            authenticated_data: b"aad".to_vec(),
            encrypted_sender_data,
            ciphertext,
        }
    }

    /// Decrypts the `SenderData` of `message`, an application message.
    fn sender_data(&self, message: &PrivateMessage) -> SenderData {
        let (key, nonce) =
            sender_data_key_nonce(self.ops, &self.case.sender_data_secret, &message.ciphertext)
                .expect("derives");
        let plain = self
            .ops
            .aead_open(
                key.as_bytes(),
                nonce.as_bytes(),
                &self.sender_data_aad(),
                &message.encrypted_sender_data,
            )
            .expect("sender data decrypts");
        decode_exact(&plain).expect("sender data decodes")
    }

    /// Decrypts `message` with a fresh secret tree.
    fn unprotect(&self, message: &PrivateMessage) -> Result<AuthenticatedContent, Error> {
        protect::unprotect_private(
            self.ops,
            message,
            &self.context,
            &self.tree(),
            &self.case.sender_data_secret,
            RatchetConfig::default(),
            &Registry::new(),
        )
        .map(|(ac, _)| ac)
    }

    /// Protects `content` both ways and checks each result opens again.
    fn round_trip(&self, content: Content) {
        let is_app = matches!(content, Content::Application(_));
        let (fc, auth) = self.sign(content.clone(), WireFormat::PUBLIC_MESSAGE);
        let public =
            protect::protect_public(self.ops, fc, auth, &self.context, &self.case.membership_key);
        if is_app {
            assert_eq!(
                public.expect_err("application data must not be sent as a PublicMessage"),
                Error::Check(Check::ApplicationInPublic)
            );
        } else {
            let pm = public.expect("protects");
            let ac = protect::unprotect_public(
                self.ops,
                &pm,
                &self.context,
                Some(&self.case.membership_key),
            )
            .expect("own membership tag verifies");
            protect::verify_signature(self.ops, &ac, &self.context, &self.case.signature_pub)
                .expect("own signature verifies");
            assert_eq!(ac.content.content, content);
        }

        let (fc, auth) = self.sign(content.clone(), WireFormat::PRIVATE_MESSAGE);
        let mut rng = TestRng::new(3);
        let (pm, _) = protect::protect_private(
            self.ops,
            &fc,
            &auth,
            Padding::Bytes(7),
            &self.tree(),
            &self.case.sender_data_secret,
            None,
            &mut rng,
        )
        .expect("protects");
        let (ac, _) = protect::unprotect_private(
            self.ops,
            &pm,
            &self.context,
            &self.tree(),
            &self.case.sender_data_secret,
            RatchetConfig::default(),
            &Registry::new(),
        )
        .expect("own message decrypts");
        protect::verify_signature(self.ops, &ac, &self.context, &self.case.signature_pub)
            .expect("own signature verifies");
        assert_eq!(ac.content.content, content);
        assert_eq!(ac.content.authenticated_data, b"aad");
    }
}

/// Every vector message opens to its raw content, and protecting the raw
/// content both ways yields messages that open again; application data is
/// refused as a PublicMessage.
#[test]
fn message_protection_json() {
    let cases: Vec<MessageProtection> = load("message-protection.json");
    let mut tested = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let e = Epoch {
            ops,
            case,
            context: GroupContext {
                version: ProtocolVersion::MLS10,
                cipher_suite: CipherSuite(case.cipher_suite),
                group_id: case.group_id.to_vec(),
                epoch: case.epoch,
                tree_hash: case.tree_hash.to_vec(),
                confirmed_transcript_hash: case.confirmed_transcript_hash.to_vec(),
                extensions: Extensions::default(),
            },
        };
        let proposal = Content::Proposal(decode_exact::<Proposal>(&case.proposal).unwrap());
        let commit = Content::Commit(decode_exact::<Commit>(&case.commit).unwrap());
        let application = Content::Application(case.application.to_vec());

        assert_eq!(e.open_public(&case.proposal_pub), proposal);
        assert_eq!(e.open_public(&case.commit_pub), commit);
        assert_eq!(e.open_private(&case.proposal_priv), proposal);
        assert_eq!(e.open_private(&case.commit_priv), commit);
        assert_eq!(e.open_private(&case.application_priv), application);
        for content in [proposal, commit, application] {
            e.round_trip(content);
        }
        tested += 1;
    }
    assert_eq!(tested, 7);
}

/// The confirmation tag verifies and both transcript hashes match.
#[test]
fn transcript_hashes_json() {
    let cases: Vec<TranscriptHashesCase> = load("transcript-hashes.json");
    let mut tested = 0;
    for case in &cases {
        let ops = RustCryptoProvider
            .suite(CipherSuite(case.cipher_suite))
            .expect("the backend implements every suite in the vectors");
        let ac: AuthenticatedContent = decode_exact(&case.authenticated_content).unwrap();
        assert!(matches!(ac.content.content, Content::Commit(_)));
        let confirmed =
            protect::confirmed_transcript_hash(ops, &case.interim_transcript_hash_before, &ac)
                .unwrap();
        assert_eq!(confirmed, *case.confirmed_transcript_hash_after);
        protect::verify_confirmation_tag(ops, &ac, &case.confirmation_key, &confirmed).unwrap();
        let tag = ac.auth.confirmation_tag.as_ref().unwrap();
        let interim = protect::interim_transcript_hash(ops, &confirmed, tag).unwrap();
        assert_eq!(interim, *case.interim_transcript_hash_after);
        tested += 1;
    }
    assert_eq!(tested, 7);
}

/// Each vector case, as the epoch its messages are protected under.
fn epochs(cases: &[MessageProtection]) -> Vec<Epoch<'_>> {
    cases
        .iter()
        .map(|case| {
            let ops = RustCryptoProvider
                .suite(CipherSuite(case.cipher_suite))
                .expect("the backend implements every suite in the vectors");
            Epoch {
                ops,
                case,
                context: GroupContext {
                    version: ProtocolVersion::MLS10,
                    cipher_suite: CipherSuite(case.cipher_suite),
                    group_id: case.group_id.to_vec(),
                    epoch: case.epoch,
                    tree_hash: case.tree_hash.to_vec(),
                    confirmed_transcript_hash: case.confirmed_transcript_hash.to_vec(),
                    extensions: Extensions::default(),
                },
            }
        })
        .collect()
}

/// RFC 9420 §6.3.1: a PrivateMessage whose padding has a nonzero byte is
/// malformed. In every vector epoch, an application message with seven
/// zero padding bytes decrypts, and the same message with its last
/// padding byte set to 1 is refused as an invalid padding value.
#[test]
fn nonzero_padding_is_refused() {
    let cases: Vec<MessageProtection> = load("message-protection.json");
    let epochs = epochs(&cases);
    assert_eq!(epochs.len(), 7);
    for e in &epochs {
        let content = Content::Application(e.case.application.to_vec());
        let (_, auth) = e.sign(content.clone(), WireFormat::PRIVATE_MESSAGE);
        let mut w = Writer::new();
        PrivateMessageContent {
            content: content.clone(),
            auth,
            padding: 7,
        }
        .encode(&mut w)
        .expect("encodes");
        let mut plaintext = w.into_bytes();
        let zero_padded = e.seal_application(&plaintext);
        assert_eq!(
            e.unprotect(&zero_padded)
                .expect("zero padding decrypts")
                .content
                .content,
            content
        );

        *plaintext.last_mut().expect("padded") = 1;
        let err = e
            .unprotect(&e.seal_application(&plaintext))
            .expect_err("nonzero padding is malformed");
        assert!(
            matches!(
                err,
                Error::Decode(DecodeError {
                    kind: DecodeErrorKind::InvalidValue { what: "padding" },
                    ..
                })
            ),
            "{err:?}"
        );
    }
}

/// RFC 9420 §6.3.1: the sender draws each reuse guard from its random
/// source. In every vector epoch, the same content protected from the
/// same ratchet state with two differently seeded generators carries two
/// different reuse guards, and both messages decrypt.
#[test]
fn reuse_guards_are_drawn_from_the_random_source() {
    let cases: Vec<MessageProtection> = load("message-protection.json");
    for e in &epochs(&cases) {
        let (fc, auth) = e.sign(
            Content::Application(e.case.application.to_vec()),
            WireFormat::PRIVATE_MESSAGE,
        );
        let guards: Vec<[u8; 4]> = [1, 2]
            .into_iter()
            .map(|seed| {
                let (pm, _) = protect::protect_private(
                    e.ops,
                    &fc,
                    &auth,
                    Padding::NONE,
                    &e.tree(),
                    &e.case.sender_data_secret,
                    None,
                    &mut TestRng::new(seed),
                )
                .expect("protects");
                e.unprotect(&pm).expect("decrypts");
                e.sender_data(&pm).reuse_guard
            })
            .collect();
        assert_ne!(guards[0], guards[1]);
    }
}

/// RFC 9420 §6.3.2: only a member, which has a leaf to name in the
/// SenderData, sends a PrivateMessage; protecting content from an external
/// or a new-member sender is refused with `PrivateSender`.
#[test]
fn only_members_send_private_messages() {
    let cases: Vec<MessageProtection> = load("message-protection.json");
    let e = &epochs(&cases)[0];
    let proposal = Content::Proposal(decode_exact::<Proposal>(&e.case.proposal).unwrap());
    for sender in [
        Sender::External(0),
        Sender::NewMemberProposal,
        Sender::NewMemberCommit,
    ] {
        let (mut fc, auth) = e.sign(proposal.clone(), WireFormat::PRIVATE_MESSAGE);
        fc.sender = sender;
        assert_eq!(
            protect::protect_private(
                e.ops,
                &fc,
                &auth,
                Padding::NONE,
                &e.tree(),
                &e.case.sender_data_secret,
                None,
                &mut TestRng::new(4),
            )
            .expect_err("a non-member cannot send a PrivateMessage"),
            Error::Check(Check::PrivateSender),
            "{sender:?}"
        );
    }
}

/// Builds a PublicMessage of `content` signed as leaf 1, with the
/// membership tag `MAC(membership_key, AuthenticatedContentTBM)` computed
/// here rather than by [`protect::protect_public`], which refuses
/// application data, and with `sender` in place of leaf 1 if given (the
/// tag is computed either way).
fn public_with_tag(e: &Epoch<'_>, content: Content, sender: Option<Sender>) -> PublicMessage {
    let (mut fc, auth) = e.sign(content, WireFormat::PUBLIC_MESSAGE);
    if let Some(sender) = sender {
        fc.sender = sender;
    }
    let mut tbm = Writer::new();
    tbm.bytes(
        &framed_content_tbs(WireFormat::PUBLIC_MESSAGE, &fc, &e.context)
            .expect("vector content encodes"),
    );
    auth.encode(&mut tbm).expect("vector auth data encodes");
    let tag = e.ops.mac(&e.case.membership_key, tbm.as_bytes());
    PublicMessage {
        content: fc,
        auth,
        membership_tag: Some(tag),
    }
}

/// RFC 9420 §6.2 and §6: a receiver decoding a PublicMessage checks the
/// membership tag's presence as well as its value, and refuses
/// application data, which "MUST" be a PrivateMessage. In every vector
/// epoch, a member and a hub (which has no membership key) alike refuse
/// application data from a member, signed and tagged, with
/// `ApplicationInPublic`; a member's proposal without its tag, and a tag
/// on a proposal from an external or new-member sender, with
/// `MembershipTagPresence`; and a member alone refuses a member's tag
/// that does not verify, with `MembershipTag`.
#[test]
fn public_messages_are_checked_on_receipt() {
    let cases: Vec<MessageProtection> = load("message-protection.json");
    let epochs = epochs(&cases);
    assert_eq!(epochs.len(), 7);
    for e in &epochs {
        let key: &[u8] = &e.case.membership_key;
        let open = |pm: PublicMessage, key: Option<&[u8]>| {
            protect::unprotect_public(e.ops, &pm, &e.context, key).map(|_| ())
        };
        let proposal = Content::Proposal(
            decode_exact::<Proposal>(&e.case.proposal).expect("vector proposal decodes"),
        );
        let valid = public_with_tag(e, proposal.clone(), None);
        for key in [Some(key), None] {
            open(valid.clone(), key).expect("a tagged member proposal opens");

            let application =
                public_with_tag(e, Content::Application(e.case.application.to_vec()), None);
            assert_eq!(
                open(application, key),
                Err(Error::Check(Check::ApplicationInPublic)),
                "application data, key {key:?}"
            );

            let mut untagged = valid.clone();
            untagged.membership_tag = None;
            assert_eq!(
                open(untagged, key),
                Err(Error::Check(Check::MembershipTagPresence)),
                "untagged member message, key {key:?}"
            );

            for sender in [Sender::External(0), Sender::NewMemberProposal] {
                assert_eq!(
                    open(public_with_tag(e, proposal.clone(), Some(sender)), key),
                    Err(Error::Check(Check::MembershipTagPresence)),
                    "tagged {sender:?} message, key {key:?}"
                );
            }
        }

        let mut forged = valid.clone();
        forged
            .membership_tag
            .as_mut()
            .expect("a member message is tagged")[0] ^= 1;
        assert_eq!(
            open(forged.clone(), Some(key)),
            Err(Error::Check(Check::MembershipTag))
        );
        open(forged, None).expect("a hub cannot check the tag's value");
    }
}
