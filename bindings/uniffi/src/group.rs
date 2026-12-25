//! A member's group as a UniFFI object, and the staged commit and external
//! join objects that lead to one.

use crate::{
    ChangeSet, ChangeWriter, EmlsError, GroupEvent, Member, OsRandom, Padding, Part, Received,
    Signer, WireFormat,
    callbacks::{drive, drive_rotating},
    env,
    types::{core_padding, decode_key_package, decode_message, encode, encode_message},
};
use emls::{
    Env,
    group::{
        CommitOptions as CoreCommitOptions, ExternalJoined, Group as CoreGroup, LeafChange, NoPsks,
        Outgoing, StagedCommit as CoreStagedCommit, Unsigned,
    },
    messages::{MlsMessageBody, Proposal},
    padding::Padding as CorePadding,
    registry::Registry,
    state::Transaction,
    step::SignResponse,
    tree::LeafIndex,
};
use std::sync::{Arc, MutexGuard};

/// The lock that makes a group object safe to share between threads.
///
/// UniFFI objects are shared (`Arc`) and must be `Sync`, while emls's
/// values are changed through `&mut`. The emls core holds no locks
/// (`docs/design/core-api.md`, tenet 4): this lock is the binding's,
/// outside the core, and it serializes the operations on one group,
/// which the core requires anyway.
#[expect(
    clippy::disallowed_types,
    reason = "the bindings, unlike the core, must share a group between threads"
)]
type Lock<T> = std::sync::Mutex<T>;

/// Locks `lock`.
#[expect(
    clippy::unwrap_used,
    reason = "a poisoned lock means an earlier operation panicked, a bug"
)]
fn lock<T>(lock: &Lock<T>) -> MutexGuard<'_, T> {
    lock.lock().unwrap()
}

/// Writes the changes of `tx` with `writer` and, once they are written,
/// applies `tx`; if the write fails, `tx` is dropped and the group is
/// unchanged.
fn persist<O>(
    tx: Transaction<'_, O>,
    writer: &dyn ChangeWriter,
    event: GroupEvent,
) -> Result<O, EmlsError> {
    let changes = ChangeSet::new(tx.state().context().group_id.clone(), tx.changes());
    writer.write(changes, event).map_err(EmlsError::store)?;
    Ok(tx.apply())
}

/// A group as one member sees it: the client role of MLS.
///
/// Every operation that changes the group writes its changes through a
/// [`ChangeWriter`] before taking effect; see there for the contract.
/// Operations on one group are serialized by a lock, so a group may be
/// used from several threads, one operation at a time; a signer or writer
/// called by an operation must not call back into the same group.
#[derive(uniffi::Object)]
pub struct Group {
    /// The group, locked for each operation.
    inner: Lock<CoreGroup>,
    /// The registry of the group's
    /// [`CredentialRules`](crate::CredentialRules), which every operation
    /// runs with.
    registry: Arc<Registry>,
}

impl core::fmt::Debug for Group {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Group(..)")
    }
}

impl Group {
    /// Wraps `group`, which runs with `registry`.
    pub(crate) fn wrap(group: CoreGroup, registry: Arc<Registry>) -> Arc<Self> {
        Arc::new(Self {
            inner: Lock::new(group),
            registry,
        })
    }

    /// Returns the environment of an operation at time `now`.
    fn env(&self, now: u64) -> Env<'_> {
        env(&self.registry, now)
    }

    /// Returns the environment of an operation that checks no lifetime
    /// (exporting a secret, framing a GroupInfo), which so takes no `now`.
    fn env_without_time(&self) -> Env<'_> {
        self.env(0)
    }

    /// Signs `unsigned`, protects it in `env`, and writes the result
    /// before returning the message, with what the core reported about
    /// it. The signer's reported public key goes with
    /// the signature, so an application message's signature is checked
    /// by comparing keys (see [`Signer::public_key`]).
    fn sign_and_send(
        group: &mut CoreGroup,
        env: &Env<'_>,
        unsigned: Unsigned,
        padding: CorePadding,
        signer: &dyn Signer,
        writer: &dyn ChangeWriter,
    ) -> Result<(Vec<u8>, Outgoing), EmlsError> {
        let signature = signer
            .sign(unsigned.request().content.clone())
            .map_err(EmlsError::signer)?;
        // Asked right after the signature, as `Signer::public_key` promises.
        let public_key = signer.public_key().map_err(EmlsError::signer)?;
        let response = SignResponse {
            signature,
            public_key: public_key.as_deref(),
        };
        let tx = group.prepare_send(env, &mut OsRandom, unsigned, response, padding)?;
        let message = encode(&tx.output().message)?;
        let generation = tx.output().generation;
        let out = persist(
            tx,
            writer,
            GroupEvent::MessageSent {
                message: message.clone(),
                generation,
            },
        )?;
        Ok((message, out))
    }

    /// Frames `proposal`, signs it and sends it.
    fn propose(
        &self,
        now: u64,
        proposal: Proposal,
        wire_format: WireFormat,
        signer: &dyn Signer,
        writer: &dyn ChangeWriter,
    ) -> Result<SentProposal, EmlsError> {
        let mut group = lock(&self.inner);
        let unsigned =
            group.frame_proposal(&self.env(now), proposal, wire_format.into(), Vec::new())?;
        Self::sent_proposal(Self::sign_and_send(
            &mut group,
            &self.env(now),
            unsigned,
            CorePadding::NONE,
            signer,
            writer,
        )?)
    }

    /// Converts a sent proposal's message and reference.
    fn sent_proposal(sent: (Vec<u8>, Outgoing)) -> Result<SentProposal, EmlsError> {
        let (message, out) = sent;
        let reference = out.proposal_ref.ok_or(EmlsError::Protocol {
            reason: "a sent proposal has no reference".into(),
        })?;
        Ok(SentProposal {
            message,
            reference: reference.0,
        })
    }
}

#[uniffi::export]
impl Group {
    /// Returns the group ID.
    pub fn group_id(&self) -> Vec<u8> {
        lock(&self.inner).state().context().group_id.clone()
    }

    /// Returns the current epoch.
    pub fn epoch(&self) -> u64 {
        lock(&self.inner).state().epoch()
    }

    /// Returns the group's cipher suite code point.
    pub fn cipher_suite(&self) -> u16 {
        lock(&self.inner).state().context().cipher_suite.0
    }

    /// Returns this member's leaf index.
    pub fn own_leaf(&self) -> u32 {
        lock(&self.inner).own_leaf().0
    }

    /// Returns the current epoch's authenticator (RFC 9420 §8.7): equal for
    /// all members in the same epoch, so comparing it out of band detects
    /// a forked or attacked group.
    pub fn epoch_authenticator(&self) -> Vec<u8> {
        lock(&self.inner).epoch_authenticator().to_vec()
    }

    /// Returns the generation the member's next application message in
    /// this epoch will use, as `SentApplication::generation` will report
    /// it. Read before framing, it can go into the message's
    /// authenticated data, a defence against forgery by other members
    /// (IACR ePrint 2025/554). It holds until the group changes: sending
    /// application data advances it, and a new epoch starts it at 0.
    pub fn next_application_generation(&self) -> u32 {
        lock(&self.inner).next_application_generation()
    }

    /// Returns the group's policy.
    pub fn policy(&self) -> crate::GroupPolicy {
        lock(&self.inner).state().policy().into()
    }

    /// Returns the members, by leaf index.
    pub fn members(&self) -> Vec<Member> {
        lock(&self.inner)
            .state()
            .tree()
            .leaves()
            .map(|(index, leaf)| Member {
                leaf: index.0,
                credential: crate::Credential::from_core(&leaf.credential),
                signature_key: leaf.signature_key.clone(),
            })
            .collect()
    }

    /// Returns `MLS-Exporter(label, context, length)` for the current epoch
    /// (RFC 9420 §8.5).
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::Crypto`] if `length` is too large for the
    /// suite's KDF.
    pub fn export_secret(
        &self,
        label: Vec<u8>,
        context: Vec<u8>,
        length: u32,
    ) -> Result<Vec<u8>, EmlsError> {
        let length = usize::try_from(length)
            .map_err(|_| EmlsError::invalid_argument("length exceeds the address space"))?;
        let secret =
            lock(&self.inner).export(&self.env_without_time(), &label, &context, length)?;
        Ok(secret.as_bytes().to_vec())
    }

    /// Returns every stored part of the group: what a store holding all the
    /// change sets written so far holds. For backups and migrations;
    /// ordinary persistence needs only the change sets.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::Protocol`] if a part is too large to encode.
    pub fn parts(&self) -> Result<Vec<Part>, EmlsError> {
        let changes = lock(&self.inner).state().to_parts()?;
        Ok(changes
            .put
            .into_iter()
            .map(|(k, value)| Part {
                key: k.to_bytes(),
                value,
            })
            .collect())
    }

    /// Returns a signed GroupInfo for the current epoch, as an
    /// `MLSMessage`, with the `external_pub` extension that lets a new
    /// client join by external commit, and the ratchet tree if
    /// `include_tree`.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::SignerUnavailable`] if the signer cannot sign
    /// now (the operation may be retried), and [`EmlsError::SignerFailed`]
    /// if it fails otherwise or its signature does not verify with the
    /// member's leaf key.
    pub fn group_info(
        &self,
        include_tree: bool,
        signer: Arc<dyn Signer>,
    ) -> Result<Vec<u8>, EmlsError> {
        let env = self.env_without_time();
        let step = lock(&self.inner).frame_group_info(
            &env,
            if include_tree {
                emls::group::RatchetTreeExtension::Included
            } else {
                emls::group::RatchetTreeExtension::Omitted
            },
        )?;
        let group_info = drive(step, &env, &*signer)?;
        encode_message(MlsMessageBody::GroupInfo(group_info))
    }

    /// Processes a received PublicMessage or PrivateMessage (an `MLSMessage`)
    /// at time `now` (seconds since the Unix epoch), writes the changes, and
    /// returns what the message was.
    ///
    /// When a commit removes this member, the writer gets a change set with
    /// `replace` set and no changes, which deletes the group's parts, and
    /// the result is [`Received::Removed`].
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::FutureEpoch`] for a message to hold and retry,
    /// [`EmlsError::PastEpoch`] for one to drop, [`EmlsError::Check`] for
    /// a message that breaks a rule (`DuplicateCommit` for a commit already
    /// applied, `OwnCommit` never: an own commit's echo merges it),
    /// [`EmlsError::Decode`] for malformed bytes, and
    /// [`EmlsError::StoreFailed`] if the writer fails. The group is then
    /// unchanged.
    pub fn process(
        &self,
        now: u64,
        message: Vec<u8>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<Received, EmlsError> {
        let message = decode_message(&message)?;
        let mut group = lock(&self.inner);
        let tx = group.prepare_process(&self.env(now), &message, &NoPsks)?;
        let received = Received::from_core(tx.output())?;
        let event = GroupEvent::MessageProcessed {
            received: received.clone(),
        };
        if matches!(received, Received::Removed { .. }) {
            // The transaction deletes the group if the store holds the
            // version this copy was loaded at.
            let group_id = tx.state().context().group_id.clone();
            writer
                .write(
                    ChangeSet::delete_all(group_id, tx.changes().base_version),
                    event,
                )
                .map_err(EmlsError::store)?;
            tx.apply();
        } else {
            persist(tx, &*writer, event)?;
        }
        Ok(received)
    }

    /// Encrypts application data as a PrivateMessage, writes the advanced
    /// ratchet, and returns the message (an `MLSMessage`) to send.
    /// `padding`, if any, hides the data's length.
    ///
    /// If `signer` reports its public key, that key is compared with the
    /// member's leaf key and the signature is not verified; otherwise the
    /// signature is verified in full. See [`Signer::public_key`] for what
    /// the comparison does not catch.
    ///
    /// # Errors
    ///
    /// Returns the callbacks' errors (see [`EmlsError`]),
    /// [`EmlsError::SignerFailed`] if the signer
    /// reports a key other than the member's or, reporting none, returns
    /// a signature that does not verify with it, and [`EmlsError::Check`]
    /// if the group no longer allows sending (`Reinitialized`). The group
    /// is then unchanged, and nothing may be sent.
    pub fn send_application(
        &self,
        now: u64,
        data: Vec<u8>,
        authenticated_data: Vec<u8>,
        padding: Option<Padding>,
        signer: Arc<dyn Signer>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<SentApplication, EmlsError> {
        let padding = core_padding(padding)?;
        let mut group = lock(&self.inner);
        let unsigned = group.frame_application(&self.env(now), data, authenticated_data)?;
        let (message, out) = Self::sign_and_send(
            &mut group,
            &self.env(now),
            unsigned,
            padding,
            &*signer,
            &*writer,
        )?;
        let generation = out.generation.ok_or_else(|| EmlsError::Protocol {
            reason: "a sent PrivateMessage has no generation".into(),
        })?;
        Ok(SentApplication {
            message,
            generation,
        })
    }

    /// Proposes adding the client of `key_package` (an `MLSMessage`).
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::InvalidArgument`] if `key_package` is not a
    /// KeyPackage, [`EmlsError::Check`] (`AddOnRule`) if the group's
    /// credential rules refuse its credential, and the errors of
    /// [`Self::send_application`].
    pub fn propose_add(
        &self,
        now: u64,
        key_package: Vec<u8>,
        wire_format: WireFormat,
        signer: Arc<dyn Signer>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<SentProposal, EmlsError> {
        let kp = decode_key_package(&key_package)?;
        self.propose(
            now,
            Proposal::Add(Box::new(kp)),
            wire_format,
            &*signer,
            &*writer,
        )
    }

    /// Proposes removing the member at `leaf`.
    ///
    /// # Errors
    ///
    /// The errors of [`Self::send_application`].
    pub fn propose_remove(
        &self,
        now: u64,
        leaf: u32,
        wire_format: WireFormat,
        signer: Arc<dyn Signer>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<SentProposal, EmlsError> {
        self.propose(
            now,
            Proposal::Remove(LeafIndex(leaf)),
            wire_format,
            &*signer,
            &*writer,
        )
    }

    /// Proposes removing this member (SelfRemove, draft-ietf-mls-extensions),
    /// as a PublicMessage. Every member must list proposal type 0x000a in
    /// its capabilities. Another member commits it; this member then
    /// processes that commit as [`Received::Removed`].
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::Check`] (`UnsupportedProposal`) if a member
    /// does not support SelfRemove, and the errors of
    /// [`Self::send_application`].
    pub fn propose_self_remove(
        &self,
        now: u64,
        signer: Arc<dyn Signer>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<SentProposal, EmlsError> {
        self.propose(
            now,
            emls_extensions::self_remove(),
            WireFormat::PublicMessage,
            &*signer,
            &*writer,
        )
    }

    /// Proposes a fresh encryption key for this member's leaf (an Update
    /// proposal). The new private key is written with the proposal and
    /// used once another member commits it. A member cannot commit its own
    /// Update: to refresh its own keys, a member commits with
    /// `force_path` instead.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::Check`] (`AddOnRule`) if the group's credential
    /// rules refuse this member's new leaf, for example because its
    /// certificate has expired, and the errors of
    /// [`Self::send_application`].
    pub fn propose_update(
        &self,
        now: u64,
        wire_format: WireFormat,
        signer: Arc<dyn Signer>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<SentProposal, EmlsError> {
        self.propose_update_rotating(now, wire_format, &*signer, None, &*writer)
    }

    /// Proposes a new leaf with a new signature key, that of `new_signer`
    /// (an Update proposal, RFC 9420 §12.1.2): `new_signer` signs the new
    /// leaf and `signer`, the current key, the proposal. The member keeps
    /// signing with `signer` until another member's commit includes the
    /// Update; from that commit's epoch on, it signs with `new_signer`.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::InvalidArgument`] if `new_signer` reports no
    /// public key, [`EmlsError::Check`] or [`EmlsError::InvalidState`] if
    /// the key is refused (another member's, for one), and the errors of
    /// [`Self::send_application`].
    pub fn propose_update_with_new_key(
        &self,
        now: u64,
        wire_format: WireFormat,
        signer: Arc<dyn Signer>,
        new_signer: Arc<dyn Signer>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<SentProposal, EmlsError> {
        let new_key = reported_key(&*new_signer)?;
        self.propose_update_rotating(
            now,
            wire_format,
            &*signer,
            Some((new_key, &*new_signer)),
            &*writer,
        )
    }

    /// Creates and stages a commit as [`Self::commit`] does, rotating
    /// this member's signature key to that of `new_signer` in the
    /// commit's path (RFC 9420 §12.4): `new_signer` signs the new leaf
    /// and the Welcome's GroupInfo, `signer` the commit. Once the commit
    /// is merged, the member signs with `new_signer`.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::InvalidArgument`] if `new_signer` reports no
    /// public key, and the errors of [`Self::commit`].
    pub fn commit_with_new_key(
        &self,
        now: u64,
        options: CommitOptions,
        signer: Arc<dyn Signer>,
        new_signer: Arc<dyn Signer>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<CommitResult, EmlsError> {
        let new_key = reported_key(&*new_signer)?;
        self.commit_rotating(
            now,
            options,
            &*signer,
            Some((new_key, &*new_signer)),
            &*writer,
        )
    }

    /// Erases the past epochs that have outlived the policy's
    /// `past_epoch_max_age` at time `now`, writing the erasures first.
    /// A commit erases them too; call this on a group that may go quiet,
    /// so that its old keys do not outlive the bound. Nothing is written
    /// if no epoch has expired.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::StoreFailed`]; the group is then unchanged.
    pub fn expire_past_epochs(
        &self,
        now: u64,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<(), EmlsError> {
        let mut group = lock(&self.inner);
        let tx = group.prepare_expire_past_epochs(&self.env(now))?;
        if tx.changes().is_empty() {
            tx.apply();
            return Ok(());
        }
        persist(tx, &*writer, GroupEvent::PastEpochsExpired)
    }

    /// Adopts the past epochs of `previous`, this member's group before
    /// it rejoined by external commit (see [`crate::join_group_external`]
    /// with `resync_leaf`), so that messages sent in them still open;
    /// writes them first. `previous` ends at time `now` and is kept as
    /// this group's policy keeps past epochs. `previous` itself is left
    /// as it was; discard it.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::Check`] if `previous` is not this member's
    /// former group (`GroupId`, `PreviousEpochs`, `PreviousLeafRemains`),
    /// and [`EmlsError::StoreFailed`]; the group is then unchanged.
    pub fn adopt_past_epochs(
        &self,
        now: u64,
        previous: Arc<Group>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<(), EmlsError> {
        if std::ptr::eq(self, &*previous) {
            return Err(EmlsError::invalid_argument(
                "a group cannot adopt its own epochs",
            ));
        }
        // The core takes the previous group by value; the binding's object
        // is shared, so it adopts from a copy rebuilt from its parts.
        let parts = lock(&previous.inner).state().to_parts()?;
        let previous = emls::group::Group::from_parts(
            parts.put.iter().map(|(k, v)| (k, v.as_slice())),
            &previous.registry,
        )?;
        let mut group = lock(&self.inner);
        let tx = group.prepare_adopt_past_epochs(&self.env(now), previous)?;
        persist(tx, &*writer, GroupEvent::PastEpochsAdopted)
    }

    /// Creates a commit of `options` and the cached proposals, and stages
    /// it: the writer stores what lets the group follow the commit when the
    /// delivery service echoes it back, even after a restart. Send the
    /// commit only after this returns; send the Welcome, and call
    /// [`Self::merge`], only once the delivery service accepted the commit.
    /// The group stays in its epoch until then.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::Check`] for an invalid proposal list, or
    /// (`AddOnRule`) if the group's credential rules refuse a credential
    /// it adds or this member's new leaf in the commit's path, for example
    /// because its certificate has expired,
    /// [`EmlsError::InvalidArgument`] for an entry of `options.add` that is
    /// not a KeyPackage, and the callbacks' errors (see [`EmlsError`]). The
    /// group is then
    /// unchanged.
    pub fn commit(
        &self,
        now: u64,
        options: CommitOptions,
        signer: Arc<dyn Signer>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<CommitResult, EmlsError> {
        self.commit_rotating(now, options, &*signer, None, &*writer)
    }

    /// Moves the group into the epoch of its own commit, once the delivery
    /// service has accepted it, writing the new epoch first. Processing the
    /// commit's echo instead has the same effect; a staged commit that is
    /// neither merged nor echoed is simply dropped, and its record is
    /// erased when the group leaves the epoch.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::EpochChanged`] if the group has left the epoch
    /// the commit was made in (another commit won),
    /// [`EmlsError::InvalidState`] if `staged` was already merged or
    /// discarded or belongs to another group, and
    /// [`EmlsError::StoreFailed`]. The group is then unchanged, and
    /// `staged` is still usable after a failed write.
    pub fn merge(
        &self,
        staged: Arc<StagedCommit>,
        writer: Arc<dyn ChangeWriter>,
    ) -> Result<Received, EmlsError> {
        let mut slot = lock(&staged.inner);
        let commit = slot
            .as_ref()
            .ok_or_else(|| EmlsError::invalid_state("the staged commit was already used"))?;
        let mut group = lock(&self.inner);
        if group.state().context().group_id != staged.group_id {
            return Err(EmlsError::invalid_state(
                "the staged commit belongs to another group",
            ));
        }
        let tx = group.prepare_merge(commit.clone())?;
        let received = Received::from_core(tx.output())?;
        persist(
            tx,
            &*writer,
            GroupEvent::CommitMerged {
                received: received.clone(),
            },
        )?;
        *slot = None;
        Ok(received)
    }
}

impl Group {
    /// Proposes an update of this member's leaf, signing with `signer`
    /// and, given `rotation`, putting its key in the new leaf and signing
    /// that leaf with its signer.
    ///
    /// # Errors
    ///
    /// Returns as [`Self::propose_update`] does.
    fn propose_update_rotating(
        &self,
        now: u64,
        wire_format: WireFormat,
        signer: &dyn Signer,
        rotation: Option<(Vec<u8>, &dyn Signer)>,
        writer: &dyn ChangeWriter,
    ) -> Result<SentProposal, EmlsError> {
        let env = self.env(now);
        let mut group = lock(&self.inner);
        let leaf = LeafChange {
            signature_key: rotation.as_ref().map(|(key, _)| key.clone()),
            ..LeafChange::default()
        };
        let step = group.frame_update(&env, &mut OsRandom, leaf, wire_format.into(), Vec::new())?;
        let rotation = rotation.as_ref().map(|(key, new)| (key.as_slice(), *new));
        let unsigned = drive_rotating(step, &env, signer, rotation)?;
        Self::sent_proposal(Self::sign_and_send(
            &mut group,
            &env,
            unsigned,
            CorePadding::NONE,
            signer,
            writer,
        )?)
    }
    /// Creates and stages a commit of `options`, rotating the member's
    /// signature key to the key `rotation` names, whose signer signs the
    /// new leaf and the Welcome's GroupInfo; see [`Self::commit`] and
    /// [`Self::commit_with_new_key`].
    fn commit_rotating(
        &self,
        now: u64,
        options: CommitOptions,
        signer: &dyn Signer,
        rotation: Option<(Vec<u8>, &dyn Signer)>,
        writer: &dyn ChangeWriter,
    ) -> Result<CommitResult, EmlsError> {
        let env = self.env(now);
        let mut proposals = Vec::with_capacity(options.add.len() + options.remove.len());
        for kp in &options.add {
            proposals.push(Proposal::Add(Box::new(decode_key_package(kp)?)));
        }
        proposals.extend(
            options
                .remove
                .iter()
                .map(|&leaf| Proposal::Remove(LeafIndex(leaf))),
        );
        let core_options = CoreCommitOptions {
            proposals,
            include_cached: options.include_cached,
            cached_proposal_mode: Default::default(),
            force_path: options.force_path,
            wire_format: options.wire_format.into(),
            ratchet_tree_in_welcome: options.ratchet_tree_in_welcome,
            welcome_per_joiner: options.welcome_per_joiner,
            authenticated_data: options.authenticated_data,
            padding: core_padding(options.padding)?,
            leaf: rotation.as_ref().map(|(key, _)| LeafChange {
                signature_key: Some(key.clone()),
                ..LeafChange::default()
            }),
            first_path_secret: None,
            reuse_guard: None,
            group_info_extensions: emls::messages::Extensions::default(),
        };
        let mut group = lock(&self.inner);
        let step = group.commit(&env, &mut OsRandom, core_options, &NoPsks)?;
        let out = drive_rotating(
            step,
            &env,
            signer,
            rotation.as_ref().map(|(key, new)| (key.as_slice(), *new)),
        )?;
        let commit = encode(&out.message)?;
        let welcome = out.welcome.as_ref().map(encode).transpose()?;
        let joiner_welcomes = out
            .joiner_welcomes
            .iter()
            .map(|w| {
                Ok(crate::JoinerWelcome {
                    leaf: w.leaf.0,
                    key_package_ref: w.key_package_ref.0.clone(),
                    welcome: encode(&w.welcome)?,
                })
            })
            .collect::<Result<Vec<_>, EmlsError>>()?;
        let tx = group.prepare_stage(&out.staged)?;
        persist(
            tx,
            writer,
            GroupEvent::CommitStaged {
                commit: commit.clone(),
                welcome: welcome.clone(),
                joiner_welcomes: joiner_welcomes.clone(),
            },
        )?;
        Ok(CommitResult {
            commit,
            welcome,
            joiner_welcomes,
            staged: Arc::new(StagedCommit {
                group_id: group.state().context().group_id.clone(),
                inner: Lock::new(Some(out.staged)),
            }),
            skipped: out.skipped.into_iter().map(|r| r.0).collect(),
        })
    }
}

/// Returns the public key `signer` reports, the key of a rotation.
///
/// # Errors
///
/// Returns [`EmlsError::SignerUnavailable`] or [`EmlsError::SignerFailed`]
/// if the signer fails, and [`EmlsError::InvalidArgument`] if it reports
/// no key.
fn reported_key(signer: &dyn Signer) -> Result<Vec<u8>, EmlsError> {
    signer
        .public_key()
        .map_err(EmlsError::signer)?
        .ok_or_else(|| EmlsError::invalid_argument("the new signer reports no public key"))
}

/// A commit this member made, waiting for the delivery service to accept
/// it; pass it to [`Group::merge`] then. It lives only in memory: after a
/// restart, the group follows its commit from the echo.
#[derive(uniffi::Object)]
pub struct StagedCommit {
    /// The group the commit was made in.
    group_id: Vec<u8>,
    /// The commit, until merged or discarded.
    inner: Lock<Option<CoreStagedCommit>>,
}

impl core::fmt::Debug for StagedCommit {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("StagedCommit(..)")
    }
}

#[uniffi::export]
impl StagedCommit {
    /// Drops the commit's secrets now, as when the delivery service
    /// rejected the commit. The group needs no write: its record of the
    /// commit is erased when it leaves the epoch.
    pub fn discard(&self) {
        *lock(&self.inner) = None;
    }
}

/// A join by external commit, waiting for the delivery service to accept
/// the commit.
#[derive(uniffi::Object)]
pub struct ExternalJoin {
    /// The commit, to send.
    commit: Vec<u8>,
    /// The joined group and its parts, until accepted.
    inner: Lock<Option<ExternalJoined>>,
    /// Whether the join rejoins a group the member is still in, whose
    /// stored parts it then replaces.
    resync: bool,
    /// The registry the joined group runs with.
    registry: Arc<Registry>,
}

impl core::fmt::Debug for ExternalJoin {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ExternalJoin(..)")
    }
}

impl ExternalJoin {
    /// Wraps a finished external join, a rejoin if `resync`, whose group
    /// runs with `registry`.
    pub(crate) fn wrap(
        joined: ExternalJoined,
        resync: bool,
        registry: Arc<Registry>,
    ) -> Result<Arc<Self>, EmlsError> {
        Ok(Arc::new(Self {
            commit: encode(&joined.message)?,
            inner: Lock::new(Some(joined)),
            resync,
            registry,
        }))
    }
}

#[uniffi::export]
impl ExternalJoin {
    /// Returns the external commit (an `MLSMessage`) to send.
    pub fn commit(&self) -> Vec<u8> {
        self.commit.clone()
    }

    /// Stores the joined group, once the delivery service accepted the
    /// commit, and returns it. A rejoin (`resync_leaf` set) replaces the
    /// group stored under the same ID; any other join creates it.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::InvalidState`] if the join was already
    /// accepted, [`EmlsError::AlreadyExists`] if a join that is not a
    /// rejoin finds a group stored under the same ID, and
    /// [`EmlsError::StoreFailed`] if the writer fails, after which
    /// `accept` may be called again.
    pub fn accept(&self, writer: Arc<dyn ChangeWriter>) -> Result<Arc<Group>, EmlsError> {
        let mut slot = lock(&self.inner);
        let joined = slot
            .as_ref()
            .ok_or_else(|| EmlsError::invalid_state("the external join was already accepted"))?;
        let group_id = joined.group.state().context().group_id.clone();
        let mut changes = ChangeSet::new(group_id, &joined.changes);
        changes.create = !self.resync;
        changes.replace = self.resync;
        writer
            .write(changes, GroupEvent::ExternalJoinAccepted)
            .map_err(EmlsError::store)?;
        let joined = slot
            .take()
            .expect("the slot was checked to be full under the same lock");
        Ok(Group::wrap(joined.group, self.registry.clone()))
    }
}

/// How to commit. In Kotlin every field but `wire_format` has a default.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct CommitOptions {
    /// Clients to add, by KeyPackage (`MLSMessage`).
    #[uniffi(default)]
    pub add: Vec<Vec<u8>>,
    /// Members to remove, by leaf.
    #[uniffi(default)]
    pub remove: Vec<u32>,
    /// Whether to include every proposal cached in this epoch.
    #[uniffi(default = true)]
    pub include_cached: bool,
    /// Whether to send an UpdatePath even when no proposal requires one:
    /// refreshes this member's keys (post-compromise security).
    #[uniffi(default = true)]
    pub force_path: bool,
    /// How to send the commit.
    pub wire_format: WireFormat,
    /// Whether the Welcome carries the ratchet tree; otherwise new members
    /// need it from elsewhere.
    #[uniffi(default = true)]
    pub ratchet_tree_in_welcome: bool,
    /// Whether to make one Welcome per added member, in
    /// `CommitResult::joiner_welcomes`, so that no joiner learns who else
    /// is added; otherwise one Welcome for all of them, in
    /// `CommitResult::welcome`.
    #[uniffi(default = false)]
    pub welcome_per_joiner: bool,
    /// Authenticated data for the commit message.
    #[uniffi(default)]
    pub authenticated_data: Vec<u8>,
    /// The padding of a commit sent as a PrivateMessage; none if absent.
    #[uniffi(default = None)]
    pub padding: Option<Padding>,
}

/// A staged commit, ready to send.
#[derive(Debug, uniffi::Record)]
pub struct CommitResult {
    /// The commit (`MLSMessage`), for the group.
    pub commit: Vec<u8>,
    /// The Welcome (`MLSMessage`) for added members, if any; send it only
    /// once the commit was accepted. Absent with
    /// `CommitOptions::welcome_per_joiner`.
    pub welcome: Option<Vec<u8>>,
    /// With `CommitOptions::welcome_per_joiner`, one Welcome per added
    /// member, sent like `welcome`; empty otherwise.
    pub joiner_welcomes: Vec<crate::JoinerWelcome>,
    /// The commit to merge once accepted.
    pub staged: Arc<StagedCommit>,
    /// References of cached proposals left out because they conflicted
    /// with others.
    pub skipped: Vec<Vec<u8>>,
}

/// Sent application data.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SentApplication {
    /// The message (`MLSMessage`), to send.
    pub message: Vec<u8>,
    /// The generation of the member's application ratchet key that
    /// protected it: from 0 in each epoch, one per message. With the epoch
    /// and the member's leaf it identifies the message, as receivers'
    /// [`Received::Application`] reports it.
    pub generation: u32,
}

/// A sent proposal.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct SentProposal {
    /// The proposal (`MLSMessage`), to send.
    pub message: Vec<u8>,
    /// Its reference, under which the group caches it.
    pub reference: Vec<u8>,
}
