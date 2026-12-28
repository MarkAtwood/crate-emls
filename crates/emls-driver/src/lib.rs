//! A thin driver that persists emls groups through a caller-supplied
//! [`Store`].
//!
//! The emls core computes; it never writes. Each of its operations returns
//! the new state and the [`Changes`] that take the stored parts there. This
//! crate does the bookkeeping every caller would otherwise repeat:
//!
//! - one operation produces one [`Store::write`], with the changes as a
//!   single batch the store applies atomically;
//! - the caller's group value is changed only after that write succeeds,
//!   so memory and store never disagree, and a failed write leaves the old
//!   state in place. The driver uses the core's two-phase operations for
//!   this: it writes a [`Transaction`]'s changes and then applies it, or
//!   drops it if the write fails, and never copies the group;
//! - a message is returned to the caller for sending only after the state
//!   it depends on (a used ratchet key, a cached proposal, a commit's path
//!   secrets) is stored, so a crash can never cause a key to be reused or
//!   leave a member unable to follow its own commit;
//! - multi-step operations are driven through an [`AsyncSigner`].
//!
//! # Cancellation
//!
//! A call whose future is dropped while its write is in flight, or that
//! fails with a store error that leaves unknown whether the write
//! committed, may leave the store ahead of the caller's group: the store
//! applied the write, the group was not changed. Load the group again
//! before using it. Its next write from the old copy names the old
//! version, which the store refuses ([`Store::write`]), so nothing is
//! overwritten.
//!
//! # Exactly-once delivery
//!
//! [`Driver::process`] stores the consumed ratchet key, then returns what
//! the message held. Delivered again, the message fails with
//! [`SecretTreeError::GenerationConsumed`](emls::secret_tree::SecretTreeError::GenerationConsumed),
//! since its key is erased; so a crash, or a dropped future, between the
//! write and the caller's own record would lose it. A member's own
//! message come back to it fails the same lookup and is reported as
//! [`Received::OwnMessage`], which delivers nothing and changes nothing. [`Store::write`]
//! therefore receives the operation's output as an [`Event`]: a store
//! that keeps the message's content ([`Event::Processed`]) in the same
//! transaction as the changes delivers every message exactly once. The
//! same holds for a sent message ([`Event::Sent`]), a commit and its
//! Welcomes ([`Event::CommitStaged`]) and an exported secret
//! ([`Event::Exported`]). A store that ignores the event delivers at
//! most once.
//!
//! # One task per group
//!
//! The driver loads a group, acts and writes. Two operations on one
//! group that overlap both start from the same stored state, and the
//! second write would undo the first: a used ratchet key stored as
//! unused again, so the next message reuses its key and nonce (RFC 9420
//! §9.1); a consumed key back; a proposal cached by one stored after the
//! other's commit erased the epoch's proposals. Each write therefore
//! names the version it was made over ([`Changes::base_version`]), and a
//! [`Store`] refuses a write over another
//! version: the second operation fails with [`DriverError::Store`], its
//! group copy unchanged and stale, and the caller reloads the group
//! before trying again. A new group's write, from a create or join,
//! names no version and is refused if any group is stored under its ID,
//! so two joins of one Welcome cannot both be written. Run each group's operations one after another
//! where you can, for example through a queue per group, so that this
//! is a safety net rather than a retry loop; operations on different
//! groups may run concurrently.
//!
//! # Sending a Welcome
//!
//! A commit's Welcome is sent, and the commit merged, only after the
//! delivery service has accepted the commit; see
//! [`CommitOutput::welcome`]. Store the Welcome (and any per-joiner
//! Welcomes or GroupInfo the application sends after acceptance) with
//! the stage, from [`Event::CommitStaged`], or at least before handing
//! the commit to the delivery service: after a crash the commit's echo
//! moves the group into the new epoch with the added members in its
//! tree, and no API makes their Welcome again.
//!
//! # Runtime
//!
//! The driver has no runtime dependency, no threads, no timers and no
//! locks. The [`Store`] and [`AsyncSigner`] futures are polled by whatever
//! executor the caller uses. The futures are not required to be `Send`;
//! a driver future is `Send` when the store's and signer's futures, the
//! randomness source and the PSK store are, so the same driver serves a
//! single-threaded executor and a work-stealing one. Randomness and PSKs
//! are generic for that reason: a `&mut dyn RandomSource` would make
//! every future `!Send`. Callers holding trait objects pass a reference
//! to them, as `&mut &mut dyn RandomSource` and `&&dyn PskStore`.
//! The compiler sees that through a concrete store type; code generic
//! over `S: Store` that needs a `Send` future spawns from a function
//! that names the store type, or bounds `S` on a wrapper of its own.
//!
//! [`MemoryStore`] is a store for tests and examples.
//!
//! Like the core, the driver is `no_std` with `alloc`.
#![no_std]
extern crate alloc;

// The crate whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same version.
pub use emls;

use alloc::{collections::BTreeMap, vec::Vec};
use core::future::Future;
use emls::messages::{KeyPackageRef, ProposalRef};
use emls::padding::Padding;
use emls::{
    Env, Error,
    group::{
        CommitOptions, CommitOutput, CreateParams, ExternalJoinParams, ExternalJoined, Group,
        JoinInput, LeafChange, Outgoing, PskStore, Received, StagedCommit,
    },
    hub::{HubGroup, Staged},
    messages::{Bytes, GroupInfo, MlsMessage, Proposal, RatchetTree, Welcome, WireFormat},
    registry::Registry,
    seed::PathSeeds,
    state::{Changes, PartKey, Policy, Transaction},
    step::{Resume, SignRequest, SignResponse, Signer, Step},
};
use emls_crypto::{CryptoError, RandomSource, Secret};

/// Durable storage for the parts of many groups, keyed by group ID.
///
/// Implementations apply each call atomically: after a crash the store
/// holds either all of a write's changes or none of them.
pub trait Store {
    /// Why a store operation failed.
    type Error: core::error::Error + Send + Sync + 'static;

    /// Loads every part stored for `group_id`; empty if there are none.
    fn load(
        &mut self,
        group_id: &[u8],
    ) -> impl Future<Output = Result<Vec<(PartKey, Bytes)>, Self::Error>>;

    /// Applies `changes` to the parts of `group_id` as one transaction:
    /// with [`Changes::replace`] every stored part of the group is deleted
    /// first, then every `put` is written and every `erase` deleted.
    /// Deleting replaced and erased parts is required for forward
    /// secrecy.
    ///
    /// The store must refuse, with the check and the write in one
    /// transaction, even when one task writes each group (a call that is
    /// cancelled, or fails without saying whether it committed, leaves
    /// the caller's group behind the store, and only this check stops its
    /// next write):
    ///
    /// - changes whose [`Changes::base_version`] is set and is not the
    ///   version stored in the group's [`PartKey::Version`] part. A group
    ///   with parts but no `Version` part, stored before that part
    ///   existed, is at version 0; a group with no parts has no version.
    /// - changes that [replace](Changes::replace) the group with no base
    ///   version, a new group from a create or join, if any part is
    ///   stored for `group_id`: two joins of one Welcome would otherwise
    ///   both be written, the second resetting the first's used keys.
    ///
    /// `event` is the operation the changes are for, with what it returns
    /// to the caller. A store that keeps that output, a received
    /// message's content say, in the same transaction as the changes
    /// delivers it exactly once: the driver returns it only after this
    /// write, so a crash in between loses it otherwise. A store with no
    /// such need ignores `event`.
    fn write(
        &mut self,
        group_id: &[u8],
        changes: &Changes,
        event: Event<'_>,
    ) -> impl Future<Output = Result<(), Self::Error>>;
}

/// The operation a [`Store::write`] stores the changes of, with the
/// output the driver returns once the write succeeds, for a store that
/// keeps the output in the same transaction.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Event<'a> {
    /// [`Driver::create`] made a group.
    Created,
    /// [`Driver::join`] joined a group from a Welcome. `consumed` is the
    /// reference of the KeyPackage used (`None` for a last-resort one),
    /// whose private keys may be deleted once the write is durable.
    Joined {
        /// The KeyPackage the Welcome was for.
        consumed: Option<&'a KeyPackageRef>,
    },
    /// [`Driver::store_external_join`] stored the group an accepted
    /// external commit made.
    ExternalJoined,
    /// [`Driver::process`] or [`Driver::follow_own_commit`] processed a
    /// message; this is what it held. Its ratchet key is erased by this
    /// write, so the message cannot be processed again.
    Processed(&'a Received),
    /// [`Driver::send_application`], [`Driver::send_proposal`] or
    /// [`Driver::send_update`] made a message to send once this write is
    /// durable.
    Sent(&'a Outgoing),
    /// [`Driver::commit`] staged a commit: send it once this write is
    /// durable, and its Welcomes once the delivery service accepts it.
    /// Storing the Welcomes here keeps them past a crash; no API makes
    /// them again.
    CommitStaged(&'a CommitOutput),
    /// [`Driver::merge`] merged an accepted commit.
    Merged(&'a Received),
    /// [`Driver::safe_export`] took a component's secret, which this
    /// write erases from the group, so it cannot be taken again.
    Exported(&'a Secret),
    /// [`Driver::expire_past_epochs`], [`Driver::set_policy`],
    /// [`Driver::adopt_past_epochs`] or
    /// [`Driver::forget_later_epochs`] changed the group's own records;
    /// there is no output.
    Maintained,
    /// [`Driver::follow`] started following a group as a hub.
    Followed,
    /// [`Driver::apply`] applied a message the hub validated.
    Applied,
}

/// Signs content, possibly asynchronously (a remote signer or HSM).
///
/// Every synchronous [`Signer`] is an `AsyncSigner` whose error is a
/// [`CryptoError`].
pub trait AsyncSigner {
    /// Why signing failed, as the signer reports it: for a remote signer,
    /// say, whether the service timed out, throttled the request or
    /// refused the key. The driver returns it unchanged in
    /// [`DriverError::Sign`], so that the application can tell a retry
    /// from giving up. It is bounded as a store's error is, so that a
    /// [`DriverError`] is itself an error whatever the signer.
    type Error: core::error::Error + Send + Sync + 'static;

    /// Signs `content` with the member's signature key.
    fn sign(&self, content: &[u8]) -> impl Future<Output = Result<Bytes, Self::Error>>;

    /// Answers `request`: signs its content with the key its
    /// [`public_key`](SignRequest::public_key) names, as
    /// [`Signer::sign_request`] does. The driver signs every request
    /// through this. The default signs with [`Self::sign`], which suits a
    /// signer with one key; a signer that holds the old and the new key
    /// of a rotation picks by the request's key.
    fn sign_request(
        &self,
        request: &SignRequest,
    ) -> impl Future<Output = Result<Bytes, Self::Error>> {
        self.sign(&request.content)
    }

    /// Returns the public key of the key [`Self::sign`] signs with, if
    /// the signer knows it, as [`Signer::public_key`] does. The driver
    /// asks for it after each signature of a message it sends and passes
    /// it with the signature in a [`SignResponse`]. The default reports
    /// none, and every signature is then verified in full.
    fn public_key(&self) -> Option<&[u8]> {
        None
    }
}

impl<T: Signer + ?Sized> AsyncSigner for T {
    type Error = CryptoError;

    fn sign(&self, content: &[u8]) -> impl Future<Output = Result<Bytes, CryptoError>> {
        core::future::ready(Signer::sign(self, content))
    }

    fn sign_request(
        &self,
        request: &SignRequest,
    ) -> impl Future<Output = Result<Bytes, CryptoError>> {
        core::future::ready(Signer::sign_request(self, request))
    }

    fn public_key(&self) -> Option<&[u8]> {
        Signer::public_key(self)
    }
}

/// Why a driver operation failed: `E` is the store's error, `G` the
/// signer's ([`AsyncSigner::Error`]). An operation that signs nothing has
/// `G` [`Infallible`](core::convert::Infallible), the default; to return
/// its error where a signer's is expected, [`widen`](Self::widen) it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum DriverError<E, G = core::convert::Infallible> {
    /// The protocol operation was refused or failed; nothing was written.
    #[error("the protocol operation failed")]
    Protocol(#[source] Error),
    /// The signer failed, for the reason it gives; nothing was written.
    #[error("signing failed")]
    Sign(#[source] G),
    /// The store failed. The group in memory is unchanged; whether the
    /// store applied the write is up to its atomicity guarantee. If it may
    /// have, load the group again before using it, as after a cancelled
    /// call (see the [module docs](self)).
    #[error("the store failed")]
    Store(#[source] E),
    /// The store holds no parts for the group.
    #[error("no group is stored under this ID")]
    NotFound,
    /// The store already holds a group under this ID, which creating,
    /// joining or following it again would overwrite; nothing was
    /// written. A repeated or late Welcome, for one, would put the member
    /// back in an epoch the group has left. To replace a group, delete it
    /// first.
    #[error("a group is already stored under this ID")]
    AlreadyExists,
}

impl<E> DriverError<E> {
    /// Returns this error of an operation that signs nothing as the error
    /// type of one whose signer fails with `G`, so that one function can
    /// `?` both: `driver.process(..).await.map_err(DriverError::widen)?`.
    pub fn widen<G>(self) -> DriverError<E, G> {
        match self {
            Self::Protocol(e) => DriverError::Protocol(e),
            Self::Sign(never) => match never {},
            Self::Store(e) => DriverError::Store(e),
            Self::NotFound => DriverError::NotFound,
            Self::AlreadyExists => DriverError::AlreadyExists,
        }
    }
}

impl<E, G> From<Error> for DriverError<E, G> {
    fn from(e: Error) -> Self {
        Self::Protocol(e)
    }
}

/// The result type of driver operations: `E` is the store's error, `G`
/// the signer's, [`Infallible`](core::convert::Infallible) for an
/// operation that signs nothing.
pub type DriverResult<T, E, G = core::convert::Infallible> = Result<T, DriverError<E, G>>;

/// Runs a [`Step`] to completion, asking `signer` for each signature
/// through [`AsyncSigner::sign_request`]. No store is involved, so the
/// error's store type is [`Infallible`](core::convert::Infallible).
///
/// # Errors
///
/// Returns [`DriverError::Sign`] if the signer fails and
/// [`DriverError::Protocol`] for an error of the operation.
pub async fn drive<P: Resume, A: AsyncSigner + ?Sized>(
    step: Step<P, P::Output>,
    env: &Env<'_>,
    rng: &mut impl RandomSource,
    signer: &A,
) -> DriverResult<P::Output, core::convert::Infallible, A::Error> {
    run(step, env, rng, signer).await
}

/// [`drive`], with the error typed for a driver operation over a store
/// whose error is `E`, which `drive` never returns.
async fn run<P: Resume, E, A: AsyncSigner + ?Sized>(
    mut step: Step<P, P::Output>,
    env: &Env<'_>,
    rng: &mut impl RandomSource,
    signer: &A,
) -> DriverResult<P::Output, E, A::Error> {
    loop {
        match step {
            Step::Done(out) => return Ok(out),
            Step::NeedSignature(request, pending) => {
                let signature = signer
                    .sign_request(&request)
                    .await
                    .map_err(DriverError::Sign)?;
                step = pending.resume(env, rng, signature)?;
            }
        }
    }
}

/// Persists groups through a [`Store`].
#[derive(Debug)]
pub struct Driver<S> {
    /// Where the parts of every group live.
    store: S,
}

impl<S: Store> Driver<S> {
    /// Wraps `store`.
    pub const fn new(store: S) -> Self {
        Self { store }
    }

    /// Returns the store.
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// Returns the store for changes the caller makes itself.
    pub const fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Returns the store, consuming the driver.
    pub fn into_store(self) -> S {
        self.store
    }

    /// Writes `changes` for `group_id`, for `event`.
    async fn write<G>(
        &mut self,
        group_id: &[u8],
        changes: &Changes,
        event: Event<'_>,
    ) -> DriverResult<(), S::Error, G> {
        if changes.is_empty() {
            return Ok(());
        }
        self.store
            .write(group_id, changes, event)
            .await
            .map_err(DriverError::Store)
    }

    /// Writes the changes of `tx`, with the event `event` makes of its
    /// output, and, once they are stored, applies it. If the write fails,
    /// `tx` is dropped and its group left unchanged.
    async fn persist<O, G>(
        &mut self,
        tx: Transaction<'_, O>,
        event: impl FnOnce(&O) -> Event<'_>,
    ) -> DriverResult<O, S::Error, G> {
        self.write(
            &tx.state().context().group_id,
            tx.changes(),
            event(tx.output()),
        )
        .await?;
        Ok(tx.apply())
    }

    /// Loads the stored parts of `group_id`.
    async fn parts<G>(
        &mut self,
        group_id: &[u8],
    ) -> DriverResult<Vec<(PartKey, Bytes)>, S::Error, G> {
        let parts = self
            .store
            .load(group_id)
            .await
            .map_err(DriverError::Store)?;
        if parts.is_empty() {
            return Err(DriverError::NotFound);
        }
        Ok(parts)
    }

    /// Fails with [`DriverError::AlreadyExists`] if the store holds parts
    /// for `group_id`, before any work is done. The check and the write
    /// that follows it are not one transaction; the store's own check of
    /// a new group's write is what refuses an overlapping one.
    async fn absent<G>(&mut self, group_id: &[u8]) -> DriverResult<(), S::Error, G> {
        let parts = self
            .store
            .load(group_id)
            .await
            .map_err(DriverError::Store)?;
        if parts.is_empty() {
            Ok(())
        } else {
            Err(DriverError::AlreadyExists)
        }
    }

    /// Loads a member's group.
    ///
    /// # Errors
    ///
    /// Returns [`DriverError::NotFound`] if nothing is stored under
    /// `group_id`, and [`DriverError::Protocol`] if the parts do not form
    /// a group.
    pub async fn load(
        &mut self,
        registry: &Registry,
        group_id: &[u8],
    ) -> DriverResult<Group, S::Error> {
        let parts = self.parts(group_id).await?;
        Ok(Group::from_parts(
            parts.iter().map(|(k, v)| (k, v.as_slice())),
            registry,
        )?)
    }

    /// Creates a group and stores it.
    ///
    /// # Errors
    ///
    /// Returns [`DriverError::AlreadyExists`] if a group is stored under
    /// the ID, and the errors of [`Group::create`], of the signer and of
    /// the store.
    pub async fn create<A: AsyncSigner + ?Sized>(
        &mut self,
        env: &Env<'_>,
        rng: &mut impl RandomSource,
        params: CreateParams,
        signer: &A,
    ) -> DriverResult<Group, S::Error, A::Error> {
        self.absent(&params.group_id).await?;
        let created = run(Group::create(env, rng, params)?, env, rng, signer).await?;
        let group_id = created.group.state().context().group_id.clone();
        self.write(&group_id, &created.changes, Event::Created)
            .await?;
        Ok(created.group)
    }

    /// Joins a group from a Welcome and stores it. Returns the group and
    /// the reference of the KeyPackage to delete with its private keys
    /// (`None` for a last-resort KeyPackage); the group is stored first,
    /// so a crash between the two leaves a KeyPackage that can no longer
    /// be used rather than a lost group.
    ///
    /// # Errors
    ///
    /// Returns [`DriverError::AlreadyExists`] if the group is already
    /// stored, as when a Welcome is delivered twice, and the errors of
    /// [`Group::join`] and of the store.
    pub async fn join(
        &mut self,
        env: &Env<'_>,
        welcome: &Welcome,
        input: JoinInput<'_>,
        psks: &impl PskStore,
    ) -> DriverResult<(Group, Option<KeyPackageRef>), S::Error> {
        let joined = Group::join(env, welcome, input, psks)?;
        let group_id = joined.group.state().context().group_id.clone();
        self.absent(&group_id).await?;
        let event = Event::Joined {
            consumed: joined.consumed.as_ref(),
        };
        self.write(&group_id, &joined.changes, event).await?;
        Ok((joined.group, joined.consumed))
    }

    /// Starts joining a group by external commit (RFC 9420 §12.4.3.2):
    /// runs [`Group::join_external`] with `signer` and returns the commit
    /// to send with the group it makes, without storing anything. The
    /// group is valid only once the delivery service accepts the commit;
    /// then store it with [`store_external_join`](Self::store_external_join).
    ///
    /// RFC 9420 §12.4.3.1 has a client refuse a group whose ID matches
    /// one it is already in, and the driver applies that to external
    /// joins too: unless `params.resync` names the member's own old leaf,
    /// a group already stored under the GroupInfo's ID is refused. A
    /// resync rejoins the stored group under the same ID, so it may find
    /// one; load that group first if its past epochs are wanted
    /// ([`adopt_past_epochs`](Self::adopt_past_epochs)), since storing the
    /// rejoin replaces it.
    ///
    /// # Errors
    ///
    /// Returns [`DriverError::AlreadyExists`] if a group is stored under
    /// the ID and the join is not a resync, and the errors of
    /// [`Group::join_external`], of the signer and of the store.
    #[expect(
        clippy::too_many_arguments,
        reason = "Group::join_external's inputs and the signer"
    )]
    pub async fn join_external<A: AsyncSigner + ?Sized>(
        &mut self,
        env: &Env<'_>,
        rng: &mut impl RandomSource,
        group_info: &GroupInfo,
        ratchet_tree: Option<&RatchetTree>,
        params: ExternalJoinParams,
        psks: &impl PskStore,
        signer: &A,
    ) -> DriverResult<ExternalJoined, S::Error, A::Error> {
        let group_id = &group_info.group_context.group_id;
        let resync = params.resync.is_some();
        if !resync {
            self.absent(group_id).await?;
        }
        let step = Group::join_external(env, rng, group_info, ratchet_tree, params, psks)?;
        let mut joined = run(step, env, rng, signer).await?;
        if resync {
            // The rejoin replaces the stored group: as the version it was
            // made over, if the old group changes first, the write fails.
            joined.changes.base_version = self.stored_version(group_id).await?;
        }
        Ok(joined)
    }

    /// Returns the version of the group stored under `group_id`, as
    /// [`Store::write`] reads it: its [`PartKey::Version`] part, 0 if it
    /// has parts but none, and `None` if it has no parts.
    async fn stored_version<G>(
        &mut self,
        group_id: &[u8],
    ) -> DriverResult<Option<u64>, S::Error, G> {
        let parts = self
            .store
            .load(group_id)
            .await
            .map_err(DriverError::Store)?;
        if parts.is_empty() {
            return Ok(None);
        }
        Ok(Some(
            parts
                .iter()
                .find(|(k, _)| *k == PartKey::Version)
                .map_or(Ok(0), |(_, v)| {
                    v.as_slice()
                        .try_into()
                        .map(u64::from_be_bytes)
                        .map_err(|_| emls::Error::CorruptState("a malformed version part"))
                })?,
        ))
    }

    /// Stores the group an external commit made, once the delivery
    /// service has accepted the commit, replacing whatever was stored
    /// under its ID (the member's old group, for a resync), and returns
    /// the group.
    ///
    /// # Errors
    ///
    /// Returns the errors of the store; nothing is then stored.
    pub async fn store_external_join(
        &mut self,
        joined: ExternalJoined,
    ) -> DriverResult<Group, S::Error> {
        let group_id = joined.group.state().context().group_id.clone();
        self.write(&group_id, &joined.changes, Event::ExternalJoined)
            .await?;
        Ok(joined.group)
    }

    /// Processes a message for `group`, stores the result, and only then
    /// updates `group` and returns what the message held. The write's
    /// [`Event::Processed`] carries it too, for a store that keeps it in
    /// the same transaction; otherwise it is lost if the caller stops
    /// first (see the [module docs](self)). When the
    /// member has been removed, the group's
    /// parts are deleted, provided the store still holds the version
    /// `group` was loaded at: a stale copy of a group the member has since
    /// rejoined fails with the store's error and deletes nothing.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::process`] and of the store; `group`
    /// is then unchanged.
    pub async fn process(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
        message: &MlsMessage,
        psks: &impl PskStore,
    ) -> DriverResult<Received, S::Error> {
        self.persist(group.prepare_process(env, message, psks)?, |o| {
            Event::Processed(o)
        })
        .await
    }

    /// Follows a commit from the member's own leaf that another client
    /// holding the same leaf made, given the material its path came from,
    /// and stores the new epoch before updating `group`; see
    /// [`Group::follow_own_commit`].
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::prepare_follow_own_commit`] and of
    /// the store; `group` is then unchanged.
    pub async fn follow_own_commit(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
        message: &MlsMessage,
        psks: &impl PskStore,
        seeds: Option<PathSeeds>,
    ) -> DriverResult<Received, S::Error> {
        self.persist(
            group.prepare_follow_own_commit(env, message, psks, seeds)?,
            |o| Event::Processed(o),
        )
        .await
    }

    /// Encrypts application data from `group` and stores the advanced
    /// ratchet before returning the message to send, with the generation
    /// of the application ratchet key that protected it (see
    /// [`Sent::generation`](emls::group::Sent::generation)). `padding`
    /// chooses the message's zero padding, a byte count or a scheme (see
    /// [`Padding`]).
    ///
    /// A signer that reports its public key ([`AsyncSigner::public_key`])
    /// has the key compared with the member's instead of its signature
    /// verified, with the trade-off [`Group::prepare_send`] describes.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::send`], of the signer and of the
    /// store; `group` is then unchanged and the message must not be sent.
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is distinct and required"
    )]
    pub async fn send_application<A: AsyncSigner + ?Sized>(
        &mut self,
        env: &Env<'_>,
        rng: &mut impl RandomSource,
        group: &mut Group,
        data: Bytes,
        authenticated_data: Bytes,
        padding: impl Into<Padding>,
        signer: &A,
    ) -> DriverResult<(MlsMessage, u32), S::Error, A::Error> {
        let unsigned = group.frame_application(env, data, authenticated_data)?;
        let sent = self
            .sign_and_send(env, rng, group, unsigned, padding.into(), signer)
            .await?;
        let generation = sent
            .generation
            .expect("frame_application frames a PrivateMessage, keyed from the secret tree");
        Ok((sent.message, generation))
    }

    /// Sends a proposal from `group`, storing it in the proposal cache
    /// before returning the message and its reference.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::frame_proposal`], [`Group::send`],
    /// the signer and the store; `group` is then unchanged.
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is distinct and required"
    )]
    pub async fn send_proposal<A: AsyncSigner + ?Sized>(
        &mut self,
        env: &Env<'_>,
        rng: &mut impl RandomSource,
        group: &mut Group,
        proposal: Proposal,
        wire_format: WireFormat,
        authenticated_data: Bytes,
        signer: &A,
    ) -> DriverResult<(MlsMessage, ProposalRef), S::Error, A::Error> {
        let unsigned = group.frame_proposal(env, proposal, wire_format, authenticated_data)?;
        let sent = self
            .sign_and_send(env, rng, group, unsigned, Padding::NONE, signer)
            .await?;
        let reference = sent
            .proposal_ref
            .expect("a sent proposal is cached under its reference");
        Ok((sent.message, reference))
    }

    /// Sends an Update proposal from `group` changing its leaf
    /// ([`Group::frame_update`]), storing the proposal and the new leaf's
    /// private key before returning the message and its reference. The
    /// member takes the new leaf when another member's commit includes
    /// the proposal.
    ///
    /// To rotate the signature key ([`LeafChange::signature_key`]),
    /// `signer` must answer requests for both keys: the new leaf is
    /// signed by the new key and the proposal by the current one, as
    /// [`AsyncSigner::sign_request`] tells it. A [`Keyring`] of two
    /// synchronous signers does.
    ///
    /// [`Keyring`]: emls::step::Keyring
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::frame_update`], [`Group::send`],
    /// the signer and the store; `group` is then unchanged.
    #[expect(
        clippy::too_many_arguments,
        reason = "each input is distinct and required"
    )]
    pub async fn send_update<A: AsyncSigner + ?Sized>(
        &mut self,
        env: &Env<'_>,
        rng: &mut impl RandomSource,
        group: &mut Group,
        change: LeafChange,
        wire_format: WireFormat,
        authenticated_data: Bytes,
        signer: &A,
    ) -> DriverResult<(MlsMessage, ProposalRef), S::Error, A::Error> {
        let step = group.frame_update(env, rng, change, wire_format, authenticated_data)?;
        let unsigned = run(step, env, rng, signer).await?;
        let sent = self
            .sign_and_send(env, rng, group, unsigned, Padding::NONE, signer)
            .await?;
        let reference = sent
            .proposal_ref
            .expect("a sent proposal is cached under its reference");
        Ok((sent.message, reference))
    }

    /// Signs and sends framed content, storing before returning the
    /// message with what the core reported about it.
    async fn sign_and_send<A: AsyncSigner + ?Sized>(
        &mut self,
        env: &Env<'_>,
        rng: &mut impl RandomSource,
        group: &mut Group,
        unsigned: emls::group::Unsigned,
        padding: Padding,
        signer: &A,
    ) -> DriverResult<Outgoing, S::Error, A::Error> {
        let signature = signer
            .sign_request(unsigned.request())
            .await
            .map_err(DriverError::Sign)?;
        let response = SignResponse {
            signature,
            public_key: signer.public_key(),
        };
        let tx = group.prepare_send(env, rng, unsigned, response, padding)?;
        self.persist(tx, |o| Event::Sent(o)).await
    }

    /// Creates a commit and stores the record that lets `group` follow it
    /// when the delivery service echoes it, even after a restart (see
    /// [`Group::stage`]); only then is the commit returned for sending.
    /// The group stays in its epoch until the commit is merged, either
    /// through [`Self::merge`] or by processing the echo.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::commit`], of the signer and of the
    /// store; `group` is then unchanged and the commit must not be sent.
    pub async fn commit<A: AsyncSigner + ?Sized>(
        &mut self,
        env: &Env<'_>,
        rng: &mut impl RandomSource,
        group: &mut Group,
        options: CommitOptions,
        psks: &impl PskStore,
        signer: &A,
    ) -> DriverResult<CommitOutput, S::Error, A::Error> {
        let out = run(group.commit(env, rng, options, psks)?, env, rng, signer).await?;
        let tx = group.prepare_stage(&out.staged)?;
        self.write(
            &tx.state().context().group_id,
            tx.changes(),
            Event::CommitStaged(&out),
        )
        .await?;
        tx.apply();
        Ok(out)
    }

    /// Merges an accepted commit into `group`, storing the new epoch first.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::merge`] and of the store; `group` is
    /// then unchanged.
    pub async fn merge(
        &mut self,
        group: &mut Group,
        staged: StagedCommit,
    ) -> DriverResult<Received, S::Error> {
        self.persist(group.prepare_merge(staged)?, |o| Event::Merged(o))
            .await
    }

    /// Erases the past epochs of `group` that have outlived its policy's
    /// [`Policy::past_epoch_max_age`] at `env.now`, storing the erasures
    /// before changing `group`; see [`Group::expire_past_epochs`]. Call it
    /// from time to time on a group that may go quiet, since only a
    /// commit expires epochs otherwise. Nothing is written if no epoch
    /// has expired.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::prepare_expire_past_epochs`] and of
    /// the store; `group` is then unchanged.
    pub async fn expire_past_epochs(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
    ) -> DriverResult<(), S::Error> {
        self.persist(group.prepare_expire_past_epochs(env)?, |()| {
            Event::Maintained
        })
        .await
    }

    /// Erases what would let `group`'s member follow the group into any
    /// later epoch, writing the erasures before changing `group`; see
    /// [`Group::forget_later_epochs`]. For a member whose removal is
    /// agreed but not yet committed. Writing first is what makes the
    /// erasure real: if the write fails, `group` still holds the keys
    /// and the call can be made again.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::prepare_forget_later_epochs`] and
    /// of the store; `group` is then unchanged.
    pub async fn forget_later_epochs(&mut self, group: &mut Group) -> DriverResult<(), S::Error> {
        self.persist(group.prepare_forget_later_epochs()?, |()| Event::Maintained)
            .await
    }

    /// Replaces `group`'s policy, storing the new one before changing
    /// `group`; see [`Group::set_policy`].
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::prepare_set_policy`] and of the
    /// store; `group` is then unchanged.
    pub async fn set_policy(
        &mut self,
        group: &mut Group,
        policy: emls::state::Policy,
    ) -> DriverResult<(), S::Error> {
        self.persist(group.prepare_set_policy(policy)?, |()| Event::Maintained)
            .await
    }

    /// Takes component `component_id`'s secret from `epoch` of `group`,
    /// storing the erasure of its key material before changing `group`
    /// and returning the secret; see [`Group::safe_export_in`]. If the
    /// write fails, `group` is unchanged and the secret can be taken
    /// again.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::prepare_safe_export_in`] and of the
    /// store; `group` is then unchanged.
    pub async fn safe_export(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
        epoch: u64,
        component_id: emls::messages::ComponentId,
    ) -> DriverResult<Secret, S::Error> {
        self.persist(
            group.prepare_safe_export_in(env, epoch, component_id)?,
            |o| Event::Exported(o),
        )
        .await
    }

    /// Gives `group`, which its member joined again by external commit,
    /// the past epochs of `previous`, the group it held before, storing
    /// them before changing `group`; see [`Group::adopt_past_epochs`].
    /// The previous group shares the group ID, so its parts are already
    /// replaced by the rejoined group's in the store: load it before the
    /// rejoin is stored, or keep it in memory.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Group::prepare_adopt_past_epochs`] and of
    /// the store; `group` is then unchanged.
    pub async fn adopt_past_epochs(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
        previous: Group,
    ) -> DriverResult<(), S::Error> {
        self.persist(group.prepare_adopt_past_epochs(env, previous)?, |()| {
            Event::Maintained
        })
        .await
    }

    /// Starts following a group as a hub and stores it.
    ///
    /// # Errors
    ///
    /// Returns [`DriverError::AlreadyExists`] if a group is stored under
    /// the ID, and the errors of [`HubGroup::from_group_info`] and of the
    /// store.
    pub async fn follow(
        &mut self,
        env: &Env<'_>,
        group_info: &GroupInfo,
        ratchet_tree: Option<&RatchetTree>,
        policy: Policy,
    ) -> DriverResult<HubGroup, S::Error> {
        self.absent(&group_info.group_context.group_id).await?;
        let (hub, changes) = HubGroup::from_group_info(env, group_info, ratchet_tree, policy)?;
        self.write(
            &group_info.group_context.group_id,
            &changes,
            Event::Followed,
        )
        .await?;
        Ok(hub)
    }

    /// Loads a hub's group.
    ///
    /// # Errors
    ///
    /// Returns [`DriverError::NotFound`] if nothing is stored under
    /// `group_id`, and [`DriverError::Protocol`] if the parts do not form
    /// a hub's group.
    pub async fn load_hub(
        &mut self,
        registry: &Registry,
        group_id: &[u8],
    ) -> DriverResult<HubGroup, S::Error> {
        let parts = self.parts(group_id).await?;
        Ok(HubGroup::from_parts(
            parts.iter().map(|(k, v)| (k, v.as_slice())),
            registry,
        )?)
    }

    /// Applies a message the hub validated with [`HubGroup::validate`],
    /// storing the result before updating `hub`.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`HubGroup::apply`] and of the store; `hub`
    /// is then unchanged.
    pub async fn apply(
        &mut self,
        hub: &mut HubGroup,
        staged: Staged,
    ) -> DriverResult<(), S::Error> {
        self.persist(hub.prepare_apply(staged)?, |()| Event::Applied)
            .await
    }
}

/// An in-memory [`Store`] for tests and examples. It counts writes and
/// the bytes they put, which makes the cost of each operation visible.
/// Its `Debug` output shows each part's key and length, never its value:
/// the parts hold epoch secrets, ratchets and private keys.
#[derive(Clone, Default)]
pub struct MemoryStore {
    /// The parts of each group.
    groups: BTreeMap<Bytes, BTreeMap<PartKey, Bytes>>,
    /// The number of writes and deletes so far.
    writes: usize,
    /// The number of bytes put by writes so far.
    bytes_written: usize,
}

impl core::fmt::Debug for MemoryStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        /// A group's parts, shown by key and value length.
        struct Parts<'a>(&'a BTreeMap<PartKey, Bytes>);
        impl core::fmt::Debug for Parts<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.debug_map()
                    .entries(self.0.iter().map(|(k, v)| (k, v.len())))
                    .finish()
            }
        }
        f.debug_struct("MemoryStore")
            .field(
                "groups",
                &self
                    .groups
                    .iter()
                    .map(|(id, parts)| (id, Parts(parts)))
                    .collect::<BTreeMap<_, _>>(),
            )
            .field("writes", &self.writes)
            .field("bytes_written", &self.bytes_written)
            .finish()
    }
}

impl MemoryStore {
    /// Creates an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of writes and deletes performed so far.
    #[must_use]
    pub const fn writes(&self) -> usize {
        self.writes
    }

    /// Returns the number of part bytes written so far.
    #[must_use]
    pub const fn bytes_written(&self) -> usize {
        self.bytes_written
    }

    /// Returns the stored parts of `group_id`, if any.
    #[must_use]
    pub fn group(&self, group_id: &[u8]) -> Option<&BTreeMap<PartKey, Bytes>> {
        self.groups.get(group_id)
    }
}

/// A write refused because the group's stored parts changed after the
/// group the changes were made from was loaded.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the group's stored version changed since it was loaded")]
pub struct StaleWrite;

impl Store for MemoryStore {
    type Error = StaleWrite;

    async fn load(&mut self, group_id: &[u8]) -> Result<Vec<(PartKey, Bytes)>, StaleWrite> {
        Ok(self
            .groups
            .get(group_id)
            .map(|parts| parts.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
            .unwrap_or_default())
    }

    async fn write(
        &mut self,
        group_id: &[u8],
        changes: &Changes,
        _: Event<'_>,
    ) -> Result<(), StaleWrite> {
        let stored = self.groups.get(group_id);
        match changes.base_version {
            Some(base) => {
                let version = stored.map(|parts| {
                    parts
                        .get(&PartKey::Version)
                        .map_or_else(|| 0u64.to_be_bytes().to_vec(), Clone::clone)
                });
                if version.as_deref() != Some(base.to_be_bytes().as_slice()) {
                    return Err(StaleWrite);
                }
            }
            None if changes.replace && stored.is_some() => return Err(StaleWrite),
            None => {}
        }
        self.writes += 1;
        self.bytes_written += changes.put.iter().map(|(_, v)| v.len()).sum::<usize>();
        let parts = self.groups.entry(group_id.to_vec()).or_default();
        changes.apply_to(parts);
        if parts.is_empty() {
            self.groups.remove(group_id);
        }
        Ok(())
    }
}
