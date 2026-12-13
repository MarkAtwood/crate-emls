//! Credential verification: the rules a group applies to its members'
//! credentials, chosen by the caller when a group is created, joined or
//! loaded. Either a foreign [`CredentialVerifier`], or the built-in X.509
//! chain verifier over caller-supplied trust anchors.
//!
//! The rules are emls registry handlers (`emls::registry::ExtensionHandler`),
//! so they run wherever RFC 9420 §7.3 validates a leaf and wherever
//! §5.3.1 has a member's credential replaced. A refusal, including any
//! exception a foreign verifier throws, refuses the message, proposal or
//! commit that carries the credential, and leaves the group unchanged.

use crate::{CallbackError, Credential, EmlsError, registry, x509::AnchorVerifier};
use emls::{
    emls_codec::{Decode as _, Reader},
    error::Refusal,
    messages::{CredentialType, ExtensionType, LeafNode},
    registry::{
        EpochCheck, ExtensionHandler, LeafCheck as CoreLeafCheck, LeafOrigin as CoreLeafOrigin,
        Registry,
    },
};
use emls_x509::{ChainVerifier, X509Credential, X509Rules};
use std::sync::Arc;

/// Why a credential is checked: what brings its leaf into the group, or
/// what it is checked for outside one. A verifier can apply different
/// rules to different origins: for example, require a certificate to be
/// valid now for a member being added, but accept, in a tree a client
/// joins, the certificate of a member that has expired since.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum LeafOrigin {
    /// A KeyPackage checked on its own, outside any group: when it is
    /// created.
    KeyPackage,
    /// The KeyPackage of an Add proposal, when the proposal is framed or
    /// received, and when a commit applies it.
    Add,
    /// The new leaf of an Update proposal, when the proposal is framed or
    /// received, and when a commit applies it.
    Update,
    /// The committer's new leaf, in the UpdatePath of a member's commit.
    Commit,
    /// The joiner's leaf, in the UpdatePath of an external commit.
    ExternalCommit,
    /// A leaf of a ratchet tree taken as it is, by a client joining by
    /// Welcome or by external commit. These leaves entered the group
    /// earlier, possibly long before.
    Tree,
    /// The creator's leaf in a group it creates.
    NewGroup,
    /// Not a leaf: a credential in the group's `external_senders`
    /// extension, checked when the extension is introduced or changed and
    /// when a client joins a group that has it. The two look the same, so
    /// a verifier that refuses an expired certificate here makes a group
    /// unjoinable once its sender's certificate expires.
    ExternalSender,
    /// An origin a later emls release adds, which these bindings do not
    /// know yet.
    Other,
}

impl From<CoreLeafOrigin> for LeafOrigin {
    fn from(origin: CoreLeafOrigin) -> Self {
        match origin {
            CoreLeafOrigin::KeyPackage => Self::KeyPackage,
            CoreLeafOrigin::Add => Self::Add,
            CoreLeafOrigin::Update => Self::Update,
            CoreLeafOrigin::Commit => Self::Commit,
            CoreLeafOrigin::ExternalCommit => Self::ExternalCommit,
            CoreLeafOrigin::Tree => Self::Tree,
            CoreLeafOrigin::NewGroup => Self::NewGroup,
            CoreLeafOrigin::ExternalSender => Self::ExternalSender,
            _ => Self::Other,
        }
    }
}

/// What a credential is checked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct LeafCheck {
    /// Why it is checked.
    pub origin: LeafOrigin,
    /// The time of the operation that checks it, in seconds since the
    /// Unix epoch: the `now` the caller passed. Check validity periods
    /// against this, never against a clock.
    pub now: u64,
}

impl From<&CoreLeafCheck<'_>> for LeafCheck {
    fn from(check: &CoreLeafCheck<'_>) -> Self {
        Self {
            origin: check.origin.into(),
            now: check.now,
        }
    }
}

/// The application's authentication service (RFC 9420 §5.3.1),
/// implemented in Kotlin: it decides which credentials the group accepts
/// and which credential may replace a member's.
///
/// Return normally to accept. Throwing anything, `CallbackException` or
/// any other exception, refuses: the message, proposal or commit that
/// carries the credential fails with `EmlsException.Check` whose `check`
/// is `AddOnRule` and whose `detail` is the exception's message, and the
/// group is unchanged. An operation of this member's own (creating a
/// KeyPackage, a group or a commit) fails the same way, so a member does
/// not send what its peers would refuse.
///
/// Every member must reach the same verdict on every credential, or the
/// group forks: members whose verifiers disagree process the same commit
/// differently. Refuse only what every member is sure to refuse; time is
/// the usual trap, since members process a commit at different times (see
/// [`LeafCheck::now`] and [`LeafOrigin::Tree`]).
///
/// The verifier is called on the thread of the emls operation, while the
/// group is locked: it must not call into the same group, and should not
/// block on the network (a revocation check belongs before the message
/// reaches emls, or in a cache the verifier reads).
#[uniffi::export(with_foreign)]
pub trait CredentialVerifier: Send + Sync {
    /// Checks a credential wherever emls validates a leaf: in a
    /// KeyPackage, a ratchet tree, a proposal or an UpdatePath, and every
    /// credential in `external_senders`. `signature_key` is the
    /// leaf's signature public key, whose signatures the group will
    /// accept as this credential's. An `X509` credential has already
    /// passed emls-x509's checks: canonical DER, and an end-entity key
    /// identical to `signature_key`.
    ///
    /// # Errors
    ///
    /// Returns any error, or throws any exception, to refuse the
    /// credential.
    fn verify(
        &self,
        credential: Credential,
        signature_key: Vec<u8>,
        check: LeafCheck,
    ) -> Result<(), CallbackError>;

    /// Checks that `new` may replace a member's credential `old`, through
    /// an Update, a commit's own UpdatePath, or an external commit that
    /// rejoins as the member: RFC 9420 §5.3.1 has the application check
    /// that `new` is a valid successor of `old`. `new` has passed
    /// [`Self::verify`]; `old` passed it when it entered the group, and is
    /// not checked again, so an expired certificate can be replaced.
    ///
    /// emls's own identity rule runs after this one and is not lifted by
    /// it: a `Basic` credential's identity must stay the same, and a
    /// credential may not change type. For `X509` credentials this method
    /// alone decides; a typical rule compares the subject alternative
    /// names.
    ///
    /// # Errors
    ///
    /// Returns any error, or throws any exception, to refuse the
    /// replacement.
    fn successor(
        &self,
        old: Credential,
        new: Credential,
        check: LeafCheck,
    ) -> Result<(), CallbackError>;
}

/// The credential rules a group applies, given to every function that
/// creates, joins or loads a group, and to [`crate::create_key_package`].
/// The rules are code, not group state: they are not stored with the
/// group, so a group loaded after a restart must be given the same rules
/// it was created or joined with.
#[derive(uniffi::Object)]
pub struct CredentialRules {
    /// The registry carrying the rules' handlers.
    registry: Arc<Registry>,
}

impl core::fmt::Debug for CredentialRules {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CredentialRules(..)")
    }
}

impl CredentialRules {
    /// Returns the registry the rules' groups run with.
    pub(crate) fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }

    /// Returns rules that add `handlers` to the bindings' registry, each
    /// registered under its credential type.
    ///
    /// emls runs every credential handler on every check, whatever the
    /// credential's type, so each handler tests the type itself. The type
    /// a handler is registered under only lets that type's credentials
    /// change identity, the handler judging the successor; a `Basic`
    /// identity never changes, so `BASIC` is a slot that relaxes nothing,
    /// used here for the handlers that judge the types other than `X509`.
    fn with_handlers(
        handlers: impl IntoIterator<Item = (CredentialType, Arc<dyn ExtensionHandler>)>,
    ) -> Arc<Self> {
        let mut registry = registry().clone();
        for (ty, handler) in handlers {
            registry.register_credential_handler(ty, handler);
        }
        Arc::new(Self {
            registry: Arc::new(registry),
        })
    }
}

#[uniffi::export]
impl CredentialRules {
    /// Returns rules that verify no credential: any `Basic` credential is
    /// accepted, and so is any `X509` one, which only the same credential
    /// may replace. emls's identity rule still holds (a `Basic` identity
    /// cannot change). The application must then authenticate members
    /// some other way.
    #[uniffi::constructor]
    pub fn unverified() -> Arc<Self> {
        Self::with_handlers([])
    }

    /// Returns rules that ask `verifier` about every credential and every
    /// replacement of one. `X509` credentials pass emls-x509's encoding
    /// and key binding checks first.
    #[uniffi::constructor]
    pub fn with_verifier(verifier: Arc<dyn CredentialVerifier>) -> Arc<Self> {
        Self::with_handlers([
            (
                CredentialType::X509,
                Arc::new(X509Rules::new(Arc::new(ForeignChain(verifier.clone()))))
                    as Arc<dyn ExtensionHandler>,
            ),
            (CredentialType::BASIC, Arc::new(ForeignOthers(verifier))),
        ])
    }

    /// Returns rules that accept only `X509` credentials whose chain leads
    /// to one of `trust_anchors` (DER certificates; only their subject and
    /// key are used, not their validity or extensions), checking every
    /// certificate's validity period at the operation's time, widened by
    /// `expiry_grace_secs` seconds on both ends, except for the leaves of a
    /// tree a client joins (see [`LeafOrigin::Tree`]) and for external
    /// senders, which are checked the same way when a client joins as
    /// when they are introduced, so that a group whose sender's
    /// certificate has expired stays joinable. A credential may be
    /// replaced only by one presenting the same identifiers (subject
    /// alternative names, or the subject if it has none). Credentials of
    /// any other type are refused, as members and as external senders.
    ///
    /// The grace period is for agreement between members: a certificate
    /// that expires while a commit is in flight would otherwise be valid
    /// for some members and not for others, and the group would fork. It
    /// is at most 30 days: a longer one all but disables the validity
    /// check.
    ///
    /// The chain is checked as RFC 5280 §6 would, within these limits:
    /// signatures by Ed25519, Ed448, and ECDSA on P-256 with SHA-256,
    /// P-384 with SHA-384 and P-521 with SHA-512 only (no RSA); names
    /// compared octet for octet; CA certificates need basicConstraints
    /// with cA set, and keyCertSign if they have keyUsage, and their path
    /// length constraints hold, not counting self-issued certificates; an end entity with keyUsage needs
    /// digitalSignature; a certificate with any critical extension other
    /// than basicConstraints, keyUsage and subjectAltName is refused, as
    /// is one with an extension twice, a certificate older than v3 with
    /// extensions, and a v1 one with unique identifiers; a chain of more
    /// than eight certificates is refused; revocation is not
    /// checked. Applications that need more implement a
    /// [`CredentialVerifier`].
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::InvalidArgument`] if `trust_anchors` is empty,
    /// an anchor is not a DER certificate with an Ed25519, Ed448 or
    /// ECDSA (P-256, P-384, P-521) key, or `expiry_grace_secs` is more
    /// than 30 days (2 592 000 seconds).
    #[uniffi::constructor]
    pub fn x509(
        trust_anchors: Vec<Vec<u8>>,
        expiry_grace_secs: u64,
    ) -> Result<Arc<Self>, EmlsError> {
        let verifier = AnchorVerifier::new(&trust_anchors, expiry_grace_secs)?;
        Ok(Self::with_handlers([
            (
                CredentialType::X509,
                Arc::new(X509Rules::new(Arc::new(verifier))) as Arc<dyn ExtensionHandler>,
            ),
            (CredentialType::BASIC, Arc::new(X509Only)),
        ]))
    }
}

/// Calls `check` with the signature key and credential of every entry of
/// the epoch's `external_senders` extension that is not `x509`, whose
/// checks emls-x509's rules make. Like those rules, it checks the
/// extension only when it is introduced or changed, and walks it by hand,
/// since a handler cannot decode a credential of an add-on's type: each
/// credential body is one vector, as for every type RFC 9420 defines.
///
/// # Errors
///
/// Returns [`emls::Check::AddOnRule`] if the extension is malformed or
/// `check` refuses an entry.
fn check_other_external_senders(
    epoch: &EpochCheck<'_>,
    check: impl Fn(Vec<u8>, Credential, CoreLeafCheck<'_>) -> Result<(), Refusal>,
) -> emls::Result<()> {
    let refused = |r: Refusal| emls::Error::Check(emls::Check::AddOnRule(r));
    let Some(data) = epoch.extensions.get(ExtensionType::EXTERNAL_SENDERS) else {
        return Ok(());
    };
    if epoch
        .previous
        .and_then(|p| p.get(ExtensionType::EXTERNAL_SENDERS))
        == Some(data)
    {
        return Ok(());
    }
    let malformed = |_| refused("a malformed external_senders extension".into());
    let mut outer = Reader::new(data);
    let mut list = outer.vector().map_err(malformed)?;
    outer.finish().map_err(malformed)?;
    while !list.is_empty() {
        let signature_key = list.opaque().map_err(malformed)?.to_vec();
        let credential_type = CredentialType::decode(&mut list).map_err(malformed)?;
        let body = list.opaque().map_err(malformed)?;
        let credential = match credential_type {
            CredentialType::X509 => continue,
            CredentialType::BASIC => Credential::Basic {
                identity: body.to_vec(),
            },
            other => Credential::Other {
                credential_type: other.0,
            },
        };
        let leaf_check = CoreLeafCheck {
            origin: CoreLeafOrigin::ExternalSender,
            now: epoch.now,
            extensions: Some(epoch.extensions),
        };
        check(signature_key, credential, leaf_check).map_err(refused)?;
    }
    Ok(())
}

/// A foreign verifier's checks of `x509` credentials, run by emls-x509's
/// rules after their encoding and binding checks.
struct ForeignChain(Arc<dyn CredentialVerifier>);

impl core::fmt::Debug for ForeignChain {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ForeignChain(..)")
    }
}

/// Returns `credential` as the bindings model it.
fn x509_credential(credential: &X509Credential) -> Credential {
    Credential::X509 {
        certificates: credential.der().to_vec(),
    }
}

impl ChainVerifier for ForeignChain {
    /// Passes the end entity's key as the signature key: emls-x509 has
    /// checked they are identical, for a leaf's credential and for one in
    /// `external_senders` alike.
    fn verify(
        &self,
        credential: &X509Credential,
        check: &CoreLeafCheck<'_>,
    ) -> Result<(), Refusal> {
        let signature_key = credential
            .end_entity()
            .tbs_certificate()
            .subject_public_key_info()
            .subject_public_key
            .raw_bytes()
            .to_vec();
        self.0
            .verify(x509_credential(credential), signature_key, check.into())
            .map_err(Refusal::new)
    }

    fn successor(
        &self,
        old: &X509Credential,
        new: &X509Credential,
        check: &CoreLeafCheck<'_>,
    ) -> Result<(), Refusal> {
        self.0
            .successor(x509_credential(old), x509_credential(new), check.into())
            .map_err(Refusal::new)
    }
}

/// A foreign verifier's checks of every credential that is not `x509`,
/// whose checks [`ForeignChain`] makes.
struct ForeignOthers(Arc<dyn CredentialVerifier>);

impl core::fmt::Debug for ForeignOthers {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ForeignOthers(..)")
    }
}

impl ExtensionHandler for ForeignOthers {
    fn validate_leaf(&self, leaf: &LeafNode, check: &CoreLeafCheck<'_>) -> Result<(), Refusal> {
        if leaf.credential.credential_type() == CredentialType::X509 {
            return Ok(());
        }
        self.0
            .verify(
                Credential::from_core(&leaf.credential),
                leaf.signature_key.clone(),
                check.into(),
            )
            .map_err(Refusal::new)
    }

    fn validate_successor(
        &self,
        old: &LeafNode,
        new: &LeafNode,
        check: &CoreLeafCheck<'_>,
    ) -> Result<(), Refusal> {
        if old.credential.credential_type() == CredentialType::X509 {
            return Ok(());
        }
        self.0
            .successor(
                Credential::from_core(&old.credential),
                Credential::from_core(&new.credential),
                check.into(),
            )
            .map_err(Refusal::new)
    }

    /// Asks the verifier about each external sender whose credential is
    /// not `x509`, as [`ForeignChain`] is asked about the `x509` ones.
    fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> emls::Result<()> {
        check_other_external_senders(epoch, |signature_key, credential, check| {
            self.0
                .verify(credential, signature_key, (&check).into())
                .map_err(Refusal::new)
        })
    }
}

/// The refusal of every credential that is not `x509`, for groups whose
/// members X.509 authenticates.
#[derive(Debug)]
struct X509Only;

impl ExtensionHandler for X509Only {
    fn validate_leaf(&self, leaf: &LeafNode, _: &CoreLeafCheck<'_>) -> Result<(), Refusal> {
        if leaf.credential.credential_type() == CredentialType::X509 {
            Ok(())
        } else {
            Err("a credential that is not x509, in a group that accepts only x509".into())
        }
    }

    /// Refuses an external sender whose credential is not `x509`: it
    /// would send proposals with no certificate behind it.
    fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> emls::Result<()> {
        check_other_external_senders(epoch, |_, _, _| {
            Err("an external sender that is not x509, in a group that accepts only x509".into())
        })
    }
}
