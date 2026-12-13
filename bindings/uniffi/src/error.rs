//! The errors the bindings raise, and the one foreign callbacks raise.

use emls::{Check, Error};

/// Why an emls operation failed. Kotlin sees it as `EmlsException`, a
/// sealed class with one subclass per variant.
///
/// Whatever the variant, a failed operation changed nothing: the group is
/// as it was, and the [`ChangeWriter`](crate::ChangeWriter) either was not
/// called or its write failed.
///
/// The callbacks' errors, which every operation that signs or writes can
/// return: [`Self::SignerUnavailable`] when the [`Signer`](crate::Signer)
/// raises [`CallbackError::Unavailable`] (the operation may be retried
/// later), [`Self::SignerFailed`] for any other signer failure,
/// [`Self::AlreadyExists`] when the writer refuses to create a group
/// already stored, and [`Self::StoreFailed`] for any other writer
/// failure.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum EmlsError {
    /// Input broke a protocol rule (RFC 9420). `check` names the rule as
    /// emls's `Check` does, for example `Signature`, `ConfirmationTag` or
    /// `DuplicateCommit`; `detail` adds what the rule's name leaves out,
    /// such as an add-on's reason, or is empty.
    #[error("protocol check {check} failed")]
    Check {
        /// The name of the failed rule.
        check: String,
        /// More about the failure, or empty.
        detail: String,
    },
    /// The message is for an epoch the group has not reached yet. It may
    /// have overtaken the commit that starts its epoch: hold it and retry
    /// after processing that commit.
    #[error("the message is for an epoch the group has not reached")]
    FutureEpoch,
    /// The message is for an epoch the group has left and no longer keeps
    /// (or is a handshake message from a past epoch). Drop it.
    #[error("the message is for an epoch the group no longer keeps")]
    PastEpoch,
    /// The group moved to another epoch between preparing this operation
    /// and finishing it, as when a staged commit is merged after another
    /// commit was processed. Prepare the operation again.
    #[error("the group has left the epoch the operation was prepared in")]
    EpochChanged,
    /// The signer failed, or returned a signature that does not verify
    /// with the signature key receivers check (the signer holds another
    /// key than the member's leaf or the parameters name); nothing was
    /// written.
    #[error("the signer failed: {reason}")]
    SignerFailed {
        /// The signer's reason.
        reason: String,
    },
    /// The signer cannot sign now but may later, as it reported with
    /// [`CallbackError::Unavailable`]: a locked Keystore, a remote signer
    /// that timed out or throttled. Nothing was written; retry the
    /// operation.
    #[error("the signer is unavailable: {reason}")]
    SignerUnavailable {
        /// The signer's reason.
        reason: String,
    },
    /// The [`ChangeWriter`](crate::ChangeWriter) refused to create a group
    /// because one is already stored under its ID; nothing was written. A
    /// repeated or replayed Welcome, or one for another group that reuses
    /// the ID, ends here. To replace a group, delete it first.
    #[error("a group is already stored under this ID")]
    AlreadyExists,
    /// The [`ChangeWriter`](crate::ChangeWriter) failed. The group in
    /// memory is unchanged, and any message the operation made must not be
    /// sent.
    #[error("writing the changes failed: {reason}")]
    StoreFailed {
        /// The writer's reason.
        reason: String,
    },
    /// Input bytes could not be decoded.
    #[error("malformed input: {reason}")]
    Decode {
        /// What was malformed, and where.
        reason: String,
    },
    /// A cryptographic operation failed, or the randomness source did.
    #[error("cryptographic operation failed: {reason}")]
    Crypto {
        /// What failed.
        reason: String,
    },
    /// The crypto backend does not implement the cipher suite.
    #[error("unsupported cipher suite {cipher_suite:#06x}")]
    UnsupportedCipherSuite {
        /// The suite asked for.
        cipher_suite: u16,
    },
    /// The input is well formed but not what the operation takes, such as
    /// a Welcome where a KeyPackage is expected.
    #[error("invalid argument: {reason}")]
    InvalidArgument {
        /// What was wrong.
        reason: String,
    },
    /// The object cannot do this any more: a staged commit or external join
    /// already used, or stored parts that do not form a group.
    #[error("invalid state: {reason}")]
    InvalidState {
        /// What was wrong.
        reason: String,
    },
    /// Another failure of the protocol core, which callers handle as a
    /// refused input or operation.
    #[error("the operation failed: {reason}")]
    Protocol {
        /// emls's description of the failure.
        reason: String,
    },
}

impl EmlsError {
    /// Returns an [`EmlsError::InvalidArgument`] with `reason`.
    pub(crate) fn invalid_argument(reason: impl Into<String>) -> Self {
        Self::InvalidArgument {
            reason: reason.into(),
        }
    }

    /// Returns an [`EmlsError::InvalidState`] with `reason`.
    pub(crate) fn invalid_state(reason: impl Into<String>) -> Self {
        Self::InvalidState {
            reason: reason.into(),
        }
    }

    /// Returns the error for a failed signer callback.
    pub(crate) fn signer(e: CallbackError) -> Self {
        match e {
            CallbackError::Unavailable { reason } => Self::SignerUnavailable { reason },
            other => Self::SignerFailed {
                reason: other.to_string(),
            },
        }
    }

    /// Returns the error for a failed writer callback.
    pub(crate) fn store(e: CallbackError) -> Self {
        match e {
            CallbackError::AlreadyExists => Self::AlreadyExists,
            CallbackError::Failed { reason } | CallbackError::Unavailable { reason } => {
                Self::StoreFailed { reason }
            }
        }
    }
}

impl From<Check> for EmlsError {
    fn from(check: Check) -> Self {
        match check {
            Check::FutureEpoch => Self::FutureEpoch,
            Check::PastEpoch => Self::PastEpoch,
            Check::Epoch => Self::EpochChanged,
            Check::AddOnRule(reason) => Self::Check {
                check: "AddOnRule".into(),
                detail: reason.to_string(),
            },
            Check::CommitPolicy(reason) => Self::Check {
                check: "CommitPolicy".into(),
                detail: reason.to_string(),
            },
            // `Check` is a fieldless enum apart from `AddOnRule` and
            // `CommitPolicy`, so its `Debug` text is the variant's name,
            // which is what callers match on.
            other => Self::Check {
                check: format!("{other:?}"),
                detail: String::new(),
            },
        }
    }
}

impl From<Error> for EmlsError {
    fn from(e: Error) -> Self {
        match &e {
            Error::Check(check) => check.clone().into(),
            // A leaf a credential rule refused, in a tree or a new leaf
            // checked as one: the same refusal as `AddOnRule`, whichever
            // path found it.
            Error::Tree(emls::tree::TreeError::Rejected { reason, .. }) => {
                Check::AddOnRule(reason.clone()).into()
            }
            Error::Decode(e) => Self::Decode {
                reason: e.to_string(),
            },
            Error::Crypto(e) => Self::Crypto {
                reason: e.to_string(),
            },
            Error::Signer => Self::SignerFailed {
                reason: e.to_string(),
            },
            Error::UnsupportedCipherSuite(suite) => Self::UnsupportedCipherSuite {
                cipher_suite: suite.0,
            },
            Error::CorruptState(reason) => Self::invalid_state(format!("corrupt state: {reason}")),
            // Key material the caller supplied, not a peer's input.
            Error::KeyMaterial(_) => Self::invalid_argument(e.to_string()),
            // The rest (an encoding limit, an impossible tree edit, a
            // missing message key, and variants emls adds later) tell the
            // caller only that the input or operation was refused. The
            // Debug text keeps emls's detail.
            other => Self::Protocol {
                reason: format!("{other}: {other:?}"),
            },
        }
    }
}

impl From<emls_codec::DecodeError> for EmlsError {
    fn from(e: emls_codec::DecodeError) -> Self {
        Self::Decode {
            reason: e.to_string(),
        }
    }
}

impl From<emls_codec::EncodeError> for EmlsError {
    fn from(e: emls_codec::EncodeError) -> Self {
        Error::from(e).into()
    }
}

impl From<emls_crypto::CryptoError> for EmlsError {
    fn from(e: emls_crypto::CryptoError) -> Self {
        Self::Crypto {
            reason: e.to_string(),
        }
    }
}

/// The error a foreign callback ([`Signer`](crate::Signer),
/// [`ChangeWriter`](crate::ChangeWriter)) raises. Kotlin throws
/// `CallbackException.Failed(reason)`; any other exception thrown by the
/// callback arrives as `Failed` too, with the exception's text.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CallbackError {
    /// The callback failed.
    #[error("{reason}")]
    Failed {
        /// Why, in the callback's words.
        reason: String,
    },
    /// The callback cannot act now but may later: a locked Keystore, a
    /// remote signer that timed out or throttled. A signer's ends the
    /// operation with [`EmlsError::SignerUnavailable`], which tells the
    /// caller to retry; a writer's is a [`EmlsError::StoreFailed`].
    #[error("{reason}")]
    Unavailable {
        /// Why, in the callback's words.
        reason: String,
    },
    /// A [`ChangeWriter`](crate::ChangeWriter) was asked to
    /// [create](crate::ChangeSet::create) a group already stored under the
    /// same ID, and stored nothing.
    #[error("a group is already stored under this ID")]
    AlreadyExists,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for CallbackError {
    fn from(e: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed { reason: e.reason }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The core's refusal of a cipher suite, which may come from a peer's
    /// message, reaches Kotlin with the suite.
    #[test]
    fn an_unsupported_suite_keeps_its_value() {
        let e = Error::UnsupportedCipherSuite(emls::emls_crypto::CipherSuite(0xfff0));
        assert!(matches!(
            EmlsError::from(e),
            EmlsError::UnsupportedCipherSuite {
                cipher_suite: 0xfff0
            }
        ));
    }

    /// Key material the caller supplied and emls refused is an invalid
    /// argument, carrying emls's description, not a refused protocol
    /// operation.
    #[test]
    fn refused_key_material_is_an_invalid_argument() {
        let e = Error::KeyMaterial(emls::error::KeyMaterialError::SecretLength);
        let reason = e.to_string();
        assert!(
            matches!(EmlsError::from(e), EmlsError::InvalidArgument { reason: r } if r == reason)
        );
    }
}
