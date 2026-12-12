//! Multi-credentials (§6.5): a leaf credential made of several
//! credentials, each bound to the leaf's signature key by its holder.
//!
//! A `CredentialBinding` is signed with `SignWithLabel(credential_key,
//! "CredentialBindingTBS", CredentialBindingTBS)`: by the key of the
//! credential it carries, over the binding and the leaf's
//! `signature_key`. §6.5.2 also says the signature is "valid with
//! respect to the signature_key value in the leaf node"; read with
//! §6.5.1, which calls a binding a statement signed by the credential's
//! holder, that names the key the signature covers, not the key that
//! verifies it. A signature by the leaf key would bind nothing.
//!
//! [`register`] installs the parsers and rules for both types. Whether a
//! binding's credential is valid, and whether its `credential_key` belongs
//! to it, is the application's [`BindingValidator`]'s decision, as the
//! Authentication Service's is for any credential (RFC 9420 §5.3.1).
//!
//! A binding whose credential is itself a multi-credential is refused as
//! malformed when it is decoded, before its body is read: the draft does
//! not say what nesting would mean, and refusing it bounds the decoder's
//! recursion, which a peer could otherwise drive deep enough to overflow
//! the stack.

use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;
use emls::Result;
use emls::error::Check;
use emls::messages::{Bytes, CipherSuite, Credential, CredentialType, Extensions, LeafNode};
use emls::registry::{ExtensionHandler, LeafCheck, Registry};
use emls::tree::PublicTree;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::{CryptoError, CryptoProvider, labeled};

/// The `multi` credential type (suggested value).
pub const MULTI: CredentialType = CredentialType(0x0003);
/// The `weak-multi` credential type (suggested value).
pub const WEAK_MULTI: CredentialType = CredentialType(0x0004);

/// The label of a binding's signature.
const BINDING_LABEL: &[u8] = b"CredentialBindingTBS";

/// One credential bound to a leaf's signature key (§6.5).
#[derive(Debug, Clone, PartialEq, Eq, Encode)]
pub struct CredentialBinding {
    /// The suite whose signature scheme `credential_key` uses; it need not
    /// be the group's.
    pub cipher_suite: CipherSuite,
    /// The bound credential.
    pub credential: Credential,
    /// The credential's signature public key.
    pub credential_key: Bytes,
    /// The signature over `CredentialBindingTBS` by `credential_key`.
    pub signature: Bytes,
}

impl Decode for CredentialBinding {
    /// Decodes a binding, refusing a bound credential of the `multi` or
    /// `weak-multi` type as an invalid value before reading its body.
    fn decode(r: &mut Reader<'_>) -> core::result::Result<Self, DecodeError> {
        let cipher_suite = CipherSuite::decode(r)?;
        let ty = CredentialType::decode(&mut r.clone())?;
        if ty == MULTI || ty == WEAK_MULTI {
            return Err(r.invalid("a multi-credential bound in a multi-credential"));
        }
        Ok(Self {
            cipher_suite,
            credential: Credential::decode(r)?,
            credential_key: Decode::decode(r)?,
            signature: Decode::decode(r)?,
        })
    }
}

impl CredentialBinding {
    /// Returns the content to sign with the credential's private key,
    /// `SignWithLabel`'s `SignContent` for this binding in a leaf whose
    /// signature key is `signature_key`; the signature goes in
    /// [`Self::signature`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] if a field is too long to
    /// encode.
    pub fn sign_content(&self, signature_key: &[u8]) -> core::result::Result<Vec<u8>, CryptoError> {
        let tbs = |w: &mut Writer| -> core::result::Result<(), EncodeError> {
            self.cipher_suite.encode(w)?;
            self.credential.encode(w)?;
            self.credential_key.encode(w)?;
            w.opaque(signature_key)
        };
        let mut w = Writer::new();
        tbs(&mut w).map_err(|_| CryptoError::InvalidLength)?;
        labeled::sign_content(BINDING_LABEL, &w.into_bytes())
    }

    /// Checks the binding's signature for a leaf whose signature key is
    /// `signature_key`, with the binding's suite from `crypto`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Unsupported`] if `crypto` lacks the
    /// binding's suite, and [`CryptoError::InvalidSignature`] if the
    /// signature does not verify.
    pub fn verify(
        &self,
        crypto: &dyn CryptoProvider,
        signature_key: &[u8],
    ) -> core::result::Result<(), CryptoError> {
        let ops = crypto
            .suite(self.cipher_suite)
            .ok_or(CryptoError::Unsupported)?;
        let content = self.sign_content(signature_key)?;
        ops.verify(&self.credential_key, &content, &self.signature)
    }
}

/// Which of the two multi-credential types a credential is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultiKind {
    /// [`MULTI`]: every binding must be valid.
    Multi,
    /// [`WEAK_MULTI`]: the bindings a client supports must be valid.
    WeakMulti,
}

impl MultiKind {
    /// The kind's credential type.
    #[must_use]
    pub const fn credential_type(self) -> CredentialType {
        match self {
            Self::Multi => MULTI,
            Self::WeakMulti => WEAK_MULTI,
        }
    }
}

/// The body of a `multi` or `weak-multi` credential.
#[derive(Debug, Clone, Default, PartialEq, Eq, Encode, Decode)]
pub struct MultiCredential {
    /// The bindings.
    pub bindings: Vec<CredentialBinding>,
}

impl MultiCredential {
    /// Wraps the bindings as a credential of `kind`'s type.
    ///
    /// # Errors
    ///
    /// Returns an [`EncodeError`] if the bindings are too long to encode.
    pub fn to_credential(&self, kind: MultiKind) -> core::result::Result<Credential, EncodeError> {
        Ok(Credential::Other {
            credential_type: kind.credential_type(),
            body: self.to_bytes()?,
        })
    }

    /// Reads a multi-credential, with its kind, from
    /// `credential`; `None` for a credential of another type. `registry`
    /// decodes bound credentials of add-on types.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] for a malformed body.
    pub fn from_credential(
        credential: &Credential,
        registry: &Registry,
    ) -> core::result::Result<Option<(Self, MultiKind)>, DecodeError> {
        match credential {
            Credential::Other {
                credential_type,
                body,
            } if *credential_type == MULTI || *credential_type == WEAK_MULTI => Ok(Some((
                emls_codec::decode_exact_with(body, registry)?,
                if *credential_type == WEAK_MULTI {
                    MultiKind::WeakMulti
                } else {
                    MultiKind::Multi
                },
            ))),
            _ => Ok(None),
        }
    }
}

/// The application's judgement of bound credentials, as its
/// Authentication Service judges any credential.
pub trait BindingValidator: core::fmt::Debug + Send + Sync {
    /// Whether this client supports a credential type: it can judge
    /// credentials of the type.
    ///
    /// Only a leaf's own credential is seen by the rules other add-ons
    /// keep across a group, so a type with such rules is not safe to bind:
    /// emls-didwebvh refuses a `did_webvh` credential bound here.
    fn supports(&self, credential_type: CredentialType) -> bool;

    /// Checks that `credential` is valid and that `credential_key` belongs
    /// to it. `check` is the check of the leaf whose multi-credential
    /// binds it: why the leaf is checked and at what time, so that a
    /// validator can check validity periods without a clock (see
    /// [`LeafCheck`]).
    ///
    /// # Errors
    ///
    /// Returns the reason the credential is not acceptable.
    fn validate(
        &self,
        credential: &Credential,
        credential_key: &[u8],
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal>;

    /// Checks that `new`, a credential bound in a member's new leaf, names
    /// the same member as `old`, bound in the leaf it replaces (RFC 9420
    /// §5.3.1: the new credential's identifiers must be a valid successor
    /// to the old one's). A leaf whose multi-credential replaces another
    /// must bind a successor to each old binding this client supports.
    /// The default accepts only `new == old`, so a bound credential can be
    /// renewed only by a validator that says how.
    ///
    /// # Errors
    ///
    /// Returns the reason `new` is not a successor to `old`.
    fn successor(
        &self,
        old: &Credential,
        new: &Credential,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let _ = check;
        if old == new {
            Ok(())
        } else {
            Err("a bound credential replaced by another".into())
        }
    }
}

/// The rules of §6.5.2 for one of the two types. The registry runs every
/// credential handler on every check, so each instance judges only its
/// own type's credentials; the other instance judges the rest.
struct MultiRules {
    /// The type this instance judges.
    kind: MultiKind,
    /// The suites this client supports, for bindings' signatures.
    crypto: Arc<dyn CryptoProvider + Send>,
    /// The application's judgement of bound credentials.
    validator: Arc<dyn BindingValidator>,
    /// Decodes bound credentials of add-on types: the registry as it was
    /// when the rules were registered.
    registry: Registry,
}

impl core::fmt::Debug for MultiRules {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("MultiRules")
            .field("kind", &self.kind)
            .field("validator", &self.validator)
            .finish_non_exhaustive()
    }
}

impl MultiRules {
    /// Decodes `credential` if it is a multi-credential of this
    /// instance's type.
    fn own(
        &self,
        credential: &Credential,
    ) -> core::result::Result<Option<MultiCredential>, DecodeError> {
        if credential.credential_type() != self.kind.credential_type() {
            return Ok(None);
        }
        Ok(MultiCredential::from_credential(credential, &self.registry)?.map(|(m, _)| m))
    }

    /// Whether this client supports a binding: its suite and its
    /// credential type.
    fn supports(&self, binding: &CredentialBinding) -> bool {
        self.crypto.suite(binding.cipher_suite).is_some()
            && self
                .validator
                .supports(binding.credential.credential_type())
    }

    /// Checks one binding in the context of a leaf, checked for `check`.
    fn check(
        &self,
        binding: &CredentialBinding,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        self.validator
            .validate(&binding.credential, &binding.credential_key, check)?;
        binding
            .verify(&*self.crypto, &leaf.signature_key)
            .map_err(|_| "a credential binding's signature does not verify".into())
    }
}

impl ExtensionHandler for MultiRules {
    fn validate_leaf(
        &self,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let Some(multi) = self
            .own(&leaf.credential)
            .map_err(|_| "a malformed multi-credential")?
        else {
            return Ok(());
        };
        if multi.bindings.is_empty() {
            return Err("a multi-credential with no bindings".into());
        }
        if self.kind == MultiKind::WeakMulti {
            let mut supported = multi
                .bindings
                .iter()
                .filter(|b| self.supports(b))
                .peekable();
            if supported.peek().is_none() {
                return Err("a weak multi-credential with no binding this client supports".into());
            }
            supported.try_for_each(|b| self.check(b, leaf, check))
        } else {
            for b in &multi.bindings {
                if !self.supports(b) {
                    return Err("a multi-credential binding this client does not support".into());
                }
                self.check(b, leaf, check)?;
            }
            Ok(())
        }
    }

    /// A multi-credential may be replaced only by another of the same
    /// type that binds, for each old binding this client supports, a
    /// supported binding the validator accepts as its successor; without
    /// this, anyone holding an acceptable multi-credential could take over
    /// a member's leaf by Update, commit or resync. A switch between
    /// `multi` and `weak-multi`, or to another type, changes the
    /// credential type, which the registry's identity rule refuses.
    fn validate_successor(
        &self,
        old: &LeafNode,
        new: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let malformed = |_| "a malformed multi-credential";
        let Some(old) = self.own(&old.credential).map_err(malformed)? else {
            return Ok(());
        };
        let (new, _) = MultiCredential::from_credential(&new.credential, &self.registry)
            .map_err(malformed)?
            .ok_or("a multi-credential replaced by another type")?;
        for was in old.bindings.iter().filter(|b| self.supports(b)) {
            let succeeded = new.bindings.iter().filter(|b| self.supports(b)).any(|is| {
                self.validator
                    .successor(&was.credential, &is.credential, check)
                    .is_ok()
            });
            if !succeeded {
                return Err("a multi-credential binding with no successor".into());
            }
        }
        Ok(())
    }

    /// Every member must support each binding of a `multi` credential,
    /// and at least one of each `weak-multi` credential's: a binding is
    /// supported with both its cipher suite and its credential type. The
    /// pairs are collected once, so the work is members times distinct
    /// requirements, not members squared.
    fn validate_group(&self, _extensions: &Extensions, tree: &PublicTree) -> Result<()> {
        type Pair = (CipherSuite, CredentialType);
        let pair = |b: &CredentialBinding| (b.cipher_suite, b.credential.credential_type());
        // Each multi-credential's pairs, sorted; for `multi` all of one
        // flattened list must be supported, for `weak-multi` one of each.
        // ponytail: distinct weak-multi binding sets are checked against
        // every member, so members holding all-different sets still cost
        // members squared; grouping members by capabilities would bound it.
        let mut required: BTreeSet<Vec<Pair>> = BTreeSet::new();
        for (_, leaf) in tree.leaves() {
            let Some(multi) = self.own(&leaf.credential)? else {
                continue;
            };
            if self.kind == MultiKind::WeakMulti {
                let mut pairs: Vec<Pair> = multi.bindings.iter().map(pair).collect();
                pairs.sort_unstable();
                pairs.dedup();
                required.insert(pairs);
            } else {
                required.extend(multi.bindings.iter().map(|b| alloc::vec![pair(b)]));
            }
        }
        if required.is_empty() {
            return Ok(());
        }
        for (_, member) in tree.leaves() {
            let caps = &member.capabilities;
            let supports = |(suite, ty): &Pair| {
                caps.cipher_suites.contains(suite) && caps.credentials.contains(ty)
            };
            if !required.iter().all(|any_of| any_of.iter().any(supports)) {
                return Err(emls::Error::Check(Check::AddOnRule(
                    "a member does not support a multi-credential's bindings".into(),
                )));
            }
        }
        Ok(())
    }
}

/// Registers both multi-credential types with `registry`: their body
/// parsers and the rules of §6.5.2, checking bindings' signatures with
/// `crypto` and their credentials with `validator`. Register any add-on
/// credential type that bindings may carry first: the rules decode bound
/// credentials with a copy of the registry as it is now.
pub fn register(
    registry: &mut Registry,
    crypto: Arc<dyn CryptoProvider + Send>,
    validator: Arc<dyn BindingValidator>,
) {
    for ty in [MULTI, WEAK_MULTI] {
        registry.register_credential(ty, |r| MultiCredential::decode(r).map(|_| ()));
    }
    let rules = registry.clone();
    for kind in [MultiKind::Multi, MultiKind::WeakMulti] {
        let handler = Arc::new(MultiRules {
            kind,
            crypto: crypto.clone(),
            validator: validator.clone(),
            registry: rules.clone(),
        });
        registry.register_credential_handler(kind.credential_type(), handler);
    }
}
