//! Ratchet tree delivery options (draft-ietf-mls-ratchet-tree-options-02)
//! as an emls add-on.
//!
//! - [`RatchetTreeOption`] says how a joiner gets the ratchet tree: inline,
//!   from an HTTPS URL, out of band, or rebuilt by the Distribution
//!   Service.
//! - The `ratchet_tree_source_domains` GroupContext extension
//!   ([`DomainList`]) limits where trees may be fetched from;
//!   [`check_tree_url`] applies it.
//! - [`PartialGroupInfo`], the `mls_partial_group_info` wire format, lets
//!   a committer send a hub only the GroupInfo fields the hub cannot
//!   rebuild from a public commit; [`PartialGroupInfo::reconstruct`]
//!   rebuilds and verifies the full GroupInfo from the hub's state.
//!
//! The core puts `ratchet_tree` last among GroupInfo extensions, as §4
//! requires of implementations that support PartialGroupInfo.
#![no_std]

extern crate alloc;

// The crate whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same version.
pub use emls;

use alloc::vec::Vec;
use emls::Result;
use emls::error::Check;
pub use emls::group::RatchetTreeExtension;
use emls::messages::{
    Bytes, Extension, ExtensionMessages, ExtensionType, Extensions, GroupContext, GroupInfo,
    RatchetTree, WireFormat,
};
use emls::registry::{ExtensionHandler, Registry};
use emls::state::GroupState;
use emls::tree::{LeafIndex, PublicTree};
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::SuiteOps;

/// The `mls_partial_group_info` wire format (suggested value).
pub const PARTIAL_GROUP_INFO: WireFormat = WireFormat(0x0010);

/// The `ratchet_tree_source_domains` extension type (suggested value).
pub const RATCHET_TREE_SOURCE_DOMAINS: ExtensionType = ExtensionType(0x000A);

/// Returns a [`Check::AddOnRule`] error.
fn rule(reason: impl Into<emls::error::Refusal>) -> emls::Error {
    emls::Error::Check(Check::AddOnRule(reason.into()))
}

/// A `RatchetTreeOption` (§3): how a joiner gets the ratchet tree.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RatchetTreeOption {
    /// The tree itself.
    Full(RatchetTree),
    /// An `https:` URL to download the tree from.
    HttpsUrl(Bytes),
    /// The tree comes by an application protocol.
    OutOfBand,
    /// The Distribution Service rebuilds the tree from the group's
    /// handshakes, which must all be PublicMessages.
    DistributionService,
}

impl Encode for RatchetTreeOption {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Full(tree) => {
                w.u8(1);
                tree.encode(w)
            }
            Self::HttpsUrl(url) => {
                w.u8(2);
                w.opaque(url)
            }
            Self::OutOfBand => {
                w.u8(3);
                Ok(())
            }
            Self::DistributionService => {
                w.u8(4);
                Ok(())
            }
        }
    }
}

impl Decode for RatchetTreeOption {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(match r.u8()? {
            1 => Self::Full(RatchetTree::decode(r)?),
            2 => Self::HttpsUrl(r.opaque()?.to_vec()),
            3 => Self::OutOfBand,
            4 => Self::DistributionService,
            _ => return Err(r.invalid("RatchetTreeRepresentation")),
        })
    }
}

/// A `DomainList` (§3.1), the value of `ratchet_tree_source_domains`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainList(pub Vec<Bytes>);

impl Encode for DomainList {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.vector(|w| self.0.iter().try_for_each(|d| w.opaque(d)))
    }
}

impl Decode for DomainList {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let mut list = r.vector()?;
        let mut out = Vec::new();
        while !list.is_empty() {
            out.push(list.opaque()?.to_vec());
        }
        Ok(Self(out))
    }
}

impl DomainList {
    /// Returns the list in a group context's extensions, if there is one.
    ///
    /// # Errors
    ///
    /// Returns a decode error if the extension is malformed.
    pub fn from_extensions(extensions: &Extensions) -> Result<Option<Self>> {
        extensions
            .0
            .iter()
            .find(|e| e.extension_type == RATCHET_TREE_SOURCE_DOMAINS)
            .map(|e| Ok(emls_codec::decode_exact(&e.extension_data)?))
            .transpose()
    }

    /// Returns the list as a GroupContext extension.
    ///
    /// # Errors
    ///
    /// Returns an encode error if a domain is too long.
    pub fn to_extension(&self) -> Result<Extension> {
        Ok(Extension {
            extension_type: RATCHET_TREE_SOURCE_DOMAINS,
            extension_data: self.to_bytes()?,
        })
    }
}

/// Checks that a joiner may fetch the tree of the group with `context`
/// from `url`: it must use the `https:` scheme and, if the group has a
/// `ratchet_tree_source_domains` extension, its host must be one of the
/// listed domains, compared without regard to ASCII case.
///
/// # Errors
///
/// Returns a [`Check::AddOnRule`] error for a URL that is not `https:`,
/// has user information or no host, or whose host is not listed, and a
/// decode error for a malformed extension.
pub fn check_tree_url(context: &GroupContext, url: &[u8]) -> Result<()> {
    const SCHEME: &[u8] = b"https://";
    if url.len() < SCHEME.len() || !url[..SCHEME.len()].eq_ignore_ascii_case(SCHEME) {
        return Err(rule("a ratchet tree URL must use https"));
    }
    let rest = &url[SCHEME.len()..];
    let authority = rest
        .split(|b| matches!(b, b'/' | b'?' | b'#'))
        .next()
        .unwrap_or_default();
    if authority.contains(&b'@') {
        return Err(rule("a ratchet tree URL with user information"));
    }
    let host = authority.split(|b| *b == b':').next().unwrap_or_default();
    if host.is_empty() {
        return Err(rule("a ratchet tree URL without a host"));
    }
    match DomainList::from_extensions(&context.extensions)? {
        Some(list) if !list.0.iter().any(|d| d.eq_ignore_ascii_case(host)) => Err(rule(
            "a ratchet tree URL outside ratchet_tree_source_domains",
        )),
        _ => Ok(()),
    }
}

/// `RatchetTreePresence` (§4): whether the full GroupInfo of the current
/// and previous epochs carry `ratchet_tree`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RatchetTreePresence {
    /// In neither epoch.
    NoRatchetTree,
    /// In both epochs.
    Present,
    /// In the previous epoch only.
    Removed,
    /// In the current epoch only.
    Added,
}

impl RatchetTreePresence {
    /// Whether the current epoch's GroupInfo carries the tree.
    #[must_use]
    pub const fn current(self) -> bool {
        matches!(self, Self::Present | Self::Added)
    }

    /// The presence for a GroupInfo that does or does not carry the tree
    /// (`current`), after one that did or did not (`previous`).
    const fn new(previous: RatchetTreeExtension, current: bool) -> Self {
        match (matches!(previous, RatchetTreeExtension::Included), current) {
            (false, false) => Self::NoRatchetTree,
            (true, true) => Self::Present,
            (true, false) => Self::Removed,
            (false, true) => Self::Added,
        }
    }
}

/// A `PartialGroupInfo` (§4): the GroupInfo fields a hub cannot rebuild
/// from a public commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartialGroupInfo {
    /// Whether the full GroupInfo carries `ratchet_tree`.
    pub ratchet_tree_presence: RatchetTreePresence,
    /// The GroupInfo extensions other than `ratchet_tree`.
    pub group_info_extensions: Extensions,
    /// The committer's signature over the full GroupInfo.
    pub signature: Bytes,
}

impl Encode for PartialGroupInfo {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(match self.ratchet_tree_presence {
            RatchetTreePresence::NoRatchetTree => 0,
            RatchetTreePresence::Present => 1,
            RatchetTreePresence::Removed => 2,
            RatchetTreePresence::Added => 3,
        });
        self.group_info_extensions.encode(w)?;
        w.opaque(&self.signature)
    }
}

impl Decode for PartialGroupInfo {
    /// Decodes a PartialGroupInfo, refusing one whose extensions include
    /// `ratchet_tree`, as §4 requires.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let ratchet_tree_presence = match r.u8()? {
            0 => RatchetTreePresence::NoRatchetTree,
            1 => RatchetTreePresence::Present,
            2 => RatchetTreePresence::Removed,
            3 => RatchetTreePresence::Added,
            _ => return Err(r.invalid("RatchetTreePresence")),
        };
        let group_info_extensions = Extensions::decode(r)?;
        if group_info_extensions
            .types()
            .any(|t| t == ExtensionType::RATCHET_TREE)
        {
            return Err(r.invalid("a PartialGroupInfo with a ratchet_tree"));
        }
        Ok(Self {
            ratchet_tree_presence,
            group_info_extensions,
            signature: r.opaque()?.to_vec(),
        })
    }
}

impl PartialGroupInfo {
    /// Returns the partial form of a signed GroupInfo, given whether the
    /// previous epoch's GroupInfo carried the tree (`previous`).
    ///
    /// # Errors
    ///
    /// Returns a [`Check::AddOnRule`] error if the GroupInfo carries
    /// `ratchet_tree` anywhere but last, as §4 forbids.
    pub fn from_group_info(group_info: &GroupInfo, previous: RatchetTreeExtension) -> Result<Self> {
        let mut extensions = group_info.extensions.0.clone();
        let tree_at = extensions
            .iter()
            .position(|e| e.extension_type == ExtensionType::RATCHET_TREE);
        if let Some(at) = tree_at {
            if at + 1 != extensions.len() {
                return Err(rule("ratchet_tree is not the last GroupInfo extension"));
            }
            extensions.pop();
        }
        Ok(Self {
            ratchet_tree_presence: RatchetTreePresence::new(previous, tree_at.is_some()),
            group_info_extensions: Extensions(extensions),
            signature: group_info.signature.clone(),
        })
    }

    /// Rebuilds the full GroupInfo of the epoch `state` is in, as the
    /// commit that started it left it, and verifies the committer's
    /// signature over it. `committer` is the committer's leaf, as the
    /// hub's verdict on the commit gives it, and `previous` whether the
    /// previous epoch's GroupInfo carried the tree.
    ///
    /// A hub validates the commit with no GroupInfo, rebuilds the
    /// GroupInfo against [`Staged::state`](emls::hub::Staged::state), the
    /// epoch the commit starts, while it can still refuse the commit, and
    /// keeps the result with
    /// [`Staged::set_group_info`](emls::hub::Staged::set_group_info)
    /// before applying it.
    ///
    /// # Errors
    ///
    /// Returns a [`Check::AddOnRule`] error if the presence contradicts
    /// `previous`, [`Check::SenderLeaf`] if `committer` is not a
    /// member, and [`Check::GroupInfoSignature`] if the signature does not
    /// verify.
    pub fn reconstruct(
        &self,
        ops: &dyn SuiteOps,
        state: &GroupState,
        committer: LeafIndex,
        previous: RatchetTreeExtension,
    ) -> Result<GroupInfo> {
        let expected = RatchetTreePresence::new(previous, self.ratchet_tree_presence.current());
        if expected != self.ratchet_tree_presence {
            return Err(rule("ratchet_tree_presence contradicts the previous epoch"));
        }
        let mut extensions = self.group_info_extensions.clone();
        if self.ratchet_tree_presence.current() {
            extensions.0.push(Extension {
                extension_type: ExtensionType::RATCHET_TREE,
                extension_data: state.tree().message_bytes()?,
            });
        }
        let group_info = GroupInfo {
            group_context: state.context().clone(),
            extensions,
            confirmation_tag: state.confirmation_tag().to_vec(),
            signer: committer,
            signature: self.signature.clone(),
        };
        let signer = state.tree().leaf(committer).ok_or(Check::SenderLeaf)?;
        emls::welcome::verify_group_info_signature(ops, &group_info, &signer.signature_key)?;
        Ok(group_info)
    }
}

/// Registers the PartialGroupInfo wire format's body parser and the
/// `ratchet_tree_source_domains` rule with `registry`.
pub fn register(registry: &mut Registry) {
    registry.register_wire_format(PARTIAL_GROUP_INFO, |r| {
        PartialGroupInfo::decode(r).map(|_| ())
    });
    registry.register_extension_handler(
        RATCHET_TREE_SOURCE_DOMAINS,
        alloc::sync::Arc::new(SourceDomains),
    );
}

/// The rule that `ratchet_tree_source_domains`, when present, lists at
/// least one domain (§3.1).
#[derive(Debug)]
struct SourceDomains;

impl ExtensionHandler for SourceDomains {
    /// §6.2: group contexts only.
    fn messages(&self) -> Option<ExtensionMessages> {
        Some(ExtensionMessages::GROUP_CONTEXT)
    }

    fn validate_group(&self, extensions: &Extensions, _tree: &PublicTree) -> Result<()> {
        match DomainList::from_extensions(extensions)? {
            Some(list) if list.0.is_empty() => {
                Err(rule("ratchet_tree_source_domains lists no domain"))
            }
            _ => Ok(()),
        }
    }
}
