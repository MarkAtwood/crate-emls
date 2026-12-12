//! Type codes: the open `uint16` registries and the closed `uint8` enums.

use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer, code_point};

pub use emls_crypto::{CipherSuite, SignatureScheme};

code_point! {
    /// A component's identifier (draft-ietf-mls-extensions-11 §3): the key
    /// of an `app_data_dictionary` entry, of an exported secret
    /// ([`Group::safe_export`](crate::group::Group::safe_export)), and of
    /// an application PSK. The named values are the draft's suggested
    /// ones this workspace uses.
    ///
    /// A bare `u16` is not a component ID:
    ///
    /// ```compile_fail
    /// # use emls::messages::ComponentId;
    /// let component: ComponentId = 0x8000_u16;
    /// ```
    pub struct ComponentId;
    /// `app_components`: the components a leaf supports or a group
    /// requires.
    APP_COMPONENTS = 0x0001,
    /// `safe_aad`: the Safe AAD components supported or required.
    SAFE_AAD = 0x0002,
    /// `content_media_types`: the media types of application data.
    CONTENT_MEDIA_TYPES = 0x0003,
    /// `last_resort_key_package`: in a KeyPackage's
    /// `app_data_dictionary`, with empty data, it marks the KeyPackage as
    /// one of last resort (§6.4).
    LAST_RESORT_KEY_PACKAGE = 0x0004,
    /// `app_ack`: AppAcks, in AppEphemeral proposals.
    APP_ACK = 0x0005,
    /// `external_receivers`: the group's external receivers.
    EXTERNAL_RECEIVERS = 0x0007,
}

code_point! {
    /// The protocol version (RFC 9420 §6).
    pub struct ProtocolVersion;
    /// MLS 1.0.
    MLS10 = 1,
}

code_point! {
    /// The type of an `MLSMessage` body (RFC 9420 §6, §17.2).
    pub struct WireFormat;
    /// A [`PublicMessage`](crate::messages::PublicMessage).
    PUBLIC_MESSAGE = 1,
    /// A [`PrivateMessage`](crate::messages::PrivateMessage).
    PRIVATE_MESSAGE = 2,
    /// A [`Welcome`](crate::messages::Welcome).
    WELCOME = 3,
    /// A [`GroupInfo`](crate::messages::GroupInfo).
    GROUP_INFO = 4,
    /// A [`KeyPackage`](crate::messages::KeyPackage).
    KEY_PACKAGE = 5,
}

code_point! {
    /// The type of a proposal (RFC 9420 §12.1, §17.4).
    pub struct ProposalType;
    /// Add a member.
    ADD = 1,
    /// Update the sender's leaf.
    UPDATE = 2,
    /// Remove a member.
    REMOVE = 3,
    /// Inject a pre-shared key.
    PSK = 4,
    /// Reinitialize the group.
    REINIT = 5,
    /// Join by external commit.
    EXTERNAL_INIT = 6,
    /// Replace the group context extensions.
    GROUP_CONTEXT_EXTENSIONS = 7,
}

code_point! {
    /// The type of an extension (RFC 9420 §13, §17.3).
    pub struct ExtensionType;
    /// `application_id`.
    APPLICATION_ID = 1,
    /// `ratchet_tree`.
    RATCHET_TREE = 2,
    /// `required_capabilities`.
    REQUIRED_CAPABILITIES = 3,
    /// `external_pub`.
    EXTERNAL_PUB = 4,
    /// `external_senders`.
    EXTERNAL_SENDERS = 5,
}

code_point! {
    /// The type of a credential (RFC 9420 §5.3, §17.5).
    pub struct CredentialType;
    /// A basic credential: an opaque identity.
    BASIC = 1,
    /// An X.509 certificate chain.
    X509 = 2,
}

/// Defines a closed `uint8` enum whose unknown values are malformed.
macro_rules! u8_enum {
    (
        $(#[$meta:meta])* $vis:vis enum $name:ident ($what:literal) {
            $( $(#[$vmeta:meta])* $variant:ident = $value:literal ),* $(,)?
        }
    ) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        #[repr(u8)]
        $vis enum $name { $( $(#[$vmeta])* $variant = $value ),* }

        impl Encode for $name {
            fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
                w.u8(*self as u8);
                Ok(())
            }
        }

        impl Decode for $name {
            fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
                let at = r.clone();
                match r.u8()? {
                    $( $value => Ok(Self::$variant), )*
                    _ => Err(at.invalid($what)),
                }
            }
        }
    };
}
pub(crate) use u8_enum;

u8_enum! {
    /// The type of content a framed message carries (RFC 9420 §6).
    pub enum ContentType ("content type") {
        /// Application data.
        Application = 1,
        /// A proposal.
        Proposal = 2,
        /// A commit.
        Commit = 3,
    }
}

u8_enum! {
    /// The source a leaf node was created from (RFC 9420 §7.2).
    pub enum LeafNodeSource ("leaf node source") {
        /// Created for a KeyPackage.
        KeyPackage = 1,
        /// Created for an Update proposal.
        Update = 2,
        /// Created for a Commit's UpdatePath.
        Commit = 3,
    }
}
