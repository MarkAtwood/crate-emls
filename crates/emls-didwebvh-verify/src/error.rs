//! Why a log does not verify.

/// The rule a refused log broke, by the part of did:webvh v1.0 or of the
/// draft that states it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErrorKind {
    /// `did_log` or `witness_file` is longer than 1,048,576 bytes (draft
    /// §The did:webvh Credential).
    TooLong,
    /// `did_log` is empty: it must run from the first entry (draft §The
    /// did:webvh Credential).
    Empty,
    /// `did_log` is not UTF-8 JSON Lines with each line ending in a single
    /// LF, no blank lines and nothing after the last LF (draft §did:webvh
    /// Profile, Encoding).
    LineFormat,
    /// A log entry or the witness file is not I-JSON (draft §did:webvh
    /// Profile, Encoding).
    Json,
    /// An entry is not an object with exactly `versionId`, `versionTime`,
    /// `parameters`, `state` and `proof` of their JSON types (§The DID Log
    /// File).
    EntryShape,
    /// A `versionId` is not `<number>-<entryHash>`, or its number is not
    /// the entry's position (§Read (Resolve) step 3, draft §did:webvh
    /// Profile).
    VersionId,
    /// An `entryHash` is not a SHA-256 multihash or not the entry's hash
    /// (§Entry Hash Generation and Verification).
    EntryHash,
    /// A `versionTime` is not `YYYY-MM-DDTHH:MM:SSZ` or not later than the
    /// previous entry's (§Read (Resolve) step 4, draft §did:webvh Profile).
    VersionTime,
    /// A parameter is unknown, null, of the wrong type or value, missing
    /// where required, or present where forbidden (§did:webvh DID Method
    /// Parameters, draft §Log Verification and §did:webvh Profile).
    Parameter,
    /// The first entry's `scid` is not its SCID (§SCID Generation and
    /// Verification).
    Scid,
    /// A DID document's `id` is not a `did:webvh` DID with the log's SCID
    /// (§Read (Resolve) step 6, draft §did:webvh Profile, Domain).
    DocumentId,
    /// A DID document's `id` changed without portability, or without the
    /// previous DID in `alsoKnownAs` (§DID Portability).
    Move,
    /// An entry's proof is not one valid `eddsa-jcs-2022` proof (§Authorized
    /// Keys, draft §did:webvh Profile, Proofs).
    Proof,
    /// An entry's proof is by a key that is not an active update key
    /// (§Authorized Keys).
    Unauthorized,
    /// An entry breaks pre-rotation (§Pre-Rotation Key Hash Generation and
    /// Verification).
    PreRotation,
    /// An entry deactivates the DID (draft §Log Verification change 5).
    Deactivated,
    /// The witness file is not a list of `versionId` and `proof` records,
    /// or is not empty although no entry has active witnesses (§The
    /// Witness Proofs File, draft §The did:webvh Credential).
    WitnessFile,
    /// An entry that needs witnessing lacks a threshold of approvals
    /// (§Verifying Witness Proofs During Resolution).
    Witnesses,
}

/// Why a log does not verify: the rule it broke, where, and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogError {
    /// The rule.
    kind: ErrorKind,
    /// The 1-based `did_log` line, if one entry broke it.
    line: Option<usize>,
    /// How the rule was broken.
    reason: &'static str,
}

impl LogError {
    /// Returns an error.
    pub(crate) const fn new(kind: ErrorKind, line: Option<usize>, reason: &'static str) -> Self {
        Self { kind, line, reason }
    }

    /// Returns the rule the log broke.
    #[must_use]
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }

    /// Returns the 1-based line of `did_log` holding the entry that broke
    /// the rule, or `None` for the log or witness file as a whole.
    #[must_use]
    pub fn line(&self) -> Option<usize> {
        self.line
    }

    /// Returns how the rule was broken, as a short phrase.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        self.reason
    }
}

impl core::fmt::Display for LogError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.line {
            Some(line) => write!(f, "did_log line {line}: {}", self.reason),
            None => f.write_str(self.reason),
        }
    }
}

impl core::error::Error for LogError {}

/// A rule broken by one entry, before its line is known.
pub(crate) type Fail = (ErrorKind, &'static str);
