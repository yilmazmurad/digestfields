//! Error types for parsing, hashing, and verification.

use std::fmt;

/// Failure while parsing an RFC 9651 Structured Field used by Digest Fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// The field value is not ASCII.
    NonAscii,
    /// The field value is not a well-formed Structured Dictionary.
    Malformed,
    /// A Dictionary member used a type that this field does not allow.
    UnexpectedType,
    /// A `Want-*-Digest` weight was outside the RFC 9530 range `0..=10`.
    WeightOutOfRange,
    /// A Byte Sequence was not valid base64 under RFC 9651 rules.
    InvalidBase64,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonAscii => f.write_str("structured field value is not ASCII"),
            Self::Malformed => f.write_str("malformed structured field value"),
            Self::UnexpectedType => f.write_str("structured field member has an unexpected type"),
            Self::WeightOutOfRange => {
                f.write_str("Want-Digest preference must be an integer from 0 to 10")
            }
            Self::InvalidBase64 => f.write_str("invalid base64 byte sequence"),
        }
    }
}

impl std::error::Error for ParseError {}

/// Failure while computing a digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HashError {
    /// The algorithm is recognised but this crate does not compute it.
    UnsupportedAlgorithm,
}

impl fmt::Display for HashError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnsupportedAlgorithm => {
                f.write_str("hashing algorithm is not implemented by this crate")
            }
        }
    }
}

impl std::error::Error for HashError {}

/// Failure while verifying a digest header against a body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifyError {
    /// The digest field could not be parsed.
    Parse(ParseError),
    /// A deprecated algorithm was present and could not be verified.
    ///
    /// The default policy ignores deprecated members when a supported digest
    /// is present. This variant remains for callers that inspect older errors.
    InsecureAlgorithm,
    /// No algorithm in the header is supported by the policy.
    NoSupportedAlgorithm,
    /// A digest value did not match the body.
    Mismatch,
    /// The header was empty or contained no usable digest.
    Empty,
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Parse(err) => write!(f, "digest field parse error: {err}"),
            Self::InsecureAlgorithm => {
                f.write_str("digest uses a deprecated or insecure algorithm")
            }
            Self::NoSupportedAlgorithm => {
                f.write_str("digest field contains no algorithm supported by the policy")
            }
            Self::Mismatch => f.write_str("digest does not match the message body"),
            Self::Empty => f.write_str("digest field is empty"),
        }
    }
}

impl std::error::Error for VerifyError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Parse(err) => Some(err),
            Self::InsecureAlgorithm | Self::NoSupportedAlgorithm | Self::Mismatch | Self::Empty => {
                None
            }
        }
    }
}

impl From<ParseError> for VerifyError {
    fn from(value: ParseError) -> Self {
        Self::Parse(value)
    }
}
