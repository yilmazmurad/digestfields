//! Hashing algorithms registered for RFC 9530 Digest Fields.

use std::fmt;
use std::str::FromStr;

use crate::error::HashError;

/// A hashing algorithm identified by an RFC 9530 Algorithm Key.
///
/// Active algorithms are [`Algorithm::Sha256`] and [`Algorithm::Sha512`].
/// Deprecated algorithms are recognised when parsing but are never produced by
/// default. This crate does not compute deprecated algorithms, so
/// [`crate::verify`] treats them as recognised-but-not-verifiable and ignores
/// them when a supported digest is also present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Algorithm {
    /// SHA-256 (`sha-256`), IANA status Active.
    Sha256,
    /// SHA-512 (`sha-512`), IANA status Active.
    Sha512,
    /// MD5 (`md5`), IANA status Deprecated.
    Md5,
    /// SHA-1 (`sha`), IANA status Deprecated.
    Sha,
    /// UNIX `sum` (`unixsum`), IANA status Deprecated.
    UnixSum,
    /// UNIX `cksum` (`unixcksum`), IANA status Deprecated.
    UnixCkSum,
    /// Adler-32 (`adler`), IANA status Deprecated.
    Adler,
    /// CRC32c (`crc32c`), IANA status Deprecated.
    Crc32c,
}

impl Algorithm {
    /// Active algorithms in this crate's default preference order (`sha-512`, then `sha-256`).
    pub const ACTIVE: &'static [Algorithm] = &[Algorithm::Sha512, Algorithm::Sha256];

    /// Returns the RFC 9530 / IANA Algorithm Key.
    #[must_use]
    pub const fn as_key(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
            Self::Sha512 => "sha-512",
            Self::Md5 => "md5",
            Self::Sha => "sha",
            Self::UnixSum => "unixsum",
            Self::UnixCkSum => "unixcksum",
            Self::Adler => "adler",
            Self::Crc32c => "crc32c",
        }
    }

    /// Parses an Algorithm Key, returning [`None`] for unknown keys.
    #[must_use]
    pub fn from_key(key: &str) -> Option<Self> {
        match key {
            "sha-256" => Some(Self::Sha256),
            "sha-512" => Some(Self::Sha512),
            "md5" => Some(Self::Md5),
            "sha" => Some(Self::Sha),
            "unixsum" => Some(Self::UnixSum),
            "unixcksum" => Some(Self::UnixCkSum),
            "adler" => Some(Self::Adler),
            "crc32c" => Some(Self::Crc32c),
            _ => None,
        }
    }

    /// Returns `true` for algorithms with IANA status Active.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Sha256 | Self::Sha512)
    }

    /// Returns `true` for deprecated or insecure algorithms.
    #[must_use]
    pub const fn is_insecure(self) -> bool {
        !self.is_active()
    }

    /// Returns `true` when this crate can compute the algorithm.
    #[must_use]
    pub const fn can_compute(self) -> bool {
        self.is_active()
    }

    /// Preference rank used to break equal Want-Digest weights (higher wins).
    #[must_use]
    pub const fn preference_rank(self) -> u8 {
        match self {
            Self::Sha512 => 8,
            Self::Sha256 => 7,
            Self::Sha => 6,
            Self::Md5 => 5,
            Self::Crc32c => 4,
            Self::Adler => 3,
            Self::UnixCkSum => 2,
            Self::UnixSum => 1,
        }
    }

    /// Output length in bytes for algorithms this crate can compute.
    pub const fn output_len(self) -> Result<usize, HashError> {
        match self {
            Self::Sha256 => Ok(32),
            Self::Sha512 => Ok(64),
            Self::Md5
            | Self::Sha
            | Self::UnixSum
            | Self::UnixCkSum
            | Self::Adler
            | Self::Crc32c => Err(HashError::UnsupportedAlgorithm),
        }
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_key())
    }
}

impl FromStr for Algorithm {
    type Err = HashError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_key(s).ok_or(HashError::UnsupportedAlgorithm)
    }
}

/// A Dictionary key from a Digest Field: a known algorithm or an unknown key.
///
/// RFC 9530 recipients ignore unknown Algorithm Keys; this crate preserves them
/// so callers can inspect or round-trip the original field.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DigestKey {
    /// A registered RFC 9530 algorithm.
    Known(Algorithm),
    /// An Algorithm Key that is not in the initial IANA registry.
    Unknown(String),
}

impl DigestKey {
    /// Parses a Structured Fields key into a digest key.
    #[must_use]
    pub fn parse(key: &str) -> Self {
        match Algorithm::from_key(key) {
            Some(alg) => Self::Known(alg),
            None => Self::Unknown(key.to_owned()),
        }
    }

    /// Returns the Structured Fields key.
    #[must_use]
    pub fn as_str(&self) -> &str {
        match self {
            Self::Known(alg) => alg.as_key(),
            Self::Unknown(key) => key,
        }
    }

    /// Returns the known algorithm, if any.
    #[must_use]
    pub const fn algorithm(&self) -> Option<Algorithm> {
        match self {
            Self::Known(alg) => Some(*alg),
            Self::Unknown(_) => None,
        }
    }
}

impl fmt::Display for DigestKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl From<Algorithm> for DigestKey {
    fn from(value: Algorithm) -> Self {
        Self::Known(value)
    }
}
