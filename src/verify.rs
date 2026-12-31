//! Digest verification against a message body.

use crate::algorithm::Algorithm;
use crate::digest::DigestHeader;
use crate::error::{HashError, VerifyError};
use crate::hasher;

/// Policy that controls [`verify`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyPolicy {
    /// Algorithms this verifier can compute.
    pub supported: Vec<Algorithm>,
    /// Require at least one supported algorithm to be present and match.
    pub require_supported: bool,
    /// Require every supported algorithm present in the header to match.
    ///
    /// When `false`, a single matching supported algorithm is enough.
    pub require_all_present: bool,
    /// Reserved for future verification of deprecated algorithms.
    ///
    /// This crate recognises deprecated IANA keys (`md5`, `sha`, `unixsum`,
    /// `unixcksum`, `adler`, `crc32c`) but does not compute them, so they are
    /// never used as the verifying algorithm. Unknown and deprecated members
    /// are ignored; a matching supported digest still succeeds.
    pub allow_insecure: bool,
}

impl Default for VerifyPolicy {
    fn default() -> Self {
        Self {
            supported: Algorithm::ACTIVE.to_vec(),
            require_supported: true,
            require_all_present: true,
            allow_insecure: false,
        }
    }
}

impl VerifyPolicy {
    /// Policy that accepts a match of any one supported algorithm.
    #[must_use]
    pub fn any_supported() -> Self {
        Self {
            require_all_present: false,
            ..Self::default()
        }
    }

    /// Policy that requires every supported algorithm present to match.
    #[must_use]
    pub fn all_present() -> Self {
        Self::default()
    }
}

/// Algorithm that successfully verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedAlgorithm {
    algorithm: Algorithm,
}

impl VerifiedAlgorithm {
    /// Returns the verified algorithm.
    #[must_use]
    pub const fn algorithm(self) -> Algorithm {
        self.algorithm
    }
}

/// Constant-time equality of two byte slices.
///
/// Length differences return `false` immediately. Equal-length inputs are
/// compared without an early exit.
#[must_use]
pub fn ct_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    std::hint::black_box(diff) == 0
}

/// Verifies `header` against `body` using `policy`.
///
/// Unknown Algorithm Keys are ignored. Deprecated algorithms are recognised
/// but not implemented, so they are not verified; a field that also contains a
/// matching supported digest succeeds by default. Comparison of digest bytes
/// is constant-time for equal-length values.
///
/// ```
/// use digestfields::{verify, Algorithm, DigestHeader, VerifyPolicy};
///
/// let body = br#"{"hello": "world"}"#;
/// let header = DigestHeader::compute(Algorithm::Sha256, body).unwrap();
/// let verified = verify(&header, body, &VerifyPolicy::default()).unwrap();
/// assert_eq!(verified.algorithm(), Algorithm::Sha256);
/// ```
pub fn verify(
    header: &DigestHeader,
    body: &[u8],
    policy: &VerifyPolicy,
) -> Result<VerifiedAlgorithm, VerifyError> {
    if header.is_empty() {
        return Err(VerifyError::Empty);
    }

    let mut matched: Option<Algorithm> = None;
    let mut saw_supported = false;

    for (key, expected) in header.iter() {
        let Some(algorithm) = key.algorithm() else {
            continue;
        };
        if !policy.supported.contains(&algorithm) || !algorithm.can_compute() {
            continue;
        }
        saw_supported = true;
        let actual = hasher::hash(algorithm, body).map_err(|err| match err {
            HashError::UnsupportedAlgorithm => VerifyError::NoSupportedAlgorithm,
        })?;
        if ct_eq(&actual, expected) {
            matched = Some(stronger(matched, algorithm));
        } else if policy.require_all_present {
            return Err(VerifyError::Mismatch);
        }
    }

    if let Some(algorithm) = matched {
        return Ok(VerifiedAlgorithm { algorithm });
    }
    if policy.require_supported && !saw_supported {
        return Err(VerifyError::NoSupportedAlgorithm);
    }
    if saw_supported {
        return Err(VerifyError::Mismatch);
    }
    Err(VerifyError::NoSupportedAlgorithm)
}

fn stronger(current: Option<Algorithm>, candidate: Algorithm) -> Algorithm {
    match current {
        Some(existing) if existing.preference_rank() >= candidate.preference_rank() => existing,
        _ => candidate,
    }
}
