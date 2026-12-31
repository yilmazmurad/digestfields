//! Incremental hashing for streaming bodies.

use sha2::{Digest as _, Sha256, Sha512};

use crate::algorithm::Algorithm;
use crate::digest::DigestHeader;
use crate::error::HashError;

#[derive(Clone)]
enum Inner {
    Sha256(Sha256),
    Sha512(Sha512),
}

/// Incremental hasher for an active RFC 9530 algorithm.
///
/// Use this when the body arrives in chunks. [`Hasher::finalize`] returns the
/// raw checksum; [`Hasher::finalize_header`] wraps it in a [`DigestHeader`].
///
/// ```
/// use digestfields::{Algorithm, Hasher};
///
/// let mut hasher = Hasher::new(Algorithm::Sha256).unwrap();
/// hasher.update(br#"{"hello": "#);
/// hasher.update(br#""world"}"#);
/// let header = hasher.finalize_header();
/// assert_eq!(
///     header.to_string(),
///     "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
/// );
/// ```
#[derive(Clone)]
pub struct Hasher {
    algorithm: Algorithm,
    inner: Inner,
}

impl Hasher {
    /// Creates a hasher for `algorithm`.
    ///
    /// Returns [`HashError::UnsupportedAlgorithm`] for deprecated algorithms.
    pub fn new(algorithm: Algorithm) -> Result<Self, HashError> {
        let inner = match algorithm {
            Algorithm::Sha256 => Inner::Sha256(Sha256::new()),
            Algorithm::Sha512 => Inner::Sha512(Sha512::new()),
            Algorithm::Md5
            | Algorithm::Sha
            | Algorithm::UnixSum
            | Algorithm::UnixCkSum
            | Algorithm::Adler
            | Algorithm::Crc32c => return Err(HashError::UnsupportedAlgorithm),
        };
        Ok(Self { algorithm, inner })
    }

    /// Returns the algorithm this hasher computes.
    #[must_use]
    pub const fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// Absorbs more body bytes.
    pub fn update(&mut self, bytes: &[u8]) {
        match &mut self.inner {
            Inner::Sha256(h) => h.update(bytes),
            Inner::Sha512(h) => h.update(bytes),
        }
    }

    /// Finishes hashing and returns the raw checksum bytes.
    #[must_use]
    pub fn finalize(self) -> Vec<u8> {
        match self.inner {
            Inner::Sha256(h) => h.finalize().to_vec(),
            Inner::Sha512(h) => h.finalize().to_vec(),
        }
    }

    /// Finishes hashing and returns a one-member [`DigestHeader`].
    #[must_use]
    pub fn finalize_header(self) -> DigestHeader {
        let algorithm = self.algorithm;
        let digest = self.finalize();
        DigestHeader::from_raw(algorithm, digest)
    }
}

/// Computes the raw checksum of `bytes` with `algorithm`.
pub fn hash(algorithm: Algorithm, bytes: &[u8]) -> Result<Vec<u8>, HashError> {
    let mut hasher = Hasher::new(algorithm)?;
    hasher.update(bytes);
    Ok(hasher.finalize())
}
