//! `Content-Digest` and `Repr-Digest` field values.

use std::fmt;
use std::str::FromStr;

use crate::algorithm::{Algorithm, DigestKey};
use crate::error::{HashError, ParseError};
use crate::hasher;
use crate::sf::{self, MemberValue};

/// A parsed `Content-Digest` or `Repr-Digest` Dictionary.
///
/// Unknown Algorithm Keys are preserved and ignored by verification.
///
/// ```
/// use digestfields::{Algorithm, DigestHeader};
///
/// let header = DigestHeader::from_body(&[Algorithm::Sha256], br#"{"hello": "world"}"#).unwrap();
/// assert_eq!(
///     header.to_string(),
///     "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
/// );
/// assert_eq!(
///     header.get(Algorithm::Sha256).unwrap(),
///     digestfields::DigestHeader::compute(Algorithm::Sha256, br#"{"hello": "world"}"#)
///         .unwrap()
///         .get(Algorithm::Sha256)
///         .unwrap()
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DigestHeader {
    members: Vec<(DigestKey, Vec<u8>)>,
}

impl DigestHeader {
    /// Creates an empty digest field.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            members: Vec::new(),
        }
    }

    pub(crate) fn from_raw(algorithm: Algorithm, digest: Vec<u8>) -> Self {
        Self {
            members: vec![(DigestKey::Known(algorithm), digest)],
        }
    }

    /// Parses a `Content-Digest` or `Repr-Digest` field value.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let parsed = sf::parse_dictionary(input)?;
        let mut members = Vec::with_capacity(parsed.len());
        for member in parsed {
            match member.value {
                MemberValue::Bytes(bytes) => {
                    members.push((DigestKey::parse(&member.key), bytes));
                }
                MemberValue::Integer(_) => return Err(ParseError::UnexpectedType),
            }
        }
        Ok(Self { members })
    }

    /// Computes a one-algorithm digest field for `bytes`.
    pub fn compute(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, HashError> {
        Ok(Self::from_raw(algorithm, hasher::hash(algorithm, bytes)?))
    }

    /// Computes a digest field covering every algorithm in `algorithms`.
    pub fn from_body(algorithms: &[Algorithm], bytes: &[u8]) -> Result<Self, HashError> {
        let mut header = Self::new();
        for algorithm in algorithms {
            header.insert(*algorithm, hasher::hash(*algorithm, bytes)?);
        }
        Ok(header)
    }

    /// Returns the digest bytes for `algorithm`, if present.
    #[must_use]
    pub fn get(&self, algorithm: Algorithm) -> Option<&[u8]> {
        self.members.iter().find_map(|(key, value)| match key {
            DigestKey::Known(found) if *found == algorithm => Some(value.as_slice()),
            _ => None,
        })
    }

    /// Returns the digest bytes for a raw Algorithm Key, including unknown keys.
    #[must_use]
    pub fn get_key(&self, key: &str) -> Option<&[u8]> {
        self.members
            .iter()
            .find(|(member, _)| member.as_str() == key)
            .map(|(_, value)| value.as_slice())
    }

    /// Inserts or replaces the digest for `algorithm`.
    pub fn insert(&mut self, algorithm: Algorithm, digest: Vec<u8>) {
        if let Some((_, value)) = self
            .members
            .iter_mut()
            .find(|(key, _)| key.algorithm() == Some(algorithm))
        {
            *value = digest;
        } else {
            self.members.push((DigestKey::Known(algorithm), digest));
        }
    }

    /// Returns `true` when the Dictionary has no members.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.members.is_empty()
    }

    /// Number of Dictionary members.
    #[must_use]
    pub fn len(&self) -> usize {
        self.members.len()
    }

    /// Iterates members in serialization order.
    pub fn iter(&self) -> impl Iterator<Item = (&DigestKey, &[u8])> {
        self.members
            .iter()
            .map(|(key, value)| (key, value.as_slice()))
    }

    /// Returns the members as a slice.
    #[must_use]
    pub fn members(&self) -> &[(DigestKey, Vec<u8>)] {
        &self.members
    }
}

impl fmt::Display for DigestHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let serialized = sf::serialize_byte_dictionary(
            self.members
                .iter()
                .map(|(key, value)| (key.as_str(), value.as_slice())),
        );
        f.write_str(&serialized)
    }
}

impl FromStr for DigestHeader {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl<'a> IntoIterator for &'a DigestHeader {
    type Item = (&'a DigestKey, &'a [u8]);
    type IntoIter = Box<dyn Iterator<Item = Self::Item> + 'a>;

    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter())
    }
}
