//! `Want-Content-Digest` and `Want-Repr-Digest` preference fields.

use std::fmt;
use std::str::FromStr;

use crate::algorithm::{Algorithm, DigestKey};
use crate::error::ParseError;
use crate::sf::{self, MemberValue};

/// A parsed `Want-Content-Digest` or `Want-Repr-Digest` Dictionary.
///
/// Weights are integers from 0 to 10. A weight of 0 means the algorithm is not
/// acceptable. Unknown Algorithm Keys are preserved and ignored by
/// [`WantDigest::preferred`].
///
/// ```
/// use digestfields::{Algorithm, WantDigest};
///
/// let want = WantDigest::parse("sha-512=3, sha-256=10, unixsum=0").unwrap();
/// assert_eq!(
///     want.preferred(Algorithm::ACTIVE),
///     Some(Algorithm::Sha256)
/// );
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WantDigest {
    members: Vec<(DigestKey, u8)>,
}

impl WantDigest {
    /// Creates an empty preference field.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            members: Vec::new(),
        }
    }

    /// Parses a `Want-*-Digest` field value.
    pub fn parse(input: &str) -> Result<Self, ParseError> {
        let parsed = sf::parse_dictionary(input)?;
        let mut members = Vec::with_capacity(parsed.len());
        for member in parsed {
            match member.value {
                MemberValue::Integer(weight) => {
                    if !(0..=10).contains(&weight) {
                        return Err(ParseError::WeightOutOfRange);
                    }
                    members.push((DigestKey::parse(&member.key), weight as u8));
                }
                MemberValue::Bytes(_) => return Err(ParseError::UnexpectedType),
            }
        }
        Ok(Self { members })
    }

    /// Returns the preference weight for `algorithm`, if present.
    #[must_use]
    pub fn get(&self, algorithm: Algorithm) -> Option<u8> {
        self.members.iter().find_map(|(key, weight)| match key {
            DigestKey::Known(found) if *found == algorithm => Some(*weight),
            _ => None,
        })
    }

    /// Inserts or replaces a preference weight.
    ///
    /// Weights greater than 10 are clamped to 10.
    pub fn insert(&mut self, algorithm: Algorithm, weight: u8) {
        let weight = weight.min(10);
        if let Some((_, existing)) = self
            .members
            .iter_mut()
            .find(|(key, _)| key.algorithm() == Some(algorithm))
        {
            *existing = weight;
        } else {
            self.members.push((DigestKey::Known(algorithm), weight));
        }
    }

    /// Selects the preferred algorithm from `supported`.
    ///
    /// Algorithms with weight 0 are ignored. The highest remaining weight wins.
    /// Equal weights are broken by this crate's preference order
    /// (`sha-512` before `sha-256`). Algorithms that are not listed in the
    /// field are not selected.
    #[must_use]
    pub fn preferred(&self, supported: &[Algorithm]) -> Option<Algorithm> {
        let mut best: Option<(u8, u8, Algorithm)> = None;
        for algorithm in supported {
            let Some(weight) = self.get(*algorithm) else {
                continue;
            };
            if weight == 0 {
                continue;
            }
            let rank = algorithm.preference_rank();
            match best {
                Some((best_weight, best_rank, _))
                    if weight < best_weight || (weight == best_weight && rank <= best_rank) => {}
                _ => best = Some((weight, rank, *algorithm)),
            }
        }
        best.map(|(_, _, algorithm)| algorithm)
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
    pub fn iter(&self) -> impl Iterator<Item = (&DigestKey, u8)> {
        self.members.iter().map(|(key, weight)| (key, *weight))
    }
}

impl fmt::Display for WantDigest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let serialized = sf::serialize_integer_dictionary(
            self.members
                .iter()
                .map(|(key, weight)| (key.as_str(), i64::from(*weight))),
        );
        f.write_str(&serialized)
    }
}

impl FromStr for WantDigest {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}
