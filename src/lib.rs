//! RFC 9530 Digest Fields for Rust.
//!
//! [RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) obsoletes the old
//! `Digest` / `Want-Digest` headers and defines `Content-Digest`, `Repr-Digest`,
//! `Want-Content-Digest`, and `Want-Repr-Digest` as RFC 9651 Structured Fields.
//! This crate parses, serializes, computes, and verifies those fields. Optional
//! `http` and `tower` features add header helpers and middleware.
//!
//! The core crate depends only on the `sha2` crate. Framework support is feature-gated.
//!
//! # Core usage
//!
//! ```
//! use digestfields::{
//!     verify, Algorithm, DigestHeader, VerifyPolicy, WantDigest,
//! };
//!
//! let body = br#"{"hello": "world"}"#;
//! let header = DigestHeader::from_body(&[Algorithm::Sha256, Algorithm::Sha512], body).unwrap();
//! assert_eq!(
//!     header.get(Algorithm::Sha256).map(|d| d.len()),
//!     Some(32)
//! );
//!
//! let verified = verify(&header, body, &VerifyPolicy::default()).unwrap();
//! assert_eq!(verified.algorithm(), Algorithm::Sha512);
//!
//! let want = WantDigest::parse("sha-512=3, sha-256=10, unixsum=0").unwrap();
//! assert_eq!(want.preferred(Algorithm::ACTIVE), Some(Algorithm::Sha256));
//! ```
//!
//! # Streaming
//!
//! ```
//! use digestfields::{Algorithm, DigestHeader, Hasher};
//!
//! let mut hasher = Hasher::new(Algorithm::Sha512).unwrap();
//! hasher.update(br#"{"hello": "world"}"#);
//! let streamed = hasher.finalize_header();
//! let oneshot = DigestHeader::compute(Algorithm::Sha512, br#"{"hello": "world"}"#).unwrap();
//! assert_eq!(streamed, oneshot);
//! ```
//!
//! # HTTP helpers
//!
//! Enable the `http` feature to read and write fields on `http::HeaderMap`.
//!
//! ```
//! # #[cfg(feature = "http")]
//! # {
//! use digestfields::http::{content_digest, insert_content_digest, CONTENT_DIGEST};
//! use digestfields::{Algorithm, DigestHeader};
//! use http::HeaderMap;
//!
//! let mut headers = HeaderMap::new();
//! let digest = DigestHeader::compute(Algorithm::Sha256, b"hello").unwrap();
//! insert_content_digest(&mut headers, &digest);
//! assert!(headers.contains_key(CONTENT_DIGEST));
//! assert_eq!(content_digest(&headers).unwrap().unwrap(), digest);
//! # }
//! ```
//!
//! # Tower / Axum
//!
//! Enable the `tower` feature for [`DigestLayer`] and [`VerifyDigestLayer`].
//! See `examples/axum.rs`.
//!
//! [`DigestLayer`]: crate::DigestLayer
//! [`VerifyDigestLayer`]: crate::VerifyDigestLayer

#![deny(missing_docs)]
#![forbid(unsafe_code)]
#![cfg_attr(docsrs, feature(doc_cfg))]

mod algorithm;
mod base64;
mod digest;
mod error;
mod hasher;
mod sf;
mod verify;
mod want;

#[cfg(feature = "http")]
mod http_support;
#[cfg(feature = "tower")]
mod tower_body;
#[cfg(feature = "tower")]
mod tower_support;

pub use algorithm::{Algorithm, DigestKey};
pub use digest::DigestHeader;
pub use error::{HashError, ParseError, VerifyError};
pub use hasher::{Hasher, hash};
pub use verify::{VerifiedAlgorithm, VerifyPolicy, ct_eq, verify};
pub use want::WantDigest;

/// HTTP header helpers. Enabled with the `http` feature.
#[cfg(feature = "http")]
#[cfg_attr(docsrs, doc(cfg(feature = "http")))]
pub mod http {
    pub use crate::http_support::*;
}

#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub use tower_body::LayerBody;
#[cfg(feature = "tower")]
#[cfg_attr(docsrs, doc(cfg(feature = "tower")))]
pub use tower_support::{
    DigestBody, DigestConfig, DigestLayer, DigestService, VerifyDigestConfig, VerifyDigestLayer,
    VerifyDigestService,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appendix_d_sha256_and_sha512() {
        let body = br#"{"hello": "world"}"#;
        let sha256 = DigestHeader::compute(Algorithm::Sha256, body).unwrap();
        let sha512 = DigestHeader::compute(Algorithm::Sha512, body).unwrap();
        assert_eq!(
            sha256.to_string(),
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
        );
        assert_eq!(
            sha512.to_string(),
            "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:"
        );
    }
}
