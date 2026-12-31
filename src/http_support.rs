//! Helpers for reading and writing Digest Fields on [`http`] types.

use http::header::{HeaderMap, HeaderName, HeaderValue};
use http::{Request, Response};

use crate::digest::DigestHeader;
use crate::error::ParseError;
use crate::want::WantDigest;

/// `Content-Digest` header name.
pub const CONTENT_DIGEST: HeaderName = HeaderName::from_static("content-digest");
/// `Repr-Digest` header name.
pub const REPR_DIGEST: HeaderName = HeaderName::from_static("repr-digest");
/// `Want-Content-Digest` header name.
pub const WANT_CONTENT_DIGEST: HeaderName = HeaderName::from_static("want-content-digest");
/// `Want-Repr-Digest` header name.
pub const WANT_REPR_DIGEST: HeaderName = HeaderName::from_static("want-repr-digest");

fn combined_field(headers: &HeaderMap, name: &HeaderName) -> Result<Option<String>, ParseError> {
    let mut values = headers.get_all(name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    let mut combined = first.to_str().map_err(|_| ParseError::NonAscii)?.to_owned();
    for value in values {
        combined.push_str(", ");
        combined.push_str(value.to_str().map_err(|_| ParseError::NonAscii)?);
    }
    Ok(Some(combined))
}

fn insert_field(headers: &mut HeaderMap, name: HeaderName, value: &str) {
    if value.is_empty() {
        headers.remove(name);
        return;
    }
    if let Ok(header) = HeaderValue::from_str(value) {
        headers.insert(name, header);
    }
}

/// Reads and parses `Content-Digest` from `headers`.
pub fn content_digest(headers: &HeaderMap) -> Result<Option<DigestHeader>, ParseError> {
    match combined_field(headers, &CONTENT_DIGEST)? {
        Some(value) => DigestHeader::parse(&value).map(Some),
        None => Ok(None),
    }
}

/// Reads and parses `Repr-Digest` from `headers`.
pub fn repr_digest(headers: &HeaderMap) -> Result<Option<DigestHeader>, ParseError> {
    match combined_field(headers, &REPR_DIGEST)? {
        Some(value) => DigestHeader::parse(&value).map(Some),
        None => Ok(None),
    }
}

/// Reads and parses `Want-Content-Digest` from `headers`.
pub fn want_content_digest(headers: &HeaderMap) -> Result<Option<WantDigest>, ParseError> {
    match combined_field(headers, &WANT_CONTENT_DIGEST)? {
        Some(value) => WantDigest::parse(&value).map(Some),
        None => Ok(None),
    }
}

/// Reads and parses `Want-Repr-Digest` from `headers`.
pub fn want_repr_digest(headers: &HeaderMap) -> Result<Option<WantDigest>, ParseError> {
    match combined_field(headers, &WANT_REPR_DIGEST)? {
        Some(value) => WantDigest::parse(&value).map(Some),
        None => Ok(None),
    }
}

/// Inserts `Content-Digest`.
pub fn insert_content_digest(headers: &mut HeaderMap, digest: &DigestHeader) {
    insert_field(headers, CONTENT_DIGEST, &digest.to_string());
}

/// Inserts `Repr-Digest`.
pub fn insert_repr_digest(headers: &mut HeaderMap, digest: &DigestHeader) {
    insert_field(headers, REPR_DIGEST, &digest.to_string());
}

/// Inserts `Want-Content-Digest`.
pub fn insert_want_content_digest(headers: &mut HeaderMap, want: &WantDigest) {
    insert_field(headers, WANT_CONTENT_DIGEST, &want.to_string());
}

/// Inserts `Want-Repr-Digest`.
pub fn insert_want_repr_digest(headers: &mut HeaderMap, want: &WantDigest) {
    insert_field(headers, WANT_REPR_DIGEST, &want.to_string());
}

/// Reads `Content-Digest` from a request.
pub fn request_content_digest<B>(request: &Request<B>) -> Result<Option<DigestHeader>, ParseError> {
    content_digest(request.headers())
}

/// Reads `Want-Content-Digest` from a request.
pub fn request_want_content_digest<B>(
    request: &Request<B>,
) -> Result<Option<WantDigest>, ParseError> {
    want_content_digest(request.headers())
}

/// Reads `Content-Digest` from a response.
pub fn response_content_digest<B>(
    response: &Response<B>,
) -> Result<Option<DigestHeader>, ParseError> {
    content_digest(response.headers())
}

/// Reads `Repr-Digest` from a response.
pub fn response_repr_digest<B>(response: &Response<B>) -> Result<Option<DigestHeader>, ParseError> {
    repr_digest(response.headers())
}
