//! Verification policy and failure cases.

use digestfields::{Algorithm, DigestHeader, VerifyError, VerifyPolicy, verify};

#[test]
fn verifies_matching_sha256() {
    let body = br#"{"hello": "world"}"#;
    let header = DigestHeader::compute(Algorithm::Sha256, body).unwrap();
    let verified = verify(&header, body, &VerifyPolicy::default()).unwrap();
    assert_eq!(verified.algorithm(), Algorithm::Sha256);
}

#[test]
fn mismatch_is_rejected() {
    let header = DigestHeader::compute(Algorithm::Sha256, b"one").unwrap();
    assert_eq!(
        verify(&header, b"two", &VerifyPolicy::default()).unwrap_err(),
        VerifyError::Mismatch
    );
}

#[test]
fn deprecated_only_header_is_not_verifiable() {
    let header = DigestHeader::parse("md5=:Sd/dVLAcvNLSq16eXua5uQ==:").unwrap();
    assert_eq!(
        verify(&header, br#"{"hello": "world"}"#, &VerifyPolicy::default()).unwrap_err(),
        VerifyError::NoSupportedAlgorithm
    );
}

#[test]
fn supported_digest_succeeds_alongside_unknown_and_deprecated() {
    let body = br#"{"hello": "world"}"#;
    let sha256 = DigestHeader::compute(Algorithm::Sha256, body).unwrap();
    let value = format!(
        "{}, md5=:Sd/dVLAcvNLSq16eXua5uQ==:, future-alg=:Zg==:",
        sha256
    );
    let header = DigestHeader::parse(&value).unwrap();
    let verified = verify(&header, body, &VerifyPolicy::default()).unwrap();
    assert_eq!(verified.algorithm(), Algorithm::Sha256);
}

#[test]
fn unknown_only_header_has_no_supported_algorithm() {
    let header = DigestHeader::parse("future-alg=:Zg==:").unwrap();
    assert_eq!(
        verify(&header, b"f", &VerifyPolicy::default()).unwrap_err(),
        VerifyError::NoSupportedAlgorithm
    );
}

#[test]
fn all_present_requires_every_supported_digest_to_match() {
    let body = b"payload";
    let mut header =
        DigestHeader::from_body(&[Algorithm::Sha256, Algorithm::Sha512], body).unwrap();
    header.insert(Algorithm::Sha256, vec![0; 32]);
    assert_eq!(
        verify(&header, body, &VerifyPolicy::all_present()).unwrap_err(),
        VerifyError::Mismatch
    );
    let verified = verify(&header, body, &VerifyPolicy::any_supported()).unwrap();
    assert_eq!(verified.algorithm(), Algorithm::Sha512);
}

#[test]
fn empty_header_fails() {
    assert_eq!(
        verify(&DigestHeader::new(), b"", &VerifyPolicy::default()).unwrap_err(),
        VerifyError::Empty
    );
}
