//! Structured-field parsing and Want-* negotiation.

use digestfields::{Algorithm, DigestHeader, ParseError, WantDigest};

#[test]
fn unknown_algorithms_are_preserved() {
    let header = DigestHeader::parse("sha-256=:Zg==:, future-alg=:Zm8=:").unwrap();
    assert_eq!(header.len(), 2);
    assert_eq!(header.get_key("future-alg"), Some(b"fo".as_slice()));
}

#[test]
fn missing_base64_padding_is_accepted() {
    let header = DigestHeader::parse("sha-256=:Zg:").unwrap();
    assert_eq!(header.get(Algorithm::Sha256), Some(b"f".as_slice()));
}

#[test]
fn malformed_structured_fields_fail() {
    let cases = [
        "sha-256=:Zg==:,",
        "SHA-256=:Zg==:",
        "sha-256=:Zg==: leftover",
        "sha-256=1",
        "sha-256=:!!!!:",
        "sha-256=:Zg==:;",
        " sha-256\t=:Zg==:",
        "sha-256 =:Zg==:",
    ];
    for case in cases {
        assert!(
            DigestHeader::parse(case).is_err(),
            "expected parse failure for {case:?}"
        );
    }
}

#[test]
fn want_weights_and_preference() {
    let want = WantDigest::parse("sha-256=1").unwrap();
    assert_eq!(want.preferred(Algorithm::ACTIVE), Some(Algorithm::Sha256));

    let want = WantDigest::parse("sha-512=3, sha-256=10, unixsum=0").unwrap();
    assert_eq!(want.preferred(Algorithm::ACTIVE), Some(Algorithm::Sha256));

    let want = WantDigest::parse("sha-512=10, sha-256=10").unwrap();
    assert_eq!(want.preferred(Algorithm::ACTIVE), Some(Algorithm::Sha512));

    let want = WantDigest::parse("sha-256=0, sha-512=0").unwrap();
    assert_eq!(want.preferred(Algorithm::ACTIVE), None);

    let want = WantDigest::parse("unixsum=10").unwrap();
    assert_eq!(want.preferred(Algorithm::ACTIVE), None);
}

#[test]
fn want_rejects_out_of_range_and_wrong_types() {
    assert_eq!(
        WantDigest::parse("sha-256=11").unwrap_err(),
        ParseError::WeightOutOfRange
    );
    assert!(WantDigest::parse("sha-256=-1").is_err());
    assert!(WantDigest::parse("sha-256=:Zg==:").is_err());
}

#[test]
fn want_ignores_parameters_and_unknown_keys() {
    let want = WantDigest::parse("sha-256=5;foo=bar, future=9").unwrap();
    assert_eq!(want.get(Algorithm::Sha256), Some(5));
    assert_eq!(
        want.preferred(&[Algorithm::Sha256]),
        Some(Algorithm::Sha256)
    );
}

#[test]
fn dictionary_ows_after_comma_allows_tab() {
    let header = DigestHeader::parse("sha-256=:Zg==:,\tsha-512=:Zm8=:").unwrap();
    assert_eq!(header.len(), 2);
}
