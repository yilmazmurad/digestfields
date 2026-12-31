//! RFC 9530 Appendix B and Appendix D test vectors.

use digestfields::{Algorithm, DigestHeader, Hasher};

const APPENDIX_D_BODY: &[u8] = br#"{"hello": "world"}"#;
const APPENDIX_B_BODY: &[u8] = b"{\"hello\": \"world\"}\n";

#[test]
fn appendix_d_sample_digest_values() {
    let cases = [
        (
            Algorithm::Sha512,
            "sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:",
        ),
        (
            Algorithm::Sha256,
            "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:",
        ),
    ];
    for (algorithm, expected) in cases {
        let header = DigestHeader::compute(algorithm, APPENDIX_D_BODY).unwrap();
        assert_eq!(header.to_string(), expected);
        let parsed = DigestHeader::parse(expected).unwrap();
        assert_eq!(parsed.get(algorithm), header.get(algorithm));
    }
}

#[test]
fn appendix_d_deprecated_algorithms_are_recognised() {
    let parsed = DigestHeader::parse(
        "md5=:Sd/dVLAcvNLSq16eXua5uQ==:, sha=:07CavjDP4u3/TungoUHJO/Wzr4c=:, unixsum=:GQU=:, unixcksum=:7zsHAA==:, adler=:OZkGFw==:, crc32c=:Q3lHIA==:",
    )
    .unwrap();
    assert!(parsed.get(Algorithm::Md5).is_some());
    assert!(parsed.get(Algorithm::Sha).is_some());
    assert!(parsed.get(Algorithm::UnixSum).is_some());
    assert!(parsed.get(Algorithm::UnixCkSum).is_some());
    assert!(parsed.get(Algorithm::Adler).is_some());
    assert!(parsed.get(Algorithm::Crc32c).is_some());
}

#[test]
fn appendix_b1_full_representation() {
    let header = DigestHeader::compute(Algorithm::Sha256, APPENDIX_B_BODY).unwrap();
    assert_eq!(
        header.to_string(),
        "sha-256=:RK/0qy18MlBSVnWgjwz6lZEWjP/lF5HF9bvEF8FabDg=:"
    );
}

#[test]
fn appendix_b2_empty_content() {
    let header = DigestHeader::compute(Algorithm::Sha256, b"").unwrap();
    assert_eq!(
        header.to_string(),
        "sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:"
    );
}

#[test]
fn appendix_b3_partial_content() {
    let header = DigestHeader::compute(Algorithm::Sha256, b"\"world\"}\n").unwrap();
    assert_eq!(
        header.to_string(),
        "sha-256=:jjcgBDWNAtbYUXI37CVG3gRuGOAjaaDRGpIUFsdyepQ=:"
    );
}

#[test]
fn appendix_examples_sha512_with_lf() {
    let header = DigestHeader::compute(Algorithm::Sha512, APPENDIX_B_BODY).unwrap();
    assert_eq!(
        header.to_string(),
        "sha-512=:YMAam51Jz/jOATT6/zvHrLVgOYTGFy1d6GJiOHTohq4yP+pgk4vf2aCsyRZOtw8MjkM7iw7yZ/WkppmM44T3qg==:"
    );
}

#[test]
fn streaming_hasher_matches_oneshot() {
    let mut hasher = Hasher::new(Algorithm::Sha256).unwrap();
    hasher.update(&APPENDIX_D_BODY[..5]);
    hasher.update(&APPENDIX_D_BODY[5..]);
    assert_eq!(
        hasher.finalize_header(),
        DigestHeader::compute(Algorithm::Sha256, APPENDIX_D_BODY).unwrap()
    );
}
