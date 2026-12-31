[English](README.md) | [Türkçe](README.tr.md)

# digestfields

RFC 9530 Digest Fields for Rust, with optional HTTP helpers and a Tower/Axum layer.

## Why this crate exists

[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) (Digest Fields, February 2024) obsoletes the old `Digest` / `Want-Digest` headers from RFC 3230. It defines `Content-Digest`, `Repr-Digest`, `Want-Content-Digest`, and `Want-Repr-Digest` as [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html) Structured Fields.

On crates.io the only general-purpose crate is `http-content-digest` 0.2.0 (from ShuttlePub/http-msgsign). It computes `Content-Digest` for `http` types only: no `Repr-Digest`, no `Want-*` preference negotiation, no verification of incoming bodies, and no Tower/Axum middleware. Other hits are plugins for a single framework.

Digest Fields are required in practice together with [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) HTTP Message Signatures (ActivityPub/Fediverse, open banking/FAPI, webhooks). This crate fills that gap with a small, correct, framework-agnostic core and an optional Tower layer.

This crate is **not** published to crates.io. Install it from GitHub.

## Features

- Parse and serialize `Content-Digest` / `Repr-Digest` Dictionaries of Byte Sequences
- Parse and serialize `Want-Content-Digest` / `Want-Repr-Digest` Dictionaries of Integers `0..=10`
- Active algorithms `sha-256` and `sha-512`; deprecated IANA keys are recognised on parse and rejected on verify unless explicitly allowed
- Unknown Algorithm Keys are preserved and ignored, not treated as errors
- Preference negotiation (`WantDigest::preferred`) with weight `0` meaning “not acceptable” and ties broken as `sha-512` > `sha-256`
- Constant-time verification with a configurable policy
- Incremental [`Hasher`](https://github.com/yilmazmurad/digestfields) for streaming bodies
- Optional `http` helpers and `tower` middleware (`DigestLayer`, `VerifyDigestLayer`)

## Installation

```bash
cargo add --git https://github.com/yilmazmurad/digestfields
```

With features:

```toml
[dependencies]
digestfields = { git = "https://github.com/yilmazmurad/digestfields", features = ["http", "tower"] }
```

## Usage

### Core

```rust
use digestfields::{verify, Algorithm, DigestHeader, VerifyPolicy, WantDigest};

let body = br#"{"hello": "world"}"#;
let header = DigestHeader::compute(Algorithm::Sha256, body).unwrap();
assert_eq!(
    header.to_string(),
    "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
);

verify(&header, body, &VerifyPolicy::default()).unwrap();

let want = WantDigest::parse("sha-512=3, sha-256=10, unixsum=0").unwrap();
assert_eq!(want.preferred(Algorithm::ACTIVE), Some(Algorithm::Sha256));
```

### HTTP helpers

Enable the `http` feature:

```rust
use digestfields::http::{content_digest, insert_content_digest};
use digestfields::{Algorithm, DigestHeader};
use http::HeaderMap;

let mut headers = HeaderMap::new();
let digest = DigestHeader::compute(Algorithm::Sha256, b"hello").unwrap();
insert_content_digest(&mut headers, &digest);
assert_eq!(content_digest(&headers).unwrap().unwrap(), digest);
```

### Tower / Axum

Enable the `tower` feature. `DigestLayer` buffers response bodies up to a configurable limit, then adds `Content-Digest` (and `Repr-Digest` when no `Content-Encoding` is applied). It honours the client's `Want-*` preference or a configured default algorithm, and leaves HEAD / 204 / 304 bodies unchanged.

`VerifyDigestLayer` buffers request bodies up to a limit, verifies `Content-Digest` when present (or requires it), and returns `400` with an `application/problem+json` body on mismatch or malformed input. When a required digest is missing it also sends `Want-Content-Digest`.

```rust
use axum::{routing::get, Router};
use digestfields::{DigestLayer, VerifyDigestLayer};

let app = Router::new()
    .route("/", get(|| async { "{\"hello\": \"world\"}" }))
    .layer(VerifyDigestLayer::new())
    .layer(DigestLayer::new());
```

A runnable example lives in [`examples/axum.rs`](examples/axum.rs):

```bash
cargo run --example axum --features tower
```

## Feature flags

| Feature | Default | What it enables |
| --- | --- | --- |
| *(none)* | yes | Core parse / compute / verify / hash API. Runtime dependency: `sha2` only. |
| `http` | no | `HeaderMap` / request / response helpers and header-name constants |
| `tower` | no | `DigestLayer` and `VerifyDigestLayer` (`http`, `tower`, `http-body` 1, `http-body-util`) |

Axum 0.8 is a dev-dependency used by the example and is not required by the library.

## MSRV

Rust **1.85** (edition 2024).

## Tests

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
cargo doc --no-deps --all-features
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

at your option.
