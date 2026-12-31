[English](README.md) | [Türkçe](README.tr.md)

# digestfields

Rust için RFC 9530 Digest Fields; isteğe bağlı HTTP yardımcıları ve Tower/Axum katmanı.

## Bu crate neden var

[RFC 9530](https://www.rfc-editor.org/rfc/rfc9530.html) (Digest Fields, Şubat 2024), RFC 3230'daki eski `Digest` / `Want-Digest` başlıklarını geçersiz kılar. `Content-Digest`, `Repr-Digest`, `Want-Content-Digest` ve `Want-Repr-Digest` alanlarını [RFC 9651](https://www.rfc-editor.org/rfc/rfc9651.html) Structured Fields olarak tanımlar.

crates.io üzerindeki tek genel amaçlı crate `http-content-digest` 0.2.0'dır (ShuttlePub/http-msgsign). Yalnızca `http` türleri için `Content-Digest` hesaplar: `Repr-Digest` yok, `Want-*` tercih müzakeresi yok, gelen gövde doğrulaması yok, Tower/Axum ara katmanı yok. Diğer sonuçlar tek bir framework'e bağlı eklentilerdir.

Digest Fields pratikte [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html) HTTP Message Signatures ile birlikte gerekir (ActivityPub/Fediverse, açık bankacılık/FAPI, webhook'lar). Bu crate, küçük ve doğru bir çekirdek ile isteğe bağlı bir Tower katmanı sunarak bu boşluğu doldurur.

Bu crate crates.io'da **yayımlanmaz**. GitHub üzerinden kurun.

## Özellikler

- `Content-Digest` / `Repr-Digest` için Byte Sequence sözlüklerini ayrıştırma ve yazma
- `Want-Content-Digest` / `Want-Repr-Digest` için `0..=10` tamsayı sözlüklerini ayrıştırma ve yazma
- Etkin algoritmalar `sha-256` ve `sha-512`; kullanımdan kalkmış IANA anahtarları ayrıştırmada tanınır, doğrulamada açıkça izin verilmedikçe reddedilir
- Bilinmeyen algoritma anahtarları korunur ve yok sayılır; hata üretilmez
- Tercih müzakeresi (`WantDigest::preferred`): ağırlık `0` “kabul edilmez” demektir; eşitlikte `sha-512` > `sha-256`
- Yapılandırılabilir politika ile sabit zamanlı doğrulama
- Akan gövdeler için artımlı `Hasher`
- İsteğe bağlı `http` yardımcıları ve `tower` ara katmanı (`DigestLayer`, `VerifyDigestLayer`)

## Kurulum

```bash
cargo add --git https://github.com/yilmazmurad/digestfields
```

Özelliklerle:

```toml
[dependencies]
digestfields = { git = "https://github.com/yilmazmurad/digestfields", features = ["http", "tower"] }
```

## Kullanım

### Çekirdek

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

### HTTP yardımcıları

`http` özelliğini açın:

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

`tower` özelliğini açın. `DigestLayer` yanıt gövdesini yapılandırılabilir bir üst sınıra kadar tamponlar, ardından `Content-Digest` ekler (`Content-Encoding` yoksa `Repr-Digest` de eklenir). İstemcinin `Want-*` tercihini veya yapılandırılmış varsayılan algoritmayı kullanır; HEAD / 204 / 304 gövdelerine dokunmaz.

`VerifyDigestLayer` istek gövdesini bir üst sınıra kadar tamponlar, `Content-Digest` varsa doğrular (veya zorunlu kılar); uyuşmazlık veya bozuk alanda `application/problem+json` gövdeli `400` döner. Zorunlu özet eksikse yanıta `Want-Content-Digest` ekler.

```rust
use axum::{routing::get, Router};
use digestfields::{DigestLayer, VerifyDigestLayer};

let app = Router::new()
    .route("/", get(|| async { "{\"hello\": \"world\"}" }))
    .layer(VerifyDigestLayer::new())
    .layer(DigestLayer::new());
```

Çalıştırılabilir örnek: [`examples/axum.rs`](examples/axum.rs)

```bash
cargo run --example axum --features tower
```

## Özellik bayrakları

| Özellik | Varsayılan | Ne açar |
| --- | --- | --- |
| *(yok)* | evet | Çekirdek ayrıştırma / hesaplama / doğrulama / özet API. Çalışma zamanı bağımlılığı yalnızca `sha2`. |
| `http` | hayır | `HeaderMap` / istek / yanıt yardımcıları ve başlık adı sabitleri |
| `tower` | hayır | `DigestLayer` ve `VerifyDigestLayer` (`http`, `tower`, `http-body` 1, `http-body-util`) |

Axum 0.8 örnek ve geliştirme bağımlılığıdır; kütüphane için gerekli değildir.

## MSRV

Rust **1.85** (edition 2024).

## Testler

```bash
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features
cargo test --no-default-features
cargo doc --no-deps --all-features
```

## Lisans

Aşağıdakilerden biriyle lisanslıdır:

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE))
- MIT license ([LICENSE-MIT](LICENSE-MIT))

tercihinize göre.
