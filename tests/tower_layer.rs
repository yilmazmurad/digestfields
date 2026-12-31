//! Tower layer integration tests.

#![cfg(feature = "tower")]

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use digestfields::{
    Algorithm, DigestConfig, DigestHeader, DigestLayer, LayerBody, VerifyDigestConfig,
    VerifyDigestLayer,
};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Full};
use tower::{Layer, Service, ServiceExt};

type BoxFuture<B> =
    Pin<Box<dyn std::future::Future<Output = Result<Response<B>, Infallible>> + Send>>;

#[derive(Clone)]
struct FixedBody(&'static [u8]);

impl Service<Request<Full<Bytes>>> for FixedBody {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: Request<Full<Bytes>>) -> Self::Future {
        std::future::ready(Ok(Response::new(Full::new(Bytes::from_static(self.0)))))
    }
}

#[derive(Clone)]
struct StatusBody(StatusCode);

impl Service<Request<Full<Bytes>>> for StatusBody {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: Request<Full<Bytes>>) -> Self::Future {
        let mut response = Response::new(Full::new(Bytes::new()));
        *response.status_mut() = self.0;
        std::future::ready(Ok(response))
    }
}

#[derive(Clone)]
struct AcceptBody;

impl Service<Request<LayerBody<Full<Bytes>>>> for AcceptBody {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = BoxFuture<Full<Bytes>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<LayerBody<Full<Bytes>>>) -> Self::Future {
        Box::pin(async move {
            let collected = request.into_body().collect().await.unwrap();
            let trailers = collected.trailers().cloned();
            let bytes = collected.to_bytes();
            let mut response = Response::new(Full::new(bytes));
            if let Some(map) = trailers {
                *response.headers_mut() = map;
            }
            Ok(response)
        })
    }
}

#[derive(Clone)]
struct EncodedBody;

impl Service<Request<Full<Bytes>>> for EncodedBody {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: Request<Full<Bytes>>) -> Self::Future {
        let mut response = Response::new(Full::new(Bytes::from_static(b"encoded-bytes")));
        response
            .headers_mut()
            .insert("content-encoding", "gzip".parse().unwrap());
        std::future::ready(Ok(response))
    }
}

#[derive(Clone)]
struct PartialBody;

impl Service<Request<Full<Bytes>>> for PartialBody {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: Request<Full<Bytes>>) -> Self::Future {
        let mut response = Response::new(Full::new(Bytes::from_static(b"world")));
        *response.status_mut() = StatusCode::PARTIAL_CONTENT;
        response
            .headers_mut()
            .insert("content-range", "bytes 10-14/19".parse().unwrap());
        std::future::ready(Ok(response))
    }
}

struct TrailerBody {
    data: Option<Bytes>,
    trailers: Option<HeaderMap>,
}

impl Body for TrailerBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(data) = self.data.take() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if let Some(trailers) = self.trailers.take() {
            return Poll::Ready(Some(Ok(Frame::trailers(trailers))));
        }
        Poll::Ready(None)
    }
}

#[derive(Clone)]
struct TrailerService;

impl Service<Request<Full<Bytes>>> for TrailerService {
    type Response = Response<TrailerBody>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: Request<Full<Bytes>>) -> Self::Future {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-checksum", "ok".parse().unwrap());
        std::future::ready(Ok(Response::new(TrailerBody {
            data: Some(Bytes::from_static(b"hello")),
            trailers: Some(trailers),
        })))
    }
}

struct ErrorBody;

impl Body for ErrorBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(Some(Err(std::io::Error::other("boom"))))
    }
}

#[derive(Clone)]
struct ErrorService;

impl Service<Request<Full<Bytes>>> for ErrorService {
    type Response = Response<ErrorBody>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: Request<Full<Bytes>>) -> Self::Future {
        std::future::ready(Ok(Response::new(ErrorBody)))
    }
}

struct HangAfter {
    first: Option<Bytes>,
}

impl Body for HangAfter {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(data) = self.first.take() {
            Poll::Ready(Some(Ok(Frame::data(data))))
        } else {
            Poll::Pending
        }
    }
}

#[derive(Clone)]
struct HangService;

impl Service<Request<Full<Bytes>>> for HangService {
    type Response = Response<HangAfter>;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: Request<Full<Bytes>>) -> Self::Future {
        std::future::ready(Ok(Response::new(HangAfter {
            first: Some(Bytes::from_static(b"0123456789")),
        })))
    }
}

struct HangRequest {
    first: Option<Bytes>,
}

impl Body for HangRequest {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(data) = self.first.take() {
            Poll::Ready(Some(Ok(Frame::data(data))))
        } else {
            Poll::Pending
        }
    }
}

#[tokio::test]
async fn response_layer_adds_content_digest() {
    let mut service = DigestLayer::new().layer(FixedBody(br#"{"hello": "world"}"#));
    let response = service
        .ready()
        .await
        .unwrap()
        .call(Request::new(Full::new(Bytes::new())))
        .await
        .unwrap();
    let header = response
        .headers()
        .get("content-digest")
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(
        header,
        "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
    );
    assert!(response.headers().contains_key("repr-digest"));
}

#[tokio::test]
async fn response_layer_honours_want_content_digest() {
    let mut service = DigestLayer::new().layer(FixedBody(b"hello"));
    let mut request = Request::new(Full::new(Bytes::new()));
    request.headers_mut().insert(
        "want-content-digest",
        "sha-512=10, sha-256=1".parse().unwrap(),
    );
    let response = service.ready().await.unwrap().call(request).await.unwrap();
    let header = response
        .headers()
        .get("content-digest")
        .unwrap()
        .to_str()
        .unwrap();
    assert!(header.starts_with("sha-512="));
}

#[tokio::test]
async fn response_layer_skips_head_and_no_content() {
    let mut service = DigestLayer::new().layer(StatusBody(StatusCode::NO_CONTENT));
    let mut head = Request::new(Full::new(Bytes::new()));
    *head.method_mut() = http::Method::HEAD;
    let response = service.ready().await.unwrap().call(head).await.unwrap();
    assert!(!response.headers().contains_key("content-digest"));

    let response = service
        .ready()
        .await
        .unwrap()
        .call(Request::new(Full::new(Bytes::new())))
        .await
        .unwrap();
    assert!(!response.headers().contains_key("content-digest"));
}

#[tokio::test]
async fn response_layer_skips_when_over_limit() {
    let config = DigestConfig {
        max_body_size: 4,
        ..DigestConfig::default()
    };
    let mut service = DigestLayer::with_config(config).layer(FixedBody(b"0123456789"));
    let response = service
        .ready()
        .await
        .unwrap()
        .call(Request::new(Full::new(Bytes::new())))
        .await
        .unwrap();
    assert!(!response.headers().contains_key("content-digest"));
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"0123456789");
}

#[tokio::test]
async fn response_layer_does_not_hang_on_endless_stream() {
    let config = DigestConfig {
        max_body_size: 4,
        ..DigestConfig::default()
    };
    let mut service = DigestLayer::with_config(config).layer(HangService);
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        service
            .ready()
            .await
            .unwrap()
            .call(Request::new(Full::new(Bytes::new()))),
    )
    .await
    .expect("DigestLayer must not drain an endless body")
    .unwrap();
    assert!(!response.headers().contains_key("content-digest"));
}

#[tokio::test]
async fn response_layer_returns_500_on_body_error() {
    let mut service = DigestLayer::new().layer(ErrorService);
    let response = service
        .ready()
        .await
        .unwrap()
        .call(Request::new(Full::new(Bytes::new())))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/problem+json"
    );
}

#[tokio::test]
async fn response_layer_preserves_trailers() {
    let mut service = DigestLayer::new().layer(TrailerService);
    let response = service
        .ready()
        .await
        .unwrap()
        .call(Request::new(Full::new(Bytes::new())))
        .await
        .unwrap();
    assert!(response.headers().contains_key("content-digest"));
    let collected = response.into_body().collect().await.unwrap();
    assert_eq!(
        collected.trailers().unwrap().get("x-checksum").unwrap(),
        "ok"
    );
    assert_eq!(&collected.to_bytes()[..], b"hello");
}

#[tokio::test]
async fn response_layer_adds_repr_digest_when_encoded() {
    let mut service = DigestLayer::new().layer(EncodedBody);
    let response = service
        .ready()
        .await
        .unwrap()
        .call(Request::new(Full::new(Bytes::new())))
        .await
        .unwrap();
    assert!(response.headers().contains_key("content-digest"));
    assert!(response.headers().contains_key("repr-digest"));
}

#[tokio::test]
async fn response_layer_skips_repr_digest_on_partial_content() {
    let mut service = DigestLayer::new().layer(PartialBody);
    let response = service
        .ready()
        .await
        .unwrap()
        .call(Request::new(Full::new(Bytes::new())))
        .await
        .unwrap();
    assert!(response.headers().contains_key("content-digest"));
    assert!(!response.headers().contains_key("repr-digest"));
}

#[tokio::test]
async fn response_layer_can_disable_repr_digest() {
    let config = DigestConfig {
        add_repr_digest: false,
        ..DigestConfig::default()
    };
    let mut service = DigestLayer::with_config(config).layer(FixedBody(b"hello"));
    let response = service
        .ready()
        .await
        .unwrap()
        .call(Request::new(Full::new(Bytes::new())))
        .await
        .unwrap();
    assert!(response.headers().contains_key("content-digest"));
    assert!(!response.headers().contains_key("repr-digest"));
}

#[tokio::test]
async fn request_layer_accepts_valid_digest() {
    let body = Bytes::from_static(br#"{"hello": "world"}"#);
    let digest = DigestHeader::compute(Algorithm::Sha256, &body).unwrap();
    let mut request = Request::new(Full::new(body));
    request
        .headers_mut()
        .insert("content-digest", digest.to_string().parse().unwrap());

    let mut service = VerifyDigestLayer::new().layer(AcceptBody);
    let response = service.ready().await.unwrap().call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn request_layer_rejects_mismatch_and_malformed() {
    let mut service = VerifyDigestLayer::new().layer(AcceptBody);

    let mut mismatch = Request::new(Full::new(Bytes::from_static(b"abc")));
    mismatch.headers_mut().insert(
        "content-digest",
        "sha-256=:X48E9qOokqqrvdts8nOJRJN3OWDUoyWxBf7kbu9DBPE=:"
            .parse()
            .unwrap(),
    );
    let response = service.ready().await.unwrap().call(mismatch).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        response.headers().get("content-type").unwrap(),
        "application/problem+json"
    );

    let mut malformed = Request::new(Full::new(Bytes::from_static(b"abc")));
    malformed
        .headers_mut()
        .insert("content-digest", "not a dictionary".parse().unwrap());
    let response = service
        .ready()
        .await
        .unwrap()
        .call(malformed)
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn request_layer_requires_digest_and_advertises_want() {
    let mut service = VerifyDigestLayer::require().layer(AcceptBody);
    let request = Request::new(Full::new(Bytes::from_static(b"abc")));
    let response = service.ready().await.unwrap().call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(response.headers().contains_key("want-content-digest"));
}

#[tokio::test]
async fn request_layer_enforces_size_limit() {
    let config = VerifyDigestConfig {
        max_body_size: 2,
        require_digest: true,
        ..VerifyDigestConfig::default()
    };
    let mut service = VerifyDigestLayer::with_config(config).layer(AcceptBody);
    let mut request = Request::new(Full::new(Bytes::from_static(b"abcd")));
    request.headers_mut().insert(
        "content-digest",
        DigestHeader::compute(Algorithm::Sha256, b"abcd")
            .unwrap()
            .to_string()
            .parse()
            .unwrap(),
    );
    let response = service.ready().await.unwrap().call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn request_layer_returns_413_without_draining_hanging_body() {
    let config = VerifyDigestConfig {
        max_body_size: 2,
        require_digest: true,
        ..VerifyDigestConfig::default()
    };
    #[derive(Clone)]
    struct AcceptHang;

    impl Service<Request<LayerBody<HangRequest>>> for AcceptHang {
        type Response = Response<Full<Bytes>>;
        type Error = Infallible;
        type Future = BoxFuture<Full<Bytes>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, _request: Request<LayerBody<HangRequest>>) -> Self::Future {
            Box::pin(async move { Ok(Response::new(Full::new(Bytes::new()))) })
        }
    }

    let mut service = VerifyDigestLayer::with_config(config).layer(AcceptHang);
    let mut request = Request::new(HangRequest {
        first: Some(Bytes::from_static(b"abcd")),
    });
    request.headers_mut().insert(
        "content-digest",
        DigestHeader::compute(Algorithm::Sha256, b"abcd")
            .unwrap()
            .to_string()
            .parse()
            .unwrap(),
    );
    let response = tokio::time::timeout(
        Duration::from_secs(1),
        service.ready().await.unwrap().call(request),
    )
    .await
    .expect("VerifyDigestLayer must not drain an oversized hanging body")
    .unwrap();
    assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn request_layer_preserves_trailers() {
    #[derive(Clone)]
    struct TrailerAccept;

    impl Service<Request<LayerBody<TrailerBody>>> for TrailerAccept {
        type Response = Response<Full<Bytes>>;
        type Error = Infallible;
        type Future = BoxFuture<Full<Bytes>>;

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            Poll::Ready(Ok(()))
        }

        fn call(&mut self, request: Request<LayerBody<TrailerBody>>) -> Self::Future {
            Box::pin(async move {
                let collected = request.into_body().collect().await.unwrap();
                let trailers = collected.trailers().cloned().unwrap_or_default();
                let mut response = Response::new(Full::new(collected.to_bytes()));
                if let Some(value) = trailers.get("x-checksum") {
                    response.headers_mut().insert("x-checksum", value.clone());
                }
                Ok(response)
            })
        }
    }

    let body_bytes = Bytes::from_static(b"hello");
    let digest = DigestHeader::compute(Algorithm::Sha256, &body_bytes).unwrap();
    let mut trailers = HeaderMap::new();
    trailers.insert("x-checksum", "ok".parse().unwrap());
    let mut request = Request::new(TrailerBody {
        data: Some(body_bytes),
        trailers: Some(trailers),
    });
    request
        .headers_mut()
        .insert("content-digest", digest.to_string().parse().unwrap());

    let mut service = VerifyDigestLayer::new().layer(TrailerAccept);
    let response = service.ready().await.unwrap().call(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("x-checksum").unwrap(), "ok");
}
