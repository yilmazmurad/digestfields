//! Tower layer integration tests.

#![cfg(feature = "tower")]

use std::convert::Infallible;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use digestfields::{
    Algorithm, DigestConfig, DigestHeader, DigestLayer, VerifyDigestConfig, VerifyDigestLayer,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use tower::{Layer, Service, ServiceExt};

type BoxFuture =
    Pin<Box<dyn std::future::Future<Output = Result<Response<Full<Bytes>>, Infallible>> + Send>>;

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

impl Service<Request<Full<Bytes>>> for AcceptBody {
    type Response = Response<Full<Bytes>>;
    type Error = Infallible;
    type Future = BoxFuture;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<Full<Bytes>>) -> Self::Future {
        Box::pin(async move {
            let bytes = request.into_body().collect().await.unwrap().to_bytes();
            Ok(Response::new(Full::new(bytes)))
        })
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
