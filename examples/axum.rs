//! Minimal Axum server that adds response digests and verifies request digests.
//!
//! The Tower layers wrap bodies in [`digestfields::LayerBody`]. This example
//! maps those bodies back to [`axum::body::Body`] so the router can run.
//!
//! ```text
//! cargo run --example axum --features tower
//! ```

use std::convert::Infallible;
use std::task::{Context, Poll};

use axum::Router;
use axum::body::{Body, Bytes};
use axum::routing::{get, post};
use axum::serve::IncomingStream;
use digestfields::{DigestLayer, LayerBody, VerifyDigestLayer};
use http::{Request, Response};
use tower::{Layer, Service};

#[derive(Clone)]
struct MapBody<S> {
    inner: S,
}

impl<S, ResBody> Service<Request<Body>> for MapBody<S>
where
    S: Service<Request<Body>, Response = Response<ResBody>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
    ResBody: http_body::Body<Data = Bytes> + Send + 'static,
    ResBody::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let mut inner = self.inner.clone();
        Box::pin(async move {
            let response = inner.call(request).await?;
            Ok(response.map(Body::new))
        })
    }
}

#[derive(Clone)]
struct AcceptLayerBody<S> {
    inner: S,
}

impl<S> Service<Request<LayerBody<Body>>> for AcceptLayerBody<S>
where
    S: Service<Request<Body>, Response = Response<Body>, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = Infallible;
    type Future = std::pin::Pin<
        Box<dyn std::future::Future<Output = Result<Self::Response, Self::Error>> + Send>,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<LayerBody<Body>>) -> Self::Future {
        let mut inner = self.inner.clone();
        Box::pin(async move { inner.call(request.map(Body::new)).await })
    }
}

#[derive(Clone)]
struct MakeSvc<S>(S);

impl<S> Service<IncomingStream<'_, tokio::net::TcpListener>> for MakeSvc<S>
where
    S: Clone,
{
    type Response = S;
    type Error = Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _stream: IncomingStream<'_, tokio::net::TcpListener>) -> Self::Future {
        std::future::ready(Ok(self.0.clone()))
    }
}

#[tokio::main]
async fn main() {
    let router = Router::new()
        .route("/", get(|| async { "{\"hello\": \"world\"}" }))
        .route("/echo", post(|body: Bytes| async move { body }));

    let verified = VerifyDigestLayer::new().layer(AcceptLayerBody { inner: router });
    let digested = DigestLayer::new().layer(verified);
    let app = MapBody { inner: digested };

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("bind");
    println!("listening on http://127.0.0.1:3000");
    axum::serve(listener, MakeSvc(app)).await.expect("serve");
}
