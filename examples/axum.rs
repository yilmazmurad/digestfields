//! Minimal Axum server that adds response digests and verifies request digests.
//!
//! ```text
//! cargo run --example axum --features tower
//! ```

use axum::Router;
use axum::body::Bytes;
use axum::routing::{get, post};
use digestfields::{DigestLayer, VerifyDigestLayer};

#[tokio::main]
async fn main() {
    let app = Router::new()
        .route("/", get(|| async { "{\"hello\": \"world\"}" }))
        .route("/echo", post(|body: Bytes| async move { body }))
        .layer(VerifyDigestLayer::new())
        .layer(DigestLayer::new());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("bind");
    println!("listening on http://127.0.0.1:3000");
    axum::serve(listener, app).await.expect("serve");
}
