//! Tower layers that add or verify RFC 9530 Digest Fields.
//!
//! [`DigestLayer`] and [`VerifyDigestLayer`] wrap bodies in [`LayerBody`] so
//! trailer fields can be preserved and oversized responses can be streamed
//! without buffering the remainder. Axum handlers expect `axum::body::Body`;
//! map [`LayerBody`] with `axum::body::Body::new` as shown in `examples/axum.rs`.
//!
//! If [`DigestLayer`] cannot read a response body, it returns `500 Internal
//! Server Error` with an `application/problem+json` payload and does not keep
//! the original status with an empty body.

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body::Body;
use tower::{Layer, Service};

use crate::algorithm::Algorithm;
use crate::digest::DigestHeader;
use crate::http_support::{
    content_digest, insert_content_digest, insert_repr_digest, insert_want_content_digest,
    want_content_digest, want_repr_digest,
};
use crate::tower_body::{LayerBody, LimitedRead, read_limited};
use crate::verify::{VerifyPolicy, verify};
use crate::want::WantDigest;

pub use crate::tower_body::LayerBody as DigestBody;

const DEFAULT_MAX_BODY: usize = 2 * 1024 * 1024;

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Configuration for [`DigestLayer`].
#[derive(Debug, Clone)]
pub struct DigestConfig {
    /// Maximum response body size to buffer, in bytes.
    pub max_body_size: usize,
    /// Default algorithm when the client sends no usable preference.
    pub default_algorithm: Algorithm,
    /// Emit `Repr-Digest` for complete enclosed representations.
    ///
    /// The digest is computed over the representation data that is sent,
    /// including when `Content-Encoding` is present (RFC 9530 Appendix B.4).
    /// Range / `206 Partial Content` responses are skipped because the layer
    /// does not have the full selected representation.
    ///
    /// RFC 9530 Section 3.1: for state-changing requests, `Repr-Digest`
    /// describes the enclosed representation. A `Content-Location` response
    /// can refer to a different resource than the target URI; this layer still
    /// hashes the enclosed body. Disable this flag when the application must
    /// compute `Repr-Digest` itself.
    pub add_repr_digest: bool,
    /// Algorithms this endpoint is willing to produce.
    pub supported: Vec<Algorithm>,
}

impl Default for DigestConfig {
    fn default() -> Self {
        Self {
            max_body_size: DEFAULT_MAX_BODY,
            default_algorithm: Algorithm::Sha256,
            add_repr_digest: true,
            supported: Algorithm::ACTIVE.to_vec(),
        }
    }
}

/// Tower [`Layer`](tower::Layer) that adds `Content-Digest` (and optionally `Repr-Digest`) to responses.
///
/// Response bodies are wrapped in [`LayerBody`]. When the body has no
/// `Content-Length` and exceeds [`DigestConfig::max_body_size`], buffering
/// stops at the limit and the already-read frames plus the remaining body are
/// streamed through without a digest. Endless streams such as SSE therefore
/// do not hang.
#[derive(Debug, Clone, Default)]
pub struct DigestLayer {
    config: DigestConfig,
}

impl DigestLayer {
    /// Creates a layer with default configuration.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a layer with explicit configuration.
    #[must_use]
    pub fn with_config(config: DigestConfig) -> Self {
        Self { config }
    }
}

impl<S> Layer<S> for DigestLayer {
    type Service = DigestService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        DigestService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// Service produced by [`DigestLayer`].
#[derive(Debug, Clone)]
pub struct DigestService<S> {
    inner: S,
    config: DigestConfig,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for DigestService<S>
where
    S: Service<Request<ReqBody>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ReqBody: Send + 'static,
    ResBody: Body<Data = Bytes> + Unpin + Send + 'static,
    ResBody::Error: Send + 'static,
{
    type Response = Response<LayerBody<ResBody>>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let config = self.config.clone();
        let method = request.method().clone();
        let want_content = want_content_digest(request.headers()).ok().flatten();
        let want_repr = want_repr_digest(request.headers()).ok().flatten();

        Box::pin(async move {
            let response = inner.call(request).await?;
            Ok(apply_response_digest(response, &method, want_content, want_repr, &config).await)
        })
    }
}

async fn apply_response_digest<ResBody>(
    response: Response<ResBody>,
    method: &Method,
    want_content: Option<WantDigest>,
    want_repr: Option<WantDigest>,
    config: &DigestConfig,
) -> Response<LayerBody<ResBody>>
where
    ResBody: Body<Data = Bytes> + Unpin,
{
    let status = response.status();
    if method == Method::HEAD
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return response.map(LayerBody::original);
    }

    if let Some(length) = content_length(response.headers()) {
        if length > config.max_body_size {
            return response.map(LayerBody::original);
        }
    }

    let (mut parts, body) = response.into_parts();
    match read_limited(body, config.max_body_size).await {
        Ok(LimitedRead::Complete { data, trailers }) => {
            let content_alg = select_algorithm(want_content.as_ref(), config);
            if let Ok(digest) = DigestHeader::compute(content_alg, &data) {
                insert_content_digest(&mut parts.headers, &digest);
            }

            let partial = status == StatusCode::PARTIAL_CONTENT
                || parts.headers.contains_key(http::header::CONTENT_RANGE);
            if config.add_repr_digest && !partial {
                let repr_alg = select_algorithm(want_repr.as_ref(), config);
                if let Ok(digest) = DigestHeader::compute(repr_alg, &data) {
                    insert_repr_digest(&mut parts.headers, &digest);
                }
            }

            Response::from_parts(parts, LayerBody::Buffered { data, trailers })
        }
        Ok(LimitedRead::Overflow { prefix, rest }) => {
            Response::from_parts(parts, LayerBody::Replay { prefix, rest })
        }
        Err(_) => problem_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "failed to read response body",
            None,
        ),
    }
}

fn select_algorithm(want: Option<&WantDigest>, config: &DigestConfig) -> Algorithm {
    want.and_then(|want| want.preferred(&config.supported))
        .unwrap_or(config.default_algorithm)
}

fn content_length(headers: &http::HeaderMap) -> Option<usize> {
    headers
        .get(CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok())
}

/// Configuration for [`VerifyDigestLayer`].
#[derive(Debug, Clone)]
pub struct VerifyDigestConfig {
    /// Maximum request body size to buffer, in bytes.
    pub max_body_size: usize,
    /// Require a `Content-Digest` header on every request that is verified.
    pub require_digest: bool,
    /// Verification policy.
    pub policy: VerifyPolicy,
    /// Preference advertised when a required digest is missing.
    pub want_on_missing: WantDigest,
}

impl Default for VerifyDigestConfig {
    fn default() -> Self {
        let mut want = WantDigest::new();
        want.insert(Algorithm::Sha256, 10);
        want.insert(Algorithm::Sha512, 8);
        Self {
            max_body_size: DEFAULT_MAX_BODY,
            require_digest: false,
            policy: VerifyPolicy::default(),
            want_on_missing: want,
        }
    }
}

/// Tower [`Layer`](tower::Layer) that verifies request `Content-Digest` values.
///
/// When the request body has no `Content-Length` and exceeds the size limit,
/// the layer returns `413 Payload Too Large` as soon as the limit is crossed
/// and does not drain the rest of the body. Successful verification forwards
/// the buffered content and any trailer fields as [`LayerBody`].
#[derive(Debug, Clone, Default)]
pub struct VerifyDigestLayer {
    config: VerifyDigestConfig,
}

impl VerifyDigestLayer {
    /// Creates a layer that verifies `Content-Digest` when the header is present.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a layer that rejects requests without `Content-Digest`.
    #[must_use]
    pub fn require() -> Self {
        Self {
            config: VerifyDigestConfig {
                require_digest: true,
                ..VerifyDigestConfig::default()
            },
        }
    }

    /// Creates a layer with explicit configuration.
    #[must_use]
    pub fn with_config(config: VerifyDigestConfig) -> Self {
        Self { config }
    }
}

impl<S> Layer<S> for VerifyDigestLayer {
    type Service = VerifyDigestService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        VerifyDigestService {
            inner,
            config: self.config.clone(),
        }
    }
}

/// Service produced by [`VerifyDigestLayer`].
#[derive(Debug, Clone)]
pub struct VerifyDigestService<S> {
    inner: S,
    config: VerifyDigestConfig,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for VerifyDigestService<S>
where
    S: Service<Request<LayerBody<ReqBody>>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send + 'static,
    S::Error: Send + 'static,
    ReqBody: Body<Data = Bytes> + Unpin + Send + 'static,
    ReqBody::Error: Send + 'static,
    ResBody: Body<Data = Bytes> + Send + 'static,
{
    type Response = Response<LayerBody<ResBody>>;
    type Error = S::Error;
    type Future = BoxFuture<'static, Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        let clone = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, clone);
        let config = self.config.clone();

        Box::pin(async move {
            match prepare_request(request, &config).await {
                Ok(request) => {
                    let response = inner.call(request).await?;
                    Ok(response.map(LayerBody::original))
                }
                Err(response) => Ok(*response),
            }
        })
    }
}

async fn prepare_request<ReqBody, ResBody>(
    request: Request<ReqBody>,
    config: &VerifyDigestConfig,
) -> Result<Request<LayerBody<ReqBody>>, Box<Response<LayerBody<ResBody>>>>
where
    ReqBody: Body<Data = Bytes> + Unpin,
{
    let parsed = content_digest(request.headers());
    let missing = matches!(parsed, Ok(None));
    if missing && !config.require_digest {
        return Ok(request.map(LayerBody::original));
    }

    if let Some(length) = content_length(request.headers()) {
        if length > config.max_body_size {
            return Err(Box::new(problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds the digest verification size limit",
                None,
            )));
        }
    }

    let (parts, body) = request.into_parts();
    let (data, trailers) = match read_limited(body, config.max_body_size).await {
        Ok(LimitedRead::Complete { data, trailers }) => (data, trailers),
        Ok(LimitedRead::Overflow { .. }) => {
            return Err(Box::new(problem_response(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body exceeds the digest verification size limit",
                None,
            )));
        }
        Err(_) => {
            return Err(Box::new(problem_response(
                StatusCode::BAD_REQUEST,
                "failed to read request body",
                None,
            )));
        }
    };

    match parsed {
        Err(_) => Err(Box::new(problem_response(
            StatusCode::BAD_REQUEST,
            "malformed Content-Digest field",
            None,
        ))),
        Ok(None) => Err(Box::new(problem_response(
            StatusCode::BAD_REQUEST,
            "Content-Digest is required",
            Some(&config.want_on_missing),
        ))),
        Ok(Some(header)) => match verify(&header, &data, &config.policy) {
            Ok(_) => {
                let mut request = Request::from_parts(
                    parts,
                    LayerBody::Buffered {
                        data: data.clone(),
                        trailers,
                    },
                );
                request.headers_mut().remove(CONTENT_LENGTH);
                if let Ok(value) = HeaderValue::from_str(&data.len().to_string()) {
                    request.headers_mut().insert(CONTENT_LENGTH, value);
                }
                Ok(request)
            }
            Err(_) => Err(Box::new(problem_response(
                StatusCode::BAD_REQUEST,
                "Content-Digest verification failed",
                None,
            ))),
        },
    }
}

fn problem_response<B>(
    status: StatusCode,
    detail: &str,
    want: Option<&WantDigest>,
) -> Response<LayerBody<B>> {
    let body = format!(
        "{{\"type\":\"about:blank\",\"title\":\"{}\",\"status\":{},\"detail\":\"{}\"}}",
        status.canonical_reason().unwrap_or("Error"),
        status.as_u16(),
        detail
    );
    let mut response = Response::new(LayerBody::from_bytes(Bytes::from(body)));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    if let Some(want) = want {
        insert_want_content_digest(response.headers_mut(), want);
    }
    response
}
