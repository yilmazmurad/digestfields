//! Body types used by the Tower digest layers.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use http::HeaderMap;
use http_body::{Body, Frame, SizeHint};

/// HTTP body produced or consumed by [`crate::DigestLayer`] and [`crate::VerifyDigestLayer`].
///
/// The variants keep the original body when the layer skips work, a fully
/// buffered payload plus trailers after a successful digest, or a replay of
/// already-read frames followed by the unread remainder when a response exceeds
/// the size limit.
pub enum LayerBody<B> {
    /// The original body, left unread.
    Original(B),
    /// A fully buffered body, including any trailer fields.
    Buffered {
        /// Message content bytes.
        data: Bytes,
        /// Trailer fields collected after the content, if any.
        trailers: Option<HeaderMap>,
    },
    /// Frames already read, then the remaining original body.
    Replay {
        /// Frames consumed while checking the size limit.
        prefix: VecDeque<Frame<Bytes>>,
        /// Unread remainder of the original body.
        rest: B,
    },
}

impl<B> LayerBody<B> {
    /// Wraps an unread body.
    #[must_use]
    pub fn original(body: B) -> Self {
        Self::Original(body)
    }

    /// Builds a buffered body with no trailers.
    #[must_use]
    pub fn from_bytes(data: Bytes) -> Self {
        Self::Buffered {
            data,
            trailers: None,
        }
    }
}

impl<B> From<Bytes> for LayerBody<B> {
    fn from(value: Bytes) -> Self {
        Self::from_bytes(value)
    }
}

impl<B> Body for LayerBody<B>
where
    B: Body<Data = Bytes> + Unpin,
{
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.get_mut() {
            Self::Original(body) => Pin::new(body).poll_frame(cx),
            Self::Buffered { data, trailers } => {
                if !data.is_empty() {
                    let chunk = std::mem::take(data);
                    return Poll::Ready(Some(Ok(Frame::data(chunk))));
                }
                if let Some(map) = trailers.take() {
                    return Poll::Ready(Some(Ok(Frame::trailers(map))));
                }
                Poll::Ready(None)
            }
            Self::Replay { prefix, rest } => {
                if let Some(frame) = prefix.pop_front() {
                    return Poll::Ready(Some(Ok(frame)));
                }
                Pin::new(rest).poll_frame(cx)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Self::Original(body) => body.is_end_stream(),
            Self::Buffered { data, trailers } => data.is_empty() && trailers.is_none(),
            Self::Replay { prefix, rest } => prefix.is_empty() && rest.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Self::Original(body) => body.size_hint(),
            Self::Buffered { data, trailers } => {
                if trailers.is_some() {
                    let mut hint = SizeHint::new();
                    hint.set_lower(data.len() as u64);
                    hint
                } else {
                    SizeHint::with_exact(data.len() as u64)
                }
            }
            Self::Replay { prefix, rest } => {
                let prefix_len: u64 = prefix
                    .iter()
                    .filter_map(|frame| frame.data_ref().map(|data| data.len() as u64))
                    .sum();
                let mut hint = rest.size_hint();
                hint.set_lower(hint.lower().saturating_add(prefix_len));
                if let Some(upper) = hint.upper() {
                    hint.set_upper(upper.saturating_add(prefix_len));
                }
                hint
            }
        }
    }
}

/// Result of reading a body up to a size limit without draining an overflow.
pub(crate) enum LimitedRead<B> {
    /// The whole body fit in the limit.
    Complete {
        /// Concatenated content bytes.
        data: Bytes,
        /// Trailer fields, if the body produced any.
        trailers: Option<HeaderMap>,
    },
    /// The limit was exceeded. `prefix` includes the overflowing frame.
    Overflow {
        /// Frames read so far, including the frame that crossed the limit.
        prefix: VecDeque<Frame<Bytes>>,
        /// Unread remainder.
        rest: B,
    },
}

/// Reads `body` until it ends or `max` content bytes are exceeded.
///
/// On overflow the unread remainder is returned immediately; the rest of the
/// body is not drained.
pub(crate) async fn read_limited<B>(body: B, max: usize) -> Result<LimitedRead<B>, B::Error>
where
    B: Body<Data = Bytes> + Unpin,
{
    let mut body = body;
    let mut prefix = VecDeque::new();
    let mut data = Vec::new();
    let mut trailers = None;

    loop {
        let frame = match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
            Some(frame) => frame?,
            None => {
                return Ok(LimitedRead::Complete {
                    data: Bytes::from(data),
                    trailers,
                });
            }
        };

        if let Some(chunk) = frame.data_ref() {
            if data.len().saturating_add(chunk.len()) > max {
                prefix.push_back(frame);
                return Ok(LimitedRead::Overflow { prefix, rest: body });
            }
            data.extend_from_slice(chunk);
        }
        if let Some(map) = frame.trailers_ref() {
            trailers = Some(map.clone());
        }
        prefix.push_back(frame);
    }
}
