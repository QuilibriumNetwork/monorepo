//! One byte budget for the response bodies the explorer holds at once,
//! across every endpoint: a body counts from when its handler returns it
//! until its last byte is written out or its connection closes (the
//! write deadline), so clients that never read cannot make the explorer
//! hold more. `/messages` reserves its shared body before rendering it
//! ([`crate::RecentMessageRing::cached_body`]); this router layer
//! reserves every other response's body, and answers 503 when the budget
//! cannot cover it.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{ready, Context, Poll};
use std::time::Instant;

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::middleware::Next;
use axum::response::Response;
use hyper::body::{Body as _, Frame, SizeHint};
use parking_lot::Mutex;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::{RefusalLog, Refused};

/// Bytes of response bodies alive at once, one permit per byte.
#[derive(Debug)]
pub(crate) struct ResponseBudget {
    permits: Arc<Semaphore>,
    bytes: usize,
    refusals: Mutex<RefusalLog>,
}

impl ResponseBudget {
    pub(crate) fn new(bytes: usize) -> Self {
        let bytes = bytes.min(Semaphore::MAX_PERMITS);
        Self {
            permits: Arc::new(Semaphore::new(bytes)),
            bytes,
            refusals: Mutex::new(RefusalLog::default()),
        }
    }

    /// Hold `n` bytes until the returned permit drops; `None` when the
    /// bodies alive leave no room for them.
    pub(crate) fn reserve(&self, n: usize) -> Option<OwnedSemaphorePermit> {
        let n = u32::try_from(n).ok()?;
        self.permits.clone().try_acquire_many_owned(n).ok()
    }

    /// Bytes the bodies alive hold.
    pub(crate) fn held(&self) -> usize {
        self.bytes - self.permits.available_permits()
    }

    /// The budget's size.
    pub(crate) fn bytes(&self) -> usize {
        self.bytes
    }

    /// Log a refused body: at once when a spell begins, then as a count at
    /// most once per [`crate::REFUSAL_LOG_INTERVAL`].
    fn log_refusal(&self, now: Instant, wanted_bytes: usize) {
        let held_bytes = self.held();
        match self.refusals.lock().refused(now) {
            Refused::Began => tracing::warn!(
                wanted_bytes,
                held_bytes,
                budget_bytes = self.bytes,
                "explorer answers 503: the response bodies its clients have not yet read use up \
                 its body budget; they free as clients read them or at the write deadline \
                 (refusals that persist mean clients keeping responses unread)",
            ),
            Refused::Continues {
                refused,
                total,
                secs,
            } => tracing::warn!(
                refused,
                total,
                over_secs = secs,
                wanted_bytes,
                held_bytes,
                budget_bytes = self.bytes,
                "explorer still answers 503: the response bodies its clients hold use up its \
                 body budget",
            ),
            Refused::Counted => {}
        }
    }

    fn log_served(&self, now: Instant) {
        if let Some(spell) = self.refusals.lock().served(now) {
            tracing::info!(
                refused = spell.total,
                over_secs = spell.secs,
                "explorer serves response bodies again after refusing those its body budget \
                 could not cover",
            );
        }
    }
}

/// Marks a response whose body already holds its share of the budget
/// (the shared `/messages` body), so the layer does not count it again.
#[derive(Debug, Clone, Copy)]
pub(crate) struct WithinBudget;

/// Hold each response's body within the budget: a body of known length
/// reserves it at once (503 when the budget cannot cover it), one of
/// unknown length each frame as it is sent (the body fails when one does
/// not fit). Each frame sent holds the reservation until hyper has
/// written it out or dropped it with its connection.
pub(crate) async fn limit_response_bytes(
    State(budget): State<Arc<ResponseBudget>>,
    req: Request,
    next: Next,
) -> Response {
    let resp = next.run(req).await;
    if resp.extensions().get::<WithinBudget>().is_some() {
        return resp;
    }
    let (parts, body) = resp.into_parts();
    let held = match body.size_hint().exact() {
        Some(0) => return Response::from_parts(parts, body),
        Some(n) => {
            let now = Instant::now();
            let len = usize::try_from(n).unwrap_or(usize::MAX);
            let Some(held) = budget.reserve(len) else {
                budget.log_refusal(now, len);
                return crate::handlers::busy(
                    "the explorer is holding its maximum of response bodies; retry shortly",
                    1,
                );
            };
            budget.log_served(now);
            Some(Arc::new(held))
        }
        None => None,
    };
    Response::from_parts(
        parts,
        Body::new(HeldBody {
            inner: body,
            held,
            budget,
        }),
    )
}

/// A response body whose frames hold their share of the budget.
struct HeldBody {
    inner: Body,
    /// The whole body's reservation when its length was known.
    held: Option<Arc<OwnedSemaphorePermit>>,
    budget: Arc<ResponseBudget>,
}

/// A frame's bytes and the reservation they keep.
struct HeldBytes {
    data: Bytes,
    _held: Arc<OwnedSemaphorePermit>,
}

impl AsRef<[u8]> for HeldBytes {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl hyper::body::Body for HeldBody {
    type Data = Bytes;
    type Error = axum::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
        let this = self.get_mut();
        let frame = match ready!(Pin::new(&mut this.inner).poll_frame(cx)) {
            Some(Ok(frame)) => frame,
            other => return Poll::Ready(other),
        };
        let data = match frame.into_data() {
            Ok(data) if !data.is_empty() => data,
            Ok(data) => return Poll::Ready(Some(Ok(Frame::data(data)))),
            Err(frame) => return Poll::Ready(Some(Ok(frame))),
        };
        let held = match &this.held {
            Some(held) => held.clone(),
            None => match this.budget.reserve(data.len()) {
                Some(held) => Arc::new(held),
                None => {
                    this.budget.log_refusal(Instant::now(), data.len());
                    return Poll::Ready(Some(Err(axum::Error::new(std::io::Error::other(
                        "a response body frame beyond the explorer's body budget",
                    )))));
                }
            },
        };
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_owner(HeldBytes {
            data,
            _held: held,
        })))))
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body of `frames` frames of `size` bytes and no known length.
    struct Unsized {
        frames: usize,
        size: usize,
    }

    impl hyper::body::Body for Unsized {
        type Data = Bytes;
        type Error = axum::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, axum::Error>>> {
            let this = self.get_mut();
            if this.frames == 0 {
                return Poll::Ready(None);
            }
            this.frames -= 1;
            Poll::Ready(Some(Ok(Frame::data(Bytes::from(vec![0xAB; this.size])))))
        }
    }

    /// A body of unknown length cannot be reserved up front: each frame
    /// it sends holds its bytes, a frame beyond the budget fails the
    /// body, and the bytes return once the frames sent are dropped.
    #[tokio::test]
    async fn a_body_of_unknown_length_holds_each_frame_within_the_budget() {
        use axum::body::HttpBody as _;
        let budget = Arc::new(ResponseBudget::new(10));
        let router = axum::Router::new()
            .route(
                "/x",
                axum::routing::get(|| async { Body::new(Unsized { frames: 3, size: 4 }) }),
            )
            .layer(axum::middleware::from_fn_with_state(
                budget.clone(),
                limit_response_bytes,
            ));
        let req = Request::builder().uri("/x").body(Body::empty()).unwrap();
        let resp = tower::ServiceExt::oneshot(router, req).await.unwrap();
        let mut body = resp.into_body();
        let mut sent = Vec::new();
        let failed = loop {
            match std::future::poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)).await {
                Some(Ok(frame)) => sent.push(frame.into_data().unwrap()),
                Some(Err(_)) => break true,
                None => break false,
            }
        };
        println!(
            "REACH messages-bound unsized frames sent={} held={} failed={failed}",
            sent.len(),
            budget.held(),
        );
        assert!(
            failed && sent.len() == 2 && budget.held() == 8,
            "VULNERABLE: a body of unknown length sent {} frames holding {} bytes of a \
             10-byte budget (failed: {failed})",
            sent.len(),
            budget.held(),
        );
        drop(sent);
        drop(body);
        assert_eq!(budget.held(), 0, "the frames' bytes did not return");
    }
}
