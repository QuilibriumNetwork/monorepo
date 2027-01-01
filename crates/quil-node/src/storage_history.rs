//! Small historical GLOBAL proofs over the existing authenticated peer link.
use crate::archive_turns::ArchiveTurns;
use crate::prover_tree_syncer_prod::{
    read_breaks_connection, reap_frame_client, FrameClients, FRAME_CLIENTS,
};
use quil_engine::storage_history::GlobalVertexProofSource;
use quil_rpc::{ArchiveClient, ArchiveClientError};
use quil_types::error::{QuilError, Result};
use std::sync::Arc;

/// The most archives asked in turn for one proof or one GLOBAL frame.
const ARCHIVES_ASKED: u32 = 3;

/// The archives of `endpoints` to ask in turn, at most [`ARCHIVES_ASKED`],
/// from the one `turn` falls on.
fn in_turn(endpoints: &[String], turn: u64) -> Vec<String> {
    if endpoints.is_empty() {
        return Vec::new();
    }
    let start = (turn % endpoints.len() as u64) as usize;
    endpoints
        .iter()
        .cycle()
        .skip(start)
        .take(endpoints.len().min(ARCHIVES_ASKED as usize))
        .cloned()
        .collect()
}

/// A historical proof from the first of `endpoints` that holds it. Each
/// archive's connection is kept in `clients`, as for shard frame reads:
/// every new one costs the archive a PQNoise handshake. A read that breaks
/// its connection or outlasts the attempt drops it; the next proof redials.
async fn proof_from<C, Dial, Dialed, Ask, Asked>(
    clients: &'static std::sync::Mutex<FrameClients<C>>,
    endpoints: Vec<String>,
    signing_key: &[u8],
    dial: Dial,
    ask: Ask,
) -> Result<Option<Vec<u8>>>
where
    C: Clone + Send + 'static,
    Dial: Fn(String) -> Dialed,
    Dialed: std::future::Future<Output = std::result::Result<C, ArchiveClientError>>,
    Ask: Fn(C) -> Asked,
    Asked: std::future::Future<Output = std::result::Result<Option<Vec<u8>>, ArchiveClientError>>,
{
    let kept = || {
        clients
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    for endpoint in endpoints {
        let key = (std::thread::current().id(), endpoint);
        // The error says whether the connection broke.
        let attempt = tokio::time::timeout(std::time::Duration::from_secs(3), async {
            let cached = kept().get(&key, signing_key, std::time::Instant::now());
            let client = match cached {
                Some(client) => client,
                None => {
                    let client = dial(key.1.clone()).await.map_err(|_| false)?;
                    let id = kept().insert(
                        key.clone(),
                        signing_key,
                        client.clone(),
                        std::time::Instant::now(),
                    );
                    tokio::spawn(reap_frame_client(clients, key.clone(), id));
                    client
                }
            };
            ask(client).await.map_err(|e| read_breaks_connection(&e))
        })
        .await;
        match attempt {
            Ok(Ok(Some(bytes))) => return Ok(Some(bytes)),
            Ok(Ok(None)) | Ok(Err(false)) => {}
            Ok(Err(true)) | Err(_) => {
                kept().evict(&key);
            }
        }
    }
    Err(QuilError::ExecutionUnavailable(
        "no archive retained the requested historical proof".into(),
    ))
}

/// Historical proofs from the archives in `pool`, at most [`ARCHIVES_ASKED`]
/// asked for each. A replay asks for one proof per frame: they start at
/// random archives instead of all queueing at the first. A proof asked for
/// again starts one archive on, whatever others are asked for meanwhile.
pub fn from_pool(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    key: Vec<u8>,
) -> GlobalVertexProofSource {
    let turns = ArchiveTurns::default();
    Arc::new(move |root, address| {
        let pool = pool.clone();
        let key = key.clone();
        let cursor = turns.of((root, address));
        Box::pin(async move {
            let archives = pool.archives().await;
            let endpoints = in_turn(&archives, cursor.advance(archives.len()) as u64);
            let dial = |endpoint: String| {
                let key = key.clone();
                async move { ArchiveClient::connect_mtls(&endpoint, &key).await }
            };
            // Forwarding is disabled on the second hop, preventing cycles.
            let ask = |mut client: ArchiveClient| async move {
                client.get_global_vertex_proof(root, address, false).await
            };
            proof_from(&FRAME_CLIENTS, endpoints, &key, dial, ask).await
        })
    })
}

pub fn from_master(endpoint: String, key: Vec<u8>) -> GlobalVertexProofSource {
    Arc::new(move |root, address| {
        let endpoint = endpoint.clone();
        let key = key.clone();
        Box::pin(async move {
            // The master has a bounded archive fallback; give that hop time.
            tokio::time::timeout(std::time::Duration::from_secs(12), async {
                let mut client = quil_rpc::ArchiveClient::connect_own_master(&endpoint, &key)
                    .await
                    .map_err(|e| {
                        QuilError::ExecutionUnavailable(format!("history master connect: {e}"))
                    })?;
                client
                    .get_global_vertex_proof(root, address, true)
                    .await
                    .map_err(|e| {
                        QuilError::ExecutionUnavailable(format!("history master proof: {e}"))
                    })
            })
            .await
            .map_err(|_| QuilError::ExecutionUnavailable("history master timed out".into()))?
        })
    })
}

/// The worker and master share a Falcon identity. Pin it before treating a
/// historical GLOBAL frame as canonical, just as with the master's live feed.
pub fn global_frames_from_master(
    endpoint: String,
    key: Vec<u8>,
) -> quil_engine::global_anchor::GlobalAnchorSource {
    Arc::new(move |number| {
        let endpoint = endpoint.clone();
        let key = key.clone();
        Box::pin(async move {
            let mut client = quil_rpc::ArchiveClient::connect_own_master(&endpoint, &key)
                .await
                .map_err(|e| {
                    QuilError::ExecutionUnavailable(format!("GLOBAL anchor master connect: {e}"))
                })?;
            client.get_global_anchor(number).await.map_err(|e| {
                QuilError::ExecutionUnavailable(format!("GLOBAL anchor master read: {e}"))
            })
        })
    })
}

/// How long one archive may take to serve a whole GLOBAL frame.
const GLOBAL_REQUESTS_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(9);
/// ... of which its answer may take this long, the rest being the dial's.
const GLOBAL_REQUESTS_ANSWER: std::time::Duration = std::time::Duration::from_secs(7);
/// How long finding the archives and asking them for one GLOBAL frame may
/// take together: as long as every archive asked may take.
const GLOBAL_REQUESTS_DEADLINE: std::time::Duration =
    GLOBAL_REQUESTS_TIMEOUT.saturating_mul(ARCHIVES_ASKED);
/// When the check of an answer that came before [`GLOBAL_REQUESTS_DEADLINE`]
/// is given up: midway from there to the engine's own limit.
const GLOBAL_CHECKS_DEADLINE: std::time::Duration = GLOBAL_REQUESTS_DEADLINE
    .saturating_add(quil_engine::app_engine::DELIVERY_FETCH_DEADLINE)
    .checked_div(2)
    .unwrap();
// The engine drops an attempt at its own limit, with whatever it was given.
const _: () = assert!(
    GLOBAL_REQUESTS_DEADLINE.as_millis() < GLOBAL_CHECKS_DEADLINE.as_millis()
        && GLOBAL_CHECKS_DEADLINE.as_millis()
            < quil_engine::app_engine::DELIVERY_FETCH_DEADLINE.as_millis()
);

/// Whole GLOBAL frames from the archives in `pool`
/// ([`global_requests_from_archives`]).
pub fn global_requests_from_pool(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    key: Vec<u8>,
) -> quil_engine::app_engine::GlobalDeliverySource {
    let archives = move || {
        let pool = pool.clone();
        async move { Some(pool.archives().await) }
    };
    global_requests_from_archives(archives, key)
}

/// Whole GLOBAL frames from the archives that `archives` finds, over the
/// connections this process shares with them. At most [`ARCHIVES_ASKED`] are
/// asked in turn for each frame until one has every operation wanted of it
/// ([`first_with_operations`]). The rest of the frame is unverified: the
/// engine takes those operations only.
pub(crate) fn global_requests_from_archives<Find, Found>(
    archives: Find,
    key: Vec<u8>,
) -> quil_engine::app_engine::GlobalDeliverySource
where
    Find: Fn() -> Found + Send + Sync + 'static,
    Found: std::future::Future<Output = Option<Vec<String>>> + Send + 'static,
{
    use std::hash::BuildHasher;
    let key: Arc<[u8]> = key.into();
    // Random per source, so per worker.
    let first = std::hash::RandomState::new().hash_one(());
    global_source(archives, first, move |endpoint, number| {
        shared_global_frame(endpoint, key.clone(), number)
    })
}

/// The GLOBAL frame `number` as the archive at `endpoint` serves it.
async fn shared_global_frame(
    endpoint: String,
    key: Arc<[u8]>,
    number: u64,
) -> Option<quil_types::proto::global::GlobalFrame> {
    let mut client = ArchiveClient::shared(&endpoint, &key).await.ok()?;
    let asked = client.get_global_frame(number);
    let Ok(fetched) = tokio::time::timeout(GLOBAL_REQUESTS_ANSWER, asked).await else {
        client.deadline_passed(quil_rpc::archive_client::SHARED_SHORT);
        return None;
    };
    client.settle(
        fetched.as_ref().map(|_| ()),
        quil_rpc::archive_client::SHARED_SHORT,
    );
    fetched.ok()
}

/// [`global_requests_from_archives`], with `ask` for the request to one
/// archive. Each attempt for a frame starts one archive on from its last, so
/// it reaches every archive whatever other frames are asked for meanwhile;
/// frames asked for together start at different ones. `first`, which shifts
/// them all, differs between the workers of a node: those that want the same
/// frame at once would else all ask one archive for it first.
fn global_source<Find, Found, Ask, Asked>(
    archives: Find,
    first: u64,
    ask: Ask,
) -> quil_engine::app_engine::GlobalDeliverySource
where
    Find: Fn() -> Found + Send + Sync + 'static,
    Found: std::future::Future<Output = Option<Vec<String>>> + Send + 'static,
    Ask: Fn(String, u64) -> Asked + Send + Sync + 'static,
    Asked: std::future::Future<Output = Option<quil_types::proto::global::GlobalFrame>>
        + Send
        + 'static,
{
    let ask = Arc::new(ask);
    Arc::new(move |number, wanted, attempt| {
        let (found, ask) = (archives(), ask.clone());
        let turn = first.wrapping_add(number).wrapping_add(attempt.into());
        Box::pin(async move {
            let endpoints = async { Some(in_turn(&found.await?, turn)) };
            first_with_operations(endpoints, number, wanted, |endpoint| ask(endpoint, number)).await
        })
    })
}

/// What `ask` returns for the first of `endpoints` whose answer is the GLOBAL
/// frame `number` with every operation `wanted`. One that serves another
/// frame, or this one with altered or missing operations, ends the search no
/// more than one that pruned the requests (it refuses or serves the header
/// alone) or hangs (given up after [`GLOBAL_REQUESTS_TIMEOUT`]). When none has
/// them all, the answer that has the most: an operation wanted may be in no
/// GLOBAL frame, or each archive may have some. So too when time runs out:
/// from the wait for `endpoints` on, no archive is asked or waited for after
/// [`GLOBAL_REQUESTS_DEADLINE`], and an answer that came by then is checked
/// until [`GLOBAL_CHECKS_DEADLINE`].
async fn first_with_operations<F, Fut>(
    endpoints: impl std::future::Future<Output = Option<Vec<String>>>,
    number: u64,
    wanted: Vec<[u8; 32]>,
    ask: F,
) -> Option<quil_types::proto::global::GlobalFrame>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Option<quil_types::proto::global::GlobalFrame>>,
{
    use tokio::time::{timeout_at, Instant};
    let began = Instant::now();
    let deadline = began + GLOBAL_REQUESTS_DEADLINE;
    let checks_deadline = began + GLOBAL_CHECKS_DEADLINE;
    let wanted = Arc::new(wanted);
    // An answer that is another frame has none of them, and ranks last.
    let mut best: Option<(Option<usize>, _)> = None;
    for endpoint in timeout_at(deadline, endpoints).await.ok().flatten()? {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let until = deadline.min(now + GLOBAL_REQUESTS_TIMEOUT);
        let answer = timeout_at(until, ask(endpoint)).await;
        let Some(frame) = answer.ok().flatten() else {
            continue;
        };
        if quil_store::lacks_its_requests(&frame) {
            continue;
        }
        // Hashing a frame of many megabytes would hold up the worker's thread.
        let ids = wanted.clone();
        let checked = tokio::task::spawn_blocking(move || {
            let held = quil_engine::app_engine::wanted_in_global_frame(&frame, number, &ids);
            (held, frame)
        });
        let Ok(Ok((held, frame))) = timeout_at(checks_deadline, checked).await else {
            continue;
        };
        if held == Some(wanted.len()) {
            return Some(frame);
        }
        if best.as_ref().is_none_or(|(most, _)| held > *most) {
            best = Some((held, frame));
        }
    }
    best.map(|(_, frame)| frame)
}

/// One page of a shard's outgoing records from `endpoint`, as the engine's type.
async fn outgoing_page_from(
    endpoint: &str,
    key: &[u8],
    filter: Vec<u8>,
    from: u64,
    through: u64,
) -> Result<Vec<quil_engine::app_handoff::FrameOutgoing>> {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        let mut client = quil_rpc::ArchiveClient::connect_mtls(endpoint, key)
            .await
            .map_err(|e| {
                QuilError::ExecutionUnavailable(format!("outgoing history peer connect: {e}"))
            })?;
        let frames = client
            .get_shard_outgoing_history(filter, from, through)
            .await
            .map_err(|e| QuilError::ExecutionUnavailable(format!("outgoing history peer: {e}")))?;
        Ok(frames
            .into_iter()
            .map(|f| quil_engine::app_handoff::FrameOutgoing {
                frame: f.frame_number,
                fees: f.fee_total,
                settlements: f.settlements,
                spends: f.spends,
                digest: f.accumulator_digest,
                report: f.accumulator_report,
            })
            .collect())
    })
    .await
    .map_err(|_| QuilError::ExecutionUnavailable("outgoing history peer timed out".into()))?
}

/// Predecessor outgoing history from the archives in `pool`. Unverified: the
/// engine accepts it only against the sealed history root.
pub fn outgoing_history_from_pool(
    pool: Arc<quil_rpc::ArchiveEndpointPool>,
    key: Vec<u8>,
) -> quil_engine::app_handoff::OutgoingHistorySource {
    Arc::new(move |filter, from, through| {
        let pool = pool.clone();
        let key = key.clone();
        Box::pin(async move {
            let endpoints = pool.archives().await;
            outgoing_history_from_endpoints(&endpoints, &key, filter, from, through).await
        })
    })
}

/// One page of outgoing records of `filter`'s frames `from..=through`, from
/// whichever of `endpoints` first serves a nonempty one. Every known archive
/// is asked at once: one that never executed the shard answers with nothing,
/// and asking only the first few in arrival order could miss every archive
/// that did. When none serves, the error names the range and each answer.
pub(crate) async fn outgoing_history_from_endpoints(
    endpoints: &[String],
    key: &[u8],
    filter: Vec<u8>,
    from: u64,
    through: u64,
) -> Result<Vec<quil_engine::app_handoff::FrameOutgoing>> {
    outgoing_history_with(endpoints, from, through, |endpoint| {
        let (key, filter) = (key.to_vec(), filter.clone());
        async move { outgoing_page_from(&endpoint, &key, filter, from, through).await }
    })
    .await
}

async fn outgoing_history_with<F, Fut>(
    endpoints: &[String],
    from: u64,
    through: u64,
    page: F,
) -> Result<Vec<quil_engine::app_handoff::FrameOutgoing>>
where
    F: Fn(String) -> Fut,
    Fut: std::future::Future<Output = Result<Vec<quil_engine::app_handoff::FrameOutgoing>>>,
{
    use futures::stream::{FuturesUnordered, StreamExt};
    let mut asked: FuturesUnordered<_> = endpoints
        .iter()
        .cloned()
        .map(|endpoint| {
            let answer = page(endpoint.clone());
            async move { (endpoint, answer.await) }
        })
        .collect();
    let mut answers = Vec::new();
    while let Some((endpoint, answer)) = asked.next().await {
        match answer {
            Ok(page) if !page.is_empty() => return Ok(page),
            Ok(_) => answers.push(format!("{endpoint}: holds none from frame {from}")),
            Err(error) => answers.push(format!("{endpoint}: {error}")),
        }
    }
    answers.sort();
    Err(QuilError::ExecutionUnavailable(if answers.is_empty() {
        format!("no archive is known to ask for outgoing records of frames {from}-{through}")
    } else {
        format!(
            "no archive served outgoing records of frames {from}-{through} ({})",
            answers.join("; ")
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::delivery_wiring_tests::global_frame;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn outgoing(frame: u64) -> quil_engine::app_handoff::FrameOutgoing {
        quil_engine::app_handoff::FrameOutgoing {
            frame,
            fees: Vec::new(),
            settlements: Vec::new(),
            spends: Vec::new(),
            digest: Vec::new(),
            report: Vec::new(),
        }
    }

    #[tokio::test]
    async fn every_archive_is_asked_and_each_answer_is_named_when_none_serves() {
        let endpoints: Vec<String> = (1..=5).map(|i| format!("192.0.2.{i}:8340")).collect();
        // Only the last archive in arrival order holds the records.
        let served = outgoing_history_with(&endpoints, 44, 597, |endpoint| async move {
            match endpoint.as_str() {
                "192.0.2.5:8340" => Ok(vec![outgoing(44), outgoing(45)]),
                "192.0.2.2:8340" => Err(QuilError::ExecutionUnavailable(
                    "outgoing history peer timed out".into(),
                )),
                _ => Ok(Vec::new()),
            }
        })
        .await
        .unwrap();
        assert_eq!(
            served.iter().map(|o| o.frame).collect::<Vec<_>>(),
            vec![44, 45]
        );

        let error = outgoing_history_with(&endpoints[..2], 44, 597, |endpoint| async move {
            if endpoint.ends_with(".2:8340") {
                Err(QuilError::ExecutionUnavailable(
                    "outgoing history peer timed out".into(),
                ))
            } else {
                Ok(Vec::new())
            }
        })
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("frames 44-597"), "{error}");
        assert!(
            error.contains("192.0.2.1:8340: holds none from frame 44"),
            "{error}"
        );
        assert!(
            error
                .contains("192.0.2.2:8340: execution unavailable: outgoing history peer timed out"),
            "{error}"
        );
        let none = outgoing_history_with(&[], 44, 597, |_| async { Ok(Vec::new()) })
            .await
            .unwrap_err()
            .to_string();
        assert!(none.contains("no archive is known"), "{none}");
    }

    /// An archive that hangs, refuses, or serves a GLOBAL frame without its
    /// requests is passed over, and the wait for one that hangs is bounded.
    #[tokio::test(start_paused = true)]
    async fn a_global_frame_comes_from_the_first_archive_that_has_its_requests() {
        use quil_types::proto::global::{GlobalFrame, GlobalFrameHeader, MessageBundle};
        let frame = |requests: usize| GlobalFrame {
            header: Some(GlobalFrameHeader {
                frame_number: 7,
                requests_root: vec![1; 32],
                ..Default::default()
            }),
            requests: vec![MessageBundle::default(); requests],
        };
        let endpoints: Vec<String> = (1..=4).map(|i| format!("192.0.2.{i}:8340")).collect();
        let ask = |endpoint: String| async move {
            match endpoint.as_str() {
                "192.0.2.1:8340" => std::future::pending().await,
                "192.0.2.2:8340" => None,
                "192.0.2.3:8340" => Some(frame(0)),
                _ => Some(frame(1)),
            }
        };
        let began = tokio::time::Instant::now();
        let known = |endpoints: &[String]| std::future::ready(Some(endpoints.to_vec()));
        let served = first_with_operations(known(&endpoints), 7, Vec::new(), ask).await;
        assert_eq!(
            served.map(|frame| frame.requests.len()),
            Some(1),
            "no archive with the frame's requests was reached"
        );
        assert_eq!(began.elapsed(), GLOBAL_REQUESTS_TIMEOUT);
        assert!(
            first_with_operations(known(&endpoints[1..3]), 7, Vec::new(), ask)
                .await
                .is_none(),
            "a GLOBAL frame without its requests was taken"
        );
    }

    const FIRST: &[u8] = &[0, 0, 5, 18, 1, 2, 3];
    const SECOND: &[u8] = &[0, 0, 5, 18, 4, 5, 6];
    const ALTERED: &[u8] = &[0, 0, 5, 18, 1, 2, 9];

    /// What is served of GLOBAL frame 7, wanted for `FIRST` and `SECOND`, by
    /// archives that answer with `answers` in turn, and how many were asked.
    async fn served(
        answers: Vec<quil_types::proto::global::GlobalFrame>,
    ) -> (Option<quil_types::proto::global::GlobalFrame>, usize) {
        let endpoints = (0..answers.len()).map(|n| n.to_string()).collect();
        let endpoints = std::future::ready(Some(endpoints));
        let wanted = [FIRST, SECOND].map(quil_execution::token_intrinsic::global_commit_tx_id);
        let asked = AtomicUsize::new(0);
        let frame = first_with_operations(endpoints, 7, wanted.to_vec(), |endpoint| {
            asked.fetch_add(1, Ordering::SeqCst);
            let answer = answers[endpoint.parse::<usize>().unwrap()].clone();
            async move { Some(answer) }
        })
        .await;
        (frame, asked.into_inner())
    }

    /// An archive that answers with another frame, or with the frame's
    /// operations altered or left out, does not keep the honest one behind it
    /// from being asked; the archive behind that one is not asked.
    #[tokio::test]
    async fn a_wrong_answer_leaves_the_next_archive_to_be_asked() {
        let honest = global_frame(7, &[ALTERED, FIRST, SECOND]);
        for (case, wrong) in [
            ("altered", global_frame(7, &[ALTERED, SECOND])),
            ("missing", global_frame(7, &[ALTERED])),
            ("another frame", global_frame(8, &[FIRST, SECOND])),
        ] {
            let (frame, asked) = served(vec![wrong, honest.clone(), honest.clone()]).await;
            assert!(
                frame == Some(honest.clone()),
                "WRONG-FIRST: {case}: the honest archive's frame was not reached"
            );
            assert_eq!(asked, 2, "WRONG-FIRST: {case}: archives asked");
        }
    }

    /// When no archive has all that is wanted, the answer with the most of it
    /// is used, whatever came after it, and another frame only for want of
    /// the right one, so the engine can say what it was given.
    #[tokio::test]
    async fn the_answer_with_the_most_wanted_operations_is_used() {
        let (some, none) = (global_frame(7, &[SECOND]), global_frame(7, &[ALTERED]));
        let another = global_frame(8, &[FIRST, SECOND]);
        let (frame, asked) = served(vec![another.clone(), some.clone(), none.clone()]).await;
        assert!(frame == Some(some), "MOST-WANTED: not the best answer");
        assert_eq!(asked, 3, "MOST-WANTED: archives asked");
        let (frame, _) = served(vec![another.clone(), none.clone()]).await;
        assert!(frame == Some(none), "MOST-WANTED: another frame preferred");
        let (frame, _) = served(vec![another.clone()]).await;
        assert!(frame == Some(another), "MOST-WANTED: the answer is dropped");
    }

    /// What a worker's source returns for GLOBAL frame 7, wanted for `FIRST`
    /// and `SECOND`, within the engine's own limit (`Err` once that passes),
    /// and how long it took. Its archives are known after `discovery`; the
    /// `n`-th of the three asked answers as `archives[n]` says, after that
    /// time, or never. Also when each was asked, long after the return too.
    async fn attempt(
        discovery: std::time::Duration,
        archives: [Option<(std::time::Duration, quil_types::proto::global::GlobalFrame)>; 3],
    ) -> (
        std::result::Result<Option<quil_types::proto::global::GlobalFrame>, ()>,
        std::time::Duration,
        Vec<std::time::Duration>,
    ) {
        attempt_with_slow_check(discovery, archives, std::time::Duration::ZERO).await
    }

    /// [`attempt`], with the check of the last answer held up for `held`.
    async fn attempt_with_slow_check(
        discovery: std::time::Duration,
        archives: [Option<(std::time::Duration, quil_types::proto::global::GlobalFrame)>; 3],
        held: std::time::Duration,
    ) -> (
        std::result::Result<Option<quil_types::proto::global::GlobalFrame>, ()>,
        std::time::Duration,
        Vec<std::time::Duration>,
    ) {
        let began = tokio::time::Instant::now();
        let asked = Arc::<std::sync::Mutex<Vec<std::time::Duration>>>::default();
        let last = archives.iter().rposition(Option::is_some);
        let find = move || async move {
            tokio::time::sleep(discovery).await;
            Some((0..3).map(|n| n.to_string()).collect())
        };
        let times = asked.clone();
        let source = global_source(find, 0, move |endpoint, _| {
            times.lock().unwrap().push(began.elapsed());
            let index = endpoint.parse::<usize>().unwrap();
            let answer = archives[index].clone();
            let held = (Some(index) == last && !held.is_zero()).then_some(held);
            async move {
                let Some((after, frame)) = answer else {
                    return std::future::pending().await;
                };
                tokio::time::sleep(after).await;
                if let Some(held) = held {
                    hold_checks(held);
                }
                Some(frame)
            }
        });
        let wanted = [FIRST, SECOND].map(quil_execution::token_intrinsic::global_commit_tx_id);
        let limit = quil_engine::app_engine::DELIVERY_FETCH_DEADLINE;
        // Of three archives, frame 7's third attempt starts at the first.
        const IN_ORDER: u32 = 2;
        let served = tokio::time::timeout(limit, source(7, wanted.to_vec(), IN_ORDER)).await;
        let took = began.elapsed();
        tokio::time::sleep(limit).await;
        let asked = asked.lock().unwrap().clone();
        (served.map_err(|_| ()), took, asked)
    }

    /// Discovery takes 5 s, one archive has one of the two operations and
    /// answers just within its 9 s, and the two behind it hang: the engine is
    /// given that answer before its limit drops the attempt.
    #[tokio::test(start_paused = true)]
    async fn a_partial_answer_outlives_the_archives_that_hang() {
        let discovery = std::time::Duration::from_secs(5);
        let late = GLOBAL_REQUESTS_TIMEOUT - std::time::Duration::from_millis(10);
        let partial = global_frame(7, &[SECOND]);
        let archives = [Some((late, partial.clone())), None, None];
        let (served, took, asked) = attempt(discovery, archives).await;
        assert!(
            served == Ok(Some(partial)),
            "PARTIAL-KEPT: the partial answer was lost after {took:?}"
        );
        assert_eq!(took, GLOBAL_REQUESTS_DEADLINE);
        assert_eq!(asked.len(), 3, "PARTIAL-KEPT: archives asked");
    }

    /// Discovery so slow that the third archive's turn comes after the
    /// deadline, though before the engine's limit: it is not asked.
    #[tokio::test(start_paused = true)]
    async fn no_archive_is_asked_after_the_deadline() {
        let discovery = std::time::Duration::from_secs(10);
        let (_, _, asked) = attempt(discovery, [None, None, None]).await;
        assert_eq!(
            asked,
            [discovery, discovery + GLOBAL_REQUESTS_TIMEOUT],
            "ASKED-LATE: when the archives were asked"
        );
    }

    /// Without any answer the attempt still ends at its deadline, whether the
    /// archives hang or finding them does.
    #[tokio::test(start_paused = true)]
    async fn an_attempt_without_an_answer_ends_at_its_deadline() {
        for (case, discovery) in [
            ("archives hang", std::time::Duration::from_secs(5)),
            ("discovery hangs", std::time::Duration::from_secs(3600)),
        ] {
            let (served, took, _) = attempt(discovery, [None, None, None]).await;
            assert!(
                served == Ok(None) && took == GLOBAL_REQUESTS_DEADLINE,
                "NO-ANSWER: {case}: the attempt ran for {took:?}"
            );
        }
    }

    /// Keeps the only thread that checks answers ([`on_one_checking_thread`])
    /// busy while `held` passes on the paused clock.
    fn hold_checks(held: std::time::Duration) {
        let (release, released) = std::sync::mpsc::channel::<()>();
        tokio::task::spawn_blocking(move || released.recv());
        tokio::spawn(async move {
            let step = std::time::Duration::from_millis(10);
            for _ in 0..held.as_millis() / step.as_millis() {
                tokio::time::advance(step).await;
            }
            drop(release);
        });
    }

    fn on_one_checking_thread<F: std::future::Future>(test: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .start_paused(true)
            .max_blocking_threads(1)
            .build()
            .unwrap()
            .block_on(test)
    }

    const JUST_WITHIN: std::time::Duration =
        GLOBAL_REQUESTS_TIMEOUT.saturating_sub(std::time::Duration::from_millis(10));

    /// Two archives hang, the third answers just within its time, and the
    /// check of its answer ends 1 s later, after the deadline for asking: the
    /// answer is used.
    #[test]
    fn a_check_begun_before_the_deadline_is_finished() {
        let whole = global_frame(7, &[FIRST, SECOND]);
        let archives = [None, None, Some((JUST_WITHIN, whole.clone()))];
        let held = std::time::Duration::from_secs(1);
        let (served, took, _) = on_one_checking_thread(attempt_with_slow_check(
            std::time::Duration::ZERO,
            archives,
            held,
        ));
        assert!(
            served == Ok(Some(whole)),
            "LATE-CHECK: the third archive's answer was lost after {took:?}"
        );
    }

    /// The second archive's answer is partial and its check ends after the
    /// deadline: the third is not asked, and that answer is used.
    #[test]
    fn no_archive_is_asked_after_a_check_that_outlasts_the_deadline() {
        let discovery = GLOBAL_REQUESTS_TIMEOUT;
        let partial = global_frame(7, &[SECOND]);
        let archives = [None, Some((JUST_WITHIN, partial.clone())), None];
        let held = std::time::Duration::from_secs(1);
        let (served, _, asked) =
            on_one_checking_thread(attempt_with_slow_check(discovery, archives, held));
        assert_eq!(
            asked,
            [discovery, discovery + GLOBAL_REQUESTS_TIMEOUT],
            "ASKED-AFTER-CHECK: when the archives were asked"
        );
        assert!(
            served == Ok(Some(partial)),
            "ASKED-AFTER-CHECK: the answer was lost"
        );
    }

    /// A check that goes on past the engine's limit is left before it, and
    /// the partial answer checked earlier is used.
    #[test]
    fn a_check_that_does_not_end_loses_no_earlier_answer() {
        let partial = global_frame(7, &[SECOND]);
        let whole = global_frame(7, &[FIRST, SECOND]);
        let archives = [
            Some((JUST_WITHIN, partial.clone())),
            None,
            Some((JUST_WITHIN, whole)),
        ];
        let held = std::time::Duration::from_secs(5);
        let (served, took, _) = on_one_checking_thread(attempt_with_slow_check(
            std::time::Duration::ZERO,
            archives,
            held,
        ));
        assert!(
            served == Ok(Some(partial)),
            "CHECK-BOUND: the earlier answer was lost after {took:?}"
        );
    }

    /// `source`'s answer to its `attempt`-th request for GLOBAL frame `number`.
    async fn ask_again(
        source: &quil_engine::app_engine::GlobalDeliverySource,
        number: u64,
        attempt: u32,
    ) -> Option<quil_types::proto::global::GlobalFrame> {
        source(number, Vec::new(), attempt).await
    }

    /// Four sources retried together over four archives, each GLOBAL frame
    /// held by one of them: whichever that is, no source keeps missing it.
    #[tokio::test]
    async fn sources_retried_together_each_reach_every_archive() {
        const ARCHIVES: u64 = 4;
        for shift in 0..ARCHIVES {
            let find = || std::future::ready(Some((0..ARCHIVES).map(|n| n.to_string()).collect()));
            let source = global_source(find, 0, move |endpoint, number| async move {
                let holder = (number + shift) % ARCHIVES;
                (endpoint == holder.to_string()).then(|| global_frame(number, &[FIRST]))
            });
            let mut waiting: Vec<u64> = (40..44).collect();
            // Three archives are asked at a time: two attempts ask all four.
            for attempt in 0..2 {
                let mut unserved = Vec::new();
                for number in waiting {
                    if ask_again(&source, number, attempt).await.is_none() {
                        unserved.push(number);
                    }
                }
                waiting = unserved;
            }
            assert!(
                waiting.is_empty(),
                "SOURCE-TURNS: archive +{shift}: never asked for frames {waiting:?}"
            );
        }
    }

    #[test]
    fn successive_turns_start_at_successive_archives() {
        let endpoints: Vec<String> = (1..=4).map(|i| format!("192.0.2.{i}:8340")).collect();
        let turns: Vec<Vec<String>> = (0..5).map(|turn| in_turn(&endpoints, turn)).collect();
        assert_eq!(turns[0], endpoints[..3]);
        assert_eq!(turns[1], endpoints[1..]);
        assert_eq!(turns[3], [&endpoints[3..], &endpoints[..2]].concat());
        assert_eq!(turns[4], turns[0]);
        // Fewer than three known: each is asked once.
        assert_eq!(
            in_turn(&endpoints[..2], 5),
            [endpoints[1].clone(), endpoints[0].clone()]
        );
        assert!(in_turn(&[], 6).is_empty());
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Reply {
        Held,
        Busy,
        Broken,
        Silent,
    }

    /// Proofs from one archive: a connection numbered by its dial serves
    /// every proof until a read breaks it or outlasts the attempt.
    #[tokio::test(start_paused = true)]
    async fn a_proof_reuses_its_archive_connection_until_a_read_breaks_it() {
        use Reply::*;
        static KEPT: std::sync::LazyLock<std::sync::Mutex<FrameClients<usize>>> =
            std::sync::LazyLock::new(|| std::sync::Mutex::new(FrameClients::new()));
        let dials = std::sync::Mutex::new(0);
        let served = std::sync::Mutex::new(Vec::new());
        let dial = |_endpoint: String| {
            let mut dials = dials.lock().unwrap();
            *dials += 1;
            std::future::ready(Ok::<_, ArchiveClientError>(*dials))
        };
        let ask = |reply: Reply| {
            let served = &served;
            move |connection: usize| {
                served.lock().unwrap().push(connection);
                async move {
                    match reply {
                        Held => Ok(Some(vec![7])),
                        Busy => Err(ArchiveClientError::Rpc(tonic::Status::resource_exhausted(
                            "busy",
                        ))),
                        Broken => Err(ArchiveClientError::Rpc(tonic::Status::unavailable("reset"))),
                        Silent => std::future::pending().await,
                    }
                }
            }
        };
        let endpoint = || vec!["192.0.2.1:8340".to_string()];
        for reply in [Held, Held, Busy, Broken, Held, Silent, Held] {
            let proof = proof_from(&KEPT, endpoint(), b"k", dial, ask(reply)).await;
            assert_eq!(proof.is_ok(), reply == Held);
        }
        assert_eq!(*dials.lock().unwrap(), 3, "one dial per broken connection");
        assert_eq!(*served.lock().unwrap(), [1, 1, 1, 1, 2, 2, 3]);
    }

    #[tokio::test]
    async fn a_proof_moves_on_until_an_archive_holds_it() {
        static KEPT: std::sync::LazyLock<std::sync::Mutex<FrameClients<String>>> =
            std::sync::LazyLock::new(|| std::sync::Mutex::new(FrameClients::new()));
        let endpoints: Vec<String> = (1..=3).map(|i| format!("192.0.2.{i}:8340")).collect();
        let dial = |endpoint: String| async move {
            if endpoint.ends_with(".1:8340") {
                Err(ArchiveClientError::InvalidEndpoint(endpoint))
            } else {
                Ok(endpoint)
            }
        };
        let ask = |connection: String| async move {
            Ok::<_, ArchiveClientError>(connection.ends_with(".3:8340").then(|| vec![7]))
        };
        let proof = proof_from(&KEPT, endpoints.clone(), b"k", dial, ask).await;
        assert_eq!(proof.unwrap(), Some(vec![7]));
        let error = proof_from(&KEPT, endpoints[..2].to_vec(), b"k", dial, ask)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("no archive retained"), "{error}");
    }
}
