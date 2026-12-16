use crate::WorkspaceSyncEvent;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use tracing::warn;

const INITIAL_BACKOFF: Duration = Duration::from_millis(250);
const MAX_BACKOFF: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Serialize, Deserialize)]
struct PgSyncEnvelope {
    origin_id: String,
    event: WorkspaceSyncEvent,
}

pub(crate) fn encode_sync_envelope(
    origin_id: &str,
    event: WorkspaceSyncEvent,
) -> Result<String, serde_json::Error> {
    serde_json::to_string(&PgSyncEnvelope {
        origin_id: origin_id.to_string(),
        event,
    })
}

pub(crate) fn decode_remote_event(
    payload: &str,
    local_instance_id: &str,
) -> Option<WorkspaceSyncEvent> {
    if let Ok(env) = serde_json::from_str::<PgSyncEnvelope>(payload) {
        if env.origin_id == local_instance_id {
            return None;
        }
        return Some(env.event);
    }
    serde_json::from_str::<WorkspaceSyncEvent>(payload).ok()
}

/// Spawn an outbound PostgreSQL `LISTEN soclens_events` loop backed by a
/// TLS-validated `PgPool` that forwards real-time team notifications into the
/// local desktop broadcast channel, reconnecting with exponential backoff and
/// suppressing self-originated `pg_notify` echoes.
pub fn spawn_pg_listener(
    pool: PgPool,
    tx: broadcast::Sender<WorkspaceSyncEvent>,
    instance_id: String,
    cancel: CancellationToken,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = INITIAL_BACKOFF;
        while !pool.is_closed() && !cancel.is_cancelled() {
            let mut listener = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = PgListener::connect_with(&pool) => match res {
                    Ok(l) => l,
                    Err(err) => {
                        if pool.is_closed() || cancel.is_cancelled() {
                            break;
                        }
                        warn!(
                            error = %err,
                            backoff_ms = backoff.as_millis(),
                            "Unable to establish PostgreSQL LISTEN connection; retrying"
                        );
                        tokio::select! {
                            biased;
                            _ = cancel.cancelled() => break,
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        backoff = (backoff * 2).min(MAX_BACKOFF);
                        continue;
                    }
                }
            };
            let listen_res = tokio::select! {
                biased;
                _ = cancel.cancelled() => break,
                res = listener.listen("soclens_events") => res,
            };
            if let Err(err) = listen_res {
                if pool.is_closed() || cancel.is_cancelled() {
                    break;
                }
                warn!(
                    error = %err,
                    backoff_ms = backoff.as_millis(),
                    "PostgreSQL LISTEN subscription failed; retrying"
                );
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => break,
                    _ = tokio::time::sleep(backoff) => {}
                }
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
            backoff = INITIAL_BACKOFF;
            while !pool.is_closed() && !cancel.is_cancelled() {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return,
                    res = listener.recv() => match res {
                        Ok(notification) => {
                            if let Some(evt) = decode_remote_event(notification.payload(), &instance_id)
                            {
                                let _ = tx.send(evt);
                            }
                        }
                        Err(err) => {
                            if pool.is_closed() || cancel.is_cancelled() {
                                return;
                            }
                            warn!(error = %err, "PostgreSQL LISTEN recv failed; reconnecting");
                            break;
                        }
                    }
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    #[test]
    fn suppresses_self_originated_echoes_and_accepts_remote_events() {
        let evt = WorkspaceSyncEvent {
            event_type: "queue_updated".into(),
            scope_type: "queue".into(),
            scope_id: "ws_1".into(),
            sub_id: "t_1".into(),
            timestamp: Utc::now(),
        };
        let payload = encode_sync_envelope("inst-a", evt.clone()).unwrap();
        assert!(decode_remote_event(&payload, "inst-a").is_none());
        let remote = decode_remote_event(&payload, "inst-b").expect("remote event");
        assert_eq!(remote.event_type, "queue_updated");

        // Backwards-compatible fallback for bare WorkspaceSyncEvent payloads
        let bare = serde_json::to_string(&evt).unwrap();
        assert!(decode_remote_event(&bare, "inst-a").is_some());
    }

    #[tokio::test]
    async fn cancellation_token_stops_pg_listener_immediately() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://postgres@127.0.0.1:1/soclens")
            .expect("lazy pool");
        let (tx, _) = broadcast::channel(8);
        let cancel = CancellationToken::new();
        let handle = spawn_pg_listener(pool, tx, "inst-cancel".into(), cancel.clone());
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), handle)
            .await
            .expect("pg_listener must exit immediately on cancel")
            .expect("task join ok");
    }
}
