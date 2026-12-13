use crate::WorkspaceSyncEvent;
use serde::{Deserialize, Serialize};
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use std::time::Duration;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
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
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut backoff = INITIAL_BACKOFF;
        while !pool.is_closed() {
            let mut listener = match PgListener::connect_with(&pool).await {
                Ok(l) => l,
                Err(err) => {
                    if pool.is_closed() {
                        break;
                    }
                    warn!(
                        error = %err,
                        backoff_ms = backoff.as_millis(),
                        "Unable to establish PostgreSQL LISTEN connection; retrying"
                    );
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                    continue;
                }
            };
            if let Err(err) = listener.listen("soclens_events").await {
                if pool.is_closed() {
                    break;
                }
                warn!(
                    error = %err,
                    backoff_ms = backoff.as_millis(),
                    "PostgreSQL LISTEN subscription failed; retrying"
                );
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
                continue;
            }
            backoff = INITIAL_BACKOFF;
            while !pool.is_closed() {
                match listener.recv().await {
                    Ok(notification) => {
                        if let Some(evt) = decode_remote_event(notification.payload(), &instance_id)
                        {
                            let _ = tx.send(evt);
                        }
                    }
                    Err(err) => {
                        if pool.is_closed() {
                            return;
                        }
                        warn!(error = %err, "PostgreSQL LISTEN recv failed; reconnecting");
                        break;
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
}
