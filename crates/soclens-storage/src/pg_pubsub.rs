use crate::WorkspaceSyncEvent;
use sqlx::postgres::PgListener;
use sqlx::PgPool;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use tracing::warn;

/// Spawn an outbound PostgreSQL `LISTEN soclens_events` loop backed by a
/// TLS-validated `PgPool` that forwards real-time team notifications into the
/// local desktop broadcast channel.
pub fn spawn_pg_listener(
    pool: PgPool,
    tx: broadcast::Sender<WorkspaceSyncEvent>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let Ok(mut listener) = PgListener::connect_with(&pool).await else {
            warn!("Unable to establish PostgreSQL LISTEN connection");
            return;
        };
        if listener.listen("soclens_events").await.is_err() {
            return;
        }
        while !pool.is_closed() {
            match listener.recv().await {
                Ok(notification) => {
                    if let Ok(evt) =
                        serde_json::from_str::<WorkspaceSyncEvent>(notification.payload())
                    {
                        let _ = tx.send(evt);
                    }
                }
                Err(_) => break,
            }
        }
    })
}
