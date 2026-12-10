//! Microsoft Teams strictly one-way outbound notifications (Workflows Adaptive Cards,
//! legacy O365 connectors, and optional Microsoft Graph Channel API).
//! Zero inbound listeners, zero bots, zero listening ports.

mod card;
mod client;
mod models;
mod routing;

pub use card::*;
pub use client::*;
pub use models::*;
pub use routing::*;

use crate::ConnectorError;

impl TeamsConnector {
    pub async fn send_notification(
        &self,
        req: &TeamsNotificationRequest,
    ) -> Result<TeamsNotificationResult, ConnectorError> {
        self.send_notification_with(&self.transport(), req).await
    }

    pub async fn send_test_notification(&self) -> Result<TeamsNotificationResult, ConnectorError> {
        self.send_test_notification_with(&self.transport()).await
    }
}
