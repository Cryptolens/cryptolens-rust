use crate::models::RegisterEvent;
use crate::{Client, Error, Result};

/// Usage analytics methods, corresponding to the Web API's AI methods.
pub struct Analytics {
    client: Client,
    access_token: String,
}

impl Analytics {
    pub fn new(access_token: impl Into<String>) -> Self {
        Self::with_client(Client::new(), access_token)
    }

    pub fn with_client(client: Client, access_token: impl Into<String>) -> Self {
        Self {
            client,
            access_token: access_token.into(),
        }
    }

    /// Records one event with RegisterEvent permission. The server deduplicates an
    /// identical retry with the same client event ID while it retains the original.
    pub async fn register_event(&self, event: &RegisterEvent<'_>) -> Result<()> {
        if event.key.is_some_and(|key| !key.is_empty()) && event.product_id.unwrap_or(0) == 0 {
            return Err(Error::Custom(
                "RegisterEvent requires a product ID with a license key".into(),
            ));
        }
        if event.client_event_id.is_some_and(|id| id.trim().is_empty()) {
            return Err(Error::Custom(
                "ClientEventId must be a non-empty GUID".into(),
            ));
        }
        self.client
            .action("ai/RegisterEvent", &self.access_token, event)
            .await
    }
}
