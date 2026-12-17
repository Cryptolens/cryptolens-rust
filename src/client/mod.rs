use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::models::LicenseResponse;
use crate::{Error, KeyActivateParams, LicenseKey};

pub type Result<T> = std::result::Result<T, Error>;

pub type Timestamp = u64;

const WEB_API: &str = "https://api.cryptolens.io/api";

#[derive(Clone, Debug)]
pub struct Client {
    client: reqwest::Client,
    api_url: String,
}

impl Default for Client {
    fn default() -> Self {
        Self {
            client: reqwest::Client::default(),
            api_url: WEB_API.into(),
        }
    }
}

impl Client {
    pub fn new() -> Self {
        Self::default()
    }

    /// Use a self-hosted License Server. Supply the base URL without the /api suffix.
    pub fn with_server_url(mut self, server_url: &str) -> Result<Self> {
        let invalid = || Error::Custom("Invalid License Server base URL.".into());
        let url = reqwest::Url::parse(server_url).map_err(|_| invalid())?;
        if !matches!(url.scheme(), "http" | "https")
            || !url.has_host()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err(invalid());
        }
        self.api_url = format!("{}/api", url.as_str().trim_end_matches('/'));
        Ok(self)
    }

    /// Performs an activation with the caller's signing options. For automatic signature
    /// verification use [`Key::activate`](crate::methods::Key::activate).
    pub async fn key_activate(
        &self,
        token: impl AsRef<str>,
        params: KeyActivateParams,
    ) -> Result<LicenseKey> {
        self.post::<LicenseResponse>("key/Activate", token.as_ref(), &params)
            .await?
            .into_license(None)
    }

    pub(crate) async fn post<T: DeserializeOwned>(
        &self,
        method: &str,
        access_token: &str,
        params: &impl Serialize,
    ) -> Result<T> {
        let form = TokenizedParams {
            token: access_token,
            params,
        };
        let response = self
            .client
            .post(format!("{}/{method}", self.api_url))
            .form(&form)
            .send()
            .await?;
        // Error responses can contain a useful message without any success fields.
        if let Err(http_error) = response.error_for_status_ref() {
            if let Ok(rejection) = response.json::<ApiResponse<EmptyResponse>>().await {
                rejection.into_result()?;
            }
            return Err(http_error.into());
        }
        response.json::<ApiResponse<T>>().await?.into_result()
    }

    pub(crate) async fn action(
        &self,
        method: &str,
        access_token: &str,
        params: &impl Serialize,
    ) -> Result<()> {
        self.post::<EmptyResponse>(method, access_token, params)
            .await?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn local_server(api_url: String) -> Self {
        Self {
            api_url,
            ..Self::default()
        }
    }
}

impl TryFrom<reqwest::ClientBuilder> for Client {
    type Error = Error;

    fn try_from(builder: reqwest::ClientBuilder) -> Result<Self> {
        let client = builder.build()?;
        Ok(Self {
            client,
            api_url: WEB_API.into(),
        })
    }
}

#[derive(Debug, Deserialize)]
pub(crate) struct ApiResponse<T> {
    #[serde(alias = "Result")]
    result: u8,
    #[serde(alias = "Message")]
    message: Option<String>,
    #[serde(flatten)]
    data: T,
}

impl<T> ApiResponse<T> {
    pub(crate) fn into_result(self) -> Result<T> {
        match self.result {
            0 => Ok(self.data),
            _ => Err(Error::Api(self.message.unwrap_or_default())),
        }
    }
}

#[derive(Deserialize)]
pub(crate) struct EmptyResponse {}

#[derive(Serialize)]
pub(crate) struct TokenizedParams<'a, T: Serialize> {
    pub(crate) token: &'a str,
    #[serde(flatten)]
    pub(crate) params: T,
}
