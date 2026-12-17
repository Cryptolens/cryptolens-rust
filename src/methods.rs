//! Web API methods for license keys, customers, data objects, and usage analytics.

use serde::Serialize;

use crate::models::{KeyActivateParams, LicenseKey, LicenseResponse};
use crate::signing::VerificationKey;
use crate::{Client, Error, Result};

mod analytics;
mod customer;
mod data;
pub use crate::models::{
    CustomerLicenseOptions, DataObjectOwner, DataObjectSelector, DeactivationMode, NewDataObject,
    RegisterEvent,
};
pub use analytics::Analytics;
pub use customer::Customer;
pub use data::Data;

#[cfg(test)]
mod tests;

/// License-key methods. Reuse this handle to share the HTTP client and parsed public key.
pub struct Key {
    client: Client,
    access_token: String,
    public_key: VerificationKey,
}

impl Key {
    /// Use the RSA public key from QuickStart or, with the ml-dsa feature,
    /// the one-line ML-DSA Publisher Public Key from Account Security.
    pub fn new(access_token: impl Into<String>, public_key: &str) -> Result<Self> {
        Self::with_client(Client::new(), access_token, public_key)
    }

    /// Uses an existing HTTP client, for example one configured with a proxy.
    pub fn with_client(
        client: Client,
        access_token: impl Into<String>,
        public_key: &str,
    ) -> Result<Self> {
        Ok(Self {
            client,
            access_token: access_token.into(),
            public_key: VerificationKey::parse(public_key)?,
        })
    }

    /// Activates a key and checks the signed response against the requested product and key.
    /// Supply a stable machine code for node-locked licenses. Use `None` for unlimited machines.
    pub async fn activate(
        &self,
        product_id: u64,
        license_key: &str,
        machine_code: Option<&str>,
    ) -> Result<LicenseKey> {
        let mut params = KeyActivateParams::builder();
        params.product_id(product_id).key(license_key);
        if let Some(machine_code) = machine_code {
            params.machine_code(machine_code);
        }
        self.activate_with_params(params.build()?).await
    }

    /// Activates with additional options such as a friendly name. Always requests a signed response.
    pub async fn activate_with_params(&self, params: KeyActivateParams) -> Result<LicenseKey> {
        self.request("key/Activate", params).await
    }

    /// Releases a device registration or a floating seat. Requires Deactivate permission.
    pub async fn deactivate(
        &self,
        product_id: u64,
        license_key: &str,
        machine_code: &str,
        mode: DeactivationMode,
    ) -> Result<()> {
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct Deactivate<'a> {
            product_id: u64,
            key: &'a str,
            machine_code: &'a str,
            floating: bool,
        }
        let params = Deactivate {
            product_id,
            key: license_key,
            machine_code,
            floating: mode == DeactivationMode::Floating,
        };
        self.client
            .action("key/Deactivate", &self.access_token, &params)
            .await
    }

    /// Retrieves a signed license without registering a machine or acquiring a seat.
    /// GetKey can return a blocked license. Check `block` before granting access.
    pub async fn get_key(&self, product_id: u64, license_key: &str) -> Result<LicenseKey> {
        let params = KeyActivateParams::builder()
            .product_id(product_id)
            .key(license_key)
            .build()?;
        self.request("key/GetKey", params).await
    }

    async fn request(&self, method: &str, mut params: KeyActivateParams) -> Result<LicenseKey> {
        params.sign_with(&self.public_key);
        let response = self
            .client
            .post::<LicenseResponse>(method, &self.access_token, &params)
            .await?;
        response
            .into_license(Some(&self.public_key))?
            .for_request(params.product_id, &params.key)
    }
}
