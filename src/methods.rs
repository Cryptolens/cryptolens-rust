//! Web API methods for license keys, customers, data objects, and usage analytics.

use serde::Serialize;

use crate::models::{KeyActivateParams, LicenseKey, LicenseResponse, PublicKey, RsaKeyValue};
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

/// License-key methods. Reuse this handle to share the HTTP client and parsed RSA public key.
pub struct Key {
    client: Client,
    access_token: String,
    public_key: PublicKey,
}

impl Key {
    pub fn new(access_token: impl Into<String>, rsa_public_key: &str) -> Result<Self> {
        Self::with_client(Client::new(), access_token, rsa_public_key)
    }

    /// Uses an existing HTTP client, for example one configured with a proxy.
    pub fn with_client(
        client: Client,
        access_token: impl Into<String>,
        rsa_public_key: &str,
    ) -> Result<Self> {
        Ok(Self {
            client,
            access_token: access_token.into(),
            public_key: RsaKeyValue::from_xml_str(rsa_public_key)?.try_into()?,
        })
    }

    /// Activates a key and checks the signed response against the requested product.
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
    pub async fn activate_with_params(&self, mut params: KeyActivateParams) -> Result<LicenseKey> {
        params.sign = Some(true);
        params.model_version.get_or_insert(3);
        self.request("key/Activate", params.product_id, &params.key, &params)
            .await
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
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct GetKeyParams<'a> {
            product_id: u64,
            key: &'a str,
            sign: bool,
            sign_method: u8,
            model_version: u8,
        }
        let params = GetKeyParams {
            product_id,
            key: license_key,
            sign: true,
            sign_method: 1,
            model_version: 3,
        };
        self.request("key/GetKey", product_id, license_key, &params)
            .await
    }

    async fn request(
        &self,
        method: &str,
        product_id: u64,
        requested_key: &str,
        params: &impl Serialize,
    ) -> Result<LicenseKey> {
        let response = self
            .client
            .post::<LicenseResponse>(method, &self.access_token, params)
            .await?;
        let license = response.into_license(Some(&self.public_key))?;
        if license.product_id != product_id {
            return Err(Error::ProductMismatch);
        }
        // A field-restricted access token can hide the license-key string.
        if license
            .key
            .as_ref()
            .is_some_and(|key| !key.eq_ignore_ascii_case(requested_key))
        {
            return Err(Error::LicenseKeyMismatch);
        }
        Ok(license)
    }
}
