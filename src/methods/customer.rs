use serde::{Deserialize, Serialize};

use crate::models::{CustomerLicense, CustomerLicenseOptions, CustomerLicenses};
use crate::{Client, Error, Result};

/// Looks up the licenses assigned to a customer across products.
pub struct Customer {
    client: Client,
    access_token: String,
}

#[derive(Serialize)]
#[serde(untagged, rename_all_fields = "PascalCase")]
enum Lookup<'a> {
    Id { customer_id: u64 },
    Secret { secret: &'a str },
}

impl Customer {
    pub fn new(access_token: impl Into<String>) -> Self {
        Self::with_client(Client::new(), access_token)
    }

    pub fn with_client(client: Client, access_token: impl Into<String>) -> Self {
        Self {
            client,
            access_token: access_token.into(),
        }
    }

    /// Lists licenses by customer ID. Requires GetCustomerLicenses permission.
    pub async fn get_customer_licenses(
        &self,
        customer_id: u64,
        options: CustomerLicenseOptions,
    ) -> Result<CustomerLicenses> {
        self.list(Lookup::Id { customer_id }, options).await
    }

    /// Lists licenses using the supplied customer secret. Requires GetCustomerLicensesBySecret permission.
    pub async fn get_customer_licenses_by_secret(
        &self,
        secret: &str,
        options: CustomerLicenseOptions,
    ) -> Result<CustomerLicenses> {
        self.list(Lookup::Secret { secret }, options).await
    }

    async fn list(
        &self,
        lookup: Lookup<'_>,
        options: CustomerLicenseOptions,
    ) -> Result<CustomerLicenses> {
        #[derive(Serialize)]
        #[serde(rename_all = "PascalCase")]
        struct Request<'a> {
            #[serde(flatten)]
            lookup: Lookup<'a>,
            #[serde(flatten)]
            options: CustomerLicenseOptions,
            model_version: u8,
        }

        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Response {
            license_keys: Option<Vec<CustomerLicense>>,
            metadata: Option<serde_json::Value>,
        }

        let method = match lookup {
            Lookup::Id { .. } => "customer/GetCustomerLicenses",
            Lookup::Secret { .. } => "customer/GetCustomerLicensesBySecret",
        };
        // Version 1 supports the lightweight list. Version 3 includes floating device details.
        let request = Request {
            lookup,
            options,
            model_version: if options.detailed { 3 } else { 1 },
        };
        let response: Response = self
            .client
            .post(method, &self.access_token, &request)
            .await?;
        let license_keys = response.license_keys.ok_or_else(|| {
            Error::Custom("customer license response is missing licenseKeys".into())
        })?;
        if options.metadata && response.metadata.is_none() {
            return Err(Error::Custom(
                "customer license response is missing requested metadata".into(),
            ));
        }
        // JSON object keys are strings. Decode the global IDs with the JSON map-key deserializer.
        let metadata = response.metadata.map(serde_json::from_value).transpose()?;
        Ok(CustomerLicenses {
            license_keys,
            metadata,
        })
    }
}
