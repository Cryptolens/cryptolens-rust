use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{DataObject, nullable_string};

/// Both customer lookups return basic license records by default.
#[derive(Clone, Copy, Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CustomerLicenseOptions {
    /// Include customer information, device registrations, and data objects.
    pub detailed: bool,
    /// Include activation counts and license status, keyed by global license ID.
    pub metadata: bool,
}

#[derive(Debug)]
pub struct CustomerLicenses {
    pub license_keys: Vec<CustomerLicense>,
    pub metadata: Option<BTreeMap<u64, CustomerLicenseMetadata>>,
}

/// An unsigned listing entry. Call Key::activate or Key::get_key to verify the selected license.
/// The customer API returns dates as ISO 8601 strings.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomerLicense {
    pub product_id: u64,
    #[serde(alias = "ID")]
    pub id: i32,
    pub global_id: u64,
    pub key: String,
    pub created: String,
    pub expires: String,
    pub period: i32,
    #[serde(rename = "f1")]
    pub feature1: bool,
    #[serde(rename = "f2")]
    pub feature2: bool,
    #[serde(rename = "f3")]
    pub feature3: bool,
    #[serde(rename = "f4")]
    pub feature4: bool,
    #[serde(rename = "f5")]
    pub feature5: bool,
    #[serde(rename = "f6")]
    pub feature6: bool,
    #[serde(rename = "f7")]
    pub feature7: bool,
    #[serde(rename = "f8")]
    pub feature8: bool,
    pub block: bool,
    #[serde(default, deserialize_with = "nullable_string")]
    pub notes: String,
    pub customer: Option<ListedCustomer>,
    pub activated_machines: Option<Vec<CustomerLicenseMachine>>,
    pub data_objects: Option<Vec<DataObject>>,
    pub max_no_of_machines: Option<i32>,
    pub allowed_machines: Option<String>,
    pub trial_activation: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListedCustomer {
    pub id: u64,
    pub name: Option<String>,
    pub email: Option<String>,
    pub company_name: Option<String>,
    pub created: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomerLicenseMachine {
    #[serde(default, deserialize_with = "nullable_string")]
    pub mid: String,
    pub ip: Option<String>,
    pub time: Option<String>,
    pub friendly_name: Option<String>,
    pub floating_expires: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomerLicenseMetadata {
    pub activated_machines: u32,
    pub license_status: CustomerLicenseStatus,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CustomerLicenseStatus {
    pub is_valid: bool,
    /// The API returns 0 for none, 1 for expired, and 2 for blocked.
    pub reason_for_invalidity: i32,
    pub trial: bool,
    pub time_limited: bool,
    pub time_left: i32,
}
