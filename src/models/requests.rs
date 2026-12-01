use serde::Serialize;

/// Selects the registration to release when deactivating a license.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeactivationMode {
    NodeLocked,
    Floating,
}

/// Initial values for a new data object.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct NewDataObject<'a> {
    pub name: &'a str,
    pub string_value: &'a str,
    pub int_value: i32,
    pub check_for_duplicates: bool,
}

/// Owner used by the administrative add and list endpoints.
#[derive(Clone, Copy, Debug)]
pub enum DataObjectOwner {
    Account,
    Product(u64),
    /// The license's global ID ([`LicenseKey::global_id`](super::LicenseKey::global_id)).
    License(u64),
}

/// An object ID or a unique name on the license. Methods also accept a `u64` or `&str` directly.
#[derive(Clone, Copy, Debug, Serialize)]
pub enum DataObjectSelector<'a> {
    Id(u64),
    Name(&'a str),
}

impl From<u64> for DataObjectSelector<'_> {
    fn from(id: u64) -> Self {
        Self::Id(id)
    }
}

impl<'a> From<&'a str> for DataObjectSelector<'a> {
    fn from(name: &'a str) -> Self {
        Self::Name(name)
    }
}

/// A single usage event. Supply both `product_id` and `key` to associate it with
/// a license. Standalone events can omit both.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct RegisterEvent<'a> {
    pub product_id: Option<u64>,
    pub key: Option<&'a str>,
    pub machine_code: Option<&'a str>,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub feature_name: &'a str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub event_name: &'a str,
    /// For a monetary event, the Web API represents 25.30 as 2530.
    pub value: Option<i32>,
    pub currency: Option<&'a str>,
    /// Additional event data, encoded as a JSON string.
    pub metadata: Option<&'a str>,
    /// A non-empty GUID. Reuse it only for retries of the same occurrence.
    pub client_event_id: Option<&'a str>,
}
