//! License models, request parameters, and signed license files.

use std::net::IpAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD};
use derive_builder::Builder;
use serde::{Deserialize, Deserializer, Serialize};

use crate::client::ApiResponse;
use crate::{Error, Result, Timestamp};

mod customer_licenses;
mod requests;
pub use customer_licenses::*;
pub use requests::{
    DataObjectOwner, DataObjectSelector, DeactivationMode, NewDataObject, RegisterEvent,
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LicenseKey {
    #[serde(alias = "ProductId")]
    pub product_id: u64,
    #[serde(alias = "ID", alias = "Id", default, deserialize_with = "optional_id")]
    pub id: Option<u64>,
    #[serde(alias = "Key")]
    pub key: Option<String>,
    #[serde(alias = "Created")]
    pub created: Timestamp,
    #[serde(alias = "Expires")]
    pub expires: Timestamp,
    #[serde(alias = "Period")]
    pub period: u64,
    #[serde(alias = "F1", alias = "f1")]
    pub feature1: bool,
    #[serde(alias = "F2", alias = "f2")]
    pub feature2: bool,
    #[serde(alias = "F3", alias = "f3")]
    pub feature3: bool,
    #[serde(alias = "F4", alias = "f4")]
    pub feature4: bool,
    #[serde(alias = "F5", alias = "f5")]
    pub feature5: bool,
    #[serde(alias = "F6", alias = "f6")]
    pub feature6: bool,
    #[serde(alias = "F7", alias = "f7")]
    pub feature7: bool,
    #[serde(alias = "F8", alias = "f8")]
    pub feature8: bool,
    #[serde(alias = "Notes")]
    pub notes: Option<String>,
    #[serde(alias = "Block")]
    pub block: bool,
    #[serde(alias = "GlobalId", default, deserialize_with = "optional_id")]
    pub global_id: Option<u64>,
    #[serde(alias = "Customer")]
    pub customer: Option<Customer>,
    #[serde(
        alias = "ActivatedMachines",
        default,
        deserialize_with = "activation_list"
    )]
    pub activated_machines: Vec<ActivatedMachine>,
    #[serde(alias = "TrialActivation")]
    pub trial_activation: bool,
    #[serde(alias = "MaxNoOfMachines")]
    pub max_no_of_machines: Option<i64>,
    #[serde(alias = "AllowedMachines")]
    pub allowed_machines: Option<String>,
    #[serde(alias = "DataObjects", default, deserialize_with = "data_object_list")]
    pub data_objects: Vec<DataObject>,
    #[serde(alias = "SignDate")]
    pub sign_date: Timestamp,
    #[serde(alias = "Signature")]
    pub signature: Option<String>,

    #[serde(skip, default)]
    license_key_bytes: Vec<u8>,
    #[serde(skip, default)]
    signature_bytes: Vec<u8>,
    #[serde(skip)]
    response_metadata: Option<serde_json::Value>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ActivatedMachine {
    #[serde(alias = "Mid", deserialize_with = "nullable_string")]
    pub mid: String,
    /// Absent when the account does not store IP addresses.
    #[serde(alias = "IP", default, deserialize_with = "optional_ip")]
    pub ip: Option<IpAddr>,
    #[serde(alias = "Time")]
    pub time: Timestamp,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Customer {
    #[serde(alias = "Id")]
    pub id: u64,
    #[serde(alias = "Name", default, deserialize_with = "nullable_string")]
    pub name: String,
    #[serde(alias = "Email", default, deserialize_with = "nullable_string")]
    pub email: String,
    #[serde(alias = "CompanyName", default, deserialize_with = "nullable_string")]
    pub company_name: String,
    #[serde(alias = "Created")]
    pub created: Timestamp,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataObject {
    #[serde(alias = "Id", alias = "ID")]
    pub id: u64,
    #[serde(alias = "Name", default, deserialize_with = "nullable_string")]
    pub name: String,
    #[serde(alias = "StringValue", default, deserialize_with = "nullable_string")]
    pub string_value: String,
    #[serde(alias = "IntValue")]
    pub int_value: i32,
}

// The API uses -1 for an ID hidden by the access token.
fn optional_id<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<Option<u64>, D::Error> {
    let Some(number) = Option::<serde_json::Number>::deserialize(input)? else {
        return Ok(None);
    };
    if number.as_i64() == Some(-1) {
        return Ok(None);
    }
    number
        .as_u64()
        .map(Some)
        .ok_or_else(|| serde::de::Error::custom("invalid license ID"))
}

fn optional_ip<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<IpAddr>, D::Error> {
    Option::<String>::deserialize(input)?
        .filter(|ip| !ip.is_empty())
        .map(|ip| ip.parse().map_err(serde::de::Error::custom))
        .transpose()
}

fn nullable_string<'de, D: Deserializer<'de>>(input: D) -> std::result::Result<String, D::Error> {
    Ok(Option::<String>::deserialize(input)?.unwrap_or_default())
}

// A restricted machine list can contain a single null entry when no device matches.
fn activation_list<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<Vec<ActivatedMachine>, D::Error> {
    Ok(Option::<Vec<Option<ActivatedMachine>>>::deserialize(input)?
        .unwrap_or_default()
        .into_iter()
        .flatten()
        .collect())
}

fn data_object_list<'de, D: Deserializer<'de>>(
    input: D,
) -> std::result::Result<Vec<DataObject>, D::Error> {
    Ok(Option::<Vec<DataObject>>::deserialize(input)?.unwrap_or_default())
}

pub type IntervalInSecs = u64;

#[derive(Debug, Clone, Serialize, Builder)]
#[serde(rename_all = "PascalCase")]
#[builder(build_fn(error = "Error"))]
pub struct KeyActivateParams {
    #[builder(setter(into))]
    pub product_id: u64,
    #[builder(setter(into))]
    pub key: String,
    #[builder(setter(into, strip_option), default)]
    pub sign: Option<bool>,
    #[builder(setter(into, strip_option), default)]
    pub machine_code: Option<String>,
    #[builder(setter(into, strip_option), default)]
    pub friendly_name: Option<String>,
    #[builder(setter(into, strip_option), default)]
    pub fields_to_return: Option<u64>,
    #[builder(setter(skip), default = 1)]
    sign_method: u64,
    #[builder(setter(into, strip_option), default)]
    pub metadata: Option<bool>,
    #[builder(setter(into, strip_option), default)]
    pub floating_time_interval: Option<IntervalInSecs>,
    #[builder(setter(into, strip_option), default)]
    pub max_overdraft: Option<u64>,
    #[builder(setter(into, strip_option), default)]
    #[serde(rename = "OSInfo")]
    pub os_info: Option<String>,
    #[builder(setter(into, strip_option), default)]
    pub model_version: Option<u64>,
    #[serde(rename = "v")]
    #[builder(setter(into, strip_option), default)]
    pub method_version: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RsaKeyValue {
    pub modulus: String,
    pub exponent: String,
}

pub type PublicKey = openssl::pkey::PKey<openssl::pkey::Public>;

impl LicenseKey {
    /// Returns the first data object with this exact, case-sensitive name in the license.
    pub fn data_object(&self, name: &str) -> Option<&DataObject> {
        self.data_objects.iter().find(|object| object.name == name)
    }

    /// Converts the stored Unix expiry timestamp to the platform's system time.
    pub fn expires_at(&self) -> Result<SystemTime> {
        UNIX_EPOCH
            .checked_add(Duration::from_secs(self.expires))
            .ok_or_else(|| {
                Error::Custom("license expiry is outside the platform's SystemTime range".into())
            })
    }

    /// Checks the signature of the original response returned by the server.
    pub fn has_valid_signature(
        &self,
        public_key: impl TryInto<PublicKey, Error = Error>,
    ) -> Result<bool> {
        verify_signature(
            &self.license_key_bytes,
            &self.signature_bytes,
            &public_key.try_into()?,
        )
    }

    /// Saves the original signed payload in the string-signature format shared by the SDKs.
    /// Changes to the model fields do not change the saved payload.
    pub fn save_as_string(&self) -> Result<String> {
        if self.license_key_bytes.is_empty() || self.signature_bytes.is_empty() {
            return Err(Error::MissingSignature);
        }
        let mut response = serde_json::json!({
            "licenseKey": STANDARD.encode(&self.license_key_bytes),
            "signature": STANDARD.encode(&self.signature_bytes),
            "result": 0,
            "message": ""
        });
        if let Some(metadata) = &self.response_metadata {
            response["metadata"] = metadata.clone();
        }
        Ok(response.to_string())
    }

    /// Loads a signed response from Rust, Python or .NET (SignMethod=1).
    /// Supply a maximum signature age to limit offline use. License expiry is a separate policy.
    pub fn load_from_string(
        rsa_public_key: &str,
        saved: &str,
        max_age: Option<Duration>,
    ) -> Result<Self> {
        let response: KeyActivateResponse = serde_json::from_str(saved)?;
        let public_key = RsaKeyValue::from_xml_str(rsa_public_key)?.try_into()?;
        let license = response.into_license(Some(&public_key))?;
        if let Some(max_age) = max_age {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| Error::SignatureAge)?;
            license.check_signature_age(now, max_age)?;
        }
        Ok(license)
    }

    fn check_signature_age(&self, now: Duration, max_age: Duration) -> Result<()> {
        let age = now
            .checked_sub(Duration::from_secs(self.sign_date))
            .ok_or(Error::SignatureAge)?;
        if age > max_age {
            return Err(Error::SignatureAge);
        }
        Ok(())
    }

    /// Checks a node-locked activation against the application's device ID.
    /// Use this for licenses with Maximum Number of Machines greater than zero.
    pub fn is_on_right_machine(&self, machine_code: &str) -> bool {
        // Restricted responses can hide the machine limit while returning this device.
        !machine_code.is_empty()
            && self
                .activated_machines
                .iter()
                .any(|machine| machine.mid == machine_code)
    }
}

fn verify_signature(data: &[u8], signature: &[u8], public_key: &PublicKey) -> Result<bool> {
    if signature.is_empty() || data.is_empty() {
        return Ok(false);
    }
    let mut verifier =
        openssl::sign::Verifier::new(openssl::hash::MessageDigest::sha256(), public_key)?;
    verifier.update(data)?;
    Ok(verifier.verify(signature)?)
}

impl TryFrom<KeyActivateResponse> for LicenseKey {
    type Error = Error;

    fn try_from(value: KeyActivateResponse) -> Result<Self> {
        value.into_license(None)
    }
}

impl KeyActivateResponse {
    fn into_license(self, public_key: Option<&PublicKey>) -> Result<LicenseKey> {
        self.0.into_result()?.into_license(public_key)
    }
}

impl LicenseResponse {
    pub(crate) fn into_license(self, public_key: Option<&PublicKey>) -> Result<LicenseKey> {
        match self.license_key {
            None => Err(Error::Custom(
                "licenseKey field is required for success result".into(),
            )),
            Some(LicenseKeyResponse::Json(license)) if public_key.is_none() => Ok(license),
            Some(LicenseKeyResponse::Json(_)) => Err(Error::MissingSignature),
            Some(LicenseKeyResponse::Base64(encoded)) => {
                let data = STANDARD.decode(encoded)?;
                let signature = STANDARD.decode(self.signature.unwrap_or_default())?;
                if let Some(public_key) = public_key {
                    if signature.is_empty() {
                        return Err(Error::MissingSignature);
                    }
                    if !verify_signature(&data, &signature, public_key)? {
                        return Err(Error::InvalidSignature);
                    }
                }
                let mut license: LicenseKey = serde_json::from_slice(&data)?;
                license.license_key_bytes = data;
                license.signature_bytes = signature;
                license.response_metadata = self.metadata;
                Ok(license)
            }
        }
    }
}

impl RsaKeyValue {
    pub fn from_xml_str(input: &str) -> Result<Self> {
        Ok(serde_xml_rs::from_str(input)?)
    }
}

impl TryFrom<RsaKeyValue> for PublicKey {
    type Error = Error;

    fn try_from(value: RsaKeyValue) -> std::result::Result<Self, Self::Error> {
        let modulus_decoded = STANDARD.decode(&value.modulus)?;
        let exponent_decoded = STANDARD.decode(&value.exponent)?;

        let modulus = openssl::bn::BigNum::from_slice(&modulus_decoded)?;
        let exponent = openssl::bn::BigNum::from_slice(&exponent_decoded)?;

        let keypair = openssl::rsa::Rsa::from_public_components(modulus, exponent)?;
        Ok(openssl::pkey::PKey::from_rsa(keypair)?)
    }
}

impl KeyActivateParams {
    pub fn builder() -> KeyActivateParamsBuilder {
        KeyActivateParamsBuilder::default()
    }
}

#[derive(Debug, Deserialize)]
#[serde(transparent)]
pub struct KeyActivateResponse(ApiResponse<LicenseResponse>);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct LicenseResponse {
    #[serde(alias = "LicenseKey")]
    license_key: Option<LicenseKeyResponse>,
    #[serde(alias = "Signature")]
    signature: Option<String>,
    #[serde(alias = "Metadata")]
    metadata: Option<serde_json::Value>,
}

#[allow(clippy::large_enum_variant)]
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", untagged)]
enum LicenseKeyResponse {
    Json(LicenseKey),
    Base64(String),
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::client::TokenizedParams;

    #[test]
    fn signature_age_includes_the_boundary_and_rejects_future_dates() {
        let license = LicenseKey::load_from_string(
            include_str!("../examples/data/public-key.xml"),
            include_str!("../examples/data/license.skm"),
            None,
        )
        .unwrap();
        let signed_at = Duration::from_secs(license.sign_date);
        let window = Duration::from_secs(60);
        assert!(
            license
                .check_signature_age(signed_at + window, window)
                .is_ok()
        );
        assert!(
            license
                .check_signature_age(signed_at + window + Duration::from_secs(1), window)
                .is_err()
        );
        assert!(
            license
                .check_signature_age(signed_at - Duration::from_secs(1), window)
                .is_err()
        );
    }

    #[test]
    fn test_deser_if_sign_method_one() {
        // given
        let input = r#"{"licenseKey":"eyJQcm9kdWN0SWQiOjMsIklEIjo2LCJLZXkiOiJHT1hHWi1WQUNLRS1TUUJZRS1CUlhVUCIsIkNyZWF0ZWQiOiIyMDE0LTAxLTAyVDAwOjAwOjAwIiwiRXhwaXJlcyI6IjIwMTQtMDItMTZUMDA6MDA6MDAiLCJQZXJpb2QiOjQ1LCJGMSI6dHJ1ZSwiRjIiOnRydWUsIkYzIjpmYWxzZSwiRjQiOmZhbHNlLCJGNSI6ZmFsc2UsIkY2IjpmYWxzZSwiRjciOmZhbHNlLCJGOCI6ZmFsc2UsIk5vdGVzIjoidG8gU2NvdCIsIkJsb2NrIjpmYWxzZSwiR2xvYmFsSWQiOjEwMDksIkN1c3RvbWVyIjp7IklkIjoyNywiTmFtZSI6ImN1c3RvbWVyIiwiRW1haWwiOiJhcnRlbUBhcnRlbWxvcy5uZXQiLCJDb21wYW55TmFtZSI6InRlc3QiLCJDcmVhdGVkIjoiMjAxNi0wMS0wNFQxOTo0OTowOS4zMDcifSwiQWN0aXZhdGVkTWFjaGluZXMiOltdLCJUcmlhbEFjdGl2YXRpb24iOmZhbHNlLCJNYXhOb09mTWFjaGluZXMiOi0xLCJBbGxvd2VkTWFjaGluZXMiOm51bGwsIkRhdGFPYmplY3RzIjpbXSwiU2lnbkRhdGUiOiIyMDE3LTA0LTE0VDE0OjE1OjM4IiwiU2lnbmF0dXJlIjpudWxsfQ==","signature":"fVhV2revZTug1HtYcLkSEEMCPk0AkaBWBl4cRYOXlOpHR5S7xNtcY9o+wXRuauNXzGXh5LQcT8Ybo1HJ1LFp3z7sEfoDZZHfckbKbeSOTi+ercuqH26nWdvD2wgKsJsU0Rx6iClyKezNS36azriubdxcVabClFawn65GHexw14AeQlGU1jreAs0N57Dw/jwuBPXGfId64V8daOozVJQFhJVA6B1ZSu01FfxuBQxn2kj+UhjRGMp79JasCu2h1V5End66IHf0jlbgfsRDlWGfik1oK1LhFfkVV9rURSWiINhh1rZn1NM4ELHr/ASXUj1P1PdrtPadobDO+eXDUZhBHQ==","result":0,"message":""}"#;

        // when
        let parsed = serde_json::from_str::<KeyActivateResponse>(input);

        // then
        assert!(parsed.is_ok());
    }

    #[test]
    fn test_deser_error() {
        // given
        let input = r#"{"result":1,"message":"Unable to authenticate."}"#;

        // when
        let parsed: Result<LicenseKey> = serde_json::from_str::<KeyActivateResponse>(input)
            .unwrap()
            .try_into();

        // then
        assert!(
            matches!(parsed, Err(Error::Api(message)) if message.eq("Unable to authenticate."))
        );
    }

    #[test]
    fn test_key_activate_params_ser_minimal() {
        // given
        let params = KeyActivateParams::builder()
            .product_id(1u64)
            .key("key")
            .build()
            .unwrap();

        let params = TokenizedParams {
            token: "TOKEN",
            params,
        };

        // when
        let url = serde_urlencoded::to_string(&params);

        // then
        assert_eq!(
            url,
            Ok("token=TOKEN&ProductId=1&Key=key&SignMethod=1".to_string())
        );
    }

    #[test]
    fn test_key_activate_params_ser() {
        // given
        let params = KeyActivateParams::builder()
            .product_id(1u64)
            .key("key")
            .sign(true)
            .max_overdraft(4u64)
            .machine_code("code")
            .build()
            .unwrap();

        let params = TokenizedParams {
            token: "TOKEN",
            params,
        };

        // when
        let url = serde_urlencoded::to_string(&params);

        // then
        assert_eq!(
            url,
            Ok(
                "token=TOKEN&ProductId=1&Key=key&Sign=true&MachineCode=code&SignMethod=1&MaxOverdraft=4"
                    .to_string()
            )
        );
    }
}
