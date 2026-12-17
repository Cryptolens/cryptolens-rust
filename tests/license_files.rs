use std::time::{Duration, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::STANDARD};
use cryptolens::{Error, KeyActivateResponse, RsaKeyValue, models::LicenseKey};
use serde_json::{Value, json};

const PUBLIC_KEY: &str = include_str!("../examples/data/public-key.xml");
const SIGNED_RESPONSE: &str = include_str!("../examples/data/license.skm");

fn response() -> Value {
    serde_json::from_str(SIGNED_RESPONSE).unwrap()
}

fn signed_payload() -> Value {
    let bytes = STANDARD
        .decode(response()["licenseKey"].as_str().unwrap())
        .unwrap();
    serde_json::from_slice(&bytes).unwrap()
}

#[test]
fn preserves_the_original_signed_payload_across_sdk_formats() {
    let original = response();
    let dotnet = json!({
        "LicenseKey": original["licenseKey"], "Signature": original["signature"],
        "Result": 0, "Message": null, "Metadata": { "sample": 1 }
    });
    let mut license = LicenseKey::load_from_string(PUBLIC_KEY, &dotnet.to_string(), None).unwrap();
    assert_eq!(license.id, Some(4));
    license.product_id = 1;

    let saved = license.save_as_string().unwrap();
    let envelope: Value = serde_json::from_str(&saved).unwrap();
    assert_eq!(envelope["licenseKey"], original["licenseKey"]);
    assert_eq!(envelope["signature"], original["signature"]);
    assert_eq!(envelope["metadata"], dotnet["Metadata"]);
    let reloaded = LicenseKey::load_from_string(PUBLIC_KEY, &saved, None).unwrap();
    assert_eq!(reloaded.product_id, 3646);
}

#[test]
fn offline_load_requires_a_successful_result_and_a_valid_signature() {
    let mut saved = response();
    saved["result"] = json!(1);
    saved["message"] = json!("Access denied.");
    assert!(
        matches!(LicenseKey::load_from_string(PUBLIC_KEY, &saved.to_string(), None),
        Err(Error::Api(message)) if message == "Access denied.")
    );

    let mut saved = response();
    let mut signature = STANDARD
        .decode(saved["signature"].as_str().unwrap())
        .unwrap();
    signature[0] ^= 1;
    saved["signature"] = json!(STANDARD.encode(signature));
    assert!(matches!(
        LicenseKey::load_from_string(PUBLIC_KEY, &saved.to_string(), None),
        Err(Error::InvalidSignature)
    ));
    saved["signature"] = Value::Null;
    assert!(matches!(
        LicenseKey::load_from_string(PUBLIC_KEY, &saved.to_string(), None),
        Err(Error::MissingSignature)
    ));

    saved["licenseKey"] = signed_payload();
    assert!(matches!(
        LicenseKey::load_from_string(PUBLIC_KEY, &saved.to_string(), None),
        Err(Error::MissingSignature)
    ));
    let unsigned: LicenseKey = serde_json::from_value(signed_payload()).unwrap();
    assert!(matches!(
        unsigned.save_as_string(),
        Err(Error::MissingSignature)
    ));
    assert!(LicenseKey::load_from_string("invalid XML", SIGNED_RESPONSE, None).is_err());
}

#[test]
fn explicit_signature_check_accepts_only_the_matching_signature() {
    let public_key = || RsaKeyValue::from_xml_str(PUBLIC_KEY).unwrap();
    let original = LicenseKey::load_from_string(PUBLIC_KEY, SIGNED_RESPONSE, None).unwrap();
    assert!(original.has_valid_signature(public_key()).unwrap());

    let mut altered = response();
    let mut signature = STANDARD
        .decode(altered["signature"].as_str().unwrap())
        .unwrap();
    signature[0] ^= 1;
    altered["signature"] = json!(STANDARD.encode(signature));
    let unchecked: KeyActivateResponse = serde_json::from_value(altered).unwrap();
    let license = LicenseKey::try_from(unchecked).unwrap();
    assert!(!license.has_valid_signature(public_key()).unwrap());

    let unsigned: LicenseKey = serde_json::from_value(signed_payload()).unwrap();
    assert!(!unsigned.has_valid_signature(public_key()).unwrap());
}

#[cfg(any(target_os = "windows", target_os = "linux", target_os = "macos"))]
#[test]
fn machine_code_is_stable_and_is_a_lowercase_sha256_digest() {
    let first = cryptolens::helpers::get_machine_code().unwrap();
    let second = cryptolens::helpers::get_machine_code().unwrap();
    assert!(first == second, "The machine code changed between calls");
    assert_eq!(first.len(), 64);
    assert!(
        first
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    );
}

#[test]
fn enforces_maximum_age_on_a_saved_response() {
    assert!(matches!(
        LicenseKey::load_from_string(PUBLIC_KEY, SIGNED_RESPONSE, Some(Duration::ZERO)),
        Err(Error::SignatureAge)
    ));
}

#[test]
fn reads_expiry_and_finds_exact_names_in_license_data() {
    let mut license = LicenseKey::load_from_string(PUBLIC_KEY, SIGNED_RESPONSE, None).unwrap();
    assert_eq!(
        license
            .expires_at()
            .unwrap()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        license.expires
    );
    license.expires = 0;
    assert_eq!(license.expires_at().unwrap(), UNIX_EPOCH);
    license.expires = u64::MAX;
    assert!(license.expires_at().is_err());

    let mut fields = signed_payload();
    fields["DataObjects"] = json!([
        {"Id": 1, "Name": "projects", "IntValue": 4, "StringValue": null},
        {"Id": 2, "Name": "projects", "IntValue": 8, "StringValue": "other"},
        {"Id": 3, "Name": null, "IntValue": 0, "StringValue": null}
    ]);
    let license: LicenseKey = serde_json::from_value(fields).unwrap();
    assert_eq!(license.data_object("projects").unwrap().int_value, 4);
    assert!(license.data_object("Projects").is_none());
    assert!(license.data_object("missing").is_none());
}

#[test]
fn accepts_restricted_ids_private_ip_addresses_and_signed_data_values() {
    let mut data = signed_payload();
    data["ID"] = json!(-1);
    data["GlobalId"] = json!(-1);
    data["ActivatedMachines"][0]["IP"] = json!("");
    data["ActivatedMachines"]
        .as_array_mut()
        .unwrap()
        .push(Value::Null);
    data["DataObjects"] = json!([{"Id":1, "Name":"offset", "StringValue":"", "IntValue":-1}]);
    let license: LicenseKey = serde_json::from_value(data.clone()).unwrap();
    assert_eq!(license.id, None);
    assert_eq!(license.global_id, None);
    assert_eq!(license.activated_machines.len(), 2);
    assert_eq!(license.activated_machines[0].ip, None);
    assert_eq!(license.data_objects[0].int_value, -1);

    data["MaxNoOfMachines"] = json!(0);
    data["DataObjects"] = Value::Null;
    let restricted: LicenseKey = serde_json::from_value(data.clone()).unwrap();
    assert!(restricted.is_on_right_machine("289jf2afs3"));
    assert!(restricted.data_objects.is_empty());

    data["ActivatedMachines"] = Value::Null;
    let unlimited: LicenseKey = serde_json::from_value(data).unwrap();
    assert!(!unlimited.is_on_right_machine("289jf2afs3"));
}

#[test]
fn offline_identity_is_checked_without_changing_the_signed_key() {
    let load = |id, key| LicenseKey::load_for_key(PUBLIC_KEY, SIGNED_RESPONSE, id, key, None);
    let license = load(3646, "mpdwy-pqaow-fksch-sgaau").unwrap();
    assert_eq!(license.key.as_deref(), Some("MPDWY-PQAOW-FKSCH-SGAAU"));
    assert!(matches!(
        load(1, "MPDWY-PQAOW-FKSCH-SGAAU"),
        Err(Error::ProductMismatch)
    ));
    let wrong_key = load(3646, "wrong");
    assert!(matches!(wrong_key, Err(Error::LicenseKeyMismatch)));
}

#[test]
fn invalid_keys_and_server_urls_fail_before_activation() {
    use cryptolens::{Client, methods::Key};

    let invalid = "<RSAKeyValue><Modulus>AQ==</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";
    assert!(Key::new("demo", invalid).is_err());
    assert!(Key::new("demo", "invalid key").is_err());
    assert!(Key::new("demo", &format!("\u{feff}  {PUBLIC_KEY}")).is_ok());
    for url in ["file:///tmp", "https://user@host", "https://host/?x=1"] {
        assert!(Client::new().with_server_url(url).is_err());
    }
}

#[cfg(not(feature = "ml-dsa"))]
#[test]
fn disabled_ml_dsa_reports_the_required_feature() {
    let result = cryptolens::methods::Key::new("demo", include_str!("data/ml-dsa-44.pub"));
    assert!(matches!(result, Err(Error::Custom(message)) if message.contains("ml-dsa")));
}
