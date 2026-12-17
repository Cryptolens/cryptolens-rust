//! Run the full suite with `cargo test -- --include-ignored`.
//! See “Testing With a Sample License” in the README for credentials and permissions.

use std::{env, error::Error, fs, time::Duration};

use cryptolens::{
    Client, KeyActivateParams, RsaKeyValue,
    methods::{Analytics, Customer, Data, Key},
    models::{
        CustomerLicense, CustomerLicenseOptions, CustomerLicenses, DeactivationMode, LicenseKey,
        RegisterEvent,
    },
};
use serde::Deserialize;
use uuid::Uuid;

#[path = "live_sample/data_objects.rs"]
mod data_objects;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn http_builder() -> reqwest::ClientBuilder {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
}

struct Sample {
    token: String,
    product_id: u64,
    key: String,
}

fn required(name: &str) -> TestResult<String> {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| format!("Set {name} before running this sample test").into())
}

impl Sample {
    fn load() -> TestResult<Self> {
        let token = required("CRYPTOLENS_ACCESS_TOKEN")?;
        let product_id = required("CRYPTOLENS_PRODUCT_ID")?
            .parse::<i32>()
            .ok()
            .filter(|&id| id > 0)
            .ok_or("CRYPTOLENS_PRODUCT_ID must be a positive 32-bit integer")?;
        Ok(Self {
            token,
            product_id: product_id as u64,
            key: required("CRYPTOLENS_LICENSE_KEY")?,
        })
    }

    fn key_client(&self) -> TestResult<(Key, String)> {
        let path = required("CRYPTOLENS_PUBLIC_KEY_FILE")?;
        let xml = fs::read_to_string(path)
            .map_err(|err| format!("Could not read CRYPTOLENS_PUBLIC_KEY_FILE: {err}"))?;
        Ok((
            Key::with_client(http_builder().try_into()?, self.token.as_str(), &xml)?,
            xml,
        ))
    }

    fn verify_saved_license(&self, license: &LicenseKey, public_key: &str) -> TestResult {
        let saved = license.save_as_string()?;
        let verified = LicenseKey::load_from_string(public_key, &saved, None)?;
        assert_eq!(verified.product_id, self.product_id);
        if let Some(key) = verified.key {
            assert!(
                key.eq_ignore_ascii_case(&self.key),
                "Unexpected license key"
            );
        }
        Ok(())
    }

    fn listed_license<'a>(&self, result: &'a CustomerLicenses) -> TestResult<&'a CustomerLicense> {
        result
            .license_keys
            .iter()
            .find(|license| {
                license.product_id == self.product_id && license.key.eq_ignore_ascii_case(&self.key)
            })
            .ok_or_else(|| {
                "The customer lookup did not return the sample product and license key".into()
            })
    }
}

#[tokio::test]
#[ignore = "requires a sample license and GetKey permission"]
async fn get_key() -> TestResult {
    let sample = Sample::load()?;
    let (keys, xml) = sample.key_client()?;
    let license = keys.get_key(sample.product_id, &sample.key).await?;
    sample.verify_saved_license(&license, &xml)
}

#[tokio::test]
#[ignore = "registers and releases a test device with Activate, Deactivate, and GetKey permissions"]
async fn activate() -> TestResult {
    let sample = Sample::load()?;
    let (keys, xml) = sample.key_client()?;
    let before = keys.get_key(sample.product_id, &sample.key).await?;
    if before.max_no_of_machines.unwrap_or(0) <= 0 {
        return Err(
            "Deactivation requires a node-locked sample with a visible, positive machine limit"
                .into(),
        );
    }

    let device = format!("rust-sdk-{}", Uuid::new_v4());
    println!("Sample device for this activation and release: {device}");
    let activation = match keys
        .activate(sample.product_id, &sample.key, Some(&device))
        .await
    {
        Err(error @ cryptolens::Error::Api(_)) => return Err(error.into()),
        result => result,
    };
    // Check that GetKey exposes this device before using its absence as proof of release.
    let visible = if activation.is_ok() {
        keys.get_key(sample.product_id, &sample.key)
            .await
            .map(|license| license.is_on_right_machine(&device))
    } else {
        Ok(false)
    };
    // Release the generated device even if reading the activation or its confirmation failed.
    let release = keys
        .deactivate(
            sample.product_id,
            &sample.key,
            &device,
            DeactivationMode::NodeLocked,
        )
        .await;
    let license = activation?;
    release?;
    sample.verify_saved_license(&license, &xml)?;
    assert!(
        visible?,
        "GetKey did not show the test device before deactivation"
    );
    assert!(
        license.is_on_right_machine(&device),
        "The signed activation did not list the test device"
    );

    let after = keys.get_key(sample.product_id, &sample.key).await?;
    assert!(
        !after.is_on_right_machine(&device),
        "The test device is still registered after deactivation"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "checks out and releases a short floating seat using the older activation method"]
async fn legacy_activation_and_floating_release() -> TestResult {
    let sample = Sample::load()?;
    let (keys, xml) = sample.key_client()?;
    let before = keys.get_key(sample.product_id, &sample.key).await?;
    if before.max_no_of_machines.unwrap_or(0) <= 0 {
        return Err(
            "The sample license must have a positive machine limit for floating seats".into(),
        );
    }

    let device = format!("rust-sdk-float-{}", Uuid::new_v4().simple());
    let seat = format!("floating:{device}");
    let client = Client::try_from(http_builder())?;
    let params = KeyActivateParams::builder()
        .product_id(sample.product_id)
        .key(&sample.key)
        .machine_code(&device)
        .friendly_name("Rust SDK floating test")
        .floating_time_interval(120_u64)
        .model_version(3_u64)
        .sign(true)
        .build()?;

    let activation = client.key_activate(&sample.token, params).await;
    if let Err(error @ cryptolens::Error::Api(_)) = activation {
        return Err(error.into());
    }
    let checks: TestResult = async {
        let license = activation?;
        if !license.has_valid_signature(RsaKeyValue::from_xml_str(&xml)?)?
            || license.product_id != sample.product_id
            || !license.is_on_right_machine(&seat)
        {
            return Err(
                "The signed activation did not confirm the floating seat for this product".into(),
            );
        }
        let active = keys.get_key(sample.product_id, &sample.key).await?;
        if !active.is_on_right_machine(&seat) {
            return Err("GetKey did not show the checked-out floating seat".into());
        }
        Ok(())
    }
    .await;

    keys.deactivate(
        sample.product_id,
        &sample.key,
        &device,
        DeactivationMode::Floating,
    )
    .await
    .map_err(|error| format!("Could not release test seat {device}: {error}"))?;
    if keys
        .get_key(sample.product_id, &sample.key)
        .await?
        .is_on_right_machine(&seat)
    {
        return Err(format!("GetKey still shows released test seat {device}").into());
    }
    checks
}

#[tokio::test]
#[ignore = "looks up the signed license's customer with GetKey and GetCustomerLicenses permissions"]
async fn get_customer_licenses() -> TestResult {
    let sample = Sample::load()?;
    let (keys, _) = sample.key_client()?;
    let license = keys.get_key(sample.product_id, &sample.key).await?;
    let customer = license
        .customer
        .ok_or("The signed sample license must include its assigned customer")?;
    let result = Customer::with_client(http_builder().try_into()?, sample.token.as_str())
        .get_customer_licenses(customer.id, Default::default())
        .await?;
    sample.listed_license(&result)?;
    Ok(())
}

#[tokio::test]
#[ignore = "requires a sample customer secret and GetCustomerLicensesBySecret permission"]
async fn get_customer_licenses_by_secret() -> TestResult {
    let sample = Sample::load()?;
    let secret = required("CRYPTOLENS_CUSTOMER_SECRET")?;
    let options = CustomerLicenseOptions {
        detailed: true,
        metadata: true,
    };
    let result = Customer::with_client(http_builder().try_into()?, sample.token.as_str())
        .get_customer_licenses_by_secret(&secret, options)
        .await?;
    let license = sample.listed_license(&result)?;
    assert!(
        license.customer.is_some(),
        "The detailed entry is missing its customer"
    );
    assert!(
        result
            .metadata
            .as_ref()
            .is_some_and(|entries| entries.contains_key(&license.global_id)),
        "Missing metadata for the sample license"
    );
    Ok(())
}

#[tokio::test]
#[ignore = "requires a sample license and ListDataObjects permission"]
async fn list_data_objects() -> TestResult {
    let sample = Sample::load()?;
    let data = Data::with_client(http_builder().try_into()?, sample.token);
    let objects = data
        .list_key_data_objects(sample.product_id, &sample.key, None)
        .await?;
    if let Some(object) = objects.iter().find(|object| !object.name.is_empty()) {
        let matching = data
            .list_key_data_objects(sample.product_id, &sample.key, Some(&object.name))
            .await?;
        assert!(
            matching.iter().any(|candidate| candidate.id == object.id),
            "Listing by name did not return the sample data object"
        );
    }
    Ok(())
}

#[tokio::test]
#[ignore = "writes and reads a sample event with RegisterEvent and GetEvents permissions"]
async fn register_event() -> TestResult {
    let sample = Sample::load()?;

    let id = Uuid::new_v4().to_string();
    let metadata = serde_json::json!({ "rustSdkSample": id }).to_string();
    let event = RegisterEvent {
        product_id: Some(sample.product_id),
        key: Some(&sample.key),
        feature_name: "Rust SDK sample",
        event_name: "integration-test",
        client_event_id: Some(&id),
        metadata: Some(&metadata),
        ..Default::default()
    };

    println!("Sample client event ID: {id}");
    let analytics = Analytics::with_client(http_builder().try_into()?, sample.token.as_str());
    analytics.register_event(&event).await?;
    analytics.register_event(&event).await?;

    verify_event_history(&sample, &event).await
}

#[tokio::test]
#[ignore = "records and reads one standalone usage event using a synthetic device ID"]
async fn register_standalone_event() -> TestResult {
    let sample = Sample::load()?;
    let id = Uuid::new_v4().to_string();
    let device = format!("rust-sdk-{id}");
    let metadata = serde_json::json!({ "rustSdkSample": id }).to_string();
    let event = RegisterEvent {
        machine_code: Some(&device),
        feature_name: "Rust SDK sample",
        event_name: "standalone-integration-test",
        client_event_id: Some(&id),
        metadata: Some(&metadata),
        ..Default::default()
    };
    Analytics::with_client(http_builder().try_into()?, sample.token.as_str())
        .register_event(&event)
        .await?;
    verify_event_history(&sample, &event).await
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct RecordedEvent {
    client_event_id: String,
    product_id: u64,
    key: Option<String>,
    machine_code: String,
    feature_name: String,
    event_name: String,
    metadata: String,
}

async fn verify_event_history(sample: &Sample, event: &RegisterEvent<'_>) -> TestResult {
    #[derive(Deserialize)]
    struct History {
        result: i32,
        events: Option<Vec<RecordedEvent>>,
    }

    let http = http_builder().build()?;
    let product_id = event.product_id.map(|id| id.to_string());
    let mut form = vec![
        ("token", sample.token.as_str()),
        (
            "Metadata",
            event.metadata.ok_or("Missing sample event metadata")?,
        ),
        ("Limit", "2"),
    ];
    if let Some(product_id) = &product_id {
        form.push(("ProductId", product_id.as_str()));
    }
    if let Some(key) = event.key {
        form.push(("Key", key));
    }

    // A read replica may take a few seconds to show the committed event.
    for attempt in 0..6 {
        if attempt > 0 {
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let history: History = http
            .post("https://api.cryptolens.io/api/ai/GetEvents")
            .form(&form)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        if history.result != 0 {
            return Err(format!(
                "GetEvents returned result {}. Check GetEvents permission and scope",
                history.result
            )
            .into());
        }
        let records = history
            .events
            .ok_or("GetEvents response is missing events")?;
        match records.as_slice() {
            [] => continue,
            [row] => {
                assert_eq!(Some(row.client_event_id.as_str()), event.client_event_id);
                assert_eq!(row.product_id, event.product_id.unwrap_or(0));
                assert!(
                    row.key
                        .as_deref()
                        .unwrap_or_default()
                        .eq_ignore_ascii_case(event.key.unwrap_or_default()),
                    "Unexpected license attribution on the event"
                );
                assert_eq!(row.machine_code, event.machine_code.unwrap_or_default());
                assert_eq!(row.feature_name, event.feature_name);
                assert_eq!(row.event_name, event.event_name);
                assert_eq!(Some(row.metadata.as_str()), event.metadata);
                return Ok(());
            }
            _ => return Err("The identical retry recorded more than one sample event".into()),
        }
    }
    Err("The registered sample event did not appear in GetEvents".into())
}
