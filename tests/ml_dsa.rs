#![cfg(feature = "ml-dsa")]

use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use cryptolens::{Client, Error, LicenseKey, methods::Key};
use mockito::Server;
use openssl::pkey::PKey;
use serde_json::{Value, json};

// Independent OpenSSL fixture with an ephemeral ML-DSA-44 key and synthetic claims.
// Only the public key and signed response are stored in the repository.
const PUBLIC_KEY: &str = include_str!("data/ml-dsa-44.pub");
const SIGNED: &str = include_str!("data/ml-dsa-44.skm");
const KEY: &str = "example-test-key";

fn keys(server: &Server) -> Key {
    let client = Client::new().with_server_url(&server.url()).unwrap();
    Key::with_client(client, "demo", PUBLIC_KEY).unwrap()
}

fn envelope() -> Value {
    serde_json::from_str(SIGNED).unwrap()
}

#[tokio::test]
async fn activation_and_lookup_use_the_same_verified_model() {
    let mut server = Server::new_async().await;
    let body = concat!(
        "token=demo&ProductId=3646&Key=example-test-key",
        "&MachineCode=device&LicenseFormat=MLDsaV1"
    );
    let activate = server
        .mock("POST", "/api/key/Activate")
        .match_body(body)
        .with_body(SIGNED)
        .create_async()
        .await;
    let body = "token=demo&ProductId=3646&Key=example-test-key&LicenseFormat=MLDsaV1";
    let lookup = server
        .mock("POST", "/api/key/GetKey")
        .match_body(body)
        .with_body(SIGNED)
        .create_async()
        .await;
    let key = keys(&server);
    let activated = key.activate(3646, KEY, Some("device")).await.unwrap();
    let retrieved = key.get_key(3646, KEY).await.unwrap();
    activate.assert_async().await;
    lookup.assert_async().await;

    for mut license in [activated, retrieved] {
        assert!(license.feature1);
        assert!(license.is_on_right_machine("device"));
        assert_eq!(license.key.as_deref(), Some("EXAMPLE-TEST-KEY"));

        license.feature1 = false;
        let saved = license.save_as_string().unwrap();
        assert_eq!(serde_json::from_str::<Value>(&saved).unwrap(), envelope());
        let cached = LicenseKey::load_for_key(PUBLIC_KEY, &saved, 3646, KEY, None).unwrap();
        assert!(cached.feature1);
    }
}

#[tokio::test]
async fn signed_licenses_must_match_the_request() {
    let mut server = Server::new_async().await;
    let lookup = server
        .mock("POST", "/api/key/GetKey")
        .with_body(SIGNED)
        .expect(2)
        .create_async()
        .await;
    let key = keys(&server);
    assert!(matches!(
        key.get_key(1, KEY).await,
        Err(Error::ProductMismatch)
    ));
    assert!(matches!(
        key.get_key(3646, "other").await,
        Err(Error::LicenseKeyMismatch)
    ));
    lookup.assert_async().await;
}

#[tokio::test]
async fn api_errors_do_not_require_a_signature() {
    let mut server = Server::new_async().await;
    let rejection = server
        .mock("POST", "/api/key/Activate")
        .with_body(r#"{"result":1,"message":"Activation limit reached."}"#)
        .create_async()
        .await;
    let result = keys(&server).activate(3646, KEY, None).await;
    let Err(Error::Api(message)) = result else {
        panic!("expected an API error");
    };
    assert_eq!(message, "Activation limit reached.");
    rejection.assert_async().await;
}

#[test]
fn pem_and_compact_keys_work_offline() {
    let der = STANDARD.decode(PUBLIC_KEY.trim()).unwrap();
    let public = PKey::public_key_from_der(&der).unwrap();
    let pem = String::from_utf8(public.public_key_to_pem().unwrap()).unwrap();
    let license = LicenseKey::load_from_string(&pem, SIGNED, None).unwrap();
    assert_eq!(license.product_id, 3646);
    assert!(matches!(
        LicenseKey::load_from_string(PUBLIC_KEY, SIGNED, Some(Duration::ZERO)),
        Err(Error::SignatureAge)
    ));
    assert!(matches!(
        LicenseKey::load_for_key(PUBLIC_KEY, SIGNED, 1, KEY, None),
        Err(Error::ProductMismatch)
    ));
    assert!(matches!(
        LicenseKey::load_for_key(PUBLIC_KEY, SIGNED, 3646, "other", None),
        Err(Error::LicenseKeyMismatch)
    ));
}

#[test]
fn reject_tampering_wrong_keys_and_mixed_formats() {
    for field in ["signedPayload", "signature"] {
        let mut changed = envelope();
        let mut bytes = STANDARD.decode(changed[field].as_str().unwrap()).unwrap();
        bytes[0] ^= 1;
        changed[field] = json!(STANDARD.encode(bytes));
        assert!(LicenseKey::load_from_string(PUBLIC_KEY, &changed.to_string(), None).is_err());
    }

    let mut other_key = STANDARD.decode(PUBLIC_KEY.trim()).unwrap();
    *other_key.last_mut().unwrap() ^= 1;
    assert!(LicenseKey::load_from_string(&STANDARD.encode(other_key), SIGNED, None).is_err());

    let rsa = include_str!("../examples/data/public-key.xml");
    let rsa_response = include_str!("../examples/data/license.skm");
    assert!(LicenseKey::load_from_string(rsa, SIGNED, None).is_err());
    assert!(LicenseKey::load_from_string(PUBLIC_KEY, rsa_response, None).is_err());

    let mut mixed = envelope();
    mixed["licenseKey"] = json!("unexpected");
    assert!(matches!(
        LicenseKey::load_from_string(PUBLIC_KEY, &mixed.to_string(), None),
        Err(Error::SignatureFormat)
    ));
}
