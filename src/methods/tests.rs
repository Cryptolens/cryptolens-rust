use super::*;
use crate::Error;
use mockito::Server;

const PUBLIC_KEY: &str = include_str!("../../examples/data/public-key.xml");
const SIGNED_RESPONSE: &str = include_str!("../../examples/data/license.skm");

fn test_client(server: &Server) -> Client {
    Client::local_server(format!("{}/api", server.url()))
}

fn test_keys(server: &Server) -> Key {
    Key::with_client(test_client(server), "demo", PUBLIC_KEY).unwrap()
}

const SUCCESS: &str = r#"{"result":0,"message":null}"#;

async fn form(server: &mut Server, path: &str, body: &str, response: &str) -> mockito::Mock {
    server
        .mock("POST", path)
        .match_header("content-type", "application/x-www-form-urlencoded")
        .match_body(body)
        .with_body(response)
        .create_async()
        .await
}

fn listed_license() -> serde_json::Value {
    serde_json::json!({
        "productId": 17, "id": 9, "globalId": 5000000001u64, "key": "sample-license",
        "created": "2024-03-01T10:00:00", "expires": "2027-03-01T10:00:00Z",
        "period": 30, "block": false, "notes": null,
        "f1": true, "f2": false, "f3": false, "f4": false, "f5": false,
        "f6": false, "f7": false, "f8": true
    })
}

#[tokio::test]
async fn customer_id_lookup_reads_basic_licenses_and_empty_lists() {
    let mut server = Server::new_async().await;
    let customers = Customer::with_client(test_client(&server), "demo");
    let path = "/api/customer/GetCustomerLicenses";
    let body = "token=demo&CustomerId=37&Detailed=false&Metadata=false&ModelVersion=1";
    let json = serde_json::json!({"result": 0, "licenseKeys": [listed_license()]});
    let request = form(&mut server, path, body, &json.to_string()).await;
    let result = customers
        .get_customer_licenses(37, Default::default())
        .await
        .unwrap();
    request.assert_async().await;
    let license = &result.license_keys[0];
    assert_eq!((license.product_id, license.global_id), (17, 5000000001));
    assert!(license.feature1 && license.feature8);
    assert_eq!(license.created, "2024-03-01T10:00:00");
    assert!(license.data_objects.is_none() && result.metadata.is_none());

    let empty = form(&mut server, path, body, r#"{"result":0,"licenseKeys":[]}"#).await;
    let result = customers
        .get_customer_licenses(37, Default::default())
        .await
        .unwrap();
    assert!(result.license_keys.is_empty());
    empty.assert_async().await;
}

#[tokio::test]
async fn customer_secret_lookup_reads_details_and_metadata_by_global_id() {
    use serde_json::json;

    let mut server = Server::new_async().await;
    let customers = Customer::with_client(test_client(&server), "demo");
    let mut license = listed_license();
    license["customer"] =
        json!({"id":37, "name":"Sample", "email":null, "created":"2024-01-01T00:00:00"});
    license["activatedMachines"] = json!([{"mid":"floating:sample", "ip":null, "time":null, "friendlyName":"Test", "floatingExpires":"2026-12-01T10:01:00Z"}]);
    license["dataObjects"] = json!([{"id":99,"name":"credits","intValue":-2,"stringValue":null}]);
    let metadata = json!({"5000000001":{"activatedMachines":1,"licenseStatus":{"isValid":true,"reasonForInvalidity":0,"trial":false,"timeLimited":true,"timeLeft":12}}});
    let json = json!({"result":0,"licenseKeys":[license],"metadata":metadata});
    let request = form(
        &mut server,
        "/api/customer/GetCustomerLicensesBySecret",
        "token=demo&Secret=s%2Be%26c%3D&Detailed=true&Metadata=true&ModelVersion=3",
        &json.to_string(),
    )
    .await;
    let options = crate::models::CustomerLicenseOptions {
        detailed: true,
        metadata: true,
    };
    let result = customers
        .get_customer_licenses_by_secret("s+e&c=", options)
        .await
        .unwrap();
    let license = &result.license_keys[0];
    assert_eq!(license.customer.as_ref().unwrap().id, 37);
    assert_eq!(
        license.activated_machines.as_ref().unwrap()[0].mid,
        "floating:sample"
    );
    assert_eq!(license.data_objects.as_ref().unwrap()[0].int_value, -2);
    let entry = &result.metadata.as_ref().unwrap()[&license.global_id];
    assert_eq!(entry.activated_machines, 1);
    assert_eq!(entry.license_status.time_left, 12);
    request.assert_async().await;
}

#[tokio::test]
async fn customer_lookup_distinguishes_api_errors_from_incomplete_successes() {
    let mut server = Server::new_async().await;
    let customers = Customer::with_client(test_client(&server), "demo");
    let denied = form(
        &mut server,
        "/api/customer/GetCustomerLicensesBySecret",
        "token=demo&Secret=missing&Detailed=false&Metadata=false&ModelVersion=1",
        r#"{"result":1,"message":"Access denied."}"#,
    )
    .await;
    let result = customers
        .get_customer_licenses_by_secret("missing", Default::default())
        .await;
    assert!(matches!(result, Err(Error::Api(message)) if message == "Access denied."));
    denied.assert_async().await;

    for (metadata, response, field) in [
        (false, r#"{"result":0}"#, "licenseKeys"),
        (true, r#"{"result":0,"licenseKeys":[]}"#, "metadata"),
    ] {
        let body =
            format!("token=demo&CustomerId=37&Detailed=false&Metadata={metadata}&ModelVersion=1");
        let request = form(
            &mut server,
            "/api/customer/GetCustomerLicenses",
            &body,
            response,
        )
        .await;
        let options = crate::models::CustomerLicenseOptions {
            metadata,
            ..Default::default()
        };
        let result = customers.get_customer_licenses(37, options).await;
        assert!(matches!(result, Err(Error::Custom(message)) if message.contains(field)));
        request.assert_async().await;
    }
}

#[tokio::test]
async fn deactivation_distinguishes_a_device_from_a_floating_seat() {
    let mut server = Server::new_async().await;
    let keys = test_keys(&server);
    for (mode, floating) in [
        (DeactivationMode::NodeLocked, false),
        (DeactivationMode::Floating, true),
    ] {
        let body =
            format!("token=demo&ProductId=42&Key=A%2BB&MachineCode=device+1&Floating={floating}");
        let request = form(&mut server, "/api/key/Deactivate", &body, SUCCESS).await;
        keys.deactivate(42, "A+B", "device 1", mode).await.unwrap();
        request.assert_async().await;
    }
}

#[tokio::test]
async fn low_level_activation_preserves_caller_controlled_signing() {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::{Value, json};

    let mut server = Server::new_async().await;
    let saved: Value = serde_json::from_str(SIGNED_RESPONSE).unwrap();
    let payload = STANDARD
        .decode(saved["licenseKey"].as_str().unwrap())
        .unwrap();
    let unsigned_license: Value = serde_json::from_slice(&payload).unwrap();
    let response = json!({"result": 0, "licenseKey": unsigned_license});
    let request = form(
        &mut server,
        "/api/key/Activate",
        "token=demo&ProductId=3646&Key=MPDWY-PQAOW-FKSCH-SGAAU&Sign=false&SignMethod=1",
        &response.to_string(),
    )
    .await;

    let params = KeyActivateParams::builder()
        .product_id(3646_u64)
        .key("MPDWY-PQAOW-FKSCH-SGAAU")
        .sign(false)
        .build()
        .unwrap();
    let license = test_client(&server)
        .key_activate("demo", params)
        .await
        .unwrap();
    assert_eq!(license.product_id, 3646);
    assert!(matches!(
        license.save_as_string(),
        Err(Error::MissingSignature)
    ));
    request.assert_async().await;
}

#[tokio::test]
async fn usage_event_preserves_fields_and_id_across_explicit_retries() {
    let mut server = Server::new_async().await;
    let analytics = Analytics::with_client(test_client(&server), "analytics");
    let id = "bcf2127c-5ef2-4bd9-b654-96b14091bd71";
    let event = RegisterEvent {
        product_id: Some(3),
        key: Some("A+B"),
        machine_code: Some("device 1"),
        feature_name: "Reports",
        event_name: "export & save",
        value: Some(2530),
        currency: Some("USD"),
        metadata: Some(r#"{"format":"pdf"}"#),
        client_event_id: Some(id),
    };
    let body = format!(
        "token=analytics&ProductId=3&Key=A%2BB&MachineCode=device+1&FeatureName=Reports&EventName=export+%26+save&Value=2530&Currency=USD&Metadata=%7B%22format%22%3A%22pdf%22%7D&ClientEventId={id}"
    );
    let request = server
        .mock("POST", "/api/ai/RegisterEvent")
        .match_body(body.as_str())
        .expect(2)
        .with_body(r#"{"Result":0}"#)
        .create_async()
        .await;
    analytics.register_event(&event).await.unwrap();
    analytics.register_event(&event).await.unwrap();
    request.assert_async().await;
}

#[tokio::test]
async fn standalone_events_need_no_license_and_invalid_attribution_is_rejected() {
    let mut server = Server::new_async().await;
    let analytics = Analytics::with_client(test_client(&server), "analytics");
    let request = form(
        &mut server,
        "/api/ai/RegisterEvent",
        "token=analytics&MachineCode=device",
        SUCCESS,
    )
    .await;
    analytics
        .register_event(&RegisterEvent {
            machine_code: Some("device"),
            ..Default::default()
        })
        .await
        .unwrap();
    request.assert_async().await;

    for invalid in [
        RegisterEvent {
            key: Some("key"),
            ..Default::default()
        },
        RegisterEvent {
            product_id: Some(0),
            key: Some("key"),
            ..Default::default()
        },
        RegisterEvent {
            client_event_id: Some(" "),
            ..Default::default()
        },
    ] {
        assert!(matches!(
            analytics.register_event(&invalid).await,
            Err(Error::Custom(_))
        ));
    }

    let denied = form(
        &mut server,
        "/api/ai/RegisterEvent",
        "token=analytics&EventName=start",
        r#"{"result":1,"message":"Access denied."}"#,
    )
    .await;
    let result = analytics
        .register_event(&RegisterEvent {
            event_name: "start",
            ..Default::default()
        })
        .await;
    assert!(matches!(result, Err(Error::Api(message)) if message == "Access denied."));
    denied.assert_async().await;
}

#[tokio::test]
async fn lists_and_creates_license_objects_with_their_returned_ids_and_values() {
    let mut server = Server::new_async().await;
    let data = Data::with_client(test_client(&server), "data");
    let list = form(&mut server, "/api/data/ListDataObjectsToKey", "token=data&ProductId=3&Key=A%2BB&Contains=max+seats",
        r#"{"result":0,"dataObjects":[{"id":456,"name":"max seats","intValue":-2,"stringValue":null}]}"#).await;
    let objects = data
        .list_key_data_objects(3, "A+B", Some("max seats"))
        .await
        .unwrap();
    assert_eq!(
        (
            objects[0].id,
            objects[0].int_value,
            objects[0].string_value.as_str()
        ),
        (456, -2, "")
    );
    list.assert_async().await;

    let add = form(&mut server, "/api/data/AddDataObjectToKey", "token=data&ProductId=3&Key=A%2BB&Name=credits&StringValue=a%26b&IntValue=10&CheckForDuplicates=true", r#"{"Result":0,"Id":4294967297}"#).await;
    let id = data
        .add_data_object_to_key(
            3,
            "A+B",
            NewDataObject {
                name: "credits",
                int_value: 10,
                string_value: "a&b",
                check_for_duplicates: true,
            },
        )
        .await
        .unwrap();
    assert_eq!(id, 4294967297);
    add.assert_async().await;
}

#[tokio::test]
async fn license_counter_updates_use_the_server_bound_and_propagate_rejections() {
    let mut server = Server::new_async().await;
    let data = Data::with_client(test_client(&server), "data");
    let add = form(
        &mut server,
        "/api/data/IncrementIntValueToKey",
        "token=data&ProductId=3&Key=key&Id=17&IntValue=2&EnableBound=true&Bound=10",
        SUCCESS,
    )
    .await;
    data.increment_int_value_to_key(3, "key", 17, 2, Some(10))
        .await
        .unwrap();
    add.assert_async().await;
    let consume = form(
        &mut server,
        "/api/data/DecrementIntValueToKey",
        "token=data&ProductId=3&Key=key&Name=credits&IntValue=1&EnableBound=true&Bound=0",
        r#"{"result":1,"message":"Bound reached."}"#,
    )
    .await;
    let result = data
        .decrement_int_value_to_key(3, "key", "credits", 1, Some(0))
        .await;
    assert!(matches!(result, Err(Error::Api(message)) if message == "Bound reached."));
    consume.assert_async().await;
    let unbounded = form(
        &mut server,
        "/api/data/IncrementIntValueToKey",
        "token=data&ProductId=3&Key=key&Name=exports&IntValue=1&EnableBound=false",
        SUCCESS,
    )
    .await;
    data.increment_int_value_to_key(3, "key", "exports", 1, None)
        .await
        .unwrap();
    unbounded.assert_async().await;
    assert!(matches!(
        data.increment_int_value_to_key(3, "key", 17, u32::MAX, None)
            .await,
        Err(Error::Custom(_))
    ));
}

#[tokio::test]
async fn updates_and_removes_specific_license_objects_by_name_or_id() {
    let mut server = Server::new_async().await;
    let data = Data::with_client(test_client(&server), "data");
    let number = form(
        &mut server,
        "/api/data/SetIntValueToKey",
        "token=data&ProductId=3&Key=key&Name=offset&IntValue=-3",
        SUCCESS,
    )
    .await;
    let string = form(
        &mut server,
        "/api/data/SetStringValueToKey",
        "token=data&ProductId=3&Key=key&Id=99&StringValue=",
        SUCCESS,
    )
    .await;
    let remove = form(
        &mut server,
        "/api/data/RemoveDataObjectToKey",
        "token=data&ProductId=3&Key=key&Id=99",
        SUCCESS,
    )
    .await;
    data.set_int_value_to_key(3, "key", "offset", -3)
        .await
        .unwrap();
    data.set_string_value_to_key(3, "key", 99, "")
        .await
        .unwrap();
    data.remove_data_object_to_key(3, "key", 99).await.unwrap();
    for request in [number, string, remove] {
        request.assert_async().await;
    }
}

#[tokio::test]
async fn admin_methods_use_the_owner_for_creation_and_global_object_id_for_writes() {
    let mut server = Server::new_async().await;
    let data = Data::with_client(test_client(&server), "admin");
    for (owner, kind, id) in [
        (DataObjectOwner::Account, 0, 0),
        (DataObjectOwner::Product(42), 1, 42),
        (DataObjectOwner::License(501), 2, 501),
    ] {
        let scope = format!("token=admin&ReferencerType={kind}&ReferencerId={id}");
        let list = form(
            &mut server,
            "/api/data/ListDataObjects",
            &scope,
            r#"{"result":0,"DataObjects":[]}"#,
        )
        .await;
        assert!(
            data.list_data_objects(owner, None)
                .await
                .unwrap()
                .is_empty()
        );
        list.assert_async().await;
        let add = form(
            &mut server,
            "/api/data/AddDataObject",
            &format!("{scope}&Name=limit&StringValue=&IntValue=0&CheckForDuplicates=false"),
            r#"{"result":0,"id":19}"#,
        )
        .await;
        assert_eq!(
            data.add_data_object(
                owner,
                NewDataObject {
                    name: "limit",
                    ..Default::default()
                }
            )
            .await
            .unwrap(),
            19
        );
        add.assert_async().await;
    }
    let update = form(
        &mut server,
        "/api/data/SetIntValue",
        "token=admin&Id=19&IntValue=-1",
        SUCCESS,
    )
    .await;
    let text = form(
        &mut server,
        "/api/data/SetStringValue",
        "token=admin&Id=19&StringValue=pro",
        SUCCESS,
    )
    .await;
    let remove = form(
        &mut server,
        "/api/data/RemoveDataObject",
        "token=admin&Id=19",
        SUCCESS,
    )
    .await;
    data.set_int_value(19, -1).await.unwrap();
    data.set_string_value(19, "pro").await.unwrap();
    data.remove_data_object(19).await.unwrap();
    for request in [update, text, remove] {
        request.assert_async().await;
    }
}

#[tokio::test]
async fn rejects_incomplete_success_responses_and_surfaces_api_errors_without_data() {
    let mut server = Server::new_async().await;
    let data = Data::with_client(test_client(&server), "data");
    let list = server
        .mock("POST", "/api/data/ListDataObjectsToKey")
        .with_body(SUCCESS)
        .create_async()
        .await;
    assert!(matches!(
        data.list_key_data_objects(1, "key", None).await,
        Err(Error::Custom(_))
    ));
    list.assert_async().await;
    let add = server
        .mock("POST", "/api/data/AddDataObjectToKey")
        .with_body(SUCCESS)
        .create_async()
        .await;
    assert!(matches!(
        data.add_data_object_to_key(1, "key", NewDataObject::default())
            .await,
        Err(Error::Custom(_))
    ));
    add.assert_async().await;
    let rejected = server
        .mock("POST", "/api/data/ListDataObjects")
        .with_status(403)
        .with_body(r#"{"result":1,"message":"Denied"}"#)
        .create_async()
        .await;
    assert!(
        matches!(data.list_data_objects(DataObjectOwner::Account, None).await, Err(Error::Api(message)) if message == "Denied")
    );
    rejected.assert_async().await;
}

#[tokio::test]
async fn signed_lookup_returns_the_requested_key_without_a_machine_code() {
    let mut server = Server::new_async().await;
    let request = server.mock("POST", "/api/key/GetKey")
        .match_body("token=demo&ProductId=3646&Key=MPDWY-PQAOW-FKSCH-SGAAU&Sign=true&SignMethod=1&ModelVersion=3")
        .with_body(SIGNED_RESPONSE).create_async().await;
    let license = test_keys(&server)
        .get_key(3646, "MPDWY-PQAOW-FKSCH-SGAAU")
        .await
        .unwrap();
    assert_eq!(license.product_id, 3646);
    request.assert_async().await;
}

#[tokio::test]
async fn activation_rejects_an_unsigned_response_even_on_http_success() {
    let mut server = Server::new_async().await;
    let mut response: serde_json::Value = serde_json::from_str(SIGNED_RESPONSE).unwrap();
    response["signature"] = serde_json::Value::Null;
    let request = server
        .mock("POST", "/api/key/Activate")
        .with_body(response.to_string())
        .create_async()
        .await;
    assert!(matches!(
        test_keys(&server)
            .activate(3646, "MPDWY-PQAOW-FKSCH-SGAAU", None)
            .await,
        Err(Error::MissingSignature)
    ));
    request.assert_async().await;
}

#[tokio::test]
async fn activation_requests_and_verifies_a_signed_license() {
    let mut server = Server::new_async().await;
    let request = server.mock("POST", "/api/key/Activate")
        .match_body("token=demo&ProductId=3646&Key=MPDWY-PQAOW-FKSCH-SGAAU&Sign=true&MachineCode=289jf2afs3&SignMethod=1&ModelVersion=3")
        .with_body(SIGNED_RESPONSE).create_async().await;

    let license = test_keys(&server)
        .activate(3646, "MPDWY-PQAOW-FKSCH-SGAAU", Some("289jf2afs3"))
        .await
        .unwrap();
    assert_eq!(license.id, Some(4));
    assert!(license.is_on_right_machine("289jf2afs3"));
    assert!(!license.is_on_right_machine("other"));
    request.assert_async().await;
}

#[tokio::test]
async fn advanced_activation_always_signs_and_preserves_options() {
    let mut server = Server::new_async().await;
    let request = server.mock("POST", "/api/key/Activate")
        .match_body("token=demo&ProductId=3646&Key=mpdwy-pqaow-fksch-sgaau&Sign=true&FriendlyName=Office&SignMethod=1&ModelVersion=2")
        .with_body(SIGNED_RESPONSE).create_async().await;
    let params = KeyActivateParams::builder()
        .product_id(3646_u64)
        .key("mpdwy-pqaow-fksch-sgaau")
        .friendly_name("Office")
        .model_version(2_u64)
        .sign(false)
        .build()
        .unwrap();
    test_keys(&server)
        .activate_with_params(params)
        .await
        .unwrap();
    request.assert_async().await;
}

#[tokio::test]
async fn lookup_rejects_a_different_key_for_the_same_product() {
    let mut server = Server::new_async().await;
    let request = server
        .mock("POST", "/api/key/GetKey")
        .with_body(SIGNED_RESPONSE)
        .create_async()
        .await;
    assert!(matches!(
        test_keys(&server).get_key(3646, "different key").await,
        Err(Error::LicenseKeyMismatch)
    ));
    request.assert_async().await;
}

#[tokio::test]
async fn lookup_uses_get_key_and_rejects_a_response_for_another_product() {
    let mut server = Server::new_async().await;
    let request = server
        .mock("POST", "/api/key/GetKey")
        .match_body("token=demo&ProductId=42&Key=key&Sign=true&SignMethod=1&ModelVersion=3")
        .with_body(SIGNED_RESPONSE)
        .create_async()
        .await;
    let result = test_keys(&server).get_key(42, "key").await;
    assert!(matches!(result, Err(Error::ProductMismatch)));
    request.assert_async().await;
}

#[tokio::test]
async fn preserves_api_rejections_and_http_errors() {
    let mut server = Server::new_async().await;
    let keys = test_keys(&server);
    let rejection = server
        .mock("POST", "/api/key/Activate")
        .with_status(403)
        .with_body(r#"{"result":1,"message":"Access denied."}"#)
        .create_async()
        .await;
    assert!(
        matches!(keys.activate(3646, "key", None).await, Err(Error::Api(message)) if message == "Access denied.")
    );
    rejection.assert_async().await;

    let unavailable = server
        .mock("POST", "/api/key/GetKey")
        .with_status(503)
        .with_body("temporarily unavailable")
        .create_async()
        .await;
    assert!(
        matches!(keys.get_key(3646, "key").await, Err(Error::Client(err)) if err.status().map(|s| s.as_u16()) == Some(503))
    );
    unavailable.assert_async().await;
}
