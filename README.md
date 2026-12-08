# Cryptolens Client API for Rust

> This library is currently in a beta release.

This library simplifies access to the [Cryptolens Web API](https://cryptolens.io) from the
Rust programming language.

Several examples are available in the [`examples/`](examples/) directory of this repository.

## Examples

### Activate a license key

The [`activate`](examples/activate.rs) example activates a license key with `sign(true)` and verifies the signed response with your Cryptolens public key:

```rust
use cryptolens::{Client, KeyActivateParams, RsaKeyValue};

#[tokio::main]
async fn main() {
    let client = Client::default();

    let params = KeyActivateParams::builder()
        .product_id(3646u64)
        .key("MPDWY-PQAOW-FKSCH-SGAAU")
        .machine_code("289jf2afs3")
        .sign(true)
        .build()
        .unwrap();

    let token = "YOUR_ACCESS_TOKEN";
    let license_key = client.key_activate(token, params).await.unwrap();

    let public_key = r#"<RSAKeyValue><Modulus>...</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>"#;
    let public_key = RsaKeyValue::from_xml_str(public_key).unwrap();

    match license_key.has_valid_signature(public_key) {
        Ok(true) => {
            println!("Successfully activated license key: {}", license_key.key.unwrap());
        }
        _ => {
            println!("Signature check failed. Aborting!");
        }
    }
}
```

### Load from string for offline verification

The [`from_str`](examples/from_str.rs) example shows how to deserialize a previously saved activation response string and verify it offline:

```rust
use cryptolens::{KeyActivateResponse, LicenseKey, RsaKeyValue};

fn main() {
    let saved_response = r#"{"licenseKey":"...","signature":"...","result":0,"message":""}"#;

    let key_activate_response: KeyActivateResponse =
        serde_json::from_str(saved_response).unwrap();
    let license_key: LicenseKey = key_activate_response.try_into().unwrap();

    let public_key = r#"<RSAKeyValue><Modulus>...</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>"#;
    let public_key = RsaKeyValue::from_xml_str(public_key).unwrap();

    match license_key.has_valid_signature(public_key) {
        Ok(true) => {
            println!("Successfully loaded license key: {}", license_key.key.unwrap());
        }
        _ => {
            println!("Signature check failed. Aborting!");
        }
    }
}
```

As long as the library is at version `0.0.X` we are not following semantic versioning. Before
moving to version `0.1.0` at least the following needs to be implemented:

 * [ ] Parse server message when an activation fails, and return an appropriate error.
 * [ ] Add proper management of errors in third-party libraries.
 * [ ] Decide on how to deal with time, should we depend on e.g. the `chrono` crate?
       Or should we just expose the time as an integer and let the user deal with this
       as we do now?
 * [ ] Possibly change capitalization of names to make them more rust-like

## Devolens License Server ML-DSA pilot

Enable the Cargo feature `ml-dsa` and use OpenSSL 3.5 or later with the `openssl` crate 0.10.81 or later. Call `license_server_mldsa::verify_local_ml_dsa_license` with the response JSON, pinned public key PEM, product ID and license key.

Request the pilot format from the on-premises License Server with `LicenseFormat=MLDsaV1` on the form POST to `Activate` or `GetKey`. Apply the application's machine, lease and expiry rules to the authenticated claims. Existing RSA requests use the established SDK methods.

## Hosted ML-DSA licenses

Enable the `ml-dsa` feature and use `Client::key_activate_ml_dsa` or `Client::key_get_key_ml_dsa`. Pass the access token, trusted publisher PEM, product ID, license key, and the machine code for activation.

These methods send `LicenseFormat=MLDsaV1` to `https://api.cryptolens.io` and verify the response using your trusted publisher public key before returning claims. Use GetKey to retrieve license state without activating a device. Your application still applies its license policy to the verified claims.

### Verifying ML-DSA activation files

Call `cryptolens::license_server_mldsa::verify_ml_dsa_activation_file` with the downloaded `.skm` path, the trusted publisher public key in SubjectPublicKeyInfo PEM, the expected product ID, and the expected license key. The file loader accepts files up to 8 MiB and returns the verified license claims.

For a response signed by a local License Server, use `cryptolens::license_server_mldsa::verify_local_ml_dsa_license` with the trusted License Server response public key. If the server forwards a hosted response, verify it with the trusted publisher public key. Apply the application's expiry, machine, and lease rules to the authenticated claims.

## ML-DSA delegated login

Enable the `ml-dsa` feature and build with OpenSSL 3.5 or newer. Use `license_server_mldsa::DelegatedMlDsaApproval::begin(parent_token, machine_code, app_name, expires)` and open `approval_url` in the user's browser. The async `complete()` returns `None` while approval is pending. Use `get_delegated_ml_dsa_licenses(token, publisher_pem, machine_code)` to obtain the verified collection.

Use a parent token authorized for delegated login. The approval opens in the user's browser, and only the requested GetLicenseKeys scope is included. The verified collection covers the license claims, authorized machines, and signing time. Existing RSA licensing calls keep their current behavior.


## ML-KEM offline usage uploads

Build with the Cargo feature `ml-kem` and OpenSSL 3.5 or newer. Use `offline_usage_mlkem::create_upload(pem, product_id, license_key, batch_id, entries)` with a slice of `OfflineUsageEntry` values, then call `offline_usage_mlkem::upload_values(token, &upload).await`.

Copy the offline usage encryption public key from the Devolens Security page. Use a new nonzero UUID for each batch of 1 to 1000 counter updates and keep the prepared upload for retries. Each entry contains a data object ID and a signed increment. Uploads go to the hosted API over HTTPS and require a token with the applicable increment or decrement scope. Check the API result and retain the batch until Devolens confirms success.
