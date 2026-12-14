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

## Choose the signature algorithm in configuration

The configured Activate and GetKey methods return verified claims. The configured constructor infers the algorithm from the public key. RSA uses `RSAKeyValue` XML. To use ML-DSA-44, supply the trusted public key as a PEM string or a single line of standard Base64 containing its DER SubjectPublicKeyInfo, without the PEM header and footer. The existing ML-DSA verification helpers accept both key encodings.

The example reads the public key from an environment string. Set the token, license key, machine code and product ID for your application. For on-premises licensing, set `server_url` to the local License Server address, such as `http://licenses.internal:8080`. Use the publisher key for hosted or relayed signatures and the server response key for locally signed licenses. Apply the application's machine, expiry and lease policy after verification.

Enable the `ml-dsa` feature. `KeySigningConfig::new` selects the online algorithm from the trusted key. Use RSA XML for RSA or a PEM or one-line key for ML-DSA-44. The file loader in this example expects an ML-DSA file and verifies the expected product ID and license key. Use the existing RSA offline verification path for RSA files. Run the snippet in an async function that can return errors.

Call the operation you need. Activate can assign a device, GetKey reads the license, and loading a file works offline.

```rust
use cryptolens::{Client, KeySigningConfig};
use cryptolens::license_server_mldsa::verify_ml_dsa_activation_file;

let public_key = std::env::var("DEVOLENS_PUBLIC_KEY")?;
let token = std::env::var("DEVOLENS_TOKEN")?;
let key = std::env::var("DEVOLENS_LICENSE_KEY")?;
let product_id = 1234;

let client = Client::new();
let options = KeySigningConfig::new(&public_key);
let activated = client
    .key_activate_configured(&options, &token, product_id, &key, machine_code, 0)
    .await?;
let current = client
    .key_get_key_configured(&options, &token, product_id, &key)
    .await?;
let loaded = verify_ml_dsa_activation_file(
    "license.skm", public_key.as_bytes(), product_id, &key,
)?;
```

### Verifying ML-DSA activation files

Call `cryptolens::license_server_mldsa::verify_ml_dsa_activation_file` with the downloaded `.skm` path, the trusted publisher public key in SubjectPublicKeyInfo PEM, the expected product ID, and the expected license key. The file loader accepts files up to 8 MiB and returns the verified license claims.

For a response signed by a local License Server, use `cryptolens::license_server_mldsa::verify_local_ml_dsa_license` with the trusted License Server response public key. If the server forwards a hosted response, verify it with the trusted publisher public key. Apply the application's expiry, machine, and lease rules to the authenticated claims.
