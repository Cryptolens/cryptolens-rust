# Cryptolens for Rust

Activate license keys from Rust and verify saved licenses offline. You'll need the OpenSSL headers and libraries to build the crate. [OpenSSL setup](https://docs.rs/openssl/latest/openssl/#automatic) · [Devolens API reference](https://app.cryptolens.io/docs/api/v3)

## Key verification

Use a token with **Activate** permission and your account's RSA public key (XML). For a node-locked license, set **Maximum Number of Machines** above zero.

```rust
use cryptolens::{Error, helpers, methods::Key};

let keys = Key::new(access_token, rsa_public_key_xml)?;
let device = helpers::get_machine_code()?;
let license = keys.activate(product_id, license_key, Some(&device)).await?;

if !license.is_on_right_machine(&device) {
    return Err(Error::Custom("Device check failed".into()));
}
```

`activate` verifies the signature and product ID, plus the key if the response includes it. Before unlocking a feature, check `license.block`, `license.expires_at()?`, and its feature flag. For unlimited devices, pass `None` and skip the device check.

- `keys.get_key(product_id, license_key).await?` reads a signed license without using a slot (**Get Key**). A lookup can return a blocked license.
- `keys.deactivate` releases a device or seat (**Deactivate**). Pass `DeactivationMode::NodeLocked` or `DeactivationMode::Floating`.
- `keys.activate_with_params` accepts a `KeyActivateParams` with options such as a friendly name.

Try `cargo run --example activate -- YOUR_LICENSE_KEY` after setting `CRYPTOLENS_ACCESS_TOKEN`, `CRYPTOLENS_PRODUCT_ID`, and `CRYPTOLENS_PUBLIC_KEY_FILE` (the path to the XML file). [Activation example](examples/activate.rs)

## Offline verification

Save the signed license after activation or lookup. Here the app accepts a saved signature up to seven days old.

```rust
use cryptolens::{Error, LicenseKey};
use std::time::Duration;

let saved = license.save_as_string()?;
let max_age = Duration::from_secs(7 * 24 * 60 * 60);
let cached = LicenseKey::load_from_string(rsa_public_key_xml, &saved, Some(max_age))?;
if cached.product_id != product_id {
    return Err(Error::ProductMismatch);
}
```

Pass `None` for no age limit. Apply the same access checks you use online. Python and .NET use the same signed format (`SignMethod=1`). Try `cargo run --example from_str` with the bundled license. [Offline example](examples/from_str.rs)

## Customer licenses

An ID lookup spans products, so keep its token on your backend. For customers checking their own licenses, use their secret.

```rust
use cryptolens::methods::Customer;

let by_id = Customer::new(backend_token)
    .get_customer_licenses(customer_id, Default::default()).await?;
let by_secret = Customer::new(secret_lookup_token)
    .get_customer_licenses_by_secret(customer_secret, Default::default()).await?;
```

Both return unsigned records in `license_keys`. Verify the selected key with `get_key` or `activate`. Set `detailed` for devices and data objects, or `metadata` for activation counts and license status.

## Data objects

To charge one credit per export, create a `credits` data object on the license and give the token **Decrement Int Value** permission.

```rust
use cryptolens::methods::Data;

let data = Data::new(access_token);
data.decrement_int_value_to_key(product_id, license_key, "credits", 1, Some(0)).await?;
```

At zero, the server rejects the debit. Add credits with `increment_int_value_to_key`. Both calls accept a name or ID and an optional bound. If a request times out, check whether it took effect before retrying.

Read a saved value with `license.data_object("credits")` or fetch current values with `list_key_data_objects`. Use `DataObjectOwner` for account, product, or license objects on your backend. [All data-object methods](src/methods/data.rs)

## Usage events

Use `Analytics::register_event` with **Register Event** permission. Send the product ID and key to track license usage, or a machine code for a standalone event.

With `CRYPTOLENS_ACCESS_TOKEN` and `CRYPTOLENS_PRODUCT_ID` set, run `cargo run --example register_event -- YOUR_LICENSE_KEY`. To retry an event, pass the same GUID as the second argument on every attempt. [Usage example](examples/register_event.rs)

## Testing with a sample license

Run `cargo test` for the offline suite. GitHub Actions also checks formatting, runs Clippy, and scans the Rust code and workflows with Semgrep. [CI workflow](.github/workflows/ci.yml)

<details>
<summary>Run the live tests against your own sample license</summary>

Use a test customer's node-locked license with a free device slot and floating seat. Its signed response must include the global license ID, customer, and activated machines. Leave the token's product and key locks empty for the standalone event.

| Area | Token permissions |
| --- | --- |
| Keys | Activate, Deactivate, Get Key |
| Customers | Get Customer Licenses, Get Customer Licenses By Secret |
| Data objects | Add Data Object, List Data Objects, Set Int Value, Set String Value, Increment Int Value, Decrement Int Value, Remove Data Object |
| Usage | Register Event, Get Events |

Set the sample values once in PowerShell, then run the full suite in the same window.

```powershell
$env:CRYPTOLENS_ACCESS_TOKEN = [Net.NetworkCredential]::new('', (Read-Host 'Access token' -AsSecureString)).Password
$env:CRYPTOLENS_PRODUCT_ID = Read-Host 'Product ID'
$env:CRYPTOLENS_LICENSE_KEY = [Net.NetworkCredential]::new('', (Read-Host 'License key' -AsSecureString)).Password
$env:CRYPTOLENS_PUBLIC_KEY_FILE = Read-Host 'Path to your RSA public key XML'
$env:CRYPTOLENS_CUSTOMER_SECRET = [Net.NetworkCredential]::new('', (Read-Host 'Customer secret' -AsSecureString)).Password

cargo test -- --include-ignored
```

Each run releases its test device and floating seat, removes its two temporary data objects, and records two labeled events in usage history. [Live tests](tests/live_sample.rs)

</details>

## Existing integrations

- **From 0.0.1** you can keep using blocking `KeyActivate` while pinned to that version. To upgrade, use async `Key::activate`, snake_case fields such as `license.key`, and `LicenseKey::load_from_string` for saved licenses.
- **From Git 0.0.2** you can keep `Client::key_activate`, its builder, and the explicit signature check. `Key::with_client` adds automatic verification to a custom HTTP client. Handle `ActivatedMachine::ip` as `Option<IpAddr>`, `DataObject::int_value` as `i32`, and hidden IDs as `None`. Update exhaustive `Error` matches for verification and machine-code errors.

Keep your existing machine code when upgrading. The helper matches Python's `GetMachineCode(v=2)` on Linux, macOS, and Windows, and .NET's `GetMachineCodePI(v: 2)` on Windows.
