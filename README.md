# Devolens Rust SDK for Software Licensing

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you manage software licenses for your Rust applications. You can [activate a license key](#key-verification) with the async API and save the signed license for the next time your application starts.

For example, if your customers work offline for several days at a time, you can [verify the saved license](#offline-verification) and set a limit on how old the signature can be. If you use floating licenses, your application still needs to renew its seat before the lease expires.

You'll need the OpenSSL headers and libraries to build the crate. [OpenSSL setup](https://docs.rs/openssl/latest/openssl/#automatic) · [Devolens API reference](https://app.cryptolens.io/docs/api/v3)

## Installation

Add the SDK and the Tokio runtime used in the examples to your `Cargo.toml`.

```toml
[dependencies]
cryptolens = "0.1.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

For ML-DSA-44, use OpenSSL 3.5 or later and replace the `cryptolens` line with the following.

```toml
cryptolens = { version = "0.1.1", features = ["ml-dsa"] }
```

## Key verification

Create an access token with **Activate** permission and make sure it can return the license key. Copy your **RSA public key** from [QuickStart](https://app.cryptolens.io/docs/api/v3/QuickStart) or your one-line **ML-DSA Publisher Public Key** from [Account Security](https://app.cryptolens.io/Security#license-signing-keys).

The SDK selects the signature algorithm from your public key. This example assumes a node-locked license and runs inside an async function returning `Result<(), Box<dyn std::error::Error>>`.

```rust
use cryptolens::{helpers, methods::Key};

let key = Key::new(access_token, public_key)?;
let machine_code = helpers::get_machine_code()?;
let license = key.activate(product_id, license_key, Some(&machine_code)).await?;

if !license.is_on_right_machine(&machine_code) {
    return Err("The signed license does not include this device".into());
}

if license.feature1 {
    println!("Welcome to the Pro version!");
}
```

Both `activate` and `get_key` verify the signature, product ID and license key. License keys match regardless of ASCII letter case.

For unlimited devices, pass `None` instead of `Some(&machine_code)` and skip the machine check. Apply expiry and other license rules as needed.

- `key.get_key(product_id, license_key).await?` retrieves a license without activating a device. Your token needs **Get Key** permission. A lookup can return a blocked license.
- `key.deactivate` releases a device or seat (**Deactivate**). Pass `DeactivationMode::NodeLocked` or `DeactivationMode::Floating`.
- `key.activate_with_params` accepts a `KeyActivateParams` with options such as a friendly name or floating time interval.

To run the [activation example](examples/activate.rs), set `CRYPTOLENS_ACCESS_TOKEN`, `CRYPTOLENS_PRODUCT_ID` and `CRYPTOLENS_PUBLIC_KEY_FILE` (the path to your public key). Run `cargo run --example activate -- YOUR_LICENSE_KEY`. For ML-DSA-44, add `--features ml-dsa` before `--example`.

## Offline verification

Save the signed license after activation or lookup. You can verify it on the next launch without an access token. This example accepts a signature up to seven days old.

```rust
use cryptolens::LicenseKey;
use std::time::Duration;

let saved = license.save_as_string()?;

// On the next launch, read the saved string from disk.
let max_age = Duration::from_secs(7 * 24 * 60 * 60);
let cached = LicenseKey::load_for_key(public_key, &saved, product_id, license_key, Some(max_age))?;
```

Pass `None` for no age limit. The age of the signature is independent of the license expiry date. If you only have the public key and the signed file, `LicenseKey::load_from_string(public_key, &saved, None)` verifies the signature without comparing the product ID or license key. See the [offline example](examples/from_str.rs).

## License Server

Use the License Server's public key when it signs licenses locally. For responses signed by the publisher, use the publisher's public key. The same activation and lookup methods work with either server.

```rust
use cryptolens::{Client, methods::Key};

let client = Client::new().with_server_url("https://licenses.example.com:8080")?;
let key = Key::with_client(client, access_token, public_key)?;
```

For a floating license, find your device in `license.activated_machines`. Its `floating_expires` field gives the lease deadline in Unix seconds, or `None` when no deadline was supplied. Renew the seat with `activate_with_params` before the lease ends. Loading a saved license does not renew it.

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

Run `cargo test` for the default build and `cargo test --features ml-dsa` for both algorithms. If your system uses an older OpenSSL, run `cargo test --features ml-dsa,openssl/vendored` to build a compatible copy for testing. GitHub Actions also checks formatting, runs Clippy, and scans the Rust code and workflows with Semgrep. [CI workflow](.github/workflows/ci.yml)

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
- **From Git 0.0.2** you can keep `Client::key_activate`, its builder, and the explicit signature check. `Key::with_client` adds automatic verification to a custom HTTP client. Handle `ActivatedMachine::ip` as `Option<IpAddr>`, include `floating_expires` when constructing an `ActivatedMachine`, and treat `DataObject::int_value` as `i32` and hidden IDs as `None`. Update exhaustive `Error` matches for verification and machine-code errors.

Keep your existing machine code when upgrading. The helper matches Python's `GetMachineCode(v=2)` on Linux, macOS, and Windows, and .NET's `GetMachineCodePI(v: 2)` on Windows.
