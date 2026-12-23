# Devolens Rust SDK for Software Licensing

[Devolens](https://devolens.com/) (formerly Cryptolens) helps you implement software licensing in your Rust applications and command-line tools.

## Licensing features

- [Activate and verify license keys](#key-verification).
- Restrict a license to specific devices.
- Enable features based on a customer's license.
- [Verify a saved license offline](#offline-verification).
- Let several users share a pool of [floating licenses](#floating-licenses).
- [Charge for usage](#usage-based-licensing) and [track how often customers use a feature](#feature-usage).

The `cryptolens` crate provides an asynchronous API and supports RSA and ML-DSA-44 signatures.

[Installation](#installation) | [Rust guide](https://help.cryptolens.io/libraries/rust) | [Web API reference](https://app.cryptolens.io/docs/api/v3)

## Installation

Install the [OpenSSL headers and libraries](https://docs.rs/openssl/latest/openssl/#automatic). Add the SDK and the Tokio runtime to your `Cargo.toml`.

```toml
[dependencies]
cryptolens = "0.1.1"
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

For ML-DSA-44, use OpenSSL 3.5 or later and replace the `cryptolens` line with this one.

```toml
cryptolens = { version = "0.1.1", features = ["ml-dsa"] }
```

## Key verification

This example activates a time-limited, node-locked license. For a license that can be used on one computer, set the machine limit to 1.

1. Create an [access token](https://app.cryptolens.io/User/AccessToken#/newtoken) with **Activate** permission. Set `CRYPTOLENS_ACCESS_TOKEN` to the token.
2. Open your [product](https://app.cryptolens.io/Product) and set `CRYPTOLENS_PRODUCT_ID` to its numeric ID.
3. In [Account Security](https://app.cryptolens.io/Security#license-signing-keys), find **License Signing Keys**. Save the **RSA Public Key** (including the XML tags) or the one-line **ML-DSA Publisher Public Key** to a file. Set `CRYPTOLENS_PUBLIC_KEY_FILE` to its path.

Save the following as `src/main.rs` and run `cargo run -- YOUR_LICENSE_KEY` with a license key for your product.

```rust
use cryptolens::{helpers, methods::Key, LicenseKey};
use std::{env, error::Error, fs, time::SystemTime};

fn check_license(license: &LicenseKey, machine_code: &str) -> Result<(), Box<dyn Error>> {
    if license.block || license.expires_at()? <= SystemTime::now() {
        return Err("The license is blocked or has expired".into());
    }
    if !license.is_on_right_machine(machine_code) {
        return Err("This device is not registered on the license".into());
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let product_id = env::var("CRYPTOLENS_PRODUCT_ID")?.parse()?;
    let public_key = fs::read_to_string(env::var("CRYPTOLENS_PUBLIC_KEY_FILE")?)?;
    let license_key = env::args().nth(1).ok_or("Pass a license key")?;
    let machine_code = helpers::get_machine_code()?;
    let key = Key::new(env::var("CRYPTOLENS_ACCESS_TOKEN")?, &public_key)?;
    let license = key.activate(product_id, &license_key, Some(&machine_code)).await?;
    check_license(&license, &machine_code)?;

    if license.feature1 {
        println!("Pro features enabled");
    } else {
        println!("Standard features enabled");
    }
    Ok(())
}
```

The SDK uses your public key to verify the signature. It also checks that the product ID and license key match the request. Your application decides which features to enable and whether to enforce the expiry date. If your license allows unlimited devices, pass `None` for the machine code and omit the device check.

If you've cloned this repository, you can run the [activation example](examples/activate.rs) with the same settings using `cargo run --example activate -- YOUR_LICENSE_KEY`. For ML-DSA-44, add `--features ml-dsa` before `--example`.

<details>
<summary>Looking up a license, releasing a device and troubleshooting</summary>

- To look up a license without activating a device, call `key.get_key(product_id, &license_key).await?` with **Get Key** permission. Check `license.block` before granting access. A lookup can return a blocked license.
- To release a device, call `key.deactivate(product_id, &license_key, &machine_code, DeactivationMode::NodeLocked).await?` with **Deactivate** permission. Import `cryptolens::methods::DeactivationMode`.
- If you get `LicenseKeyMismatch`, check the license key and any field masking on the token. Both `activate` and `get_key` need the `Key` field in the signed response. The comparison ignores ASCII letter case.

</details>

## Common use cases

- **Standard and Pro editions.** Ship one binary and check `license.feature1` before running a Pro command.
- **Occasional internet access.** Save the license after activation so your customer can start the application offline between check-ins.
- **Shared seats.** A team can install your tool on ten computers and run it on three at a time.
- **Pay per export.** Deduct a credit before starting an export. Record a separate event if you also want to track how often customers use the feature.

## Offline verification

After `check_license` succeeds during online activation, save the signed license to a file.

```rust
fs::write("license.skm", license.save_as_string()?)?;
```

To start offline, read the file in place of `Key::new` and `key.activate`. Keep `check_license` to enforce the same device and expiry checks. You won't need an access token.

```rust
let saved = fs::read_to_string("license.skm")?;
let max_age = std::time::Duration::from_secs(7 * 24 * 60 * 60);
let license = LicenseKey::load_for_key(
    &public_key, &saved, product_id, &license_key, Some(max_age),
)?;
```

This example accepts signatures up to seven days old. If the license expires sooner, access ends on the expiry date. Refresh the file online when the signature gets too old. Pass `None` instead of `Some(max_age)` if you don't need a signature age limit.

If the customer receives a signed file without a license key, `LicenseKey::load_from_string` verifies the signature. Check the product ID and your license conditions before enabling features. See the [offline example](examples/from_str.rs) for verification with a known key.

## Floating licenses

For [floating licenses](https://help.cryptolens.io/licensing-models/floating), each running copy of the application can check out a seat. Generate a unique ID when the process starts and reuse it for every renewal and for release. Give the token **Activate** and **Deactivate** permissions.

Stop licensed work if the server rejects a renewal or the last confirmed deadline passes. The `floating_expires` field gives the deadline in Unix seconds. Loading a saved license does not renew a seat.

<details>
<summary>Acquire, renew and release a seat in Rust</summary>

This example requests a 120-second seat with no overdraft. Add the following function alongside `main` in the activation example. The signed response identifies the seat as `floating:<process_id>`. Use the original ID without the prefix when calling the API.

```rust
use cryptolens::KeyActivateParams;

async fn acquire_or_renew(
    key: &Key,
    product_id: u64,
    license_key: &str,
    process_id: &str,
) -> Result<u64, Box<dyn Error>> {
    let params = KeyActivateParams::builder()
        .product_id(product_id)
        .key(license_key)
        .machine_code(process_id)
        .floating_time_interval(120_u64)
        .max_overdraft(0_u64)
        .build()?;
    let license = key.activate_with_params(params).await?;
    let seat_id = format!("floating:{process_id}");
    let deadline = license.activated_machines.iter()
        .find(|machine| machine.mid == seat_id)
        .and_then(|machine| machine.floating_expires)
        .ok_or("No floating seat with a deadline for this process")?;
    let now = SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
    if license.block || now >= deadline || now >= license.expires {
        return Err("The license or seat is no longer valid".into());
    }
    Ok(deadline.min(license.expires))
}
```

In `main`, keep the `Key::new` call and replace the device-specific code with the following steps. For a random process ID, add `uuid = { version = "1", features = ["v4"] }` under `[dependencies]`.

**At startup**, acquire a seat before enabling licensed work.

```rust
let process_id = uuid::Uuid::new_v4().to_string();
let mut deadline = acquire_or_renew(&key, product_id, &license_key, &process_id).await?;
```

**While the application is running**, renew the seat before `deadline`. Schedule the call every 60 seconds for this example. Update the deadline only after a successful renewal.

```rust
deadline = acquire_or_renew(&key, product_id, &license_key, &process_id).await?;
```

**On exit**, stop licensed work, cancel scheduled renewals and wait for any pending renewal to finish. Then release the seat.

```rust
use cryptolens::methods::DeactivationMode;

key.deactivate(product_id, &license_key, &process_id, DeactivationMode::Floating).await?;
```

See [renewal and release](https://help.cryptolens.io/licensing-models/floating#how-should-a-process-acquire-renew-and-release-a-seat) for handling connection failures.

</details>

## License Server

If your customers run a [License Server](https://help.cryptolens.io/feature/license-server/index) on their own network, use its base URL without `/api`. Use the server's public key when it signs responses locally. For responses signed by the publisher, keep using the publisher's public key.

```rust
let client = cryptolens::Client::new().with_server_url("https://licenses.example.com:8080")?;
let key = Key::with_client(client, env::var("CRYPTOLENS_ACCESS_TOKEN")?, &public_key)?;
```

## Customer licenses

A lookup by customer ID can return licenses across products. Keep that token on your backend. For self-service access, use the customer's secret.

```rust
use cryptolens::methods::Customer;

let by_id = Customer::new(backend_token)
    .get_customer_licenses(customer_id, Default::default()).await?;
let by_secret = Customer::new(secret_lookup_token)
    .get_customer_licenses_by_secret(customer_secret, Default::default()).await?;
```

Both return unsigned records in `license_keys`. Verify the selected key with `get_key` or `activate` and check its status before enabling features. Set `detailed` for devices and data objects, or `metadata` for activation counts and license status.

<a name="data-objects"></a>

## Usage-based licensing

To charge one credit per export, create an integer data object named `credits` on the license. For the application, create an access token with **Decrement Int Value** permission and set **Key Lock** to `-1`. In this example, `usage_token` holds that token.

```rust
use cryptolens::methods::Data;

let data = Data::new(usage_token);
data.decrement_int_value_to_key(product_id, &license_key, "credits", 1, Some(0)).await?;
// Start the export only after the debit succeeds.
```

`Some(0)` sets the lower bound. If the customer has no credits left, the server rejects the request. If the request times out, check whether the debit went through before retrying.

To add credits after a purchase, call `increment_int_value_to_key` on your backend with a separate token that has **Increment Int Value** permission. Both methods accept a data object name or ID.

If the signed license includes data objects, `license.data_object("credits")` gives you the balance at signing. Call `list_key_data_objects` for the latest balance. See [usage-based licensing](https://help.cryptolens.io/licensing-models/usage-based) and the [data object methods](src/methods/data.rs) for more examples.

<a name="usage-events"></a>

## Feature usage

To see how often customers start a report, [record a usage event](https://help.cryptolens.io/examples/data-collection) when they run the command. Set `event_token` to an access token with **Register Event** permission. Recording an event doesn't deduct a credit.

```rust
use cryptolens::methods::{Analytics, RegisterEvent};

let analytics = Analytics::new(event_token);
let event = RegisterEvent {
    product_id: Some(product_id),
    key: Some(&license_key),
    feature_name: "YearReportGenerator",
    event_name: "start",
    ..Default::default()
};
analytics.register_event(&event).await?;
```

For a standalone event, supply `machine_code` instead of the product ID and license key. To retry an event, reuse the `client_event_id` (a GUID) from the first attempt.

To run the [usage example](examples/register_event.rs) from this repository, set `CRYPTOLENS_ACCESS_TOKEN` to the event token and `CRYPTOLENS_PRODUCT_ID` to your product ID. Run `cargo run --example register_event -- YOUR_LICENSE_KEY`. You can pass the GUID as the second argument.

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

A successful run releases its test device and floating seat, removes its two temporary data objects, and records two labeled events in usage history. [Live tests](tests/live_sample.rs)

</details>

## Existing integrations

> Keep using the same machine code when you upgrade so customers don't have to register their devices again. The Rust helper matches Python's `GetMachineCode(v=2)` on Linux, macOS and Windows, and .NET's `GetMachineCodePI(v: 2)` on Windows.

<details>
<summary>Upgrading from 0.0.1 or Git 0.0.2</summary>

**Version 0.0.1**

Replace the blocking `KeyActivate` call with `Key::activate` in an async function. Use snake_case fields such as `license.key` and load saved licenses with `LicenseKey::load_from_string`.

**Git version 0.0.2**

You can keep `Client::key_activate`, its builder and the explicit signature check. To have the SDK verify responses automatically with a custom client, use `Key::with_client`.

- Handle `ActivatedMachine::ip` as `Option<IpAddr>` and include `floating_expires` when constructing an `ActivatedMachine`.
- Read `DataObject::int_value` as an `i32`. Hidden IDs are returned as `None`.
- Update exhaustive matches on `Error` to cover verification and machine code errors.

</details>

## AI-assisted integration

Use the [Devolens skills](https://help.cryptolens.io/getting-started/build-with-ai) with your coding assistant to add a license check to an async Rust application. The [Devolens MCP server](https://help.cryptolens.io/getting-started/mcp) lets an assistant work with your account using the permissions you grant.
