# Cryptolens Client API for Rust

Use this Rust SDK to verify licenses, manage data objects, and track usage with the [Devolens Web API](https://app.cryptolens.io/docs/api/v3).

## Key Verification

Use `methods::Key` for online license checks, `models::LicenseKey` for saved licenses, and `helpers` for device identifiers. Create one `Key` handle with your access token and your account's RSA public key in XML format. Reuse it across calls.

```rust
use cryptolens::{helpers, methods::Key};

let keys = Key::new(access_token, rsa_public_key)?;
let machine_code = helpers::get_machine_code()?;
let license = keys.activate(product_id, entered_license_key, Some(&machine_code)).await?;
```

`activate` requires **Activate** permission. It verifies the signature and product ID, and compares the license key when the signed response includes it. For a node-locked license, set **Maximum Number of Machines** above zero and check `license.is_on_right_machine(&machine_code)`. For unlimited machines, pass `None` to `activate`. Before enabling a feature, apply your application's blocking, expiry and feature checks.

The machine-code helper follows Python's `GetMachineCode(v=2)` on Windows, Linux and macOS. On Windows it also follows .NET's `GetMachineCodePI(v: 2)`. When migrating a .NET application on Linux or macOS, pass its existing machine code to retain its device registrations.

For a read-only lookup, use `keys.get_key(product_id, entered_license_key).await?` with **GetKey** permission. This method verifies the signature and product, and can return a blocked license. To set a friendly name or other activation options, pass the existing `KeyActivateParams` builder's result to `keys.activate_with_params(params)`.

To release a device, call `keys.deactivate(product_id, entered_license_key, &machine_code, DeactivationMode::NodeLocked).await?` with **Deactivate** permission. Use `DeactivationMode::Floating` to release just the floating seat. Both modes are in `cryptolens::methods::DeactivationMode`.

On a verified license, `license.data_object("max_projects")` returns the first matching custom value as `Option<&DataObject>`. It also works on saved licenses. Use `license.expires_at()?` to read the signed expiry as `std::time::SystemTime`. The `expires` field retains its Unix timestamp.

To run the [node-locked activation example](examples/activate.rs), set `CRYPTOLENS_ACCESS_TOKEN`, `CRYPTOLENS_PRODUCT_ID`, and `CRYPTOLENS_PUBLIC_KEY_FILE` (the path to your public key XML file), then run `cargo run --example activate -- YOUR_LICENSE_KEY`. Building the SDK requires the [OpenSSL libraries and headers](https://docs.rs/openssl/latest/openssl/#automatic).

## Offline Verification

Save the signed response returned by activation or lookup. When loading it, supply your account public key and the maximum offline age allowed by your application as a `std::time::Duration`.

```rust
use cryptolens::models::LicenseKey;

let saved = license.save_as_string()?;
let cached = LicenseKey::load_from_string(rsa_public_key, &saved, Some(max_offline_age))?;
if cached.product_id != product_id {
    return Err(cryptolens::Error::ProductMismatch);
}
```

The saved string preserves the original signed payload and signature. Rust can exchange this format with Python's `LicenseKey.save_as_string` and .NET's `SaveAsString` for string-signed responses (`SignMethod=1`). Pass `None` to verify a signature without an age limit. Apply your usual license and device checks after loading. The [offline example](examples/from_str.rs) uses a signed sample and runs with `cargo run --example from_str`.

## Customer Licenses

Look up licenses on your backend by customer ID with **Get Customer Licenses** permission. For a customer supplying their own secret, use **Get Customer Licenses By Secret** permission. Customer lookups return licenses across products, so keep the ID-based permission on your backend.

```rust
use cryptolens::methods::Customer;

let customers = Customer::new(backend_token);
let by_id = customers.get_customer_licenses(customer_id, Default::default()).await?;

let customers = Customer::new(secret_lookup_token);
let by_secret = customers.get_customer_licenses_by_secret(customer_secret, Default::default()).await?;
```

Both results have a `license_keys` field containing the customer's unsigned license records, including their product IDs and license key strings. An empty list means the customer has no licenses. Select a license for your product and verify it with `Key::activate` or `Key::get_key`. To include device registrations and data objects, set `detailed: true` in `cryptolens::models::CustomerLicenseOptions`. Set `metadata: true` to retrieve activation counts and license status in the `metadata` field, indexed by global license ID.

## Data Objects

`methods::Data` takes an access token with the permission for each operation. For example, to spend one prepaid credit before running an export, give the application's access token **DecrementIntValue** permission and provision a data object named `credits` on the license.

```rust
use cryptolens::methods::Data;

let data = Data::new(access_token);
data.decrement_int_value_to_key(product_id, license_key, "credits", 1, Some(0)).await?;
// Run the export after the server accepts the debit.
```

`increment_int_value_to_key` counts usage. Pass `None` for an unbounded counter. Both methods take either the data-object ID or its unique name on the license. If a response is lost, reconcile the operation before retrying a debit or increment. To fetch fresh values, call `list_key_data_objects(product_id, license_key, None)`. To refresh a signed offline copy, call `Key::get_key` with a **GetKey** access token and save the returned license.

Use `add_data_object_to_key`, `set_int_value_to_key`, `set_string_value_to_key`, and `remove_data_object_to_key` to manage a license's objects. On your backend, `add_data_object` and `list_data_objects` accept a `DataObjectOwner` for an account, product, or license. Use the returned object ID with `set_int_value`, `set_string_value`, or `remove_data_object`.

## Usage Events

`methods::Analytics::register_event` corresponds to `AI.RegisterEvent` in Python and .NET. It takes an access token with **RegisterEvent** permission. Send the product ID with the license key to count reporting licenses. You can also send a standalone event identified by a machine code.

The [feature usage example](examples/register_event.rs) records one `YearReportGenerator` start. Set `CRYPTOLENS_ACCESS_TOKEN` and `CRYPTOLENS_PRODUCT_ID`, then run `cargo run --example register_event -- YOUR_LICENSE_KEY`. To support retries, pass that occurrence's non-empty GUID as a second argument on the first attempt and each retry. Give each distinct occurrence its own ID.

## Testing With a Sample License

Set up a node-locked sample license with an available device slot and floating seat, and assign it to a test customer. The signed license must expose its global ID, customer, and activated machines. Enable **Activate**, **Deactivate**, **Get Key**, **Register Event**, **Get Events**, **Get Customer Licenses**, and **Get Customer Licenses By Secret** on the test token. Give it the **Add Data Object**, **List Data Objects**, **Set Int Value**, **Set String Value**, **Increment Int Value**, **Decrement Int Value**, and **Remove Data Object** permissions. The customer lookups span products, and the standalone event uses a token without a product or key lock.

Set the sample credentials once in the PowerShell session where you run Cargo. Use your account's RSA public key XML file and the secret of the customer who owns the sample license.

```powershell
$env:CRYPTOLENS_ACCESS_TOKEN = [Net.NetworkCredential]::new('', (Read-Host 'Sample access token' -AsSecureString)).Password
$env:CRYPTOLENS_PRODUCT_ID = Read-Host 'Sample product ID'
$env:CRYPTOLENS_LICENSE_KEY = [Net.NetworkCredential]::new('', (Read-Host 'Sample license key' -AsSecureString)).Password
$env:CRYPTOLENS_PUBLIC_KEY_FILE = Read-Host 'Path to the RSA public key XML file'
$env:CRYPTOLENS_CUSTOMER_SECRET = [Net.NetworkCredential]::new('', (Read-Host 'Sample customer secret' -AsSecureString)).Password
```

Run the offline tests and the [live sample tests](tests/live_sample.rs) from the SDK checkout with one command.

```shell
cargo test -- --include-ignored
```

The suite verifies a signed lookup and its saved copy, activates and releases a test device, and checks out and releases a short floating seat through the older activation API. It reads the customer ID from the signed license and checks both customer lookups.

The [data-object tests](tests/live_sample/data_objects.rs) create two uniquely named objects on the sample license. They check stored integers and strings, exercise both counter bounds, and confirm removal through both the license-key and general data methods. Each run also records two labeled usage events, one associated with the license and one with a synthetic device only. The tests read both back and check that retrying the license event recorded it once.

Plain `cargo test` runs the offline tests.

## Existing Integrations

If your application uses the published `0.0.1` crate, you can keep using its blocking `KeyActivate` call with that version. To upgrade to `0.1.0`, switch to the async activation example above and use snake_case model fields (for example, `license.key` in place of `license.Key`). For saved licenses, replace `LicenseKey::from_str` and the separate signature check with `LicenseKey::load_from_string`. Keep using the same machine code when upgrading an application with existing device registrations.

If you use the earlier Git SDK (`0.0.2`), `Client::key_activate`, its parameter builder, and the explicit signature check remain available at the same paths. To reuse a configured HTTP client with automatic verification, use `Key::with_client`.

When upgrading from `0.0.2`, handle `ActivatedMachine::ip` as `Option<IpAddr>` and `DataObject::int_value` as `i32`. These types support missing IP addresses and negative data-object values. The response model now reads the API's uppercase `ID` and represents hidden IDs as `None`. If you match every `Error` variant, include the new verification and machine-code errors.

## Roadmap

* [x] Parse the server message when an activation fails and return an appropriate error.
* [ ] Review the handling of errors from third-party libraries.
* [x] Expose license expiry as a standard Rust time while preserving the Unix timestamp.
* [ ] Review public names for Rust naming conventions.
