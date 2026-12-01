use cryptolens::{helpers, methods::Key};
use std::{env, error::Error, fs};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let access_token = env::var("CRYPTOLENS_ACCESS_TOKEN")?;
    let public_key = fs::read_to_string(env::var("CRYPTOLENS_PUBLIC_KEY_FILE")?)?;
    let product_id = env::var("CRYPTOLENS_PRODUCT_ID")?.parse()?;
    let license_key = env::args()
        .nth(1)
        .ok_or("Pass the license key as the first argument")?;

    let keys = Key::new(access_token, &public_key)?;
    let machine_code = helpers::get_machine_code()?;
    let license = keys
        .activate(product_id, &license_key, Some(&machine_code))
        .await?;

    // This example is for node-locked licenses (Maximum Number of Machines > 0).
    if !license.is_on_right_machine(&machine_code) {
        return Err("The signed license does not include this device".into());
    }
    println!("Activation and signature verification succeeded.");
    Ok(())
}
