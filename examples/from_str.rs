use cryptolens::models::LicenseKey;

fn main() -> cryptolens::Result<()> {
    let public_key = include_str!("data/public-key.xml");
    let saved_response = include_str!("data/license.skm");
    let license = LicenseKey::load_from_string(public_key, saved_response, None)?;

    println!(
        "Verified the saved license for product {}.",
        license.product_id
    );
    Ok(())
}
