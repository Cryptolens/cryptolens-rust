use cryptolens::models::LicenseKey;

fn main() -> cryptolens::Result<()> {
    // Use the same public key, product ID and license key as during activation.
    let public_key = include_str!("data/public-key.xml");
    let saved_response = include_str!("data/license.skm");
    let license = LicenseKey::load_for_key(
        public_key,
        saved_response,
        3646,
        "MPDWY-PQAOW-FKSCH-SGAAU",
        None,
    )?;

    println!(
        "Verified the saved license for product {}.",
        license.product_id
    );
    Ok(())
}
