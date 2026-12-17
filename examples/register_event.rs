use cryptolens::methods::{Analytics, RegisterEvent};
use std::{env, error::Error};

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let analytics = Analytics::new(env::var("CRYPTOLENS_ACCESS_TOKEN")?);
    let product_id = env::var("CRYPTOLENS_PRODUCT_ID")?.parse()?;
    let mut args = env::args().skip(1);
    let license_key = args
        .next()
        .ok_or("Pass the license key as the first argument")?;
    let client_event_id = args.next();

    let event = RegisterEvent {
        product_id: Some(product_id),
        key: Some(&license_key),
        feature_name: "YearReportGenerator",
        event_name: "start",
        client_event_id: client_event_id.as_deref(),
        ..Default::default()
    };
    analytics.register_event(&event).await?;
    println!("Usage event recorded.");
    Ok(())
}
