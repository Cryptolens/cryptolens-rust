use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::{pkey::{KeyType, PKey}, sha::sha256, sign::Verifier};
use serde::Deserialize;
use serde_json::Value;

pub const LOCAL_ML_DSA_LICENSE_FORMAT: &str = "MLDsaV1";

/// Returns authenticated license claims. Apply machine, expiry and lease policy before use.
pub fn verify_local_ml_dsa_license(
    response_json: &str,
    trusted_public_key_pem: &[u8],
    product_id: u32,
    license_key: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Response {
        result: u32,
        signed_payload: String,
        signature: String,
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SignedPayload {
        format: String,
        algorithm: String,
        key_id: String,
        license: Value,
    }

    let response: Response = serde_json::from_str(response_json)?;
    if response.result != 0 {
        return Err("The License Server request failed.".into());
    }
    let payload = STANDARD.decode(response.signed_payload)?;
    let signature = STANDARD.decode(response.signature)?;
    let key = PKey::public_key_from_pem(trusted_public_key_pem)?;
    if !key.is_a(KeyType::ML_DSA_44)
        || !Verifier::new_without_digest(&key)?.verify_oneshot(&signature, &payload)?
    {
        return Err("The ML-DSA signature is invalid.".into());
    }

    let signed: SignedPayload = serde_json::from_slice(&payload)?;
    let key_id: String = sha256(&key.public_key_to_der()?)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if signed.format != LOCAL_ML_DSA_LICENSE_FORMAT
        || signed.algorithm != "ML-DSA-44"
        || signed.key_id != key_id
        || signed.license["ProductId"].as_u64() != Some(u64::from(product_id))
        || signed.license["Key"].as_str() != Some(license_key)
    {
        return Err("The signed license claims do not match the request.".into());
    }
    Ok(signed.license)
}
