use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::{
    pkey::{KeyType, PKey},
    sha::sha256,
    sign::Verifier,
};
use serde::Deserialize;
use serde_json::Value;
use std::{fs::File, io::Read, path::Path};

pub const LOCAL_ML_DSA_LICENSE_FORMAT: &str = "MLDsaV1";

/// Reads a hosted .skm file and verifies it with the trusted publisher key.
pub fn verify_ml_dsa_activation_file(
    path: impl AsRef<Path>,
    trusted_publisher_key_pem: &[u8],
    product_id: u32,
    license_key: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    const MAX_SIZE: usize = 8 * 1024 * 1024;
    let mut json = String::new();
    File::open(path)?
        .take((MAX_SIZE + 1) as u64)
        .read_to_string(&mut json)?;
    if json.len() > MAX_SIZE {
        return Err("The activation file exceeds 8 MiB.".into());
    }
    verify_local_ml_dsa_license(&json, trusted_publisher_key_pem, product_id, license_key)
}

/// Returns authenticated license claims. Apply machine, expiry and lease policy before use.
pub fn verify_local_ml_dsa_license(
    response_json: &str,
    trusted_public_key_pem: &[u8],
    product_id: u32,
    license_key: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    let signed = verify_envelope(
        response_json,
        trusted_public_key_pem,
        LOCAL_ML_DSA_LICENSE_FORMAT,
    )?;
    let license = &signed["license"];
    if license["ProductId"].as_u64() != Some(u64::from(product_id))
        || license["Key"].as_str() != Some(license_key)
    {
        return Err("The signed license claims do not match the request.".into());
    }
    Ok(license.clone())
}

pub(crate) fn read_ml_dsa_44_key(
    trusted_public_key_pem: &[u8],
) -> Result<PKey<openssl::pkey::Public>, Box<dyn std::error::Error>> {
    let key_text = std::str::from_utf8(trusted_public_key_pem)?.trim();
    let key = if key_text.contains("-----BEGIN ") {
        PKey::public_key_from_pem(key_text.as_bytes())?
    } else {
        let der = STANDARD.decode(key_text)?;
        let key = PKey::public_key_from_der(&der)?;
        if key.public_key_to_der()? != der {
            return Err("Invalid SubjectPublicKeyInfo public key.".into());
        }
        key
    };
    if !key.is_a(KeyType::ML_DSA_44) {
        return Err("A trusted ML-DSA-44 public key is required.".into());
    }
    Ok(key)
}

fn verify_envelope(
    response_json: &str,
    trusted_public_key_pem: &[u8],
    format: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Response {
        result: u32,
        signed_payload: String,
        signature: String,
    }

    let response: Response = serde_json::from_str(response_json)?;
    if response.result != 0 {
        return Err("The License Server request failed.".into());
    }
    let payload = STANDARD.decode(response.signed_payload)?;
    let signature = STANDARD.decode(response.signature)?;
    let key = read_ml_dsa_44_key(trusted_public_key_pem)?;
    if !Verifier::new_without_digest(&key)?.verify_oneshot(&signature, &payload)? {
        return Err("The ML-DSA signature is invalid.".into());
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SignedPayload {
        format: String,
        algorithm: String,
        key_id: String,
        #[serde(flatten)]
        claims: serde_json::Map<String, Value>,
    }

    let signed: SignedPayload = serde_json::from_slice(&payload)?;
    let key_id: String = sha256(&key.public_key_to_der()?)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    if signed.format != format || signed.algorithm != "ML-DSA-44" || signed.key_id != key_id {
        return Err("The signed ML-DSA format or key identifier is invalid.".into());
    }
    Ok(Value::Object(signed.claims))
}
