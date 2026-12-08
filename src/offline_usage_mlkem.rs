use base64::{Engine, engine::general_purpose::STANDARD};
use foreign_types::ForeignType;
use openssl::{
    error::ErrorStack,
    pkey::{KeyType, PKey},
    pkey_ctx::PkeyCtx,
    rand::rand_bytes,
    symm::{Cipher, encrypt_aead},
};
use serde::Serialize;
use serde_json::{Value, json};
use std::time::Duration;
use zeroize::Zeroizing;

const FORMAT: &str = "MLKem768Aes256GcmV1";

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OfflineUsageEntry {
    pub data_object_id: i64,
    pub increment: i32,
}

pub struct OfflineUsageUpload {
    pub product_id: i32,
    pub license_key: String,
    pub data: String,
}

#[derive(Debug, thiserror::Error)]
pub enum OfflineUsageError {
    #[error("Invalid offline usage batch or entry.")]
    InvalidBatch,
    #[error("Expected an ML-KEM-768 public key in PEM format.")]
    InvalidKey,
    #[error("Unexpected ML-KEM-768 encapsulation length.")]
    InvalidEncapsulation,
    #[error(transparent)]
    Crypto(#[from] ErrorStack),
    #[error(transparent)]
    Request(#[from] reqwest::Error),
    #[error("Offline usage upload returned HTTP {0}.")]
    Http(reqwest::StatusCode),
}

/// Builds a batch that can be retained and submitted again after a failed request.
pub fn create_upload(
    public_key_pem: &str,
    product_id: i32,
    license_key: &str,
    batch_id: &str,
    entries: &[OfflineUsageEntry],
) -> Result<OfflineUsageUpload, OfflineUsageError> {
    if product_id <= 0
        || license_key.trim().is_empty()
        || !valid_batch_id(batch_id)
        || entries.is_empty()
        || entries.len() > 1000
        || entries
            .iter()
            .any(|entry| entry.data_object_id <= 0 || entry.increment == i32::MIN)
    {
        return Err(OfflineUsageError::InvalidBatch);
    }
    let public_key = PKey::public_key_from_pem(public_key_pem.as_bytes())?;
    if !public_key.is_a(KeyType::ML_KEM_768) {
        return Err(OfflineUsageError::InvalidKey);
    }
    let context = PkeyCtx::new(&public_key)?;
    let mut secret = Zeroizing::new([0u8; 32]);
    let mut secret_len = secret.len();
    let mut encapsulation = [0u8; 1088];
    let mut encapsulation_len = encapsulation.len();

    // OpenSSL owns the context. The output pointers and lengths refer to live, distinct buffers.
    let encapsulated = unsafe {
        openssl_sys::EVP_PKEY_encapsulate_init(context.as_ptr(), std::ptr::null()) == 1
            && openssl_sys::EVP_PKEY_encapsulate(
                context.as_ptr(),
                encapsulation.as_mut_ptr(),
                &mut encapsulation_len,
                secret.as_mut_ptr(),
                &mut secret_len,
            ) == 1
    };
    if !encapsulated {
        return Err(ErrorStack::get().into());
    }
    if secret_len != secret.len() || encapsulation_len != encapsulation.len() {
        return Err(OfflineUsageError::InvalidEncapsulation);
    }

    let plaintext = Zeroizing::new(
        json!({"batchId": batch_id.to_ascii_lowercase(), "entries": entries}).to_string(),
    );
    let aad = format!("{FORMAT}\n{product_id}\n{license_key}");
    let mut nonce = [0u8; 12];
    rand_bytes(&mut nonce)?;
    let mut tag = [0u8; 16];
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        secret.as_ref(),
        Some(&nonce),
        aad.as_bytes(),
        plaintext.as_bytes(),
        &mut tag,
    )?;
    let mut envelope =
        Vec::with_capacity(encapsulation.len() + nonce.len() + ciphertext.len() + tag.len());
    envelope.extend_from_slice(&encapsulation);
    envelope.extend_from_slice(&nonce);
    envelope.extend_from_slice(&ciphertext);
    envelope.extend_from_slice(&tag);
    Ok(OfflineUsageUpload {
        product_id,
        license_key: license_key.to_owned(),
        data: STANDARD.encode(envelope),
    })
}

pub async fn upload_values(
    token: &str,
    upload: &OfflineUsageUpload,
) -> Result<Value, OfflineUsageError> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let response = client
        .post("https://api.cryptolens.io/api/data/UploadValuesToKey")
        .form(&[
            ("token", token),
            ("ProductId", &upload.product_id.to_string()),
            ("Key", &upload.license_key),
            ("DataFormat", FORMAT),
            ("Data", &upload.data),
        ])
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(OfflineUsageError::Http(response.status()));
    }
    Ok(response.json().await?)
}

fn valid_batch_id(batch_id: &str) -> bool {
    batch_id.len() == 36
        && batch_id != "00000000-0000-0000-0000-000000000000"
        && batch_id
            .bytes()
            .enumerate()
            .all(|(index, value)| match index {
                8 | 13 | 18 | 23 => value == b'-',
                _ => value.is_ascii_hexdigit(),
            })
}
