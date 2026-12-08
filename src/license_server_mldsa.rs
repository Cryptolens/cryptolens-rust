use base64::{Engine as _, engine::general_purpose::STANDARD};
use openssl::{
    md_ctx::MdCtx,
    pkey::{KeyType, PKey, Private},
    rand::rand_bytes,
    sha::sha256,
    sign::Verifier,
};
use serde::Deserialize;
use serde_json::Value;
use std::{fs::File, io::Read, path::Path};

const DELEGATED_CONTEXT: &[u8] = b"DevolensDelegatedAccessTokenV1";
type DelegatedResult<T> = Result<T, Box<dyn std::error::Error>>;

/// Browser approval and its ephemeral, non-exported challenge signing key.
pub struct DelegatedMlDsaApproval {
    pub approval_url: reqwest::Url,
    parent_token: String,
    authorization: String,
    key: PKey<Private>,
    consumed: bool,
}

impl DelegatedMlDsaApproval {
    pub fn begin(
        parent_token: &str,
        machine_code: &str,
        app_name: &str,
        expires: u32,
    ) -> DelegatedResult<Self> {
        let parent: Vec<String> = serde_json::from_slice(&STANDARD.decode(parent_token)?)?;
        let token_id: i32 = parent.first().ok_or("Missing parent token ID")?.parse()?;
        if token_id <= 0 || machine_code.is_empty() || app_name.is_empty() || expires == 0 {
            return Err("Invalid delegated authorization settings.".into());
        }

        let mut seed = [0; 32];
        rand_bytes(&mut seed)?;
        let key = PKey::private_key_from_seed(None, KeyType::ML_DSA_44, None, &seed)?;
        let spki = key.public_key_to_der()?;
        if spki.len() != 1334 {
            return Err("Invalid ML-DSA-44 key encoding.".into());
        }
        let mut nonce = [0; 30];
        rand_bytes(&mut nonce)?;
        let authorization = STANDARD.encode(nonce);
        let mut approval_url = reqwest::Url::parse("https://app.cryptolens.io/User/AuthorizeApp")?;
        approval_url
            .query_pairs_mut()
            .append_pair("Algorithm", "1")
            .append_pair("TokenId", &token_id.to_string())
            .append_pair("MachineCode", machine_code)
            .append_pair("VendorAppName", app_name)
            .append_pair("Expires", &expires.to_string())
            .append_pair("PublicKey", &STANDARD.encode(&spki[22..]))
            .append_pair("AuthorizationToken", &authorization)
            .append_pair("Scope", "{\"GetLicenseKeys\":true}");
        Ok(Self {
            approval_url,
            parent_token: parent_token.to_string(),
            authorization,
            key,
            consumed: false,
        })
    }

    /// Returns None while the user has yet to approve.
    pub async fn complete(&mut self) -> DelegatedResult<Option<String>> {
        if self.consumed {
            return Err("The authorization approval was already used.".into());
        }
        let response = delegated_request(
            "auth/GetChallenge",
            &self.parent_token,
            &[("AuthorizationToken", &self.authorization)],
        )
        .await?;
        let challenge: Value = serde_json::from_str(&response)?;
        if challenge["result"].as_u64() == Some(1)
            && challenge["message"].as_str()
                == Some("The authorization request could not be found.")
        {
            return Ok(None);
        }
        let raw = STANDARD.decode(
            challenge["challenge"]
                .as_str()
                .ok_or("Invalid ML-DSA challenge.")?,
        )?;
        if raw.len() != 30
            || challenge["algorithm"].as_u64() != Some(1)
            || challenge["result"].as_u64() != Some(0)
        {
            return Err("Invalid ML-DSA approval challenge.".into());
        }

        let date = unix_time()?;
        let mut payload = [0; 38];
        payload[..30].copy_from_slice(&raw);
        payload[30..].copy_from_slice(&date.to_le_bytes());
        let mut signing = MdCtx::new()?;
        signing
            .digest_sign_init(None, &self.key)?
            .set_context_string(DELEGATED_CONTEXT)?;
        let mut proof = Vec::new();
        signing.digest_sign_to_vec(&payload, &mut proof)?;
        let result = delegated_request(
            "auth/GetToken",
            &self.parent_token,
            &[
                ("AuthorizationToken", &self.authorization),
                ("Date", &date.to_string()),
                ("SignedChallenge", &STANDARD.encode(proof)),
            ],
        )
        .await?;
        let issued: Value = serde_json::from_str(&result)?;
        let token = issued["token"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or("Delegated authorization failed.")?;
        if issued["result"].as_u64() != Some(0) {
            return Err("Delegated authorization failed.".into());
        }
        self.consumed = true;
        Ok(Some(token.to_string()))
    }
}

pub async fn get_delegated_ml_dsa_licenses(
    token: &str,
    publisher: &[u8],
    machine: &str,
) -> DelegatedResult<Vec<Value>> {
    let response = delegated_request(
        "user/GetLicenseKeys",
        token,
        &[
            ("MachineCode", machine),
            ("LicenseFormat", LOCAL_ML_DSA_LICENSE_FORMAT),
        ],
    )
    .await?;
    verify_delegated_ml_dsa_licenses(&response, publisher, machine)
}

pub fn verify_delegated_ml_dsa_licenses(
    response: &str,
    publisher: &[u8],
    machine: &str,
) -> DelegatedResult<Vec<Value>> {
    let signed = verify_envelope(response, publisher, "MLDsaLicenseKeysV1")?;
    let now = unix_time()?;
    let date = signed["signDate"]
        .as_i64()
        .ok_or("Missing signed collection timestamp.")?;
    let devices = signed["activatedMachineCodes"]
        .as_array()
        .ok_or("Missing signed device list.")?;
    let licenses = signed["licenses"]
        .as_array()
        .ok_or("Missing signed license list.")?;
    if date < now - 300
        || date > now + 30
        || devices.iter().any(|d| !d.is_string())
        || (!devices.is_empty() && !devices.iter().any(|d| d.as_str() == Some(machine)))
        || licenses.iter().any(|l| {
            l["ProductId"].as_u64().unwrap_or(0) == 0
                || l["Key"].as_str().is_none_or(|key| key.trim().is_empty())
        })
    {
        return Err("Invalid or unauthorized signed license collection.".into());
    }
    Ok(licenses.clone())
}

fn unix_time() -> DelegatedResult<i64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .try_into()?)
}

async fn delegated_request(
    endpoint: &str,
    token: &str,
    fields: &[(&str, &str)],
) -> DelegatedResult<String> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(15))
        .build()?;
    let mut params = fields.to_vec();
    params.push(("token", token));
    let mut response = client
        .post(format!("https://api.cryptolens.io/api/{endpoint}"))
        .form(&params)
        .send()
        .await?;
    if response.status() != reqwest::StatusCode::OK {
        return Err("The delegated request failed.".into());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len() + chunk.len() > 8 * 1024 * 1024 {
            return Err("The delegated response exceeds 8 MiB.".into());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body)?)
}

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
    let key = PKey::public_key_from_pem(trusted_public_key_pem)?;
    if !key.is_a(KeyType::ML_DSA_44)
        || !Verifier::new_without_digest(&key)?.verify_oneshot(&signature, &payload)?
    {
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
