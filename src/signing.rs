//! Select verification from the caller's trusted key, never from a server response.

#[cfg(not(feature = "ml-dsa"))]
use crate::Error;
use crate::Result;
use crate::models::{PublicKey, RsaKeyValue};

pub(crate) enum VerificationKey {
    Rsa(PublicKey),
    #[cfg(feature = "ml-dsa")]
    MlDsa44(PublicKey),
}

impl VerificationKey {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let text = text.trim().trim_start_matches('\u{feff}').trim_start();
        if text.starts_with('<') {
            let key = RsaKeyValue::from_xml_str(text)?.try_into()?;
            return Ok(Self::Rsa(key));
        }

        #[cfg(feature = "ml-dsa")]
        {
            ml_dsa::parse(text).map(Self::MlDsa44)
        }
        #[cfg(not(feature = "ml-dsa"))]
        {
            Err(Error::Custom(
                "Expected an RSA XML public key. For ML-DSA-44, enable the ml-dsa feature.".into(),
            ))
        }
    }
}

#[cfg(feature = "ml-dsa")]
pub(crate) mod ml_dsa {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use openssl::pkey::{KeyType, PKey};
    use openssl::sha::sha256;
    use openssl::sign::Verifier;
    use serde::Deserialize;

    use crate::models::{LicenseKey, PublicKey};
    use crate::{Error, Result};

    pub(crate) const FORMAT: &str = "MLDsaV1";

    pub(super) fn parse(text: &str) -> Result<PublicKey> {
        let key = if text.starts_with("-----BEGIN PUBLIC KEY-----") {
            PKey::public_key_from_pem(text.as_bytes())?
        } else {
            let der = STANDARD.decode(text)?;
            let key = PKey::public_key_from_der(&der)?;
            if key.public_key_to_der()? != der {
                return Err(Error::InvalidPublicKey);
            }
            key
        };
        if !key.is_a(KeyType::ML_DSA_44) {
            return Err(Error::InvalidPublicKey);
        }
        Ok(key)
    }

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct SignedPayload {
        format: String,
        algorithm: String,
        key_id: String,
        license: LicenseKey,
    }

    pub(crate) fn verify(key: &PublicKey, payload: &[u8], signature: &[u8]) -> Result<LicenseKey> {
        if !Verifier::new_without_digest(key)?.verify_oneshot(signature, payload)? {
            return Err(Error::InvalidSignature);
        }

        // The entire payload is signed, including its format, key ID and any metadata.
        let signed: SignedPayload = serde_json::from_slice(payload)?;
        let key_id: String = sha256(&key.public_key_to_der()?)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        if signed.format != FORMAT || signed.algorithm != "ML-DSA-44" || signed.key_id != key_id {
            return Err(Error::SignatureFormat);
        }
        Ok(signed.license)
    }
}
