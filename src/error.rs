use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("ssl error: {0}")]
    Ssl(#[from] openssl::error::ErrorStack),

    #[error("http client error: {0}")]
    Client(#[from] reqwest::Error),

    #[error("api error: {0}")]
    Api(String),

    #[error("the response does not contain a signed license")]
    MissingSignature,

    #[error("expected an RSA XML public key or an ML-DSA-44 publisher public key")]
    InvalidPublicKey,

    #[error("the signed response format does not match the public key")]
    SignatureFormat,

    #[error("the license signature is invalid")]
    InvalidSignature,

    #[error("the signed license belongs to a different product")]
    ProductMismatch,

    #[error("the signed license key does not match the requested key")]
    LicenseKeyMismatch,

    #[error("the signature is outside the allowed offline time window")]
    SignatureAge,

    #[error("a machine code could not be obtained on this device")]
    MachineCodeUnavailable,

    #[error("base64 decoding error: {0}")]
    Decode(#[from] base64::DecodeError),

    #[error("json (de)serialization error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("xml (de)serialization error: {0}")]
    Xml(#[from] serde_xml_rs::Error),

    #[error("custom error: {0}")]
    Custom(String),

    #[error("missing field error: {0}")]
    UninitializedField(#[from] derive_builder::UninitializedFieldError),
}
