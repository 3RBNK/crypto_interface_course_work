mod gost;
mod hybrid;
mod kdf;
mod kem;

use std::fmt;

pub use gost::VkoCurve;
pub use hybrid::{HybridCipher, HybridKeyPair, HybridParameters, HybridPublicKey};
pub use kdf::HybridKdf;
pub use kem::MlKem;

#[derive(Debug)]
pub enum CryptoError {
    GostUnavailable(openssl::error::ErrorStack),
    OpenSsl(openssl::error::ErrorStack),
    Kem(oqs::Error),
    Der(der::Error),
    InvalidKey,
    InvalidContainer,
    ParameterMismatch,
    KeyAgreement,
    Authentication,
    MessageTooLong,
}

impl fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::GostUnavailable(error) => write!(formatter, "gost-engine unavailable: {error}"),
            Self::OpenSsl(error) => write!(formatter, "OpenSSL: {error}"),
            Self::Kem(error) => write!(formatter, "liboqs: {error}"),
            Self::Der(error) => write!(formatter, "DER: {error}"),
            Self::InvalidKey => formatter.write_str("invalid public or private key"),
            Self::InvalidContainer => formatter.write_str("invalid hybrid ciphertext container"),
            Self::ParameterMismatch => formatter.write_str("hybrid parameters do not match"),
            Self::KeyAgreement => formatter.write_str("key agreement failed"),
            Self::Authentication => formatter.write_str("hybrid ciphertext authentication failed"),
            Self::MessageTooLong => formatter.write_str("message exceeds the counter range"),
        }
    }
}

impl std::error::Error for CryptoError {}

impl From<openssl::error::ErrorStack> for CryptoError {
    fn from(error: openssl::error::ErrorStack) -> Self {
        Self::OpenSsl(error)
    }
}

impl From<oqs::Error> for CryptoError {
    fn from(error: oqs::Error) -> Self {
        Self::Kem(error)
    }
}

impl From<der::Error> for CryptoError {
    fn from(error: der::Error) -> Self {
        Self::Der(error)
    }
}
