use der::asn1::ObjectIdentifier;
use oqs::kem::{Algorithm, Kem};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::CryptoError;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum MlKem {
    MlKem512,
    MlKem768,
    MlKem1024,
}

pub(super) struct KemKeyPair {
    pub(super) public: Vec<u8>,
    pub(super) private: Zeroizing<Vec<u8>>,
}

pub(super) struct Encapsulation {
    pub(super) ciphertext: Vec<u8>,
    pub(super) secret: Zeroizing<Vec<u8>>,
}

impl MlKem {
    pub(super) const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::MlKem512 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.1"),
            Self::MlKem768 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.2"),
            Self::MlKem1024 => ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.4.3"),
        }
    }

    pub(super) fn generate(self) -> Result<KemKeyPair, CryptoError> {
        let (public, private) = self.implementation()?.keypair()?;
        Ok(KemKeyPair {
            public: public.into_vec(),
            private: Zeroizing::new(private.into_vec()),
        })
    }

    pub(super) fn validate_public_key(self, public: &[u8]) -> Result<(), CryptoError> {
        const SEED_LEN: usize = 32;
        const MODULUS: u16 = 3329;

        if public.len() != self.implementation()?.length_public_key() {
            return Err(CryptoError::InvalidKey);
        }

        let coefficients = &public[..public.len() - SEED_LEN];
        let canonical = coefficients.as_chunks::<3>().0.iter().all(|&[a, b, c]| {
            let first = u16::from(a) | (u16::from(b & 0x0f) << 8);
            let second = u16::from(b >> 4) | (u16::from(c) << 4);
            first < MODULUS && second < MODULUS
        });
        if !canonical {
            return Err(CryptoError::InvalidKey);
        }

        Ok(())
    }

    pub(super) fn encapsulate(self, public: &[u8]) -> Result<Encapsulation, CryptoError> {
        let kem = self.implementation()?;
        let public = kem
            .public_key_from_bytes(public)
            .ok_or(CryptoError::InvalidKey)?;
        let (ciphertext, secret) = kem.encapsulate(public)?;
        Ok(Encapsulation {
            ciphertext: ciphertext.into_vec(),
            secret: Zeroizing::new(secret.into_vec()),
        })
    }

    pub(super) fn decapsulate(
        self,
        private: &[u8],
        ciphertext: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
        let kem = self.implementation()?;
        let private = kem
            .secret_key_from_bytes(private)
            .ok_or(CryptoError::InvalidKey)?;
        let ciphertext = kem
            .ciphertext_from_bytes(ciphertext)
            .ok_or(CryptoError::InvalidContainer)?;
        let secret = kem.decapsulate(private, ciphertext)?;
        Ok(Zeroizing::new(secret.into_vec()))
    }

    fn implementation(self) -> Result<Kem, CryptoError> {
        oqs::init();
        let algorithm = match self {
            Self::MlKem512 => Algorithm::MlKem512,
            Self::MlKem768 => Algorithm::MlKem768,
            Self::MlKem1024 => Algorithm::MlKem1024,
        };
        Ok(Kem::new(algorithm)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ml_kem_768_keygen_matches_nist_acvp() -> Result<(), CryptoError> {
        let vector = include_bytes!("../../tests/fixtures/ml-kem-768-acvp-tc26.bin");
        let (seed, expected) = vector.split_at(64);
        let (expected_public, expected_private) = expected.split_at(1184);
        let kem = MlKem::MlKem768.implementation()?;
        let seed = kem.keypair_seed_from_bytes(seed).expect("ACVP seed length");

        let (public, private) = kem.keypair_derand(seed)?;
        let private = Zeroizing::new(private.into_vec());

        assert_eq!(public.as_ref(), expected_public);
        assert!(private.as_slice() == expected_private);
        Ok(())
    }
}
