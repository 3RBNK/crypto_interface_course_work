use der::asn1::ObjectIdentifier;
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use streebog::{Streebog256, Streebog512};
use zeroize::Zeroizing;

use super::CryptoError;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum HybridKdf {
    HkdfStreebog256,
    HkdfStreebog512,
}

pub(super) struct MessageKeys {
    pub(super) encryption: Zeroizing<[u8; 32]>,
    pub(super) authentication: Zeroizing<[u8; 32]>,
}

impl HybridKdf {
    pub(super) const fn hmac_oid(self) -> ObjectIdentifier {
        match self {
            Self::HkdfStreebog256 => ObjectIdentifier::new_unwrap("1.2.643.7.1.1.4.1"),
            Self::HkdfStreebog512 => ObjectIdentifier::new_unwrap("1.2.643.7.1.1.4.2"),
        }
    }

    pub(super) fn derive(
        self,
        vko_secret: &[u8; 32],
        kem_secret: &[u8],
        salt: &[u8; 32],
        context: &[u8],
    ) -> Result<MessageKeys, CryptoError> {
        let kem_secret: &[u8; 32] = kem_secret
            .try_into()
            .map_err(|_| CryptoError::KeyAgreement)?;
        let mut ikm = Zeroizing::new([0; 64]);
        ikm[..32].copy_from_slice(vko_secret);
        ikm[32..].copy_from_slice(kem_secret);

        let mut output = Zeroizing::new([0; 64]);
        let info = &[b"hybrid-pkcs11/v1".as_slice(), context];
        let result = match self {
            Self::HkdfStreebog256 => Hkdf::<Streebog256>::new(Some(salt), ikm.as_ref())
                .expand_multi_info(info, output.as_mut()),
            Self::HkdfStreebog512 => Hkdf::<Streebog512>::new(Some(salt), ikm.as_ref())
                .expand_multi_info(info, output.as_mut()),
        };
        result.map_err(|_| CryptoError::KeyAgreement)?;

        let mut encryption = Zeroizing::new([0; 32]);
        encryption.copy_from_slice(&output[..32]);
        let mut authentication = Zeroizing::new([0; 32]);
        authentication.copy_from_slice(&output[32..]);
        Ok(MessageKeys {
            encryption,
            authentication,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_streebog_reference_vectors() -> Result<(), CryptoError> {
        let vko = std::array::from_fn(|i| i as u8);
        let kem: [u8; 32] = std::array::from_fn(|i| i as u8 + 32);
        let salt = std::array::from_fn(|i| i as u8 + 64);
        let context = [0x30, 0x03, 0x02, 0x01, 0x01];
        let vectors = [
            (
                HybridKdf::HkdfStreebog256,
                [
                    0xe7, 0x9e, 0x66, 0x00, 0x93, 0xde, 0x92, 0xb9, 0x9d, 0x28, 0xb3, 0x45, 0x3b,
                    0xcb, 0x79, 0x6d, 0x6c, 0x10, 0x22, 0x2b, 0x96, 0x1b, 0x99, 0xbb, 0x99, 0xb1,
                    0x09, 0x21, 0xb5, 0xa6, 0x09, 0xb1, 0x30, 0xaf, 0x28, 0x32, 0x24, 0xbd, 0xc2,
                    0x04, 0x1f, 0x30, 0x99, 0xe1, 0x88, 0x64, 0xd7, 0xbc, 0x13, 0xfb, 0xd9, 0xdf,
                    0xa9, 0xaa, 0x20, 0x1c, 0xce, 0x51, 0x65, 0x25, 0x29, 0x9c, 0x75, 0x61,
                ],
            ),
            (
                HybridKdf::HkdfStreebog512,
                [
                    0xcd, 0x21, 0xb9, 0x55, 0xcc, 0x36, 0x40, 0xf3, 0xbf, 0x29, 0x31, 0x60, 0x5f,
                    0x72, 0xbe, 0xa2, 0xc9, 0x0f, 0x03, 0x99, 0x50, 0x79, 0x53, 0x3f, 0x50, 0x33,
                    0xa3, 0xff, 0xa8, 0x9c, 0x31, 0xf5, 0x49, 0xa1, 0x3a, 0x04, 0x61, 0xc5, 0x1e,
                    0xa2, 0xac, 0x9f, 0x6f, 0xea, 0x23, 0x4e, 0xd6, 0x5a, 0xdb, 0xaf, 0xf2, 0xc3,
                    0xbe, 0x44, 0x0c, 0xa9, 0xd1, 0xe2, 0x12, 0xd7, 0xa2, 0xb4, 0x74, 0x9b,
                ],
            ),
        ];

        for (kdf, expected) in vectors {
            let keys = kdf.derive(&vko, &kem, &salt, &context)?;
            assert_eq!(keys.encryption.as_ref(), &expected[..32], "{kdf:?}");
            assert_eq!(keys.authentication.as_ref(), &expected[32..], "{kdf:?}");
        }

        Ok(())
    }
}
