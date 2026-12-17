use der::asn1::{ObjectIdentifier, OctetStringRef};
use der::{Decode, Encode, Sequence};
use openssl::pkey::PKey;
use openssl::rand::rand_bytes;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::gost::{GostEngine, KuznyechikCtrOmac};
use super::kdf::MessageKeys;
use super::{CryptoError, HybridKdf, MlKem, VkoCurve};

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct HybridParameters {
    pub curve: VkoCurve,
    pub kem: MlKem,
    pub kdf: HybridKdf,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct HybridPublicKey {
    parameters: HybridParameters,
    vko: Vec<u8>,
    kem: Vec<u8>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct HybridKeyPair {
    public: HybridPublicKey,
    vko_private: Zeroizing<Vec<u8>>,
    kem_private: Zeroizing<Vec<u8>>,
}

impl HybridPublicKey {
    pub fn from_der(encoded: &[u8]) -> Result<Self, CryptoError> {
        let key = PublicKeyDer::from_der(encoded).map_err(|_| CryptoError::InvalidKey)?;
        let parameters = key.parameters()?;

        parameters.kem.validate_public_key(key.kem_key.as_bytes())?;
        GostEngine::open()?.decode_public_key(parameters.curve, key.vko_key.as_bytes())?;

        Ok(Self {
            parameters,
            vko: key.vko_key.as_bytes().to_vec(),
            kem: key.kem_key.as_bytes().to_vec(),
        })
    }

    pub fn to_der(&self) -> Result<Vec<u8>, CryptoError> {
        let key = PublicKeyDer {
            version: PublicKeyDer::VERSION,
            curve: self.parameters.curve.oid(),
            kem: self.parameters.kem.oid(),
            kdf_hmac: self.parameters.kdf.hmac_oid(),
            cipher: KuznyechikCtrOmac::OID,
            vko_key: OctetStringRef::new(&self.vko)?,
            kem_key: OctetStringRef::new(&self.kem)?,
        };

        Ok(key.to_der()?)
    }

    pub fn parameters(&self) -> HybridParameters {
        self.parameters
    }
}

#[derive(Sequence)]
struct PublicKeyDer<'a> {
    version: u8,
    curve: ObjectIdentifier,
    kem: ObjectIdentifier,
    kdf_hmac: ObjectIdentifier,
    cipher: ObjectIdentifier,
    vko_key: OctetStringRef<'a>,
    kem_key: OctetStringRef<'a>,
}

impl PublicKeyDer<'_> {
    const VERSION: u8 = 1;

    fn parameters(&self) -> Result<HybridParameters, CryptoError> {
        if self.version != Self::VERSION || self.cipher != KuznyechikCtrOmac::OID {
            return Err(CryptoError::InvalidKey);
        }

        let curve = [VkoCurve::Tc26_256A, VkoCurve::Tc26_256B]
            .into_iter()
            .find(|curve| curve.oid() == self.curve)
            .ok_or(CryptoError::InvalidKey)?;
        let kem = [MlKem::MlKem512, MlKem::MlKem768, MlKem::MlKem1024]
            .into_iter()
            .find(|kem| kem.oid() == self.kem)
            .ok_or(CryptoError::InvalidKey)?;
        let kdf = [HybridKdf::HkdfStreebog256, HybridKdf::HkdfStreebog512]
            .into_iter()
            .find(|kdf| kdf.hmac_oid() == self.kdf_hmac)
            .ok_or(CryptoError::InvalidKey)?;

        Ok(HybridParameters { curve, kem, kdf })
    }
}

impl HybridKeyPair {
    pub fn public_key(&self) -> &HybridPublicKey {
        &self.public
    }
}

pub struct HybridCipher {
    parameters: HybridParameters,
    gost: GostEngine,
}

impl HybridCipher {
    pub fn new(parameters: HybridParameters) -> Result<Self, CryptoError> {
        let gost = GostEngine::open()?;
        Ok(Self { parameters, gost })
    }

    pub fn generate_keypair(&self) -> Result<HybridKeyPair, CryptoError> {
        let vko = self.gost.generate(self.parameters.curve)?;
        let kem = self.parameters.kem.generate()?;
        let public = HybridPublicKey {
            parameters: self.parameters,
            vko: vko.public_key_to_der()?,
            kem: kem.public,
        };

        Ok(HybridKeyPair {
            public,
            vko_private: Zeroizing::new(vko.private_key_to_pkcs8()?),
            kem_private: kem.private,
        })
    }

    pub fn encrypt(
        &self,
        recipient: &HybridPublicKey,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.check_parameters(recipient)?;

        let ephemeral = self.gost.generate(self.parameters.curve)?;
        let ephemeral_der = ephemeral.public_key_to_der()?;
        let kem = self.parameters.kem.encapsulate(&recipient.kem)?;
        let mut ukm = [0; 16];
        while ukm == [0; 16] {
            rand_bytes(&mut ukm)?;
        }
        let mut salt = [0; 32];
        rand_bytes(&mut salt)?;
        let mut iv = [0; 8];
        rand_bytes(&mut iv)?;

        let header = Header::new(
            self.parameters,
            &ephemeral_der,
            &kem.ciphertext,
            &ukm,
            &salt,
            &iv,
        )?;
        let header_der = header.to_der()?;
        let vko_secret = self
            .gost
            .agree(self.parameters.curve, &ephemeral, &recipient.vko, ukm)?;
        let keys = self.derive_keys(recipient, &header_der, &vko_secret, &kem.secret, &salt)?;

        let mut ciphertext = plaintext.to_vec();
        KuznyechikCtrOmac::apply_ctr(&keys.encryption, &iv, &mut ciphertext)?;
        let tag = KuznyechikCtrOmac::tag(&keys.authentication, &header_der, &ciphertext);
        let container = Container {
            header,
            ciphertext: OctetStringRef::new(&ciphertext)?,
            tag: OctetStringRef::new(&tag)?,
        };

        Ok(container.to_der()?)
    }

    pub fn decrypt(
        &self,
        recipient: &HybridKeyPair,
        encoded: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.check_parameters(recipient.public_key())?;

        let container = Container::from_der(encoded).map_err(|_| CryptoError::InvalidContainer)?;
        let header = &container.header;
        header.validate(self.parameters)?;
        let ukm = header
            .ukm
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::InvalidContainer)?;
        let salt = header
            .salt
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::InvalidContainer)?;
        let iv = header
            .iv
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::InvalidContainer)?;
        let header_der = header.to_der()?;

        let private = PKey::private_key_from_pkcs8(&recipient.vko_private)?;
        let vko_secret = self
            .gost
            .agree(
                self.parameters.curve,
                &private,
                header.ephemeral_key.as_bytes(),
                ukm,
            )
            .map_err(|_| CryptoError::Authentication)?;
        let kem_secret = self
            .parameters
            .kem
            .decapsulate(&recipient.kem_private, header.encapsulation.as_bytes())?;
        let keys = self.derive_keys(
            recipient.public_key(),
            &header_der,
            &vko_secret,
            &kem_secret,
            salt,
        )?;
        let ciphertext = container.ciphertext.as_bytes();
        KuznyechikCtrOmac::verify(
            &keys.authentication,
            &header_der,
            ciphertext,
            container.tag.as_bytes(),
        )?;

        let mut plaintext = ciphertext.to_vec();
        KuznyechikCtrOmac::apply_ctr(&keys.encryption, iv, &mut plaintext)?;
        Ok(plaintext)
    }

    fn check_parameters(&self, recipient: &HybridPublicKey) -> Result<(), CryptoError> {
        if recipient.parameters != self.parameters {
            return Err(CryptoError::ParameterMismatch);
        }

        Ok(())
    }

    fn derive_keys(
        &self,
        recipient: &HybridPublicKey,
        header_der: &[u8],
        vko_secret: &[u8; 32],
        kem_secret: &[u8],
        salt: &[u8; 32],
    ) -> Result<MessageKeys, CryptoError> {
        let context = KdfContext {
            header: OctetStringRef::new(header_der)?,
            recipient_vko_key: OctetStringRef::new(&recipient.vko)?,
            recipient_kem_key: OctetStringRef::new(&recipient.kem)?,
        };

        self.parameters
            .kdf
            .derive(vko_secret, kem_secret, salt, &context.to_der()?)
    }
}

#[derive(Sequence)]
struct Header<'a> {
    version: u8,
    curve: ObjectIdentifier,
    kem: ObjectIdentifier,
    kdf_hmac: ObjectIdentifier,
    cipher: ObjectIdentifier,
    ephemeral_key: OctetStringRef<'a>,
    encapsulation: OctetStringRef<'a>,
    ukm: OctetStringRef<'a>,
    salt: OctetStringRef<'a>,
    iv: OctetStringRef<'a>,
}

impl<'a> Header<'a> {
    const VERSION: u8 = 1;

    fn new(
        parameters: HybridParameters,
        ephemeral_key: &'a [u8],
        encapsulation: &'a [u8],
        ukm: &'a [u8; 16],
        salt: &'a [u8; 32],
        iv: &'a [u8; 8],
    ) -> Result<Self, der::Error> {
        Ok(Self {
            version: Self::VERSION,
            curve: parameters.curve.oid(),
            kem: parameters.kem.oid(),
            kdf_hmac: parameters.kdf.hmac_oid(),
            cipher: KuznyechikCtrOmac::OID,
            ephemeral_key: OctetStringRef::new(ephemeral_key)?,
            encapsulation: OctetStringRef::new(encapsulation)?,
            ukm: OctetStringRef::new(ukm)?,
            salt: OctetStringRef::new(salt)?,
            iv: OctetStringRef::new(iv)?,
        })
    }

    fn validate(&self, parameters: HybridParameters) -> Result<(), CryptoError> {
        if self.version != Self::VERSION {
            return Err(CryptoError::InvalidContainer);
        }
        if self.curve != parameters.curve.oid()
            || self.kem != parameters.kem.oid()
            || self.kdf_hmac != parameters.kdf.hmac_oid()
            || self.cipher != KuznyechikCtrOmac::OID
        {
            return Err(CryptoError::ParameterMismatch);
        }

        Ok(())
    }
}

#[derive(Sequence)]
struct Container<'a> {
    header: Header<'a>,
    ciphertext: OctetStringRef<'a>,
    tag: OctetStringRef<'a>,
}

#[derive(Sequence)]
struct KdfContext<'a> {
    header: OctetStringRef<'a>,
    recipient_vko_key: OctetStringRef<'a>,
    recipient_kem_key: OctetStringRef<'a>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy)]
    enum Field {
        Salt,
        Encapsulation,
        Ciphertext,
        Tag,
    }

    #[test]
    fn modified_container_fields_fail_authentication() -> Result<(), CryptoError> {
        let cipher = HybridCipher::new(HybridParameters {
            curve: VkoCurve::Tc26_256A,
            kem: MlKem::MlKem768,
            kdf: HybridKdf::HkdfStreebog256,
        })?;
        let key = cipher.generate_keypair()?;
        let valid = cipher.encrypt(key.public_key(), b"ciphertext with authenticated fields")?;

        for field in [
            Field::Salt,
            Field::Encapsulation,
            Field::Ciphertext,
            Field::Tag,
        ] {
            let mut container = Container::from_der(&valid)?;
            let target = match field {
                Field::Salt => &mut container.header.salt,
                Field::Encapsulation => &mut container.header.encapsulation,
                Field::Ciphertext => &mut container.ciphertext,
                Field::Tag => &mut container.tag,
            };
            let mut modified = target.as_bytes().to_vec();
            modified[0] ^= 1;
            *target = OctetStringRef::new(&modified)?;
            let encoded = container.to_der()?;

            let result = cipher.decrypt(&key, &encoded);

            assert!(
                matches!(result, Err(CryptoError::Authentication)),
                "{field:?}: {result:?}"
            );
        }
        Ok(())
    }
}
