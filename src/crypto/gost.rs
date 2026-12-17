use std::ffi::{c_char, c_int, c_void};
use std::ptr::{self, NonNull};
use std::sync::Mutex;

use cmac::{Cmac, Mac};
use ctr::cipher::{KeyIvInit, StreamCipher};
use der::asn1::ObjectIdentifier;
use foreign_types::ForeignType;
use kuznyechik::Kuznyechik;
use openssl::asn1::Asn1Object;
use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Private, Public};
use openssl::pkey_ctx::PkeyCtx;
use openssl_sys as ffi;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::CryptoError;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum VkoCurve {
    Tc26_256A,
    Tc26_256B,
}

impl VkoCurve {
    pub(super) const fn oid(self) -> ObjectIdentifier {
        match self {
            Self::Tc26_256A => ObjectIdentifier::new_unwrap("1.2.643.7.1.2.1.1.1"),
            Self::Tc26_256B => ObjectIdentifier::new_unwrap("1.2.643.7.1.2.1.1.2"),
        }
    }

    fn nid(self) -> Result<c_int, ErrorStack> {
        Ok(Asn1Object::from_str(&self.oid().to_string())?
            .nid()
            .as_raw())
    }
}

unsafe extern "C" {
    fn ENGINE_by_id(id: *const c_char) -> *mut ffi::ENGINE;
    fn ENGINE_init(engine: *mut ffi::ENGINE) -> c_int;
    fn ENGINE_finish(engine: *mut ffi::ENGINE) -> c_int;
    fn ENGINE_free(engine: *mut ffi::ENGINE) -> c_int;
    fn ENGINE_register_pkey_asn1_meths(engine: *mut ffi::ENGINE) -> c_int;
    fn ENGINE_get_pkey_asn1_meth(
        engine: *mut ffi::ENGINE,
        nid: c_int,
    ) -> *const ffi::EVP_PKEY_ASN1_METHOD;
    fn EVP_PKEY_get0_asn1(key: *const ffi::EVP_PKEY) -> *const ffi::EVP_PKEY_ASN1_METHOD;
    fn EVP_PKEY_get0(key: *const ffi::EVP_PKEY) -> *mut c_void;
}

pub(super) struct GostEngine(NonNull<ffi::ENGINE>);

impl GostEngine {
    const PARAMSET: c_int = ffi::EVP_PKEY_ALG_CTRL + 1;
    const SET_VKO: c_int = ffi::EVP_PKEY_ALG_CTRL + 11;
    const SET_IV: c_int = 8;
    const PUBLIC_KEY_OID: &'static str = "1.2.643.7.1.1.1.1";
    const STREEBOG_256_OID: &'static str = "1.2.643.7.1.1.2.2";

    pub(super) fn open() -> Result<Self, CryptoError> {
        static ENGINE_LOAD: Mutex<()> = Mutex::new(());
        let _load_guard = ENGINE_LOAD
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);

        openssl::init();
        unsafe {
            let engine = NonNull::new(ENGINE_by_id(c"gost".as_ptr()))
                .ok_or_else(|| CryptoError::GostUnavailable(ErrorStack::get()))?;
            if ENGINE_init(engine.as_ptr()) != 1 {
                let error = ErrorStack::get();
                ENGINE_free(engine.as_ptr());
                return Err(CryptoError::GostUnavailable(error));
            }

            let engine = Self(engine);
            if ENGINE_register_pkey_asn1_meths(engine.0.as_ptr()) != 1 {
                return Err(CryptoError::GostUnavailable(ErrorStack::get()));
            }

            Ok(engine)
        }
    }

    pub(super) fn generate(&self, curve: VkoCurve) -> Result<PKey<Private>, CryptoError> {
        let algorithm = Asn1Object::from_str(Self::PUBLIC_KEY_OID)?.nid().as_raw();
        let raw_context = unsafe { ffi::EVP_PKEY_CTX_new_id(algorithm, self.0.as_ptr()) };
        let mut context = Self::context(raw_context)?;
        context.keygen_init()?;
        Self::control(&context, Self::PARAMSET, curve.nid()?, ptr::null_mut())?;

        Ok(context.keygen()?)
    }

    pub(super) fn agree(
        &self,
        curve: VkoCurve,
        private: &PKey<Private>,
        peer_der: &[u8],
        mut ukm: [u8; 16],
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        if ukm == [0; 16] {
            return Err(CryptoError::InvalidContainer);
        }

        let peer = self.decode_public_key(curve, peer_der)?;

        let raw_context = unsafe { ffi::EVP_PKEY_CTX_new(private.as_ptr(), self.0.as_ptr()) };
        let mut context = Self::context(raw_context)?;
        context.derive_init()?;
        context.derive_set_peer(&peer)?;
        let digest = Asn1Object::from_str(Self::STREEBOG_256_OID)?.nid().as_raw();
        Self::control(&context, Self::SET_VKO, digest, ptr::null_mut())?;
        Self::control(&context, Self::SET_IV, 16, ukm.as_mut_ptr().cast())?;

        let mut secret = Zeroizing::new([0; 32]);
        if context.derive(Some(secret.as_mut()))? != secret.len() {
            return Err(CryptoError::KeyAgreement);
        }

        Ok(secret)
    }

    pub(super) fn decode_public_key(
        &self,
        curve: VkoCurve,
        encoded: &[u8],
    ) -> Result<PKey<Public>, CryptoError> {
        let peer = PKey::public_key_from_der(encoded).map_err(|_| CryptoError::InvalidKey)?;
        let algorithm = Asn1Object::from_str(Self::PUBLIC_KEY_OID)?.nid().as_raw();
        if peer.id().as_raw() != algorithm {
            return Err(CryptoError::InvalidKey);
        }

        unsafe {
            let method = ENGINE_get_pkey_asn1_meth(self.0.as_ptr(), algorithm);
            if method.is_null() || EVP_PKEY_get0_asn1(peer.as_ptr()) != method {
                return Err(CryptoError::InvalidKey);
            }

            let key = EVP_PKEY_get0(peer.as_ptr()).cast::<ffi::EC_KEY>();
            if key.is_null() {
                return Err(CryptoError::InvalidKey);
            }
            let group = ffi::EC_KEY_get0_group(key);
            if group.is_null()
                || ffi::EC_GROUP_get_curve_name(group) != curve.nid()?
                || ffi::EC_KEY_check_key(key) != 1
            {
                return Err(CryptoError::InvalidKey);
            }
        }

        if peer.public_key_to_der()? != encoded {
            return Err(CryptoError::InvalidKey);
        }

        Ok(peer)
    }

    fn context(raw: *mut ffi::EVP_PKEY_CTX) -> Result<PkeyCtx<Private>, ErrorStack> {
        let raw = NonNull::new(raw).ok_or_else(ErrorStack::get)?;
        Ok(unsafe { PkeyCtx::from_ptr(raw.as_ptr()) })
    }

    fn control(
        context: &PkeyCtx<Private>,
        command: c_int,
        number: c_int,
        data: *mut c_void,
    ) -> Result<(), ErrorStack> {
        let result =
            unsafe { ffi::EVP_PKEY_CTX_ctrl(context.as_ptr(), -1, -1, command, number, data) };
        if result <= 0 {
            return Err(ErrorStack::get());
        }

        Ok(())
    }
}

impl Drop for GostEngine {
    fn drop(&mut self) {
        unsafe {
            ENGINE_finish(self.0.as_ptr());
            ENGINE_free(self.0.as_ptr());
        }
    }
}

pub(super) struct KuznyechikCtrOmac;

impl KuznyechikCtrOmac {
    pub(super) const OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.643.7.1.1.5.2");
    pub(super) const TAG_LEN: usize = 16;

    pub(super) fn apply_ctr(
        key: &[u8; 32],
        iv: &[u8; 8],
        data: &mut [u8],
    ) -> Result<(), CryptoError> {
        let mut counter = [0; 16];
        counter[..iv.len()].copy_from_slice(iv);

        ctr::Ctr64BE::<Kuznyechik>::new(key.into(), (&counter).into())
            .try_apply_keystream(data)
            .map_err(|_| CryptoError::MessageTooLong)
    }

    pub(super) fn tag(key: &[u8; 32], header: &[u8], ciphertext: &[u8]) -> [u8; Self::TAG_LEN] {
        Self::mac(key, header, ciphertext)
            .finalize()
            .into_bytes()
            .into()
    }

    pub(super) fn verify(
        key: &[u8; 32],
        header: &[u8],
        ciphertext: &[u8],
        tag: &[u8],
    ) -> Result<(), CryptoError> {
        Self::mac(key, header, ciphertext)
            .verify_slice(tag)
            .map_err(|_| CryptoError::Authentication)
    }

    fn mac(key: &[u8; 32], header: &[u8], ciphertext: &[u8]) -> Cmac<Kuznyechik> {
        let mut mac = <Cmac<Kuznyechik> as ctr::cipher::KeyInit>::new(key.into());
        mac.update(header);
        mac.update(ciphertext);
        mac
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vko_matches_reference_on_tc26_256a() -> Result<(), CryptoError> {
        let pkcs8 = [
            0x30, 0x40, 0x02, 0x01, 0x00, 0x30, 0x17, 0x06, 0x08, 0x2a, 0x85, 0x03, 0x07, 0x01,
            0x01, 0x01, 0x01, 0x30, 0x0b, 0x06, 0x09, 0x2a, 0x85, 0x03, 0x07, 0x01, 0x02, 0x01,
            0x01, 0x01, 0x04, 0x22, 0x04, 0x20, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let expected = [
            0x62, 0x5e, 0x10, 0x8f, 0x8a, 0x34, 0xc5, 0x39, 0x13, 0xe9, 0x0e, 0x5f, 0x63, 0xf9,
            0x65, 0xe9, 0xb9, 0xbd, 0x68, 0xcf, 0x1c, 0xe8, 0x42, 0x17, 0x36, 0xd3, 0x04, 0x36,
            0xab, 0x46, 0xa1, 0x7e,
        ];
        let mut ukm = [0; 16];
        ukm[0] = 1;

        let gost = GostEngine::open()?;
        let key = PKey::private_key_from_pkcs8(&pkcs8)?;
        let peer = key.public_key_to_der()?;
        let secret = gost.agree(VkoCurve::Tc26_256A, &key, &peer, ukm)?;

        assert_eq!(*secret, expected);
        Ok(())
    }

    #[test]
    fn kuznyechik_ctr_and_omac_known_answers() -> Result<(), CryptoError> {
        let key = [
            0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
            0x66, 0x77, 0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10, 0x01, 0x23, 0x45, 0x67,
            0x89, 0xab, 0xcd, 0xef,
        ];
        let plaintext = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x00, 0xff, 0xee, 0xdd, 0xcc, 0xbb, 0xaa,
            0x99, 0x88, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
            0xcc, 0xee, 0xff, 0x0a, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa,
            0xbb, 0xcc, 0xee, 0xff, 0x0a, 0x00, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
            0xaa, 0xbb, 0xcc, 0xee, 0xff, 0x0a, 0x00, 0x11,
        ];
        let iv = 0x1234_5678_90ab_cef0_u64.to_be_bytes();
        let expected_ciphertext = [
            0xf1, 0x95, 0xd8, 0xbe, 0xc1, 0x0e, 0xd1, 0xdb, 0xd5, 0x7b, 0x5f, 0xa2, 0x40, 0xbd,
            0xa1, 0xb8, 0x85, 0xee, 0xe7, 0x33, 0xf6, 0xa1, 0x3e, 0x5d, 0xf3, 0x3c, 0xe4, 0xb3,
            0x3c, 0x45, 0xde, 0xe4, 0xa5, 0xea, 0xe8, 0x8b, 0xe6, 0x35, 0x6e, 0xd3, 0xd5, 0xe8,
            0x77, 0xf1, 0x35, 0x64, 0xa3, 0xa5, 0xcb, 0x91, 0xfa, 0xb1, 0xf2, 0x0c, 0xba, 0xb6,
            0xd1, 0xc6, 0xd1, 0x58, 0x20, 0xbd, 0xba, 0x73,
        ];
        let expected_tag = [
            0x33, 0x6f, 0x4d, 0x29, 0x60, 0x59, 0xfb, 0xe3, 0x4d, 0xde, 0xb3, 0x5b, 0x37, 0x74,
            0x9c, 0x67,
        ];

        let mut ciphertext = plaintext;
        KuznyechikCtrOmac::apply_ctr(&key, &iv, &mut ciphertext)?;
        assert_eq!(ciphertext, expected_ciphertext);
        assert_eq!(
            KuznyechikCtrOmac::tag(&key, &plaintext[..16], &plaintext[16..]),
            expected_tag
        );

        Ok(())
    }
}
