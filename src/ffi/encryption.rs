use std::{collections::HashMap, mem::size_of, slice};

use cryptoki_sys::*;
use zeroize::Zeroizing;

use super::attributes::AttributeTemplate;
use super::utils::{Abi, CkError, CkResult, ModuleAccess};
use crate::core::attribute::{AttributeType, AttributeValue};
use crate::core::mechanism::Mechanism;
use crate::core::object::{HybridKey, Object, ObjectClass, ObjectManager, ObjectStorage};
use crate::core::session::Session;
use crate::crypto::{CryptoError, HybridCipher, HybridKdf, HybridParameters, MlKem, VkoCurve};

pub(super) struct EncryptionApi;

impl EncryptionApi {
    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GenerateKeyPair(
        session: CK_SESSION_HANDLE,
        mechanism: CK_MECHANISM_PTR,
        public_template: CK_ATTRIBUTE_PTR,
        public_count: CK_ULONG,
        private_template: CK_ATTRIBUTE_PTR,
        private_count: CK_ULONG,
        public_handle: CK_OBJECT_HANDLE_PTR,
        private_handle: CK_OBJECT_HANDLE_PTR,
    ) -> CK_RV {
        let result = ModuleAccess::update(|state| {
            let current = state.sessions.get(session as u64).map_err(CkError::rv)?;
            Abi::require(
                !public_handle.is_null()
                    && public_handle.is_aligned()
                    && !private_handle.is_null()
                    && private_handle.is_aligned()
                    && public_handle != private_handle,
                CKR_ARGUMENTS_BAD,
            )?;
            Abi::require(
                state.can_access_private(current.slot_id()),
                CKR_USER_NOT_LOGGED_IN,
            )?;

            let parameters =
                unsafe { MechanismParameters::read(mechanism, Mechanism::HYBRID_KEY_PAIR_GEN)? }
                    .unwrap_or(MechanismParameters::DEFAULT);
            let public_attributes =
                unsafe { AttributeTemplate::read(public_template, public_count)? };
            let private_attributes =
                unsafe { AttributeTemplate::read(private_template, private_count)? };
            let public = KeyTemplate::build(
                current,
                session as u64,
                ObjectClass::PublicKey,
                public_attributes,
            )?;
            let private = KeyTemplate::build(
                current,
                session as u64,
                ObjectClass::PrivateKey,
                private_attributes,
            )?;

            let pair = HybridCipher::new(parameters)
                .and_then(|cipher| cipher.generate_keypair())
                .map_err(|_| CKR_DEVICE_ERROR)?;
            let public = public
                .with_hybrid_key(HybridKey::Public(pair.public_key().clone()))
                .map_err(CkError::rv)?;
            let private = private
                .with_hybrid_key(HybridKey::Private(pair))
                .map_err(CkError::rv)?;

            state
                .objects
                .create_pair(public, private, CK_OBJECT_HANDLE::MAX as u64)
                .map_err(CkError::rv)
        });

        Abi::status(result.map(|(public, private)| unsafe {
            public_handle.write(public as CK_OBJECT_HANDLE);
            private_handle.write(private as CK_OBJECT_HANDLE);
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_EncryptInit(
        session: CK_SESSION_HANDLE,
        mechanism: CK_MECHANISM_PTR,
        key: CK_OBJECT_HANDLE,
    ) -> CK_RV {
        Abi::status(unsafe { Operation::Encrypt.initialize(session, mechanism, key) })
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_DecryptInit(
        session: CK_SESSION_HANDLE,
        mechanism: CK_MECHANISM_PTR,
        key: CK_OBJECT_HANDLE,
    ) -> CK_RV {
        Abi::status(unsafe { Operation::Decrypt.initialize(session, mechanism, key) })
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_Encrypt(
        session: CK_SESSION_HANDLE,
        input: CK_BYTE_PTR,
        input_len: CK_ULONG,
        output: CK_BYTE_PTR,
        output_len: CK_ULONG_PTR,
    ) -> CK_RV {
        Abi::status(unsafe {
            Operation::Encrypt.run(session, input, input_len, output, output_len)
        })
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_Decrypt(
        session: CK_SESSION_HANDLE,
        input: CK_BYTE_PTR,
        input_len: CK_ULONG,
        output: CK_BYTE_PTR,
        output_len: CK_ULONG_PTR,
    ) -> CK_RV {
        Abi::status(unsafe {
            Operation::Decrypt.run(session, input, input_len, output, output_len)
        })
    }
}

#[derive(Clone, Copy)]
enum Operation {
    Encrypt,
    Decrypt,
}

impl Operation {
    fn slot(self, session: &mut Session) -> &mut Option<u64> {
        match self {
            Self::Encrypt => &mut session.encryption_key,
            Self::Decrypt => &mut session.decryption_key,
        }
    }

    unsafe fn initialize(
        self,
        handle: CK_SESSION_HANDLE,
        mechanism: CK_MECHANISM_PTR,
        key: CK_OBJECT_HANDLE,
    ) -> CkResult {
        ModuleAccess::write(|state| {
            let (session, objects, can_access_private) = state
                .operation_context(handle as u64)
                .map_err(CkError::rv)?;
            Abi::require(self.slot(session).is_none(), CKR_OPERATION_ACTIVE)?;
            let requested =
                unsafe { MechanismParameters::read(mechanism, Mechanism::HYBRID_ENCRYPTION)? };
            let key = key as u64;
            let (_, parameters) = self.key(session, objects, can_access_private, key)?;
            Abi::require(
                requested.is_none_or(|value| value == parameters),
                CKR_MECHANISM_PARAM_INVALID,
            )?;
            *self.slot(session) = Some(key);
            Ok(())
        })
    }

    unsafe fn run(
        self,
        handle: CK_SESSION_HANDLE,
        input: CK_BYTE_PTR,
        input_len: CK_ULONG,
        output: CK_BYTE_PTR,
        output_len: CK_ULONG_PTR,
    ) -> CkResult {
        ModuleAccess::write(|state| {
            let (session, objects, can_access_private) = state
                .operation_context(handle as u64)
                .map_err(CkError::rv)?;
            let handle = self
                .slot(session)
                .take()
                .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;
            Abi::require(
                !output_len.is_null() && output_len.is_aligned(),
                CKR_ARGUMENTS_BAD,
            )?;
            let input_len =
                Abi::array_len::<CK_BYTE>(input_len).map_err(|_| self.length_error())?;
            Abi::require(!input.is_null() || input_len == 0, CKR_ARGUMENTS_BAD)?;

            let (key, parameters) = self.key(session, objects, can_access_private, handle)?;
            let cipher = HybridCipher::new(parameters).map_err(|_| CKR_DEVICE_ERROR)?;
            let result = {
                let data = if input_len == 0 {
                    &[]
                } else {
                    unsafe { slice::from_raw_parts(input, input_len) }
                };
                match key {
                    HybridKey::Public(key) => cipher.encrypt(key, data),
                    HybridKey::Private(key) => cipher.decrypt(key, data),
                }
            }
            .map_err(|error| self.crypto_error(error))?;
            let result = Zeroizing::new(result);

            let written = unsafe { Abi::write_list(&result, output, output_len) };
            if output.is_null() || written == Err(CKR_BUFFER_TOO_SMALL) {
                *self.slot(session) = Some(handle);
            }
            written
        })
    }

    fn key<'a>(
        self,
        session: &Session,
        objects: &'a ObjectManager,
        can_access_private: bool,
        handle: u64,
    ) -> CkResult<(&'a HybridKey, HybridParameters)> {
        if matches!(self, Self::Decrypt) {
            Abi::require(can_access_private, CKR_USER_NOT_LOGGED_IN)?;
        }
        let object = objects.get(handle).map_err(|_| CKR_KEY_HANDLE_INVALID)?;
        Abi::require(
            object.is_visible(session.slot_id(), can_access_private),
            CKR_KEY_HANDLE_INVALID,
        )?;
        let key = object.hybrid_key().ok_or(CKR_KEY_TYPE_INCONSISTENT)?;
        let (usage, parameters) = match (self, key) {
            (Self::Encrypt, HybridKey::Public(key)) => (AttributeType::Encrypt, key.parameters()),
            (Self::Decrypt, HybridKey::Private(key)) => {
                (AttributeType::Decrypt, key.public_key().parameters())
            }
            _ => return Err(CKR_KEY_TYPE_INCONSISTENT),
        };
        Abi::require(
            object.get_attribute(usage) == Some(AttributeValue::Bool(true)),
            CKR_KEY_FUNCTION_NOT_PERMITTED,
        )?;
        Ok((key, parameters))
    }

    fn length_error(self) -> CK_RV {
        match self {
            Self::Encrypt => CKR_DATA_LEN_RANGE,
            Self::Decrypt => CKR_ENCRYPTED_DATA_LEN_RANGE,
        }
    }

    fn crypto_error(self, error: CryptoError) -> CK_RV {
        match (self, error) {
            (_, CryptoError::MessageTooLong) => self.length_error(),
            (
                Self::Decrypt,
                CryptoError::InvalidContainer
                | CryptoError::Authentication
                | CryptoError::ParameterMismatch,
            ) => CKR_ENCRYPTED_DATA_INVALID,
            _ => CKR_DEVICE_ERROR,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct MechanismParameters {
    curve: CK_ULONG,
    kem: CK_ULONG,
    kdf: CK_ULONG,
}

impl MechanismParameters {
    const DEFAULT: HybridParameters = HybridParameters {
        curve: VkoCurve::Tc26_256A,
        kem: MlKem::MlKem768,
        kdf: HybridKdf::HkdfStreebog256,
    };

    unsafe fn read(pointer: CK_MECHANISM_PTR, expected: u64) -> CkResult<Option<HybridParameters>> {
        Abi::require(
            !pointer.is_null() && pointer.is_aligned(),
            CKR_ARGUMENTS_BAD,
        )?;
        let mechanism = unsafe { pointer.read() };
        Abi::require(
            mechanism.mechanism as u64 == expected,
            CKR_MECHANISM_INVALID,
        )?;
        if mechanism.pParameter.is_null() && mechanism.ulParameterLen == 0 {
            return Ok(None);
        }

        let parameters = mechanism.pParameter.cast::<Self>();
        Abi::require(
            !parameters.is_null() && mechanism.ulParameterLen as usize == size_of::<Self>(),
            CKR_MECHANISM_PARAM_INVALID,
        )?;
        Ok(Some(unsafe { parameters.read_unaligned() }.decode()?))
    }

    fn decode(self) -> CkResult<HybridParameters> {
        let curve = match self.curve {
            1 => VkoCurve::Tc26_256A,
            2 => VkoCurve::Tc26_256B,
            _ => return Err(CKR_MECHANISM_PARAM_INVALID),
        };
        let kem = match self.kem {
            512 => MlKem::MlKem512,
            768 => MlKem::MlKem768,
            1024 => MlKem::MlKem1024,
            _ => return Err(CKR_MECHANISM_PARAM_INVALID),
        };
        let kdf = match self.kdf {
            256 => HybridKdf::HkdfStreebog256,
            512 => HybridKdf::HkdfStreebog512,
            _ => return Err(CKR_MECHANISM_PARAM_INVALID),
        };
        Ok(HybridParameters { curve, kem, kdf })
    }
}

struct KeyTemplate;

impl KeyTemplate {
    fn build(
        session: &Session,
        owner_handle: u64,
        class: ObjectClass,
        mut attributes: HashMap<AttributeType, AttributeValue>,
    ) -> CkResult<Object> {
        use AttributeType as Kind;
        use AttributeValue as Value;

        if let Some(value) = attributes.remove(&Kind::Class) {
            Abi::require(value == Value::Class(class), CKR_TEMPLATE_INCONSISTENT)?;
        }
        let storage = match attributes.remove(&Kind::Token) {
            Some(Value::Bool(true)) => ObjectStorage::Token,
            Some(Value::Bool(false)) | None => ObjectStorage::Session { owner_handle },
            _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID),
        };
        Abi::require(
            storage != ObjectStorage::Token || session.is_read_write(),
            CKR_SESSION_READ_ONLY,
        )?;
        Abi::require(
            !attributes.contains_key(&Kind::Value),
            CKR_ATTRIBUTE_READ_ONLY,
        )?;
        Self::require_value(
            &mut attributes,
            Kind::KeyType,
            Value::Ulong(Mechanism::HYBRID_KEY_TYPE),
        )?;
        Self::require_value(&mut attributes, Kind::Local, Value::Bool(true))?;
        Self::require_value(
            &mut attributes,
            Kind::KeyGenMechanism,
            Value::Ulong(Mechanism::HYBRID_KEY_PAIR_GEN),
        )?;

        if class == ObjectClass::PrivateKey {
            for (kind, value) in [
                (Kind::Private, true),
                (Kind::Sensitive, true),
                (Kind::AlwaysSensitive, true),
                (Kind::Extractable, false),
                (Kind::NeverExtractable, true),
            ] {
                Self::require_value(&mut attributes, kind, Value::Bool(value))?;
            }
            attributes.entry(Kind::Decrypt).or_insert(Value::Bool(true));
        } else {
            attributes.entry(Kind::Encrypt).or_insert(Value::Bool(true));
        }

        Object::new(session.slot_id(), class, storage, attributes).map_err(CkError::rv)
    }

    fn require_value(
        attributes: &mut HashMap<AttributeType, AttributeValue>,
        kind: AttributeType,
        required: AttributeValue,
    ) -> CkResult {
        Abi::require(
            attributes.entry(kind).or_insert_with(|| required.clone()) == &required,
            CKR_TEMPLATE_INCONSISTENT,
        )
    }
}
