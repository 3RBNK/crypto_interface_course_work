use cryptoki_sys::*;
use std::collections::HashMap;
use std::{ptr, slice};

use super::utils::{Abi, CkError, CkResult};
use crate::core::attribute::{AttributeKind, AttributeType, AttributeValue};
use crate::core::object::{HybridKey, Object, ObjectClass, ObjectError};

static ATTRIBUTE_TYPES: &[(CK_ATTRIBUTE_TYPE, AttributeType)] = &[
    (CKA_CLASS, AttributeType::Class),
    (CKA_TOKEN, AttributeType::Token),
    (CKA_PRIVATE, AttributeType::Private),
    (CKA_LABEL, AttributeType::Label),
    (CKA_MODIFIABLE, AttributeType::Modifiable),
    (CKA_COPYABLE, AttributeType::Copyable),
    (CKA_DESTROYABLE, AttributeType::Destroyable),
    (CKA_KEY_TYPE, AttributeType::KeyType),
    (CKA_ID, AttributeType::Id),
    (CKA_VALUE, AttributeType::Value),
    (CKA_LOCAL, AttributeType::Local),
    (CKA_KEY_GEN_MECHANISM, AttributeType::KeyGenMechanism),
    (CKA_SENSITIVE, AttributeType::Sensitive),
    (CKA_EXTRACTABLE, AttributeType::Extractable),
    (CKA_ALWAYS_SENSITIVE, AttributeType::AlwaysSensitive),
    (CKA_NEVER_EXTRACTABLE, AttributeType::NeverExtractable),
    (CKA_ENCRYPT, AttributeType::Encrypt),
    (CKA_DECRYPT, AttributeType::Decrypt),
    (CKA_SIGN, AttributeType::Sign),
    (CKA_VERIFY, AttributeType::Verify),
    (CKA_DERIVE, AttributeType::Derive),
    (CKA_WRAP, AttributeType::Wrap),
    (CKA_UNWRAP, AttributeType::Unwrap),
];

static OBJECT_CLASSES: &[(CK_OBJECT_CLASS, ObjectClass)] = &[
    (CKO_DATA, ObjectClass::Data),
    (CKO_CERTIFICATE, ObjectClass::Certificate),
    (CKO_PUBLIC_KEY, ObjectClass::PublicKey),
    (CKO_PRIVATE_KEY, ObjectClass::PrivateKey),
    (CKO_SECRET_KEY, ObjectClass::SecretKey),
    (CKO_DOMAIN_PARAMETERS, ObjectClass::DomainParameters),
];

pub(super) struct AttributeTemplate;

impl AttributeTemplate {
    pub(super) unsafe fn read(
        template: CK_ATTRIBUTE_PTR,
        count: CK_ULONG,
    ) -> CkResult<HashMap<AttributeType, AttributeValue>> {
        let len = Self::length(template, count)?;
        let mut attributes = HashMap::new();
        if len == 0 {
            return Ok(attributes);
        }

        for attribute in unsafe { slice::from_raw_parts(template, len) } {
            let kind = AttributeCodec::attribute_type(attribute.type_)?;
            let value = unsafe { AttributeCodec::decode(kind, attribute) }.map_err(CkError::rv)?;

            if attributes
                .get(&kind)
                .is_some_and(|previous| previous != &value)
            {
                return Err(CKR_TEMPLATE_INCONSISTENT);
            }

            attributes.insert(kind, value);
        }

        Ok(attributes)
    }

    pub(super) unsafe fn write(
        object: &Object,
        template: CK_ATTRIBUTE_PTR,
        count: CK_ULONG,
    ) -> CkResult {
        let len = Self::length(template, count)?;
        if len == 0 {
            return Ok(());
        }

        let mut result = Ok(());

        for attribute in unsafe { slice::from_raw_parts_mut(template, len) } {
            if let Err(rv) = unsafe { Self::write_one(object, attribute) } {
                attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                result = Err(rv);
            }
        }

        result
    }

    fn length(template: CK_ATTRIBUTE_PTR, count: CK_ULONG) -> CkResult<usize> {
        let len = Abi::array_len::<CK_ATTRIBUTE>(count)?;
        Abi::require(
            len == 0 || (!template.is_null() && template.is_aligned()),
            CKR_ARGUMENTS_BAD,
        )?;
        Ok(len)
    }

    unsafe fn write_one(object: &Object, attribute: &mut CK_ATTRIBUTE) -> CkResult {
        let kind = AttributeCodec::attribute_type(attribute.type_)?;
        if kind == AttributeType::Value
            && matches!(object.hybrid_key(), Some(HybridKey::Private(_)))
        {
            return Err(CKR_ATTRIBUTE_SENSITIVE);
        }

        let value = object
            .get_attribute(kind)
            .ok_or(CKR_ATTRIBUTE_TYPE_INVALID)?;
        let bytes = AttributeCodec::encode(&value).map_err(CkError::rv)?;
        let required = CK_ULONG::try_from(bytes.len()).map_err(|_| CKR_GENERAL_ERROR)?;

        if !attribute.pValue.is_null() {
            Abi::require(attribute.ulValueLen >= required, CKR_BUFFER_TOO_SMALL)?;
            if !bytes.is_empty() {
                unsafe {
                    ptr::copy_nonoverlapping(bytes.as_ptr(), attribute.pValue.cast(), bytes.len())
                };
            }
        }

        attribute.ulValueLen = required;
        Ok(())
    }
}

struct AttributeCodec;

impl AttributeCodec {
    fn attribute_type(raw: CK_ATTRIBUTE_TYPE) -> CkResult<AttributeType> {
        ATTRIBUTE_TYPES
            .iter()
            .find_map(|&(id, kind)| (id == raw).then_some(kind))
            .ok_or(CKR_ATTRIBUTE_TYPE_INVALID)
    }

    unsafe fn decode(
        kind: AttributeType,
        attribute: &CK_ATTRIBUTE,
    ) -> Result<AttributeValue, ObjectError> {
        match kind.kind() {
            AttributeKind::Bool => unsafe { Self::read_bool(attribute) }.map(AttributeValue::Bool),
            AttributeKind::Ulong => unsafe { Self::read_scalar::<CK_ULONG>(attribute) }
                .map(|value| AttributeValue::Ulong(value as u64)),
            AttributeKind::Bytes => {
                unsafe { Self::read_bytes(attribute) }.map(AttributeValue::Bytes)
            }
            AttributeKind::String => String::from_utf8(unsafe { Self::read_bytes(attribute)? })
                .map(AttributeValue::String)
                .map_err(|_| ObjectError::AttributeValueInvalid),
            AttributeKind::Class => {
                let raw = unsafe { Self::read_scalar::<CK_OBJECT_CLASS>(attribute)? };
                OBJECT_CLASSES
                    .iter()
                    .find_map(|&(id, class)| (id == raw).then_some(class))
                    .map(AttributeValue::Class)
                    .ok_or(ObjectError::AttributeValueInvalid)
            }
        }
    }

    fn encode(value: &AttributeValue) -> Result<Vec<u8>, ObjectError> {
        match value {
            AttributeValue::Bool(value) => Ok(vec![if *value { CK_TRUE } else { CK_FALSE }]),
            AttributeValue::Ulong(value) => CK_ULONG::try_from(*value)
                .map(|raw| raw.to_ne_bytes().to_vec())
                .map_err(|_| ObjectError::AttributeValueInvalid),
            AttributeValue::Class(class) => OBJECT_CLASSES
                .iter()
                .find(|&&(_, candidate)| candidate == *class)
                .map(|(raw, _)| raw.to_ne_bytes().to_vec())
                .ok_or(ObjectError::AttributeValueInvalid),
            AttributeValue::String(value) => Ok(value.as_bytes().to_vec()),
            AttributeValue::Bytes(value) => Ok(value.clone()),
        }
    }

    unsafe fn read_bool(attribute: &CK_ATTRIBUTE) -> Result<bool, ObjectError> {
        match unsafe { Self::read_scalar::<CK_BBOOL>(attribute)? } {
            CK_TRUE => Ok(true),
            CK_FALSE => Ok(false),
            _ => Err(ObjectError::AttributeValueInvalid),
        }
    }

    unsafe fn read_scalar<T: Copy>(attribute: &CK_ATTRIBUTE) -> Result<T, ObjectError> {
        if attribute.pValue.is_null() || attribute.ulValueLen as usize != size_of::<T>() {
            return Err(ObjectError::AttributeValueInvalid);
        }
        Ok(unsafe { attribute.pValue.cast::<T>().read_unaligned() })
    }

    unsafe fn read_bytes(attribute: &CK_ATTRIBUTE) -> Result<Vec<u8>, ObjectError> {
        let len = Abi::array_len::<u8>(attribute.ulValueLen)
            .map_err(|_| ObjectError::AttributeValueInvalid)?;
        if len == 0 {
            return Ok(Vec::new());
        }
        if attribute.pValue.is_null() {
            return Err(ObjectError::AttributeValueInvalid);
        }
        Ok(unsafe { slice::from_raw_parts(attribute.pValue.cast::<u8>(), len) }.to_vec())
    }
}
