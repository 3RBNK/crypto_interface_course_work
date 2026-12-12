use cryptoki_sys::*;

use std::collections::HashMap;
use std::{ptr, slice};

use crate::core::attribute::{
    AttributeType,
    AttributeValue,
};

use crate::core::object::{
    ObjectClass,
    ObjectError,
};

use crate::ffi::utils::object_error_to_rv;

pub(super) fn attribute_type_from_ck(
    attribute_type: CK_ATTRIBUTE_TYPE,
) -> Result<AttributeType, ObjectError> {
    match attribute_type {
        CKA_CLASS => Ok(AttributeType::Class),
        CKA_TOKEN => Ok(AttributeType::Token),
        CKA_PRIVATE => Ok(AttributeType::Private),
        CKA_LABEL => Ok(AttributeType::Label),
        CKA_MODIFIABLE => Ok(AttributeType::Modifiable),
        CKA_COPYABLE => Ok(AttributeType::Copyable),
        CKA_DESTROYABLE => Ok(AttributeType::Destroyable),

        CKA_KEY_TYPE => Ok(AttributeType::KeyType),
        CKA_ID => Ok(AttributeType::Id),
        CKA_VALUE => Ok(AttributeType::Value),
        CKA_LOCAL => Ok(AttributeType::Local),
        CKA_KEY_GEN_MECHANISM => Ok(AttributeType::KeyGenMechanism),

        CKA_SENSITIVE => Ok(AttributeType::Sensitive),
        CKA_EXTRACTABLE => Ok(AttributeType::Extractable),
        CKA_ALWAYS_SENSITIVE => Ok(AttributeType::AlwaysSensitive),
        CKA_NEVER_EXTRACTABLE => Ok(AttributeType::NeverExtractable),

        CKA_ENCRYPT => Ok(AttributeType::Encrypt),
        CKA_DECRYPT => Ok(AttributeType::Decrypt),
        CKA_SIGN => Ok(AttributeType::Sign),
        CKA_VERIFY => Ok(AttributeType::Verify),
        CKA_DERIVE => Ok(AttributeType::Derive),
        CKA_WRAP => Ok(AttributeType::Wrap),
        CKA_UNWRAP => Ok(AttributeType::Unwrap),

        _ => Err(ObjectError::AttributeTypeInvalid),
    }
}

pub(super) fn attribute_type_to_ck(
    attribute_type: AttributeType,
) -> CK_ATTRIBUTE_TYPE {
    match attribute_type {
        AttributeType::Class => CKA_CLASS,
        AttributeType::Token => CKA_TOKEN,
        AttributeType::Private => CKA_PRIVATE,
        AttributeType::Label => CKA_LABEL,
        AttributeType::Modifiable => CKA_MODIFIABLE,
        AttributeType::Copyable => CKA_COPYABLE,
        AttributeType::Destroyable => CKA_DESTROYABLE,

        AttributeType::KeyType => CKA_KEY_TYPE,
        AttributeType::Id => CKA_ID,
        AttributeType::Value => CKA_VALUE,
        AttributeType::Local => CKA_LOCAL,
        AttributeType::KeyGenMechanism => CKA_KEY_GEN_MECHANISM,

        AttributeType::Sensitive => CKA_SENSITIVE,
        AttributeType::Extractable => CKA_EXTRACTABLE,
        AttributeType::AlwaysSensitive => CKA_ALWAYS_SENSITIVE,
        AttributeType::NeverExtractable => CKA_NEVER_EXTRACTABLE,

        AttributeType::Encrypt => CKA_ENCRYPT,
        AttributeType::Decrypt => CKA_DECRYPT,
        AttributeType::Sign => CKA_SIGN,
        AttributeType::Verify => CKA_VERIFY,
        AttributeType::Derive => CKA_DERIVE,
        AttributeType::Wrap => CKA_WRAP,
        AttributeType::Unwrap => CKA_UNWRAP,
    }
}

pub(super) fn object_class_from_ck(
    class: CK_OBJECT_CLASS,
) -> Result<ObjectClass, ObjectError> {
    match class {
        CKO_DATA => Ok(ObjectClass::Data),
        CKO_CERTIFICATE => Ok(ObjectClass::Certificate),
        CKO_PUBLIC_KEY => Ok(ObjectClass::PublicKey),
        CKO_PRIVATE_KEY => Ok(ObjectClass::PrivateKey),
        CKO_SECRET_KEY => Ok(ObjectClass::SecretKey),
        CKO_DOMAIN_PARAMETERS => Ok(ObjectClass::DomainParameters),

        _ => Err(ObjectError::AttributeValueInvalid),
    }
}

pub(super) fn object_class_to_ck(
    class: ObjectClass,
) -> CK_OBJECT_CLASS {
    match class {
        ObjectClass::Data => CKO_DATA,
        ObjectClass::Certificate => CKO_CERTIFICATE,
        ObjectClass::PublicKey => CKO_PUBLIC_KEY,
        ObjectClass::PrivateKey => CKO_PRIVATE_KEY,
        ObjectClass::SecretKey => CKO_SECRET_KEY,
        ObjectClass::DomainParameters => CKO_DOMAIN_PARAMETERS,
    }
}

unsafe fn read_bool(
    attribute: &CK_ATTRIBUTE,
) -> Result<bool, ObjectError> {
    if attribute.pValue.is_null()
        || attribute.ulValueLen as usize != size_of::<CK_BBOOL>()
    {
        return Err(ObjectError::AttributeValueInvalid);
    }

    let value = unsafe {
        attribute.pValue.cast::<CK_BBOOL>().read()
    };

    match value {
        CK_TRUE => Ok(true),
        CK_FALSE => Ok(false),
        _ => Err(ObjectError::AttributeValueInvalid),
    }
}

unsafe fn read_ulong(
    attribute: &CK_ATTRIBUTE,
) -> Result<CK_ULONG, ObjectError> {
    if attribute.pValue.is_null()
        || attribute.ulValueLen as usize != size_of::<CK_ULONG>()
    {
        return Err(ObjectError::AttributeValueInvalid);
    }

    let value = unsafe {
        attribute.pValue
            .cast::<CK_ULONG>()
            .read_unaligned()
    };

    Ok(value)
}

unsafe fn read_bytes(
    attribute: &CK_ATTRIBUTE,
) -> Result<Vec<u8>, ObjectError> {
    let len = usize::try_from(attribute.ulValueLen)
        .map_err(|_| ObjectError::AttributeValueInvalid)?;

    if len == 0 {
        return Ok(Vec::new());
    }

    if attribute.pValue.is_null() || len > isize::MAX as usize {
        return Err(ObjectError::AttributeValueInvalid);
    }

    let bytes = unsafe {
        slice::from_raw_parts(
            attribute.pValue.cast::<u8>(),
            len,
        )
    };

    Ok(bytes.to_vec())
}

pub(super) unsafe fn read_attribute_value(
    attribute_type: AttributeType,
    attribute: &CK_ATTRIBUTE,
) -> Result<AttributeValue, ObjectError> {
    let value = match attribute_type {
        AttributeType::Class => {
            let raw = unsafe {
                read_ulong(attribute)?
            };

            AttributeValue::Class(
                object_class_from_ck(raw)?
            )
        }

        AttributeType::Token
        | AttributeType::Private
        | AttributeType::Modifiable
        | AttributeType::Copyable
        | AttributeType::Destroyable
        | AttributeType::Local
        | AttributeType::Sensitive
        | AttributeType::Extractable
        | AttributeType::AlwaysSensitive
        | AttributeType::NeverExtractable
        | AttributeType::Encrypt
        | AttributeType::Decrypt
        | AttributeType::Sign
        | AttributeType::Verify
        | AttributeType::Derive
        | AttributeType::Wrap
        | AttributeType::Unwrap => {
            AttributeValue::Bool(
                unsafe { read_bool(attribute)? }
            )
        }

        AttributeType::KeyType
        | AttributeType::KeyGenMechanism => {
            AttributeValue::Ulong(
                unsafe { read_ulong(attribute)? } as u64
            )
        }

        AttributeType::Id
        | AttributeType::Value => {
            AttributeValue::Bytes(
                unsafe { read_bytes(attribute)? }
            )
        }

        AttributeType::Label => {
            let bytes = unsafe {
                read_bytes(attribute)?
            };

            let string = String::from_utf8(bytes)
                .map_err(|_| ObjectError::AttributeValueInvalid)?;

            AttributeValue::String(string)
        }
    };

    attribute_type.validate_value(&value)?;

    Ok(value)
}

pub(super) unsafe fn read_template(
    p_template: CK_ATTRIBUTE_PTR,
    count: CK_ULONG,
) -> Result<HashMap<AttributeType, AttributeValue>, CK_RV> {
    let count = usize::try_from(count)
        .map_err(|_| CKR_ARGUMENTS_BAD)?;

    if count == 0 {
        return Ok(HashMap::new());
    }

    if p_template.is_null()
        || !p_template.is_aligned()
        || count > isize::MAX as usize / size_of::<CK_ATTRIBUTE>()
    {
        return Err(CKR_ARGUMENTS_BAD);
    }

    let template = unsafe {
        slice::from_raw_parts(p_template, count)
    };

    let mut attributes = HashMap::new();

    for attribute in template {
        let attribute_type =
            attribute_type_from_ck(attribute.type_)
                .map_err(object_error_to_rv)?;

        let value = unsafe {
            read_attribute_value(attribute_type, attribute)
        }
            .map_err(object_error_to_rv)?;

        if let Some(previous) = attributes.get(&attribute_type) {
            if previous != &value {
                return Err(CKR_TEMPLATE_INCONSISTENT);
            }
        }

        attributes.insert(attribute_type, value);
    }

    Ok(attributes)
}

fn attribute_value_to_bytes(
    value: &AttributeValue,
) -> Result<Vec<u8>, ObjectError> {
    match value {
        AttributeValue::Bool(value) => {
            Ok(vec![if *value {
                CK_TRUE
            } else {
                CK_FALSE
            }])
        }

        AttributeValue::Ulong(value) => {
            let raw = CK_ULONG::try_from(*value)
                .map_err(|_| ObjectError::AttributeValueInvalid)?;

            Ok(raw.to_ne_bytes().to_vec())
        }

        AttributeValue::Class(class) => {
            let raw = object_class_to_ck(*class);

            Ok(raw.to_ne_bytes().to_vec())
        }

        AttributeValue::String(value) => {
            Ok(value.as_bytes().to_vec())
        }

        AttributeValue::Bytes(value) => {
            Ok(value.clone())
        }
    }
}

pub(super) unsafe fn write_attribute_value(
    attribute: &mut CK_ATTRIBUTE,
    value: &AttributeValue,
) -> CK_RV {
    let bytes = match attribute_value_to_bytes(value) {
        Ok(bytes) => bytes,
        Err(err) => {
            attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            return object_error_to_rv(err);
        }
    };

    let required = match CK_ULONG::try_from(bytes.len()) {
        Ok(len) => len,
        Err(_) => {
            attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
            return CKR_GENERAL_ERROR;
        }
    };


    if attribute.pValue.is_null() {
        attribute.ulValueLen = required;
        return CKR_OK;
    }

    if attribute.ulValueLen < required {
        attribute.ulValueLen = CK_UNAVAILABLE_INFORMATION;
        return CKR_BUFFER_TOO_SMALL;
    }

    if !bytes.is_empty() {
        unsafe {
            ptr::copy_nonoverlapping(
                bytes.as_ptr(),
                attribute.pValue.cast::<u8>(),
                bytes.len(),
            );
        }
    }

    attribute.ulValueLen = required;

    CKR_OK
}



