use crate::core::object::{ObjectClass, ObjectError};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash)]
pub(crate) enum AttributeType {
    Class,
    Token,
    Private,
    Label,
    Modifiable,
    Copyable,
    Destroyable,

    KeyType,
    Id,
    Value,
    Local,
    KeyGenMechanism,

    Sensitive,
    Extractable,
    AlwaysSensitive,
    NeverExtractable,

    Encrypt,
    Decrypt,
    Sign,
    Verify,
    Derive,
    Wrap,
    Unwrap,
}

impl AttributeType {
    pub(crate) fn validate_value(&self, value: &AttributeValue) -> Result<(), ObjectError> {
        match (self, value) {
            (AttributeType::Class, AttributeValue::Class(_)) => Ok(()),

            (
                AttributeType::Token
                | AttributeType::Private
                | AttributeType::Modifiable
                | AttributeType::Copyable
                | AttributeType::Destroyable,
                AttributeValue::Bool(_),
            ) => Ok(()),

            (
                AttributeType::Local
                | AttributeType::Sensitive
                | AttributeType::Extractable
                | AttributeType::AlwaysSensitive
                | AttributeType::NeverExtractable,
                AttributeValue::Bool(_),
            ) => Ok(()),

            (
                AttributeType::Encrypt
                | AttributeType::Decrypt
                | AttributeType::Sign
                | AttributeType::Verify
                | AttributeType::Derive
                | AttributeType::Wrap
                | AttributeType::Unwrap,
                AttributeValue::Bool(_),
            ) => Ok(()),

            (AttributeType::Label, AttributeValue::String(_)) => Ok(()),

            (AttributeType::Id | AttributeType::Value, AttributeValue::Bytes(_)) => Ok(()),

            (AttributeType::KeyType | AttributeType::KeyGenMechanism, AttributeValue::Ulong(_)) => {
                Ok(())
            }

            _ => Err(ObjectError::AttributeValueInvalid),
        }
    }

    pub(crate) fn validate_class(&self, class: ObjectClass) -> Result<(), ObjectError> {
        let valid = match self {
            AttributeType::Class
            | AttributeType::Token
            | AttributeType::Private
            | AttributeType::Label
            | AttributeType::Modifiable
            | AttributeType::Copyable
            | AttributeType::Destroyable => true,

            AttributeType::KeyType | AttributeType::Local => matches!(
                class,
                ObjectClass::PublicKey
                    | ObjectClass::PrivateKey
                    | ObjectClass::SecretKey
                    | ObjectClass::DomainParameters
            ),

            AttributeType::Id => matches!(
                class,
                ObjectClass::Certificate
                    | ObjectClass::PublicKey
                    | ObjectClass::PrivateKey
                    | ObjectClass::SecretKey
            ),

            AttributeType::Value => matches!(
                class,
                ObjectClass::Data
                    | ObjectClass::Certificate
                    | ObjectClass::PublicKey
                    | ObjectClass::PrivateKey
                    | ObjectClass::SecretKey
            ),

            AttributeType::KeyGenMechanism | AttributeType::Derive => matches!(
                class,
                ObjectClass::PublicKey | ObjectClass::PrivateKey | ObjectClass::SecretKey
            ),

            AttributeType::Sensitive
            | AttributeType::Extractable
            | AttributeType::AlwaysSensitive
            | AttributeType::NeverExtractable
            | AttributeType::Decrypt
            | AttributeType::Sign
            | AttributeType::Unwrap => {
                matches!(class, ObjectClass::PrivateKey | ObjectClass::SecretKey)
            }

            AttributeType::Encrypt | AttributeType::Verify | AttributeType::Wrap => {
                matches!(class, ObjectClass::PublicKey | ObjectClass::SecretKey)
            }
        };

        match valid {
            true => Ok(()),
            false => Err(ObjectError::AttributeTypeInvalid),
        }
    }

    pub(crate) fn validate_modification(
        &self,
        old_value: &AttributeValue,
        new_value: &AttributeValue,
    ) -> Result<(), ObjectError> {
        self.validate_value(old_value)?;
        self.validate_value(new_value)?;

        match self {
            AttributeType::Class
            | AttributeType::Token
            | AttributeType::KeyType
            | AttributeType::Local
            | AttributeType::KeyGenMechanism
            | AttributeType::AlwaysSensitive
            | AttributeType::NeverExtractable => Err(ObjectError::AttributeReadOnly),

            AttributeType::Sensitive => {
                if matches!(
                    (old_value, new_value),
                    (AttributeValue::Bool(true), AttributeValue::Bool(false))
                ) {
                    Err(ObjectError::AttributeReadOnly)
                } else {
                    Ok(())
                }
            }

            AttributeType::Extractable | AttributeType::Copyable => {
                if matches!(
                    (old_value, new_value),
                    (AttributeValue::Bool(false), AttributeValue::Bool(true))
                ) {
                    Err(ObjectError::AttributeReadOnly)
                } else {
                    Ok(())
                }
            }

            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttributeValue {
    Bool(bool),
    Ulong(u64),
    Bytes(Vec<u8>),
    String(String),
    Class(ObjectClass),
}
