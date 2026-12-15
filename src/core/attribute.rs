use crate::core::object::{ObjectClass, ObjectError};
use serde::{Deserialize, Serialize};

#[derive(Debug, Copy, Clone, PartialEq, Eq, Hash, Deserialize, Serialize)]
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

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttributeKind {
    Bool,
    Ulong,
    Bytes,
    String,
    Class,
}

impl AttributeType {
    pub(crate) fn kind(self) -> AttributeKind {
        match self {
            Self::Class => AttributeKind::Class,
            Self::KeyType | Self::KeyGenMechanism => AttributeKind::Ulong,
            Self::Id | Self::Value => AttributeKind::Bytes,
            Self::Label => AttributeKind::String,
            _ => AttributeKind::Bool,
        }
    }

    pub(crate) fn validate_value(self, value: &AttributeValue) -> Result<(), ObjectError> {
        (self.kind() == value.kind())
            .then_some(())
            .ok_or(ObjectError::AttributeValueInvalid)
    }

    pub(crate) fn validate_class(self, class: ObjectClass) -> Result<(), ObjectError> {
        use ObjectClass::*;
        let keys = &[PublicKey, PrivateKey, SecretKey];
        let allowed: &[_] = match self {
            Self::KeyType | Self::Local => &[PublicKey, PrivateKey, SecretKey, DomainParameters],
            Self::Id => &[Certificate, PublicKey, PrivateKey, SecretKey],
            Self::Value => &[Data, Certificate, PublicKey, PrivateKey, SecretKey],
            Self::KeyGenMechanism | Self::Derive => keys,
            Self::Sensitive
            | Self::Extractable
            | Self::AlwaysSensitive
            | Self::NeverExtractable
            | Self::Decrypt
            | Self::Sign
            | Self::Unwrap => &[PrivateKey, SecretKey],
            Self::Encrypt | Self::Verify | Self::Wrap => &[PublicKey, SecretKey],
            _ => return Ok(()),
        };

        allowed
            .contains(&class)
            .then_some(())
            .ok_or(ObjectError::AttributeTypeInvalid)
    }

    pub(crate) fn validate_modification(
        self,
        old_value: &AttributeValue,
        new_value: &AttributeValue,
    ) -> Result<(), ObjectError> {
        self.validate_value(old_value)?;
        self.validate_value(new_value)?;

        use AttributeValue::Bool;
        let forbidden = match self {
            Self::Class
            | Self::Token
            | Self::KeyType
            | Self::Local
            | Self::KeyGenMechanism
            | Self::AlwaysSensitive
            | Self::NeverExtractable => true,
            Self::Sensitive => matches!((old_value, new_value), (Bool(true), Bool(false))),
            Self::Extractable | Self::Copyable => {
                matches!((old_value, new_value), (Bool(false), Bool(true)))
            }
            _ => false,
        };

        (!forbidden)
            .then_some(())
            .ok_or(ObjectError::AttributeReadOnly)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) enum AttributeValue {
    Bool(bool),
    Ulong(u64),
    Bytes(Vec<u8>),
    String(String),
    Class(ObjectClass),
}

impl AttributeValue {
    fn kind(&self) -> AttributeKind {
        match self {
            Self::Bool(_) => AttributeKind::Bool,
            Self::Ulong(_) => AttributeKind::Ulong,
            Self::Bytes(_) => AttributeKind::Bytes,
            Self::String(_) => AttributeKind::String,
            Self::Class(_) => AttributeKind::Class,
        }
    }
}
