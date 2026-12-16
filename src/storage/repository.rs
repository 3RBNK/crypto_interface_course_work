use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

use crate::core::attribute::{AttributeType, AttributeValue};
use crate::core::auth::TokenPins;
use crate::core::object::{HybridKey, ObjectClass};

pub(crate) type TokenSnapshot = BTreeMap<u64, StoredToken>;

pub(crate) trait TokenRepository {
    fn load(&self) -> Result<Option<TokenSnapshot>, StorageError>;

    fn save(&self, snapshot: &TokenSnapshot) -> Result<(), StorageError>;
}

#[derive(Deserialize, Serialize)]
pub(crate) struct StoredToken {
    pub(crate) label: String,
    pub(crate) pins: TokenPins,
    pub(crate) objects: Vec<StoredObject>,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct StoredObject {
    pub(crate) class: ObjectClass,
    pub(crate) attributes: HashMap<AttributeType, AttributeValue>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) hybrid_key: Option<HybridKey>,
}

#[derive(Debug)]
pub(crate) enum StorageError {
    Configuration,
    Io,
    InvalidSnapshot,
    Encryption,
}

impl From<std::io::Error> for StorageError {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
