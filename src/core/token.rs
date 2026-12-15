use crate::core::auth::{AuthError, TokenAuth};
use crate::core::mechanism::Mechanism;

static MECHANISMS: [Mechanism; 0] = [];
use crate::storage::repository::{StorageError, StoredObject, StoredToken};

pub(crate) struct Token {
    pub label: String,
    pub manufacturer: &'static str,
    pub model: &'static str,
    pub serial_number: &'static str,

    pub mechanisms: &'static [Mechanism],
    pub auth: TokenAuth,
}

impl Default for Token {
    fn default() -> Self {
        Self {
            label: "Hybrid GOST-PQC".to_owned(),
            manufacturer: "Kirill Davydenko",
            model: "Hybrid software",
            serial_number: "0000000000000001",
            mechanisms: &MECHANISMS,
            auth: TokenAuth::default(),
        }
    }
}

impl Token {
    pub(crate) fn initialize(&mut self, label: &str, pin: &[u8]) -> Result<(), AuthError> {
        self.auth.initialize(pin)?;
        self.label = label.to_owned();

        Ok(())
    }

    pub(crate) fn restore(&mut self, data: StoredToken) -> Result<Vec<StoredObject>, StorageError> {
        if data.label.len() > 32 || !data.pins.is_valid() {
            return Err(StorageError::InvalidSnapshot);
        }

        self.label = data.label;
        self.auth = TokenAuth::from(data.pins);

        Ok(data.objects)
    }
}
