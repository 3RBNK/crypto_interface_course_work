use crate::core::auth::AuthError;
use crate::core::token::Token;

pub(crate) struct Slot {
    pub id: u64,
    pub description: &'static str,
    pub manufacturer: &'static str,
    pub token: Option<Token>,
}

pub(crate) struct Slots(Vec<Slot>);

impl Default for Slots {
    fn default() -> Self {
        Self(vec![Slot {
            id: 0,
            description: "Hybrid cryptography slot",
            manufacturer: "Kirill Davydenko",
            token: Some(Token::default()),
        }])
    }
}

impl Slots {
    pub(crate) fn iter(&self) -> impl Iterator<Item = &Slot> {
        self.0.iter()
    }

    pub(crate) fn get(&self, id: u64) -> Result<&Slot, AuthError> {
        self.iter()
            .find(|slot| slot.id == id)
            .ok_or(AuthError::InvalidSlot)
    }

    pub(crate) fn token(&self, id: u64) -> Result<&Token, AuthError> {
        self.get(id)?
            .token
            .as_ref()
            .ok_or(AuthError::TokenNotPresent)
    }

    pub(super) fn token_mut(&mut self, id: u64) -> Result<&mut Token, AuthError> {
        self.0
            .iter_mut()
            .find(|slot| slot.id == id)
            .ok_or(AuthError::InvalidSlot)?
            .token
            .as_mut()
            .ok_or(AuthError::TokenNotPresent)
    }
}
