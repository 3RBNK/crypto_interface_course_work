use argon2::{
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
    password_hash::{
        Error as PasswordHashError, SaltString,
        rand_core::{OsRng, RngCore},
    },
};
use serde::{Deserialize, Serialize};

use crate::core::session::SessionError;

#[derive(Default)]
pub(crate) struct TokenAuth {
    role: Option<UserRole>,
    pins: TokenPins,
}

#[derive(Clone, Default, Deserialize, Serialize)]
pub(crate) struct TokenPins {
    so_pin: Option<Pin>,
    user_pin: Option<Pin>,
}

impl TokenPins {
    pub(crate) fn failed_attempts(&self, role: UserRole) -> Option<u8> {
        let pin = match role {
            UserRole::SecurityOfficer => &self.so_pin,
            UserRole::User => &self.user_pin,
        };
        pin.as_ref().map(|pin| pin.failed_attempts)
    }

    fn initialize(&mut self, so_pin: &[u8]) -> Result<(), AuthError> {
        match &mut self.so_pin {
            Some(pin) => pin.verify(so_pin)?,
            None => self.so_pin = Some(Pin::new(so_pin)?),
        }
        self.user_pin = None;
        Ok(())
    }

    fn pin_mut(&mut self, role: UserRole) -> Result<&mut Pin, AuthError> {
        match role {
            UserRole::SecurityOfficer => self.so_pin.as_mut().ok_or(AuthError::PinIncorrect),
            UserRole::User => self
                .user_pin
                .as_mut()
                .ok_or(AuthError::UserPinNotInitialized),
        }
    }

    pub(crate) fn is_valid(&self) -> bool {
        if self.so_pin.is_none() && self.user_pin.is_some() {
            return false;
        }

        self.so_pin.iter().chain(&self.user_pin).all(|pin| {
            pin.failed_attempts <= TokenAuth::MAX_PIN_ATTEMPTS
                && matches!(PasswordHash::new(&pin.hash), Ok(hash) if hash.algorithm.as_str() == "argon2id")
        })
    }
}

impl TokenAuth {
    pub(crate) const MIN_PIN_LEN: usize = 4;
    pub(crate) const MAX_PIN_LEN: usize = 64;
    pub(crate) const MAX_PIN_ATTEMPTS: u8 = 5;

    pub(crate) fn role(&self) -> Option<UserRole> {
        self.role
    }

    pub(crate) fn login(
        &mut self,
        role: UserRole,
        pin: &[u8],
        has_read_only_sessions: bool,
    ) -> Result<(), AuthError> {
        match self.role {
            Some(current) if current == role => return Err(AuthError::AlreadyLoggedIn),
            Some(_) => return Err(AuthError::AnotherUserLoggedIn),
            None => (),
        }

        if role == UserRole::SecurityOfficer && has_read_only_sessions {
            return Err(AuthError::ReadOnlySessionExists);
        }

        self.pins.pin_mut(role)?.verify(pin)?;
        self.role = Some(role);

        Ok(())
    }

    pub(crate) fn logout(&mut self) -> Result<(), AuthError> {
        self.role.take().ok_or(AuthError::NotLoggedIn)?;

        Ok(())
    }

    pub(crate) fn init_user_pin(&mut self, pin: &[u8]) -> Result<(), AuthError> {
        if self.role != Some(UserRole::SecurityOfficer) {
            return Err(AuthError::NotLoggedIn);
        }
        self.pins.user_pin = Some(Pin::new(pin)?);
        Ok(())
    }

    pub(crate) fn change_pin(&mut self, old_pin: &[u8], new_pin: &[u8]) -> Result<(), AuthError> {
        let pin = self.pins.pin_mut(self.role.unwrap_or(UserRole::User))?;
        pin.verify(old_pin)?;
        *pin = Pin::new(new_pin)?;
        Ok(())
    }

    pub(super) fn initialize(&mut self, so_pin: &[u8]) -> Result<(), AuthError> {
        self.pins.initialize(so_pin)?;
        self.role = None;
        Ok(())
    }
}

impl From<TokenPins> for TokenAuth {
    fn from(pins: TokenPins) -> Self {
        Self { role: None, pins }
    }
}

impl AsRef<TokenPins> for TokenAuth {
    fn as_ref(&self) -> &TokenPins {
        &self.pins
    }
}

#[derive(Clone, Deserialize, Serialize)]
struct Pin {
    hash: String,
    failed_attempts: u8,
}

impl Pin {
    fn new(value: &[u8]) -> Result<Self, AuthError> {
        if !(TokenAuth::MIN_PIN_LEN..=TokenAuth::MAX_PIN_LEN).contains(&value.len()) {
            return Err(AuthError::PinLength);
        }

        std::str::from_utf8(value).map_err(|_| AuthError::PinInvalid)?;

        let mut salt = [0; 16];
        OsRng
            .try_fill_bytes(&mut salt)
            .map_err(|_| AuthError::DeviceError)?;
        let salt = SaltString::encode_b64(&salt).map_err(|_| AuthError::DeviceError)?;

        let hash = Argon2::default()
            .hash_password(value, &salt)
            .map_err(|_| AuthError::DeviceError)?
            .to_string();

        Ok(Self {
            hash,
            failed_attempts: 0,
        })
    }

    fn verify(&mut self, value: &[u8]) -> Result<(), AuthError> {
        if self.failed_attempts == TokenAuth::MAX_PIN_ATTEMPTS {
            return Err(AuthError::PinLocked);
        }

        let hash = PasswordHash::new(&self.hash).map_err(|_| AuthError::DeviceError)?;
        let result = if value.len() > TokenAuth::MAX_PIN_LEN {
            Err(PasswordHashError::Password)
        } else {
            Argon2::default().verify_password(value, &hash)
        };

        match result {
            Ok(()) => {
                self.failed_attempts = 0;
                Ok(())
            }
            Err(PasswordHashError::Password) => Err(self.record_failure()),
            Err(_) => Err(AuthError::DeviceError),
        }
    }

    fn record_failure(&mut self) -> AuthError {
        self.failed_attempts += 1;
        if self.failed_attempts == TokenAuth::MAX_PIN_ATTEMPTS {
            AuthError::PinLocked
        } else {
            AuthError::PinIncorrect
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum UserRole {
    SecurityOfficer,
    User,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum AuthError {
    Session(SessionError),
    InvalidSlot,
    TokenNotPresent,
    SessionExists,
    ReadOnlySession,
    ReadOnlySessionExists,
    ReadWriteSoSessionExists,
    AlreadyLoggedIn,
    AnotherUserLoggedIn,
    NotLoggedIn,
    UserPinNotInitialized,
    PinIncorrect,
    PinInvalid,
    PinLength,
    PinLocked,
    DeviceError,
    HandleExhausted,
}

impl From<SessionError> for AuthError {
    fn from(error: SessionError) -> Self {
        Self::Session(error)
    }
}
