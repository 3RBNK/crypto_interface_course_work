use cryptoki_sys::*;
use std::sync::MutexGuard;

use crate::core::auth::AuthError;
use crate::core::module::{MODULE, Module, ModuleState};
use crate::core::object::ObjectError;
use crate::core::session::SessionError;

pub(super) type CkResult<T = ()> = Result<T, CK_RV>;

pub(super) struct ModuleAccess;

impl ModuleAccess {
    pub(super) fn lock() -> CkResult<MutexGuard<'static, Option<Module>>> {
        MODULE.lock().map_err(|_| CKR_GENERAL_ERROR)
    }

    pub(super) fn read<T>(read: impl FnOnce(&ModuleState) -> CkResult<T>) -> CkResult<T> {
        let module = Self::lock()?;
        let module = module.as_ref().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        read(module.state().ok_or(CKR_DEVICE_ERROR)?)
    }

    pub(super) fn write<T>(write: impl FnOnce(&mut ModuleState) -> CkResult<T>) -> CkResult<T> {
        let mut module = Self::lock()?;
        let module = module.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        write(module.state_mut().ok_or(CKR_DEVICE_ERROR)?)
    }

    pub(super) fn update<T>(update: impl FnOnce(&mut ModuleState) -> CkResult<T>) -> CkResult<T> {
        let mut module = Self::lock()?;
        let module = module.as_mut().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        module.update(update).map_err(|_| CKR_DEVICE_ERROR)?
    }
}

pub(super) struct Abi;

impl Abi {
    pub(super) fn status(result: CkResult) -> CK_RV {
        match result {
            Ok(()) => CKR_OK,
            Err(rv) => rv,
        }
    }

    pub(super) fn require(condition: bool, error: CK_RV) -> CkResult {
        condition.then_some(()).ok_or(error)
    }

    pub(super) fn padded_string<const N: usize>(value: &str) -> [CK_UTF8CHAR; N] {
        let mut result = [b' '; N];
        let bytes = value.as_bytes();
        let len = bytes.len().min(N);
        result[..len].copy_from_slice(&bytes[..len]);
        result
    }

    pub(super) fn array_len<T>(count: CK_ULONG) -> CkResult<usize> {
        let len = usize::try_from(count).map_err(|_| CKR_ARGUMENTS_BAD)?;
        Self::require(
            len <= isize::MAX as usize / size_of::<T>(),
            CKR_ARGUMENTS_BAD,
        )?;
        Ok(len)
    }

    pub(super) unsafe fn write_list<T: Copy>(
        values: &[T],
        output: *mut T,
        count: CK_ULONG_PTR,
    ) -> CkResult {
        let required = values.len() as CK_ULONG;
        if output.is_null() {
            unsafe { count.write(required) };
            return Ok(());
        }

        let capacity = unsafe { count.read() };
        if capacity < required {
            unsafe { count.write(required) };
            return Err(CKR_BUFFER_TOO_SMALL);
        }

        unsafe {
            std::ptr::copy_nonoverlapping(values.as_ptr(), output, values.len());
            count.write(required);
        }
        Ok(())
    }
}

pub(super) trait CkError {
    fn rv(self) -> CK_RV;
}

impl CkError for SessionError {
    fn rv(self) -> CK_RV {
        match self {
            Self::InvalidHandle => CKR_SESSION_HANDLE_INVALID,
            Self::HandleExhausted => CKR_SESSION_COUNT,
        }
    }
}

impl CkError for AuthError {
    fn rv(self) -> CK_RV {
        match self {
            Self::Session(error) => error.rv(),
            Self::InvalidSlot => CKR_SLOT_ID_INVALID,
            Self::TokenNotPresent => CKR_TOKEN_NOT_PRESENT,
            Self::SessionExists => CKR_SESSION_EXISTS,
            Self::ReadOnlySession => CKR_SESSION_READ_ONLY,
            Self::ReadOnlySessionExists => CKR_SESSION_READ_ONLY_EXISTS,
            Self::ReadWriteSoSessionExists => CKR_SESSION_READ_WRITE_SO_EXISTS,
            Self::AlreadyLoggedIn => CKR_USER_ALREADY_LOGGED_IN,
            Self::AnotherUserLoggedIn => CKR_USER_ANOTHER_ALREADY_LOGGED_IN,
            Self::NotLoggedIn => CKR_USER_NOT_LOGGED_IN,
            Self::UserPinNotInitialized => CKR_USER_PIN_NOT_INITIALIZED,
            Self::PinIncorrect => CKR_PIN_INCORRECT,
            Self::PinInvalid => CKR_PIN_INVALID,
            Self::PinLength => CKR_PIN_LEN_RANGE,
            Self::PinLocked => CKR_PIN_LOCKED,
            Self::DeviceError => CKR_DEVICE_ERROR,
            Self::HandleExhausted => CKR_HOST_MEMORY,
        }
    }
}

impl CkError for ObjectError {
    fn rv(self) -> CK_RV {
        match self {
            Self::InvalidHandle => CKR_OBJECT_HANDLE_INVALID,
            Self::HandleExhausted => CKR_HOST_MEMORY,
            Self::AttributeTypeInvalid => CKR_ATTRIBUTE_TYPE_INVALID,
            Self::AttributeValueInvalid => CKR_ATTRIBUTE_VALUE_INVALID,
            Self::AttributeReadOnly => CKR_ATTRIBUTE_READ_ONLY,
            Self::TemplateInconsistent => CKR_TEMPLATE_INCONSISTENT,
        }
    }
}
