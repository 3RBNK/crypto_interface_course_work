use cryptoki_sys::{CKR_CRYPTOKI_NOT_INITIALIZED, CKR_GENERAL_ERROR, CKR_SESSION_COUNT, CKR_SESSION_HANDLE_INVALID, CK_RV, CK_UTF8CHAR};
use crate::core::module::{MODULE, ModuleState};
use crate::core::session::SessionError;

pub fn padded_string<const N: usize>(value: &str) -> [CK_UTF8CHAR; N] {
    let mut result = [b' '; N];

    let bytes = value.as_bytes();
    let len = bytes.len().min(N);

    result[..len].copy_from_slice(&bytes[..len]);

    result
}

pub(super) fn with_module<F>(f: F) -> CK_RV
where F:
    FnOnce(&ModuleState) -> CK_RV
{
    let module = match MODULE.lock() {
        Ok(guard) => guard,
        Err(_) => return CKR_GENERAL_ERROR,
    };

    let state = match module.as_ref() {
        Some(state) => state,
        None => return CKR_CRYPTOKI_NOT_INITIALIZED,
    };

    f(state)
}


pub(super) fn with_module_mut<F>(f: F) -> CK_RV
where F:
FnOnce(&mut ModuleState) -> CK_RV
{
    let mut module = match MODULE.lock() {
        Ok(guard) => guard,
        Err(_) => return CKR_GENERAL_ERROR,
    };

    let state = match module.as_mut() {
        Some(state) => state,
        None => return CKR_CRYPTOKI_NOT_INITIALIZED,
    };

    f(state)
}


pub(super) fn session_error_to_rv(error: SessionError) -> CK_RV {
    match error {
        SessionError::InvalidHandle => CKR_SESSION_HANDLE_INVALID,
        SessionError::HandleExhausted => CKR_SESSION_COUNT,
    }
}