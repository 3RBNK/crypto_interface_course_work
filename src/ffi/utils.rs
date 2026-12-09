use cryptoki_sys::{CKR_CRYPTOKI_NOT_INITIALIZED, CKR_GENERAL_ERROR, CK_RV, CK_UTF8CHAR};
use crate::core::module::{MODULE, ModuleState};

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
    let mut module = match MODULE.lock() {
        Ok(guard) => guard,
        Err(_) => return CKR_GENERAL_ERROR,
    };

    let state = match module.as_ref() {
        Some(state) => state,
        None => return CKR_CRYPTOKI_NOT_INITIALIZED,
    };

    f(state)
}
