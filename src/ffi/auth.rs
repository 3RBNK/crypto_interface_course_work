use cryptoki_sys::*;
use std::slice;

use super::utils::{Abi, CkError, CkResult, ModuleAccess};
use crate::core::auth::{AuthError, UserRole};
use crate::core::module::ModuleState;

pub(super) struct AuthApi;

impl AuthApi {
    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_InitToken(
        slot_id: CK_SLOT_ID,
        p_pin: CK_UTF8CHAR_PTR,
        ul_pin_len: CK_ULONG,
        p_label: CK_UTF8CHAR_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::update(|state| {
            let label = unsafe { Self::read_label(p_label)? };
            let pin = unsafe { Self::read_pin(p_pin, ul_pin_len)? };

            state
                .authentication()
                .initialize_token(slot_id as u64, label, pin)
                .map_err(|err| match err {
                    AuthError::PinLength | AuthError::PinInvalid => CKR_PIN_INCORRECT,
                    _ => err.rv(),
                })
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_Login(
        h_session: CK_SESSION_HANDLE,
        user_type: CK_USER_TYPE,
        p_pin: CK_UTF8CHAR_PTR,
        ul_pin_len: CK_ULONG,
    ) -> CK_RV {
        Abi::status(ModuleAccess::update(|state| {
            let role = Self::role(state, h_session, user_type)?;
            let pin = unsafe { Self::read_pin(p_pin, ul_pin_len)? };

            state
                .authentication()
                .login(h_session as u64, role, pin)
                .map_err(CkError::rv)
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_Logout(h_session: CK_SESSION_HANDLE) -> CK_RV {
        Abi::status(ModuleAccess::write(|state| {
            state
                .authentication()
                .logout(h_session as u64)
                .map_err(CkError::rv)
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_InitPIN(
        h_session: CK_SESSION_HANDLE,
        p_pin: CK_UTF8CHAR_PTR,
        ul_pin_len: CK_ULONG,
    ) -> CK_RV {
        Abi::status(ModuleAccess::update(|state| {
            let pin = unsafe { Self::read_pin(p_pin, ul_pin_len)? };

            state
                .authentication()
                .init_user_pin(h_session as u64, pin)
                .map_err(CkError::rv)
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_SetPIN(
        h_session: CK_SESSION_HANDLE,
        p_old_pin: CK_UTF8CHAR_PTR,
        ul_old_len: CK_ULONG,
        p_new_pin: CK_UTF8CHAR_PTR,
        ul_new_len: CK_ULONG,
    ) -> CK_RV {
        Abi::status(ModuleAccess::update(|state| {
            let old_pin = unsafe { Self::read_pin(p_old_pin, ul_old_len)? };
            let new_pin = unsafe { Self::read_pin(p_new_pin, ul_new_len)? };

            state
                .authentication()
                .change_pin(h_session as u64, old_pin, new_pin)
                .map_err(|err| match err {
                    AuthError::UserPinNotInitialized => CKR_PIN_INCORRECT,
                    _ => err.rv(),
                })
        }))
    }

    fn role(
        state: &ModuleState,
        handle: CK_SESSION_HANDLE,
        kind: CK_USER_TYPE,
    ) -> CkResult<UserRole> {
        match kind {
            CKU_SO => Ok(UserRole::SecurityOfficer),
            CKU_USER => Ok(UserRole::User),
            CKU_CONTEXT_SPECIFIC => {
                state.sessions.get(handle as u64).map_err(CkError::rv)?;
                Err(CKR_OPERATION_NOT_INITIALIZED)
            }
            _ => Err(CKR_USER_TYPE_INVALID),
        }
    }

    unsafe fn read_pin<'a>(pin: CK_UTF8CHAR_PTR, length: CK_ULONG) -> CkResult<&'a [u8]> {
        let len = Abi::array_len::<CK_UTF8CHAR>(length)?;
        Abi::require(!pin.is_null(), CKR_ARGUMENTS_BAD)?;
        Ok(unsafe { slice::from_raw_parts(pin, len) })
    }

    unsafe fn read_label<'a>(label: CK_UTF8CHAR_PTR) -> CkResult<&'a str> {
        Abi::require(!label.is_null(), CKR_ARGUMENTS_BAD)?;
        let bytes = unsafe { slice::from_raw_parts(label, 32) };
        std::str::from_utf8(bytes).map_err(|_| CKR_ARGUMENTS_BAD)
    }
}
