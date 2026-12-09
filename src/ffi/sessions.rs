use crate::core::session::SessionMode;
use crate::ffi::utils::*;
use cryptoki_sys::*;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_OpenSession(
    slot_id: CK_SLOT_ID,
    flags: CK_FLAGS,
    _p_application: CK_VOID_PTR,
    _notify: CK_NOTIFY,
    ph_session: CK_SESSION_HANDLE_PTR,
) -> CK_RV {
    with_module_mut(|state| {
        if ph_session.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        if flags & CKF_SERIAL_SESSION == 0 {
            return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
        }

        let slot = match state.find_slot(slot_id as u64) {
            Some(slot) => slot,
            None => return CKR_SLOT_ID_INVALID,
        };

        if slot.token.is_none() {
            return CKR_TOKEN_NOT_PRESENT;
        }

        let mode = if flags & CKF_RW_SESSION != 0 {
            SessionMode::ReadWrite
        } else {
            SessionMode::ReadOnly
        };

        let handle = match state.sessions_mut().open(slot_id as u64, mode) {
            Ok(handle) => handle,
            Err(err) => return session_error_to_rv(err)
        };

        unsafe {
            ph_session.write(handle);
        }

        CKR_OK
    })
}


#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CloseSession(
    h_session: CK_SESSION_HANDLE,
) -> CK_RV {
    with_module_mut(|state| {
        match state.sessions_mut().close(h_session) {
            Ok(_) => CKR_OK,
            Err(err) => session_error_to_rv(err),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CloseAllSessions(
    slot_id: CK_SLOT_ID,
) -> CK_RV {
    with_module_mut(|state| {
        let slot = match state.find_slot(slot_id as u64) {
            Some(slot) => slot,
            None => return CKR_SLOT_ID_INVALID,
        };

        if slot.token.is_none() {
            return CKR_TOKEN_NOT_PRESENT;
        }

        state.sessions_mut().close_all(slot_id as u64);

        CKR_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSessionInfo(
    h_session: CK_SESSION_HANDLE,
    p_session_info: CK_SESSION_INFO_PTR,
) -> CK_RV {
    with_module(|state| {
        if p_session_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let session = match state.sessions().get(h_session as u64) {
            Ok(session) => session,
            Err(err) => return session_error_to_rv(err)
        };

        let (session_state, session_flags) = match session.mode() {
            SessionMode::ReadOnly => (
                CKS_RO_PUBLIC_SESSION,
                CKF_SERIAL_SESSION,
            ),
            SessionMode::ReadWrite => (
                CKS_RW_PUBLIC_SESSION,
                CKF_SERIAL_SESSION | CKF_RW_SESSION,
            ),
        };

        let session_info = CK_SESSION_INFO {
            slotID: session.slot_id() as CK_SLOT_ID,
            state: session_state,
            flags: session_flags,
            ulDeviceError: 0
        };

        unsafe {
            p_session_info.write(session_info);
        }

        CKR_OK
    })
}









