use cryptoki_sys::*;

use super::utils::{Abi, CkError, ModuleAccess};
use crate::core::auth::UserRole;
use crate::core::session::{Session, SessionMode};

pub(super) struct SessionApi;

impl SessionApi {
    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_OpenSession(
        slot_id: CK_SLOT_ID,
        flags: CK_FLAGS,
        _p_application: CK_VOID_PTR,
        _notify: CK_NOTIFY,
        ph_session: CK_SESSION_HANDLE_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::write(|state| {
            Abi::require(!ph_session.is_null(), CKR_ARGUMENTS_BAD)?;
            Abi::require(
                flags & CKF_SERIAL_SESSION != 0,
                CKR_SESSION_PARALLEL_NOT_SUPPORTED,
            )?;

            let mode = if flags & CKF_RW_SESSION != 0 {
                SessionMode::ReadWrite
            } else {
                SessionMode::ReadOnly
            };
            let handle = state
                .session_lifecycle()
                .open(slot_id as u64, mode)
                .map_err(CkError::rv)?;

            unsafe { ph_session.write(handle) };

            Ok(())
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_CloseSession(h_session: CK_SESSION_HANDLE) -> CK_RV {
        Abi::status(ModuleAccess::write(|state| {
            state
                .session_lifecycle()
                .close(h_session as u64)
                .map_err(CkError::rv)
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_CloseAllSessions(slot_id: CK_SLOT_ID) -> CK_RV {
        Abi::status(ModuleAccess::write(|state| {
            state.slots.token(slot_id as u64).map_err(CkError::rv)?;
            state.session_lifecycle().close_all(slot_id as u64);
            Ok(())
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GetSessionInfo(
        h_session: CK_SESSION_HANDLE,
        p_session_info: CK_SESSION_INFO_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::read(|state| {
            Abi::require(!p_session_info.is_null(), CKR_ARGUMENTS_BAD)?;
            let session = state.sessions.get(h_session as u64).map_err(CkError::rv)?;
            let role = state.role(session.slot_id());
            unsafe { p_session_info.write(Self::info(session, role)) };
            Ok(())
        }))
    }

    fn info(session: &Session, role: Option<UserRole>) -> CK_SESSION_INFO {
        let flags = match session.mode() {
            SessionMode::ReadOnly => CKF_SERIAL_SESSION,
            SessionMode::ReadWrite => CKF_SERIAL_SESSION | CKF_RW_SESSION,
        };

        CK_SESSION_INFO {
            slotID: session.slot_id() as CK_SLOT_ID,
            state: Self::state(session.mode(), role),
            flags,
            ulDeviceError: 0,
        }
    }

    fn state(mode: SessionMode, role: Option<UserRole>) -> CK_STATE {
        match (mode, role) {
            (_, Some(UserRole::SecurityOfficer)) => CKS_RW_SO_FUNCTIONS,
            (SessionMode::ReadOnly, Some(UserRole::User)) => CKS_RO_USER_FUNCTIONS,
            (SessionMode::ReadWrite, Some(UserRole::User)) => CKS_RW_USER_FUNCTIONS,
            (SessionMode::ReadOnly, None) => CKS_RO_PUBLIC_SESSION,
            (SessionMode::ReadWrite, None) => CKS_RW_PUBLIC_SESSION,
        }
    }
}
