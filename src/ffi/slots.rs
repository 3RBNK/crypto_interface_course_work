use cryptoki_sys::*;

use super::utils::{Abi, CkError, ModuleAccess};
use crate::core::auth::{TokenAuth, UserRole};
use crate::core::session::SessionCounts;
use crate::core::slot::Slot;
use crate::core::token::Token;

pub(super) struct SlotApi;

impl SlotApi {
    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GetSlotList(
        token_present: CK_BBOOL,
        p_slot_list: CK_SLOT_ID_PTR,
        pul_count: CK_ULONG_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::read(|state| {
            Abi::require(!pul_count.is_null(), CKR_ARGUMENTS_BAD)?;
            let slots: Vec<_> = state
                .slots
                .iter()
                .filter(|slot| token_present == CK_FALSE || slot.token.is_some())
                .map(|slot| slot.id as CK_SLOT_ID)
                .collect();
            unsafe { Abi::write_list(&slots, p_slot_list, pul_count) }
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GetSlotInfo(
        slot_id: CK_SLOT_ID,
        p_slot_info: CK_SLOT_INFO_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::read(|state| {
            Abi::require(!p_slot_info.is_null(), CKR_ARGUMENTS_BAD)?;
            let slot = state.slots.get(slot_id as u64).map_err(CkError::rv)?;
            unsafe { p_slot_info.write(Self::slot_info(slot)) };
            Ok(())
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GetTokenInfo(
        slot_id: CK_SLOT_ID,
        p_token_info: CK_TOKEN_INFO_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::read(|state| {
            Abi::require(!p_token_info.is_null(), CKR_ARGUMENTS_BAD)?;
            let token = state.slots.token(slot_id as u64).map_err(CkError::rv)?;
            let counts = state.sessions.counts(slot_id as u64);
            unsafe { p_token_info.write(Self::token_info(token, counts)) };
            Ok(())
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GetMechanismList(
        slot_id: CK_SLOT_ID,
        p_mechanism_list: CK_MECHANISM_TYPE_PTR,
        pul_count: CK_ULONG_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::read(|state| {
            Abi::require(!pul_count.is_null(), CKR_ARGUMENTS_BAD)?;
            let token = state.slots.token(slot_id as u64).map_err(CkError::rv)?;
            let mechanisms: Vec<_> = token
                .mechanisms
                .iter()
                .map(|m| m.id as CK_MECHANISM_TYPE)
                .collect();
            unsafe { Abi::write_list(&mechanisms, p_mechanism_list, pul_count) }
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GetMechanismInfo(
        slot_id: CK_SLOT_ID,
        mechanism_type: CK_MECHANISM_TYPE,
        p_mechanism_info: CK_MECHANISM_INFO_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::read(|state| {
            Abi::require(!p_mechanism_info.is_null(), CKR_ARGUMENTS_BAD)?;
            let token = state.slots.token(slot_id as u64).map_err(CkError::rv)?;
            let mechanism = token
                .mechanisms
                .iter()
                .find(|m| m.id == mechanism_type as u64)
                .ok_or(CKR_MECHANISM_INVALID)?;
            let info = CK_MECHANISM_INFO {
                ulMinKeySize: mechanism.min_key_size as CK_ULONG,
                ulMaxKeySize: mechanism.max_key_size as CK_ULONG,
                flags: mechanism.flags as CK_FLAGS,
            };
            unsafe { p_mechanism_info.write(info) };
            Ok(())
        }))
    }

    fn slot_info(slot: &Slot) -> CK_SLOT_INFO {
        CK_SLOT_INFO {
            slotDescription: Abi::padded_string(slot.description),
            manufacturerID: Abi::padded_string(slot.manufacturer),
            flags: if slot.token.is_some() {
                CKF_TOKEN_PRESENT
            } else {
                0
            },
            hardwareVersion: CK_VERSION { major: 0, minor: 0 },
            firmwareVersion: CK_VERSION { major: 0, minor: 0 },
        }
    }

    fn token_info(token: &Token, counts: SessionCounts) -> CK_TOKEN_INFO {
        CK_TOKEN_INFO {
            label: Abi::padded_string(&token.label),
            manufacturerID: Abi::padded_string(token.manufacturer),
            model: Abi::padded_string(token.model),
            serialNumber: Abi::padded_string(token.serial_number),
            flags: Self::token_flags(&token.auth),
            ulMinPinLen: TokenAuth::MIN_PIN_LEN as CK_ULONG,
            ulMaxPinLen: TokenAuth::MAX_PIN_LEN as CK_ULONG,
            ulMaxSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulMaxRwSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulSessionCount: counts.total as CK_ULONG,
            ulRwSessionCount: counts.read_write as CK_ULONG,
            ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
            utcTime: [b' '; 16],
            ..Default::default()
        }
    }

    fn token_flags(auth: &TokenAuth) -> CK_FLAGS {
        let pins = auth.as_ref();
        CKF_RNG
            | CKF_LOGIN_REQUIRED
            | Self::pin_flags(
                pins.failed_attempts(UserRole::SecurityOfficer),
                CKF_TOKEN_INITIALIZED,
                CKF_SO_PIN_COUNT_LOW,
                CKF_SO_PIN_FINAL_TRY,
                CKF_SO_PIN_LOCKED,
            )
            | Self::pin_flags(
                pins.failed_attempts(UserRole::User),
                CKF_USER_PIN_INITIALIZED,
                CKF_USER_PIN_COUNT_LOW,
                CKF_USER_PIN_FINAL_TRY,
                CKF_USER_PIN_LOCKED,
            )
    }

    fn pin_flags(
        attempts: Option<u8>,
        initialized: CK_FLAGS,
        low: CK_FLAGS,
        final_try: CK_FLAGS,
        locked: CK_FLAGS,
    ) -> CK_FLAGS {
        match attempts {
            None => 0,
            Some(0) => initialized,
            Some(TokenAuth::MAX_PIN_ATTEMPTS) => initialized | low | locked,
            Some(n) if n == TokenAuth::MAX_PIN_ATTEMPTS - 1 => initialized | low | final_try,
            Some(_) => initialized | low,
        }
    }
}
