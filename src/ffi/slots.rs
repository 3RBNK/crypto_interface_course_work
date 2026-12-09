use crate::ffi::utils::{padded_string, with_module};
use cryptoki_sys::*;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotList(
    token_present: CK_BBOOL,
    p_slot_list: CK_SLOT_ID_PTR,
    pul_count: CK_ULONG_PTR,
) -> CK_RV {
    with_module(|state| {
        if pul_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let slots = state
            .slots
            .iter()
            .filter(|slot| token_present == CK_FALSE || slot.token.is_some())
            .map(|slot| slot.id as CK_SLOT_ID)
            .collect::<Vec<CK_SLOT_ID>>();

        let required_count = slots.len() as CK_ULONG;

        if p_slot_list.is_null() {
            unsafe { pul_count.write(required_count) }

            return CKR_OK;
        }

        let capacity = unsafe { pul_count.read() };

        if capacity < required_count {
            unsafe { pul_count.write(required_count) }

            return CKR_BUFFER_TOO_SMALL;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(slots.as_ptr(), p_slot_list, slots.len());

            pul_count.write(required_count);
        }

        CKR_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotInfo(
    slot_id: CK_SLOT_ID,
    p_slot_info: CK_SLOT_INFO_PTR,
) -> CK_RV {
    with_module(|state| {
        if p_slot_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let slot = match state.find_slot(slot_id as u64) {
            Some(slot) => slot,
            None => return CKR_SLOT_ID_INVALID,
        };

        let slot_info = CK_SLOT_INFO {
            slotDescription: padded_string::<64>(slot.description),
            manufacturerID: padded_string::<32>(slot.manufacturer),
            flags: if slot.token.is_some() {
                CKF_TOKEN_PRESENT
            } else {
                0
            },
            hardwareVersion: CK_VERSION { major: 0, minor: 0 },
            firmwareVersion: CK_VERSION { major: 0, minor: 0 },
        };

        unsafe {
            p_slot_info.write(slot_info);
        }

        CKR_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetTokenInfo(
    slot_id: CK_SLOT_ID,
    p_token_info: CK_TOKEN_INFO_PTR,
) -> CK_RV {
    with_module(|state| {
        if p_token_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let slot = match state.find_slot(slot_id as u64) {
            Some(slot) => slot,
            None => return CKR_SLOT_ID_INVALID,
        };

        let token = match slot.token.as_ref() {
            Some(token) => token,
            None => return CKR_TOKEN_NOT_PRESENT,
        };

        let token_info = CK_TOKEN_INFO {
            label: padded_string::<32>(token.label),
            manufacturerID: padded_string::<32>(token.manufacturer),
            model: padded_string::<16>(token.model),
            serialNumber: padded_string::<16>(token.serial_number),

            ulMaxSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulMaxRwSessionCount: CK_UNAVAILABLE_INFORMATION,

            ulSessionCount: state.sessions().count(slot_id as u64) as CK_ULONG,

            ulRwSessionCount: state.sessions().count_rw(slot_id as u64) as CK_ULONG,

            ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,

            ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,

            utcTime: [b' '; 16],

            ..Default::default()
        };

        unsafe {
            p_token_info.write(token_info);
        }

        CKR_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetMechanismList(
    slot_id: CK_SLOT_ID,
    p_mechanism_list: CK_MECHANISM_TYPE_PTR,
    pul_count: CK_ULONG_PTR,
) -> CK_RV {
    with_module(|state| {
        if pul_count.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let slot = match state.find_slot(slot_id as u64) {
            Some(slot) => slot,
            None => return CKR_SLOT_ID_INVALID,
        };

        let token = match slot.token.as_ref() {
            Some(token) => token,
            None => return CKR_TOKEN_NOT_PRESENT,
        };

        let mechanism_list: Vec<CK_MECHANISM_TYPE> = token
            .mechanisms
            .iter()
            .map(|mechanism| mechanism.id as CK_MECHANISM_TYPE)
            .collect();

        let required_count = mechanism_list.len() as CK_ULONG;

        if p_mechanism_list.is_null() {
            unsafe {
                pul_count.write(required_count);
            }

            return CKR_OK;
        }

        let capacity = unsafe { pul_count.read() };

        if capacity < required_count {
            unsafe {
                pul_count.write(required_count);
            }

            return CKR_BUFFER_TOO_SMALL;
        }

        unsafe {
            std::ptr::copy_nonoverlapping(
                mechanism_list.as_ptr(),
                p_mechanism_list,
                mechanism_list.len(),
            );

            pul_count.write(required_count);
        }

        CKR_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetMechanismInfo(
    slot_id: CK_SLOT_ID,
    mechanism_type: CK_MECHANISM_TYPE,
    p_mechanism_info: CK_MECHANISM_INFO_PTR,
) -> CK_RV {
    with_module(|state| {
        if p_mechanism_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let slot = match state.find_slot(slot_id as u64) {
            Some(slot) => slot,
            None => return CKR_SLOT_ID_INVALID,
        };

        let token = match slot.token.as_ref() {
            Some(token) => token,
            None => return CKR_TOKEN_NOT_PRESENT,
        };

        let mechanism = match token
            .mechanisms
            .iter()
            .find(|&mechanism| mechanism.id == mechanism_type as u64)
        {
            Some(mechanism) => mechanism,
            None => return CKR_MECHANISM_INVALID,
        };

        let mechanism_info = CK_MECHANISM_INFO {
            ulMinKeySize: mechanism.min_key_size as CK_ULONG,
            ulMaxKeySize: mechanism.max_key_size as CK_ULONG,
            flags: mechanism.flags as CK_FLAGS,
        };

        unsafe {
            p_mechanism_info.write(mechanism_info);
        }

        CKR_OK
    })
}
