use std::sync::atomic::Ordering;
use cryptoki_sys::*;
use crate::core::module::{Slots, INITIALIZED};
use crate::ffi::utils::padded_string;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotsList(
    token_present: CK_BBOOL,
    p_slot_list: CK_SLOT_ID_PTR,
    pul_count: CK_ULONG_PTR
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    if pul_count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    let slots = Slots
        .iter()
        .filter(|slot| {
            token_present == CK_FALSE || slot.token.is_some()
        })
        .map(|slot| slot.id as CK_SLOT_ID)
        .collect::<Vec<CK_SLOT_ID>>();

    let required_count = slots.len() as CK_ULONG;

    if p_slot_list.is_null() {
        unsafe {
            pul_count.write(required_count)
        }

        return CKR_OK;
    }

    let capacity = unsafe {
        pul_count.read()
    };

    if capacity < required_count {
        unsafe {
            pul_count.write(required_count)
        }

        return CKR_BUFFER_TOO_SMALL;
    }

    unsafe {
        std::ptr::copy_nonoverlapping(
            slots.as_ptr(),
            p_slot_list,
            slots.len()
        );

        pul_count.write(required_count);
    }

    CKR_OK
}


#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetSlotInfo(
    slot_id: CK_SLOT_ID,
    p_slot_info: CK_SLOT_INFO_PTR
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    if p_slot_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    let slot = match Slots
        .iter()
        .find(|&slot| slot.id == slot_id) {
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
}


#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetTokenInfo(
    slot_id: CK_SLOT_ID,
    p_token_info: CK_TOKEN_INFO_PTR,
) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    if p_token_info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    let slot = match Slots
        .iter()
        .find(|&slot| slot.id == slot_id) {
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
}









