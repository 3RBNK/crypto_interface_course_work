use super::general::{C_Finalize, C_GetInfo, C_Initialize};
use cryptoki_sys::*;
use std::sync::LazyLock;
use crate::ffi::slots::{C_GetMechanismInfo, C_GetMechanismList, C_GetSlotInfo, C_GetSlotsList, C_GetTokenInfo};

static FUNCTION_LIST: LazyLock<CK_FUNCTION_LIST> = LazyLock::new(|| CK_FUNCTION_LIST {
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize: Some(C_Initialize),
    C_Finalize: Some(C_Finalize),
    C_GetInfo: Some(C_GetInfo),
    C_GetFunctionList: Some(C_GetFunctionList),
    C_GetSlotList: Some(C_GetSlotsList),
    C_GetSlotInfo: Some(C_GetSlotInfo),
    C_GetTokenInfo: Some(C_GetTokenInfo),
    C_GetMechanismList: Some(C_GetMechanismList),
    C_GetMechanismInfo: Some(C_GetMechanismInfo),

    ..Default::default()
});

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(pp_function_list: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
    if pp_function_list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    let ptr = std::ptr::from_ref(&*FUNCTION_LIST).cast_mut();

    unsafe {
        pp_function_list.write(ptr);
    }
    CKR_OK
}
