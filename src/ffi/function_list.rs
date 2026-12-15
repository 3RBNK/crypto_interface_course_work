use super::auth::AuthApi;
use super::general::GeneralApi;
use super::objects::ObjectApi;
use super::search::SearchApi;
use super::sessions::SessionApi;
use super::slots::SlotApi;
use cryptoki_sys::*;
use std::sync::LazyLock;

static FUNCTION_LIST: LazyLock<CK_FUNCTION_LIST> = LazyLock::new(|| CK_FUNCTION_LIST {
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize: Some(GeneralApi::C_Initialize),
    C_Finalize: Some(GeneralApi::C_Finalize),
    C_GetInfo: Some(GeneralApi::C_GetInfo),
    C_GetFunctionList: Some(FunctionList::C_GetFunctionList),
    C_GetSlotList: Some(SlotApi::C_GetSlotList),
    C_GetSlotInfo: Some(SlotApi::C_GetSlotInfo),
    C_GetTokenInfo: Some(SlotApi::C_GetTokenInfo),
    C_GetMechanismList: Some(SlotApi::C_GetMechanismList),
    C_GetMechanismInfo: Some(SlotApi::C_GetMechanismInfo),
    C_InitToken: Some(AuthApi::C_InitToken),
    C_InitPIN: Some(AuthApi::C_InitPIN),
    C_SetPIN: Some(AuthApi::C_SetPIN),
    C_OpenSession: Some(SessionApi::C_OpenSession),
    C_CloseSession: Some(SessionApi::C_CloseSession),
    C_CloseAllSessions: Some(SessionApi::C_CloseAllSessions),
    C_GetSessionInfo: Some(SessionApi::C_GetSessionInfo),
    C_Login: Some(AuthApi::C_Login),
    C_Logout: Some(AuthApi::C_Logout),
    C_CreateObject: Some(ObjectApi::C_CreateObject),
    C_DestroyObject: Some(ObjectApi::C_DestroyObject),
    C_GetAttributeValue: Some(ObjectApi::C_GetAttributeValue),
    C_SetAttributeValue: Some(ObjectApi::C_SetAttributeValue),
    C_FindObjectsInit: Some(SearchApi::C_FindObjectsInit),
    C_FindObjects: Some(SearchApi::C_FindObjects),
    C_FindObjectsFinal: Some(SearchApi::C_FindObjectsFinal),

    ..Default::default()
});

struct FunctionList;

impl FunctionList {
    #[unsafe(no_mangle)]
    unsafe extern "C" fn C_GetFunctionList(pp_function_list: CK_FUNCTION_LIST_PTR_PTR) -> CK_RV {
        if pp_function_list.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let ptr = std::ptr::from_ref(&*FUNCTION_LIST).cast_mut();

        unsafe {
            pp_function_list.write(ptr);
        }
        CKR_OK
    }
}
