use super::auth::AuthApi;
use super::encryption::EncryptionApi;
use super::general::GeneralApi;
use super::objects::ObjectApi;
use super::random::RandomApi;
use super::search::SearchApi;
use super::sessions::SessionApi;
use super::slots::SlotApi;
use super::unsupported::UnsupportedApi;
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
    C_GetOperationState: Some(UnsupportedApi::C_GetOperationState),
    C_SetOperationState: Some(UnsupportedApi::C_SetOperationState),
    C_Login: Some(AuthApi::C_Login),
    C_Logout: Some(AuthApi::C_Logout),
    C_CreateObject: Some(ObjectApi::C_CreateObject),
    C_CopyObject: Some(UnsupportedApi::C_CopyObject),
    C_DestroyObject: Some(ObjectApi::C_DestroyObject),
    C_GetObjectSize: Some(UnsupportedApi::C_GetObjectSize),
    C_GetAttributeValue: Some(ObjectApi::C_GetAttributeValue),
    C_SetAttributeValue: Some(ObjectApi::C_SetAttributeValue),
    C_FindObjectsInit: Some(SearchApi::C_FindObjectsInit),
    C_FindObjects: Some(SearchApi::C_FindObjects),
    C_FindObjectsFinal: Some(SearchApi::C_FindObjectsFinal),
    C_EncryptInit: Some(EncryptionApi::C_EncryptInit),
    C_Encrypt: Some(EncryptionApi::C_Encrypt),
    C_EncryptUpdate: Some(UnsupportedApi::C_EncryptUpdate),
    C_EncryptFinal: Some(UnsupportedApi::C_EncryptFinal),
    C_DecryptInit: Some(EncryptionApi::C_DecryptInit),
    C_Decrypt: Some(EncryptionApi::C_Decrypt),
    C_DecryptUpdate: Some(UnsupportedApi::C_DecryptUpdate),
    C_DecryptFinal: Some(UnsupportedApi::C_DecryptFinal),
    C_DigestInit: Some(UnsupportedApi::C_DigestInit),
    C_Digest: Some(UnsupportedApi::C_Digest),
    C_DigestUpdate: Some(UnsupportedApi::C_DigestUpdate),
    C_DigestKey: Some(UnsupportedApi::C_DigestKey),
    C_DigestFinal: Some(UnsupportedApi::C_DigestFinal),
    C_SignInit: Some(UnsupportedApi::C_SignInit),
    C_Sign: Some(UnsupportedApi::C_Sign),
    C_SignUpdate: Some(UnsupportedApi::C_SignUpdate),
    C_SignFinal: Some(UnsupportedApi::C_SignFinal),
    C_SignRecoverInit: Some(UnsupportedApi::C_SignRecoverInit),
    C_SignRecover: Some(UnsupportedApi::C_SignRecover),
    C_VerifyInit: Some(UnsupportedApi::C_VerifyInit),
    C_Verify: Some(UnsupportedApi::C_Verify),
    C_VerifyUpdate: Some(UnsupportedApi::C_VerifyUpdate),
    C_VerifyFinal: Some(UnsupportedApi::C_VerifyFinal),
    C_VerifyRecoverInit: Some(UnsupportedApi::C_VerifyRecoverInit),
    C_VerifyRecover: Some(UnsupportedApi::C_VerifyRecover),
    C_DigestEncryptUpdate: Some(UnsupportedApi::C_DigestEncryptUpdate),
    C_DecryptDigestUpdate: Some(UnsupportedApi::C_DecryptDigestUpdate),
    C_SignEncryptUpdate: Some(UnsupportedApi::C_SignEncryptUpdate),
    C_DecryptVerifyUpdate: Some(UnsupportedApi::C_DecryptVerifyUpdate),
    C_GenerateKey: Some(UnsupportedApi::C_GenerateKey),
    C_GenerateKeyPair: Some(EncryptionApi::C_GenerateKeyPair),
    C_WrapKey: Some(UnsupportedApi::C_WrapKey),
    C_UnwrapKey: Some(UnsupportedApi::C_UnwrapKey),
    C_DeriveKey: Some(UnsupportedApi::C_DeriveKey),
    C_SeedRandom: Some(UnsupportedApi::C_SeedRandom),
    C_GenerateRandom: Some(RandomApi::C_GenerateRandom),
    C_GetFunctionStatus: Some(UnsupportedApi::C_GetFunctionStatus),
    C_CancelFunction: Some(UnsupportedApi::C_CancelFunction),
    C_WaitForSlotEvent: Some(UnsupportedApi::C_WaitForSlotEvent),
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
