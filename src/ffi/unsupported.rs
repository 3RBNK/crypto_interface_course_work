use cryptoki_sys::*;

macro_rules! unsupported_functions {
    ($($name:ident($($arg:ty),* $(,)?),)*) => {
        $(
            #[unsafe(no_mangle)]
            pub(super) unsafe extern "C" fn $name($(_: $arg),*) -> CK_RV {
                CKR_FUNCTION_NOT_SUPPORTED
            }
        )*
    };
}

pub(super) struct UnsupportedApi;

impl UnsupportedApi {
    unsupported_functions! {
        C_GetOperationState(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR),
        C_SetOperationState(
            CK_SESSION_HANDLE,
            CK_BYTE_PTR,
            CK_ULONG,
            CK_OBJECT_HANDLE,
            CK_OBJECT_HANDLE,
        ),
        C_CopyObject(
            CK_SESSION_HANDLE,
            CK_OBJECT_HANDLE,
            CK_ATTRIBUTE_PTR,
            CK_ULONG,
            CK_OBJECT_HANDLE_PTR,
        ),
        C_GetObjectSize(CK_SESSION_HANDLE, CK_OBJECT_HANDLE, CK_ULONG_PTR),
        C_EncryptUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_EncryptFinal(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR),
        C_DecryptUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_DecryptFinal(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR),
        C_DigestInit(CK_SESSION_HANDLE, CK_MECHANISM_PTR),
        C_Digest(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_DigestUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG),
        C_DigestKey(CK_SESSION_HANDLE, CK_OBJECT_HANDLE),
        C_DigestFinal(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR),
        C_SignInit(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE),
        C_Sign(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_SignUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG),
        C_SignFinal(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG_PTR),
        C_SignRecoverInit(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE),
        C_SignRecover(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_VerifyInit(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE),
        C_Verify(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG),
        C_VerifyUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG),
        C_VerifyFinal(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG),
        C_VerifyRecoverInit(CK_SESSION_HANDLE, CK_MECHANISM_PTR, CK_OBJECT_HANDLE),
        C_VerifyRecover(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_DigestEncryptUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_DecryptDigestUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_SignEncryptUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_DecryptVerifyUpdate(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG, CK_BYTE_PTR, CK_ULONG_PTR),
        C_GenerateKey(
            CK_SESSION_HANDLE,
            CK_MECHANISM_PTR,
            CK_ATTRIBUTE_PTR,
            CK_ULONG,
            CK_OBJECT_HANDLE_PTR,
        ),
        C_WrapKey(
            CK_SESSION_HANDLE,
            CK_MECHANISM_PTR,
            CK_OBJECT_HANDLE,
            CK_OBJECT_HANDLE,
            CK_BYTE_PTR,
            CK_ULONG_PTR,
        ),
        C_UnwrapKey(
            CK_SESSION_HANDLE,
            CK_MECHANISM_PTR,
            CK_OBJECT_HANDLE,
            CK_BYTE_PTR,
            CK_ULONG,
            CK_ATTRIBUTE_PTR,
            CK_ULONG,
            CK_OBJECT_HANDLE_PTR,
        ),
        C_DeriveKey(
            CK_SESSION_HANDLE,
            CK_MECHANISM_PTR,
            CK_OBJECT_HANDLE,
            CK_ATTRIBUTE_PTR,
            CK_ULONG,
            CK_OBJECT_HANDLE_PTR,
        ),
        C_SeedRandom(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG),
        C_GenerateRandom(CK_SESSION_HANDLE, CK_BYTE_PTR, CK_ULONG),
        C_WaitForSlotEvent(CK_FLAGS, CK_SLOT_ID_PTR, CK_VOID_PTR),
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GetFunctionStatus(_: CK_SESSION_HANDLE) -> CK_RV {
        CKR_FUNCTION_NOT_PARALLEL
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_CancelFunction(_: CK_SESSION_HANDLE) -> CK_RV {
        CKR_FUNCTION_NOT_PARALLEL
    }
}
