use cryptoki_sys::{
    CK_RV,
    CKR_OK,
    CK_VOID_PTR
};

#[unsafe(no_mangle)]
pub extern "C" fn C_Initialize(
    _args: CK_VOID_PTR
) -> CK_RV {
    CKR_OK
}


