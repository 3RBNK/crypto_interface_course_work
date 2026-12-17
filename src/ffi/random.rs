use cryptoki_sys::*;
use std::ffi::c_int;

use super::utils::{Abi, CkError, ModuleAccess};

pub(super) struct RandomApi;

impl RandomApi {
    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GenerateRandom(
        session: CK_SESSION_HANDLE,
        output: CK_BYTE_PTR,
        length: CK_ULONG,
    ) -> CK_RV {
        Abi::status(ModuleAccess::read(|state| {
            state.sessions.get(session as u64).map_err(CkError::rv)?;
            let length = Abi::array_len::<CK_BYTE>(length)?;
            Abi::require(length == 0 || !output.is_null(), CKR_ARGUMENTS_BAD)?;

            openssl::init();
            let mut written = 0;
            while written < length {
                let chunk = (length - written).min(c_int::MAX as usize);
                let status =
                    unsafe { openssl_sys::RAND_bytes(output.add(written), chunk as c_int) };
                Abi::require(status == 1, CKR_DEVICE_ERROR)?;
                written += chunk;
            }

            Ok(())
        }))
    }
}
