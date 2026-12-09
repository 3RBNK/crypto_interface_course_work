use cryptoki_sys::*;
use crate::core::module::{MODULE, ModuleState};
use crate::ffi::utils::{padded_string, with_module};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_Initialize(p_init_args: CK_VOID_PTR) -> CK_RV {
    let mut module = match MODULE.lock() {
        Ok(guard) => guard,
        Err(_) => return CKR_GENERAL_ERROR,
    };

    if module.is_some() {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }

    if !p_init_args.is_null() {
        let args = unsafe { &*p_init_args.cast::<CK_C_INITIALIZE_ARGS>() };

        if !args.pReserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let callback = [
            args.CreateMutex.is_some(),
            args.DestroyMutex.is_some(),
            args.LockMutex.is_some(),
            args.UnlockMutex.is_some(),
        ];

        let all_present = callback.iter().all(|&v| v);
        let all_absent = callback.iter().all(|&v| !v);

        if !all_present && !all_absent {
            return CKR_ARGUMENTS_BAD;
        }

        let os_locking = args.flags & CKF_OS_LOCKING_OK != 0;

        if all_present && !os_locking {
            return CKR_CANT_LOCK;
        }
    }

    *module = Some(ModuleState::new());

    CKR_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn C_Finalize(p_reserved: CK_VOID_PTR) -> CK_RV {
    if !p_reserved.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    let mut module = match MODULE.lock() {
        Ok(guard) => guard,
        Err(_) => return CKR_GENERAL_ERROR,
    };

    if module.is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

    *module = None;

    CKR_OK
}

#[unsafe(no_mangle)]
pub extern "C" fn C_GetInfo(p_info: CK_INFO_PTR) -> CK_RV {
    with_module(|_| {
        if p_info.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let info = CK_INFO {
            cryptokiVersion: CK_VERSION {
                major: 2,
                minor: 40,
            },
            manufacturerID: padded_string::<32>("Kirill Davydenko"),
            flags: 0,
            libraryDescription: padded_string::<32>("Hybrid GOST-PQC Module"),
            libraryVersion: CK_VERSION { major: 0, minor: 1 },
        };

        unsafe {
            p_info.write(info);
        }

        CKR_OK
    })
}



