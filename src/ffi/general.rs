use cryptoki_sys::*;
use std::sync::atomic::{AtomicBool, Ordering};

static INITIALIZED: AtomicBool = AtomicBool::new(false);

#[unsafe(no_mangle)]
pub extern "C" fn C_Initialize(p_init_args: CK_VOID_PTR) -> CK_RV {
    if INITIALIZED.load(Ordering::SeqCst) {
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

    match INITIALIZED.compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => CKR_OK,
        Err(_) => CKR_CRYPTOKI_ALREADY_INITIALIZED,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn C_Finalize(p_reserved: CK_VOID_PTR) -> CK_RV {
    if !p_reserved.is_null() {
        return CKR_ARGUMENTS_BAD;
    }

    match INITIALIZED.compare_exchange(true, false, Ordering::SeqCst, Ordering::SeqCst) {
        Ok(_) => CKR_OK,
        Err(_) => CKR_CRYPTOKI_NOT_INITIALIZED,
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn C_GetInfo(p_info: CK_INFO_PTR) -> CK_RV {
    if !INITIALIZED.load(Ordering::SeqCst) {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }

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
}


fn padded_string<const N: usize>(value: &str) -> [CK_UTF8CHAR; N] {
    let mut result = [b' '; N];

    let bytes = value.as_bytes();
    let len = bytes.len().min(N);

    result[..len].copy_from_slice(&bytes[..len]);

    result
}
