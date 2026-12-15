use cryptoki_sys::*;

use super::utils::{Abi, CkResult, ModuleAccess};
use crate::core::module::Module;

pub(super) struct GeneralApi;

impl GeneralApi {
    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_Initialize(p_init_args: CK_VOID_PTR) -> CK_RV {
        Abi::status(unsafe { Self::initialize(p_init_args) })
    }

    #[unsafe(no_mangle)]
    pub(super) extern "C" fn C_Finalize(p_reserved: CK_VOID_PTR) -> CK_RV {
        Abi::status(Self::finalize(p_reserved))
    }

    #[unsafe(no_mangle)]
    pub(super) extern "C" fn C_GetInfo(p_info: CK_INFO_PTR) -> CK_RV {
        Abi::status(ModuleAccess::read(|_| {
            Abi::require(!p_info.is_null(), CKR_ARGUMENTS_BAD)?;
            unsafe { p_info.write(Self::info()) };
            Ok(())
        }))
    }

    unsafe fn initialize(args: CK_VOID_PTR) -> CkResult {
        let mut module = ModuleAccess::lock()?;
        Abi::require(module.is_none(), CKR_CRYPTOKI_ALREADY_INITIALIZED)?;

        if !args.is_null() {
            Self::validate_init_args(unsafe { &*args.cast::<CK_C_INITIALIZE_ARGS>() })?;
        }

        *module = Some(Module::open().map_err(|_| CKR_DEVICE_ERROR)?);
        Ok(())
    }

    fn finalize(reserved: CK_VOID_PTR) -> CkResult {
        Abi::require(reserved.is_null(), CKR_ARGUMENTS_BAD)?;
        let mut module = ModuleAccess::lock()?;
        module.take().ok_or(CKR_CRYPTOKI_NOT_INITIALIZED)?;
        Ok(())
    }

    fn validate_init_args(args: &CK_C_INITIALIZE_ARGS) -> CkResult {
        Abi::require(args.pReserved.is_null(), CKR_ARGUMENTS_BAD)?;
        let callbacks = [
            args.CreateMutex.is_some(),
            args.DestroyMutex.is_some(),
            args.LockMutex.is_some(),
            args.UnlockMutex.is_some(),
        ];

        let all_present = callbacks.iter().all(|&present| present);
        let all_absent = callbacks.iter().all(|&present| !present);
        Abi::require(all_present || all_absent, CKR_ARGUMENTS_BAD)?;
        Abi::require(
            !all_present || args.flags & CKF_OS_LOCKING_OK != 0,
            CKR_CANT_LOCK,
        )
    }

    fn info() -> CK_INFO {
        CK_INFO {
            cryptokiVersion: CK_VERSION {
                major: 2,
                minor: 40,
            },
            manufacturerID: Abi::padded_string("Kirill Davydenko"),
            flags: 0,
            libraryDescription: Abi::padded_string("Hybrid GOST-PQC Module"),
            libraryVersion: CK_VERSION { major: 0, minor: 1 },
        }
    }
}
