use cryptoki_sys::*;

use super::attributes::AttributeTemplate;
use super::utils::{Abi, CkError, CkResult, ModuleAccess};
use crate::core::object::ObjectManager;
use crate::core::session::Session;

pub(super) struct SearchApi;

impl SearchApi {
    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_FindObjectsInit(
        h_session: CK_SESSION_HANDLE,
        p_template: CK_ATTRIBUTE_PTR,
        ul_count: CK_ULONG,
    ) -> CK_RV {
        Abi::status(ModuleAccess::write(|state| {
            let (session, objects, private) = state
                .operation_context(h_session as u64)
                .map_err(CkError::rv)?;
            Abi::require(session.object_search.is_none(), CKR_OPERATION_ACTIVE)?;

            let template =
                unsafe { AttributeTemplate::read(p_template, ul_count) }.map_err(|rv| {
                    if rv == CKR_TEMPLATE_INCONSISTENT {
                        CKR_ATTRIBUTE_VALUE_INVALID
                    } else {
                        rv
                    }
                })?;

            let handles = objects.find(session.slot_id(), private, &template);
            session.object_search = Some(handles.into_iter());

            Ok(())
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_FindObjects(
        h_session: CK_SESSION_HANDLE,
        ph_object: CK_OBJECT_HANDLE_PTR,
        ul_max_object_count: CK_ULONG,
        pul_object_count: CK_ULONG_PTR,
    ) -> CK_RV {
        Abi::status(ModuleAccess::write(|state| {
            let (session, objects, private) = state
                .operation_context(h_session as u64)
                .map_err(CkError::rv)?;
            let handles = Self::results(session, objects, private)?;
            let max_count = Self::capacity(ph_object, ul_max_object_count, pul_object_count)?;

            unsafe { Self::write_results(handles.take(max_count), ph_object, pul_object_count) };

            Ok(())
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_FindObjectsFinal(h_session: CK_SESSION_HANDLE) -> CK_RV {
        Abi::status(ModuleAccess::write(|state| {
            let (session, _, _) = state
                .operation_context(h_session as u64)
                .map_err(CkError::rv)?;
            Abi::require(
                session.object_search.take().is_some(),
                CKR_OPERATION_NOT_INITIALIZED,
            )
        }))
    }

    fn results<'a>(
        session: &'a mut Session,
        objects: &'a ObjectManager,
        private: bool,
    ) -> CkResult<impl Iterator<Item = CK_OBJECT_HANDLE> + 'a> {
        let slot_id = session.slot_id();
        let search = session
            .object_search
            .as_mut()
            .ok_or(CKR_OPERATION_NOT_INITIALIZED)?;

        Ok(search
            .filter(move |handle| {
                matches!(objects.get(*handle), Ok(object) if object.is_visible(slot_id, private))
            })
            .filter_map(|handle| CK_OBJECT_HANDLE::try_from(handle).ok()))
    }

    fn capacity(
        objects: CK_OBJECT_HANDLE_PTR,
        max: CK_ULONG,
        count: CK_ULONG_PTR,
    ) -> CkResult<usize> {
        let len = Abi::array_len::<CK_OBJECT_HANDLE>(max)?;
        Abi::require(
            !objects.is_null() && objects.is_aligned() && !count.is_null() && count.is_aligned(),
            CKR_ARGUMENTS_BAD,
        )?;
        Ok(len)
    }

    unsafe fn write_results(
        handles: impl Iterator<Item = CK_OBJECT_HANDLE>,
        objects: CK_OBJECT_HANDLE_PTR,
        result_count: CK_ULONG_PTR,
    ) {
        let mut count = 0;

        for handle in handles {
            unsafe { objects.add(count).write(handle) };
            count += 1;
        }

        unsafe { result_count.write(count as CK_ULONG) };
    }
}
