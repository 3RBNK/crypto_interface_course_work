use std::slice;
use cryptoki_sys::*;

use crate::core::attribute::{
    AttributeType,
    AttributeValue,
};

use crate::core::object::{
    Object,
    ObjectClass,
    ObjectStorage,
};

use super::attributes::{attribute_type_from_ck, read_template, write_attribute_value};

use super::utils::{with_module_mut, session_error_to_rv, object_error_to_rv, with_module};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_CreateObject(
    h_session: CK_SESSION_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    ul_count: CK_ULONG,
    ph_object: CK_OBJECT_HANDLE_PTR,
) -> CK_RV {
    with_module_mut(|state| {
        if ph_object.is_null() {
            return CKR_ARGUMENTS_BAD;
        }

        let session = match state.sessions().get(h_session as u64) {
            Ok(session) => session,
            Err(err) => return session_error_to_rv(err),
        };

        let slot_id = session.slot_id();
        let is_read_write = session.is_read_write();

        let mut attributes = match unsafe {
            read_template(p_template, ul_count)
        } {
            Ok(attributes) => attributes,
            Err(rv) => return rv,
        };

        let class = match attributes.remove(&AttributeType::Class) {
            Some(AttributeValue::Class(class)) => class,
            Some(_) => return CKR_ATTRIBUTE_VALUE_INVALID,
            None => return CKR_TEMPLATE_INCOMPLETE,
        };

        if class != ObjectClass::Data {
            return CKR_TEMPLATE_INCONSISTENT;
        }

        let storage = match attributes.remove(&AttributeType::Token) {
            Some(AttributeValue::Bool(true)) => {
                ObjectStorage::Token
            }

            Some(AttributeValue::Bool(false)) | None => {
                ObjectStorage::Session {
                    owner_handle: h_session as u64,
                }
            }

            _ => return CKR_ATTRIBUTE_VALUE_INVALID,
        };

        if storage == ObjectStorage::Token && !is_read_write {
            return CKR_SESSION_READ_ONLY;
        }

        if matches!(
            attributes.get(&AttributeType::Private),
            Some(AttributeValue::Bool(true))
        ) {
            return CKR_USER_NOT_LOGGED_IN;
        }

        let object = match Object::new(
            slot_id,
            class,
            storage,
            attributes,
        ) {
            Ok(object) => object,
            Err(err) => return object_error_to_rv(err),
        };

        let handle = match state.objects_mut().create(object) {
            Ok(handle) => handle,
            Err(err) => return object_error_to_rv(err),
        };

        let ffi_handle = match CK_OBJECT_HANDLE::try_from(handle) {
            Ok(value) => value,
            Err(_) => {
                let _ = state.objects_mut().destroy(handle);
                return CKR_HOST_MEMORY;
            }
        };

        unsafe {
            ph_object.write(ffi_handle);
        }

        CKR_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_DestroyObject(
    h_session: CK_SESSION_HANDLE,
    h_object: CK_OBJECT_HANDLE,
) -> CK_RV {
    with_module_mut(|state| {
        let session = match state.sessions().get(h_session as u64) {
            Ok(session) => session,
            Err(err) => return session_error_to_rv(err)
        };

        let object = match state.objects().get(h_object as u64) {
            Ok(object) => object,
            Err(err) => return object_error_to_rv(err)
        };

        if session.slot_id() != object.slot_id() {
            return CKR_OBJECT_HANDLE_INVALID;
        }

        if matches!(
            object.get_attribute(AttributeType::Private),
            Some(AttributeValue::Bool(true))
        ) {
            return CKR_OBJECT_HANDLE_INVALID;
        }

        if object.is_token() && !session.is_read_write() {
            return CKR_SESSION_READ_ONLY;
        }

        if !matches!(
            object.get_attribute(AttributeType::Destroyable),
            Some(AttributeValue::Bool(true))
        ) {
            return CKR_ACTION_PROHIBITED;
        }

        match state.objects_mut().destroy(h_object as u64) {
            Ok(()) => CKR_OK,
            Err(err) => object_error_to_rv(err),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetAttributeValue(
    h_session: CK_SESSION_HANDLE,
    h_object: CK_OBJECT_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    ul_count: CK_ULONG,
) -> CK_RV {
    with_module(|state| {
        let session = match state.sessions().get(h_session as u64) {
            Ok(session) => session,
            Err(err) => return session_error_to_rv(err),
        };

        let object = match state.objects().get(h_object as u64) {
            Ok(object) => object,
            Err(err) => return object_error_to_rv(err),
        };

        if session.slot_id() != object.slot_id() {
            return CKR_OBJECT_HANDLE_INVALID;
        }

        if matches!(
            object.get_attribute(AttributeType::Private),
            Some(AttributeValue::Bool(true))
        ) {
            return CKR_OBJECT_HANDLE_INVALID;
        }

        let count = match usize::try_from(ul_count) {
            Ok(count) => count,
            Err(_) => return CKR_ARGUMENTS_BAD,
        };

        if count == 0 {
            return CKR_OK;
        }

        if p_template.is_null()
            || !p_template.is_aligned()
            || count > isize::MAX as usize / size_of::<CK_ATTRIBUTE>()
        {
            return CKR_ARGUMENTS_BAD;
        }

        let template = unsafe {
            slice::from_raw_parts_mut(p_template, count)
        };

        let mut result = CKR_OK;

        for attribute in template {
            let attribute_type =
                match attribute_type_from_ck(attribute.type_) {
                    Ok(attribute_type) => attribute_type,
                    Err(err) => {
                        attribute.ulValueLen =
                            CK_UNAVAILABLE_INFORMATION;

                        result = object_error_to_rv(err);

                        continue;
                    }
                };

            let value = match object.get_attribute(attribute_type) {
                Some(value) => value,
                None => {
                    attribute.ulValueLen =
                        CK_UNAVAILABLE_INFORMATION;

                    result = CKR_ATTRIBUTE_TYPE_INVALID;

                    continue;
                }
            };

            let rv = unsafe {
                write_attribute_value(attribute, &value)
            };

            if rv != CKR_OK {
                result = rv;
            }
        }

        result
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_SetAttributeValue(
    h_session: CK_SESSION_HANDLE,
    h_object: CK_OBJECT_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    ul_count: CK_ULONG,
) -> CK_RV {
    with_module_mut(|state| {
        let session = match state.sessions().get(h_session as u64) {
            Ok(session) => session,
            Err(err) => return session_error_to_rv(err),
        };
        
        let object = match state.objects().get(h_object as u64) {
            Ok(object) => object,
            Err(err) => return object_error_to_rv(err),
        };
        
        if session.slot_id() != object.slot_id() {
            return CKR_OBJECT_HANDLE_INVALID;
        }
        
        if matches!(
            object.get_attribute(AttributeType::Private),
            Some(AttributeValue::Bool(true))
        ) {
            return CKR_OBJECT_HANDLE_INVALID;
        }
        
        if object.is_token() && !session.is_read_write() {
            return CKR_SESSION_READ_ONLY;
        }
        
        let attributes = match unsafe {
            read_template(p_template, ul_count)
        } {
            Ok(attributes) => attributes,
            Err(rv) => return rv,
        };
        
        if matches!(
            attributes.get(&AttributeType::Private),
            Some(AttributeValue::Bool(true))
        ) {
            return CKR_USER_NOT_LOGGED_IN;
        }
        
        let object = match state.objects_mut().get_mut(h_object as u64) {
            Ok(object) => object,
            Err(err) => return object_error_to_rv(err),
        };
        
        match object.set_attributes(attributes) {
            Ok(()) => CKR_OK,
            Err(err) => object_error_to_rv(err),
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjectsInit(
    h_session: CK_SESSION_HANDLE,
    p_template: CK_ATTRIBUTE_PTR,
    ul_count: CK_ULONG,
) -> CK_RV {
    with_module_mut(|state| {
        let (session, objects) = match state.session_and_objects(h_session as u64) {
            Ok(result) => result,
            Err(err) => return session_error_to_rv(err),
        };

        if session.object_search.is_some() {
            return CKR_OPERATION_ACTIVE;
        }

        let handles = match unsafe {
            read_template(p_template, ul_count)
        } {
            Ok(template) => objects.find(session.slot_id(), &template),
            Err(CKR_TEMPLATE_INCONSISTENT) => return CKR_ATTRIBUTE_VALUE_INVALID,
            Err(rv) => return rv,
        };

        session.object_search = Some(handles.into_iter());

        CKR_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjects(
    h_session: CK_SESSION_HANDLE,
    ph_object: CK_OBJECT_HANDLE_PTR,
    ul_max_object_count: CK_ULONG,
    pul_object_count: CK_ULONG_PTR,
) -> CK_RV {
    with_module_mut(|state| {
        let (session, objects) = match state.session_and_objects(h_session as u64) {
            Ok(result) => result,
            Err(err) => return session_error_to_rv(err),
        };

        let search = match session.object_search.as_mut() {
            Some(search) => search,
            None => return CKR_OPERATION_NOT_INITIALIZED,
        };

        let max_count = match usize::try_from(ul_max_object_count) {
            Ok(count) => count,
            Err(_) => return CKR_ARGUMENTS_BAD,
        };

        if ph_object.is_null()
            || !ph_object.is_aligned()
            || pul_object_count.is_null()
            || !pul_object_count.is_aligned()
            || max_count > isize::MAX as usize / size_of::<CK_OBJECT_HANDLE>()
        {
            return CKR_ARGUMENTS_BAD;
        }

        let handles = search
            .filter(|handle| matches!(objects.get(*handle), Ok(object) if !object.is_private()))
            .filter_map(|handle| CK_OBJECT_HANDLE::try_from(handle).ok())
            .take(max_count);

        let mut count = 0;

        for handle in handles {
            unsafe {
                ph_object.add(count).write(handle);
            }

            count += 1;
        }

        unsafe {
            pul_object_count.write(count as CK_ULONG);
        }

        CKR_OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_FindObjectsFinal(
    h_session: CK_SESSION_HANDLE,
) -> CK_RV {
    with_module_mut(|state| {
        let session = match state.sessions_mut().get_mut(h_session as u64) {
            Ok(session) => session,
            Err(err) => return session_error_to_rv(err),
        };

        match session.object_search.take() {
            Some(_) => CKR_OK,
            None => CKR_OPERATION_NOT_INITIALIZED,
        }
    })
}

