use cryptoki_sys::*;
use std::collections::HashMap;

use super::attributes::AttributeTemplate;
use super::utils::{Abi, CkError, CkResult, ModuleAccess};
use crate::core::attribute::{AttributeType, AttributeValue};
use crate::core::mechanism::Mechanism;
use crate::core::module::ModuleState;
use crate::core::object::{HybridKey, Object, ObjectClass, ObjectManager, ObjectStorage};
use crate::core::session::Session;
use crate::crypto::{CryptoError, HybridPublicKey};

pub(super) struct ObjectApi;

impl ObjectApi {
    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_CreateObject(
        h_session: CK_SESSION_HANDLE,
        p_template: CK_ATTRIBUTE_PTR,
        ul_count: CK_ULONG,
        ph_object: CK_OBJECT_HANDLE_PTR,
    ) -> CK_RV {
        let result = ModuleAccess::update(|state| {
            Abi::require(
                !ph_object.is_null() && ph_object.is_aligned(),
                CKR_ARGUMENTS_BAD,
            )?;
            let session = state.sessions.get(h_session as u64).map_err(CkError::rv)?;
            let access = ObjectAccess::new(state, session);

            let attributes = unsafe { AttributeTemplate::read(p_template, ul_count)? };
            let object = access.create_object(h_session as u64, attributes)?;

            Self::insert(&mut state.objects, object)
        });

        Abi::status(result.map(|handle| unsafe { ph_object.write(handle) }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_DestroyObject(
        h_session: CK_SESSION_HANDLE,
        h_object: CK_OBJECT_HANDLE,
    ) -> CK_RV {
        Abi::status(ModuleAccess::update(|state| {
            let object =
                ObjectAccess::from_handle(state, h_session)?.writable(&state.objects, h_object)?;
            let destroyable = object.get_attribute(AttributeType::Destroyable)
                == Some(AttributeValue::Bool(true));
            Abi::require(destroyable, CKR_ACTION_PROHIBITED)?;
            state.objects.destroy(h_object as u64).map_err(CkError::rv)
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_GetAttributeValue(
        h_session: CK_SESSION_HANDLE,
        h_object: CK_OBJECT_HANDLE,
        p_template: CK_ATTRIBUTE_PTR,
        ul_count: CK_ULONG,
    ) -> CK_RV {
        Abi::status(ModuleAccess::read(|state| {
            let object =
                ObjectAccess::from_handle(state, h_session)?.visible(&state.objects, h_object)?;
            unsafe { AttributeTemplate::write(object, p_template, ul_count) }
        }))
    }

    #[unsafe(no_mangle)]
    pub(super) unsafe extern "C" fn C_SetAttributeValue(
        h_session: CK_SESSION_HANDLE,
        h_object: CK_OBJECT_HANDLE,
        p_template: CK_ATTRIBUTE_PTR,
        ul_count: CK_ULONG,
    ) -> CK_RV {
        Abi::status(ModuleAccess::update(|state| {
            let access = ObjectAccess::from_handle(state, h_session)?;
            access.writable(&state.objects, h_object)?;

            let attributes = unsafe { AttributeTemplate::read(p_template, ul_count)? };
            access.check_privacy(&attributes)?;

            state
                .objects
                .get_mut(h_object as u64)
                .map_err(CkError::rv)?
                .set_attributes(attributes)
                .map_err(CkError::rv)
        }))
    }

    fn insert(objects: &mut ObjectManager, object: Object) -> CkResult<CK_OBJECT_HANDLE> {
        let handle = objects.create(object).map_err(CkError::rv)?;
        CK_OBJECT_HANDLE::try_from(handle).map_err(|_| {
            let _ = objects.destroy(handle);
            CKR_HOST_MEMORY
        })
    }
}

struct ObjectAccess {
    slot_id: u64,
    can_access_private: bool,
    read_write: bool,
}

impl ObjectAccess {
    fn new(state: &ModuleState, session: &Session) -> Self {
        Self {
            slot_id: session.slot_id(),
            can_access_private: state.can_access_private(session.slot_id()),
            read_write: session.is_read_write(),
        }
    }

    fn from_handle(state: &ModuleState, handle: CK_SESSION_HANDLE) -> CkResult<Self> {
        let session = state.sessions.get(handle as u64).map_err(CkError::rv)?;
        Ok(Self::new(state, session))
    }

    fn visible<'a>(
        &self,
        objects: &'a ObjectManager,
        handle: CK_OBJECT_HANDLE,
    ) -> CkResult<&'a Object> {
        let object = objects.get(handle as u64).map_err(CkError::rv)?;
        Abi::require(
            object.is_visible(self.slot_id, self.can_access_private),
            CKR_OBJECT_HANDLE_INVALID,
        )?;
        Ok(object)
    }

    fn writable<'a>(
        &self,
        objects: &'a ObjectManager,
        handle: CK_OBJECT_HANDLE,
    ) -> CkResult<&'a Object> {
        let object = self.visible(objects, handle)?;
        Abi::require(!object.is_token() || self.read_write, CKR_SESSION_READ_ONLY)?;
        Ok(object)
    }

    fn create_object(
        &self,
        owner_handle: u64,
        mut attributes: HashMap<AttributeType, AttributeValue>,
    ) -> CkResult<Object> {
        let class = match attributes.remove(&AttributeType::Class) {
            Some(AttributeValue::Class(class)) => class,
            Some(_) => return Err(CKR_ATTRIBUTE_VALUE_INVALID),
            None => return Err(CKR_TEMPLATE_INCOMPLETE),
        };
        Abi::require(
            matches!(class, ObjectClass::Data | ObjectClass::PublicKey),
            CKR_TEMPLATE_INCONSISTENT,
        )?;

        let storage = match attributes.remove(&AttributeType::Token) {
            Some(AttributeValue::Bool(true)) => ObjectStorage::Token,
            Some(AttributeValue::Bool(false)) | None => ObjectStorage::Session { owner_handle },
            _ => return Err(CKR_ATTRIBUTE_VALUE_INVALID),
        };
        Abi::require(
            storage != ObjectStorage::Token || self.read_write,
            CKR_SESSION_READ_ONLY,
        )?;
        self.check_privacy(&attributes)?;

        if class == ObjectClass::PublicKey {
            return self.import_public_key(storage, attributes);
        }

        Object::new(self.slot_id, class, storage, attributes).map_err(CkError::rv)
    }

    fn import_public_key(
        &self,
        storage: ObjectStorage,
        mut attributes: HashMap<AttributeType, AttributeValue>,
    ) -> CkResult<Object> {
        use AttributeType as Kind;
        use AttributeValue as Value;

        let key_type = attributes
            .get(&Kind::KeyType)
            .ok_or(CKR_TEMPLATE_INCOMPLETE)?;
        Abi::require(
            *key_type == Value::Ulong(Mechanism::HYBRID_KEY_TYPE),
            CKR_TEMPLATE_INCONSISTENT,
        )?;
        Abi::require(
            !attributes.contains_key(&Kind::Local)
                && !attributes.contains_key(&Kind::KeyGenMechanism),
            CKR_ATTRIBUTE_READ_ONLY,
        )?;
        let Some(Value::Bytes(encoded)) = attributes.remove(&Kind::Value) else {
            return Err(CKR_TEMPLATE_INCOMPLETE);
        };

        attributes.insert(Kind::Local, Value::Bool(false));
        attributes.insert(
            Kind::KeyGenMechanism,
            Value::Ulong(CK_UNAVAILABLE_INFORMATION as u64),
        );
        attributes.entry(Kind::Encrypt).or_insert(Value::Bool(true));

        let object = Object::new(self.slot_id, ObjectClass::PublicKey, storage, attributes)
            .map_err(CkError::rv)?;
        let key = HybridPublicKey::from_der(&encoded).map_err(|error| match error {
            CryptoError::InvalidKey => CKR_ATTRIBUTE_VALUE_INVALID,
            _ => CKR_DEVICE_ERROR,
        })?;

        object
            .with_hybrid_key(HybridKey::Public(key))
            .map_err(CkError::rv)
    }

    fn check_privacy(&self, attributes: &HashMap<AttributeType, AttributeValue>) -> CkResult {
        let private = attributes.get(&AttributeType::Private) == Some(&AttributeValue::Bool(true));
        Abi::require(!private || self.can_access_private, CKR_USER_NOT_LOGGED_IN)
    }
}
