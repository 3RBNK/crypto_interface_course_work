use crate::core::attribute::{AttributeType, AttributeValue};
use crate::crypto::{HybridKeyPair, HybridPublicKey};
use crate::storage::repository::StoredObject;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub(crate) struct ObjectManager {
    objects: HashMap<u64, Object>,
    next_handle: u64,
}

impl ObjectManager {
    pub(crate) fn create_pair(
        &mut self,
        public: Object,
        private: Object,
        max_handle: u64,
    ) -> Result<(u64, u64), ObjectError> {
        let public_handle = self.next_handle;
        let private_handle = public_handle
            .checked_add(1)
            .filter(|handle| *handle <= max_handle)
            .ok_or(ObjectError::HandleExhausted)?;
        self.next_handle = private_handle
            .checked_add(1)
            .ok_or(ObjectError::HandleExhausted)?;

        self.objects.insert(public_handle, public);
        self.objects.insert(private_handle, private);
        Ok((public_handle, private_handle))
    }

    pub(crate) fn create(&mut self, object: Object) -> Result<u64, ObjectError> {
        let handle = self.next_handle;

        self.next_handle = handle.checked_add(1).ok_or(ObjectError::HandleExhausted)?;

        self.objects.insert(handle, object);

        Ok(handle)
    }

    pub(crate) fn destroy(&mut self, handle: u64) -> Result<(), ObjectError> {
        self.objects
            .remove(&handle)
            .ok_or(ObjectError::InvalidHandle)?;

        Ok(())
    }

    pub(crate) fn get(&self, handle: u64) -> Result<&Object, ObjectError> {
        self.objects.get(&handle).ok_or(ObjectError::InvalidHandle)
    }

    pub(crate) fn get_mut(&mut self, handle: u64) -> Result<&mut Object, ObjectError> {
        self.objects
            .get_mut(&handle)
            .ok_or(ObjectError::InvalidHandle)
    }

    pub(crate) fn find(
        &self,
        slot_id: u64,
        can_access_private: bool,
        template: &HashMap<AttributeType, AttributeValue>,
    ) -> Vec<u64> {
        self.objects
            .iter()
            .filter(|(_, object)| object.is_visible(slot_id, can_access_private))
            .filter(|(_, object)| object.matches(template))
            .map(|(handle, _)| *handle)
            .collect()
    }
}

impl Default for ObjectManager {
    fn default() -> Self {
        Self {
            objects: HashMap::new(),
            next_handle: 1,
        }
    }
}

pub(super) struct TokenObjects;

impl TokenObjects {
    pub(super) fn snapshot(manager: &ObjectManager, slot_id: u64) -> Vec<StoredObject> {
        let mut objects: Vec<_> = manager
            .objects
            .iter()
            .filter(|(_, object)| object.slot_id == slot_id && object.is_token())
            .collect();

        objects.sort_unstable_by_key(|(handle, _)| *handle);

        objects
            .into_iter()
            .map(|(_, object)| StoredObject {
                class: object.class,
                attributes: object.attributes.clone(),
                hybrid_key: object.hybrid_key.clone(),
            })
            .collect()
    }

    pub(super) fn renew_private(
        manager: &mut ObjectManager,
        slot_id: u64,
    ) -> Result<(), ObjectError> {
        let is_private_token_object =
            |object: &Object| object.slot_id == slot_id && object.is_token() && object.is_private();
        let count = manager
            .objects
            .values()
            .filter(|object| is_private_token_object(object))
            .count();
        let next_handle = manager
            .next_handle
            .checked_add(count as u64)
            .ok_or(ObjectError::HandleExhausted)?;

        let objects: Vec<Object> = manager
            .objects
            .extract_if(|_, object| is_private_token_object(object))
            .map(|(_, object)| object)
            .collect();

        manager
            .objects
            .extend((manager.next_handle..next_handle).zip(objects));
        manager.next_handle = next_handle;

        Ok(())
    }

    pub(super) fn restore(
        manager: &mut ObjectManager,
        slot_id: u64,
        object: StoredObject,
    ) -> Result<(), ObjectError> {
        let restored = Object::new(
            slot_id,
            object.class,
            ObjectStorage::Token,
            object.attributes,
        )?;
        let restored = match object.hybrid_key {
            Some(key) => restored.with_hybrid_key(key)?,
            None => restored,
        };
        manager.create(restored)?;

        Ok(())
    }

    pub(super) fn clear(manager: &mut ObjectManager, slot_id: u64) {
        manager
            .objects
            .retain(|_, object| object.slot_id != slot_id);
    }
}

pub(super) struct SessionObjects;

impl SessionObjects {
    pub(super) fn close(manager: &mut ObjectManager, handle: u64) {
        manager
            .objects
            .retain(|_, object| object.owner_handle() != Some(handle));
    }

    pub(super) fn close_all(manager: &mut ObjectManager, slot_id: u64) {
        manager
            .objects
            .retain(|_, object| object.slot_id != slot_id || object.is_token());
    }

    pub(super) fn logout(manager: &mut ObjectManager, slot_id: u64) {
        manager.objects.retain(|_, object| {
            object.slot_id != slot_id || object.is_token() || !object.is_private()
        });
    }
}

pub(crate) struct Object {
    slot_id: u64,
    class: ObjectClass,
    storage: ObjectStorage,
    attributes: HashMap<AttributeType, AttributeValue>,
    hybrid_key: Option<HybridKey>,
}

#[derive(Clone, Deserialize, Serialize)]
pub(crate) enum HybridKey {
    Public(HybridPublicKey),
    Private(HybridKeyPair),
}

impl Object {
    pub(crate) fn new(
        slot_id: u64,
        class: ObjectClass,
        storage: ObjectStorage,
        mut attributes: HashMap<AttributeType, AttributeValue>,
    ) -> Result<Self, ObjectError> {
        if matches!(
            class,
            ObjectClass::Data | ObjectClass::PublicKey | ObjectClass::PrivateKey
        ) {
            Self::apply_defaults(&mut attributes);
        }

        Self::validate_template(class, &attributes)?;

        Ok(Self {
            slot_id,
            class,
            storage,
            attributes,
            hybrid_key: None,
        })
    }

    pub(crate) fn with_hybrid_key(mut self, key: HybridKey) -> Result<Self, ObjectError> {
        let valid = match &key {
            HybridKey::Public(_) => self.class == ObjectClass::PublicKey,
            HybridKey::Private(_) => self.class == ObjectClass::PrivateKey && self.is_private(),
        };
        if !valid || self.attributes.contains_key(&AttributeType::Value) {
            return Err(ObjectError::TemplateInconsistent);
        }

        self.hybrid_key = Some(key);
        Ok(self)
    }

    pub(crate) fn hybrid_key(&self) -> Option<&HybridKey> {
        self.hybrid_key.as_ref()
    }

    pub(crate) fn is_token(&self) -> bool {
        matches!(self.storage, ObjectStorage::Token)
    }

    fn is_private(&self) -> bool {
        matches!(
            self.attributes.get(&AttributeType::Private),
            Some(AttributeValue::Bool(true))
        )
    }

    pub(crate) fn is_visible(&self, slot_id: u64, can_access_private: bool) -> bool {
        self.slot_id == slot_id && (can_access_private || !self.is_private())
    }

    fn owner_handle(&self) -> Option<u64> {
        match self.storage {
            ObjectStorage::Session { owner_handle } => Some(owner_handle),
            ObjectStorage::Token => None,
        }
    }

    pub(crate) fn get_attribute(&self, attribute_type: AttributeType) -> Option<AttributeValue> {
        match attribute_type {
            AttributeType::Class => Some(AttributeValue::Class(self.class)),
            AttributeType::Token => Some(AttributeValue::Bool(self.is_token())),
            AttributeType::Value => match &self.hybrid_key {
                Some(HybridKey::Public(key)) => key.to_der().ok().map(AttributeValue::Bytes),
                Some(HybridKey::Private(_)) => None,
                None => self.attributes.get(&attribute_type).cloned(),
            },
            _ => self.attributes.get(&attribute_type).cloned(),
        }
    }

    pub(crate) fn set_attributes(
        &mut self,
        attributes: HashMap<AttributeType, AttributeValue>,
    ) -> Result<(), ObjectError> {
        for (attribute_type, value) in &attributes {
            self.validate_attribute_change(*attribute_type, value)?;
        }

        self.attributes.extend(attributes);

        Ok(())
    }

    fn matches(&self, template: &HashMap<AttributeType, AttributeValue>) -> bool {
        template.iter().all(|(attribute_type, value)| {
            Some(value) == self.get_attribute(*attribute_type).as_ref()
        })
    }

    fn validate_template(
        class: ObjectClass,
        attributes: &HashMap<AttributeType, AttributeValue>,
    ) -> Result<(), ObjectError> {
        for (attribute_type, value) in attributes {
            attribute_type.validate_value(value)?;
            attribute_type.validate_class(class)?;
        }

        if attributes.contains_key(&AttributeType::Class)
            || attributes.contains_key(&AttributeType::Token)
        {
            return Err(ObjectError::TemplateInconsistent);
        }

        Ok(())
    }

    fn validate_attribute_change(
        &self,
        attribute_type: AttributeType,
        value: &AttributeValue,
    ) -> Result<(), ObjectError> {
        if attribute_type == AttributeType::Value && self.hybrid_key.is_some() {
            return Err(ObjectError::AttributeReadOnly);
        }

        if matches!(self.hybrid_key, Some(HybridKey::Private(_)))
            && attribute_type == AttributeType::Private
        {
            return Err(ObjectError::AttributeReadOnly);
        }

        if self.get_attribute(AttributeType::Modifiable) != Some(AttributeValue::Bool(true)) {
            return Err(ObjectError::AttributeReadOnly);
        }

        attribute_type.validate_class(self.class)?;
        attribute_type.validate_value(value)?;

        let old_value = self
            .get_attribute(attribute_type)
            .ok_or(ObjectError::AttributeTypeInvalid)?;
        attribute_type.validate_modification(&old_value, value)
    }

    fn apply_defaults(attributes: &mut HashMap<AttributeType, AttributeValue>) {
        let defaults = [
            (AttributeType::Private, AttributeValue::Bool(false)),
            (AttributeType::Label, AttributeValue::String(String::new())),
            (AttributeType::Modifiable, AttributeValue::Bool(true)),
            (AttributeType::Copyable, AttributeValue::Bool(true)),
            (AttributeType::Destroyable, AttributeValue::Bool(true)),
        ];

        for (kind, value) in defaults {
            attributes.entry(kind).or_insert(value);
        }
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq, Deserialize, Serialize)]
pub(crate) enum ObjectClass {
    Data,
    Certificate,
    PublicKey,
    PrivateKey,
    SecretKey,
    DomainParameters,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum ObjectStorage {
    Token,
    Session { owner_handle: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ObjectError {
    InvalidHandle,
    HandleExhausted,

    AttributeTypeInvalid,
    AttributeValueInvalid,
    AttributeReadOnly,

    TemplateInconsistent,
}
