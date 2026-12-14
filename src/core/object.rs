use crate::core::attribute::{AttributeType, AttributeValue};
use std::collections::HashMap;

pub(crate) struct ObjectManager {
    objects: HashMap<u64, Object>,
    next_handle: u64,
}

impl ObjectManager {
    pub(crate) fn new() -> Self {
        Self {
            objects: HashMap::new(),
            next_handle: 1,
        }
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
        template: &HashMap<AttributeType, AttributeValue>,
    ) -> Vec<u64> {
        self.objects
            .iter()
            .filter(|(_, object)| slot_id == object.slot_id)
            .filter(|(_, object)| !object.is_private())
            .filter(|(_, object)| object.matches(template))
            .map(|(handle, _)| *handle)
            .collect()
    }

    pub(crate) fn destroy_session_object(&mut self, handle: u64) {
        self.objects
            .retain(|_, object| object.owner_handle() != Some(handle));
    }

    pub(crate) fn destroy_all_session_object(&mut self, slot_id: u64) {
        self.objects
            .retain(|_, object| object.slot_id != slot_id || object.is_token())
    }

    pub(crate) fn count(&self, slot_id: u64) -> usize {
        self.objects
            .values()
            .filter(|object| object.slot_id == slot_id)
            .count()
    }
}

pub(crate) struct Object {
    slot_id: u64,
    class: ObjectClass,
    storage: ObjectStorage,
    attributes: HashMap<AttributeType, AttributeValue>,
}

impl Object {
    pub(crate) fn new(
        slot_id: u64,
        class: ObjectClass,
        storage: ObjectStorage,
        mut attributes: HashMap<AttributeType, AttributeValue>,
    ) -> Result<Self, ObjectError> {
        if class == ObjectClass::Data {
            Self::apply_defaults(&mut attributes);
        }

        Self::validate_template(class, storage, &attributes)?;

        Ok(Self {
            slot_id,
            class,
            storage,
            attributes,
        })
    }

    pub(crate) fn slot_id(&self) -> u64 {
        self.slot_id
    }

    pub(crate) fn class(&self) -> ObjectClass {
        self.class
    }

    pub(crate) fn storage(&self) -> ObjectStorage {
        self.storage
    }

    pub(crate) fn is_token(&self) -> bool {
        matches!(self.storage, ObjectStorage::Token)
    }

    pub(crate) fn is_private(&self) -> bool {
        matches!(
            self.attributes.get(&AttributeType::Private),
            Some(AttributeValue::Bool(true))
        )
    }

    pub(crate) fn owner_handle(&self) -> Option<u64> {
        match self.storage {
            ObjectStorage::Session { owner_handle } => Some(owner_handle),
            ObjectStorage::Token => None,
        }
    }

    pub(crate) fn has_attribute(&self, attribute_type: AttributeType) -> bool {
        match attribute_type {
            AttributeType::Class | AttributeType::Token => true,
            _ => self.attributes.contains_key(&attribute_type),
        }
    }

    pub(crate) fn get_attribute(&self, attribute_type: AttributeType) -> Option<AttributeValue> {
        match attribute_type {
            AttributeType::Class => Some(AttributeValue::Class(self.class)),
            AttributeType::Token => Some(AttributeValue::Bool(self.is_token())),
            _ => self.attributes.get(&attribute_type).cloned(),
        }
    }

    pub(crate) fn set_attribute(
        &mut self,
        attribute_type: AttributeType,
        value: AttributeValue,
    ) -> Result<(), ObjectError> {
        self.validate_attribute_change(attribute_type, &value)?;

        self.attributes.insert(attribute_type, value);

        Ok(())
    }

    pub(crate) fn set_attributes(
        &mut self,
        attributes: HashMap<AttributeType, AttributeValue>,
    ) -> Result<(), ObjectError> {
        for (attribute_type, value) in &attributes {
            self.validate_attribute_change(
                *attribute_type,
                value,
            )?;
        }

        self.attributes.extend(attributes);

        Ok(())
    }

    pub(crate) fn matches(&self, template: &HashMap<AttributeType, AttributeValue>) -> bool {
        template.iter().all(|(attribute_type, value)| {
            Some(value) == self.get_attribute(*attribute_type).as_ref()
        })
    }

    fn validate_template(
        class: ObjectClass,
        _storage: ObjectStorage,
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
        if !matches!(
        self.get_attribute(AttributeType::Modifiable),
        Some(AttributeValue::Bool(true))
    ) {
            return Err(ObjectError::AttributeReadOnly);
        }

        attribute_type.validate_class(self.class)?;
        attribute_type.validate_value(value)?;

        let old_value = self
            .get_attribute(attribute_type)
            .ok_or(ObjectError::AttributeTypeInvalid)?;

        attribute_type.validate_modification(
            &old_value,
            value,
        )?;

        Ok(())
    }

    fn apply_defaults(attributes: &mut HashMap<AttributeType, AttributeValue>) {
        attributes
            .entry(AttributeType::Private)
            .or_insert(AttributeValue::Bool(false));

        attributes
            .entry(AttributeType::Label)
            .or_insert(AttributeValue::String(String::new()));

        attributes
            .entry(AttributeType::Modifiable)
            .or_insert(AttributeValue::Bool(true));

        attributes
            .entry(AttributeType::Copyable)
            .or_insert(AttributeValue::Bool(true));

        attributes
            .entry(AttributeType::Destroyable)
            .or_insert(AttributeValue::Bool(true));
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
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
    AttributeSensitive,

    TemplateIncomplete,
    TemplateInconsistent,

    ActionProhibited,
}
