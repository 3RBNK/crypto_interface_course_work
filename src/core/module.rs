use crate::core::mechanism::Mechanism;
use crate::core::slot::Slot;
use crate::core::token::Token;
use std::sync::Mutex;
use crate::core::session::{Session, SessionError, SessionManager};
use crate::core::object::ObjectManager;

pub(crate) struct ModuleState {
    pub slots: Vec<Slot>,
    sessions: SessionManager,
    objects: ObjectManager,
}

pub(crate) static MODULE: Mutex<Option<ModuleState>> = Mutex::new(None);

impl ModuleState {
    pub(crate) fn new() -> Self {
        ModuleState {
            slots: vec![
                Slot {
                    id: 0,
                    description: "Hybrid cryptography slot",
                    manufacturer: "Kirill Davydenko",

                    token: Some(Token {
                        label: "Hybrid GOST-PQC",
                        manufacturer: "Kirill Davydenko",
                        model: "Hybrid software",
                        serial_number: "0000000000000001",

                        mechanisms: &MECHANISM
                    }),
                },
            ],
            sessions: SessionManager::new(),
            objects: ObjectManager::new(),
        }
    }

    pub(crate) fn find_slot(&self, id: u64) -> Option<&Slot> {
        self.slots.iter().find(|slot| slot.id == id)
    }

    pub(crate) fn sessions(&self) -> &SessionManager {
        &self.sessions
    }

    pub(crate) fn sessions_mut(&mut self) -> &mut SessionManager {
        &mut self.sessions
    }

    pub(crate) fn objects(&self) -> &ObjectManager {
        &self.objects
    }

    pub(crate) fn objects_mut(&mut self) -> &mut ObjectManager {
        &mut self.objects
    }

    pub(crate) fn session_and_objects(
        &mut self,
        handle: u64,
    ) -> Result<(&mut Session, &ObjectManager), SessionError> {
        Ok((self.sessions.get_mut(handle)?, &self.objects))
    }

    pub(crate) fn close_session(&mut self, handle: u64) -> Result<(), SessionError> {
        self.sessions.close(handle)?;

        self.objects.destroy_session_object(handle);

        Ok(())
    }

    pub(crate) fn close_all_sessions(&mut self, slot_id: u64) {
        self.sessions.close_all(slot_id);

        self.objects.destroy_all_session_object(slot_id);
    }
}

pub(crate) static MECHANISM: [Mechanism; 0] = [];




