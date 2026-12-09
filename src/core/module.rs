use crate::core::mechanism::Mechanism;
use crate::core::slot::Slot;
use crate::core::token::Token;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use crate::core::session::SessionManager;

pub(crate) struct ModuleState {
    pub slots: Vec<Slot>,
    sessions: SessionManager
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
}

pub(crate) static MECHANISM: [Mechanism; 0] = [];




