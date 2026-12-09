use crate::core::mechanism::Mechanism;
use crate::core::slot::Slot;
use crate::core::token::Token;
use std::sync::atomic::AtomicBool;
use std::sync::Mutex;
use cryptoki_sys::CK_SLOT_ID;

pub(crate) struct ModuleState {
    pub slots: Vec<Slot>,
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
        }
    }

    pub(crate) fn find_slot(&self, id: u64) -> Option<&Slot> {
        self.slots.iter().find(|slot| slot.id == id)
    }
}

pub(crate) static MECHANISM: [Mechanism; 0] = [];




