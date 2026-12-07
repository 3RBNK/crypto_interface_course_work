use crate::core::mechanism::Mechanism;
use crate::core::slot::Slot;
use crate::core::token::Token;
use std::sync::atomic::AtomicBool;

pub(crate) static INITIALIZED: AtomicBool = AtomicBool::new(false);
pub(crate) static MECHANISM: [Mechanism; 0] = [];

pub(crate) static SLOTS: [Slot; 1] = [Slot {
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
}];


