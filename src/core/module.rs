use std::sync::atomic::AtomicBool;
use crate::core::slot::Slot;
use crate::core::token::Token;

pub(crate) static INITIALIZED: AtomicBool = AtomicBool::new(false);

pub(crate) static Slots: [Slot; 1] = [
    Slot {
        id: 0,
        description: "Hybrid cryptography slot",
        manufacturer: "Kirill Davydenko",

        token: Some(Token {
            label: "Hybrid GOST-PQC",
            manufacturer: "Kirill Davydenko",
            model: "Hybrid software",
            serial_number: "0000000000000001",
        })
    }
];