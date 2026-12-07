use crate::core::mechanism::Mechanism;

pub(crate) struct Token {
    pub label: &'static str,
    pub manufacturer: &'static str,
    pub model: &'static str,
    pub serial_number: &'static str,

    pub mechanisms: &'static [Mechanism],
}
