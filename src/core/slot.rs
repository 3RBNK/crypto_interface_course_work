use super::token::Token;


pub(crate) struct Slot {
    pub id: u64,
    pub description: &'static str,
    pub manufacturer: &'static str,
    pub token: Option<Token>
}

