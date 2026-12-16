use crate::core::object::ObjectManager;
use std::collections::HashMap;

pub(crate) struct SessionManager {
    sessions: HashMap<u64, Session>,
    next_handle: u64,
}

impl SessionManager {
    pub(crate) fn open(&mut self, slot_id: u64, mode: SessionMode) -> Result<u64, SessionError> {
        let handle = self.next_handle;

        self.next_handle = handle.checked_add(1).ok_or(SessionError::HandleExhausted)?;

        let session = Session::new(slot_id, mode);

        self.sessions.insert(handle, session);

        Ok(handle)
    }

    pub(crate) fn close(&mut self, handle: u64) -> Result<(), SessionError> {
        self.sessions
            .remove(&handle)
            .ok_or(SessionError::InvalidHandle)?;

        Ok(())
    }

    pub(crate) fn get(&self, handle: u64) -> Result<&Session, SessionError> {
        self.sessions
            .get(&handle)
            .ok_or(SessionError::InvalidHandle)
    }

    pub(super) fn get_mut(&mut self, handle: u64) -> Result<&mut Session, SessionError> {
        self.sessions
            .get_mut(&handle)
            .ok_or(SessionError::InvalidHandle)
    }

    pub(crate) fn close_all(&mut self, slot_id: u64) {
        self.sessions
            .retain(|_, session| session.slot_id != slot_id);
    }

    pub(super) fn clear_private_operations(&mut self, slot_id: u64, objects: &ObjectManager) {
        for session in self
            .sessions
            .values_mut()
            .filter(|session| session.slot_id == slot_id)
        {
            if session.encryption_key.is_some_and(|handle| {
                !objects
                    .get(handle)
                    .is_ok_and(|object| object.is_visible(slot_id, false))
            }) {
                session.encryption_key = None;
            }
            session.decryption_key = None;
        }
    }

    pub(crate) fn counts(&self, slot_id: u64) -> SessionCounts {
        let mut counts = SessionCounts {
            total: 0,
            read_write: 0,
        };
        for session in self
            .sessions
            .values()
            .filter(|session| session.slot_id == slot_id)
        {
            counts.total += 1;
            counts.read_write += usize::from(session.is_read_write());
        }
        counts
    }
}

impl Default for SessionManager {
    fn default() -> Self {
        Self {
            sessions: HashMap::new(),
            next_handle: 1,
        }
    }
}

pub(crate) struct SessionCounts {
    pub(crate) total: usize,
    pub(crate) read_write: usize,
}

pub(crate) struct Session {
    slot_id: u64,
    mode: SessionMode,
    pub(crate) object_search: Option<std::vec::IntoIter<u64>>,
    pub(crate) encryption_key: Option<u64>,
    pub(crate) decryption_key: Option<u64>,
}

impl Session {
    fn new(slot_id: u64, mode: SessionMode) -> Self {
        Self {
            slot_id,
            mode,
            object_search: None,
            encryption_key: None,
            decryption_key: None,
        }
    }

    pub(crate) fn slot_id(&self) -> u64 {
        self.slot_id
    }

    pub(crate) fn mode(&self) -> SessionMode {
        self.mode
    }

    pub(crate) fn is_read_write(&self) -> bool {
        self.mode == SessionMode::ReadWrite
    }
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum SessionMode {
    ReadOnly,
    ReadWrite,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub(crate) enum SessionError {
    InvalidHandle,
    HandleExhausted,
}
