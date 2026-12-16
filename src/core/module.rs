use crate::core::auth::{AuthError, UserRole};
use crate::core::object::{ObjectManager, SessionObjects, TokenObjects};
use crate::core::session::{Session, SessionError, SessionManager, SessionMode};
use crate::core::slot::Slots;
use crate::storage::file_storage::FileStorage;
use crate::storage::repository::{StorageError, StoredToken, TokenRepository, TokenSnapshot};
use std::sync::Mutex;

pub(crate) static MODULE: Mutex<Option<Module>> = Mutex::new(None);

pub(crate) struct Module {
    state: ModuleState,
    repository: FileStorage,
    storage_failed: bool,
}

impl Module {
    pub(crate) fn open() -> Result<Self, StorageError> {
        let repository = FileStorage::from_environment()?;
        let mut state = ModuleState::new();

        match repository.load()? {
            Some(snapshot) => state.restore(snapshot)?,
            None => repository.save(&state.snapshot())?,
        }

        Ok(Self {
            state,
            repository,
            storage_failed: false,
        })
    }

    pub(crate) fn state(&self) -> Option<&ModuleState> {
        (!self.storage_failed).then_some(&self.state)
    }

    pub(crate) fn state_mut(&mut self) -> Option<&mut ModuleState> {
        (!self.storage_failed).then_some(&mut self.state)
    }

    pub(crate) fn update<R>(
        &mut self,
        update: impl FnOnce(&mut ModuleState) -> R,
    ) -> Result<R, StorageError> {
        let state = self.state_mut().ok_or(StorageError::Io)?;
        let result = update(state);

        if let Err(error) = self.repository.save(&self.state.snapshot()) {
            self.storage_failed = true;
            return Err(error);
        }

        Ok(result)
    }
}

pub(crate) struct ModuleState {
    pub(crate) slots: Slots,
    pub(crate) sessions: SessionManager,
    pub(crate) objects: ObjectManager,
}

impl ModuleState {
    fn new() -> Self {
        Self {
            slots: Slots::default(),
            sessions: SessionManager::default(),
            objects: ObjectManager::default(),
        }
    }

    fn snapshot(&self) -> TokenSnapshot {
        self.slots
            .iter()
            .filter_map(|slot| {
                let token = slot.token.as_ref()?;

                Some((
                    slot.id,
                    StoredToken {
                        label: token.label.clone(),
                        pins: token.auth.as_ref().clone(),
                        objects: TokenObjects::snapshot(&self.objects, slot.id),
                    },
                ))
            })
            .collect()
    }

    fn restore(&mut self, snapshot: TokenSnapshot) -> Result<(), StorageError> {
        let token_count = self
            .slots
            .iter()
            .filter(|slot| slot.token.is_some())
            .count();
        if snapshot.len() != token_count {
            return Err(StorageError::InvalidSnapshot);
        }

        for (slot_id, data) in snapshot {
            let token = self
                .slots
                .token_mut(slot_id)
                .map_err(|_| StorageError::InvalidSnapshot)?;

            for object in token.restore(data)? {
                TokenObjects::restore(&mut self.objects, slot_id, object)
                    .map_err(|_| StorageError::InvalidSnapshot)?;
            }
        }

        Ok(())
    }

    pub(crate) fn session_lifecycle(&mut self) -> SessionLifecycle<'_> {
        SessionLifecycle(self)
    }

    pub(crate) fn authentication(&mut self) -> Authentication<'_> {
        Authentication(self)
    }

    pub(crate) fn operation_context(
        &mut self,
        handle: u64,
    ) -> Result<(&mut Session, &ObjectManager, bool), SessionError> {
        let can_access_private = self.can_access_private(self.sessions.get(handle)?.slot_id());
        Ok((
            self.sessions.get_mut(handle)?,
            &self.objects,
            can_access_private,
        ))
    }

    pub(crate) fn role(&self, slot_id: u64) -> Option<UserRole> {
        self.slots
            .token(slot_id)
            .ok()
            .and_then(|token| token.auth.role())
    }

    pub(crate) fn can_access_private(&self, slot_id: u64) -> bool {
        self.role(slot_id) == Some(UserRole::User)
    }

    fn logout_slot(&mut self, slot_id: u64) -> Result<(), AuthError> {
        self.slots.token_mut(slot_id)?.auth.logout()?;
        SessionObjects::logout(&mut self.objects, slot_id);
        self.sessions
            .clear_private_operations(slot_id, &self.objects);

        Ok(())
    }
}

pub(crate) struct SessionLifecycle<'a>(&'a mut ModuleState);

impl SessionLifecycle<'_> {
    pub(crate) fn open(&mut self, slot_id: u64, mode: SessionMode) -> Result<u64, AuthError> {
        let token = self.0.slots.token(slot_id)?;

        if mode == SessionMode::ReadOnly && token.auth.role() == Some(UserRole::SecurityOfficer) {
            return Err(AuthError::ReadWriteSoSessionExists);
        }

        Ok(self.0.sessions.open(slot_id, mode)?)
    }

    pub(crate) fn close(&mut self, handle: u64) -> Result<(), SessionError> {
        let slot_id = self.0.sessions.get(handle)?.slot_id();
        self.0.sessions.close(handle)?;

        SessionObjects::close(&mut self.0.objects, handle);

        if self.0.sessions.counts(slot_id).total == 0 {
            let _ = self.0.logout_slot(slot_id);
        }

        Ok(())
    }

    pub(crate) fn close_all(&mut self, slot_id: u64) {
        self.0.sessions.close_all(slot_id);

        SessionObjects::close_all(&mut self.0.objects, slot_id);
        let _ = self.0.logout_slot(slot_id);
    }
}

pub(crate) struct Authentication<'a>(&'a mut ModuleState);

impl Authentication<'_> {
    pub(crate) fn initialize_token(
        &mut self,
        slot_id: u64,
        label: &str,
        pin: &[u8],
    ) -> Result<(), AuthError> {
        if self.0.sessions.counts(slot_id).total != 0 {
            return Err(AuthError::SessionExists);
        }

        self.0.slots.token_mut(slot_id)?.initialize(label, pin)?;
        TokenObjects::clear(&mut self.0.objects, slot_id);

        Ok(())
    }

    pub(crate) fn login(
        &mut self,
        handle: u64,
        role: UserRole,
        pin: &[u8],
    ) -> Result<(), AuthError> {
        let slot_id = self.0.sessions.get(handle)?.slot_id();
        let counts = self.0.sessions.counts(slot_id);
        let has_read_only_sessions = counts.total != counts.read_write;

        self.0
            .slots
            .token_mut(slot_id)?
            .auth
            .login(role, pin, has_read_only_sessions)?;

        if role == UserRole::User
            && TokenObjects::renew_private(&mut self.0.objects, slot_id).is_err()
        {
            self.0.logout_slot(slot_id)?;

            return Err(AuthError::HandleExhausted);
        }

        Ok(())
    }

    pub(crate) fn logout(&mut self, handle: u64) -> Result<(), AuthError> {
        let slot_id = self.0.sessions.get(handle)?.slot_id();

        self.0.logout_slot(slot_id)
    }

    pub(crate) fn init_user_pin(&mut self, handle: u64, pin: &[u8]) -> Result<(), AuthError> {
        let slot_id = self.0.sessions.get(handle)?.slot_id();

        self.0.slots.token_mut(slot_id)?.auth.init_user_pin(pin)
    }

    pub(crate) fn change_pin(
        &mut self,
        handle: u64,
        old_pin: &[u8],
        new_pin: &[u8],
    ) -> Result<(), AuthError> {
        let session = self.0.sessions.get(handle)?;

        if !session.is_read_write() {
            return Err(AuthError::ReadOnlySession);
        }

        self.0
            .slots
            .token_mut(session.slot_id())?
            .auth
            .change_pin(old_pin, new_pin)
    }
}
