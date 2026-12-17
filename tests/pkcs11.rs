use std::env;
use std::ffi::c_void;
use std::fs;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::null_mut;

use cryptoki_sys::*;
use libloading::Library;

const GENERATE: CK_MECHANISM_TYPE = CKM_VENDOR_DEFINED + 1;
const ENCRYPTION: CK_MECHANISM_TYPE = CKM_VENDOR_DEFINED + 2;
const KEY_TYPE: CK_KEY_TYPE = CKK_VENDOR_DEFINED + 1;
const PLAINTEXT: &[u8] = b"PKCS#11 round trip through two tokens\0\xff";
const USER_PIN: &[u8] = b"user-test-pin";

macro_rules! pkcs {
    ($table:expr, $name:ident($($arg:expr),* $(,)?)) => {{
        let function = $table.$name.expect(stringify!($name));
        unsafe { function($($arg),*) }
    }};
}

struct Module {
    table: CK_FUNCTION_LIST,
    _library: Library,
}

impl Module {
    fn open() -> Self {
        let name = format!(
            "{}hybrid_pkcs11{}",
            env::consts::DLL_PREFIX,
            env::consts::DLL_SUFFIX
        );
        let path = env::current_exe().unwrap().with_file_name(name);
        let library = unsafe { Library::new(&path) }.expect("load Cargo's PKCS#11 cdylib");
        let get_list = unsafe { library.get::<CK_C_GetFunctionList>(b"C_GetFunctionList") }
            .expect("load C_GetFunctionList");
        let mut table = null_mut();
        assert_eq!(unsafe { get_list.unwrap()(&mut table) }, CKR_OK);
        assert!(!table.is_null());
        let table = unsafe { table.read() };
        assert_eq!(pkcs!(table, C_Initialize(null_mut())), CKR_OK);
        Self {
            table,
            _library: library,
        }
    }

    fn session(&self, flags: CK_FLAGS) -> CK_SESSION_HANDLE {
        let mut session = 0;
        assert_eq!(
            pkcs!(
                self.table,
                C_OpenSession(
                    0,
                    CKF_SERIAL_SESSION | flags,
                    null_mut(),
                    None,
                    &mut session
                )
            ),
            CKR_OK,
        );
        session
    }

    fn provision(&self) -> CK_SESSION_HANDLE {
        let mut officer_pin = *b"officer-test-pin";
        let mut label = [b' '; 32];
        assert_eq!(
            pkcs!(
                self.table,
                C_InitToken(
                    0,
                    officer_pin.as_mut_ptr(),
                    officer_pin.len() as CK_ULONG,
                    label.as_mut_ptr()
                )
            ),
            CKR_OK,
        );
        let session = self.session(CKF_RW_SESSION);
        self.login(session, CKU_SO, &officer_pin);
        let mut pin = USER_PIN.to_vec();
        assert_eq!(
            pkcs!(
                self.table,
                C_InitPIN(session, pin.as_mut_ptr(), pin.len() as CK_ULONG)
            ),
            CKR_OK,
        );
        assert_eq!(pkcs!(self.table, C_Logout(session)), CKR_OK);
        self.login(session, CKU_USER, USER_PIN);
        session
    }

    fn login(&self, session: CK_SESSION_HANDLE, role: CK_USER_TYPE, pin: &[u8]) {
        let mut pin = pin.to_vec();
        assert_eq!(
            pkcs!(
                self.table,
                C_Login(session, role, pin.as_mut_ptr(), pin.len() as CK_ULONG)
            ),
            CKR_OK,
        );
    }

    fn generate(
        &self,
        session: CK_SESSION_HANDLE,
        persistent: bool,
    ) -> (CK_OBJECT_HANDLE, CK_OBJECT_HANDLE) {
        let mut token: CK_BBOOL = u8::from(persistent);
        let mut public = 0;
        let mut private = 0;
        let mut public_template = attribute(CKA_TOKEN, &mut token);
        let mut private_template = attribute(CKA_TOKEN, &mut token);
        assert_eq!(
            pkcs!(
                self.table,
                C_GenerateKeyPair(
                    session,
                    &mut mechanism(GENERATE),
                    &mut public_template,
                    1,
                    &mut private_template,
                    1,
                    &mut public,
                    &mut private,
                )
            ),
            CKR_OK,
        );
        (public, private)
    }

    fn public_der(&self, session: CK_SESSION_HANDLE, handle: CK_OBJECT_HANDLE) -> Vec<u8> {
        let mut value = CK_ATTRIBUTE {
            type_: CKA_VALUE,
            pValue: null_mut(),
            ulValueLen: 0,
        };
        assert_eq!(
            pkcs!(
                self.table,
                C_GetAttributeValue(session, handle, &mut value, 1)
            ),
            CKR_OK
        );
        let mut bytes = vec![0u8; value.ulValueLen as usize];
        value.pValue = bytes.as_mut_ptr().cast();
        assert_eq!(
            pkcs!(
                self.table,
                C_GetAttributeValue(session, handle, &mut value, 1)
            ),
            CKR_OK
        );
        bytes
    }

    fn import(&self, session: CK_SESSION_HANDLE, value: &mut [u8]) -> (CK_RV, CK_OBJECT_HANDLE) {
        let mut class = CKO_PUBLIC_KEY;
        let mut key_type = KEY_TYPE;
        let mut attributes = [
            attribute(CKA_CLASS, &mut class),
            attribute(CKA_KEY_TYPE, &mut key_type),
            CK_ATTRIBUTE {
                type_: CKA_VALUE,
                pValue: value.as_mut_ptr().cast(),
                ulValueLen: value.len() as CK_ULONG,
            },
        ];
        let mut key = 0;
        let result = pkcs!(
            self.table,
            C_CreateObject(
                session,
                attributes.as_mut_ptr(),
                attributes.len() as CK_ULONG,
                &mut key
            )
        );
        (result, key)
    }

    fn find_private(&self, session: CK_SESSION_HANDLE) -> CK_OBJECT_HANDLE {
        let mut class = CKO_PRIVATE_KEY;
        assert_eq!(
            pkcs!(
                self.table,
                C_FindObjectsInit(session, &mut attribute(CKA_CLASS, &mut class), 1)
            ),
            CKR_OK
        );
        let mut handles = [0; 2];
        let mut count = 0;
        assert_eq!(
            pkcs!(
                self.table,
                C_FindObjects(
                    session,
                    handles.as_mut_ptr(),
                    handles.len() as CK_ULONG,
                    &mut count
                )
            ),
            CKR_OK,
        );
        assert_eq!(pkcs!(self.table, C_FindObjectsFinal(session)), CKR_OK);
        assert_eq!(count, 1);
        handles[0]
    }

    fn encrypt(&self, session: CK_SESSION_HANDLE, public: CK_OBJECT_HANDLE) -> Vec<u8> {
        let mut data = PLAINTEXT.to_vec();
        let size = data.len() as CK_ULONG;
        let mut length = 0;
        assert_eq!(
            pkcs!(
                self.table,
                C_EncryptInit(session, &mut mechanism(ENCRYPTION), public)
            ),
            CKR_OK
        );
        assert_eq!(
            pkcs!(
                self.table,
                C_Encrypt(session, data.as_mut_ptr(), size, null_mut(), &mut length)
            ),
            CKR_OK
        );
        let mut ciphertext = vec![0; length as usize];
        let mut too_small = length - 1;
        let status = pkcs!(
            self.table,
            C_Encrypt(
                session,
                data.as_mut_ptr(),
                size,
                ciphertext.as_mut_ptr(),
                &mut too_small
            )
        );
        assert_eq!((status, too_small), (CKR_BUFFER_TOO_SMALL, length));
        assert_eq!(
            pkcs!(
                self.table,
                C_Encrypt(
                    session,
                    data.as_mut_ptr(),
                    size,
                    ciphertext.as_mut_ptr(),
                    &mut length
                )
            ),
            CKR_OK,
        );
        ciphertext.truncate(length as usize);
        ciphertext
    }

    fn decrypt(
        &self,
        session: CK_SESSION_HANDLE,
        private: CK_OBJECT_HANDLE,
        ciphertext: &mut [u8],
    ) -> (CK_RV, Vec<u8>) {
        assert_eq!(
            pkcs!(
                self.table,
                C_DecryptInit(session, &mut mechanism(ENCRYPTION), private)
            ),
            CKR_OK
        );
        let mut output = vec![0xa5; PLAINTEXT.len()];
        let mut length = output.len() as CK_ULONG;
        let status = pkcs!(
            self.table,
            C_Decrypt(
                session,
                ciphertext.as_mut_ptr(),
                ciphertext.len() as CK_ULONG,
                output.as_mut_ptr(),
                &mut length,
            )
        );
        (status, output)
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        let status = pkcs!(self.table, C_Finalize(null_mut()));
        if !std::thread::panicking() {
            assert_eq!(status, CKR_OK);
        }
    }
}

fn mechanism(mechanism: CK_MECHANISM_TYPE) -> CK_MECHANISM {
    CK_MECHANISM {
        mechanism,
        pParameter: null_mut(),
        ulParameterLen: 0,
    }
}

fn attribute<T>(kind: CK_ATTRIBUTE_TYPE, value: &mut T) -> CK_ATTRIBUTE {
    CK_ATTRIBUTE {
        type_: kind,
        pValue: (value as *mut T).cast::<c_void>(),
        ulValueLen: size_of::<T>() as CK_ULONG,
    }
}

struct Workspace {
    directory: tempfile::TempDir,
}

impl Workspace {
    fn new() -> Self {
        Self {
            directory: tempfile::Builder::new()
                .permissions(fs::Permissions::from_mode(0o700))
                .tempdir()
                .unwrap(),
        }
    }

    fn run(&self, test: &str, stage: &str, token: &str) {
        let root = self.directory.path();
        let key = root.join(format!("{token}.key"));
        if !key.exists() {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key)
                .unwrap();
            let mut secret = [0; 32];
            openssl::rand::rand_bytes(&mut secret).unwrap();
            std::io::Write::write_all(&mut file, &secret).unwrap();
        }

        let output = Command::new(env::current_exe().unwrap())
            .args(["--exact", test, "--nocapture"])
            .env("HYBRID_TEST_STAGE", stage)
            .env("HYBRID_TEST_ROOT", root)
            .env(
                "HYBRID_PKCS11_STORAGE_PATH",
                root.join(format!("{token}.db")),
            )
            .env("HYBRID_PKCS11_STORAGE_KEY_FILE", key)
            .output()
            .unwrap();

        assert!(
            output.status.success(),
            "{stage}: {}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

#[test]
fn separate_tokens_exchange_an_encrypted_message() {
    match env::var("HYBRID_TEST_STAGE").as_deref() {
        Ok("export") => export_public_key(&test_root()),
        Ok("encrypt") => encrypt_with_imported_key(&test_root()),
        Ok("decrypt") => decrypt_with_persistent_key(&test_root()),
        _ => {
            let workspace = Workspace::new();
            let test = "separate_tokens_exchange_an_encrypted_message";

            workspace.run(test, "export", "recipient");
            workspace.run(test, "encrypt", "sender");
            workspace.run(test, "decrypt", "recipient");

            assert!(workspace.directory.path().join("sender.db").exists());
            assert!(workspace.directory.path().join("recipient.db").exists());
        }
    }
}

fn test_root() -> PathBuf {
    env::var_os("HYBRID_TEST_ROOT").unwrap().into()
}

fn export_public_key(root: &Path) {
    let module = Module::open();
    let session = module.provision();
    let (public, private) = module.generate(session, true);

    let exported = module.public_der(session, public);
    let mut value = CK_ATTRIBUTE {
        type_: CKA_VALUE,
        pValue: null_mut(),
        ulValueLen: 0,
    };
    let private_status = pkcs!(
        module.table,
        C_GetAttributeValue(session, private, &mut value, 1)
    );

    assert!(!exported.is_empty());
    assert_eq!(private_status, CKR_ATTRIBUTE_SENSITIVE);
    fs::write(root.join("recipient.der"), exported).unwrap();
}

fn encrypt_with_imported_key(root: &Path) {
    let module = Module::open();
    let session = module.session(0);
    let mut exported = fs::read(root.join("recipient.der")).unwrap();
    let mut malformed = exported.clone();
    malformed.push(0);

    let rejected = module.import(session, &mut malformed);
    let (status, public) = module.import(session, &mut exported);

    assert_eq!(rejected, (CKR_ATTRIBUTE_VALUE_INVALID, 0));
    assert_eq!(status, CKR_OK);
    assert_eq!(module.public_der(session, public), exported);

    let ciphertext = module.encrypt(session, public);
    fs::write(root.join("ciphertext.der"), ciphertext).unwrap();
}

fn decrypt_with_persistent_key(root: &Path) {
    let module = Module::open();
    let session = module.session(0);
    module.login(session, CKU_USER, USER_PIN);
    let private = module.find_private(session);
    let mut ciphertext = fs::read(root.join("ciphertext.der")).unwrap();
    let mut modified = ciphertext.clone();
    *modified.last_mut().unwrap() ^= 1;

    let intact = module.decrypt(session, private, &mut ciphertext);
    let tampered = module.decrypt(session, private, &mut modified);
    let mut length = 0;
    let retry = pkcs!(
        module.table,
        C_Decrypt(session, null_mut(), 0, null_mut(), &mut length)
    );

    assert_eq!(intact, (CKR_OK, PLAINTEXT.to_vec()));
    assert_eq!(
        tampered,
        (CKR_ENCRYPTED_DATA_INVALID, vec![0xa5; PLAINTEXT.len()])
    );
    assert_eq!(retry, CKR_OPERATION_NOT_INITIALIZED);
}

#[test]
fn invalid_keys_permissions_and_destroyed_handles_are_rejected() {
    if env::var("HYBRID_TEST_STAGE").as_deref() != Ok("key_errors") {
        Workspace::new().run(
            "invalid_keys_permissions_and_destroyed_handles_are_rejected",
            "key_errors",
            "token",
        );
        return;
    }
    let module = Module::open();
    let session = module.provision();
    let (public, private) = module.generate(session, false);

    let wrong_key = pkcs!(
        module.table,
        C_EncryptInit(session, &mut mechanism(ENCRYPTION), private)
    );
    assert_eq!(
        pkcs!(
            module.table,
            C_DecryptInit(session, &mut mechanism(ENCRYPTION), private)
        ),
        CKR_OK
    );
    let mut disabled = CK_FALSE;
    assert_eq!(
        pkcs!(
            module.table,
            C_SetAttributeValue(
                session,
                private,
                &mut attribute(CKA_DECRYPT, &mut disabled),
                1
            )
        ),
        CKR_OK
    );
    let mut length = 0;
    let forbidden = pkcs!(
        module.table,
        C_Decrypt(session, null_mut(), 0, null_mut(), &mut length)
    );
    assert_eq!(
        pkcs!(
            module.table,
            C_EncryptInit(session, &mut mechanism(ENCRYPTION), public)
        ),
        CKR_OK
    );
    assert_eq!(
        pkcs!(module.table, C_DestroyObject(session, public)),
        CKR_OK
    );
    let destroyed = pkcs!(
        module.table,
        C_Encrypt(session, null_mut(), 0, null_mut(), &mut length)
    );
    let retry = pkcs!(
        module.table,
        C_Encrypt(session, null_mut(), 0, null_mut(), &mut length)
    );

    assert_eq!(wrong_key, CKR_KEY_TYPE_INCONSISTENT);
    assert_eq!(forbidden, CKR_KEY_FUNCTION_NOT_PERMITTED);
    assert_eq!(destroyed, CKR_KEY_HANDLE_INVALID);
    assert_eq!(retry, CKR_OPERATION_NOT_INITIALIZED);
}

#[test]
fn generates_random_bytes_in_a_public_session() {
    if env::var("HYBRID_TEST_STAGE").as_deref() != Ok("generate_random") {
        Workspace::new().run(
            "generates_random_bytes_in_a_public_session",
            "generate_random",
            "token",
        );
        return;
    }
    let module = Module::open();
    let session = module.session(0);
    let mut info = CK_TOKEN_INFO::default();
    let mut guarded = [0xa5; 34];
    let mut uninitialized = std::mem::MaybeUninit::<[CK_BYTE; 32]>::uninit();

    let token_status = pkcs!(module.table, C_GetTokenInfo(0, &mut info));
    let first = pkcs!(
        module.table,
        C_GenerateRandom(session, guarded[1..33].as_mut_ptr(), 32)
    );
    let second = pkcs!(
        module.table,
        C_GenerateRandom(session, uninitialized.as_mut_ptr().cast(), 32)
    );

    assert_eq!(token_status, CKR_OK);
    assert_ne!(info.flags & CKF_RNG, 0);
    assert_eq!((first, second), (CKR_OK, CKR_OK));
    assert_eq!((guarded[0], guarded[33]), (0xa5, 0xa5));
    assert_ne!(&guarded[1..33], &[0xa5; 32]);
    assert_ne!(&guarded[1..33], &unsafe { uninitialized.assume_init() });

    let empty = pkcs!(module.table, C_GenerateRandom(session, null_mut(), 0));
    let missing_buffer = pkcs!(module.table, C_GenerateRandom(session, null_mut(), 1));
    let too_large = pkcs!(
        module.table,
        C_GenerateRandom(session, guarded.as_mut_ptr(), CK_ULONG::MAX)
    );
    let closed = pkcs!(module.table, C_CloseSession(session));
    let invalid_session = pkcs!(
        module.table,
        C_GenerateRandom(session, guarded.as_mut_ptr(), 1)
    );

    assert_eq!((empty, closed), (CKR_OK, CKR_OK));
    assert_eq!(
        (missing_buffer, too_large),
        (CKR_ARGUMENTS_BAD, CKR_ARGUMENTS_BAD)
    );
    assert_eq!(invalid_session, CKR_SESSION_HANDLE_INVALID);
}
