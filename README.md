# Hybrid PKCS#11

Программный модуль PKCS#11 v2.40 для гибридного шифрования на Rust. Он объединяет ГОСТ VKO и ML-KEM для получения общего
секрета и использует «Кузнечик» в режиме CTR с OMAC для защиты данных. Модуль можно загрузить как динамическую библиотеку
из приложения с поддержкой PKCS#11 или использовать через Rust API.

## Подготовка к сборке

Понадобятся [rustup](https://rustup.rs/), C-компилятор, CMake 3.18+, libclang, OpenSSL 3 с поддержкой ENGINE и Python 3 для
сквозных тестов. Cargo собирает встроенную liboqs 0.13.0 из исходников. Версии Rust-зависимостей зафиксированы в
`Cargo.lock`.

### macOS

Установите инструменты командной строки Xcode, если они ещё не установлены, и зависимости через Homebrew.

```sh
xcode-select --install
brew install cmake openssl@3 pkgconf python
export OPENSSL_DIR="$(brew --prefix openssl@3)"
export LIBCLANG_PATH="$(dirname "$(xcrun --find clang)")/../lib"
```

Для нативной сборки используйте Rust и Homebrew одной архитектуры. На macOS сборка проверена с libclang 17 из Xcode.
Если при сборке `oqs-sys` возникает ошибка `E0080` в `sig_bindings.rs`, укажите каталог libclang 17 в `LIBCLANG_PATH`

### Linux (Debian 12+ и Ubuntu 22.04+)

```sh
sudo apt update
sudo apt install build-essential cmake git libclang-dev libssl-dev openssl pkg-config python3
```

При использовании этих пакетов Cargo и CMake находят системный OpenSSL автоматически.

### Исходники проекта и GOST Engine

```sh
git clone https://github.com/3RBNK/crypto_interface_course_work.git
cd crypto_interface_course_work
rustup toolchain install 1.88.0
```

Соберите GOST Engine v3.0.3 из корня репозитория

```sh
gost_dir="$PWD/target/gost-engine"
git clone --branch v3.0.3 --recurse-submodules https://github.com/gost-engine/engine.git "$gost_dir/src"
export OPENSSL_ENGINES="$gost_dir/build/bin"

cmake -S "$gost_dir/src" -B "$gost_dir/build" \
    -DOPENSSL_ROOT_DIR="${OPENSSL_DIR:-/usr}" \
    -DOPENSSL_ENGINES_DIR="$OPENSSL_ENGINES" \
    -DCMAKE_POLICY_VERSION_MINIMUM=3.5
cmake --build "$gost_dir/build" --target gost_engine --parallel
"${OPENSSL_DIR:-/usr}/bin/openssl" engine -t gost
```

Проверка должна вывести `[ available ]`. Экспортируйте `OPENSSL_ENGINES="$PWD/target/gost-engine/build/bin"` из корня
репозитория в каждом новом сеансе перед запуском тестов и приложений, которые загружают модуль.

## Сборка библиотеки

Из корня репозитория соберите release-версию для текущей платформы.

```sh
cargo +1.88.0 build --release --locked
```

| Платформа | Путь к динамической библиотеке |
|---|---|
| macOS | `target/release/libhybrid_pkcs11.dylib` |
| Linux | `target/release/libhybrid_pkcs11.so` |

Если указываете платформу через `--target`, выполните команду на машине с соответствующей ОС и архитектурой.
Готовая библиотека появится в `target/<target>/release/`.

| Платформа | Команда |
|---|---|
| macOS, Apple Silicon | `cargo +1.88.0 build --release --locked --target aarch64-apple-darwin` |
| macOS, Intel | `cargo +1.88.0 build --release --locked --target x86_64-apple-darwin` |
| Linux, x86-64 с glibc | `cargo +1.88.0 build --release --locked --target x86_64-unknown-linux-gnu` |
| Linux, ARM64 с glibc | `cargo +1.88.0 build --release --locked --target aarch64-unknown-linux-gnu` |

Для отладочной сборки выполните `cargo +1.88.0 build --locked`. Библиотека появится в `target/debug/`.

## Использование

Настройте [хранилище токена](#хранилище-токена), укажите путь к динамической библиотеке в приложении и загрузите таблицу
функций через `C_GetFunctionList`.

Модуль `hybrid_pkcs11::crypto` предоставляет Rust API для генерации гибридной пары ключей, шифрования и расшифрования
контейнера DER. В `HybridParameters` задаются кривая VKO, вариант ML-KEM и вариант HKDF на Стрибоге. Версия 1 контейнера
использует «Кузнечик» в CTR с OMAC.

## Гибридные механизмы PKCS#11

| Значение                                | Назначение                                                    |
|-----------------------------------------|---------------------------------------------------------------|
| `0x80000001` в `CK_MECHANISM.mechanism` | `C_GenerateKeyPair`                                           |
| `0x80000002` в `CK_MECHANISM.mechanism` | `C_EncryptInit` → `C_Encrypt` и `C_DecryptInit` → `C_Decrypt` |
| `0x80000001` в `CKA_KEY_TYPE`           | Гибридный ключ                                                |

Для явного выбора алгоритмов передайте указатель на следующую структуру в `pParameter` и её размер в `ulParameterLen`.

```c
typedef struct {
    CK_ULONG curve;
    CK_ULONG kem;
    CK_ULONG kdf;
} CK_HYBRID_PARAMS;
```

Для `curve` доступны `1` (TC26-256-A) и `2` (TC26-256-B). Поле `kem` принимает `512`, `768` или `1024`. Поле `kdf`
принимает `256` или `512` и задаёт размер хэша Стрибог для HKDF. С `pParameter = NULL` и `ulParameterLen = 0` генерация
использует `{1, 768, 256}`, а операции используют параметры ключа.

Генерация требует входа как `CKU_USER`. Чтобы сохранить ключ между сеансами, задайте `CKA_TOKEN = CK_TRUE` в его шаблоне
и генерируйте пару в сессии на чтение и запись. Закрытый ключ доступен только вошедшему пользователю, а чтение его
`CKA_VALUE` возвращает `CKR_ATTRIBUTE_SENSITIVE`. Для шифрования и расшифрования поддерживаются вызовы с целым
сообщением, запрос длины и повтор после `CKR_BUFFER_TOO_SMALL`.

Все функции из таблицы PKCS#11 v2.40 доступны для вызова. Неподдерживаемые функции, включая обработку сообщения по
частям, возвращают `CKR_FUNCTION_NOT_SUPPORTED`. Устаревшие `C_GetFunctionStatus` и `C_CancelFunction` возвращают
`CKR_FUNCTION_NOT_PARALLEL`.

`C_GenerateRandom` заполняет буфер случайными байтами через OpenSSL `RAND_bytes`. Для вызова достаточно открытой
сессии. Поддержка генерации объявлена флагом `CKF_RNG` в `C_GetTokenInfo`.

### Обмен открытым ключом

У получателя вызовите `C_GetAttributeValue` с атрибутом `CKA_VALUE` открытого ключа. В хранилище отправителя вызовите
`C_CreateObject` с `CKA_CLASS = CKO_PUBLIC_KEY`, `CKA_KEY_TYPE = 0x80000001` и полученными байтами в `CKA_VALUE`. При
импорте модуль проверяет параметры и оба компонента ключа. У импортированного объекта `CKA_LOCAL = CK_FALSE`. Для
шифрования передайте его дескриптор в `C_EncryptInit`.

Открытый ключ кодируется в ASN.1 DER. Поле `vkoKey` содержит DER-кодировку `SubjectPublicKeyInfo` ГОСТ, поле `kemKey`
содержит открытый ключ ML-KEM в байтах.

```asn1
HybridPublicKey ::= SEQUENCE {
    version  INTEGER,
    vkoCurve OBJECT IDENTIFIER,
    kem      OBJECT IDENTIFIER,
    kdfHmac  OBJECT IDENTIFIER,
    cipher   OBJECT IDENTIFIER,
    vkoKey   OCTET STRING,
    kemKey   OCTET STRING
}
```

Для текущего формата `version = 1`. OID в `kdfHmac` задаёт HMAC для HKDF, а OID «Кузнечика» в `cipher` соответствует CTR
с OMAC в версии 1.

## Хранилище токена

Перед первым вызовом `C_Initialize` задайте путь к базе и путь к отдельному файлу с 32 случайными байтами ключа. Каталог
базы и файл ключа должны быть доступны только владельцу. Создайте их для нового экземпляра на macOS или Linux следующими
командами.

```sh
umask 077
mkdir -p "$HOME/.local/share/hybrid-pkcs11" "$HOME/.config/hybrid-pkcs11"
(set -C; openssl rand 32 > "$HOME/.config/hybrid-pkcs11/storage.key")
export HYBRID_PKCS11_STORAGE_PATH="$HOME/.local/share/hybrid-pkcs11/token.db"
export HYBRID_PKCS11_STORAGE_KEY_FILE="$HOME/.config/hybrid-pkcs11/storage.key"
```

Для следующих запусков используйте те же пути и тот же ключ. При первом запуске `C_Initialize` создаёт пустую базу.
`C_InitToken` задаёт метку и PIN. Повторный `C_InitToken` проверяет текущий PIN и сбрасывает содержимое токена.

База содержит метку, хеши PIN, счётчики попыток и все постоянные объекты. Сессии, активный вход и объекты сессий живут в
памяти. База шифруется XChaCha20-Poly1305. При каждой записи библиотека создаёт новый случайный nonce, синхронизирует
временный файл и атомарно заменяет базу. Файл `token.db.lock` остаётся рядом с базой и ограничивает её использование
одним процессом одновременно.

При отсутствующей конфигурации, неверном ключе, повреждении файла или занятой блокировке библиотека возвращает
`CKR_DEVICE_ERROR`. Если уже созданная база исчезнет, оставшийся файл блокировки позволит обнаружить потерю данных.
Храните ключ отдельно от резервных копий базы. Более старая подлинная копия базы остаётся читаемой. Защита от такого
отката требует доверенного счётчика вне базы.
