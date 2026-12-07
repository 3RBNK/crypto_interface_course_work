use cryptoki_sys::CK_UTF8CHAR;

pub fn padded_string<const N: usize>(value: &str) -> [CK_UTF8CHAR; N] {
    let mut result = [b' '; N];

    let bytes = value.as_bytes();
    let len = bytes.len().min(N);

    result[..len].copy_from_slice(&bytes[..len]);

    result
}