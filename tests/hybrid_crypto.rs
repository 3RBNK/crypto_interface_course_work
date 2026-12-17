use hybrid_pkcs11::crypto::{
    CryptoError, HybridCipher, HybridKdf, HybridParameters, MlKem, VkoCurve,
};

#[test]
fn hybrid_cipher_round_trip_and_rejects_modified_messages() -> Result<(), CryptoError> {
    let cipher = HybridCipher::new(HybridParameters {
        curve: VkoCurve::Tc26_256A,
        kem: MlKem::MlKem768,
        kdf: HybridKdf::HkdfStreebog256,
    })?;
    let recipient = cipher.generate_keypair()?;
    let other_recipient = cipher.generate_keypair()?;
    let plaintext = b"Hybrid PKCS#11\0\xff";
    let ciphertext = cipher.encrypt(recipient.public_key(), plaintext)?;

    assert_eq!(cipher.decrypt(&recipient, &ciphertext)?, plaintext);
    assert_ne!(
        cipher.encrypt(recipient.public_key(), plaintext)?,
        ciphertext
    );
    assert!(matches!(
        cipher.decrypt(&other_recipient, &ciphertext),
        Err(CryptoError::Authentication)
    ));

    let mut modified = ciphertext.clone();
    *modified.last_mut().unwrap() ^= 1;
    assert!(matches!(
        cipher.decrypt(&recipient, &modified),
        Err(CryptoError::Authentication)
    ));
    assert!(matches!(
        cipher.decrypt(&recipient, &ciphertext[..ciphertext.len() - 1]),
        Err(CryptoError::InvalidContainer)
    ));

    let empty = cipher.encrypt(recipient.public_key(), b"")?;
    assert!(cipher.decrypt(&recipient, &empty)?.is_empty());

    Ok(())
}
