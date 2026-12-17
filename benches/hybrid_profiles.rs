use std::hint::black_box;
use std::time::Instant;

use der::asn1::OctetStringRef;
use der::{Decode, Encode, Sequence};
use hybrid_pkcs11::crypto::{
    CryptoError, HybridCipher, HybridKdf as LibraryKdf, HybridParameters, MlKem as LibraryKem,
    VkoCurve as LibraryCurve,
};
use openssl::pkey::{PKey, Private};
use openssl::rand::rand_bytes;
use zeroize::Zeroizing;

#[allow(dead_code, unused_imports)]
#[path = "../src/crypto/gost.rs"]
mod gost;
#[allow(dead_code, unused_imports)]
#[path = "../src/crypto/kdf.rs"]
mod kdf;
#[allow(dead_code, unused_imports)]
#[path = "../src/crypto/kem.rs"]
mod kem;

use gost::{GostEngine, KuznyechikCtrOmac, VkoCurve};
use kdf::HybridKdf;
use kem::{KemKeyPair, MlKem};

const CURVE: VkoCurve = VkoCurve::Tc26_256A;
const KEM: MlKem = MlKem::MlKem768;
const KDF: HybridKdf = HybridKdf::HkdfStreebog256;
const SAMPLES: usize = 100;
const WARMUP: usize = 10;

#[derive(Clone, Copy)]
enum Profile {
    Gost = 1,
    MlKem = 2,
    Hybrid = 3,
}

impl Profile {
    fn name(self) -> &'static str {
        match self {
            Self::Gost => "GOST-only",
            Self::MlKem => "ML-KEM-only",
            Self::Hybrid => "Hybrid",
        }
    }

    fn generate(self, engine: &GostEngine) -> Result<Recipient, CryptoError> {
        let vko = match self {
            Self::Gost | Self::Hybrid => {
                let private = engine.generate(CURVE)?;
                let public = private.public_key_to_der()?;
                Some((private, public))
            }
            Self::MlKem => None,
        };
        let kem = match self {
            Self::MlKem | Self::Hybrid => Some(KEM.generate()?),
            Self::Gost => None,
        };
        Ok(Recipient { vko, kem })
    }

    fn seal(
        self,
        engine: &GostEngine,
        recipient: &Recipient,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut ukm = [0; 16];
        let (ephemeral, vko) = if let Some((_, public)) = &recipient.vko {
            let ephemeral = engine.generate(CURVE)?;
            while ukm == [0; 16] {
                rand_bytes(&mut ukm)?;
            }
            (
                ephemeral.public_key_to_der()?,
                engine.agree(CURVE, &ephemeral, public, ukm)?,
            )
        } else {
            (Vec::new(), Zeroizing::new([0; 32]))
        };
        let (encapsulation, pq) = if let Some(key) = &recipient.kem {
            let encapsulation = KEM.encapsulate(&key.public)?;
            (encapsulation.ciphertext, encapsulation.secret)
        } else {
            (Vec::new(), Zeroizing::new(vec![0; 32]))
        };

        let mut salt = [0; 32];
        let mut iv = [0; 8];
        rand_bytes(&mut salt)?;
        rand_bytes(&mut iv)?;
        let header = Header {
            profile: self as u8,
            ephemeral: OctetStringRef::new(&ephemeral)?,
            encapsulation: OctetStringRef::new(&encapsulation)?,
            ukm: OctetStringRef::new(if recipient.vko.is_some() { &ukm } else { &[] })?,
            salt: OctetStringRef::new(&salt)?,
            iv: OctetStringRef::new(&iv)?,
        };
        let header_der = header.to_der()?;
        let keys = KDF.derive(&vko, &pq, &salt, &recipient.context(&header_der)?)?;

        let mut ciphertext = plaintext.to_vec();
        KuznyechikCtrOmac::apply_ctr(&keys.encryption, &iv, &mut ciphertext)?;
        let tag = KuznyechikCtrOmac::tag(&keys.authentication, &header_der, &ciphertext);
        Ok(Envelope {
            header,
            ciphertext: OctetStringRef::new(&ciphertext)?,
            tag: OctetStringRef::new(&tag)?,
        }
        .to_der()?)
    }

    fn open(
        self,
        engine: &GostEngine,
        recipient: &Recipient,
        encoded: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let envelope = Envelope::from_der(encoded)?;
        let header = &envelope.header;
        if header.profile != self as u8 {
            return Err(CryptoError::ParameterMismatch);
        }

        let vko = if let Some((key, _)) = &recipient.vko {
            let ukm = header
                .ukm
                .as_bytes()
                .try_into()
                .map_err(|_| CryptoError::InvalidContainer)?;
            engine.agree(CURVE, key, header.ephemeral.as_bytes(), ukm)?
        } else {
            Zeroizing::new([0; 32])
        };
        let pq = if let Some(key) = &recipient.kem {
            KEM.decapsulate(&key.private, header.encapsulation.as_bytes())?
        } else {
            Zeroizing::new(vec![0; 32])
        };
        let header_der = header.to_der()?;
        let salt = header
            .salt
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::InvalidContainer)?;
        let iv = header
            .iv
            .as_bytes()
            .try_into()
            .map_err(|_| CryptoError::InvalidContainer)?;
        let keys = KDF.derive(&vko, &pq, salt, &recipient.context(&header_der)?)?;

        let ciphertext = envelope.ciphertext.as_bytes();
        KuznyechikCtrOmac::verify(
            &keys.authentication,
            &header_der,
            ciphertext,
            envelope.tag.as_bytes(),
        )?;
        let mut plaintext = ciphertext.to_vec();
        KuznyechikCtrOmac::apply_ctr(&keys.encryption, iv, &mut plaintext)?;
        Ok(plaintext)
    }
}

struct Recipient {
    vko: Option<(PKey<Private>, Vec<u8>)>,
    kem: Option<KemKeyPair>,
}

impl Recipient {
    fn context(&self, header: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let vko = self
            .vko
            .as_ref()
            .map_or(&[][..], |(_, public)| public.as_slice());
        let kem = self
            .kem
            .as_ref()
            .map_or(&[][..], |key| key.public.as_slice());
        Ok(Context {
            header: OctetStringRef::new(header)?,
            vko: OctetStringRef::new(vko)?,
            kem: OctetStringRef::new(kem)?,
        }
        .to_der()?)
    }

    fn public_bytes(&self) -> usize {
        self.vko.as_ref().map_or(0, |(_, public)| public.len())
            + self.kem.as_ref().map_or(0, |key| key.public.len())
    }
}

#[derive(Sequence)]
struct Header<'a> {
    profile: u8,
    ephemeral: OctetStringRef<'a>,
    encapsulation: OctetStringRef<'a>,
    ukm: OctetStringRef<'a>,
    salt: OctetStringRef<'a>,
    iv: OctetStringRef<'a>,
}

#[derive(Sequence)]
struct Envelope<'a> {
    header: Header<'a>,
    ciphertext: OctetStringRef<'a>,
    tag: OctetStringRef<'a>,
}

#[derive(Sequence)]
struct Context<'a> {
    header: OctetStringRef<'a>,
    vko: OctetStringRef<'a>,
    kem: OctetStringRef<'a>,
}

fn measure<T>(
    mut operation: impl FnMut() -> Result<T, CryptoError>,
) -> Result<(u128, u128), CryptoError> {
    for _ in 0..WARMUP {
        black_box(operation()?);
    }

    let mut samples = [0; SAMPLES];
    for sample in &mut samples {
        let start = Instant::now();
        let value = operation()?;
        *sample = start.elapsed().as_nanos();
        black_box(value);
    }
    samples.sort_unstable();
    Ok((
        (samples[SAMPLES / 2 - 1] + samples[SAMPLES / 2]) / 2,
        samples[(SAMPLES * 95).div_ceil(100) - 1],
    ))
}

fn print_row(
    profile: &str,
    operation: &str,
    message_bytes: usize,
    public_bytes: usize,
    envelope_bytes: usize,
    (median, p95): (u128, u128),
) {
    println!(
        "{profile},{operation},{message_bytes},{public_bytes},{envelope_bytes},{median},{p95},{SAMPLES}"
    );
}

fn main() -> Result<(), CryptoError> {
    let engine = GostEngine::open()?;
    println!(
        "profile,operation,message_bytes,public_bytes,envelope_bytes,median_ns,p95_ns,samples"
    );
    for profile in [Profile::Gost, Profile::MlKem, Profile::Hybrid] {
        let recipient = profile.generate(&engine)?;
        let public_bytes = recipient.public_bytes();
        print_row(
            profile.name(),
            "keygen",
            0,
            public_bytes,
            0,
            measure(|| profile.generate(&engine))?,
        );

        for size in [1024, 65536] {
            let plaintext = vec![0x42; size];
            let encoded = profile.seal(&engine, &recipient, &plaintext)?;
            assert_eq!(profile.open(&engine, &recipient, &encoded)?, plaintext);

            let seal = measure(|| profile.seal(&engine, &recipient, black_box(&plaintext)))?;
            let open = measure(|| profile.open(&engine, &recipient, black_box(&encoded)))?;
            print_row(
                profile.name(),
                "seal",
                size,
                public_bytes,
                encoded.len(),
                seal,
            );
            print_row(
                profile.name(),
                "open",
                size,
                public_bytes,
                encoded.len(),
                open,
            );
        }
    }
    measure_library()?;
    Ok(())
}

fn measure_library() -> Result<(), CryptoError> {
    let cipher = HybridCipher::new(HybridParameters {
        curve: LibraryCurve::Tc26_256A,
        kem: LibraryKem::MlKem768,
        kdf: LibraryKdf::HkdfStreebog256,
    })?;
    let key = cipher.generate_keypair()?;
    let public_bytes = key.public_key().to_der()?.len();
    let name = "Hybrid-library";
    print_row(
        name,
        "keygen",
        0,
        public_bytes,
        0,
        measure(|| cipher.generate_keypair())?,
    );

    for size in [1024, 65536] {
        let plaintext = vec![0x42; size];
        let encoded = cipher.encrypt(key.public_key(), &plaintext)?;
        assert_eq!(cipher.decrypt(&key, &encoded)?, plaintext);

        let seal = measure(|| cipher.encrypt(key.public_key(), black_box(&plaintext)))?;
        let open = measure(|| cipher.decrypt(&key, black_box(&encoded)))?;
        print_row(name, "seal", size, public_bytes, encoded.len(), seal);
        print_row(name, "open", size, public_bytes, encoded.len(), open);
    }
    Ok(())
}
