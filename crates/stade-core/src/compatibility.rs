use blake2::Blake2b256;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use ed25519_dalek::Signer as _;
use hkdf::SimpleHkdf;
use hmac::{Mac, SimpleHmac};
use ml_dsa::Verifier as _;
use ml_kem::{EncapsulationKey, MlKem768, TryKeyInit};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::{CoreError, random_array};

#[derive(Clone, Copy)]
pub enum DigestProfile {
    Blake2b256,
    Sha256,
}

pub fn hmac(profile: DigestProfile, key: &[u8], input: &[u8]) -> [u8; 32] {
    match profile {
        DigestProfile::Blake2b256 => {
            let mut mac = SimpleHmac::<Blake2b256>::new_from_slice(key)
                .expect("HMAC accepts arbitrary key lengths");
            mac.update(input);
            mac.finalize().into_bytes().into()
        }
        DigestProfile::Sha256 => {
            let mut mac = SimpleHmac::<Sha256>::new_from_slice(key)
                .expect("HMAC accepts arbitrary key lengths");
            mac.update(input);
            mac.finalize().into_bytes().into()
        }
    }
}

pub fn hkdf(
    profile: DigestProfile,
    secret: &[u8],
    salt: &[u8],
    info: &[u8],
    length: u16,
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    if length > 255 * 32 {
        return Err(CoreError::Malformed);
    }
    let mut out = Zeroizing::new(vec![0; length as usize]);
    match profile {
        DigestProfile::Blake2b256 => {
            SimpleHkdf::<Blake2b256>::new(Some(salt), secret).expand(info, &mut out)
        }
        DigestProfile::Sha256 => {
            SimpleHkdf::<Sha256>::new(Some(salt), secret).expand(info, &mut out)
        }
    }
    .map_err(|_| CoreError::Malformed)?;
    Ok(out)
}

pub fn chacha20_poly1305_seal(
    key: &[u8; 32],
    nonce: &[u8; 12],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CoreError> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| CoreError::Encryption)
}

pub fn chacha20_poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Zeroizing<Vec<u8>>, CoreError> {
    ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(
            &Nonce::from(*nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| CoreError::Decryption)
}

pub fn x25519_agree(secret: &[u8; 32], peer: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    let shared = StaticSecret::from(*secret).diffie_hellman(&PublicKey::from(*peer));
    if bool::from(shared.as_bytes().ct_eq(&[0; 32])) {
        return Err(CoreError::InvalidKey);
    }
    Ok(Zeroizing::new(shared.to_bytes()))
}

pub fn x25519_public(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

pub fn ed25519_public(seed: &[u8; 32]) -> [u8; 32] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .verifying_key()
        .to_bytes()
}

pub fn beemio_v1_ed25519_sign(seed: &[u8; 32], transcript: &[u8]) -> [u8; 64] {
    ed25519_dalek::SigningKey::from_bytes(seed)
        .sign(transcript)
        .to_bytes()
}

pub fn beemio_v1_ed25519_verify(
    public: &[u8; 32],
    transcript: &[u8],
    signature: &[u8; 64],
) -> bool {
    ed25519_dalek::VerifyingKey::from_bytes(public)
        .and_then(|key| {
            key.verify_strict(transcript, &ed25519_dalek::Signature::from_bytes(signature))
        })
        .is_ok()
}

pub struct MlKem768Encapsulation {
    pub ciphertext: Vec<u8>,
    pub secret: Zeroizing<[u8; 32]>,
}

pub fn ml_kem_768_encapsulate(public: &[u8]) -> Result<MlKem768Encapsulation, CoreError> {
    let key =
        EncapsulationKey::<MlKem768>::new_from_slice(public).map_err(|_| CoreError::InvalidKey)?;
    let randomness = Zeroizing::new(ml_kem::B32::from(*random_array::<32>()?));
    let (ciphertext, secret) = key.encapsulate_deterministic(&randomness);
    let secret = Zeroizing::new(secret);
    let mut output = Zeroizing::new([0; 32]);
    output.copy_from_slice(secret.as_slice());
    Ok(MlKem768Encapsulation {
        ciphertext: ciphertext.as_slice().to_vec(),
        secret: output,
    })
}

pub fn beemio_v1_ml_dsa_65_verify(public: &[u8], transcript: &[u8], signature: &[u8]) -> bool {
    let Ok(key) = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::new_from_slice(public) else {
        return false;
    };
    let Ok(signature) = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature) else {
        return false;
    };
    key.verify(transcript, &signature).is_ok()
}

pub struct ExpandedKeyPair {
    pub public: Vec<u8>,
    pub private: Zeroizing<Vec<u8>>,
}

#[allow(deprecated)]
pub fn beemio_v1_generate_ml_kem_768() -> Result<ExpandedKeyPair, CoreError> {
    use ml_kem::{DecapsulationKey, ExpandedKeyEncoding, KeyExport};
    let seed = random_array::<64>()?;
    let seed = Zeroizing::new(ml_kem::Seed::from(*seed));
    let key = DecapsulationKey::<MlKem768>::from_seed(*seed);
    let expanded = Zeroizing::new(key.to_expanded_bytes());
    Ok(ExpandedKeyPair {
        public: key.encapsulation_key().to_bytes().to_vec(),
        private: Zeroizing::new(expanded.as_slice().to_vec()),
    })
}

#[allow(deprecated)]
pub fn beemio_v1_generate_ml_dsa_65() -> Result<ExpandedKeyPair, CoreError> {
    use ml_dsa::KeyExport;
    let seed = random_array::<32>()?;
    let seed = Zeroizing::new(ml_dsa::Seed::from(*seed));
    let key = ml_dsa::SigningKey::<ml_dsa::MlDsa65>::from_seed(&seed);
    let expanded = Zeroizing::new(key.expanded_key().to_expanded());
    Ok(ExpandedKeyPair {
        public: key.expanded_key().verifying_key().to_bytes().to_vec(),
        private: Zeroizing::new(expanded.as_slice().to_vec()),
    })
}

pub fn beemio_v1_ml_kem_768_decapsulate(
    expanded: &[u8],
    ciphertext: &[u8],
) -> Result<Zeroizing<[u8; 32]>, CoreError> {
    crate::legacy::LegacyMlKem768::import_embedded_public(expanded)?.decapsulate(ciphertext)
}
