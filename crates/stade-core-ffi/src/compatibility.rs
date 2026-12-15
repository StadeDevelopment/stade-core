use stade_core::compatibility as core;
use stade_core::{CoreError, random_array};
use zeroize::Zeroizing;

use crate::{MAX_MESSAGE_LEN, SdkError};

#[derive(uniffi::Enum)]
pub enum CompatibilityDigest {
    Blake2b256,
    Sha256,
}

impl From<CompatibilityDigest> for core::DigestProfile {
    fn from(profile: CompatibilityDigest) -> Self {
        match profile {
            CompatibilityDigest::Blake2b256 => Self::Blake2b256,
            CompatibilityDigest::Sha256 => Self::Sha256,
        }
    }
}

fn as_array<const N: usize>(bytes: &[u8]) -> Result<&[u8; N], SdkError> {
    bytes.try_into().map_err(|_| SdkError::InvalidInput)
}

fn bounded(bytes: &[u8]) -> Result<(), SdkError> {
    if bytes.len() > MAX_MESSAGE_LEN {
        Err(SdkError::InputTooLarge)
    } else {
        Ok(())
    }
}

fn input_error(error: CoreError) -> SdkError {
    match error {
        CoreError::Randomness => SdkError::Randomness,
        _ => SdkError::InvalidInput,
    }
}

#[uniffi::export]
pub fn compatibility_hmac(
    profile: CompatibilityDigest,
    key: Vec<u8>,
    input: Vec<u8>,
) -> Result<Vec<u8>, SdkError> {
    let key = Zeroizing::new(key);
    bounded(&key)?;
    Ok(core::hmac(profile.into(), &key, &input).to_vec())
}

#[uniffi::export]
pub fn compatibility_hkdf(
    profile: CompatibilityDigest,
    secret: Vec<u8>,
    salt: Vec<u8>,
    info: Vec<u8>,
    length: u16,
) -> Result<Vec<u8>, SdkError> {
    let secret = Zeroizing::new(secret);
    let salt = Zeroizing::new(salt);
    bounded(&secret)?;
    bounded(&salt)?;
    bounded(&info)?;
    Ok(core::hkdf(profile.into(), &secret, &salt, &info, length)
        .map_err(input_error)?
        .to_vec())
}

#[uniffi::export]
pub fn compatibility_argon2id_v19_32(
    password: Vec<u8>,
    salt: Vec<u8>,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<Vec<u8>, SdkError> {
    let password = Zeroizing::new(password);
    bounded(&password)?;
    bounded(&salt)?;
    stade_core::derive_argon2id_v19::<32>(&password, &salt, memory_kib, iterations, parallelism)
        .map(|key| key.to_vec())
        .map_err(|_| SdkError::InvalidInput)
}

#[uniffi::export]
pub fn compatibility_chacha20_poly1305_seal(
    key: Vec<u8>,
    nonce: Vec<u8>,
    plaintext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Vec<u8>, SdkError> {
    let key = Zeroizing::new(key);
    let plaintext = Zeroizing::new(plaintext);
    bounded(&aad)?;
    core::chacha20_poly1305_seal(as_array(&key)?, as_array(&nonce)?, &plaintext, &aad)
        .map_err(input_error)
}

#[uniffi::export]
pub fn compatibility_chacha20_poly1305_open(
    key: Vec<u8>,
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    aad: Vec<u8>,
) -> Result<Option<Vec<u8>>, SdkError> {
    let key = Zeroizing::new(key);
    bounded(&aad)?;
    match core::chacha20_poly1305_open(as_array(&key)?, as_array(&nonce)?, &ciphertext, &aad) {
        Ok(plaintext) => Ok(Some(plaintext.to_vec())),
        Err(CoreError::Decryption) => Ok(None),
        Err(error) => Err(input_error(error)),
    }
}

#[derive(uniffi::Record)]
pub struct BeemioV1KeyPair {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

#[uniffi::export]
pub fn beemio_v1_generate_x25519() -> Result<BeemioV1KeyPair, SdkError> {
    let secret = random_array::<32>().map_err(input_error)?;
    Ok(BeemioV1KeyPair {
        public_key: core::x25519_public(&secret).to_vec(),
        private_key: secret.to_vec(),
    })
}

#[uniffi::export]
pub fn beemio_v1_generate_ed25519() -> Result<BeemioV1KeyPair, SdkError> {
    let seed = random_array::<32>().map_err(input_error)?;
    Ok(BeemioV1KeyPair {
        public_key: core::ed25519_public(&seed).to_vec(),
        private_key: seed.to_vec(),
    })
}

#[uniffi::export]
pub fn compatibility_x25519_agree(private: Vec<u8>, peer: Vec<u8>) -> Result<Vec<u8>, SdkError> {
    let private = Zeroizing::new(private);
    Ok(core::x25519_agree(as_array(&private)?, as_array(&peer)?)
        .map_err(input_error)?
        .to_vec())
}

#[uniffi::export]
pub fn beemio_v1_ed25519_sign(private: Vec<u8>, transcript: Vec<u8>) -> Result<Vec<u8>, SdkError> {
    let private = Zeroizing::new(private);
    Ok(core::beemio_v1_ed25519_sign(as_array(&private)?, &transcript).to_vec())
}

#[uniffi::export]
pub fn beemio_v1_ed25519_verify(public: Vec<u8>, transcript: Vec<u8>, signature: Vec<u8>) -> bool {
    let (Ok(public), Ok(signature)) = (as_array(&public), as_array(&signature)) else {
        return false;
    };
    core::beemio_v1_ed25519_verify(public, &transcript, signature)
}

#[derive(uniffi::Record)]
pub struct CompatibilityKemResult {
    pub ciphertext: Vec<u8>,
    pub shared_secret: Vec<u8>,
}

#[uniffi::export]
pub fn compatibility_ml_kem_768_encapsulate(
    public: Vec<u8>,
) -> Result<CompatibilityKemResult, SdkError> {
    let result = core::ml_kem_768_encapsulate(&public).map_err(input_error)?;
    Ok(CompatibilityKemResult {
        ciphertext: result.ciphertext,
        shared_secret: result.secret.to_vec(),
    })
}

#[uniffi::export]
pub fn beemio_v1_ml_dsa_65_verify(
    public: Vec<u8>,
    transcript: Vec<u8>,
    signature: Vec<u8>,
) -> bool {
    core::beemio_v1_ml_dsa_65_verify(&public, &transcript, &signature)
}

#[uniffi::export]
pub fn beemio_v1_generate_ml_kem_768() -> Result<BeemioV1KeyPair, SdkError> {
    let key = core::beemio_v1_generate_ml_kem_768().map_err(input_error)?;
    Ok(BeemioV1KeyPair {
        public_key: key.public,
        private_key: key.private.to_vec(),
    })
}

#[uniffi::export]
pub fn beemio_v1_generate_ml_dsa_65() -> Result<BeemioV1KeyPair, SdkError> {
    let key = core::beemio_v1_generate_ml_dsa_65().map_err(input_error)?;
    Ok(BeemioV1KeyPair {
        public_key: key.public,
        private_key: key.private.to_vec(),
    })
}

#[uniffi::export]
pub fn beemio_v1_ml_kem_768_decapsulate(
    private: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, SdkError> {
    let private = Zeroizing::new(private);
    Ok(
        core::beemio_v1_ml_kem_768_decapsulate(&private, &ciphertext)
            .map_err(input_error)?
            .to_vec(),
    )
}

#[uniffi::export]
pub fn beemio_v1_ml_dsa_65_sign(
    private: Vec<u8>,
    public: Vec<u8>,
    transcript: Vec<u8>,
) -> Result<Vec<u8>, SdkError> {
    let private = Zeroizing::new(private);
    let key = stade_core::LegacyMlDsa65::import_from_authenticated_storage(&private, &public)
        .map_err(input_error)?;
    key.sign(&transcript).map_err(input_error)
}

#[derive(uniffi::Object)]
pub struct BeemioOpaqueIdentity(stade_core::BeemioIdentity);

#[uniffi::export]
impl BeemioOpaqueIdentity {
    #[uniffi::constructor]
    pub fn generate() -> Result<std::sync::Arc<Self>, SdkError> {
        Ok(std::sync::Arc::new(Self(
            stade_core::BeemioIdentity::generate().map_err(input_error)?,
        )))
    }

    #[uniffi::constructor]
    pub fn import_authenticated_legacy(record: Vec<u8>) -> Result<std::sync::Arc<Self>, SdkError> {
        let record = Zeroizing::new(record);
        Ok(std::sync::Arc::new(Self(
            stade_core::BeemioIdentity::import_legacy_record(&record).map_err(input_error)?,
        )))
    }

    #[uniffi::constructor]
    pub fn open(record: Vec<u8>, wrapping_key: Vec<u8>) -> Result<std::sync::Arc<Self>, SdkError> {
        let key = Zeroizing::new(wrapping_key);
        Ok(std::sync::Arc::new(Self(
            stade_core::BeemioIdentity::open(&record, as_array(&key)?).map_err(input_error)?,
        )))
    }

    pub fn public_identity(&self) -> Vec<u8> {
        self.0.public().to_vec()
    }

    pub fn sign_v1(&self, transcript: Vec<u8>) -> Result<Vec<u8>, SdkError> {
        bounded(&transcript)?;
        self.0.sign_v1(&transcript).map_err(input_error)
    }

    pub fn seal(&self, wrapping_key: Vec<u8>) -> Result<Vec<u8>, SdkError> {
        let key = Zeroizing::new(wrapping_key);
        self.0.seal(as_array(&key)?).map_err(input_error)
    }
}

#[derive(uniffi::Enum)]
pub enum LegacyJvmKeyFormat {
    Ed25519Seed,
    X25519Scalar,
    MlKem768Expanded,
    MlDsa65Expanded,
}

#[derive(uniffi::Record)]
pub struct LegacyJvmKeyPair {
    pub public_key: Vec<u8>,
    pub private_key: Vec<u8>,
}

#[uniffi::export]
pub fn legacy_jvm_generate(format: LegacyJvmKeyFormat) -> Result<LegacyJvmKeyPair, SdkError> {
    let key = match format {
        LegacyJvmKeyFormat::Ed25519Seed => beemio_v1_generate_ed25519(),
        LegacyJvmKeyFormat::X25519Scalar => beemio_v1_generate_x25519(),
        LegacyJvmKeyFormat::MlKem768Expanded => beemio_v1_generate_ml_kem_768(),
        LegacyJvmKeyFormat::MlDsa65Expanded => beemio_v1_generate_ml_dsa_65(),
    }?;
    Ok(LegacyJvmKeyPair {
        public_key: key.public_key,
        private_key: key.private_key,
    })
}

#[uniffi::export]
pub fn legacy_jvm_ed25519_sign(private: Vec<u8>, transcript: Vec<u8>) -> Result<Vec<u8>, SdkError> {
    beemio_v1_ed25519_sign(private, transcript)
}

#[uniffi::export]
pub fn legacy_jvm_ed25519_verify(public: Vec<u8>, transcript: Vec<u8>, signature: Vec<u8>) -> bool {
    beemio_v1_ed25519_verify(public, transcript, signature)
}

#[uniffi::export]
pub fn legacy_jvm_ml_dsa_65_sign(
    private: Vec<u8>,
    public: Vec<u8>,
    transcript: Vec<u8>,
) -> Result<Vec<u8>, SdkError> {
    beemio_v1_ml_dsa_65_sign(private, public, transcript)
}

#[uniffi::export]
pub fn legacy_jvm_ml_dsa_65_verify(
    public: Vec<u8>,
    transcript: Vec<u8>,
    signature: Vec<u8>,
) -> bool {
    beemio_v1_ml_dsa_65_verify(public, transcript, signature)
}

#[uniffi::export]
pub fn legacy_jvm_ml_kem_768_decapsulate(
    private: Vec<u8>,
    ciphertext: Vec<u8>,
) -> Result<Vec<u8>, SdkError> {
    beemio_v1_ml_kem_768_decapsulate(private, ciphertext)
}

#[cfg(test)]
mod argon2id_tests {
    use super::*;

    #[test]
    fn argon2id_is_deterministic_and_salt_bound() {
        let first =
            compatibility_argon2id_v19_32(b"synthetic".to_vec(), vec![7; 16], 64, 1, 1).unwrap();
        let again =
            compatibility_argon2id_v19_32(b"synthetic".to_vec(), vec![7; 16], 64, 1, 1).unwrap();
        let other =
            compatibility_argon2id_v19_32(b"synthetic".to_vec(), vec![8; 16], 64, 1, 1).unwrap();
        assert_eq!(first.len(), 32);
        assert_eq!(first, again);
        assert_ne!(first, other);
    }

    #[test]
    fn argon2id_rejects_invalid_parameters_without_output() {
        for (memory, iterations, parallelism) in [(64, 1, 0), (64, 0, 1), (7, 1, 1), (16, 1, 4)] {
            assert!(matches!(
                compatibility_argon2id_v19_32(
                    b"synthetic".to_vec(),
                    vec![7; 16],
                    memory,
                    iterations,
                    parallelism
                ),
                Err(SdkError::InvalidInput)
            ));
        }
        assert!(matches!(
            compatibility_argon2id_v19_32(b"synthetic".to_vec(), Vec::new(), 64, 1, 1),
            Err(SdkError::InvalidInput)
        ));
        assert!(matches!(
            compatibility_argon2id_v19_32(vec![0; 1024 * 1024 + 1], vec![7; 16], 64, 1, 1),
            Err(SdkError::InputTooLarge)
        ));
    }
}
