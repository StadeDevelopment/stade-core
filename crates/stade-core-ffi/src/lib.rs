#![deny(unsafe_code)]

mod compatibility;

use stade_core::{
    CoreError, DUAL_SIGNATURE_LEN, Identity, PUBLIC_IDENTITY_LEN, PublicIdentity, SigningPayload,
};
use stade_core::{
    identity_envelope,
    identity_store::{self, IdentityStorageError},
};
use std::sync::{Arc, Mutex};
use zeroize::Zeroizing;

uniffi::setup_scaffolding!();

const MAX_MESSAGE_LEN: usize = 1024 * 1024;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum SdkError {
    #[error("invalid input")]
    InvalidInput,
    #[error("input exceeds the SDK limit")]
    InputTooLarge,
    #[error("randomness unavailable")]
    Randomness,
    #[error("signature operation failed")]
    Signature,
    #[error("signature verification failed")]
    BadSignature,
    #[error("platform identity storage is unavailable")]
    StorageUnavailable,
    #[error("Keychain returned OSStatus {status}")]
    KeychainStatus { status: i32 },
    #[error("stored identity was not found")]
    StoredIdentityNotFound,
    #[error("stored identity is invalid")]
    InvalidStoredIdentity,
}

impl From<IdentityStorageError> for SdkError {
    fn from(error: IdentityStorageError) -> Self {
        match error {
            IdentityStorageError::InvalidInput => Self::InvalidInput,
            IdentityStorageError::Randomness => Self::Randomness,
            IdentityStorageError::StorageUnavailable => Self::StorageUnavailable,
            IdentityStorageError::KeychainStatus { status } => Self::KeychainStatus { status },
            IdentityStorageError::StoredIdentityNotFound => Self::StoredIdentityNotFound,
            IdentityStorageError::InvalidStoredIdentity => Self::InvalidStoredIdentity,
        }
    }
}

#[derive(uniffi::Object)]
pub struct StadeIdentity {
    identity: Identity,
}

#[uniffi::export]
impl StadeIdentity {
    #[uniffi::constructor]
    pub fn generate() -> Result<Arc<Self>, SdkError> {
        let identity = Identity::generate().map_err(map_signing_error)?;
        Ok(Arc::new(Self { identity }))
    }

    #[uniffi::constructor]
    pub fn open_keychain(storage_id: String) -> Result<Arc<Self>, SdkError> {
        let identity = identity_store::open(&storage_id)?;
        Ok(Arc::new(Self { identity }))
    }

    #[uniffi::constructor]
    pub fn open_encrypted_record(
        record: Vec<u8>,
        wrapping_key: Vec<u8>,
        context: Vec<u8>,
        expected_public_digest: Vec<u8>,
    ) -> Result<Arc<Self>, SdkError> {
        let wrapping_key = Zeroizing::new(wrapping_key);
        let identity =
            identity_envelope::open(&record, &wrapping_key, &context, &expected_public_digest)?;
        Ok(Arc::new(Self { identity }))
    }

    pub fn export_encrypted_record(
        &self,
        wrapping_key: Vec<u8>,
        context: Vec<u8>,
    ) -> Result<Vec<u8>, SdkError> {
        let wrapping_key = Zeroizing::new(wrapping_key);
        Ok(identity_envelope::seal(
            &self.identity,
            &wrapping_key,
            &context,
        )?)
    }

    #[uniffi::constructor]
    pub fn migrate_legacy_macos_keychain(storage_id: String) -> Result<Arc<Self>, SdkError> {
        let identity = identity_store::migrate_legacy(&storage_id)?;
        Ok(Arc::new(Self { identity }))
    }

    pub fn save_to_keychain(&self) -> Result<String, SdkError> {
        Ok(identity_store::save(&self.identity)?)
    }

    pub fn delete_from_keychain(&self) -> Result<(), SdkError> {
        Ok(identity_store::delete(&self.identity)?)
    }

    pub fn sta_desk_id(&self) -> String {
        self.identity.id().to_string()
    }

    pub fn public_identity(&self) -> Vec<u8> {
        self.identity.public().encode().to_vec()
    }

    pub fn sign_application_message(&self, message: Vec<u8>) -> Result<Vec<u8>, SdkError> {
        self.identity
            .sign_for(application_message(&message)?)
            .map_err(map_signing_error)
    }
}

#[derive(uniffi::Record)]
pub struct MigratedIdentityRecord {
    pub encrypted_record: Vec<u8>,
    pub public_digest: Vec<u8>,
}

#[uniffi::export]
pub fn migrate_identity_record_v1(
    record: Vec<u8>,
    wrapping_key: Vec<u8>,
    context: Vec<u8>,
) -> Result<MigratedIdentityRecord, SdkError> {
    let wrapping_key = Zeroizing::new(wrapping_key);
    let (encrypted_record, public_digest) =
        identity_envelope::migrate(&record, &wrapping_key, &context)?;
    Ok(MigratedIdentityRecord {
        encrypted_record,
        public_digest,
    })
}

#[uniffi::export]
pub fn verify_application_message(
    public_identity: Vec<u8>,
    message: Vec<u8>,
    signature: Vec<u8>,
) -> Result<(), SdkError> {
    if public_identity.len() != PUBLIC_IDENTITY_LEN || signature.len() != DUAL_SIGNATURE_LEN {
        return Err(SdkError::InvalidInput);
    }
    let public = PublicIdentity::decode(&public_identity).map_err(|_| SdkError::InvalidInput)?;
    public
        .verify_for(application_message(&message)?, &signature)
        .map_err(|_| SdkError::BadSignature)
}

#[uniffi::export]
pub fn blake2b_256(message: Vec<u8>) -> Result<Vec<u8>, SdkError> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(SdkError::InputTooLarge);
    }
    Ok(stade_core::blake2b_256(&message).to_vec())
}

#[derive(uniffi::Object)]
pub struct Blake2b256Stream(Mutex<stade_core::Blake2b256Hasher>);

#[uniffi::export]
impl Blake2b256Stream {
    #[uniffi::constructor]
    pub fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::default()))
    }

    pub fn update(&self, chunk: Vec<u8>) -> Result<(), SdkError> {
        if chunk.len() > MAX_MESSAGE_LEN {
            return Err(SdkError::InputTooLarge);
        }
        self.0
            .lock()
            .map_err(|_| SdkError::InvalidInput)?
            .update(&chunk);
        Ok(())
    }

    pub fn digest_and_reset(&self) -> Result<Vec<u8>, SdkError> {
        Ok(self
            .0
            .lock()
            .map_err(|_| SdkError::InvalidInput)?
            .digest_and_reset()
            .to_vec())
    }
}

fn application_message(message: &[u8]) -> Result<SigningPayload<'_>, SdkError> {
    if message.len() > MAX_MESSAGE_LEN {
        return Err(SdkError::InputTooLarge);
    }
    Ok(SigningPayload::ApplicationMessage(message))
}

fn map_signing_error(error: CoreError) -> SdkError {
    match error {
        CoreError::Randomness => SdkError::Randomness,
        _ => SdkError::Signature,
    }
}

#[derive(uniffi::Enum)]
pub enum PlatformKeyPurpose {
    StadeVaultBinding,
    StadeOnionProtection,
    WaultOnionProtection,
}

impl From<PlatformKeyPurpose> for stade_core::identity_store::PlatformKeyPurpose {
    fn from(purpose: PlatformKeyPurpose) -> Self {
        match purpose {
            PlatformKeyPurpose::StadeVaultBinding => Self::StadeVaultBinding,
            PlatformKeyPurpose::StadeOnionProtection => Self::StadeOnionProtection,
            PlatformKeyPurpose::WaultOnionProtection => Self::WaultOnionProtection,
        }
    }
}

#[uniffi::export]
pub fn platform_binding_key(
    purpose: PlatformKeyPurpose,
    provision: bool,
) -> Result<Vec<u8>, SdkError> {
    Ok(stade_core::identity_store::platform_binding_key(purpose.into(), provision)?.to_vec())
}

#[uniffi::export]
pub fn delete_platform_binding_key(purpose: PlatformKeyPurpose) -> Result<(), SdkError> {
    Ok(stade_core::identity_store::delete_platform_binding_key(
        purpose.into(),
    )?)
}
