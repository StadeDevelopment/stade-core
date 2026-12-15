use crate::{Identity, blake2b_256};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::identity_store::IdentityStorageError;

const VERSION: u8 = 2;
const NONCE_LEN: usize = 24;
const RECORD_LEN: usize = 1 + NONCE_LEN + 64 + 16;
const PURPOSE: &[u8] = b"dev.stade.core.identity.envelope";
const V1_PURPOSE: &[u8] = b"dev.stade.core.identity.envelope.v1";

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305, IdentityStorageError> {
    if key.len() != 32 || key.iter().fold(0, |bits, byte| bits | *byte) == 0 {
        return Err(IdentityStorageError::InvalidInput);
    }
    XChaCha20Poly1305::new_from_slice(key).map_err(|_| IdentityStorageError::InvalidInput)
}

fn associated_data(context: &[u8], digest: &[u8]) -> Result<Vec<u8>, IdentityStorageError> {
    if context.is_empty() || context.len() > 1024 || digest.len() != 32 {
        return Err(IdentityStorageError::InvalidInput);
    }
    let mut aad = Vec::with_capacity(PURPOSE.len() + 3 + context.len() + digest.len());
    aad.extend_from_slice(PURPOSE);
    aad.push(VERSION);
    aad.extend_from_slice(&(context.len() as u16).to_be_bytes());
    aad.extend_from_slice(context);
    aad.extend_from_slice(digest);
    Ok(aad)
}

pub(crate) fn public_digest(identity: &Identity) -> [u8; 32] {
    blake2b_256(identity.public().encode())
}

pub fn seal(
    identity: &Identity,
    wrapping_key: &[u8],
    context: &[u8],
) -> Result<Vec<u8>, IdentityStorageError> {
    let cipher = cipher(wrapping_key)?;
    let aad = associated_data(context, &public_digest(identity))?;
    let mut nonce = [0; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| IdentityStorageError::Randomness)?;
    let seeds = identity.secret_seeds();
    let encrypted = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: seeds.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|_| IdentityStorageError::StorageUnavailable)?;
    let mut record = Vec::with_capacity(RECORD_LEN);
    record.push(VERSION);
    record.extend_from_slice(&nonce);
    record.extend_from_slice(&encrypted);
    Ok(record)
}

pub fn open(
    record: &[u8],
    wrapping_key: &[u8],
    context: &[u8],
    digest: &[u8],
) -> Result<Identity, IdentityStorageError> {
    let aad = associated_data(context, digest)?;
    let identity = decrypt(record, wrapping_key, VERSION, &aad)?;
    if public_digest(&identity).as_slice() != digest {
        return Err(IdentityStorageError::InvalidStoredIdentity);
    }
    Ok(identity)
}

pub fn migrate(
    record: &[u8],
    wrapping_key: &[u8],
    context: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), IdentityStorageError> {
    let identity = decrypt(record, wrapping_key, 1, V1_PURPOSE)?;
    Ok((
        seal(&identity, wrapping_key, context)?,
        public_digest(&identity).to_vec(),
    ))
}

fn decrypt(
    record: &[u8],
    wrapping_key: &[u8],
    version: u8,
    aad: &[u8],
) -> Result<Identity, IdentityStorageError> {
    let cipher = cipher(wrapping_key)?;
    if record.len() != RECORD_LEN || record[0] != version {
        return Err(IdentityStorageError::InvalidStoredIdentity);
    }
    let nonce: [u8; NONCE_LEN] = record[1..1 + NONCE_LEN]
        .try_into()
        .map_err(|_| IdentityStorageError::InvalidStoredIdentity)?;
    let seeds = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(nonce),
                Payload {
                    msg: &record[1 + NONCE_LEN..],
                    aad,
                },
            )
            .map_err(|_| IdentityStorageError::InvalidStoredIdentity)?,
    );
    let seeds = seeds
        .as_slice()
        .try_into()
        .map_err(|_| IdentityStorageError::InvalidStoredIdentity)?;
    Ok(Identity::from_secret_seeds(seeds))
}
