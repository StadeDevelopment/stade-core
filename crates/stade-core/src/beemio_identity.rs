use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::{CoreError, LegacyMlDsa65, random_array};

const PREFIX: &[u8; 4] = b"BID2";
const DOMAIN: &[u8] = b"beemio-v1/opaque-identity/v2";
const PUBLIC_LEN: usize = 32 + 1952;
const EXPANDED_LEN: usize = 4032;
const PRIVATE_LEN: usize = 32 + EXPANDED_LEN;
const NONCE_LEN: usize = 24;
const CIPHERTEXT_LEN: usize = PRIVATE_LEN + 16;

pub struct BeemioIdentity {
    ed: SigningKey,
    ml: LegacyMlDsa65,
    public: Vec<u8>,
}

impl BeemioIdentity {
    pub fn generate() -> Result<Self, CoreError> {
        let ed = random_array::<32>()?;
        let ml = crate::compatibility::beemio_v1_generate_ml_dsa_65()?;
        let public = [
            crate::compatibility::ed25519_public(&ed).as_slice(),
            &ml.public,
        ]
        .concat();
        Self::from_parts(&ed, &ml.private, &public)
    }

    pub fn import_legacy_record(record: &[u8]) -> Result<Self, CoreError> {
        const ED_PREFIX: [u8; 2] = 32u16.to_be_bytes();
        const ML_PREFIX: [u8; 2] = (EXPANDED_LEN as u16).to_be_bytes();
        if record.len() != 4 + PRIVATE_LEN + PUBLIC_LEN
            || record[..2] != ED_PREFIX
            || record[34..36] != ML_PREFIX
        {
            return Err(CoreError::InvalidLegacyKey);
        }
        let public = &record[36 + EXPANDED_LEN..];
        Self::from_parts(
            record[2..34]
                .try_into()
                .map_err(|_| CoreError::InvalidLegacyKey)?,
            &record[36..36 + EXPANDED_LEN],
            public,
        )
    }

    fn from_parts(ed: &[u8; 32], ml: &[u8], public: &[u8]) -> Result<Self, CoreError> {
        if public.len() != PUBLIC_LEN
            || !bool::from(crate::compatibility::ed25519_public(ed).ct_eq(&public[..32]))
        {
            return Err(CoreError::InvalidLegacyKey);
        }
        let signer = LegacyMlDsa65::import_from_authenticated_storage(ml, &public[32..])?;
        Ok(Self {
            ed: SigningKey::from_bytes(ed),
            ml: signer,
            public: public.to_vec(),
        })
    }

    pub fn public(&self) -> &[u8] {
        &self.public
    }

    pub fn sign_v1(&self, transcript: &[u8]) -> Result<Vec<u8>, CoreError> {
        let ed = self.ed.sign(transcript).to_bytes();
        let ml = self.ml.sign(transcript)?;
        Ok([ed.as_slice(), &ml].concat())
    }

    pub fn seal(&self, key: &[u8; 32]) -> Result<Vec<u8>, CoreError> {
        let cipher = storage_cipher(key)?;
        let nonce = random_array::<NONCE_LEN>()?;
        let mut plaintext = Zeroizing::new(Vec::with_capacity(PRIVATE_LEN));
        plaintext.extend_from_slice(self.ed.as_bytes());
        self.ml.append_expanded(&mut plaintext);
        let header = [PREFIX.as_slice(), self.public()].concat();
        let aad = [DOMAIN, &header].concat();
        let ciphertext = cipher
            .encrypt(
                &XNonce::from(*nonce),
                Payload {
                    msg: &plaintext,
                    aad: &aad,
                },
            )
            .map_err(|_| CoreError::Encryption)?;
        Ok([&header, nonce.as_slice(), &ciphertext].concat())
    }

    pub fn open(record: &[u8], key: &[u8; 32]) -> Result<Self, CoreError> {
        const HEADER: usize = 4 + PUBLIC_LEN;
        if record.len() != HEADER + NONCE_LEN + CIPHERTEXT_LEN || !record.starts_with(PREFIX) {
            return Err(CoreError::Malformed);
        }
        let nonce: [u8; NONCE_LEN] = record[HEADER..HEADER + NONCE_LEN]
            .try_into()
            .map_err(|_| CoreError::Malformed)?;
        let aad = [DOMAIN, &record[..HEADER]].concat();
        let plaintext = Zeroizing::new(
            storage_cipher(key)?
                .decrypt(
                    &XNonce::from(nonce),
                    Payload {
                        msg: &record[HEADER + NONCE_LEN..],
                        aad: &aad,
                    },
                )
                .map_err(|_| CoreError::Decryption)?,
        );
        let ed = plaintext[..32]
            .try_into()
            .map_err(|_| CoreError::Malformed)?;
        Self::from_parts(ed, &plaintext[32..], &record[4..HEADER])
    }
}

fn storage_cipher(key: &[u8; 32]) -> Result<XChaCha20Poly1305, CoreError> {
    if bool::from(key.ct_eq(&[0u8; 32])) {
        return Err(CoreError::InvalidKey);
    }
    Ok(XChaCha20Poly1305::new(&Key::from(*key)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opaque_storage_detects_wrong_wrapping_key_and_public_tampering() {
        let identity = BeemioIdentity::generate().unwrap();
        let key = [3; 32];
        let record = identity.seal(&key).unwrap();
        assert_ne!(record, identity.seal(&key).unwrap());
        assert!(identity.seal(&[0; 32]).is_err());
        assert!(BeemioIdentity::open(&record, &[6; 32]).is_err());
        let opened = BeemioIdentity::open(&record, &key).unwrap();
        assert_eq!(opened.public(), identity.public());
        assert_eq!(
            opened.sign_v1(b"transcript").unwrap(),
            identity.sign_v1(b"transcript").unwrap()
        );
        let mut tampered = record;
        tampered[14] ^= 1;
        assert!(BeemioIdentity::open(&tampered, &key).is_err());
    }
}
