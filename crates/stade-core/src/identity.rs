use ed25519_dalek::Signer as _;
use ml_dsa::{KeyExport, KeyInit, MlDsa65};
use zeroize::Zeroizing;

use crate::blake2b_256;
use crate::error::CoreError;
use crate::id::StaDeskId;
use crate::primitives::{KeySchedule, random_array};
use crate::wire::{Reader, Writer};

pub(crate) const ED25519_PUBLIC_LEN: usize = 32;
pub(crate) const ED25519_SIGNATURE_LEN: usize = 64;
pub(crate) const MLDSA65_PUBLIC_LEN: usize = 1952;
pub(crate) const MLDSA65_SIGNATURE_LEN: usize = 3309;
pub const PUBLIC_IDENTITY_LEN: usize = ED25519_PUBLIC_LEN + MLDSA65_PUBLIC_LEN;
pub const DUAL_SIGNATURE_LEN: usize = ED25519_SIGNATURE_LEN + MLDSA65_SIGNATURE_LEN;
const SECRET_SEEDS_LEN: usize = 64;

pub enum SigningPayload<'a> {
    ApplicationMessage(&'a [u8]),
    StaDeskServerOwnership {
        server_fingerprint: &'a [u8; 32],
        challenge: &'a [u8; 32],
    },
}

impl SigningPayload<'_> {
    fn encode(self) -> Result<Vec<u8>, CoreError> {
        match self {
            Self::ApplicationMessage(message) => {
                let length = u32::try_from(message.len()).map_err(|_| CoreError::Malformed)?;
                let mut encoded = b"stade-core-application-signature-v2\0".to_vec();
                encoded.extend_from_slice(&length.to_be_bytes());
                encoded.extend_from_slice(message);
                Ok(encoded)
            }
            Self::StaDeskServerOwnership {
                server_fingerprint,
                challenge,
            } => {
                let mut encoded = b"stadesk-register-v1\0".to_vec();
                encoded.extend_from_slice(server_fingerprint);
                encoded.extend_from_slice(challenge);
                Ok(encoded)
            }
        }
    }
}

pub struct Identity {
    ed25519: ed25519_dalek::SigningKey,
    mldsa: ml_dsa::SigningKey<MlDsa65>,
    public: PublicIdentity,
}

impl Identity {
    pub fn generate() -> Result<Self, CoreError> {
        Ok(Self::from_secret_seeds(
            &*random_array::<SECRET_SEEDS_LEN>()?
        ))
    }

    pub fn from_secret_seeds(seeds: &[u8; SECRET_SEEDS_LEN]) -> Self {
        let mut ed25519_seed = Zeroizing::new([0u8; 32]);
        ed25519_seed.copy_from_slice(&seeds[..32]);
        let mut mldsa_seed = Zeroizing::new([0u8; 32]);
        mldsa_seed.copy_from_slice(&seeds[32..]);
        let ed25519 = ed25519_dalek::SigningKey::from_bytes(&ed25519_seed);
        let mldsa = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from(*mldsa_seed));
        let public = PublicIdentity::from_keys(
            ed25519.verifying_key(),
            ml_dsa::signature::Keypair::verifying_key(&mldsa),
        );
        Self {
            ed25519,
            mldsa,
            public,
        }
    }

    pub(crate) fn secret_seeds(&self) -> Zeroizing<[u8; SECRET_SEEDS_LEN]> {
        let mut out = Zeroizing::new([0u8; SECRET_SEEDS_LEN]);
        out[..32].copy_from_slice(self.ed25519.as_bytes());
        out[32..].copy_from_slice(self.mldsa.as_seed().as_slice());
        out
    }

    pub fn viewer_pin_store_tag(&self, payload: &[u8]) -> [u8; 32] {
        let schedule =
            KeySchedule::extract(b"stadesk.viewer-pin-store.v1", self.ed25519.as_bytes());
        *schedule.expand_key(&blake2b_256(payload))
    }

    pub fn public(&self) -> &PublicIdentity {
        &self.public
    }

    pub fn id(&self) -> StaDeskId {
        self.public.id
    }

    pub fn sign_for(&self, payload: SigningPayload<'_>) -> Result<Vec<u8>, CoreError> {
        let hedge = matches!(payload, SigningPayload::ApplicationMessage(_));
        let bytes = payload.encode()?;
        self.sign_with_mode(&bytes, hedge)
    }

    pub(crate) fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.sign_with_mode(message, false)
    }

    fn sign_with_mode(&self, message: &[u8], hedge: bool) -> Result<Vec<u8>, CoreError> {
        let classical = self.ed25519.sign(message);
        let post_quantum = if hedge {
            self.mldsa
                .expanded_key()
                .sign_randomized(message, b"", &mut getrandom::SysRng)
        } else {
            self.mldsa.try_sign(message)
        }
        .map_err(|_| CoreError::BadSignature)?;
        let mut writer = Writer::with_capacity(DUAL_SIGNATURE_LEN);
        writer
            .bytes(&classical.to_bytes())
            .bytes(post_quantum.encode().as_slice());
        Ok(writer.finish())
    }
}

#[derive(Clone)]
pub struct PublicIdentity {
    ed25519: ed25519_dalek::VerifyingKey,
    mldsa: ml_dsa::VerifyingKey<MlDsa65>,
    encoded: Vec<u8>,
    id: StaDeskId,
}

impl PublicIdentity {
    fn from_keys(
        ed25519: ed25519_dalek::VerifyingKey,
        mldsa: ml_dsa::VerifyingKey<MlDsa65>,
    ) -> Self {
        let mldsa_bytes = mldsa.to_bytes();
        let mut writer = Writer::with_capacity(PUBLIC_IDENTITY_LEN);
        writer
            .bytes(ed25519.as_bytes())
            .bytes(mldsa_bytes.as_slice());
        let id = StaDeskId::derive(ed25519.as_bytes(), mldsa_bytes.as_slice());
        Self {
            ed25519,
            mldsa,
            encoded: writer.finish(),
            id,
        }
    }

    pub fn decode(input: &[u8]) -> Result<Self, CoreError> {
        let mut reader = Reader::new(input);
        let ed25519_bytes = reader.array::<ED25519_PUBLIC_LEN>()?;
        let mldsa_bytes = reader.slice(MLDSA65_PUBLIC_LEN)?;
        reader.finish()?;
        let ed25519 = ed25519_dalek::VerifyingKey::from_bytes(&ed25519_bytes)
            .map_err(|_| CoreError::InvalidKey)?;
        if ed25519.is_weak() {
            return Err(CoreError::InvalidKey);
        }
        let mldsa = ml_dsa::VerifyingKey::<MlDsa65>::new_from_slice(mldsa_bytes)
            .map_err(|_| CoreError::InvalidKey)?;
        Ok(Self::from_keys(ed25519, mldsa))
    }

    pub fn encode(&self) -> &[u8] {
        &self.encoded
    }

    pub fn id(&self) -> StaDeskId {
        self.id
    }

    pub fn verify_for(
        &self,
        payload: SigningPayload<'_>,
        signature: &[u8],
    ) -> Result<(), CoreError> {
        self.verify(&payload.encode()?, signature)
    }

    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), CoreError> {
        let mut reader = Reader::new(signature);
        let classical_bytes = reader.array::<ED25519_SIGNATURE_LEN>()?;
        let post_quantum_bytes = reader.slice(MLDSA65_SIGNATURE_LEN)?;
        reader.finish()?;
        let classical = ed25519_dalek::Signature::from_bytes(&classical_bytes);
        let post_quantum = ml_dsa::Signature::<MlDsa65>::try_from(post_quantum_bytes)
            .map_err(|_| CoreError::BadSignature)?;
        let classical_ok = self.ed25519.verify_strict(message, &classical).is_ok();
        let post_quantum_ok =
            ml_dsa::signature::Verifier::verify(&self.mldsa, message, &post_quantum).is_ok();
        if classical_ok && post_quantum_ok {
            Ok(())
        } else {
            Err(CoreError::BadSignature)
        }
    }
}

impl PartialEq for PublicIdentity {
    fn eq(&self, other: &Self) -> bool {
        self.encoded == other.encoded
    }
}

impl Eq for PublicIdentity {}

impl std::fmt::Debug for PublicIdentity {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PublicIdentity")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn application_signatures_are_hedged_and_interoperable() {
        let identity = Identity::from_secret_seeds(&[7; 64]);
        let payload = || SigningPayload::ApplicationMessage(b"synthetic app message");
        let first = identity.sign_for(payload()).unwrap();
        let second = identity.sign_for(payload()).unwrap();
        assert_ne!(first, second);
        identity.public().verify_for(payload(), &first).unwrap();
        identity.public().verify_for(payload(), &second).unwrap();
    }

    #[test]
    fn application_signature_is_not_a_server_ownership_proof() {
        let identity = Identity::from_secret_seeds(&[8; 64]);
        let fingerprint = [3; 32];
        let challenge = [7; 32];
        let ownership = || SigningPayload::StaDeskServerOwnership {
            server_fingerprint: &fingerprint,
            challenge: &challenge,
        };
        let encoded_ownership = ownership().encode().unwrap();
        let signature = identity
            .sign_for(SigningPayload::ApplicationMessage(&encoded_ownership))
            .unwrap();
        assert_eq!(
            identity.public().verify_for(ownership(), &signature),
            Err(CoreError::BadSignature)
        );
        let legacy_proof = identity.sign(&encoded_ownership).unwrap();
        identity
            .public()
            .verify_for(ownership(), &legacy_proof)
            .unwrap();
    }

    #[test]
    fn encoded_sizes_match_declared_wire_constants() {
        let identity = Identity::generate().unwrap();
        assert_eq!(identity.public().encode().len(), PUBLIC_IDENTITY_LEN);
        assert_eq!(identity.sign(b"m").unwrap().len(), DUAL_SIGNATURE_LEN);
    }

    #[test]
    fn identity_restored_from_seeds_has_same_public_keys_and_id() {
        let identity = Identity::generate().unwrap();
        let restored = Identity::from_secret_seeds(&identity.secret_seeds());
        assert_eq!(restored.public(), identity.public());
        assert_eq!(restored.id(), identity.id());
    }

    #[test]
    fn public_identity_round_trips_through_encoding() {
        let identity = Identity::generate().unwrap();
        let decoded = PublicIdentity::decode(identity.public().encode()).unwrap();
        assert_eq!(&decoded, identity.public());
        assert_eq!(decoded.id(), identity.id());
    }

    #[test]
    fn dual_signature_verifies_only_for_signed_message_and_signer() {
        let signer = Identity::generate().unwrap();
        let stranger = Identity::generate().unwrap();
        let signature = signer.sign(b"message").unwrap();
        assert!(signer.public().verify(b"message", &signature).is_ok());
        assert_eq!(
            signer.public().verify(b"other", &signature),
            Err(CoreError::BadSignature)
        );
        assert_eq!(
            stranger.public().verify(b"message", &signature),
            Err(CoreError::BadSignature)
        );
    }

    #[test]
    fn tampering_with_either_half_of_dual_signature_fails_verification() {
        let signer = Identity::generate().unwrap();
        let signature = signer.sign(b"message").unwrap();
        let mut classical_broken = signature.clone();
        classical_broken[0] ^= 1;
        assert!(
            signer
                .public()
                .verify(b"message", &classical_broken)
                .is_err()
        );
        let mut post_quantum_broken = signature.clone();
        post_quantum_broken[ED25519_SIGNATURE_LEN + 100] ^= 1;
        assert!(
            signer
                .public()
                .verify(b"message", &post_quantum_broken)
                .is_err()
        );
        assert!(signer.public().verify(b"message", &signature[1..]).is_err());
    }

    #[test]
    fn decode_rejects_wrong_length_and_weak_ed25519_key() {
        let identity = Identity::generate().unwrap();
        let encoded = identity.public().encode();
        assert_eq!(
            PublicIdentity::decode(&encoded[1..]),
            Err(CoreError::Malformed)
        );
        let mut weak = encoded.to_vec();
        weak[..32].copy_from_slice(&[0u8; 32]);
        weak[0] = 1;
        assert_eq!(PublicIdentity::decode(&weak), Err(CoreError::InvalidKey));
    }
}
