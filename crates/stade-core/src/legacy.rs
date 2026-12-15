use ml_dsa::{KeyExport, KeyInit, MlDsa65, signature::Signer};
use ml_kem::{Decapsulate, DecapsulationKey, MlKem768};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::CoreError;

const ML_DSA_TR_START: usize = 64;
const ML_KEM_PKE_SECRET_LEN: usize = 1152;
const ML_KEM_FIELD_MODULUS: u16 = 3329;
const ML_DSA_SECRET_COEFFICIENTS_START: usize = 128;
const ML_DSA_SECRET_COEFFICIENTS_END: usize = 1536;
const ML_DSA_MAX_PACKED_COEFFICIENT: u8 = 8;
const ML_DSA_IMPORT_CHECK: &[u8] = b"stade-core legacy ML-DSA-65 import\0";

pub struct LegacyMlDsa65 {
    signing_key: ml_dsa::ExpandedSigningKey<MlDsa65>,
    verifying_key: ml_dsa::VerifyingKey<MlDsa65>,
}

impl LegacyMlDsa65 {
    #[allow(deprecated)]
    pub fn import_from_authenticated_storage(
        expanded: &[u8],
        expected_public: &[u8],
    ) -> Result<Self, CoreError> {
        let expected = ml_dsa::VerifyingKey::<MlDsa65>::new_from_slice(expected_public)
            .map_err(|_| CoreError::InvalidLegacyKey)?;
        let encoded = Zeroizing::new(
            ml_dsa::ExpandedSigningKeyBytes::<MlDsa65>::try_from(expanded)
                .map_err(|_| CoreError::InvalidLegacyKey)?,
        );
        let coefficients =
            &encoded[ML_DSA_SECRET_COEFFICIENTS_START..ML_DSA_SECRET_COEFFICIENTS_END];
        let invalid = coefficients.iter().fold(0, |invalid, byte| {
            invalid
                | u8::from(byte & 0x0f > ML_DSA_MAX_PACKED_COEFFICIENT)
                | u8::from(byte >> 4 > ML_DSA_MAX_PACKED_COEFFICIENT)
        });
        if invalid != 0 {
            return Err(CoreError::InvalidLegacyKey);
        }

        let mut digest = Shake256::default();
        digest.update(expected_public);
        let mut expected_tr = [0; 64];
        digest.finalize_xof().read(&mut expected_tr);
        if !bool::from(
            encoded[ML_DSA_TR_START..ML_DSA_SECRET_COEFFICIENTS_START].ct_eq(&expected_tr),
        ) {
            return Err(CoreError::InvalidLegacyKey);
        }

        let signing_key = ml_dsa::ExpandedSigningKey::from_expanded(&encoded);
        if !signing_key.expanded_t0_matches() {
            return Err(CoreError::InvalidLegacyKey);
        }
        if signing_key.verifying_key().to_bytes() != expected.to_bytes() {
            return Err(CoreError::InvalidLegacyKey);
        }

        let imported = Self {
            signing_key,
            verifying_key: expected,
        };
        imported
            .sign(ML_DSA_IMPORT_CHECK)
            .map_err(|_| CoreError::InvalidLegacyKey)?;
        Ok(imported)
    }

    #[allow(deprecated)]
    pub(crate) fn append_expanded(&self, output: &mut Zeroizing<Vec<u8>>) {
        let expanded = Zeroizing::new(self.signing_key.to_expanded());
        output.extend_from_slice(expanded.as_slice());
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, CoreError> {
        let signature = self
            .signing_key
            .try_sign(message)
            .map_err(|_| CoreError::BadSignature)?;
        ml_dsa::signature::Verifier::verify(&self.verifying_key, message, &signature)
            .map_err(|_| CoreError::BadSignature)?;
        Ok(signature.encode().as_slice().to_vec())
    }
}

pub struct LegacyMlKem768 {
    key: DecapsulationKey<MlKem768>,
}

impl LegacyMlKem768 {
    pub(crate) fn import_embedded_public(expanded: &[u8]) -> Result<Self, CoreError> {
        const ML_KEM_768_PUBLIC_LEN: usize = 1184;
        let public = expanded
            .get(ML_KEM_PKE_SECRET_LEN..ML_KEM_PKE_SECRET_LEN + ML_KEM_768_PUBLIC_LEN)
            .ok_or(CoreError::InvalidLegacyKey)?;
        Self::import_from_authenticated_storage(expanded, public)
    }

    #[allow(deprecated)]
    pub fn import_from_authenticated_storage(
        expanded: &[u8],
        expected_public: &[u8],
    ) -> Result<Self, CoreError> {
        let encoded = Zeroizing::new(
            ml_kem::ExpandedDecapsulationKey::<MlKem768>::try_from(expanded)
                .map_err(|_| CoreError::InvalidLegacyKey)?,
        );
        let invalid =
            encoded[..ML_KEM_PKE_SECRET_LEN]
                .chunks_exact(3)
                .fold(false, |invalid, bytes| {
                    let first = u16::from(bytes[0]) | (u16::from(bytes[1] & 0x0f) << 8);
                    let second = u16::from(bytes[1] >> 4) | (u16::from(bytes[2]) << 4);
                    invalid | (first >= ML_KEM_FIELD_MODULUS) | (second >= ML_KEM_FIELD_MODULUS)
                });
        if invalid {
            return Err(CoreError::InvalidLegacyKey);
        }
        let key = DecapsulationKey::<MlKem768>::from_expanded(&encoded)
            .map_err(|_| CoreError::InvalidLegacyKey)?;
        if key.encapsulation_key().to_bytes().as_slice() != expected_public {
            return Err(CoreError::InvalidLegacyKey);
        }
        let seed = crate::primitives::random_array::<32>()?;
        let randomness = Zeroizing::new(ml_kem::B32::from(*seed));
        let (ciphertext, shared) = key
            .encapsulation_key()
            .encapsulate_deterministic(&randomness);
        let calculated = Zeroizing::new(key.decapsulate(&ciphertext));
        let shared = Zeroizing::new(shared);
        if !bool::from(calculated.as_slice().ct_eq(shared.as_slice())) {
            return Err(CoreError::InvalidLegacyKey);
        }
        Ok(Self { key })
    }

    pub fn decapsulate(&self, ciphertext: &[u8]) -> Result<Zeroizing<[u8; 32]>, CoreError> {
        let shared = Zeroizing::new(
            self.key
                .decapsulate_slice(ciphertext)
                .map_err(|_| CoreError::Malformed)?,
        );
        let mut result = Zeroizing::new([0; 32]);
        result.copy_from_slice(shared.as_slice());
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ml_kem::Encapsulate as _;

    #[test]
    #[allow(deprecated)]
    fn expanded_signature_key_preserves_public_identity_and_signature() {
        let seed = ml_dsa::Seed::from([23; 32]);
        let key = ml_dsa::SigningKey::<MlDsa65>::from_seed(&seed);
        let expanded = key.expanded_key().to_expanded();
        let public = key.expanded_key().verifying_key().to_bytes();
        let imported =
            LegacyMlDsa65::import_from_authenticated_storage(&expanded, &public).unwrap();
        let expected = key.try_sign(b"legacy identity").unwrap();
        assert_eq!(
            imported.sign(b"legacy identity").unwrap(),
            expected.encode().as_slice()
        );
        assert!(
            LegacyMlDsa65::import_from_authenticated_storage(&expanded[..128], &public).is_err()
        );
        let different = ml_dsa::SigningKey::<MlDsa65>::from_seed(&ml_dsa::Seed::from([24; 32]));
        let different_public = different.expanded_key().verifying_key().to_bytes();
        assert!(
            LegacyMlDsa65::import_from_authenticated_storage(&expanded, &different_public).is_err()
        );
    }

    #[test]
    #[allow(deprecated)]
    fn expanded_encapsulation_key_preserves_the_existing_key_pair() {
        use ml_kem::ExpandedKeyEncoding as _;

        let key = DecapsulationKey::<MlKem768>::from_seed(ml_kem::Seed::from([21; 64]));
        let expanded = key.to_expanded_bytes();
        let public = key.encapsulation_key().to_bytes();
        let imported =
            LegacyMlKem768::import_from_authenticated_storage(&expanded, &public).unwrap();
        let (ciphertext, expected) = key.encapsulation_key().encapsulate();
        assert_eq!(
            imported.decapsulate(&ciphertext).unwrap().as_slice(),
            expected.as_slice()
        );
        assert!(
            LegacyMlKem768::import_from_authenticated_storage(&expanded, &public[..32]).is_err()
        );
        assert!(imported.decapsulate(&[]).is_err());
    }
}
