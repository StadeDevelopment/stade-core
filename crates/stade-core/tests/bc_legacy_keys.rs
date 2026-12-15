use stade_core::{CoreError, LegacyMlDsa65, LegacyMlKem768};

#[test]
fn imports_bouncy_castle_signature_key() {
    let key = LegacyMlDsa65::import_from_authenticated_storage(
        include_bytes!("fixtures/mldsa65_expanded_private.bin"),
        include_bytes!("fixtures/mldsa65_public.bin"),
    )
    .unwrap();
    let signature = key.sign(include_bytes!("fixtures/message.bin")).unwrap();
    assert_eq!(
        signature.as_slice(),
        include_bytes!("fixtures/mldsa65_signature_empty_context.bin")
    );
}

#[test]
fn imports_bouncy_castle_encapsulation_key() {
    let key = LegacyMlKem768::import_from_authenticated_storage(
        include_bytes!("fixtures/mlkem768_expanded_private.bin"),
        include_bytes!("fixtures/mlkem768_public.bin"),
    )
    .unwrap();
    let shared = key
        .decapsulate(include_bytes!("fixtures/mlkem768_ciphertext.bin"))
        .unwrap();
    assert_eq!(
        shared.as_slice(),
        include_bytes!("fixtures/mlkem768_shared_secret.bin")
    );
}

#[test]
fn rejects_corrupted_signing_key_metadata_and_coefficients() {
    let original = include_bytes!("fixtures/mldsa65_expanded_private.bin");
    let public = include_bytes!("fixtures/mldsa65_public.bin");
    let mut wrong_digest = *original;
    wrong_digest[64] ^= 1;
    let mut noncanonical = *original;
    noncanonical[128] = 0xff;
    for invalid in [&wrong_digest, &noncanonical] {
        assert!(matches!(
            LegacyMlDsa65::import_from_authenticated_storage(invalid, public),
            Err(CoreError::InvalidLegacyKey)
        ));
    }
}

#[test]
fn rejects_corrupted_decapsulation_key_metadata_and_coefficients() {
    let original = include_bytes!("fixtures/mlkem768_expanded_private.bin");
    let public = include_bytes!("fixtures/mlkem768_public.bin");
    let mut wrong_digest = *original;
    wrong_digest[2336] ^= 1;
    let mut noncanonical = *original;
    noncanonical[..3].fill(0xff);
    for invalid in [&wrong_digest, &noncanonical] {
        assert!(matches!(
            LegacyMlKem768::import_from_authenticated_storage(invalid, public),
            Err(CoreError::InvalidLegacyKey)
        ));
    }
}

#[test]
fn rejects_deterministic_and_random_single_bit_t0_corruption() {
    let original = include_bytes!("fixtures/mldsa65_expanded_private.bin");
    let public = include_bytes!("fixtures/mldsa65_public.bin");
    let mut random = [0u8; 128];
    getrandom::fill(&mut random).unwrap();
    let samples = (0..original.len() - 1536)
        .step_by(31)
        .map(|offset| (offset, offset % 8))
        .chain(random.chunks_exact(2).map(|bytes| {
            let sample = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
            (sample % (original.len() - 1536), (sample >> 12) % 8)
        }));
    for (offset, bit) in samples {
        let mut changed = *original;
        changed[1536 + offset] ^= 1 << bit;
        assert!(matches!(
            LegacyMlDsa65::import_from_authenticated_storage(&changed, public),
            Err(CoreError::InvalidLegacyKey)
        ));
    }
}
