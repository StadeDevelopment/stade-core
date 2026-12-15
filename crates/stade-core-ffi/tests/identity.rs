use stade_core_ffi::{SdkError, StadeIdentity, blake2b_256, verify_application_message};

#[test]
fn opaque_identity_checks_both_signatures_and_throws_on_invalid_messages() {
    let identity = StadeIdentity::generate().unwrap();
    let message = b"synthetic application payload".to_vec();
    let public = identity.public_identity();
    let signature = identity.sign_application_message(message.clone()).unwrap();
    verify_application_message(public.clone(), message, signature.clone()).unwrap();
    assert!(matches!(
        verify_application_message(public, b"other payload".to_vec(), signature),
        Err(SdkError::BadSignature)
    ));
}

#[test]
fn reports_size_and_format_errors() {
    assert!(matches!(
        verify_application_message(Vec::new(), Vec::new(), Vec::new()),
        Err(SdkError::InvalidInput)
    ));
    assert!(matches!(
        blake2b_256(vec![0; 1024 * 1024 + 1]),
        Err(SdkError::InputTooLarge)
    ));
}

#[test]
fn authenticated_envelope_round_trips_identity_and_rejects_tampering() {
    let identity = StadeIdentity::generate().unwrap();
    let key = vec![19; 32];
    let context = b"synthetic slot".to_vec();
    let digest = blake2b_256(identity.public_identity()).unwrap();
    let record = identity
        .export_encrypted_record(key.clone(), context.clone())
        .unwrap();
    let open = |data, key, context, digest| {
        StadeIdentity::open_encrypted_record(data, key, context, digest)
    };
    let restored = open(record.clone(), key.clone(), context.clone(), digest.clone()).unwrap();
    assert_eq!(restored.public_identity(), identity.public_identity());
    assert_ne!(
        identity
            .export_encrypted_record(key.clone(), context.clone())
            .unwrap(),
        record
    );
    for (wrong_key, wrong_context, wrong_digest) in [
        (vec![20; 32], context.clone(), digest.clone()),
        (key.clone(), b"another slot".to_vec(), digest.clone()),
        (key.clone(), context.clone(), vec![29; 32]),
    ] {
        assert!(matches!(
            open(record.clone(), wrong_key, wrong_context, wrong_digest),
            Err(SdkError::InvalidStoredIdentity)
        ));
    }
    for offset in [0, 1, record.len() - 1] {
        let mut changed = record.clone();
        changed[offset] ^= 1;
        assert!(matches!(
            open(changed, key.clone(), context.clone(), digest.clone()),
            Err(SdkError::InvalidStoredIdentity)
        ));
    }
    assert!(matches!(
        open(record.clone(), vec![0; 32], context.clone(), digest.clone()),
        Err(SdkError::InvalidInput)
    ));
    assert!(matches!(
        identity.export_encrypted_record(vec![0; 32], context),
        Err(SdkError::InvalidInput)
    ));
}

#[test]
fn v1_records_require_explicit_migration_and_cannot_be_replayed_as_v2() {
    use chacha20poly1305::aead::{Aead, Payload};
    use chacha20poly1305::{KeyInit, XChaCha20Poly1305, XNonce};
    use stade_core_ffi::migrate_identity_record_v1;

    let key = vec![11; 32];
    let nonce = [13; 24];
    let context = b"migration slot".to_vec();
    let old = XChaCha20Poly1305::new_from_slice(&key)
        .unwrap()
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &[27; 64],
                aad: b"dev.stade.core.identity.envelope.v1",
            },
        )
        .unwrap();
    let record = [vec![1], nonce.to_vec(), old].concat();
    let migrated =
        migrate_identity_record_v1(record.clone(), key.clone(), context.clone()).unwrap();
    assert!(matches!(
        StadeIdentity::open_encrypted_record(
            record,
            key.clone(),
            context.clone(),
            migrated.public_digest.clone()
        ),
        Err(SdkError::InvalidStoredIdentity)
    ));
    assert!(matches!(
        migrate_identity_record_v1(
            migrated.encrypted_record.clone(),
            key.clone(),
            context.clone()
        ),
        Err(SdkError::InvalidStoredIdentity)
    ));
    let restored = StadeIdentity::open_encrypted_record(
        migrated.encrypted_record,
        key,
        context,
        migrated.public_digest,
    )
    .unwrap();
    assert_eq!(
        restored.public_identity(),
        stade_core::Identity::from_secret_seeds(&[27; 64])
            .public()
            .encode()
    );
}
