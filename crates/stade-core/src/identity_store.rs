use crate::Identity;

#[derive(Debug, thiserror::Error)]
pub enum IdentityStorageError {
    #[error("invalid input")]
    InvalidInput,
    #[error("randomness unavailable")]
    Randomness,
    #[error("platform identity storage unavailable")]
    StorageUnavailable,
    #[error("Keychain returned OSStatus {status}")]
    KeychainStatus { status: i32 },
    #[error("stored identity not found")]
    StoredIdentityNotFound,
    #[error("stored identity is invalid")]
    InvalidStoredIdentity,
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple {
    use crate::{Identity, blake2b_256};
    #[cfg(target_os = "macos")]
    use security_framework::os::macos::passwords::find_generic_password;
    use security_framework::passwords::{
        PasswordOptions, delete_generic_password_options, generic_password,
        set_generic_password_options,
    };
    use std::fmt::Write;
    use zeroize::Zeroizing;

    use super::IdentityStorageError;

    const SERVICE: &str = "dev.stade.core.identity.v1";
    const VERSION: u8 = 1;

    fn storage_id(identity: &Identity) -> String {
        let mut text = String::with_capacity(64);
        for byte in blake2b_256(identity.public().encode()) {
            let _ = write!(text, "{byte:02x}");
        }
        text
    }

    fn legacy_options(id: &str) -> PasswordOptions {
        let mut options = PasswordOptions::new_generic_password(SERVICE, id);
        options.set_access_synchronized(Some(false));
        options
    }

    fn options(id: &str) -> PasswordOptions {
        #[cfg(target_os = "macos")]
        {
            let mut options = legacy_options(id);
            options.use_protected_keychain();
            options
        }
        #[cfg(target_os = "ios")]
        legacy_options(id)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn migrate_legacy(id: &str) -> Result<Identity, IdentityStorageError> {
        migrate_at(id, |_| {})
    }

    #[cfg(target_os = "macos")]
    fn migrate_at(id: &str, observe: impl Fn(&str)) -> Result<Identity, IdentityStorageError> {
        validate_id(id)?;
        let (record, item) = match find_generic_password(None, SERVICE, id).map_err(storage_error) {
            Err(IdentityStorageError::StoredIdentityNotFound) => return open(id),
            result => result?,
        };
        let identity = decode_record(id, record.as_ref())?;
        drop(record);
        finish_migration(
            &identity,
            || open(id),
            || {
                observe("before_write");
                stade_keychain_add::add_protected_password(
                    SERVICE,
                    id,
                    encode_record(&identity).as_slice(),
                    record_protection()?,
                )
                .map_err(|status| {
                    storage_error(security_framework::base::Error::from_code(status))
                })?;
                observe("after_write");
                Ok(())
            },
            || {
                observe("before_delete");
                item.delete();
                observe("after_delete");
                match find_generic_password(None, SERVICE, id).map_err(storage_error) {
                    Err(IdentityStorageError::StoredIdentityNotFound) => Ok(()),
                    Ok(_) => Err(IdentityStorageError::StorageUnavailable),
                    Err(error) => Err(error),
                }
            },
        )
    }

    #[cfg(target_os = "macos")]
    fn finish_migration(
        identity: &Identity,
        read: impl Fn() -> Result<Identity, IdentityStorageError>,
        create: impl FnOnce() -> Result<(), IdentityStorageError>,
        delete_legacy: impl FnOnce() -> Result<(), IdentityStorageError>,
    ) -> Result<Identity, IdentityStorageError> {
        use subtle::ConstantTimeEq;

        let verify = |saved: Identity| {
            if saved
                .secret_seeds()
                .as_ref()
                .ct_eq(identity.secret_seeds().as_ref())
                .into()
            {
                Ok(saved)
            } else {
                Err(IdentityStorageError::InvalidStoredIdentity)
            }
        };
        match read() {
            Err(IdentityStorageError::StoredIdentityNotFound) => {
                create()?;
                verify(read()?)?;
            }
            result => {
                verify(result?)?;
            }
        }
        match delete_legacy() {
            Ok(()) | Err(IdentityStorageError::StoredIdentityNotFound) => {}
            Err(error) => return Err(error),
        }
        verify(read()?)
    }

    fn record_protection()
    -> Result<security_framework::access_control::SecAccessControl, IdentityStorageError> {
        use security_framework::access_control::{ProtectionMode, SecAccessControl};
        SecAccessControl::create_with_protection(
            Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
            0,
        )
        .map_err(storage_error)
    }

    fn encode_record(identity: &Identity) -> Zeroizing<[u8; 65]> {
        let seeds = identity.secret_seeds();
        let mut record = Zeroizing::new([0u8; 65]);
        record[0] = VERSION;
        record[1..].copy_from_slice(seeds.as_slice());
        record
    }

    fn save_record(
        identity: &Identity,
        mut entry: PasswordOptions,
    ) -> Result<(), IdentityStorageError> {
        entry.set_access_control(record_protection()?);
        set_generic_password_options(encode_record(identity).as_slice(), entry)
            .map_err(storage_error)
    }

    pub(super) fn save(identity: &Identity) -> Result<String, IdentityStorageError> {
        let id = storage_id(identity);
        save_record(identity, options(&id))?;
        Ok(id)
    }

    #[cfg(target_os = "macos")]
    fn stadesk_slot(slot: &str) -> Result<PasswordOptions, IdentityStorageError> {
        validate_id(slot)?;
        let mut options = PasswordOptions::new_generic_password("dev.stadesk.identity.v1", slot);
        options.set_access_synchronized(Some(false));
        options.use_protected_keychain();
        Ok(options)
    }

    #[cfg(target_os = "macos")]
    pub(super) fn save_stadesk_slot(
        slot: &str,
        identity: &Identity,
    ) -> Result<(), IdentityStorageError> {
        match open_stadesk_slot(slot) {
            Ok(saved) if saved.public() == identity.public() => Ok(()),
            Ok(_) => Err(IdentityStorageError::InvalidStoredIdentity),
            Err(IdentityStorageError::StoredIdentityNotFound) => {
                save_record(identity, stadesk_slot(slot)?)
            }
            Err(error) => Err(error),
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn open_stadesk_slot(slot: &str) -> Result<Identity, IdentityStorageError> {
        let record = Zeroizing::new(generic_password(stadesk_slot(slot)?).map_err(storage_error)?);
        decode_versioned_record(&record)
    }

    #[cfg(target_os = "macos")]
    fn platform_key_options(service: &str) -> PasswordOptions {
        let mut options = PasswordOptions::new_generic_password(service, "binding-key-v1");
        options.set_access_synchronized(Some(false));
        options.use_protected_keychain();
        options
    }

    #[cfg(target_os = "macos")]
    fn read_platform_key(service: &str) -> Result<Zeroizing<[u8; 32]>, IdentityStorageError> {
        let record =
            Zeroizing::new(generic_password(platform_key_options(service)).map_err(storage_error)?);
        let key: [u8; 32] = record
            .as_slice()
            .try_into()
            .map_err(|_| IdentityStorageError::InvalidStoredIdentity)?;
        Ok(Zeroizing::new(key))
    }

    #[cfg(target_os = "macos")]
    pub(super) fn platform_key(
        service: &str,
        provision: bool,
    ) -> Result<Zeroizing<[u8; 32]>, IdentityStorageError> {
        use security_framework::access_control::{ProtectionMode, SecAccessControl};
        match read_platform_key(service) {
            Err(IdentityStorageError::StoredIdentityNotFound) if provision => {
                let key =
                    crate::random_array::<32>().map_err(|_| IdentityStorageError::Randomness)?;
                let protection = SecAccessControl::create_with_protection(
                    Some(ProtectionMode::AccessibleWhenUnlockedThisDeviceOnly),
                    0,
                )
                .map_err(storage_error)?;
                let mut entry = platform_key_options(service);
                entry.set_access_control(protection);
                set_generic_password_options(key.as_slice(), entry).map_err(storage_error)?;
                let stored = read_platform_key(service)?;
                if stored.as_slice() != key.as_slice() {
                    return Err(IdentityStorageError::InvalidStoredIdentity);
                }
                Ok(stored)
            }
            result => result,
        }
    }

    #[cfg(target_os = "macos")]
    pub(super) fn delete_platform_key(service: &str) -> Result<(), IdentityStorageError> {
        match delete_generic_password_options(platform_key_options(service)).map_err(storage_error)
        {
            Err(IdentityStorageError::StoredIdentityNotFound) => Ok(()),
            result => result,
        }
    }

    fn validate_id(id: &str) -> Result<(), IdentityStorageError> {
        if id.len() != 64
            || !id
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        {
            return Err(IdentityStorageError::InvalidInput);
        }
        Ok(())
    }

    pub(super) fn open(id: &str) -> Result<Identity, IdentityStorageError> {
        validate_id(id)?;
        let record = Zeroizing::new(generic_password(options(id)).map_err(storage_error)?);
        decode_record(id, &record)
    }

    pub(super) fn delete(identity: &Identity) -> Result<(), IdentityStorageError> {
        delete_generic_password_options(options(&storage_id(identity))).map_err(storage_error)
    }

    fn storage_error(error: security_framework::base::Error) -> IdentityStorageError {
        if error.code() == -25300 {
            IdentityStorageError::StoredIdentityNotFound
        } else {
            IdentityStorageError::KeychainStatus {
                status: error.code(),
            }
        }
    }

    fn decode_record(id: &str, record: &[u8]) -> Result<Identity, IdentityStorageError> {
        let identity = decode_versioned_record(record)?;
        if storage_id(&identity) != id {
            return Err(IdentityStorageError::InvalidStoredIdentity);
        }
        Ok(identity)
    }

    fn decode_versioned_record(record: &[u8]) -> Result<Identity, IdentityStorageError> {
        let (version, seeds) = record
            .split_first()
            .ok_or(IdentityStorageError::InvalidStoredIdentity)?;
        if *version != VERSION {
            return Err(IdentityStorageError::InvalidStoredIdentity);
        }
        let seeds = seeds
            .try_into()
            .map_err(|_| IdentityStorageError::InvalidStoredIdentity)?;
        Ok(Identity::from_secret_seeds(seeds))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[cfg(target_os = "macos")]
        mod process_tests {
            include!("identity_store_process_tests.rs");
        }

        #[test]
        fn rejects_wrong_record_versions_and_public_identifiers() {
            let secret = [3; 64];
            let identity = Identity::from_secret_seeds(&secret);
            let mut record = [VERSION; 65];
            record[1..].copy_from_slice(&secret);
            let id = storage_id(&identity);
            assert_eq!(decode_record(&id, &record).unwrap().id(), identity.id());
            assert!(decode_record(&"0".repeat(64), &record).is_err());
            record[0] += 1;
            assert!(decode_record(&id, &record).is_err());
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn migration_leaves_legacy_on_write_readback_and_conflict_failures() {
            let identity = Identity::from_secret_seeds(&[1; 64]);
            let missing = || Err(IdentityStorageError::StoredIdentityNotFound);
            let deny_delete = || panic!("legacy delete before target verification");
            let failure = finish_migration(
                &identity,
                missing,
                || Err(IdentityStorageError::KeychainStatus { status: -50 }),
                deny_delete,
            );
            assert!(matches!(
                failure,
                Err(IdentityStorageError::KeychainStatus { status: -50 })
            ));
            let failure = finish_migration(&identity, missing, || Ok(()), deny_delete);
            assert!(matches!(
                failure,
                Err(IdentityStorageError::StoredIdentityNotFound)
            ));
            let failure = finish_migration(
                &identity,
                || Ok(Identity::from_secret_seeds(&[2; 64])),
                || panic!("existing target must not be overwritten"),
                deny_delete,
            );
            assert!(matches!(
                failure,
                Err(IdentityStorageError::InvalidStoredIdentity)
            ));
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn migration_retries_verified_target_after_delete_failure() {
            let identity = Identity::from_secret_seeds(&[1; 64]);
            let read = || Ok(Identity::from_secret_seeds(&[1; 64]));
            let deny_create = || panic!("existing target must not be overwritten");
            let failure = finish_migration(&identity, read, deny_create, || {
                Err(IdentityStorageError::KeychainStatus { status: -50 })
            });
            assert!(matches!(
                failure,
                Err(IdentityStorageError::KeychainStatus { status: -50 })
            ));
            let restored = finish_migration(&identity, read, deny_create, || Ok(())).unwrap();
            assert_eq!(restored.public(), identity.public());
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn migration_rejects_target_lost_during_legacy_delete() {
            let identity = Identity::from_secret_seeds(&[1; 64]);
            let deleted = std::cell::Cell::new(false);
            let result = finish_migration(
                &identity,
                || {
                    if deleted.get() {
                        Err(IdentityStorageError::StoredIdentityNotFound)
                    } else {
                        Ok(Identity::from_secret_seeds(&[1; 64]))
                    }
                },
                || panic!("existing target must not be overwritten"),
                || {
                    deleted.set(true);
                    Ok(())
                },
            );
            assert!(matches!(
                result,
                Err(IdentityStorageError::StoredIdentityNotFound)
            ));
        }

        #[cfg(target_os = "macos")]
        #[test]
        fn migration_fault_boundaries_leave_a_verified_copy_for_retry() {
            use std::cell::Cell;

            let identity = Identity::from_secret_seeds(&[3; 64]);
            for (boundary, expected) in [
                ("before_write", (true, false)),
                ("after_write", (true, true)),
                ("before_delete", (true, true)),
                ("after_delete", (false, true)),
            ] {
                let legacy = Cell::new(true);
                let protected = Cell::new(false);
                let read = || {
                    if protected.get() {
                        Ok(Identity::from_secret_seeds(&[3; 64]))
                    } else {
                        Err(IdentityStorageError::StoredIdentityNotFound)
                    }
                };
                let fail = || Err(IdentityStorageError::StorageUnavailable);
                let result = finish_migration(
                    &identity,
                    read,
                    || {
                        if boundary == "before_write" {
                            return fail();
                        }
                        protected.set(true);
                        if boundary == "after_write" {
                            return fail();
                        }
                        Ok(())
                    },
                    || {
                        if boundary == "before_delete" {
                            return fail();
                        }
                        legacy.set(false);
                        if boundary == "after_delete" {
                            return fail();
                        }
                        Ok(())
                    },
                );
                assert!(matches!(
                    result,
                    Err(IdentityStorageError::StorageUnavailable)
                ));
                assert_eq!((legacy.get(), protected.get()), expected);
                let recovered = if legacy.get() {
                    finish_migration(
                        &identity,
                        read,
                        || {
                            protected.set(true);
                            Ok(())
                        },
                        || {
                            legacy.set(false);
                            Ok(())
                        },
                    )
                    .unwrap()
                } else {
                    read().unwrap()
                };
                assert!(recovered.secret_seeds().as_slice() == identity.secret_seeds().as_slice());
                assert_eq!((legacy.get(), protected.get()), (false, true));
            }
        }

        #[cfg(target_os = "macos")]
        #[test]
        #[ignore = "requires a signed app with a disposable protected Keychain entry"]
        fn real_macos_legacy_keychain_migration() {
            let identity = Identity::generate().unwrap();
            let id = storage_id(&identity);
            let seeds = identity.secret_seeds();
            let mut record = Zeroizing::new([0u8; 65]);
            record[0] = VERSION;
            record[1..].copy_from_slice(seeds.as_slice());
            set_generic_password_options(&record[..], legacy_options(&id)).unwrap();
            let protected_before_migration = open(&id);
            let migration = migrate_legacy(&id);
            let protected_before_extra_delete = open(&id);
            let legacy_after_migration = find_generic_password(None, SERVICE, &id);
            let retry_after_migration = if migration.is_ok()
                && matches!(&legacy_after_migration, Err(error) if error.code() == -25300)
                && matches!(&protected_before_extra_delete, Ok(saved) if saved.public() == identity.public())
            {
                Some(migrate_legacy(&id).map(|_| ()))
            } else {
                None
            };
            let protected_after_extra_delete = open(&id);
            if let Ok((_, legacy_item)) = find_generic_password(None, SERVICE, &id) {
                legacy_item.delete();
            }
            let _ = delete(&identity);

            let report_identity =
                |phase, result: &Result<Identity, IdentityStorageError>| match result {
                    Ok(saved) if saved.public() == identity.public() => {
                        println!("migration_probe {phase} MATCH");
                    }
                    Ok(_) => println!("migration_probe {phase} IDENTITY_MISMATCH"),
                    Err(error) => println!("migration_probe {phase} {error:?}"),
                };
            report_identity("protected_before_migration", &protected_before_migration);
            report_identity("migration", &migration);
            report_identity(
                "protected_before_extra_delete",
                &protected_before_extra_delete,
            );
            match &legacy_after_migration {
                Ok(_) => println!("migration_probe legacy_after_migration PRESENT"),
                Err(error) => println!(
                    "migration_probe legacy_after_migration {:?}",
                    storage_error(*error)
                ),
            }
            match &retry_after_migration {
                Some(Ok(())) => println!("migration_probe retry_after_migration RETRIED"),
                Some(Err(error)) => println!("migration_probe retry_after_migration {error:?}"),
                None => println!("migration_probe retry_after_migration NOT_ATTEMPTED"),
            }
            report_identity(
                "protected_after_extra_delete",
                &protected_after_extra_delete,
            );

            assert!(matches!(
                protected_before_migration,
                Err(IdentityStorageError::StoredIdentityNotFound)
            ));
            assert!(matches!(migration, Ok(saved) if saved.public() == identity.public()));
            assert!(
                matches!(protected_before_extra_delete, Ok(saved) if saved.public() == identity.public())
            );
            assert!(matches!(legacy_after_migration, Err(error) if error.code() == -25300));
            assert!(matches!(retry_after_migration, Some(Ok(()))));
            assert!(
                matches!(protected_after_extra_delete, Ok(saved) if saved.public() == identity.public())
            );
        }

        #[test]
        #[ignore = "requires access to a disposable Keychain entry"]
        fn real_keychain_round_trip() {
            let identity = Identity::generate().unwrap();
            let id = save(&identity).unwrap();
            let restored = open(&id);
            delete(&identity).unwrap();
            assert_eq!(restored.unwrap().public(), identity.public());
            assert!(matches!(
                open(&id),
                Err(IdentityStorageError::StoredIdentityNotFound)
            ));
        }
    }
}

pub fn save(identity: &Identity) -> Result<String, IdentityStorageError> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    return apple::save(identity);
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _ = identity;
        Err(IdentityStorageError::StorageUnavailable)
    }
}

pub fn open(storage_id: &str) -> Result<Identity, IdentityStorageError> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    return apple::open(storage_id);
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _ = storage_id;
        Err(IdentityStorageError::StorageUnavailable)
    }
}

pub fn migrate_legacy(storage_id: &str) -> Result<Identity, IdentityStorageError> {
    #[cfg(target_os = "macos")]
    return apple::migrate_legacy(storage_id);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = storage_id;
        Err(IdentityStorageError::StorageUnavailable)
    }
}

pub fn delete(identity: &Identity) -> Result<(), IdentityStorageError> {
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    return apple::delete(identity);
    #[cfg(not(any(target_os = "macos", target_os = "ios")))]
    {
        let _ = identity;
        Err(IdentityStorageError::StorageUnavailable)
    }
}

#[cfg(target_os = "macos")]
pub fn open_stadesk_slot(slot: &str) -> Result<Identity, IdentityStorageError> {
    apple::open_stadesk_slot(slot)
}

#[cfg(target_os = "macos")]
pub fn save_stadesk_slot(slot: &str, identity: &Identity) -> Result<(), IdentityStorageError> {
    apple::save_stadesk_slot(slot, identity)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PlatformKeyPurpose {
    StadeVaultBinding,
    StadeOnionProtection,
    WaultOnionProtection,
}

impl PlatformKeyPurpose {
    pub fn service(self) -> &'static str {
        match self {
            Self::StadeVaultBinding => "dev.stade.vault.kek.binding.v1",
            Self::StadeOnionProtection => "dev.stade.tor.onion.binding.v1",
            Self::WaultOnionProtection => "net.wault.tor.onion.binding.v1",
        }
    }
}

pub fn platform_binding_key(
    purpose: PlatformKeyPurpose,
    provision: bool,
) -> Result<zeroize::Zeroizing<[u8; 32]>, IdentityStorageError> {
    #[cfg(target_os = "macos")]
    return apple::platform_key(purpose.service(), provision);
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (purpose, provision);
        Err(IdentityStorageError::StorageUnavailable)
    }
}

pub fn delete_platform_binding_key(
    purpose: PlatformKeyPurpose,
) -> Result<(), IdentityStorageError> {
    #[cfg(target_os = "macos")]
    return apple::delete_platform_key(purpose.service());
    #[cfg(not(target_os = "macos"))]
    {
        let _ = purpose;
        Err(IdentityStorageError::StorageUnavailable)
    }
}

#[cfg(test)]
mod platform_key_tests {
    use super::*;

    #[test]
    fn purposes_use_distinct_product_services() {
        let services = [
            PlatformKeyPurpose::StadeVaultBinding.service(),
            PlatformKeyPurpose::StadeOnionProtection.service(),
            PlatformKeyPurpose::WaultOnionProtection.service(),
        ];
        assert!(services[0].starts_with("dev.stade."));
        assert!(services[1].starts_with("dev.stade."));
        assert!(services[2].starts_with("net.wault."));
        assert_ne!(services[0], services[1]);
        assert_ne!(services[1], services[2]);
    }

    #[test]
    #[cfg(target_os = "macos")]
    #[ignore = "requires a signed binary with Data Protection Keychain access"]
    fn real_platform_binding_key_round_trip() {
        let purpose = PlatformKeyPurpose::WaultOnionProtection;
        delete_platform_binding_key(purpose).unwrap();
        assert!(matches!(
            platform_binding_key(purpose, false),
            Err(IdentityStorageError::StoredIdentityNotFound)
        ));
        let created = platform_binding_key(purpose, true).unwrap();
        let reopened = platform_binding_key(purpose, false).unwrap();
        assert_eq!(created.as_slice(), reopened.as_slice());
        delete_platform_binding_key(purpose).unwrap();
        assert!(matches!(
            platform_binding_key(purpose, false),
            Err(IdentityStorageError::StoredIdentityNotFound)
        ));
    }
}
