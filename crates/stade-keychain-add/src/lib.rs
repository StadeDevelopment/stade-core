#![cfg(target_os = "macos")]

use core_foundation::{
    base::TCFType, boolean::CFBoolean, data::CFData, dictionary::CFDictionary, string::CFString,
};
use security_framework::access_control::SecAccessControl;
use security_framework_sys::{
    base::errSecDuplicateItem,
    item::{
        kSecAttrAccessControl, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecUseDataProtectionKeychain, kSecValueData,
    },
    keychain_item::SecItemAdd,
};

pub fn add_protected_password(
    service: &str,
    account: &str,
    value: &[u8],
    access: SecAccessControl,
) -> Result<(), i32> {
    let query = unsafe {
        CFDictionary::from_CFType_pairs(&[
            (
                CFString::wrap_under_get_rule(kSecClass),
                CFString::wrap_under_get_rule(kSecClassGenericPassword).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrService),
                CFString::new(service).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccount),
                CFString::new(account).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecUseDataProtectionKeychain),
                CFBoolean::from(true).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrSynchronizable),
                CFBoolean::from(false).into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecAttrAccessControl),
                access.into_CFType(),
            ),
            (
                CFString::wrap_under_get_rule(kSecValueData),
                CFData::from_buffer(value).into_CFType(),
            ),
        ])
    };
    match unsafe { SecItemAdd(query.as_concrete_TypeRef(), std::ptr::null_mut()) } {
        0 | errSecDuplicateItem => Ok(()),
        status => Err(status),
    }
}
