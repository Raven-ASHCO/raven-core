//! The generic-password calls Raven's secret stores make on Apple systems
//! (the identity seed, session and prekey secrets, the chat-history key,
//! Lock v2's items): one name for each, two keychains behind them.
//!
//! **macOS** keeps what it always did: `security-framework`'s
//! `passwords::*`, which are `SecItem*` calls without
//! `kSecUseDataProtectionKeychain`, so they reach the login keychain (the
//! legacy file-based keychain, with its per-program access lists and
//! dialogs; `crate::macos_keychain`). The add-only creates in
//! `identity_store` and `chat_history` go through the legacy
//! `SecKeychain` API itself, which exists on macOS only.
//!
//! **iOS** has only the data-protection keychain, inside the app's own
//! keychain access group. Every item Raven adds there is:
//! - `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: readable while the
//!   phone is locked once it was unlocked after a restart (the node works
//!   while the app runs in the background, a background refresh included),
//!   and never in a backup restored to another device;
//! - `kSecAttrSynchronizable = false`: never in iCloud Keychain.
//!
//! Reads, updates and deletes name the item by service and account; an
//! update changes the value only, so an item keeps the protection it was
//! added with. Errors keep Apple's `OSStatus` (`errSecItemNotFound`
//! -25300, `errSecDuplicateItem` -25299, `errSecInteractionNotAllowed`
//! -25308 while the phone was not unlocked since it started), as the
//! macOS calls give it.
//!
//! **Keep watch (iOS):** a profile that the app and its Keep watch tunnel
//! both open lives in their app group's folder, and its items in one
//! keychain access group both belong to: the app group's identifier,
//! named by [`ACCESS_GROUP_ENV`] before the first call. Every item is then
//! added to that group and looked for in it only. Without the variable an
//! item goes to the program's own default group, as before.

#[cfg(target_os = "macos")]
pub(crate) use security_framework::passwords::{
    delete_generic_password, get_generic_password, set_generic_password,
};

#[cfg(all(test, target_os = "ios"))]
pub(crate) use ios::protection;
#[cfg(target_os = "ios")]
pub(crate) use ios::{
    accounts, add_generic_password, delete_generic_password, get_generic_password,
    set_generic_password,
};
// Keep watch's profile move (`crate::profile_move`): each call names the
// access group it reads or changes, whatever ACCESS_GROUP_ENV says.
#[cfg(target_os = "ios")]
pub(crate) use ios::{accounts_in_any_group, add_in, add_own, delete_in, get_in, groups_of};

/// `RAVEN_KEYCHAIN_ACCESS_GROUP` (iOS): the keychain access group of every
/// item, for a profile that more than one program of the app opens (the
/// app and its Keep watch tunnel: their app group's identifier). Read once
/// per process; an empty value is no group. Read on iOS only.
#[cfg_attr(not(target_os = "ios"), allow(dead_code))]
pub const ACCESS_GROUP_ENV: &str = "RAVEN_KEYCHAIN_ACCESS_GROUP";

/// [`ACCESS_GROUP_ENV`]'s group, if it names one: trimmed, and only of the
/// characters an access group is written with (letters, digits, `.`, `-`,
/// `_`), at most 128 of them. Anything else is no group, so that a mistyped
/// value never reaches the keychain as a part of a query.
#[cfg(any(test, target_os = "ios"))]
pub(crate) fn access_group_from(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    let fits = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    fits.then(|| value.to_owned())
}

/// [`ACCESS_GROUP_ENV`]'s group, if it names one (iOS): where every item is
/// added and looked for.
#[cfg(target_os = "ios")]
pub(crate) fn shared_access_group() -> Option<&'static str> {
    access_group()
}

#[cfg(target_os = "ios")]
fn access_group() -> Option<&'static str> {
    static GROUP: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    GROUP
        .get_or_init(|| access_group_from(std::env::var(ACCESS_GROUP_ENV).ok().as_deref()))
        .as_deref()
}

#[cfg(target_os = "ios")]
mod ios {
    use core_foundation::array::CFArray;
    use core_foundation::base::{CFType, TCFType};
    use core_foundation::boolean::CFBoolean;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;
    use core_foundation_sys::array::CFArrayRef;
    use core_foundation_sys::base::{CFGetTypeID, CFRelease, CFTypeRef};
    use core_foundation_sys::data::CFDataRef;
    use core_foundation_sys::string::CFStringRef;
    use security_framework::base::{Error, Result};
    use security_framework_sys::access_control::kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly;
    use security_framework_sys::base::{
        errSecDuplicateItem, errSecItemNotFound, errSecParam, errSecSuccess,
    };
    use security_framework_sys::item::{
        kSecAttrAccessGroup, kSecAttrAccount, kSecAttrService, kSecAttrSynchronizable, kSecClass,
        kSecClassGenericPassword, kSecMatchLimit, kSecMatchLimitAll, kSecReturnAttributes,
        kSecReturnData, kSecValueData,
    };
    use security_framework_sys::keychain_item::{
        SecItemAdd, SecItemCopyMatching, SecItemDelete, SecItemUpdate,
    };

    // The attribute key itself; security-framework-sys binds only its
    // values (the Security framework is linked already).
    extern "C" {
        static kSecAttrAccessible: CFStringRef;
    }

    fn key(k: CFStringRef) -> CFString {
        // SAFETY: a Security framework constant: a valid, immortal CFString.
        unsafe { CFString::wrap_under_get_rule(k) }
    }

    fn check(status: i32) -> Result<()> {
        if status == errSecSuccess {
            Ok(())
        } else {
            Err(Error::from_code(status))
        }
    }

    /// The items of `service` (of `account`, when given), never a
    /// synchronized one; in the shared access group when there is one
    /// ([`super::ACCESS_GROUP_ENV`]): an add puts the item there, and a
    /// read, an update or a delete finds it there only.
    fn query(service: &str, account: Option<&str>) -> Vec<(CFString, CFType)> {
        let mut q = query_in(service, account);
        if let Some(group) = super::access_group() {
            q.push((
                key(unsafe { kSecAttrAccessGroup }),
                CFString::new(group).into_CFType(),
            ));
        }
        q
    }

    fn query_in(service: &str, account: Option<&str>) -> Vec<(CFString, CFType)> {
        let mut q = vec![
            (
                key(unsafe { kSecClass }),
                key(unsafe { kSecClassGenericPassword }).into_CFType(),
            ),
            (
                key(unsafe { kSecAttrService }),
                CFString::new(service).into_CFType(),
            ),
            (
                key(unsafe { kSecAttrSynchronizable }),
                CFBoolean::false_value().into_CFType(),
            ),
        ];
        if let Some(account) = account {
            q.push((
                key(unsafe { kSecAttrAccount }),
                CFString::new(account).into_CFType(),
            ));
        }
        q
    }

    /// Whether an item of `service` and `account` exists in any access
    /// group this program may read (a query that names no group searches
    /// them all). No value is read.
    fn exists_in_any_group(service: &str, account: &str) -> Result<bool> {
        let mut q = query_in(service, Some(account));
        q.push((
            key(unsafe { kSecReturnAttributes }),
            CFBoolean::true_value().into_CFType(),
        ));
        Ok(match copy_matching(&q)? {
            Some(found) => {
                // SAFETY: a live CF object we own (create rule).
                unsafe { CFRelease(found) };
                true
            }
            None => false,
        })
    }

    /// Runs a copy query: its result as a +1 reference (`None`: no match).
    fn copy_matching(q: &[(CFString, CFType)]) -> Result<Option<CFTypeRef>> {
        let q = CFDictionary::from_CFType_pairs(q);
        let mut found: CFTypeRef = std::ptr::null();
        // SAFETY: a valid dictionary; `found` receives a +1 reference.
        let status = unsafe { SecItemCopyMatching(q.as_concrete_TypeRef(), &mut found) };
        if status == errSecItemNotFound {
            return Ok(None);
        }
        check(status)?;
        Ok((!found.is_null()).then_some(found))
    }

    /// Add-only: `errSecDuplicateItem` when the item exists. With Keep
    /// watch's shared group ([`super::ACCESS_GROUP_ENV`]) also when this
    /// program keeps an item of that name outside the group (made before
    /// the group was set): a new one in the group would be a second key
    /// beside the first (a chat history no longer read). Moving such an
    /// item is Keep watch's profile move (docs/IOS.md 8.2), never an add.
    pub(crate) fn add_generic_password(service: &str, account: &str, value: &[u8]) -> Result<()> {
        if super::access_group().is_some() && exists_in_any_group(service, account)? {
            return Err(Error::from_code(errSecDuplicateItem));
        }
        add_in_group(service, account, value)
    }

    /// The add itself, in the shared group when there is one: an item of
    /// that name outside the group is not looked for (a value that is set
    /// is written before it is read, so the group's copy is the one read).
    fn add_in_group(service: &str, account: &str, value: &[u8]) -> Result<()> {
        let mut attrs = query(service, Some(account));
        attrs.push((
            key(unsafe { kSecAttrAccessible }),
            key(unsafe { kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly }).into_CFType(),
        ));
        attrs.push((
            key(unsafe { kSecValueData }),
            CFData::from_buffer(value).into_CFType(),
        ));
        let attrs = CFDictionary::from_CFType_pairs(&attrs);
        // SAFETY: a valid dictionary; no result is asked for.
        check(unsafe { SecItemAdd(attrs.as_concrete_TypeRef(), std::ptr::null_mut()) })
    }

    /// Add, or update the value of the existing item (its protection
    /// stays the one it was added with). Not add-only: with Keep watch's
    /// group an item of that name outside the group does not stop it (the
    /// value goes to the group, where every read looks).
    pub(crate) fn set_generic_password(service: &str, account: &str, value: &[u8]) -> Result<()> {
        match add_in_group(service, account, value) {
            Err(e) if e.code() == errSecDuplicateItem => {
                let found = CFDictionary::from_CFType_pairs(&query(service, Some(account)));
                let change = CFDictionary::from_CFType_pairs(&[(
                    key(unsafe { kSecValueData }),
                    CFData::from_buffer(value).into_CFType(),
                )]);
                // SAFETY: two valid dictionaries.
                check(unsafe {
                    SecItemUpdate(found.as_concrete_TypeRef(), change.as_concrete_TypeRef())
                })
            }
            other => other,
        }
    }

    /// The item's value; `errSecItemNotFound` when there is none.
    pub(crate) fn get_generic_password(service: &str, account: &str) -> Result<Vec<u8>> {
        let mut q = query(service, Some(account));
        q.push((
            key(unsafe { kSecReturnData }),
            CFBoolean::true_value().into_CFType(),
        ));
        let found = copy_matching(&q)?.ok_or_else(|| Error::from_code(errSecItemNotFound))?;
        // SAFETY: `found` is a live CF object we own (create rule).
        if unsafe { CFGetTypeID(found) } != CFData::type_id() {
            unsafe { CFRelease(found) };
            return Err(Error::from_code(errSecParam));
        }
        let data = unsafe { CFData::wrap_under_create_rule(found as CFDataRef) };
        // An empty value has no byte pointer to read.
        if data.is_empty() {
            return Ok(Vec::new());
        }
        Ok(data.bytes().to_vec())
    }

    /// Removes the item; `errSecItemNotFound` when there is none.
    pub(crate) fn delete_generic_password(service: &str, account: &str) -> Result<()> {
        let q = CFDictionary::from_CFType_pairs(&query(service, Some(account)));
        // SAFETY: a valid dictionary.
        check(unsafe { SecItemDelete(q.as_concrete_TypeRef()) })
    }

    /// The attributes of every item of `service` (of `account`, when
    /// given). No value is read.
    fn attributes(
        service: &str,
        account: Option<&str>,
    ) -> Result<Vec<CFDictionary<CFString, CFType>>> {
        attributes_of(query(service, account))
    }

    /// The attributes of every item `q` finds. No value is read.
    fn attributes_of(
        mut q: Vec<(CFString, CFType)>,
    ) -> Result<Vec<CFDictionary<CFString, CFType>>> {
        q.push((
            key(unsafe { kSecReturnAttributes }),
            CFBoolean::true_value().into_CFType(),
        ));
        q.push((
            key(unsafe { kSecMatchLimit }),
            key(unsafe { kSecMatchLimitAll }).into_CFType(),
        ));
        let Some(found) = copy_matching(&q)? else {
            return Ok(Vec::new());
        };
        // SAFETY: `found` is a live CF object we own (create rule).
        if unsafe { CFGetTypeID(found) } != CFArray::<CFType>::type_id() {
            unsafe { CFRelease(found) };
            return Err(Error::from_code(errSecParam));
        }
        let items: CFArray<CFType> =
            unsafe { CFArray::wrap_under_create_rule(found as CFArrayRef) };
        Ok(items
            .iter()
            .filter_map(|item| item.downcast::<CFDictionary>())
            // SAFETY: a dictionary the array holds (get rule: retained here).
            .map(|d| unsafe {
                CFDictionary::<CFString, CFType>::wrap_under_get_rule(d.as_concrete_TypeRef())
            })
            .collect())
    }

    /// The account of every item of `service` (for erase). Attributes
    /// only: no secret is read.
    pub(crate) fn accounts(service: &str) -> Result<Vec<String>> {
        Ok(strings(&attributes(service, None)?, unsafe {
            kSecAttrAccount
        }))
    }

    /// The string value of attribute `name` of each item that has one.
    fn strings(found: &[CFDictionary<CFString, CFType>], name: CFStringRef) -> Vec<String> {
        found
            .iter()
            .filter_map(|attrs| {
                attrs
                    .find(key(name))
                    .and_then(|v| v.downcast::<CFString>())
                    .map(|s| s.to_string())
            })
            .collect()
    }

    // ── Keep watch's profile move: calls that name their access group ──
    //
    // The move copies each item of a profile from the access group it was
    // made in (the app's own) into the group the app and its tunnel share,
    // and later deletes the first copy: every call below names the group it
    // reads or changes (or, to find them, searches all of them), whatever
    // ACCESS_GROUP_ENV says. The way back copies each into the app's own
    // group again (`add_own`, which names none: the group's name is found
    // afterwards, by a search). A group's name may hold the developer
    // team's id: callers never show one.

    /// The query of the item of `service` and `account` in `group` only.
    fn query_group(group: &str, service: &str, account: &str) -> Vec<(CFString, CFType)> {
        let mut q = query_in(service, Some(account));
        q.push((
            key(unsafe { kSecAttrAccessGroup }),
            CFString::new(group).into_CFType(),
        ));
        q
    }

    /// The access group of every item of `service` and `account` that this
    /// program may read, in all of its groups. No value is read.
    pub(crate) fn groups_of(service: &str, account: &str) -> Result<Vec<String>> {
        Ok(strings(
            &attributes_of(query_in(service, Some(account)))?,
            unsafe { kSecAttrAccessGroup },
        ))
    }

    /// The account of every item of `service` in all of this program's
    /// groups. No value is read.
    pub(crate) fn accounts_in_any_group(service: &str) -> Result<Vec<String>> {
        Ok(strings(&attributes_of(query_in(service, None))?, unsafe {
            kSecAttrAccount
        }))
    }

    /// The value of the item in `group`; `errSecItemNotFound` when that
    /// group has none.
    pub(crate) fn get_in(group: &str, service: &str, account: &str) -> Result<Vec<u8>> {
        let mut q = query_group(group, service, account);
        q.push((
            key(unsafe { kSecReturnData }),
            CFBoolean::true_value().into_CFType(),
        ));
        let found = copy_matching(&q)?.ok_or_else(|| Error::from_code(errSecItemNotFound))?;
        // SAFETY: `found` is a live CF object we own (create rule).
        if unsafe { CFGetTypeID(found) } != CFData::type_id() {
            unsafe { CFRelease(found) };
            return Err(Error::from_code(errSecParam));
        }
        let data = unsafe { CFData::wrap_under_create_rule(found as CFDataRef) };
        if data.is_empty() {
            return Ok(Vec::new());
        }
        Ok(data.bytes().to_vec())
    }

    /// Add-only, in `group`, with the protection of every Raven item (after
    /// the first unlock, this device only, never synchronized);
    /// `errSecDuplicateItem` when that group has the item already.
    pub(crate) fn add_in(group: &str, service: &str, account: &str, value: &[u8]) -> Result<()> {
        let mut attrs = query_group(group, service, account);
        attrs.push((
            key(unsafe { kSecAttrAccessible }),
            key(unsafe { kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly }).into_CFType(),
        ));
        attrs.push((
            key(unsafe { kSecValueData }),
            CFData::from_buffer(value).into_CFType(),
        ));
        let attrs = CFDictionary::from_CFType_pairs(&attrs);
        // SAFETY: a valid dictionary; no result is asked for.
        check(unsafe { SecItemAdd(attrs.as_concrete_TypeRef(), std::ptr::null_mut()) })
    }

    /// Add-only, in the access group this program adds to when it names
    /// none (the first of its keychain access groups: the app's own, where
    /// a profile's keys are made before any move), whatever ACCESS_GROUP_ENV
    /// says, with the protection of every Raven item; `errSecDuplicateItem`
    /// when that group has the item already (one of the same name in
    /// another group does not stop it).
    pub(crate) fn add_own(service: &str, account: &str, value: &[u8]) -> Result<()> {
        let mut attrs = query_in(service, Some(account));
        attrs.push((
            key(unsafe { kSecAttrAccessible }),
            key(unsafe { kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly }).into_CFType(),
        ));
        attrs.push((
            key(unsafe { kSecValueData }),
            CFData::from_buffer(value).into_CFType(),
        ));
        let attrs = CFDictionary::from_CFType_pairs(&attrs);
        // SAFETY: a valid dictionary; no result is asked for.
        check(unsafe { SecItemAdd(attrs.as_concrete_TypeRef(), std::ptr::null_mut()) })
    }

    /// Removes the item from `group` only; `errSecItemNotFound` when that
    /// group has none.
    pub(crate) fn delete_in(group: &str, service: &str, account: &str) -> Result<()> {
        let q = CFDictionary::from_CFType_pairs(&query_group(group, service, account));
        // SAFETY: a valid dictionary.
        check(unsafe { SecItemDelete(q.as_concrete_TypeRef()) })
    }

    /// One item's protection class (`kSecAttrAccessible`'s value, such as
    /// "cku") and whether it is synchronized, as the keychain reports them.
    #[cfg(test)]
    pub(crate) fn protection(service: &str, account: &str) -> Result<(String, bool)> {
        let all = attributes(service, Some(account))?;
        let attrs = all
            .first()
            .ok_or_else(|| Error::from_code(errSecItemNotFound))?;
        let class = attrs
            .find(key(unsafe { kSecAttrAccessible }))
            .and_then(|v| v.downcast::<CFString>())
            .map(|s| s.to_string())
            .unwrap_or_default();
        let synced = attrs
            .find(key(unsafe { kSecAttrSynchronizable }))
            .and_then(|v| v.downcast::<CFBoolean>())
            .is_some_and(bool::from);
        Ok((class, synced))
    }
}

/// On the iOS Simulator (`xcrun simctl spawn`; docs/IOS.md section 10):
/// the data-protection keychain as Raven's stores use it.
#[cfg(all(test, target_os = "ios"))]
mod tests {
    use super::*;

    const NOT_FOUND: i32 = -25_300;
    const DUPLICATE: i32 = -25_299;

    /// Added once (add-only), read, updated in place, deleted; its
    /// protection is after-first-unlock, this device only, and it is never
    /// synchronized, before and after the update.
    #[test]
    fn an_item_is_added_once_read_updated_and_deleted() {
        let service = "app.raven.test.keychain";
        let account = format!("t-{}", std::process::id());
        let _ = delete_generic_password(service, &account);
        add_generic_password(service, &account, b"one").unwrap();
        assert_eq!(
            add_generic_password(service, &account, b"two")
                .unwrap_err()
                .code(),
            DUPLICATE
        );
        assert_eq!(get_generic_password(service, &account).unwrap(), b"one");
        // kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly is "cku".
        let cku = || (String::from("cku"), false);
        assert_eq!(ios::protection(service, &account).unwrap(), cku());
        assert!(accounts(service).unwrap().contains(&account));
        set_generic_password(service, &account, b"three").unwrap();
        assert_eq!(get_generic_password(service, &account).unwrap(), b"three");
        assert_eq!(ios::protection(service, &account).unwrap(), cku());
        delete_generic_password(service, &account).unwrap();
        assert_eq!(
            get_generic_password(service, &account).unwrap_err().code(),
            NOT_FOUND
        );
    }

    /// A new profile's identity seed goes to the iOS keychain (marker
    /// `ios-keychain`), loads again, and is gone after the cleanup.
    #[test]
    fn the_identity_lives_in_the_ios_keychain() {
        assert!(std::env::var_os("RAVEN_IDENTITY_BACKEND").is_none());
        let dir = tempfile::tempdir().unwrap();
        let profile = dir.path().join("p");
        let (id, backend) = crate::identity_store::load_or_create_identity(&profile).unwrap();
        assert_eq!(
            backend,
            crate::identity_store::IdentityStoreBackend::IosKeychain
        );
        assert_eq!(
            std::fs::read_to_string(profile.join("identity.backend")).unwrap(),
            "ios-keychain\n"
        );
        assert!(!profile.join("identity.seed").exists());
        let again = crate::identity_store::load_identity(&profile)
            .unwrap()
            .unwrap();
        assert_eq!(again.public_key_bytes(), id.public_key_bytes());
        crate::identity_store::test_cleanup(&profile);
    }
}

/// Keep watch's shared access group: what [`ACCESS_GROUP_ENV`] may name.
#[cfg(test)]
mod access_group_tests {
    use super::access_group_from;

    #[test]
    fn the_shared_access_group_is_an_app_groups_name_or_none() {
        assert_eq!(
            access_group_from(Some("group.io.github.raven-ashco.Raven")).as_deref(),
            Some("group.io.github.raven-ashco.Raven")
        );
        // Spaces around it are not part of it.
        assert_eq!(
            access_group_from(Some("  team.shared_1 \n")).as_deref(),
            Some("team.shared_1")
        );
        // No variable, an empty one, or one with a character a group is
        // never written with: no group, the program's own default.
        for value in [
            None,
            Some(""),
            Some("   "),
            Some("group.raven*"),
            Some("group/raven"),
            Some("group raven"),
            Some("gröup.raven"),
        ] {
            assert_eq!(access_group_from(value), None, "{value:?}");
        }
        assert!(access_group_from(Some(&"a".repeat(128))).is_some());
        assert_eq!(access_group_from(Some(&"a".repeat(129))), None);
    }
}
