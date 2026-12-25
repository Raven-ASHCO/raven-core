//! The name of a keychain access group, as the environment or an app gives
//! it. Nothing here calls the keychain, so it is built where there is none
//! too: the profile move's tests run on Linux.

/// The access group `value` names, if it names one: trimmed, and only of the
/// characters an access group is written with (letters, digits, `.`, `-`,
/// `_`), at most 128 of them. Anything else is no group, so that a mistyped
/// value never reaches the keychain as a part of a query.
pub(crate) fn access_group_from(value: Option<&str>) -> Option<String> {
    let value = value?.trim();
    let fits = !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
    fits.then(|| value.to_owned())
}
