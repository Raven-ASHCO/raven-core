//! Shared Raven data-dir and LAN bind defaults for ash and raven-node.

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Default LAN listener for `raven-node service` (reachable from other LAN hosts).
/// Phase 6b P6.36: a profile that picked a random port
/// ([`crate::node_policy::profile_lan_port`]) listens there instead; this one
/// stays for every existing profile.
pub const DEFAULT_LAN_LISTEN: &str = "0.0.0.0:7420";
/// [`DEFAULT_LAN_LISTEN`]'s port: what ash suggests and shows, and the port the
/// cutoff pack guesses for a contact whose own port is unknown (F7).
pub const DEFAULT_LAN_PORT: u16 = 7420;
/// `--lan-listen auto` (Phase 3, D7): every interface, IPv4 and IPv6, local
/// sources only, while [`crate::lan_gate::LAN_AUTO_LISTEN_PRODUCTION_ENABLED`]
/// is live; until then it means `0.0.0.0:<port>`.
pub const LAN_LISTEN_AUTO: &str = "auto";
/// Mock BLE stays loopback-only.
pub const DEFAULT_BLE_LISTEN: &str = "127.0.0.1:7421";
/// Port of the (opt-in, lab-gated) Internet-direct listener: distinct from LAN
/// direct (7420) and mock BLE (7421). Transports design 2026-10 §3.6.
pub const DEFAULT_INTERNET_PORT: u16 = 7422;
/// Reserved for the libp2p host (TCP + QUIC), transports design §3.6.
pub const DEFAULT_P2P_PORT: u16 = 7423;
/// Ports RAVEN itself uses besides LAN direct (mock BLE, Internet direct,
/// libp2p, the friend relay): never suggest one of them as a LAN listener for
/// a second profile.
pub const RESERVED_RAVEN_PORTS: [u16; 4] = [
    7421,
    DEFAULT_INTERNET_PORT,
    DEFAULT_P2P_PORT,
    crate::p2p_route::FRIEND_RELAY_PORT,
];
/// Shared device_id for the local cert + prekey on this node.
pub const PRIMARY_DEVICE_ID: &str = "ash-primary";
/// Per-profile log the auto-started `raven-node service` writes its stdout and
/// stderr to (0600, in the data dir; `ash` creates it).
pub const SERVICE_LOG_NAME: &str = "raven-node-service.log";
/// The security ledger (Phase 6b P6.23, [`crate::security_ledger`]): keyed
/// and sealed, only in a sealed profile and only while security events are
/// live.
pub const SECURITY_LEDGER_FILE: &str = "security_events.sqlite";

/// A `--lan-listen` setting ([`parse_lan_listen`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LanListen {
    /// [`LAN_LISTEN_AUTO`] on `port` ([`DEFAULT_LAN_PORT`] unless `auto:PORT`).
    Auto { port: u16 },
    /// Any other value, kept as given (surrounding blanks removed): the
    /// listener parses it when it binds (`[fe80::1%en0]:7420`, whose named
    /// zone [`crate::netifs::scoped_v6_socket`] reads, and port 0 for tests
    /// included).
    Fixed(String),
}

/// A `--lan-listen` value: `auto` or `auto:PORT` (port 1-65535, either case)
/// is [`LanListen::Auto`]; anything else is [`LanListen::Fixed`]. Blank, or
/// `auto:` with no valid port, is an error that says what is expected.
pub fn parse_lan_listen(raw: &str) -> Result<LanListen, String> {
    let s = raw.trim();
    let expected = || {
        format!(
            "LAN listen address must be IP:PORT (e.g. 0.0.0.0:{DEFAULT_LAN_PORT}), \
             \"{LAN_LISTEN_AUTO}\" or \"{LAN_LISTEN_AUTO}:PORT\" (port 1-65535); got \"{}\"",
            crate::sanitize::sanitize_terminal_line(s)
        )
    };
    if s.is_empty() {
        return Err(expected());
    }
    if s.eq_ignore_ascii_case(LAN_LISTEN_AUTO) {
        return Ok(LanListen::Auto {
            port: DEFAULT_LAN_PORT,
        });
    }
    let auto_port = s
        .get(..LAN_LISTEN_AUTO.len() + 1)
        .filter(|head| head.eq_ignore_ascii_case("auto:"))
        .map(|head| &s[head.len()..]);
    match auto_port {
        Some(port) => match port.parse::<u16>() {
            Ok(port) if port != 0 => Ok(LanListen::Auto { port }),
            _ => Err(expected()),
        },
        None => Ok(LanListen::Fixed(s.to_owned())),
    }
}

/// A `--lan-listen` value for the profile whose picked port is `chosen`
/// (Phase 6b P6.36, [`crate::node_policy::profile_lan_port`]): a bare
/// [`LAN_LISTEN_AUTO`], which names no port, becomes `auto:<chosen>`; a value
/// that names its port (`auto:PORT`, IP:PORT) and any value without `chosen`
/// is kept as given.
pub fn profile_lan_listen(raw: &str, chosen: Option<u16>) -> String {
    match chosen {
        Some(port) if raw.trim().eq_ignore_ascii_case(LAN_LISTEN_AUTO) => {
            format!("{LAN_LISTEN_AUTO}:{port}")
        }
        _ => raw.to_owned(),
    }
}

/// An `auto` LAN listener accepts a connection only from a local source:
/// loopback, private (RFC 1918), link-local or unique-local
/// ([`crate::outbox::is_local_network_ip`]), or an address `on_link` says is
/// on one of this computer's networks. 100.64.0.0/10 (CGNAT, Tailscale) is
/// not local (owner decision): such peers keep an explicit
/// `--lan-listen 0.0.0.0:7420`, which accepts any source.
pub fn lan_source_is_local(ip: IpAddr, on_link: impl Fn(IpAddr) -> bool) -> bool {
    crate::outbox::is_local_network_ip(ip) || on_link(ip)
}

/// Final path component of the placeholder returned by the infallible
/// resolvers when no profile directory can be determined.
pub const UNRESOLVED_DATA_DIR_NAME: &str = "RAVEN_DATA_DIR-unresolved-set-HOME-or-RAVEN_DATA_DIR";

/// Placeholder for "no profile directory could be determined". It is absolute
/// and sits under a path that no process can create (a child of `/dev/null`,
/// or of the NUL device on Windows), so using it can only fail. It must never
/// degrade into a working-directory-relative profile, which would silently give
/// every working directory its own identity, history and queue.
fn unresolved_data_dir() -> PathBuf {
    #[cfg(unix)]
    let base = PathBuf::from("/dev/null");
    #[cfg(not(unix))]
    let base = PathBuf::from(r"\\.\NUL");
    base.join(UNRESOLVED_DATA_DIR_NAME)
}

/// True for the placeholder returned when the profile directory is unresolved.
pub fn is_unresolved_data_dir(dir: &Path) -> bool {
    dir.components()
        .any(|c| c.as_os_str() == UNRESOLVED_DATA_DIR_NAME)
}

fn unresolved_data_dir_error() -> String {
    "cannot determine the Raven data directory: set RAVEN_DATA_DIR (or ASH_DATA_DIR), \
     pass --data-dir, or set HOME"
        .to_string()
}

/// Only an absolute home is usable. An empty or relative `HOME` would make the
/// default profile depend on the working directory.
fn usable_home(p: Option<PathBuf>) -> Option<PathBuf> {
    p.filter(|p| p.is_absolute())
}

/// Home directory from the environment: `HOME`, then on Windows `USERPROFILE`,
/// then `HOMEDRIVE` + `HOMEPATH` (plain `cmd` / PowerShell sessions set no `HOME`).
fn home_dir_from_env() -> Option<PathBuf> {
    let var = |key: &str| std::env::var_os(key).map(PathBuf::from);
    #[cfg(not(windows))]
    {
        usable_home(var("HOME"))
    }
    #[cfg(windows)]
    {
        usable_home(var("HOME"))
            .or_else(|| usable_home(var("USERPROFILE")))
            .or_else(|| {
                let (drive, path) = (var("HOMEDRIVE")?, var("HOMEPATH")?);
                usable_home(Some(PathBuf::from(format!(
                    "{}{}",
                    drive.display(),
                    path.display()
                ))))
            })
    }
}

/// Resolve the shared Raven profile directory.
///
/// Order: `RAVEN_DATA_DIR`, else `ASH_DATA_DIR`, else if `~/.raven-ash` exists
/// and `~/.raven` does not keep the legacy ash dir, else `~/.raven`.
///
/// When none of those can be determined (no override and no usable home) the
/// result is an unusable placeholder (see [`is_unresolved_data_dir`]) so the
/// first use fails with a clear error instead of creating a working-directory
/// relative profile. Callers that can report an error up front should use
/// [`try_default_raven_data_dir`].
pub fn default_raven_data_dir() -> PathBuf {
    try_default_raven_data_dir().unwrap_or_else(|_| unresolved_data_dir())
}

/// [`default_raven_data_dir`], but an undeterminable directory is an error.
pub fn try_default_raven_data_dir() -> Result<PathBuf, String> {
    try_resolve_raven_data_dir(
        std::env::var_os("RAVEN_DATA_DIR").map(PathBuf::from),
        std::env::var_os("ASH_DATA_DIR").map(PathBuf::from),
        home_dir_from_env(),
    )
}

/// Infallible form of [`try_resolve_raven_data_dir`]; the unresolved case
/// yields the unusable placeholder (see [`default_raven_data_dir`]).
pub fn resolve_raven_data_dir(
    raven_data_dir: Option<PathBuf>,
    ash_data_dir: Option<PathBuf>,
    home: Option<PathBuf>,
) -> PathBuf {
    try_resolve_raven_data_dir(raven_data_dir, ash_data_dir, home)
        .unwrap_or_else(|_| unresolved_data_dir())
}

pub fn try_resolve_raven_data_dir(
    raven_data_dir: Option<PathBuf>,
    ash_data_dir: Option<PathBuf>,
    home: Option<PathBuf>,
) -> Result<PathBuf, String> {
    if let Some(p) = nonempty(raven_data_dir) {
        return Ok(p);
    }
    if let Some(p) = nonempty(ash_data_dir) {
        return Ok(p);
    }
    let Some(home) = usable_home(home) else {
        return Err(unresolved_data_dir_error());
    };
    let raven = home.join(".raven");
    let raven_ash = home.join(".raven-ash");
    if raven_ash.is_dir() && !raven.exists() {
        return Ok(raven_ash);
    }
    Ok(raven)
}

fn nonempty(p: Option<PathBuf>) -> Option<PathBuf> {
    p.filter(|p| !p.as_os_str().is_empty())
}

/// The spelling of a profile folder that its keychain items and sealed
/// files are bound to (the identity's keychain account and binding, the
/// session and prekey accounts, the chat-history key's account and every
/// AAD derived from it).
///
/// Everywhere but iOS: the canonical path (symlinks resolved), as before;
/// the folder as given when it cannot be resolved.
///
/// iOS: the path below the app's container (its `HOME`), under a fixed
/// prefix. iOS moves an app's container to a new path when the app is
/// reinstalled or updated, and a binding to the absolute path would then
/// make the profile unreadable; inside the container the profile keeps its
/// place. A profile in an app group's folder (Keep watch: the folder the
/// app shares with its tunnel, [`app_group_root`]) is bound the same way to
/// its path below that folder: the app and its tunnel, two programs with
/// two containers, bind it alike, and a profile moved from the app's
/// container to the same place below the group's folder keeps its binding,
/// so the move changes no key and no sealed file (`crate::profile_move`).
/// Anywhere else (no app does that): the canonical path.
pub fn profile_binding_path(data_dir: &Path) -> PathBuf {
    let canonical = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
    #[cfg(target_os = "ios")]
    {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .and_then(|home| std::fs::canonicalize(home).ok());
        if let Some(bound) = container_binding(&canonical, home.as_deref()) {
            return bound;
        }
    }
    #[cfg(all(test, unix, not(target_os = "ios")))]
    if let Some(home) = IOS_LIKE_HOME.with(|home| home.borrow().clone()) {
        if let Some(bound) = container_binding(&canonical, Some(&home)) {
            return bound;
        }
    }
    canonical
}

/// The prefix of an iOS binding ([`profile_binding_path`]).
#[cfg(any(test, target_os = "ios"))]
const IOS_CONTAINER_BINDING: &str = "ios-app-container";

/// iOS's binding of the canonical path `canonical` ([`profile_binding_path`]):
/// its path below `home` (the program's container), else below the app
/// group's folder it lies in, under [`IOS_CONTAINER_BINDING`]. `None`: in
/// neither.
#[cfg(any(test, target_os = "ios"))]
fn container_binding(canonical: &Path, home: Option<&Path>) -> Option<PathBuf> {
    if let Some(inside) = home.and_then(|home| canonical.strip_prefix(home).ok()) {
        return Some(Path::new(IOS_CONTAINER_BINDING).join(inside));
    }
    let root = app_group_root(canonical)?;
    let inside = canonical.strip_prefix(&root).ok()?;
    Some(Path::new(IOS_CONTAINER_BINDING).join(inside))
}

// Desktop tests of what iOS does (`crate::profile_move`): while set, on this
// thread only, [`profile_binding_path`] binds as iOS would with this folder
// as the program's container. Never set outside a test.
#[cfg(all(test, unix, not(target_os = "ios")))]
thread_local! {
    static IOS_LIKE_HOME: std::cell::RefCell<Option<PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// Sets (or, with `None`, clears) [`IOS_LIKE_HOME`] for this thread.
#[cfg(all(test, unix, not(target_os = "ios")))]
pub(crate) fn bind_as_ios_for_test(home: Option<&Path>) {
    IOS_LIKE_HOME.with(|h| *h.borrow_mut() = home.map(Path::to_path_buf));
}

/// Whether the profile folder `data_dir` lies in an iOS app group's folder
/// (the one the app shares with its tunnel): such a profile binds as the
/// app's own one at the same place below its container
/// ([`profile_binding_path`]), so it is only ever put there by a move
/// (`crate::profile_move`), never made there. Desktop tests of this crate:
/// while [`bind_as_ios_for_test`] is set.
pub fn in_ios_app_group(data_dir: &Path) -> bool {
    ios_app_group_root(data_dir).is_some()
}

/// The app group's folder that the profile folder `data_dir` lies in, on
/// iOS ([`in_ios_app_group`]); `None` for any other profile, and always off
/// iOS.
pub fn ios_app_group_root(data_dir: &Path) -> Option<PathBuf> {
    #[cfg(target_os = "ios")]
    {
        let canonical = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        app_group_root(&canonical)
    }
    #[cfg(all(test, unix, not(target_os = "ios")))]
    {
        if IOS_LIKE_HOME.with(|home| home.borrow().is_none()) {
            return None;
        }
        let canonical = std::fs::canonicalize(data_dir).unwrap_or_else(|_| data_dir.to_path_buf());
        app_group_root(&canonical)
    }
    #[cfg(not(any(target_os = "ios", all(test, unix))))]
    {
        let _ = data_dir;
        None
    }
}

/// The folder of the iOS app group that `base` lies in:
/// `…/Containers/Shared/AppGroup/<UUID>`, the folder an app shares with its
/// extensions (`FileManager.containerURL(forSecurityApplicationGroupIdentifier:)`).
/// `None` for any other path. `base` is a canonical path.
#[cfg(any(test, target_os = "ios"))]
pub(crate) fn app_group_root(base: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let parts: Vec<Component<'_>> = base.components().collect();
    let names = |at: usize| parts.get(at).and_then(|c| c.as_os_str().to_str());
    (0..parts.len()).find_map(|i| {
        let group = names(i + 3)?;
        let is_group = names(i) == Some("Containers")
            && names(i + 1) == Some("Shared")
            && names(i + 2) == Some("AppGroup")
            && is_container_uuid(group);
        is_group.then(|| parts[..=i + 3].iter().collect())
    })
}

/// A container's name as iOS writes it: a UUID, `8-4-4-4-12` hex digits.
#[cfg(any(test, target_os = "ios"))]
pub(crate) fn is_container_uuid(name: &str) -> bool {
    let groups: Vec<&str> = name.split('-').collect();
    groups.len() == 5
        && groups
            .iter()
            .zip([8, 4, 4, 4, 12])
            .all(|(g, n)| g.len() == n && g.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Refuse the unresolved-profile placeholder before anything is created.
///
/// Entry points that resolved their profile through the infallible resolvers
/// (a clap default, say) call this once up front, so the user gets the
/// explanatory error instead of whichever store happens to fail first with
/// `Not a directory`.
pub fn require_resolved_data_dir(dir: &Path) -> Result<(), String> {
    if is_unresolved_data_dir(dir) {
        return Err(unresolved_data_dir_error());
    }
    Ok(())
}

fn reject_unresolved_dir(dir: &Path) -> Result<(), String> {
    require_resolved_data_dir(dir)
}

/// Create the Raven data directory (and any missing parents) owner-only
/// (0700) on Unix, and strip group/other access from an existing one. On
/// Windows the same with a protected DACL that allows only the current user
/// (inherited by everything created inside; see `win_acl`).
///
/// Only for the data directory itself (and directories Raven owns inside it);
/// never for caller-chosen locations such as export destinations or a
/// `--forward-db` parent. Fails closed when the mode cannot be restricted,
/// rather than keeping private state in a shared dir. A directory another
/// account owns is refused whatever its mode, and left as it is
/// ([`owned_by_another_account`], review KS-2).
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    reject_unresolved_dir(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| e.to_string())?;
        let metadata = std::fs::metadata(dir).map_err(|e| e.to_string())?;
        if !metadata.is_dir() {
            return Err(format!("{} is not a directory", dir.display()));
        }
        if another_accounts(metadata.uid(), account_uid()) {
            return Err(another_accounts_folder_text(dir));
        }
        let mode = metadata.permissions().mode();
        if mode & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(mode & 0o7700))
                .map_err(|e| format!("cannot restrict {} to owner-only: {e}", dir.display()))?;
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        create_dirs_owner_only(dir)?;
        let metadata = std::fs::metadata(dir).map_err(|e| e.to_string())?;
        if !metadata.is_dir() {
            return Err(format!("{} is not a directory", dir.display()));
        }
        // Its owner keeps the right to change the ACL back (review KS-2).
        if owned_by_another_account(dir)? {
            return Err(another_accounts_folder_text(dir));
        }
        crate::win_acl::restrict_path(dir, crate::win_acl::Kind::Dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())
    }
}

#[cfg(all(test, unix))]
thread_local! {
    static ACCOUNT_FOR_TESTS: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
}

/// A unit test's seam (review KS-2): this thread checks who owns a folder as
/// if it ran as account `uid`, until the guard drops. A folder "another
/// account owns" then needs no chown of a real file.
#[cfg(all(test, unix))]
pub(crate) struct AsAccountForTests {
    was: Option<u32>,
}

#[cfg(all(test, unix))]
impl AsAccountForTests {
    pub(crate) fn uid(uid: u32) -> Self {
        Self {
            was: ACCOUNT_FOR_TESTS.with(|account| account.replace(Some(uid))),
        }
    }

    /// An account other than the one the tests run as, never root.
    pub(crate) fn another() -> Self {
        Self::uid(if crate::ipc::current_euid() == 1 {
            2
        } else {
            1
        })
    }
}

#[cfg(all(test, unix))]
impl Drop for AsAccountForTests {
    fn drop(&mut self) {
        ACCOUNT_FOR_TESTS.with(|account| account.set(self.was));
    }
}

/// The account a private folder must belong to (review KS-2): the one this
/// process runs as, or the one a unit test's thread acts as
/// ([`AsAccountForTests`]).
#[cfg(unix)]
fn account_uid() -> u32 {
    #[cfg(test)]
    if let Some(uid) = ACCOUNT_FOR_TESTS.with(std::cell::Cell::get) {
        return uid;
    }
    crate::ipc::current_euid()
}

/// Whether a folder `owner` owns is another account's for a process that
/// runs as `account`. Root may use any folder (an administrator's own
/// choice). The Linux relay kit no longer needs that: it runs `relay
/// --check` as the relay's account (security review 2026-11, WINLIN-1), and
/// a lock never plays back a journal planted beside it ([`DataDirLock`]).
#[cfg(unix)]
fn another_accounts(owner: u32, account: u32) -> bool {
    account != 0 && owner != account
}

/// Review KS-2: whether a Windows folder whose owner is `owner` (a SID
/// string) may hold the private files of `user`: the user, SYSTEM
/// (`S-1-5-18`) or the Administrators group (`S-1-5-32-544`, the owner of
/// what an elevated administrator creates). Neither of the last two is
/// another ordinary account: both can take any folder anyway.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn windows_owner_may_hold(owner: &str, user: &str) -> bool {
    const SYSTEM: &str = "S-1-5-18";
    const ADMINISTRATORS: &str = "S-1-5-32-544";
    !owner.is_empty() && (owner == user || owner == SYSTEM || owner == ADMINISTRATORS)
}

/// Review KS-2: whether the existing folder `dir` belongs to another account
/// than the one this process runs as. Its mode or ACL is no protection then:
/// its owner can open it again at any time, and read, rename or replace what
/// is written in it. Root may use any folder (Unix); on Windows the user,
/// SYSTEM and the Administrators group may own it
/// ([`windows_owner_may_hold`]). Every private folder
/// ([`ensure_private_dir`]) and `raven erase` (`erase::refusal`) use this
/// rule. An owner that cannot be read is an error.
pub(crate) fn owned_by_another_account(dir: &Path) -> Result<bool, String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let owner = std::fs::metadata(dir).map_err(|e| e.to_string())?.uid();
        Ok(another_accounts(owner, account_uid()))
    }
    #[cfg(windows)]
    {
        let owner = crate::win_acl::owner_sid(dir)?;
        Ok(!windows_owner_may_hold(&owner, crate::win_acl::user_sid()?))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Ok(false)
    }
}

/// The words when a private folder belongs to another account (review
/// KS-2).
#[cfg(any(unix, windows))]
fn another_accounts_folder_text(dir: &Path) -> String {
    format!(
        "{} belongs to another account, so Raven will not keep private files in it: use a folder \
         of your own",
        dir.display()
    )
}

/// Create missing parents of a private file owner-only, without touching the
/// mode (or, on Windows, the ACL) of directories that already exist (they may
/// be user-chosen).
fn create_private_parents(parent: &Path) -> Result<(), String> {
    reject_unresolved_dir(parent)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| e.to_string())
    }
    #[cfg(windows)]
    {
        create_dirs_owner_only(parent)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())
    }
}

/// Windows `DirBuilder::mode(0o700).recursive(true)`: create `dir` and its
/// missing parents, then give each directory this call created (outermost
/// first) the owner-only DACL. Directories that already existed are left
/// alone. A new directory is empty until its DACL is set.
#[cfg(windows)]
fn create_dirs_owner_only(dir: &Path) -> Result<(), String> {
    let mut missing = Vec::new();
    let mut cursor = Some(dir);
    while let Some(p) = cursor.filter(|p| !p.as_os_str().is_empty()) {
        if p.exists() {
            break;
        }
        missing.push(p.to_path_buf());
        cursor = p.parent();
    }
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    for created in missing.iter().rev() {
        crate::win_acl::restrict_path(created, crate::win_acl::Kind::Dir)?;
    }
    Ok(())
}

/// Non-Unix: create `path` exclusively. On Windows it is opened unshared and
/// gets the owner-only DACL before the caller writes anything.
#[cfg(not(unix))]
fn open_new_private(path: &Path) -> Result<std::fs::File, String> {
    #[cfg(windows)]
    {
        crate::win_acl::create_new_owner_only(path)
    }
    #[cfg(not(windows))]
    {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|e| e.to_string())
    }
}

/// A Windows error code from an ACL read or write that says the file is
/// gone (`ERROR_FILE_NOT_FOUND` 2, `ERROR_PATH_NOT_FOUND` 3): another program
/// removed it meanwhile (`win_acl::restrict_path_if_present`).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn acl_error_means_gone(code: u32) -> bool {
    matches!(code, 2 | 3)
}

/// The Windows code for a denied access, and for a file being deleted: from
/// its delete until the last handle to it closes, a file still has its name,
/// and every open by that name is refused with it (`ERROR_ACCESS_DENIED`).
const ACCESS_DENIED: u32 = 5;

/// How often [`while_denied`] looks, and how long it pauses in between:
/// SQLite's own numbers for the same answer on Windows (`winRetryIoerr`).
#[cfg_attr(not(windows), allow(dead_code))]
const DENIED_LOOKS: u32 = 10;
#[cfg_attr(not(windows), allow(dead_code))]
const DENIED_PAUSE: Duration = Duration::from_millis(25);

/// `look` at a file beside a SQLite database, again (after `pause`) while
/// Windows denies access to it: another connection may be deleting it
/// ([`ACCESS_DENIED`]), and then it is gone a moment later. A file that is
/// still denied after [`DENIED_LOOKS`] looks is refused, as every other
/// failure is at once. An error is its Windows code (0: none) and its words.
#[cfg_attr(not(windows), allow(dead_code))]
fn while_denied<T>(
    mut look: impl FnMut() -> Result<T, (u32, String)>,
    pause: &mut dyn FnMut(),
) -> Result<T, String> {
    for _ in 1..DENIED_LOOKS {
        match look() {
            Err((ACCESS_DENIED, _)) => pause(),
            other => return other.map_err(|(_, text)| text),
        }
    }
    look().map_err(|(_, text)| text)
}

/// The words when a file or folder cannot be made owner-only on Windows:
/// the FAT32 / exFAT hint only when its volume keeps no ACLs
/// (`volume_acls == Some(false)`); an NTFS volume, or one Windows says
/// nothing about, gets the reason alone (E2 r9: the hint was wrong on NTFS).
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn owner_only_refusal(path: &str, why: &str, volume_acls: Option<bool>) -> String {
    let hint = if volume_acls == Some(false) {
        " (this drive keeps no file permissions, as FAT32 and exFAT drives do not, so it cannot \
         hold a Raven profile: use an NTFS drive)"
    } else {
        ""
    };
    format!("cannot restrict {path} to owner-only: {why}{hint}")
}

fn sqlite_sidecar(path: &Path, suffix: &str) -> PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(suffix);
    PathBuf::from(value)
}

/// Prepare a SQLite database at a path the caller may have chosen
/// (`raven-node ipc --forward-db <path>`): missing parent directories are
/// created owner-only (0700), but an existing parent is never chmod-ed (it may
/// be `~/Documents`, a shared project dir or `/tmp`, and tightening it would
/// break whatever else lives there). The database plus any existing `-wal` /
/// `-shm` / `-journal` sidecars become 0600 on Unix, and the database file is
/// created 0600 *before* SQLite opens it, so SQLite (which gives new sidecars
/// the database file's mode) never creates world-readable files. On Windows
/// the database and its existing sidecars get the owner-only file DACL; a
/// sidecar SQLite creates later inherits its directory's ACL (owner-only in
/// the data dir and in any parent created here).
///
/// A database that lives directly in the Raven data dir uses
/// [`prepare_private_data_dir_sqlite_file`], which also locks the directory.
pub fn prepare_private_sqlite_file(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_private_parents(parent)?;
    }
    restrict_private_sqlite_files(path)
}

/// [`prepare_private_sqlite_file`] for a database inside the Raven data dir
/// (its parent *is* the profile directory): the data dir is created 0700 or, if
/// it already exists, stripped of group/other access, failing closed when that
/// is not possible.
pub fn prepare_private_data_dir_sqlite_file(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        // An unfinished erase (privacy pack PP.16) closed the profile: no
        // Raven lock or store opens in it, so no process writes a file again
        // (or mints K_hist under the key-init lock) while it is emptied.
        crate::erase::refuse_if_unfinished(parent)?;
        ensure_private_dir(parent)?;
    }
    restrict_private_sqlite_files(path)
}

fn restrict_private_sqlite_files(path: &Path) -> Result<(), String> {
    #[cfg(windows)]
    restrict_private_sqlite_files_pausing(path, &mut || std::thread::sleep(DENIED_PAUSE))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let candidate = sqlite_sidecar(path, suffix);
            let metadata = match std::fs::symlink_metadata(&candidate) {
                Ok(metadata) => metadata,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(e.to_string()),
            };
            if !metadata.file_type().is_file() {
                return Err(format!(
                    "{} is not a regular file; refusing to open private database",
                    candidate.display()
                ));
            }
            if metadata.permissions().mode() & 0o077 != 0 {
                match std::fs::set_permissions(&candidate, std::fs::Permissions::from_mode(0o600)) {
                    Ok(()) => {}
                    // A sidecar SQLite removed concurrently needs no chmod.
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = path;
    Ok(())
}

/// [`restrict_private_sqlite_files`] on Windows, with the pause between two
/// looks at a file that may be on its way out ([`while_denied`]).
#[cfg(windows)]
fn restrict_private_sqlite_files_pausing(
    path: &Path,
    pause: &mut dyn FnMut(),
) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            // Owner-only before SQLite opens it; a concurrent creator
            // wins the race, and its file is restricted below.
            if let Err(e) = open_new_private(path) {
                if std::fs::symlink_metadata(path).is_err() {
                    return Err(e);
                }
            }
        }
        Err(e) => return Err(e.to_string()),
    }
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let candidate = sqlite_sidecar(path, suffix);
        // A sidecar that another connection is deleting at this moment
        // denies access until it is gone.
        while_denied(|| restrict_private_sqlite_file(&candidate), pause)?;
    }
    Ok(())
}

/// One file of [`restrict_private_sqlite_files_pausing`]: owner-only now, or
/// not there. An error is its Windows code (0: none) and its words.
#[cfg(windows)]
fn restrict_private_sqlite_file(file: &Path) -> Result<(), (u32, String)> {
    let metadata = match std::fs::symlink_metadata(file) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            let code = e.raw_os_error().and_then(|code| u32::try_from(code).ok());
            return Err((code.unwrap_or(0), e.to_string()));
        }
    };
    if !metadata.file_type().is_file() {
        return Err((
            0,
            format!(
                "{} is not a regular file; refusing to open private database",
                file.display()
            ),
        ));
    }
    // A sidecar SQLite removed concurrently needs no ACL, even when it is
    // there again a moment later (another connection's next transaction):
    // that one inherits the folder's (E2 r9).
    crate::win_acl::restrict_path_if_present(file, crate::win_acl::Kind::File)
}

fn open_prepared_sqlite(
    path: &Path,
    prepare: fn(&Path) -> Result<(), String>,
) -> rusqlite::Result<rusqlite::Connection> {
    prepare(path).map_err(|message| {
        rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CANTOPEN),
            Some(message),
        )
    })?;
    rusqlite::Connection::open(path)
}

/// [`prepare_private_sqlite_file`] then `Connection::open`.
pub fn open_private_sqlite(path: &Path) -> rusqlite::Result<rusqlite::Connection> {
    open_prepared_sqlite(path, prepare_private_sqlite_file)
}

/// [`prepare_private_data_dir_sqlite_file`] then `Connection::open`.
pub fn open_private_data_dir_sqlite(path: &Path) -> rusqlite::Result<rusqlite::Connection> {
    open_prepared_sqlite(path, prepare_private_data_dir_sqlite_file)
}

/// Every Raven SQLite store calls this right after open (privacy pack PP.2):
/// deleted rows, the space a shrinking row leaves and freed pages are then
/// overwritten with zeros instead of staying readable in the file.
///
/// `secure_delete` is a per-connection setting and the bundled SQLite is not
/// built with `SQLITE_SECURE_DELETE`, so every connection that can delete
/// needs it. The file format is unchanged: older builds open the files as
/// before. Lock databases (`DataDirLock`, `*.lock.sqlite`,
/// `prekey_lifecycle.sqlite`) hold nothing and skip it. Pages freed before a
/// store was first opened this way stay on its freelist until a `VACUUM`.
pub fn harden_sqlite(conn: &rusqlite::Connection) -> rusqlite::Result<()> {
    conn.execute_batch("PRAGMA secure_delete=ON;")
}

/// What [`checkpoint_truncate`] did: the row of `PRAGMA wal_checkpoint(TRUNCATE)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Checkpoint {
    /// Another connection was in the way (a reader on an older snapshot, or
    /// a writer): the WAL was not emptied, and what a delete overwrote may
    /// not have reached the main file yet. A later pass completes it.
    pub busy: bool,
    /// Frames in the WAL (0 once it was emptied; -1 when the database is not
    /// in WAL mode).
    pub log: i64,
    /// Frames moved into the main file (as `log`).
    pub checkpointed: i64,
}

impl Checkpoint {
    /// Everything reached the main file and the WAL is empty.
    pub fn completed(&self) -> bool {
        !self.busy
    }
}

/// The longest [`checkpoint_truncate`] waits for other connections. A
/// TRUNCATE checkpoint holds the write lock while it waits for readers, so it
/// never waits a store's whole busy timeout: writers would stall behind it.
const CHECKPOINT_WAIT: Duration = Duration::from_millis(250);

/// After a bulk delete in WAL mode (PP.2): moves what the delete overwrote
/// into the main file and empties the WAL.
///
/// Callers never assume it completed: while another connection holds a read
/// snapshot (raven-node and the ash chat poller keep connections open) it is
/// [`Checkpoint::busy`], and the caller's next prune pass checkpoints again.
/// It waits at most [`CHECKPOINT_WAIT`] (or the connection's own shorter busy
/// timeout), then restores the connection's timeout. Run it outside a
/// transaction.
///
/// It cleans what the filesystem shows (a copied data dir, a later backup).
/// The old WAL frames and freed pages stay in freed disk blocks until they are
/// overwritten; only key rotation (PP.10) and full-disk encryption cover those.
pub fn checkpoint_truncate(conn: &rusqlite::Connection) -> rusqlite::Result<Checkpoint> {
    // 0 is no timeout or a custom busy handler: left as it is.
    let own_ms: i64 = conn.query_row("PRAGMA busy_timeout", [], |row| row.get(0))?;
    let own = Duration::from_millis(u64::try_from(own_ms).unwrap_or(0));
    let shortened = own > CHECKPOINT_WAIT;
    if shortened {
        conn.busy_timeout(CHECKPOINT_WAIT)?;
    }
    let checkpoint = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| {
        Ok(Checkpoint {
            busy: row.get::<_, i64>(0)? != 0,
            log: row.get(1)?,
            checkpointed: row.get(2)?,
        })
    });
    if shortened {
        conn.busy_timeout(own)?;
    }
    checkpoint
}

/// Cross-process exclusive lock via a small SQLite file (BEGIN EXCLUSIVE).
/// Holds until dropped. Used for peer-cache / registry RMW that must not race.
pub struct DataDirLock {
    _connection: rusqlite::Connection,
    _held: HeldMark,
}

#[cfg(debug_assertions)]
thread_local! {
    static HELD_LOCKS: std::sync::Arc<std::sync::atomic::AtomicUsize> =
        std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
}

/// Counts, in debug builds, the Raven cross-process locks a thread holds
/// ([`DataDirLock`] and the chat-history locks) and the store transactions it
/// is inside, while it lives (privacy pack PP.3, review R13):
/// `at_rest::keys_load`, the one at-rest function that may call the keystore
/// (and so wait on a macOS dialog), asserts the count is zero. The count stays
/// with the acquiring thread even when the lock is dropped on another one (a
/// lock held across an `.await`). Release builds keep nothing.
pub(crate) struct HeldMark {
    #[cfg(debug_assertions)]
    counter: Option<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
}

impl HeldMark {
    pub(crate) fn new() -> Self {
        #[cfg(debug_assertions)]
        {
            use std::sync::atomic::Ordering;
            let counter = HELD_LOCKS
                .try_with(|count| {
                    count.fetch_add(1, Ordering::SeqCst);
                    std::sync::Arc::clone(count)
                })
                .ok();
            Self { counter }
        }
        #[cfg(not(debug_assertions))]
        Self {}
    }

    /// Held next to a Raven store's SQLite transaction, for as long as it
    /// may be open.
    pub(crate) fn transaction() -> Self {
        Self::new()
    }
}

impl Drop for HeldMark {
    fn drop(&mut self) {
        #[cfg(debug_assertions)]
        if let Some(count) = &self.counter {
            count.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
}

/// Whether the calling thread holds a Raven data-dir lock or is inside a
/// store transaction ([`HeldMark`]). Always `false` in a release build.
pub(crate) fn thread_holds_raven_lock() -> bool {
    #[cfg(debug_assertions)]
    {
        HELD_LOCKS
            .try_with(|count| count.load(std::sync::atomic::Ordering::SeqCst) > 0)
            .unwrap_or(false)
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

/// How long [`DataDirLock::acquire`] waits for another holder.
const DATA_DIR_LOCK_WAIT: Duration = Duration::from_secs(10);

thread_local! {
    /// The moment this thread's waits for a Raven cross-process lock end
    /// ([`with_lock_deadline`]).
    static LOCK_DEADLINE: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
    /// The moment after which this thread takes no new Raven cross-process
    /// lock ([`with_no_lock_after`]).
    static NO_LOCK_AFTER: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
    /// The moment this thread's wait for the lock it asks for now ends, under
    /// a deadline ([`begin_exclusive`]).
    static WAIT_ENDS: std::cell::Cell<Option<std::time::Instant>> =
        const { std::cell::Cell::new(None) };
}

/// Runs `f` with every Raven cross-process lock this thread waits for
/// ([`DataDirLock`] and the chat-history locks) waiting until `until` at
/// most: a lock another holder still keeps then is refused as after its own
/// wait, so no wait of `f` for one goes past that moment. Waits only: a
/// free lock is still taken (and held through its write), and a wait
/// inside this process (a mutex) is not cut short.
/// For Keep watch's pause of the iPhone app (docs/IOS.md 8.2),
/// which keeps to the time the app gives it: iOS ends an app it suspends
/// while the app holds a file lock in the app group's folder (0xdead10cc).
/// A deadline inside another keeps the earlier one.
pub fn with_lock_deadline<T>(until: std::time::Instant, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<std::time::Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let was = self.0;
            let _ = LOCK_DEADLINE.try_with(|d| d.set(was));
        }
    }
    let was = LOCK_DEADLINE.with(std::cell::Cell::get);
    let _restore = Restore(was);
    LOCK_DEADLINE.with(|d| d.set(Some(was.map_or(until, |was| was.min(until)))));
    f()
}

/// Runs `f` with no new Raven cross-process lock ([`DataDirLock`] and the
/// chat-history locks) taken by this thread after `after`: one asked for
/// then is refused at once, even a free one (a deadline of
/// [`with_lock_deadline`] that passed still lets a free lock be taken). A
/// lock already held is kept through its write. For Keep watch's pause of
/// the iPhone app (docs/IOS.md 8.2): a lock taken in the pause's last
/// moments could still be held when iOS suspends the app (0xdead10cc). A
/// moment inside another keeps the earlier one.
pub fn with_no_lock_after<T>(after: std::time::Instant, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<std::time::Instant>);
    impl Drop for Restore {
        fn drop(&mut self) {
            let was = self.0;
            let _ = NO_LOCK_AFTER.try_with(|d| d.set(was));
        }
    }
    let was = NO_LOCK_AFTER.with(std::cell::Cell::get);
    let _restore = Restore(was);
    NO_LOCK_AFTER.with(|d| d.set(Some(was.map_or(after, |was| was.min(after)))));
    f()
}

/// Why a lock is refused under [`with_no_lock_after`] once its moment passed.
pub const NO_NEW_LOCK_TEXT: &str = "not taken this late in a pause of the app";

/// The refusal of a lock this thread may no longer take
/// ([`with_no_lock_after`]), if that moment passed.
pub(crate) fn refuse_new_lock(what: &str) -> Result<(), String> {
    let refused = NO_LOCK_AFTER
        .try_with(std::cell::Cell::get)
        .ok()
        .flatten()
        .is_some_and(|after| std::time::Instant::now() >= after);
    if refused {
        Err(format!("{what}: {NO_NEW_LOCK_TEXT}"))
    } else {
        Ok(())
    }
}

/// `wait`, or the time left where this thread runs under
/// [`with_lock_deadline`] (none once it passed).
pub(crate) fn lock_wait(wait: Duration) -> Duration {
    match LOCK_DEADLINE.try_with(std::cell::Cell::get).ok().flatten() {
        Some(until) => wait.min(until.saturating_duration_since(std::time::Instant::now())),
        None => wait,
    }
}

/// The naps of a lock's wait, in milliseconds (the last one again and again):
/// SQLite's own (`sqliteDefaultBusyCallback`).
const LOCK_NAPS_MS: [u64; 12] = [1, 2, 5, 10, 15, 20, 25, 25, 25, 50, 50, 100];

/// How long the nap after the `count`th refusal of a lock is, with `left` of
/// the wait to go; `None`: the wait is over.
fn lock_nap(count: i32, left: Duration) -> Option<Duration> {
    if left.is_zero() {
        return None;
    }
    let nth = usize::try_from(count).unwrap_or(0);
    let nap = LOCK_NAPS_MS[nth.min(LOCK_NAPS_MS.len() - 1)];
    Some(Duration::from_millis(nap).min(left))
}

/// The busy handler of [`begin_exclusive`]: one nap, unless this thread's
/// wait ([`WAIT_ENDS`]) is over.
fn nap_until_the_wait_ends(count: i32) -> bool {
    let left = WAIT_ENDS
        .try_with(std::cell::Cell::get)
        .ok()
        .flatten()
        .map_or(Duration::ZERO, |until| {
            until.saturating_duration_since(std::time::Instant::now())
        });
    let Some(nap) = lock_nap(count, left) else {
        return false;
    };
    #[cfg(test)]
    let nap = late_naps::next(nap);
    std::thread::sleep(nap);
    true
}

/// Takes the lock whose database `connection` is (`BEGIN EXCLUSIVE`), waiting
/// `wait` for another holder, and under a deadline of this thread
/// ([`with_lock_deadline`]) until then at most, by the clock. SQLite's own
/// busy timeout is no clock: it adds up the naps it asked for, and where the
/// system wakes a thread late from each, the wait is as much longer. One of
/// 1 s took three to five in a background process of macOS, and more than two
/// on CI's Mac: past the end of the pause it was to keep to.
pub(crate) fn begin_exclusive(
    connection: &rusqlite::Connection,
    wait: Duration,
) -> rusqlite::Result<()> {
    let Some(deadline) = LOCK_DEADLINE.try_with(std::cell::Cell::get).ok().flatten() else {
        connection.busy_timeout(wait)?;
        return connection.execute_batch("BEGIN EXCLUSIVE");
    };
    let own = std::time::Instant::now().checked_add(wait);
    let ends = own.map_or(deadline, |own| own.min(deadline));
    struct Over;
    impl Drop for Over {
        fn drop(&mut self) {
            let _ = WAIT_ENDS.try_with(|until| until.set(None));
        }
    }
    connection.busy_handler(Some(nap_until_the_wait_ends))?;
    let _over = Over;
    WAIT_ENDS.with(|until| until.set(Some(ends)));
    connection.execute_batch("BEGIN EXCLUSIVE")
}

/// A system that wakes this thread late from every nap of a lock's wait.
#[cfg(test)]
pub(crate) mod late_naps {
    use std::cell::Cell;
    use std::time::Duration;

    thread_local! {
        static LATE: Cell<Duration> = const { Cell::new(Duration::ZERO) };
        static NAPS: Cell<u32> = const { Cell::new(0) };
    }

    /// `nap` as it turns out, counted.
    pub(super) fn next(nap: Duration) -> Duration {
        NAPS.with(|naps| naps.set(naps.get() + 1));
        nap + LATE.with(Cell::get)
    }

    /// Runs `f` with every nap of this thread `late` longer: what it gave,
    /// and its naps.
    pub(crate) fn by<T>(late: Duration, f: impl FnOnce() -> T) -> (T, u32) {
        NAPS.with(|naps| naps.set(0));
        LATE.with(|l| l.set(late));
        let gave = f();
        LATE.with(|l| l.set(Duration::ZERO));
        (gave, NAPS.with(Cell::get))
    }
}

/// Why a lock is refused when SQLite would play a journal back into it
/// ([`refuse_replayable_lock`]).
const REPLAYABLE_LOCK: &str = "a SQLite journal or WAL file sits next to it and it is not empty, \
     which no Raven program leaves, so SQLite would play that journal back as this account. If no \
     Raven program uses this folder, move both files out of it";

/// Security review 2026-11, WINLIN-1: refuses, before SQLite opens anything,
/// a lock whose database SQLite would play a journal back into.
///
/// A lock database is created empty and never written: a [`DataDirLock`]
/// only holds `BEGIN EXCLUSIVE`. Its holder keeps a `-journal` beside it
/// (SQLite opens one for the first page of the new database in its cache),
/// and a holder that crashed leaves that journal behind, but beside a
/// database of zero pages SQLite deletes a `-journal` or `-wal` unread, so
/// waiters and crash leftovers are taken as before. Beside a database that
/// is not empty, opening it plays a `-journal` back (and deletes the
/// super-journal its trailer names, wherever that is) or recovers a `-wal`,
/// as the account that opens it. Only whoever controls the folder makes that
/// pair, so the lock is refused and both files stay. A pair planted after
/// this look (a race) is not seen: no account takes a lock in a folder
/// another ordinary account owns (review KS-2), and the Linux relay kit runs
/// `relay --check` as the relay's own account.
fn refuse_replayable_lock(path: &Path, lock_file_name: &str) -> Result<(), String> {
    match replayable_lock(path) {
        Ok(false) => Ok(()),
        Ok(true) => Err(format!(
            "lock file {lock_file_name} refused: {REPLAYABLE_LOCK}"
        )),
        Err(e) => Err(format!("data-dir lock {lock_file_name}: {e}")),
    }
}

/// Is the lock database at `path` one [`refuse_replayable_lock`] refuses:
/// not empty, with a `-journal` or `-wal` beside it? Looked at only, for a
/// caller that tells that refusal from a lock another holder keeps
/// ([`crate::relay_allow::relay_is_running`]).
pub(crate) fn replayable_lock(path: &Path) -> std::io::Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() && meta.len() == 0 => return Ok(false),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e),
    }
    for suffix in ["-journal", "-wal"] {
        match std::fs::symlink_metadata(sqlite_sidecar(path, suffix)) {
            Ok(_) => return Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(false)
}

impl DataDirLock {
    pub fn acquire(data_dir: &Path, lock_file_name: &str) -> Result<Self, String> {
        Self::acquire_within(data_dir, lock_file_name, DATA_DIR_LOCK_WAIT)
    }

    /// [`Self::acquire`] with a caller-chosen wait, for locks whose holders
    /// legitimately keep them longer than the 10 s default (a send that is
    /// waiting on the network, say). Same lock file and same failure text.
    pub fn acquire_within(
        data_dir: &Path,
        lock_file_name: &str,
        wait: Duration,
    ) -> Result<Self, String> {
        // Not in a pause's last moments (`with_no_lock_after`).
        refuse_new_lock(&format!("data-dir lock {lock_file_name}"))?;
        let path = data_dir.join(lock_file_name);
        // Before anything in the folder is created or changed (WINLIN-1).
        refuse_replayable_lock(&path, lock_file_name)?;
        // Creates/tightens the owner-only data dir, then a 0600 lock file.
        let connection = open_private_data_dir_sqlite(&path).map_err(|e| e.to_string())?;
        begin_exclusive(&connection, wait)
            .map_err(|e| format!("data-dir lock {lock_file_name}: {e}"))?;
        Ok(Self {
            _connection: connection,
            _held: HeldMark::new(),
        })
    }

    /// [`Self::acquire_within`] of a lock file that exists already: `None`
    /// when there is none, and none is created (privacy pack PP.6: an older
    /// build's per-friend lock name is taken while it exists, never made).
    /// Same failure text as [`Self::acquire_within`].
    pub fn acquire_existing_within(
        data_dir: &Path,
        lock_file_name: &str,
        wait: Duration,
    ) -> Result<Option<Self>, String> {
        refuse_new_lock(&format!("data-dir lock {lock_file_name}"))?;
        let path = data_dir.join(lock_file_name);
        match std::fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_file() => {}
            Ok(_) => {
                return Err(format!(
                    "data-dir lock {lock_file_name}: not a regular file"
                ))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("data-dir lock {lock_file_name}: {e}")),
        }
        refuse_replayable_lock(&path, lock_file_name)?;
        let flags =
            rusqlite::OpenFlags::SQLITE_OPEN_READ_WRITE | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let connection = match rusqlite::Connection::open_with_flags(&path, flags) {
            Ok(connection) => connection,
            // Removed in between (its holder let it go and deleted it).
            Err(_) if std::fs::symlink_metadata(&path).is_err() => return Ok(None),
            Err(e) => return Err(format!("data-dir lock {lock_file_name}: {e}")),
        };
        begin_exclusive(&connection, wait)
            .map_err(|e| format!("data-dir lock {lock_file_name}: {e}"))?;
        Ok(Some(Self {
            _connection: connection,
            _held: HeldMark::new(),
        }))
    }
}

/// Temp name for [`atomic_write_private`]. It must never depend on the file
/// contents (often secret key material): a directory listing would otherwise
/// leak secret bits. The suffix is 64 bits from the OS CSPRNG.
fn private_temp_path(parent: &Path, path: &Path) -> PathBuf {
    use rand::RngCore;
    parent.join(format!(
        ".{}.tmp.{:016x}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("raven"),
        rand::rngs::OsRng.next_u64()
    ))
}

/// Flush a directory entry after a rename or create has already committed.
///
/// Best effort on purpose, and the single policy for every atomic writer: the
/// new file is complete and in place by now, so a failing directory fsync (a
/// filesystem that cannot fsync a directory, such as some SMB / exFAT / FUSE
/// mounts) must not turn a finished write into a reported failure that callers
/// then retry forever. The file's own contents were fsynced before the rename,
/// so the worst case after a crash is the previous complete file, never a torn
/// one. A no-op on non-Unix targets.
pub fn sync_dir_best_effort(dir: &Path) {
    #[cfg(unix)]
    if let Ok(handle) = std::fs::File::open(dir) {
        let _ = handle.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Atomically replace `path` (temp + rename) with owner-only mode on Unix.
/// On Windows the temp file is created exclusively and unshared, gets the
/// owner-only DACL before anything is written, is synced, then renamed over
/// the destination (MoveFileEx REPLACE_EXISTING; the DACL moves with it) —
/// never a torn partial write.
pub fn atomic_write_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    atomic_write_private_verified(path, contents, |_| Ok(()))
}

/// [`atomic_write_private`] that hands the complete, synced temp file to
/// `verify` before the rename (privacy pack PP.3: a sealed file must open to
/// exactly the bytes it replaces). An `Err` from `verify` removes the temp
/// file and leaves `path` as it was.
pub(crate) fn atomic_write_private_verified(
    path: &Path,
    contents: &[u8],
    verify: impl FnOnce(&Path) -> Result<(), String>,
) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "atomic write: missing parent".to_string())?;
    create_private_parents(parent)?;
    let tmp = private_temp_path(parent, path);

    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let write = (|| -> Result<(), String> {
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| e.to_string())?;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
            f.write_all(contents).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            Ok(())
        })()
        .and_then(|()| verify(&tmp));
        if let Err(e) = write {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        sync_dir_best_effort(parent);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        // The unshared handle closes at the end of the closure, before `verify`
        // opens the file.
        let write = (|| -> Result<(), String> {
            let mut f = open_new_private(&tmp)?;
            f.write_all(contents).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            Ok(())
        })()
        .and_then(|()| verify(&tmp));
        if let Err(e) = write {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp, path) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        Ok(())
    }
}

/// Create `path` exclusively with owner-only mode on Unix (the owner-only DACL
/// on Windows, set before anything is written). Fails when the file already
/// exists. First-install writes of secret material must use this — never a
/// replace-capable write.
pub fn create_new_private(path: &Path, contents: &[u8]) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "create-new write: missing parent".to_string())?;
    create_private_parents(parent)?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        if let Err(e) = (|| -> Result<(), String> {
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| e.to_string())?;
            f.write_all(contents).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            Ok(())
        })() {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        sync_dir_best_effort(parent);
        Ok(())
    }
    #[cfg(not(unix))]
    {
        use std::io::Write;
        let mut f = open_new_private(path)?;
        let written = (|| -> Result<(), String> {
            f.write_all(contents).map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
            Ok(())
        })();
        // Closed first: an unshared handle would block the removal.
        drop(f);
        if let Err(e) = written {
            let _ = std::fs::remove_file(path);
            return Err(e);
        }
        Ok(())
    }
}

/// Shared by the PP.2 tests of every SQLite store: a random marker written
/// through the store, then looked for in the database file.
#[cfg(test)]
pub(crate) mod scrub_test {
    use std::path::{Path, PathBuf};

    /// 32 random bytes: nothing a store writes on its own.
    pub(crate) fn marker() -> [u8; 32] {
        rand::random()
    }

    fn wal_path(db: &Path) -> PathBuf {
        let mut name = db.as_os_str().to_os_string();
        name.push("-wal");
        PathBuf::from(name)
    }

    /// Whether the main database file holds `marker`, as bytes or as hex.
    pub(crate) fn main_file_holds(db: &Path, marker: &[u8]) -> bool {
        let bytes = std::fs::read(db).expect("the main database file");
        assert!(!bytes.is_empty(), "{} is empty", db.display());
        let hex = hex::encode(marker);
        bytes.windows(marker.len()).any(|window| window == marker)
            || bytes
                .windows(hex.len())
                .any(|window| window.eq_ignore_ascii_case(hex.as_bytes()))
    }

    /// The size of the database's WAL; 0 when there is none.
    pub(crate) fn wal_len(db: &Path) -> u64 {
        std::fs::metadata(wal_path(db)).map_or(0, |meta| meta.len())
    }

    /// `PRAGMA secure_delete` on `conn`.
    pub(crate) fn secure_delete(conn: &rusqlite::Connection) -> i64 {
        conn.query_row("PRAGMA secure_delete", [], |row| row.get(0))
            .unwrap()
    }

    /// Before the delete: a completed checkpoint has put the marker into the
    /// main file, so its absence later means something.
    pub(crate) fn assert_written(conn: &rusqlite::Connection, db: &Path, marker: &[u8]) {
        let checkpoint = super::checkpoint_truncate(conn).unwrap();
        assert!(checkpoint.completed(), "{checkpoint:?}");
        assert!(
            main_file_holds(db, marker),
            "the marker never reached {}",
            db.display()
        );
    }

    /// After the delete and a completed checkpoint: the marker is gone from
    /// the main file and the WAL is empty. An empty WAL proves nothing about
    /// the freed disk blocks its old frames were in (PP.2's honest scope).
    pub(crate) fn assert_scrubbed(db: &Path, marker: &[u8]) {
        assert!(
            !main_file_holds(db, marker),
            "the deleted marker is still readable in {}",
            db.display()
        );
        assert_eq!(wal_len(db), 0, "the WAL was not emptied");
    }
}

/// Security review 2026-11, WINLIN-1: what the owner of a folder plants so
/// that SQLite deletes a file outside it when another account takes a lock
/// there. Shared by the lock tests here and the relay folder's.
#[cfg(test)]
pub(crate) mod lock_replay_test {
    use std::path::{Path, PathBuf};

    /// Words of the refusal ([`super::DataDirLock`]).
    pub(crate) const REFUSED: &str = "journal or WAL";

    /// What [`victim`] holds.
    pub(crate) const VICTIM_TEXT: &[u8] = b"keep me\n";

    /// A file outside every Raven folder. Not empty: SQLite deletes only a
    /// super-journal that is not empty (unixAccess).
    pub(crate) fn victim(outside: &Path) -> PathBuf {
        let victim = outside.join("victim.conf");
        std::fs::write(&victim, VICTIM_TEXT).unwrap();
        victim
    }

    /// `victim` is still there, as it was.
    pub(crate) fn assert_untouched(victim: &Path) {
        assert_eq!(
            std::fs::read(victim).ok().as_deref(),
            Some(VICTIM_TEXT),
            "SQLite deleted {}, a file outside the folder",
            victim.display()
        );
    }

    /// Plants, in `dir`, a lock database `lock` that is not empty (512
    /// bytes, not even a SQLite header: the pager replays a journal before
    /// it reads a page) and a rollback journal beside it whose first byte is
    /// not zero and whose only content is a super-journal trailer naming
    /// `victim` (sqlite3.c readSuperJournal: the name, its length and its
    /// byte sum as big-endian u32, then the journal magic). SQLite takes the
    /// journal as hot, finds no header in it to play back, deletes it, and
    /// then deletes the super-journal it names (pager_delsuper), as whoever
    /// opened the lock.
    pub(crate) fn plant_hot_journal(dir: &Path, lock: &str, victim: &Path) {
        let name = victim
            .to_str()
            .filter(|name| name.is_ascii())
            .expect("an ASCII temp path")
            .as_bytes();
        let mut journal = vec![b'X'];
        journal.extend_from_slice(name);
        journal.extend_from_slice(&u32::try_from(name.len()).unwrap().to_be_bytes());
        let sum: u32 = name.iter().map(|&byte| u32::from(byte)).sum();
        journal.extend_from_slice(&sum.to_be_bytes());
        journal.extend_from_slice(&[0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7]);
        std::fs::write(dir.join(lock), [1u8; 512]).unwrap();
        std::fs::write(dir.join(format!("{lock}-journal")), journal).unwrap();
    }

    /// Plants, in `dir`, a lock database `lock` in WAL mode and the `-wal`
    /// beside it that holds its last transaction (a table `planted` with one
    /// row): both copied from a database whose connection was still open,
    /// before any checkpoint. SQLite recovers that transaction into the lock
    /// (and makes a `-shm`) as whoever opens it. Proven on a second copy of
    /// the pair, from which SQLite reads the row.
    pub(crate) fn plant_wal(dir: &Path, lock: &str) {
        let scratch = tempfile::tempdir().unwrap();
        let db = scratch.path().join("planted.sqlite");
        let conn = rusqlite::Connection::open(&db).unwrap();
        let mode: String = conn
            .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
        conn.execute_batch(
            "PRAGMA wal_autocheckpoint=0; CREATE TABLE planted(x); \
             INSERT INTO planted VALUES (1);",
        )
        .unwrap();
        let wal = scratch.path().join("planted.sqlite-wal");
        let copy_to = |to: &Path| {
            std::fs::copy(&db, to.join(lock)).unwrap();
            std::fs::copy(&wal, to.join(format!("{lock}-wal"))).unwrap();
        };
        copy_to(dir);
        let proof = tempfile::tempdir().unwrap();
        copy_to(proof.path());
        drop(conn);
        assert!(std::fs::metadata(dir.join(lock)).unwrap().len() > 0);
        let row: i64 = rusqlite::Connection::open(proof.path().join(lock))
            .unwrap()
            .query_row("SELECT x FROM planted", [], |row| row.get(0))
            .expect("SQLite recovers the planted transaction");
        assert_eq!(row, 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Off iOS a profile's keys stay bound to its canonical path, exactly
    /// as before `profile_binding_path` existed.
    #[cfg(not(target_os = "ios"))]
    #[test]
    fn the_binding_path_is_the_canonical_path_off_ios() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            profile_binding_path(dir.path()),
            std::fs::canonicalize(dir.path()).unwrap()
        );
        let missing = dir.path().join("not-yet");
        assert_eq!(profile_binding_path(&missing), missing);
    }

    /// iOS's rule: a profile in the program's container and one in an app
    /// group's folder at the same place below are bound alike (so the
    /// profile move changes no key); the container wins where both could
    /// apply; any other path is no iOS binding.
    #[test]
    fn a_profile_in_an_app_group_is_bound_to_its_place_in_the_group() {
        let uuid = "0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9";
        let home = PathBuf::from(format!(
            "/private/var/mobile/Containers/Data/Application/{uuid}"
        ));
        let group = format!("/private/var/mobile/Containers/Shared/AppGroup/{uuid}");
        let place = "Library/Application Support/Raven";
        let in_home = container_binding(&home.join(place), Some(&home)).unwrap();
        let in_group = container_binding(&Path::new(&group).join(place), Some(&home)).unwrap();
        assert_eq!(in_home, Path::new("ios-app-container").join(place));
        assert_eq!(in_group, in_home);
        // The tunnel's own container is another HOME: the group's profile is
        // bound alike there too.
        let tunnel = PathBuf::from(format!(
            "/private/var/mobile/Containers/Data/PluginKitPlugin/{uuid}"
        ));
        assert_eq!(
            container_binding(&Path::new(&group).join(place), Some(&tunnel)),
            Some(in_home.clone())
        );
        // Another place below the group: another binding.
        assert_ne!(
            container_binding(&Path::new(&group).join("Library/watch-node/s"), Some(&home)),
            Some(in_home.clone())
        );
        // The group's folder itself, and the container itself.
        assert_eq!(
            container_binding(Path::new(&group), None),
            Some(PathBuf::from("ios-app-container"))
        );
        assert_eq!(
            container_binding(&home, Some(&home)),
            Some(PathBuf::from("ios-app-container"))
        );
        // Neither: no iOS binding (the canonical path is the binding).
        for other in [
            "/private/var/mobile/Containers/Shared/AppGroup/not-a-uuid/Library".to_owned(),
            format!("/private/var/mobile/Containers/Data/Application/{uuid}x/Library"),
            "/Users/x/raven".to_owned(),
        ] {
            assert_eq!(
                container_binding(Path::new(&other), Some(&home)),
                None,
                "{other}"
            );
        }
        assert_eq!(container_binding(Path::new("/Users/x/raven"), None), None);
    }

    /// The desktop tests' stand-in for iOS binds a test's own folders as iOS
    /// would, on that thread only, and only while it is set.
    #[cfg(all(unix, not(target_os = "ios")))]
    #[test]
    fn the_desktop_stand_in_for_ios_binds_as_ios_only_while_set() {
        let dir = tempfile::tempdir().unwrap();
        let root = std::fs::canonicalize(dir.path()).unwrap();
        let home = root.join("Containers/Data/Application/0A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9");
        let group = root.join("Containers/Shared/AppGroup/1A1B2C3D-4E5F-6071-8293-A4B5C6D7E8F9");
        std::fs::create_dir_all(home.join("Library/p")).unwrap();
        std::fs::create_dir_all(group.join("Library/p")).unwrap();
        assert_eq!(
            profile_binding_path(&group.join("Library/p")),
            group.join("Library/p")
        );
        bind_as_ios_for_test(Some(&home));
        let bound = Path::new("ios-app-container/Library/p");
        assert_eq!(profile_binding_path(&home.join("Library/p")), bound);
        assert_eq!(profile_binding_path(&group.join("Library/p")), bound);
        let elsewhere = std::thread::spawn({
            let group = group.clone();
            move || profile_binding_path(&group.join("Library/p"))
        })
        .join()
        .unwrap();
        assert_eq!(elsewhere, group.join("Library/p"));
        bind_as_ios_for_test(None);
        assert_eq!(
            profile_binding_path(&home.join("Library/p")),
            home.join("Library/p")
        );
    }

    /// iOS: a profile inside the app's container is bound to its place in
    /// the container, which survives the container moving.
    #[cfg(target_os = "ios")]
    #[test]
    fn the_binding_path_is_container_relative_on_ios() {
        let home = std::fs::canonicalize(std::env::var_os("HOME").expect("HOME")).unwrap();
        let dir = tempfile::tempdir_in(&home).unwrap();
        let inside = std::fs::canonicalize(dir.path()).unwrap();
        let rel = inside.strip_prefix(&home).unwrap();
        assert_eq!(
            profile_binding_path(dir.path()),
            Path::new("ios-app-container").join(rel)
        );
    }

    #[test]
    fn raven_env_wins_over_ash_and_home() {
        let p = resolve_raven_data_dir(
            Some(PathBuf::from("/explicit/raven")),
            Some(PathBuf::from("/explicit/ash")),
            Some(PathBuf::from("/home/u")),
        );
        assert_eq!(p, PathBuf::from("/explicit/raven"));
    }

    #[test]
    fn ash_env_wins_when_raven_env_absent() {
        let p = resolve_raven_data_dir(
            None,
            Some(PathBuf::from("/explicit/ash")),
            Some(PathBuf::from("/home/u")),
        );
        assert_eq!(p, PathBuf::from("/explicit/ash"));
    }

    #[test]
    fn empty_env_values_are_ignored() {
        let home = tempfile::tempdir().unwrap();
        let p = resolve_raven_data_dir(
            Some(PathBuf::from("")),
            Some(PathBuf::from("")),
            Some(home.path().to_path_buf()),
        );
        assert_eq!(p, home.path().join(".raven"));
    }

    #[test]
    fn keeps_existing_raven_ash_when_raven_absent() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".raven-ash")).unwrap();
        let p = resolve_raven_data_dir(None, None, Some(home.path().to_path_buf()));
        assert_eq!(p, home.path().join(".raven-ash"));
    }

    #[test]
    fn prefers_raven_when_both_exist() {
        let home = tempfile::tempdir().unwrap();
        std::fs::create_dir(home.path().join(".raven-ash")).unwrap();
        std::fs::create_dir(home.path().join(".raven")).unwrap();
        let p = resolve_raven_data_dir(None, None, Some(home.path().to_path_buf()));
        assert_eq!(p, home.path().join(".raven"));
    }

    #[test]
    fn defaults_to_raven_when_neither_exists() {
        let home = tempfile::tempdir().unwrap();
        let p = resolve_raven_data_dir(None, None, Some(home.path().to_path_buf()));
        assert_eq!(p, home.path().join(".raven"));
    }

    /// A missing HOME used to resolve to the working-directory-relative
    /// `./raven-data`, silently giving every working directory its own
    /// identity, history and queue.
    #[test]
    fn missing_home_is_never_a_cwd_relative_profile() {
        let p = resolve_raven_data_dir(None, None, None);
        assert!(p.is_absolute(), "{p:?}");
        assert!(is_unresolved_data_dir(&p), "{p:?}");
        let err = try_resolve_raven_data_dir(None, None, None).unwrap_err();
        assert!(
            err.contains("HOME") && err.contains("RAVEN_DATA_DIR"),
            "{err}"
        );
        // The placeholder can never be created or written into.
        let err = ensure_private_dir(&p).unwrap_err();
        assert!(err.contains("RAVEN_DATA_DIR"), "{err}");
        assert!(atomic_write_private(&p.join("x.json"), b"{}").is_err());
        assert!(open_private_sqlite(&p.join("q.sqlite")).is_err());
        assert!(DataDirLock::acquire(&p, ".probe.lock.sqlite").is_err());
    }

    #[test]
    fn empty_or_relative_home_counts_as_missing() {
        for home in [
            PathBuf::from(""),
            PathBuf::from("."),
            PathBuf::from("rel/home"),
        ] {
            let p = resolve_raven_data_dir(None, None, Some(home.clone()));
            assert!(is_unresolved_data_dir(&p), "{home:?} -> {p:?}");
            assert!(try_resolve_raven_data_dir(None, None, Some(home)).is_err());
        }
    }

    #[test]
    fn explicit_data_dir_does_not_need_home() {
        let p = try_resolve_raven_data_dir(Some(PathBuf::from("/explicit/raven")), None, None);
        assert_eq!(p.unwrap(), PathBuf::from("/explicit/raven"));
        let p = try_resolve_raven_data_dir(None, Some(PathBuf::from("/explicit/ash")), None);
        assert_eq!(p.unwrap(), PathBuf::from("/explicit/ash"));
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_is_owner_only() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("contacts.json");
        atomic_write_private(&path, b"[]").unwrap();
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert_eq!(std::fs::read(&path).unwrap(), b"[]");
    }

    #[test]
    fn create_new_private_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("identity.seed");
        create_new_private(&path, b"first").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"first");
        assert!(create_new_private(&path, b"second").is_err());
        assert_eq!(std::fs::read(&path).unwrap(), b"first");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn atomic_temp_names_come_from_csprng_not_contents() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("device_x25519.secret");
        let names: std::collections::HashSet<PathBuf> = (0..64)
            .map(|_| private_temp_path(dir.path(), &target))
            .collect();
        assert_eq!(names.len(), 64, "temp suffixes must be random per call");
        // Same secret written twice leaves no content-derived temp behind.
        atomic_write_private(&target, &[0x42; 32]).unwrap();
        atomic_write_private(&target, &[0x42; 32]).unwrap();
        let leftovers: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().contains(".tmp."))
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
    }

    #[cfg(unix)]
    #[test]
    fn data_dir_is_created_and_tightened_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let fresh = root.path().join("a").join("raven");
        ensure_private_dir(&fresh).unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&fresh), 0o700);

        let legacy = root.path().join("legacy");
        std::fs::create_dir(&legacy).unwrap();
        std::fs::set_permissions(&legacy, std::fs::Permissions::from_mode(0o755)).unwrap();
        let _lock = DataDirLock::acquire(&legacy, ".probe.lock.sqlite").unwrap();
        assert_eq!(
            mode(&legacy),
            0o700,
            "existing data dir must lose group/other access"
        );
        assert_eq!(mode(&legacy.join(".probe.lock.sqlite")), 0o600);
    }

    /// Review KS-2: the mode alone made a folder private. A folder another
    /// account owns is refused whatever its mode (its owner can open it again
    /// at any time, and read, rename or replace what is written in it), and
    /// it is never changed. Root may use any folder (an administrator's own
    /// choice; the Linux relay kit checks the relay's folder as the relay's
    /// account). Another account is a seam (`AsAccountForTests`): no file
    /// changes its owner.
    #[cfg(unix)]
    #[test]
    fn a_private_dir_another_account_owns_is_refused_whatever_its_mode() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let theirs = root.path().join("theirs");
        let loose = root.path().join("loose");
        for (dir, bits) in [(&theirs, 0o700), (&loose, 0o755)] {
            std::fs::create_dir(dir).unwrap();
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(bits)).unwrap();
        }
        {
            let _other = AsAccountForTests::another();
            for dir in [&theirs, &loose] {
                let refused = ensure_private_dir(dir).unwrap_err();
                assert!(
                    refused.contains("belongs to another account"),
                    "{}: {refused}",
                    dir.display()
                );
                // Every store's lock goes through the same rule.
                assert!(DataDirLock::acquire(dir, ".probe.lock.sqlite").is_err());
                assert!(!dir.join(".probe.lock.sqlite").exists());
                assert!(owned_by_another_account(dir).unwrap());
            }
            assert_eq!(
                mode(&loose),
                0o755,
                "another account's folder is not changed"
            );
        }
        {
            let _root = AsAccountForTests::uid(0);
            assert!(!owned_by_another_account(&theirs).unwrap());
            ensure_private_dir(&theirs).unwrap();
        }
        // The account that owns them may.
        assert!(!owned_by_another_account(&loose).unwrap());
        ensure_private_dir(&theirs).unwrap();
        ensure_private_dir(&loose).unwrap();
        assert_eq!(mode(&loose), 0o700);
    }

    /// Review KS-2 on Windows: a private folder's owner must be the user,
    /// SYSTEM or the Administrators group (the owner of what an elevated
    /// administrator creates). Another user, the Users group or a well known
    /// SID such as Everyone owns no Raven folder.
    #[test]
    fn a_windows_private_folder_belongs_to_the_user() {
        let user = "S-1-5-21-111-222-333-1001";
        for owner in [user, "S-1-5-18", "S-1-5-32-544"] {
            assert!(windows_owner_may_hold(owner, user), "{owner}");
        }
        for owner in [
            "S-1-5-21-111-222-333-1002",
            "S-1-5-21-111-222-333-10011",
            "S-1-5-32-545",
            "S-1-1-0",
            "S-1-5-7",
            "S-1-5-11",
            "",
        ] {
            assert!(!windows_owner_may_hold(owner, user), "{owner:?}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_never_chmods_an_existing_user_chosen_parent() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let export_dir = root.path().join("Desktop");
        std::fs::create_dir(&export_dir).unwrap();
        std::fs::set_permissions(&export_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        atomic_write_private(&export_dir.join("prekey.json"), b"{}").unwrap();
        assert_eq!(
            std::fs::metadata(&export_dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        let created = root.path().join("new").join("nested");
        atomic_write_private(&created.join("x.json"), b"{}").unwrap();
        assert_eq!(
            std::fs::metadata(&created).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    /// A SQLite sidecar another connection is deleting denies access on
    /// Windows until it is gone: the look is made again, a bounded number of
    /// times, and only for that answer. A file that stays denied is refused
    /// with its own words, and so is every other failure, at once.
    #[test]
    fn a_denied_look_is_made_again_until_the_file_is_gone_and_no_longer() {
        let tries = |answers: &dyn Fn(u32) -> Result<(), (u32, String)>| {
            let (mut looks, mut pauses) = (0, 0);
            let got = while_denied(
                || {
                    looks += 1;
                    answers(looks)
                },
                &mut || pauses += 1,
            );
            (got, looks, pauses)
        };
        let denied = || Err((ACCESS_DENIED, "Access is denied. (os error 5)".to_owned()));
        assert_eq!(tries(&|_| Ok(())), (Ok(()), 1, 0));
        assert_eq!(
            tries(&|look| if look < 4 { denied() } else { Ok(()) }),
            (Ok(()), 4, 3)
        );
        assert_eq!(
            tries(&|_| denied()),
            (
                Err("Access is denied. (os error 5)".to_owned()),
                DENIED_LOOKS,
                DENIED_LOOKS - 1
            )
        );
        for code in [0, 2, 32] {
            assert_eq!(
                tries(&|_| Err((code, "other".to_owned()))),
                (Err("other".to_owned()), 1, 0),
                "code {code}"
            );
        }
    }

    /// The same with Windows itself: a journal whose delete waits for the
    /// last handle to close. An opener of its database that comes in that
    /// moment was refused (`Access is denied. (os error 5)`; CI's
    /// `concurrent_openers_set_a_corrupt_file_aside_once`). Now it looks
    /// again, and one whose handle never closes is still refused.
    #[cfg(windows)]
    #[test]
    fn a_journal_on_its_way_out_does_not_refuse_the_database() {
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FileDispositionInfo, SetFileInformationByHandle, DELETE, FILE_DISPOSITION_INFO,
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("probe.sqlite");
        prepare_private_data_dir_sqlite_file(&path).unwrap();
        let journal = sqlite_sidecar(&path, "-journal");
        let on_its_way_out = || {
            std::fs::write(&journal, b"").unwrap();
            let file = std::fs::OpenOptions::new()
                .access_mode(DELETE)
                .open(&journal)
                .unwrap();
            let gone = FILE_DISPOSITION_INFO { DeleteFile: 1 };
            // SAFETY: `file` is open with DELETE for the call; `gone` is the
            // struct this class takes, with its size.
            let ok = unsafe {
                SetFileInformationByHandle(
                    file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE,
                    FileDispositionInfo,
                    std::ptr::from_ref(&gone).cast(),
                    std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            };
            assert_ne!(ok, 0, "{}", std::io::Error::last_os_error());
            file
        };
        let held = on_its_way_out();
        let mut pauses = 0;
        let refused = restrict_private_sqlite_files_pausing(&path, &mut || pauses += 1);
        assert!(refused.unwrap_err().contains("os error 5"));
        assert_eq!(pauses, DENIED_LOOKS - 1);
        drop(held);
        // Its handle closes in the first pause; a virus scanner's own handle
        // may keep it a moment longer.
        let mut held = Some(on_its_way_out());
        restrict_private_sqlite_files_pausing(&path, &mut || {
            drop(held.take());
            std::thread::sleep(DENIED_PAUSE);
        })
        .unwrap();
        assert!(held.is_none(), "the journal was looked at while it went");
        assert!(!journal.exists());
    }

    /// E2 r9 (win-c): a SQLite journal that vanished while its ACL was set
    /// failed the outbox with the FAT32 hint on an NTFS drive. A file that
    /// is gone (os error 2 or 3) is benign; the hint comes only when the
    /// volume keeps no ACLs.
    #[test]
    fn owner_only_refusal_names_fat32_only_for_a_volume_without_acls() {
        assert!(acl_error_means_gone(2) && acl_error_means_gone(3));
        assert!(!acl_error_means_gone(5), "access denied is a real failure");
        assert!(!acl_error_means_gone(0));
        let why = "The system cannot find the file specified. (os error 2)";
        for volume in [Some(true), None] {
            let text = owner_only_refusal(r"C:\p\.lock.sqlite-journal", why, volume);
            assert_eq!(
                text,
                format!(r"cannot restrict C:\p\.lock.sqlite-journal to owner-only: {why}")
            );
            assert!(!text.contains("FAT32"), "{text}");
        }
        let fat = owner_only_refusal(r"E:\raven", "Access is denied. (os error 5)", Some(false));
        assert!(fat.contains("FAT32") && fat.contains("NTFS"), "{fat}");
    }

    #[cfg(unix)]
    #[test]
    fn private_sqlite_database_and_sidecars_are_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("queue.sqlite");
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        {
            let conn = open_private_sqlite(&path).unwrap();
            conn.execute_batch(
                "PRAGMA journal_mode=WAL; CREATE TABLE t(x); INSERT INTO t VALUES (1);",
            )
            .unwrap();
            assert_eq!(mode(&path), 0o600);
            assert_eq!(mode(&sqlite_sidecar(&path, "-wal")), 0o600);
            assert_eq!(mode(&sqlite_sidecar(&path, "-shm")), 0o600);
        }
        // Files left world-readable by an older build are tightened on open.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let stale_wal = sqlite_sidecar(&path, "-wal");
        if stale_wal.exists() {
            std::fs::set_permissions(&stale_wal, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        let _conn = open_private_sqlite(&path).unwrap();
        assert_eq!(mode(&path), 0o600);
        if stale_wal.exists() {
            assert_eq!(mode(&stale_wal), 0o600);
        }
    }

    /// A database path chosen by the caller (`--forward-db`) must never cost an
    /// existing directory its permissions: not a shared scratch dir (root would
    /// turn /tmp from 1777 into 1700), not a user dir such as `~/Documents` or
    /// a group project dir. Only the data-dir flavour locks its directory.
    #[cfg(unix)]
    #[test]
    fn private_sqlite_never_chmods_an_existing_caller_chosen_parent() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let chmod = |p: &Path, m: u32| {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap()
        };

        for (name, dir_mode) in [
            ("scratch", 0o1777),
            ("Documents", 0o755),
            ("project", 0o775),
        ] {
            let dir = root.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            chmod(&dir, dir_mode);
            drop(open_private_sqlite(&dir.join("fwd.sqlite")).unwrap());
            assert_eq!(mode(&dir), dir_mode, "{name} must be left alone");
            assert_eq!(mode(&dir.join("fwd.sqlite")), 0o600, "{name}");
        }

        // Missing parents are still created owner-only.
        let nested = root.path().join("new").join("dir");
        drop(open_private_sqlite(&nested.join("fwd.sqlite")).unwrap());
        assert_eq!(mode(&nested), 0o700);
        assert_eq!(mode(&root.path().join("new")), 0o700);

        // The data-dir flavour tightens an existing directory, even a shared
        // one: private state must not be kept in a shared directory.
        let shared = root.path().join("scratch");
        chmod(&shared, 0o1777);
        drop(open_private_data_dir_sqlite(&shared.join("lock.sqlite")).unwrap());
        assert_eq!(mode(&shared) & 0o777, 0o700);
        let profile = root.path().join("Documents");
        chmod(&profile, 0o755);
        drop(open_private_data_dir_sqlite(&profile.join("queue.sqlite")).unwrap());
        assert_eq!(mode(&profile), 0o700);
    }

    #[cfg(unix)]
    #[test]
    fn private_sqlite_refuses_symlinked_database() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("elsewhere.sqlite");
        std::fs::write(&real, b"").unwrap();
        let link = dir.path().join("queue.sqlite");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(open_private_sqlite(&link).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_replaces_existing_content() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        atomic_write_private(&path, b"v1").unwrap();
        atomic_write_private(&path, b"v2-longer").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"v2-longer");
    }

    /// A second profile's LAN listener is never suggested on a port RAVEN
    /// itself uses, the friend relay's 7427 included (ash skips them all).
    #[test]
    fn reserved_ports_hold_the_friend_relay_port() {
        assert_eq!(RESERVED_RAVEN_PORTS, [7421, 7422, 7423, 7427]);
        assert!(RESERVED_RAVEN_PORTS.contains(&crate::p2p_route::FRIEND_RELAY_PORT));
        assert_eq!(DEFAULT_P2P_PORT, crate::p2p_route::DEFAULT_P2P_PORT);
        let lan: std::net::SocketAddr = DEFAULT_LAN_LISTEN.parse().unwrap();
        assert_eq!(lan.port(), DEFAULT_LAN_PORT);
        assert!(!RESERVED_RAVEN_PORTS.contains(&lan.port()));
    }

    /// Phase 3 P3.2: `auto` and `auto:PORT` are the automatic listener;
    /// anything else is kept as given for the listener to bind.
    #[test]
    fn parse_lan_listen_table() {
        let auto = |port| Ok(LanListen::Auto { port });
        let fixed = |s: &str| Ok(LanListen::Fixed(s.into()));
        for (raw, want) in [
            ("auto", auto(7420)),
            (" AUTO ", auto(7420)),
            ("auto:7424", auto(7424)),
            ("Auto:1", auto(1)),
            ("auto:65535", auto(65535)),
            ("0.0.0.0:7420", fixed("0.0.0.0:7420")),
            ("[::]:7420", fixed("[::]:7420")),
            ("[fe80::1%en0]:7420", fixed("[fe80::1%en0]:7420")),
            ("127.0.0.1:0", fixed("127.0.0.1:0")),
            (" 192.168.1.5:7420 ", fixed("192.168.1.5:7420")),
            ("automatic", fixed("automatic")),
        ] {
            assert_eq!(parse_lan_listen(raw), want, "{raw:?}");
        }
        assert_eq!(parse_lan_listen(LAN_LISTEN_AUTO), auto(DEFAULT_LAN_PORT));
        for bad in [
            "",
            "  ",
            "auto:",
            "auto:0",
            "auto:70000",
            "auto:-1",
            "auto:x",
            "auto: 7420",
        ] {
            let err = parse_lan_listen(bad).unwrap_err();
            assert!(
                err.contains("\"auto:PORT\" (port 1-65535)"),
                "{bad:?}: {err}"
            );
        }
    }

    /// Phase 6b P6.36: only a bare `auto` takes the profile's picked port;
    /// a value that names a port, and every value of a profile without one,
    /// stays as given.
    #[test]
    fn profile_lan_listen_table() {
        for (raw, chosen, want) in [
            ("auto", Some(43_210), "auto:43210"),
            (" AUTO ", Some(43_210), "auto:43210"),
            ("auto", None, "auto"),
            ("auto:7424", Some(43_210), "auto:7424"),
            ("0.0.0.0:7420", Some(43_210), "0.0.0.0:7420"),
            ("127.0.0.1:0", Some(43_210), "127.0.0.1:0"),
            ("automatic", Some(43_210), "automatic"),
        ] {
            assert_eq!(profile_lan_listen(raw, chosen), want, "{raw:?} {chosen:?}");
        }
        assert_eq!(
            parse_lan_listen(&profile_lan_listen("auto", Some(43_210))),
            Ok(LanListen::Auto { port: 43_210 })
        );
    }

    /// Phase 3 P3.2: an `auto` listener's source rule. 100.64.0.0/10 is not
    /// local (owner decision); `on_link` adds this computer's own networks.
    #[test]
    fn lan_source_is_local_table() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for local in [
            "127.0.0.1",
            "::1",
            "10.1.2.3",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.2",
            "169.254.10.20",
            "fe80::1",
            "febf::1",
            "fc00::1",
            "fd12:3456::1",
            "::ffff:192.168.1.2",
        ] {
            assert!(lan_source_is_local(ip(local), |_| false), "{local}");
        }
        for remote in [
            "100.64.0.1",
            "100.127.255.254",
            "8.8.8.8",
            "172.32.0.1",
            "2001:db8::1",
            "fec0::1",
            "::ffff:8.8.8.8",
        ] {
            assert!(!lan_source_is_local(ip(remote), |_| false), "{remote}");
            assert!(lan_source_is_local(ip(remote), |_| true), "{remote}");
            let only = ip(remote);
            assert!(lan_source_is_local(ip(remote), |at| at == only), "{remote}");
        }
        assert!(!lan_source_is_local(ip("100.64.0.1"), |at| at == ip("100.64.0.2")));
    }

    /// A WAL database with one table, its connection hardened, waiting at
    /// most `wait` for other connections.
    fn scrub_db(db: &Path, wait: Duration) -> rusqlite::Connection {
        let conn = open_private_sqlite(db).unwrap();
        conn.busy_timeout(wait).unwrap();
        harden_sqlite(&conn).unwrap();
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; CREATE TABLE IF NOT EXISTS t(v BLOB NOT NULL);",
        )
        .unwrap();
        conn
    }

    /// PP.2: the bundled SQLite leaves deleted bytes in place unless a
    /// connection asks otherwise.
    #[test]
    fn harden_sqlite_turns_secure_delete_on() {
        let dir = tempfile::tempdir().unwrap();
        let conn = open_private_sqlite(&dir.path().join("t.sqlite")).unwrap();
        assert_eq!(scrub_test::secure_delete(&conn), 0, "the bundled default");
        harden_sqlite(&conn).unwrap();
        assert_eq!(scrub_test::secure_delete(&conn), 1);
    }

    #[test]
    fn a_deleted_row_leaves_no_bytes_after_checkpoint() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("t.sqlite");
        let conn = scrub_db(&db, Duration::from_secs(5));
        let marker = scrub_test::marker();
        conn.execute("INSERT INTO t VALUES (?1)", [marker.as_slice()])
            .unwrap();
        scrub_test::assert_written(&conn, &db, &marker);
        conn.execute("DELETE FROM t", []).unwrap();
        let checkpoint = checkpoint_truncate(&conn).unwrap();
        assert!(checkpoint.completed(), "{checkpoint:?}");
        assert_eq!((checkpoint.log, checkpoint.checkpointed), (0, 0));
        scrub_test::assert_scrubbed(&db, &marker);
    }

    /// Review R19: a reader holding a snapshot from before the delete keeps
    /// the checkpoint from completing. It says busy (the main file still
    /// holds the bytes), returns without waiting the connection's own busy
    /// timeout, leaves that timeout as it was, and a later pass completes it.
    #[test]
    fn checkpoint_with_an_open_reader_reports_busy_and_a_later_pass_completes() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("t.sqlite");
        let conn = scrub_db(&db, Duration::from_secs(10));
        let marker = scrub_test::marker();
        conn.execute("INSERT INTO t VALUES (?1)", [marker.as_slice()])
            .unwrap();
        scrub_test::assert_written(&conn, &db, &marker);

        let reader = rusqlite::Connection::open(&db).unwrap();
        reader
            .execute_batch("BEGIN; SELECT count(*) FROM t;")
            .unwrap();
        conn.execute("DELETE FROM t", []).unwrap();
        let started = std::time::Instant::now();
        let busy = checkpoint_truncate(&conn).unwrap();
        assert!(busy.busy && !busy.completed(), "{busy:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the checkpoint waited the connection's own busy timeout"
        );
        let own: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(own, 10_000, "the connection's busy timeout is restored");
        assert!(scrub_test::main_file_holds(&db, &marker));
        assert!(scrub_test::wal_len(&db) > 0);

        reader.execute_batch("COMMIT;").unwrap();
        let done = checkpoint_truncate(&conn).unwrap();
        assert!(done.completed(), "{done:?}");
        scrub_test::assert_scrubbed(&db, &marker);
    }

    /// Why PP.12-PP.14 run one VACUUM per store: pages freed while
    /// secure_delete was off (every prune before PP.2) keep their bytes on
    /// the freelist. Hardening the connection later and checkpointing does
    /// not touch them; VACUUM does.
    #[test]
    fn pages_freed_before_secure_delete_stay_until_vacuum() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("t.sqlite");
        let marker = scrub_test::marker();
        {
            // An older build: no secure_delete. Enough rows to fill whole
            // pages, so the delete frees pages, not only cells.
            let old = open_private_sqlite(&db).unwrap();
            old.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE t(v BLOB NOT NULL);")
                .unwrap();
            let row = [marker.as_slice(), &[0x5A; 96]].concat();
            for _ in 0..128 {
                old.execute("INSERT INTO t VALUES (?1)", [row.as_slice()])
                    .unwrap();
            }
            scrub_test::assert_written(&old, &db, &marker);
            old.execute("DELETE FROM t", []).unwrap();
            assert!(checkpoint_truncate(&old).unwrap().completed());
            assert!(
                scrub_test::main_file_holds(&db, &marker),
                "deleted without secure_delete: still readable"
            );
        }
        let conn = scrub_db(&db, Duration::from_secs(5));
        conn.execute_batch("INSERT INTO t VALUES (x'00'); DELETE FROM t;")
            .unwrap();
        assert!(checkpoint_truncate(&conn).unwrap().completed());
        assert!(
            scrub_test::main_file_holds(&db, &marker),
            "secure_delete does not reach pages freed before it was on"
        );
        conn.execute_batch("VACUUM;").unwrap();
        assert!(checkpoint_truncate(&conn).unwrap().completed());
        scrub_test::assert_scrubbed(&db, &marker);
    }

    /// A connection without a busy timeout (or with its own busy handler)
    /// keeps it: the checkpoint only ever shortens a longer wait.
    #[test]
    fn checkpoint_keeps_a_connection_without_a_busy_timeout_as_it_was() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("t.sqlite");
        let conn = scrub_db(&db, Duration::ZERO);
        assert!(checkpoint_truncate(&conn).unwrap().completed());
        let own: i64 = conn
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(own, 0);
        // Not in WAL mode: nothing to checkpoint, nothing pending.
        let plain = rusqlite::Connection::open_in_memory().unwrap();
        let none = checkpoint_truncate(&plain).unwrap();
        assert!(none.completed(), "{none:?}");
        assert_eq!((none.log, none.checkpointed), (-1, -1));
    }

    /// Security review 2026-11, WINLIN-1: SQLite replays a hot rollback
    /// journal before it takes a lock, and the super-journal trailer of a
    /// replayed journal makes it delete the file it names, as whoever takes
    /// the lock (root, when root checked a folder another account controls).
    /// A lock database is never written, so a journal beside one that is not
    /// empty was planted: the lock is refused before SQLite opens anything,
    /// and the file outside the folder stays.
    #[test]
    fn a_lock_beside_a_planted_journal_is_refused_and_deletes_nothing() {
        let outside = tempfile::tempdir().unwrap();
        let victim = lock_replay_test::victim(outside.path());
        let dir = tempfile::tempdir().unwrap();
        let name = ".probe.lock.sqlite";
        lock_replay_test::plant_hot_journal(dir.path(), name, &victim);
        let refused = DataDirLock::acquire_within(dir.path(), name, Duration::ZERO).err();
        lock_replay_test::assert_untouched(&victim);
        let refused = refused.expect("the lock was taken");
        assert!(refused.contains(lock_replay_test::REFUSED), "{refused}");
        // Nothing replayed it: the journal is where it was.
        assert!(dir.path().join(format!("{name}-journal")).exists());
    }

    /// The same for a lock that is taken only while it exists (PP.6).
    #[test]
    fn an_existing_lock_beside_a_planted_journal_is_refused_too() {
        let outside = tempfile::tempdir().unwrap();
        let victim = lock_replay_test::victim(outside.path());
        let dir = tempfile::tempdir().unwrap();
        let name = ".send_legacy.lock.sqlite";
        lock_replay_test::plant_hot_journal(dir.path(), name, &victim);
        let refused = DataDirLock::acquire_existing_within(dir.path(), name, Duration::ZERO).err();
        lock_replay_test::assert_untouched(&victim);
        let refused = refused.expect("the lock was taken");
        assert!(refused.contains(lock_replay_test::REFUSED), "{refused}");
    }

    /// A lock database never takes WAL mode either: a real `-wal` beside
    /// one that is not empty is refused before SQLite opens it, which would
    /// recover the planted transaction into the lock and make a `-shm`
    /// beside it. The `-wal` stays byte for byte.
    #[test]
    fn a_lock_beside_a_planted_wal_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let name = ".probe.lock.sqlite";
        lock_replay_test::plant_wal(dir.path(), name);
        let wal = dir.path().join(format!("{name}-wal"));
        let planted = std::fs::read(&wal).unwrap();
        let refused = DataDirLock::acquire_within(dir.path(), name, Duration::ZERO)
            .err()
            .expect("the lock was taken");
        assert!(refused.contains(lock_replay_test::REFUSED), "{refused}");
        assert_eq!(std::fs::read(&wal).ok(), Some(planted), "the -wal changed");
        assert!(!dir.path().join(format!("{name}-shm")).exists());
    }

    /// The refusal covers only what a lock never is. A held lock has a
    /// journal of its own beside its empty database (SQLite opens one for
    /// the first page a new database gets in its cache), and a second taker
    /// still waits for the holder, as before.
    #[test]
    fn a_held_lock_keeps_its_journal_and_a_waiter_still_gets_it() {
        let dir = tempfile::tempdir().unwrap();
        let name = ".probe.lock.sqlite";
        let held = DataDirLock::acquire(dir.path(), name).unwrap();
        assert!(
            dir.path().join(format!("{name}-journal")).exists(),
            "a held lock keeps a journal beside it"
        );
        assert_eq!(std::fs::metadata(dir.path().join(name)).unwrap().len(), 0);
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(held);
        });
        let waited = DataDirLock::acquire_within(dir.path(), name, Duration::from_secs(10));
        holder.join().unwrap();
        assert!(waited.is_ok(), "{:?}", waited.err());
    }

    /// Keep watch's pause keeps to its budget (docs/IOS.md 8.2): under a
    /// deadline a lock another holder keeps is refused once the deadline
    /// passed, whatever wait its taker asked for, and a deadline inside
    /// another keeps the earlier. Outside it the thread waits as before.
    #[test]
    fn a_lock_wait_ends_at_the_threads_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let name = ".probe.lock.sqlite";
        let held = DataDirLock::acquire(dir.path(), name).unwrap();
        let began = std::time::Instant::now();
        let refused = with_lock_deadline(began + Duration::from_millis(300), || {
            DataDirLock::acquire_within(dir.path(), name, Duration::from_secs(10))
        });
        let took = began.elapsed();
        assert!(refused.is_err(), "the lock was taken");
        assert!(
            took >= Duration::from_millis(250) && took < Duration::from_secs(3),
            "{took:?}"
        );
        // The inner deadline is later: the outer one, which passed, holds.
        let began = std::time::Instant::now();
        let refused = with_lock_deadline(began, || {
            with_lock_deadline(began + Duration::from_secs(10), || {
                assert_eq!(lock_wait(Duration::from_secs(10)), Duration::ZERO);
                DataDirLock::acquire_existing_within(dir.path(), name, Duration::from_secs(10))
            })
        });
        assert!(refused.is_err(), "the lock was taken");
        assert!(
            began.elapsed() < Duration::from_secs(2),
            "{:?}",
            began.elapsed()
        );
        // The deadline ended with its call: the thread waits again as asked.
        assert_eq!(lock_wait(Duration::from_secs(10)), Duration::from_secs(10));
        let holder = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(held);
        });
        let waited = DataDirLock::acquire_within(dir.path(), name, Duration::from_secs(10));
        holder.join().unwrap();
        assert!(waited.is_ok(), "{:?}", waited.err());
    }

    /// The deadline is a moment on the clock, also where the system wakes the
    /// thread late from every nap of the wait (an iPhone does in the
    /// background, a busy machine does): each nap here lasts 350 ms more than
    /// was asked for, so a wait of 1 s has room for three. SQLite's busy
    /// timeout, which adds up what it asked for, would take nineteen (over 7 s).
    /// Counted, not timed: a slow machine naps less often, never more.
    #[test]
    fn late_naps_do_not_carry_a_lock_wait_past_the_deadline() {
        let dir = tempfile::tempdir().unwrap();
        let name = ".probe.lock.sqlite";
        let _held = DataDirLock::acquire(dir.path(), name).unwrap();
        let wait = Duration::from_secs(10);
        type Taker = fn(&Path, &str, Duration) -> bool;
        let takers: [Taker; 3] = [
            |dir, name, wait| DataDirLock::acquire_within(dir, name, wait).is_ok(),
            |dir, name, wait| DataDirLock::acquire_existing_within(dir, name, wait).is_ok(),
            |dir, _, _| crate::chat_history::ChatHistory::load(dir).is_ok(),
        ];
        let _history = DataDirLock::acquire(dir.path(), ".chat_history.lock.sqlite").unwrap();
        for (nth, take) in takers.into_iter().enumerate() {
            let until = std::time::Instant::now() + Duration::from_secs(1);
            let (taken, naps) = late_naps::by(Duration::from_millis(350), || {
                with_lock_deadline(until, || take(dir.path(), name, wait))
            });
            assert!(!taken, "taker {nth}: the lock was taken");
            assert!((1..=3).contains(&naps), "taker {nth}: {naps} naps");
        }
    }

    /// The naps of a wait are SQLite's own, and the last one ends with the
    /// wait.
    #[test]
    fn a_lock_wait_naps_as_sqlite_does_and_ends_with_its_time() {
        let long = Duration::from_secs(10);
        let ms = |count, left| lock_nap(count, left).map(|nap| nap.as_millis());
        assert_eq!(ms(0, long), Some(1));
        assert_eq!(ms(3, long), Some(10));
        assert_eq!(ms(11, long), Some(100));
        assert_eq!(ms(4_000, long), Some(100));
        assert_eq!(ms(4_000, Duration::from_millis(7)), Some(7));
        assert_eq!(ms(0, Duration::ZERO), None);
    }

    /// Keep watch's pause, its last moments (docs/IOS.md 8.2): a lock this
    /// thread asks for after its moment is refused at once, even a free
    /// one, in its own words, and the history's too; one asked for before
    /// it is taken; a moment inside another keeps the earlier. Outside it
    /// the thread takes locks as before.
    #[test]
    fn no_new_lock_is_taken_after_the_threads_moment() {
        let dir = tempfile::tempdir().unwrap();
        let name = ".probe.lock.sqlite";
        let now = std::time::Instant::now();
        let later = now + Duration::from_secs(10);
        let taken = with_no_lock_after(later, || DataDirLock::acquire(dir.path(), name).is_ok());
        assert!(taken, "a lock asked for before its moment was refused");
        let began = std::time::Instant::now();
        let refused = with_no_lock_after(later, || {
            with_no_lock_after(now, || DataDirLock::acquire(dir.path(), name))
        });
        let Err(text) = refused else {
            panic!("a free lock was taken after its moment");
        };
        assert!(text.contains(NO_NEW_LOCK_TEXT), "{text}");
        assert!(began.elapsed() < Duration::from_secs(1), "it waited");
        let existing = with_no_lock_after(now, || {
            DataDirLock::acquire_existing_within(dir.path(), name, Duration::from_secs(10))
        });
        assert!(
            existing.is_err(),
            "an existing lock was taken after its moment"
        );
        let history =
            with_no_lock_after(now, || crate::chat_history::ChatHistory::load(dir.path()));
        let Err(text) = history else {
            panic!("the history was read after its moment");
        };
        assert!(text.to_string().contains(NO_NEW_LOCK_TEXT), "{text}");
        // The moment ended with its call.
        assert!(DataDirLock::acquire(dir.path(), name).is_ok());
        assert!(crate::chat_history::ChatHistory::load(dir.path()).is_ok());
    }

    /// A holder that crashed leaves its journal beside the empty lock:
    /// SQLite deletes it unread (a database of zero pages), so the lock is
    /// taken as before and nothing the journal names is touched.
    #[test]
    fn a_journal_beside_an_empty_lock_is_cleared_and_deletes_nothing() {
        let outside = tempfile::tempdir().unwrap();
        let victim = lock_replay_test::victim(outside.path());
        let dir = tempfile::tempdir().unwrap();
        let name = ".probe.lock.sqlite";
        lock_replay_test::plant_hot_journal(dir.path(), name, &victim);
        std::fs::write(dir.path().join(name), b"").unwrap();
        drop(DataDirLock::acquire_within(dir.path(), name, Duration::ZERO).unwrap());
        assert!(!dir.path().join(format!("{name}-journal")).exists());
        lock_replay_test::assert_untouched(&victim);
    }
}
