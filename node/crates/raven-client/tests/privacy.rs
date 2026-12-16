//! The privacy pack's profile rules on the engine, as cli.rs's `run` applies
//! them before every command: sealed profiles (the at-rest key loaded by the
//! engine itself, also when another process sealed the profile), the
//! refusals while an erase or a key change is unfinished, and `raven lock`.
//!
//! This binary seals every profile it makes: it sets the lab switch
//! `RAVEN_LAB_AT_REST=1` (a debug build seals only with it; a release build
//! always seals) for itself and the raven-node processes it starts.

mod common;

use std::path::{Path, PathBuf};
use std::sync::Once;

use common::{err, ok, raw, short_dir};
use raven_client::Client;
use raven_core::identity::Identity;
use serde_json::{json, Value};

/// The lab environment, with sealing on for this whole binary.
fn sealed_lab() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        common::lab_env();
        std::env::set_var(raven_core::lan_gate::LAB_AT_REST, "1");
    });
}

struct Profile {
    _dir: tempfile::TempDir,
    path: PathBuf,
    client: Client,
    me: Value,
}

fn profile(name: &str) -> Profile {
    sealed_lab();
    let dir = short_dir();
    let path = dir.path().join("p");
    let client = Client::with_data_dir(&path);
    assert_eq!(ok(&client, "profile.state", json!({}))["state"], "new");
    ok(&client, "settings.set", json!({"receive": false}));
    ok(&client, "identity.create", json!({"display_name": name}));
    let me = ok(&client, "identity.me", json!({}));
    Profile {
        _dir: dir,
        path,
        client,
        me,
    }
}

fn sealed(path: &Path) -> bool {
    std::fs::read(path).is_ok_and(|bytes| bytes.starts_with(b"RMS1"))
}

/// A friend's invite, made from a seed (no profile behind it).
fn invite(seed: u8) -> (String, String) {
    let id = Identity::from_seed(&[seed; 32]);
    let address = id.address();
    (
        format!("raven:{address}:{}", hex::encode(id.public_key_bytes())),
        address,
    )
}

fn names(list: &Value) -> Vec<String> {
    list["contacts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap().to_owned())
        .collect()
}

/// The reviewers' reproduction: a sealed profile's friends list, history
/// and settings, read and written by the engine, also after the key left
/// this process (another process sealed the profile) and in a new engine.
#[test]
fn a_sealed_profile_is_read_and_written_by_the_engine() {
    let a = profile("Desk A");
    // Sealed when the identity was made, as the CLI's next command would.
    assert_eq!(
        raven_core::privacy::mode(&a.path),
        raven_core::at_rest::Mode::Sealed
    );
    let state = ok(&a.client, "privacy.state", json!({}));
    assert_eq!(
        state,
        json!({"available": false, "encrypted": true, "locked": false})
    );
    // The name is sealed in its own file; the plain settings name nobody.
    assert!(sealed(&a.path.join("desktop_private.rms")));
    let plain = std::fs::read_to_string(a.path.join("desktop_settings.json")).unwrap();
    assert!(!plain.contains("Desk A"), "{plain}");
    assert!(!plain.contains("keep_chats_days"), "{plain}");

    let (friend, friend_address) = invite(0x42);
    ok(
        &a.client,
        "contacts.add",
        json!({"text": friend, "name": "Friend F"}),
    );
    assert!(sealed(&a.path.join("contacts.json")));
    assert_eq!(
        names(&ok(&a.client, "contacts.list", json!({}))),
        ["Friend F"]
    );
    let history = ok(
        &a.client,
        "messages.history",
        json!({"address": friend_address, "limit": 10}),
    );
    assert!(
        history["messages"].as_array().unwrap().is_empty(),
        "{history}"
    );

    // The key leaves this process (as for an engine that was open when
    // raven-node sealed the profile): the next operation loads it again.
    raven_core::at_rest::forget_cached_keys(&a.path);
    assert_eq!(
        names(&ok(&a.client, "contacts.list", json!({}))),
        ["Friend F"]
    );
    let (other, _) = invite(0x43);
    ok(
        &a.client,
        "contacts.add",
        json!({"text": other, "name": "Friend G"}),
    );
    ok(
        &a.client,
        "settings.set",
        json!({"display_name": "Desk A2", "keep_chats_days": 90}),
    );

    // A new engine on the same profile (the app opened again).
    raven_core::at_rest::forget_cached_keys(&a.path);
    let again = Client::with_data_dir(&a.path);
    assert_eq!(ok(&again, "profile.state", json!({}))["state"], "ready");
    assert_eq!(
        names(&ok(&again, "contacts.list", json!({}))),
        ["Friend F", "Friend G"]
    );
    let me = ok(&again, "identity.me", json!({}));
    assert_eq!(me["display_name"], "Desk A2");
    assert_eq!(me["address"], a.me["address"]);
    let settings = ok(&again, "settings.get", json!({}));
    assert_eq!(settings["keep_chats_days"], 90);
    assert_eq!(settings["forget_addresses"], true);
    // The chat-keeping time is the privacy pack's own setting.
    assert_eq!(
        raven_core::privacy::chat_keep(&a.path),
        raven_core::privacy::ChatKeep::Days90
    );
    assert!(sealed(&a.path.join("desktop_private.rms")));
    let plain = std::fs::read_to_string(a.path.join("desktop_settings.json")).unwrap();
    assert!(!plain.contains("Desk A2"), "{plain}");
}

/// An older engine's settings file held the name: it moves to the sealed
/// file once the profile's key is loaded, and leaves the plain one.
#[test]
fn an_older_engines_name_leaves_the_plain_settings() {
    let a = profile("Desk M");
    std::fs::write(
        a.path.join("desktop_settings.json"),
        br#"{"display_name":"Old Name","receive":false,"reduced_motion":true,
             "when_quit":"ask","keep_chats_days":7,"forget_addresses":false,
             "lock_on_sleep":false}"#,
    )
    .unwrap();
    std::fs::remove_file(a.path.join("desktop_private.rms")).unwrap();
    raven_core::at_rest::forget_cached_keys(&a.path);
    let again = Client::with_data_dir(&a.path);
    assert_eq!(ok(&again, "profile.state", json!({}))["state"], "ready");
    let settings = ok(&again, "settings.get", json!({}));
    assert_eq!(settings["display_name"], "Old Name");
    assert_eq!(settings["reduced_motion"], true);
    assert_eq!(settings["forget_addresses"], true);
    let plain = std::fs::read_to_string(a.path.join("desktop_settings.json")).unwrap();
    assert!(!plain.contains("Old Name"), "{plain}");
    assert!(!plain.contains("forget_addresses"), "{plain}");
    assert!(sealed(&a.path.join("desktop_private.rms")));
}

/// The ops every app calls after an op was refused: still answered.
fn still_answers(client: &Client) {
    assert_eq!(raw(client, "app.info", json!({}))["ok"], true);
    assert_eq!(
        raw(client, "events.poll", json!({"after_seq": 0}))["ok"],
        true
    );
}

/// cli.rs's `run` closes the profile to everything but `raven erase` while
/// an erase is unfinished, and to everything but the command that finishes
/// it while a `raven privacy rotate-meta` is: so does the engine, and it
/// writes nothing then.
#[test]
fn an_unfinished_erase_or_key_change_closes_the_profile() {
    let a = profile("Desk E");
    let settings_file = a.path.join("desktop_settings.json");

    // An erase that did not finish.
    std::fs::write(a.path.join("erase_in_progress"), b"").unwrap();
    std::fs::remove_file(&settings_file).unwrap();
    let state = ok(&a.client, "profile.state", json!({}));
    assert_eq!(state["state"], "unreadable", "{state}");
    // The apps install no `raven` command: the one that finishes it is in
    // Details.
    assert_eq!(
        state["reason"],
        "An erase of this Raven profile didn't finish, so Raven can't open it. Open Details."
    );
    assert_eq!(state["detail"], raven_core::erase::UNFINISHED_TEXT);
    for (op, args) in [
        ("identity.me", json!({})),
        ("contacts.list", json!({})),
        ("settings.get", json!({})),
        ("settings.set", json!({"display_name": "Desk B"})),
        ("node.start", json!({})),
        ("privacy.unlock", json!({})),
    ] {
        assert_eq!(err(&a.client, op, args), "PROFILE_UNREADABLE", "{op}");
    }
    assert!(
        !settings_file.exists(),
        "nothing is written while it is erased"
    );
    still_answers(&a.client);
    std::fs::remove_file(a.path.join("erase_in_progress")).unwrap();
    assert_eq!(ok(&a.client, "profile.state", json!({}))["state"], "ready");

    // A key change (`raven privacy rotate-meta`) that did not finish: its
    // record in privacy.json.
    let privacy_file = a.path.join(raven_core::privacy::PRIVACY_FILE);
    let before = std::fs::read(&privacy_file).unwrap();
    let mut record: Value = serde_json::from_slice(&before).unwrap();
    record["meta_rotation"] = json!({"to": 2, "started_at_ms": 1});
    std::fs::write(&privacy_file, serde_json::to_vec(&record).unwrap()).unwrap();
    let state = ok(&a.client, "profile.state", json!({}));
    assert_eq!(state["state"], "unreadable", "{state}");
    assert_eq!(
        state["reason"],
        "A key change of this Raven profile didn't finish, so Raven can't open it. Open Details."
    );
    assert_eq!(
        state["detail"],
        raven_core::privacy::META_ROTATION_UNFINISHED_TEXT
    );
    let (friend, _) = invite(0x44);
    assert_eq!(
        err(
            &a.client,
            "contacts.add",
            json!({"text": friend, "name": "F"})
        ),
        "PROFILE_UNREADABLE"
    );
    assert_eq!(
        err(&a.client, "settings.set", json!({"reduced_motion": true})),
        "PROFILE_UNREADABLE"
    );
    assert!(!settings_file.exists());
    still_answers(&a.client);
    std::fs::write(&privacy_file, &before).unwrap();
    assert_eq!(ok(&a.client, "profile.state", json!({}))["state"], "ready");
    assert!(ok(&a.client, "contacts.list", json!({}))["contacts"]
        .as_array()
        .unwrap()
        .is_empty());
}

/// `raven lock` (PP.15): the profile reads as locked, a start is refused as
/// locked, and the app's Unlock clears it as the terminal app's UNLOCK does.
#[test]
fn raven_lock_reads_as_locked_until_the_app_unlocks() {
    let a = profile("Desk L");
    raven_core::privacy::set_locked(&a.path, None).unwrap();
    let state = ok(&a.client, "profile.state", json!({}));
    assert_eq!(state["state"], "locked", "{state}");
    assert_eq!(ok(&a.client, "privacy.state", json!({}))["locked"], true);
    assert_eq!(err(&a.client, "node.start", json!({})), "PROFILE_LOCKED");
    let unlocked = ok(&a.client, "privacy.unlock", json!({}));
    assert_eq!(unlocked["state"], "ready", "{unlocked}");
    assert!(!raven_core::privacy::lock_state(&a.path).locked_by_user);
    assert_eq!(ok(&a.client, "privacy.state", json!({}))["locked"], false);
    // The other actions stay the CLI's.
    for op in ["privacy.lock", "privacy.encrypt", "privacy.erase"] {
        assert_eq!(err(&a.client, op, json!({})), "NOT_AVAILABLE_YET", "{op}");
    }
}

/// Every member named like a look, and every number that is one of
/// `looks`, at any depth of `v`: where they are.
fn look_leaks(v: &Value, looks: &[u64], at: &str, found: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            for (key, inner) in map {
                let here = format!("{at}.{key}");
                if key.to_ascii_lowercase().contains("look") {
                    found.push(here.clone());
                }
                look_leaks(inner, looks, &here, found);
            }
        }
        Value::Array(items) => {
            for (i, inner) in items.iter().enumerate() {
                look_leaks(inner, looks, &format!("{at}[{i}]"), found);
            }
        }
        Value::Number(n) => {
            if n.as_u64().is_some_and(|n| looks.contains(&n)) {
                found.push(at.to_owned());
            }
        }
        Value::String(text) => {
            // A word of the text that is the number (not five digits that
            // an address or a key happens to have in it).
            let named = text
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| looks.iter().any(|n| word == n.to_string()));
            if named {
                found.push(at.to_owned());
            }
        }
        _ => {}
    }
}

/// What this holds of a friend's look (the number an app gives a friend
/// with no picture), on a sealed profile that runs no raven-node and sends
/// nothing:
/// - the chat controls file is sealed and shows nothing of it;
/// - no file of the profile that reads without the key names a look (a
///   sealed file cannot be looked into from here: the same scan on a plain
///   profile, where every file reads, is in tests/chat_controls.rs);
/// - the Contact has it, also once the key left this process and in a new
///   engine;
/// - no other answer of the engine has a member named like a look, or one
///   of the numbers: your own card and invite (the two things made here
///   that are meant to leave the device), a parsed card, the chat list, the
///   history, the routes, the doctor's check, the node's, the network's
///   and the security state, the events;
/// - a closed profile takes none.
///
/// It does not watch anything being sent or logged: nothing is sent here.
/// That the code which sends, logs and exports cannot reach the file is
/// the next test's matter.
#[test]
fn a_look_is_sealed_in_its_file_and_no_other_answer_names_it() {
    // Two numbers no other answer holds by chance.
    const LOOKS: [u64; 2] = [48_879, 51_966];
    let a = profile("Desk K");
    let (friend, address) = invite(0x61);
    let (other, other_address) = invite(0x62);
    for (text, name) in [(&friend, "Friend K"), (&other, "Friend L")] {
        ok(
            &a.client,
            "contacts.add",
            json!({"text": text, "name": name}),
        );
    }
    let set = ok(
        &a.client,
        "contacts.set_looks",
        json!({
            "looks": [
                {"address": address, "look": LOOKS[0]},
                {"address": other_address, "look": LOOKS[1]},
            ],
            "if_none": true,
        }),
    );
    assert_eq!(set["looks"][1]["look"], LOOKS[1], "{set}");

    // The file: sealed, and nothing of it readable.
    let file = a.path.join(raven_core::chat_prefs::CHAT_PREFS_FILE);
    assert!(sealed(&file));
    let key = hex::encode(Identity::from_seed(&[0x61; 32]).public_key_bytes());
    let bytes = std::fs::read(&file).unwrap();
    for needle in ["looks", "48879", "51966", key.as_str(), address.as_str()] {
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
            "the sealed file shows {needle:?}"
        );
    }
    // No file of the profile names a look in the clear. This sees the
    // files that stay plain in a sealed profile (the settings, the privacy
    // record, the locks); what is inside the other sealed files (the
    // friends list) it cannot see.
    for entry in std::fs::read_dir(&a.path).unwrap() {
        let path = entry.unwrap().path();
        let Ok(text) = std::fs::read(&path) else {
            continue;
        };
        for needle in ["\"looks\"", "\"look\""] {
            assert!(
                !text.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{} shows {needle:?}",
                path.display()
            );
        }
    }

    // The Contact has it, read from the sealed file, also once the key
    // left this process and in a new engine.
    raven_core::at_rest::forget_cached_keys(&a.path);
    let again = Client::with_data_dir(&a.path);
    for client in [&a.client, &again] {
        let list = ok(client, "contacts.list", json!({}));
        let looks: Vec<u64> = list["contacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["look"].as_u64().unwrap())
            .collect();
        assert_eq!(looks, LOOKS, "{list}");
    }

    // Every other answer: no member named like a look, neither number.
    for (op, args) in [
        ("app.info", json!({})),
        ("profile.state", json!({})),
        ("privacy.state", json!({})),
        ("identity.me", json!({})),
        ("card.make", json!({"include_address": false})),
        ("card.make", json!({"include_address": true})),
        ("card.parse", json!({"text": friend})),
        ("chats.list", json!({})),
        ("messages.history", json!({"address": address, "limit": 10})),
        ("contacts.routes", json!({"address": address})),
        ("settings.get", json!({})),
        ("node.status", json!({})),
        ("network.status", json!({})),
        ("network.check", json!({})),
        ("security.status", json!({})),
        ("lock.state", json!({})),
        ("updates.status", json!({})),
        ("groups.list", json!({})),
        ("nearby.status", json!({})),
        ("picture.mine", json!({})),
        ("events.poll", json!({"after_seq": 0})),
    ] {
        let answer = raw(&a.client, op, args);
        let mut found = Vec::new();
        look_leaks(&answer, &LOOKS, op, &mut found);
        assert!(found.is_empty(), "{op} shows a look at {found:?}");
    }
    // The check finds one where there is one.
    let mut found = Vec::new();
    let list = ok(&a.client, "contacts.list", json!({}));
    look_leaks(&list, &LOOKS, "contacts.list", &mut found);
    assert_eq!(found.len(), 4, "{found:?}");
    // No event is about a look (another app sees one at its next
    // contacts.list): what was queued on this profile is the node's state
    // and the unread count, no kind names a friend, a chat or a look, and
    // the scan above found no look in any of it.
    let poll = ok(&a.client, "events.poll", json!({"after_seq": 0}));
    for event in poll["events"].as_array().unwrap() {
        let kind = event["kind"].as_str().unwrap();
        assert!(
            !["look", "contact", "friend", "chat"]
                .iter()
                .any(|word| kind.contains(word)),
            "an event of the kind {kind}"
        );
    }

    // A profile that is closed (an erase that did not finish) takes no
    // look, as it takes no pin: refused alike, the file as it was.
    let before = std::fs::read(&file).unwrap();
    std::fs::write(a.path.join("erase_in_progress"), b"").unwrap();
    let looks = json!({"looks": [{"address": address, "look": 1}], "if_none": false});
    let pin = json!({"address": address, "pinned": true});
    assert_eq!(
        err(&a.client, "contacts.set_looks", looks),
        "PROFILE_UNREADABLE"
    );
    assert_eq!(err(&a.client, "chats.pin", pin), "PROFILE_UNREADABLE");
    assert_eq!(std::fs::read(&file).unwrap(), before);
    std::fs::remove_file(a.path.join("erase_in_progress")).unwrap();
}

/// Every source file (below `node/crates`, `/` between the parts) that may
/// name the chat controls file or its type, or call `set_looks`, and what
/// it does with them. A file that is not here and does one of them fails
/// [`only_the_chat_controls_code_names_the_file_the_looks_are_in`].
const MAY_NAME_THE_CHAT_CONTROLS: [&str; 15] = [
    // The file's own code; its module line; its kind and its rule in the
    // registry (erase, the lock); its entry in the list the migration seals.
    "raven-core/src/chat_prefs.rs",
    "raven-core/src/lib.rs",
    "raven-core/src/at_rest.rs",
    "raven-core/src/at_rest/registry.rs",
    "raven-core/src/privacy.rs",
    // The engine: the ops and the one place that loads the file (chats.rs),
    // the op table (engine.rs), `pinned` and `hidden` on a Contact and on a
    // Group (contacts.rs, groups.rs).
    "raven-client/src/chats.rs",
    "raven-client/src/engine.rs",
    "raven-client/src/contacts.rs",
    "raven-client/src/groups.rs",
    // The CLI: pin, delete, and the forgets of a removed and of a new
    // contact (it never loads the file). The terminal app: its chat list's
    // pins and deleted chats, loaded in bridge.rs.
    "ash/src/cli.rs",
    "ash/src/tui/app.rs",
    "ash/src/tui/bridge.rs",
    "ash/src/tui/controller.rs",
    "ash/src/tui/testkit.rs",
    "ash/src/tui/workers.rs",
];

/// `text` has `word` with no letter, digit or `_` right after it.
fn has_word_start(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        !text[at + word.len()..]
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Who can reach the file the looks are in, by the sources of every crate
/// of the workspace and of the fuzz targets: raven-node and raven-swarm
/// (all the sending), raven-core, the CLI and the terminal app (which
/// export and print), the engine, the two FFI crates. A scan of source
/// text: it holds names, not behaviour.
///
/// - The file and its type are named, and `set_looks` is called, in the
///   files of [`MAY_NAME_THE_CHAT_CONTROLS`] and in no other. So not in
///   raven-node, raven-swarm, an FFI crate or a fuzz target, and not in a
///   module that sends, exports or reports: the engine's hand-off, messages,
///   attachments, pictures, events, explain, identity and network
///   (routes, the doctor's check); the CLI's `ext.rs` (device sync,
///   mailbox, outbox) and its p2p, custody, group, nearby and trace
///   modules; in raven-core nothing but the file's own code, its registry
///   entry and the migration list.
/// - The file is loaded in three places: raven-core's own code, the
///   engine's chats.rs and the terminal app's bridge.rs. A look is read
///   out of what was loaded (`.looks`, `.look(`) in the first two only:
///   the terminal app reads pins and deleted marks, and the CLI never
///   loads the file.
#[test]
fn only_the_chat_controls_code_names_the_file_the_looks_are_in() {
    // `set_looks(`: the function, called or defined. The op's name in a
    // list of ops that are refused (watch_move.rs's test) is no use of it.
    const NAMES: [&str; 4] = ["chat_prefs", "ChatPrefs", "CHAT_PREFS", "set_looks("];
    const CRATES: [&str; 7] = [
        "ash",
        "raven-client",
        "raven-core",
        "raven-fb-ffi",
        "raven-mlkem768-incremental-ffi",
        "raven-node",
        "raven-swarm",
    ];
    fn scan(dir: &Path, sources: &mut Vec<(PathBuf, String)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                if path.file_name().is_some_and(|name| name != "target") {
                    scan(&path, sources);
                }
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                sources.push((path, text));
            }
        }
    }
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    // No crate was added that this list does not know.
    let mut found: Vec<String> = std::fs::read_dir(crates)
        .unwrap()
        .map(|e| e.unwrap())
        .filter(|e| e.path().join("Cargo.toml").is_file())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    found.sort();
    assert_eq!(found, CRATES, "a crate this scan does not know");

    let mut sources = Vec::new();
    for name in CRATES {
        let before = sources.len();
        scan(&crates.join(name).join("src"), &mut sources);
        assert!(sources.len() > before, "{name}: no source file read");
    }
    let fuzz = crates.parent().unwrap().join("fuzz");
    if fuzz.is_dir() {
        scan(&fuzz, &mut sources);
    }
    assert!(sources.len() > 200, "the scan read {} files", sources.len());
    let name_of = |path: &Path| {
        path.strip_prefix(crates)
            .unwrap_or(path)
            .components()
            .map(|part| part.as_os_str().to_string_lossy())
            .collect::<Vec<_>>()
            .join("/")
    };
    let text_of = |name: &str| {
        sources
            .iter()
            .find(|(path, _)| name_of(path) == name)
            .map(|(_, text)| text.as_str())
            .unwrap_or_else(|| panic!("{name} was not read"))
    };

    // Who names it at all: the list, no more and no less.
    let mut namers: Vec<String> = sources
        .iter()
        .filter(|(_, text)| NAMES.iter().any(|word| text.contains(word)))
        .map(|(path, _)| name_of(path))
        .collect();
    namers.sort();
    let mut allowed = MAY_NAME_THE_CHAT_CONTROLS.map(str::to_owned).to_vec();
    allowed.sort();
    assert_eq!(namers, allowed, "who names the chat controls file changed");

    // Who loads it, and who reads a look out of it.
    let loaders: Vec<&str> = MAY_NAME_THE_CHAT_CONTROLS
        .into_iter()
        .filter(|name| *name != "raven-core/src/chat_prefs.rs")
        .filter(|name| text_of(name).contains("chat_prefs::load"))
        .collect();
    assert_eq!(
        loaders,
        ["raven-client/src/chats.rs", "ash/src/tui/bridge.rs"],
        "who loads the chat controls file changed"
    );
    for name in MAY_NAME_THE_CHAT_CONTROLS {
        let text = text_of(name);
        let reads_all = has_word_start(text, ".looks");
        let reads_one = text.contains(".look(");
        match name {
            "raven-core/src/chat_prefs.rs" => assert!(reads_all && reads_one),
            "raven-client/src/chats.rs" => assert!(reads_one && !reads_all, "{name}"),
            // Their `.look(` is the terminal app's own (its theme, its
            // file watcher); neither loads the file.
            "ash/src/tui/app.rs" | "ash/src/tui/workers.rs" => assert!(!reads_all, "{name}"),
            _ => assert!(!reads_all && !reads_one, "{name} reads a look"),
        }
    }
    // The word test tells a member from a longer name.
    assert!(has_word_start("prefs.looks.len()", ".looks"));
    assert!(!has_word_start("text.looks_like_words()", ".looks"));
}

/// The delivery flow of tests/delivery.rs on sealed profiles (the engine
/// and both raven-node processes seal): it failed before the engine loaded
/// the at-rest key itself.
#[test]
fn delivered_on_sealed_profiles() {
    sealed_lab();
    common::flow::delivered_only_after_a_signed_receipt(|dir, client| {
        assert!(sealed(&dir.join("contacts.json")));
        assert_eq!(ok(client, "privacy.state", json!({}))["encrypted"], true);
    });
}

/// An app that runs raven-node inside its own process (the iPhone app): the
/// node holds the friends list for the moment its at-rest key loads at its
/// start. An operation that comes in that moment waits it out (seen
/// 2026-11-14: a words check a moment after the node started was refused
/// with "it needs your keychain"). A hold that stays is still a refusal.
#[test]
fn an_op_waits_out_the_moment_a_node_in_this_process_holds_the_friends_list() {
    let a = profile("Desk A");
    let (friend, address) = invite(0x51);
    ok(
        &a.client,
        "contacts.add",
        json!({"text": friend, "name": "Friend F"}),
    );
    raven_core::contact_book::hold(&a.path, "raven-node is waiting for the at-rest key");
    let path = a.path.clone();
    let opener = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        raven_core::contact_book::enable_process_cache(&path);
    });
    let began = std::time::Instant::now();
    // A change of the friends list: it reads and writes the book.
    ok(
        &a.client,
        "contacts.rename",
        json!({"address": address, "name": "Friend G"}),
    );
    assert!(began.elapsed() >= std::time::Duration::from_millis(250));
    opener.join().unwrap();
    assert_eq!(
        names(&ok(&a.client, "contacts.list", json!({}))),
        ["Friend G"]
    );

    // A hold nobody releases: the operation waits its three seconds and
    // is refused as before.
    raven_core::contact_book::hold(&a.path, "raven-node is waiting for the at-rest key");
    let began = std::time::Instant::now();
    let refused = err(
        &a.client,
        "contacts.rename",
        json!({"address": address, "name": "Friend H"}),
    );
    assert!(
        began.elapsed() >= std::time::Duration::from_secs(2),
        "{refused}"
    );
    raven_core::contact_book::enable_process_cache(&a.path);
    assert_eq!(
        names(&ok(&a.client, "contacts.list", json!({}))),
        ["Friend G"]
    );
}
