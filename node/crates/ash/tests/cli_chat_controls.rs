//! The chat controls in the CLI (0.1.1): `raven contact block|unblock|unverify
//! NAME`, `raven chats clear|delete|pin|unpin NAME`. Everything stays on this
//! computer; nothing is sent. No raven-node runs.
//!
//! And a friend's look, which an app keeps beside the pins (the CLI has no
//! command for it): it goes with the contact, a contact saved anew starts
//! with none, and a look that cannot be forgotten never stops an add.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use raven_core::chat_prefs::{self, CHAT_PREFS_FILE};
use raven_core::fingerprint::device_fingerprint_v1;
use raven_core::identity::Identity;

fn ash(dir: &Path) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_ash"));
    c.arg("--data-dir")
        .arg(dir)
        .env("RAVEN_IDENTITY_BACKEND", "locked-file")
        .env("RAVEN_CHAT_HISTORY_BACKEND", "locked-file")
        .env("RAVEN_PREKEY_BACKEND", "locked-file")
        .env("RAVEN_SESSION_BACKEND", "locked-file")
        .env("RAVEN_ALLOW_EPHEMERAL_DATA_DIR", "1")
        .env("NO_COLOR", "1")
        .env_remove("RAVEN_PEER")
        .env_remove("ASH_LAN_DIAL")
        .env("RAVEN_SERVICE_LAN_LISTEN", "127.0.0.1:0")
        .env("RAVEN_LAB_TOR", "0")
        .env("RAVEN_LAB_STUN_DISCOVERY", "0");
    for switch in raven_core::lan_gate::PRIVACY_LAB_SWITCHES {
        c.env_remove(switch);
    }
    c
}

/// Runs `args` on a (non-terminal) stdin with `stdin_text`.
fn run(dir: &Path, args: &[&str], stdin_text: &str) -> Output {
    let mut c = ash(dir);
    c.args(args);
    let mut child = c
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ash");
    let _ = child.stdin.take().unwrap().write_all(stdin_text.as_bytes());
    child.wait_with_output().expect("wait ash")
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn ok(dir: &Path, args: &[&str]) -> String {
    let o = run(dir, args, "");
    assert_eq!(o.status.code(), Some(0), "{args:?}: {}", text(&o));
    text(&o)
}

fn fails(dir: &Path, args: &[&str]) -> String {
    let o = run(dir, args, "");
    assert_eq!(o.status.code(), Some(1), "{args:?}: {}", text(&o));
    text(&o)
}

/// The seed of the identity every profile here has.
const OWNER: [u8; 32] = [0x5a; 32];

/// A folder with the planted locked-file identity and nobody saved.
fn planted() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("identity.seed");
    std::fs::write(&seed, OWNER).unwrap();
    // The seed file is owner-only where modes exist (Windows has none).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&seed, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    dir
}

/// A profile with a planted locked-file identity and Bob, verified.
fn profile_with_bob() -> (tempfile::TempDir, String) {
    let dir = planted();
    let bob = Identity::from_seed(&[0x42; 32]);
    let key = hex::encode(bob.public_key_bytes());
    let fp = device_fingerprint_v1(&bob.public_key_bytes());
    ok(
        dir.path(),
        &[
            "contact",
            "add",
            "--address",
            &bob.address(),
            "--pub-hex",
            &key,
            "--petname",
            "Bob",
            "--verify-fp",
            &fp,
        ],
    );
    (dir, key)
}

fn pinned_in_book(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("contacts.json"))
        .unwrap()
        .contains("\"pinned\": true")
}

#[test]
fn block_and_unblock_a_saved_contact_by_name() {
    let (dir, key) = profile_with_bob();
    let dd = dir.path();
    // Piped stdin cannot answer the question: nothing is blocked.
    let o = run(dd, &["contact", "block", "Bob"], "yes\n");
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("--yes"), "{}", text(&o));
    assert!(!raven_core::BlockList::load_checked(dd)
        .unwrap()
        .is_blocked(&key));

    let said = ok(dd, &["contact", "block", "Bob", "--yes"]);
    assert!(said.contains("blocked Bob on this computer"), "{said}");
    assert!(raven_core::BlockList::load_checked(dd)
        .unwrap()
        .is_blocked(&key));
    // The contact stays, still verified.
    assert!(pinned_in_book(dd));

    let said = ok(dd, &["contact", "unblock", "Bob"]);
    assert!(said.contains("unblocked Bob"), "{said}");
    assert!(!raven_core::BlockList::load_checked(dd)
        .unwrap()
        .is_blocked(&key));
    let said = fails(dd, &["contact", "unblock", "Bob"]);
    assert!(said.contains("Bob is not blocked"), "{said}");
    // Naming both ways is refused; an unknown name too.
    fails(dd, &["contact", "unblock", "Bob", "--pub-hex", &key]);
    fails(dd, &["contact", "block", "Nobody", "--yes"]);
}

#[test]
fn unverify_keeps_the_contact_and_asks_for_the_words_again() {
    let (dir, _) = profile_with_bob();
    let dd = dir.path();
    assert!(pinned_in_book(dd));
    let said = ok(dd, &["contact", "unverify", "Bob", "--yes"]);
    assert!(said.contains("not verified any more"), "{said}");
    assert!(!pinned_in_book(dd));
    assert!(std::fs::read_to_string(dd.join("contacts.json"))
        .unwrap()
        .contains("Bob"));
    let said = fails(dd, &["contact", "unverify", "Bob", "--yes"]);
    assert!(said.contains("Bob is not verified"), "{said}");
}

#[test]
fn pin_delete_and_remove_keep_the_chat_list_on_this_computer() {
    let (dir, key) = profile_with_bob();
    let dd = dir.path();
    let chat = chat_prefs::contact_chat(&key);

    ok(dd, &["chats", "pin", "Bob"]);
    assert!(chat_prefs::load(dd).unwrap().is_pinned(&chat));
    ok(dd, &["chats", "unpin", "--petname", "Bob"]);
    assert!(!dd.join(CHAT_PREFS_FILE).exists(), "nothing left: no file");

    // Clear keeps the chat in the list; delete takes it out until a new
    // message.
    let said = ok(dd, &["chats", "clear", "Bob", "--yes"]);
    assert!(said.contains("Deleted your chat with Bob"), "{said}");
    assert!(!said.contains("leaves your chat list"), "{said}");
    assert!(!dd.join(CHAT_PREFS_FILE).exists());
    let said = ok(dd, &["chats", "delete", "--petname", "Bob", "--yes"]);
    assert!(said.contains("leaves your chat list"), "{said}");
    assert!(chat_prefs::load(dd).unwrap().is_hidden(&chat, 0));
    // One chat at a time.
    fails(dd, &["chats", "delete", "Bob", "--petname", "Bob", "--yes"]);
    fails(dd, &["chats", "pin"]);

    // Removing the contact forgets its chat's pin and deletion.
    ok(dd, &["chats", "pin", "Bob"]);
    ok(dd, &["contact", "remove", "--petname", "Bob", "--yes"]);
    assert!(!dd.join(CHAT_PREFS_FILE).exists());
}

/// The friend made from `seed`, and their key as the chat controls name it.
fn friend(seed: u8) -> (Identity, String) {
    let id = Identity::from_seed(&[seed; 32]);
    let key = hex::encode(id.public_key_bytes());
    (id, key)
}

/// `raven contact add` of `who` under `name`, not verified.
fn add(dir: &Path, who: &Identity, name: &str) -> String {
    let key = hex::encode(who.public_key_bytes());
    ok(
        dir,
        &[
            "contact",
            "add",
            "--address",
            &who.address(),
            "--pub-hex",
            &key,
            "--petname",
            name,
        ],
    )
}

/// Keeps `look` for the chat with `key`, as an app's engine does (and as a
/// removal that could not forget it leaves it: nobody is asked whether
/// `key` is a saved friend).
fn give_look(dir: &Path, key: &str, look: u16) {
    let chat = chat_prefs::contact_chat(key);
    let kept = chat_prefs::set_looks(dir, &[(chat, Some(look))], false, || None).unwrap();
    assert_eq!(kept, [Some(look)]);
}

fn look_of(dir: &Path, key: &str) -> Option<u16> {
    chat_prefs::load(dir)
        .unwrap()
        .look(&chat_prefs::contact_chat(key))
}

/// A look goes with its contact, whichever way the contact leaves, and a
/// contact saved anew has none, whichever way it comes: removed by `raven
/// contact remove`; a look left behind for the key and the contact added
/// again, or brought in by a device sync import; a row of a hand-edited
/// friends list that claims a new contact's address under another key.
/// Saving a contact again (a new name) keeps its look.
#[test]
fn a_look_goes_with_the_contact_and_a_contact_saved_anew_has_none() {
    let (dir, key) = profile_with_bob();
    let dd = dir.path();
    let file = dd.join(CHAT_PREFS_FILE);
    let (bob, _) = friend(0x42);
    let (carol, carol_key) = friend(0x43);

    // Removed: the look goes with the pin, and nothing is left.
    give_look(dd, &key, 41);
    ok(dd, &["chats", "pin", "Bob"]);
    ok(dd, &["contact", "remove", "--petname", "Bob", "--yes"]);
    assert!(!file.exists(), "nothing left: no file");

    // A look left behind for Bob's key (his removal could not write the
    // file, or a version from before looks removed him): added again he
    // has none, and what the file keeps for Carol stays.
    add(dd, &carol, "Carol");
    give_look(dd, &carol_key, 7);
    ok(dd, &["chats", "pin", "Carol"]);
    give_look(dd, &key, 42);
    add(dd, &bob, "Bob");
    assert_eq!(look_of(dd, &key), None);
    assert!(!std::fs::read_to_string(&file).unwrap().contains(&key));
    assert_eq!(look_of(dd, &carol_key), Some(7));
    assert!(chat_prefs::load(dd)
        .unwrap()
        .is_pinned(&chat_prefs::contact_chat(&carol_key)));

    // Saved again under a new name: the same contact, the look stays.
    give_look(dd, &key, 43);
    add(dd, &bob, "Bobby");
    assert_eq!(look_of(dd, &key), Some(43));

    // A hand-edited friends list: a row claims Dave's address under
    // another key. Adding Dave drops that row, and what the chat controls
    // kept for it (a look, a pin) goes with it.
    let (dave, dave_key) = friend(0x44);
    let (_, ghost_key) = friend(0x45);
    let book = dd.join("contacts.json");
    let mut rows: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&book).unwrap()).unwrap();
    let mut ghost = rows[0].clone();
    for (member, value) in [
        ("petname", "Ghost".into()),
        ("public_tag", "".into()),
        ("alias", "".into()),
        ("address", dave.address().into()),
        ("pub_hex", ghost_key.clone().into()),
        ("pinned", false.into()),
    ] {
        ghost[member] = value;
    }
    rows.as_array_mut().unwrap().push(ghost);
    std::fs::write(&book, serde_json::to_vec_pretty(&rows).unwrap()).unwrap();
    give_look(dd, &ghost_key, 9);
    chat_prefs::set_pinned(dd, &chat_prefs::contact_chat(&ghost_key), true).unwrap();
    add(dd, &dave, "Dave");
    let saved = std::fs::read_to_string(&book).unwrap();
    assert!(saved.contains(&dave_key) && !saved.contains(&ghost_key));
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(!kept.contains(&ghost_key), "{kept}");
    assert_eq!(look_of(dd, &key), Some(43), "the others stay");
    assert_eq!(look_of(dd, &carol_key), Some(7), "the others stay");

    // A device sync import on another device of the same person, where a
    // look was left for Bob's key: Bob comes in with none.
    let blob = dd.join("sync.hex");
    ok(
        dd,
        &["device", "sync-export", "--out", blob.to_str().unwrap()],
    );
    let other = planted();
    let od = other.path();
    add(od, &carol, "Carol");
    give_look(od, &carol_key, 8);
    give_look(od, &key, 44);
    let said = ok(
        od,
        &["device", "sync-import", "--file", blob.to_str().unwrap()],
    );
    assert!(said.contains("imported 2 new contact(s)"), "{said}");
    assert!(std::fs::read_to_string(od.join("contacts.json"))
        .unwrap()
        .contains(&key));
    assert_eq!(look_of(od, &key), None);
    assert_eq!(look_of(od, &carol_key), Some(8));
}

/// `text` has `word` with no letter or digit right before or after it.
fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric())
            && !after.is_some_and(|c| c.is_ascii_alphanumeric())
    })
}

/// Privacy: nothing the CLI prints, and nothing it exports for another
/// device, names a friend's look. A profile with two friends who have
/// looks: who you are and your card, the friends list and one friend, the
/// status and the doctor, the privacy and security views; and the device
/// sync export, opened with the identity's key, whose rows are the friends
/// list's (name, tag, address, key, verified). No raven-node runs.
#[test]
fn nothing_the_cli_prints_or_exports_names_a_look() {
    // One number alone could be a port the system picked: a text is held to
    // name the looks when it has both, or a member named for them.
    const LOOKS: [u16; 2] = [48_879, 51_966];
    let names_looks = |text: &str| {
        ["\"look", "look:", "looks:", "look=", "looks="]
            .iter()
            .any(|name| text.contains(name))
            || LOOKS.iter().all(|n| has_word(text, &n.to_string()))
    };
    let (dir, key) = profile_with_bob();
    let dd = dir.path();
    let (carol, carol_key) = friend(0x43);
    add(dd, &carol, "Carol");
    give_look(dd, &key, LOOKS[0]);
    give_look(dd, &carol_key, LOOKS[1]);
    // The check finds the looks where they are.
    assert!(names_looks(
        &std::fs::read_to_string(dd.join(CHAT_PREFS_FILE)).unwrap()
    ));
    assert!(names_looks("Bob 48879, Carol 51966") && !names_looks("port 48879"));

    for args in [
        &["whoami"][..],
        &["whoami", "--card"],
        &["whoami", "--json"],
        &["contact", "list"],
        &["contact", "show", "Bob"],
        &["status"],
        &["status", "--verbose"],
        &["doctor"],
        &["privacy", "status"],
        &["privacy", "status", "--json"],
        &["security"],
        &["security", "--json"],
    ] {
        let o = run(dd, args, "");
        let said = text(&o);
        assert!(
            matches!(o.status.code(), Some(0 | 1)),
            "{args:?} did not run to its end: {said}"
        );
        assert!(!said.trim().is_empty(), "{args:?} said nothing");
        assert!(!names_looks(&said), "{args:?} names a look: {said}");
    }
    // The friends list as the CLI prints it does name both friends.
    let listed = ok(dd, &["contact", "list"]);
    assert!(
        listed.contains("Bob") && listed.contains("Carol"),
        "{listed}"
    );

    // The export for another device of yours: opened, it has both friends
    // and no look.
    let blob = dd.join("sync.hex");
    ok(
        dd,
        &["device", "sync-export", "--out", blob.to_str().unwrap()],
    );
    let wire = hex::decode(std::fs::read_to_string(&blob).unwrap().trim()).unwrap();
    let plain = raven_core::unseal_contact_sync(&Identity::from_seed(&OWNER), &wire).unwrap();
    assert_eq!(plain.contacts.len(), 2);
    let opened = serde_json::to_string(&plain).unwrap();
    assert!(opened.contains(&key) && opened.contains(&carol_key));
    assert!(!names_looks(&opened), "{opened}");
}

/// Runs `f` while another holder keeps the chat controls file's writer
/// lock, as a program in the middle of a write of it does.
fn while_the_chat_controls_are_held<T>(dir: &Path, f: impl FnOnce() -> T) -> T {
    use std::sync::mpsc;
    let (held, is_held) = mpsc::channel();
    let (let_go, asked_to_let_go) = mpsc::channel::<()>();
    std::thread::scope(|s| {
        s.spawn(move || {
            let file = dir.join(CHAT_PREFS_FILE);
            let kind = raven_core::at_rest::Kind::ChatPrefs;
            let lock = raven_core::at_rest::lock_file(dir, &file, kind).unwrap();
            held.send(()).unwrap();
            // Until the other end is dropped.
            let _ = asked_to_let_go.recv();
            drop(lock);
        });
        is_held.recv().unwrap();
        let out = f();
        drop(let_go);
        out
    })
}

/// Adding a friend is never refused, skipped or left unsaved because a look
/// left for their key cannot be forgotten. Here another program holds the
/// chat controls' lock all the while: `raven contact add` saves the contact
/// and says the note on stderr (no address, no key), and `raven device
/// sync-import` brings the contact in and says the same note. Neither waits
/// the ten seconds other writers wait for that lock. Nothing else is lost:
/// the look stays the contact's, and a later call that drops the looks of
/// chats that are no saved friend's leaves it, the key being a friend's
/// again.
#[test]
fn an_add_is_never_stopped_by_a_look_that_cannot_be_forgotten() {
    const NOTE: &str = "note: could not forget the look kept for this contact from before (";
    // Not the ten seconds other writers wait for the lock: no load makes
    // those shorter, so any time under ten tells the two apart.
    let limit = std::time::Duration::from_millis(9_500);
    let (bob, key) = friend(0x42);
    let (carol, carol_key) = friend(0x43);
    let bob_chat = chat_prefs::contact_chat(&key);
    let carol_chat = chat_prefs::contact_chat(&carol_key);

    // `raven contact add`.
    let dir = planted();
    let dd = dir.path();
    add(dd, &carol, "Carol");
    give_look(dd, &carol_key, 7);
    ok(dd, &["chats", "pin", "Carol"]);
    give_look(dd, &key, 42);
    let before = std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap();
    let began = std::time::Instant::now();
    let o = while_the_chat_controls_are_held(dd, || {
        run(
            dd,
            &[
                "contact",
                "add",
                "--address",
                &bob.address(),
                "--pub-hex",
                &key,
                "--petname",
                "Bob",
            ],
            "",
        )
    });
    let waited = began.elapsed();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(said.contains(NOTE), "{said}");
    assert!(
        !said.contains(&key) && !said.contains(&bob.address()),
        "{said}"
    );
    assert!(text(&o).contains("contact saved"), "{}", text(&o));
    assert!(std::fs::read_to_string(dd.join("contacts.json"))
        .unwrap()
        .contains(&key));
    assert!(waited < limit, "the add waited {waited:?}");
    // Nothing is lost: the file is as it was, so the look of before is
    // Bob's look now, and Carol's look and pin are there.
    assert_eq!(std::fs::read(dd.join(CHAT_PREFS_FILE)).unwrap(), before);
    assert_eq!(look_of(dd, &key), Some(42));
    // A call that drops the looks of chats that are no saved friend's
    // leaves it: Bob is a friend again.
    let friends: std::collections::HashSet<String> =
        [bob_chat.clone(), carol_chat.clone()].into_iter().collect();
    chat_prefs::set_looks(dd, &[], true, || Some(friends)).unwrap();
    assert_eq!(look_of(dd, &key), Some(42));
    assert_eq!(look_of(dd, &carol_key), Some(7));
    assert!(chat_prefs::load(dd).unwrap().is_pinned(&carol_chat));
    // With the lock free an add says no note.
    let (dave, _) = friend(0x44);
    let o = run(
        dd,
        &[
            "contact",
            "add",
            "--address",
            &dave.address(),
            "--pub-hex",
            &hex::encode(dave.public_key_bytes()),
            "--petname",
            "Dave",
        ],
        "",
    );
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(!text(&o).contains("could not forget"), "{}", text(&o));

    // `raven device sync-import`, on another device of the same person
    // where a look was left for Bob's key.
    let blob = dd.join("sync.hex");
    ok(
        dd,
        &["device", "sync-export", "--out", blob.to_str().unwrap()],
    );
    let other = planted();
    let od = other.path();
    add(od, &carol, "Carol");
    give_look(od, &key, 44);
    let began = std::time::Instant::now();
    let o = while_the_chat_controls_are_held(od, || {
        run(
            od,
            &["device", "sync-import", "--file", blob.to_str().unwrap()],
            "",
        )
    });
    let waited = began.elapsed();
    assert_eq!(o.status.code(), Some(0), "{}", text(&o));
    assert!(
        text(&o).contains("imported 2 new contact(s)"),
        "{}",
        text(&o)
    );
    let said = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(said.contains(NOTE), "{said}");
    assert!(!said.contains("skip"), "{said}");
    assert!(
        !said.contains(&key) && !said.contains(&bob.address()),
        "{said}"
    );
    assert!(std::fs::read_to_string(od.join("contacts.json"))
        .unwrap()
        .contains(&key));
    assert!(waited < limit, "the import waited {waited:?}");
    assert_eq!(look_of(od, &key), Some(44));
}

/// Runs `args` with a stderr that cannot be written: a pipe whose reading
/// end is closed at once. (The commands this is used for say their first
/// word on stderr a second later, after the lock they wait for was not
/// given.) A write to it fails, and std's `eprintln!` panics on that.
fn run_with_stderr_gone(dir: &Path, args: &[&str]) -> Output {
    let mut c = ash(dir);
    c.args(args);
    let mut child = c
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ash");
    drop(child.stderr.take());
    child.wait_with_output().expect("wait ash")
}

/// The note about a look that cannot be forgotten never costs the add. It
/// is said after the contact is saved, and a stderr that cannot be written
/// only loses the note. Here another program holds the chat controls' lock
/// and nobody reads the command's stderr: `raven contact add` saves the
/// contact and ends well; `raven device sync-import` brings its contact in
/// and ends well, so the file is not lost to the replay mark it has set by
/// then.
#[test]
fn a_note_that_cannot_be_said_costs_the_add_nothing() {
    let (bob, key) = friend(0x42);
    let (carol, _) = friend(0x43);
    let dir = planted();
    let dd = dir.path();
    add(dd, &carol, "Carol");
    give_look(dd, &key, 42);
    let o = while_the_chat_controls_are_held(dd, || {
        run_with_stderr_gone(
            dd,
            &[
                "contact",
                "add",
                "--address",
                &bob.address(),
                "--pub-hex",
                &key,
                "--petname",
                "Bob",
            ],
        )
    });
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(0), "{said}");
    assert!(said.contains("contact saved"), "{said}");
    assert!(std::fs::read_to_string(dd.join("contacts.json"))
        .unwrap()
        .contains(&key));
    assert_eq!(look_of(dd, &key), Some(42));

    let blob = dd.join("sync.hex");
    ok(
        dd,
        &["device", "sync-export", "--out", blob.to_str().unwrap()],
    );
    let other = planted();
    let od = other.path();
    add(od, &carol, "Carol");
    give_look(od, &key, 44);
    let import = ["device", "sync-import", "--file", blob.to_str().unwrap()];
    let o = while_the_chat_controls_are_held(od, || run_with_stderr_gone(od, &import));
    let said = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(0), "{said}");
    assert!(said.contains("imported 1 new contact(s)"), "{said}");
    assert!(std::fs::read_to_string(od.join("contacts.json"))
        .unwrap()
        .contains(&key));
    // The file was taken that once: again it is the replay it is.
    let again = fails(od, &import);
    assert!(again.contains("SYNC_REPLAY_OR_STALE"), "{again}");
}

/// The function `name` of `source`, from its `fn` line to the closing brace
/// at a line's start.
fn body_of<'a>(source: &'a str, name: &str) -> &'a str {
    let from = source
        .find(&format!("\nfn {name}("))
        .unwrap_or_else(|| panic!("no fn {name}"));
    let to = source[from..].find("\n}\n").expect("its end") + from;
    &source[from..to]
}

/// By the source, for what a test cannot do (take the engine's own stderr
/// away, or wait out a removal's ten seconds): what is said about a look or
/// a pin that could not be forgotten is written with the one writer that
/// cannot panic, and only after the friends list is saved. At an add no
/// `eprintln!` stands between the forget and the save; a sync import, which
/// has set its replay mark before its loop, has none at all.
#[test]
fn what_could_not_be_forgotten_is_said_after_the_save_and_cannot_panic() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let cli = std::fs::read_to_string(src.join("cli.rs")).unwrap();
    let ext = std::fs::read_to_string(src.join("ext.rs")).unwrap();
    let at = |body: &str, what: &str| {
        body.find(what)
            .unwrap_or_else(|| panic!("{what} is not there"))
    };

    // The writer drops its error, and neither it nor the two functions
    // that make such a note print with `eprintln!`. The one that makes the
    // add's note says nothing itself: its caller does, after its save.
    assert!(body_of(&cli, "say_note").contains("let _ = writeln!(io::stderr(),"));
    for name in ["say_note", "forget_chat_controls", "earlier_look_note"] {
        assert!(!body_of(&cli, name).contains("eprintln!"), "{name}");
    }
    assert!(!body_of(&cli, "earlier_look_note").contains("say_note("));
    assert!(body_of(&cli, "forget_chat_controls").contains("say_note("));

    // An add: the forget, the save, then the note and the forgets of
    // dropped rows.
    let add = body_of(&cli, "save_contact_from");
    let tried = at(add, "earlier_look_note(");
    let saved = at(add, "save_contacts(data_dir, &contacts)?;");
    assert!(tried < saved);
    assert!(saved < at(add, "say_note("));
    assert!(saved < at(add, "forget_chat_controls(data_dir, gone)"));
    assert!(!add[tried..saved].contains("eprintln!"));

    // A removal: the save, then the forget and its note.
    let remove = body_of(&cli, "cmd_contact_remove");
    assert!(
        at(remove, "save_contacts(data_dir, &contacts)?;") < at(remove, "forget_chat_controls(")
    );

    // A sync import: the replay mark, the forgets in its loop, the rows
    // written, then the notes.
    let import = body_of(&ext, "device_sync_import_apply");
    assert!(!import.contains("eprintln!"));
    let tried = at(import, "earlier_look_note(");
    let saved = at(import, "book.write_rows(&local)");
    assert!(at(import, "import_contact_sync_checked(") < tried);
    assert!(tried < saved && saved < at(import, "say_note("));
}
