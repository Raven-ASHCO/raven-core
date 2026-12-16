//! The chat controls (0.1.1): block, remove verification, clear history,
//! delete a chat and pin one, through the engine API; and the looks an app
//! gives friends who have no picture (`contacts.set_looks`). Everything is
//! local to this device. The second test sends between two real raven-node
//! processes on 127.0.0.1 (without them it says so and passes); the others
//! need no raven-node.

mod common;

use std::time::{Duration, Instant};

use common::net::{binaries_ready, Peer};
use serde_json::{json, Value};

fn contact_of(p: &Peer, friend: &Peer) -> Value {
    let list = p.ok("contacts.list", json!({}));
    list["contacts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["address"] == friend.address().as_str())
        .cloned()
        .unwrap_or_else(|| panic!("{} not in {list}", friend.name))
}

fn chats(p: &Peer) -> Vec<Value> {
    p.ok("chats.list", json!({}))["chats"]
        .as_array()
        .unwrap()
        .clone()
}

/// Every op on a saved friend: the shapes API.md promises, the block list
/// and the pin as the CLI reads them, and the errors.
#[test]
fn block_unverify_pin_and_delete_change_only_this_device() {
    let a = Peer::new("Ctl A");
    let b = Peer::new("Ctl B");
    let c = Peer::new("Ctl C");
    a.befriend(&b, None);
    a.befriend(&c, None);
    let bob = json!({"address": b.address()});

    // Block: the contact stays, blocked; the CLI's block list has the key.
    let blocked = a.ok("contacts.block", bob.clone());
    assert_eq!(blocked["contact"]["blocked"], true, "{blocked}");
    assert_eq!(blocked["contact"]["verified"], true, "{blocked}");
    assert_eq!(contact_of(&a, &b)["blocked"], true);
    let key = ash_engine::engine::contact_views(&a.path)
        .unwrap()
        .into_iter()
        .find(|v| v.address == b.address())
        .unwrap()
        .pub_hex
        .to_ascii_lowercase();
    assert!(raven_core::BlockList::load_checked(&a.path)
        .unwrap()
        .is_blocked(&key));
    let unblocked = a.ok("contacts.unblock", bob.clone());
    assert_eq!(unblocked["contact"]["blocked"], false, "{unblocked}");
    assert!(!raven_core::BlockList::load_checked(&a.path)
        .unwrap()
        .is_blocked(&key));

    // Remove verification: still a contact, not verified; the words again
    // verify it.
    let unverified = a.ok("contacts.unverify", bob.clone());
    assert_eq!(unverified["contact"]["verified"], false, "{unverified}");
    assert_eq!(contact_of(&a, &b)["verified"], false);
    let checked = a.ok(
        "verify.check_words",
        json!({"address": b.address(), "words": b.me["words"]}),
    );
    assert_eq!(checked["result"], "match", "{checked}");
    assert_eq!(contact_of(&a, &b)["verified"], true);

    // Pin: first in the chat list, on the contact too.
    let pinned = a.ok("chats.pin", json!({"address": c.address(), "pinned": true}));
    assert_eq!(pinned["pinned"], true);
    let list = chats(&a);
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(list[0]["address"], c.address().as_str(), "{list:?}");
    assert_eq!(list[0]["kind"], "contact");
    assert_eq!(list[0]["pinned"], true);
    assert_eq!(list[1]["pinned"], false);
    assert_eq!(contact_of(&a, &c)["pinned"], true);
    assert!(a
        .path
        .join(raven_core::chat_prefs::CHAT_PREFS_FILE)
        .exists());

    // Delete chat: cleared, out of the chat list, the contact stays.
    let deleted = a.ok("chats.delete", bob.clone());
    assert_eq!(deleted["deleted"], true, "{deleted}");
    assert_eq!(deleted["cleared"], 0, "{deleted}");
    let list = chats(&a);
    assert_eq!(list.len(), 1, "{list:?}");
    assert_eq!(list[0]["address"], c.address().as_str());
    assert_eq!(contact_of(&a, &b)["hidden"], true);
    let cleared = a.ok("messages.clear", bob.clone());
    assert_eq!(cleared, json!({"cleared": 0, "pending_kept": 0}));

    // Unpinned again: nothing left, the file goes.
    a.ok(
        "chats.pin",
        json!({"address": c.address(), "pinned": false}),
    );
    raven_core::chat_prefs::forget(&a.path, &raven_core::chat_prefs::contact_chat(&key)).unwrap();
    assert!(!a
        .path
        .join(raven_core::chat_prefs::CHAT_PREFS_FILE)
        .exists());

    // Errors: one chat, a known one, `pinned` given.
    for (op, args) in [
        ("chats.pin", json!({"address": b.address()})),
        ("chats.pin", json!({"pinned": true})),
        (
            "chats.delete",
            json!({"address": b.address(), "group": "00".repeat(16)}),
        ),
        ("groups.clear", json!({"group": "nothex"})),
    ] {
        let why = a.err(op, args.clone());
        assert_eq!(why, "BAD_REQUEST", "{op} {args}");
    }
    let stranger = Peer::new("Ctl D");
    let why = a.err("contacts.block", json!({"address": stranger.address()}));
    assert_eq!(why, "NOT_A_CONTACT");
}

/// The file's writes by this process so far. raven-core counts them in a
/// debug build only (a release build has no counter): a release build of
/// these tests counts none, and [`assert_writes`] holds nothing there.
#[cfg(debug_assertions)]
fn writes(p: &Peer) -> u64 {
    raven_core::chat_prefs::writes(&p.path)
}

#[cfg(not(debug_assertions))]
fn writes(_: &Peer) -> u64 {
    0
}

/// This process wrote the file `n` times so far.
#[track_caller]
fn assert_writes(p: &Peer, n: u64, what: &str) {
    if cfg!(debug_assertions) {
        assert_eq!(writes(p), n, "{what}");
    }
}

fn set_looks(p: &Peer, looks: Value, if_none: bool) -> Value {
    p.ok(
        "contacts.set_looks",
        json!({"looks": looks, "if_none": if_none}),
    )
}

/// The looks of `contacts.list`, in the order of `friends` (`None`: the
/// Contact has no `look` member at all).
fn looks_of(p: &Peer, friends: &[&Peer]) -> Vec<Option<u64>> {
    friends
        .iter()
        .map(|f| {
            let c = contact_of(p, f);
            assert!(
                c.get("look").is_none_or(Value::is_u64),
                "a look is a number or absent, never null: {c}"
            );
            c.get("look").and_then(Value::as_u64)
        })
        .collect()
}

/// Looks through the engine: many friends in ONE write of the file, shown
/// on each Contact, kept across `if_none`, replaced without it, cleared
/// with `null`; a block and an unverify keep one, a removed friend leaves
/// none behind (also when added again); an address that is no friend is
/// skipped and named; a request that does not read changes nothing.
#[test]
fn looks_are_kept_per_friend_in_one_write_and_go_with_the_contact() {
    let a = Peer::new("Look A");
    let b = Peer::new("Look B");
    let c = Peer::new("Look C");
    let d = Peer::new("Look D");
    let stranger = Peer::new("Look S");
    for friend in [&b, &c, &d] {
        a.befriend(friend, None);
    }
    let all = [&b, &c, &d];
    let file = a.path.join(raven_core::chat_prefs::CHAT_PREFS_FILE);
    assert_eq!(looks_of(&a, &all), [None, None, None]);
    assert!(!file.exists());
    let started = writes(&a);

    // Three friends at once: one write, the answer in the order named.
    let set = set_looks(
        &a,
        json!([
            {"address": c.address(), "look": 65535},
            {"address": b.address(), "look": 0},
            {"address": d.address(), "look": 513},
        ]),
        true,
    );
    assert_eq!(
        set,
        json!({
            "looks": [
                {"address": c.address(), "look": 65535},
                {"address": b.address(), "look": 0},
                {"address": d.address(), "look": 513},
            ],
            "not_contacts": [],
        })
    );
    assert_writes(&a, started + 1, "three friends, one write");
    assert_eq!(looks_of(&a, &all), [Some(0), Some(65535), Some(513)]);
    // The pin and the deleted mark of a Contact are as before.
    let bob = contact_of(&a, &b);
    assert_eq!(bob["pinned"], false, "{bob}");
    assert_eq!(bob["hidden"], false, "{bob}");
    // The chat list names no look.
    for chat in chats(&a) {
        assert!(chat.get("look").is_none(), "{chat}");
    }

    // if_none: who has a look keeps it; the answer says what is kept; and
    // since nothing changed nothing is written.
    let kept = set_looks(
        &a,
        json!([
            {"address": b.address(), "look": 7},
            {"address": c.address(), "look": 7},
        ]),
        true,
    );
    assert_eq!(kept["looks"][0]["look"], 0, "{kept}");
    assert_eq!(kept["looks"][1]["look"], 65535, "{kept}");
    assert_writes(&a, started + 1, "nothing changed, nothing written");
    assert_eq!(looks_of(&a, &all), [Some(0), Some(65535), Some(513)]);

    // Without if_none the number is replaced; null forgets one; a friend
    // named twice has one line in the answer; the display form of an
    // address names the same friend. All of it one write.
    let shown = raven_core::address::to_display(&d.address());
    assert_ne!(shown, d.address());
    let changed = set_looks(
        &a,
        json!([
            {"address": b.address(), "look": 7},
            {"address": c.address(), "look": null},
            {"address": shown, "look": 8},
            {"address": d.address(), "look": 9},
        ]),
        false,
    );
    assert_eq!(
        changed,
        json!({
            "looks": [
                {"address": b.address(), "look": 7},
                {"address": c.address()},
                {"address": d.address(), "look": 9},
            ],
            "not_contacts": [],
        })
    );
    assert_writes(&a, started + 2, "writes of the chat controls file");
    assert_eq!(looks_of(&a, &all), [Some(7), None, Some(9)]);

    // An address that is no saved friend (a stranger, this profile's own,
    // no address at all) is skipped and named; the friend beside it is
    // done, in the same single write.
    let mixed = set_looks(
        &a,
        json!([
            {"address": stranger.address(), "look": 3},
            {"address": c.address(), "look": 300},
            {"address": a.address(), "look": 4},
            {"address": "not an address", "look": 5},
        ]),
        true,
    );
    assert_eq!(
        mixed,
        json!({
            "looks": [{"address": c.address(), "look": 300}],
            "not_contacts": [stranger.address(), a.address(), "not an address"],
        })
    );
    assert_writes(&a, started + 3, "writes of the chat controls file");
    assert_eq!(looks_of(&a, &all), [Some(7), Some(300), Some(9)]);
    // Only strangers: nothing kept, nothing written.
    let none = set_looks(
        &a,
        json!([{"address": stranger.address(), "look": 3}]),
        false,
    );
    assert_eq!(
        none,
        json!({"looks": [], "not_contacts": [stranger.address()]})
    );
    assert_writes(&a, started + 3, "writes of the chat controls file");

    // The answer to any change of a friend carries the look too.
    let renamed = a.ok(
        "contacts.rename",
        json!({"address": b.address(), "name": "Bee"}),
    );
    assert_eq!(renamed["contact"]["look"], 7, "{renamed}");
    // contacts.set_routes too: its Contact is the one the list has, with
    // the look, the pin and the deleted mark.
    let routed = a.ok(
        "contacts.set_routes",
        json!({"address": c.address(), "hide_ip": true}),
    );
    assert_eq!(routed["contact"], contact_of(&a, &c), "{routed}");
    assert_eq!(routed["contact"]["look"], 300, "{routed}");
    assert_eq!(routed["contact"]["pinned"], false, "{routed}");
    assert_eq!(routed["contact"]["hidden"], false, "{routed}");
    assert_eq!(routed["routes"]["hide_ip"], true, "{routed}");

    // A block and a removed verification keep the look.
    a.ok("contacts.block", json!({"address": b.address()}));
    a.ok("contacts.unverify", json!({"address": c.address()}));
    assert_eq!(looks_of(&a, &all), [Some(7), Some(300), Some(9)]);
    a.ok("contacts.unblock", json!({"address": b.address()}));

    // A request that does not read is refused whole: nothing is written.
    let before = std::fs::read(&file).unwrap();
    for (what, args) in [
        ("no if_none", json!({"looks": []})),
        ("if_none no bool", json!({"looks": [], "if_none": 1})),
        ("no looks", json!({"if_none": true})),
        ("looks no list", json!({"looks": {}, "if_none": true})),
        (
            "no look",
            json!({"looks": [{"address": b.address()}], "if_none": false}),
        ),
        (
            "no address",
            json!({"looks": [{"look": 1}], "if_none": false}),
        ),
        (
            "address no string",
            json!({"looks": [{"address": 5, "look": 1}], "if_none": false}),
        ),
        (
            "an entry no object",
            json!({"looks": [7], "if_none": false}),
        ),
    ] {
        assert_eq!(a.err("contacts.set_looks", args), "BAD_REQUEST", "{what}");
    }
    for bad in [json!(65536), json!(-1), json!(1.5), json!("7"), json!(true)] {
        // A good entry first: it must not be kept when a later one is bad.
        let args = json!({
            "looks": [
                {"address": b.address(), "look": 1},
                {"address": c.address(), "look": bad},
            ],
            "if_none": false,
        });
        assert_eq!(a.err("contacts.set_looks", args), "BAD_REQUEST", "{bad}");
    }
    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert_writes(&a, started + 3, "writes of the chat controls file");
    assert_eq!(looks_of(&a, &all), [Some(7), Some(300), Some(9)]);

    // A chat controls file that does not read: the op says so, as
    // chats.pin does, and the file is not written over. While it is so no
    // Contact shows a look, a pin or a deleted mark (so "no look" on a
    // Contact does not say that none is kept).
    let kept = std::fs::read(&file).unwrap();
    std::fs::write(&file, b"{ not JSON").unwrap();
    let look = json!({"looks": [{"address": b.address(), "look": 1}], "if_none": false});
    assert_eq!(a.err("contacts.set_looks", look), "PROFILE_UNREADABLE");
    let pin = json!({"address": b.address(), "pinned": true});
    assert_eq!(a.err("chats.pin", pin), "PROFILE_UNREADABLE");
    assert_eq!(std::fs::read(&file).unwrap(), b"{ not JSON");
    assert_eq!(looks_of(&a, &all), [None, None, None]);
    let bob = contact_of(&a, &b);
    assert_eq!(bob["pinned"], false, "{bob}");
    assert_eq!(bob["hidden"], false, "{bob}");
    std::fs::write(&file, kept).unwrap();
    assert_writes(&a, started + 3, "a file that does not read is not written");
    assert_eq!(looks_of(&a, &all), [Some(7), Some(300), Some(9)]);

    // A removed friend leaves nothing behind: the file names their key no
    // more, and added again they have no look.
    let key = key_of(&a, &d);
    assert!(std::fs::read_to_string(&file).unwrap().contains(&key));
    a.ok("contacts.remove", json!({"address": d.address()}));
    assert!(!std::fs::read_to_string(&file).unwrap().contains(&key));
    let gone = set_looks(&a, json!([{"address": d.address(), "look": 9}]), true);
    assert_eq!(gone, json!({"looks": [], "not_contacts": [d.address()]}));
    a.befriend(&d, None);
    assert_eq!(looks_of(&a, &all), [Some(7), Some(300), None]);

    // Another engine on the same profile (the app opened again, another
    // app) reads the same looks.
    let again = raven_client::Client::with_data_dir(&a.path);
    let list = common::ok(&again, "contacts.list", json!({}));
    let look_of = |friend: &Peer| {
        list["contacts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["address"] == friend.address().as_str())
            .and_then(|c| c.get("look").cloned())
    };
    assert_eq!(look_of(&b), Some(json!(7)));
    assert_eq!(look_of(&c), Some(json!(300)));
    assert_eq!(look_of(&d), None);

    // The last looks cleared: nothing left, the file goes.
    set_looks(
        &a,
        json!([
            {"address": b.address(), "look": null},
            {"address": c.address(), "look": null},
        ]),
        true,
    );
    assert!(!file.exists());
    assert_eq!(looks_of(&a, &all), [None, None, None]);
}

/// A friend's key as the chat controls name it (lowercase hex).
fn key_of(p: &Peer, friend: &Peer) -> String {
    ash_engine::engine::contact_views(&p.path)
        .unwrap()
        .into_iter()
        .find(|v| v.address == friend.address())
        .unwrap()
        .pub_hex
        .to_ascii_lowercase()
}

/// What a removal could not forget does not stay. A version of Raven from
/// before looks removes a friend and leaves their look in the file (it does
/// not know the part), and so does a removal whose write of the file
/// failed. The next `contacts.set_looks` drops every such look in its one
/// write, whoever it names; and a friend added again before any such call
/// never shows the look of before: adding them forgets it first.
#[test]
fn a_look_left_by_a_removal_is_dropped_and_never_shown_again() {
    let a = Peer::new("Left A");
    let b = Peer::new("Left B");
    let c = Peer::new("Left C");
    let d = Peer::new("Left D");
    for friend in [&b, &c, &d] {
        a.befriend(friend, None);
    }
    let file = a.path.join(raven_core::chat_prefs::CHAT_PREFS_FILE);
    let (c_key, d_key) = (key_of(&a, &c), key_of(&a, &d));
    set_looks(
        &a,
        json!([
            {"address": b.address(), "look": 1},
            {"address": c.address(), "look": 2},
            {"address": d.address(), "look": 3},
        ]),
        true,
    );
    a.ok("chats.pin", json!({"address": b.address(), "pinned": true}));

    // The friend leaves the friends list and their look stays in the file,
    // as after a removal by a version from before looks.
    let leave_behind = |friend: &Peer, key: &str, look: u16| {
        if contact_views_has(&a, friend) {
            a.ok("contacts.remove", json!({"address": friend.address()}));
        }
        let chat = raven_core::chat_prefs::contact_chat(key);
        raven_core::chat_prefs::set_looks(&a.path, &[(chat, Some(look))], true, || None).unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains(key));
    };
    leave_behind(&c, &c_key, 2);
    leave_behind(&d, &d_key, 3);
    // No Contact shows either: they are no friends.
    let list = a.ok("contacts.list", json!({}));
    assert_eq!(list["contacts"].as_array().unwrap().len(), 1, "{list}");

    // The next call names only Bob and changes nothing for him: both looks
    // left behind go, in one write. Bob's look and his pin stay.
    let started = writes(&a);
    let kept = set_looks(&a, json!([{"address": b.address(), "look": 9}]), true);
    assert_eq!(
        kept,
        json!({"looks": [{"address": b.address(), "look": 1}], "not_contacts": []})
    );
    assert_writes(&a, started + 1, "both dropped in one write");
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains(&c_key) && !text.contains(&d_key), "{text}");
    let bob = contact_of(&a, &b);
    assert_eq!(bob["look"], 1, "{bob}");
    assert_eq!(bob["pinned"], true, "{bob}");
    // Nothing left to drop and nothing to change: no write, also for a
    // call that names nobody.
    set_looks(&a, json!([{"address": b.address(), "look": 9}]), true);
    set_looks(&a, json!([]), false);
    assert_writes(&a, started + 1, "writes of the chat controls file");
    // A call that names nobody drops what is left behind too.
    leave_behind(&d, &d_key, 3);
    let started = writes(&a);
    let none = set_looks(&a, json!([]), true);
    assert_eq!(none, json!({"looks": [], "not_contacts": []}));
    assert_writes(&a, started + 1, "writes of the chat controls file");
    assert!(!std::fs::read_to_string(&file).unwrap().contains(&d_key));

    // Left behind again, and the friend is added again before any such
    // call: the answer of the add and the list show no look, the file
    // names their key no more, and it took one write.
    leave_behind(&c, &c_key, 2);
    let started = writes(&a);
    let added = a.ok(
        "contacts.add",
        json!({"text": c.me["invite"], "name": "Friend Left C"}),
    );
    assert!(added["contact"].get("look").is_none(), "{added}");
    assert_eq!(looks_of(&a, &[&b, &c]), [Some(1), None]);
    assert!(!std::fs::read_to_string(&file).unwrap().contains(&c_key));
    assert_writes(&a, started + 1, "writes of the chat controls file");
    // The app gives them a look anew, and saving them again (a new name)
    // keeps it.
    set_looks(&a, json!([{"address": c.address(), "look": 20}]), true);
    let renamed = a.ok(
        "contacts.rename",
        json!({"address": c.address(), "name": "Cee"}),
    );
    assert_eq!(renamed["contact"]["look"], 20, "{renamed}");
    // A friend added with nothing left behind: the file is not written.
    let started = writes(&a);
    a.befriend(&d, None);
    assert_writes(&a, started, "nothing to forget, nothing written");
    assert_eq!(looks_of(&a, &[&b, &c, &d]), [Some(1), Some(20), None]);
}

/// Adding a friend is never refused for a look: when the look left for
/// their key cannot be forgotten (another program holds the chat controls'
/// lock all the while), `contacts.add` answers the friend with no error and
/// does not wait the ten seconds other writers wait for that lock. The
/// number of before is then the friend's look: the add's answer and the
/// list show it, the next `contacts.set_looks` does not drop it (the key is
/// a friend's again), `if_none: true` keeps it and `if_none: false`
/// replaces it. Nothing else is lost.
#[test]
fn adding_a_friend_is_never_refused_for_a_look_that_cannot_be_forgotten() {
    use std::sync::mpsc;
    let a = Peer::new("Held A");
    let b = Peer::new("Held B");
    let c = Peer::new("Held C");
    a.befriend(&b, None);
    a.befriend(&c, None);
    let file = a.path.join(raven_core::chat_prefs::CHAT_PREFS_FILE);
    let c_key = key_of(&a, &c);
    set_looks(
        &a,
        json!([
            {"address": b.address(), "look": 1},
            {"address": c.address(), "look": 2},
        ]),
        true,
    );
    a.ok("chats.pin", json!({"address": b.address(), "pinned": true}));
    // Carol leaves the friends list and her look stays in the file.
    a.ok("contacts.remove", json!({"address": c.address()}));
    let chat = raven_core::chat_prefs::contact_chat(&c_key);
    raven_core::chat_prefs::set_looks(&a.path, &[(chat, Some(2))], true, || None).unwrap();
    let before = std::fs::read(&file).unwrap();
    let started = writes(&a);

    // Another holder keeps the file's writer lock while she is added again.
    let (held, is_held) = mpsc::channel();
    let (let_go, asked_to_let_go) = mpsc::channel::<()>();
    let (dir, held_file) = (a.path.as_path(), file.as_path());
    let began = Instant::now();
    let added = std::thread::scope(|s| {
        s.spawn(move || {
            let kind = raven_core::at_rest::Kind::ChatPrefs;
            let lock = raven_core::at_rest::lock_file(dir, held_file, kind).unwrap();
            held.send(()).unwrap();
            // Until the other end is dropped.
            let _ = asked_to_let_go.recv();
            drop(lock);
        });
        is_held.recv().unwrap();
        let added = common::raw(
            &a.client,
            "contacts.add",
            json!({"text": c.me["invite"], "name": "Friend Held C"}),
        );
        drop(let_go);
        added
    });
    let waited = began.elapsed();
    assert_eq!(added["ok"], true, "{added}");
    assert!(added.get("error").is_none(), "{added}");
    assert_eq!(added["result"]["contact"]["address"], c.address().as_str());
    assert_eq!(added["result"]["contact"]["look"], 2, "{added}");
    // Not the ten seconds of the other writers (no load makes those
    // shorter, so any time under ten tells the two apart).
    assert!(
        waited < Duration::from_millis(9_500),
        "the add waited {waited:?}"
    );
    // Nothing is lost: the file is as it was, and was not written.
    assert_eq!(std::fs::read(&file).unwrap(), before);
    assert_writes(&a, started, "a look that could not be forgotten");
    assert_eq!(looks_of(&a, &[&b, &c]), [Some(1), Some(2)]);
    assert_eq!(contact_of(&a, &b)["pinned"], true);

    // She is a friend again, so no call drops the look; an app that gives
    // looks with if_none keeps it, and one that replaces it can.
    let kept = set_looks(&a, json!([{"address": c.address(), "look": 30}]), true);
    assert_eq!(kept["looks"][0]["look"], 2, "{kept}");
    assert_writes(&a, started, "nothing to drop, nothing to change");
    let replaced = set_looks(&a, json!([{"address": c.address(), "look": 30}]), false);
    assert_eq!(replaced["looks"][0]["look"], 30, "{replaced}");
    assert_eq!(looks_of(&a, &[&b, &c]), [Some(1), Some(30)]);
}

/// Runs `contacts.set_looks` on `p` with something happening between the
/// op's lookup of the friends and its write, as another program would do
/// it. Another holder has the chat controls' writer lock when the op
/// starts: the op looks its friends up (milliseconds) and then waits for
/// that lock (ten seconds at the most). A second and a half later the
/// holder runs `meanwhile` with the lock, through which it may write the
/// file as that other program would, lets the lock go, and the op goes on.
/// The op's whole answer. (Should the machine hold this thread back for
/// that second and a half, `meanwhile` comes before the lookup. The tests
/// that use this pass then too; they only tell less.)
fn set_looks_with_a_change_in_between(
    p: &Peer,
    looks: Value,
    if_none: bool,
    meanwhile: impl FnOnce(&raven_core::at_rest::FileLock) + Send,
) -> Value {
    use std::sync::mpsc;
    let (held, is_held) = mpsc::channel();
    let dir = p.path.as_path();
    std::thread::scope(|s| {
        s.spawn(move || {
            let file = dir.join(raven_core::chat_prefs::CHAT_PREFS_FILE);
            let kind = raven_core::at_rest::Kind::ChatPrefs;
            let lock = raven_core::at_rest::lock_file(dir, &file, kind).unwrap();
            held.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(1500));
            meanwhile(&lock);
            drop(lock);
        });
        is_held.recv().unwrap();
        common::raw(
            &p.client,
            "contacts.set_looks",
            json!({"looks": looks, "if_none": if_none}),
        )
    })
}

/// `contacts.set_looks` drops by the friends list as it is under the
/// file's lock, not as its own lookup found it a moment before. Between
/// the two another app saves a new friend and gives her a look: the op
/// must not drop that look as one of nobody's.
#[test]
fn set_looks_takes_the_friends_as_they_are_under_the_files_lock() {
    let a = Peer::new("Under A");
    let b = Peer::new("Under B");
    let c = Peer::new("Under C");
    a.befriend(&b, None);
    set_looks(&a, json!([{"address": b.address(), "look": 1}]), true);
    let (path, invite, c_address) = (a.path.clone(), c.me["invite"].clone(), c.address());
    let answer = set_looks_with_a_change_in_between(
        &a,
        json!([{"address": b.address(), "look": 9}]),
        true,
        move |lock| {
            // Another app's engine on this profile saves Carol (on a thread
            // of its own, which holds no lock) ...
            std::thread::scope(|s| {
                let saved = s.spawn(|| {
                    let other = raven_client::Client::with_data_dir(&path);
                    common::ok(
                        &other,
                        "contacts.add",
                        json!({"text": invite, "name": "Friend Under C"}),
                    );
                });
                saved.join().unwrap();
            });
            // ... and gives her a look: its write of the file, under the
            // lock, as its own `contacts.set_looks` makes it.
            let key = ash_engine::engine::contact_views(&path)
                .unwrap()
                .into_iter()
                .find(|v| v.address == c_address)
                .unwrap()
                .pub_hex
                .to_ascii_lowercase();
            let mut prefs: raven_core::chat_prefs::ChatPrefs = lock.load_json().unwrap().unwrap();
            prefs
                .looks
                .insert(raven_core::chat_prefs::contact_chat(&key), 77);
            lock.store_json(&prefs).unwrap();
        },
    );
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["result"]["looks"][0]["look"], 1, "{answer}");
    assert_eq!(looks_of(&a, &[&b, &c]), [Some(1), Some(77)]);
}

/// A friends list that cannot be read is never an empty one. When it stops
/// reading between the op's lookup and its write, `contacts.set_looks`
/// drops no look at all (it cannot tell whose are left behind) and keeps
/// the looks it was asked for. Once the list reads again, the next call
/// drops what was left behind.
#[test]
fn set_looks_drops_nothing_while_the_friends_list_cannot_be_read() {
    let a = Peer::new("Unread A");
    let b = Peer::new("Unread B");
    let d = Peer::new("Unread D");
    a.befriend(&b, None);
    a.befriend(&d, None);
    let file = a.path.join(raven_core::chat_prefs::CHAT_PREFS_FILE);
    let d_key = key_of(&a, &d);
    set_looks(
        &a,
        json!([
            {"address": b.address(), "look": 1},
            {"address": d.address(), "look": 2},
        ]),
        true,
    );
    // Dave leaves the friends list and his look stays in the file.
    a.ok("contacts.remove", json!({"address": d.address()}));
    let chat = raven_core::chat_prefs::contact_chat(&d_key);
    raven_core::chat_prefs::set_looks(&a.path, &[(chat, Some(2))], true, || None).unwrap();

    let book = a.path.join("contacts.json");
    let good = std::fs::read(&book).unwrap();
    let damaged = book.clone();
    let answer = set_looks_with_a_change_in_between(
        &a,
        json!([{"address": b.address(), "look": 9}]),
        false,
        move |_| std::fs::write(&damaged, b"{ not JSON").unwrap(),
    );
    std::fs::write(&book, &good).unwrap();
    // Nothing was dropped: the look left behind is in the file as it was.
    let kept = std::fs::read_to_string(&file).unwrap_or_default();
    assert!(kept.contains(&d_key), "{kept}");
    if answer["ok"] == true {
        // The op had looked its friends up; under the lock the list did
        // not read. What it was asked for is kept.
        assert_eq!(answer["result"]["looks"][0]["look"], 9, "{answer}");
        assert_eq!(looks_of(&a, &[&b]), [Some(9)]);
    } else {
        // The damage came before the lookup (a machine held back for over
        // a second): the op says that the friends list cannot be read.
        assert_eq!(answer["error"]["code"], "PROFILE_UNREADABLE", "{answer}");
        assert_eq!(looks_of(&a, &[&b]), [Some(1)]);
    }
    // The list reads again: the next call drops what was left behind.
    set_looks(&a, json!([]), true);
    let kept = std::fs::read_to_string(&file).unwrap();
    assert!(!kept.contains(&d_key), "{kept}");
}

fn contact_views_has(p: &Peer, friend: &Peer) -> bool {
    ash_engine::engine::contact_views(&p.path)
        .unwrap()
        .iter()
        .any(|v| v.address == friend.address())
}

/// Every regular file below `dir`.
fn files_below(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files_below(&path, found);
        } else {
            found.push(path);
        }
    }
}

/// `bytes` has `word` with no letter or digit right before or after it.
fn has_word(bytes: &[u8], word: &str) -> bool {
    let word = word.as_bytes();
    (0..bytes.len().saturating_sub(word.len() - 1)).any(|at| {
        bytes[at..].starts_with(word)
            && !(at > 0 && bytes[at - 1].is_ascii_alphanumeric())
            && !bytes
                .get(at + word.len())
                .is_some_and(u8::is_ascii_alphanumeric)
    })
}

/// Privacy on a plain profile, where every file reads (in a sealed one
/// most are sealed, tests/privacy.rs): after looks were given and the
/// friends changed in every way that writes a file here (renamed, blocked
/// and unblocked, unverified and verified, a saved address, routes, a pin,
/// a deleted chat, a card made, a friend removed and one added, a setting),
/// the looks are in the chat controls file and in no other file of the
/// profile: not the friends list, not the settings, no route and no
/// history file. No raven-node runs and nothing is sent.
#[test]
fn no_other_file_of_a_plain_profile_names_a_look() {
    // Two numbers no file holds by chance. One alone could be a port the
    // system picked, so a file is held to name the looks when it has both.
    const LOOKS: [u16; 2] = [48_879, 51_966];
    let a = Peer::new("Scan A");
    let b = Peer::new("Scan B");
    let c = Peer::new("Scan C");
    let d = Peer::new("Scan D");
    for friend in [&b, &c, &d] {
        a.befriend(friend, None);
    }
    set_looks(
        &a,
        json!([
            {"address": b.address(), "look": LOOKS[0]},
            {"address": c.address(), "look": LOOKS[1]},
            {"address": d.address(), "look": 7},
        ]),
        true,
    );
    let bob = json!({"address": b.address()});
    a.ok(
        "contacts.rename",
        json!({"address": b.address(), "name": "Bee"}),
    );
    a.ok("contacts.block", bob.clone());
    a.ok("contacts.unblock", bob.clone());
    a.ok("contacts.unverify", bob.clone());
    a.ok(
        "verify.check_words",
        json!({"address": b.address(), "words": b.me["words"]}),
    );
    a.ok(
        "contacts.set_address",
        json!({"address": b.address(), "lan": "192.0.2.7:7431"}),
    );
    let routed = a.ok(
        "contacts.set_routes",
        json!({"address": c.address(), "hide_ip": true}),
    );
    assert_eq!(routed["routes"]["hide_ip"], true, "{routed}");
    a.ok("chats.pin", json!({"address": c.address(), "pinned": true}));
    a.ok("chats.delete", bob.clone());
    a.ok("card.make", json!({"include_address": false}));
    a.ok("contacts.remove", json!({"address": d.address()}));
    a.befriend(&d, None);
    a.ok("settings.set", json!({"receive": false}));
    assert_eq!(
        looks_of(&a, &[&b, &c, &d]),
        [Some(LOOKS[0].into()), Some(LOOKS[1].into()), None]
    );

    let names_looks = |bytes: &[u8]| {
        ["\"look\"", "\"looks\""]
            .iter()
            .any(|name| bytes.windows(name.len()).any(|w| w == name.as_bytes()))
            || LOOKS.iter().all(|n| has_word(bytes, &n.to_string()))
    };
    let mut files = Vec::new();
    files_below(&a.path, &mut files);
    let mut read = 0;
    for path in &files {
        let Ok(bytes) = std::fs::read(path) else {
            continue;
        };
        read += 1;
        let is_the_file = path
            .file_name()
            .is_some_and(|n| n == raven_core::chat_prefs::CHAT_PREFS_FILE);
        assert_eq!(
            names_looks(&bytes),
            is_the_file,
            "{}",
            path.strip_prefix(&a.path).unwrap().display()
        );
    }
    // The friends list and the settings were among them, in the clear.
    assert!(read >= 4, "{read} files read");
    let book = std::fs::read_to_string(a.path.join("contacts.json")).unwrap();
    assert!(
        book.contains(&b.address()) && book.contains("Bee"),
        "a plain friends list"
    );
    assert!(has_word(b"a 48879 b", "48879") && !has_word(b"a148879", "48879"));
}

/// Fifty friends named in one call are one write, and what an older build
/// does to the file: it reads a file that has looks, and its next write
/// (a pin) leaves them out, after which no Contact has a look and the app
/// gives them anew.
#[test]
fn fifty_looks_are_one_write_and_an_older_builds_write_drops_them() {
    let a = Peer::new("Many A");
    let friends: Vec<String> = (1..=50u8)
        .map(|n| {
            let id = raven_core::identity::Identity::from_seed(&[n; 32]);
            let address = id.address();
            let invite = format!("raven:{address}:{}", hex::encode(id.public_key_bytes()));
            a.ok(
                "contacts.add",
                json!({"text": invite, "name": format!("Friend {n}")}),
            );
            address
        })
        .collect();
    let looks: Vec<Value> = friends
        .iter()
        .enumerate()
        .map(|(i, address)| json!({"address": address, "look": 1000 + i}))
        .collect();
    let started = writes(&a);
    let set = set_looks(&a, Value::Array(looks.clone()), true);
    assert_eq!(set["looks"], Value::Array(looks), "{set}");
    assert_writes(&a, started + 1, "fifty friends, one write");
    let list = a.ok("contacts.list", json!({}));
    let listed = list["contacts"].as_array().unwrap();
    assert_eq!(listed.len(), 50);
    for contact in listed {
        let at = friends
            .iter()
            .position(|f| contact["address"] == f.as_str())
            .unwrap();
        assert_eq!(contact["look"], 1000 + at, "{contact}");
    }

    // The older build: its ChatPrefs has no `looks` (and ignores a part it
    // does not know), so it reads the file and writes it back without.
    #[derive(serde::Serialize, serde::Deserialize)]
    struct Older {
        #[serde(default)]
        pinned: Vec<String>,
        #[serde(default)]
        hidden: Vec<Value>,
    }
    let file = a.path.join(raven_core::chat_prefs::CHAT_PREFS_FILE);
    let mut older: Older = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
    older.pinned.insert(0, "contact:00".into());
    std::fs::write(&file, serde_json::to_vec_pretty(&older).unwrap()).unwrap();
    let list = a.ok("contacts.list", json!({}));
    for contact in list["contacts"].as_array().unwrap() {
        assert!(contact.get("look").is_none(), "{contact}");
    }
    // The app gives them anew (if_none finds none): kept again.
    let again = set_looks(&a, json!([{"address": friends[0], "look": 2000}]), true);
    assert_eq!(again["looks"][0]["look"], 2000, "{again}");
}

/// A blocked friend's message never reaches the inbox: raven-node refuses
/// its link, so it stays undelivered at the sender. Clearing then empties
/// the chat; what came before the block goes with it.
#[test]
fn a_blocked_friends_message_never_arrives_and_clear_empties_the_chat() {
    if !binaries_ready() {
        return;
    }
    let a = Peer::new("Blk A");
    let b = Peer::new("Blk B");
    a.befriend(&b, None);
    b.befriend(&a, None);
    let (la, lb) = (a.start(), b.start());
    a.set_lan(&b, &lb);
    b.set_lan(&a, &la);

    let before = b.send_until(
        &a,
        "before-block",
        &["delivered", "failed"],
        Duration::from_secs(90),
    );
    assert_eq!(before["state"], "delivered", "{before}");
    assert!(a.wait_incoming(&b, "before-block", Duration::from_secs(30)));

    a.ok("contacts.block", json!({"address": b.address()}));
    let after = b.send_until(
        &a,
        "after-block",
        &[
            "delivered",
            "waiting",
            "sent",
            "failed",
            "not_sent_meet_first",
        ],
        Duration::from_secs(90),
    );
    assert_ne!(after["state"], "delivered", "{after}");
    // Some time for a late copy: none may come.
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        assert!(
            !a.wait_incoming(&b, "after-block", Duration::from_millis(500)),
            "a blocked friend's message arrived ({})",
            a.service_log()
        );
    }

    let cleared = a.ok("messages.clear", json!({"address": b.address()}));
    assert!(cleared["cleared"].as_u64().unwrap() >= 1, "{cleared}");
    let history = a.ok(
        "messages.history",
        json!({"address": b.address(), "limit": 50}),
    );
    assert!(
        history["messages"].as_array().unwrap().is_empty(),
        "{history}"
    );
}

/// G2: `groups.forget` takes a group this profile left off this device: it
/// leaves `groups.list`, `groups.get` is GROUP_NOT_FOUND, and its old roster
/// coming again does not bring it back; a group still joined is
/// GROUP_STILL_MEMBER. No raven-node needed.
#[test]
fn a_left_group_is_forgotten_and_its_old_roster_does_not_bring_it_back() {
    use raven_core::group::{self, GroupFrame, GroupState, Member};
    let a = Peer::new("Fgt A");
    let me = group::local_identity_key(&a.path).expect("a device certificate");
    let admin = raven_core::identity::Identity::from_seed(&[0x5a; 32]);
    let salt = [0x21; 16];
    let now = raven_core::clock::now_ms();
    let mut state = GroupState {
        group: group::group_id_for(&admin.public_key_bytes(), &salt),
        salt,
        epoch: 1,
        name: "Trail".into(),
        admin: admin.public_key_bytes(),
        issued_ms: now,
        members: vec![
            Member {
                key: admin.public_key_bytes(),
                label: String::new(),
            },
            Member {
                key: me,
                label: String::new(),
            },
        ],
        sig: [0; 64],
    };
    state.sign(&admin);
    let frame = GroupFrame::State(state.clone());
    assert!(group::ingest(&a.path, &admin.public_key_bytes(), &frame, now).unwrap());
    let id = hex::encode(state.group);
    let listed = |p: &Peer| -> Vec<String> {
        p.ok("groups.list", json!({}))["groups"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|g| g["id"].as_str().map(str::to_owned))
            .collect()
    };
    assert_eq!(listed(&a), std::slice::from_ref(&id));
    let still = a.err("groups.forget", json!({"group": id}));
    assert_eq!(still, "GROUP_STILL_MEMBER");
    // Left as `groups.leave` leaves it (without the kick that would start a
    // raven-node).
    let (identity, _) = raven_core::load_or_create_profile_identity(&a.path).unwrap();
    group::leave(&a.path, &identity, &state.group, now + 1).unwrap();
    let forgot = a.ok("groups.forget", json!({"group": id}));
    assert_eq!(forgot, json!({"group": id, "forgotten": true}));
    assert!(listed(&a).is_empty());
    assert_eq!(a.err("groups.get", json!({"group": id})), "GROUP_NOT_FOUND");
    assert_eq!(
        a.err("groups.forget", json!({"group": id})),
        "GROUP_NOT_FOUND"
    );
    // Its roster again: it stays forgotten.
    assert!(group::ingest(&a.path, &admin.public_key_bytes(), &frame, now + 2).unwrap());
    assert!(listed(&a).is_empty());
}
