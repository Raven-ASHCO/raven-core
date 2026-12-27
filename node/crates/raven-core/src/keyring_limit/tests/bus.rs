//! The identity store against a session bus that this test plays: a keyring
//! that stops answering, and the messages of RUSTSEC-2026-0724 (a header field
//! and a header flag zbus 1.9.3 does not know). The profile's folder is empty
//! each time, so nothing but the keyring's answer says whether an identity
//! exists: without that answer none may be made.

use super::*;
use std::collections::HashSet;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};

const CHILD_ENV: &str = "RAVEN_KEYRING_LIMIT_CHILD";
const DIR_ENV: &str = "RAVEN_KEYRING_LIMIT_DIR";

/// What the keyring does when it is asked for the identity (SearchItems).
#[derive(Clone, Copy, PartialEq)]
enum Search {
    /// Answers: there is none.
    Empty,
    /// Never answers.
    Silent,
    /// Answers, after a message with header field 200.
    UnknownField,
    /// Answers, after a message with header flag 0x80.
    UnknownFlag,
}

#[derive(Default)]
struct Bytes(Vec<u8>);

impl Bytes {
    fn align(&mut self, to: usize) -> &mut Self {
        while !self.0.len().is_multiple_of(to) {
            self.0.push(0);
        }
        self
    }

    fn byte(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }

    fn u32(&mut self, v: u32) -> &mut Self {
        self.align(4).0.extend(v.to_le_bytes());
        self
    }

    /// A string or an object path.
    fn text(&mut self, v: &str) -> &mut Self {
        self.u32(v.len() as u32).0.extend(v.as_bytes());
        self.byte(0)
    }

    fn signature(&mut self, v: &str) -> &mut Self {
        self.byte(v.len() as u8).0.extend(v.as_bytes());
        self.byte(0)
    }
}

/// One little-endian message; `fields` writes the header's array.
fn message(kind: u8, flags: u8, fields: impl FnOnce(&mut Bytes), body: &[u8]) -> Vec<u8> {
    // The array starts at byte 16, so its own alignment is the message's.
    let mut array = Bytes::default();
    fields(&mut array);
    let mut m = Bytes(vec![b'l', kind, flags, 1]);
    m.u32(body.len() as u32).u32(77).u32(array.0.len() as u32);
    m.0.extend(&array.0);
    m.align(8).0.extend(body);
    m.0
}

fn answer(to: u32, signature: &str, body: &Bytes) -> Vec<u8> {
    message(
        2,
        0,
        |f| {
            f.byte(5).signature("u").u32(to);
            f.align(8).byte(8).signature("g").signature(signature);
        },
        &body.0,
    )
}

/// A signal of no interest, with one more header field when `extra` is not 0.
fn signal(flags: u8, extra: u8) -> Vec<u8> {
    message(
        4,
        flags,
        |f| {
            f.byte(1).signature("o").text("/x");
            f.align(8).byte(2).signature("s").text("x.y");
            f.align(8).byte(3).signature("s").text("Z");
            if extra != 0 {
                f.align(8).byte(extra).signature("s").text("new");
            }
        },
        &[],
    )
}

/// The serial and the member of the next call; `None` at the end.
fn next_call(bus: &mut UnixStream) -> Option<(u32, String)> {
    let mut head = [0u8; 16];
    bus.read_exact(&mut head).ok()?;
    let word = |at: usize| u32::from_le_bytes(head[at..at + 4].try_into().unwrap());
    let (body, serial, fields) = (word(4) as usize, word(8), word(12) as usize);
    let mut rest = vec![0u8; fields.next_multiple_of(8) + body];
    bus.read_exact(&mut rest).ok()?;
    let mut at = 0;
    while at < fields {
        // One field: its code, the signature of its value, the value.
        let (code, kind) = (rest[at], rest[at + 2]);
        at += 4;
        let len = u32::from_le_bytes(rest[at..at + 4].try_into().unwrap()) as usize;
        at += match kind {
            b's' | b'o' if code == 3 => {
                let member = rest[at + 4..at + 4 + len].to_vec();
                return Some((serial, String::from_utf8(member).unwrap()));
            }
            b's' | b'o' => 4 + len + 1,
            b'g' => 1 + rest[at] as usize + 1,
            b'u' => 4,
            other => panic!("a header value of type {other}"),
        };
        at = at.next_multiple_of(8);
    }
    panic!("a call without a member");
}

/// Plays bus and keyring for one connection; notes each member called.
fn serve(mut bus: UnixStream, search: Search, called: &Mutex<HashSet<String>>) {
    // SASL: lines until BEGIN.
    let mut line = Vec::new();
    loop {
        let mut byte = [0u8];
        if bus.read_exact(&mut byte).is_err() {
            return;
        }
        line.push(byte[0]);
        if !line.ends_with(b"\r\n") {
            continue;
        }
        let text = String::from_utf8_lossy(&line).into_owned();
        line.clear();
        if text.contains("AUTH") {
            bus.write_all(b"OK 0123456789abcdef0123456789abcdef\r\n")
                .unwrap();
        } else if text.contains("NEGOTIATE_UNIX_FD") {
            bus.write_all(b"AGREE_UNIX_FD\r\n").unwrap();
        } else if text.contains("BEGIN") {
            break;
        }
    }
    while let Some((serial, member)) = next_call(&mut bus) {
        called.lock().unwrap().insert(member.clone());
        let mut body = Bytes::default();
        let reply = match member.as_str() {
            "Hello" => answer(serial, "s", body.text(":1.7")),
            "OpenSession" => {
                body.signature("ay").u32(128).0.extend([3u8; 128]);
                answer(serial, "vo", body.text("/session"))
            }
            "ReadAlias" => answer(serial, "o", body.text("/collection")),
            // Only `Locked` is asked for before the search: false.
            "Get" => answer(serial, "v", body.signature("b").u32(0)),
            "SearchItems" => {
                match search {
                    Search::Empty => {}
                    Search::Silent => continue,
                    Search::UnknownField => bus.write_all(&signal(0, 200)).unwrap(),
                    Search::UnknownFlag => bus.write_all(&signal(0x80, 0)).unwrap(),
                }
                // The identity is asked of the service: unlocked and locked.
                answer(serial, "aoao", body.u32(0).u32(0))
            }
            // CreateItem and the rest: an error reply.
            _ => message(
                3,
                0,
                |f| {
                    f.byte(4).signature("s").text("x.No");
                    f.align(8).byte(5).signature("u").u32(serial);
                },
                &[],
            ),
        };
        if bus.write_all(&reply).is_err() {
            return;
        }
    }
}

/// Loads or creates the identity of an empty profile in a process whose
/// session bus is ours; what that process said, and what the keyring was
/// asked. A process of its own: the address of the bus is an environment
/// variable, and this process' variables belong to every test in it.
fn first_start(search: Search) -> (String, HashSet<String>) {
    let dir = tempfile::tempdir().unwrap();
    let (path, profile) = (dir.path().join("bus"), dir.path().join("profile"));
    std::fs::create_dir(&profile).unwrap();
    let listener = UnixListener::bind(&path).unwrap();
    let called = Arc::new(Mutex::new(HashSet::new()));
    let seen = Arc::clone(&called);
    std::thread::spawn(move || {
        for bus in listener.incoming().flatten() {
            let seen = Arc::clone(&seen);
            std::thread::spawn(move || serve(bus, search, &seen));
        }
    });
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "keyring_limit::tests::bus::first_start_child",
            "--nocapture",
        ])
        .env(CHILD_ENV, "1")
        .env(DIR_ENV, &profile)
        .env(
            "DBUS_SESSION_BUS_ADDRESS",
            format!("unix:path={}", path.display()),
        )
        .env("RAVEN_ALLOW_EPHEMERAL_DATA_DIR", "1")
        .env_remove("RAVEN_IDENTITY_BACKEND")
        .env_remove("RAVEN_KEYSTORE_BACKEND")
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    // Without the limit it would wait here for good.
    let start = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > PLENTY {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("the first start still waits for the keyring after {PLENTY:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut said = String::new();
    child.stdout.unwrap().read_to_string(&mut said).unwrap();
    // `--exact` on a renamed test would run nothing and still end well.
    assert!(said.contains("running 1 test"), "{said}");
    let called = called.lock().unwrap().clone();
    assert!(called.contains("SearchItems"), "{called:?}\n{said}");
    (said, called)
}

#[test]
fn first_start_child() {
    if std::env::var_os(CHILD_ENV).is_none() {
        return;
    }
    let profile = std::path::PathBuf::from(std::env::var_os(DIR_ENV).unwrap());
    match crate::load_or_create_identity(&profile) {
        Ok(_) => println!("RESULT an identity"),
        Err(e) => println!("RESULT {}", e.redacted_display()),
    }
}

/// The control: a keyring that answers "there is none" is asked to keep a new
/// identity, so the other tests would see one being made.
#[test]
fn an_empty_keyring_is_asked_to_keep_a_new_identity() {
    let (said, called) = first_start(Search::Empty);
    assert!(called.contains("CreateItem"), "{called:?}\n{said}");
    assert!(said.contains("RESULT secure store unavailable"), "{said}");
}

#[test]
fn a_keyring_that_stops_answering_is_an_error_and_no_new_identity() {
    let (said, called) = first_start(Search::Silent);
    assert!(!called.contains("CreateItem"), "{called:?}\n{said}");
    let error = format!(
        "RESULT secure store unavailable: secret-service: {}",
        NoAnswer::Late
    );
    assert!(said.contains(&error), "{said}");
}

#[test]
fn a_message_zbus_cannot_read_is_an_error_and_no_new_identity() {
    for search in [Search::UnknownField, Search::UnknownFlag] {
        let (said, called) = first_start(search);
        assert!(!called.contains("CreateItem"), "{called:?}\n{said}");
        assert!(
            said.contains("RESULT secure store unavailable: secret-service search:"),
            "{said}"
        );
    }
}
