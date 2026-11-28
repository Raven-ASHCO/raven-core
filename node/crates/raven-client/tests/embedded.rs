//! The embedded node (docs/IOS.md) end to end, with no raven-node program:
//! every engine runs its node inside its own process (`RAVEN_NODE_MODE=
//! embedded`; `RAVEN_NODE_BIN` names a program that does not exist, so a
//! start that spawned would fail). One node runs per process, so the
//! friends are engines in processes of their own: this test binary started
//! again as [`embedded_peer_process`], driven over its stdin and stdout one
//! request per line.
//!
//! A (this process), B and C (the peers), on 127.0.0.1 with free ports and
//! file-backed secret stores: friends verified by their words; a message
//! each way with its signed receipt; with `tor-embedded`, Tor in A's process
//! (the in-process loopback helper: no Tor network) ready; A paused (as the
//! app going to the background): its listener closed, a start refused, B's
//! message left with C; A's mail check (as iOS background refresh) fetches
//! it from C within its budget while A stays paused; A resumed, and B's
//! next message delivered directly; A paused keeping Bluetooth nearby (the
//! small background node) and resumed again.
//!
//! A send whose turn comes while A is paused (and then locked by Lock v2)
//! waits and goes after the resume (and the unlock).
//!
//! A short mail check while A's node runs bounds only its own wait: a fetch
//! from a mail friend that takes longer goes on and brings the mail.
//!
//! Keep watch: the node of one engine answers on its profile's socket file
//! too, and another process on that profile (the iPhone app beside its
//! tunnel) is only its client: its pause and resume, and the CLI's own
//! starts inside it, leave that node alone.
//!
//! `tor_in_process_bootstraps` (ignored: it needs the Tor network) runs
//! real Arti in an engine's process until Tor is ready.

mod common;

use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use raven_client::Client;
use serde_json::{json, Value};

/// The peer process's profile folder.
const PEER_DIR_ENV: &str = "RAVEN_TEST_EMBEDDED_PEER_DIR";
/// Marks a response line on the peer's stdout (the test harness prints too).
const MARK: &str = "@@raven-response ";

/// One engine: this process's own, or a peer process's.
trait Engine {
    fn call(&self, request: &str) -> String;
}

impl Engine for Client {
    fn call(&self, request: &str) -> String {
        Client::call(self, request)
    }
}

/// This process's engine, shared with another thread of the test.
impl Engine for std::sync::Arc<Client> {
    fn call(&self, request: &str) -> String {
        Client::call(self, request)
    }
}

/// A peer process: [`embedded_peer_process`] on a profile of its own.
struct Remote {
    child: Child,
    io: Mutex<(ChildStdin, BufReader<ChildStdout>)>,
}

impl Remote {
    fn spawn(dir: &Path, extra_env: &[(&str, &str)]) -> Remote {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "embedded_peer_process",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(PEER_DIR_ENV, dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("start the peer process");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Remote {
            child,
            io: Mutex::new((stdin, stdout)),
        }
    }
}

impl Engine for Remote {
    fn call(&self, request: &str) -> String {
        let mut io = self.io.lock().unwrap();
        writeln!(io.0, "{request}").expect("write to the peer");
        io.0.flush().unwrap();
        let mut line = String::new();
        loop {
            line.clear();
            let n = io.1.read_line(&mut line).expect("read from the peer");
            assert!(n > 0, "the peer process ended");
            // The harness's own words may come first on the line.
            if let Some(at) = line.find(MARK) {
                return line[at + MARK.len()..].trim_end().to_owned();
            }
        }
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        // Its stdin closes: it stops its node and exits.
        if let Ok(mut io) = self.io.lock() {
            let _ = writeln!(io.0);
        }
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = self.child.kill();
    }
}

/// One friend: a profile and its engine.
struct Peer {
    name: String,
    path: PathBuf,
    engine: Box<dyn Engine>,
    me: Value,
}

impl Peer {
    fn new(name: &str, path: PathBuf, engine: Box<dyn Engine>) -> Peer {
        let mut p = Peer {
            name: name.into(),
            path,
            engine,
            me: Value::Null,
        };
        p.ok("settings.set", json!({"receive": false}));
        p.ok("identity.create", json!({"display_name": name}));
        p.me = p.ok("identity.me", json!({}));
        p
    }

    fn raw(&self, op: &str, args: Value) -> Value {
        let request = json!({"v": 1, "op": op, "args": args}).to_string();
        let response = self.engine.call(&request);
        serde_json::from_str(&response)
            .unwrap_or_else(|e| panic!("{}: {op}: not JSON ({e}): {response}", self.name))
    }

    fn ok(&self, op: &str, args: Value) -> Value {
        let r = self.raw(op, args);
        assert_eq!(
            r["ok"],
            true,
            "{}: {op} failed: {r}\n{}",
            self.name,
            self.log()
        );
        r["result"].clone()
    }

    fn err(&self, op: &str, args: Value) -> Value {
        let r = self.raw(op, args);
        assert_eq!(
            r["ok"], false,
            "{}: {op} should have failed: {r}",
            self.name
        );
        r["error"].clone()
    }

    fn address(&self) -> String {
        self.me["address"].as_str().unwrap().to_owned()
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.path.join("raven-node-service.log")).unwrap_or_default()
    }

    fn befriend(&self, other: &Peer) {
        self.ok(
            "contacts.add",
            json!({"text": other.me["invite"], "name": format!("Friend {}", other.name)}),
        );
        let checked = self.ok(
            "verify.check_words",
            json!({"address": other.address(), "words": other.me["words"]}),
        );
        assert_eq!(checked["result"], "match", "{checked}");
    }

    /// `node.start`: where it listens.
    fn start(&self) -> String {
        let st = self.ok("node.start", json!({}));
        assert_eq!(st["running"], true, "{}: {st}", self.name);
        assert_eq!(st["embedded"], true, "{}: {st}", self.name);
        st["listening"].as_str().unwrap().to_owned()
    }

    fn set_lan(&self, friend: &Peer, lan: &str) {
        self.ok(
            "contacts.set_address",
            json!({"address": friend.address(), "lan": lan}),
        );
    }

    fn send(&self, friend: &Peer, text: &str) -> String {
        let sent = self.ok(
            "messages.send",
            json!({"address": friend.address(), "text": text}),
        );
        sent["message"]["id"].as_str().unwrap().to_owned()
    }

    /// The message `id` to `friend` once its state is one of `ends`.
    fn wait_state(&self, friend: &Peer, id: &str, ends: &[&str], limit: Duration) -> Value {
        let deadline = Instant::now() + limit;
        let mut after = 0;
        loop {
            // Polling keeps the engine's watcher running.
            let batch = self.ok("events.poll", json!({"after_seq": after}));
            after = batch["seq"].as_u64().unwrap();
            let history = self.ok(
                "messages.history",
                json!({"address": friend.address(), "limit": 50}),
            );
            let mine = history["messages"]
                .as_array()
                .unwrap()
                .iter()
                .find(|m| m["id"] == id)
                .cloned();
            if let Some(m) = &mine {
                if ends.contains(&m["state"].as_str().unwrap_or("")) {
                    return m.clone();
                }
            }
            assert!(
                Instant::now() < deadline,
                "{}: {id} stayed {mine:?}\n{}",
                self.name,
                self.log()
            );
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    fn has_incoming(&self, friend: &Peer, text: &str) -> bool {
        let history = self.ok(
            "messages.history",
            json!({"address": friend.address(), "limit": 50}),
        );
        history["messages"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["direction"] == "in" && m["text"] == text)
    }

    fn wait_incoming(&self, friend: &Peer, text: &str, limit: Duration) {
        let deadline = Instant::now() + limit;
        while !self.has_incoming(friend, text) {
            assert!(
                Instant::now() < deadline,
                "{}: {text:?} from {} never came\n{}",
                self.name,
                friend.name,
                self.log()
            );
            std::thread::sleep(Duration::from_millis(300));
        }
    }

    fn carrier(&self, id: &str) -> Value {
        let status = self.ok("network.status", json!({}));
        status["carriers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == id)
            .cloned()
            .unwrap_or_else(|| panic!("no {id} in {status}"))
    }
}

/// One test at a time: each runs its node in this process (one per
/// process) and sets the process's lab switches.
static SERIAL: Mutex<()> = Mutex::new(());

fn one_at_a_time() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Names the scenario a process of its own runs ([`in_own_process`]).
const OWN_PROCESS_ENV: &str = "RAVEN_TEST_EMBEDDED_OWN_PROCESS";

/// Runs the scenario `name` (an ignored test of this binary) in a process
/// of its own, one at a time: the node, its custody fetcher's and Tor's
/// state are the process's (one node per process), so no scenario leaves
/// them to the next.
fn in_own_process(name: &str) {
    let _one = one_at_a_time();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(OWN_PROCESS_ENV, name)
        .status()
        .expect("start the scenario's process");
    // The status says so when a signal ended it.
    assert!(
        status.success(),
        "{name} failed ({status}): its output is above"
    );
}

/// This process runs the scenario `name` ([`in_own_process`]); nothing
/// else runs one (`--ignored` alone does not).
fn own_process(name: &str) -> bool {
    let mine = std::env::var(OWN_PROCESS_ENV).is_ok_and(|v| v == name);
    if mine && !cfg!(debug_assertions) {
        eprintln!("skipped: a release engine reads no lab switch");
        return false;
    }
    mine
}

/// Every panic in this process from now on, as "thread: message" (a
/// scenario in a process of its own counts its own). The default hook
/// still prints each.
fn count_panics() -> Arc<Mutex<Vec<String>>> {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let kept = Arc::clone(&seen);
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let thread = std::thread::current();
        let what = info
            .payload()
            .downcast_ref::<&str>()
            .map(|s| (*s).to_owned())
            .or_else(|| info.payload().downcast_ref::<String>().cloned())
            .unwrap_or_default();
        kept.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("{}: {what}", thread.name().unwrap_or("unnamed")));
        default(info);
    }));
    seen
}

/// This process as an embedded engine with no raven-node program to find.
fn embedded_env() {
    common::lab_env();
    std::env::set_var(raven_client::NODE_MODE_ENV, "embedded");
    std::env::set_var(raven_client::NODE_PROGRAM_ENV, "/nonexistent/raven-node");
}

/// A peer of [`embedded_engines_end_to_end`]: an engine on the profile in
/// [`PEER_DIR_ENV`] serving one request per stdin line (nothing without
/// it). It takes its environment from the test that started it.
#[test]
#[ignore = "a peer process the embedded tests start"]
fn embedded_peer_process() {
    let Some(dir) = std::env::var_os(PEER_DIR_ENV) else {
        return;
    };
    let client = Client::with_data_dir(PathBuf::from(dir));
    let stdin = std::io::stdin();
    let mut out = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            break;
        }
        let response = client.call(&line);
        let _ = writeln!(out, "{MARK}{response}");
        let _ = out.flush();
    }
    let _ = client.call(r#"{"v":1,"op":"node.stop"}"#);
}

#[test]
fn embedded_engines_end_to_end() {
    let _one = one_at_a_time();
    if !cfg!(debug_assertions) {
        eprintln!("skipped: a release engine reads no lab switch");
        return;
    }
    embedded_env();
    // Custody's lab knobs (as tests/net_custody.rs): a copy is left with
    // the friend at once, and a running node collects every second.
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_CUSTODY_AFTER_MS", "0");
    std::env::set_var("RAVEN_LAB_CUSTODY_FETCH_MS", "1000");

    // No Tor for the peers (its gate is open in this build: they would
    // reach the real Tor network); A's below runs on the loopback helper.
    std::env::set_var("RAVEN_LAB_TOR", "0");
    let root = common::short_dir();
    let dir = |n: &str| root.path().join(n);
    // The peers first: they take this environment as it is now (no Tor).
    let b = Peer::new("B", dir("b"), Box::new(Remote::spawn(&dir("b"), &[])));
    let c = Peer::new("C", dir("c"), Box::new(Remote::spawn(&dir("c"), &[])));
    // Tor in this process only, on the in-process loopback helper (no Tor
    // network), where the engine is built with it.
    let tor = cfg!(feature = "tor-embedded");
    let registry = root.path().join("tor-registry");
    if tor {
        std::fs::create_dir_all(&registry).unwrap();
        std::env::set_var("RAVEN_LAB_TOR", "1");
        std::env::set_var("RAVEN_LAB_TOR_LOOPBACK", &registry);
    }
    let a = Peer::new("A", dir("a"), Box::new(Client::with_data_dir(dir("a"))));
    for (x, y) in [(&a, &b), (&a, &c), (&b, &a), (&b, &c), (&c, &a), (&c, &b)] {
        x.befriend(y);
    }
    // C carries for friends.
    c.ok(
        "network.set",
        json!({"carry_for_friends": true, "agreed": true}),
    );

    // Every node runs in its engine's process: no program was started.
    let (la, lb, lc) = (a.start(), b.start(), c.start());
    let st = a.ok("node.status", json!({}));
    assert_eq!(st["pid"], std::process::id(), "{st}");
    assert_eq!(st["started_by_app"], true, "{st}");
    assert!(
        a.log().contains("raven-node ipc: listening in process"),
        "{}",
        a.log()
    );
    for (x, y, l) in [
        (&a, &b, &lb),
        (&a, &c, &lc),
        (&b, &a, &la),
        (&b, &c, &lc),
        (&c, &a, &la),
        (&c, &b, &lb),
    ] {
        x.set_lan(y, l);
    }
    for (x, y) in [(&a, &b), (&b, &a)] {
        x.ok(
            "contacts.set_routes",
            json!({"address": y.address(), "custodians": [c.address()]}),
        );
    }

    // A message each way, delivered with a signed receipt.
    let id = a.send(&b, "hello from A");
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}");
    b.wait_incoming(&a, "hello from A", Duration::from_secs(30));
    let id = b.send(&a, "hello from B");
    let m = b.wait_state(&a, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}");
    a.wait_incoming(&b, "hello from B", Duration::from_secs(30));

    // Tor inside A's process: its helper ready (no helper program).
    if tor {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let t = a.carrier("tor");
            if t["running"] == true {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Tor never ready: {t}\n{}",
                a.log()
            );
            std::thread::sleep(Duration::from_millis(500));
        }
        assert!(a.log().contains("onion: Tor: ready"), "{}", a.log());

        // Tor on Wi-Fi only: off while the app says mobile data, back on
        // Wi-Fi (owner decision 2026-10-30; the default is Tor on both).
        let set = a.ok("network.set", json!({"tor_wifi_only": true}));
        assert_eq!(set["status"]["tor_wifi_only"], true, "{set}");
        let path = a.ok("network.path", json!({"type": "cellular"}));
        assert_eq!(path["path"], "cellular", "{path}");
        let tor_phase = |a: &Peer| a.ok("network.status", json!({}))["tor"]["phase"].clone();
        let deadline = Instant::now() + Duration::from_secs(30);
        while tor_phase(&a) != "off_mobile_data" {
            assert!(Instant::now() < deadline, "Tor still on: {}", a.log());
            std::thread::sleep(Duration::from_millis(300));
        }
        a.ok("network.path", json!({"type": "wifi"}));
        let deadline = Instant::now() + Duration::from_secs(60);
        while a.carrier("tor")["running"] != true {
            assert!(Instant::now() < deadline, "Tor never back: {}", a.log());
            std::thread::sleep(Duration::from_millis(300));
        }
        a.ok("network.set", json!({"tor_wifi_only": false}));
    }
    let bad = a.err("network.path", json!({"type": "5g"}));
    assert_eq!(bad["code"], "BAD_REQUEST", "{bad}");

    // The app goes to the background: A pauses.
    let paused = a.ok("node.pause", json!({}));
    assert_eq!(paused["was_running"], true, "{paused}");
    assert_eq!(paused["running"], false, "{paused}");
    assert_eq!(paused["state"], "paused", "{paused}");
    let refused = a.err("node.start", json!({}));
    assert!(
        refused["detail"].as_str().unwrap().contains("PAUSED"),
        "{refused}"
    );
    // A's listener is closed: B's message is left with C.
    let id = b.send(&a, "while you were away");
    let m = b.wait_state(
        &a,
        &id,
        &["waiting", "sent", "delivered", "failed"],
        Duration::from_secs(60),
    );
    assert_ne!(m["state"], "delivered", "{m}");
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let net = c.ok("network.status", json!({}));
        if net["carry"]["carry_for_friends"]["held_messages"]
            .as_i64()
            .unwrap_or(0)
            >= 1
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "C holds nothing: {net}\n{}",
            b.log()
        );
        std::thread::sleep(Duration::from_millis(500));
    }
    assert!(!a.has_incoming(&b, "while you were away"));

    // iOS background refresh: one bounded fetch from friends, A stays
    // paused.
    let began = Instant::now();
    let check = a.ok("mail.check", json!({"budget_ms": 25000}));
    let took = began.elapsed();
    assert!(took < Duration::from_secs(25), "{took:?} {check}");
    assert_eq!(check["custody"], "on", "{check}");
    assert_eq!(check["started_node"], true, "{check}");
    assert_eq!(check["completed"], true, "{check}\n{}", a.log());
    // Who it asked, by name: the friend A listed for B.
    assert_eq!(
        check["names"],
        json!([format!("Friend {}", c.name)]),
        "{check}"
    );
    assert!(check["new_messages"].as_u64().unwrap() >= 1, "{check}");
    assert!(a.has_incoming(&b, "while you were away"), "{}", a.log());
    let st = a.ok("node.status", json!({}));
    assert_eq!(st["state"], "paused", "{st}");
    assert_eq!(st["running"], false, "{st}");

    // The app is open again: A resumes (on a new free port here; a phone
    // keeps its profile's port) and B reaches it directly.
    let resumed = a.ok("node.resume", json!({}));
    assert_eq!(resumed["running"], true, "{resumed}");
    let la = resumed["listening"].as_str().unwrap().to_owned();
    b.set_lan(&a, &la);
    let id = b.send(&a, "welcome back");
    let m = b.wait_state(&a, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}\n{}", b.log());
    a.wait_incoming(&b, "welcome back", Duration::from_secs(30));

    // Bluetooth kept in the background (Task 2 Phase B): the small node
    // that keeps nearby runs while the pause holds (a start meanwhile finds
    // it and starts no full node), and the next resume brings the full node
    // back.
    let bad = a.err("node.pause", json!({"nearby": "sometimes"}));
    assert_eq!(bad["code"], "BAD_REQUEST", "{bad}");
    let kept = a.ok("node.pause", json!({"nearby": "keep"}));
    assert_eq!(kept["was_running"], true, "{kept}");
    assert_eq!(kept["nearby"], "kept", "{kept}");
    assert_eq!(kept["state"], "background", "{kept}");
    assert_eq!(kept["paused"], true, "{kept}");
    let started = a.ok("node.start", json!({}));
    assert_eq!(started["state"], "background", "{started}");
    let near = a.ok("nearby.status", json!({}));
    assert_eq!(near["background"], "background", "{near}");
    let resumed = a.ok("node.resume", json!({}));
    assert_eq!(resumed["running"], true, "{resumed}");
    assert_eq!(resumed["paused"], false, "{resumed}");
    let plain = a.ok("node.pause", json!({}));
    assert_eq!(plain["nearby"], "stopped", "{plain}");
    assert_eq!(plain["state"], "paused", "{plain}");
    let near = a.ok("nearby.status", json!({}));
    assert_eq!(near["background"], "foreground_only", "{near}");
    a.ok("node.resume", json!({}));

    let stopped = a.ok("node.stop", json!({}));
    assert_eq!(stopped["stop"], "stopped", "{stopped}");
    assert_eq!(stopped["running"], false, "{stopped}");
}

/// A and B on the local network, nothing else (no Tor, no custody): A in
/// this process, B a peer process; friends, nodes started, a first message
/// A to B delivered. `lab`: more lab switches, set for both.
fn two_on_lan(root: &Path, lab: &[&str]) -> (Peer, Peer) {
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    // No Tor anywhere: its gate is open in this build.
    std::env::set_var("RAVEN_LAB_TOR", "0");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    for switch in lab {
        std::env::set_var(switch, "1");
    }
    let dir = |n: &str| root.join(n);
    let b = Peer::new("B", dir("b"), Box::new(Remote::spawn(&dir("b"), &[])));
    let a = Peer::new("A", dir("a"), Box::new(Client::with_data_dir(dir("a"))));
    a.befriend(&b);
    b.befriend(&a);
    let (la, lb) = (a.start(), b.start());
    a.set_lan(&b, &lb);
    b.set_lan(&a, &la);
    let id = a.send(&b, "hello before the pause");
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}");
    (a, b)
}

/// Stops this process's node when the test ends, failed or not: the next
/// test starts one of its own.
struct StopsNode<'a>(&'a Peer);

impl Drop for StopsNode<'_> {
    fn drop(&mut self) {
        let _ = self.0.raw("node.stop", json!({}));
    }
}

/// The message `id` to `friend`, as `messages.history` shows it now.
fn message(a: &Peer, friend: &Peer, id: &str) -> Value {
    let history = a.ok(
        "messages.history",
        json!({"address": friend.address(), "limit": 50}),
    );
    history["messages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["id"] == id)
        .cloned()
        .unwrap_or(Value::Null)
}

/// The message `id` to `friend` once its state is one of `ends`, read from
/// `messages.history` alone: no poll, so the engine's watcher does not run
/// (what makes it go is the engine's own doing).
fn history_state(a: &Peer, friend: &Peer, id: &str, ends: &[&str], limit: Duration) -> Value {
    let deadline = Instant::now() + limit;
    loop {
        let m = message(a, friend, id);
        if ends.contains(&m["state"].as_str().unwrap_or("")) {
            return m;
        }
        assert!(
            Instant::now() < deadline,
            "{}: {id} stayed {m}\n{}",
            a.name,
            a.log()
        );
        std::thread::sleep(Duration::from_millis(300));
    }
}

/// The iPhone app leaves the foreground with a send still queued (audit
/// T4): the send's turn comes while `node.pause` holds the node. It is not
/// refused ("Not sent" with PAUSED in its details, nothing dialled): it
/// stays Sending, nothing is written for it, and it goes out once
/// `node.resume` starts the node again.
#[test]
fn a_send_whose_turn_comes_while_paused_goes_out_after_the_resume() {
    in_own_process("send_while_paused");
}

#[test]
#[ignore = "run in a process of its own by a_send_whose_turn_comes_while_paused_goes_out_after_the_resume"]
fn send_while_paused() {
    if !own_process("send_while_paused") {
        return;
    }
    let root = common::short_dir();
    let (a, b) = two_on_lan(root.path(), &[]);
    let _stops = StopsNode(&a);

    a.ok("node.pause", json!({}));
    let id = a.send(&b, "written as the app left");
    // Its turn came at once, while paused; give a refusal time to show.
    let deadline = Instant::now() + Duration::from_secs(4);
    while Instant::now() < deadline {
        let m = message(&a, &b, &id);
        assert_eq!(m["state"], "sending", "{m}\n{}", a.log());
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(!b.has_incoming(&a, "written as the app left"));

    a.ok("node.resume", json!({}));
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}\n{}", a.log());
    b.wait_incoming(&a, "written as the app left", Duration::from_secs(30));

    // The node's log says what the send path did (the W4v-f-1 live test
    // could not tell where a send stopped), by the friend's tag and in
    // counts only: never the text or the friend's address.
    let log = a.log();
    for said in [
        "engine: a send asked".to_owned(),
        format!("engine: {id} accepted, 0 before it"),
        format!("engine: {id} ended held_back"),
        format!("engine: {id} held back (paused), 1 held"),
        format!("engine: {id} goes again"),
        format!("engine: {id} ended delivered"),
    ] {
        assert!(log.contains(&said), "no {said:?} in\n{log}");
    }
    assert!(!log.contains("written as the app left"), "{log}");
    assert!(!log.contains(&b.address()), "{log}");
}

/// Messages of yours to `friend` with `text`, as `messages.history` shows
/// them now.
fn mine_with(a: &Peer, friend: &Peer, text: &str) -> Vec<Value> {
    let history = a.ok(
        "messages.history",
        json!({"address": friend.address(), "limit": 50}),
    );
    history["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["direction"] == "out" && m["text"] == text)
        .cloned()
        .collect()
}

/// The engine of the app's next launch on `old`'s profile: iOS ended the
/// app (it may end one that is suspended at any time), and with it every
/// send that lived only in the engine's memory.
fn relaunched(old: Peer) -> Peer {
    let (name, path) = (old.name.clone(), old.path.clone());
    drop(old);
    // The old engine's watcher lets go of it at its next beat.
    std::thread::sleep(Duration::from_millis(1500));
    let mut p = Peer {
        name,
        engine: Box::new(Client::with_data_dir(&path)),
        path,
        me: Value::Null,
    };
    p.me = p.ok("identity.me", json!({}));
    p
}

/// A send written just before the iPhone was locked (the steps of the
/// W4v-f-1 live test), held by the pause, and the app then ended in the
/// background (iOS ends a suspended app at will). The message is not lost:
/// the next launch shows it as not sent, with its text, and nothing reached
/// the friend. The node's log says it was kept, by the friend's tag and
/// without the text.
#[test]
fn a_send_the_pause_held_stays_not_sent_after_the_app_ends() {
    in_own_process("held_send_survives_the_app");
}

#[test]
#[ignore = "run in a process of its own by a_send_the_pause_held_stays_not_sent_after_the_app_ends"]
fn held_send_survives_the_app() {
    if !own_process("held_send_survives_the_app") {
        return;
    }
    const TEXT: &str = "written as the phone was locked";
    let root = common::short_dir();
    let (a, b) = two_on_lan(root.path(), &[]);
    a.ok("node.pause", json!({}));
    let id = a.send(&b, TEXT);
    std::thread::sleep(Duration::from_millis(800));
    assert_eq!(message(&a, &b, &id)["state"], "sending");

    let a = relaunched(a);
    let _stops = StopsNode(&a);
    a.ok("node.resume", json!({}));
    let kept = mine_with(&a, &b, TEXT);
    assert_eq!(kept.len(), 1, "{kept:?}\n{}", a.log());
    assert_eq!(kept[0]["state"], "failed", "{kept:?}");
    std::thread::sleep(Duration::from_secs(3));
    assert!(!b.has_incoming(&a, TEXT), "it went out after all");

    let log = a.log();
    for said in [
        &format!("engine: {id} accepted"),
        &format!("engine: {id} held back"),
        &format!("engine: {id} kept as not sent"),
    ] {
        assert!(log.contains(said.as_str()), "no {said:?} in\n{log}");
    }
    assert!(!log.contains(TEXT), "{log}");
    assert!(!log.contains(&b.address()), "{log}");
}

/// The same send when the app is not ended: it goes out after the resume,
/// and the record kept for it while it waited leaves no second bubble, in
/// this run or the next.
#[test]
fn a_send_the_pause_held_shows_once_after_it_went() {
    in_own_process("held_send_shows_once");
}

#[test]
#[ignore = "run in a process of its own by a_send_the_pause_held_shows_once_after_it_went"]
fn held_send_shows_once() {
    if !own_process("held_send_shows_once") {
        return;
    }
    const TEXT: &str = "held, then sent";
    let root = common::short_dir();
    let (a, b) = two_on_lan(root.path(), &[]);
    a.ok("node.pause", json!({}));
    let id = a.send(&b, TEXT);
    std::thread::sleep(Duration::from_millis(800));
    a.ok("node.resume", json!({}));
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}\n{}", a.log());
    let once = mine_with(&a, &b, TEXT);
    assert_eq!(once.len(), 1, "{once:?}");

    let a = relaunched(a);
    let _stops = StopsNode(&a);
    let once = mine_with(&a, &b, TEXT);
    assert_eq!(once.len(), 1, "{once:?}");
    assert_eq!(once[0]["state"], "delivered", "{once:?}");
}

/// The same with Lock v2 (the iPhone app's lock set to "now", audit T4):
/// a send held back by the pause is still held when the node starts again
/// locked (it is not refused as locked: "Not sent"), and it goes out after
/// the unlock.
#[test]
fn a_send_held_by_the_pause_and_the_lock_goes_out_after_the_unlock() {
    in_own_process("send_held_by_pause_and_lock");
}

#[test]
#[ignore = "run in a process of its own by a_send_held_by_the_pause_and_the_lock_goes_out_after_the_unlock"]
fn send_held_by_pause_and_lock() {
    if !own_process("send_held_by_pause_and_lock") {
        return;
    }
    let root = common::short_dir();
    let lock_switch = raven_core::security_gate::LAB_LOCAL_PROTECTION;
    struct Unset(&'static str);
    impl Drop for Unset {
        fn drop(&mut self) {
            std::env::remove_var(self.0);
        }
    }
    let _unset = Unset(lock_switch);
    let (a, b) = two_on_lan(root.path(), &[lock_switch]);
    let _stops = StopsNode(&a);

    a.ok("node.pause", json!({}));
    let id = a.send(&b, "written as the lock came down");
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(message(&a, &b, &id)["state"], "sending");
    // The app locks (Lock v2) in the background, then comes back: the
    // node starts locked, and the send's turn comes again while locked.
    assert_eq!(a.ok("lock.now", json!({}))["locked"], true);
    let st = a.ok("node.resume", json!({}));
    assert_eq!(st["running"], true, "{st}");
    std::thread::sleep(Duration::from_secs(2));
    assert!(!b.has_incoming(&a, "written as the lock came down"));

    assert_eq!(a.ok("lock.unlock", json!({}))["locked"], false);
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}\n{}", a.log());
    b.wait_incoming(&a, "written as the lock came down", Duration::from_secs(30));
}

/// A mail check on opening while a mail friend does not answer (audit T9:
/// the iPhone app checks when it opens): it waits out its budget, and
/// meanwhile a send goes at once and the node can pause at once. Neither
/// waits for the check (it held the engine's node gate and the node's
/// turn for all of its 20 s). The pause stops the node in the middle of the
/// check's dial to C, and no task of the node panics on the way (that dial
/// outlived the node's runtime and its timeout panicked: "A Tokio 1.x
/// context was found, but it is being shutdown").
#[test]
fn a_mail_check_holds_up_no_send_and_no_pause() {
    in_own_process("mail_check_beside_a_send_and_a_pause");
}

#[test]
#[ignore = "run in a process of its own by a_mail_check_holds_up_no_send_and_no_pause"]
fn mail_check_beside_a_send_and_a_pause() {
    if !own_process("mail_check_beside_a_send_and_a_pause") {
        return;
    }
    let panics = count_panics();
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_TOR", "0");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    let root = common::short_dir();
    let dir = |n: &str| root.path().join(n);
    let b = Peer::new("B", dir("b"), Box::new(Remote::spawn(&dir("b"), &[])));
    // C holds A's mail; its node never runs, and A's saved address for it
    // takes connections but never answers.
    let c = Peer::new("C", dir("c"), Box::new(Client::with_data_dir(dir("c"))));
    let shared = std::sync::Arc::new(Client::with_data_dir(dir("a")));
    let a = Peer::new("A", dir("a"), Box::new(std::sync::Arc::clone(&shared)));
    let _stops = StopsNode(&a);
    a.befriend(&b);
    b.befriend(&a);
    a.befriend(&c);
    let (la, lb) = (a.start(), b.start());
    a.set_lan(&b, &lb);
    b.set_lan(&a, &la);
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    a.set_lan(&c, &silent.local_addr().unwrap().to_string());
    a.ok(
        "contacts.set_routes",
        json!({"address": b.address(), "custodians": [c.address()]}),
    );
    let id = a.send(&b, "hello before the check");
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}");

    let began = Instant::now();
    let checking = std::thread::spawn(move || {
        let r = shared.call(r#"{"v":1,"op":"mail.check","args":{"budget_ms":20000}}"#);
        (began.elapsed(), r)
    });
    std::thread::sleep(Duration::from_secs(1));
    let sent_at = Instant::now();
    let id = a.send(&b, "written while mail is checked");
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    let send_took = sent_at.elapsed();
    assert_eq!(m["state"], "delivered", "{m}");
    let paused_at = Instant::now();
    a.ok("node.pause", json!({}));
    let pause_took = paused_at.elapsed();
    let still_checking = !checking.is_finished();
    let (check_took, check) = checking.join().unwrap();
    eprintln!("send {send_took:?}, pause {pause_took:?}, check {check_took:?}: {check}");
    assert!(
        check_took >= Duration::from_secs(15),
        "the check did not wait for its mail friend: {check_took:?} {check}"
    );
    assert!(
        send_took < Duration::from_secs(8),
        "the send waited for the mail check: {send_took:?} (check {check_took:?})"
    );
    assert!(
        still_checking && pause_took < Duration::from_secs(9),
        "the pause waited for the mail check: {pause_took:?} (check {check_took:?})"
    );
    drop(silent);
    a.ok("node.resume", json!({}));
    // Its last stop too.
    drop(_stops);
    let panics = panics
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone();
    assert!(
        panics.is_empty(),
        "a task of A's node panicked while the node stopped: {panics:?}"
    );
}

/// A TCP link to `to` that comes up `delay` after each connection (as a
/// fresh Tor rendezvous takes its time): it accepts on 127.0.0.1, waits,
/// then connects to `to` and copies the bytes both ways. Dropped, it stops
/// accepting and ends every link it carries.
struct SlowLink {
    addr: String,
    stop: Arc<AtomicBool>,
    /// How many connections it took so far.
    taken: Arc<AtomicUsize>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl SlowLink {
    fn to(to: &str, delay: Duration) -> SlowLink {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let to: SocketAddr = to.parse().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let taken = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&taken);
        let thread = std::thread::spawn(move || {
            let mut links = Vec::new();
            while !stopped.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((near, _)) => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        let stopped = Arc::clone(&stopped);
                        links.push(std::thread::spawn(move || {
                            carry(near, to, delay, &stopped);
                        }));
                    }
                    Err(_) => std::thread::sleep(Duration::from_millis(20)),
                }
            }
            for link in links {
                let _ = link.join();
            }
        });
        SlowLink {
            addr,
            stop,
            taken,
            thread: Some(thread),
        }
    }

    /// How many connections it took so far.
    fn links(&self) -> usize {
        self.taken.load(Ordering::SeqCst)
    }

    /// Waits until it took `n` connections in all (at most `within`).
    fn wait_links(&self, n: usize, within: Duration) {
        let until = Instant::now() + within;
        while self.links() < n {
            assert!(Instant::now() < until, "{} links of {n}", self.links());
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for SlowLink {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// One link of a [`SlowLink`]: `delay`, then `near` joined to `to` until
/// either side ends or the link is stopped.
fn carry(near: TcpStream, to: SocketAddr, delay: Duration, stop: &AtomicBool) {
    let until = Instant::now() + delay;
    while Instant::now() < until {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let _ = near.set_nonblocking(false);
    let Ok(far) = TcpStream::connect_timeout(&to, Duration::from_secs(5)) else {
        return;
    };
    let (Ok(near_back), Ok(far_back)) = (near.try_clone(), far.try_clone()) else {
        return;
    };
    std::thread::scope(|s| {
        s.spawn(|| pipe(near, far, stop));
        pipe(far_back, near_back, stop);
    });
}

/// Copies `from` to `to` until `from` ends or `stop`; then `to` gets no
/// more.
fn pipe(mut from: TcpStream, mut to: TcpStream, stop: &AtomicBool) {
    let _ = from.set_read_timeout(Some(Duration::from_millis(100)));
    let _ = to.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buf = [0u8; 16 * 1024];
    while !stop.load(Ordering::SeqCst) {
        match from.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if to.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
            Err(_) => break,
        }
    }
    let _ = to.shutdown(Shutdown::Write);
}

/// A 127.0.0.1 address nobody listens on (a port that was free a moment
/// ago).
fn closed_port() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().to_string()
}

/// A short mail check while the app is open (the iPhone app gives 5 s
/// when it opens or on a pull) bounds only its own wait: the running
/// node's fetch from a mail friend is not cut at the budget. B's message is
/// held by C, A's only way to it, and A's link to C takes 2 s to come up
/// (a fresh Tor rendezvous takes longer than a foreground check): the
/// check returns within its 1 s, and the message is in A's inbox seconds
/// later. Cut at the budget, the fetch counted as a mail friend not
/// reached, and the next one came a minute later.
#[test]
fn a_mail_check_cuts_no_dial_of_the_running_node() {
    in_own_process("mail_check_beside_a_slow_mail_friend");
}

#[test]
#[ignore = "run in a process of its own by a_mail_check_cuts_no_dial_of_the_running_node"]
fn mail_check_beside_a_slow_mail_friend() {
    if !own_process("mail_check_beside_a_slow_mail_friend") {
        return;
    }
    const HELD: &str = "held by C while A runs";
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_TOR", "0");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    // A copy is left with C at once. A's fetcher keeps its own interval
    // (60 s): no RAVEN_LAB_CUSTODY_FETCH_MS.
    std::env::set_var("RAVEN_LAB_CUSTODY_AFTER_MS", "0");
    // Route hints (on in release builds since 2026-10) would teach B and C
    // A's live LAN address, and A C's: closed here, so B's message reaches
    // A only through A's fetch from C, over the slow link.
    std::env::set_var("RAVEN_LAB_ROUTE_HINTS", "0");
    let root = common::short_dir();
    let dir = |n: &str| root.path().join(n);
    let b = Peer::new("B", dir("b"), Box::new(Remote::spawn(&dir("b"), &[])));
    let c = Peer::new("C", dir("c"), Box::new(Remote::spawn(&dir("c"), &[])));
    let a = Peer::new("A", dir("a"), Box::new(Client::with_data_dir(dir("a"))));
    let _stops = StopsNode(&a);
    for (x, y) in [(&a, &b), (&a, &c), (&b, &a), (&b, &c), (&c, &a), (&c, &b)] {
        x.befriend(y);
    }
    // C carries for friends.
    c.ok(
        "network.set",
        json!({"carry_for_friends": true, "agreed": true}),
    );
    let (_, lb, lc) = (a.start(), b.start(), c.start());
    // A reaches C only over a link that takes 2 s to come up; nobody
    // reaches A.
    let slow = SlowLink::to(&lc, Duration::from_secs(2));
    let nowhere = closed_port();
    for (x, y, l) in [
        (&a, &b, &lb),
        (&a, &c, &slow.addr),
        (&b, &a, &nowhere),
        (&b, &c, &lc),
        (&c, &a, &nowhere),
        (&c, &b, &lb),
    ] {
        x.set_lan(y, l);
    }
    for (x, y) in [(&a, &b), (&b, &a)] {
        x.ok(
            "contacts.set_routes",
            json!({"address": y.address(), "custodians": [c.address()]}),
        );
    }
    // A secure connection with B first: a first message needs both online.
    let id = a.send(&b, "hello before the check");
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}");
    // A's fetches from C settle: one whole pass now, the next a minute
    // later.
    let settled = a.ok("mail.check", json!({"budget_ms": 20000}));
    assert_eq!(settled["completed"], true, "{settled}\n{}", a.log());

    // B's message is left with C.
    b.send(&a, HELD);
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let net = c.ok("network.status", json!({}));
        if net["carry"]["carry_for_friends"]["held_messages"]
            .as_i64()
            .unwrap_or(0)
            >= 1
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "C holds nothing: {net}\n{}",
            b.log()
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(!a.has_incoming(&b, HELD), "{}", a.log());

    // The app opens: a short check. It returns within its budget, and the
    // node's fetch goes on.
    let began = Instant::now();
    let check = a.ok("mail.check", json!({"budget_ms": 1000}));
    let took = began.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?} {check}");
    assert_eq!(check["started_node"], false, "{check}");
    let deadline = began + Duration::from_secs(15);
    while !a.has_incoming(&b, HELD) {
        assert!(
            Instant::now() < deadline,
            "B's message is not in A's inbox {:?} after a mail check ({took:?}: {check})\n{}",
            began.elapsed(),
            a.log()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    eprintln!(
        "mail check {took:?}: {check}; B's message in A's inbox after {:?}",
        began.elapsed()
    );
    // That pass goes on (it releases the message at C); the next one waits
    // for it and ends in time, so no dial is left when the node stops.
    let after = a.ok("mail.check", json!({"budget_ms": 20000}));
    assert_eq!(after["completed"], true, "{after}\n{}", a.log());
}

/// A background refresh (`mail.check` while the app is paused: the check
/// starts a small node of its own) asks every mail friend, whatever the
/// schedule the app's running node left. A asked C just before the pause
/// and C had nothing, so the running node would ask C next only a fetch
/// interval later (10 min here). The message B leaves with C meanwhile is
/// collected by the check. Before, the small node's pass asked only the
/// friends whose turn had come and the check came back with nothing: an
/// iPhone app's process outlives many such refreshes, and its clock stands
/// still while the phone sleeps.
#[test]
fn a_paused_mail_check_asks_a_mail_friend_the_running_node_put_off() {
    in_own_process("paused_check_after_an_empty_fetch");
}

#[test]
#[ignore = "run in a process of its own by a_paused_mail_check_asks_a_mail_friend_the_running_node_put_off"]
fn paused_check_after_an_empty_fetch() {
    if !own_process("paused_check_after_an_empty_fetch") {
        return;
    }
    const HELD: &str = "left with C while A sleeps";
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_TOR", "0");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    // A copy is left with C at once, and A's fetcher asks a mail friend
    // that had nothing again only 10 min later: far beyond this test.
    std::env::set_var("RAVEN_LAB_CUSTODY_AFTER_MS", "0");
    std::env::set_var("RAVEN_LAB_CUSTODY_FETCH_MS", "600000");
    // Route hints would teach B A's address: B's message reaches A only
    // through C.
    std::env::set_var("RAVEN_LAB_ROUTE_HINTS", "0");
    let root = common::short_dir();
    let dir = |n: &str| root.path().join(n);
    let b = Peer::new("B", dir("b"), Box::new(Remote::spawn(&dir("b"), &[])));
    let c = Peer::new("C", dir("c"), Box::new(Remote::spawn(&dir("c"), &[])));
    let a = Peer::new("A", dir("a"), Box::new(Client::with_data_dir(dir("a"))));
    let _stops = StopsNode(&a);
    for (x, y) in [(&a, &b), (&a, &c), (&b, &a), (&b, &c), (&c, &a), (&c, &b)] {
        x.befriend(y);
    }
    // C carries for friends.
    c.ok(
        "network.set",
        json!({"carry_for_friends": true, "agreed": true}),
    );
    let (_, lb, lc) = (a.start(), b.start(), c.start());
    // A reaches B and C; nobody reaches A.
    let nowhere = closed_port();
    for (x, y, l) in [
        (&a, &b, &lb),
        (&a, &c, &lc),
        (&b, &a, &nowhere),
        (&b, &c, &lc),
        (&c, &a, &nowhere),
        (&c, &b, &lb),
    ] {
        x.set_lan(y, l);
    }
    for (x, y) in [(&a, &b), (&b, &a)] {
        x.ok(
            "contacts.set_routes",
            json!({"address": y.address(), "custodians": [c.address()]}),
        );
    }
    // A secure connection with B first: a first message needs both online.
    let id = a.send(&b, "hello before the pause");
    let m = a.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}");
    // The running node asks C, which holds nothing for A: C's next turn
    // is a fetch interval away.
    let empty = a.ok("mail.check", json!({"budget_ms": 20000}));
    assert_eq!(empty["completed"], true, "{empty}\n{}", a.log());
    assert!(!a.has_incoming(&b, HELD), "{}", a.log());

    // The app goes to the background, and B's message is left with C.
    let paused = a.ok("node.pause", json!({}));
    assert_eq!(paused["state"], "paused", "{paused}");
    let held = |c: &Peer| {
        c.ok("network.status", json!({}))["carry"]["carry_for_friends"]["held_messages"]
            .as_i64()
            .unwrap_or(0)
    };
    let before = held(&c);
    b.send(&a, HELD);
    let deadline = Instant::now() + Duration::from_secs(60);
    while held(&c) <= before {
        assert!(
            Instant::now() < deadline,
            "C holds nothing new\n{}",
            b.log()
        );
        std::thread::sleep(Duration::from_millis(300));
    }

    // iOS background refresh: the check's own node asks C.
    let check = a.ok("mail.check", json!({"budget_ms": 25000}));
    assert_eq!(check["started_node"], true, "{check}");
    assert_eq!(check["completed"], true, "{check}\n{}", a.log());
    assert!(
        check["new_messages"].as_u64().unwrap_or(0) >= 1,
        "{check}\n{}",
        a.log()
    );
    assert!(a.has_incoming(&b, HELD), "{}", a.log());
    let st = a.ok("node.status", json!({}));
    assert_eq!(st["state"], "paused", "{st}");
}

/// Whether a write to a closed socket or pipe is only an error in this
/// process (SIGPIPE's action is "ignore").
#[cfg(unix)]
fn sigpipe_is_ignored() -> bool {
    // SAFETY: with no new action, sigaction only fills `now`, plain data.
    unsafe {
        let mut now: libc::sigaction = std::mem::zeroed();
        libc::sigaction(libc::SIGPIPE, std::ptr::null(), &mut now) == 0
            && now.sa_sigaction == libc::SIG_IGN
    }
}

/// A program that hangs up before its answer leaves the node writing to a
/// closed connection (a send gives its Tor check 25 s, then queues the
/// message and hangs up: T3 a). In a Rust program that write is an error
/// the node drops. In an app whose `main` is not Rust (the iPhone app's is
/// Swift) SIGPIPE still has its default action, and the write ended the app
/// without a word: no panic, no crash report (two iPhones, 2026-11-14:
/// "App terminated due to signal 13" 25 s after a send to a friend Tor did
/// not reach). The engine sets SIGPIPE to "ignore" as a Rust program's
/// start does, and the node's in-process connections raise none.
#[cfg(unix)]
#[test]
fn a_program_that_hangs_up_before_its_answer_does_not_end_the_app() {
    in_own_process("hangup_before_the_answer");
}

#[cfg(unix)]
#[test]
#[ignore = "run in a process of its own by a_program_that_hangs_up_before_its_answer_does_not_end_the_app"]
fn hangup_before_the_answer() {
    if !own_process("hangup_before_the_answer") {
        return;
    }
    // As an app whose `main` is not Rust starts: the Rust runtime set
    // "ignore" before this test program's `main`.
    // SAFETY: sets one signal's action in a process that runs this test only.
    unsafe {
        libc::signal(libc::SIGPIPE, libc::SIG_DFL);
    }
    assert!(!sigpipe_is_ignored());
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_TOR", "0");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    let root = common::short_dir();
    let dir = root.path().join("a");
    let a = Peer::new(
        "A",
        dir.clone(),
        Box::new(Client::with_data_dir(dir.clone())),
    );
    let _stops = StopsNode(&a);
    // A node that runs is all this needs, not its LAN listener (which a busy
    // computer may bind after the start's own wait for it: `listening` is
    // then missing from the start's answer).
    let st = a.ok("node.start", json!({}));
    assert_eq!(
        (st["running"].as_bool(), st["embedded"].as_bool()),
        (Some(true), Some(true)),
        "{st}"
    );

    // Ask and hang up at once, again and again (200 times): the node's
    // answer finds nobody. In rounds of 20, well under the 64 connections
    // the node lets wait for it (past them a connect is told to try again,
    // as a full socket backlog does). The connections wait in order, so once
    // the node answers a Ping sent after a round, it has taken every
    // connection of that round: at most one round waits at a time, however
    // slowly a busy computer lets the node take them.
    let ping = raven_core::encode_request(&raven_core::ipc::IpcRequest::Ping {
        v: raven_core::ipc::IPC_VERSION,
    })
    .unwrap();
    for _ in 0..10 {
        for _ in 0..20 {
            let mut asked = raven_core::ipc::inproc::connect(&dir)
                .expect("the node runs in this process")
                .expect("it takes a connection");
            asked.write_all(&ping).unwrap();
            drop(asked);
        }
        let answer = answer_to(&dir, &ping);
        assert!(
            matches!(answer, raven_core::ipc::IpcResponse::Pong { .. }),
            "{answer:?}"
        );
    }
    std::thread::sleep(Duration::from_secs(2));

    // Still here, and the node still answers.
    let st = a.ok("node.status", json!({}));
    assert_eq!(st["running"], true, "{st}\n{}", a.log());
    assert!(sigpipe_is_ignored(), "the engine left SIGPIPE's default");
}

/// The node's answer to `request` on an in-process connection of its own,
/// read whole.
#[cfg(unix)]
fn answer_to(dir: &Path, request: &[u8]) -> raven_core::ipc::IpcResponse {
    let mut asked = raven_core::ipc::inproc::connect(dir)
        .expect("the node runs in this process")
        .expect("it takes a connection");
    asked
        .set_read_timeout(Some(Duration::from_secs(30)))
        .unwrap();
    asked.write_all(request).unwrap();
    let mut frame = vec![0u8; 4];
    asked.read_exact(&mut frame).expect("the node answers");
    let n = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    frame.resize(4 + n, 0);
    asked.read_exact(&mut frame[4..]).expect("its whole answer");
    raven_core::decode_response(&frame).unwrap()
}

/// Keep watch (docs/IOS.md): the profile's one node runs in the iPhone
/// app's tunnel, in process and on the profile's socket file
/// (`RAVEN_NODE_SERVES_SOCKET=1`), and the app's engine, another program on
/// the same profile, is only its client (`RAVEN_NODE_MODE=external` on iOS;
/// on this computer the lab switch [`raven_client::NODE_ELSEWHERE_LAB`]).
/// The app sees that node, a message goes each way through it, and the
/// app's start and stop leave it alone. The app's pause (it goes to the
/// background) leaves that node running, holds the app's own sends until
/// its resume (which lets them go in the order they were written, with no
/// poll), refuses a start and stops the app's own watcher (a message that
/// comes meanwhile tells the app nothing until the resume); the app tells
/// its own engine which network it is on.
/// Its socket file is bound again when its path goes. With the tunnel's
/// node stopped the app starts none of its own: its stop says nothing runs,
/// a start is refused in Keep watch's words, and a message written
/// meanwhile waits (Sending) and goes once the tunnel's node runs again.
#[test]
fn the_app_is_a_client_of_the_node_keep_watch_runs() {
    in_own_process("keep_watch_client");
}

#[test]
#[ignore = "run in a process of its own by the_app_is_a_client_of_the_node_keep_watch_runs"]
fn keep_watch_client() {
    if !own_process("keep_watch_client") {
        return;
    }
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_TOR", "0");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    let root = common::short_dir();
    let dir = |n: &str| root.path().join(n);
    let b = Peer::new("B", dir("b"), Box::new(Remote::spawn(&dir("b"), &[])));
    // The tunnel: an engine whose node answers on the socket file too.
    let remote = Remote::spawn(&dir("a"), &[(raven_client::SERVES_SOCKET_ENV, "1")]);
    let tunnel_pid = remote.child.id();
    let tunnel = Peer::new("A tunnel", dir("a"), Box::new(remote));
    tunnel.befriend(&b);
    b.befriend(&tunnel);
    let (la, lb) = (tunnel.start(), b.start());
    tunnel.set_lan(&b, &lb);
    b.set_lan(&tunnel, &la);
    let sock = raven_core::ipc::default_socket_path(&dir("a"));
    assert!(sock.exists(), "no socket file\n{}", tunnel.log());
    // An embedded node that serves no file leaves none.
    assert!(!raven_core::ipc::default_socket_path(&dir("b")).exists());
    // Its log says so, and never where the file is.
    let log = tunnel.log();
    assert!(
        log.contains("raven-node ipc: listening in process and on the profile's socket file"),
        "{log}"
    );
    assert!(!log.contains(&*sock.to_string_lossy()), "{log}");

    // The app: the same profile, a client only.
    let mut app = Peer {
        name: "A app".into(),
        path: dir("a"),
        engine: Box::new(Remote::spawn(
            &dir("a"),
            &[
                (raven_client::NODE_MODE_ENV, "process"),
                (raven_client::NODE_ELSEWHERE_LAB, "1"),
            ],
        )),
        me: Value::Null,
    };
    app.me = app.ok("identity.me", json!({}));
    assert_eq!(app.address(), tunnel.address());
    let st = app.ok("node.status", json!({}));
    assert_eq!(st["running"], true, "{st}");
    assert_eq!(st["pid"], tunnel_pid, "{st}");
    assert!(st["embedded"].is_null(), "{st}");
    // Its start finds the tunnel's node: nothing is started.
    let st = app.ok("node.start", json!({}));
    assert_eq!(st["running"], true, "{st}");
    assert_eq!(st["pid"], tunnel_pid, "{st}");
    assert_eq!(st["started_by_app"], false, "{st}");

    // A message each way, through the tunnel's node.
    let id = app.send(&b, "from the app through Keep watch");
    let m = app.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}\n{}", tunnel.log());
    b.wait_incoming(
        &tunnel,
        "from the app through Keep watch",
        Duration::from_secs(30),
    );
    b.send(&tunnel, "to the app through Keep watch");
    app.wait_incoming(&b, "to the app through Keep watch", Duration::from_secs(60));
    // The app's send notes are in the profile's service log beside the
    // tunnel's lines (an iPhone app keeps no stdout or stderr), marked as
    // the app's, in counts and words only: no friend's address or key.
    let log = tunnel.log();
    assert!(
        log.contains("raven-client send: contact #")
            && log.contains("(the app's tag), engine: a send asked"),
        "{log}"
    );
    assert!(!log.contains(&b.address()), "{log}");

    // The app goes to the background: the tunnel's node runs on, and only
    // the app's own work pauses (iOS suspends it with nothing of it halfway
    // through the profile's files). Messages written meanwhile wait
    // (Sending) and go at the resume, in the order they were written.
    let st = app.ok("node.pause", json!({}));
    assert_eq!(st["was_running"], true, "{st}");
    assert_eq!(st["nearby"], "stopped", "{st}");
    assert!(st["note"].is_null(), "{st}");
    assert_eq!(tunnel.ok("node.status", json!({}))["running"], true);
    // A start meanwhile is refused (the resume ends the pause), and no
    // typing warm-up is made.
    let refused = app.err("node.start", json!({}));
    assert_eq!(refused["code"], "NODE_NOT_RUNNING", "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("Raven is in the background.")),
        "{refused}"
    );
    let warm = app.ok(
        "contacts.warm",
        json!({"address": b.address(), "why": "typing"}),
    );
    assert_eq!(warm["why"], "paused", "{warm}");
    let background: Vec<String> = (1..=3)
        .map(|i| format!("written as the app went to the background {i}"))
        .collect();
    let held: Vec<String> = background.iter().map(|t| app.send(&b, t)).collect();
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        // A poll starts no watcher while paused.
        app.ok("events.poll", json!({"after_seq": 0}));
        for id in &held {
            let m = message(&app, &b, id);
            assert_eq!(m["state"], "sending", "{m}\n{}", tunnel.log());
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    for text in &background {
        assert!(!b.has_incoming(&tunnel, text), "{text}");
    }
    // A message that comes meanwhile is the tunnel's: nothing of the app
    // looks (no watcher runs; only polls are made here), so no event.
    const CAME: &str = "came while the app was in the background";
    let seq = app.ok("events.poll", json!({"after_seq": 0}))["seq"]
        .as_u64()
        .unwrap();
    b.send(&tunnel, CAME);
    tunnel.wait_incoming(&b, CAME, Duration::from_secs(60));
    let told = |batch: &Value| {
        batch["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "incoming" && e["message"]["text"] == CAME)
    };
    let until = Instant::now() + Duration::from_secs(3);
    while Instant::now() < until {
        let batch = app.ok("events.poll", json!({"after_seq": seq}));
        assert!(!told(&batch), "an event while paused: {batch}");
        std::thread::sleep(Duration::from_millis(300));
    }
    // The resume lets them go at once, with nobody polling (only the
    // history is read): each is delivered, and B's chat shows them in the
    // order they were written.
    let st = app.ok("node.resume", json!({}));
    assert_eq!(st["running"], true, "{st}");
    assert_eq!(st["pid"], tunnel_pid, "{st}");
    for id in &held {
        let m = history_state(
            &app,
            &b,
            id,
            &["delivered", "failed"],
            Duration::from_secs(90),
        );
        assert_eq!(m["state"], "delivered", "{m}\n{}", tunnel.log());
    }
    for text in &background {
        b.wait_incoming(&tunnel, text, Duration::from_secs(30));
    }
    let history = b.ok(
        "messages.history",
        json!({"address": tunnel.address(), "limit": 50}),
    );
    let shown: Vec<String> = history["messages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| m["direction"] == "in")
        .filter_map(|m| m["text"].as_str())
        .filter(|t| t.starts_with("written as the app went to the background"))
        .map(str::to_owned)
        .collect();
    assert_eq!(shown, background, "B's chat: another order, or one twice");
    // What came meanwhile is told now.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let batch = app.ok("events.poll", json!({"after_seq": seq}));
        if told(&batch) {
            break;
        }
        assert!(Instant::now() < deadline, "never told: {batch}");
        std::thread::sleep(Duration::from_millis(300));
    }
    // The app's watcher runs again: a message that comes now is told with
    // nothing but polls (no history read looks for it).
    const AFTER: &str = "came after the app was opened again";
    let seq = app.ok("events.poll", json!({"after_seq": 0}))["seq"]
        .as_u64()
        .unwrap();
    b.send(&tunnel, AFTER);
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let batch = app.ok("events.poll", json!({"after_seq": seq}));
        let told_after = batch["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["kind"] == "incoming" && e["message"]["text"] == AFTER);
        if told_after {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "not told: the watcher did not run again\n{}",
            tunnel.log()
        );
        std::thread::sleep(Duration::from_millis(300));
    }

    // The app numbers its trips to the background and back (`seq`), as
    // its calls run side by side: a pause that comes after a later resume
    // changes nothing, nor does a resume that comes after a later pause.
    let st = app.ok("node.resume", json!({"seq": 6}));
    assert!(st["stale"].is_null(), "{st}");
    let st = app.ok("node.pause", json!({"seq": 5}));
    assert_eq!(st["stale"], true, "{st}");
    let st = app.ok("node.start", json!({}));
    assert_eq!(st["pid"], tunnel_pid, "the app is not paused: {st}");
    let st = app.ok("node.pause", json!({"seq": 7}));
    assert!(st["stale"].is_null(), "{st}");
    let st = app.ok("node.resume", json!({"seq": 7}));
    assert_eq!(st["stale"], true, "{st}");
    let refused = app.err("node.start", json!({}));
    assert_eq!(
        refused["code"], "NODE_NOT_RUNNING",
        "still paused: {refused}"
    );
    let st = app.ok("node.resume", json!({"seq": 8}));
    assert!(st["stale"].is_null(), "{st}");
    let st = app.ok("node.start", json!({}));
    assert_eq!(st["pid"], tunnel_pid, "{st}");

    // The app says which network it is on (a typing warm-up asks it); on
    // mobile data none is made unless it was turned on.
    let path = app.ok("network.path", json!({"type": "cellular"}));
    assert_eq!(path["path"], "cellular", "{path}");
    let settings = app.ok("settings.get", json!({}));
    assert_eq!(settings["typing_warm_on_mobile_data"], false, "{settings}");
    let warm = app.ok(
        "contacts.warm",
        json!({"address": b.address(), "why": "typing"}),
    );
    assert_eq!(warm["why"], "mobile_data", "{warm}");
    app.ok("network.path", json!({"type": "wifi"}));

    // The app's stop leaves the tunnel's node running.
    let st = app.ok("node.stop", json!({}));
    assert_eq!(st["stop"], "managed", "{st}");
    assert!(
        st["note"]
            .as_str()
            .is_some_and(|n| n.contains("Keep watch")),
        "{st}"
    );
    assert_eq!(tunnel.ok("node.status", json!({}))["running"], true);

    // The socket file's path goes (a cleanup that took it for stale): the
    // node binds it again within its watch, and the app reaches it.
    std::fs::remove_file(&sock).unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while !sock.exists() {
        assert!(
            Instant::now() < deadline,
            "not bound again\n{}",
            tunnel.log()
        );
        std::thread::sleep(Duration::from_millis(200));
    }
    assert!(
        tunnel
            .log()
            .contains("raven-node ipc: socket file bound again"),
        "{}",
        tunnel.log()
    );
    assert_eq!(app.ok("node.status", json!({}))["running"], true);

    // The tunnel stops its node: the app sees it stopped and starts none.
    tunnel.ok("node.stop", json!({}));
    assert_eq!(app.ok("node.status", json!({}))["running"], false);
    // The app's stop then says so, and why nothing of its own ran.
    let st = app.ok("node.stop", json!({}));
    assert_eq!(st["stop"], "not_running", "{st}");
    assert!(
        st["note"]
            .as_str()
            .is_some_and(|n| n.contains("Keep watch") && n.contains("does not run now")),
        "{st}"
    );
    let refused = app.err("node.start", json!({}));
    assert_eq!(refused["code"], "NODE_NOT_RUNNING", "{refused}");
    assert!(
        refused["message"]
            .as_str()
            .is_some_and(|m| m.starts_with("Raven is waiting for Keep watch.")),
        "{refused}"
    );
    // A message written now waits for it: Sending, not refused.
    let waiting = app.send(&b, "written while Keep watch was starting");
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        // Polling keeps the app's watcher looking.
        app.ok("events.poll", json!({"after_seq": 0}));
        let m = message(&app, &b, &waiting);
        assert_eq!(m["state"], "sending", "{m}\n{}", tunnel.log());
        std::thread::sleep(Duration::from_millis(300));
    }
    assert!(!b.has_incoming(&tunnel, "written while Keep watch was starting"));
    // The tunnel's node runs again (its socket file left by the stop is
    // replaced): the app's watcher lets the message go.
    let la = tunnel.start();
    b.set_lan(&tunnel, &la);
    let m = app.wait_state(
        &b,
        &waiting,
        &["delivered", "failed"],
        Duration::from_secs(90),
    );
    assert_eq!(m["state"], "delivered", "{m}\n{}", tunnel.log());
    b.wait_incoming(
        &tunnel,
        "written while Keep watch was starting",
        Duration::from_secs(30),
    );
    let st = app.ok("node.status", json!({}));
    assert_eq!(st["running"], true, "{st}");
    assert_eq!(st["pid"], tunnel_pid, "{st}");
}

/// Keep watch's pause comes while a send of the app is under way to a
/// friend reached over a link that takes 3 s to come up (a Tor dial takes
/// its time). A send that still looks at the friend holds nothing (its
/// questions go over the profile's socket), so the pause does not wait for
/// it; the send waits in the CLI's send after its look, before its next
/// store work (iOS suspends the app with nothing of it halfway through the
/// profile's files), so nothing reaches the friend while the app is in the
/// background, and at the resume it goes. A send whose message is under
/// way goes on: the pause keeps to its budget and says a message was still
/// being sent.
#[test]
fn the_apps_pause_keeps_to_its_budget_beside_a_slow_send() {
    in_own_process("keep_watch_pause_beside_a_slow_send");
}

#[test]
#[ignore = "run in a process of its own by the_apps_pause_keeps_to_its_budget_beside_a_slow_send"]
fn keep_watch_pause_beside_a_slow_send() {
    if !own_process("keep_watch_pause_beside_a_slow_send") {
        return;
    }
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_TOR", "0");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    // Route hints (on in release builds since 2026-10) would teach A B's
    // live LAN address beside the slow one, and the send would race both.
    std::env::set_var("RAVEN_LAB_ROUTE_HINTS", "0");
    let root = common::short_dir();
    let dir = |n: &str| root.path().join(n);
    let b = Peer::new("B", dir("b"), Box::new(Remote::spawn(&dir("b"), &[])));
    let remote = Remote::spawn(&dir("a"), &[(raven_client::SERVES_SOCKET_ENV, "1")]);
    let tunnel = Peer::new("A tunnel", dir("a"), Box::new(remote));
    tunnel.befriend(&b);
    b.befriend(&tunnel);
    let (la, lb) = (tunnel.start(), b.start());
    tunnel.set_lan(&b, &lb);
    b.set_lan(&tunnel, &la);
    let mut app = Peer {
        name: "A app".into(),
        path: dir("a"),
        engine: Box::new(Remote::spawn(
            &dir("a"),
            &[
                (raven_client::NODE_MODE_ENV, "process"),
                (raven_client::NODE_ELSEWHERE_LAB, "1"),
            ],
        )),
        me: Value::Null,
    };
    app.me = app.ok("identity.me", json!({}));
    // A secure connection first, on the quick link.
    let id = app.send(&b, "before the slow link");
    let m = app.wait_state(&b, &id, &["delivered", "failed"], Duration::from_secs(90));
    assert_eq!(m["state"], "delivered", "{m}\n{}", tunnel.log());

    // From now on B is reached over a link that takes 3 s to come up: a
    // send's look at B takes that long, and so does its message (a link of
    // its own).
    let slow = SlowLink::to(&lb, Duration::from_secs(3));
    tunnel.set_lan(&b, &slow.addr);
    app.set_lan(&b, &slow.addr);

    // The pause comes while the send looks at B.
    const LOOKING: &str = "looking at its friend as the app went to the background";
    let links = slow.links();
    let id = app.send(&b, LOOKING);
    slow.wait_links(links + 1, Duration::from_secs(20));
    let began = Instant::now();
    let st = app.ok("node.pause", json!({"budget_ms": 1000}));
    let took = began.elapsed();
    assert!(
        took < Duration::from_millis(900),
        "the pause waited for the look: {took:?}: {st}"
    );
    assert_eq!(st["was_running"], true, "{st}");
    assert!(st["note"].is_null(), "{st}");
    // Its look ends 3 s after it began; its message would reach B 3 s
    // later. Nothing does while the app is in the background.
    let until = Instant::now() + Duration::from_secs(9);
    while Instant::now() < until {
        assert!(
            !b.has_incoming(&tunnel, LOOKING),
            "sent while the app was in the background\n{}",
            tunnel.log()
        );
        std::thread::sleep(Duration::from_millis(300));
    }
    let m = message(&app, &b, &id);
    assert_eq!(m["state"], "sending", "{m}");
    // A budget past the largest is refused.
    let too_long = app.err("node.pause", json!({"budget_ms": 20_001}));
    assert_eq!(too_long["code"], "BAD_REQUEST", "{too_long}");
    let st = app.ok("node.resume", json!({}));
    assert_eq!(st["running"], true, "{st}");
    let m = history_state(
        &app,
        &b,
        &id,
        &["delivered", "failed"],
        Duration::from_secs(90),
    );
    assert_eq!(m["state"], "delivered", "{m}\n{}", tunnel.log());
    b.wait_incoming(&tunnel, LOOKING, Duration::from_secs(30));
    // The CLI's own notes of that send come through the engine's sink into
    // the profile's service log, as the app's: it waited for the resume,
    // and looked at B again (what it saw may be from before a suspension).
    // Each is a whole line beside the tunnel's own.
    let log = tunnel.log();
    for said in [
        "send waits: Raven is in the background",
        "looks again: Raven was in the background meanwhile",
    ] {
        assert!(
            log.contains(&format!("(the app's tag), {said}")),
            "{said}\n{log}"
        );
    }
    for line in log.lines().filter(|l| l.contains("raven-client send:")) {
        assert!(
            line.split_once(' ').is_some_and(|(stamp, rest)| {
                stamp.ends_with('Z') && rest.starts_with("raven-client send: contact #")
            }),
            "{line}"
        );
    }

    // The pause comes while the send's message is under way: its second
    // link, after the look's, is coming up.
    const SENDING: &str = "on its way as the app went to the background";
    let links = slow.links();
    let id = app.send(&b, SENDING);
    slow.wait_links(links + 2, Duration::from_secs(30));
    let began = Instant::now();
    let st = app.ok("node.pause", json!({"budget_ms": 1000}));
    let took = began.elapsed();
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(3),
        "the pause took {took:?}: {st}"
    );
    assert!(
        st["note"]
            .as_str()
            .is_some_and(|n| n.contains("still being sent")),
        "{st}\nthe message: {}\nB has it: {}\n{}",
        message(&app, &b, &id),
        b.has_incoming(&tunnel, SENDING),
        tunnel.log()
    );
    // It goes on: the friend has it, and the app shows it at the resume.
    b.wait_incoming(&tunnel, SENDING, Duration::from_secs(30));
    let st = app.ok("node.resume", json!({}));
    assert_eq!(st["running"], true, "{st}");
    let m = history_state(
        &app,
        &b,
        &id,
        &["delivered", "failed"],
        Duration::from_secs(90),
    );
    assert_eq!(m["state"], "delivered", "{m}\n{}", tunnel.log());
    drop(slow);
}

/// Keep watch: the CLI's own start inside the app's engine (ash's
/// `ensure_node`, as a send, a retry or `raven listen` makes it) uses the
/// tunnel's node while it runs, as a node this caller did not start, and
/// refuses in Keep watch's words while it does not: it starts no program
/// and leaves the tunnel's socket file and lock alone, so the tunnel's node
/// starts again as before.
#[test]
fn the_cli_starts_nothing_in_an_app_keep_watch_runs() {
    in_own_process("keep_watch_cli_start");
}

#[test]
#[ignore = "run in a process of its own by the_cli_starts_nothing_in_an_app_keep_watch_runs"]
fn keep_watch_cli_start() {
    use ash_engine::engine::{ensure_node, NodeSlot};

    if !own_process("keep_watch_cli_start") {
        return;
    }
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_TOR", "0");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    let root = common::short_dir();
    let dir = root.path().join("a");
    // The tunnel, started while this process's switches are still those of
    // an embedded engine (a peer process takes them at its start).
    let remote = Remote::spawn(&dir, &[(raven_client::SERVES_SOCKET_ENV, "1")]);
    let tunnel_pid = remote.child.id();
    let tunnel = Peer::new("A tunnel", dir.clone(), Box::new(remote));
    tunnel.start();
    let sock = raven_core::ipc::default_socket_path(&dir);
    assert!(sock.exists(), "no socket file\n{}", tunnel.log());

    // This process: the app on the same profile, a client only. Its engine
    // points the CLI's starts here at the tunnel's node.
    std::env::set_var(raven_client::NODE_MODE_ENV, "process");
    std::env::set_var(raven_client::NODE_ELSEWHERE_LAB, "1");
    let mut app = Peer {
        name: "A app".into(),
        path: dir.clone(),
        engine: Box::new(Client::with_data_dir(&dir)),
        me: Value::Null,
    };
    app.me = app.ok("identity.me", json!({}));
    let st = app.ok("node.status", json!({}));
    assert_eq!(st["pid"], tunnel_pid, "{st}");
    let program = Path::new("/nonexistent/raven-node");
    let slot = NodeSlot::new();
    // Running: used as it is, and not as a node this caller started.
    assert_eq!(ensure_node(&dir, program, "127.0.0.1:0", &slot), Ok(None));

    // Stopped: refused in Keep watch's words; the socket file the stop
    // left is where it was, and no node runs.
    tunnel.ok("node.stop", json!({}));
    let left = sock.exists();
    let refused = ensure_node(&dir, program, "127.0.0.1:0", &slot).unwrap_err();
    assert!(
        refused.contains("raven-node runs in Keep watch on this device"),
        "{refused}"
    );
    assert_eq!(sock.exists(), left, "the socket file was touched");
    assert_eq!(app.ok("node.status", json!({}))["running"], false);

    // The tunnel's node starts again as before, and is used again.
    tunnel.start();
    assert!(sock.exists(), "no socket file\n{}", tunnel.log());
    assert_eq!(ensure_node(&dir, program, "127.0.0.1:0", &slot), Ok(None));
    assert_eq!(app.ok("node.status", json!({}))["pid"], tunnel_pid);
}

/// Real Arti inside an engine's process (feature `tor-embedded`) until Tor
/// is ready. Needs the Tor network: run it by name with `--ignored`.
#[test]
#[ignore = "needs the Tor network"]
fn tor_in_process_bootstraps() {
    if !cfg!(feature = "tor-embedded") || !cfg!(debug_assertions) {
        eprintln!("skipped: needs a debug engine built with tor-embedded");
        return;
    }
    embedded_env();
    std::env::set_var("RAVEN_LAB_TEST_A", "1");
    std::env::set_var("RAVEN_LAB_TOR", "1");
    std::env::remove_var("RAVEN_LAB_TOR_LOOPBACK");
    let root = common::short_dir();
    let a = Peer::new(
        "A",
        root.path().join("a"),
        Box::new(Client::with_data_dir(root.path().join("a"))),
    );
    a.start();
    let deadline = Instant::now() + Duration::from_secs(240);
    loop {
        let t = a.carrier("tor");
        if t["running"] == true {
            eprintln!("Tor ready in process: {t}");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "Tor never ready: {t}\n{}",
            a.log()
        );
        std::thread::sleep(Duration::from_secs(2));
    }
    // Pausing ends Tor in process; resuming starts it again.
    a.ok("node.pause", json!({}));
    assert!(
        a.log().contains("embedded node ended (stopped)"),
        "{}",
        a.log()
    );
    a.ok("node.resume", json!({}));
    a.ok("node.stop", json!({}));
}
