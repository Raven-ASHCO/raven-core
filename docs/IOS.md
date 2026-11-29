# Raven on iPhone and iPad

> **Status (version 0.1.1): the engine is ready for an iOS app; the app is in
> development and will come through TestFlight first.** The node, its IPC and
> Tor run inside one process, behind the same C function the desktop apps
> call. Tested on macOS and in the iOS Simulator (three engines, each running
> its node in its own process, with no `raven-node` program; the iOS
> Keychain; the release XCFramework linked into a small program). Section 10
> says what ran where and what waits for a device.

## 1. Why one process

On macOS, Windows and Linux the app's engine (`raven-client`, one C function,
JSON in and out: [`desktop/api/API.md`](../desktop/api/API.md)) starts a
separate `raven-node` program, which starts `raven-tor-helper` (Arti) and,
on macOS, the `RavenNearby.app` Bluetooth helper. iOS lets an app start no
other process, and it suspends an app shortly after it leaves the screen.
So on iOS everything runs inside the app:

```text
 Swift app ── raven_call(JSON) ──► raven-client (engine)
                                      │  the CLI's own code (ash, engine bridge)
                                      │  IPC: the same frames, over a socket pair
                                      ▼
                                raven-node service (embedded)
                                 runtime "raven-node-worker" (2 threads)
                                 ├─ LAN direct listener and dials
                                 ├─ Internet direct, p2p host (where their gates allow)
                                 ├─ outbox worker, custody fetcher, route hints, ...
                                 └─ Tor: Arti on its own runtime "raven-tor-worker"
                                     (2 threads), the helper's code, in process
                                 profile folder: stores, logs; keys: iOS Keychain
```

The service is the program's own code (`raven-node service`): the same
profile layout, stores, carriers, workers and supervisors. Nothing in it
calls `exit`: a failure ends the node, never the app.

### 1.1 The local IPC stays

Every client of the node (the engine, the CLI's code inside it) still talks
the node's IPC: the same length-prefixed JSON frames, the same server code,
the same peer check. Only the rendezvous differs. Instead of the socket file
`<profile>/raven-node.sock`, a connect makes a socket pair and hands one end
to the node registered for that profile in this process
(`raven_core::ipc::inproc`; the server is `ipc_server::run_inproc_server`).
Why not the socket file:

- an app's container path is 80 to 90 bytes before the profile's own
  folder, so `<profile>/raven-node.sock` does not fit `sun_path` (103
  bytes), and the short fallback under `/tmp` cannot be created inside the
  app sandbox;
- a pair leaves nothing on disk for another program to find, and nothing
  stale after iOS suspends or ends the app.

The node still takes its instance lock (`raven-node.sock.lock` in the
profile): one node per profile, embedded or not.

Keep watch is the one exception (section 8.2): there the node runs in the
app's tunnel and the app is its client, two programs, so the tunnel's node
answers on a socket file as well, in the app group's folder.

**A write to a closed connection is an error, never the app's end.** A write
to a socket whose other end is closed raises SIGPIPE, whose default action
ends the process with no panic and no crash report. A Rust program ignores
the signal from its start; an app whose `main` is Swift does not. A program
that gives up waiting hangs up before the node's answer (a send gives its
Tor check 40 s, then queues the message; 25 s until 2026-11-16), and the node's answer to that
closed pair ended the app (two iPhones, 2026-11-14: "App terminated due to
signal 13"). So both ends of every pair carry `SO_NOSIGPIPE`, and the
embedded node sets SIGPIPE to "ignore" at its start if the app left the
default (`raven_core::sigpipe`; a handler the app installed stays). The
node's log then says "SIGPIPE had its default action in this app; now
ignored".

### 1.2 One node per process

The service keeps process-wide state (the p2p host, the custody park map,
the Tor helper's life, the log), exactly as the program does. So one process
runs at most one embedded node, for one profile; a second profile is
refused. That is what an iOS app needs. The tests that need two or three
friends run each engine in a process of its own (section 9).

**The friends list at the node's start.** One process also means one state
of the friends list. At its start the node holds the list while its at-rest
key loads (`contact_book::hold`: its listeners admit nobody meanwhile), and
in an app that hold is the engine's too: an operation that reads or changes
the list in that moment was refused as if the keychain were missing ("Raven
can't open your friends list: it needs your keychain"; seen on an iPhone
when a words check came a moment after the node started). The engine waits
that moment out, up to 3 s (`contact_book::wait_while_fresh_hold`). It does
not wait for a hold that stays (a key load that failed keeps it for minutes,
and says so) or for a profile that Lock v2 locked.

### 1.3 How it is built and chosen

| Crate | Feature | What it adds |
|---|---|---|
| raven-node | `embedded` | the library's `embedded` host: start, stop, pause, resume, mail check; the in-process IPC server; the node's log in the profile |
| raven-node | `tor-embedded` | Tor in process (section 6) |
| raven-client | `embedded-node` | the engine's embedded mode: the CLI's start goes to the embedded host, IPC connects in process only |
| raven-client | `tor-embedded` | `embedded-node` plus raven-node's `tor-embedded` |

raven-node is now a library (`src/lib.rs`) with the `raven-node` program as
its command line (`src/main.rs`); the desktop builds are unchanged and do
not turn these features on.

On iOS the embedded mode is the only one: building raven-client for iOS
without `embedded-node` is a compile error. On macOS (and Linux) a build
with the feature uses it when `RAVEN_NODE_MODE=embedded` is set; that is how
it is tested. With Keep watch the app's engine runs with
`RAVEN_NODE_MODE=external` instead, and the tunnel's engine runs the node
(section 8.2).

## 2. The engine's operations on iOS

The contract is [`desktop/api/API.md`](../desktop/api/API.md), unchanged,
plus four lifecycle operations (embedded node only; elsewhere they answer
`NOT_AVAILABLE_YET`) and the hand-off, which any engine with a running node
has:

| Operation | Args | Result |
|---|---|---|
| `node.pause` | – | `NodeStatus` + `{was_running}`: the node stopped cleanly and stays stopped |
| `node.resume` | – | `NodeStatus`: the pause ends and the node starts as `node.start` starts it |
| `mail.check` | `{budget_ms?}` | `{custody: "on" \| "off", started_node, completed, new_messages, elapsed_ms, names}`: `names`, the friends it asked, by your names for them |
| `network.path` | `{type: "wifi" \| "wired" \| "cellular" \| "other" \| "offline" \| "unknown"}` | `{path, changed}`: the kind of network the device uses; at every report the node looks at the device's networks again (section 6) |
| `messages.handoff` | `{budget_ms?}` | `{handed, left, delivered, holders, custody, completed, elapsed_ms}`: what waits goes to friends who hold mail now (section 3; API.md "Hand-off") |

What the app shows about friends who carry mail comes from API.md's fields:
a message of yours a friend holds has `path_kind` `friend` (or `handoff`)
and `via_name`, that friend's name ("Held by Max"; the same on its `receipt`
and `state` events; the message's state is `sent` while the friend holds
it), with `via_friend`, false unless that friend is one you verified and
have not blocked (the app then marks the name "not your friend", and reads
a missing `via_friend` as false; the same pair on a group message names the
member that passed it on); a group message of yours has `held_by` on the
receipt of a member who is away; a member's group message has `path_kind`;
`NetworkStatus.carry.
friends_carry_mine.names` names the friends a mail check asks ("Asking Max
and Neighbour"); and `NetworkStatus.tor.percent` is Tor's start percentage
(release builds too).

`NodeStatus` gains `embedded: true`, `paused`, and `state` `paused` or
`mail_check`. While paused, `node.start` is refused (the detail starts
with `PAUSED`). A send whose turn comes while paused, or while Lock v2
holds the profile, is held back: it stays `sending` with nothing dialled,
and goes when `node.resume` starts the node again (or at the unlock).
Meanwhile it is kept as a not-sent row of the history, as is every send
that has not gone when `node.pause` returns: iOS may end the suspended app
at any time, and the next launch then shows the message as not sent, with
its text and Send again, instead of losing it. The send itself shows
meanwhile (one bubble); once it goes, the row goes.
`node.stop` stops the node in process (never a
signal: its pid is the app's own).

## 3. The app's lifecycle

1. **Launch.** Set `RAVEN_DATA_DIR` (section 4) before the first
   `raven_call`. When the app says Raven is asleep (Lock v2, its gate
   live), call `lock.now` first: with the node not started yet the lock is
   held in the process, so nothing below loads a key and `node.start`
   starts the node locked. `lock.unlock` after Face ID opens it; with the
   node not started yet (the app starts none while asleep), the unlock
   starts it first. Then
   `profile.state`, and `identity.create` for a new profile. Start an
   `NWPathMonitor` and call `network.path` with the current kind of network
   before the node starts (with Tor on Wi-Fi only, a node started on mobile
   data would start Tor before it was told), then `node.start` (or
   `node.resume` after a pause), and `network.path` again at every path
   update, also one that keeps the kind (section 6: Tor on Wi-Fi only,
   network changes).
2. **To the background** (`sceneDidEnterBackground`): inside
   `beginBackgroundTask`, first let a send still `sending` end, and unless
   the lock came down and Raven sleeps, wait for a quick return: both
   together for up to 15 s, never into the last 15 s iOS gives. A return
   meanwhile keeps the node (and Tor's circuits) running: no hand off, no
   pause. Then `messages.handoff {"budget_ms": 5000}` when
   a message of yours waits (it leaves sealed copies with friends who hold
   mail, so they keep trying while the phone sleeps; it returns within its
   budget), then `node.pause`. A send the pause still meets is held back,
   not failed (section 2). The pause closes the listeners, sends the p2p
   host's goodbyes, ends Tor's circuits and its helper, saves what learning
   saw, and flushes the security ledger: about a second, eight at most. The
   node holds no socket while the app is suspended.
3. **Back to the foreground** (`sceneWillEnterForeground`): `network.path`
   with the kind of network now (so Tor on Wi-Fi only holds on mobile data
   from the start), then `node.resume`.
   The node listens on the profile's own port again (the one it picked), so
   friends' saved addresses still work; Tor's guard and directory caches
   are in the profile, so it is ready again in seconds, and an onion dial
   meanwhile waits for it (up to 8 s). Call `messages.retry` for what waits
   at once and again when `NetworkStatus.tor.phase` turns `ready`. A
   `mail.check` in the front takes a short budget (the app gives 5000 ms),
   and nothing else waits for the check. On the running node only its wait
   is bounded: the node's dials keep their own deadlines, so a fetch that
   takes longer than the check (a fresh Tor rendezvous) goes on, and what
   it brings shows through `events.poll` after the check returned.
4. **Background refresh** (`BGAppRefreshTask`, about 30 s): call
   `mail.check {"budget_ms": 25000}` off the main thread, then
   `setTaskCompleted(success:)` and schedule the next request. It returns
   within its budget whatever the network does (every custody dial is cut
   at the budget, and the small node it started is stopped with a few
   seconds to spare). `new_messages` says how many arrived: show a local
   notification that names nobody and quotes nothing: "New message in
   Raven" (owner decision 2026-10-30; the app shows it); the text is read
   when the app opens.
5. **Events** (`events.poll`) only while a window is visible, as on the
   desktop.

`mail.check` on a paused node does not resume it: it starts a small node
for the check (IPC, the outbox worker and the custody fetcher; no listener,
no Tor, no p2p host, no radio), waits for one full fetch pass over the
friends who hold mail, and stops it. That pass asks every one of them,
whatever the schedule the app's running node left (the app's process
outlives many refreshes, and its clock stands still while the phone
sleeps). On a running node it asks for a fetch
pass now and waits for it, within the budget; a send, a start, a pause or a
resume meanwhile waits for nothing. On a running full node only that wait
is bounded: its dials keep their own deadlines (80 s for a custody dial
over Tor, 45 s for any other), `completed` and `new_messages` say what the
pass did within the budget, and what it brings later shows through
`events.poll`. A small node's dials (the one a check starts, or the
background node of `node.pause {"nearby": "keep"}`) are still cut at the
budget. It is refused while the profile is locked or being erased.

## 4. Where the profile lives

- `RAVEN_DATA_DIR` = `Library/Application Support/Raven` in the app's
  container (create it first). Not `Documents` (visible in the Files app),
  not `Caches` or `tmp` (iOS deletes them). The default `~/.raven` would be
  the container's root, which an app may not write.
- Exclude the folder from backups (`URLResourceValues.isExcludedFromBackup`):
  the keys never leave the device (section 5), so a backup restored
  elsewhere could not open the sealed files anyway, and the folder's
  metadata has no business in a backup.
- File protection: keep the default
  `completeUntilFirstUserAuthentication`. `complete` would make the stores
  unreadable while the phone is locked, which is exactly when a background
  refresh runs.
- **Bound to its place in the container.** A profile's keychain accounts
  and the AADs of its sealed files are derived from the profile folder's
  path (so a copy elsewhere opens nothing). iOS moves an app's container to
  a new path when the app is reinstalled or updated, which would have made
  every profile unreadable after an update. On iOS the binding is therefore
  the path below the container (`raven_core::paths::profile_binding_path`:
  `ios-app-container/Library/Application Support/Raven`), which stays the
  same; desktops keep the canonical absolute path, unchanged.
- The node's log is `raven-node-service.log` in the profile (0600, started
  afresh past 1 MiB), as for a node the CLI starts: states, counts and short
  tags, never an address, a key or a message.

## 5. Keys: the iOS Keychain

**macOS today** uses the login keychain, the legacy file-based keychain:
the add-only creates of the identity seed and the chat-history key go
through `SecKeychainAddGenericPassword` (the `SecKeychain` API, macOS only),
and every other read, write and delete through `SecItem*` without
`kSecUseDataProtectionKeychain`, which on macOS also reaches the legacy
keychain (with its per-program access lists and dialogs). Neither exists on
iOS.

**iOS** (`raven_core::apple_keychain`) uses the data-protection keychain,
in the app's own access group. Every item Raven adds there is:

- `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`: readable while the
  phone is locked once it was unlocked after a restart (a background refresh
  needs that), never in a backup restored to another device;
- `kSecAttrSynchronizable = false`: never in iCloud Keychain.

An update changes the value only, so an item keeps that protection. The
items are the same as on macOS (service, then account derived from the
profile folder): `app.raven.node.identity` (the identity seed, add-only),
`app.raven.node.atsam-indexed-session` (session secrets),
`app.raven.node.prekey-lifecycle` (prekey state),
`app.raven.node.chat-history.v1` (K_hist, add-only; it also wraps the
privacy pack's at-rest key). The identity's backend marker is
`ios-keychain`. `raven erase`'s code deletes them on iOS too.

A Raven passphrase (Lock v2, its gate `lock_v2`) works on iOS as on
macOS: `lock.set_passphrase` moves every key above into the passphrase
vault (`keystore.vault`) and deletes the keychain items; the identity's
marker becomes `passphrase-vault`, and a profile with one always starts
locked (no passphrase file on a phone). `lock.remove_passphrase` writes
the items back with the protection above and the marker `ios-keychain`.
Only errSecItemNotFound (-25300) counts as an absent item: any other
status fails the move, and an interrupted set or remove is finished by
either op (the same code as on macOS, `raven_passphrase`). What opens the
vault is the app's to keep (owner decision 2026-10-31): a random unlock
secret nobody types, 32 bytes from `SecRandomCopyBytes` given to the
engine as base64url without padding (43 characters, within the rules of
`check_new`), in one Keychain item of the app's own (never an
`app.raven.node.*` service) with `kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly`
and `.userPresence` (Face ID, Touch ID or the passcode; not
`.biometryCurrentSet`, which a new face would make unusable for good). It
is never in a file, a log or a backup. If the person turns the phone's
passcode off, iOS deletes that item and Raven's keys can no longer be
opened on this phone: the app's enabling sheet says so.

Before the first unlock after a restart every keychain read fails
(`errSecInteractionNotAllowed`, -25308): the node does not start and the
engine says the keys are not available yet. iOS runs no background refresh
before that first unlock anyway.

The keychain path ran in the iOS Simulator (section 10); it needs the
app's keychain entitlements (its access group), and it has not run on a
device yet.

## 6. Tor in the app

With `tor-embedded`, Tor runs in the node's process: the code of
`raven-tor-helper` (`src/onion/arti.rs`, shared by the program and the
in-process helper) on a thread and a two-worker runtime of its own, speaking
the same protocol to the node over in-memory pipes instead of stdin and
stdout. Everything else is unchanged:

- the same onion identity: Arti keeps the onion service's key under
  `<profile>/tor/` (0700), and the node signs and publishes the same
  binding;
- the same self-check: Tor's own client reaches the onion service as a
  friend would, before the node calls it reachable;
- the same token-checked streams between the node and Tor on 127.0.0.1
  (loopback inside the app: no Local Network prompt);
- the same supervisor: watchdogs, restarts with backoff, a restart on a
  network change; every life gets fresh pipes and a fresh runtime, and
  ending a life drops that runtime with every circuit and socket.

When the Tor network requires a protocol this Arti lacks (a fresh consensus
lists it as *required*; Arti #1932), upstream Arti calls
`std::process::exit(1)`, which in the app would end the app. Raven carries a
small patch of `arti-client` 0.47.0 (owner decision 2026-10-30;
`node/third_party/arti-client-0.47.0-raven`, `RAVEN_DELTA.md`, wired through
`[patch.crates-io]` like the `saturating-time` fix): the helper is told
instead, that Tor life ends, and the node keeps Tor off for the rest of its
run: "Tor: off: this version is too old for the Tor network; update Raven"
(`NetworkStatus.tor.phase` `too_old`). The desktop helper process does the
same (it says so and exits; the node keeps Tor off). A cached consensus that
says so stops Tor at start the same way.

What a separate process gave and the app loses: a panic in Arti is caught
(that life ends and the supervisor starts another), but a Tor thread that
spins (Arti #2726) can be left behind, not killed.

**Mobile data** (owner decision 2026-10-30): Tor runs on Wi-Fi and on mobile
data by default. The setting `tor_wifi_only` (`network.set`, kept in
`node_policy.json`, shown as `NetworkStatus.tor_wifi_only`) keeps it off on
mobile data. It is the API's one name: the app's switch "Use Tor on mobile
data" is its opposite (`tor_wifi_only: !on`), and `tor_on_cellular` is
answered with `BAD_REQUEST`. The node cannot tell mobile
data from Wi-Fi on a phone, so the app reports the kind of network with
`network.path {type}` whenever `NWPathMonitor` says it changed (`cellular`
when the path uses the cellular interface, `wifi`, `wired`, `other`,
`offline`). With the setting on and the path `cellular`, no Tor helper runs
("Tor: off on mobile data", `tor.phase` `off_mobile_data`); a running one
ends within two seconds; on Wi-Fi Tor starts again.

**Network changes.** On a computer raven-node hears from the OS when its
addresses change (netwatch) and then tries again what waits, forgets what
failed on the old network, re-homes the p2p host and starts Tor over on
stale paths. An iOS app has no such channel (if-watch's SCDynamicStore is
not for apps; the live test on an iPhone saw no change reported), so there
the node reads the interfaces itself (`getifaddrs`): when it starts, every
30 s, and at once at every `network.path` report. What came and went since
the last reading goes through the same rules as on a computer (debounce,
gap, the 30 s hold before Tor starts over after a network that only went
away). The kind the app reports stands in for the default routes'
fingerprint: Wi-Fi to mobile data is a change even while both keep their
addresses, and an address that changes on the network not in use (mobile
data beside Wi-Fi) restarts nothing. So the app calls `network.path` at
every `NWPathMonitor` update, also one that keeps the kind (from one Wi-Fi
to another), and before `node.start` at a launch. The node says nothing
about addresses to the app, and logs counts only.

**A new start in the same process.** After `node.pause` the node's memory
of the last minutes (which routes of a friend failed "lately", who was seen
on this network, how long each queued message still waits) is not kept for
the next start: it was learned before the app left the front, maybe on
another network, and its ages are counted on a clock that stands still
while the phone sleeps. Every start of the embedded node (after a pause, for
a mail check) begins as a new process does: what waits is due within 5 s
and no route is left out of a send for an old failure.

**Tor's learned timings stay only where they fit.** Arti learns how long
circuits take and keeps that across starts: on a fast network a circuit in
about 1.4 s, a one-hop one in a sixth of that, counted from before the
connection to the guard is opened. Where they fit they make Tor quick: a
circuit that is slow to build is given up after a second or two and built
again. Carried to a slower network they abandoned every connection: an
iPhone that had learned on Wi-Fi reached no relay on mobile data for minutes
and no friend after that (2026-11-14), until Arti reset itself after 18 of
20 failed circuits, 7 minutes in. Dropping them at every start was tried
the same day and was worse on a good network: with Tor's first timeouts
(60 s) one slow relay held a first connection past the 25 s a send waits.
So the node asks the Tor helper to start without them
(`circuit_timeouts.json` removed) only where they may not fit: after a
network change, when the app says the iPhone is on mobile data, after a
start that stalled or a service that stayed unreachable, and when a helper
that is ready from its cache with them reaches no relay within 6 s (it then
starts over at once, without them). The node's log says where a Tor that is
ready only from its cache stands ("ready from its cache, no relay yet"),
and the line that says relays were reached says after how many seconds.

Tor stops with the node on `node.pause` (the onion service is unreachable
while the app is in the background) and is not started for a mail check.
Real Arti in process has bootstrapped and published its onion service on
macOS and in the iOS Simulator (`tor_in_process_bootstraps`, which needs
the Tor network); the automated test uses the loopback helper in process.

## 7. Bluetooth nearby on iOS (built, held)

Nearby is held on iOS (`NEARBY_PRODUCTION_ENABLED` is true on macOS only;
a debug build opens it with `RAVEN_LAB_TEST_A=1 RAVEN_LAB_NEARBY=1`, as on
Linux and Windows). Built with the engine's feature `nearby-embedded`
(`FEATURES="tor-embedded nearby-embedded"`), the radio runs in the app's
own process (raven-node `nearby/apple/inproc.rs`): the macOS helper's state
machine and CoreBluetooth glue (`nearby/apple/machine.rs` and `cb.rs`,
which `raven-nearby-helper` includes with `#[path]`) on the same kind of
serial queue, behind the macOS radio's own `HelperRadio`, over typed values
instead of lines. The bytes on the air are the helper's.

- No manager exists before the user turns nearby on, and none without
  `NSBluetoothAlwaysUsageDescription` in the app's Info.plist (radio
  `helper_unavailable`, no crash) or with Bluetooth denied or restricted
  for Raven (radio `unauthorized`, read without a prompt;
  `nearby.permission`). The managers ask iOS's own question once; the
  system's Bluetooth-off alert is not shown (the app shows its row).
- A panic in that code ends the radio, not the app; the node makes a new
  one after its back-off.
- `node.pause` stops nearby with the node (Phase A). `node.pause
  {nearby: "keep"}` (an app with the `bluetooth-central` and
  `bluetooth-peripheral` background modes, Phase B) starts a small
  background node instead: IPC, the outbox, custody and nearby, with a scan
  that names up to 32 friends at the epochs from the one before now to
  eight ahead (iOS scans for nothing else in the background).
- The app links `CoreBluetooth.framework` (and Foundation, `libobjc`).

What iOS allows in the background, and what that means for RNL1:

- A background app may advertise only with the `bluetooth-peripheral`
  background mode; its service UUIDs then move to the "overflow area",
  which only an iOS device scanning for that UUID sees, and the local name
  is dropped.
- A background app may scan only for listed service UUIDs (with
  `bluetooth-central`), with no duplicates and longer intervals; a
  discovery wakes the app for about 10 seconds.
- The app must opt in to state preservation and restoration
  (`CBCentralManagerOptionRestoreIdentifierKey`) to be relaunched for
  Bluetooth events after iOS ended it; nothing relaunches it after the user
  swipes it away.
- So two phones in their pockets find each other only when one scans
  for the other's current service UUID: RNL1's rotating per-contact tokens
  must be computable ahead (they are, from the pair's keys), and the app
  must list the UUIDs of the contacts it wants to meet, refreshed as they
  rotate. A desktop in range finds a backgrounded phone the same way.
- The Simulator has no Bluetooth: all of this needs two devices.

Background Bluetooth is the one way an iOS Raven could carry mail with no
network at all; it is also the hardest to make reliable. It comes after
the app works with the network (owner decision 2026-10-30).

## 8. How mail reaches a phone without a push server

There is no push server (owner decision): no Apple or Google service learns
who writes to whom, or when. Mail arrives in three ways:

1. **The app is open.** The node runs: friends deliver directly (LAN,
   Internet direct, p2p, Tor), and the node also collects from friends who
   hold its mail, every minute.
2. **Background refresh.** iOS wakes the app now and then (it decides when:
   from how the app is used, a few times a day at best, never after the
   user swiped the app away, nor with Background App Refresh or Low Power
   Mode off) and `mail.check` collects what friends hold.
3. **Friends hold sealed copies** (friend custody). When a friend cannot
   reach the phone, their node leaves the message, sealed end to end, with a
   mutual friend who carries for friends (`carry_for_friends`), typically a
   desktop that is always on. That friend cannot read it. The phone collects
   it the next time it is open or refreshed, and the sender's message says
   "Held by a friend" until the receipt comes back.

What this means: a phone receives quickly while Raven is open, and
otherwise when it next opens or refreshes, provided a friend holds its mail.
Between two phones with no always-on friend, a message waits on the sender's
phone until both apps are open at the same time.

### 8.1 Keep watch: what the VPN slot gives

A fourth way, Keep watch: a packet tunnel extension that carries no traffic
and stays in iOS's VPN slot, where the profile's node keeps listening while
the app is closed (8.2). The tunnel is the iPhone app's (it reads and writes
no packet); the engine's part is in builds for iOS, the profile's move in
debug builds only (8.2: on in release builds from 2026-11-28, off again
since 2026-11-29). The app's lab builds measured
there what iOS lets the tunnel's process do: how much of the time it runs
while the iPhone is locked, how much memory it may take, what the battery
does.

Before the node moved in, Tor was measured there alone. Debug builds of the
engine with Tor in process have one more C function for it,
`raven_watch_probe` (raven-client `src/watch_probe.rs`, raven-node
`src/onion/watch_probe.rs`). It runs the same in-process Tor helper as the
app's node (section 6) with one onion service that is a throwaway: its key
is made in a state folder of its own, nobody is told its address, and the
function opens no profile, reads no key of Raven and starts no node. By the
wall clock, which goes on while the iPhone sleeps, it reaches its own
service as a friend would, and it counts: lives, checks and how many
reached, how long a check took in running time and on the wall clock,
descriptor upload rounds. It ends a Tor life that is not ready within three
minutes of running time, or whose checks missed four times in a row, and
starts another. Its answer holds numbers and the helper's fixed words,
never an address. Release builds, and builds without Tor in process, answer
that it is not there.

### 8.2 Keep watch with the node (debug builds; off in release builds since 2026-11-29)

With Keep watch on, the profile's one node runs in the tunnel's process all
the time, and the app is its client, as a desktop app is the client of the
`raven-node` program. With Keep watch off nothing changes: the node runs in
the app and pauses in the background (section 3).

```text
 Raven app ── raven_call ──► engine (RAVEN_NODE_MODE=external, no node)
                                │  IPC over the profile's socket file
                                ▼
 RavenWatch tunnel ── raven_call ──► engine ──► raven-node (embedded,
                                     RAVEN_NODE_SERVES_SOCKET=1): Tor in
                                     process, listeners, outbox, mail friends
 the profile: in the app group's folder, which both programs open
```

What the engine does for it:

- **The tunnel's engine** runs as the app's does today (embedded), with
  `RAVEN_NODE_SERVES_SOCKET=1`: its node answers in process and on the
  profile's socket file. It binds the file after the instance lock, as the
  program does: a file left by a node that ended is replaced, a live one
  never; if the path goes while the node runs, it is bound again within a
  second. Its log says "listening in process and on the profile's socket
  file", never the path.
- **The app's engine** runs with `RAVEN_NODE_MODE=external`: no node in its
  process. It reaches the tunnel's node over the socket file (`NodeStatus`
  has the tunnel's `pid` and no `embedded`), and it starts and stops no
  node. `node.start` finds the tunnel's node when it runs; when none runs it
  answers `NODE_NOT_RUNNING` ("Raven is waiting for Keep watch. ...") and
  the app asks the tunnel to start it. `node.stop` leaves it running
  (`stop: "managed"`), or says that none runs (`stop: "not_running"`, with
  Keep watch's note). The CLI's own starts inside that engine (a send's, a
  retry's) follow the same rule: they use the tunnel's node while it runs
  and refuse in Keep watch's words while it does not; they never start a
  program, remove the socket file or try its lock. A message written while
  the tunnel's node does not run waits (Sending, kept as not sent should
  the app end) and goes when that node runs again, at the engine's next
  look. `mail.check` answers `NOT_AVAILABLE_YET` there: the tunnel's node
  fetches its own mail.
- **The app in the background.** `node.pause` in the app's engine leaves
  the tunnel's node running and pauses only that engine, for the iOS rule
  below (`0xdead10cc`), within one budget (`budget_ms`, 6000 by default,
  at most 20000; the app calls it with at least 10 s of its background
  time left; its first look at the tunnel's node takes 0.1 s at least).
  Until `node.resume`: no watcher runs (a beat under way ends first) and
  no pictures pass starts; a message to a friend written or due meanwhile
  waits (Sending, kept as not sent while the budget lets it be written:
  see below), behind the friend's older ones; a
  send under way that is still looking at the friend (its questions go
  over the socket file only) holds nothing, and then waits inside the
  CLI's send before its next store work; `node.start` is refused
  (`NODE_NOT_RUNNING`, "Raven is in the background. ...") and a typing
  warm-up is skipped (`paused`). The sends past that point, the pictures
  pass and the calls already under way (every call but the pause itself
  and those that open no file of the profile: `app.info`, `events.poll`,
  `events.wait`, `verify.word_hint`; the resume counts) get the rest of
  the budget to end. A message not yet kept on disk is kept then, with
  every lock wait of that step ending with the budget too: a history lock
  the tunnel's node still holds fails the keep at that moment instead of
  after its own 10 s. The engine's own short history work during the
  pause (a message taken in, and the look at the history before it; a
  held message kept; a keeping row taken out; a message that ended unsent
  kept as Not sent) waits for no lock past half a second before the
  budget ends and takes none after that moment, a free one neither: iOS
  may suspend the app as soon as the pause answered. Past it that work
  does not start: a message asked for then is refused (`NODE_NOT_RUNNING`,
  as `node.start`), and what could not be kept is kept at the watcher's
  next looks after the resume, each keep waiting for the history only a
  moment (an app ended before that has lost such a message, or no longer
  shows one that ended unsent), and not one whose send is writing the
  message's own row by then (a keeping row beside it would show as Not
  sent beside the message). A send that ends once the pause holds
  does not read the history again until the resume, and the watcher's
  look and a send's last look wait for no lock long, so that a pause that
  comes during them does not wait for them past its budget. Not bounded so: a send already past its look (its message's
  own row, the CLI's history write, its sessions), which the pause waits
  for within its budget and names in its `note`, and a wait that began
  before the pause. A row written for nothing that
  cannot be taken out then (a keeping row its send no longer needs) is
  left out of every chat and of every send's binding at once, and goes
  once the pause is over (at a send's end, if the history's lock is free,
  or at the watcher's next look), not left as Not sent beside the message
  (an app ended before that still shows it at its next start). A resume
  or a newer pause, numbered or not, ends the waits and the keep step; a
  newer pause with a shorter budget than an older one's time left may
  answer while the older one's step still runs, and says work was under
  way (the app always asks the same budget). A wait inside the engine
  (for the profile while another call opens it) is not cut short; that is
  rare. A send whose look at the friend the pause came into
  looks again after the resume (at most three looks): what it saw may be
  hours old or from another network. A send about to look while the pause
  holds waits first, so no look is made in the background for nothing.
  Each look reads again whether the message can be queued (a session may
  have ended meanwhile); the routes it tries are those it began with.
  A group message is handed to the tunnel's node as always (it sends the
  parked copies). The pause answers `was_running` (the tunnel's node ran,
  as it answered first), `nearby: "stopped"` (the app has no background
  node of its own) and a `note` when work was still under way at the end
  of the budget (a message being sent, or other work). `node.resume` ends
  the pause (a pause still waiting stops waiting, as it does for a newer
  pause), lets the waiting and held sends go in the order they were
  written (no poll is needed) and looks for the tunnel's node as
  `node.start` does. Both take `seq`, the app's count of its trips to the
  background and back, since the engine runs calls side by side: a pause
  or a resume whose `seq` is not above the last one's came late, changes
  nothing and answers `stale: true` (the first `seq` counts, whatever it
  is). The app takes the number right as it makes the call, after its last
  look at whether it is in front.
  `network.path` sets the app engine's own kind of network: a typing
  warm-up asks it, and is off on mobile data unless turned on, as with the
  embedded node. The tunnel's node is told nothing yet.
- **The socket file.** A profile in an app group's folder
  (`…/Containers/Shared/AppGroup/<UUID>/…`) has its socket in the group's
  own folder, the one place both programs reach, as
  `rn-<10 hex digits>.sock` (on a device the whole path is 102 of the 103
  bytes `sun_path` takes); the instance lock lies beside it. Only the
  programs of the group can open that folder: the sandbox keeps everyone
  else out (every app runs as the same user on iOS, so the peer check says
  nothing there). The errors and log lines about the socket name no
  folder: the app's engine says "the profile's socket file", and the node's
  errors for the file it serves name none. In the iOS Simulator the group's folder is too long
  for `sun_path` (its path holds the Mac's home folder and two UUIDs), so
  the socket falls back to `/tmp/raven-<uid>/` as on other systems: Keep
  watch is tried on devices only.
- **Keys.** With `RAVEN_KEYCHAIN_ACCESS_GROUP` set to the app group's
  identifier (both programs have the group in their entitlements), every
  item is added to that access group and looked for there only, so the
  tunnel opens the keys the app made. Without it, as before, the program's
  own default group. An item the program keeps outside the shared group
  (one made before the group was set) is never made again inside it: the
  add is refused as a duplicate, since a second key beside the first would
  leave a chat history unread. That rule is for the keys that are only
  ever added (the identity's seed, the chat history's key); a value that
  is set (the passphrase, the sessions' and the prekeys' secrets) is
  written in the group and read from there. The tunnel cannot read the app's items outside the
  group at all: moving them is the profile move (below), before the
  tunnel opens such a profile.
- **The profile's move** (the op `profile.move`, and `raven_profile_move`
  for a step at the app's launch, before its first `raven_call`; raven-core
  `profile_move`): the profile's folder into the same place below the app
  group's folder (it binds alike there, section 4), its keychain items into
  the shared access group, the old copy kept until `finish`, and the way
  back (`back`), each step run again after a stop. An engine chooses its
  mode once per process, so the app moves the profile, or takes it back, at
  a launch. Debug builds for iOS have it, unless `RAVEN_LAB_KEEP_WATCH=0`
  closes it; release builds do not (`KEEP_WATCH_PRODUCTION_ENABLED =
  false`: on from 2026-11-28, off again since 2026-11-29 by the owner's
  decision, as the store version ships without Keep watch for now). While
  it is closed `move` answers `NOT_AVAILABLE_YET` with `KEEP_WATCH_HOLD`,
  and `state`, `finish`, `undo`, `back` and `look` still run, so a closed
  gate never keeps a moved profile from coming home. Every build that is
  not for iOS answers `NOT_AVAILABLE_YET` to every step. No security
  notice can hold it: it has no feature id (one notice names at most 64
  ids, and the registry has 64). A profile with a Raven passphrase
  is not moved yet. The engine has no erase of its own (`privacy.erase` is
  the CLI's): nothing here erases a moved profile, or the items it left
  outside the group before `finish`.

The iPhone app's lab builds (debug) ran this on two iPhones: the tunnel's
node on a profile in the group's folder and the app as its client (section
10), and trial profiles moved into the group's folder and back. No release
build has run it on a device yet. The tunnel's notice when a message comes and
the Keep watch page are the app's. The send notes of the
app's engine go into the profile's service log beside the tunnel's lines,
as `raven-client send: contact #tag (the app's tag), ...` (its tags are its
own, not the tunnel's; the file is opened for each note, so the app holds
nothing open there; each line of either program goes in one write, so no
line falls into another). Two iOS rules shape it. iOS ends an app that is suspended while
it holds a lock on a file in a shared folder (`0xdead10cc`): the app must
hold no store or lock open there when it leaves the screen (the engine's
reads and sends take theirs for the moment of the operation, and the pause
above ends the rest within its budget). A send whose message dial is
under way keeps its session store open across the dial (an SQLite store
in write ahead mode, which holds a shared lock on its memory file while
it is open); the pause waits for such a send to end, and whether iOS
counts that lock at a suspension is to be seen on a device. And Apple writes that a packet tunnel is for a VPN's
traffic (TN3120), so running Raven's node there is a known risk at review
(section 11).

The engine's part is tested on macOS with two processes on one profile
(`the_app_is_a_client_of_the_node_keep_watch_runs`,
`the_cli_starts_nothing_in_an_app_keep_watch_runs`,
`the_apps_pause_keeps_to_its_budget_beside_a_slow_send`; the lab switch
`RAVEN_LAB_NODE_ELSEWHERE=1`, debug builds only, stands in for `external`).

## 9. Building and testing

```sh
# The XCFramework (needs Xcode with its license accepted, and the two targets):
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
node/scripts/ios/build_xcframework.sh          # release, Tor in process
PROFILE=debug node/scripts/ios/build_xcframework.sh
```

`node/scripts/ios/simulator_smoke.sh` then links the simulator slice into a
small C program (`smoke/raven_smoke.c`) and runs it in the booted
simulator (section 10). The build script stops with what to do when Xcode,
its license, the iOS SDK or a Rust target is missing. It builds the static library only (`cargo rustc
--crate-type staticlib`) and packages `RavenClient.xcframework`
(`ios-arm64` and `ios-arm64-simulator`) with `raven_client.h` and a module
map (`import RavenClient`). A release build keeps no build-machine path
in the library: as the macOS and Windows packages do, it rewrites the home
folder, the checkout, the target folder, `CARGO_HOME` and `RUSTUP_HOME` in
panic locations and C file names (`--remap-path-prefix`,
`-ffile-prefix-map`), and stops if `strings -a` of a slice still finds a
`/Users/` path (`RAVEN_REMAP_PATHS=0|1` overrides; debug builds keep their
paths for the debugger).

C code built for iOS with Xcode's clang (all build): `ring` and `aws-lc-sys`
(rustls and QUIC for the p2p host), `libsqlite3-sys` (Raven's SQLite),
`zstd-sys` and `liblzma-sys` (Arti's directory compression). Nothing else in
the tree needs the SDK.

Tests on macOS (`node/`, with the file-backed stores):

```sh
export RAVEN_IDENTITY_BACKEND=locked-file RAVEN_SESSION_BACKEND=locked-file \
  RAVEN_PREKEY_BACKEND=locked-file RAVEN_CHAT_HISTORY_BACKEND=locked-file \
  RAVEN_ALLOW_EPHEMERAL_DATA_DIR=1
cargo test -p raven-client --features tor-embedded --test embedded
cargo test -p raven-client --features tor-embedded --test embedded -- --ignored tor_in_process_bootstraps
```

`embedded_engines_end_to_end` runs three engines (this process and two
copies of the test binary), each with its node in process and no
`raven-node` program to find: friends verified by their words, a message
each way with its signed receipt, Tor in process ready (loopback helper),
`node.pause` (listener closed, a start refused, the next message left with
the third friend), `mail.check` collecting it within its budget while the
node stays paused, `node.resume`, and a direct delivery again.

## 10. What has run where

| | macOS | iOS Simulator (iOS 27.2) | iPhone / iPad |
|---|---|---|---|
| Embedded node, in-process IPC, `node.pause` / `node.resume` / `mail.check` | `embedded_engines_end_to_end` | the same test, its three engines in three simulator processes | not yet |
| `mail.check` on a running node bounds only its wait: the node's fetch from a slow mail friend goes on | `a_mail_check_cuts_no_dial_of_the_running_node` | not yet | not yet |
| `mail.check` on a paused node asks every mail friend, also one the running node would ask only minutes later | `a_paused_mail_check_asks_a_mail_friend_the_running_node_put_off` | not yet | not yet |
| Tor in process, loopback helper | in that test | in that test | not yet |
| Tor in process, real Arti (bootstrap, onion service publishing) | `tor_in_process_bootstraps` | the same test | not yet |
| Tor off when the Tor network finds it too old (patched Arti told instead of exiting), Tor on Wi-Fi only | `onion::tests`, the end-to-end test (`network.path`) | the end-to-end test, `simulator_smoke.sh` | not yet |
| `messages.handoff`, `via_name`, `held_by`, mail check `names` | `net_handoff` (three `raven-node` programs), `net_custody`, the end-to-end test (`names`) | – | not yet |
| iOS Keychain backend (add-only, read, update, `cku` protection, not synchronized, account listing, identity marker `ios-keychain`) | – | `apple_keychain::tests` | not yet |
| Container-relative profile binding | – | `paths::tests` | not yet |
| Raven passphrase: the switch to the vault and back (a keychain in memory) | `raven_passphrase::tests` | the same tests (not run yet) | not yet |
| Raven passphrase against the data-protection keychain (`cku` back after a remove, marker `ios-keychain`) | – | `on_ios_the_keys_move_between_the_keychain_and_the_vault` (not run yet) | not yet |
| Lock v2 held while the embedded node is stopped (`lock.now`, then a locked start) | `lock_v2_embedded` | not yet | not yet |
| Keep watch: an app's engine as the client of the node another process runs (the socket file served beside in process and bound again, a start refused in Keep watch's words, a stop left, a send that waits for that node) | `the_app_is_a_client_of_the_node_keep_watch_runs` | not yet | the iPhone app's lab build on two iPhones (iOS 26 and 27), 2026-11-20: the app as the client showed the messages that came while it was closed and sent 3 (delivered) |
| Keep watch: the app's pause and resume beside that node (its sends held, its watcher ended), its own `network.path`, the CLI's own starts in its engine (none starts a program or touches the socket file) | `the_app_is_a_client_of_the_node_keep_watch_runs`, `the_cli_starts_nothing_in_an_app_keep_watch_runs` | not yet | not yet |
| Keep watch: the node in the tunnel with the app closed or suspended | – | – | the same lab build, 2026-11-20: Tor ready in 16 to 26 s, the tunnel at 11 to 12 MB of its 50 MB, 10 of 10 messages came with the app closed and 10 of 10 with it suspended |
| Keep watch: the socket in an app group's folder, the shared keychain access group | `ipc::tests::an_app_groups_profile_has_its_socket_in_the_groups_folder`, `apple_keychain::access_group_tests` (the rules; the iOS code is compiled for iOS and checked there) | not yet | the same lab build: one socket file across the app's and the tunnel's sandboxes, and the tunnel opened the keys the app made |
| `RavenClient.xcframework` (release) linked by Xcode's clang into a C program: new identity in the Keychain, node started, paused, mail check, resumed, stopped | – | `simulator_smoke.sh` | not yet |
| netwatch reading the interfaces itself, the app's `network.path` report read at once, a new start forgetting the last one's failures | `netwatch::tests::polled_readings_tell_what_came_and_went`, `the_apps_report_is_read_at_once_and_a_new_kind_is_a_route_move`, `outbox::tests::a_new_life_is_taken_once_by_the_next_worker` (injected readings: the iOS branch itself is compiled for iOS only) | not yet | not yet |
| Local Network permission, background refresh, file protection, App Store signing | – | – | not yet |
| Bluetooth nearby | – | no Bluetooth | not built |

How the simulator runs were made: test binaries built for
`aarch64-apple-ios-sim` and started with `xcrun simctl spawn`, each with
the keychain entitlements Xcode gives a simulator build (an
`__entitlements` section, ad-hoc signed); without them every keychain call
answers -34018 (missing entitlement), which is also why the file-backed lab
stores refuse to start there (they require a keychain proven empty). On a
device the app's own entitlements play that part.

Notes from the build: the library is about 160 MB per slice before the app
links it (the linker keeps what is used). Rust's standard library carries
LLVM bitcode newer than Xcode's LLVM reads; the linker ignores it, but
`nm` needs `--no-llvm-bc`.

## 11. iOS limits and decisions for the owner

Limits found while preparing the build:

- **No helper processes**: hence the embedded node and Tor in process; the
  nearby helper has no iOS form yet (section 7).
- **Local Network permission** (iOS 14+): the first LAN connect or listen
  asks the user; the app needs `NSLocalNetworkUsageDescription`. Without
  it LAN dials fail at once ("No route to host"), which Raven already
  explains (as on macOS 15). UDP broadcast and multicast (the LAN beacon,
  UPnP's discovery) also need Apple's multicast entitlement
  (`com.apple.developer.networking.multicast`), granted on request.
- **Interfaces**: `getifaddrs` works on iOS; Raven already skips `utun*`
  (VPN), `awdl*` and `llw*` (peer-to-peer Wi-Fi). Cellular is `pdp_ip*`:
  a phone on cellular is behind the carrier's NAT, so friends reach it
  only through a relay, Tor or a friend's custody.
- **Background**: no listening while suspended; background refresh is
  rare and at iOS's discretion; force-quit stops it until the next open.
- **Memory**: a background task gets less memory than a foreground app;
  the mail check's node runs no listener, Tor or p2p host for that reason.

Open decisions:

1. **App Store and the AGPL.** Raven is AGPL-3.0-or-later; the App Store's
   terms add restrictions the GPL family does not allow, which has kept GPL
   apps off the store before. Distribution (App Store, TestFlight, or
   another way) needs a decision and possibly a licence exception for the
   app.
2. **The iOS profile binding** (section 4) changes what an iOS profile's
   keys and sealed files are bound to; a review of it before the first
   release.
3. **Keep watch at review** (section 8.2; the profile's move was on in
   release builds from 2026-11-28 and is off again since 2026-11-29). To
   check: App Review guideline 5.4 (VPN apps), and Apple writes that a
   packet tunnel is for a VPN's traffic (TN3120), while Keep watch runs
   Raven's node there and carries no traffic. The store version ships
   without Keep watch for now (the owner's decision of 2026-11-29); when it
   comes, TestFlight first.

Decided (2026-10-30): Arti's `exit(1)` is patched into "Tor off ...
update Raven" (section 6); Tor runs on mobile data by default, with the
setting Tor on Wi-Fi only (section 6); Bluetooth on iOS comes after the app
works on the network (section 7); the notification says "New message in
Raven" and names nobody (the app shows it).
