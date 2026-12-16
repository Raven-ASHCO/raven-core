# Changelog

What changed in each version of Raven core, for the people who use it. Raven is a pre-release:
nothing here has had an independent security review, and there are no downloads yet. The
[README](README.md) says what release builds have and what stays in the lab.

## Next version (not released yet)

Most of the changes below come from our own security review of November 2026. It is not an
independent review.

### Privacy on this computer

- In a sealed profile, the app channel's queue and its pairing records are now sealed like the rest
  of the profile: a copy of the disk no longer shows which friend's device an app record or a pairing
  attempt was for.
- `raven erase` now overwrites the Tor helper's onion service keys and its introduction point keys,
  and removes the helper's whole folder. It also removes the friend relay's lock, so the profile
  folder goes too. On Linux it names the system journal among the places it cannot reach.
- The Linux user service writes its lines to the profile's capped log, which erase removes, not to
  the system journal.
- Raven refuses a profile folder that another account owns.
- The node's log writes control characters as escapes, so a text from a peer cannot start a line
  that looks like Raven wrote it, or change your terminal.

### Other accounts on the same computer

- The node's local control endpoint can no longer be taken first by another account. For a long
  data folder it now lives in a folder of your user alone (on macOS your own temporary folder, on
  Linux `$XDG_RUNTIME_DIR`), and on Windows the pipe's name holds a random token of the profile.
- raven-node and its Tor helper now prove themselves to each other on every stream. On macOS and
  Linux they share a private socket pair that no other program gets. On Windows the helper's port
  holds a bounded number of connections.
- A release build no longer seals text for another program of your user (the SealUnderSession
  request is lab only).
- On a Mac, raven-node starts the Bluetooth helper only when its signature checks out as Raven's
  nearby helper. The helper runs with the hardened runtime and an empty environment, and what it may
  report is bounded.
- The Windows installers give the program folder an access list of its own. The Linux relay
  installer checks the relay folder as the relay account and refuses a planted SQLite journal.

### The network and Tor

- Raven tells your contacts a public address only after a contact or a relay saw you there. STUN
  and router answers alone no longer decide it, so someone on your network cannot make your friends
  dial an address of their choosing.
- UPnP: Raven takes the gateway answer from your default router only, bounds what it reads from it,
  and uses a mapping only at a public address a contact or relay saw.
- A stranger who has your card can no longer keep your friends out by filling your onion service
  with silent connections, and one contact cannot hold every place. The Tor helper keeps at most 64
  rendezvous circuits and closes idle ones.
- Raven remembers each contact's onion link key the first time they connect, and stops a Tor
  connection that shows another key before it sends anything about you.
- On the local network, one IPv6 host can no longer use up the places of its neighbours.

### Groups

- A blocked contact no longer takes part in your groups.
- The group store is bounded in size and shared fairly between admins and authors, and a group can
  be forgotten.
- A member who is not your friend is marked as such.

### Photos, voice messages and files (first step)

- Raven is getting ready for photos, voice messages and files. In this step every build learns the
  message that will carry them: it shows a short line ("Max sent a photo. Update Raven to see it.")
  in place of text nobody can read, and keeps the message so that a later version can open it.
  Nothing can be sent yet.
- A message you type or paste cannot start with `RVNATT/`, as it cannot start with `RVNAPP/` or
  `RVNGRP/`.

### For the apps and for people who build Raven

- Lab builds have the first version of profile pictures (debug builds with
  `RAVEN_LAB_PROFILE_PICTURES=1` beside the two photo switches): one picture a person sets, sent to
  each verified friend under a key of its own, and readable only for a verified friend. Before a
  picture is kept or handed to an app, Raven checks that it is a plain baseline JPEG with nothing
  in it but its tables, its frame and one scan (`protocol/RAVEN_ATTACHMENT_V1.md`, section 10).
  The engine has the `picture.*` operations (API.md, "Your picture"), and five terminal commands
  serve tests across computers: `raven lab picture-set`, `picture-clear`, `picture-send`,
  `pictures` and `picture-save`. A contact who is no longer a verified friend keeps no picture
  on the device: it stops showing at once, raven-node removes its bytes within seconds, and
  only the picture's own operation opens a picture. Two friends who set theirs at about the
  same time are no longer sent each other's picture twice (each took the other's first offer, made
  before its own had arrived, for a friend who had lost the picture). No released app has the screens yet.
  Release builds are unchanged: the gate is shut.
- Lab builds can send a photo between two verified friends (debug builds with
  `RAVEN_LAB_ATTACHMENTS=1` and `RAVEN_LAB_TEST_A=1`). The engine has the `attachments.*` operations
  (API.md, "Photos"), and raven-node carries the photo's sealed pieces on the links friends already
  have, in one dial right behind the photo's message (`protocol/RAVEN_ATTACHMENT_V1.md`). Release
  builds are unchanged: the gate is shut, so nothing can be sent and nothing new is on the wire.
- After an independent review of that exchange, a friend's Raven that misbehaves can no longer make
  this one push a photo again and again, fill the store of photos for everyone else, or keep it
  dialling for ever; a blocked friend is refused on a link that is already open; and a photo that
  was whole is not undone by a late answer (`docs/design/2026-11-attachments.md`, section 27).
- The same lab builds have four terminal commands for tests across computers, before any desktop
  app has photos: `raven lab attach --to FRIEND --file PATH` (a JPEG goes as a photo, anything else
  as a file), `raven lab attachments`, `raven lab attachment-ask HANDLE` and
  `raven lab attachment-save HANDLE --out PATH` (it prints the SHA-256 to compare with the
  sender's).
- For Keep watch on the iPhone (lab, in no app yet), the engine can run a profile's node in one
  program of the app and be only its client in another: with `RAVEN_NODE_SERVES_SOCKET=1` the
  node inside an engine answers on the profile's socket file too, and an engine with
  `RAVEN_NODE_MODE=external` starts and stops no node of its own (a start says Raven is waiting
  for Keep watch, a stop leaves that node running, and a message written while it does not run
  waits and goes when it runs again). A profile in the app group's folder has its socket there,
  and `RAVEN_KEYCHAIN_ACCESS_GROUP` puts its keys in the keychain group both programs share
  (`docs/IOS.md`, section 8.2). Nothing changes without these settings. In the client engine,
  `node.pause` pauses only the app's own work (its watcher, its sends, its pictures pass, the
  calls under way) while the tunnel's node runs on, within a budget of 6 s by default
  (`budget_ms`): a send that is still looking at the friend holds nothing and waits for the resume
  before its next store work, and looks at the friend again after it (a send about to look waits
  first); the rest gets the budget to end, and the pause's own step that keeps messages on disk
  waits for no lock past it. The app engine's other short history work during the pause (a held
  message kept, a message taken in) waits for no lock past half a second before the budget ends
  and takes none after that (`raven_core::paths::with_no_lock_after`); a message asked for then
  is refused, and what could not be kept then is kept at the watcher's next looks after the
  resume, each waiting for the history only a moment, and never beside a message's own row that
  its send is writing by then. `node.resume` ends that pause and lets the waiting
  messages go in the order they were written; both take the app's count of its trips (`seq`), so
  one that comes late changes nothing, and a resume or a newer pause, numbered or not, ends a
  pause's waits. A row written for nothing that cannot be taken out at once goes later instead of
  staying as Not sent beside the message, and until then no chat shows it and no send takes it
  for its own. A message queued here while Raven was locked on its way (Lock now during a send
  over Tor) waits in the outbox instead of being held back and sent a second time after the
  unlock. A friend's newer message no longer starts
  while an older one is held back, and a message held back by a lock made elsewhere waits for the
  unlock instead of trying again at once. `network.path`
  sets the app's own network kind (typing warm-ups stay off on mobile data unless turned on), and
  the command line's own starts inside it never start a program or touch the socket file. With
  the keychain group set, a key that is only ever added and that the program keeps outside the
  group is never made a second time inside it. The errors about the socket file, about a profile
  folder that cannot be made and about a node of another profile in the process name no folder.
  The client engine's send notes go into the profile's service log, marked as the app's, and
  every line of that log goes in one write, so no line falls into another.
- Lab builds of the engine with Tor in process have one more C function, `raven_watch_probe`: Tor
  alone with a throwaway onion service, for the iPhone app's lab tunnel to measure how much memory
  Tor takes there and whether it lives through an iPhone's sleeps (`docs/IOS.md`, section 8.1). It
  opens no profile, starts no node and says counts only. Release builds answer that it is not there.
- Next to the name of the friend who holds a message of yours, or of the group member who passed a
  message on, the engine now says whether that is a friend you verified and have not blocked
  (`via_friend`), so the apps never show anyone else as a friend.
- Release builds refuse debug assertions, which would open lab switches. Every build uses the locked
  dependency list, and our copies of outside libraries are checked against their published releases.
- A release now carries the licences of the software of other authors in its programs. The Linux
  package and the release folders hold THIRD-PARTY-LICENSES.txt beside LICENSE and NOTICE: every
  crate cargo compiles in, the Rust standard library and SQLite, each with its licence text
  (`scripts/release/third_party_licences.py`). A release is not made when a crate has no licence
  text, or when a program holds a crate the file does not name. Releases before this one carried
  LICENSE and NOTICE only (the release folder of `build_unsigned.sh` not even those).
- The engine keeps one small number for each friend, which an app sets (`contacts.set_looks`) so
  that the drawing it shows for a friend who has no picture stays the same when other friends come
  and go. The number stays on this device, beside the pins, and is never sent (API.md, "Looks").
  The friend that `contacts.set_routes` answers now has what every other answer of a friend has:
  their presence, the pin and the deleted mark of the chat, and the look.

### Tor and mail friends

- When Tor becomes usable (Raven started, the network changed, the computer woke, the iPhone app
  opened), Raven asks your mail friends for held mail at once. Before, mail held by a friend that
  only Tor reaches could wait a minute, or up to 30 minutes after the last check there.
- On the iPhone, the short mail check when the app opens no longer cuts the node's own fetch: mail
  that needs a new Tor connection arrives when that fetch ends, not a minute or more later.
- When Raven pauses or stops while a mail check still waits for a mail friend that does not answer
  (the iPhone app pausing it, for one), the stop now ends that wait and the engine stops cleanly.
  Before, the wait went on after the stop and failed inside the engine (a panic the engine caught;
  a build that ends the program on a panic would have closed the app). The stop is not taken for
  the friend's failure: the next start asks again at once, and a send, photo, update notice or
  session renewal that the stop cut short is tried again without an extra wait.
- A message left with a mail friend is no longer taken for one that never left this computer when
  the friend took it but no answer came back (the connection closed or broke first, or the answer
  came too late): the friend may hold it. The next try leaves it with the friend again, and if she
  kept it, her answer says so. Before, cancelling it did not say the contact may have it anyway,
  and when its time ran out Raven said it never left this computer.
- A try over Bluetooth nearby, peer-to-peer, the Internet directly or Tor now counts what comes
  before the connection against its own time (40 seconds, over Tor 75): its look in the contact
  book, a Bluetooth try's wait for its link and a peer-to-peer try's address lookups. Before, that
  time began only after them, so Raven's outer limit (45 seconds, over Tor 80) could end the try
  first and lose what it knew: a message the contact or a mail friend had already taken waited for
  the next try, and one a friend had not got was taken for one she may hold.
- A message whose first try failed is no longer said to have never left this computer when Raven's
  stop cut a later try while it went to the contact (the iPhone app pausing the engine, for one):
  the contact may have it.
- A message whose connection to the contact broke while it was being sent (a write that ran out of
  time, a reply that could not be read, or a send that went past its time limit) is no longer taken
  for one that never left this computer: the contact may have it. `raven send` says it may already
  be on the contact's computer, not that they did not answer, and the apps no longer say a stopped
  one cannot arrive, or that sending it again is safe, also when it was raven-node's later try that
  broke, or while it waits for a new secure connection. It goes again, in the background while
  raven-node runs (else with the next send), and a copy that did arrive is not shown twice;
  `raven outbox list` and `raven outbox status` say that one which was not confirmed in time may
  have arrived. Earlier messages that went out on the same send, also on an earlier part of a long
  one, are no longer called unsent, and neither is a message the contact had read before when a
  later send hands it to the queue. Over Tor, a second try that fails before it sends anything no
  longer hides that the first one may have arrived, nor does a new connection that fails after the
  kept one took the message, nor a failed try after the contact's Raven turned one away while busy.
  A message held back behind a connection that was lost after its part of a long send went out, or
  behind a Tor try whose second try did not get through either, is no longer told as the contact's
  Raven refusing it: `raven send` says the connection was lost partway through the send, the apps
  that the contact could not be reached, and it waits to go again. When raven-node stops answering
  during a send that may have arrived, `raven send` and the terminal app say so, and `raven send`
  that the send goes on once raven-node answers again. A message that waited for a new secure
  connection and ran out of time, also when it was given up just before a new connection was made,
  or while raven-node is not running, is counted as one that will not be sent only when
  `raven outbox cancel` would have said it never left (it was never sealed for the contact, or its
  record says so); else it may have arrived.
- The iPhone's background refresh asks every mail friend, also one that had nothing just before the
  app went to the background.
- A message to a friend whose Tor connection died without notice gets a new connection after 6
  seconds instead of 12.
- A message sent the moment Raven starts (the iPhone app opening, for one) waits a few seconds for
  Tor and goes, instead of showing Waiting until the next try.
- When Raven's own onion service stays unreachable while Tor still answers (two failed self-checks
  in a row, at least 12 minutes after Tor was ready, and no friend linked in for 10 minutes), Raven
  starts Tor again: at most once in 30 minutes and four times in 6 hours. Before, it stayed
  unreachable until the network changed.
- On the iPhone, a local network connection the system refuses right after the app starts no longer
  holds a send or a mail check for up to 30 seconds. The wait stays on macOS, where a new program is
  let onto the local network only after a few seconds.
- A message whose first Tor connection is slow no longer shows Waiting while Tor is still
  connecting. A send waited 25 seconds for Tor and then put the message in the queue, although the
  connection often stood a few seconds later (after the iPhone app had just opened, for one). It
  now waits 40 seconds. A friend who is away is still found out sooner: Tor itself says so after 7
  to 19 seconds.
- In the apps, several messages written quickly to one friend over Tor no longer wait for each
  other's answer. Each one goes as soon as the one before it is on its way, on the same connection:
  five short texts over a slow Tor connection were delivered in under 3 seconds where they took 5.
  A message takes the ones before it that have no answer yet along, so they arrive in the order you
  wrote them, also when the connection drops in the middle.

## 0.1.1 (October 2026)

Fixes from our own testing after 0.1.0, the engine for the iPhone app, and a Linux package.

### Chats and contacts

- New chat controls, on this device only (the other person is never told): block a contact, remove a
  contact's verification, clear a chat's history, delete a chat from your chat list (it comes back
  when a new message arrives) and pin a chat to the top. A blocked contact's messages, contact
  requests and group messages are dropped, and nothing goes to them, until you unblock; the contact
  stays. In the terminal: `raven contact block|unblock|unverify NAME`, `raven chats
  clear|delete|pin|unpin NAME` (or `--group`), `raven group clear GROUP`; for the apps, the engine
  ops in `desktop/api/API.md` ("Chat controls").

### Sending

- A message to a verified friend no longer gets lost when the secure connection with them has to be
  set up again and that first step gets no answer over Tor. It now waits and goes as soon as the
  friend can be reached. A refusal from the friend still says "not sent".
- A quick "unreachable" from Tor is checked once more before a message is queued, and it no longer
  makes Raven skip Tor for the next message.
- When a message is queued at once because Raven is already trying to reach the friend over Tor with
  an earlier one, Raven says that, instead of "couldn't be reached".
- After `raven nearby disable`, sending no longer tries Bluetooth. With peer-to-peer off on this
  computer, sending no longer tries an old peer-to-peer address, and the message no longer advises
  turning peer-to-peer on.
- A message whose sending program was ended in the middle of the send (the terminal app killed, a
  desktop app quit) no longer waits up to ten minutes. raven-node sees the program go and takes the
  message over a few seconds later; before, it found it only at its next look at the store, and a
  message that had already arrived stayed "queued" until then.

### Finding friends again

- Verified friends tell each other their local network address inside their encrypted links on every
  kind of link, not only on the local network. Two friends who only reached each other over Tor move
  to the faster direct way once they share a network. Raven uses an address it was told only for a
  verified friend, and only while that address is on one of your own networks.
- After `raven contact forget-address`, the next connection with the friend asks for their routes
  again, so the friend is not left reachable over Tor alone.
- `raven contact forget-address` now forgets every saved route of the friend (local network,
  Internet, peer-to-peer and its relays). The friend's Tor address, their verification and the mail
  friends they told you about stay, so mail for them still finds its way.
- Adding a friend's newer card replaces the routes an older card had saved, and says which went.

### What Raven tells you

- `raven status` no longer prints your 10 security words. People paste status into bug reports and
  screenshots. The words are shown only when you ask: `raven whoami --words`.
- `raven status` says plainly how friends are reached ("friends on this network directly, and friends
  elsewhere over Tor"). Rows only a developer needs moved behind `raven status --verbose`.
- `raven contact list` and `raven contact show` name the ways Raven has to reach each friend, never
  with a public address. A way Raven does not use now says why: off on this computer, not until you
  verify the friend, or not while you hide your IP address from them.
- The custody settings say what each one does and how to turn it on. The node settings say what to do
  for the background program that is actually running.
- The background program's log notes every delivery with the friend's short tag (never an address).

### The terminal app

- Every message says when it came and how (for example "via Tor" or "from a keeper").
- The unread count reads as a badge, a send shows "Connecting" before "Sending", and pressing Enter
  right after typing fast sends the message.
- A message to one friend no longer waits until a send to another friend has ended. Before, one
  friend who was hard to reach held up the messages to everybody else (over Tor for up to 40
  seconds), and they read "Waiting to send" all that time.
- Messages written quickly one after another to the same friend over Tor go together, up to three
  at once, as the apps send them. They arrive in the order they were written.
- Two names that differ only by an invisible joining character count as one name, as in the apps:
  a second friend cannot be saved under a name that looks exactly like a verified friend's.
- The line at the bottom of the screen said "via via Tor" for a message delivered over Tor. It says
  "via Tor".

### Tor

- When the Tor network requires a newer Tor than this Raven has, Tor turns off with "this version is
  too old for the Tor network; update Raven" instead of ending the program. Raven carries a small,
  documented change to the Tor client it uses (Arti 0.47.0) for this.

### iPhone and iPad (the app is in development)

- Raven's background program can now run inside an app, with Tor inside it too, because iOS lets an
  app start no other program. The keys go to the iOS Keychain, for this device only (never iCloud,
  never a backup restored elsewhere). It builds for iPhone and the iOS Simulator and has run there in
  tests; it has not run on a phone yet.
- New engine operations for the app: pause and resume as it leaves and comes back to the screen; a
  mail check for iOS background refresh, which says which friends it asked; handing waiting messages
  to a friend who holds mail before the app goes to sleep; and a setting to use Tor on Wi-Fi only.
- There is no push server: a phone receives while Raven is open, and otherwise collects what friends
  hold for it when it opens or iOS lets it check in the background.

### For the desktop and phone apps

- A message a friend holds names that friend ("Held by Max"), and so does each member's copy of a
  group message of yours. A member's group message says how it came. Tor's start percentage is
  reported in release builds too.

### Packaging

- A script makes a Linux package (`raven-linux-<arch>-0.1.1.tar.gz`) with an installer that sets
  Raven up for one user as a systemd user service, and a SHA-256 checksum file. It has not been
  tested on every distribution yet.

## 0.1.0 (October 2026)

The first version with the features of the October 2026 field test switched on in release builds.
Three computers, one person: a phone hotspot and a home network reached each other over Tor in every
direction, a computer that was off for five minutes got its messages afterwards, and a Bluetooth chain
carried messages both ways. A small test is evidence, not proof.

- **Messages between two computers on the same local network**, end to end encrypted, with friends
  verified by comparing 10 security words.
- **Friends on other networks:** Internet direct, peer-to-peer with hole punching and relays run by
  friends, router port mapping (UPnP, NAT-PMP, PCP), routes friends tell each other inside their
  encrypted links, finding this computer's public address with STUN (Cloudflare and Google only), and
  Tor onion services, raced against the direct ways. Listening for Internet direct and peer-to-peer,
  port mapping, relaying for friends and keeping mail for friends each stay off until you turn them on.
- **A friend who is away:** friends keep sealed mail for each other (they cannot read it), and a
  message keeps trying for up to 7 days.
- **Groups** of up to 16 people; the creator is the only admin.
- **Bluetooth nearby** between Macs with no network at all (macOS only).
- **The app channel** for RDAP, Raven's companion for software agents: only from verified friends,
  only of known types, within size and rate limits.
- **Contact cards carry no unsigned route.** A card holds your key, your Tor onion address signed by
  your key and, only if you add one, a local network address. Release builds never put an Internet
  address, a peer-to-peer network ID or a relay into a card, and ignore them in a card they read.
- **Fixes from an internal review** (October 2026), among them: a new key under a verified friend's
  name is refused as a key change; the terminal app shows a friend's code only once they are
  verified; a new profile is encrypted by the program that creates its identity; Tor links use a key
  of their own. One fix was taken back: removing a contact keeps its sessions until they expire.
- Not independently reviewed. Nothing is packaged, signed or notarised.
