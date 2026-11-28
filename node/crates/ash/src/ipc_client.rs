//! Platform IPC client: shared length-prefixed JSON I/O, cfg-gated connect.
//!
//! Unix connects a UDS; Windows connects the per-user pipe
//! `\\.\pipe\raven-node-<SID>-<profile token>` and verifies the server runs as this user.
//! Framing is always [`encode_request`] / [`decode_response`] (`IPC_VERSION=1`).

use std::io::{Read, Write};
use std::path::Path;
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use raven_core::ipc::{
    decode_response, encode_request, ipc_endpoint, IpcEndpoint, IpcRequest, IpcResponse,
    IPC_VERSION,
};

/// I/O timeout of [`ipc_ping`] / [`ipc_request`], which `ash ipc-ping`,
/// `ash status` and `ash doctor` use. A healthy service answers these at once
/// (it serves Ping / Status even while it is busy dialing), so waiting longer
/// only made a hung service look like a frozen ash (10 s of silence).
const IPC_IO_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a dial request keeps retrying a *refused/absent* socket connect
/// (the daemon was just auto-started or is restarting). Only the connect is
/// retried: once a request byte has been written it is never replayed.
const IPC_CONNECT_RETRY_BUDGET: Duration = Duration::from_secs(3);

/// Common start of every "nothing is listening" text, so callers can tell a
/// service that is not running from one that is stuck ([`error_means_not_running`]).
const NOT_RUNNING: &str = "raven-node is not running";

/// What to do about it. `ash listen` starts the service in the foreground; a
/// message sent with `ash send` (or typed in a chat) starts it in the background.
const START_HINT: &str = "start it with `ash listen`, or send a message (that starts it too)";

/// Ping→Pong over the platform endpoint. Presence only — not ready / send_path.
pub fn ipc_ping(data_dir: &Path) -> Result<IpcResponse, String> {
    ipc_request(data_dir, &IpcRequest::Ping { v: IPC_VERSION })
}

/// Ping with the default I/O timeout. Production code polls with
/// [`ipc_daemon_up_within`] (a wedged daemon must not stall each probe that
/// long), so this is only the default-timeout reference the (unix) tests compare to.
#[cfg(all(test, unix))]
pub fn ipc_daemon_up(data_dir: &Path) -> bool {
    matches!(ipc_ping(data_dir), Ok(IpcResponse::Pong { .. }))
}

/// Ping with a caller-chosen I/O timeout, for readiness polling where a wedged
/// daemon must not stall each probe for the full default timeout.
pub fn ipc_daemon_up_within(data_dir: &Path, timeout: Duration) -> bool {
    matches!(
        ipc_request_timeout(data_dir, &IpcRequest::Ping { v: IPC_VERSION }, timeout),
        Ok(IpcResponse::Pong { .. })
    )
}

pub fn ipc_request(data_dir: &Path, req: &IpcRequest) -> Result<IpcResponse, String> {
    ipc_request_timeout(data_dir, req, IPC_IO_TIMEOUT)
}

/// Single-shot connect: liveness probes (`ipc_ping`, daemon preflight) must
/// fail fast when nothing is listening.
pub fn ipc_request_timeout(
    data_dir: &Path,
    req: &IpcRequest,
    timeout: Duration,
) -> Result<IpcResponse, String> {
    if let Some(answer) = in_process(data_dir, req, timeout, Duration::ZERO) {
        return answer;
    }
    let endpoint = ipc_endpoint(data_dir);
    connect_and_transact(&endpoint, req, timeout, Duration::ZERO)
}

/// Like [`ipc_request_timeout`], but a connect that is refused or finds no
/// socket yet (daemon just auto-started, or restarting) is retried with a short
/// backoff for [`IPC_CONNECT_RETRY_BUDGET`]. For dial requests only.
pub fn ipc_request_retrying_connect(
    data_dir: &Path,
    req: &IpcRequest,
    timeout: Duration,
) -> Result<IpcResponse, String> {
    if let Some(answer) = in_process(data_dir, req, timeout, IPC_CONNECT_RETRY_BUDGET) {
        return answer;
    }
    let endpoint = ipc_endpoint(data_dir);
    connect_and_transact(&endpoint, req, timeout, IPC_CONNECT_RETRY_BUDGET)
}

/// The request to a raven-node embedded in this process
/// ([`raven_core::ipc::inproc`]: a socket pair instead of the socket file;
/// the same frames, the same server). `None`: none is registered for
/// `data_dir` and this process may use the socket file, as before. A node
/// that is busy or stopping is tried again within `connect_budget`, as a
/// refused socket connect is.
#[cfg(unix)]
fn in_process(
    data_dir: &Path,
    req: &IpcRequest,
    timeout: Duration,
    connect_budget: Duration,
) -> Option<Result<IpcResponse, String>> {
    use raven_core::ipc::inproc;
    if !inproc::embedded_only() && !inproc::is_registered(data_dir) {
        return None;
    }
    let target = "the raven-node in this app";
    let connected = connect_with_retry(connect_budget, || {
        inproc::connect(data_dir).unwrap_or_else(|| {
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                "the embedded raven-node stopped",
            ))
        })
    });
    Some(
        connected
            .map_err(|e| ipc_connect_error(&e, target))
            .and_then(|mut stream| {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                transact(&mut stream, req)
            }),
    )
}

#[cfg(not(unix))]
fn in_process(
    _data_dir: &Path,
    _req: &IpcRequest,
    _timeout: Duration,
    _connect_budget: Duration,
) -> Option<Result<IpcResponse, String>> {
    None
}

// Learning connectivity (Phase 6a). `raven send` asks for the probe order
// (P6.12, [`learning_plan_within`]); `raven learning reset|off --forget` and
// the contact edits that forget a contact's routes (P6.17) ask raven-node to
// forget ([`learning_reset`]).

/// The carrier order learning connectivity gives for one contact
/// ([`IpcResponse::LearningPlan`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LearningPlan {
    /// Carrier labels, first tried first: `lan_dial`, `internet_dial`,
    /// `p2p_dial`.
    pub order: Vec<String>,
    /// The reason block (`learn: state=… order=… why=…`).
    pub why: String,
    /// `on` (the service uses `order`, memory only or not), `shadow`, `off`,
    /// `memory_only` or `reset_after_unreadable`: only `on` asks the caller
    /// to use `order`.
    pub state: String,
    /// Carry choice (P6.16): the friends raven-node leaves this contact's
    /// mail with, first first, while it learned about them; empty
    /// otherwise (and from an older raven-node).
    pub carry: Vec<raven_core::ipc::LearningCarry>,
}

/// Error codes that mean "no learning here": a raven-node from before the
/// learning ops (`IPC_FRAME`: it does not know the op), or one whose learning
/// gate is shut (`LEARNING_HOLD`). The caller keeps today's static order.
const NO_LEARNING_CODES: [&str; 2] = ["IPC_FRAME", "LEARNING_HOLD"];

/// `LearningPlan` for one contact (64 hex device key). `Ok(None)` when the
/// service has no learning ([`NO_LEARNING_CODES`]); `Err` when the service
/// cannot be asked or answers otherwise.
#[cfg_attr(not(all(test, unix)), allow(dead_code))]
pub fn learning_plan(data_dir: &Path, peer_pub_hex: &str) -> Result<Option<LearningPlan>, String> {
    learning_plan_within(data_dir, peer_pub_hex, IPC_IO_TIMEOUT)
}

/// [`learning_plan`] waiting at most `timeout` for the answer (a single
/// connect, no retry): a stuck or absent service is an `Err`, never a hang.
pub fn learning_plan_within(
    data_dir: &Path,
    peer_pub_hex: &str,
    timeout: Duration,
) -> Result<Option<LearningPlan>, String> {
    learning_plan_with(peer_pub_hex, |req| {
        ipc_request_timeout(data_dir, req, timeout)
    })
}

fn learning_plan_with(
    peer_pub_hex: &str,
    ask: impl FnOnce(&IpcRequest) -> Result<IpcResponse, String>,
) -> Result<Option<LearningPlan>, String> {
    match ask(&IpcRequest::LearningPlan {
        v: IPC_VERSION,
        peer_pub_hex: peer_pub_hex.to_string(),
    })? {
        IpcResponse::LearningPlan {
            order,
            why,
            state,
            carry,
            ..
        } => Ok(Some(LearningPlan {
            order,
            why,
            state,
            carry,
        })),
        other => no_learning_or_error(other, "LearningPlan"),
    }
}

/// How the messages the running raven-node received came (E2 r9 #12): by
/// message id (hex, lower case), the carrier token
/// (`raven_core::arrivals::ArrivedVia`). Empty when no raven-node answers
/// within `timeout`, or an older one does not know the op.
pub fn arrivals_within(
    data_dir: &Path,
    timeout: Duration,
) -> std::collections::HashMap<String, raven_core::arrivals::ArrivedVia> {
    arrivals_with(|req| ipc_request_timeout(data_dir, req, timeout))
}

fn arrivals_with(
    ask: impl FnOnce(&IpcRequest) -> Result<IpcResponse, String>,
) -> std::collections::HashMap<String, raven_core::arrivals::ArrivedVia> {
    match ask(&IpcRequest::Arrivals { v: IPC_VERSION }) {
        Ok(IpcResponse::Arrivals { rows, .. }) => rows
            .into_iter()
            .filter_map(|r| {
                let via = raven_core::arrivals::ArrivedVia::parse(&r.via)?;
                Some((r.message_id_hex.to_ascii_lowercase(), via))
            })
            .collect(),
        _ => std::collections::HashMap::new(),
    }
}

/// What the running raven-node saw of one contact lately (E2 r9 #1, #2):
/// `None` when none answers within `timeout`, or an older one does not know
/// the op (the send then probes as before).
/// `routes`: the send's routes (carrier label, dial), in its order;
/// raven-node names a failed one by its index there, never by its address.
pub fn contact_reach_within(
    data_dir: &Path,
    peer_pub_hex: &str,
    routes: &[(String, String)],
    timeout: Duration,
) -> Option<ContactReach> {
    contact_reach_with(peer_pub_hex, routes, |req| {
        ipc_request_timeout(data_dir, req, timeout)
    })
}

/// One of the send's routes whose last dial failed lately, with no sign of
/// the contact since ([`ContactReach::failed`]): its carrier label, its
/// dial (the send's own; raven-node's answer names the route by index
/// only), how long ago, and the error with the route's dial put back where
/// raven-node left [`raven_core::ipc::ADDRESS_PLACEHOLDER`] (for the
/// send's own reading of it; the texts a user sees leave addresses out).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteFailure {
    pub carrier: String,
    pub dial: String,
    pub age_s: u64,
    pub error: String,
}

/// [`IpcResponse::ContactReach`], as `raven send` reads it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ContactReach {
    /// Seconds since raven-node's last authenticated LAN link with the
    /// contact, while it remembers one.
    pub lan_seen_s: Option<u64>,
    /// The contact's routes whose last dial failed lately, with no sign of
    /// the contact since.
    pub failed: Vec<RouteFailure>,
    /// Tor did not reach the contact lately (or still dials it) and
    /// raven-node's outbox already carries a message to it, Tor first (E2
    /// r40): a send queues for it instead of waiting for Tor again.
    pub tor_busy: bool,
}

fn contact_reach_with(
    peer_pub_hex: &str,
    routes: &[(String, String)],
    ask: impl FnOnce(&IpcRequest) -> Result<IpcResponse, String>,
) -> Option<ContactReach> {
    match ask(&IpcRequest::ContactReach {
        v: IPC_VERSION,
        peer_pub_hex: peer_pub_hex.to_string(),
        routes: routes
            .iter()
            .map(|(carrier, dial)| raven_core::ipc::ReachRoute {
                carrier: carrier.clone(),
                dial: dial.trim().to_string(),
            })
            .collect(),
    }) {
        Ok(IpcResponse::ContactReach {
            lan_seen_s,
            failed,
            tor_busy,
            ..
        }) => Some(ContactReach {
            lan_seen_s,
            failed: failed
                .into_iter()
                .filter_map(|f| {
                    let (carrier, dial) = routes.get(usize::try_from(f.route).ok()?)?;
                    (*carrier == f.carrier).then(|| RouteFailure {
                        carrier: f.carrier,
                        dial: dial.trim().to_string(),
                        age_s: f.age_s,
                        error: f
                            .error
                            .replace(raven_core::ipc::LOCAL_ADDRESS_PLACEHOLDER, dial.trim())
                            .replace(raven_core::ipc::ADDRESS_PLACEHOLDER, dial.trim()),
                    })
                })
                .collect(),
            tor_busy,
        }),
        _ => None,
    }
}

/// `LearningReset` for one contact, or for every contact (`None`): how many
/// contacts' rows were forgotten. `Ok(None)` as for [`learning_plan`].
pub fn learning_reset(data_dir: &Path, peer_pub_hex: Option<&str>) -> Result<Option<u32>, String> {
    learning_reset_with(peer_pub_hex, |req| ipc_request(data_dir, req))
}

fn learning_reset_with(
    peer_pub_hex: Option<&str>,
    ask: impl FnOnce(&IpcRequest) -> Result<IpcResponse, String>,
) -> Result<Option<u32>, String> {
    match ask(&IpcRequest::LearningReset {
        v: IPC_VERSION,
        peer_pub_hex: peer_pub_hex.map(str::to_string),
    })? {
        IpcResponse::LearningReset { cleared, .. } => Ok(Some(cleared)),
        other => no_learning_or_error(other, "LearningReset"),
    }
}

/// Any answer but the op's own: `Ok(None)` for [`NO_LEARNING_CODES`], else
/// the error's code and text, or "unexpected answer".
fn no_learning_or_error<T>(resp: IpcResponse, op: &str) -> Result<Option<T>, String> {
    match resp {
        IpcResponse::Error { code, .. } if NO_LEARNING_CODES.contains(&code.as_str()) => Ok(None),
        IpcResponse::Error { code, message, .. } => Err(format!("{code}: {message}")),
        _ => Err(format!("raven-node gave an unexpected answer to {op}")),
    }
}

fn connect_and_transact(
    endpoint: &IpcEndpoint,
    req: &IpcRequest,
    timeout: Duration,
    connect_budget: Duration,
) -> Result<IpcResponse, String> {
    match endpoint {
        IpcEndpoint::UnixSocket(path) => connect_unix(path, req, timeout, connect_budget),
        IpcEndpoint::NamedPipe(name) => connect_named_pipe(name, req, timeout),
        // Windows: no raven-node named this profile's pipe yet (review IPC-2).
        IpcEndpoint::NoPipeYet => Err(format!(
            "{NOT_RUNNING}; {START_HINT} (no raven-node has named this profile's pipe yet)"
        )),
        IpcEndpoint::Unsupported => Err("ipc_transport_missing".into()),
    }
}

#[cfg(unix)]
fn connect_unix(
    path: &Path,
    req: &IpcRequest,
    timeout: Duration,
    connect_budget: Duration,
) -> Result<IpcResponse, String> {
    use std::os::unix::net::UnixStream;
    let mut stream = connect_with_retry(connect_budget, || UnixStream::connect(path))
        .map_err(|e| ipc_connect_error(&e, &path.display().to_string()))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    transact(&mut stream, req)
}

/// Connect errors that mean "the daemon is not accepting yet": no socket file
/// (ENOENT), nobody listening (ECONNREFUSED), backlog full (EAGAIN) or EINTR.
#[cfg(unix)]
fn transient_connect_error(e: &std::io::Error) -> bool {
    use std::io::ErrorKind;
    matches!(
        e.kind(),
        ErrorKind::NotFound
            | ErrorKind::ConnectionRefused
            | ErrorKind::WouldBlock
            | ErrorKind::Interrupted
    )
}

/// Run `connect` until it succeeds, fails with a non-transient error, or the
/// `budget` is spent (exponential backoff, 25 ms to 250 ms). A zero budget is
/// exactly one attempt. Returns the last error on exhaustion.
#[cfg(unix)]
fn connect_with_retry<T>(
    budget: Duration,
    mut connect: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    let deadline = Instant::now() + budget;
    let mut delay = Duration::from_millis(25);
    loop {
        match connect() {
            Ok(v) => return Ok(v),
            Err(e) if transient_connect_error(&e) && Instant::now() + delay < deadline => {
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_millis(250));
            }
            Err(e) => return Err(e),
        }
    }
}

#[cfg(not(unix))]
fn connect_unix(
    _path: &Path,
    _req: &IpcRequest,
    _timeout: Duration,
    _connect_budget: Duration,
) -> Result<IpcResponse, String> {
    Err("ipc_transport_missing".into())
}

/// A `std::fs::File` pipe handle has no read/write timeout, so the whole
/// connect + transact runs on a worker thread and is abandoned after `timeout`
/// (a wedged daemon must not hang ash forever). The blocked worker is leaked
/// until process exit, which is acceptable for this short-lived CLI.
#[cfg(windows)]
fn connect_named_pipe(
    name: &str,
    req: &IpcRequest,
    timeout: Duration,
) -> Result<IpcResponse, String> {
    use std::sync::mpsc::{channel, RecvTimeoutError};
    let (tx, rx) = channel();
    let worker_name = name.to_string();
    let worker_req = req.clone();
    std::thread::spawn(move || {
        let result = open_named_pipe(&worker_name)
            .map_err(|e| ipc_connect_error(&e, &worker_name))
            .and_then(|mut stream| transact(&mut stream, &worker_req));
        let _ = tx.send(result);
    });
    match rx.recv_timeout(timeout) {
        Ok(result) => result,
        Err(RecvTimeoutError::Timeout) => Err(format!(
            "{NO_ANSWER} (no answer within {timeout:?} on {name})"
        )),
        Err(RecvTimeoutError::Disconnected) => Err("ipc worker exited unexpectedly".into()),
    }
}

#[cfg(windows)]
fn open_named_pipe(name: &str) -> std::io::Result<std::fs::File> {
    use std::fs::OpenOptions;
    use std::io::{Error, ErrorKind};
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use std::thread;

    // ERROR_PIPE_BUSY — server is between instances; retry instead of fail-open.
    const ERROR_PIPE_BUSY: i32 = 231;
    const ATTEMPTS: u32 = 40;
    // SECURITY_IDENTIFICATION: the pipe server may identify but never
    // impersonate this client (default for pipes is SecurityImpersonation).
    const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;

    for attempt in 0..ATTEMPTS {
        match OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name)
        {
            Ok(f) => {
                // The pipe namespace is machine-wide: another user can squat the
                // name. Verify the server's process owner before sending bytes.
                raven_core::ipc::verify_named_pipe_server_is_current_user(f.as_raw_handle())
                    .map_err(|e| Error::new(ErrorKind::PermissionDenied, e))?;
                return Ok(f);
            }
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) && attempt + 1 < ATTEMPTS => {
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(e),
        }
    }
    Err(Error::new(ErrorKind::TimedOut, "named pipe busy"))
}

#[cfg(not(windows))]
fn connect_named_pipe(
    _name: &str,
    _req: &IpcRequest,
    _timeout: Duration,
) -> Result<IpcResponse, String> {
    Err("ipc_transport_missing".into())
}

/// The service accepted the connection but never answered: stopped (SIGSTOP),
/// deadlocked, or blocked on an OS keystore dialog.
const NO_ANSWER: &str = "raven-node did not answer in time: it is busy or stuck; try again in a \
     moment, or run `ash doctor`";

/// True for the text [`ipc_connect_error`] gives a service that is not running
/// (as opposed to one that is running but stuck, or an unrelated error).
pub(crate) fn error_means_not_running(err: &str) -> bool {
    err.contains(NOT_RUNNING)
}

/// True for the text of a request the service accepted but did not answer
/// within the caller's timeout ([`NO_ANSWER`]).
pub(crate) fn error_means_no_answer(err: &str) -> bool {
    err.starts_with(NO_ANSWER)
}

/// Text for a failed *connect* to the service endpoint `target` (a socket path
/// or pipe name). The OS text ("No such file or directory (os error 2)",
/// "Connection refused (os error 61)") means "no service" to an engineer and
/// nothing to anyone else, so say that and the next step, and keep the OS text
/// at the end where a log search still finds it.
fn ipc_connect_error(e: &std::io::Error, target: &str) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::NotFound => {
            format!("{NOT_RUNNING}; {START_HINT} (nothing is listening at {target}: {e})")
        }
        ErrorKind::ConnectionRefused => format!(
            "{NOT_RUNNING}; {START_HINT} (a socket left over from an earlier run is harmless: {e})"
        ),
        ErrorKind::PermissionDenied => format!(
            "ash may not use the raven-node endpoint {target} (permission denied): is the \
             service running as another user? ({e})"
        ),
        ErrorKind::WouldBlock | ErrorKind::TimedOut => format!("{NO_ANSWER} ({e})"),
        _ => e.to_string(),
    }
}

/// Text for an I/O error on an *established* IPC connection. A daemon that dies
/// (crash, `kill`, restart) mid-request just closes the socket: `read_exact` then
/// reports the opaque "failed to fill whole buffer" and a write reports a bare
/// "Broken pipe", which read as a protocol bug inside otherwise good error text
/// (for instance a queued send). A daemon that is stuck makes the read time out
/// ("Resource temporarily unavailable (os error 35)", which means nothing to
/// most readers). Say what happened; every other kind keeps the OS text.
fn ipc_io_error(e: &std::io::Error) -> String {
    use std::io::ErrorKind;
    match e.kind() {
        ErrorKind::UnexpectedEof
        | ErrorKind::BrokenPipe
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted => "the local raven-node service stopped during the \
             request (the connection closed before it answered)"
            .to_string(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut => format!("{NO_ANSWER} ({e})"),
        _ => e.to_string(),
    }
}

fn transact<S: Read + Write>(stream: &mut S, req: &IpcRequest) -> Result<IpcResponse, String> {
    let mut frame = encode_request(req)?;
    let written = stream.write_all(&frame);
    // It may hold Lock v2's passphrase (P6.40).
    raven_core::ipc::wipe_frame(&mut frame);
    written.map_err(|e| ipc_io_error(&e))?;
    stream.flush().map_err(|e| ipc_io_error(&e))?;
    // raven-node holds the request from here: whatever keeps its answer
    // from coming, a dial's frames may have gone (`after_the_request`).
    let lost = |error: String| after_the_request(req, error);
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| lost(ipc_io_error(&e)))?;
    let n = u32::from_be_bytes(len_buf) as usize;
    if n == 0 || n > raven_core::MAX_IPC_FRAME {
        return Err(lost("IPC_FRAME".into()));
    }
    let mut body = vec![0u8; n];
    stream
        .read_exact(&mut body)
        .map_err(|e| lost(ipc_io_error(&e)))?;
    let mut resp = Vec::with_capacity(4 + n);
    resp.extend_from_slice(&len_buf);
    resp.extend_from_slice(&body);
    decode_response(&resp).map_err(lost)
}

/// `error`, which kept the answer to `req` from coming after raven-node
/// took the request (its frame was written): it stopped meanwhile (an
/// update, a crash, the app pausing its own raven-node), the answer did not
/// come within the wait, or could not be read. A dial with frames
/// (`raven send`'s message dials, not its check) may have written them, or
/// may still, as a handler goes on after its caller stopped waiting: its
/// error says so ([`raven_core::outbox::FRAMES_MAY_HAVE_GONE`]), so the
/// message is never taken for one that never left. Any other request's
/// error stays as it is.
fn after_the_request(req: &IpcRequest, error: String) -> String {
    let frames = match req {
        IpcRequest::LanDial { frames_b64, .. }
        | IpcRequest::InternetDial { frames_b64, .. }
        | IpcRequest::P2pDial { frames_b64, .. }
        | IpcRequest::NearbyDial { frames_b64, .. }
        | IpcRequest::OnionDial { frames_b64, .. } => !frames_b64.is_empty(),
        _ => false,
    };
    if frames && !raven_core::outbox::frames_may_have_gone(&error) {
        format!("{error}{}", raven_core::outbox::FRAMES_MAY_HAVE_GONE)
    } else {
        error
    }
}

/// Test-only IPC peers shared with the other ash modules' tests.
#[cfg(all(test, unix))]
pub(crate) mod test_support {
    use super::*;
    use std::os::unix::net::UnixListener;

    /// Bind `sock` and answer every well-framed request with `Pong` until the
    /// process exits. Enough of a daemon for readiness probes and pings.
    pub(crate) fn spawn_pong_server(sock: &Path) {
        let listener = UnixListener::bind(sock).expect("bind test socket");
        std::thread::spawn(move || {
            let pong = raven_core::encode_response(&IpcResponse::Pong { v: IPC_VERSION }).unwrap();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut len = [0u8; 4];
                if stream.read_exact(&mut len).is_err() {
                    continue;
                }
                let mut body = vec![0u8; u32::from_be_bytes(len) as usize];
                if stream.read_exact(&mut body).is_err() {
                    continue;
                }
                let _ = stream.write_all(&pong);
            }
        });
    }

    /// Bind `sock` and answer Ping with `Pong` and Status with the
    /// `capabilities()` of that moment (read per request, so a test can make the
    /// listener "come up" later), until the process exits.
    pub(crate) fn spawn_status_server(
        sock: &Path,
        capabilities: impl Fn() -> Vec<String> + Send + 'static,
    ) {
        let listener = UnixListener::bind(sock).expect("bind test socket");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut len = [0u8; 4];
                if stream.read_exact(&mut len).is_err() {
                    continue;
                }
                let mut frame = len.to_vec();
                frame.resize(4 + u32::from_be_bytes(len) as usize, 0);
                if stream.read_exact(&mut frame[4..]).is_err() {
                    continue;
                }
                let response = match raven_core::decode_request(&frame) {
                    Ok(IpcRequest::Status { .. }) => IpcResponse::Status {
                        v: IPC_VERSION,
                        bridge: false,
                        store: false,
                        relay: false,
                        forward_pending: 0,
                        capabilities: capabilities(),
                        p2p: None,
                        pid: None,
                        lan_listen: None,
                        last_paths: Vec::new(),
                        route_hints: None,
                        unreachable: Vec::new(),
                        egress: None,
                        lan_listen_wanted: None,
                        lan_bind_error: None,
                        clock_skew: Vec::new(),
                        unanswered: Vec::new(),
                        at_rest: None,
                        lan: None,
                        security: None,
                        nearby: None,
                        tor: None,
                        learning: None,
                        locked: None,
                        updates: None,
                    },
                    _ => IpcResponse::Pong { v: IPC_VERSION },
                };
                let _ = stream.write_all(&raven_core::encode_response(&response).unwrap());
            }
        });
    }

    /// Bind `sock` and answer `LanLocate` with `LanLocated { dials }`, and
    /// anything else with `Pong`, until the process exits. The counter
    /// counts the `LanLocate` requests (Phase 3: a send's nearby search).
    pub(crate) fn spawn_locate_server(
        sock: &Path,
        dials: Vec<String>,
    ) -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let asked = std::sync::Arc::new(AtomicUsize::new(0));
        let counted = std::sync::Arc::clone(&asked);
        let listener = UnixListener::bind(sock).expect("bind test socket");
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut len = [0u8; 4];
                if stream.read_exact(&mut len).is_err() {
                    continue;
                }
                let mut frame = len.to_vec();
                frame.resize(4 + u32::from_be_bytes(len) as usize, 0);
                if stream.read_exact(&mut frame[4..]).is_err() {
                    continue;
                }
                let response = match raven_core::decode_request(&frame) {
                    Ok(IpcRequest::LanLocate { .. }) => {
                        counted.fetch_add(1, Ordering::SeqCst);
                        IpcResponse::LanLocated {
                            v: IPC_VERSION,
                            dials: dials.clone(),
                        }
                    }
                    _ => IpcResponse::Pong { v: IPC_VERSION },
                };
                let _ = stream.write_all(&raven_core::encode_response(&response).unwrap());
            }
        });
        asked
    }

    /// A tempdir whose socket path stays under the AF_UNIX `sun_path` limit
    /// even when `$TMPDIR` is long.
    pub(crate) fn short_tempdir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().expect("tempdir");
        if dir.path().as_os_str().len() <= 60 {
            return dir;
        }
        tempfile::Builder::new()
            .prefix("rv")
            .tempdir_in("/tmp")
            .expect("tempdir in /tmp")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// In-memory duplex: reads come from `read`, writes are captured.
    struct Pair {
        read: Cursor<Vec<u8>>,
        write: Vec<u8>,
    }
    impl Pair {
        fn replying(bytes: Vec<u8>) -> Self {
            Self {
                read: Cursor::new(bytes),
                write: Vec::new(),
            }
        }
    }
    impl Read for Pair {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.read.read(buf)
        }
    }
    impl Write for Pair {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.write.write(buf)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.write.flush()
        }
    }

    fn ping() -> IpcRequest {
        IpcRequest::Ping { v: IPC_VERSION }
    }

    #[test]
    fn transact_roundtrip_ping_over_memory() {
        let req = ping();
        let resp = IpcResponse::Pong { v: IPC_VERSION };
        let resp_frame = raven_core::encode_response(&resp).unwrap();
        let mut pair = Pair::replying(resp_frame);
        assert_eq!(transact(&mut pair, &req).unwrap(), resp);
        assert_eq!(pair.write, encode_request(&req).unwrap());
    }

    #[test]
    fn unsupported_endpoint_is_transport_missing() {
        let err = connect_and_transact(
            &IpcEndpoint::Unsupported,
            &ping(),
            IPC_IO_TIMEOUT,
            Duration::ZERO,
        )
        .unwrap_err();
        assert_eq!(err, "ipc_transport_missing");
    }

    /// Review IPC-2: a Windows profile whose pipe no raven-node named yet
    /// reads as a node that is not running, not as a missing transport.
    #[test]
    fn a_profile_with_no_pipe_yet_is_not_running() {
        let err = connect_and_transact(
            &IpcEndpoint::NoPipeYet,
            &ping(),
            IPC_IO_TIMEOUT,
            Duration::ZERO,
        )
        .unwrap_err();
        assert!(error_means_not_running(&err), "{err}");
        assert!(err.contains(START_HINT), "{err}");
        assert!(IpcEndpoint::NoPipeYet.transport_available());
    }

    #[test]
    fn transact_rejects_zero_and_oversize_length_before_reading_a_body() {
        // The length prefix alone decides: no body bytes follow, so a guard that
        // allocated first (or read a body) would fail differently.
        for n in [0u32, raven_core::MAX_IPC_FRAME as u32 + 1, u32::MAX] {
            let mut pair = Pair::replying(n.to_be_bytes().to_vec());
            assert_eq!(
                transact(&mut pair, &ping()).unwrap_err(),
                "IPC_FRAME",
                "{n}"
            );
        }
    }

    #[test]
    fn transact_accepts_the_maximum_frame_length_prefix() {
        // MAX_IPC_FRAME itself is within bounds: the failure is the missing body.
        let mut pair = Pair::replying((raven_core::MAX_IPC_FRAME as u32).to_be_bytes().to_vec());
        let err = transact(&mut pair, &ping()).unwrap_err();
        assert_ne!(err, "IPC_FRAME");
        assert!(err.contains("service stopped during the request"), "{err}");
    }

    #[test]
    fn transact_reports_truncated_prefix_and_truncated_body() {
        // A daemon that dies mid-request closes the socket: say so, not the
        // opaque "failed to fill whole buffer".
        let eof = "the local raven-node service stopped during the request";
        // Empty reply and a 3-byte (short) length prefix.
        for short in [vec![], vec![0u8, 0, 0]] {
            let mut pair = Pair::replying(short);
            let err = transact(&mut pair, &ping()).unwrap_err();
            assert!(err.contains(eof), "{err}");
        }
        // Prefix promises 16 bytes, only 5 follow.
        let mut reply = 16u32.to_be_bytes().to_vec();
        reply.extend_from_slice(&[b'{'; 5]);
        let mut pair = Pair::replying(reply);
        let err = transact(&mut pair, &ping()).unwrap_err();
        assert!(err.contains(eof), "{err}");
    }

    #[test]
    fn transact_rejects_undecodable_and_wrong_shape_bodies() {
        for body in [
            &b"not json at all"[..],
            br#"{"op":"no_such_response"}"#,
            b"[]",
        ] {
            let mut reply = (body.len() as u32).to_be_bytes().to_vec();
            reply.extend_from_slice(body);
            let mut pair = Pair::replying(reply);
            assert!(
                transact(&mut pair, &ping()).is_err(),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
    }

    /// A transport error from the stream is surfaced verbatim, not swallowed.
    #[test]
    fn transact_surfaces_stream_timeout_error() {
        struct TimesOut;
        impl Read for TimesOut {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "timed out",
                ))
            }
        }
        impl Write for TimesOut {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let err = transact(&mut TimesOut, &ping()).unwrap_err();
        assert!(err.contains("did not answer in time"), "{err}");
        assert!(
            err.ends_with("(timed out)"),
            "the OS text stays at the end: {err}"
        );
        assert!(!error_means_not_running(&err), "stuck is not absent: {err}");
    }

    /// A message dial whose answer did not come once raven-node took the
    /// request (it stopped, the wait ran out, the answer could not be read)
    /// may have written its frames: its error says so, after its own words.
    /// Not before the request was written, nor for a request with no frames
    /// (a send's check, a ping).
    #[test]
    fn a_dial_raven_node_took_and_did_not_answer_may_have_gone() {
        use raven_core::outbox::{frames_may_have_gone, FRAMES_MAY_HAVE_GONE};
        use std::io::ErrorKind;
        struct Peer {
            write: Option<ErrorKind>,
            read: ErrorKind,
        }
        impl Read for Peer {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(self.read))
            }
        }
        impl Write for Peer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                match self.write {
                    Some(kind) => Err(std::io::Error::from(kind)),
                    None => Ok(buf.len()),
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let dial = |frames: Vec<String>| IpcRequest::LanDial {
            v: IPC_VERSION,
            lan_dial: "127.0.0.1:9".into(),
            expected_pub_hex: "ab".repeat(32),
            frames_b64: frames,
        };
        let message = dial(vec!["AAAA".into()]);
        let reads = [
            ErrorKind::UnexpectedEof,
            ErrorKind::ConnectionReset,
            ErrorKind::TimedOut,
            ErrorKind::WouldBlock,
        ];
        for read in reads {
            let peer = |write| Peer { write, read };
            let err = transact(&mut peer(None), &message).unwrap_err();
            assert!(err.ends_with(FRAMES_MAY_HAVE_GONE), "{read:?}: {err}");
            assert!(
                err.starts_with(&ipc_io_error(&std::io::Error::from(read))),
                "{read:?}: {err}"
            );
            let unwritten = transact(&mut peer(Some(ErrorKind::BrokenPipe)), &message);
            let unwritten = unwritten.unwrap_err();
            assert!(!frames_may_have_gone(&unwritten), "{read:?}: {unwritten}");
            for none in [dial(Vec::new()), ping()] {
                let err = transact(&mut peer(None), &none).unwrap_err();
                assert!(!frames_may_have_gone(&err), "{read:?}: {err}");
            }
        }
        for reply in [vec![0u8; 4], 16u32.to_be_bytes().to_vec()] {
            let err = transact(&mut Pair::replying(reply), &message).unwrap_err();
            assert!(err.ends_with(FRAMES_MAY_HAVE_GONE), "{err}");
        }
        let body = b"not json at all";
        let mut reply = (body.len() as u32).to_be_bytes().to_vec();
        reply.extend_from_slice(body);
        let err = transact(&mut Pair::replying(reply.clone()), &message).unwrap_err();
        assert!(err.ends_with(FRAMES_MAY_HAVE_GONE), "{err}");
        let err = transact(&mut Pair::replying(reply), &ping()).unwrap_err();
        assert!(!frames_may_have_gone(&err), "{err}");
        // Said once, also of an error that says so already.
        let went = format!("lan write timeout{FRAMES_MAY_HAVE_GONE}");
        assert_eq!(after_the_request(&message, went.clone()), went);
    }

    /// A hang-up in any phase (write, flush, read) is "the service stopped",
    /// never the raw OS wording; unrelated errors keep their text.
    #[test]
    fn transact_names_a_daemon_that_closed_the_connection() {
        use std::io::ErrorKind;
        struct Failing {
            write_kind: Option<ErrorKind>,
        }
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::Error::from(ErrorKind::ConnectionReset))
            }
        }
        impl Write for Failing {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                match self.write_kind {
                    Some(kind) => Err(std::io::Error::from(kind)),
                    None => Ok(buf.len()),
                }
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        for kind in [
            ErrorKind::BrokenPipe,
            ErrorKind::ConnectionReset,
            ErrorKind::ConnectionAborted,
            ErrorKind::UnexpectedEof,
        ] {
            let err = transact(
                &mut Failing {
                    write_kind: Some(kind),
                },
                &ping(),
            )
            .unwrap_err();
            assert!(
                err.contains("service stopped during the request"),
                "{kind:?}: {err}"
            );
            assert!(!err.contains("Broken pipe"), "{err}");
        }
        // Written fine, then the daemon reset the connection while we waited.
        let err = transact(&mut Failing { write_kind: None }, &ping()).unwrap_err();
        assert!(err.contains("service stopped during the request"), "{err}");
        // Other errors are not relabelled.
        let denied = std::io::Error::from(ErrorKind::PermissionDenied);
        assert_eq!(ipc_io_error(&denied), denied.to_string());
        // A stuck service (the read timed out) is named as such, the OS wording
        // ("Resource temporarily unavailable") is kept only at the end.
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let text = ipc_io_error(&std::io::Error::from(kind));
            assert!(text.contains("did not answer in time"), "{kind:?}: {text}");
            assert!(text.contains("ash doctor"), "{kind:?}: {text}");
        }
        let other = std::io::Error::new(ErrorKind::InvalidData, "garbled");
        assert_eq!(ipc_io_error(&other), "garbled");
    }

    /// A hung service must be reported within seconds, not 10 s of silence.
    #[test]
    fn probe_timeout_is_short_enough_not_to_look_like_a_frozen_ash() {
        assert!(
            IPC_IO_TIMEOUT <= Duration::from_secs(3),
            "{IPC_IO_TIMEOUT:?}"
        );
    }

    #[test]
    fn connect_errors_say_what_to_do_and_keep_the_os_text_at_the_end() {
        use std::io::{Error, ErrorKind};
        let target = "/data/raven-node.sock";
        let gone = ipc_connect_error(&Error::from(ErrorKind::NotFound), target);
        assert!(error_means_not_running(&gone), "{gone}");
        assert!(gone.contains(target), "{gone}");
        assert!(gone.contains("ash listen"), "{gone}");
        assert!(gone.contains("send a message"), "{gone}");
        let stale = ipc_connect_error(&Error::from(ErrorKind::ConnectionRefused), target);
        assert!(error_means_not_running(&stale), "{stale}");
        assert!(stale.contains("ash listen"), "{stale}");
        let denied = ipc_connect_error(&Error::from(ErrorKind::PermissionDenied), target);
        assert!(denied.contains("permission denied"), "{denied}");
        assert!(!error_means_not_running(&denied), "{denied}");
        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let busy = ipc_connect_error(&Error::from(kind), target);
            assert!(busy.contains("did not answer in time"), "{busy}");
            assert!(!error_means_not_running(&busy), "{busy}");
        }
        // Anything else is left alone.
        let odd = Error::new(ErrorKind::InvalidInput, "path must be shorter than SUN_LEN");
        assert_eq!(ipc_connect_error(&odd, target), odd.to_string());
        // A plain "stopped" text is not "not running" either.
        assert!(!error_means_not_running(&ipc_io_error(&Error::from(
            ErrorKind::BrokenPipe
        ))));
    }

    /// Phase 6a (P6.10): a raven-node from before the learning ops answers
    /// them `IPC_FRAME`, and one with the learning gate shut answers
    /// `LEARNING_HOLD`: both are `Ok(None)`, so the caller keeps today's
    /// static order. The op's own answer is passed through; any other
    /// error, an unexpected answer or no service at all is an `Err`.
    #[test]
    fn learning_plan_falls_back_on_ipc_frame_and_hold() {
        let key = "ab".repeat(32);
        let error = |code: &str| {
            Ok(IpcResponse::Error {
                v: IPC_VERSION,
                code: code.into(),
                message: "text".into(),
            })
        };
        for code in ["IPC_FRAME", "LEARNING_HOLD"] {
            assert_eq!(
                learning_plan_with(&key, |_| error(code)),
                Ok(None),
                "{code}"
            );
            assert_eq!(
                learning_reset_with(None, |_| error(code)),
                Ok(None),
                "{code}"
            );
        }
        let plan = learning_plan_with(&key, |req| {
            assert_eq!(
                req,
                &IpcRequest::LearningPlan {
                    v: IPC_VERSION,
                    peer_pub_hex: key.clone(),
                }
            );
            Ok(IpcResponse::LearningPlan {
                v: IPC_VERSION,
                order: vec!["internet_dial".into(), "lan_dial".into()],
                why: "learn: state=on order=internet,lan why=faster".into(),
                state: "on".into(),
                carry: vec![raven_core::ipc::LearningCarry {
                    peer_pub_hex: "cd".repeat(32),
                    met: "often".into(),
                    delivered: 3,
                    outcomes: 4,
                }],
            })
        });
        assert_eq!(
            plan,
            Ok(Some(LearningPlan {
                order: vec!["internet_dial".into(), "lan_dial".into()],
                why: "learn: state=on order=internet,lan why=faster".into(),
                state: "on".into(),
                carry: vec![raven_core::ipc::LearningCarry {
                    peer_pub_hex: "cd".repeat(32),
                    met: "often".into(),
                    delivered: 3,
                    outcomes: 4,
                }],
            }))
        );
        for (peer, want) in [(Some(key.as_str()), Some(key.clone())), (None, None)] {
            let cleared = learning_reset_with(peer, |req| {
                assert_eq!(
                    req,
                    &IpcRequest::LearningReset {
                        v: IPC_VERSION,
                        peer_pub_hex: want.clone(),
                    }
                );
                Ok(IpcResponse::LearningReset {
                    v: IPC_VERSION,
                    cleared: 3,
                })
            });
            assert_eq!(cleared, Ok(Some(3)));
        }
        // Any other error keeps its code; an unexpected answer and a service
        // that is not running are errors, not "no learning".
        assert_eq!(
            learning_plan_with(&key, |_| error("INTERNAL")),
            Err("INTERNAL: text".into())
        );
        assert_eq!(
            learning_reset_with(None, |_| error("IPC_VERSION")),
            Err("IPC_VERSION: text".into())
        );
        let pong = || Ok(IpcResponse::Pong { v: IPC_VERSION });
        assert!(learning_plan_with(&key, |_| pong())
            .unwrap_err()
            .contains("unexpected answer to LearningPlan"));
        assert!(learning_reset_with(None, |_| pong())
            .unwrap_err()
            .contains("unexpected answer to LearningReset"));
        let down = format!("{NOT_RUNNING}; {START_HINT}");
        let err = learning_plan_with(&key, |_| Err(down.clone())).unwrap_err();
        assert!(error_means_not_running(&err), "{err}");
    }

    #[cfg(unix)]
    mod unix {
        use super::super::test_support::{short_tempdir, spawn_pong_server};
        use super::*;
        use std::cell::Cell;
        use std::io::{Error, ErrorKind};

        #[test]
        fn zero_budget_is_a_single_attempt() {
            let attempts = Cell::new(0u32);
            let err = connect_with_retry::<()>(Duration::ZERO, || {
                attempts.set(attempts.get() + 1);
                Err(Error::from(ErrorKind::ConnectionRefused))
            })
            .unwrap_err();
            assert_eq!(attempts.get(), 1);
            assert_eq!(err.kind(), ErrorKind::ConnectionRefused);
        }

        #[test]
        fn transient_connect_errors_are_retried_until_success() {
            let attempts = Cell::new(0u32);
            let got = connect_with_retry(Duration::from_secs(30), || {
                attempts.set(attempts.get() + 1);
                match attempts.get() {
                    1 => Err(Error::from(ErrorKind::NotFound)),
                    2 => Err(Error::from(ErrorKind::ConnectionRefused)),
                    3 => Err(Error::from(ErrorKind::WouldBlock)),
                    _ => Ok(attempts.get()),
                }
            })
            .unwrap();
            assert_eq!(got, 4);
        }

        #[test]
        fn non_transient_connect_errors_are_not_retried() {
            let attempts = Cell::new(0u32);
            let err = connect_with_retry::<()>(Duration::from_secs(30), || {
                attempts.set(attempts.get() + 1);
                Err(Error::from(ErrorKind::PermissionDenied))
            })
            .unwrap_err();
            assert_eq!(attempts.get(), 1);
            assert_eq!(err.kind(), ErrorKind::PermissionDenied);
        }

        #[test]
        fn retry_is_bounded_by_the_budget() {
            let attempts = Cell::new(0u32);
            let err = connect_with_retry::<()>(Duration::from_millis(400), || {
                attempts.set(attempts.get() + 1);
                Err(Error::from(ErrorKind::NotFound))
            })
            .unwrap_err();
            assert!(attempts.get() >= 2, "retried at least once");
            assert_eq!(err.kind(), ErrorKind::NotFound, "last error is returned");
        }

        #[test]
        fn missing_socket_fails_fast_without_retry_budget() {
            let dir = short_tempdir();
            let err = ipc_request_timeout(dir.path(), &ping(), Duration::from_secs(1)).unwrap_err();
            assert!(err.contains("No such file"), "{err}");
            assert!(error_means_not_running(&err), "{err}");
            assert!(err.contains("ash listen"), "{err}");
            assert!(!ipc_daemon_up(dir.path()));
        }

        /// A crashed service leaves its socket file behind: connecting is refused.
        /// Same verdict as a missing socket, never "Connection refused (os error 61)"
        /// on its own.
        #[test]
        fn stale_socket_is_reported_as_not_running() {
            let dir = short_tempdir();
            let sock = raven_core::default_socket_path(dir.path());
            drop(std::os::unix::net::UnixListener::bind(&sock).unwrap());
            assert!(sock.exists(), "dropping a listener leaves the socket file");
            let err = ipc_request_timeout(dir.path(), &ping(), Duration::from_secs(1)).unwrap_err();
            assert!(error_means_not_running(&err), "{err}");
            assert!(err.contains("ash listen"), "{err}");
            assert!(
                err.contains("Connection refused"),
                "OS text kept at the end: {err}"
            );
        }

        #[test]
        fn client_round_trips_against_a_live_socket() {
            let dir = short_tempdir();
            spawn_pong_server(&raven_core::default_socket_path(dir.path()));
            assert!(ipc_daemon_up(dir.path()));
            assert!(ipc_daemon_up_within(dir.path(), Duration::from_secs(2)));
            assert_eq!(
                ipc_request_retrying_connect(dir.path(), &ping(), Duration::from_secs(2)).unwrap(),
                IpcResponse::Pong { v: IPC_VERSION }
            );
        }

        /// The learning helpers over a real socket: a service that decodes
        /// requests as raven-node does and answers the learning hold (or,
        /// for an op it does not know, `IPC_FRAME`) gives `Ok(None)`.
        #[test]
        fn learning_helpers_fall_back_over_a_live_socket() {
            use std::os::unix::net::UnixListener;
            let dir = short_tempdir();
            let listener = UnixListener::bind(raven_core::default_socket_path(dir.path())).unwrap();
            let server = std::thread::spawn(move || {
                for code in ["LEARNING_HOLD", "IPC_FRAME"] {
                    let (mut stream, _) = listener.accept().unwrap();
                    let mut len = [0u8; 4];
                    stream.read_exact(&mut len).unwrap();
                    let mut frame = len.to_vec();
                    frame.resize(4 + u32::from_be_bytes(len) as usize, 0);
                    stream.read_exact(&mut frame[4..]).unwrap();
                    assert!(raven_core::decode_request(&frame).is_ok());
                    let resp = IpcResponse::Error {
                        v: IPC_VERSION,
                        code: code.into(),
                        message: code.into(),
                    };
                    stream
                        .write_all(&raven_core::encode_response(&resp).unwrap())
                        .unwrap();
                }
            });
            assert_eq!(learning_plan(dir.path(), &"ab".repeat(32)), Ok(None));
            assert_eq!(learning_reset(dir.path(), None), Ok(None));
            server.join().unwrap();
        }

        /// A daemon that accepts and reads the request but never answers must
        /// not hang the client past its read timeout.
        #[test]
        fn stalled_server_times_out_instead_of_hanging() {
            use std::os::unix::net::UnixListener;
            use std::sync::mpsc::channel;
            let dir = short_tempdir();
            let listener = UnixListener::bind(raven_core::default_socket_path(dir.path())).unwrap();
            let (done_tx, done_rx) = channel::<()>();
            let request_len = encode_request(&ping()).unwrap().len();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = vec![0u8; request_len];
                stream.read_exact(&mut buf).unwrap();
                // Hold the connection open, silent, until the client gave up.
                let _ = done_rx.recv();
            });
            let result = ipc_request_timeout(dir.path(), &ping(), Duration::from_millis(150));
            let _ = done_tx.send(());
            server.join().unwrap();
            let err = result.expect_err("silent server must yield a timeout error");
            assert!(err.contains("did not answer in time"), "{err}");
            assert!(!error_means_not_running(&err), "stuck is not absent: {err}");
        }
    }

    /// E2 r9: `Arrivals` and `ContactReach` answers as the CLI reads them;
    /// an older raven-node (`IPC_FRAME`) gives nothing, never an error.
    #[test]
    fn arrivals_and_contact_reach_read_their_answers_and_tolerate_an_old_node() {
        let rows = arrivals_with(|_| {
            Ok(IpcResponse::Arrivals {
                v: IPC_VERSION,
                rows: vec![
                    raven_core::ipc::ArrivalRow {
                        message_id_hex: "AB".repeat(16),
                        via: "tor".into(),
                        age_s: 3,
                    },
                    raven_core::ipc::ArrivalRow {
                        message_id_hex: "cd".repeat(16),
                        via: "carrier pigeon".into(),
                        age_s: 3,
                    },
                ],
                delivered: Vec::new(),
            })
        });
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows.get(&"ab".repeat(16)),
            Some(&raven_core::arrivals::ArrivedVia::Tor)
        );
        let old = |_: &IpcRequest| {
            Ok(IpcResponse::Error {
                v: IPC_VERSION,
                code: "IPC_FRAME".into(),
                message: "unknown variant".into(),
            })
        };
        assert!(arrivals_with(old).is_empty());
        assert_eq!(contact_reach_with(&"ef".repeat(32), &[], old), None);
        let got = contact_reach_with(&"ef".repeat(32), &[], |req| {
            assert!(matches!(req, IpcRequest::ContactReach { .. }));
            Ok(IpcResponse::ContactReach {
                v: IPC_VERSION,
                lan_seen_s: Some(30),
                failed: Vec::new(),
                tor_busy: true,
            })
        });
        assert_eq!(
            got,
            Some(ContactReach {
                lan_seen_s: Some(30),
                failed: Vec::new(),
                tor_busy: true,
            })
        );
    }

    /// The send names its routes in the request; raven-node's answer names a
    /// failed one by index, with its error address-free; the send puts its
    /// own dial back.
    #[test]
    fn contact_reach_names_routes_by_index_and_the_send_puts_its_dial_back() {
        let routes = vec![
            ("onion".to_string(), format!("onion:{}", "ab".repeat(32))),
            ("lan_dial".to_string(), "192.168.1.20:7420".to_string()),
        ];
        let got = contact_reach_with(&"ef".repeat(32), &routes, |req| {
            let IpcRequest::ContactReach { routes: asked, .. } = req else {
                panic!("{req:?}");
            };
            assert_eq!(asked.len(), 2);
            assert_eq!(asked[1].dial, "192.168.1.20:7420");
            Ok(IpcResponse::ContactReach {
                v: IPC_VERSION,
                lan_seen_s: None,
                failed: vec![
                    raven_core::ipc::RouteFailure {
                        carrier: "lan_dial".into(),
                        route: 1,
                        age_s: 7,
                        error: "LAN dial to <local address> failed: connection refused".into(),
                    },
                    // Out of range, or a carrier that does not match: dropped.
                    raven_core::ipc::RouteFailure {
                        carrier: "lan_dial".into(),
                        route: 5,
                        age_s: 1,
                        error: String::new(),
                    },
                    raven_core::ipc::RouteFailure {
                        carrier: "lan_dial".into(),
                        route: 0,
                        age_s: 1,
                        error: String::new(),
                    },
                ],
                tor_busy: false,
            })
        })
        .unwrap();
        assert_eq!(
            got.failed,
            vec![RouteFailure {
                carrier: "lan_dial".into(),
                dial: "192.168.1.20:7420".into(),
                age_s: 7,
                error: "LAN dial to 192.168.1.20:7420 failed: connection refused".into(),
            }]
        );
    }
}
