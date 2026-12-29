// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Monero-dialect stratum client for RandomX pools.
//!
//! Pools that accept unmodified xmrig for Tari RandomXT (e.g. Kryptex's
//! `xtm-rx-*` servers) speak the Monero pool protocol, not the
//! `mining.*` stratum family:
//!
//! - `login`  `{login, pass, agent}` → `{id, job, status}`: `id` is a
//!   session handle echoed in every later request.
//! - `job`    (server push, no id): replaces the active job.
//! - `submit` `{id, job_id, nonce, result}` → `{status: "OK"}` or an error.
//! - `keepalive` `{id}`: send periodically; pools drop silent miners.
//!
//! The job payload is the 76-byte Tari RandomXT blob (verified live
//! against xtm-rx-us.kryptex.network:7038):
//!
//! ```text
//! | 3 bytes | 32 bytes       | 8 bytes        | 1 byte  | 32 bytes  |
//! | zeros   | mining hash    | nonce (BE u64) | pow = 2 | pow data  |
//! ```
//!
//! Monero (xmr) pools serve standard rx/0 blobs over the identical
//! envelope: nonzero version varints up front, a 4-byte u32 nonce at
//! 39..43 (native LE field, stamped big-endian on submit), and pool-specific
//! trailing data after it (Kryptex appends a per-connection salt).
//! The stratum path classifies each blob (`randomxt::classify_stratum_blob`)
//! and mines either layout with the same loop: the share check
//! (`hash[24..32]` LE vs `u64::MAX / difficulty`) and the hex-target
//! difficulty convention are identical; only the nonce field encoding and
//! the nonce space differ (Tari: 8-byte BE at 35, full u64 clamped by the
//! width probe; Monero: 4-byte field at 39, inherently u32).
//!
//! xmrig mines both layouts with one code path: it writes its per-thread
//! extra nonce at offset 35 (the high 4 bytes of the u64 nonce) and
//! iterates the main 4-byte nonce at the standard Monero offset 39 (the
//! low 4 bytes), and together they form the full 64-bit big-endian header
//! nonce. xtminer chunks the full u64 space across VMs directly (same
//! model as the proxy path), so the whole 8-byte nonce is written by the
//! hot loop (Tari layout); Monero jobs write only the 4-byte field at 39
//! (big-endian, see `randomxt::write_nonce_fmt`) and sweep the u32 space
//! per job.
//!
//! The `target` field follows xmrig's 8-hex-char convention: the hex
//! string is a 4-byte little-endian u32 (`tmp`); xmrig's share target is
//! `u64::MAX / (u32::MAX / tmp)`, which under xtminer's
//! `hash < u64::MAX / difficulty` check equals pool difficulty
//! `u32::MAX / tmp`. The share check compares hash bytes [24..32] as a
//! little-endian u64 against `u64::MAX / difficulty`, the same mapping
//! the proxy path uses with an explicit difficulty.
//!
//! Login address: pools take `WALLET/WORKER` (Kryptex) or `WALLET.WORKER`;
//! the configured separator is used verbatim, so both forms are reachable.

use crate::algo::randomxt;
use crate::config::PoolEntry;
use crate::mining::VmMiningCtx;
use crate::notifications::Event;
use crate::randomx_state::{PrepareStatus, WaitOutcome};
use nexus::stratum::login_string as shared_login_string;
use nexus::stratum_async::{self, SessionConfig};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufReader, Read};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, warn};
// ── Monero-dialect framing constants ────────────────────────────────────────
// Moved from `nexus::stratum` on 2026-12-17: these are specific to the
// Monero pool protocol (edgecase's C29 dialect needs none of them), so they
// live with the miner that owns this protocol.

/// Idle cap between keepalives while waiting for a job push.
pub const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(30);
/// Pause before reconnecting after a dropped connection or login failure.
pub const RECONNECT_DELAY: Duration = Duration::from_secs(5);
/// Login response deadline: upper bound across successful reads. A silent
/// pool fails earlier: any read error (including READ_TIMEOUT) is fatal
/// during login, so the 30 s bound applies only while interim lines keep
/// arriving without a matching reply.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(30);

/// JSON-RPC id of the login request (pools echo it in the reply; the reader
/// loop correlates by id and must not count the login reply as a share).
pub const LOGIN_REQUEST_ID: u64 = 1;
/// JSON-RPC id of every keepalive request.
pub const KEEPALIVE_REQUEST_ID: u64 = 2;
/// First correlating id handed to a queued share submit (submits count up
/// from here; 1/2 are reserved for login/keepalive so a pool echoing a
/// stale id can never be mistaken for a share reply).
pub const FIRST_SUBMIT_ID: u64 = 100;

/// Maximum bytes for a single stratum line (login replies AND session
/// pushes/replies). A malicious or broken pool must not be able to grow an
/// unbounded `String` in the reader loop; a newline-less flood would OOM
/// the miner. Any line longer than this (no newline within the cap) is a
/// transport error: the session disconnects, takes a strike, reconnects.
pub const MAX_LINE_BYTES: usize = 1024 * 1024;
/// How long a submit waits for transport confirmation before the connection
/// is considered lost.
pub const SUBMIT_ACK_TIMEOUT: Duration = Duration::from_secs(10);

/// Build the stratum login string (nexus code): `WALLET[SEP]WORKER`,
/// bare wallet when the worker id is empty (snipanet parses the whole field
/// as an address).
/// Test-only wrapper over the shared nexus login builder: production builds
/// the login per connection in `run_connection` (donation-aware), so this
/// exists only to exercise the separator/worker formatting.
#[cfg(test)]
fn login_string(cfg: &PoolEntry) -> String {
    shared_login_string(&cfg.wallet_address, &cfg.worker_id, &cfg.worker_separator)
}

/// Parse a stratum job (login result or `job` push) into a prepared job,
/// under the active engine's PoW variant. The algorithm path owns blob
/// validation (per-layout classification: Tari RandomXT or Monero rx/0;
/// plus difficulty > 0); malformed jobs are skipped, never fatal. Under the
/// rx/2 engine a Tari-shaped blob is rejected: Tari stays RandomX v1, so a
/// v2 hash of it would be uniformly wrong.
pub fn parse_job(
    raw: &Value,
    nonce_width_bits: u8,
    algo: &'static dyn crate::algo::PoWAlgorithm,
) -> Result<crate::algo::PreparedJob, String> {
    let blob_hex = raw
        .get("blob")
        .and_then(Value::as_str)
        .ok_or_else(|| "job missing blob".to_string())?;
    let blob = hex::decode(blob_hex).map_err(|e| format!("blob hex: {e}"))?;
    let seed_hex = raw.get("seed_hash").and_then(Value::as_str).unwrap_or("");
    let job_id = raw
        .get("job_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    // Difficulty: prefer an explicit integer "difficulty" field; otherwise
    // derive it from the xmrig-style hex "target".
    let difficulty = match raw.get("difficulty").and_then(Value::as_u64) {
        Some(d) if d > 0 => d,
        _ => {
            let target_hex = raw
                .get("target")
                .and_then(Value::as_str)
                .ok_or_else(|| "job has neither difficulty nor target".to_string())?;
            target_to_difficulty(target_hex)?
        }
    };

    if difficulty < MIN_JOB_DIFFICULTY {
        // A pool that serves a sub-floor difficulty turns the share check
        // into `hash < u64::MAX / 1`: every hash "solves" (snipanet served
        // difficulty 1 on 2026-11-28; the resulting SOLUTION FOUND flood
        // grew the log ~98M lines in 100 minutes and the share flood got
        // the connection dropped). Reject like any other malformed job:
        // the caller logs a warning and keeps mining the last good job.
        return Err(format!(
            "job difficulty {difficulty} is below the share-difficulty floor {MIN_JOB_DIFFICULTY}; pool misbehavior"
        ));
    }

    let source = crate::algo::JobSource::StratumJob {
        blob,
        seed_hash_hex: seed_hex.to_string(),
        difficulty,
        job_id: job_id.clone(),
    };
    randomxt::prepare_stratum_job(
        &source,
        nonce_width_bits,
        algo.flags().contains(randomx_rs::RandomXFlag::FLAG_V2),
    )
    .map_err(|e| e.0)
}

/// xmrig's `setTarget` for an 8-hex-char target: the 4 bytes are read as a
/// little-endian u32 (`target_u32`), and xmrig's share target becomes
/// `u64::MAX / (u32::MAX / target_u32)` ≈ `target_u32 * 2^32`. Since both
/// miners' share check is `hash < u64::MAX / difficulty`, the equivalent
/// pool difficulty is `u32::MAX / target_u32` (verified against live
/// xtm-rx targets: f1290000 → target_u32 10737 → diff 400015; e2530000 →
/// target_u32 21474 → diff 200007). Moved from `nexus::stratum` on
/// 2026-12-17: single-consumer code does not belong in the shared crate.
pub fn target_to_difficulty(target_hex: &str) -> Result<u64, String> {
    let bytes = hex_decode(target_hex)?;
    if bytes.len() != 4 {
        return Err(format!(
            "unsupported target length {} (expected 4 bytes / 8 hex chars)",
            bytes.len()
        ));
    }
    let target_u32 = u32::from_le_bytes(bytes.try_into().unwrap());
    if target_u32 == 0 {
        return Err("target is zero".to_string());
    }
    let difficulty = u32::MAX as u64 / target_u32 as u64;
    // Unreachable: target_u32 is a nonzero u32, so u32::MAX/target_u32 >= 1
    // always; the zero case is handled by the target_u32 == 0 check above.
    // Kept as a defensive guard against future refactors of that check.
    if difficulty == 0 {
        return Err("target above u32::MAX; zero difficulty".to_string());
    }
    Ok(difficulty)
}

/// Hex decode with a clean error (kept self-contained rather than pulling
/// in a hex-crate dependency for this one call site).
fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if !s.len().is_multiple_of(2) {
        return Err(format!("odd-length hex string: {s}"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|e| format!("hex decode: {e}")))
        .collect()
}

/// Sentinel error: the selected pool is a different work source than this
/// driver handles; the supervisor (mining::start_mining) switches drivers on
/// it. Not a failure; no error log, no notification.
pub const WORK_SOURCE_SWITCH: &str = "WORK_SOURCE_SWITCH";

// ── Donation-session pool routing ───────────────────────────────────────────
// Donation recipients are hard-coded Tari addresses (nexus::donation). A pool
// whose configured login wallet is a Monero address rejects that login
// outright: the operator's own donation percentage would be paid as failed
// logins instead of donated hashrate. When a donation slot opens on such a
// pool, the donation session therefore runs on an XTM pool instead, and the
// operator keeps mining their own pool with their own wallet the rest of the
// time.

/// Consecutive failed donation sessions before the miner gives up on the
/// slot and finishes it on the operator pool (operator wallet, no
/// re-attempts until the slot closes). Bounded: a dead fallback pool costs a
/// few connect timeouts per donation slot, never the slot's whole duration.
const DONATION_SESSION_GIVE_UP: u32 = 3;

/// Clamp band for the static donation login difficulty (LuckyPool's
/// `WALLET=DIFF.WORKER` login-string infix). The operator's most recent
/// job difficulty is carried into the donation login so donation share
/// cadence matches the operator pool; a zero cell (no operator job seen
/// yet) is skipped and wild values are bounded; pools apply their own
/// floors/ceilings regardless (observed floor ~20k on ca-tarirx).
/// Lowest job difficulty a stratum pool may serve. Real pools vardiff down
/// to a few thousand at most for a rig this size; anything below is a
/// protocol violation (or a deliberate eviction trick; snipanet serves
/// difficulty 1 when it wants a miner gone). At difficulty 1 the share
/// check passes for every hash, so the floor doubles as flood protection:
/// reject the job (skipped, never fatal) and keep hashing the last good one.
pub const MIN_JOB_DIFFICULTY: u64 = 100;

const MIN_DONATION_LOGIN_DIFF: u64 = 50_000;
const MAX_DONATION_LOGIN_DIFF: u64 = 50_000_000;

/// Resolve the static login difficulty for a donation session's login
/// string: the operator's most recent job difficulty, clamped to a sane
/// band. `None` = no infix (no operator job seen yet, so the pool's own
/// default applies).
fn donation_login_diff(operator_most_recent: u64) -> Option<u64> {
    match operator_most_recent {
        0 => None,
        d => Some(d.clamp(MIN_DONATION_LOGIN_DIFF, MAX_DONATION_LOGIN_DIFF)),
    }
}

/// Does this pool URL support the static login-difficulty infix? The infix
/// corrupts a wallet on a pool that doesn't parse it, so this is gated on
/// the pool naming itself luckypool or lproute.com (the infix is a LuckyPool
/// convention, verified on ca-tarirx.luckypool.io:9118, 2026-11-11).
///
/// LuckyPool moved its endpoint front names to `*.lproute.com` (the
/// `*.<coin>.luckypool.io` / `<coin>-<region>.luckypool.io` names still
/// resolve to the same servers). Re-verified 2026-12-20: ca/eu/us-east
/// `.lproute.com:9118` honor the infix: bare wallet → `c5a70000` (~100k),
/// `=1000000` → `c6100000` (~1,000,116). The pool vardiffs from that
/// starting point unless the infix pins a static difficulty. Both name
/// families must match, or a migrated endpoint silently loses the
/// static-diff login.
fn pool_supports_static_login_diff(url: &str) -> bool {
    let url = url.to_ascii_lowercase();
    url.contains("luckypool") || url.contains("lproute.com")
}

/// Which pool a DONATION session should run on (`None` = no switch: either
/// no donation slot is open, or the selected pool itself can take the Tari
/// donation login). When the slot is open and the selected pool's wallet is
/// a Monero address, the session runs on the first chain entry that can
/// accept it (enabled, stratum, non-Monero wallet), or, when the chain has
/// no such entry, on a synthetic session at `fallback_pool_url`
/// (`donations.fallback_pool_url`), cloned from the selected entry so worker
/// id / separator / password (rig attribution) carry over. A synthetic
/// session's wallet is the donation address: the entry's own wallet is
/// never used for the login, but the pre-login empty-wallet check must pass.
fn donation_session_pool(
    donation_open: bool,
    selected: &PoolEntry,
    chain: &[PoolEntry],
    fallback_url: &str,
) -> Option<PoolEntry> {
    if !donation_open || !crate::config::wallet_is_monero(&selected.wallet_address) {
        return None;
    }
    if let Some(p) = chain.iter().find(|p| {
        p.enabled
            && p.work_source == "stratum"
            && !crate::config::wallet_is_monero(&p.wallet_address)
    }) {
        let mut entry = p.clone();
        // Donation sessions log in with the donation address; an entry with
        // an empty wallet would trip the login pre-check.
        if entry.wallet_address.is_empty() {
            entry.wallet_address = nexus::donation::DEVELOPERS_ADDRESS.to_string();
        }
        return Some(entry);
    }
    let mut entry = selected.clone();
    entry.url = fallback_url.to_string();
    entry.wallet_address = nexus::donation::DEVELOPERS_ADDRESS.to_string();
    Some(entry)
}

// ── Nonce-width auto-detection ──────────────────────────────────────────────
// Pools differ in how much of the 8-byte header nonce a submit may carry:
// xmrig-style pools only parse the low u32 (8 hex chars), while Kryptex and
// snipanet parse the full 64 bits (16 hex). Instead of manual config, each
// pool is probed ONCE per process: a dummy submit with a 16-hex nonce and a
// zero result. A u32-only pool cannot parse the nonce and answers with a
// nonce-specific PARSE error; a 64-bit pool parses it and answers with an
// ordinary share error (a zero result never meets difficulty anyway).
// Verified live 2026-10-26:
//   turx.luckypool.io:10118        → "Invalid nonce hex"      ⇒ 32-bit
//   xtm-rx-us.kryptex.network:7038 → "Invalid share"          ⇒ 64-bit
//   pool-global.tari.snipanet.com  → "share does not meet …"  ⇒ 64-bit

/// Dummy 16-hex nonce for the width probe (in-range for 64-bit parsers,
/// unparseable for u32-only pools).
const PROBE_NONCE_HEX: &str = "0011223344556677";

/// Classify the error text of the width-probe submit reply. `None` = no
/// usable reply (probe inconclusive; caller defaults to 64-bit).
fn classify_nonce_probe(error_text: Option<&str>) -> Option<u8> {
    match error_text {
        None => None,
        Some(t) => {
            if t.to_ascii_lowercase().contains("nonce") {
                Some(32)
            } else {
                Some(64)
            }
        }
    }
}

/// Extract a stringish JSON-RPC id field (pools return string or number).
fn json_stringish(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

/// Read newline-framed JSON lines until one carries the wanted JSON-RPC id.
/// None = EOF / read error / line longer than `MAX_LINE_BYTES`.
///
/// The cap is enforced DURING accumulation, not after a full-line read: an
/// unbounded `read_line` would let a hostile pool grow the buffer without
/// limit by dribbling bytes slower than the 8s read timeout (each successful
/// read resets it): the same threat model the async transport's capped
/// reads address. A line over the cap is a transport error: drop the
/// connection and let the probe fall back to its default width.
fn read_id_frame<R: Read>(reader: &mut BufReader<R>, id: &str) -> Option<Value> {
    /// Parse one complete line; Some(frame) if it carries the wanted id.
    fn matching(line: &[u8], id: &str) -> Option<Value> {
        let text = String::from_utf8_lossy(line);
        serde_json::from_str::<Value>(text.trim())
            .ok()
            .filter(|v| json_stringish(v.get("id")).as_deref() == Some(id))
    }

    let mut pending = Vec::new(); // current line, possibly incomplete
    loop {
        let mut chunk = [0u8; 4096];
        match reader.read(&mut chunk) {
            Ok(0) => break, // EOF; process whatever is left in `pending` below
            Err(_) => return None,
            Ok(n) => pending.extend_from_slice(&chunk[..n]),
        }
        // Process every complete line now buffered (a single read can carry
        // several); the tail (bytes after the last newline) is the current
        // incomplete line.
        let mut start = 0;
        while let Some(rel) = pending[start..].iter().position(|&b| b == b'\n') {
            let end = start + rel;
            if let Some(v) = matching(&pending[start..end], id) {
                return Some(v);
            }
            start = end + 1;
        }
        pending.drain(..start);
        // Cap the CURRENT line only: a hostile pool must not be able to grow
        // an unterminated line without bound (dribbling defeats the read
        // timeout). Complete lines of any volume are fine.
        if pending.len() > MAX_LINE_BYTES {
            return None; // over cap: drop the connection
        }
    }
    // EOF: a final unterminated line is still honored (pre-existing behavior).
    if !pending.is_empty() {
        matching(&pending, id)
    } else {
        None
    }
}

/// Probe a pool's accepted submit width: connect, login, submit one dummy
/// 16-hex-nonce share, classify the error. Blocking (runs on a blocking
/// thread); returns None on any transport/protocol trouble.
fn probe_nonce_width(host_port: &str, login: &str, pass: &str, agent: &str) -> Option<u8> {
    use std::io::Write;

    let addr = host_port.to_socket_addrs().ok()?.next()?;
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(8))).ok()?;
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .ok()?;
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut writer = stream;

    let req = json!({
        "jsonrpc": "2.0", "id": 1, "method": "login",
        "params": {"login": login, "pass": pass, "agent": agent}
    });
    writeln!(writer, "{req}").ok()?;
    let reply = read_id_frame(&mut reader, "1")?;

    let result = reply.get("result")?.clone();
    let sid = json_stringish(result.get("id"))?;
    let job = result.get("job")?.clone();
    let job_id = job.get("job_id")?.as_str()?.to_string();

    let sub = json!({
        "jsonrpc": "2.0", "id": 2, "method": "submit",
        "params": {"id": sid, "job_id": job_id, "nonce": PROBE_NONCE_HEX, "result": "0".repeat(64)}
    });
    writeln!(writer, "{sub}").ok()?;

    let reply = read_id_frame(&mut reader, "2")?;
    let err = reply
        .get("error")
        .and_then(Value::as_object)
        .and_then(|e| e.get("message"))
        .and_then(Value::as_str);
    classify_nonce_probe(err)
}

/// Resolve the accepted submit width for a pool URL, probing once per
/// process and caching the verdict (per-URL) across reconnects and hot
/// reloads: a pool pays for exactly one dummy submit per miner lifetime,
/// not per connection.
async fn resolve_nonce_width(
    cache: &Mutex<HashMap<String, u8>>,
    url: &str,
    login: &str,
    pass: &str,
    agent: &str,
) -> u8 {
    if let Some(&w) = cache.lock().unwrap_or_else(|p| p.into_inner()).get(url) {
        return w;
    }
    crate::console::info_dim("Probing pool's accepted submit width (16-hex nonce test)…");
    let probed = {
        let url = url.to_string();
        let login = login.to_string();
        let pass = pass.to_string();
        let agent = agent.to_string();
        tokio::task::spawn_blocking(move || probe_nonce_width(&url, &login, &pass, &agent))
            .await
            .unwrap_or(None)
    };
    let width = match probed {
        Some(w @ (32 | 64)) => {
            if w == 32 {
                crate::console::info_dim(
                    "Auto-detected: 32-bit; pool parses only the low u32 (8-hex submits)",
                );
            } else {
                crate::console::info_dim(
                    "Auto-detected: 64-bit; pool parses full 8-byte nonces (16-hex submits)",
                );
            }
            w
        }
        _ => {
            warn!("Nonce-width probe inconclusive; defaulting to 64-bit");
            64
        }
    };
    cache
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .insert(url.to_string(), width);
    width
}

// ── Async session dialect (nexus::stratum_async) ────────────────────────────
// The transport core (bounded connect, bounded handshake with leftover
// re-injection, the select-loop reader/writer task, capped reads, bounded
// writes) lives in nexus::stratum_async; everything protocol-specific (the
// Monero-dialect login, job parsing, id-correlated submit accounting,
// keepalive) is implemented here, mirroring the sync nexus::stratum reader
// loop (and xtminer's ReaderHooks) it replaces line for line.

/// What the session task emits to the mining loop.
#[derive(Debug)]
enum SessionEvent {
    /// A parsed job was installed (a `job` push, or the login reply's first
    /// job on the interim-notification-first path where the reply is
    /// processed by `on_line`). The job itself is installed into the
    /// dialect's job slot; this event is the instant wake (the payload feeds
    /// the debug line, keeping one log entry per installed job like the
    /// sync `on_job_installed` hook).
    Job(crate::algo::PreparedJob),
    /// The late login reply failed (interim-notification-first pools, where
    /// the handshake tolerated a non-reply first line). Carries the exact
    /// error string the sync login produced, so run_connection's
    /// Rejected/Transient classification is unchanged.
    LoginFailed(String),
}

/// xtminer's stratum dialect for the async session core: per-connection
/// protocol state (the probed nonce width, the pool's login session id, the
/// pending-submit correlation map) plus the share/failover accounting the
/// sync `ReaderHooks` carried. Shared (`Arc`) between the handshake, the
/// session task and the mining loop.
struct XtStratumDialect {
    /// Full login string (donation-aware, including the luckypool
    /// static-difficulty infix), built per connection in `run_connection`.
    login: String,
    password: String,
    agent: String,
    nonce_width: u8,
    /// The active engine (algorithm registry): decides which PoW variant
    /// stratum jobs are parsed under (rx/2 rejects Tari-shaped blobs).
    algo: &'static dyn crate::algo::PoWAlgorithm,
    /// Failover accounting index; `None` on a donation session (see
    /// `run_connection`): gates operator-difficulty tracking and every
    /// pools report, exactly like the sync hooks' `accounting_index`.
    accounting: Option<usize>,
    pools: Arc<crate::pool_failover::PoolManager>,
    shares_good: Arc<AtomicU64>,
    shares_bad: Arc<AtomicU64>,
    /// Most recent operator job difficulty (donation hooks skip updates),
    /// feeds the donation login's static-difficulty infix.
    operator_difficulty: Arc<AtomicU64>,
    /// The newest parsed job (login job or push); the mining loop picks it
    /// up between windows. Same slot model the sync `Session` exposed.
    job_slot: Arc<Mutex<Option<crate::algo::PreparedJob>>>,
    /// The pool's login session id ("" until the login reply is processed).
    session_id: Mutex<String>,
    /// Correlation map: envelope id of an in-flight submit → the ack the
    /// submitting loop waits on. The verdict is `true` when the pool
    /// ACCEPTED the share, `false` on rejection; the driver maps it to
    /// the SolutionFound event status ("accepted"/"rejected"). Both paths
    /// sending `()` makes every stratum share notify as a
    /// rejected solution.
    pending_submits: Mutex<HashMap<u64, tokio::sync::oneshot::Sender<bool>>>,
    /// Next submit envelope id (counts up from FIRST_SUBMIT_ID; 1/2 stay
    /// reserved for login/keepalive so a pool echoing a stale id can never
    /// be mistaken for a share reply).
    next_submit_id: AtomicU64,
    keepalive_disabled: AtomicBool,
}

impl XtStratumDialect {
    /// True once the login reply has been processed (session id recorded).
    fn login_settled(&self) -> bool {
        !self
            .session_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .is_empty()
    }

    /// The pool session id (rides in every submit's `params.id`).
    fn session_id(&self) -> String {
        self.session_id
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    fn alloc_submit_id(&self) -> u64 {
        self.next_submit_id.fetch_add(1, Ordering::Relaxed)
    }

    fn register_pending(&self, id: u64, ack: tokio::sync::oneshot::Sender<bool>) {
        self.pending_submits
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(id, ack);
    }

    /// Install a parsed job: operator-difficulty tracking (operator
    /// sessions only; donation sessions must not overwrite it with their
    /// own) + the job slot. Mirrors the sync `on_job_installed` hook minus
    /// the wake, which is the `Job` event emission (pushes) or the mining
    /// loop's 200 ms slot poll (the login job).
    fn install_job(&self, job: &crate::algo::PreparedJob) {
        if self.accounting.is_some() {
            self.operator_difficulty
                .store(job.difficulty, Ordering::Relaxed);
        }
        *self.job_slot.lock().unwrap_or_else(|p| p.into_inner()) = Some(job.clone());
    }

    /// Validate the login reply exactly as the pre-async sync login loop in
    /// this module did: error → `login rejected`, no result →
    /// `no result`, session id and job required. On success: records the
    /// session id, installs the first job (a malformed first job is not
    /// fatal: wait for a push, like the sync session). Returns the parsed
    /// first job so the `on_line` late-login path can emit the `Job` wake.
    fn process_login_reply(&self, msg: &Value) -> Result<Option<crate::algo::PreparedJob>, String> {
        if let Some(err) = msg.get("error").filter(|e| !e.is_null()) {
            return Err(format!("login rejected: {err}"));
        }
        let result = match msg.get("result").filter(|r| !r.is_null()) {
            Some(r) => r.clone(),
            None => return Err("login response had no result".to_string()),
        };
        let session_id = result
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| "login response missing session id".to_string())?;
        let job = result
            .get("job")
            .cloned()
            .ok_or_else(|| "login response missing job".to_string())?;
        *self.session_id.lock().unwrap_or_else(|p| p.into_inner()) = session_id.to_string();
        info!("Stratum login OK (session {session_id})");
        // Login job malformed: not fatal, so wait for a push (both miners
        // skip malformed jobs rather than dying).
        match parse_job(&job, self.nonce_width, self.algo) {
            Ok(parsed) => {
                debug!(
                    "Stratum job {}: difficulty {}",
                    parsed.job_id, parsed.difficulty
                );
                self.install_job(&parsed);
                Ok(Some(parsed))
            }
            Err(_) => {
                debug!("Login job failed to parse; waiting for a job push");
                Ok(None)
            }
        }
    }
}

impl nexus::stratum_async::StratumDialect for XtStratumDialect {
    type Event = SessionEvent;

    /// The login frame (envelope identical to the sync session's): the
    /// donation-aware login string rides in `params.login`.
    fn login_frame(&self) -> String {
        json!({
            "jsonrpc": "2.0",
            "id": LOGIN_REQUEST_ID,
            "method": "login",
            "params": {"login": self.login, "pass": self.password, "agent": self.agent}
        })
        .to_string()
    }

    /// Process the login reply (the first line after the handshake write).
    /// The sync login loop tolerated interim notifications and garbage lines
    /// before the reply, consuming and discarding them, and kept waiting
    /// for the id==LOGIN_REQUEST_ID reply. The async core hands the dialect
    /// exactly one first line, so a non-reply first line gets the same
    /// treatment (tolerated, discarded, Ok) and the real reply is processed
    /// by `on_line` (the late-login path); run_connection's settlement
    /// wait bounds it with LOGIN_TIMEOUT exactly like the sync login loop.
    async fn on_handshake_reply(&self, line: &str) -> Result<(), String> {
        let msg: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            // Garbage line: the sync login loop skipped it and kept
            // waiting for the reply.
            Err(_) => return Ok(()),
        };
        if msg.get("id") != Some(&json!(LOGIN_REQUEST_ID)) {
            // Interim notification or stray reply: consumed and discarded,
            // exactly like the sync login loop's id filter.
            return Ok(());
        }
        self.process_login_reply(&msg).map(|_| ())
    }

    /// Route one post-handshake line: job pushes, the late login reply
    /// (interim-first-line pools), and id-correlated submit replies with
    /// share/failover accounting. A line-for-line port of the pre-async sync
    /// reader loop in this module, plus xtminer's ReaderHooks.
    async fn on_line(&self, line: &str, events: &tokio::sync::mpsc::UnboundedSender<SessionEvent>) {
        let msg: Value = match serde_json::from_str(line.trim()) {
            Ok(v) => v,
            Err(_) => return, // tolerate garbage lines, like the sync reader
        };
        let logged_in = self.login_settled();
        if let Some(method) = msg.get("method").and_then(Value::as_str) {
            match method {
                "job" => {
                    // Pre-login interim pushes stay discarded (the sync login
                    // loop consumed and dropped them).
                    if !logged_in {
                        return;
                    }
                    let params = msg.get("params").cloned().unwrap_or(Value::Null);
                    match parse_job(&params, self.nonce_width, self.algo) {
                        Ok(job) => {
                            self.install_job(&job);
                            let _ = events.send(SessionEvent::Job(job));
                        }
                        Err(e) => warn!("Malformed job push skipped: {e}"),
                    }
                }
                other => debug!("Unhandled stratum push: {other}"),
            }
            return;
        }
        if !logged_in {
            // The late login reply (the handshake's first line was an
            // interim notification). Failure tears the connection down via
            // the event; the strings are the sync login's verbatim so
            // run_connection's classification is unchanged.
            if msg.get("id") == Some(&json!(LOGIN_REQUEST_ID)) {
                match self.process_login_reply(&msg) {
                    Ok(Some(job)) => {
                        let _ = events.send(SessionEvent::Job(job));
                    }
                    Ok(None) => {}
                    Err(e) => {
                        let _ = events.send(SessionEvent::LoginFailed(e));
                    }
                }
            }
            return;
        }
        // A response to one of the miner's requests. Correlate by id (xmrig-style):
        // only replies matching a queued submit count toward share stats, and
        // keepalive and other replies never do.
        let msg_id = msg.get("id").and_then(Value::as_u64);
        let pending = msg_id.and_then(|id| {
            self.pending_submits
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .remove(&id)
        });
        let is_submit_reply = pending.is_some();

        if let Some(err) = msg.get("error").filter(|e| !e.is_null()) {
            let text = match err.get("message").and_then(Value::as_str) {
                Some(m) => match err.get("code").and_then(Value::as_i64) {
                    Some(c) => format!("{c}: {m}"),
                    None => m.to_string(),
                },
                None => err.to_string(),
            };
            if is_submit_reply {
                self.shares_bad.fetch_add(1, Ordering::Relaxed);
                // Sync on_share_rejected hook: visible verdict + global
                // counter + consecutive-rejection failover strike. The
                // helper's warn! IS the file line, one per sink.
                crate::console::warn_red(&format!("Share rejected: {text}"));
                if let Some(i) = self.accounting {
                    self.pools.report_share_rejection(i);
                }
                if let Some(ack) = pending {
                    // Verdict false: the driver must not print the green
                    // "submitted" line or notify an accepted solution.
                    let _ = ack.send(false);
                }
                return;
            }
            // Sync on_nonsubmit_error hook + keepalive disable-on-unknown-
            // method (LuckyPool/snipanet learn this on the first reply).
            debug!("Stratum error reply (not a share): {text}");
            let unknown_method = text.to_ascii_lowercase().contains("unknown method");
            if unknown_method && !self.keepalive_disabled.load(Ordering::Relaxed) {
                info!(
                    "Pool does not support keepalive; disabling it (errors were not share rejections)"
                );
                self.keepalive_disabled.store(true, Ordering::Relaxed);
            }
            return;
        }
        if is_submit_reply {
            self.shares_good.fetch_add(1, Ordering::Relaxed);
            // Sync on_share_accepted hook: visible verdict + global counter
            // + rejection-streak reset (an accepted share proves the pool's
            // validation path works). The helper's info! IS the file line, one per
            // sink, and it is at the default log level, which
            // matters: a "Share submitted!" with no verdict after it reads
            // like a lost reply.
            crate::console::info_highlight("Share accepted!", "1;32");
            if let Some(i) = self.accounting {
                self.pools.clear_share_rejections(i);
            }
            if let Some(ack) = pending {
                // Verdict true: the driver prints the green line and
                // notifies an ACCEPTED solution.
                let _ = ack.send(true);
            }
        } else {
            debug!("Stratum response: {msg}");
        }
    }
}

/// Wait for the login to settle after spawn: normally the handshake already
/// validated the reply; pools that push an interim notification before the
/// reply (tolerated, sync-login-style) settle here instead, bounded by
/// LOGIN_TIMEOUT exactly like the sync login loop. `event_rx` is borrowed
/// unconsumed events (the late login's job, any same-segment push) stay
/// queued for the mining loop.
async fn wait_for_login(
    dialect: &Arc<XtStratumDialect>,
    event_rx: &mut tokio::sync::mpsc::UnboundedReceiver<SessionEvent>,
) -> Result<(), ConnError> {
    if dialect.login_settled() {
        return Ok(());
    }
    let deadline = Instant::now() + LOGIN_TIMEOUT;
    loop {
        tokio::select! {
            ev = event_rx.recv() => match ev {
                // The late login reply's first job: settled.
                Some(SessionEvent::Job(_)) => return Ok(()),
                Some(SessionEvent::LoginFailed(e)) => {
                    if e.starts_with("login rejected") || e.contains("no result") {
                        return Err(ConnError::Rejected(e));
                    }
                    return Err(ConnError::Transient(e));
                }
                // The session task exited (pool closed / I/O error).
                None => {
                    return Err(ConnError::Transient(
                        "connection closed during login".to_string(),
                    ))
                }
            },
            _ = tokio::time::sleep(Duration::from_millis(50)) => {
                if dialect.login_settled() {
                    return Ok(());
                }
                if Instant::now() > deadline {
                    return Err(ConnError::Transient(
                        "timed out waiting for login response".to_string(),
                    ));
                }
            }
        }
    }
}

/// Send a keepalive when KEEPALIVE_INTERVAL has elapsed (pools drop silent
/// miners). The sync reader loop owned this cadence; the mining loop's
/// natural ticks (100 ms in the wait window, 200 ms while jobless) are the
/// new home. A send failure means the session task is gone; connection
/// lost.
fn maybe_send_keepalive(
    dialect: &XtStratumDialect,
    submit_tx: &tokio::sync::mpsc::UnboundedSender<String>,
    last_keepalive: &mut Instant,
) -> Result<(), MineStop> {
    if dialect.keepalive_disabled.load(Ordering::Relaxed)
        || last_keepalive.elapsed() < KEEPALIVE_INTERVAL
    {
        return Ok(());
    }
    let ka = json!({
        "jsonrpc": "2.0",
        "id": KEEPALIVE_REQUEST_ID,
        "method": "keepalive",
        "params": {"id": dialect.session_id()},
    });
    if submit_tx.send(ka.to_string()).is_err() {
        return Err(MineStop::Transient("connection closed by pool".to_string()));
    }
    debug!("Stratum keepalive sent");
    *last_keepalive = Instant::now();
    Ok(())
}

/// Why one stratum connection lifecycle ended.
#[derive(Debug)]
enum ConnError {
    /// Connection loss / transport problem: retryable; counts toward the
    /// failover threshold on this pool.
    Transient(String),
    /// The pool rejected the login (bad wallet etc.), retrying the same pool
    /// cannot help; fail over immediately to the next candidate.
    Rejected(String),
    /// The selected pool changed while connected (live config edit or
    /// failover rotation), not a failure of this pool: abort without any
    /// failure accounting and reconnect to whatever selection now points at.
    SelectionChanged,
    /// A non-pool fatal error (e.g. the dataset loader thread died): no
    /// amount of retrying or failing over can help; stop mining entirely.
    Fatal(String),
    /// The donation slot opened or closed while connected: re-login to
    /// switch wallets. Not a failure: no accounting, immediate reconnect.
    DonationBoundary,
}

/// Run the stratum mining path until `shutdown` is set or the selected pool
/// becomes a non-stratum work source ([`WORK_SOURCE_SWITCH`], the supervisor
/// then switches drivers). Connection losses are retried internally (with
/// backoff) and count toward failover: after [`nexus::work_source::FAIL_THRESHOLD`]
/// consecutive failures on one pool, selection moves to the next enabled pool
/// in the chain, including a proxy pool. Selection is re-read from the shared
/// manager on every connection attempt, so live config edits (add/remove/
/// enable/disable/reorder) take effect at the next attempt without a restart.
/// A mid-connection pool switch aborts the current job window immediately
/// (the selection watcher flips a stop flag) and reconnects to the new
/// selection; a session never keeps hashing work for an abandoned pool.
pub async fn run_stratum_mining(
    pools: Arc<crate::pool_failover::PoolManager>,
    ctx: VmMiningCtx,
    // Stratum shares are not blocks: never incremented on this path (the
    // proxy path's blob submissions ARE full blocks, hence its different
    // accounting). Kept in the signature so both drivers are symmetric.
    _blocks_found: Arc<AtomicU64>,
    // Shared across driver invocations; see start_mining.
    vm_workers: &mut Option<crate::mining::VmWorkers>,
) -> Result<(), String> {
    if ctx.max_vms < 1 {
        return Err("max_vms must be >= 1".to_string());
    }

    // ── Pool-selection change detector (shared across connections) ───────
    // A live config edit or failover rotation that moves selection away from
    // the pool a connection is mining on must tear the connection down,
    // otherwise the VMs keep hashing work for an abandoned pool until the
    // socket happens to die. The watcher compares PoolManager::select() (by
    // URL) against `job_pool_url` every 500 ms and flips `selection_changed`;
    // mine_until_shutdown treats it as a stop flag AND bails with
    // ConnError::SelectionChanged (no failure accounting: the pool didn't
    // fail, the session just left). Set per connection below.
    let selection_changed = Arc::new(AtomicBool::new(false));
    let job_pool_url: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    // Accepted submit width per pool URL, probed once per process, cached
    // across reconnects and hot reloads (see resolve_nonce_width).
    let nonce_widths: Arc<Mutex<HashMap<String, u8>>> = Arc::new(Mutex::new(HashMap::new()));
    // Most recent operator job difficulty (donation hooks skip updates),
    // see on_job_installed). Donation sessions on a pool that supports a
    // static login diff (LuckyPool's WALLET=DIFF infix) carry this into
    // their login so the donation share cadence matches the operator's
    // (see run_connection).
    let operator_difficulty = Arc::new(AtomicU64::new(0));
    let _selection_watcher = crate::pool_failover::PoolManager::spawn_selection_watcher(
        Arc::clone(&pools),
        Arc::clone(&job_pool_url),
        Arc::clone(&selection_changed),
        Arc::clone(&ctx.shutdown),
    );

    // Reconnect loop: each iteration is one full connection lifecycle to the
    // currently selected pool. Donation slots are not tied to the login
    // counter (it resets on every driver restart); they are keyed to
    // wall-clock minutes, and `prev_donation` carries the previous session's
    // donation state so a boundary crossing fires the switch notification.
    let mut prev_donation: Option<String> = None;
    // Donation-session give-up state (see DONATION_SESSION_GIVE_UP): the
    // streak counts consecutive failed donation SESSIONS; `donation_skip`
    // finishes the current slot on the operator pool once the threshold is
    // hit. Both reset when the slot closes.
    let mut donation_fail_streak: u32 = 0;
    let mut donation_skip = false;
    // `vm_workers` is owned by start_mining: it persists across
    // connections and across proxy↔stratum driver switches. A donation-
    // boundary re-login, failover reconnect, or work-source change does not
    // tears down every RandomXVM (a full respawn is ~0.5-1 s of zero hashing
    // per boundary). The workers keep hashing their last published job
    // through the gap and adopt the new job at its publication; shares queued
    // against a superseded job are dropped by drain_superseded, exactly as
    // before.
    loop {
        if ctx.shutdown.load(Ordering::Relaxed) {
            return Ok(());
        }

        let sel = match pools.select() {
            Some(s) => s,
            None => {
                // No enabled pool (all disabled or removed by a hot-reload).
                // Idle until one reappears.
                tokio::time::sleep(Duration::from_secs(2)).await;
                continue;
            }
        };
        if sel.pool.work_source != "stratum" {
            // The selected pool is another work source: the supervisor
            // switches drivers (proxy↔stratum failover in one chain).
            return Err(WORK_SOURCE_SWITCH.to_string());
        }

        crate::console::print_section(&format!("STRATUM MINER STARTING; {}", sel.pool.url));
        crate::console::print_info("Wallet", &sel.pool.wallet_address);
        crate::console::print_info("Worker", &sel.pool.worker_id);

        // Tell the watcher which pool this connection is mining on, and clear
        // any stale change flag from a previous connection.
        selection_changed.store(false, Ordering::SeqCst);
        *job_pool_url.lock().unwrap_or_else(|p| p.into_inner()) =
            Some(crate::pool_failover::pool_identity(&sel.pool));

        // Donation slot for this session, computed HERE so the switch
        // notification fires on the transition between sessions regardless
        // of which error path ended the previous one.
        let donation_rotation = crate::config::Config::donation_rotation_now();
        let donation = crate::config::Config::donation_wallet_for(
            sel.pool.donation_percent,
            donation_rotation,
        );
        if donation != prev_donation {
            match (&donation, &prev_donation) {
                (Some(w), _) if prev_donation.is_none() => {
                    ctx.notifier.send(Event::DonationSwitch {
                        donating: true,
                        wallet: w.clone(),
                    });
                }
                (None, Some(_)) => {
                    ctx.notifier.send(Event::DonationSwitch {
                        donating: false,
                        wallet: sel.pool.wallet_address.clone(),
                    });
                }
                _ => {}
            }
            prev_donation = donation.clone();
        }
        // Slot closed → clear any give-up state from the previous slot.
        if donation.is_none() {
            donation_fail_streak = 0;
            donation_skip = false;
        }

        // Donation routing: when the slot is open and the selected pool
        // cannot take the Tari donation login (Monero wallet), run the
        // donation session on an XTM pool instead (see
        // [`donation_session_pool`]). The donation session is a SEPARATE
        // connection: it must not touch the operator pool's failover
        // accounting (a flaky donation pool must not rotate the operator's
        // chain), and `job_pool_url` above stays the REAL selection's
        // identity so the selection watcher still watches the operator
        // chain: a live config edit tears the donation session down like
        // any other. After DONATION_SESSION_GIVE_UP consecutive failures
        // the slot is finished on the operator pool with the operator
        // wallet (`donation_skip`): the login override is cleared but the
        // donation STATE stays, so no donation-boundary churn fires while
        // the slot remains open, so the next slot attempts donation again.
        let donation_target = if donation_skip {
            None
        } else {
            let entries = pools.entries();
            donation_session_pool(
                donation.is_some(),
                &sel.pool,
                &entries,
                &ctx.donation_pool_url,
            )
        };
        if let Some(target) = &donation_target {
            crate::console::info_dim(&format!(
                "Donation slot open on XMR pool {}; running the donation session on {}",
                sel.pool.url, target.url
            ));
        }
        // What to log in with vs the donation boundary state: normally both
        // are the resolved donation wallet; in the give-up path the login
        // override is cleared (operator wallet) while the state stays Some
        // so mine_until_shutdown does not see a boundary mid-slot.
        let login_wallet_override = if donation_skip {
            None
        } else {
            donation.clone()
        };
        let accounting = if donation_target.is_some() {
            None
        } else {
            Some(sel.index)
        };

        match run_connection(
            donation_target.as_ref().unwrap_or(&sel.pool),
            accounting,
            &pools,
            &ctx,
            &selection_changed,
            &nonce_widths,
            &operator_difficulty,
            &login_wallet_override,
            &donation,
            vm_workers,
        )
        .await
        {
            Ok(()) => return Ok(()), // shutdown while connected
            Err(ConnError::DonationBoundary) => {
                // Donation slot opened or closed mid-session: re-login
                // IMMEDIATELY (no delay, no failure accounting) so donated
                // time tracks the configured percentage exactly.
                crate::console::info_dim(
                    "Donation boundary crossed; re-logging in to switch wallets",
                );
            }
            Err(ConnError::SelectionChanged) => {
                // Selection moved away from this pool (live edit / failover).
                // not a failure of this pool: no accounting. Re-read selection
                // and reconnect to whatever the chain points at now (the
                // previously working pool, per PoolManager's revert rule).
                crate::console::info_dim(
                    "Pool changed while connected; reconnecting to the new selection",
                );
                if ctx.shutdown.load(Ordering::Relaxed) {
                    return Ok(());
                }
                tokio::time::sleep(ctx.reconnect_delay).await;
            }
            Err(ConnError::Transient(e)) => {
                if accounting.is_some() {
                    warn!("Stratum connection ended: {e}");
                    ctx.notifier.send(Event::ProxyConnectionLost { error: e });
                    // Counts toward failover; selection re-derives next iteration.
                    pools.report_failure(sel.index);
                } else {
                    // Donation-session failure: the operator pool never
                    // failed, no failover accounting and no connection-lost
                    // notification (donors don't page the operator).
                    donation_fail_streak += 1;
                    warn!(
                        "Donation session failed ({donation_fail_streak}/{DONATION_SESSION_GIVE_UP}): {e}"
                    );
                    if donation_fail_streak >= DONATION_SESSION_GIVE_UP {
                        warn!(
                            "Donation pool unreachable {}x this slot; finishing the slot on the operator pool",
                            DONATION_SESSION_GIVE_UP
                        );
                        donation_skip = true;
                    }
                }
                if ctx.shutdown.load(Ordering::Relaxed) {
                    return Ok(());
                }
                tokio::time::sleep(ctx.reconnect_delay).await;
            }
            Err(ConnError::Rejected(e)) => {
                if accounting.is_some() {
                    // Bad wallet etc.: retrying this pool cannot help, so fail
                    // over immediately (one strike) and try the next candidate.
                    error!("Stratum login rejected: {e}");
                    ctx.notifier.send(Event::ProxyConnectionLost { error: e });
                    pools.fail_immediately(sel.index);
                } else {
                    // Donation login rejected (e.g. the fallback pool refuses
                    // the donation address): same give-up accounting as a
                    // transport failure.
                    donation_fail_streak += 1;
                    warn!(
                        "Donation login rejected ({donation_fail_streak}/{DONATION_SESSION_GIVE_UP}): {e}"
                    );
                    if donation_fail_streak >= DONATION_SESSION_GIVE_UP {
                        warn!(
                            "Donation pool rejected the donation login {}x this slot; finishing the slot on the operator pool",
                            DONATION_SESSION_GIVE_UP
                        );
                        donation_skip = true;
                    }
                }
                if ctx.shutdown.load(Ordering::Relaxed) {
                    return Ok(());
                }
                tokio::time::sleep(ctx.reconnect_delay).await;
            }
            Err(ConnError::Fatal(e)) => {
                // Not a pool problem: retrying or failing over cannot help.
                error!("{e}");
                return Err(e);
            }
        }
    }
}

/// The stratum driver's shared nonce cursor: `shared` counts nonces across
/// mining windows of one job; `job` records which job id `shared` is valid
/// for (a new job resets it).
struct NonceCursor {
    shared: Arc<std::sync::atomic::AtomicU64>,
    job: Option<String>,
}

/// One connection lifecycle to one pool: connect → login → job loop.
/// Returns Ok(()) only on shutdown; ConnError otherwise (caller retries /
/// fails over). `accounting` is `Some(pool_index)` for a normal operator
/// session (login success/failures count toward that pool's failover state)
/// and `None` for a donation session on a separate pool: a donation
/// session's failures must never rotate the operator's chain, and its
/// success must not mark the donation pool verified/connected in the
/// operator chain's display state. A successful login clears the pool's
/// cooldown state so it can be failed back TO after a recovery.
/// `selection_changed` is flipped by the selection watcher when the selected
/// pool moves away from this connection's pool; the mining loop stops at
/// its next window and bails with ConnError::SelectionChanged (no failure
/// accounting). `login_wallet_override` (donation slot) replaces the pool's
/// payout wallet in the login string; `donation_state` is the donation
/// snapshot the mining loop compares against the live rotation to detect a
/// boundary crossing (deliberately separate: in the donation give-up path
/// the login uses the operator wallet while the state stays Some so no
/// boundary churn fires mid-slot).
#[allow(clippy::too_many_arguments)]
async fn run_connection(
    pool: &PoolEntry,
    accounting: Option<usize>,
    pools: &Arc<crate::pool_failover::PoolManager>,
    ctx: &VmMiningCtx,
    selection_changed: &Arc<AtomicBool>,
    nonce_widths: &Mutex<HashMap<String, u8>>,
    operator_difficulty: &Arc<AtomicU64>,
    login_wallet_override: &Option<String>,
    donation_state: &Option<String>,
    // Persistent across connections (owned by run_stratum_mining) so a
    // boundary re-login does not respawn every RandomXVM.
    vm_workers: &mut Option<crate::mining::VmWorkers>,
) -> Result<(), ConnError> {
    let VmMiningCtx {
        notifier,
        shares_good,
        shares_bad,
        ..
    } = ctx;
    let cfg = pool;
    if cfg.url.trim().is_empty() {
        return Err(ConnError::Transient("pool url is empty".to_string()));
    }
    if cfg.wallet_address.is_empty() {
        return Err(ConnError::Rejected(
            "wallet_address is empty; the pool needs the payout wallet".to_string(),
        ));
    }
    // Login wallet: the donation address when a donation slot is open (the
    // reconnect loop passes it as the override), else the pool's payout
    // wallet. The worker id and separator are preserved so pools still
    // attribute the rig.
    let login_wallet = match login_wallet_override {
        Some(w) => w.clone(),
        None => cfg.wallet_address.clone(),
    };
    // Static login difficulty for pools that support LuckyPool's
    // `WALLET=DIFF.WORKER` infix (probed live 2026-11-11 on
    // ca-tarirx.luckypool.io:9118, re-probed 2026-12-20 on the
    // *.lproute.com fronts: JSON `diff` login params are ignored, and the
    // infix is not). Donation sessions only: the donation login carries the
    // operator's most recent job difficulty (clamped) so the donation share
    // cadence matches the operator pool instead of LuckyPool's vardiff
    // default (starting ~100k on 9118, ~26x the operator's rate on a
    // high-diff pool, which queued superseded-job shares and drove stale
    // rejections). The infix would corrupt a wallet on a pool that doesn't
    // parse it, so this is gated on the pool naming itself luckypool or
    // lproute.com.
    let login_wallet = if login_wallet_override.is_some()
        && pool_supports_static_login_diff(&cfg.url)
    {
        match donation_login_diff(operator_difficulty.load(Ordering::Relaxed)) {
            None => login_wallet,
            Some(clamped) => {
                crate::console::info_dim(&format!(
                    "Donation login carries static difficulty {clamped} (operator's most recent job)"
                ));
                format!("{login_wallet}={clamped}")
            }
        }
    } else {
        login_wallet
    };
    let login = shared_login_string(&login_wallet, &cfg.worker_id, &cfg.worker_separator);
    let host_port = cfg.url.clone();
    let agent = format!("XTMiner/{}", env!("CARGO_PKG_VERSION"));
    // Probe (once per process, cached) how wide a nonce this pool accepts,
    // before opening the real session: the width defines the job's nonce
    // space and the submit encoding.
    let nonce_width =
        resolve_nonce_width(nonce_widths, &cfg.url, &login, &cfg.password, &agent).await;

    // ── Session (nexus async protocol core) ─────────────────────────
    // connect → login handshake → one select-loop session task (job pushes,
    // id-correlated submit replies, keepalive with disable-on-unknown-method)
    // all live in nexus::stratum_async, on the miner's tokio runtime, with no
    // hidden blocking reader thread. xtminer supplies the dialect: job
    // parsing, share/failover accounting (the ReaderHooks bodies, moved
    // into on_line), and the nonce-width probed above.
    // Failover accounting index: None on a donation session (see the fn doc
    // (donation shares still count in the global counters below, but they
    // never touch the operator chain's per-pool state).
    let dialect = Arc::new(XtStratumDialect {
        login,
        password: cfg.password.clone(),
        agent,
        nonce_width,
        algo: ctx.algo,
        accounting,
        pools: Arc::clone(pools),
        shares_good: Arc::clone(shares_good),
        shares_bad: Arc::clone(shares_bad),
        operator_difficulty: Arc::clone(operator_difficulty),
        job_slot: Arc::new(Mutex::new(None)),
        session_id: Mutex::new(String::new()),
        pending_submits: Mutex::new(HashMap::new()),
        next_submit_id: AtomicU64::new(FIRST_SUBMIT_ID),
        keepalive_disabled: AtomicBool::new(false),
    });
    let job_slot = Arc::clone(&dialect.job_slot);
    // I/O bounds mirror the sync session: LOGIN_TIMEOUT as the handshake
    // reply deadline, MAX_LINE_BYTES caps for handshake and session lines.
    // The sync reader had no explicit connect/write bound (blocking I/O);
    // the core requires both: 30 s each, generous against real pools.
    let config = SessionConfig {
        connect_timeout: Duration::from_secs(30),
        handshake_timeout: LOGIN_TIMEOUT,
        write_timeout: Duration::from_secs(30),
        max_handshake_bytes: MAX_LINE_BYTES,
        max_line_bytes: MAX_LINE_BYTES,
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => match p.parse::<u16>() {
            Ok(port) => (h.to_string(), port),
            Err(_) => {
                return Err(ConnError::Transient(format!(
                    "invalid pool url (expected host:port): {host_port}"
                )))
            }
        },
        None => {
            return Err(ConnError::Transient(format!(
                "invalid pool url (expected host:port): {host_port}"
            )))
        }
    };
    let mut handles =
        match stratum_async::spawn_session(&host, port, Arc::clone(&dialect), config).await {
            Ok(h) => h,
            Err(e) => {
                // Bad wallet etc.: the driver fails over immediately; transport
                // errors during login are transient reconnects.
                if e.starts_with("login rejected") || e.contains("no result") {
                    return Err(ConnError::Rejected(e));
                }
                return Err(ConnError::Transient(e));
            }
        };
    // Rare pools push an interim notification BEFORE the login reply: the
    // handshake saw (and, like the sync login loop, discarded) that line,
    // and the real reply arrives through on_line. Wait for login settlement
    // bounded by LOGIN_TIMEOUT, exactly the sync login loop's deadline.
    wait_for_login(&dialect, &mut handles.event_rx).await?;

    // The pool answered: clear its cooldown/failure state so failback works.
    // Donation sessions skip this: the donation pool is not part of the
    // operator chain's selection/display state.
    if let Some(i) = accounting {
        pools.report_success(i);
    }

    // Clear the notifier's outage episode flag (a previous connection's
    // loss has been repaired). Operator sessions only: a donation session
    // succeeding says nothing about the operator pool's outage.
    if accounting.is_some() && notifier.is_proxy_lost_sent() {
        notifier.mark_proxy_restored();
        notifier.send(Event::ProxyConnectionRestored);
    }

    // ── Mining side ─────────────────────────────────────────────────────
    // Job id whose publication is live in the workers (publish gate).
    let mut last_mined_job_id = String::new();
    // Shared nonce cursor: persists across windows of the same job so the
    // job is mined continuously (share → submit → keep hashing) without
    // repeating nonces; reset when the job changes.
    let mut cursor = NonceCursor {
        shared: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        job: None,
    };
    let nexus::stratum_async::SessionHandles {
        event_rx,
        submit_tx,
    } = handles;
    let result = mine_until_shutdown(
        &dialect,
        ctx,
        &job_slot,
        event_rx,
        submit_tx,
        vm_workers,
        &mut last_mined_job_id,
        &mut String::new(),
        &mut cursor,
        selection_changed,
        cfg.donation_percent,
        donation_state,
    )
    .await;

    // Teardown: mine_until_shutdown took both channel ends by value, so they
    // drop at its return: the session task sees every submit sender gone,
    // breaks its select loop and closes the socket. Nothing is left
    // un-joined (the sync session's fire-and-forget reader thread is gone).

    match result {
        Ok(()) => Ok(()), // shutdown while connected
        Err(MineStop::SelectionChanged) => Err(ConnError::SelectionChanged),
        Err(MineStop::DonationBoundary) => Err(ConnError::DonationBoundary),
        Err(MineStop::Transient(e)) => Err(ConnError::Transient(e)),
        Err(MineStop::Fatal(e)) => Err(ConnError::Fatal(e)),
    }
}

/// Why the mining loop stopped. Failure-accounting semantics mirror [`ConnError`]; see it.
enum MineStop {
    /// Connection loss / transport problem: retryable; counts toward the
    /// failover threshold on this pool.
    Transient(String),
    /// The selected pool changed while connected (live config edit or
    /// failover rotation), not a failure of this pool: abort without any
    /// failure accounting and reconnect to whatever selection now points at.
    SelectionChanged,
    /// A non-pool fatal error (e.g. the dataset loader thread died): stop
    /// mining entirely; no retry or failover can help.
    Fatal(String),
    /// The donation slot opened or closed while connected: re-login to
    /// switch wallets (no failure accounting, immediate reconnect).
    DonationBoundary,
}

/// Mine jobs from the session's job slot until shutdown or connection loss.
///
/// Persistent VM workers (created once, shared across connections by the
/// caller) hash continuously; this driver only publishes jobs and submits
/// shares, and hashing never stops for a submission or a job swap. The async
/// session is consumed through its handles: `event_rx` is the wake channel
/// (job pushes arrive as [`SessionEvent::Job`]; EOF means the session task
/// exited (pool closed or I/O error) and ends the connection), and `submit_tx`
/// carries share submits and keepalives to the session task's single writer.
/// (The args are the shared [`VmMiningCtx`] plus per-connection handles that
/// are all distinct, mutable state; grouping them further would hide what is
/// being mutated from the borrow checker's eyes.)
#[allow(clippy::too_many_arguments)]
async fn mine_until_shutdown(
    dialect: &Arc<XtStratumDialect>,
    ctx: &VmMiningCtx,
    job_slot: &Arc<Mutex<Option<crate::algo::PreparedJob>>>,
    // Session wake channel: job pushes arrive as SessionEvent::Job; EOF
    // (None) is the connection-loss signal; the session task drops the
    // event sender when the pool closes or an I/O error hits.
    mut event_rx: tokio::sync::mpsc::UnboundedReceiver<SessionEvent>,
    // Share/keepalive writes: one JSON object per line; the session task
    // owns the socket's single writer.
    submit_tx: tokio::sync::mpsc::UnboundedSender<String>,
    vm_workers: &mut Option<crate::mining::VmWorkers>,
    last_mined_job_id: &mut String,
    last_published_job_id: &mut String,
    // Shared nonce cursor + the job it belongs to; the cursor Arc is
    // carried INSIDE the publication, so it lives as long as that job's
    // publication does (continuous mining across shares); reset when the
    // job changes.
    cursor: &mut NonceCursor,
    selection_changed: &Arc<AtomicBool>,
    // Donation state at login (None = operator wallet) + the live percent:
    // when the wall-clock rotation crosses a donation boundary mid-session,
    // the connection is torn down (DonationBoundary) and re-logged-in so
    // donated time tracks the configured percentage exactly. A connection
    // that never reconnects would otherwise never donate at all, and a slot
    // caught mid-session would donate the whole session.
    donation_percent: f64,
    login_donation: &Option<String>,
) -> Result<(), MineStop> {
    let VmMiningCtx {
        rx_state,
        job_rate_tracker,
        notifier,
        shutdown,
        enabled,
        ..
    } = ctx;
    // Keepalive cadence (pools drop silent miners), the sync reader loop
    // owned this; the loop's ticks below are the new home.
    let mut last_keepalive = Instant::now();
    loop {
        if shutdown.load(Ordering::Relaxed) {
            return Ok(());
        }
        if !enabled.load(Ordering::Relaxed) {
            // Paused (API pause/resume): hashing is on hold, but the sync
            // reader thread kept the pool connection alive: keepalives
            // continue here too.
            maybe_send_keepalive(dialect, &submit_tx, &mut last_keepalive)?;
            tokio::time::sleep(Duration::from_millis(500)).await;
            continue;
        }

        // Pick up the newest job. A NEW job id gets a fresh cursor and a
        // publication; the same job is already live in the workers, so no
        // re-publish, no relaunch. Waiting only happens when the slot is
        // empty (pre-login).
        let job = {
            let slot = job_slot.lock().unwrap_or_else(|p| p.into_inner());
            slot.as_ref().map(|j| {
                let same_job = j.job_id == *last_mined_job_id;
                (j.clone(), same_job)
            })
        };
        let Some((job, same_job)) = job else {
            maybe_send_keepalive(dialect, &submit_tx, &mut last_keepalive)?;
            tokio::time::sleep(Duration::from_millis(200)).await;
            continue;
        };
        if !same_job {
            crate::console::info_dim(&format!(
                "New job {} (difficulty {})",
                job.job_id, job.difficulty
            ));
        }
        if cursor.job.as_deref() != Some(job.job_id.as_str()) {
            // New job: seed the shared counter at a random in-space offset
            // (instance entropy) instead of 0, so two xtminer instances on
            // the same pool never sweep the same nonce sequence from the
            // same start: the fetch_add wraps within the space, so the
            // whole space is still covered exactly once per sweep.
            cursor.shared.store(
                crate::mining::cursor_seed(job.max_nonce, crate::mining::instance_entropy()),
                std::sync::atomic::Ordering::Relaxed,
            );
            cursor.job = Some(job.job_id.clone());
        }
        *last_mined_job_id = job.job_id.clone();

        let need_publish = *last_published_job_id != job.job_id;
        if need_publish {
            crate::console::print_section(&format!(
                "MINING JOB {}; difficulty {}",
                job.job_id, job.difficulty
            ));
            if job.nonce_format == crate::algo::NonceFormat::Be32 {
                // Monero blob: the meaningful fixed field is the previous
                // block id (the Tari "mining hash" region is header bytes
                // there). Omit the line if the varints are malformed.
                if let Some((s, e)) = randomxt::monero_prev_id_range(&job.blob_base) {
                    crate::console::print_info("Prev", &hex::encode(&job.blob_base[s..e]));
                }
            } else {
                crate::console::print_info("Hash", &hex::encode(&job.blob_base[3..35]));
            }
            crate::console::print_info("Seed", &hex::encode(job.seed));
        }

        // ── Dataset lifecycle (identical to the proxy path) ─────────────
        // Workers reinit their own dataset inline on a seed change (a
        // pointer swap per thread); the driver only guarantees the build
        // is ready BEFORE publishing, so workers never see an unready seed.
        let seed_changed = rx_state.current_seed() != job.seed;
        if seed_changed {
            crate::console::info_dim("Seed hash changed, preparing dataset...");
        }
        match rx_state.prepare(&job.seed) {
            PrepareStatus::Ready => {}
            PrepareStatus::Loading(gen) => {
                crate::console::info_dim(&format!(
                    "Dataset build (gen {gen}) in progress, waiting before mining..."
                ));
                match rx_state.wait_for_ready(gen, crate::mining::DATASET_WAIT_SECS, Some(shutdown))
                {
                    WaitOutcome::Completed => {}
                    WaitOutcome::Failed => {
                        warn!("Dataset build (gen {gen}) failed; skipping this job");
                        tokio::time::sleep(crate::mining::JOB_SKIP_BACKOFF).await;
                        continue;
                    }
                    WaitOutcome::TimedOut => {
                        warn!("Dataset build (gen {gen}) still running; skipping this job");
                        tokio::time::sleep(crate::mining::JOB_SKIP_BACKOFF).await;
                        continue;
                    }
                    WaitOutcome::Cancelled => return Ok(()),
                }
            }
            PrepareStatus::LoaderDead => {
                // The loader thread is gone, so no dataset can ever be built;
                // and any old-seed replicas have been cleared. Stop mining
                // entirely (no retry/failover can help).
                return Err(MineStop::Fatal(
                    "Dataset loader died; cannot build datasets; restart required".to_string(),
                ));
            }
        }

        // Huge-page / JIT fallback reports (once per process, like the
        // proxy path).
        crate::mining::report_dataset_fallbacks(rx_state);

        // ── Spawn VM workers once (first job); they persist across jobs ──
        if vm_workers.is_none() {
            match crate::mining::VmWorkers::spawn(
                rx_state,
                &ctx.vm_assignment,
                ctx.max_vms,
                ctx.hash_logging_interval,
                &ctx.hash_counter,
                &ctx.per_vm_counters,
                Arc::clone(enabled),
                Arc::clone(shutdown),
            ) {
                Ok(w) => {
                    *vm_workers = Some(w);
                }
                Err(e) => {
                    warn!("{}; skipping this job, will retry VM creation", e);
                    tokio::time::sleep(crate::mining::JOB_SKIP_BACKOFF).await;
                    continue;
                }
            }
        }
        // Invariant: the block above either found pre-existing workers or just
        // inserted them (the Err arm continues), so this is Some.
        let workers = vm_workers
            .as_mut()
            .expect("workers created above or pre-existing");

        if need_publish {
            // Workers adopt within one hash (~ms). Hashing continues on the
            // old job until then; shares found against it are dropped by
            // the drain below.
            workers.publish(&job, Some(Arc::clone(&cursor.shared)));
            // Shares queued against the superseded job would be submitted
            // seconds after the pool moved on (the submit loop drains the
            // channel serially) and come back "Stale share": drop them at
            // the source instead. Donation sessions are the visible case:
            // their difficulty (and thus share rate) is far higher than the
            // operator pool's.
            let dropped = workers.drain_superseded(&job.job_id);
            if dropped > 0 {
                crate::console::info_dim(&format!(
                    "Dropped {dropped} queued share(s) from the superseded job"
                ));
            }
            *last_published_job_id = job.job_id.clone();
        }

        // Segment snapshot: the stratum-path "window" now runs from
        // publication to the next wait-exit (share or new job). EMA
        // semantics are unchanged, per-job-segment rate.
        let seg_start = Instant::now();
        let seg_hashes0 = ctx.hash_counter.total();

        // ── Wait for shares / new pool job / selection change ───────────
        // Hashing continues in the workers while the loop waits here; the earlier
        // code tore down all 32 threads on every one of these events and
        // relaunched from scratch (~2.5 s of zero hashing per share).
        'wait: loop {
            if shutdown.load(Ordering::Relaxed) {
                break 'wait;
            }
            maybe_send_keepalive(dialect, &submit_tx, &mut last_keepalive)?;
            if selection_changed.load(Ordering::SeqCst) {
                break 'wait;
            }
            // Donation boundary check: ~free (one clock read + modulo) at
            // this loop's natural cadence.
            if crate::config::Config::donation_wallet_for(
                donation_percent,
                crate::config::Config::donation_rotation_now(),
            ) != *login_donation
            {
                crate::console::info_dim(
                    "Donation slot opened or closed; re-logging in to switch wallets",
                );
                return Err(MineStop::DonationBoundary);
            }
            tokio::select! {
                // Share from a worker (primary event). recv() is
                // cancel-safe, so re-creating it each iteration is fine.
                sol = workers.solution_rx().recv() => {
                match sol {
                Some(sol) => {
                    // The VM thread found this share; print it HERE on the
                    // driver thread: console I/O must not run on
                    // a hashing thread.
                    crate::console::info_bold(&sol.found_line());
                    // A share found for an abandoned pool is dropped; the
                    // old behaviour ended the window before submission, so
                    // nothing for the wrong pool was ever sent.
                    if selection_changed.load(Ordering::SeqCst) {
                        debug!("Dropping share: pool selection changed mid-job");
                        continue 'wait;
                    }
                    let (job_id, nonce_hex, result_hex) = match &sol.payload {
                        crate::algo::SolutionPayload::StratumShare {
                            job_id,
                            nonce_hex,
                            result_hex,
                        } => (job_id.clone(), nonce_hex.clone(), result_hex.clone()),
                        crate::algo::SolutionPayload::BlobHex(_) => {
                            // Wrong payload shape: log and drop (never
                            // expected: stratum jobs always carry a job_id).
                            error!("Stratum job produced a blob payload; dropping share");
                            continue 'wait;
                        }
                    };
                    // The dialect adds the JSON-RPC envelope (with the
                    // correlating id, >= FIRST_SUBMIT_ID) around these pool
                    // params; `params.id` is the pool's login session id.
                    // The submit rides the session's channel to its single
                    // writer, and on_line resolves the pending ack when the
                    // pool's reply arrives: verdict accounting (shares/
                    // failover) happens there, exactly like the sync reader
                    // loop did. The wait is bounded by SUBMIT_ACK_TIMEOUT;
                    // hashing keeps running in the workers during it.
                    let params = json!({
                        "id": dialect.session_id(),
                        "job_id": job_id,
                        "nonce": nonce_hex,
                        "result": result_hex,
                    });
                    let submit_id = dialect.alloc_submit_id();
                    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel::<bool>();
                    dialect.register_pending(submit_id, ack_tx);
                    let req = json!({
                        "jsonrpc": "2.0",
                        "id": submit_id,
                        "method": "submit",
                        "params": params,
                    });
                    if submit_tx.send(req.to_string()).is_err() {
                        error!("Share transport failed: session writer gone");
                        return Err(MineStop::Transient(
                            "submit failed; connection lost".to_string(),
                        ));
                    }
                    // The ack carries the pool's verdict: before
                    // this was `()`, so a rejected share still printed the
                    // green line and notified as a rejected solution. Now:
                    // accept → green line + "accepted" event; reject → the
                    // reader loop already printed the red verdict, notify
                    // "rejected" (fleet accounting must see both outcomes).
                    let accepted = match tokio::time::timeout(SUBMIT_ACK_TIMEOUT, ack_rx).await {
                        Ok(Ok(v)) => v,
                        Ok(Err(_)) => {
                            // The pending entry was dropped without a reply, so
                            // the session is going away.
                            error!("Share transport failed: connection closed");
                            return Err(MineStop::Transient(
                                "submit failed; connection lost".to_string(),
                            ));
                        }
                        Err(_) => {
                            return Err(MineStop::Transient(
                                "submit reply timed out; connection lost".to_string(),
                            ));
                        }
                    };
                    if accepted {
                        crate::console::info_highlight(
                            &format!("Share submitted! nonce={nonce_hex} job={job_id}"),
                            "1;32",
                        );
                    }
                    notifier.send(Event::SolutionFound {
                        nonce: sol.nonce,
                        blob_hex_len: 76,
                        status: if accepted { "accepted" } else { "rejected" }.to_string(),
                        // Stratum pools' job payloads carry no height field, so
                        // report none rather than a fake zero.
                        height: None,
                    });
                }
                None => {
                    // All worker senders dropped. During shutdown that is the
                    // normal teardown (Drop joins the threads, closing the
                    // channel), so only report it as fatal when the miner is not
                    // shutting down.
                    if shutdown.load(Ordering::Relaxed) {
                        crate::console::info_dim("Shutdown; miner stopped.");
                        return Ok(());
                    }
                    return Err(MineStop::Fatal(
                        "VM worker threads exited unexpectedly".to_string(),
                    ));
                }
                }}
                // Job installed by the session: wake instantly (sub-ms)
                // instead of waiting out the tick; the job itself lives in
                // the slot, re-checked at the top of the outer loop. Any
                // further queued pushes collapse into this one wake (the
                // sync job_change flag collapsed them the same way); each
                // still gets its debug line. EOF means the session task
                // exited (pool closed or I/O error): connection lost.
                ev = event_rx.recv() => match ev {
                    Some(SessionEvent::Job(job)) => {
                        debug!("Stratum job {}: difficulty {}", job.job_id, job.difficulty);
                        while let Ok(ev) = event_rx.try_recv() {
                            if let SessionEvent::Job(job) = ev {
                                debug!(
                                    "Stratum job {}: difficulty {}",
                                    job.job_id, job.difficulty
                                );
                            }
                        }
                        break 'wait;
                    }
                    // Post-login the login reply is already processed; a
                    // stray LoginFailed cannot arrive (and carries no
                    // action).
                    Some(SessionEvent::LoginFailed(_)) => continue 'wait,
                    None => {
                        return Err(MineStop::Transient(
                            "connection closed by pool".to_string(),
                        ));
                    }
                },
                // No event this tick: loop back to the flag checks
                // (shutdown / selection / donation boundary stay polled).
                _ = tokio::time::sleep(Duration::from_millis(100)) => {}
            }
        }

        if shutdown.load(Ordering::Relaxed) {
            crate::console::info_dim("Shutdown; miner stopped.");
            return Ok(());
        }

        // The pool selection moved away from this connection's pool mid-job
        // (live config edit or failover rotation). The shares belong to an
        // abandoned pool: submitting them would send work the new selection
        // does not track. Bail without failure accounting: the pool didn't
        // fail, the session just left; the caller reconnects to the new selection.
        if selection_changed.swap(false, Ordering::SeqCst) {
            crate::console::info_dim(
                "Pool changed during job; abandoning connection without failure accounting",
            );
            return Err(MineStop::SelectionChanged);
        }

        // Segment rate → EMA + debug line (per-job stats stay at debug
        // level; steady-state reporting is the periodic monitor line).
        let seg_hashes = ctx.hash_counter.total().saturating_sub(seg_hashes0);
        let seg_secs = seg_start.elapsed().as_secs_f64();
        let hashrate = if seg_secs > 0.0 {
            seg_hashes as f64 / seg_secs
        } else {
            0.0
        };
        job_rate_tracker.record(hashrate);
        debug!(
            "Job segment: {} hashes / {:.1}s / {}",
            seg_hashes,
            seg_secs,
            crate::mining::format_hashrate(hashrate)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn donation_login_diff_clamps_and_skips_zero() {
        assert_eq!(donation_login_diff(0), None); // no operator job yet
        assert_eq!(donation_login_diff(400_015), Some(400_015));
        // Clamp band.
        assert_eq!(donation_login_diff(1), Some(MIN_DONATION_LOGIN_DIFF));
        assert_eq!(donation_login_diff(u64::MAX), Some(MAX_DONATION_LOGIN_DIFF));
    }

    #[test]
    fn static_login_diff_gate_covers_luckypool_and_lproute() {
        assert!(pool_supports_static_login_diff(
            "ca-tarirx.luckypool.io:9118"
        ));
        assert!(pool_supports_static_login_diff("turx.luckypool.io:10118"));
        // LuckyPool's migrated front names (2026-12-20).
        assert!(pool_supports_static_login_diff("eu.lproute.com:9118"));
        assert!(pool_supports_static_login_diff("CA.LPRoute.com:9118"));
        assert!(!pool_supports_static_login_diff("lproute.example.com:9118"));
        // vardiff pools: the infix would corrupt the wallet there.
        assert!(!pool_supports_static_login_diff(
            "xtm-rx-us.kryptex.network:7038"
        ));
        assert!(!pool_supports_static_login_diff(
            "pool-global.tari.snipanet.com:5555"
        ));
    }

    #[test]
    fn donation_login_composes_wallet_diff_worker() {
        // The infix goes on the WALLET segment so the pool reads
        // WALLET=DIFF.WORKER; separator/worker attribution is preserved.
        let wallet = format!(
            "{}={}",
            "1272XGpuJPJSroDVf25uvLVa1FkJz1wkoxp5p5YMYuKhT6EjVgBmqsU3mJqGYDoi4ewAdKBzJkKm8LQC3Z3oDpFhGVi",
            donation_login_diff(1_600_211).unwrap()
        );
        assert_eq!(
            shared_login_string(&wallet, "rig-1", "."),
            format!("{wallet}.rig-1")
        );
    }

    #[test]
    fn target_to_difficulty_matches_observed_pool_values() {
        // Observed live from xtm-rx-us.kryptex.network:7038 jobs:
        // f1290000 → tmp 10737 → difficulty 400015; e2530000 → 21474 → 200007.
        assert_eq!(target_to_difficulty("f1290000").unwrap(), 400_015);
        assert_eq!(target_to_difficulty("e2530000").unwrap(), 200_007);
        assert!(target_to_difficulty("00000000").is_err());
        assert!(target_to_difficulty("f1").is_err());
        assert!(target_to_difficulty("zzzz0000").is_err());
    }

    #[test]
    fn parse_job_extracts_difficulty_from_target() {
        let mut blob = vec![0u8; 76];
        blob[43] = 2; // RandomXT pow algo byte
        let raw = serde_json::json!({
            "job_id": "abc123",
            "blob": hex::encode(&blob),
            "seed_hash": "ab".repeat(32),
            "target": "f1290000",
        });
        let job = parse_job(&raw, 64, crate::algo::default_algorithm()).unwrap();
        assert_eq!(job.job_id, "abc123");
        assert_eq!(job.difficulty, 400_015);
        assert_eq!(job.nonce_offset, 35);
        assert_eq!(job.blob_base.len(), 76);
        // Nonce region zeroed for the hot loop.
        assert_eq!(&job.blob_base[35..43], &[0u8; 8]);
    }

    #[test]
    fn parse_job_rejects_absurdly_low_difficulty() {
        // A pool that serves difficulty 1 turns the share check into
        // `hash < u64::MAX`: every hash "solves", flooding SOLUTION FOUND
        // logs and share submits (snipanet did exactly this on 2026-11-28;
        // the log grew ~98M lines in 100 minutes). Jobs below the floor are
        // rejected like other malformed jobs: skipped, never fatal.
        let mut blob = vec![0u8; 76];
        blob[43] = 2;
        let raw = serde_json::json!({
            "job_id": "jdiff1",
            "blob": hex::encode(&blob),
            "seed_hash": "ab".repeat(32),
            "difficulty": 1,
        });
        let err = parse_job(&raw, 64, crate::algo::default_algorithm())
            .expect_err("difficulty-1 job must be rejected");
        assert!(err.contains("below the share-difficulty floor"), "{err}");

        // The floor itself passes, one below it does not.
        let raw_floor = serde_json::json!({
            "job_id": "jfloor",
            "blob": hex::encode(&blob),
            "seed_hash": "ab".repeat(32),
            "difficulty": MIN_JOB_DIFFICULTY,
        });
        let job = parse_job(&raw_floor, 64, crate::algo::default_algorithm())
            .expect("job at the floor must parse");
        assert_eq!(job.difficulty, MIN_JOB_DIFFICULTY);

        let raw_below = serde_json::json!({
            "job_id": "jbelow",
            "blob": hex::encode(&blob),
            "seed_hash": "ab".repeat(32),
            "difficulty": MIN_JOB_DIFFICULTY - 1,
        });
        assert!(parse_job(&raw_below, 64, crate::algo::default_algorithm()).is_err());
    }

    #[test]
    fn parse_job_prefers_explicit_difficulty_field() {
        let mut blob = vec![0u8; 76];
        blob[43] = 2;
        let raw = serde_json::json!({
            "job_id": "j2",
            "blob": hex::encode(&blob),
            "seed_hash": "ab".repeat(32),
            "difficulty": 5000,
            "target": "f1290000",
        });
        let job = parse_job(&raw, 64, crate::algo::default_algorithm()).unwrap();
        assert_eq!(job.difficulty, 5000);
    }

    #[test]
    fn parse_job_rejects_wrong_pow_byte_and_short_blob() {
        // A Tari-shaped blob (zero triple) with a wrong pow byte matches
        // neither layout: rejected, not guessed at.
        let mut blob = vec![0u8; 76];
        blob[43] = 7;
        let raw = serde_json::json!({
            "job_id": "j3",
            "blob": hex::encode(&blob),
            "seed_hash": "ab".repeat(32),
            "target": "f1290000",
        });
        assert!(parse_job(&raw, 64, crate::algo::default_algorithm()).is_err());

        let mut blob2 = vec![0u8; 75];
        blob2[43] = 2;
        let raw2 = serde_json::json!({
            "job_id": "j4",
            "blob": hex::encode(&blob2),
            "seed_hash": "ab".repeat(32),
            "target": "f1290000",
        });
        assert!(parse_job(&raw2, 64, crate::algo::default_algorithm()).is_err());
    }

    #[test]
    fn parse_job_accepts_monero_layout_with_le32_nonce() {
        // Monero-shaped blob: nonzero version varints, byte 43 = entropy.
        let mut blob = vec![0u8; 76];
        blob[0] = 0x10;
        blob[1] = 0x10;
        blob[43] = 0x60;
        let raw = serde_json::json!({
            "job_id": "xmr-1",
            "blob": hex::encode(&blob),
            "seed_hash": "cd".repeat(32),
            "target": "f1290000",
        });
        // The width probe's verdict must not matter for Monero jobs; the
        // layout is inherently 32-bit.
        let job64 = parse_job(&raw, 64, crate::algo::default_algorithm()).unwrap();
        assert_eq!(job64.job_id, "xmr-1");
        assert_eq!(job64.nonce_offset, 39);
        assert_eq!(job64.nonce_format, crate::algo::NonceFormat::Be32);
        assert_eq!(job64.max_nonce, u32::MAX as u64);
        assert_eq!(&job64.blob_base[39..43], &[0u8; 4]);
        let job32 = parse_job(&raw, 32, crate::algo::default_algorithm()).unwrap();
        assert_eq!(job32.nonce_offset, 39);

        // A winning nonce encodes as 8 hex chars in LE field order.
        let mut blobw = job64.blob_base.clone();
        randomxt::write_nonce_fmt(
            &mut blobw,
            job64.nonce_offset,
            crate::algo::NonceFormat::Be32,
            0xAABB_CCDD,
        );
        match randomxt::encode_solution_for(&job64, &blobw, &[0xAA; 32]) {
            crate::algo::SolutionPayload::StratumShare { nonce_hex, .. } => {
                assert_eq!(nonce_hex, "aabbccdd");
            }
            other => panic!("expected StratumShare, got {other:?}"),
        }
    }

    #[test]
    fn nonce_width_32_clamps_space_and_submits_u32() {
        let mut blob = vec![0u8; 76];
        blob[43] = 2;
        let raw = serde_json::json!({
            "job_id": "w32",
            "blob": hex::encode(&blob),
            "seed_hash": "ab".repeat(32),
            "target": "8b4f0100",
        });
        let job = parse_job(&raw, 32, crate::algo::default_algorithm()).unwrap();
        assert_eq!(job.min_nonce, 0);
        assert_eq!(job.max_nonce, u32::MAX as u64);
        assert_eq!(job.difficulty, 50_000);

        // A winning nonce encodes as 8 hex chars (low u32) in 32-bit mode.
        let mut blobw = job.blob_base.clone();
        randomxt::write_nonce(&mut blobw, job.nonce_offset, 0x1122_3344);
        match randomxt::encode_solution_for(&job, &blobw, &[0xAA; 32]) {
            crate::algo::SolutionPayload::StratumShare { nonce_hex, .. } => {
                assert_eq!(nonce_hex, "11223344");
            }
            other => panic!("expected StratumShare, got {other:?}"),
        }

        // 64-bit mode on the same job submits 16 hex chars.
        let job64 = parse_job(&raw, 64, crate::algo::default_algorithm()).unwrap();
        assert_eq!(job64.max_nonce, u64::MAX);
        let mut blobw = job64.blob_base.clone();
        randomxt::write_nonce(&mut blobw, job64.nonce_offset, 0x0000_0000_1122_3344);
        match randomxt::encode_solution_for(&job64, &blobw, &[0xAA; 32]) {
            crate::algo::SolutionPayload::StratumShare { nonce_hex, .. } => {
                assert_eq!(nonce_hex, "0000000011223344");
            }
            other => panic!("expected StratumShare, got {other:?}"),
        }
    }

    #[test]
    fn classify_probe_matches_live_pool_replies() {
        // Real replies captured live 2026-10-26 (see module doc).
        assert_eq!(
            classify_nonce_probe(Some("Invalid nonce hex")),
            Some(32),
            "luckypool.io shape"
        );
        assert_eq!(
            classify_nonce_probe(Some("Invalid share")),
            Some(64),
            "kryptex shape"
        );
        assert_eq!(
            classify_nonce_probe(Some(
                "share does not meet configured difficulty or is cryptographically invalid"
            )),
            Some(64),
            "snipanet shape"
        );
        // Case-insensitive; unknown/absent replies are inconclusive.
        assert_eq!(classify_nonce_probe(Some("NONCE too long")), Some(32));
        assert_eq!(classify_nonce_probe(None), None);
    }

    #[test]
    fn probe_resolves_string_and_numeric_ids() {
        assert_eq!(
            json_stringish(Some(&Value::String("abc".into()))),
            Some("abc".to_string())
        );
        assert_eq!(
            json_stringish(Some(&serde_json::json!(7))),
            Some("7".to_string())
        );
        assert_eq!(json_stringish(None), None);
    }

    #[test]
    fn login_string_uses_separator() {
        let cfg = PoolEntry {
            url: "x:1".to_string(),
            wallet_address: "W".to_string(),
            worker_id: "rig1".to_string(),
            worker_separator: "/".to_string(),
            password: "x".to_string(),
            nonce_width: None,
            ..PoolEntry::default()
        };
        assert_eq!(login_string(&cfg), "W/rig1");
    }

    fn pool_entry(url: &str, wallet: &str) -> PoolEntry {
        PoolEntry {
            url: url.to_string(),
            wallet_address: wallet.to_string(),
            work_source: "stratum".to_string(),
            ..PoolEntry::default()
        }
    }

    #[test]
    fn donation_routing_no_switch_without_slot_or_on_xtm_pool() {
        let xmr = pool_entry("xmr.example:3333", "48ABC");
        let chain = vec![xmr.clone()];
        // No donation slot open → never switch, even on an XMR pool.
        assert_eq!(donation_session_pool(false, &xmr, &chain, "fb:7038"), None);
        // Slot open but the selected pool's wallet is Tari (an XTM pool), so
        // the donation login works right there.
        let xtm = pool_entry("xtm.example:7038", "tari:wallet");
        assert_eq!(donation_session_pool(true, &xtm, &chain, "fb:7038"), None);
    }

    #[test]
    fn donation_routing_uses_first_xtm_chain_entry() {
        let xmr = pool_entry("xmr.example:3333", "48ABC");
        // Disabled and proxy entries are skipped; the first eligible stratum
        // entry with a non-Monero wallet wins, in config order.
        let disabled = PoolEntry {
            enabled: false,
            ..pool_entry("xtm-off:7038", "tari:wallet")
        };
        let proxy = PoolEntry {
            work_source: "proxy".to_string(),
            ..pool_entry("http://node:18085", "tari:wallet")
        };
        let xtm1 = pool_entry("xtm-a:7038", "tari:a");
        let xtm2 = pool_entry("xtm-b:7038", "tari:b");
        let target = donation_session_pool(
            true,
            &xmr,
            &[disabled, proxy, xtm1.clone(), xtm2],
            "fb:7038",
        )
        .expect("an XTM chain entry exists");
        assert_eq!(target.url, "xtm-a:7038");
        assert_eq!(target.wallet_address, "tari:a");
    }

    #[test]
    fn donation_routing_fills_empty_xtm_wallet_for_login_precheck() {
        let xmr = pool_entry("xmr.example:3333", "48ABC");
        let empty = pool_entry("xtm:7038", "");
        let target = donation_session_pool(true, &xmr, &[empty], "fb:7038").expect("entry exists");
        assert_eq!(target.url, "xtm:7038");
        // The login never uses this wallet (the donation address overrides
        // it) but the empty-wallet pre-check in run_connection must pass.
        assert_eq!(target.wallet_address, nexus::donation::DEVELOPERS_ADDRESS);
    }

    #[test]
    fn donation_routing_falls_back_to_configured_pool_cloning_login_keys() {
        let mut xmr = pool_entry("xmr.example:3333", "48ABC");
        xmr.worker_id = "rig7".to_string();
        xmr.worker_separator = ".".to_string();
        xmr.password = "pw".to_string();
        // Only Monero pools in the chain → synthetic session on the fallback.
        let more_xmr = pool_entry("xmr2.example:3333", "8DEF");
        let target =
            donation_session_pool(true, &xmr, &[more_xmr], "xtm-fb:7038").expect("fallback target");
        assert_eq!(target.url, "xtm-fb:7038");
        assert_eq!(target.wallet_address, nexus::donation::DEVELOPERS_ADDRESS);
        // Rig attribution carries over from the operator's entry.
        assert_eq!(target.worker_id, "rig7");
        assert_eq!(target.worker_separator, ".");
        assert_eq!(target.password, "pw");
    }

    #[test]
    fn login_string_empty_worker_sends_bare_wallet() {
        // Pools that parse the whole field as an address (snipanet) reject
        // any suffix, even a trailing separator.
        let cfg = PoolEntry {
            url: "x:1".to_string(),
            wallet_address: "W".to_string(),
            worker_id: String::new(),
            worker_separator: "/".to_string(),
            password: "x".to_string(),
            nonce_width: None,
            ..PoolEntry::default()
        };
        assert_eq!(login_string(&cfg), "W");
    }

    #[test]
    fn read_id_frame_returns_matching_frame_and_skips_others() {
        let data = b"noise\n{\"jsonrpc\":\"2.0\",\"id\":\"1\",\"result\":{\"ok\":true}}\n";
        let mut r = BufReader::new(std::io::Cursor::new(data.to_vec()));
        let v = read_id_frame(&mut r, "1").expect("matching frame");
        assert_eq!(v["result"]["ok"], true);
    }

    #[test]
    fn read_id_frame_drops_connection_on_overlong_line() {
        // A hostile pool must not be able to grow a single line past the cap:
        // once an unterminated line exceeds MAX_LINE_BYTES the connection is
        // dropped, even if valid frames follow (they are never honored).
        let mut data = vec![b'x'; MAX_LINE_BYTES + 4096];
        data.extend_from_slice(b"\n{\"jsonrpc\":\"2.0\",\"id\":\"1\"}\n");
        let mut r = BufReader::new(std::io::Cursor::new(data));
        assert!(read_id_frame(&mut r, "1").is_none());
    }

    #[test]
    fn read_id_frame_honors_final_frame_without_trailing_newline() {
        // A pool that closes the connection without a trailing newline:
        // the final frame is still parsed (pre-existing behavior kept).
        let data = b"{\"jsonrpc\":\"2.0\",\"id\":\"2\",\"error\":{\"message\":\"bad nonce\"}}";
        let mut r = BufReader::new(std::io::Cursor::new(data.to_vec()));
        assert!(read_id_frame(&mut r, "2").is_some());
    }

    #[test]
    fn read_id_frame_returns_none_on_clean_eof() {
        let mut r = BufReader::new(std::io::Cursor::new(Vec::<u8>::new()));
        assert!(read_id_frame(&mut r, "1").is_none());
    }
}
