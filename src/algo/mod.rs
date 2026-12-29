// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! Algorithm registry: separates the specifics of each proof-of-work
//! algorithm (blob layout, nonce placement, difficulty mapping, RandomX
//! flags) from the generic mining loop.
//!
//! The mining loop consumes a [`PreparedJob`] and delegates validation and
//! the share check to a [`PoWAlgorithm`], so the loop never touches blob
//! internals. Adding an algorithm means implementing the trait and
//! registering it; the loop itself does not change.

pub mod randomxt;

use randomx_rs::RandomXFlag;

/// Where a job came from. Each intake format (proxy JSON-RPC, stratum
/// `mining.notify`) is parsed into the matching variant; the algorithm
/// impls know how to validate and normalize each one.
#[derive(Debug, Clone)]
pub enum JobSource {
    /// Tari-style getblocktemplate response (xmrig_proxy today).
    GetBlockTemplate {
        blocktemplate_blob: Vec<u8>,
        seed_hash_hex: String,
        difficulty: u64,
        reserved_offset: u32,
        min_nonce: u64,
        max_nonce: u64,
        /// Instance-unique extra nonce (hex) this fetch carried, if the
        /// proxy/provided form used one.
        extra_nonce_hex: Option<String>,
        /// Chain height this template targets. Stratum jobs carry none; see
        /// `StratumJob`.
        height: u64,
    },
    /// Stratum `mining.notify`-style pool job (Monero `login`/`job`
    /// dialect. The blob layout is classified per job by `randomxt::classify_stratum_blob`
    /// (Tari RandomXT template or standard Monero rx/0, both 76 bytes);
    /// the difficulty arrives as an integer field or hex
    /// `target`. Nonce space is decided by the classified layout plus the
    /// pool's width probe: Tari jobs take the full u64 (clamped to u32 in
    /// 32-bit mode), Monero jobs are inherently u32. See
    /// `randomxt::prepare_stratum_job`.
    StratumJob {
        /// Raw 76-byte blob (already hex-decoded from the pool).
        blob: Vec<u8>,
        seed_hash_hex: String,
        difficulty: u64,
        /// Pool-side job id, echoed on submit.
        job_id: String,
    },
}

impl JobSource {
    /// The instance-unique extra nonce this fetch carried (hex), if any.
    /// Algorithms use it to offset the nonce counter when the proxy provides
    /// no explicit range.
    pub fn extra_nonce(&self) -> Option<u64> {
        let hex_str = match self {
            JobSource::GetBlockTemplate {
                extra_nonce_hex, ..
            } => extra_nonce_hex.as_deref(),
            // Stratum jobs carry the pool's nonce-space whole, so the
            // instance counter starts at zero (the VM chunking handles
            // divergence between instances).
            JobSource::StratumJob { .. } => return None,
        };
        let bytes = hex::decode(hex_str.unwrap_or("")).ok()?;
        if bytes.len() != 8 {
            return None;
        }
        Some(u64::from_be_bytes(bytes.try_into().unwrap()))
    }
}

/// A job validated and normalized by an algorithm: everything the generic
/// mining loop needs, nothing algorithm-specific left.
#[derive(Debug, Clone)]
pub struct PreparedJob {
    /// The work blob with the nonce bytes zeroed (the hot loop writes its
    /// own nonce at `nonce_offset` per attempt).
    pub blob_base: Vec<u8>,
    /// Byte offset where the nonce is written into `blob_base`.
    pub nonce_offset: usize,
    /// Inclusive nonce range `[min_nonce, max_nonce]`.
    pub min_nonce: u64,
    pub max_nonce: u64,
    /// Pool/chain difficulty for the share check.
    pub difficulty: u64,
    /// Dataset/VM key: a dataset rebuild is triggered when this changes.
    pub seed: [u8; 32],
    /// Pool-side job id. Empty for proxy-path jobs (the proxy tracks the
    /// template internally); stratum pools require it on submit. The empty
    /// sentinel also selects the solution payload shape
    /// (`encode_solution_for`: empty ⇒ full blob, non-empty ⇒ stratum
    /// share).
    pub job_id: String,
    /// Chain height this job targets, 0 for stratum jobs (no height in
    /// `mining.notify`). Used for log attribution of found blocks.
    pub height: u64,
    /// How the nonce field is encoded in `blob_base` (the hot loop's write
    /// and the share encoding both follow it). See [`NonceFormat`].
    pub nonce_format: NonceFormat,
}

/// Nonce-field encoding of a [`PreparedJob`]'s blob.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NonceFormat {
    /// Tari RandomXT blob (proxy + xtm stratum pools): 8-byte big-endian
    /// u64 nonce at `nonce_offset` (35), the whole field zeroed in the
    /// served blob.
    Be64,
    /// Monero stratum blob (xmr pools): 4-byte nonce field at
    /// `nonce_offset` (39); the standard Monero blockhashing-blob field,
    /// semantically a native-LE u32, but xtminer stamps the submitted 8-hex
    /// string's bytes verbatim, i.e. big-endian. See the module note in
    /// [`crate::algo::randomxt`] for the live-verified rationale.
    Be32,
}

/// Why a job was rejected: the loop logs it and backs off, never fatally.
#[derive(Debug, Clone)]
pub struct JobError(pub String);

impl std::fmt::Display for JobError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// How a found solution is encoded for submission. Proxy-path jobs send
/// the full blob as hex; stratum jobs send a share instead.
#[derive(Debug, Clone)]
pub enum SolutionPayload {
    /// Complete block blob, hex-encoded (xmrig_proxy submitblock).
    BlobHex(String),
    /// Stratum share: (job_id, nonce hex, 32-byte hash hex). The nonce hex
    /// width follows the job's nonce space: 8 chars (u32) in 32-bit mode,
    /// 16 chars (u64 BE) otherwise; Monero jobs always read the stamped
    /// field bytes as 8 hex chars. See `randomxt::encode_stratum_share`.
    StratumShare {
        job_id: String,
        nonce_hex: String,
        result_hex: String,
    },
}

/// One proof-of-work algorithm. Implement this + register in
/// [`registry`] to add support.
///
/// The hot loop (`vm_worker_loop` in mining.rs) calls `randomxt` free
/// functions directly for speed-critical per-hash checks: nonce writing
/// (`write_nonce_fmt`), share check (`hash_difficulty_is_target`), solution
/// encoding (`encode_solution_for`). Both registered engines (RandomXT,
/// RandomXV2) live in that module and share them: the difficulty test is a
/// pure function of hash bytes + target, and nonce/encoding follow
/// `PreparedJob.nonce_format` / `job_id`, so there is no trait-object
/// indirection in the innermost path. The trait dispatches what actually
/// differs between engines; name, VM flags (`mining_flags`), job
/// validation/normalization (`prepare_job`). A new engine with different
/// per-hash behavior must add its own free-function variants and extend the
/// hot loop to dispatch through them; registering a trait impl alone is not
/// enough for that.
pub trait PoWAlgorithm: Send + Sync {
    /// Canonical name, shown in the API and logs.
    fn name(&self) -> &'static str;

    /// RandomX VM flags this algorithm mines with.
    fn flags(&self) -> RandomXFlag;

    /// Validate a raw job and normalize it into a [`PreparedJob`].
    /// Any Err is logged by the loop with a backoff; never fatal.
    fn prepare_job(&self, source: &JobSource) -> Result<PreparedJob, JobError>;
}

/// All registered algorithms, lookup order = registration order. `RandomXT`
/// serves rx/tari AND rx/0 (the alias set below); both are RandomX v1.
/// `RandomXV2` is the Monero v17 `rx/2` core; it only activates once Monero
/// publishes its hard-fork height.
pub fn registry() -> &'static [&'static dyn PoWAlgorithm] {
    &[&randomxt::RandomXT, &randomxt::RandomXV2]
}

/// Look up an algorithm by its canonical name.
pub fn by_name(name: &str) -> Option<&'static dyn PoWAlgorithm> {
    registry().iter().copied().find(|a| a.name() == name)
}

/// Aliases accepted by config for the registered engines. `rx/0` and
/// `rx/monero` name the same RandomX v1 core xtminer runs: which pool coin a
/// job belongs to is decided per blob by
/// `randomxt::classify_stratum_blob`, not by this key, so they resolve to
/// the one registered engine instead of failing validation.
const ALIASES: &[(&str, &str)] = &[("rx/0", "rx/tari"), ("rx/monero", "rx/tari")];

/// Resolve a config algorithm name (canonical or alias) to a registered
/// engine. Canonical names win; aliases map to their engine; unknown names
/// return None (config validation turns that into a hard startup error).
pub fn resolve(name: &str) -> Option<&'static dyn PoWAlgorithm> {
    by_name(name).or_else(|| {
        ALIASES
            .iter()
            .find(|(alias, _)| *alias == name)
            .and_then(|(_, engine)| by_name(engine))
    })
}

/// True when a configured algorithm name asks for Monero work. `rx/0` and
/// `rx/monero` are the Monero spellings of the one RandomX v1 engine, and
/// `rx/2` is the Monero v2 core. Which coin a given job belongs to is decided
/// per blob at mining time, so this is the configured intent, which is what a
/// pre-flight check can use.
pub fn pays_monero(name: &str) -> bool {
    matches!(name, "rx/0" | "rx/monero" | "rx/2")
}

/// True when `name` is a known alias (not a canonical engine name); it
/// annotates the banner when the configured name differs from the engine.
pub fn is_alias(name: &str) -> bool {
    ALIASES.iter().any(|(alias, _)| *alias == name)
}

/// The default algorithm when none is configured.
pub fn default_algorithm() -> &'static dyn PoWAlgorithm {
    &randomxt::RandomXT
}
