// Copyright (c) 2026 PotR3288
// SPDX-License-Identifier: BSD-3-Clause

//! RandomXT: Tari's RandomX variant (rx/tari).
//!
//! 76-byte block template blob; an 8-byte big-endian nonce at the proxy's
//! `reserved_offset` (35 for Tari); the mining hash occupies bytes 3..35;
//! byte 43 carries the PoW algorithm id (2 = RandomXT); the share check
//! reads the hash's bytes [24..32] as a little-endian u64 and compares
//! against `u64::MAX / difficulty` (strict `<`). Bytes 44..76 carry the rest of the pow field (up to 32 bytes of supplemental data, zero-padded); they are hashed but never rewritten. Dataset seed changes roughly every
//! 2048 blocks.
//!
//! The same blob arrives from stratum pools (Monero `login`/`job`
//! dialect) with the difficulty expressed as
//! an xmrig-style hex `target`; the stratum path validates identically
//! and submits nonce+hash instead of the whole blob.
//!
//! Stratum pools also serve standard Monero rx/0 jobs over the identical envelope.
//! The two layouts share the same 76-byte shape and the same
//! share check, so one mining loop serves
//! both; only the nonce field differs:
//!
//! | layout | classification            | nonce field               |
//! |--------|---------------------------|--------------------------|
//! | Tari   | blob\[0..3\]==0 && blob\[43\]==2 | 8 bytes BE at 35      |
//! | Monero | nonzero single-byte version + minor varint | 4-byte field at 39 |
//!
//! Note on the Monero nonce field: the field is semantically the native-LE
//! u32 nonce of a Monero blockhashing_blob, but xtminer stamps the submitted
//! 8-hex string's bytes into it verbatim (big-endian) and submits the same
//! bytes back. The pool reconstructs the blob from the raw hex, so the
//! on-blob byte order is whatever the submit hex reads. See
//! [`write_nonce_fmt`] for the live-verified rationale.
//!
//! Classification is unambiguous and rejects everything else: version 0 is
//! invalid in Monero, so a leading zero triple can never be a Monero
//! header, and a Monero blob's byte 43 is random pool-specific trailing
//! data (Kryptex appends a per-connection salt there; entropy, not a
//! constant): it can only misclassify as Tari if it happens to be 2 AND
//! the blob starts 00 00 00, which a nonzero version byte forbids. Blobs
//! matching neither shape (garbage, truncated, exotic multi-byte version
//! varints) are skipped, never mined.

use super::{JobError, JobSource, NonceFormat, PoWAlgorithm, PreparedJob, SolutionPayload};
use randomx_rs::RandomXFlag;
use tracing::warn;

/// RandomXT PoW algorithm id carried in the blob (byte 43).
const POW_ALGO_BYTE: u8 = 2;
/// Byte position of the PoW algorithm id in the 76-byte blob.
const POW_ALGO_BYTE_OFFSET: usize = 43;
/// Expected block template blob length.
const BLOB_LEN: usize = 76;

/// Which stratum layout a served blob carries. See the module docs for the
/// classification table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StratumLayout {
    /// Tari RandomXT blob: 8-byte BE nonce at 35, algo byte 2 at 43.
    Tari,
    /// Standard Monero rx/0 blob: 4-byte nonce field at 39 (native LE
    /// order, stamped big-endian on submit by `write_nonce_fmt`).
    Monero,
}

/// Classify a hex-decoded stratum blob by its structural markers. Returns
/// `None` for anything that is neither a Tari RandomXT blob nor a
/// recognizable Monero blockhashing-blob header; such jobs are skipped,
/// never mined.
pub fn classify_stratum_blob(blob: &[u8]) -> Option<StratumLayout> {
    if blob.len() < 44 {
        return None;
    }
    if blob[0] == 0 && blob[1] == 0 && blob[2] == 0 && blob[POW_ALGO_BYTE_OFFSET] == POW_ALGO_BYTE {
        // Tari RandomXT: leading zero triple + algo byte 2 at 43.
        Some(StratumLayout::Tari)
    } else if blob[0] != 0 && blob[0] & 0x80 == 0 && blob[1] & 0x80 == 0 {
        // Monero: nonzero single-byte version varint + single-byte minor
        // version varint. Versions above 127 would be multi-byte varints, which no
        // live chain serves, so they are rejected as unrecognized rather than
        // guessed at.)
        Some(StratumLayout::Monero)
    } else {
        None
    }
}

/// The 8-byte nonce must fit inside the blob and must not start at byte 0
/// (byte 0 anchors the leading-zero classification marker; offsets 1..3
/// would land in the version/padding prefix ahead of the mining hash; in
/// practice the proxy always reports 35). A missing field deserializes to 0
/// and is invalid.
fn valid_nonce_offset(nonce_offset: usize, blob_len: usize) -> bool {
    nonce_offset >= 1 && nonce_offset + 8 <= blob_len
}

/// Write the 8-byte big-endian nonce at `nonce_offset`.
///
/// Defense-in-depth bounds check: an out-of-range offset must not panic the
/// hot loop. Offsets are validated once per job (`valid_nonce_offset`), so
/// this guard should never trigger in practice.
pub fn write_nonce(blob: &mut [u8], nonce_offset: usize, nonce: u64) {
    if nonce_offset + 8 > blob.len() {
        return;
    }
    blob[nonce_offset..nonce_offset + 8].copy_from_slice(&nonce.to_be_bytes());
}

/// Write the nonce into `blob` per the job's nonce-field format. Same
/// bounds-check discipline as [`write_nonce`]: an out-of-range write is a
/// no-op, never a hot-loop panic.
pub fn write_nonce_fmt(blob: &mut [u8], nonce_offset: usize, format: NonceFormat, nonce: u64) {
    match format {
        NonceFormat::Be64 => write_nonce(blob, nonce_offset, nonce),
        NonceFormat::Be32 => {
            if nonce_offset + 4 > blob.len() {
                return;
            }
            // Monero stratum nonce: the submitted 8-hex string is written
            // RAW (big-endian) into blob bytes 39..43. Verified live against
            // xmr-us.kryptex.network:7029: xmrig's accepted share hash
            // reproduces only when the blob carries the nonce bytes exactly
            // as the submit hex reads them, so stamp BE, not LE.
            blob[nonce_offset..nonce_offset + 4].copy_from_slice(&(nonce as u32).to_be_bytes());
        }
    }
}

/// Byte range of the previous-block id in a Monero blockhashing_blob:
/// version varint, minor-version varint, timestamp varint, then 32 bytes.
/// Returns None if the varints run past the blob (malformed); callers
/// should omit the affected display line rather than guess offsets.
pub fn monero_prev_id_range(blob: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    for _ in 0..3 {
        loop {
            let b = *blob.get(i)?;
            i += 1;
            if b & 0x80 == 0 {
                break;
            }
        }
    }
    let end = i.checked_add(32)?;
    if end > blob.len() {
        return None;
    }
    Some((i, end))
}

/// Extract the share-relevant difficulty from hash bytes [24..32] as a
/// little-endian u64 - the value `meets_target` compares against the target.
pub fn hash_difficulty(hash: &[u8]) -> u64 {
    (hash[24] as u64)
        | ((hash[25] as u64) << 8)
        | ((hash[26] as u64) << 16)
        | ((hash[27] as u64) << 24)
        | ((hash[28] as u64) << 32)
        | ((hash[29] as u64) << 40)
        | ((hash[30] as u64) << 48)
        | ((hash[31] as u64) << 56)
}

/// Tari RandomXT algorithm.
pub struct RandomXT;

impl PoWAlgorithm for RandomXT {
    fn name(&self) -> &'static str {
        "rx/tari"
    }

    fn flags(&self) -> RandomXFlag {
        base_flags()
    }

    fn prepare_job(&self, source: &JobSource) -> Result<PreparedJob, JobError> {
        let JobSource::GetBlockTemplate {
            blocktemplate_blob: blob,
            seed_hash_hex,
            difficulty,
            reserved_offset,
            min_nonce,
            max_nonce,
            extra_nonce_hex,
            height,
            ..
        } = source
        else {
            return Err(JobError(format!(
                "{} does not accept this job source",
                self.name()
            )));
        };

        if blob.len() != BLOB_LEN {
            return Err(JobError(format!(
                "Invalid blob length: {} (expected {BLOB_LEN})",
                blob.len()
            )));
        }

        // Reject a nonce offset that would write over the padding/mining-hash
        // region (0) or run past the end of the blob.
        let nonce_offset = *reserved_offset as usize;
        if !valid_nonce_offset(nonce_offset, blob.len()) {
            return Err(JobError(format!(
                "Invalid reserved_offset {nonce_offset}: 8-byte nonce must fit in the {}-byte blob (expected 1..={})",
                blob.len(),
                blob.len() - 8
            )));
        }

        let pow_algo_byte = blob[POW_ALGO_BYTE_OFFSET];
        if pow_algo_byte != POW_ALGO_BYTE {
            return Err(JobError(format!(
                "Invalid pow_algo byte: {pow_algo_byte} (expected {POW_ALGO_BYTE}, RandomXT)"
            )));
        }

        let seed = parse_seed(seed_hash_hex)?;

        // A missing difficulty deserializes to 0, making every hash meet the
        // target and spamming submissions; a reversed range produces
        // zero-work jobs that hammer getblocktemplate without backoff.
        if *difficulty == 0 {
            return Err(JobError("Invalid difficulty: 0".to_string()));
        }
        if max_nonce < min_nonce {
            return Err(JobError(format!(
                "Invalid nonce range: max {max_nonce} < min {min_nonce}"
            )));
        }

        // Primitive proxies (e.g. the node's built-in xmrig_proxy) omit
        // min_nonce/max_nonce entirely; serde defaults them to 0/0. A 0/0
        // range means "unconstrained", so mine the full u64 nonce space rather
        // than degenerating to a single nonce (silent hashrate loss), with
        // the counter STARTING at this fetch's extra nonce
        // so two instances on the same proxy never begin
        // at the same position. With an explicit range the proxy owns the
        // partitioning and the offset is ignored.
        let (min_nonce, max_nonce) = if *min_nonce == 0 && *max_nonce == 0 {
            // A PRESENT but malformed extra nonce must not silently degrade
            // to offset 0, which recreates exactly the two-instance collision
            // this field exists to prevent. Warn loudly and fall back.
            let offset = match extra_nonce_hex.as_deref() {
                None => 0,
                Some(raw) => source.extra_nonce().unwrap_or_else(|| {
                    warn!("Malformed extra_nonce_hex ({raw:?}); falling back to nonce offset 0");
                    0
                }),
            };
            (offset, offset.saturating_add(u64::MAX - offset))
        } else {
            (*min_nonce, *max_nonce)
        };

        // Prepare the base blob with the nonce bytes zeroed.
        let mut blob_base = blob.clone();
        blob_base[nonce_offset..nonce_offset + 8].fill(0);

        Ok(PreparedJob {
            blob_base,
            nonce_offset,
            min_nonce,
            max_nonce,
            difficulty: *difficulty,
            seed,
            job_id: String::new(),
            height: *height,
            nonce_format: NonceFormat::Be64,
        })
    }
}

/// The RandomX engine base flag set: shared by every RandomX engine in
/// this file (v1 and v2 alike): the library-recommended set (JIT + HARD_AES
/// on this build) plus `FLAG_FULL_MEM` (shared dataset per NUMA node) and
/// `FLAG_LARGE_PAGES` (2 MB pages for dataset replicas and scratchpads).
fn base_flags() -> RandomXFlag {
    RandomXFlag::get_recommended_flags()
        | RandomXFlag::FLAG_FULL_MEM
        | RandomXFlag::FLAG_LARGE_PAGES
        | RandomXFlag::FLAG_JIT
}

/// RandomX v2 (Monero `rx/2`) algorithm - the v2 core Monero v17 activates.
/// The blob layout and nonce placement are identical to rx/0 (v2 changes the
/// hash function, not the block format), so stratum parsing is shared; only
/// the VM flags differ (`FLAG_V2`, required - never stripped by the
/// allocation fallback ladder, since silently hashing v1 would produce
/// uniformly rejected shares).
///
/// Tari templates stay RandomX v1, so this engine accepts only stratum
/// jobs: the proxy GetBlockTemplate path is Tari-only and is rejected
/// outright, and a Tari-shaped stratum blob is rejected by
/// `prepare_stratum_job` when the active engine is v2.
pub struct RandomXV2;

impl PoWAlgorithm for RandomXV2 {
    fn name(&self) -> &'static str {
        "rx/2"
    }

    fn flags(&self) -> RandomXFlag {
        base_flags() | RandomXFlag::FLAG_V2
    }

    fn prepare_job(&self, _source: &JobSource) -> Result<PreparedJob, JobError> {
        Err(JobError(format!(
            "{} does not accept this job source (rx/2 mines Monero stratum pools only - \
             Tari getblocktemplate templates are RandomX v1)",
            self.name()
        )))
    }
}

/// Decode the 32-byte dataset seed from the template's hex field.
fn parse_seed(seed_hash_hex: &str) -> Result<[u8; 32], JobError> {
    let bytes = hex::decode(seed_hash_hex)
        .map_err(|e| JobError(format!("Malformed seed_hash hex ({e})")))?;
    if bytes.len() != 32 {
        return Err(JobError(format!(
            "Invalid seed_hash length: {} bytes (expected 32)",
            bytes.len()
        )));
    }
    Ok(bytes.try_into().unwrap())
}

/// Share check used by the worker hot loop (`vm_worker_loop` in mining.rs):
/// does this hash meet `difficulty` under the RandomXT difficulty mapping?
/// The comparison is strict `<`: a hash equal to `u64::MAX / difficulty`
/// fails, `target - 1` passes.
pub fn hash_difficulty_is_target(hash: &[u8], difficulty: u64) -> bool {
    if difficulty == 0 || hash.len() < 32 {
        return false;
    }
    let target = u64::MAX / difficulty.max(1);
    hash_difficulty(hash) < target
}

/// Encode a solution using the job's source: proxy-path jobs submit the
/// full blob; stratum jobs submit (job_id, nonce, hash).
pub fn encode_solution_for(
    job: &PreparedJob,
    blob_with_nonce: &[u8],
    hash: &[u8],
) -> SolutionPayload {
    if job.job_id.is_empty() {
        // blob already carries the winning nonce, so encode directly.
        SolutionPayload::BlobHex(hex::encode(blob_with_nonce))
    } else {
        encode_stratum_share(job, blob_with_nonce, hash)
    }
}

/// Validate and normalize a stratum pool job into a [`PreparedJob`].
///
/// The blob layout is classified per job (`classify_stratum_blob`): Tari
/// RandomXT pools (Kryptex xtm-rx, snipanet, luckypool's Tari port) serve
/// the 76-byte Tari blob (pow byte 2 at offset 43, nonce placeholder at
/// 35..43) and Monero pools (Kryptex xmr fleet) serve standard rx/0 blobs
/// whose nonce field is the 4-byte u32 at 39..43, native LE order but
/// stamped big-endian on submit. Both layouts share the same share check
/// (`hash[24..32]` LE vs `u64::MAX / difficulty`) and the
/// same xmrig hex-target difficulty convention, so only the nonce plumbing
/// differs.
///
/// Nonce space: the classified layout decides it. Tari jobs take the full
/// u64 (chunked across VMs by the mining loop, clamped to u32 only when the
/// pool's width probe said 32-bit); Monero jobs are inherently 32-bit - the
/// pool reconstructs the 4-byte nonce field from the 8-hex submit, whatever
/// byte order those hex bytes read, so the full u64 space never applies
/// regardless of the probe. The `job_id` rides on the prepared job for
/// submit.
pub fn prepare_stratum_job(
    source: &crate::algo::JobSource,
    nonce_width_bits: u8,
    v2: bool,
) -> Result<PreparedJob, JobError> {
    let crate::algo::JobSource::StratumJob {
        blob,
        seed_hash_hex,
        difficulty,
        job_id,
    } = source
    else {
        return Err(JobError(format!(
            "{} does not accept this job source",
            RandomXT.name()
        )));
    };

    if *difficulty == 0 {
        return Err(JobError("Invalid difficulty: 0".to_string()));
    }

    // Under the rx/2 engine a Tari-shaped blob is a misconfiguration, not a
    // job: Tari stays RandomX v1, so hashing it with FLAG_V2 would produce
    // uniformly wrong shares. (rx/0/rx/tari ignore this flag entirely.)
    let v2_reject_tari = v2;

    let seed = parse_seed(seed_hash_hex)?;

    let layout = classify_stratum_blob(blob).ok_or_else(|| {
        JobError(format!(
            "Unrecognized blob layout: {} bytes (not Tari RandomXT or Monero)",
            blob.len()
        ))
    })?;

    match layout {
        StratumLayout::Tari => {
            if v2_reject_tari {
                return Err(JobError(
                    "rx/2 cannot mine Tari RandomXT blobs; Tari is RandomX v1; \
                     point rx/2 pools at a post-fork Monero pool"
                        .to_string(),
                ));
            }
            if blob.len() != BLOB_LEN {
                return Err(JobError(format!(
                    "Invalid blob length: {} (expected {BLOB_LEN})",
                    blob.len()
                )));
            }
            // The algo byte is part of the Tari classification, but assert
            // it explicitly so a future classifier change cannot silently
            // admit a wrong-pow-byte blob here.
            debug_assert_eq!(blob[POW_ALGO_BYTE_OFFSET], POW_ALGO_BYTE);

            // Stratum jobs don't carry a reserved_offset; RandomXT's is
            // fixed at 35.
            const STRATUM_NONCE_OFFSET: usize = 35;

            let mut blob_base = blob.clone();
            for i in 0..8 {
                blob_base[STRATUM_NONCE_OFFSET + i] = 0;
            }

            // 32-bit mode (xmrig-style, for pools like LuckyPool that submit
            // and reconstruct only the low u32 at offset 39): clamp the nonce
            // space, and the blob's nonce region is already zeroed in full
            // above, so pool-side reconstruction always matches. 64-bit mode
            // (Kryptex-style): the pool reconstructs the full 8-byte nonce
            // from the 16-hex submission.
            let (min_nonce, max_nonce) = match nonce_width_bits {
                32 => (0, u32::MAX as u64),
                _ => (0, u64::MAX),
            };

            Ok(PreparedJob {
                blob_base,
                nonce_offset: STRATUM_NONCE_OFFSET,
                min_nonce,
                max_nonce,
                difficulty: *difficulty,
                seed,
                job_id: job_id.clone(),
                height: 0, // stratum jobs carry no height; logs omit it rather than fake one
                nonce_format: NonceFormat::Be64,
            })
        }
        StratumLayout::Monero => {
            const MONERO_NONCE_OFFSET: usize = 39;

            let mut blob_base = blob.clone();
            blob_base[MONERO_NONCE_OFFSET..MONERO_NONCE_OFFSET + 4].copy_from_slice(&[0u8; 4]);

            Ok(PreparedJob {
                blob_base,
                nonce_offset: MONERO_NONCE_OFFSET,
                min_nonce: 0,
                max_nonce: u32::MAX as u64,
                difficulty: *difficulty,
                seed,
                job_id: job_id.clone(),
                height: 0,
                nonce_format: NonceFormat::Be32,
            })
        }
    }
}

/// Encode a stratum share from the winning blob: extract the nonce from the
/// blob (per the job's nonce-field format) and pair it with the winning
/// hash.
pub fn encode_stratum_share(
    job: &PreparedJob,
    blob_with_nonce: &[u8],
    hash: &[u8],
) -> SolutionPayload {
    let nonce_hex = match job.nonce_format {
        NonceFormat::Be64 => {
            let off = job.nonce_offset;
            let mut b = [0u8; 8];
            if off + 8 <= blob_with_nonce.len() {
                b.copy_from_slice(&blob_with_nonce[off..off + 8]);
            }
            let nonce = u64::from_be_bytes(b);
            // 32-bit pools take the low u32 as 8 hex chars; 64-bit pools take
            // the full 8-byte BE nonce as 16 hex chars. In 32-bit mode the
            // high bytes of the winning nonce are already zero (the nonce
            // space is clamped), so both encodings describe the same
            // pool-side reconstruction: the width only changes what the
            // pool accepts on the wire.
            if job.max_nonce <= u32::MAX as u64 {
                format!("{:08x}", nonce as u32)
            } else {
                hex::encode(nonce.to_be_bytes())
            }
        }
        NonceFormat::Be32 => {
            // Monero: submit the nonce field's bytes verbatim. The pool
            // writes the submitted hex RAW into blob bytes 39..43, so the
            // hex must read the same bytes the blob was hashed with (BE).
            let off = job.nonce_offset;
            let mut b = [0u8; 4];
            if off + 4 <= blob_with_nonce.len() {
                b.copy_from_slice(&blob_with_nonce[off..off + 4]);
            }
            format!("{:08x}", u32::from_be_bytes(b))
        }
    };
    SolutionPayload::StratumShare {
        job_id: job.job_id.clone(),
        nonce_hex,
        result_hex: hex::encode(hash),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A valid RandomXT getblocktemplate job: 76 bytes, algo byte 2 at [43],
    /// reserved_offset 35, 32-byte seed hex.
    fn valid_source() -> JobSource {
        let mut blob = vec![0u8; BLOB_LEN];
        blob[POW_ALGO_BYTE_OFFSET] = POW_ALGO_BYTE;
        blob[35] = 0xAA; // inside the nonce region; must be zeroed in blob_base
        JobSource::GetBlockTemplate {
            blocktemplate_blob: blob,
            seed_hash_hex: "ab".repeat(32),
            difficulty: 1000,
            reserved_offset: 35,
            min_nonce: 0,
            max_nonce: 1000,
            extra_nonce_hex: None,
            height: 530000,
        }
    }

    #[test]
    fn valid_job_prepares_with_zeroed_nonce_region() {
        let job = RandomXT.prepare_job(&valid_source()).unwrap();
        assert_eq!(job.blob_base.len(), BLOB_LEN);
        assert_eq!(job.nonce_offset, 35);
        assert_eq!(job.difficulty, 1000);
        assert_eq!(job.seed, [0xab; 32]);
        // The nonce region arrives zeroed.
        assert_eq!(&job.blob_base[35..43], &[0u8; 8]);
        // Everything outside the nonce region is untouched.
        assert_eq!(job.blob_base[43], POW_ALGO_BYTE);
    }

    #[test]
    fn rejects_wrong_blob_length() {
        let mut src = valid_source();
        if let JobSource::GetBlockTemplate {
            blocktemplate_blob, ..
        } = &mut src
        {
            blocktemplate_blob.truncate(75);
        }
        let err = RandomXT.prepare_job(&src).unwrap_err();
        assert!(err.0.contains("blob length"), "{err}");
    }

    #[test]
    fn rejects_wrong_pow_algo_byte() {
        let mut src = valid_source();
        if let JobSource::GetBlockTemplate {
            blocktemplate_blob, ..
        } = &mut src
        {
            blocktemplate_blob[POW_ALGO_BYTE_OFFSET] = 7;
        }
        let err = RandomXT.prepare_job(&src).unwrap_err();
        assert!(err.0.contains("pow_algo"), "{err}");
    }

    #[test]
    fn rejects_invalid_nonce_offsets() {
        for offset in [0u32, 69, 76] {
            let mut src = valid_source();
            if let JobSource::GetBlockTemplate {
                reserved_offset, ..
            } = &mut src
            {
                *reserved_offset = offset;
            }
            let err = RandomXT.prepare_job(&src).unwrap_err();
            assert!(err.0.contains("reserved_offset"), "{err} (offset {offset})");
        }
    }

    #[test]
    fn unconstrained_nonce_range_defaults_to_full_space() {
        // Primitive proxies (the node's built-in xmrig_proxy) omit
        // min_nonce/max_nonce; serde defaults to 0/0. That must expand to
        // the full u64 space, not degenerate to a single nonce.
        let mut src = valid_source();
        if let JobSource::GetBlockTemplate {
            min_nonce,
            max_nonce,
            ..
        } = &mut src
        {
            *min_nonce = 0;
            *max_nonce = 0;
        }
        let job = RandomXT.prepare_job(&src).unwrap();
        assert_eq!(job.min_nonce, 0);
        assert_eq!(job.max_nonce, u64::MAX);

        // A max_nonce > 0 range is kept as-is (explicit constraint).
        let mut src = valid_source();
        if let JobSource::GetBlockTemplate { max_nonce, .. } = &mut src {
            *max_nonce = 1000;
        }
        let job = RandomXT.prepare_job(&src).unwrap();
        assert_eq!(job.min_nonce, 0);
        assert_eq!(job.max_nonce, 1000);
    }

    #[test]
    fn unconstrained_range_offsets_counter_by_extra_nonce() {
        // The primitive-proxy 0/0 case: the counter must START at the fetch's
        // extra nonce (xmrig's startNonce seeding) so two instances on the
        // same proxy never begin at the same position.
        let mut src = valid_source();
        if let JobSource::GetBlockTemplate {
            min_nonce,
            max_nonce,
            extra_nonce_hex,
            ..
        } = &mut src
        {
            *min_nonce = 0;
            *max_nonce = 0;
            *extra_nonce_hex = Some("deadbeefdeadbeef".to_string());
        }
        let job = RandomXT.prepare_job(&src).unwrap();
        let start: u64 =
            u64::from_be_bytes(hex::decode("deadbeefdeadbeef").unwrap().try_into().unwrap());
        assert_eq!(job.min_nonce, start);
        assert_eq!(job.max_nonce, start.saturating_add(u64::MAX));

        // With an explicit range the offset is not applied (the proxy owns
        // the partitioning.
        let mut src = valid_source();
        if let JobSource::GetBlockTemplate {
            min_nonce,
            max_nonce,
            extra_nonce_hex,
            ..
        } = &mut src
        {
            *min_nonce = 100;
            *max_nonce = 200;
            *extra_nonce_hex = Some("deadbeefdeadbeef".to_string());
        }
        let job = RandomXT.prepare_job(&src).unwrap();
        assert_eq!(job.min_nonce, 100);
        assert_eq!(job.max_nonce, 200);
    }

    #[test]
    fn unconstrained_range_malformed_extra_nonce_falls_back_to_zero() {
        // A PRESENT but malformed extra nonce (bad hex or wrong length) must
        // not panic or shift the counter; it falls back to offset 0, with a
        // warning (asserting the behavior here; the warn! is logged).
        for bad in ["zz", "deadbeefdeadbee"] {
            let mut src = valid_source();
            if let JobSource::GetBlockTemplate {
                min_nonce,
                max_nonce,
                extra_nonce_hex,
                ..
            } = &mut src
            {
                *min_nonce = 0;
                *max_nonce = 0;
                *extra_nonce_hex = Some(bad.to_string());
            }
            let job = RandomXT.prepare_job(&src).unwrap();
            assert_eq!(job.min_nonce, 0);
            assert_eq!(job.max_nonce, u64::MAX);
        }
    }

    #[test]
    fn rejects_zero_difficulty_and_reversed_range() {
        let mut src = valid_source();
        if let JobSource::GetBlockTemplate { difficulty, .. } = &mut src {
            *difficulty = 0;
        }
        assert!(RandomXT
            .prepare_job(&src)
            .unwrap_err()
            .0
            .contains("difficulty"));

        let mut src = valid_source();
        if let JobSource::GetBlockTemplate { min_nonce, .. } = &mut src {
            *min_nonce = 2000;
        }
        assert!(RandomXT
            .prepare_job(&src)
            .unwrap_err()
            .0
            .contains("nonce range"));
    }

    #[test]
    fn rejects_bad_seeds() {
        for seed in ["zz", "ab".repeat(31).as_str(), ""] {
            let mut src = valid_source();
            if let JobSource::GetBlockTemplate { seed_hash_hex, .. } = &mut src {
                *seed_hash_hex = seed.to_string();
            }
            let err = RandomXT.prepare_job(&src).unwrap_err();
            assert!(err.0.contains("seed"), "{err} (seed '{seed}')");
        }
    }

    #[test]
    fn meets_target_is_strict_below() {
        // Test the exact difficulty boundary: target = MAX/d is excluded
        // (strict <), target - 1 is included.
        let d = 1000u64;
        let target = u64::MAX / d;
        let mut at_target = [0u8; 32];
        at_target[24..32].copy_from_slice(&target.to_le_bytes());
        let mut below_target = [0u8; 32];
        below_target[24..32].copy_from_slice(&(target - 1).to_le_bytes());
        assert!(
            !hash_difficulty_is_target(&at_target, d),
            "hash exactly AT the target must fail (strict <)"
        );
        assert!(
            hash_difficulty_is_target(&below_target, d),
            "hash one below the target must pass"
        );
        assert!(!hash_difficulty_is_target(&at_target, 0)); // degenerate difficulty
        assert!(!hash_difficulty_is_target(&at_target[..31], d)); // short hash
    }

    #[test]
    fn write_nonce_roundtrip_and_bounds() {
        let mut blob = vec![0u8; BLOB_LEN];
        let nonce: u64 = 0x0102030405060708;
        write_nonce(&mut blob, 35, nonce);
        assert_eq!(&blob[35..43], &nonce.to_be_bytes());
        // Out-of-bounds write is a no-op, not a panic.
        let mut short = vec![0u8; 10];
        write_nonce(&mut short, 5, nonce);
        assert_eq!(short, vec![0u8; 10]);
    }

    #[test]
    fn encode_solution_returns_blob_hex() {
        let job = RandomXT.prepare_job(&valid_source()).unwrap();
        let mut blob = job.blob_base.clone();
        write_nonce(&mut blob, job.nonce_offset, 42);
        // Proxy-path jobs (no job_id) submit the full blob.
        match encode_solution_for(&job, &blob, &[0u8; 32]) {
            SolutionPayload::BlobHex(h) => {
                let decoded = hex::decode(&h).unwrap();
                assert_eq!(decoded, blob);
                assert_eq!(&decoded[35..43], &42u64.to_be_bytes());
            }
            other => panic!("expected BlobHex, got {other:?}"),
        }
    }

    #[test]
    fn stratum_job_prepares_and_encodes_share() {
        let mut blob = vec![0u8; BLOB_LEN];
        blob[POW_ALGO_BYTE_OFFSET] = POW_ALGO_BYTE;
        blob[35] = 0xEE; // stale nonce bytes; must be zeroed
        let src = JobSource::StratumJob {
            blob,
            seed_hash_hex: "cd".repeat(32),
            difficulty: 10737,
            job_id: "deadbeef1234".to_string(),
        };
        let job = prepare_stratum_job(&src, 64, false).unwrap();
        assert_eq!(job.job_id, "deadbeef1234");
        assert_eq!(job.difficulty, 10737);
        assert_eq!(job.nonce_offset, 35);
        assert_eq!(job.seed, [0xcd; 32]);
        assert_eq!(&job.blob_base[35..43], &[0u8; 8]);
        assert_eq!(job.min_nonce, 0);
        assert_eq!(job.max_nonce, u64::MAX);

        // A winning share encodes job_id + nonce (BE) + hash.
        let mut blob = job.blob_base.clone();
        write_nonce(&mut blob, job.nonce_offset, 0x1122_3344_5566_7788);
        match encode_solution_for(&job, &blob, &[0xAA; 32]) {
            SolutionPayload::StratumShare {
                job_id,
                nonce_hex,
                result_hex,
            } => {
                assert_eq!(job_id, "deadbeef1234");
                assert_eq!(nonce_hex, "1122334455667788");
                assert_eq!(result_hex, "aa".repeat(32));
            }
            other => panic!("expected StratumShare, got {other:?}"),
        }
    }

    /// A valid Monero rx/0 stratum blob: nonzero version/minor varints,
    /// 4-byte nonce placeholder at 39 (written big-endian), byte 43 standing
    /// in for the pool's per-connection salt.
    fn monero_source() -> JobSource {
        let mut blob = vec![0u8; BLOB_LEN];
        blob[0] = 0x10; // version 16, single-byte varint
        blob[1] = 0x10; // minor version
        blob[43] = 0x60; // pool-salt stand-in; arbitrary nonzero value
        JobSource::StratumJob {
            blob,
            seed_hash_hex: "ef".repeat(32),
            difficulty: 2000,
            job_id: "xmr-job-1".to_string(),
        }
    }

    #[test]
    fn classify_stratum_blob_distinguishes_layouts() {
        let mut tari = vec![0u8; BLOB_LEN];
        tari[POW_ALGO_BYTE_OFFSET] = POW_ALGO_BYTE;
        assert_eq!(classify_stratum_blob(&tari), Some(StratumLayout::Tari));

        let xmr = monero_source();
        let JobSource::StratumJob { blob, .. } = &xmr else {
            unreachable!()
        };
        assert_eq!(classify_stratum_blob(blob), Some(StratumLayout::Monero));

        // A Tari-shaped blob with a wrong algo byte matches neither shape and is
        // rejected, never guessed at.
        let zeros = [0u8; BLOB_LEN];
        assert_eq!(classify_stratum_blob(&zeros), None);
        // Unrecognized leading bytes: rejected.
        let mut bad = vec![0u8; BLOB_LEN];
        bad[0] = 0xFF; // multi-byte varint continuation; not a version
        assert_eq!(classify_stratum_blob(&bad), None);
        // Too short to hold either nonce field.
        let short = [0x10u8; 43];
        assert_eq!(classify_stratum_blob(&short), None);
    }

    #[test]
    fn monero_stratum_job_prepares_with_le32_nonce() {
        let job = prepare_stratum_job(&monero_source(), 64, false).unwrap();
        assert_eq!(job.job_id, "xmr-job-1");
        assert_eq!(job.difficulty, 2000);
        assert_eq!(job.seed, [0xef; 32]);
        assert_eq!(job.nonce_offset, 39);
        assert_eq!(job.nonce_format, NonceFormat::Be32);
        // The probe's width verdict must not widen a Monero job: the pool
        // reconstructs the 4-byte field from the 8-hex submit.
        assert_eq!(job.min_nonce, 0);
        assert_eq!(job.max_nonce, u32::MAX as u64);
        assert_eq!(&job.blob_base[39..43], &[0u8; 4]);
        // The byte-43 entropy is untouched (it's part of the hashed blob).
        assert_eq!(job.blob_base[43], 0x60);
    }

    #[test]
    fn monero_stratum_share_encodes_le32_nonce() {
        let job = prepare_stratum_job(&monero_source(), 64, false).unwrap();
        let mut blob = job.blob_base.clone();
        // 0x11223344 big-endian at 39..43, so the submit hex reads the blob
        // bytes verbatim (raw/BE convention, live-verified vs Kryptex XMR).
        write_nonce_fmt(&mut blob, job.nonce_offset, NonceFormat::Be32, 0x1122_3344);
        assert_eq!(&blob[39..43], &[0x11, 0x22, 0x33, 0x44]);
        match encode_solution_for(&job, &blob, &[0xAA; 32]) {
            SolutionPayload::StratumShare { nonce_hex, .. } => {
                assert_eq!(nonce_hex, "11223344");
            }
            other => panic!("expected StratumShare, got {other:?}"),
        }
    }

    #[test]
    fn monero_stratum_rejects_zero_difficulty_and_bad_seed() {
        let mut src = monero_source();
        if let JobSource::StratumJob { difficulty, .. } = &mut src {
            *difficulty = 0;
        }
        assert!(prepare_stratum_job(&src, 64, false).is_err());

        let mut src = monero_source();
        if let JobSource::StratumJob { seed_hash_hex, .. } = &mut src {
            *seed_hash_hex = "ef".repeat(31);
        }
        assert!(prepare_stratum_job(&src, 64, false).is_err());
    }

    #[test]
    fn write_nonce_fmt_roundtrip_and_bounds() {
        let mut blob = vec![0u8; BLOB_LEN];
        // Be32: value written big-endian (raw submit-hex bytes), only 4
        // bytes touched.
        write_nonce_fmt(&mut blob, 39, NonceFormat::Be32, 0xAABB_CCDD);
        assert_eq!(&blob[39..43], &[0xAA, 0xBB, 0xCC, 0xDD]);
        assert_eq!(blob[43], 0); // byte 43 untouched
                                 // Out-of-bounds write is a no-op, not a panic.
        let mut short = vec![0u8; 10];
        write_nonce_fmt(&mut short, 8, NonceFormat::Be32, 1);
        assert_eq!(short, vec![0u8; 10]);
        // Be64 delegates to write_nonce.
        let mut blob = vec![0u8; BLOB_LEN];
        write_nonce_fmt(&mut blob, 35, NonceFormat::Be64, 0x0102_0304_0506_0708);
        assert_eq!(&blob[35..43], &0x0102_0304_0506_0708u64.to_be_bytes());
    }

    #[test]
    fn monero_prev_id_range_decodes_varints() {
        let mut blob = vec![0u8; BLOB_LEN];
        blob[0] = 0x10; // version varint (1 byte)
        blob[1] = 0x10; // minor varint (1 byte)
                        // Timestamp varint: 5 bytes (continuation bytes then terminator).
        blob[2] = 0x94;
        blob[3] = 0xde;
        blob[4] = 0xba;
        blob[5] = 0xf8;
        blob[6] = 0x05;
        assert_eq!(monero_prev_id_range(&blob), Some((7, 39)));

        // Malformed: varints run to the end of the blob.
        let short = vec![0x80u8; 10];
        assert_eq!(monero_prev_id_range(&short), None);
    }

    #[test]
    fn registry_lookups() {
        assert_eq!(super::super::by_name("rx/tari").unwrap().name(), "rx/tari");
        assert!(super::super::by_name("nope").is_none());
        assert_eq!(super::super::default_algorithm().name(), "rx/tari");
    }

    #[test]
    fn resolve_accepts_aliases_for_the_single_engine() {
        // rx/0 and rx/monero name the same RandomX core xtminer runs; which
        // coin a job belongs to is decided per blob by the classifier, so
        // these must resolve to the one registered engine, not error out.
        for name in ["rx/tari", "rx/0", "rx/monero"] {
            assert_eq!(
                super::super::resolve(name).unwrap().name(),
                "rx/tari",
                "resolve('{name}')"
            );
        }
        assert!(super::super::resolve("nope").is_none());
        assert!(super::super::is_alias("rx/0"));
        assert!(super::super::is_alias("rx/monero"));
        assert!(!super::super::is_alias("rx/tari"));
        assert!(!super::super::is_alias("nope"));
    }

    /// rx/2 is a registered engine distinct from rx/0/rx/tari: resolvable by
    /// name, flags carry FLAG_V2, and the v1 engine must not carry it.
    #[test]
    fn rx2_is_registered_with_v2_flags() {
        let v2 = super::super::by_name("rx/2").expect("rx/2 registered");
        assert_eq!(v2.name(), "rx/2");
        assert!(v2.flags().contains(RandomXFlag::FLAG_V2));
        assert!(super::super::resolve("rx/2").is_some());
        assert!(!super::super::is_alias("rx/2"), "rx/2 is canonical");
        // Distinct engines: rx/0 resolves to the v1 core, not rx/2.
        assert_ne!(super::super::resolve("rx/0").unwrap().name(), v2.name());
    }

    /// rx/2 does not accept proxy GetBlockTemplate jobs: Tari templates are
    /// RandomX v1, and that path only ever serves Tari-shaped templates.
    #[test]
    fn rx2_rejects_getblock_template_source() {
        let v2 = super::super::by_name("rx/2").unwrap();
        let src = valid_source();
        let err = v2.prepare_job(&src).unwrap_err();
        assert!(err.0.contains("rx/2 does not accept"), "{err:?}");
    }

    /// Under the v2 engine, prepare_stratum_job must reject a Tari-shaped
    /// blob (silently hashing it with FLAG_V2 would produce rejected shares)
    /// while Monero blobs parse unchanged.
    #[test]
    fn v2_stratum_rejects_tari_blobs_accepts_monero() {
        let mut tari_blob = vec![0u8; BLOB_LEN];
        tari_blob[POW_ALGO_BYTE_OFFSET] = POW_ALGO_BYTE;
        let src = JobSource::StratumJob {
            blob: tari_blob,
            seed_hash_hex: "cd".repeat(32),
            difficulty: 1000,
            job_id: "t1".to_string(),
        };
        let err = prepare_stratum_job(&src, 64, true).unwrap_err();
        assert!(err.0.contains("rx/2"), "{err:?}");
        // Same blob parses fine under v1.
        assert!(prepare_stratum_job(&src, 64, false).is_ok());

        // Monero-shaped blob parses under v2 with identical plumbing.
        let src = monero_source();
        let job = prepare_stratum_job(&src, 64, true).unwrap();
        assert_eq!(job.job_id, "xmr-job-1");
        assert_eq!(job.difficulty, 2000);
    }

    /// End-to-end: hash through a real light-mode VM built with the rx/2
    /// engine's flag set (minus FULL_MEM/LARGE_PAGES, since light mode needs no
    /// dataset) and compare against the official RandomX v2 vector. This
    /// proves FLAG_V2 reaches the native library through xtminer's flag
    /// plumbing, not just through the fork's own tests.
    #[test]
    fn rx2_flags_produce_official_v2_vector() {
        // Light-mode subset of the engine's flags: drop FULL_MEM and
        // LARGE_PAGES, keep the recommended set + FLAG_V2.
        let flags = super::RandomXV2
            .flags()
            .difference(RandomXFlag::FLAG_FULL_MEM)
            .difference(RandomXFlag::FLAG_LARGE_PAGES);
        assert!(flags.contains(RandomXFlag::FLAG_V2));
        let cache = randomx_rs::RandomXCache::new(flags, b"test key 000").unwrap();
        let vm = randomx_rs::RandomXVM::new(flags, Some(cache), None).unwrap();
        let hash = vm.calculate_hash(b"This is a test").unwrap();
        assert_eq!(
            hash,
            hex::decode("22ec6b861b3eb23686b2efbad69513c967ecfce80983df66c9c5b4fbfb4cdb6f")
                .unwrap(),
            "rx/2 flag set must reproduce the official RandomX v2 vector"
        );
    }
}
