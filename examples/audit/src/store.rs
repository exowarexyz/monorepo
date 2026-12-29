//! Local Commonware QMDB, Exoware upload pipeline, ML-DSA-65 checkpoint chain,
//! and cryptographic tamper lab.
//!
//! Each batch of structured tracing events is:
//! 1. Appended and merkleized with BLAKE3 over a Rayon thread pool in a local
//!    Commonware Keyless QMDB.
//! 2. Authenticated and uploaded atomically to Exoware via `exoware-qmdb`.
//! 3. Anchored locally by signing the committed MMR root with ML-DSA-65.
//!
//! Verification fetches the operation row and Merkle proof siblings fresh from
//! Exoware, checks the proof against the pinned ML-DSA-65 checkpoint, and surfaces
//! forensic diffs when tampering occurs.

#[cfg(test)]
use crate::event::AuditPublicKey;
use crate::event::{
    AuditDigest, AuditEvent, AuditPrivateKey, CheckpointPayload, HexBytes, SignedCheckpoint,
    MAX_EVENT_BYTES, ZERO_DIGEST,
};
use bytes::Bytes;
use commonware_codec::Encode as _;
use commonware_cryptography::{blake3, Blake3, Hasher as _, Signer as _};
use commonware_math::algebra::Random as _;
use commonware_parallel::{rayon::ThreadPoolBuilder, Rayon};
use commonware_runtime::{buffer::paged::CacheRef, Clock, Metrics, Spawner, Storage};
use commonware_storage::{
    journal::{
        authenticated::{Config as MerkleConfig, ResidentHeight},
        contiguous::variable::Config as VariableJournalConfig,
    },
    merkle::{mmr, Location, Proof},
    qmdb::keyless::variable::{
        Config as KeylessConfig, Db as KeylessDb, Operation as KeylessOperation,
    },
};
use commonware_utils::{channel::mpsc, NZUsize, NZU16, NZU32, NZU64};
use exoware_qmdb::{
    adapter::{
        upload::{
            prepare_authenticated_range, stage_authenticated_range, stage_watermark,
            AuthenticatedOperationRange,
        },
        Keyless as ExoKeylessReader,
    },
    proof::{OperationMultiProof, OperationRangeProof},
    QmdbError,
};
use exoware_sdk::{
    keys::{Key, Prefix},
    kv_codec::Utf8,
    prune_policy::{GroupBy, KeysScope, PrunePolicy, RetainPolicy},
    selector::Selector,
    ClientError, PrefixedStoreClient, StoreClient, StoreKeyPrefix, StoreWriteBatch,
};
use std::{
    collections::BTreeMap,
    io,
    num::NonZeroU64,
    time::{Duration, Instant},
};
use thiserror::Error;

/// Row family prefix byte used by `exoware-qmdb` for operation rows.
const OP_FAMILY_PREFIX: Prefix = Prefix::from_static(&[0x04]);

/// Maximum honest operation snapshots retained for tamper injection and restoration.
const MAX_RETAINED_SNAPSHOTS: usize = 512;

/// Errors returned by the audit pipeline and CLI entrypoint.
#[derive(Debug, Error)]
pub enum AuditError {
    /// Local Commonware QMDB storage error.
    #[error("local QMDB error: {0}")]
    Qmdb(#[from] commonware_storage::qmdb::Error<mmr::Family>),
    /// Exoware QMDB adapter or transport error.
    #[error("Exoware QMDB error: {0}")]
    ExowareQmdb(#[from] QmdbError),
    /// Exoware SDK HTTP/client error.
    #[error("Exoware SDK error: {0}")]
    ExowareSdk(#[from] ClientError),
    /// Invalid Exoware namespace prefix.
    #[error("invalid Exoware namespace prefix: {0}")]
    Prefix(#[from] exoware_sdk::StoreKeyPrefixError),
    /// Target Exoware namespace already contains committed audit data.
    #[error("Exoware namespace '{0}' already contains audit data; choose a fresh --namespace")]
    NamespaceInUse(String),
    /// Embedded simulator startup or compaction error.
    #[error("embedded Exoware simulator error: {0}")]
    Simulator(String),
    /// Destructive prune simulation attempted against a remote Exoware store.
    #[error(
        "prune-based erasure is disabled on remote stores because prune policies are store-wide"
    )]
    EraseRequiresSimulator,
    /// Rayon hashing thread-pool initialization error.
    #[error("failed to build Rayon hashing pool: {0}")]
    ThreadPool(String),
    /// Terminal or temporary filesystem I/O error.
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
    /// Global tracing subscriber installation error.
    #[error("failed to install global tracing subscriber: {0}")]
    Subscriber(#[from] tracing::subscriber::SetGlobalDefaultError),
    /// Local QMDB handle was already consumed after a prior storage failure.
    #[error("local QMDB handle was closed after a storage failure")]
    StorageClosed,
    /// Requested QMDB location has not been committed or was evicted from the snapshot window.
    #[error("no retained snapshot exists for QMDB location {0}")]
    UnknownLocation(u64),
    /// Operation requires at least one committed checkpoint.
    #[error("no checkpoints have been committed yet")]
    NoCheckpoints,
}

/// Internal representation of the active Exoware endpoint.
enum BackendKind {
    /// Embedded local `exoware-simulator` (ephemeral directory cleaned up on drop).
    Simulator {
        handle: tokio::task::JoinHandle<()>,
        url: String,
        rocks: exoware_simulator::RocksStore,
    },
    /// External live Exoware Store endpoint supplied via `--store-url`.
    Remote { url: String },
}

/// Encapsulated Exoware endpoint backing the audit store.
pub struct StoreBackend {
    kind: BackendKind,
}

impl StoreBackend {
    /// Open either the specified remote endpoint or an embedded local simulator.
    async fn open(store_url: Option<String>) -> Result<Self, AuditError> {
        let kind = match store_url {
            Some(url) => BackendKind::Remote { url },
            None => {
                let (handle, url, rocks) = exoware_simulator::server::open_temp_with_store()
                    .await
                    .map_err(|err| AuditError::Simulator(err.to_string()))?;
                BackendKind::Simulator { handle, url, rocks }
            }
        };
        Ok(Self { kind })
    }

    /// Human-readable mode label for the TUI header.
    pub const fn mode_label(&self) -> &'static str {
        match self.kind {
            BackendKind::Simulator { .. } => "Exoware Simulator (RocksDB)",
            BackendKind::Remote { .. } => "Live Exoware Store",
        }
    }

    /// Endpoint base URL.
    pub fn url(&self) -> &str {
        match &self.kind {
            BackendKind::Simulator { url, .. } | BackendKind::Remote { url } => url,
        }
    }

    /// True when backed by the embedded local simulator.
    const fn is_simulator(&self) -> bool {
        matches!(self.kind, BackendKind::Simulator { .. })
    }

    /// Trigger immediate RocksDB compaction on the embedded simulator so a prune policy
    /// takes effect synchronously.
    async fn compact_simulator(&self) -> Result<(), AuditError> {
        let BackendKind::Simulator { rocks, .. } = &self.kind else {
            return Err(AuditError::EraseRequiresSimulator);
        };
        let rocks = rocks.clone();
        tokio::task::spawn_blocking(move || rocks.compact_state())
            .await
            .map_err(|err| AuditError::Simulator(format!("compaction task failed: {err}")))
    }
}

impl Drop for StoreBackend {
    fn drop(&mut self) {
        if let BackendKind::Simulator { handle, .. } = &self.kind {
            handle.abort();
        }
    }
}

/// Key codec for `exoware-qmdb` operation rows.
struct OperationRowKey;

impl OperationRowKey {
    /// Encode a QMDB operation location into its Exoware store key.
    fn encode(location: u64) -> Key {
        OP_FAMILY_PREFIX
            .encode(&location.to_be_bytes())
            .expect("9-byte operation key fits within MAX_KEY_LEN")
    }
}

/// Summary returned after committing and uploading one batch of audit events.
#[derive(Clone, Debug)]
pub struct CommitReceipt {
    /// Newly signed ML-DSA-65 checkpoint for this batch.
    pub checkpoint: SignedCheckpoint,
    /// Pairs of `(qmdb_location, event)` committed in this batch.
    pub committed_events: Vec<(u64, AuditEvent)>,
    /// Number of Exoware key-value rows uploaded in the batch.
    pub exoware_rows: usize,
    /// Total encoded Exoware payload bytes uploaded in the batch.
    pub exoware_bytes: usize,
    /// Exoware store sequence number returned by ingest.
    pub exoware_sequence: u64,
    /// Wall-clock latency for local QMDB commit, upload, and signing.
    pub commit_latency: Duration,
}

/// Active tamper scenario injected into Exoware or the checkpoint verifier.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TamperKind {
    /// Store and checkpoints are honest.
    #[default]
    None,
    /// Stored Exoware operation row at `location` was overwritten with a forged payload.
    PayloadMutated {
        /// Mutated QMDB operation location.
        location: u64,
        /// Honest original event.
        original: AuditEvent,
        /// Forged replacement event written to Exoware.
        forged: AuditEvent,
    },
    /// Stored Exoware operation row at `location` was pruned from storage.
    EntryErased {
        /// Erased QMDB operation location.
        location: u64,
        /// Honest event that was erased.
        erased: AuditEvent,
    },
    /// Untrusted checkpoint signed by a rogue ML-DSA-65 key was substituted.
    RootForged {
        /// Forged checkpoint rejected by the trust anchor.
        forged_checkpoint: SignedCheckpoint,
    },
}

impl TamperKind {
    /// Location currently targeted by an active storage tamper, if any.
    pub const fn target_location(&self) -> Option<u64> {
        match self {
            Self::PayloadMutated { location, .. } | Self::EntryErased { location, .. } => {
                Some(*location)
            }
            Self::None | Self::RootForged { .. } => None,
        }
    }

    /// True when any tamper scenario is currently active.
    pub const fn is_active(&self) -> bool {
        !matches!(self, Self::None)
    }
}

/// One step in the cryptographic verification trace shown in the TUI.
#[derive(Clone, Debug)]
pub struct VerificationStep {
    label: String,
    passed: bool,
    detail: String,
}

impl VerificationStep {
    /// Construct a passing verification step.
    pub fn pass(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            passed: true,
            detail: detail.into(),
        }
    }

    /// Construct a failing verification step.
    pub fn fail(label: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            label: label.into(),
            passed: false,
            detail: detail.into(),
        }
    }

    /// Short name of the verification check.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// True when this step succeeded.
    pub const fn passed(&self) -> bool {
        self.passed
    }

    /// Human-readable evidence for the step outcome.
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Explicit verdict state machine for one cryptographic verification check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VerificationOutcome {
    /// Signature, anchor, Merkle proofs, and root equality all succeeded.
    Verified {
        /// Root digest verified against the pinned anchor.
        computed_root: AuditDigest,
    },
    /// Exoware returned a valid proof for a root that does not match the pinned anchor.
    RootMismatch {
        /// Mismatched root returned by Exoware.
        computed_root: AuditDigest,
    },
    /// Operation row bytes exist in Exoware but fail QMDB proof verification.
    PayloadTampered {
        /// Rogue root reconstructed from the mutated row and honest siblings, if available.
        computed_root: Option<AuditDigest>,
        /// Integrity error returned by `exoware-qmdb`.
        error: String,
    },
    /// Operation row is missing from Exoware so no proof can be formed.
    EntryErased {
        /// Integrity error returned by `exoware-qmdb`.
        error: String,
    },
    /// Candidate checkpoint failed ML-DSA-65 signature or root-chain verification.
    ForgedCheckpoint {
        /// Untrusted root carried by the forged checkpoint.
        forged_root: AuditDigest,
    },
}

impl VerificationOutcome {
    /// True only when all cryptographic checks passed.
    pub const fn is_verified(&self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    /// Reconstructed or candidate root digest, or `None` when the leaf was erased.
    pub const fn computed_root(&self) -> Option<AuditDigest> {
        match self {
            Self::Verified { computed_root } | Self::RootMismatch { computed_root } => {
                Some(*computed_root)
            }
            Self::PayloadTampered { computed_root, .. } => *computed_root,
            Self::ForgedCheckpoint { forged_root } => Some(*forged_root),
            Self::EntryErased { .. } => None,
        }
    }

    /// Short verdict headline for display.
    pub const fn headline(&self) -> &'static str {
        match self {
            Self::Verified { .. } => "CRYPTOGRAPHICALLY VERIFIED",
            Self::RootMismatch { .. } => "QMDB ROOT MISMATCH",
            Self::PayloadTampered { .. } => "PAYLOAD TAMPERING DETECTED (DIGEST/ROOT MISMATCH)",
            Self::EntryErased { .. } => "LOG ERASURE DETECTED (MISSING OPERATION ROW)",
            Self::ForgedCheckpoint { .. } => "FORGED ROOT / INVALID CHECKPOINT SIGNATURE",
        }
    }

    /// Detailed verifier failure message when verification did not pass.
    pub fn failure_reason(&self) -> Option<&str> {
        match self {
            Self::Verified { .. } => None,
            Self::RootMismatch { .. } => {
                Some("Exoware returned a proof whose root does not match the pinned anchor")
            }
            Self::PayloadTampered { error, .. } | Self::EntryErased { error } => Some(error),
            Self::ForgedCheckpoint { .. } => Some(
                "ML-DSA-65 trust anchor rejected forged checkpoint root and untrusted signature",
            ),
        }
    }
}

/// Encapsulated end-to-end cryptographic verification outcome for one audited entry.
#[derive(Clone, Debug)]
pub struct VerificationReport {
    outcome: VerificationOutcome,
    target_location: u64,
    target_seq: u64,
    batch_height: u64,
    tip: u64,
    leaf_count: u64,
    proof_siblings: usize,
    leaf_digest: AuditDigest,
    expected_root: AuditDigest,
    latency: Duration,
    expected_event: Option<AuditEvent>,
    observed_event: Option<AuditEvent>,
    steps: Vec<VerificationStep>,
}

impl VerificationReport {
    /// Verdict state machine value.
    #[cfg(test)]
    pub const fn outcome(&self) -> &VerificationOutcome {
        &self.outcome
    }

    /// True only when all cryptographic checks passed.
    pub const fn is_verified(&self) -> bool {
        self.outcome.is_verified()
    }

    /// QMDB operation location verified.
    pub const fn target_location(&self) -> u64 {
        self.target_location
    }

    /// Sequence number of the verified audit event.
    pub const fn target_seq(&self) -> u64 {
        self.target_seq
    }

    /// Checkpoint height verified against.
    pub const fn batch_height(&self) -> u64 {
        self.batch_height
    }

    /// QMDB tip location of the verified checkpoint.
    pub const fn tip(&self) -> u64 {
        self.tip
    }

    /// Total leaf count in the verified MMR.
    pub const fn leaf_count(&self) -> u64 {
        self.leaf_count
    }

    /// Number of MMR sibling hashes included in the proof.
    pub const fn proof_siblings(&self) -> usize {
        self.proof_siblings
    }

    /// BLAKE3 digest of the inspected operation row.
    pub const fn leaf_digest(&self) -> AuditDigest {
        self.leaf_digest
    }

    /// Pinned QMDB root digest from the trusted checkpoint.
    pub const fn expected_root(&self) -> AuditDigest {
        self.expected_root
    }

    /// Reconstructed or candidate root digest, or `None` when unprovable.
    pub const fn computed_root(&self) -> Option<AuditDigest> {
        self.outcome.computed_root()
    }

    /// Wall-clock verification latency.
    pub const fn latency(&self) -> Duration {
        self.latency
    }

    /// Short verdict headline.
    pub const fn headline(&self) -> &'static str {
        self.outcome.headline()
    }

    /// Verifier failure reason when tampered.
    pub fn failure_reason(&self) -> Option<&str> {
        self.outcome.failure_reason()
    }

    /// Honest event expected at `target_location`.
    pub const fn expected_event(&self) -> Option<&AuditEvent> {
        self.expected_event.as_ref()
    }

    /// Event actually decoded from Exoware at `target_location`.
    pub const fn observed_event(&self) -> Option<&AuditEvent> {
        self.observed_event.as_ref()
    }

    /// Ordered step-by-step verification trace.
    pub fn steps(&self) -> &[VerificationStep] {
        &self.steps
    }

    /// Construct a report directly in renderer unit tests.
    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub const fn for_test(
        outcome: VerificationOutcome,
        target_location: u64,
        target_seq: u64,
        batch_height: u64,
        tip: u64,
        leaf_count: u64,
        proof_siblings: usize,
        leaf_digest: AuditDigest,
        expected_root: AuditDigest,
        latency: Duration,
        expected_event: Option<AuditEvent>,
        observed_event: Option<AuditEvent>,
        steps: Vec<VerificationStep>,
    ) -> Self {
        Self {
            outcome,
            target_location,
            target_seq,
            batch_height,
            tip,
            leaf_count,
            proof_siblings,
            leaf_digest,
            expected_root,
            latency,
            expected_event,
            observed_event,
            steps,
        }
    }
}

/// Metadata returned after uploading an authenticated range to Exoware.
struct UploadStats {
    rows: usize,
    bytes: usize,
    sequence: u64,
}

/// Result of evaluating fetched Exoware proofs against a pinned root.
struct ProofEvaluation {
    outcome: VerificationOutcome,
    leaf_digest: AuditDigest,
    leaf_count: u64,
    proof_siblings: usize,
}

/// Fetched Exoware proof artifacts used to evaluate a single audit location.
struct FetchedProofs {
    range: Result<OperationRangeProof<AuditDigest, mmr::Family>, QmdbError>,
    multi: Result<OperationMultiProof<AuditDigest, mmr::Family>, QmdbError>,
    raw_row: Option<Bytes>,
    local_proof: Proof<mmr::Family, AuditDigest>,
}

impl FetchedProofs {
    /// True when a `QmdbError` represents cryptographic tampering or missing/corrupt data
    /// rather than a transport or runtime error.
    const fn is_integrity_error(err: &QmdbError) -> bool {
        matches!(
            err,
            QmdbError::ProofVerification { .. }
                | QmdbError::RangeMismatch(_)
                | QmdbError::CorruptData(_)
        )
    }

    /// Propagate any transport or caller errors while leaving integrity failures intact.
    fn propagate_transport_errors(&self) -> Result<(), AuditError> {
        if let Err(err) = &self.range {
            if !Self::is_integrity_error(err) {
                return Err(AuditError::ExowareQmdb(QmdbError::Stream(err.to_string())));
            }
        }
        if let Err(err) = &self.multi {
            if !Self::is_integrity_error(err) {
                return Err(AuditError::ExowareQmdb(QmdbError::Stream(err.to_string())));
            }
        }
        Ok(())
    }

    /// Number of MMR sibling hashes fetched from Exoware or local QMDB.
    const fn sibling_count(&self) -> usize {
        match &self.range {
            Ok(proof) => proof.proof.digests.len(),
            Err(_) => self.local_proof.digests.len(),
        }
    }

    /// Decode the observed audit event from the raw Exoware operation row, if present.
    fn observed_event(&self) -> Option<AuditEvent> {
        self.raw_row
            .as_deref()
            .and_then(AuditEvent::decode_operation)
    }
}

/// Wrapper enforcing that a failed QMDB mutation consumes the database handle.
struct LocalQmdb<E>
where
    E: Storage + Metrics + Spawner + Clock + Send + Sync + 'static,
{
    db: Option<KeylessDb<mmr::Family, E, Vec<u8>, Blake3, Rayon>>,
    strategy: Rayon,
}

impl<E> LocalQmdb<E>
where
    E: Storage + Metrics + Spawner + Clock + Send + Sync + 'static,
{
    /// Initialize a local BLAKE3 + Rayon Keyless QMDB under `partition_prefix`.
    async fn init(context: E, partition_prefix: &str) -> Result<Self, AuditError> {
        let parallelism = std::thread::available_parallelism().unwrap_or(NZUsize!(2));
        let strategy = Rayon::new(ThreadPoolBuilder::new(parallelism))
            .map_err(|err| AuditError::ThreadPool(err.to_string()))?;

        let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(32));
        let cfg = KeylessConfig {
            merkle: MerkleConfig {
                partition: format!("{partition_prefix}-merkle"),
                resident_height: ResidentHeight::default(),
                replay_buffer: NZUsize!(16 * 1024),
                strategy: strategy.clone(),
            },
            log: VariableJournalConfig {
                partition: format!("{partition_prefix}-log"),
                items_per_section: NZU64!(256),
                compression: None,
                codec_config: ((0..=MAX_EVENT_BYTES).into(), ()),
                page_cache,
                write_buffer: NZUsize!(16 * 1024),
                replay_buffer: NZUsize!(16 * 1024),
            },
            init_concurrency: NZUsize!(1),
        };
        let db = KeylessDb::init(context.child("qmdb"), cfg, None).await?;
        Ok(Self {
            db: Some(db),
            strategy,
        })
    }

    /// Borrow the active QMDB handle, failing if a prior mutation consumed it.
    fn db(&self) -> Result<&KeylessDb<mmr::Family, E, Vec<u8>, Blake3, Rayon>, AuditError> {
        self.db.as_ref().ok_or(AuditError::StorageClosed)
    }

    /// Shared Rayon parallel hashing strategy.
    const fn strategy(&self) -> &Rayon {
        &self.strategy
    }

    /// Return the current exclusive end location and committed MMR root.
    fn bounds_end_and_root(&self) -> Result<(u64, AuditDigest), AuditError> {
        let db = self.db()?;
        Ok((*db.bounds().end, db.root()))
    }

    /// Append `encoded_events`, merkleize in parallel, and commit durably.
    async fn append_and_commit(
        &mut self,
        encoded_events: Vec<Vec<u8>>,
    ) -> Result<(u64, u64, AuditDigest), AuditError> {
        let db = self.db.take().ok_or(AuditError::StorageClosed)?;
        let start = *db.bounds().end;
        let finalized = {
            let mut batch = db.new_batch();
            for bytes in encoded_events {
                batch = batch.append(bytes);
            }
            batch.merkleize(&db).await?
        };
        let db = db.apply_batch(finalized).await?.commit().await?;
        let end = *db.bounds().end;
        let root = db.root();
        self.db = Some(db);
        Ok((start, end, root))
    }

    /// Export pinned frontier nodes and encoded operations for `[start, end)`.
    async fn export_range(
        &self,
        start: u64,
        end: u64,
    ) -> Result<(Vec<AuditDigest>, Vec<Vec<u8>>), AuditError> {
        let db = self.db()?;
        let start_loc = Location::<mmr::Family>::new(start);
        let end_loc = Location::<mmr::Family>::new(end);
        let count = NonZeroU64::new(end.saturating_sub(start)).expect("non-empty batch");
        let (pinned, (_proof, ops)) = futures::try_join!(
            db.pinned_nodes_at(start_loc),
            db.historical_proof(end_loc, start_loc, count),
        )?;
        let encoded_ops = ops.into_iter().map(|op| op.encode().to_vec()).collect();
        Ok((pinned, encoded_ops))
    }

    /// Build a local single-entry historical MMR proof at `tip` for `location`.
    async fn single_entry_proof(
        &self,
        tip: u64,
        location: u64,
    ) -> Result<Proof<mmr::Family, AuditDigest>, AuditError> {
        let db = self.db()?;
        let (proof, _ops) = db
            .historical_proof(Location::new(tip + 1), Location::new(location), NZU64!(1))
            .await?;
        Ok(proof)
    }
}

/// Encapsulated ML-DSA-65 trust anchor and pinned checkpoint tip.
struct CheckpointChain {
    signer: AuditPrivateKey,
    rogue_signer: AuditPrivateKey,
    latest: Option<SignedCheckpoint>,
    height: u64,
    total_events: u64,
}

impl CheckpointChain {
    /// Generate a fresh ML-DSA-65 trust-anchor keypair and rogue tamper keypair.
    fn new(rng: &mut impl rand::CryptoRng) -> Self {
        Self {
            signer: AuditPrivateKey::random(&mut *rng),
            rogue_signer: AuditPrivateKey::random(&mut *rng),
            latest: None,
            height: 0,
            total_events: 0,
        }
    }

    /// Public key of the trust anchor.
    #[cfg(test)]
    fn public_key(&self) -> AuditPublicKey {
        self.signer.public_key()
    }

    /// Short BLAKE3 fingerprint of the 1952-byte ML-DSA-65 public key for display.
    fn public_key_fingerprint(&self) -> AuditDigest {
        let pk = self.signer.public_key();
        Blake3::hash(&[pk.as_ref()])
    }

    /// Most recently pinned checkpoint.
    fn latest(&self) -> Result<&SignedCheckpoint, AuditError> {
        self.latest.as_ref().ok_or(AuditError::NoCheckpoints)
    }

    /// Sign and pin the next chained checkpoint.
    fn append(
        &mut self,
        start_location: u64,
        end_location: u64,
        batch_events: u64,
        root: AuditDigest,
    ) -> SignedCheckpoint {
        self.height += 1;
        self.total_events += batch_events;
        let prev_root = self
            .latest
            .as_ref()
            .map_or(ZERO_DIGEST, |cp| cp.payload.root);
        let payload = CheckpointPayload {
            batch_height: self.height,
            start_location,
            tip: end_location - 1,
            event_count: self.total_events,
            root,
            prev_root,
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
        };
        let checkpoint = SignedCheckpoint::sign(&self.signer, payload);
        self.latest = Some(checkpoint.clone());
        checkpoint
    }

    /// Forge a checkpoint with a mutated root signed by the untrusted key.
    fn forge_latest(&self) -> Result<SignedCheckpoint, AuditError> {
        let latest = self.latest()?;
        let mut rogue_bytes = latest.payload.root.0;
        rogue_bytes[0] ^= 0xFF;
        rogue_bytes[31] ^= 0x5A;
        Ok(latest.forge_with_rogue_root(blake3::Digest(rogue_bytes), &self.rogue_signer))
    }

    /// Verify a candidate checkpoint's ML-DSA-65 signature and root-chain anchor.
    fn verify_candidate(
        &self,
        pinned: &SignedCheckpoint,
        candidate: &SignedCheckpoint,
    ) -> (bool, [VerificationStep; 2]) {
        let sig_ok = candidate.verify(&self.signer.public_key());
        let anchor_ok = candidate.payload.root == pinned.payload.root
            && candidate.payload.tip == pinned.payload.tip;

        let sig_step = if sig_ok {
            VerificationStep::pass(
                "ML-DSA-65 checkpoint signature",
                format!(
                    "valid batch #{} sig ({}..)",
                    candidate.payload.batch_height,
                    HexBytes::new(candidate.signature.as_ref().as_ref()).prefix(6),
                ),
            )
        } else {
            VerificationStep::fail(
                "ML-DSA-65 checkpoint signature",
                "REJECTED: signature does not match pinned trust-anchor key",
            )
        };

        let anchor_step = if anchor_ok {
            VerificationStep::pass(
                "Immutable root-chain anchor",
                format!(
                    "height #{} tip={} prev={}..",
                    pinned.payload.batch_height,
                    pinned.payload.tip,
                    HexBytes::new(pinned.payload.prev_root.as_ref()).prefix(6),
                ),
            )
        } else {
            VerificationStep::fail(
                "Immutable root-chain anchor",
                format!(
                    "REJECTED: forged root {}.. != pinned {}..",
                    HexBytes::new(candidate.payload.root.as_ref()).prefix(6),
                    HexBytes::new(pinned.payload.root.as_ref()).prefix(6),
                ),
            )
        };

        (sig_ok && anchor_ok, [sig_step, anchor_step])
    }
}

/// Encapsulated state machine for bounded honest snapshots, tamper injection, and restoration.
#[derive(Default)]
struct TamperLab {
    honest_ops: BTreeMap<u64, Vec<u8>>,
    honest_events: BTreeMap<u64, AuditEvent>,
    active: TamperKind,
}

impl TamperLab {
    /// Construct a `DropAll` prune policy matching `prefix`.
    fn drop_all_policy(prefix: impl Into<Bytes>) -> PrunePolicy {
        PrunePolicy {
            scope: KeysScope {
                selector: Selector {
                    prefix: prefix.into(),
                    payload_regex: Utf8::from("^$"),
                },
                group_by: GroupBy::default(),
                order_by: None,
            },
            retain: RetainPolicy::DropAll,
        }
    }

    /// Record committed events and honest operation rows, bounding retained memory.
    fn record_batch(
        &mut self,
        start: u64,
        events: Vec<AuditEvent>,
        encoded_ops: &[Vec<u8>],
    ) -> Vec<(u64, AuditEvent)> {
        let mut committed = Vec::with_capacity(events.len());
        for (offset, (event, op_bytes)) in events.into_iter().zip(encoded_ops.iter()).enumerate() {
            let loc = start + offset as u64;
            self.honest_ops.insert(loc, op_bytes.clone());
            self.honest_events.insert(loc, event.clone());
            committed.push((loc, event));
        }
        self.evict_excess();
        committed
    }

    /// Evict oldest snapshots beyond [MAX_RETAINED_SNAPSHOTS] without dropping an active target.
    fn evict_excess(&mut self) {
        let protected = self.active.target_location();
        while self.honest_events.len() > MAX_RETAINED_SNAPSHOTS {
            let evict_loc = self
                .honest_events
                .keys()
                .copied()
                .find(|loc| Some(*loc) != protected);
            let Some(loc) = evict_loc else {
                break;
            };
            self.honest_events.remove(&loc);
            self.honest_ops.remove(&loc);
        }
    }

    /// Current active tamper scenario.
    const fn active(&self) -> &TamperKind {
        &self.active
    }

    /// Honest event recorded at `location`, if still in the retained snapshot window.
    fn expected_event(&self, location: u64) -> Option<AuditEvent> {
        self.honest_events.get(&location).cloned()
    }

    /// BLAKE3 digest of the honest operation row at `location`.
    fn honest_leaf_digest(&self, location: u64) -> AuditDigest {
        self.honest_ops
            .get(&location)
            .map_or(ZERO_DIGEST, |bytes| Blake3::hash(&[bytes.as_slice()]))
    }

    /// Overwrite the stored Exoware operation row at `location` with a forged benign event.
    async fn mutate_payload(
        &mut self,
        store: &PrefixedStoreClient,
        location: u64,
    ) -> Result<(), AuditError> {
        let original = self
            .honest_events
            .get(&location)
            .ok_or(AuditError::UnknownLocation(location))?
            .clone();
        let forged = original.forge_benign();
        let forged_op = KeylessOperation::<mmr::Family, Vec<u8>>::Append(forged.encode().to_vec());
        let forged_bytes = forged_op.encode();
        let key = OperationRowKey::encode(location);

        store.ingest().put(&key, forged_bytes.as_ref()).await?;
        self.active = TamperKind::PayloadMutated {
            location,
            original,
            forged,
        };
        Ok(())
    }

    /// Erase the stored Exoware operation row at `location` via `Prune` + RocksDB compaction.
    async fn erase_entry(
        &mut self,
        store: &PrefixedStoreClient,
        backend: &StoreBackend,
        location: u64,
    ) -> Result<(), AuditError> {
        if !backend.is_simulator() {
            return Err(AuditError::EraseRequiresSimulator);
        }
        let erased = self
            .honest_events
            .get(&location)
            .ok_or(AuditError::UnknownLocation(location))?
            .clone();
        let key = OperationRowKey::encode(location);
        store.prune().prune(&[Self::drop_all_policy(key)]).await?;

        // Record the erased state as soon as the DropAll prune policy is installed so
        // restore can always clear it even if compaction returns an error.
        self.active = TamperKind::EntryErased { location, erased };
        backend.compact_simulator().await
    }

    /// Substitute a forged checkpoint signed by an untrusted key.
    fn forge_root(&mut self, checkpoints: &CheckpointChain) -> Result<(), AuditError> {
        let forged_checkpoint = checkpoints.forge_latest()?;
        self.active = TamperKind::RootForged { forged_checkpoint };
        Ok(())
    }

    /// Restore any mutated or erased Exoware row back to honest bytes and clear active tamper.
    async fn restore(&mut self, store: &PrefixedStoreClient) -> Result<(), AuditError> {
        match &self.active {
            TamperKind::PayloadMutated { location, .. }
            | TamperKind::EntryErased { location, .. } => {
                if matches!(self.active, TamperKind::EntryErased { .. }) {
                    // Replace the DropAll tamper policy with an unused-family sentinel so
                    // subsequent compactions preserve the restored operation row.
                    store
                        .prune()
                        .prune(&[Self::drop_all_policy(Bytes::from_static(&[0xFF]))])
                        .await?;
                }
                if let Some(honest_bytes) = self.honest_ops.get(location) {
                    let key = OperationRowKey::encode(*location);
                    store.ingest().put(&key, honest_bytes.as_slice()).await?;
                }
            }
            TamperKind::None | TamperKind::RootForged { .. } => {}
        }
        self.active = TamperKind::None;
        Ok(())
    }
}

/// Audit pipeline coordinating local QMDB, Exoware uploads, ML-DSA-65 checkpoints,
/// proof verification, and tamper injection.
pub struct AuditStore<E>
where
    E: Storage + Metrics + Spawner + Clock + Send + Sync + 'static,
{
    qmdb: LocalQmdb<E>,
    backend: StoreBackend,
    store: PrefixedStoreClient,
    checkpoints: CheckpointChain,
    tamper: TamperLab,
}

impl<E> AuditStore<E>
where
    E: Storage + Metrics + Spawner + Clock + rand::CryptoRng + Send + Sync + 'static,
{
    /// Open a local QMDB and connect to an embedded simulator (default) or a remote
    /// Exoware Store URL.
    #[commonware_macros::boxed]
    pub async fn open(
        mut context: E,
        store_url: Option<String>,
        namespace: String,
    ) -> Result<Self, AuditError> {
        let backend = StoreBackend::open(store_url).await?;
        let prefix = StoreKeyPrefix::new(namespace.as_bytes().to_vec())?;
        let store = StoreClient::new(backend.url()).prefixed(prefix);
        let qmdb = LocalQmdb::init(context.child("storage"), "audit").await?;
        let checkpoints = CheckpointChain::new(&mut context);

        let audit = Self {
            qmdb,
            backend,
            store,
            checkpoints,
            tamper: TamperLab::default(),
        };

        // Refuse to overwrite an existing audit stream when reusing an explicit --namespace.
        audit.ensure_namespace_empty(&namespace).await?;

        // Upload QMDB's initial genesis commit at location 0 so Exoware holds the
        // complete contiguous prefix [0, 1) before the first event batch arrives.
        audit.upload_genesis_commit().await?;
        Ok(audit)
    }

    /// Reject startup if Exoware already holds a watermark or genesis operation row under
    /// this namespace so restarts cannot overwrite prior audit logs.
    async fn ensure_namespace_empty(&self, namespace: &str) -> Result<(), AuditError> {
        let reader = ExoKeylessReader::<mmr::Family, Blake3, Vec<u8>>::new(
            self.store.clone(),
            ((0..=MAX_EVENT_BYTES).into(), ()),
        );
        let genesis_key = OperationRowKey::encode(0);
        let query = self.store.query();
        let (watermark, genesis_row) = futures::try_join!(
            async {
                reader
                    .latest_published_watermark()
                    .await
                    .map_err(AuditError::from)
            },
            async { query.get(&genesis_key).await.map_err(AuditError::from) },
        )?;
        if watermark.is_some() || genesis_row.is_some() {
            return Err(AuditError::NamespaceInUse(namespace.to_string()));
        }
        Ok(())
    }

    /// Upload QMDB's initial genesis operation range `[0, end)` to Exoware.
    async fn upload_genesis_commit(&self) -> Result<(), AuditError> {
        let (end, root) = self.qmdb.bounds_end_and_root()?;
        let (pinned, encoded_ops) = self.qmdb.export_range(0, end).await?;
        self.upload_range_to_exoware(0, end, &pinned, &encoded_ops, root)
            .await?;
        Ok(())
    }

    /// Public key of the local ML-DSA-65 trust anchor.
    #[cfg(test)]
    pub fn public_key(&self) -> AuditPublicKey {
        self.checkpoints.public_key()
    }

    /// Immutable display metadata for the initialized store and trust anchor.
    pub fn metadata(&self) -> StoreMetadata {
        StoreMetadata {
            mode_label: self.backend.mode_label().to_string(),
            endpoint_url: self.backend.url().to_string(),
            signer_fingerprint: self.checkpoints.public_key_fingerprint(),
        }
    }

    /// Active Exoware backend metadata.
    #[cfg(test)]
    pub const fn backend(&self) -> &StoreBackend {
        &self.backend
    }

    /// Active tamper state.
    pub const fn tamper_state(&self) -> &TamperKind {
        self.tamper.active()
    }

    /// Commit a batch of structured audit events to local QMDB, upload the authenticated
    /// range atomically to Exoware, and pin a signed ML-DSA-65 checkpoint.
    #[commonware_macros::boxed]
    pub async fn commit_batch(
        &mut self,
        events: Vec<AuditEvent>,
    ) -> Result<CommitReceipt, AuditError> {
        let started = Instant::now();
        let encoded_events: Vec<Vec<u8>> = events.iter().map(|e| e.encode().to_vec()).collect();
        let (start, end, root) = self.qmdb.append_and_commit(encoded_events).await?;
        let (pinned, encoded_ops) = self.qmdb.export_range(start, end).await?;
        let stats = self
            .upload_range_to_exoware(start, end, &pinned, &encoded_ops, root)
            .await?;

        let committed_events = self.tamper.record_batch(start, events, &encoded_ops);
        let checkpoint = self
            .checkpoints
            .append(start, end, committed_events.len() as u64, root);

        Ok(CommitReceipt {
            checkpoint,
            committed_events,
            exoware_rows: stats.rows,
            exoware_bytes: stats.bytes,
            exoware_sequence: stats.sequence,
            commit_latency: started.elapsed(),
        })
    }

    /// Authenticate and upload `[start, end)` plus watermark in a single Exoware write batch.
    async fn upload_range_to_exoware(
        &self,
        start: u64,
        end: u64,
        pinned: &[AuditDigest],
        encoded_ops: &[Vec<u8>],
        expected_root: AuditDigest,
    ) -> Result<UploadStats, AuditError> {
        let range = AuthenticatedOperationRange::<AuditDigest, mmr::Family> {
            start_location: Location::new(start),
            end_location: Location::new(end),
            inactive_peaks: 0,
            pinned_nodes: pinned,
            encoded_operations: encoded_ops,
        };
        let op_cfg = ((0..=MAX_EVENT_BYTES).into(), ());
        let prepared = prepare_authenticated_range::<
            mmr::Family,
            Blake3,
            KeylessOperation<mmr::Family, Vec<u8>>,
            Rayon,
        >(&range, &expected_root, &op_cfg, self.qmdb.strategy())?;

        let latest = prepared.latest_location();
        let mut batch = StoreWriteBatch::new();
        stage_authenticated_range(&self.store, prepared, &mut batch)?;
        stage_watermark::<mmr::Family>(&self.store, latest, &mut batch)?;

        let rows = batch.len();
        let bytes = batch.entries().iter().map(|(k, v)| k.len() + v.len()).sum();
        let sequence = self.store.ingest().put_prepared(&batch).await?;
        Ok(UploadStats {
            rows,
            bytes,
            sequence,
        })
    }

    /// Overwrite an operation row in Exoware Store with a forged benign event.
    pub async fn inject_payload_tamper(&mut self, location: u64) -> Result<(), AuditError> {
        self.tamper.mutate_payload(&self.store, location).await
    }

    /// Erase an operation row from the embedded simulator via a `DropAll` prune policy.
    pub async fn inject_erase_tamper(&mut self, location: u64) -> Result<(), AuditError> {
        self.tamper
            .erase_entry(&self.store, &self.backend, location)
            .await
    }

    /// Substitute a forged checkpoint signed by an untrusted ML-DSA-65 key.
    pub fn inject_forged_root(&mut self) -> Result<(), AuditError> {
        self.tamper.forge_root(&self.checkpoints)
    }

    /// Restore any mutated or erased Exoware rows back to honest bytes and clear forged roots.
    pub async fn restore_honest_store(&mut self) -> Result<(), AuditError> {
        self.tamper.restore(&self.store).await
    }

    /// Concurrently fetch range proof, multi-proof, raw operation row, and local proof.
    async fn fetch_proofs(&self, tip: u64, location: u64) -> Result<FetchedProofs, AuditError> {
        let reader = ExoKeylessReader::<mmr::Family, Blake3, Vec<u8>>::new(
            self.store.clone(),
            ((0..=MAX_EVENT_BYTES).into(), ()),
        );
        let tip_loc = Location::<mmr::Family>::new(tip);
        let target_loc = Location::<mmr::Family>::new(location);
        let target_locs = [target_loc];
        let raw_key = OperationRowKey::encode(location);
        let query = self.store.query();

        let (range, multi, raw_row_res, local_proof_res) = futures::join!(
            reader.operation_range_proof(tip_loc, target_loc, NZU32!(1), None),
            reader.operation_multi_proof(tip_loc, &target_locs, None),
            query.get(&raw_key),
            self.qmdb.single_entry_proof(tip, location),
        );

        let fetched = FetchedProofs {
            range,
            multi,
            raw_row: raw_row_res?,
            local_proof: local_proof_res?,
        };
        fetched.propagate_transport_errors()?;
        Ok(fetched)
    }

    /// Evaluate a pair of successfully fetched Exoware proofs against `expected_root`.
    fn evaluate_proven_range(
        &self,
        location: u64,
        expected_root: AuditDigest,
        range_proof: &OperationRangeProof<AuditDigest, mmr::Family>,
        multi_proof: &OperationMultiProof<AuditDigest, mmr::Family>,
        steps: &mut Vec<VerificationStep>,
    ) -> ProofEvaluation {
        let range_ok = range_proof.verify::<Blake3>();
        let multi_ok = multi_proof.verify::<Blake3>();
        let remote_root = range_proof.canonical_root::<Blake3>();
        let root_matches = remote_root == expected_root;
        let leaf_digest = range_proof.encoded_operations.first().map_or_else(
            || self.tamper.honest_leaf_digest(location),
            |op| Blake3::hash(&[op.as_ref()]),
        );
        let proof_siblings = range_proof.proof.digests.len();
        let leaf_count = *range_proof.proof.leaves;

        steps.push(VerificationStep::pass(
            "Exoware QMDB row + MMR siblings",
            format!("fetched loc={location} + {proof_siblings} siblings ({leaf_count} leaves)"),
        ));
        steps.push(if range_ok && multi_ok {
            VerificationStep::pass(
                "QMDB range & multi-proof check",
                "OperationRangeProof + OperationMultiProof valid",
            )
        } else {
            VerificationStep::fail(
                "QMDB range & multi-proof check",
                "REJECTED: Merkle proof verification failed",
            )
        });
        steps.push(if root_matches {
            VerificationStep::pass(
                "Computed Root == Pinned Root",
                format!("MATCH {}..", HexBytes::new(remote_root.as_ref()).prefix(6)),
            )
        } else {
            VerificationStep::fail(
                "Computed Root == Pinned Root",
                format!(
                    "MISMATCH computed={}.. != pinned={}..",
                    HexBytes::new(remote_root.as_ref()).prefix(6),
                    HexBytes::new(expected_root.as_ref()).prefix(6),
                ),
            )
        });

        let outcome = if range_ok && multi_ok && root_matches {
            VerificationOutcome::Verified {
                computed_root: remote_root,
            }
        } else {
            VerificationOutcome::RootMismatch {
                computed_root: remote_root,
            }
        };

        ProofEvaluation {
            outcome,
            leaf_digest,
            leaf_count,
            proof_siblings,
        }
    }

    /// Evaluate an Exoware integrity error by inspecting the raw row and reconstructing
    /// the mismatched root when mutated bytes are present.
    fn evaluate_rejected_proof(
        location: u64,
        tip: u64,
        expected_root: AuditDigest,
        fetched: &FetchedProofs,
        err: &QmdbError,
        steps: &mut Vec<VerificationStep>,
    ) -> ProofEvaluation {
        let target_loc = Location::<mmr::Family>::new(location);
        let leaf_digest = fetched
            .raw_row
            .as_deref()
            .map_or(ZERO_DIGEST, |bytes| Blake3::hash(&[bytes]));
        let reconstructed = fetched.raw_row.as_deref().and_then(|bytes| {
            let hasher = commonware_storage::qmdb::hasher::<Blake3>();
            fetched
                .local_proof
                .reconstruct_root(&hasher, target_loc, &[bytes])
                .ok()
        });

        let row_present = fetched.raw_row.is_some();
        steps.push(if row_present {
            VerificationStep::pass(
                "Exoware QMDB row + MMR siblings",
                format!(
                    "fetched loc={location} ({} bytes) from Exoware",
                    fetched.raw_row.as_ref().map_or(0, Bytes::len),
                ),
            )
        } else {
            VerificationStep::fail(
                "Exoware QMDB row + MMR siblings",
                format!("MISSING: operation row at loc={location} was erased from Exoware"),
            )
        });
        steps.push(VerificationStep::fail(
            "QMDB range & multi-proof check",
            format!("REJECTED by exoware-qmdb: {err}"),
        ));
        steps.push(VerificationStep::fail(
            "Computed Root == Pinned Root",
            match reconstructed {
                Some(root) => format!(
                    "MISMATCH computed={}.. != pinned={}..",
                    HexBytes::new(root.as_ref()).prefix(6),
                    HexBytes::new(expected_root.as_ref()).prefix(6),
                ),
                None => format!("UNPROVABLE: missing leaf breaks MMR proof at loc={location}"),
            },
        ));

        let outcome = if row_present {
            VerificationOutcome::PayloadTampered {
                computed_root: reconstructed,
                error: err.to_string(),
            }
        } else {
            VerificationOutcome::EntryErased {
                error: err.to_string(),
            }
        };

        ProofEvaluation {
            outcome,
            leaf_digest,
            leaf_count: tip + 1,
            proof_siblings: fetched.sibling_count(),
        }
    }

    /// Run a fresh, end-to-end cryptographic audit of `location` against Exoware Store
    /// and the locally pinned ML-DSA-65 checkpoint chain.
    #[commonware_macros::boxed]
    pub async fn verify_entry(&self, location: u64) -> Result<VerificationReport, AuditError> {
        let started = Instant::now();
        let pinned = self.checkpoints.latest()?.clone();
        let expected_event = self.tamper.expected_event(location);
        let target_seq = expected_event.as_ref().map_or(0, |e| e.seq);
        let tip = pinned.payload.tip;
        let expected_root = pinned.payload.root;

        let candidate_cp = match self.tamper.active() {
            TamperKind::RootForged { forged_checkpoint } => forged_checkpoint,
            _ => &pinned,
        };
        let (checkpoint_ok, [sig_step, anchor_step]) =
            self.checkpoints.verify_candidate(&pinned, candidate_cp);
        let mut steps = vec![sig_step, anchor_step];

        let fetched = self.fetch_proofs(tip, location).await?;
        let observed_event = fetched.observed_event();

        let eval = if !checkpoint_ok {
            let siblings = fetched.sibling_count();
            steps.push(VerificationStep::fail(
                "Computed Root == Pinned Root",
                "checkpoint rejected before accepting untrusted root",
            ));
            ProofEvaluation {
                outcome: VerificationOutcome::ForgedCheckpoint {
                    forged_root: candidate_cp.payload.root,
                },
                leaf_digest: self.tamper.honest_leaf_digest(location),
                leaf_count: tip + 1,
                proof_siblings: siblings,
            }
        } else {
            match (&fetched.range, &fetched.multi) {
                (Ok(range_proof), Ok(multi_proof)) => self.evaluate_proven_range(
                    location,
                    expected_root,
                    range_proof,
                    multi_proof,
                    &mut steps,
                ),
                (Err(err), _) | (_, Err(err)) => Self::evaluate_rejected_proof(
                    location,
                    tip,
                    expected_root,
                    &fetched,
                    err,
                    &mut steps,
                ),
            }
        };

        Ok(VerificationReport {
            outcome: eval.outcome,
            target_location: location,
            target_seq,
            batch_height: pinned.payload.batch_height,
            tip,
            leaf_count: eval.leaf_count,
            proof_siblings: eval.proof_siblings,
            leaf_digest: eval.leaf_digest,
            expected_root,
            latency: started.elapsed(),
            expected_event,
            observed_event,
            steps,
        })
    }
}

/// Immutable metadata describing the connected store and ML-DSA-65 trust anchor.
#[derive(Clone, Debug)]
pub struct StoreMetadata {
    /// Human-readable backend mode label.
    pub mode_label: String,
    /// Active Exoware Store URL.
    pub endpoint_url: String,
    /// BLAKE3 fingerprint of the ML-DSA-65 trust-anchor public key.
    pub signer_fingerprint: AuditDigest,
}

/// Tamper scenarios that can be injected against Exoware or the checkpoint verifier.
#[derive(Clone, Copy, Debug)]
pub enum TamperAction {
    /// Overwrite the stored Exoware operation row at the given location with a forged event.
    MutatePayload(u64),
    /// Prune and compact the stored Exoware operation row at the given location.
    EraseEntry(u64),
    /// Substitute a checkpoint signed by an untrusted ML-DSA-65 key.
    ForgeRoot,
}

/// Post-commit verification behavior for [StoreCommand::CommitBatch].
#[derive(Clone, Copy, Debug)]
pub enum VerifyAfter {
    /// Skip automatic verification (for example, when a manual verify or tamper follows).
    Skip,
    /// Verify the newest entry committed by this batch.
    Latest,
    /// Verify a specific previously committed location.
    Location(u64),
}

/// Commands processed sequentially by [StoreActor].
pub enum StoreCommand {
    /// Commit a batch of events to QMDB and Exoware, then optionally verify.
    CommitBatch {
        /// Buffered tracing events to commit.
        events: Vec<AuditEvent>,
        /// Verification action to execute after the commit succeeds.
        verify_after: VerifyAfter,
    },
    /// Run a fresh cryptographic proof verification for `location`.
    Verify {
        /// QMDB operation location to audit.
        location: u64,
        /// True when explicitly triggered by the user via `[v]`.
        manual: bool,
    },
    /// Clear prior tampers, inject `action`, and verify `verify_location`.
    InjectTamper {
        /// Tamper scenario to apply.
        action: TamperAction,
        /// Location to verify after injecting the tamper.
        verify_location: Option<u64>,
        /// Human-readable banner describing the tamper action.
        note: String,
    },
    /// Restore honest Exoware rows, clear active tamper state, and re-verify.
    Restore {
        /// Location to re-verify after restoration.
        verify_location: Option<u64>,
    },
}

/// Asynchronous updates emitted by [StoreActor] to the UI event loop.
pub enum StoreUpdate {
    /// A batch was committed to QMDB, uploaded to Exoware, and signed.
    Committed(CommitReceipt),
    /// A cryptographic verification check finished.
    Verified {
        /// End-to-end verification outcome.
        report: Box<VerificationReport>,
        /// True when triggered manually via `[v]`.
        manual: bool,
    },
    /// The store's active tamper state changed.
    TamperChanged(TamperKind),
    /// Non-fatal user-facing action or error banner.
    ActionNote(String),
    /// Signals that the active [StoreCommand] finished and the actor is ready for the next one.
    CommandDone,
    /// Fatal storage or upload error terminating the audit session.
    Fatal(AuditError),
}

/// Background actor owning [AuditStore] so QMDB and Exoware I/O never block the TUI loop.
pub struct StoreActor<E>
where
    E: Storage + Metrics + Spawner + Clock + rand::CryptoRng + Send + Sync + 'static,
{
    store: AuditStore<E>,
    cmd_rx: mpsc::Receiver<StoreCommand>,
    update_tx: mpsc::Sender<StoreUpdate>,
}

impl<E> StoreActor<E>
where
    E: Storage + Metrics + Spawner + Clock + rand::CryptoRng + Send + Sync + 'static,
{
    /// Spawn a supervised [StoreActor] on `context` and return its command/update channels.
    pub fn spawn(
        context: &E,
        store: AuditStore<E>,
    ) -> (mpsc::Sender<StoreCommand>, mpsc::Receiver<StoreUpdate>) {
        // Single-command-in-flight protocol: at most 1 command and <=5 updates are live at once.
        let (cmd_tx, cmd_rx) = mpsc::channel(8);
        let (update_tx, update_rx) = mpsc::channel(16);
        let actor = Self {
            store,
            cmd_rx,
            update_tx,
        };
        context.child("store").spawn(|_| actor.run());
        (cmd_tx, update_rx)
    }

    /// Process commands sequentially until the UI drops its command channel or a fatal error occurs.
    async fn run(mut self) {
        while let Some(cmd) = self.cmd_rx.recv().await {
            if let Err(err) = self.handle_command(cmd).await {
                let _ = self.update_tx.send(StoreUpdate::Fatal(err)).await;
                break;
            }
            if self.update_tx.send(StoreUpdate::CommandDone).await.is_err() {
                break;
            }
        }
    }

    /// Dispatch a single [StoreCommand], propagating fatal commit errors and reporting
    /// non-fatal tamper or verification errors as UI notes.
    async fn handle_command(&mut self, cmd: StoreCommand) -> Result<(), AuditError> {
        match cmd {
            StoreCommand::CommitBatch {
                events,
                verify_after,
            } => {
                if events.is_empty() {
                    return Ok(());
                }
                let receipt = self.store.commit_batch(events).await?;
                let target = match verify_after {
                    VerifyAfter::Skip => None,
                    VerifyAfter::Latest => receipt.committed_events.last().map(|(loc, _)| *loc),
                    VerifyAfter::Location(loc) => Some(loc),
                };
                let _ = self.update_tx.send(StoreUpdate::Committed(receipt)).await;
                if let Some(loc) = target {
                    self.emit_verification(loc, false).await;
                }
            }
            StoreCommand::Verify { location, manual } => {
                self.emit_verification(location, manual).await;
            }
            StoreCommand::InjectTamper {
                action,
                verify_location,
                note,
            } => {
                self.handle_tamper(action, verify_location, note).await;
            }
            StoreCommand::Restore { verify_location } => {
                match self.store.restore_honest_store().await {
                    Ok(()) => {
                        let _ = self
                            .update_tx
                            .send(StoreUpdate::TamperChanged(
                                self.store.tamper_state().clone(),
                            ))
                            .await;
                        let _ = self
                            .update_tx
                            .send(StoreUpdate::ActionNote(
                                "Restored honest Exoware store rows; proofs verified".to_string(),
                            ))
                            .await;
                        if let Some(loc) = verify_location {
                            self.emit_verification(loc, false).await;
                        }
                    }
                    Err(err) => {
                        let _ = self
                            .update_tx
                            .send(StoreUpdate::ActionNote(format!("Restore failed: {err}")))
                            .await;
                    }
                }
            }
        }
        Ok(())
    }

    /// Clear prior tamper state, apply `action`, and verify `verify_location`.
    async fn handle_tamper(
        &mut self,
        action: TamperAction,
        verify_location: Option<u64>,
        note: String,
    ) {
        if let Err(err) = self.store.restore_honest_store().await {
            let _ = self
                .update_tx
                .send(StoreUpdate::ActionNote(format!("Reset failed: {err}")))
                .await;
            return;
        }
        let _ = self
            .update_tx
            .send(StoreUpdate::TamperChanged(
                self.store.tamper_state().clone(),
            ))
            .await;

        let outcome = match action {
            TamperAction::MutatePayload(loc) => self.store.inject_payload_tamper(loc).await,
            TamperAction::EraseEntry(loc) => self.store.inject_erase_tamper(loc).await,
            TamperAction::ForgeRoot => self.store.inject_forged_root(),
        };
        let _ = self
            .update_tx
            .send(StoreUpdate::TamperChanged(
                self.store.tamper_state().clone(),
            ))
            .await;

        match outcome {
            Ok(()) => {
                let _ = self.update_tx.send(StoreUpdate::ActionNote(note)).await;
                if let Some(loc) = verify_location {
                    self.emit_verification(loc, false).await;
                }
            }
            Err(err) => {
                let _ = self
                    .update_tx
                    .send(StoreUpdate::ActionNote(format!("{note} failed: {err}")))
                    .await;
            }
        }
    }

    /// Verify `location` against Exoware and forward either the report or an error note.
    async fn emit_verification(&mut self, location: u64, manual: bool) {
        match self.store.verify_entry(location).await {
            Ok(report) => {
                let _ = self
                    .update_tx
                    .send(StoreUpdate::Verified {
                        report: Box::new(report),
                        manual,
                    })
                    .await;
            }
            Err(err) => {
                let _ = self
                    .update_tx
                    .send(StoreUpdate::ActionNote(format!(
                        "Verification error: {err}"
                    )))
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{agent::AgentSimulator, layer::AuditLayer};
    use commonware_runtime::{tokio as cw_tokio, Runner as _};
    use tempfile::tempdir;
    use tracing::subscriber::with_default;
    use tracing_subscriber::prelude::*;

    fn test_runtime_config() -> (tempfile::TempDir, cw_tokio::Config) {
        let dir = tempdir().expect("create temp dir for QMDB storage");
        let cfg = cw_tokio::Config::default()
            .with_storage_directory(dir.path().to_path_buf())
            .with_worker_threads(2);
        (dir, cfg)
    }

    fn collect_simulated_events(count: usize) -> Vec<AuditEvent> {
        let (layer, mut rx) = AuditLayer::new(64);
        let subscriber = tracing_subscriber::registry().with(layer);
        let mut agent = AgentSimulator::default();
        with_default(subscriber, || {
            agent.emit_burst(count);
        });
        let mut events = Vec::with_capacity(count);
        while let Ok(ev) = rx.try_recv() {
            events.push(ev);
        }
        events
    }

    #[test]
    fn commit_verify_tamper_and_restore_end_to_end() {
        let (_dir, cfg) = test_runtime_config();
        cw_tokio::Runner::new(cfg).start(|context| async move {
            let mut store = AuditStore::open(context, None, "audit/test/".to_string())
                .await
                .expect("open AuditStore with embedded simulator");

            let events = collect_simulated_events(7);
            assert_eq!(events.len(), 7);
            let receipt = store
                .commit_batch(events)
                .await
                .expect("commit batch to QMDB + Exoware");
            assert!(receipt.checkpoint.verify(&store.public_key()));

            let target_loc = receipt.committed_events[6].0;
            let report = store
                .verify_entry(target_loc)
                .await
                .expect("verify honest entry");
            assert!(report.is_verified(), "honest entry must verify: {report:?}");
            assert_eq!(report.computed_root(), Some(report.expected_root()));
            assert!(report.proof_siblings() > 0);

            // Payload mutation directly in Exoware Store must be caught.
            store
                .inject_payload_tamper(target_loc)
                .await
                .expect("inject payload tamper");
            let tampered = store
                .verify_entry(target_loc)
                .await
                .expect("verify tampered entry");
            assert!(matches!(
                tampered.outcome(),
                VerificationOutcome::PayloadTampered { .. }
            ));
            assert_ne!(tampered.computed_root(), Some(tampered.expected_root()));
            assert_ne!(tampered.observed_event(), tampered.expected_event());

            store
                .restore_honest_store()
                .await
                .expect("restore after mutation");
            assert!(store
                .verify_entry(target_loc)
                .await
                .expect("re-verify")
                .is_verified());

            // Entry erasure directly in Exoware Store via Prune must be caught.
            store
                .inject_erase_tamper(target_loc)
                .await
                .expect("inject erase tamper");
            let erased = store
                .verify_entry(target_loc)
                .await
                .expect("verify erased entry");
            assert!(matches!(
                erased.outcome(),
                VerificationOutcome::EntryErased { .. }
            ));
            assert!(erased.observed_event().is_none());
            assert!(erased.computed_root().is_none());

            store
                .restore_honest_store()
                .await
                .expect("restore after erase");
            assert!(store
                .verify_entry(target_loc)
                .await
                .expect("re-verify")
                .is_verified());

            // Forged root / rogue ML-DSA-65 signature must be rejected.
            store.inject_forged_root().expect("inject forged root");
            let forged = store
                .verify_entry(target_loc)
                .await
                .expect("verify forged root");
            assert!(matches!(
                forged.outcome(),
                VerificationOutcome::ForgedCheckpoint { .. }
            ));
            assert_ne!(forged.computed_root(), Some(forged.expected_root()));

            store
                .restore_honest_store()
                .await
                .expect("restore after forge");
            assert!(store
                .verify_entry(target_loc)
                .await
                .expect("final verify")
                .is_verified());
        });
    }

    #[test]
    fn multiple_batches_chain_roots_and_verify_historical_entries() {
        let (_dir, cfg) = test_runtime_config();
        cw_tokio::Runner::new(cfg).start(|context| async move {
            let mut store = AuditStore::open(context, None, "audit/multi/".to_string())
                .await
                .expect("open AuditStore");

            let r1 = store
                .commit_batch(collect_simulated_events(4))
                .await
                .expect("batch 1");
            let r2 = store
                .commit_batch(collect_simulated_events(5))
                .await
                .expect("batch 2");

            assert_eq!(r2.checkpoint.payload.batch_height, 2);
            assert_eq!(r2.checkpoint.payload.prev_root, r1.checkpoint.payload.root);

            let old_loc = r1.committed_events[1].0;
            let report = store
                .verify_entry(old_loc)
                .await
                .expect("verify historical entry");
            assert!(report.is_verified());
            assert_eq!(report.batch_height(), 2);
            assert_eq!(report.tip(), r2.checkpoint.payload.tip);
        });
    }

    #[test]
    fn reused_namespace_is_rejected_without_overwriting_existing_logs() {
        let (_dir1, cfg1) = test_runtime_config();
        let (_dir2, cfg2) = test_runtime_config();
        cw_tokio::Runner::new(cfg1).start(|context| async move {
            let mut store = AuditStore::open(context, None, "audit/shared/".to_string())
                .await
                .expect("open primary store");

            let receipt = store
                .commit_batch(collect_simulated_events(3))
                .await
                .expect("commit batch");
            let loc = receipt.committed_events[0].0;
            let url = store.backend().url().to_string();

            // Simulate a second process with a fresh local QMDB trying to reuse the same namespace.
            let second_err = std::thread::spawn(move || {
                cw_tokio::Runner::new(cfg2).start(|ctx2| async move {
                    AuditStore::open(ctx2, Some(url), "audit/shared/".to_string())
                        .await
                        .err()
                })
            })
            .join()
            .expect("join second runner")
            .expect("reused namespace must fail");
            assert!(matches!(second_err, AuditError::NamespaceInUse(ns) if ns == "audit/shared/"));

            // Original data must remain completely intact and verifiable.
            let report = store
                .verify_entry(loc)
                .await
                .expect("verify original entry");
            assert!(report.is_verified());
        });
    }
}
