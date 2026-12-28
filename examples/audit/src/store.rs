//! Local Commonware QMDB, Exoware upload pipeline, cryptographic auditor, and tamper lab.
//!
//! Each batch of structured tracing events is:
//! 1. Appended and merkleized in a local Commonware Keyless QMDB (commonware-storage).
//! 2. Authenticated and staged into an atomic Exoware StoreWriteBatch via exoware-qmdb.
//! 3. Anchored locally by signing the committed MMR root with Ed25519.
//!
//! Verification fetches the operation row and Merkle proof siblings fresh from
//! Exoware, verifies the proof against the locally pinned Ed25519-signed root,
//! and surfaces exact forensic diffs when tampering occurs.

use crate::event::{AuditEvent, CheckpointPayload, SignedCheckpoint, MAX_EVENT_BYTES};
use bytes::Bytes;
use commonware_codec::{Copying, Decode as _, DecodeExt as _, Encode as _};
use commonware_cryptography::{
    ed25519::{PrivateKey, PublicKey},
    sha256, Hasher as _, Sha256, Signer as _,
};
use commonware_math::algebra::Random as _;
use commonware_parallel::Sequential;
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
use commonware_utils::{NZUsize, NZU16, NZU32, NZU64};
use exoware_qmdb::{
    adapter::{
        upload::{
            prepare_authenticated_range, stage_authenticated_range, stage_watermark,
            AuthenticatedOperationRange,
        },
        Keyless as ExoKeylessReader,
    },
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
    num::NonZeroU64,
    time::{Duration, Instant},
};
use thiserror::Error;

/// Row family prefix byte used by exoware-qmdb for operation rows.
const OP_FAMILY_PREFIX: Prefix = Prefix::from_static(&[0x04]);

/// Maximum encoded operation value size accepted by QMDB and Exoware.
const MAX_OPERATION_VALUE_BYTES: usize = MAX_EVENT_BYTES;

/// Errors returned by the QMDB + Exoware audit store.
#[derive(Debug, Error)]
pub enum AuditError {
    #[error("local QMDB error: {0}")]
    Qmdb(#[from] commonware_storage::qmdb::Error<mmr::Family>),
    #[error("Exoware QMDB error: {0}")]
    ExowareQmdb(#[from] QmdbError),
    #[error("Exoware SDK error: {0}")]
    ExowareSdk(#[from] ClientError),
    #[error("invalid Exoware namespace prefix: {0}")]
    Prefix(#[from] exoware_sdk::StoreKeyPrefixError),
    #[error("failed to start embedded Exoware simulator: {0}")]
    Simulator(String),
    #[error("local QMDB handle was closed after a storage failure")]
    StorageClosed,
    #[error("no committed entry exists at QMDB location {0}")]
    UnknownLocation(u64),
    #[error("no checkpoints have been committed yet")]
    NoCheckpoints,
}

/// Active Exoware endpoint backing the audit store.
pub enum StoreBackend {
    /// Embedded local exoware-simulator (ephemeral temp dir cleaned up on drop).
    Simulator {
        handle: tokio::task::JoinHandle<()>,
        url: String,
        rocks: exoware_simulator::RocksStore,
    },
    /// External live Exoware Store endpoint supplied via --store-url.
    Remote { url: String },
}

impl StoreBackend {
    /// Human-readable mode label for the TUI header.
    pub const fn mode_label(&self) -> &'static str {
        match self {
            Self::Simulator { .. } => "Exoware Simulator (RocksDB)",
            Self::Remote { .. } => "Live Exoware Store",
        }
    }

    /// Endpoint base URL.
    pub fn url(&self) -> &str {
        match self {
            Self::Simulator { url, .. } | Self::Remote { url } => url,
        }
    }
}

impl Drop for StoreBackend {
    fn drop(&mut self) {
        if let Self::Simulator { handle, .. } = self {
            handle.abort();
        }
    }
}

/// Summary returned after committing and uploading one batch of audit events.
#[derive(Clone, Debug)]
pub struct CommitReceipt {
    pub checkpoint: SignedCheckpoint,
    /// Pairs of (qmdb_location, event) committed in this batch.
    pub committed_events: Vec<(u64, AuditEvent)>,
    pub exoware_rows: usize,
    pub exoware_bytes: usize,
    pub exoware_sequence: u64,
    pub commit_latency: Duration,
}

/// Active tamper scenario injected into Exoware or the checkpoint verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TamperKind {
    None,
    PayloadMutated {
        location: u64,
        seq: u64,
        original: AuditEvent,
        forged: AuditEvent,
    },
    EntryErased {
        location: u64,
        seq: u64,
        erased: AuditEvent,
    },
    RootForged {
        forged_checkpoint: SignedCheckpoint,
    },
}

/// One step in the cryptographic verification trace shown in the TUI.
#[derive(Clone, Debug)]
pub struct VerificationStep {
    pub label: String,
    pub passed: bool,
    pub detail: String,
}

/// End-to-end cryptographic verification outcome for one audited entry.
#[derive(Clone, Debug)]
pub struct VerificationReport {
    pub verified: bool,
    pub target_location: u64,
    pub target_seq: u64,
    pub batch_height: u64,
    pub tip: u64,
    pub leaf_count: u64,
    pub proof_siblings: usize,
    pub leaf_digest: [u8; 32],
    pub expected_root: [u8; 32],
    pub computed_root: Option<[u8; 32]>,
    pub latency: Duration,
    pub headline: String,
    pub failure_reason: Option<String>,
    pub expected_event: Option<AuditEvent>,
    pub observed_event: Option<AuditEvent>,
    pub steps: Vec<VerificationStep>,
}

/// Wrapper enforcing that a failed QMDB mutation consumes the database handle.
struct LocalQmdb<E>
where
    E: Storage + Metrics + Spawner + Clock + Send + Sync + 'static,
{
    db: Option<KeylessDb<mmr::Family, E, Vec<u8>, Sha256, Sequential>>,
}

impl<E> LocalQmdb<E>
where
    E: Storage + Metrics + Spawner + Clock + Send + Sync + 'static,
{
    async fn init(context: E, partition_prefix: &str) -> Result<Self, AuditError> {
        let page_cache = CacheRef::new(NZU16!(4096), NZUsize!(32));
        let cfg = KeylessConfig {
            merkle: MerkleConfig {
                partition: format!("{partition_prefix}-merkle"),
                resident_height: ResidentHeight::default(),
                replay_buffer: NZUsize!(16 * 1024),
                strategy: Sequential,
            },
            log: VariableJournalConfig {
                partition: format!("{partition_prefix}-log"),
                items_per_section: NZU64!(256),
                compression: None,
                codec_config: ((0..=MAX_OPERATION_VALUE_BYTES).into(), ()),
                page_cache,
                write_buffer: NZUsize!(16 * 1024),
                replay_buffer: NZUsize!(16 * 1024),
            },
            init_concurrency: NZUsize!(1),
        };
        let db = KeylessDb::init(context.child("qmdb"), cfg, None).await?;
        Ok(Self { db: Some(db) })
    }

    fn db(&self) -> Result<&KeylessDb<mmr::Family, E, Vec<u8>, Sha256, Sequential>, AuditError> {
        self.db.as_ref().ok_or(AuditError::StorageClosed)
    }

    async fn append_and_commit(
        &mut self,
        encoded_events: Vec<Vec<u8>>,
    ) -> Result<(u64, u64, sha256::Digest), AuditError> {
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

    async fn export_range(
        &self,
        start: u64,
        end: u64,
    ) -> Result<(Vec<sha256::Digest>, Vec<Vec<u8>>), AuditError> {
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

    async fn single_entry_proof(
        &self,
        tip: u64,
        location: u64,
    ) -> Result<Proof<mmr::Family, sha256::Digest>, AuditError> {
        let db = self.db()?;
        let (proof, _ops) = db
            .historical_proof(Location::new(tip + 1), Location::new(location), NZU64!(1))
            .await?;
        Ok(proof)
    }
}

/// Complete audit pipeline owning local QMDB, Exoware client, Ed25519 trust anchor,
/// and interactive tamper state.
pub struct AuditStore<E>
where
    E: Storage + Metrics + Spawner + Clock + Send + Sync + 'static,
{
    qmdb: LocalQmdb<E>,
    backend: StoreBackend,
    store: PrefixedStoreClient,
    signer: PrivateKey,
    rogue_signer: PrivateKey,
    checkpoints: Vec<SignedCheckpoint>,
    /// Honest encoded keyless::Operation bytes indexed by QMDB location for restoration.
    honest_ops: BTreeMap<u64, Vec<u8>>,
    /// Honest decoded events indexed by QMDB location for forensic comparison.
    honest_events: BTreeMap<u64, AuditEvent>,
    tamper: TamperKind,
    total_events: u64,
}

impl<E> AuditStore<E>
where
    E: Storage + Metrics + Spawner + Clock + rand::CryptoRng + Send + Sync + 'static,
{
    /// Open a local QMDB and connect to either an embedded exoware-simulator (default)
    /// or a remote Exoware Store URL.
    pub async fn open(
        mut context: E,
        store_url: Option<String>,
        namespace: String,
    ) -> Result<Self, AuditError> {
        let backend = match store_url {
            Some(url) => StoreBackend::Remote { url },
            None => {
                let (handle, url, rocks) = exoware_simulator::server::open_temp_with_store()
                    .await
                    .map_err(|err| AuditError::Simulator(err.to_string()))?;
                StoreBackend::Simulator { handle, url, rocks }
            }
        };

        let prefix = StoreKeyPrefix::new(namespace.into_bytes())?;
        let store = StoreClient::new(backend.url()).prefixed(prefix);
        let qmdb = LocalQmdb::init(context.child("storage"), "audit").await?;
        let signer = PrivateKey::random(&mut context);
        let rogue_signer = PrivateKey::random(&mut context);

        let mut audit = Self {
            qmdb,
            backend,
            store,
            signer,
            rogue_signer,
            checkpoints: Vec::new(),
            honest_ops: BTreeMap::new(),
            honest_events: BTreeMap::new(),
            tamper: TamperKind::None,
            total_events: 0,
        };

        // Upload QMDB's initial genesis commit at location 0 so Exoware holds the
        // complete contiguous prefix [0, 1) before the first event batch arrives.
        audit.upload_genesis_commit().await?;
        Ok(audit)
    }

    async fn upload_genesis_commit(&mut self) -> Result<(), AuditError> {
        let db = self.qmdb.db()?;
        let end = *db.bounds().end;
        let root = db.root();
        let (pinned, encoded_ops) = self.qmdb.export_range(0, end).await?;
        self.upload_range_to_exoware(0, end, &pinned, &encoded_ops, root)
            .await?;
        if let Some(op0) = encoded_ops.first() {
            self.honest_ops.insert(0, op0.clone());
        }
        Ok(())
    }

    /// Public key of the local Ed25519 trust anchor.
    pub fn public_key(&self) -> PublicKey {
        self.signer.public_key()
    }

    /// Active Exoware backend metadata.
    pub const fn backend(&self) -> &StoreBackend {
        &self.backend
    }

    /// Active tamper state.
    pub const fn tamper_state(&self) -> &TamperKind {
        &self.tamper
    }

    /// Commit a batch of structured audit events to local QMDB, upload the authenticated
    /// range and Merkle nodes atomically to Exoware, and pin a signed Ed25519 checkpoint.
    pub async fn commit_batch(
        &mut self,
        events: Vec<AuditEvent>,
    ) -> Result<CommitReceipt, AuditError> {
        let started = Instant::now();
        let encoded_events: Vec<Vec<u8>> = events.iter().map(|e| e.encode().to_vec()).collect();
        let (start, end, root) = self.qmdb.append_and_commit(encoded_events).await?;
        let (pinned, encoded_ops) = self.qmdb.export_range(start, end).await?;

        let (exoware_rows, exoware_bytes, exoware_sequence) = self
            .upload_range_to_exoware(start, end, &pinned, &encoded_ops, root)
            .await?;

        let mut committed_events = Vec::with_capacity(events.len());
        for (offset, (event, op_bytes)) in events.into_iter().zip(encoded_ops.iter()).enumerate() {
            let loc = start + offset as u64;
            self.honest_ops.insert(loc, op_bytes.clone());
            self.honest_events.insert(loc, event.clone());
            committed_events.push((loc, event));
        }
        if let Some(commit_op_bytes) = encoded_ops.last() {
            self.honest_ops.insert(end - 1, commit_op_bytes.clone());
        }

        self.total_events += committed_events.len() as u64;
        let prev_root = self
            .checkpoints
            .last()
            .map_or([0u8; 32], |cp| cp.payload.root);
        let payload = CheckpointPayload {
            batch_height: self.checkpoints.len() as u64 + 1,
            start_location: start,
            tip: end - 1,
            event_count: self.total_events,
            root: digest_to_bytes(&root),
            prev_root,
            timestamp_ms: chrono::Utc::now().timestamp_millis(),
        };
        let checkpoint = SignedCheckpoint::sign(&self.signer, payload);
        self.checkpoints.push(checkpoint.clone());

        Ok(CommitReceipt {
            checkpoint,
            committed_events,
            exoware_rows,
            exoware_bytes,
            exoware_sequence,
            commit_latency: started.elapsed(),
        })
    }

    async fn upload_range_to_exoware(
        &self,
        start: u64,
        end: u64,
        pinned: &[sha256::Digest],
        encoded_ops: &[Vec<u8>],
        expected_root: sha256::Digest,
    ) -> Result<(usize, usize, u64), AuditError> {
        let range = AuthenticatedOperationRange::<sha256::Digest, mmr::Family> {
            start_location: Location::new(start),
            end_location: Location::new(end),
            inactive_peaks: 0,
            pinned_nodes: pinned,
            encoded_operations: encoded_ops,
        };
        let op_cfg = ((0..=MAX_OPERATION_VALUE_BYTES).into(), ());
        let prepared = prepare_authenticated_range::<
            mmr::Family,
            Sha256,
            KeylessOperation<mmr::Family, Vec<u8>>,
            Sequential,
        >(&range, &expected_root, &op_cfg, &Sequential)?;

        let latest = prepared.latest_location();
        let mut batch = StoreWriteBatch::new();
        stage_authenticated_range(&self.store, prepared, &mut batch)?;
        stage_watermark::<mmr::Family>(&self.store, latest, &mut batch)?;

        let rows = batch.len();
        let bytes: usize = batch.entries().iter().map(|(k, v)| k.len() + v.len()).sum();
        let sequence = self.store.ingest().put_prepared(&batch).await?;
        Ok((rows, bytes, sequence))
    }

    /// Tamper action [1]: overwrite an operation row in Exoware Store with a forged benign log.
    pub async fn inject_payload_tamper(&mut self, location: u64) -> Result<(), AuditError> {
        let original = self
            .honest_events
            .get(&location)
            .ok_or(AuditError::UnknownLocation(location))?
            .clone();
        let forged = original.forge_benign();
        let forged_op = KeylessOperation::<mmr::Family, Vec<u8>>::Append(forged.encode().to_vec());
        let forged_bytes = forged_op.encode();
        let key = operation_store_key(location);

        self.store.ingest().put(&key, forged_bytes.as_ref()).await?;

        self.tamper = TamperKind::PayloadMutated {
            location,
            seq: original.seq,
            original,
            forged,
        };
        Ok(())
    }

    /// Tamper action [2]: erase an operation row directly from Exoware Store via Prune.
    pub async fn inject_erase_tamper(&mut self, location: u64) -> Result<(), AuditError> {
        let erased = self
            .honest_events
            .get(&location)
            .ok_or(AuditError::UnknownLocation(location))?
            .clone();
        let key = operation_store_key(location);
        let policy = PrunePolicy {
            scope: KeysScope {
                selector: Selector {
                    prefix: key.clone(),
                    payload_regex: Utf8::from("^$"),
                },
                group_by: GroupBy::default(),
                order_by: None,
            },
            retain: RetainPolicy::DropAll,
        };
        self.store.prune().prune(&[policy]).await?;
        match &self.backend {
            StoreBackend::Simulator { rocks, .. } => {
                let rocks = rocks.clone();
                let _ = tokio::task::spawn_blocking(move || rocks.compact_state()).await;
            }
            StoreBackend::Remote { .. } => {
                // On a remote store where background compaction is asynchronous, overwrite
                // with an empty truncated value if the row is still immediately visible.
                if self.store.query().get(&key).await?.is_some() {
                    self.store.ingest().put(&key, &[]).await?;
                }
            }
        }

        self.tamper = TamperKind::EntryErased {
            location,
            seq: erased.seq,
            erased,
        };
        Ok(())
    }

    /// Tamper action [3]: substitute a forged/rolled-back checkpoint signed by a rogue key.
    pub fn inject_forged_root(&mut self) -> Result<(), AuditError> {
        let latest = self
            .checkpoints
            .last()
            .ok_or(AuditError::NoCheckpoints)?
            .clone();
        let mut rogue_root = latest.payload.root;
        rogue_root[0] ^= 0xFF;
        rogue_root[31] ^= 0x5A;
        let forged = latest.forge_with_rogue_root(rogue_root, &self.rogue_signer);
        self.tamper = TamperKind::RootForged {
            forged_checkpoint: forged,
        };
        Ok(())
    }

    /// Restore any mutated or erased Exoware rows back to honest bytes and clear forged roots.
    pub async fn restore_honest_store(&mut self) -> Result<(), AuditError> {
        match &self.tamper {
            TamperKind::PayloadMutated { location, .. }
            | TamperKind::EntryErased { location, .. } => {
                if matches!(self.tamper, TamperKind::EntryErased { .. }) {
                    // Replace the DropAll tamper prune policy with an unused-family sentinel
                    // so subsequent compactions preserve the restored operation row.
                    let noop = PrunePolicy {
                        scope: KeysScope {
                            selector: Selector {
                                prefix: Bytes::from_static(&[0xFF]),
                                payload_regex: Utf8::from("^$"),
                            },
                            group_by: GroupBy::default(),
                            order_by: None,
                        },
                        retain: RetainPolicy::DropAll,
                    };
                    self.store.prune().prune(&[noop]).await?;
                }
                if let Some(honest_bytes) = self.honest_ops.get(location) {
                    let key = operation_store_key(*location);
                    self.store
                        .ingest()
                        .put(&key, honest_bytes.as_slice())
                        .await?;
                }
            }
            TamperKind::None | TamperKind::RootForged { .. } => {}
        }
        self.tamper = TamperKind::None;
        Ok(())
    }

    /// Run a fresh, end-to-end cryptographic audit of location against Exoware Store
    /// and the locally pinned Ed25519 checkpoint chain.
    #[commonware_macros::boxed]
    pub async fn verify_entry(&self, location: u64) -> Result<VerificationReport, AuditError> {
        let started = Instant::now();
        let pinned = self
            .checkpoints
            .last()
            .ok_or(AuditError::NoCheckpoints)?
            .clone();
        let expected_event = self.honest_events.get(&location).cloned();
        let target_seq = expected_event.as_ref().map_or(0, |e| e.seq);
        let tip = pinned.payload.tip;
        let expected_root = pinned.payload.root;
        let leaf_digest = self.honest_ops.get(&location).map_or([0u8; 32], |bytes| {
            digest_to_bytes(&Sha256::hash(&[bytes.as_slice()]))
        });

        let mut steps = Vec::with_capacity(5);

        // Step 1: Verify the Ed25519 checkpoint signature and root-chain anchor.
        let candidate_cp = match &self.tamper {
            TamperKind::RootForged { forged_checkpoint } => forged_checkpoint.clone(),
            _ => pinned.clone(),
        };
        let sig_ok = candidate_cp.verify(&self.signer.public_key());
        let anchor_ok = candidate_cp.payload.root == pinned.payload.root
            && candidate_cp.payload.tip == pinned.payload.tip;

        steps.push(VerificationStep {
            label: "Ed25519 checkpoint signature".to_string(),
            passed: sig_ok,
            detail: if sig_ok {
                format!(
                    "valid batch #{} sig ({}..)",
                    candidate_cp.payload.batch_height,
                    short_hex(candidate_cp.signature.as_ref())
                )
            } else {
                "REJECTED: signature does not match pinned trust-anchor key".to_string()
            },
        });
        steps.push(VerificationStep {
            label: "Immutable root-chain anchor".to_string(),
            passed: anchor_ok,
            detail: if anchor_ok {
                format!(
                    "height #{} tip={} prev={}..",
                    pinned.payload.batch_height,
                    tip,
                    short_hex(&pinned.payload.prev_root)
                )
            } else {
                format!(
                    "REJECTED: forged root {}.. != pinned {}..",
                    short_hex(&candidate_cp.payload.root),
                    short_hex(&pinned.payload.root)
                )
            },
        });

        // Step 2: Concurrently fetch the real Exoware QMDB range proof, multi-proof,
        // and raw operation row from Exoware (fresh reader = zero stale cache).
        let reader = ExoKeylessReader::<mmr::Family, Sha256, Vec<u8>>::new(
            self.store.clone(),
            ((0..=MAX_OPERATION_VALUE_BYTES).into(), ()),
        );
        let tip_loc = Location::<mmr::Family>::new(tip);
        let target_loc = Location::<mmr::Family>::new(location);
        let raw_key = operation_store_key(location);

        let target_locs = [target_loc];
        let query_client = self.store.query();
        let (range_res, multi_res, raw_row_res) = futures::join!(
            reader.operation_range_proof(tip_loc, target_loc, NZU32!(1), None),
            reader.operation_multi_proof(tip_loc, &target_locs, None),
            query_client.get(&raw_key),
        );

        let raw_row = raw_row_res.ok().flatten();
        let observed_event = raw_row.as_deref().and_then(decode_operation_event);

        // If the Exoware operation row was mutated, reconstruct the rogue root using the
        // honest Merkle proof siblings so the TUI can contrast Computed Root vs Pinned Root.
        let local_proof = self.qmdb.single_entry_proof(tip, location).await.ok();
        let sibling_count = match &range_res {
            Ok(proof) => proof.proof.digests.len(),
            Err(_) => local_proof.as_ref().map_or(0, |p| p.digests.len()),
        };

        if !sig_ok || !anchor_ok {
            steps.push(VerificationStep {
                label: "Exoware QMDB proof fetch".to_string(),
                passed: true,
                detail: format!("fetched {sibling_count} MMR sibling digests from Exoware"),
            });
            steps.push(VerificationStep {
                label: "Computed Root == Pinned Root".to_string(),
                passed: false,
                detail: "checkpoint rejected before accepting untrusted root".to_string(),
            });
            return Ok(VerificationReport {
                verified: false,
                target_location: location,
                target_seq,
                batch_height: pinned.payload.batch_height,
                tip,
                leaf_count: tip + 1,
                proof_siblings: sibling_count,
                leaf_digest,
                expected_root,
                computed_root: Some(candidate_cp.payload.root),
                latency: started.elapsed(),
                headline: "FORGED ROOT / INVALID CHECKPOINT SIGNATURE".to_string(),
                failure_reason: Some(
                    "Ed25519 trust anchor rejected forged checkpoint root and untrusted signature"
                        .to_string(),
                ),
                expected_event,
                observed_event,
                steps,
            });
        }

        match (range_res, multi_res) {
            (Ok(range_proof), Ok(multi_proof)) => {
                let range_ok = range_proof.verify::<Sha256>();
                let multi_ok = multi_proof.verify::<Sha256>();
                let remote_root = digest_to_bytes(&range_proof.canonical_root::<Sha256>());
                let root_matches = remote_root == expected_root;
                let observed_leaf = range_proof
                    .encoded_operations
                    .first()
                    .map_or(leaf_digest, |op| {
                        digest_to_bytes(&Sha256::hash(&[op.as_ref()]))
                    });

                steps.push(VerificationStep {
                    label: "Exoware QMDB row + MMR siblings".to_string(),
                    passed: true,
                    detail: format!(
                        "fetched loc={location} + {} siblings ({} leaves)",
                        range_proof.proof.digests.len(),
                        *range_proof.proof.leaves
                    ),
                });
                steps.push(VerificationStep {
                    label: "QMDB range & multi-proof check".to_string(),
                    passed: range_ok && multi_ok,
                    detail: if range_ok && multi_ok {
                        "OperationRangeProof + OperationMultiProof valid".to_string()
                    } else {
                        "REJECTED: Merkle proof verification failed".to_string()
                    },
                });
                steps.push(VerificationStep {
                    label: "Computed Root == Pinned Root".to_string(),
                    passed: root_matches,
                    detail: if root_matches {
                        format!("MATCH {}..", short_hex(&remote_root))
                    } else {
                        format!(
                            "MISMATCH computed={}.. != pinned={}..",
                            short_hex(&remote_root),
                            short_hex(&expected_root)
                        )
                    },
                });

                let verified = range_ok && multi_ok && root_matches;
                Ok(VerificationReport {
                    verified,
                    target_location: location,
                    target_seq,
                    batch_height: pinned.payload.batch_height,
                    tip,
                    leaf_count: *range_proof.proof.leaves,
                    proof_siblings: range_proof.proof.digests.len(),
                    leaf_digest: observed_leaf,
                    expected_root,
                    computed_root: Some(remote_root),
                    latency: started.elapsed(),
                    headline: if verified {
                        "CRYPTOGRAPHICALLY VERIFIED".to_string()
                    } else {
                        "QMDB ROOT MISMATCH".to_string()
                    },
                    failure_reason: (!verified).then(|| {
                        "Exoware returned a proof whose root does not match the pinned anchor"
                            .to_string()
                    }),
                    expected_event,
                    observed_event,
                    steps,
                })
            }
            (Err(err), _) | (_, Err(err)) => {
                let row_present = raw_row.is_some();
                let observed_leaf = raw_row
                    .as_deref()
                    .map_or([0u8; 32], |b| digest_to_bytes(&Sha256::hash(&[b])));
                let computed_root = match (&raw_row, &local_proof) {
                    (Some(bytes), Some(proof)) => {
                        let hasher = commonware_storage::qmdb::hasher::<Sha256>();
                        proof
                            .reconstruct_root(
                                &hasher,
                                Location::<mmr::Family>::new(location),
                                &[bytes.as_ref()],
                            )
                            .ok()
                            .map(|d| digest_to_bytes(&d))
                    }
                    _ => None,
                };

                steps.push(VerificationStep {
                    label: "Exoware QMDB row + MMR siblings".to_string(),
                    passed: row_present,
                    detail: if row_present {
                        format!(
                            "fetched loc={location} ({} bytes) from Exoware",
                            raw_row.as_ref().map_or(0, Bytes::len)
                        )
                    } else {
                        format!("MISSING: operation row at loc={location} was erased from Exoware")
                    },
                });
                steps.push(VerificationStep {
                    label: "QMDB range & multi-proof check".to_string(),
                    passed: false,
                    detail: format!("REJECTED by exoware-qmdb: {err}"),
                });
                steps.push(VerificationStep {
                    label: "Computed Root == Pinned Root".to_string(),
                    passed: false,
                    detail: match computed_root {
                        Some(root) => format!(
                            "MISMATCH computed={}.. != pinned={}..",
                            short_hex(&root),
                            short_hex(&expected_root)
                        ),
                        None => {
                            format!("UNPROVABLE: missing leaf breaks MMR proof at loc={location}")
                        }
                    },
                });

                let headline = if row_present {
                    "PAYLOAD TAMPERING DETECTED (DIGEST/ROOT MISMATCH)".to_string()
                } else {
                    "LOG ERASURE DETECTED (MISSING OPERATION ROW)".to_string()
                };

                Ok(VerificationReport {
                    verified: false,
                    target_location: location,
                    target_seq,
                    batch_height: pinned.payload.batch_height,
                    tip,
                    leaf_count: tip + 1,
                    proof_siblings: sibling_count,
                    leaf_digest: observed_leaf,
                    expected_root,
                    computed_root,
                    latency: started.elapsed(),
                    headline,
                    failure_reason: Some(err.to_string()),
                    expected_event,
                    observed_event,
                    steps,
                })
            }
        }
    }
}

fn operation_store_key(location: u64) -> Key {
    OP_FAMILY_PREFIX
        .encode(&location.to_be_bytes())
        .expect("9-byte operation key fits within MAX_KEY_LEN")
}

fn decode_operation_event(raw_op: &[u8]) -> Option<AuditEvent> {
    let op = KeylessOperation::<mmr::Family, Vec<u8>>::decode_cfg(
        Copying(raw_op),
        &((0..=MAX_OPERATION_VALUE_BYTES).into(), ()),
    )
    .ok()?;
    let value = op.into_value()?;
    AuditEvent::decode(Copying(value.as_slice())).ok()
}

fn digest_to_bytes(digest: &sha256::Digest) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(digest.as_ref());
    out
}

fn short_hex(bytes: &[u8]) -> String {
    let take = bytes.len().min(6);
    hex::encode(&bytes[..take])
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

            // 1. Emit real tracing events, commit to QMDB + upload to Exoware, and verify.
            let events = collect_simulated_events(7);
            assert_eq!(events.len(), 7);
            let receipt = store
                .commit_batch(events)
                .await
                .expect("commit batch to QMDB + Exoware");
            assert!(receipt.checkpoint.verify(&store.public_key()));

            // Pick the critical destructive shell.exec event (index 6 in AgentSimulator).
            let target_loc = receipt.committed_events[6].0;
            let report = store
                .verify_entry(target_loc)
                .await
                .expect("verify honest entry");
            assert!(report.verified, "honest entry must verify: {report:?}");
            assert_eq!(report.computed_root, Some(report.expected_root));
            assert!(report.proof_siblings > 0);

            // 2. Payload tampering directly in Exoware Store must be caught.
            store
                .inject_payload_tamper(target_loc)
                .await
                .expect("inject payload tamper");
            let tampered = store
                .verify_entry(target_loc)
                .await
                .expect("verify tampered entry");
            assert!(
                !tampered.verified,
                "tampered payload must fail verification"
            );
            assert_ne!(
                tampered.computed_root,
                Some(tampered.expected_root),
                "reconstructed root from tampered row must differ from pinned root"
            );
            assert_ne!(tampered.observed_event, tampered.expected_event);

            // Restore and confirm verification recovers.
            store
                .restore_honest_store()
                .await
                .expect("restore after mutation");
            let restored = store
                .verify_entry(target_loc)
                .await
                .expect("verify restored entry");
            assert!(restored.verified, "restored entry must verify again");

            // 3. Entry erasure directly in Exoware Store via Prune must be caught.
            store
                .inject_erase_tamper(target_loc)
                .await
                .expect("inject erase tamper");
            let erased = store
                .verify_entry(target_loc)
                .await
                .expect("verify erased entry");
            assert!(!erased.verified, "erased entry must fail verification");
            assert!(erased.observed_event.is_none());
            assert!(erased.computed_root.is_none());

            // Restore and confirm verification recovers.
            store
                .restore_honest_store()
                .await
                .expect("restore after erase");
            let restored = store
                .verify_entry(target_loc)
                .await
                .expect("verify restored after erase");
            assert!(restored.verified, "restored entry must verify after erase");

            // 4. Forged root / rogue signature must be rejected.
            store.inject_forged_root().expect("inject forged root");
            let forged = store
                .verify_entry(target_loc)
                .await
                .expect("verify forged root");
            assert!(!forged.verified, "forged root must be rejected");
            assert_ne!(forged.computed_root, Some(forged.expected_root));

            // Restore and confirm verification recovers.
            store
                .restore_honest_store()
                .await
                .expect("restore after forge");
            let final_report = store.verify_entry(target_loc).await.expect("final verify");
            assert!(final_report.verified);
        });
    }

    #[test]
    fn multiple_batches_chain_roots_and_verify_historical_entries() {
        let (_dir, cfg) = test_runtime_config();
        cw_tokio::Runner::new(cfg).start(|context| async move {
            let mut store = AuditStore::open(context, None, "audit/multi/".to_string())
                .await
                .expect("open AuditStore");

            let batch1 = collect_simulated_events(4);
            let r1 = store.commit_batch(batch1).await.expect("batch 1");
            let batch2 = collect_simulated_events(5);
            let r2 = store.commit_batch(batch2).await.expect("batch 2");

            assert_eq!(r2.checkpoint.payload.batch_height, 2);
            assert_eq!(r2.checkpoint.payload.prev_root, r1.checkpoint.payload.root);

            // Verify an entry from batch 1 against batch 2's newer pinned root.
            let old_loc = r1.committed_events[1].0;
            let report = store
                .verify_entry(old_loc)
                .await
                .expect("verify historical entry");
            assert!(report.verified);
            assert_eq!(report.batch_height, 2);
            assert_eq!(report.tip, r2.checkpoint.payload.tip);
        });
    }
}
