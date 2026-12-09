#![allow(clippy::type_complexity)]

//! Public ordered source variants through shared native and Connect adapters

use crate::common;
use commonware_codec::{Codec, Encode, Read};
use commonware_cryptography::Sha256;
use commonware_parallel::Sequential;
use commonware_runtime::{
    buffer::paged::CacheRef, tokio as cw_tokio, Runner as _, Supervisor as _,
};
use commonware_storage::{
    merkle::{mmb, mmr, Graftable, Location, Proof},
    qmdb::{
        any::ordered,
        current::ordered::proof::constant::ExclusionProof,
        operation::Key as QmdbKey,
        value::{FixedEncoding, ValueEncoding, VariableEncoding},
        verify::ProofExt as _,
    },
};
use commonware_utils::{
    bitmap::Readable as _, iter::zip_eq, sequence::FixedBytes, NZUsize, NZU16, NZU32,
};
use exoware_qmdb::{
    adapter::upload::{
        prepare_authenticated_range, prepare_publication, stage_authenticated_range,
        stage_watermark, AuthenticatedOperationRange, Publication, UploadOperation,
    },
    proof::VerifiedKeyLookup,
    service::{
        client::rpc::{CurrentOperationClient, OperationLogClient},
        proto::qmdb::v1::{
            GetCurrentOperationRangeRequest, GetManyRequest, GetOperationRangeRequest,
            GetRangeRequest, GetRequest, SubscribeRequest,
        },
    },
};
use exoware_sdk::{
    limits::{MAX_KEY_LEN, MAX_VALUE_LEN},
    proto::PreferZstdHttpClient,
    StoreWriteBatch,
};
use std::{collections::BTreeMap, fmt::Debug, sync::Arc};

const N: usize = 32;
type Digest = commonware_cryptography::sha256::Digest;
type Operation<F, K, E> = ordered::Operation<F, K, E>;

const KEY_BYTES: [&[u8]; 7] = [
    b"\x10\x20\x30",
    b"\x10\x20\x30\x00",
    b"\x10\x20\x30\x00\x01",
    b"\x10\x20\x31",
    b"\x10\x21\x00",
    b"\x11\x00\x00",
    b"\xff\xff\xff",
];

fn key_byte_cfg() -> <Vec<u8> as Read>::Cfg {
    ((0..=MAX_KEY_LEN).into(), ())
}

fn value_byte_cfg() -> <Vec<u8> as Read>::Cfg {
    ((0..=MAX_VALUE_LEN).into(), ())
}

fn fixed_key(index: usize) -> FixedBytes<32> {
    let key = KEY_BYTES[index];
    let mut bytes = [0; 32];
    bytes[..key.len()].copy_from_slice(key);
    bytes[31] = key.len() as u8;
    FixedBytes::new(bytes)
}

mod variable_variable_keys_variable_values {
    use super::*;
    pub type Key = Vec<u8>;
    pub type Value = Vec<u8>;
    pub type Encoding = VariableEncoding<Value>;
    pub fn key(index: usize) -> Key {
        KEY_BYTES[index].to_vec()
    }
    pub fn value(index: u8) -> Value {
        vec![index; usize::from(index) + 1]
    }
    pub fn key_cfg() -> <Key as Read>::Cfg {
        key_byte_cfg()
    }
    pub fn value_cfg() -> <Value as Read>::Cfg {
        value_byte_cfg()
    }
    pub fn op_cfg<F: Graftable>() -> <Operation<F, Key, Encoding> as Read>::Cfg {
        (key_cfg(), value_cfg())
    }
    pub fn update_cfg() -> <ordered::Update<Key, Encoding> as Read>::Cfg {
        (key_cfg(), value_cfg())
    }
}

mod variable_fixed_keys_variable_values {
    use super::*;
    pub type Key = FixedBytes<32>;
    pub type Value = Vec<u8>;
    pub type Encoding = VariableEncoding<Value>;
    pub fn key(index: usize) -> Key {
        fixed_key(index)
    }
    pub fn value(index: u8) -> Value {
        variable_variable_keys_variable_values::value(index)
    }
    pub const fn key_cfg() -> <Key as Read>::Cfg {}
    pub fn value_cfg() -> <Value as Read>::Cfg {
        value_byte_cfg()
    }
    pub fn op_cfg<F: Graftable>() -> <Operation<F, Key, Encoding> as Read>::Cfg {
        (key_cfg(), value_cfg())
    }
    pub fn update_cfg() -> <ordered::Update<Key, Encoding> as Read>::Cfg {
        (key_cfg(), value_cfg())
    }
}

mod fixed_fixed_keys_fixed_values {
    use super::*;
    pub type Key = FixedBytes<32>;
    pub type Value = FixedBytes<32>;
    pub type Encoding = FixedEncoding<Value>;
    pub fn key(index: usize) -> Key {
        fixed_key(index)
    }
    pub const fn value(index: u8) -> Value {
        FixedBytes::new([index; 32])
    }
    pub const fn key_cfg() -> <Key as Read>::Cfg {}
    pub const fn value_cfg() -> <Value as Read>::Cfg {}
    pub const fn op_cfg<F: Graftable>() -> <Operation<F, Key, Encoding> as Read>::Cfg {}
    pub const fn update_cfg() -> <ordered::Update<Key, Encoding> as Read>::Cfg {}
}

mod variable_variable_keys_fixed_values {
    use super::*;
    pub type Key = Vec<u8>;
    pub type Value = FixedBytes<32>;
    pub type Encoding = VariableEncoding<Value>;
    pub fn key(index: usize) -> Key {
        KEY_BYTES[index].to_vec()
    }
    pub const fn value(index: u8) -> Value {
        FixedBytes::new([index; 32])
    }
    pub fn key_cfg() -> <Key as Read>::Cfg {
        key_byte_cfg()
    }
    pub const fn value_cfg() -> <Value as Read>::Cfg {}
    pub fn op_cfg<F: Graftable>() -> <Operation<F, Key, Encoding> as Read>::Cfg {
        (key_cfg(), value_cfg())
    }
    pub fn update_cfg() -> <ordered::Update<Key, Encoding> as Read>::Cfg {
        (key_cfg(), value_cfg())
    }
}

mod variable_fixed_keys_fixed_values {
    use super::*;
    pub type Key = FixedBytes<32>;
    pub type Value = FixedBytes<32>;
    pub type Encoding = VariableEncoding<Value>;
    pub fn key(index: usize) -> Key {
        fixed_key(index)
    }
    pub const fn value(index: u8) -> Value {
        FixedBytes::new([index; 32])
    }
    pub const fn key_cfg() -> <Key as Read>::Cfg {}
    pub const fn value_cfg() -> <Value as Read>::Cfg {}
    pub const fn op_cfg<F: Graftable>() -> <Operation<F, Key, Encoding> as Read>::Cfg {
        (key_cfg(), value_cfg())
    }
    pub const fn update_cfg() -> <ordered::Update<Key, Encoding> as Read>::Cfg {
        (key_cfg(), value_cfg())
    }
}

struct SourcePacket<F: Graftable> {
    start_location: Location<F>,
    proof: Proof<F, Digest>,
    pinned_nodes: Vec<Digest>,
    encoded_operations: Vec<Vec<u8>>,
}

/// The source database after a batch. A database without current state uploads the operation
/// range in `packet`. A current database uploads `publications`. The publications cover the new
/// operations, and in the first snapshot they start with the initial commit's publication.
struct Snapshot<F: Graftable, K: QmdbKey, V, E: ValueEncoding> {
    root: Digest,
    ops_root: Digest,
    operations: Vec<Operation<F, K, E>>,
    packet: Option<SourcePacket<F>>,
    publications: Option<Vec<Publication<F, Digest, ordered::Update<K, E>, N>>>,
    activity: Option<Vec<bool>>,
    values: BTreeMap<K, V>,
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);
impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn assert_update<F, K, V, E>(operation: &Operation<F, K, E>, key: &K, value: &V)
where
    F: Graftable,
    K: QmdbKey,
    V: Codec + Clone + Send + Sync + PartialEq + Debug,
    E: ValueEncoding<Value = V>,
{
    match operation {
        Operation::Update(update) => {
            assert_eq!(&update.key, key);
            assert_eq!(&update.value, value);
        }
        _ => panic!("expected authenticated update"),
    }
}

async fn verify_snapshots<F, K, V, E>(
    case_name: &str,
    snapshots: Vec<Snapshot<F, K, V, E>>,
    all_keys: Vec<K>,
    op_cfg: <Operation<F, K, E> as Read>::Cfg,
    update_cfg: <ordered::Update<K, E> as Read>::Cfg,
    key_cfg: K::Cfg,
    value_cfg: V::Cfg,
) where
    F: Graftable,
    K: QmdbKey,
    V: Codec + Clone + Send + Sync + Eq + Debug + AsRef<[u8]> + 'static,
    E: ValueEncoding<Value = V> + Send + Sync + 'static,
    Operation<F, K, E>: UploadOperation<F> + Codec + Clone + PartialEq + Debug + Send + Sync,
    ordered::Update<K, E>: Read,
    ExclusionProof<F, K, E, Digest, N>:
        Encode + Read<Cfg = (usize, <ordered::Update<K, E> as Read>::Cfg, V::Cfg)>,
{
    assert_eq!(snapshots.len(), 2);
    let is_current = snapshots[0].publications.is_some();
    assert!(snapshots
        .iter()
        .all(|snapshot| snapshot.publications.is_some() == is_current));
    let store = common::local_store_client().await;
    let prefixed = store.unprefixed();
    let native = Arc::new(
        exoware_qmdb::adapter::Ordered::<F, Sha256, K, V, N, E>::new(
            prefixed.clone(),
            op_cfg.clone(),
            key_cfg.clone(),
        ),
    );
    let (task, url) = if is_current {
        common::spawn_connect_service(exoware_qmdb::service::server::ordered_stack::<
            F,
            Sha256,
            K,
            V,
            N,
            E,
        >(prefixed.clone(), op_cfg.clone(), key_cfg.clone()))
        .await
    } else {
        common::spawn_connect_service(
            exoware_qmdb::service::server::ordered_operation_log_stack::<F, Sha256, K, V, N, E>(
                prefixed.clone(),
                op_cfg.clone(),
                key_cfg.clone(),
            ),
        )
        .await
    };
    let _server = AbortOnDrop(task);
    let historical =
        OperationLogClient::<PreferZstdHttpClient, F, Sha256, Operation<F, K, E>>::plaintext(
            &url,
            op_cfg.clone(),
        );
    let current_operations = CurrentOperationClient::<
        PreferZstdHttpClient,
        F,
        Sha256,
        Operation<F, K, E>,
        N,
    >::plaintext(&url, op_cfg.clone());
    let lookup = exoware_qmdb::service::client::Ordered::<
        PreferZstdHttpClient,
        F,
        Sha256,
        K,
        V,
        N,
        E,
    >::plaintext(&url, op_cfg.clone(), update_cfg, key_cfg, value_cfg);
    let mut subscription = historical
        .subscribe(SubscribeRequest::default())
        .await
        .expect("subscribe");
    let wrong_root = Sha256::fill(0xEC);
    let mut previous_count = 0;

    for snapshot in &snapshots {
        let count = snapshot.operations.len();
        assert!(count > previous_count);
        let tip = Location::<F>::new(count as u64 - 1);
        let delta = snapshot.operations[previous_count..].to_vec();
        let encoded_delta = delta
            .iter()
            .map(|operation| operation.encode().to_vec())
            .collect::<Vec<_>>();
        let mut data = StoreWriteBatch::new();
        match &snapshot.publications {
            // Current batches travel as encoded publications that tile the new operations and
            // are verified after decoding against their own trusted roots.
            Some(publications) => {
                let mut next = Location::new(previous_count as u64);
                for publication in publications {
                    let decoded = common::round_trip_publication(publication, op_cfg.clone());
                    assert_eq!(decoded.start_location, next);
                    let end = *decoded.start_location as usize + decoded.operations.len();
                    assert_eq!(
                        decoded.operations.as_slice(),
                        &snapshot.operations[*decoded.start_location as usize..end]
                    );
                    next = Location::new(end as u64);
                    assert!(prepare_publication::<F, Sha256, _, _, N>(
                        &decoded,
                        &wrong_root,
                        &Sequential
                    )
                    .is_err());
                    let prepared = prepare_publication::<F, Sha256, _, _, N>(
                        &decoded,
                        &publication.root,
                        &Sequential,
                    )
                    .expect("publication must prepare");
                    stage_authenticated_range(&prefixed, prepared, &mut data)
                        .expect("source publication must stage");
                }
                assert_eq!(*next as usize, count);
                assert_eq!(
                    publications
                        .last()
                        .expect("snapshot must carry a publication")
                        .root,
                    snapshot.root
                );
            }

            // Without current state, the packet's operations and pins are authenticated against the
            // source's operation-log root.
            None => {
                let packet = snapshot
                    .packet
                    .as_ref()
                    .expect("operation-log snapshot must carry a packet");
                assert_eq!(*packet.start_location, previous_count as u64);
                assert_eq!(packet.encoded_operations, encoded_delta);
                let range = AuthenticatedOperationRange {
                    start_location: packet.start_location,
                    end_location: packet.proof.leaves,
                    inactive_peaks: packet.proof.inactive_peaks,
                    pinned_nodes: &packet.pinned_nodes,
                    encoded_operations: &packet.encoded_operations,
                };
                assert!(
                    prepare_authenticated_range::<F, Sha256, Operation<F, K, E>, Sequential>(
                        &range,
                        &wrong_root,
                        &op_cfg,
                        &Sequential
                    )
                    .is_err()
                );
                let prepared = prepare_authenticated_range::<
                    F,
                    Sha256,
                    Operation<F, K, E>,
                    Sequential,
                >(&range, &snapshot.ops_root, &op_cfg, &Sequential)
                .expect("prepare authenticated source range");
                stage_authenticated_range(&prefixed, prepared, &mut data)
                    .expect("stage authenticated source range");
            }
        }
        let data_sequence = data
            .commit(prefixed.client())
            .await
            .expect("persist source proof rows");
        let mut watermark = StoreWriteBatch::new();
        stage_watermark::<F>(&prefixed, tip, &mut watermark)
            .expect("stage published source boundary");
        watermark
            .commit(prefixed.client())
            .await
            .expect("publish source boundary");
        assert_eq!(
            native
                .ops_root_at(tip, None)
                .await
                .expect("native ops root"),
            snapshot.ops_root
        );
        assert_eq!(
            native.root_at(tip, None).await.expect("native root"),
            snapshot.root
        );

        if count == snapshots.last().unwrap().operations.len() {
            let request = GetOperationRangeRequest {
                tip: *tip,
                start_location: previous_count as u64,
                max_locations: encoded_delta.len() as u32,
                ..Default::default()
            };
            let response = common::operation_log_rpc_client(&url)
                .get_operation_range(request.clone())
                .await
                .expect("browser fixture proof")
                .into_view()
                .to_owned_message();
            crate::browser::assert_fixture(
                case_name,
                &snapshot.root,
                &request,
                &response,
                &encoded_delta,
            );

            if case_name.starts_with("test_current_ordered_variable_variable_keys_variable_values_")
            {
                use connectrpc::client::ClientConfig;
                use exoware_qmdb::service::proto::qmdb::v1::{
                    KeyLookupServiceClient, OrderedKeyRangeServiceClient,
                };

                let name = case_name.strip_prefix("test_").unwrap();
                let rpc = KeyLookupServiceClient::new(
                    PreferZstdHttpClient::plaintext(),
                    ClientConfig::new(url.parse().unwrap()),
                );
                let ranges = OrderedKeyRangeServiceClient::new(
                    PreferZstdHttpClient::plaintext(),
                    ClientConfig::new(url.parse().unwrap()),
                );
                let subscribe_request = SubscribeRequest {
                    since_sequence_number: Some(data_sequence),
                    key_filters: vec![exoware_sdk::common::kv::v1::Filter {
                        kind: Some(exoware_sdk::common::kv::v1::filter::Kind::Exact(
                            all_keys[0].as_ref().to_vec().into(),
                        )),
                        ..Default::default()
                    }],
                    ..Default::default()
                };
                let mut stream = common::operation_log_rpc_client(&url)
                    .subscribe(subscribe_request.clone())
                    .await
                    .unwrap();
                let response = stream.message().await.unwrap().unwrap().to_owned_message();
                assert_eq!(response.resume_sequence_number, data_sequence);
                let expected = std::iter::once(tip.as_u64().to_string())
                    .chain(
                        delta
                            .iter()
                            .enumerate()
                            .filter_map(|(offset, op)| match op {
                                Operation::Update(update) if update.key == all_keys[0] => {
                                    Some(format!(
                                        "{} {} {}",
                                        hex::encode(update.key.as_ref()),
                                        hex::encode(update.value.as_ref()),
                                        previous_count + offset,
                                    ))
                                }
                                _ => None,
                            }),
                    )
                    .collect::<Vec<_>>();
                let operations = &response.proof.as_option().unwrap().operations;
                assert!(!operations.is_empty());
                assert_eq!(operations.len(), expected.len() - 1);
                assert!(operations.iter().all(|op| op.location < *tip));
                crate::browser::assert_current_fixture(
                    &format!("{name}_subscribe"),
                    &snapshot.root,
                    N,
                    &subscribe_request,
                    &response,
                    &expected,
                );
                let expected_row = |key: &K| {
                    let key_hex = hex::encode(key.as_ref());
                    match snapshot.values.get(key) {
                        None => format!("{key_hex} - -"),
                        Some(value) => {
                            let location = snapshot.operations.iter().rposition(|operation| {
                                matches!(operation, Operation::Update(update) if &update.key == key)
                            }).expect("source update");
                            format!("{key_hex} {} {location}", hex::encode(value.as_ref()))
                        }
                    }
                };
                let request = GetRequest {
                    key: all_keys[0].encode(),
                    tip: *tip,
                    ..Default::default()
                };
                let response = rpc
                    .get(request.clone())
                    .await
                    .unwrap()
                    .into_view()
                    .to_owned_message();
                crate::browser::assert_current_fixture(
                    &format!("{name}_get"),
                    &snapshot.root,
                    N,
                    &request,
                    &response,
                    &[expected_row(&all_keys[0])],
                );

                let indices = [3, 1, 0];
                let request = GetManyRequest {
                    keys: indices.map(|index| all_keys[index].encode()).to_vec(),
                    tip: *tip,
                    ..Default::default()
                };
                let response = rpc
                    .get_many(request.clone())
                    .await
                    .unwrap()
                    .into_view()
                    .to_owned_message();
                crate::browser::assert_current_fixture(
                    &format!("{name}_get_many"),
                    &snapshot.root,
                    N,
                    &request,
                    &response,
                    &indices.map(|index| expected_row(&all_keys[index])),
                );

                for (suffix, start, end, limit) in [
                    ("range_first", 1, None, 2),
                    ("range_last", 5, None, 2),
                    ("range_empty", 1, Some(2), 2),
                ] {
                    let request = GetRangeRequest {
                        start_key: all_keys[start].encode(),
                        end_key: end.map(|index| all_keys[index].encode()),
                        limit,
                        tip: *tip,
                        ..Default::default()
                    };
                    let response = ranges
                        .get_range(request.clone())
                        .await
                        .unwrap()
                        .into_view()
                        .to_owned_message();
                    let expected_keys = snapshot
                        .values
                        .keys()
                        .filter(|key| {
                            **key >= all_keys[start]
                                && end.is_none_or(|index| **key < all_keys[index])
                        })
                        .collect::<Vec<_>>();
                    let next = expected_keys
                        .get(limit as usize)
                        .map_or_else(|| "-".to_string(), |key| hex::encode(key.as_ref()));
                    let mut expected = vec![next];
                    expected.extend(
                        expected_keys
                            .into_iter()
                            .take(limit as usize)
                            .map(expected_row),
                    );
                    crate::browser::assert_current_fixture(
                        &format!("{name}_{suffix}"),
                        &snapshot.root,
                        N,
                        &request,
                        &response,
                        &expected,
                    );
                }
            }
        }
        assert_ne!(snapshot.root, wrong_root);
        let queried = native
            .get_many_at(tip, &all_keys, None)
            .await
            .expect("native ordered lookup rows");
        for (key, row) in zip_eq(&all_keys, queried) {
            assert_eq!(
                row.as_ref().and_then(|row| row.value.clone()),
                snapshot.values.get(key).cloned()
            );
            if let Some(row) = row {
                assert_eq!(&row.key, key);
                assert!(row.location <= tip);
            }
        }

        let frame = subscription
            .message_with_root(|frame_tip| {
                assert_eq!(frame_tip, tip);
                Ok(snapshot.root)
            })
            .await
            .expect("authenticate subscription")
            .expect("batch frame");
        assert_eq!(frame.tip, tip);
        assert_eq!(frame.root, snapshot.root);
        assert_eq!(
            frame.operations,
            delta
                .iter()
                .cloned()
                .enumerate()
                .map(|(offset, op)| { (Location::<F>::new((previous_count + offset) as u64), op) })
                .collect::<Vec<_>>()
        );

        crate::browser::assert_operations(
            case_name,
            &url,
            &historical,
            &snapshot.root,
            &snapshot.operations,
            count == snapshots.last().unwrap().operations.len(),
        )
        .await;

        // Exercise both the initial root and pinned prefix nodes at a nonzero start
        for start in [0, 1] {
            let request = GetOperationRangeRequest {
                tip: *tip,
                start_location: start,
                max_locations: count as u32,
                ..Default::default()
            };
            let proof = historical
                .operation_range(request.clone(), &snapshot.root)
                .await
                .expect("Connect historical range");
            assert_eq!(proof.root, snapshot.root);
            assert_eq!(proof.start_location, Location::new(start));
            assert_eq!(proof.operations, snapshot.operations[start as usize..]);
            assert!(historical
                .operation_range(request, &wrong_root)
                .await
                .is_err());
            let native_proof = native
                .operation_range_proof(tip, Location::new(start), NZU32!(count as u32), None)
                .await
                .expect("native native_proof");
            assert_eq!(native_proof.ops_root, snapshot.ops_root);
            assert_eq!(native_proof.ops_root_witness.is_some(), is_current);
            assert!(native_proof.verify::<Sha256>());
            assert_eq!(
                native_proof.encoded_operations,
                snapshot.operations[start as usize..]
                    .iter()
                    .map(|operation| operation.encode().to_vec())
                    .collect::<Vec<_>>()
            );
        }

        if is_current {
            assert_eq!(
                native
                    .root_at(tip, None)
                    .await
                    .expect("native current root"),
                snapshot.root
            );
            let request = GetCurrentOperationRangeRequest {
                tip: *tip,
                start_location: 0,
                max_locations: count as u32,
                ..Default::default()
            };
            let current = current_operations
                .current_operation_range(request.clone(), &snapshot.root)
                .await
                .expect("Connect current range");
            assert_eq!(current.operations, snapshot.operations);
            assert_eq!(current.root, snapshot.root);
            assert!(current_operations
                .current_operation_range(request, &wrong_root)
                .await
                .is_err());
            let native_current = native
                .current_operation_range(tip, Location::new(0), NZU32!(count as u32), None)
                .await
                .expect("native current range");
            assert_eq!(native_current.root, snapshot.root);
            assert_eq!(native_current.operations, snapshot.operations);
            assert_eq!(native_current.chunks, current.chunks);
            let activity = snapshot.activity.as_ref().expect("source activity");
            let proved_activity = (0..count)
                .map(|location| {
                    let chunk = &current.chunks[location / (N * 8)];
                    let bit = location % (N * 8);
                    chunk[bit / 8] & (1 << (bit % 8)) != 0
                })
                .collect::<Vec<_>>();
            assert_eq!(&proved_activity, activity);
            if previous_count > 0 {
                assert!(activity[..previous_count].iter().any(|active| !active));
            }

            let lookups = lookup
                .get_many(tip, &all_keys, None, &snapshot.root)
                .await
                .expect("Connect hits and misses");
            assert!(lookup
                .get_many(tip, &all_keys, None, &wrong_root)
                .await
                .is_err());
            assert_eq!(lookups.len(), all_keys.len());
            for (key, result) in all_keys.iter().zip(lookups) {
                match (snapshot.values.get(key), result) {
                    (Some(value), VerifiedKeyLookup::Hit(hit)) => {
                        assert_update(&hit.operation, key, value);
                        assert_eq!(hit.root, snapshot.root);
                        let one = lookup
                            .get(tip, key, None, &snapshot.root)
                            .await
                            .expect("Connect key hit");
                        assert_update(&one.operation, key, value);
                        assert!(lookup.get(tip, key, None, &wrong_root).await.is_err());
                    }
                    (None, VerifiedKeyLookup::Miss { root, key: missed }) => {
                        assert_eq!(root, snapshot.root);
                        assert_eq!(&missed, key);
                    }
                    _ => panic!("lookup disagrees with source state"),
                }
            }

            // Authenticate successor links across multiple pages
            let expected = snapshot.values.iter().collect::<Vec<_>>();
            let mut cursor = all_keys[0].clone();
            let mut seen = Vec::new();
            loop {
                let page = lookup
                    .get_range(tip, cursor.clone(), None, NZU32!(2), None, &snapshot.root)
                    .await
                    .expect("Connect ordered page");
                assert!(lookup
                    .get_range(tip, cursor.clone(), None, NZU32!(2), None, &wrong_root)
                    .await
                    .is_err());
                assert_eq!(page.root, snapshot.root);
                assert!(page.entries.len() <= 2);
                for entry in page.entries {
                    let Operation::Update(update) = entry.operation else {
                        panic!("range entry must update");
                    };
                    seen.push((update.key, update.value));
                }
                match page.next_start_key {
                    Some(next) => {
                        assert_ne!(next, cursor);
                        assert!(
                            seen.len() < expected.len(),
                            "continuation must advance within the source range"
                        );
                        cursor = next;
                    }
                    None => break,
                }
            }
            assert_eq!(
                seen,
                expected
                    .iter()
                    .map(|(key, value)| ((*key).clone(), (*value).clone()))
                    .collect::<Vec<_>>()
            );

            // The second snapshot starts this bounded range at a deleted key
            let bounded = lookup
                .get_range(
                    tip,
                    all_keys[1].clone(),
                    Some(all_keys[5].clone()),
                    NZU32!(20),
                    None,
                    &snapshot.root,
                )
                .await
                .expect("bounded range with exclusion");
            assert!(bounded.next_start_key.is_none());
            let expected = snapshot
                .values
                .range(all_keys[1].clone()..all_keys[5].clone())
                .collect::<Vec<_>>();
            assert_eq!(bounded.entries.len(), expected.len());
            for (entry, (key, value)) in bounded.entries.iter().zip(expected) {
                assert_update(&entry.operation, key, value);
            }

            // Store-direct reads and verified service reads agree through the same API
            let typed = lookup
                .get_many(tip, &all_keys, None, &snapshot.root)
                .await
                .expect("typed get_many");
            let direct = native
                .get_many(tip, &all_keys, None)
                .await
                .expect("native get_many");
            assert_eq!(typed.len(), direct.len());
            for (typed, direct) in typed.iter().zip(&direct) {
                match (typed, direct) {
                    (VerifiedKeyLookup::Hit(typed), VerifiedKeyLookup::Hit(direct)) => {
                        assert_same_key_value(typed, direct)
                    }
                    (
                        VerifiedKeyLookup::Miss {
                            root: typed_root,
                            key: typed,
                        },
                        VerifiedKeyLookup::Miss {
                            root: direct_root,
                            key: direct,
                        },
                    ) => {
                        assert_eq!(typed_root, direct_root);
                        assert_eq!(typed, direct);
                    }
                    _ => panic!("typed and native lookups disagree"),
                }
            }
            if let Some(key) = snapshot.values.keys().next() {
                assert_same_key_value(
                    &lookup
                        .get(tip, key, None, &snapshot.root)
                        .await
                        .expect("typed get"),
                    &native.get(tip, key, None).await.expect("native get"),
                );
            }
            let typed = lookup
                .get_range(
                    tip,
                    all_keys[1].clone(),
                    Some(all_keys[5].clone()),
                    NZU32!(20),
                    None,
                    &snapshot.root,
                )
                .await
                .expect("typed get_range");
            let direct = native
                .get_range(
                    tip,
                    all_keys[1].clone(),
                    Some(all_keys[5].clone()),
                    NZU32!(20),
                    None,
                )
                .await
                .expect("native get_range");
            assert_eq!(typed.root, direct.root);
            assert_eq!(typed.next_start_key, direct.next_start_key);
            assert_eq!(typed.entries.len(), direct.entries.len());
            for (typed, direct) in typed.entries.iter().zip(&direct.entries) {
                assert_same_key_value(typed, direct);
            }
            let typed = lookup
                .current_operation_range(
                    tip,
                    Location::new(0),
                    NZU32!(count as u32),
                    None,
                    &snapshot.root,
                )
                .await
                .expect("typed current range");
            assert_eq!(typed.tip, native_current.tip);
            assert_eq!(typed.root, native_current.root);
            assert_eq!(typed.start_location, native_current.start_location);
            assert_eq!(typed.operations, native_current.operations);
            assert_eq!(typed.chunks, native_current.chunks);
            let typed_ops = lookup
                .operation_range(
                    tip,
                    Location::new(0),
                    NZU32!(count as u32),
                    None,
                    &snapshot.root,
                )
                .await
                .expect("typed operation range");
            let native_ops = native
                .operation_range(tip, Location::new(0), NZU32!(count as u32), None)
                .await
                .expect("native operation range");
            assert_eq!(typed_ops.tip, native_ops.tip);
            assert_eq!(typed_ops.root, native_ops.root);
            assert_eq!(typed_ops.start_location, native_ops.start_location);
            assert_eq!(typed_ops.operations, native_ops.operations);
        } else {
            // Without current state the canonical root is the operations-log root
            assert_eq!(
                native.root_at(tip, None).await.expect("root"),
                snapshot.ops_root
            );
            assert!(current_operations
                .current_operation_range(
                    GetCurrentOperationRangeRequest {
                        tip: *tip,
                        start_location: 0,
                        max_locations: count as u32,
                        ..Default::default()
                    },
                    &snapshot.root
                )
                .await
                .is_err());
            assert!(lookup
                .get(tip, &all_keys[0], None, &snapshot.root)
                .await
                .is_err());
        }
        previous_count = count;
    }
}

macro_rules! capture_source_batch {
    (any, $family:ty, $db:ident, $previous:ident, $batch:ident) => {{
        let (start_location, operations) = $batch.operations();
        let root = $batch.root();
        let proof = $batch.proof(&$db).expect("source batch proof before apply");
        let pinned_nodes = $batch
            .pinned_nodes(&$db)
            .expect("source batch pins before apply");
        assert!(proof.verify_with_pinned_nodes::<Sha256, _>(
            start_location,
            operations.as_slice(),
            &pinned_nodes,
            &root,
        ));
        Some(SourcePacket::<$family> {
            start_location,
            proof,
            pinned_nodes,
            encoded_operations: operations
                .iter()
                .map(|operation| operation.encode().to_vec())
                .collect(),
        })
    }};
    (current, $family:ty, $db:ident, $previous:ident, $batch:ident) => {{
        // A new database's initial commit precedes its first batch.
        let mut publications = Vec::new();
        if $previous.is_empty() {
            publications
                .push(Publication::initial(&$db).expect("initial publication must be readable"));
        }
        publications.push(
            Publication::from_batch(&$batch, &$db).expect("batch publication must be readable"),
        );
        publications
    }};
}

macro_rules! source_snapshot {
    (any, $family:ty, $db:ident, $previous:ident, $captured:ident) => {{
        let root = $db.root();
        let end = $db.bounds().end;
        let (proof, operations) = $db
            .historical_proof(
                end,
                Location::new(0),
                std::num::NonZeroU64::new(*end).unwrap(),
            )
            .await
            .expect("source historical proof");
        assert!(proof.verify::<Sha256, _>(Location::new(0), &operations, &root));
        let captured = $captured.expect("captured any batch proof");
        assert_eq!(
            captured.encoded_operations,
            operations[*captured.start_location as usize..]
                .iter()
                .map(|operation| operation.encode().to_vec())
                .collect::<Vec<_>>()
        );
        let packet = if $previous.is_empty() {
            // Include the source's initial commit in the first upload
            SourcePacket {
                start_location: Location::new(0),
                proof,
                pinned_nodes: Vec::new(),
                encoded_operations: operations
                    .iter()
                    .map(|operation| operation.encode().to_vec())
                    .collect(),
            }
        } else {
            assert_eq!(*captured.start_location, $previous.len() as u64);
            captured
        };
        (root, root, operations, Some(packet), None, None)
    }};
    (current, $family:ty, $db:ident, $previous:ident, $captured:ident) => {{
        let root = $db.root();
        let ops_root = $db.ops_root();
        let end = $db.bounds().end;
        let (proof, operations) = $db
            .ops_historical_proof(
                end,
                Location::new(0),
                std::num::NonZeroU64::new(*end).unwrap(),
            )
            .await
            .expect("source historical proof");
        assert!(proof.verify::<Sha256, _>(Location::new(0), &operations, &ops_root));
        let activity = (0..*end)
            .map(|location| $db.bitmap().get_bit(location))
            .collect();
        (
            root,
            ops_root,
            operations,
            None,
            Some($captured),
            Some(activity),
        )
    }};
}

macro_rules! variant_case {
    ($name:ident, $state:ident, $encoding:ident, $family:ty, $fixture:ident) => {
        #[tokio::test]
        async fn $name() {
            type Source = source_type!(
                $state,
                ordered,
                $encoding,
                $family,
                $fixture::Key,
                $fixture::Value
            );
            type Op = Operation<$family, $fixture::Key, $fixture::Encoding>;
            let snapshots = tokio::task::spawn_blocking(|| {
                cw_tokio::Runner::default().start(|context| async move {
                    let cache = CacheRef::new(NZU16!(64), NZUsize!(8));
                    let cfg = source_config!(
                        $state,
                        $encoding,
                        stringify!($name),
                        cache,
                        $fixture::op_cfg::<$family>()
                    );
                    let mut db: Source = Source::init(context.child(stringify!($name)), cfg, None)
                        .await
                        .expect("init source alias");
                    let batches = [
                        vec![
                            ($fixture::key(0), Some($fixture::value(1))),
                            ($fixture::key(1), Some($fixture::value(2))),
                            ($fixture::key(2), Some($fixture::value(3))),
                            ($fixture::key(4), Some($fixture::value(4))),
                            ($fixture::key(5), Some($fixture::value(5))),
                        ],
                        vec![
                            ($fixture::key(0), Some($fixture::value(10))),
                            ($fixture::key(1), None),
                            ($fixture::key(3), Some($fixture::value(12))),
                            ($fixture::key(4), None),
                        ],
                    ];
                    let mut previous: Vec<Op> = Vec::new();
                    let mut values = BTreeMap::new();
                    let mut snapshots = Vec::new();
                    for writes in batches {
                        let mut batch = db.new_batch();
                        for (key, value) in writes {
                            batch = batch.write(key.clone(), value.clone());
                            if let Some(value) = value {
                                values.insert(key, value);
                            } else {
                                values.remove(&key);
                            }
                        }
                        let finalized = batch.merkleize(&db).await.expect("source merkleize");
                        let captured =
                            capture_source_batch!($state, $family, db, previous, finalized);
                        let batch_root = finalized.root();
                        db = db.apply_batch(finalized).await.expect("source apply");
                        assert_eq!(db.root(), batch_root);
                        for index in 0..KEY_BYTES.len() {
                            let key = $fixture::key(index);
                            assert_eq!(
                                db.get(&key).await.expect("source get"),
                                values.get(&key).cloned()
                            );
                        }
                        let (root, ops_root, operations, packet, publications, activity) =
                            source_snapshot!($state, $family, db, previous, captured);
                        assert!(operations.starts_with(&previous));
                        previous = operations.clone();
                        snapshots.push(Snapshot {
                            root,
                            ops_root,
                            operations,
                            packet,
                            publications,
                            activity,
                            values: values.clone(),
                        });
                    }
                    db = db.sync().await.expect("source sync");
                    db.destroy().await.expect("source destroy");
                    snapshots
                })
            })
            .await
            .expect("source task");
            let all_keys = (0..KEY_BYTES.len()).map($fixture::key).collect::<Vec<_>>();
            assert!(all_keys.windows(2).all(|keys| keys[0] < keys[1]));
            verify_snapshots::<$family, $fixture::Key, $fixture::Value, $fixture::Encoding>(
                stringify!($name),
                snapshots,
                all_keys,
                $fixture::op_cfg::<$family>(),
                $fixture::update_cfg(),
                $fixture::key_cfg(),
                $fixture::value_cfg(),
            )
            .await;
        }
    };
}

variant_case!(
    test_any_ordered_fixed_fixed_keys_fixed_values_mmr,
    any,
    fixed,
    mmr::Family,
    fixed_fixed_keys_fixed_values
);

variant_case!(
    test_any_ordered_fixed_fixed_keys_fixed_values_mmb,
    any,
    fixed,
    mmb::Family,
    fixed_fixed_keys_fixed_values
);

variant_case!(
    test_any_ordered_variable_fixed_keys_fixed_values_mmr,
    any,
    variable,
    mmr::Family,
    variable_fixed_keys_fixed_values
);

variant_case!(
    test_any_ordered_variable_fixed_keys_fixed_values_mmb,
    any,
    variable,
    mmb::Family,
    variable_fixed_keys_fixed_values
);

variant_case!(
    test_any_ordered_variable_fixed_keys_variable_values_mmr,
    any,
    variable,
    mmr::Family,
    variable_fixed_keys_variable_values
);

variant_case!(
    test_any_ordered_variable_fixed_keys_variable_values_mmb,
    any,
    variable,
    mmb::Family,
    variable_fixed_keys_variable_values
);

variant_case!(
    test_any_ordered_variable_variable_keys_fixed_values_mmr,
    any,
    variable,
    mmr::Family,
    variable_variable_keys_fixed_values
);

variant_case!(
    test_any_ordered_variable_variable_keys_fixed_values_mmb,
    any,
    variable,
    mmb::Family,
    variable_variable_keys_fixed_values
);

variant_case!(
    test_any_ordered_variable_variable_keys_variable_values_mmr,
    any,
    variable,
    mmr::Family,
    variable_variable_keys_variable_values
);

variant_case!(
    test_any_ordered_variable_variable_keys_variable_values_mmb,
    any,
    variable,
    mmb::Family,
    variable_variable_keys_variable_values
);

variant_case!(
    test_current_ordered_fixed_fixed_keys_fixed_values_mmr,
    current,
    fixed,
    mmr::Family,
    fixed_fixed_keys_fixed_values
);

variant_case!(
    test_current_ordered_fixed_fixed_keys_fixed_values_mmb,
    current,
    fixed,
    mmb::Family,
    fixed_fixed_keys_fixed_values
);

variant_case!(
    test_current_ordered_variable_fixed_keys_fixed_values_mmr,
    current,
    variable,
    mmr::Family,
    variable_fixed_keys_fixed_values
);

variant_case!(
    test_current_ordered_variable_fixed_keys_fixed_values_mmb,
    current,
    variable,
    mmb::Family,
    variable_fixed_keys_fixed_values
);

variant_case!(
    test_current_ordered_variable_fixed_keys_variable_values_mmr,
    current,
    variable,
    mmr::Family,
    variable_fixed_keys_variable_values
);

variant_case!(
    test_current_ordered_variable_fixed_keys_variable_values_mmb,
    current,
    variable,
    mmb::Family,
    variable_fixed_keys_variable_values
);

variant_case!(
    test_current_ordered_variable_variable_keys_fixed_values_mmr,
    current,
    variable,
    mmr::Family,
    variable_variable_keys_fixed_values
);

variant_case!(
    test_current_ordered_variable_variable_keys_fixed_values_mmb,
    current,
    variable,
    mmb::Family,
    variable_variable_keys_fixed_values
);

variant_case!(
    test_current_ordered_variable_variable_keys_variable_values_mmr,
    current,
    variable,
    mmr::Family,
    variable_variable_keys_variable_values
);

variant_case!(
    test_current_ordered_variable_variable_keys_variable_values_mmb,
    current,
    variable,
    mmb::Family,
    variable_variable_keys_variable_values
);

fn assert_same_key_value<D, Op, F>(
    typed: &exoware_qmdb::proof::VerifiedKeyValue<D, Op, F>,
    direct: &exoware_qmdb::proof::VerifiedKeyValue<D, Op, F>,
) where
    D: commonware_cryptography::Digest,
    Op: PartialEq + std::fmt::Debug,
    F: commonware_storage::merkle::Family,
{
    assert_eq!(typed.root, direct.root);
    assert_eq!(typed.location, direct.location);
    assert_eq!(typed.operation, direct.operation);
}
