use crate::{builder::archived_non_pk_value_is_valid, codec::*, types::*};
use async_trait::async_trait;
use bytes::Bytes;
use commonware_codec::Encode;
#[cfg(test)]
use datafusion::arrow::datatypes::i256;
use datafusion::{
    arrow::{
        array::{ArrayAccessor, ArrayRef, AsArray},
        datatypes::{
            ArrowPrimitiveType, Date32Type, Date64Type, Decimal128Type, Decimal256Type,
            Float64Type, Int64Type, SchemaRef, TimestampMicrosecondType, UInt64Type,
        },
        record_batch::RecordBatch,
    },
    common::{DataFusionError, Result as DataFusionResult},
    datasource::sink::DataSink,
    execution::context::TaskContext,
    physical_plan::{DisplayAs, DisplayFormatType, SendableRecordBatchStream},
};
#[cfg(test)]
use exoware_sdk::kv_codec::decode_stored_row;
use exoware_sdk::{
    keys::Key,
    kv_codec::{StoredRow, StoredValue},
    limits::{
        put_entry_encoded_len, PutTooLarge, MAX_PUT_ENTRIES, MAX_REQUEST_MESSAGE_BYTES,
        MAX_VALUE_LEN,
    },
    PrefixedStoreClient, ReadSession, StoreWriteBatch, StoreWriteBatchUpload,
};
use futures::{future::BoxFuture, TryStreamExt};
use std::{
    collections::HashMap,
    fmt,
    sync::{Arc, Mutex},
};

/// Encodes rows of one table into Store entries.
#[derive(Debug)]
pub(crate) struct TableRowEncoder {
    /// Table layout that determines the primary-key and row-value encodings.
    model: Arc<TableModel>,
    /// Secondary indexes. Each row produces one index entry per spec, in this order.
    index_specs: Arc<Vec<ResolvedIndexSpec>>,
}

impl TableRowEncoder {
    /// Encodes `values`, given in table column order, as the base-row entry followed by one
    /// entry per secondary index.
    pub(crate) fn encode_row(&self, values: Vec<CellValue>) -> Result<Vec<(Key, Bytes)>, String> {
        let row = KvRow { values };
        if row.values.len() != self.model.columns.len() {
            return Err(format!(
                "expected {} values, got {}",
                self.model.columns.len(),
                row.values.len()
            ));
        }
        let base_key = encode_primary_key_from_row(self.model.table_prefix, &row, &self.model)?;
        let mut stored =
            stored_row_from_cells(&row, &self.model).map_err(|e| e.message().into_owned())?;
        let pk_payload = base_key.slice(self.model.primary_key_prefix.len()..);
        let mut out = Vec::with_capacity(1 + self.index_specs.len());
        out.push((base_key, stored.encode()));
        for spec in self.index_specs.iter() {
            let idx_key = encode_secondary_index_key_with_pk(spec, &self.model, &row, &pk_payload)?;
            out.push((idx_key, encode_index_value(&mut stored, spec)));
        }
        Ok(out)
    }
}

/// Checks a batch against the limits the Store places on one write, after an entry with a
/// value of `value_len` bytes brings the batch to `entries` entries and `encoded_len` encoded
/// bytes.
///
/// A value over `MAX_VALUE_LEN` fails with `Plan`, more than `MAX_PUT_ENTRIES` entries with
/// `PutTooLarge`, and more than `MAX_REQUEST_MESSAGE_BYTES` encoded bytes with
/// `ResourcesExhausted`.
fn check_put_limits(value_len: usize, entries: usize, encoded_len: usize) -> DataFusionResult<()> {
    if value_len > MAX_VALUE_LEN {
        return Err(DataFusionError::Plan(format!(
            "a {value_len}-byte value exceeds the {MAX_VALUE_LEN}-byte limit of one Store value"
        )));
    }
    if entries > MAX_PUT_ENTRIES {
        return Err(DataFusionError::External(Box::new(PutTooLarge {
            entries,
            max_entries: MAX_PUT_ENTRIES,
        })));
    }
    if encoded_len > MAX_REQUEST_MESSAGE_BYTES {
        return Err(DataFusionError::ResourcesExhausted(format!(
            "batch exceeds the {MAX_REQUEST_MESSAGE_BYTES}-byte limit of one Store write"
        )));
    }
    Ok(())
}

/// Buffers rows across a schema's tables for upload in atomic Store batches.
///
/// `insert` rejects caller input with `DataFusionError::Plan`: an unknown table, a row of
/// the wrong shape or type, or a key or value over the Store's limit for one. It rejects a
/// row that would take the pending rows past the entry or byte limit of one Store write
/// with the error SQL `INSERT` returns for that limit. Upload failures from `flush` are
/// returned as `DataFusionError::External` wrapping the Store client error.
#[derive(Debug)]
pub struct BatchWriter {
    /// Store client whose namespace prefixes staged keys and that commits each batch.
    store: PrefixedStoreClient,
    /// Row encoders keyed by registered table name.
    tables: HashMap<String, TableRowEncoder>,
    /// Next ID assigned when pending entries are taken into a new batch. Retries reuse
    /// their original ID.
    next_request_id: u64,
    /// Batches whose upload failed, awaiting retry by `prepare_upload` in request ID order.
    /// The mutex lets upload outcomes be reported through a shared reference.
    failed_prepared: Mutex<Vec<PreparedUpload>>,
    /// Encoded entries not yet taken into a batch, in insert order. Each row adds its
    /// base entry and then its index entries.
    pub(crate) pending_entries: Vec<(Key, Bytes)>,
    /// Encoded size of `pending_entries` in one Store write under the client's namespace.
    pending_encoded_len: usize,
}

/// Entries taken from a `BatchWriter` for one upload attempt.
///
/// Report the outcome with `StoreWriteBatchUpload::mark_upload_persisted` or
/// `StoreWriteBatchUpload::mark_upload_failed`. The writer retains no copy until
/// `mark_upload_failed` queues the batch for retry.
#[derive(Debug)]
#[must_use]
pub struct PreparedUpload {
    /// Writer-assigned ID retained across retries.
    request_id: u64,
    /// Encoded entries in insert order, retained until the upload outcome is reported.
    entries: Vec<(Key, Bytes)>,
}

impl PreparedUpload {
    pub const fn request_id(&self) -> u64 {
        self.request_id
    }

    pub const fn entry_count(&self) -> usize {
        self.entries.len()
    }

    pub const fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Outcome of a persisted `PreparedUpload`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UploadReceipt {
    /// Request ID of the persisted batch.
    pub request_id: u64,
    /// Number of key-value entries written, counting index entries separately from base rows.
    pub entry_count: usize,
    /// Store sequence number returned by the commit.
    pub store_sequence_number: u64,
}

impl BatchWriter {
    pub(crate) fn new(store: PrefixedStoreClient, tables: &[(String, Arc<KvTable>)]) -> Self {
        let tables = tables
            .iter()
            .map(|(name, table)| {
                (
                    name.clone(),
                    TableRowEncoder {
                        model: table.model.clone(),
                        index_specs: table.index_specs.clone(),
                    },
                )
            })
            .collect();
        Self {
            store,
            tables,
            next_request_id: 0,
            failed_prepared: Mutex::new(Vec::new()),
            pending_entries: Vec::new(),
            pending_encoded_len: 0,
        }
    }

    /// Buffers one row's base and index entries.
    ///
    /// A row is rejected before anything is buffered when a key under the client's namespace
    /// or a value exceeds the Store's limit for one, or when the row would take the pending
    /// rows past the entry or byte limit of one Store write. Every prepared batch can
    /// therefore be staged and fits one Store write. A row rejected for the entry or byte
    /// limit fits once a `flush` has taken the pending rows, unless it exceeds that limit
    /// alone. Each `flush` retries one earlier failed batch while any remains, and leaves the
    /// pending rows in place.
    pub fn insert(
        &mut self,
        table_name: &str,
        values: Vec<CellValue>,
    ) -> DataFusionResult<&mut Self> {
        let encoder = self
            .tables
            .get(table_name)
            .ok_or_else(|| DataFusionError::Plan(format!("unknown table '{table_name}'")))?;
        let entries = encoder.encode_row(values).map_err(DataFusionError::Plan)?;
        let mut entry_count = self.pending_entries.len();
        let mut encoded_len = self.pending_encoded_len;
        for (key, value) in &entries {
            let key = self
                .store
                .encode_store_key(key)
                .map_err(|e| DataFusionError::Plan(e.to_string()))?;
            entry_count += 1;
            encoded_len += put_entry_encoded_len(&key, value);
            check_put_limits(value.len(), entry_count, encoded_len)?;
        }
        self.pending_entries.extend(entries);
        self.pending_encoded_len = encoded_len;
        Ok(self)
    }

    /// Counts encoded entries awaiting upload: one base entry plus one entry per secondary
    /// index for each buffered row, including entries in failed batches retained for retry.
    pub fn pending_entry_count(&self) -> usize {
        self.pending_entries.len()
            + self
                .failed_prepared
                .lock()
                .expect("failed prepared mutex poisoned")
                .iter()
                .map(PreparedUpload::entry_count)
                .sum::<usize>()
    }

    /// Uploads the next prepared batch and returns its Store sequence number, or `None`
    /// when nothing is pending.
    ///
    /// A batch whose upload fails is retained. Each call retries one failed batch alone,
    /// lowest request ID first, and the pending rows wait until those batches have been
    /// drained. A batch the Store rejects on every attempt therefore holds back the rows
    /// behind it until the caller takes it with `prepare_upload` and drops it, which
    /// discards its rows.
    pub async fn flush(&mut self) -> DataFusionResult<Option<u64>> {
        let Some(prepared) = self.prepare_upload()? else {
            return Ok(None);
        };
        Ok(Some(
            self.commit_upload(prepared).await?.store_sequence_number,
        ))
    }

    /// Takes the failed batch with the lowest request ID, or else every pending entry as a new
    /// batch. Returns `None` when neither exists.
    pub fn prepare_upload(&mut self) -> DataFusionResult<Option<PreparedUpload>> {
        if let Some(prepared) = self.take_failed_prepared() {
            return Ok(Some(prepared));
        }
        if self.pending_entries.is_empty() {
            return Ok(None);
        }
        let request_id = self.next_request_id;
        self.next_request_id += 1;
        self.pending_encoded_len = 0;
        Ok(Some(PreparedUpload {
            request_id,
            entries: std::mem::take(&mut self.pending_entries),
        }))
    }

    fn take_failed_prepared(&self) -> Option<PreparedUpload> {
        let mut failed = self
            .failed_prepared
            .lock()
            .expect("failed prepared mutex poisoned");
        let (idx, _) = failed
            .iter()
            .enumerate()
            .min_by_key(|(_, prepared)| prepared.request_id)?;
        Some(failed.remove(idx))
    }
}

impl StoreWriteBatchUpload for BatchWriter {
    type Prepared = PreparedUpload;
    type Receipt = UploadReceipt;
    type Error = DataFusionError;

    fn store(&self) -> &PrefixedStoreClient {
        &self.store
    }

    fn stage_upload(
        &self,
        prepared: &mut Self::Prepared,
        batch: &mut StoreWriteBatch,
    ) -> Result<(), Self::Error> {
        for (key, value) in &prepared.entries {
            batch
                .push(&self.store, key, value)
                .map_err(|e| DataFusionError::External(Box::new(e)))?;
        }
        Ok(())
    }

    fn commit_error(&self, error: exoware_sdk::ClientError) -> Self::Error {
        DataFusionError::External(Box::new(error))
    }

    fn mark_upload_persisted<'a>(
        &'a self,
        prepared: Self::Prepared,
        sequence_number: u64,
    ) -> BoxFuture<'a, Self::Receipt>
    where
        Self: Sync + 'a,
        Self::Prepared: 'a,
    {
        Box::pin(async move {
            UploadReceipt {
                request_id: prepared.request_id,
                entry_count: prepared.entry_count(),
                store_sequence_number: sequence_number,
            }
        })
    }

    fn mark_upload_failed<'a>(
        &'a self,
        prepared: Self::Prepared,
        _error: String,
    ) -> BoxFuture<'a, ()>
    where
        Self: Sync + 'a,
        Self::Prepared: 'a,
    {
        Box::pin(async move {
            self.failed_prepared
                .lock()
                .expect("failed prepared mutex poisoned")
                .push(prepared);
        })
    }
}

/// DataFusion sink for `INSERT` into one table.
///
/// Stages each input row with its index entries in one Store write batch while it reads the
/// input, and commits the batch as one atomic write after the input ends. Reports the number of
/// input rows written. When the executing context has a `ReadSession`, the commit is recorded
/// in it as an observation. An INSERT that writes no rows sends and records nothing.
///
/// The batch must fit the Store's limits for one write, which `check_put_limits` applies to
/// each staged entry. On the first entry that passes a limit, the sink stops reading and fails
/// without sending anything.
#[derive(Debug)]
pub(crate) struct KvIngestSink {
    /// Table provider supplying the sink's schema, row encodings, and Store namespace.
    pub(crate) table: KvTable,
}

impl DisplayAs for KvIngestSink {
    fn fmt_as(&self, _t: DisplayFormatType, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KvIngestSink")
    }
}

#[async_trait]
impl DataSink for KvIngestSink {
    fn schema(&self) -> &SchemaRef {
        &self.table.model.schema
    }

    async fn write_all(
        &self,
        mut data: SendableRecordBatchStream,
        context: &Arc<TaskContext>,
    ) -> DataFusionResult<u64> {
        let store = &self.table.store;
        let mut staged = StoreWriteBatch::new();
        let mut logical_rows_written = 0u64;

        while let Some(batch) = data.try_next().await? {
            for (key, value) in
                encode_insert_entries(&batch, &self.table.model, &self.table.index_specs)?
            {
                let value_len = value.len();
                staged
                    .push(store, &key, value)
                    .map_err(|e| DataFusionError::Plan(e.to_string()))?;
                check_put_limits(value_len, staged.len(), staged.encoded_len())?;
            }
            logical_rows_written += batch.num_rows() as u64;
        }

        if !staged.is_empty() {
            let sequence_number = staged
                .commit(store.client())
                .await
                .map_err(|e| DataFusionError::External(Box::new(e)))?;
            if let Some(session) = context.session_config().get_extension::<ReadSession>() {
                session.observe_write(sequence_number);
            }
        }
        Ok(logical_rows_written)
    }
}

pub(crate) fn encode_insert_entries(
    batch: &RecordBatch,
    model: &TableModel,
    index_specs: &[ResolvedIndexSpec],
) -> DataFusionResult<Vec<(Key, Bytes)>> {
    let mut out = Vec::with_capacity(batch.num_rows() * (1 + index_specs.len()));
    let columns = insert_columns(batch, model);
    for row_idx in 0..batch.num_rows() {
        let row = extract_row(&columns, row_idx, model)?;
        let base_key = encode_primary_key_from_row(model.table_prefix, &row, model)
            .map_err(DataFusionError::Plan)?;
        let mut stored = stored_row_from_cells(&row, model)?;
        let pk_payload = base_key.slice(model.primary_key_prefix.len()..);
        out.push((base_key, stored.encode()));

        for spec in index_specs {
            let secondary_key = encode_secondary_index_key_with_pk(spec, model, &row, &pk_payload)
                .map_err(DataFusionError::Plan)?;
            out.push((secondary_key, encode_index_value(&mut stored, spec)));
        }
    }
    Ok(out)
}

/// Look up the batch's array for each model column once per batch. A missing
/// column stays `None` and only fails when a row reads it, as it did when
/// each row looked the column up by name.
fn insert_columns<'a>(batch: &'a RecordBatch, model: &TableModel) -> Vec<Option<&'a ArrayRef>> {
    model
        .columns
        .iter()
        .map(|col| batch.column_by_name(&col.name))
        .collect()
}

fn extract_row(
    columns: &[Option<&ArrayRef>],
    row_idx: usize,
    model: &TableModel,
) -> DataFusionResult<KvRow> {
    let mut values = Vec::with_capacity(model.columns.len());
    for (col, array) in model.columns.iter().zip(columns) {
        let array = array.ok_or_else(|| {
            DataFusionError::Execution(format!(
                "insert batch is missing required column '{}'",
                col.name
            ))
        })?;
        if array.is_null(row_idx) {
            if !col.nullable {
                return Err(DataFusionError::Execution(format!(
                    "column '{}' cannot be NULL for kv table insert",
                    col.name
                )));
            }
            values.push(CellValue::Null);
            continue;
        }
        let value = match col.kind {
            ColumnKind::Int64 => {
                CellValue::Int64(primitive_value_at::<Int64Type>(array, row_idx, &col.name)?)
            }
            ColumnKind::UInt64 => {
                CellValue::UInt64(primitive_value_at::<UInt64Type>(array, row_idx, &col.name)?)
            }
            ColumnKind::Float64 => CellValue::Float64(primitive_value_at::<Float64Type>(
                array, row_idx, &col.name,
            )?),
            ColumnKind::Boolean => CellValue::Boolean(bool_value_at(array, row_idx, &col.name)?),
            ColumnKind::Date32 => {
                CellValue::Date32(primitive_value_at::<Date32Type>(array, row_idx, &col.name)?)
            }
            ColumnKind::Date64 => {
                CellValue::Date64(primitive_value_at::<Date64Type>(array, row_idx, &col.name)?)
            }
            ColumnKind::Timestamp => CellValue::Timestamp(primitive_value_at::<
                TimestampMicrosecondType,
            >(array, row_idx, &col.name)?),
            ColumnKind::Decimal128 => CellValue::Decimal128(primitive_value_at::<Decimal128Type>(
                array, row_idx, &col.name,
            )?),
            ColumnKind::Decimal256 => CellValue::Decimal256(primitive_value_at::<Decimal256Type>(
                array, row_idx, &col.name,
            )?),
            ColumnKind::Utf8 => CellValue::Utf8(string_value_at(array, row_idx, &col.name)?),
            ColumnKind::FixedSizeBinary(_) => {
                CellValue::FixedSizeBinary(fixed_size_binary_value_at(array, row_idx, &col.name)?)
            }
            ColumnKind::Binary => CellValue::Binary(binary_value_at(array, row_idx, &col.name)?),
            ColumnKind::List(elem) => list_value_at(array, row_idx, &col.name, elem)?,
        };
        values.push(value);
    }
    Ok(KvRow { values })
}

/// Convert a row's non-key cells to stored values. Primary key columns stay
/// `None` because the key bytes already carry them.
pub(crate) fn stored_row_from_cells(
    row: &KvRow,
    model: &TableModel,
) -> DataFusionResult<StoredRow> {
    let mut values = Vec::with_capacity(model.columns.len());
    for (idx, col) in model.columns.iter().enumerate() {
        if model.is_pk_column(idx) {
            values.push(None);
            continue;
        }
        values.push(encode_non_pk_cell_value(row.value_at(idx), col)?);
    }
    Ok(StoredRow { values })
}

#[cfg(test)]
pub(crate) fn encode_base_row_value(row: &KvRow, model: &TableModel) -> DataFusionResult<Bytes> {
    Ok(stored_row_from_cells(row, model)?.encode())
}

/// Encode the value of an index entry: `base` with every column the index
/// doesn't cover set to `None`. The covered values move out of `base` for the
/// encode and back afterwards, so no string or byte value is cloned.
pub(crate) fn encode_index_value(base: &mut StoredRow, spec: &ResolvedIndexSpec) -> Bytes {
    let mut covered = StoredRow {
        values: vec![None; base.values.len()],
    };
    let covered_columns = || {
        spec.value_column_mask
            .iter()
            .enumerate()
            .filter_map(|(idx, &keep)| keep.then_some(idx))
    };
    for idx in covered_columns() {
        covered.values[idx] = base.values[idx].take();
    }
    let encoded = covered.encode();
    for idx in covered_columns() {
        base.values[idx] = covered.values[idx].take();
    }
    encoded
}

#[cfg(test)]
pub(crate) fn encode_secondary_index_value(
    row: &KvRow,
    model: &TableModel,
    spec: &ResolvedIndexSpec,
) -> DataFusionResult<Bytes> {
    let mut stored = stored_row_from_cells(row, model)?;
    Ok(encode_index_value(&mut stored, spec))
}

pub(crate) fn encode_secondary_index_value_from_archived(
    archived: &StoredRow,
    model: &TableModel,
    spec: &ResolvedIndexSpec,
) -> DataFusionResult<Bytes> {
    if archived.values.len() != model.columns.len() {
        return Err(DataFusionError::Execution(
            "archived row column count mismatch".to_string(),
        ));
    }
    encode_selected_values(model, |idx, col| {
        if !spec.value_column_mask[idx] {
            return Ok(None);
        }
        let stored_opt = archived.values.get(idx).and_then(|value| value.as_ref());
        if !archived_non_pk_value_is_valid(col, stored_opt) {
            return Err(DataFusionError::Execution(format!(
                "invalid archived value for secondary index column '{}'",
                col.name
            )));
        }
        Ok(stored_opt.cloned())
    })
}

/// Encodes a stored row with one slot per table column. Columns for which `value_at` returns
/// `None` occupy null slots.
fn encode_selected_values(
    model: &TableModel,
    mut value_at: impl FnMut(usize, &ResolvedColumn) -> DataFusionResult<Option<StoredValue>>,
) -> DataFusionResult<Bytes> {
    let mut values = Vec::with_capacity(model.columns.len());
    for (idx, col) in model.columns.iter().enumerate() {
        values.push(value_at(idx, col)?);
    }
    Ok(StoredRow { values }.encode())
}

pub(crate) fn encode_non_pk_cell_value(
    value: &CellValue,
    col: &ResolvedColumn,
) -> DataFusionResult<Option<StoredValue>> {
    match (col.kind, value) {
        (_, CellValue::Null) => {
            if !col.nullable {
                return Err(DataFusionError::Execution(format!(
                    "column '{}' is not nullable but received NULL",
                    col.name
                )));
            }
            Ok(None)
        }
        (ColumnKind::Int64, CellValue::Int64(v)) => Ok(Some(StoredValue::Int64(*v))),
        (ColumnKind::UInt64, CellValue::UInt64(v)) => Ok(Some(StoredValue::UInt64(*v))),
        (ColumnKind::Float64, CellValue::Float64(v)) => Ok(Some(StoredValue::Float64(*v))),
        (ColumnKind::Boolean, CellValue::Boolean(v)) => Ok(Some(StoredValue::Boolean(*v))),
        (ColumnKind::Date32, CellValue::Date32(v)) => Ok(Some(StoredValue::Int64(*v as i64))),
        (ColumnKind::Date64, CellValue::Date64(v)) => Ok(Some(StoredValue::Int64(*v))),
        (ColumnKind::Timestamp, CellValue::Timestamp(v)) => Ok(Some(StoredValue::Int64(*v))),
        (ColumnKind::Decimal128, CellValue::Decimal128(v)) => {
            Ok(Some(StoredValue::Bytes(v.to_le_bytes().to_vec())))
        }
        (ColumnKind::Decimal256, CellValue::Decimal256(v)) => {
            Ok(Some(StoredValue::Bytes(v.to_le_bytes().to_vec())))
        }
        (ColumnKind::Utf8, CellValue::Utf8(v)) => Ok(Some(StoredValue::Utf8(v.clone()))),
        (ColumnKind::FixedSizeBinary(n), CellValue::FixedSizeBinary(v)) => {
            if v.len() != n {
                return Err(DataFusionError::Execution(format!(
                    "column '{}' expects FixedSizeBinary({n}) value with exactly {n} bytes, got {}",
                    col.name,
                    v.len()
                )));
            }
            Ok(Some(StoredValue::Bytes(v.clone())))
        }
        (ColumnKind::Binary, CellValue::Binary(v)) => Ok(Some(StoredValue::Bytes(v.clone()))),
        (ColumnKind::List(elem), CellValue::List(items)) => {
            let mut stored_items = Vec::with_capacity(items.len());
            for item in items {
                let stored_item = match (elem, item) {
                    (ListElementKind::Int64, CellValue::Int64(v)) => StoredValue::Int64(*v),
                    (ListElementKind::Float64, CellValue::Float64(v)) => StoredValue::Float64(*v),
                    (ListElementKind::Boolean, CellValue::Boolean(v)) => StoredValue::Boolean(*v),
                    (ListElementKind::Utf8, CellValue::Utf8(v)) => StoredValue::Utf8(v.clone()),
                    _ => {
                        return Err(DataFusionError::Execution(format!(
                            "column '{}' list element type mismatch (expected {:?}, got {:?})",
                            col.name, elem, item
                        )))
                    }
                };
                stored_items.push(stored_item);
            }
            Ok(Some(StoredValue::List(stored_items)))
        }
        _ => Err(DataFusionError::Execution(format!(
            "column '{}' type mismatch (expected {:?}, got {:?})",
            col.name, col.kind, value
        ))),
    }
}

#[cfg(test)]
pub(crate) fn decode_base_row(
    pk_values: Vec<CellValue>,
    value: &[u8],
    model: &TableModel,
) -> Option<KvRow> {
    if pk_values.len() != model.primary_key_indices.len() {
        return None;
    }
    let archived = decode_stored_row(value).ok()?;
    if archived.values.len() != model.columns.len() {
        return None;
    }
    let mut values = vec![CellValue::Null; model.columns.len()];
    for (pk_pos, pk_value) in pk_values.into_iter().enumerate() {
        let col_idx = *model.primary_key_indices.get(pk_pos)?;
        values[col_idx] = pk_value;
    }

    for (idx, col) in model.columns.iter().enumerate() {
        if model.is_pk_column(idx) {
            continue;
        }
        let Some(stored) = archived.values[idx].as_ref() else {
            if col.nullable {
                continue;
            }
            return None;
        };
        values[idx] = match (col.kind, stored) {
            (ColumnKind::Int64, StoredValue::Int64(v)) => CellValue::Int64(*v),
            (ColumnKind::UInt64, StoredValue::UInt64(v)) => CellValue::UInt64(*v),
            (ColumnKind::Float64, StoredValue::Float64(v)) => CellValue::Float64(*v),
            (ColumnKind::Float64, StoredValue::Int64(v)) => CellValue::Float64(*v as f64),
            (ColumnKind::Boolean, StoredValue::Boolean(v)) => CellValue::Boolean(*v),
            (ColumnKind::Date32, StoredValue::Int64(v)) => CellValue::Date32(*v as i32),
            (ColumnKind::Date64, StoredValue::Int64(v)) => CellValue::Date64(*v),
            (ColumnKind::Timestamp, StoredValue::Int64(v)) => CellValue::Timestamp(*v),
            (ColumnKind::Decimal128, StoredValue::Bytes(bytes)) => {
                let arr: [u8; 16] = bytes.as_slice().try_into().ok()?;
                CellValue::Decimal128(i128::from_le_bytes(arr))
            }
            (ColumnKind::Decimal256, StoredValue::Bytes(bytes)) => {
                let arr: [u8; 32] = bytes.as_slice().try_into().ok()?;
                CellValue::Decimal256(i256::from_le_bytes(arr))
            }
            (ColumnKind::Utf8, StoredValue::Utf8(v)) => CellValue::Utf8(v.as_str().to_string()),
            (ColumnKind::Binary, StoredValue::Bytes(v)) => CellValue::Binary(v.as_slice().to_vec()),
            (ColumnKind::FixedSizeBinary(_), StoredValue::Bytes(v)) => {
                CellValue::FixedSizeBinary(v.as_slice().to_vec())
            }
            (ColumnKind::List(elem), StoredValue::List(items)) => {
                let mut cells = Vec::with_capacity(items.len());
                for item in items.iter() {
                    cells.push(decode_list_element_archived(elem, item)?);
                }
                CellValue::List(cells)
            }
            _ => return None,
        };
    }
    Some(KvRow { values })
}

pub(crate) fn decode_list_element_archived(
    elem: ListElementKind,
    stored: &StoredValue,
) -> Option<CellValue> {
    Some(match (elem, stored) {
        (ListElementKind::Int64, StoredValue::Int64(v)) => CellValue::Int64(*v),
        (ListElementKind::Float64, StoredValue::Float64(v)) => CellValue::Float64(*v),
        (ListElementKind::Float64, StoredValue::Int64(v)) => CellValue::Float64(*v as f64),
        (ListElementKind::Boolean, StoredValue::Boolean(v)) => CellValue::Boolean(*v),
        (ListElementKind::Utf8, StoredValue::Utf8(v)) => CellValue::Utf8(v.as_str().to_string()),
        _ => return None,
    })
}

fn primitive_value_at<T: ArrowPrimitiveType>(
    array: &ArrayRef,
    row_idx: usize,
    column_name: &str,
) -> DataFusionResult<T::Native> {
    let values = array.as_primitive_opt::<T>().ok_or_else(|| {
        DataFusionError::Execution(format!(
            "column '{column_name}' expected {:?}, got {:?}",
            T::DATA_TYPE,
            array.data_type()
        ))
    })?;
    Ok(values.value(row_idx))
}

fn string_value_at(
    array: &ArrayRef,
    row_idx: usize,
    column_name: &str,
) -> DataFusionResult<String> {
    if let Some(values) = array.as_string_opt::<i32>() {
        return Ok(values.value(row_idx).to_string());
    }
    if let Some(values) = array.as_string_opt::<i64>() {
        return Ok(values.value(row_idx).to_string());
    }
    if let Some(values) = array.as_string_view_opt() {
        return Ok(values.value(row_idx).to_string());
    }
    Err(DataFusionError::Execution(format!(
        "column '{column_name}' expected string, got {:?}",
        array.data_type()
    )))
}

fn bool_value_at(array: &ArrayRef, row_idx: usize, column_name: &str) -> DataFusionResult<bool> {
    let values = array.as_boolean_opt().ok_or_else(|| {
        DataFusionError::Execution(format!(
            "column '{column_name}' expected Boolean, got {:?}",
            array.data_type()
        ))
    })?;
    Ok(values.value(row_idx))
}

fn binary_value_at(
    array: &ArrayRef,
    row_idx: usize,
    column_name: &str,
) -> DataFusionResult<Vec<u8>> {
    if let Some(values) = array.as_binary_opt::<i32>() {
        return Ok(values.value(row_idx).to_vec());
    }
    if let Some(values) = array.as_binary_opt::<i64>() {
        return Ok(values.value(row_idx).to_vec());
    }
    if let Some(values) = array.as_binary_view_opt() {
        return Ok(values.value(row_idx).to_vec());
    }
    Err(DataFusionError::Execution(format!(
        "column '{column_name}' expected Binary, got {:?}",
        array.data_type()
    )))
}

fn fixed_size_binary_value_at(
    array: &ArrayRef,
    row_idx: usize,
    column_name: &str,
) -> DataFusionResult<Vec<u8>> {
    let values = array.as_fixed_size_binary_opt().ok_or_else(|| {
        DataFusionError::Execution(format!(
            "column '{column_name}' expected FixedSizeBinary, got {:?}",
            array.data_type()
        ))
    })?;
    Ok(values.value(row_idx).to_vec())
}

fn list_value_at(
    array: &ArrayRef,
    row_idx: usize,
    column_name: &str,
    elem: ListElementKind,
) -> DataFusionResult<CellValue> {
    let list_array = array.as_list_opt::<i32>().ok_or_else(|| {
        DataFusionError::Execution(format!(
            "column '{column_name}' expected List, got {:?}",
            array.data_type()
        ))
    })?;
    let offsets = list_array.value_offsets();
    let range = offsets[row_idx] as usize..offsets[row_idx + 1] as usize;
    let child = list_array.values();
    if child
        .nulls()
        .is_some_and(|nulls| range.clone().any(|idx| nulls.is_null(idx)))
    {
        return Err(DataFusionError::Execution(format!(
            "column '{column_name}' list elements cannot be NULL"
        )));
    }
    let type_error = || {
        DataFusionError::Execution(format!(
            "column '{column_name}' list element expected {elem:?}"
        ))
    };
    let items = match elem {
        ListElementKind::Int64 => collect_list(
            child
                .as_primitive_opt::<Int64Type>()
                .ok_or_else(type_error)?,
            range,
            CellValue::Int64,
        ),
        ListElementKind::Float64 => collect_list(
            child
                .as_primitive_opt::<Float64Type>()
                .ok_or_else(type_error)?,
            range,
            CellValue::Float64,
        ),
        ListElementKind::Boolean => collect_list(
            child.as_boolean_opt().ok_or_else(type_error)?,
            range,
            CellValue::Boolean,
        ),
        ListElementKind::Utf8 => {
            let cell = |value: &str| CellValue::Utf8(value.to_owned());
            if let Some(values) = child.as_string_opt::<i32>() {
                collect_list(values, range, cell)
            } else if let Some(values) = child.as_string_opt::<i64>() {
                collect_list(values, range, cell)
            } else {
                collect_list(
                    child.as_string_view_opt().ok_or_else(type_error)?,
                    range,
                    cell,
                )
            }
        }
    };
    Ok(CellValue::List(items))
}

fn collect_list<A: ArrayAccessor>(
    values: A,
    range: std::ops::Range<usize>,
    cell: impl Fn(A::Item) -> CellValue,
) -> Vec<CellValue> {
    range.map(|idx| cell(values.value(idx))).collect()
}

/// Stages one entry of a write whose entries need not commit together, such as the index
/// entries of a backfill.
///
/// When the entry would take `staged` past a limit of one Store write, the staged entries are
/// committed first, so no write is sent that the Store's limits refuse. An entry that passes a
/// limit alone can never be written and fails with the error `check_put_limits` gives it.
pub(crate) async fn stage_ingest_entry(
    store: &PrefixedStoreClient,
    staged: &mut StoreWriteBatch,
    key: &Key,
    value: Bytes,
) -> DataFusionResult<()> {
    let store_key = store
        .encode_store_key(key)
        .map_err(|e| DataFusionError::External(Box::new(e)))?;
    let entry_len = put_entry_encoded_len(&store_key, &value);
    check_put_limits(value.len(), 1, entry_len)?;
    if check_put_limits(
        value.len(),
        staged.len() + 1,
        staged.encoded_len() + entry_len,
    )
    .is_err()
    {
        flush_ingest_batch(store, staged).await?;
    }
    staged
        .push(store, key, value)
        .map_err(|e| DataFusionError::External(Box::new(e)))?;
    Ok(())
}

/// Commits the staged entries as one Store write and empties the batch. An empty batch sends
/// nothing.
pub(crate) async fn flush_ingest_batch(
    store: &PrefixedStoreClient,
    staged: &mut StoreWriteBatch,
) -> DataFusionResult<()> {
    if staged.is_empty() {
        return Ok(());
    }
    staged
        .commit(store.client())
        .await
        .map_err(|e| DataFusionError::External(Box::new(e)))?;
    staged.clear();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        builder::{append_archived_non_pk_value, make_column_builder},
        KvSchema, SqlContext, SqlContextBuilder,
    };
    use buffa::Message;
    use bytes::Bytes;
    use datafusion::{
        arrow::{
            array::{
                builder::Int64Builder, BinaryArray, BinaryViewArray, Int64Array, LargeBinaryArray,
                ListBuilder, StringArray, UInt64Array,
            },
            datatypes::{DataType, Field, Schema},
        },
        logical_expr::{create_udf, ColumnarValue, Volatility},
        prelude::{SessionConfig, SessionContext as DataFusionContext},
    };
    use exoware_sdk::{
        kv_codec::decode_stored_row,
        limits::{PutTooLarge, MAX_PUT_ENTRIES, MAX_REQUEST_MESSAGE_BYTES, MAX_VALUE_LEN},
        ReadSession, RetryConfig, StoreClient, StoreKeyPrefix,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn secondary_index_storage_encoding_is_stable() {
        for (layout, expected_key) in [
            (
                IndexLayout::Lexicographic,
                "217ffffffe12fe000000000000000912fe",
            ),
            (IndexLayout::ZOrder, "212baefffefffe000000000000000912fe"),
        ] {
            // Mixed-width index fields precede a composite primary key. Stored
            // values retain table-column positions, including unselected slots.
            let config = KvTableConfig::new(
                2,
                vec![
                    TableColumnConfig::new("day", DataType::Date32, false),
                    TableColumnConfig::new("id", DataType::UInt64, false),
                    TableColumnConfig::new("note", DataType::Utf8, true),
                    TableColumnConfig::new("tag", DataType::FixedSizeBinary(2), false),
                    TableColumnConfig::new("unused", DataType::Int64, false),
                ],
                vec!["id".into(), "tag".into()],
                vec![IndexSpec::new("by_stamp", vec!["day".into(), "tag".into()])
                    .unwrap()
                    .with_layout(layout)
                    .with_cover_columns(vec!["note".into()])],
            )
            .unwrap();
            let model = TableModel::from_config(&config).unwrap();
            let specs = model.resolve_index_specs(&config.index_specs).unwrap();
            let spec = &specs[0];
            for (note, expected_base, expected_index) in [
                (
                    CellValue::Null,
                    "050100fffffffffffffffe0000000100fffffffffffffff9",
                    "050100fffffffffffffffe00000000",
                ),
                (
                    CellValue::Utf8("é\0x".into()),
                    "050100fffffffffffffffe00010404c3a90078000100fffffffffffffff9",
                    "050100fffffffffffffffe00010404c3a900780000",
                ),
            ] {
                // The write path must produce the pinned base value, index key, and index value.
                let row = KvRow {
                    values: vec![
                        CellValue::Date32(-2),
                        CellValue::UInt64(9),
                        note,
                        CellValue::FixedSizeBinary(vec![0x12, 0xfe]),
                        CellValue::Int64(-7),
                    ],
                };
                let base = encode_base_row_value(&row, &model).unwrap();
                assert_eq!(hex::encode(&base), expected_base);
                assert_eq!(
                    hex::encode(encode_secondary_index_key(2, spec, &model, &row).unwrap()),
                    expected_key
                );
                assert_eq!(
                    hex::encode(encode_secondary_index_value(&row, &model, spec).unwrap()),
                    expected_index
                );

                // Backfill reconstructs the same entry from the stored base value
                // and primary key, without access to the original row.
                let stored = decode_stored_row(&base).unwrap();
                let pk = [
                    CellValue::UInt64(9),
                    CellValue::FixedSizeBinary(vec![0x12, 0xfe]),
                ];
                assert_eq!(
                    hex::encode(
                        encode_secondary_index_key_from_parts(2, spec, &model, &pk, &stored)
                            .unwrap()
                    ),
                    expected_key
                );
                assert_eq!(
                    hex::encode(
                        encode_secondary_index_value_from_archived(&stored, &model, spec).unwrap()
                    ),
                    expected_index
                );
            }
        }
    }

    #[test]
    fn oversized_index_keys_preserve_writer_and_backfill_errors() {
        // The 251-byte primary key fits in the base key, but the index key that appends it to
        // the tag exceeds the Store key limit.
        let schema = crate::KvSchema::new(StoreClient::new("http://127.0.0.1:1").unprefixed())
            .table(
                "orders",
                vec![
                    TableColumnConfig::new("id", DataType::Utf8, false),
                    TableColumnConfig::new("tag", DataType::Utf8, false),
                ],
                vec!["id".into()],
                vec![IndexSpec::new("tag_idx", vec!["tag".into()]).unwrap()],
            )
            .unwrap();
        let row = KvRow {
            values: vec![
                CellValue::Utf8("i".repeat(251)),
                CellValue::Utf8("t".into()),
            ],
        };
        let expected = "failed to encode index 'tag_idx' key: key length 255 exceeds max 254";

        // A failed insert must not leave the base entry pending on its own.
        let mut writer = schema.batch_writer();
        assert!(matches!(
            writer.insert("orders", row.values.clone()).unwrap_err(),
            DataFusionError::Plan(msg) if msg == expected
        ));
        assert_eq!(writer.pending_entry_count(), 0);

        // Backfill rebuilds the index key from the stored base row and must fail with the
        // writer's error.
        let table = &schema.tables()[0].1;
        let base = encode_base_row_value(&row, &table.model).unwrap();
        let stored = decode_stored_row(&base).unwrap();
        let error = encode_secondary_index_key_from_parts(
            table.model.table_prefix,
            &table.index_specs[0],
            &table.model,
            &row.values[..1],
            &stored,
        )
        .unwrap_err();
        assert!(matches!(error, DataFusionError::Execution(message) if message == expected));
    }

    #[test]
    fn insert_rejects_keys_that_exceed_the_namespace_limit() {
        // The namespace leaves 251 bytes for logical keys, so this row's 253-byte base key
        // fits the Store limit on its own but not inside the namespace.
        let prefix = StoreKeyPrefix::new(Bytes::from_static(b"ns/")).unwrap();
        let schema = crate::KvSchema::new(StoreClient::new("http://127.0.0.1:1").prefixed(prefix))
            .table(
                "orders",
                vec![TableColumnConfig::new("id", DataType::Utf8, false)],
                vec!["id".into()],
                vec![],
            )
            .unwrap();
        let mut writer = schema.batch_writer();

        // The row must be rejected before it is buffered, so no later flush can fail
        // while staging it.
        let err = writer
            .insert("orders", vec![CellValue::Utf8("i".repeat(251))])
            .unwrap_err();
        assert!(err.to_string().contains("exceeds max"), "{err}");
        assert_eq!(writer.pending_entry_count(), 0);
    }

    fn extract_row_from_batch(
        batch: &RecordBatch,
        row_idx: usize,
        model: &TableModel,
    ) -> DataFusionResult<KvRow> {
        extract_row(&insert_columns(batch, model), row_idx, model)
    }

    /// Variable-length Binary values survive the encode -> store -> arrow
    /// round trip with their exact lengths.
    #[test]
    fn binary_cells_round_trip_through_stored_rows() {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::UInt64, false),
                TableColumnConfig::new("body", DataType::Binary, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("binary column config");
        let model = TableModel::from_config(&config).expect("binary column model");

        let bodies: Vec<Vec<u8>> = vec![vec![], vec![0xAB], vec![0xCD; 300]];
        let body_idx = *model.columns_by_name.get("body").expect("body column");
        let mut builder = make_column_builder(&model, body_idx);
        for (id, body) in bodies.iter().enumerate() {
            let row = KvRow {
                values: vec![
                    CellValue::UInt64(id as u64),
                    CellValue::Binary(body.clone()),
                ],
            };
            let encoded = encode_base_row_value(&row, &model).expect("encode row");
            let stored = decode_stored_row(&encoded).expect("decode stored row");
            append_archived_non_pk_value(&mut builder, stored.values[body_idx].as_ref())
                .expect("append archived binary");
        }
        let array = builder
            .finish(&DataType::Binary)
            .expect("finish binary array");
        let array = array
            .as_any()
            .downcast_ref::<BinaryArray>()
            .expect("binary array");
        for (id, body) in bodies.iter().enumerate() {
            assert_eq!(array.value(id), body.as_slice());
        }
    }

    fn binary_body_model() -> TableModel {
        let config = KvTableConfig::new(
            0,
            vec![
                TableColumnConfig::new("id", DataType::UInt64, false),
                TableColumnConfig::new("body", DataType::Binary, false),
            ],
            vec!["id".to_string()],
            vec![],
        )
        .expect("binary column config");
        TableModel::from_config(&config).expect("binary column model")
    }

    fn binary_body_batch(body_type: DataType, body_array: ArrayRef) -> RecordBatch {
        let schema = Arc::new(Schema::new(vec![
            Field::new("id", DataType::UInt64, false),
            Field::new("body", body_type, false),
        ]));
        RecordBatch::try_new(
            schema,
            vec![Arc::new(UInt64Array::from(vec![7u64])), body_array],
        )
        .expect("insert batch")
    }

    /// The insert path accepts all three arrow encodings for a Binary column:
    /// plain `Binary`, `LargeBinary`, and `BinaryView` (tables may declare the
    /// wide or view types, and DataFusion may coerce batches to view arrays).
    #[test]
    fn extract_row_reads_all_binary_encodings() {
        let model = binary_body_model();
        let body: &[u8] = &[0xAB, 0xCD, 0xEF];
        let arrays: Vec<(DataType, ArrayRef)> = vec![
            (
                DataType::Binary,
                Arc::new(BinaryArray::from_iter_values([body])),
            ),
            (
                DataType::LargeBinary,
                Arc::new(LargeBinaryArray::from_iter_values([body])),
            ),
            (
                DataType::BinaryView,
                Arc::new(BinaryViewArray::from_iter_values([body])),
            ),
        ];
        for (body_type, array) in arrays {
            let batch = binary_body_batch(body_type.clone(), array);
            let row = extract_row_from_batch(&batch, 0, &model).expect("extract row");
            assert!(
                matches!(&row.values[1], CellValue::Binary(v) if v.as_slice() == body),
                "wrong cell for {body_type:?}: {:?}",
                row.values[1]
            );
        }
    }

    /// A non-binary array for a Binary column is rejected with the column name
    /// and the offending arrow type.
    #[test]
    fn extract_row_rejects_non_binary_array_for_binary_column() {
        let model = binary_body_model();
        let batch = binary_body_batch(
            DataType::Utf8,
            Arc::new(StringArray::from(vec!["not bytes"])),
        );
        let error = extract_row_from_batch(&batch, 0, &model).expect_err("utf8 body must fail");
        let message = error.to_string();
        assert!(
            message.contains("'body'") && message.contains("expected Binary"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn list_extraction_uses_sliced_offsets_and_rejects_only_selected_null_elements() {
        let mut builder = ListBuilder::new(Int64Builder::new());
        builder.values().append_null();
        builder.append(true);
        builder.values().append_value(7);
        builder.values().append_value(-3);
        builder.append(true);
        builder.append(true);
        let array: ArrayRef = Arc::new(builder.finish());
        let error = list_value_at(&array, 0, "items", ListElementKind::Int64).unwrap_err();
        assert!(error.to_string().contains("list elements cannot be NULL"));

        let sliced = array.slice(1, 2);
        let CellValue::List(items) =
            list_value_at(&sliced, 0, "items", ListElementKind::Int64).unwrap()
        else {
            panic!("expected list");
        };
        assert!(matches!(
            items.as_slice(),
            [CellValue::Int64(7), CellValue::Int64(-3)]
        ));
        let CellValue::List(items) =
            list_value_at(&sliced, 1, "items", ListElementKind::Int64).unwrap()
        else {
            panic!("expected empty list");
        };
        assert!(items.is_empty());
    }

    #[test]
    fn row_extraction_checks_column_nullability_before_primitive_access() {
        for nullable in [false, true] {
            let config = KvTableConfig::new(
                0,
                vec![
                    TableColumnConfig::new("id", DataType::UInt64, false),
                    TableColumnConfig::new("value", DataType::Int64, nullable),
                ],
                vec!["id".into()],
                vec![],
            )
            .unwrap();
            let model = TableModel::from_config(&config).unwrap();
            let batch = RecordBatch::try_from_iter(vec![
                ("id", Arc::new(UInt64Array::from(vec![1])) as ArrayRef),
                ("value", Arc::new(Int64Array::from(vec![None])) as ArrayRef),
            ])
            .unwrap();
            let result = extract_row_from_batch(&batch, 0, &model);
            if nullable {
                assert!(matches!(result.unwrap().values[1], CellValue::Null));
            } else {
                assert!(result
                    .unwrap_err()
                    .to_string()
                    .contains("'value' cannot be NULL"));
            }
        }
    }

    #[test]
    fn string_list_aliases_preserve_declared_fields_and_round_trip_through_arrow() {
        for child_type in [DataType::Utf8, DataType::LargeUtf8, DataType::Utf8View] {
            for large_list in [false, true] {
                let child = Arc::new(Field::new("element", child_type.clone(), false));
                let list_type = if large_list {
                    DataType::LargeList(child)
                } else {
                    DataType::List(child)
                };
                let config = KvTableConfig::new(
                    0,
                    vec![
                        TableColumnConfig::new("id", DataType::UInt64, false),
                        TableColumnConfig::new("items", list_type, false),
                    ],
                    vec!["id".into()],
                    vec![],
                )
                .unwrap();
                let model = TableModel::from_config(&config).unwrap();
                let row = KvRow {
                    values: vec![
                        CellValue::UInt64(4),
                        CellValue::List(vec![
                            CellValue::Utf8("é".into()),
                            CellValue::Utf8(String::new()),
                        ]),
                    ],
                };
                let encoded = encode_base_row_value(&row, &model).unwrap();
                let stored = decode_stored_row(&encoded).unwrap();
                let mut builder = make_column_builder(&model, 1);
                append_archived_non_pk_value(&mut builder, stored.values[1].as_ref()).unwrap();
                let array = builder.finish(model.schema.field(1).data_type()).unwrap();
                let batch = RecordBatch::try_new(
                    model.schema.clone(),
                    vec![Arc::new(UInt64Array::from(vec![4])), array],
                )
                .unwrap();
                let recovered = extract_row_from_batch(&batch, 0, &model).unwrap();
                assert_eq!(encode_base_row_value(&recovered, &model).unwrap(), encoded);
            }
        }
    }

    #[tokio::test]
    async fn flush_without_pending_rows_returns_none() {
        let mut writer = BatchWriter::new(StoreClient::new("http://127.0.0.1:1").unprefixed(), &[]);
        assert_eq!(writer.flush().await.unwrap(), None);
    }

    #[tokio::test]
    async fn stage_upload_preserves_entries_for_failed_retry() {
        let writer = BatchWriter::new(StoreClient::new("http://127.0.0.1:1").unprefixed(), &[]);
        let mut prepared = PreparedUpload {
            request_id: 7,
            entries: vec![
                (Bytes::from_static(b"a"), Bytes::from_static(&[1])),
                (Bytes::from_static(b"b"), Bytes::from_static(&[2, 3])),
            ],
        };
        let entries = prepared.entries.clone();
        let mut batch = StoreWriteBatch::new();

        StoreWriteBatchUpload::stage_upload(&writer, &mut prepared, &mut batch)
            .expect("stage upload");

        assert_eq!(batch.len(), 2);
        assert_eq!(prepared.entry_count(), 2);
        assert_eq!(prepared.entries, entries);

        StoreWriteBatchUpload::mark_upload_failed(&writer, prepared, String::new()).await;
        let mut retry = writer.take_failed_prepared().expect("failed batch queued");
        assert_eq!(retry.entry_count(), 2);

        let mut retry_batch = StoreWriteBatch::new();
        StoreWriteBatchUpload::stage_upload(&writer, &mut retry, &mut retry_batch)
            .expect("stage retry");
        assert_eq!(retry_batch.len(), 2);
        assert_eq!(retry.entries, entries);
    }

    /// A Store that counts the Puts it receives and acknowledges each with `sequence_number`,
    /// except that it rejects a Put of more than `max_entries` entries when that limit is set.
    #[derive(Clone)]
    struct AckingStore {
        puts: Arc<AtomicUsize>,
        sequence_number: u64,
        max_entries: Option<usize>,
    }

    impl AckingStore {
        fn new(sequence_number: u64) -> Self {
            Self {
                puts: Arc::new(AtomicUsize::new(0)),
                sequence_number,
                max_entries: None,
            }
        }

        fn store_client(&self) -> StoreClient {
            StoreClient::builder()
                .url("http://acking-store.test")
                .client_transport(self.clone())
                .retry_config(RetryConfig::disabled())
                .build()
                .unwrap()
        }

        fn client(&self) -> PrefixedStoreClient {
            self.store_client().unprefixed()
        }

        fn puts(&self) -> usize {
            self.puts.load(Ordering::SeqCst)
        }

        /// Builds a context over this Store with the table `items (id BIGINT, body TEXT)`.
        fn items_context(
            &self,
            configure: impl FnOnce(SqlContextBuilder) -> SqlContextBuilder,
        ) -> SqlContext {
            let client = self.client();
            let ctx = configure(SqlContext::builder(client.clone())).build();
            ctx.register_schema(items_schema(client, &[])).unwrap();
            ctx
        }
    }

    /// Declares the table `items (id BIGINT, body TEXT)` with one index per name in `indexes`,
    /// each on `id`.
    fn items_schema(client: PrefixedStoreClient, indexes: &[&str]) -> KvSchema {
        KvSchema::new(client)
            .table(
                "items",
                vec![
                    TableColumnConfig::new("id", DataType::Int64, false),
                    TableColumnConfig::new("body", DataType::Utf8, true),
                ],
                vec!["id".into()],
                indexes
                    .iter()
                    .map(|name| IndexSpec::new(*name, vec!["id".into()]).unwrap())
                    .collect(),
            )
            .unwrap()
    }

    fn item(id: i64, body: impl Into<String>) -> Vec<CellValue> {
        vec![CellValue::Int64(id), CellValue::Utf8(body.into())]
    }

    impl connectrpc::client::ClientTransport for AckingStore {
        type ResponseBody = axum::body::Body;
        type Error = connectrpc::ConnectError;

        fn send(
            &self,
            request: axum::http::Request<connectrpc::client::ClientBody>,
        ) -> connectrpc::client::BoxFuture<
            'static,
            Result<axum::http::Response<Self::ResponseBody>, Self::Error>,
        > {
            assert_eq!(request.uri().path(), "/log.ingest.v1.Service/Put");
            self.puts.fetch_add(1, Ordering::SeqCst);
            let response = exoware_sdk::ingest::PutResponse {
                sequence_number: self.sequence_number,
                ..Default::default()
            };
            let max_entries = self.max_entries;
            Box::pin(async move {
                if let Some(max_entries) = max_entries {
                    let body = axum::body::to_bytes(
                        axum::body::Body::new(request.into_body()),
                        usize::MAX,
                    )
                    .await
                    .unwrap();
                    let put = exoware_sdk::ingest::PutRequest::decode_from_slice(&body).unwrap();
                    if put.kvs.len() > max_entries {
                        return Err(connectrpc::ConnectError::invalid_argument(
                            "the Put has too many entries",
                        ));
                    }
                }
                Ok(axum::http::Response::builder()
                    .header("content-type", "application/proto")
                    .body(axum::body::Body::from(response.encode_to_bytes()))
                    .unwrap())
            })
        }
    }

    #[tokio::test]
    async fn insert_past_the_put_entry_limit_stops_reading_and_sends_nothing() {
        let store = AckingStore::new(7);
        let ctx = store.items_context(|builder| builder);

        // `tally` counts the input rows that reach the sink.
        let pulled = Arc::new(AtomicUsize::new(0));
        let tally = pulled.clone();
        ctx.register_udf(create_udf(
            "tally",
            vec![DataType::Int64],
            DataType::Int64,
            Volatility::Volatile,
            Arc::new(move |args: &[ColumnarValue]| {
                if let ColumnarValue::Array(ids) = &args[0] {
                    tally.fetch_add(ids.len(), Ordering::Relaxed);
                }
                Ok(args[0].clone())
            }),
        ));

        // Each row writes one entry, so the input passes the limit two thirds of the way in.
        let rows = MAX_PUT_ENTRIES * 3 / 2;
        let error = ctx
            .sql(&format!(
                "INSERT INTO items SELECT tally(value), 'x' FROM generate_series(1, {rows})"
            ))
            .await
            .unwrap()
            .collect()
            .await
            .expect_err("an INSERT past the entry limit must fail");
        let DataFusionError::External(root) = error.find_root() else {
            panic!("the INSERT must fail with the Store's entry limit: {error}");
        };
        assert_eq!(
            root.downcast_ref::<PutTooLarge>(),
            Some(&PutTooLarge {
                entries: MAX_PUT_ENTRIES + 1,
                max_entries: MAX_PUT_ENTRIES,
            }),
            "{error}"
        );
        assert_eq!(store.puts(), 0, "a rejected INSERT must send no Put");
        assert!(
            pulled.load(Ordering::Relaxed) < rows,
            "the sink must stop reading its input once the limit is passed"
        );

        // A small INSERT still commits in one Put.
        ctx.sql("INSERT INTO items VALUES (1, 'a'), (2, NULL)")
            .await
            .unwrap()
            .collect()
            .await
            .unwrap();
        assert_eq!(store.puts(), 1);
    }

    /// Returns body lengths for eighteen `items` rows that fill one Store write to exactly its
    /// byte limit: the length of the first seventeen bodies, then the length of the last.
    fn bodies_filling_one_put(table: &KvTable) -> (usize, usize) {
        // Bytes that one row adds to the write, computed with the sink's own encoder.
        let row_len = |body_len: usize| {
            let batch = RecordBatch::try_new(
                table.model.schema.clone(),
                vec![
                    Arc::new(Int64Array::from(vec![1])),
                    Arc::new(StringArray::from(vec!["x".repeat(body_len)])),
                ],
            )
            .unwrap();
            let mut staged = StoreWriteBatch::new();
            for (key, value) in
                encode_insert_entries(&batch, &table.model, &table.index_specs).unwrap()
            {
                staged.push(&table.store, &key, value).unwrap();
            }
            staged.encoded_len()
        };

        let body_len = 15 * 1024 * 1024;
        let last_row = MAX_REQUEST_MESSAGE_BYTES - 17 * row_len(body_len);
        let mut last_len = last_row - row_len(0);
        for _ in 0..3 {
            last_len = last_len + last_row - row_len(last_len);
        }
        assert_eq!(
            row_len(last_len),
            last_row,
            "the last body must fill the limit exactly"
        );
        assert_eq!(row_len(last_len + 1), last_row + 1);
        (body_len, last_len)
    }

    #[tokio::test]
    async fn insert_of_exactly_the_put_byte_limit_commits_and_one_byte_more_sends_nothing() {
        let store = AckingStore::new(7);

        // One-row input batches keep the input small while the staged write grows.
        let ctx = store
            .items_context(|builder| builder.with_config(SessionConfig::new().with_batch_size(1)));
        let provider = ctx.table_provider("items").await.unwrap();
        let table = provider.downcast_ref::<KvTable>().unwrap();

        let (body_len, last_len) = bodies_filling_one_put(table);
        for extra in [0, 1] {
            let puts = store.puts();
            let result = ctx
                .sql(&format!(
                    "INSERT INTO items SELECT value, \
                     repeat('x', CASE WHEN value <= 17 THEN {body_len} ELSE {} END) \
                     FROM generate_series(1, 18)",
                    last_len + extra
                ))
                .await
                .unwrap()
                .collect()
                .await;
            if extra == 0 {
                result.expect("an INSERT of exactly the byte limit must commit");
                assert_eq!(store.puts(), puts + 1, "the INSERT must commit in one Put");
            } else {
                let error = result.expect_err("an INSERT one byte past the limit must fail");
                assert!(
                    matches!(error.find_root(), DataFusionError::ResourcesExhausted(_)),
                    "the INSERT must fail with the Store's byte limit: {error}"
                );
                assert_eq!(store.puts(), puts, "a rejected INSERT must send no Put");
            }
        }
    }

    #[tokio::test]
    async fn insert_of_a_value_over_the_store_limit_sends_nothing() {
        let store = AckingStore::new(7);
        let ctx = store.items_context(|builder| builder);

        // The stored row wraps the body, so its value is longer than the limit.
        let error = ctx
            .sql(&format!(
                "INSERT INTO items VALUES (1, repeat('x', {MAX_VALUE_LEN}))"
            ))
            .await
            .unwrap()
            .collect()
            .await
            .expect_err("an INSERT of a value over the Store limit must fail");
        assert!(
            matches!(error.find_root(), DataFusionError::Plan(_)),
            "{error}"
        );
        assert_eq!(store.puts(), 0, "a rejected INSERT must send no Put");
    }

    #[tokio::test]
    async fn insert_of_a_key_over_a_limit_fails_as_the_writer_does() {
        let store = AckingStore::new(7);
        let namespace = StoreKeyPrefix::new(Bytes::from_static(b"ns/")).unwrap();
        let orders = |client: PrefixedStoreClient, indexes: Vec<IndexSpec>| {
            let ctx = SqlContext::new(client.clone());
            let columns = vec![
                TableColumnConfig::new("id", DataType::Utf8, false),
                TableColumnConfig::new("tag", DataType::Utf8, false),
            ];
            let schema = KvSchema::new(client)
                .table("orders", columns, vec!["id".into()], indexes)
                .unwrap();
            ctx.register_schema(schema).unwrap();
            ctx
        };
        let tag_index = || vec![IndexSpec::new("tag_idx", vec!["tag".into()]).unwrap()];

        for (name, ctx, id_len) in [
            // The primary key alone is longer than a Store key.
            ("primary key", orders(store.client(), vec![]), 300),
            // The base key fits, and the index key that appends it to the tag does not.
            ("index key", orders(store.client(), tag_index()), 251),
            // The base key fits a Store key but not the keys the namespace leaves.
            (
                "namespace",
                orders(store.store_client().prefixed(namespace), vec![]),
                251,
            ),
        ] {
            let error = ctx
                .sql(&format!(
                    "INSERT INTO orders VALUES (repeat('i', {id_len}), 't')"
                ))
                .await
                .unwrap()
                .collect()
                .await
                .expect_err("an INSERT of a key over a limit must fail");
            assert!(
                matches!(error.find_root(), DataFusionError::Plan(_)),
                "{name}: {error}"
            );
            assert_eq!(store.puts(), 0, "a rejected INSERT must send no Put");
        }
    }

    #[tokio::test]
    async fn writer_rejects_a_value_over_the_store_limit_and_uploads_later_rows() {
        let (_task, url) = exoware_simulator::open_temp()
            .await
            .expect("the simulator must start");
        let client = StoreClient::new(&url).unprefixed();
        let mut writer = items_schema(client.clone(), &[]).batch_writer();
        let ctx = SqlContext::new(client.clone());
        ctx.register_schema(items_schema(client, &[])).unwrap();

        // The stored row wraps the body, so its value is longer than the limit.
        let error = writer
            .insert("items", item(1, "x".repeat(MAX_VALUE_LEN)))
            .map(|_| ())
            .expect_err("a value over the Store limit must be rejected");
        assert!(matches!(error, DataFusionError::Plan(_)), "{error}");
        assert_eq!(writer.pending_entry_count(), 0);

        writer.insert("items", item(2, "b")).unwrap();
        writer
            .flush()
            .await
            .expect("a row inserted after a rejected row must upload");
        let batches = ctx
            .sql("SELECT id FROM items")
            .await
            .unwrap()
            .collect()
            .await
            .unwrap();
        let ids: Vec<i64> = batches
            .iter()
            .flat_map(|batch| {
                batch
                    .column(0)
                    .as_primitive::<Int64Type>()
                    .values()
                    .to_vec()
            })
            .collect();
        assert_eq!(ids, [2]);
    }

    #[tokio::test]
    async fn writer_holds_rows_up_to_the_put_entry_limit_and_rejects_the_next_until_flush() {
        let store = AckingStore::new(7);

        // Each row writes a base entry and two index entries, so the pending rows stop two
        // entries short of the limit.
        let mut writer = items_schema(store.client(), &["first", "second"]).batch_writer();
        let rows = MAX_PUT_ENTRIES / 3;
        for id in 0..rows {
            writer.insert("items", item(id as i64, "")).unwrap();
        }
        assert_eq!(writer.pending_entry_count(), MAX_PUT_ENTRIES - 2);

        // The next row is rejected whole and leaves the pending rows as they were.
        let error = writer
            .insert("items", item(rows as i64, ""))
            .map(|_| ())
            .expect_err("a row past the entry limit must be rejected");
        let DataFusionError::External(root) = &error else {
            panic!("the row must fail with the Store's entry limit: {error}");
        };
        assert_eq!(
            root.downcast_ref::<PutTooLarge>(),
            Some(&PutTooLarge {
                entries: MAX_PUT_ENTRIES + 1,
                max_entries: MAX_PUT_ENTRIES,
            }),
            "{error}"
        );
        assert_eq!(writer.pending_entry_count(), MAX_PUT_ENTRIES - 2);

        assert_eq!(writer.flush().await.unwrap(), Some(7));
        assert_eq!(store.puts(), 1, "the pending rows must commit in one Put");
        writer.insert("items", item(rows as i64, "")).unwrap();
        assert_eq!(writer.pending_entry_count(), 3);
    }

    #[tokio::test]
    async fn writer_holds_exactly_the_put_byte_limit_until_its_pending_rows_are_flushed() {
        let store = AckingStore::new(7);
        let ctx = store.items_context(|builder| builder);
        let provider = ctx.table_provider("items").await.unwrap();
        let (body_len, last_len) =
            bodies_filling_one_put(provider.downcast_ref::<KvTable>().unwrap());

        // An earlier batch whose upload failed stays first in line for the next flush.
        let mut writer = items_schema(store.client(), &[]).batch_writer();
        writer.insert("items", item(0, "")).unwrap();
        let failed = writer.prepare_upload().unwrap().expect("the first row");
        StoreWriteBatchUpload::mark_upload_failed(&writer, failed, String::new()).await;

        for id in 1..=17 {
            writer
                .insert("items", item(id, "x".repeat(body_len)))
                .unwrap();
        }
        let error = writer
            .insert("items", item(18, "x".repeat(last_len + 1)))
            .map(|_| ())
            .expect_err("a row one byte past the limit must be rejected");
        assert!(
            matches!(error, DataFusionError::ResourcesExhausted(_)),
            "the row must fail with the Store's byte limit: {error}"
        );
        assert_eq!(writer.pending_entry_count(), 18);

        writer
            .insert("items", item(18, "x".repeat(last_len)))
            .unwrap();

        // The first flush retries the failed batch alone, so the pending rows are still full.
        assert_eq!(writer.flush().await.unwrap(), Some(7));
        assert_eq!(writer.pending_entry_count(), 18);
        writer
            .insert("items", item(19, ""))
            .map(|_| ())
            .expect_err("the pending rows must still be full");

        assert_eq!(writer.flush().await.unwrap(), Some(7));
        assert_eq!(store.puts(), 2, "the pending rows must commit in one Put");
        writer.insert("items", item(19, "")).unwrap();
    }

    #[tokio::test]
    async fn a_batch_the_store_always_rejects_is_retried_until_the_caller_discards_it() {
        // This Store accepts fewer entries in one Put than the writer allows.
        let store = AckingStore {
            max_entries: Some(1),
            ..AckingStore::new(7)
        };
        let mut writer = items_schema(store.client(), &[]).batch_writer();
        writer.insert("items", item(1, "a")).unwrap();
        writer.insert("items", item(2, "b")).unwrap();
        writer
            .flush()
            .await
            .expect_err("the Store must reject two entries");

        // The rejected batch is retried ahead of the later row and fails again.
        writer.insert("items", item(3, "c")).unwrap();
        writer
            .flush()
            .await
            .expect_err("the retry must be rejected");
        assert_eq!(store.puts(), 2);
        assert_eq!(writer.pending_entry_count(), 3);

        let rejected = writer
            .prepare_upload()
            .unwrap()
            .expect("the rejected batch");
        assert_eq!((rejected.request_id(), rejected.entry_count()), (0, 2));
        drop(rejected);
        assert_eq!(writer.pending_entry_count(), 1);
        assert_eq!(writer.flush().await.unwrap(), Some(7));
        assert_eq!(writer.pending_entry_count(), 0);
    }

    #[tokio::test]
    async fn staged_entries_commit_before_a_write_would_pass_a_limit() {
        let store = AckingStore::new(7);
        let client = store.client();
        let key = |id: u8| Key::from(vec![b'k', id]);

        // Seventeen 15 MiB values fit one write, and the eighteenth would pass its byte limit.
        let value = Bytes::from(vec![0; 15 * 1024 * 1024]);
        let mut staged = StoreWriteBatch::new();
        for id in 0..18 {
            stage_ingest_entry(&client, &mut staged, &key(id), value.clone())
                .await
                .unwrap();
        }
        assert_eq!((store.puts(), staged.len()), (1, 1));

        // A value of exactly the 33,554,432-byte value limit is staged.
        stage_ingest_entry(
            &client,
            &mut staged,
            &key(18),
            Bytes::from(vec![0; 33_554_432]),
        )
        .await
        .expect("a value of exactly the Store limit must be staged");
        assert_eq!((store.puts(), staged.len()), (1, 2));

        // A value one byte over the value limit fits no write. It names the limit and changes
        // nothing.
        let error = stage_ingest_entry(
            &client,
            &mut staged,
            &key(19),
            Bytes::from(vec![0; 33_554_433]),
        )
        .await
        .expect_err("a value over the Store limit must be rejected");
        assert!(
            matches!(&error, DataFusionError::Plan(message) if message.contains("limit of one Store value")),
            "{error}"
        );
        assert_eq!((store.puts(), staged.len()), (1, 2));

        // A flush sends what is staged, and an empty batch sends nothing.
        for _ in 0..2 {
            flush_ingest_batch(&client, &mut staged).await.unwrap();
            assert_eq!((store.puts(), staged.len()), (2, 0));
        }
    }

    #[tokio::test]
    async fn insert_records_its_commit_as_an_observation() {
        // Zero is a real commit sequence and is recorded like any other.
        for sequence_number in [0, 11] {
            let store = AckingStore::new(sequence_number);
            let observed_after = async |ctx: &SqlContext, sql: &str| {
                ctx.sql(sql).await.unwrap().collect().await.unwrap();
                let session = ctx.read_session();
                (session.evaluated_sequence(), session.min_sequence_number())
            };

            // A monotonic session requires the commit for later reads.
            let ctx = store.items_context(|builder| builder);
            assert_eq!(
                observed_after(&ctx, "INSERT INTO items VALUES (1, 'a')").await,
                (Some(sequence_number), Some(sequence_number))
            );

            // A fixed session reports the commit and keeps its floor.
            let fixed = ReadSession::fixed(store.client(), Some(5));
            let ctx = store.items_context(|builder| builder.with_read_session(fixed));
            assert_eq!(
                observed_after(&ctx, "INSERT INTO items VALUES (2, 'b')").await,
                (Some(sequence_number), Some(5))
            );

            // An INSERT that writes no rows sends nothing and records nothing.
            let ctx = store.items_context(|builder| builder);
            assert_eq!(
                observed_after(&ctx, "INSERT INTO items SELECT 3, 'c' WHERE false").await,
                (None, None)
            );
            assert_eq!(store.puts(), 2);

            // A DataFusion context without a read session still commits.
            let plain = DataFusionContext::new();
            plain
                .register_table("items", ctx.table_provider("items").await.unwrap())
                .unwrap();
            plain
                .sql("INSERT INTO items VALUES (4, 'd')")
                .await
                .unwrap()
                .collect()
                .await
                .unwrap();
            assert_eq!(store.puts(), 3);
        }
    }

    /// Pins the bytes `encode_insert_entries` writes for base rows and for
    /// lexicographic, z-order and primary-key-led indexes, across every key
    /// kind, string escapes, nulls and covered columns.
    #[test]
    fn insert_entries_match_golden_bytes() {
        use datafusion::arrow::{
            array::{
                BooleanArray, Date32Array, Date64Array, Decimal128Array, Decimal256Array,
                FixedSizeBinaryArray, Float64Array, TimestampMicrosecondArray,
            },
            datatypes::TimeUnit,
        };

        let list_type = DataType::List(Arc::new(Field::new("item", DataType::Int64, true)));
        let config = KvTableConfig::new(
            3,
            vec![
                TableColumnConfig::new("id", DataType::Utf8, false),
                TableColumnConfig::new("seq", DataType::Int64, false),
                TableColumnConfig::new("status", DataType::Utf8, false),
                TableColumnConfig::new("amount", DataType::Float64, false),
                TableColumnConfig::new("flag", DataType::Boolean, false),
                TableColumnConfig::new("day", DataType::Date32, false),
                TableColumnConfig::new("at", DataType::Date64, false),
                TableColumnConfig::new(
                    "ts",
                    DataType::Timestamp(TimeUnit::Microsecond, None),
                    false,
                ),
                TableColumnConfig::new("price", DataType::Decimal128(20, 2), false),
                TableColumnConfig::new("big", DataType::Decimal256(40, 0), false),
                TableColumnConfig::new("tag", DataType::FixedSizeBinary(2), false),
                TableColumnConfig::new("qty", DataType::UInt64, false),
                TableColumnConfig::new("note", DataType::Utf8, true),
                TableColumnConfig::new("body", DataType::Binary, true),
                TableColumnConfig::new("scores", list_type, true),
            ],
            vec!["id".into(), "seq".into()],
            vec![
                IndexSpec::lexicographic(
                    "wide",
                    [
                        "status", "flag", "day", "at", "ts", "price", "big", "tag", "qty", "amount",
                    ]
                    .map(String::from)
                    .to_vec(),
                )
                .unwrap()
                .with_cover_columns(vec![
                    "note".into(),
                    "body".into(),
                    "scores".into(),
                ]),
                IndexSpec::z_order("z", vec!["qty".into(), "day".into()]).unwrap(),
                IndexSpec::lexicographic("by_seq", vec!["seq".into()])
                    .unwrap()
                    .with_cover_columns(vec!["note".into()]),
            ],
        )
        .unwrap();
        let model = TableModel::from_config(&config).unwrap();
        let specs = model.resolve_index_specs(&config.index_specs).unwrap();

        let mut scores = ListBuilder::new(Int64Builder::new());
        scores.values().append_value(1);
        scores.values().append_value(-2);
        scores.append(true);
        scores.append(false);
        let arrays: Vec<ArrayRef> = vec![
            Arc::new(StringArray::from(vec!["a\0b\u{1}é", ""])),
            Arc::new(Int64Array::from(vec![-5, i64::MAX])),
            Arc::new(StringArray::from(vec!["open", ""])),
            Arc::new(Float64Array::from(vec![-1.5, 0.0])),
            Arc::new(BooleanArray::from(vec![true, false])),
            Arc::new(Date32Array::from(vec![-3, 0])),
            Arc::new(Date64Array::from(vec![1_700_000_000_000, 0])),
            Arc::new(TimestampMicrosecondArray::from(vec![-1, 42])),
            Arc::new(
                Decimal128Array::from(vec![-12345, 0])
                    .with_precision_and_scale(20, 2)
                    .unwrap(),
            ),
            Arc::new(
                Decimal256Array::from(vec![i256::from_i128(-7), i256::from_i128(1)])
                    .with_precision_and_scale(40, 0)
                    .unwrap(),
            ),
            Arc::new(
                FixedSizeBinaryArray::try_from_iter([[0xFF, 0x00], [1, 2]].into_iter()).unwrap(),
            ),
            Arc::new(UInt64Array::from(vec![u64::MAX, 0])),
            Arc::new(StringArray::from(vec![Some("hi\u{ff}"), None])),
            Arc::new(BinaryArray::from(vec![Some(&[0, 1, 0xFF][..]), None])),
            Arc::new(scores.finish()),
        ];
        let batch = RecordBatch::try_new(model.schema.clone(), arrays).unwrap();

        let actual: Vec<String> = encode_insert_entries(&batch, &model, &specs)
            .unwrap()
            .into_iter()
            .map(|(key, value)| format!("{} {}", hex::encode(key), hex::encode(value)))
            .collect();
        assert_eq!(actual, GOLDEN_INSERT_ENTRIES);
    }

    /// Entries for `insert_entries_match_golden_bytes`, one `key value` hex
    /// pair per line: each row's base entry, then its `wide`, `z` and `by_seq`
    /// index entries.
    const GOLDEN_INSERT_ENTRIES: &[&str] = &[
        "30610100620101c3a9007ffffffffffffffb 0f00000104046f70656e0102bff80000000000000103010100fffffffffffffffd01000000018bcfe568000100ffffffffffffffff010510c7cfffffffffffffffffffffffffffff010520f9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff010502ff000101ffffffffffffffff0104046869c3bf0105030001ff01060200000000000000000100fffffffffffffffe",
        "316f70656e00017ffffffd8000018bcfe568007fffffffffffffff7fffffffffffffffffffffffffffcfc77ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff9ff00ffffffffffffffff4007ffffffffffff610100620101c3a9007ffffffffffffffb 0f00000104046f70656e0102bff80000000000000103010100fffffffffffffffd01000000018bcfe568000100ffffffffffffffff010510c7cfffffffffffffffffffffffffffff010520f9ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff010502ff000101ffffffffffffffff0104046869c3bf0105030001ff01060200000000000000000100fffffffffffffffe",
        "32bffffffffffffffbffffffff610100620101c3a9007ffffffffffffffb 0f00000000000100fffffffffffffffd00000000000101ffffffffffffffff000000",
        "337ffffffffffffffb610100620101c3a9007ffffffffffffffb 0f0000000000000000000000000104046869c3bf0000",
        "3000ffffffffffffffff 0f00000104000102000000000000000001030001000000000000000000010000000000000000000100000000000000002a010510000000000000000000000000000000000105200100000000000000000000000000000000000000000000000000000000000000010502010201010000000000000000000000",
        "310000800000008000000000000000800000000000002a80000000000000000000000000000000800000000000000000000000000000000000000000000000000000000000000101020000000000000000800000000000000000ffffffffffffffff 0f00000104000102000000000000000001030001000000000000000000010000000000000000000100000000000000002a010510000000000000000000000000000000000105200100000000000000000000000000000000000000000000000000000000000000010502010201010000000000000000000000",
        "3240000000000000000000000000ffffffffffffffff 0f000000000001000000000000000000000000000001010000000000000000000000",
        "33ffffffffffffffff00ffffffffffffffff 0f000000000000000000000000000000",
    ];
}
