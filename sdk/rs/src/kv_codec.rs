use crate::keys::{read_bit_be, write_bit_be, Key};
use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{
    Buf, Copying, EncodeSize, Error as CodecError, FixedSize, RangeCfg, Read, ReadExt, Write,
};
use std::cmp::Ordering;

/// Maximum list nesting accepted by the stored-value decoder.
const MAX_STORED_LIST_DEPTH: usize = 8;

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Utf8(pub String);

impl std::ops::Deref for Utf8 {
    type Target = str;
    fn deref(&self) -> &str {
        &self.0
    }
}

impl PartialEq<str> for Utf8 {
    fn eq(&self, other: &str) -> bool {
        self.0 == other
    }
}

impl PartialEq<&str> for Utf8 {
    fn eq(&self, other: &&str) -> bool {
        self.0 == *other
    }
}

impl PartialEq<String> for Utf8 {
    fn eq(&self, other: &String) -> bool {
        self.0 == *other
    }
}

impl std::fmt::Display for Utf8 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl From<String> for Utf8 {
    fn from(s: String) -> Self {
        Self(s)
    }
}

impl From<&str> for Utf8 {
    fn from(s: &str) -> Self {
        Self(s.to_string())
    }
}

impl From<Utf8> for String {
    fn from(s: Utf8) -> Self {
        s.0
    }
}

impl Write for Utf8 {
    fn write(&self, buf: &mut impl BufMut) {
        self.0.as_bytes().write(buf);
    }
}

impl EncodeSize for Utf8 {
    fn encode_size(&self) -> usize {
        self.0.as_bytes().encode_size()
    }
}

impl Read for Utf8 {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let range: RangeCfg<usize> = (..).into();
        let bytes = Vec::<u8>::read_cfg(buf, &(range, ()))?;
        let s =
            String::from_utf8(bytes).map_err(|_| CodecError::Invalid("Utf8", "invalid utf8"))?;
        Ok(Self(s))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KvFieldKind {
    Int64,
    UInt64,
    Float64,
    Boolean,
    Utf8,
    Date32,
    Date64,
    Timestamp,
    Decimal128,
    Decimal256,
    FixedSizeBinary(u8),
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KvFieldRef {
    Key {
        byte_offset: u16,
        kind: KvFieldKind,
    },
    ZOrderKey {
        bit_offset: u16,
        field_position: u8,
        field_widths: Vec<u8>,
        kind: KvFieldKind,
    },
    Value {
        index: u16,
        kind: KvFieldKind,
        nullable: bool,
    },
}

#[derive(Clone, Debug, PartialEq)]
pub enum KvExpr {
    Field(KvFieldRef),
    Literal(KvReducedValue),
    Add(Box<Self>, Box<Self>),
    Sub(Box<Self>, Box<Self>),
    Mul(Box<Self>, Box<Self>),
    Div(Box<Self>, Box<Self>),
    Lower(Box<Self>),
    DateTruncDay(Box<Self>),
    CastFloat64(Box<Self>),
}

#[derive(Clone, Debug, PartialEq)]
pub enum KvPredicateConstraint {
    StringEq(String),
    BoolEq(bool),
    FixedSizeBinaryEq(Bytes),
    IntRange {
        min: Option<i64>,
        max: Option<i64>,
    },
    UInt64Range {
        min: Option<u64>,
        max: Option<u64>,
    },
    FloatRange {
        min: Option<(f64, bool)>,
        max: Option<(f64, bool)>,
    },
    Decimal128Range {
        min: Option<i128>,
        max: Option<i128>,
    },
    Decimal256Range {
        min: Option<[u8; 32]>,
        max: Option<[u8; 32]>,
    },
    IsNull,
    IsNotNull,
    StringIn(Vec<String>),
    IntIn(Vec<i64>),
    UInt64In(Vec<u64>),
    FixedSizeBinaryIn(Vec<Bytes>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct KvPredicateCheck {
    pub field: KvFieldRef,
    pub constraint: KvPredicateConstraint,
}

#[derive(Clone, Debug, PartialEq)]
pub struct KvPredicate {
    pub checks: Vec<KvPredicateCheck>,
    pub contradiction: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub enum KvReducedValue {
    Int64(i64),
    UInt64(u64),
    Float64(f64),
    Boolean(bool),
    Utf8(String),
    Date32(i32),
    Date64(i64),
    Timestamp(i64),
    Decimal128(i128),
    Decimal256([u8; 32]),
    FixedSizeBinary(Bytes),
}

/// A value in a stored row. Decoding rejects lists nested more than eight levels deep.
#[derive(Debug, Clone)]
pub enum StoredValue {
    Int64(i64),
    UInt64(u64),
    Float64(f64),
    Boolean(bool),
    Utf8(String),
    Bytes(Vec<u8>),
    List(Vec<Self>),
}

impl Write for StoredValue {
    fn write(&self, buf: &mut impl BufMut) {
        match self {
            Self::Int64(v) => {
                0u8.write(buf);
                v.write(buf);
            }
            Self::UInt64(v) => {
                1u8.write(buf);
                v.write(buf);
            }
            Self::Float64(v) => {
                2u8.write(buf);
                v.write(buf);
            }
            Self::Boolean(v) => {
                3u8.write(buf);
                v.write(buf);
            }
            Self::Utf8(v) => {
                4u8.write(buf);
                v.as_bytes().write(buf);
            }
            Self::Bytes(v) => {
                5u8.write(buf);
                v.as_slice().write(buf);
            }
            Self::List(items) => {
                6u8.write(buf);
                items.as_slice().write(buf);
            }
        }
    }
}

impl EncodeSize for StoredValue {
    fn encode_size(&self) -> usize {
        1 + match self {
            Self::Int64(_) => i64::SIZE,
            Self::UInt64(_) => u64::SIZE,
            Self::Float64(_) => f64::SIZE,
            Self::Boolean(_) => bool::SIZE,
            Self::Utf8(v) => v.as_bytes().encode_size(),
            Self::Bytes(v) => v.as_slice().encode_size(),
            Self::List(items) => items.as_slice().encode_size(),
        }
    }
}

impl Read for StoredValue {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        Self::read_with_depth(buf, 0)
    }
}

impl StoredValue {
    fn read_with_depth(buf: &mut impl Buf, depth: usize) -> Result<Self, CodecError> {
        let range: RangeCfg<usize> = (..).into();
        match u8::read(buf)? {
            0 => Ok(Self::Int64(i64::read(buf)?)),
            1 => Ok(Self::UInt64(u64::read(buf)?)),
            2 => Ok(Self::Float64(f64::read(buf)?)),
            3 => Ok(Self::Boolean(bool::read(buf)?)),
            4 => Ok(Self::Utf8(Utf8::read(buf)?.0)),
            5 => {
                let bytes = Vec::<u8>::read_cfg(buf, &(range, ()))?;
                Ok(Self::Bytes(bytes))
            }
            6 => {
                if depth == MAX_STORED_LIST_DEPTH {
                    return Err(CodecError::Invalid(
                        "StoredValue",
                        "list nesting exceeds limit",
                    ));
                }
                let len = usize::read_cfg(buf, &range)?;
                let mut items = Vec::new();
                for _ in 0..len {
                    items.push(Self::read_with_depth(buf, depth + 1)?);
                }
                Ok(Self::List(items))
            }
            v => Err(CodecError::InvalidEnum(v)),
        }
    }
}

#[derive(Debug, Clone)]
pub struct StoredRow {
    pub values: Vec<Option<StoredValue>>,
}

impl Write for StoredRow {
    fn write(&self, buf: &mut impl BufMut) {
        self.values.as_slice().write(buf);
    }
}

impl EncodeSize for StoredRow {
    fn encode_size(&self) -> usize {
        self.values.as_slice().encode_size()
    }
}

impl Read for StoredRow {
    type Cfg = ();
    fn read_cfg(buf: &mut impl Buf, _: &()) -> Result<Self, CodecError> {
        let range: RangeCfg<usize> = (..).into();
        let values = Vec::<Option<StoredValue>>::read_cfg(buf, &(range, ()))?;
        Ok(Self { values })
    }
}

impl StoredRow {
    /// Encodes the row with each slot whose `keep` entry is false written as null. The
    /// layout is the same as `encode`, so `decode_stored_row` reads it back. Panics if
    /// `keep` and `values` differ in length.
    pub fn encode_masked(&self, keep: &[bool]) -> Bytes {
        assert_eq!(self.values.len(), keep.len());
        let slots = self
            .values
            .iter()
            .zip(keep)
            .map(|(value, &keep)| if keep { value } else { &None });
        let size = self.values.len().encode_size()
            + slots.clone().map(EncodeSize::encode_size).sum::<usize>();
        let mut buf = BytesMut::with_capacity(size);
        self.values.len().write(&mut buf);
        for slot in slots {
            slot.write(&mut buf);
        }
        buf.freeze()
    }
}

pub fn decode_stored_row(value: &[u8]) -> Result<StoredRow, CodecError> {
    StoredRow::read_cfg(&mut Copying(value), &())
}

/// Read a typed field. Key fields do not require a decoded stored row.
pub fn extract_field(
    key: &Key,
    archived: Option<&StoredRow>,
    field: &KvFieldRef,
) -> Result<Option<KvReducedValue>, String> {
    match field {
        KvFieldRef::Key { byte_offset, kind } => {
            extract_key_field(key, usize::from(*byte_offset), *kind)
                .map(Some)
                .ok_or_else(|| "invalid key field".to_string())
        }
        KvFieldRef::ZOrderKey {
            bit_offset,
            field_position,
            field_widths,
            kind,
        } => extract_zorder_key_field(
            key,
            usize::from(*bit_offset),
            usize::from(*field_position),
            field_widths,
            *kind,
        )
        .map(Some)
        .ok_or_else(|| "invalid z-order key field".to_string()),
        KvFieldRef::Value {
            index,
            kind,
            nullable,
        } => extract_stored_field(
            archived.ok_or_else(|| "value field requires stored row".to_string())?,
            usize::from(*index),
            *kind,
            *nullable,
        ),
    }
}

pub fn predicate_needs_value(predicate: &KvPredicate) -> bool {
    predicate
        .checks
        .iter()
        .any(|check| matches!(check.field, KvFieldRef::Value { .. }))
}

pub fn eval_predicate(
    key: &Key,
    archived: Option<&StoredRow>,
    predicate: &KvPredicate,
) -> Result<bool, String> {
    if predicate.contradiction {
        return Ok(false);
    }
    for check in &predicate.checks {
        let value = extract_field(key, archived, &check.field)?;
        if !matches_predicate_constraint(value.as_ref(), &check.constraint) {
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn interleave_ordered_key_fields(fields: &[Vec<u8>]) -> Vec<u8> {
    let total_bits = fields.iter().map(|field| field.len() * 8).sum::<usize>();
    let mut out = vec![0u8; total_bits.div_ceil(8)];
    let max_bits = fields
        .iter()
        .map(|field| field.len() * 8)
        .max()
        .unwrap_or(0);
    let mut out_bit = 0usize;
    for bit_idx in 0..max_bits {
        for field in fields {
            if bit_idx < field.len() * 8 {
                if read_bit_be(field, bit_idx) {
                    write_bit_be(&mut out, out_bit, true);
                }
                out_bit += 1;
            }
        }
    }
    out
}

fn zorder_bit_len(field_widths: &[u8]) -> Option<usize> {
    field_widths
        .iter()
        .try_fold(0usize, |len, &width| len.checked_add(usize::from(width)))?
        .checked_mul(8)
}

fn active_field_count(widths: &[u8], byte: usize) -> usize {
    widths
        .iter()
        .filter(|&&width| usize::from(width) > byte)
        .count()
}

// Widths are whole bytes. For the eight bit planes of a given byte, the same
// fields contribute in the same order, so successive bits have a fixed stride.
fn read_zorder_byte(key: &[u8], first_bit: usize, stride: usize) -> u8 {
    let mut value = 0;
    for bit in 0..8 {
        value = (value << 1) | u8::from(read_bit_be(key, first_bit + bit * stride));
    }
    value
}

/// Unpacks every field from an interleaved tuple. The input must contain exactly
/// the number of bytes declared by `field_widths`.
pub fn deinterleave_ordered_key_fields(
    interleaved: &[u8],
    field_widths: &[u8],
) -> Option<Vec<Vec<u8>>> {
    if zorder_bit_len(field_widths)? / 8 != interleaved.len() {
        return None;
    }
    let max_bits = field_widths
        .iter()
        .map(|width| usize::from(*width) * 8)
        .max()
        .unwrap_or(0);
    let mut out = field_widths
        .iter()
        .map(|width| vec![0u8; usize::from(*width)])
        .collect::<Vec<_>>();
    let mut in_bit = 0usize;
    for bit_idx in 0..max_bits {
        for field in &mut out {
            if bit_idx < field.len() * 8 {
                let bit = read_bit_be(interleaved, in_bit);
                write_bit_be(field, bit_idx, bit);
                in_bit += 1;
            }
        }
    }
    Some(out)
}

pub fn extract_key_field(
    key: &Key,
    byte_offset: usize,
    kind: KvFieldKind,
) -> Option<KvReducedValue> {
    let width = key_field_width(kind);
    let end = byte_offset.checked_add(width)?;
    let bytes = key.get(byte_offset..end)?;
    decode_ordered_key_field_bytes(bytes, kind)
}

/// Reads one field from an interleaved tuple starting at `bit_offset` in the key.
/// The complete tuple must fit in the key. Additional bits may follow it.
pub fn extract_zorder_key_field(
    key: &Key,
    bit_offset: usize,
    field_position: usize,
    field_widths: &[u8],
    kind: KvFieldKind,
) -> Option<KvReducedValue> {
    let width = usize::from(*field_widths.get(field_position)?);
    let end_bit = bit_offset.checked_add(zorder_bit_len(field_widths)?)?;
    if end_bit.div_ceil(8) > key.len() {
        return None;
    }

    let mut scratch = [0; u8::MAX as usize];
    let bytes = &mut scratch[..width];
    let (preceding, remaining) = field_widths.split_at(field_position);
    let mut plane_start = bit_offset;
    for (byte, output) in bytes.iter_mut().enumerate() {
        let rank = active_field_count(preceding, byte);
        let stride = rank + active_field_count(remaining, byte);
        *output = read_zorder_byte(key, plane_start + rank, stride);
        plane_start += 8 * stride;
    }
    decode_ordered_key_field_bytes(bytes, kind)
}

pub fn extract_stored_field(
    archived: &StoredRow,
    index: usize,
    kind: KvFieldKind,
    nullable: bool,
) -> Result<Option<KvReducedValue>, String> {
    let stored_opt = archived
        .values
        .get(index)
        .ok_or_else(|| "stored row index out of bounds".to_string())?
        .as_ref();
    let Some(stored) = stored_opt else {
        if nullable {
            return Ok(None);
        }
        return Err("non-nullable field stored as null".to_string());
    };

    let value = match (kind, stored) {
        (KvFieldKind::Int64, StoredValue::Int64(v)) => KvReducedValue::Int64(*v),
        (KvFieldKind::UInt64, StoredValue::UInt64(v)) => KvReducedValue::UInt64(*v),
        (KvFieldKind::Float64, StoredValue::Float64(v)) => KvReducedValue::Float64(*v),
        (KvFieldKind::Float64, StoredValue::Int64(v)) => KvReducedValue::Float64(*v as f64),
        (KvFieldKind::Boolean, StoredValue::Boolean(v)) => KvReducedValue::Boolean(*v),
        (KvFieldKind::Utf8, StoredValue::Utf8(v)) => KvReducedValue::Utf8(v.as_str().to_string()),
        (KvFieldKind::Date32, StoredValue::Int64(v)) => KvReducedValue::Date32(*v as i32),
        (KvFieldKind::Date64, StoredValue::Int64(v)) => KvReducedValue::Date64(*v),
        (KvFieldKind::Timestamp, StoredValue::Int64(v)) => KvReducedValue::Timestamp(*v),
        (KvFieldKind::Decimal128, StoredValue::Bytes(bytes)) => {
            let raw: [u8; 16] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| "invalid Decimal128 byte width".to_string())?;
            KvReducedValue::Decimal128(i128::from_le_bytes(raw))
        }
        (KvFieldKind::Decimal256, StoredValue::Bytes(bytes)) => {
            let raw: [u8; 32] = bytes
                .as_slice()
                .try_into()
                .map_err(|_| "invalid Decimal256 byte width".to_string())?;
            KvReducedValue::Decimal256(raw)
        }
        (KvFieldKind::FixedSizeBinary(width), StoredValue::Bytes(bytes)) => {
            if bytes.as_slice().len() != usize::from(width) {
                return Err("invalid FixedSizeBinary byte width".to_string());
            }
            KvReducedValue::FixedSizeBinary(Bytes::copy_from_slice(bytes))
        }
        _ => return Err("stored field type mismatch".to_string()),
    };
    Ok(Some(value))
}

fn key_field_width(kind: KvFieldKind) -> usize {
    match kind {
        KvFieldKind::Int64
        | KvFieldKind::UInt64
        | KvFieldKind::Float64
        | KvFieldKind::Date64
        | KvFieldKind::Timestamp => 8,
        KvFieldKind::Boolean => 1,
        KvFieldKind::Utf8 => 16,
        KvFieldKind::Date32 => 4,
        KvFieldKind::Decimal128 => 16,
        KvFieldKind::Decimal256 => 32,
        KvFieldKind::FixedSizeBinary(width) => usize::from(width),
    }
}

fn decode_ordered_key_field_bytes(bytes: &[u8], kind: KvFieldKind) -> Option<KvReducedValue> {
    Some(match kind {
        KvFieldKind::Int64 => {
            let raw = bytes.try_into().ok()?;
            KvReducedValue::Int64(decode_i64_ordered(raw))
        }
        KvFieldKind::UInt64 => {
            let raw = bytes.try_into().ok()?;
            KvReducedValue::UInt64(u64::from_be_bytes(raw))
        }
        KvFieldKind::Float64 => {
            let raw = bytes.try_into().ok()?;
            KvReducedValue::Float64(decode_f64_ordered(raw))
        }
        KvFieldKind::Boolean => KvReducedValue::Boolean(*bytes.first()? != 0),
        KvFieldKind::Utf8 => KvReducedValue::Utf8(decode_fixed_text(bytes)?),
        KvFieldKind::Date32 => {
            let raw = bytes.try_into().ok()?;
            KvReducedValue::Date32(decode_i32_ordered(raw))
        }
        KvFieldKind::Date64 => {
            let raw = bytes.try_into().ok()?;
            KvReducedValue::Date64(decode_i64_ordered(raw))
        }
        KvFieldKind::Timestamp => {
            let raw = bytes.try_into().ok()?;
            KvReducedValue::Timestamp(decode_i64_ordered(raw))
        }
        KvFieldKind::Decimal128 => {
            let raw = bytes.try_into().ok()?;
            KvReducedValue::Decimal128(decode_i128_ordered(raw))
        }
        KvFieldKind::Decimal256 => {
            let raw = bytes.try_into().ok()?;
            KvReducedValue::Decimal256(decode_i256_ordered(raw))
        }
        KvFieldKind::FixedSizeBinary(width) => {
            if bytes.len() != usize::from(width) {
                return None;
            }
            KvReducedValue::FixedSizeBinary(Bytes::copy_from_slice(bytes))
        }
    })
}

fn matches_predicate_constraint(
    value: Option<&KvReducedValue>,
    constraint: &KvPredicateConstraint,
) -> bool {
    match (value, constraint) {
        (None, KvPredicateConstraint::IsNull) => return true,
        (None, KvPredicateConstraint::IsNotNull) => return false,
        (Some(_), KvPredicateConstraint::IsNull) => return false,
        (Some(_), KvPredicateConstraint::IsNotNull) => return true,
        (None, _) => return false,
        _ => {}
    }
    let value = value.expect("checked above");
    match (value, constraint) {
        (KvReducedValue::Utf8(v), KvPredicateConstraint::StringEq(expected)) => v == expected,
        (KvReducedValue::Boolean(v), KvPredicateConstraint::BoolEq(expected)) => v == expected,
        (KvReducedValue::Int64(v), KvPredicateConstraint::IntRange { min, max }) => {
            in_i64_bounds(*v, *min, *max)
        }
        (KvReducedValue::Date32(v), KvPredicateConstraint::IntRange { min, max }) => {
            in_i64_bounds(*v as i64, *min, *max)
        }
        (KvReducedValue::Date64(v), KvPredicateConstraint::IntRange { min, max }) => {
            in_i64_bounds(*v, *min, *max)
        }
        (KvReducedValue::Timestamp(v), KvPredicateConstraint::IntRange { min, max }) => {
            in_i64_bounds(*v, *min, *max)
        }
        (KvReducedValue::Float64(v), KvPredicateConstraint::FloatRange { min, max }) => {
            in_f64_bounds(*v, min, max)
        }
        (KvReducedValue::Decimal128(v), KvPredicateConstraint::Decimal128Range { min, max }) => {
            in_i128_bounds(*v, *min, *max)
        }
        (KvReducedValue::Decimal256(v), KvPredicateConstraint::Decimal256Range { min, max }) => {
            in_i256_le_bounds(v, min.as_ref(), max.as_ref())
        }
        (KvReducedValue::Utf8(v), KvPredicateConstraint::StringIn(values)) => values.contains(v),
        (KvReducedValue::Int64(v), KvPredicateConstraint::IntIn(values)) => values.contains(v),
        (KvReducedValue::UInt64(v), KvPredicateConstraint::UInt64Range { min, max }) => {
            in_u64_bounds(*v, *min, *max)
        }
        (KvReducedValue::UInt64(v), KvPredicateConstraint::UInt64In(values)) => values.contains(v),
        (
            KvReducedValue::FixedSizeBinary(v),
            KvPredicateConstraint::FixedSizeBinaryEq(expected),
        ) => v == expected,
        (KvReducedValue::FixedSizeBinary(v), KvPredicateConstraint::FixedSizeBinaryIn(values)) => {
            values.contains(v)
        }
        _ => false,
    }
}

fn in_i64_bounds(value: i64, min: Option<i64>, max: Option<i64>) -> bool {
    min.is_none_or(|lower| value >= lower) && max.is_none_or(|upper| value <= upper)
}

fn in_u64_bounds(value: u64, min: Option<u64>, max: Option<u64>) -> bool {
    min.is_none_or(|lower| value >= lower) && max.is_none_or(|upper| value <= upper)
}

fn in_i128_bounds(value: i128, min: Option<i128>, max: Option<i128>) -> bool {
    min.is_none_or(|lower| value >= lower) && max.is_none_or(|upper| value <= upper)
}

fn in_f64_bounds(value: f64, min: &Option<(f64, bool)>, max: &Option<(f64, bool)>) -> bool {
    min.is_none_or(|(bound, inclusive)| {
        let order = value.total_cmp(&bound);
        order.is_gt() || (inclusive && order.is_eq())
    }) && max.is_none_or(|(bound, inclusive)| {
        let order = value.total_cmp(&bound);
        order.is_lt() || (inclusive && order.is_eq())
    })
}

const fn decode_i64_ordered(bytes: [u8; 8]) -> i64 {
    (u64::from_be_bytes(bytes) ^ 0x8000_0000_0000_0000) as i64
}

const fn decode_f64_ordered(bytes: [u8; 8]) -> f64 {
    let bits = u64::from_be_bytes(bytes);
    let decoded = if bits & 0x8000_0000_0000_0000 != 0 {
        bits ^ 0x8000_0000_0000_0000
    } else {
        !bits
    };
    f64::from_bits(decoded)
}

const fn decode_i32_ordered(bytes: [u8; 4]) -> i32 {
    (u32::from_be_bytes(bytes) ^ 0x8000_0000) as i32
}

const fn decode_i128_ordered(bytes: [u8; 16]) -> i128 {
    (u128::from_be_bytes(bytes) ^ (1u128 << 127)) as i128
}

fn decode_i256_ordered(mut bytes: [u8; 32]) -> [u8; 32] {
    bytes[0] ^= 0x80;
    let mut le = [0u8; 32];
    for i in 0..32 {
        le[i] = bytes[31 - i];
    }
    le
}

fn cmp_i256_le_bytes(a: &[u8; 32], b: &[u8; 32]) -> Ordering {
    let a_neg = a[31] & 0x80 != 0;
    let b_neg = b[31] & 0x80 != 0;
    match (a_neg, b_neg) {
        (true, false) => Ordering::Less,
        (false, true) => Ordering::Greater,
        _ => {
            for i in (0..32).rev() {
                match a[i].cmp(&b[i]) {
                    Ordering::Equal => continue,
                    ord => return ord,
                }
            }
            Ordering::Equal
        }
    }
}

fn in_i256_le_bounds(value: &[u8; 32], min: Option<&[u8; 32]>, max: Option<&[u8; 32]>) -> bool {
    min.is_none_or(|lower| cmp_i256_le_bytes(value, lower) != Ordering::Less)
        && max.is_none_or(|upper| cmp_i256_le_bytes(value, upper) != Ordering::Greater)
}

fn decode_fixed_text(bytes: &[u8]) -> Option<String> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    std::str::from_utf8(&bytes[..end])
        .ok()
        .map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::MAX_KEY_LEN;
    use commonware_codec::Encode;

    fn nested_list_bytes(depth: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        for _ in 0..depth {
            6u8.write(&mut bytes);
            1usize.write(&mut bytes);
        }
        StoredValue::Int64(7).write(&mut bytes);
        bytes
    }

    fn mixed_row() -> StoredRow {
        StoredRow {
            values: vec![
                Some(StoredValue::Int64(-7)),
                None,
                Some(StoredValue::Utf8("é\0x".into())),
                Some(StoredValue::Bytes(vec![0x12, 0xfe])),
                Some(StoredValue::List(vec![
                    StoredValue::Int64(1),
                    StoredValue::Utf8("a".into()),
                ])),
            ],
        }
    }

    #[test]
    fn encode_masked_keeping_every_slot_matches_encode() {
        // Pins the masked writer to `StoredRow`'s own, so a layout change can't reach one and
        // miss the other.
        let row = mixed_row();
        assert_eq!(row.encode_masked(&[true; 5]), row.encode());
    }

    #[test]
    fn encode_masked_round_trips_with_dropped_slots_null() {
        let row = mixed_row();
        let keep = [false, true, true, false, true];
        let decoded = decode_stored_row(&row.encode_masked(&keep)).unwrap();
        let expected = StoredRow {
            values: row
                .values
                .iter()
                .zip(keep)
                .map(|(value, keep)| value.clone().filter(|_| keep))
                .collect(),
        };
        assert_eq!(decoded.encode(), expected.encode());
        assert!(decoded.values[0].is_none() && decoded.values[3].is_none());
    }

    #[test]
    fn stored_value_round_trips_at_list_depth_limit() {
        // Lists nested eight levels deep decode.
        let mut value = StoredValue::Int64(7);
        for _ in 0..8 {
            value = StoredValue::List(vec![value]);
        }
        let bytes = value.encode();
        let decoded = StoredValue::read(&mut Copying(&bytes))
            .expect("a list nested to the depth limit must decode");
        assert_eq!(decoded.encode(), bytes);
    }

    #[test]
    fn stored_value_rejects_excessive_list_nesting() {
        // Lists nested nine levels deep are one level too many.
        let bytes = nested_list_bytes(9);
        let error = StoredValue::read(&mut Copying(&bytes)).expect_err("excessive list nesting");
        assert!(matches!(
            error,
            CodecError::Invalid("StoredValue", "list nesting exceeds limit")
        ));
    }

    #[test]
    fn stored_value_bounds_recursion_on_small_stack() {
        let bytes = nested_list_bytes(100_000);

        // On a 64 KiB stack, decoding 100,000 levels returns the nesting error and does not
        // overflow.
        std::thread::Builder::new()
            .stack_size(64 * 1024)
            .spawn(move || {
                let error =
                    StoredValue::read(&mut Copying(&bytes)).expect_err("excessive list nesting");
                assert!(matches!(
                    error,
                    CodecError::Invalid("StoredValue", "list nesting exceeds limit")
                ));
            })
            .expect("the decoder thread must spawn")
            .join()
            .expect("the decoder thread must not panic");
    }

    #[test]
    fn float_bounds_follow_total_order() {
        for value in [
            f64::NEG_INFINITY,
            -0.0,
            0.0,
            f64::INFINITY,
            f64::NAN,
            -f64::NAN,
        ] {
            assert!(in_f64_bounds(value, &None, &None));
            for bound in [-0.0, 0.0, f64::NAN, -f64::NAN] {
                assert_eq!(
                    in_f64_bounds(value, &Some((bound, true)), &None),
                    value.total_cmp(&bound).is_ge()
                );
                assert_eq!(
                    in_f64_bounds(value, &None, &Some((bound, false))),
                    value.total_cmp(&bound).is_lt()
                );
            }
        }
    }

    #[test]
    fn fixed_utf8_key_round_trip() {
        let mut key = vec![0u8; MAX_KEY_LEN];
        key[4..8].copy_from_slice(b"west");
        let key = Key::from(key);
        let value = extract_key_field(&key, 4, KvFieldKind::Utf8).expect("utf8 field");
        assert_eq!(value, KvReducedValue::Utf8("west".to_string()));
    }

    #[test]
    fn int64_key_round_trip() {
        let mut key = vec![0u8; MAX_KEY_LEN];
        let encoded = ((-42i64 as u64) ^ 0x8000_0000_0000_0000).to_be_bytes();
        key[8..16].copy_from_slice(&encoded);
        let key = Key::from(key);
        let value = extract_key_field(&key, 8, KvFieldKind::Int64).expect("int64 field");
        assert_eq!(value, KvReducedValue::Int64(-42));
    }

    #[test]
    fn stored_decimal128_field_round_trip() {
        let row = StoredRow {
            values: vec![Some(StoredValue::Bytes(123i128.to_le_bytes().to_vec()))],
        };
        let bytes = row.encode();
        let decoded = decode_stored_row(&bytes).expect("decoded row");
        let value = extract_stored_field(&decoded, 0, KvFieldKind::Decimal128, false)
            .expect("valid field")
            .expect("present field");
        assert_eq!(value, KvReducedValue::Decimal128(123));
    }

    #[test]
    fn non_nullable_missing_field_is_invalid() {
        let row = StoredRow { values: vec![None] };
        let bytes = row.encode();
        let decoded = decode_stored_row(&bytes).expect("decoded row");
        let err = extract_stored_field(&decoded, 0, KvFieldKind::Int64, false)
            .expect_err("missing non-nullable field should fail");
        assert!(err.contains("non-nullable"));
    }

    #[test]
    fn zorder_full_tuple_requires_exact_length() {
        let widths = [2, 1];
        assert_eq!(deinterleave_ordered_key_fields(&[0; 2], &widths), None);
        assert_eq!(deinterleave_ordered_key_fields(&[0; 4], &widths), None);
    }

    #[test]
    fn zorder_interleave_round_trips_mixed_width_fields() {
        let widths = [4, 2, 1];
        let fields = vec![vec![0x80, 0x01, 0x02, 0x03], vec![0xAA, 0xBB], vec![0xCC]];
        let interleaved = interleave_ordered_key_fields(&fields);
        let decoded = deinterleave_ordered_key_fields(&interleaved, &widths).expect("deinterleave");
        assert_eq!(decoded, fields);

        // Place the interleaved bits at every bit offset, with set bits on both
        // sides so a read outside the fields shows up.
        let total_bits = interleaved.len() * 8;
        for offset in 0..8 {
            let mut key = vec![0xff; (offset + total_bits).div_ceil(8) + 1];
            for bit in 0..total_bits {
                write_bit_be(&mut key, offset + bit, read_bit_be(&interleaved, bit));
            }
            let key = Key::from(key);
            for (position, (&width, expected)) in widths.iter().zip(&fields).enumerate() {
                let kind = KvFieldKind::FixedSizeBinary(width);
                assert_eq!(
                    extract_zorder_key_field(&key, offset, position, &widths, kind),
                    Some(KvReducedValue::FixedSizeBinary(expected.clone().into())),
                    "offset={offset} position={position}"
                );
            }
        }
    }

    #[test]
    fn zorder_field_requires_the_complete_tuple() {
        // The first field ends before the last byte of the tuple.
        let widths = [1, 2];
        let key = Key::from_static(&[0; 3]);
        for offset in [1, usize::MAX] {
            assert_eq!(
                extract_zorder_key_field(&key, offset, 0, &widths, KvFieldKind::Boolean),
                None
            );
        }
    }

    #[test]
    fn zorder_field_rejects_out_of_range_positions() {
        let widths = [1, 2];
        let key = Key::from_static(&[0; 3]);
        for position in [2, 3, usize::MAX] {
            assert_eq!(
                extract_zorder_key_field(&key, 0, position, &widths, KvFieldKind::Boolean),
                None
            );
        }
    }

    #[cfg(target_pointer_width = "32")]
    #[test]
    fn zorder_rejects_tuple_bit_length_overflow() {
        let widths = vec![128; (usize::MAX / (128 * 8)) + 1];
        assert_eq!(deinterleave_ordered_key_fields(&[], &widths), None);
        assert_eq!(
            extract_zorder_key_field(&Key::new(), 0, 0, &widths, KvFieldKind::Boolean),
            None
        );
    }

    #[test]
    fn zorder_decoders_agree_when_shorter_fields_end() {
        let widths = [1, 0, 2];
        // 0xa5 and 0x3c alternate bits for two bytes, then 0x96 stands alone.
        let packed = [0x8d, 0x72, 0x96];
        let fields = deinterleave_ordered_key_fields(&packed, &widths).unwrap();
        assert_eq!(fields, [vec![0xa5], vec![], vec![0x3c, 0x96]]);

        // The same packed bytes starting three bits into a key.
        let key = Key::from_static(&[0x11, 0xae, 0x52, 0xc0]);
        for (position, (&width, expected)) in widths.iter().zip(fields).enumerate() {
            assert_eq!(
                extract_zorder_key_field(
                    &key,
                    3,
                    position,
                    &widths,
                    KvFieldKind::FixedSizeBinary(width)
                ),
                Some(KvReducedValue::FixedSizeBinary(expected.into()))
            );
        }
    }

    #[test]
    fn eval_predicate_supports_zorder_key_fields() {
        let mut key_buf = vec![0u8; 19];
        let x = ((2i64 as u64) ^ 0x8000_0000_0000_0000)
            .to_be_bytes()
            .to_vec();
        let y = ((1i64 as u64) ^ 0x8000_0000_0000_0000)
            .to_be_bytes()
            .to_vec();
        let interleaved = interleave_ordered_key_fields(&[x, y]);
        key_buf[3..3 + interleaved.len()].copy_from_slice(&interleaved);
        let key = Key::from(key_buf);

        let predicate = KvPredicate {
            checks: vec![
                KvPredicateCheck {
                    field: KvFieldRef::ZOrderKey {
                        bit_offset: 24,
                        field_position: 0,
                        field_widths: vec![8, 8],
                        kind: KvFieldKind::Int64,
                    },
                    constraint: KvPredicateConstraint::IntRange {
                        min: Some(1),
                        max: Some(2),
                    },
                },
                KvPredicateCheck {
                    field: KvFieldRef::ZOrderKey {
                        bit_offset: 24,
                        field_position: 1,
                        field_widths: vec![8, 8],
                        kind: KvFieldKind::Int64,
                    },
                    constraint: KvPredicateConstraint::IntRange {
                        min: Some(1),
                        max: Some(2),
                    },
                },
            ],
            contradiction: false,
        };

        assert!(eval_predicate(&key, None, &predicate).expect("predicate eval"));
    }
}
