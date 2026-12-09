use crate::{
    proof::{
        CurrentOperationRangeProofResult, OperationRangeCheckpoint, RawBatchMultiProof,
        RawKeyExclusionProof, RawKeyLookupProof, RawKeyRangeProof, RawKeyValueProof,
    },
    service::proto::qmdb::v1::{
        GetCurrentOperationRangeResponse, GetManyResponse, GetOperationRangeResponse,
        GetOperationsResponse, GetRangeResponse, GetResponse, SubscribeResponse,
    },
};
use bytes::{BufMut, Bytes, BytesMut};
use commonware_codec::{Encode, EncodeSize, Write as CodecWrite};
use commonware_cryptography::Digest;
use commonware_storage::{
    merkle::Graftable,
    qmdb::{any::ordered, operation::Key as QmdbKey, value::ValueEncoding},
};
use connectrpc::{ConnectError, PreEncoded};

const WIRE_VARINT: u64 = buffa::encoding::WireType::Varint as u64;
const WIRE_LENGTH_DELIMITED: u64 = buffa::encoding::WireType::LengthDelimited as u64;

const fn tag_len(field: u32, wire: u64) -> usize {
    buffa::encoding::varint_len(((field as u64) << 3) | wire)
}

fn write_tag(buf: &mut impl BufMut, field: u32, wire: buffa::encoding::WireType) {
    buffa::encoding::Tag::new(field, wire).encode(buf);
}

fn ensure_response_size(bytes: usize, max_bytes: usize) -> Result<(), ConnectError> {
    if bytes > max_bytes {
        return Err(crate::error::response_too_large_connect_error(
            bytes, max_bytes,
        ));
    }
    Ok(())
}

fn message_bytes(len: usize, write: impl FnOnce(&mut BytesMut)) -> Bytes {
    let mut buf = BytesMut::with_capacity(len);
    write(&mut buf);
    debug_assert_eq!(buf.len(), len, "protobuf encoder wrote an unexpected size");
    buf.freeze()
}

const fn varint_field_len(field: u32, value: u64) -> usize {
    if value == 0 {
        0
    } else {
        tag_len(field, WIRE_VARINT) + buffa::encoding::varint_len(value)
    }
}

fn write_u64_field(buf: &mut impl BufMut, field: u32, value: u64) {
    if value != 0 {
        write_tag(buf, field, buffa::encoding::WireType::Varint);
        buffa::encoding::encode_varint(value, buf);
    }
}

const fn length_delimited_len(field: u32, len: usize) -> usize {
    tag_len(field, WIRE_LENGTH_DELIMITED) + buffa::encoding::varint_len(len as u64) + len
}

const fn bytes_field_len(field: u32, bytes: &[u8]) -> usize {
    if bytes.is_empty() {
        0
    } else {
        length_delimited_len(field, bytes.len())
    }
}

const fn repeated_bytes_field_len(field: u32, bytes: &[u8]) -> usize {
    length_delimited_len(field, bytes.len())
}

fn write_bytes_body(buf: &mut impl BufMut, bytes: &[u8]) {
    buffa::encoding::encode_varint(bytes.len() as u64, buf);
    buf.put_slice(bytes);
}

fn write_bytes_field(buf: &mut impl BufMut, field: u32, bytes: &[u8]) {
    if !bytes.is_empty() {
        write_tag(buf, field, buffa::encoding::WireType::LengthDelimited);
        write_bytes_body(buf, bytes);
    }
}

fn write_repeated_bytes_field(buf: &mut impl BufMut, field: u32, bytes: &[u8]) {
    write_tag(buf, field, buffa::encoding::WireType::LengthDelimited);
    write_bytes_body(buf, bytes);
}

fn codec_field_len<T: EncodeSize>(field: u32, value: &T) -> usize {
    let len = value.encode_size();
    if len == 0 {
        0
    } else {
        length_delimited_len(field, len)
    }
}

fn repeated_codec_field_len<T: EncodeSize>(field: u32, value: &T) -> usize {
    length_delimited_len(field, value.encode_size())
}

fn write_codec_body<T: CodecWrite + EncodeSize>(buf: &mut impl BufMut, value: &T) {
    let len = value.encode_size();
    buffa::encoding::encode_varint(len as u64, buf);
    let before = buf.remaining_mut();
    value.write(buf);
    debug_assert_eq!(
        before.saturating_sub(buf.remaining_mut()),
        len,
        "commonware-codec value wrote an unexpected size"
    );
}

fn write_codec_field<T: CodecWrite + EncodeSize>(buf: &mut impl BufMut, field: u32, value: &T) {
    if value.encode_size() != 0 {
        write_tag(buf, field, buffa::encoding::WireType::LengthDelimited);
        write_codec_body(buf, value);
    }
}

fn write_repeated_codec_field<T: CodecWrite + EncodeSize>(
    buf: &mut impl BufMut,
    field: u32,
    value: &T,
) {
    write_tag(buf, field, buffa::encoding::WireType::LengthDelimited);
    write_codec_body(buf, value);
}

const fn message_field_len(field: u32, inner_len: usize) -> usize {
    length_delimited_len(field, inner_len)
}

fn write_message_field(buf: &mut impl BufMut, field: u32, inner_len: usize) {
    write_tag(buf, field, buffa::encoding::WireType::LengthDelimited);
    buffa::encoding::encode_varint(inner_len as u64, buf);
}

const fn multi_proof_operation_len(location: u64, encoded_operation: &[u8]) -> usize {
    varint_field_len(1, location) + bytes_field_len(2, encoded_operation)
}

fn write_multi_proof_operation(buf: &mut impl BufMut, location: u64, encoded_operation: &[u8]) {
    write_u64_field(buf, 1, location);
    write_bytes_field(buf, 2, encoded_operation);
}

fn operation_multi_proof_len<D: Digest, F: Graftable>(proof: &RawBatchMultiProof<D, F>) -> usize {
    codec_field_len(1, &proof.proof)
        + proof
            .operations
            .iter()
            .map(|(location, encoded)| {
                message_field_len(2, multi_proof_operation_len(location.as_u64(), encoded))
            })
            .sum::<usize>()
        + codec_field_len(3, &proof.ops_root)
        + proof
            .ops_root_witness
            .as_ref()
            .map(|witness| codec_field_len(4, witness))
            .unwrap_or_default()
}

fn write_operation_multi_proof<D: Digest, F: Graftable>(
    buf: &mut impl BufMut,
    proof: &RawBatchMultiProof<D, F>,
) {
    write_codec_field(buf, 1, &proof.proof);
    for (location, encoded) in &proof.operations {
        let inner_len = multi_proof_operation_len(location.as_u64(), encoded);
        write_message_field(buf, 2, inner_len);
        write_multi_proof_operation(buf, location.as_u64(), encoded);
    }
    write_codec_field(buf, 3, &proof.ops_root);
    if let Some(witness) = &proof.ops_root_witness {
        write_codec_field(buf, 4, witness);
    }
}

fn operation_range_checkpoint_len<D: Digest, F: Graftable>(
    proof: &OperationRangeCheckpoint<D, F>,
) -> usize {
    codec_field_len(1, &proof.proof)
        + varint_field_len(2, proof.start_location.as_u64())
        + proof
            .encoded_operations
            .iter()
            .map(|encoded| repeated_bytes_field_len(3, encoded))
            .sum::<usize>()
        + codec_field_len(4, &proof.ops_root)
        + proof
            .ops_root_witness
            .as_ref()
            .map(|witness| codec_field_len(5, witness))
            .unwrap_or_default()
        + proof
            .pinned_nodes
            .iter()
            .map(|node| repeated_codec_field_len(6, node))
            .sum::<usize>()
}

fn write_operation_range_checkpoint<D: Digest, F: Graftable>(
    buf: &mut impl BufMut,
    proof: &OperationRangeCheckpoint<D, F>,
) {
    write_codec_field(buf, 1, &proof.proof);
    write_u64_field(buf, 2, proof.start_location.as_u64());
    for encoded in &proof.encoded_operations {
        write_repeated_bytes_field(buf, 3, encoded);
    }
    write_codec_field(buf, 4, &proof.ops_root);
    if let Some(witness) = &proof.ops_root_witness {
        write_codec_field(buf, 5, witness);
    }
    for node in &proof.pinned_nodes {
        write_repeated_codec_field(buf, 6, node);
    }
}

/// Encode `proof` as a `qmdb.v1.OperationRangeProof` protobuf message.
pub fn encode_operation_range_proof<D: Digest, F: Graftable>(
    proof: &OperationRangeCheckpoint<D, F>,
) -> Vec<u8> {
    message_bytes(operation_range_checkpoint_len(proof), |buf| {
        write_operation_range_checkpoint(buf, proof);
    })
    .to_vec()
}

/// Encode `proof` as a `qmdb.v1.OperationMultiProof` protobuf message.
pub fn encode_operation_multi_proof<D: Digest, F: Graftable>(
    proof: &RawBatchMultiProof<D, F>,
) -> Vec<u8> {
    message_bytes(operation_multi_proof_len(proof), |buf| {
        write_operation_multi_proof(buf, proof);
    })
    .to_vec()
}

fn current_operation_range_proof_len<D: Digest, Op: Encode, const N: usize, F: Graftable>(
    proof: &CurrentOperationRangeProofResult<D, Op, N, F>,
) -> usize {
    codec_field_len(1, &proof.proof)
        + varint_field_len(2, proof.start_location.as_u64())
        + proof
            .operations
            .iter()
            .map(|operation| repeated_codec_field_len(3, operation))
            .sum::<usize>()
        + proof
            .chunks
            .iter()
            .map(|chunk| repeated_codec_field_len(4, chunk))
            .sum::<usize>()
}

fn write_current_operation_range_proof<D: Digest, Op: Encode, const N: usize, F: Graftable>(
    buf: &mut impl BufMut,
    proof: &CurrentOperationRangeProofResult<D, Op, N, F>,
) {
    write_codec_field(buf, 1, &proof.proof);
    write_u64_field(buf, 2, proof.start_location.as_u64());
    for operation in &proof.operations {
        write_repeated_codec_field(buf, 3, operation);
    }
    for chunk in &proof.chunks {
        write_repeated_codec_field(buf, 4, chunk);
    }
}

fn key_exclusion_proof_len<P: Encode>(proof: &P) -> usize {
    codec_field_len(1, proof)
}

fn write_key_exclusion_proof<P: Encode>(buf: &mut impl BufMut, proof: &P) {
    write_codec_field(buf, 1, proof);
}

fn key_value_proof_len<D: Digest, Op: Encode, const N: usize, F: Graftable>(
    proof: &RawKeyValueProof<D, Op, N, F>,
) -> usize {
    codec_field_len(1, &proof.proof) + codec_field_len(2, &proof.operation)
}

fn write_key_value_proof<D: Digest, Op: Encode, const N: usize, F: Graftable>(
    buf: &mut impl BufMut,
    proof: &RawKeyValueProof<D, Op, N, F>,
) {
    write_codec_field(buf, 1, &proof.proof);
    write_codec_field(buf, 2, &proof.operation);
}

fn key_lookup_result_hit_len<D: Digest, Op: Encode, const N: usize, F: Graftable>(
    proof: &RawKeyValueProof<D, Op, N, F>,
) -> usize {
    let proof_len = key_value_proof_len(proof);
    message_field_len(1, proof_len)
}

fn write_key_lookup_result_hit<D: Digest, Op: Encode, const N: usize, F: Graftable>(
    buf: &mut impl BufMut,
    proof: &RawKeyValueProof<D, Op, N, F>,
) {
    let proof_len = key_value_proof_len(proof);
    write_message_field(buf, 1, proof_len);
    write_key_value_proof(buf, proof);
}

fn key_lookup_result_miss_len<
    D: Digest,
    K: QmdbKey + commonware_codec::Codec,
    V: commonware_codec::Codec + Clone + Send + Sync,
    const N: usize,
    F: Graftable,
    E: ValueEncoding<Value = V>,
>(
    proof: &RawKeyExclusionProof<D, K, V, N, F, E>,
) -> usize
where
    commonware_storage::qmdb::current::ordered::proof::constant::ExclusionProof<F, K, E, D, N>:
        Encode,
{
    let proof_len = key_exclusion_proof_len(&proof.proof);
    message_field_len(2, proof_len)
}

fn write_key_lookup_result_miss<
    D: Digest,
    K: QmdbKey + commonware_codec::Codec,
    V: commonware_codec::Codec + Clone + Send + Sync,
    const N: usize,
    F: Graftable,
    E: ValueEncoding<Value = V>,
>(
    buf: &mut impl BufMut,
    proof: &RawKeyExclusionProof<D, K, V, N, F, E>,
) where
    commonware_storage::qmdb::current::ordered::proof::constant::ExclusionProof<F, K, E, D, N>:
        Encode,
{
    let proof_len = key_exclusion_proof_len(&proof.proof);
    write_message_field(buf, 2, proof_len);
    write_key_exclusion_proof(buf, &proof.proof);
}

pub(crate) fn get_response<D: Digest, Op: Encode, const N: usize, F: Graftable>(
    proof: &RawKeyValueProof<D, Op, N, F>,
    max_bytes: usize,
) -> Result<PreEncoded<GetResponse>, ConnectError> {
    let proof_len = key_value_proof_len(proof);
    let len = message_field_len(1, proof_len);
    ensure_response_size(len, max_bytes)?;
    Ok(PreEncoded::from_bytes_unchecked(message_bytes(
        len,
        |buf| {
            write_message_field(buf, 1, proof_len);
            write_key_value_proof(buf, proof);
        },
    )))
}

/// One `CurrentKeyLookupResult` entry of a `GetMany` response.
pub(crate) trait LookupResult {
    fn result_len(&self) -> usize;
    fn write_result(&self, buf: &mut impl BufMut);
}

impl<D: Digest, Op: Encode, const N: usize, F: Graftable> LookupResult
    for RawKeyValueProof<D, Op, N, F>
{
    fn result_len(&self) -> usize {
        key_lookup_result_hit_len(self)
    }

    fn write_result(&self, buf: &mut impl BufMut) {
        write_key_lookup_result_hit(buf, self)
    }
}

impl<
        D: Digest,
        K: QmdbKey + commonware_codec::Codec,
        V: commonware_codec::Codec + Clone + Send + Sync,
        const N: usize,
        F: Graftable,
        E: ValueEncoding<Value = V>,
    > LookupResult for RawKeyLookupProof<D, K, V, N, F, E>
where
    ordered::Operation<F, K, E>: Encode,
    commonware_storage::qmdb::current::ordered::proof::constant::ExclusionProof<F, K, E, D, N>:
        Encode,
{
    fn result_len(&self) -> usize {
        match self {
            Self::Hit(proof) => key_lookup_result_hit_len(proof),
            Self::Miss(proof) => key_lookup_result_miss_len(proof),
        }
    }

    fn write_result(&self, buf: &mut impl BufMut) {
        match self {
            Self::Hit(proof) => write_key_lookup_result_hit(buf, proof),
            Self::Miss(proof) => write_key_lookup_result_miss(buf, proof),
        }
    }
}

pub(crate) fn get_many_response<R: LookupResult>(
    results: &[R],
    max_bytes: usize,
) -> Result<PreEncoded<GetManyResponse>, ConnectError> {
    let result_lens = results
        .iter()
        .map(LookupResult::result_len)
        .collect::<Vec<_>>();
    let len = result_lens
        .iter()
        .map(|inner| message_field_len(1, *inner))
        .sum::<usize>();
    ensure_response_size(len, max_bytes)?;
    Ok(PreEncoded::from_bytes_unchecked(message_bytes(
        len,
        |buf| {
            for (result, result_len) in commonware_utils::iter::zip_eq(results, result_lens) {
                write_message_field(buf, 1, result_len);
                result.write_result(buf);
            }
        },
    )))
}

pub(crate) fn get_range_response<
    D: Digest,
    K: QmdbKey + commonware_codec::Codec,
    V: commonware_codec::Codec + Clone + Send + Sync,
    const N: usize,
    F: Graftable,
    E: ValueEncoding<Value = V>,
>(
    proof: &RawKeyRangeProof<D, K, V, N, F, E>,
    max_bytes: usize,
) -> Result<PreEncoded<GetRangeResponse>, ConnectError>
where
    ordered::Operation<F, K, E>: Encode,
    commonware_storage::qmdb::current::ordered::proof::constant::ExclusionProof<F, K, E, D, N>:
        Encode,
{
    let entry_lens = proof
        .entries
        .iter()
        .map(key_value_proof_len)
        .collect::<Vec<_>>();
    let start_proof_len = proof
        .start_proof
        .as_ref()
        .map(|proof| key_exclusion_proof_len(&proof.proof));
    let len = entry_lens
        .iter()
        .map(|inner| message_field_len(1, *inner))
        .sum::<usize>()
        + start_proof_len
            .map(|inner| message_field_len(2, inner))
            .unwrap_or_default();
    ensure_response_size(len, max_bytes)?;
    Ok(PreEncoded::from_bytes_unchecked(message_bytes(
        len,
        |buf| {
            for (entry, entry_len) in proof.entries.iter().zip(entry_lens) {
                write_message_field(buf, 1, entry_len);
                write_key_value_proof(buf, entry);
            }
            if let (Some(proof), Some(proof_len)) = (&proof.start_proof, start_proof_len) {
                write_message_field(buf, 2, proof_len);
                write_key_exclusion_proof(buf, &proof.proof);
            }
        },
    )))
}

pub(crate) fn get_operation_range_response<D: Digest, F: Graftable>(
    proof: &OperationRangeCheckpoint<D, F>,
    max_bytes: usize,
) -> Result<PreEncoded<GetOperationRangeResponse>, ConnectError> {
    let proof_len = operation_range_checkpoint_len(proof);
    let len = message_field_len(1, proof_len);
    ensure_response_size(len, max_bytes)?;
    Ok(PreEncoded::from_bytes_unchecked(message_bytes(
        len,
        |buf| {
            write_message_field(buf, 1, proof_len);
            write_operation_range_checkpoint(buf, proof);
        },
    )))
}

pub(crate) fn get_operations_response<D: Digest, F: Graftable>(
    proof: &RawBatchMultiProof<D, F>,
    max_bytes: usize,
) -> Result<PreEncoded<GetOperationsResponse>, ConnectError> {
    let proof_len = operation_multi_proof_len(proof);
    let len = message_field_len(1, proof_len);
    ensure_response_size(len, max_bytes)?;
    Ok(PreEncoded::from_bytes_unchecked(message_bytes(
        len,
        |buf| {
            write_message_field(buf, 1, proof_len);
            write_operation_multi_proof(buf, proof);
        },
    )))
}

pub(crate) fn subscribe_response<D: Digest, F: Graftable>(
    resume_sequence_number: u64,
    proof: &RawBatchMultiProof<D, F>,
) -> PreEncoded<SubscribeResponse> {
    let proof_len = operation_multi_proof_len(proof);
    let len = varint_field_len(1, resume_sequence_number) + message_field_len(2, proof_len);
    PreEncoded::from_bytes_unchecked(message_bytes(len, |buf| {
        write_u64_field(buf, 1, resume_sequence_number);
        write_message_field(buf, 2, proof_len);
        write_operation_multi_proof(buf, proof);
    }))
}

pub(crate) fn get_current_operation_range_response<
    D: Digest,
    Op: Encode,
    const N: usize,
    F: Graftable,
>(
    proof: &CurrentOperationRangeProofResult<D, Op, N, F>,
    max_bytes: usize,
) -> Result<PreEncoded<GetCurrentOperationRangeResponse>, ConnectError> {
    let proof_len = current_operation_range_proof_len(proof);
    let len = message_field_len(1, proof_len);
    ensure_response_size(len, max_bytes)?;
    Ok(PreEncoded::from_bytes_unchecked(message_bytes(
        len,
        |buf| {
            write_message_field(buf, 1, proof_len);
            write_current_operation_range_proof(buf, proof);
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use commonware_cryptography::{sha256::Digest as Sha256Digest, Sha256};
    use commonware_storage::merkle::{mmr, Location, Proof};
    use connectrpc::{CodecFormat, Encodable as _, ErrorCode};

    #[test]
    fn unary_response_encoders_enforce_exact_byte_cap() {
        let range = OperationRangeCheckpoint::<Sha256Digest, mmr::Family> {
            watermark: Location::new(0),
            ops_root: Sha256::fill(0x11),
            ops_root_witness: None,
            start_location: Location::new(0),
            proof: Proof {
                leaves: Location::new(1),
                inactive_peaks: 0,
                digests: Vec::new(),
            },
            pinned_nodes: Vec::new(),
            encoded_operations: vec![Bytes::from(vec![0xAA; 64])],
        };
        let encoded_range = get_operation_range_response(&range, usize::MAX)
            .expect("unbounded range encode")
            .encode(CodecFormat::Proto)
            .expect("serialize range");
        assert!(get_operation_range_response(&range, encoded_range.len()).is_ok());
        let err = get_operation_range_response(&range, encoded_range.len() - 1).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        let decoded = exoware_sdk::proto::decode_connect_error(&err).unwrap();
        let info = decoded.error_info.unwrap();
        assert_eq!(info.domain, crate::error::RESPONSE_TOO_LARGE_ERROR_DOMAIN);
        assert_eq!(info.reason, crate::error::RESPONSE_TOO_LARGE_ERROR_REASON);
        assert_eq!(
            info.metadata.get("bytes").map(String::as_str),
            Some(encoded_range.len().to_string().as_str())
        );
        assert_eq!(
            info.metadata.get("max_bytes").map(String::as_str),
            Some((encoded_range.len() - 1).to_string().as_str())
        );

        let multi = RawBatchMultiProof::<Sha256Digest, mmr::Family> {
            watermark: Location::new(0),
            ops_root: Sha256::fill(0x22),
            ops_root_witness: None,
            proof: Proof {
                leaves: Location::new(1),
                inactive_peaks: 0,
                digests: Vec::new(),
            },
            operations: vec![(Location::new(0), Bytes::from(vec![0xBB; 64]))],
        };
        let encoded_multi = get_operations_response(&multi, usize::MAX)
            .expect("unbounded multi encode")
            .encode(CodecFormat::Proto)
            .expect("serialize multi");
        assert!(get_operations_response(&multi, encoded_multi.len()).is_ok());
        let err = get_operations_response(&multi, encoded_multi.len() - 1).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        let decoded = exoware_sdk::proto::decode_connect_error(&err).unwrap();
        let info = decoded.error_info.unwrap();
        assert_eq!(info.domain, crate::error::RESPONSE_TOO_LARGE_ERROR_DOMAIN);
        assert_eq!(info.reason, crate::error::RESPONSE_TOO_LARGE_ERROR_REASON);
    }
}
