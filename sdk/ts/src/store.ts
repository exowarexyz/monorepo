import {
    create,
    ScalarType,
    type DescField,
    type DescMessage,
    type MessageInitShape,
} from '@bufbuild/protobuf';
import { Code, ConnectError } from '@connectrpc/connect';
import type { CallOptions } from '@connectrpc/connect';
import type { StoreClient } from './client.js';
import { credentialRemedy, withoutHtmlBody, type Credential } from './credential.js';
import { ExowareError, HttpError } from './error.js';
import { PruneRequestSchema } from './gen/ts/store/v1/prune_pb.js';
import type { Policy } from './gen/ts/store/v1/prune_pb.js';
import {
    FilterSchema,
    EntrySchema,
    SelectorSchema,
} from './gen/ts/common/v1/kv_pb.js';
import type { Selector } from './gen/ts/common/v1/kv_pb.js';
import { ErrorInfoSchema } from './gen/ts/google/rpc/error_details_pb.js';
import { PutRequestSchema } from './gen/ts/log/v1/ingest_pb.js';
import {
    MAX_GET_MANY_KEYS,
    MAX_KEY_LEN,
    MAX_RANGE_MANY_RANGES,
    MAX_REDUCE_MANY_RANGES,
    normalizePutLimits,
    putEncodedLen,
    putEntryEncodedLen,
    validatePut,
    validatePutEntry,
    type PutLimits,
} from './limits.js';
import {
    GetManyRequestSchema,
    GetRequestSchema as QueryGetRequestSchema,
    RangeManyRequestSchema,
    RangeRequestSchema,
    ReduceManyRequestSchema,
    ReduceParamsSchema,
    ReduceRequestSchema,
    TraversalMode as RangeMode,
} from './gen/ts/store/v1/query_pb.js';
import type {
    Detail,
    KvExpr,
    KvFieldRef,
    KvPredicate,
    RangeReducerSpec,
    ReduceManyFrame,
    ReduceParams,
    ReduceResponse,
} from './gen/ts/store/v1/query_pb.js';
import {
    GetRequestSchema as StreamGetRequestSchema,
    SubscribeRequestSchema,
} from './gen/ts/log/v1/stream_pb.js';

type DetailObserver = (detail: Detail) => void;

// Range traversal direction: the generated `store.query.v1.TraversalMode` enum.
export { RangeMode };

export type { ReduceManyFrame, ReduceParams, ReduceResponse };

export interface GetResult {
    value: Uint8Array;
}

export interface GetManyResultItem {
    key: Uint8Array;
    value: Uint8Array | undefined;
}

export interface RangeResultItem {
    key: Uint8Array;
    value: Uint8Array;
}

export interface RangeResult {
    sequenceNumber: bigint;
    results: RangeResultItem[];
}

/** One range of a `rangeMany` read. */
export interface RangeManyRange {
    /** Lower bound, inclusive. Absent means from the first key. */
    start?: Uint8Array;
    /** Upper bound, inclusive. Absent or empty means unbounded above. */
    end?: Uint8Array;
    /** Most rows to return. Absent means no limit. */
    limit?: number;
    /** Order in which rows are returned. Forward when absent. */
    mode?: RangeMode;
}

/** One range of a `rangeReduceMany` read. */
export interface ReduceManyRange {
    /** Lower bound, inclusive. Absent means from the first key. */
    start?: Uint8Array;
    /** Upper bound, inclusive. Absent or empty means unbounded above. */
    end?: Uint8Array;
    /** Index of the params to reduce this range with. */
    paramsIndex: number;
}

/** The collected rows of a `rangeMany` read. */
export interface RangeManyResponse {
    /** Sequence number every range was read at. */
    sequenceNumber: bigint;
    /** Each range's rows, indexed like the request. */
    results: RangeResultItem[][];
}

export interface StoreBatchEntry {
    key: Uint8Array;
    value: Uint8Array;
}

export interface StoreBatch {
    sequenceNumber: bigint;
    entries: StoreBatchEntry[];
}

export class StoreKeyPrefix {
    public readonly prefix: Uint8Array;

    constructor(prefix: Uint8Array) {
        if (prefix.length > MAX_KEY_LEN) {
            throw new RangeError(
                `store key prefix length ${prefix.length} exceeds ${MAX_KEY_LEN}`,
            );
        }
        // Copy so the namespace cannot alias a caller-owned mutable buffer.
        this.prefix = prefix.slice();
    }

    maxLogicalKeyLen(): number {
        return MAX_KEY_LEN - this.prefix.length;
    }

    encodeKey(key: Uint8Array): Uint8Array {
        const maxPayloadLen = this.maxLogicalKeyLen();
        if (key.length > maxPayloadLen) {
            throw new RangeError(
                `logical key length ${key.length} exceeds prefixed capacity ${maxPayloadLen}`,
            );
        }
        const out = new Uint8Array(this.prefix.length + key.length);
        out.set(this.prefix, 0);
        out.set(key, this.prefix.length);
        return out;
    }

    decodeKey(key: Uint8Array): Uint8Array {
        if (!this.matches(key)) {
            throw new RangeError('key does not belong to this store prefix');
        }
        // Copy so decoded keys do not alias the shared transport frame.
        return key.slice(this.prefix.length);
    }

    matches(key: Uint8Array): boolean {
        if (key.length < this.prefix.length) {
            return false;
        }
        for (let i = 0; i < this.prefix.length; i++) {
            if (key[i] !== this.prefix[i]) {
                return false;
            }
        }
        return true;
    }

    prefixBounds(): { start: Uint8Array; end: Uint8Array } {
        const start = this.prefix.slice();
        const end = new Uint8Array(MAX_KEY_LEN);
        end.fill(0xff);
        end.set(this.prefix, 0);
        return { start, end };
    }

    encodeRange(start?: Uint8Array, end?: Uint8Array): { start: Uint8Array; end: Uint8Array } {
        const physicalStart = this.encodeKey(start ?? new Uint8Array());
        let physicalEnd: Uint8Array;
        if (end === undefined || end.length === 0) {
            physicalEnd = this.prefixBounds().end;
        } else {
            const maxLen = this.maxLogicalKeyLen();
            physicalEnd = this.encodeKey(end.length > maxLen ? end.subarray(0, maxLen) : end);
        }
        return { start: physicalStart, end: physicalEnd };
    }

    // The selector's payloadRegex is forwarded verbatim and compiled
    // server-side by Rust's regex crate, so JS-only syntax (lookaround,
    // backreferences) is rejected by the server.
    prefixSelector(selector: MessageInitShape<typeof SelectorSchema>): Selector {
        const logicalPrefix = selector.prefix ?? new Uint8Array();
        const prefix = new Uint8Array(this.prefix.length + logicalPrefix.length);
        prefix.set(this.prefix, 0);
        prefix.set(logicalPrefix, this.prefix.length);
        if (prefix.length > MAX_KEY_LEN) {
            throw new RangeError(
                `combined key prefix length ${prefix.length} exceeds ${MAX_KEY_LEN}`,
            );
        }
        const out = create(SelectorSchema, {
            prefix,
            payloadRegex: selector.payloadRegex ?? '',
        });

        // Preserve any unknown wire fields carried on the caller's selector.
        const unknown = (selector as { $unknown?: ReadonlyArray<{ no: number; wireType: number; data: Uint8Array }> }).$unknown;
        if (Array.isArray(unknown) && unknown.length > 0) {
            out.$unknown = unknown.map((field) => ({
                no: field.no,
                wireType: field.wireType,
                data: copyKey(field.data),
            }));
        }
        return out;
    }
}

function toUint8Array(value: Uint8Array | Buffer): Uint8Array {
    return value instanceof Uint8Array ? value : new Uint8Array(value);
}

function copyBytes(value: Uint8Array | Buffer): Uint8Array {
    return new Uint8Array(toUint8Array(value));
}

// Recognizes Uint8Array across realms (unlike instanceof). Returns undefined for other values.
const typedArrayName = Object.getOwnPropertyDescriptor(
    Object.getPrototypeOf(Uint8Array.prototype),
    Symbol.toStringTag,
)!.get!;

// Copies Uint8Array values (including Node Buffer and cross-realm arrays). Non-byte values pass
// through unchanged so protobuf serialization rejects them.
function copyKey(key: Uint8Array): Uint8Array {
    return typedArrayName.call(key) === 'Uint8Array' ? new Uint8Array(key) : key;
}

type CopiedReduceManyInput =
    | { readonly invalidRangeCount: number }
    | {
        readonly params: readonly ReduceParams[];
        readonly ranges: readonly ReduceManyRange[];
    };

function copyProtoFieldValue(field: DescField, value: unknown): unknown {
    if (value === null || value === undefined) {
        return value;
    }
    if (field.message !== undefined && typeof value === 'object') {
        return copyProtoMessage(field.message, value);
    }
    if (field.scalar === ScalarType.BYTES) {
        return copyKey(value as Uint8Array);
    }
    return value;
}

/**
 * Deep-copies an Exoware proto3 message or init shape by schema members.
 *
 * Reads prototype getters, isolates Node Buffers and cross-realm `Uint8Array`s, preserves strings
 * without re-decoding through `TextDecoder` (retaining leading U+FEFF), and copies `$unknown`
 * wire fields.
 */
export function copyProtoMessage<T>(desc: DescMessage, value: T): T {
    if (value === null || typeof value !== 'object') {
        return value;
    }
    const input = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const member of desc.members) {
        if (member.kind === 'oneof') {
            const oneof = input[member.localName] as { case?: string; value?: unknown } | undefined;
            if (oneof === null || oneof === undefined || typeof oneof !== 'object') {
                continue;
            }
            const fieldName = oneof.case;
            const field = fieldName !== undefined
                ? member.fields.find((candidate) => candidate.localName === fieldName)
                : undefined;
            out[member.localName] = field
                ? { case: fieldName, value: copyProtoFieldValue(field, oneof.value) }
                : { case: fieldName, value: oneof.value };
        } else {
            const entry = input[member.localName];
            if (entry === undefined) {
                continue;
            }
            if (member.fieldKind === 'list') {
                out[member.localName] = Array.isArray(entry)
                    ? entry.map((item) => copyProtoFieldValue(member, item))
                    : entry;
            } else if (member.fieldKind === 'map') {
                if (entry !== null && typeof entry === 'object') {
                    const mapCopy: Record<string, unknown> = {};
                    for (const [k, v] of Object.entries(entry)) {
                        mapCopy[k] = copyProtoFieldValue(member, v);
                    }
                    out[member.localName] = mapCopy;
                } else {
                    out[member.localName] = entry;
                }
            } else {
                out[member.localName] = copyProtoFieldValue(member, entry);
            }
        }
    }
    const copied = create(desc, out as MessageInitShape<typeof desc>) as Record<string, unknown>;
    const unknown = input.$unknown;
    if (Array.isArray(unknown) && unknown.length > 0) {
        copied.$unknown = unknown.map((field: { no: number; wireType: number; data: Uint8Array }) => ({
            no: field.no,
            wireType: field.wireType,
            data: copyKey(field.data),
        }));
    }
    return copied as T;
}

function copyReduceParams(params: ReduceParams): ReduceParams {
    return params ? copyProtoMessage(ReduceParamsSchema, params) : params;
}

// Captures `rangeReduceMany` inputs at call time. Invalid range counts are recorded as a sentinel
// so mutating `ranges` before iterating the lazy stream cannot change validity and oversized arrays
// are not copied.
function copyReduceManyInput(
    params: readonly ReduceParams[],
    ranges: readonly ReduceManyRange[],
): CopiedReduceManyInput {
    if (ranges.length === 0 || ranges.length > MAX_REDUCE_MANY_RANGES) {
        return { invalidRangeCount: ranges.length };
    }
    return {
        params: Array.from(params, copyReduceParams),
        ranges: Array.from(ranges, (range) => (
            range
                ? {
                    start: range.start !== undefined ? copyKey(range.start) : undefined,
                    end: range.end !== undefined ? copyKey(range.end) : undefined,
                    paramsIndex: range.paramsIndex,
                }
                : range
        )),
    };
}

function copyStreamFilter(filter: StreamFilter): StreamFilter {
    return {
        selectors: filter.selectors.map((selector) => copyProtoMessage(SelectorSchema, selector)),
        ...(filter.valueFilters !== undefined
            ? {
                valueFilters: filter.valueFilters.map((vf) => copyProtoMessage(FilterSchema, vf)),
            }
            : {}),
        ...(filter.sinceSequenceNumber !== undefined
            ? { sinceSequenceNumber: filter.sinceSequenceNumber }
            : {}),
    };
}

// Overrides only `signal` on `CallOptions` while reading getters and binding prototype methods
// on class-instance options objects.
function withCallSignal(options: CallOptions | undefined, signal: AbortSignal): CallOptions {
    if (!options) {
        return { signal };
    }
    const timeoutMs = options.timeoutMs;
    const headers = options.headers;
    const onHeader = options.onHeader;
    const onTrailer = options.onTrailer;
    const contextValues = options.contextValues;
    return {
        ...(timeoutMs !== undefined ? { timeoutMs } : {}),
        ...(headers !== undefined ? { headers } : {}),
        ...(onHeader !== undefined ? { onHeader: (h) => onHeader.call(options, h) } : {}),
        ...(onTrailer !== undefined ? { onTrailer: (t) => onTrailer.call(options, t) } : {}),
        ...(contextValues !== undefined ? { contextValues } : {}),
        signal,
    };
}

// Always returns a fresh buffer so async serialization and retries cannot observe caller mutations.
function encodeStoreKey(prefix: StoreKeyPrefix | undefined, key: Uint8Array): Uint8Array {
    return prefix ? prefix.encodeKey(key) : copyKey(key);
}

function decodeStoreKey(prefix: StoreKeyPrefix | undefined, key: Uint8Array): Uint8Array {
    return prefix ? prefix.decodeKey(key) : key;
}

function encodeStoreRange(
    prefix: StoreKeyPrefix | undefined,
    start?: Uint8Array,
    end?: Uint8Array,
): { start: Uint8Array; end: Uint8Array } {
    if (prefix) {
        return prefix.encodeRange(start, end);
    }
    return {
        start: copyKey(start ?? new Uint8Array()),
        end: copyKey(end ?? new Uint8Array()),
    };
}

export class StoreWriteBatch {
    private readonly kvs: StoreBatchEntry[] = [];

    push(store: PrefixedStoreClient, key: Uint8Array, value: Uint8Array | Buffer): this {
        this.kvs.push({
            key: store.encodeStoreKey(key),
            value: copyBytes(value),
        });
        return this;
    }

    entries(): readonly StoreBatchEntry[] {
        return this.kvs;
    }

    get length(): number {
        return this.kvs.length;
    }

    clear(): void {
        this.kvs.length = 0;
    }

    encodedLen(): number {
        return putEncodedLen(this.kvs);
    }

    validate(limits: PutLimits): void {
        validatePut(this.kvs, limits);
    }

    /** Each returned batch is a separate atomic Put. Payload buffers remain shared. */
    split(limits: PutLimits): StoreWriteBatch[] {
        const normalized = normalizePutLimits(limits);
        const batches: StoreWriteBatch[] = [];
        let batch = new StoreWriteBatch();
        let entryBytes = 0;
        for (const [index, entry] of this.kvs.entries()) {
            validatePutEntry(entry, index, normalized.maxValueLen);
            const length = putEntryEncodedLen(entry);
            if (length > normalized.maxEncodedBytes) {
                throw new RangeError(`Put entry ${index} encoded size ${length} exceeds ${normalized.maxEncodedBytes}`);
            }
            if (batch.length === normalized.maxEntries
                || entryBytes + length > normalized.maxEncodedBytes) {
                batches.push(batch);
                batch = new StoreWriteBatch();
                entryBytes = 0;
            }
            batch.kvs.push({ key: entry.key, value: entry.value });
            entryBytes += length;
        }
        if (batch.length > 0) batches.push(batch);
        return batches;
    }

    /**
     * Send every staged entry in one atomic Put through the physical client. Keys were encoded
     * under their owning store's prefix by {@link StoreWriteBatch.push}.
     */
    async commit(client: StoreClient, options?: CallOptions): Promise<bigint> {
        return performPut(client, this.kvs, options);
    }
}

async function performPut(
    client: StoreClient,
    entries: readonly StoreBatchEntry[],
    options?: CallOptions,
): Promise<bigint> {
    validatePut(entries, client.putLimits);
    const req = create(PutRequestSchema, {
        kvs: entries.map((entry) => create(EntrySchema, {
            key: copyKey(entry.key),
            value: copyBytes(entry.value),
        })),
    });
    try {
        const res = await client.ingest.put(req, options);
        return res.sequenceNumber;
    } catch (e) {
        mapConnectToHttpError(e, client.credential);
    }
}

const MAX_U64 = (1n << 64n) - 1n;

function normalizeMinSequenceNumber(value?: bigint): bigint | undefined {
    if (value === undefined) return undefined;
    if (typeof value !== 'bigint') {
        throw new TypeError('minimum sequence number must be a bigint');
    }
    if (value < 0n || value > MAX_U64) {
        throw new RangeError('minimum sequence number must fit in u64');
    }
    return value;
}

function maxSequenceNumber(
    left: bigint | undefined,
    right: bigint | undefined,
): bigint | undefined {
    if (left === undefined) return right;
    if (right === undefined) return left;
    return left > right ? left : right;
}

/**
 * Presents an RPC failure to the caller, dropping any page a proxy answered with and telling a
 * rejected caller what to do about their credential.
 */
function mapConnectToHttpError(err: unknown, credential: Credential): never {
    if (err instanceof ConnectError) {
        const status = connectCodeToHttpStatus(err.code);
        let message = withoutHtmlBody(err.message);
        if (err.code === Code.Unauthenticated) {
            const remedy = credentialRemedy(credential);
            message = message === undefined ? remedy : `${message}. ${remedy}`;
        }
        throw new HttpError(status, message || String(err.code), err.code, err);
    }
    throw err;
}

function connectCodeToHttpStatus(code: Code): number {
    switch (code) {
        case Code.Canceled:
            return 499;
        case Code.Unknown:
            return 500;
        case Code.InvalidArgument:
            return 400;
        case Code.DeadlineExceeded:
            return 504;
        case Code.NotFound:
            return 404;
        case Code.AlreadyExists:
            return 409;
        case Code.PermissionDenied:
            return 403;
        case Code.ResourceExhausted:
            return 429;
        case Code.FailedPrecondition:
            return 400;
        case Code.Aborted:
            return 409;
        case Code.OutOfRange:
            return 400;
        case Code.Unimplemented:
            return 501;
        case Code.Internal:
            return 500;
        case Code.Unavailable:
            return 503;
        case Code.DataLoss:
            return 500;
        case Code.Unauthenticated:
            return 401;
        default:
            return 500;
    }
}

function isMissingBatchError(err: ConnectError): boolean {
    return err.findDetails(ErrorInfoSchema).some(
        (detail) =>
            detail.domain === 'log.stream' &&
            (detail.reason === 'BATCH_EVICTED' || detail.reason === 'BATCH_NOT_FOUND'),
    );
}

function toStoreBatch(
    response: {
        sequenceNumber: bigint;
        entries: { key: Uint8Array; value: Uint8Array }[];
    },
    prefix?: StoreKeyPrefix,
): StoreBatch {
    return {
        sequenceNumber: response.sequenceNumber,
        entries: response.entries.flatMap((entry) => {
            if (prefix && !prefix.matches(entry.key)) {
                return [];
            }
            return [
                {
                    key: decodeStoreKey(prefix, entry.key),
                    value: entry.value,
                },
            ];
        }),
    };
}

function prefixPolicies(policies: Policy[], prefix?: StoreKeyPrefix): Policy[] {
    if (!prefix) return policies;
    return policies.map((policy) => {
        const scope = policy.keys;
        if (!scope) {
            return policy;
        }
        return {
            ...policy,
            keys: {
                ...scope,
                selector: scope.selector ? prefix.prefixSelector(scope.selector) : undefined,
            },
        } as Policy;
    });
}

function prefixStreamFilter(
    filter: StreamFilter,
    prefix?: StoreKeyPrefix,
): StreamFilter {
    if (!prefix) return filter;
    return {
        ...filter,
        selectors: filter.selectors.map((selector) => prefix.prefixSelector(selector)),
    };
}

function shiftOffset(offset: number, shift: number, unit: 'byte' | 'bit'): number {
    const shifted = offset + shift;
    if (shifted > 0xffff) {
        throw new RangeError(
            `key ${unit} offset ${offset} plus prefix ${unit}s ${shift} exceeds u16`,
        );
    }
    return shifted;
}

function prefixFieldRef(field: KvFieldRef, prefixBytes: number): KvFieldRef {
    switch (field.field.case) {
        case 'key':
            return {
                ...field,
                field: {
                    case: 'key',
                    value: {
                        ...field.field.value,
                        byteOffset: shiftOffset(field.field.value.byteOffset, prefixBytes, 'byte'),
                    },
                },
            } as KvFieldRef;
        case 'zOrderKey':
            return {
                ...field,
                field: {
                    case: 'zOrderKey',
                    value: {
                        ...field.field.value,
                        bitOffset: shiftOffset(field.field.value.bitOffset, prefixBytes * 8, 'bit'),
                    },
                },
            } as KvFieldRef;
        case 'value':
        case undefined:
            return field;
    }
}

function prefixExpr(expr: KvExpr, prefixBytes: number): KvExpr {
    switch (expr.expr.case) {
        case 'field':
            return {
                ...expr,
                expr: {
                    case: 'field',
                    value: prefixFieldRef(expr.expr.value, prefixBytes),
                },
            } as KvExpr;
        case 'add':
        case 'sub':
        case 'mul':
        case 'div':
            return {
                ...expr,
                expr: {
                    case: expr.expr.case,
                    value: {
                        ...expr.expr.value,
                        left: expr.expr.value.left
                            ? prefixExpr(expr.expr.value.left, prefixBytes)
                            : undefined,
                        right: expr.expr.value.right
                            ? prefixExpr(expr.expr.value.right, prefixBytes)
                            : undefined,
                    },
                },
            } as KvExpr;
        case 'lower':
        case 'dateTruncDay':
        case 'castFloat64':
            return {
                ...expr,
                expr: {
                    case: expr.expr.case,
                    value: prefixExpr(expr.expr.value, prefixBytes),
                },
            } as KvExpr;
        case 'literal':
        case undefined:
            return expr;
    }
}

function prefixPredicate(predicate: KvPredicate, prefixBytes: number): KvPredicate {
    return {
        ...predicate,
        checks: predicate.checks.map((check) => ({
            ...check,
            field: check.field ? prefixFieldRef(check.field, prefixBytes) : undefined,
        })),
    } as KvPredicate;
}

function prefixReducer(reducer: RangeReducerSpec, prefixBytes: number): RangeReducerSpec {
    return {
        ...reducer,
        expr: reducer.expr ? prefixExpr(reducer.expr, prefixBytes) : undefined,
        filter: reducer.filter ? prefixPredicate(reducer.filter, prefixBytes) : undefined,
    } as RangeReducerSpec;
}

function prefixReduceParams(params: ReduceParams, prefix?: StoreKeyPrefix): ReduceParams {
    if (!prefix) return params;
    const prefixBytes = prefix.prefix.length;
    return {
        ...params,
        reducers: params.reducers.map((reducer) => prefixReducer(reducer, prefixBytes)),
        groupBy: params.groupBy.map((expr) => prefixExpr(expr, prefixBytes)),
        filter: params.filter ? prefixPredicate(params.filter, prefixBytes) : undefined,
    } as ReduceParams;
}

async function performGet(
    client: StoreClient,
    key: Uint8Array,
    minSequenceNumber?: bigint,
    detailObserver?: DetailObserver,
    prefix?: StoreKeyPrefix,
    options?: CallOptions,
): Promise<GetResult | null> {
    const effective = normalizeMinSequenceNumber(minSequenceNumber);
    const req = create(QueryGetRequestSchema, {
        key: encodeStoreKey(prefix, key),
        ...(effective !== undefined ? { minSequenceNumber: effective } : {}),
    });
    try {
        const res = await client.query.get(req, options);
        if (res.detail) {
            detailObserver?.(res.detail);
        }
        if (res.value === undefined) {
            return null;
        }
        return { value: res.value };
    } catch (e) {
        mapConnectToHttpError(e, client.credential);
    }
}

async function performGetMany(
    client: StoreClient,
    keys: Uint8Array[],
    batchSize?: number,
    onChunk?: (entries: GetManyResultItem[]) => void,
    minSequenceNumber?: bigint,
    detailObserver?: DetailObserver,
    prefix?: StoreKeyPrefix,
    options?: CallOptions,
): Promise<GetManyResultItem[]> {
    if (keys.length === 0 || keys.length > MAX_GET_MANY_KEYS) {
        throw new RangeError(`getMany needs between 1 and ${MAX_GET_MANY_KEYS} keys, got ${keys.length}`);
    }
    const effective = normalizeMinSequenceNumber(minSequenceNumber);
    const req = create(GetManyRequestSchema, {
        keys: keys.map((key) => encodeStoreKey(prefix, key)),
        batchSize: batchSize ?? keys.length,
        ...(effective !== undefined ? { minSequenceNumber: effective } : {}),
    });
    const results: GetManyResultItem[] = [];
    const call = onChunk ? linkedAbort(options?.signal) : undefined;
    try {
        const stream = client.query.getMany(
            req,
            call ? withCallSignal(options, call.signal) : options,
        );
        for await (const frame of stream) {
            if (frame.detail) {
                detailObserver?.(frame.detail);
            }
            const chunk: GetManyResultItem[] = [];
            for (const entry of frame.results) {
                chunk.push({
                    key: decodeStoreKey(prefix, entry.key),
                    value: entry.value,
                });
            }
            if (onChunk && chunk.length > 0) {
                onChunk(chunk);
            }
            results.push(...chunk);
        }
        return results;
    } catch (e) {
        throw mapConnectToHttpError(e, client.credential);
    } finally {
        call?.abort();
    }
}

async function performRange(
    client: StoreClient,
    start?: Uint8Array,
    end?: Uint8Array,
    limit?: number,
    batchSize: number = 4096,
    mode: RangeMode = RangeMode.FORWARD,
    minSequenceNumber?: bigint,
    detailObserver?: DetailObserver,
    prefix?: StoreKeyPrefix,
    options?: CallOptions,
): Promise<RangeResult> {
    const effective = normalizeMinSequenceNumber(minSequenceNumber);
    const physicalRange = encodeStoreRange(prefix, start, end);
    const req = create(RangeRequestSchema, {
        start: physicalRange.start,
        end: physicalRange.end,
        batchSize,
        mode,
        ...(limit !== undefined ? { limit } : {}),
        ...(effective !== undefined ? { minSequenceNumber: effective } : {}),
    });
    const results: RangeResultItem[] = [];
    let sequenceNumber = 0n;
    try {
        const stream = client.query.range(req, options);
        for await (const frame of stream) {
            for (const row of frame.results) {
                results.push({ key: decodeStoreKey(prefix, row.key), value: row.value });
            }
            if (frame.detail) {
                sequenceNumber = frame.detail.sequenceNumber;
                detailObserver?.(frame.detail);
            }
        }
        return { sequenceNumber, results };
    } catch (e) {
        mapConnectToHttpError(e, client.credential);
    }
}

/** Compares two keys in the Store's byte order. */
function compareBytes(a: Uint8Array, b: Uint8Array): number {
    const length = Math.min(a.length, b.length);
    for (let i = 0; i < length; i++) {
        if (a[i] !== b[i]) {
            return a[i] - b[i];
        }
    }
    return a.length - b.length;
}

/** Throws unless `value` is a whole number from `min` to the largest uint32. */
function requireUint32(name: string, value: number, min: number): void {
    if (!Number.isInteger(value) || value < min || value > 0xffff_ffff) {
        throw new RangeError(`${name} must be a whole number from ${min} to 4294967295, got ${value}`);
    }
}

/**
 * Sends one RangeMany request and collects each range's rows. Rejects a response that names a
 * range outside the request, ends without reporting every range, reports a range empty more than
 * once or alongside rows, exceeds a range's limit, returns a key outside its range's bounds or out
 * of its range's order, or has a frame whose sequence number is missing, below the requested
 * minimum, or different from an earlier frame's. A rejected response is cancelled and
 * `detailObserver` never sees it.
 */
async function performRangeMany(
    client: StoreClient,
    ranges: readonly RangeManyRange[],
    batchSize: number = 4096,
    minSequenceNumber?: bigint,
    detailObserver?: DetailObserver,
    prefix?: StoreKeyPrefix,
    options?: CallOptions,
): Promise<RangeManyResponse> {
    if (ranges.length === 0 || ranges.length > MAX_RANGE_MANY_RANGES) {
        throw new RangeError(`rangeMany needs between 1 and ${MAX_RANGE_MANY_RANGES} ranges, got ${ranges.length}`);
    }
    requireUint32('rangeMany batchSize', batchSize, 1);
    const effective = normalizeMinSequenceNumber(minSequenceNumber);
    // The ranges as requested, bounds copied. The request is built from them and responses are
    // checked against them, so a retry sends and checks the same bounds even if the caller
    // changes a range or reuses its buffers.
    const specs: RangeManyRange[] = [];
    const req = create(RangeManyRequestSchema, {
        // `Array.from` visits a slot the caller never set, which `map` would skip.
        ranges: Array.from(ranges, (range, index) => {
            if (!range) {
                throw new RangeError(`rangeMany ranges[${index}] is missing`);
            }

            // Read limit and mode explicitly to preserve class getters and copy bounds.
            const spec: RangeManyRange = {
                start: range.start !== undefined ? copyKey(range.start) : undefined,
                end: range.end !== undefined ? copyKey(range.end) : undefined,
                limit: range.limit,
                mode: range.mode,
            };
            specs.push(spec);
            if (spec.limit !== undefined) {
                requireUint32(`rangeMany ranges[${index}].limit`, spec.limit, 0);
            }
            const physicalRange = encodeStoreRange(prefix, spec.start, spec.end);
            // An absent limit or mode stays unset in the request.
            return { start: physicalRange.start, end: physicalRange.end, limit: spec.limit, mode: spec.mode };
        }),
        batchSize,
        minSequenceNumber: effective,
    });
    const results: RangeResultItem[][] = ranges.map(() => []);
    const reported: boolean[] = ranges.map(() => false);
    // The first frame's detail. Every later frame must carry the same sequence number.
    let first: Detail | undefined;
    // Ends the RPC when a frame is rejected, so the server stops reading for it.
    const call = linkedAbort(options?.signal);
    try {
        for await (const frame of client.query.rangeMany(req, withCallSignal(options, call.signal))) {
            const detail = frame.detail;
            if (detail === undefined) {
                throw new ExowareError('rangeMany frame carries no sequence number');
            }
            const at = detail.sequenceNumber;
            if (effective !== undefined && at < effective) {
                throw new ExowareError(
                    `rangeMany frame is at sequence number ${at}, below the requested minimum ${effective}`,
                );
            }
            first ??= detail;
            if (at !== first.sequenceNumber) {
                throw new ExowareError(
                    `rangeMany frame is at sequence number ${at}, but an earlier frame was at ${first.sequenceNumber}`,
                );
            }
            for (const { rangeIndex: range, entries } of frame.results) {
                if (range >= results.length) {
                    throw new ExowareError(
                        `rangeMany result names range ${range}, but the request has ${results.length} ranges`,
                    );
                }
                const { start, end, limit, mode } = specs[range];
                const rows = results[range];
                if (reported[range] && rows.length === 0) {
                    throw new ExowareError(`rangeMany reported range ${range} again after reporting it empty`);
                }
                if (reported[range] && entries.length === 0) {
                    throw new ExowareError(`rangeMany reported range ${range} empty after returning its rows`);
                }
                reported[range] = true;
                if (limit !== undefined && entries.length > limit - rows.length) {
                    throw new ExowareError(`rangeMany returned more than limit ${limit} rows for range ${range}`);
                }
                for (const row of entries) {
                    // Bounds and order are checked on logical keys, after the prefix is removed.
                    const key = decodeStoreKey(prefix, row.key);
                    if ((start && compareBytes(key, start) < 0) || (end?.length && compareBytes(key, end) > 0)) {
                        throw new ExowareError(`rangeMany returned a key outside range ${range}`);
                    }
                    const previous = rows[rows.length - 1];
                    const order = mode === RangeMode.REVERSE ? -1 : 1;
                    if (previous && order * compareBytes(key, previous.key) <= 0) {
                        throw new ExowareError(`rangeMany returned a key out of order for range ${range}`);
                    }
                    rows.push({ key, value: row.value });
                }
            }
        }
    } catch (e) {
        mapConnectToHttpError(e, client.credential);
    } finally {
        call.abort();
    }
    const missing = reported.indexOf(false);
    // Every request has a range, so a response with no frames fails here and `first` is set below.
    if (missing !== -1 || first === undefined) {
        throw new ExowareError(`rangeMany stream ended without reporting range ${missing}`);
    }
    detailObserver?.(first);
    return { sequenceNumber: first.sequenceNumber, results };
}

/**
 * A signal for one call that aborts when the caller's does, and a function that aborts it and
 * stops listening. Calling that function once the call is over cancels a response still being
 * sent.
 */
function linkedAbort(caller?: AbortSignal): { signal: AbortSignal; abort: () => void } {
    const controller = new AbortController();
    const forward = () => controller.abort(caller?.reason);
    if (caller?.aborted) {
        forward();
    } else {
        caller?.addEventListener('abort', forward, { once: true });
    }
    return {
        signal: controller.signal,
        abort: () => {
            caller?.removeEventListener('abort', forward);
            controller.abort();
        },
    };
}

// Callers pass eagerly copied bounds. minSequenceNumber is read on the first frame request.
async function* performReduce(
    client: StoreClient,
    start: Uint8Array,
    end: Uint8Array,
    params: ReduceParams,
    minSequenceNumber: () => bigint | undefined,
    detailObserver?: DetailObserver,
    prefix?: StoreKeyPrefix,
    options?: CallOptions,
): AsyncIterable<ReduceResponse> {
    const effective = normalizeMinSequenceNumber(minSequenceNumber());
    const physicalRange = encodeStoreRange(prefix, start, end);
    const req = create(ReduceRequestSchema, {
        start: physicalRange.start,
        end: physicalRange.end,
        params: prefixReduceParams(params, prefix),
        ...(effective !== undefined ? { minSequenceNumber: effective } : {}),
    });

    // Ends the RPC when the consumer stops iterating or the caller's signal aborts.
    const call = linkedAbort(options?.signal);
    try {
        for await (const frame of client.query.reduce(req, withCallSignal(options, call.signal))) {
            if (frame.detail) {
                detailObserver?.(frame.detail);
            }
            yield frame;
        }
    } catch (e) {
        mapConnectToHttpError(e, client.credential);
    } finally {
        call.abort();
    }
}

/**
 * Streams ReduceMany frames, checking that results follow request order and each range's params:
 * a scalar range reports once with one result per reducer, and a grouped range reports groups only.
 */
async function* performReduceMany(
    client: StoreClient,
    input: CopiedReduceManyInput,
    minSequenceNumber: () => bigint | undefined,
    detailObserver?: DetailObserver,
    prefix?: StoreKeyPrefix,
    options?: CallOptions,
): AsyncIterable<ReduceManyFrame> {
    if ('invalidRangeCount' in input) {
        throw new RangeError(
            `rangeReduceMany needs between 1 and ${MAX_REDUCE_MANY_RANGES} ranges, got ${input.invalidRangeCount}`,
        );
    }
    const { params, ranges } = input;
    // `Array.from` visits a slot the caller never set, which `map` would skip. A skipped range
    // would be sent with empty bounds and no key prefix.
    const sent = Array.from(params, (entry, index) => {
        if (!entry) {
            throw new RangeError(`rangeReduceMany params[${index}] is missing`);
        }
        return prefixReduceParams(entry, prefix);
    });
    // What each range must report: how many values, and how many key slots per group, or
    // undefined for a range without group-by.
    const shapes = Array.from(ranges, (range, index) => {
        if (!range) {
            throw new RangeError(`rangeReduceMany ranges[${index}] is missing`);
        }
        const entry = params[range.paramsIndex];
        if (entry === undefined) {
            throw new RangeError(
                `rangeReduceMany range ${index} names params ${range.paramsIndex}, but only ${params.length} were given`,
            );
        }
        return { reducers: entry.reducers.length, keys: entry.groupBy.length || undefined };
    });
    const effective = normalizeMinSequenceNumber(minSequenceNumber());
    const req = create(ReduceManyRequestSchema, {
        params: sent,
        ranges: ranges.map((range) => {
            const physicalRange = encodeStoreRange(prefix, range.start, range.end);
            return { start: physicalRange.start, end: physicalRange.end, paramsIndex: range.paramsIndex };
        }),
        minSequenceNumber: effective,
    });

    // Ends the RPC when the consumer stops iterating or a frame is rejected, and when the
    // caller's signal aborts.
    const call = linkedAbort(options?.signal);
    let last = -1;
    // Whether the last range to report reported no groups, which it may do only once.
    let lastEmpty = false;
    // The sequence number of the first frame. Every later frame must carry the same one.
    let sequence: bigint | undefined;
    try {
        for await (const frame of client.query.reduceMany(req, withCallSignal(options, call.signal))) {
            const detail = frame.detail;
            if (detail === undefined) {
                throw new ExowareError('rangeReduceMany frame carries no sequence number');
            }
            const frameSequence = detail.sequenceNumber;
            if (effective !== undefined && frameSequence < effective) {
                throw new ExowareError(
                    `rangeReduceMany frame is at sequence number ${frameSequence}, below the requested minimum ${effective}`,
                );
            }
            sequence ??= frameSequence;
            if (frameSequence !== sequence) {
                throw new ExowareError(
                    `rangeReduceMany frame is at sequence number ${frameSequence}, but an earlier frame was at ${sequence}`,
                );
            }
            // `shapes` is the request as sent. The caller may have changed `ranges` since.
            for (const result of frame.results) {
                const range = result.rangeIndex;
                if (range >= shapes.length) {
                    throw new ExowareError(
                        `rangeReduceMany result names range ${range}, but the request has ${shapes.length} ranges`,
                    );
                }
                const repeat = range === last;
                if (!repeat && range !== last + 1) {
                    throw new ExowareError(
                        `rangeReduceMany result for range ${range} arrived out of order, expected ${last + 1}`,
                    );
                }
                const { reducers, keys } = shapes[range];
                if (keys === undefined) {
                    if (repeat) throw new ExowareError(`rangeReduceMany scalar range ${range} reported more than once`);
                    if (result.results.length !== reducers || result.groups.length !== 0) {
                        throw new ExowareError(`rangeReduceMany scalar range ${range} returned an invalid result shape`);
                    }
                } else if (result.results.length !== 0) {
                    throw new ExowareError(`rangeReduceMany grouped range ${range} returned scalar results`);
                } else if (repeat && (lastEmpty || result.groups.length === 0)) {
                    throw new ExowareError(`rangeReduceMany grouped range ${range} reported no groups beside another result`);
                } else if (
                    result.groups.some(
                        (group) =>
                            group.groupValuesPresent.length !== keys ||
                            group.results.length !== reducers ||
                            group.groupValues.length !== group.groupValuesPresent.filter(Boolean).length,
                    )
                ) {
                    throw new ExowareError(`rangeReduceMany grouped range ${range} returned a group of an invalid shape`);
                }
                last = range;
                lastEmpty = result.groups.length === 0;
            }
            // Check a frame before its sequence moves a session's floor.
            detailObserver?.(detail);
            yield frame;
        }
    } catch (e) {
        mapConnectToHttpError(e, client.credential);
    } finally {
        call.abort();
    }
    if (last !== shapes.length - 1) {
        throw new ExowareError(`rangeReduceMany stream ended after ${last + 1} of ${shapes.length} ranges`);
    }
}

async function performGetBatch(
    client: StoreClient,
    sequenceNumber: bigint,
    prefix?: StoreKeyPrefix,
    options?: CallOptions,
): Promise<StoreBatch | null> {
    const req = create(StreamGetRequestSchema, { sequenceNumber });
    try {
        const res = await client.stream.get(req, options);
        return toStoreBatch(res, prefix);
    } catch (e) {
        if (
            e instanceof ConnectError &&
            (isMissingBatchError(e) || e.code === Code.NotFound || e.code === Code.OutOfRange)
        ) {
            return null;
        }
        mapConnectToHttpError(e, client.credential);
    }
}

/** Selects the log batches a subscription delivers. */
export interface StreamFilter {
    selectors: MessageInitShape<typeof SelectorSchema>[];
    valueFilters?: MessageInitShape<typeof FilterSchema>[];
    sinceSequenceNumber?: bigint;
}

async function* performSubscribe(
    client: StoreClient,
    filter: StreamFilter,
    prefix?: StoreKeyPrefix,
    options?: CallOptions,
): AsyncIterable<StoreBatch> {
    const prefixed = prefixStreamFilter(filter, prefix);
    const req = create(SubscribeRequestSchema, {
        selectors: prefixed.selectors,
        valueFilters: prefixed.valueFilters ?? [],
        ...(prefixed.sinceSequenceNumber !== undefined
            ? { sinceSequenceNumber: prefixed.sinceSequenceNumber }
            : {}),
    });

    // Ends the RPC when the consumer stops iterating or the caller's signal aborts.
    const call = linkedAbort(options?.signal);
    try {
        const stream = client.stream.subscribe(req, withCallSignal(options, call.signal));
        for await (const frame of stream) {
            if (call.signal.aborted) {
                throw ConnectError.from(call.signal.reason, Code.Canceled);
            }
            const batch = toStoreBatch(frame, prefix);
            if (batch.entries.length === 0) {
                continue;
            }
            yield batch;
        }
    } catch (e) {
        mapConnectToHttpError(e, client.credential);
    } finally {
        call.abort();
    }
}

type ReadPolicy = 'fixed' | 'monotonic';

interface ReadSessionState {
    sequence: bigint | undefined;
}

interface PrefixedClientBinding {
    client: StoreClient;
    keyPrefix?: StoreKeyPrefix;
}

const prefixedClientBindings = new WeakMap<PrefixedStoreClient, PrefixedClientBinding>();

/**
 * A read session with a fixed or monotonic minimum Store sequence.
 *
 * Fixed sessions keep their configured floor. Monotonic sessions raise their floor to the highest
 * sequence observed by any clone. An absent floor sends no requirement, and zero is an explicit
 * floor. An initial floor is a requirement, not an observation. A write is observed only when its
 * commit sequence is recorded with `observeWrite`.
 *
 * A session created with floor 5 sends these minimum sequences as its reads observe 9, 12, and then
 * 15:
 *
 * ```text
 *                      read 1   read 2   read 3
 * monotonic sends         5        9       12
 * fixed sends             5        5        5
 * response sequence       9       12       15
 * ```
 */
export class ReadSession {
    private policy: ReadPolicy = 'monotonic';
    private configuredFloor: bigint | undefined;
    private state: ReadSessionState = {
        sequence: undefined,
    };

    private constructor(
        private client: StoreClient,
        private keyPrefix?: StoreKeyPrefix,
        initialFloor?: bigint,
    ) {
        this.configuredFloor = normalizeMinSequenceNumber(initialFloor);
    }

    /** Create a session whose floor advances to the highest observed sequence. */
    static monotonic(store: PrefixedStoreClient, initialFloor?: bigint): ReadSession {
        return ReadSession.fromStore(store, initialFloor, 'monotonic');
    }

    /** Create a session whose read floor stays fixed as sequences are observed. */
    static fixed(store: PrefixedStoreClient, floor?: bigint): ReadSession {
        return ReadSession.fromStore(store, floor, 'fixed');
    }

    private static fromStore(
        store: PrefixedStoreClient,
        configuredFloor: bigint | undefined,
        policy: ReadPolicy,
    ): ReadSession {
        const binding = prefixedClientBindings.get(store);
        if (!binding) {
            throw new TypeError('invalid PrefixedStoreClient');
        }
        const session = new ReadSession(binding.client, binding.keyPrefix, configuredFloor);
        session.policy = policy;
        return session;
    }

    /** Minimum Store sequence requested by subsequent reads. */
    minSequenceNumber(): bigint | undefined {
        return this.policy === 'fixed'
            ? this.configuredFloor
            : maxSequenceNumber(this.configuredFloor, this.state.sequence);
    }

    /** Highest Store sequence observed by this session. */
    evaluatedSequence(): bigint | undefined {
        return this.state.sequence;
    }

    /**
     * Record the sequence a write committed at, with the same effect as a read observation.
     */
    observeWrite(sequenceNumber: bigint): void {
        if (typeof sequenceNumber !== 'bigint') {
            throw new TypeError('write sequence number must be a bigint');
        }
        if (sequenceNumber < 0n || sequenceNumber > MAX_U64) {
            throw new RangeError('write sequence number must fit in u64');
        }
        this.observeSequence(sequenceNumber);
    }

    /** Return a handle that shares observations and retains this handle's policy and floor. */
    clone(): ReadSession {
        const session = new ReadSession(this.client, this.keyPrefix, this.configuredFloor);
        session.policy = this.policy;
        session.state = this.state;
        return session;
    }

    /**
     * Derive a reader with at least the requested minimum sequence.
     *
     * The derived handle's floor is at least `minSequenceNumber`. The parent floor is unchanged,
     * and the requirement does not count as an observation.
     */
    withMinSequenceNumber(minSequenceNumber: bigint): ReadSession {
        const session = this.clone();
        const requested = normalizeMinSequenceNumber(minSequenceNumber);
        if (requested === undefined) {
            return session;
        }
        const current = this.minSequenceNumber();
        if (current === undefined || requested > current) {
            session.configuredFloor = requested;
        }
        return session;
    }

    /** Share this session's observations with another store handle for the same Store. */
    withStore(store: PrefixedStoreClient): ReadSession {
        const binding = prefixedClientBindings.get(store);
        if (!binding) {
            throw new TypeError('invalid PrefixedStoreClient');
        }
        const session = this.clone();
        session.client = binding.client;
        session.keyPrefix = binding.keyPrefix;
        return session;
    }

    private observe(detail: Detail): void {
        this.observeSequence(detail.sequenceNumber);
    }

    private observeSequence(sequenceNumber: bigint): void {
        if (this.state.sequence === undefined || sequenceNumber > this.state.sequence) {
            this.state.sequence = sequenceNumber;
        }
    }

    async get(key: Uint8Array, options?: CallOptions): Promise<GetResult | null> {
        return performGet(
            this.client,
            key,
            this.minSequenceNumber(),
            (detail) => this.observe(detail),
            this.keyPrefix,
            options,
        );
    }

    async getMany(
        keys: Uint8Array[],
        batchSize?: number,
        onChunk?: (entries: GetManyResultItem[]) => void,
        options?: CallOptions,
    ): Promise<GetManyResultItem[]> {
        return performGetMany(
            this.client,
            keys,
            batchSize,
            onChunk,
            this.minSequenceNumber(),
            (detail) => this.observe(detail),
            this.keyPrefix,
            options,
        );
    }

    async range(
        start?: Uint8Array,
        end?: Uint8Array,
        limit?: number,
        batchSize: number = 4096,
        mode: RangeMode = RangeMode.FORWARD,
        options?: CallOptions,
    ): Promise<RangeResult> {
        return performRange(
            this.client,
            start,
            end,
            limit,
            batchSize,
            mode,
            this.minSequenceNumber(),
            (detail) => this.observe(detail),
            this.keyPrefix,
            options,
        );
    }

    /**
     * Read several ranges at one sequence number, at or after the session's floor.
     *
     * @param ranges 1 to 4,096 ranges. `results` is indexed like this list.
     * @param batchSize Most rows the server puts in one frame, from 1 to 4294967295. The server
     * lowers it to 4,096 if it is larger. It does not limit the rows returned.
     */
    async rangeMany(
        ranges: readonly RangeManyRange[],
        batchSize: number = 4096,
        options?: CallOptions,
    ): Promise<RangeManyResponse> {
        return performRangeMany(
            this.client,
            ranges,
            batchSize,
            this.minSequenceNumber(),
            (detail) => this.observe(detail),
            this.keyPrefix,
            options,
        );
    }

    rangeReduce(
        start: Uint8Array,
        end: Uint8Array,
        params: ReduceParams,
        options?: CallOptions,
    ): AsyncIterable<ReduceResponse> {
        return performReduce(
            this.client,
            copyKey(start),
            copyKey(end),
            copyReduceParams(params),
            () => this.minSequenceNumber(),
            (detail) => this.observe(detail),
            this.keyPrefix,
            options,
        );
    }

    /**
     * Run one reduction per range, all at one sequence number, in one `ReduceMany` request. Each
     * range names its entry of `params`, and the server rejects a request with an entry no range
     * names. Results arrive in request order. Opening the stream
     * and its first frame are retried, later frames are not. The server sends a frame when it is
     * full or the response ends, so every reduction of a one-frame response has finished by the
     * time that frame arrives. Only a failure while the stream then closes is left without a retry.
     */
    rangeReduceMany(
        params: readonly ReduceParams[],
        ranges: readonly ReduceManyRange[],
        options?: CallOptions,
    ): AsyncIterable<ReduceManyFrame> {
        return performReduceMany(
            this.client,
            copyReduceManyInput(params, ranges),
            () => this.minSequenceNumber(),
            (detail) => this.observe(detail),
            this.keyPrefix,
            options,
        );
    }

    /** Read a historical batch. */
    async getBatch(sequenceNumber: bigint, options?: CallOptions): Promise<StoreBatch | null> {
        const batch = await performGetBatch(this.client, sequenceNumber, this.keyPrefix, options);
        if (batch !== null) {
            this.observeSequence(batch.sequenceNumber);
        }
        return batch;
    }

    /** Subscribe to log batches, recording each batch's sequence before delivery. */
    subscribe(
        filter: StreamFilter,
        options?: CallOptions,
    ): AsyncIterable<StoreBatch> {
        const snapshot = copyStreamFilter(filter);
        return (async function* (session: ReadSession) {
            for await (const batch of performSubscribe(
                session.client,
                snapshot,
                session.keyPrefix,
                options,
            )) {
                session.observeSequence(batch.sequenceNumber);
                yield batch;
            }
        })(this);
    }
}

export class PrefixedStoreClient {
    constructor(
        private readonly client: StoreClient,
        private readonly keyPrefix?: StoreKeyPrefix,
    ) {
        prefixedClientBindings.set(this, { client, keyPrefix });
    }

    encodeStoreKey(key: Uint8Array): Uint8Array {
        return encodeStoreKey(this.keyPrefix, key);
    }

    decodeStoreKey(key: Uint8Array): Uint8Array {
        return decodeStoreKey(this.keyPrefix, key);
    }

    createSession(): ReadSession {
        return ReadSession.monotonic(this);
    }

    createSessionWithMinSequenceNumber(minSequenceNumber: bigint): ReadSession {
        return ReadSession.monotonic(this, minSequenceNumber);
    }

    /** Limits used by this client's Put validation and batch splitting. */
    get putLimits(): Readonly<Required<PutLimits>> {
        return this.client.putLimits;
    }

    async put(key: Uint8Array, value: Uint8Array | Buffer, options?: CallOptions): Promise<bigint> {
        return this.putMany([{ key, value }], options);
    }

    async putMany(
        kvs: { key: Uint8Array; value: Uint8Array | Buffer }[],
        options?: CallOptions,
    ): Promise<bigint> {
        return performPut(this.client, kvs.map((kv) => create(EntrySchema, {
            key: this.encodeStoreKey(kv.key),
            value: toUint8Array(kv.value),
        })), options);
    }

    async putPrepared(batch: StoreWriteBatch, options?: CallOptions): Promise<bigint> {
        return performPut(this.client, batch.entries(), options);
    }

    async get(
        key: Uint8Array,
        minSequenceNumber?: bigint,
        options?: CallOptions,
    ): Promise<GetResult | null> {
        return performGet(this.client, key, minSequenceNumber, undefined, this.keyPrefix, options);
    }

    async getMany(
        keys: Uint8Array[],
        batchSize?: number,
        onChunk?: (entries: GetManyResultItem[]) => void,
        minSequenceNumber?: bigint,
        options?: CallOptions,
    ): Promise<GetManyResultItem[]> {
        return performGetMany(
            this.client,
            keys,
            batchSize,
            onChunk,
            minSequenceNumber,
            undefined,
            this.keyPrefix,
            options,
        );
    }

    async range(
        start?: Uint8Array,
        end?: Uint8Array,
        limit?: number,
        batchSize: number = 4096,
        mode: RangeMode = RangeMode.FORWARD,
        minSequenceNumber?: bigint,
        options?: CallOptions,
    ): Promise<RangeResult> {
        return performRange(
            this.client,
            start,
            end,
            limit,
            batchSize,
            mode,
            minSequenceNumber,
            undefined,
            this.keyPrefix,
            options,
        );
    }

    /**
     * Read several ranges at one sequence number in one `RangeMany` request.
     *
     * @param ranges 1 to 4,096 ranges. `results` is indexed like this list.
     * @param batchSize Most rows the server puts in one frame, from 1 to 4294967295. The server
     * lowers it to 4,096 if it is larger. It does not limit the rows returned.
     * @param minSequenceNumber Read a state at or after this sequence number.
     */
    async rangeMany(
        ranges: readonly RangeManyRange[],
        batchSize: number = 4096,
        minSequenceNumber?: bigint,
        options?: CallOptions,
    ): Promise<RangeManyResponse> {
        return performRangeMany(
            this.client,
            ranges,
            batchSize,
            minSequenceNumber,
            undefined,
            this.keyPrefix,
            options,
        );
    }

    /**
     * Sends `policies` in one Prune request, under this client's key prefix when it has one. The
     * request replaces every policy the Store holds, including policies sent under other key
     * prefixes, so send every policy that should hold in one request. A stored policy also
     * applies to keys written after the request. Pruning is best effort. Keys a policy selects
     * can stay readable for a while, and keys can still be removed for a while after a request
     * replaces the policy that selected them.
     */
    async prune(policies: Policy[], options?: CallOptions): Promise<void> {
        const req = create(PruneRequestSchema, { policies: prefixPolicies(policies, this.keyPrefix) });
        try {
            await this.client.prune.prune(req, options);
        } catch (e) {
            mapConnectToHttpError(e, this.client.credential);
        }
    }

    rangeReduce(
        start: Uint8Array,
        end: Uint8Array,
        params: ReduceParams,
        minSequenceNumber?: bigint,
        options?: CallOptions,
    ): AsyncIterable<ReduceResponse> {
        return performReduce(
            this.client,
            copyKey(start),
            copyKey(end),
            copyReduceParams(params),
            () => minSequenceNumber,
            undefined,
            this.keyPrefix,
            options,
        );
    }

    /**
     * Run one reduction per range, all at one sequence number, in one `ReduceMany` request. Each
     * range names its entry of `params`, and the server rejects a request with an entry no range
     * names. Results arrive in request order. Opening the stream
     * and its first frame are retried, later frames are not. The server sends a frame when it is
     * full or the response ends, so every reduction of a one-frame response has finished by the
     * time that frame arrives. Only a failure while the stream then closes is left without a retry.
     */
    rangeReduceMany(
        params: readonly ReduceParams[],
        ranges: readonly ReduceManyRange[],
        minSequenceNumber?: bigint,
        options?: CallOptions,
    ): AsyncIterable<ReduceManyFrame> {
        return performReduceMany(
            this.client,
            copyReduceManyInput(params, ranges),
            () => minSequenceNumber,
            undefined,
            this.keyPrefix,
            options,
        );
    }

    async getBatch(sequenceNumber: bigint, options?: CallOptions): Promise<StoreBatch | null> {
        return performGetBatch(this.client, sequenceNumber, this.keyPrefix, options);
    }

    subscribe(
        filter: StreamFilter,
        options?: CallOptions,
    ): AsyncIterable<StoreBatch> {
        return performSubscribe(this.client, copyStreamFilter(filter), this.keyPrefix, options);
    }
}
