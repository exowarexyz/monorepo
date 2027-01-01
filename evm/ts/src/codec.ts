import {
  bytesToBigInt,
  bytesToHex,
  concatBytes,
  fromRlp,
  getAddress,
  hexToBytes,
  keccak256,
  numberToBytes,
  stringToBytes,
  toFunctionSelector,
  toRlp,
  type AccessList,
  type Address,
  type Hex,
} from 'viem';
import {
  AaAuthMode,
  DOMAIN_AA_TX,
  DOMAIN_PQ_ADDR,
  KeyType,
  MAX_AA_SIGNERS,
  MAX_BOOTSTRAP_KEYS,
  TX_AA_NATIVE_TYPE,
  VALIDATOR_PRECOMPILE_ADDRESS,
  isAccountAuthMode,
  maxSignatureLengthForKeyType,
  type AaAuthModeValue,
} from './constants.js';
import { validatePublicKeyLength } from './crypto.js';

/** One key entry inside a counterfactual `BootstrapSpec`. */
export interface BootstrapKey {
  keyType: number;
  pubkey: Hex;
  weight: number;
}

/** Counterfactual PQ-from-Block-0 account specification committed to in its address. */
export interface BootstrapSpec {
  salt: Hex;
  threshold: number;
  keys: readonly BootstrapKey[];
}

/** One co-signer witness attached to a `0x7a` transaction. */
export interface AaSignerWitness {
  keySlot: number;
  signature: Hex;
}

/** Full Commonware EIP-2718 `0x7a` (`TxAaNative`) transaction object. */
export interface TxAaNative {
  chainId: number | bigint;
  sender: Address;
  authMode: AaAuthModeValue;
  nonceKey: number;
  nonce: bigint;
  maxPriorityFeePerGas: bigint;
  maxFeePerGas: bigint;
  gasLimit: bigint;
  to: Address | null;
  value: bigint;
  data: Hex;
  accessList: AccessList;
  accessMode: number;
  bootstrapSpec: Hex;
  signers: readonly AaSignerWitness[];
}

type RlpRecursive = Uint8Array | RlpRecursive[];

const DOMAIN_AA_TX_BYTES = stringToBytes(DOMAIN_AA_TX);
const DOMAIN_PQ_ADDR_BYTES = stringToBytes(DOMAIN_PQ_ADDR);
const REGISTER_VOTE_KEYS = toFunctionSelector('registerVoteKeys(uint16,bytes,bytes)');
const SIGNAL_UPGRADE = toFunctionSelector('signalUpgrade(uint16,bytes,uint64,bytes32,bytes)');

/** Encodes a non-negative integer in canonical minimal big-endian RLP form (`0 -> []`). */
export function rlpUint(value: number | bigint): Uint8Array {
  const v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) {
    throw new Error(`RLP integer must be non-negative, got ${v}`);
  }
  if (v === 0n) {
    return new Uint8Array(0);
  }
  return numberToBytes(v);
}

function rlpBytesToBigInt(bytes: Uint8Array, width: number): bigint {
  if (bytes.length > width) {
    throw new Error(`RLP integer exceeds ${width} bytes`);
  }
  if (bytes.length === 0) {
    return 0n;
  }
  if (bytes[0] === 0) {
    throw new Error('Non-canonical RLP integer with leading zero byte');
  }
  return bytesToBigInt(bytes);
}

function fixedUintBytes(value: number | bigint, byteLen: number): Uint8Array {
  const v = typeof value === 'bigint' ? value : BigInt(value);
  if (v < 0n) {
    throw new Error(`Unsigned integer must be non-negative, got ${v}`);
  }
  return numberToBytes(v, { size: byteLen });
}

function addressBytes(addr: Address): Uint8Array {
  const b = hexToBytes(addr);
  if (b.length !== 20) {
    throw new Error(`Expected 20-byte address, got ${b.length} bytes`);
  }
  return b;
}

function hash32Bytes(h: Hex): Uint8Array {
  const b = hexToBytes(h);
  if (b.length !== 32) {
    throw new Error(`Expected 32-byte hash, got ${b.length} bytes`);
  }
  return b;
}

/** Encodes an EIP-2930 `AccessList` into canonical RLP bytes. */
export function encodeAccessListRlp(accessList: AccessList): Uint8Array {
  const items: RlpRecursive[] = accessList.map((entry) => [
    addressBytes(entry.address),
    entry.storageKeys.map((k) => hash32Bytes(k)),
  ]);
  return toRlp(items, 'bytes');
}

function validateBootstrapHeader(threshold: number, keyCount: number): void {
  if (keyCount === 0 || keyCount > MAX_BOOTSTRAP_KEYS) {
    throw new Error('Invalid BootstrapSpec key count');
  }
  if (!Number.isInteger(threshold) || threshold < 1 || threshold > 0xffff) {
    throw new Error(`BootstrapSpec threshold out of range: ${threshold}`);
  }
}

function validateBootstrapKey(keyType: number, weight: number, publicKeyLength: number): void {
  if (!Number.isInteger(weight) || weight < 1 || weight > 0xffff) {
    throw new Error(`BootstrapSpec key weight out of range: ${weight}`);
  }
  validatePublicKeyLength(keyType, publicKeyLength);
}

/** RLP-encodes a `BootstrapSpec` matching `commonware_evm_rules::BootstrapSpec::to_rlp_bytes()`. */
export function encodeBootstrapSpec(spec: BootstrapSpec): Hex {
  validateBootstrapHeader(spec.threshold, spec.keys.length);
  const rlp: RlpRecursive[] = [
    hash32Bytes(spec.salt),
    rlpUint(spec.threshold),
    spec.keys.map((k) => {
      validateBootstrapKey(k.keyType, k.weight, (k.pubkey.length - 2) / 2);
      return [rlpUint(k.keyType), hexToBytes(k.pubkey), rlpUint(k.weight)];
    }),
  ];
  return toRlp(rlp, 'hex');
}

/** Decodes an RLP-encoded `BootstrapSpec` strictly (rejecting malformed items). */
export function decodeBootstrapSpec(raw: Hex): BootstrapSpec {
  const decoded = fromRlp(raw, 'bytes');
  if (!Array.isArray(decoded) || decoded.length !== 3) {
    throw new Error('Invalid BootstrapSpec RLP: expected 3-element list');
  }
  const [saltNode, thresholdNode, keysNode] = decoded;
  if (
    !(saltNode instanceof Uint8Array) ||
    saltNode.length !== 32 ||
    !(thresholdNode instanceof Uint8Array) ||
    !Array.isArray(keysNode)
  ) {
    throw new Error('Invalid BootstrapSpec RLP field types');
  }
  const threshold = Number(rlpBytesToBigInt(thresholdNode, 2));
  validateBootstrapHeader(threshold, keysNode.length);
  const keys: BootstrapKey[] = keysNode.map((item) => {
    if (!Array.isArray(item) || item.length !== 3) {
      throw new Error('Invalid BootstrapKey RLP');
    }
    const [kt, pk, w] = item;
    if (!(kt instanceof Uint8Array) || !(pk instanceof Uint8Array) || !(w instanceof Uint8Array)) {
      throw new Error('Invalid BootstrapKey RLP field types');
    }
    const keyType = Number(rlpBytesToBigInt(kt, 1));
    const weight = Number(rlpBytesToBigInt(w, 2));
    validateBootstrapKey(keyType, weight, pk.length);
    return { keyType, pubkey: bytesToHex(pk), weight };
  });
  return {
    salt: bytesToHex(saltNode),
    threshold,
    keys,
  };
}

/**
 * Derives the deterministic counterfactual PQ-from-Block-0 Ethereum address for `spec`.
 *
 * Matches `keccak256("_COMMONWARE_EVM_PQ_ADDR_V1" || rlp(spec))[12..32]`.
 */
export function computePqAddress(spec: BootstrapSpec): Address {
  const rlpBytes = hexToBytes(encodeBootstrapSpec(spec));
  const hash = keccak256(concatBytes([DOMAIN_PQ_ADDR_BYTES, rlpBytes]), 'bytes');
  return getAddress(bytesToHex(hash.subarray(12, 32)));
}

export function validateKeySlot(slot: number): void {
  if (!Number.isInteger(slot) || slot < 1 || slot > 0xffff) {
    throw new Error(`Invalid key slot: ${slot}`);
  }
}

function validateSignerCount(authMode: AaAuthModeValue, count: number): void {
  if (authMode === AaAuthMode.VoteKeys) {
    if (count !== 0) throw new Error('VoteKeys requires empty account witnesses');
    return;
  }
  if (!isAccountAuthMode(authMode)) {
    throw new Error(`Unsupported authMode: ${authMode}`);
  }
  if (count === 0 || count > MAX_AA_SIGNERS) {
    throw new Error(`Invalid signer count: ${count}`);
  }
}

function validateSignerSlot(slot: number, previous?: number): void {
  validateKeySlot(slot);
  if (previous !== undefined && previous >= slot) {
    throw new Error('Signer slots must be strictly sorted ascending without duplicates');
  }
}

function validateSignatureLength(length: number): void {
  if (
    !Number.isInteger(length) ||
    length < 1 ||
    length > maxSignatureLengthForKeyType(KeyType.SlhDsaShake128s)
  ) {
    throw new Error('Invalid signer signature length');
  }
}

/**
 * Computes the non-malleable domain-separated signing digest for a `0x7a` transaction.
 *
 * Matches `commonware_evm_rules::TxAaNative::signing_digest()` bit-for-bit, committing to
 * `DOMAIN_AA_TX`, every execution parameter, `keccak256(data)`, `keccak256(rlp(accessList))`,
 * `keccak256(bootstrapSpec)`, and the exact sorted signer slot list.
 */
export function computeAaSigningDigest(
  tx: Omit<TxAaNative, 'signers'> & {
    signerSlots?: readonly number[];
    signers?: readonly Pick<AaSignerWitness, 'keySlot'>[];
  },
): Hex {
  const slots = tx.signerSlots ? [...tx.signerSlots] : (tx.signers ?? []).map((s) => s.keySlot);
  validateSignerCount(tx.authMode, slots.length);
  for (let i = 0; i < slots.length; i++) {
    validateSignerSlot(slots[i]!, slots[i - 1]);
  }

  const dataHash = keccak256(hexToBytes(tx.data), 'bytes');
  const accessListHash = keccak256(encodeAccessListRlp(tx.accessList), 'bytes');
  const bootstrapHash = keccak256(hexToBytes(tx.bootstrapSpec), 'bytes');

  const toPart =
    tx.to === null ? new Uint8Array([0]) : concatBytes([new Uint8Array([1]), addressBytes(tx.to)]);

  const parts: Uint8Array[] = [
    DOMAIN_AA_TX_BYTES,
    fixedUintBytes(tx.chainId, 8),
    addressBytes(tx.sender),
    fixedUintBytes(tx.authMode, 1),
    fixedUintBytes(tx.nonceKey, 2),
    fixedUintBytes(tx.nonce, 8),
    fixedUintBytes(tx.maxPriorityFeePerGas, 16),
    fixedUintBytes(tx.maxFeePerGas, 16),
    fixedUintBytes(tx.gasLimit, 8),
    toPart,
    fixedUintBytes(tx.value, 32),
    dataHash,
    accessListHash,
    fixedUintBytes(tx.accessMode, 1),
    bootstrapHash,
    fixedUintBytes(slots.length, 2),
    ...slots.map((slot) => fixedUintBytes(slot, 2)),
  ];

  return keccak256(concatBytes(parts));
}

/** Checks envelope structure. The validator authenticates account witnesses and voting records. */
export function validateAaTransactionStateless(tx: TxAaNative): void {
  validateSignerCount(tx.authMode, tx.signers.length);
  if (tx.accessMode !== 0) {
    throw new Error(`Unsupported accessMode: ${tx.accessMode}`);
  }
  if (tx.maxPriorityFeePerGas > tx.maxFeePerGas) {
    throw new Error('maxPriorityFeePerGas cannot exceed maxFeePerGas');
  }
  if (tx.authMode === AaAuthMode.VoteKeys) {
    const selector = tx.data.slice(0, 10).toLowerCase();
    if (
      tx.to !== VALIDATOR_PRECOMPILE_ADDRESS ||
      tx.value !== 0n ||
      tx.maxFeePerGas !== 0n ||
      tx.maxPriorityFeePerGas !== 0n ||
      tx.nonceKey !== 0 ||
      tx.bootstrapSpec !== '0x' ||
      (selector !== REGISTER_VOTE_KEYS && selector !== SIGNAL_UPGRADE)
    ) {
      throw new Error('Invalid VoteKeys envelope');
    }
    return;
  }

  for (let i = 0; i < tx.signers.length; i++) {
    const { keySlot, signature } = tx.signers[i]!;
    validateSignerSlot(keySlot, tx.signers[i - 1]?.keySlot);
    validateSignatureLength((signature.length - 2) / 2);
  }
  if (tx.authMode === AaAuthMode.BootstrapPq) {
    if (tx.nonceKey !== 0 || tx.nonce !== 0n) {
      throw new Error('BootstrapPq requires nonceKey == 0 and nonce == 0');
    }
    const spec = decodeBootstrapSpec(tx.bootstrapSpec);
    if (computePqAddress(spec) !== getAddress(tx.sender)) {
      throw new Error('BootstrapSpec does not match sender');
    }

    // Only an opening identifies the signing scheme without querying the validator.
    for (const { keySlot, signature } of tx.signers) {
      const key = spec.keys[keySlot - 1];
      if (!key) throw new Error('Unknown BootstrapPq signer slot');
      if (key.keyType !== KeyType.WotsC) continue;
      // cursor (8) | successor (16) | signature (240)
      const witness = hexToBytes(signature);
      if (
        witness.length !== maxSignatureLengthForKeyType(KeyType.WotsC) ||
        bytesToBigInt(witness.subarray(0, 8)) !== 0n
      ) {
        throw new Error('Invalid WOTS+C opening witness');
      }
    }
  } else if (tx.bootstrapSpec !== '0x') {
    throw new Error('bootstrapSpec must be empty unless authMode == BootstrapPq');
  }
  if (tx.authMode === AaAuthMode.Registered && tx.nonceKey !== 0) {
    if (tx.signers.length !== 1 || tx.signers[0]!.keySlot !== tx.nonceKey) {
      throw new Error('FunctionCall tx requires single signer matching nonceKey');
    }
    if (tx.value !== 0n) {
      throw new Error('FunctionCall tx must have value == 0');
    }
    if (tx.to === null) {
      throw new Error('FunctionCall tx cannot deploy contracts');
    }
    const target = BigInt(tx.to);
    if (target === BigInt(tx.sender) || target <= 0x20n || (target >= 0x200n && target <= 0x2ffn)) {
      throw new Error('FunctionCall cannot target the sender, zero address or a precompile');
    }
    if (hexToBytes(tx.data).length < 4) {
      throw new Error('FunctionCall tx requires at least 4 bytes of calldata selector');
    }
  }
}

/** The signed transaction and the data floor count the same framed witnesses. */
export function witnessList(
  witnesses: readonly { keySlot: number; signature: Hex | Uint8Array }[],
): [Uint8Array, Uint8Array][] {
  return witnesses.map(({ keySlot, signature }) => {
    validateKeySlot(keySlot);
    const bytes = typeof signature === 'string' ? hexToBytes(signature) : signature;
    return [rlpUint(keySlot), bytes];
  });
}

/** Encodes a `TxAaNative` as an EIP-2718 typed transaction (`0x7a || rlp(fields)`). */
export function serializeAaTransaction(tx: TxAaNative): Hex {
  validateAaTransactionStateless(tx);

  const rlpAccessList: RlpRecursive[] = tx.accessList.map((entry) => [
    addressBytes(entry.address),
    entry.storageKeys.map((k) => hash32Bytes(k)),
  ]);
  const payload: RlpRecursive[] = [
    rlpUint(tx.chainId),
    addressBytes(tx.sender),
    rlpUint(tx.authMode),
    rlpUint(tx.nonceKey),
    rlpUint(tx.nonce),
    rlpUint(tx.maxPriorityFeePerGas),
    rlpUint(tx.maxFeePerGas),
    rlpUint(tx.gasLimit),
    tx.to === null ? new Uint8Array(0) : addressBytes(tx.to),
    rlpUint(tx.value),
    hexToBytes(tx.data),
    rlpAccessList,
    rlpUint(tx.accessMode),
    hexToBytes(tx.bootstrapSpec),
    witnessList(tx.signers),
  ];

  const rlpBytes = toRlp(payload, 'bytes');
  const out = new Uint8Array(1 + rlpBytes.length);
  out[0] = TX_AA_NATIVE_TYPE;
  out.set(rlpBytes, 1);
  return bytesToHex(out);
}

/** Decodes an EIP-2718 `0x7a` typed transaction, rejecting malformed or trailing bytes. */
export function parseAaTransaction(raw: Hex): TxAaNative {
  if (raw.length % 2 !== 0) throw new Error('Incomplete hex byte');
  const bytes = hexToBytes(raw);
  if (bytes.length < 2 || bytes[0] !== TX_AA_NATIVE_TYPE) {
    throw new Error('Missing 0x7a transaction type prefix');
  }
  const decoded = fromRlp(bytes.subarray(1), 'bytes');
  if (!Array.isArray(decoded) || decoded.length !== 15) {
    throw new Error('Invalid 0x7a RLP: expected 15 fields');
  }

  const expectBytes = (idx: number): Uint8Array => {
    const v = decoded[idx];
    if (!(v instanceof Uint8Array)) {
      throw new Error(`Invalid 0x7a RLP field ${idx}: expected bytes`);
    }
    return v;
  };

  const chain = rlpBytesToBigInt(expectBytes(0), 8);
  const chainId = chain <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(chain) : chain;
  const senderBytes = expectBytes(1);
  if (senderBytes.length !== 20) {
    throw new Error('Invalid sender length in 0x7a tx');
  }
  const sender = getAddress(bytesToHex(senderBytes));
  const authModeNum = Number(rlpBytesToBigInt(expectBytes(2), 1));
  if (!isAccountAuthMode(authModeNum) && authModeNum !== AaAuthMode.VoteKeys) {
    throw new Error(`Unsupported authMode: ${authModeNum}`);
  }
  const nonceKey = Number(rlpBytesToBigInt(expectBytes(3), 2));
  const nonce = rlpBytesToBigInt(expectBytes(4), 8);
  const maxPriorityFeePerGas = rlpBytesToBigInt(expectBytes(5), 16);
  const maxFeePerGas = rlpBytesToBigInt(expectBytes(6), 16);
  const gasLimit = rlpBytesToBigInt(expectBytes(7), 8);
  const toBytes = expectBytes(8);
  let to: Address | null;
  if (toBytes.length === 0) {
    to = null;
  } else if (toBytes.length === 20) {
    to = getAddress(bytesToHex(toBytes));
  } else {
    throw new Error(`Invalid to length in 0x7a tx: ${toBytes.length}`);
  }
  const value = rlpBytesToBigInt(expectBytes(9), 32);
  const data = bytesToHex(expectBytes(10));

  const alNode = decoded[11];
  if (!Array.isArray(alNode)) {
    throw new Error('Invalid accessList in 0x7a tx');
  }
  const accessList: AccessList = alNode.map((item) => {
    if (!Array.isArray(item) || item.length !== 2) {
      throw new Error('Invalid accessList item');
    }
    const [addrNode, keysNode] = item;
    if (!(addrNode instanceof Uint8Array) || addrNode.length !== 20 || !Array.isArray(keysNode)) {
      throw new Error('Invalid accessList entry fields');
    }
    const storageKeys: Hex[] = keysNode.map((k) => {
      if (!(k instanceof Uint8Array) || k.length !== 32) {
        throw new Error('Invalid accessList storage key');
      }
      return bytesToHex(k);
    });
    return { address: getAddress(bytesToHex(addrNode)), storageKeys };
  });

  const accessMode = Number(rlpBytesToBigInt(expectBytes(12), 1));
  const bootstrapSpec = bytesToHex(expectBytes(13));

  const signersNode = decoded[14];
  if (!Array.isArray(signersNode) || signersNode.length > MAX_AA_SIGNERS) {
    throw new Error('Invalid signers in 0x7a tx');
  }
  const signers: AaSignerWitness[] = signersNode.map((item) => {
    if (!Array.isArray(item) || item.length !== 2) {
      throw new Error('Invalid signer witness item');
    }
    const [slotNode, sigNode] = item;
    if (!(slotNode instanceof Uint8Array) || !(sigNode instanceof Uint8Array)) {
      throw new Error('Invalid signer witness field types');
    }
    return {
      keySlot: Number(rlpBytesToBigInt(slotNode, 2)),
      signature: bytesToHex(sigNode),
    };
  });

  const tx: TxAaNative = {
    chainId,
    sender,
    authMode: authModeNum,
    nonceKey,
    nonce,
    maxPriorityFeePerGas,
    maxFeePerGas,
    gasLimit,
    to,
    value,
    data,
    accessList,
    accessMode,
    bootstrapSpec,
    signers,
  };
  validateAaTransactionStateless(tx);
  return tx;
}

/**
 * Encodes one or more `FullAccess` signatures into the exact byte format expected by
 * `IAccountManager (0x0201).isValidSignature(account, hash, signature)`.
 *
 * ```text
 * one signer        slot | signature
 * multiple signers  0x0000 | count | (slot | length | signature) ...
 * ```
 */
export function encodeEip1271Witnesses(witnesses: readonly AaSignerWitness[]): Hex {
  if (witnesses.length === 0 || witnesses.length > MAX_AA_SIGNERS) {
    throw new Error(`Invalid EIP-1271 witness count: ${witnesses.length}`);
  }
  if (witnesses.length === 1) {
    const w = witnesses[0]!;
    validateKeySlot(w.keySlot);
    validateSignatureLength((w.signature.length - 2) / 2);
    return bytesToHex(concatBytes([fixedUintBytes(w.keySlot, 2), hexToBytes(w.signature)]));
  }
  const sorted = [...witnesses].sort((a, b) => a.keySlot - b.keySlot);
  const parts: Uint8Array[] = [new Uint8Array([0x00, 0x00, sorted.length])];
  for (let i = 0; i < sorted.length; i++) {
    const w = sorted[i]!;
    validateSignerSlot(w.keySlot, sorted[i - 1]?.keySlot);
    validateSignatureLength((w.signature.length - 2) / 2);
    const sigBytes = hexToBytes(w.signature);
    parts.push(fixedUintBytes(w.keySlot, 2), fixedUintBytes(sigBytes.length, 2), sigBytes);
  }
  return bytesToHex(concatBytes(parts));
}

/** Deterministic `0x0201` storage slot for `account`'s `AccountMeta`. */
export function slotAccountMeta(account: Address): Hex {
  return slotHash('aa:meta', account, 0);
}

/** Deterministic `0x0201` storage slot for `(account, nonceKey)` 2D session-key nonce. */
export function slotNonce2d(account: Address, nonceKey: number): Hex {
  return slotHash('aa:n2d', account, nonceKey);
}

function slotHash(tag: string, account: Address, idx: number): Hex {
  return keccak256(
    concatBytes([stringToBytes(tag), addressBytes(account), fixedUintBytes(idx, 2)]),
  );
}
