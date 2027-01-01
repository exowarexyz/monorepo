import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import { slh_dsa_shake_128s } from '@noble/post-quantum/slh-dsa.js';
import {
  bytesToHex,
  concatBytes,
  hexToBytes,
  keccak256,
  numberToBytes,
  stringToBytes,
  type Address,
  type Hex,
} from 'viem';
import {
  AA_CRYPTO_NAMESPACE,
  DOMAIN_AA_POP,
  DOMAIN_AA_SIG,
  KEY_BLOB_PREFIX,
  KeyType,
  TxAuthRole,
  maxSignatureLengthForKeyType,
  type AccountKeyRole,
  type KeyTypeValue,
} from './constants.js';

const DOMAIN_AA_POP_BYTES = stringToBytes(DOMAIN_AA_POP);
const DOMAIN_AA_SIG_BYTES = stringToBytes(DOMAIN_AA_SIG);
const AA_CRYPTO_NAMESPACE_BYTES = stringToBytes(AA_CRYPTO_NAMESPACE);

/** Signer for transaction witnesses and proofs of possession. */
export interface PqSigner {
  /** WOTS+C signing requires a wallet that durably reserves each one-time key. */
  readonly keyType: Exclude<KeyTypeValue, typeof KeyType.WotsC>;
  /** Canonical public key bytes. */
  readonly publicKey: Hex;
  /** Conservative maximum signature length in bytes (used for pre-signing gas estimation). */
  readonly maxSignatureLength: number;
  /** Signs a 32-byte digest using Commonware account namespace framing. */
  sign(digest: Hex): Promise<Hex>;
}

/** Options for a stateless signer. */
export interface CreateSignerOptions {
  /** Use 48 bytes for SLH-DSA or 32 for ML-DSA. Omit for a random key. */
  seed?: Hex | Uint8Array;
  /** Use deterministic signatures for test vectors. Signing is randomized by default. */
  deterministic?: boolean;
}

/** Encodes a non-negative integer as unsigned LEB128 (matching `commonware_codec::varint`). */
export function encodeUleb128(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) {
    throw new Error(`Invalid ULEB128 integer: ${value}`);
  }
  const out: number[] = [];
  let v = value;
  do {
    let byte = v & 0x7f;
    v = Math.floor(v / 128);
    if (v !== 0) {
      byte |= 0x80;
    }
    out.push(byte);
  } while (v !== 0);
  return new Uint8Array(out);
}

/**
 * Commonware `union_unique(namespace, msg)` framing: `uleb128(namespace.length) || namespace || msg`.
 *
 * Matches `commonware_utils::union_unique` bit-for-bit.
 */
export function unionUnique(namespace: Uint8Array, msg: Uint8Array): Uint8Array {
  return concatBytes([encodeUleb128(namespace.length), namespace, msg]);
}

function publicKeyLength(keyType: number): number {
  switch (keyType) {
    case KeyType.FnDsa512Draft:
      return 897;
    case KeyType.FnDsa1024Draft:
      return 1_793;
    case KeyType.MlDsa44:
      return ml_dsa44.lengths.publicKey!;
    case KeyType.MlDsa65:
      return ml_dsa65.lengths.publicKey!;
    case KeyType.MlDsa87:
      return ml_dsa87.lengths.publicKey!;
    case KeyType.WotsC:
      return 32;
    case KeyType.SlhDsaShake128s:
      return slh_dsa_shake_128s.lengths.publicKey!;
    default:
      throw new Error(`Unsupported key type: ${keyType}`);
  }
}

export function validatePublicKeyLength(keyType: number, byteLength: number): void {
  const expected = publicKeyLength(keyType);
  if (byteLength !== expected) {
    throw new Error(`Invalid public key length for key type ${keyType}: expected ${expected} bytes`);
  }
}

/** Encodes a content-addressed `CodeQmdb` key blob: `0xefaa01 || keyType (1B) || pubkey`. */
export function encodeKeyBlob(keyType: number, pubkey: Hex): Hex {
  validatePublicKeyLength(keyType, (pubkey.length - 2) / 2);
  const pkBytes = hexToBytes(pubkey);
  return bytesToHex(concatBytes([KEY_BLOB_PREFIX, new Uint8Array([keyType]), pkBytes]));
}

/** Computes the canonical `key_id` (`keccak256(0xefaa01 || keyType || pubkey)`). */
export function computeKeyId(keyType: number, pubkey: Hex): Hex {
  return keccak256(encodeKeyBlob(keyType, pubkey));
}

/**
 * Computes the Proof-of-Possession (PoP) digest required by `IAccountManager (0x0201)` for
 * `addFullAccessKey`, `addFunctionCallKey`, and `rotateKey`.
 */
export function computePopDigest(params: {
  chainId: number | bigint;
  account: Address;
  keyId: Hex;
  role: AccountKeyRole;
  weight: number;
}): Hex {
  if (params.role !== TxAuthRole.FullAccess && params.role !== TxAuthRole.FunctionCall) {
    throw new Error(`Unsupported account key role: ${params.role}`);
  }
  const chainId = typeof params.chainId === 'bigint' ? params.chainId : BigInt(params.chainId);
  return keccak256(
    concatBytes([
      DOMAIN_AA_POP_BYTES,
      numberToBytes(chainId, { size: 8 }),
      hexToBytes(params.account),
      hexToBytes(params.keyId),
      new Uint8Array([params.role]),
      numberToBytes(BigInt(params.weight), { size: 2 }),
    ]),
  );
}

/**
 * Computes the domain-separated digest verified by `IAccountManager (0x0201).isValidSignature()`.
 */
export function computeEip1271Digest(params: {
  chainId: number | bigint;
  account: Address;
  appHash: Hex;
}): Hex {
  const chainId = typeof params.chainId === 'bigint' ? params.chainId : BigInt(params.chainId);
  return keccak256(
    concatBytes([
      DOMAIN_AA_SIG_BYTES,
      numberToBytes(chainId, { size: 8 }),
      hexToBytes(params.account),
      hexToBytes(params.appHash),
    ]),
  );
}

function resolveSeed(seed: Hex | Uint8Array | undefined, length: number): Uint8Array {
  if (seed === undefined) {
    return crypto.getRandomValues(new Uint8Array(length));
  }
  if (typeof seed === 'string' && !/^0x(?:[0-9a-fA-F]{2})+$/.test(seed)) {
    throw new Error('Expected a hex seed with two digits per byte');
  }
  const bytes = typeof seed === 'string' ? hexToBytes(seed) : new Uint8Array(seed);
  if (bytes.length !== length) {
    throw new Error(`Expected ${length}-byte seed, got ${bytes.length} bytes`);
  }
  return bytes;
}

function createStatelessSigner(
  impl: typeof ml_dsa65 | typeof slh_dsa_shake_128s,
  keyType: PqSigner['keyType'],
  options: CreateSignerOptions = {},
): PqSigner {
  const seed = resolveSeed(options.seed, keyType === KeyType.SlhDsaShake128s ? 48 : 32);
  const { publicKey, secretKey } = impl.keygen(seed);
  const pkHex = bytesToHex(publicKey);
  const deterministic = options.deterministic ?? false;
  const maxSignatureLength = maxSignatureLengthForKeyType(keyType);

  return {
    keyType,
    publicKey: pkHex,
    maxSignatureLength,
    async sign(digest: Hex): Promise<Hex> {
      const digestBytes = hexToBytes(digest);
      if (digestBytes.length !== 32) {
        throw new Error(`Expected 32-byte signing digest, got ${digestBytes.length} bytes`);
      }
      const msg = unionUnique(AA_CRYPTO_NAMESPACE_BYTES, digestBytes);
      const sig = deterministic
        ? impl.sign(msg, secretKey, { extraEntropy: false })
        : impl.sign(msg, secretKey);
      return bytesToHex(sig);
    },
  };
}

export function createMlDsa44Signer(options?: CreateSignerOptions): PqSigner {
  return createStatelessSigner(ml_dsa44, KeyType.MlDsa44, options);
}

export function createMlDsa65Signer(options?: CreateSignerOptions): PqSigner {
  return createStatelessSigner(ml_dsa65, KeyType.MlDsa65, options);
}

export function createMlDsa87Signer(options?: CreateSignerOptions): PqSigner {
  return createStatelessSigner(ml_dsa87, KeyType.MlDsa87, options);
}

export function createSlhDsaShake128sSigner(options?: CreateSignerOptions): PqSigner {
  return createStatelessSigner(slh_dsa_shake_128s, KeyType.SlhDsaShake128s, options);
}

/** Verify a stateless ML-DSA or SLH-DSA signature under the account namespace. */
export function verifyCommonwareSignature(
  keyType: KeyTypeValue,
  publicKey: Hex,
  digest: Hex,
  signature: Hex,
): boolean {
  if (digest.length !== 66 || signature.length % 2 || publicKey.length % 2) return false;
  const digestBytes = hexToBytes(digest);
  const pkBytes = hexToBytes(publicKey);
  const sigBytes = hexToBytes(signature);
  if (digestBytes.length !== 32 || sigBytes.length !== maxSignatureLengthForKeyType(keyType)) {
    return false;
  }
  const msg = unionUnique(AA_CRYPTO_NAMESPACE_BYTES, digestBytes);

  switch (keyType) {
    case KeyType.MlDsa44:
      return (
        pkBytes.length === ml_dsa44.lengths.publicKey && ml_dsa44.verify(sigBytes, msg, pkBytes)
      );
    case KeyType.MlDsa65:
      return (
        pkBytes.length === ml_dsa65.lengths.publicKey && ml_dsa65.verify(sigBytes, msg, pkBytes)
      );
    case KeyType.MlDsa87:
      return (
        pkBytes.length === ml_dsa87.lengths.publicKey && ml_dsa87.verify(sigBytes, msg, pkBytes)
      );
    case KeyType.SlhDsaShake128s:
      return (
        pkBytes.length === slh_dsa_shake_128s.lengths.publicKey &&
        slh_dsa_shake_128s.verify(sigBytes, msg, pkBytes)
      );
    default:
      throw new Error(`Local verification not built-in for keyType 0x${keyType.toString(16)}`);
  }
}
