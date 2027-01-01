import { hexToBytes, size, toRlp, type AccessList, type Hex } from 'viem';
import {
  AaAuthMode,
  BOOTSTRAP_ACCOUNT_META_GAS,
  BOOTSTRAP_STORAGE_GAS_PER_KEY,
  EIP7825_MAX_TX_GAS_LIMIT,
  KEY_BLOB_DEPOSIT_GAS_PER_BYTE,
  KEY_BLOB_LOAD_GAS,
  KeyType,
  MAX_AA_SIGNERS,
  isAccountAuthMode,
  maxSignatureLengthForKeyType,
  verifyGasForKeyType,
  type AccountAuthMode,
} from './constants.js';
import { encodeAccessListRlp, witnessList, type BootstrapSpec } from './codec.js';

const DATA_FLOOR_PER_BYTE = 64n;

/** Signer descriptor used for pre-signing worst-case gas estimation. */
export interface GasSignerDescriptor {
  keyType: number;
  /** Without a slot, reserve room for the widest possible slot number. */
  slot?: number;
  /** Optional tighter maximum signature length (defaults to canonical max for `keyType`). */
  maxSignatureLength?: number;
}

/** Parameters for computing total `0x7a` transaction gas limit before signing. */
export interface EstimateAaGasParams {
  /** Base execution gas returned by raw `eth_estimateGas` (already includes standard 21k + calldata + EVM execution). */
  executionGas: bigint;
  /** Transaction calldata or initcode bytes. */
  data: Hex;
  /** `true` if `to === null` (contract creation). */
  isCreate: boolean;
  /** Optional EIP-2930 access list. */
  accessList?: AccessList;
  /** Authorization mode of the signed envelope. */
  authMode: AccountAuthMode;
  /** Signer descriptors that will sign the transaction. */
  signers: readonly GasSignerDescriptor[];
  /** RLP-encoded key specification for account activation. */
  bootstrapSpecRlp?: Hex;
  /** Keys whose storage costs the first payment must cover. */
  bootstrapSpec?: BootstrapSpec;
  /** Gas per new state byte in the active revision. Zero selects Osaka pricing. */
  stateGasPerByte?: number;
  /** The first call from a session allocates its nonce word. */
  firstSessionCall?: boolean;
  /** Safety margin over the EVM execution portion in basis points (default: `1500` = +15%). */
  executionSafetyMarginBps?: bigint;
}

/** Intrinsic gas and the separate minimum charge for the same data. */
export interface WitnessDataGas {
  standardGas: bigint;
  floorExtraGas: bigint;
}

function intrinsicDataGas(bytes: Uint8Array): bigint {
  let gas = 0;
  for (const byte of bytes) gas += byte === 0 ? 4 : 16;
  return BigInt(gas);
}

/** Intrinsic gas counts raw signature bytes. The floor also covers their RLP framing. */
export function computeWitnessDataGas(
  bootstrapSpec: Hex,
  witnesses: Parameters<typeof witnessList>[0],
): WitnessDataGas {
  const list = witnessList(witnesses);
  let standardGas = intrinsicDataGas(hexToBytes(bootstrapSpec));
  for (const [, signature] of list) {
    standardGas += intrinsicDataGas(signature);
  }
  return {
    standardGas,
    floorExtraGas: BigInt(size(bootstrapSpec) + toRlp(list, 'bytes').length) * DATA_FLOOR_PER_BYTE,
  };
}

/** Reserve each signature's maximum size before signing the gas limit. */
export function computeMaxWitnessDataGas(
  bootstrapSpec: Hex,
  signers: readonly GasSignerDescriptor[],
): WitnessDataGas {
  if (signers.length > MAX_AA_SIGNERS) throw new Error('Too many signers');
  const witnesses = signers.map((signer) => {
    const limit = maxSignatureLengthForKeyType(signer.keyType);
    const length = signer.maxSignatureLength ?? limit;
    if (!Number.isInteger(length) || length < 1 || length > limit) {
      throw new Error('Invalid maximum signature length');
    }
    return { keySlot: signer.slot ?? 0xffff, signature: new Uint8Array(length).fill(0xff) };
  });
  return computeWitnessDataGas(bootstrapSpec, witnesses);
}

/** Apply the flat data floor to calldata and any nonempty encoded access list. */
export function computeBaseIntrinsicAndFloorGas(
  data: Hex,
  isCreate: boolean,
  accessList: AccessList = [],
): { intrinsicGas: bigint; floorGas: bigint } {
  const bytes = hexToBytes(data);
  const createGas = isCreate ? 32_000n + BigInt(Math.ceil(bytes.length / 32)) * 2n : 0n;
  let intrinsicGas = 21_000n + intrinsicDataGas(bytes) + createGas;
  for (const item of accessList) {
    intrinsicGas += 2_400n + BigInt(item.storageKeys.length) * 1_900n;
  }
  const listBytes = accessList.length ? encodeAccessListRlp(accessList).length : 0;
  const floorGas = 21_000n + BigInt(bytes.length + listBytes) * DATA_FLOOR_PER_BYTE;
  return { intrinsicGas, floorGas };
}

/** Add authorization costs to the execution estimate and apply the chain data floor and Osaka cap. */
export function computeAaGasLimit(params: EstimateAaGasParams): bigint {
  const {
    executionGas,
    data,
    isCreate,
    accessList = [],
    authMode,
    signers,
    bootstrapSpecRlp = '0x',
    bootstrapSpec,
    stateGasPerByte = 0,
    firstSessionCall = false,
    executionSafetyMarginBps = 1_500n,
  } = params;

  if (!isAccountAuthMode(authMode)) {
    throw new Error(`Unsupported account authMode: ${authMode}`);
  }

  const { intrinsicGas: baseIntrinsic, floorGas: baseFloor } = computeBaseIntrinsicAndFloorGas(
    data,
    isCreate,
    accessList,
  );

  // Separate dynamic EVM execution gas from base intrinsic so we only apply the safety margin
  // to the EVM execution portion without inflating fixed protocol costs unnecessarily.
  const dynamicExec = executionGas > baseIntrinsic ? executionGas - baseIntrinsic : 0n;
  const paddedExec = dynamicExec + (dynamicExec * executionSafetyMarginBps) / 10_000n;

  const witnessMax = computeMaxWitnessDataGas(bootstrapSpecRlp, signers);

  if (!Number.isInteger(stateGasPerByte) || stateGasPerByte < 0 || stateGasPerByte > 0xffff) {
    throw new Error('Invalid chain price for new state');
  }
  let stateBytes = firstSessionCall ? 64n : 0n;
  let aaExtraGas = 0n;
  for (const s of signers) {
    aaExtraGas += verifyGasForKeyType(s.keyType);
    if (authMode === AaAuthMode.Registered) {
      // A WOTS+C payment reads the label and spending key, then advances the key.
      aaExtraGas += s.keyType === KeyType.WotsC ? 9_200n : KEY_BLOB_LOAD_GAS;
    }
  }

  if (authMode === AaAuthMode.BootstrapPq) {
    if (!bootstrapSpec) {
      throw new Error('BootstrapPq gas estimation requires bootstrapSpec');
    }
    // One account word. Budget each key as a new registration, including
    // three slot words, a blob marker and the public key blob itself.
    stateBytes += 64n;
    for (const k of bootstrapSpec.keys) {
      if (k.keyType === KeyType.WotsC) {
        aaExtraGas += 2n * 20_000n;
        stateBytes += 2n * 64n;
      }
      // Key blob = 3B prefix (0xefaa01) + 1B keyType + pubkey bytes.
      const blobLen = BigInt(4 + hexToBytes(k.pubkey).length);
      stateBytes += 4n * 64n + blobLen;
      aaExtraGas += blobLen * KEY_BLOB_DEPOSIT_GAS_PER_BYTE + BOOTSTRAP_STORAGE_GAS_PER_KEY;
    }
    aaExtraGas += BOOTSTRAP_ACCOUNT_META_GAS;
  }

  const totalIntrinsic = baseIntrinsic + witnessMax.standardGas + aaExtraGas;
  const totalWithExecution = totalIntrinsic + paddedExec + stateBytes * BigInt(stateGasPerByte);
  const totalFloor = baseFloor + witnessMax.floorExtraGas;

  const finalGas = totalWithExecution > totalFloor ? totalWithExecution : totalFloor;
  if (finalGas > EIP7825_MAX_TX_GAS_LIMIT) {
    throw new Error(
      `Estimated 0x7a gas limit ${finalGas} exceeds Osaka EIP-7825 cap (${EIP7825_MAX_TX_GAS_LIMIT})`,
    );
  }
  return finalGas;
}
