import { hexToBytes, type AccessList, type Hex } from 'viem';
import {
  AaAuthMode,
  BOOTSTRAP_ACCOUNT_META_GAS,
  BOOTSTRAP_STORAGE_GAS_PER_KEY,
  EIP7825_MAX_TX_GAS_LIMIT,
  KEY_BLOB_DEPOSIT_GAS_PER_BYTE,
  KEY_BLOB_LOAD_GAS,
  KeyType,
  maxSignatureLengthForKeyType,
  verifyGasForKeyType,
  type AaAuthModeValue,
} from './constants.js';
import type { BootstrapSpec } from './codec.js';

/** Signer descriptor used for pre-signing worst-case gas estimation. */
export interface GasSignerDescriptor {
  keyType: number;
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
  authMode: AaAuthModeValue;
  /** Signer descriptors that will sign the transaction. */
  signers: readonly GasSignerDescriptor[];
  /** RLP-encoded key specification for account activation. */
  bootstrapSpecRlp?: Hex;
  /** Keys whose storage costs the first payment must cover. */
  bootstrapSpec?: BootstrapSpec;
  /** Safety margin over the EVM execution portion in basis points (default: `1500` = +15%). */
  executionSafetyMarginBps?: bigint;
}

/** Result of `computeWitnessDataGas` matching `TxAaNative::witness_data_gas()`. */
export interface WitnessDataGas {
  standardGas: bigint;
  floorExtraGas: bigint;
}

/**
 * Exact EIP-2028 standard calldata gas and EIP-7623 floor token gas over `bootstrapSpec` and
 * signer witness bytes, matching `commonware_evm_rules::TxAaNative::witness_data_gas()`.
 */
export function computeWitnessDataGas(
  bootstrapSpec: Hex,
  signatures: readonly Hex[],
): WitnessDataGas {
  let standardGas = 0n;
  let floorTokens = 0n;

  const tally = (hex: Hex): void => {
    const bytes = hexToBytes(hex);
    for (let i = 0; i < bytes.length; i++) {
      if (bytes[i] === 0) {
        standardGas += 4n;
        floorTokens += 1n;
      } else {
        standardGas += 16n;
        floorTokens += 4n;
      }
    }
  };

  tally(bootstrapSpec);
  for (const sig of signatures) {
    tally(sig);
  }

  return {
    standardGas,
    floorExtraGas: floorTokens * 10n,
  };
}

/**
 * The wallet signs the gas limit itself. Charge every signature byte as
 * nonzero so a different signing salt cannot push the cost over that limit.
 */
export function computeMaxWitnessDataGas(
  bootstrapSpecRlp: Hex,
  signers: readonly GasSignerDescriptor[],
): WitnessDataGas {
  const bootstrapGas = computeWitnessDataGas(bootstrapSpecRlp, []);
  let sigBytesTotal = 0n;
  for (const s of signers) {
    const len = s.maxSignatureLength ?? maxSignatureLengthForKeyType(s.keyType);
    sigBytesTotal += BigInt(len);
  }
  return {
    standardGas: bootstrapGas.standardGas + sigBytesTotal * 16n,
    floorExtraGas: bootstrapGas.floorExtraGas + sigBytesTotal * 40n,
  };
}

/** Computes standard Ethereum Osaka intrinsic + EIP-7623 floor gas for a transaction's calldata. */
export function computeBaseIntrinsicAndFloorGas(
  data: Hex,
  isCreate: boolean,
  accessList: AccessList = [],
): { intrinsicGas: bigint; floorGas: bigint } {
  const bytes = hexToBytes(data);
  let zeroCount = 0n;
  let nonZeroCount = 0n;
  for (let i = 0; i < bytes.length; i++) {
    if (bytes[i] === 0) {
      zeroCount += 1n;
    } else {
      nonZeroCount += 1n;
    }
  }
  const tokens = zeroCount + nonZeroCount * 4n;
  const calldataGas = zeroCount * 4n + nonZeroCount * 16n;
  const createGas = isCreate ? 32_000n : 0n;
  const initcodeWordGas = isCreate ? BigInt(Math.ceil(bytes.length / 32)) * 2n : 0n;

  let accessListGas = 0n;
  for (const item of accessList) {
    accessListGas += 2_400n + BigInt(item.storageKeys.length) * 1_900n;
  }

  const intrinsicGas = 21_000n + createGas + initcodeWordGas + calldataGas + accessListGas;
  const floorGas = 21_000n + tokens * 10n;
  return { intrinsicGas, floorGas };
}

/** Add authorization costs to the execution estimate and apply the Osaka floor and cap. */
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
    executionSafetyMarginBps = 1_500n,
  } = params;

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

  let aaExtraGas = 0n;
  for (const s of signers) {
    aaExtraGas += verifyGasForKeyType(s.keyType);
    if (authMode === AaAuthMode.Registered || authMode === AaAuthMode.WotsC) {
      // A WOTS+C payment reads two cold slots and advances one lane.
      aaExtraGas += s.keyType === KeyType.WotsC ? 9_200n : KEY_BLOB_LOAD_GAS;
    }
  }

  if (
    authMode === AaAuthMode.BootstrapPq ||
    (authMode === AaAuthMode.WotsC && bootstrapSpecRlp !== '0x')
  ) {
    if (!bootstrapSpec) {
      throw new Error('BootstrapPq gas estimation requires bootstrapSpec');
    }
    for (const k of bootstrapSpec.keys) {
      // The opening installs a header and eight independent payment lanes.
      if (k.keyType === KeyType.WotsC) {
        aaExtraGas += 9n * 20_000n;
      }
      // Key blob = 3B prefix (0xefaa01) + 1B keyType + pubkey bytes.
      const blobLen = BigInt(4 + hexToBytes(k.pubkey).length);
      aaExtraGas += blobLen * KEY_BLOB_DEPOSIT_GAS_PER_BYTE + BOOTSTRAP_STORAGE_GAS_PER_KEY;
    }
    aaExtraGas += BOOTSTRAP_ACCOUNT_META_GAS;
  }

  const totalIntrinsic = baseIntrinsic + witnessMax.standardGas + aaExtraGas;
  const totalWithExecution = totalIntrinsic + paddedExec;
  const totalFloor = baseFloor + witnessMax.floorExtraGas;

  const finalGas = totalWithExecution > totalFloor ? totalWithExecution : totalFloor;
  if (finalGas > EIP7825_MAX_TX_GAS_LIMIT) {
    throw new Error(
      `Estimated 0x7a gas limit ${finalGas} exceeds Osaka EIP-7825 cap (${EIP7825_MAX_TX_GAS_LIMIT})`,
    );
  }
  return finalGas;
}

/** An unsigned estimate lacks the authorization required by `freezeClassical()`. */
export const FREEZE_CLASSICAL_EXECUTION_GAS = 85_000n;
