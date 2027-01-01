import type { Address, Hex } from 'viem';

/** Default chain ID for local/example Commonware EVM chains. */
export const DEFAULT_CHAIN_ID = 13370;

/** Custom EIP-2718 transaction type byte for Commonware Native AA (`TxAaNative`). */
export const TX_AA_NATIVE_TYPE = 0x7a as const;

/** Hex representation of the `0x7a` EIP-2718 transaction type byte. */
export const TX_AA_NATIVE_TYPE_HEX = '0x7a' as const;

/** On-chain validator manager precompile (`IValidatorManager`). */
export const VALIDATOR_PRECOMPILE_ADDRESS: Address = '0x0000000000000000000000000000000000000200';

/** Native Account Abstraction & PQ key manager precompile (`IAccountManager`). */
export const ACCOUNT_MANAGER_ADDRESS: Address = '0x0000000000000000000000000000000000000201';

/** Native FN-DSA-512 (Falcon-512) signature verification precompile. */
export const FNDSA512_VERIFY_ADDRESS: Address = '0x0000000000000000000000000000000000000202';

/** Native ML-DSA-65 (NIST FIPS 204) signature verification precompile. */
export const MLDSA65_VERIFY_ADDRESS: Address = '0x0000000000000000000000000000000000000203';

/** EIP-1271 magic return value (`bytes4(keccak256("isValidSignature(bytes32,bytes)"))`). */
export const EIP1271_MAGIC: Hex = '0x1626ba7e';

/** EIP-1271 invalid signature sentinel returned by `IAccountManager`. */
export const EIP1271_INVALID: Hex = '0xffffffff';

/** Domain separator for `0x7a` transaction signing digests. */
export const DOMAIN_AA_TX = '_COMMONWARE_EVM_AA_TX_V1';

/** Domain separator for `IAccountManager` Proof-of-Possession (PoP) digests. */
export const DOMAIN_AA_POP = '_COMMONWARE_EVM_AA_POP_V1';

/** Domain separator for EIP-1271 `isValidSignature` digests. */
export const DOMAIN_AA_SIG = '_COMMONWARE_EVM_AA_SIG_V1';

/** Domain separator for counterfactual `BootstrapSpec` PQ address derivation. */
export const DOMAIN_PQ_ADDR = '_COMMONWARE_EVM_PQ_ADDR_V1';

/** Commonware namespace for stateless account signatures. */
export const AA_CRYPTO_NAMESPACE = '_COMMONWARE_EVM_AA_CRYPTO_V1';

/** Non-executable EIP-3541 prefix for content-addressed `CodeQmdb` key blobs (`0xefaa01`). */
export const KEY_BLOB_PREFIX = new Uint8Array([0xef, 0xaa, 0x01]);

/** Maximum co-signers allowed in one `0x7a` multisig transaction. */
export const MAX_AA_SIGNERS = 16;

/** Maximum initial keys allowed in a `BootstrapSpec`. */
export const MAX_BOOTSTRAP_KEYS = 16;

/** Maximum explicit 4-byte selectors allowed on a `FunctionCall` session key. */
export const MAX_FUNCTION_CALL_SELECTORS = 8;

/** Osaka EIP-7825 per-transaction gas limit cap (`2^24`). */
export const EIP7825_MAX_TX_GAS_LIMIT = 16_777_216n;

/** Gas charged per byte when persisting a brand-new `0xefaa01` key blob into `CodeQmdb`. */
export const KEY_BLOB_DEPOSIT_GAS_PER_BYTE = 200n;

/** Gas charged to load an existing `0xefaa01` key blob from `CodeQmdb`. */
export const KEY_BLOB_LOAD_GAS = 2_600n;

/** SSTORE activation cost per bootstrap key (kmeta, kid, kact). */
export const BOOTSTRAP_STORAGE_GAS_PER_KEY = 60_000n;

/** SSTORE cost for initializing `AccountMeta` during `BootstrapPq`. */
export const BOOTSTRAP_ACCOUNT_META_GAS = 20_000n;

/** Supported cryptographic key types matching `commonware_evm_rules::KeyType`. */
export const KeyType = {
  FnDsa512Draft: 0,
  FnDsa1024Draft: 1,
  MlDsa44: 2,
  MlDsa65: 3,
  MlDsa87: 4,
  WotsC: 5,
  SlhDsaShake128s: 6,
} as const;

export type KeyTypeValue = (typeof KeyType)[keyof typeof KeyType];

/** Authorization mode bytes matching `commonware_evm_rules::AaAuthMode`. */
export const AaAuthMode = {
  Registered: 0,
  BootstrapPq: 1,
  VoteKeys: 2,
} as const;

export type AaAuthModeValue = (typeof AaAuthMode)[keyof typeof AaAuthMode];

export type AccountAuthMode = typeof AaAuthMode.Registered | typeof AaAuthMode.BootstrapPq;

export function isAccountAuthMode(value: unknown): value is AccountAuthMode {
  return value === AaAuthMode.Registered || value === AaAuthMode.BootstrapPq;
}

/** Key permission role matching `commonware_evm_rules::TxAuthRole`. */
export const TxAuthRole = {
  FullAccess: 0,
  FunctionCall: 1,
  VoteKeys: 2,
} as const;

export type TxAuthRoleValue = (typeof TxAuthRole)[keyof typeof TxAuthRole];
export type AccountKeyRole = typeof TxAuthRole.FullAccess | typeof TxAuthRole.FunctionCall;

/** Returns `true` iff `keyType` is a post-quantum signature algorithm. */
export function isPostQuantumKeyType(keyType: number): keyType is KeyTypeValue {
  return (
    keyType === KeyType.FnDsa512Draft ||
    keyType === KeyType.FnDsa1024Draft ||
    keyType === KeyType.MlDsa44 ||
    keyType === KeyType.MlDsa65 ||
    keyType === KeyType.MlDsa87 ||
    keyType === KeyType.WotsC ||
    keyType === KeyType.SlhDsaShake128s
  );
}

/** Deterministic intrinsic verification gas charged per signature of `keyType`. */
export function verifyGasForKeyType(keyType: number): bigint {
  switch (keyType) {
    case KeyType.FnDsa512Draft:
      return 10_000n;
    case KeyType.FnDsa1024Draft:
      return 15_000n;
    case KeyType.MlDsa44:
      return 14_000n;
    case KeyType.MlDsa65:
      return 18_000n;
    case KeyType.MlDsa87:
      return 24_000n;
    case KeyType.WotsC:
      return 25_000n;
    case KeyType.SlhDsaShake128s:
      return 128_000n;
    default:
      throw new Error(`Unsupported keyType: 0x${keyType.toString(16)}`);
  }
}

/** Canonical maximum signature byte length for `keyType`. */
export function maxSignatureLengthForKeyType(keyType: number): number {
  switch (keyType) {
    case KeyType.FnDsa512Draft:
      return 666;
    case KeyType.FnDsa1024Draft:
      return 1_280;
    case KeyType.MlDsa44:
      return 2_420;
    case KeyType.MlDsa65:
      return 3_309;
    case KeyType.MlDsa87:
      return 4_627;
    case KeyType.WotsC:
      return 264;
    case KeyType.SlhDsaShake128s:
      return 7_856;
    default:
      throw new Error(`Unsupported keyType: 0x${keyType.toString(16)}`);
  }
}

/** Typed ABI for the native `IAccountManager (0x0201)` precompile. */
export const accountManagerAbi = [
  {
    type: 'function',
    name: 'addFullAccessKey',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'keyType', type: 'uint8' },
      { name: 'pubkey', type: 'bytes' },
      { name: 'weight', type: 'uint16' },
      { name: 'validAfter', type: 'uint48' },
      { name: 'validUntil', type: 'uint48' },
      { name: 'popSig', type: 'bytes' },
    ],
    outputs: [{ name: 'slot', type: 'uint16' }],
  },
  {
    type: 'function',
    name: 'addFunctionCallKey',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'keyType', type: 'uint8' },
      { name: 'pubkey', type: 'bytes' },
      { name: 'target', type: 'address' },
      { name: 'selectors', type: 'bytes4[]' },
      { name: 'allowance', type: 'uint256' },
      { name: 'validAfter', type: 'uint48' },
      { name: 'validUntil', type: 'uint48' },
      { name: 'popSig', type: 'bytes' },
    ],
    outputs: [{ name: 'slot', type: 'uint16' }],
  },
  {
    type: 'function',
    name: 'revokeKey',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'slot', type: 'uint16' }],
    outputs: [],
  },
  {
    type: 'function',
    name: 'rotateKey',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'slot', type: 'uint16' },
      { name: 'newKeyType', type: 'uint8' },
      { name: 'newPubkey', type: 'bytes' },
      { name: 'popSig', type: 'bytes' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'setThreshold',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'newThreshold', type: 'uint16' }],
    outputs: [],
  },
  {
    type: 'function',
    name: 'topUpAllowance',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'slot', type: 'uint16' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'withdrawAllowance',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'slot', type: 'uint16' },
      { name: 'amount', type: 'uint256' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'txAuth',
    stateMutability: 'view',
    inputs: [],
    outputs: [
      { name: 'role', type: 'uint8' },
      { name: 'keySlot', type: 'uint16' },
      { name: 'isPq', type: 'bool' },
      { name: 'pqWeight', type: 'uint16' },
    ],
  },
  {
    type: 'function',
    name: 'accountConfig',
    stateMutability: 'view',
    inputs: [{ name: 'account', type: 'address' }],
    outputs: [
      { name: 'aaEnabled', type: 'bool' },
      { name: 'threshold', type: 'uint16' },
      { name: 'fullKeyCount', type: 'uint16' },
    ],
  },
  {
    type: 'function',
    name: 'getKey',
    stateMutability: 'view',
    inputs: [
      { name: 'account', type: 'address' },
      { name: 'slot', type: 'uint16' },
    ],
    outputs: [
      { name: 'active', type: 'bool' },
      { name: 'role', type: 'uint8' },
      { name: 'keyType', type: 'uint8' },
      { name: 'weight', type: 'uint16' },
      { name: 'keyId', type: 'bytes32' },
      { name: 'target', type: 'address' },
      { name: 'allowance', type: 'uint256' },
    ],
  },
  {
    type: 'function',
    name: 'isValidSignature',
    stateMutability: 'view',
    inputs: [
      { name: 'account', type: 'address' },
      { name: 'hash', type: 'bytes32' },
      { name: 'signature', type: 'bytes' },
    ],
    outputs: [{ name: 'magic', type: 'bytes4' }],
  },
] as const;

const peerEndpoint = [
  { name: 'ingress', type: 'bytes16' },
  { name: 'port', type: 'uint16' },
  { name: 'egress', type: 'bytes16' },
] as const;

/** Typed ABI for the native `IValidatorManager (0x0200)` precompile. */
export const validatorManagerAbi = [
  {
    type: 'function',
    name: 'getAdmin',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'address' }],
  },
  {
    type: 'function',
    name: 'getValidatorCount',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'uint256' }],
  },
  {
    type: 'function',
    name: 'getValidator',
    stateMutability: 'view',
    inputs: [{ name: 'index', type: 'uint256' }],
    outputs: [{ name: '', type: 'bytes' }],
  },
  {
    type: 'function',
    name: 'getValidators',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'bytes[]' }],
  },
  {
    type: 'function',
    name: 'isValidator',
    stateMutability: 'view',
    inputs: [{ name: 'name', type: 'bytes' }],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'getSecondaries',
    stateMutability: 'view',
    inputs: [],
    outputs: [{ name: '', type: 'bytes[]' }],
  },
  {
    type: 'function',
    name: 'isSecondary',
    stateMutability: 'view',
    inputs: [{ name: 'name', type: 'bytes' }],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'addSecondary',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'name', type: 'bytes' },
      { name: 'networkKey', type: 'bytes' },
      { name: 'endpoint', type: 'tuple', components: peerEndpoint },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'removeSecondary',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'name', type: 'bytes' }],
    outputs: [],
  },
  {
    type: 'function',
    name: 'getPeer',
    stateMutability: 'view',
    inputs: [{ name: 'name', type: 'bytes' }],
    outputs: [
      { name: 'networkKey', type: 'bytes' },
      { name: 'endpoint', type: 'tuple', components: peerEndpoint },
    ],
  },
  {
    type: 'function',
    name: 'setNetworkKey',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'name', type: 'bytes' },
      { name: 'networkKey', type: 'bytes' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'setAddress',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'name', type: 'bytes' },
      { name: 'endpoint', type: 'tuple', components: peerEndpoint },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'isProposer',
    stateMutability: 'view',
    inputs: [{ name: 'name', type: 'bytes' }],
    outputs: [{ name: '', type: 'bool' }],
  },
  {
    type: 'function',
    name: 'setProposer',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'name', type: 'bytes' },
      { name: 'proposer', type: 'bool' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'getSubmission',
    stateMutability: 'view',
    inputs: [{ name: 'name', type: 'bytes' }],
    outputs: [
      { name: 'host', type: 'string' },
      { name: 'port', type: 'uint16' },
    ],
  },
  {
    type: 'function',
    name: 'setSubmission',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'name', type: 'bytes' },
      { name: 'host', type: 'string' },
      { name: 'port', type: 'uint16' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'addValidator',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'name', type: 'bytes' },
      { name: 'networkKey', type: 'bytes' },
      { name: 'endpoint', type: 'tuple', components: peerEndpoint },
      { name: 'proposer', type: 'bool' },
      { name: 'host', type: 'string' },
      { name: 'port', type: 'uint16' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'setValidators',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'names', type: 'bytes' },
      { name: 'networkKeys', type: 'bytes' },
      { name: 'endpoints', type: 'tuple[]', components: peerEndpoint },
      { name: 'proposers', type: 'bool[]' },
    ],
    outputs: [],
  },
  {
    type: 'function',
    name: 'removeValidator',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'name', type: 'bytes' }],
    outputs: [],
  },
  {
    type: 'function',
    name: 'setAdmin',
    stateMutability: 'nonpayable',
    inputs: [{ name: 'newAdmin', type: 'address' }],
    outputs: [],
  },
] as const;
