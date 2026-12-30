import {
  defineChain,
  defineTransaction,
  encodeFunctionData,
  decodeFunctionResult,
  recoverAddress,
  serializeTransaction,
  type Address,
  type Chain,
  type Client,
  type Hex,
} from 'viem';
import {
  ACCOUNT_MANAGER_ADDRESS,
  AaAuthMode,
  DEFAULT_CHAIN_ID,
  EIP1271_MAGIC,
  TX_AA_NATIVE_TYPE_HEX,
  accountManagerAbi,
} from './constants.js';
import { serializeAaTransaction, type TxAaNative } from './codec.js';
import { isPqLocalAccount } from './account.js';
import { prepareAaTransactionRequest, readAccountConfig, type RpcRequester } from './prepare.js';

/** Options for customizing a Commonware EVM chain definition. */
export interface DefineCommonwareChainOptions {
  /** EVM chain ID (default: `13370`). */
  id?: number;
  /** Human-readable chain name (default: `"Commonware EVM"`). */
  name?: string;
  /** Default HTTP RPC URL (default: `"http://127.0.0.1:8545"`). */
  rpcUrl?: string;
  /** Optional WebSocket RPC URL. */
  wsUrl?: string;
  /** Native currency metadata (default: `ETH`, 18 decimals). */
  nativeCurrency?: { name: string; symbol: string; decimals: number };
  /** Mark as testnet (default: `true`). */
  testnet?: boolean;
}

/**
 * Verifies an EIP-1271 / PQ signature against `IAccountManager (0x0201).isValidSignature()`,
 * falling back to standard secp256k1 `recoverAddress` for non-frozen classical EOAs.
 */
export async function verifyCommonwareHash(
  client: Client,
  parameters: {
    address: Address;
    hash: Hex;
    signature: Hex | Uint8Array | { r: Hex; s: Hex; yParity?: number; v?: bigint };
  },
): Promise<boolean> {
  const { address, hash, signature } = parameters;
  if (typeof signature !== 'string') {
    return false;
  }

  const data = encodeFunctionData({
    abi: accountManagerAbi,
    functionName: 'isValidSignature',
    args: [address, hash, signature],
  });
  try {
    const raw = (await (client as unknown as RpcRequester).request({
      method: 'eth_call',
      params: [{ to: ACCOUNT_MANAGER_ADDRESS, data }, 'latest'],
    })) as Hex;
    if (raw && raw !== '0x') {
      const magic = decodeFunctionResult({
        abi: accountManagerAbi,
        functionName: 'isValidSignature',
        data: raw,
      });
      if (magic.toLowerCase() === EIP1271_MAGIC) {
        return true;
      }
    }
  } catch {
    // Only a successful account lookup below can authorize a classical signature.
  }

  // If the account is not frozen and threshold <= 1, allow standard 65-byte ECDSA fallback.
  try {
    const cfg = await readAccountConfig(client as unknown as RpcRequester, address);
    if (cfg.frozen || cfg.threshold > 1) {
      return false;
    }
    if (signature.length === 132) {
      const recovered = await recoverAddress({ hash, signature });
      return recovered.toLowerCase() === address.toLowerCase();
    }
  } catch {
    return false;
  }
  return false;
}

/** Add native transaction preparation, serialization and signature verification to a viem chain. */
export function defineCommonwareChain(options: DefineCommonwareChainOptions = {}): Chain {
  const id = options.id ?? DEFAULT_CHAIN_ID;
  const name = options.name ?? 'Commonware EVM';
  const rpcUrl = options.rpcUrl ?? 'http://127.0.0.1:8545';

  const transactionFormatter = defineTransaction({
    format(tx: { type?: Hex; nonceKey?: number | Hex }) {
      if (tx.type !== TX_AA_NATIVE_TYPE_HEX) return {};
      return { type: TX_AA_NATIVE_TYPE_HEX, nonceKey: Number(tx.nonceKey ?? 0) };
    },
  });

  return defineChain({
    id,
    name,
    nativeCurrency: options.nativeCurrency ?? {
      name: 'Ether',
      symbol: 'ETH',
      decimals: 18,
    },
    rpcUrls: {
      default: {
        http: [rpcUrl],
        ...(options.wsUrl ? { webSocket: [options.wsUrl] } : {}),
      },
    },
    testnet: options.testnet ?? true,
    prepareTransactionRequest: [
      async (args, { client }) => {
        const candidateAccount = args.account ?? client.account;
        if (!isPqLocalAccount(candidateAccount)) {
          return undefined;
        }
        // Only the sending client knows whether it can release a nonce reservation.
        const prepared = await prepareAaTransactionRequest({
          client,
          account: candidateAccount,
          request: args as Record<string, unknown>,
          reserveNonce: false,
        });
        return {
          ...args,
          ...prepared,
          gasPrice: undefined,
          account: candidateAccount,
        } as typeof args;
      },
      { runAt: ['beforeFillParameters'] },
    ],
    serializers: {
      transaction(transaction, signature) {
        const txAny = transaction as Record<string, unknown>;
        if (
          txAny.type === TX_AA_NATIVE_TYPE_HEX ||
          (typeof txAny.authMode === 'number' && Array.isArray(txAny.signers))
        ) {
          return serializeAaTransaction(txAny as unknown as TxAaNative);
        }
        return serializeTransaction(transaction, signature);
      },
    },
    formatters: {
      transaction: transactionFormatter,
    },
    transactionReplacement: {
      getKey(transaction) {
        // Each WOTS+C key slot owns a separate set of payment lanes.
        const tx = transaction as typeof transaction &
          Partial<Pick<TxAaNative, 'authMode' | 'nonceKey' | 'signers'>>;
        const slot = Number(tx.authMode) === AaAuthMode.WotsC ? tx.signers?.[0]?.keySlot : 0;
        return `${Number(slot ?? 0)}:${Number(tx.nonceKey ?? 0)}:${transaction.nonce}`;
      },
    },
    verifyHash: verifyCommonwareHash,
  });
}

/** Default local Commonware EVM chain (`chainId = 13370`, `http://127.0.0.1:8545`). */
export const commonware: Chain = defineCommonwareChain();
