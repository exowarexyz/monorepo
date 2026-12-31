import {
  defineChain,
  defineTransaction,
  encodeFunctionData,
  decodeFunctionResult,
  concatHex,
  numberToHex,
  padHex,
  parseSignature,
  serializeTransaction,
  type Address,
  type Chain,
  type Client,
  type Hex,
} from 'viem';
import {
  ACCOUNT_MANAGER_ADDRESS,
  DEFAULT_CHAIN_ID,
  EIP1271_MAGIC,
  TX_AA_NATIVE_TYPE_HEX,
  accountManagerAbi,
} from './constants.js';
import { serializeAaTransaction, type TxAaNative } from './codec.js';
import { isPqLocalAccount } from './account.js';
import { prepareAaTransactionRequest, type RpcRequester } from './prepare.js';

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
  /** Gas per new state byte at genesis. The EVM example uses 1,530. */
  stateGasPerByte?: number;
  /** Mark as testnet (default: `true`). */
  testnet?: boolean;
}

/** Verify against the live signer set, including for ordinary Ethereum messages. */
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
    if (!raw || raw === '0x') return false;
    const magic = decodeFunctionResult({
      abi: accountManagerAbi,
      functionName: 'isValidSignature',
      data: raw,
    });
    if (magic.toLowerCase() === EIP1271_MAGIC) return true;
    if (signature.length !== 132) return false;

    // Local recovery alone would keep accepting a removed Ethereum key.
    // The chain's ECRECOVER also checks its current role, weight and validity.
    const { r, s, yParity } = parseSignature(signature);
    if (yParity === undefined) return false;
    const input = concatHex([hash, numberToHex(27 + yParity, { size: 32 }), r, s]);
    const recovered = (await (client as unknown as RpcRequester).request({
      method: 'eth_call',
      params: [{ to: '0x0000000000000000000000000000000000000001', data: input }, 'latest'],
    })) as Hex;
    return recovered.toLowerCase() === padHex(address, { size: 32 }).toLowerCase();
  } catch {
    return false;
  }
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
    custom: { stateGasPerByte: options.stateGasPerByte ?? 1_530 },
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
        // Full-access keys share the account nonce. Session keys use their slot.
        const tx = transaction as typeof transaction & { nonceKey?: number };
        return `${Number(tx.nonceKey ?? 0)}:${transaction.nonce}`;
      },
    },
    verifyHash: verifyCommonwareHash,
  });
}

/** Default local Commonware EVM chain (`chainId = 13370`, `http://127.0.0.1:8545`). */
export const commonware: Chain = defineCommonwareChain();
