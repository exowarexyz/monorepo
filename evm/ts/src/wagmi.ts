import { createConnector, type CreateConnectorFn } from '@wagmi/core';
import { getAddress, hexToBigInt, hexToNumber, numberToHex, type Address, type Hex } from 'viem';
import {
  createCommonwareClient,
  type CommonwareClient,
  type CreateCommonwareClientOptions,
} from './client.js';
import { estimateAaTransactionGas, resolveAccountAuthMode, type RpcRequester } from './prepare.js';

/** Standard EIP-1193 provider interface compatible with Wagmi, RainbowKit, and ethers/viem `custom()`. */
export interface Eip1193Provider {
  request(args: {
    method: string;
    params?: readonly unknown[] | Record<string, unknown>;
  }): Promise<unknown>;
  on(event: string, listener: (...args: unknown[]) => void): void;
  removeListener(event: string, listener: (...args: unknown[]) => void): void;
}

/** Options for creating an EIP-1193 provider or Wagmi connector backed by a Commonware PQ wallet. */
export interface CommonwareProviderOptions extends CreateCommonwareClientOptions {
  /** Optional pre-built `CommonwareClient`. */
  client?: CommonwareClient;
}

/** Sign locally with the configured account and forward reads to its RPC endpoint. */
export function createCommonwareProvider(options: CommonwareProviderOptions = {}): Eip1193Provider {
  const client = options.client ?? createCommonwareClient(options);
  const listeners = new Map<string, Set<(...args: unknown[]) => void>>();

  function checkAccount(address: unknown): void {
    if (
      address !== undefined &&
      (typeof address !== 'string' || getAddress(address) !== client.account.address)
    ) {
      throw new Error('Requested account does not match the connected wallet');
    }
  }

  return {
    on(event: string, listener: (...args: unknown[]) => void) {
      let set = listeners.get(event);
      if (!set) {
        set = new Set();
        listeners.set(event, set);
      }
      set.add(listener);
    },

    removeListener(event: string, listener: (...args: unknown[]) => void) {
      listeners.get(event)?.delete(listener);
    },

    async request({ method, params }): Promise<unknown> {
      const list = Array.isArray(params) ? params : [];

      switch (method) {
        case 'eth_accounts':
        case 'eth_requestAccounts':
          return [client.account.address];

        case 'eth_chainId':
          return numberToHex(client.chain.id);

        case 'net_version':
          return String(client.chain.id);

        case 'eth_sendTransaction':
        case 'eth_signTransaction': {
          const tx = list[0] as Record<string, unknown>;
          checkAccount(tx.from);
          if (tx.chainId !== undefined && BigInt(tx.chainId as Hex) !== BigInt(client.chain.id)) {
            throw new Error('Requested chain does not match the connected wallet');
          }
          const request = parseRpcTxObject(tx);
          if (method === 'eth_sendTransaction') {
            return client.sendTransaction(
              request as Parameters<CommonwareClient['sendTransaction']>[0],
            );
          }
          return client.signTransaction(
            request as Parameters<CommonwareClient['signTransaction']>[0],
          );
        }

        case 'personal_sign': {
          checkAccount(list[1]);
          const msg = list[0] as Hex | string;
          const isHex = typeof msg === 'string' && msg.startsWith('0x');
          return client.account.signMessage({
            message: isHex ? { raw: msg as Hex } : msg,
          });
        }

        case 'eth_signTypedData_v4': {
          checkAccount(list[0]);
          const rawTyped = list[1];
          const typedData = typeof rawTyped === 'string' ? JSON.parse(rawTyped) : rawTyped;
          return client.account.signTypedData(typedData);
        }

        case 'eth_estimateGas': {
          const tx = (list[0] ?? {}) as Record<string, unknown>;
          const parsed = parseRpcTxObject(tx);
          const { authMode } = await resolveAccountAuthMode(
            client as unknown as RpcRequester,
            client.account,
          );
          const gas = await estimateAaTransactionGas({
            client: client as unknown as RpcRequester,
            account: client.account,
            authMode,
            to: (parsed.to ?? null) as Address | null,
            data: ((parsed.data as Hex | undefined) ?? '0x') as Hex,
            value: (parsed.value ?? 0n) as bigint,
            accessList: (parsed.accessList as []) ?? [],
          });
          return numberToHex(gas);
        }

        default:
          return (client as unknown as RpcRequester).request({ method, params: list });
      }
    },
  };
}

function parseRpcTxObject(tx: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (tx.to !== undefined) {
    out.to = tx.to;
  }
  if (tx.data !== undefined || tx.input !== undefined) {
    out.data = tx.data ?? tx.input;
  }
  if (tx.value !== undefined) {
    out.value = typeof tx.value === 'bigint' ? tx.value : hexToBigInt(tx.value as Hex);
  }
  if (tx.gas !== undefined) {
    out.gas = typeof tx.gas === 'bigint' ? tx.gas : hexToBigInt(tx.gas as Hex);
  }
  if (tx.nonce !== undefined) {
    out.nonce = typeof tx.nonce === 'number' ? tx.nonce : hexToNumber(tx.nonce as Hex);
  }
  if (tx.maxFeePerGas !== undefined) {
    out.maxFeePerGas =
      typeof tx.maxFeePerGas === 'bigint' ? tx.maxFeePerGas : hexToBigInt(tx.maxFeePerGas as Hex);
  }
  if (tx.maxPriorityFeePerGas !== undefined) {
    out.maxPriorityFeePerGas =
      typeof tx.maxPriorityFeePerGas === 'bigint'
        ? tx.maxPriorityFeePerGas
        : hexToBigInt(tx.maxPriorityFeePerGas as Hex);
  }
  if (tx.accessList !== undefined) {
    out.accessList = tx.accessList;
  }
  if (tx.nonceKey !== undefined) {
    out.nonceKey = typeof tx.nonceKey === 'number' ? tx.nonceKey : hexToNumber(tx.nonceKey as Hex);
  }
  return out;
}

/** Bind the wallet to its configured chain for the lifetime of a Wagmi connection. */
export function commonwareConnector(
  options: CommonwareProviderOptions & { id?: string; name?: string } = {},
): CreateConnectorFn<Eip1193Provider> {
  return createConnector<Eip1193Provider>((config) => {
    const client = options.client ?? createCommonwareClient(options);
    const provider = createCommonwareProvider({ client });
    const { address } = client.account;
    let connected = false;

    function checkChain(chainId = client.chain.id) {
      if (chainId !== client.chain.id || !config.chains.some((c) => c.id === chainId)) {
        throw new Error(`Chain ${chainId} does not match the configured wallet`);
      }
    }

    return {
      id: options.id ?? 'commonware-pq',
      name: options.name ?? 'Commonware PQ Wallet',
      type: 'commonware-pq',
      async connect({ chainId, withCapabilities } = {}) {
        checkChain(chainId);
        connected = true;
        return {
          accounts: (withCapabilities ? [{ address, capabilities: {} }] : [address]) as never,
          chainId: client.chain.id,
        };
      },
      async disconnect() {
        connected = false;
      },
      async getAccounts() {
        return connected ? [address] : [];
      },
      async getChainId() {
        return client.chain.id;
      },
      async getProvider({ chainId } = {}) {
        checkChain(chainId);
        return provider;
      },
      async getClient({ chainId } = {}) {
        checkChain(chainId);
        if (!connected) throw new Error('Wallet is disconnected');
        return client;
      },
      async isAuthorized() {
        return connected;
      },
      onAccountsChanged() {},
      onChainChanged() {},
      onDisconnect() {
        connected = false;
      },
    };
  });
}

export { commonware, defineCommonwareChain } from './chain.js';
