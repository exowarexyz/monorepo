# @exowarexyz/evm

Query Exoware EVM with viem and sign native Commonware transactions.

```sh
npm install @exowarexyz/evm viem
```

## Read the counter

Start the [local RPC example](../rs/README.md#getting-started). Its contract
returns the counter for calldata `0x02`. The example uses chain ID 31337.

```ts
import { createPublicClient, http } from "viem";
import { defineCommonwareChain } from "@exowarexyz/evm";

const chain = defineCommonwareChain({ id: 31337, rpcUrl: "http://127.0.0.1:8545" });
const client = createPublicClient({ chain, transport: http() });
const { data } = await client.call({
  to: "0x1000000000000000000000000000000000000001",
  data: "0x02",
});
console.log(BigInt(data!)); // 42n
```

A standard viem client also works for Ethereum methods. The local example
is read-only. Operators can [enable submission in `evm-rpc`](../rs/README.md#submit-through-validator-relays)
without changing the wallet or its RPC URL.

## Sign a transaction

Use a network running the Commonware account rules for editable signers.
It must expose the account manager at `0x0201`, forward signed transactions
to a validator, and index native `0x7a` transactions and receipts. An
Ethereum-only writer cannot index those blocks.

Supply a seed from secure storage. A randomly generated key lasts only as
long as its signer. Fund the account address before sending a transaction.
The first transaction registers the keys and waits for the receipt.

```ts
import { createCommonwareClient, defineCommonwareChain } from "@exowarexyz/evm";
import type { Address } from "viem";

async function pay(rpcUrl: string, chainId: number, seed: Uint8Array, to: Address) {
  const chain = defineCommonwareChain({ id: chainId, rpcUrl });
  const wallet = createCommonwareClient({ chain, seed });
  return wallet.sendTransaction({ to, value: 1n });
}
```

The default signer uses ML-DSA-65. To select another signer, pass
`signer` in place of `seed`.

| Signer | Seed |
| --- | --- |
| `createMlDsa44Signer`, `createMlDsa65Signer`, `createMlDsa87Signer` | 32 bytes |
| `createSlhDsaShake128sSigner` | 48 bytes |
| `createEd25519Signer` for a registered classical key | 32 bytes |

For FN-DSA, supply a `PqSigner` that signs the Commonware account message.
Use `pqAccount({ signers, threshold })` for a weighted multisig. A registered
session key can call a specific contract through
`wallet.session({ signer, slot, target })`.

## Edit an existing Ethereum account

The original Ethereum key is the owner in slot 0. To keep it, pass
`await encodeAddFullAccessKey({ chainId, account: address, signer })` as calldata
to `0x0201`. The first added key gets slot 1. An authorized owner can
later call `client.revokeKey(0)`.

To replace the original key in one transaction, sign the edit with your
existing Ethereum wallet. This example assumes `wallet` and `reader` use
the same chain and `signer` is the replacement key.

```ts
import {
  ACCOUNT_MANAGER_ADDRESS, createCommonwareClient, encodeRotateKey, pqAccount,
} from "@exowarexyz/evm";

const address = wallet.account.address;
const chain = wallet.chain;
const data = await encodeRotateKey({
  account: address, chainId: chain.id, slot: 0, newSigner: signer,
});
const hash = await wallet.sendTransaction({ to: ACCOUNT_MANAGER_ADDRESS, data });
const receipt = await reader.waitForTransactionReceipt({ hash });
if (receipt.status !== "success") throw new Error("Key rotation reverted");

const client = createCommonwareClient({
  chain,
  account: pqAccount({ address, chainId: chain.id, signer, slot: 0 }),
});
```

A fresh `pqAccount({ signer })` needs no Ethereum key. Its address commits
to its initial PQ keys and their threshold. Slots start at 1, so the
account has no slot 0. Owners can edit the signer set after activation.

For a signed `0x7a` envelope, pass `tx.bootstrapSpec` and `tx.signers`
to `computeWitnessDataGas`. The slot numbers affect the encoded length.
The chain charges a 64-gas floor per byte of calldata, nonempty access
lists, opening keys and encoded witnesses.

## Submit a WOTS+C payment

Use the [Rust wallet](https://github.com/commonwarexyz/monorepo/blob/2150c5a4aa315d71cd55491b5ea1e01d3a8c3310/evm/rules/src/aa/wots/wallet.rs)
to reserve a one-time key durably and sign a payment. Retry with the exact
same signed bytes. The first payment opens a native account with
`BootstrapPq`. Later payments use `Registered`. Full-access keys share
the account nonce. Each WOTS+C key has its own signing position, so these
two numbers can differ. The validator checks the witness against the live
spending key. Register another owner before losing access to this one.

Set `stateGasPerByte` in `defineCommonwareChain` to the price fixed at
genesis. The default is 1,530 for the Commonware example. Use zero for
Osaka pricing. Offline `computeAaGasLimit` accepts the same option and
defaults to zero.

```ts
import { parseAaTransaction, serializeAaTransaction } from "@exowarexyz/evm";
import type { Hex, PublicClient } from "viem";

async function submit(client: PublicClient, raw: Hex) {
  const payment = parseAaTransaction(raw);
  return client.sendRawTransaction({ serializedTransaction: serializeAaTransaction(payment) });
}
```

## Wagmi

Install `@wagmi/core@2` and pass the same wallet and chain to Wagmi. The
connector signs locally. Only give trusted application code access to it.

```ts
import { createConfig, http } from "@wagmi/core";
import type { CommonwareClient } from "@exowarexyz/evm";
import { commonwareConnector } from "@exowarexyz/evm/wagmi";

function config(client: CommonwareClient) {
  return createConfig({
    chains: [client.chain],
    connectors: [commonwareConnector({ client })],
    transports: { [client.chain.id]: http() },
  });
}
```

## Status

`@exowarexyz/evm` is **ALPHA** software and is not yet recommended for production use.
Developers should expect breaking changes and occasional instability.
