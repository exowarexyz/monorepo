import assert from 'node:assert/strict';
import { createPublicClient, http, keccak256 } from 'viem';
import {
  AaAuthMode,
  computeAaSigningDigest,
  createCommonwareClient,
  defineCommonwareChain,
  parseAaTransaction,
  serializeAaTransaction,
  verifyCommonwareSignature,
} from '@exowarexyz/evm';
import payments from './fixtures/wots.json' with { type: 'json' };

const [rpcUrl, counter] = process.argv.slice(2);
const chain = defineCommonwareChain({ id: 42161, rpcUrl });
const transport = http(rpcUrl, { retryCount: 0 });
const reader = createPublicClient({ chain, transport });

// Query published state and execute the indexed contract at two heights.
assert.equal(await reader.getChainId(), chain.id);
assert.equal(await reader.getBlockNumber(), 2n);
for (const [blockNumber, value] of [
  [1n, 35n],
  [2n, 42n],
]) {
  const result = await reader.call({ to: counter, data: '0x02', blockNumber });
  assert.equal(BigInt(result.data), value);
  const slot = await reader.getStorageAt({ address: counter, slot: '0x0', blockNumber });
  assert.equal(BigInt(slot), value);
}

// The standard rules have no account manager. They cannot report an unused wallet.
const wallet = createCommonwareClient({ chain, transport, seed: new Uint8Array(32).fill(9) });
await assert.rejects(wallet.getAccountConfig(), /account manager/i);

// Supply the opening mode explicitly. Fees and execution gas come from the replica.
const raw = await wallet.signTransaction({
  to: counter,
  data: '0x02',
  authMode: AaAuthMode.BootstrapPq,
});
const tx = parseAaTransaction(raw);
const [key] = wallet.account.commonware.signers;
assert.equal(tx.sender, wallet.account.address);
assert.equal(tx.chainId, chain.id);
assert.equal(tx.to, counter);
assert.ok(tx.gasLimit > 21_000n);
assert.ok(
  verifyCommonwareSignature(
    key.keyType,
    key.publicKey,
    computeAaSigningDigest(tx),
    tx.signers[0].signature,
  ),
);

// The submission hook hashes exactly the bytes it receives over HTTP.
assert.equal(await wallet.sendRawTransaction({ serializedTransaction: raw }), keccak256(raw));
for (const payment of payments) {
  const signed = parseAaTransaction(payment.raw);
  assert.equal(signed.chainId, chain.id);
  const serializedTransaction = serializeAaTransaction(signed);
  assert.equal(await wallet.sendRawTransaction({ serializedTransaction }), payment.hash);
}
