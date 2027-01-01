import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { connect, createConfig, disconnect, sendTransaction } from '@wagmi/core';
import {
  bytesToHex,
  createPublicClient,
  createWalletClient,
  custom,
  decodeFunctionData,
  encodeAbiParameters,
  encodeFunctionResult,
  fromRlp,
  getAddress,
  hashMessage,
  hashTypedData,
  hexToBytes,
  keccak256,
  numberToHex,
  parseAbi,
  parseEther,
  toRlp,
  zeroHash,
  type Address,
  type Hex,
} from 'viem';
import {
  ACCOUNT_MANAGER_ADDRESS,
  AaAuthMode,
  DEFAULT_CHAIN_ID,
  EIP1271_INVALID,
  EIP1271_MAGIC,
  TX_AA_NATIVE_TYPE_HEX,
  TxAuthRole,
  accountManagerAbi,
  commonware,
  computeAaSigningDigest,
  computeEip1271Digest,
  computeKeyId,
  computePopDigest,
  computePqAddress,
  createCommonwareClient,
  createMlDsa44Signer,
  createMlDsa65Signer,
  decodeBootstrapSpec,
  defineCommonwareChain,
  encodeKeyBlob,
  KeyType,
  parseAaTransaction,
  pqAccount,
  serializeAaTransaction,
  slotNonce2d,
  verifyCommonwareHash,
  verifyCommonwareSignature,
  type KeyTypeValue,
  type TxAaNative,
} from '@exowarexyz/evm';
import { commonwareConnector, type Eip1193Provider } from '@exowarexyz/evm/wagmi';

const ERC20_ABI = parseAbi([
  'function transfer(address to, uint256 amount) returns (bool)',
  'function move(uint256 dir)',
]);

interface MockKeySlot {
  active: boolean;
  role: number;
  keyType: KeyTypeValue;
  weight: number;
  keyId: Hex;
  publicKey: Hex;
  target: Address;
  selectors: Hex[];
  allowance: bigint;
  activatedAtBlock: bigint;
}

interface MockAccountState {
  nonce: bigint;
  aaEnabled: boolean;
  threshold: number;
  nextSlot: number;
  keys: Map<number, MockKeySlot>;
  nonces2d: Map<number, bigint>;
}

/** Model account activation, key management and nonces for wallet tests. */
function createMockCommonwareRpc() {
  let blockNumber = 10n;
  const accounts = new Map<string, MockAccountState>();
  const receipts = new Map<Hex, Record<string, unknown>>();
  const submittedAaTxs: TxAaNative[] = [];
  const rawEstimateGasCalls: Record<string, unknown>[] = [];

  function getOrInit(addr: Address): MockAccountState {
    const key = addr.toLowerCase();
    let st = accounts.get(key);
    if (!st) {
      st = {
        nonce: 0n,
        aaEnabled: false,
        threshold: 0,
        nextSlot: 1,
        keys: new Map(),
        nonces2d: new Map(),
      };
      accounts.set(key, st);
    }
    return st;
  }

  function advanceBlock(): void {
    blockNumber += 1n;
  }

  function handle0x201Mutation(caller: Address, data: Hex): void {
    const st = getOrInit(caller);
    if (!st.aaEnabled) throw new Error('Account must be opened by bootstrap');
    const decoded = decodeFunctionData({ abi: accountManagerAbi, data });
    if (decoded.functionName === 'addFullAccessKey') {
      const [keyType, pubkey, weight, _validAfter, _validUntil, popSig] = decoded.args;
      const keyId = computeKeyId(keyType, pubkey);
      const pop = computePopDigest({
        chainId: DEFAULT_CHAIN_ID,
        account: caller,
        keyId,
        role: TxAuthRole.FullAccess,
        weight,
      });
      if (!verifyCommonwareSignature(keyType as KeyTypeValue, pubkey, pop, popSig)) {
        throw new Error('Invalid PoP signature in addFullAccessKey');
      }
      const slot = st.nextSlot++;
      st.keys.set(slot, {
        active: true,
        role: TxAuthRole.FullAccess,
        keyType: keyType as KeyTypeValue,
        weight,
        keyId,
        publicKey: pubkey,
        target: '0x0000000000000000000000000000000000000000',
        selectors: [],
        allowance: 0n,
        activatedAtBlock: blockNumber + 1n,
      });
    } else if (decoded.functionName === 'addFunctionCallKey') {
      const [keyType, pubkey, target, selectors, allowance, _va, _vu, popSig] = decoded.args;
      const keyId = computeKeyId(keyType, pubkey);
      const pop = computePopDigest({
        chainId: DEFAULT_CHAIN_ID,
        account: caller,
        keyId,
        role: TxAuthRole.FunctionCall,
        weight: 0,
      });
      if (!verifyCommonwareSignature(keyType as KeyTypeValue, pubkey, pop, popSig)) {
        throw new Error('Invalid PoP signature in addFunctionCallKey');
      }
      const slot = st.nextSlot++;
      st.keys.set(slot, {
        active: true,
        role: TxAuthRole.FunctionCall,
        keyType: keyType as KeyTypeValue,
        weight: 0,
        keyId,
        publicKey: pubkey,
        target: getAddress(target),
        selectors: [...selectors],
        allowance,
        activatedAtBlock: blockNumber + 1n,
      });
    } else if (decoded.functionName === 'rotateKey') {
      const [slot, keyType, publicKey, proof] = decoded.args;
      const current = st.keys.get(slot);
      if (!current?.active) throw new Error('Inactive slot');
      const keyId = computeKeyId(keyType, publicKey);
      const digest = computePopDigest({
        chainId: DEFAULT_CHAIN_ID,
        account: caller,
        keyId,
        role: current.role as 0 | 1,
        weight: current.weight,
      });
      if (!verifyCommonwareSignature(keyType as KeyTypeValue, publicKey, digest, proof)) {
        throw new Error('Invalid proof of possession');
      }
      st.keys.set(slot, {
        ...current,
        keyId,
        keyType: keyType as KeyTypeValue,
        publicKey,
        activatedAtBlock: blockNumber + 1n,
      });
    } else if (decoded.functionName === 'revokeKey') {
      const key = st.keys.get(decoded.args[0]);
      if (!key?.active) throw new Error('Inactive slot');
      key.active = false;
    }
  }

  function handle0x201Call(data: Hex): Hex {
    const decoded = decodeFunctionData({ abi: accountManagerAbi, data });
    if (decoded.functionName === 'accountConfig') {
      const st = getOrInit(decoded.args[0]);
      let fullKeyCount = 0;
      for (const k of st.keys.values()) {
        if (k.active && k.role === TxAuthRole.FullAccess) {
          fullKeyCount += 1;
        }
      }
      return encodeFunctionResult({
        abi: accountManagerAbi,
        functionName: 'accountConfig',
        result: [st.aaEnabled, st.threshold, fullKeyCount],
      });
    }
    if (decoded.functionName === 'getKey') {
      const st = getOrInit(decoded.args[0]);
      const k = st.keys.get(decoded.args[1]);
      if (!k) {
        return encodeFunctionResult({
          abi: accountManagerAbi,
          functionName: 'getKey',
          result: [
            false,
            0,
            0,
            0,
            '0x0000000000000000000000000000000000000000000000000000000000000000',
            '0x0000000000000000000000000000000000000000',
            0n,
          ],
        });
      }
      return encodeFunctionResult({
        abi: accountManagerAbi,
        functionName: 'getKey',
        result: [k.active, k.role, k.keyType, k.weight, k.keyId, k.target, k.allowance],
      });
    }
    if (decoded.functionName === 'isValidSignature') {
      const [account, appHash, sig] = decoded.args;
      const st = getOrInit(account);
      const digest = computeEip1271Digest({ chainId: DEFAULT_CHAIN_ID, account, appHash });
      const sigBytes = hexToBytes(sig);
      let valid = false;

      if (st.aaEnabled && sigBytes.length >= 3 && sigBytes[0] === 0 && sigBytes[1] === 0) {
        const count = sigBytes[2]!;
        let pos = 3;
        let totalWeight = 0;
        let ok = count > 0;
        for (let i = 0; i < count && ok; i++) {
          const slot = (sigBytes[pos]! << 8) | sigBytes[pos + 1]!;
          const len = (sigBytes[pos + 2]! << 8) | sigBytes[pos + 3]!;
          pos += 4;
          const rawSig = bytesToHex(sigBytes.subarray(pos, pos + len));
          pos += len;
          const k = st.keys.get(slot);
          if (
            !k ||
            !k.active ||
            k.role !== TxAuthRole.FullAccess ||
            !verifyCommonwareSignature(k.keyType, k.publicKey, digest, rawSig)
          ) {
            ok = false;
            break;
          }
          totalWeight += k.weight;
        }
        valid = ok && pos === sigBytes.length && totalWeight >= Math.max(st.threshold, 1);
      } else if (st.aaEnabled && sigBytes.length >= 2) {
        const slot = (sigBytes[0]! << 8) | sigBytes[1]!;
        const rawSig = bytesToHex(sigBytes.subarray(2));
        const k = st.keys.get(slot);
        if (
          k &&
          k.active &&
          k.role === TxAuthRole.FullAccess &&
          k.weight >= Math.max(st.threshold, 1) &&
          verifyCommonwareSignature(k.keyType, k.publicKey, digest, rawSig)
        ) {
          valid = true;
        }
      }

      return encodeFunctionResult({
        abi: accountManagerAbi,
        functionName: 'isValidSignature',
        result: valid ? EIP1271_MAGIC : EIP1271_INVALID,
      });
    }
    return '0x';
  }

  async function request({
    method,
    params = [],
  }: {
    method: string;
    params?: readonly unknown[];
  }): Promise<unknown> {
    switch (method) {
      case 'eth_chainId':
        return numberToHex(DEFAULT_CHAIN_ID);

      case 'eth_blockNumber':
        return numberToHex(blockNumber);

      case 'eth_getBlockByNumber':
        return {
          number: numberToHex(blockNumber),
          hash: keccak256(numberToHex(blockNumber)),
          parentHash: keccak256(numberToHex(blockNumber - 1n)),
          timestamp: numberToHex(1_700_000_000n + blockNumber),
          baseFeePerGas: numberToHex(1_000_000_000n),
          gasLimit: numberToHex(30_000_000n),
          gasUsed: numberToHex(21_000n),
          transactions: [],
        };

      case 'eth_maxPriorityFeePerGas':
        return numberToHex(1_000_000_000n);

      case 'eth_gasPrice':
        return numberToHex(2_000_000_000n);

      case 'eth_getCode':
        return '0x';

      case 'eth_getTransactionCount': {
        const addr = params[0] as Address;
        return numberToHex(getOrInit(addr).nonce);
      }

      case 'eth_getStorageAt': {
        const [addr, slotHex] = params as [Address, Hex];
        if (getAddress(addr) === ACCOUNT_MANAGER_ADDRESS) {
          for (const [accHex, st] of accounts.entries()) {
            for (const [nk, val] of st.nonces2d.entries()) {
              if (slotNonce2d(accHex as Address, nk).toLowerCase() === slotHex.toLowerCase()) {
                return encodeAbiParameters([{ type: 'uint256' }], [val]);
              }
            }
          }
        }
        return '0x0000000000000000000000000000000000000000000000000000000000000000';
      }

      case 'eth_call': {
        const call = params[0] as { to?: Address; data?: Hex };
        if (call.to && getAddress(call.to) === ACCOUNT_MANAGER_ADDRESS && call.data) {
          return handle0x201Call(call.data);
        }
        // Return `true` for ERC-20 transfer simulation
        return encodeAbiParameters([{ type: 'bool' }], [true]);
      }

      case 'eth_estimateGas': {
        const tx = (params[0] ?? {}) as Record<string, unknown>;
        rawEstimateGasCalls.push(tx);
        // The node estimates EVM execution separately from native authorization.
        if (tx.type === TX_AA_NATIVE_TYPE_HEX) {
          throw new Error('InvalidParams: unsupported transaction_type 0x7a');
        }
        return numberToHex(55_000n);
      }

      case 'eth_sendRawTransaction': {
        const raw = params[0] as Hex;
        const hash = keccak256(raw);
        advanceBlock();

        if (raw.startsWith(TX_AA_NATIVE_TYPE_HEX)) {
          const tx = parseAaTransaction(raw);
          submittedAaTxs.push(tx);
          const st = getOrInit(tx.sender);
          const digest = computeAaSigningDigest(tx);

          if (tx.authMode === AaAuthMode.BootstrapPq) {
            if (st.aaEnabled) {
              throw new Error('PQ account already activated');
            }
            if (st.nonce !== 0n || tx.nonce !== 0n || tx.nonceKey !== 0) {
              throw new Error('BootstrapPq requires nonce 0 and nonceKey 0');
            }
            const spec = decodeBootstrapSpec(tx.bootstrapSpec);
            if (computePqAddress(spec).toLowerCase() !== tx.sender.toLowerCase()) {
              throw new Error('BootstrapSpec address mismatch');
            }
            let signedWeight = 0;
            for (const w of tx.signers) {
              const k = spec.keys[w.keySlot - 1]!;
              if (
                !verifyCommonwareSignature(k.keyType as KeyTypeValue, k.pubkey, digest, w.signature)
              ) {
                throw new Error('Invalid BootstrapPq PQ signature');
              }
              signedWeight += k.weight;
            }
            if (signedWeight < spec.threshold) {
              throw new Error('BootstrapPq insufficient threshold');
            }
            st.aaEnabled = true;
            st.threshold = spec.threshold;
            st.nextSlot = spec.keys.length + 1;
            spec.keys.forEach((k, idx) => {
              st.keys.set(idx + 1, {
                active: true,
                role: TxAuthRole.FullAccess,
                keyType: k.keyType as KeyTypeValue,
                weight: k.weight,
                keyId: computeKeyId(k.keyType, k.pubkey),
                publicKey: k.pubkey,
                target: '0x0000000000000000000000000000000000000000',
                selectors: [],
                allowance: 0n,
                activatedAtBlock: blockNumber,
              });
            });
            st.nonce = 1n;
          } else if (tx.authMode === AaAuthMode.Registered) {
            if (!st.aaEnabled) {
              throw new Error('AA not enabled');
            }
            if (tx.nonceKey === 0) {
              if (st.nonce !== tx.nonce) {
                throw new Error(`Invalid nonce: expected ${st.nonce}, got ${tx.nonce}`);
              }
              let totalWeight = 0;
              for (const w of tx.signers) {
                const k = st.keys.get(w.keySlot);
                if (
                  !k ||
                  !k.active ||
                  blockNumber < k.activatedAtBlock ||
                  k.role !== TxAuthRole.FullAccess ||
                  !verifyCommonwareSignature(k.keyType, k.publicKey, digest, w.signature)
                ) {
                  throw new Error(`Unauthorized Registered signer slot ${w.keySlot}`);
                }
                totalWeight += k.weight;
              }
              if (totalWeight < Math.max(st.threshold, 1)) {
                throw new Error('Insufficient multisig weight');
              }
              st.nonce += 1n;
            } else {
              const cur2d = st.nonces2d.get(tx.nonceKey) ?? 0n;
              if (cur2d !== tx.nonce) {
                throw new Error(`Invalid 2D nonce: expected ${cur2d}, got ${tx.nonce}`);
              }
              const k = st.keys.get(tx.nonceKey);
              if (
                !k ||
                !k.active ||
                blockNumber < k.activatedAtBlock ||
                k.role !== TxAuthRole.FunctionCall ||
                !verifyCommonwareSignature(k.keyType, k.publicKey, digest, tx.signers[0]!.signature)
              ) {
                throw new Error(`Unauthorized FunctionCall slot ${tx.nonceKey}`);
              }
              st.nonces2d.set(tx.nonceKey, cur2d + 1n);
            }
          } else {
            throw new Error('Expected an account transaction');
          }

          if (tx.to && getAddress(tx.to) === ACCOUNT_MANAGER_ADDRESS) {
            handle0x201Mutation(tx.sender, tx.data);
          }

          receipts.set(hash, {
            transactionHash: hash,
            transactionIndex: '0x0',
            blockHash: keccak256(numberToHex(blockNumber)),
            blockNumber: numberToHex(blockNumber),
            from: tx.sender,
            to: tx.to,
            cumulativeGasUsed: numberToHex(120_000n),
            gasUsed: numberToHex(120_000n),
            contractAddress: tx.to === null ? '0x000000000000000000000000000000000000c0de' : null,
            logs: [],
            logsBloom: `0x${'00'.repeat(256)}`,
            status: '0x1',
            effectiveGasPrice: numberToHex(2_000_000_000n),
            type: TX_AA_NATIVE_TYPE_HEX,
          });
          return hash;
        }

        throw new Error('Expected a native transaction');
      }

      case 'eth_getTransactionReceipt': {
        const hash = params[0] as Hex;
        return receipts.get(hash) ?? null;
      }

      default:
        throw new Error(`Unhandled mock RPC method: ${method}`);
    }
  }

  return {
    transport: custom({ request }),
    request,
    submittedAaTxs,
    rawEstimateGasCalls,
    advanceBlock,
    getOrInit,
  };
}

describe('Commonware accounts in viem', () => {
  it('rejects unsupported key tags and mismatched public key widths in bootstrap RLP', () => {
    const signer = createMlDsa65Signer({ seed: new Uint8Array(32).fill(17) });
    const spec = (tag: Hex, publicKey: Hex) => toRlp([zeroHash, '0x01', [[tag, publicKey, '0x01']]]);
    assert.throws(() => decodeBootstrapSpec(spec('0x21', signer.publicKey)), /key type/i);
    assert.throws(
      () => decodeBootstrapSpec(spec('0x01', '0x0000000000000000000000000000000000000001')),
      /public key length/i,
    );
    assert.throws(() => encodeKeyBlob(0x21, signer.publicKey), /key type/i);
    assert.throws(() => encodeKeyBlob(0.5, signer.publicKey), /key type/i);
  });

  it('supports standard createWalletClient + sendTransaction + writeContract + deployContract + verifyMessage', async () => {
    const rpc = createMockCommonwareRpc();
    const account = pqAccount({
      seed: '0x1111111111111111111111111111111111111111111111111111111111111111',
    });
    const wallet = createWalletClient({
      account,
      chain: commonware,
      transport: rpc.transport,
    });
    const publicClient = createPublicClient({
      chain: commonware,
      transport: rpc.transport,
    });

    // sendTransaction auto-bootstraps PQ account (BootstrapPq, nonce 0)
    const tx1 = await wallet.sendTransaction({
      to: '0x000000000000000000000000000000000000dEaD',
      value: parseEther('0.1'),
    });
    const receipt1 = await publicClient.waitForTransactionReceipt({ hash: tx1 });
    assert.equal(receipt1.status, 'success');
    assert.equal(rpc.submittedAaTxs[0]!.authMode, AaAuthMode.BootstrapPq);
    assert.equal(rpc.submittedAaTxs[0]!.nonce, 0n);
    assert.deepEqual([...rpc.getOrInit(account.address).keys.keys()], [1]);

    // The wallet adds the cost of the native envelope after estimation.
    assert.equal(
      rpc.rawEstimateGasCalls.every((c) => c.type === undefined),
      true,
    );

    // writeContract auto-switches to Registered (nonce 1)
    const tx2 = await wallet.writeContract({
      address: '0x000000000000000000000000000000000000beef',
      abi: ERC20_ABI,
      functionName: 'transfer',
      args: ['0x000000000000000000000000000000000000dEaD', 100n],
    });
    assert.match(tx2, /^0x[0-9a-f]{64}$/);
    assert.equal(rpc.submittedAaTxs[1]!.authMode, AaAuthMode.Registered);
    assert.equal(rpc.submittedAaTxs[1]!.nonce, 1n);

    // deployContract (CREATE, to === null, nonce 2)
    await wallet.deployContract({
      abi: [],
      bytecode: '0x60006000f3',
    });
    assert.equal(rpc.submittedAaTxs[2]!.to, null);
    assert.equal(rpc.submittedAaTxs[2]!.nonce, 2n);

    // signMessage + publicClient.verifyMessage routed to 0x0201.isValidSignature
    const sig = await wallet.signMessage({ message: 'Hello PQ EVM' });
    const valid = await publicClient.verifyMessage({
      address: account.address,
      message: 'Hello PQ EVM',
      signature: sig,
    });
    assert.equal(valid, true);

    const invalid = await publicClient.verifyMessage({
      address: account.address,
      message: 'Tampered message',
      signature: sig,
    });
    assert.equal(invalid, false);
  });

  it('serializes concurrent Promise.all first-tx sends on createCommonwareClient (only 1 BootstrapPq)', async () => {
    const rpc = createMockCommonwareRpc();
    const client = createCommonwareClient({
      seed: '0x2222222222222222222222222222222222222222222222222222222222222222',
      transport: rpc.transport,
    });

    const recipient: Address = '0x000000000000000000000000000000000000dEaD';
    await Promise.all([
      client.sendTransaction({ to: recipient, value: 1n }),
      client.sendTransaction({ to: recipient, value: 2n }),
      client.sendTransaction({ to: recipient, value: 3n }),
      client.sendTransaction({ to: recipient, value: 4n }),
    ]);

    assert.equal(rpc.submittedAaTxs.length, 4);
    assert.equal(rpc.submittedAaTxs[0]!.authMode, AaAuthMode.BootstrapPq);
    assert.equal(rpc.submittedAaTxs[0]!.nonce, 0n);
    assert.equal(
      rpc.submittedAaTxs.slice(1).every((t) => t.authMode === AaAuthMode.Registered),
      true,
    );
    assert.deepEqual(
      rpc.submittedAaTxs.map((t) => t.nonce),
      [0n, 1n, 2n, 3n],
    );
  });

  it('supports simulateContract -> writeContract(request), 2-of-2 multisig, and scoped 2D session keys', async () => {
    const rpc = createMockCommonwareRpc();
    const s1 = createMlDsa65Signer({
      seed: '0x1111111111111111111111111111111111111111111111111111111111111111',
    });
    const s2 = createMlDsa65Signer({
      seed: '0x2222222222222222222222222222222222222222222222222222222222222222',
    });
    const multiAccount = pqAccount({
      signers: [
        { slot: 1, signer: s1, weight: 1 },
        { slot: 2, signer: s2, weight: 1 },
      ],
      threshold: 2,
    });
    const client = createCommonwareClient({
      account: multiAccount,
      transport: rpc.transport,
    });

    // Simulation returns the address. The client must use its local signer.
    const sim = await client.simulateContract({
      address: '0x000000000000000000000000000000000000beef',
      abi: ERC20_ABI,
      functionName: 'transfer',
      args: ['0x000000000000000000000000000000000000dEaD', 50n],
    });
    await client.writeContract(sim.request);
    assert.equal(rpc.submittedAaTxs[0]!.signers.length, 2);
    assert.equal(rpc.submittedAaTxs[0]!.authMode, AaAuthMode.BootstrapPq);

    // Multi-signer EIP-1271 signTypedData + verifyHash
    const typedData = {
      domain: { name: 'Commonware', version: '1', chainId: DEFAULT_CHAIN_ID },
      types: { Mail: [{ name: 'contents', type: 'string' }] },
      primaryType: 'Mail' as const,
      message: { contents: '2-of-2 PQ approved' },
    };
    const typedSig = await client.signTypedData(typedData);
    assert.equal(
      await client.verifyTypedData({
        address: multiAccount.address,
        ...typedData,
        signature: typedSig,
      }),
      true,
    );

    // Register a scoped 2D FunctionCall session key (becomes slot 3)
    const sessionSigner = createMlDsa65Signer({
      seed: '0x4444444444444444444444444444444444444444444444444444444444444444',
    });
    const gameAddr: Address = '0x0000000000000000000000000000000000007777';
    await client.addFunctionCallKey({
      signer: sessionSigner,
      target: gameAddr,
      selectors: ['0x4a7b5d8e'],
      allowance: parseEther('0.05'),
    });
    rpc.advanceBlock(); // N + 1 activation

    const session = client.session({
      signer: sessionSigner,
      slot: 3,
      target: gameAddr,
    });

    // Session key uses independent 2D nonce 0 while FullAccess nonce is already 2
    await session.writeContract({
      address: gameAddr,
      abi: ERC20_ABI,
      functionName: 'move',
      args: [42n],
    });
    const lastTx = rpc.submittedAaTxs.at(-1)!;
    assert.equal(lastTx.nonceKey, 3);
    assert.equal(lastTx.nonce, 0n);

    // Session key restrictions enforced client-side
    await assert.rejects(
      session.signMessage({ message: 'forbidden' }),
      /FunctionCall session keys cannot sign/i,
    );
    await assert.rejects(
      session.sendTransaction({ to: gameAddr, value: 1n, data: '0x4a7b5d8e' }),
      /value == 0/i,
    );
    await assert.rejects(
      session.writeContract({
        address: '0x0000000000000000000000000000000000008888',
        abi: ERC20_ABI,
        functionName: 'move',
        args: [1n],
      }),
      /pinned to/i,
    );

    // A different owner can spend the same nonce. Sessions remain independent.
    const getKey = commonware.transactionReplacement?.getKey;
    assert.notEqual(getKey, undefined);
    const full = { nonce: 0, nonceKey: 0, authMode: AaAuthMode.Registered };
    assert.equal(
      getKey!({ ...full, signers: [{ keySlot: 1 }] } as never),
      getKey!({ ...full, signers: [{ keySlot: 2 }] } as never),
    );
    assert.notEqual(getKey!(full as never), getKey!({ ...full, nonceKey: 1 } as never));
    assert.notEqual(
      getKey!({
        from: multiAccount.address,
        hash: '0x01',
        nonce: 0,
        nonceKey: 1,
      } as never),
      getKey!({
        from: multiAccount.address,
        hash: '0x02',
        nonce: 0,
        nonceKey: 3,
      } as never),
    );
  });

  it('keeps an unopened account empty and requires a nonzero slot for a signer', async () => {
    const rpc = createMockCommonwareRpc();
    const signer = createMlDsa65Signer({ seed: new Uint8Array(32).fill(42) });
    const unopened = pqAccount({ signer });
    const account = pqAccount({ address: unopened.address, signer });
    const client = createCommonwareClient({ account, transport: rpc.transport });
    const empty = {
      active: false,
      keyType: 0,
      role: 0,
      weight: 0,
      keyId: zeroHash,
      target: '0x0000000000000000000000000000000000000000',
      allowance: 0n,
    };

    assert.deepEqual(await client.getAccountConfig(), {
      aaEnabled: false,
      threshold: 0,
      fullKeyCount: 0,
    });
    assert.deepEqual(await client.getAccountKey(0), empty);
    assert.deepEqual(await client.getAccountKey(1), empty);
    assert.equal(rpc.getOrInit(account.address).nextSlot, 1);
    await assert.rejects(client.addFullAccessKey({ signer }), /opening spec/i);
    assert.equal(rpc.submittedAaTxs.length, 0);
    assert.throws(() => pqAccount({ address: account.address, signer, slot: 0 }), /slot/i);
    assert.throws(() => client.session({ signer, slot: 0 }), /slot/i);
    await assert.rejects(client.rotateKey({ slot: 0, newSigner: signer }), /slot/i);
    await assert.rejects(client.revokeKey(0), /slot/i);
  });

  it('verifies signatures using only the account manager result', async () => {
    const calls: Address[] = [];
    const client = createPublicClient({
      chain: commonware,
      transport: custom({
        async request({ params }) {
          const [call] = params as [{ to: Address }];
          calls.push(call.to);
          return encodeFunctionResult({
            abi: accountManagerAbi,
            functionName: 'isValidSignature',
            result: EIP1271_INVALID,
          });
        },
      }),
    });
    assert.equal(await verifyCommonwareHash(client, {
      address: '0x0000000000000000000000000000000000001234',
      hash: zeroHash,
      signature: `0x${'01'.repeat(65)}`,
    }), false);
    assert.deepEqual(calls, [ACCOUNT_MANAGER_ADDRESS]);
  });

  it('adds, rotates and revokes PQ keys with an authorized registered owner', async () => {
    const rpc = createMockCommonwareRpc();
    const signer = createMlDsa65Signer({ seed: new Uint8Array(32).fill(39) });
    const signer44 = createMlDsa44Signer({ seed: new Uint8Array(32).fill(40) });
    const replacement = createMlDsa44Signer({ seed: new Uint8Array(32).fill(41) });
    const account = pqAccount({ signer });
    const client = createCommonwareClient({ account, transport: rpc.transport });
    await client.sendTransaction({ to: '0x000000000000000000000000000000000000dEaD', value: 1n });
    await client.addFullAccessKey({ signer: signer44 });
    assert.equal((await client.getAccountKey(2)).keyId, computeKeyId(signer44.keyType, signer44.publicKey));

    const old = pqAccount({ address: account.address, signer: signer44, slot: 2 });
    const message = 'order';
    const oldSignature = await old.signMessage({ message });
    assert.equal(await client.verifyMessage({ address: account.address, message, signature: oldSignature }), true);

    await client.rotateKey({ slot: 2, newSigner: replacement });
    const rotated = pqAccount({ address: account.address, signer: replacement, slot: 2 });
    const signature = await rotated.signMessage({ message });
    assert.equal(await client.verifyMessage({ address: account.address, message, signature: oldSignature }), false);
    assert.equal(await client.verifyMessage({ address: account.address, message, signature }), true);

    await client.revokeKey(2);
    assert.equal((await client.getAccountKey(0)).active, false);
    assert.equal((await client.getAccountKey(2)).active, false);
    assert.equal((await client.getAccountConfig()).fullKeyCount, 1);
    assert.equal(await client.verifyMessage({ address: account.address, message, signature }), false);
    assert.deepEqual(rpc.submittedAaTxs.map((tx) => tx.authMode), [
      AaAuthMode.BootstrapPq,
      AaAuthMode.Registered,
      AaAuthMode.Registered,
      AaAuthMode.Registered,
    ]);

    // Changing the RLP witness slot leaves a well-formed list with an invalid slot.
    const raw = serializeAaTransaction(rpc.submittedAaTxs[1]!);
    const fields = fromRlp(`0x${raw.slice(4)}`);
    assert.ok(Array.isArray(fields));
    const invalid = toRlp([
      ...fields.slice(0, 14),
      [['0x', rpc.submittedAaTxs[1]!.signers[0]!.signature]],
    ]);
    assert.throws(
      () => parseAaTransaction(`0x7a${invalid.slice(2)}`),
      /Invalid key slot: 0/,
    );

    fields[2] = '0x03';
    assert.throws(
      () => parseAaTransaction(`0x7a${toRlp(fields).slice(2)}`),
      /Unsupported authMode: 3/,
    );
    fields[2] = '0x02';
    assert.throws(
      () => parseAaTransaction(`0x7a${toRlp(fields).slice(2)}`),
      /VoteKeys requires empty account witnesses/,
    );
  });

  it('provides a working EIP-1193 provider and Wagmi connector', async () => {
    const rpc = createMockCommonwareRpc();
    const client = createCommonwareClient({
      seed: '0x6666666666666666666666666666666666666666666666666666666666666666',
      transport: rpc.transport,
    });
    const config = createConfig({
      chains: [commonware],
      connectors: [commonwareConnector({ client })],
      transports: { [commonware.id]: rpc.transport },
      storage: null,
    });
    const connector = config.connectors[0]!;
    const { accounts, chainId } = await connect(config, { connector });
    assert.equal(chainId, DEFAULT_CHAIN_ID);
    assert.equal(accounts.length, 1);
    assert.equal(await connector.isAuthorized(), true);

    const provider = (await connector.getProvider()) as Eip1193Provider;
    assert.deepEqual(await provider.request({ method: 'eth_accounts' }), accounts);
    assert.equal(await provider.request({ method: 'eth_chainId' }), numberToHex(DEFAULT_CHAIN_ID));

    const estHex = (await provider.request({
      method: 'eth_estimateGas',
      params: [{ to: '0x000000000000000000000000000000000000dEaD', value: '0x1' }],
    })) as Hex;
    assert.ok(BigInt(estHex) > 500_000n);

    const hash = (await provider.request({
      method: 'eth_sendTransaction',
      params: [{ to: '0x000000000000000000000000000000000000dEaD', value: '0x10' }],
    })) as Hex;
    assert.match(hash, /^0x[0-9a-f]{64}$/);
    assert.equal(rpc.submittedAaTxs.length, 1);

    const to = '0x000000000000000000000000000000000000dEaD';
    await sendTransaction(config, { to, value: 23n });
    assert.equal(rpc.submittedAaTxs[1]!.value, 23n);
    const otherChain: number = 1;
    await assert.rejects(
      sendTransaction(config, { to, chainId: otherChain, value: 23n }),
      /chain/i,
    );
    await assert.rejects(
      provider.request({
        method: 'eth_sendTransaction',
        params: [{ from: to, to, value: '0x1' }],
      }),
      /account/i,
    );
    assert.equal(rpc.submittedAaTxs.length, 2);

    const sig = (await provider.request({
      method: 'personal_sign',
      params: ['hello wagmi', accounts[0]],
    })) as Hex;
    assert.equal(
      await client.verifyHash({
        address: accounts[0]!,
        hash: hashMessage('hello wagmi'),
        signature: sig,
      }),
      true,
    );

    const typedData = {
      domain: { name: 'Test', version: '1', chainId: DEFAULT_CHAIN_ID },
      types: { Ping: [{ name: 'n', type: 'uint256' }] },
      primaryType: 'Ping' as const,
      message: { n: 7n },
    };
    const typedSig = (await provider.request({
      method: 'eth_signTypedData_v4',
      params: [
        accounts[0],
        JSON.stringify(typedData, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)),
      ],
    })) as Hex;
    assert.equal(
      await client.verifyHash({
        address: accounts[0]!,
        hash: hashTypedData(typedData),
        signature: typedSig,
      }),
      true,
    );
    await disconnect(config);
    assert.equal(await connector.isAuthorized(), false);
  });

  it('prices native account creation at the chain setting before signing', async () => {
    const rpc = createMockCommonwareRpc();
    const account = pqAccount({ seed: new Uint8Array(32).fill(9) });
    const estimate = async (stateGasPerByte: number) => {
      const client = createCommonwareClient({
        account,
        chain: defineCommonwareChain({ stateGasPerByte }),
        transport: rpc.transport,
      });
      const request = await client.prepareTransactionRequest({ to: account.address });
      return request.gas;
    };

    // One metadata word, three key words, the blob marker and the ML-DSA-65 blob.
    const bytes = 5n * 64n + 4n + 1_952n;
    assert.equal((await estimate(1_530)) - (await estimate(0)), bytes * 1_530n);
    await assert.rejects(estimate(65_536), /Invalid chain price/);
    assert.equal(rpc.submittedAaTxs.length, 0);
  });

  it('retries a failed estimate without reserving a nonce', async () => {
    const rpc = createMockCommonwareRpc();
    let failFirstEstimate = true;
    const failOnceTransport = custom(
      {
        async request(args) {
          if (args.method === 'eth_estimateGas' && failFirstEstimate) {
            failFirstEstimate = false;
            throw new Error('transient estimate failure');
          }
          return rpc.request(args);
        },
      },
      { retryCount: 0 },
    );
    const account = pqAccount({
      seed: '0x7777777777777777777777777777777777777777777777777777777777777777',
    });
    const standardWallet = createWalletClient({
      account,
      chain: commonware,
      transport: failOnceTransport,
    });
    const recipient: Address = '0x000000000000000000000000000000000000dEaD';
    await assert.rejects(
      standardWallet.sendTransaction({ to: recipient, value: 1n }),
      /transient estimate failure/i,
    );
    await standardWallet.sendTransaction({ to: recipient, value: 1n });
    assert.equal(rpc.submittedAaTxs.length, 1);
    assert.equal(rpc.submittedAaTxs[0]!.authMode, AaAuthMode.BootstrapPq);
    assert.equal(rpc.submittedAaTxs[0]!.nonce, 0n);
  });

  it('requires positional slots when opening an account and allows key rotation later', () => {
    const s1 = createMlDsa65Signer({
      seed: '0x1111111111111111111111111111111111111111111111111111111111111111',
    });
    const s2 = createMlDsa65Signer({
      seed: '0x2222222222222222222222222222222222222222222222222222222222222222',
    });
    assert.throws(() => pqAccount({ signer: s1, slot: 2 }), /positional slots/i);
    assert.throws(
      () =>
        pqAccount({
          signers: [
            { slot: 1, signer: s1 },
            { slot: 3, signer: s2 },
          ],
        }),
      /positional slots/i,
    );
    const orig = pqAccount({ signer: s1 });
    // A registered address can keep its original opening after a rotation.
    const rotated = pqAccount({
      address: orig.address,
      bootstrapSpec: orig.commonware.bootstrapSpec,
      signer: s2,
      slot: 1,
    });
    assert.equal(rotated.address, orig.address);
  });

  it("releases a failed send's nonce before preparing the next one", async () => {
    const recipient = '0x000000000000000000000000000000000000dEaD';
    const rpcGap = createMockCommonwareRpc();
    let failSecondEstimate = false;
    let estimateCount = 0;
    const gapTransport = custom(
      {
        async request(args) {
          if (args.method === 'eth_estimateGas') {
            estimateCount += 1;
            if (failSecondEstimate && estimateCount === 2) {
              throw new Error('pre-broadcast estimate revert');
            }
          }
          return rpcGap.request(args);
        },
      },
      { retryCount: 0 },
    );
    const gapClient = createCommonwareClient({
      seed: '0xabababababababababababababababababababababababababababababababab',
      transport: gapTransport,
    });
    await gapClient.sendTransaction({ to: recipient, value: 1n }); // nonce 0 (BootstrapPq)
    failSecondEstimate = true;
    const [r1, r2] = await Promise.allSettled([
      gapClient.sendTransaction({ to: recipient, value: 2n }),
      gapClient.sendTransaction({ to: recipient, value: 3n }),
    ]);
    assert.equal(r1.status, 'rejected');
    assert.equal(r2.status, 'fulfilled');
    assert.deepEqual(
      rpcGap.submittedAaTxs.map((t) => t.nonce),
      [0n, 1n],
    );
  });

  it('releases a rejected nonce and keeps it after an ambiguous disconnect', async () => {
    const recipient = '0x000000000000000000000000000000000000dEaD';
    const rpc3 = createMockCommonwareRpc();
    let rejectRpcOnce = false;
    let dropNextBroadcastResponse = false;
    const ambigTransport = custom(
      {
        async request(args) {
          if (args.method === 'eth_sendRawTransaction' && rejectRpcOnce) {
            rejectRpcOnce = false;
            const err = Object.assign(new Error('insufficient funds for gas * price + value'), {
              code: -32000,
            });
            throw err;
          }
          if (args.method === 'eth_sendRawTransaction' && dropNextBroadcastResponse) {
            dropNextBroadcastResponse = false;
            await rpc3.request(args);
            throw new Error('socket hang up after acceptance');
          }
          return rpc3.request(args);
        },
      },
      { retryCount: 0 },
    );
    const ambigClient = createCommonwareClient({
      seed: '0x8888888888888888888888888888888888888888888888888888888888888888',
      transport: ambigTransport,
    });

    rejectRpcOnce = true;
    await assert.rejects(
      ambigClient.sendTransaction({ to: recipient, value: 1n }),
      /insufficient funds/i,
    );
    await ambigClient.sendTransaction({ to: recipient, value: 1n }); // BootstrapPq nonce 0

    rejectRpcOnce = true;
    await assert.rejects(
      ambigClient.sendTransaction({ to: recipient, value: 2n }),
      /insufficient funds/i,
    );
    dropNextBroadcastResponse = true;
    await assert.rejects(
      ambigClient.sendTransaction({ to: recipient, value: 2n }),
      /socket hang up/i,
    );
    // The server accepted nonce 1 before the connection failed.
    await ambigClient.sendTransaction({ to: recipient, value: 3n });
    assert.deepEqual(
      rpc3.submittedAaTxs.map((t) => t.nonce),
      [0n, 1n, 2n],
    );
  });
});
