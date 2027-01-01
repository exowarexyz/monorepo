import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  bytesToHex,
  fromRlp,
  getAddress,
  keccak256,
  size,
  slice,
  toRlp,
  zeroHash,
  type Address,
  type Hex,
} from 'viem';
import golden from './fixtures/rust-golden-vectors.json' with { type: 'json' };
import payments from './fixtures/wots.json' with { type: 'json' };
import {
  AaAuthMode,
  EIP7825_MAX_TX_GAS_LIMIT,
  KeyType,
  TxAuthRole,
  computeAaGasLimit,
  computeAaSigningDigest,
  computeBaseIntrinsicAndFloorGas,
  computeEip1271Digest,
  computeKeyId,
  computePopDigest,
  computePqAddress,
  computeWitnessDataGas,
  createMlDsa44Signer,
  createMlDsa65Signer,
  createMlDsa87Signer,
  createSlhDsaShake128sSigner,
  decodeBootstrapSpec,
  encodeBootstrapSpec,
  encodeEip1271Witnesses,
  encodeKeyBlob,
  parseAaTransaction,
  serializeAaTransaction,
  slotAccountMeta,
  slotNonce2d,
  verifyCommonwareSignature,
  type BootstrapSpec,
  type TxAaNative,
} from '@exowarexyz/evm';

describe('Rust <-> TypeScript golden vector parity', () => {
  it('derives identical ML-DSA-44/65/87 public keys from 32-byte seeds', () => {
    const ml44 = createMlDsa44Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });
    const ml65_1 = createMlDsa65Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });
    const ml65_2 = createMlDsa65Signer({ seed: golden.seeds.mlDsa2 as Hex, deterministic: true });
    const ml87 = createMlDsa87Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });

    assert.equal(ml44.publicKey, golden.publicKeys.mlDsa44_1);
    assert.equal(ml65_1.publicKey, golden.publicKeys.mlDsa65_1);
    assert.equal(ml65_2.publicKey, golden.publicKeys.mlDsa65_2);
    assert.equal(ml87.publicKey, golden.publicKeys.mlDsa87_1);
  });

  it('matches Rust key blob encoding, key_id, BootstrapSpec RLP, and counterfactual addresses', () => {
    const blob = encodeKeyBlob(KeyType.MlDsa65, golden.publicKeys.mlDsa65_1 as Hex);
    assert.equal(blob, golden.keyBlob.mlDsa65_1);
    assert.equal(
      computeKeyId(KeyType.MlDsa65, golden.publicKeys.mlDsa65_1 as Hex),
      golden.keyBlob.mlDsa65_1_id,
    );

    const specSingle: BootstrapSpec = {
      salt: golden.bootstrap.singleSalt as Hex,
      threshold: 1,
      keys: [
        {
          keyType: KeyType.MlDsa65,
          pubkey: golden.publicKeys.mlDsa65_1 as Hex,
          weight: 1,
        },
      ],
    };
    const rlp = encodeBootstrapSpec(specSingle);
    assert.equal(rlp, golden.bootstrap.singleRlp);
    assert.deepEqual(decodeBootstrapSpec(rlp), specSingle);
    assert.equal(
      computePqAddress(specSingle).toLowerCase(),
      golden.bootstrap.singleAddress.toLowerCase(),
    );

    const specMultisig: BootstrapSpec = {
      salt: '0xbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
      threshold: 2,
      keys: [
        { keyType: KeyType.MlDsa65, pubkey: golden.publicKeys.mlDsa65_1 as Hex, weight: 1 },
        { keyType: KeyType.MlDsa65, pubkey: golden.publicKeys.mlDsa65_2 as Hex, weight: 1 },
      ],
    };
    assert.equal(
      computePqAddress(specMultisig).toLowerCase(),
      golden.bootstrap.multisigAddress.toLowerCase(),
    );
  });

  it('matches Rust encoding of algorithm zero in a populated key entry', () => {
    const { keyId, publicKey, salt, singleAddress, singleRlp } = golden.zeroKey;
    const spec: BootstrapSpec = {
      salt: salt as Hex,
      threshold: 1,
      keys: [{ keyType: KeyType.FnDsa512Draft, pubkey: publicKey as Hex, weight: 1 }],
    };

    assert.equal(KeyType.FnDsa512Draft, 0);
    assert.equal(encodeKeyBlob(KeyType.FnDsa512Draft, publicKey as Hex), `0xefaa0100${publicKey.slice(2)}`);
    assert.equal(computeKeyId(KeyType.FnDsa512Draft, publicKey as Hex), keyId);
    assert.deepEqual(fromRlp(singleRlp as Hex), [salt, '0x01', [['0x', publicKey, '0x01']]]);
    assert.deepEqual(decodeBootstrapSpec(singleRlp as Hex), spec);
    assert.equal(encodeBootstrapSpec(spec), singleRlp);
    assert.equal(computePqAddress(spec).toLowerCase(), singleAddress.toLowerCase());
    assert.throws(() => decodeBootstrapSpec(toRlp([salt as Hex, '0x01', []])), /key count/i);
  });

  it('matches Rust PoP digest, EIP-1271 digest, storage slots, and deterministic signatures bit-for-bit', async () => {
    const ml65 = createMlDsa65Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });

    const popDig = computePopDigest({
      chainId: golden.chainId,
      account: golden.pop.account as Address,
      keyId: golden.keyBlob.mlDsa65_1_id as Hex,
      role: TxAuthRole.FullAccess,
      weight: golden.pop.weight,
    });
    assert.equal(popDig, golden.pop.digest);
    const popSig = await ml65.sign(popDig);
    assert.equal(popSig, golden.pop.mlDsa65Sig);
    assert.equal(verifyCommonwareSignature(KeyType.MlDsa65, ml65.publicKey, popDig, popSig), true);

    const eip1271Dig = computeEip1271Digest({
      chainId: golden.chainId,
      account: golden.eip1271.account as Address,
      appHash: golden.eip1271.appHash as Hex,
    });
    assert.equal(eip1271Dig, golden.eip1271.digest);
    assert.equal(await ml65.sign(eip1271Dig), golden.eip1271.mlDsa65Sig);

    assert.equal(
      slotAccountMeta(golden.bootstrap.singleAddress as Address),
      golden.slots.accountMeta,
    );
    assert.equal(
      slotNonce2d(golden.bootstrap.singleAddress as Address, 3),
      golden.slots.nonce2dSlot3,
    );
  });

  it('matches Rust 0x7a BootstrapPq, Multisig CREATE, and 2D Session tx bytes and hashes bit-for-bit', async () => {
    const ml65_1 = createMlDsa65Signer({ seed: golden.seeds.mlDsa1 as Hex, deterministic: true });
    const ml65_2 = createMlDsa65Signer({ seed: golden.seeds.mlDsa2 as Hex, deterministic: true });
    const recipient: Address = '0x000000000000000000000000000000000000dEaD';

    // BootstrapPq with access list
    const bootstrapBase: Omit<TxAaNative, 'signers'> = {
      chainId: golden.chainId,
      sender: getAddress(golden.bootstrap.singleAddress as Address),
      authMode: AaAuthMode.BootstrapPq,
      nonceKey: 0,
      nonce: 0n,
      maxPriorityFeePerGas: 1_500_000_000n,
      maxFeePerGas: 30_000_000_000n,
      gasLimit: 900_000n,
      to: recipient,
      value: 1_000_000_000_000_000_000n,
      data: '0xdeadbeef',
      accessList: [
        {
          address: recipient,
          storageKeys: ['0x0000000000000000000000000000000000000000000000000000000000000001'],
        },
      ],
      accessMode: 0,
      bootstrapSpec: golden.bootstrap.singleRlp as Hex,
    };
    const bootstrapDigest = computeAaSigningDigest({ ...bootstrapBase, signerSlots: [1] });
    assert.equal(bootstrapDigest, golden.transactions.bootstrapPq.signingDigest);
    const bootstrapSig = await ml65_1.sign(bootstrapDigest);
    const bootstrapTx: TxAaNative = {
      ...bootstrapBase,
      signers: [{ keySlot: 1, signature: bootstrapSig }],
    };
    const bootstrapRaw = serializeAaTransaction(bootstrapTx);
    assert.equal(bootstrapRaw, golden.transactions.bootstrapPq.raw2718);
    assert.equal(keccak256(bootstrapRaw), golden.transactions.bootstrapPq.txHash);
    assert.deepEqual(parseAaTransaction(bootstrapRaw), bootstrapTx);

    const wgas = computeWitnessDataGas(bootstrapTx.bootstrapSpec, bootstrapTx.signers);
    assert.equal(wgas.standardGas, BigInt(golden.transactions.bootstrapPq.witnessStandardGas));
    assert.equal(wgas.floorExtraGas, BigInt(golden.transactions.bootstrapPq.witnessFloorExtraGas));

    // Registered 2-of-2 multisig CREATE
    const multisigBase: Omit<TxAaNative, 'signers'> = {
      chainId: golden.chainId,
      sender: getAddress(golden.bootstrap.multisigAddress as Address),
      authMode: AaAuthMode.Registered,
      nonceKey: 0,
      nonce: 7n,
      maxPriorityFeePerGas: 2_000_000_000n,
      maxFeePerGas: 40_000_000_000n,
      gasLimit: 1_200_000n,
      to: null,
      value: 0n,
      data: '0x60006000f3',
      accessList: [],
      accessMode: 0,
      bootstrapSpec: '0x',
    };
    const multisigDigest = computeAaSigningDigest({ ...multisigBase, signerSlots: [1, 2] });
    assert.equal(multisigDigest, golden.transactions.multisigCreate.signingDigest);
    const sig1 = await ml65_1.sign(multisigDigest);
    const sig2 = await ml65_2.sign(multisigDigest);
    const multisigTx: TxAaNative = {
      ...multisigBase,
      signers: [
        { keySlot: 1, signature: sig1 },
        { keySlot: 2, signature: sig2 },
      ],
    };
    const multisigRaw = serializeAaTransaction(multisigTx);
    assert.equal(multisigRaw, golden.transactions.multisigCreate.raw2718);
    assert.equal(keccak256(multisigRaw), golden.transactions.multisigCreate.txHash);
    assert.deepEqual(parseAaTransaction(multisigRaw), multisigTx);

    const mwgas = computeWitnessDataGas('0x', multisigTx.signers);
    assert.equal(mwgas.standardGas, BigInt(golden.transactions.multisigCreate.witnessStandardGas));
    assert.equal(
      mwgas.floorExtraGas,
      BigInt(golden.transactions.multisigCreate.witnessFloorExtraGas),
    );

    // Registered 2D session key tx
    const sessionBase: Omit<TxAaNative, 'signers'> = {
      chainId: golden.chainId,
      sender: getAddress(golden.bootstrap.singleAddress as Address),
      authMode: AaAuthMode.Registered,
      nonceKey: 3,
      nonce: 42n,
      maxPriorityFeePerGas: 1_000_000_000n,
      maxFeePerGas: 25_000_000_000n,
      gasLimit: 500_000n,
      to: recipient,
      value: 0n,
      data: '0x12345678002a',
      accessList: [],
      accessMode: 0,
      bootstrapSpec: '0x',
    };
    const sessionDigest = computeAaSigningDigest({ ...sessionBase, signerSlots: [3] });
    assert.equal(sessionDigest, golden.transactions.session2d.signingDigest);
    const sessionSig = await ml65_2.sign(sessionDigest);
    const sessionTx: TxAaNative = {
      ...sessionBase,
      signers: [{ keySlot: 3, signature: sessionSig }],
    };
    const sessionRaw = serializeAaTransaction(sessionTx);
    assert.equal(sessionRaw, golden.transactions.session2d.raw2718);
    assert.equal(keccak256(sessionRaw), golden.transactions.session2d.txHash);
    assert.deepEqual(parseAaTransaction(sessionRaw), sessionTx);
  });

  it('supports hedged FIPS 204 ML-DSA-65 signing by default and rejects malformed codecs/gas overflow', async () => {
    const hedged = createMlDsa65Signer({ seed: golden.seeds.mlDsa1 as Hex });
    const digest = golden.pop.digest as Hex;
    const sigA = await hedged.sign(digest);
    const sigB = await hedged.sign(digest);
    assert.notEqual(sigA, sigB);
    assert.equal(verifyCommonwareSignature(KeyType.MlDsa65, hedged.publicKey, digest, sigA), true);
    assert.equal(verifyCommonwareSignature(KeyType.MlDsa65, hedged.publicKey, digest, sigB), true);

    // Trailing bytes rejected
    assert.throws(
      () => parseAaTransaction(`${golden.transactions.session2d.raw2718}00` as Hex),
      /trailing/i,
    );

    // EIP-1271 single & multi-signer witness encoding
    const singleEnc = encodeEip1271Witnesses([{ keySlot: 1, signature: '0xaabb' }]);
    assert.equal(singleEnc, '0x0001aabb');
    const multiEnc = encodeEip1271Witnesses([
      { keySlot: 2, signature: '0xccdd' },
      { keySlot: 1, signature: '0xaabb' },
    ]);
    assert.equal(multiEnc, '0x00000200010002aabb00020002ccdd');

    assert.throws(() => encodeEip1271Witnesses([{ keySlot: 0, signature: '0xaabb' }]), /slot/i);

    // The floor covers zero bytes, the RLP access list and the complete witness list.
    const accessList = [{ address: golden.bootstrap.singleAddress as Address, storageKeys: [zeroHash] }];
    assert.equal(
      computeBaseIntrinsicAndFloorGas('0x00ff', false, accessList).floorGas,
      21_000n + 64n * (2n + 58n),
    );

    const spec: BootstrapSpec = decodeBootstrapSpec(golden.bootstrap.singleRlp as Hex);
    const bootstrapGas = computeAaGasLimit({
      executionGas: 21_000n,
      data: '0x',
      isCreate: false,
      authMode: AaAuthMode.BootstrapPq,
      signers: [{ keyType: KeyType.MlDsa65 }],
      bootstrapSpecRlp: golden.bootstrap.singleRlp as Hex,
      bootstrapSpec: spec,
    });

    assert.ok(bootstrapGas > 590_000n);
    assert.ok(bootstrapGas < EIP7825_MAX_TX_GAS_LIMIT);

    const regGas = computeAaGasLimit({
      executionGas: 21_000n,
      data: '0x',
      isCreate: false,
      authMode: AaAuthMode.Registered,
      signers: [{ slot: 1, keyType: KeyType.MlDsa65 }],
    });
    assert.equal(regGas, 21_000n + 3_319n * 64n);
  });
});

it('matches the Rust SLH-DSA-SHAKE-128s signer', async () => {
  const signer = createSlhDsaShake128sSigner({
    seed: Uint8Array.from({ length: 48 }, (_, i) => i),
    deterministic: true,
  });
  const digest = bytesToHex(new Uint8Array(32).fill(42));
  const signature = await signer.sign(digest);
  assert.equal(signer.keyType, KeyType.SlhDsaShake128s);
  assert.equal(
    signer.publicKey,
    '0x202122232425262728292a2b2c2d2e2f89fd81fdbb5b94129b14761bdc6bf682',
  );
  assert.equal(
    keccak256(signature),
    '0xac640bddfbb35ecd9a9f296a633f4c03a98b25855d1ee3a447c94907973b530f',
  );
  assert.equal(size(signature), signer.maxSignatureLength);
  assert.ok(verifyCommonwareSignature(signer.keyType, signer.publicKey, digest, signature));
  assert.ok(!verifyCommonwareSignature(signer.keyType, signer.publicKey, zeroHash, signature));
  assert.ok(
    !verifyCommonwareSignature(signer.keyType, signer.publicKey, digest, slice(signature, 0, -1)),
  );
  assert.throws(() => createSlhDsaShake128sSigner({ seed: new Uint8Array(32) }), /48-byte/);
});

it("preserves the Rust wallet's WOTS+C opening and next payment byte for byte", () => {
  for (const [index, vector] of payments.entries()) {
    const tx = parseAaTransaction(vector.raw as Hex);
    const opening = index === 0;
    assert.equal(tx.authMode, opening ? AaAuthMode.BootstrapPq : AaAuthMode.Registered);
    assert.equal(tx.nonceKey, 0);
    assert.equal(tx.nonce, BigInt(index));
    assert.equal(tx.signers[0]!.keySlot, 1);
    assert.equal(size(tx.signers[0]!.signature), 264);
    assert.equal(computeAaSigningDigest(tx), vector.digest);
    assert.equal(serializeAaTransaction(tx), vector.raw);
    assert.equal(keccak256(vector.raw as Hex), vector.hash);

    // The opening allocates seven words and a 36-byte key blob.
    const params = {
      executionGas: 21_000n,
      data: tx.data,
      isCreate: false,
      authMode: tx.authMode,
      signers: [{ keyType: KeyType.WotsC, slot: 1 }],
      bootstrapSpecRlp: tx.bootstrapSpec,
      bootstrapSpec: opening ? decodeBootstrapSpec(tx.bootstrapSpec) : undefined,
    };
    const base = computeAaGasLimit(params);
    const priced = computeAaGasLimit({ ...params, stateGasPerByte: 1_530 });
    assert.equal(priced - base, opening ? (7n * 64n + 36n) * 1_530n : 0n);
    assert.ok(priced <= tx.gasLimit);
    assert.throws(
      () => serializeAaTransaction({ ...tx, authMode: 3 } as unknown as TxAaNative),
      /Unsupported authMode/,
    );
    if (opening) {
      assert.equal(size(params.bootstrapSpec!.keys[0]!.pubkey), 32);
      const truncated = slice(tx.signers[0]!.signature, 0, -1);
      assert.throws(
        () => serializeAaTransaction({ ...tx, signers: [{ keySlot: 1, signature: truncated }] }),
        /WOTS/,
      );
      assert.throws(
        () =>
          serializeAaTransaction({
            ...tx,
            signers: parseAaTransaction(payments[1]!.raw as Hex).signers,
          }),
        /WOTS/,
      );
    } else {
      // Another owner can advance the nonce without consuming this signing key.
      const later = { ...tx, nonce: 5n };
      assert.deepEqual(parseAaTransaction(serializeAaTransaction(later)), later);
    }
  }
});
