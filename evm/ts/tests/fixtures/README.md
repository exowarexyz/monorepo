# Commonware transaction vectors

`rust-golden-vectors.json` comes from the
[Rust encoding test](https://github.com/commonwarexyz/monorepo/blob/dca34b244c9da5e18230f2e01d389400c930e112/examples/evm/rules/tests/viem_golden_vectors.rs).
The [SLH-DSA test](https://github.com/commonwarexyz/monorepo/blob/dca34b244c9da5e18230f2e01d389400c930e112/examples/evm/rules/src/aa/crypto.rs#L636-L660)
supplies the public key and signature hash in `golden.test.ts`.

`wots.json` contains the first two payments signed by the
[Rust wallet](https://github.com/commonwarexyz/monorepo/blob/2150c5a4aa315d71cd55491b5ea1e01d3a8c3310/evm/rules/src/aa/wots/wallet.rs)
in slot 1 at positions zero and one. The test uses `Wallet::native` with 32 bytes of `0x59`
and chain ID 42161. Both payments send 17 wei to 20 bytes of `0x77` with
empty calldata and access list, a 1 wei priority fee
and a 1000000001 wei fee cap. Gas limits are 1500000 for the first call
and 500000 for the second. Each vector records `encode_2718()`, its
Keccak-256 hash and `signing_digest()`. Only nonce zero carries the opening.
