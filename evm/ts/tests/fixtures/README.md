# Commonware transaction vectors

`rust-golden-vectors.json` records outputs from the Rust
`commonware-evm-rules` account functions on chain 13370. The ML-DSA
seeds are 32 copies of `0x11` and `0x22`. The single-key and two-of-two
openings use salts of 32 copies of `0xaa` and `0xbb`, respectively.
The vectors cover the key blob, opening address, proof of possession,
application signatures, storage words and signed transaction encodings.

`zeroKey` uses `PrivateKey::<FnDsa512>::from_seed(7)`, weight and threshold
one, and 32 copies of `0xcc` as the salt. Algorithm byte zero is a valid
FN-DSA-512 key. Its first signing slot is one.

The Rust test `slh_dsa_shake_128s_known_answer` in
`evm/rules/src/aa/crypto.rs` supplies the public key and signature hash
in `golden.test.ts`. It uses seed bytes 0 through 47 and a digest of 32
copies of `0x2a`.

`wots.json` records the first two payments from the Rust
`Wallet::native` in `evm/rules/src/aa/wots/wallet.rs`, signed in slot one at
positions zero and one. The wallet uses 32 copies of `0x59` and chain 42161.
Both payments send 17 wei to 20 copies of `0x77` with empty calldata and
access list, a 1 wei priority fee and a 1000000001 wei fee cap. Gas limits
are 1500000 for the opening and 500000 for the second payment. Each vector
records `encode_2718()`, its Keccak-256 hash and `signing_digest()`.
