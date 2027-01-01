# EVM storage layout

Readers and writers sharing a prefix must agree on the row layout. If the layout
changes incompatibly, write the history again under a fresh prefix.

All keys live under the caller's `StoreKeyPrefix` and begin with a single-byte
family tag. `META` is written once. Every other row belongs to one block, except `CODE`:

| Tag | Family | Key layout (big-endian integers) | Value |
| --- | --- | --- | --- |
| `0x00` | `META` | `0x00 \|\| "chain"` | `chain_id (8) \|\| genesis_fingerprint (32)` |
| `0x01` | `HEAD` | `0x01 \|\| kind (1) \|\| height (8)` | `block_hash (32)` (publication marker). The only kind is `0x01`, final and executed |
| `0x02` | `HEADER` | `0x02 \|\| height (8)` | Header, with the block's hash, size, and transaction count |
| `0x03` | `BLOCK_HASH` | `0x03 \|\| block_hash (32) \|\| height (8)` | Empty |
| `0x04` | `TX` | `0x04 \|\| tx_hash (32) \|\| height (8)` | `tx_index (varint) \|\| extension` |
| `0x05` | `TXS` | `0x05 \|\| height (8) \|\| first_tx_index (4)` | Chunk of transactions with their senders |
| `0x06` | `ITEM` | `0x06 \|\| kind (1) \|\| height (8) \|\| part (2)` | List that belongs to the block. Kind `0x01` is its transaction hashes, kind `0x02` its withdrawals. `part` is `0` |
| `0x07` | `EXEC` | `0x07 \|\| height (8)` | Gas and fee totals, then the tip and gas of each transaction |
| `0x08` | `RECEIPTS` | `0x08 \|\| height (8) \|\| first_tx_index (4)` | Chunk of receipts |
| `0x09` | `LOG_ADDRESS` | `0x09 \|\| address (20) \|\| height (8) \|\| first_log_index (4)` | Chunk of the contract's logs in the block |
| `0x0a` | `LOG_TOPIC` | `0x0a \|\| position (1) \|\| topic (32) \|\| height (8)` | Where the block's logs with the topic at the position are in `LOG_ADDRESS` |
| `0x0b` | `ACCOUNT` | `0x0b \|\| address (20) \|\| height (8)` | Account state (below), or empty deletion tombstone |
| `0x0c` | `STORAGE` | `0x0c \|\| address (20) \|\| slot (32) \|\| height (8)` | Minimal big-endian value (empty = zero) |
| `0x0d` | `ACCOUNT_CLEAR` | `0x0d \|\| address (20) \|\| height (8)` | Empty (`<= height`) or `0x01` (`< height`, same-block recreation) |
| `0x0e` | `CODE` | `0x0e \|\| code_hash (32)` | Raw contract bytecode |

Logs, transactions, and receipts are numbered from `0` in their block, and rows
list them in that order. `position` is `0` to `3`. Every block has one `HEAD`, `HEADER`,
`BLOCK_HASH`, and `EXEC` row. It has a `TX` row for each transaction, a `LOG_ADDRESS` row
for each contract that emitted a log, or several, and a `LOG_TOPIC` row for each topic at
each position. A block without transactions has no `TXS` and no `RECEIPTS` row. State rows
are written for what the block changed. The genesis hash in `META` is the one of the
`ChainIdentity`, which need not be the hash of block 0.

The values are encoded as follows. A number after a field is its width in bytes. `time` is the
block's timestamp as a big-endian `u64`, and so is the chain id in `META`. Every other number
without a width is a varint: seven bits a byte from the low end, with the top bit set on all
bytes but the last, and as short as possible. Counts, lengths, and the indexes of transactions
and logs fit 32 bits. Tips, effective gas prices, the blob base fee, and blob gas prices fit
128. The rest fit 64, among them the base fee, the block size, and the numbers of a withdrawal.
A status and the byte that says whether a tip counts are `0` or `1`. Bit 0 of a flags byte is
its lowest. A list is its count, then its entries. Nothing follows the last field.

```text
HEADER            block hash 32 | time 8 | block size | tx count
                  header length | header RLP
TX                tx index | extension, to the end of the value
TXS               list of (sender 20 | tx length | raw tx)
ITEM hashes       list of (tx hash 32). No row without transactions
ITEM withdrawals  list of (index | validator index | address 20 | amount)
                  No row if the header has no withdrawals root
EXEC              gas used | gas limit | base fee
                  blob gas used | blob gas limit | blob base fee
                  list of (tip | gas used | counts for tip suggestions 1)
RECEIPTS          block hash 32 | time 8 | first log index | gas used before the row
                  list of receipts
LOG_ADDRESS       block hash 32 | time 8
                  list of (log index | tx index | tx hash 32
                           | list of topics 32 | data length | data)
LOG_TOPIC         list of (address 20 | first log index of a LOG_ADDRESS row
                           | list of log indexes, as differences)

one receipt       flags 1: bit 0 = state root, bit 1 = created, bit 2 = zero bloom,
                           bit 3 = blob
                  type 1 | status 1, or state root 32 | cumulative gas
                  tx hash 32 | from 20 | to 20, or the created contract
                  effective gas price | blob gas used and price, only with bit 3
                  list of (address 20 | list of topics 32 | data length | data)
                  extension length | extension

live account      flags 1: bit 0 = has code
                  nonce | balance length | balance, big-endian without leading zeros
                  code hash 32, only if the account has code
                  extension length | extension
```

Bits of a flag byte that are not listed are `0`. The block hash is the Keccak-256 hash of the
header RLP. The block size is that of the whole block in RLP, with an empty list of uncles. The
raw transaction is the EIP-2718 encoding found in the block, and its hash is the Keccak-256 hash
of that. The type of a receipt is that of its transaction, which is `0` for a legacy one. A
status of `1` is success. The created contract is the one that the sender and its nonce give,
also if the creation failed. The first log index of a `RECEIPTS` row is the number of logs in
the receipts before it, and the gas used before the row is the cumulative gas of the receipt
before it. In `EXEC`, a tip is the effective gas price above the base fee, gas is that of the
transaction alone, and a tip counts unless the fee cap is zero. The base fee and the blob gas
used are `0` if the header has none. The blob gas limit and the blob base fee are what the
chain's rules give for the block. The `TX`, receipt, and account extensions are empty, and
readers ignore what is in them. Receipt blooms are not stored. They are computed from the
logs, unless the zero-bloom flag is set. That flag says that the receipt has logs, but its
bloom is all zero. The blob flag says that the transaction carries blobs, whatever its type.

The state at a block is in the newest row of each key at or below it. An account is its newest
`ACCOUNT` row, and does not exist if that row is empty or there is none. A slot is its newest
`STORAGE` row, and zero if there is none. It is also zero if the newest `ACCOUNT_CLEAR` row of
its address is of a later block than that row, or of the same block and empty.

`TXS` and `RECEIPTS` split a block, and `LOG_ADDRESS` splits the logs of one contract in a
block, by the same rule. A row takes whole entries until the next one would bring their
encoded size over the target, which is 8 KiB for `TXS` and `RECEIPTS` and 4 KiB for
`LOG_ADDRESS`. Only entries count, not the key, the entry count, or the fields before the
list. An entry over the target gets a row of its own. `TXS` and `RECEIPTS` need not split at
the same transactions.

A `LOG_TOPIC` row lists a log once for each topic that the log has at the position. It has one
group for each `LOG_ADDRESS` row with a log that it lists, in order of the bytes of the address
and then of the first log index, which with the block is the rest of that row's key. The first
log index in a group is stored as the difference to the first one of that `LOG_ADDRESS` row,
and each later one as the difference to the one before it. For example, a topic at position 0
in logs 300, 301, and 505 of a contract, whose row starts at log 300, and in log 507, which is
second in the row after it:

```text
address | 300 | 3 logs: 0, 1, 204
address | 506 | 1 log: 1
```

Readers skip extensions, unknown row tags, other `HEAD` and `ITEM` kinds and `ITEM` parts
other than `0`. The reserved values are `HEAD` kinds `0x00` and `0x02` to `0x04`, `ITEM`
kinds from `0x03`, and tags `0x10` and `0x20` to `0x2f`. Readers reject rows with an
unknown flag bit or transaction type.
