# exoware-evm

`exoware-evm` stores finalized EVM blocks, receipts, logs, and versioned account
and storage state in Exoware Store, and serves standard Ethereum JSON-RPC over
HTTP and WebSocket. A chain can stage EVM rows alongside its existing Exoware
writes (such as SQL tables or QMDB ranges) and scale read-only RPC replicas
horizontally without adding consensus peers. For supported methods, Foundry,
viem, ethers, and alloy clients only need to point at the endpoint.

```text
exoware-evm
├── Writer      Stage deterministic EVM rows into a caller-owned StoreWriteBatch
├── Reader      Query blocks, txs, receipts, logs, and versioned state at a block
├── Execution   Run calls, estimate gas, build access lists, and replay traces
└── Server      Serve Ethereum JSON-RPC over HTTP and WebSocket (+ evm-rpc CLI)
```

## Getting started

The Rust examples below use these crates.

```sh
cargo add exoware-evm exoware-sdk
cargo add alloy-primitives@1 alloy-eips@2 alloy-rpc-types-eth@2 axum@0.8 tokio@1
```

To try a live Ethereum JSON-RPC server immediately against an in-process
[simulator](../../examples/simulator/README.md):

```sh
cargo run -p exoware-evm --example local_rpc -- --port 8545
```

Then query it with Foundry `cast` (or any Ethereum JSON-RPC client):

```sh
cast chain-id --rpc-url http://127.0.0.1:8545
cast block-number --rpc-url http://127.0.0.1:8545
cast call 0x1000000000000000000000000000000000000001 0x02 --rpc-url http://127.0.0.1:8545
cast rpc debug_traceBlockByNumber 0x1 '{"tracer":"callTracer"}' --rpc-url http://127.0.0.1:8545
cast rpc trace_block 0x1 --rpc-url http://127.0.0.1:8545
```

## Architecture

### Writer

`Writer` follows a composable batching pattern: it encodes deterministic EVM
rows into a caller-owned `exoware_sdk::StoreWriteBatch` and never commits on its
own. The application owns batching, retries, commit ordering, and any co-staged
application rows (such as SQL metadata or QMDB proofs under disjoint
`StoreKeyPrefix` namespaces).

```rust,no_run
use exoware_evm::{ChainIdentity, GenesisAccount, PreparedBlock, Writer};
use exoware_sdk::{StoreClient, StoreKeyPrefix, StoreWriteBatch};
use std::{collections::BTreeMap, num::NonZeroUsize};

async fn publish_blocks(
    client: &StoreClient,
    chain: ChainIdentity,
    alloc: &BTreeMap<alloy_primitives::Address, GenesisAccount>,
    genesis_block: &PreparedBlock,
    block: &PreparedBlock,
) -> Result<(), Box<dyn std::error::Error>> {
    let evm_space = client.prefixed(StoreKeyPrefix::new(b"evm/".to_vec())?);

    // 1. Chain marker, genesis allocation, and block 0. After a restart, resume the chain
    //    with `Writer::open(evm_space, chain).await?` instead.
    let mut genesis_batch = StoreWriteBatch::new();
    let writer = Writer::create(evm_space, chain, &mut genesis_batch).await?;
    writer.stage_genesis(alloc, &mut genesis_batch)?;
    writer.stage_block_atomic(genesis_block, &mut genesis_batch)?;
    genesis_batch.commit(client).await?;

    // 2. For large blocks spanning multiple Store writes, stage data and split into chunks...
    //    A transaction or receipt over 8 KiB, or a log over 4 KiB, is a row of its own, of up
    //    to 32 MiB, and `split` fails on a row over `max_bytes`.
    let mut data_batch = StoreWriteBatch::new();
    writer.stage_block(block, &mut data_batch)?;
    let max_entries = NonZeroUsize::new(10_000).unwrap();
    let max_bytes = NonZeroUsize::new(16 * 1024 * 1024).unwrap();
    for chunk in data_batch.split(max_entries, max_bytes)? {
        chunk.commit(client).await?;
    }

    // ...and advance the `HEAD` publication marker only after all data
    // through this height has committed.
    let mut pub_batch = StoreWriteBatch::new();
    writer.stage_head(block.number(), block.hash(), &mut pub_batch)?;
    pub_batch.commit(client).await?;

    // When a block fits in one atomic Store write, stage both together:
    // writer.stage_block_atomic(block, &mut batch)?;
    Ok(())
}
```

`Writer::create` and `Writer::open` read the Store's chain marker first, so a
writer never adds rows to a prefix that holds another chain or format version:

```text
marker found        Writer::create             Writer::open
none                stages the marker          WriteError::Uninitialized
same chain          resumes                    resumes
other chain         ReadError::ChainMismatch   ReadError::ChainMismatch
other version       ReadError::VersionMismatch ReadError::VersionMismatch
```

A `ReadError`, including a failed read of the marker, arrives inside
`WriteError::Read`. Commit the batch given to `Writer::create` before, or
together with, any other row. The check is a read, not a lock, and a lagging
Store replica can miss a marker committed moments ago, so do not start two
chains under one prefix at about the same time.

The state must be complete from the start. A value without a row reads as zero, as empty
code, or as an account that does not exist, and nothing tells it from one that was never
loaded. So a call that needs a missing value returns a wrong result, without an error. There
are two ways to start:

- **Genesis:** pass the whole genesis allocation to `Writer::stage_genesis`, and write every
  block.
- **Snapshot:** pass the whole state after some block `S` instead, and write every block from
  `S + 1`. Queries for earlier blocks are [refused](#the-first-available-block).

Blocks reach the writer as a `PreparedBlock`, which only a validating
constructor can build. `PreparedBlock::ethereum(&block, &diff, &rules)` takes a
`BlockRecord`, the `StateDiff` it caused, and the chain's `ExecutionRules`, and
checks that:

- the header hashes to `BlockRecord::hash`
- there is one sender and one receipt per transaction, and the receipt has its type
- each receipt bloom is all zero or exactly that of its logs
- the withdrawals match the header's withdrawals root, and are empty without one
- every transaction is a standard mined EIP-2718 envelope with no trailing bytes
  and no pooled EIP-4844 sidecar
- every `CodeDiff::hash` is the Keccak-256 hash of its code
- no transaction is in the block twice, and the diff has one entry for an account and one for
  a slot, so that no key is written twice with different values
- the diff of block 0 is empty, because the state of block 0 is the allocation that
  `Writer::stage_genesis` writes
- every row fits the Store's 32 MiB value limit

Transactions and receipts are not compared with their roots in the header.
Staging a prepared block checks nothing again. The `StateDiff` is stored only as
state rows. A block that `Reader` returns does not carry it.

Effective gas prices, tips, blob prices, and blob limits are computed with `rules`
when the block is prepared, and stored. Receipts and fee methods serve the stored
values, so pass the same rules as the server, and do not change them for blocks
already stored.

Every key and value is deterministic from the block, its state diff, and the
rules. If a split write is interrupted before `stage_head` commits, readers
still only see the previous complete block; retrying the **same**
(byte-identical) finalized block and state diff with the same rules overwrites
the exact same keys and produces zero duplicate logs or rows. (Note: if a
producer discards an unpublished block and replaces it with a *different* block
or state diff at the same height, it must use a fresh Store prefix so no
orphaned state or index keys from the discarded block remain.)

Every height from `0`, or from `S + 1` after a snapshot, up to the newest one must have a
`HEAD` marker; use
`Writer::stage_head_range` when publishing several staged heights in one atomic
commit. Never publish a block below the first one later, because readers remember it.

A header's `logs_bloom` may be left all-zero (`Bloom::ZERO`, which
bypasses bloom pre-filtering of WebSocket logs). A non-zero one must cover every
emitted log, which is not checked. A receipt's bloom is all-zero or exact, and
anything else is rejected.

### Store keyspace

The rows are format version `0`. Every reader and writer of version `0` agrees on each byte of
the keys and values, on their order, and on how rows are split. A build with another format has
another version, refuses this one, and needs another prefix. A later release may bring a new
version, and the data must then be written again (see [Status](#status)).

All keys live under the caller's `StoreKeyPrefix` and begin with a single-byte
family tag. `META` is written once. Every other row belongs to one block, except `CODE`:

| Tag | Family | Key layout (big-endian integers) | Value |
| --- | --- | --- | --- |
| `0x00` | `META` | `0x00 \|\| "chain"` | `format_version (1) \|\| chain_id (8) \|\| genesis_hash (32)` |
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

A reader of version 0 never reads a `HEAD` or `ITEM` row of another kind, an `ITEM` row of a
part other than `0`, or a row of another tag, and it skips the extensions. So a later writer can
add those without a new version. `HEAD` kinds `0x00` and `0x02` to `0x04`, `ITEM` kinds from
`0x03`, and the tags `0x10` and `0x20` to `0x2f` are kept for that. A reader rejects a row with a
flag bit or a transaction type that it does not know, so these cannot carry new data to readers
that are in use.

### Reader and `latest` consistency

`Reader` enforces three invariants on every read path:

1. **Chain and format verification**: Every uncached Store read checks `META/chain`
   against the configured `ChainIdentity` and the supported format version. It
   fails with `ReadError::ChainMismatch` or `ReadError::VersionMismatch`.
2. **Publication gating**: Blocks, hash lookups (`BLOCK_HASH`), transaction
   lookups (`TX`), fees (`EXEC`), log queries (`LOG_*`), and historical state (`ACCOUNT`,
   `STORAGE`, `ACCOUNT_CLEAR`) only expose heights at or below the latest
   `HEAD` marker. Data staged by an in-progress split write is invisible until
   its `HEAD` row commits. Account deletions write an `ACCOUNT_CLEAR` watermark, so
   slot reads return zero after a deletion, and recreating an address in a later
   block never resurrects prior storage slots, even without per-slot zero diffs.

3. **One head per request**: A request learns the published head once, at its start.
   No read after that returns anything of a block above it, whether by number, by hash,
   or by range. Each read also names the Store sequence at which the head was seen, so a
   replica that has not caught up refuses to answer instead of returning older state.
   Code that is looked up by its own hash is the exception. It belongs to no block, so it is
   found as soon as it is written. The code of an account is that at the block.

Block reads fetch only the rows a method needs, in one request together with the
block's `HEAD` row. For example, a receipt by hash takes two requests after the head
is known:

```text
head        block 500, seen at sequence 105
request 1   TX        tx hash, height <= 500       -> height n, index i
request 2   HEAD      n                            -> the block's hash
            RECEIPTS  n, last row that starts <= i -> receipt i
            both from a replica at sequence 105 or later
```

Without a server, each `Reader` call first asks the Store for the head, which is one
more request. To read several things at one block, open a `HistoricalDatabase` with
`Reader::at_latest()` or `Reader::at(height)`. It implements
`evm2::evm::r#async::AsyncDatabase`. Even if newer blocks commit mid-request, every
account, its code, storage, and `BLOCKHASH` read through it stays at that height. Only
`code_by_hash` is not bound to it. It keeps up to 100,000 of the accounts and slots it has
read, and asks the Store for each of these once.

With `Reader::connect`, a read that fails before its first answer is made again, and how
soon depends on why it failed:

```text
the replica lags behind the head       at 0, 5, 15, 35, 75, 155, 235 ms, though it asks for
                                       a wait of a second
any other failure that may pass        at 0, 100, 300 ms, or later if the Store asks for it.
                                       A Store that asks for more than 2 seconds is not asked
                                       again
```

A read holds its place among the allowed concurrent reads while it waits, so a Store in
trouble never gets more reads at once because of this. The client that `Reader::connect`
sets up never retries by itself, not even a write, so write with a client of your own.
`Reader::from_store` leaves all retries to the client you pass in. With the SDK's standard
`RetryConfig`, a read from a lagging replica waits the whole second, so lower
`initial_backoff` and `max_backoff` if your replicas can lag.

Log queries take one to three steps after the head is known. Each step is one request, except
that several read the rows that a topic list names if there are many. The Store limits a range by
rows and does not say how many there are, so a filter with several constraints first reads the
start of each range in one request:

```text
filter              step 1                  step 2                step 3
addresses           their rows
nothing             every RECEIPTS row
one topic           its list                rows it names
more than one       start of each range
  all address rows fit
  a topic list fits                         rows that all of them name
  nothing fits                              rest of the shortest  rows it names, if it is
                                                                  a topic list
```

The Store reads the rows that a topic list names a few at a time for each request. So more than
64 of them are split among up to four requests at once, each of at most 65,535 rows. A query never
has more than an eighth of the reads that `Reader::with_read_concurrency` allows, but at least
one. The Store reads a range from its start to its end, but several ranges at once. So a query by
address alone, and one without a filter, splits its blocks into up to eight ranges in its one
request.

Logs of one block by its hash are filtered from its receipts, however many it has.

A query is refused if more than `max_log_results` logs or `max_response_bytes` bytes match,
or if it has to read more than 100,000 logs to find them: in the rows of its addresses, or in
the topic list that it follows. It then reads the rows that the list names, each of about
4 KiB or of one larger log. A query without an address or a topic counts receipts too. A
complete topic list tells the number of logs, so a query that is too large is often refused
before it reads any. The logs that the queries of a server found and the topic lists that they
read together take up to 64 MiB (`Reader::with_log_memory`), and a query that needs more than
is left fails with an error that says to retry. The queries of one client take at most half of
it, and get that error if they need more, so one client leaves the other half to the others.
One query within the default limits always fits that half. With less memory, or larger
responses, a query of a client that alone needs more than the half is refused each time.
Replies of the Store are not counted while they are read. The limits below say what they can
take.

```rust,no_run
use alloy_primitives::Address;
use alloy_rpc_types_eth::{Filter, TransactionRequest};
use exoware_evm::{Executor, ForkSchedule, Reader, StandardEvmRules};

async fn direct_rust_queries(
    reader: Reader,
    chain_id: u64,
    contract: Address,
    tx_request: TransactionRequest,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Log queries directly against Exoware Store:
    let logs = reader
        .get_logs(&Filter::new().address(contract), 0, 1_000)
        .await?;

    // 2. Pinned historical state snapshot (implements evm2 AsyncDatabase):
    let (_header, state) = reader.at_latest().await?.ok_or("no blocks published yet")?;
    let _account = state.account(contract).await?;

    // 3. Direct in-process simulation & tracing without HTTP overhead:
    let executor = Executor::new(reader, StandardEvmRules::new(chain_id, ForkSchedule::osaka()));
    let _outcome = executor.call(tx_request, state.block(), None, None).await?;
    let _ = logs;
    Ok(())
}
```

#### The first available block

A chain that started from a snapshot after block `S` has no blocks up to `S`, and its state rows
hold the values after `S` for all of them. So a query that names such a block by number fails with
`ReadError::BeforeFirst`, which says which block is the first. Over JSON-RPC this is error `4444`,
as in Geth. For example, with `S` = 1,000 and the head at 1,500:

```text
state, call, block, receipts, count, or trace at 900        4444
logs or traces of a range from 900, or such a filter        4444
`earliest`                                                  block 1,001
fee history that reaches below 1,001                        starts at 1,001
trace of block 1,001                                        answered, on the state after 1,000
BLOCKHASH of 900 in a call at 1,100                         the call fails with 4444
a block or transaction up to 1,000 by its hash              not found
```

The last one is not an error of its own, because the Store cannot tell such a hash from one that
does not exist. A contract can ask for the hashes of the last 256 blocks, so only calls and traces
soon after the snapshot can fail for that reason. A call can bring the hashes along as a block
override.

A [handler of your own](#overriding-built-in-methods-and-adding-custom-methods-optional) gets the
same error from its context.

The first block is the lowest one with a `HEAD` row. It is read once, in the same request as the
first head, so this costs no request. A chain from genesis starts at block 0, and refuses nothing.

### Execution and custom chain rules

`Executor` and `RpcServer` execute calls (`eth_call`, `eth_estimateGas`,
`eth_createAccessList`) and replay blocks for tracing on a bounded, panic-safe
simulation thread pool (`SimPool`) with warm thread-local `evm2` instances and
cooperative request cancellation.

The EVM asks for one account, slot, or code at a time, and each one that is not in memory
takes a Store request. So a call first reads at once what it is known to need. Then it runs
without waiting: for a value that is not in memory, it gets zero, empty code, or an account
that does not exist, and the key is noted. If a run missed something, all of that is read at
once, and the call runs again from a clean start:

```text
request     the block's header, if it is not in memory
            the sender and the target
            up to 64 accounts and slots that the last call of the same contract and function
            read, if it had no overrides, and returned or reverted
            the access list, until there are 256 accounts and slots in all
request     the code of these contracts that is not cached, for up to 64 of them

run         missed nothing: this is the answer
request     the accounts, slots, and block hashes that the run missed. It stops after 2,047 values
request     up to 256 contracts, starting with code the run asked for, then uncached code
            of the missed accounts without state overrides
run         and so on, until eight runs have missed something

run         the ninth one waits, with one request for each other value that it asks for
```

Only a run that missed nothing is returned, and it is the same as if each of its values had
been read when the EVM asked for it: the same output, gas, and error. Tracers get only that run.
So a traced call is executed once more without its tracer, unless it had to wait for its values.
Each round reads at least one value that the call needs, and usually all that do not depend on
each other. For example, a multicall of the balances of 100 tokens takes this many requests, once
the head is in memory:

| Known at this head | 100 tokens | 100 tokens behind proxies |
| --- | ---: | ---: |
| nothing | 5 | 8 |
| the multicall contract | 3 | 6 |
| the tokens too, but not these users | 1 | 1 |

A token that asks further contracts for a balance takes one or two requests more for each step.
All tokens of the call take these steps together. A contract that reverts when a token returns no
data stops at the first token that is not known. So a loop over many such tokens in Solidity takes
nearly one request for each value, unless this head has seen them.

A replay first reads the senders, the recipients, the access lists, and the code that the
block names. Then it runs once, with one request for each other value. None of this changes a
result or its gas: the access list of the call stays as it is, and a value that the EVM does not
ask for has no effect, even if it could not be read.

The accounts and slots that requests read at the head which a server holds are shared by all
requests at that head, up to 100,000 of them. The next head starts with none. A request at
an older block, or without a held head, keeps its own. `Reader::call_reads` returns how many
Store requests calls have made, how often they ran, and how many of the values they used were in
memory, were read together before a run, or took a request of their own. The same numbers are
logged for each call at debug level.

A thread that waits for the Store does not use the CPU. So a pool has more threads than CPU
slots. A thread holds a slot while it runs the EVM, gives it up for each read that has to
wait, and stands in line for one again before it goes on. While a call reads what a run missed,
it holds no thread either:

```rust
use exoware_evm::SimPool;

// 4 calls use the CPU at once, and 32 run or wait for the Store. 4 more are let in, so that 36
// have a thread, wait for one, or read what a run missed. Pass it to `Executor::with_pool`.
let pool = SimPool::new(4, 32, 4);
```

To trace transaction `i` in block `N`, the engine opens `HistoricalDatabase` at
block `N - 1`, applies block `N`'s system calls (e.g. EIP-4788 beacon roots and
EIP-2935 block hashes), replays transactions `0..i`, and traces transaction `i`.

Chains customize execution by implementing `ExecutionRules`:

- `Types` — custom `evm2::EvmTypes` (defaults to `BaseEvmTypes` in `StandardEvmRules`)
- `spec_at(number, timestamp)` — fork schedule (`ForkSchedule` supports block and timestamp activations through Osaka)
- `block_env(header)` — block environment construction (e.g. custom `prevrandao`)
- `next_base_fee(parent)` — next-block base fee rule (standard EIP-1559 by default)
- `blob_params(spec, timestamp)` — blob target, limit, and price rule. `StandardEvmRules` knows the forks of mainnet, Sepolia, and Hoodi that change only these, and `with_blob_forks` sets those of another chain. Rules that wrap others must pass this method on. With the wrong ones, blob prices are wrong and transactions after a blob transaction do not replay
- `effective_gas_price(tx, header)`, `blob_base_fee(header)`, `blob_gas_limit(header)` — prices and limits stored with each block when it is prepared
- `system_calls(header, spec)` — pre-block system transactions (EIP-4788 / EIP-2935 by default)
- `build_evm` / `configure_evm` — custom transaction handlers, fee/sponsorship `TxHandlerHooks`, and precompiles

### Server and pluggable extensions

`RpcServer` serves Ethereum JSON-RPC over HTTP (single and batch requests) and
WebSocket (requests + `newHeads`, `logs`, and `syncing` subscriptions).

A server holds the published head and the rows of recent blocks in memory. One task
keeps them current:

```text
1. read the newest HEAD                      block 500, at sequence 105
2. load block 500 and hold it as the head
3. subscribe to HEAD rows from 106
4. HEAD 501 arrives in write 109             load all its rows in one request, check them,
                                             hold it as the head, then tell WebSocket clients
```

So a client that hears of a block finds it, its logs, and its state on the same server.
If the subscription ends or fails, the task starts again from step 1. A subscription
cannot tell that it stalled, so the task also asks for the newest block every
`head_poll_interval`, and loads it if the subscription has not. Blocks that the server
missed are loaded behind the head, and WebSocket clients still hear of every block once
and in order.

Requests about recent blocks need no Store request: blocks, headers, transactions,
receipts, their raw forms, logs by block hash, logs of a few blocks, filter polls, `eth_gasPrice`,
`eth_maxPriorityFeePerGas`, `eth_feeHistory` over blocks in memory, and `BLOCKHASH`.
A log query without an address or a topic can span all blocks in memory. One with them asks the
Store if the blocks have more than 10,000 logs and receipts, because the Store finds its logs
faster. Anything not in memory is read from the Store, so memory never decides that a block or
transaction does not exist. `recent_block_bytes` limits the memory. A block with more than
1,024 rows of transactions or of receipts is not kept.

`RpcServer::bind` and `serve` start the task, and accept connections once it knows the
head, or that no block is published yet. Until then connections wait, for as long as the
Store does not answer. So a WebSocket client hears of every block that is published
after it subscribed. If you mount `RpcServer::router` yourself, call
`RpcServer::start_head_task`, and await `RpcServer::ready` before you serve. Without the
task, each request looks up the head in the Store first. The task stops with the last
clone of the server.

When you mount the router yourself, set connection limits, idle timeouts and HTTP/2
stream deadlines in your server or proxy. Pass the client address as shown below or use
`trust_forwarded_for` behind a trusted proxy. Without an address, the server logs a warning
once and skips per-client limits, including the rate limit.

```rust,no_run
use exoware_evm::{RpcServer, StandardEvmRules};
use std::net::SocketAddr;

async fn mount(rpc: RpcServer<StandardEvmRules>, address: SocketAddr) -> std::io::Result<()> {
    rpc.start_head_task();
    rpc.ready().await;
    let router = axum::Router::new().nest("/evm", rpc.router());
    let listener = tokio::net::TcpListener::bind(address).await?;
    axum::serve(listener, router.into_make_service_with_connect_info::<SocketAddr>()).await
}
```

`GET /health` returns the head and how many milliseconds ago it last moved or the Store
last had no newer one, such as `{"confirmed_ms_ago":812,"head":501}`. The status is
`503` if the Store cannot be asked, or the head has neither moved nor been confirmed for
three poll intervals and at least ten seconds.

By default, `RpcServer::new(reader, rules, config)` uses `ReadOnlyExtensions`:
it requires only a Store connection, chain identity, and execution rules, and
returns `-32601` for write/mempool/proof methods. Applications that want to add
transaction submission, pending state, txpool views, or chain-specific proofs
implement `RpcExtensions` and pass it to `RpcServer::with_extensions(...)`:

- `submit_raw_transaction` / `supports_submit` (`eth_sendRawTransaction`, `eth_sendRawTransactionSync`)
- `pending_nonce`, `pending_transaction`, `subscribe_pending`, `supports_full_pending` (`eth_newPendingTransactionFilter`, `eth_subscribe("newPendingTransactions")`)
- `pool_status`, `pool_content`, `pool_content_from` (`txpool_status`, `txpool_content`, `txpool_contentFrom`, `txpool_inspect`)
- `supports_proof` / `get_proof` (`eth_getProof` — advertised only when implemented; returns `-32601` by default)
- `sync_status`, `peer_count`, `coinbase`

### Overriding built-in methods and adding custom methods (optional)

`RpcServer::new` and `RpcServer::with_extensions` work out of the box with zero
extra wiring. When a chain also wants to **override a built-in Ethereum method**
or **add its own custom JSON-RPC methods**, use `RpcServer::builder(...)`:

- **Built-in overrides** use zero-sized typed descriptors from
  `exoware_evm::rpc::methods::*` (`EthGasPrice`, `EthCall`, `EthGetBalance`,
  `EthGetLogs`, `EthSimulateV1`, …). The compiler enforces the exact wire name,
  parameter tuple, and return type.
- **Conditional wrappers** (`.wrap(methods::EthCall, ...)`) return
  `Override::Respond(value)`, `Override::Continue` (zero re-serialization), or
  `Override::Rewrite(params)` — with zero `serde_json::Value` boilerplate.
- **Custom methods** can be added either inline with a `&'static str` name
  (`.method("mychain_ping", ...)`) or via a reusable typed `impl RpcMethod`.
- **Reusable bundles** implement `RpcModule<R, X>` (or any closure
  `FnOnce(RpcBuilder<R, X>) -> RpcBuilder<R, X>`) and compose with `.with(...)`.

```rust,no_run
use alloy_eips::BlockId;
use alloy_primitives::{Address, Bytes, TxKind, U256};
use exoware_evm::{
    rpc::methods, ExecutionRules, Override, ReadOnlyExtensions, Reader, RpcConfig, RpcMethod,
    RpcServer, StandardEvmRules,
};

pub struct MyGetSlot;
impl RpcMethod for MyGetSlot {
    const NAME: &'static str = "mychain_getSlot";
    const COST: u32 = 2;
    type Params = (Address, U256, Option<BlockId>);
    type Output = U256;
}

fn build_custom_rpc(
    reader: Reader,
    rules: StandardEvmRules,
    config: RpcConfig,
    oracle: Address,
) -> RpcServer<StandardEvmRules, ReadOnlyExtensions> {
    RpcServer::builder(reader, rules, ReadOnlyExtensions, config)
        // 1. Full compile-time typed override of a built-in method:
        .method(methods::EthGasPrice, |ctx, ()| async move {
            let head = ctx.head().await?;
            Ok(U256::from(ctx.rules().next_base_fee(&head.header)) + U256::from(1_000_000_000u64))
        })
        // 2. Conditional typed wrapper (zero serde_json::Value):
        .wrap(methods::EthCall, move |_ctx, (tx, _block, _state, _overrides)| async move {
            if tx.to == Some(TxKind::Call(oracle)) {
                return Ok(Override::Respond(Bytes::from_static(b"custom-quote")));
            }
            Ok(Override::Continue)
        })
        // 3. Custom typed method (trailing Option<BlockId> padded automatically):
        .method(MyGetSlot, |ctx, (addr, slot, block)| async move {
            let (_, state) = ctx.state_at(block.unwrap_or_default()).await?;
            Ok(state.storage(addr, slot).await?)
        })
        // 4. Quick custom one-liner:
        .method("mychain_ping", |ctx, ()| async move {
            Ok(ctx.head().await?.number())
        })
        .build()
}
```

All overridden and custom methods automatically run across HTTP single calls,
HTTP batches, and WebSockets under the same rate limiter, request timeout, and response byte
budget. `RpcConfig::namespaces` applies to all methods in the namespaces of the built-in ones. A
method in a namespace of your own, such as `mychain_ping`, is always served.

A request has one head, also with a handler of your own. All that the handler reads
through its context, and all that the built-in method reads after `Override::Continue`
or `Override::Rewrite`, is at the same published block, whatever is published
meanwhile. Only `ctx.reader()` is outside of this: each of its calls finds a head of its
own, which may be newer. So is `eth_sendRawTransactionSync`, which waits for a later block.

`ctx.call(...)` takes the same path as `eth_call`, with the same first reads and rounds.
`ctx.simulate(...)` runs any code of yours, so it runs once and only on real values. It
waits for each value that is not in memory, with a Store request for each.

### Integrating with a Commonware node

Because `Writer` never commits on its own and every subsystem uses a disjoint
`StoreKeyPrefix`, a Commonware node (for example running Simplex consensus with
`exoware-simplex` and/or `exoware-qmdb`) can stage EVM history alongside
consensus certificates and state proofs in the same `StoreWriteBatch`, while
either embedding `RpcServer` in-process or scaling read-only `evm-rpc` replicas:

```rust,no_run
use exoware_evm::{
    BlockRecord, ChainIdentity, ForkSchedule, PreparedBlock, Reader, RpcConfig, RpcExtensions,
    RpcServer, StandardEvmRules, StateDiff, Writer,
};
use exoware_sdk::{StoreClient, StoreKeyPrefix, StoreWriteBatch};
use std::net::SocketAddr;

async fn setup_embedded_node<X: RpcExtensions>(
    store_url: &str,
    chain: ChainIdentity,
    extensions: X,
) -> Result<(Writer, Reader, RpcServer<StandardEvmRules, X>), Box<dyn std::error::Error>> {
    let client = StoreClient::new(store_url);
    let evm_space = client.prefixed(StoreKeyPrefix::new(b"evm/".to_vec())?);

    // `Writer::create` starts a new chain instead.
    let writer = Writer::open(evm_space.clone(), chain).await?;
    let reader = Reader::from_store(evm_space, chain);

    let rules = StandardEvmRules::new(chain.chain_id, ForkSchedule::osaka());
    let rpc = RpcServer::with_extensions(reader.clone(), rules, extensions, RpcConfig::default());

    // Bind before returning so the caller learns if the port is in use.
    let addr: SocketAddr = "127.0.0.1:8545".parse()?;
    let (_, serve) = rpc.bind(addr).await?;
    tokio::spawn(async move {
        if let Err(err) = serve.await {
            eprintln!("evm-rpc failed: {err}");
        }
    });
    Ok((writer, reader, rpc))
}

async fn commit_finalized_block<X: RpcExtensions>(
    client: &StoreClient,
    writer: &Writer,
    reader: &Reader,
    rpc: &RpcServer<StandardEvmRules, X>,
    rules: &StandardEvmRules,
    record: &BlockRecord,
    diff: &StateDiff,
) -> Result<(), Box<dyn std::error::Error>> {
    let block = PreparedBlock::ethereum(record, diff, rules)?;
    let mut batch = StoreWriteBatch::new();
    // Stage EVM rows alongside Simplex / QMDB / application rows in `batch`:
    writer.stage_block_atomic(&block, &mut batch)?;
    let seq = batch.commit(client).await?;
    // The server answers at the block from here on, without reading it back. It would also find
    // the block through its subscription.
    rpc.notify_block(&block, seq);
    // The next call on `reader` sees the block too.
    reader.advance_min_sequence(seq);
    Ok(())
}
```

### Standalone `evm-rpc` binary

Run a read-only RPC replica directly against any Exoware Store (exposes `eth,net,web3`
by default; add `--namespaces eth,net,web3,debug,trace` to enable tracing):

```sh
cargo run -p exoware-evm --bin evm-rpc -- \
  --store-url http://127.0.0.1:8080 \
  --store-prefix evm/ \
  --chain-id 1 \
  --genesis-hash 0x... \
  --host 127.0.0.1 \
  --port 8545
```

Match `--store-prefix` to the writer. Omit it for an unprefixed Store. Use HTTPS
outside local and private networks unless you explicitly pass `--allow-insecure-store`.

Optional flags include `--spec` (`osaka`, `prague`,
`cancun`, etc. — note that `evm-rpc` uses a single fixed spec; chains with
historical hardfork transitions should wire a `ForkSchedule` in Rust),
`--blob-forks` (`timestamp:target:max:update-fraction,...`, for a chain other than
mainnet, Sepolia, and Hoodi that changes its blob parameters between hard forks, which
needs `--spec osaka`),
`--namespaces`, `--trust-forwarded-for`, `--cors-origin`,
`--rate-limit-per-sec`, `--max-log-blocks`, `--max-log-results`,
`--max-trace-blocks`, `--gas-cap`, `--head-poll-ms`, `--recent-block-bytes`,
`--metrics-addr` [below](#metrics), and the
flags for calls and memory [below](#limits-for-calls-and-memory) (every
flag also supports an `EVM_RPC_*` environment variable; run `evm-rpc --help` for the full list).
Before binding, `evm-rpc` reads the Store's `META/chain` marker. It exits if the marker names
another chain or format version. If there is no marker, it logs a warning with the prefix, and
serves without blocks until a chain starts there.

### Metrics

`evm-rpc --metrics-addr 127.0.0.1:9090` serves Prometheus metrics at `GET /metrics` on that address.
By default they are not served. The JSON-RPC port never serves them. The address has no limits and
no access control, so use one that only a private network reaches. The names start with `evm_rpc_`:

| Question | Metric | Meaning |
| --- | --- | --- |
| Is it fast? | `request_duration_seconds{method}` | Histogram of the time until the answer to a request is ready |
| | `requests_failed_total{method}` | Requests that failed with an internal error, ran past the request timeout or the `timeout` of a tracer, or needed a service that was not available |
| Why is it slow? | `request_store_requests{method}` | Histogram of the Store requests made for one request |
| | `store_request_duration_seconds{kind}` | Histogram of the time of a Store request with its retries: `get`, `get_many`, or `range_many` |
| | `store_requests_failed_total{kind}` | Store requests that failed after all retries |
| Is it current? | `head_block_number` | Newest block that the server answers at |
| | `head_block_timestamp_seconds` | Time of that block |
| | `head_confirmed_age_seconds` | Time since the head moved, or the Store last had no newer one, as in `/health` |
| Is memory helping? | `memory_lookups_total{memory,result}` | Reads that memory answered (`hit`) or the Store had to (`miss`): recent `blocks`, `state` at the head, and `code` |
| Are calls struggling? | `call_runs` | Histogram of how often a call ran. More than once means that a run missed values |
| | `call_single_reads_total` | Values that calls and replays read one at a time |
| | `calls{state}` | Calls and replays that use the CPU (`running`), or wait for a turn or the Store (`waiting`). Not among them are those for which the server still looks up the head and the block, which comes first |
| Is it refusing work? | `requests_refused_total{limit}` | Requests and connections refused, by the setting that refused them, such as `max_batch` |

- Each request of a batch counts, from when the server starts on it, and so do requests over a
  WebSocket. `method` is the name of a built-in method, or of one that you registered with
  `RpcServer::builder`. It is `other` for every other method, for every method of a namespace that is
  off, and for a request that names no method. A method has series once somebody has asked for it.
- The Store requests of a handler of your own count for its request, except those that it makes
  through `ctx.reader()`.
- A request that its client gave up on counts with the time and the Store requests until then, but
  not as failed. Neither does an answer that is right to be an error, such as a call that reverts,
  wrong parameters, or a block before the first available one. A refused request has not failed. If
  the rate limit refused it, or it was refused before it was read, it has no duration either. An error
  that is too long to send is refused as well, whatever it counted as.
- The time of a Store request starts when `--store-read-concurrency` lets it. The requests of the head
  task count too, but its reads of blocks are no lookups.
- A limit has one label for all clients and for one client. `log_memory` is `--log-memory-bytes`, and
  `max_log_candidates` is the fixed number of logs and receipts that a query may read to find the
  ones that match. A log query that alone needs more log memory than one client may hold counts
  for `max_response_bytes`. Not counted are a WebSocket message that is over `max_request_bytes` or
  does not arrive in time, and a subscriber that falls behind, which close the connection, and a
  filter over `max_filter_addresses` or `max_filter_topics`, which is answered as wrong
  parameters.
- There are no `head_` metrics while the server holds no head.

```text
99th percentile of latency     histogram_quantile(0.99, sum by (le) (rate(evm_rpc_request_duration_seconds_bucket[5m])))
head lag in seconds            time() - evm_rpc_head_block_timestamp_seconds
Store requests per query       sum by (method) (rate(evm_rpc_request_store_requests_sum[5m]))
                                 / sum by (method) (rate(evm_rpc_request_store_requests_count[5m]))
```

With the library, `RpcServer::register_metrics` adds the metrics to a registry of your own, under
any prefix. `registry.sub_registry_with_prefix("evm_rpc")` gives the names above.

## Ethereum JSON-RPC compatibility matrix

Checked against the [Infura](https://docs.infura.io/get-started/pricing/credit-cost/#ethereum)
and [Alchemy](https://www.alchemy.com/docs/ethereum/ethereum-api-overview)
Ethereum JSON-RPC method lists.

### Supported methods

#### `eth` — Chain, blocks, transactions, receipts, state, and fees

| Method | Status | Notes |
| --- | --- | --- |
| `eth_chainId` | Supported | |
| `eth_blockNumber` | Supported | Latest published `HEAD` height |
| `eth_syncing` | Supported | `false` by default; customizable via `RpcExtensions::sync_status` |
| `eth_protocolVersion` | Supported | Returns `0x45` (69) |
| `eth_gasPrice` | Supported | Next base fee + suggested priority fee |
| `eth_maxPriorityFeePerGas` | Supported | 60th-percentile tip over last 20 blocks (floored by `min_priority_fee`) |
| `eth_feeHistory` | Supported | Up to 1,024 blocks and 100 reward percentiles. The newest block must be published |
| `eth_blobBaseFee` | Supported | Computed from the latest block header via `ExecutionRules::blob_base_fee` (`0x0` when pre-Cancun) |
| `eth_coinbase` | Supported | Beneficiary of the latest published block |
| `eth_accounts` | Supported | Returns `[]` (no managed keys) |
| `eth_mining` | Supported | Returns `false` |
| `eth_hashrate` | Supported | Returns `0x0` |
| `eth_getBalance` | Supported | Accepts block number, tag, or EIP-1898 block hash |
| `eth_getTransactionCount` | Supported | Uses `RpcExtensions::pending_nonce` for `"pending"` when plugged in |
| `eth_getCode` | Supported | |
| `eth_getStorageAt` | Supported | |
| `eth_getBlockByNumber` | Supported | Full transactions or hashes |
| `eth_getBlockByHash` | Supported | Publication-gated |
| `eth_getHeaderByNumber` | Supported | |
| `eth_getHeaderByHash` | Supported | Publication-gated |
| `eth_getBlockReceipts` | Supported | Accepts block number, tag, or EIP-1898 block hash |
| `eth_getBlockTransactionCountByNumber` | Supported | |
| `eth_getBlockTransactionCountByHash` | Supported | |
| `eth_getTransactionByHash` | Supported | Published blocks + `RpcExtensions::pending_transaction` fallback |
| `eth_getRawTransactionByHash` | Supported | |
| `eth_getTransactionByBlockHashAndIndex` | Supported | |
| `eth_getTransactionByBlockNumberAndIndex` | Supported | |
| `eth_getTransactionReceipt` | Supported | |
| `eth_getUncleCountByBlockNumber` | Supported | Returns `0x0` for published blocks, `null` for later ones |
| `eth_getUncleCountByBlockHash` | Supported | Returns `0x0` for published blocks, `null` otherwise |
| `eth_getUncleByBlockNumberAndIndex` | Supported | Returns `null` |
| `eth_getUncleByBlockHashAndIndex` | Supported | Returns `null` |

#### `eth` — Execution, logs, filters, and subscriptions

| Method | Status | Notes |
| --- | --- | --- |
| `eth_call` | Supported | Supports `StateOverride` and `BlockOverrides`; returns code `3` with decoded revert reason + raw bytes |
| `eth_estimateGas` | Supported | Supports `StateOverride` and `BlockOverrides`. Uses up to the `gas` of the call, or up to the gas limit of the block if `gas` is missing or below 21,000 |
| `eth_createAccessList` | Supported | Supports `StateOverride`. An error if the list still changes after 16 runs |
| `eth_getLogs` | Supported | By address, topics, or both, for a range or a `blockHash` |
| `eth_newFilter` | Supported | Polled log filter with idle timeout. Without `fromBlock`, or from `latest`, `pending`, `safe`, or `finalized`, it starts after the head |
| `eth_newBlockFilter` | Supported | Polled new-block hash filter |
| `eth_uninstallFilter` | Supported | |
| `eth_getFilterChanges` | Supported | |
| `eth_getFilterLogs` | Supported | |
| `eth_subscribe` | Supported (WS) | `newHeads`, `logs` (with address/topic filter), `syncing`; `newPendingTransactions` when plugged in |
| `eth_unsubscribe` | Supported (WS) | |

Without a block, calls and estimates run in the latest one. In `pending`, they see the next block's
number, base fee, and blob base fee. In every block, the base fee is zero in a call that names no gas
price, or zero, and so is the blob base fee if a call has blobs and offers nothing for them, as in
Geth. The block overrides `withdrawals` and `beaconRoot` are refused
with `-32602`, because no call can use them.

#### `debug` and `trace` — Raw encodings, Geth tracers, and Parity traces

| Method | Status | Notes |
| --- | --- | --- |
| `debug_getRawHeader` | Supported | RLP-encoded block header |
| `debug_getRawBlock` | Supported | RLP-encoded block |
| `debug_getRawReceipts` | Supported | RLP-encoded receipts |
| `debug_getRawTransaction` | Supported | EIP-2718 raw transaction bytes, also of `RpcExtensions::pending_transaction` |
| `debug_traceTransaction` | Supported | Replays block from parent state + system calls + preceding txs |
| `debug_traceCall` | Supported | Supports `StateOverride` and `BlockOverrides` |
| `debug_traceBlockByNumber` | Supported | |
| `debug_traceBlockByHash` | Supported | |
| `trace_block` | Supported | Parity localized traces for every transaction in the block |
| `trace_transaction` | Supported | Parity localized traces for one transaction |
| `trace_filter` | Supported | Filters by block range, `fromAddress`, `toAddress`, with `after` and `count` pagination |

#### `web3` and `net`

| Method | Status | Notes |
| --- | --- | --- |
| `web3_clientVersion` | Supported | Configurable via `RpcConfig::client_version` |
| `web3_sha3` | Supported | Keccak-256 of hex-encoded bytes |
| `net_version` | Supported | Decimal chain ID |
| `net_listening` | Supported | Returns `true` |
| `net_peerCount` | Supported | `0x0` by default; customizable via `RpcExtensions::peer_count` |

#### Extension-provided methods (return `-32601` in read-only mode)

| Method | Extension hook |
| --- | --- |
| `eth_sendRawTransaction` | `RpcExtensions::submit_raw_transaction` |
| `eth_sendRawTransactionSync` (EIP-7966) | `RpcExtensions::submit_raw_transaction` (waits for receipt up to `send_sync_max_timeout`). It hears of new blocks only from the head task or `RpcServer::notify_block`. Without both it finds only a transaction that is published at once |
| `eth_getProof` | `RpcExtensions::supports_proof` / `get_proof` |
| `eth_newPendingTransactionFilter` | `RpcExtensions::subscribe_pending`. A poll reports at most 10,000 transactions, and the next one goes on. It fails once if the channel dropped transactions since the last one, and says how many |
| `eth_subscribe` (`newPendingTransactions`) | `RpcExtensions::subscribe_pending` for hashes. Full transactions also require `supports_full_pending` and `pending_transaction` |
| `txpool_status` | `RpcExtensions::pool_status` |
| `txpool_content` | `RpcExtensions::pool_content` |
| `txpool_contentFrom` | `RpcExtensions::pool_content_from` |
| `txpool_inspect` | `RpcExtensions::pool_content` |

#### Unsupported methods (return `-32601` unless overridden)

- `eth_simulateV1` (use `eth_call` with state/block overrides)
- Key-management and signing methods (`eth_sendTransaction`, `eth_sign`, `eth_signTransaction`, `eth_signTypedData*`, `personal_*`)
- Legacy PoW/mining/filter methods (`eth_getWork`, `eth_submitWork`, `eth_submitHashrate`, `eth_compile*`, `shh_*`)
- `trace_call`, `trace_callMany`, `trace_rawTransaction`, `trace_replayTransaction`, `trace_replayBlockTransactions`, `trace_get`
- Any method in a namespace omitted from `RpcConfig::namespaces`

### Tracers and options

Geth tracing (`debug_trace*`) is powered by `evm2-inspectors::DebugInspector`:

- **Built-in tracers**:
  - Default struct/opcode logger (`GethDefaultTracingOptions`: `enableMemory`, `disableStack`, `disableStorage`, `enableReturnData`, `limit`)
  - `callTracer` (`onlyTopCall`, `withLog`)
  - `prestateTracer` (`diffMode`, `disableCode`, `disableStorage`)
  - `4byteTracer`
  - `flatCallTracer` (`convertParityErrors`, `includePrecompiles`)
  - `noopTracer`
  - `muxTracer` (several of the tracers above, but not the default logger)
- **Not supported**: all others, also JavaScript tracers (rejected with `-32602`).
- **Limits**: `timeout` can only shorten the request timeout. A trace that does not fit the response is an
  error. In `debug_traceBlock*` that is the entry of its transaction, and the others are traced. For the
  default logger, `limit` asks for less, and `0` for as much as fits. `Executor` has the same rules, with
  `with_max_trace_bytes` for each trace. While it is recorded, a trace can take more memory than its
  limit, because what inner calls return is not counted. Only the gas bounds that, to about 8 bytes for
  each gas.
- **Log index**: `withLog` numbers the logs of a transaction as in its receipt, and those of a call from 0.
- **Call trace options**: `stateOverrides` and `blockOverrides` on `debug_traceCall`.
- **Parity tracing** (`trace_block`, `trace_transaction`, `trace_filter`): powered by `evm2-inspectors::TracingInspector` in default Parity mode (`call`, `create`, `suicide` traces with `traceAddress` and `subtraces`). Gas is that of each frame. So `gas` and `gasUsed` of the first trace leave out what the transaction pays before it runs, and refunds do not lower `gasUsed`.

## JSON-RPC error codes

| Code | Meaning |
| --- | --- |
| `-32700` | Parse error (invalid JSON) |
| `-32600` | Invalid JSON-RPC 2.0 request (missing/invalid `jsonrpc`, `method`, or `id`, or empty batch). An `id` is a string, null, or an integer of 64 bits. No string may start with `$serde_json::private::`, which the JSON library keeps for itself |
| `-32601` | Method not found, disabled namespace, or unsupported extension method |
| `-32602` | Invalid method parameters or unsupported tracer |
| `-32603` | Internal error (Store/transport error, malformed record, chain or format version mismatch) |
| `-32000` | Server error (block/state not found, request timeout, invalid transaction) |
| `-32005` | Limit exceeded (rate limit, response/in-flight byte cap, log/trace range or result cap, filter/subscription cap, busy simulation pool) |
| `3` | Execution reverted (`message` includes decoded `Error(string)` / `Panic(uint256)` when present; `data` holds raw `0x`-prefixed revert bytes) |
| `4` | `eth_sendRawTransactionSync` timed out waiting for receipt (EIP-7966) |
| `4444` | The block is before the [first available one](#the-first-available-block) |

## Default operational limits

Set limits through `RpcConfig`. The server requires room for a refusal with a null ID
(157 bytes) and positive values for `max_simulations` and `max_simulations_per_client`.

| Setting | Default | Description |
| --- | --- | --- |
| `max_request_bytes` | `5 MiB` | Maximum HTTP or WebSocket request body |
| `max_response_bytes` | `25 MiB` | Maximum serialized JSON-RPC response (shared across a batch) |
| `max_inflight_bytes` | `512 MiB` | Global request and response memory cap. Each client gets `max(max_inflight_bytes / 32, max_response_bytes + 2 × max_request_bytes)` up to the global cap (35 MiB by default). See [below](#memory-of-requests) |
| `max_batch` | `100` | Maximum calls per JSON-RPC batch |
| `rate_limit_per_sec` | `500` | Per-client weighted cost units/sec (`0` disables) |
| `request_timeout` | `30s` | Per-request execution and Store read deadline. A request has as long to arrive, over HTTP and WebSocket |
| `gas_cap` | `50,000,000` | Gas cap for `eth_call` and `eth_estimateGas` (further bounded by EIP-7825). A call whose values are not in memory may run up to nine times, each time up to this cap |
| `max_log_blocks` | `10,000` | Maximum block span for `eth_getLogs` (`0` = unlimited) |
| `max_log_results` | `10,000` | Maximum logs returned by one `eth_getLogs` call |
| `max_filter_addresses` | `256` | Maximum addresses per log filter |
| `max_filter_topics` | `32` | Maximum alternatives per topic slot |
| `max_trace_blocks` | `100` | Maximum blocks spanned by one `trace_filter` call |
| `filter_timeout` | `300s` | Idle expiration for installed filters |
| `max_filters` / `max_filters_per_client` | `10,000` / `100` | Installed filter caps |
| `max_subscriptions` | `128` | Concurrent subscriptions per WebSocket |
| `max_connections` / `max_connections_per_client` | `4,096` / `128` | Concurrent TCP connections. With `trust_forwarded_for`, only the first applies, because all connections come from the proxy |
| `max_websockets` / `max_websockets_per_client` | `2,048` / `32` | Concurrent WebSocket connections |
| `ws_buffer_bytes` | `1 MiB` | Separate queue limits for notifications and replies. An empty queue can accept one larger message. A stalled write or a gap in the 256-block feed closes the socket |
| `max_simulations` | `(cores / 2).clamp(2, 32)` | Simulations that use the CPU at once |
| `max_simulation_threads` | `8 × max_simulations`, at most `256` | Simulations that run or wait for the Store. Never fewer than `max_simulations` |
| `max_simulation_queue` | `max_simulations` | Simulations that wait for a thread. A simulation has one of `max_simulation_threads + max_simulation_queue` places from its first run until it ends, also while a call reads what a run missed. One that finds no place is refused as busy |
| `max_simulations_per_client` | a quarter of the threads | Simulations one client has at once. Further ones wait. One client has the same part of the queue, and that part of `max_simulations` as places in the line for a CPU slot, but at least one of each |
| `head_poll_interval` | `2s` | Time between two checks for the newest block, next to the subscription. While the subscription is stalled, `latest` can lag by this time and that of a check, or longer if checks fail |
| `recent_block_bytes` | `64 MiB` | Memory for the rows of recent blocks (`0` = none). The last 16 blocks that WebSocket clients heard of are kept apart from it, with their messages |

`RpcConfig::with_simulations(cpus, threads)` sets the four limits on simulations to match each
other. It takes at least `cpus` threads.

### Memory of requests

`max_inflight_bytes` counts what a request takes, from its first byte to its answer:

```text
twice its bytes                          as it arrives, also of a WebSocket message that is not complete
32 bytes      for each string            before it is parsed
640 bytes     for each JSON object
144 bytes     for each list, and for each comma in an object or a list
its response                             as it is written
```

A request takes at most about twice what is counted, whatever it looks like, together with the typed
parameters that are made from it. An `eth_call` with 100 KiB of data counts as about 202 KiB. A
request with many small values counts for much more than its bytes: state overrides for 10,000
accounts, each with a balance, have about 800 KB, and count for about 10 MB. A request that alone
needs more than the share of a client is refused each time with `-32005`. In-process calls with
`RpcServer::handle` have no client, so only the whole cap applies. Not counted is the text of an error
while it is made: a long string where another type belongs can take several times its bytes until the
text is cut.

A request that finds no memory is refused. Only a WebSocket message that is still arriving waits for
it instead, for up to `request_timeout`. Then the connection is closed.

### Limits for calls and memory

These have flags in `evm-rpc`. The last three are set on the `Reader`:

| Flag | Setting | Default | What it protects, and what it costs |
| --- | --- | --- | --- |
| `--max-simulations` | `max_simulations` | half of the cores, 2 to 32 | The cores that serve everything else. The head and all other requests stall if calls take them all |
| `--max-simulation-threads` | `max_simulation_threads` | 8 for each of `--max-simulations`, at most 256 | Memory. Each thread takes the stack that its calls have used, of at most 8 MiB, an EVM, and what its call has read. Only gas bounds the last: a call keeps the code of every contract it touches until it ends, at worst about 9 MiB for each million gas |
| `--max-simulations-per-client` | `max_simulations_per_client` | a quarter of the threads | Other clients. A client alone uses every free CPU slot that its calls can fill. When clients wait for a slot, each has as many calls in the line as its part of `--max-simulations`: a quarter by default, and at least one. A call waits for its own release of a slot, and for one more for each such call ahead of it. With the defaults up to 15 cores, that is two releases next to a client with many calls. Without `--trust-forwarded-for`, all clients behind a proxy count as one, so raise this up to the number of threads |
| `--store-read-concurrency` | `with_read_concurrency` | 128 | The Store, and the memory for its replies, below |
| `--log-memory-bytes` | `with_log_memory` | 64 MiB | Memory for the logs that running queries have found. One client gets half |
| `--code-cache-bytes` | `with_code_cache` | 256 MiB | Memory for contract code. Less means more requests for code |

A server also keeps up to about 20 MiB of accounts and slots for the head, and as much for each
older head that a request still uses. What calls have read before takes up to about 20 MiB more.
A call that reads what a run missed has no thread, but keeps all that it has read, which is at
most about 53 MiB if no contract has more than 24 KiB of code. It also keeps its place, one of
`max_simulation_threads + max_simulation_queue`. So with the defaults on 8 cores there are at most
36 such calls, with about 2 GiB.

No limit counts the bytes of a reply of the Store while it is read. They are bounded by what is
read at once:

```text
reads at once   x   what a read holds of its reply
128                 logs of a range   one frame of up to 1,024 rows: about 4 MiB of full rows
                                      of logs or 8 MiB of receipts, more with larger logs or
                                      long topic lists, and never more than about 16 MiB, or
                                      one row, which can be 32 MiB
                    other reads       all of it: the rows of one block, as for logs by block
                                      hash, one row for each key or range, or the code of up
                                      to 256 contracts for a call and 1,024 for a replay
```

With the default of 128 reads, that is about 512 MiB if each of them holds a full frame of logs.

## Status

`exoware-evm` is **ALPHA** software and is not yet recommended for production use.
Developers should expect breaking changes and occasional instability.
