# How calls and replays read state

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
