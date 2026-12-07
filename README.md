# qstate-chain

A post-quantum Layer 1. Every signature in the protocol is a NIST post-quantum signature:

- **Consensus:** validators vote with **ML-DSA-65 (FIPS 204)**. Blocks finalize with a quorum
  certificate of individual ML-DSA-65 signatures (Commonware simplex BFT).
- **Accounts:** every transaction is authorized by a [qstate](https://crates.io/crates/qstate)
  hybrid key set: each signature is **ML-DSA (FIPS 204) AND SLH-DSA (FIPS 205)**, both must verify.
  The default is ML-DSA-87 + SLH-DSA-SHAKE-256f (NIST category 5). Accounts can be t-of-n and can
  rotate their key set without changing their address.
- **Network:** peers authenticate with their ML-DSA-65 identity keys and agree on session keys with
  **ML-KEM-768 (FIPS 203)**; records are ChaCha20-Poly1305.

There is no ECDSA, Ed25519, BLS or other elliptic-curve signature anywhere in consensus, the p2p
layer or accounts. The native coin is **QSTATE**.

Status: a working multi-validator devnet that you can run with one command. No public network is
running yet; the testnet plan is in [docs/TESTNET_PLAN.md](docs/TESTNET_PLAN.md). The code has not
been audited.

## Run a 4-validator devnet

Linux, macOS or Windows with WSL2 (Commonware's runtime is Unix-only). Needs Rust 1.95+ and curl.

```sh
git clone https://github.com/Mattbusel/qstate-chain && cd qstate-chain
scripts/devnet.sh
```

The script builds the node, writes a fresh genesis with 4 validator keys and a funded faucet
account, starts the 4 validators on 127.0.0.1, waits for finalized blocks, then:

1. creates a new hybrid-key account and sends it 5 QSTATE from the faucet (checks the balance on
   all 4 validators),
2. sends QSTATE back from the new account (its first spend, which reveals its key set on chain),
3. rotates the new account's key set and spends with the new key,

and keeps the devnet running (Ctrl-C stops every validator). `scripts/devnet.sh --smoke` runs the
same checks, then stops one validator, keeps the chain going on the other three, restarts it and
checks that it catches up to the same state, and exits; `scripts/devnet.sh --bench` adds a load
test. Validator keys and wallets are
generated into `devnet/` and are git-ignored.

Talk to it while it runs:

```sh
curl -s 127.0.0.1:18540/status
curl -s 127.0.0.1:18540/blocks/latest
B=target/release/qstate-chain
$B wallet new --out me.wallet.json            # prints your qs... address
$B wallet send --wallet devnet/faucet.wallet.json --to <qs...> --amount 1000000000
$B wallet balance --wallet me.wallet.json
$B wallet rotate --wallet me.wallet.json      # new key set, same address
```

## Measured numbers

All numbers below were measured on one machine (Intel i7-13700KF, 24 threads, WSL2 Ubuntu 24.04)
running all 4 validators on 127.0.0.1, release build, from one `scripts/devnet.sh --bench --senders
32 --txs 60` run. "Finality" is the time from a block's proposal timestamp to the moment validator 0
has it finalized. Loopback networking means these are not WAN numbers.

| | Idle (heights 1-60) | Under load (1,920 transfers) |
|---|---|---|
| Block time (mean) | 200.3 ms (target 200 ms) | 232.9 ms |
| Finality p50 | 28 ms | 330 ms |
| Finality p95 | 36 ms | 998 ms |
| Finality max | 78 ms | 1,200 ms |

Load test: 32 fresh accounts each signed 60 transfers (ML-DSA-87 + SLH-DSA-SHAKE-256f, 54,652 bytes
each), submitted to the 4 validators' RPC endpoints from 16 threads.

| | |
|---|---|
| Transfers finalized | 1,920 of 1,920 |
| End to end (first submission to last finalized) | 7.67 s = **250 tx/s** |
| Over the 30 blocks that carried them | **283 tx/s** |
| Largest block | 76 transfers, 4,160,601 bytes (the 4 MiB block limit) |
| Signing (client side, before the clock started) | 1,920 signatures in 44.3 s on 4 threads |

With the default suite the limit is block size: 76 transfers fit in a 4 MiB block. Block size,
block time and the account suite are parameters (see Genesis).

Fault tolerance (`scripts/devnet.sh --smoke`, same machine): with validator 3 stopped, validators
0-2 kept finalizing (heights 61 to 86, a transfer included); restarted from its data directory,
validator 3 caught up in 2 s and reported the same state root as validator 0.

Sizes, measured by building the objects (`qstate-chain sizes`):

| Consensus (ML-DSA-65) | Bytes |
|---|---|
| Validator public key | 1,952 |
| Finalize vote | 3,345 |
| Finalization certificate, 3-of-4 quorum | 9,972 |

| Account suite (1-of-1 key set) | NIST cat. | Public key | Signature | Transfer tx | First spend (with key set reveal) | Sign | Verify |
|---|---|---|---|---|---|---|---|
| ML-DSA-87 + SLH-DSA-SHAKE-256f (default) | 5 | 2,658 | 54,485 | 54,608 | 57,281 | 89 ms | 2.9 ms |
| ML-DSA-87 + SLH-DSA-SHAKE-256s | 5 | 2,658 | 34,421 | 34,544 | 37,217 | 824 ms | 1.4 ms |
| ML-DSA-65 + SLH-DSA-SHAKE-192f | 3 | 2,002 | 38,975 | 39,098 | 41,115 | 45 ms | 2.4 ms |
| ML-DSA-44 + SLH-DSA-SHAKE-128f | 1 | 1,346 | 19,510 | 19,633 | 20,994 | 28 ms | 2.2 ms |
| ML-DSA-44 + SLH-DSA-SHAKE-128s | 1 | 1,346 | 10,278 | 10,401 | 11,762 | 552 ms | 0.6 ms |

Sign and verify times are single runs on the same machine (indicative, not benchmarks).

## Architecture

```
            wallet / curl
                 |  HTTP JSON (127.0.0.1)
+----------------v-------------------------------- validator --------------------------+
| RPC  POST /tx -> admission: format, chain id, nonce, expiry, fee, hybrid signatures  |
|                  (verified once, cached by wtxid) -> mempool --> tx gossip (p2p)       |
|                                                                                        |
| Application   propose: mempool -> block (txs + post-state root), paced to block time  |
|               verify:  re-execute the block on the parent state, compare state root   |
|               finalize: commit state, persist snapshot, index blocks and receipts     |
|                                                                                        |
| Commonware    simplex BFT (ML-DSA-65 votes, stable round-robin leaders)               |
|               marshal (ordered finalized blocks, backfill), buffered block broadcast  |
|               immutable archives (every finalized block and certificate)              |
|                                                                                        |
| p2p           ML-KEM-768 handshake, ML-DSA-65 peer identities, ChaCha20-Poly1305      |
+----------------------------------------------------------------------------------------+
```

- **Consensus.** [Commonware](https://github.com/commonwarexyz/monorepo) simplex with ML-DSA-65
  certificates (pinned to the revision Commonware's own post-quantum
  [alto](https://github.com/commonwarexyz/alto) proof of concept uses). n = 3f + 1 validators;
  3-of-4 finalizes. Votes and the p2p namespace bind the chain id. Leaders are stable round-robin
  terms (post-quantum certificates carry no VRF seed for random leader election).
- **Blocks.** Header: consensus context (round, leader, parent), parent digest, height, timestamp.
  Payload: the post-execution state root and the ordered transactions. A block is valid only if
  every transaction applies and the state root matches; validators re-execute before certifying.
- **State.** Accounts: id, key set (t-of-n hybrid keys and an epoch), nonce, balance. The state root
  is a SHA-256 binary Merkle tree over all accounts plus the chain parameters and supply counters.
- **Transactions.** qstate's `SignedTransaction`: chain id, account, nonce, key set epoch, expiry
  height and payload (`Transfer`, `RotateKeySet`, `Data`), authorized by t hybrid signatures over a
  64-byte SHAKE256 sighash. Replay protection: the exact next nonce, the chain id and key set epoch
  inside the signed message, and an expiry height. The mempool deduplicates by wtxid (which covers
  the signatures), not txid.
- **Addresses.** `qs` + hex of SHA3-256 over the account's first key set fingerprint. An address
  can receive QSTATE before anything about its keys is public; the key set is revealed with the
  account's first spend. Rotation (`RotateKeySet`, signed by t members of the current key set)
  replaces the keys behind an address.
- **Persistence.** Commonware archives keep every finalized block and certificate; the
  application writes a state snapshot and a block index entry before acknowledging each finalized
  block, so a restarted validator resumes where it stopped.

Source map: `src/state.rs` (state machine), `src/node.rs` (execution, mempool admission,
finalization), `src/application.rs` (consensus application), `src/engine.rs` (Commonware wiring),
`src/run.rs` (validator process, p2p, gossip), `src/rpc.rs` (HTTP API), `src/wallet.rs` (keys and
signing), `src/bench.rs` (load test, sizes), `src/tests.rs` (tests, including a deterministic
4-validator simulation).

## RPC

| Route | |
|---|---|
| `GET /status` | chain id, height, finalized digest, state root, supply, mempool |
| `GET /validators` | validator set |
| `GET /blocks?from=&limit=` , `GET /blocks/latest`, `GET /blocks/{height}` | finalized blocks with receipts |
| `GET /accounts/{address}` | balance, nonce, key set (epoch, threshold, suite, fingerprint) |
| `POST /tx` `{"tx": "<hex>"}` | submit a signed transaction |
| `GET /tx/{txid}` | receipt and height once finalized |
| `GET /stats?from_height=` | block time, finality percentiles, tx/s measured by this node |

The RPC is meant to sit behind a reverse proxy; the devnet binds it to 127.0.0.1.

## Genesis and economics

`qstate-chain devnet-init` writes a devnet genesis with placeholder values for local testing.
For a public network, start from [genesis.template.toml](genesis.template.toml). Supply
allocations, the per-transaction fee, the fee collector, the block reward and each validator's
reward address are `TO_SET`, and the node refuses to load a genesis file that still contains
`TO_SET`. `qstate-chain genesis show <file>` validates a genesis file and prints its hash.

Implemented economics: a flat fee per transaction (burned, or credited to a fee collector) and an
optional fixed reward per finalized block credited to the proposing validator.

## Tests and CI

`cargo test --release` runs the state machine tests (transfers, fees, replay, wrong chain, expiry,
forged and tampered signatures, t-of-n thresholds, key rotation, rewards), the wire format tests and
a deterministic simulation of 4 validators running the full Commonware stack over a simulated
network that finalizes a hybrid-signed transfer, a key set rotation and a post-rotation spend, and
checks that all validators agree on the state root. GitHub Actions builds, runs the tests, prints the
measured sizes and runs `scripts/devnet.sh --bench` on every push.

## Not done yet

- A public testnet (plan and costs: [docs/TESTNET_PLAN.md](docs/TESTNET_PLAN.md)).
- Validator set changes and staking: the validator set is fixed at genesis.
- Economics: the `TO_SET` parameters above; no fee market beyond the flat fee.
- State storage: the account state is held in memory and snapshotted as JSON per block, fine for
  a devnet; a public network needs an authenticated on-disk database and state sync.
- State proofs for light clients (the state root is committed in every block; no proof API yet).
- RPC hardening: no authentication or rate limits in the node itself.
- An address that has never spent cannot have its later transactions admitted by other validators
  until the transaction that reveals its key set is finalized (one block).

## Credits and license

MIT (see [LICENSE](LICENSE)). Consensus wiring is adapted from Commonware's alto
(MIT OR Apache-2.0); see [NOTICE.md](NOTICE.md). Post-quantum primitives: Commonware's ML-DSA-65
and ML-KEM-768 (RustCrypto `ml-dsa` and `ml-kem`), and qstate's hybrid signatures (RustCrypto
`ml-dsa` and `slh-dsa`).
