# Public testnet plan

Status: plan only. Nothing is rented or deployed.

## Topology

- **4 validators** (n = 3f + 1 with f = 1: the network keeps finalizing with one validator down or
  faulty). Each runs `qstate-chain node --public` with its own ML-DSA-65 key generated on the host
  (`qstate-chain keygen`); keys never leave their machine.
- **1 utility host**: HTTPS reverse proxy in front of one validator's RPC (read and submit), a
  faucet that sends testnet QSTATE through `qstate-chain wallet send`, Prometheus/Grafana or plain
  log shipping. Validator RPC ports stay bound to 127.0.0.1 or a private network.
- Spread validators across at least two regions so latency numbers mean something.

## Ports

| Port | Who | Purpose |
|---|---|---|
| p2p (e.g. 30400/tcp) | validators to validators | ML-KEM-768 handshake, ML-DSA-65 authenticated, ChaCha20-Poly1305 records |
| RPC (e.g. 8545/tcp) | localhost or private network only | proxied by the utility host |
| 443/tcp | public | RPC proxy and faucet on the utility host |

## Sizing

The CPU cost per transaction is dominated by SLH-DSA verification (every validator verifies every
transaction once, at mempool admission, and caches the result). Consensus votes are ML-DSA-65
signatures, one per validator per vote. Storage grows with blocks: every finalized block and its
finalization certificate are kept (immutable archives, compressed). A testnet with light traffic
needs little: 4 vCPU and 8 to 16 GB RAM per validator is ample; 160 GB disk holds months of blocks
at testnet volumes.

Bandwidth: idle blocks are small (a header, a state root and a 3-of-4 ML-DSA-65 certificate), but a
full block is up to `max_block_bytes` (4 MiB by default) and every transaction with the default
ML-DSA-87 + SLH-DSA-SHAKE-256f suite is about 54 KB. Sustained full load would exceed the included
traffic of any plan below; testnet traffic will not come close.

## Costs (Hetzner Cloud list prices, EUR per month, excl. VAT, read from hetzner.com on 2026-12-07)

### Option A: budget, EU only, shared vCPU

| Role | Plan | Location | Spec | Price |
|---|---|---|---|---|
| validator-0, validator-1 | CPX32 | Helsinki (HEL1) | 4 vCPU, 8 GB, 160 GB NVMe, 20 TB | 2 x 30.49 |
| validator-2, validator-3 | CPX32 | Nuremberg (NBG1) | 4 vCPU, 8 GB, 160 GB NVMe, 20 TB | 2 x 35.99 |
| utility (proxy, faucet, metrics) | CPX22 | Helsinki (HEL1) | 2 vCPU, 4 GB, 80 GB NVMe, 20 TB | 16.99 |
| **Total** | | | | **149.95** |

### Option B: dedicated vCPU, EU + US

| Role | Plan | Location | Spec | Price |
|---|---|---|---|---|
| validator-0 | CCX23 | Helsinki (HEL1) | 4 dedicated vCPU, 16 GB, 160 GB | 73.49 |
| validator-1 | CCX23 | Nuremberg (NBG1) | 4 dedicated vCPU, 16 GB, 160 GB | 86.49 |
| validator-2 | CCX23 | Hillsboro (HIL) | 4 dedicated vCPU, 16 GB, 160 GB, 2 TB | 87.99 |
| validator-3 | CCX23 | Ashburn (ASH) | 4 dedicated vCPU, 16 GB, 160 GB, 2 TB | 87.99 |
| utility | CPX22 | Helsinki (HEL1) | 2 vCPU, 4 GB, 80 GB | 16.99 |
| **Total** | | | | **352.95** |

Not included: VAT, any public IPv4 fee, a domain name, snapshots/backups. Prices change; check the
console before ordering.

## Launch steps

1. Each validator host: `qstate-chain keygen --out validator.key`; send only the printed public key.
2. Fill a copy of `genesis.template.toml`: chain id, network name, every TO_SET economic parameter
   (supply allocations, fee, fee collector, block reward, reward addresses), validator keys and
   public p2p addresses. `qstate-chain genesis show genesis.toml` must pass and print the same
   genesis hash on every host.
3. Start validators: `qstate-chain node --public --genesis genesis.toml --key validator.key
   --data /var/lib/qstate-chain --rpc 127.0.0.1:8545` under systemd with `Restart=always`.
4. Utility host: reverse proxy (TLS) to one validator's RPC; faucet wallet funded at genesis.
5. Watch `/stats` (block time, finality percentiles) and `/status` on every validator.
