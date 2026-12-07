# Notices

qstate-chain is MIT licensed (see `LICENSE`).

Parts of this repository are adapted from **alto** by Commonware, Inc.
(https://github.com/commonwarexyz/alto, commit `2f49f19`, the post-quantum `pq` proof of concept),
Copyright (c) 2025 Commonware, Inc., dual-licensed MIT OR Apache-2.0. The license texts are in
`LICENSES/`. Adapted files carry a header naming the alto file they come from:

- `src/types.rs` (block and consensus types)
- `src/engine.rs` (consensus, marshal and broadcast wiring)
- `src/application.rs` (proposal pacing and timestamp rules)
- `src/run.rs` (validator p2p setup)

The node depends on the Commonware monorepo (https://github.com/commonwarexyz/monorepo, revision
`5cdbe61c966c953d7e5ce5aee7f96c3afc315e33`, MIT OR Apache-2.0) and on qstate
(https://crates.io/crates/qstate, MIT).
