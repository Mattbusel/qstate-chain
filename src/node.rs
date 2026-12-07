//! Node state shared by consensus, the mempool, gossip and the RPC server.
//!
//! The consensus application executes blocks against post-states kept in memory per block digest
//! (blocks can be proposed and verified on top of parents that are not finalized yet). Finalized
//! blocks advance the canonical state, which is persisted as a snapshot after every block (before
//! the block is acknowledged to marshal, so a restart never skips a block), and are indexed for the
//! RPC (headers and receipts, not raw signatures).

use crate::genesis::Genesis;
use crate::mempool::{Admission, Mempool};
use crate::payload::{ChainTx, Payload};
use crate::state::{addr, Receipt, SigCheck, State, StateSnap, Verify};
use crate::types::{Block, PublicKey};
use anyhow::{anyhow, ensure, Context as _, Result};
use commonware_codec::Encode;
use commonware_cryptography::{sha256::Digest, Digestible};
use futures::channel::mpsc::UnboundedSender;
use qstate::chain::{AccountId, SignedTransaction};
use qstate::policy::{KeySet, ThresholdApproval};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Most verified signatures remembered (keyed by wtxid and key set fingerprint).
const SIG_CACHE_LIMIT: usize = 200_000;
/// Admission refuses nonces this far beyond the account's next nonce (retried later).
const MAX_NONCE_AHEAD: u64 = 10_000;
/// Peer transactions waiting for a retry after a transient rejection.
const RETRY_LIMIT: usize = 20_000;
/// Finalized heights a peer transaction is retried for.
const RETRY_ATTEMPTS: u8 = 50;
/// Pooled transactions are resent to peers every this many finalized heights.
const REBROADCAST_EVERY: u64 = 10;
/// Most transactions resent per upkeep round.
const REBROADCAST_MAX: usize = 512;
/// Finalized heights whose post-states stay cached behind the tip.
const STATE_RETENTION: u64 = 32;
/// Finality samples kept for the stats endpoint.
const STATS_WINDOW: usize = 10_000;

/// What the RPC serves about one finalized block.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlockInfo {
    pub height: u64,
    pub digest: String,
    pub parent: String,
    pub view: u64,
    /// Proposer's consensus key fingerprint (first 16 hex chars of SHA-256 of the ML-DSA-65 key).
    pub proposer: String,
    /// Proposer's block timestamp (ms since the Unix epoch).
    pub timestamp: u64,
    /// Local wall clock when this node saw the block finalized (ms since the Unix epoch).
    pub finalized_at: u64,
    pub state_root: String,
    pub size_bytes: usize,
    pub tx_count: usize,
    pub receipts: Vec<Receipt>,
}

/// Finality latency and block interval samples, measured by this node.
#[derive(Default)]
pub struct Stats {
    /// (height, block timestamp ms, local finalization time ms, tx count, block bytes)
    pub samples: VecDeque<(u64, u64, u64, usize, usize)>,
}

#[derive(Serialize)]
pub struct StatsReport {
    pub blocks: usize,
    pub first_height: u64,
    pub last_height: u64,
    /// Mean interval between consecutive finalized block timestamps (ms).
    pub block_time_ms_mean: f64,
    /// Block timestamp (set by the proposer when it builds the block) to local finalization (ms).
    pub finality_ms_p50: u64,
    pub finality_ms_p95: u64,
    pub finality_ms_max: u64,
    pub txs: usize,
    /// Transactions per second over the window (txs / timestamp span).
    pub tps_window: f64,
    pub mean_block_bytes: f64,
}

impl Stats {
    pub fn report(&self, from_height: u64) -> StatsReport {
        let s: Vec<_> = self.samples.iter().filter(|x| x.0 >= from_height).collect();
        let n = s.len();
        let mut fin: Vec<u64> = s.iter().map(|x| x.2.saturating_sub(x.1)).collect();
        fin.sort_unstable();
        let pct = |p: f64| -> u64 {
            if fin.is_empty() {
                0
            } else {
                fin[((fin.len() - 1) as f64 * p).round() as usize]
            }
        };
        let span_ms = if n >= 2 {
            s[n - 1].1.saturating_sub(s[0].1)
        } else {
            0
        };
        let txs: usize = s.iter().map(|x| x.3).sum();
        // Transactions in the first block of the window were produced before the span started.
        let txs_in_span: usize = s.iter().skip(1).map(|x| x.3).sum();
        StatsReport {
            blocks: n,
            first_height: s.first().map(|x| x.0).unwrap_or(0),
            last_height: s.last().map(|x| x.0).unwrap_or(0),
            block_time_ms_mean: if n >= 2 {
                span_ms as f64 / (n - 1) as f64
            } else {
                0.0
            },
            finality_ms_p50: pct(0.5),
            finality_ms_p95: pct(0.95),
            finality_ms_max: fin.last().copied().unwrap_or(0),
            txs,
            tps_window: if span_ms > 0 {
                txs_in_span as f64 * 1000.0 / span_ms as f64
            } else {
                0.0
            },
            mean_block_bytes: if n > 0 {
                s.iter().map(|x| x.4).sum::<usize>() as f64 / n as f64
            } else {
                0.0
            },
        }
    }
}

pub struct Inner {
    /// Last finalized block digest and its post-state.
    pub finalized_digest: Digest,
    pub finalized: Arc<State>,
    /// Post-states of blocks proposed or verified but not finalized yet (and the finalized tip).
    pub states: HashMap<Digest, Arc<State>>,
    /// Receipts of blocks executed but not finalized yet (moved to the index on finalization).
    pub pending_receipts: HashMap<Digest, Vec<Receipt>>,
    pub mempool: Mempool,
    /// Finalized block index for the RPC.
    pub blocks: BTreeMap<u64, Arc<BlockInfo>>,
    /// txid -> (height, index in block)
    pub txs: HashMap<String, (u64, usize)>,
    pub stats: Stats,
    sig_cache: HashMap<([u8; 32], [u8; 32]), ThresholdApproval>,
    sig_cache_order: VecDeque<([u8; 32], [u8; 32])>,
}

pub struct Node {
    pub genesis: Genesis,
    pub genesis_hash: Digest,
    pub genesis_block: Block,
    /// Validator consensus keys and the account their block rewards go to.
    rewards: Vec<(PublicKey, Option<AccountId>)>,
    /// Where snapshots and the block index live (None = memory only, for simulations).
    data_dir: Option<PathBuf>,
    pub inner: Mutex<Inner>,
    /// Outbound transaction gossip (set by the node runner).
    gossip: Mutex<Option<UnboundedSender<Vec<u8>>>>,
    /// Peer transactions rejected for a transient reason: (raw, finalized height, attempts).
    retry: Mutex<Vec<(Vec<u8>, u64, u8)>>,
}

#[derive(Serialize, Deserialize)]
struct Snapshot {
    digest: String,
    state: StateSnap,
}

/// An admission failure that a later finalized block may cure.
#[derive(Debug)]
pub struct Transient(pub String);

impl std::fmt::Display for Transient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Transient {}

fn transient(msg: String) -> anyhow::Error {
    anyhow::Error::new(Transient(msg))
}

pub fn is_transient(e: &anyhow::Error) -> bool {
    e.downcast_ref::<Transient>().is_some()
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

pub fn proposer_id(pk: &PublicKey) -> String {
    use commonware_cryptography::{Hasher, Sha256};
    let enc = pk.encode();
    let bytes: &[u8] = enc.as_ref();
    hex::encode(&Sha256::hash(&[bytes])[..8])
}

impl Node {
    /// Build the node state from the genesis file, restoring the last finalized snapshot and the
    /// block index from `data_dir` when present.
    pub fn open(
        genesis: Genesis,
        data_dir: Option<PathBuf>,
        mempool_limit: usize,
    ) -> Result<Arc<Self>> {
        let genesis_hash = genesis.hash();
        let genesis_block = genesis.block()?;
        let keys = genesis.validator_keys()?;
        let mut rewards = Vec::new();
        for (v, k) in genesis.validators.iter().zip(keys) {
            let to = if v.reward_address.trim().is_empty() {
                None
            } else {
                Some(crate::state::parse_addr(&v.reward_address)?)
            };
            rewards.push((k, to));
        }

        let mut finalized_digest = genesis_block.digest();
        let mut finalized = Arc::new(genesis.initial_state()?);
        let mut blocks = BTreeMap::new();
        let mut txs = HashMap::new();
        if let Some(dir) = &data_dir {
            std::fs::create_dir_all(dir)?;
            let snap_path = dir.join("state.json");
            if snap_path.exists() {
                let raw = std::fs::read_to_string(&snap_path)?;
                let snap: Snapshot =
                    serde_json::from_str(&raw).context("state snapshot does not parse")?;
                let st = State::from_snap(&snap.state)?;
                ensure!(
                    st.chain_id == genesis.chain_id,
                    "snapshot belongs to another chain"
                );
                let d = hex::decode(&snap.digest)?;
                finalized_digest = commonware_codec::DecodeExt::decode(d)
                    .map_err(|e| anyhow!("bad snapshot digest: {e:?}"))?;
                finalized = Arc::new(st);
            }
            let idx_path = dir.join("blocks.jsonl");
            if idx_path.exists() {
                let raw = std::fs::read_to_string(&idx_path)?;
                for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                    let Ok(b) = serde_json::from_str::<BlockInfo>(line) else {
                        // A torn last line after a crash: the snapshot decides what is final.
                        continue;
                    };
                    if b.height > finalized.height {
                        continue;
                    }
                    for (i, r) in b.receipts.iter().enumerate() {
                        txs.insert(r.txid.clone(), (b.height, i));
                    }
                    blocks.insert(b.height, Arc::new(b));
                }
            }
        }
        let mut states = HashMap::new();
        states.insert(finalized_digest, finalized.clone());
        let inner = Inner {
            finalized_digest,
            finalized,
            states,
            pending_receipts: HashMap::new(),
            mempool: Mempool::new(mempool_limit),
            blocks,
            txs,
            stats: Stats::default(),
            sig_cache: HashMap::new(),
            sig_cache_order: VecDeque::new(),
        };
        Ok(Arc::new(Node {
            genesis,
            genesis_hash,
            genesis_block,
            rewards,
            data_dir,
            inner: Mutex::new(inner),
            gossip: Mutex::new(None),
            retry: Mutex::new(Vec::new()),
        }))
    }

    pub fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn reward_to(&self, leader: &PublicKey) -> Option<AccountId> {
        self.rewards
            .iter()
            .find(|(k, _)| k == leader)
            .and_then(|(_, a)| *a)
    }

    pub fn finalized(&self) -> (Digest, Arc<State>) {
        let g = self.lock();
        (g.finalized_digest, g.finalized.clone())
    }

    pub fn cached_state(&self, digest: &Digest) -> Option<Arc<State>> {
        self.lock().states.get(digest).cloned()
    }

    pub fn cache_state(&self, digest: Digest, st: Arc<State>, receipts: Vec<Receipt>) {
        let mut g = self.lock();
        if st.height <= g.finalized.height {
            return;
        }
        g.states.insert(digest, st);
        g.pending_receipts.insert(digest, receipts);
    }

    /// Execute `block` on top of `parent_state`, returning the post-state and receipts if every
    /// transaction applies and the payload's state root matches.
    pub fn execute(&self, parent_state: &State, block: &Block) -> Result<(State, Vec<Receipt>)> {
        let payload = Payload::from_bytes(&block.data)?;
        let c = &self.genesis.consensus;
        ensure!(
            payload.txs.len() <= c.max_block_txs as usize,
            "block has {} transactions, limit {}",
            payload.txs.len(),
            c.max_block_txs
        );
        self.preverify(parent_state, &payload.txs);
        let (st, receipts) = parent_state.execute_block(
            block.height.get(),
            &payload.txs,
            self.reward_to(&block.context.leader),
            self.genesis.block_reward,
            self,
        )?;
        ensure!(
            st.root() == payload.state_root,
            "state root mismatch at height {}",
            block.height.get()
        );
        Ok((st, receipts))
    }

    /// Verify the signatures of every uncached transaction in parallel against the key sets in
    /// `st` (rotations inside the same block are re-checked sequentially during execution).
    fn preverify(&self, st: &State, txs: &[Vec<u8>]) {
        use rayon::prelude::*;
        let todo: Vec<(ChainTx, KeySet)> = txs
            .iter()
            .filter_map(|raw| ChainTx::from_bytes(raw).ok())
            .filter_map(|ctx| st.authorizing_keyset(&ctx).ok().map(|k| (ctx, k)))
            .filter(|(ctx, k)| self.cached_approval(&ctx.stx, k).is_none())
            .collect();
        if todo.len() < 2 {
            return;
        }
        let results: Vec<_> = todo
            .par_iter()
            .map(|(ctx, k)| (ctx.stx.wtxid(), k.fingerprint(), Verify.check(k, &ctx.stx)))
            .collect();
        let mut g = self.lock();
        for (w, f, r) in results {
            if let Ok(a) = r {
                g.remember(w, f, a);
            }
        }
    }

    fn cached_approval(
        &self,
        stx: &SignedTransaction,
        keyset: &KeySet,
    ) -> Option<ThresholdApproval> {
        let key = (stx.wtxid(), keyset.fingerprint());
        self.lock().sig_cache.get(&key).cloned()
    }

    /// Admit a transaction to the mempool after checking it against the finalized state (format,
    /// chain id, key set, nonce not already used, expiry, fee and post-quantum signatures).
    /// Failures that a later finalized block can cure (unknown account, key set not revealed yet,
    /// a newer key set epoch, nonce far ahead, balance not arrived yet) are [`Transient`].
    pub fn admit(&self, raw: &[u8]) -> Result<Admission> {
        let ctx = ChainTx::from_bytes(raw)?;
        let tx = &ctx.stx.tx;
        let finalized = self.finalized().1;
        ensure!(
            tx.chain_id == finalized.chain_id,
            "wrong chain: chain is {}, transaction is for {}",
            finalized.chain_id,
            tx.chain_id
        );
        ensure!(
            tx.expiry_height > finalized.height,
            "expired at height {} (chain is at {})",
            tx.expiry_height,
            finalized.height
        );
        let Some(acct) = finalized.accounts.get(&tx.account) else {
            return Err(transient(format!("unknown account {}", addr(&tx.account))));
        };
        ensure!(
            tx.nonce >= acct.nonce,
            "nonce {} already used (account is at {})",
            tx.nonce,
            acct.nonce
        );
        if tx.nonce >= acct.nonce + MAX_NONCE_AHEAD {
            return Err(transient(format!(
                "nonce {} too far ahead (account is at {})",
                tx.nonce, acct.nonce
            )));
        }
        if acct.keyset.is_none() && ctx.keyset.is_none() {
            return Err(transient(
                "account key set not revealed on chain yet".to_string(),
            ));
        }
        let keyset = finalized.authorizing_keyset(&ctx)?;
        if tx.epoch > keyset.epoch() {
            return Err(transient(format!(
                "key set epoch {} not active yet (account is at {})",
                tx.epoch,
                keyset.epoch()
            )));
        }
        ensure!(
            tx.epoch == keyset.epoch(),
            "stale key set epoch: account is at epoch {}, transaction says {}",
            keyset.epoch(),
            tx.epoch
        );
        let need = match &tx.payload {
            qstate::chain::Payload::Transfer { amount, .. } => amount.saturating_add(finalized.fee),
            _ => finalized.fee,
        };
        if acct.balance < need {
            return Err(transient(format!(
                "insufficient balance: have {}, need {}",
                acct.balance, need
            )));
        }
        let wtxid = ctx.stx.wtxid();
        if self.lock().mempool.contains(&wtxid) {
            return Ok(Admission::Duplicate);
        }
        self.check(&keyset, &ctx.stx)?;
        let mut g = self.lock();
        Ok(g.mempool
            .insert(tx.account, tx.nonce, wtxid, raw.to_vec(), finalized.height))
    }

    /// Admit a transaction received from a peer; transient rejections are retried after later
    /// finalized blocks (the peer may simply be ahead of this node).
    pub fn admit_from_peer(&self, raw: Vec<u8>) -> Result<Admission> {
        match self.admit(&raw) {
            Err(e) if is_transient(&e) => {
                let height = self.finalized().1.height;
                let mut q = self.retry.lock().unwrap_or_else(|e| e.into_inner());
                if q.len() < RETRY_LIMIT {
                    q.push((raw, height, 0));
                }
                Err(e)
            }
            r => r,
        }
    }

    /// Hand the gossip task's outbound queue to the node.
    pub fn set_gossip(&self, tx: UnboundedSender<Vec<u8>>) {
        *self.gossip.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
    }

    /// Send a transaction to every peer.
    pub fn broadcast(&self, raw: Vec<u8>) {
        if let Some(g) = self
            .gossip
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            let _ = g.unbounded_send(raw);
        }
    }

    /// Periodic upkeep (called a few times per second by the gossip task): retry transient
    /// rejections once the finalized height has moved, and rebroadcast transactions that are still
    /// waiting in the pool. Returns (retried, admitted, rebroadcast).
    pub fn maintain(&self) -> (usize, usize, usize) {
        let height = self.finalized().1.height;
        let due: Vec<(Vec<u8>, u64, u8)> = {
            let mut q = self.retry.lock().unwrap_or_else(|e| e.into_inner());
            let (now, later): (Vec<_>, Vec<_>) = q.drain(..).partition(|(_, h, _)| *h < height);
            *q = later;
            now
        };
        let retried = due.len();
        let mut admitted = 0;
        for (raw, _, attempts) in due {
            match self.admit(&raw) {
                Ok(Admission::Added) => admitted += 1,
                Err(e) if is_transient(&e) && attempts + 1 < RETRY_ATTEMPTS => {
                    let mut q = self.retry.lock().unwrap_or_else(|e| e.into_inner());
                    q.push((raw, height, attempts + 1));
                }
                _ => {}
            }
        }
        let resend =
            self.lock()
                .mempool
                .rebroadcast_due(height, REBROADCAST_EVERY, REBROADCAST_MAX);
        let n = resend.len();
        for raw in resend {
            self.broadcast(raw.to_vec());
        }
        (retried, admitted, n)
    }

    /// Choose transactions for a block on top of `parent_state`, applying each one; returns the
    /// post-state (without the reward), the chosen transactions and their receipts.
    pub fn build(
        &self,
        parent_state: &State,
        height: u64,
    ) -> Result<(State, Vec<Vec<u8>>, Vec<Receipt>)> {
        let c = &self.genesis.consensus;
        let mut st = parent_state.child(height)?;
        let candidates = self
            .lock()
            .mempool
            .candidates(|id| parent_state.accounts.get(id).map(|a| a.nonce));
        // Leave room for the payload header and length prefixes.
        let budget = (c.max_block_bytes as usize).saturating_sub(1024);
        let mut used = 0usize;
        let mut chosen = Vec::new();
        let mut receipts = Vec::new();
        let mut stale = Vec::new();
        let mut blocked: std::collections::HashSet<AccountId> = Default::default();
        for (account, nonce, wtxid, raw) in candidates {
            if chosen.len() >= c.max_block_txs as usize {
                break;
            }
            if blocked.contains(&account) {
                continue;
            }
            if used + raw.len() + 4 > budget {
                blocked.insert(account);
                continue;
            }
            let Ok(ctx) = ChainTx::from_bytes(&raw) else {
                stale.push(wtxid);
                continue;
            };
            let expected = st.accounts.get(&account).map(|a| a.nonce).unwrap_or(0);
            if nonce > expected {
                // A gap: later nonces of this account wait for the missing one.
                blocked.insert(account);
                continue;
            }
            match st.apply_tx(&ctx, self) {
                Ok(r) => {
                    used += raw.len() + 4;
                    receipts.push(r);
                    chosen.push(raw.to_vec());
                }
                Err(_) => {
                    stale.push(wtxid);
                    blocked.insert(account);
                }
            }
        }
        if !stale.is_empty() {
            let mut g = self.lock();
            for w in stale {
                g.mempool.remove(&w);
            }
        }
        Ok((st, chosen, receipts))
    }

    /// Commit a finalized block: advance the canonical state, persist it, index the block, prune
    /// the mempool and the state cache. Duplicate deliveries are ignored.
    pub fn finalize(&self, block: &Block) -> Result<()> {
        let height = block.height.get();
        let digest = block.digest();
        let (fin_digest, fin_state) = self.finalized();
        if height <= fin_state.height {
            return Ok(());
        }
        ensure!(
            height == fin_state.height + 1 && block.parent == fin_digest,
            "finalized block {} does not extend the finalized tip {}",
            height,
            fin_state.height
        );
        let cached = {
            let g = self.lock();
            g.states
                .get(&digest)
                .cloned()
                .zip(g.pending_receipts.get(&digest).cloned())
        };
        let (st, receipts) = match cached {
            Some((s, r)) => (s, r),
            None => {
                let (s, r) = self
                    .execute(&fin_state, block)
                    .with_context(|| format!("finalized block {height} does not execute"))?;
                (Arc::new(s), r)
            }
        };
        let payload = Payload::from_bytes(&block.data)?;
        let finalized_at = now_ms();
        let info = BlockInfo {
            height,
            digest: hex::encode(digest),
            parent: hex::encode(block.parent),
            view: block.context.round.view().get(),
            proposer: proposer_id(&block.context.leader),
            timestamp: block.timestamp,
            finalized_at,
            state_root: hex::encode(payload.state_root),
            size_bytes: block.encode().len(),
            tx_count: payload.txs.len(),
            receipts,
        };

        // Persist before the in-memory commit (and before marshal gets its acknowledgement).
        if let Some(dir) = &self.data_dir {
            let snap = Snapshot {
                digest: hex::encode(digest),
                state: st.to_snap(),
            };
            let tmp = dir.join("state.json.tmp");
            std::fs::write(&tmp, serde_json::to_vec(&snap)?)?;
            std::fs::rename(&tmp, dir.join("state.json"))?;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(dir.join("blocks.jsonl"))?;
            f.write_all(serde_json::to_string(&info)?.as_bytes())?;
            f.write_all(b"\n")?;
        }

        let mut g = self.lock();
        g.finalized = st.clone();
        g.finalized_digest = digest;
        // Keep recent post-states (including a few finalized ones) so verifications that are
        // walking back through ancestry while this block finalizes still find their base.
        g.states.retain(|_, s| s.height + STATE_RETENTION > height);
        g.states.insert(digest, st.clone());
        g.pending_receipts.remove(&digest);
        let live: std::collections::HashSet<Digest> = g
            .states
            .iter()
            .filter(|(_, s)| s.height > height)
            .map(|(d, _)| *d)
            .collect();
        g.pending_receipts.retain(|d, _| live.contains(d));
        for (i, r) in info.receipts.iter().enumerate() {
            g.txs.insert(r.txid.clone(), (height, i));
        }
        let finalized_state = st.clone();
        g.mempool.prune(
            |id| finalized_state.accounts.get(id).map(|a| a.nonce),
            height,
        );
        g.stats.samples.push_back((
            height,
            block.timestamp,
            finalized_at,
            info.tx_count,
            info.size_bytes,
        ));
        while g.stats.samples.len() > STATS_WINDOW {
            g.stats.samples.pop_front();
        }
        g.blocks.insert(height, Arc::new(info));
        Ok(())
    }
}

impl Inner {
    fn remember(&mut self, wtxid: [u8; 32], fp: [u8; 32], a: ThresholdApproval) {
        if self.sig_cache.insert((wtxid, fp), a).is_none() {
            self.sig_cache_order.push_back((wtxid, fp));
            while self.sig_cache_order.len() > SIG_CACHE_LIMIT {
                if let Some(old) = self.sig_cache_order.pop_front() {
                    self.sig_cache.remove(&old);
                }
            }
        }
    }
}

impl SigCheck for Node {
    fn check(&self, keyset: &KeySet, stx: &SignedTransaction) -> Result<ThresholdApproval> {
        let key = (stx.wtxid(), keyset.fingerprint());
        if let Some(a) = self.lock().sig_cache.get(&key).cloned() {
            return Ok(a);
        }
        let a = Verify.check(keyset, stx)?;
        self.lock().remember(key.0, key.1, a.clone());
        Ok(a)
    }
}
