//! The consensus application: builds blocks from the mempool, re-executes blocks proposed by other
//! validators (signatures, nonces, balances and the state root), and commits finalized blocks.
//!
//! Proposal pacing and timestamp rules follow Commonware's alto (chain/src/application.rs at
//! commit 2f49f19), Copyright (c) 2025 Commonware, Inc., MIT OR Apache-2.0.

use crate::node::Node;
use crate::payload::Payload;
use crate::state::State;
use crate::types::{Block, Context, Scheme};
use commonware_actor::Feedback;
use commonware_consensus::{
    marshal::{ancestry::Ancestry, Update},
    Application as ConsensusApplication, Reporter,
};
use commonware_cryptography::Digestible;
use commonware_runtime::{Clock, Metrics, Spawner, Storage};
use commonware_utils::{Acknowledgement, SystemTimeExt};
use futures::StreamExt;
use rand::Rng;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tracing::{debug, error, info, warn};

/// Fixed consensus cutoff for block timestamps: 2200-01-01T00:00:00Z (as in alto).
const MAX_BLOCK_TIMESTAMP_MS: u64 = 7_258_118_400_000;
/// A block may carry a timestamp up to this far ahead of a verifier's clock; verifiers wait it out.
const MAX_FUTURE_SKEW_MS: u64 = 1_000;

#[derive(Clone)]
pub struct App {
    node: Arc<Node>,
}

impl App {
    pub fn new(node: Arc<Node>) -> Self {
        App { node }
    }

    /// Post-state of `first`: from the cache, or by re-executing the blocks between the nearest
    /// ancestor with a known state and `first`. None if `first` does not extend the chain this node
    /// knows (or one of the blocks on the way is invalid).
    async fn state_for(
        &self,
        first: Arc<Block>,
        ancestry: &mut (impl Ancestry<Block> + Unpin),
    ) -> Option<Arc<State>> {
        let mut pending = Vec::new();
        let mut cur = first;
        let base = loop {
            if let Some(st) = self.node.cached_state(&cur.digest()) {
                break st;
            }
            let fin_height = self.node.finalized().1.height;
            if cur.height.get() <= fin_height {
                warn!(
                    height = cur.height.get(),
                    "block does not extend the finalized chain"
                );
                return None;
            }
            pending.push(cur);
            cur = ancestry.next().await?;
        };
        let mut st = base;
        for b in pending.into_iter().rev() {
            match self.node.execute(&st, &b) {
                Ok((s, receipts)) => {
                    let s = Arc::new(s);
                    self.node.cache_state(b.digest(), s.clone(), receipts);
                    st = s;
                }
                Err(e) => {
                    warn!(height = b.height.get(), error = %format!("{e:#}"), "invalid block");
                    return None;
                }
            }
        }
        Some(st)
    }
}

impl<E> ConsensusApplication<E> for App
where
    E: Rng + Spawner + Metrics + Clock + Storage,
{
    type SigningScheme = Scheme;
    type Context = Context;
    type Block = Block;
    type Input = ();

    async fn propose(
        &mut self,
        (runtime_context, context): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
        _input: Self::Input,
    ) -> Option<Self::Block> {
        let parent = ancestry.next().await?;
        let parent_state = self.state_for(parent.clone(), &mut ancestry).await?;

        // Pace each proposal from its parent's timestamp.
        let block_time_ms = self.node.genesis.consensus.block_time_ms;
        let min_timestamp = parent.timestamp.checked_add(block_time_ms)?;
        let mut current = runtime_context.current().epoch_millis();
        if current < min_timestamp {
            let deadline =
                SystemTime::UNIX_EPOCH.checked_add(Duration::from_millis(min_timestamp))?;
            runtime_context.sleep_until(deadline).await;
            current = runtime_context.current().epoch_millis();
        }
        current = current.max(min_timestamp);
        if current > MAX_BLOCK_TIMESTAMP_MS {
            error!("proposed timestamp exceeded maximum");
            return None;
        }

        let height = parent.height.get() + 1;
        let (mut st, txs, receipts) = match self.node.build(&parent_state, height) {
            Ok(x) => x,
            Err(e) => {
                error!(error = %format!("{e:#}"), "block build failed");
                return None;
            }
        };
        if let Err(e) = st.credit_reward(
            self.node.reward_to(&context.leader),
            self.node.genesis.block_reward,
        ) {
            error!(error = %format!("{e:#}"), "block reward failed");
            return None;
        }
        let payload = Payload {
            state_root: st.root(),
            txs,
        };
        let tx_count = payload.txs.len();
        let block = Block::new(
            context,
            parent.digest(),
            parent.height.next(),
            current,
            payload.to_bytes().into(),
        );
        debug!(height, txs = tx_count, "proposed block");
        self.node
            .cache_state(block.digest(), Arc::new(st), receipts);
        Some(block)
    }

    async fn verify(
        &mut self,
        (runtime_context, _): (E, Self::Context),
        mut ancestry: impl Ancestry<Self::Block>,
    ) -> bool {
        let Some(block) = ancestry.next().await else {
            return false;
        };
        let Some(parent) = ancestry.next().await else {
            return false;
        };

        // Nondecreasing timestamps within the protocol's fixed range.
        if block.timestamp < parent.timestamp || block.timestamp > MAX_BLOCK_TIMESTAMP_MS {
            return false;
        }

        // Never reject on the local clock (the verdict gates certification and must be
        // deterministic across validators): wait until the timestamp is within the skew window.
        let deadline = SystemTime::UNIX_EPOCH
            + Duration::from_millis(block.timestamp.saturating_sub(MAX_FUTURE_SKEW_MS));
        runtime_context.sleep_until(deadline).await;

        // Our own proposal (or a block verified before) already has its post-state.
        if self.node.cached_state(&block.digest()).is_some() {
            return true;
        }
        let Some(parent_state) = self.state_for(parent, &mut ancestry).await else {
            return false;
        };
        match self.node.execute(&parent_state, &block) {
            Ok((st, receipts)) => {
                self.node
                    .cache_state(block.digest(), Arc::new(st), receipts);
                true
            }
            Err(e) => {
                warn!(height = block.height.get(), error = %format!("{e:#}"), "rejected block");
                false
            }
        }
    }
}

impl Reporter for App {
    type Activity = Update<Block>;

    fn report(&mut self, activity: Self::Activity) -> Feedback {
        if let Update::Block(block, ack) = activity {
            if let Err(e) = self.node.finalize(&block) {
                // The finalized chain does not execute on this node: its state has diverged and it
                // must not keep serving it.
                error!(height = block.height.get(), error = %format!("{e:#}"), "cannot apply finalized block");
                panic!("cannot apply finalized block {}: {e:#}", block.height.get());
            }
            let g = self.node.lock();
            if let Some(info) = g.blocks.get(&block.height.get()) {
                info!(
                    height = info.height,
                    txs = info.tx_count,
                    finality_ms = info.finalized_at.saturating_sub(info.timestamp),
                    digest = %&info.digest[..16],
                    "finalized"
                );
            }
            drop(g);
            ack.acknowledge();
        }
        Feedback::Ok
    }
}
