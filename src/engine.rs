//! Wires the application into Commonware's consensus stack: simplex (ML-DSA-65 votes and
//! certificates), marshal (ordered delivery of finalized blocks, backfill), buffered broadcast
//! (block dissemination) and the immutable archives that keep every finalized block and
//! finalization certificate.
//!
//! Adapted from Commonware's alto (chain/src/engine.rs at commit 2f49f19, the `pq` proof of
//! concept), Copyright (c) 2025 Commonware, Inc., MIT OR Apache-2.0. Changes: the application is
//! this chain's state machine, the genesis block comes from the genesis file, no indexer.

use crate::application::App;
use crate::node::Node;
use crate::types::{Block, Finalization, PublicKey, Scheme, EPOCH, EPOCH_LENGTH};
use commonware_broadcast::buffered;
use commonware_consensus::{
    marshal::{
        self,
        core::{Actor as MarshalActor, Mailbox as MarshalMailbox},
        resolver::handler,
        standard::{Deferred, Standard},
    },
    simplex::{
        self,
        elector::{self, RoundRobin},
        Engine as Consensus,
    },
    types::{Epoch, FixedEpocher, TermLength, ViewDelta},
};
use commonware_cryptography::{
    certificate::{ConstantProvider, Verifier as _},
    sha256::{Digest, Sha256},
    Digestible as _,
};
use commonware_p2p::{Blocker, Provider, Receiver, Sender};
use commonware_parallel::Strategy;
use commonware_resolver::TargetedResolver;
use commonware_runtime::{
    buffer::paged::{page_size, CacheRef},
    spawn_cell, BufferPooler, Clock, ContextCell, Handle, Metrics, Spawner, Storage,
};
use commonware_storage::archive::immutable;
use commonware_utils::{NZUsize, NZU64};
use futures::future::try_join_all;
use governor::clock::Clock as GClock;
use rand::{CryptoRng, Rng};
use std::{
    num::{NonZero, NonZeroUsize},
    sync::Arc,
    time::{Duration, Instant},
};
use tracing::{error, info, warn};

/// To better support peers near tip during network instability, we multiply
/// the consensus activity timeout by this factor.
const SYNCER_ACTIVITY_TIMEOUT_MULTIPLIER: u64 = 10;
const PRUNABLE_ITEMS_PER_SECTION: NonZero<u64> = NZU64!(4_096);
const IMMUTABLE_ITEMS_PER_SECTION: NonZero<u64> = NZU64!(262_144);
const FREEZER_TABLE_RESIZE_FREQUENCY: u8 = 4;
const FREEZER_TABLE_RESIZE_CHUNK_SIZE: u32 = 2u32.pow(16);
const FREEZER_JOURNAL_TARGET_SIZE: u64 = 1024 * 1024 * 1024;
const FREEZER_JOURNAL_COMPRESSION: Option<u8> = Some(3);
const REPLAY_BUFFER: NonZero<usize> = NZUsize!(8 * 1024 * 1024);
const WRITE_BUFFER: NonZero<usize> = NZUsize!(1024 * 1024);
const PAGE_CACHE_PHYSICAL_PAGE_SIZE: u32 = 4_096;
const PAGE_CACHE_PAGE_SIZE: NonZero<u16> = page_size(PAGE_CACHE_PHYSICAL_PAGE_SIZE);
const PAGE_CACHE_CAPACITY: NonZero<usize> = NZUsize!(4_096);
const MAX_REPAIR: NonZero<usize> = NZUsize!(20);
const MAX_PENDING_ACKS: NonZero<usize> = NZUsize!(16);
const STABLE_LEADER_STALL_TIMEOUT: Duration = Duration::from_secs(12);

/// Round-robin leader election with stable terms (post-quantum certificates carry no VRF seed, so
/// rotating VRF leaders are not available; same choice as alto's `pq` mode).
pub type StableElector = RoundRobin<Sha256>;

pub fn stable_elector(term_length: NonZero<u32>, optimistic_views: u64) -> StableElector {
    RoundRobin::default().with_term(
        TermLength::new(term_length),
        STABLE_LEADER_STALL_TIMEOUT,
        ViewDelta::new(optimistic_views),
    )
}

pub struct Config<
    B: Blocker<PublicKey = PublicKey>,
    P: Provider<PublicKey = PublicKey>,
    S: Strategy,
    L: elector::Config<Scheme>,
> {
    pub blocker: B,
    pub provider: P,
    pub partition_prefix: String,
    pub freezer_table_initial_size: u32,
    pub me: PublicKey,
    pub scheme: Scheme,
    pub elector: L,
    pub mailbox_size: usize,
    pub deque_size: usize,
    pub block_size: u32,
    pub leader_timeout: Duration,
    pub certification_timeout: Duration,
    pub nullify_retry: Duration,
    pub fetch_timeout: Duration,
    pub activity_timeout: ViewDelta,
    pub skip_timeout: Duration,
    pub strategy: S,
    pub node: Arc<Node>,
}

type Marshaled<E> = Deferred<E, Scheme, App, Block, FixedEpocher>;
type Reporter = MarshalMailbox<Scheme, Standard<Block>>;

#[allow(clippy::type_complexity)]
pub struct Engine<E, B, P, S, L>
where
    E: BufferPooler + Clock + GClock + Rng + CryptoRng + Spawner + Storage + Metrics,
    B: Blocker<PublicKey = PublicKey>,
    P: Provider<PublicKey = PublicKey>,
    S: Strategy,
    L: elector::Config<Scheme>,
{
    context: ContextCell<E>,
    buffer: buffered::Engine<E, PublicKey, Block, P>,
    buffer_mailbox: buffered::Mailbox<PublicKey, Block>,
    marshal: MarshalActor<
        E,
        Standard<Block>,
        ConstantProvider<Scheme, Epoch>,
        immutable::Archive<E, Digest, Finalization>,
        immutable::Archive<E, Digest, Arc<Block>>,
        FixedEpocher,
        S,
    >,
    marshaled: Marshaled<E>,
    consensus: Consensus<E, Scheme, L, B, Digest, Marshaled<E>, Marshaled<E>, Reporter, S>,
}

fn archive_config<C>(
    prefix: &str,
    name: &str,
    initial_size: u32,
    page_cache: CacheRef,
    codec_config: C,
) -> immutable::Config<C> {
    immutable::Config {
        metadata_partition: format!("{prefix}-{name}-metadata"),
        freezer_table_partition: format!("{prefix}-{name}-freezer-table"),
        freezer_table_initial_size: initial_size,
        freezer_table_resize_frequency: FREEZER_TABLE_RESIZE_FREQUENCY,
        freezer_table_resize_chunk_size: FREEZER_TABLE_RESIZE_CHUNK_SIZE,
        freezer_key_partition: format!("{prefix}-{name}-freezer-key-journal"),
        freezer_key_page_cache: page_cache,
        freezer_key_write_buffer: WRITE_BUFFER,
        freezer_value_partition: format!("{prefix}-{name}-freezer-value-journal"),
        freezer_value_write_buffer: WRITE_BUFFER,
        freezer_value_target_size: FREEZER_JOURNAL_TARGET_SIZE,
        freezer_value_compression: FREEZER_JOURNAL_COMPRESSION,
        ordinal_partition: format!("{prefix}-{name}-ordinal"),
        ordinal_write_buffer: WRITE_BUFFER,
        items_per_section: IMMUTABLE_ITEMS_PER_SECTION,
        codec_config,
        replay_buffer: REPLAY_BUFFER,
    }
}

impl<E, B, P, S, L> Engine<E, B, P, S, L>
where
    E: BufferPooler + Clock + GClock + Rng + CryptoRng + Spawner + Storage + Metrics,
    B: Blocker<PublicKey = PublicKey>,
    P: Provider<PublicKey = PublicKey>,
    S: Strategy,
    L: elector::Config<Scheme>,
{
    pub async fn new(context: E, cfg: Config<B, P, S, L>) -> Self {
        let mailbox_size =
            NonZeroUsize::new(cfg.mailbox_size).expect("mailbox size must be non-zero");
        assert!(
            Duration::from_millis(cfg.node.genesis.consensus.block_time_ms) < cfg.leader_timeout,
            "block time must be shorter than the leader timeout"
        );

        let (buffer, buffer_mailbox) = buffered::Engine::new(
            context.child("buffer"),
            buffered::Config {
                public_key: cfg.me,
                mailbox_size,
                deque_size: cfg.deque_size,
                priority: true,
                codec_config: Block::codec_config(cfg.block_size),
                peer_provider: cfg.provider,
            },
        );

        let page_cache = CacheRef::from_pooler(&context, PAGE_CACHE_PAGE_SIZE, PAGE_CACHE_CAPACITY);

        let start = Instant::now();
        let finalizations_by_height = immutable::Archive::init(
            context.child("finalizations_by_height"),
            archive_config(
                &cfg.partition_prefix,
                "finalizations-by-height",
                cfg.freezer_table_initial_size,
                page_cache.clone(),
                Scheme::certificate_codec_config_unbounded(),
            ),
        )
        .await
        .expect("failed to initialize finalizations archive");
        let finalized_blocks = immutable::Archive::init(
            context.child("finalized_blocks"),
            archive_config(
                &cfg.partition_prefix,
                "finalized-blocks",
                cfg.freezer_table_initial_size,
                page_cache.clone(),
                Block::codec_config(cfg.block_size),
            ),
        )
        .await
        .expect("failed to initialize finalized blocks archive");
        info!(elapsed = ?start.elapsed(), "restored archives");

        let scheme = cfg.scheme;
        let provider = ConstantProvider::new(scheme.clone());
        let epocher = FixedEpocher::new(EPOCH_LENGTH);
        let genesis = cfg.node.genesis_block.clone();
        let genesis_digest = genesis.digest();
        let (marshal, marshal_mailbox, _) = MarshalActor::init(
            context.child("marshal"),
            finalizations_by_height,
            finalized_blocks,
            marshal::Config {
                provider,
                epocher: epocher.clone(),
                partition_prefix: cfg.partition_prefix.clone(),
                mailbox_size,
                view_retention: ViewDelta::new(
                    cfg.activity_timeout
                        .get()
                        .saturating_mul(SYNCER_ACTIVITY_TIMEOUT_MULTIPLIER),
                ),
                start: marshal::Start::Genesis(Arc::new(genesis)),
                prunable_items_per_section: PRUNABLE_ITEMS_PER_SECTION,
                replay_buffer: REPLAY_BUFFER,
                key_write_buffer: WRITE_BUFFER,
                value_write_buffer: WRITE_BUFFER,
                block_codec_config: Block::codec_config(cfg.block_size),
                max_repair: MAX_REPAIR,
                max_pending_acks: MAX_PENDING_ACKS,
                page_cache: page_cache.clone(),
                strategy: cfg.strategy.clone(),
            },
        )
        .await;

        let app = App::new(cfg.node.clone());
        let marshaled = Marshaled::<E>::new(
            context.child("marshaled"),
            app,
            marshal_mailbox.clone(),
            epocher,
        );

        let consensus = Consensus::new(
            context.child("consensus"),
            simplex::Config {
                epoch: EPOCH,
                scheme,
                automaton: marshaled.clone(),
                relay: marshaled.clone(),
                reporter: marshal_mailbox.clone(),
                track_historical_votes: false,
                partition: format!("{}-consensus", cfg.partition_prefix),
                mailbox_size,
                floor: simplex::Floor::Genesis(genesis_digest),
                leader_timeout: cfg.leader_timeout,
                certification_timeout: cfg.certification_timeout,
                timeout_retry: cfg.nullify_retry,
                fetch_timeout: cfg.fetch_timeout,
                view_retention: cfg.activity_timeout,
                skip: simplex::SkipPolicy::Enabled {
                    timeout: cfg.skip_timeout,
                    budget: simplex::SkipBudget::Participants,
                },
                forward: simplex::ForwardPolicy::Disabled,
                replay_buffer: REPLAY_BUFFER,
                write_buffer: WRITE_BUFFER,
                blocker: cfg.blocker,
                page_cache,
                elector: cfg.elector,
                strategy: cfg.strategy,
            },
        );

        Self {
            context: ContextCell::new(context),
            buffer,
            buffer_mailbox,
            marshal,
            marshaled,
            consensus,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start(
        mut self,
        pending: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        recovered: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        resolver: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        broadcast: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        marshal: (
            handler::Receiver<Digest>,
            impl TargetedResolver<
                Key = handler::Key<Digest>,
                Subscriber = handler::Annotation,
                PublicKey = PublicKey,
            >,
        ),
    ) -> Handle<()> {
        spawn_cell!(
            self.context,
            self.run(pending, recovered, resolver, broadcast, marshal)
        )
    }

    #[allow(clippy::too_many_arguments)]
    async fn run(
        self,
        pending: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        recovered: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        resolver: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        broadcast: (
            impl Sender<PublicKey = PublicKey>,
            impl Receiver<PublicKey = PublicKey>,
        ),
        marshal: (
            handler::Receiver<Digest>,
            impl TargetedResolver<
                Key = handler::Key<Digest>,
                Subscriber = handler::Annotation,
                PublicKey = PublicKey,
            >,
        ),
    ) {
        let buffer_handle = self.buffer.start(broadcast);
        let marshal_handle = self
            .marshal
            .start(self.marshaled, self.buffer_mailbox, marshal);
        // The application starts before consensus so enqueued events can be handled on restart.
        let consensus_handle = self.consensus.start(pending, recovered, resolver);
        if let Err(e) = try_join_all(vec![buffer_handle, marshal_handle, consensus_handle]).await {
            error!(?e, "engine failed");
        } else {
            warn!("engine stopped");
        }
    }
}
