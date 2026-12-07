//! Validator process: authenticated post-quantum p2p, consensus engine, transaction gossip and the
//! RPC server.
//!
//! Network setup follows Commonware's alto validator (validator/src/main.rs at commit 2f49f19, `pq`
//! mode), Copyright (c) 2025 Commonware, Inc., MIT OR Apache-2.0: peers authenticate with their
//! ML-DSA-65 identity keys, the handshake's ephemeral key exchange is ML-KEM-768, records are
//! ChaCha20-Poly1305.

use crate::engine::{self, Engine};
use crate::genesis::{load_validator_key, Genesis};
use crate::node::Node;
use crate::types::{namespace, PublicKey, Scheme, EPOCH};
use anyhow::{anyhow, ensure, Context as _, Result};
use commonware_codec::{varint::UInt, EncodeSize};
use commonware_consensus::{marshal, types::ViewDelta};
use commonware_cryptography::{ml_kem::MlKem768, ChaCha20Poly1305, Signer};
use commonware_p2p::{
    authenticated::{discovery as authenticated, peer_set_limit},
    Ingress, Manager, Receiver, Recipients, Sender,
};
use commonware_parallel::Rayon;
use commonware_runtime::{tokio, Clock, Runner, Spawner, Supervisor as _};
use commonware_stream::{
    cups::{self, Cups},
    sake::{self, Sake},
    SakeCups,
};
use commonware_utils::{ordered::BiMap, ordered::Set, union_unique, NZUsize};
use futures::{channel::mpsc, future::try_join_all, StreamExt};
use governor::Quota;
use std::{net::SocketAddr, num::NonZeroU32, path::PathBuf, sync::Arc, time::Duration};
use tracing::{debug, error, info, warn};

const PENDING_CHANNEL: u64 = 0;
const RECOVERED_CHANNEL: u64 = 1;
const RESOLVER_CHANNEL: u64 = 2;
const BROADCASTER_CHANNEL: u64 = 3;
const MARSHAL_CHANNEL: u64 = 4;
const TX_CHANNEL: u64 = 5;

const BASE_CHANNEL_QUOTA_PER_SECOND: u32 = 1_500;
const BLOCK_CHANNEL_QUOTA_PER_SECOND: u32 = 3_000;
const TX_CHANNEL_QUOTA_PER_SECOND: u32 = 20_000;

const CERTIFICATION_TIMEOUT: Duration = Duration::from_secs(2);
const NULLIFY_RETRY: Duration = Duration::from_secs(10);
const ACTIVITY_TIMEOUT: ViewDelta = ViewDelta::new(256);
const SKIP_TIMEOUT: Duration = Duration::from_secs(11);
const FETCH_TIMEOUT: Duration = Duration::from_secs(2);
const MARSHAL_RESOLVER_TIMEOUT: Duration = Duration::from_secs(10);
const BASE_MAX_MESSAGE_SIZE: u32 = 1024 * 1024;
const FREEZER_TABLE_INITIAL_SIZE: u32 = 2u32.pow(16);
const OPTIMISTIC_VIEWS: u64 = 48;
const UPKEEP_INTERVAL: Duration = Duration::from_millis(200);

type Upgrader = SakeCups<crate::types::PrivateKey, ChaCha20Poly1305, MlKem768>;

pub struct NodeArgs {
    pub genesis: PathBuf,
    pub key: PathBuf,
    pub data: PathBuf,
    pub rpc: SocketAddr,
    /// Listen on this address instead of the validator's genesis p2p address.
    pub p2p_listen: Option<SocketAddr>,
    /// Use public-internet p2p settings (refuse private addresses) instead of local ones.
    pub public: bool,
    pub worker_threads: usize,
    pub signature_threads: usize,
    pub mempool_limit: usize,
}

pub fn max_message_size(block_bytes: u32) -> Result<u32> {
    let size = u64::from(BASE_MAX_MESSAGE_SIZE)
        + u64::from(block_bytes)
        + UInt(block_bytes).encode_size() as u64;
    let size = u32::try_from(size)?;
    ensure!(
        size <= authenticated::max_size::<Upgrader>(),
        "max_block_bytes exceeds the authenticated transport maximum"
    );
    Ok(size)
}

pub fn run(args: NodeArgs) -> Result<()> {
    let genesis = Genesis::load(&args.genesis)?;
    let signer = load_validator_key(&args.key)?;
    let me = signer.public_key();
    let keys = genesis.validator_keys()?;
    let idx = keys
        .iter()
        .position(|k| *k == me)
        .ok_or_else(|| anyhow!("this key is not a validator in the genesis file"))?;
    let my_addr: SocketAddr = genesis.validators[idx]
        .p2p_address
        .parse()
        .context("own p2p_address")?;
    let listen = args.p2p_listen.unwrap_or(my_addr);
    let max_message_size = max_message_size(genesis.consensus.max_block_bytes)?;
    let chain_ns = namespace(genesis.chain_id);
    let name = genesis.validators[idx].name.clone();
    let term_length = NonZeroU32::new(genesis.consensus.leader_term_length)
        .ok_or_else(|| anyhow!("leader_term_length"))?;
    let leader_timeout = Duration::from_millis(genesis.consensus.leader_timeout_ms);
    let block_bytes = genesis.consensus.max_block_bytes;

    std::fs::create_dir_all(&args.data)?;
    let node = Node::open(
        genesis.clone(),
        Some(args.data.join("app")),
        args.mempool_limit,
    )?;
    info!(
        validator = %name,
        chain_id = genesis.chain_id,
        genesis = %hex::encode(node.genesis_hash),
        height = node.finalized().1.height,
        "starting"
    );

    crate::rpc::spawn(args.rpc, node.clone())?;

    let cfg = tokio::Config::default()
        .with_tcp_nodelay(Some(true))
        .with_worker_threads(args.worker_threads)
        .with_max_blocking_threads(64)
        .with_storage_directory(args.data.join("store"))
        .with_catch_panics(false);
    let executor = tokio::Runner::new(cfg);
    executor.start(|context| async move {
        let p2p_namespace = union_unique(&chain_ns, b"_P2P");
        let bootstrappers: Vec<(PublicKey, Ingress)> = genesis
            .validators
            .iter()
            .zip(&keys)
            .filter(|(_, k)| **k != me)
            .map(|(v, k)| {
                (
                    k.clone(),
                    Ingress::Socket(v.p2p_address.parse().expect("validated")),
                )
            })
            .collect();
        let max_peers_per_set = peer_set_limit(&keys, &me);
        let handshake: Upgrader = Cups::new(
            Sake {
                signer: signer.clone(),
                kem: MlKem768::default(),
                synchrony_bound: Duration::from_secs(5),
                max_handshake_age: Duration::from_secs(10),
                version: sake::Version::V1,
            },
            cups::Version::V1,
        );
        let mut p2p_cfg = if args.public {
            authenticated::Config::recommended(
                handshake,
                &p2p_namespace,
                listen,
                my_addr,
                bootstrappers,
                max_peers_per_set,
                max_message_size,
            )
        } else {
            authenticated::Config::local(
                handshake,
                &p2p_namespace,
                listen,
                my_addr,
                bootstrappers,
                max_peers_per_set,
                max_message_size,
            )
        };
        p2p_cfg.mailbox_size = NZUsize!(1024);
        p2p_cfg.tracked_peer_sets = NZUsize!(1);
        let (mut network, mut oracle) =
            authenticated::Network::new(context.child("network"), p2p_cfg);
        let participants: Set<PublicKey> = Set::from_iter_dedup(keys.clone());
        oracle.track(EPOCH.get(), participants.clone());

        let q = |n: u32| Quota::per_second(NonZeroU32::new(n).expect("non-zero quota"));
        let pending = network.register(PENDING_CHANNEL, q(BASE_CHANNEL_QUOTA_PER_SECOND));
        let recovered = network.register(RECOVERED_CHANNEL, q(BASE_CHANNEL_QUOTA_PER_SECOND));
        let resolver = network.register(RESOLVER_CHANNEL, q(BASE_CHANNEL_QUOTA_PER_SECOND));
        let broadcaster = network.register(BROADCASTER_CHANNEL, q(BLOCK_CHANNEL_QUOTA_PER_SECOND));
        let marshal = network.register(MARSHAL_CHANNEL, q(BLOCK_CHANNEL_QUOTA_PER_SECOND));
        let txs = network.register(TX_CHANNEL, q(TX_CHANNEL_QUOTA_PER_SECOND));
        let p2p = network.start();

        let strategy = Rayon::new(NZUsize!(args.signature_threads)).expect("rayon pool");
        let marshal_resolver = marshal::resolver::p2p::init(
            context.child("marshal_resolver"),
            marshal::resolver::p2p::Config {
                public_key: me.clone(),
                peer_provider: oracle.clone(),
                blocker: oracle.clone(),
                mailbox_size: NZUsize!(1024),
                timeout: MARSHAL_RESOLVER_TIMEOUT,
                fetch_retry_timeout: Duration::from_millis(100),
                priority_requests: false,
                priority_responses: false,
            },
            marshal,
        );

        // Each validator's ML-DSA-65 identity key also signs its consensus votes.
        let signers = BiMap::try_from(
            participants
                .iter()
                .map(|k| (k.clone(), k.clone()))
                .collect::<Vec<_>>(),
        )
        .expect("participant keys are unique");
        let scheme =
            Scheme::signer(&chain_ns, signers, signer).expect("this validator is a participant");
        let engine = Engine::new(
            context.child("engine"),
            engine::Config {
                blocker: oracle.clone(),
                provider: oracle.clone(),
                partition_prefix: "engine".to_string(),
                freezer_table_initial_size: FREEZER_TABLE_INITIAL_SIZE,
                me: me.clone(),
                scheme,
                elector: engine::stable_elector(term_length, OPTIMISTIC_VIEWS),
                mailbox_size: 1024,
                deque_size: 10,
                block_size: block_bytes,
                leader_timeout,
                certification_timeout: CERTIFICATION_TIMEOUT,
                nullify_retry: NULLIFY_RETRY,
                fetch_timeout: FETCH_TIMEOUT,
                activity_timeout: ACTIVITY_TIMEOUT,
                skip_timeout: SKIP_TIMEOUT,
                strategy,
                node: node.clone(),
            },
        )
        .await
        .start(pending, recovered, resolver, broadcaster, marshal_resolver);

        let gossip = start_gossip(&context, node.clone(), txs);

        let mut handles = vec![p2p, engine];
        handles.extend(gossip);
        if let Err(e) = try_join_all(handles).await {
            error!(?e, "task failed");
        }
    });
    Ok(())
}

/// Transaction gossip: transactions accepted by this node's RPC go to every validator; transactions
/// from peers go through the same admission checks (signatures included) before entering the pool.
/// An upkeep task retries transient peer rejections and rebroadcasts transactions still waiting.
pub fn start_gossip<E: Spawner + Clock + commonware_runtime::Supervisor>(
    context: &E,
    node: Arc<Node>,
    (sender, mut receiver): (
        impl Sender<PublicKey = PublicKey>,
        impl Receiver<PublicKey = PublicKey>,
    ),
) -> Vec<commonware_runtime::Handle<()>> {
    let (outbound_tx, mut outbound) = mpsc::unbounded::<Vec<u8>>();
    node.set_gossip(outbound_tx);
    let mut sender_out = sender;
    let out = context.child("gossip_out").spawn(move |_| async move {
        while let Some(raw) = outbound.next().await {
            let sent = sender_out.send(Recipients::All, raw, false);
            debug!(peers = sent.len(), "gossiped transaction");
        }
    });
    let node_in = node.clone();
    let inbound = context
        .child("gossip_in")
        .dedicated()
        .spawn(move |_| async move {
            loop {
                match receiver.recv().await {
                    Ok((_peer, msg)) => match node_in.admit_from_peer(msg.as_ref().to_vec()) {
                        Ok(a) => debug!(?a, "peer transaction"),
                        Err(e) => debug!(error = %format!("{e:#}"), "peer transaction rejected"),
                    },
                    Err(e) => {
                        warn!(error = %e, "gossip receiver closed");
                        break;
                    }
                }
            }
        });
    let upkeep = context
        .child("gossip_upkeep")
        .dedicated()
        .spawn(move |ctx| async move {
            loop {
                ctx.sleep(UPKEEP_INTERVAL).await;
                let (retried, admitted, resent) = node.maintain();
                if retried + resent > 0 {
                    debug!(retried, admitted, resent, "mempool upkeep");
                }
            }
        });
    vec![out, inbound, upkeep]
}
