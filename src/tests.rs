//! Tests: the state machine (transfers, replay protection, key set reveal and rotation, rewards),
//! the wire formats, genesis handling, and a deterministic simulation of four validators running
//! the full consensus stack (Commonware simplex, marshal, ML-DSA-65 votes) over a simulated
//! network while finalizing a hybrid-signed transfer and a key set rotation.

use crate::genesis::{Allocation, ConsensusParams, Genesis, Validator};
use crate::mempool::Admission;
use crate::node::Node;
use crate::payload::{ChainTx, Payload};
use crate::state::{addr, State, Verify};
use crate::types::PrivateKey;
use crate::wallet::{parse_suite, Wallet};
use commonware_codec::Encode;
use commonware_cryptography::Signer;
use qstate::chain::{AccountId, Payload as QPayload};
use qstate::suite::SignatureSuite;

/// Small hybrid suite (ML-DSA-44 + SLH-DSA-SHAKE-128f) to keep tests fast; the chain logic does not
/// depend on the suite.
fn small() -> SignatureSuite {
    parse_suite("mldsa44+slh-shake-128f").unwrap()
}

const CHAIN: u64 = 99;

fn transfer(w: &Wallet, nonce: u64, to: AccountId, amount: u64, reveal: bool) -> ChainTx {
    w.sign(
        CHAIN,
        nonce,
        1_000,
        QPayload::Transfer { to, amount },
        reveal,
    )
    .unwrap()
}

fn genesis_state(w: &Wallet, balance: u64) -> State {
    let mut st = State::new(CHAIN, 10, None);
    st.allocate_address(w.account, balance).unwrap();
    st
}

#[test]
fn transfer_reveal_nonce_and_fee() {
    let alice = Wallet::generate(small(), 1, 1).unwrap();
    let bob = Wallet::generate(small(), 1, 1).unwrap();
    let st0 = genesis_state(&alice, 1_000);

    // First spend must reveal the key set.
    let no_reveal = transfer(&alice, 0, bob.account, 100, false);
    assert!(st0
        .execute_block(1, &[no_reveal.to_bytes()], None, 0, &Verify)
        .is_err());

    let t0 = transfer(&alice, 0, bob.account, 100, true);
    let (st1, r) = st0
        .execute_block(1, &[t0.to_bytes()], None, 0, &Verify)
        .unwrap();
    assert_eq!(r.len(), 1);
    assert_eq!(st1.accounts[&alice.account].balance, 1_000 - 100 - 10);
    assert_eq!(st1.accounts[&alice.account].nonce, 1);
    assert_eq!(st1.accounts[&bob.account].balance, 100);
    assert_eq!(st1.burned, 10);
    assert_eq!(st1.total_supply(), 1_000);
    assert_ne!(st0.root(), st1.root());

    // Replay of the same transaction: nonce already used.
    assert!(st1
        .execute_block(2, &[t0.to_bytes()], None, 0, &Verify)
        .is_err());
    // Once revealed, attaching the key set again is refused.
    let again = transfer(&alice, 1, bob.account, 1, true);
    assert!(st1
        .execute_block(2, &[again.to_bytes()], None, 0, &Verify)
        .is_err());
    // Insufficient balance.
    let big = transfer(&alice, 1, bob.account, 10_000, false);
    assert!(st1
        .execute_block(2, &[big.to_bytes()], None, 0, &Verify)
        .is_err());
    // A block is all-or-nothing.
    let ok = transfer(&alice, 1, bob.account, 1, false);
    assert!(st1
        .execute_block(2, &[ok.to_bytes(), big.to_bytes()], None, 0, &Verify)
        .is_err());
    // Wrong height sequence.
    assert!(st1
        .execute_block(5, &[ok.to_bytes()], None, 0, &Verify)
        .is_err());
}

#[test]
fn wrong_chain_expiry_and_forged_signature() {
    let alice = Wallet::generate(small(), 1, 1).unwrap();
    let mallory = Wallet::generate(small(), 1, 1).unwrap();
    let st0 = genesis_state(&alice, 1_000);

    let other_chain = alice
        .sign(
            CHAIN + 1,
            0,
            1_000,
            QPayload::Transfer {
                to: mallory.account,
                amount: 1,
            },
            true,
        )
        .unwrap();
    assert!(st0
        .execute_block(1, &[other_chain.to_bytes()], None, 0, &Verify)
        .is_err());

    let expired = alice
        .sign(
            CHAIN,
            0,
            0,
            QPayload::Transfer {
                to: mallory.account,
                amount: 1,
            },
            true,
        )
        .unwrap();
    assert!(st0
        .execute_block(1, &[expired.to_bytes()], None, 0, &Verify)
        .is_err());

    // Mallory signs a transaction for Alice's account with her own key: the reveal does not hash
    // to the address, and without a reveal the signatures do not verify against Alice's key set.
    let mut forged = mallory
        .sign(
            CHAIN,
            0,
            1_000,
            QPayload::Transfer {
                to: mallory.account,
                amount: 999,
            },
            true,
        )
        .unwrap();
    forged.stx.tx.account = alice.account;
    assert!(st0
        .execute_block(1, &[forged.to_bytes()], None, 0, &Verify)
        .is_err());

    // Signatures cover every field: change the amount after signing.
    let mut tampered = transfer(&alice, 0, mallory.account, 1, true);
    tampered.stx.tx.payload = QPayload::Transfer {
        to: mallory.account,
        amount: 900,
    };
    assert!(st0
        .execute_block(1, &[tampered.to_bytes()], None, 0, &Verify)
        .is_err());
}

#[test]
fn threshold_account_and_rotation() {
    // 2-of-3 account.
    let mut w = Wallet::generate(small(), 3, 2).unwrap();
    let bob = Wallet::generate(small(), 1, 1).unwrap();
    let st0 = genesis_state(&w, 1_000);
    let t0 = transfer(&w, 0, bob.account, 5, true);
    assert_eq!(t0.stx.auths.len(), 2);
    let (st1, _) = st0
        .execute_block(1, &[t0.to_bytes()], None, 0, &Verify)
        .unwrap();

    // One signature is not enough.
    let mut one = transfer(&w, 1, bob.account, 5, false);
    one.stx.auths.truncate(1);
    assert!(st1
        .execute_block(2, &[one.to_bytes()], None, 0, &Verify)
        .is_err());

    // Rotate to a fresh 1-of-1 key set.
    let old = Wallet::from_file(w.file.clone()).unwrap();
    let transition = w.prepare_rotation(1, 1).unwrap();
    let rot = w
        .sign(CHAIN, 1, 1_000, QPayload::RotateKeySet(transition), false)
        .unwrap();
    let (st2, r) = st1
        .execute_block(2, &[rot.to_bytes()], None, 0, &Verify)
        .unwrap();
    assert_eq!(r[0].new_keyset_epoch, Some(1));
    assert!(w.sync_epoch(Some(1)).unwrap());
    assert_eq!(w.keyset.epoch(), 1);
    // The address did not change.
    assert_eq!(w.account, old.account);

    // Old keys can no longer spend (epoch mismatch, and they are not in the new key set).
    let stale = transfer(&old, 2, bob.account, 5, false);
    assert!(st2
        .execute_block(3, &[stale.to_bytes()], None, 0, &Verify)
        .is_err());
    // New keys can.
    let fresh = transfer(&w, 2, bob.account, 5, false);
    let (st3, _) = st2
        .execute_block(3, &[fresh.to_bytes()], None, 0, &Verify)
        .unwrap();
    assert_eq!(st3.accounts[&bob.account].balance, 10);
}

#[test]
fn single_algorithm_keys_are_refused() {
    assert!(parse_suite("mldsa87").is_err());
    assert!(parse_suite("slh-shake-256f").is_err());
}

#[test]
fn block_reward_and_fee_collector() {
    let alice = Wallet::generate(small(), 1, 1).unwrap();
    let pool = AccountId([7; 32]);
    let proposer = AccountId([8; 32]);
    let mut st0 = State::new(CHAIN, 10, Some(pool));
    st0.allocate_address(alice.account, 1_000).unwrap();
    let t = transfer(&alice, 0, proposer, 1, true);
    let (st1, _) = st0
        .execute_block(1, &[t.to_bytes()], Some(proposer), 50, &Verify)
        .unwrap();
    assert_eq!(st1.accounts[&pool].balance, 10);
    assert_eq!(st1.accounts[&proposer].balance, 51);
    assert_eq!(st1.minted, 50);
    assert_eq!(st1.total_supply(), 1_050);
    // Snapshot round trip keeps the root.
    let back = State::from_snap(&st1.to_snap()).unwrap();
    assert_eq!(back.root(), st1.root());
}

#[test]
fn payload_and_envelope_round_trip() {
    let alice = Wallet::generate(small(), 1, 1).unwrap();
    let t = transfer(&alice, 0, alice.account, 1, true);
    let raw = t.to_bytes();
    let back = ChainTx::from_bytes(&raw).unwrap();
    assert_eq!(back.to_bytes(), raw);
    assert_eq!(back.txid(), t.txid());
    let p = Payload {
        state_root: [3; 32],
        txs: vec![raw.clone(), raw],
    };
    let pb = p.to_bytes();
    let p2 = Payload::from_bytes(&pb).unwrap();
    assert_eq!(p2.state_root, [3; 32]);
    assert_eq!(p2.txs.len(), 2);
    assert!(Payload::from_bytes(&pb[..pb.len() - 1]).is_err());
    let mut trailing = pb.clone();
    trailing.push(0);
    assert!(Payload::from_bytes(&trailing).is_err());
}

#[test]
fn template_genesis_refuses_to_load_until_economics_are_set() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("genesis.template.toml");
    let err = Genesis::load(&path).unwrap_err().to_string();
    for key in ["fee", "block_reward", "balance"] {
        assert!(err.contains(key), "{key} missing from: {err}");
    }
}

fn test_genesis(keys: &[PrivateKey], faucet: &Wallet) -> Genesis {
    Genesis {
        chain_id: CHAIN,
        network: "test".into(),
        token_symbol: "QSTATE".into(),
        decimals: 9,
        fee: 10,
        fee_collector: String::new(),
        block_reward: 0,
        consensus: ConsensusParams {
            block_time_ms: 50,
            leader_timeout_ms: 1_000,
            leader_term_length: 100,
            max_block_bytes: 1024 * 1024,
            max_block_txs: 100,
        },
        validators: keys
            .iter()
            .enumerate()
            .map(|(i, k)| Validator {
                name: format!("v{i}"),
                public_key: hex::encode(k.public_key().encode()),
                p2p_address: format!("127.0.0.1:{}", 1000 + i),
                reward_address: String::new(),
            })
            .collect(),
        allocations: vec![Allocation {
            address: faucet.file.address.clone(),
            balance: 1_000_000,
            label: "faucet".into(),
        }],
    }
}

#[test]
fn mempool_admission_checks_signatures() {
    let faucet = Wallet::generate(small(), 1, 1).unwrap();
    let keys: Vec<PrivateKey> = (0..4).map(PrivateKey::from_seed).collect();
    let node = Node::open(test_genesis(&keys, &faucet), None, 100).unwrap();
    let bob = Wallet::generate(small(), 1, 1).unwrap();
    let t = transfer(&faucet, 0, bob.account, 5, true);
    assert_eq!(node.admit(&t.to_bytes()).unwrap(), Admission::Added);
    assert_eq!(node.admit(&t.to_bytes()).unwrap(), Admission::Duplicate);
    let mut bad = transfer(&faucet, 1, bob.account, 5, true);
    bad.stx.tx.amount_tamper();
    assert!(node.admit(&bad.to_bytes()).is_err());
}

trait Tamper {
    fn amount_tamper(&mut self);
}

impl Tamper for qstate::chain::Transaction {
    fn amount_tamper(&mut self) {
        if let QPayload::Transfer { amount, .. } = &mut self.payload {
            *amount += 1;
        }
    }
}

mod simulation {
    use super::*;
    use crate::engine::{self, Engine};
    use crate::types::{PublicKey, Scheme};
    use commonware_consensus::{marshal, types::ViewDelta};
    use commonware_p2p::{
        simulated::{self, Link, Network},
        Manager,
    };
    use commonware_parallel::Sequential;
    use commonware_runtime::{deterministic, Clock, Runner as _, Supervisor as _};
    use commonware_utils::{ordered::BiMap, ordered::Set, probability, NZUsize, NZU32};
    use governor::Quota;
    use std::sync::Arc;
    use std::time::Duration;

    const QUOTA: Quota = Quota::per_second(NZU32!(u32::MAX));

    async fn wait_height(context: &deterministic::Context, nodes: &[Arc<Node>], h: u64) {
        loop {
            if nodes.iter().all(|n| n.finalized().1.height >= h) {
                return;
            }
            context.sleep(Duration::from_millis(500)).await;
        }
    }

    #[test]
    fn four_validators_finalize_transfer_and_rotation() {
        let faucet = Wallet::generate(small(), 1, 1).unwrap();
        let mut bob = Wallet::generate(small(), 1, 1).unwrap();
        let cfg = deterministic::Config::default()
            .with_seed(7)
            .with_timeout(Some(Duration::from_secs(3_600)));
        let executor = deterministic::Runner::from(cfg);
        executor.start(|context| async move {
            let (network, oracle) = Network::new(
                context.child("network"),
                simulated::Config {
                    max_size: 4 * 1024 * 1024,
                    max_peers_per_set: NZUsize!(4),
                    disconnect_on_block: true,
                    tracked_peer_sets: NZUsize!(1),
                },
            );
            network.start();

            let mut keys: Vec<PrivateKey> =
                (0..4u64).map(|i| PrivateKey::from_seed(100 + i)).collect();
            keys.sort_by_key(|k| k.public_key());
            let pks: Vec<PublicKey> = keys.iter().map(|k| k.public_key()).collect();
            let genesis = test_genesis(&keys, &faucet);
            let ns = crate::types::namespace(CHAIN);
            let participants = BiMap::try_from(
                pks.iter()
                    .map(|k| (k.clone(), k.clone()))
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            oracle.manager().track(0, Set::from_iter_dedup(pks.clone()));

            let link = Link {
                latency: Duration::from_millis(20),
                jitter: Duration::from_millis(5),
                success_rate: probability!(1.0),
            };
            for a in &pks {
                for b in &pks {
                    if a != b {
                        oracle
                            .add_link(a.clone(), b.clone(), link.clone())
                            .await
                            .unwrap();
                    }
                }
            }

            let mut nodes = Vec::new();
            for key in &keys {
                let pk = key.public_key();
                let control = oracle.control(pk.clone());
                let pending = control.register(0, QUOTA).await.unwrap();
                let recovered = control.register(1, QUOTA).await.unwrap();
                let resolver = control.register(2, QUOTA).await.unwrap();
                let broadcast = control.register(3, QUOTA).await.unwrap();
                let backfill = control.register(4, QUOTA).await.unwrap();
                let txs = control.register(5, QUOTA).await.unwrap();

                let node = Node::open(genesis.clone(), None, 1_000).unwrap();
                let vctx = context
                    .child("validator")
                    .with_attribute("id", crate::node::proposer_id(&pk));
                let marshal_resolver = marshal::resolver::p2p::init(
                    vctx.child("backfill"),
                    marshal::resolver::p2p::Config {
                        public_key: pk.clone(),
                        peer_provider: oracle.manager(),
                        blocker: oracle.control(pk.clone()),
                        mailbox_size: NZUsize!(1024),
                        timeout: Duration::from_secs(2),
                        fetch_retry_timeout: Duration::from_millis(100),
                        priority_requests: false,
                        priority_responses: false,
                    },
                    backfill,
                );
                let scheme: Scheme =
                    Scheme::signer(&ns, participants.clone(), key.clone()).unwrap();
                let engine = Engine::new(
                    vctx.child("engine"),
                    engine::Config {
                        blocker: oracle.control(pk.clone()),
                        provider: oracle.manager(),
                        partition_prefix: format!("v-{}", crate::node::proposer_id(&pk)),
                        freezer_table_initial_size: 2u32.pow(14),
                        me: pk.clone(),
                        scheme,
                        elector: engine::stable_elector(NZU32!(100), 48),
                        mailbox_size: 1024,
                        deque_size: 10,
                        block_size: genesis.consensus.max_block_bytes,
                        leader_timeout: Duration::from_secs(1),
                        certification_timeout: Duration::from_secs(2),
                        nullify_retry: Duration::from_millis(2_050),
                        fetch_timeout: Duration::from_secs(1),
                        activity_timeout: ViewDelta::new(10),
                        skip_timeout: Duration::from_millis(2_100),
                        strategy: Sequential,
                        node: node.clone(),
                    },
                )
                .await;
                engine.start(pending, recovered, resolver, broadcast, marshal_resolver);
                crate::run::start_gossip(&vctx, node.clone(), txs);
                nodes.push(node);
            }

            // Wait for the chain to make progress.
            wait_height(&context, &nodes, 3).await;

            // A hybrid-signed transfer submitted to validator 2 only, gossiped to the rest.
            let t = transfer(&faucet, 0, bob.account, 5_000, true);
            assert_eq!(nodes[2].admit(&t.to_bytes()).unwrap(), Admission::Added);
            nodes[2].broadcast(t.to_bytes());
            loop {
                if nodes.iter().all(|n| {
                    n.finalized()
                        .1
                        .accounts
                        .get(&bob.account)
                        .map(|a| a.balance)
                        == Some(5_000)
                }) {
                    break;
                }
                context.sleep(Duration::from_millis(500)).await;
            }

            // Bob rotates his (address-only) account's key set, then spends with the new key.
            let transition = bob.prepare_rotation(1, 1).unwrap();
            let rot = bob
                .sign(CHAIN, 0, 1_000, QPayload::RotateKeySet(transition), true)
                .unwrap();
            assert_eq!(nodes[0].admit(&rot.to_bytes()).unwrap(), Admission::Added);
            nodes[0].broadcast(rot.to_bytes());
            loop {
                let epochs: Vec<_> = nodes
                    .iter()
                    .map(|n| {
                        n.finalized()
                            .1
                            .accounts
                            .get(&bob.account)
                            .and_then(|a| a.keyset.as_ref().map(|k| k.epoch()))
                    })
                    .collect();
                if epochs.iter().all(|e| *e == Some(1)) {
                    break;
                }
                context.sleep(Duration::from_millis(500)).await;
            }
            assert!(bob.sync_epoch(Some(1)).unwrap());
            let spend = transfer(&bob, 1, faucet.account, 1_000, false);
            assert_eq!(nodes[1].admit(&spend.to_bytes()).unwrap(), Admission::Added);
            nodes[1].broadcast(spend.to_bytes());
            loop {
                if nodes
                    .iter()
                    .all(|n| n.finalized().1.accounts.get(&bob.account).map(|a| a.nonce) == Some(2))
                {
                    break;
                }
                context.sleep(Duration::from_millis(500)).await;
            }

            // Every validator agrees on the state at a common height.
            let target = nodes.iter().map(|n| n.finalized().1.height).max().unwrap() + 2;
            wait_height(&context, &nodes, target).await;
            let roots: Vec<String> = nodes
                .iter()
                .map(|n| n.lock().blocks.get(&target).unwrap().state_root.clone())
                .collect();
            assert!(
                roots.windows(2).all(|w| w[0] == w[1]),
                "state roots differ: {roots:?}"
            );
            let st = nodes[0].finalized().1;
            assert_eq!(st.accounts[&bob.account].balance, 5_000 - 10 - 1_000 - 10);
            assert_eq!(st.total_supply(), 1_000_000);
            assert_eq!(addr(&bob.account), bob.file.address);
            assert!(
                oracle.blocked().await.unwrap().is_empty(),
                "a validator blocked a peer"
            );
        });
    }
}
