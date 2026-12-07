//! Load generator and size report.
//!
//! `bench` funds fresh hybrid-key accounts from a funded wallet, has each of them sign a batch of
//! transfers (signing happens before the clock starts), submits everything to the validators' RPC
//! endpoints, and measures how long the chain takes to finalize all of it. Every number it prints
//! comes from this run.

use crate::payload::ChainTx;
use crate::state::addr;
use crate::types::{Block, Context, PrivateKey, Scheme, EPOCH};
use crate::wallet::{account_view, chain_params, Client, Wallet, DEFAULT_VALIDITY_BLOCKS};
use anyhow::{anyhow, ensure, Result};
use qstate::chain::Payload as QPayload;
use qstate::suite::SignatureSuite;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub struct BenchArgs {
    pub rpcs: Vec<String>,
    pub funder: Wallet,
    pub senders: usize,
    pub txs_per_sender: usize,
    pub threads: usize,
    pub submit_threads: usize,
    pub suite: SignatureSuite,
    pub timeout: Duration,
}

fn wait_nonce(c: &Client, address: &str, nonce: u64, timeout: Duration) -> Result<()> {
    let start = Instant::now();
    loop {
        if account_view(c, address)?.nonce >= nonce {
            return Ok(());
        }
        ensure!(
            start.elapsed() < timeout,
            "timed out waiting for {address} to reach nonce {nonce}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub fn run(a: BenchArgs) -> Result<Value> {
    ensure!(!a.rpcs.is_empty(), "need at least one RPC endpoint");
    let clients: Vec<Client> = a.rpcs.iter().map(|u| Client::new(u)).collect();
    let c0 = &clients[0];
    let (chain_id, height) = chain_params(c0)?;
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(a.threads)
        .build()?;

    // 1. Fresh sender accounts, funded by the funder in one batch.
    eprintln!(
        "bench: generating {} sender accounts ({})",
        a.senders,
        a.suite.name()
    );
    let senders: Vec<Wallet> = pool.install(|| {
        (0..a.senders)
            .into_par_iter()
            .map(|_| Wallet::generate(a.suite, 1, 1))
            .collect::<Result<Vec<_>>>()
    })?;
    let fv = account_view(c0, &a.funder.file.address)?;
    let fee = c0.status()?["fee"].as_u64().unwrap_or(0);
    let per_sender = (fee + 1) * (a.txs_per_sender as u64 + 1);
    let need = (per_sender + fee) * a.senders as u64;
    ensure!(
        fv.balance >= need,
        "funder balance {} below the {} needed",
        fv.balance,
        need
    );
    let funding: Vec<ChainTx> = pool.install(|| {
        senders
            .par_iter()
            .enumerate()
            .map(|(i, s)| {
                a.funder.sign(
                    chain_id,
                    fv.nonce + i as u64,
                    height + DEFAULT_VALIDITY_BLOCKS,
                    QPayload::Transfer {
                        to: s.account,
                        amount: per_sender,
                    },
                    !fv.keyset_known && i == 0,
                )
            })
            .collect::<Result<Vec<_>>>()
    })?;
    for t in &funding {
        c0.submit(&t.to_bytes())?;
    }
    // Every endpoint must see the funding before senders spend (validators can be a block apart).
    for c in &clients {
        wait_nonce(
            c,
            &a.funder.file.address,
            fv.nonce + a.senders as u64,
            a.timeout,
        )?;
    }
    eprintln!("bench: funded");

    // 2. Every sender signs its transfers (back to the funder) before the clock starts.
    let sink = a.funder.account;
    let (chain_id, height) = chain_params(c0)?;
    let sign_start = Instant::now();
    let jobs: Vec<(usize, u64)> = (0..a.senders)
        .flat_map(|s| (0..a.txs_per_sender as u64).map(move |n| (s, n)))
        .collect();
    let txs: Vec<Vec<u8>> = pool.install(|| {
        jobs.par_iter()
            .map(|(s, n)| {
                senders[*s]
                    .sign(
                        chain_id,
                        *n,
                        height + DEFAULT_VALIDITY_BLOCKS,
                        QPayload::Transfer {
                            to: sink,
                            amount: 1,
                        },
                        *n == 0,
                    )
                    .map(|t| t.to_bytes())
            })
            .collect::<Result<Vec<_>>>()
    })?;
    let sign_secs = sign_start.elapsed().as_secs_f64();
    let total = txs.len();
    let bytes: usize = txs.iter().map(|t| t.len()).sum();
    eprintln!(
        "bench: signed {total} transfers in {sign_secs:.2}s with {} threads; submitting",
        a.threads
    );

    // 3. Submit round-robin across the validators' RPC endpoints and wait for finality.
    let start_height = chain_params(c0)?.1;
    let t0 = Instant::now();
    // A submission refused for a transient reason (the endpoint is a block behind) is retried.
    let submit_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(a.submit_threads)
        .build()?;
    let retries: usize = submit_pool.install(|| {
        txs.par_iter()
            .enumerate()
            .map(|(i, raw)| {
                let mut tries = 0usize;
                loop {
                    let c = &clients[(i + tries) % clients.len()];
                    match c.submit(raw) {
                        Ok(_) => return Ok(tries),
                        Err(e) if tries < 50 => {
                            tries += 1;
                            if tries == 50 {
                                eprintln!("bench: submit failing: {e:#}");
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                        Err(e) => return Err(e),
                    }
                }
            })
            .sum::<Result<usize>>()
    })?;
    let submit_secs = t0.elapsed().as_secs_f64();
    for s in &senders {
        wait_nonce(c0, &s.file.address, a.txs_per_sender as u64, a.timeout)?;
    }
    let e2e = t0.elapsed().as_secs_f64();
    let end_height = chain_params(c0)?.1;

    // 4. Per-block view of the same run (from the node's block index).
    let mut blocks = Vec::new();
    let mut h = start_height + 1;
    while h <= end_height {
        let v = c0.get(&format!("/blocks?from={h}&limit=500"))?;
        let list = v["blocks"].as_array().cloned().unwrap_or_default();
        if list.is_empty() {
            break;
        }
        h = list
            .last()
            .and_then(|b| b["height"].as_u64())
            .unwrap_or(end_height)
            + 1;
        blocks.extend(list);
    }
    let with_txs: Vec<&Value> = blocks
        .iter()
        .filter(|b| b["tx_count"].as_u64().unwrap_or(0) > 0)
        .collect();
    let max_txs = with_txs
        .iter()
        .filter_map(|b| b["tx_count"].as_u64())
        .max()
        .unwrap_or(0);
    let max_bytes = with_txs
        .iter()
        .filter_map(|b| b["size_bytes"].as_u64())
        .max()
        .unwrap_or(0);
    let busy_span_ms = match (with_txs.first(), with_txs.last()) {
        (Some(f), Some(l)) => {
            l["timestamp"].as_u64().unwrap_or(0) as i64
                - f["timestamp"].as_u64().unwrap_or(0) as i64
        }
        _ => 0,
    };
    let stats = c0.get(&format!("/stats?from_height={}", start_height + 1))?;

    Ok(json!({
        "suite": a.suite.id(),
        "senders": a.senders,
        "transactions": total,
        "submit_retries": retries,
        "tx_bytes_mean": bytes / total.max(1),
        "sign_seconds": sign_secs,
        "sign_threads": a.threads,
        "submit_threads": a.submit_threads,
        "submit_seconds": submit_secs,
        "end_to_end_seconds": e2e,
        "tps_end_to_end": total as f64 / e2e,
        "blocks": blocks.len(),
        "blocks_with_txs": with_txs.len(),
        "max_txs_per_block": max_txs,
        "max_block_bytes": max_bytes,
        "busy_span_ms": busy_span_ms,
        "node_stats": stats,
        "funder": addr(&a.funder.account),
    }))
}

/// Encoded sizes of everything that carries a post-quantum signature, measured by building the
/// objects (not from spec tables).
pub fn sizes(chain_id: u64) -> Result<Value> {
    use bytes::Bytes;
    use commonware_codec::Encode;
    use commonware_consensus::simplex::types::{Finalization, Finalize, Proposal};
    use commonware_consensus::types::{Height, Round, View};
    use commonware_cryptography::{sha256, Digest as _, Digestible, Hasher, Sha256, Signer};
    use commonware_parallel::Sequential;
    use commonware_utils::{non_empty, ordered::BiMap, ordered::Set};

    // Consensus: 4 validators, a 3-of-4 quorum finalizes.
    let keys: Vec<PrivateKey> = (0..4u64).map(PrivateKey::from_seed).collect();
    let identity = Set::from_iter_dedup(keys.iter().map(|k| k.public_key()));
    let participants = BiMap::try_from(
        identity
            .iter()
            .map(|k| (k.clone(), k.clone()))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| anyhow!("duplicate keys"))?;
    let ns = crate::types::namespace(chain_id);
    let schemes: Vec<Scheme> = keys
        .iter()
        .map(|k| {
            Scheme::signer(&ns, participants.clone(), k.clone()).ok_or_else(|| anyhow!("signer"))
        })
        .collect::<Result<_>>()?;
    let ctx = Context {
        round: Round::new(EPOCH, View::new(9)),
        leader: keys[0].public_key(),
        parent: (View::new(8), sha256::Digest::EMPTY),
    };
    let block = Block::new(
        ctx,
        Sha256::hash(&[&b"parent"[..]]),
        Height::new(10),
        0,
        Bytes::new(),
    );
    let proposal = Proposal::new(
        Round::new(EPOCH, View::new(9)),
        View::new(8),
        block.digest(),
    );
    let finalizes: Vec<_> = schemes
        .iter()
        .take(3)
        .map(|s| Finalize::sign(s, proposal.clone()).ok_or_else(|| anyhow!("sign")))
        .collect::<Result<_>>()?;
    let vote_bytes = finalizes[0].encode().len();
    let fin = Finalization::<Scheme, sha256::Digest>::from_finalizes(
        &schemes[0],
        non_empty![@&finalizes],
        &Sequential,
    )
    .map_err(|e| anyhow!("finalization: {e:?}"))?;
    let cert_bytes = fin.encode().len();

    // Accounts: one transfer per suite, 1-of-1 key set, with and without the key set reveal.
    let mut accounts = Vec::new();
    for suite in [
        "mldsa87+slh-shake-256f",
        "mldsa87+slh-shake-256s",
        "mldsa65+slh-shake-192f",
        "mldsa44+slh-shake-128s",
        "mldsa44+slh-shake-128f",
    ] {
        let suite: SignatureSuite = suite.parse().map_err(|e| anyhow!("{e}"))?;
        let w = Wallet::generate(suite, 1, 1)?;
        let t0 = Instant::now();
        let plain = w.sign(
            chain_id,
            0,
            100,
            QPayload::Transfer {
                to: w.account,
                amount: 1,
            },
            false,
        )?;
        let sign_ms = t0.elapsed().as_secs_f64() * 1000.0;
        let reveal = w.sign(
            chain_id,
            1,
            100,
            QPayload::Transfer {
                to: w.account,
                amount: 1,
            },
            true,
        )?;
        let t1 = Instant::now();
        crate::state::SigCheck::check(&crate::state::Verify, &w.keyset, &plain.stx)?;
        let verify_ms = t1.elapsed().as_secs_f64() * 1000.0;
        accounts.push(json!({
            "suite": suite.id(),
            "nist_category": suite.nist_category(),
            "public_key_bytes": w.keyset.members()[0].to_bytes().len(),
            "keyset_bytes_1_of_1": w.keyset.to_bytes().len(),
            "signature_bytes": plain.stx.auths[0].sig.to_bytes().len(),
            "transfer_tx_bytes": plain.to_bytes().len(),
            "transfer_tx_with_keyset_reveal_bytes": reveal.to_bytes().len(),
            "sign_ms_single_run": sign_ms,
            "verify_ms_single_run": verify_ms,
        }));
    }
    Ok(json!({
        "consensus": {
            "scheme": "ML-DSA-65 (FIPS 204), individual signatures (no aggregation)",
            "validator_public_key_bytes": keys[0].public_key().encode().len(),
            "finalize_vote_bytes": vote_bytes,
            "finalization_certificate_bytes_quorum_3_of_4": cert_bytes,
        },
        "accounts": accounts,
    }))
}
