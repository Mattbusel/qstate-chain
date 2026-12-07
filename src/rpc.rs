//! HTTP JSON API: submit transactions, read blocks, accounts, balances and finality statistics.
//!
//! Runs on its own thread and Tokio runtime, separate from the consensus runtime. Accepted
//! transactions go into this node's mempool and are handed to the gossip task, which sends them to
//! every other validator over the authenticated (ML-KEM-768 + ML-DSA-65) p2p channel.

use crate::mempool::Admission;
use crate::node::Node;
use crate::payload::ChainTx;
use crate::state::{addr, parse_addr};
use axum::{
    extract::{Path, Query, State as AxState},
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use commonware_codec::Encode;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::Arc;

#[derive(Clone)]
struct Ctx {
    node: Arc<Node>,
}

struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({ "error": self.1 }))).into_response()
    }
}

fn bad(e: impl std::fmt::Display) -> ApiError {
    ApiError(StatusCode::BAD_REQUEST, e.to_string())
}

fn not_found(what: &str) -> ApiError {
    ApiError(StatusCode::NOT_FOUND, format!("{what} not found"))
}

/// Start the RPC server on its own thread. Returns once the listener is bound.
pub fn spawn(listen: SocketAddr, node: Arc<Node>) -> anyhow::Result<()> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<anyhow::Result<()>>();
    std::thread::Builder::new()
        .name("rpc".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.into()));
                    return;
                }
            };
            rt.block_on(async move {
                let listener = match tokio::net::TcpListener::bind(listen).await {
                    Ok(l) => l,
                    Err(e) => {
                        let _ =
                            ready_tx.send(Err(anyhow::anyhow!("cannot bind RPC {listen}: {e}")));
                        return;
                    }
                };
                let _ = ready_tx.send(Ok(()));
                let app = router(Ctx { node });
                if let Err(e) = axum::serve(listener, app).await {
                    tracing::error!(error = %e, "rpc server stopped");
                }
            });
        })?;
    ready_rx.recv()??;
    tracing::info!(%listen, "rpc listening");
    Ok(())
}

fn router(ctx: Ctx) -> Router {
    Router::new()
        .route("/", get(index))
        .route("/status", get(status))
        .route("/blocks", get(blocks))
        .route("/blocks/latest", get(latest_block))
        .route("/blocks/{height}", get(block))
        .route("/accounts/{address}", get(account))
        .route("/tx", post(submit))
        .route("/tx/{txid}", get(tx))
        .route("/stats", get(stats))
        .route("/validators", get(validators))
        .with_state(ctx)
}

async fn index() -> Json<Value> {
    Json(json!({
        "service": "qstate-chain",
        "routes": [
            "GET /status", "GET /validators", "GET /blocks?from=&limit=", "GET /blocks/latest",
            "GET /blocks/{height}", "GET /accounts/{address}", "POST /tx {\"tx\": \"<hex>\"}",
            "GET /tx/{txid}", "GET /stats?from_height="
        ]
    }))
}

async fn status(AxState(c): AxState<Ctx>) -> Json<Value> {
    let g = c.node.lock();
    let gen = &c.node.genesis;
    Json(json!({
        "chain_id": gen.chain_id,
        "network": gen.network,
        "token_symbol": gen.token_symbol,
        "decimals": gen.decimals,
        "fee": gen.fee,
        "block_reward": gen.block_reward,
        "genesis_hash": hex::encode(c.node.genesis_hash),
        "height": g.finalized.height,
        "finalized_digest": hex::encode(g.finalized_digest),
        "state_root": hex::encode(g.finalized.root()),
        "accounts": g.finalized.accounts.len(),
        "total_supply": g.finalized.total_supply().to_string(),
        "burned": g.finalized.burned,
        "minted": g.finalized.minted,
        "validators": gen.validators.len(),
        "block_time_ms": gen.consensus.block_time_ms,
        "mempool_txs": g.mempool.len(),
        "mempool_bytes": g.mempool.bytes(),
        "consensus_signatures": "ML-DSA-65 (FIPS 204), one per validator vote",
        "p2p_handshake": "ML-KEM-768 (FIPS 203) + ML-DSA-65 identities, ChaCha20-Poly1305 records",
        "account_signatures": "qstate hybrid: ML-DSA (FIPS 204) AND SLH-DSA (FIPS 205), t-of-n key sets",
    }))
}

async fn validators(AxState(c): AxState<Ctx>) -> Result<Json<Value>, ApiError> {
    let keys = c.node.genesis.validator_keys().map_err(bad)?;
    let list: Vec<Value> = c
        .node
        .genesis
        .validators
        .iter()
        .zip(keys)
        .map(|(v, k)| {
            json!({
                "name": v.name,
                "id": crate::node::proposer_id(&k),
                "p2p_address": v.p2p_address,
                "reward_address": v.reward_address,
                "public_key_bytes": k.encode().len(),
            })
        })
        .collect();
    Ok(Json(json!({ "validators": list })))
}

#[derive(Deserialize)]
struct BlocksQuery {
    from: Option<u64>,
    limit: Option<usize>,
}

async fn blocks(AxState(c): AxState<Ctx>, Query(q): Query<BlocksQuery>) -> Json<Value> {
    let g = c.node.lock();
    let limit = q.limit.unwrap_or(20).clamp(1, 500);
    let from = q
        .from
        .unwrap_or_else(|| g.finalized.height.saturating_sub(limit as u64 - 1).max(1));
    let list: Vec<crate::node::BlockInfo> = g
        .blocks
        .range(from..)
        .take(limit)
        .map(|(_, b)| (**b).clone())
        .collect();
    Json(json!({ "blocks": list }))
}

async fn latest_block(AxState(c): AxState<Ctx>) -> Result<Json<Value>, ApiError> {
    let g = c.node.lock();
    let b = g
        .blocks
        .values()
        .next_back()
        .cloned()
        .ok_or_else(|| not_found("block"))?;
    Ok(Json(serde_json::to_value(&*b).map_err(bad)?))
}

async fn block(AxState(c): AxState<Ctx>, Path(height): Path<u64>) -> Result<Json<Value>, ApiError> {
    let g = c.node.lock();
    let b = g
        .blocks
        .get(&height)
        .cloned()
        .ok_or_else(|| not_found("block"))?;
    Ok(Json(serde_json::to_value(&*b).map_err(bad)?))
}

#[derive(Serialize)]
struct KeysetView {
    epoch: u64,
    threshold: u8,
    members: usize,
    suite: Option<String>,
    fingerprint: String,
    encoded_bytes: usize,
}

async fn account(
    AxState(c): AxState<Ctx>,
    Path(address): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_addr(&address).map_err(bad)?;
    let st = c.node.finalized().1;
    let a = st.accounts.get(&id);
    let keyset = a.and_then(|a| a.keyset.as_ref()).map(|k| KeysetView {
        epoch: k.epoch(),
        threshold: k.threshold(),
        members: k.len(),
        suite: k.suite().map(|s| s.id()),
        fingerprint: hex::encode(k.fingerprint()),
        encoded_bytes: k.to_bytes().len(),
    });
    Ok(Json(json!({
        "address": addr(&id),
        "exists": a.is_some(),
        "balance": a.map(|a| a.balance).unwrap_or(0),
        "nonce": a.map(|a| a.nonce).unwrap_or(0),
        "keyset": keyset,
        "height": st.height,
    })))
}

#[derive(Deserialize)]
struct SubmitBody {
    tx: String,
}

async fn submit(
    AxState(c): AxState<Ctx>,
    Json(body): Json<SubmitBody>,
) -> Result<Json<Value>, ApiError> {
    let raw = hex::decode(body.tx.trim()).map_err(|e| bad(format!("tx is not hex: {e}")))?;
    let node = c.node.clone();
    let raw2 = raw.clone();
    // Signature verification is CPU work: keep it off the async workers.
    let res = tokio::task::spawn_blocking(move || node.admit(&raw2))
        .await
        .map_err(|e| ApiError(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let admission = res.map_err(|e| bad(format!("{e:#}")))?;
    let ctx = ChainTx::from_bytes(&raw).map_err(bad)?;
    if admission == Admission::Added {
        c.node.broadcast(raw.clone());
    }
    Ok(Json(json!({
        "txid": hex::encode(ctx.txid()),
        "wtxid": hex::encode(ctx.stx.wtxid()),
        "admission": admission,
        "bytes": raw.len(),
    })))
}

async fn tx(AxState(c): AxState<Ctx>, Path(txid): Path<String>) -> Result<Json<Value>, ApiError> {
    let g = c.node.lock();
    let Some((height, i)) = g.txs.get(&txid.to_lowercase()).copied() else {
        return Ok(Json(
            json!({ "txid": txid, "status": "unknown_or_pending" }),
        ));
    };
    let b = g.blocks.get(&height).ok_or_else(|| not_found("block"))?;
    let receipt = b.receipts.get(i).ok_or_else(|| not_found("receipt"))?;
    Ok(Json(json!({
        "txid": txid,
        "status": "finalized",
        "height": height,
        "block": b.digest,
        "receipt": receipt,
    })))
}

#[derive(Deserialize)]
struct StatsQuery {
    from_height: Option<u64>,
}

async fn stats(AxState(c): AxState<Ctx>, Query(q): Query<StatsQuery>) -> Json<Value> {
    let g = c.node.lock();
    Json(serde_json::to_value(g.stats.report(q.from_height.unwrap_or(0))).unwrap_or(Value::Null))
}
