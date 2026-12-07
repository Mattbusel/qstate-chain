//! Wallet: qstate hybrid key sets (t-of-n ML-DSA + SLH-DSA), transaction signing, and a small HTTP
//! client for the node RPC.
//!
//! A wallet file holds the 32-byte master seed of every key set member (secret: keep it out of git
//! and off shared disks). Each member's ML-DSA and SLH-DSA keys are derived from its seed by qstate
//! (`HybridSecretKey::from_seed`). The account address never changes: it is the hash of the key set
//! the account started with; rotations replace the key set behind it.

use crate::genesis::write_secret_file;
use crate::payload::ChainTx;
use crate::state::{addr, parse_addr};
use anyhow::{anyhow, bail, ensure, Context as _, Result};
use qstate::chain::{AccountId, Payload as QPayload, SignedTransaction, Transaction};
use qstate::keys::{HybridSecretKey, MasterSeed};
use qstate::policy::{KeySet, KeySetTransition};
use qstate::suite::SignatureSuite;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::path::Path;
use std::time::{Duration, Instant};

/// How many blocks a transaction stays valid for when the wallet signs it.
pub const DEFAULT_VALIDITY_BLOCKS: u64 = 10_000;

#[derive(Serialize, Deserialize, Clone)]
pub struct PendingRotation {
    pub epoch: u64,
    pub threshold: u8,
    pub seeds: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct WalletFile {
    pub version: u8,
    /// Account address (qs + 64 hex). Fixed for the life of the account.
    pub address: String,
    /// qstate suite id, e.g. `mldsa87+slh-shake-256f`.
    pub suite: String,
    pub threshold: u8,
    /// Epoch of the key set the seeds below belong to.
    pub epoch: u64,
    /// Hex master seeds, one per key set member. SECRET.
    pub seeds: Vec<String>,
    /// New key set of a rotation that was submitted but not seen finalized yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending: Option<PendingRotation>,
}

pub struct Wallet {
    pub file: WalletFile,
    pub suite: SignatureSuite,
    pub keys: Vec<HybridSecretKey>,
    pub keyset: KeySet,
    pub account: AccountId,
}

fn derive(seeds: &[String], suite: SignatureSuite) -> Result<Vec<HybridSecretKey>> {
    seeds
        .iter()
        .map(|h| {
            let b = hex::decode(h.trim()).context("seed is not hex")?;
            let s = MasterSeed::from_slice(&b).map_err(|e| anyhow!("{e}"))?;
            Ok(HybridSecretKey::from_seed(&s, suite))
        })
        .collect()
}

fn fresh_seeds(n: usize) -> Result<Vec<String>> {
    (0..n)
        .map(|_| {
            let s = MasterSeed::generate().map_err(|e| anyhow!("{e}"))?;
            Ok(hex::encode(s.expose_secret()))
        })
        .collect()
}

pub fn parse_suite(s: &str) -> Result<SignatureSuite> {
    let suite: SignatureSuite = s.parse().map_err(|e| anyhow!("unknown suite {s}: {e}"))?;
    ensure!(
        suite.is_hybrid(),
        "accounts need a hybrid ML-DSA + SLH-DSA suite (for example mldsa87+slh-shake-256f)"
    );
    Ok(suite)
}

impl Wallet {
    /// New account with `members` fresh keys of `suite`, `threshold` of which must sign.
    pub fn generate(suite: SignatureSuite, members: usize, threshold: u8) -> Result<Self> {
        ensure!((1..=255).contains(&members), "members must be 1..=255");
        let seeds = fresh_seeds(members)?;
        let keys = derive(&seeds, suite)?;
        let keyset = KeySet::new(
            0,
            threshold,
            keys.iter().map(|k| k.public_key().clone()).collect(),
        )
        .map_err(|e| anyhow!("{e}"))?;
        let account = AccountId::from_keyset(&keyset);
        Ok(Wallet {
            file: WalletFile {
                version: 1,
                address: addr(&account),
                suite: suite.id(),
                threshold,
                epoch: 0,
                seeds,
                pending: None,
            },
            suite,
            keys,
            keyset,
            account,
        })
    }

    pub fn from_file(file: WalletFile) -> Result<Self> {
        let suite = parse_suite(&file.suite)?;
        let keys = derive(&file.seeds, suite)?;
        let keyset = KeySet::new(
            file.epoch,
            file.threshold,
            keys.iter().map(|k| k.public_key().clone()).collect(),
        )
        .map_err(|e| anyhow!("{e}"))?;
        let account = parse_addr(&file.address)?;
        if file.epoch == 0 {
            ensure!(
                AccountId::from_keyset(&keyset) == account,
                "wallet seeds do not match its address"
            );
        }
        Ok(Wallet {
            file,
            suite,
            keys,
            keyset,
            account,
        })
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read wallet {}", path.display()))?;
        let file: WalletFile = serde_json::from_str(&raw).context("wallet file does not parse")?;
        Self::from_file(file)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        write_secret_file(path, &serde_json::to_string_pretty(&self.file)?)
    }

    /// Sign `payload` as the account's next transaction. `reveal` attaches the key set (needed on
    /// the first spend of an account that so far exists only as an address).
    pub fn sign(
        &self,
        chain_id: u64,
        nonce: u64,
        expiry_height: u64,
        payload: QPayload,
        reveal: bool,
    ) -> Result<ChainTx> {
        let tx = Transaction {
            chain_id,
            account: self.account,
            nonce,
            epoch: self.keyset.epoch(),
            expiry_height,
            payload,
        };
        let t = self.keyset.threshold() as usize;
        let signers: Vec<(u8, &HybridSecretKey)> = self
            .keys
            .iter()
            .take(t)
            .enumerate()
            .map(|(i, k)| (i as u8, k))
            .collect();
        let stx =
            SignedTransaction::sign(tx, &self.keyset, &signers).map_err(|e| anyhow!("{e}"))?;
        Ok(ChainTx {
            keyset: reveal.then(|| self.keyset.clone()),
            stx,
        })
    }

    /// Build a key set rotation to `members` fresh keys (threshold `threshold`), recording the new
    /// seeds as pending in the wallet file before anything is sent.
    pub fn prepare_rotation(&mut self, members: usize, threshold: u8) -> Result<KeySetTransition> {
        let seeds = fresh_seeds(members)?;
        let keys = derive(&seeds, self.suite)?;
        let t = KeySetTransition::new(
            &self.keyset,
            threshold,
            keys.iter().map(|k| k.public_key().clone()).collect(),
        )
        .map_err(|e| anyhow!("{e}"))?;
        self.file.pending = Some(PendingRotation {
            epoch: t.to_epoch(),
            threshold,
            seeds,
        });
        Ok(t)
    }

    /// Adopt a pending rotation once the chain shows the account at its epoch.
    pub fn sync_epoch(&mut self, chain_epoch: Option<u64>) -> Result<bool> {
        let Some(p) = self.file.pending.clone() else {
            return Ok(false);
        };
        if chain_epoch == Some(p.epoch) {
            let mut f = self.file.clone();
            f.epoch = p.epoch;
            f.threshold = p.threshold;
            f.seeds = p.seeds;
            f.pending = None;
            *self = Wallet::from_file(f)?;
            return Ok(true);
        }
        Ok(false)
    }
}

// ---- RPC client ------------------------------------------------------------------------------

pub struct Client {
    pub base: String,
    agent: ureq::Agent,
}

impl Client {
    pub fn new(base: &str) -> Self {
        Client {
            base: base.trim_end_matches('/').to_string(),
            agent: ureq::AgentBuilder::new()
                .timeout(Duration::from_secs(30))
                .build(),
        }
    }

    fn read(r: std::result::Result<ureq::Response, ureq::Error>) -> Result<Value> {
        match r {
            Ok(resp) => Ok(resp.into_json()?),
            Err(ureq::Error::Status(code, resp)) => {
                let body: Value = resp.into_json().unwrap_or(Value::Null);
                let msg = body["error"].as_str().unwrap_or("").to_string();
                bail!("HTTP {code}: {msg}")
            }
            Err(e) => Err(anyhow!("{e}")),
        }
    }

    pub fn get(&self, path: &str) -> Result<Value> {
        Self::read(self.agent.get(&format!("{}{}", self.base, path)).call())
    }

    pub fn status(&self) -> Result<Value> {
        self.get("/status")
    }

    pub fn account(&self, address: &str) -> Result<Value> {
        self.get(&format!("/accounts/{address}"))
    }

    pub fn submit(&self, raw: &[u8]) -> Result<Value> {
        Self::read(
            self.agent
                .post(&format!("{}/tx", self.base))
                .send_json(json!({ "tx": hex::encode(raw) })),
        )
    }

    pub fn tx(&self, txid: &str) -> Result<Value> {
        self.get(&format!("/tx/{txid}"))
    }

    /// Wait until `txid` is finalized (or `timeout` passes).
    pub fn wait_tx(&self, txid: &str, timeout: Duration) -> Result<Value> {
        let start = Instant::now();
        loop {
            let v = self.tx(txid)?;
            if v["status"] == "finalized" {
                return Ok(v);
            }
            if start.elapsed() > timeout {
                bail!("transaction {txid} not finalized after {timeout:?}");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// What the chain says about an account, for signing its next transaction.
pub struct AccountView {
    pub exists: bool,
    pub balance: u64,
    pub nonce: u64,
    pub keyset_known: bool,
    pub epoch: Option<u64>,
}

pub fn account_view(c: &Client, address: &str) -> Result<AccountView> {
    let v = c.account(address)?;
    Ok(AccountView {
        exists: v["exists"].as_bool().unwrap_or(false),
        balance: v["balance"].as_u64().unwrap_or(0),
        nonce: v["nonce"].as_u64().unwrap_or(0),
        keyset_known: !v["keyset"].is_null(),
        epoch: v["keyset"]["epoch"].as_u64(),
    })
}

pub fn chain_params(c: &Client) -> Result<(u64, u64)> {
    let s = c.status()?;
    let chain_id = s["chain_id"]
        .as_u64()
        .ok_or_else(|| anyhow!("status has no chain_id"))?;
    let height = s["height"]
        .as_u64()
        .ok_or_else(|| anyhow!("status has no height"))?;
    Ok((chain_id, height))
}

/// Sign and submit a transfer from `w`; returns (txid, encoded size).
pub fn transfer(c: &Client, w: &Wallet, to: &str, amount: u64) -> Result<(String, usize)> {
    let to = parse_addr(to)?;
    let (chain_id, height) = chain_params(c)?;
    let a = account_view(c, &w.file.address)?;
    ensure!(
        a.exists,
        "account {} does not exist on chain (fund it first)",
        w.file.address
    );
    let ctx = w.sign(
        chain_id,
        a.nonce,
        height + DEFAULT_VALIDITY_BLOCKS,
        QPayload::Transfer { to, amount },
        !a.keyset_known,
    )?;
    let raw = ctx.to_bytes();
    let r = c.submit(&raw)?;
    let txid = r["txid"].as_str().unwrap_or_default().to_string();
    Ok((txid, raw.len()))
}
