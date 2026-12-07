//! Account state and deterministic transaction execution.
//!
//! The account model is qstate's: an account id is SHA3-256 of the fingerprint of the key set that
//! created it and never changes; the account is controlled by a t-of-n key set of hybrid
//! ML-DSA-87 + SLH-DSA keys; every transaction carries the exact next nonce and the current key set
//! epoch and expires at a height; a `RotateKeySet` transaction replaces the key set and must itself
//! be authorized by t members of the current one. Signature checking is
//! `qstate::parallel::verify_threshold` over qstate's sighash. This module adds what the qstate
//! ledger leaves out: a QSTATE balance with a flat per-transaction fee, accounts that exist only as
//! an address until their first spend reveals the key set, and a Merkle state root (Commonware's
//! binary Merkle tree).

use crate::payload::ChainTx;
use anyhow::{anyhow, bail, ensure, Context as _, Result};
use commonware_cryptography::{Hasher, Sha256};
use commonware_storage::bmt;
use qstate::chain::{
    AccountId, Payload as QPayload, SignedTransaction, CHAIN_TX_CTX, MAX_DATA_LEN,
};
use qstate::policy::{KeySet, ThresholdApproval};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Debug)]
pub struct Account {
    /// None until the account's first outgoing transaction reveals the key set its id hashes.
    pub keyset: Option<KeySet>,
    pub nonce: u64,
    pub balance: u64,
}

#[derive(Clone, Debug)]
pub struct State {
    pub chain_id: u64,
    /// Flat fee in base units charged to the sender of every transaction.
    pub fee: u64,
    /// Account credited with fees; None burns them.
    pub fee_collector: Option<AccountId>,
    /// Height of the last executed block (0 = genesis).
    pub height: u64,
    /// Total fees burned (only when there is no fee collector).
    pub burned: u64,
    /// Total block rewards minted since genesis.
    pub minted: u64,
    pub accounts: BTreeMap<AccountId, Arc<Account>>,
}

/// Post-quantum signature check for one transaction against one key set. The node plugs in a cache
/// keyed by (wtxid, key set fingerprint) so a transaction verified once at mempool admission is not
/// verified again when a block that contains it is proposed, verified or finalized.
pub trait SigCheck {
    fn check(&self, keyset: &KeySet, stx: &SignedTransaction) -> Result<ThresholdApproval>;
}

/// Uncached verification: `t` distinct, valid hybrid signatures (both the ML-DSA and the SLH-DSA
/// half of each) from the key set over qstate's chain sighash.
pub struct Verify;

impl SigCheck for Verify {
    fn check(&self, keyset: &KeySet, stx: &SignedTransaction) -> Result<ThresholdApproval> {
        qstate::parallel::verify_threshold(keyset, &stx.tx.sighash(), CHAIN_TX_CTX, &stx.auths)
            .map_err(|e| anyhow!("not authorized: {e}"))
    }
}

/// Every member of an account key set must be a hybrid key: one FIPS 204 (ML-DSA) and one FIPS 205
/// (SLH-DSA) public key. Single-algorithm suites are refused.
pub fn check_keyset_policy(keyset: &KeySet) -> Result<()> {
    for (i, m) in keyset.members().iter().enumerate() {
        ensure!(
            m.suite().is_hybrid(),
            "key set member {i} uses {}, but accounts need a hybrid ML-DSA + SLH-DSA suite",
            m.suite().name()
        );
    }
    Ok(())
}

/// What one applied transaction did (kept by the node's index for RPC lookups).
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Receipt {
    pub txid: String,
    pub account: String,
    pub nonce: u64,
    pub fee: u64,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub amount: u64,
    pub signers: Vec<u8>,
    pub keyset_epoch: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_keyset_epoch: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub new_keyset_fingerprint: Option<String>,
}

pub fn addr(id: &AccountId) -> String {
    format!("qs{}", hex::encode(id.0))
}

pub fn parse_addr(s: &str) -> Result<AccountId> {
    let h = s.strip_prefix("qs").unwrap_or(s);
    let b = hex::decode(h).context("address is not hex")?;
    let a: [u8; 32] = b
        .try_into()
        .map_err(|_| anyhow!("address must be 32 bytes"))?;
    Ok(AccountId(a))
}

impl State {
    pub fn new(chain_id: u64, fee: u64, fee_collector: Option<AccountId>) -> Self {
        State {
            chain_id,
            fee,
            fee_collector,
            height: 0,
            burned: 0,
            minted: 0,
            accounts: BTreeMap::new(),
        }
    }

    /// Genesis allocation to a bare address (the key set is revealed on first spend).
    pub fn allocate_address(&mut self, id: AccountId, balance: u64) -> Result<()> {
        ensure!(
            !self.accounts.contains_key(&id),
            "duplicate genesis account {}",
            addr(&id)
        );
        self.accounts.insert(
            id,
            Arc::new(Account {
                keyset: None,
                nonce: 0,
                balance,
            }),
        );
        Ok(())
    }

    /// Sum of all balances plus burned fees (equals genesis supply + minted rewards).
    pub fn total_supply(&self) -> u128 {
        self.accounts
            .values()
            .map(|a| a.balance as u128)
            .sum::<u128>()
            + self.burned as u128
    }

    /// Merkle commitment to the whole state. Leaves (in account id order) are
    /// SHA-256(id ‖ has_keyset ‖ key set fingerprint ‖ nonce ‖ balance), built into Commonware's
    /// binary Merkle tree; the root is SHA-256 of a domain tag, the chain id, the height, the fee
    /// settings, the burned and minted totals and the tree root.
    pub fn root(&self) -> [u8; 32] {
        let mut builder = bmt::Builder::<Sha256>::new(self.accounts.len());
        for (id, a) in &self.accounts {
            let (flag, fp) = match &a.keyset {
                Some(k) => (1u8, k.fingerprint()),
                None => (0u8, [0u8; 32]),
            };
            let leaf = Sha256::hash(&[
                id.0.as_slice(),
                &[flag],
                &fp,
                &a.nonce.to_le_bytes(),
                &a.balance.to_le_bytes(),
            ]);
            builder.add(&leaf);
        }
        let tree = builder.build();
        let collector = self.fee_collector.map(|c| c.0).unwrap_or([0u8; 32]);
        let root = Sha256::hash(&[
            b"qstate-chain/state-root/v1".as_slice(),
            &self.chain_id.to_le_bytes(),
            &self.height.to_le_bytes(),
            &self.fee.to_le_bytes(),
            &collector,
            &self.burned.to_le_bytes(),
            &self.minted.to_le_bytes(),
            tree.root().as_ref(),
        ]);
        root.as_ref().try_into().expect("32 bytes")
    }

    /// The key set that authorizes `ctx` (the account's, or the attached reveal for an address-only
    /// account), after checking that the reveal matches and follows the key set policy.
    pub fn authorizing_keyset(&self, ctx: &ChainTx) -> Result<KeySet> {
        let tx = &ctx.stx.tx;
        let sender = self
            .accounts
            .get(&tx.account)
            .ok_or_else(|| anyhow!("unknown account {}", addr(&tx.account)))?;
        match (&sender.keyset, &ctx.keyset) {
            (Some(k), None) => Ok(k.clone()),
            (Some(_), Some(_)) => bail!("account key set is already known; do not attach one"),
            (None, Some(k)) => {
                ensure!(
                    AccountId::from_keyset(k) == tx.account,
                    "attached key set does not hash to the account address"
                );
                check_keyset_policy(k)?;
                Ok(k.clone())
            }
            (None, None) => {
                bail!("account has no key set on chain yet; attach it to the first transaction")
            }
        }
    }

    /// Validate and apply one transaction in the block at `self.height`. On error nothing changes.
    pub fn apply_tx(&mut self, ctx: &ChainTx, sigs: &dyn SigCheck) -> Result<Receipt> {
        let height = self.height;
        let tx = &ctx.stx.tx;
        ensure!(
            tx.chain_id == self.chain_id,
            "wrong chain: chain is {}, transaction is for {}",
            self.chain_id,
            tx.chain_id
        );
        let sender = self
            .accounts
            .get(&tx.account)
            .cloned()
            .ok_or_else(|| anyhow!("unknown account {}", addr(&tx.account)))?;
        let keyset = self.authorizing_keyset(ctx)?;
        ensure!(
            height <= tx.expiry_height,
            "expired: valid through height {}, block is {}",
            tx.expiry_height,
            height
        );
        ensure!(
            tx.epoch == keyset.epoch(),
            "key set epoch mismatch: account is at epoch {}, transaction says {}",
            keyset.epoch(),
            tx.epoch
        );
        ensure!(
            tx.nonce == sender.nonce,
            "bad nonce: expected {}, found {}",
            sender.nonce,
            tx.nonce
        );
        let next_nonce = sender
            .nonce
            .checked_add(1)
            .ok_or_else(|| anyhow!("nonce overflow"))?;

        // Cheap payload checks before any signature work.
        let fee = self.fee;
        let (debit, credit) = match &tx.payload {
            QPayload::Transfer { to, amount } => {
                let need = amount
                    .checked_add(fee)
                    .ok_or_else(|| anyhow!("amount overflow"))?;
                (need, Some((*to, *amount)))
            }
            QPayload::RotateKeySet(t) => {
                keyset
                    .check_transition(t)
                    .map_err(|e| anyhow!("invalid key set transition: {e}"))?;
                check_keyset_policy(t.new_keyset())?;
                (fee, None)
            }
            QPayload::Data(d) => {
                ensure!(d.len() <= MAX_DATA_LEN, "data payload too long");
                (fee, None)
            }
        };
        ensure!(
            sender.balance >= debit,
            "insufficient balance: have {}, need {} (including fee {})",
            sender.balance,
            debit,
            fee
        );

        // Post-quantum authorization: t distinct, valid hybrid signatures from the current key set.
        let approval = sigs.check(&keyset, &ctx.stx)?;

        // Compute every new account value first, then commit (all-or-nothing).
        let mut touched: BTreeMap<AccountId, Account> = BTreeMap::new();
        let mut s = (*sender).clone();
        s.balance -= debit; // checked above
        s.nonce = next_nonce;
        let mut new_epoch = None;
        let mut new_fp = None;
        s.keyset = Some(match &tx.payload {
            QPayload::RotateKeySet(t) => {
                let nk = t.new_keyset().clone();
                new_epoch = Some(nk.epoch());
                new_fp = Some(hex::encode(nk.fingerprint()));
                nk
            }
            _ => keyset.clone(),
        });
        touched.insert(tx.account, s);
        let mut credit_to = |id: AccountId,
                             amount: u64,
                             accounts: &BTreeMap<AccountId, Arc<Account>>|
         -> Result<()> {
            let entry = match touched.remove(&id) {
                Some(a) => a,
                None => match accounts.get(&id) {
                    Some(a) => (**a).clone(),
                    None => Account {
                        keyset: None,
                        nonce: 0,
                        balance: 0,
                    },
                },
            };
            let mut entry = entry;
            entry.balance = entry
                .balance
                .checked_add(amount)
                .ok_or_else(|| anyhow!("balance overflow"))?;
            touched.insert(id, entry);
            Ok(())
        };
        if let Some((to, amount)) = credit {
            credit_to(to, amount, &self.accounts)?;
        }
        let mut burned = self.burned;
        match self.fee_collector {
            Some(c) => credit_to(c, fee, &self.accounts)?,
            None => {
                burned = burned
                    .checked_add(fee)
                    .ok_or_else(|| anyhow!("burn overflow"))?
            }
        }
        for (id, a) in touched {
            self.accounts.insert(id, Arc::new(a));
        }
        self.burned = burned;

        let (kind, to, amount) = match &tx.payload {
            QPayload::Transfer { to, amount } => ("transfer", Some(addr(to)), *amount),
            QPayload::RotateKeySet(_) => ("rotate_keyset", None, 0),
            QPayload::Data(_) => ("data", None, 0),
        };
        Ok(Receipt {
            txid: hex::encode(tx.txid()),
            account: addr(&tx.account),
            nonce: tx.nonce,
            fee,
            kind: kind.to_string(),
            to,
            amount,
            signers: approval.signers,
            keyset_epoch: approval.keyset_epoch,
            new_keyset_epoch: new_epoch,
            new_keyset_fingerprint: new_fp,
        })
    }

    /// Start executing the block at `height` on top of this state.
    pub fn child(&self, height: u64) -> Result<State> {
        ensure!(
            height == self.height + 1,
            "block height {} does not follow state height {}",
            height,
            self.height
        );
        let mut next = self.clone();
        next.height = height;
        Ok(next)
    }

    /// Credit the block reward to the proposer's reward account (no-op for a zero reward or a
    /// proposer without a reward address).
    pub fn credit_reward(&mut self, to: Option<AccountId>, reward: u64) -> Result<()> {
        let Some(to) = to else { return Ok(()) };
        if reward == 0 {
            return Ok(());
        }
        let mut a = match self.accounts.get(&to) {
            Some(a) => (**a).clone(),
            None => Account {
                keyset: None,
                nonce: 0,
                balance: 0,
            },
        };
        a.balance = a
            .balance
            .checked_add(reward)
            .ok_or_else(|| anyhow!("balance overflow"))?;
        self.minted = self
            .minted
            .checked_add(reward)
            .ok_or_else(|| anyhow!("minted overflow"))?;
        self.accounts.insert(to, Arc::new(a));
        Ok(())
    }

    /// Execute a block strictly: every transaction must apply, then the reward is credited.
    /// Returns the post-state and receipts.
    pub fn execute_block(
        &self,
        height: u64,
        txs: &[Vec<u8>],
        reward_to: Option<AccountId>,
        reward: u64,
        sigs: &dyn SigCheck,
    ) -> Result<(State, Vec<Receipt>)> {
        let mut next = self.child(height)?;
        let mut receipts = Vec::with_capacity(txs.len());
        for (i, raw) in txs.iter().enumerate() {
            let ctx =
                ChainTx::from_bytes(raw).with_context(|| format!("tx {i} does not decode"))?;
            let r = next
                .apply_tx(&ctx, sigs)
                .with_context(|| format!("tx {i} rejected"))?;
            receipts.push(r);
        }
        next.credit_reward(reward_to, reward)?;
        Ok((next, receipts))
    }
}

// ---- persistence ------------------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct AccountSnap {
    pub id: String,
    pub keyset: Option<String>,
    pub nonce: u64,
    pub balance: u64,
}

#[derive(Serialize, Deserialize)]
pub struct StateSnap {
    pub chain_id: u64,
    pub fee: u64,
    pub fee_collector: Option<String>,
    pub height: u64,
    pub burned: u64,
    #[serde(default)]
    pub minted: u64,
    pub accounts: Vec<AccountSnap>,
}

impl State {
    pub fn to_snap(&self) -> StateSnap {
        StateSnap {
            chain_id: self.chain_id,
            fee: self.fee,
            fee_collector: self.fee_collector.as_ref().map(addr),
            height: self.height,
            burned: self.burned,
            minted: self.minted,
            accounts: self
                .accounts
                .iter()
                .map(|(id, a)| AccountSnap {
                    id: addr(id),
                    keyset: a.keyset.as_ref().map(|k| hex::encode(k.to_bytes())),
                    nonce: a.nonce,
                    balance: a.balance,
                })
                .collect(),
        }
    }

    pub fn from_snap(s: &StateSnap) -> Result<Self> {
        let mut st = State::new(
            s.chain_id,
            s.fee,
            s.fee_collector.as_deref().map(parse_addr).transpose()?,
        );
        st.height = s.height;
        st.burned = s.burned;
        st.minted = s.minted;
        for a in &s.accounts {
            let keyset = match &a.keyset {
                Some(h) => Some(
                    KeySet::from_bytes(&hex::decode(h)?)
                        .map_err(|e| anyhow!("bad key set: {e}"))?,
                ),
                None => None,
            };
            st.accounts.insert(
                parse_addr(&a.id)?,
                Arc::new(Account {
                    keyset,
                    nonce: a.nonce,
                    balance: a.balance,
                }),
            );
        }
        Ok(st)
    }
}
