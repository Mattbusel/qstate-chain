//! Transaction pool: transactions that passed admission (format, chain id, key set, nonce, fee and
//! post-quantum signature checks against the finalized state), ordered per account by nonce.
//!
//! Deduplication is by wtxid (which commits to the signatures), never by txid alone: anyone can
//! append a junk authorization to a valid transaction without changing its txid, and a pool that
//! keyed on txid could be made to drop the honest variant (see qstate's `SignedTransaction::wtxid`).
//! One slot per (account, nonce): a second valid variant for the same slot replaces nothing.

use qstate::chain::AccountId;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Admission {
    Added,
    Duplicate,
    SlotTaken,
    PoolFull,
}

struct Entry {
    wtxid: [u8; 32],
    raw: Arc<Vec<u8>>,
    /// Finalized height at which this node last sent the transaction to its peers.
    last_sent: u64,
}

pub struct Mempool {
    by_slot: BTreeMap<(AccountId, u64), Entry>,
    by_wtxid: HashMap<[u8; 32], (AccountId, u64)>,
    bytes: usize,
    limit: usize,
}

impl Mempool {
    pub fn new(limit: usize) -> Self {
        Mempool {
            by_slot: BTreeMap::new(),
            by_wtxid: HashMap::new(),
            bytes: 0,
            limit,
        }
    }

    pub fn len(&self) -> usize {
        self.by_slot.len()
    }

    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn contains(&self, wtxid: &[u8; 32]) -> bool {
        self.by_wtxid.contains_key(wtxid)
    }

    /// Insert an admitted transaction; `height` is the current finalized height (the caller
    /// gossips the transaction right away, so it counts as sent at `height`).
    pub fn insert(
        &mut self,
        account: AccountId,
        nonce: u64,
        wtxid: [u8; 32],
        raw: Vec<u8>,
        height: u64,
    ) -> Admission {
        if self.by_wtxid.contains_key(&wtxid) {
            return Admission::Duplicate;
        }
        if self.by_slot.contains_key(&(account, nonce)) {
            return Admission::SlotTaken;
        }
        if self.by_slot.len() >= self.limit {
            return Admission::PoolFull;
        }
        self.bytes += raw.len();
        self.by_wtxid.insert(wtxid, (account, nonce));
        self.by_slot.insert(
            (account, nonce),
            Entry {
                wtxid,
                raw: Arc::new(raw),
                last_sent: height,
            },
        );
        Admission::Added
    }

    pub fn remove(&mut self, wtxid: &[u8; 32]) {
        if let Some(slot) = self.by_wtxid.remove(wtxid) {
            if let Some(e) = self.by_slot.remove(&slot) {
                self.bytes -= e.raw.len();
            }
        }
    }

    /// Candidates for a block, per account starting at the account's next nonce in `nonce_of`
    /// (accounts in id order, nonces ascending). Entries below the next nonce are skipped.
    pub fn candidates(
        &self,
        nonce_of: impl Fn(&AccountId) -> Option<u64>,
    ) -> Vec<(AccountId, u64, [u8; 32], Arc<Vec<u8>>)> {
        let mut out = Vec::new();
        let mut current: Option<(AccountId, u64)> = None;
        for ((account, nonce), e) in &self.by_slot {
            let next = match current {
                Some((a, n)) if a == *account => n,
                _ => {
                    let n = nonce_of(account).unwrap_or(0);
                    current = Some((*account, n));
                    n
                }
            };
            if *nonce < next {
                continue;
            }
            out.push((*account, *nonce, e.wtxid, e.raw.clone()));
        }
        out
    }

    /// Transactions not sent to peers for `every` finalized heights (at most `max`, lowest
    /// account/nonce first), marked as sent at `height`. Rebroadcasting covers peers that were
    /// behind when they first saw a transaction and rejected it, and messages lost in transit.
    pub fn rebroadcast_due(&mut self, height: u64, every: u64, max: usize) -> Vec<Arc<Vec<u8>>> {
        let mut out = Vec::new();
        for e in self.by_slot.values_mut() {
            if out.len() >= max {
                break;
            }
            if height >= e.last_sent + every {
                e.last_sent = height;
                out.push(e.raw.clone());
            }
        }
        out
    }

    /// Drop transactions whose nonce is already used in the finalized state (included or replaced).
    /// Expired transactions are dropped when a block builder fails to apply them.
    pub fn prune(&mut self, nonce_of: impl Fn(&AccountId) -> Option<u64>, _height: u64) {
        let stale: Vec<[u8; 32]> = self
            .by_slot
            .iter()
            .filter(|((a, n), _)| nonce_of(a).map(|next| *n < next).unwrap_or(false))
            .map(|(_, e)| e.wtxid)
            .collect();
        for w in stale {
            self.remove(&w);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_slots_and_candidates() {
        let a = AccountId([1; 32]);
        let b = AccountId([2; 32]);
        let mut m = Mempool::new(10);
        assert_eq!(m.insert(a, 0, [1; 32], vec![0; 10], 0), Admission::Added);
        assert_eq!(
            m.insert(a, 0, [1; 32], vec![0; 10], 0),
            Admission::Duplicate
        );
        assert_eq!(
            m.insert(a, 0, [9; 32], vec![0; 10], 0),
            Admission::SlotTaken
        );
        assert_eq!(m.insert(a, 1, [2; 32], vec![0; 10], 0), Admission::Added);
        assert_eq!(m.insert(b, 5, [3; 32], vec![0; 10], 0), Admission::Added);
        assert_eq!(m.bytes(), 30);
        let c = m.candidates(|id| if *id == a { Some(1) } else { Some(5) });
        assert_eq!(c.len(), 2);
        assert_eq!((c[0].0, c[0].1), (a, 1));
        assert_eq!((c[1].0, c[1].1), (b, 5));
        m.prune(|id| if *id == a { Some(2) } else { Some(0) }, 0);
        assert_eq!(m.len(), 1);
        assert_eq!(m.rebroadcast_due(5, 10, 10).len(), 0);
        assert_eq!(m.rebroadcast_due(10, 10, 10).len(), 1);
        assert_eq!(m.rebroadcast_due(10, 10, 10).len(), 0);
        m.remove(&[3; 32]);
        assert_eq!(m.len(), 0);
        assert_eq!(m.bytes(), 0);
    }

    #[test]
    fn pool_limit() {
        let mut m = Mempool::new(1);
        assert_eq!(
            m.insert(AccountId([1; 32]), 0, [1; 32], vec![], 0),
            Admission::Added
        );
        assert_eq!(
            m.insert(AccountId([1; 32]), 1, [2; 32], vec![], 0),
            Admission::PoolFull
        );
    }
}
