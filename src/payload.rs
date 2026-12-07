//! Wire formats owned by this chain: the block payload and the chain transaction envelope.
//!
//! The transaction itself is qstate's `SignedTransaction` (canonical encoding, SHAKE256 sighash
//! bound to the chain id, t-of-n hybrid ML-DSA-87 + SLH-DSA authorizations). The envelope only adds
//! an optional key set reveal: an account that so far exists only as an address (it received
//! QSTATE but never spent) attaches the key set whose hash is its address on its first outgoing
//! transaction.

use anyhow::{anyhow, bail, ensure, Result};
use qstate::chain::SignedTransaction;
use qstate::policy::KeySet;

const PAYLOAD_VERSION: u8 = 1;
const ENVELOPE_VERSION: u8 = 1;
/// Upper bound on one encoded envelope (a 255-member key set transition plus signatures fits).
pub const MAX_ENVELOPE_LEN: usize = 4 << 20;

/// One transaction as it travels in blocks and through the RPC.
#[derive(Clone, Debug)]
pub struct ChainTx {
    /// Key set reveal for an address-only account (must hash to the sending account's address).
    pub keyset: Option<KeySet>,
    /// The qstate signed transaction.
    pub stx: SignedTransaction,
}

impl ChainTx {
    pub fn to_bytes(&self) -> Vec<u8> {
        let stx = self.stx.to_bytes();
        let mut out = Vec::with_capacity(stx.len() + 16);
        out.push(ENVELOPE_VERSION);
        match &self.keyset {
            Some(ks) => {
                out.push(1);
                let ks = ks.to_bytes();
                out.extend_from_slice(&(ks.len() as u32).to_le_bytes());
                out.extend_from_slice(&ks);
            }
            None => out.push(0),
        }
        out.extend_from_slice(&(stx.len() as u32).to_le_bytes());
        out.extend_from_slice(&stx);
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        ensure!(bytes.len() <= MAX_ENVELOPE_LEN, "transaction too large");
        let mut r = Reader(bytes);
        ensure!(r.u8()? == ENVELOPE_VERSION, "unknown envelope version");
        let keyset = match r.u8()? {
            0 => None,
            1 => Some(KeySet::from_bytes(r.var()?).map_err(|e| anyhow!("bad key set: {e}"))?),
            _ => bail!("bad key set flag"),
        };
        let stx = SignedTransaction::from_bytes(r.var()?)
            .map_err(|e| anyhow!("bad signed transaction: {e}"))?;
        ensure!(r.0.is_empty(), "trailing bytes after transaction");
        Ok(ChainTx { keyset, stx })
    }

    /// qstate transaction id (excludes signatures).
    pub fn txid(&self) -> [u8; 32] {
        self.stx.tx.txid()
    }
}

/// Block payload: the post-execution state root followed by the ordered transactions.
#[derive(Clone, Debug)]
pub struct Payload {
    pub state_root: [u8; 32],
    pub txs: Vec<Vec<u8>>,
}

impl Payload {
    pub fn to_bytes(&self) -> Vec<u8> {
        let body: usize = self.txs.iter().map(|t| t.len() + 4).sum();
        let mut out = Vec::with_capacity(1 + 32 + 4 + body);
        out.push(PAYLOAD_VERSION);
        out.extend_from_slice(&self.state_root);
        out.extend_from_slice(&(self.txs.len() as u32).to_le_bytes());
        for t in &self.txs {
            out.extend_from_slice(&(t.len() as u32).to_le_bytes());
            out.extend_from_slice(t);
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader(bytes);
        ensure!(r.u8()? == PAYLOAD_VERSION, "unknown payload version");
        let state_root: [u8; 32] = r.take(32)?.try_into().expect("32 bytes");
        let count = r.u32()? as usize;
        ensure!(count <= 10_000, "too many transactions");
        let mut txs = Vec::with_capacity(count);
        for _ in 0..count {
            txs.push(r.var()?.to_vec());
        }
        ensure!(r.0.is_empty(), "trailing bytes after payload");
        Ok(Payload { state_root, txs })
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        ensure!(self.0.len() >= n, "truncated");
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Ok(a)
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().expect("4 bytes"),
        ))
    }
    fn var(&mut self) -> Result<&'a [u8]> {
        let n = self.u32()? as usize;
        ensure!(n <= MAX_ENVELOPE_LEN, "length too large");
        self.take(n)
    }
}
