//! Genesis file: chain id, fee settings, validator set and initial QSTATE allocations.

use crate::payload::Payload;
use crate::state::{addr, parse_addr, State};
use crate::types::{Block, PrivateKey, PublicKey};
use anyhow::{anyhow, bail, ensure, Context as _, Result};
use bytes::Bytes;
use commonware_codec::{DecodeExt, Encode};
use commonware_cryptography::{sha256::Digest, Hasher, Sha256, Signer};
use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::Path;

/// Marker for parameters that must be chosen before a network launches.
pub const TO_SET: &str = "TO_SET";

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Genesis {
    /// Numeric chain id, bound into every transaction sighash and every consensus vote.
    pub chain_id: u64,
    /// Human-readable network name.
    pub network: String,
    /// Ticker of the native coin.
    pub token_symbol: String,
    /// Display decimals: 1 QSTATE = 10^decimals base units.
    pub decimals: u8,
    /// Flat fee in base units charged to the sender of every transaction.
    pub fee: u64,
    /// Address (qs...) credited with fees. Empty string burns fees.
    #[serde(default)]
    pub fee_collector: String,
    /// New base units minted per finalized block and credited to the proposing validator's
    /// `reward_address` (0 = no rewards, fixed supply).
    #[serde(default)]
    pub block_reward: u64,
    pub consensus: ConsensusParams,
    pub validators: Vec<Validator>,
    #[serde(default)]
    pub allocations: Vec<Allocation>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusParams {
    /// Minimum time between a block and its parent, in milliseconds.
    pub block_time_ms: u64,
    /// How long validators wait for a proposal before voting to skip the view.
    pub leader_timeout_ms: u64,
    /// Consecutive views led by the same validator (round-robin, must be > 1).
    pub leader_term_length: u32,
    /// Largest block payload in bytes.
    pub max_block_bytes: u32,
    /// Most transactions a proposer puts in one block.
    pub max_block_txs: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Validator {
    pub name: String,
    /// Hex ML-DSA-65 public key (1952 bytes).
    pub public_key: String,
    /// Address other validators dial (host:port).
    pub p2p_address: String,
    /// Account (qs...) credited with this validator's block rewards. Empty = no rewards.
    #[serde(default)]
    pub reward_address: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Allocation {
    /// Account address (qs + 64 hex).
    pub address: String,
    /// Balance in base units.
    pub balance: u64,
    /// Optional label (ignored by the chain).
    #[serde(default)]
    pub label: String,
}

impl Genesis {
    /// Load and validate a genesis file. Refuses files that still contain TO_SET placeholders.
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read genesis file {}", path.display()))?;
        let unset: Vec<&str> = raw
            .lines()
            .filter(|l| !l.trim_start().starts_with('#') && l.contains(TO_SET))
            .map(|l| l.split('=').next().unwrap_or(l).trim())
            .collect();
        if !unset.is_empty() {
            bail!(
                "genesis {} still has TO_SET placeholders: {}",
                path.display(),
                unset.join(", ")
            );
        }
        let g: Genesis = toml::from_str(&raw).context("genesis file does not parse")?;
        g.validate()?;
        Ok(g)
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.validators.is_empty(),
            "genesis needs at least one validator"
        );
        ensure!(
            self.consensus.leader_term_length > 1,
            "leader_term_length must be greater than 1"
        );
        ensure!(
            self.consensus.block_time_ms < self.consensus.leader_timeout_ms,
            "block_time_ms must be below leader_timeout_ms"
        );
        ensure!(
            self.consensus.max_block_bytes >= 64 * 1024,
            "max_block_bytes must be at least 65536"
        );
        let keys = self.validator_keys()?;
        let mut seen = std::collections::BTreeSet::new();
        for (v, k) in self.validators.iter().zip(&keys) {
            ensure!(
                seen.insert(k.encode().to_vec()),
                "validator {} listed twice",
                v.name
            );
            v.p2p_address
                .parse::<SocketAddr>()
                .with_context(|| format!("validator {} p2p_address is not host:port", v.name))?;
            if !v.reward_address.trim().is_empty() {
                parse_addr(&v.reward_address)
                    .with_context(|| format!("validator {} reward_address invalid", v.name))?;
            }
        }
        self.initial_state()?;
        Ok(())
    }

    pub fn validator_keys(&self) -> Result<Vec<PublicKey>> {
        self.validators
            .iter()
            .map(|v| {
                let b = hex::decode(&v.public_key)
                    .with_context(|| format!("validator {} public_key is not hex", v.name))?;
                PublicKey::decode(b)
                    .map_err(|e| anyhow!("validator {} public_key invalid: {e:?}", v.name))
            })
            .collect()
    }

    pub fn fee_collector(&self) -> Result<Option<qstate::chain::AccountId>> {
        if self.fee_collector.trim().is_empty() {
            Ok(None)
        } else {
            Ok(Some(parse_addr(&self.fee_collector)?))
        }
    }

    pub fn initial_state(&self) -> Result<State> {
        let mut st = State::new(self.chain_id, self.fee, self.fee_collector()?);
        for a in &self.allocations {
            let id = parse_addr(&a.address)
                .with_context(|| format!("allocation address {} invalid", a.address))?;
            st.allocate_address(id, a.balance)?;
        }
        ensure!(
            st.total_supply() <= u64::MAX as u128,
            "genesis supply overflows u64"
        );
        Ok(st)
    }

    /// SHA-256 of the canonical JSON encoding of the parsed genesis (whitespace and comments in the
    /// TOML file do not matter).
    pub fn hash(&self) -> Digest {
        let canonical = serde_json::to_vec(self).expect("genesis serializes");
        Sha256::hash(&[b"qstate-chain/genesis/v1".as_slice(), &canonical])
    }

    /// The genesis block: parent = genesis hash, payload = genesis state root, no transactions.
    pub fn block(&self) -> Result<Block> {
        let st = self.initial_state()?;
        let payload = Payload {
            state_root: st.root(),
            txs: vec![],
        };
        Ok(Block::genesis(self.hash(), Bytes::from(payload.to_bytes())))
    }
}

// ---- validator key files ---------------------------------------------------------------------

#[derive(Serialize, Deserialize)]
pub struct KeyFile {
    /// Hex ML-DSA-65 seed (32 bytes). Secret.
    pub private_key: String,
    /// Hex ML-DSA-65 public key.
    pub public_key: String,
}

pub fn new_validator_key() -> (PrivateKey, KeyFile) {
    use commonware_math::algebra::Random;
    let sk = PrivateKey::random(commonware_utils::sys_rng());
    let kf = KeyFile {
        private_key: hex::encode(sk.encode()),
        public_key: hex::encode(sk.public_key().encode()),
    };
    (sk, kf)
}

pub fn load_validator_key(path: &Path) -> Result<PrivateKey> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("cannot read key file {}", path.display()))?;
    let kf: KeyFile = toml::from_str(&raw).context("key file does not parse")?;
    let b = hex::decode(kf.private_key.trim()).context("private_key is not hex")?;
    PrivateKey::decode(b).map_err(|e| anyhow!("private key invalid: {e:?}"))
}

pub fn write_secret_file(path: &Path, contents: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, contents)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Summary printed by `genesis show`.
pub fn describe(g: &Genesis) -> Result<String> {
    let st = g.initial_state()?;
    let mut out = String::new();
    out.push_str(&format!("network        {}\n", g.network));
    out.push_str(&format!("chain id       {}\n", g.chain_id));
    out.push_str(&format!("genesis hash   {}\n", hex::encode(g.hash())));
    out.push_str(&format!(
        "genesis block  {}\n",
        hex::encode(commonware_cryptography::Digestible::digest(&g.block()?))
    ));
    out.push_str(&format!("state root     {}\n", hex::encode(st.root())));
    out.push_str(&format!(
        "coin           {} ({} decimals)\n",
        g.token_symbol, g.decimals
    ));
    out.push_str(&format!(
        "fee            {} base units per transaction\n",
        g.fee
    ));
    out.push_str(&format!(
        "fee collector  {}\n",
        g.fee_collector()?
            .map(|c| addr(&c))
            .unwrap_or_else(|| "none (fees burned)".into())
    ));
    out.push_str(&format!(
        "supply         {} base units\n",
        st.total_supply()
    ));
    out.push_str(&format!("validators     {}\n", g.validators.len()));
    for v in &g.validators {
        out.push_str(&format!(
            "  {} {} pk {}..\n",
            v.name,
            v.p2p_address,
            &v.public_key[..16.min(v.public_key.len())]
        ));
    }
    out.push_str(&format!("allocations    {}\n", g.allocations.len()));
    for a in &g.allocations {
        out.push_str(&format!("  {} {} {}\n", a.address, a.balance, a.label));
    }
    Ok(out)
}
