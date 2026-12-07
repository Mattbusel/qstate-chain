//! Consensus-level types: the block and the validator signing scheme.
//!
//! Adapted from Commonware's `alto` (types/src/block.rs and types/src/consensus.rs at commit
//! 2f49f19, the `pq` proof of concept), Copyright (c) 2025 Commonware, Inc., dual-licensed
//! MIT OR Apache-2.0. See LICENSES/ and NOTICE.md. Changes: post-quantum only (no BLS, no
//! Ed25519), the genesis block commits to the genesis file hash, and the namespace binds the
//! chain id.

use bytes::{BufMut, Bytes};
use commonware_codec::{
    varint::UInt, Buf, BufsMut, Encode, EncodeSize, Error, RangeCfg, Read, ReadExt, Write,
};
use commonware_consensus::{
    simplex::types::{Context as CContext, Finalization as CFinalization},
    types::{Epoch, Height, Round, View},
    CertifiableBlock, Heightable,
};
use commonware_cryptography::{
    ml_dsa,
    sha256::{Digest, Sha256},
    Digest as _, Digestible, Hasher, Signer,
};
use commonware_utils::NZU64;
use std::num::NonZero;

/// Validator identity key (ML-DSA-65). It authenticates p2p connections and signs consensus votes.
pub type PublicKey = ml_dsa::PublicKey;
/// Validator private key (ML-DSA-65, stored as its 32-byte FIPS 204 seed).
pub type PrivateKey = ml_dsa::PrivateKey;

/// Simplex signing scheme: every vote is an individual ML-DSA-65 signature and a certificate is a
/// quorum of them (attributable, no aggregation).
pub type Scheme = commonware_consensus::simplex::scheme::ml_dsa::Scheme<PublicKey>;

pub type Context = CContext<Digest, PublicKey>;
pub type Finalization = CFinalization<Scheme, Digest>;

/// The chain does not reconfigure its validator set, so it stays in epoch 0 forever (as in alto).
pub const EPOCH: Epoch = Epoch::zero();
pub const EPOCH_LENGTH: NonZero<u64> = NZU64!(u64::MAX);

/// Signing namespace for consensus and p2p. Binding the chain id keeps votes for one network from
/// being replayed on another network that shares validator keys.
pub fn namespace(chain_id: u64) -> Vec<u8> {
    let mut ns = b"_QSTATE_CHAIN_".to_vec();
    ns.extend_from_slice(chain_id.to_string().as_bytes());
    ns
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The consensus context when this block was proposed.
    pub context: Context,
    /// The parent block's digest (for the genesis block: the SHA-256 of the genesis file).
    pub parent: Digest,
    /// The height of the block in the blockchain.
    pub height: Height,
    /// The timestamp of the block (in milliseconds since the Unix epoch).
    pub timestamp: u64,
    /// Encoded [crate::payload::Payload]: the state root and the ordered transactions.
    pub data: Bytes,
    /// Pre-computed digest of the block.
    digest: Digest,
}

impl Block {
    /// The genesis block. Every validator derives the same block from the same genesis file.
    pub fn genesis(genesis_hash: Digest, genesis_payload: Bytes) -> Self {
        let context = Context {
            round: Round::new(EPOCH, View::zero()),
            leader: PrivateKey::from_seed(0).public_key(),
            parent: (View::zero(), Digest::EMPTY),
        };
        Self::new(context, genesis_hash, Height::zero(), 0, genesis_payload)
    }

    fn compute_digest(
        context: &Context,
        parent: &Digest,
        height: Height,
        timestamp: u64,
        data: &[u8],
    ) -> Digest {
        let mut hasher = Sha256::default();
        hasher
            .update(&context.encode())
            .update(parent)
            .update(&height.get().to_be_bytes())
            .update(&timestamp.to_be_bytes())
            .update(data);
        let (_, digest) = hasher.finalize();
        digest
    }

    pub fn new(
        context: Context,
        parent: Digest,
        height: Height,
        timestamp: u64,
        data: Bytes,
    ) -> Self {
        let digest = Self::compute_digest(&context, &parent, height, timestamp, &data);
        Self {
            context,
            parent,
            height,
            timestamp,
            data,
            digest,
        }
    }

    /// Codec configuration that rejects blocks whose payload exceeds `max_payload` bytes.
    pub fn codec_config(max_payload: u32) -> RangeCfg<usize> {
        let max_payload =
            usize::try_from(max_payload).expect("block size is unsupported on this platform");
        RangeCfg::from(..=max_payload)
    }
}

impl Write for Block {
    fn write(&self, writer: &mut impl BufMut) {
        self.context.write(writer);
        self.parent.write(writer);
        self.height.write(writer);
        UInt(self.timestamp).write(writer);
        self.data.write(writer);
    }

    fn write_bufs(&self, writer: &mut impl BufsMut) {
        self.context.write_bufs(writer);
        self.parent.write_bufs(writer);
        self.height.write_bufs(writer);
        UInt(self.timestamp).write_bufs(writer);
        self.data.write_bufs(writer);
    }
}

impl Read for Block {
    type Cfg = RangeCfg<usize>;

    fn read_cfg(reader: &mut impl Buf, cfg: &Self::Cfg) -> Result<Self, Error> {
        let context = Context::read(reader)?;
        let parent = Digest::read(reader)?;
        let height = Height::read(reader)?;
        let timestamp = UInt::read(reader)?.0;
        let data = Bytes::read_cfg(reader, cfg)?;
        let digest = Self::compute_digest(&context, &parent, height, timestamp, &data);
        Ok(Self {
            context,
            parent,
            height,
            timestamp,
            data,
            digest,
        })
    }
}

impl EncodeSize for Block {
    fn encode_size(&self) -> usize {
        self.context.encode_size()
            + self.parent.encode_size()
            + self.height.encode_size()
            + UInt(self.timestamp).encode_size()
            + self.data.encode_size()
    }

    fn encode_inline_size(&self) -> usize {
        self.context.encode_inline_size()
            + self.parent.encode_inline_size()
            + self.height.encode_inline_size()
            + UInt(self.timestamp).encode_inline_size()
            + self.data.encode_inline_size()
    }
}

impl Digestible for Block {
    type Digest = Digest;

    fn digest(&self) -> Digest {
        self.digest
    }
}

impl commonware_consensus::Block for Block {
    fn parent(&self) -> Digest {
        self.parent
    }
}

impl Heightable for Block {
    fn height(&self) -> Height {
        self.height
    }
}

impl CertifiableBlock for Block {
    type Context = Context;

    fn context(&self) -> Self::Context {
        self.context.clone()
    }
}
