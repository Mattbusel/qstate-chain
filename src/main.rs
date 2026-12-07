//! qstate-chain: a post-quantum Layer 1.
//!
//! Consensus: Commonware simplex with ML-DSA-65 (FIPS 204) validator votes and certificates, peers
//! authenticated with ML-DSA-65 identities and ML-KEM-768 (FIPS 203) handshakes. Accounts: qstate
//! t-of-n hybrid key sets where every signature is ML-DSA (FIPS 204) AND SLH-DSA (FIPS 205).

mod application;
mod bench;
mod engine;
mod genesis;
mod mempool;
mod node;
mod payload;
mod rpc;
mod run;
mod state;
mod types;
mod wallet;

#[cfg(test)]
mod tests;

use anyhow::{anyhow, bail, ensure, Context as _, Result};
use clap::{Parser, Subcommand};
use commonware_cryptography::Signer;
use genesis::{ConsensusParams, Genesis, KeyFile, Validator};
use qstate::chain::Payload as QPayload;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use wallet::{Client, Wallet};

#[derive(Parser)]
#[command(
    name = "qstate-chain",
    version,
    about = "Post-quantum Layer 1 node, wallet and devnet tools"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run a validator.
    Node {
        #[arg(long)]
        genesis: PathBuf,
        /// Validator key file (from `keygen` or `devnet-init`).
        #[arg(long)]
        key: PathBuf,
        /// Data directory (consensus archives, state snapshot, block index).
        #[arg(long)]
        data: PathBuf,
        /// RPC listen address.
        #[arg(long, default_value = "127.0.0.1:8545")]
        rpc: SocketAddr,
        /// P2P listen address (default: this validator's p2p_address from genesis).
        #[arg(long)]
        p2p_listen: Option<SocketAddr>,
        /// Public-internet p2p settings (default: local network settings).
        #[arg(long)]
        public: bool,
        #[arg(long, default_value_t = 4)]
        worker_threads: usize,
        #[arg(long, default_value_t = 2)]
        signature_threads: usize,
        #[arg(long, default_value_t = 50_000)]
        mempool_limit: usize,
    },
    /// Write a local devnet: genesis, validator keys and a funded faucet wallet (127.0.0.1 only).
    DevnetInit {
        #[arg(long, default_value = "devnet")]
        dir: PathBuf,
        #[arg(long, default_value_t = 4)]
        validators: usize,
        #[arg(long, default_value_t = 30400)]
        p2p_base_port: u16,
        #[arg(long, default_value_t = 7357)]
        chain_id: u64,
        #[arg(long, default_value_t = 200)]
        block_time_ms: u64,
        /// Faucet balance in whole QSTATE (devnet only).
        #[arg(long, default_value_t = 1_000_000_000)]
        faucet_qstate: u64,
        #[arg(long)]
        force: bool,
    },
    /// Generate a validator key (ML-DSA-65).
    Keygen {
        #[arg(long)]
        out: PathBuf,
    },
    /// Genesis tools.
    Genesis {
        #[command(subcommand)]
        cmd: GenesisCmd,
    },
    /// Wallet: hybrid ML-DSA + SLH-DSA accounts.
    Wallet {
        #[command(subcommand)]
        cmd: WalletCmd,
    },
    /// Load test against running validators.
    Bench {
        /// Funded wallet that pays for the test accounts.
        #[arg(long)]
        wallet: PathBuf,
        /// Comma-separated RPC endpoints.
        #[arg(long, default_value = "http://127.0.0.1:18540")]
        rpc: String,
        #[arg(long, default_value_t = 8)]
        senders: usize,
        #[arg(long, default_value_t = 50)]
        txs_per_sender: usize,
        /// Threads used to sign the test transactions before the clock starts.
        #[arg(long, default_value_t = 4)]
        threads: usize,
        /// Concurrent HTTP submissions.
        #[arg(long, default_value_t = 16)]
        submit_threads: usize,
        #[arg(long, default_value = "mldsa87+slh-shake-256f")]
        suite: String,
        #[arg(long, default_value_t = 600)]
        timeout_secs: u64,
    },
    /// Measured encoded sizes of votes, certificates, keys and transactions.
    Sizes {
        #[arg(long, default_value_t = 7357)]
        chain_id: u64,
    },
}

#[derive(Subcommand)]
enum GenesisCmd {
    /// Validate a genesis file and print its summary and hash.
    Show { file: PathBuf },
}

#[derive(Subcommand)]
enum WalletCmd {
    /// Create a new account key set.
    New {
        #[arg(long)]
        out: PathBuf,
        /// qstate suite (hybrid only), e.g. mldsa87+slh-shake-256f, mldsa65+slh-shake-192s.
        #[arg(long, default_value = "mldsa87+slh-shake-256f")]
        suite: String,
        /// Key set size.
        #[arg(long, default_value_t = 1)]
        members: usize,
        /// Signatures required.
        #[arg(long, default_value_t = 1)]
        threshold: u8,
    },
    /// Print the account address.
    Address {
        #[arg(long)]
        wallet: PathBuf,
    },
    /// Balance, nonce and key set epoch of a wallet or address.
    Balance {
        #[arg(long)]
        wallet: Option<PathBuf>,
        #[arg(long)]
        address: Option<String>,
        #[arg(long, default_value = "http://127.0.0.1:18540")]
        rpc: String,
    },
    /// Sign and send a QSTATE transfer (amount in base units).
    Send {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long, default_value = "http://127.0.0.1:18540")]
        rpc: String,
        /// Return without waiting for finality.
        #[arg(long)]
        no_wait: bool,
    },
    /// Sign a transfer offline and print it as hex (submit with `wallet submit`).
    Sign {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long)]
        to: String,
        #[arg(long)]
        amount: u64,
        #[arg(long)]
        chain_id: u64,
        #[arg(long)]
        nonce: u64,
        #[arg(long)]
        expiry_height: u64,
        /// Attach the key set (first spend of an address-only account).
        #[arg(long)]
        reveal: bool,
    },
    /// Submit a signed transaction (hex).
    Submit {
        #[arg(long)]
        tx: String,
        #[arg(long, default_value = "http://127.0.0.1:18540")]
        rpc: String,
    },
    /// Replace the account's key set with fresh keys (authorized by the current key set).
    Rotate {
        #[arg(long)]
        wallet: PathBuf,
        #[arg(long, default_value_t = 1)]
        members: usize,
        #[arg(long, default_value_t = 1)]
        threshold: u8,
        #[arg(long, default_value = "http://127.0.0.1:18540")]
        rpc: String,
    },
}

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Node {
            genesis,
            key,
            data,
            rpc,
            p2p_listen,
            public,
            worker_threads,
            signature_threads,
            mempool_limit,
        } => run::run(run::NodeArgs {
            genesis,
            key,
            data,
            rpc,
            p2p_listen,
            public,
            worker_threads,
            signature_threads,
            mempool_limit,
        }),
        Cmd::DevnetInit {
            dir,
            validators,
            p2p_base_port,
            chain_id,
            block_time_ms,
            faucet_qstate,
            force,
        } => devnet_init(
            &dir,
            validators,
            p2p_base_port,
            chain_id,
            block_time_ms,
            faucet_qstate,
            force,
        ),
        Cmd::Keygen { out } => {
            ensure!(!out.exists(), "{} exists", out.display());
            let (sk, kf) = genesis::new_validator_key();
            genesis::write_secret_file(&out, &toml::to_string(&kf)?)?;
            println!(
                "public_key = \"{}\"",
                hex::encode(commonware_codec::Encode::encode(&sk.public_key()))
            );
            Ok(())
        }
        Cmd::Genesis {
            cmd: GenesisCmd::Show { file },
        } => {
            let g = Genesis::load(&file)?;
            print!("{}", genesis::describe(&g)?);
            Ok(())
        }
        Cmd::Wallet { cmd } => wallet_cmd(cmd),
        Cmd::Bench {
            wallet,
            rpc,
            senders,
            txs_per_sender,
            threads,
            submit_threads,
            suite,
            timeout_secs,
        } => {
            let report = bench::run(bench::BenchArgs {
                rpcs: rpc
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect(),
                funder: Wallet::load(&wallet)?,
                senders,
                txs_per_sender,
                threads,
                submit_threads,
                suite: wallet::parse_suite(&suite)?,
                timeout: Duration::from_secs(timeout_secs),
            })?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        Cmd::Sizes { chain_id } => {
            println!(
                "{}",
                serde_json::to_string_pretty(&bench::sizes(chain_id)?)?
            );
            Ok(())
        }
    }
}

fn devnet_init(
    dir: &Path,
    n: usize,
    base_port: u16,
    chain_id: u64,
    block_time_ms: u64,
    faucet_qstate: u64,
    force: bool,
) -> Result<()> {
    ensure!((1..=64).contains(&n), "validators must be 1..=64");
    if dir.join("genesis.toml").exists() && !force {
        bail!(
            "{} already has a genesis.toml (use --force to overwrite)",
            dir.display()
        );
    }
    std::fs::create_dir_all(dir)?;
    let decimals = 9u8;
    let faucet_balance = faucet_qstate
        .checked_mul(10u64.pow(decimals as u32))
        .ok_or_else(|| anyhow!("faucet balance overflows u64"))?;
    let faucet = Wallet::generate(wallet::parse_suite("mldsa87+slh-shake-256f")?, 1, 1)?;
    faucet.save(&dir.join("faucet.wallet.json"))?;

    let mut validators = Vec::new();
    for i in 0..n {
        let (_, kf) = genesis::new_validator_key();
        let path = dir.join(format!("validator-{i}.key"));
        genesis::write_secret_file(
            &path,
            &toml::to_string(&KeyFile {
                private_key: kf.private_key.clone(),
                public_key: kf.public_key.clone(),
            })?,
        )?;
        validators.push(Validator {
            name: format!("validator-{i}"),
            public_key: kf.public_key,
            p2p_address: format!("127.0.0.1:{}", base_port + i as u16),
            reward_address: String::new(),
        });
    }
    let g = Genesis {
        chain_id,
        network: "qstate-devnet".into(),
        token_symbol: "QSTATE".into(),
        decimals,
        fee: 1_000,
        fee_collector: String::new(),
        block_reward: 0,
        consensus: ConsensusParams {
            block_time_ms,
            leader_timeout_ms: (block_time_ms * 5).max(1_000),
            leader_term_length: 100,
            max_block_bytes: 4 * 1024 * 1024,
            max_block_txs: 2_000,
        },
        validators,
        allocations: vec![genesis::Allocation {
            address: faucet.file.address.clone(),
            balance: faucet_balance,
            label: "devnet faucet".into(),
        }],
    };
    g.validate()?;
    let body = toml::to_string_pretty(&g)?;
    let text = format!(
        "# qstate-chain LOCAL DEVNET genesis, written by `qstate-chain devnet-init`.\n\
         # Every value here is a devnet placeholder for local testing; none is an economic decision.\n\
         # Mainnet/testnet economics live in genesis.template.toml as TO_SET parameters.\n\n{body}"
    );
    std::fs::write(dir.join("genesis.toml"), text)?;
    let g2 = Genesis::load(&dir.join("genesis.toml")).context("written genesis does not load")?;
    print!("{}", genesis::describe(&g2)?);
    println!(
        "faucet wallet  {}",
        dir.join("faucet.wallet.json").display()
    );
    Ok(())
}

fn wallet_cmd(cmd: WalletCmd) -> Result<()> {
    match cmd {
        WalletCmd::New {
            out,
            suite,
            members,
            threshold,
        } => {
            ensure!(!out.exists(), "{} exists", out.display());
            let w = Wallet::generate(wallet::parse_suite(&suite)?, members, threshold)?;
            w.save(&out)?;
            println!("{}", w.file.address);
            eprintln!(
                "{}-of-{} {} key set, {} bytes; wallet written to {} (contains secret seeds)",
                threshold,
                members,
                w.suite.name(),
                w.keyset.to_bytes().len(),
                out.display()
            );
            Ok(())
        }
        WalletCmd::Address { wallet } => {
            println!("{}", Wallet::load(&wallet)?.file.address);
            Ok(())
        }
        WalletCmd::Balance {
            wallet,
            address,
            rpc,
        } => {
            let address = match (wallet, address) {
                (Some(w), _) => Wallet::load(&w)?.file.address,
                (None, Some(a)) => a,
                (None, None) => bail!("give --wallet or --address"),
            };
            let c = Client::new(&rpc);
            let v = c.account(&address)?;
            println!("{}", serde_json::to_string_pretty(&v)?);
            Ok(())
        }
        WalletCmd::Send {
            wallet,
            to,
            amount,
            rpc,
            no_wait,
        } => {
            let c = Client::new(&rpc);
            let mut w = Wallet::load(&wallet)?;
            let view = wallet::account_view(&c, &w.file.address)?;
            if w.sync_epoch(view.epoch)? {
                w.save(&wallet)?;
            }
            let (txid, size) = wallet::transfer(&c, &w, &to, amount)?;
            println!("txid {txid} ({size} bytes)");
            if !no_wait {
                let r = c.wait_tx(&txid, Duration::from_secs(120))?;
                println!("finalized at height {}", r["height"]);
            }
            Ok(())
        }
        WalletCmd::Sign {
            wallet,
            to,
            amount,
            chain_id,
            nonce,
            expiry_height,
            reveal,
        } => {
            let w = Wallet::load(&wallet)?;
            let ctx = w.sign(
                chain_id,
                nonce,
                expiry_height,
                QPayload::Transfer {
                    to: state::parse_addr(&to)?,
                    amount,
                },
                reveal,
            )?;
            println!("{}", hex::encode(ctx.to_bytes()));
            Ok(())
        }
        WalletCmd::Submit { tx, rpc } => {
            let c = Client::new(&rpc);
            let raw = hex::decode(tx.trim())?;
            println!("{}", serde_json::to_string_pretty(&c.submit(&raw)?)?);
            Ok(())
        }
        WalletCmd::Rotate {
            wallet,
            members,
            threshold,
            rpc,
        } => {
            let c = Client::new(&rpc);
            let mut w = Wallet::load(&wallet)?;
            let view = wallet::account_view(&c, &w.file.address)?;
            if w.sync_epoch(view.epoch)? {
                w.save(&wallet)?;
            }
            ensure!(
                w.file.pending.is_none(),
                "a rotation is already pending; wait for it to finalize"
            );
            ensure!(view.exists, "account does not exist on chain");
            let (chain_id, height) = wallet::chain_params(&c)?;
            let transition = w.prepare_rotation(members, threshold)?;
            // The new seeds are on disk before the rotation is sent.
            w.save(&wallet)?;
            let ctx = w.sign(
                chain_id,
                view.nonce,
                height + wallet::DEFAULT_VALIDITY_BLOCKS,
                QPayload::RotateKeySet(transition),
                !view.keyset_known,
            )?;
            let raw = ctx.to_bytes();
            let r = c.submit(&raw)?;
            let txid = r["txid"].as_str().unwrap_or_default().to_string();
            println!("rotation txid {txid} ({} bytes)", raw.len());
            let done = c.wait_tx(&txid, Duration::from_secs(120))?;
            let view = wallet::account_view(&c, &w.file.address)?;
            w.sync_epoch(view.epoch)?;
            w.save(&wallet)?;
            println!(
                "finalized at height {}; key set epoch now {}",
                done["height"],
                view.epoch.unwrap_or(0)
            );
            Ok(())
        }
    }
}
