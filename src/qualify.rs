//! End-to-end full-block validation: the launch-hardware gate of
//! docs/MAINNET.md ("Block capacity").
//!
//! `bqpcoin qualify-block` builds real full blocks under mainnet's rules
//! and times how long a node takes to validate each one, from its bytes to
//! a committed new tip. It's meant to run on the hardware being qualified.
//! * **Real inputs.** Every input is a distinct, valid, spendable output,
//!   signed for this chain; nothing is cached or skipped.
//! * **Cold.** Each block is validated by a fresh process that has just
//!   opened the database, so the signature, PoW and UTXO caches start
//!   empty. (The operating system's file cache isn't dropped; see the
//!   docs.)
//! * **Real PoW.** The block's proof of work is checked with mainnet's
//!   SeqMem-SHAKE parameters.
//! * **Both ways.** Each block is validated once with every core and once
//!   in a process pinned to one core (Linux), on two copies of the same
//!   database.
//!
//! The chain is mainnet's rules ([`qualification_params`]) with three
//! setup values changed, none of which validation depends on:
//! * the PoW floor and genesis target are the easiest possible, so mining
//!   a block takes one evaluation;
//! * coinbase maturity is one block, so the funding coinbase is spendable
//!   at once;
//! * the genesis is a throwaway one, a day in the past, so block
//!   timestamps can follow the schedule exactly (and ASERT keeps the
//!   target where it is).
//!
//! The blocks: for each spend path, a block holding as many of its inputs
//! as fit both the block size and the signature budget; and the worst mix
//! of two paths, chosen from verification times measured on this machine.

use crate::block::{Block, BlockHeader, Target, merkle_root};
use crate::chain::{Accepted, Chain};
use crate::crypto::{Address, KeyPair, SigScheme};
use crate::hash::Hash512;
use crate::params::Params;
use crate::tx::{OutPoint, Transaction, TxIn, TxOut, Witness};
use std::path::{Path, PathBuf};
use std::time::Instant;

/// The gate: a full block validates within a tenth of the block interval
/// on one core.
pub const GATE_SECS: f64 = 60.0;

/// Inputs per transaction in the test blocks.
pub const INPUTS_PER_TX: usize = 64;

/// The ways to spend a key output that a full block can be made of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Spend {
    Slh256s,
    Slh192s,
    /// A hybrid key's stateless SLH-DSA-192s fallback.
    Fallback,
    /// A hybrid key's LMS one-time signature.
    OneTime,
}

pub const SPENDS: [Spend; 4] = [
    Spend::Slh256s,
    Spend::Slh192s,
    Spend::Fallback,
    Spend::OneTime,
];

impl Spend {
    pub fn label(self) -> &'static str {
        match self {
            Spend::Slh256s => "256s",
            Spend::Slh192s => "192s",
            Spend::Fallback => "fallback",
            Spend::OneTime => "one-time",
        }
    }

    fn index(self) -> usize {
        SPENDS.iter().position(|s| *s == self).unwrap()
    }

    fn scheme(self) -> SigScheme {
        match self {
            Spend::Slh256s => SigScheme::SlhDsaShake256s,
            Spend::Slh192s => SigScheme::SlhDsaShake192s,
            Spend::Fallback | Spend::OneTime => SigScheme::LmsShake192Hybrid,
        }
    }

    fn signature_len(self) -> usize {
        match self {
            Spend::OneTime => self.scheme().one_time_signature_len().unwrap(),
            _ => self.scheme().signature_len(),
        }
    }
}

/// Mainnet's rules with the three setup values changed (see the module
/// documentation). `genesis_time` must be in the past.
pub fn qualification_params(genesis_time: u64) -> Params {
    let mut p = Params::mainnet();
    p.network = "bqpcoin-qualify";
    p.pow_limit = Target::MAX;
    p.genesis_target = Target::MAX;
    p.coinbase_maturity = 1;
    p.genesis_time = genesis_time;
    p.genesis_message = b"BQPCoin full-block qualification (not a network)";
    p.default_seeds = &[];
    p.min_chain_work = 0;
    p
}

/// How many inputs of each spend path a block holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Mix(pub [u32; 4]);

impl Mix {
    pub fn count(&self, s: Spend) -> u32 {
        self.0[s.index()]
    }

    pub fn inputs(&self) -> u32 {
        self.0.iter().sum()
    }

    pub fn label(&self) -> String {
        let parts: Vec<String> = SPENDS
            .iter()
            .filter(|s| self.count(**s) > 0)
            .map(|s| format!("{} × {}", self.count(*s), s.label()))
            .collect();
        if parts.is_empty() {
            "empty".into()
        } else {
            parts.join(" + ")
        }
    }

    fn capped(&self, cap: Option<u32>) -> Mix {
        match cap {
            Some(c) => Mix(self.0.map(|n| n.min(c))),
            None => *self,
        }
    }
}

fn placeholder_tx(spend: Spend, inputs: usize) -> Transaction {
    let key = crate::crypto::PublicKey {
        scheme: spend.scheme(),
        bytes: vec![0; spend.scheme().public_key_len()],
    };
    Transaction {
        version: 1,
        claim: None,
        lock_time: 0,
        inputs: (0..inputs)
            .map(|i| TxIn {
                prev: OutPoint {
                    txid: Hash512::ZERO,
                    index: i as u32,
                },
                witness: Witness::Key {
                    public_key: key.clone(),
                    signature: vec![0; spend.signature_len()],
                },
            })
            .collect(),
        outputs: vec![
            TxOut {
                value: 1,
                address: Address(Hash512::ZERO),
            };
            2
        ],
    }
}

/// Exact byte costs of the test blocks' transactions, per spend path: the
/// bytes each input adds and those of a transaction with none.
#[derive(Clone, Copy, Debug)]
pub struct Sizes {
    per_input: [usize; 4],
    per_tx: [usize; 4],
    /// Header, coinbase and the transaction count's encoding (allowing its
    /// longest form).
    base: usize,
}

impl Sizes {
    pub fn new() -> Self {
        let mut per_input = [0; 4];
        let mut per_tx = [0; 4];
        for s in SPENDS {
            let one = placeholder_tx(s, 1).serialized_size();
            per_input[s.index()] = placeholder_tx(s, 2).serialized_size() - one;
            per_tx[s.index()] = one - per_input[s.index()];
        }
        let coinbase = Transaction::coinbase(
            u32::MAX,
            vec![TxOut {
                value: u64::MAX,
                address: Address(Hash512::ZERO),
            }],
        );
        let header = Block {
            header: placeholder_header(),
            txs: vec![],
        }
        .to_bytes()
        .len();
        Sizes {
            per_input,
            per_tx,
            base: header + 8 + coinbase.serialized_size(),
        }
    }

    /// An upper bound on the bytes of a block of this mix (exact but for
    /// the transaction count's varint, counted at its longest).
    pub fn block_bytes(&self, mix: &Mix) -> usize {
        SPENDS
            .iter()
            .map(|s| {
                let n = mix.count(*s) as usize;
                n * self.per_input[s.index()] + n.div_ceil(INPUTS_PER_TX) * self.per_tx[s.index()]
            })
            .sum::<usize>()
            + self.base
    }
}

impl Default for Sizes {
    fn default() -> Self {
        Self::new()
    }
}

fn placeholder_header() -> BlockHeader {
    BlockHeader {
        version: 1,
        prev: Hash512::ZERO,
        merkle_root: Hash512::ZERO,
        time: 0,
        target: 0,
        nonce: 0,
    }
}

fn fits(params: &Params, sizes: &Sizes, mix: &Mix) -> bool {
    sizes.block_bytes(mix) <= params.max_block_bytes
        && mix.inputs() as usize <= params.max_block_signatures
}

/// The most inputs of one spend path a block holds.
pub fn full_block(params: &Params, sizes: &Sizes, spend: Spend) -> Mix {
    let mut mix = Mix::default();
    let i = spend.index();
    mix.0[i] = params.max_block_signatures as u32;
    while !fits(params, sizes, &mix) {
        mix.0[i] -= 1;
    }
    mix
}

/// The full block whose signatures take longest to verify, over every mix
/// of at most two spend paths, given each path's time to verify one
/// signature (`verify_us`, indexed like [`SPENDS`]). Counts are whole.
pub fn worst_mix(params: &Params, sizes: &Sizes, verify_us: [f64; 4]) -> Mix {
    let cost = |m: &Mix| -> f64 {
        SPENDS
            .iter()
            .map(|s| m.count(*s) as f64 * verify_us[s.index()])
            .sum()
    };
    let mut best = Mix::default();
    for p in SPENDS {
        for q in SPENDS {
            if q.index() <= p.index() {
                continue;
            }
            let max_p = full_block(params, sizes, p).count(p);
            for a in 0..=max_p {
                // With `a` inputs of p, as many of q as fit.
                let mut m = Mix::default();
                m.0[p.index()] = a;
                let mut lo = 0u32;
                let mut hi = params.max_block_signatures as u32 - a;
                while lo < hi {
                    let mid = (lo + hi).div_ceil(2);
                    m.0[q.index()] = mid;
                    if fits(params, sizes, &m) {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                m.0[q.index()] = lo;
                if fits(params, sizes, &m) && cost(&m) > cost(&best) {
                    best = m;
                }
            }
        }
    }
    best
}

/// A named test block.
#[derive(Clone, Debug)]
pub struct Scenario {
    pub name: String,
    pub mix: Mix,
}

/// The scenario names `--scenario` accepts.
pub const SCENARIO_NAMES: [&str; 5] = ["256s", "192s", "fallback", "one-time", "worst-mix"];

/// The test blocks: each spend path's full block and the worst mix (left
/// out if it is one of them), each capped at `cap` inputs per path, and
/// limited to `only` if non-empty.
pub fn scenarios(
    params: &Params,
    verify_us: [f64; 4],
    cap: Option<u32>,
    only: &[String],
) -> Vec<Scenario> {
    let sizes = Sizes::new();
    let mut v: Vec<Scenario> = SPENDS
        .iter()
        .map(|s| Scenario {
            name: s.label().into(),
            mix: full_block(params, &sizes, *s),
        })
        .collect();
    let worst = worst_mix(params, &sizes, verify_us);
    if v.iter().all(|s| s.mix != worst) {
        v.push(Scenario {
            name: "worst-mix".into(),
            mix: worst,
        });
    }
    v.into_iter()
        .filter(|s| only.is_empty() || only.contains(&s.name))
        .map(|s| Scenario {
            mix: s.mix.capped(cap),
            ..s
        })
        .collect()
}

/// Median microseconds to verify one signature of each spend path, over
/// `rounds` verifications (signature and key made here).
pub fn measure_verify(rounds: usize) -> [f64; 4] {
    let msg = [7u8; 64];
    SPENDS.map(|s| {
        let key = KeyPair::from_seed(
            s.scheme(),
            format!("qualify verify {}", s.label()).as_bytes(),
        );
        let sig = match s {
            Spend::OneTime => key.sign_one_time(0, &msg).unwrap(),
            _ => key.sign(&msg),
        };
        let pk = key.public_key();
        assert!(
            pk.verify(&msg, &sig),
            "{}: a fresh signature must verify",
            s.label()
        );
        let mut t: Vec<f64> = (0..rounds.max(1))
            .map(|_| {
                let start = Instant::now();
                assert!(std::hint::black_box(pk.verify(&msg, &sig)));
                start.elapsed().as_secs_f64() * 1e6
            })
            .collect();
        t.sort_by(|a, b| a.partial_cmp(b).unwrap());
        t[t.len() / 2]
    })
}

/// One validation of one block, in a fresh process.
#[derive(Clone, Debug, PartialEq)]
pub struct Measurement {
    /// Cores the process could use.
    pub cores: usize,
    pub open_ms: f64,
    pub decode_ms: f64,
    pub submit_ms: f64,
    /// A separate evaluation of the header's PoW after submission (already
    /// included once in `submit_ms`).
    pub pow_ms: f64,
    pub signatures_verified: u64,
    pub pow_evaluated: u64,
    pub height: u32,
    pub tip: String,
}

impl Measurement {
    /// Decode plus submission: the block from its bytes to a committed tip.
    pub fn validate_ms(&self) -> f64 {
        self.decode_ms + self.submit_ms
    }

    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "cores": self.cores,
            "open_ms": self.open_ms,
            "decode_ms": self.decode_ms,
            "submit_ms": self.submit_ms,
            "validate_ms": self.validate_ms(),
            "pow_ms": self.pow_ms,
            "signatures_verified": self.signatures_verified,
            "pow_evaluated": self.pow_evaluated,
            "height": self.height,
            "tip": self.tip,
        })
    }

    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        Some(Measurement {
            cores: v["cores"].as_u64()? as usize,
            open_ms: v["open_ms"].as_f64()?,
            decode_ms: v["decode_ms"].as_f64()?,
            submit_ms: v["submit_ms"].as_f64()?,
            pow_ms: v["pow_ms"].as_f64()?,
            signatures_verified: v["signatures_verified"].as_u64()?,
            pow_evaluated: v["pow_evaluated"].as_u64()?,
            height: u32::try_from(v["height"].as_u64()?).ok()?,
            tip: v["tip"].as_str()?.into(),
        })
    }
}

fn ms(t: Instant) -> f64 {
    t.elapsed().as_secs_f64() * 1e3
}

/// The measuring side, run in a fresh process: open the database, decode
/// the block and submit it, each timed. The block must become the new tip.
pub fn measure(genesis_time: u64, db: &Path, block_file: &Path) -> Result<Measurement, String> {
    let params = qualification_params(genesis_time);
    let pow = params.pow;
    let bytes = std::fs::read(block_file).map_err(|e| format!("{}: {e}", block_file.display()))?;
    let t = Instant::now();
    let mut chain = Chain::open(params, db).map_err(|e| format!("{}: {e}", db.display()))?;
    let open_ms = ms(t);
    let t = Instant::now();
    let block = Block::from_bytes(&bytes).map_err(|e| format!("decoding the block: {e:?}"))?;
    let decode_ms = ms(t);
    let header = block.header.clone();
    let hash = block.hash();
    let t = Instant::now();
    let accepted = chain
        .submit_block(block, None)
        .map_err(|e| format!("the block was refused: {e:?}"))?;
    let submit_ms = ms(t);
    let Accepted::NewTip { height, .. } = accepted else {
        return Err(format!("the block didn't become the tip: {accepted:?}"));
    };
    if chain.tip() != hash {
        return Err("the block didn't become the tip".into());
    }
    let (signatures_verified, pow_evaluated) = (chain.signatures_verified(), chain.pow_evaluated());
    chain.close();
    let t = Instant::now();
    if !crate::pow::meets_target(&header, &pow) {
        return Err("the header's PoW check failed on re-evaluation".into());
    }
    let pow_ms = ms(t);
    Ok(Measurement {
        cores: std::thread::available_parallelism().map_or(1, |n| n.get()),
        open_ms,
        decode_ms,
        submit_ms,
        pow_ms,
        signatures_verified,
        pow_evaluated,
        height,
        tip: hash.to_hex(),
    })
}

/// One test block's results.
#[derive(Clone, Debug)]
pub struct Outcome {
    pub scenario: Scenario,
    pub transactions: usize,
    pub bytes: usize,
    pub all_cores: Measurement,
    /// `None` where a process can't be pinned to one core (not Linux).
    pub one_core: Option<Measurement>,
}

impl Outcome {
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "scenario": self.scenario.name,
            "mix": SPENDS.iter().map(|s| (s.label().to_string(), serde_json::json!(self.scenario.mix.count(*s)))).collect::<serde_json::Map<_, _>>(),
            "inputs": self.scenario.mix.inputs(),
            "transactions": self.transactions,
            "bytes": self.bytes,
            "all_cores": self.all_cores.to_json(),
            "one_core": self.one_core.as_ref().map(Measurement::to_json),
        })
    }
}

/// What `run` needs.
pub struct Options {
    /// The `bqpcoin` binary to run measurements with.
    pub exe: PathBuf,
    /// A new, empty working directory (created if missing).
    pub dir: PathBuf,
    pub scenarios: Vec<Scenario>,
    pub progress: Box<dyn FnMut(&str)>,
}

/// Keys the test blocks spend from.
struct Keys {
    s256: KeyPair,
    s192: KeyPair,
    fallback: KeyPair,
    one_time: Vec<KeyPair>,
}

/// One input of a test block: the output it spends and how it signs.
#[derive(Clone)]
struct Planned {
    spend: Spend,
    /// For one-time inputs: which key, and which leaf.
    key: usize,
    leaf: u32,
    out: TxOut,
    prev: OutPoint,
}

impl Keys {
    fn signer(&self, p: &Planned) -> &KeyPair {
        match p.spend {
            Spend::Slh256s => &self.s256,
            Spend::Slh192s => &self.s192,
            Spend::Fallback => &self.fallback,
            Spend::OneTime => &self.one_time[p.key],
        }
    }
}

/// Run every scenario: fund them, then build, validate and record one block
/// each. Returns the outcomes in order.
pub fn run(mut opts: Options) -> Result<Vec<Outcome>, String> {
    let say = |opts: &mut Options, m: &str| (opts.progress)(m);
    std::fs::create_dir_all(&opts.dir).map_err(|e| format!("{}: {e}", opts.dir.display()))?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|e| e.to_string())?
        .as_secs();
    let blocks = opts.scenarios.len() as u64 + 1;
    let genesis_time = now - 86_400 - blocks * 600;
    let params = qualification_params(genesis_time);
    let spacing = params.target_spacing_secs;
    let db = opts.dir.join("chain.redb");
    let leaves = crate::lms::SHAKE_N24_H10_W8.leaves();

    // Keys: one per stateless path, and enough one-time keys for every
    // one-time input (a leaf signs once, ever).
    let one_time_total: u32 = opts
        .scenarios
        .iter()
        .map(|s| s.mix.count(Spend::OneTime))
        .sum();
    let one_time_keys = one_time_total.div_ceil(leaves) as usize;
    say(
        &mut opts,
        &format!("making keys ({one_time_keys} one-time trees of {leaves} leaves)"),
    );
    let keys = Keys {
        s256: KeyPair::from_seed(SigScheme::SlhDsaShake256s, b"qualify 256s"),
        s192: KeyPair::from_seed(SigScheme::SlhDsaShake192s, b"qualify 192s"),
        fallback: KeyPair::from_seed(SigScheme::LmsShake192Hybrid, b"qualify fallback"),
        one_time: (0..one_time_keys)
            .map(|k| {
                KeyPair::from_seed(
                    SigScheme::LmsShake192Hybrid,
                    format!("qualify one-time {k}").as_bytes(),
                )
            })
            .collect(),
    };

    // Plan every input: one funding output each, in the coinbase of block 1.
    let mut plans: Vec<Vec<Planned>> = vec![];
    let mut next_leaf = 0u32;
    let total: u32 = opts.scenarios.iter().map(|s| s.mix.inputs()).sum();
    if total == 0 {
        return Err("no inputs to spend".into());
    }
    let value = params.subsidy(1) / total as u64;
    let mut outputs = vec![];
    for s in &opts.scenarios {
        let mut plan = vec![];
        for spend in SPENDS {
            for _ in 0..s.mix.count(spend) {
                let (key, leaf) = if spend == Spend::OneTime {
                    let kl = ((next_leaf / leaves) as usize, next_leaf % leaves);
                    next_leaf += 1;
                    kl
                } else {
                    (0, 0)
                };
                let mut p = Planned {
                    spend,
                    key,
                    leaf,
                    out: TxOut {
                        value,
                        address: Address(Hash512::ZERO),
                    },
                    prev: OutPoint {
                        txid: Hash512::ZERO,
                        index: outputs.len() as u32,
                    },
                };
                p.out.address = keys.signer(&p).address();
                outputs.push(p.out.clone());
                plan.push(p);
            }
        }
        plans.push(plan);
    }
    let coinbase = Transaction::coinbase(1, outputs);
    let funding = coinbase.txid();
    for p in plans.iter_mut().flatten() {
        p.prev.txid = funding;
    }

    let mut chain =
        Chain::open(params.clone(), &db).map_err(|e| format!("{}: {e}", db.display()))?;
    if chain.height() != 0 {
        return Err(format!("{}: not a new database", db.display()));
    }
    let block1 = seal(&chain, vec![coinbase], genesis_time + spacing);
    match chain.submit_block(block1, None) {
        Ok(Accepted::NewTip { .. }) => {}
        other => return Err(format!("the funding block was refused: {other:?}")),
    }
    say(&mut opts, &format!("funded {total} inputs in block 1"));

    let mut outcomes = vec![];
    let sink = keys.s192.address();
    for (i, s) in opts.scenarios.clone().into_iter().enumerate() {
        let height = chain.height() + 1;
        say(
            &mut opts,
            &format!(
                "block {height} ({}): signing {} inputs",
                s.name,
                s.mix.inputs()
            ),
        );
        let txs = sign_block_txs(&params, &keys, &plans[i], sink);
        let transactions = txs.len();
        let mut all = vec![Transaction::coinbase(
            height,
            vec![TxOut {
                value: params.subsidy(height),
                address: sink,
            }],
        )];
        all.extend(txs);
        let block = seal(&chain, all, genesis_time + spacing * height as u64);
        let bytes = block.to_bytes();
        if bytes.len() > params.max_block_bytes {
            return Err(format!(
                "block {height} is {} bytes, over the limit",
                bytes.len()
            ));
        }
        let hash = block.hash();
        let file = opts.dir.join(format!("block-{height}.bin"));
        std::fs::write(&file, &bytes).map_err(|e| format!("{}: {e}", file.display()))?;
        chain.close();
        drop(chain);

        // Two copies of the same database: one per measurement.
        let copy = opts.dir.join("chain-one-core.redb");
        std::fs::copy(&db, &copy).map_err(|e| format!("copying the database: {e}"))?;
        say(
            &mut opts,
            &format!("block {height} ({}): validating on all cores", s.name),
        );
        let all_cores = spawn_measure(&opts.exe, genesis_time, &db, &file, false)?
            .ok_or("an all-cores measurement can't be missing")?;
        say(
            &mut opts,
            &format!("block {height} ({}): validating on one core", s.name),
        );
        let one_core = spawn_measure(&opts.exe, genesis_time, &copy, &file, true)?;
        let _ = std::fs::remove_file(&copy);
        let _ = std::fs::remove_file(&file);
        for m in std::iter::once(&all_cores).chain(one_core.as_ref()) {
            if m.tip != hash.to_hex() || m.height != height {
                return Err(format!("block {height}: a measurement reports another tip"));
            }
            if m.signatures_verified != s.mix.inputs() as u64 || m.pow_evaluated != 1 {
                return Err(format!(
                    "block {height}: expected {} signature checks and one PoW check, got {} and {}",
                    s.mix.inputs(),
                    m.signatures_verified,
                    m.pow_evaluated
                ));
            }
        }
        if let Some(m) = &one_core
            && m.cores != 1
        {
            return Err(format!(
                "the one-core measurement ran with {} cores",
                m.cores
            ));
        }
        chain = Chain::open(params.clone(), &db).map_err(|e| format!("{}: {e}", db.display()))?;
        if chain.tip() != hash {
            return Err(format!(
                "block {height}: the database doesn't have it as the tip"
            ));
        }
        outcomes.push(Outcome {
            scenario: s,
            transactions,
            bytes: bytes.len(),
            all_cores,
            one_core,
        });
    }
    chain.close();
    Ok(outcomes)
}

/// A block on the chain's tip at `time`, with its PoW found.
fn seal(chain: &Chain, txs: Vec<Transaction>, time: u64) -> Block {
    let root = merkle_root(&txs.iter().map(|t| t.wtxid()).collect::<Vec<_>>());
    let mut block = Block {
        header: BlockHeader {
            version: 1,
            prev: chain.tip(),
            merkle_root: root,
            time: time.max(chain.next_min_time()),
            target: chain.next_target(),
            nonce: 0,
        },
        txs,
    };
    crate::miner::mine(&mut block, &chain.params().pow, u64::MAX).expect("mining is unbounded");
    block
}

/// The test block's spending transactions, signed on every core.
fn sign_block_txs(
    params: &Params,
    keys: &Keys,
    plan: &[Planned],
    sink: Address,
) -> Vec<Transaction> {
    let chain_id = params.chain_id();
    let mut txs: Vec<(Transaction, &[Planned])> = vec![];
    // Group by spend path, so each transaction holds one kind.
    let mut start = 0;
    while start < plan.len() {
        let kind = plan[start].spend;
        let mut end = start;
        while end < plan.len() && plan[end].spend == kind && end - start < INPUTS_PER_TX {
            end += 1;
        }
        let chunk = &plan[start..end];
        let total: u64 = chunk.iter().map(|p| p.out.value).sum();
        let tx = Transaction {
            version: 1,
            claim: None,
            lock_time: 0,
            inputs: chunk
                .iter()
                .map(|p| TxIn {
                    prev: p.prev,
                    witness: Witness::Key {
                        public_key: keys.signer(p).public_key().clone(),
                        signature: vec![],
                    },
                })
                .collect(),
            outputs: vec![
                TxOut {
                    value: total / 2,
                    address: sink,
                },
                TxOut {
                    value: total - total / 2,
                    address: sink,
                },
            ],
        };
        txs.push((tx, chunk));
        start = end;
    }
    // Every (transaction, input) pair, signed in parallel.
    let jobs: Vec<(usize, usize, Hash512)> = txs
        .iter()
        .enumerate()
        .flat_map(|(t, (tx, chunk))| {
            chunk
                .iter()
                .enumerate()
                .map(move |(i, p)| (t, i, tx.sighash(&chain_id, i, &p.out)))
        })
        .collect();
    // A shared queue, not fixed chunks: a mixed block's slow signatures
    // (256s) would otherwise all land on one thread.
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let next = std::sync::atomic::AtomicUsize::new(0);
    let sigs: Vec<Vec<(usize, usize, Vec<u8>)>> = std::thread::scope(|s| {
        let handles: Vec<_> = (0..threads)
            .map(|_| {
                let (txs, jobs, next) = (&txs, &jobs, &next);
                s.spawn(move || {
                    let mut done = vec![];
                    loop {
                        let j = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some((t, i, msg)) = jobs.get(j) else {
                            break;
                        };
                        let p = &txs[*t].1[*i];
                        let key = keys.signer(p);
                        let sig = match p.spend {
                            Spend::OneTime => key
                                .sign_one_time(p.leaf, msg.as_bytes())
                                .expect("every planned leaf exists"),
                            _ => key.sign(msg.as_bytes()),
                        };
                        done.push((*t, *i, sig));
                    }
                    done
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().expect("a signer panicked"))
            .collect()
    });
    let mut txs: Vec<Transaction> = txs.into_iter().map(|(tx, _)| tx).collect();
    for (t, i, sig) in sigs.into_iter().flatten() {
        if let Witness::Key { signature, .. } = &mut txs[t].inputs[i].witness {
            *signature = sig;
        }
    }
    txs
}

/// Run `exe qualify-block --measure` on a block, pinned to one core if
/// asked. `Ok(None)` if pinning isn't available here.
fn spawn_measure(
    exe: &Path,
    genesis_time: u64,
    db: &Path,
    block: &Path,
    one_core: bool,
) -> Result<Option<Measurement>, String> {
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("qualify-block")
        .arg("--measure")
        .arg("--genesis-time")
        .arg(genesis_time.to_string())
        .arg("--db")
        .arg(db)
        .arg("--block")
        .arg(block);
    if one_core && !pin_to_one_core(&mut cmd)? {
        return Ok(None);
    }
    let out = cmd
        .output()
        .map_err(|e| format!("running {}: {e}", exe.display()))?;
    if !out.status.success() {
        return Err(format!(
            "the measurement failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let v: serde_json::Value =
        serde_json::from_str(text.trim()).map_err(|e| format!("the measurement's output: {e}"))?;
    Measurement::from_json(&v)
        .map(Some)
        .ok_or_else(|| "the measurement's output is incomplete".into())
}

/// Make `cmd`'s process run on one core only: the first this process may
/// use. Linux only (`sched_setaffinity`); elsewhere `false`.
#[cfg(target_os = "linux")]
fn pin_to_one_core(cmd: &mut std::process::Command) -> Result<bool, String> {
    use std::os::unix::process::CommandExt;
    // SAFETY: a zeroed cpu_set_t is a valid empty set, and
    // sched_getaffinity only writes within its size.
    let mut set: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::cpu_set_t>();
    if unsafe { libc::sched_getaffinity(0, size, &mut set) } != 0 {
        return Err(format!(
            "sched_getaffinity: {}",
            std::io::Error::last_os_error()
        ));
    }
    let Some(cpu) = (0..libc::CPU_SETSIZE as usize).find(|c| unsafe { libc::CPU_ISSET(*c, &set) })
    else {
        return Err("this process may use no CPU".into());
    };
    let mut one: libc::cpu_set_t = unsafe { std::mem::zeroed() };
    unsafe { libc::CPU_SET(cpu, &mut one) };
    // SAFETY: sched_setaffinity is async-signal-safe and the closure only
    // reads `one`, copied into it.
    unsafe {
        cmd.pre_exec(move || {
            if libc::sched_setaffinity(0, size, &one) == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        });
    }
    Ok(true)
}

#[cfg(not(target_os = "linux"))]
fn pin_to_one_core(_cmd: &mut std::process::Command) -> Result<bool, String> {
    Ok(false)
}

/// The verdict on a set of outcomes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Every block was full and validated within the gate on one core.
    Pass,
    /// A full block took longer than the gate on one core.
    Fail,
    /// No verdict: blocks weren't full (`--max-inputs`), a scenario was
    /// left out, or the one-core figures couldn't be measured.
    Incomplete,
}

/// Judge outcomes against the gate. `full` says whether the blocks are the
/// scenarios' full blocks and every scenario ran.
pub fn verdict(outcomes: &[Outcome], full: bool) -> Verdict {
    let one: Vec<Option<f64>> = outcomes
        .iter()
        .map(|o| o.one_core.as_ref().map(Measurement::validate_ms))
        .collect();
    if one.iter().flatten().any(|ms| *ms > GATE_SECS * 1e3) && full {
        return Verdict::Fail;
    }
    if !full || outcomes.is_empty() || one.iter().any(Option::is_none) {
        return Verdict::Incomplete;
    }
    Verdict::Pass
}

/// The results as a Markdown table.
pub fn table(outcomes: &[Outcome]) -> String {
    let cores = outcomes.first().map_or(0, |o| o.all_cores.cores);
    let mut s = format!(
        "| Block | Inputs | Transactions | Bytes | Validate, {cores} cores | Validate, 1 core | of which PoW | Open (not timed) |\n|---|---|---|---|---|---|---|---|\n"
    );
    for o in outcomes {
        let one = o.one_core.as_ref().map_or("not measured".into(), |m| {
            format!("{:.2} s", m.validate_ms() / 1e3)
        });
        s.push_str(&format!(
            "| {} | {} | {} | {} | {:.2} s | {} | {:.0} ms | {:.0} ms |\n",
            o.scenario.name,
            o.scenario.mix.label(),
            o.transactions,
            o.bytes,
            o.all_cores.validate_ms() / 1e3,
            one,
            o.all_cores.pow_ms,
            o.all_cores.open_ms,
        ));
    }
    s
}
