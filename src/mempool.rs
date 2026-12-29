//! A minimal transaction pool.
//!
//! Only spends of confirmed outputs are accepted (no unconfirmed chains),
//! and conflicting spends are rejected first-seen, as are two claims of the
//! same snapshot entry and two signatures from one stateful key's one-time
//! leaf. Relay and eviction price both bytes and signature slots. The
//! pool's memory budget still counts physical bytes.
//!
//! The pool holds at most a byte budget of transactions: when full, a new
//! one gets in only by paying a higher fee rate than those it evicts (the
//! lowest-rate ones). Its contents can be saved to a file and loaded back
//! ([`Mempool::save`], [`Mempool::load`]); loading checks every transaction
//! again as if new.

use crate::chain::{Chain, ChainError};
use crate::encoding::{DecodeError, Reader, Writer};
use crate::hash::{Hash512, tagged_hash};
use crate::tx::{Amount, OutPoint, Transaction};
use std::collections::{HashMap, HashSet};
use std::io;
use std::path::Path;

/// The pool's default byte budget.
pub const DEFAULT_MAX_BYTES: usize = 300 * 1024 * 1024;

/// Proposed private trial rate in base units per 1,000 virtual bytes.
pub const TRIAL_RELAY_RATE: Amount = 250;

/// Price a whole transaction against both template limits. A transaction
/// within the signature budget has a signature charge no larger than the
/// byte budget. A zero-signature policy path only pays for bytes.
pub fn virtual_bytes(bytes: usize, signatures: usize, params: &crate::Params) -> Option<usize> {
    if signatures == 0 {
        return Some(bytes);
    }
    if signatures > params.max_block_signatures {
        return None;
    }
    let budget = crate::miner::template_budget(params);
    let charge =
        (signatures as u128 * budget as u128).div_ceil(params.max_block_signatures as u128);
    Some(bytes.max(charge as usize))
}

/// Round up once, after pricing all the inputs and outputs. Keep the
/// result wide so even an extreme configured rate cannot wrap into range.
pub fn minimum_fee(rate: Amount, vbytes: usize) -> u128 {
    (rate as u128 * vbytes as u128).div_ceil(1_000)
}

/// The mempool file's magic and format version.
const FILE_MAGIC: &[u8; 7] = b"BQPMEM1";
const FILE_VERSION: u8 = 1;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MempoolError {
    AlreadyKnown,
    Conflict(OutPoint),
    /// Another pooled transaction claims the same snapshot entry.
    ConflictingClaim,
    /// Another pooled transaction signs with the same one-time leaf.
    ConflictingLeaf,
    /// The node is shutting down: nothing more is admitted.
    ShuttingDown,
    /// The pool is at its byte budget and the transaction's fee rate
    /// doesn't beat those it would have to evict (or it alone is larger).
    Full,
    /// Larger than a block template can hold (local policy,
    /// [`crate::miner::template_budget`]): it could never be mined.
    TooLargeForBlock {
        bytes: usize,
        limit: usize,
    },
    /// Local policy refusal. The fee is known but signatures are unchecked.
    BelowRelayFee {
        paid: Amount,
        required: u128,
    },
    Invalid(ChainError),
}

/// What loading a mempool file did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LoadReport {
    /// Transactions back in the pool.
    pub accepted: usize,
    /// Transactions no longer valid (spent, confirmed, claimed or timed out
    /// while the node was down), or that don't fit: skipped.
    pub rejected: usize,
}

#[derive(Debug)]
pub enum LoadError {
    Io(io::Error),
    /// Bigger than the pool's budget allows: not read.
    TooLarge(u64),
    /// Not a mempool file, another version, truncated or damaged.
    Corrupt(&'static str),
    /// Saved by a node of another chain.
    WrongChain,
    /// The chain couldn't read its state while the transactions were
    /// checked again: the file's transactions were not judged, and the file
    /// must not be replaced by what this load left in the pool.
    Storage(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LoadError::Io(e) => write!(f, "{e}"),
            LoadError::TooLarge(n) => write!(f, "{n} bytes: larger than the pool's budget"),
            LoadError::Corrupt(w) => write!(f, "corrupt: {w}"),
            LoadError::WrongChain => write!(f, "saved by a node of another chain"),
            LoadError::Storage(e) => write!(f, "the chain couldn't be read while reloading: {e}"),
        }
    }
}

struct PoolEntry {
    tx: Transaction,
    fee: Amount,
    size: usize,
    vbytes: usize,
    /// When the entry was added: distinguishes it from an earlier entry
    /// with the same txid (whose witness may have differed).
    seq: u64,
}

pub struct Mempool {
    txs: HashMap<Hash512, PoolEntry>,
    spent: HashMap<OutPoint, Hash512>,
    /// One-time nullifiers (claimed entries, one-time leaves) of pooled
    /// transactions, and which transaction holds each.
    nullifiers: HashMap<Hash512, Hash512>,
    next_seq: u64,
    /// Serialized bytes of the pooled transactions, and the most allowed.
    bytes: usize,
    max_bytes: usize,
    relay_rate: Amount,
}

/// Write `txs` (in order) as a mempool file for the chain with ID
/// `chain_id`: the format [`Mempool::save`] describes.
pub fn write_file(path: &Path, chain_id: &Hash512, txs: &[Transaction]) -> io::Result<()> {
    let mut w = Writer::new();
    w.raw(FILE_MAGIC).u8(FILE_VERSION).raw(chain_id.as_bytes());
    w.varint(txs.len() as u64);
    for tx in txs {
        w.bytes(&tx.to_bytes());
    }
    let body = w.finish();
    let check = tagged_hash("BQPCOIN/mempool-file/v1", &[&body]);
    crate::wallet_file::write_private(path, &[body, check.as_bytes().to_vec()].concat())
}

impl Default for Mempool {
    fn default() -> Self {
        Self::with_max_bytes(DEFAULT_MAX_BYTES)
    }
}

/// `a`'s fee rate is below `b`'s (fee per virtual byte, compared exactly).
fn lower_rate(a: (Amount, usize), b: (Amount, usize)) -> bool {
    (a.0 as u128) * (b.1 as u128) < (b.0 as u128) * (a.1 as u128)
}

impl Mempool {
    pub fn new() -> Self {
        Self::default()
    }

    /// A pool holding at most `max_bytes` of serialized transactions.
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Self::with_limits(max_bytes, 0)
    }

    /// Physical byte cap and minimum base units per 1,000 virtual bytes.
    /// A zero rate permits free transactions.
    pub fn with_limits(max_bytes: usize, relay_rate: Amount) -> Self {
        Mempool {
            txs: HashMap::new(),
            spent: HashMap::new(),
            nullifiers: HashMap::new(),
            next_seq: 0,
            bytes: 0,
            max_bytes,
            relay_rate,
        }
    }

    /// Serialized bytes of the pooled transactions.
    pub fn bytes(&self) -> usize {
        self.bytes
    }

    pub fn max_bytes(&self) -> usize {
        self.max_bytes
    }

    /// The pooled transactions in the order they arrived. (Every input
    /// spends a confirmed output, so any order loads; arrival order would
    /// also put a parent before its child.)
    pub fn in_arrival_order(&self) -> Vec<&Transaction> {
        let mut v: Vec<&PoolEntry> = self.txs.values().collect();
        v.sort_by_key(|e| e.seq);
        v.into_iter().map(|e| &e.tx).collect()
    }

    fn remove(&mut self, txid: &Hash512) {
        if let Some(e) = self.txs.remove(txid) {
            for i in &e.tx.inputs {
                self.spent.remove(&i.prev);
            }
            for n in e.tx.nullifiers() {
                self.nullifiers.remove(&n);
            }
            self.bytes -= e.size;
        }
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// Whether a pooled transaction holds `nullifier` (a claimed snapshot
    /// entry or a one-time leaf).
    pub fn holds_nullifier(&self, nullifier: &Hash512) -> bool {
        self.nullifiers.contains_key(nullifier)
    }

    /// Whether a pooled transaction spends `op`.
    pub fn spends(&self, op: &OutPoint) -> bool {
        self.spent.contains_key(op)
    }

    pub fn contains(&self, txid: &Hash512) -> bool {
        self.txs.contains_key(txid)
    }

    pub fn get(&self, txid: &Hash512) -> Option<&Transaction> {
        self.txs.get(txid).map(|e| &e.tx)
    }

    /// A pooled transaction with its entry's sequence number, which is
    /// unique to this entry: a cache keyed by `(txid, seq)` never serves a
    /// transaction that has since left the pool.
    pub fn get_entry(&self, txid: &Hash512) -> Option<(&Transaction, u64)> {
        self.txs.get(txid).map(|e| (&e.tx, e.seq))
    }

    pub fn add(&mut self, tx: Transaction, chain: &mut Chain) -> Result<Hash512, MempoolError> {
        let txid = tx.txid();
        if self.txs.contains_key(&txid) {
            return Err(MempoolError::AlreadyKnown);
        }
        if let Some(i) = tx.inputs.iter().find(|i| self.spent.contains_key(&i.prev)) {
            return Err(MempoolError::Conflict(i.prev));
        }
        if let Some(c) = &tx.claim
            && self.nullifiers.contains_key(&c.entry.nullifier())
        {
            return Err(MempoolError::ConflictingClaim);
        }
        if tx
            .one_time_nullifiers()
            .iter()
            .any(|n| self.nullifiers.contains_key(n))
        {
            return Err(MempoolError::ConflictingLeaf);
        }
        let size = tx.serialized_size();
        let limit = crate::miner::template_budget(chain.params());
        if size > limit {
            return Err(MempoolError::TooLargeForBlock { bytes: size, limit });
        }
        if size > self.max_bytes {
            return Err(MempoolError::Full);
        }
        let signatures = tx.signature_count();
        let vbytes = virtual_bytes(size, signatures, chain.params())
            .ok_or(MempoolError::Invalid(ChainError::TooManySignatures))?;
        let checks = chain
            .prepare_transaction(&tx)
            .map_err(MempoolError::Invalid)?;
        let required = minimum_fee(self.relay_rate, vbytes);
        if (checks.fee as u128) < required {
            return Err(MempoolError::BelowRelayFee {
                paid: checks.fee,
                required,
            });
        }
        let fee = chain
            .verify_transaction(checks)
            .map_err(MempoolError::Invalid)?;
        // Over budget: evict the lowest-rate entries, but only if each pays
        // less than this one; otherwise this one doesn't get in.
        if self.bytes + size > self.max_bytes {
            let mut by_rate: Vec<(&Hash512, &PoolEntry)> = self.txs.iter().collect();
            by_rate.sort_unstable_by(|(id_a, a), (id_b, b)| {
                (a.fee as u128 * b.vbytes as u128)
                    .cmp(&(b.fee as u128 * a.vbytes as u128))
                    .then_with(|| id_a.cmp(id_b))
            });
            let mut freed = 0;
            let mut evict = vec![];
            for (id, e) in by_rate {
                if self.bytes - freed + size <= self.max_bytes {
                    break;
                }
                if !lower_rate((e.fee, e.vbytes), (fee, vbytes)) {
                    return Err(MempoolError::Full);
                }
                freed += e.size;
                evict.push(*id);
            }
            for id in evict {
                self.remove(&id);
            }
        }
        for i in &tx.inputs {
            self.spent.insert(i.prev, txid);
        }
        for n in tx.nullifiers() {
            self.nullifiers.insert(n, txid);
        }
        let seq = self.next_seq;
        self.next_seq += 1;
        self.bytes += size;
        self.txs.insert(
            txid,
            PoolEntry {
                tx,
                fee,
                size,
                vbytes,
                seq,
            },
        );
        Ok(txid)
    }

    /// The fee a pooled transaction pays, as found when it was admitted
    /// (its inputs' values can't change while it stays valid).
    pub fn fee(&self, txid: &Hash512) -> Option<Amount> {
        self.txs.get(txid).map(|e| e.fee)
    }

    /// Highest fee-rate transactions fitting in `max_bytes` and, together,
    /// carrying at most `max_signatures` signatures (the block's signature
    /// budget): a transaction that would exceed either is skipped.
    pub fn select(&self, max_bytes: usize, max_signatures: usize) -> Vec<Transaction> {
        let mut entries: Vec<&PoolEntry> = self.txs.values().collect();
        entries.sort_by(|a, b| {
            // a.fee/a.size > b.fee/b.size  <=>  a.fee*b.size > b.fee*a.size
            (b.fee as u128 * a.size as u128).cmp(&(a.fee as u128 * b.size as u128))
        });
        let (mut used, mut signatures) = (0, 0);
        let mut out = vec![];
        for e in entries {
            let s = e.tx.signature_count();
            if used + e.size <= max_bytes && signatures + s <= max_signatures {
                used += e.size;
                signatures += s;
                out.push(e.tx.clone());
            }
        }
        out
    }

    /// Drop transactions that were confirmed, whose inputs are gone, one of
    /// whose nullifiers (a claimed entry, a one-time leaf) is now recorded
    /// on chain, or that the next block could no longer include (a policy
    /// timelock a reorg took back out of reach).
    /// Returns the transactions removed, for a caller that can tell which
    /// might become valid again (a child of a parent a reorganisation took
    /// off the chain).
    ///
    /// Every pooled transaction is judged before any is removed, so a read
    /// error removes nothing: it is returned, and the pool stays as it was
    /// (to be reconciled at the next tip), rather than losing valid
    /// payments whose inputs only failed to read.
    pub fn sync_with_chain(
        &mut self,
        chain: &Chain,
    ) -> Result<Vec<Transaction>, crate::store::StoreError> {
        let mut stale: HashSet<Hash512> = HashSet::new();
        for (h, e) in &self.txs {
            let mut gone = e.tx.nullifiers().iter().any(|n| chain.is_nullified(n));
            for i in &e.tx.inputs {
                if gone {
                    break;
                }
                gone = chain.try_utxo(&i.prev)?.is_none();
            }
            if gone || !chain.inputs_valid_for_next_block(&e.tx)? {
                stale.insert(*h);
            }
        }
        let mut removed = vec![];
        for h in stale {
            if let Some(e) = self.txs.get(&h) {
                removed.push(e.tx.clone());
            }
            self.remove(&h);
        }
        Ok(removed)
    }

    /// Save the pool to `path` for a chain with ID `chain_id`: a magic and
    /// version, the chain ID, the transactions (with witnesses) in arrival
    /// order, and a checksum; written atomically (a temporary file, flushed,
    /// renamed over), owner-only. Returns how many were saved.
    pub fn save(&self, path: &Path, chain_id: &Hash512) -> io::Result<usize> {
        let txs: Vec<Transaction> = self.in_arrival_order().into_iter().cloned().collect();
        write_file(path, chain_id, &txs)?;
        Ok(txs.len())
    }

    /// Load a file [`Self::save`] wrote into this pool, each transaction
    /// checked against `chain` exactly as a new one ([`Self::add`]): those
    /// no longer valid are skipped and counted. The whole file is refused,
    /// and nothing added, if it is larger than the pool's budget allows,
    /// not a mempool file of this version, saved for another chain, or
    /// truncated or damaged.
    pub fn load(&mut self, path: &Path, chain: &mut Chain) -> Result<LoadReport, LoadError> {
        use std::io::Read;
        // One handle, read through a limit: the size checked is the size
        // read. The transactions, their length prefixes, the header and
        // checksum fit in this.
        let limit = self.max_bytes as u64 + self.max_bytes as u64 / 8 + 1024;
        let file = std::fs::File::open(path).map_err(LoadError::Io)?;
        let len = file.metadata().map_err(LoadError::Io)?.len();
        if len > limit {
            return Err(LoadError::TooLarge(len));
        }
        let mut bytes = Vec::new();
        file.take(limit + 1)
            .read_to_end(&mut bytes)
            .map_err(LoadError::Io)?;
        if bytes.len() as u64 > limit {
            return Err(LoadError::TooLarge(bytes.len() as u64));
        }
        if bytes.len() < FILE_MAGIC.len() + 1 + 64 + 64 {
            return Err(LoadError::Corrupt("truncated"));
        }
        let (body, check) = bytes.split_at(bytes.len() - 64);
        if &body[..FILE_MAGIC.len()] != FILE_MAGIC {
            return Err(LoadError::Corrupt("not a mempool file"));
        }
        if body[FILE_MAGIC.len()] != FILE_VERSION {
            return Err(LoadError::Corrupt("unknown version"));
        }
        if tagged_hash("BQPCOIN/mempool-file/v1", &[body]).as_bytes() != check {
            return Err(LoadError::Corrupt("checksum mismatch"));
        }
        let bad = |_: DecodeError| LoadError::Corrupt("layout");
        let entries = &body[FILE_MAGIC.len() + 1..];
        // The framing first, allocating nothing: every length fits and
        // nothing trails.
        let mut r = Reader::new(entries);
        if Hash512(r.array().map_err(bad)?) != *chain.chain_id() {
            return Err(LoadError::WrongChain);
        }
        let n = r.count(1).map_err(bad)?;
        for _ in 0..n {
            let l = r.varint().map_err(bad)?;
            r.take(usize::try_from(l).map_err(|_| LoadError::Corrupt("layout"))?)
                .map_err(bad)?;
        }
        r.finish().map_err(bad)?;
        // Then every transaction decodes, each one dropped as soon as it
        // has: a bad one refuses the whole file, the pool untouched, and no
        // more than one decoded transaction is held at a time.
        let decode_all = |add: &mut dyn FnMut(Transaction)| -> Result<(), LoadError> {
            let mut r = Reader::new(entries);
            r.array::<64>().map_err(bad)?;
            r.count(1).map_err(bad)?;
            for _ in 0..n {
                let raw = r.bytes().map_err(bad)?;
                add(Transaction::from_bytes(&raw).map_err(|_| LoadError::Corrupt("transaction"))?);
            }
            Ok(())
        };
        decode_all(&mut |_| {})?;
        // Replayed from the same bytes, one at a time, through admission.
        // A storage failure is not a verdict on a transaction: it stops the
        // replay, and the load fails (the file is left as it is).
        let mut report = LoadReport::default();
        let mut storage: Option<String> = None;
        decode_all(&mut |tx| {
            if storage.is_some() {
                return;
            }
            match self.add(tx, chain) {
                Ok(_) => report.accepted += 1,
                Err(MempoolError::Invalid(ChainError::Storage(e))) => storage = Some(e),
                Err(_) => report.rejected += 1,
            }
        })?;
        match storage {
            Some(e) => Err(LoadError::Storage(e)),
            None => Ok(report),
        }
    }
}

/// Transactions refused only because of where the chain is: an input not
/// there yet (a peer announced its pool before we had its blocks), a
/// coinbase not yet mature, a policy timelock not yet reached. They are
/// kept, not dropped, and tried again at every new tip
/// ([`Deferred::retry`]) until they enter the pool, fail for another
/// reason, or expire. Bounded in bytes (the oldest go first) and in age.
pub struct Deferred {
    /// In arrival order: txid, transaction, size, the height it expires at.
    txs: std::collections::VecDeque<(Hash512, Transaction, usize, u32)>,
    ids: HashSet<Hash512>,
    bytes: usize,
    max_bytes: usize,
}

/// Deferred transactions' byte budget.
pub const DEFERRED_MAX_BYTES: usize = 16 * 1024 * 1024;
/// Blocks a deferred transaction is kept (past a mainnet coinbase's
/// maturity of 100).
pub const DEFERRED_BLOCKS: u32 = 200;

impl Default for Deferred {
    fn default() -> Self {
        Self::with_max_bytes(DEFERRED_MAX_BYTES)
    }
}

impl Deferred {
    pub fn with_max_bytes(max_bytes: usize) -> Self {
        Deferred {
            txs: Default::default(),
            ids: HashSet::new(),
            bytes: 0,
            max_bytes,
        }
    }

    /// Whether `e` is a refusal that more blocks can lift.
    pub fn is_height_dependent(e: &MempoolError) -> bool {
        matches!(
            e,
            MempoolError::Invalid(
                ChainError::MissingInput(_)
                    | ChainError::ImmatureCoinbaseSpend(_)
                    | ChainError::TimelockNotReached
            )
        )
    }

    pub fn contains(&self, txid: &Hash512) -> bool {
        self.ids.contains(txid)
    }

    pub fn len(&self) -> usize {
        self.txs.len()
    }

    pub fn is_empty(&self) -> bool {
        self.txs.is_empty()
    }

    /// Keep `tx` (refused for a height-dependent reason at `height`) for
    /// [`DEFERRED_BLOCKS`] more blocks, evicting the oldest to stay within
    /// budget.
    pub fn defer(&mut self, tx: Transaction, height: u32) {
        let id = tx.txid();
        let size = tx.serialized_size();
        if size > self.max_bytes || self.ids.contains(&id) {
            return;
        }
        while self.bytes + size > self.max_bytes {
            let (old, _, s, _) = self.txs.pop_front().expect("bytes > 0");
            self.ids.remove(&old);
            self.bytes -= s;
        }
        self.ids.insert(id);
        self.bytes += size;
        self.txs
            .push_back((id, tx, size, height.saturating_add(DEFERRED_BLOCKS)));
    }

    /// At a new tip: try each deferred transaction whose inputs the next
    /// block could now take (a state-only check first, then full
    /// admission). Returns those that entered `pool`. Expired ones, and
    /// ones refused now for another reason, are dropped.
    pub fn retry(&mut self, chain: &mut Chain, pool: &mut Mempool) -> Vec<Hash512> {
        let height = chain.height();
        let mut entered = vec![];
        let mut keep = std::collections::VecDeque::new();
        for (id, tx, size, expires) in std::mem::take(&mut self.txs) {
            let gone = |d: &mut Self| {
                d.ids.remove(&id);
                d.bytes -= size;
            };
            if height >= expires || pool.contains(&id) {
                gone(self);
                continue;
            }
            // Not yet valid, or not readable now: try again at the next tip.
            if !chain.inputs_valid_for_next_block(&tx).unwrap_or(false) {
                keep.push_back((id, tx, size, expires));
                continue;
            }
            match pool.add(tx.clone(), chain) {
                Ok(_) => {
                    gone(self);
                    entered.push(id);
                }
                // Refused for where the chain is, or unreadable now: later.
                Err(e)
                    if Self::is_height_dependent(&e)
                        || matches!(e, MempoolError::Invalid(ChainError::Storage(_))) =>
                {
                    keep.push_back((id, tx, size, expires))
                }
                Err(_) => gone(self),
            }
        }
        self.txs = keep;
        entered
    }
}
