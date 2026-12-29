//! Block-tree storage, full validation, UTXO set and fork choice.
//!
//! Fork choice is "most cumulative work". Side-branch blocks are stored
//! after context-free and header checks, and fully validated only when
//! they become part of the best chain; a failed reorganisation is rolled
//! back and the offending block (and its descendants) marked invalid.
//!
//! Persistence: see [`crate::store`]. In memory the chain holds headers,
//! the active chain and the UTXO set; bodies and undo data live in the
//! store. Each `submit_block` ends with one atomic commit of the final
//! state of everything it changed. If storage ever fails, the chain stops
//! accepting work, because memory may then be ahead of disk; a restart
//! reloads the last committed state.

use crate::block::{Block, BlockHeader, Target, merkle_root, work_for_target};
use crate::bounded::BoundedSet;
use crate::crypto::{Address, PublicKey};
use crate::hash::{Hash512, tagged_hash};
use crate::params::{Params, ParamsError, Retarget};
use crate::pow;
use crate::store::{
    Batch, ClosedStore, DiskStore, FORMAT_VERSION, IndexEntry, META_CHAIN_ID, META_CONSENSUS,
    META_FORMAT, MemStore, Status, Store, StoreError, Undo, UndoOp,
};
use crate::tx::{
    Amount, CLAIM_TX_VERSION, MAX_MONEY, OutPoint, TX_VERSION, Transaction, TxOut, Witness,
};
use std::collections::{HashMap, HashSet};
use std::fmt;
use std::path::Path;

/// Maximum amount a block's time may be ahead of the local clock.
pub const MAX_FUTURE_BLOCK_TIME: u64 = 2 * 60 * 60;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UtxoEntry {
    pub output: TxOut,
    pub height: u32,
    pub coinbase: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainError {
    /// The node is shutting down: no more blocks are taken (not a
    /// consensus rule).
    ShuttingDown,
    Orphan,
    ParentInvalid,
    BadProofOfWork,
    BadTarget,
    TimeTooOld,
    TimeTooNew,
    BadMerkleRoot,
    BlockTooLarge,
    /// More signatures than `Params::max_block_signatures` (in a block, or
    /// in one transaction, which could then never be mined).
    TooManySignatures,
    NoCoinbase,
    MultipleCoinbase,
    BadCoinbaseHeight,
    CoinbaseOverpays {
        allowed: Amount,
        claimed: Amount,
    },
    DuplicateTx,
    EmptyOutputs,
    ValueOutOfRange,
    DuplicateInput,
    MissingInput(OutPoint),
    ImmatureCoinbaseSpend(OutPoint),
    SchemeNotAllowed,
    AddressMismatch,
    BadSignature {
        tx: Hash512,
        input: usize,
    },
    InsufficientInputs,
    UnknownVersion,
    /// A claim on a network with no snapshot (`Params::snapshot_root`).
    ClaimsDisabled,
    /// A claim transaction with inputs, or a version that doesn't match
    /// whether it carries a claim.
    MalformedClaim,
    /// The claimed entry isn't in the snapshot.
    BadSnapshotProof,
    /// The snapshot entry was already claimed.
    AlreadyClaimed,
    /// A stateful key's one-time leaf already signed on chain.
    LeafReused,
    /// A policy witness is malformed, or its clause is.
    MalformedPolicy,
    /// A policy clause's timelock isn't reached by the spending block.
    TimelockNotReached,
    /// A policy clause's hashlock preimage is wrong.
    BadPreimage,
    /// One one-time leaf signs twice in a transaction or a block.
    DuplicateLeaf,
    /// Two transactions in one block claim the same entry.
    DuplicateClaim,
    /// The claim's proof is larger than `Params::max_claim_proof_bytes`.
    ClaimProofTooLarge,
    /// The claim's proof doesn't verify (for this entry, chain and txid).
    BadClaimProof {
        tx: Hash512,
    },
    /// A run of headers where one does not build on the previous one.
    DisconnectedHeaders,
    /// The block store failed. The chain refuses further work until the
    /// node restarts from the last committed state.
    Storage(String),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for ChainError {}

/// Why a chain could not be constructed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OpenError {
    InvalidParams(ParamsError),
    Store(StoreError),
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            OpenError::InvalidParams(e) => e.fmt(f),
            OpenError::Store(e) => e.fmt(f),
        }
    }
}

impl std::error::Error for OpenError {}

impl From<StoreError> for OpenError {
    fn from(e: StoreError) -> Self {
        OpenError::Store(e)
    }
}

impl From<ParamsError> for OpenError {
    fn from(e: ParamsError) -> Self {
        OpenError::InvalidParams(e)
    }
}

impl From<StoreError> for ChainError {
    fn from(e: StoreError) -> Self {
        ChainError::Storage(e.0)
    }
}

/// What happened to a submitted block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Accepted {
    AlreadyKnown,
    /// Stored on a side branch with less work than the active chain.
    SideBranch,
    /// Became the new tip (possibly via a reorganisation of `reorg_depth`).
    NewTip {
        height: u32,
        reorg_depth: u32,
    },
}

/// A signature check to perform: (public key, message, signature).
pub(crate) struct SigJob<'a> {
    pk: &'a PublicKey,
    msg: Hash512,
    sig: &'a [u8],
    tx: Hash512,
    input: usize,
}

/// How many bytes of a reorganisation's losing-branch transactions a
/// [`Chain`] holds for the mempool to take back (two full blocks).
pub const DEFAULT_REORG_RECOVERY_BYTES: usize = 32 * 1024 * 1024;

/// Entry budgets of a [`Chain`]'s verification caches. An evicted entry is
/// only verified again, so these bound memory, never correctness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheCaps {
    /// Verified signature digests: ~65k fit several full blocks' inputs,
    /// mempool to block, and a reorg.
    pub signatures: usize,
    /// Verified claim proofs (a full block holds a few dozen).
    pub claims: usize,
    /// Headers whose PoW was verified during sync, ahead of their blocks:
    /// more than the pending headers plus the download window.
    pub pow: usize,
    /// Unspent outputs kept in memory beside the store, recently created or
    /// read ones (about [`UTXO_CACHE_ENTRY_BYTES`] each; the default about
    /// 190 MiB): the UTXO set itself stays in the store. 0 reads every
    /// output from the store.
    pub utxos: usize,
}

/// What one cached unspent output costs in memory, measured
/// (`tests/scale.rs`): how a cache budget in bytes becomes entries.
pub const UTXO_CACHE_ENTRY_BYTES: usize = 200;

impl CacheCaps {
    pub const DEFAULT: CacheCaps = CacheCaps {
        signatures: 65_536,
        claims: 4_096,
        pow: 32_768,
        utxos: 1_000_000,
    };
}

impl Default for CacheCaps {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Claim-proof verification work done by a [`Chain`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ClaimVerificationStats {
    /// STARK verifications run (cache hits and claims rejected before
    /// verification don't count).
    pub proofs_verified: u64,
    /// The most worker threads one batch of claims has used.
    pub max_workers: usize,
}

/// A claim proof to verify.
pub(crate) struct ClaimJob<'a> {
    entry: crate::snapshot::SnapshotEntry,
    variant: crate::snapshot::ClaimVariant,
    context: Hash512,
    /// The proof's bytes (for the cache key) and the decoded proof.
    bytes: &'a [u8],
    proof: crate::stark::StarkProof,
    tx: Hash512,
}

/// What checking a transaction's inputs leaves to do: its fee, and the
/// expensive verifications.
pub(crate) struct InputChecks<'a> {
    pub(crate) fee: Amount,
    sigs: Vec<SigJob<'a>>,
    claim: Option<ClaimJob<'a>>,
}

pub struct Chain {
    params: Params,
    chain_id: Hash512,
    /// Block index: headers and metadata of every stored block.
    entries: HashMap<Hash512, IndexEntry>,
    /// Active chain: `active[h]` is the hash of the block at height `h`.
    active: Vec<Hash512>,
    /// The UTXO set lives in the store. Changes not yet committed, each with
    /// the address it pays: the new value, or `None` once spent. Read before
    /// the cache and the store; drained into the store by each commit.
    pending_utxos: HashMap<OutPoint, (Address, Option<UtxoEntry>)>,
    /// Committed unspent outputs kept in memory: those created by recent
    /// blocks, and those read to validate transactions. At most
    /// `utxo_cache_cap` once a commit has finished.
    utxo_cache: HashMap<OutPoint, UtxoEntry>,
    utxo_cache_cap: usize,
    /// Committed outputs read to validate the block or transaction being
    /// checked: kept apart from the cache, and emptied (and its memory
    /// returned) once the check is done, so validation never grows the
    /// cache past its budget.
    validation_reads: HashMap<OutPoint, UtxoEntry>,
    /// How many unspent outputs there are (the store's count plus what is
    /// pending).
    utxo_count: u64,
    /// Outputs read from the store (cache misses), for tests and
    /// measurements.
    utxo_reads: std::sync::atomic::AtomicU64,
    /// The wallet index: each watched address (see [`Self::watch`]) with its
    /// unspent outputs, kept in step with every change. Its size follows
    /// the watched addresses' outputs, not the whole set.
    watched: HashMap<Address, HashMap<OutPoint, UtxoEntry>>,
    /// Queries for an address not watched, answered from the store's
    /// address index instead of the wallet index.
    unwatched_queries: std::sync::atomic::AtomicU64,
    watch_lookups: u64,
    /// One-time nullifiers: claimed snapshot entries and used LMS leaves.
    /// Their tags differ (`BQPCOIN/snapshot-nullifier/v1`,
    /// `BQPCOIN/lms-leaf/v1`), so the two kinds never collide.
    nullifiers: HashSet<Hash512>,
    store: Box<dyn Store>,
    // Changes not yet committed to the store.
    pending_blocks: HashMap<Hash512, Block>,
    pending_undo: HashMap<Hash512, Option<Undo>>,
    dirty_entries: HashSet<Hash512>,
    dirty_nullifiers: HashSet<Hash512>,
    active_dirty_from: Option<usize>,
    pending_meta: Vec<(&'static str, Vec<u8>)>,
    /// Set on the first storage failure.
    failed: Option<String>,
    /// Verified (pk, msg, sig) digests, so reorgs and mempool->block
    /// promotion don't repeat expensive SLH-DSA verifications. Bounded
    /// ([`CacheCaps`]): an evicted entry is simply verified again.
    sig_cache: BoundedSet<Hash512>,
    /// Signature verifications run (cache hits don't count).
    sigs_verified: u64,
    /// Verified claim proofs (by context and proof), likewise.
    claim_cache: BoundedSet<Hash512>,
    claim_stats: ClaimVerificationStats,
    /// Error from the most recent failed connection during fork choice.
    last_error: Option<ChainError>,
    /// Header hashes whose PoW was already verified (e.g. in parallel
    /// during header sync), so block submission doesn't evaluate it twice.
    pow_verified: BoundedSet<Hash512>,
    /// Block PoW evaluations run at submission (cache hits don't count).
    pow_evaluated: u64,
    /// Transactions of reorganised-out blocks, until taken, and their
    /// encoded size, within `reorg_recovery_bytes`.
    reorged_out: Vec<Transaction>,
    reorged_out_bytes: usize,
    reorg_recovery_bytes: usize,
    /// Headers examined by the header pre-checks (for tests: sync must
    /// check each header once, not re-check buffered runs).
    headers_prechecked: std::sync::atomic::AtomicU64,
}

/// One UTXO's encoding in the digest: outpoint (64-byte txid, 4-byte
/// index), value (8), address (64), height (4), coinbase flag (1), the
/// integers little-endian.
const UTXO_DIGEST_ENTRY: usize = 64 + 4 + 8 + 64 + 4 + 1;

impl Chain {
    /// An in-memory chain (nothing persists).
    ///
    /// # Panics
    /// If `params` fail [`Params::validate`]; use [`Chain::try_new`] to get
    /// an error instead.
    pub fn new(params: Params) -> Self {
        Self::try_new(params).unwrap_or_else(|e| panic!("{e}"))
    }

    /// An in-memory chain, rejecting unsupported parameters.
    pub fn try_new(params: Params) -> Result<Self, OpenError> {
        Self::with_store(params, Box::new(MemStore::default()))
    }

    /// Open (or create) a chain database at `path`. An existing database
    /// is loaded as-is, without re-validation; it must belong to the same
    /// network.
    pub fn open(params: Params, path: &Path) -> Result<Self, OpenError> {
        params.validate()?;
        Self::with_store(params, Box::new(DiskStore::open(path)?))
    }

    /// Construct a chain on any store. Parameters are validated first.
    pub fn with_store(params: Params, store: Box<dyn Store>) -> Result<Self, OpenError> {
        Self::with_store_rules(params, store, true)
    }

    /// Open a chain database written under *other* consensus rules (an
    /// earlier release's): [`import_chain`]'s source, which it only reads.
    /// Network, genesis and storage format must still match; the rules
    /// aren't checked, so this stays private. Opening a store can write to
    /// it (missing tables are created), so `import_chain` only ever opens a
    /// working copy of the source.
    fn open_for_import(params: Params, path: &Path) -> Result<Self, OpenError> {
        params.validate()?;
        let store = DiskStore::open(path)?;
        Self::with_store_rules(params, Box::new(store), false)
    }

    fn with_store_rules(
        params: Params,
        mut store: Box<dyn Store>,
        check_rules: bool,
    ) -> Result<Self, OpenError> {
        params.validate()?;
        let chain_id = params.chain_id();
        let snapshot = store.load(&chain_id)?;
        let mut chain = Chain {
            chain_id,
            params,
            entries: HashMap::new(),
            active: vec![],
            pending_utxos: HashMap::new(),
            utxo_cache: HashMap::new(),
            utxo_cache_cap: CacheCaps::DEFAULT.utxos,
            validation_reads: HashMap::new(),
            utxo_count: 0,
            utxo_reads: std::sync::atomic::AtomicU64::new(0),
            watched: HashMap::new(),
            unwatched_queries: std::sync::atomic::AtomicU64::new(0),
            watch_lookups: 0,
            nullifiers: HashSet::new(),
            store,
            pending_blocks: HashMap::new(),
            pending_undo: HashMap::new(),
            dirty_entries: HashSet::new(),
            dirty_nullifiers: HashSet::new(),
            active_dirty_from: None,
            pending_meta: vec![],
            failed: None,
            sig_cache: BoundedSet::new(CacheCaps::DEFAULT.signatures),
            sigs_verified: 0,
            claim_cache: BoundedSet::new(CacheCaps::DEFAULT.claims),
            claim_stats: ClaimVerificationStats::default(),
            last_error: None,
            pow_verified: BoundedSet::new(CacheCaps::DEFAULT.pow),
            pow_evaluated: 0,
            reorged_out: vec![],
            reorged_out_bytes: 0,
            reorg_recovery_bytes: DEFAULT_REORG_RECOVERY_BYTES,
            headers_prechecked: std::sync::atomic::AtomicU64::new(0),
        };
        let genesis = genesis_block(&chain.params);
        let ghash = genesis.hash();
        match snapshot {
            Some(snap) => {
                chain.entries = snap.entries.into_iter().collect();
                chain.active = snap.active;
                chain.utxo_count = snap.utxo_count;
                chain.nullifiers = snap.nullifiers.into_iter().collect();
                if check_rules && snap.consensus != chain.params.consensus_digest() {
                    return Err(StoreError(
                        "chain database was created under different consensus rules or parameters \
                         (for example before a consensus upgrade): move chain.redb aside and \
                         resync from peers on the same rules, or, when the new rules still accept \
                         the old chain, rebuild it from the old file with `bqpcoin import-chain`; \
                         the wallet, its signing state and the node identity are separate files \
                         and are kept (docs/OPERATING.md, \"Consensus upgrades\")"
                            .into(),
                    )
                    .into());
                }
                chain.check_loaded(&ghash)?;
            }
            None if !check_rules => {
                return Err(
                    StoreError("no chain to import: the source database is empty".into()).into(),
                );
            }
            None => {
                // Network, format and consensus commitment are committed
                // atomically with genesis (one transaction).
                chain.pending_meta = vec![
                    (META_CHAIN_ID, chain.chain_id.as_bytes().to_vec()),
                    (META_FORMAT, FORMAT_VERSION.to_le_bytes().to_vec()),
                    (
                        META_CONSENSUS,
                        chain.params.consensus_digest().as_bytes().to_vec(),
                    ),
                ];
                let work = work_for_target(genesis.header.target);
                chain.put_entry(
                    ghash,
                    IndexEntry {
                        header: genesis.header.clone(),
                        height: 0,
                        chain_work: work,
                        status: Status::Accepted,
                    },
                );
                chain.pending_blocks.insert(ghash, genesis);
                chain
                    .connect(ghash)
                    .map_err(|e| StoreError(format!("genesis: {e}")))?;
                chain.flush().map_err(|e| StoreError(e.to_string()))?;
            }
        }
        Ok(chain)
    }

    /// Consistency checks on a loaded snapshot.
    fn check_loaded(&self, genesis: &Hash512) -> Result<(), StoreError> {
        let bad = |m: &str| Err(StoreError(format!("inconsistent database: {m}")));
        if self.active.first() != Some(genesis) {
            return bad("genesis mismatch");
        }
        for (h, hash) in self.active.iter().enumerate() {
            match self.entries.get(hash) {
                Some(e) if e.height as usize == h && e.status == Status::Valid => {}
                _ => return bad("active chain does not match block index"),
            }
            if h > 0 && self.entries[hash].header.prev != self.active[h - 1] {
                return bad("active chain is not linked");
            }
        }
        Ok(())
    }

    /// Commit outstanding changes and release the store (e.g. on node
    /// shutdown). The chain is unusable afterwards.
    pub fn close(&mut self) {
        let _ = self.flush();
        self.store = Box::new(ClosedStore);
        self.failed = Some("chain closed".into());
    }

    // ------------------------------------------------------------------
    // State mutation helpers: every change is recorded for the next commit.
    // ------------------------------------------------------------------

    fn put_entry(&mut self, hash: Hash512, e: IndexEntry) {
        self.entries.insert(hash, e);
        self.dirty_entries.insert(hash);
    }

    fn set_status(&mut self, hash: &Hash512, status: Status) {
        self.entries.get_mut(hash).unwrap().status = status;
        self.dirty_entries.insert(*hash);
    }

    /// Refuse state reads once a commit has failed: memory may then be
    /// ahead of the store (a tip the store doesn't have), so no answer read
    /// from either can be trusted to belong to the tip reported.
    fn check_not_failed(&self) -> Result<(), StoreError> {
        match &self.failed {
            Some(f) => Err(StoreError(format!(
                "the chain stopped after a storage failure ({f}); restart the node"
            ))),
            None => Ok(()),
        }
    }

    /// An unspent output: uncommitted changes first, then outputs read for
    /// the current check, then the cache, then the store.
    fn lookup(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, StoreError> {
        self.check_not_failed()?;
        if let Some((_, v)) = self.pending_utxos.get(op) {
            return Ok(v.clone());
        }
        if let Some(u) = self.validation_reads.get(op) {
            return Ok(Some(u.clone()));
        }
        if let Some(u) = self.utxo_cache.get(op) {
            return Ok(Some(u.clone()));
        }
        self.utxo_reads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.store.utxo(op)
    }

    /// Read these outputs ahead of validation (into `validation_reads`), so
    /// a store failure is reported as one, never as a missing input (which
    /// would make a valid block invalid). While connecting a block a failed
    /// read stops the chain (`stop`), as a failed write does; while checking
    /// a loose transaction it is only reported, since nothing in memory has
    /// moved ahead of the store.
    fn prefetch(
        &mut self,
        ops: impl IntoIterator<Item = OutPoint>,
        stop: bool,
    ) -> Result<(), ChainError> {
        if let Err(e) = self.check_not_failed() {
            return Err(ChainError::Storage(e.0));
        }
        for op in ops {
            if self.pending_utxos.contains_key(&op)
                || self.validation_reads.contains_key(&op)
                || self.utxo_cache.contains_key(&op)
            {
                continue;
            }
            self.utxo_reads
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            match self.store.utxo(&op) {
                Ok(Some(u)) => {
                    self.validation_reads.insert(op, u);
                }
                Ok(None) => {}
                Err(e) if stop => return Err(self.storage_failed(e)),
                Err(e) => return Err(ChainError::Storage(e.0)),
            }
        }
        Ok(())
    }

    fn utxo_insert(&mut self, op: OutPoint, e: UtxoEntry) {
        if let Some(ops) = self.watched.get_mut(&e.output.address) {
            ops.insert(op, e.clone());
        }
        self.utxo_cache.remove(&op);
        self.validation_reads.remove(&op);
        self.utxo_count += 1;
        self.pending_utxos.insert(op, (e.output.address, Some(e)));
    }

    fn utxo_remove(&mut self, op: &OutPoint) -> Result<Option<UtxoEntry>, ChainError> {
        let e = match self.lookup(op) {
            Ok(Some(e)) => e,
            Ok(None) => return Ok(None),
            Err(err) => return Err(self.storage_failed(err)),
        };
        if let Some(ops) = self.watched.get_mut(&e.output.address) {
            ops.remove(op);
        }
        self.utxo_cache.remove(op);
        self.validation_reads.remove(op);
        self.utxo_count -= 1;
        self.pending_utxos.insert(*op, (e.output.address, None));
        Ok(Some(e))
    }

    /// Drop committed outputs from the cache, arbitrary ones, down to three
    /// quarters of its budget once it is over, and give back the memory of
    /// a table grown well past the budget (dropping entries alone keeps it).
    fn trim_utxo_cache(&mut self) {
        let cap = self.utxo_cache_cap;
        let len = self.utxo_cache.len();
        if len > cap {
            let keep = cap / 4 * 3;
            let mut drop = len - keep;
            self.utxo_cache.retain(|_, _| {
                if drop > 0 {
                    drop -= 1;
                    false
                } else {
                    true
                }
            });
        }
        if self.utxo_cache.capacity() > 2 * cap.max(16) {
            self.utxo_cache.shrink_to(cap);
        }
    }

    /// Done with the outputs read for a check: drop them, and their table's
    /// memory if it grew large (a wide block's inputs).
    fn clear_validation_reads(&mut self) {
        if self.validation_reads.capacity() > 64 {
            self.validation_reads = HashMap::new();
        } else {
            self.validation_reads.clear();
        }
    }

    /// The slots the chain's in-memory UTXO tables hold allocated (at least
    /// their entries): the cache, the validation reads and the uncommitted
    /// changes. What bounds their memory, for tests.
    pub fn utxo_cache_capacity(&self) -> usize {
        self.utxo_cache.capacity()
            + self.validation_reads.capacity()
            + self.pending_utxos.capacity()
    }

    fn nullify(&mut self, nullifier: Hash512) {
        self.nullifiers.insert(nullifier);
        self.dirty_nullifiers.insert(nullifier);
    }

    fn unnullify(&mut self, nullifier: &Hash512) {
        self.nullifiers.remove(nullifier);
        self.dirty_nullifiers.insert(*nullifier);
    }

    fn active_push(&mut self, hash: Hash512) {
        let at = self.active.len();
        self.active_dirty_from = Some(self.active_dirty_from.map_or(at, |f| f.min(at)));
        self.active.push(hash);
    }

    fn active_pop(&mut self) {
        self.active.pop();
        let at = self.active.len();
        self.active_dirty_from = Some(self.active_dirty_from.map_or(at, |f| f.min(at)));
    }

    fn storage_failed(&mut self, e: StoreError) -> ChainError {
        self.failed.get_or_insert_with(|| e.0.clone());
        ChainError::Storage(e.0)
    }

    /// The body of a stored block.
    fn body(&mut self, hash: &Hash512) -> Result<Block, ChainError> {
        if let Some(b) = self.pending_blocks.get(hash) {
            return Ok(b.clone());
        }
        match self.store.block(hash) {
            Ok(Some(b)) => Ok(b),
            Ok(None) => Err(self.storage_failed(StoreError(format!("missing block {hash:?}")))),
            Err(e) => Err(self.storage_failed(e)),
        }
    }

    fn take_undo(&mut self, hash: &Hash512) -> Result<Undo, ChainError> {
        let u = match self.pending_undo.get_mut(hash) {
            Some(slot) => slot.take(),
            None => match self.store.undo(hash) {
                Ok(u) => u,
                Err(e) => return Err(self.storage_failed(e)),
            },
        };
        self.pending_undo.insert(*hash, None);
        u.ok_or_else(|| self.storage_failed(StoreError(format!("missing undo {hash:?}"))))
    }

    /// Atomically commit everything changed since the last commit.
    fn flush(&mut self) -> Result<(), ChainError> {
        if let Some(f) = &self.failed {
            return Err(ChainError::Storage(f.clone()));
        }
        let mut batch = Batch {
            blocks: self.pending_blocks.drain().collect(),
            undo: self.pending_undo.drain().collect(),
            meta: std::mem::take(&mut self.pending_meta),
            ..Batch::default()
        };
        batch.entries = self
            .dirty_entries
            .drain()
            .map(|h| (h, self.entries[&h].clone()))
            .collect();
        batch.utxos = self
            .pending_utxos
            .drain()
            .map(|(op, (a, v))| (op, a, v))
            .collect();
        // Draining keeps the table's memory: give it back after a large
        // batch (a wide block, a reorg's several).
        if self.pending_utxos.capacity() > 1024 {
            self.pending_utxos = HashMap::new();
        }
        // Outputs this commit creates join the cache once stored, at most
        // its budget of them (a wide block's are mostly left out).
        let created: Vec<(OutPoint, UtxoEntry)> = batch
            .utxos
            .iter()
            .filter_map(|(op, _, v)| v.clone().map(|v| (*op, v)))
            .take(self.utxo_cache_cap)
            .collect();
        self.clear_validation_reads();
        batch.nullifiers = self
            .dirty_nullifiers
            .drain()
            .map(|n| (n, self.nullifiers.contains(&n)))
            .collect();
        if let Some(from) = self.active_dirty_from.take() {
            batch.active_from = Some(from as u32);
            batch.active_tail = self.active[from..].to_vec();
        }
        self.store
            .commit(batch)
            .map_err(|e| self.storage_failed(e))?;
        self.utxo_cache.extend(created);
        self.trim_utxo_cache();
        Ok(())
    }

    pub fn params(&self) -> &Params {
        &self.params
    }
    pub fn chain_id(&self) -> &Hash512 {
        &self.chain_id
    }
    pub fn height(&self) -> u32 {
        (self.active.len() - 1) as u32
    }
    pub fn tip(&self) -> Hash512 {
        *self.active.last().unwrap()
    }
    pub fn tip_header(&self) -> &BlockHeader {
        &self.entries[&self.tip()].header
    }
    pub fn tip_work(&self) -> u128 {
        self.entries[&self.tip()].chain_work
    }
    /// Cumulative work of the chain ending at a stored block.
    pub fn work_of(&self, hash: &Hash512) -> Option<u128> {
        self.entries.get(hash).map(|e| e.chain_work)
    }
    /// The hash of the active-chain block at `height`.
    pub fn hash_at(&self, height: u32) -> Option<Hash512> {
        self.active.get(height as usize).copied()
    }
    /// The active-chain block at `height`, read from the store.
    pub fn block_at(&self, height: u32) -> Option<Block> {
        self.active.get(height as usize).and_then(|h| self.block(h))
    }
    /// Any stored block, read from the store (`None` if unknown or on a
    /// read error).
    pub fn block(&self, hash: &Hash512) -> Option<Block> {
        if !self.entries.contains_key(hash) {
            return None;
        }
        if let Some(b) = self.pending_blocks.get(hash) {
            return Some(b.clone());
        }
        self.store.block(hash).ok().flatten()
    }
    /// Header of any stored block.
    pub fn header(&self, hash: &Hash512) -> Option<&BlockHeader> {
        self.entries.get(hash).map(|e| &e.header)
    }
    /// An unspent output (`None` if unknown, or on a read error: use
    /// [`Self::try_utxo`] where telling the two apart matters).
    pub fn utxo(&self, op: &OutPoint) -> Option<UtxoEntry> {
        self.lookup(op).ok().flatten()
    }

    /// An unspent output, or the store's read error.
    pub fn try_utxo(&self, op: &OutPoint) -> Result<Option<UtxoEntry>, StoreError> {
        self.lookup(op)
    }
    /// Whether the snapshot entry with this nullifier (the hash of its BTC
    /// outpoint) was claimed on the active chain.
    pub fn is_claimed(&self, nullifier: &Hash512) -> bool {
        self.nullifiers.contains(nullifier)
    }

    /// Whether `tx`'s inputs would still be valid in the next block, as far
    /// as the chain's state decides: its inputs unspent and mature, its
    /// nullifiers unrecorded, and its policies' timelocks still reached,
    /// which a reorg to a lower height or earlier time can undo. Signatures
    /// and claim proofs don't depend on the chain, so this neither verifies
    /// nor prepares them: it is cheap enough to run on every pooled
    /// transaction at each new tip.
    /// A read error is returned as one, never taken for a spent input.
    pub fn inputs_valid_for_next_block(&self, tx: &Transaction) -> Result<bool, StoreError> {
        let mut inputs = HashMap::new();
        for i in &tx.inputs {
            if let Some(u) = self.lookup(&i.prev)? {
                inputs.insert(i.prev, u);
            }
        }
        Ok(check_tx_inputs(
            Checks::StateOnly,
            tx,
            self.height() + 1,
            self.median_time_past(&self.tip()),
            &self.params,
            &self.chain_id,
            |op| inputs.get(op).cloned(),
            |n| self.nullifiers.contains(n),
        )
        .is_ok())
    }

    /// Whether a one-time nullifier (a claimed entry or a used leaf) is
    /// recorded on the active chain.
    pub fn is_nullified(&self, nullifier: &Hash512) -> bool {
        self.nullifiers.contains(nullifier)
    }

    /// Whether one-time key `leaf` of the stateful key `pk` has signed on
    /// the active chain. Such a leaf can never sign again.
    pub fn is_leaf_used(&self, pk: &crate::crypto::PublicKey, leaf: u32) -> bool {
        pk.leaf_nullifier(leaf)
            .is_some_and(|n| self.nullifiers.contains(&n))
    }

    /// Claim-proof verification work done so far (for monitoring and tests).
    /// Replace the verification caches with empty ones of these budgets.
    pub fn set_cache_caps(&mut self, caps: CacheCaps) {
        self.sig_cache = BoundedSet::new(caps.signatures);
        self.claim_cache = BoundedSet::new(caps.claims);
        self.pow_verified = BoundedSet::new(caps.pow);
        self.utxo_cache_cap = caps.utxos;
        self.trim_utxo_cache();
    }

    /// Unspent outputs held in the cache beside the store.
    pub fn utxo_cache_len(&self) -> usize {
        self.utxo_cache.len()
    }

    /// Unspent outputs read from the store so far (cache misses).
    pub fn utxo_reads(&self) -> u64 {
        self.utxo_reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Entries held by the (signature, claim, PoW) caches.
    pub fn cache_sizes(&self) -> (usize, usize, usize) {
        (
            self.sig_cache.len(),
            self.claim_cache.len(),
            self.pow_verified.len(),
        )
    }

    /// Signature verifications run so far, passed or failed (cache hits
    /// don't count).
    pub fn signatures_verified(&self) -> u64 {
        self.sigs_verified
    }

    /// Block PoW evaluations run at submission so far (a header already
    /// checked during sync is a cache hit, consumed by its block).
    pub fn pow_evaluated(&self) -> u64 {
        self.pow_evaluated
    }

    pub fn claim_verification_stats(&self) -> ClaimVerificationStats {
        self.claim_stats
    }

    pub fn utxo_count(&self) -> usize {
        self.utxo_count as usize
    }

    /// Every unspent output in outpoint order, from the store. Between
    /// blocks every change is committed (`submit_block` commits before it
    /// returns), so the store holds the whole set.
    fn for_each_utxo(&self, f: &mut dyn FnMut(&OutPoint, &UtxoEntry)) -> Result<(), StoreError> {
        self.check_not_failed()?;
        debug_assert!(self.pending_utxos.is_empty(), "uncommitted UTXO changes");
        self.store.for_each_utxo(f)
    }

    /// Order-independent digest of the full UTXO set: SHAKE256 over the
    /// entries sorted by outpoint. Lets two nodes, or one node before and
    /// after a restart, check that they agree on the ledger.
    ///
    /// The store keeps the set in outpoint order, so its rows stream into
    /// the sponge as they are read, through a stack buffer: neither the set
    /// nor its encoding is ever held in memory. The digest is the same as
    /// [`Self::utxo_digest_reference`]'s, which builds it.
    pub fn try_utxo_digest(&self) -> Result<Hash512, StoreError> {
        let mut h = crate::hash::TaggedHasher::new("BQPCOIN/utxo-digest/v1");
        // A few entries at a time (4,640 bytes on the stack), so the sponge
        // is fed in long runs rather than one call per entry.
        const BATCH: usize = 32;
        let mut buf = [0u8; UTXO_DIGEST_ENTRY * BATCH];
        let mut used = 0;
        self.for_each_utxo(&mut |op, u| {
            let e = &mut buf[used..used + UTXO_DIGEST_ENTRY];
            e[..64].copy_from_slice(op.txid.as_bytes());
            e[64..68].copy_from_slice(&op.index.to_le_bytes());
            e[68..76].copy_from_slice(&u.output.value.to_le_bytes());
            e[76..140].copy_from_slice(u.output.address.0.as_bytes());
            e[140..144].copy_from_slice(&u.height.to_le_bytes());
            e[144] = u.coinbase as u8;
            used += UTXO_DIGEST_ENTRY;
            if used == buf.len() {
                h.update(&buf);
                used = 0;
            }
        })?;
        h.update(&buf[..used]);
        Ok(h.finalize())
    }

    /// [`Self::try_utxo_digest`], for tests and tools: panics on a read error.
    pub fn utxo_digest(&self) -> Hash512 {
        self.try_utxo_digest().expect("reading the UTXO set")
    }

    /// [`Self::utxo_digest`] as it was first written: the whole set encoded
    /// into one buffer (sorted afresh), then hashed. For tests and
    /// measurements only, pinning the streaming version to the same digest.
    #[doc(hidden)]
    pub fn utxo_digest_reference(&self) -> Hash512 {
        let mut v = vec![];
        self.for_each_utxo(&mut |op, u| v.push((*op, u.clone())))
            .expect("reading the UTXO set");
        v.sort_by_key(|(op, _)| *op);
        let mut w = crate::encoding::Writer::new();
        for (op, u) in v {
            w.raw(op.txid.as_bytes())
                .u32(op.index)
                .u64(u.output.value)
                .raw(u.output.address.0.as_bytes())
                .u32(u.height)
                .u8(u.coinbase as u8);
        }
        tagged_hash("BQPCOIN/utxo-digest/v1", &[&w.buf])
    }

    /// Every address holding an unspent output: one pass over the UTXO
    /// set. For measurements; a wallet asks [`Self::is_funded`].
    pub fn funded_addresses(&self) -> HashSet<Address> {
        let mut out = HashSet::new();
        self.for_each_utxo(&mut |_, u| {
            out.insert(u.output.address);
        })
        .expect("reading the UTXO set");
        out
    }

    /// The unspent outputs paying `a`, from the store's address index: no
    /// pass over the set. (Between blocks the store holds every change.)
    fn outputs_of(&self, a: &Address) -> Result<HashMap<OutPoint, UtxoEntry>, StoreError> {
        self.check_not_failed()?;
        debug_assert!(self.pending_utxos.is_empty(), "uncommitted UTXO changes");
        Ok(self
            .store
            .utxos_by_fingerprint(address_fingerprint(a))?
            .into_iter()
            // Another address can share the fingerprint.
            .filter(|(_, u)| u.output.address == *a)
            .collect())
    }

    /// Does `a` hold an unspent output? Exact, from the store's address
    /// index: for a wallet's discovery.
    pub fn is_funded(&self, a: &Address) -> Result<bool, StoreError> {
        Ok(!self.outputs_of(a)?.is_empty())
    }

    /// A wallet's discovery asking the chain, as a node answers it
    /// ([`crate::wallet::Wallet::discover_coherent`]): `None` if the tip
    /// isn't `since` any more, else which of `addrs` hold outputs, at this
    /// tip. A read error is returned, never taken for "unfunded".
    pub fn discovery_view(
        &self,
        since: Option<&Hash512>,
        addrs: &[Address],
    ) -> Result<Option<crate::wallet::ChainView>, StoreError> {
        let tip = self.tip();
        if since.is_some_and(|t| *t != tip) {
            return Ok(None);
        }
        let mut funded = HashSet::new();
        for a in addrs {
            if self.is_funded(a)? {
                funded.insert(*a);
            }
        }
        Ok(Some(crate::wallet::ChainView { tip, funded }))
    }

    /// Follow these addresses in the wallet index, so [`Self::utxos_for`]
    /// answers for them from memory. Each new address costs one read of the
    /// store's address index (no pass over the set); addresses already
    /// watched cost a lookup. Returns how many were new; an address whose
    /// read fails stays unwatched (and is answered from the store).
    pub fn watch(&mut self, addrs: impl IntoIterator<Item = Address>) -> Result<usize, StoreError> {
        let mut new = 0;
        for a in addrs {
            self.watch_lookups += 1;
            if self.watched.contains_key(&a) {
                continue;
            }
            let outs = self.outputs_of(&a)?;
            self.watched.insert(a, outs);
            new += 1;
        }
        Ok(new)
    }

    /// How many addresses [`Self::watch`] has been given in all (each a
    /// lookup), new or already watched.
    pub fn watch_lookups(&self) -> u64 {
        self.watch_lookups
    }

    /// Is this address in the wallet index?
    pub fn is_watched(&self, addr: &Address) -> bool {
        self.watched.contains_key(addr)
    }

    /// How many addresses the wallet index follows.
    pub fn watched_count(&self) -> usize {
        self.watched.len()
    }

    /// How many addresses [`Self::utxos_for`] was asked about that weren't
    /// watched (each answered from the store's address index).
    pub fn unwatched_queries(&self) -> u64 {
        self.unwatched_queries
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The unspent outputs paying any of `addrs`, in no particular order:
    /// watched addresses' from the wallet index in memory, others' from the
    /// store's address index (counted by [`Self::unwatched_queries`]). A
    /// read error is returned, never a partial answer.
    pub fn utxos_for(
        &self,
        addrs: &HashSet<Address>,
    ) -> Result<Vec<(OutPoint, UtxoEntry)>, StoreError> {
        self.check_not_failed()?;
        let mut out = vec![];
        for a in addrs {
            match self.watched.get(a) {
                Some(outs) => out.extend(outs.iter().map(|(op, u)| (*op, u.clone()))),
                None => {
                    self.unwatched_queries
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    out.extend(self.outputs_of(a)?);
                }
            }
        }
        Ok(out)
    }

    /// [`Self::utxos_for`] by a pass over the whole set, ignoring both
    /// indexes: what they must agree with. For tests and measurements.
    #[doc(hidden)]
    pub fn utxos_for_by_scan(&self, addrs: &HashSet<Address>) -> Vec<(OutPoint, UtxoEntry)> {
        let mut out = vec![];
        self.for_each_utxo(&mut |op, u| {
            if addrs.contains(&u.output.address) {
                out.push((*op, u.clone()));
            }
        })
        .expect("reading the UTXO set");
        out
    }

    /// Target required for a block building on the current tip.
    pub fn next_target(&self) -> Target {
        self.expected_target(&self.tip())
    }

    /// Minimum timestamp for a block building on the current tip.
    pub fn next_min_time(&self) -> u64 {
        self.median_time_past(&self.tip()) + 1
    }

    // ------------------------------------------------------------------
    // Sync helpers
    // ------------------------------------------------------------------

    /// Whether a block with this hash is stored (in any branch).
    pub fn contains(&self, hash: &Hash512) -> bool {
        self.entries.contains_key(hash)
    }

    pub fn height_of(&self, hash: &Hash512) -> Option<u32> {
        self.entries.get(hash).map(|e| e.height)
    }

    /// Block locator: the last 10 active-chain hashes, then exponentially
    /// sparser ones back to genesis.
    pub fn locator(&self) -> Vec<Hash512> {
        let mut out = vec![];
        let mut h = self.height() as i64;
        let mut step = 1i64;
        while h > 0 {
            out.push(self.active[h as usize]);
            if out.len() >= 10 {
                step *= 2;
            }
            h -= step;
        }
        out.push(self.active[0]);
        out
    }

    /// Height of the first locator entry on our active chain (0 if none).
    pub fn find_fork(&self, locator: &[Hash512]) -> u32 {
        locator
            .iter()
            .find(|h| self.entries.contains_key(h) && self.is_active(h))
            .map(|h| self.entries[h].height)
            .unwrap_or(0)
    }

    /// Up to `max` active-chain headers after `height`.
    pub fn headers_after(&self, height: u32, max: usize) -> Vec<BlockHeader> {
        self.active
            .iter()
            .skip(height as usize + 1)
            .take(max)
            .map(|h| self.entries[h].header.clone())
            .collect()
    }

    /// Cheap checks on a run of headers extending a stored block, done
    /// before spending any PoW evaluations on them: version, target range,
    /// continuity, and the exact expected target and timestamp rule for the
    /// first header. For later headers, whose ancestors aren't stored yet,
    /// the target must equal its parent's except at retarget boundaries,
    /// where it must lie within the 4× clamp. Full validation still happens
    /// when each block is submitted.
    pub fn precheck_headers(&self, hs: &[BlockHeader]) -> Result<(), ChainError> {
        let Some(first) = hs.first() else {
            return Ok(());
        };
        let parent_height = self.height_of(&first.prev).ok_or(ChainError::Orphan)?;
        if self.has_invalid_ancestry(&first.prev) {
            return Err(ChainError::ParentInvalid);
        }
        self.check_header_basic(first)?;
        self.check_header_context(first, None)?;
        self.count_prechecked(1);
        let block1 = self.branch_block1_time(first);
        self.precheck_extension(first, parent_height + 1, &hs[1..], block1)
    }

    /// The timestamp of block 1 on the chain ending at the stored block
    /// `hash` (ASERT's anchor); `None` for genesis or an unknown block.
    pub fn block1_time(&self, hash: &Hash512) -> Option<u64> {
        let e = self.entries.get(hash)?;
        (e.height >= 1).then(|| self.entries[&self.ancestor(hash, 1)].header.time)
    }

    /// The timestamp of block 1 on the branch that `first` (a header whose
    /// parent is stored) starts or continues: `first`'s own if it is block
    /// 1, else its parent's chain's. `None` if the parent isn't stored.
    pub fn branch_block1_time(&self, first: &BlockHeader) -> Option<u64> {
        match self.height_of(&first.prev)? {
            0 => Some(first.time),
            _ => self.block1_time(&first.prev),
        }
    }

    /// Pre-check headers `hs` that continue an already pre-checked run
    /// ending in `prev` at height `prev_height`: continuity and target
    /// rules, each header relative to its predecessor. Lets sync check a
    /// buffered branch page by page in linear total work, without
    /// re-checking what came before. Under ASERT each target is checked
    /// exactly, which needs the branch's block-1 timestamp: `block1_time`
    /// (from [`Chain::branch_block1_time`] when the run began), unless `hs`
    /// starts at block 1. Without it a later header is `Orphan`: its
    /// context is unknown.
    pub fn precheck_extension(
        &self,
        prev: &BlockHeader,
        prev_height: u32,
        hs: &[BlockHeader],
        block1_time: Option<u64>,
    ) -> Result<(), ChainError> {
        let mut prev = prev;
        let mut block1 = block1_time;
        for (i, h) in hs.iter().enumerate() {
            self.count_prechecked(1);
            self.check_header_basic(h)?;
            if h.prev != prev.hash() {
                return Err(ChainError::DisconnectedHeaders);
            }
            let height = prev_height + 1 + i as u32;
            let ok = match self.params.retarget {
                Retarget::Window if height.is_multiple_of(self.params.retarget_interval) => {
                    // Bounds from the same function full validation uses.
                    let (hardest, easiest) = self.params.retarget_bounds(prev.target, height);
                    (hardest..=easiest).contains(&h.target)
                }
                Retarget::Window => h.target == prev.target,
                // Exactly the target full validation requires.
                Retarget::Asert { half_life_secs } => {
                    if height == 1 {
                        block1 = Some(h.time);
                    }
                    let Some(b1) = block1 else {
                        return Err(ChainError::Orphan);
                    };
                    h.target
                        == self
                            .params
                            .asert_target(half_life_secs, b1, height - 1, prev.time)
                }
            };
            if !ok {
                return Err(ChainError::BadTarget);
            }
            prev = h;
        }
        Ok(())
    }

    fn count_prechecked(&self, n: u64) {
        self.headers_prechecked
            .fetch_add(n, std::sync::atomic::Ordering::Relaxed);
    }

    /// Total headers examined by the pre-checks so far.
    #[doc(hidden)]
    pub fn headers_prechecked(&self) -> u64 {
        self.headers_prechecked
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Whether this header's PoW has already been verified (and not yet
    /// consumed by block submission).
    pub fn is_pow_verified(&self, hash: &Hash512) -> bool {
        self.pow_verified.contains(hash)
    }

    /// Record headers whose PoW the caller has verified.
    pub fn mark_pow_verified(&mut self, hashes: impl IntoIterator<Item = Hash512>) {
        for h in hashes {
            self.pow_verified.insert(h);
        }
    }

    // ------------------------------------------------------------------
    // Block submission
    // ------------------------------------------------------------------

    /// Submit a block. `now` is the local clock (seconds since epoch); pass
    /// `None` to skip the future-time check (e.g. when replaying).
    pub fn submit_block(&mut self, block: Block, now: Option<u64>) -> Result<Accepted, ChainError> {
        if let Some(f) = &self.failed {
            return Err(ChainError::Storage(f.clone()));
        }
        let hash = block.hash();
        if self.entries.contains_key(&hash) {
            return Ok(Accepted::AlreadyKnown);
        }
        // Cheapest checks first: PoW evaluation is deliberately expensive,
        // so a header must pass every context check before we pay for it.
        self.check_header_basic(&block.header)?;
        let parent = self
            .entries
            .get(&block.header.prev)
            .ok_or(ChainError::Orphan)?;
        if self.has_invalid_ancestry(&block.header.prev) {
            return Err(ChainError::ParentInvalid);
        }
        let height = parent.height + 1;
        let parent_work = parent.chain_work;
        self.check_header_context(&block.header, now)?;
        if !self.pow_verified.remove(&hash) {
            self.pow_evaluated += 1;
            if !pow::meets_target(&block.header, &self.params.pow) {
                return Err(ChainError::BadProofOfWork);
            }
        }
        self.check_block_body(&block)?;

        let work = parent_work.saturating_add(work_for_target(block.header.target));
        self.put_entry(
            hash,
            IndexEntry {
                header: block.header.clone(),
                height,
                chain_work: work,
                status: Status::Accepted,
            },
        );
        self.pending_blocks.insert(hash, block);

        let before = self.tip();
        self.last_error = None;
        self.activate_best_chain();
        let result = if self.entries[&hash].status == Status::Invalid {
            Err(self.last_error.take().unwrap_or(ChainError::ParentInvalid))
        } else if self.tip() == before {
            Ok(Accepted::SideBranch)
        } else {
            let reorg_depth = self.entries[&before].height - self.fork_height(&before);
            Ok(Accepted::NewTip {
                height: self.height(),
                reorg_depth,
            })
        };
        // One atomic commit per submitted block, whatever the outcome.
        self.flush()?;
        result
    }

    /// Header checks that need no chain context.
    fn check_header_basic(&self, h: &BlockHeader) -> Result<(), ChainError> {
        if h.version != 1 {
            return Err(ChainError::UnknownVersion);
        }
        if h.target == 0 || h.target > self.params.pow_limit {
            return Err(ChainError::BadTarget);
        }
        Ok(())
    }

    /// Body checks that need no chain context.
    fn check_block_body(&self, block: &Block) -> Result<(), ChainError> {
        let h = &block.header;
        if block.to_bytes().len() > self.params.max_block_bytes {
            return Err(ChainError::BlockTooLarge);
        }
        let first = block.txs.first().ok_or(ChainError::NoCoinbase)?;
        if !first.is_coinbase() {
            return Err(ChainError::NoCoinbase);
        }
        if block.txs[1..].iter().any(|t| t.is_coinbase()) {
            return Err(ChainError::MultipleCoinbase);
        }
        // The signature budget, counted from the witnesses before any UTXO
        // is read or signature verified.
        let signatures: usize = block.txs.iter().map(|t| t.signature_count()).sum();
        if signatures > self.params.max_block_signatures {
            return Err(ChainError::TooManySignatures);
        }
        let mut txids = HashSet::new();
        let mut spends = HashSet::new();
        let mut claims = HashSet::new();
        for tx in &block.txs {
            check_tx_sanity(tx)?;
            if !txids.insert(tx.txid()) {
                return Err(ChainError::DuplicateTx);
            }
            for i in &tx.inputs {
                if !spends.insert(i.prev) {
                    return Err(ChainError::DuplicateInput);
                }
            }
            if let Some(c) = &tx.claim
                && !claims.insert(c.entry.nullifier())
            {
                return Err(ChainError::DuplicateClaim);
            }
            for n in tx.one_time_nullifiers() {
                if !claims.insert(n) {
                    return Err(ChainError::DuplicateLeaf);
                }
            }
        }
        let leaves: Vec<_> = block.txs.iter().map(|t| t.wtxid()).collect();
        if merkle_root(&leaves) != h.merkle_root {
            return Err(ChainError::BadMerkleRoot);
        }
        Ok(())
    }

    fn check_header_context(&self, h: &BlockHeader, now: Option<u64>) -> Result<(), ChainError> {
        if h.target != self.expected_target(&h.prev) {
            return Err(ChainError::BadTarget);
        }
        if h.time <= self.median_time_past(&h.prev) {
            return Err(ChainError::TimeTooOld);
        }
        if let Some(now) = now
            && h.time > now + MAX_FUTURE_BLOCK_TIME
        {
            return Err(ChainError::TimeTooNew);
        }
        Ok(())
    }

    /// Target required for a child of `parent`.
    pub fn expected_target(&self, parent: &Hash512) -> Target {
        let p = &self.entries[parent];
        if let Retarget::Asert { half_life_secs } = self.params.retarget {
            let block1 = self.block1_time(parent).unwrap_or(0);
            return self
                .params
                .asert_target(half_life_secs, block1, p.height, p.header.time);
        }
        let height = p.height + 1;
        let interval = self.params.retarget_interval;
        if !height.is_multiple_of(interval) {
            return p.header.target;
        }
        // The window never starts at genesis (see Params::retarget_intervals).
        let start = (height - interval).max(1);
        let first = self.ancestor(parent, start);
        let span = p
            .header
            .time
            .saturating_sub(self.entries[&first].header.time);
        let intervals = self.params.retarget_intervals(height);
        debug_assert_eq!(intervals, p.height - start);
        self.params.next_target(p.header.target, span, intervals)
    }

    /// Median of the last `median_time_span` block times ending at `hash`.
    pub fn median_time_past(&self, hash: &Hash512) -> u64 {
        let mut times = vec![];
        let mut h = *hash;
        for _ in 0..self.params.median_time_span {
            let e = &self.entries[&h];
            times.push(e.header.time);
            if e.height == 0 {
                break;
            }
            h = e.header.prev;
        }
        times.sort_unstable();
        times[times.len() / 2]
    }

    fn ancestor(&self, hash: &Hash512, height: u32) -> Hash512 {
        let mut h = *hash;
        loop {
            let e = &self.entries[&h];
            if e.height == height {
                return h;
            }
            // Fast path once we're on the active chain.
            if self.active.get(e.height as usize) == Some(&h) {
                return self.active[height as usize];
            }
            h = e.header.prev;
        }
    }

    fn is_active(&self, hash: &Hash512) -> bool {
        let e = &self.entries[hash];
        self.active.get(e.height as usize) == Some(hash)
    }

    fn fork_height(&self, hash: &Hash512) -> u32 {
        let mut h = *hash;
        while !self.is_active(&h) {
            h = self.entries[&h].header.prev;
        }
        self.entries[&h].height
    }

    fn has_invalid_ancestry(&self, hash: &Hash512) -> bool {
        let mut h = *hash;
        loop {
            let e = &self.entries[&h];
            if e.status == Status::Invalid {
                return true;
            }
            if e.status == Status::Valid || e.height == 0 {
                return false;
            }
            h = e.header.prev;
        }
    }

    // ------------------------------------------------------------------
    // Fork choice
    // ------------------------------------------------------------------

    fn activate_best_chain(&mut self) {
        loop {
            let tip_work = self.tip_work();
            let mut candidates: Vec<(u128, Hash512)> = self
                .entries
                .iter()
                .filter(|(_, e)| e.chain_work > tip_work && e.status != Status::Invalid)
                .map(|(h, e)| (e.chain_work, *h))
                .collect();
            candidates.sort_unstable_by(|a, b| b.cmp(a));
            let Some(&(_, best)) = candidates
                .iter()
                .find(|(_, h)| !self.has_invalid_ancestry(h))
            else {
                return;
            };
            // On failure the offending block is marked invalid and the old
            // chain restored; loop to consider the next-best candidate.
            if let Err(ChainError::Storage(_)) = self.reorganize_to(best) {
                return;
            }
        }
    }

    fn reorganize_to(&mut self, new_tip: Hash512) -> Result<(), ChainError> {
        let mut path = vec![];
        let mut h = new_tip;
        while !self.is_active(&h) {
            path.push(h);
            h = self.entries[&h].header.prev;
        }
        let fork_height = self.entries[&h].height as usize;

        let mut disconnected = vec![];
        while self.active.len() - 1 > fork_height {
            let tip = self.tip();
            self.disconnect(tip)?;
            disconnected.push(tip);
        }

        for (connected, hash) in path.iter().rev().enumerate() {
            match self.connect(*hash) {
                Ok(()) => {}
                Err(e @ ChainError::Storage(_)) => return Err(e),
                Err(e) => {
                    self.set_status(hash, Status::Invalid);
                    self.last_error = Some(e.clone());
                    for _ in 0..connected {
                        let tip = self.tip();
                        self.disconnect(tip)?;
                    }
                    for old in disconnected.iter().rev() {
                        if let Err(re) = self.connect(*old) {
                            // A block that connected before must connect
                            // again; anything else means corrupted state.
                            return Err(self.storage_failed(StoreError(format!(
                                "previously valid block failed to reconnect: {re}"
                            ))));
                        }
                    }
                    return Err(e);
                }
            }
        }
        // The disconnected blocks' transactions, oldest block first, for
        // the mempool to take back (those the new branch confirmed or
        // conflicts with are refused there). Within a byte budget: a deep
        // reorg's losing branch is read a block at a time and stops being
        // collected once the budget is spent (oldest first, so parents
        // come before the children that spend them).
        'blocks: for old in disconnected.iter().rev() {
            let Ok(b) = self.body(old) else { continue };
            for t in b.txs.into_iter().filter(|t| !t.is_coinbase()) {
                let size = t.to_bytes().len();
                if self.reorged_out_bytes + size > self.reorg_recovery_bytes {
                    break 'blocks;
                }
                self.reorged_out_bytes += size;
                self.reorged_out.push(t);
            }
        }
        Ok(())
    }

    /// Transactions of blocks a reorganisation took off the active chain
    /// since the last call, oldest first. A node puts them back in its
    /// mempool, so a payment confirmed only on the losing branch isn't
    /// lost.
    pub fn take_reorged_out(&mut self) -> Vec<Transaction> {
        self.reorged_out_bytes = 0;
        std::mem::take(&mut self.reorged_out)
    }

    /// Bytes of a losing branch's transactions held for the mempool, at
    /// most (default [`DEFAULT_REORG_RECOVERY_BYTES`]); a node holds no more
    /// than this across reorganisations while its pool waits to reconcile.
    pub fn reorg_recovery_bytes(&self) -> usize {
        self.reorg_recovery_bytes
    }

    /// Set [`Self::reorg_recovery_bytes`].
    pub fn set_reorg_recovery_bytes(&mut self, bytes: usize) {
        self.reorg_recovery_bytes = bytes;
    }

    // ------------------------------------------------------------------
    // UTXO connection
    // ------------------------------------------------------------------

    fn connect(&mut self, hash: Hash512) -> Result<(), ChainError> {
        let height = self.entries[&hash].height;
        let block = self.body(&hash)?;
        let mut undo = Undo::default();
        match self.apply_block(&block, height, &mut undo) {
            Ok(()) => {
                self.active_push(hash);
                self.pending_undo.insert(hash, Some(undo));
                if self.entries[&hash].status != Status::Valid {
                    self.set_status(&hash, Status::Valid);
                }
                Ok(())
            }
            Err(e) => {
                // The outputs it created are uncommitted, so undoing them
                // reads nothing from the store; a storage failure here
                // still outranks the block's own error.
                self.revert(undo)?;
                Err(e)
            }
        }
    }

    fn disconnect(&mut self, hash: Hash512) -> Result<(), ChainError> {
        debug_assert_eq!(self.tip(), hash);
        let undo = self.take_undo(&hash)?;
        self.revert(undo)?;
        self.active_pop();
        Ok(())
    }

    /// Undo a block's UTXO changes, newest first.
    fn revert(&mut self, undo: Undo) -> Result<(), ChainError> {
        for op in undo.ops.into_iter().rev() {
            match op {
                UndoOp::Created(o) => {
                    self.utxo_remove(&o)?;
                }
                UndoOp::Spent(o, entry) => self.utxo_insert(o, entry),
                UndoOp::Nullified(n) => self.unnullify(&n),
            }
        }
        Ok(())
    }

    fn apply_block(
        &mut self,
        block: &Block,
        height: u32,
        undo: &mut Undo,
    ) -> Result<(), ChainError> {
        let coinbase = &block.txs[0];
        if coinbase.lock_time != height {
            return Err(ChainError::BadCoinbaseHeight);
        }
        let mut fees: Amount = 0;
        let mut jobs = vec![];
        let mut claim_jobs = vec![];
        // Time locks compare with the median-time-past before this block
        // (BIP 113), which its miner can't move forward.
        // Genesis has no parent, and no spends to check.
        let median_time = if height == 0 {
            0
        } else {
            self.median_time_past(&block.header.prev)
        };
        for tx in &block.txs[1..] {
            self.prefetch(tx.inputs.iter().map(|i| i.prev), true)?;
            let checks = check_tx_inputs(
                Checks::Full,
                tx,
                height,
                median_time,
                &self.params,
                &self.chain_id,
                |op| self.utxo(op),
                |n| self.nullifiers.contains(n),
            )?;
            fees = fees
                .checked_add(checks.fee)
                .ok_or(ChainError::ValueOutOfRange)?;
            jobs.extend(checks.sigs);
            claim_jobs.extend(checks.claim);
            let txid = tx.txid();
            for i in &tx.inputs {
                let spent = self.utxo_remove(&i.prev)?.expect("checked above");
                undo.ops.push(UndoOp::Spent(i.prev, spent));
            }
            for nullifier in tx.nullifiers() {
                self.nullify(nullifier);
                undo.ops.push(UndoOp::Nullified(nullifier));
            }
            self.add_outputs(tx, txid, height, undo);
        }
        let allowed = self.params.subsidy(height).saturating_add(fees);
        let claimed = coinbase.total_output().ok_or(ChainError::ValueOutOfRange)?;
        if claimed > allowed {
            return Err(ChainError::CoinbaseOverpays { allowed, claimed });
        }
        self.add_outputs(coinbase, coinbase.txid(), height, undo);
        verify_signatures(jobs, &mut self.sig_cache, &mut self.sigs_verified)?;
        verify_claims(claim_jobs, &mut self.claim_cache, &mut self.claim_stats)
    }

    fn add_outputs(&mut self, tx: &Transaction, txid: Hash512, height: u32, undo: &mut Undo) {
        for (i, o) in tx.outputs.iter().enumerate() {
            let op = OutPoint {
                txid,
                index: i as u32,
            };
            self.utxo_insert(
                op,
                UtxoEntry {
                    output: o.clone(),
                    height,
                    coinbase: tx.is_coinbase(),
                },
            );
            undo.ops.push(UndoOp::Created(op));
        }
    }

    /// Validate a loose (mempool) transaction against the current UTXO set.
    /// Returns its fee.
    pub fn check_transaction(&mut self, tx: &Transaction) -> Result<Amount, ChainError> {
        let checks = self.prepare_transaction(tx)?;
        self.verify_transaction(checks)
    }

    /// Loose transactions only. The pool can decline the fee before the
    /// expensive checks. These jobs borrow the transaction, not the chain.
    pub(crate) fn prepare_transaction<'a>(
        &mut self,
        tx: &'a Transaction,
    ) -> Result<InputChecks<'a>, ChainError> {
        if tx.is_coinbase() {
            return Err(ChainError::MultipleCoinbase);
        }
        check_tx_sanity(tx)?;
        if tx.signature_count() > self.params.max_block_signatures {
            return Err(ChainError::TooManySignatures);
        }
        let mut seen = HashSet::new();
        if !tx.inputs.iter().all(|i| seen.insert(i.prev)) {
            return Err(ChainError::DuplicateInput);
        }
        if let Err(e) = self.prefetch(tx.inputs.iter().map(|i| i.prev), false) {
            self.clear_validation_reads();
            return Err(e);
        }
        let checks = check_tx_inputs(
            Checks::Full,
            tx,
            self.height() + 1,
            self.median_time_past(&self.tip()),
            &self.params,
            &self.chain_id,
            |op| self.utxo(op),
            |n| self.nullifiers.contains(n),
        );
        // The inputs read for it are dropped whether or not it passed, so
        // checking transactions never grows memory.
        self.clear_validation_reads();
        checks
    }

    pub(crate) fn verify_transaction(
        &mut self,
        checks: InputChecks<'_>,
    ) -> Result<Amount, ChainError> {
        verify_signatures(checks.sigs, &mut self.sig_cache, &mut self.sigs_verified)?;
        verify_claims(
            checks.claim.into_iter().collect(),
            &mut self.claim_cache,
            &mut self.claim_stats,
        )?;
        Ok(checks.fee)
    }
}

/// Context-free transaction checks.
pub fn check_tx_sanity(tx: &Transaction) -> Result<(), ChainError> {
    match (tx.version, &tx.claim) {
        (TX_VERSION, None) => {}
        (CLAIM_TX_VERSION, Some(c)) if tx.inputs.is_empty() && c.variant.fits(c.entry.kind) => {}
        (TX_VERSION | CLAIM_TX_VERSION, _) => return Err(ChainError::MalformedClaim),
        _ => return Err(ChainError::UnknownVersion),
    }
    if tx.outputs.is_empty() {
        return Err(ChainError::EmptyOutputs);
    }
    let mut total: Amount = 0;
    for o in &tx.outputs {
        if o.value > MAX_MONEY {
            return Err(ChainError::ValueOutOfRange);
        }
        total = total
            .checked_add(o.value)
            .ok_or(ChainError::ValueOutOfRange)?;
        if total > MAX_MONEY {
            return Err(ChainError::ValueOutOfRange);
        }
    }
    Ok(())
}

/// Check a transaction's inputs (and claim) against a UTXO view and the
/// nullifier set (claimed entries, used one-time leaves). Does not verify
/// signatures or claim proofs; returns the fee and the verifications still
/// to be done.
/// How much of a transaction [`check_tx_inputs`] checks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Checks {
    /// Everything, preparing the signature and claim-proof verifications.
    Full,
    /// Only what depends on the chain's state: inputs, maturity,
    /// nullifiers, timelocks and amounts. No sighashes, signature jobs or
    /// proof decoding.
    StateOnly,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn check_tx_inputs<'a>(
    mode: Checks,
    tx: &'a Transaction,
    spend_height: u32,
    spend_median_time: u64,
    params: &Params,
    chain_id: &Hash512,
    view: impl Fn(&OutPoint) -> Option<UtxoEntry>,
    nullified: impl Fn(&Hash512) -> bool,
) -> Result<InputChecks<'a>, ChainError> {
    let mut total_in: Amount = 0;
    let mut jobs = vec![];
    let mut claim_job = None;
    let mut leaves = HashSet::new();
    // Hashed once for all the inputs, and only to prepare verifications.
    let txid = (mode == Checks::Full).then(|| tx.txid());
    if let Some(c) = &tx.claim {
        let root = params.snapshot_root.ok_or(ChainError::ClaimsDisabled)?;
        if c.proof.len() > params.max_claim_proof_bytes {
            return Err(ChainError::ClaimProofTooLarge);
        }
        if !crate::snapshot::verify_snapshot_proof(&c.entry, &c.path, &root) {
            return Err(ChainError::BadSnapshotProof);
        }
        if nullified(&c.entry.nullifier()) {
            return Err(ChainError::AlreadyClaimed);
        }
        if c.entry.value > MAX_MONEY {
            return Err(ChainError::ValueOutOfRange);
        }
        total_in = c.entry.value;
        if mode == Checks::Full {
            // Decode now, so a malformed envelope fails before any
            // verification work is queued.
            let proof = crate::stark::StarkProof::from_bytes(&c.proof)
                .map_err(|_| ChainError::BadClaimProof { tx: tx.txid() })?;
            claim_job = Some(ClaimJob {
                entry: c.entry,
                variant: c.variant,
                context: tx.claim_context(chain_id, &root),
                bytes: &c.proof,
                proof,
                tx: tx.txid(),
            });
        }
    }
    for (idx, input) in tx.inputs.iter().enumerate() {
        let utxo = view(&input.prev).ok_or(ChainError::MissingInput(input.prev))?;
        if utxo.coinbase && spend_height - utxo.height < params.coinbase_maturity {
            return Err(ChainError::ImmatureCoinbaseSpend(input.prev));
        }
        let sighash = txid.map(|id| Transaction::sighash_of(&id, chain_id, idx, &utxo.output));
        // The (key, signature) pairs this input presents, and what they
        // sign: a key spend's sighash, or a policy spend's sighash bound to
        // the clause it reveals (unneeded when only checking state).
        let (pairs, msg) = match &input.witness {
            Witness::Key {
                public_key,
                signature,
            } => {
                if !params.allowed_schemes.contains(&public_key.scheme) {
                    return Err(ChainError::SchemeNotAllowed);
                }
                if public_key.address() != utxo.output.address {
                    return Err(ChainError::AddressMismatch);
                }
                (vec![(public_key, signature.as_slice())], sighash)
            }
            Witness::Policy(w) => {
                let ctx = crate::policy::SpendContext {
                    height: spend_height,
                    median_time: spend_median_time,
                    created: utxo.height,
                };
                crate::policy::check_spend(&utxo.output.address, w, &ctx).map_err(|e| {
                    use crate::policy::SpendError;
                    match e {
                        SpendError::Mismatch => ChainError::AddressMismatch,
                        SpendError::Malformed => ChainError::MalformedPolicy,
                        SpendError::Locked => ChainError::TimelockNotReached,
                        SpendError::BadPreimage => ChainError::BadPreimage,
                    }
                })?;
                let pairs = w.signatures().ok_or(ChainError::MalformedPolicy)?;
                let msg = sighash.map(|s| crate::policy::policy_sighash(&s, &w.clause));
                (pairs, msg)
            }
        };
        for (pk, sig) in pairs {
            if !params.allowed_schemes.contains(&pk.scheme) {
                return Err(ChainError::SchemeNotAllowed);
            }
            // A one-time leaf signs once, ever: refuse one used on chain, or
            // twice in this transaction, before any signature is verified.
            if let Some(n) = pk.one_time_nullifier(sig) {
                if nullified(&n) {
                    return Err(ChainError::LeafReused);
                }
                if !leaves.insert(n) {
                    return Err(ChainError::DuplicateLeaf);
                }
            }
            if let (Some(msg), Some(tx)) = (msg, txid) {
                jobs.push(SigJob {
                    pk,
                    msg,
                    sig,
                    tx,
                    input: idx,
                });
            }
        }
        total_in = total_in
            .checked_add(utxo.output.value)
            .ok_or(ChainError::ValueOutOfRange)?;
    }
    let total_out = tx.total_output().ok_or(ChainError::ValueOutOfRange)?;
    if total_in > MAX_MONEY || total_out > total_in {
        return Err(ChainError::InsufficientInputs);
    }
    Ok(InputChecks {
        fee: total_in - total_out,
        sigs: jobs,
        claim: claim_job,
    })
}

/// Verify claim proofs (each takes tens of milliseconds) on a bounded set
/// of workers, one per available core, like signatures. Verified ones are
/// cached by context and proof.
fn verify_claims(
    jobs: Vec<ClaimJob>,
    cache: &mut BoundedSet<Hash512>,
    stats: &mut ClaimVerificationStats,
) -> Result<(), ChainError> {
    let keyed: Vec<(Hash512, ClaimJob)> = jobs
        .into_iter()
        .map(|j| {
            let k = tagged_hash("BQPCOIN/claimcache/v1", &[j.context.as_bytes(), j.bytes]);
            (k, j)
        })
        .filter(|(k, _)| !cache.check(k))
        .collect();
    if keyed.is_empty() {
        return Ok(());
    }
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let chunk = keyed.len().div_ceil(threads);
    let verified = std::sync::atomic::AtomicU64::new(0);
    let failure = std::thread::scope(|s| {
        let handles: Vec<_> = keyed
            .chunks(chunk)
            .map(|c| {
                let verified = &verified;
                s.spawn(move || {
                    c.iter()
                        .find(|(_, j)| {
                            verified.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            !crate::claims::verify_claim_proof(
                                j.variant,
                                &j.entry.hash,
                                &j.context,
                                &j.proof,
                            )
                        })
                        .map(|(_, j)| ChainError::BadClaimProof { tx: j.tx })
                })
            })
            .collect();
        stats.max_workers = stats.max_workers.max(handles.len());
        handles.into_iter().filter_map(|h| h.join().unwrap()).next()
    });
    stats.proofs_verified += verified.into_inner();
    if let Some(e) = failure {
        return Err(e);
    }
    for (k, _) in keyed {
        cache.insert(k);
    }
    Ok(())
}

/// Verify signature jobs in parallel across available cores.
/// Every verification run is added to `count`, whether it passed or not
/// (cache hits aren't verifications).
fn verify_signatures(
    jobs: Vec<SigJob>,
    cache: &mut BoundedSet<Hash512>,
    count: &mut u64,
) -> Result<(), ChainError> {
    let keyed: Vec<(Hash512, SigJob)> = jobs
        .into_iter()
        .map(|j| {
            let k = tagged_hash(
                "BQPCOIN/sigcache/v1",
                &[&[j.pk.scheme as u8], &j.pk.bytes, j.msg.as_bytes(), j.sig],
            );
            (k, j)
        })
        .filter(|(k, _)| !cache.check(k))
        .collect();
    if keyed.is_empty() {
        return Ok(());
    }
    let verified = std::sync::atomic::AtomicU64::new(0);
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let chunk = keyed.len().div_ceil(threads);
    let failure = std::thread::scope(|s| {
        let handles: Vec<_> = keyed
            .chunks(chunk)
            .map(|c| {
                let verified = &verified;
                s.spawn(move || {
                    c.iter()
                        .find(|(_, j)| {
                            verified.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            !j.pk.verify(j.msg.as_bytes(), j.sig)
                        })
                        .map(|(_, j)| ChainError::BadSignature {
                            tx: j.tx,
                            input: j.input,
                        })
                })
            })
            .collect();
        handles.into_iter().filter_map(|h| h.join().unwrap()).next()
    });
    *count += verified.into_inner();
    if let Some(e) = failure {
        return Err(e);
    }
    for (k, _) in keyed {
        cache.insert(k);
    }
    Ok(())
}

/// What [`import_chain`] rebuilt, checked equal in source and result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportReport {
    pub height: u32,
    pub tip: Hash512,
    pub utxo_digest: Hash512,
    pub utxos: usize,
    /// Claimed snapshot entries and used one-time leaves.
    pub nullifiers: usize,
}

/// Rebuild a chain database written under earlier consensus rules into a
/// fresh one under `params`' rules, for an upgrade whose rules still accept
/// the old chain (docs/OPERATING.md, "Consensus upgrades").
///
/// Every block of the source's active chain is submitted to the new
/// database in order and fully validated under the current rules; a block
/// they refuse stops the import with its height and the error. At the end
/// the new tip, height, UTXO digest and count, and nullifier set must equal
/// the source's.
///
/// * **The source is only read.** It is copied to a working file next to
///   `to`, and only the copy is opened (opening a store can write to it).
/// * **`to` appears only on success.** The new database is built in a
///   hidden sibling file, closed, and published with a hard link, which
///   refuses to replace anything: on a refused block, a mismatch, an error
///   or an interruption there is no `to` (a crash can leave hidden
///   `.NAME.import-*` files, which nothing reads), and a retry starts over.
///   `to` must not exist beforehand.
///
/// `progress` is called after each block with (height, source height).
pub fn import_chain(
    params: Params,
    from: &Path,
    to: &Path,
    progress: impl FnMut(u32, u32),
) -> Result<ImportReport, String> {
    if !from.is_file() {
        return Err(format!("{}: no such database", from.display()));
    }
    if to.exists() {
        return Err(format!(
            "{} already exists: import into a new path",
            to.display()
        ));
    }
    let dir = match to.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => std::path::PathBuf::from("."),
    };
    let name = to
        .file_name()
        .ok_or_else(|| format!("{}: not a file path", to.display()))?
        .to_string_lossy()
        .into_owned();
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).map_err(|e| format!("randomness: {e}"))?;
    let tag = format!("{}-{:016x}", std::process::id(), u64::from_le_bytes(rnd));
    /// Removes the working files however the import ends.
    struct Cleanup(Vec<std::path::PathBuf>);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            for p in &self.0 {
                let _ = std::fs::remove_file(p);
            }
        }
    }
    let source = dir.join(format!(".{name}.import-{tag}.source"));
    let building = dir.join(format!(".{name}.import-{tag}.new"));
    let _cleanup = Cleanup(vec![source.clone(), building.clone()]);
    copy_to_private(from, &source)
        .map_err(|e| format!("copying {} to {}: {e}", from.display(), source.display()))?;
    // Both stores are closed when this returns.
    let report = replay(params, from, &source, &building, progress)?;
    // Publish: a hard link never replaces an existing file.
    std::fs::hard_link(&building, to).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => {
            format!("{} appeared during the import: not replaced", to.display())
        }
        _ => format!("publishing {}: {e}", to.display()),
    })?;
    if let Ok(d) = std::fs::File::open(&dir) {
        let _ = d.sync_all();
    }
    Ok(report)
}

/// Copy `from`'s bytes into a new file `to`, created owner read-write
/// (0600 on Unix) whatever `from`'s permissions are (`fs::copy` would copy
/// a read-only bit along, and the store can't open a read-only file), and
/// never over an existing file. Both handles are closed on return.
fn copy_to_private(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut src = std::fs::File::open(from)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut dst = opts.open(to)?;
    std::io::copy(&mut src, &mut dst)?;
    dst.sync_all()
}

/// [`import_chain`]'s replay, from the working copy `source` of `from`
/// into `building`.
fn replay(
    params: Params,
    from: &Path,
    source: &Path,
    building: &Path,
    mut progress: impl FnMut(u32, u32),
) -> Result<ImportReport, String> {
    let old = Chain::open_for_import(params.clone(), source).map_err(|e| {
        format!(
            "opening {} (through its working copy {}): {e}",
            from.display(),
            source.display()
        )
    })?;
    let mut new =
        Chain::open(params, building).map_err(|e| format!("creating the new database: {e}"))?;
    let top = old.height();
    for h in 1..=top {
        let block = old
            .block_at(h)
            .ok_or_else(|| format!("the source has no block at height {h}"))?;
        match new.submit_block(block, None) {
            Ok(Accepted::NewTip { .. }) => {}
            Ok(other) => return Err(format!("block {h}: not a new tip ({other:?})")),
            Err(e) => {
                return Err(format!("block {h} is invalid under the current rules: {e}"));
            }
        }
        progress(h, top);
    }
    let digest = |c: &Chain| {
        c.try_utxo_digest()
            .map_err(|e| format!("reading the UTXO set: {e}"))
    };
    let report = ImportReport {
        height: new.height(),
        tip: new.tip(),
        utxo_digest: digest(&new)?,
        utxos: new.utxo_count(),
        nullifiers: new.nullifiers.len(),
    };
    let expected = ImportReport {
        height: top,
        tip: old.tip(),
        utxo_digest: digest(&old)?,
        utxos: old.utxo_count(),
        nullifiers: old.nullifiers.len(),
    };
    if report != expected || new.nullifiers != old.nullifiers {
        return Err(format!(
            "the rebuilt chain differs from the source: rebuilt {report:?}, source {expected:?}"
        ));
    }
    Ok(report)
}

/// The genesis block. Its single zero-value output pays to an address
/// that commits to a dated message and has no known public key.
pub fn genesis_block(params: &Params) -> Block {
    let out = TxOut {
        value: 0,
        address: Address(tagged_hash(
            "BQPCOIN/genesis-message",
            &[params.genesis_message],
        )),
    };
    let coinbase = Transaction::coinbase(0, vec![out]);
    let merkle_root = merkle_root(&[coinbase.wtxid()]);
    Block {
        header: BlockHeader {
            version: 1,
            prev: Hash512::ZERO,
            merkle_root,
            time: params.genesis_time,
            target: params.genesis_target,
            nonce: 0,
        },
        txs: vec![coinbase],
    }
}

/// An address's first 8 bytes, as [`Chain::may_be_funded`] keys it.
pub fn address_fingerprint(a: &Address) -> u64 {
    u64::from_le_bytes(a.0.as_bytes()[..8].try_into().unwrap())
}
