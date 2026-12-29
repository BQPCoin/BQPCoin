//! A deterministic single-seed wallet.
//!
//! Besides its own addresses, the wallet tracks **spending policies**
//! (docs/ARCHITECTURE.md §2b) imported as descriptors: it reports what each
//! policy output still needs (signatures from others, preimages, timelocks),
//! spends those it can satisfy alone, and co-signs [`PartialTx`]s for those
//! it can't. A wallet can be **locked**: it then keeps only public data
//! (its public keys, descriptors and the hashes of its preimages), enough
//! to track every output and report balances, and needs its seed again
//! ([`Wallet::unlock`]) to derive keys or sign (`crate::wallet_file` keeps
//! the seed encrypted at rest). Back up the seed and every descriptor: from those, a restored
//! wallet re-derives its policy keys from their origins. Hashlock
//! preimages need a backup of their own ([`Wallet::preimages`]); signing
//! never reveals one ([`Wallet::release_preimages`] does, explicitly).

use crate::chain::Chain;
use crate::crypto::{Address, KeyPair, PublicKey, SigScheme};
use crate::descriptor::{Descriptor, KeyOrigin};
use crate::partial::{PartialError, PartialTx};
use crate::policy::{Condition, Policy, hashlock};
use crate::selection::Room;
use crate::signing_state::{LeafPlan, SigningState};
use crate::tx::{Amount, OutPoint, Transaction, TxIn, TxOut, Witness};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WalletError {
    /// The chain couldn't read its unspent outputs (a storage failure):
    /// nothing was decided from a partial answer.
    ChainRead(String),
    InsufficientFunds {
        available: Amount,
        needed: Amount,
    },
    /// Locked: deriving keys, signing and preimages need the seed.
    Locked,
    /// A seed (or preimage) that isn't this wallet's.
    WrongSeed,
    /// A descriptor gives this wallet's fingerprint and an index whose key
    /// isn't the one it lists.
    KeyMismatch {
        index: u32,
    },
    /// Not an unspent output of a policy this wallet tracks.
    UnknownPolicyOutput(OutPoint),
    /// No clause with that index.
    NoSuchClause,
    /// A partial transaction for another chain.
    WrongChain,
    /// A draft signed by a wallet other than the one that made it.
    DraftMismatch,
    /// A partial transaction's input isn't the chain's unspent output.
    SpentMismatch(OutPoint),
    /// No clause the wallet can satisfy alone at the next block.
    NotSpendableAlone(OutPoint),
    /// The signing state couldn't be read or written, or a planned
    /// one-time leaf couldn't sign: nothing was sent.
    SigningState,
    /// The payment would be larger than a block template can hold (local
    /// policy, [`crate::miner::template_budget`]), sized before anything is
    /// signed: consolidate smaller coins first (pay yourself in parts).
    TooLarge {
        /// Upper bound on the signed transaction's size.
        bytes: usize,
        limit: usize,
        inputs: usize,
    },
    /// The fee is less than the wallet's node asks for a transaction this
    /// large (local policy, [`Wallet::set_relay_rate`]): it wouldn't be
    /// relayed or mined. Found before anything is signed.
    BelowRelayFee {
        paid: Amount,
        required: u128,
    },
    Partial(PartialError),
    /// The transaction would carry more signatures (a payment, one per
    /// input; a policy spend, each key condition's threshold) than a block
    /// may (consensus, [`crate::params::Params::max_block_signatures`]),
    /// found before anything is signed: consolidate, or spend in parts.
    TooManySignatures {
        signatures: usize,
        limit: usize,
    },
}

impl From<crate::store::StoreError> for WalletError {
    fn from(e: crate::store::StoreError) -> Self {
        WalletError::ChainRead(e.0)
    }
}

impl std::fmt::Display for WalletError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WalletError::ChainRead(e) => write!(f, "the chain couldn't read its outputs: {e}"),
            WalletError::TooLarge {
                bytes,
                limit,
                inputs,
            } => write!(
                f,
                "a payment from {inputs} inputs would be up to {bytes} bytes, more than a block \
                 template's {limit}: consolidate smaller coins first (pay yourself in parts)"
            ),
            WalletError::BelowRelayFee { paid, required } => write!(
                f,
                "a fee of {paid} base units is too low for this transaction: the node asks for \
                 at least {required}"
            ),
            WalletError::TooManySignatures { signatures, limit } => write!(
                f,
                "the transaction would carry {signatures} signatures, more than a block's \
                 {limit}: consolidate smaller coins first (spend in parts)"
            ),
            e => write!(f, "{e:?}"),
        }
    }
}

/// The length of a stateful scheme's one-time signatures.
fn one_time_len(scheme: SigScheme) -> usize {
    scheme.one_time_signature_len().expect("a stateful scheme")
}

/// Refuse a transaction that would carry more than `limit` signatures (the
/// block signature budget).
fn fits_signatures(limit: usize, signatures: usize) -> Result<(), WalletError> {
    if signatures > limit {
        return Err(WalletError::TooManySignatures { signatures, limit });
    }
    Ok(())
}

/// Refuse a transaction whose size (or upper bound) exceeds the template
/// budget `limit`.
fn fits_template(limit: usize, bytes: usize, inputs: usize) -> Result<(), WalletError> {
    if bytes > limit {
        return Err(WalletError::TooLarge {
            bytes,
            limit,
            inputs,
        });
    }
    Ok(())
}

/// What a payment or a sweep is to pay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fee {
    /// This and no other: refused if the node asks for more, never raised.
    Exactly(Amount),
    /// This, or what the node asks for if that is more.
    AtLeast(Amount),
}

impl Fee {
    /// What is paid where the node asks for `required`.
    fn given(self, required: u128) -> Result<Amount, WalletError> {
        match self {
            Fee::Exactly(paid) if (paid as u128) < required => {
                Err(WalletError::BelowRelayFee { paid, required })
            }
            Fee::Exactly(fee) => Ok(fee),
            // Past every amount there is, the funds run out first.
            Fee::AtLeast(least) => {
                Ok(Amount::try_from(required).map_or(Amount::MAX, |r| r.max(least)))
            }
        }
    }
}

/// How often a transaction is drafted, if other signers keep taking the
/// one-time leaves its fee counts on.
const DRAFT_TRIES: usize = 3;

/// Each stateful key's next unreserved leaf (by one-time key ID), read
/// from the signing state before the chain lock.
pub(crate) type SigningCursors = BTreeMap<crate::hash::Hash512, u32>;

/// A test hook, run once per signing operation right before its first
/// signature (after any one-time leaf is reserved), so a test can pause
/// signing there and show the chain lock is free.
pub type SigningHook = std::sync::Arc<dyn Fn() + Send + Sync>;

/// What signing needs from the chain, copied while the caller holds the
/// chain (`Wallet::snapshot`), so that the signatures themselves, slow
/// with hash-based keys, are made without it: the chain ID the messages
/// commit to, what a block template has room for, and, for each stateful
/// key the signing may use, which of the leaves it could take next the
/// chain already records. Bound to the wallet that took it. Mempool
/// admission revalidates the finished transaction against the chain as it
/// is then.
#[derive(Clone)]
pub(crate) struct ChainSnapshot {
    wallet: crate::hash::Hash512,
    chain_id: crate::hash::Hash512,
    room: Room,
    /// Per stateful key (by one-time key ID): the leaves read, `from..to`,
    /// starting at the signing state's next leaf, just enough to find as
    /// many unrecorded leaves as the signing could use.
    windows: HashMap<crate::hash::Hash512, (u32, u32)>,
    used: HashSet<(crate::hash::Hash512, u32)>,
    hook: Option<SigningHook>,
    hooked: std::cell::Cell<bool>,
}

/// What a snapshot knows about one leaf.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum LeafStatus {
    Unused,
    Used,
    /// Outside what was read: never signed with.
    Unknown,
}

impl ChainSnapshot {
    fn leaf(&self, id: &crate::hash::Hash512, leaf: u32) -> LeafStatus {
        match self.windows.get(id) {
            Some(&(from, to)) if (from..to).contains(&leaf) => {
                if self.used.contains(&(*id, leaf)) {
                    LeafStatus::Used
                } else {
                    LeafStatus::Unused
                }
            }
            _ => LeafStatus::Unknown,
        }
    }

    /// Run the test hook, once, before the first signature.
    fn before_signature(&self) {
        if !self.hooked.replace(true)
            && let Some(h) = &self.hook
        {
            h();
        }
    }
}

/// A payment selected and laid out against the chain (with empty
/// signatures), ready to be signed without it: [`Wallet::draft_payment`]
/// then [`Wallet::sign_payment`].
#[derive(Clone)]
pub(crate) struct PaymentDraft {
    tx: Transaction,
    spent: Vec<TxOut>,
    idxs: Vec<u32>,
    snapshot: ChainSnapshot,
}

/// A partial transaction checked against the chain, with what signing it
/// needs: [`Wallet::prepare_partial`] (or [`Wallet::draft_sweep`]) then
/// [`Wallet::sign_partial_draft`]. The transaction travels inside, so the
/// one signed is the one checked.
#[derive(Clone)]
pub(crate) struct PartialDraft {
    ptx: PartialTx,
    snapshot: ChainSnapshot,
}

impl PaymentDraft {
    /// What it pays.
    fn fee(&self) -> Amount {
        let inputs: Amount = self.spent.iter().map(|o| o.value).sum();
        inputs - self.tx.outputs.iter().map(|o| o.value).sum::<Amount>()
    }

    pub(crate) fn set_hook(&mut self, hook: Option<SigningHook>) {
        self.snapshot.hook = hook;
    }
}

impl PartialDraft {
    pub(crate) fn set_hook(&mut self, hook: Option<SigningHook>) {
        self.snapshot.hook = hook;
    }
}

/// The confirmed balance by what the next block can spend
/// ([`Wallet::balances`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Balances {
    pub confirmed: Amount,
    pub spendable: Amount,
    pub immature: Amount,
    pub reserved: Amount,
}

impl Balances {
    /// Count one ordinary output for a block at height `next`, `pending` if a
    /// pooled transaction spends it.
    fn add(&mut self, u: &crate::chain::UtxoEntry, next: u32, maturity: u32, pending: bool) {
        let v = u.output.value;
        self.confirmed += v;
        if u.coinbase && next - u.height < maturity {
            self.immature += v;
        } else if pending {
            self.reserved += v;
        } else {
            self.spendable += v;
        }
    }
}

/// What one clause of a policy output still needs from outside the wallet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClauseStatus {
    /// Signatures by keys the wallet doesn't hold, over every key condition.
    pub signatures_missing: usize,
    /// Hashlocks whose preimage the wallet doesn't know.
    pub preimages_missing: usize,
    /// The first block height its height locks (and coinbase maturity) allow.
    pub min_height: u32,
    /// The median-time-past its time locks need.
    pub min_time: u64,
}

impl ClauseStatus {
    /// Whether the wallet holds everything but the timelocks.
    pub fn alone(&self) -> bool {
        self.signatures_missing == 0 && self.preimages_missing == 0
    }

    /// Whether the wallet alone could spend with it in a block at `height`
    /// whose median-time-past is `median_time`.
    pub fn ready(&self, height: u32, median_time: u64) -> bool {
        self.alone() && height >= self.min_height && median_time >= self.min_time
    }
}

/// An unspent output of a tracked policy, with each clause's status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyCoin {
    pub outpoint: OutPoint,
    pub output: TxOut,
    /// The height of the block that created it.
    pub height: u32,
    pub clauses: Vec<ClauseStatus>,
}

impl PolicyCoin {
    /// The clause to spend with alone at (`height`, `median_time`): the
    /// ready one needing the fewest signatures, so the smallest witness.
    pub fn best_ready(&self, policy: &Policy, height: u32, median_time: u64) -> Option<usize> {
        (0..self.clauses.len())
            .filter(|&i| self.clauses[i].ready(height, median_time))
            .min_by_key(|&i| {
                policy.clauses[i]
                    .0
                    .iter()
                    .map(|c| match c {
                        Condition::Keys { k, .. } => *k as usize,
                        _ => 0,
                    })
                    .sum::<usize>()
            })
    }
}

/// Tracked policy outputs by what spending them needs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyBalance {
    /// The wallet could spend these alone in the next block, and no pending
    /// transaction already spends them.
    pub spendable: Amount,
    /// The wallet holds a clause's keys and preimages, but its timelocks
    /// aren't reached yet.
    pub locked: Amount,
    /// Every clause needs another signer or an unknown preimage.
    pub needs_others: Amount,
    /// Already spent by a pending transaction (a sweep or a co-signed
    /// spend in the pool), whatever their clauses allow. The four add up to
    /// the policy outputs' total.
    pub reserved: Amount,
}

impl PolicyBalance {
    /// Count `c` at (`height`, `median_time`), `pending` if a pooled
    /// transaction spends it.
    fn add(&mut self, c: &PolicyCoin, height: u32, median_time: u64, pending: bool) {
        let v = c.output.value;
        if pending {
            self.reserved += v;
        } else if c.clauses.iter().any(|s| s.ready(height, median_time)) {
            self.spendable += v;
        } else if c.clauses.iter().any(ClauseStatus::alone) {
            self.locked += v;
        } else {
            self.needs_others += v;
        }
    }
}

/// What only an unlocked wallet holds.
struct Secrets {
    seed: [u8; 64],
    /// Key pairs by index, for every public key the wallet has.
    keys: BTreeMap<u32, KeyPair>,
    /// Known hashlock preimages, by hash.
    preimages: HashMap<[u8; 32], [u8; 32]>,
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.seed.iter_mut().for_each(|b| *b = 0);
        for p in self.preimages.values_mut() {
            p.iter_mut().for_each(|b| *b = 0);
        }
    }
}

/// A wallet's public data, all a locked wallet keeps (and what
/// `crate::wallet_file` stores in the clear).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletPublic {
    pub scheme: SigScheme,
    pub id: crate::hash::Hash512,
    pub fingerprint: [u8; 4],
    /// The issuance cursor: the next index `new_address` hands out.
    pub next_index: u32,
    /// Public keys by derivation index (issued ones, and discovery's
    /// lookahead past the cursor).
    pub keys: Vec<(u32, PublicKey)>,
    pub descriptors: Vec<Descriptor>,
    pub preimage_hashes: Vec<[u8; 32]>,
}

/// A chain's answer to [`Wallet::discover_coherent`]: which of the
/// addresses asked about may hold outputs, at which tip.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainView {
    pub tip: crate::hash::Hash512,
    pub funded: HashSet<Address>,
}

/// How [`Wallet::discover_coherent`] asks the chain: given the tip of its
/// last answer (if any) and some addresses, which of them hold outputs, or
/// `None` if the tip has moved since ([`Chain::discovery_view`]). A read
/// error ends discovery with that error.
pub type ViewFn<'a> = dyn FnMut(
        Option<&crate::hash::Hash512>,
        &[Address],
    ) -> Result<Option<ChainView>, crate::store::StoreError>
    + 'a;

/// Where a discovery scan has got to: the next index to look at, and the
/// highest funded index seen.
#[derive(Debug, Default, Clone, Copy)]
struct Scan {
    index: u32,
    last_used: Option<u32>,
}

pub struct Wallet {
    scheme: SigScheme,
    id: crate::hash::Hash512,
    fingerprint: [u8; 4],
    /// Public keys by index (key `i` derives from the seed and `i` alone,
    /// so any index derives on its own).
    pubs: BTreeMap<u32, PublicKey>,
    /// The issuance cursor: the next index `new_address` (or
    /// `new_policy_key`) hands out. Past every key handed out or seen
    /// funded, but not past discovery's lookahead: those keys are derived to
    /// look for funds, not issued, so a restored wallet's next address is
    /// the first unused one, inside the gap the next restore scans.
    next_index: u32,
    by_address: HashMap<Address, u32>,
    by_key: HashMap<PublicKey, u32>,
    /// Tracked policies, by address.
    descriptors: HashMap<Address, Descriptor>,
    /// Every address the wallet asks the chain about (its keys' and its
    /// policies'), in the order it gained them: a node watches the ones
    /// added since it last looked ([`Self::watch_since`]).
    watch_log: Vec<Address>,
    /// Hashes of the preimages the wallet knows (the preimages themselves
    /// are secrets).
    preimage_hashes: HashSet<[u8; 32]>,
    /// `None` while locked.
    secrets: Option<Secrets>,
    /// Durable one-time signing state for stateful keys. Without it, they
    /// sign with their stateless fallback.
    signing_state: Option<SigningState>,
    /// What the node its transactions go to asks for
    /// ([`Self::set_relay_rate`]).
    relay_rate: Amount,
}

fn wallet_id(seed: &[u8; 64]) -> crate::hash::Hash512 {
    crate::hash::tagged_hash("BQPCOIN/wallet-id/v1", &[seed])
}

fn wallet_fingerprint(seed: &[u8; 64]) -> [u8; 4] {
    let h = crate::hash::tagged_hash("BQPCOIN/wallet-fingerprint/v1", &[seed]);
    h.as_bytes()[..4].try_into().unwrap()
}

/// Key `index` of `seed`.
fn derive_key(seed: &[u8; 64], scheme: SigScheme, index: u32) -> KeyPair {
    let mut s = seed.to_vec();
    s.extend_from_slice(&(index as u64).to_le_bytes());
    let kp = KeyPair::from_seed(scheme, &s);
    s.iter_mut().for_each(|b| *b = 0);
    kp
}

impl Wallet {
    pub fn from_seed(seed: [u8; 64], scheme: SigScheme) -> Self {
        let mut w = Wallet {
            scheme,
            id: wallet_id(&seed),
            fingerprint: wallet_fingerprint(&seed),
            pubs: BTreeMap::new(),
            next_index: 0,
            by_address: HashMap::new(),
            by_key: HashMap::new(),
            descriptors: HashMap::new(),
            watch_log: vec![],
            preimage_hashes: HashSet::new(),
            secrets: Some(Secrets {
                seed,
                keys: BTreeMap::new(),
                preimages: HashMap::new(),
            }),
            signing_state: None,
            relay_rate: 0,
        };
        w.new_address().expect("unlocked");
        w
    }

    /// A locked wallet from its public data (as stored).
    pub fn from_public(p: WalletPublic) -> Self {
        let mut w = Wallet {
            scheme: p.scheme,
            id: p.id,
            fingerprint: p.fingerprint,
            pubs: BTreeMap::new(),
            next_index: p.next_index,
            by_address: HashMap::new(),
            by_key: HashMap::new(),
            descriptors: HashMap::new(),
            watch_log: vec![],
            preimage_hashes: p.preimage_hashes.into_iter().collect(),
            secrets: None,
            signing_state: None,
            relay_rate: 0,
        };
        for (i, pk) in p.keys {
            w.add_public(i, pk);
        }
        for d in p.descriptors {
            w.add_descriptor(d);
        }
        w
    }

    /// The wallet's public data: all a locked wallet keeps.
    pub fn public(&self) -> WalletPublic {
        let mut descriptors: Vec<Descriptor> = self.descriptors.values().cloned().collect();
        descriptors.sort_by_key(|d| d.to_string());
        let mut preimage_hashes: Vec<[u8; 32]> = self.preimage_hashes.iter().copied().collect();
        preimage_hashes.sort();
        WalletPublic {
            scheme: self.scheme,
            id: self.id,
            fingerprint: self.fingerprint,
            next_index: self.next_index,
            keys: self.pubs.iter().map(|(i, k)| (*i, k.clone())).collect(),
            descriptors,
            preimage_hashes,
        }
    }

    fn add_public(&mut self, index: u32, pk: PublicKey) {
        if self.by_address.insert(pk.address(), index).is_none() {
            self.watch_log.push(pk.address());
        }
        self.by_key.insert(pk.clone(), index);
        self.pubs.insert(index, pk);
    }

    pub fn is_locked(&self) -> bool {
        self.secrets.is_none()
    }

    /// What the node this wallet's transactions go to asks for, in base
    /// units per 1,000 virtual bytes ([`crate::mempool::minimum_fee`]). One
    /// that pays less is refused before anything is signed. 0, as a wallet
    /// starts, asks for nothing: a wallet without a node signs what it is
    /// told to.
    pub fn set_relay_rate(&mut self, rate: Amount) {
        self.relay_rate = rate;
    }

    /// What the node asks for a transaction of `bytes` with `signatures`,
    /// where a template has `room`. It never falls as either grows: one
    /// with more signatures than there is room for, which is refused for
    /// them whatever it pays, is priced as a whole template.
    fn relay_fee(&self, room: Room, bytes: usize, signatures: usize) -> u128 {
        let vbytes = room.virtual_bytes(bytes, signatures);
        crate::mempool::minimum_fee(self.relay_rate, vbytes.unwrap_or(bytes.max(room.bytes)))
    }

    /// Forget the seed, key pairs and preimages; keep tracking.
    pub fn lock(&mut self) {
        self.secrets = None;
    }

    /// Unlock with the wallet's seed and its preimages: every stored public
    /// key must derive from the seed again, and every preimage must open
    /// a hash the wallet records.
    pub fn unlock(&mut self, seed: [u8; 64], preimages: &[[u8; 32]]) -> Result<(), WalletError> {
        if wallet_id(&seed) != self.id {
            return Err(WalletError::WrongSeed);
        }
        let mut keys = BTreeMap::new();
        for (&i, pk) in &self.pubs {
            let kp = derive_key(&seed, self.scheme, i);
            if kp.public_key() != pk {
                return Err(WalletError::KeyMismatch { index: i });
            }
            keys.insert(i, kp);
        }
        let mut map = HashMap::new();
        for p in preimages {
            let h = hashlock(p);
            if !self.preimage_hashes.contains(&h) {
                return Err(WalletError::WrongSeed);
            }
            map.insert(h, *p);
        }
        self.secrets = Some(Secrets {
            seed,
            keys,
            preimages: map,
        });
        Ok(())
    }

    fn secrets(&self) -> Result<&Secrets, WalletError> {
        self.secrets.as_ref().ok_or(WalletError::Locked)
    }

    pub fn scheme(&self) -> SigScheme {
        self.scheme
    }

    /// Whether signing state is attached.
    pub fn has_signing_state(&self) -> bool {
        self.signing_state.is_some()
    }

    pub fn generate(scheme: SigScheme) -> Self {
        let mut seed = [0u8; 64];
        getrandom::fill(&mut seed).expect("OS randomness unavailable");
        Self::from_seed(seed, scheme)
    }

    /// A new wallet (a fresh random seed) with new signing state at `path`,
    /// attached: the only way to create signing state, since only a new
    /// seed's keys are known never to have signed. Back up the seed
    /// ([`Self::seed`]); never back up or copy the state, which a restore
    /// would make stale (`signing_state`).
    pub fn generate_with_signing_state(
        scheme: SigScheme,
        path: &std::path::Path,
    ) -> std::io::Result<Self> {
        let mut w = Self::generate(scheme);
        let state = SigningState::create(path, w.id())?;
        w.signing_state = Some(state);
        Ok(w)
    }

    /// The wallet's ID: a tagged hash of its seed, which signing state
    /// records so that it is never used by another wallet.
    pub fn id(&self) -> crate::hash::Hash512 {
        self.id
    }

    /// The signing-state ID of the primary key, if it is stateful.
    pub fn primary_key_id(&self) -> crate::hash::Hash512 {
        self.pubs[&0].one_time_key_id().expect("a stateful key")
    }

    /// The seed, for the wallet's backup. Secret.
    pub fn seed(&self) -> Result<[u8; 64], WalletError> {
        Ok(self.secrets()?.seed)
    }

    /// Derive the next key. SLH-DSA keys are stateless and may be reused
    /// safely, but fresh addresses are still better for privacy.
    pub fn new_address(&mut self) -> Result<Address, WalletError> {
        // Handing out a key needs the wallet unlocked, even one already
        // derived (discovery's lookahead): a locked wallet issues nothing.
        self.secrets()?;
        let index = self.next_index;
        self.derive(index)?;
        self.issued(index);
        Ok(self.pubs[&index].address())
    }

    /// Key `index` is handed out (or known in use): never issue it again.
    fn issued(&mut self, index: u32) {
        self.next_index = self.next_index.max(index.saturating_add(1));
    }

    /// Derive key `index` (if it isn't yet), from the seed and `index`.
    fn derive(&mut self, index: u32) -> Result<(), WalletError> {
        if self.pubs.contains_key(&index) {
            return Ok(());
        }
        let secrets = self.secrets.as_mut().ok_or(WalletError::Locked)?;
        let kp = derive_key(&secrets.seed, self.scheme, index);
        let pk = kp.public_key().clone();
        secrets.keys.insert(index, kp);
        self.add_public(index, pk);
        Ok(())
    }

    /// The wallet's fingerprint in key origins: 4 bytes of a tagged hash of
    /// its seed.
    pub fn fingerprint(&self) -> [u8; 4] {
        self.fingerprint
    }

    /// A fresh key to contribute to a policy, with its origin for the
    /// descriptor.
    pub fn new_policy_key(&mut self) -> Result<(PublicKey, KeyOrigin), WalletError> {
        self.secrets()?;
        let index = self.next_index;
        self.derive(index)?;
        self.issued(index);
        Ok((
            self.pubs[&index].clone(),
            KeyOrigin {
                fingerprint: self.fingerprint,
                index,
            },
        ))
    }

    /// Track a policy. Keys carrying this wallet's fingerprint are derived
    /// from their origins (so a wallet restored from its seed recognises
    /// them) and must match; other keys are this wallet's if it has derived
    /// them already. A policy with none of its keys is tracked watch-only.
    /// A locked wallet imports only if every key the origins name is one it
    /// has already.
    pub fn import_descriptor(&mut self, d: &Descriptor) -> Result<Address, WalletError> {
        let mine: Vec<(&PublicKey, u32)> = d
            .origins
            .iter()
            .filter(|(_, o)| o.fingerprint == self.fingerprint)
            .map(|(pk, o)| (pk, o.index))
            .collect();
        for &(pk, index) in &mine {
            let derived = match self.pubs.get(&index) {
                Some(k) => k.clone(),
                None => derive_key(&self.secrets()?.seed, self.scheme, index)
                    .public_key()
                    .clone(),
            };
            if derived != *pk {
                return Err(WalletError::KeyMismatch { index });
            }
        }
        for (_, index) in mine {
            self.derive(index)?;
            self.issued(index);
        }
        Ok(self.add_descriptor(d.clone()))
    }

    fn add_descriptor(&mut self, d: Descriptor) -> Address {
        let addr = d.address();
        if self.descriptors.insert(addr, d).is_none() && !self.by_address.contains_key(&addr) {
            self.watch_log.push(addr);
        }
        addr
    }

    /// The tracked policy at `addr`.
    pub fn policy(&self, addr: &Address) -> Option<&Policy> {
        self.descriptors.get(addr).map(|d| &d.policy)
    }

    /// The tracked policies' descriptors.
    pub fn descriptors(&self) -> Vec<&Descriptor> {
        self.descriptors.values().collect()
    }

    pub fn policy_addresses(&self) -> HashSet<Address> {
        self.descriptors.keys().copied().collect()
    }

    /// Every address the wallet asks the chain about: its keys' and its
    /// tracked policies'. A node keeps these watched
    /// ([`Chain::watch`]) so the wallet's queries read its index.
    pub fn watch_set(&self) -> HashSet<Address> {
        let mut a = self.addresses();
        a.extend(self.descriptors.keys().copied());
        a
    }

    /// How many addresses [`Self::watch_set`] holds. It only grows (keys
    /// and descriptors are added, never removed).
    pub fn watch_len(&self) -> usize {
        self.watch_log.len()
    }

    /// The addresses gained after the first `n` (in the order gained): what
    /// a node that watched `n` of them still has to watch.
    pub fn watch_since(&self, n: usize) -> &[Address] {
        &self.watch_log[n.min(self.watch_log.len())..]
    }

    /// Remember a hashlock preimage; returns its hash.
    pub fn add_preimage(&mut self, preimage: [u8; 32]) -> Result<[u8; 32], WalletError> {
        let secrets = self.secrets.as_mut().ok_or(WalletError::Locked)?;
        let h = hashlock(&preimage);
        secrets.preimages.insert(h, preimage);
        self.preimage_hashes.insert(h);
        Ok(h)
    }

    /// The next block's height and median-time-past, which its timelocks
    /// are checked against.
    pub fn next_block(chain: &Chain) -> (u32, u64) {
        (chain.height() + 1, chain.median_time_past(&chain.tip()))
    }

    /// Every unspent output of a tracked policy, with what each clause
    /// still needs.
    pub fn policy_coins(&self, chain: &Chain) -> Result<Vec<PolicyCoin>, WalletError> {
        let addrs = self.policy_addresses();
        let maturity = chain.params().coinbase_maturity;
        let mut v: Vec<PolicyCoin> = chain
            .utxos_for(&addrs)?
            .iter()
            .map(|(op, u)| self.policy_coin(op, u, maturity))
            .collect();
        v.sort_by_key(|c| c.outpoint);
        Ok(v)
    }

    /// The status of one tracked policy output.
    fn policy_coin(&self, op: &OutPoint, u: &crate::chain::UtxoEntry, maturity: u32) -> PolicyCoin {
        let policy = &self.descriptors[&u.output.address].policy;
        let clauses = policy
            .clauses
            .iter()
            .map(|clause| {
                let mut st = ClauseStatus {
                    signatures_missing: 0,
                    preimages_missing: 0,
                    min_height: if u.coinbase {
                        u.height.saturating_add(maturity)
                    } else {
                        0
                    },
                    min_time: 0,
                };
                for c in &clause.0 {
                    match c {
                        Condition::Keys { k, keys } => {
                            let held = keys
                                .iter()
                                .filter(|pk| self.by_key.contains_key(pk))
                                .count();
                            st.signatures_missing += (*k as usize).saturating_sub(held);
                        }
                        Condition::AfterHeight(h) => st.min_height = st.min_height.max(*h),
                        Condition::AfterTime(t) => st.min_time = st.min_time.max(*t),
                        Condition::OlderBlocks(n) => {
                            st.min_height = st.min_height.max(u.height.saturating_add(*n))
                        }
                        Condition::HashLock(h) => {
                            if !self.preimage_hashes.contains(h) {
                                st.preimages_missing += 1;
                            }
                        }
                    }
                }
                st
            })
            .collect();
        PolicyCoin {
            outpoint: *op,
            output: u.output.clone(),
            height: u.height,
            clauses,
        }
    }

    /// Tracked policy outputs by what spending them needs, at the next
    /// block.
    /// Nothing counts as reserved here: see
    /// [`Self::policy_balance_excluding`].
    pub fn policy_balance(&self, chain: &Chain) -> Result<PolicyBalance, WalletError> {
        self.policy_balance_excluding(chain, &|_| false)
    }

    /// [`Self::policy_balance`], counting as `reserved` the outputs
    /// `pending` says a pooled transaction already spends.
    pub fn policy_balance_excluding(
        &self,
        chain: &Chain,
        pending: &dyn Fn(&OutPoint) -> bool,
    ) -> Result<PolicyBalance, WalletError> {
        let mut b = PolicyBalance::default();
        if self.descriptors.is_empty() {
            return Ok(b);
        }
        let (h, t) = Self::next_block(chain);
        for c in self.policy_coins(chain)? {
            b.add(&c, h, t, pending(&c.outpoint));
        }
        Ok(b)
    }

    /// [`Self::balances`] and [`Self::policy_balance_excluding`] together,
    /// from one pass over the UTXO set (the work `getwalletinfo` needs).
    pub fn wallet_balances(
        &self,
        chain: &Chain,
        pending: &dyn Fn(&OutPoint) -> bool,
    ) -> Result<(Balances, PolicyBalance), WalletError> {
        if self.descriptors.is_empty() {
            return Ok((self.balances(chain, pending)?, PolicyBalance::default()));
        }
        let mut addrs = self.addresses();
        addrs.extend(self.descriptors.keys().copied());
        let next = chain.height() + 1;
        let maturity = chain.params().coinbase_maturity;
        let (h, t) = Self::next_block(chain);
        let (mut b, mut pb) = (Balances::default(), PolicyBalance::default());
        for (op, u) in &chain.utxos_for(&addrs)? {
            if self.descriptors.contains_key(&u.output.address) {
                pb.add(&self.policy_coin(op, u, maturity), h, t, pending(op));
                continue;
            }
            b.add(u, next, maturity, pending(op));
        }
        Ok((b, pb))
    }

    /// Start spending tracked policy outputs, each `(outpoint, clause
    /// index)`, to `outputs`. Sign with [`Self::sign_partial`] and pass the
    /// result ([`PartialTx::to_bytes`]) to co-signers. Refused if, with
    /// every signature at its longest, it wouldn't fit a block or would pay
    /// less than the node asks: who will sign with a one-time leaf isn't
    /// known yet.
    pub fn start_policy_spend(
        &self,
        chain: &Chain,
        inputs: &[(OutPoint, usize)],
        outputs: Vec<TxOut>,
    ) -> Result<PartialTx, WalletError> {
        let ptx = self.lay_out_policy_spend(chain, inputs, outputs)?;
        let room = Room::of(chain.params());
        fits_signatures(room.signatures, ptx.final_signature_count())?;
        self.fits_partial(room, &ptx, ptx.max_final_size())?;
        Ok(ptx)
    }

    /// A partial transaction of (at most) `bytes`, once finished, fits a
    /// block template and pays what the node asks.
    fn fits_partial(&self, room: Room, ptx: &PartialTx, bytes: usize) -> Result<(), WalletError> {
        fits_template(room.bytes, bytes, ptx.inputs().len())?;
        let required = self.relay_fee(room, bytes, ptx.final_signature_count());
        Fee::Exactly(ptx.fee()).given(required)?;
        Ok(())
    }

    /// [`Self::start_policy_spend`], whatever its size and fee.
    fn lay_out_policy_spend(
        &self,
        chain: &Chain,
        inputs: &[(OutPoint, usize)],
        outputs: Vec<TxOut>,
    ) -> Result<PartialTx, WalletError> {
        let mut spends = vec![];
        let mut total: Amount = 0;
        for &(op, i) in inputs {
            let u = chain
                .try_utxo(&op)?
                .ok_or(WalletError::UnknownPolicyOutput(op))?;
            let policy = self
                .policy(&u.output.address)
                .ok_or(WalletError::UnknownPolicyOutput(op))?;
            let clause = policy.clauses.get(i).ok_or(WalletError::NoSuchClause)?;
            total = total
                .checked_add(u.output.value)
                .ok_or(WalletError::Partial(PartialError::Amounts))?;
            spends.push((u.output.clone(), clause.clone(), policy.path(i)));
        }
        let needed = outputs
            .iter()
            .try_fold(0u64, |acc, o| acc.checked_add(o.value))
            .ok_or(WalletError::Partial(PartialError::Amounts))?;
        if needed > total {
            return Err(WalletError::InsufficientFunds {
                available: total,
                needed,
            });
        }
        let tx = Transaction {
            version: 1,
            claim: None,
            inputs: inputs
                .iter()
                .map(|&(prev, _)| TxIn {
                    prev,
                    witness: Witness::Key {
                        public_key: self.pubs[&0].clone(),
                        signature: vec![],
                    },
                })
                .collect(),
            outputs,
            lock_time: 0,
        };
        PartialTx::new(*chain.chain_id(), tx, spends).map_err(WalletError::Partial)
    }

    /// Refuse a partial transaction for another chain, or with an input
    /// that isn't the chain's unspent output it names.
    fn check_partial(&self, chain: &Chain, ptx: &PartialTx) -> Result<(), WalletError> {
        if ptx.chain_id() != chain.chain_id() {
            return Err(WalletError::WrongChain);
        }
        for (i, p) in ptx.inputs().iter().enumerate() {
            let prev = ptx.tx().inputs[i].prev;
            if chain.try_utxo(&prev)?.map(|u| u.output).as_ref() != Some(&p.spent) {
                return Err(WalletError::SpentMismatch(prev));
            }
        }
        Ok(())
    }

    /// Add this wallet's signatures to the inputs of `ptx` spending
    /// policies it tracks (others are left alone), stopping at each key
    /// condition's threshold, so no one-time leaf is spent on a signature
    /// finalize wouldn't use. Each input must spend the chain's unspent
    /// output it names, whose value and address the caller should show
    /// before signing. Never adds a preimage: see
    /// [`Self::release_preimages`]. Returns how many signatures were added.
    pub fn sign_partial(&self, chain: &Chain, ptx: &mut PartialTx) -> Result<usize, WalletError> {
        let cursors = self.signing_cursors();
        let draft = self.prepare_partial(chain, ptx.clone(), cursors.as_ref())?;
        let (signed, added) = self.sign_partial_draft(draft)?;
        *ptx = signed;
        Ok(added)
    }

    /// The part of [`Self::sign_partial`] that needs the chain: check
    /// `ptx` against it (every input an unspent output, the right chain, no
    /// more signatures than a block may carry) and copy what signing needs.
    /// A caller holding the chain lock releases it before
    /// [`Self::sign_partial_draft`].
    pub(crate) fn prepare_partial(
        &self,
        chain: &Chain,
        ptx: PartialTx,
        cursors: Option<&SigningCursors>,
    ) -> Result<PartialDraft, WalletError> {
        self.secrets()?;
        self.check_partial(chain, &ptx)?;
        // Before any signature (or one-time leaf), whoever started it: no
        // more signatures than a block may carry. The byte bound alone
        // doesn't imply it (one-time signatures already present count at
        // their short length).
        fits_signatures(
            chain.params().max_block_signatures,
            ptx.final_signature_count(),
        )?;
        let own = self.own_signatures(&ptx);
        let snapshot = self.snapshot(chain, own.iter().map(|(_, idx)| *idx), cursors)?;
        Ok(PartialDraft { ptx, snapshot })
    }

    /// The signatures this wallet adds to `ptx`, each by (input, condition,
    /// key) index with its key: for the inputs spending policies it tracks,
    /// its keys in order, stopping at each condition's threshold.
    fn own_signatures(&self, ptx: &PartialTx) -> Vec<((usize, u8, u8), u32)> {
        let mut own = vec![];
        for (i, p) in ptx.inputs().iter().enumerate() {
            if !self.descriptors.contains_key(&p.spent.address) {
                continue;
            }
            for (c, cond) in p.clause.0.iter().enumerate() {
                let Condition::Keys { k, keys } = cond else {
                    continue;
                };
                let present = |j: usize| p.signatures.contains_key(&(c as u8, j as u8));
                let have = (0..keys.len()).filter(|j| present(*j)).count();
                own.extend(
                    keys.iter()
                        .enumerate()
                        .filter(|(j, _)| !present(*j))
                        .filter_map(|(j, pk)| Some(((i, c as u8, j as u8), *self.by_key.get(pk)?)))
                        .take((*k as usize).saturating_sub(have)),
                );
            }
        }
        own
    }

    /// Sign a [`PartialDraft`] without the chain: the transaction it
    /// checked, by the wallet that checked it. Refused, before anything is
    /// signed, if the finished spend might not fit a block or might pay
    /// less than the node asks, with this wallet's signatures as they will
    /// be and those still missing at their longest. Returns the transaction
    /// and how many signatures were added.
    pub(crate) fn sign_partial_draft(
        &self,
        draft: PartialDraft,
    ) -> Result<(PartialTx, usize), WalletError> {
        self.secrets()?;
        let PartialDraft {
            mut ptx,
            snapshot: snap,
        } = draft;
        if snap.wallet != self.id() || ptx.chain_id() != &snap.chain_id {
            return Err(WalletError::DraftMismatch);
        }
        let own = self.own_signatures(&ptx);
        let slots: Vec<(u32, crate::hash::Hash512)> = own
            .iter()
            .map(|((i, _, _), idx)| (*idx, ptx.message(*i).expect("an input")))
            .collect();
        let signatures = self.sign_all(&snap, &slots, &|lens| {
            let at = own.iter().map(|(at, _)| *at);
            let adding = at.zip(lens.iter().copied()).collect();
            self.fits_partial(snap.room, &ptx, ptx.max_final_size_with(&adding))
        })?;
        for (((i, c, k), _), sig) in own.iter().zip(signatures) {
            ptx.add_signature(*i, *c, *k, sig)
                .map_err(WalletError::Partial)?;
        }
        Ok((ptx, own.len()))
    }

    /// Reveal the preimages this wallet knows for input `input`'s
    /// hashlocks, which must spend a policy it tracks. Signing never
    /// releases a secret: a preimage added here travels with `ptx` to
    /// whoever receives it, broadcast or not, so in a swap release it only
    /// when the spend should happen. Returns how many were added.
    pub fn release_preimages(
        &self,
        chain: &Chain,
        ptx: &mut PartialTx,
        input: usize,
    ) -> Result<usize, WalletError> {
        self.check_partial(chain, ptx)?;
        let p = ptx
            .inputs()
            .get(input)
            .ok_or(WalletError::Partial(PartialError::Malformed))?;
        if !self.descriptors.contains_key(&p.spent.address) {
            return Err(WalletError::UnknownPolicyOutput(
                ptx.tx().inputs[input].prev,
            ));
        }
        let mut found = vec![];
        for (c, cond) in p.clause.0.iter().enumerate() {
            if let Condition::HashLock(h) = cond
                && !p.preimages.contains_key(&(c as u8))
                && let Some(pre) = self.secrets()?.preimages.get(h)
            {
                found.push((c as u8, pre.to_vec()));
            }
        }
        let n = found.len();
        for (c, pre) in found {
            ptx.add_preimage(input, c, pre)
                .map_err(WalletError::Partial)?;
        }
        Ok(n)
    }

    /// The hashlock preimages the wallet knows, for their own backup: a
    /// descriptor holds only their hashes, and the seed doesn't derive
    /// them.
    pub fn preimages(&self) -> Result<Vec<[u8; 32]>, WalletError> {
        let mut v: Vec<[u8; 32]> = self.secrets()?.preimages.values().copied().collect();
        v.sort();
        Ok(v)
    }

    /// Spend a tracked policy output alone, to `to` less `fee`, with the
    /// cheapest clause the wallet can satisfy at the next block.
    pub fn sweep_policy(
        &self,
        chain: &Chain,
        outpoint: OutPoint,
        to: Address,
        fee: Amount,
    ) -> Result<Transaction, WalletError> {
        self.sweep_policy_with_fee(chain, outpoint, to, Fee::Exactly(fee))
    }

    /// [`Self::sweep_policy`], with a fee that may follow what the node
    /// asks ([`Self::set_relay_rate`]).
    pub fn sweep_policy_with_fee(
        &self,
        chain: &Chain,
        outpoint: OutPoint,
        to: Address,
        fee: Fee,
    ) -> Result<Transaction, WalletError> {
        self.settle(
            &mut |cursors| self.draft_sweep(chain, outpoint, to, fee, cursors),
            &|draft| self.finish_sweep(draft),
        )
    }

    /// The part of [`Self::sweep_policy_with_fee`] that needs the chain:
    /// choose the clause, lay the spend out with its preimages (the
    /// wallet's own spend, which it finalizes itself), settle its fee, and
    /// copy what signing needs. A caller holding the chain lock releases it
    /// before [`Self::finish_sweep`].
    pub(crate) fn draft_sweep(
        &self,
        chain: &Chain,
        outpoint: OutPoint,
        to: Address,
        fee: Fee,
        cursors: Option<&SigningCursors>,
    ) -> Result<PartialDraft, WalletError> {
        let coin = self
            .policy_coins(chain)?
            .into_iter()
            .find(|c| c.outpoint == outpoint)
            .ok_or(WalletError::UnknownPolicyOutput(outpoint))?;
        let (h, t) = Self::next_block(chain);
        let clause = coin
            .best_ready(&self.descriptors[&coin.output.address].policy, h, t)
            .ok_or(WalletError::NotSpendableAlone(outpoint))?;
        let spend = |value| {
            let outputs = vec![TxOut { value, address: to }];
            let mut ptx = self.lay_out_policy_spend(chain, &[(outpoint, clause)], outputs)?;
            self.release_preimages(chain, &mut ptx, 0)?;
            Ok::<_, WalletError>(ptx)
        };
        // It is as large whatever it pays, so size it before settling that.
        let ptx = spend(coin.output.value)?;
        let mut snap = self.empty_snapshot(chain)?;
        let mut adding = BTreeMap::new();
        for (at, idx) in self.own_signatures(&ptx) {
            adding.insert(at, self.expect_signature(&mut snap, chain, idx, cursors)?);
        }
        let bytes = ptx.max_final_size_with(&adding);
        let required = self.relay_fee(snap.room, bytes, ptx.final_signature_count());
        let fee = fee.given(required)?;
        let value = coin
            .output
            .value
            .checked_sub(fee)
            .ok_or(WalletError::InsufficientFunds {
                available: coin.output.value,
                needed: fee,
            })?;
        self.prepare_partial(chain, spend(value)?, cursors)
    }

    /// Sign and finalize a sweep from [`Self::draft_sweep`], without the
    /// chain.
    pub(crate) fn finish_sweep(&self, draft: PartialDraft) -> Result<Transaction, WalletError> {
        let (ptx, _) = self.sign_partial_draft(draft)?;
        ptx.finalize().map_err(WalletError::Partial)
    }

    /// Draft a transaction, then sign it. `draft` is given the signing
    /// state's cursors, read before it takes the chain, and lets the chain
    /// go again before `sign` runs.
    ///
    /// Another signer sharing the signing state can take a one-time leaf
    /// in between that the fee counted on. Signing then refuses, with
    /// nothing reserved, and it is drafted again. The last draft counts on
    /// no leaves and uses none, so nothing can be taken from it.
    pub(crate) fn settle<D>(
        &self,
        draft: &mut dyn FnMut(Option<&SigningCursors>) -> Result<D, WalletError>,
        sign: &dyn Fn(D) -> Result<Transaction, WalletError>,
    ) -> Result<Transaction, WalletError> {
        for _ in 1..DRAFT_TRIES {
            let cursors = self.signing_cursors();
            match sign(draft(cursors.as_ref())?) {
                Err(WalletError::BelowRelayFee { .. }) => {}
                r => return r,
            }
        }
        sign(draft(None)?)
    }

    /// Each stateful key's next unreserved leaf, from one read of the
    /// signing state, taken *before* the chain lock (a read waits for the
    /// state's file lock and decodes the file). `None` without signing
    /// state or if it can't be read: stateful keys then sign with their
    /// fallback. A cursor may be stale by the time of signing (another
    /// instance reserved meanwhile); the snapshot built on it then simply
    /// doesn't cover the leaf reserved, which is never signed with.
    pub(crate) fn signing_cursors(&self) -> Option<SigningCursors> {
        self.signing_state.as_ref()?.next_leaves().ok()
    }

    /// Copy what signing with keys `idxs` needs from `chain` (see
    /// [`ChainSnapshot`]); a key listed n times may sign n times. Cheap
    /// enough to run under the chain lock, and it never touches the signing
    /// state: `cursors` ([`Self::signing_cursors`]) were read before. With
    /// none, no leaf is read (stateful keys sign with their fallback);
    /// otherwise each stateful key reads from its cursor until it has found
    /// as many unrecorded leaves as it could use, usually one lookup per
    /// signature.
    pub(crate) fn snapshot(
        &self,
        chain: &Chain,
        idxs: impl IntoIterator<Item = u32>,
        cursors: Option<&SigningCursors>,
    ) -> Result<ChainSnapshot, WalletError> {
        let mut snap = self.empty_snapshot(chain)?;
        for idx in idxs {
            self.expect_signature(&mut snap, chain, idx, cursors)?;
        }
        Ok(snap)
    }

    /// A [`ChainSnapshot`] that covers no leaf yet.
    fn empty_snapshot(&self, chain: &Chain) -> Result<ChainSnapshot, WalletError> {
        self.secrets()?;
        Ok(ChainSnapshot {
            wallet: self.id(),
            chain_id: *chain.chain_id(),
            room: Room::of(chain.params()),
            windows: HashMap::new(),
            used: HashSet::new(),
            hook: None,
            hooked: std::cell::Cell::new(false),
        })
    }

    /// How long one more signature with key `idx` will be: a one-time one
    /// if, after those already asked about, the key has another leaf that
    /// neither the signing state (as of `cursors`) nor the chain records;
    /// otherwise its scheme's longest. `snap` then covers that leaf.
    fn expect_signature(
        &self,
        snap: &mut ChainSnapshot,
        chain: &Chain,
        idx: u32,
        cursors: Option<&SigningCursors>,
    ) -> Result<usize, WalletError> {
        let scheme = self.pubs[&idx].scheme;
        if let Some(cursors) = cursors
            && let Some(key) = self.secrets()?.keys.get(&idx)
            && let Some(id) = key.public_key().one_time_key_id()
        {
            let from = cursors.get(&id).copied().unwrap_or(0);
            let (_, to) = snap.windows.entry(id).or_insert((from, from));
            while *to < key.one_time_keys() {
                let leaf = *to;
                *to += 1;
                if !chain.is_leaf_used(key.public_key(), leaf) {
                    return Ok(one_time_len(scheme));
                }
                snap.used.insert((id, leaf));
            }
        }
        Ok(scheme.signature_len())
    }

    /// Sign `slots`, each a key and the message it signs, in order, if
    /// `check` accepts the lengths of the signatures. It is asked before
    /// anything is reserved or signed.
    ///
    /// First it is given the longest they can be, every hybrid key at its
    /// fallback. If that passes, each signature takes a one-time leaf as it
    /// is made, if its key has one left. If not, the leaves are planned for
    /// all of them under one hold of the signing state (a key's first
    /// signatures take what it has left) and reserved only if `check`
    /// accepts the lengths that gives. A planned leaf then signs or the
    /// whole fails: the longer signature isn't what was checked.
    fn sign_all(
        &self,
        snap: &ChainSnapshot,
        slots: &[(u32, crate::hash::Hash512)],
        check: &dyn Fn(&[usize]) -> Result<(), WalletError>,
    ) -> Result<Vec<Vec<u8>>, WalletError> {
        let secrets = self.secrets()?;
        let keys = slots
            .iter()
            .map(|(idx, _)| secrets.keys.get(idx).ok_or(WalletError::DraftMismatch))
            .collect::<Result<Vec<&KeyPair>, _>>()?;
        let scheme = |key: &KeyPair| key.public_key().scheme;
        let longest: Vec<usize> = keys.iter().map(|k| scheme(k).signature_len()).collect();
        let Err(mut refused) = check(&longest) else {
            return slots
                .iter()
                .map(|(idx, msg)| self.sign_with(snap, *idx, msg.as_bytes()))
                .collect();
        };
        // Per stateful key: its tree's size, and how many leaves it could use.
        let ids: Vec<Option<crate::hash::Hash512>> = keys
            .iter()
            .map(|k| k.public_key().one_time_key_id())
            .collect();
        let mut wants: Vec<(crate::hash::Hash512, u32, usize)> = vec![];
        for (key, id) in keys.iter().zip(&ids) {
            if let Some(id) = id {
                match wants.iter_mut().find(|(k, _, _)| k == id) {
                    Some(w) => w.2 += 1,
                    None => wants.push((*id, key.one_time_keys(), 1)),
                }
            }
        }
        let state = match &self.signing_state {
            Some(state) if !wants.is_empty() => state,
            _ => return Err(refused),
        };
        // The leaf each signature takes from a plan, if there is one for it.
        let leaves = |plan: &LeafPlan| -> Vec<Option<u32>> {
            let mut taken: BTreeMap<crate::hash::Hash512, usize> = BTreeMap::new();
            ids.iter()
                .map(|id| {
                    let id = id.as_ref()?;
                    let n = taken.entry(*id).or_default();
                    *n += 1;
                    plan.get(id)?.get(*n - 1).copied()
                })
                .collect()
        };
        let plan = state
            // Only leaves known to be unrecorded: one outside what the
            // snapshot read counts as used (skipped, never signed with).
            .reserve_plan(
                &wants,
                &|id, leaf| snap.leaf(id, leaf) != LeafStatus::Unused,
                &mut |plan| {
                    let lens: Vec<usize> = leaves(plan)
                        .iter()
                        .zip(&keys)
                        .map(|(leaf, key)| match leaf {
                            Some(_) => one_time_len(scheme(key)),
                            None => scheme(key).signature_len(),
                        })
                        .collect();
                    check(&lens).map_err(|e| refused = e).is_ok()
                },
            )
            .map_err(|_| WalletError::SigningState)?;
        let Some(plan) = plan else {
            return Err(refused);
        };
        leaves(&plan)
            .into_iter()
            .zip(keys.iter().zip(slots))
            .map(|(leaf, (key, (_, msg)))| {
                snap.before_signature();
                match leaf {
                    Some(leaf) => key
                        .sign_one_time(leaf, msg.as_bytes())
                        .ok_or(WalletError::SigningState),
                    None => Ok(key.sign(msg.as_bytes())),
                }
            })
            .collect()
    }

    /// Sign `msg` with key `idx`: with a freshly reserved one-time leaf
    /// when the key is stateful and the wallet has signing state, else
    /// statelessly.
    fn sign_with(
        &self,
        snap: &ChainSnapshot,
        idx: u32,
        msg: &[u8],
    ) -> Result<Vec<u8>, WalletError> {
        let key = self
            .secrets()?
            .keys
            .get(&idx)
            .ok_or(WalletError::DraftMismatch)?;
        let leaf = self.reserve_leaf(snap, idx);
        snap.before_signature();
        Ok(leaf
            .and_then(|q| key.sign_one_time(q, msg))
            .unwrap_or_else(|| key.sign(msg)))
    }

    /// Let stateful keys sign with one-time leaves, each reserved in
    /// `state` before its signature exists (`signing_state`). Refused, and
    /// the wallet keeps signing with its stateless fallback, unless the
    /// state is this wallet's own (and, as `SigningState::open` checks,
    /// its live copy). Without state, as after any seed-only restore,
    /// stateful keys sign with their fallback: the chain can't say which
    /// leaves this wallet released (abandoned payments, spends a reorg
    /// removed), so only its own live state makes a leaf safe to use.
    pub fn attach_signing_state(&mut self, state: SigningState) -> std::io::Result<()> {
        if state.wallet_id()? != self.id() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "signing state belongs to another wallet",
            ));
        }
        self.signing_state = Some(state);
        Ok(())
    }

    /// Sign statelessly from now on.
    pub fn detach_signing_state(&mut self) {
        self.signing_state = None;
    }

    /// A one-time leaf of key `idx`, durably reserved so that it is never
    /// offered again, and not one the chain records. `None` (sign with the
    /// fallback) without signing state, if the state can't be read or
    /// written, once the tree is exhausted, or for a stateless key.
    fn reserve_leaf(&self, snap: &ChainSnapshot, idx: u32) -> Option<u32> {
        let state = self.signing_state.as_ref()?;
        let key = self.secrets.as_ref()?.keys.get(&idx)?;
        let id = key.public_key().one_time_key_id()?;
        if !snap.windows.contains_key(&id) {
            return None; // no leaves were read: the fallback
        }
        loop {
            let leaf = state.reserve(&id, key.one_time_keys()).ok()??;
            match snap.leaf(&id, leaf) {
                LeafStatus::Unused => return Some(leaf),
                LeafStatus::Used => continue, // the chain has it: skip it
                // Beyond what was read (another instance reserved
                // meanwhile): the leaf stays consumed, unused.
                LeafStatus::Unknown => return None,
            }
        }
    }

    /// Derive receiving keys until `gap` consecutive indices hold no
    /// funds by `funded`, as a restored wallet must (moving the issuance
    /// cursor past funded ones only, so the lookahead stays unissued): the seed alone doesn't
    /// say how many addresses were handed out. At least `keys` keys are
    /// derived regardless. Repeatable: keys the wallet has aren't derived
    /// again, so after more of the chain arrives it continues from where
    /// funds now appear (a rescan). `funded` is usually a
    /// lookup the chain answers without a pass ([`Chain::is_funded`]),
    /// taking its lock for each lookup but never while keys derive. Returns
    /// how many keys the wallet has.
    pub fn discover(
        &mut self,
        funded: &dyn Fn(&Address) -> bool,
        gap: u32,
        keys: u32,
    ) -> Result<u32, WalletError> {
        let mut scan = Scan::default();
        self.discover_from(&mut scan, funded, gap, keys, &mut vec![])?;
        Ok(self.pubs.len() as u32)
    }

    /// Carry a discovery scan on from `scan`: look at each index in turn,
    /// deriving keys up to `gap` past the last funded one (and at least
    /// `keys`), and every key already derived in the contiguous prefix
    /// beyond that too, so a funded key the wallet already has moves the
    /// issuance cursor and the lookahead whatever the gap. Keys it derives
    /// are added to `fresh`.
    fn discover_from(
        &mut self,
        scan: &mut Scan,
        funded: &dyn Fn(&Address) -> bool,
        gap: u32,
        keys: u32,
        fresh: &mut Vec<u32>,
    ) -> Result<(), WalletError> {
        loop {
            let end = match scan.last_used {
                Some(u) => u.saturating_add(gap),
                None => gap.saturating_sub(1),
            }
            .max(keys.saturating_sub(1));
            let have = self.pubs.contains_key(&scan.index);
            if scan.index > end && !have {
                return Ok(());
            }
            if !have {
                self.derive(scan.index)?;
                fresh.push(scan.index);
            }
            if funded(&self.pubs[&scan.index].address()) {
                scan.last_used = Some(scan.last_used.map_or(scan.index, |u| u.max(scan.index)));
                self.issued(scan.index);
            }
            match scan.index.checked_add(1) {
                Some(i) => scan.index = i,
                None => return Ok(()),
            }
        }
    }

    /// [`Self::discover`] with every gap decision made against one coherent
    /// view of the chain. Keys derive with no chain access. `view` answers,
    /// under one lock, which of the addresses it is given may hold outputs,
    /// and at which tip: given the tip of its last answer, it answers for
    /// just the newly derived keys if the chain is still there, and `None`
    /// if it has moved, when it is asked again for every derived key. So on
    /// a still chain each address is asked about once, and the answers all
    /// hold at one tip. Discovery carries on from the lowest key a new
    /// answer shows funded (from the start, if a new tip changed any), and
    /// stops once an answer changes nothing: the gap it stops at then holds
    /// against a single state of the chain, even if blocks arrived
    /// meanwhile. A key taken as used by an older answer only keeps the
    /// issuance cursor past it. Returns how many keys the wallet has.
    pub fn discover_coherent(
        &mut self,
        view: &mut ViewFn<'_>,
        gap: u32,
        keys: u32,
    ) -> Result<u32, WalletError> {
        let mut seen: HashSet<Address> = HashSet::new();
        let mut tip: Option<crate::hash::Hash512> = None;
        let mut scan = Scan::default();
        loop {
            let mut fresh = vec![];
            self.discover_from(&mut scan, &|a| seen.contains(a), gap, keys, &mut fresh)?;
            let new: Vec<Address> = fresh.iter().map(|i| self.pubs[i].address()).collect();
            let answer = match tip.as_ref() {
                Some(t) => view(Some(t), &new)?,
                None => None,
            };
            match answer {
                // Same tip: only the new keys were asked about.
                Some(v) => {
                    tip = Some(v.tip);
                    let lowest = v.funded.iter().filter_map(|a| self.by_address.get(a)).min();
                    match lowest {
                        None => return Ok(self.pubs.len() as u32),
                        Some(&i) => scan.index = scan.index.min(i),
                    }
                    seen.extend(v.funded);
                }
                // First answer, or the chain moved: every key, afresh.
                None => {
                    let all: Vec<Address> = self.pubs.values().map(|k| k.address()).collect();
                    let v = view(None, &all)?.ok_or_else(|| {
                        WalletError::ChainRead("a view without a tip didn't answer".into())
                    })?;
                    tip = Some(v.tip);
                    if v.funded == seen {
                        return Ok(self.pubs.len() as u32);
                    }
                    seen = v.funded;
                    scan = Scan::default();
                }
            }
        }
    }

    pub fn primary_address(&self) -> Address {
        self.pubs[&0].address()
    }

    /// The public key behind one of the wallet's addresses.
    pub fn public_key(&self, addr: &Address) -> Option<&PublicKey> {
        self.by_address.get(addr).map(|i| &self.pubs[i])
    }

    pub fn addresses(&self) -> HashSet<Address> {
        self.by_address.keys().copied().collect()
    }

    /// Spendable outputs at the next block height (mature only).
    pub fn spendable(&self, chain: &Chain) -> Result<Vec<(OutPoint, TxOut)>, WalletError> {
        let addrs = self.addresses();
        let next = chain.height() + 1;
        let maturity = chain.params().coinbase_maturity;
        let mut v: Vec<_> = chain
            .utxos_for(&addrs)?
            .into_iter()
            .filter(|(_, u)| !u.coinbase || next - u.height >= maturity)
            .map(|(op, u)| (op, u.output))
            .collect();
        v.sort_by_key(|(op, _)| *op);
        Ok(v)
    }

    pub fn balance(&self, chain: &Chain) -> Result<Amount, WalletError> {
        let addrs = self.addresses();
        Ok(chain
            .utxos_for(&addrs)?
            .iter()
            .map(|(_, u)| u.output.value)
            .sum())
    }

    /// The confirmed balance split by what can be spent in the next block:
    /// `spendable` (mature and not already spent by a pending transaction,
    /// `pending` saying which are), `immature` (coinbases not yet mature
    /// at the next height) and `reserved` (mature, spent by a pending
    /// transaction). They add up to `confirmed`, which is [`Self::balance`].
    pub fn balances(
        &self,
        chain: &Chain,
        pending: &dyn Fn(&OutPoint) -> bool,
    ) -> Result<Balances, WalletError> {
        let addrs = self.addresses();
        let next = chain.height() + 1;
        let maturity = chain.params().coinbase_maturity;
        let mut b = Balances::default();
        for (op, u) in &chain.utxos_for(&addrs)? {
            b.add(u, next, maturity, pending(op));
        }
        Ok(b)
    }

    /// Build and sign a payment, with this fee. Change returns to the
    /// primary address.
    pub fn pay(
        &self,
        chain: &Chain,
        to: Address,
        amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, WalletError> {
        self.pay_excluding(chain, &|_| false, to, amount, fee)
    }

    /// [`Self::pay`], never selecting an output `pending` says is already
    /// spent (by a pooled transaction): a second payment before the first
    /// confirms uses other coins, rather than signing (and spending
    /// one-time leaves on) a conflict.
    pub fn pay_excluding(
        &self,
        chain: &Chain,
        pending: &dyn Fn(&OutPoint) -> bool,
        to: Address,
        amount: Amount,
        fee: Amount,
    ) -> Result<Transaction, WalletError> {
        self.pay_with_fee(chain, pending, to, amount, Fee::Exactly(fee))
    }

    /// [`Self::pay_excluding`], with a fee that may follow what the node
    /// asks ([`Self::set_relay_rate`]).
    pub fn pay_with_fee(
        &self,
        chain: &Chain,
        pending: &dyn Fn(&OutPoint) -> bool,
        to: Address,
        amount: Amount,
        fee: Fee,
    ) -> Result<Transaction, WalletError> {
        self.settle(
            &mut |cursors| self.draft_payment(chain, pending, to, amount, fee, cursors),
            &|draft| self.sign_payment(draft),
        )
    }

    /// The part of [`Self::pay_with_fee`] that needs the chain: settle the
    /// coins, the change and the fee together, lay the payment out with
    /// empty signatures, and copy what signing needs ([`ChainSnapshot`]).
    /// Cheap; a caller holding the chain lock releases it before
    /// [`Self::sign_payment`].
    ///
    /// A given fee below what the node asks is refused, naming the least
    /// that will do when it is given instead, if the coins allow one.
    pub(crate) fn draft_payment(
        &self,
        chain: &Chain,
        pending: &dyn Fn(&OutPoint) -> bool,
        to: Address,
        amount: Amount,
        fee: Fee,
        cursors: Option<&SigningCursors>,
    ) -> Result<PaymentDraft, WalletError> {
        self.secrets()?;
        let mut coins = self.spendable(chain)?;
        coins.retain(|(op, _)| !pending(op));
        coins.sort_by_key(|(_, o)| std::cmp::Reverse(o.value));
        let pay = TxOut {
            value: amount,
            address: to,
        };
        let lay_out =
            |fee, pass_over| self.lay_out_payment(chain, &coins, &pay, fee, pass_over, cursors);
        let (draft, required) = lay_out(fee, true)?;
        let paid = draft.fee();
        if paid as u128 >= required {
            return Ok(draft);
        }
        // Paying more can use up the change, and then the node asks for
        // less than it does here, or take more coins, and then it asks for
        // more. So settle the fee as an automatic one, but with the coins
        // that a given one takes: given as it is, it takes the same again.
        // If they can't cover it, no given fee will do, and this names what
        // the payment refused would need.
        let least = lay_out(Fee::AtLeast(paid), false);
        Err(WalletError::BelowRelayFee {
            paid,
            required: least.map_or(required, |(draft, _)| draft.fee() as u128),
        })
    }

    /// Take from `coins`, the largest first, until they cover `pay` and the
    /// fee. Returns the payment, and what the node asks for it when it is
    /// signed the way it can be now: only an automatic fee is sure to be as
    /// much.
    ///
    /// Every coin adds to an automatic fee, and so can the change. With
    /// `pass_over`, a coin worth no more than it adds is passed over (one
    /// adds nothing to a given fee). What is left, if it can't pay for a
    /// change output, goes to the fee.
    fn lay_out_payment(
        &self,
        chain: &Chain,
        coins: &[(OutPoint, TxOut)],
        pay: &TxOut,
        fee: Fee,
        pass_over: bool,
        cursors: Option<&SigningCursors>,
    ) -> Result<(PaymentDraft, u128), WalletError> {
        let (least, automatic) = match fee {
            Fee::Exactly(fee) => (fee, false),
            Fee::AtLeast(fee) => (fee, true),
        };
        let needed = pay
            .value
            .checked_add(least)
            .ok_or(WalletError::Partial(PartialError::Amounts))?;
        let available = coins.iter().map(|(_, o)| o.value).sum();
        if available < needed {
            return Err(WalletError::InsufficientFunds { available, needed });
        }
        let mut snapshot = self.empty_snapshot(chain)?;
        let room = snapshot.room;
        // The skeleton, with empty signatures: sizes are counted from it,
        // never by building signatures (a 10,000-input consolidation would
        // otherwise allocate hundreds of megabytes before being refused).
        let mut tx = Transaction {
            version: 1,
            claim: None,
            inputs: vec![],
            outputs: vec![pay.clone()],
            lock_time: 0,
        };
        // Its size with no input yet, without change and with it.
        let alone = tx.serialized_size();
        tx.outputs.push(pay.clone());
        let with_change = tx.serialized_size();
        tx.outputs.pop();
        let varint_len = |n: usize| crate::encoding::Writer::varint_len(n as u64);
        let asked = |inputs: usize, input_bytes: usize, rest: usize| {
            let bytes = rest - varint_len(0) + varint_len(inputs) + input_bytes;
            self.relay_fee(room, bytes, inputs)
        };
        let price = |inputs: usize, input_bytes: usize, rest: usize| match automatic {
            true => asked(inputs, input_bytes, rest).max(least as u128),
            false => least as u128,
        };
        let (mut total, mut bytes): (Amount, usize) = (0, 0);
        let (mut spent, mut idxs) = (vec![], vec![]);
        let mut covered = false;
        for (prev, out) in coins {
            let idx = self.by_address[&out.address];
            let input = TxIn {
                prev: *prev,
                witness: Witness::Key {
                    public_key: self.pubs[&idx].clone(),
                    signature: vec![],
                },
            };
            let length = self.expect_signature(&mut snapshot, chain, idx, cursors)?;
            let with = bytes + input.size_with(length);
            let fee = price(idxs.len() + 1, with, alone);
            let adds = match pass_over {
                true => fee - price(idxs.len(), bytes, alone),
                false => 0,
            };
            if out.value as u128 <= adds {
                continue;
            }
            total += out.value;
            bytes = with;
            tx.inputs.push(input);
            spent.push(out.clone());
            idxs.push(idx);
            if total as u128 >= pay.value as u128 + fee {
                covered = true;
                break;
            }
        }
        if !covered {
            let needed = pay.value as u128 + price(idxs.len(), bytes, alone);
            return Err(WalletError::InsufficientFunds {
                available: total,
                needed: Amount::try_from(needed).unwrap_or(Amount::MAX),
            });
        }
        let left = total - pay.value;
        let change = (left as u128).saturating_sub(price(idxs.len(), bytes, with_change)) as Amount;
        let mut rest = alone;
        if change > 0 {
            rest = with_change;
            tx.outputs.push(TxOut {
                value: change,
                address: self.primary_address(),
            });
        }
        let required = asked(idxs.len(), bytes, rest);
        let draft = PaymentDraft {
            tx,
            spent,
            idxs,
            snapshot,
        };
        Ok((draft, required))
    }

    /// Sign a [`PaymentDraft`], without the chain. Its size and what it pays
    /// are checked first, with the signatures it will have
    /// ([`Self::sign_all`]), so a payment too large for a block, or for its
    /// fee, is refused before any signature or leaf. The chain may have
    /// moved on since the draft; mempool admission checks the result
    /// against it as it is then.
    pub(crate) fn sign_payment(&self, draft: PaymentDraft) -> Result<Transaction, WalletError> {
        self.secrets()?;
        let fee = Fee::Exactly(draft.fee());
        let PaymentDraft {
            mut tx,
            spent,
            idxs,
            snapshot: snap,
        } = draft;
        // The draft's own wallet, before anything is reserved or signed:
        // the same seed, and each input's key the one this wallet would
        // sign with (a wallet restored from the seed under another scheme
        // has the same ID but other keys).
        let own = |(input, idx): (&TxIn, &u32)| {
            input.witness.key().map(|(pk, _)| pk) == self.pubs.get(idx)
        };
        if snap.wallet != self.id()
            || idxs.len() != tx.inputs.len()
            || !tx.inputs.iter().zip(&idxs).all(own)
        {
            return Err(WalletError::DraftMismatch);
        }
        // One signature per input: over the block budget, it could never be
        // mined. Refused before any leaf is planned or reserved.
        fits_signatures(snap.room.signatures, idxs.len())?;
        let txid = tx.txid();
        let slots: Vec<(u32, crate::hash::Hash512)> = idxs
            .iter()
            .zip(&spent)
            .enumerate()
            .map(|(i, (idx, out))| (*idx, Transaction::sighash_of(&txid, &snap.chain_id, i, out)))
            .collect();
        let signatures = self.sign_all(&snap, &slots, &|lens| {
            let bytes = tx.serialized_size_with(lens.iter().copied());
            fits_template(snap.room.bytes, bytes, idxs.len())?;
            fee.given(self.relay_fee(snap.room, bytes, idxs.len()))?;
            Ok(())
        })?;
        for (input, signature) in tx.inputs.iter_mut().zip(signatures) {
            *input.witness.signature_mut().expect("a key spend") = signature;
        }
        // The signed size, exactly.
        fits_template(snap.room.bytes, tx.serialized_size(), tx.inputs.len())?;
        Ok(tx)
    }
}

#[cfg(test)]
mod snapshot_tests {
    use super::*;
    use crate::params::Params;

    fn hybrid_with_state(tag: &str) -> (Wallet, std::path::PathBuf) {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "bqpcoin-snapshot-{tag}-{}",
            u64::from_le_bytes(rnd)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("state");
        let w = Wallet::generate_with_signing_state(SigScheme::LmsShake192Hybrid, &path).unwrap();
        (w, path)
    }

    /// A chain whose first block pays each of `values` to `to`, matured.
    fn paying(params: Params, to: Address, values: &[Amount]) -> Chain {
        let mut chain = Chain::new(params);
        for values in [values, &[1], &[1]] {
            let (prev, height) = (chain.tip(), chain.height() + 1);
            let coin = |&value| TxOut { value, address: to };
            let outputs = values.iter().map(coin).collect();
            let txs = vec![Transaction::coinbase(height, outputs)];
            let mut b = crate::Block {
                header: crate::BlockHeader {
                    version: 1,
                    prev,
                    merkle_root: crate::block::merkle_root(&[txs[0].wtxid()]),
                    time: 1_764_892_800 + 600 * height as u64,
                    target: chain.expected_target(&prev),
                    nonce: 0,
                },
                txs,
            };
            crate::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
            chain.submit_block(b, None).unwrap();
        }
        chain
    }

    /// Use up `id`'s leaves but `left`, as another signer might.
    fn exhaust(state: &SigningState, id: crate::hash::Hash512, left: u32) {
        let taken = 1024 - left - state.next_leaf(&id).unwrap();
        let plan = state.reserve_plan(&[(id, 1024, taken as usize)], &|_, _| false, &mut |_| true);
        assert!(plan.unwrap().is_some());
    }

    /// A draft's fee is settled on the size the payment will have, counted
    /// before there is any signature: one-time and fallback ones, with
    /// change and without, and on both sides of 253 inputs, where their
    /// count takes two more bytes.
    #[test]
    fn a_draft_is_priced_at_the_size_it_will_have() {
        const VALUE: Amount = 10_000_000;
        let (mut w, path) = hybrid_with_state("size");
        // One base unit per byte, with too many signatures in a block for
        // their share to count.
        w.set_relay_rate(1_000);
        let params = Params {
            max_block_signatures: 1_000_000,
            ..Params::regtest()
        };
        let to = Wallet::from_seed([7; 64], SigScheme::SlhDsaShake128f).primary_address();
        let mut values = vec![VALUE; 300];
        values.push(1);
        let chain = paying(params, w.primary_address(), &values);
        exhaust(&SigningState::open(&path).unwrap(), w.primary_key_id(), 251);
        let cursors = w.signing_cursors();
        let scheme = SigScheme::LmsShake192Hybrid;
        for n in [1usize, 2, 251, 252, 253, 254, 300] {
            let draft = |amount| {
                let fee = Fee::AtLeast(0);
                let draft = w.draft_payment(&chain, &|_| false, to, amount, fee, cursors.as_ref());
                let draft = draft.unwrap();
                assert_eq!(draft.tx.inputs.len(), n);
                let size = draft.tx.serialized_size_with((0..n).map(|i| match i < 251 {
                    true => one_time_len(scheme),
                    false => scheme.signature_len(),
                }));
                (draft.tx.outputs.len(), draft.fee(), size as Amount)
            };
            let all = n as Amount * VALUE;
            let (outputs, fee, size) = draft(all - VALUE + 1);
            assert_eq!((outputs, fee), (2, size), "{n} inputs, with change");
            // Without its 72 bytes of change, all there is goes out.
            assert_eq!(draft(all - (size - 72)), (1, size - 72, size - 72));
        }
    }

    /// Another signer takes a leaf that the fee counts on, after the draft.
    /// It is drafted again, and in the end without leaves, where nobody can
    /// get in between: an automatic fee then pays for the long signatures,
    /// and an explicit one is refused. No leaf is reserved that doesn't
    /// sign.
    #[test]
    fn a_fee_is_settled_again_when_its_leaves_are_taken() {
        let (mut w, path) = hybrid_with_state("race");
        w.set_relay_rate(crate::mempool::TRIAL_RELAY_RATE);
        let to = Wallet::from_seed([7; 64], SigScheme::SlhDsaShake128f).primary_address();
        let chain = paying(Params::regtest(), w.primary_address(), &[40_000; 2]);
        let id = w.primary_key_id();
        let state = SigningState::open(&path).unwrap();
        // Pay with both coins while another signer takes a leaf after each
        // of the first `losses` drafts. Returns the result, how many drafts
        // it took, and how many leaves the wallet reserved.
        let pay = |fee, losses: u32| {
            let first = state.next_leaf(&id).unwrap();
            let mut drafts = 0;
            let tx = w.settle(
                &mut |cursors| {
                    let draft = w.draft_payment(&chain, &|_| false, to, 50_000, fee, cursors)?;
                    if drafts < losses {
                        state.reserve(&id, 1024).unwrap().unwrap();
                    }
                    drafts += 1;
                    Ok(draft)
                },
                &|draft| w.sign_payment(draft),
            );
            let reserved = state.next_leaf(&id).unwrap() - first - losses.min(drafts);
            (tx, drafts, reserved)
        };
        let paid = |tx: &Transaction| {
            let lens = tx.inputs.iter().map(|i| i.witness.key().unwrap().1.len());
            let scheme = SigScheme::LmsShake192Hybrid;
            let one_time = lens.filter(|n| *n == one_time_len(scheme)).count();
            (80_000 - tx.total_output().unwrap(), one_time)
        };
        for losses in [0, 1] {
            for fee in [Fee::AtLeast(0), Fee::Exactly(4_095)] {
                let (tx, drafts, reserved) = pay(fee, losses);
                assert_eq!((drafts, reserved), (losses + 1, 2), "{fee:?}");
                assert_eq!(paid(&tx.unwrap()), (4_095, 2), "{fee:?}");
            }
        }
        let (tx, drafts, reserved) = pay(Fee::AtLeast(0), 2);
        assert_eq!((drafts, reserved), (3, 0));
        let (long, one_time) = paid(&tx.unwrap());
        assert!(long > 8_190, "two long signatures: {long}");
        assert_eq!(one_time, 0);
        let (tx, _, reserved) = pay(Fee::Exactly(4_095), 2);
        match tx {
            Err(WalletError::BelowRelayFee { paid, required }) => {
                assert_eq!((paid, required), (4_095, long as u128));
            }
            r => panic!("{r:?}"),
        }
        assert_eq!(reserved, 0);
        // A fee that covers the long signatures doesn't depend on who comes
        // first.
        let (tx, drafts, _) = pay(Fee::Exactly(long), 1);
        assert_eq!((paid(&tx.unwrap()).0, drafts), (long, 1));
    }

    /// Without signing state no leaf is read: stateful keys fall back. With
    /// it, a key reads from its next leaf just as many as it could sign
    /// with (one per listed use), not its whole tree.
    #[test]
    fn a_snapshot_reads_only_the_leaves_signing_can_use() {
        let chain = Chain::new(Params::regtest());
        let (w, path) = hybrid_with_state("reads");
        let idx = w.by_address[&w.primary_address()];
        let id = w.primary_key_id();
        let stateless = Wallet::from_seed(w.seed().unwrap(), SigScheme::LmsShake192Hybrid);
        let s = stateless
            .snapshot(&chain, [idx, idx], stateless.signing_cursors().as_ref())
            .unwrap();
        assert!(s.windows.is_empty(), "no signing state: nothing read");
        assert_eq!(s.leaf(&id, 0), LeafStatus::Unknown);
        assert_eq!(
            w.snapshot(&chain, [idx], w.signing_cursors().as_ref())
                .unwrap()
                .windows[&id],
            (0, 1)
        );
        assert_eq!(
            w.snapshot(&chain, [idx; 3], w.signing_cursors().as_ref())
                .unwrap()
                .windows[&id],
            (0, 3)
        );
        // From the state's next leaf, wherever that is.
        let state = SigningState::open(&path).unwrap();
        for _ in 0..5 {
            state.reserve(&id, 1024).unwrap();
        }
        let s = w
            .snapshot(&chain, [idx], w.signing_cursors().as_ref())
            .unwrap();
        assert_eq!(s.windows[&id], (5, 6));
        assert_eq!(s.leaf(&id, 5), LeafStatus::Unused);
        assert_eq!(s.leaf(&id, 4), LeafStatus::Unknown);
        assert_eq!(s.leaf(&id, 6), LeafStatus::Unknown);
    }

    /// The snapshot works from the cursors it is given, read before the
    /// chain lock, and never touches the signing state itself.
    #[test]
    fn a_snapshot_uses_the_cursors_read_before_it() {
        let chain = Chain::new(Params::regtest());
        let (w, _) = hybrid_with_state("cursors");
        let idx = w.by_address[&w.primary_address()];
        let id = w.primary_key_id();
        assert_eq!(w.signing_cursors(), Some(SigningCursors::new()));
        let given: SigningCursors = [(id, 7)].into_iter().collect();
        let s = w.snapshot(&chain, [idx, idx], Some(&given)).unwrap();
        assert_eq!(
            s.windows[&id],
            (7, 9),
            "from the given cursor, not the state's 0"
        );
        assert!(w.snapshot(&chain, [idx], None).unwrap().windows.is_empty());
    }

    /// A wallet restored from the same seed under another scheme has the
    /// same ID but other keys: it refuses the draft too.
    #[test]
    fn a_draft_is_refused_by_the_same_seed_under_another_scheme() {
        let chain = Chain::new(Params::regtest());
        let a = Wallet::from_seed([5; 64], SigScheme::SlhDsaShake128f);
        let b = Wallet::from_seed([5; 64], SigScheme::SlhDsaShake128s);
        assert_eq!(a.id(), b.id());
        let idx = a.by_address[&a.primary_address()];
        let draft = PaymentDraft {
            tx: Transaction {
                version: 1,
                claim: None,
                inputs: vec![TxIn {
                    prev: OutPoint {
                        txid: crate::hash::Hash512::ZERO,
                        index: 0,
                    },
                    witness: Witness::Key {
                        public_key: a.pubs[&idx].clone(),
                        signature: vec![],
                    },
                }],
                outputs: vec![],
                lock_time: 0,
            },
            spent: vec![TxOut {
                value: 2,
                address: a.primary_address(),
            }],
            idxs: vec![idx],
            snapshot: a.snapshot(&chain, [idx], None).unwrap(),
        };
        assert!(matches!(
            b.sign_payment(draft.clone()),
            Err(WalletError::DraftMismatch)
        ));
        assert!(a.sign_payment(draft).is_ok());
    }

    /// If another instance takes the leaf the snapshot read, the next one
    /// reserved is beyond what was read: it stays consumed and the
    /// signature is the fallback, never a leaf the chain wasn't asked
    /// about.
    #[test]
    fn a_leaf_beyond_the_snapshot_is_never_signed_with() {
        let chain = Chain::new(Params::regtest());
        let (w, path) = hybrid_with_state("beyond");
        let idx = w.by_address[&w.primary_address()];
        let id = w.primary_key_id();
        let snap = w
            .snapshot(&chain, [idx], w.signing_cursors().as_ref())
            .unwrap();
        assert_eq!(snap.windows[&id], (0, 1));
        let other = SigningState::open(&path).unwrap();
        assert_eq!(other.reserve(&id, 1024).unwrap(), Some(0));
        let sig = w.sign_with(&snap, idx, b"message").unwrap();
        assert_eq!(sig.len(), SigScheme::LmsShake192Hybrid.signature_len());
        assert_eq!(other.next_leaf(&id).unwrap(), 2, "leaf 1 consumed, unused");
    }

    /// A draft signs only in the wallet that made it: another wallet refuses
    /// it before reserving or signing anything.
    #[test]
    fn a_draft_signs_only_in_its_own_wallet() {
        let chain = Chain::new(Params::regtest());
        let (a, path) = hybrid_with_state("own");
        let idx = a.by_address[&a.primary_address()];
        let draft = PaymentDraft {
            tx: Transaction {
                version: 1,
                claim: None,
                inputs: vec![TxIn {
                    prev: OutPoint {
                        txid: crate::hash::Hash512::ZERO,
                        index: 0,
                    },
                    witness: Witness::Key {
                        public_key: a.pubs[&idx].clone(),
                        signature: vec![],
                    },
                }],
                outputs: vec![TxOut {
                    value: 1,
                    address: a.primary_address(),
                }],
                lock_time: 0,
            },
            spent: vec![TxOut {
                value: 2,
                address: a.primary_address(),
            }],
            idxs: vec![idx],
            snapshot: a
                .snapshot(&chain, [idx], a.signing_cursors().as_ref())
                .unwrap(),
        };
        let b = Wallet::from_seed([9; 64], SigScheme::SlhDsaShake128f);
        assert!(matches!(
            b.sign_payment(draft.clone()),
            Err(WalletError::DraftMismatch)
        ));
        let state = SigningState::open(&path).unwrap();
        assert_eq!(state.next_leaf(&a.primary_key_id()).unwrap(), 0);
        // Its own wallet signs it, with a one-time leaf.
        let tx = a.sign_payment(draft).unwrap();
        assert_eq!(
            tx.inputs[0].witness.key().unwrap().1.len(),
            SigScheme::LmsShake192Hybrid
                .one_time_signature_len()
                .unwrap()
        );
    }

    /// What the snapshot costs under the chain lock for one hybrid key:
    /// reading the whole tree (as before) against one leaf per signature.
    #[test]
    #[ignore = "a measurement: prints the times"]
    fn snapshot_cost() {
        let chain = Chain::new(Params::regtest());
        let (w, _) = hybrid_with_state("cost");
        let idx = w.by_address[&w.primary_address()];
        let pk = w.pubs[&idx].clone();
        let t = std::time::Instant::now();
        for leaf in 0..1024 {
            std::hint::black_box(chain.is_leaf_used(&pk, leaf));
        }
        let whole = t.elapsed();
        let t = std::time::Instant::now();
        let s = w
            .snapshot(&chain, [idx], w.signing_cursors().as_ref())
            .unwrap();
        let one = t.elapsed();
        std::hint::black_box(s);
        println!("one hybrid key: whole tree {whole:?}, one signature's window {one:?}");
    }
}
