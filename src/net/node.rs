//! A full node: listener, outbound connections, header-first sync, block
//! and transaction relay, and misbehaviour handling.
//!
//! Threading model (std only, no async runtime):
//! * one accept thread;
//! * per peer, a reader thread (which runs the handshake, then handles
//!   messages) and a writer thread fed by a bounded queue;
//! * one maintenance thread that pings peers, keeps the outbound
//!   connection count up (peer discovery) and saves the address book.
//!
//! Chain and mempool share one mutex (`State`), always locked briefly.
//! The two expensive operations, PoW for header batches and the
//! handshake's signatures, run without it.
//!
//! Sync runs in rounds. Ask for headers; pre-check them cheaply; verify
//! their PoW in parallel; download the blocks in batches of
//! [`MAX_BLOCK_REQUEST`]; once the queue drains, ask for headers again until
//! the peer has nothing new. Peers offering the same blocks share the work:
//! one fetches while the others stand by (see `net::download`).
//!
//! Peer discovery: see [`super::addrman`] for the address book. Peers
//! advertise their listening port in `Version`; nodes exchange samples with
//! `GetAddr`/`Addr`, rate-limited per peer; and the connection manager dials
//! book entries with their node ID pinned, at most one outbound connection
//! per network group. The book and the current outbound peers ("anchors")
//! persist in the data directory, so a restarted node reconnects to the
//! peers it trusted before rather than to whatever it hears first.

use super::addrman::{
    AddrBook, Exclusions, PeerAddr, canonical_endpoint, canonical_ip, is_fresh, netgroup,
    random_u64,
};
use super::download::{Downloads, PowChecks, STANDBY_TICK};
use super::handshake::{self, Established, HandshakeConfig, HandshakeError};
use super::inbound::{DeadlineStream, InboundSlots};
use super::message::{
    MAX_ADDR, MAX_BLOCK_REQUEST, MAX_HEADERS, MAX_INV, MAX_LOCATOR, MAX_VERSION_LEN, Message,
};
pub use super::mining::MiningStats;
use super::mining::{Change, Doing, Isolation, Meter, PeerSync, PeersNow};
use super::seeds::SeedSpec;
use super::transport::CipherState;
use crate::block::{Block, BlockHeader};
use crate::chain::{Accepted, Chain, ChainError};
use crate::crypto::{Address, KeyPair};
use crate::hash::Hash512;
use crate::mempool::{Mempool, MempoolError};
use crate::miner::NextBlock;
use crate::params::Params;
use crate::pow;
use crate::selection::{Room, Selection, SelectionEntry};
use crate::tx::Transaction;
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Chain database file inside a node's data directory.
pub const CHAIN_DB_FILE: &str = "chain.redb";
/// Node identity seed file inside a node's data directory.
pub const IDENTITY_FILE: &str = "identity.key";
/// Address book file inside a node's data directory.
pub const PEERS_FILE: &str = "peers.dat";
/// The mempool, saved at shutdown and every few minutes, and loaded (each
/// transaction checked again) at start.
pub const MEMPOOL_FILE: &str = "mempool.dat";
/// Outbound peers at last shutdown, reconnected first on start.
pub const ANCHORS_FILE: &str = "anchors.dat";

/// Load the node identity from `dir`, creating a random one on first use.
/// The file holds a 64-byte seed and is readable only by its owner.
pub fn load_or_create_identity(dir: &Path, params: &Params) -> io::Result<KeyPair> {
    std::fs::create_dir_all(dir)?;
    let path = dir.join(IDENTITY_FILE);
    let seed = match std::fs::read(&path) {
        Ok(s) if s.len() == 64 => s,
        Ok(_) => return Err(io::Error::other(format!("{} is corrupt", path.display()))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut s = vec![0u8; 64];
            getrandom::fill(&mut s).map_err(|e| io::Error::other(e.to_string()))?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
            std::io::Write::write_all(&mut opts.open(&path)?, &s)?;
            s
        }
        Err(e) => return Err(e),
    };
    Ok(KeyPair::from_seed(params.p2p_identity_scheme, &seed))
}

/// Default for [`NodeConfig::max_pending_headers`]: lower-work headers
/// buffered per peer while waiting to see whether its branch overtakes ours
/// (~1.6 MiB). A branch that hasn't claimed more work than ours within this
/// many headers is abandoned.
pub const MAX_PENDING_HEADERS: usize = 10_000;

/// Default for [`NodeConfig::feeler_interval`].
pub const FEELER_INTERVAL: Duration = Duration::from_secs(120);
/// Inbound eviction protections (see [`select_eviction`]).
const EVICT_PROTECT_NETGROUPS: usize = 4;
const EVICT_PROTECT_BLOCK_RELAYERS: usize = 4;
const EVICT_PROTECT_TX_RELAYERS: usize = 4;

/// Default for [`NodeConfig::download_window`]: block hashes queued or in
/// flight per peer. Further verified headers wait in a backlog and are moved
/// into the window as bodies arrive (requests go out 16 at a time).
pub const DOWNLOAD_WINDOW: usize = 1024;

/// Outbound queue depth per peer, in messages; the byte budget is
/// [`NodeConfig::send_budget`]. A peer that can't keep up is dropped.
const SEND_QUEUE: usize = 1024;
/// Default for [`NodeConfig::send_budget`].
pub const DEFAULT_SEND_BUDGET: usize = 64 * 1024 * 1024;
/// Default for [`NodeConfig::block_wait`].
pub const DEFAULT_BLOCK_WAIT: Duration = Duration::from_secs(10);
/// Default for [`NodeConfig::send_stall_timeout`].
pub const DEFAULT_SEND_STALL_TIMEOUT: Duration = Duration::from_secs(60);
const BAN_DURATION: Duration = Duration::from_secs(24 * 60 * 60);
const PING_INTERVAL: Duration = Duration::from_secs(60);
/// A peer silent for this long (no reply to several pings) is dropped.
const IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);
/// Addresses a peer may send in a burst, then [`ADDR_RATE_PER_SEC`].
const ADDR_BURST: f64 = MAX_ADDR as f64;
const ADDR_RATE_PER_SEC: f64 = 0.1;
/// Only small `Addr` batches with fresh entries are relayed onward…
const ADDR_RELAY_MAX_BATCH: usize = 10;
const ADDR_RELAY_FRESH_SECS: u64 = 10 * 60;
/// …and only to this many random peers.
const ADDR_RELAY_FANOUT: usize = 2;
const MAX_CONCURRENT_DIALS: usize = 2;
/// Default block-relay-only outbound connections (on top of full-relay).
pub const DEFAULT_BLOCK_RELAY: usize = 2;
const MAX_ANCHORS: usize = 2;
const DEFAULT_RELAY_WAIT: Duration = Duration::from_secs(30);
const PEERS_SAVE_INTERVAL: Duration = Duration::from_secs(10 * 60);
const MEMPOOL_SAVE_INTERVAL: Duration = Duration::from_secs(10 * 60);
const SEED_RETRY: Duration = Duration::from_secs(60);
/// Payout addresses whose mining diagnostics a node keeps.
pub const MAX_MINER_PROGRESS: usize = 16;

/// The miner's diagnostics per payout address, the least recently updated
/// dropped past [`MAX_MINER_PROGRESS`].
#[derive(Default)]
struct MinerProgress {
    /// (evaluations, last stop, update stamp).
    entries: HashMap<Address, (u64, Option<BlockHeader>, u64)>,
    stamp: u64,
}

impl MinerProgress {
    fn record(&mut self, to: Address, tried: u64, stopped_at: Option<BlockHeader>) {
        self.stamp += 1;
        let e = self.entries.entry(to).or_insert((0, None, 0));
        e.0 += tried;
        e.1 = stopped_at;
        e.2 = self.stamp;
        if self.entries.len() > MAX_MINER_PROGRESS
            && let Some(oldest) = self
                .entries
                .iter()
                .min_by_key(|(_, e)| e.2)
                .map(|(a, _)| *a)
        {
            self.entries.remove(&oldest);
        }
    }

    fn get(&self, to: &Address) -> (u64, Option<BlockHeader>) {
        self.entries
            .get(to)
            .map(|e| (e.0, e.1.clone()))
            .unwrap_or_default()
    }
}

/// Two headers that differ at most in their nonce.
fn same_but_nonce(a: &BlockHeader, b: &BlockHeader) -> bool {
    a.version == b.version
        && a.prev == b.prev
        && a.merkle_root == b.merkle_root
        && a.time == b.time
        && a.target == b.target
}

/// A local miner rebuilds its block template at least this often, to pick
/// up transactions that arrived since (and at once on a new tip).
pub const TEMPLATE_REFRESH: Duration = Duration::from_secs(30);
/// Default of [`NodeConfig::seed_fallback_delay`].
pub const SEED_FALLBACK_DELAY: Duration = Duration::from_secs(30);

/// Resolves a seed's name to its addresses (DNS by default; replaceable
/// for tests). No addresses is an answer: the name has none (any more). An
/// error is the lack of one: an ordinary node goes on with the last it had.
pub type SeedResolver = Arc<dyn Fn(&SeedSpec) -> io::Result<Vec<SocketAddr>> + Send + Sync>;

pub struct NodeConfig {
    pub params: Params,
    pub identity: KeyPair,
    pub listen: Option<SocketAddr>,
    pub max_inbound: usize,
    /// Inbound connections still shaking hands. Past this, a newcomer
    /// evicts one from the most crowded network group (see
    /// `net::inbound`), or is dropped.
    pub max_inbound_handshakes: usize,
    /// Of those, how many may be computing our signature at once. A
    /// handshake counts only while it signs, never while it waits for the
    /// peer.
    pub max_handshake_signatures: usize,
    /// How long an inbound peer has, from connecting, to send its first
    /// message with the puzzle solved. A total, not a time between bytes.
    pub handshake_first_timeout: Duration,
    /// How long a whole handshake may take, either way, an inbound peer's
    /// `Version` included. Also a total.
    pub handshake_timeout: Duration,
    /// Headers served per `GetHeaders` (at most [`MAX_HEADERS`]).
    pub headers_batch: usize,
    pub user_agent: String,
    pub verbose: bool,
    /// Where the chain database lives. `None` keeps everything in memory.
    pub data_dir: Option<PathBuf>,
    /// Outbound connections the discovery manager maintains (0 disables
    /// automatic connections; manual `connect` still works).
    pub target_outbound: usize,
    /// Bootstrap peers, dialled when the address book has nothing better.
    pub seeds: Vec<(SocketAddr, Option<Address>)>,
    /// Bootstrap peers given by name. The node resolves them, each on its
    /// own, when it needs seeds and one of these isn't connected, and again
    /// (after `seed_retry` at the soonest) while that lasts, so DNS that is
    /// down at start, or addresses that change, don't leave it isolated.
    /// Every address a name resolves to (several, or IPv6 and IPv4) is a
    /// candidate, pinned to the seed's identity; one seed is dialled through
    /// one address at a time. An answer older than `seed_retry` isn't dialled
    /// until the name has been looked up again. If that gives no answer the
    /// name keeps its last one, except on a seeds-only node.
    pub seed_names: Vec<SeedSpec>,
    /// How soon a seed address is dialled again, and a seed name resolved
    /// again (a name, no sooner than a second).
    pub seed_retry: Duration,
    /// How seed names are resolved.
    pub seed_resolver: SeedResolver,
    /// Keep this node's address out of gossip, by connecting only to the
    /// seeds above (and manual `connect`s). It accepts no connections
    /// (`listen` must be `None`), so `Version` announces no port and no
    /// peer records or passes on its address; and it never dials an address
    /// it learned (anchors, address book, feelers), since whoever it dials
    /// sees its own. It links to every seed it has a slot for, even several
    /// in one network group, and uses `target_block_relay`'s slots for
    /// full-relay links too: it has no other peers to carry transactions.
    /// While DNS is down it dials no seed given by name, since one that has
    /// moved may have left its old address to somebody else.
    pub seeds_only: bool,
    /// A node that starts knowing peers (anchors or address-book entries)
    /// leaves the seeds alone for this long, so a restart doesn't lean on
    /// them. A node that starts knowing none uses them at once.
    pub seed_fallback_delay: Duration,
    /// Keep non-routable addresses (loopback, private ranges) in the book.
    pub accept_private_addrs: bool,
    /// At most one outbound connection per network group (IPv4 /16).
    pub outbound_netgroup_diversity: bool,
    /// Lower-work headers buffered per peer before giving up on its branch.
    pub max_pending_headers: usize,
    /// While our chain has less work than this, a peer's chain must prove
    /// at least this much in its headers before we download its blocks.
    /// Defaults to the network's [`Params::min_chain_work`].
    pub min_chain_work: u128,
    /// Block hashes queued or in flight per peer; the rest of a verified
    /// branch waits in a backlog until the window has room.
    pub download_window: usize,
    /// How long one peer may keep the others from being asked for the same
    /// blocks, on top of the time its bytes take to arrive.
    pub block_wait: Duration,
    /// Outbound block-relay-only connections, in addition to
    /// `target_outbound`. They carry blocks only (no transaction or address
    /// relay), which makes them hard to discover from gossip.
    pub target_block_relay: usize,
    /// How long the node goes without an outbound link that carries
    /// transactions before it trades one for blocks only, if it has any, for a
    /// full-relay link to the same peer.
    pub relay_wait: Duration,
    /// How often to make a feeler connection, which tests a random
    /// unverified address and then disconnects. `None` disables feelers.
    pub feeler_interval: Option<Duration>,
    /// Encoded bytes queued for one peer at most. Gossip that would exceed
    /// it drops the peer; an answer to the peer's own request (blocks,
    /// transactions) waits for room, up to `send_stall_timeout`. A single
    /// message larger than the budget is still sent, alone.
    pub send_budget: usize,
    /// How long an answer to a request may wait for room in the peer's
    /// queue before the peer is dropped as stalled.
    pub send_stall_timeout: Duration,
    /// The mempool's byte budget.
    pub mempool_max_bytes: usize,
    /// What a transaction must pay to enter the pool (when it arrives, and
    /// again on a reload or after a reorganisation), in base units per
    /// 1,000 virtual bytes. This node's own policy: no block is held to it.
    /// Defaults to [`crate::mempool::TRIAL_RELAY_RATE`], and to 0 on
    /// regtest.
    pub min_relay_rate: crate::tx::Amount,
    /// How often a local miner rebuilds its template at the latest
    /// (default [`TEMPLATE_REFRESH`]).
    pub template_refresh: Duration,
    /// Once the node has had no peers for this long, its own miner
    /// ([`Node::start_miner`]) waits until one is back and the node has
    /// caught up. `None`, the default: it mines on.
    pub pause_mining_if_isolated: Option<Duration>,
    /// Entry budgets of the chain's verification caches.
    pub cache_caps: crate::chain::CacheCaps,
    /// Transaction IDs remembered per peer from what it announces while we
    /// are still downloading from it. Past this, the rest is asked for
    /// again with `GetPool` once caught up.
    pub max_announced_while_syncing: usize,
}

impl NodeConfig {
    pub fn new(params: Params, identity: KeyPair) -> Self {
        let local = params.network.ends_with("regtest");
        let min_chain_work = params.min_chain_work;
        NodeConfig {
            params,
            identity,
            listen: None,
            max_inbound: 32,
            max_inbound_handshakes: 64,
            max_handshake_signatures: 8,
            handshake_first_timeout: Duration::from_secs(10),
            handshake_timeout: Duration::from_secs(30),
            headers_batch: MAX_HEADERS,
            user_agent: format!("bqpcoin/{}", env!("CARGO_PKG_VERSION")),
            verbose: false,
            data_dir: None,
            target_outbound: 8,
            seeds: vec![],
            seed_fallback_delay: SEED_FALLBACK_DELAY,
            seed_names: vec![],
            seed_retry: SEED_RETRY,
            seed_resolver: Arc::new(|s: &SeedSpec| s.resolve()),
            seeds_only: false,
            // Local test networks run on loopback/private addresses, all in
            // one network group; public networks reject both.
            accept_private_addrs: local,
            outbound_netgroup_diversity: !local,
            max_pending_headers: MAX_PENDING_HEADERS,
            min_chain_work,
            download_window: DOWNLOAD_WINDOW,
            block_wait: DEFAULT_BLOCK_WAIT,
            target_block_relay: DEFAULT_BLOCK_RELAY,
            relay_wait: DEFAULT_RELAY_WAIT,
            feeler_interval: Some(FEELER_INTERVAL),
            send_budget: DEFAULT_SEND_BUDGET,
            send_stall_timeout: DEFAULT_SEND_STALL_TIMEOUT,
            mempool_max_bytes: crate::mempool::DEFAULT_MAX_BYTES,
            min_relay_rate: match local {
                true => 0,
                false => crate::mempool::TRIAL_RELAY_RATE,
            },
            template_refresh: TEMPLATE_REFRESH,
            pause_mining_if_isolated: None,
            cache_caps: crate::chain::CacheCaps::DEFAULT,
            max_announced_while_syncing: MAX_ANNOUNCED_WHILE_SYNCING,
        }
    }

    /// Run several nodes of a public network on one machine (the CLI's
    /// `--local-peers`): accept loopback and private addresses, and drop
    /// the one-outbound-peer-per-network-group rule, which would otherwise
    /// allow a single loopback peer.
    pub fn allow_local_peers(&mut self) {
        self.accept_private_addrs = true;
        self.outbound_netgroup_diversity = false;
    }

    /// Cap every connection the node opens by itself at `n` (the operator's
    /// `--max-outbound`). The persistent slots are split between
    /// full-relay and block-relay-only: up to [`DEFAULT_BLOCK_RELAY`]
    /// block-relay-only, but never more than half. `0` disables automatic
    /// connections entirely, feelers included. Manual `connect` still works.
    pub fn set_max_outbound(&mut self, n: usize) {
        self.target_block_relay = DEFAULT_BLOCK_RELAY.min(n / 2);
        self.target_outbound = n - self.target_block_relay;
        if n == 0 {
            self.feeler_interval = None;
        }
    }
}

#[derive(Debug)]
pub enum NodeError {
    Io(io::Error),
    Handshake(HandshakeError),
    Banned,
    AlreadyConnected(Address),
    /// A dial asked for a different identity than the one the operator
    /// configured for that endpoint.
    PinConflict {
        endpoint: SocketAddr,
        configured: Box<Address>,
        requested: Box<Address>,
    },
    TooManyPeers,
    ShuttingDown,
    /// The peer broke the message protocol before it was registered.
    Protocol(String),
}

impl std::fmt::Display for NodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for NodeError {}

impl From<io::Error> for NodeError {
    fn from(e: io::Error) -> Self {
        NodeError::Io(e)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PeerInfo {
    pub id: u64,
    pub addr: SocketAddr,
    pub identity: Address,
    pub inbound: bool,
    /// Where the peer accepts connections, once its `Version` arrives.
    pub listen_addr: Option<SocketAddr>,
    /// A block-relay-only connection: no transaction or address relay in
    /// either direction. Fixed when the peer is registered, by whoever
    /// opened the link: our dial for outbound, the peer's first `Version`
    /// for inbound. It decides which outbound slot a connection fills.
    pub block_relay_only: bool,
}

/// An encoded message, shared by every peer it goes to.
type Encoded = Arc<[u8]>;

fn encode(msg: &Message) -> Encoded {
    msg.encode().into()
}

/// A peer's outbound queue, bounded in messages and in bytes. Its writer
/// thread takes messages off the front; a message's bytes count against the
/// budget until it has been written.
struct SendQueue {
    state: Mutex<QueueState>,
    cv: Condvar,
    budget: usize,
}

#[derive(Default)]
struct QueueState {
    msgs: VecDeque<Encoded>,
    /// Bytes queued or being written.
    bytes: usize,
    closed: bool,
}

#[derive(Debug, PartialEq, Eq)]
enum QueueError {
    Full,
    Closed,
}

impl SendQueue {
    fn new(budget: usize) -> Arc<Self> {
        Arc::new(SendQueue {
            state: Mutex::new(QueueState::default()),
            cv: Condvar::new(),
            budget,
        })
    }

    /// Whether `len` more bytes fit. An empty queue takes any one message,
    /// so a block larger than the budget can still be served.
    fn fits(&self, st: &QueueState, len: usize) -> bool {
        st.bytes == 0 || (st.bytes + len <= self.budget && st.msgs.len() < SEND_QUEUE)
    }

    fn push_locked(&self, st: &mut QueueState, msg: Encoded) {
        st.bytes += msg.len();
        st.msgs.push_back(msg);
        self.cv.notify_all();
    }

    /// Queue `msg` if it fits now.
    fn push(&self, msg: Encoded) -> Result<(), QueueError> {
        let mut st = self.state.lock().unwrap();
        if st.closed {
            return Err(QueueError::Closed);
        }
        if !self.fits(&st, msg.len()) {
            return Err(QueueError::Full);
        }
        self.push_locked(&mut st, msg);
        Ok(())
    }

    /// Queue `msg`, waiting up to `timeout` for room.
    fn push_wait(&self, msg: Encoded, timeout: Duration) -> Result<(), QueueError> {
        let deadline = Instant::now() + timeout;
        let mut st = self.state.lock().unwrap();
        loop {
            if st.closed {
                return Err(QueueError::Closed);
            }
            if self.fits(&st, msg.len()) {
                self.push_locked(&mut st, msg);
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(QueueError::Full);
            }
            st = self.cv.wait_timeout(st, left).unwrap().0;
        }
    }

    /// The next message to write; `None` once the queue is closed.
    fn pop(&self) -> Option<Encoded> {
        let mut st = self.state.lock().unwrap();
        loop {
            if st.closed {
                return None;
            }
            if let Some(m) = st.msgs.pop_front() {
                return Some(m);
            }
            st = self.cv.wait(st).unwrap();
        }
    }

    /// `len` bytes taken by [`pop`](Self::pop) have been written.
    fn written(&self, len: usize) {
        let mut st = self.state.lock().unwrap();
        st.bytes -= len;
        self.cv.notify_all();
    }

    fn close(&self) {
        let mut st = self.state.lock().unwrap();
        st.closed = true;
        st.msgs.clear();
        self.cv.notify_all();
    }

    fn bytes(&self) -> usize {
        self.state.lock().unwrap().bytes
    }

    fn len(&self) -> usize {
        self.state.lock().unwrap().msgs.len()
    }
}

struct PeerHandle {
    info: PeerInfo,
    queue: Arc<SendQueue>,
    stream: TcpStream,
    /// For inbound eviction: when the peer connected, and when it last
    /// gave us a new tip block or a new mempool transaction.
    connected_at: Instant,
    last_block: Option<Instant>,
    last_tx: Option<Instant>,
    /// Whether we send transaction and address gossip to this peer: never
    /// on a block-relay-only link, and to an outbound peer only once its
    /// first `Version` has asked for it (until then its preference is
    /// unknown). Separate from `info.block_relay_only`, so a peer's
    /// preference never changes our slot accounting.
    relay_gossip: bool,
    /// How far we are with it, as its reader thread last noted, and its
    /// [`PeerCtx::asked_at`] then: what the node's own miner goes by when it
    /// was cut off.
    sync: PeerSync,
    asked_at: u64,
}

impl Drop for PeerHandle {
    /// However a peer leaves the table, its writer thread stops.
    fn drop(&mut self) {
        self.queue.close();
    }
}

/// What inbound eviction knows about each inbound peer.
#[derive(Clone, Debug)]
pub(crate) struct EvictionCandidate {
    pub id: u64,
    pub connected_at: Instant,
    pub netgroup: Vec<u8>,
    pub last_block: Option<Instant>,
    pub last_tx: Option<Instant>,
}

/// Choose an inbound peer to evict so that a newcomer can be admitted,
/// in the manner of Bitcoin Core: protect peers that are hard for an
/// attacker to imitate, then evict from the most crowded network group.
///
/// Protected, in order, removing each from consideration:
/// 1. one peer (the longest-connected) from each of up to
///    `EVICT_PROTECT_NETGROUPS` network groups, picked by a keyed hash an
///    attacker can't predict;
/// 2. the `EVICT_PROTECT_BLOCK_RELAYERS` peers that most recently gave us
///    a new tip block;
/// 3. the `EVICT_PROTECT_TX_RELAYERS` peers that most recently gave us a
///    new transaction;
/// 4. the longest-connected half of whoever remains.
///
/// From the rest, the network group with the most peers (ties: the one
/// with the most recent connection) loses its most recently connected
/// peer. `None` if everyone is protected.
pub(crate) fn select_eviction(mut c: Vec<EvictionCandidate>, key: &[u8; 32]) -> Option<u64> {
    use std::collections::BTreeMap;
    // 1. Network-group diversity.
    let mut groups: Vec<Vec<u8>> = c.iter().map(|p| p.netgroup.clone()).collect();
    groups.sort();
    groups.dedup();
    groups.sort_by_key(|g| crate::hash::tagged_hash("BQPCOIN/evict-netgroup/v1", &[key, g]));
    for g in groups.into_iter().take(EVICT_PROTECT_NETGROUPS) {
        if let Some(i) = c
            .iter()
            .enumerate()
            .filter(|(_, p)| p.netgroup == g)
            .min_by_key(|(_, p)| p.connected_at)
            .map(|(i, _)| i)
        {
            c.remove(i);
        }
    }
    // 2 and 3. Recent block and transaction relayers.
    for (field, n) in [
        (0u8, EVICT_PROTECT_BLOCK_RELAYERS),
        (1u8, EVICT_PROTECT_TX_RELAYERS),
    ] {
        let at = |p: &EvictionCandidate| if field == 0 { p.last_block } else { p.last_tx };
        let mut relayers: Vec<(Instant, u64)> =
            c.iter().filter_map(|p| at(p).map(|t| (t, p.id))).collect();
        relayers.sort_by_key(|r| std::cmp::Reverse(r.0));
        let keep: HashSet<u64> = relayers.into_iter().take(n).map(|(_, id)| id).collect();
        c.retain(|p| !keep.contains(&p.id));
    }
    // 4. Longest-connected half.
    c.sort_by_key(|p| p.connected_at);
    let half = c.len() / 2;
    c.drain(..half);
    // Evict from the most crowded group.
    let mut by_group: BTreeMap<Vec<u8>, Vec<&EvictionCandidate>> = BTreeMap::new();
    for p in &c {
        by_group.entry(p.netgroup.clone()).or_default().push(p);
    }
    by_group
        .values()
        .max_by_key(|members| (members.len(), members.iter().map(|p| p.connected_at).max()))
        .and_then(|members| members.iter().max_by_key(|p| p.connected_at).map(|p| p.id))
}

/// Kind of outbound connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConnKind {
    FullRelay,
    BlockRelay,
    /// Short-lived: verify the address, then disconnect.
    Feeler,
}

pub struct State {
    pub chain: Chain,
    pub mempool: Mempool,
    /// Transactions refused only because of the chain's height (an input
    /// not there yet, a coinbase not mature, a timelock not reached), tried
    /// again at every new tip.
    pub deferred: crate::mempool::Deferred,
    /// The pool hasn't been reconciled with the current tip (a read failed
    /// while it was): it may hold transactions the chain has confirmed or
    /// spent, so no block template is built from it until it is.
    pub unreconciled: bool,
    /// Transactions taken off the chain by reorganisations since the pool
    /// was last reconciled, kept until it is (to go back in the pool, and to
    /// defer their children): each once, oldest first, within the chain's
    /// reorg recovery budget across all the reorganisations meanwhile.
    reorged_back: Vec<Transaction>,
    reorged_back_bytes: usize,
}

impl State {
    pub fn new(chain: Chain, mempool: Mempool) -> Self {
        State {
            chain,
            mempool,
            deferred: crate::mempool::Deferred::default(),
            unreconciled: false,
            reorged_back: vec![],
            reorged_back_bytes: 0,
        }
    }

    /// Hold transactions a reorganisation took off until the pool
    /// reconciles: each once, oldest first, and none past the chain's reorg
    /// recovery budget (the newest are dropped, as the chain drops them).
    fn hold_reorged(&mut self, txs: Vec<Transaction>) {
        let budget = self.chain.reorg_recovery_bytes();
        let mut held: HashSet<Hash512> = self.reorged_back.iter().map(|t| t.txid()).collect();
        for t in txs {
            if !held.insert(t.txid()) {
                continue;
            }
            let size = t.to_bytes().len();
            if self.reorged_back_bytes + size > budget {
                break;
            }
            self.reorged_back_bytes += size;
            self.reorged_back.push(t);
        }
    }

    /// Bytes of reorganised transactions held for the pool.
    pub fn reorged_back_bytes(&self) -> usize {
        self.reorged_back_bytes
    }

    /// After a new tip: the pool follows the chain, and deferred
    /// transactions that can now enter do. Returns those, to announce.
    pub fn on_new_tip(&mut self) -> Vec<Hash512> {
        let back = self.chain.take_reorged_out();
        self.hold_reorged(back);
        self.unreconciled = true;
        self.reconcile()
    }

    /// Reconcile the pool with the current tip, if it isn't yet. A read
    /// error leaves the pool (and the transactions reorganisations took
    /// off) as they were, still unreconciled, to try again before the next
    /// template or at the next tip: removing on a failed read would drop
    /// valid payments, and mining from it could include confirmed ones.
    pub fn reconcile(&mut self) -> Vec<Hash512> {
        if !self.unreconciled {
            return vec![];
        }
        let removed = match self.mempool.sync_with_chain(&self.chain) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[node] pool not reconciled with the chain: {e}");
                return vec![];
            }
        };
        self.unreconciled = false;
        let back = std::mem::take(&mut self.reorged_back);
        self.reorged_back_bytes = 0;
        // A pending payment whose parent a reorganisation took off the
        // chain lost its input, but only until the parent confirms again:
        // it waits in the deferred set, retried at each tip, rather than
        // being dropped.
        let back_ids: HashSet<Hash512> = back.iter().map(|t| t.txid()).collect();
        let h = self.chain.height();
        for tx in removed {
            if tx.inputs.iter().any(|i| back_ids.contains(&i.prev.txid)) {
                self.deferred.defer(tx, h);
            }
        }
        // A reorganisation's losing branch: its transactions go back in
        // the pool (or, if refused only for where the chain is, wait in
        // the deferred set), so a payment it alone confirmed isn't lost.
        // Those that enter are announced, like deferred ones.
        // One whose inputs can't be read now is kept for the next try, and
        // the pool stays unreconciled meanwhile.
        let mut entered = vec![];
        let mut waiting = vec![];
        for tx in back {
            match self.mempool.add(tx.clone(), &mut self.chain) {
                Ok(id) => entered.push(id),
                Err(crate::mempool::MempoolError::Invalid(ChainError::Storage(e))) => {
                    eprintln!("[node] a reorganised transaction waits: {e}");
                    waiting.push(tx);
                }
                Err(e) if crate::mempool::Deferred::is_height_dependent(&e) => {
                    let h = self.chain.height();
                    self.deferred.defer(tx, h);
                }
                Err(_) => {}
            }
        }
        // Held in one pass, in order, within the budget.
        if !waiting.is_empty() {
            self.hold_reorged(waiting);
            self.unreconciled = true;
        }
        entered.extend(self.deferred.retry(&mut self.chain, &mut self.mempool));
        entered
    }
}

/// What a block template is chosen from, copied out of the node's state
/// ([`State::template_snapshot`]) so that the choice needs no lock.
pub struct TemplateSnapshot {
    tip: Hash512,
    room: Room,
    entries: Vec<SelectionEntry>,
}

impl TemplateSnapshot {
    pub fn choose(&self) -> Selection {
        crate::selection::choose(&self.entries, self.room)
    }
}

/// A block template's parts, copied out of the node's state: what is left,
/// hashing the transactions, needs no lock either.
pub struct TemplateParts {
    next: NextBlock,
    txs: Vec<Transaction>,
    uses: TemplateUses,
}

/// What a block template's transactions pay and take up, without the
/// coinbase.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TemplateUses {
    fees: crate::tx::Amount,
    bytes: usize,
    signatures: usize,
}

impl TemplateParts {
    fn new(chain: &Chain, picked: Vec<(&SelectionEntry, &Transaction)>) -> Self {
        let mut uses = TemplateUses::default();
        for (e, _) in &picked {
            uses.fees = uses.fees.saturating_add(e.fee);
            uses.bytes += e.bytes;
            uses.signatures += e.signatures;
        }
        TemplateParts {
            next: NextBlock::on(chain),
            uses,
            txs: picked.into_iter().map(|(_, tx)| tx.clone()).collect(),
        }
    }

    pub fn into_block(self, reward_to: Address, time: u64) -> Block {
        self.next
            .with(self.txs, self.uses.fees as u128, reward_to, time)
    }
}

impl State {
    /// What the next block's transactions are chosen from, once the pool is
    /// reconciled with the tip (tried again here if a read failed before).
    /// `None` until it can be: the pool may then hold transactions the
    /// chain has confirmed or spent, and the block must be the coinbase
    /// alone ([`Self::empty_template`]). Also returns the transactions that
    /// entered the pool on reconciling, to announce.
    pub fn template_snapshot(&mut self) -> (Option<TemplateSnapshot>, Vec<Hash512>) {
        let entered = self.reconcile();
        let snapshot = (!self.unreconciled).then(|| TemplateSnapshot {
            tip: self.chain.tip(),
            room: Room::of(self.chain.params()),
            entries: self.mempool.selection_entries(),
        });
        (snapshot, entered)
    }

    /// The template chosen from `snapshot`, if that still holds: the same
    /// tip, the pool reconciled with it, and every transaction chosen still
    /// the one that was. Only those are copied. Transactions that arrived
    /// since don't matter, as pooled ones never depend on each other.
    pub fn take_template(
        &self,
        snapshot: &TemplateSnapshot,
        choice: &Selection,
    ) -> Option<TemplateParts> {
        if self.unreconciled || self.chain.tip() != snapshot.tip {
            return None;
        }
        let picked = self.mempool.picked(&choice.picked);
        (picked.len() == choice.picked.len()).then(|| TemplateParts::new(&self.chain, picked))
    }

    /// Whatever of `choice` can still go in a block, on the tip there is
    /// now: what a reconciled pool still holds of it is valid there,
    /// whatever has changed since it was chosen. It may pay less than a new
    /// choice would. Also returns the transactions to announce, as
    /// [`Self::template_snapshot`] does.
    pub fn take_remaining(&mut self, choice: &Selection) -> (TemplateParts, Vec<Hash512>) {
        let entered = self.reconcile();
        if self.unreconciled {
            return (self.empty_template(), entered);
        }
        let picked = self.mempool.picked(&choice.picked);
        (TemplateParts::new(&self.chain, picked), entered)
    }

    /// A block of the coinbase alone.
    pub fn empty_template(&self) -> TemplateParts {
        TemplateParts::new(&self.chain, vec![])
    }
}

/// The block a miner on this node works on, made in the steps its own miner
/// takes ([`Node::start_miner`]) with the state held throughout. Also
/// returns the transactions that entered the pool on reconciling, to
/// announce.
pub fn block_template(st: &mut State, reward_to: Address, time: u64) -> (Block, Vec<Hash512>) {
    let (snapshot, entered) = st.template_snapshot();
    let parts = snapshot
        .and_then(|s| st.take_template(&s, &s.choose()))
        .unwrap_or_else(|| st.empty_template());
    (parts.into_block(reward_to, time), entered)
}

/// Times a miner makes its choice again because the state it was made from
/// has changed, before it settles for what is left of the last one.
const TEMPLATE_TRIES: usize = 3;

struct Shared {
    /// Held while a mempool snapshot is taken and written, so snapshots
    /// reach the file in the order they were taken.
    mempool_save: Mutex<()>,
    config: NodeConfig,
    node_id: Address,
    state: Mutex<State>,
    changed: Condvar,
    peers: Mutex<HashMap<u64, PeerHandle>>,
    banned: Mutex<HashMap<IpAddr, Instant>>,
    next_id: AtomicU64,
    /// Inbound handshakes in progress.
    handshakes: Arc<InboundSlots>,
    shutdown: AtomicBool,
    /// Bumped at every new tip, so a miner sees it between evaluations
    /// without taking the state lock.
    tip_epoch: AtomicU64,
    /// The local miner's scratchpad, reused across blocks and templates.
    miner_scratch: Mutex<Option<crate::pow::Scratchpad>>,
    /// The node's own miner ([`Node::start_miner`]): see [`MinerControl`].
    miner_control: Mutex<MinerControl>,
    /// What it has done so far.
    miner_meter: Mutex<Meter>,
    /// It waits because the node is cut off
    /// ([`NodeConfig::pause_mining_if_isolated`]).
    miner_cut_off: AtomicBool,
    /// Peers whose `Version` has arrived, since the node started.
    established: AtomicU64,
    /// Blocks from peers that the chain took, side branches' included.
    blocks_taken: AtomicU64,
    /// Tests only: run by the node's own miner after a winning evaluation,
    /// before it takes the control lock to submit.
    miner_submit_hook: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Per payout address: PoW evaluations run, and where that search last
    /// stopped (the header, with its next untried nonce). For diagnostics
    /// only: each search resumes from its own local copy. Bounded to the
    /// [`MAX_MINER_PROGRESS`] most recently updated addresses.
    miner_progress: Mutex<MinerProgress>,
    /// Headers submitted for PoW verification (for tests).
    pow_headers: AtomicU64,
    /// Headers totalled for scheduling (for tests).
    headers_totalled: AtomicU64,
    /// The operator has been told of a peer whose whole chain is below the
    /// minimum work.
    warned_low_work: AtomicBool,
    /// Headers being verified, and blocks being fetched, by any peer's
    /// thread. `downloads` is locked after `state`, never before.
    pow_checks: PowChecks,
    downloads: Downloads,
    addrs: Mutex<AddrBook>,
    /// Outbound dials in progress.
    dialing: Mutex<HashMap<SocketAddr, ConnKind>>,
    /// Secret key for inbound-eviction netgroup ordering (unpredictable to
    /// attackers).
    eviction_key: [u8; 32],
    /// Anchors from the last run, tried before the address book.
    anchors: Mutex<Vec<PeerAddr>>,
    seed_tries: Mutex<HashMap<SocketAddr, Instant>>,
    /// Seeds may be dialled from this moment: at start for a node that
    /// knew no peers, after `seed_fallback_delay` otherwise.
    seeds_from: Instant,
    seed_names: Mutex<SeedNames>,
    /// Operator-configured identity pins, keyed by canonical endpoint, for
    /// the life of the configuration. They win over DNS-derived ones.
    pins: HashMap<SocketAddr, Address>,
    /// Handshake challenges and admitted first messages (anti-DoS).
    admission: handshake::Admission,
    local_addr: Option<SocketAddr>,
    /// Encoded `Tx` messages for pool transactions that peers asked for,
    /// shared by every reply that carries one.
    /// Keyed by txid, with the pool entry's sequence number.
    tx_encodings: Mutex<HashMap<Hash512, (u64, Encoded)>>,
}

macro_rules! log {
    ($sh:expr, $($arg:tt)*) => {
        if $sh.config.verbose {
            // Ignore a closed stderr: logging must never stop the node.
            use std::io::Write as _;
            let _ = writeln!(
                std::io::stderr(),
                "[{}] {}",
                &$sh.node_id.encode()[4..12],
                format!($($arg)*)
            );
        }
    };
}

/// `InvTx` messages announcing `ids`, each within the protocol's
/// [`MAX_INV`] (a larger one gets its sender banned).
fn inv_tx_messages(ids: &[Hash512]) -> Vec<Message> {
    ids.chunks(MAX_INV)
        .map(|c| Message::InvTx(c.to_vec()))
        .collect()
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The listening port `Version` announces for a listener at `local` (0:
/// not listening). Only this machine can reach a loopback listener, so it
/// counts as none unless peers may be local (`accept_private_addrs`):
/// announced, it would have peers record this node's address and pass it
/// on, for others to dial in vain.
fn announced_port(local: Option<SocketAddr>, local_peers: bool) -> u16 {
    match local {
        Some(a) if canonical_ip(a.ip()).is_loopback() && !local_peers => 0,
        Some(a) => a.port(),
        None => 0,
    }
}

/// Write via a temporary file and rename, so a crash never leaves a
/// truncated file.
fn write_atomically(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, bytes)?;
    std::fs::rename(&tmp, path)
}

fn load_anchors(path: &Path) -> Vec<PeerAddr> {
    let Ok(bytes) = std::fs::read(path) else {
        return vec![];
    };
    // Anchors are used once: a node that crashes while connected to bad
    // anchors should not be stuck with them.
    let _ = std::fs::remove_file(path);
    let mut r = crate::encoding::Reader::new(&bytes);
    let Ok(n) = r.count(16) else { return vec![] };
    (0..n.min(MAX_ANCHORS))
        .filter_map(|_| PeerAddr::decode(&mut r).ok())
        .collect()
}

/// The node's own miner's controls (`setmining`, `--mine-paused`), under
/// one lock. The miner holds it too, for its last check before submitting a
/// block, the submission and counting the block against its budget: so once
/// a change returns, the miner never submits or counts a block found before
/// it. A paused miner's acknowledged height stays fixed.
#[derive(Default)]
struct MinerControl {
    /// A miner was started ([`Node::start_miner`]).
    attached: bool,
    /// Set once, when the miner is stopped for good.
    stopping: bool,
    paused: bool,
    /// Blocks left before the miner pauses itself; `None`: no limit.
    left: Option<u64>,
    /// Bumped by every change. A search runs under one run and gives up,
    /// submitting nothing, as soon as it changes.
    run: u64,
}

/// What a search ([`Shared::mine`]) is given by the node's own miner.
#[derive(Clone, Copy)]
struct OwnMiner<'a> {
    /// The run it is for ([`MinerControl::run`]).
    run: u64,
    /// The node is cut off, and the miner is to wait.
    cut_off: &'a dyn Fn() -> bool,
}

impl Shared {
    /// Tell the operator, once, that a peer's best chain has only `work`.
    /// If no peer has more, the node stays where it is, and only they can
    /// tell why.
    fn warn_low_work(&self, work: u128) {
        use std::io::Write as _;
        if !self.warned_low_work.swap(true, Ordering::Relaxed) {
            let _ = writeln!(
                std::io::stderr(),
                "[node] a peer's whole chain has work {work}, below this release's minimum {}: \
                 not downloading it. Waiting for a peer with more (--min-chain-work changes \
                 the minimum)",
                self.config.min_chain_work
            );
        }
    }

    /// [`Node::mine_block_until`], for a direct call or for the node's own
    /// miner ([`Node::start_miner`]), which `own` is for.
    fn mine(
        &self,
        reward_to: Address,
        stop: &dyn Fn() -> bool,
        own: Option<OwnMiner>,
    ) -> Result<Hash512, ChainError> {
        let sh = self;
        let mut scratch = sh.miner_scratch.lock().unwrap().take().unwrap_or_default();
        let stopped = || stop() || sh.shutdown.load(Ordering::SeqCst);
        // Not once a block is found: that one is worth submitting, however
        // long the node has been alone.
        let cut_off = || own.is_some_and(|o| (o.cut_off)());
        let count = |f: &dyn Fn(&mut MiningStats)| {
            if own.is_some() {
                f(&mut sh.miner_meter.lock().unwrap().stats);
            }
        };
        // Where this search last stopped, kept local to it: another miner on
        // the node (another payout) can't take it or overwrite it.
        let mut resume: Option<BlockHeader> = None;
        let res = loop {
            if stopped() || cut_off() {
                break Err(ChainError::ShuttingDown);
            }
            let (mut block, epoch, uses) = sh.template(reward_to, &mut || {});
            count(&|s| s.templates += 1);
            // Same header as where the last search stopped (same parent,
            // transactions and timestamp): carry on from its next nonce.
            if let Some(r) = resume.take()
                && same_but_nonce(&r, &block.header)
            {
                block.header.nonce = r.nonce;
            }
            let built = Instant::now();
            let refresh = sh.config.template_refresh;
            let mut tried = 0u64;
            let found =
                crate::miner::mine_until(&mut block, &sh.config.params.pow, &mut scratch, || {
                    // Asked before each evaluation, so after each but a
                    // winning one.
                    if tried > 0 {
                        count(&|s| s.evaluations += 1);
                    }
                    // A refresh comes only after at least one nonce, so even
                    // a zero interval makes progress.
                    let give_up = stopped()
                        || cut_off()
                        || sh.tip_epoch.load(Ordering::SeqCst) != epoch
                        || (tried > 0 && built.elapsed() >= refresh);
                    if !give_up {
                        tried += 1;
                    }
                    give_up
                });
            sh.miner_progress.lock().unwrap().record(
                reward_to,
                tried,
                found.is_none().then(|| block.header.clone()),
            );
            if found.is_none() {
                if sh.tip_epoch.load(Ordering::SeqCst) != epoch {
                    count(&|s| s.abandoned += 1);
                }
                resume = Some(block.header.clone());
                continue;
            }
            count(&|s| {
                s.evaluations += 1;
                s.found += 1;
            });
            // A stop request or a new tip may have come during the winning
            // evaluation: check again, and submit only onto the parent it
            // was mined on, under the lock submission takes.
            if stopped() {
                break Err(ChainError::ShuttingDown);
            }
            let parent = block.header.prev;
            let submitted = match own {
                None => sh.submit_block_on(block, Some(parent), true),
                // It submits only under the control lock, and while its run
                // is current.
                Some(OwnMiner { run, .. }) => {
                    let hook = sh.miner_submit_hook.lock().unwrap().clone();
                    if let Some(h) = hook {
                        h();
                    }
                    // The node's own miner: the last check, the submission
                    // and the budget count, all under the control lock, so
                    // a pause or a new budget that has returned is never
                    // overtaken by a block found before it.
                    let mut c = sh.miner_control.lock().unwrap();
                    if c.stopping || c.paused || c.run != run {
                        break Err(ChainError::ShuttingDown);
                    }
                    let r = sh.submit_block_on(block, Some(parent), true);
                    if let Ok(Some(_)) = r
                        && let Some(n) = c.left.as_mut()
                    {
                        *n = n.saturating_sub(1);
                        if *n == 0 {
                            c.paused = true;
                            c.run += 1;
                        }
                    }
                    r
                }
            };
            match submitted {
                Ok(Some(h)) => {
                    count(&|s| {
                        s.accepted += 1;
                        s.fees = s.fees.saturating_add(uses.fees);
                        s.bytes += uses.bytes as u64;
                        s.signatures += uses.signatures as u64;
                    });
                    break Ok(h);
                }
                // The tip moved: mine on the new one.
                Ok(None) => count(&|s| s.abandoned += 1),
                Err(e) => break Err(e),
            }
        };
        *sh.miner_scratch.lock().unwrap() = Some(scratch);
        res
    }

    /// A block for `reward_to` to mine, the tip epoch it belongs to, and
    /// what its transactions pay and take up.
    ///
    /// The state lock is held twice, briefly: to copy out what to choose
    /// from, and to copy out what was chosen. The choice itself, and
    /// hashing the block's transactions, take many times as long with a
    /// full pool, and hold up nobody. If the tip or a chosen transaction
    /// changed meanwhile, the choice is made again, at most
    /// [`TEMPLATE_TRIES`] times in all; the last one keeps what is left of
    /// it, so no amount of change leaves a miner without a valid block.
    /// (`chosen` runs after each choice: tests change the state there.)
    fn template(&self, reward_to: Address, chosen: &mut dyn FnMut()) -> (Block, u64, TemplateUses) {
        let mut entered = vec![];
        let mut tries = 0;
        let (parts, epoch) = loop {
            tries += 1;
            // Read before the state: a tip that comes after it makes the
            // miner start over.
            let epoch = self.tip_epoch.load(Ordering::SeqCst);
            let snapshot = {
                let mut st = self.lock();
                let (snapshot, new) = st.template_snapshot();
                entered.extend(new);
                match snapshot {
                    Some(s) => s,
                    None => break (st.empty_template(), epoch),
                }
            };
            let choice = snapshot.choose();
            chosen();
            if let Some(parts) = self.lock().take_template(&snapshot, &choice) {
                break (parts, epoch);
            }
            if tries == TEMPLATE_TRIES {
                let epoch = self.tip_epoch.load(Ordering::SeqCst);
                let (parts, new) = self.lock().take_remaining(&choice);
                entered.extend(new);
                break (parts, epoch);
            }
        };
        for m in inv_tx_messages(&entered) {
            self.broadcast_tx(&m, None);
        }
        let uses = parts.uses;
        (parts.into_block(reward_to, now_secs()), epoch, uses)
    }

    /// Whether the node's own miner is to wait because the node is cut off,
    /// after another look at the peers.
    fn cut_off(&self, isolation: &mut Isolation) -> bool {
        if !isolation.enabled() {
            return false;
        }
        let mut now = PeersNow {
            ever: self.established.load(Ordering::SeqCst),
            ..PeersNow::default()
        };
        let peers = self.peers.lock().unwrap();
        // Read with the peers held: what one that has left sent is in it.
        let taken = self.blocks_taken.load(Ordering::Relaxed);
        for p in peers.values() {
            match p.sync {
                PeerSync::Connecting => continue,
                PeerSync::Asked => {}
                PeerSync::Fetching => now.fetching = true,
                PeerSync::Done => now.done |= p.asked_at == taken,
            }
            now.established += 1;
        }
        drop(peers);
        let news = self.pow_headers.load(Ordering::Relaxed) + taken;
        if let Some(change) = isolation.look(Instant::now(), now, news) {
            use std::io::Write as _;
            self.miner_cut_off
                .store(isolation.waiting(), Ordering::SeqCst);
            let limit = self.config.pause_mining_if_isolated.unwrap_or_default();
            let secs = limit.as_secs_f64();
            let says = match change {
                Change::CutOff => format!(
                    "no peers for {secs} s: mining waits until one is back and this node has \
                     caught up (--pause-mining-if-isolated)"
                ),
                Change::CaughtUp => {
                    "a peer is back and this node has caught up: mining no longer waits".into()
                }
                Change::GaveUpWaiting => format!(
                    "a peer is back but has sent nothing new for {secs} s: mining no longer waits"
                ),
            };
            // Ignore a closed stderr, as in `log!`.
            let _ = writeln!(std::io::stderr(), "[node] {says}");
        }
        isolation.waiting()
    }

    /// The node's own miner's loop ([`Node::start_miner`]). It ends only when
    /// the miner is stopped or the node shuts down: a search given up for a
    /// pause, a new budget or a resume simply starts over under the current
    /// run.
    fn run_miner(&self, reward_to: Address, every: Duration) {
        let ending =
            || self.shutdown.load(Ordering::SeqCst) || self.miner_control.lock().unwrap().stopping;
        // Looked at whatever the miner is doing, paused by the operator or
        // not: how long the node has been alone doesn't depend on that.
        let isolation = Isolation::new(self.config.pause_mining_if_isolated, Instant::now());
        let isolation = std::cell::RefCell::new(isolation);
        let cut_off = || self.cut_off(&mut isolation.borrow_mut());
        let doing = |d| self.miner_meter.lock().unwrap().switch(d, Instant::now());
        while !ending() {
            let run = {
                let c = self.miner_control.lock().unwrap();
                (!c.paused).then_some(c.run)
            };
            let waits = cut_off();
            doing(match run.is_some() && waits {
                true => Doing::CutOff,
                false => Doing::Nothing,
            });
            let Some(run) = run.filter(|_| !waits) else {
                thread::sleep(Duration::from_millis(20));
                continue;
            };
            let changed = || {
                let c = self.miner_control.lock().unwrap();
                c.stopping || c.paused || c.run != run
            };
            let t = Instant::now();
            while !changed() && !cut_off() && !ending() && t.elapsed() < every {
                thread::sleep(Duration::from_millis(20).min(every));
            }
            if changed() || cut_off() {
                continue;
            }
            doing(Doing::Mining);
            let own = OwnMiner {
                run,
                cut_off: &cut_off,
            };
            match self.mine(reward_to, &changed, Some(own)) {
                Ok(_) => {}
                // Given up (a control change, a node cut off, or shutdown):
                // the loop decides.
                Err(ChainError::ShuttingDown) => {}
                Err(e) => log!(self, "mining failed: {e}"),
            }
        }
        doing(Doing::Nothing);
    }

    /// See [`Node::submit_block`]: onto `parent` only, if given (`Ok(None)`
    /// if the tip moved), its PoW already checked if `pow_checked`.
    fn submit_block_on(
        &self,
        block: Block,
        parent: Option<Hash512>,
        pow_checked: bool,
    ) -> Result<Option<Hash512>, ChainError> {
        let hash = block.hash();
        let header = block.header.clone();
        let mut entered = vec![];
        let res = {
            let mut guard = self.lock();
            let st = &mut *guard;
            if self.shutdown.load(Ordering::SeqCst) {
                return Err(ChainError::ShuttingDown);
            }
            if parent.is_some_and(|p| p != st.chain.tip()) {
                return Ok(None);
            }
            if pow_checked {
                st.chain.mark_pow_verified([hash]);
            }
            let r = st.chain.submit_block(block, Some(now_secs()))?;
            if let Accepted::NewTip { .. } = r {
                entered = st.on_new_tip();
                self.tip_epoch.fetch_add(1, Ordering::SeqCst);
                self.changed.notify_all();
            }
            r
        };
        if !entered.is_empty() {
            for m in inv_tx_messages(&entered) {
                self.broadcast_tx(&m, None);
            }
        }
        if let Accepted::NewTip { height, .. } = res {
            log!(self, "mined tip {height} {}…", &hash.to_hex()[..12]);
            self.broadcast(&Message::Headers(vec![header]), None);
        }
        Ok(Some(hash))
    }

    /// The identity pinned for `ep`: configured first, then by the seed
    /// names' answers.
    fn pin(&self, ep: &SocketAddr) -> Option<Address> {
        self.pins
            .get(ep)
            .copied()
            .or_else(|| self.seed_names.lock().unwrap().pins.get(ep).copied())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap()
    }

    /// The `Tx` message for pool transaction `id`, encoded once and shared.
    fn encoded_tx(&self, id: &Hash512) -> Option<Encoded> {
        let st = self.lock();
        let (tx, seq) = st.mempool.get_entry(id)?;
        let mut cache = self.tx_encodings.lock().unwrap();
        if let Some((s, m)) = cache.get(id)
            && *s == seq
        {
            return Some(m.clone());
        }
        // Forget transactions that have left the pool, now and then.
        if cache.len() >= 2 * st.mempool.len() + 64 {
            cache.retain(|k, (s, _)| st.mempool.get_entry(k).is_some_and(|e| e.1 == *s));
        }
        let m = encode(&Message::Tx(tx.clone()));
        cache.insert(*id, (seq, m.clone()));
        Some(m)
    }

    fn handshake_config(&self) -> HandshakeConfig<'_> {
        HandshakeConfig {
            identity: &self.config.identity,
            chain_id: self.config.params.network_id(),
            identity_scheme: self.config.params.p2p_identity_scheme,
            puzzle_bits: self.config.params.p2p_puzzle_bits,
            admission: Some(&self.admission),
        }
    }

    fn is_banned(&self, ip: &IpAddr) -> bool {
        let ip = canonical_ip(*ip);
        let mut b = self.banned.lock().unwrap();
        match b.get(&ip) {
            Some(until) if *until > Instant::now() => true,
            Some(_) => {
                b.remove(&ip);
                false
            }
            None => false,
        }
    }

    fn ban(&self, peer: &PeerInfo, why: &str) {
        log!(
            self,
            "banning {} ({}): {why}",
            peer.addr,
            &peer.identity.encode()[4..12]
        );
        self.banned
            .lock()
            .unwrap()
            .insert(canonical_ip(peer.addr.ip()), Instant::now() + BAN_DURATION);
        self.disconnect(peer.id);
    }

    fn disconnect(&self, id: u64) {
        if let Some(p) = self.peers.lock().unwrap().remove(&id) {
            let _ = p.stream.shutdown(Shutdown::Both);
        }
    }

    /// Queue an encoded message for `id`, dropping the peer if its queue
    /// is over budget (it isn't keeping up).
    fn send_encoded(&self, id: u64, msg: Encoded) {
        let full = {
            let peers = self.peers.lock().unwrap();
            match peers.get(&id) {
                Some(p) => p.queue.push(msg) == Err(QueueError::Full),
                None => false,
            }
        };
        if full {
            log!(self, "peer {id} send queue full; disconnecting");
            self.disconnect(id);
        }
    }

    fn broadcast(&self, msg: &Message, except: Option<u64>) {
        let ids: Vec<u64> = self
            .peers
            .lock()
            .unwrap()
            .keys()
            .copied()
            .filter(|id| Some(*id) != except)
            .collect();
        let msg = encode(msg);
        for id in ids {
            self.send_encoded(id, msg.clone());
        }
    }

    fn version_message(&self, block_relay_only: bool) -> Message {
        let st = self.lock();
        Message::Version {
            best_height: st.chain.height(),
            best_hash: st.chain.tip(),
            user_agent: self.config.user_agent.clone(),
            listen_port: announced_port(self.local_addr, self.config.accept_private_addrs),
            block_relay_only,
        }
    }

    /// Like `broadcast`, but skipping block-relay-only peers: for
    /// transaction announcements.
    fn broadcast_tx(&self, msg: &Message, except: Option<u64>) {
        let ids: Vec<u64> = self
            .peers
            .lock()
            .unwrap()
            .values()
            .filter(|p| p.relay_gossip && Some(p.info.id) != except)
            .map(|p| p.info.id)
            .collect();
        let msg = encode(msg);
        for id in ids {
            self.send_encoded(id, msg.clone());
        }
    }

    fn touch_peer(&self, id: u64, f: impl FnOnce(&mut PeerHandle)) {
        if let Some(p) = self.peers.lock().unwrap().get_mut(&id) {
            f(p);
        }
    }

    /// Send `msg` to up to `n` random peers other than `except`.
    fn send_to_random(&self, msg: &Message, n: usize, except: u64) {
        let mut ids: Vec<u64> = self
            .peers
            .lock()
            .unwrap()
            .values()
            .filter(|p| p.relay_gossip && p.info.id != except)
            .map(|p| p.info.id)
            .collect();
        let msg = encode(msg);
        for i in 0..ids.len().min(n) {
            let j = i + (random_u64() % (ids.len() - i) as u64) as usize;
            ids.swap(i, j);
            self.send_encoded(ids[i], msg.clone());
        }
    }

    /// Persist the address book and the current outbound peers.
    /// Save the mempool to the data directory (if there is one): a copy
    /// taken under the state lock, then encoded and written without it, so
    /// block processing and admission never wait on the disk. Writers are
    /// serialized, each snapshot written in the order it was taken.
    fn save_mempool(&self) -> io::Result<Option<usize>> {
        let Some(dir) = &self.config.data_dir else {
            return Ok(None);
        };
        let _writer = self.mempool_save.lock().unwrap_or_else(|e| e.into_inner());
        let (txs, chain_id) = {
            let st = self.lock();
            let txs: Vec<Transaction> =
                st.mempool.in_arrival_order().into_iter().cloned().collect();
            (txs, *st.chain.chain_id())
        };
        crate::mempool::write_file(&dir.join(MEMPOOL_FILE), &chain_id, &txs)?;
        Ok(Some(txs.len()))
    }

    fn save_peers(&self) {
        let Some(dir) = &self.config.data_dir else {
            return;
        };
        let book = self.addrs.lock().unwrap().encode();
        // Anchors: our outbound peers, block-relay-only ones first (as in
        // Bitcoin Core: they are the hardest for an attacker to observe).
        let mut outbound: Vec<PeerInfo> = self
            .peers
            .lock()
            .unwrap()
            .values()
            .filter(|p| !p.info.inbound)
            .map(|p| p.info.clone())
            .collect();
        outbound.sort_by_key(|p| !p.block_relay_only);
        let anchors: Vec<PeerAddr> = outbound
            .iter()
            .take(MAX_ANCHORS)
            .map(|p| PeerAddr {
                addr: p.addr,
                node_id: Some(p.identity),
                last_seen: now_secs(),
            })
            .collect();
        let mut w = crate::encoding::Writer::new();
        w.varint(anchors.len() as u64);
        for a in &anchors {
            a.encode(&mut w);
        }
        for (name, bytes) in [(PEERS_FILE, book), (ANCHORS_FILE, w.finish())] {
            if let Err(e) = write_atomically(&dir.join(name), &bytes) {
                log!(self, "could not save {name}: {e}");
            }
        }
    }
}

/// Per-peer block download state, owned by the peer's reader thread.
#[derive(Default)]
struct SyncState {
    queue: VecDeque<Hash512>,
    in_flight: HashSet<Hash512>,
    more_headers: bool,
    /// Last header of the most recent page this peer sent. The next
    /// request continues from here, along the peer's branch, rather than
    /// from our own tip, which a side-branch page leaves unchanged.
    continue_from: Option<Hash512>,
    /// Pre-checked headers of a branch from this peer that we don't fetch
    /// the blocks of (yet). Two reasons:
    /// * its claimed work does not exceed our tip's. Its PoW isn't checked
    ///   either: a lower-work fork costs us only cheap checks and bounded
    ///   memory, never PoW evaluations or disk;
    /// * it does, but our chain and it are both below
    ///   [`NodeConfig::min_chain_work`]. Then the branch is *held*: its PoW
    ///   is checked as it arrives, so what we remember was paid for.
    pending: Vec<crate::block::BlockHeader>,
    /// How many of `pending`, from the first, have verified PoW.
    pending_verified: usize,
    /// Where each of `pending` is in it.
    pending_index: HashMap<Hash512, usize>,
    /// The longest held branch this peer had released for download, which
    /// may be longer than an ordinary run of headers.
    released: usize,
    /// Height of the last pending header, and the cumulative work the
    /// pending branch claims up to it. Kept so each new page is checked and
    /// summed on its own, not together with everything already buffered.
    pending_tip_height: u32,
    pending_work: u128,
    /// Block 1's timestamp on the pending branch (ASERT's anchor, which
    /// pre-checking the next page needs).
    pending_block1: Option<u64>,
    /// Every header whose body is queued or in flight from this peer, with
    /// its height and claimed cumulative work. A header in here is neither
    /// new nor re-verified when announced again, and later pages may extend
    /// it before its body arrives.
    scheduled: HashMap<Hash512, Scheduled>,
    /// Verified, scheduled hashes not yet in the download window, in order.
    backlog: VecDeque<Hash512>,
}

impl SyncState {
    fn clear_pending(&mut self) {
        self.pending.clear();
        self.pending_index.clear();
        self.pending_verified = 0;
    }

    /// Keep the first `n` pending headers.
    fn truncate_pending(&mut self, n: usize) {
        for h in self.pending.drain(n..) {
            self.pending_index.remove(&h.hash());
            self.pending_tip_height -= 1;
            self.pending_work = self
                .pending_work
                .saturating_sub(crate::block::work_for_target(h.target));
        }
        self.pending_verified = self.pending_verified.min(n);
    }

    /// Record where `pending`'s headers from `from` on are.
    fn index_pending(&mut self, from: usize) {
        for (i, h) in self.pending.iter().enumerate().skip(from) {
            self.pending_index.insert(h.hash(), i);
        }
    }
}

struct Scheduled {
    header: crate::block::BlockHeader,
    height: u32,
    work: u128,
    /// Block 1's timestamp on this header's branch (see `pending_block1`).
    block1: Option<u64>,
}

enum Verdict {
    Ok,
    Misbehaved(String),
    /// Drop the connection without a ban (unhelpful, not malicious).
    Disconnect(String),
}

struct PeerCtx {
    shared: Arc<Shared>,
    info: PeerInfo,
    sync: SyncState,
    /// Token bucket limiting how many gossiped addresses we process.
    addr_tokens: f64,
    addr_refill: Instant,
    getaddr_answered: bool,
    /// The peer's `Version` has been processed (it must come first, once).
    got_version: bool,
    /// What its [`PeerHandle::sync`] says.
    noted: PeerSync,
    /// It has sent blocks we took, or a full page of headers, and hasn't said
    /// since that there is no more.
    unfinished: bool,
    /// This peer's outbound queue.
    queue: Arc<SendQueue>,
    /// The next blocks this peer has are being fetched from another:
    /// [`pump`](PeerCtx::pump) again within a [`STANDBY_TICK`].
    standby: bool,
    /// A `GetHeaders` is out and its `Headers` hasn't come back.
    headers_requested: std::cell::Cell<bool>,
    /// How many blocks had come from peers ([`Shared::blocks_taken`]) when
    /// the last `GetHeaders` went out: the chain its answer is about.
    asked_at: std::cell::Cell<u64>,
    /// Transactions this peer announced while we were still downloading
    /// from it (its pool, at connection): asked for once caught up.
    announced: HashSet<Hash512>,
    /// Some of those didn't fit in `announced`: once caught up, ask the
    /// peer to announce its pool again (`GetPool`).
    announced_overflow: bool,
    /// When we last sent this peer a `GetPool`.
    getpool_sent: Option<Instant>,
    /// When we last answered this peer's `GetPool`.
    getpool_answered: Option<Instant>,
}

/// Transactions remembered from one peer's announcements while syncing (the
/// default of [`NodeConfig::max_announced_while_syncing`]).
pub const MAX_ANNOUNCED_WHILE_SYNCING: usize = 4 * MAX_INV;

/// A node asks one peer for its pool again (`GetPool`) at most this often,
/// and answers one peer's `GetPool` at most every half of it (so an honest
/// request is never early by the other side's clock). A whole-pool
/// announcement is large (up to the pool's size in IDs), so it is rationed.
pub const GETPOOL_INTERVAL: Duration = Duration::from_secs(10 * 60);

impl Drop for PeerCtx {
    /// However this peer's thread ends, others may fetch what it was.
    fn drop(&mut self) {
        self.shared.downloads.leave(self.info.id);
    }
}

impl PeerCtx {
    /// Everything this (the peer's reader) thread sends answers the peer's
    /// own traffic, so it waits for room in the peer's queue: a peer that
    /// asks for more than it reads stalls only its own link (and is
    /// dropped if it stays stalled), never the node. Never called with the
    /// state lock held.
    fn send(&self, m: Message) {
        let _ = self.reply(encode(&m));
    }

    /// Ask for the headers that follow our chain, or `after`, if this peer
    /// has that one.
    fn ask_for_headers(&self, after: Option<Hash512>) {
        let mut locator: Vec<Hash512> = after.into_iter().collect();
        {
            // Blocks are counted under this lock too, so the count is the
            // one of the chain asked about.
            let st = self.shared.lock();
            locator.extend(st.chain.locator());
            let taken = self.shared.blocks_taken.load(Ordering::Relaxed);
            self.asked_at.set(taken);
        }
        locator.truncate(MAX_LOCATOR);
        self.headers_requested.set(true);
        self.send(Message::GetHeaders { locator });
    }

    /// This peer has nothing more to send us for now: no header page asked
    /// for and unanswered, none to ask for, and no block queued, in flight
    /// or waiting in the backlog.
    fn caught_up(&self) -> bool {
        !self.headers_requested.get() && !self.sync.more_headers && !self.fetching()
    }

    /// It has blocks we want, still to come from it or from another peer.
    fn fetching(&self) -> bool {
        let s = &self.sync;
        !(s.in_flight.is_empty() && s.queue.is_empty() && s.backlog.is_empty())
    }

    /// Note how far we are with this peer, for the node's own miner.
    fn note_sync(&mut self) {
        let caught_up = self.caught_up();
        self.unfinished &= !caught_up;
        self.note(if !self.got_version {
            PeerSync::Connecting
        } else if caught_up {
            PeerSync::Done
        } else if self.unfinished || self.fetching() {
            PeerSync::Fetching
        } else {
            PeerSync::Asked
        });
    }

    fn note(&mut self, sync: PeerSync) {
        let before = std::mem::replace(&mut self.noted, sync);
        if before == sync {
            return;
        }
        if before == PeerSync::Connecting {
            self.shared.established.fetch_add(1, Ordering::SeqCst);
        }
        let asked_at = self.asked_at.get();
        self.shared.touch_peer(self.info.id, |p| {
            (p.sync, p.asked_at) = (sync, asked_at);
        });
    }

    /// Once caught up with this peer, ask for the transactions it announced
    /// while we were still downloading (which we couldn't have checked).
    /// If some of what it announced didn't fit, ask it to announce its pool
    /// again (no more often than [`GETPOOL_INTERVAL`]; a request too soon
    /// waits for a later catch-up, at the next block).
    fn flush_announced(&mut self) {
        if !self.caught_up() {
            return;
        }
        if !self.announced.is_empty() {
            let st = self.shared.lock();
            let want: Vec<Hash512> = self
                .announced
                .drain()
                .filter(|id| !st.mempool.contains(id) && !st.deferred.contains(id))
                .collect();
            drop(st);
            for chunk in want.chunks(MAX_INV) {
                self.send(Message::GetTxs(chunk.to_vec()));
            }
        }
        // Sent after the `GetTxs`: the peer answers in order, so what those
        // fetch is in our pool before its new announcement arrives, and
        // isn't asked for twice.
        if self.announced_overflow
            && self
                .getpool_sent
                .is_none_or(|t| t.elapsed() >= GETPOOL_INTERVAL)
        {
            self.announced_overflow = false;
            self.getpool_sent = Some(Instant::now());
            self.send(Message::GetPool);
        }
    }

    /// Transactions are relayed on this link (full-relay, both sides).
    fn relays_gossip(&self) -> bool {
        self.shared
            .peers
            .lock()
            .unwrap()
            .get(&self.info.id)
            .is_some_and(|p| p.relay_gossip)
    }

    /// Announce our whole pool to this peer, split at `MAX_INV`.
    fn announce_pool(&self) {
        let ids: Vec<Hash512> = self
            .shared
            .lock()
            .mempool
            .in_arrival_order()
            .iter()
            .map(|t| t.txid())
            .collect();
        for m in inv_tx_messages(&ids) {
            self.send(m);
        }
    }

    /// [`send`](Self::send) an encoded message; `Err` once the peer is
    /// gone.
    fn reply(&self, m: Encoded) -> Result<(), ()> {
        let timeout = self.shared.config.send_stall_timeout;
        match self.queue.push_wait(m, timeout) {
            Ok(()) => Ok(()),
            Err(e) => {
                if e == QueueError::Full {
                    log!(self.shared, "peer {} stalled; disconnecting", self.info.id);
                    self.shared.disconnect(self.info.id);
                }
                Err(())
            }
        }
    }

    /// Request the next batch of queued blocks, or the next round of
    /// headers once the queue has drained. Stands by while another peer is
    /// fetching the next block.
    fn pump(&mut self) {
        self.standby = false;
        let window = self.shared.config.download_window.max(1);
        loop {
            // Refill the download window from the backlog.
            while self.sync.queue.len() + self.sync.in_flight.len() < window {
                let Some(h) = self.sync.backlog.pop_front() else {
                    break;
                };
                self.sync.queue.push_back(h);
            }
            if !self.sync.in_flight.is_empty() {
                return;
            }
            let mut want = vec![];
            let granted = {
                let st = self.shared.lock();
                while want.len() < MAX_BLOCK_REQUEST {
                    let Some(h) = self.sync.queue.pop_front() else {
                        break;
                    };
                    if st.chain.contains(&h) {
                        self.sync.scheduled.remove(&h); // arrived via another peer
                    } else {
                        want.push(h);
                    }
                }
                // Still under the chain's lock: a block another peer just
                // delivered is stored before its claim is released, so it
                // is never seen as neither.
                self.shared
                    .downloads
                    .request(self.info.id, &want, Instant::now())
            };
            for h in want.drain(granted..).rev() {
                self.sync.queue.push_front(h);
                self.standby = granted == 0;
            }
            if self.standby {
                return;
            }
            if !want.is_empty() {
                self.sync.in_flight.extend(want.iter().copied());
                self.send(Message::GetBlocks(want));
                return;
            }
            // Nothing to fetch in the window (all already stored): continue
            // with the backlog, if any.
            if self.sync.queue.is_empty() && self.sync.backlog.is_empty() {
                break;
            }
        }
        if self.sync.more_headers {
            self.sync.more_headers = false;
            self.ask_for_headers(self.sync.continue_from);
        }
    }

    fn handle(&mut self, msg: Message) -> Verdict {
        let sh = self.shared.clone();
        if !self.got_version && !matches!(msg, Message::Version { .. }) {
            return Verdict::Disconnect("first message was not Version".into());
        }
        match msg {
            Message::Version {
                best_height,
                user_agent,
                listen_port,
                block_relay_only,
                ..
            } => {
                if self.got_version {
                    // The link's terms are set once; a repeat changes nothing.
                    log!(sh, "peer {} repeated Version; ignored", self.info.id);
                    return Verdict::Ok;
                }
                self.got_version = true;
                // An inbound peer's declaration was applied when it was
                // registered. An outbound link's type is ours (the slot we
                // dialled it for); gossip on a full-relay one starts only
                // now, and only if the responder didn't ask for none.
                if !self.info.inbound && !self.info.block_relay_only && !block_relay_only {
                    sh.touch_peer(self.info.id, |p| p.relay_gossip = true);
                }
                log!(
                    sh,
                    "peer {} is {user_agent:?} at height {best_height}",
                    self.info.id
                );
                self.ask_for_headers(None);
                self.on_version_listen(listen_port);
                // Tell a full-relay peer what the pool holds (after a
                // restart, what it reloaded): it fetches what it lacks.
                if self.relays_gossip() {
                    self.announce_pool();
                }
            }
            // No transaction or address relay on block-relay-only links.
            Message::GetAddr
            | Message::GetPool
            | Message::Addr(_)
            | Message::InvTx(_)
            | Message::GetTxs(_)
            | Message::Tx(_)
                if self.info.block_relay_only => {}
            Message::GetAddr => {
                // Once per connection, so a peer can't map our whole book.
                if !self.getaddr_answered {
                    self.getaddr_answered = true;
                    let sample = sh.addrs.lock().unwrap().sample(MAX_ADDR, now_secs());
                    self.send(Message::Addr(sample));
                }
            }
            Message::Addr(list) => self.on_addr(list),
            Message::GetPool => {
                // Rationed: a peer asking more often is ignored.
                if self.relays_gossip()
                    && self
                        .getpool_answered
                        .is_none_or(|t| t.elapsed() >= GETPOOL_INTERVAL / 2)
                {
                    self.getpool_answered = Some(Instant::now());
                    self.announce_pool();
                }
            }
            Message::Ping(n) => self.send(Message::Pong(n)),
            Message::Pong(_) => {}
            Message::GetHeaders { locator } => {
                let hs = {
                    let st = sh.lock();
                    let fork = st.chain.find_fork(&locator);
                    st.chain
                        .headers_after(fork, sh.config.headers_batch.min(MAX_HEADERS))
                };
                self.send(Message::Headers(hs));
            }
            Message::Headers(hs) => {
                self.headers_requested.set(false);
                self.unfinished |= hs.len() == MAX_HEADERS;
                let v = self.on_headers(hs);
                self.flush_announced();
                return v;
            }
            Message::GetBlocks(hashes) => {
                let mut missing = vec![];
                let mut seen = HashSet::new();
                for h in hashes {
                    if !seen.insert(h) {
                        continue;
                    }
                    let b = sh.lock().chain.block(&h);
                    match b {
                        Some(b) => {
                            if self.reply(encode(&Message::Block(b))).is_err() {
                                return Verdict::Ok;
                            }
                        }
                        None => missing.push(h),
                    }
                }
                if !missing.is_empty() {
                    self.send(Message::NotFound(missing));
                }
            }
            Message::Block(b) => {
                let v = self.on_block(b);
                self.flush_announced();
                return v;
            }
            Message::NotFound(hs) => {
                for h in hs {
                    if self.sync.in_flight.remove(&h) {
                        self.sync.scheduled.remove(&h);
                        sh.downloads
                            .finished(self.info.id, &h, false, Instant::now());
                    }
                }
                self.pump();
            }
            Message::InvTx(ids) => {
                let st = sh.lock();
                let want: Vec<_> = ids
                    .into_iter()
                    .filter(|id| !st.mempool.contains(id) && !st.deferred.contains(id))
                    .collect();
                drop(st);
                // Still downloading from this peer: what it announces may
                // spend outputs in blocks we don't have yet. Remember it
                // (boundedly) and ask once caught up.
                if !self.caught_up() {
                    let cap = sh.config.max_announced_while_syncing;
                    for id in want {
                        if self.announced.len() < cap {
                            self.announced.insert(id);
                        } else if !self.announced.contains(&id) {
                            // Asked for again, whole, once caught up.
                            self.announced_overflow = true;
                        }
                    }
                } else if !want.is_empty() {
                    self.send(Message::GetTxs(want));
                }
            }
            Message::GetTxs(ids) => {
                // Each transaction is sent at most once per request, from
                // the pool's shared encoding, and waits for queue room.
                let mut missing = vec![];
                let mut seen = HashSet::new();
                for id in ids {
                    if !seen.insert(id) {
                        continue;
                    }
                    let tx = sh.encoded_tx(&id);
                    match tx {
                        Some(m) => {
                            if self.reply(m).is_err() {
                                return Verdict::Ok;
                            }
                        }
                        None => missing.push(id),
                    }
                }
                if !missing.is_empty() {
                    self.send(Message::NotFound(missing));
                }
            }
            Message::Tx(tx) => {
                let res = {
                    let mut guard = sh.lock();
                    let st = &mut *guard;
                    // Admission stops when shutdown begins (checked under the
                    // state lock), so the final save holds everything
                    // accepted.
                    if sh.shutdown.load(Ordering::SeqCst) {
                        return Verdict::Ok;
                    }
                    let r = st.mempool.add(tx.clone(), &mut st.chain);
                    match &r {
                        Ok(_) => sh.changed.notify_all(),
                        // Refused for where the chain is (we may still be
                        // catching up, or a coinbase or timelock may not be
                        // due): kept and tried again at each new tip.
                        Err(e) if crate::mempool::Deferred::is_height_dependent(e) => {
                            let h = st.chain.height();
                            st.deferred.defer(tx, h);
                        }
                        Err(_) => {}
                    }
                    r
                };
                match res {
                    Ok(txid) => {
                        log!(
                            sh,
                            "accepted tx {}… from peer {}",
                            &txid.to_hex()[..12],
                            self.info.id
                        );
                        sh.touch_peer(self.info.id, |p| p.last_tx = Some(Instant::now()));
                        sh.broadcast_tx(&Message::InvTx(vec![txid]), Some(self.info.id));
                    }
                    // A forged signature can't be explained by a race or a
                    // reorg: the peer relayed something it never checked.
                    Err(MempoolError::Invalid(ChainError::BadSignature { .. })) => {
                        return Verdict::Misbehaved("relayed tx with invalid signature".into());
                    }
                    // Likewise a claim whose proof fails (it is bound to the
                    // txid) or whose entry isn't in the fixed snapshot. Each
                    // costs tens of milliseconds to reject, so relaying them
                    // is not free. (An already-claimed entry can be an
                    // honest race, and is not misbehaviour.)
                    Err(MempoolError::Invalid(
                        ChainError::BadClaimProof { .. } | ChainError::BadSnapshotProof,
                    )) => {
                        return Verdict::Misbehaved("relayed an invalid claim".into());
                    }
                    Err(_) => {}
                }
            }
        }
        Verdict::Ok
    }

    /// The peer told us where it listens. For an outbound peer we already
    /// know (we dialled it); ask it for addresses. For an inbound peer this
    /// is a self-announcement: record it and relay it to a couple of peers.
    fn on_version_listen(&mut self, listen_port: u16) {
        let sh = self.shared.clone();
        if self.info.block_relay_only {
            // Not recorded, relayed or queried: a block-relay-only link
            // stays out of address gossip entirely.
            return;
        }
        if listen_port != 0 {
            let la = SocketAddr::new(self.info.addr.ip(), listen_port);
            self.info.listen_addr = Some(la);
            if let Some(p) = sh.peers.lock().unwrap().get_mut(&self.info.id) {
                p.info.listen_addr = Some(la);
            }
            if self.info.inbound {
                let pa = PeerAddr {
                    addr: la,
                    node_id: Some(self.info.identity),
                    last_seen: now_secs(),
                };
                let fresh =
                    sh.addrs
                        .lock()
                        .unwrap()
                        .add(pa.clone(), self.info.addr.ip(), now_secs());
                if fresh {
                    sh.send_to_random(&Message::Addr(vec![pa]), ADDR_RELAY_FANOUT, self.info.id);
                }
            }
        }
        if !self.info.inbound {
            self.send(Message::GetAddr);
        }
    }

    fn on_addr(&mut self, list: Vec<PeerAddr>) {
        let sh = self.shared.clone();
        let now = now_secs();
        let elapsed = self.addr_refill.elapsed().as_secs_f64();
        self.addr_refill = Instant::now();
        self.addr_tokens = (self.addr_tokens + elapsed * ADDR_RATE_PER_SEC).min(ADDR_BURST);
        let relayable = list.len() <= ADDR_RELAY_MAX_BATCH;
        let mut relay = vec![];
        let mut book = sh.addrs.lock().unwrap();
        for pa in list {
            if self.addr_tokens < 1.0 {
                break; // over the rate limit: the rest is dropped
            }
            self.addr_tokens -= 1.0;
            if Some(pa.addr) == sh.local_addr || pa.node_id == Some(sh.node_id) {
                continue;
            }
            // `add` validates the timestamp; freshness is checked only for
            // accepted entries, with overflow-safe arithmetic.
            if book.add(pa.clone(), self.info.addr.ip(), now)
                && relayable
                && is_fresh(pa.last_seen, now, ADDR_RELAY_FRESH_SECS)
            {
                relay.push(pa);
            }
        }
        drop(book);
        if !relay.is_empty() {
            sh.send_to_random(&Message::Addr(relay), ADDR_RELAY_FANOUT, self.info.id);
        }
    }

    fn on_headers(&mut self, hs: Vec<crate::block::BlockHeader>) -> Verdict {
        let sh = self.shared.clone();
        let Some(last) = hs.last().map(|h| h.hash()) else {
            // Empty page: the peer has nothing beyond our locator. Whatever
            // is still pending never overtook our chain; drop it. Unless it
            // is held for the minimum work: the peer may still be syncing
            // itself, and its next header continues from there.
            self.sync.more_headers = false;
            self.sync.continue_from = None;
            let tip_work = sh.lock().chain.tip_work();
            if self.sync.pending_verified > 0 && tip_work < sh.config.min_chain_work {
                sh.warn_low_work(self.sync.pending_work);
            } else {
                self.sync.clear_pending();
            }
            self.pump();
            return Verdict::Ok;
        };
        let new: Vec<_> = {
            let st = sh.lock();
            // New = neither stored, nor already scheduled for download, nor
            // pending.
            let first_new = hs.iter().position(|h| {
                let hash = h.hash();
                !st.chain.contains(&hash)
                    && !self.sync.scheduled.contains_key(&hash)
                    && !self.sync.pending_index.contains_key(&hash)
            });
            match first_new {
                Some(i) => hs[i..].to_vec(),
                None => vec![],
            }
        };
        if new.is_empty() && self.sync.pending_index.contains_key(&last) {
            // A page of the pending branch again. If it reaches the end (we
            // asked twice), what follows has been asked for. If not, the
            // peer no longer has our branch's end: go on along its chain to
            // where it leaves ours.
            if self.sync.pending.last().map(|h| h.hash()) != Some(last) {
                self.sync.continue_from = Some(last);
                self.sync.more_headers = true;
                self.pump();
            }
            return Verdict::Ok;
        }
        if new.is_empty() {
            // Every header is already known, but the peer's branch may
            // continue past this page (e.g. it was stored as a side branch).
            // Ask from its last header, unless that is exactly where we
            // asked from last time (no progress).
            let progressed = self.sync.continue_from != Some(last);
            self.sync.continue_from = Some(last);
            self.sync.more_headers = progressed;
            self.pump();
            return Verdict::Ok;
        }
        // Either this page continues this peer's pending branch (then only
        // the page is checked, against the header it follows, which is the
        // branch's last unless the peer reorganised), or it starts afresh
        // from a stored block.
        let follows = self.sync.pending_index.get(&new[0].prev).copied();
        let continues_pending = follows.is_some();
        if let Some(i) = follows {
            self.sync.truncate_pending(i + 1);
        } else if self.sync.pending_verified > 0 && {
            let prev = &new[0].prev;
            !sh.lock().chain.contains(prev) && !self.sync.scheduled.contains_key(prev)
        } {
            // Ahead of the held branch, such as a new tip announced while
            // we are still going through it: carry on from where we are,
            // rather than from our own tip again.
            if hs.len() == 1 {
                self.sync.continue_from = self.sync.pending.last().map(|h| h.hash());
                self.sync.more_headers = true;
                self.pump();
            }
            return Verdict::Ok;
        } else {
            self.sync.clear_pending();
        }
        let page_work = new.iter().fold(0u128, |w, h| {
            w.saturating_add(crate::block::work_for_target(h.target))
        });
        let (pre, base_height, base_work, tip_work, block1) = {
            let st = sh.lock();
            if continues_pending {
                let prev = self.sync.pending.last().expect("non-empty");
                let block1 = self.sync.pending_block1;
                (
                    st.chain
                        .precheck_extension(prev, self.sync.pending_tip_height, &new, block1),
                    self.sync.pending_tip_height,
                    self.sync.pending_work,
                    st.chain.tip_work(),
                    block1,
                )
            } else if let Some(sc) = self.sync.scheduled.get(&new[0].prev) {
                // Extends a header whose body is still on its way: check
                // against it rather than treating the page as an orphan
                // (which would re-fetch, and re-verify, what's scheduled).
                (
                    st.chain
                        .precheck_extension(&sc.header, sc.height, &new, sc.block1),
                    sc.height,
                    sc.work,
                    st.chain.tip_work(),
                    sc.block1,
                )
            } else {
                (
                    st.chain.precheck_headers(&new),
                    st.chain.height_of(&new[0].prev).unwrap_or(0),
                    st.chain.work_of(&new[0].prev).unwrap_or(0),
                    st.chain.tip_work(),
                    st.chain.branch_block1_time(&new[0]),
                )
            }
        };
        match pre {
            Ok(()) => {}
            Err(ChainError::Orphan) => {
                // An announcement for a block whose parent we lack: find
                // the fork point with a locator.
                if hs.len() == 1 {
                    self.ask_for_headers(None);
                }
                return Verdict::Ok;
            }
            Err(e) => return Verdict::Misbehaved(format!("bad headers: {e}")),
        }
        // Work the branch claims, from its (pre-checked) targets. PoW is not
        // evaluated until this exceeds our tip's work.
        let claimed = base_work.saturating_add(page_work);
        let run_len = self.sync.pending.len() + new.len();
        if claimed <= tip_work {
            if run_len - self.sync.pending_verified > sh.config.max_pending_headers {
                self.sync.clear_pending();
                return Verdict::Disconnect(format!(
                    "{run_len} headers without overtaking our chain's work"
                ));
            }
            log!(
                sh,
                "peer {}: {run_len} header(s) on a branch with less work than ours; not fetching yet",
                self.info.id
            );
            // base_height is the height just before this page.
            self.sync.pending_tip_height = base_height + new.len() as u32;
            let len = self.sync.pending.len();
            self.sync.pending.extend(new);
            self.sync.index_pending(len);
            self.sync.pending_work = claimed;
            self.sync.pending_block1 = block1;
            self.sync.continue_from = Some(last);
            self.sync.more_headers = true;
            self.pump();
            return Verdict::Ok;
        }
        let new_len = new.len();
        let pending_len = self.sync.pending.len();
        let verified = self.sync.pending_verified;
        let mut run = std::mem::take(&mut self.sync.pending);
        run.extend(new);
        if verified > 0 {
            self.sync.released = self.sync.released.max(run.len());
        }
        // Memory cap on verified-but-unfetched headers. The largest run the
        // work gate can hand us is `max_pending_headers` buffered headers
        // plus one page, so an honest heavier fork always fits; one more
        // page of slack covers new-tip announcements during a long
        // download. A held branch may be longer: it has shown the PoW for
        // it. Only a peer pushing beyond that is dropped.
        let cap = sh.config.max_pending_headers + 2 * MAX_HEADERS + self.sync.released;
        if self.sync.scheduled.len() + run.len() > cap {
            return Verdict::Disconnect(format!(
                "{} verified headers awaiting download",
                self.sync.scheduled.len() + run.len()
            ));
        }
        // The run ends here, with total work `claimed`.
        let end_height = base_height + new_len as u32;
        // Noted now: a full page can take minutes to check.
        self.note(PeerSync::Fetching);
        // PoW only for headers not already verified, or being verified, by
        // another peer's sync. Expensive part, done without holding the
        // state lock, one header per worker at a time.
        let checked = sh.pow_checks.check(
            &run[verified..],
            pow::worker_stats().0,
            |ids| {
                let st = sh.lock();
                ids.iter()
                    .map(|h| st.chain.is_pow_verified(h) || st.chain.contains(h))
                    .collect()
            },
            |need| {
                sh.pow_headers
                    .fetch_add(need.len() as u64, Ordering::Relaxed);
                pow::verify_headers(need, &sh.config.params.pow)
            },
            |ids| sh.lock().chain.mark_pow_verified(ids.iter().copied()),
        );
        match checked {
            Ok(()) => {}
            Err(pow::VerifyError::Invalid(i)) => {
                return Verdict::Misbehaved(format!("header {i} of a batch fails proof-of-work"));
            }
            Err(pow::VerifyError::Internal) => {
                // Our verifier failed, not the peer: cache and schedule
                // nothing, keep the connection, and ask again later.
                eprintln!(
                    "PoW verification failed internally; dropping {} header(s) from peer {}",
                    run.len(),
                    self.info.id
                );
                self.sync.clear_pending();
                self.sync.continue_from = None;
                self.sync.more_headers = true;
                self.pump();
                return Verdict::Ok;
            }
        }
        // More work than our chain, all of it proven, but still less than
        // any chain we should start from: hold it, and see what follows.
        // (Once our own chain has the minimum, so does any that beats it.)
        if claimed < sh.config.min_chain_work {
            log!(
                sh,
                "peer {}: holding {} header(s) with work {claimed}, below the minimum {}",
                self.info.id,
                run.len(),
                sh.config.min_chain_work
            );
            self.sync.pending_verified = run.len();
            self.sync.pending = run;
            self.sync.index_pending(pending_len);
            self.sync.pending_tip_height = end_height;
            self.sync.pending_work = claimed;
            self.sync.pending_block1 = block1;
            self.sync.continue_from = Some(last);
            self.sync.more_headers = true;
            self.pump();
            return Verdict::Ok;
        }
        self.sync.clear_pending();
        // Each header's height and cumulative work, from the end back. Only
        // now: a held branch comes this way with every page, and mustn't be
        // gone through again each time.
        let start_height = end_height + 1 - run.len() as u32;
        let mut works = vec![0u128; run.len()];
        let mut w = claimed;
        for (k, h) in run.iter().enumerate().rev() {
            sh.headers_totalled.fetch_add(1, Ordering::Relaxed);
            works[k] = w;
            w = w.saturating_sub(crate::block::work_for_target(h.target));
        }
        let hashes: Vec<_> = run.iter().map(|h| h.hash()).collect();
        log!(sh, "peer {}: {} new header(s)", self.info.id, hashes.len());
        for (k, h) in run.into_iter().enumerate() {
            let hash = hashes[k];
            self.sync.scheduled.insert(
                hash,
                Scheduled {
                    header: h,
                    height: start_height + k as u32,
                    work: works[k],
                    block1,
                },
            );
            self.sync.backlog.push_back(hash);
        }
        self.sync.continue_from = Some(last);
        self.sync.more_headers = true;
        self.pump();
        Verdict::Ok
    }

    fn on_block(&mut self, block: Block) -> Verdict {
        let sh = self.shared.clone();
        let hash = block.hash();
        // Only bodies we asked for are processed. Blocks are fetched solely
        // through the header-first path, which has already applied the
        // claimed-work gate and verified the PoW; an unsolicited body would
        // bypass both (PoW evaluation under the chain lock, then storage).
        let pow_checked = if self.sync.in_flight.remove(&hash) {
            self.sync.scheduled.remove(&hash).is_some()
        } else {
            log!(
                sh,
                "peer {}: ignoring unrequested block {}…",
                self.info.id,
                &hash.to_hex()[..12]
            );
            self.pump();
            return Verdict::Ok;
        };
        let header = block.header.clone();
        let mut entered = vec![];
        let res = {
            let mut guard = sh.lock();
            let st = &mut *guard;
            // No block is taken once shutdown begins (checked under the
            // state lock, like admission), so the final save and the
            // database close see a still chain.
            if sh.shutdown.load(Ordering::SeqCst) {
                return Verdict::Ok;
            }
            if pow_checked {
                // Before it was scheduled. On a long branch the cache may
                // have dropped it since.
                st.chain.mark_pow_verified([hash]);
            }
            let r = st.chain.submit_block(block, Some(now_secs()));
            if r.is_ok() {
                sh.blocks_taken.fetch_add(1, Ordering::Relaxed);
            }
            if let Ok(Accepted::NewTip { .. }) = r {
                entered = st.on_new_tip();
                sh.tip_epoch.fetch_add(1, Ordering::SeqCst);
                sh.changed.notify_all();
            }
            r
        };
        self.unfinished |= res.is_ok();
        // Released only now that it is stored (or refused).
        sh.downloads
            .finished(self.info.id, &hash, res.is_ok(), Instant::now());
        if !entered.is_empty() {
            for m in inv_tx_messages(&entered) {
                sh.broadcast_tx(&m, None);
            }
        }
        let verdict = match res {
            Ok(Accepted::NewTip {
                height,
                reorg_depth,
            }) => {
                log!(
                    sh,
                    "tip {height} {}… (reorg {reorg_depth}) from peer {}",
                    &hash.to_hex()[..12],
                    self.info.id
                );
                sh.touch_peer(self.info.id, |p| p.last_block = Some(Instant::now()));
                sh.broadcast(&Message::Headers(vec![header]), Some(self.info.id));
                Verdict::Ok
            }
            Ok(_) => Verdict::Ok,
            Err(ChainError::Orphan) => {
                self.ask_for_headers(None);
                Verdict::Ok
            }
            // Clock skew is not misbehaviour.
            Err(ChainError::TimeTooNew) => Verdict::Ok,
            // Our disk failed; the peer did nothing wrong. The chain now
            // refuses further work until the node is restarted.
            Err(ChainError::Storage(e)) => {
                eprintln!("FATAL: chain storage failed: {e}. Restart the node to recover.");
                Verdict::Ok
            }
            Err(e) => Verdict::Misbehaved(format!("invalid block {}…: {e}", &hash.to_hex()[..12])),
        };
        self.pump();
        verdict
    }
}

/// A peer's stream, counting the bytes read from it as they arrive.
struct Counted<'a> {
    stream: &'a TcpStream,
    count: &'a AtomicU64,
}

impl io::Read for Counted<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.stream.read(buf)?;
        self.count.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}

/// Whether `stream` has something to read (or has ended) within `wait`.
/// Reads nothing, so a record is never left half read.
fn readable_within(stream: &TcpStream, wait: Duration) -> io::Result<bool> {
    stream.set_read_timeout(Some(wait.max(Duration::from_millis(1))))?;
    let r = stream.peek(&mut [0]);
    stream.set_read_timeout(Some(IDLE_TIMEOUT))?;
    match r {
        Ok(_) => Ok(true),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut | io::ErrorKind::Interrupted
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(e),
    }
}

fn writer_loop(
    shared: Arc<Shared>,
    id: u64,
    mut stream: TcpStream,
    mut cs: CipherState,
    queue: Arc<SendQueue>,
) {
    while let Some(msg) = queue.pop() {
        let ok = cs.write_record(&mut stream, &msg).is_ok();
        queue.written(msg.len());
        if !ok {
            break;
        }
    }
    shared.disconnect(id);
}

/// Register an established connection and run its reader loop.
///
/// An inbound peer is only registered once its first message, a `Version`,
/// has arrived (`version`): that declares the link's relay mode, so it is
/// known before any gossip is sent, and only a peer that wants a lasting
/// connection can claim an inbound slot (and evict for one).
fn run_peer(
    shared: Arc<Shared>,
    stream: TcpStream,
    est: Established,
    inbound: bool,
    block_relay_only: bool,
    version: Option<Message>,
) -> Result<PeerInfo, NodeError> {
    let addr = canonical_endpoint(stream.peer_addr()?);
    let identity = est.peer_address();
    let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
    let info = PeerInfo {
        id,
        addr,
        identity,
        inbound,
        listen_addr: None,
        block_relay_only,
    };
    let queue = SendQueue::new(shared.config.send_budget);
    // Our Version is queued before the peer is visible to any broadcast, so
    // it is always the first message on the link.
    let _ = queue.push(encode(
        &shared.version_message(block_relay_only && !inbound),
    ));
    {
        let mut peers = shared.peers.lock().unwrap();
        if shared.shutdown.load(Ordering::Relaxed) {
            return Err(NodeError::ShuttingDown);
        }
        // One link per identity. A node sends its `Version` only on a link
        // it has registered, and we wait for an inbound peer's. So if one
        // we already list gets here, it has given its old link up: it lost
        // power, or its network changed, and we never saw the link close.
        // We close it now, or the peer would be refused until it timed out.
        //
        // The exception is two nodes that dial each other at once: each has
        // registered its own dial when the other's arrives. The old link is
        // then one we dialled, whose `Version` the peer may still be
        // waiting for, so not older than a handshake may take.
        let old = peers.values().find(|p| p.info.identity == identity);
        let crossed = |p: &PeerHandle| {
            !p.info.inbound && p.connected_at.elapsed() < shared.config.handshake_timeout
        };
        if old.is_some_and(|p| !inbound || crossed(p)) {
            let _ = stream.shutdown(Shutdown::Both);
            return Err(NodeError::AlreadyConnected(identity));
        }
        let old = old.map(|p| p.info.id);
        if let Some(p) = old.and_then(|id| peers.remove(&id)) {
            let _ = p.stream.shutdown(Shutdown::Both);
            log!(
                shared,
                "peer {} ({}) connected again, from {addr}: old link closed",
                p.info.id,
                p.info.addr
            );
        }
        // Then the new link is admitted like any other. If the old one was
        // inbound, that leaves its slot free. If we had dialled it, the new
        // one needs a slot that another peer may have to give up.
        if inbound {
            let inbound_now = peers.values().filter(|p| p.info.inbound).count();
            if inbound_now >= shared.config.max_inbound {
                // Full: this newcomer has completed a handshake (paid for
                // the puzzle and a signature), so it may displace an
                // unprotected inbound peer, chosen for diversity.
                let cands: Vec<EvictionCandidate> = peers
                    .values()
                    .filter(|p| p.info.inbound)
                    .map(|p| EvictionCandidate {
                        id: p.info.id,
                        connected_at: p.connected_at,
                        netgroup: netgroup(&p.info.addr.ip()),
                        last_block: p.last_block,
                        last_tx: p.last_tx,
                    })
                    .collect();
                match select_eviction(cands, &shared.eviction_key) {
                    Some(victim) => {
                        if let Some(v) = peers.remove(&victim) {
                            let _ = v.stream.shutdown(Shutdown::Both);
                            log!(shared, "evicted inbound peer {victim} to admit {addr}");
                        }
                    }
                    None => {
                        let _ = stream.shutdown(Shutdown::Both);
                        return Err(NodeError::TooManyPeers);
                    }
                }
            }
        }
        peers.insert(
            id,
            PeerHandle {
                info: info.clone(),
                queue: queue.clone(),
                stream: stream.try_clone()?,
                connected_at: Instant::now(),
                last_block: None,
                last_tx: None,
                // Inbound: the peer's Version is already known. Outbound:
                // off until the responder's Version allows it.
                relay_gossip: inbound && !block_relay_only,
                sync: PeerSync::default(),
                asked_at: 0,
            },
        );
    }
    log!(
        shared,
        "connected peer {id} {addr} id {} ({})",
        &identity.encode()[4..12],
        if inbound { "in" } else { "out" }
    );

    let Established { send, mut recv, .. } = est;
    let wstream = stream.try_clone()?;
    let sh = shared.clone();
    let wqueue = queue.clone();
    thread::spawn(move || writer_loop(sh, id, wstream, send, wqueue));
    let rqueue = queue;

    let sh = shared.clone();
    let info2 = info.clone();
    let rstream = stream;
    let received = Arc::new(AtomicU64::new(0));
    shared.downloads.join(id, received.clone());
    let _ = rstream.set_read_timeout(Some(IDLE_TIMEOUT));
    thread::spawn(move || {
        let mut ctx = PeerCtx {
            shared: sh.clone(),
            info: info2.clone(),
            sync: SyncState::default(),
            addr_tokens: ADDR_BURST,
            addr_refill: Instant::now(),
            getaddr_answered: false,
            got_version: false,
            noted: PeerSync::default(),
            unfinished: false,
            queue: rqueue,
            standby: false,
            headers_requested: std::cell::Cell::new(false),
            asked_at: std::cell::Cell::new(0),
            announced: HashSet::new(),
            announced_overflow: false,
            getpool_sent: None,
            getpool_answered: None,
        };
        let mut first = version;
        let mut last_heard = Instant::now();
        let mut next_look = Instant::now();
        loop {
            // Standing by, it looks between messages whether its blocks have
            // arrived from the peer fetching them, or are its to fetch.
            if ctx.standby && first.is_none() {
                // By the clock, not when the link is quiet: a peer with
                // other things to say must still get to take over.
                let now = Instant::now();
                if now >= next_look {
                    next_look = now + STANDBY_TICK;
                    ctx.pump();
                    ctx.flush_announced();
                    ctx.note_sync();
                    continue;
                }
                match readable_within(&rstream, next_look - now) {
                    Ok(true) => {}
                    Ok(false) if last_heard.elapsed() < IDLE_TIMEOUT => continue,
                    Ok(false) => {
                        log!(sh, "peer {} closed: idle", info2.id);
                        break;
                    }
                    Err(e) => {
                        log!(sh, "peer {} closed: {e}", info2.id);
                        break;
                    }
                }
            }
            last_heard = Instant::now();
            let msg = if let Some(m) = first.take() {
                m
            } else {
                let mut counted = Counted {
                    stream: &rstream,
                    count: &received,
                };
                let rec = match recv.read_record(&mut counted) {
                    Ok(r) => r,
                    Err(e) => {
                        log!(sh, "peer {} closed: {e}", info2.id);
                        break;
                    }
                };
                match Message::decode(&rec) {
                    Ok(m) => m,
                    Err(e) => {
                        sh.ban(&info2, &format!("undecodable message: {e}"));
                        break;
                    }
                }
            };
            match ctx.handle(msg) {
                Verdict::Ok => ctx.note_sync(),
                Verdict::Misbehaved(why) => {
                    sh.ban(&info2, &why);
                    break;
                }
                Verdict::Disconnect(why) => {
                    log!(sh, "disconnecting peer {}: {why}", info2.id);
                    break;
                }
            }
        }
        sh.disconnect(info2.id);
    });
    Ok(info)
}

fn accept_loop(shared: Arc<Shared>, listener: TcpListener) {
    while !shared.shutdown.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, addr)) => {
                // A full node still accepts handshakes (bounded by the
                // handshake slots); whether the newcomer gets a peer's
                // place, by evicting someone, is decided after it has paid
                // for the handshake.
                if shared.is_banned(&addr.ip()) {
                    continue; // dropped
                }
                let Ok(Some(slot)) = shared.handshakes.enter(
                    &addr.ip(),
                    &stream,
                    shared.config.handshake_first_timeout,
                    shared.config.handshake_timeout,
                ) else {
                    continue; // dropped
                };
                let sh = shared.clone();
                thread::spawn(move || {
                    let hs = (|| -> Result<(Established, Message, bool), NodeError> {
                        stream.set_nonblocking(false)?;
                        let mut timed = DeadlineStream::new(&stream, slot.deadline());
                        let mut est =
                            handshake::respond_staged(&mut timed, &sh.handshake_config(), &slot)
                                .map_err(NodeError::Handshake)?;
                        // Wait for the dialler's Version, within the handshake
                        // timeout and still holding a handshake slot. Until
                        // then the peer isn't registered: it gets no gossip
                        // and can't evict anyone. A feeler, which hangs up
                        // after the handshake, never gets past this point.
                        let rec = est
                            .recv
                            .read_record_within(&mut timed, MAX_VERSION_LEN)
                            .map_err(|e| NodeError::Protocol(format!("no Version: {e}")))?;
                        // The link's own write timeout, in place of what the
                        // deadline left (run_peer sets the read one).
                        stream.set_write_timeout(Some(sh.config.handshake_timeout))?;
                        match Message::decode(&rec) {
                            Ok(
                                m @ Message::Version {
                                    block_relay_only, ..
                                },
                            ) => Ok((est, m, block_relay_only)),
                            Ok(_) => {
                                Err(NodeError::Protocol("first message was not Version".into()))
                            }
                            Err(e) => Err(NodeError::Protocol(format!("undecodable Version: {e}"))),
                        }
                    })();
                    let res = hs.and_then(|(est, version, block_relay_only)| {
                        // Evicted since its last read: its stream is closed,
                        // and registering it could displace a live peer.
                        if !slot.finish() {
                            return Err(NodeError::Handshake(HandshakeError::Busy));
                        }
                        run_peer(
                            sh.clone(),
                            stream,
                            est,
                            true,
                            block_relay_only,
                            Some(version),
                        )
                    });
                    if let Err(e) = res {
                        log!(sh, "inbound {addr} failed: {e}");
                    }
                });
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(20))
            }
            Err(_) => thread::sleep(Duration::from_millis(20)),
        }
    }
}

/// Where the identity for an outbound dial came from.
#[derive(Clone, Copy, Debug)]
enum Requested {
    /// The operator asked for it (manual `connect`); conflicting with a
    /// configured pin is an error.
    Explicit(Option<Address>),
    /// Discovery learned it (address book, anchors, seed entry); a
    /// configured pin for the endpoint silently takes precedence.
    Learned(Option<Address>),
}

/// Dial `addr`, run the handshake (pinning `expected` if given) and start
/// the peer. Successful outbound connections are recorded as tried.
///
/// This is the single place every outbound dial (address book, anchors,
/// seeds, manual `connect`) goes through, so it is where the identity pin
/// is resolved: the endpoint is canonicalised (an IPv4-mapped IPv6 address
/// becomes plain IPv4, and is dialled in that form), and an
/// operator-configured pin for it overrides a learned identity (gossip,
/// anchors). Only an *explicit* request (manual connect) for a different
/// identity than the configured one is refused.
fn connect_outbound(
    shared: &Arc<Shared>,
    addr: SocketAddr,
    requested: Requested,
    kind: ConnKind,
) -> Result<PeerInfo, NodeError> {
    let (addr, stream, est) = dial(shared, addr, requested)?;
    // The handshake has proven this identity at this address: record it
    // before the peer becomes visible, so nothing that observes the
    // connection (e.g. a shutdown saving peers.dat) can miss it.
    shared
        .addrs
        .lock()
        .unwrap()
        .mark_good(&addr, est.peer_address(), now_secs());
    run_peer(
        shared.clone(),
        stream,
        est,
        false,
        kind == ConnKind::BlockRelay,
        None,
    )
}

/// A feeler: dial, verify the identity, record the address as good
/// (promoting it to the tried table), and disconnect.
fn feel(
    shared: &Arc<Shared>,
    addr: SocketAddr,
    expected: Option<Address>,
) -> Result<Address, NodeError> {
    let (addr, stream, est) = dial(shared, addr, Requested::Learned(expected))?;
    let id = est.peer_address();
    shared
        .addrs
        .lock()
        .unwrap()
        .mark_good(&addr, id, now_secs());
    let _ = stream.shutdown(Shutdown::Both);
    Ok(id)
}

/// Canonicalise, resolve the identity pin, connect and run the handshake.
fn dial(
    shared: &Arc<Shared>,
    addr: SocketAddr,
    requested: Requested,
) -> Result<(SocketAddr, TcpStream, Established), NodeError> {
    if shared.shutdown.load(Ordering::Relaxed) {
        return Err(NodeError::ShuttingDown);
    }
    let addr = canonical_endpoint(addr);
    let pin = shared.pin(&addr);
    let expected = match (pin.as_ref(), requested) {
        // The operator asked for one identity and configured another.
        (Some(pin), Requested::Explicit(Some(req))) if *pin != req => {
            return Err(NodeError::PinConflict {
                endpoint: addr,
                configured: Box::new(*pin),
                requested: Box::new(req),
            });
        }
        // A configured pin wins over anything learned (gossip, anchors):
        // a stale learned ID must not stop us dialling a peer that can
        // prove the pinned identity.
        (Some(pin), _) => Some(*pin),
        (None, Requested::Explicit(id) | Requested::Learned(id)) => id,
    };
    if shared.is_banned(&addr.ip()) {
        return Err(NodeError::Banned);
    }
    let stream = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    let timeout = shared.config.handshake_timeout;
    // One deadline for the whole handshake: a responder trickling bytes
    // must not hold a dial slot (there are only a few) indefinitely.
    let deadline = std::cell::Cell::new(Instant::now() + timeout);
    let est = handshake::initiate(
        &mut DeadlineStream::new(&stream, &deadline),
        &shared.handshake_config(),
        expected.as_ref(),
    )
    .map_err(NodeError::Handshake)?;
    // The link's own write timeout (run_peer sets the read one).
    stream.set_write_timeout(Some(timeout))?;
    Ok((addr, stream, est))
}

/// After a discovery dial to `addr` failed: if the handshake showed a
/// *different*, authenticated identity than a gossiped (unverified) claim,
/// correct the claim, unless the operator pinned this endpoint.
fn note_dial_failure(shared: &Shared, addr: SocketAddr, err: &NodeError) {
    if let NodeError::Handshake(HandshakeError::UnexpectedPeer { got, .. }) = err {
        let ep = canonical_endpoint(addr);
        if shared.pin(&ep).is_none() && shared.addrs.lock().unwrap().correct_claim(&ep, **got) {
            log!(shared, "corrected a false identity claim for {ep}");
        }
    }
}

/// Exclusions for any new outbound dial: connected and dialling peers,
/// ourselves, and (with diversity on) the network groups already used.
/// Diversity guards against addresses learned from peers; a seeds-only
/// node dials none, and wants every seed the operator chose.
fn dial_exclusions(shared: &Shared) -> Exclusions {
    let diverse = shared.config.outbound_netgroup_diversity && !shared.config.seeds_only;
    let mut ex = Exclusions::default();
    for p in shared.peers.lock().unwrap().values() {
        ex.addrs.insert(p.info.addr);
        ex.addrs.extend(p.info.listen_addr);
        ex.node_ids.insert(p.info.identity);
        if !p.info.inbound && diverse {
            ex.groups.insert(netgroup(&p.info.addr.ip()));
        }
    }
    for (a, kind) in shared.dialing.lock().unwrap().iter() {
        ex.addrs.insert(*a);
        if *kind != ConnKind::Feeler && diverse {
            ex.groups.insert(netgroup(&a.ip()));
        }
    }
    ex.addrs.extend(shared.local_addr);
    ex.node_ids.insert(shared.node_id);
    ex
}

/// The node's outbound links by kind: those that are up, and the dials in
/// progress. Feelers aren't links.
struct OutboundLinks {
    full: usize,
    block: usize,
    full_dials: usize,
    block_dials: usize,
    /// A link for blocks only, if any is up.
    one_for_blocks: Option<PeerInfo>,
}

impl OutboundLinks {
    fn count(shared: &Shared) -> Self {
        // The dials first: one that succeeds in between counts twice for a
        // moment, where the other way round it would be missed.
        let dialing: Vec<ConnKind> = shared.dialing.lock().unwrap().values().copied().collect();
        let dials = |kind| dialing.iter().filter(|k| **k == kind).count();
        let peers = shared.peers.lock().unwrap();
        let up = |for_blocks| {
            peers
                .values()
                .map(|p| &p.info)
                .filter(move |p| !p.inbound && p.block_relay_only == for_blocks)
        };
        OutboundLinks {
            full: up(false).count(),
            block: up(true).count(),
            full_dials: dials(ConnKind::FullRelay),
            block_dials: dials(ConnKind::BlockRelay),
            one_for_blocks: up(true).next().cloned(),
        }
    }
}

/// What the connection manager does next about the node's outbound links.
#[derive(Debug)]
enum NextLink {
    Dial(SocketAddr, Option<Address>, ConnKind),
    /// Close this link for blocks only, and dial the peer for a full-relay
    /// one.
    Trade(PeerInfo),
}

/// Pick the next outbound dial, if full-relay or block-relay-only
/// connections are below target, or the link to trade.
///
/// A link for blocks only carries none of this node's payments. In a small
/// network the peers behind such links may be all it can reach: a restarted
/// node starts with them, its anchors. Its payments would then go nowhere, and
/// nothing would say so. So once it has had no outbound full-relay link for
/// [`NodeConfig::relay_wait`], it trades one. `since` is when it last had any.
/// Inbound ones don't count: anybody can open those, and pass nothing on.
fn next_link(shared: &Arc<Shared>, since: &mut Instant) -> Option<NextLink> {
    let links = OutboundLinks::count(shared);
    let lacks_relay = links.full == 0 && shared.config.target_outbound > 0;
    if !lacks_relay {
        *since = Instant::now();
    }
    if links.full_dials + links.block_dials >= MAX_CONCURRENT_DIALS {
        return None;
    }
    if lacks_relay
        && since.elapsed() >= shared.config.relay_wait
        && let Some(p) = links.one_for_blocks
    {
        // A dial in progress may bring the link that is missing, and then
        // none has to be traded. Until it is over nothing else is dialled, or
        // dials that hang could put the trade off for ever.
        if links.full_dials > 0 {
            return None;
        }
        // One at a time: any others stay as hard to discover as they were.
        *since = Instant::now();
        return Some(NextLink::Trade(p));
    }
    let (full, block) = (
        links.full + links.full_dials,
        links.block + links.block_dials,
    );
    let (mut full_slots, mut block_slots) = (
        shared.config.target_outbound,
        shared.config.target_block_relay,
    );
    // A seeds-only node has no other peers to carry its transactions, so
    // none of its links may be one for blocks only.
    if shared.config.seeds_only {
        full_slots += std::mem::take(&mut block_slots);
    }
    let need_full = full < full_slots;
    let need_block = block < block_slots;
    if !need_full && !need_block {
        return None;
    }
    let ex = dial_exclusions(shared);
    let usable = |a: &SocketAddr, id: &Option<Address>| {
        !ex.addrs.contains(a)
            && !id.is_some_and(|i| ex.node_ids.contains(&i))
            && !ex.groups.contains(&netgroup(&a.ip()))
    };
    // Identities returned here are what was *learned*; connect_outbound
    // replaces them with any configured pin for the endpoint.
    //
    // A seeds-only node skips 1 and 2, the addresses it learned.
    let learned = !shared.config.seeds_only;
    // 1. Anchors from the previous run, into block-relay slots first.
    if learned {
        let mut anchors = shared.anchors.lock().unwrap();
        while let Some(a) = anchors.pop() {
            let ep = canonical_endpoint(a.addr);
            if a.node_id.is_some() && usable(&ep, &a.node_id) {
                let kind = if need_block {
                    ConnKind::BlockRelay
                } else {
                    ConnKind::FullRelay
                };
                return Some(NextLink::Dial(ep, a.node_id, kind));
            }
        }
    }
    let kind = if need_full {
        ConnKind::FullRelay
    } else {
        ConnKind::BlockRelay
    };
    // 2. The address book (entries always carry an ID).
    let now = now_secs();
    if learned && let Some(pa) = shared.addrs.lock().unwrap().select(now, &ex) {
        return Some(NextLink::Dial(pa.addr, pa.node_id, kind));
    }
    // 3. Seeds, with a retry delay, and only as a fallback for a node
    //    that started knowing peers.
    if Instant::now() < shared.seeds_from {
        return None;
    }
    let mut candidates = shared.config.seeds.clone();
    candidates.extend(named_candidates(shared, &ex));
    // One dial per identity at a time: a seed reachable at several
    // addresses (IPv6 and IPv4, say) is tried through one of them.
    let busy: HashSet<Address> = {
        let dialing = shared.dialing.lock().unwrap();
        candidates
            .iter()
            .filter(|(a, _)| dialing.contains_key(&canonical_endpoint(*a)))
            .filter_map(|(_, id)| *id)
            .collect()
    };
    let mut tries = shared.seed_tries.lock().unwrap();
    for (addr, id) in candidates {
        let ep = canonical_endpoint(addr);
        let due = tries
            .get(&ep)
            .is_none_or(|t| t.elapsed() >= shared.config.seed_retry);
        if due && usable(&ep, &id) && !id.is_some_and(|i| busy.contains(&i)) {
            tries.insert(ep, Instant::now());
            return Some(NextLink::Dial(ep, id, kind));
        }
    }
    None
}

/// What the seed names resolve to.
struct SeedNames {
    /// In the order of [`NodeConfig::seed_names`].
    names: Vec<SeedName>,
    /// The identities their usable addresses are pinned to.
    pins: HashMap<SocketAddr, Address>,
}

/// What one seed name resolves to. Each is looked up on its own, and its
/// answer ages on its own: the end of a slow lookup makes no other's answer
/// look newer than it is. Nor does a slow lookup hold up another name, unless
/// that one waits for one of the [`MAX_SEED_LOOKUPS`] places, or for an
/// address that the slow one has (see [`SeedNames::assign`]).
#[derive(Clone, Default)]
struct SeedName {
    /// Its addresses, by its last answer.
    addrs: Vec<SocketAddr>,
    /// Those that aren't another node's (see [`SeedNames::assign`]).
    usable: Vec<SocketAddr>,
    /// When its last lookup ended.
    asked: Option<Instant>,
    /// Whether that one gave no answer, so that `addrs` are from before it.
    unanswered: bool,
    /// Whether a lookup is running.
    asking: bool,
}

impl SeedNames {
    /// Decide which addresses each name may use, since an address is one
    /// node's. The configured pins go first. Then come the names with an
    /// answer, in their order, and last those without: an address that is
    /// another seed's now isn't kept for the seed that had it. A name keeps
    /// its claim while it is being looked up again, however old its answer:
    /// otherwise two names with one address could take turns at it.
    ///
    /// This starts from scratch each time a name has been looked up. So a pin
    /// derived from an address that a name no longer has is gone with it, and
    /// the address free for the next.
    fn assign(&mut self, specs: &[SeedSpec], configured: &HashMap<SocketAddr, Address>) {
        let Self { names, pins } = self;
        pins.clear();
        let (answered, not): (Vec<usize>, Vec<usize>) =
            (0..names.len()).partition(|i| !names[*i].unanswered);
        for i in answered.into_iter().chain(not) {
            let name = &mut names[i];
            name.usable.clone_from(&name.addrs);
            let Some(id) = specs[i].node_id else { continue };
            name.usable.retain(|ep| match configured.get(ep) {
                Some(pin) => *pin == id,
                None => *pins.entry(*ep).or_insert(id) == id,
            });
        }
    }
}

/// However short `seed_retry` is, an answer is good for this long: the
/// maintenance loop dials one address each 200 ms.
const MIN_SEED_ANSWER_AGE: Duration = Duration::from_secs(1);

/// How many seed names are looked up at once. A lookup that gets no answer
/// holds a thread and a socket for many seconds, and an operator may name
/// any number of seeds: a thousand such lookups would take all the files a
/// process may usually open, and leave none for peers and RPC.
const MAX_SEED_LOOKUPS: usize = 16;

/// The dial candidates from the seed names: every address of each name
/// whose seed isn't connected.
///
/// The names are looked up only while there is such a one, each again after
/// `seed_retry` at the soonest, and at most [`MAX_SEED_LOOKUPS`] at once. The
/// rest wait for one of those lookups to end. Those that have waited longest
/// go first, so that in a long list each gets its turn.
///
/// An answer older than `seed_retry` gives no candidates until the
/// name's next lookup is over: a seed that was connected for days may have
/// moved since, and dialling the address it had would show ours to whoever
/// has it now.
fn named_candidates(shared: &Arc<Shared>, ex: &Exclusions) -> Vec<(SocketAddr, Option<Address>)> {
    let specs = &shared.config.seed_names;
    let mut names = shared.seed_names.lock().unwrap();
    // A name stands for one seed. Without its identity to go by, it is the
    // one connected if any of its addresses is.
    let missing: Vec<bool> = specs
        .iter()
        .zip(&names.names)
        .map(|(spec, name)| match spec.node_id {
            Some(id) => !ex.node_ids.contains(&id),
            None => !name.addrs.iter().any(|a| ex.addrs.contains(a)),
        })
        .collect();
    let mut candidates = vec![];
    if !missing.contains(&true) {
        return candidates;
    }
    let good_for = shared.config.seed_retry.max(MIN_SEED_ANSWER_AGE);
    let mut due = vec![];
    for (i, name) in names.names.iter().enumerate() {
        if name.asked.is_some_and(|t| t.elapsed() < good_for) {
            if missing[i] {
                candidates.extend(name.usable.iter().map(|a| (*a, specs[i].node_id)));
            }
        } else if !name.asking {
            due.push(i);
        }
    }
    // Never asked for (`None`) is the longest wait.
    due.sort_by_key(|i| names.names[*i].asked);
    let running = names.names.iter().filter(|n| n.asking).count();
    for i in due
        .into_iter()
        .take(MAX_SEED_LOOKUPS.saturating_sub(running))
    {
        names.names[i].asking = true;
        let sh = shared.clone();
        thread::spawn(move || look_up_seed_name(&sh, i));
    }
    candidates
}

/// Look up the `i`th seed name. With an answer it gets the addresses in it
/// (none, if the name is gone). Without one, because DNS is down say, it
/// keeps those it had: the seed is most likely still there. But on a
/// seeds-only node it has none until there is an answer: if the seed has
/// moved, whoever has its old address now must not see the node's.
fn look_up_seed_name(sh: &Shared, i: usize) {
    let spec = &sh.config.seed_names[i];
    let found = (sh.config.seed_resolver)(spec);
    let ended = Instant::now();
    let mut names = sh.seed_names.lock().unwrap();
    let name = &mut names.names[i];
    name.asked = Some(ended);
    name.asking = false;
    name.unanswered = found.is_err();
    match &found {
        Ok(addrs) => {
            name.addrs.clear();
            for a in addrs {
                let ep = canonical_endpoint(*a);
                if !name.addrs.contains(&ep) {
                    name.addrs.push(ep);
                }
            }
        }
        Err(_) if sh.config.seeds_only => name.addrs.clear(),
        Err(_) => {}
    }
    names.assign(&sh.config.seed_names, &sh.pins);
    let SeedName { addrs, usable, .. } = names.names[i].clone();
    drop(names);
    match found {
        Ok(_) if addrs.is_empty() => {
            log!(sh, "seed {}:{} has no address", spec.host, spec.port);
        }
        Ok(_) => {}
        Err(e) => log!(
            sh,
            "seed {}:{} not resolved: {e} (it keeps {} address(es))",
            spec.host,
            spec.port,
            addrs.len()
        ),
    }
    for ep in addrs.iter().filter(|a| !usable.contains(a)) {
        log!(
            sh,
            "seed {}: {ep} is pinned to another node; skipped",
            spec.host
        );
    }
}

/// Pick a new-table entry to test with a feeler, if none is running. A
/// seeds-only node dials no address it learned, so it makes no feelers.
fn next_feeler(shared: &Shared) -> Option<(SocketAddr, Option<Address>)> {
    if shared.config.seeds_only
        || shared
            .dialing
            .lock()
            .unwrap()
            .values()
            .any(|k| *k == ConnKind::Feeler)
    {
        return None;
    }
    let ex = dial_exclusions(shared);
    shared
        .addrs
        .lock()
        .unwrap()
        .select_new(now_secs(), &ex)
        .map(|pa| (pa.addr, pa.node_id))
}

/// Dial `addr` in the background, for a link the connection manager wants.
fn spawn_dial(shared: &Arc<Shared>, addr: SocketAddr, expected: Option<Address>, kind: ConnKind) {
    shared.addrs.lock().unwrap().mark_attempt(&addr, now_secs());
    shared.dialing.lock().unwrap().insert(addr, kind);
    let sh = shared.clone();
    thread::spawn(move || {
        match connect_outbound(&sh, addr, Requested::Learned(expected), kind) {
            Ok(p) => log!(
                sh,
                "discovery: connected to {addr} ({}, {kind:?})",
                &p.identity.encode()[4..12]
            ),
            Err(e) => {
                note_dial_failure(&sh, addr, &e);
                log!(sh, "discovery: {addr} failed: {e}");
            }
        }
        sh.dialing.lock().unwrap().remove(&addr);
    });
}

fn maintenance_loop(shared: Arc<Shared>) {
    let mut last_ping = Instant::now();
    let mut last_save = Instant::now();
    let mut last_mempool_save = Instant::now();
    let mut last_feeler = Instant::now();
    let mut last_relay = Instant::now();
    let mut nonce = 0u64;
    while !shared.shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(200));
        if last_ping.elapsed() >= PING_INTERVAL {
            last_ping = Instant::now();
            nonce += 1;
            shared.broadcast(&Message::Ping(nonce), None);
        }
        if last_save.elapsed() >= PEERS_SAVE_INTERVAL {
            last_save = Instant::now();
            shared.save_peers();
        }
        if last_mempool_save.elapsed() >= MEMPOOL_SAVE_INTERVAL {
            last_mempool_save = Instant::now();
            if let Err(e) = shared.save_mempool() {
                log!(shared, "saving the mempool failed: {e}");
            }
        }
        match next_link(&shared, &mut last_relay) {
            Some(NextLink::Dial(addr, expected, kind)) => {
                spawn_dial(&shared, addr, expected, kind);
            }
            Some(NextLink::Trade(p)) => {
                log!(
                    shared,
                    "no link carries transactions: trading the one to {} for one that may",
                    p.addr
                );
                shared.disconnect(p.id);
                spawn_dial(&shared, p.addr, Some(p.identity), ConnKind::FullRelay);
            }
            None => {}
        }
        if let Some(interval) = shared.config.feeler_interval
            && last_feeler.elapsed() >= interval
        {
            last_feeler = Instant::now();
            if let Some((addr, expected)) = next_feeler(&shared) {
                shared.addrs.lock().unwrap().mark_attempt(&addr, now_secs());
                shared
                    .dialing
                    .lock()
                    .unwrap()
                    .insert(addr, ConnKind::Feeler);
                let sh = shared.clone();
                thread::spawn(move || {
                    match feel(&sh, addr, expected) {
                        Ok(id) => log!(sh, "feeler: {addr} is {}", &id.encode()[4..12]),
                        Err(e) => {
                            note_dial_failure(&sh, addr, &e);
                            log!(sh, "feeler: {addr} failed: {e}");
                        }
                    }
                    sh.dialing.lock().unwrap().remove(&addr);
                });
            }
        }
    }
}

/// A running node. Dropping it shuts it down.
pub struct Node {
    shared: Arc<Shared>,
    local_addr: Option<SocketAddr>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// The node's own miner's thread ([`Node::start_miner`]).
    miner: Mutex<Option<JoinHandle<()>>>,
    mempool_loaded: Option<Result<crate::mempool::LoadReport, String>>,
}

impl Node {
    pub fn start(config: NodeConfig) -> io::Result<Node> {
        // Configuration errors are reported before anything starts.
        let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
        config
            .params
            .validate()
            .map_err(|e| invalid(e.to_string()))?;
        if config.identity.public_key().scheme != config.params.p2p_identity_scheme {
            return Err(invalid(
                "node identity must use the network's P2P identity scheme".into(),
            ));
        }
        if config.params.max_block_bytes + 1024 * 1024 > super::transport::MAX_RECORD_PLAINTEXT {
            return Err(invalid(
                "transport records must fit a maximum-size block".into(),
            ));
        }
        if config.seeds_only && config.listen.is_some() {
            return Err(invalid(
                "a seeds-only node accepts no connections, so it can't listen".into(),
            ));
        }
        let node_id = config.identity.address();
        let mut chain = match &config.data_dir {
            Some(dir) => Chain::open(config.params.clone(), &dir.join(CHAIN_DB_FILE))
                .map_err(|e| io::Error::other(e.to_string()))?,
            None => Chain::new(config.params.clone()),
        };
        chain.set_cache_caps(config.cache_caps);
        let listener = match config.listen {
            Some(addr) => {
                let l = TcpListener::bind(addr)?;
                l.set_nonblocking(true)?;
                Some(l)
            }
            None => None,
        };
        let local_addr = match &listener {
            Some(l) => Some(l.local_addr()?),
            None => None,
        };
        let now = now_secs();
        // Identity pins from configuration, by canonical endpoint. Two
        // pins for the same endpoint (in any address form) must agree.
        let mut pins: HashMap<SocketAddr, Address> = HashMap::new();
        for (addr, id) in &config.seeds {
            if let Some(id) = id {
                let ep = canonical_endpoint(*addr);
                if pins.insert(ep, *id).is_some_and(|prev| prev != *id) {
                    return Err(invalid(format!(
                        "conflicting identity pins configured for {ep}"
                    )));
                }
            }
        }
        let accept_private = config.accept_private_addrs;
        let (book, anchors) = match &config.data_dir {
            Some(dir) => {
                let book = std::fs::read(dir.join(PEERS_FILE))
                    .ok()
                    .and_then(|b| AddrBook::decode(&b, accept_private, now).ok())
                    .unwrap_or_else(|| AddrBook::new(accept_private));
                (book, load_anchors(&dir.join(ANCHORS_FILE)))
            }
            None => (AddrBook::new(accept_private), vec![]),
        };
        let mempool = Mempool::with_limits(config.mempool_max_bytes, config.min_relay_rate);
        // Seeds are a fallback only for a node that would dial what it knows.
        let seeds_from = if config.seeds_only || (book.is_empty() && anchors.is_empty()) {
            Instant::now()
        } else {
            Instant::now() + config.seed_fallback_delay
        };
        let handshakes = InboundSlots::new(
            config.max_inbound_handshakes,
            config.max_handshake_signatures,
        );
        let downloads = Downloads::new(config.block_wait, config.params.max_block_bytes);
        let seed_names = SeedNames {
            names: vec![SeedName::default(); config.seed_names.len()],
            pins: HashMap::new(),
        };
        let shared = Arc::new(Shared {
            config,
            node_id,
            state: Mutex::new(State::new(chain, mempool)),
            changed: Condvar::new(),
            peers: Mutex::new(HashMap::new()),
            banned: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            handshakes,
            shutdown: AtomicBool::new(false),
            tip_epoch: AtomicU64::new(0),
            miner_scratch: Mutex::new(None),
            miner_control: Mutex::new(MinerControl::default()),
            miner_meter: Mutex::new(Meter::new(Instant::now())),
            miner_cut_off: AtomicBool::new(false),
            established: AtomicU64::new(0),
            blocks_taken: AtomicU64::new(0),
            miner_submit_hook: Mutex::new(None),
            miner_progress: Mutex::new(MinerProgress::default()),
            pow_headers: AtomicU64::new(0),
            headers_totalled: AtomicU64::new(0),
            warned_low_work: AtomicBool::new(false),
            pow_checks: PowChecks::default(),
            downloads,
            addrs: Mutex::new(book),
            dialing: Mutex::new(HashMap::new()),
            eviction_key: {
                let mut k = [0u8; 32];
                getrandom::fill(&mut k).map_err(|e| io::Error::other(e.to_string()))?;
                k
            },
            anchors: Mutex::new(anchors),
            seed_tries: Mutex::new(HashMap::new()),
            seeds_from,
            seed_names: Mutex::new(seed_names),
            pins,
            admission: handshake::Admission::new(),
            local_addr,
            tx_encodings: Mutex::new(HashMap::new()),
            mempool_save: Mutex::new(()),
        });
        // The saved mempool, each transaction checked again; a bad file is
        // reported and ignored, never fatal. A chain that can't be read
        // while replaying it is fatal: the node doesn't start (so the file,
        // whose transactions weren't judged, is never overwritten by the
        // partial pool).
        let mut replay_failed = None;
        let mempool_loaded = shared.config.data_dir.as_ref().and_then(|dir| {
            let path = dir.join(MEMPOOL_FILE);
            if !path.exists() {
                return None;
            }
            let mut st = shared.lock();
            let State { chain, mempool, .. } = &mut *st;
            let r = mempool.load(&path, chain);
            if let Err(crate::mempool::LoadError::Storage(e)) = &r {
                replay_failed = Some(e.clone());
            }
            let r = r.map_err(|e| e.to_string());
            drop(st);
            match &r {
                Ok(rep) => log!(
                    shared,
                    "mempool: {} transaction(s) reloaded, {} no longer valid",
                    rep.accepted,
                    rep.rejected
                ),
                Err(e) => log!(shared, "mempool file ignored: {e}"),
            }
            Some(r)
        });
        if let Some(e) = replay_failed {
            return Err(io::Error::other(format!(
                "the chain couldn't be read while reloading the saved mempool ({e}); \
                 {MEMPOOL_FILE} is left as it was"
            )));
        }
        let mut threads = vec![];
        if let Some(listener) = listener {
            let sh = shared.clone();
            threads.push(thread::spawn(move || accept_loop(sh, listener)));
        }
        let sh = shared.clone();
        threads.push(thread::spawn(move || maintenance_loop(sh)));
        log!(shared, "started, listening on {local_addr:?}");
        Ok(Node {
            shared,
            local_addr,
            threads: Mutex::new(threads),
            miner: Mutex::new(None),
            mempool_loaded,
        })
    }

    /// This node's identity: the address of its SLH-DSA public key.
    pub fn node_id(&self) -> Address {
        self.shared.node_id
    }

    pub fn local_addr(&self) -> Option<SocketAddr> {
        self.local_addr
    }

    /// Connect to a peer. With `expected`, the peer must prove it holds
    /// that identity, which defeats man-in-the-middle attacks. Without it
    /// the identity is learned on first use, unless the endpoint has a
    /// configured pin (`NodeConfig::seeds`), which is then enforced. An
    /// `expected` identity that contradicts a configured pin is refused
    /// with [`NodeError::PinConflict`].
    pub fn connect(
        &self,
        addr: SocketAddr,
        expected: Option<Address>,
    ) -> Result<PeerInfo, NodeError> {
        connect_outbound(
            &self.shared,
            addr,
            Requested::Explicit(expected),
            ConnKind::FullRelay,
        )
    }

    /// Like [`Node::connect`], but as a block-relay-only connection.
    pub fn connect_block_relay(
        &self,
        addr: SocketAddr,
        expected: Option<Address>,
    ) -> Result<PeerInfo, NodeError> {
        connect_outbound(
            &self.shared,
            addr,
            Requested::Explicit(expected),
            ConnKind::BlockRelay,
        )
    }

    /// (entry, verified, tried) for an address-book entry.
    #[doc(hidden)]
    pub fn address_status(&self, addr: &SocketAddr) -> Option<(PeerAddr, bool, bool)> {
        let book = self.shared.addrs.lock().unwrap();
        book.get(addr)
            .map(|pa| (pa.clone(), book.is_verified(addr), book.is_tried(addr)))
    }

    /// Headers whose cumulative work was totalled to schedule their
    /// download (for tests).
    #[doc(hidden)]
    pub fn headers_totalled(&self) -> u64 {
        self.shared.headers_totalled.load(Ordering::Relaxed)
    }

    /// Headers this node has submitted for PoW verification.
    #[doc(hidden)]
    pub fn pow_headers_verified(&self) -> u64 {
        self.shared.pow_headers.load(Ordering::Relaxed)
    }

    /// Number of addresses in the address book.
    pub fn known_addresses(&self) -> usize {
        self.shared.addrs.lock().unwrap().len()
    }

    /// The address-book entry for `addr`, if any.
    pub fn known_address(&self, addr: &SocketAddr) -> Option<PeerAddr> {
        self.shared.addrs.lock().unwrap().get(addr).cloned()
    }

    /// How many outbound peers take this node's transactions. While none does,
    /// its payments wait here. An inbound peer may still pass them on, but it
    /// isn't counted: anyone can open such a link and pass nothing on.
    pub fn relay_peers(&self) -> usize {
        let peers = self.shared.peers.lock().unwrap();
        let takes = |p: &&PeerHandle| !p.info.inbound && p.relay_gossip;
        peers.values().filter(takes).count()
    }

    pub fn peers(&self) -> Vec<PeerInfo> {
        let mut v: Vec<_> = self
            .shared
            .peers
            .lock()
            .unwrap()
            .values()
            .map(|p| p.info.clone())
            .collect();
        v.sort_by_key(|p| p.id);
        v
    }

    /// Bytes queued (or being written) for peer `id`, and messages waiting.
    pub fn send_queue(&self, id: u64) -> Option<(usize, usize)> {
        let peers = self.shared.peers.lock().unwrap();
        peers.get(&id).map(|p| (p.queue.bytes(), p.queue.len()))
    }

    pub fn disconnect(&self, id: u64) {
        self.shared.disconnect(id);
    }

    /// (height, hash) of the active tip.
    pub fn tip(&self) -> (u32, Hash512) {
        let st = self.shared.lock();
        (st.chain.height(), st.chain.tip())
    }

    /// Save the mempool to the data directory now (it is also saved at
    /// shutdown and every ten minutes). `None` without a data directory.
    pub fn save_mempool(&self) -> io::Result<Option<usize>> {
        self.shared.save_mempool()
    }

    /// What loading the saved mempool did at start: `None` if there was no
    /// file (or no data directory).
    pub fn mempool_loaded(&self) -> Option<Result<crate::mempool::LoadReport, String>> {
        self.mempool_loaded.clone()
    }

    /// Run a closure with read access to the chain and mempool.
    pub fn with_state<R>(&self, f: impl FnOnce(&State) -> R) -> R {
        f(&self.shared.lock())
    }

    /// Have the chain follow these addresses in its wallet index
    /// ([`Chain::watch`]); returns how many were new.
    pub fn watch_addresses(
        &self,
        addrs: impl IntoIterator<Item = Address>,
    ) -> Result<usize, crate::store::StoreError> {
        self.shared.lock().chain.watch(addrs)
    }

    /// Add a transaction to the local mempool and announce it.
    pub fn submit_tx(&self, tx: Transaction) -> Result<Hash512, MempoolError> {
        let txid = {
            let mut guard = self.shared.lock();
            let st = &mut *guard;
            if self.shared.shutdown.load(Ordering::SeqCst) {
                return Err(MempoolError::ShuttingDown);
            }
            let id = st.mempool.add(tx, &mut st.chain)?;
            self.shared.changed.notify_all();
            id
        };
        self.shared.broadcast_tx(&Message::InvTx(vec![txid]), None);
        Ok(txid)
    }

    /// The least work a chain must prove before this node, having less,
    /// downloads its blocks ([`NodeConfig::min_chain_work`]).
    pub fn min_chain_work(&self) -> u128 {
        self.shared.config.min_chain_work
    }

    /// What this node asks for before it relays or mines a transaction, in
    /// base units per 1,000 virtual bytes ([`NodeConfig::min_relay_rate`]).
    pub fn min_relay_rate(&self) -> crate::tx::Amount {
        self.shared.config.min_relay_rate
    }

    /// How long without a peer makes the node's own miner wait
    /// ([`NodeConfig::pause_mining_if_isolated`]).
    pub fn pause_mining_if_isolated(&self) -> Option<Duration> {
        self.shared.config.pause_mining_if_isolated
    }

    /// Mine one block on the current tip, paying `reward_to`, and
    /// announce it. Intended for regtest: it searches nonces until it
    /// succeeds.
    pub fn mine_block(&self, reward_to: Address) -> Result<Hash512, ChainError> {
        self.mine_block_until(reward_to, &|| false)
    }

    /// Mine one block, checking before **every** PoW evaluation whether to
    /// give up or start over:
    /// * `stop()` or shutdown: give up (`ChainError::ShuttingDown`), within
    ///   one evaluation;
    /// * a new tip (from a peer, or another local submission): build a new
    ///   template on it, so no work goes on a stale parent;
    /// * [`TEMPLATE_REFRESH`] since the template was built: build a new one,
    ///   picking up transactions that arrived meanwhile.
    ///
    /// One scratchpad is reused across templates and calls.
    pub fn mine_block_until(
        &self,
        reward_to: Address,
        stop: &dyn Fn() -> bool,
    ) -> Result<Hash512, ChainError> {
        self.shared.mine(reward_to, stop, None)
    }

    /// For a payout address: PoW evaluations the local miner has run for
    /// it, and where its last unfinished search stopped (the header, with
    /// the next untried nonce).
    #[doc(hidden)]
    pub fn mining_progress(&self, reward_to: &Address) -> (u64, Option<BlockHeader>) {
        self.shared.miner_progress.lock().unwrap().get(reward_to)
    }

    /// Start the node's own miner (`--mine-to`): a thread that mines to
    /// `reward_to`, waiting `every` before each block, until the node shuts
    /// down. `paused`: it starts paused (`--mine-paused`). Controlled by
    /// [`Self::set_mining`] and [`Self::set_mining_blocks`]; one per node.
    pub fn start_miner(&self, reward_to: Address, every: Duration, paused: bool) {
        {
            let mut c = self.shared.miner_control.lock().unwrap();
            assert!(!c.attached, "one miner per node");
            c.attached = true;
            c.paused = paused;
            c.run += 1;
        }
        let sh = self.shared.clone();
        let t = thread::spawn(move || sh.run_miner(reward_to, every));
        *self.miner.lock().unwrap() = Some(t);
    }

    /// Stop the node's own miner for good and wait for its thread: a search
    /// gives up within one PoW evaluation, and nothing found is submitted.
    pub fn stop_miner(&self) {
        {
            let mut c = self.shared.miner_control.lock().unwrap();
            c.stopping = true;
            c.run += 1;
        }
        if let Some(t) = self.miner.lock().unwrap().take() {
            let _ = t.join();
        }
    }

    /// Whether the node has its own miner ([`Self::start_miner`]).
    pub fn has_miner(&self) -> bool {
        self.shared.miner_control.lock().unwrap().attached
    }

    /// Pause (`false`) or resume (`true`) the node's own miner, without a
    /// block limit, for an operator taking a checkpoint. When this returns,
    /// the miner submits nothing more until resumed: a search under way
    /// stops at its next evaluation, and a block it had already found is
    /// dropped. Mining calls made directly (`mine_block`,
    /// `generatetoaddress`) aren't affected.
    /// Returns the state it set, `(paused, blocks_left)`, read under the
    /// same lock.
    pub fn set_mining(&self, enabled: bool) -> (bool, Option<u64>) {
        let mut c = self.shared.miner_control.lock().unwrap();
        c.paused = !enabled;
        c.left = None;
        c.run += 1;
        (c.paused, c.left)
    }

    /// Resume the node's own miner for exactly `blocks` more blocks it
    /// submits as new tips, then pause it (0: pause now), so a checkpoint
    /// lands at a known height however fast blocks come. Only this node's
    /// own blocks count: not peers', not searches given up, not a block
    /// found before this call.
    /// Returns the state it set, as [`Self::set_mining`] does.
    pub fn set_mining_blocks(&self, blocks: u64) -> (bool, Option<u64>) {
        let mut c = self.shared.miner_control.lock().unwrap();
        c.paused = blocks == 0;
        c.left = Some(blocks);
        c.run += 1;
        (c.paused, c.left)
    }

    /// The node's own miner's state, `(paused, blocks_left)`, from one read
    /// of its controls, so the pair is one that existed (`blocks_left`:
    /// blocks it may still find before pausing itself; `None`: no limit).
    pub fn mining_status(&self) -> (bool, Option<u64>) {
        let c = self.shared.miner_control.lock().unwrap();
        (c.paused, c.left)
    }

    /// Whether the node's own miner waits because the node is cut off
    /// ([`NodeConfig::pause_mining_if_isolated`]). It may be paused as well
    /// ([`Self::mining_status`]): then both have to end.
    pub fn mining_isolated(&self) -> bool {
        self.shared.miner_cut_off.load(Ordering::SeqCst)
    }

    /// What the node's own miner has done since it started. Told to no
    /// peer.
    pub fn mining_stats(&self) -> MiningStats {
        self.shared.miner_meter.lock().unwrap().read(Instant::now())
    }

    /// See [`Self::mining_status`].
    pub fn mining_blocks_left(&self) -> Option<u64> {
        self.mining_status().1
    }

    /// Whether the node's own miner is paused.
    pub fn mining_paused(&self) -> bool {
        self.mining_status().0
    }

    /// For tests: run `hook` in the node's own miner after each winning
    /// evaluation, before it takes the control lock to submit.
    #[doc(hidden)]
    pub fn set_miner_submit_hook(&self, hook: Option<Arc<dyn Fn() + Send + Sync>>) {
        *self.shared.miner_submit_hook.lock().unwrap() = hook;
    }

    /// Payout addresses the miner's diagnostics currently hold.
    #[doc(hidden)]
    pub fn mining_progress_len(&self) -> usize {
        self.shared.miner_progress.lock().unwrap().entries.len()
    }

    /// Submit a block from outside the network (e.g. a local miner).
    pub fn submit_block(&self, block: Block) -> Result<Hash512, ChainError> {
        Ok(self
            .submit_block_on(block, None, false)?
            .expect("no parent required"))
    }

    /// [`submit_block`](Self::submit_block), but if `parent` is given and
    /// is no longer the active tip (checked under the state lock), nothing
    /// is submitted and `Ok(None)` is returned. `pow_checked`: the local
    /// miner just saw this exact header meet its target, so its PoW isn't
    /// evaluated again under the state lock.
    fn submit_block_on(
        &self,
        block: Block,
        parent: Option<Hash512>,
        pow_checked: bool,
    ) -> Result<Option<Hash512>, ChainError> {
        self.shared.submit_block_on(block, parent, pow_checked)
    }

    /// Block until `pred` holds or `timeout` passes. Re-evaluated whenever
    /// the chain or mempool changes.
    pub fn wait_until(&self, timeout: Duration, mut pred: impl FnMut(&State) -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        let mut st = self.shared.lock();
        loop {
            if pred(&st) {
                return true;
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            st = self
                .shared
                .changed
                .wait_timeout(st, deadline - now)
                .unwrap()
                .0;
        }
    }

    /// Stop the node, in order: admission stops (from here no transaction
    /// enters the pool), peers are disconnected and the node's threads
    /// joined, then one final mempool save, then the chain database is
    /// closed. The final save's error, if any, is returned (the database is
    /// closed regardless). A second call does nothing.
    pub fn shutdown(&self) -> io::Result<()> {
        if self.shared.shutdown.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        self.stop_miner();
        // Record the outbound peers as anchors before disconnecting.
        self.shared.save_peers();
        let ids: Vec<u64> = self.shared.peers.lock().unwrap().keys().copied().collect();
        for id in ids {
            self.shared.disconnect(id);
        }
        let threads: Vec<JoinHandle<()>> = self
            .threads
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
            .collect();
        for t in threads {
            let _ = t.join();
        }
        let saved = self.shared.save_mempool();
        // Commit and release the database now, even if a peer thread still
        // holds a reference to the shared state for a moment longer.
        self.shared.lock().chain.close();
        saved.map(|_| ())
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Err(e) = self.shutdown() {
            log!(self.shared, "saving the mempool failed: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::SigScheme;

    /// Every inventory the node sends fits the protocol: 1,001 IDs make two
    /// messages that decode, where one message of 1,001 doesn't.
    #[test]
    fn inventory_is_split_at_the_protocol_limit() {
        let ids: Vec<Hash512> = (0..=MAX_INV as u32)
            .map(|i| crate::hash::tagged_hash("t", &[&i.to_le_bytes()]))
            .collect();
        assert_eq!(ids.len(), 1_001);
        let msgs = inv_tx_messages(&ids);
        assert_eq!(msgs.len(), 2);
        let mut back = vec![];
        for m in &msgs {
            match Message::decode(&m.encode()).unwrap() {
                Message::InvTx(v) => back.extend(v),
                other => panic!("{other:?}"),
            }
        }
        assert_eq!(back, ids);
        assert!(Message::decode(&Message::InvTx(ids).encode()).is_err());
    }

    fn node(tag: &str, seeds: Vec<(SocketAddr, Option<Address>)>) -> Node {
        let params = Params::regtest();
        let id = KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag.as_bytes());
        let mut c = NodeConfig::new(params, id);
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.set_max_outbound(0);
        c.seeds = seeds;
        Node::start(c).unwrap()
    }

    /// A node with five coins to spend.
    struct Payer {
        n: Node,
        w: crate::wallet::Wallet,
        miner: Address,
        payee: Address,
    }

    impl Payer {
        fn new(tag: &str) -> Self {
            let n = node(tag, vec![]);
            let key = |s: &[u8]| KeyPair::from_seed(SigScheme::SlhDsaShake128f, s).address();
            let (miner, payee) = (key(b"miner"), key(b"payee"));
            let w = crate::wallet::Wallet::from_seed([7; 64], SigScheme::SlhDsaShake128f);
            for to in [w.primary_address(); 5].into_iter().chain([payee; 2]) {
                n.mine_block(to).unwrap();
            }
            Payer { n, w, miner, payee }
        }

        /// A payment that pays `fee`, in the pool.
        fn pay(&self, fee: u64) -> Hash512 {
            let coin = crate::tx::COIN;
            let tx = self.n.with_state(|s| {
                let taken = |op: &crate::tx::OutPoint| s.mempool.spends(op);
                self.w
                    .pay_excluding(&s.chain, &taken, self.payee, coin, fee)
            });
            self.n.submit_tx(tx.unwrap()).unwrap()
        }

        /// A block of the coinbase and `txs` on the current tip.
        fn new_tip(&self, txs: &[Hash512]) {
            let n = &self.n;
            let mut b = n.with_state(|s| {
                let mut b = s.empty_template().into_block(self.payee, now_secs());
                b.txs
                    .extend(txs.iter().map(|id| s.mempool.get(id).unwrap().clone()));
                b
            });
            let leaves: Vec<Hash512> = b.txs.iter().map(|t| t.wtxid()).collect();
            b.header.merkle_root = crate::block::merkle_root(&leaves);
            crate::miner::mine(&mut b, &n.shared.config.params.pow, 1 << 20).unwrap();
            n.submit_block(b).unwrap();
        }
    }

    /// The payments in a block.
    fn paid(b: &Block) -> Vec<Hash512> {
        b.txs[1..].iter().map(|t| t.txid()).collect()
    }

    /// What the node's own miner counts: evaluations, templates, those the
    /// tip moved under, and what the payments in its blocks pay and take up.
    /// Mining by a direct call isn't counted.
    #[test]
    fn the_nodes_own_miner_counts_what_it_does() {
        let p = Payer::new("meter");
        let n = &p.n;
        let (first, second) = (p.pay(2_000), p.pay(1_000));
        assert_eq!(n.mining_stats(), MiningStats::default(), "all direct calls");
        // It looks once before the template and once before each evaluation:
        // another block arrives before the first of them.
        let looks = std::cell::Cell::new(0);
        let own = OwnMiner {
            run: 0,
            cut_off: &|| {
                looks.set(looks.get() + 1);
                if looks.get() == 2 {
                    p.new_tip(&[first]);
                }
                false
            },
        };
        let h = n.shared.mine(p.miner, &|| false, Some(own)).unwrap();
        let b = n.with_state(|s| s.chain.block(&h)).unwrap();
        assert_eq!(paid(&b), [second]);
        let counted = MiningStats {
            evaluations: n.mining_progress(&p.miner).0,
            templates: 2,
            abandoned: 1,
            found: 1,
            accepted: 1,
            fees: 1_000,
            bytes: b.txs[1].to_bytes().len() as u64,
            signatures: 1,
            ..MiningStats::default()
        };
        assert_eq!(n.mining_stats(), counted);
        assert_eq!(looks.get(), counted.evaluations + 3, "one look each");
        n.mine_block(p.miner).unwrap();
        assert_eq!(n.mining_stats(), counted);
    }

    /// The miner's template while the node's state changes under it, right
    /// after each choice (when no lock is held).
    /// - A payment that arrives: the choice stands, without it.
    /// - A new tip: a new choice, on that tip and in its epoch, so the miner
    ///   doesn't start over.
    /// - A new tip after every choice: the third is the last. What is left
    ///   of it goes in a block on the newest tip: not the payment that tip
    ///   confirmed, nor its fee.
    #[test]
    fn a_template_follows_a_state_that_changes_under_it() {
        let p = Payer::new("template");
        let n = &p.n;
        let epoch = || n.shared.tip_epoch.load(Ordering::SeqCst);

        let (first, second) = (p.pay(2_000), p.pay(1_000));
        let mut choices = 0;
        let (b, _, _) = n.shared.template(p.miner, &mut || {
            choices += 1;
            p.pay(9_000);
        });
        assert_eq!((choices, paid(&b)), (1, vec![first, second]));

        let mut choices = 0;
        let (b, at, _) = n.shared.template(p.miner, &mut || {
            choices += 1;
            if choices == 1 {
                p.new_tip(&[]);
            }
        });
        assert_eq!((choices, at), (2, epoch()));
        assert_eq!((b.header.prev, b.txs.len()), (n.tip().1, 4));

        let mut choices = 0;
        let (mut b, at, _) = n.shared.template(p.miner, &mut || {
            choices += 1;
            let confirmed = [first];
            p.new_tip(if choices == 3 { &confirmed } else { &[] });
        });
        assert_eq!((choices, at), (TEMPLATE_TRIES, epoch()));
        assert_eq!(b.header.prev, n.tip().1);
        assert_eq!(b.txs.len(), 3, "two of the three payments are left");
        assert!(!paid(&b).contains(&first));
        let height = n.tip().0 + 1;
        let subsidy = n.shared.config.params.subsidy(height);
        assert_eq!(b.txs[0].outputs[0].value, subsidy + 9_000 + 1_000);
        crate::miner::mine(&mut b, &n.shared.config.params.pow, 1 << 20).unwrap();
        n.submit_block(b).unwrap();
        assert_eq!(n.tip().0, height);
    }

    /// Which seed name may use an address that several have: the one whose
    /// configured pin it is, or else the first with an answer, and only then
    /// one that keeps an older answer. When an answer frees the address, the
    /// next name has it at once, without another lookup of its own.
    #[test]
    fn an_address_that_several_seed_names_have_is_one_seeds() {
        let id = |s: &str| KeyPair::from_seed(SigScheme::SlhDsaShake128f, s.as_bytes()).address();
        let (a, b) = (id("a"), id("b"));
        let [x, y]: [SocketAddr; 2] = ["192.0.2.1:1", "192.0.2.2:1"].map(|e| e.parse().unwrap());
        let specs = [Some(a), Some(b), None].map(|node_id| SeedSpec {
            node_id,
            host: "seed.test".into(),
            port: 1,
        });
        let mut n = SeedNames {
            names: vec![SeedName::default(); 3],
            pins: HashMap::new(),
        };
        for name in &mut n.names {
            name.addrs = vec![x];
        }
        // What each name may use, and whose the addresses are.
        let now = |n: &mut SeedNames, configured: &[(SocketAddr, Address)]| {
            n.assign(&specs, &configured.iter().copied().collect());
            let usable: Vec<_> = n.names.iter().map(|m| m.usable.clone()).collect();
            (usable, n.pins.clone())
        };
        let none = vec![];
        // The third has no identity, so it makes no claim and heeds none.
        let first = (vec![vec![x], none.clone(), vec![x]], [(x, a)].into());
        let second = (vec![none.clone(), vec![x], vec![x]], [(x, b)].into());
        assert_eq!(now(&mut n, &[]), first, "both have an answer");
        n.names[0].asking = true;
        assert_eq!(now(&mut n, &[]), first, "the first is asked for again");
        n.names[0].unanswered = true;
        assert_eq!(now(&mut n, &[]), second, "only the second has one");
        n.names[1].unanswered = true;
        assert_eq!(now(&mut n, &[]), first, "neither has one");
        let pinned = (second.0.clone(), HashMap::new());
        assert_eq!(now(&mut n, &[(x, b)]), pinned, "configured as the second's");
        for name in &mut n.names {
            name.unanswered = false;
        }
        assert_eq!(now(&mut n, &[]), first, "as at first");
        n.names[0].addrs = vec![y];
        let both = (vec![vec![y], vec![x], vec![x]], [(y, a), (x, b)].into());
        assert_eq!(now(&mut n, &[]), both, "once the first has moved");
    }

    /// However long the list of seed names, only so many are looked up at
    /// once. Those that have waited longest go first, so each gets its turn,
    /// even when a lookup takes longer than an answer is good for.
    #[test]
    fn a_long_list_of_seed_names_is_looked_up_a_few_at_a_time() {
        const NAMES: usize = 2 * MAX_SEED_LOOKUPS + 1;
        // How many lookups are running, the most that were, and the names
        // that were asked for.
        let seen = Arc::new(Mutex::new((0, 0, HashSet::new())));
        let id = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"long-list");
        let mut c = NodeConfig::new(Params::regtest(), id);
        c.seed_retry = Duration::ZERO;
        c.seed_names = (0..NAMES)
            .map(|i| SeedSpec {
                node_id: None,
                host: format!("{i}.test"),
                port: 1,
            })
            .collect();
        let lookups = seen.clone();
        c.seed_resolver = Arc::new(move |s: &SeedSpec| {
            {
                let (running, most, asked) = &mut *lookups.lock().unwrap();
                *running += 1;
                *most = (*most).max(*running);
                asked.insert(s.host.clone());
            }
            thread::sleep(MIN_SEED_ANSWER_AGE + Duration::from_millis(200));
            lookups.lock().unwrap().0 -= 1;
            Ok(vec![])
        });
        let _node = Node::start(c).unwrap();
        let end = Instant::now() + Duration::from_secs(20);
        while seen.lock().unwrap().2.len() < NAMES {
            assert!(Instant::now() < end, "a name never gets its turn");
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(seen.lock().unwrap().1, MAX_SEED_LOOKUPS);
    }

    fn stale() -> Address {
        KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"stale").address()
    }

    /// A stale *learned* identity (gossip, an old anchor) must not stop a
    /// dial to a pinned endpoint that can prove the configured identity;
    /// only an *explicit* contradicting request is a PinConflict.
    #[test]
    fn learned_identity_yields_to_pin_explicit_conflicts() {
        let honest = node("honest-pin", vec![]);
        let ep = honest.local_addr().unwrap();
        let mapped: SocketAddr = format!("[::ffff:127.0.0.1]:{}", ep.port()).parse().unwrap();
        for dial in [ep, mapped] {
            let b = node("dialer-pin", vec![(ep, Some(honest.node_id()))]);
            let p = connect_outbound(
                &b.shared,
                dial,
                Requested::Learned(Some(stale())),
                ConnKind::FullRelay,
            )
            .expect("learned stale ID yields to the pin");
            assert_eq!(p.identity, honest.node_id());
            b.disconnect(p.id);
            assert!(matches!(
                connect_outbound(
                    &b.shared,
                    dial,
                    Requested::Explicit(Some(stale())),
                    ConnKind::FullRelay
                ),
                Err(NodeError::PinConflict { .. })
            ));
        }
    }

    /// A link for blocks only is traded when the wait is over: one at a time,
    /// and not while a dial in progress may bring the link that is missing.
    #[test]
    fn a_link_for_blocks_only_is_traded_when_due() {
        let id = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"trader");
        let mut c = NodeConfig::new(Params::regtest(), id);
        let wait = c.relay_wait;
        c.set_max_outbound(10);
        let n = Node::start(c).unwrap();
        let peers = ["trade-a", "trade-b"].map(|t| node(t, vec![]));
        for p in &peers {
            n.connect_block_relay(p.local_addr().unwrap(), Some(p.node_id()))
                .unwrap();
        }
        // The node's own timer has 30 s to go, and it knows no address to dial.
        let mut since = Instant::now();
        let trades = |since: &mut Instant, dials: &[ConnKind]| {
            let addrs = (1..).map(|port| SocketAddr::from(([127, 0, 0, 1], port)));
            *n.shared.dialing.lock().unwrap() = addrs.zip(dials.iter().copied()).collect();
            match next_link(&n.shared, since) {
                Some(NextLink::Trade(p)) => p.block_relay_only,
                Some(other) => panic!("{other:?}"),
                None => false,
            }
        };
        assert!(!trades(&mut since, &[]), "too early");
        since -= wait;
        let due = since;
        let (full, blocks, feeler) = (ConnKind::FullRelay, ConnKind::BlockRelay, ConnKind::Feeler);
        for dials in [&[full][..], &[full, feeler], &[blocks, blocks]] {
            assert!(!trades(&mut since, dials), "waits for {dials:?}");
            assert_eq!(since, due, "and is due as soon as they are over");
        }
        assert!(trades(&mut since, &[blocks, feeler]));
        assert!(!trades(&mut since, &[]), "the next has another wait to go");
        since -= wait;
        assert!(trades(&mut since, &[]));
    }

    /// A handshake evicted after its last read, just before it would become a
    /// peer, displaces nobody on a full node.
    #[test]
    fn a_handshake_evicted_at_the_end_displaces_no_peer() {
        let node = |tag: &str| {
            let id = KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag.as_bytes());
            let mut c = NodeConfig::new(Params::regtest(), id);
            c.listen = Some("127.0.0.1:0".parse().unwrap());
            c.set_max_outbound(0);
            c.max_inbound = 2;
            Node::start(c).unwrap()
        };
        let a = node("late-a");
        let ep = a.local_addr().unwrap();
        let ids = || {
            let mut ids: Vec<u64> = a.peers().iter().map(|p| p.id).collect();
            ids.sort();
            ids
        };
        // Two peers: the older is protected from eviction, the younger isn't.
        let peers = [node("late-b"), node("late-c")];
        for (i, p) in peers.iter().enumerate() {
            p.connect(ep, Some(a.node_id())).unwrap();
            let end = Instant::now() + Duration::from_secs(20);
            while ids().len() <= i {
                assert!(Instant::now() < end, "peer {i} not registered");
                thread::sleep(Duration::from_millis(20));
            }
        }
        let before = ids();
        let (tx, evicted) = std::sync::mpsc::channel();
        a.shared.handshakes.on_finish(move |slots, id| {
            slots.evict(id);
            let _ = tx.send(());
        });
        let d = node("late-d");
        let _ = d.connect(ep, Some(a.node_id()));
        evicted.recv_timeout(Duration::from_secs(20)).unwrap();
        // Long enough for it to have been registered.
        for _ in 0..20 {
            assert_eq!(ids(), before);
            thread::sleep(Duration::from_millis(50));
        }
        assert!(peers.iter().all(|p| p.peers().len() == 1));
    }

    /// The pin still protects: an impostor at the pinned endpoint is
    /// refused whatever identity discovery learned.
    #[test]
    fn pin_still_refuses_impostor_on_learned_dial() {
        let impostor = node("impostor-pin", vec![]);
        let ep = impostor.local_addr().unwrap();
        let honest_id =
            KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"honest-elsewhere").address();
        let b = node("dialer-pin2", vec![(ep, Some(honest_id))]);
        for learned in [Some(impostor.node_id()), None] {
            assert!(matches!(
                connect_outbound(
                    &b.shared,
                    ep,
                    Requested::Learned(learned),
                    ConnKind::FullRelay
                ),
                Err(NodeError::Handshake(HandshakeError::UnexpectedPeer { .. }))
            ));
        }
    }

    // -------------------------------------------------------------------
    // Inbound eviction policy
    // -------------------------------------------------------------------

    fn cand(id: u64, age_ms: u64, group: u8) -> EvictionCandidate {
        let base = Instant::now() - Duration::from_secs(3600);
        EvictionCandidate {
            id,
            // Higher id = connected later (as node ids are assigned).
            connected_at: base + Duration::from_millis(age_ms),
            netgroup: vec![4, group, 0],
            last_block: None,
            last_tx: None,
        }
    }

    /// Same network group throughout: one peer kept for the group (the
    /// oldest), half the rest kept by uptime, and the youngest of what
    /// remains goes.
    #[test]
    fn evicts_youngest_unprotected_in_single_group() {
        let c: Vec<_> = (1..=4).map(|i| cand(i, i * 10, 7)).collect();
        // 1 protected by netgroup; of 2,3,4 the oldest (2) by uptime;
        // candidates 3 and 4: the youngest, 4, goes.
        assert_eq!(select_eviction(c, &[1; 32]), Some(4));
    }

    #[test]
    fn recent_block_and_tx_relayers_are_protected() {
        let mut c: Vec<_> = (1..=6).map(|i| cand(i, i * 10, 7)).collect();
        c[5].last_block = Some(Instant::now()); // id 6, youngest
        c[4].last_tx = Some(Instant::now()); // id 5
        // 1 (netgroup); 6 (block); 5 (tx); of 2,3,4 keep 2 (uptime);
        // candidates 3, 4: the youngest, 4, goes.
        assert_eq!(select_eviction(c, &[1; 32]), Some(4));
    }

    /// The most crowded network group loses a peer, so an attacker who
    /// fills our slots from one group evicts only its own connections.
    #[test]
    fn most_crowded_group_loses_a_peer() {
        let mut c = vec![];
        for i in 1..=4 {
            c.push(cand(i, i, i as u8)); // four honest, distinct groups, oldest
        }
        for i in 5..=12 {
            c.push(cand(i, i * 10, 99)); // eight attacker connections, one group
        }
        let victim = select_eviction(c.clone(), &[3; 32]).unwrap();
        assert!(
            victim >= 5,
            "an attacker connection is evicted, not {victim}"
        );
        assert_eq!(victim, 12, "the attacker group's youngest");
    }

    #[test]
    fn nobody_evicted_when_everyone_is_protected() {
        let c = vec![cand(1, 10, 1), cand(2, 20, 2)];
        assert_eq!(select_eviction(c, &[0; 32]), None);
        assert_eq!(select_eviction(vec![], &[0; 32]), None);
    }

    /// A port is announced only if a peer could reach it.
    #[test]
    fn announced_port_is_one_peers_can_reach() {
        for (listener, public, local) in [
            (None, 0, 0),
            (Some("127.0.0.1:19333"), 0, 19333),
            (Some("127.8.9.10:19333"), 0, 19333),
            (Some("[::1]:19333"), 0, 19333),
            (Some("[::ffff:127.0.0.1]:19333"), 0, 19333),
            (Some("0.0.0.0:19333"), 19333, 19333),
            (Some("[::]:19333"), 19333, 19333),
            // Perhaps behind a one-to-one NAT, as on most cloud hosts.
            (Some("10.0.0.5:19333"), 19333, 19333),
        ] {
            let at = listener.map(|a: &str| a.parse().unwrap());
            assert_eq!(announced_port(at, false), public, "{listener:?}, public");
            assert_eq!(announced_port(at, true), local, "{listener:?}, local peers");
        }
    }

    /// `--max-outbound` caps every persistent outbound slot, block-relay
    /// ones included, and zero also turns feelers off.
    #[test]
    fn max_outbound_caps_all_automatic_connections() {
        let id = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"cap");
        let mut c = NodeConfig::new(Params::regtest(), id);
        let split = |c: &NodeConfig| (c.target_outbound, c.target_block_relay);
        assert_eq!(split(&c), (8, 2), "default: 10 persistent slots");
        for (n, want) in [
            (10, (8, 2)),
            (4, (2, 2)),
            (3, (2, 1)),
            (2, (1, 1)),
            (1, (1, 0)),
        ] {
            c.set_max_outbound(n);
            assert_eq!(split(&c), want, "--max-outbound {n}");
            assert!(c.feeler_interval.is_some());
        }
        c.set_max_outbound(0);
        assert_eq!(split(&c), (0, 0));
        assert!(c.feeler_interval.is_none(), "no feelers at zero");
    }
}
