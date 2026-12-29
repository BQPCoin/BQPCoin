//! The local miner gives up, or starts over, during a search: it checks for
//! shutdown, a stop request and a new tip before every PoW evaluation. The
//! node's own one also waits while the node is cut off, if asked to.

use bqpcoin::block::BlockHeader;
use bqpcoin::chain::ChainError;
use bqpcoin::net::handshake::{self, Established, HandshakeConfig};
use bqpcoin::net::message::{MAX_HEADERS, Message};
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::*;
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

fn node(tag: &str, params: Params) -> Arc<Node> {
    node_with(tag, params, |_| {})
}

fn node_with(tag: &str, params: Params, f: impl FnOnce(&mut NodeConfig)) -> Arc<Node> {
    let id = KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes());
    let mut c = NodeConfig::new(params, id);
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    f(&mut c);
    Arc::new(Node::start(c).unwrap())
}

/// Regtest where every nonce wins: each search ends at its first
/// evaluation, so a test can act at a known point around it. The stop hook
/// is called before the template is built (1), before the evaluation (2),
/// and again once it has won (3).
fn every_nonce_wins() -> Params {
    let mut p = Params::regtest();
    p.pow_limit = u128::MAX;
    p.genesis_target = u128::MAX;
    p
}

/// Regtest with a target no nonce will meet in a test's lifetime: every
/// search is still unfinished when it is interrupted.
fn unminable() -> Params {
    let mut p = Params::regtest();
    p.genesis_target = 1;
    p
}

fn to() -> Address {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"miner").address()
}

/// Shutdown during an unfinished search ends it promptly, with nothing
/// submitted.
#[test]
fn shutdown_ends_an_unfinished_search() {
    let n = node("mine-shutdown", unminable());
    let m = n.clone();
    let search = std::thread::spawn(move || m.mine_block(to()));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!search.is_finished(), "still searching");
    let t = Instant::now();
    n.shutdown().unwrap();
    let r = search.join().unwrap();
    assert!(matches!(r, Err(ChainError::ShuttingDown)), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    assert_eq!(n.tip().0, 0);
}

/// A caller's stop request (as `generatetoaddress` passes for an RPC stop)
/// ends an unfinished search too, and the node goes on.
#[test]
fn a_stop_request_ends_an_unfinished_search() {
    let n = node("mine-stop", unminable());
    let stop = Arc::new(AtomicBool::new(false));
    let (m, s) = (n.clone(), stop.clone());
    let search = std::thread::spawn(move || m.mine_block_until(to(), &|| s.load(Ordering::SeqCst)));
    std::thread::sleep(Duration::from_millis(300));
    assert!(!search.is_finished(), "still searching");
    let t = Instant::now();
    stop.store(true, Ordering::SeqCst);
    let r = search.join().unwrap();
    assert!(matches!(r, Err(ChainError::ShuttingDown)), "{r:?}");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    // The node itself is still up.
    assert_eq!(n.tip().0, 0);
    assert!(n.mine_block_until(to(), &|| true).is_err());
}

/// A competing block arriving during a search moves the miner onto it: the
/// block it then finds extends the new tip, not the parent it started on.
#[test]
fn a_new_tip_during_a_search_moves_the_template() {
    let n = node("mine-tip", Params::regtest());
    let genesis = n.tip().1;
    // A competing block on the same parent, mined but not yet submitted.
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"other").address();
    let mut competing =
        n.with_state(|s| miner::build_template(&s.chain, &s.mempool, other, 1_764_892_900));
    miner::mine(&mut competing, &Params::regtest().pow, u64::MAX).unwrap();
    let competing_hash = competing.hash();
    // The stop hook is called once before the template is built and then
    // before every evaluation: the competing block arrives at the first
    // evaluation of the search on genesis.
    let calls = AtomicUsize::new(0);
    let pending = std::sync::Mutex::new(Some(competing));
    let h = n
        .mine_block_until(to(), &|| {
            if calls.fetch_add(1, Ordering::SeqCst) == 1
                && let Some(b) = pending.lock().unwrap().take()
            {
                n.submit_block(b).unwrap();
            }
            false
        })
        .unwrap();
    assert!(pending.lock().unwrap().is_none(), "submitted mid-search");
    assert!(calls.load(Ordering::SeqCst) >= 3, "searched on after it");
    let found = n.with_state(|s| s.chain.block(&h)).unwrap();
    assert_ne!(competing_hash, genesis);
    assert_eq!(found.header.prev, competing_hash, "built on the new tip");
    assert_eq!(n.tip(), (2, h));
}

/// A stop request that comes during the winning evaluation is honoured:
/// nothing is submitted.
#[test]
fn a_stop_during_the_winning_evaluation_submits_nothing() {
    let n = node("mine-win-stop", every_nonce_wins());
    let calls = AtomicUsize::new(0);
    let r = n.mine_block_until(to(), &|| calls.fetch_add(1, Ordering::SeqCst) + 1 >= 3);
    assert!(matches!(r, Err(ChainError::ShuttingDown)), "{r:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 3, "asked again after the win");
    assert_eq!(n.tip().0, 0, "nothing submitted");
}

/// A competing block that arrives during the winning evaluation: the found
/// block is not submitted onto the old parent (it would be a side branch);
/// the miner starts over on the new tip and extends it.
#[test]
fn a_tip_moving_during_the_winning_evaluation_moves_the_miner() {
    let n = node("mine-win-tip", every_nonce_wins());
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"other").address();
    let competing =
        n.with_state(|s| miner::build_template(&s.chain, &s.mempool, other, 1_764_892_900));
    let competing_hash = competing.hash();
    let calls = AtomicUsize::new(0);
    let pending = std::sync::Mutex::new(Some(competing));
    let h = n
        .mine_block_until(to(), &|| {
            if calls.fetch_add(1, Ordering::SeqCst) + 1 == 3
                && let Some(b) = pending.lock().unwrap().take()
            {
                n.submit_block(b).unwrap();
            }
            false
        })
        .unwrap();
    assert!(pending.lock().unwrap().is_none(), "arrived after the win");
    let found = n.with_state(|s| s.chain.block(&h)).unwrap();
    assert_eq!(found.header.prev, competing_hash, "built on the new tip");
    assert_eq!(n.tip(), (2, h), "the returned block is the tip");
}

/// A refreshed template with the same header (same parent, transactions
/// and timestamp, held fixed here by a minimum timestamp ahead of wall
/// time) resumes at the next untried nonce: across many refreshes, the
/// nonces tried are exactly the evaluations run, none repeated.
#[test]
fn a_refreshed_template_resumes_its_nonce() {
    let mut params = Params::regtest();
    params.genesis_target = 1; // never found
    params.genesis_time = 4_000_000_000; // the template time stays fixed
    let n = node_with("mine-resume", params, |c| {
        c.template_refresh = Duration::from_millis(40)
    });
    let stop = Arc::new(AtomicBool::new(false));
    let (m, s) = (n.clone(), stop.clone());
    let search = std::thread::spawn(move || m.mine_block_until(to(), &|| s.load(Ordering::SeqCst)));
    std::thread::sleep(Duration::from_millis(500)); // about 12 refreshes
    stop.store(true, Ordering::SeqCst);
    assert!(search.join().unwrap().is_err());
    let (evals, resume) = n.mining_progress(&to());
    let resume = resume.expect("stopped mid-search");
    assert!(evals > 0);
    assert_eq!(resume.time, 4_000_000_001);
    assert_eq!(
        resume.nonce, evals,
        "resumed at each refresh, never restarted"
    );
}

/// Two miners on one node, for different payouts, refreshing on the same
/// fixed timestamp: each resumes its own search, neither restarting the
/// other's at nonce 0.
#[test]
fn concurrent_miners_each_resume_their_own_search() {
    let mut params = Params::regtest();
    params.genesis_target = 1;
    params.genesis_time = 4_000_000_000;
    let n = node_with("mine-two", params, |c| {
        c.template_refresh = Duration::from_millis(20)
    });
    let stop = Arc::new(AtomicBool::new(false));
    let payouts: Vec<Address> = [b"pay-a", b"pay-b"]
        .iter()
        .map(|t| KeyPair::from_seed(SigScheme::SlhDsaShake128f, *t).address())
        .collect();
    let searches: Vec<_> = payouts
        .iter()
        .map(|&a| {
            let (m, s) = (n.clone(), stop.clone());
            std::thread::spawn(move || m.mine_block_until(a, &|| s.load(Ordering::SeqCst)))
        })
        .collect();
    std::thread::sleep(Duration::from_millis(500)); // ~25 refreshes each
    stop.store(true, Ordering::SeqCst);
    for s in searches {
        assert!(s.join().unwrap().is_err());
    }
    for a in &payouts {
        let (evals, resume) = n.mining_progress(a);
        let resume = resume.expect("stopped mid-search");
        assert!(evals > 0);
        assert_eq!(resume.nonce, evals, "{a}: its own search, never restarted");
    }
}

/// A zero refresh interval still tries a nonce per template, so mining
/// makes progress (it used to rebuild templates forever).
#[test]
fn a_zero_refresh_interval_still_mines() {
    let n = node_with("mine-zero", Params::regtest(), |c| {
        c.template_refresh = Duration::ZERO
    });
    let m = n.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(m.mine_block(to())).unwrap());
    let r = rx.recv_timeout(Duration::from_secs(30)).expect("mined");
    assert!(r.is_ok(), "{r:?}");
    assert_eq!(n.tip().0, 1);
}

/// The miner's per-address diagnostics stay bounded however many payout
/// addresses it mines to: the least recently updated are dropped.
#[test]
fn mining_diagnostics_are_bounded() {
    use bqpcoin::net::node::MAX_MINER_PROGRESS;
    let n = node("mine-many", unminable());
    let addrs: Vec<Address> = (0..MAX_MINER_PROGRESS as u32 + 5)
        .map(|i| KeyPair::from_seed(SigScheme::SlhDsaShake128f, &i.to_le_bytes()).address())
        .collect();
    for a in &addrs {
        let calls = AtomicUsize::new(0);
        // Stop after a few evaluations.
        let _ = n.mine_block_until(*a, &|| calls.fetch_add(1, Ordering::SeqCst) >= 5);
        assert!(n.mining_progress_len() <= MAX_MINER_PROGRESS);
    }
    assert_eq!(n.mining_progress_len(), MAX_MINER_PROGRESS);
    let last = addrs.last().unwrap();
    assert!(n.mining_progress(last).0 > 0, "the newest is kept");
    assert_eq!(
        n.mining_progress(&addrs[0]),
        (0, None),
        "the oldest dropped"
    );
}

/// Poll `f` (outside any node lock) for up to 30 s.
fn eventually(mut f: impl FnMut() -> bool) -> bool {
    let t = Instant::now();
    while t.elapsed() < Duration::from_secs(30) {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    false
}

/// A hook that stops the node's own miner after its first winning
/// evaluation, before submission, until released; later wins pass. It
/// counts every arrival (every win), the held one included.
struct Barrier {
    won: Arc<AtomicBool>,
    release: Arc<AtomicBool>,
    wins: Arc<AtomicUsize>,
}

fn barrier(n: &Node) -> Barrier {
    let won = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let wins = Arc::new(AtomicUsize::new(0));
    let (w, r, count) = (won.clone(), release.clone(), wins.clone());
    let first = AtomicBool::new(true);
    n.set_miner_submit_hook(Some(Arc::new(move || {
        count.fetch_add(1, Ordering::SeqCst);
        if first.swap(false, Ordering::SeqCst) {
            w.store(true, Ordering::SeqCst);
            while !r.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    })));
    Barrier { won, release, wins }
}

/// A pause that has returned is a checkpoint: a block the miner had already
/// found when it was paused is dropped, so the height stays fixed. The
/// miner is still alive afterwards: resumed for one block, it mines one.
#[test]
fn a_pause_drops_a_block_found_before_it() {
    let n = node("pause-drops", Params::regtest());
    n.start_miner(to(), Duration::ZERO, true);
    let b = barrier(&n);
    n.set_mining(true);
    assert!(eventually(|| b.won.load(Ordering::SeqCst)), "a win");
    let h = n.tip().0;
    n.set_mining(false);
    b.release.store(true, Ordering::SeqCst);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(n.tip().0, h, "nothing submitted after the pause returned");
    n.set_mining_blocks(1);
    assert!(eventually(|| n.mining_paused()));
    assert_eq!(n.tip().0, h + 1, "the miner is still alive");
}

/// A new budget set while a block from the old one is waiting to submit:
/// that block is dropped, and exactly the new budget's blocks are mined.
#[test]
fn a_new_budget_counts_only_its_own_blocks() {
    let n = node("budget-replaced", Params::regtest());
    n.start_miner(to(), Duration::ZERO, true);
    let b = barrier(&n);
    n.set_mining_blocks(5);
    assert!(eventually(|| b.won.load(Ordering::SeqCst)));
    let h = n.tip().0;
    n.set_mining_blocks(3);
    b.release.store(true, Ordering::SeqCst);
    assert!(eventually(|| n.mining_paused()));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(n.tip().0, h + 3, "exactly the new budget's three");
    assert_eq!(n.mining_blocks_left(), Some(0));
    // The held win was dropped, not charged to the new budget: four wins
    // in all, the held one and three new (an isolated node, no reorgs).
    assert_eq!(b.wins.load(Ordering::SeqCst), 4);
}

/// A pause and an immediate resume around a winning search: the search is
/// given up (its block dropped) and the miner carries on, so the next
/// one-block run finishes.
#[test]
fn a_quick_pause_and_resume_keeps_the_miner_running() {
    let n = node("quick-resume", Params::regtest());
    n.start_miner(to(), Duration::ZERO, true);
    let b = barrier(&n);
    n.set_mining(true);
    assert!(eventually(|| b.won.load(Ordering::SeqCst)));
    let h = n.tip().0;
    n.set_mining(false);
    n.set_mining_blocks(1);
    b.release.store(true, Ordering::SeqCst);
    assert!(
        eventually(|| n.mining_paused()),
        "the one-block run finished"
    );
    assert_eq!(n.tip().0, h + 1);
    // From a new win, not the held one: two wins in all.
    assert_eq!(b.wins.load(Ordering::SeqCst), 2);
}

/// Shutdown stops the node's own miner, mid-search, promptly.
#[test]
fn shutdown_stops_the_nodes_own_miner() {
    let n = node("miner-shutdown", unminable());
    n.start_miner(to(), Duration::ZERO, false);
    std::thread::sleep(Duration::from_millis(100));
    let t = Instant::now();
    n.shutdown().unwrap();
    assert!(t.elapsed() < Duration::from_secs(5));
    assert_eq!(n.tip().0, 0);
}

// A node cut off (`NodeConfig::pause_mining_if_isolated`). When it waits and
// for how long is tested with a clock of its own, in `net::mining`.

/// A node whose own miner waits once the node has had no peers for `limit`.
fn node_that_waits(tag: &str, limit: Duration) -> Arc<Node> {
    node_with(tag, Params::regtest(), |c| {
        c.pause_mining_if_isolated = Some(limit)
    })
}

fn connect(a: &Node, b: &Node) {
    a.connect(b.local_addr().unwrap(), Some(b.node_id()))
        .unwrap();
}

/// The height doesn't change for a while.
fn mines_nothing(n: &Node) -> bool {
    let before = (n.tip(), n.mining_stats().evaluations);
    std::thread::sleep(Duration::from_millis(200));
    before == (n.tip(), n.mining_stats().evaluations)
}

/// A peer played by the test: it says what it is told to, and nothing else.
struct Peer {
    stream: TcpStream,
    link: Established,
}

impl Peer {
    /// Connected to `n`, with the `Version` that opens every link sent.
    fn of(n: &Node, tag: &str) -> Peer {
        let mut p = Peer::linked(n, tag);
        p.opens(n);
        p
    }

    /// Connected to `n`, and hasn't sent its `Version`.
    fn linked(n: &Node, tag: &str) -> Peer {
        let stream = TcpStream::connect(n.local_addr().unwrap()).unwrap();
        Peer::on(stream, n, tag, true)
    }

    fn opens(&mut self, n: &Node) {
        self.say(Message::Version {
            best_height: 0,
            best_hash: n.with_state(|s| s.chain.block_at(0).unwrap().hash()),
            user_agent: "played".into(),
            listen_port: 0,
            block_relay_only: false,
        });
    }

    /// Dialled by `n`, and hasn't sent its `Version`.
    fn dialled_by(n: &Arc<Node>, tag: &str) -> Peer {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let (dialler, at) = (n.clone(), listener.local_addr().unwrap());
        let dials = std::thread::spawn(move || dialler.connect(at, None).map(|_| ()));
        let p = Peer::on(listener.accept().unwrap().0, n, tag, false);
        dials.join().unwrap().unwrap();
        p
    }

    /// The handshake, as whoever `dialled` or as the other side.
    fn on(mut stream: TcpStream, n: &Node, tag: &str, dialled: bool) -> Peer {
        let params = n.with_state(|s| s.chain.params().clone());
        stream
            .set_read_timeout(Some(Duration::from_secs(30)))
            .unwrap();
        let cfg = HandshakeConfig {
            identity: &KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes()),
            chain_id: params.network_id(),
            identity_scheme: params.p2p_identity_scheme,
            puzzle_bits: params.p2p_puzzle_bits,
            admission: None,
        };
        let link = match dialled {
            true => handshake::initiate(&mut stream, &cfg, Some(&n.node_id())),
            false => handshake::respond(&mut stream, &cfg),
        };
        Peer {
            stream,
            link: link.unwrap(),
        }
    }

    fn say(&mut self, m: Message) {
        self.link
            .send
            .write_record(&mut self.stream, &m.encode())
            .unwrap();
    }

    /// The next message that `pick` takes, passing over the others.
    fn hear<T>(&mut self, pick: impl Fn(Message) -> Option<T>) -> T {
        loop {
            let m = self.link.recv.read_record(&mut self.stream).unwrap();
            if let Some(t) = pick(Message::decode(&m).unwrap()) {
                return t;
            }
        }
    }

    fn is_asked_for_headers(&mut self) {
        self.hear(|m| matches!(m, Message::GetHeaders { .. }).then_some(()));
    }

    /// Wait until the node has dealt with all it was told.
    fn is_heard(&mut self) {
        self.say(Message::Ping(7));
        self.hear(|m| (m == Message::Pong(7)).then_some(()));
    }

    /// Send the headers of `blocks`, and them once they are asked for.
    fn gives(&mut self, blocks: &[Block]) {
        let headers = blocks.iter().map(|b| b.header.clone()).collect();
        self.say(Message::Headers(headers));
        self.is_asked_for(blocks);
        for b in blocks {
            self.say(Message::Block(b.clone()));
        }
    }

    fn is_asked_for(&mut self, blocks: &[Block]) {
        let ids = self.hear(|m| match m {
            Message::GetBlocks(ids) => Some(ids),
            _ => None,
        });
        assert_eq!(ids, blocks.iter().map(|b| b.hash()).collect::<Vec<_>>());
    }

    /// Say that there is nothing beyond what the node has.
    fn has_no_more(&mut self) {
        self.say(Message::Headers(vec![]));
        self.is_heard();
    }
}

/// `count` blocks that a node of its own mines.
fn chain_of(count: u32, params: Params) -> Vec<Block> {
    let n = node("chain-of", params);
    for _ in 0..count {
        n.mine_block(to()).unwrap();
    }
    n.with_state(|s| (1..=count).map(|h| s.chain.block_at(h).unwrap()).collect())
}

/// A node cut off stops mining. When a peer is back with a longer chain, it
/// waits until it has all of that chain and the peer has no more, and mines
/// on top of it. Another peer that announced the same blocks, and then says
/// nothing, doesn't hold that up.
#[test]
fn a_node_cut_off_mines_again_only_once_it_has_caught_up() {
    // Also how long it waits for the peer's next message, so generous.
    let limit = Duration::from_secs(5);
    let n = node_that_waits("cut-off", limit);
    n.start_miner(to(), Duration::from_secs(1), false);
    assert!(eventually(|| n.mining_isolated()));
    let alone = n.mining_stats();
    assert_eq!(alone.accepted, u64::from(n.tip().0), "it mined until then");
    assert!(alone.accepted > 0 && alone.active > Duration::ZERO);
    assert!(mines_nothing(&n));

    let work = |n: &Node| n.with_state(|s| s.chain.tip_work());
    let other = node("cut-off-other", Params::regtest());
    while work(&other) <= work(&n) || other.tip().0 < 3 {
        other.mine_block(to()).unwrap();
    }
    let theirs: Vec<Block> =
        other.with_state(|s| (1..).map_while(|h| s.chain.block_at(h)).collect());
    let headers: Vec<BlockHeader> = theirs.iter().map(|b| b.header.clone()).collect();
    let still_waits = |step: &str| {
        assert!(n.mining_isolated(), "{step}");
        assert_eq!(n.mining_stats().evaluations, alone.evaluations, "{step}");
    };

    let mut p = Peer::of(&n, "cut-off-peer");
    p.is_asked_for_headers();
    still_waits("a peer is back");
    p.say(Message::Headers(headers.clone()));
    let asked = p.hear(|m| match m {
        Message::GetBlocks(ids) => Some(ids),
        _ => None,
    });
    assert_eq!(asked, theirs.iter().map(|b| b.hash()).collect::<Vec<_>>());
    let mut silent = Peer::of(&n, "cut-off-silent");
    silent.say(Message::Headers(headers));
    silent.is_heard();
    let (last, before) = theirs.split_last().unwrap();
    for b in before {
        p.say(Message::Block(b.clone()));
    }
    p.is_heard();
    still_waits("one block is still to come");
    assert_ne!(n.tip(), other.tip());
    p.say(Message::Block(last.clone()));
    p.is_asked_for_headers();
    assert_eq!(n.tip(), other.tip(), "it has the peer's chain");
    still_waits("the peer may have more");
    let t = Instant::now();
    p.say(Message::Headers(vec![]));
    assert!(eventually(|| !n.mining_isolated()));
    assert!(t.elapsed() < limit / 2, "it hasn't given up on the other");

    let (height, tip) = other.tip();
    assert!(eventually(|| n.tip().0 > height));
    let below = n.with_state(|s| s.chain.block_at(height).unwrap().hash());
    assert_eq!(below, tip, "on top of the peer's chain");
    let now = n.mining_stats();
    assert!(now.isolated >= Duration::from_millis(200), "{now:?}");
}

/// What a node that was cut off has when peers come back: no blocks of its
/// own, and 3 to mine. `links` are to peers that haven't said anything yet,
/// so that no handshake takes from the `limit`.
fn cut_off_with_three_to_mine(n: &Node, links: &[&str]) -> Vec<Peer> {
    n.start_miner(to(), Duration::ZERO, true);
    let links = links.iter().map(|tag| Peer::linked(n, tag)).collect();
    assert!(eventually(|| n.mining_isolated()));
    n.set_mining_blocks(3);
    links
}

/// It goes on waiting, and hasn't mined at all.
fn still_waits(n: &Node, step: &str) {
    assert!(mines_nothing(n) && n.mining_isolated(), "{step}");
    assert_eq!(n.mining_stats().evaluations, 0, "{step}");
    assert_eq!(n.mining_status(), (false, Some(3)), "{step}");
}

/// It waits no longer, sooner than it would have given up, and mines its 3
/// blocks.
fn goes_on(n: &Node, limit: Duration) {
    let t = Instant::now();
    assert!(eventually(|| !n.mining_isolated()));
    assert!(t.elapsed() < limit / 2, "it hasn't given up waiting");
    assert!(eventually(|| n.mining_paused()));
}

/// A peer that is behind and says it has no more doesn't end the wait while
/// another one is sending a longer chain, not between two pages of it
/// either.
#[test]
fn a_peer_that_is_behind_does_not_end_the_wait() {
    let limit = Duration::from_secs(2);
    let n = node_that_waits("behind", limit);
    let theirs = chain_of(4, Params::regtest());
    let mut links = cut_off_with_three_to_mine(&n, &["ahead", "before", "between"]);
    let [ahead, before, between] = &mut links[..] else {
        unreachable!()
    };
    let (one, two) = theirs.split_at(2);

    ahead.opens(&n);
    ahead.is_asked_for_headers();
    ahead.say(Message::Headers(
        one.iter().map(|b| b.header.clone()).collect(),
    ));
    ahead.is_asked_for(one);
    before.opens(&n);
    before.is_asked_for_headers();
    before.has_no_more();
    still_waits(&n, "blocks are still to come");
    for b in one {
        ahead.say(Message::Block(b.clone()));
    }
    ahead.is_asked_for_headers();
    assert_eq!(n.tip().0, 2);
    still_waits(&n, "there may be another page");
    between.opens(&n);
    between.is_asked_for_headers();
    between.has_no_more();
    still_waits(&n, "only another peer has no more");

    ahead.gives(two);
    ahead.is_asked_for_headers();
    assert_eq!(n.tip().0, 4);
    still_waits(&n, "there may be a third page");
    ahead.has_no_more();
    goes_on(&n, limit);
    assert_eq!((n.tip().0, n.mining_blocks_left()), (7, Some(0)));
    let theirs = theirs.last().unwrap().hash();
    n.with_state(|s| assert_eq!(s.chain.block_at(4).unwrap().hash(), theirs));
}

/// What a peer was asked before blocks came from another one says nothing
/// about the chain they are on, however late it answers. If the other one
/// leaves in the middle, the miner waits as if nobody had answered.
#[test]
fn a_peer_that_leaves_in_the_middle_is_waited_for() {
    let limit = Duration::from_secs(2);
    let n = node_that_waits("leaves", limit);
    let theirs = chain_of(3, Params::regtest());
    let mut links = cut_off_with_three_to_mine(&n, &["ahead", "before"]);
    let mut behind = links.pop().unwrap();
    let mut leaves = links.pop().unwrap();
    leaves.opens(&n);
    leaves.is_asked_for_headers();
    leaves.say(Message::Headers(
        theirs.iter().map(|b| b.header.clone()).collect(),
    ));
    leaves.is_asked_for(&theirs);
    behind.opens(&n);
    behind.is_asked_for_headers();
    let t = Instant::now();
    for b in &theirs {
        leaves.say(Message::Block(b.clone()));
    }
    leaves.is_asked_for_headers();
    behind.has_no_more();
    drop(leaves);
    assert!(eventually(|| !n.mining_isolated()));
    assert!(t.elapsed() >= limit, "after {:?}", t.elapsed());
    assert_eq!(n.peers().len(), 1);
}

/// A peer that has said it has no more isn't waited for again over the
/// blocks it sent before that, here when it announces one it never explains.
#[test]
fn a_peer_that_had_finished_is_not_waited_for_again() {
    let limit = Duration::from_secs(2);
    let n = node_that_waits("finished", limit);
    let theirs = chain_of(4, Params::regtest());
    let headers =
        |blocks: &[Block]| Message::Headers(blocks.iter().map(|b| b.header.clone()).collect());
    let mut links = cut_off_with_three_to_mine(&n, &["first", "second"]);
    let [first, second] = &mut links[..] else {
        unreachable!()
    };
    for p in [&mut *first, &mut *second] {
        p.opens(&n);
        p.is_asked_for_headers();
    }
    first.say(headers(&theirs[..2]));
    first.is_asked_for(&theirs[..2]);
    second.say(headers(&theirs[..3]));
    second.is_heard();
    for b in &theirs[..2] {
        first.say(Message::Block(b.clone()));
    }
    first.is_asked_for_headers();
    first.has_no_more();
    second.is_asked_for(&theirs[2..3]);
    // The node doesn't have the block before this one yet, so it asks.
    first.say(headers(&theirs[3..]));
    first.is_asked_for_headers();
    second.say(Message::Block(theirs[2].clone()));
    second.is_asked_for_headers();
    still_waits(&n, "the second may have more");
    second.has_no_more();
    goes_on(&n, limit);
}

/// A full page of headers is seldom the last one, also when none of them
/// was new.
#[test]
fn after_a_full_page_there_may_be_another() {
    let limit = Duration::from_secs(2);
    let n = node_that_waits("full-page", limit);
    let mut links = cut_off_with_three_to_mine(&n, &["full", "short"]);
    let [full, behind] = &mut links[..] else {
        unreachable!()
    };
    let known = n.with_state(|s| s.chain.block_at(0).unwrap().header.clone());
    full.opens(&n);
    full.is_asked_for_headers();
    full.say(Message::Headers(vec![known; MAX_HEADERS]));
    full.is_asked_for_headers();
    behind.opens(&n);
    behind.is_asked_for_headers();
    behind.has_no_more();
    still_waits(&n, "there may be another page");
    full.has_no_more();
    goes_on(&n, limit);
}

/// Checking a page of headers takes a while. Another peer that has no more
/// doesn't end the wait meanwhile.
#[test]
fn headers_that_are_being_checked_are_waited_for() {
    let mut params = every_nonce_wins();
    params.retarget_interval = 1_000;
    // About 20 ms for each, in any build.
    let header = chain::genesis_block(&params).header;
    let t = Instant::now();
    pow::Scratchpad::new().pow_hash(&header, &params.pow);
    let slower = Duration::from_millis(20).as_secs_f64() / t.elapsed().as_secs_f64();
    params.pow.rounds = (params.pow.rounds as f64 * slower) as u32;
    let theirs = chain_of(40, params.clone());
    let n = node_with("checked", params, |c| {
        c.pause_mining_if_isolated = Some(Duration::from_secs(2))
    });
    let mut links = cut_off_with_three_to_mine(&n, &["ahead", "behind"]);
    let [ahead, behind] = &mut links[..] else {
        unreachable!()
    };
    for p in [&mut *ahead, &mut *behind] {
        p.opens(&n);
        p.is_asked_for_headers();
    }
    ahead.say(Message::Headers(
        theirs.iter().map(|b| b.header.clone()).collect(),
    ));
    assert!(eventually(|| n.pow_headers_verified() > 0));
    behind.has_no_more();
    let checked = n.pow_headers_verified();
    ahead.hear(|m| matches!(m, Message::GetBlocks(_)).then_some(()));
    assert!(n.mining_isolated(), "with {checked} of 40 checked");
    assert_eq!(n.mining_stats().evaluations, 0);
}

/// A catch-up that takes longer than the limit is waited for while headers
/// or blocks keep coming.
#[test]
fn a_slow_catch_up_is_waited_for() {
    let limit = Duration::from_millis(1_500);
    let n = node_that_waits("slow", limit);
    // Long between blocks, so that it has none of its own.
    n.start_miner(to(), Duration::from_secs(60), false);
    assert!(eventually(|| n.mining_isolated()));
    let other = node("slow-other", Params::regtest());
    let blocks: Vec<Block> = (0..4)
        .map(|_| {
            let h = other.mine_block(to()).unwrap();
            other.with_state(|s| s.chain.block(&h)).unwrap()
        })
        .collect();

    let mut p = Peer::of(&n, "slow-peer");
    let headers = |b: &Block| Message::Headers(vec![b.header.clone()]);
    let bodies = |b: &Block| Message::Block(b.clone());
    let t = Instant::now();
    for m in blocks.iter().map(headers).chain(blocks.iter().map(bodies)) {
        p.say(m);
        std::thread::sleep(limit / 3);
        assert!(n.mining_isolated(), "after {:?}", t.elapsed());
    }
    assert_eq!(n.tip(), other.tip());
    p.say(Message::Headers(vec![]));
    assert!(eventually(|| !n.mining_isolated()));
}

/// A search that would go on for ever ends once the node is cut off, whether
/// it keeps its template or renews it for every nonce. (None of those is
/// given up because the tip moved.) A link on which no `Version` has come
/// isn't a peer.
#[test]
fn a_node_cut_off_ends_its_search() {
    for refresh in [Duration::from_secs(3_600), Duration::ZERO] {
        let n = node_with("cut-off-search", unminable(), |c| {
            c.pause_mining_if_isolated = Some(Duration::from_millis(400));
            c.template_refresh = refresh;
        });
        n.start_miner(to(), Duration::ZERO, false);
        let _p = Peer::dialled_by(&n, "no-version");
        assert_eq!(n.peers().len(), 1);
        assert!(eventually(|| n.mining_isolated()));
        assert!(mines_nothing(&n));
        assert_eq!(n.peers().len(), 1, "the link is still there");
        let s = n.mining_stats();
        assert!(s.evaluations > 1, "{s:?}");
        assert_eq!(s.templates > 1, refresh.is_zero(), "{s:?}");
        assert_eq!((s.abandoned, s.found), (0, 0), "{s:?}");
    }
}

/// The time without peers starts again with every peer, also one that came
/// and went while the miner wasn't looking.
#[test]
fn a_peer_that_came_and_went_starts_the_time_again() {
    let limit = Duration::from_millis(600);
    let n = node_that_waits("came-and-went", limit);
    let b = barrier(&n);
    n.start_miner(to(), Duration::ZERO, false);
    assert!(eventually(|| b.won.load(Ordering::SeqCst)));
    // While the miner is held it doesn't look at the peers.
    std::thread::sleep(limit + Duration::from_millis(100));
    let mut p = Peer::of(&n, "came-and-went-peer");
    p.is_asked_for_headers();
    drop(p);
    assert!(eventually(|| n.peers().is_empty()));
    b.release.store(true, Ordering::SeqCst);
    assert!(eventually(|| n.mining_isolated()));
    assert!(n.tip().0 > 1, "it mined on after the block it was held at");
}

/// The operator's pause and the blocks still to mine are left alone by a cut
/// off node that comes back, and the other way round.
#[test]
fn being_cut_off_changes_neither_a_pause_nor_a_budget() {
    let n = node_that_waits("budget", Duration::from_millis(400));
    n.start_miner(to(), Duration::from_millis(50), true);
    // At most 8 of them before it is cut off.
    n.set_mining_blocks(20);
    assert!(eventually(|| n.mining_isolated()));
    let (paused, left) = n.mining_status();
    assert!(!paused && left.unwrap() >= 11, "{left:?}");
    assert_eq!(20 - left.unwrap(), u64::from(n.tip().0));
    assert!(mines_nothing(&n));
    assert_eq!(n.mining_status(), (paused, left));

    // Back: exactly the rest of the 20.
    let peer = node("budget-peer", Params::regtest());
    connect(&n, &peer);
    assert!(eventually(|| n.mining_paused()));
    assert_eq!((n.tip().0, n.mining_blocks_left()), (20, Some(0)));
    assert!(!n.mining_isolated());

    // Cut off while paused. Resuming doesn't end that, and pausing then
    // outlasts it.
    let waited = n.mining_stats().isolated;
    n.disconnect(n.peers()[0].id);
    assert!(eventually(|| n.mining_isolated()));
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(n.mining_stats().isolated, waited, "it was paused anyway");
    n.set_mining(true);
    assert!(mines_nothing(&n) && n.mining_isolated());
    assert!(n.mining_stats().isolated > waited);
    n.set_mining(false);
    connect(&n, &peer);
    assert!(eventually(|| !n.mining_isolated()));
    assert!(mines_nothing(&n) && n.mining_paused());
    n.set_mining_blocks(1);
    assert!(eventually(|| n.mining_paused()));
    assert_eq!(n.tip().0, 21);
}

/// Peers that send no blocks don't stop the miner, and one that never says
/// what it has holds up a node that was cut off no longer than the limit.
#[test]
fn silent_peers_do_not_stop_the_miner() {
    let limit = Duration::from_millis(400);
    let n = node_that_waits("silent", limit);
    n.start_miner(to(), Duration::from_millis(20), false);
    assert!(eventually(|| n.mining_isolated()));
    let back = Instant::now();
    let mut p = Peer::of(&n, "silent-peer");
    p.is_asked_for_headers();
    assert!(eventually(|| !n.mining_isolated()));
    assert!(back.elapsed() >= limit, "it waited for an answer first");
    let (height, waited) = (n.tip().0, n.mining_stats().isolated);
    std::thread::sleep(3 * limit);
    // Not the same to the microsecond: it says that it no longer waits just
    // before it stops counting the time.
    assert!(n.mining_stats().isolated < waited + limit);
    assert!(n.tip().0 > height + 1, "it mines on");
    assert_eq!(n.peers().len(), 1, "and the peer is still there");
}

/// A block found is submitted, however long the node has been alone by then.
/// What it mines when called directly has nothing to do with any of this,
/// and it stops as promptly as ever.
#[test]
fn a_block_found_as_the_node_is_cut_off_counts() {
    let limit = Duration::from_millis(300);
    let n = node_that_waits("found-alone", limit);
    let mut p = Peer::of(&n, "found-alone-peer");
    p.is_heard();
    let b = barrier(&n);
    n.start_miner(to(), Duration::ZERO, false);
    assert!(eventually(|| b.won.load(Ordering::SeqCst)));
    // While the miner is held it doesn't look at the peers.
    drop(p);
    assert!(eventually(|| n.peers().is_empty()));
    std::thread::sleep(limit);
    b.release.store(true, Ordering::SeqCst);
    assert!(eventually(|| n.mining_isolated()));
    let s = n.mining_stats();
    assert_eq!((n.tip().0, s.found, s.accepted), (1, 1, 1));

    n.mine_block(to()).unwrap();
    let after = n.mining_stats();
    assert_eq!(n.tip().0, 2);
    assert_eq!((after.found, after.evaluations), (1, s.evaluations));
    let t = Instant::now();
    n.shutdown().unwrap();
    assert!(t.elapsed() < Duration::from_secs(5));
}

/// A block that is found just as another one arrives is counted as found
/// but not accepted, and its template as abandoned.
#[test]
fn a_block_found_too_late_is_counted_apart() {
    let n = node("too-late", Params::regtest());
    let w = Wallet::from_seed([1; 64], SigScheme::SlhDsaShake128f);
    for _ in 0..3 {
        n.mine_block(w.primary_address()).unwrap();
    }
    let tx = n.with_state(|s| w.pay(&s.chain, to(), COIN, 2_000));
    n.submit_tx(tx.unwrap()).unwrap();
    let b = barrier(&n);
    n.start_miner(to(), Duration::ZERO, true);
    n.set_mining_blocks(1);
    assert!(eventually(|| b.won.load(Ordering::SeqCst)));
    n.mine_block(to()).unwrap();
    b.release.store(true, Ordering::SeqCst);
    assert!(eventually(|| n.mining_paused()));
    let s = n.mining_stats();
    assert_eq!((s.found, s.accepted, s.abandoned), (2, 1, 1));
    assert_eq!((s.templates, n.tip().0), (2, 5));
    // The payment was in it, and in the block that came first.
    assert_eq!((s.fees, s.bytes, s.signatures), (0, 0, 0));
}
