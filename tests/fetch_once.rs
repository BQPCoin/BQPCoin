//! Several peers offering the same chain cost one download and one
//! proof-of-work check, and none of them can hold a block back.

use bqpcoin::block::BlockHeader;
use bqpcoin::chain::genesis_block;
use bqpcoin::net::handshake::{self, Established, HandshakeConfig};
use bqpcoin::net::message::Message;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::*;
use std::collections::HashMap;
use std::net::TcpStream;
use std::thread;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(60);
/// Long enough for the node to have asked, had it been going to.
const QUIET: Duration = Duration::from_millis(700);
/// An allowance no test outlives.
const NEVER: Duration = Duration::from_secs(3600);

fn identity(tag: &str) -> KeyPair {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag.as_bytes())
}

fn node(params: &Params, tag: &str, block_wait: Duration) -> Node {
    let mut c = NodeConfig::new(params.clone(), identity(tag));
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    c.block_wait = block_wait;
    Node::start(c).unwrap()
}

/// `n` blocks on the genesis block.
fn chain(params: &Params, tag: &str, n: u32) -> Vec<Block> {
    let m = node(params, tag, NEVER);
    for _ in 0..n {
        m.mine_block(identity("reward").address()).unwrap();
    }
    m.with_state(|s| (1..=n).map(|h| s.chain.block_at(h).unwrap()).collect())
}

/// A peer under the test's control.
struct Raw {
    s: TcpStream,
    est: Established,
    blocks: HashMap<Hash512, Block>,
}

impl Raw {
    fn connect(n: &Node, params: &Params, tag: &str, blocks: &[Block]) -> Raw {
        let mut s = TcpStream::connect(n.local_addr().unwrap()).unwrap();
        let me = identity(tag);
        let cfg = HandshakeConfig {
            identity: &me,
            chain_id: params.network_id(),
            identity_scheme: params.p2p_identity_scheme,
            puzzle_bits: params.p2p_puzzle_bits,
            admission: None,
        };
        let est = handshake::initiate(&mut s, &cfg, Some(&n.node_id())).unwrap();
        let blocks = blocks.iter().map(|b| (b.hash(), b.clone())).collect();
        let mut raw = Raw { s, est, blocks };
        raw.send(&Message::Version {
            best_height: 0,
            best_hash: genesis_block(params).hash(),
            user_agent: "raw".into(),
            listen_port: 0,
            block_relay_only: false,
        });
        raw
    }

    fn send(&mut self, m: &Message) {
        self.est
            .send
            .write_record(&mut self.s, &m.encode())
            .unwrap();
    }

    /// The hashes of the next block request, if one starts to arrive
    /// within `wait`.
    fn asked(&mut self, wait: Duration) -> Option<Vec<Hash512>> {
        let end = Instant::now() + wait;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            self.s
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .unwrap();
            // Peeked, so that a timeout never splits a record.
            if !matches!(self.s.peek(&mut [0]), Ok(1)) {
                return None;
            }
            self.s.set_read_timeout(Some(WAIT)).unwrap();
            let rec = self.est.recv.read_record(&mut self.s).unwrap();
            if let Message::GetBlocks(hs) = Message::decode(&rec).unwrap() {
                return Some(hs);
            }
        }
    }

    fn deliver(&mut self, hashes: &[Hash512]) {
        for h in hashes {
            let b = self.blocks[h].clone();
            self.send(&Message::Block(b));
        }
    }
}

fn headers(blocks: &[Block]) -> Message {
    Message::Headers(
        blocks
            .iter()
            .map(|b| b.header.clone())
            .collect::<Vec<BlockHeader>>(),
    )
}

fn hashes(blocks: &[Block]) -> Vec<Hash512> {
    blocks.iter().map(|b| b.hash()).collect()
}

fn reaches(n: &Node, height: u32) -> bool {
    n.wait_until(WAIT, |s| s.chain.height() == height)
}

/// Three peers offer the same blocks: one is asked, once.
#[test]
fn a_block_is_requested_from_one_peer() {
    let p = Params::regtest();
    let blocks = chain(&p, "once-miner", 5);
    let n = node(&p, "once", NEVER);
    let mut first = Raw::connect(&n, &p, "once-0", &blocks);
    first.send(&headers(&blocks));
    assert_eq!(first.asked(WAIT), Some(hashes(&blocks)));
    let mut others: Vec<Raw> = (1..3)
        .map(|i| Raw::connect(&n, &p, &format!("once-{i}"), &blocks))
        .collect();
    for o in &mut others {
        o.send(&headers(&blocks));
        assert_eq!(o.asked(QUIET), None);
    }
    first.deliver(&hashes(&blocks));
    assert!(reaches(&n, 5));
    for o in &mut others {
        assert_eq!(o.asked(QUIET), None);
    }
    assert_eq!(n.peers().len(), 3, "standing by costs nobody its link");
}

/// A peer that takes a request and stays silent delays the blocks by its
/// allowance, once: its next request holds nobody up.
#[test]
fn a_silent_peer_delays_a_block_once() {
    let wait = Duration::from_secs(4);
    let p = Params::regtest();
    let blocks = chain(&p, "silent-miner", 3);
    let (old, new) = blocks.split_at(2);
    let n = node(&p, "silent", wait);
    let mut silent = Raw::connect(&n, &p, "silent-0", &blocks);
    let mut honest = Raw::connect(&n, &p, "silent-1", &blocks);
    let t = Instant::now();
    silent.send(&headers(old));
    assert_eq!(silent.asked(WAIT), Some(hashes(old)));
    honest.send(&headers(old));
    assert_eq!(honest.asked(WAIT), Some(hashes(old)));
    assert!(t.elapsed() >= wait, "{:?}", t.elapsed());
    honest.deliver(&hashes(old));
    assert!(reaches(&n, 2));
    // It answers at last, so that it can be asked again.
    silent.deliver(&hashes(old));
    silent.send(&headers(new));
    assert_eq!(silent.asked(WAIT), Some(hashes(new)));
    let t = Instant::now();
    honest.send(&headers(new));
    assert_eq!(honest.asked(WAIT), Some(hashes(new)));
    assert!(t.elapsed() < wait, "{:?}", t.elapsed());
    honest.deliver(&hashes(new));
    assert!(reaches(&n, 3));
}

/// A peer standing by takes over just the same while it keeps sending other
/// messages: from a silent fetcher, once overdue, and from one that left.
#[test]
fn a_busy_standby_peer_takes_over() {
    let p = Params::regtest();
    let blocks = chain(&p, "busy-miner", 2);
    for (leaves, wait) in [(false, Duration::from_secs(2)), (true, NEVER)] {
        let n = node(&p, &format!("busy-{leaves}"), wait);
        // Both connected first: a handshake could outlast the allowance.
        let mut first = Raw::connect(&n, &p, "busy-0", &blocks);
        let mut busy = Raw::connect(&n, &p, "busy-1", &blocks);
        let t = Instant::now();
        first.send(&headers(&blocks));
        assert_eq!(first.asked(WAIT), Some(hashes(&blocks)));
        busy.send(&headers(&blocks));
        let mut first = Some(first);
        let mut nonce = 0;
        let got = loop {
            // Never quiet for a whole look.
            busy.send(&Message::Ping(nonce));
            nonce += 1;
            if let Some(hs) = busy.asked(Duration::from_millis(20)) {
                break hs;
            }
            if leaves && nonce == 20 {
                first = None;
            }
            assert!(t.elapsed() < Duration::from_secs(30), "never asked");
        };
        assert_eq!(got, hashes(&blocks));
        if leaves {
            assert!(first.is_none(), "asked while the first was fetching");
        } else {
            assert!(t.elapsed() >= wait, "asked early: {:?}", t.elapsed());
        }
        busy.deliver(&got);
        assert!(reaches(&n, 2));
    }
}

/// A peer that disconnects frees its blocks at once, and for everyone: the next one asked can't keep them either.
#[test]
fn a_peer_that_leaves_frees_its_blocks() {
    let p = Params::regtest();
    let blocks = chain(&p, "gone-miner", 2);
    let n = node(&p, "gone", NEVER);
    let mut gone = Raw::connect(&n, &p, "gone-0", &blocks);
    gone.send(&headers(&blocks));
    assert_eq!(gone.asked(WAIT), Some(hashes(&blocks)));
    let mut without = Raw::connect(&n, &p, "gone-1", &blocks);
    without.send(&headers(&blocks));
    assert_eq!(without.asked(QUIET), None);
    drop(gone);
    assert_eq!(without.asked(WAIT), Some(hashes(&blocks)));
    // It keeps them waiting, but not another peer that has them.
    let mut honest = Raw::connect(&n, &p, "gone-2", &blocks);
    honest.send(&headers(&blocks));
    assert_eq!(honest.asked(WAIT), Some(hashes(&blocks)));
    honest.deliver(&hashes(&blocks));
    assert!(reaches(&n, 2));
}

/// The same after an answer that it doesn't have them.
#[test]
fn a_peer_without_the_blocks_frees_them() {
    let p = Params::regtest();
    let blocks = chain(&p, "lacks-miner", 2);
    let n = node(&p, "lacks", NEVER);
    let mut lacks = Raw::connect(&n, &p, "lacks-0", &blocks);
    lacks.send(&headers(&blocks));
    assert_eq!(lacks.asked(WAIT), Some(hashes(&blocks)));
    let mut honest = Raw::connect(&n, &p, "lacks-1", &blocks);
    honest.send(&headers(&blocks));
    assert_eq!(honest.asked(QUIET), None);
    lacks.send(&Message::NotFound(hashes(&blocks)));
    assert_eq!(honest.asked(WAIT), Some(hashes(&blocks)));
    honest.deliver(&hashes(&blocks));
    assert!(reaches(&n, 2));
}

/// Peers sending the same headers at the same time cost one evaluation per
/// header. At the live networks' PoW cost, so that the checks overlap.
#[test]
fn concurrent_header_syncs_share_the_pow_checks() {
    let mut p = Params::regtest();
    p.pow = Params::testnet().pow;
    p.pow_limit = u128::MAX >> 1;
    p.genesis_target = u128::MAX >> 1;
    let blocks = chain(&p, "pow-miner", 6);
    let n = node(&p, "pow", NEVER);
    let before = n.pow_headers_verified();
    let mut raws: Vec<Raw> = (0..3)
        .map(|i| Raw::connect(&n, &p, &format!("pow-{i}"), &blocks))
        .collect();
    let served: usize = thread::scope(|s| {
        let runs: Vec<_> = raws
            .iter_mut()
            .map(|r| {
                let m = headers(&blocks);
                s.spawn(move || {
                    r.send(&m);
                    let mut served = 0;
                    while let Some(hs) = r.asked(Duration::from_secs(8)) {
                        r.deliver(&hs);
                        served += hs.len();
                    }
                    served
                })
            })
            .collect();
        runs.into_iter().map(|h| h.join().unwrap()).sum()
    });
    assert!(reaches(&n, 6));
    assert_eq!(n.pow_headers_verified() - before, 6);
    assert_eq!(served, 6);
}
