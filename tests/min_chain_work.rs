//! A node below the minimum chain work downloads no block of a chain that
//! hasn't proven that much in its headers.

use bqpcoin::block::BlockHeader;
use bqpcoin::chain::{Chain, genesis_block};
use bqpcoin::mempool::Mempool;
use bqpcoin::net::handshake::{self, Established, HandshakeConfig};
use bqpcoin::net::message::Message;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::*;
use std::collections::HashMap;
use std::net::TcpStream;
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(60);
/// Long enough for the node to have asked, had it been going to.
const QUIET: Duration = Duration::from_millis(700);

fn identity(tag: &str) -> KeyPair {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag.as_bytes())
}

fn node(tag: &str, min_chain_work: u128, f: impl FnOnce(&mut NodeConfig)) -> Node {
    let mut c = NodeConfig::new(Params::regtest(), identity(tag));
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    c.min_chain_work = min_chain_work;
    f(&mut c);
    Node::start(c).unwrap()
}

/// `base` and `n` more blocks, ten minutes apart, so that the target stays
/// where it is; `tag` tells branches apart.
fn extend(base: &[Block], tag: &str, n: usize) -> Vec<Block> {
    let params = Params::regtest();
    let mut chain = Chain::new(params.clone());
    for b in base {
        chain.submit_block(b.clone(), None).unwrap();
    }
    let mut blocks = base.to_vec();
    for _ in 0..n {
        let time = params.genesis_time + 600 * (blocks.len() as u64 + 1);
        let to = identity(tag).address();
        let mut b = miner::build_template(&chain, &Mempool::new(), to, time);
        miner::mine(&mut b, &params.pow, u64::MAX).unwrap();
        chain.submit_block(b.clone(), None).unwrap();
        blocks.push(b);
    }
    blocks
}

/// The work of the genesis block and `blocks`.
fn work(blocks: &[Block]) -> u128 {
    let genesis = genesis_block(&Params::regtest()).header;
    blocks
        .iter()
        .map(|b| &b.header)
        .chain([&genesis])
        .map(|h| bqpcoin::block::work_for_target(h.target))
        .sum()
}

fn headers(blocks: &[Block]) -> Message {
    let hs: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();
    Message::Headers(hs)
}

fn hashes(blocks: &[Block]) -> Vec<Hash512> {
    blocks.iter().map(|b| b.hash()).collect()
}

/// A peer under the test's control.
struct Raw {
    s: TcpStream,
    est: Established,
    nonce: u64,
}

impl Raw {
    fn connect(n: &Node, tag: &str) -> Raw {
        let params = Params::regtest();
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
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.set_nodelay(true).unwrap();
        let mut raw = Raw { s, est, nonce: 0 };
        raw.send(&Message::Version {
            best_height: 0,
            best_hash: genesis_block(&params).hash(),
            user_agent: "raw".into(),
            listen_port: 0,
            block_relay_only: false,
        });
        raw.exchange(&[]);
        raw
    }

    fn send(&mut self, m: &Message) {
        self.est
            .send
            .write_record(&mut self.s, &m.encode())
            .unwrap();
    }

    fn receive(&mut self) -> Message {
        Message::decode(&self.est.recv.read_record(&mut self.s).unwrap()).unwrap()
    }

    /// Send `ms`; what the node sent by the time it had processed them.
    fn exchange(&mut self, ms: &[Message]) -> Vec<Message> {
        for m in ms {
            self.send(m);
        }
        self.nonce += 1;
        self.send(&Message::Ping(self.nonce));
        let mut seen = vec![];
        loop {
            match self.receive() {
                Message::Pong(n) if n == self.nonce => return seen,
                m => seen.push(m),
            }
        }
    }

    /// Serve the node the bodies it asked for, and asks for next, from
    /// `blocks`; the hashes, in order.
    fn serve(&mut self, blocks: &[Block], mut seen: Vec<Message>) -> Vec<Hash512> {
        let by_hash: HashMap<Hash512, &Block> = blocks.iter().map(|b| (b.hash(), b)).collect();
        let mut served = vec![];
        loop {
            let want = requested(&seen);
            if want.is_empty() {
                return served;
            }
            let bodies: Vec<Message> = want
                .iter()
                .map(|h| Message::Block(by_hash[h].clone()))
                .collect();
            seen = self.exchange(&bodies);
            served.extend(want);
        }
    }
}

/// The blocks asked for in `seen`.
fn requested(seen: &[Message]) -> Vec<Hash512> {
    seen.iter()
        .filter_map(|m| match m {
            Message::GetBlocks(hs) => Some(hs.clone()),
            _ => None,
        })
        .flatten()
        .collect()
}

/// Where each header request in `seen` continues from.
fn continues_from(seen: &[Message]) -> Vec<Hash512> {
    seen.iter()
        .filter_map(|m| match m {
            Message::GetHeaders { locator } => Some(locator[0]),
            _ => None,
        })
        .collect()
}

/// Nothing is fetched while a chain's headers prove one evaluation too
/// little; one header more, announced later, releases all of it.
#[test]
fn no_block_is_fetched_below_the_minimum() {
    let blocks = extend(&[], "gate", 6);
    let n = node("gate", work(&blocks[..5]) + 1, |_| {});
    let mut p = Raw::connect(&n, "gate-peer");
    let seen = p.exchange(&[headers(&blocks[..5])]);
    assert_eq!(requested(&seen), []);
    assert_eq!(continues_from(&seen), [blocks[4].hash()], "asks for more");
    // The peer has no more: its chain isn't forgotten, nor is it blamed.
    let seen = p.exchange(&[Message::Headers(vec![])]);
    assert_eq!(requested(&seen), []);
    assert_eq!((n.tip().0, n.peers().len()), (0, 1));
    assert_eq!(n.pow_headers_verified(), 5);

    let seen = p.exchange(&[headers(&blocks[5..])]);
    assert_eq!(p.serve(&blocks, seen), hashes(&blocks));
    assert_eq!(n.tip(), (6, blocks[5].hash()));
    assert_eq!(n.pow_headers_verified(), 6, "each header checked once");
}

/// Held headers have shown their PoW: one that hasn't gets its sender
/// banned as soon as it arrives, not once the minimum is claimed.
#[test]
fn held_headers_must_have_valid_pow() {
    let blocks = extend(&[], "forged", 3);
    let n = node("forged", u128::MAX, |_| {});
    let mut p = Raw::connect(&n, "forged-peer");
    assert_eq!(requested(&p.exchange(&[headers(&blocks[..2])])), []);
    let mut forged = blocks[2].header.clone();
    while pow::meets_target(&forged, &Params::regtest().pow) {
        forged.nonce += 1;
    }
    p.send(&Message::Headers(vec![forged]));
    while p.est.recv.read_record(&mut p.s).is_ok() {}
    let end = Instant::now() + WAIT;
    while !n.peers().is_empty() {
        assert!(Instant::now() < end);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(TcpStream::connect(n.local_addr().unwrap()).is_ok_and(|s| {
        s.set_read_timeout(Some(WAIT)).unwrap();
        matches!(std::io::Read::read(&mut &s, &mut [0]), Ok(0) | Err(_))
    }));
}

/// A tip announced while the headers before it are still being fetched
/// doesn't start the sync over, and a page received twice changes nothing.
#[test]
fn an_announcement_doesnt_restart_a_held_branch() {
    let blocks = extend(&[], "ahead", 8);
    let n = node("ahead", work(&blocks), |_| {});
    let mut p = Raw::connect(&n, "ahead-peer");
    p.exchange(&[headers(&blocks[..4])]);
    let seen = p.exchange(&[headers(&blocks[7..])]);
    assert_eq!(continues_from(&seen), [blocks[3].hash()]);
    // Both requests are answered.
    let seen = p.exchange(&[headers(&blocks[4..6]), headers(&blocks[4..6])]);
    assert_eq!(continues_from(&seen), [blocks[5].hash()], "asked on once");
    // An overlapping page is taken from where it is new.
    let seen = p.exchange(&[headers(&blocks[2..])]);
    assert_eq!(p.serve(&blocks, seen), hashes(&blocks));
    assert_eq!(n.tip(), (8, blocks[7].hash()));
    assert_eq!(n.pow_headers_verified(), 8);
}

/// A peer that reorganises while its branch is held: what follows the fork
/// is replaced, and its work no longer counts.
#[test]
fn a_held_branch_follows_the_peers_reorganisation() {
    let old = extend(&[], "reorg-old", 5);
    let new = extend(&old[..2], "reorg-new", 5);
    // More than the old branch and the new one's page together would have,
    // counted from the old branch's end.
    let n = node("reorg", work(&new), |_| {});
    let mut p = Raw::connect(&n, "reorg-peer");
    p.exchange(&[headers(&old)]);
    let seen = p.exchange(&[headers(&new[2..6])]);
    assert_eq!(requested(&seen), []);
    let seen = p.exchange(&[headers(&new[6..])]);
    assert_eq!(p.serve(&new, seen), hashes(&new));
    assert_eq!(n.tip(), (7, new[6].hash()));
}

/// The same when the held branch is longer than a header page: the peer, not
/// having the branch's end, answers from the node's own chain, with headers
/// the node already holds. It goes on from there to the fork.
#[test]
fn a_reorganisation_more_than_a_page_ahead_is_found() {
    let old = extend(&[], "page-old", 6);
    let new = extend(&old[..5], "page-new", 3);
    let n = node("page", work(&new), |_| {});
    let mut p = Raw::connect(&n, "page-peer");
    p.exchange(&[headers(&old)]);
    let seen = p.exchange(&[headers(&new[7..])]);
    assert_eq!(continues_from(&seen), [old[5].hash()]);
    for page in [&new[..2], &new[2..4]] {
        let seen = p.exchange(&[headers(page)]);
        assert_eq!(continues_from(&seen), [page[1].hash()]);
    }
    let seen = p.exchange(&[headers(&new[4..6])]);
    assert_eq!(continues_from(&seen), [new[5].hash()]);
    let seen = p.exchange(&[headers(&new[6..])]);
    assert_eq!(p.serve(&new, seen), hashes(&new));
    assert_eq!(n.tip(), (8, new[7].hash()));
}

/// A page adds to a held branch at a cost that doesn't grow with the branch:
/// one-header pages take no more bookkeeping than a single page.
#[test]
fn a_held_branch_is_totalled_once() {
    let blocks = extend(&[], "pages", 40);
    let n = node("pages", work(&blocks), |_| {});
    let mut p = Raw::connect(&n, "pages-peer");
    let mut seen = vec![];
    for page in blocks.chunks(1) {
        assert_eq!(requested(&seen), []);
        assert_eq!(n.headers_totalled(), 0);
        seen = p.exchange(&[headers(page)]);
    }
    assert_eq!(n.headers_totalled(), 40);
    assert_eq!(p.serve(&blocks, seen), hashes(&blocks));
    assert_eq!(n.tip(), (40, blocks[39].hash()));
}

/// Nodes: one below the minimum follows nobody until a peer's chain grows
/// past it, over many header pages, then syncs and follows it normally.
#[test]
fn a_new_node_syncs_once_a_peer_has_the_minimum() {
    let blocks = extend(&[], "nodes", 23);
    let a = node("nodes-a", 0, |c| c.headers_batch = 3);
    for b in &blocks[..20] {
        a.submit_block(b.clone()).unwrap();
    }
    let b = node("nodes-b", work(&blocks[..22]), |_| {});
    b.connect(a.local_addr().unwrap(), Some(a.node_id()))
        .unwrap();
    let end = Instant::now() + WAIT;
    while b.pow_headers_verified() < 20 {
        assert!(Instant::now() < end, "{}", b.pow_headers_verified());
        std::thread::sleep(Duration::from_millis(20));
    }
    a.submit_block(blocks[20].clone()).unwrap();
    std::thread::sleep(QUIET);
    assert_eq!((b.tip().0, b.peers().len()), (0, 1));
    a.submit_block(blocks[21].clone()).unwrap();
    assert!(b.wait_until(WAIT, |s| s.chain.height() == 22));
    a.submit_block(blocks[22].clone()).unwrap();
    assert!(b.wait_until(WAIT, |s| s.chain.height() == 23));
    assert_eq!(b.pow_headers_verified(), 23);
}

/// A held branch longer than an ordinary peer may have waiting for download
/// (here 4,001 headers), with a PoW cache far smaller, is still downloaded,
/// new tips arriving meanwhile included, and each header's PoW checked once:
/// not again when its block arrives, which would be under the chain's lock.
#[test]
fn a_long_held_branch_is_released_whole() {
    let blocks = extend(&[], "long", 4_100);
    let n = node("long", work(&blocks[..4_099]), |c| {
        c.max_pending_headers = 1;
        c.cache_caps.pow = 100;
    });
    let evaluated = n.with_state(|s| s.chain.pow_evaluated());
    let mut p = Raw::connect(&n, "long-peer");
    for page in blocks[..4_000].chunks(2_000) {
        assert_eq!(requested(&p.exchange(&[headers(page)])), []);
    }
    let seen = p.exchange(&[headers(&blocks[4_000..4_099])]);
    let first = requested(&seen);
    assert_eq!(first, hashes(&blocks[..first.len()]));
    let more = p.exchange(&[headers(&blocks[4_099..])]);
    assert_eq!(requested(&more), []);
    assert_eq!(p.serve(&blocks, seen), hashes(&blocks));
    assert_eq!(n.tip(), (4_100, blocks[4_099].hash()));
    assert_eq!(n.pow_headers_verified(), 4_100);
    assert_eq!(n.with_state(|s| s.chain.pow_evaluated()), evaluated);
}
