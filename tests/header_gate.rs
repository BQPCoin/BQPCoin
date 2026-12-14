//! The header gate under ASERT (consensus rules version 8). A branch whose
//! timestamps barely advance is far ahead of ASERT's schedule, so its
//! targets harden exponentially and a few hundred headers can *claim* more
//! work than any real chain, without any PoW behind them. The pre-check
//! still demands each target exactly, and the gate then evaluates PoW in
//! batches, stopping at the first that fails: such a peer costs one batch
//! of evaluations and is banned, however many headers it sends. In its own
//! test binary, so the process-wide evaluation counter sees only this.

use bqpcoin::block::merkle_root;
use bqpcoin::chain::genesis_block;
use bqpcoin::net::handshake::{self, HandshakeConfig};
use bqpcoin::net::message::Message;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::*;
use std::net::TcpStream;
use std::sync::Mutex;
use std::time::Duration;

/// The tests here run one at a time: the evaluation counter is
/// process-wide.
static SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn unmined_asert_headers_claiming_more_work_cost_one_batch_and_a_ban() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let params = Params::testnet_rehearsal();
    let Retarget::Asert { half_life_secs } = params.retarget else {
        panic!("the rehearsal network uses ASERT")
    };
    let id = |tag: &str| KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes());
    let mut c = NodeConfig::new(params.clone(), id("gate"));
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    let a = Node::start(c).unwrap();
    for _ in 0..20 {
        a.mine_block(id("reward").address()).unwrap();
    }
    let tip_work = a.with_state(|s| s.chain.tip_work());

    // 2,000 headers from genesis, one second apart: each target exactly
    // ASERT's, the claimed work far above the node's, no PoW at all.
    let g = genesis_block(&params);
    let cb = Transaction::coinbase(1, vec![]);
    let mut headers: Vec<BlockHeader> = vec![];
    let mut prev = g.hash();
    for h in 1..=2000u32 {
        let target = if h == 1 {
            params.genesis_target
        } else {
            params.asert_target(
                half_life_secs,
                headers[0].time,
                h - 1,
                headers[h as usize - 2].time,
            )
        };
        let mut hdr = BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&[cb.wtxid()]),
            time: params.genesis_time + 1 + h as u64,
            target,
            nonce: 0,
        };
        while bqpcoin::pow::meets_target(&hdr, &params.pow) {
            hdr.nonce += 1;
        }
        prev = hdr.hash();
        headers.push(hdr);
    }
    let claimed = headers.iter().fold(0u128, |w, h| {
        w.saturating_add(bqpcoin::block::work_for_target(h.target))
    });
    assert!(
        claimed > tip_work,
        "the branch claims more work than the node's chain"
    );
    assert!(
        a.with_state(|s| s.chain.precheck_headers(&headers)).is_ok(),
        "exact ASERT targets pass the pre-check"
    );

    let before = bqpcoin::pow::headers_evaluated();
    let mut s = TcpStream::connect(a.local_addr().unwrap()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let me = KeyPair::from_seed(params.p2p_identity_scheme, b"mallory");
    let cfg = HandshakeConfig {
        identity: &me,
        chain_id: params.network_id(),
        identity_scheme: params.p2p_identity_scheme,
        puzzle_bits: params.p2p_puzzle_bits,
        admission: None,
    };
    let mut est = handshake::initiate(&mut s, &cfg, Some(&a.node_id())).unwrap();
    let version = Message::Version {
        best_height: 0,
        best_hash: g.hash(),
        user_agent: "raw".into(),
        listen_port: 0,
        block_relay_only: false,
    };
    est.send.write_record(&mut s, &version.encode()).unwrap();
    est.send
        .write_record(&mut s, &Message::Headers(headers).encode())
        .unwrap();
    let mut closed = false;
    for _ in 0..200 {
        if est.recv.read_record(&mut s).is_err() {
            closed = true;
            break;
        }
    }
    assert!(closed, "banned");
    let spent = bqpcoin::pow::headers_evaluated() - before;
    let (batch, _) = bqpcoin::pow::worker_stats();
    assert!(
        spent >= 1 && spent <= batch as u64,
        "{spent} evaluations, batch {batch}"
    );
    assert!(a.wait_until(Duration::from_secs(10), |s| s.chain.height() == 20));
}

/// A header page that extends headers whose bodies are still on their way
/// (scheduled, not stored) is pre-checked against the scheduled branch's
/// own block 1. Ordinary sync never gets here locally (the next page is
/// only asked for once the bodies have arrived), so a raw peer forces it:
/// it sends a page that overtakes the node's chain from genesis, holds back
/// the bodies the node asks for, sends the next page, and only then
/// serves the bodies.
#[test]
fn a_page_extending_scheduled_headers_uses_their_branchs_block_1() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let params = Params::testnet_rehearsal();
    let id = |tag: &str| KeyPair::from_seed(params.p2p_identity_scheme, tag.as_bytes());
    let mut c = NodeConfig::new(params.clone(), id("sched"));
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    let b = Node::start(c).unwrap();
    b.mine_block(id("ours").address()).unwrap();

    // Our branch from genesis: 10 blocks 700 s apart (so its block 1 and
    // every later target differ from the node's).
    let mut ours = Chain::new(params.clone());
    let addr = id("theirs").address();
    for _ in 0..10 {
        let prev = ours.tip();
        let height = ours.height() + 1;
        let cb = Transaction::coinbase(
            height,
            vec![TxOut {
                value: params.subsidy(height),
                address: addr,
            }],
        );
        let mut blk = Block {
            header: BlockHeader {
                version: 1,
                prev,
                merkle_root: merkle_root(&[cb.wtxid()]),
                time: params.genesis_time + 5 + 700 * height as u64,
                target: ours.expected_target(&prev),
                nonce: 0,
            },
            txs: vec![cb],
        };
        bqpcoin::miner::mine(&mut blk, &params.pow, 1 << 22).unwrap();
        assert!(ours.submit_block(blk, None).is_ok());
    }
    let blocks: Vec<Block> = (1..=10).map(|h| ours.block_at(h).unwrap()).collect();
    let by_hash: std::collections::HashMap<_, _> =
        blocks.iter().map(|b| (b.hash(), b.clone())).collect();

    let mut s = TcpStream::connect(b.local_addr().unwrap()).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    let me = id("raw-peer");
    let cfg = HandshakeConfig {
        identity: &me,
        chain_id: params.network_id(),
        identity_scheme: params.p2p_identity_scheme,
        puzzle_bits: params.p2p_puzzle_bits,
        admission: None,
    };
    let mut est = handshake::initiate(&mut s, &cfg, Some(&b.node_id())).unwrap();
    let send = |est: &mut handshake::Established, s: &mut TcpStream, m: Message| {
        est.send.write_record(s, &m.encode()).unwrap();
    };
    send(
        &mut est,
        &mut s,
        Message::Version {
            best_height: 10,
            best_hash: blocks[9].hash(),
            user_agent: "raw".into(),
            listen_port: 0,
            block_relay_only: false,
        },
    );
    // Page 1 (blocks 1-5) overtakes the node's one block: scheduled.
    let headers: Vec<BlockHeader> = blocks.iter().map(|b| b.header.clone()).collect();
    send(&mut est, &mut s, Message::Headers(headers[..5].to_vec()));
    let mut wanted = vec![];
    while wanted.is_empty() {
        let m = Message::decode(
            &est.recv
                .read_record(&mut s)
                .expect("the node asks for the bodies"),
        )
        .unwrap();
        if let Message::GetBlocks(hs) = m {
            wanted = hs;
        }
    }
    assert!(
        b.with_state(|st| !st.chain.contains(&headers[0].hash())),
        "bodies held back"
    );
    // Page 2 (blocks 6-10) extends block 5, scheduled but not stored.
    send(&mut est, &mut s, Message::Headers(headers[5..].to_vec()));
    // Now the bodies, and any asked for later.
    let mut serve = wanted;
    let tip = blocks[9].hash();
    let deadline = std::time::Instant::now() + Duration::from_secs(30);
    while b.tip().1 != tip {
        assert!(
            std::time::Instant::now() < deadline,
            "the node didn't sync our branch"
        );
        for h in serve.drain(..) {
            send(&mut est, &mut s, Message::Block(by_hash[&h].clone()));
        }
        // Whole records arrive at once on loopback, so a timeout between
        // them just means nothing more was asked for yet.
        s.set_read_timeout(Some(Duration::from_millis(500)))
            .unwrap();
        match est.recv.read_record(&mut s) {
            Ok(bytes) => {
                if let Ok(Message::GetBlocks(hs)) = Message::decode(&bytes) {
                    serve = hs;
                }
            }
            Err(bqpcoin::net::transport::TransportError::Io(e))
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(e) => panic!("the node dropped us (banned?): {e}"),
        }
    }
    assert_eq!(b.peers().len(), 1, "not banned");
}
