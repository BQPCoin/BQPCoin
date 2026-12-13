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
use std::time::Duration;

#[test]
fn unmined_asert_headers_claiming_more_work_cost_one_batch_and_a_ban() {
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
