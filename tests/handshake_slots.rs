//! Peers that stall during the handshake can't lock others out, inbound or
//! outbound.

use bqpcoin::net::handshake::{self, HandshakeConfig};
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::*;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

fn identity(tag: &str) -> KeyPair {
    KeyPair::from_seed(SigScheme::SlhDsaShake128f, tag.as_bytes())
}

fn node(tag: &str, f: impl FnOnce(&mut NodeConfig)) -> Node {
    let mut c = NodeConfig::new(Params::regtest(), identity(tag));
    c.listen = Some("127.0.0.1:0".parse().unwrap());
    c.set_max_outbound(0);
    f(&mut c);
    Node::start(c).unwrap()
}

/// Whether the far end closed the connection within `t`.
fn closed_within(s: &mut TcpStream, t: Duration) -> bool {
    s.set_read_timeout(Some(t)).unwrap();
    let mut buf = [0u8; 65536];
    loop {
        match s.read(&mut buf) {
            Ok(0) => return true,
            Ok(_) => {}
            Err(e) => {
                return !matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                );
            }
        }
    }
}

/// Connections that never send a first message fill every slot; an honest
/// peer still connects at once.
#[test]
fn idle_connections_dont_lock_out_an_honest_peer() {
    let a = node("idle-a", |_| {});
    let addr = a.local_addr().unwrap();
    let slots = NodeConfig::new(Params::regtest(), identity("x")).max_inbound_handshakes;
    let _idle: Vec<TcpStream> = (0..2 * slots)
        .map(|_| {
            let mut s = TcpStream::connect(addr).unwrap();
            // A frame's length, and never the frame.
            let _ = s.write_all(&20_000u32.to_le_bytes());
            s
        })
        .collect();
    thread::sleep(Duration::from_millis(500));
    let b = node("idle-b", |_| {});
    b.connect(addr, Some(a.node_id())).unwrap();
    assert_eq!(b.peers().len(), 1);
}

/// Bytes trickled in don't extend the first message's deadline.
#[test]
fn a_trickled_first_message_is_cut_off() {
    let a = node("trickle-a", |c| {
        c.handshake_first_timeout = Duration::from_secs(1)
    });
    let mut s = TcpStream::connect(a.local_addr().unwrap()).unwrap();
    let mut w = s.try_clone().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop2 = stop.clone();
    let h = thread::spawn(move || {
        let _ = w.write_all(&20_000u32.to_le_bytes());
        while !stop2.load(Ordering::SeqCst) && w.write_all(&[0]).is_ok() {
            thread::sleep(Duration::from_millis(100));
        }
    });
    let t = Instant::now();
    assert!(closed_within(&mut s, Duration::from_secs(20)));
    assert!(t.elapsed() >= Duration::from_millis(900));
    stop.store(true, Ordering::SeqCst);
    h.join().unwrap();
}

/// Sends the first message whole, then fails to write anything more.
struct FirstMessageOnly {
    stream: TcpStream,
    sent: bool,
}

impl Read for FirstMessageOnly {
    fn read(&mut self, b: &mut [u8]) -> io::Result<usize> {
        self.stream.read(b)
    }
}

impl Write for FirstMessageOnly {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        if self.sent {
            return Err(io::Error::other("stalling"));
        }
        self.stream.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.sent = true;
        self.stream.flush()
    }
}

/// Peers that solve the puzzle and then stall hold every slot; an honest
/// peer still connects, long before their deadline. (Solving a puzzle is
/// cheap: bounding only unsolved handshakes would just move the lockout.)
#[test]
fn solving_the_puzzle_then_stalling_doesnt_lock_out_an_honest_peer() {
    let a = node("solved-a", |c| {
        c.max_inbound_handshakes = 4;
        c.max_handshake_signatures = 1;
        c.handshake_timeout = Duration::from_secs(600);
    });
    let addr = a.local_addr().unwrap();
    let params = Params::regtest();
    let id = identity("solved-attacker");
    let cfg = HandshakeConfig {
        identity: &id,
        chain_id: params.network_id(),
        identity_scheme: params.p2p_identity_scheme,
        puzzle_bits: params.p2p_puzzle_bits,
        admission: None,
    };
    let _stalled: Vec<TcpStream> = (0..4)
        .map(|_| {
            let stream = TcpStream::connect(addr).unwrap();
            let kept = stream.try_clone().unwrap();
            let mut s = FirstMessageOnly {
                stream,
                sent: false,
            };
            // It got our second message, so the puzzle was accepted.
            assert!(matches!(
                handshake::initiate(&mut s, &cfg, None),
                Err(handshake::HandshakeError::Io(e)) if e.to_string() == "stalling"
            ));
            kept
        })
        .collect();
    let b = node("solved-b", |_| {});
    b.connect(addr, Some(a.node_id())).unwrap();
    assert_eq!(b.peers().len(), 1);
}

/// Many honest peers connecting at once wait their turn for our signature
/// rather than being dropped.
#[test]
fn a_burst_of_honest_peers_all_connect() {
    let a = node("burst-a", |c| c.max_handshake_signatures = 1);
    let addr = a.local_addr().unwrap();
    thread::scope(|s| {
        for i in 0..16 {
            let id = a.node_id();
            s.spawn(move || {
                let b = node(&format!("burst-{i}"), |_| {});
                b.connect(addr, Some(id)).unwrap();
            });
        }
    });
}

/// A responder trickling bytes can't hold our dial past the deadline.
#[test]
fn a_trickling_responder_is_given_up_on() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let h = thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        let _ = s.write_all(&20_000u32.to_le_bytes());
        while s.write_all(&[0]).is_ok() {
            thread::sleep(Duration::from_millis(100));
        }
    });
    let b = node("dial-b", |c| c.handshake_timeout = Duration::from_secs(1));
    let t = Instant::now();
    assert!(b.connect(addr, None).is_err());
    assert!(t.elapsed() < Duration::from_secs(20), "{:?}", t.elapsed());
    h.join().unwrap();
}
