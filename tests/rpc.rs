//! The node's JSON-RPC interface: authentication, the wallet's lifecycle
//! (create, lock, unlock, restart), payments, and co-signing a policy spend
//! across three nodes.

use bqpcoin::descriptor::checksum;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::rpc::{self, RpcError, RpcServer, codes};
use bqpcoin::wallet_file::KdfParams;
use bqpcoin::*;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

fn dir(tag: &str) -> PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-rpc-{tag}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn node(tag: &str) -> Arc<Node> {
    node_on(tag, Params::regtest())
}

fn node_on(tag: &str, params: Params) -> Arc<Node> {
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

struct Rpc {
    server: RpcServer,
    dir: PathBuf,
}

impl Rpc {
    fn start(node: &Arc<Node>, dir: &Path) -> Rpc {
        let server = RpcServer::start(
            node.clone(),
            dir,
            "127.0.0.1:0".parse().unwrap(),
            KdfParams::INSECURE_FOR_TESTS,
        )
        .unwrap();
        Rpc {
            server,
            dir: dir.to_path_buf(),
        }
    }

    fn addr(&self) -> SocketAddr {
        self.server.local_addr()
    }

    fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let cookie = rpc::read_cookie(&self.dir).unwrap();
        rpc::call(self.addr(), &cookie, method, params)
    }

    fn ok(&self, method: &str, params: Value) -> Value {
        self.call(method, params)
            .unwrap_or_else(|e| panic!("{method}: {e:?}"))
    }

    fn code(&self, method: &str, params: Value) -> i64 {
        self.call(method, params).expect_err(method).code
    }
}

fn mine(node: &Node, to: &str, n: usize) {
    let to = Address::decode(to).unwrap();
    for _ in 0..n {
        node.mine_block(to).unwrap();
    }
}

/// The wallet's queries over RPC read the chain's wallet index: none of
/// them asked about an address the node wasn't watching.
fn no_full_scans(n: &Node) {
    assert_eq!(
        n.with_state(|s| s.chain.unwatched_queries()),
        0,
        "a wallet query missed the wallet index"
    );
}

/// A wallet loaded from its file when the RPC starts, on a node whose
/// chain already pays it, is watched before its first query.
#[test]
fn a_wallet_loaded_at_start_reads_the_index_from_its_first_query() {
    let d = dir("index-at-start");
    let addr = {
        let n = node("rpc-index-1");
        let r = Rpc::start(&n, &d);
        r.ok("createwallet", json!(["pw"]))["address"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let n = node("rpc-index-2");
    mine(&n, &addr, 3);
    let r = Rpc::start(&n, &d);
    let total = 3 * Params::regtest().subsidy(1);
    assert_eq!(r.ok("getbalance", json!([])), json!(total));
    no_full_scans(&n);
}

/// Issuing addresses: the next use of the wallet watches each by one
/// lookup (and one read of the store's address index).
#[test]
fn new_addresses_are_watched_by_one_lookup_each() {
    let n = node("rpc-index-new");
    let r = Rpc::start(&n, &dir("index-new"));
    let addr = r.ok("createwallet", json!(["pw"]))["address"]
        .as_str()
        .unwrap()
        .to_string();
    mine(&n, &addr, 2);
    r.ok("getbalance", json!([]));
    let lookups = n.with_state(|s| s.chain.watch_lookups());
    r.ok("walletpassphrase", json!(["pw", 60]));
    let fresh: Vec<String> = (0..3)
        .map(|_| {
            r.ok("getnewaddress", json!([]))
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    r.ok("getbalance", json!([]));
    // Each address is looked up once, when first watched: registering the
    // wallet's addresses as they come is linear, not a walk over all of
    // them each time.
    assert_eq!(n.with_state(|s| s.chain.watch_lookups()), lookups + 3);
    // Paid afterwards, they count at once.
    mine(&n, &fresh[2], 1);
    let total = 3 * Params::regtest().subsidy(1);
    assert_eq!(r.ok("getbalance", json!([])), json!(total));
    no_full_scans(&n);
}

#[test]
fn requests_need_the_cookie_and_errors_are_json_rpc() {
    let n = node("rpc-auth");
    let d = dir("auth");
    let r = Rpc::start(&n, &d);
    // No cookie, or a wrong one: HTTP 401.
    let e = rpc::call(r.addr(), "__cookie__:00", "getinfo", json!([])).unwrap_err();
    assert_eq!((e.code, e.message.as_str()), (codes::TRANSPORT, "HTTP 401"));
    // The cookie file is owner-only.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let m = std::fs::metadata(d.join(rpc::COOKIE_FILE))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(m & 0o777, 0o600);
    }
    let info = r.ok("getinfo", json!([]));
    assert_eq!(info["network"], "bqpcoin-regtest");
    assert_eq!(info["height"], 0);
    assert_eq!(info["wallet"], Value::Null);
    assert!(r.ok("help", json!([])).as_array().unwrap().len() > 20);
    assert_eq!(r.code("nosuchmethod", json!([])), codes::METHOD_NOT_FOUND);
    assert_eq!(
        r.code("send", json!(["not an address", 1])),
        codes::INVALID_PARAMS
    );
    assert_eq!(r.code("getbalance", json!([])), codes::NO_WALLET);
    assert_eq!(
        r.code("sendrawtransaction", json!(["00"])),
        codes::INVALID_PARAMS
    );
    // An unauthenticated request is answered from its head alone: a huge
    // announced body isn't waited for (the reply comes before any is sent),
    // and a header line that never ends is cut off at the header budget.
    {
        use std::io::{Read, Write};
        let raw = |req: &[u8]| {
            let mut s = std::net::TcpStream::connect(r.addr()).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            s.write_all(req).unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).unwrap();
            out
        };
        let big = raw(b"POST / HTTP/1.1\r\nContent-Length: 60000000\r\n\r\n");
        assert!(big.starts_with("HTTP/1.1 401"), "{big}");
        let endless = raw(&[b"POST / HTTP/1.1\r\nX: ".as_slice(), &[b'a'; 40_000]].concat());
        assert!(endless.starts_with("HTTP/1.1 400"), "{endless}");
    }
    // Only loopback.
    assert!(
        RpcServer::start(
            n.clone(),
            &d,
            "0.0.0.0:0".parse().unwrap(),
            KdfParams::INSECURE_FOR_TESTS
        )
        .is_err()
    );
    // The cookie goes with the server.
    let mut r = r;
    r.server.shutdown();
    assert!(!d.join(rpc::COOKIE_FILE).exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// The server answers a request it refuses before it has read all of it. The
/// client gets that answer, not a reset connection, whatever it is still
/// sending. But it can't go on sending for ever.
#[test]
fn a_refused_client_gets_the_answer_while_it_still_sends() {
    use std::io::{Read, Write};
    let n = node("rpc-refused");
    let d = dir("refused");
    let r = Rpc::start(&n, &d);
    let refused = |cookie: &str, bytes| {
        let params = json!(["0".repeat(bytes)]);
        let e = rpc::call(r.addr(), cookie, "getinfo", params).unwrap_err();
        assert_eq!(e.code, codes::TRANSPORT);
        e.message
    };
    // More than the server's first read takes, and more than the sockets hold.
    assert_eq!(refused("__cookie__:00", 100_000), "HTTP 401");
    assert_eq!(refused("__cookie__:00", 20_000_000), "HTTP 401");
    // The right cookie, but a body over the limit.
    let cookie = rpc::read_cookie(&d).unwrap();
    assert_eq!(refused(&cookie, 64 << 20), "HTTP 413");
    // A small body, sent just while the server answers.
    let connect = || {
        let mut s = std::net::TcpStream::connect(r.addr()).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        s.write_all(b"POST / HTTP/1.1\r\nContent-Length: 2\r\n\r\n")
            .unwrap();
        s.read_exact(&mut [0]).unwrap();
        s
    };
    let t = std::time::Instant::now();
    for _ in 0..50 {
        let mut s = connect();
        s.write_all(b"{}").unwrap();
        let mut rest = String::new();
        s.read_to_string(&mut rest).unwrap();
        assert!(rest.starts_with("TTP/1.1 401"), "{rest}");
    }
    // None of them waited for the server to give up on it.
    assert!(t.elapsed() < Duration::from_secs(30), "{:?}", t.elapsed());
    // One that never stops is cut off, whether it sends little or much.
    let t = std::time::Instant::now();
    let mut slow = connect();
    while slow.write_all(b"0").is_ok() {
        assert!(t.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(50));
    }
    let (mut fast, chunk, mut sent) = (connect(), vec![0; 1 << 20], 0);
    while fast.write_all(&chunk).is_ok() {
        sent += 1;
        assert!(sent < 200, "{sent} MiB");
    }
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_wallet_locks_unlocks_relocks_and_survives_a_restart() {
    let n = node("rpc-wallet");
    let d = dir("wallet");
    let r = Rpc::start(&n, &d);
    let created = r.ok("createwallet", json!(["hunter2 hunter2"]));
    assert_eq!(created["scheme"], "128f");
    let seed = created["seed"].as_str().unwrap().to_string();
    let first = created["address"].as_str().unwrap().to_string();
    assert_eq!(r.code("createwallet", json!(["again"])), codes::WALLET);
    // Created locked: tracking works, signing and deriving don't.
    mine(&n, &first, 4);
    let info = r.ok("getwalletinfo", json!([]));
    assert_eq!(info["locked"], true);
    assert!(info["balance"].as_u64().unwrap() > 0);
    assert_eq!(r.code("getnewaddress", json!([])), codes::WALLET_LOCKED);
    assert_eq!(r.code("dumpseed", json!([])), codes::WALLET_LOCKED);
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    assert_eq!(r.code("send", json!([payee, COIN])), codes::WALLET_LOCKED);
    // A wrong passphrase, then the right one, for a while.
    assert_eq!(
        r.code("walletpassphrase", json!(["nope", 60])),
        codes::WRONG_PASSPHRASE
    );
    r.ok("walletpassphrase", json!(["hunter2 hunter2", 60]));
    // A wrong passphrase doesn't renew an unlocked session either.
    assert_eq!(
        r.code("walletpassphrase", json!(["nope", 100_000])),
        codes::WRONG_PASSPHRASE
    );
    let left = r.ok("getwalletinfo", json!([]))["unlocked_for_secs"]
        .as_u64()
        .unwrap();
    assert!(left <= 60, "{left}");
    assert_eq!(r.ok("dumpseed", json!([])), json!(seed));
    let second = r
        .ok("getnewaddress", json!([]))
        .as_str()
        .unwrap()
        .to_string();
    let txid = r.ok("send", json!([payee, COIN, 2_000]));
    // A second payment before the first confirms uses another coin
    // rather than conflicting with it.
    let txid2 = r.ok("send", json!([payee, COIN, 2_000]));
    for t in [&txid, &txid2] {
        assert!(n.with_state(|s| {
            s.mempool
                .contains(&Hash512::from_hex(t.as_str().unwrap()).unwrap())
        }));
    }
    // walletlock, then a short unlock that lapses by itself.
    r.ok("walletlock", json!([]));
    assert_eq!(r.code("getnewaddress", json!([])), codes::WALLET_LOCKED);
    r.ok("walletpassphrase", json!(["hunter2 hunter2", 1]));
    r.ok("getnewaddress", json!([]));
    std::thread::sleep(Duration::from_millis(1500));
    assert_eq!(r.ok("getwalletinfo", json!([]))["locked"], true);
    // A restart reloads the wallet locked, with its addresses.
    drop(r);
    let r = Rpc::start(&n, &d);
    let info = r.ok("getwalletinfo", json!([]));
    assert_eq!(
        (info["locked"].clone(), info["addresses"].clone()),
        (json!(true), json!(3))
    );
    let unspent = {
        r.ok("walletpassphrase", json!(["hunter2 hunter2", 60]));
        r.ok("listunspent", json!([]))
    };
    assert!(!unspent.as_array().unwrap().is_empty());
    // The seed restores the same wallet elsewhere.
    let d2 = dir("restore");
    let n2 = node("rpc-restore");
    let r2 = Rpc::start(&n2, &d2);
    let restored = r2.ok("restorewallet", json!([seed, "other pass"]));
    assert_eq!(restored["address"], json!(first));
    assert_eq!(restored["seed"], Value::Null);
    let _ = second;
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&d2);
    no_full_scans(&n);
    no_full_scans(&n2);
}

/// Three nodes, each with a wallet, co-sign a 2-of-3 spend over the RPC:
/// keys and the descriptor exchanged as text, the partial as hex.
#[test]
fn three_wallets_co_sign_a_policy_spend() {
    let nodes: Vec<Arc<Node>> = (0..3).map(|i| node(&format!("rpc-cosign-{i}"))).collect();
    for i in 1..3 {
        let a = nodes[0].local_addr().unwrap();
        nodes[i].connect(a, Some(nodes[0].node_id())).unwrap();
    }
    let dirs: Vec<PathBuf> = (0..3).map(|i| dir(&format!("cosign-{i}"))).collect();
    let rpcs: Vec<Rpc> = (0..3).map(|i| Rpc::start(&nodes[i], &dirs[i])).collect();
    let mut keys = vec![];
    for r in &rpcs {
        r.ok("createwallet", json!(["pass"]));
        r.ok("walletpassphrase", json!(["pass", 600]));
        keys.push(
            r.ok("newpolicykey", json!([]))
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    let body = format!("policy(and(keys(2,{})))", keys.join(","));
    let text = format!("{body}#{}", checksum(&body));
    let addrs: Vec<Value> = rpcs
        .iter()
        .map(|r| r.ok("importdescriptor", json!([text])))
        .collect();
    assert!(addrs.windows(2).all(|w| w[0] == w[1]));
    let policy_addr = addrs[0].as_str().unwrap().to_string();
    // Alice mines, funds the policy, and everyone sees it.
    let alice_addr = rpcs[0]
        .ok("getnewaddress", json!([]))
        .as_str()
        .unwrap()
        .to_string();
    mine(&nodes[0], &alice_addr, 4);
    rpcs[0].ok("send", json!([policy_addr, 5 * COIN]));
    mine(&nodes[0], &alice_addr, 1);
    let h = nodes[0].tip().0;
    for n in &nodes {
        assert!(n.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    }
    let coins = rpcs[1].ok("listpolicycoins", json!([]));
    let coin = coins[0]["outpoint"].as_str().unwrap().to_string();
    assert_eq!(coins[0]["clauses"][0]["signatures_missing"], 1);
    assert_eq!(
        rpcs[1].ok("getwalletinfo", json!([]))["policy_balance"]["needs_others"],
        5 * COIN
    );
    // Alice starts and signs; Bob signs and broadcasts.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    let ptx = rpcs[0].ok(
        "partialcreate",
        json!([[[coin, 0]], [[payee, 5 * COIN - 3_000]]]),
    );
    let signed = rpcs[0].ok("partialsign", json!([ptx]));
    assert_eq!(
        (signed["added"].clone(), signed["complete"].clone()),
        (json!(1), json!(false))
    );
    assert_eq!(
        rpcs[0].code("partialfinalize", json!([signed["hex"]])),
        codes::WALLET
    );
    let decoded = rpcs[1].ok("partialdecode", json!([signed["hex"]]));
    assert_eq!(decoded["fee"], 3_000);
    assert_eq!(decoded["inputs"][0]["signatures_missing"], 1);
    let both = rpcs[1].ok("partialsign", json!([signed["hex"]]));
    assert_eq!(both["complete"], true);
    // Carol signs her own copy in parallel; combining works too.
    let carol = rpcs[2].ok("partialsign", json!([signed["hex"]]));
    let combined = rpcs[0].ok("partialcombine", json!([[signed["hex"], carol["hex"]]]));
    assert_eq!(
        rpcs[0].ok("partialdecode", json!([combined]))["complete"],
        true
    );
    let done = rpcs[1].ok("partialfinalize", json!([both["hex"]]));
    let txid = Hash512::from_hex(done["txid"].as_str().unwrap()).unwrap();
    assert!(nodes[1].with_state(|s| s.mempool.contains(&txid)));
    assert!(nodes[0].wait_until(Duration::from_secs(30), |s| s.mempool.contains(&txid)));
    // Pending on the node that submitted it (Bob's) and on one it was
    // relayed to (Alice's): the 5 BQP no clause lets either spend alone
    // moves from needs_others to reserved.
    for r in [&rpcs[1], &rpcs[0]] {
        let pb = r.ok("getwalletinfo", json!([]))["policy_balance"].clone();
        assert_eq!(pb["reserved"], json!(5 * COIN));
        for k in ["spendable", "locked", "needs_others"] {
            assert_eq!(pb[k], json!(0), "{k}");
        }
        let c = r.ok("listpolicycoins", json!([]));
        assert_eq!(c[0]["reserved"], json!(true));
        assert_eq!(c[0]["spendable"], json!(false));
        assert_eq!(c[0]["clauses"][0]["ready"], json!(false));
    }
    mine(&nodes[0], &alice_addr, 1);
    assert!(
        rpcs[0]
            .ok("listpolicycoins", json!([]))
            .as_array()
            .unwrap()
            .is_empty()
    );
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
    for n in &nodes {
        no_full_scans(n);
    }
}

/// The RPC client never sends credentials off loopback.
#[test]
fn the_client_talks_to_loopback_only() {
    for a in ["10.0.0.1:8332", "192.0.2.1:1", "[2001:db8::1]:1"] {
        let e = rpc::call(a.parse().unwrap(), "__cookie__:00", "getinfo", json!([])).unwrap_err();
        assert_eq!(e.code, codes::TRANSPORT);
        assert!(e.message.contains("loopback"), "{}", e.message);
    }
}

/// A new mainnet wallet defaults to SLH-DSA-SHAKE-256s, and the chain's
/// allowed schemes bound the choice.
#[test]
fn mainnet_wallets_default_to_256s() {
    let n = node_on("rpc-mainnet", Params::mainnet());
    let d = dir("mainnet");
    let r = Rpc::start(&n, &d);
    assert_eq!(
        r.code("createwallet", json!(["pass", "128f"])),
        codes::INVALID_PARAMS
    );
    assert_eq!(r.ok("createwallet", json!(["pass"]))["scheme"], "256s");
    let _ = std::fs::remove_dir_all(&d);
}

/// A restore finds funds on later addresses (within the gap of unused
/// ones), and spends them; `keys` reaches beyond the gap.
#[test]
fn a_restore_finds_later_addresses_and_spends_from_them() {
    let nodes: Vec<Arc<Node>> = (0..3).map(|i| node(&format!("rpc-restore-{i}"))).collect();
    for i in 1..3 {
        let a = nodes[0].local_addr().unwrap();
        nodes[i].connect(a, Some(nodes[0].node_id())).unwrap();
    }
    let dirs: Vec<PathBuf> = (0..3).map(|i| dir(&format!("restore-{i}"))).collect();
    let rpcs: Vec<Rpc> = (0..3).map(|i| Rpc::start(&nodes[i], &dirs[i])).collect();
    let seed = rpcs[0].ok("createwallet", json!(["pass"]))["seed"].clone();
    rpcs[0].ok("walletpassphrase", json!(["pass", 600]));
    let addrs: Vec<String> = (0..30)
        .map(|_| {
            rpcs[0]
                .ok("getnewaddress", json!([]))
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    // Index 3 (within the gap) and index 30 (past it) receive coinbases.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    mine(&nodes[0], &addrs[2], 1);
    mine(&nodes[0], &addrs[29], 1);
    mine(&nodes[0], &payee, 2);
    let h = nodes[0].tip().0;
    for n in &nodes {
        assert!(n.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    }
    let subsidy = Params::regtest().subsidy(1);
    let full = rpcs[0].ok("getbalance", json!([])).as_u64().unwrap();
    assert_eq!(full, 2 * subsidy);
    // Restored by gap: index 3 is found, index 30 isn't.
    let restored = rpcs[1].ok("restorewallet", json!([seed, "other"]));
    assert_eq!(restored["keys"], 4 + 20);
    assert_eq!(
        rpcs[1].ok("getbalance", json!([])).as_u64().unwrap(),
        subsidy
    );
    // Restored with keys 31: both.
    rpcs[2].ok("restorewallet", json!([seed, "other", null, 31]));
    assert_eq!(rpcs[2].ok("getbalance", json!([])).as_u64().unwrap(), full);
    // The restored wallet spends what it found.
    rpcs[1].ok("walletpassphrase", json!(["other", 60]));
    let txid = rpcs[1].ok("send", json!([payee, COIN]));
    let txid = Hash512::from_hex(txid.as_str().unwrap()).unwrap();
    assert!(nodes[1].with_state(|s| s.mempool.contains(&txid)));
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
    for n in &nodes {
        no_full_scans(n);
    }
}

/// A wallet restored before its node has synced finds, after a rescan,
/// funds on addresses past the first gap of empty ones (index 22 here),
/// which only became visible with the new blocks.
#[test]
fn a_rescan_after_sync_finds_what_an_early_restore_missed() {
    let nodes: Vec<Arc<Node>> = (0..2).map(|i| node(&format!("rpc-rescan-{i}"))).collect();
    let dirs: Vec<PathBuf> = (0..2).map(|i| dir(&format!("rescan-{i}"))).collect();
    let rpcs: Vec<Rpc> = (0..2).map(|i| Rpc::start(&nodes[i], &dirs[i])).collect();
    let seed = rpcs[0].ok("createwallet", json!(["pass"]))["seed"].clone();
    rpcs[0].ok("walletpassphrase", json!(["pass", 600]));
    let addrs: Vec<String> = (0..22)
        .map(|_| {
            rpcs[0]
                .ok("getnewaddress", json!([]))
                .as_str()
                .unwrap()
                .to_string()
        })
        .collect();
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    mine(&nodes[0], &addrs[2], 1); // index 3
    mine(&nodes[0], &addrs[21], 1); // index 22
    mine(&nodes[0], &payee, 2);
    let full = rpcs[0].ok("getbalance", json!([])).as_u64().unwrap();
    // Restored on a node that hasn't synced: keys 0-19, nothing found.
    let r = rpcs[1].ok("restorewallet", json!([seed, "other"]));
    assert_eq!(r["keys"], 20);
    assert_eq!(
        rpcs[1].code("restorewallet", json!([seed, "other"])),
        codes::WALLET
    );
    nodes[1]
        .connect(nodes[0].local_addr().unwrap(), Some(nodes[0].node_id()))
        .unwrap();
    let h = nodes[0].tip().0;
    assert!(nodes[1].wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    // Synced: index 3 shows (its key exists), index 22 doesn't.
    let subsidy = Params::regtest().subsidy(1);
    assert_eq!(
        rpcs[1].ok("getbalance", json!([])).as_u64().unwrap(),
        subsidy
    );
    // A rescan derives new keys, so it needs the wallet unlocked; then it
    // continues the gap from index 3 to 22, and past it.
    assert_eq!(
        rpcs[1].code("rescanwallet", json!([])),
        codes::WALLET_LOCKED
    );
    rpcs[1].ok("walletpassphrase", json!(["other", 60]));
    let r = rpcs[1].ok("rescanwallet", json!([]));
    assert_eq!(r["keys"], 22 + 1 + 20);
    assert_eq!(r["balance"].as_u64().unwrap(), full);
    // Too many keys asked for is refused, not quietly capped.
    assert_eq!(
        rpcs[1].code("rescanwallet", json!([rpc::MAX_DISCOVER_KEYS + 1])),
        codes::INVALID_PARAMS
    );
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
    for n in &nodes {
        no_full_scans(n);
    }
}

/// Creating a stateful wallet that fails (an empty passphrase, or a wallet
/// file that can't be written) leaves no signing state behind, so a retry
/// works; signing state that was there before is never touched.
#[test]
fn a_failed_stateful_creation_can_be_retried() {
    let n = node("rpc-hybrid");
    let d = dir("hybrid");
    let r = Rpc::start(&n, &d);
    let state = d.join(rpc::SIGNING_STATE_FILE);
    assert_eq!(
        r.code("createwallet", json!(["", "hybrid"])),
        codes::INVALID_PARAMS
    );
    assert!(!state.exists());
    // The wallet file can't be written: the state this call made goes too.
    std::fs::create_dir(d.join(rpc::WALLET_FILE)).unwrap();
    assert_eq!(
        r.code("createwallet", json!(["pass", "hybrid"])),
        codes::WALLET
    );
    assert!(!state.exists());
    std::fs::remove_dir(d.join(rpc::WALLET_FILE)).unwrap();
    // Somebody's existing state is refused, and left as it was.
    std::fs::write(&state, b"not ours").unwrap();
    let e = r
        .call("createwallet", json!(["pass", "hybrid"]))
        .unwrap_err();
    assert_eq!(e.code, codes::WALLET);
    assert!(e.message.contains("move it aside"), "{}", e.message);
    assert_eq!(std::fs::read(&state).unwrap(), b"not ours");
    std::fs::remove_file(&state).unwrap();
    // A stray lock file is somebody's state too.
    let lock = PathBuf::from(format!("{}.lock", state.display()));
    std::fs::write(&lock, b"").unwrap();
    let e = r
        .call("createwallet", json!(["pass", "hybrid"]))
        .unwrap_err();
    assert!(e.message.contains("move it aside"), "{}", e.message);
    std::fs::remove_file(&lock).unwrap();
    let created = r.ok("createwallet", json!(["pass", "hybrid"]));
    assert_eq!(created["one_time_signing"], true);
    assert!(state.exists());
    let _ = std::fs::remove_dir_all(&d);
}

/// Discovery's lookahead isn't issued: a wallet restored with nothing to
/// find hands out index 1 next (not 20), and keeps that cursor across a
/// reopen, so the first payment it receives is inside the gap every later
/// restore scans by default.
#[test]
fn a_restored_wallets_next_address_is_inside_the_next_restores_gap() {
    let nodes: Vec<Arc<Node>> = (0..3).map(|i| node(&format!("rpc-cursor-{i}"))).collect();
    for i in 1..3 {
        nodes[i]
            .connect(nodes[0].local_addr().unwrap(), Some(nodes[0].node_id()))
            .unwrap();
    }
    let dirs: Vec<PathBuf> = (0..3).map(|i| dir(&format!("cursor-{i}"))).collect();
    let rpcs: Vec<Rpc> = (0..3).map(|i| Rpc::start(&nodes[i], &dirs[i])).collect();
    // The original wallet, for the addresses its seed derives.
    let seed = rpcs[0].ok("createwallet", json!(["pass"]))["seed"].clone();
    rpcs[0].ok("walletpassphrase", json!(["pass", 600]));
    let index1 = rpcs[0].ok("getnewaddress", json!([]));
    let index2 = rpcs[0].ok("getnewaddress", json!([]));
    // Restored on another node, nothing funded: 20 keys looked at, and the
    // next address is index 1, then (after a reopen) index 2.
    assert_eq!(
        rpcs[1].ok("restorewallet", json!([seed, "pass"]))["keys"],
        20
    );
    // Locked, it issues nothing, not even keys it has already derived.
    for m in ["getnewaddress", "newpolicykey"] {
        for _ in 0..3 {
            assert_eq!(rpcs[1].code(m, json!([])), codes::WALLET_LOCKED, "{m}");
        }
    }
    rpcs[1].ok("walletpassphrase", json!(["pass", 600]));
    assert_eq!(rpcs[1].ok("getnewaddress", json!([])), index1);
    let mut rpcs = rpcs;
    drop(rpcs.remove(1));
    rpcs.insert(1, Rpc::start(&nodes[1], &dirs[1]));
    rpcs[1].ok("walletpassphrase", json!(["pass", 600]));
    assert_eq!(rpcs[1].ok("getnewaddress", json!([])), index2);
    // Index 1 receives the wallet's only payment.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee")
        .address()
        .to_string();
    mine(&nodes[0], index1.as_str().unwrap(), 1);
    mine(&nodes[0], &payee, 2);
    let h = nodes[0].tip().0;
    for n in &nodes {
        assert!(n.wait_until(Duration::from_secs(30), |s| s.chain.height() == h));
    }
    let subsidy = Params::regtest().subsidy(1);
    // A default restore elsewhere, and a default rescan, both find it.
    rpcs[2].ok("restorewallet", json!([seed, "pass"]));
    assert_eq!(
        rpcs[2].ok("getbalance", json!([])).as_u64().unwrap(),
        subsidy
    );
    let r = rpcs[1].ok("rescanwallet", json!([]));
    assert_eq!(r["balance"].as_u64().unwrap(), subsidy);
    // And the cursor is past the funded key, never before it.
    rpcs[2].ok("walletpassphrase", json!(["pass", 600]));
    assert_eq!(rpcs[2].ok("getnewaddress", json!([])), index2);
    for d in dirs {
        let _ = std::fs::remove_dir_all(d);
    }
}

/// The node records where its RPC listens in the data directory, for as
/// long as it runs, so a client given only the directory finds it; and
/// `getblockcount` reports the tip height.
#[test]
fn the_rpc_address_is_recorded_in_the_data_directory() {
    let n = node("rpc-addr");
    let d = dir("rpc-addr");
    let rpc = Rpc::start(&n, &d);
    assert_eq!(rpc::read_rpc_addr(&d).unwrap(), rpc.addr());
    assert_eq!(rpc.ok("getblockcount", json!([])), json!(0));
    mine(
        &n,
        &KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"x")
            .address()
            .encode(),
        2,
    );
    assert_eq!(rpc.ok("getblockcount", json!([])), json!(2));
    drop(rpc);
    assert!(rpc::read_rpc_addr(&d).is_err(), "removed at shutdown");
}

/// An RPC stop during an unfinished `generatetoaddress` search ends it
/// within one PoW evaluation, not only between blocks: the call returns
/// "shutting down" and the RPC drains promptly.
#[test]
fn rpc_shutdown_ends_an_unfinished_generatetoaddress() {
    let mut params = Params::regtest();
    params.genesis_target = 1; // no nonce meets it in a test's lifetime
    // A short template refresh, so the miner reports progress soon.
    let n = node_with("rpc-gen-stop", params, |c| {
        c.template_refresh = std::time::Duration::from_millis(20)
    });
    let d = dir("rpc-gen-stop");
    let mut rpc = Rpc::start(&n, &d);
    let (addr, cookie) = (rpc.addr(), rpc::read_cookie(&d).unwrap());
    let to = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"x")
        .address()
        .encode();
    let payout = Address::decode(&to).unwrap();
    let call =
        std::thread::spawn(move || rpc::call(addr, &cookie, "generatetoaddress", json!([1, to])));
    // Wait until the handler is mining (it has run evaluations), not just
    // until the request was sent.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while n.mining_progress(&payout).0 == 0 {
        assert!(std::time::Instant::now() < deadline, "never started mining");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!call.is_finished(), "still searching");
    let t = std::time::Instant::now();
    rpc.server.shutdown();
    assert!(
        t.elapsed() < std::time::Duration::from_secs(5),
        "{:?}",
        t.elapsed()
    );
    let r = call.join().unwrap();
    assert!(
        r.as_ref()
            .is_err_and(|e| e.message.contains("shutting down")),
        "{r:?}"
    );
    assert_eq!(n.tip().0, 0);
}

/// The UTXO digest is a separate, explicit diagnostic (it hashes the whole
/// set), returned with the tip it belongs to; getinfo doesn't compute it.
#[test]
fn the_utxo_digest_comes_with_its_tip_and_not_from_getinfo() {
    let n = node("txoutset");
    let d = dir("txoutset");
    let rpc = Rpc::start(&n, &d);
    mine(
        &n,
        &KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"x")
            .address()
            .encode(),
        2,
    );
    let info = rpc.ok("getinfo", json!([]));
    assert!(info.get("utxo_digest").is_none());
    let set = rpc.ok("gettxoutsetinfo", json!([]));
    let (height, tip) = n.tip();
    assert_eq!(set["height"], json!(height));
    assert_eq!(set["tip"], json!(tip.to_hex()));
    let (digest, count) = n.with_state(|s| (s.chain.utxo_digest(), s.chain.utxo_count()));
    assert_eq!(set["utxo_digest"], json!(digest.to_hex()));
    assert_eq!(set["utxos"], json!(count));
}

/// getbalance stays the confirmed scalar; getwalletinfo adds the breakdown,
/// and listunspent marks the coins a pending payment already spends.
#[test]
fn balances_and_reserved_coins_over_rpc() {
    let n = node("rpc-balances");
    let d = dir("balances");
    let r = Rpc::start(&n, &d);
    let created = r.ok("createwallet", json!(["pass phrase"]));
    let addr = created["address"].as_str().unwrap().to_string();
    // Two coinbases to the wallet at heights 1 and 2; at tip 2 only the
    // first is mature for block 3 (regtest maturity: 2).
    mine(&n, &addr, 2);
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"o")
        .address()
        .encode();
    let b = r.ok("getwalletinfo", json!([]))["balances"].clone();
    assert_eq!(b["confirmed"], json!(100 * COIN));
    assert_eq!(b["spendable"], json!(50 * COIN), "only the first is mature");
    assert_eq!(b["immature"], json!(50 * COIN));
    assert_eq!(b["reserved"], json!(0));
    r.ok("walletpassphrase", json!(["pass phrase", 60]));
    r.ok("send", json!([other, COIN, 2_000]));
    let b = r.ok("getwalletinfo", json!([]))["balances"].clone();
    assert_eq!(b["spendable"], json!(0));
    assert_eq!(b["reserved"], json!(50 * COIN));
    assert_eq!(
        r.ok("getbalance", json!([])),
        json!(100 * COIN),
        "the scalar is unchanged"
    );
    let coins = r.ok("listunspent", json!([]));
    assert_eq!(coins.as_array().unwrap().len(), 1);
    assert_eq!(coins[0]["reserved"], json!(true));
    // The unreserved coins add up to the spendable balance.
    let unreserved = |coins: &Value| -> u64 {
        coins
            .as_array()
            .unwrap()
            .iter()
            .filter(|c| c["reserved"] == json!(false))
            .map(|c| c["value"].as_u64().unwrap())
            .sum()
    };
    assert_eq!(unreserved(&coins), b["spendable"].as_u64().unwrap());
    // After a block confirms the payment, nothing is reserved, and the sum
    // still matches.
    mine(&n, &other, 1);
    let b = r.ok("getwalletinfo", json!([]))["balances"].clone();
    assert_eq!(b["reserved"], json!(0));
    assert_eq!(
        unreserved(&r.ok("listunspent", json!([]))),
        b["spendable"].as_u64().unwrap()
    );
    no_full_scans(&n);
}

/// `setmining` pauses and resumes the node's own miner, and resumed for N
/// blocks it pauses itself after the Nth; `getinfo` reports the pause, the
/// budget and the tip's and next block's targets. A node without a miner
/// refuses `setmining`.
#[test]
fn setmining_pauses_resumes_and_counts_blocks() {
    let n = node("rpc-setmining");
    let d = dir("setmining");
    let r = Rpc::start(&n, &d);
    let i = r.ok("getinfo", json!([]));
    assert_eq!(i["mining_paused"], json!(false));
    assert_eq!(i["mining_blocks_left"], Value::Null);
    let t = i["target"].as_str().unwrap();
    assert_eq!(t.len(), 32);
    assert_eq!(
        u128::from_str_radix(t, 16).unwrap(),
        Params::regtest().genesis_target
    );
    assert_eq!(i["next_target"], i["target"]);
    assert_eq!(r.code("setmining", json!([true])), codes::MISC, "no miner");
    let pay = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"miner").address();
    n.start_miner(pay, Duration::ZERO, true);
    assert_eq!(r.ok("getinfo", json!([]))["mining_paused"], json!(true));
    // Resumed for two blocks: exactly two, then paused.
    let s = r.ok("setmining", json!([true, 2]));
    assert_eq!(s["blocks_left"], json!(2));
    let t = std::time::Instant::now();
    while !n.mining_paused() && t.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(n.mining_paused());
    assert_eq!(n.tip().0, 2);
    assert_eq!(r.ok("getinfo", json!([]))["mining_blocks_left"], json!(0));
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(n.tip().0, 2, "paused after its budget");
    // Resumed without a count, then paused: the height stays put.
    r.ok("setmining", json!([true]));
    assert!(n.wait_until(Duration::from_secs(30), |s| s.chain.height() >= 4));
    let s = r.ok("setmining", json!([false]));
    assert_eq!(s["mining_paused"], json!(true));
    let h = n.tip().0;
    std::thread::sleep(Duration::from_millis(200));
    assert_eq!(n.tip().0, h, "nothing after the pause returned");
    // A budget of zero pauses at once; a count only goes with enabling.
    r.ok("setmining", json!([true, 0]));
    assert!(n.mining_paused());
    assert_eq!(
        r.code("setmining", json!([false, 3])),
        codes::INVALID_PARAMS
    );
    assert_eq!(r.code("setmining", json!(["yes"])), codes::INVALID_PARAMS);
}

/// `getmininginfo` reports what the node's own miner has done since it
/// started, and with `getinfo`, whether it waits for want of peers. A node
/// without a miner refuses it.
#[test]
fn getmininginfo_reports_what_the_miner_did() {
    let n = node("rpc-mininginfo");
    let r = Rpc::start(&n, &dir("mininginfo"));
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    assert_eq!(r.code("getmininginfo", json!([])), codes::MISC, "no miner");
    let own = r.ok("createwallet", json!(["pw"]))["address"].clone();
    mine(&n, own.as_str().unwrap(), 4);
    r.ok("walletpassphrase", json!(["pw", 600]));
    let txid = r.ok("send", json!([payee.to_string(), COIN, 3_000]));
    let bytes = n.with_state(|s| {
        let id = Hash512::from_hex(txid.as_str().unwrap()).unwrap();
        s.mempool.get(&id).unwrap().to_bytes().len()
    });

    n.start_miner(payee, Duration::ZERO, true);
    let i = r.ok("getmininginfo", json!([]));
    for counted in ["evaluations", "templates", "blocks_found", "fees"] {
        assert_eq!(i[counted], json!(0), "{counted}");
    }
    assert_eq!(i["mining_paused"], json!(true));
    for unknown in [
        "evaluations_per_second",
        "byte_utilization",
        "signature_utilization",
        "pause_if_isolated_seconds",
    ] {
        assert_eq!(i[unknown], Value::Null, "{unknown}");
    }
    // One block with the payment and one without.
    r.ok("setmining", json!([true, 2]));
    let t = std::time::Instant::now();
    while !n.mining_paused() && t.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let i = r.ok("getmininginfo", json!([]));
    assert_eq!(i["mining_blocks_left"], json!(0));
    assert_eq!(
        (&i["blocks_found"], &i["blocks_accepted"]),
        (&json!(2), &json!(2))
    );
    assert_eq!(
        (&i["templates"], &i["templates_abandoned"]),
        (&json!(2), &json!(0))
    );
    assert_eq!((&i["fees"], &i["signatures"]), (&json!(3_000), &json!(1)));
    assert_eq!(i["bytes"], json!(bytes));
    let p = Params::regtest();
    let near = |name: &str, want: f64| {
        let got = i[name].as_f64().unwrap();
        assert!((got / want - 1.0).abs() < 1e-9, "{name}: {got}, not {want}");
    };
    near("signature_utilization", 0.5 / p.max_block_signatures as f64);
    near(
        "byte_utilization",
        bytes as f64 / (2 * miner::template_budget(&p)) as f64,
    );
    let evaluations = i["evaluations"].as_f64().unwrap();
    assert!(evaluations >= 2.0);
    near(
        "evaluations_per_second",
        evaluations / i["active_seconds"].as_f64().unwrap(),
    );
    assert_eq!(i["isolated_seconds"], json!(0.0));
    assert_eq!(i["mining_isolated"], json!(false));

    let n = node_with("rpc-isolated", Params::regtest(), |c| {
        c.pause_mining_if_isolated = Some(Duration::from_millis(1_500))
    });
    let r = Rpc::start(&n, &dir("isolated"));
    n.start_miner(payee, Duration::from_millis(100), false);
    assert_eq!(r.ok("getinfo", json!([]))["mining_isolated"], json!(false));
    let t = std::time::Instant::now();
    while !n.mining_isolated() && t.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(10));
    }
    std::thread::sleep(Duration::from_millis(100));
    let g = r.ok("getinfo", json!([]));
    assert_eq!(g["mining_isolated"], json!(true));
    assert_eq!(g["mining_paused"], json!(false), "that is the operator's");
    let i = r.ok("getmininginfo", json!([]));
    assert_eq!(i["mining_isolated"], json!(true));
    assert_eq!(i["pause_if_isolated_seconds"], json!(1.5));
    assert!(i["isolated_seconds"].as_f64().unwrap() > 0.0);
}

/// An empty block on `prev` (not necessarily the tip), paying `to`, timed
/// just after its parent: for building a rival branch.
fn rival_block(n: &Node, prev: Hash512, to: Address) -> Block {
    let (height, time, target) = n.with_state(|s| {
        let h = s.chain.height_of(&prev).unwrap() + 1;
        let t = s.chain.header(&prev).unwrap().time + 1;
        (h, t, s.chain.expected_target(&prev))
    });
    let cb = Transaction::coinbase(
        height,
        vec![TxOut {
            value: Params::regtest().subsidy(height),
            address: to,
        }],
    );
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: bqpcoin::block::merkle_root(&[cb.wtxid()]),
            time,
            target,
            nonce: 0,
        },
        txs: vec![cb],
    };
    miner::mine(&mut b, &Params::regtest().pow, 1 << 20).unwrap();
    b
}

/// A policy output being swept is reserved, not spendable, until the sweep
/// confirms: in `getwalletinfo`'s policy balance and in `listpolicycoins`,
/// whose clause readiness doesn't change. Confirmed, the output is gone.
/// A reorg that drops the confirming block returns the sweep to the pool,
/// and the output is reserved again. The ordinary balances throughout
/// match `getbalance`.
#[test]
fn a_pending_sweep_reserves_its_policy_output() {
    let n = node("rpc-policy-reserved");
    let d = dir("policy-reserved");
    let r = Rpc::start(&n, &d);
    let addr = r.ok("createwallet", json!(["pass"]))["address"]
        .as_str()
        .unwrap()
        .to_string();
    r.ok("walletpassphrase", json!(["pass", 600]));
    let key = r
        .ok("newpolicykey", json!([]))
        .as_str()
        .unwrap()
        .to_string();
    let body = format!("policy(and(keys(1,{key})))");
    let text = format!("{body}#{}", checksum(&body));
    let policy = r.ok("importdescriptor", json!([text]));
    mine(&n, &addr, 3);
    r.ok("send", json!([policy, 5 * COIN, 2_000]));
    mine(&n, &addr, 1);
    let info = |r: &Rpc| r.ok("getwalletinfo", json!([]));
    let check_scalar = |r: &Rpc| {
        let i = info(r);
        assert_eq!(i["balance"], r.ok("getbalance", json!([])));
        assert_eq!(i["balance"], i["balances"]["confirmed"]);
    };
    let pb = info(&r)["policy_balance"].clone();
    assert_eq!(pb["spendable"], json!(5 * COIN));
    assert_eq!(pb["reserved"], json!(0));
    check_scalar(&r);
    let coins = r.ok("listpolicycoins", json!([]));
    let coin = coins[0]["outpoint"].as_str().unwrap().to_string();
    assert_eq!(coins[0]["reserved"], json!(false));
    assert_eq!(coins[0]["spendable"], json!(true));
    // Sweeping: reserved until it confirms.
    let payee = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"payee").address();
    let sweep = r.ok("sweeppolicy", json!([coin, payee.to_string(), 3_000]));
    let pending = |r: &Rpc| {
        let pb = info(r)["policy_balance"].clone();
        assert_eq!(pb["spendable"], json!(0));
        assert_eq!(pb["reserved"], json!(5 * COIN));
        let c = r.ok("listpolicycoins", json!([]));
        assert_eq!(c.as_array().unwrap().len(), 1);
        assert_eq!(c[0]["reserved"], json!(true));
        assert_eq!(c[0]["spendable"], json!(false));
        assert_eq!(
            c[0]["clauses"][0]["ready"],
            json!(true),
            "the clause is still ready"
        );
    };
    pending(&r);
    assert_eq!(
        r.code("sweeppolicy", json!([coin, payee.to_string(), 3_000])),
        codes::WALLET,
        "a second sweep is refused"
    );
    // Confirmed: the policy output is gone.
    let fork = n.tip().1;
    mine(&n, &addr, 1);
    let pb = info(&r)["policy_balance"].clone();
    assert_eq!(
        (pb["spendable"].clone(), pb["reserved"].clone()),
        (json!(0), json!(0))
    );
    assert!(
        r.ok("listpolicycoins", json!([]))
            .as_array()
            .unwrap()
            .is_empty()
    );
    check_scalar(&r);
    // A two-block rival branch from before the sweep's block: the node puts
    // the sweep back in its pool, and the output is reserved again.
    let other = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"rival").address();
    let b1 = rival_block(&n, fork, other);
    n.submit_block(b1.clone()).unwrap();
    let b2 = rival_block(&n, b1.hash(), other);
    n.submit_block(b2.clone()).unwrap();
    assert_eq!(n.tip().1, b2.hash(), "the rival branch won");
    let pool = r.ok("getrawmempool", json!([]));
    assert!(
        pool.as_array().unwrap().contains(&sweep),
        "the sweep is back in the pool"
    );
    pending(&r);
    check_scalar(&r);
    no_full_scans(&n);
}

/// On a node that asks for a relay fee, a payment and a sweep without a fee
/// pay what it asks. An explicit fee below that is refused, naming one that
/// will do, and so is a partial spend. A transaction signed elsewhere gets
/// the same answer from the pool.
#[test]
fn payments_over_rpc_follow_the_nodes_relay_fee() {
    use bqpcoin::mempool::{minimum_fee, virtual_bytes};
    const RATE: Amount = 2_500;
    let fast = SigScheme::SlhDsaShake128f;
    let n = node_with("rpc-relay-fee", Params::regtest(), |c| {
        c.min_relay_rate = RATE
    });
    let r = Rpc::start(&n, &dir("relay-fee"));
    assert_eq!(r.ok("getinfo", json!([]))["min_relay_rate"], json!(RATE));
    let addr = r.ok("createwallet", json!(["pw", fast.short_name()]))["address"]
        .as_str()
        .unwrap()
        .to_string();
    r.ok("walletpassphrase", json!(["pw", 600]));
    let key = r.ok("newpolicykey", json!([]));
    let body = format!("policy(and(keys(1,{})))", key.as_str().unwrap());
    let text = format!("{body}#{}", checksum(&body));
    let policy = r.ok("importdescriptor", json!([text]));
    let elsewhere = Wallet::from_seed([3; 64], fast);
    mine(&n, &elsewhere.primary_address().to_string(), 1);
    mine(&n, &addr, 5);
    let payee = KeyPair::from_seed(fast, b"payee").address();
    let to = payee.to_string();
    // What a pooled transaction pays, and what the node asks for it.
    let paid = |id: &Value| {
        let id = Hash512::from_hex(id.as_str().unwrap()).unwrap();
        n.with_state(|s| {
            let tx = s.mempool.get(&id).unwrap();
            let spent = tx.inputs.iter().map(|i| s.chain.utxo(&i.prev).unwrap());
            let spent: Amount = spent.map(|u| u.output.value).sum();
            let (bytes, signatures) = (tx.serialized_size(), tx.signature_count());
            let vbytes = virtual_bytes(bytes, signatures, s.chain.params()).unwrap();
            let asked = minimum_fee(RATE, vbytes) as Amount;
            (spent - tx.total_output().unwrap(), asked)
        })
    };
    let refused = |method, params| {
        let e = r.call(method, params).unwrap_err();
        assert_eq!(e.code, codes::WALLET, "{}", e.message);
        assert!(e.message.contains("too low"), "{}", e.message);
        let named = e.message.rsplit(' ').next().unwrap();
        named.parse::<Amount>().unwrap()
    };

    let id = r.ok("send", json!([policy, COIN]));
    let (fee, asked) = paid(&id);
    assert!(asked > rpc::DEFAULT_FEE);
    assert_eq!(fee, asked);
    let named = refused("send", json!([to, COIN, rpc::DEFAULT_FEE]));
    let id = r.ok("send", json!([to, COIN, named]));
    assert_eq!(paid(&id), (named, named));
    mine(&n, &addr, 1);

    let coin = r.ok("listpolicycoins", json!([]))[0]["outpoint"].clone();
    let outputs = |fee| json!([[to, COIN - fee]]);
    let named = refused(
        "partialcreate",
        json!([[[coin, 0]], outputs(rpc::DEFAULT_FEE)]),
    );
    r.ok("partialcreate", json!([[[coin, 0]], outputs(named)]));
    assert_eq!(
        refused("sweeppolicy", json!([coin, to, rpc::DEFAULT_FEE])),
        named
    );
    let id = r.ok("sweeppolicy", json!([coin, to]));
    assert_eq!(paid(&id), (named, named));

    let tx = n.with_state(|s| elsewhere.pay(&s.chain, payee, COIN, 1_000).unwrap());
    let hex = bqpcoin::hash::to_hex(&tx.to_bytes());
    let e = r.call("sendrawtransaction", json!([hex])).unwrap_err();
    assert_eq!(e.code, codes::REJECTED);
    let asks = "it pays 1000 base units, and this node asks for at least ";
    assert!(e.message.contains(asks), "{}", e.message);
}

/// `getblockheaders` returns active-chain headers from a height, linked and
/// with their targets, at most 2,000 a call; `getinfo` names the network
/// ID, version and build commit an evidence report compares.
#[test]
fn block_headers_and_build_identity_over_rpc() {
    let n = node("rpc-headers");
    let d = dir("headers");
    let r = Rpc::start(&n, &d);
    let to = KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"m").address();
    for _ in 0..3 {
        n.mine_block(to).unwrap();
    }
    let hs = r.ok("getblockheaders", json!([0, 10]));
    let hs = hs.as_array().unwrap();
    assert_eq!(hs.len(), 4, "genesis and three blocks");
    for (i, h) in hs.iter().enumerate() {
        assert_eq!(h["height"], json!(i));
        assert_eq!(h["target"].as_str().unwrap().len(), 32);
        if i > 0 {
            assert_eq!(h["prev"], hs[i - 1]["hash"]);
        }
    }
    assert_eq!(hs[3]["hash"], json!(n.tip().1.to_hex()));
    assert_eq!(
        u128::from_str_radix(hs[0]["target"].as_str().unwrap(), 16).unwrap(),
        Params::regtest().genesis_target
    );
    assert_eq!(
        r.ok("getblockheaders", json!([2]))
            .as_array()
            .unwrap()
            .len(),
        1,
        "count defaults to 1"
    );
    assert!(
        r.ok("getblockheaders", json!([9, 5]))
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(r.code("getblockheaders", json!([])), codes::INVALID_PARAMS);
    let i = r.ok("getinfo", json!([]));
    assert_eq!(
        i["network_id"],
        json!(Params::regtest().network_id().to_hex())
    );
    // Genesis and three blocks at regtest's difficulty, which a release's
    // minimum chain work is taken from.
    let work = n.with_state(|s| s.chain.tip_work());
    assert!(work >= 4);
    assert_eq!(i["chain_work"], json!(work.to_string()));
    assert_eq!(i["min_chain_work"], json!("0"));
    assert_eq!(i["version"], json!(env!("CARGO_PKG_VERSION")));
    assert!(!i["build_commit"].as_str().unwrap().is_empty());
}
