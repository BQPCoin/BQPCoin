//! Upgrading across consensus rules that still accept the old chain
//! (docs/OPERATING.md, "Consensus upgrades"): `bqpcoin import-chain`
//! rebuilds a database written under the previous rules, block by block
//! under the current ones, and a fresh node then syncs the old history
//! from the imported one.
//!
//! "Previous rules" here are regtest's with consensus rules v8's 1 MiB
//! claim-proof limit: the same network and genesis, a different consensus
//! digest, exactly what a v8 database looks like to v9.

use bqpcoin::block::merkle_root;
use bqpcoin::chain::import_chain;
use bqpcoin::net::node::{Node, NodeConfig};
use bqpcoin::*;
use std::path::{Path, PathBuf};
use std::time::Duration;

const T0: u64 = 1_764_892_800;
const BIN: &str = env!("CARGO_BIN_EXE_bqpcoin");

struct TempDir(PathBuf);

impl TempDir {
    fn new(name: &str) -> Self {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "bqpcoin-import-{name}-{}-{}",
            std::process::id(),
            u64::from_le_bytes(rnd)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Regtest under the previous rules: v8's 1 MiB claim-proof limit.
fn previous_rules() -> Params {
    let p = Params {
        max_claim_proof_bytes: 1024 * 1024,
        ..Params::regtest()
    };
    assert_eq!(p.chain_id(), Params::regtest().chain_id());
    assert_ne!(p.consensus_digest(), Params::regtest().consensus_digest());
    p
}

fn extend(chain: &mut Chain, txs: Vec<Transaction>, reward: Address) {
    let prev = chain.tip();
    let height = chain.height() + 1;
    let fees: u64 = txs
        .iter()
        .map(|t| {
            t.inputs
                .iter()
                .filter_map(|i| chain.utxo(&i.prev))
                .map(|u| u.output.value)
                .sum::<u64>()
                .saturating_sub(t.total_output().unwrap())
        })
        .sum();
    let mut all = vec![Transaction::coinbase(
        height,
        vec![TxOut {
            value: chain.params().subsidy(height) + fees,
            address: reward,
        }],
    )];
    all.extend(txs);
    let mut b = Block {
        header: BlockHeader {
            version: 1,
            prev,
            merkle_root: merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>()),
            time: T0 + 600 * height as u64,
            target: chain.expected_target(&prev),
            nonce: 0,
        },
        txs: all,
    };
    bqpcoin::miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
    let r = chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
}

/// The files in `dir`, sorted.
fn listing(dir: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

/// Make `path` read-only (or writable again).
fn set_read_only(path: &Path, ro: bool) {
    let mut p = std::fs::metadata(path).unwrap().permissions();
    p.set_readonly(ro);
    std::fs::set_permissions(path, p).unwrap();
}

fn wallet(tag: u8) -> Wallet {
    Wallet::from_seed([tag; 64], SigScheme::SlhDsaShake128f)
}

/// (height, tip, UTXO digest).
fn state(c: &Chain) -> (u32, Hash512, Hash512) {
    (c.height(), c.tip(), c.utxo_digest())
}

/// An old-rules database at `path`: blocks to Alice, then payments to Bob
/// and Carol. Returns its state and the payees' balances.
fn old_chain(params: Params, path: &Path) -> ((u32, Hash512, Hash512), u64, u64) {
    let (alice, bob, carol) = (wallet(1), wallet(2), wallet(3));
    let mut c = Chain::open(params, path).unwrap();
    for _ in 0..4 {
        extend(&mut c, vec![], alice.primary_address());
    }
    let tx = alice.pay(&c, bob.primary_address(), 9 * COIN, 500).unwrap();
    extend(&mut c, vec![tx], alice.primary_address());
    let tx = alice
        .pay(&c, carol.primary_address(), 3 * COIN, 700)
        .unwrap();
    extend(&mut c, vec![tx], bob.primary_address());
    (
        state(&c),
        bob.balance(&c).unwrap(),
        carol.balance(&c).unwrap(),
    )
}

#[test]
fn an_old_rules_database_is_imported_and_a_fresh_node_syncs_from_it() {
    let tmp = TempDir::new("ok");
    let old = tmp.0.join("chain.redb.v8");
    let (before, bob_balance, carol_balance) = old_chain(previous_rules(), &old);
    assert_eq!(carol_balance, 3 * COIN);

    // The current rules refuse to open it, with advice.
    let err = Chain::open(Params::regtest(), &old)
        .err()
        .expect("must refuse");
    assert!(
        err.to_string().contains("different consensus rules"),
        "{err}"
    );

    // Import with the command operators run, from a read-only source: it
    // is only read (byte for byte), and nothing but chain.redb is left.
    // (Root ignores the read-only bit, so run as root this only checks the
    // bytes; CI runs as an ordinary user, where it also checks that the
    // import needs no write access to the source.)
    let bytes = std::fs::read(&old).unwrap();
    set_read_only(&old, true);
    let datadir = tmp.0.join("seed");
    let out = std::process::Command::new(BIN)
        .args(["import-chain", "--network", "regtest", "--from"])
        .arg(&old)
        .arg("--datadir")
        .arg(&datadir)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        stdout.contains(&format!("tip {}", before.1.to_hex())),
        "{stdout}"
    );
    assert!(
        stdout.contains(&format!("utxo digest {}", before.2.to_hex())),
        "{stdout}"
    );
    assert_eq!(
        std::fs::read(&old).unwrap(),
        bytes,
        "the source was written"
    );
    set_read_only(&old, false);
    assert_eq!(listing(&datadir), ["chain.redb"]);

    // The imported database opens under the current rules, with the same
    // chain, and the old one is untouched (kept for a rollback).
    {
        let c = Chain::open(Params::regtest(), &datadir.join("chain.redb")).unwrap();
        assert_eq!(state(&c), before);
        assert_eq!(wallet(2).balance(&c).unwrap(), bob_balance);
        assert_eq!(wallet(3).balance(&c).unwrap(), carol_balance);
        let o = Chain::open(previous_rules(), &old).unwrap();
        assert_eq!(state(&o), before);
    }

    // A node on the imported database seeds a fresh node, which gets the
    // whole old history and the same balances.
    let seed = {
        let id = KeyPair::from_seed(Params::regtest().p2p_identity_scheme, b"import seed");
        let mut c = NodeConfig::new(Params::regtest(), id);
        c.data_dir = Some(datadir.clone());
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.set_max_outbound(0);
        Node::start(c).unwrap()
    };
    let fresh = {
        let id = KeyPair::from_seed(Params::regtest().p2p_identity_scheme, b"import fresh");
        let mut c = NodeConfig::new(Params::regtest(), id);
        c.listen = Some("127.0.0.1:0".parse().unwrap());
        c.set_max_outbound(0);
        Node::start(c).unwrap()
    };
    fresh
        .connect(seed.local_addr().unwrap(), Some(seed.node_id()))
        .unwrap();
    assert!(
        fresh.wait_until(Duration::from_secs(60), |s| state(&s.chain) == before),
        "the fresh node didn't sync the imported chain"
    );
    assert!(fresh.wait_until(Duration::from_secs(1), |s| {
        wallet(2).balance(&s.chain).unwrap() == bob_balance
            && wallet(3).balance(&s.chain).unwrap() == carol_balance
    }));
    fresh.shutdown().unwrap();
    seed.shutdown().unwrap();
}

/// A block the current rules refuse stops the import at its height. Here
/// the "previous rules" matured coinbases after one block instead of
/// regtest's two, and block 2 spends block 1's coinbase.
#[test]
fn an_import_stops_at_the_first_block_the_current_rules_refuse() {
    let tmp = TempDir::new("refused");
    let old = tmp.0.join("old.redb");
    let earlier = Params {
        coinbase_maturity: 1,
        ..Params::regtest()
    };
    assert!(earlier.coinbase_maturity < Params::regtest().coinbase_maturity);
    {
        let (alice, bob) = (wallet(1), wallet(2));
        let mut c = Chain::open(earlier, &old).unwrap();
        extend(&mut c, vec![], alice.primary_address());
        let tx = alice.pay(&c, bob.primary_address(), COIN, 500).unwrap();
        extend(&mut c, vec![tx], alice.primary_address());
        extend(&mut c, vec![], alice.primary_address());
    }
    let bytes = std::fs::read(&old).unwrap();
    let out = tmp.0.join("out");
    std::fs::create_dir_all(&out).unwrap();
    let to = out.join("chain.redb");
    // A refusal leaves no database (a node there would load a partial
    // chain), no working files, and the source as it was; a retry starts
    // over rather than finding a leftover.
    for _ in 0..2 {
        let err = import_chain(Params::regtest(), &old, &to, |_, _| {}).unwrap_err();
        assert!(
            err.contains("block 2 is invalid under the current rules"),
            "{err}"
        );
        assert!(!to.exists(), "a partial database was published");
        assert!(listing(&out).is_empty(), "{:?}", listing(&out));
        assert_eq!(
            std::fs::read(&old).unwrap(),
            bytes,
            "the source was written"
        );
    }
}

#[test]
fn an_import_needs_a_source_and_a_new_destination() {
    let tmp = TempDir::new("paths");
    let old = tmp.0.join("old.redb");
    let to = tmp.0.join("new.redb");
    let err = import_chain(Params::regtest(), &old, &to, |_, _| {}).unwrap_err();
    assert!(err.contains("no such database"), "{err}");
    assert!(!old.exists() && !to.exists(), "nothing created");
    old_chain(previous_rules(), &old);
    std::fs::write(&to, b"something").unwrap();
    let err = import_chain(Params::regtest(), &old, &to, |_, _| {}).unwrap_err();
    assert!(err.contains("already exists"), "{err}");
    assert_eq!(std::fs::read(&to).unwrap(), b"something", "not overwritten");
    // Another network's database isn't another rule set: refused, without
    // touching the source or publishing anything.
    std::fs::remove_file(&to).unwrap();
    let bytes = std::fs::read(&old).unwrap();
    let err = import_chain(Params::testnet(), &old, &to, |_, _| {}).unwrap_err();
    assert!(err.contains("opening"), "{err}");
    assert_eq!(std::fs::read(&old).unwrap(), bytes);
    assert_eq!(listing(&tmp.0), ["old.redb"]);
}
