//! Consensus reference vectors: values a reimplementation must reproduce.
//!
//! Each network's genesis hash, chain ID (genesis-bound signing domain),
//! consensus-parameter digest and P2P network ID, and the SeqMem-SHAKE PoW
//! digest of a fixed header at regtest's and mainnet's memory sizes. The
//! values were computed independently of this crate, by a Python script
//! using only the standard library's SHAKE256 (`hashlib.shake_256`), from
//! the encodings in docs/ARCHITECTURE.md. A change to any of them is a
//! consensus change: it needs a new rules version (or, for testnet, a
//! reset), and these vectors updated deliberately, never to make CI pass.

use bqpcoin::chain::genesis_block;
use bqpcoin::pow::{PowParams, Scratchpad};
use bqpcoin::{BlockHeader, Hash512, Params};

/// (genesis hash, chain ID, consensus digest, network ID), in hex.
fn check(p: &Params, genesis: &str, chain_id: &str, consensus: &str, network: &str) {
    let name = &p.network;
    assert_eq!(
        genesis_block(p).hash().to_hex(),
        genesis,
        "{name}: genesis hash"
    );
    assert_eq!(p.chain_id().to_hex(), chain_id, "{name}: chain ID");
    assert_eq!(
        p.consensus_digest().to_hex(),
        consensus,
        "{name}: consensus digest"
    );
    assert_eq!(p.network_id().to_hex(), network, "{name}: network ID");
}

#[test]
fn mainnet_reference_values() {
    check(
        &Params::mainnet(),
        "fc614a9c6c0d8cce2bd0a87a16b4c847a1930a1c12de65230178de6d3f51a997c6d05db05bd39ee66b212699d836e1cbc48636d577f71b48ebbc665505c7c6fc",
        "b77f83e54cfa37c22ef429dac4e8048ffe88c434af2ab72b0f7efa8ac883f7ac2731dc2f2529f22cfc4a9edb5ececf83d9a40ed7d419bfeb3d3e2933ca97749f",
        "92334aa2acf406793d98f2d24cb8893ae7ade170e984457b61c6b848ae8494ce974fb45b60f6f188c91568f82b986bbd37767d0bd57cca520b768967af8cc7e2",
        "24f1d867a850e0186dbb24fe14bbe8409b26b46aea7e8095dbb567b0092aa52ed7ca07051c41f81bc12bd53ae93e49af5c30d4b146c2e36645740fe14aaf93dc",
    );
}

#[test]
fn testnet_reference_values() {
    check(
        &Params::testnet(),
        "0e287af64fae7aec5eb217a5e36411b685b2fabb1d5b0c34c3a57dbca6aa0284ca5f4cbb7f87deba6c25f43591a9d08f8351e4bc462156cf3e39349b9e3b7181",
        "d00cc63c139e9c2e291553ad9f4af0f45013f4039ff61e79ffa157e612ed61def570855d8a042e726be654f5939382ef6106e502113c2ddc77f4c68b502c7518",
        "18b717f94017e40d744041535650ad24b0e3a2b61881268cc37bad0173a56e44fd4d91fa4f25ef1a6efd2f6e4fe440517384b55015e14a424a60cd22a613fce4",
        "5c5f6e90cd8d456150023c1889a62b817249652b872a51d69b50c474199827f6df722cb5902ac808b21e0a9127d59052d151c805717ad90e75593b7bb8bc97f3",
    );
}

#[test]
fn regtest_reference_values() {
    check(
        &Params::regtest(),
        "29e6ad836dc1797b5cb530631596625f0e130895f4c2152fa99921d1dd28215838099f0b5bf3dc3eceb6381a7e9ab466ff1cf00dab6e92069063c44df7b025c2",
        "0dd3b2ce4c2236384a13f92865afad3ec210bd24411f794b300689a3543a7fdd3264757e48253df66b85351abcace1bdbfe400f8b2304e23ad6734dfb45759b2",
        "581fbeda1938c26f7a939fd6bc515428d94acc7432dec2fd4694c17e6cff24e2814a7f274f25192a9a8f67e32651a7ee85795eaa7e4589596f804e284053c75f",
        "0539d23195b821419784da09e9117c012d7d4d762f611919adcd4d799d6b658663082201f149f91509212ae357b2dd71d29819b75197da2f270e4aa33d43dbb3",
    );
}

/// The fixed header of src/pow.rs's own tests (version 1, zero parent and
/// Merkle root, time 0, target u128::MAX >> 2, nonce 1).
fn fixture() -> BlockHeader {
    BlockHeader {
        version: 1,
        prev: Hash512::ZERO,
        merkle_root: Hash512::ZERO,
        time: 0,
        target: u128::MAX >> 2,
        nonce: 1,
    }
}

/// SeqMem-SHAKE at regtest's size (M = R = 64).
#[test]
fn pow_reference_regtest_size() {
    let p = PowParams {
        memory_blocks: 64,
        rounds: 64,
    };
    assert_eq!(Params::regtest().pow, p);
    assert_eq!(
        Scratchpad::new().pow_hash(&fixture(), &p).to_hex(),
        "c855092a75c40ef6e5cbc72f6e2ac6bff67a3923a1b11381f602c8d0773f7f974555dd22632a1b07314acaf036ac7d3b3abf829207e812ff7897fa626d661baf"
    );
}

/// SeqMem-SHAKE at mainnet's and testnet's size (M = R = 2^17, 8 MiB).
#[test]
fn pow_reference_mainnet_size() {
    let p = PowParams {
        memory_blocks: 131072,
        rounds: 131072,
    };
    assert_eq!(Params::mainnet().pow, p);
    assert_eq!(Params::testnet().pow, p);
    assert_eq!(
        Scratchpad::new().pow_hash(&fixture(), &p).to_hex(),
        "87feefaf009ee42214f390a3e19bd95297f9c6a96b4b9ac93aa0ead94e48a2eff5a5628c12eccf04e29e5d4df3402888baef2111710adfdf332757e1c1de6fb2"
    );
}
