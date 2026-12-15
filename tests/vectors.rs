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
        "cbfaab635511b264d2ecdbe05ea66906979a76de21a52d68c0b43e76afdeca0fcf76248ccdd1fc5bfa9d1d66b85a41b085009ec101f658ca87d123670b35fe68",
        "f44ff2060a65b0a21e5e6e1f8702eb36e7adbd4a2dee18e03fef27c49fa0f91ce7a83dbcaa7d93da1411857677336323c098bac5239e47ddc3287389441cc169",
    );
}

#[test]
fn testnet_reference_values() {
    check(
        &Params::testnet(),
        "0e287af64fae7aec5eb217a5e36411b685b2fabb1d5b0c34c3a57dbca6aa0284ca5f4cbb7f87deba6c25f43591a9d08f8351e4bc462156cf3e39349b9e3b7181",
        "d00cc63c139e9c2e291553ad9f4af0f45013f4039ff61e79ffa157e612ed61def570855d8a042e726be654f5939382ef6106e502113c2ddc77f4c68b502c7518",
        "b9307d91651d52d7c4eab3065a97468e49a29aa08edb0772a35cfa40e85c24ce467d5bd17dbe8fad724620c55d5c2f955d06b09baaa45eff5ba6f2b8497803aa",
        "adaf9dd366155f6060ef37852e005dde331487ebf6e74b2bc4fbb008161a92410ff8f09abf80b69c7fba243871f08e7fb16add87099a26a7533db1daed1325c0",
    );
}

#[test]
fn regtest_reference_values() {
    check(
        &Params::regtest(),
        "29e6ad836dc1797b5cb530631596625f0e130895f4c2152fa99921d1dd28215838099f0b5bf3dc3eceb6381a7e9ab466ff1cf00dab6e92069063c44df7b025c2",
        "0dd3b2ce4c2236384a13f92865afad3ec210bd24411f794b300689a3543a7fdd3264757e48253df66b85351abcace1bdbfe400f8b2304e23ad6734dfb45759b2",
        "75264b592183dcb21e96e5b6ef8623e76f9e9fa0e1b05be526da2c0babe0607d1789df594783a380cdb45b665229ba18c483a7f849293bc97a8fe5dc7d565556",
        "685ecad99bcedf11e04611b544da8ea31c1d0592a99265d961ac0ea715adc938f55193ad71100400efb1c2ac404e2c8ad0d2e8f4a933211d3b96821ce16201e2",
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
