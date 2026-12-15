//! Block template construction and proof-of-work search.
//!
//! The PoW function is the sequential-memory construction in
//! [`crate::pow`].

use crate::block::{Block, BlockHeader, merkle_root};
use crate::chain::Chain;
use crate::crypto::Address;
use crate::mempool::Mempool;
use crate::pow::{PowParams, mine_header};
use crate::tx::{MAX_MONEY, Transaction, TxOut};

/// Header + coinbase overhead reserved when filling a block.
pub const TEMPLATE_RESERVE: usize = 4096;

/// The bytes of transactions a block template takes: the block limit less
/// the header and coinbase reserve. Local policy, not consensus: the wallet
/// sizes payments to it and the mempool admits only what fits, so nothing
/// accepted locally is too large ever to be mined.
pub fn template_budget(params: &crate::params::Params) -> usize {
    params.max_block_bytes.saturating_sub(TEMPLATE_RESERVE)
}

pub fn build_template(chain: &Chain, mempool: &Mempool, reward_to: Address, time: u64) -> Block {
    let height = chain.height() + 1;
    let params = chain.params();
    let txs = mempool.select(template_budget(params), params.max_block_signatures);
    // The fees the pool validated at admission: an input's value can't
    // change while its transaction stays valid, so no read of the UTXO set
    // is needed (or can fail and leave a fee out). The pool must be
    // reconciled with this tip (a node's `block_template` sees to it): a
    // transaction the chain has spent or confirmed would make the block
    // invalid, whatever its fee.
    let fees: u64 = txs
        .iter()
        .map(|tx| mempool.fee(&tx.txid()).unwrap_or(0))
        .fold(0u64, |a, f| a.saturating_add(f));
    // A large claim can push subsidy + fees past the transaction value
    // limit. Taking less than allowed is always valid, so cap the reward
    // there rather than build an invalid block.
    let coinbase = Transaction::coinbase(
        height,
        vec![TxOut {
            value: params.subsidy(height).saturating_add(fees).min(MAX_MONEY),
            address: reward_to,
        }],
    );
    let mut all = vec![coinbase];
    all.extend(txs);
    let root = merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>());
    Block {
        header: BlockHeader {
            version: 1,
            prev: chain.tip(),
            merkle_root: root,
            time: time.max(chain.next_min_time()),
            target: chain.next_target(),
            nonce: 0,
        },
        txs: all,
    }
}

/// Search nonces until the header meets its target. Returns the number of
/// PoW evaluations tried, or `None` if `max_tries` was exhausted.
pub fn mine(block: &mut Block, pow: &PowParams, max_tries: u64) -> Option<u64> {
    mine_header(&mut block.header, pow, max_tries)
}

/// [`mine`] with a reused scratchpad, checking `stop` before every PoW
/// evaluation (see [`crate::pow::mine_header_until`]).
pub fn mine_until(
    block: &mut Block,
    pow: &PowParams,
    scratch: &mut crate::pow::Scratchpad,
    stop: impl FnMut() -> bool,
) -> Option<u64> {
    crate::pow::mine_header_until(&mut block.header, pow, scratch, stop)
}
