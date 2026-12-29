//! Block template construction and proof-of-work search.
//!
//! The PoW function is the sequential-memory construction in
//! [`crate::pow`].

use crate::block::{Block, BlockHeader, Target, merkle_root};
use crate::chain::Chain;
use crate::crypto::Address;
use crate::hash::Hash512;
use crate::mempool::Mempool;
use crate::pow::{PowParams, mine_header};
use crate::selection::{Room, choose};
use crate::tx::{Amount, MAX_MONEY, Transaction, TxOut};

/// Header + coinbase overhead reserved when filling a block.
pub const TEMPLATE_RESERVE: usize = 4096;

/// The bytes of transactions a block template takes: the block limit less
/// the header and coinbase reserve. Local policy, not consensus: the wallet
/// sizes payments to it and the mempool admits only what fits, so nothing
/// accepted locally is too large ever to be mined.
pub fn template_budget(params: &crate::params::Params) -> usize {
    params.max_block_bytes.saturating_sub(TEMPLATE_RESERVE)
}

/// What a block on the tip takes from the chain: copied out, so that the
/// block can be put together without it.
#[derive(Clone, Copy, Debug)]
pub struct NextBlock {
    prev: Hash512,
    height: u32,
    subsidy: Amount,
    target: Target,
    min_time: u64,
}

impl NextBlock {
    pub fn on(chain: &Chain) -> Self {
        let height = chain.height() + 1;
        NextBlock {
            prev: chain.tip(),
            height,
            subsidy: chain.params().subsidy(height),
            target: chain.next_target(),
            min_time: chain.next_min_time(),
        }
    }

    /// The block, still to be mined: `txs`, which pay `fees`, after a
    /// coinbase paying `reward_to`. Hashes every transaction whole.
    ///
    /// The fees are the ones the pool validated at admission: an input's
    /// value can't change while its transaction stays valid, so no read of
    /// the UTXO set is needed (or can fail and leave a fee out).
    pub fn with(self, txs: Vec<Transaction>, fees: u128, reward_to: Address, time: u64) -> Block {
        // A large claim can push subsidy + fees past the transaction value
        // limit. Taking less than allowed is always valid, so cap the
        // reward there rather than build an invalid block.
        let value = (self.subsidy as u128 + fees).min(MAX_MONEY as u128) as Amount;
        let coinbase = Transaction::coinbase(
            self.height,
            vec![TxOut {
                value,
                address: reward_to,
            }],
        );
        let mut all = vec![coinbase];
        all.extend(txs);
        let root = merkle_root(&all.iter().map(|t| t.wtxid()).collect::<Vec<_>>());
        Block {
            header: BlockHeader {
                version: 1,
                prev: self.prev,
                merkle_root: root,
                time: time.max(self.min_time),
                target: self.target,
                nonce: 0,
            },
            txs: all,
        }
    }
}

/// A template from the pool as it stands. The pool must be reconciled with
/// the tip (a node's `block_template` sees to it): a transaction the chain
/// has spent or confirmed would make the block invalid, whatever its fee.
pub fn build_template(chain: &Chain, mempool: &Mempool, reward_to: Address, time: u64) -> Block {
    let choice = choose(&mempool.selection_entries(), Room::of(chain.params()));
    let txs = mempool.picked(&choice.picked);
    let txs = txs.into_iter().map(|(_, tx)| tx.clone()).collect();
    NextBlock::on(chain).with(txs, choice.fees, reward_to, time)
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
