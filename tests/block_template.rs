//! A block template chosen without the node's lock: when a choice still
//! holds once the lock is taken again, and what is used of one that
//! doesn't.

use bqpcoin::net::node::State;
use bqpcoin::*;

const T0: u64 = 1_764_892_800;
const FAST: SigScheme = SigScheme::SlhDsaShake128f;

fn payee() -> Address {
    KeyPair::from_seed(FAST, b"payee").address()
}

/// Mine a block of the coinbase alone, paying `to`.
fn extend(st: &mut State, to: Address) {
    let time = T0 + 600 * (st.chain.height() as u64 + 1);
    let mut b = st.empty_template().into_block(to, time);
    miner::mine(&mut b, &st.chain.params().pow, 1 << 20).unwrap();
    let r = st.chain.submit_block(b, None).unwrap();
    assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    st.on_new_tip();
}

/// A payment is chosen with a fallback signature. Before the choice is
/// used, a better one pushes it out of the full pool, and the same payment
/// (the same txid) comes back with a one-time signature a fourteenth of
/// that size. The choice no longer holds: it was made for another size.
/// Payments that merely arrive don't matter, and a new tip always does.
#[test]
fn a_choice_holds_for_the_same_tip_and_the_same_witnesses() {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let dir = std::env::temp_dir().join(format!("bqpcoin-tpl-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&dir).unwrap();
    // The same wallet with its signing state, and restored without it: one
    // signs with one-time leaves, the other only with the fallback key.
    let hybrid = SigScheme::LmsShake192Hybrid;
    let one_time = Wallet::generate_with_signing_state(hybrid, &dir.join("state")).unwrap();
    let fallback = Wallet::from_seed(one_time.seed().unwrap(), hybrid);
    let other = Wallet::from_seed([1; 64], FAST);

    let mut st = State::new(Chain::new(Params::regtest()), Mempool::new());
    for to in [one_time.primary_address(), other.primary_address()] {
        extend(&mut st, to);
        extend(&mut st, to);
    }
    extend(&mut st, payee());
    extend(&mut st, payee());

    let long = fallback.pay(&st.chain, payee(), COIN, 10_000).unwrap();
    let short = one_time.pay(&st.chain, payee(), COIN, 10_000).unwrap();
    let id = long.txid();
    assert_eq!(short.txid(), id);
    assert!(long.serialized_size() > 13 * short.serialized_size());
    let better = other.pay(&st.chain, payee(), COIN, 20_000).unwrap();
    let max = better.serialized_size() + short.serialized_size();
    assert!(long.serialized_size() + better.serialized_size() > max);
    st.mempool = Mempool::with_max_bytes(max);

    st.mempool.add(long, &mut st.chain).unwrap();
    let (snapshot, _) = st.template_snapshot();
    let snapshot = snapshot.unwrap();
    let choice = snapshot.choose();
    assert_eq!(choice.picked.len(), 1);
    assert!(st.take_template(&snapshot, &choice).is_some());

    st.mempool.add(better.clone(), &mut st.chain).unwrap();
    assert!(!st.mempool.contains(&id), "pushed out");
    assert!(st.take_template(&snapshot, &choice).is_none(), "it left");
    st.mempool.add(short.clone(), &mut st.chain).unwrap();
    assert!(st.mempool.contains(&id), "back, with the other witness");
    assert!(
        st.take_template(&snapshot, &choice).is_none(),
        "another size"
    );
    let (rest, _) = st.take_remaining(&choice);
    assert_eq!(rest.into_block(payee(), T0).txs.len(), 1, "nothing is left");

    // Chosen again, it goes in with its new size.
    let (snapshot, _) = st.template_snapshot();
    let snapshot = snapshot.unwrap();
    let choice = snapshot.choose();
    let parts = st.take_template(&snapshot, &choice).unwrap();
    assert_eq!(parts.into_block(payee(), T0).txs[1..], [short, better]);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A payment that arrives leaves a choice as it was. A pool that lags
/// behind the chain, or a new tip, ends it.
#[test]
fn arrivals_leave_a_choice_alone_and_a_new_tip_ends_it() {
    let w = Wallet::from_seed([1; 64], FAST);
    let mut st = State::new(Chain::new(Params::regtest()), Mempool::new());
    for to in [w.primary_address(); 2].into_iter().chain([payee(); 2]) {
        extend(&mut st, to);
    }
    let pay = |st: &mut State, fee| {
        let spent = |op: &OutPoint| st.mempool.spends(op);
        let tx = w.pay_excluding(&st.chain, &spent, payee(), COIN, fee);
        st.mempool.add(tx.unwrap(), &mut st.chain).unwrap()
    };
    let first = pay(&mut st, 1_000);
    let (snapshot, _) = st.template_snapshot();
    let snapshot = snapshot.unwrap();
    let choice = snapshot.choose();
    pay(&mut st, 50_000);
    let parts = st.take_template(&snapshot, &choice).unwrap();
    let b = parts.into_block(payee(), T0);
    assert_eq!((b.txs.len(), b.txs[1].txid()), (2, first));

    st.unreconciled = true;
    assert!(st.take_template(&snapshot, &choice).is_none());
    st.unreconciled = false;
    assert!(st.take_template(&snapshot, &choice).is_some());
    extend(&mut st, payee());
    assert!(st.take_template(&snapshot, &choice).is_none());
    // Nothing chosen was spent, though: what is left of it is all of it.
    let (rest, _) = st.take_remaining(&choice);
    let mut b = rest.into_block(payee(), T0 + 100_000);
    assert_eq!((b.txs.len(), b.header.prev), (2, st.chain.tip()));
    miner::mine(&mut b, &st.chain.params().pow, 1 << 20).unwrap();
    assert!(st.chain.submit_block(b, None).is_ok());
}
