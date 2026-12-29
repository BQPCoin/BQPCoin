//! What a wallet pays when its node asks for a fee. An automatic fee is
//! settled together with the coins, the change and the one-time signatures
//! it pays for. An explicit one is paid as given or refused. A refusal
//! comes before anything is signed or any one-time leaf is reserved.

use bqpcoin::block::merkle_root;
use bqpcoin::descriptor::Descriptor;
use bqpcoin::mempool::{TRIAL_RELAY_RATE, minimum_fee, virtual_bytes};
use bqpcoin::partial::PartialTx;
use bqpcoin::policy::{Clause, Condition, Policy};
use bqpcoin::signing_state::SigningState;
use bqpcoin::wallet::{Fee, WalletError};
use bqpcoin::*;

const T0: u64 = 1_764_892_800;
const FAST: SigScheme = SigScheme::SlhDsaShake128f;
const HYBRID: SigScheme = SigScheme::LmsShake192Hybrid;
/// What every coin here is worth, unless it says otherwise.
const COIN_VALUE: Amount = 40_000;

fn payee() -> Address {
    KeyPair::from_seed(FAST, b"payee").address()
}

/// A wallet whose node asks the trial rate.
fn trial(mut w: Wallet) -> Wallet {
    w.set_relay_rate(TRIAL_RELAY_RATE);
    w
}

fn coins(to: Address, values: &[Amount]) -> Vec<TxOut> {
    let coin = |&value| TxOut { value, address: to };
    values.iter().map(coin).collect()
}

/// A chain whose first block pays `outputs`, which have matured.
fn paying(outputs: Vec<TxOut>) -> Chain {
    let mut chain = Chain::new(Params::regtest());
    let other = coins(payee(), &[1]);
    for outputs in [outputs, other.clone(), other] {
        let (prev, height) = (chain.tip(), chain.height() + 1);
        let txs = vec![Transaction::coinbase(height, outputs)];
        let mut b = Block {
            header: BlockHeader {
                version: 1,
                prev,
                merkle_root: merkle_root(&[txs[0].wtxid()]),
                time: T0 + 600 * height as u64,
                target: chain.expected_target(&prev),
                nonce: 0,
            },
            txs,
        };
        miner::mine(&mut b, &chain.params().pow, 1 << 20).unwrap();
        let r = chain.submit_block(b, None).unwrap();
        assert!(matches!(r, Accepted::NewTip { .. }), "{r:?}");
    }
    chain
}

/// What `tx` pays.
fn fee(chain: &Chain, tx: &Transaction) -> Amount {
    let spent = tx.inputs.iter().map(|i| chain.utxo(&i.prev).unwrap());
    spent.map(|u| u.output.value).sum::<Amount>() - tx.total_output().unwrap()
}

/// What a node at the trial rate asks for `tx`, by its real size.
fn asked(chain: &Chain, tx: &Transaction) -> Amount {
    let (bytes, signatures) = (tx.serialized_size(), tx.signature_count());
    let vbytes = virtual_bytes(bytes, signatures, chain.params()).unwrap();
    minimum_fee(TRIAL_RELAY_RATE, vbytes) as Amount
}

/// A pool at the trial rate takes `tx`.
fn admitted(chain: &mut Chain, tx: &Transaction) {
    let mut pool = Mempool::with_limits(1 << 20, TRIAL_RELAY_RATE);
    pool.add(tx.clone(), chain).unwrap();
}

/// How many inputs and outputs `tx` has.
fn shape(tx: &Transaction) -> (usize, usize) {
    (tx.inputs.len(), tx.outputs.len())
}

fn signature_lens(tx: &Transaction) -> Vec<usize> {
    let key = |i: &TxIn| i.witness.key().unwrap().1.len();
    tx.inputs.iter().map(key).collect()
}

/// The `(paid, required)` of a refusal for the fee.
fn refused<T: std::fmt::Debug>(r: Result<T, WalletError>) -> (Amount, Amount) {
    match r {
        Err(WalletError::BelowRelayFee { paid, required }) => (paid, required as Amount),
        r => panic!("{r:?}"),
    }
}

/// Every input adds to an automatic fee, and so does a change output. What
/// is too little to pay for one goes to the fee.
#[test]
fn an_automatic_fee_follows_the_inputs_and_the_change() {
    let w = trial(Wallet::from_seed([1; 64], FAST));
    let mut chain = paying(coins(w.primary_address(), &[COIN_VALUE; 4]));
    let pay = |chain: &Chain, amount, least| {
        w.pay_with_fee(chain, &|_| false, payee(), amount, Fee::AtLeast(least))
            .unwrap()
    };
    let one = pay(&chain, 30_000, 0);
    let two = pay(&chain, COIN_VALUE, 0);
    assert_eq!((shape(&one), shape(&two)), ((1, 2), (2, 2)));
    assert!(fee(&chain, &two) > fee(&chain, &one));

    // The same without its change output is smaller, so it costs less.
    let mut alone = one.clone();
    alone.outputs.pop();
    let (with, without) = (asked(&chain, &one), asked(&chain, &alone));
    assert!(with > without);
    let exact = pay(&chain, COIN_VALUE - without, 0);
    assert_eq!((shape(&exact), fee(&chain, &exact)), ((1, 1), without));
    // One more to pay takes a second coin, which costs its own bytes too.
    let more = pay(&chain, COIN_VALUE - without + 1, 0);
    assert_eq!(shape(&more), (2, 2));
    // What is left pays for change only once some of it is left over.
    let spare = pay(&chain, COIN_VALUE - with, 0);
    assert_eq!((shape(&spare), fee(&chain, &spare)), ((1, 1), with));
    let change = pay(&chain, COIN_VALUE - with - 1, 0);
    assert_eq!((shape(&change), fee(&chain, &change)), ((1, 2), with));
    assert_eq!(change.outputs[1].value, 1);
    for tx in [&one, &two, &exact, &more, &change] {
        assert_eq!(fee(&chain, tx), asked(&chain, tx), "{:?}", shape(tx));
        admitted(&mut chain, tx);
    }
    admitted(&mut chain, &spare);

    // The least it may pay counts while the node asks for less.
    let least = pay(&chain, 29_000, 10_000);
    assert_eq!((shape(&least), fee(&chain, &least)), ((1, 2), 10_000));
    let three = pay(&chain, 100_000, 10_000);
    assert_eq!(shape(&three), (3, 2));
    assert!(fee(&chain, &three) > 10_000);
    assert_eq!(fee(&chain, &three), asked(&chain, &three));
}

/// A coin worth no more than it adds to the fee can't help to pay it: an
/// automatic fee passes it over. An explicit one is the same with it, so
/// there it still counts.
#[test]
fn a_coin_that_costs_more_than_it_is_worth_is_passed_over() {
    let w = trial(Wallet::from_seed([1; 64], FAST));
    let mut chain = paying(coins(w.primary_address(), &[COIN_VALUE, 4_000, 4_000]));
    let pay = |chain: &Chain, amount, fee| w.pay_with_fee(chain, &|_| false, payee(), amount, fee);
    let one = pay(&chain, 30_000, Fee::AtLeast(0)).unwrap();
    let mut alone = one.clone();
    alone.outputs.pop();
    let most = COIN_VALUE - asked(&chain, &alone);
    assert_eq!(
        shape(&pay(&chain, most, Fee::AtLeast(0)).unwrap()),
        (1, 1),
        "all of the one coin worth spending"
    );
    match pay(&chain, most + 1, Fee::AtLeast(0)) {
        Err(WalletError::InsufficientFunds { available, needed }) => {
            assert_eq!((available, needed), (COIN_VALUE, COIN_VALUE + 1));
        }
        r => panic!("{r:?}"),
    }
    let tx = pay(&chain, 35_000, Fee::Exactly(9_000)).unwrap();
    assert_eq!((shape(&tx), fee(&chain, &tx)), ((2, 1), 9_000));
    admitted(&mut chain, &tx);
}

/// An explicit fee is paid as given or refused, never raised. The refusal
/// names one that will do, counting the coin it may take to pay it.
#[test]
fn an_explicit_fee_is_kept_or_refused() {
    let w = trial(Wallet::from_seed([1; 64], FAST));
    let mut chain = paying(coins(w.primary_address(), &[COIN_VALUE; 4]));
    let pay = |chain: &Chain, amount, fee| w.pay(chain, payee(), amount, fee);
    let (paid, required) = refused(pay(&chain, 30_000, 4_000));
    assert_eq!(paid, 4_000);
    let short = required - 1;
    assert_eq!(refused(pay(&chain, 30_000, short)), (short, required));
    let tx = pay(&chain, 30_000, required).unwrap();
    assert_eq!(fee(&chain, &tx), required);
    assert_eq!(asked(&chain, &tx), required);
    admitted(&mut chain, &tx);
    let tx = pay(&chain, 30_000, 9_999).unwrap();
    assert_eq!(fee(&chain, &tx), 9_999);

    // One coin covers a fee of 900, but not what the node asks for it, and
    // a second coin asks for more.
    let e = pay(&chain, 39_000, 900).unwrap_err();
    let (_, required) = refused::<()>(Err(e.clone()));
    let text = e.to_string();
    assert!(
        text.contains("a fee of 900 base units is too low"),
        "{text}"
    );
    assert!(text.contains(&format!("at least {required}")), "{text}");
    let tx = pay(&chain, 39_000, required).unwrap();
    assert_eq!((shape(&tx), fee(&chain, &tx)), ((2, 2), required));
    assert_eq!(asked(&chain, &tx), required);

    // A wallet told of no rate, as one that signs offline, pays what it is
    // told to.
    let offline = Wallet::from_seed([1; 64], FAST);
    let tx = offline.pay(&chain, payee(), 30_000, 0).unwrap();
    assert_eq!(fee(&chain, &tx), 0);
}

fn dir(name: &str) -> std::path::PathBuf {
    let mut rnd = [0u8; 8];
    getrandom::fill(&mut rnd).unwrap();
    let d = std::env::temp_dir().join(format!("bqpcoin-fee-{name}-{}", u64::from_le_bytes(rnd)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// Use up `id`'s leaves but `left`, as another signer might.
fn exhaust(state: &SigningState, id: Hash512, left: usize) {
    let next = state.next_leaf(&id).unwrap() as usize;
    let taken = state.reserve_plan(
        &[(id, 1024, 1024 - next - left)],
        &|_, _| false,
        &mut |_| true,
    );
    assert!(taken.unwrap().is_some());
}

/// The fee counts on a one-time signature for each leaf there is, and on
/// the fallback after that. A fee that covers the one but not the other is
/// refused once the leaves are gone, and a refusal uses none.
#[test]
fn a_fee_counts_the_leaves_that_are_left() {
    let d = dir("leaves");
    let path = d.join("state");
    let w = trial(Wallet::generate_with_signing_state(HYBRID, &path).unwrap());
    let mut chain = paying(coins(w.primary_address(), &[COIN_VALUE; 3]));
    let id = w.primary_key_id();
    let state = SigningState::open(&path).unwrap();
    let used = || state.next_leaf(&id).unwrap();
    let file = || std::fs::read(&path).unwrap();
    let auto = |chain: &Chain, amount| {
        w.pay_with_fee(chain, &|_| false, payee(), amount, Fee::AtLeast(0))
            .unwrap()
    };
    let (one_time, fallback) = (
        HYBRID.one_time_signature_len().unwrap(),
        HYBRID.signature_len(),
    );

    // One-time signatures are priced by their share of a block's
    // signatures, not by their bytes, so here change costs nothing.
    let tx = auto(&chain, 30_000);
    assert_eq!((shape(&tx), fee(&chain, &tx)), ((1, 2), 2_048));
    let tx = auto(&chain, COIN_VALUE - 2_048);
    assert_eq!((shape(&tx), fee(&chain, &tx)), ((1, 1), 2_048));
    let tx = auto(&chain, 50_000);
    assert_eq!((shape(&tx), fee(&chain, &tx)), ((2, 2), 4_095));
    assert_eq!(used(), 4);
    admitted(&mut chain, &tx);

    // The least that covers two one-time signatures. Two fallbacks would
    // ask for twice that.
    let pay = |chain: &Chain, fee| w.pay(chain, payee(), 50_000, fee);
    let tx = pay(&chain, 4_095).unwrap();
    assert_eq!(signature_lens(&tx), [one_time; 2]);
    assert_eq!(used(), 6);
    admitted(&mut chain, &tx);
    let before = file();
    assert_eq!(refused(pay(&chain, 4_094)), (4_094, 4_095));
    assert_eq!(file(), before, "a refusal used a leaf");

    // One leaf left: the second signature is the fallback.
    exhaust(&state, id, 1);
    let before = file();
    let (_, required) = refused(pay(&chain, 4_095));
    assert_eq!(file(), before, "a refusal used a leaf");
    let tx = auto(&chain, 50_000);
    assert_eq!(signature_lens(&tx), [one_time, fallback]);
    assert_eq!(fee(&chain, &tx), required);
    assert_eq!(asked(&chain, &tx), required);
    assert_eq!(used(), 1024);
    admitted(&mut chain, &tx);
    // Next to the fallback, the one-time input adds only its bytes: less
    // than it costs alone.
    let mut alone = tx.clone();
    alone.inputs.remove(0);
    assert!(required - asked(&chain, &alone) < 300);

    // None left.
    let (_, required) = refused(pay(&chain, required));
    let tx = pay(&chain, required).unwrap();
    assert_eq!(signature_lens(&tx), [fallback; 2]);
    assert_eq!(asked(&chain, &tx), required);
    assert_eq!(fee(&chain, &auto(&chain, 50_000)), required);
    let _ = std::fs::remove_dir_all(&d);
}

/// A given fee is refused for the coins it takes. An automatic one may pass
/// over a coin whose key has no leaves left, take one that signs cheaply
/// instead, and pay less: the refusal doesn't name that. Here no given fee
/// will do, so it names what the payment refused would need.
#[test]
fn a_refusal_names_more_than_was_offered() {
    let d = dir("named");
    let path = d.join("state");
    let mut w = trial(Wallet::generate_with_signing_state(HYBRID, &path).unwrap());
    let (used_up, fresh) = (w.primary_address(), w.new_address().unwrap());
    exhaust(&SigningState::open(&path).unwrap(), w.primary_key_id(), 0);
    let outputs = [coins(fresh, &[COIN_VALUE, 179]), coins(used_up, &[180])];
    let chain = paying(outputs.concat());
    let (amount, offered) = (COIN_VALUE - 4_100, 4_200);
    let (paid, required) = refused(w.pay(&chain, payee(), amount, offered));
    assert_eq!(paid, offered);
    assert!((4_300..4_500).contains(&required), "{required}");
    for given in [4_201, 4_279, 4_280, 4_281, 4_458, 4_459] {
        let (_, named) = refused(w.pay(&chain, payee(), amount, given));
        assert!(named > given);
    }
    let r = w.pay(&chain, payee(), amount, 4_460);
    assert!(matches!(r, Err(WalletError::InsufficientFunds { .. })));
    let automatic = Fee::AtLeast(offered);
    let tx = w
        .pay_with_fee(&chain, &|_| false, payee(), amount, automatic)
        .unwrap();
    assert_eq!((shape(&tx), fee(&chain, &tx)), ((2, 2), offered));
    let _ = std::fs::remove_dir_all(&d);
}

/// What a refusal names is paid when it is given, and nothing just below it
/// is. Paying more can use up the change, and then the node asks for less
/// than it did for the payment refused, or take more coins, and then for
/// more.
#[test]
fn the_least_a_refusal_names_will_do() {
    // Give what is named for `offered`. Returns the payment's shape and fee.
    let named = |w: &Wallet, chain: &mut Chain, amount, offered| {
        let (_, least) = refused(w.pay(chain, payee(), amount, offered));
        for given in (offered..least).rev().take(40) {
            let r = refused(w.pay(chain, payee(), amount, given));
            assert_eq!(r, (given, least), "{amount}");
        }
        let tx = w.pay(chain, payee(), amount, least).unwrap();
        assert_eq!(fee(chain, &tx), least);
        admitted(chain, &tx);
        (shape(&tx), least)
    };

    // One signature asks for 4,319, and with change for 4,337. 4,318 would
    // leave a change of 1. There is no more than this coin, or no need for
    // more.
    let w = trial(Wallet::from_seed([1; 64], FAST));
    for values in [&[COIN_VALUE][..], &[COIN_VALUE, COIN_VALUE - 1_000]] {
        let mut chain = paying(coins(w.primary_address(), values));
        let mut named = |amount, offered| named(&w, &mut chain, amount, offered);
        assert_eq!(named(COIN_VALUE - 4_319, 4_318), ((1, 1), 4_319));
        assert_eq!(named(COIN_VALUE - 4_336, 4_300), ((1, 1), 4_336));
        assert_eq!(named(COIN_VALUE - 4_337, 4_336), ((1, 1), 4_337));
        assert_eq!(named(COIN_VALUE - 4_338, 4_300), ((1, 2), 4_337));
        if values.len() == 2 {
            let (shape, least) = named(COIN_VALUE - 4_318, 4_300);
            assert!(shape == (2, 2) && least > 8_600, "{shape:?}: {least}");
        }
    }

    // One-time signatures ask for 2,048 each, whatever the change. An
    // automatic fee would pass over the second coin, whose key has no
    // leaves left, and come to 4,095. A given one takes it, and then the
    // third too.
    let d = dir("least");
    let path = d.join("state");
    let mut w = trial(Wallet::generate_with_signing_state(HYBRID, &path).unwrap());
    let (used_up, fresh) = (w.primary_address(), w.new_address().unwrap());
    exhaust(&SigningState::open(&path).unwrap(), w.primary_key_id(), 0);
    let outputs = [coins(fresh, &[COIN_VALUE, 2_200]), coins(used_up, &[2_300])];
    let mut chain = paying(outputs.concat());
    let mut named = |amount, offered| named(&w, &mut chain, amount, offered);
    assert_eq!(named(COIN_VALUE - 2_048, 2_000), ((1, 1), 2_048));
    let (amount, offered) = (COIN_VALUE - 2_000, 2_050);
    assert_eq!(named(amount, offered), ((3, 2), 6_143));
    let automatic = w.pay_with_fee(&chain, &|_| false, payee(), amount, Fee::AtLeast(offered));
    assert_eq!(fee(&chain, &automatic.unwrap()), 4_095);
    let _ = std::fs::remove_dir_all(&d);
}

/// A policy spend is held to the fee before anyone signs it: when it is
/// started, with every signature at its longest, and by each signer, with
/// their own signatures as they will be. An offline signer isn't told of a
/// rate, and signs what the others would refuse.
#[test]
fn a_policy_spend_is_held_to_the_fee_before_anyone_signs() {
    let d = dir("policy");
    let path = d.join("state");
    let mut a = Wallet::generate_with_signing_state(HYBRID, &path).unwrap();
    let mut b = Wallet::from_seed([2; 64], FAST);
    let (ka, oa) = a.new_policy_key().unwrap();
    let (kb, ob) = b.new_policy_key().unwrap();
    let keys = |k, keys: &[&PublicKey]| {
        let keys = keys.iter().map(|k| (*k).clone()).collect();
        Policy::new(vec![Clause(vec![Condition::Keys { k, keys }])]).unwrap()
    };
    let both = Descriptor {
        policy: keys(2, &[&ka, &kb]),
        origins: [(ka.clone(), oa), (kb.clone(), ob)].into(),
    };
    let (kc, oc) = Wallet::from_seed([3; 64], FAST).new_policy_key().unwrap();
    let two_of_three = Descriptor {
        policy: keys(2, &[&ka, &kb, &kc]),
        origins: [both.origins.clone(), [(kc.clone(), oc)].into()]
            .into_iter()
            .flatten()
            .collect(),
    };
    let alone = Descriptor {
        policy: keys(1, &[&ka]),
        origins: [(ka.clone(), oa)].into(),
    };
    let shared = a.import_descriptor(&both).unwrap();
    b.import_descriptor(&both).unwrap();
    let own = a.import_descriptor(&alone).unwrap();
    let any_two = a.import_descriptor(&two_of_three).unwrap();
    let outputs = [shared, own, any_two].map(|to| coins(to, &[COIN_VALUE]));
    let mut chain = paying(outputs.concat());
    let coin = |a: &Wallet, address| {
        let mut coins = a.policy_coins(&chain).unwrap().into_iter();
        coins
            .find(|c| c.output.address == address)
            .unwrap()
            .outpoint
    };
    let [shared, own, any_two] = [shared, own, any_two].map(|to| coin(&a, to));
    let start = |w: &Wallet, chain: &Chain, fee| {
        let outputs = coins(payee(), &[COIN_VALUE - fee]);
        w.start_policy_spend(chain, &[(shared, 0)], outputs)
    };
    let file = || std::fs::read(&path).unwrap();
    let untouched = file();

    // Started: who will sign with a one-time leaf isn't known, so it must
    // pay for two long signatures.
    a.set_relay_rate(TRIAL_RELAY_RATE);
    b.set_relay_rate(TRIAL_RELAY_RATE);
    let (_, longest) = refused(start(&a, &chain, 4_600));
    assert!(longest > 8_000, "{longest}");
    assert_eq!(refused(start(&a, &chain, longest - 1)).1, longest);
    start(&a, &chain, longest).unwrap();

    // Received from someone whose node asks for nothing. The hybrid's own
    // signature will be a one-time one, so 4,600 is enough for it, but its
    // co-signer can't know that until it is there.
    let mut offline = Wallet::from_seed([2; 64], FAST);
    offline.import_descriptor(&both).unwrap();
    let mut enough = start(&offline, &chain, 4_600).unwrap();
    assert_eq!(
        refused(b.sign_partial(&chain, &mut enough)),
        (4_600, longest)
    );
    assert_eq!(enough.signatures_missing(0), 2, "nothing was signed");
    assert_eq!(a.sign_partial(&chain, &mut enough), Ok(1));
    assert_eq!(b.sign_partial(&chain, &mut enough), Ok(1));
    let tx = enough.finalize().unwrap();
    let required = asked(&chain, &tx);
    assert!((4_500..=4_600).contains(&required), "{required}");
    admitted(&mut chain, &tx);

    // Too low even so: refused, with no leaf used. Offline it is signed.
    let after_one = file();
    assert_ne!(after_one, untouched);
    let too_low = start(&offline, &chain, required - 1).unwrap();
    let mut received = PartialTx::from_bytes(&too_low.to_bytes()).unwrap();
    assert_eq!(
        refused(a.sign_partial(&chain, &mut received)),
        (required - 1, required)
    );
    assert_eq!(file(), after_one, "a refusal used a leaf");
    assert_eq!(received.signatures_missing(0), 2);
    assert_eq!(offline.sign_partial(&chain, &mut received), Ok(1));

    // With any two of three keys, the first to sign can't know how long the
    // other signature will be. The last one knows exactly.
    offline.import_descriptor(&two_of_three).unwrap();
    let signed_last = |chain: &Chain, fee| {
        let outputs = coins(payee(), &[COIN_VALUE - fee]);
        let ptx = offline.start_policy_spend(chain, &[(any_two, 0)], outputs);
        let mut ptx = ptx.unwrap();
        assert_eq!(offline.sign_partial(chain, &mut ptx), Ok(1));
        a.sign_partial(chain, &mut ptx)?;
        Ok(ptx.finalize().unwrap())
    };
    let required = asked(&chain, &signed_last(&chain, 10_000).unwrap());
    assert!(required < 5_000, "{required}");
    let short = required - 1;
    assert_eq!(refused(signed_last(&chain, short)), (short, required));
    let tx = signed_last(&chain, required).unwrap();
    admitted(&mut chain, &tx);

    // Swept alone, with a fee of its own or the node's.
    let sweep = |chain: &Chain, fee| a.sweep_policy_with_fee(chain, own, payee(), fee);
    let before = file();
    assert_eq!(
        refused(sweep(&chain, Fee::Exactly(2_047))),
        (2_047, 2_048),
        "one one-time signature's share"
    );
    assert_eq!(file(), before, "a refusal used a leaf");
    for (ask, pays) in [
        (Fee::Exactly(2_048), 2_048),
        (Fee::AtLeast(0), 2_048),
        (Fee::AtLeast(10_000), 10_000),
    ] {
        let tx = sweep(&chain, ask).unwrap();
        assert_eq!(fee(&chain, &tx), pays, "{ask:?}");
        admitted(&mut chain, &tx);
    }
    let _ = std::fs::remove_dir_all(&d);
}
