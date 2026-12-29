//! The node's own miner, apart from the search itself (`net::node`): whether
//! it waits because the node is cut off, and what it has done so far.
//!
//! **Cut off** ([`Isolation`], `--pause-mining-if-isolated`). What a node
//! mines while it has no peers is lost if the others mined more meanwhile. So
//! after a set time without a peer the miner waits, until one is back and the
//! node has caught up. Only the absence of peers counts. Peers that send no
//! blocks don't: on a network with one miner, that is how things are.
//!
//! This is separate from the operator's own pause (`setmining`): either one
//! stops the miner, and neither changes the other.
//!
//! **Counting** ([`Meter`]). For the operator, over the local RPC
//! (`getmininginfo`). No peer is told any of it.

use crate::tx::Amount;
use std::time::{Duration, Instant};

/// How far the node is with one peer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum PeerSync {
    /// Its `Version` hasn't arrived: not a peer yet, as far as mining goes.
    #[default]
    Connecting,
    /// Asked for headers, and hasn't answered.
    Asked,
    /// It has more for us, or may well have: blocks with more work than our
    /// chain, still to come from it or from another peer; headers of such
    /// blocks, being checked; or, once it has sent blocks or a full page of
    /// headers, whatever comes after them.
    Fetching,
    /// It has nothing more for us.
    Done,
}

/// What one look at the node's peers shows.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PeersNow {
    /// Peers whose `Version` has arrived: those there are, and all there
    /// have been since the node started.
    pub established: usize,
    pub ever: u64,
    /// One of them is [`PeerSync::Done`], and no peer has sent a block since
    /// it was asked. That it had nothing more then says nothing about the
    /// chain such a block is on.
    pub done: bool,
    /// One of them is [`PeerSync::Fetching`].
    pub fetching: bool,
}

/// What a look ([`Isolation::look`]) changed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Change {
    /// No peers for the whole limit: the miner waits.
    CutOff,
    /// A peer is back, and the node has caught up.
    CaughtUp,
    /// A peer is back, but nothing new has come for the whole limit.
    GaveUpWaiting,
}

/// Whether the node's own miner waits because the node has no peers.
///
/// It only sees what [`Self::look`] is shown, so whoever mines looks often:
/// before every evaluation, and while it waits.
pub(crate) struct Isolation {
    /// `None`: it never waits.
    limit: Option<Duration>,
    /// When there last was a peer; before the first, when the miner started.
    last_peer: Instant,
    ever: u64,
    waiting: bool,
    /// While waiting with a peer: when something last came, and how much
    /// had come by then.
    news: Option<(Instant, u64)>,
}

impl Isolation {
    pub fn new(limit: Option<Duration>, now: Instant) -> Self {
        Isolation {
            limit,
            last_peer: now,
            ever: 0,
            waiting: false,
            news: None,
        }
    }

    pub fn enabled(&self) -> bool {
        self.limit.is_some()
    }

    /// Whether the miner is to wait, as of the last look.
    pub fn waiting(&self) -> bool {
        self.waiting
    }

    /// Look at the peers there are at `now`. `news` grows with every header
    /// checked and every block taken from a peer.
    ///
    /// The miner goes on once one peer has nothing more for us and none is
    /// still giving us something ([`PeerSync::Fetching`]). A peer that never
    /// answers, or that announces a block and never sends it, would hold
    /// that up for ever, so it is only waited for while something new keeps
    /// coming.
    pub fn look(&mut self, now: Instant, peers: PeersNow, news: u64) -> Option<Change> {
        let limit = self.limit?;
        // One may have come and gone since the last look.
        if peers.established > 0 || peers.ever != self.ever {
            self.ever = peers.ever;
            self.last_peer = now;
        }
        if peers.established == 0 {
            self.news = None;
            if self.waiting || now.duration_since(self.last_peer) < limit {
                return None;
            }
            self.waiting = true;
            return Some(Change::CutOff);
        }
        if !self.waiting {
            return None;
        }
        let since = match self.news {
            Some((since, n)) if n == news => since,
            _ => {
                self.news = Some((now, news));
                now
            }
        };
        let change = if peers.done && !peers.fetching {
            Change::CaughtUp
        } else if now.duration_since(since) >= limit {
            Change::GaveUpWaiting
        } else {
            return None;
        };
        self.waiting = false;
        self.news = None;
        Some(change)
    }
}

/// What the node's own miner has done since it started
/// ([`Node::mining_stats`](super::node::Node::mining_stats)). Blocks mined by
/// a direct call (`mine_block`, `generatetoaddress`) aren't in it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MiningStats {
    /// PoW evaluations finished.
    pub evaluations: u64,
    /// Time spent mining: searching, choosing blocks' transactions and
    /// submitting blocks. Not the time it was paused, waited because the
    /// node was cut off, or let pass between blocks (`--mine-every`).
    pub active: Duration,
    /// Time it waited because the node was cut off. Time the operator had
    /// paused it anyway isn't counted.
    pub isolated: Duration,
    /// Block templates built: at the start, at each new tip, and every
    /// [`TEMPLATE_REFRESH`](super::node::TEMPLATE_REFRESH).
    pub templates: u64,
    /// Those given up, or won too late, because the tip had moved.
    pub abandoned: u64,
    /// Headers found that meet their target, and how many of those blocks
    /// became the tip.
    pub found: u64,
    pub accepted: u64,
    /// What the accepted blocks' transactions pay and take up, without the
    /// coinbase. Not corrected if a reorganisation drops a block later.
    pub fees: Amount,
    pub bytes: u64,
    pub signatures: u64,
}

/// What the miner is doing, for [`MiningStats`]' times.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Doing {
    /// Paused by the operator, or between blocks.
    Nothing,
    Mining,
    CutOff,
}

/// Counts what the miner does, and for how long.
pub(crate) struct Meter {
    pub stats: MiningStats,
    doing: Doing,
    since: Instant,
}

impl Meter {
    pub fn new(now: Instant) -> Self {
        Meter {
            stats: MiningStats::default(),
            doing: Doing::Nothing,
            since: now,
        }
    }

    /// The miner does `doing` from `now` on.
    pub fn switch(&mut self, doing: Doing, now: Instant) {
        self.stats = self.read(now);
        self.doing = doing;
        self.since = now;
    }

    /// The counts, with the times as of `now`.
    pub fn read(&self, now: Instant) -> MiningStats {
        let mut s = self.stats;
        let spent = now.duration_since(self.since);
        match self.doing {
            Doing::Nothing => {}
            Doing::Mining => s.active += spent,
            Doing::CutOff => s.isolated += spent,
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: u64 = 600;

    /// An [`Isolation`] and a clock in seconds.
    struct Clock {
        start: Instant,
        isolation: Isolation,
        ever: u64,
    }

    impl Clock {
        fn new(limit: Option<u64>) -> Self {
            let start = Instant::now();
            Clock {
                start,
                isolation: Isolation::new(limit.map(Duration::from_secs), start),
                ever: 0,
            }
        }

        /// Look at `at` seconds, with these peers; a new one adds to `ever`.
        fn look(&mut self, at: u64, peers: &[PeerSync], news: u64) -> Option<Change> {
            let has = |s| peers.contains(&s);
            let peers = PeersNow {
                established: peers.iter().filter(|s| **s != PeerSync::Connecting).count(),
                ever: self.ever,
                done: has(PeerSync::Done),
                fetching: has(PeerSync::Fetching),
            };
            let now = self.start + Duration::from_secs(at);
            self.isolation.look(now, peers, news)
        }

        /// Cut off at `LIMIT`, having had no peer at all.
        fn cut_off() -> Self {
            let mut c = Clock::new(Some(LIMIT));
            assert_eq!(c.look(LIMIT, &[], 0), Some(Change::CutOff));
            assert!(c.isolation.waiting());
            c
        }
    }

    use PeerSync::*;

    #[test]
    fn it_waits_only_if_asked_to() {
        let mut c = Clock::new(None);
        assert!(!c.isolation.enabled());
        assert_eq!(c.look(1_000_000, &[], 0), None);
        assert!(!c.isolation.waiting());
    }

    /// Without a peer for the whole limit, from the start or from when the
    /// last one left, and once. A connection whose `Version` hasn't come
    /// isn't a peer.
    #[test]
    fn it_waits_after_the_whole_limit_without_peers() {
        let mut c = Clock::new(Some(LIMIT));
        assert_eq!(c.look(LIMIT - 1, &[Connecting], 0), None);
        assert_eq!(c.look(LIMIT, &[Connecting], 0), Some(Change::CutOff));
        assert_eq!(c.look(LIMIT + 1, &[], 0), None);
        assert!(c.isolation.waiting());

        let mut c = Clock::new(Some(LIMIT));
        assert_eq!(c.look(5_000, &[Done], 0), None);
        assert_eq!(c.look(5_000 + LIMIT - 1, &[], 0), None);
        assert_eq!(c.look(5_000 + LIMIT, &[], 0), Some(Change::CutOff));
    }

    /// The clock starts again with every peer, also one that came and went
    /// between two looks.
    #[test]
    fn a_brief_drop_does_not_stop_it() {
        let mut c = Clock::new(Some(LIMIT));
        for at in (500..5_000).step_by(500) {
            assert_eq!(c.look(at - 1, &[], 0), None);
            assert_eq!(c.look(at, &[Done], 0), None);
        }
        assert_eq!(c.look(5_000, &[], 0), None);
        c.ever += 1;
        assert_eq!(c.look(5_099, &[], 0), None);
        assert_eq!(c.look(5_098 + LIMIT, &[], 0), None);
        assert_eq!(c.look(5_099 + LIMIT, &[], 0), Some(Change::CutOff));
    }

    /// No block for as long as anyone cares to wait, from peers that are
    /// there: it goes on, whatever they are doing.
    #[test]
    fn silent_peers_do_not_stop_it() {
        for peer in [Asked, Fetching, Done] {
            let mut c = Clock::new(Some(LIMIT));
            for at in (0..100 * LIMIT).step_by(300) {
                assert_eq!(c.look(at, &[peer], 0), None);
            }
            assert!(!c.isolation.waiting());
        }
    }

    /// It goes on once a peer has nothing more for us, unless another has
    /// blocks still to come.
    #[test]
    fn it_goes_on_once_caught_up() {
        let mut c = Clock::cut_off();
        assert_eq!(c.look(700, &[Asked], 0), None);
        assert_eq!(c.look(701, &[Fetching], 0), None);
        assert_eq!(c.look(702, &[Fetching, Done], 0), None);
        assert_eq!(c.look(703, &[Asked, Fetching], 0), None);
        assert!(c.isolation.waiting());
        assert_eq!(c.look(704, &[Asked, Done], 0), Some(Change::CaughtUp));
        assert!(!c.isolation.waiting());
        // And it can be cut off again.
        assert_eq!(c.look(704 + LIMIT - 1, &[], 0), None);
        assert_eq!(c.look(704 + LIMIT, &[], 0), Some(Change::CutOff));
    }

    /// A peer that leaves before we have caught up changes nothing.
    #[test]
    fn it_still_waits_if_the_peer_leaves_again() {
        let mut c = Clock::cut_off();
        for at in (700..10_000).step_by(100) {
            assert_eq!(c.look(at, &[Asked], 0), None);
            assert_eq!(c.look(at + 50, &[], 0), None);
        }
        assert!(c.isolation.waiting());
    }

    /// A long catch-up is waited for as long as something keeps coming. A
    /// peer that says nothing, or never sends the block it announced, is
    /// waited for no longer than the limit.
    #[test]
    fn no_peer_can_hold_it_up_for_ever() {
        for peer in [Asked, Fetching] {
            let mut c = Clock::cut_off();
            let mut at = 1_000;
            for news in 1..20 {
                assert_eq!(c.look(at, &[peer], news), None);
                at += LIMIT - 1;
                assert_eq!(c.look(at, &[peer], news), None);
            }
            // The last thing to come is what counts, not the last look.
            at += 1;
            assert_eq!(c.look(at, &[peer], 19), Some(Change::GaveUpWaiting));
            assert!(!c.isolation.waiting());
            assert_eq!(c.look(at + 1, &[peer], 19), None);
        }
    }

    #[test]
    fn the_meter_adds_up_what_is_done_when() {
        let start = Instant::now();
        let at = |s| start + Duration::from_secs(s);
        let secs = Duration::from_secs;
        let mut m = Meter::new(start);
        assert_eq!(m.read(at(5)), MiningStats::default());
        m.switch(Doing::Mining, at(10));
        m.stats.evaluations += 3;
        let s = m.read(at(14));
        assert_eq!((s.active, s.isolated, s.evaluations), (secs(4), secs(0), 3));
        // Reading changes nothing, and switching to the same goes on.
        m.switch(Doing::Mining, at(15));
        m.switch(Doing::CutOff, at(20));
        m.switch(Doing::Nothing, at(50));
        m.switch(Doing::Mining, at(90));
        let s = m.read(at(91));
        assert_eq!((s.active, s.isolated), (secs(11), secs(30)));
    }
}
