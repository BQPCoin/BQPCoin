//! Inbound handshake slots: who may be mid-handshake with us, for how long.
//!
//! A connecting peer costs us a thread and a socket from the moment it is
//! accepted, before it has proved anything. Three rules keep peers that
//! stall there from locking honest ones out:
//!
//! * **Deadlines are totals.** A socket timeout restarts at every byte, so
//!   a peer trickling bytes would never reach it. [`DeadlineStream`] gives
//!   each read and write only what is left of one deadline.
//! * **A full table makes room.** It evicts from the most crowded network
//!   group, and in it from the most crowded host, so a flood from a few
//!   places displaces itself. See [`choose_victim`].
//! * **No peer holds a signing permit while we wait for it.** The expensive
//!   step, our own signature, is limited separately, and only while it is
//!   being computed.

use super::addrman::{canonical_ip, netgroup};
use super::handshake::{HandshakeError, ResponderStages};
use std::cell::Cell;
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// A TCP stream whose reads and writes all share one deadline, which its
/// owner may move. Once it has passed, they fail with `TimedOut`.
///
/// It sets the socket's timeouts as it goes: whoever uses the stream
/// afterwards must set its own.
pub(crate) struct DeadlineStream<'a> {
    stream: &'a TcpStream,
    deadline: &'a Cell<Instant>,
}

impl<'a> DeadlineStream<'a> {
    pub(crate) fn new(stream: &'a TcpStream, deadline: &'a Cell<Instant>) -> Self {
        DeadlineStream { stream, deadline }
    }

    fn left(&self) -> io::Result<Option<Duration>> {
        let left = self
            .deadline
            .get()
            .saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "handshake deadline passed",
            ));
        }
        // The socket's clock is coarser than ours: never round down to a
        // zero timeout, which would be refused.
        Ok(Some(left.max(Duration::from_millis(1))))
    }
}

impl Read for DeadlineStream<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.stream.set_read_timeout(self.left()?)?;
        self.stream.read(buf)
    }
}

impl Write for DeadlineStream<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.set_write_timeout(self.left()?)?;
        self.stream.write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

/// One host for crowding purposes: an IPv4 address, or an IPv6 /64 (one
/// machine commonly has a whole /64 to connect from).
fn host_key(ip: &IpAddr) -> Vec<u8> {
    match canonical_ip(*ip) {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => v6.octets()[..8].to_vec(),
    }
}

struct Entry {
    group: Vec<u8>,
    host: Vec<u8>,
    /// Solved our puzzle.
    admitted: bool,
    /// To wake its thread when it is evicted.
    stream: TcpStream,
}

#[derive(Default)]
struct Table {
    /// By ID; IDs increase, so a lower one connected earlier.
    entries: HashMap<u64, Entry>,
    next_id: u64,
    /// Signatures being computed. Not a property of the entries: evicting a
    /// peer doesn't interrupt the computation, which holds its permit until
    /// it ends.
    signing: usize,
}

impl Table {
    /// Close and forget handshake `id`. Its thread notices at its next step.
    fn evict(&mut self, id: u64) {
        if let Some(e) = self.entries.remove(&id) {
            let _ = e.stream.shutdown(Shutdown::Both);
        }
    }
}

/// Which handshake gives up its slot to `newcomer` (already in `entries`).
///
/// The one from the most crowded network group; within it, the most crowded
/// host; then one that hasn't solved the puzzle before one that has; then
/// the oldest. `None`, refusing the newcomer, if that is an admitted peer
/// alone in its group: a connection that has proved nothing yet can't
/// displace work already paid for, unless the place it came from is crowded.
fn choose_victim(entries: &HashMap<u64, Entry>, newcomer: u64) -> Option<u64> {
    let mut groups: HashMap<&[u8], usize> = HashMap::new();
    let mut hosts: HashMap<&[u8], usize> = HashMap::new();
    for e in entries.values() {
        *groups.entry(&e.group).or_default() += 1;
        *hosts.entry(&e.host).or_default() += 1;
    }
    let (id, e) = entries
        .iter()
        .filter(|(id, _)| **id != newcomer)
        .max_by_key(|(id, e)| {
            (
                groups[e.group.as_slice()],
                hosts[e.host.as_slice()],
                !e.admitted,
                std::cmp::Reverse(**id),
            )
        })?;
    (!e.admitted || groups[e.group.as_slice()] > 1).then_some(*id)
}

/// The inbound handshakes in progress.
pub(crate) struct InboundSlots {
    table: Mutex<Table>,
    /// A signing permit was freed, or a handshake evicted.
    changed: Condvar,
    max: usize,
    max_signing: usize,
    /// Called with a slot's ID as it is about to be finished.
    #[cfg(test)]
    finish_hook: Mutex<Option<FinishHook>>,
}

#[cfg(test)]
type FinishHook = Box<dyn Fn(&InboundSlots, u64) + Send>;

impl InboundSlots {
    /// At most `max` handshakes at once, `max_signing` of them computing
    /// our signature.
    pub(crate) fn new(max: usize, max_signing: usize) -> Arc<Self> {
        Arc::new(InboundSlots {
            table: Mutex::default(),
            changed: Condvar::new(),
            max: max.max(1),
            max_signing: max_signing.max(1),
            #[cfg(test)]
            finish_hook: Mutex::default(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Take a slot for a connection from `ip`, evicting another if they are
    /// all taken. `None` if it is refused.
    ///
    /// The peer has `first` to send its first message, puzzle solved, and
    /// `total` for everything.
    pub(crate) fn enter(
        self: &Arc<Self>,
        ip: &IpAddr,
        stream: &TcpStream,
        first: Duration,
        total: Duration,
    ) -> io::Result<Option<Slot>> {
        let entry = Entry {
            group: netgroup(ip),
            host: host_key(ip),
            admitted: false,
            stream: stream.try_clone()?,
        };
        let mut t = self.lock();
        let id = t.next_id;
        t.next_id += 1;
        t.entries.insert(id, entry);
        if t.entries.len() > self.max {
            let Some(victim) = choose_victim(&t.entries, id) else {
                t.entries.remove(&id);
                return Ok(None);
            };
            t.evict(victim);
            self.changed.notify_all();
        }
        drop(t);
        let now = Instant::now();
        Ok(Some(Slot {
            slots: self.clone(),
            id,
            deadline: Cell::new(now + first.min(total)),
            end: now + total,
            signing: Cell::new(false),
        }))
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().entries.len()
    }

    #[cfg(test)]
    pub(crate) fn evict(&self, id: u64) {
        self.lock().evict(id);
        self.changed.notify_all();
    }

    #[cfg(test)]
    pub(crate) fn on_finish(&self, f: impl Fn(&InboundSlots, u64) + Send + 'static) {
        *self.finish_hook.lock().unwrap() = Some(Box::new(f));
    }
}

/// One inbound handshake's slot, given up when dropped (a panicking
/// handshake's included).
pub(crate) struct Slot {
    slots: Arc<InboundSlots>,
    id: u64,
    deadline: Cell<Instant>,
    end: Instant,
    /// This handshake holds a signing permit.
    signing: Cell<bool>,
}

impl Slot {
    /// The deadline in force, for the handshake's [`DeadlineStream`].
    pub(crate) fn deadline(&self) -> &Cell<Instant> {
        &self.deadline
    }

    /// The handshake is complete: give up the slot. False if it had already
    /// been evicted, and its stream closed. After true, it can't be.
    pub(crate) fn finish(self) -> bool {
        #[cfg(test)]
        if let Some(f) = &*self.slots.finish_hook.lock().unwrap() {
            f(&self.slots, self.id);
        }
        self.slots.lock().entries.remove(&self.id).is_some()
    }
}

impl ResponderStages for Slot {
    fn admitted(&self) -> Result<(), HandshakeError> {
        match self.slots.lock().entries.get_mut(&self.id) {
            Some(e) => e.admitted = true,
            None => return Err(HandshakeError::Busy),
        }
        self.deadline.set(self.end);
        Ok(())
    }

    fn begin_signing(&self) -> Result<(), HandshakeError> {
        let mut t = self.slots.lock();
        loop {
            if !t.entries.contains_key(&self.id) {
                return Err(HandshakeError::Busy); // evicted
            }
            // Before looking for a permit: past the deadline, the signature
            // could no longer be sent.
            let left = self.end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(HandshakeError::Busy);
            }
            if t.signing < self.slots.max_signing {
                t.signing += 1;
                self.signing.set(true);
                return Ok(());
            }
            t = self
                .slots
                .changed
                .wait_timeout(t, left)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }

    fn end_signing(&self) {
        if self.signing.replace(false) {
            self.slots.lock().signing -= 1;
            self.slots.changed.notify_all();
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.end_signing(); // if it panicked while signing
        self.slots.lock().entries.remove(&self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    const LONG: Duration = Duration::from_secs(60);

    fn socket() -> (TcpStream, TcpStream) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let far = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        (l.accept().unwrap().0, far)
    }

    fn enter(s: &Arc<InboundSlots>, ip: &str, near: &TcpStream) -> Option<Slot> {
        s.enter(&ip.parse().unwrap(), near, LONG, LONG).unwrap()
    }

    fn holds(s: &Slot) -> bool {
        s.slots.lock().entries.contains_key(&s.id)
    }

    /// A flood from one group, its puzzles solved, displaces only itself:
    /// a lone peer keeps its slot, and so does one that shares the flood's
    /// network group but not its host.
    #[test]
    fn a_flood_displaces_itself() {
        let (near, _far) = socket();
        let slots = InboundSlots::new(8, 8);
        let lone = enter(&slots, "9.9.0.1", &near).unwrap();
        let neighbour = enter(&slots, "8.8.7.7", &near).unwrap();
        let mut flood = vec![];
        for _ in 0..50 {
            let s = enter(&slots, "8.8.1.1", &near).unwrap();
            let _ = s.admitted();
            flood.push(s);
            assert!(slots.len() <= 8);
        }
        assert!(holds(&lone) && holds(&neighbour));
        assert_eq!(flood.iter().filter(|s| holds(s)).count(), 6);
        // An honest newcomer still gets in, at the flood's expense.
        let late = enter(&slots, "7.7.0.1", &near).unwrap();
        assert!(holds(&late) && holds(&lone) && holds(&neighbour));
        assert_eq!(flood.iter().filter(|s| holds(s)).count(), 5);
        // An evicted handshake can't go on.
        assert!(matches!(flood[0].admitted(), Err(HandshakeError::Busy)));
        assert!(matches!(
            flood[0].begin_signing(),
            Err(HandshakeError::Busy)
        ));
    }

    /// With every group equally crowded, the oldest peer that hasn't solved
    /// the puzzle goes; once all have, a newcomer is refused.
    #[test]
    fn solved_puzzles_outrank_unsolved_ones() {
        let (near, _far) = socket();
        let slots = InboundSlots::new(3, 3);
        let a = enter(&slots, "1.1.0.1", &near).unwrap();
        a.admitted().unwrap();
        let b = enter(&slots, "2.2.0.1", &near).unwrap();
        let c = enter(&slots, "3.3.0.1", &near).unwrap();
        let d = enter(&slots, "4.4.0.1", &near).unwrap();
        assert!(holds(&a) && !holds(&b) && holds(&c) && holds(&d));
        c.admitted().unwrap();
        d.admitted().unwrap();
        assert!(enter(&slots, "5.5.0.1", &near).is_none());
        assert_eq!(slots.len(), 3);
        drop(a);
        assert!(enter(&slots, "5.5.0.1", &near).is_some());
    }

    /// An IPv6 /64 counts as one host, a mapped IPv4 address as itself.
    #[test]
    fn hosts_are_canonical() {
        let h = |s: &str| host_key(&s.parse().unwrap());
        assert_eq!(h("2001:4860:1:2::1"), h("2001:4860:1:2:ffff::9"));
        assert_ne!(h("2001:4860:1:2::1"), h("2001:4860:1:3::1"));
        assert_eq!(h("::ffff:8.8.4.4"), h("8.8.4.4"));
        assert_ne!(h("8.8.4.4"), h("8.8.4.5"));
    }

    /// Signing permits are waited for, and come back when a signature is
    /// done or its slot is dropped; eviction wakes a waiter.
    #[test]
    fn signing_permits_are_bounded_and_returned() {
        let (near, _far) = socket();
        let slots = InboundSlots::new(8, 1);
        let wait = |s: Slot| {
            let h = thread::spawn(move || s.begin_signing().map(|()| s));
            thread::sleep(Duration::from_millis(50));
            assert!(!h.is_finished(), "signing without a permit");
            h
        };
        let a = enter(&slots, "1.1.0.1", &near).unwrap();
        a.begin_signing().unwrap();
        // No permit by the deadline.
        let short = Duration::from_millis(50);
        let late = slots
            .enter(&"2.2.0.1".parse().unwrap(), &near, short, short)
            .unwrap()
            .unwrap();
        assert!(matches!(late.begin_signing(), Err(HandshakeError::Busy)));
        // Returned by finishing the signature.
        let b = wait(enter(&slots, "3.3.0.1", &near).unwrap());
        a.end_signing();
        let b = b.join().unwrap().unwrap();
        // Returned by dropping the slot mid-signature.
        let c = wait(enter(&slots, "4.4.0.1", &near).unwrap());
        drop(b);
        let _c = c.join().unwrap().unwrap();
        // Evicted while waiting.
        let d = enter(&slots, "5.5.0.1", &near).unwrap();
        let id = d.id;
        let d = wait(d);
        slots.evict(id);
        assert!(matches!(d.join().unwrap(), Err(HandshakeError::Busy)));
    }

    /// Evicting a signer doesn't free its permit, since the computation goes
    /// on; the end of the computation does, once.
    #[test]
    fn an_evicted_signer_keeps_its_permit_until_done() {
        let (near, _far) = socket();
        let slots = InboundSlots::new(1, 1);
        let a = enter(&slots, "1.1.0.1", &near).unwrap();
        let (signing, started) = std::sync::mpsc::channel();
        let (finish, finished) = std::sync::mpsc::channel::<()>();
        let a = thread::spawn(move || {
            a.begin_signing().unwrap();
            signing.send(()).unwrap();
            finished.recv().unwrap(); // computing
            a.end_signing();
            a
        });
        started.recv().unwrap();
        let b = enter(&slots, "2.2.0.1", &near).unwrap(); // evicts a
        assert_eq!(slots.len(), 1);
        let b = thread::spawn(move || b.begin_signing().map(|()| b));
        thread::sleep(Duration::from_millis(50));
        assert!(!b.is_finished(), "two signatures at once");
        finish.send(()).unwrap();
        let a = a.join().unwrap();
        let b = b.join().unwrap().unwrap();
        assert_eq!(slots.lock().signing, 1);
        // Dropping the old slot doesn't release b's permit.
        drop(a);
        assert_eq!(slots.lock().signing, 1);
        drop(b);
        assert_eq!(slots.lock().signing, 0);
    }

    /// A handshake past its deadline doesn't start signing, even with a
    /// permit free.
    #[test]
    fn no_signature_is_started_past_the_deadline() {
        let (near, _far) = socket();
        let slots = InboundSlots::new(1, 1);
        let ip = "1.1.0.1".parse().unwrap();
        let s = slots
            .enter(&ip, &near, Duration::ZERO, Duration::ZERO)
            .unwrap()
            .unwrap();
        assert!(matches!(s.begin_signing(), Err(HandshakeError::Busy)));
        assert_eq!(slots.lock().signing, 0);
    }

    /// `finish` tells whether the slot was still held.
    #[test]
    fn finishing_an_evicted_handshake_fails() {
        let (near, _far) = socket();
        let slots = InboundSlots::new(1, 1);
        let a = enter(&slots, "1.1.0.1", &near).unwrap();
        let b = enter(&slots, "2.2.0.1", &near).unwrap();
        assert!(!a.finish());
        assert!(b.finish());
        assert_eq!(slots.len(), 0);
    }

    /// A peer sending a byte at a time gets the deadline, not a fresh
    /// timeout per byte.
    #[test]
    fn trickled_bytes_dont_extend_the_deadline() {
        let (near, mut far) = socket();
        let h = thread::spawn(move || {
            while far.write_all(&[0]).is_ok() {
                thread::sleep(Duration::from_millis(20));
            }
        });
        let deadline = Cell::new(Instant::now() + Duration::from_millis(300));
        let t = Instant::now();
        let mut buf = [0u8; 10_000];
        let e = DeadlineStream::new(&near, &deadline)
            .read_exact(&mut buf)
            .unwrap_err();
        assert!(matches!(
            e.kind(),
            io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
        ));
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        drop(near);
        h.join().unwrap();
    }
}
