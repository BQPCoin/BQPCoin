//! Default bootstrap peers ("seeds").
//!
//! Every default seed is identity-pinned: an entry is
//! `NODEID@HOST:PORT`, the same form as `--seed`, and the node dials it
//! only if the peer proves that SLH-DSA identity in the handshake. So a
//! seed's DNS name, or a network path to it, can't substitute a peer of
//! its own. For the same reason there are no DNS seeds (a DNS answer
//! carries addresses, not identities).
//!
//! The lists live in [`Params::default_seeds`](crate::params::Params);
//! regtest's is empty, and so is mainnet's until launch nodes exist. A seed
//! given by name is resolved by the node when it needs seeds, and again
//! after `NodeConfig::seed_retry` at the soonest, so DNS that is down at
//! start or addresses that change don't leave it isolated; every address a
//! name resolves to is a candidate, pinned to the seed's identity. A name
//! that can't be looked up keeps the addresses it had, except on a
//! seeds-only node.
//! Seeds are the last resort: anchors from the previous run and the
//! address book are dialled first, and a node that already knows peers
//! waits [`NodeConfig::seed_fallback_delay`](super::node::NodeConfig)
//! before using a seed at all. A seeds-only node
//! ([`NodeConfig::seeds_only`](super::node::NodeConfig)) is the exception:
//! it dials nothing else.

use crate::crypto::Address;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

/// One seed: where to reach it and, for a default seed always, the
/// identity it must prove.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeedSpec {
    pub node_id: Option<Address>,
    /// A DNS name or an IP address, without brackets (`::1`, not `[::1]`).
    pub host: String,
    pub port: u16,
}

impl SeedSpec {
    /// Parse `[NODEID@]HOST:PORT` (an operator's `--seed`). IPv6 goes in
    /// brackets.
    pub fn parse(s: &str) -> Result<SeedSpec, String> {
        let (node_id, hp) = match s.split_once('@') {
            Some((id, hp)) => (
                Some(Address::decode(id).ok_or_else(|| format!("{s:?}: bad node ID"))?),
                hp,
            ),
            None => (None, s),
        };
        let (host, port) = hp
            .rsplit_once(':')
            .ok_or_else(|| format!("{s:?}: missing :PORT"))?;
        let port: u16 = port
            .parse()
            .ok()
            .filter(|p| *p != 0)
            .ok_or_else(|| format!("{s:?}: bad port"))?;
        let host = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) if v6.parse::<std::net::Ipv6Addr>().is_ok() => v6.to_string(),
            Some(_) => return Err(format!("{s:?}: bad IPv6 address")),
            None if !host.is_empty()
                && host
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') =>
            {
                host.to_string()
            }
            None => return Err(format!("{s:?}: bad host")),
        };
        Ok(SeedSpec {
            node_id,
            host,
            port,
        })
    }

    /// Parse a default seed: as [`parse`](Self::parse), but the identity is
    /// required.
    pub fn parse_pinned(s: &str) -> Result<SeedSpec, String> {
        let spec = Self::parse(s)?;
        if spec.node_id.is_none() {
            return Err(format!(
                "{s:?}: a default seed must be pinned (NODEID@HOST:PORT)"
            ));
        }
        Ok(spec)
    }

    /// The address itself, if the host is an IP literal (no DNS needed).
    pub fn literal(&self) -> Option<SocketAddr> {
        self.host
            .parse::<IpAddr>()
            .ok()
            .map(|ip| SocketAddr::new(ip, self.port))
    }

    /// Every address the host resolves to, in the resolver's order,
    /// without repeats. All of them are dial candidates for this seed (a
    /// name may have several, or both IPv6 and IPv4). None if the answer is
    /// that the name has no address; an error if there was no answer.
    pub fn resolve(&self) -> std::io::Result<Vec<SocketAddr>> {
        let found = match (self.host.as_str(), self.port).to_socket_addrs() {
            Ok(found) => found,
            Err(e) if says_no_address(&e) => return Ok(vec![]),
            Err(e) => return Err(e),
        };
        let mut out: Vec<SocketAddr> = vec![];
        for a in found {
            if !out.contains(&a) {
                out.push(a);
            }
        }
        Ok(out)
    }
}

/// Whether a failed lookup is an answer all the same: that the name doesn't
/// exist, or has no address. The other failures (no network, a resolver
/// that fails or stays silent) say nothing about the name. The standard
/// library gives them all one error kind, with the C library's text for
/// what went wrong, so this goes by that text.
#[cfg(target_os = "linux")]
fn says_no_address(e: &std::io::Error) -> bool {
    let e = e.to_string();
    [libc::EAI_NONAME, libc::EAI_NODATA]
        .into_iter()
        .any(|code| {
            // SAFETY: `gai_strerror` takes any code and returns a static,
            // NUL-terminated string.
            let text = unsafe { std::ffi::CStr::from_ptr(libc::gai_strerror(code)) };
            e.ends_with(&*text.to_string_lossy())
        })
}

/// Elsewhere a failed lookup is never taken for an answer.
#[cfg(not(target_os = "linux"))]
fn says_no_address(_: &std::io::Error) -> bool {
    false
}

/// Parse a network's default seed list. A bad entry is a bug in the
/// parameters, so it is an error, not skipped.
pub fn parse_all(list: &[&str]) -> Result<Vec<SeedSpec>, String> {
    list.iter().map(|s| SeedSpec::parse_pinned(s)).collect()
}

/// The seeds a node uses: the operator's `--seed` entries if any (they
/// replace the defaults), otherwise the network's defaults unless
/// `--no-default-seeds`.
pub fn choose(
    defaults: &[&str],
    given: &[String],
    use_defaults: bool,
) -> Result<Vec<SeedSpec>, String> {
    if !given.is_empty() {
        given.iter().map(|s| SeedSpec::parse(s)).collect()
    } else if use_defaults {
        parse_all(defaults)
    } else {
        Ok(vec![])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{KeyPair, SigScheme};
    use crate::params::Params;

    fn id() -> Address {
        KeyPair::from_seed(SigScheme::SlhDsaShake128f, b"seed").address()
    }

    #[test]
    fn every_networks_default_seeds_are_pinned_parse_and_differ() {
        for p in [Params::mainnet(), Params::testnet()] {
            let specs = parse_all(p.default_seeds).unwrap();
            // One node listed twice, or two at one address, is one seed
            // fewer than the list seems to have.
            for (i, a) in specs.iter().enumerate() {
                for b in &specs[..i] {
                    let same_place = a.port == b.port && a.host.eq_ignore_ascii_case(&b.host);
                    assert!(
                        a.node_id != b.node_id && !same_place,
                        "{}: {a:?} and {b:?}",
                        p.network
                    );
                }
            }
        }
        // Local test networks never dial out on their own.
        for p in [Params::testnet_rehearsal(), Params::regtest()] {
            assert!(p.default_seeds.is_empty(), "{}", p.network);
        }
    }

    #[test]
    fn seed_entries_parse_strictly() {
        let id = id();
        let ok = |s: &str| SeedSpec::parse_pinned(&format!("{}@{s}", id.encode())).unwrap();
        assert_eq!(ok("seed-1.example.org:9333").host, "seed-1.example.org");
        assert_eq!(ok("203.0.113.7:9333").port, 9333);
        // IPv6 is stored bare, as resolvers want it.
        let v6 = ok("[2001:db8::1]:9333");
        assert_eq!(v6.host, "2001:db8::1");
        assert_eq!(v6.literal(), Some("[2001:db8::1]:9333".parse().unwrap()));
        assert_eq!(ok("seed.example.org:9333").literal(), None);
        for bad in [
            format!("{}x@seed.example.org:9333", id.encode()),
            format!("{}@seed.example.org", id.encode()),
            format!("{}@seed.example.org:0", id.encode()),
            format!("{}@seed.example.org:65536", id.encode()),
            format!("{}@:9333", id.encode()),
            format!("{}@2001:db8::1:9333", id.encode()), // v6 without brackets
            format!("{}@[not-v6]:9333", id.encode()),
            format!("{}@seed/x:9333", id.encode()),
        ] {
            assert!(SeedSpec::parse(&bad).is_err(), "{bad} accepted");
        }
        // An operator's --seed may be unpinned; a default seed may not.
        assert_eq!(
            SeedSpec::parse("seed.example.org:9333").unwrap().node_id,
            None
        );
        assert!(SeedSpec::parse_pinned("seed.example.org:9333").is_err());
        assert!(parse_all(&["seed.example.org:9333"]).is_err());
    }

    /// Bracketed IPv6 resolves (the brackets aren't passed to the resolver).
    #[test]
    fn ipv6_seeds_resolve() {
        let s = SeedSpec::parse(&format!("{}@[::1]:9333", id().encode())).unwrap();
        assert_eq!(s.resolve().unwrap(), vec!["[::1]:9333".parse().unwrap()]);
        // No such name: an answer without addresses, or no answer at all
        // where this machine has no DNS.
        let none = SeedSpec::parse("nonexistent.invalid:9333").unwrap();
        assert!(none.resolve().map_or(true, |found| found.is_empty()));
    }

    /// "There is no such name" is an answer, unlike a lookup that got none
    /// (glibc's texts, as the standard library reports them).
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn no_such_name_is_an_answer_and_an_outage_is_not() {
        let says_none = |text: &str| {
            says_no_address(&std::io::Error::other(format!(
                "failed to lookup address information: {text}"
            )))
        };
        assert!(says_none("Name or service not known"));
        assert!(says_none("No address associated with hostname"));
        assert!(!says_none("Temporary failure in name resolution"));
        assert!(!says_none("Non-recoverable failure in name resolution"));
        assert!(!says_no_address(&std::io::Error::other("anything else")));
    }

    /// `--seed` replaces the defaults rather than adding to them, and
    /// `--no-default-seeds` leaves none.
    #[test]
    fn given_seeds_replace_the_defaults() {
        let d = format!("{}@seed.example.org:9333", id().encode());
        let defaults = [d.as_str()];
        let given = vec!["127.0.0.1:9333".to_string()];
        let host = |v: Vec<SeedSpec>| v.into_iter().map(|s| s.host).collect::<Vec<_>>();
        assert_eq!(
            host(choose(&defaults, &[], true).unwrap()),
            ["seed.example.org"]
        );
        assert_eq!(
            host(choose(&defaults, &given, true).unwrap()),
            ["127.0.0.1"]
        );
        assert_eq!(
            host(choose(&defaults, &given, false).unwrap()),
            ["127.0.0.1"]
        );
        assert!(choose(&defaults, &[], false).unwrap().is_empty());
        // A bad default is an error, not skipped.
        assert!(choose(&["seed.example.org:9333"], &[], true).is_err());
    }
}
