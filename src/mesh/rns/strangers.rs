//! Whose link request is answered.
//!
//! leviculum asks this before it makes any key for a link
//! (`set_link_admission`). All that is known then is where the request came
//! in: the address at the other end of the connection, the interface, and the
//! hops its sender claims. Who it is comes with the handshake, and the limits
//! by proven key are in [`crate::mesh::admit`], which start once a link is up.
//!
//! # The rule
//!
//! - A **source** is an IPv4 address or an IPv6 /64: one IPv6 subscriber has
//!   a whole /64 to pick addresses from. An IPv4 address written as IPv6 is
//!   its IPv4 address.
//! - A request with **no address** (radio, UDP, the local network's
//!   `AutoInterface`, I2P) counts for the interface it came in on. So does
//!   one from a **loopback** address: that is a program on this machine, or a
//!   proxy here with every one of its clients behind it, and it says nothing
//!   of where the request began. Each of its connections is an interface of
//!   its own.
//! - A request over a connection that **this node dialled** counts for that
//!   connection too, whatever its address: at its other end is a node that
//!   this one was told to go to, and if that is a relay, everybody behind it.
//!   So what a relay passes on does not share one address's budget where the
//!   node chose the relay itself. A connection that came to a server of this
//!   node counts by its address, as before.
//! - A source has [`RequestLimits::per_source`] requests answered in a
//!   window, an interface [`RequestLimits::per_interface`]. What is over is
//!   not answered: no key is made and nothing is sent. The peer hears
//!   nothing, runs into its own time-out and asks again.
//! - `hops` is not looked at. It is what the sender says, and a neighbour can
//!   claim that its request has come a long way.
//! - A relay that connected to this node has its address as the source of
//!   what it passes on, and so has a proxy on another machine of what comes
//!   through it. An office behind one address is one source too. So the
//!   budget is a rate, and not a count of who is connected; a node that most
//!   of its peers reach through a relay that dials in sets it higher.
//! - The table is bounded. When it is full inside one window it is emptied
//!   and begins again: a flood of addresses can't keep a newcomer out, and is
//!   then held by what comes after (the raw links and the node's handshake
//!   window of [`crate::mesh::admit`]).
//!
//! # What is leviculum's
//!
//! Limits for what each neighbour sends, blocking an address or an identity
//! for a time, and vouching for a neighbour are leviculum's own
//! (`set_peer_limits`, `block_address`, `block_identity`, `vouch_for_link`).
//! Nothing of those is built here: this rule knows no names, keeps no list,
//! and remembers nothing beyond one window.
//!
//! # How it runs
//!
//! On leviculum's event loop, in the middle of a packet, with its core lock
//! held. It reads the request and a table that it alone owns. It never calls
//! the node, takes no lock and never waits; its counters are atomics.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

/// How many link requests are answered. `0` for a number is no limit.
///
/// Behind a proxy on another machine every peer comes from the proxy's
/// address and is one source: set `per_source` to `0` there and limit the
/// clients in the proxy, as for the server's connections. A proxy on this
/// machine needs nothing: loopback counts by connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestLimits {
    /// The length of a window, in milliseconds.
    pub window_ms: u64,
    /// Requests answered for one source in a window. A quarter of the
    /// handshakes the node admits in the same time
    /// ([`crate::mesh::admit::AdmitConfig::node_per_window`]), so one address
    /// cannot spend that window alone.
    pub per_source: u32,
    /// Requests answered in a window on one interface whose requests carry no
    /// address or a loopback one, or that this node dialled. The node's whole
    /// handshake window: such an interface can be a radio with everyone in
    /// range on it, or a relay with everyone behind it.
    pub per_interface: u32,
    /// Sources held at once.
    pub sources_tracked: usize,
}

impl Default for RequestLimits {
    fn default() -> Self {
        Self {
            window_ms: 10_000,
            per_source: 64,
            per_interface: 256,
            sources_tracked: 4_096,
        }
    }
}

/// Where a request came from, as far as it is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    V4([u8; 4]),
    /// The /64.
    V6([u8; 8]),
    /// No address, loopback, or a connection this node dialled: the
    /// interface.
    Interface(usize),
}

impl Source {
    fn of(addr: Option<SocketAddr>, interface: usize, dialled: bool) -> Self {
        if dialled {
            return Self::Interface(interface);
        }
        let ip = addr.map(|a| match a.ip() {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
            v4 @ IpAddr::V4(_) => v4,
        });
        match ip {
            Some(ip) if ip.is_loopback() => Self::Interface(interface),
            None => Self::Interface(interface),
            Some(IpAddr::V4(a)) => Self::V4(a.octets()),
            Some(IpAddr::V6(a)) => {
                let mut prefix = [0u8; 8];
                prefix.copy_from_slice(&a.octets()[..8]);
                Self::V6(prefix)
            }
        }
    }
}

/// What the rule says of one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// It is answered.
    Answer,
    /// Its source has had its answers for this window.
    OverSource,
    /// It has no address or a loopback one, or came over a connection this
    /// node dialled, and its interface has had its answers for this window.
    OverInterface,
}

impl Verdict {
    /// The one word leviculum logs for a refusal (`LINK_REFUSED reason=`).
    #[must_use]
    pub const fn reason(self) -> Option<&'static str> {
        match self {
            Self::Answer => None,
            Self::OverSource => Some("source_rate"),
            Self::OverInterface => Some("interface_rate"),
        }
    }
}

/// The rule: events in, verdicts out, the clock passed in.
#[derive(Debug)]
pub struct RequestGate {
    limits: RequestLimits,
    /// The window the counts are of.
    window: u64,
    counts: HashMap<Source, u32>,
}

impl RequestGate {
    /// A gate with nothing counted.
    #[must_use]
    pub fn new(limits: RequestLimits) -> Self {
        Self {
            limits,
            window: 0,
            counts: HashMap::new(),
        }
    }

    /// A request came in at `now_ms` on `interface`, from `addr` if its
    /// interface is a connection to one address; `dialled` if this node
    /// opened that connection itself. The verdict, and whether the table was
    /// full and was emptied for it.
    pub fn on_request(
        &mut self,
        now_ms: u64,
        addr: Option<SocketAddr>,
        interface: usize,
        dialled: bool,
    ) -> (Verdict, bool) {
        let window = now_ms / self.limits.window_ms.max(1);
        if window != self.window {
            self.window = window;
            self.counts.clear();
        }
        let source = Source::of(addr, interface, dialled);
        let (limit, over) = match source {
            Source::Interface(_) => (self.limits.per_interface, Verdict::OverInterface),
            Source::V4(_) | Source::V6(_) => (self.limits.per_source, Verdict::OverSource),
        };
        if limit == 0 {
            return (Verdict::Answer, false);
        }
        let mut emptied = false;
        if !self.counts.contains_key(&source)
            && self.counts.len() >= self.limits.sources_tracked.max(1)
        {
            self.counts.clear();
            emptied = true;
        }
        let n = self.counts.entry(source).or_insert(0);
        if *n >= limit {
            return (over, emptied);
        }
        *n += 1;
        (Verdict::Answer, emptied)
    }
}

/// What the rule has counted since the node started.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RequestCounters {
    /// Requests the rule let leviculum answer.
    pub answered: u64,
    /// Not answered: the source was over its window.
    pub over_source: u64,
    /// Not answered: no address or a loopback one, or a connection this node
    /// dialled, and the interface was over its window.
    pub over_interface: u64,
    /// Times the table was full inside a window and was emptied.
    pub table_emptied: u64,
}

/// The counters, shared between the rule and whoever reads them.
#[derive(Debug, Default)]
pub(super) struct RequestStats {
    answered: AtomicU64,
    over_source: AtomicU64,
    over_interface: AtomicU64,
    table_emptied: AtomicU64,
}

impl RequestStats {
    pub(super) fn read(&self) -> RequestCounters {
        RequestCounters {
            answered: self.answered.load(Ordering::Relaxed),
            over_source: self.over_source.load(Ordering::Relaxed),
            over_interface: self.over_interface.load(Ordering::Relaxed),
            table_emptied: self.table_emptied.load(Ordering::Relaxed),
        }
    }

    fn note(&self, verdict: Verdict, emptied: bool) {
        let n = match verdict {
            Verdict::Answer => &self.answered,
            Verdict::OverSource => &self.over_source,
            Verdict::OverInterface => &self.over_interface,
        };
        n.fetch_add(1, Ordering::Relaxed);
        if emptied {
            self.table_emptied.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// The rule as leviculum takes it. The gate lives in the closure: nothing
/// else reaches it, so the rule takes no lock.
pub(super) fn hook(
    limits: RequestLimits,
    stats: Arc<RequestStats>,
) -> leviculum_std::LinkAdmissionHook {
    use leviculum_std::{LinkDecision, LinkRequest};
    let mut gate = RequestGate::new(limits);
    let start = Instant::now();
    Box::new(move |request: &LinkRequest| {
        let now_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (verdict, emptied) = gate.on_request(
            now_ms,
            request.remote_addr,
            request.interface,
            request.dialled,
        );
        stats.note(verdict, emptied);
        match verdict.reason() {
            None => LinkDecision::Accept,
            Some(reason) => LinkDecision::Refuse { reason },
        }
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn v4(a: u8, port: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, a], port))
    }

    fn v6(prefix: u16, host: u16) -> SocketAddr {
        let ip = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, prefix, 0, 0, 0, host);
        SocketAddr::new(IpAddr::V6(ip), 4242)
    }

    fn limits() -> RequestLimits {
        RequestLimits {
            window_ms: 10_000,
            per_source: 3,
            per_interface: 5,
            sources_tracked: 4,
        }
    }

    fn answers(g: &mut RequestGate, now: u64, addr: SocketAddr, n: usize) -> usize {
        (0..n)
            .filter(|_| g.on_request(now, Some(addr), 0, false).0 == Verdict::Answer)
            .count()
    }

    /// Would catch a budget that is a count for all, or one that never comes
    /// back. One address is answered three times in a window and then not;
    /// another address beside it has its own three; in the next window both
    /// have three again. The port is no part of the source.
    #[test]
    fn a_source_has_its_answers_for_a_window_and_another_source_its_own() {
        let mut g = RequestGate::new(limits());
        assert_eq!(answers(&mut g, 0, v4(1, 1_000), 2), 2);
        assert_eq!(
            answers(&mut g, 100, v4(1, 2_000), 4),
            1,
            "the port is not counted"
        );
        assert_eq!(
            g.on_request(200, Some(v4(1, 3_000)), 0, false).0,
            Verdict::OverSource
        );
        assert_eq!(answers(&mut g, 300, v4(2, 1_000), 5), 3, "another address");
        assert_eq!(
            answers(&mut g, 9_999, v4(1, 1), 1),
            0,
            "still the same window"
        );
        assert_eq!(answers(&mut g, 10_000, v4(1, 1), 5), 3, "the next window");
        assert_eq!(answers(&mut g, 10_000, v4(2, 1), 5), 3);
    }

    /// Would catch a limit that one IPv6 subscriber walks around by taking
    /// another address of its /64, and an IPv4 peer counted twice because one
    /// listener writes its address as IPv6. A /64 is one source; the next /64
    /// is another; `::ffff:a.b.c.d` is `a.b.c.d`.
    #[test]
    fn an_ipv6_source_is_its_64_and_a_mapped_address_is_its_ipv4() {
        let mut g = RequestGate::new(limits());
        assert_eq!(answers(&mut g, 0, v6(7, 1), 2), 2);
        assert_eq!(answers(&mut g, 0, v6(7, 0xbeef), 5), 1, "the same /64");
        assert_eq!(answers(&mut g, 0, v6(8, 1), 5), 3, "the next /64");
        let mapped = std::net::Ipv4Addr::new(192, 0, 2, 9).to_ipv6_mapped();
        let mapped = SocketAddr::new(IpAddr::V6(mapped), 1);
        assert_eq!(answers(&mut g, 0, mapped, 2), 2);
        assert_eq!(answers(&mut g, 0, v4(9, 1), 5), 1, "the same peer");
    }

    /// Would catch requests without an address that are never limited, or
    /// that share one budget over every interface: a radio would then pay
    /// for the local network. Each interface has its own, by its own name.
    #[test]
    fn a_request_without_an_address_counts_for_its_interface() {
        let mut g = RequestGate::new(limits());
        let on = |g: &mut RequestGate, iface| {
            (0..8)
                .filter(|_| g.on_request(0, None, iface, false).0 == Verdict::Answer)
                .count()
        };
        assert_eq!(on(&mut g, 1), 5);
        assert_eq!(g.on_request(0, None, 1, false).0, Verdict::OverInterface);
        assert_eq!(on(&mut g, 2), 5, "another interface");
        assert_eq!(
            answers(&mut g, 0, v4(1, 1), 5),
            3,
            "and addresses beside them"
        );
        assert_eq!(Verdict::OverInterface.reason(), Some("interface_rate"));
        assert_eq!(Verdict::OverSource.reason(), Some("source_rate"));
        assert_eq!(Verdict::Answer.reason(), None);
    }

    /// Would catch a relay that this node dialled itself having one address's
    /// budget for everybody behind it, and a relay that dialled in getting
    /// the larger one by its own word. Over a connection this node opened, a
    /// request counts for that connection, with the interface's budget, and
    /// leaves the address's budget alone; over one that came to a server of
    /// this node, the same address has the source's budget and no more.
    #[test]
    fn a_connection_this_node_dialled_counts_for_itself() {
        let mut g = RequestGate::new(limits());
        let relay = Some(v4(9, 4_242));
        let on = |g: &mut RequestGate, iface, dialled| {
            (0..8)
                .filter(|_| g.on_request(0, relay, iface, dialled).0 == Verdict::Answer)
                .count()
        };
        assert_eq!(on(&mut g, 1, true), 5, "the interface's budget");
        assert_eq!(
            g.on_request(0, relay, 1, true).0,
            Verdict::OverInterface,
            "and then no more on it"
        );
        assert_eq!(on(&mut g, 2, true), 5, "another dialled connection");
        assert_eq!(
            on(&mut g, 3, false),
            3,
            "the same address, connected to this node's server: a source"
        );
        assert_eq!(g.on_request(0, relay, 4, false).0, Verdict::OverSource);
    }

    /// Would catch every client behind a proxy on this machine sharing one
    /// source's budget: a server behind its own TLS proxy would then answer
    /// a handful of them and leave the rest waiting. A loopback address, in
    /// IPv4, IPv6 or written as IPv6, counts for the connection it came in
    /// on, like a request with no address.
    #[test]
    fn a_loopback_address_counts_for_its_connection() {
        let mut g = RequestGate::new(limits());
        let v4 = Some(SocketAddr::from(([127, 0, 0, 1], 9)));
        let other = Some(SocketAddr::from(([127, 8, 8, 8], 9)));
        let v6 = Some(SocketAddr::new(
            IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            9,
        ));
        let mapped = std::net::Ipv4Addr::LOCALHOST.to_ipv6_mapped();
        let mapped = Some(SocketAddr::new(IpAddr::V6(mapped), 9));
        let on = |g: &mut RequestGate, addr, iface| {
            (0..8)
                .filter(|_| g.on_request(0, addr, iface, false).0 == Verdict::Answer)
                .count()
        };
        assert_eq!(
            on(&mut g, v4, 1),
            5,
            "the interface's budget, not the source's"
        );
        assert_eq!(g.on_request(0, v4, 1, false).0, Verdict::OverInterface);
        assert_eq!(on(&mut g, other, 1), 0, "the same connection");
        assert_eq!(on(&mut g, v4, 2), 5, "another connection of the proxy");
        assert_eq!(on(&mut g, v6, 3), 5);
        assert_eq!(on(&mut g, mapped, 4), 5);
        assert_eq!(
            on(&mut g, None, 4),
            0,
            "the same interface, with no address"
        );
    }

    /// Would catch a table that grows with every address, and a full table
    /// that keeps a newcomer out: a flood of addresses could then shut the
    /// node to everybody else for the cost of a packet each. Four sources are
    /// held; the fifth empties the table, is answered, and the emptying is
    /// told. No limit at all (0) answers everything and holds nothing.
    #[test]
    fn a_full_table_is_emptied_and_the_newcomer_is_answered() {
        let mut g = RequestGate::new(limits());
        for a in 1..=4 {
            assert_eq!(
                g.on_request(0, Some(v4(a, 1)), 0, false),
                (Verdict::Answer, false)
            );
        }
        assert_eq!(
            g.on_request(0, Some(v4(4, 1)), 0, false),
            (Verdict::Answer, false),
            "held already"
        );
        assert_eq!(
            g.on_request(0, Some(v4(5, 1)), 0, false),
            (Verdict::Answer, true)
        );
        assert!(g.counts.len() <= 4);
        for a in 0..200 {
            g.on_request(0, Some(v4(a, 1)), 0, false);
        }
        assert!(g.counts.len() <= 4, "never more than it may hold");

        let mut open = RequestGate::new(RequestLimits {
            per_source: 0,
            per_interface: 0,
            ..limits()
        });
        assert_eq!(answers(&mut open, 0, v4(1, 1), 1_000), 1_000);
        assert_eq!(
            (0..1_000)
                .filter(|_| open.on_request(0, None, 3, false).0 == Verdict::Answer)
                .count(),
            1_000
        );
        assert!(open.counts.is_empty());
    }

    /// Would catch a rule that does not count what it does: an operator sees
    /// a flood only by these numbers.
    #[test]
    fn the_hook_counts_what_it_answered_and_what_it_did_not() {
        let stats = Arc::new(RequestStats::default());
        let mut rule = hook(limits(), Arc::clone(&stats));
        let request = |addr: Option<SocketAddr>| leviculum_std::LinkRequest {
            link_id: [1; 16],
            destination_hash: [2; 16],
            interface: 7,
            hops: 1,
            direct: false,
            remote_addr: addr,
            dialled: false,
        };
        let mut refused = Vec::new();
        for _ in 0..5 {
            if let leviculum_std::LinkDecision::Refuse { reason } = rule(&request(Some(v4(1, 1)))) {
                refused.push(reason);
            }
        }
        for _ in 0..7 {
            if let leviculum_std::LinkDecision::Refuse { reason } = rule(&request(None)) {
                refused.push(reason);
            }
        }
        assert_eq!(
            refused,
            [
                "source_rate",
                "source_rate",
                "interface_rate",
                "interface_rate"
            ]
        );
        assert_eq!(
            stats.read(),
            RequestCounters {
                answered: 8,
                over_source: 2,
                over_interface: 2,
                table_emptied: 0,
            }
        );
    }
}
