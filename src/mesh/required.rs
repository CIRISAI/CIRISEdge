//! The required set: which key-plane rows placed for everyone a peer is
//! sent, and which such rows this node takes (CC 5.2, CIRISEdge#1131).
//!
//! CC 5.2: a row moves when it is requested, or required, and appropriate.
//! An automatic diff is not a request. A seat offers a person's node only the
//! rows it requires or that are appropriate to it, and seats run
//! anti-entropy over the commons among themselves. The store's audience read
//! answers `Yes` to any peer for a row placed for everyone, so the audience
//! alone sent a fresh phone the whole key directory of the federation: tens
//! of thousands of statements, each a hybrid verify and a write on the
//! phone.
//!
//! **What the rule narrows.** The key plane only: `key:*`, `identity:*` and
//! `ownership:*` rows placed for everyone (stated `cohort_scope` absent,
//! `federation`, `species` or `biosphere`, addressed to no one). That is the
//! directory that grows with the federation, and the whole of the field
//! flood. Every other row moves as its audience allows, as before: a row not
//! placed for everyone, any revocation, and every family off the key plane
//! (the accord and its invocations, root grants, mesh config, consent,
//! capacity, provenance and the rest). `mesh_advertise_commons_unnamed`
//! counts the rows of those families that name none of a peer's identities,
//! to size narrowing them later.
//!
//! **Who is sent the whole key plane.** A serve seat of the bundle in force
//! (`StorePort::serve_seats`): any node advertises a seat everything its
//! audience allows, and a seat takes it. Every other peer is narrowed.
//!
//! **What a peer requires**, read from what this store holds: key-plane rows
//! naming (`iss`, `sub`, `author`, addressee) one of the peer's identities
//! (the node, its live owner, the person its key acts for, that person's
//! live devices), this node's own identities (the peer is linked to it), or
//! a serve seat; and the proofs of what it is sent: the signer of each row
//! advertised to the peer joins its set, with every party a row naming one
//! of the PEER's identities names (the other side of a consent or a
//! contact), and the rows held about each on the key plane (`person_rows`,
//! the store's own audience read) are offered. The parties this node's own
//! rows name are not covered: they are not every peer's. A contact's or a
//! room member's key-plane rows that this store cannot tie to the peer and
//! that no row sent in the session names come through PERSON_ROWS, on
//! demand.
//!
//! **What this node takes** (when it is not a seat): from an automatic
//! `Have`, a key-plane row placed for everyone that names none of its
//! required identities (its own, the peer's, the seats', the signers of
//! the rows it received on this link and the parties its own rows name),
//! that is not a
//! revocation, and that no PERSON_ROWS answer offered is not applied: no
//! verify, no write. A `Have` names no row facts, so that row has crossed
//! the link once; its id is remembered (bounded) and a later `Have` naming
//! it is not wanted again in the session. When a later row's signer is one
//! it names, it is applied from the bytes kept, or offered again and taken.
//!
//! A store that cannot name its seats (`Unavailable`) keeps the whole diff
//! both ways, as before this rule; the reading is tried again while the
//! link lives.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use super::replicate::ReachSet;
use crate::store_port::{PeerRef, RowFacts, StatementId, StorePort};

/// The least time between two readings of a link's required set, in
/// milliseconds, while the store changes. A reading that finds nothing new
/// doubles the wait, up to [`REACH_REFRESH_MAX_MS`]; one that finds
/// something, and a row admitted from the peer, bring it back to this.
pub const REACH_REFRESH_MS: u64 = 30_000;

/// The longest wait between two readings of a link's required set.
pub const REACH_REFRESH_MAX_MS: u64 = 900_000;

/// Most ids of rows not taken that a session remembers. Above the key
/// directory a peer on an older release sends whole, so a proof that came
/// before the row it proves is still found.
pub const MAX_SKIPPED: usize = 32_768;

/// Most ids a PERSON_ROWS answer offered that a session remembers as asked
/// for.
pub const MAX_REQUESTED: usize = 8_192;

/// Most bytes of rows not taken that a session keeps, so a proof that came
/// before the row it proves is applied from memory when that row comes,
/// not fetched again.
pub const MAX_KEPT_BYTES: usize = 1 << 20;

/// Most rows not taken that a session keeps the bytes of.
pub const MAX_KEPT: usize = 256;

/// Most signers a session takes rows about besides its base set.
pub const MAX_SIGNERS: usize = 4_096;

/// Most `person_rows` pages read for one identity's proof rows.
pub const PROOF_PAGES: u32 = 4;

/// Statement ids asked of the store per `person_rows` page.
pub const PROOF_PAGE: u32 = 192;

/// Count: the required set of a link was read.
pub const TOKEN_REACH_READ: &str = "mesh_reach_read";
/// Count: a link to a seat from a seat diffs the whole tier.
pub const TOKEN_REACH_SEAT_LINK: &str = "mesh_reach_seat_link";
/// Count: the store could not name its seats; the link keeps the whole diff.
pub const TOKEN_REACH_UNAVAILABLE: &str = "mesh_reach_unavailable";
/// Count, by the number of names: identities joined a link's required set on
/// a later reading.
pub const TOKEN_REACH_GREW: &str = "mesh_reach_grew";
/// Count: a reading of the rows held about an identity (signer proofs)
/// failed; the walk still advertises what it requires.
pub const TOKEN_PROOF_UNAVAILABLE: &str = "mesh_reach_proof_unavailable";
/// Count, by the number of ids: a `Have` named rows this node already did not
/// take on this link; they were not wanted again.
pub const TOKEN_HAVE_NOT_REQUIRED: &str = "mesh_have_not_required";
/// Count, by the number of ids: rows not taken were offered again because a
/// row received later named one of their identities.
pub const TOKEN_REOFFERED: &str = "mesh_reach_reoffered";
/// Count, by the number of rows: rows not taken were applied from the bytes
/// kept, a row received later having named one of their identities.
pub const TOKEN_KEPT_APPLIED: &str = "mesh_reach_kept_applied";
/// Count: a signer was not added to what this node takes, the set being full.
pub const TOKEN_SIGNERS_FULL: &str = "mesh_reach_signers_full";

/// One link's reading of the rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reach {
    /// The peer is a serve seat: it is advertised everything its audience
    /// allows.
    pub peer_seat: bool,
    /// This node is a serve seat: it takes whatever its audience allows.
    pub self_seat: bool,
    /// The peer's identities, as this store reads them (no seat among them).
    pub theirs: Vec<Arc<str>>,
    /// This node's identities (no seat among them).
    pub own: Vec<Arc<str>>,
    /// The serve seats.
    pub seats: Vec<Arc<str>>,
}

impl Reach {
    /// What a session advertising to the peer starts from. The peer's
    /// identities are the people: their key-plane rows are required, and so
    /// are those of the parties a row naming them names. The seats and this
    /// node's own identities are required on the key plane and cover no one
    /// else: the parties this node's own rows name are not every peer's.
    #[must_use]
    pub fn outward(&self) -> ReachSet {
        ReachSet::new(&self.theirs, &self.both(&self.own))
    }

    /// What this node's intake from the peer starts from: its own identities
    /// are the people; the seats and the peer's are required on the key
    /// plane.
    #[must_use]
    pub fn inward(&self) -> ReachSet {
        ReachSet::new(&self.own, &self.both(&self.theirs))
    }

    fn both(&self, other: &[Arc<str>]) -> Vec<Arc<str>> {
        self.seats.iter().chain(other.iter()).cloned().collect()
    }
}

/// Read the rule for the link to `peer`. `None`: the store cannot name its
/// seats, and the link keeps the whole diff.
pub async fn read_reach(store: &dyn StorePort, peer: &PeerRef) -> Option<Reach> {
    let seats = store.serve_seats().await.ok()?;
    let own = store.node_identities(None).await.ok();
    let theirs = store.node_identities(Some(peer)).await.ok();
    let own_node = own.as_ref().and_then(|o| o.node.clone());
    let self_seat = own_node.as_ref().is_some_and(|n| seats.contains(n));
    let peer_seat = seats.contains(peer);
    let seats: Vec<Arc<str>> = seats.iter().map(|s| Arc::clone(&s.0)).collect();
    // A seat is not one of the people, even when it is the peer or this
    // node: the parties a seat's rows name are not every device's.
    let once = |first: Option<&Arc<str>>, names: Option<&crate::store_port::NodeIdentities>| {
        let mut out: Vec<Arc<str>> = Vec::new();
        for n in first
            .into_iter()
            .chain(names.into_iter().flat_map(|t| t.names.iter()))
        {
            if !n.is_empty() && !seats.contains(n) && !out.contains(n) {
                out.push(Arc::clone(n));
            }
        }
        out
    };
    Some(Reach {
        peer_seat,
        self_seat,
        theirs: once(Some(&peer.0), theirs.as_ref()),
        own: once(None, own.as_ref()),
        seats,
    })
}

fn name_hash(n: &str) -> u64 {
    let mut h = std::collections::hash_map::DefaultHasher::new();
    n.hash(&mut h);
    h.finish()
}

/// What this node takes from one link (it is not a seat).
#[derive(Debug, Default)]
pub struct Intake {
    /// The identities it requires rows about.
    set: ReachSet,
    /// Signers added beyond the base.
    signers: usize,
    /// Ids a PERSON_ROWS answer offered: asked for.
    requested: HashSet<StatementId>,
    requested_order: VecDeque<StatementId>,
    /// Ids of rows not taken, with the hashes of the names they carry and
    /// whether the row is of the key plane.
    skipped: HashMap<StatementId, (Vec<u64>, bool)>,
    skipped_order: VecDeque<StatementId>,
    /// Name hash to the skipped ids carrying it.
    by_name: HashMap<u64, BTreeSet<StatementId>>,
    /// The newest skipped rows' bytes, bounded.
    kept: VecDeque<(StatementId, crate::store_port::RowId, Arc<[u8]>)>,
    kept_bytes: usize,
}

impl Intake {
    /// A link's intake over its base set.
    #[must_use]
    pub fn new(set: ReachSet) -> Self {
        Self {
            set,
            ..Self::default()
        }
    }

    /// People and seats joined the base (a later reading): returns the
    /// skipped ids that are now required, to offer again.
    pub fn grow(&mut self, people: &[Arc<str>], seats: &[Arc<str>]) -> Vec<StatementId> {
        let mut out = Vec::new();
        for n in people {
            if self.set.people.insert(Arc::clone(n)) {
                out.extend(self.release(n, false));
            }
        }
        for n in seats {
            if !self.set.people.contains(n) && self.set.keys.insert(Arc::clone(n)) {
                out.extend(self.release(n, true));
            }
        }
        out
    }

    /// Ids offered by a PERSON_ROWS answer: asked for, so taken.
    pub fn requested(&mut self, ids: impl IntoIterator<Item = StatementId>) {
        for id in ids {
            self.unskip(&id);
            if self.requested.insert(id) {
                self.requested_order.push_back(id);
            }
        }
        while self.requested_order.len() > MAX_REQUESTED {
            if let Some(old) = self.requested_order.pop_front() {
                self.requested.remove(&old);
            }
        }
    }

    /// Whether a `Have` for `id` is wanted: not when the row was already not
    /// taken on this link.
    #[must_use]
    pub fn wants(&self, id: &StatementId) -> bool {
        !self.skipped.contains_key(id)
    }

    /// Judge a wanted row by its facts. `true`: apply it (and its signer
    /// joins what this node takes, the ids returned in `reoffer` being the
    /// rows not taken that it names). `false`: not required, not asked for.
    pub fn take(
        &mut self,
        id: StatementId,
        facts: Option<&RowFacts>,
        reoffer: &mut Vec<StatementId>,
        full: &mut bool,
    ) -> bool {
        self.take_row(id, None, facts, reoffer, full)
    }

    /// [`Self::take`], keeping the bytes of a row not taken (bounded) so it
    /// can be applied from memory if a later row names it
    /// ([`Self::take_kept`]).
    pub fn take_row(
        &mut self,
        id: StatementId,
        row: Option<(crate::store_port::RowId, &Arc<[u8]>)>,
        facts: Option<&RowFacts>,
        reoffer: &mut Vec<StatementId>,
        full: &mut bool,
    ) -> bool {
        let Some(f) = facts else {
            return true;
        };
        // A revocation is never refused here: a key whose revocation is
        // missing reads as live (fails open), where a missing record only
        // fails closed. Nor is any row off the key plane, nor a row asked
        // for.
        let required = self.requested.contains(&id) || self.set.requires(f);
        if !required {
            self.skip(id, f);
            if let Some((r, bytes)) = row {
                self.keep(id, r, bytes);
            }
            return false;
        }
        // The signer's key plane is now required; and every party a row of
        // the people names (a consent, a contact). Once, not through proofs.
        let mut covers = vec![Arc::clone(&f.signer)];
        if self.set.by_people(f) {
            covers.extend(f.names.iter().cloned());
        }
        for n in covers {
            if n.is_empty() || self.set.people.contains(&n) || self.set.keys.contains(&n) {
                continue;
            }
            if self.signers >= MAX_SIGNERS {
                *full = true;
                continue;
            }
            self.signers += 1;
            self.set.keys.insert(Arc::clone(&n));
            reoffer.extend(self.release(&n, true));
        }
        true
    }

    fn keep(&mut self, id: StatementId, row: crate::store_port::RowId, bytes: &Arc<[u8]>) {
        if bytes.len() > MAX_KEPT_BYTES || self.kept.iter().any(|(k, _, _)| *k == id) {
            return;
        }
        self.kept_bytes += bytes.len();
        self.kept.push_back((id, row, Arc::clone(bytes)));
        while self.kept.len() > MAX_KEPT || self.kept_bytes > MAX_KEPT_BYTES {
            let Some((_, _, b)) = self.kept.pop_front() else {
                break;
            };
            self.kept_bytes -= b.len();
        }
    }

    /// The kept bytes of a row not taken, taken out of memory.
    pub fn take_kept(&mut self, id: &StatementId) -> Option<(crate::store_port::RowId, Arc<[u8]>)> {
        let pos = self.kept.iter().position(|(k, _, _)| k == id)?;
        let (_, r, b) = self.kept.remove(pos)?;
        self.kept_bytes -= b.len();
        Some((r, b))
    }

    fn skip(&mut self, id: StatementId, f: &RowFacts) {
        if self.skipped.contains_key(&id) {
            return;
        }
        let hashes: Vec<u64> = f.names.iter().map(|n| name_hash(n)).collect();
        for h in &hashes {
            self.by_name.entry(*h).or_default().insert(id);
        }
        self.skipped.insert(id, (hashes, f.key_plane()));
        self.skipped_order.push_back(id);
        while self.skipped.len() > MAX_SKIPPED {
            let Some(old) = self.skipped_order.pop_front() else {
                break;
            };
            self.unskip(&old);
        }
    }

    fn unskip(&mut self, id: &StatementId) {
        let Some((hashes, _)) = self.skipped.remove(id) else {
            return;
        };
        for h in hashes {
            if let Some(set) = self.by_name.get_mut(&h) {
                set.remove(id);
                if set.is_empty() {
                    self.by_name.remove(&h);
                }
            }
        }
    }

    /// The skipped ids carrying `name` (of the key plane only, with
    /// `key_plane`), forgotten as skipped and marked asked for.
    fn release(&mut self, name: &str, key_plane: bool) -> Vec<StatementId> {
        let ids: Vec<StatementId> = self
            .by_name
            .get(&name_hash(name))
            .map(|s| {
                s.iter()
                    .copied()
                    .filter(|id| !key_plane || self.skipped.get(id).is_some_and(|(_, k)| *k))
                    .collect()
            })
            .unwrap_or_default();
        self.requested(ids.iter().copied());
        ids
    }

    /// How many ids are remembered as not taken.
    #[must_use]
    pub fn skipped_len(&self) -> usize {
        self.skipped.len()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing)]
mod tests {
    use super::*;

    fn facts(everyone: bool, signer: &str, names: &[&str]) -> RowFacts {
        RowFacts {
            everyone,
            revocation: false,
            signer: Arc::from(signer),
            family: Arc::from("key:record"),
            names: names.iter().map(|n| Arc::from(*n)).collect(),
        }
    }

    fn sid(n: u8) -> StatementId {
        StatementId([n; 32])
    }

    #[test]
    fn a_row_for_everyone_naming_no_required_identity_is_not_taken_and_not_wanted_again() {
        let mut i = Intake::new(ReachSet::new(&[Arc::from("me")], &[]));
        let (mut re, mut full) = (Vec::new(), false);
        assert!(!i.take(sid(1), Some(&facts(true, "x", &["x"])), &mut re, &mut full));
        assert!(!i.wants(&sid(1)));
        assert!(i.take(
            sid(2),
            Some(&facts(true, "me", &["me"])),
            &mut re,
            &mut full
        ));
        assert!(i.take(sid(3), Some(&facts(false, "y", &["y"])), &mut re, &mut full));
        assert!(re.is_empty());
    }

    /// Catches a proof that came before the row it proves and was lost: the
    /// key record of `x` is not taken, then a room row signed by `x` comes,
    /// and the key record is offered again and taken.
    #[test]
    fn a_proof_that_came_first_is_offered_again_when_its_signer_signs_a_row_taken() {
        let mut i = Intake::new(ReachSet::new(&[Arc::from("me")], &[]));
        let (mut re, mut full) = (Vec::new(), false);
        assert!(!i.take(sid(1), Some(&facts(true, "x", &["x"])), &mut re, &mut full));
        assert!(i.take(
            sid(2),
            Some(&facts(false, "x", &["x", "room"])),
            &mut re,
            &mut full
        ));
        assert_eq!(re, vec![sid(1)]);
        assert!(i.wants(&sid(1)));
        re.clear();
        assert!(i.take(sid(1), Some(&facts(true, "x", &["x"])), &mut re, &mut full));
    }

    #[test]
    fn a_requested_row_and_a_revocation_are_taken() {
        let mut i = Intake::new(ReachSet::new(&[Arc::from("me")], &[]));
        let (mut re, mut full) = (Vec::new(), false);
        i.requested([sid(4)]);
        assert!(i.take(sid(4), Some(&facts(true, "z", &["z"])), &mut re, &mut full));
        let mut rev = facts(true, "q", &["q"]);
        rev.revocation = true;
        assert!(i.take(sid(5), Some(&rev), &mut re, &mut full));
    }

    /// The two ends of a link read one rule from opposite sides: what is
    /// advertised to the peer starts from the peer's identities as the
    /// people, and what this node takes starts from its own. A seat is never
    /// one of the people, and this node's own identities cover no parties
    /// on the way out.
    #[tokio::test]
    async fn a_reading_keeps_the_peers_identities_this_nodes_and_the_seats_apart() {
        use crate::store_port::mem::{IdRule, MemStore};
        let store = MemStore::new(IdRule::Sha256);
        let (me, peer, seat) = (
            PeerRef::new("urn:me"),
            PeerRef::new("urn:peer"),
            PeerRef::new("urn:seat"),
        );
        assert!(read_reach(&store, &peer).await.is_none(), "no seats named");
        store.set_serve_seats(vec![seat.clone()]);
        store.set_own_node(me.clone(), &["urn:my-owner", "urn:seat"]);
        store.set_node_identities(peer.clone(), &["urn:their-owner"]);
        let r = read_reach(&store, &peer).await.unwrap();
        assert!(!r.peer_seat && !r.self_seat);
        let names = |v: &[Arc<str>]| v.iter().map(ToString::to_string).collect::<Vec<_>>();
        assert_eq!(names(&r.theirs), ["urn:peer", "urn:their-owner"]);
        assert_eq!(
            names(&r.own),
            ["urn:me", "urn:my-owner"],
            "the seat is left out"
        );
        assert_eq!(names(&r.seats), ["urn:seat"]);
        let party = facts(true, "urn:their-owner", &["urn:their-owner", "urn:t"]);
        let mine = facts(true, "urn:my-owner", &["urn:my-owner", "urn:t"]);
        let (out, inw) = (r.outward(), r.inward());
        assert!(out.requires(&party) && out.requires(&mine));
        assert!(out.by_people(&party), "the peer's parties are covered");
        assert!(!out.by_people(&mine), "this node's parties are not");
        assert!(inw.by_people(&mine) && !inw.by_people(&party));
        assert!(inw.requires(&party), "the peer's key plane is taken");
        // The peer of a link to a seat, and a seat itself.
        let r = read_reach(&store, &seat).await.unwrap();
        assert!(r.peer_seat && !r.self_seat && r.theirs.is_empty());
        store.set_own_node(seat.clone(), &[]);
        let r = read_reach(&store, &peer).await.unwrap();
        assert!(r.self_seat && r.own.is_empty());
    }

    #[test]
    fn the_skipped_memory_is_bounded_oldest_out() {
        let mut i = Intake::new(ReachSet::default());
        let (mut re, mut full) = (Vec::new(), false);
        for n in 0..(MAX_SKIPPED + 10) {
            let mut id = [0u8; 32];
            id[..8].copy_from_slice(&(n as u64).to_be_bytes());
            assert!(!i.take(
                StatementId(id),
                Some(&facts(true, "x", &["x"])),
                &mut re,
                &mut full
            ));
        }
        assert_eq!(i.skipped_len(), MAX_SKIPPED);
        assert_eq!(
            i.by_name.values().map(BTreeSet::len).sum::<usize>(),
            MAX_SKIPPED
        );
    }
}
