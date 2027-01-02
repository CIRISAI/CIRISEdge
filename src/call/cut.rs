//! Who links to whom in a call that is too large for every pair to be linked.
//!
//! A call of up to [`CELL`] members links every pair, as it always has. A larger
//! call is cut into cells: a member's place is the first 64 bits of the SHA-256
//! of its id, read as digits in base [`BASE`], and a cell is a run of leading
//! digits under which at most [`CELL`] members sit while more sit under the run
//! one digit shorter. The cut is a function of the set of members alone: whatever
//! the order in which they came, every device cuts the same cells.
//!
//! A member links to every member of its own cell. At every level above, and for
//! each part beside its own there, it links to [`CONTACTS`] members of that part:
//! the ones whose place in their part is what its own place is in its part. So
//! the members of a part spread their links evenly over the part beside it, and
//! no member is the door of a whole cell. A link is one link whichever end names
//! it.
//!
//! `tools/models/call_cells.py` holds the same rule, and the tests here pin the
//! links of its member lists (its table T14).

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};

use crate::store_port::PeerRef;

/// Members of one cell: a call as it is built, with every pair linked.
pub const CELL: usize = 16;
/// A part of the cut is cut into this many.
pub const BASE: usize = 4;
/// Links a member keeps into each part beside its own, at every level of the cut.
pub const CONTACTS: usize = 2;
/// A place has this many bits: nothing is cut finer.
const PLACE_BITS: u32 = 64;

/// A member's place in the cut: the first 64 bits of the SHA-256 of its id.
#[must_use]
pub fn place(id: &[u8]) -> u64 {
    let d = Sha256::digest(id);
    let mut first = [0u8; 8];
    first.copy_from_slice(&d[..8]);
    u64::from_be_bytes(first)
}

/// One cell: its digits, and the run of members under it (indexes into the
/// places in order).
struct Cell {
    path: Vec<u8>,
    lo: usize,
    hi: usize,
}

fn cut(
    ids: &[u64],
    path: &mut Vec<u8>,
    a: u128,
    b: u128,
    lo: usize,
    hi: usize,
    out: &mut Vec<Cell>,
) {
    if hi == lo {
        return;
    }
    // Places that no digit tells apart stay one cell, however many they are.
    if hi - lo <= CELL || b - a <= 1 {
        out.push(Cell {
            path: path.clone(),
            lo,
            hi,
        });
        return;
    }
    let base = BASE as u128;
    let mut at = lo;
    for i in 0..BASE {
        let from = a + (b - a) * (i as u128) / base;
        let end = a + (b - a) * (i as u128 + 1) / base;
        let next = if i + 1 < BASE {
            at + ids
                .get(at..hi)
                .map_or(0, |run| run.partition_point(|x| u128::from(*x) < end))
        } else {
            hi
        };
        #[allow(clippy::cast_possible_truncation)] // BASE is 4
        path.push(i as u8);
        cut(ids, path, from, end, at, next, out);
        path.pop();
        at = next;
    }
}

/// The links of every member, by its index in `places`, which are in ascending
/// order. With [`CELL`] members or fewer every pair is linked.
#[must_use]
pub fn links(places: &[u64]) -> Vec<BTreeSet<usize>> {
    let n = places.len();
    let mut cells = Vec::new();
    cut(
        places,
        &mut Vec::new(),
        0,
        1u128 << PLACE_BITS,
        0,
        n,
        &mut cells,
    );
    // Every part of the cut, by its digits: the run of members under it.
    let mut span: BTreeMap<Vec<u8>, (usize, usize)> = BTreeMap::new();
    for c in &cells {
        for k in 0..=c.path.len() {
            let e = span
                .entry(c.path.get(..k).unwrap_or_default().to_vec())
                .or_insert((c.lo, c.hi));
            *e = (e.0.min(c.lo), e.1.max(c.hi));
        }
    }
    let mut g: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let link = |g: &mut Vec<BTreeSet<usize>>, a: usize, b: usize| {
        if a != b {
            if let Some(s) = g.get_mut(a) {
                s.insert(b);
            }
            if let Some(s) = g.get_mut(b) {
                s.insert(a);
            }
        }
    };
    for c in &cells {
        for i in c.lo..c.hi {
            for j in c.lo..c.hi {
                link(&mut g, i, j);
            }
            for k in 0..c.path.len() {
                let Some(&(mine_lo, mine_hi)) = span.get(c.path.get(..=k).unwrap_or_default())
                else {
                    continue;
                };
                let own = c.path.get(k).copied();
                for d in 0..BASE {
                    #[allow(clippy::cast_possible_truncation)] // BASE is 4
                    let d = d as u8;
                    if Some(d) == own {
                        continue;
                    }
                    let mut beside = c.path.get(..k).unwrap_or_default().to_vec();
                    beside.push(d);
                    let Some(&(lo, hi)) = span.get(&beside) else {
                        continue;
                    };
                    let (theirs, mine) = (hi - lo, mine_hi - mine_lo);
                    if theirs == 0 || mine == 0 {
                        continue;
                    }
                    let at = (i - mine_lo) * theirs / mine;
                    for x in 0..CONTACTS.min(theirs) {
                        link(&mut g, i, lo + (at + x) % theirs);
                    }
                }
            }
        }
    }
    g
}

/// The members of a call in the order of the cut, and who links to whom among
/// them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    /// The members, by place.
    pub members: Vec<PeerRef>,
    /// `links[i]`: the indexes into `members` that member `i` links to.
    pub links: Vec<BTreeSet<usize>>,
}

impl Plan {
    /// The plan of a call of `members`, in any order and named once or more.
    #[must_use]
    pub fn of(members: &[PeerRef]) -> Self {
        let mut sorted: Vec<(u64, PeerRef)> = members
            .iter()
            .map(|p| (place(p.0.as_bytes()), p.clone()))
            .collect();
        sorted.sort();
        sorted.dedup();
        let places: Vec<u64> = sorted.iter().map(|(at, _)| *at).collect();
        Self {
            links: links(&places),
            members: sorted.into_iter().map(|(_, p)| p).collect(),
        }
    }

    /// Whom `me` links to. Nobody, if `me` is not a member.
    #[must_use]
    pub fn links_of(&self, me: &PeerRef) -> Vec<PeerRef> {
        let Some(at) = self.members.iter().position(|p| p == me) else {
            return Vec::new();
        };
        self.links
            .get(at)
            .into_iter()
            .flatten()
            .filter_map(|i| self.members.get(*i).cloned())
            .collect()
    }

    /// How many links lie between member `from` and every member, by index:
    /// `None` where there is no way.
    #[must_use]
    pub fn hops_from(&self, from: usize) -> Vec<Option<u32>> {
        let mut d: Vec<Option<u32>> = vec![None; self.members.len()];
        let Some(first) = d.get_mut(from) else {
            return d;
        };
        *first = Some(0);
        let mut queue = std::collections::VecDeque::from([(from, 0u32)]);
        while let Some((u, du)) = queue.pop_front() {
            for v in self.links.get(u).into_iter().flatten() {
                if let Some(slot) = d.get_mut(*v) {
                    if slot.is_none() {
                        *slot = Some(du + 1);
                        queue.push_back((*v, du + 1));
                    }
                }
            }
        }
        d
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use super::*;

    /// The member list of the model: member `i` is `"member"` and `i` in eight
    /// bytes, its place the hash of that.
    fn model(n: u64) -> Vec<u64> {
        let mut v: Vec<u64> = (0..n)
            .map(|i| {
                let mut id = b"member".to_vec();
                id.extend_from_slice(&i.to_be_bytes());
                place(&id)
            })
            .collect();
        v.sort_unstable();
        v
    }

    /// The links as the model writes them down, hashed: one line a member,
    /// `i:j,k,...`, and the first sixteen hex digits of the SHA-256 of the lines.
    fn digest(g: &[BTreeSet<usize>]) -> String {
        let lines: Vec<String> = g
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let to: Vec<String> = s.iter().map(ToString::to_string).collect();
                format!("{i}:{}", to.join(","))
            })
            .collect();
        hex::encode(Sha256::digest(lines.join("\n").as_bytes()))[..16].to_owned()
    }

    fn farthest(g: &[BTreeSet<usize>]) -> u32 {
        let plan = Plan {
            members: (0..g.len()).map(|i| PeerRef::new(&i.to_string())).collect(),
            links: g.to_vec(),
        };
        (0..g.len())
            .map(|s| {
                plan.hops_from(s)
                    .into_iter()
                    .map(|d| d.expect("reached"))
                    .max()
                    .unwrap()
            })
            .max()
            .unwrap()
    }

    /// Would catch a cut or a choice of contacts that differs from the model's by
    /// one member: two devices that differ so ask each other for links the other
    /// does not keep. The numbers and the digests are the model's table T14.
    #[test]
    fn the_links_are_the_models() {
        for (n, least, most, far, want) in [
            (16u64, 15usize, 15usize, 1u32, "a8883ccd48783472"),
            (50, 16, 21, 2, "ae0997870cd1f573"),
            (101, 17, 34, 3, "899b0278e8e0cbda"),
            (256, 22, 31, 3, "93e96ffec27da4d2"),
        ] {
            let g = links(&model(n));
            let deg: Vec<usize> = g.iter().map(BTreeSet::len).collect();
            assert_eq!(
                (
                    *deg.iter().min().unwrap(),
                    *deg.iter().max().unwrap(),
                    farthest(&g)
                ),
                (least, most, far),
                "{n} members"
            );
            assert_eq!(digest(&g), want, "{n} members");
        }
    }

    /// Would catch a link that only one end names, a member linked to itself, a
    /// member of a cell not linked to another of it, a call of one cell that is
    /// not the call of today, and a larger call that links every pair after all
    /// or gives a member more links than a node holds. (A member alone in its
    /// part is a contact of everybody: at 17 one member has 16 links.)
    #[test]
    fn a_link_has_two_ends_and_a_small_call_links_every_pair() {
        for n in [1u64, 2, 16, 17, 33, 50, 101, 200] {
            let g = links(&model(n));
            for (i, s) in g.iter().enumerate() {
                assert!(!s.contains(&i), "{n}: {i} links to itself");
                for j in s {
                    assert!(g[*j].contains(&i), "{n}: {i} names {j} alone");
                }
            }
            if n <= CELL as u64 {
                assert!(g.iter().all(|s| s.len() as u64 == n - 1), "{n}");
            } else {
                assert!(
                    g.iter().any(|s| (s.len() as u64) < n - 1),
                    "{n}: every pair is linked"
                );
                assert!(
                    g.iter().all(|s| s.len() <= crate::call::recv::MAX_LINKS),
                    "{n}: more links than a node holds"
                );
            }
        }
    }

    /// Would catch a plan that depends on the order the members are named in, or
    /// that counts a member named twice as two.
    #[test]
    fn the_plan_is_of_the_set_of_members() {
        let names: Vec<PeerRef> = (0..60)
            .map(|i| PeerRef::new(&format!("urn:m:{i}")))
            .collect();
        let mut other = names.clone();
        other.reverse();
        other.push(names[7].clone());
        let (a, b) = (Plan::of(&names), Plan::of(&other));
        assert_eq!(a, b);
        assert_eq!(a.members.len(), 60);
        let me = &names[3];
        let mine = a.links_of(me);
        assert!(!mine.contains(me) && mine.len() < 59 && mine.len() >= CELL - 1 - 12);
        for p in &mine {
            assert!(a.links_of(p).contains(me), "a link has two ends");
        }
        assert!(a.links_of(&PeerRef::new("nobody")).is_empty());
    }

    /// Would catch a cut that never ends where more members than a cell holds
    /// share one place.
    #[test]
    fn members_with_one_place_are_one_cell() {
        let g = links(&[7u64; 40]);
        assert!(g.iter().all(|s| s.len() == 39));
    }
}
