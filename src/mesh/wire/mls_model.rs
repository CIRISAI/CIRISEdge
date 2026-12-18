//! The store double's reading of MLS rows, in the Kernel's terms (0.6.22, CC
//! v1.0-rc23-pre16, 5.1 "A reader's start"): which Welcomes count for a
//! reader, which give it a start, which Commits stand and which are the
//! head. The wire's double ([`super::tests`]) maps the rows it holds onto
//! this model; the Kernel's fixture (`mls_model_kernel.rs`) maps its cases
//! onto it. Nothing here is the runtime's: at the pin persist's reads answer
//! these questions and this module goes.
//!
//! Rows are named by strings; a row's causal past is every row it names, and
//! theirs, transitively.

#![allow(clippy::too_many_lines)]

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::rooms::mls::test_support::member_of;

/// What a model row is.
#[derive(Clone, Debug)]
pub(crate) enum Kind {
    /// An `mls:commit` row.
    Commit {
        /// The group it is of (gen, and call where there is one).
        group: String,
        /// The MLS generation its `mls` states.
        gen: u64,
        /// `refs.prev`.
        prev: Option<String>,
        /// `refs.further_prev`.
        further: Vec<String>,
        /// `refs.also.cites`.
        cites: Vec<String>,
        /// The device keys of the tree it leaves, where the reader states it.
        leaves: Option<Vec<String>>,
        /// Its asserted instant.
        at: u64,
    },
    /// An `mls:welcome` row for `sub`, citing the Commit `cites`.
    Welcome { sub: String, cites: String },
    /// An `mls:key_package` row.
    KeyPackage,
    /// A leaf vouch for the leaf `leaf`, in force over `[from, until)`.
    Vouch { leaf: String, from: u64, until: u64 },
    /// A `withdraws` row of the row `target`.
    Withdraw { target: String },
    /// A key revocation of `key`, ending the rows in `ends`.
    Revoke { key: String, ends: Vec<String> },
    /// A `membership:acceptance` row (an ask, CC 5.1 "Asked").
    Accept,
    /// A roster version stating the MLS generation `gen`.
    RosterVersion { gen: u64 },
    /// Any other row: it names rows and nothing more.
    Other,
}

/// One row the reader holds.
#[derive(Clone, Debug)]
pub(crate) struct Row {
    pub(crate) id: String,
    pub(crate) signer: String,
    /// The rows it names (its causal-past parents).
    pub(crate) names: Vec<String>,
    pub(crate) kind: Kind,
}

/// Who is seated at a Commit's roster head.
#[derive(Clone, Debug)]
pub(crate) enum Seated {
    Keys(BTreeSet<String>),
    Wait(String),
}

/// An answer, or the row it waits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Read<T> {
    Answer(T),
    Wait(String),
}

/// The head of a group's Commits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Head {
    Empty,
    One(String),
    Fork(BTreeSet<String>),
    Wait(String),
}

/// The rows one reader holds.
#[derive(Clone, Debug, Default)]
pub(crate) struct Model {
    pub(crate) rows: BTreeMap<String, Row>,
    /// Seating at a Commit's roster head; a Commit not listed seats everyone
    /// (the wire's double states no seats).
    pub(crate) seated: BTreeMap<String, Seated>,
}

impl Model {
    pub(crate) fn add(&mut self, r: Row) {
        self.rows.insert(r.id.clone(), r);
    }

    fn commit(&self, id: &str) -> Option<(&Row, &Kind)> {
        self.rows.get(id).and_then(|r| match &r.kind {
            k @ Kind::Commit { .. } => Some((r, k)),
            _ => None,
        })
    }

    /// Every row a row names, its own refs included.
    fn parents(r: &Row) -> Vec<&String> {
        let mut out: Vec<&String> = r.names.iter().collect();
        match &r.kind {
            Kind::Commit {
                prev,
                further,
                cites,
                ..
            } => {
                out.extend(prev.iter());
                out.extend(further.iter());
                out.extend(cites.iter());
            }
            Kind::Welcome { cites, .. } => out.push(cites),
            Kind::Withdraw { target } => out.push(target),
            _ => {}
        }
        out
    }

    /// The strict causal past of `id`: every row it names, transitively (an
    /// unheld row is in it by name, and names nothing).
    pub(crate) fn past(&self, id: &str) -> HashSet<String> {
        let mut seen = HashSet::new();
        let mut todo: Vec<String> = self
            .rows
            .get(id)
            .map(|r| Self::parents(r).into_iter().cloned().collect())
            .unwrap_or_default();
        while let Some(x) = todo.pop() {
            if !seen.insert(x.clone()) {
                continue;
            }
            if let Some(r) = self.rows.get(&x) {
                todo.extend(Self::parents(r).into_iter().cloned());
            }
        }
        seen
    }

    fn is_mine(me: &BTreeSet<String>, signer: &str) -> bool {
        me.contains(signer)
    }

    /// The KeyPackage rows `who` signed.
    fn packages_of(&self, who: &BTreeSet<String>) -> HashSet<&str> {
        self.rows
            .values()
            .filter(|r| matches!(r.kind, Kind::KeyPackage) && Self::is_mine(who, &r.signer))
            .map(|r| r.id.as_str())
            .collect()
    }

    /// Whether the vouch row `v` has ended in the past `past` (its
    /// withdrawal, or a revocation of its signer's key naming it).
    fn ended_in(&self, v: &Row, past: &HashSet<String>) -> bool {
        past.iter()
            .filter_map(|p| self.rows.get(p))
            .any(|p| match &p.kind {
                Kind::Withdraw { target } => *target == v.id && p.signer == v.signer,
                Kind::Revoke { key, ends } => *key == v.signer && ends.contains(&v.id),
                _ => false,
            })
    }

    /// CC M13: whether the Welcome `w` counts for its joiner, as the Kernel's
    /// `welcome_counts` reads it: the cited Commit held, signed by the
    /// Welcome's signer, citing a KeyPackage of the joiner, the joiner seated
    /// at its roster head, and every leaf of its tree vouched by a vouch in
    /// force at its instant that has not ended in its past. A tree the reader
    /// does not state does not count (Kernel 0.6.22 `Stands::core`: no tree,
    /// "does not stand"), never "skip the tree checks".
    pub(crate) fn welcome_counts(&self, w: &str) -> Read<bool> {
        let Some(wr) = self.rows.get(w) else {
            return Read::Wait(w.to_owned());
        };
        let Kind::Welcome { sub, cites } = &wr.kind else {
            return Read::Answer(false);
        };
        let Some((
            c,
            Kind::Commit {
                cites: ccites,
                leaves,
                at,
                ..
            },
        )) = self.commit(cites)
        else {
            return Read::Wait(cites.clone());
        };
        if c.signer != wr.signer {
            return Read::Answer(false);
        }
        // The joiner is the member, and the package is one of its devices'.
        let of_joiner = |k: &String| {
            self.rows.get(k).is_some_and(|r| {
                matches!(r.kind, Kind::KeyPackage) && member_of(&r.signer) == sub.as_str()
            })
        };
        if !ccites.iter().any(of_joiner) {
            return Read::Answer(false);
        }
        match self.seated.get(&c.id) {
            Some(Seated::Wait(x)) => return Read::Wait(x.clone()),
            Some(Seated::Keys(k)) if !k.contains(sub) => return Read::Answer(false),
            _ => {}
        }
        let Some(leaves) = leaves else {
            return Read::Answer(false);
        };
        let past = self.past(&c.id);
        for leaf in leaves {
            let vouched = self.rows.values().any(|v| match &v.kind {
                Kind::Vouch {
                    leaf: l,
                    from,
                    until,
                } => l == leaf && *from <= *at && *at < *until && !self.ended_in(v, &past),
                _ => false,
            });
            if !vouched {
                return Read::Answer(false);
            }
        }
        Read::Answer(true)
    }

    /// THE start reading (Kernel 0.6.22 `welcome_starts`; CC pre16 5.1, "A
    /// reader's start"): a Welcome that counts gives the reader `me` a start
    /// by one of three arms. It does not ask whether the cited Commit's
    /// `prev`/`further_prev` rows are held: that wait is the device's
    /// (pre16), not part of the reading.
    pub(crate) fn welcome_starts(&self, w: &str, me: &BTreeSet<String>) -> Read<bool> {
        let Some(Kind::Welcome { sub, cites }) = self.rows.get(w).map(|r| &r.kind) else {
            return Read::Wait(w.to_owned());
        };
        if !me.iter().any(|d| member_of(d) == sub.as_str()) {
            return Read::Answer(false);
        }
        match self.welcome_counts(w) {
            Read::Answer(true) => {}
            other => return other,
        }
        let Some((_, Kind::Commit { group, .. })) = self.commit(cites) else {
            return Read::Wait(cites.clone());
        };
        Read::Answer(
            self.joiner(me, group) || self.asked(me, cites) || self.acknowledged(me, cites),
        )
    }

    /// Arm "Joiner": the reader signed no Commit of the group and no row that
    /// has in its causal past a Commit of the group citing a KeyPackage it
    /// signed.
    fn joiner(&self, me: &BTreeSet<String>, group: &str) -> bool {
        let pkgs = self.packages_of(me);
        let of_group = |id: &str| match self.commit(id) {
            Some((_, Kind::Commit { group: g, .. })) => g == group,
            _ => false,
        };
        let cites_mine = |id: &str| match self.commit(id) {
            Some((_, Kind::Commit { cites, .. })) => {
                cites.iter().any(|k| pkgs.contains(k.as_str()))
            }
            _ => false,
        };
        !self
            .rows
            .values()
            .filter(|r| Self::is_mine(me, &r.signer))
            .any(|r| {
                (matches!(r.kind, Kind::Commit { .. }) && of_group(&r.id))
                    || self
                        .past(&r.id)
                        .iter()
                        .any(|p| of_group(p) && cites_mine(p))
            })
    }

    /// Arm "Asked": the cited Commit has in its past an ask of the reader (its
    /// acceptance, or its withdrawal of its own vouch) that is not answered
    /// (pre16: by a Commit citing its KeyPackage that stands for it by the
    /// reading that uses no start, or that is in the cited Commit's past), and
    /// the reader has signed no row with that ask in its past.
    fn asked(&self, me: &BTreeSet<String>, cited: &str) -> bool {
        let pkgs = self.packages_of(me);
        let cited_past = self.past(cited);
        let asks = cited_past
            .iter()
            .filter_map(|p| self.rows.get(p))
            .filter(|a| {
                Self::is_mine(me, &a.signer)
                    && match &a.kind {
                        Kind::Accept => true,
                        Kind::Withdraw { target } => self
                            .rows
                            .get(target)
                            .is_some_and(|v| matches!(v.kind, Kind::Vouch { .. })),
                        _ => false,
                    }
            });
        for a in asks {
            let answered = self.rows.values().any(|e| match &e.kind {
                Kind::Commit { cites, .. } if e.id != cited => {
                    cites.iter().any(|k| pkgs.contains(k.as_str()))
                        && self.past(&e.id).contains(&a.id)
                        && (cited_past.contains(&e.id)
                            || self.stands_with(&e.id, &BTreeSet::new(), 0) == Read::Answer(true))
                }
                _ => false,
            });
            if answered {
                continue;
            }
            let signed_after = self
                .rows
                .values()
                .filter(|r| r.id != a.id && Self::is_mine(me, &r.signer))
                .any(|r| self.past(&r.id).contains(&a.id));
            if !signed_after {
                return true;
            }
        }
        false
    }

    /// Arm "Acknowledged": the reader signed a row with the cited Commit in
    /// its past.
    fn acknowledged(&self, me: &BTreeSet<String>, cited: &str) -> bool {
        self.rows
            .values()
            .filter(|r| Self::is_mine(me, &r.signer))
            .any(|r| self.past(&r.id).contains(cited))
    }

    /// The Commits cited by every Welcome that gives `me` a start.
    pub(crate) fn starts(&self, me: &BTreeSet<String>) -> BTreeSet<String> {
        self.rows
            .values()
            .filter_map(|r| match &r.kind {
                Kind::Welcome { cites, .. }
                    if self.welcome_starts(&r.id, me) == Read::Answer(true) =>
                {
                    Some(cites.clone())
                }
                _ => None,
            })
            .collect()
    }

    /// The highest MLS generation a held roster version states.
    fn roster_gen(&self) -> Option<(u64, Vec<&str>)> {
        let gen = self
            .rows
            .values()
            .filter_map(|r| match r.kind {
                Kind::RosterVersion { gen } => Some(gen),
                _ => None,
            })
            .max()?;
        let at: Vec<&str> = self
            .rows
            .values()
            .filter(|r| matches!(r.kind, Kind::RosterVersion { gen: g } if g == gen))
            .map(|r| r.id.as_str())
            .collect();
        Some((gen, at))
    }

    /// Whether `c` stands for a reader whose starts are `starts`: held; a
    /// Commit of an earlier generation than a held roster version states
    /// stands only in that version's past (CC 5.1, "The end of a group"); a
    /// start stands on its own tree; any other stands where every Commit it
    /// names stands and the reader states its tree.
    pub(crate) fn stands_with(
        &self,
        c: &str,
        starts: &BTreeSet<String>,
        depth: usize,
    ) -> Read<bool> {
        let Some((
            _,
            Kind::Commit {
                prev,
                further,
                leaves,
                gen,
                ..
            },
        )) = self.commit(c)
        else {
            return Read::Wait(c.to_owned());
        };
        if depth > 256 {
            return Read::Answer(false);
        }
        if let Some((g, versions)) = self.roster_gen() {
            if *gen < g && !versions.iter().any(|v| self.past(v).contains(c)) {
                return Read::Answer(false);
            }
        }
        if starts.contains(c) {
            return Read::Answer(leaves.is_some());
        }
        if let Some(n) = prev {
            match self.stands_with(n, starts, depth + 1) {
                Read::Answer(true) => {}
                other => return other,
            }
        }
        // CC 5.1 "A reader's start" (ruled 2026-12-18): for a reader with
        // starts, a `further_prev` whose line reaches none of them (another
        // branch, from before its join) is not read for its tree: it need only
        // be held. One on a start's line is read as any other.
        for n in further {
            if !starts.is_empty() && !self.reaches_start(n, starts) {
                if self.commit(n).is_none() {
                    return Read::Wait(n.clone());
                }
                continue;
            }
            match self.stands_with(n, starts, depth + 1) {
                Read::Answer(true) => {}
                other => return other,
            }
        }
        Read::Answer(leaves.is_some())
    }

    /// Whether `c`'s `prev` chain (itself included) reaches one of `starts`.
    fn reaches_start(&self, c: &str, starts: &BTreeSet<String>) -> bool {
        let mut at = Some(c.to_owned());
        let mut seen = BTreeSet::new();
        while let Some(r) = at {
            if starts.contains(&r) {
                return true;
            }
            if !seen.insert(r.clone()) {
                return false;
            }
            at = match self.commit(&r) {
                Some((_, Kind::Commit { prev, .. })) => prev.clone(),
                _ => None,
            };
        }
        false
    }

    /// [`Self::stands_with`] the reader's own starts.
    pub(crate) fn stands(&self, c: &str, me: &BTreeSet<String>) -> Read<bool> {
        self.stands_with(c, &self.starts(me), 0)
    }

    /// The head over the Commits `ids` for `me`: the standing ones that no
    /// shadowing standing one names. A start that stands only as a start (not
    /// by its ancestors) shadows none of what it names (CC 5.1 (i)).
    pub(crate) fn head(&self, ids: &[String], me: &BTreeSet<String>) -> Head {
        let starts = self.starts(me);
        let mut up = Vec::new();
        let mut waits = BTreeSet::new();
        for id in ids {
            match self.stands_with(id, &starts, 0) {
                Read::Answer(true) => up.push(id.clone()),
                Read::Answer(false) => {}
                Read::Wait(x) => {
                    waits.insert(x);
                }
            }
        }
        if up.is_empty() {
            return waits.into_iter().next().map_or(Head::Empty, Head::Wait);
        }
        let mut shadowed = HashSet::new();
        for id in &up {
            let Some((_, Kind::Commit { prev, further, .. })) = self.commit(id) else {
                continue;
            };
            if starts.contains(id) {
                let mut without = starts.clone();
                without.remove(id);
                if self.stands_with(id, &without, 0) != Read::Answer(true) {
                    continue;
                }
            }
            shadowed.extend(prev.iter().chain(further).cloned());
        }
        let heads: BTreeSet<String> = up.into_iter().filter(|r| !shadowed.contains(r)).collect();
        match heads.len() {
            0 => Head::Empty,
            1 => Head::One(heads.into_iter().next().expect("one")),
            _ => Head::Fork(heads),
        }
    }

    /// The leaves `c` adds and removes for `me`: against its `prev`'s tree,
    /// or, for a start, against no tree.
    pub(crate) fn delta(&self, c: &str, me: &BTreeSet<String>) -> Read<(Vec<String>, Vec<String>)> {
        let Some((_, Kind::Commit { prev, leaves, .. })) = self.commit(c) else {
            return Read::Wait(c.to_owned());
        };
        let Some(after) = leaves else {
            return Read::Answer((Vec::new(), Vec::new()));
        };
        let before: Vec<String> = if self.starts(me).contains(c) {
            Vec::new()
        } else {
            match prev.as_ref().map(|p| self.commit(p)) {
                Some(Some((
                    _,
                    Kind::Commit {
                        leaves: Some(l), ..
                    },
                ))) => l.clone(),
                Some(None) => return Read::Wait(prev.clone().expect("named")),
                Some(Some(_)) | None => Vec::new(),
            }
        };
        let adds = after
            .iter()
            .filter(|l| !before.contains(l))
            .cloned()
            .collect();
        let removes = before
            .iter()
            .filter(|l| !after.contains(l))
            .cloned()
            .collect();
        Read::Answer((adds, removes))
    }
}
