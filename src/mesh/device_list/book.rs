//! When a contact asks for a device list: the bounded book behind
//! `mesh::device_list`, with time passed in and no I/O.
//!
//! An ask is owed to a linked node for one of two reasons: the store ties
//! that node to a person whose list rows it lacks, or the node sent a notice.
//!
//! * One ask runs at a time per linked node, so per person and node too.
//! * Asks led by notices are spaced per node: [`BookConfig::gap_ms`], doubled
//!   while notices keep coming, up to [`BookConfig::notice_gap_max_ms`]. A
//!   notice while its ask runs is owed one more ask after it.
//! * An ask that failed is repeated after [`BookConfig::gap_ms`], doubled up
//!   to [`BookConfig::max_gap_ms`]. One that brought the whole list while
//!   rows are lacking still (the store may name rows it holds and waits on)
//!   is repeated no sooner than [`BookConfig::again_ms`].
//! * A node that answers `no_handler` is left alone for that link's life.
//!
//! **An untied ask** is one led by a notice from a node the store does not tie
//! to the person it names. It must not tell that node whether this one knows
//! the person, or a stranger could send notices with names and read our
//! contacts off the asks. So nothing about the person is looked at: `seen` is
//! always null, the timing and the repeats depend only on the node and its
//! answers, and rows lacking never add an ask. One waits per node at most; a
//! newer notice takes its place.
//!
//! **Contacts first.** Asks to a contact's node about its person have places
//! of their own ([`BookConfig::running`]). Every other ask, untied or to a
//! node of somebody who is no contact, shares a small budget for the whole
//! node ([`BookConfig::other_running`], [`BookConfig::other_per_min`]). And of
//! the persons rows are lacking of, which strangers can add to, at most
//! [`BookConfig::persons`] are kept: those of linked contacts first, then
//! those of other linked nodes.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash as _, Hasher as _};
use std::sync::Arc;

use super::{After, Assembler};
use crate::mesh::link::LinkHandle;
use crate::store_port::{DeviceListMissing, PeerRef, RowId};

/// The book's limits.
#[derive(Debug, Clone)]
pub struct BookConfig {
    /// The first gap between two asks, in milliseconds.
    pub gap_ms: u64,
    /// The longest gap between two asks while one fails or rows are lacking.
    pub max_gap_ms: u64,
    /// The longest gap between two asks led by notices.
    pub notice_gap_max_ms: u64,
    /// The least time before a node that just gave its whole list is asked
    /// again for rows lacking still.
    pub again_ms: u64,
    /// Most asks to contacts' nodes running at once.
    pub running: usize,
    /// Most other asks running at once.
    pub other_running: usize,
    /// Most other asks begun in a minute, repeats included.
    pub other_per_min: usize,
    /// How often an untied ask that fails is made in all.
    pub untied_tries: u32,
    /// Most lists remembered as seen.
    pub seen: usize,
    /// Most persons with rows lacking kept from one reading.
    pub persons: usize,
}

impl Default for BookConfig {
    fn default() -> Self {
        Self {
            gap_ms: 2_000,
            max_gap_ms: 15 * 60 * 1_000,
            notice_gap_max_ms: 60_000,
            again_ms: 60_000,
            running: 4,
            other_running: 2,
            other_per_min: 6,
            untied_tries: 3,
            seen: 4_096,
            persons: 256,
        }
    }
}

/// The window [`BookConfig::other_per_min`] counts in.
const MINUTE_MS: u64 = 60_000;

/// Where an ask that did not finish goes on.
#[derive(Debug, Clone, Default)]
pub struct Resume {
    /// The next `after`.
    pub after: Option<After>,
    /// The list hash its first answer named.
    pub list: Option<[u8; 32]>,
    /// The row being put together.
    pub asm: Assembler,
    /// Statements the store could not keep yet.
    pub unkept: Vec<(RowId, Arc<[u8]>)>,
    /// A statement was given up on that the store may keep later.
    pub lossy: bool,
}

/// An ask to make now.
#[derive(Debug)]
pub struct Start {
    /// Names the run for [`AskBook::end`].
    pub id: u64,
    /// The node asked.
    pub peer: PeerRef,
    /// Its link.
    pub link: LinkHandle,
    /// The person.
    pub person: PeerRef,
    /// Whether the store ties the node to the person.
    pub tied: bool,
    /// The list last taken from this node, when it is worth naming.
    pub seen: Option<[u8; 32]>,
    /// Where to go on.
    pub resume: Resume,
}

/// How a run ended.
#[derive(Debug)]
pub enum End {
    /// The node answered to the end. `list` is the list's hash (`None` for the
    /// empty answer); `kept` is whether every statement of it is settled here.
    Done {
        /// The list's hash.
        list: Option<[u8; 32]>,
        /// Whether it may be named as seen.
        kept: bool,
    },
    /// Stopped before the end; `got` is whether it got any answer.
    Short {
        /// Where to go on.
        resume: Box<Resume>,
        /// Whether it moved on.
        got: bool,
    },
    /// The node does not know the request.
    NoHandler,
}

#[allow(clippy::struct_excessive_bools)] // independent facts of one ask
#[derive(Debug)]
struct Job {
    person: PeerRef,
    tied: bool,
    due_ms: u64,
    gap_ms: u64,
    tries: u32,
    /// Led by a notice: begun no sooner than the node's notice spacing.
    noticed: bool,
    /// A notice led it and it has not finished since: rows no longer lacking
    /// do not end it.
    wanted: bool,
    /// Its run is under way: not due until that ends.
    running: bool,
    resume: Resume,
    /// The list every notice since the run began named, and whether one
    /// named none or another: notices of the list being fetched (a second
    /// link's repeat) keep the run's place; any other starts it over.
    noticed_as: Option<[u8; 32]>,
    noticed_other: bool,
}

#[derive(Debug)]
struct Node {
    link: LinkHandle,
    stopped: bool,
    /// What the store names the node by: itself, its person.
    names: Vec<Arc<str>>,
    /// Whether the store says it is a contact's.
    contact: bool,
    notice_gap_ms: u64,
    last_notice_ms: Option<u64>,
    jobs: Vec<Job>,
    /// The run under way, and its person.
    running: Option<(u64, PeerRef)>,
}

#[derive(Debug, Clone, Copy)]
struct Seen {
    list: [u8; 32],
    /// What was lacking of the person when the list was taken. Something
    /// else lacking now: the list is asked for whole again.
    lacking: Option<u64>,
}

/// The book. See the module docs.
#[derive(Debug)]
pub struct AskBook {
    cfg: BookConfig,
    nodes: HashMap<PeerRef, Node>,
    /// The persons rows are lacking of, with what is lacking.
    missing: HashMap<PeerRef, u64>,
    /// Per person AND node: a removed device with the old list and a server
    /// with the new one do not undo each other.
    seen: HashMap<(PeerRef, PeerRef), Seen>,
    seen_order: VecDeque<(PeerRef, PeerRef)>,
    /// More persons had rows lacking than are kept.
    cut: bool,
    /// The runs under way: the node, whether tied, whether a contact's.
    runs: HashMap<u64, (PeerRef, bool, bool)>,
    others_begun: VecDeque<u64>,
    next_id: u64,
}

fn lacking_of(rows: &[RowId]) -> u64 {
    let mut h = DefaultHasher::new();
    rows.hash(&mut h);
    h.finish()
}

impl Node {
    /// Owe the node an ask about each person it is tied to that rows are
    /// lacking of, unless it is asked about them already.
    fn ask_lacking(&mut self, missing: &HashMap<PeerRef, u64>, gap_ms: u64, now_ms: u64) {
        if self.stopped {
            return;
        }
        for name in &self.names {
            let person = PeerRef(Arc::clone(name));
            if missing.contains_key(&person)
                && !self.jobs.iter().any(|j| j.tied && j.person == person)
            {
                self.jobs.push(Job {
                    person,
                    tied: true,
                    due_ms: now_ms,
                    gap_ms,
                    tries: 0,
                    noticed: false,
                    wanted: false,
                    running: false,
                    resume: Resume::default(),
                    noticed_as: None,
                    noticed_other: false,
                });
            }
        }
    }
}

impl AskBook {
    /// An empty book.
    #[must_use]
    pub fn new(cfg: BookConfig) -> Self {
        Self {
            cfg,
            nodes: HashMap::new(),
            missing: HashMap::new(),
            seen: HashMap::new(),
            seen_order: VecDeque::new(),
            cut: false,
            runs: HashMap::new(),
            others_begun: VecDeque::new(),
            next_id: 0,
        }
    }

    /// The nodes linked now, each with its link. Returns those whose link is
    /// new. A node whose link was replaced keeps what it is owed; one that is
    /// gone is owed nothing (its next link asks again).
    pub fn linked(&mut self, now: &HashMap<PeerRef, LinkHandle>) -> Vec<PeerRef> {
        self.nodes.retain(|p, _| now.contains_key(p));
        let mut fresh = Vec::new();
        for (peer, link) in now {
            match self.nodes.get_mut(peer) {
                Some(n) if n.link == *link => {}
                Some(n) => {
                    n.link = *link;
                    n.stopped = false;
                    fresh.push(peer.clone());
                }
                None => {
                    self.nodes.insert(
                        peer.clone(),
                        Node {
                            link: *link,
                            stopped: false,
                            names: Vec::new(),
                            contact: false,
                            notice_gap_ms: self.cfg.gap_ms,
                            last_notice_ms: None,
                            jobs: Vec::new(),
                            running: None,
                        },
                    );
                    fresh.push(peer.clone());
                }
            }
        }
        fresh
    }

    /// The nodes linked now.
    #[must_use]
    pub fn peers(&self) -> Vec<PeerRef> {
        self.nodes.keys().cloned().collect()
    }

    /// What the store lacks now. Returns whether that changed. Persons whose
    /// linked nodes are known already are asked about from `now_ms` on.
    pub fn set_missing(&mut self, missing: &[DeviceListMissing], now_ms: u64) -> bool {
        let mut linked: HashMap<&str, bool> = HashMap::new();
        for n in self.nodes.values() {
            for name in &n.names {
                *linked.entry(name).or_default() |= n.contact;
            }
        }
        // Contacts' persons, then other linked ones, then the rest, each in
        // the store's order.
        let mut ranked: Vec<(u8, &DeviceListMissing)> = missing
            .iter()
            .map(|m| {
                let rank = match linked.get(&*m.person.0) {
                    Some(true) => 0,
                    Some(false) => 1,
                    None => 2,
                };
                (rank, m)
            })
            .collect();
        ranked.sort_by_key(|(rank, _)| *rank);
        self.cut = ranked.len() > self.cfg.persons;
        let now: HashMap<PeerRef, u64> = ranked
            .into_iter()
            .take(self.cfg.persons)
            .map(|(_, m)| (m.person.clone(), lacking_of(&m.rows)))
            .collect();
        if now == self.missing {
            return false;
        }
        self.missing = now;
        let missing = &self.missing;
        for n in self.nodes.values_mut() {
            // Asked for only because rows were lacking, and they no longer are.
            n.jobs
                .retain(|j| !j.tied || j.wanted || j.running || missing.contains_key(&j.person));
            n.ask_lacking(missing, self.cfg.gap_ms, now_ms);
        }
        true
    }

    /// Whether persons were left out of the last reading, so nodes tied since
    /// may change who is kept.
    #[must_use]
    pub fn cut(&self) -> bool {
        self.cut
    }

    /// Whether anything is lacking.
    #[must_use]
    pub fn lacks(&self) -> bool {
        !self.missing.is_empty()
    }

    /// Whether rows are lacking of a person no linked node is asked about.
    #[must_use]
    pub fn unasked(&self) -> bool {
        self.missing.keys().any(|p| {
            !self.nodes.values().any(|n| {
                n.jobs.iter().any(|j| j.tied && j.person == *p)
                    || n.running.as_ref().is_some_and(|(_, r)| r == p)
            })
        })
    }

    /// The store names `names` for the linked node `peer` (itself, its
    /// person), and says whether it is a contact's: it is asked about each of
    /// them rows are lacking of.
    pub fn tie(&mut self, peer: &PeerRef, names: &[Arc<str>], contact: bool, now_ms: u64) {
        if let Some(n) = self.nodes.get_mut(peer) {
            n.names = names.to_vec();
            n.contact = contact;
            n.ask_lacking(&self.missing, self.cfg.gap_ms, now_ms);
        }
    }

    /// `peer` sent a notice about `person`; `tied` is whether the store ties
    /// it to that person. Returns whether an ask is owed for it.
    pub fn notice(&mut self, peer: &PeerRef, person: &PeerRef, tied: bool, now_ms: u64) -> bool {
        self.notice_of(peer, person, tied, None, now_ms)
    }

    /// [`Self::notice`], naming the hash of the list the notice is of
    /// (`None`: not said).
    pub fn notice_of(
        &mut self,
        peer: &PeerRef,
        person: &PeerRef,
        tied: bool,
        list: Option<[u8; 32]>,
        now_ms: u64,
    ) -> bool {
        let gap_ms = self.cfg.gap_ms;
        let Some(n) = self.nodes.get_mut(peer) else {
            return false;
        };
        if n.stopped {
            return false;
        }
        let due_ms = n
            .last_notice_ms
            .map_or(now_ms, |t| now_ms.max(t.saturating_add(n.notice_gap_ms)));
        if tied {
            if let Some(j) = n.jobs.iter_mut().find(|j| j.tied && j.person == *person) {
                match (list, j.noticed_as) {
                    (Some(l), None) if !j.noticed_other => j.noticed_as = Some(l),
                    (Some(l), Some(was)) if l == was => {}
                    _ => j.noticed_other = true,
                }
                j.noticed = true;
                j.wanted = true;
                j.due_ms = j.due_ms.min(due_ms);
                j.gap_ms = gap_ms;
                return true;
            }
        } else {
            // The newest named person takes the place of any before it.
            n.jobs.retain(|j| j.tied);
        }
        n.jobs.push(Job {
            person: person.clone(),
            tied,
            due_ms,
            gap_ms,
            tries: 0,
            noticed: true,
            wanted: true,
            running: false,
            resume: Resume::default(),
            noticed_as: list,
            noticed_other: list.is_none(),
        });
        true
    }

    /// When a run of this sort may begin: now (0), when the budget of the
    /// others frees, or (`None`) when a run ends.
    fn opens_at(&self, contact: bool) -> Option<u64> {
        let running = self.runs.values().filter(|(_, _, c)| *c == contact).count();
        if contact {
            return (running < self.cfg.running).then_some(0);
        }
        if running >= self.cfg.other_running {
            return None;
        }
        if self.others_begun.len() < self.cfg.other_per_min {
            return Some(0);
        }
        self.others_begun.front().map(|t| t + MINUTE_MS)
    }

    /// The soonest an ask may begin; `None` while none is owed or every place
    /// is taken (the end of a run frees one).
    #[must_use]
    pub fn next_due(&self) -> Option<u64> {
        let (contact, other) = (self.opens_at(true), self.opens_at(false));
        self.nodes
            .values()
            .filter(|n| n.running.is_none())
            .flat_map(|n| n.jobs.iter().map(move |j| (n.contact && j.tied, j)))
            .filter_map(|(c, j)| Some(j.due_ms.max(if c { contact? } else { other? })))
            .min()
    }

    /// The next ask to make at `now_ms`, if one is due.
    pub fn start(&mut self, now_ms: u64) -> Option<Start> {
        while self
            .others_begun
            .front()
            .is_some_and(|t| now_ms >= t + MINUTE_MS)
        {
            self.others_begun.pop_front();
        }
        let open = |at: Option<u64>| at.is_some_and(|t| t <= now_ms);
        let (contact, other) = (open(self.opens_at(true)), open(self.opens_at(false)));
        let (peer, at) = self
            .nodes
            .iter()
            .filter(|(_, n)| n.running.is_none())
            .flat_map(|(p, n)| {
                n.jobs
                    .iter()
                    .enumerate()
                    .map(move |(i, j)| (p, i, j, n.contact && j.tied))
            })
            .filter(|(_, _, j, c)| j.due_ms <= now_ms && if *c { contact } else { other })
            .min_by(|a, b| (a.2.due_ms, a.0).cmp(&(b.2.due_ms, b.0)))
            .map(|(p, i, _, _)| (p.clone(), i))?;
        self.next_id += 1;
        let id = self.next_id;
        let n = self.nodes.get_mut(&peer)?;
        let mut job = n.jobs.remove(at);
        if job.noticed {
            // Notices that keep coming are answered ever more slowly.
            n.notice_gap_ms = match n.last_notice_ms {
                Some(t) if now_ms < t.saturating_add(2 * n.notice_gap_ms) => {
                    (2 * n.notice_gap_ms).min(self.cfg.notice_gap_max_ms)
                }
                _ => self.cfg.gap_ms,
            };
            n.last_notice_ms = Some(now_ms);
        }
        n.running = Some((id, job.person.clone()));
        let link = n.link;
        let contact = n.contact && job.tied;
        self.runs.insert(id, (peer.clone(), job.tied, contact));
        if !contact {
            self.others_begun.push_back(now_ms);
        }
        let seen = if job.tied {
            let lacking = self.missing.get(&job.person).copied();
            self.seen
                .get(&(job.person.clone(), peer.clone()))
                .filter(|s| lacking.is_none() || s.lacking == lacking)
                .map(|s| s.list)
        } else {
            None
        };
        let out = Start {
            id,
            peer: peer.clone(),
            link,
            person: job.person.clone(),
            tied: job.tied,
            seen,
            resume: std::mem::take(&mut job.resume),
        };
        // Kept, not due, until the run ends: its gap and tries go on.
        job.due_ms = u64::MAX;
        job.noticed = false;
        job.noticed_as = None;
        job.noticed_other = false;
        job.running = true;
        job.tries += 1;
        if let Some(n) = self.nodes.get_mut(&peer) {
            n.jobs.push(job);
        }
        Some(out)
    }

    /// A run ended.
    pub fn end(&mut self, id: u64, end: End, now_ms: u64) {
        let Some((peer, tied, _)) = self.runs.remove(&id) else {
            return;
        };
        let Some(n) = self.nodes.get_mut(&peer) else {
            return;
        };
        let Some((_, person)) = n.running.take_if(|(r, _)| *r == id) else {
            return;
        };
        if matches!(end, End::NoHandler) {
            n.stopped = true;
            n.jobs.clear();
            return;
        }
        let job = n
            .jobs
            .iter()
            .position(|j| j.tied == tied && j.person == person)
            .map(|i| n.jobs.remove(i));
        let lacking = self.missing.get(&person).copied();
        if let End::Done { list, kept: true } = &end {
            // Kept from an untied ask too (never named in one): once the list
            // ties the node to the person, its next notice costs no rows.
            if tied || list.is_some() {
                self.saw((person, peer.clone()), *list, lacking);
            }
        }
        let Some(mut job) = job else {
            return;
        };
        job.running = false;
        let again = match end {
            End::Done { kept, .. } => {
                job.tries = 0;
                if kept {
                    job.gap_ms = job.gap_ms.max(self.cfg.again_ms);
                }
                // A notice that came while it ran is owed its own ask.
                job.wanted = job.noticed || !kept;
                // An untied ask is not repeated, also where the limit on
                // strangers' rows put its list back: rows held here already
                // count as settled, so a repeat would tell the node whether
                // this one holds them. Its next notice brings the list again.
                tied && (!kept || lacking.is_some())
            }
            End::Short { resume, got } => {
                job.resume = *resume;
                if got {
                    job.gap_ms = self.cfg.gap_ms;
                }
                if tied {
                    job.wanted || lacking.is_some()
                } else {
                    job.tries < self.cfg.untied_tries
                }
            }
            End::NoHandler => false,
        };
        if job.noticed {
            // The list changed: from its start, at the notices' pace. A notice
            // of the very list being fetched (sent again on a newer link)
            // changes nothing: the run goes on from where it was.
            let same =
                !job.noticed_other && job.noticed_as.is_some() && job.noticed_as == job.resume.list;
            if !same {
                job.resume = Resume::default();
            }
        } else if again {
            job.due_ms = now_ms.saturating_add(job.gap_ms);
            job.gap_ms = (2 * job.gap_ms).min(self.cfg.max_gap_ms);
        } else {
            return;
        }
        if let Some(n) = self.nodes.get_mut(&peer) {
            n.jobs.push(job);
        }
    }

    /// Remember the list a node gave, or (for the empty answer) that what was
    /// seen of it is still all it gives while `lacking` is lacking.
    fn saw(&mut self, key: (PeerRef, PeerRef), list: Option<[u8; 32]>, lacking: Option<u64>) {
        let list = list.or_else(|| self.seen.get(&key).map(|s| s.list));
        let Some(list) = list else { return };
        if self
            .seen
            .insert(key.clone(), Seen { list, lacking })
            .is_none()
        {
            self.seen_order.push_back(key);
            while self.seen_order.len() > self.cfg.seen {
                if let Some(old) = self.seen_order.pop_front() {
                    self.seen.remove(&old);
                }
            }
        }
    }
}

#[cfg(test)]
#[path = "book_tests.rs"]
mod tests;
