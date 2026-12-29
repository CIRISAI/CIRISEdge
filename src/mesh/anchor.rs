//! The checked admission of a contact-code dial: a pure core for ONE dial.
//!
//! When a node dials a peer FROM A CONTACT CODE (a node code a person scanned
//! or pasted, which commits to the node's key and route), what the dialled node
//! hands over in its hello must be checked against that code BEFORE the link is
//! sealed. The store does the check ([`StorePort::admit_dialled_hello`]); this
//! core decides what the bring-up may do at each answer:
//!
//! * [`AnchorOutcome::Anchored`]: the link may be keyed to THAT peer and no
//!   other ([`AnchorAction::Proceed`]); keying to another peer closes the dial.
//! * [`AnchorOutcome::Refused`]: the dial closes with the store's exact token
//!   and nothing the hello carried may be used ([`DialAnchor::hello_usable`] is
//!   false from the hello until an anchor, and for ever after a refusal).
//! * [`AnchorOutcome::Waiting`]: the dial holds, bounded by the handshake
//!   deadline. A wait is never a refusal; a deadline that passes closes the dial
//!   with `mesh_anchor_deadline`, which is not a `code_*` token.
//!
//! After the link is keyed and attributed, [`DialAnchor::begin_post_seal`] and
//! [`DialAnchor::post_seal_check`] run the owner check of a `user` code and
//! return the two owner tokens when the store reports them.
//!
//! An [`Anchor::Announced`] dial is unaffected: the existing rule applies (the
//! hello is applied and the route used is the one whose destination hash equals
//! the destination dialled, see [`DialAnchor::route_is_dialled`]).
//!
//! No clock and no I/O: every event carries its own `now_ms`.

use std::sync::Arc;

use crate::store_port::{
    AnchorOutcome, ContactCode, NodeRoute, OwnerOutcome, PeerRef, PortError, RowId, StorePort,
};

/// The engine's token: the key record answered is not the code's node key's own.
pub const CODE_NODE_KEY_MISMATCH: &str = "code_node_key_mismatch";
/// The engine's token: the route answered is not the node's own bind of itself.
pub const CODE_ROUTE_SIGNER_MISMATCH: &str = "code_route_signer_mismatch";
/// The engine's token: the bind carries no route or no transit key.
pub const CODE_ROUTE_CARRIES_NO_TRANSIT_KEY: &str = "code_route_carries_no_transit_key";
/// The engine's token (after the seal): the owner key record is not the code's identity's.
pub const CODE_OWNER_MISMATCH: &str = "code_owner_mismatch";
/// The engine's token (after the seal): the owner binding does not bind the node.
pub const CODE_OWNER_BINDING_NOT_FOR_NODE: &str = "code_owner_binding_not_for_node";

/// A hello that arrived twice on one dial.
pub const SECOND_HELLO: &str = "mesh_anchor_second_hello";
/// A hello set larger than [`MAX_HELLO_STATEMENTS`].
pub const HELLO_TOO_LARGE: &str = "mesh_anchor_hello_too_large";
/// The handshake deadline passed before the dial was anchored.
pub const DEADLINE: &str = "mesh_anchor_deadline";
/// The owner check did not settle before its deadline.
pub const OWNER_DEADLINE: &str = "mesh_anchor_owner_deadline";
/// The link was keyed to a peer other than the anchored one.
pub const PEER_MISMATCH: &str = "mesh_anchor_peer_mismatch";
/// The link was keyed before the dial was anchored.
pub const KEYED_BEFORE_ANCHORED: &str = "mesh_anchor_keyed_before_anchored";
/// The store reported its data corrupt.
pub const STORE_CORRUPT: &str = "mesh_anchor_store_corrupt";

/// Most statements one hello may carry into the core.
pub const MAX_HELLO_STATEMENTS: usize = 256;

/// What a dial started from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// An ordinary dial of an announced destination.
    Announced {
        /// The destination hash dialled.
        destination: [u8; 16],
    },
    /// A dial from a contact code.
    Code(ContactCode),
}

/// A question for the store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorQuery {
    /// [`StorePort::admit_dialled_hello`].
    AdmitDialledHello {
        /// The code the dial started from.
        code: ContactCode,
        /// The hello's statements.
        statements: Vec<(RowId, Arc<[u8]>)>,
    },
    /// [`StorePort::admit_contact_owner`].
    AdmitContactOwner {
        /// The code the dial started from.
        code: ContactCode,
        /// The owner's key record.
        owner_key_record: Arc<[u8]>,
        /// The owner binding's voices.
        binding: Vec<Arc<[u8]>>,
    },
}

/// What the bring-up does next.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnchorAction {
    /// Ask the store, and feed the answer back ([`Event::Answered`],
    /// [`DialAnchor::post_seal_check`] or [`Event::Failed`]).
    AskStore(AnchorQuery),
    /// An announced dial: apply the hello under the existing rule.
    ApplyHelloUnderExistingRule {
        /// The destination dialled: the route used must carry exactly it.
        destination: [u8; 16],
    },
    /// The dial is anchored: key the link to this peer and no other.
    Proceed {
        /// The code's node.
        peer: PeerRef,
    },
    /// Close the link with this exact token; nothing the hello carried may be used.
    Close {
        /// The token, the store's spelling for a refusal.
        token: &'static str,
    },
    /// Hold; wake at this time (ms) at the latest.
    WakeAt(u64),
    /// The owner check settled.
    OwnerSettled {
        /// Whether the node's owner resolves to the code's identity yet.
        resolved: bool,
    },
}

/// An input to the core.
#[derive(Debug)]
pub enum Event {
    /// The dialled node's hello arrived.
    Hello {
        /// Now, ms.
        now_ms: u64,
        /// The hello's statements.
        statements: Vec<(RowId, Arc<[u8]>)>,
    },
    /// The store's answer to [`AnchorQuery::AdmitDialledHello`].
    Answered {
        /// Now, ms.
        now_ms: u64,
        /// The answer.
        outcome: AnchorOutcome,
    },
    /// The store could not answer.
    Failed {
        /// Now, ms.
        now_ms: u64,
        /// Why.
        error: PortError,
    },
    /// Something changed that may release a wait (more rows arrived); ask again.
    Retry {
        /// Now, ms.
        now_ms: u64,
    },
    /// Time passed.
    Tick {
        /// Now, ms.
        now_ms: u64,
    },
    /// The handshake keyed the link to this peer.
    Keyed {
        /// The peer the handshake keyed to.
        peer: PeerRef,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum State {
    AwaitingHello,
    Asking,
    Holding,
    /// An announced dial after its hello: nothing more to anchor.
    AwaitingKey,
    Anchored(PeerRef),
    Keyed(Option<PeerRef>),
    AskingOwner {
        deadline_ms: u64,
    },
    HoldingOwner {
        deadline_ms: u64,
    },
    Settled,
    Closed,
}

type OwnerRows = (Arc<[u8]>, Vec<Arc<[u8]>>);

/// One dial's anchor core.
#[derive(Debug)]
pub struct DialAnchor {
    anchor: Anchor,
    state: State,
    deadline_ms: u64,
    owner_wait_ms: u64,
    statements: Vec<(RowId, Arc<[u8]>)>,
    owner: Option<OwnerRows>,
    hello_usable: bool,
}

impl DialAnchor {
    /// A dial started at `started_ms`. `handshake_timeout_ms` bounds every wait
    /// before the link is keyed; `owner_wait_ms` bounds the post-seal owner check.
    #[must_use]
    pub fn new(
        anchor: Anchor,
        started_ms: u64,
        handshake_timeout_ms: u64,
        owner_wait_ms: u64,
    ) -> Self {
        let announced = matches!(anchor, Anchor::Announced { .. });
        Self {
            anchor,
            state: State::AwaitingHello,
            deadline_ms: started_ms.saturating_add(handshake_timeout_ms),
            owner_wait_ms,
            statements: Vec::new(),
            owner: None,
            hello_usable: announced,
        }
    }

    /// May the hello's statements be applied or used? Always for an announced
    /// dial; for a code dial only once anchored, never after a refusal.
    #[must_use]
    pub fn hello_usable(&self) -> bool {
        self.hello_usable
    }

    /// The dial goes on over a link that has proven to be to `peer`, the node its code names:
    /// there is no hello left to check, only the person.
    pub fn stands_for(&mut self, peer: &PeerRef) {
        if self.state != State::Closed {
            self.state = State::Keyed(Some(peer.clone()));
            self.hello_usable = true;
            self.statements.clear();
        }
    }

    /// The peer the dial is anchored to, once it is.
    #[must_use]
    pub fn peer(&self) -> Option<&PeerRef> {
        match &self.state {
            State::Anchored(p) | State::Keyed(Some(p)) => Some(p),
            _ => None,
        }
    }

    /// Has the dial been closed?
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// For an announced dial: is this route the one whose destination hash equals
    /// the destination dialled? (A code dial has no such rule: the store anchors.)
    #[must_use]
    pub fn route_is_dialled(&self, route: &NodeRoute) -> bool {
        match &self.anchor {
            Anchor::Announced { destination } => &route.destination_hash == destination,
            Anchor::Code(_) => false,
        }
    }

    fn close(&mut self, token: &'static str) -> Vec<AnchorAction> {
        self.state = State::Closed;
        self.hello_usable = false;
        self.statements.clear();
        vec![AnchorAction::Close { token }]
    }

    fn ask(&self) -> AnchorAction {
        let Anchor::Code(code) = &self.anchor else {
            unreachable!("only a code dial asks");
        };
        AnchorAction::AskStore(AnchorQuery::AdmitDialledHello {
            code: code.clone(),
            statements: self.statements.clone(),
        })
    }

    fn hold(&mut self, now_ms: u64) -> Vec<AnchorAction> {
        if now_ms >= self.deadline_ms {
            return self.close(DEADLINE);
        }
        self.state = State::Holding;
        vec![AnchorAction::WakeAt(self.deadline_ms)]
    }

    /// Feed one event; the actions to run, in order.
    pub fn on(&mut self, event: Event) -> Vec<AnchorAction> {
        match (event, self.state.clone()) {
            (_, State::Closed) => Vec::new(),
            (Event::Hello { statements, .. }, State::AwaitingHello) => {
                if statements.len() > MAX_HELLO_STATEMENTS {
                    return self.close(HELLO_TOO_LARGE);
                }
                match &self.anchor {
                    Anchor::Announced { destination } => {
                        let destination = *destination;
                        self.state = State::AwaitingKey;
                        vec![AnchorAction::ApplyHelloUnderExistingRule { destination }]
                    }
                    Anchor::Code(_) => {
                        self.statements = statements;
                        self.state = State::Asking;
                        vec![self.ask()]
                    }
                }
            }
            (Event::Hello { .. }, _) => self.close(SECOND_HELLO),
            (Event::Answered { now_ms, outcome }, State::Asking | State::Holding) => {
                match outcome {
                    AnchorOutcome::Anchored { peer } => {
                        self.hello_usable = true;
                        self.state = State::Anchored(peer.clone());
                        vec![AnchorAction::Proceed { peer }]
                    }
                    AnchorOutcome::Refused { token } => self.close(token),
                    AnchorOutcome::Waiting(_) => self.hold(now_ms),
                }
            }
            (Event::Failed { now_ms, error }, State::Asking | State::Holding) => match error {
                PortError::Unavailable(_) => self.hold(now_ms),
                PortError::Corrupt(_) => self.close(STORE_CORRUPT),
            },
            (Event::Retry { now_ms }, State::Holding) => {
                if now_ms >= self.deadline_ms {
                    return self.close(DEADLINE);
                }
                self.state = State::Asking;
                vec![self.ask()]
            }
            (Event::Retry { now_ms }, State::HoldingOwner { deadline_ms }) => {
                if now_ms >= deadline_ms {
                    return self.close(OWNER_DEADLINE);
                }
                self.state = State::AskingOwner { deadline_ms };
                self.owner_query().into_iter().collect()
            }
            (Event::Tick { now_ms }, State::AwaitingHello | State::Asking | State::Holding) => {
                if now_ms >= self.deadline_ms {
                    self.close(DEADLINE)
                } else {
                    Vec::new()
                }
            }
            (
                Event::Tick { now_ms },
                State::AskingOwner { deadline_ms } | State::HoldingOwner { deadline_ms },
            ) => {
                if now_ms >= deadline_ms {
                    self.close(OWNER_DEADLINE)
                } else {
                    Vec::new()
                }
            }
            (Event::Keyed { peer }, State::Anchored(anchored)) => {
                if peer == anchored {
                    self.state = State::Keyed(Some(anchored));
                    Vec::new()
                } else {
                    self.close(PEER_MISMATCH)
                }
            }
            (Event::Keyed { .. }, State::AwaitingKey)
            | (Event::Keyed { .. }, State::AwaitingHello)
                if matches!(self.anchor, Anchor::Announced { .. }) =>
            {
                self.state = State::Keyed(None);
                Vec::new()
            }
            (Event::Keyed { .. }, _) => self.close(KEYED_BEFORE_ANCHORED),
            _ => Vec::new(),
        }
    }

    fn owner_query(&self) -> Option<AnchorAction> {
        let Anchor::Code(code) = &self.anchor else {
            return None;
        };
        let (rec, binding) = self.owner.as_ref()?;
        Some(AnchorAction::AskStore(AnchorQuery::AdmitContactOwner {
            code: code.clone(),
            owner_key_record: rec.clone(),
            binding: binding.clone(),
        }))
    }

    /// After the link is keyed and attributed: ask the store for the post-seal
    /// owner check of a `user` code. Only on a keyed code dial.
    pub fn begin_post_seal(
        &mut self,
        now_ms: u64,
        owner_key_record: Arc<[u8]>,
        binding: Vec<Arc<[u8]>>,
    ) -> Vec<AnchorAction> {
        if !matches!(self.state, State::Keyed(Some(_))) {
            return Vec::new();
        }
        self.owner = Some((owner_key_record, binding));
        self.state = State::AskingOwner {
            deadline_ms: now_ms.saturating_add(self.owner_wait_ms),
        };
        self.owner_query().into_iter().collect()
    }

    /// The store's answer to the owner check. A refusal closes the dial with the
    /// store's token: `code_owner_mismatch` or `code_owner_binding_not_for_node`.
    /// A wait holds, bounded by the owner deadline.
    pub fn post_seal_check(&mut self, now_ms: u64, outcome: &OwnerOutcome) -> Vec<AnchorAction> {
        let (State::AskingOwner { deadline_ms } | State::HoldingOwner { deadline_ms }) = self.state
        else {
            return Vec::new();
        };
        match outcome {
            OwnerOutcome::Refused { token } => self.close(token),
            OwnerOutcome::Admitted { resolved } => {
                self.state = State::Settled;
                vec![AnchorAction::OwnerSettled {
                    resolved: *resolved,
                }]
            }
            OwnerOutcome::Waiting(_) => {
                if now_ms >= deadline_ms {
                    return self.close(OWNER_DEADLINE);
                }
                self.state = State::HoldingOwner { deadline_ms };
                vec![AnchorAction::WakeAt(deadline_ms)]
            }
        }
    }
}

/// What a store answered to an [`AnchorQuery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QueryAnswer {
    /// To `AdmitDialledHello`.
    Hello(AnchorOutcome),
    /// To `AdmitContactOwner`.
    Owner(OwnerOutcome),
}

/// Run a query against the store.
///
/// # Errors
/// The port's failure.
pub async fn run_query(store: &dyn StorePort, q: &AnchorQuery) -> Result<QueryAnswer, PortError> {
    match q {
        AnchorQuery::AdmitDialledHello { code, statements } => store
            .admit_dialled_hello(code, statements)
            .await
            .map(QueryAnswer::Hello),
        AnchorQuery::AdmitContactOwner {
            code,
            owner_key_record,
            binding,
        } => store
            .admit_contact_owner(code, owner_key_record, binding)
            .await
            .map(QueryAnswer::Owner),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store_port::mem::{IdRule, MemStore};
    use crate::store_port::WaitKind;

    const T0: u64 = 1_000;
    const HANDSHAKE: u64 = 10_000;
    const OWNER_WAIT: u64 = 5_000;

    fn code() -> ContactCode {
        ContactCode::new(b"node-code-of-bob")
    }
    fn peer_b() -> PeerRef {
        PeerRef::new("urn:ietf:params:oauth:ckt:sha-256:BOB")
    }
    fn peer_c() -> PeerRef {
        PeerRef::new("urn:ietf:params:oauth:ckt:sha-256:CAROL")
    }
    fn hello() -> Vec<(RowId, Arc<[u8]>)> {
        vec![
            (RowId([1; 32]), Arc::from(&b"key-record"[..])),
            (RowId([2; 32]), Arc::from(&b"occurrence-bind"[..])),
        ]
    }
    fn code_dial() -> DialAnchor {
        DialAnchor::new(Anchor::Code(code()), T0, HANDSHAKE, OWNER_WAIT)
    }
    fn store() -> MemStore {
        MemStore::new(IdRule::Sha256)
    }

    /// Run the actions' store questions to the end against `store`, feeding the
    /// answers back; returns every action seen (questions included).
    async fn pump(
        d: &mut DialAnchor,
        store: &MemStore,
        mut todo: Vec<AnchorAction>,
        now: u64,
    ) -> Vec<AnchorAction> {
        let mut seen = Vec::new();
        while let Some(a) = todo.pop() {
            seen.push(a.clone());
            if let AnchorAction::AskStore(q) = a {
                let next = match run_query(store, &q).await {
                    Ok(QueryAnswer::Hello(outcome)) => d.on(Event::Answered {
                        now_ms: now,
                        outcome,
                    }),
                    Ok(QueryAnswer::Owner(o)) => d.post_seal_check(now, &o),
                    Err(error) => d.on(Event::Failed { now_ms: now, error }),
                };
                todo.extend(next);
            }
        }
        seen
    }

    fn closed_with(seen: &[AnchorAction]) -> Option<&'static str> {
        seen.iter().find_map(|a| match a {
            AnchorAction::Close { token } => Some(*token),
            _ => None,
        })
    }

    #[tokio::test]
    async fn each_pre_seal_code_refusal_closes_the_dial_with_its_exact_name_and_nothing_is_keyed() {
        for token in [
            CODE_NODE_KEY_MISMATCH,
            CODE_ROUTE_SIGNER_MISMATCH,
            CODE_ROUTE_CARRIES_NO_TRANSIT_KEY,
        ] {
            let st = store();
            st.program_anchor(AnchorOutcome::Refused { token });
            let mut d = code_dial();
            let first = d.on(Event::Hello {
                now_ms: T0,
                statements: hello(),
            });
            assert!(
                !d.hello_usable(),
                "nothing the hello carried is usable before the anchor"
            );
            let seen = pump(&mut d, &st, first, T0).await;
            assert_eq!(closed_with(&seen), Some(token));
            assert!(d.is_closed() && !d.hello_usable() && d.peer().is_none());
            assert!(!seen
                .iter()
                .any(|a| matches!(a, AnchorAction::Proceed { .. })));
            assert!(
                d.on(Event::Keyed { peer: peer_b() }).is_empty(),
                "a closed dial keys nothing"
            );
        }
    }

    #[tokio::test]
    async fn each_owner_refusal_closes_the_dial_with_its_exact_name_after_the_seal() {
        for token in [CODE_OWNER_MISMATCH, CODE_OWNER_BINDING_NOT_FOR_NODE] {
            let st = store();
            st.program_anchor(AnchorOutcome::Anchored { peer: peer_b() });
            st.program_owner(OwnerOutcome::Refused { token });
            let mut d = code_dial();
            let first = d.on(Event::Hello {
                now_ms: T0,
                statements: hello(),
            });
            pump(&mut d, &st, first, T0).await;
            assert!(d.on(Event::Keyed { peer: peer_b() }).is_empty());
            let ask = d.begin_post_seal(
                T0 + 50,
                Arc::from(&b"owner-key"[..]),
                vec![Arc::from(&b"binding-voice"[..])],
            );
            let seen = pump(&mut d, &st, ask, T0 + 50).await;
            assert_eq!(closed_with(&seen), Some(token));
            assert_eq!(st.owner_calls().len(), 1);
        }
    }

    #[tokio::test]
    async fn a_hello_that_matches_the_code_is_anchored_to_the_codes_node_and_no_other() {
        let st = store();
        st.program_anchor(AnchorOutcome::Anchored { peer: peer_b() });
        let mut d = code_dial();
        let first = d.on(Event::Hello {
            now_ms: T0,
            statements: hello(),
        });
        let seen = pump(&mut d, &st, first, T0).await;
        assert!(seen.contains(&AnchorAction::Proceed { peer: peer_b() }));
        assert!(d.hello_usable());
        assert_eq!(d.peer(), Some(&peer_b()));
        // The store was asked with the code and the whole set, once.
        let calls = st.anchor_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, code());
        assert_eq!(calls[0].1, hello());
        // Keying to anyone else closes the dial.
        let acts = d.on(Event::Keyed { peer: peer_c() });
        assert_eq!(closed_with(&acts), Some(PEER_MISMATCH));
        // And a link keyed to the anchored peer proceeds.
        let mut ok = code_dial();
        let first = ok.on(Event::Hello {
            now_ms: T0,
            statements: hello(),
        });
        pump(&mut ok, &st, first, T0).await;
        assert!(ok.on(Event::Keyed { peer: peer_b() }).is_empty());
        assert!(!ok.is_closed());
    }

    #[tokio::test]
    async fn a_hello_carrying_a_different_nodes_valid_records_under_a_code_dial_is_refused() {
        // The substitution attack: the dialled address answers with CAROL's own,
        // perfectly valid key record and bind. The store checks them against the
        // code's commitment (BOB's kid) and refuses; the core must close, key
        // nothing, and never let the records be applied.
        let st = store();
        st.program_anchor(AnchorOutcome::Refused {
            token: CODE_NODE_KEY_MISMATCH,
        });
        let mut d = code_dial();
        let carol_hello = vec![
            (RowId([9; 32]), Arc::from(&b"carol-key-record"[..])),
            (RowId([8; 32]), Arc::from(&b"carol-own-bind"[..])),
        ];
        let first = d.on(Event::Hello {
            now_ms: T0,
            statements: carol_hello.clone(),
        });
        assert!(
            !first
                .iter()
                .any(|a| matches!(a, AnchorAction::ApplyHelloUnderExistingRule { .. })),
            "a code dial never applies the hello on its own"
        );
        let seen = pump(&mut d, &st, first, T0).await;
        assert_eq!(closed_with(&seen), Some(CODE_NODE_KEY_MISMATCH));
        assert!(!d.hello_usable() && d.peer().is_none());
        assert_eq!(st.anchor_calls()[0].1, carol_hello);
    }

    #[tokio::test]
    async fn a_wait_is_held_never_refused_and_then_resolves() {
        let st = store();
        st.program_anchor(AnchorOutcome::Waiting(WaitKind::MissingKey("k".into())));
        st.program_anchor(AnchorOutcome::Anchored { peer: peer_b() });
        let mut d = code_dial();
        let first = d.on(Event::Hello {
            now_ms: T0,
            statements: hello(),
        });
        // First ask: Waiting. Pump stops with a hold.
        let AnchorAction::AskStore(q) = first[0].clone() else {
            panic!()
        };
        let QueryAnswer::Hello(w) = run_query(&st, &q).await.unwrap() else {
            panic!()
        };
        let held = d.on(Event::Answered {
            now_ms: T0 + 10,
            outcome: w,
        });
        assert_eq!(held, vec![AnchorAction::WakeAt(T0 + HANDSHAKE)]);
        assert!(!d.is_closed() && !d.hello_usable() && d.peer().is_none());
        // More rows arrive: ask again.
        let again = d.on(Event::Retry { now_ms: T0 + 500 });
        assert!(matches!(again[0], AnchorAction::AskStore(_)));
        let seen = pump(&mut d, &st, again, T0 + 500).await;
        assert!(seen.contains(&AnchorAction::Proceed { peer: peer_b() }));
        assert_eq!(st.anchor_calls().len(), 2);
    }

    #[tokio::test]
    async fn a_wait_that_outlasts_the_handshake_deadline_closes_with_the_deadline_not_a_code_token()
    {
        let st = store();
        st.program_anchor(AnchorOutcome::Waiting(WaitKind::Other("x".into())));
        let mut d = code_dial();
        let first = d.on(Event::Hello {
            now_ms: T0,
            statements: hello(),
        });
        pump(&mut d, &st, first, T0).await;
        assert!(!d.is_closed());
        assert!(d
            .on(Event::Tick {
                now_ms: T0 + HANDSHAKE - 1
            })
            .is_empty());
        let acts = d.on(Event::Tick {
            now_ms: T0 + HANDSHAKE,
        });
        assert_eq!(closed_with(&acts), Some(DEADLINE));
        assert!(!DEADLINE.starts_with("code_"));
    }

    #[tokio::test]
    async fn an_unavailable_store_holds_and_a_second_hello_or_oversized_hello_closes() {
        let st = store(); // nothing programmed: Unavailable
        let mut d = code_dial();
        let first = d.on(Event::Hello {
            now_ms: T0,
            statements: hello(),
        });
        let seen = pump(&mut d, &st, first, T0).await;
        assert!(seen.contains(&AnchorAction::WakeAt(T0 + HANDSHAKE)));
        assert!(!d.is_closed());
        let acts = d.on(Event::Hello {
            now_ms: T0 + 1,
            statements: hello(),
        });
        assert_eq!(closed_with(&acts), Some(SECOND_HELLO));
        let mut big = code_dial();
        let many = (0..=MAX_HELLO_STATEMENTS)
            .map(|i| {
                (
                    RowId([u8::try_from(i % 250).unwrap(); 32]),
                    Arc::from(&b"x"[..]),
                )
            })
            .collect();
        assert_eq!(
            closed_with(&big.on(Event::Hello {
                now_ms: T0,
                statements: many
            })),
            Some(HELLO_TOO_LARGE)
        );
    }

    #[tokio::test]
    async fn an_ordinary_announced_dial_is_unaffected_and_never_asks_the_anchor() {
        let st = store();
        let dest = [7u8; 16];
        let mut d = DialAnchor::new(
            Anchor::Announced { destination: dest },
            T0,
            HANDSHAKE,
            OWNER_WAIT,
        );
        assert!(d.hello_usable());
        let acts = d.on(Event::Hello {
            now_ms: T0,
            statements: hello(),
        });
        assert_eq!(
            acts,
            vec![AnchorAction::ApplyHelloUnderExistingRule { destination: dest }]
        );
        assert!(st.anchor_calls().is_empty());
        let route = |h: [u8; 16]| NodeRoute {
            reticulum_x25519_pubkey: [0; 32],
            reticulum_ed25519_pubkey: [0; 32],
            destination_hash: h,
            app_name: String::new(),
            aspects: Vec::new(),
            transit_xwing_pubkey: Box::new([0; 1216]),
            row_id: RowId([0; 32]),
            statements: Vec::new(),
        };
        assert!(d.route_is_dialled(&route(dest)));
        assert!(
            !d.route_is_dialled(&route([8; 16])),
            "another node's valid route is not used"
        );
        assert!(d.on(Event::Keyed { peer: peer_c() }).is_empty());
        assert!(!d.is_closed());
        // No post-seal owner check on an announced dial.
        assert!(d
            .begin_post_seal(T0, Arc::from(&b"o"[..]), Vec::new())
            .is_empty());
    }
}
