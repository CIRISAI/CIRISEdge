import sys, pathlib
R = pathlib.Path("~/CIRISEdge-47j11")
PART = sys.argv[1]  # "test" (the witnesses only) or "fix"


def sub(path, old, new, count=1):
    p = R / path
    t = p.read_text()
    n = t.count(old)
    assert n == count, f"{path}: {n} != {count} for {old[:70]!r}"
    p.write_text(t.replace(old, new))


if PART == "test":
    # The double: a key revocation (the model reads it; edge's door does not).
    sub("src/mesh/wire/mls_tests.rs",
        """    /// A `withdraws` row: `iss` withdraws its row `target` (a vouch).
    Withdraw {
        iss: String,
        target: [u8; 32],
    },
}
""",
        """    /// A `withdraws` row: `iss` withdraws its row `target` (a vouch).
    Withdraw {
        iss: String,
        target: [u8; 32],
    },
    /// A key revocation by `iss` of its own key, ending its rows `ends`. The
    /// Kernel's reading ends a vouch by it (CC M13 item 6); edge's leaf door
    /// reads withdrawals only, so in this double only the model reads it.
    Revoke {
        iss: String,
        ends: Vec<[u8; 32]>,
    },
}
""")
    sub("src/mesh/wire/mls_tests.rs",
        """                Facts::Withdraw { iss, target } => (
                    iss,
                    Vec::new(),
                    Kind::Withdraw {
                        target: hex::encode(target),
                    },
                ),
            };
""",
        """                Facts::Withdraw { iss, target } => (
                    iss,
                    Vec::new(),
                    Kind::Withdraw {
                        target: hex::encode(target),
                    },
                ),
                Facts::Revoke { iss, ends } => (
                    iss.clone(),
                    Vec::new(),
                    Kind::Revoke {
                        key: iss,
                        ends: ends.iter().map(hex::encode).collect(),
                    },
                ),
            };
""")
    sub("src/mesh/wire/mls_tests.rs",
        """    /// The last vouch row `iss` put.
    pub(crate) fn last_vouch_of(&self, iss: &str) -> [u8; 32] {""",
        """    /// `iss` revokes its own key, ending every vouch row it put; every node
    /// holds the revocation.
    pub(crate) fn revoke(&self, iss: &str) -> RowId {
        let mut l = self.ledger.lock().unwrap();
        let ends: Vec<[u8; 32]> = l
            .order
            .iter()
            .filter(|r| matches!(&l.held[*r], Facts::Vouch { iss: i, .. } if i == iss))
            .copied()
            .collect();
        l.next += 1;
        let row = sha(&[b"revoke::".as_slice(), &l.next.to_be_bytes()].concat());
        l.held.insert(
            row,
            Facts::Revoke {
                iss: iss.to_owned(),
                ends,
            },
        );
        l.order.push(row);
        RowId(row)
    }

    /// The last vouch row `iss` put.
    pub(crate) fn last_vouch_of(&self, iss: &str) -> [u8; 32] {""")
    sub("src/mesh/wire/mls_tests.rs",
        """/// Would catch (CC 5.1, pre17: a device that has signed a Commit of the group
/// starts again only on its own ask)""",
        """/// Would catch (R1; Kernel 0.6.22 M13.3, `Stands::core`): a Welcome's tree
/// not stated to the start reading, so its tree checks are skipped at a
/// joiner. Bob revokes his key, ending his vouches; alice's Add of carol
/// cites the revocation and still carries bob's leaf. Edge's leaf door reads
/// withdrawals, not a key revocation, so carol's door passes; the start
/// reading, told the staged candidate's tree, gives no start. Carol counts
/// `mls_welcome_no_start` once, adopts nothing, and places no join row.
#[tokio::test]
async fn wire_a_welcome_into_a_tree_carrying_a_removed_members_leaf_gives_no_start() {
    let w = world();
    let (a, _o) = seated(&w, &["bob"]).await;
    let c = joiner_with_pool(&w).await;
    let rv = w.revoke("bob");
    let (lr, lr_row) = last_resort_package(&c, "carol").await;
    let rc = a
        .chat()
        .await
        .unwrap()
        .add_member("carol", lr)
        .await
        .unwrap();
    let row = place_spending(&a, &rc, vec![lr_row, rv]).await;
    welcome_by_hand(&a, &c, row, rc.welcome().unwrap()).await;
    for _ in 0..2 {
        let out = c.tick(0).await;
        assert!(
            !out.iter().any(|o| matches!(o, MlsOut::Joined { .. })),
            "{out:?}"
        );
    }
    assert_eq!(
        c.wire.counted(MLS_WELCOME_NO_START),
        1,
        "once for that row {:?}",
        c.wire.counts()
    );
    assert_eq!(w.door.counted(MLS_LEAF_REFUSED), 0, "the door refused nothing");
    assert_eq!(c.epoch().await, None, "nothing adopted");
    assert!(join_rows(&w, "carol").is_empty(), "no join row");
}

/// Would catch (CC 5.1, pre17: a device that has signed a Commit of the group
/// starts again only on its own ask)""")
    # The model: an unstated tree.
    sub("src/mesh/wire/mls_model_kernel.rs",
        """/// Would catch: the double's start reading (or its standing, head or delta
/// over starts) drifting""",
        """/// Would catch (R1): the model reading a Welcome whose cited Commit's tree is
/// unstated as one whose tree passes. The Kernel's M13.1 case counts as the
/// Kernel states it; with the cited Commit's `leaves` taken away it does not
/// (Kernel 0.6.22 `Stands::core`: no tree, "does not stand").
#[test]
fn model_reads_a_welcome_on_an_unstated_tree_as_not_counting() {
    let doc: Value = serde_json::from_str(FIXTURE).expect("the fixture parses");
    let mut case = doc["welcome"]
        .as_array()
        .expect("the welcome list")
        .iter()
        .find(|c| c["name"].as_str().is_some_and(|n| n.starts_with("M13.1 ")))
        .expect("M13.1")
        .clone();
    let w = case["welcome"].as_str().expect("its welcome").to_owned();
    assert_eq!(
        model(&case).unwrap().welcome_counts(&w),
        Read::Answer(true),
        "as the Kernel states it"
    );
    let rows = case["rows"].as_array_mut().expect("rows");
    let cited = rows
        .iter()
        .find(|r| r["id"].as_str() == Some(w.as_str()))
        .and_then(|r| r["cites"].as_str())
        .expect("the cited Commit")
        .to_owned();
    for r in rows.iter_mut() {
        if r["id"].as_str() == Some(cited.as_str()) {
            r.as_object_mut().expect("a row").remove("leaves");
        }
    }
    assert_eq!(
        model(&case).unwrap().welcome_counts(&w),
        Read::Answer(false)
    );
}

/// Would catch: the double's start reading (or its standing, head or delta
/// over starts) drifting""")

if PART == "fix":
    sub("src/mesh/wire/mls_model.rs",
        """    /// Welcome's signer, citing a KeyPackage of the joiner, the joiner seated
    /// at its roster head, and every leaf of its tree vouched by a vouch in
    /// force at its instant that has not ended in its past.""",
        """    /// Welcome's signer, citing a KeyPackage of the joiner, the joiner seated
    /// at its roster head, and every leaf of its tree vouched by a vouch in
    /// force at its instant that has not ended in its past. A tree the reader
    /// does not state does not count (Kernel 0.6.22 `Stands::core`: no tree,
    /// "does not stand"), never "skip the tree checks".""")
    sub("src/mesh/wire/mls_model.rs",
        """        if let Some(leaves) = leaves {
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
        }
        Read::Answer(true)""",
        """        let Some(leaves) = leaves else {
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
        Read::Answer(true)""")
    # The candidate's tree.
    sub("src/rooms/mls/group.rs",
        """    /// The epoch the candidate joined at.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.inner.epoch()
    }
""",
        """    /// The epoch the candidate joined at.
    #[must_use]
    pub fn epoch(&self) -> u64 {
        self.inner.epoch()
    }

    /// The tree the candidate joins, the cited Commit's: the identity
    /// reference of every leaf, as a reader states a Commit's tree to the
    /// store's readings. The start reading is told it (a tree not stated
    /// does not stand, Kernel 0.6.22).
    #[must_use]
    pub fn joined_tree(&self) -> Vec<String> {
        self.inner.credential_ids()
    }
""")
    sub("src/rooms/mls/group.rs",
        """    pub fn stage_join(
        &self,
        group: &GroupRef,
        key_material: RoomKeyMaterial,
        welcome: &[u8],
        cited: Option<RowId>,
        committer: Option<&str>,
    ) -> Result<JoinCandidate, RoomGroupError> {
        JoinCandidate::stage(
            self.store.clone(),
            group,
            Arc::clone(&self.door),
            key_material,
            welcome,
            self.retained_epochs,
            cited,
            committer,
        )
    }
""",
        """    pub fn stage_join(
        &self,
        group: &GroupRef,
        key_material: RoomKeyMaterial,
        welcome: &[u8],
        cited: Option<RowId>,
        committer: Option<&str>,
    ) -> Result<JoinCandidate, RoomGroupError> {
        JoinCandidate::stage(
            self.store.clone(),
            group,
            Arc::clone(&self.door),
            key_material,
            welcome,
            self.retained_epochs,
            cited,
            committer,
        )
    }

    /// [`Self::stage_join`] through a door that counts nothing: a candidate
    /// staged only to read its tree, and dropped. The Welcome is read, and a
    /// refusal of it counted, once, where it is read for a join.
    ///
    /// # Errors
    /// As [`JoinCandidate::stage`].
    pub fn stage_join_uncounted(
        &self,
        group: &GroupRef,
        key_material: RoomKeyMaterial,
        welcome: &[u8],
        cited: Option<RowId>,
        committer: Option<&str>,
    ) -> Result<JoinCandidate, RoomGroupError> {
        JoinCandidate::stage(
            self.store.clone(),
            group,
            Arc::new(Uncounted(Arc::clone(&self.door))),
            key_material,
            welcome,
            self.retained_epochs,
            cited,
            committer,
        )
    }
""")
    sub("src/rooms/mls/group.rs",
        """/// CC M11″: a Commit read at `at` stands only where no leaf of the tree it
/// leaves has a vouch whose end is in its past.""",
        """/// The door, counting nothing ([`RoomGroups::stage_join_uncounted`]).
struct Uncounted(Arc<dyn LeafDoorPort>);

impl LeafDoorPort for Uncounted {
    fn verified(
        &self,
        presentation: &[u8],
        at: DoorAt,
    ) -> Result<(ciris_verify_core::edition2::VerifiedRow, super::leaf::VouchEnd), DoorRead> {
        self.0.verified(presentation, at)
    }
    fn counted(&self, token: &str) -> usize {
        self.0.counted(token)
    }
}

/// CC M11″: a Commit read at `at` stands only where no leaf of the tree it
/// leaves has a vouch whose end is in its past.""")
    # The wire: state the candidate's tree.
    sub("src/mesh/wire/mls.rs",
        """                // changes nothing). "No start" keeps the row unread and the group
                // untouched; it is read again as rows arrive.
                let state = self.room_state(rt, room).await;""",
        """                // changes nothing). "No start" keeps the row unread and the group
                // untouched; it is read again as rows arrive. The cited Commit's
                // tree is the staged candidate's, stated for it (a tree not
                // stated does not stand, Kernel 0.6.22 `Stands::core`).
                let mut state = self.room_state(rt, room).await;
                state.trees.insert(w.commit, candidate.joined_tree());""")
    sub("src/mesh/wire/mls.rs",
        """            if unwrap_welcome(&seat.welcome_secret, &gid, me, &w.commit.0, &w.message).is_err() {
                continue;
            }
            let Cited::Row(_, missing, named) = self.cited_commit(&gref, &w.commit).await else {
                return None;
            };
            let state = self.room_state(rt, room).await;""",
        """            let Ok(mls) = unwrap_welcome(&seat.welcome_secret, &gid, me, &w.commit.0, &w.message)
            else {
                continue;
            };
            let Cited::Row(cited, missing, named) = self.cited_commit(&gref, &w.commit).await else {
                return None;
            };
            // The cited Commit's tree, as the Welcome states it (a tree not
            // stated does not stand, Kernel 0.6.22): staged without counting,
            // as the Welcome is read once, in `open_welcome`.
            let tree = self
                .staged_tree(&gref, room, &mls, w, &cited.committer)
                .await?;
            let mut state = self.room_state(rt, room).await;
            state.trees.insert(w.commit, tree);""")
    sub("src/mesh/wire/mls.rs",
        """    /// A second start in `room`, left unread: hold this node's sends on the
    /// group it adopted and tell the host once.""",
        """    /// The tree the Welcome `mls` joins at its cited Commit, staged from this
    /// node's key material for `room` through a door that counts nothing,
    /// and dropped. `None`: no material takes it.
    async fn staged_tree(
        &self,
        gref: &GroupRef,
        room: &str,
        mls: &[u8],
        w: &crate::store_port::mls::WelcomeRow,
        committer: &str,
    ) -> Option<Vec<String>> {
        let mut prefix = room.as_bytes().to_vec();
        prefix.push(b'/');
        let materials = self.kv.list(NS_KP, &prefix).await.ok()?;
        for (_, blob) in materials {
            let Some((_, _, rest)) = material_read(&blob) else {
                continue;
            };
            let Ok(material) = key_material_from_bytes(rest) else {
                continue;
            };
            if let Ok(c) = self.groups.stage_join_uncounted(
                gref,
                material,
                mls,
                Some(w.commit.0),
                Some(committer),
            ) {
                return Some(c.joined_tree());
            }
        }
        None
    }

    /// A second start in `room`, left unread: hold this node's sends on the
    /// group it adopted and tell the host once.""")
print("ok", PART)
