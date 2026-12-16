import sys
P=sys.argv[1]
s=open(P).read()
def rep(a,b,n=1):
    global s
    c=s.count(a)
    assert c==n,(c,a[:100])
    s=s.replace(a,b)
rep('''    /// A pending transfer found no receipt''','''    /// A pending transfer found no receipt''',0)
rep('''/// A pending transfer found no receipt by its deadline and ended by name.
''','''/// A holder a transfer waited on had no receipt by its deadline: that holder
/// is retired for the row, and with no other left the transfer ended by name.
''')
rep('''    Holders {
        row: RowId,
        answer: Holders,
    },
''','''    Holders {
        row: RowId,
        answer: Holders,
        /// The store listed them by the receipts it holds (else they are the
        /// linked peers the row's audience allows).
        receipted: bool,
    },
''')
rep('''            BlobIn::Holders { row, answer } => {
                let p = self.pull_in(PullIn::Holders { row, answer });
                self.run_pull(p);
            }
''','''            BlobIn::Holders {
                row,
                answer,
                receipted,
            } => {
                let listed = match &answer {
                    Holders::Peers(l) if receipted => l.clone(),
                    _ => Vec::new(),
                };
                let p = self.pull_in(PullIn::Holders { row, answer });
                self.run_pull(p);
                if !listed.is_empty() {
                    let p = self.pull_in(PullIn::Receipted {
                        row,
                        peers: &listed,
                    });
                    self.run_pull(p);
                }
            }
''')
rep('''                PullOut::AskHas { row, ids } => self.job(Job::Has { row, ids }),
''','''                PullOut::ReceiptHeld { peer, row } => {
                    // A want still held keeps its clock: the gate, not the
                    // holder list, says whether its blob may be asked for.
                    let key = (peer, row);
                    if !self.gated.contains_key(&key) && !self.gating.contains(&key) {
                        self.pending_since.remove(&key);
                    }
                }
                PullOut::AskHas { row, ids } => self.job(Job::Has { row, ids }),
''')
# gating merge
rep('''            // An ask is in flight: its answer sends the newest want.
            self.gated.insert(key, frame);
            return;
''','''            // An ask is in flight: what it did not ask about is asked next.
            self.hold_want(key, frame);
            return;
''')
a=s.index('        // A newer want that arrived while the ask was out.\n')
b=s.index('        // The mark moved while this ask was out; if the answer parked the\n')
s=s[:a]+'''        // Only what the pull still wants of this holder; the rest moved to
        // another, or is held by now.
        let asked: std::collections::HashSet<BlobId> = want_ids(&frame).into_iter().collect();
        let asked_live = self.live_wants(&to, &frame);
        // Wants that arrived while the ask was out: those for blobs it asked
        // about are answered with it, the others are asked about next.
        let newer = self.gated.remove(&(to.clone(), row));
        match verdict {
            Ok(BlobVerdict::Go) => {
                self.pending_since.remove(&(to.clone(), row));
                self.count(GATE_GO);
                let (now, later) = split_wants(newer, &asked);
                if let Some(send) = merge_wants(asked_live, now) {
                    self.send_want(&to, row, send);
                } else {
                    // Its wants moved while the ask was out; the holder may
                    // be asked again.
                    let o = self.pull_in(PullIn::GateOpen {
                        peer: to.clone(),
                        row,
                        tags: &[],
                    });
                    self.run_pull(o);
                }
                if let (Some(f), Some(rec)) = (later, self.link_of.get(&to).copied()) {
                    self.send_pull_frame(&to, rec, f);
                }
            }
            Ok(BlobVerdict::Refuse(name)) if receipt_pending(&name.0) => {
                self.receipt_waits(&to, row, merge_wants(asked_live, newer), &name.0);
            }
            Ok(BlobVerdict::Wait(w)) if receipt_pending(w.word()) => {
                self.receipt_waits(&to, row, merge_wants(asked_live, newer), w.word());
            }
            Ok(BlobVerdict::Refuse(name)) => {
                self.count(refused_token(&name));
                self.end_pull_by_name(row, &name.0);
                // A pull no host holds (owed bytes) ends here too.
                let _ = self.cancel_tx.try_send(Cmd::Cancel { row });
            }
            Ok(BlobVerdict::Wait(_)) => {
                self.count(GATE_WAITED);
                if let Some(f) = merge_wants(asked_live, newer) {
                    self.gated.insert((to, row), f);
                }
            }
            Err(()) => {
                // The store could not answer: a wait, never a refusal.
                self.count(STORE_WAIT);
                if let Some(f) = merge_wants(asked_live, newer) {
                    self.gated.insert((to, row), f);
                }
            }
        }
'''+s[b:]
rep('''    /// Whether a pending transfer from `to` for `row` is still inside its
    /// deadline''','''    /// The wants of `frame` the pull still has out to `to`; `None`: none.
    fn live_wants(&self, to: &PeerRef, frame: &BlobFrame) -> Option<BlobFrame> {
        let BlobFrame::Want { row_id, wants } = frame else {
            return None;
        };
        let row = RowId(row_id.0);
        let wants: Vec<_> = wants
            .iter()
            .filter(|w| self.pull.want_live(to, w.tag, &row, &w.blob_id))
            .copied()
            .collect();
        (!wants.is_empty()).then_some(BlobFrame::Want {
            row_id: *row_id,
            wants,
        })
    }

    /// Keep `frame` with what is already held back for `key`.
    fn hold_want(&mut self, key: (PeerRef, RowId), frame: BlobFrame) {
        let old = self
            .gated
            .remove(&key)
            .and_then(|f| self.live_wants(&key.0, &f));
        if let Some(f) = merge_wants(old, Some(frame)) {
            self.gated.insert(key, f);
        }
    }

    /// A want the receive gate passed goes to its holder.
    fn send_want(&mut self, to: &PeerRef, row: RowId, frame: BlobFrame) {
        match self.link_of.get(to).copied() {
            Some(rec) if !rec.shaped => {
                let o = self.pull_in(PullIn::GateOpen {
                    peer: to.clone(),
                    row,
                    tags: &want_tags(&frame),
                });
                self.run_pull(o);
                self.send_link(rec.link, frame);
            }
            Some(_) => self.count(ON_SHAPED_LINK),
            None => {
                self.count(SEND_FAILED);
                self.local
                    .push_back(BlobIn::PeerUnreachable { peer: to.clone() });
            }
        }
    }

    /// The gate holds a want back for the holder's receipt: no byte was asked
    /// for. The pull is told, and takes back what another holder can be asked
    /// for (CIRISEdge#1153); what stays is asked about again when the store's
    /// mark moves. Past the deadline the holder is retired for the row.
    fn receipt_waits(&mut self, to: &PeerRef, row: RowId, held: Option<BlobFrame>, word: &str) {
        let Some(frame) = held else {
            return;
        };
        let key = (to.clone(), row);
        if !self.pending_since.contains_key(&key) {
            tracing::info!(
                peer = %to.0, row = %hex::encode(row.0), why = %word,
                "blob pull: a holder is waited on for its receipt"
            );
        }
        if !self.receipt_still_pending(to, row) {
            self.receipt_late(to, row, word);
            return;
        }
        self.count(RECEIPT_PENDING);
        let tags = want_tags(&frame);
        self.gated.insert(key.clone(), frame);
        let o = self.pull_in(PullIn::Held {
            peer: to.clone(),
            row,
            tags: &tags,
            reason: Arc::from(word),
        });
        self.run_pull(o);
        if let Some(f) = self.gated.remove(&key) {
            if let Some(f) = self.live_wants(to, &f) {
                self.gated.insert(key, f);
            }
        }
    }

    /// No receipt of `to` came for `row` by the deadline. The holder is
    /// retired for the row while another is left; with none, the pull ends by
    /// the gate's word.
    fn receipt_late(&mut self, to: &PeerRef, row: RowId, word: &str) {
        let key = (to.clone(), row);
        self.pending_since.remove(&key);
        self.gated.remove(&key);
        self.count(RECEIPT_EXPIRED);
        let others = self.pull.other_holder_left(&row, to);
        tracing::info!(
            peer = %to.0, row = %hex::encode(row.0), why = %word, others,
            "blob pull: no receipt of this holder came by the deadline"
        );
        if others {
            let o = self.pull_in(PullIn::ReceiptLate {
                peer: to.clone(),
                row,
            });
            self.run_pull(o);
            return;
        }
        if self.hosts.contains_key(&row) {
            self.end_pull_by_name(row, word);
        } else {
            // A pull no host holds (owed bytes) ends too and frees what it
            // held; the next owed scan starts it again.
            self.cancel_pull(row);
        }
    }

    /// Whether a pending transfer from `to` for `row` is still inside its
    /// deadline''')
rep('''(the first pending answer starts it); past it, the pull ends
    /// by the gate's own word.
''','''(the first pending answer starts it).
''')
rep('''        if now.saturating_sub(since) < RECEIPT_PENDING_DEADLINE_MS {
            return true;
        }
        self.pending_since.remove(&(to.clone(), row));
        self.count(RECEIPT_EXPIRED);
        false
    }
''','''        now.saturating_sub(since) < RECEIPT_PENDING_DEADLINE_MS
    }
''')
rep('''    /// The deadline of every pending transfer that has run out: each ends by
    /// the gate's word.''','''    /// The deadline of every pending transfer that has run out: its holder is
    /// retired for the row ([`Self::receipt_late`]).''')
rep('''        let late: Vec<(PeerRef, RowId)> = self''','''        let mut late: Vec<(PeerRef, RowId)> = self''')
rep('''        for (to, row) in late {
            self.pending_since.remove(&(to.clone(), row));
            self.count(RECEIPT_EXPIRED);
            self.gated.remove(&(to, row));
            self.end_pull_by_name(row, "sender_no_receipt");
        }
''','''        late.sort();
        for (to, row) in late {
            self.receipt_late(&to, row, crate::store_port::BLOB_WORD_SENDER_NO_RECEIPT);
        }
''')
rep('''            let Some(frame) = self.gated.remove(&key) else {
                continue;
            };
            if self.pending''','''            let Some(frame) = self
                .gated
                .remove(&key)
                .and_then(|f| self.live_wants(&key.0, &f))
            else {
                continue;
            };
            if self.pending''')
rep('''            PullEvent::Parked(_) | PullEvent::Resumed => {}''','''            PullEvent::Parked(_) | PullEvent::Resumed | PullEvent::HolderWaiting { .. } => {}''')
rep('''/// The blobs a `Want` asks for, in order.
''','''/// The tags of a `Want`, in order.
fn want_tags(frame: &BlobFrame) -> Vec<u32> {
    match frame {
        BlobFrame::Want { wants, .. } => wants.iter().map(|w| w.tag).collect(),
        _ => Vec::new(),
    }
}

/// Two `Want`s to one holder for one row as one: a tag in both is as `newer`
/// has it. No more than the live wants of one link fit, and a frame holds as
/// many.
fn merge_wants(older: Option<BlobFrame>, newer: Option<BlobFrame>) -> Option<BlobFrame> {
    match (older, newer) {
        (
            Some(BlobFrame::Want { row_id, wants }),
            Some(BlobFrame::Want { wants: newer, .. }),
        ) => {
            let mut wants: Vec<_> = wants
                .into_iter()
                .filter(|w| newer.iter().all(|n| n.tag != w.tag))
                .collect();
            wants.extend(newer);
            Some(BlobFrame::Want { row_id, wants })
        }
        (older, newer) => newer.or(older),
    }
}

/// A `Want` as the wants for blobs in `ids` and the others.
fn split_wants(
    frame: Option<BlobFrame>,
    ids: &std::collections::HashSet<BlobId>,
) -> (Option<BlobFrame>, Option<BlobFrame>) {
    let Some(BlobFrame::Want { row_id, wants }) = frame else {
        return (None, None);
    };
    let (a, b): (Vec<_>, Vec<_>) = wants.into_iter().partition(|w| ids.contains(&w.blob_id));
    let part = |wants: Vec<_>| (!wants.is_empty()).then_some(BlobFrame::Want { row_id, wants });
    (part(a), part(b))
}

/// The blobs a `Want` asks for, in order.
''')
rep('''            let answer = match store.holders_of(&row).await {
                Ok(Holders::Peers(list)) if !list.is_empty() => Holders::Peers(list),
                other => {
                    if other.is_err() {
                        count(STORE_WAIT);
                    }
                    count(CANDIDATE_SCAN);
                    candidates(&store, &row, linked, count).await
                }
            };
            BlobIn::Holders { row, answer }
''','''            let (answer, receipted) = match store.holders_of(&row).await {
                Ok(Holders::Peers(list)) if !list.is_empty() => (Holders::Peers(list), true),
                other => {
                    if other.is_err() {
                        count(STORE_WAIT);
                    }
                    count(CANDIDATE_SCAN);
                    (candidates(&store, &row, linked, count).await, false)
                }
            };
            BlobIn::Holders {
                row,
                answer,
                receipted,
            }
''')
rep("/// How long a transfer waits for the sender's receipt, in milliseconds.\n",'''/// What the store answered to "who holds this file", one token per kind of
/// answer. Here: it lists nodes by their receipts.
pub const HOLDERS_LISTED: &str = "mesh_blob_holders_listed";
/// Holders: the manifest is held, and no receipt of another node for it.
pub const HOLDERS_NONE: &str = "mesh_blob_holders_none";
/// Holders: the manifest is not held, so no receipt reads as the file's.
pub const HOLDERS_WAIT_MANIFEST: &str = "mesh_blob_holders_no_manifest";
/// Holders: the file row is not held.
pub const HOLDERS_WAIT_ROW: &str = "mesh_blob_holders_row_not_held";
/// Holders: the row is not a file's.
pub const HOLDERS_NOT_A_FILE: &str = "mesh_blob_holders_not_a_file";
/// Holders: the bytes ride in the row.
pub const HOLDERS_IN_ROW: &str = "mesh_blob_holders_bytes_in_row";
/// Holders: another wait, by the store's own name.
pub const HOLDERS_WAIT_OTHER: &str = "mesh_blob_holders_other_wait";
/// Holders: the store could not answer.
pub const HOLDERS_UNAVAILABLE: &str = "mesh_blob_holders_unavailable";
/// How long a transfer waits for the sender's receipt, in milliseconds.
''')
rep("""            let (answer, receipted) = match store.holders_of(&row).await {
""","""            let listed = store.holders_of(&row).await;
            count(holders_token(&listed));
            let (answer, receipted) = match listed {
""")
rep("""/// Which linked peers may be asked for `row`'s bytes: each is put to OUR
""","""/// The counter for the store's answer to who holds a file.
fn holders_token(a: &Result<Holders, PortError>) -> &'static str {
    match a {
        Ok(Holders::Peers(l)) if l.is_empty() => HOLDERS_NONE,
        Ok(Holders::Peers(_)) => HOLDERS_LISTED,
        Ok(Holders::Waiting(WaitKind::MissingRow(_))) => HOLDERS_WAIT_ROW,
        Ok(Holders::Waiting(WaitKind::Other(w))) => match &**w {
            crate::store_port::persist::HOLDERS_NO_MANIFEST => HOLDERS_WAIT_MANIFEST,
            crate::store_port::persist::BLOB_ROW_NOT_A_FILE => HOLDERS_NOT_A_FILE,
            crate::store_port::BLOB_WORD_BYTES_IN_ROW => HOLDERS_IN_ROW,
            _ => HOLDERS_WAIT_OTHER,
        },
        Ok(Holders::Waiting(_)) => HOLDERS_WAIT_OTHER,
        Err(_) => HOLDERS_UNAVAILABLE,
    }
}

/// Which linked peers may be asked for `row`'s bytes: each is put to OUR
""")
rep('''            Cmd::Cancel { row } => {
                self.forget_pull(row);
                let outs = self.pull_in(PullIn::Cancel { row });
                self.run_pull(outs);
                if let Some(h) = self.hosts.remove(&row) {
                    // An end already named (a file over a shaped-only node's
                    // bound) is kept: a cancel does not rename it.
                    if h.end.borrow().is_none() {
                        let _ = h.end.send(Some(PullEnd::Cancelled));
                    }
                }
            }
''','''            Cmd::Cancel { row } => self.cancel_pull(row),
''')
rep('''    /// What a pull that ended leaves behind here.
''','''    /// End `row`'s pull and free what it holds here and in the book.
    fn cancel_pull(&mut self, row: RowId) {
        self.forget_pull(row);
        let outs = self.pull_in(PullIn::Cancel { row });
        self.run_pull(outs);
        if let Some(h) = self.hosts.remove(&row) {
            // An end already named (a file over a shaped-only node's bound) is
            // kept: a cancel does not rename it.
            if h.end.borrow().is_none() {
                let _ = h.end.send(Some(PullEnd::Cancelled));
            }
        }
    }

    /// What a pull that ended leaves behind here.
''')
open(P,'w').write(s)
