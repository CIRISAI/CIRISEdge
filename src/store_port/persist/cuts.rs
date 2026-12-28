//! Whether an offered row takes something out of what this store keeps
//! (CC 2.7.3): what a node may not decline for want of room.
//!
//! The kinds are the rule's: the end of a seat, a withdrawal, a recant, a
//! takedown notice, a key revocation. A purge notice concludes only from the
//! accord holders, whose rows are never counted, so it is not read here.
//!
//! Whether a row concludes is the store's answer, and it is given only over
//! rows it holds. So this asks what can be asked before the row is stored:
//!
//! * what it takes out is held and still in force;
//! * the head it names is held (a row whose past is not held concludes nothing
//!   yet; it is offered again);
//! * its signer is one the rules let take it out: the key itself, its person
//!   or its owner, a party the row names, or a member of the room it is in;
//! * the signer has no row of that kind about that thing here already.
//!
//! So a second revocation of a key already revoked here, with an earlier date,
//! takes nothing more out by this reading, and waits for room.
//!
//! It errs toward yes: a row said to take something out may turn out not to
//! count. A read that fails is an error, and the caller takes the row.

use std::collections::BTreeSet;

use ciris_persist::ask::rows::{decode_statement, load_row, rows_about_in_family, select, Loaded};
use ciris_persist::ask::seats::{
    group_id32, owner_reading, person_of_key, room_member, takedown_reading, AskError, Member,
    OwnerReading,
};
use ciris_persist::ask::withdrawals::withdrawn_held;
use ciris_persist::federation::edition2::door::AdmittedRow;
use ciris_persist::federation::edition2::index_reads::RowSelector;
use ciris_persist::federation::edition2::names::RowId as EngineRowId;
use ciris_persist::present::PRow;
use ciris_verify_core::cde::Value;
use ciris_verify_core::edition2::identity_ref;

use super::{port_error, route_read_error, route_wait_of, PersistStore};
use crate::store_port::{peer_thumbprint, PeerRef, PortError, RowId};

/// The rows naming one row that are read, at most.
const NAMING_MAX: usize = 1024;

/// What a row takes out, by its kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    /// A row: a withdrawal or a recant.
    Row(EngineRowId),
    /// A row of a room: a takedown notice.
    Content(EngineRowId),
    /// The key in `sub`.
    Key,
    /// The key in `sub`, as a key of this identity.
    KeyOf(String),
    /// The seat of the member in `sub`.
    Seat,
}

fn text<'a>(p: &'a Value, member: &str) -> Option<&'a str> {
    p.get_text(member).and_then(Value::as_text)
}

/// The room a row is placed in.
pub(super) fn room_of(p: &Value) -> Option<[u8; 32]> {
    ["community_id", "family_id"]
        .iter()
        .find_map(|m| text(p, m).and_then(group_id32))
}

fn named(row: &AdmittedRow, role: &str) -> Option<EngineRowId> {
    row.names.iter().find(|n| n.role == role).map(|n| n.row)
}

/// The kind of a row that takes something out; `None` for any other row.
pub(super) fn kind_of(row: &AdmittedRow) -> Option<Kind> {
    let target = named(row, "target");
    if matches!(row.row_type.as_str(), "withdraws" | "recants") {
        return target.map(Kind::Row);
    }
    let dimension = text(&row.payload, "dimension").unwrap_or_default();
    if dimension.starts_with("takedown_notice:") {
        return target.map(Kind::Content);
    }
    if dimension.starts_with("membership:removal:")
        || dimension.starts_with("membership:resignation:")
    {
        return Some(Kind::Seat);
    }
    if row.family == "identity:occurrence_revocation" {
        return text(&row.payload, "identity_key_id").map(|i| Kind::KeyOf(i.to_owned()));
    }
    crate::store_port::is_revocation_family(&row.family)
        .then(|| target.map_or(Kind::Key, Kind::Row))
}

fn unread(what: &str, e: impl std::fmt::Display) -> PortError {
    PortError::Unavailable(format!("takes_out: {what}: {e}"))
}

impl PersistStore {
    pub(super) async fn takes_out_impl(&self, bytes: &[u8], at_ms: i64) -> Result<bool, PortError> {
        let Ok(row) = decode_statement(bytes) else {
            return Ok(false);
        };
        let Some(kind) = kind_of(&row) else {
            return Ok(false);
        };
        let signer = identity_ref(&row.kid);
        if let Some(head) = named(&row, "head") {
            if !self.holds_row(&head).await? {
                return Ok(false);
            }
        }
        if self.said_before(&row, &kind, &signer).await? {
            return Ok(false);
        }
        // Who speaks: the key, and the person it is a key of.
        let mut who = vec![signer.clone()];
        who.extend(self.person(&signer).await?.filter(|p| *p != signer));
        match kind {
            Kind::Row(t) => self.withdraws_held(&t, &who).await,
            Kind::Content(t) => self.takes_down_held(&t, &who).await,
            Kind::Key => self.revokes_held(&row, &who, at_ms).await,
            Kind::KeyOf(identity) => match room_of(&row.payload) {
                // A room key of a voice: the voice's own keys end it.
                Some(room) => Ok(
                    self.seated(&room, &row.sub).await?.as_ref() == Some(&identity)
                        && self.seated(&room, &signer).await?.as_ref() == Some(&identity),
                ),
                None => Ok(who.contains(&identity)
                    && self.person(&row.sub).await?.as_ref() == Some(&identity)),
            },
            Kind::Seat => {
                let Some(room) = room_of(&row.payload) else {
                    return Ok(false);
                };
                let Some(seat) = self.seated(&room, &row.sub).await? else {
                    return Ok(false);
                };
                // A member ends its own seat, or the members end it by count.
                Ok(who.contains(&seat) || self.any_seated(&room, &who).await?)
            }
        }
    }

    async fn holds_row(&self, row: &EngineRowId) -> Result<bool, PortError> {
        let held = self.dir().edition2_voices(row).await;
        Ok(!held.map_err(|e| port_error(&e))?.is_empty())
    }

    /// Whether `signer` has a row here of this row's kind about the same
    /// thing, over the same head.
    async fn said_before(
        &self,
        row: &AdmittedRow,
        kind: &Kind,
        signer: &str,
    ) -> Result<bool, PortError> {
        let dir = self.dir();
        let about = match kind {
            Kind::Row(t) | Kind::Content(t) => RowSelector::Naming(*t),
            Kind::Key | Kind::KeyOf(_) | Kind::Seat => RowSelector::Sub(row.sub.clone()),
        };
        let about = select(dir.as_ref(), &about)
            .await
            .map_err(|e| unread("rows about it", e))?;
        if about.is_empty() {
            return Ok(false);
        }
        let by = select(dir.as_ref(), &RowSelector::Signer(signer.to_owned()))
            .await
            .map_err(|e| unread("rows by its signer", e))?;
        for id in about.intersection(&by) {
            let voices = dir.edition2_voices(id).await.map_err(|e| port_error(&e))?;
            let same = voices
                .iter()
                .filter_map(|v| decode_statement(v).ok())
                .any(|o| {
                    o.kid == row.kid
                        && o.row_type == row.row_type
                        && o.family == row.family
                        && text(&o.payload, "dimension") == text(&row.payload, "dimension")
                        && kind_of(&o).as_ref() == Some(kind)
                        && named(&o, "head") == named(row, "head")
                });
            if same {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The person `key` is a key of. A reading that waits on rows not held
    /// says none.
    async fn person(&self, key: &str) -> Result<Option<String>, PortError> {
        match person_of_key(
            self.dir().as_ref(),
            &key.to_owned(),
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        {
            Ok(p) => Ok(p),
            Err(AskError::Directory(d)) => Err(port_error(&d)),
            Err(_) => Ok(None),
        }
    }

    /// Who owns `key` by the bindings held here.
    async fn owner_of(&self, key: &str) -> Result<OwnerReading, PortError> {
        let dir = self.dir();
        let family = ciris_verify_core::namespace_match::family_id(
            "ownership:{relation}:{target_kind}:{version}",
        );
        let bindings = rows_about_in_family(dir.as_ref(), &family, key)
            .await
            .map_err(|e| unread("owner bindings", e))?;
        if bindings.is_empty() {
            return Ok(OwnerReading::default());
        }
        match owner_reading(
            dir.as_ref(),
            &key.to_owned(),
            &bindings,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        {
            Ok(o) => Ok(o),
            Err(AskError::Directory(d)) => Err(port_error(&d)),
            Err(_) => Ok(OwnerReading::default()),
        }
    }

    /// The member `key` speaks for in `room`. `None` where it is in no seat,
    /// and where this store does not hold the room or cannot read it yet.
    async fn seated(&self, room: &[u8; 32], key: &str) -> Result<Option<String>, PortError> {
        let Some(thumb) = peer_thumbprint(&PeerRef::new(key)) else {
            return Ok(None);
        };
        match room_member(
            self.dir().as_ref(),
            room,
            thumb,
            ciris_persist::ask::seats::Reader::Everyone,
        )
        .await
        {
            Ok(Member::Member { identity, .. }) => Ok(Some(identity)),
            Err(AskError::Directory(d)) => Err(port_error(&d)),
            Ok(_) | Err(_) => Ok(None),
        }
    }

    async fn any_seated(&self, room: &[u8; 32], who: &[String]) -> Result<bool, PortError> {
        for k in who {
            if self.seated(room, k).await?.is_some() {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The held row `id`, where nothing has withdrawn it.
    async fn row_in_force(&self, id: &EngineRowId) -> Result<Option<Box<PRow>>, PortError> {
        let dir = self.dir();
        let loaded = load_row(dir.as_ref(), id)
            .await
            .map_err(|e| unread("the target", e))?;
        let Loaded::Row(row) = loaded else {
            return Ok(None);
        };
        let gone = withdrawn_held(dir.as_ref(), &row)
            .await
            .map_err(|e| unread("the target's withdrawals", e))?;
        Ok((!matches!(gone, Ok(Some(_)))).then_some(row))
    }

    /// A withdrawal or a recant of `target` by one of `who`.
    async fn withdraws_held(
        &self,
        target: &EngineRowId,
        who: &[String],
    ) -> Result<bool, PortError> {
        let Some(t) = self.row_in_force(target).await? else {
            return Ok(false);
        };
        let subjects = t
            .payload
            .as_ref()
            .and_then(|p| p.get_text("subject_key_ids"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_text);
        let party = |k: &str| who.iter().any(|w| w == k);
        if t.voices.iter().any(|v| party(&v.key) || party(&v.iss))
            || t.author.as_deref().is_some_and(party)
            || subjects.into_iter().any(party)
            || self.person(&t.signer).await?.as_deref().is_some_and(party)
            || self
                .owner_of(&t.signer)
                .await?
                .owner
                .as_deref()
                .is_some_and(party)
        {
            return Ok(true);
        }
        match t.payload.as_ref().and_then(room_of) {
            Some(room) => self.any_seated(&room, who).await,
            None => Ok(false),
        }
    }

    /// A takedown notice against `target` by a member of its room, where no
    /// other notice against it is in force.
    async fn takes_down_held(
        &self,
        target: &EngineRowId,
        who: &[String],
    ) -> Result<bool, PortError> {
        let Some(t) = self.row_in_force(target).await? else {
            return Ok(false);
        };
        let Some(room) = t.payload.as_ref().and_then(room_of) else {
            return Ok(false);
        };
        if !self.any_seated(&room, who).await? {
            return Ok(false);
        }
        let dir = self.dir();
        let naming = dir
            .edition2_rows_naming(target, "target")
            .await
            .map_err(|e| port_error(&e))?;
        for id in naming.iter().take(NAMING_MAX) {
            let held = dir.edition2_voices(id).await.map_err(|e| port_error(&e))?;
            let notice = held
                .first()
                .and_then(|v| decode_statement(v).ok())
                .and_then(|r| kind_of(&r))
                .is_some_and(|k| matches!(k, Kind::Content(_)));
            if notice
                && takedown_reading(dir.as_ref(), id)
                    .await
                    .is_ok_and(|r| r.in_force)
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// A revocation of the key in `sub`, by that key, its person or its owner.
    async fn revokes_held(
        &self,
        row: &AdmittedRow,
        who: &[String],
        at_ms: i64,
    ) -> Result<bool, PortError> {
        use ciris_persist::ask::reads::KeyState;
        let key = &row.sub;
        let later = row
            .payload
            .get_text("revoked_after")
            .and_then(Value::as_u64)
            .is_some_and(|t| i64::try_from(t).map_or(true, |t| t > at_ms));
        if later || self.first_held_ms(key).await?.is_none() {
            return Ok(false);
        }
        match ciris_persist::ask::route_read::key_state_of(self.dir().as_ref(), key, at_ms).await {
            Ok(KeyState::Revoked) => return Ok(false),
            Ok(KeyState::Live | KeyState::Lapsed) => {}
            Err(e) if route_wait_of(&e).is_some() => {}
            Err(e) => return Err(route_read_error(&e)),
        }
        if who.contains(key) {
            return Ok(true);
        }
        let owner = self.owner_of(key).await?;
        let by_owner = owner.owner.is_some_and(|o| who.contains(&o));
        // The owner's revocation may name the one binding it ends.
        if let Some(head) = named(row, "head") {
            return Ok(by_owner && owner.live.contains(&head));
        }
        Ok(by_owner || self.person(key).await?.is_some_and(|p| who.contains(&p)))
    }

    /// When this store first held the key record of `key`, POSIX ms.
    pub(super) async fn first_held_ms(&self, key: &str) -> Result<Option<i64>, PortError> {
        use ciris_persist::federation::edition2::emit::KEY_RECORD_FAMILY;
        let dir = self.dir();
        let held = rows_about_in_family(dir.as_ref(), KEY_RECORD_FAMILY, key)
            .await
            .map_err(|e| PortError::Unavailable(format!("key_held_since: {e}")))?;
        let mut first: Option<i64> = None;
        for row in held {
            let us = dir.edition2_first_held_us(&row).await;
            let ms = us.map_err(|e| port_error(&e))?.unwrap_or(i64::MAX) / 1000;
            first = Some(first.map_or(ms, |f| f.min(ms)));
        }
        Ok(first)
    }

    /// The keys that signed the held rows naming `row`. Where more rows name
    /// it than are read, an error: cannot say.
    pub(super) async fn signers_naming_impl(&self, row: &RowId) -> Result<Vec<PeerRef>, PortError> {
        let dir = self.dir();
        let rows = select(dir.as_ref(), &RowSelector::Naming(EngineRowId(row.0)))
            .await
            .map_err(|e| unread("rows naming it", e))?;
        if rows.len() > NAMING_MAX {
            return Err(unread("rows naming it", "more than are read"));
        }
        self.signers_of_rows(rows).await
    }

    /// The keys that signed the held statements of `rows`.
    pub(super) async fn signers_of_rows(
        &self,
        rows: impl IntoIterator<Item = EngineRowId> + Send,
    ) -> Result<Vec<PeerRef>, PortError> {
        let dir = self.dir();
        let rows: Vec<EngineRowId> = rows.into_iter().collect();
        let mut out = BTreeSet::new();
        for id in rows {
            for v in dir.edition2_voices(&id).await.map_err(|e| port_error(&e))? {
                if let Ok(r) = decode_statement(&v) {
                    out.insert(identity_ref(&r.kid));
                }
            }
        }
        Ok(out.iter().map(|k| PeerRef::new(k)).collect())
    }

    /// The held rows with a statement by `key`.
    pub(super) async fn rows_signed_by_impl(&self, key: &PeerRef) -> Result<Vec<RowId>, PortError> {
        let by = RowSelector::Signer(key.0.to_string());
        let rows = select(self.dir().as_ref(), &by)
            .await
            .map_err(|e| unread("rows by a key", e))?;
        Ok(rows.into_iter().map(|r| RowId(r.0)).collect())
    }
}
