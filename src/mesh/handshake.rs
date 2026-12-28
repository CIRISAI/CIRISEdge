//! The version-2 link handshake driver (CC 5.3.3.10, `CTKX` v2).
//!
//! This module keys a sealed link between two nodes. It is a thin, sans-I/O
//! driver around the upstream `ciris_crypto::transit` state machines (verify
//! v23.8.0, the normative `docs/TRANSIT_HANDSHAKE_V2.md`). It invents no
//! cryptography: every hash, KDF, MAC, AEAD and encapsulation is the
//! upstream's. What it adds is the shape this library wants: byte parts in,
//! byte parts out, one error type with telemetry tokens, and a static-key
//! trait so a hardware keyring can hold the node's link key.
//!
//! There are no sockets, no clock reads, no global state and no async here.
//! The caller feeds bytes and gets bytes. Randomness comes from the RNG the
//! caller passes in.
//!
//! # Rules the caller relies on
//!
//! 1. **Sending the answer attributes nothing.** The responder's
//!    [`ResponderStep::Answer`] only says a reply exists. The initiator is
//!    attributed when [`ResponderHandshake::confirm`] (or
//!    [`ResponderHandshake::confirm_promotion`]) returns it, and at no earlier
//!    point. A replayed first message is answered like any other, and it
//!    cannot be confirmed.
//! 2. **Any error from `confirm` or `confirm_promotion` means close the
//!    link.** The same holds for every other error from this module. After an
//!    error the handshake object refuses all further input with
//!    [`HandshakeError::Closed`].
//! 3. **In first-contact mode the link serves only first contact until
//!    promotion.** [`Attribution::PossessionOnly`] says the initiator holds
//!    its ephemeral key. It does not say who the initiator is. Only
//!    [`Attribution::Initiator`] does.
//! 4. **Encapsulation randomness is never reused.** Every encapsulation draws
//!    fresh bytes from the caller's RNG at the moment it runs. This module
//!    keeps none of them. Pass an RNG that is never rewound or cloned.
//! 5. **The per-frame seal is not in this module.** It hands back
//!    [`SessionKeys`] and the plaintext of the first sealed frame. Sealing and
//!    opening frames, key phases and replay windows belong to the link seal.
//!
//! # Where this follows the upstream rather than the brief
//!
//! - The upstream draws the ephemeral seed and encapsulation bytes from a
//!   caller-supplied RNG or from byte arrays. This driver takes an RNG
//!   (`rand::RngCore + rand::CryptoRng`) and draws with `try_fill_bytes`.
//! - The upstream static decapsulation closures take a 1120-byte array.
//!   [`StaticDecap::decap`] takes a slice and refuses a wrong length.
//! - The upstream part framing has no sequence numbers. A repeated start part
//!   or a part after completion is refused by the upstream reassembler; a
//!   swapped or repeated continuation is not detected by framing and fails at
//!   the next cryptographic check instead.

use std::sync::Arc;

use ciris_crypto::transit::{
    encode_parts, Confirmation, Initiator, InitiatorLink, InitiatorState, NoDecap, Reassembler,
    Responder, ResponderState, SharedSecret, TransitError,
};
use ciris_crypto::xwing::{XWingPublicKey, XWingSecretKey, XWING_PUBLIC_KEY_LEN};
use ciris_crypto::CryptoError;
use rand::{CryptoRng, RngCore};
use zeroize::Zeroizing;

pub use ciris_crypto::transit::{Mode, Role, SessionKeys};

/// Length of an X-Wing static public key.
pub const STATIC_PUBLIC_LEN: usize = XWING_PUBLIC_KEY_LEN;

/// The 16-byte link id the handshake is bound to.
///
/// This is the wire link id of the Reticulum link (the hash of the link
/// request). A first message captured on one link is worthless on another.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct LinkId(pub [u8; 16]);

/// Every refusal this driver can give.
///
/// Each variant has a stable telemetry token from [`HandshakeError::token`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum HandshakeError {
    /// The upstream state machine refused. The inner error says why.
    #[error("link handshake refused: {0}")]
    Transit(TransitError),
    /// A static public key is not a valid X-Wing key.
    #[error("link handshake: static public key invalid")]
    StaticKeyInvalid,
    /// The node's static key could not decapsulate.
    #[error("link handshake: static decapsulation failed")]
    StaticDecapFailed,
    /// The RNG refused to produce bytes.
    #[error("link handshake: RNG failed")]
    RngFailed,
    /// An earlier error closed this handshake. Close the link.
    #[error("link handshake: closed by an earlier error")]
    Closed,
    /// A call arrived in a state that cannot take it.
    #[error("link handshake: call out of order")]
    OutOfOrder,
}

impl From<TransitError> for HandshakeError {
    fn from(e: TransitError) -> Self {
        Self::Transit(e)
    }
}

impl HandshakeError {
    /// The stable telemetry token: lowercase snake case, prefixed `link_hs_`.
    #[must_use]
    pub fn token(&self) -> &'static str {
        match self {
            Self::Transit(e) => transit_token(*e),
            Self::StaticKeyInvalid => "link_hs_static_key_invalid",
            Self::StaticDecapFailed => "link_hs_static_decap_failed",
            Self::RngFailed => "link_hs_rng_failed",
            Self::Closed => "link_hs_closed",
            Self::OutOfOrder => "link_hs_out_of_order",
        }
    }
}

/// The token of one upstream refusal. Spelled out so each is a static string.
fn transit_token(e: TransitError) -> &'static str {
    match e {
        TransitError::Truncated => "link_hs_truncated",
        TransitError::TrailingBytes => "link_hs_trailing_bytes",
        TransitError::BadLength => "link_hs_bad_length",
        TransitError::KeyIdInvalid => "link_hs_key_id_invalid",
        TransitError::ResponderKeyIdMismatch => "link_hs_responder_key_id_mismatch",
        TransitError::SuiteUnknown => "link_hs_suite_unknown",
        TransitError::SuiteV1Refused => "link_hs_suite_v1_refused",
        TransitError::MessageType => "link_hs_message_type",
        TransitError::PublicKeyInvalid => "link_hs_public_key_invalid",
        TransitError::IdentityOpenFailed => "link_hs_identity_open_failed",
        TransitError::IdentityBlockMalformed => "link_hs_identity_block_malformed",
        TransitError::FlagsUnknown => "link_hs_flags_unknown",
        TransitError::ModeMismatch => "link_hs_mode_mismatch",
        TransitError::DecapsulationFailed => "link_hs_decapsulation_failed",
        TransitError::ConfirmMismatch => "link_hs_confirm_mismatch",
        TransitError::NotCtkc => "link_hs_not_ctkc",
        TransitError::CtkcMismatch => "link_hs_ctkc_mismatch",
        TransitError::PromotionCommitmentMismatch => "link_hs_promotion_commitment_mismatch",
        TransitError::NotPromotable => "link_hs_not_promotable",
        TransitError::OutOfOrder => "link_hs_transit_out_of_order",
        TransitError::RngUnavailable => "link_hs_rng_unavailable",
        TransitError::FramingV1Refused => "link_hs_framing_v1_refused",
        TransitError::FramingVersionUnsupported => "link_hs_framing_version_unsupported",
        TransitError::FramingMalformed => "link_hs_framing_malformed",
        TransitError::FramingPartKind => "link_hs_framing_part_kind",
        TransitError::FramingTooLarge => "link_hs_framing_too_large",
        TransitError::FramingOutOfOrder => "link_hs_framing_out_of_order",
        // The upstream enum is non-exhaustive: a refusal added later still
        // gets a token until this match learns its name.
        _ => "link_hs_transit_other",
    }
}

/// The node's static link key: the X-Wing key its signed binding publishes.
///
/// The secret may live in a vault. The driver only ever asks for a
/// decapsulation and for the public half.
pub trait StaticDecap: Send + Sync {
    /// Decapsulate a 1120-byte X-Wing ciphertext with the static secret.
    ///
    /// # Errors
    /// [`HandshakeError::StaticDecapFailed`] on a wrong-length ciphertext or a
    /// vault failure.
    fn decap(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, HandshakeError>;

    /// The 1216-byte public key.
    fn public(&self) -> [u8; STATIC_PUBLIC_LEN];
}

/// A static key held in memory, from a 32-byte X-Wing seed.
///
/// For tests and for nodes with no hardware keyring (the software custody class's
/// key source). The seed MUST come from the operating system's random generator
/// or from a sealed store: it is the host's responsibility, and nothing here can
/// check its entropy. A fixed or guessable seed makes this node's static key
/// public.
pub struct SoftStatic {
    secret: XWingSecretKey,
    public: [u8; STATIC_PUBLIC_LEN],
}

impl SoftStatic {
    /// Build the key from its X-Wing seed.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let secret = XWingSecretKey::from_seed(*seed);
        let public = *secret.public_key().as_bytes();
        Self { secret, public }
    }
}

impl std::fmt::Debug for SoftStatic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SoftStatic { .. }")
    }
}

impl StaticDecap for SoftStatic {
    fn decap(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, HandshakeError> {
        self.secret
            .decapsulate(ct)
            .map_err(|_| HandshakeError::StaticDecapFailed)
    }

    fn public(&self) -> [u8; STATIC_PUBLIC_LEN] {
        self.public
    }
}

/// What the responder learns once a confirmation verifies.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Attribution {
    /// The link is attributed to this initiator key id.
    Initiator(String),
    /// First contact: the initiator holds its ephemeral key and nothing more.
    /// The link serves first contact only until promotion.
    PossessionOnly,
}

/// The result of feeding the initiator one part of the responder's answer.
#[derive(Debug)]
pub enum InitiatorStep {
    /// The answer is incomplete. Feed the next part.
    NeedMore,
    /// The link is keyed and the responder is confirmed.
    Keyed {
        /// The two direction keys.
        keys: SessionKeys,
        /// Mutual, or first contact.
        mode: Mode,
        /// The plaintext of the first frame to seal under the initiator's
        /// send key. Send nothing else first.
        confirm_frame_plaintext: Vec<u8>,
    },
}

/// The result of feeding the initiator one part of a promotion message.
#[derive(Debug)]
pub enum PromotionStep {
    /// The message is incomplete. Feed the next part.
    NeedMore,
    /// The link is re-keyed.
    Rekeyed {
        /// The new direction keys.
        keys: SessionKeys,
        /// The new key phase (1 after the one allowed promotion).
        phase: u8,
        /// The plaintext of the first frame to seal under the new send key.
        confirm_frame_plaintext: Vec<u8>,
    },
}

/// The result of feeding the responder the parts of a first message.
#[derive(Debug)]
pub enum ResponderStep {
    /// The first message is incomplete. Call again with every part so far.
    NeedMore,
    /// The first message was accepted and answered. Attributes nothing.
    Answer {
        /// The framed parts of the answer, in order.
        parts_to_send: Vec<Vec<u8>>,
        /// The two direction keys.
        keys: SessionKeys,
        /// Mutual, or first contact.
        mode: Mode,
        /// The state that waits for the initiator's confirmation.
        state: Box<ResponderHandshake>,
    },
}

fn draw<const N: usize, R: RngCore + CryptoRng>(
    rng: &mut R,
) -> Result<Zeroizing<[u8; N]>, HandshakeError> {
    let mut out = Zeroizing::new([0u8; N]);
    rng.try_fill_bytes(&mut out[..])
        .map_err(|_| HandshakeError::RngFailed)?;
    Ok(out)
}

fn parse_public(bytes: &[u8; STATIC_PUBLIC_LEN]) -> Result<XWingPublicKey, HandshakeError> {
    XWingPublicKey::from_bytes(bytes).map_err(|_| HandshakeError::StaticKeyInvalid)
}

/// Adapt a [`StaticDecap`] to the upstream's decapsulation closure.
fn adapt(
    s: &dyn StaticDecap,
) -> impl FnOnce(&[u8; 1120]) -> Result<SharedSecret, CryptoError> + '_ {
    move |ct| {
        s.decap(ct.as_slice())
            .map_err(|_| CryptoError::InvalidCiphertext {
                reason: "static decapsulation failed".to_owned(),
            })
    }
}

/// Feed `parts` to a fresh reassembler and return the message if whole.
fn reassemble<P: AsRef<[u8]>>(parts: &[P]) -> Result<Option<Vec<u8>>, HandshakeError> {
    let mut r = Reassembler::new();
    let mut out = None;
    for p in parts {
        out = r.push(p.as_ref())?;
    }
    Ok(out)
}

/// The initiator (the dialler) side of the handshake.
pub struct InitiatorHandshake {
    state: Option<InitiatorState>,
    link: Option<InitiatorLink>,
    own_static: Option<Arc<dyn StaticDecap>>,
    reassembler: Reassembler,
    closed: bool,
}

impl std::fmt::Debug for InitiatorHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitiatorHandshake")
            .field("keyed", &self.link.is_some())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl InitiatorHandshake {
    /// Build the first message and return it as framed parts of at most
    /// `part_size` bytes each (headers included), in order.
    ///
    /// `own_static` is `None` for a node that publishes no link key (a
    /// client-only phone); such a node can never be promoted.
    ///
    /// # Errors
    /// [`HandshakeError::StaticKeyInvalid`], [`HandshakeError::RngFailed`],
    /// or the upstream's refusals (an empty or over-long key id, a part size
    /// too small).
    pub fn start<R: RngCore + CryptoRng>(
        link_id: LinkId,
        own_key_id: &str,
        responder_key_id: &str,
        responder_static_pub: &[u8; STATIC_PUBLIC_LEN],
        own_static: Option<Arc<dyn StaticDecap>>,
        part_size: usize,
        rng: &mut R,
    ) -> Result<(Self, Vec<Vec<u8>>), HandshakeError> {
        let responder_pk = parse_public(responder_static_pub)?;
        let own_pk = match &own_static {
            Some(s) => Some(parse_public(&s.public())?),
            None => None,
        };
        let e_seed = draw::<32, R>(rng)?;
        let rand1 = draw::<64, R>(rng)?;
        let (state, msg1) = Initiator::start(
            &link_id.0,
            &responder_pk,
            responder_key_id,
            own_key_id,
            own_pk.as_ref(),
            &e_seed,
            &rand1,
        )?;
        let parts = encode_parts(&msg1, part_size)?;
        Ok((
            Self {
                state: Some(state),
                link: None,
                own_static,
                reassembler: Reassembler::new(),
                closed: false,
            },
            parts,
        ))
    }

    /// Feed one part of the responder's answer.
    ///
    /// # Errors
    /// Any refusal closes the link: a framing error, a bad answer, or a
    /// confirmation that does not verify. Later calls give
    /// [`HandshakeError::Closed`].
    pub fn on_parts(&mut self, part: &[u8]) -> Result<InitiatorStep, HandshakeError> {
        self.guard()?;
        let r = self.on_parts_inner(part);
        self.close_on_err(r)
    }

    fn on_parts_inner(&mut self, part: &[u8]) -> Result<InitiatorStep, HandshakeError> {
        let Some(msg2) = self.reassembler.push(part)? else {
            return Ok(InitiatorStep::NeedMore);
        };
        let state = self.state.take().ok_or(HandshakeError::OutOfOrder)?;
        let link = match &self.own_static {
            Some(s) => state.finish(&msg2, Some(adapt(s.as_ref())))?,
            None => state.finish(&msg2, None::<NoDecap>)?,
        };
        let step = InitiatorStep::Keyed {
            keys: link.keys().clone(),
            mode: link.mode(),
            confirm_frame_plaintext: link.ctkc().to_vec(),
        };
        self.link = Some(link);
        // The answer's reassembler is spent; a promotion message gets a fresh one.
        self.reassembler = Reassembler::new();
        Ok(step)
    }

    /// Feed one part of the promotion message (first contact only).
    ///
    /// # Errors
    /// As [`Self::on_parts`]. Also [`HandshakeError::OutOfOrder`] before the
    /// link is keyed, and the upstream's not-promotable refusal for a link
    /// that is already mutual or has no static key.
    pub fn on_promotion(&mut self, part: &[u8]) -> Result<PromotionStep, HandshakeError> {
        self.guard()?;
        let r = self.on_promotion_inner(part);
        self.close_on_err(r)
    }

    fn on_promotion_inner(&mut self, part: &[u8]) -> Result<PromotionStep, HandshakeError> {
        if self.link.is_none() {
            return Err(HandshakeError::OutOfOrder);
        }
        let Some(msg3) = self.reassembler.push(part)? else {
            return Ok(PromotionStep::NeedMore);
        };
        let own = self.own_static.clone();
        let link = self.link.as_mut().ok_or(HandshakeError::OutOfOrder)?;
        let ctkc = match own {
            Some(s) => link.on_promote(&msg3, adapt(s.as_ref()))?,
            // No static: the upstream refuses with its not-promotable error.
            None => link.on_promote(&msg3, |_ct: &[u8; 1120]| {
                Err(CryptoError::InvalidCiphertext {
                    reason: "no static key".to_owned(),
                })
            })?,
        };
        let step = PromotionStep::Rekeyed {
            keys: link.keys().clone(),
            phase: link.key_phase(),
            confirm_frame_plaintext: ctkc.to_vec(),
        };
        self.reassembler = Reassembler::new();
        Ok(step)
    }

    /// The current direction keys, once the link is keyed.
    #[must_use]
    pub fn keys(&self) -> Option<&SessionKeys> {
        self.link.as_ref().map(InitiatorLink::keys)
    }

    /// The previous phase's keys after a promotion, until retired.
    #[must_use]
    pub fn previous_keys(&self) -> Option<&SessionKeys> {
        self.link.as_ref().and_then(InitiatorLink::previous_keys)
    }

    /// Drop the previous phase's keys.
    pub fn retire_previous_keys(&mut self) {
        if let Some(l) = self.link.as_mut() {
            l.retire_previous_keys();
        }
    }

    /// The key phase: 0 after the answer, 1 after a promotion.
    #[must_use]
    pub fn key_phase(&self) -> Option<u8> {
        self.link.as_ref().map(InitiatorLink::key_phase)
    }

    /// The link's handshake transcript hash (`h3`; `h3'` after a promotion):
    /// the value the confirmation MACs cover and both ends hold alike. It is
    /// the signing context of a join request (`super::join_proof`). `None`
    /// before the link is keyed and after the handshake has closed.
    #[must_use]
    pub fn transcript(&self) -> Option<[u8; 32]> {
        if self.closed {
            return None;
        }
        self.link.as_ref().map(|l| *l.transcript_hash())
    }

    fn guard(&self) -> Result<(), HandshakeError> {
        if self.closed {
            Err(HandshakeError::Closed)
        } else {
            Ok(())
        }
    }

    fn close_on_err<T>(&mut self, r: Result<T, HandshakeError>) -> Result<T, HandshakeError> {
        if r.is_err() {
            self.closed = true;
            self.state = None;
        }
        r
    }
}

/// The responder (the dialled node) side of the handshake.
pub struct ResponderHandshake {
    state: ResponderState,
    part_size: usize,
    closed: bool,
}

impl std::fmt::Debug for ResponderHandshake {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResponderHandshake")
            .field("attributed", &self.state.is_attributed())
            .field("closed", &self.closed)
            .finish_non_exhaustive()
    }
}

impl ResponderHandshake {
    /// Answer the first message. `parts` are every part received so far, in
    /// arrival order; with an incomplete message this returns
    /// [`ResponderStep::NeedMore`] and touches neither the key nor the RNG.
    ///
    /// `lookup_initiator_static` runs only after the sealed identity opens,
    /// and only when the initiator committed to a static key. It gets the
    /// initiator key id and the 32-byte commitment and returns the 1216-byte
    /// public key of the initiator's binding if this node holds it. The mode
    /// is mutual only when that key hashes to the commitment.
    ///
    /// Rule 1: the answer attributes nothing.
    ///
    /// # Errors
    /// Every refusal closes the link: a framing error, a first message for
    /// another responder key, a sealed identity that does not open, a bad
    /// static key. See the upstream refusals through [`HandshakeError::token`].
    #[allow(clippy::too_many_arguments)]
    pub fn accept<R, P>(
        link_id: LinkId,
        own_key_id: &str,
        own_static: &Arc<dyn StaticDecap>,
        lookup_initiator_static: impl FnOnce(&str, &[u8; 32]) -> Option<[u8; STATIC_PUBLIC_LEN]>,
        parts: &[P],
        part_size: usize,
        rng: &mut R,
    ) -> Result<ResponderStep, HandshakeError>
    where
        R: RngCore + CryptoRng,
        P: AsRef<[u8]>,
    {
        let Some(msg1) = reassemble(parts)? else {
            return Ok(ResponderStep::NeedMore);
        };
        let own_pk = parse_public(&own_static.public())?;
        let rand2 = draw::<64, R>(rng)?;
        let rand3 = draw::<64, R>(rng)?;
        let (state, msg2, mode) = Responder::accept(
            &link_id.0,
            &own_pk,
            own_key_id,
            &msg1,
            adapt(own_static.as_ref()),
            |kid, commitment| {
                lookup_initiator_static(kid, commitment)
                    .and_then(|b| XWingPublicKey::from_bytes(&b).ok())
            },
            &rand2,
            &rand3,
        )?;
        let parts_to_send = encode_parts(&msg2, part_size)?;
        let keys = state.keys().clone();
        Ok(ResponderStep::Answer {
            parts_to_send,
            keys,
            mode,
            state: Box::new(Self {
                state,
                part_size,
                closed: false,
            }),
        })
    }

    /// Set the part size the promotion message is cut to. The link's limit
    /// can fall after the answer was cut (a move onto a smaller path), so the
    /// caller gives the live value before it promotes. A zero is ignored.
    pub fn set_part_size(&mut self, part_size: usize) {
        if part_size > 0 {
            self.part_size = part_size;
        }
    }

    /// Check the initiator's first sealed frame, the confirmation.
    ///
    /// Rule 2: any error means close the link.
    ///
    /// # Errors
    /// The upstream's not-a-confirmation and confirmation-mismatch refusals,
    /// or [`HandshakeError::Closed`] after an earlier error.
    pub fn confirm(&mut self, ctkc_plaintext: &[u8]) -> Result<Attribution, HandshakeError> {
        self.guard()?;
        match self.state.confirm(ctkc_plaintext) {
            Ok(Confirmation::Attributed) => Ok(self.attribution()),
            Ok(_) => Ok(Attribution::PossessionOnly),
            Err(e) => Err(self.close(e.into())),
        }
    }

    /// Promote a confirmed first-contact link, now that the initiator's
    /// binding is held. Returns the framed parts of the promotion message to
    /// send under the current keys. After this call [`Self::keys`] holds the
    /// new phase; frames sent after the promotion message use it.
    ///
    /// A refusal here does not close the link: a binding that does not match
    /// the committed static leaves the link at first contact. Only
    /// [`Self::confirm_promotion`] closes it.
    ///
    /// # Errors
    /// [`HandshakeError::StaticKeyInvalid`], [`HandshakeError::RngFailed`], the
    /// upstream's not-promotable and commitment-mismatch refusals.
    pub fn promote<R: RngCore + CryptoRng>(
        &mut self,
        initiator_static_pub: &[u8; STATIC_PUBLIC_LEN],
        rng: &mut R,
    ) -> Result<Vec<Vec<u8>>, HandshakeError> {
        self.guard()?;
        let pk = parse_public(initiator_static_pub)?;
        let rand = draw::<64, R>(rng)?;
        let msg3 = self.state.promote(&pk, &rand)?;
        Ok(encode_parts(&msg3, self.part_size)?)
    }

    /// Check the initiator's first frame of the new phase.
    ///
    /// Rule 2: any error means close the link.
    ///
    /// # Errors
    /// As [`Self::confirm`].
    pub fn confirm_promotion(
        &mut self,
        ctkc_plaintext: &[u8],
    ) -> Result<Attribution, HandshakeError> {
        self.guard()?;
        match self.state.confirm_promotion(ctkc_plaintext) {
            Ok(_) => Ok(self.attribution()),
            Err(e) => Err(self.close(e.into())),
        }
    }

    fn attribution(&self) -> Attribution {
        Attribution::Initiator(self.state.initiator_key_id().to_owned())
    }

    /// The current direction keys.
    #[must_use]
    pub fn keys(&self) -> &SessionKeys {
        self.state.keys()
    }

    /// The previous phase's keys after a promotion, until retired.
    #[must_use]
    pub fn previous_keys(&self) -> Option<&SessionKeys> {
        self.state.previous_keys()
    }

    /// Drop the previous phase's keys.
    pub fn retire_previous_keys(&mut self) {
        self.state.retire_previous_keys();
    }

    /// The key phase: 0 after the answer, 1 after a promotion.
    #[must_use]
    pub fn key_phase(&self) -> u8 {
        self.state.key_phase()
    }

    /// The link's handshake transcript hash (`h3`; `h3'` after a promotion),
    /// equal to the initiator's. `None` once the handshake has closed.
    #[must_use]
    pub fn transcript(&self) -> Option<[u8; 32]> {
        if self.closed {
            return None;
        }
        Some(*self.state.transcript_hash())
    }

    /// Mutual, or first contact (mutual after a confirmed promotion).
    #[must_use]
    pub fn mode(&self) -> Mode {
        self.state.mode()
    }

    /// The initiator key id the first message claims. It is a claim until
    /// [`Self::confirm`] or [`Self::confirm_promotion`] returns
    /// [`Attribution::Initiator`].
    #[must_use]
    pub fn claimed_initiator_key_id(&self) -> &str {
        self.state.initiator_key_id()
    }

    fn guard(&self) -> Result<(), HandshakeError> {
        if self.closed {
            Err(HandshakeError::Closed)
        } else {
            Ok(())
        }
    }

    fn close(&mut self, e: HandshakeError) -> HandshakeError {
        self.closed = true;
        e
    }
}

#[cfg(test)]
#[path = "handshake/tests.rs"]
mod tests;
