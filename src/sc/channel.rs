//! The secure channel a node answers on: §5.5's rules, both handshakes, and the session they
//! produce.
//!
//! [`PaseResponder`] and [`CaseResponder`] are state machines over their own messages, and it is
//! right that they are: they take their inputs as parameters, so a test drives them with
//! fixtures and no node. What neither of them is, is *the node's secure channel* — and the
//! difference is a list of rules that belong to no handshake:
//!
//! * **§5.5's three admission rules.** One handshake at a time, sixty seconds to finish it,
//!   twenty failures and commissioning mode ends. None is a property of SPAKE2+; all three are
//!   properties of the channel it runs on, and a node that answers every `PBKDFParamRequest`
//!   unconditionally lets a second commissioner step into the first one's handshake and finish
//!   it in their place. A published analysis of Matter found exactly that missing from a
//!   *certified* implementation ([`commissioning::admission`](crate::commissioning::admission)).
//! * **§11.19.8.1's ephemeral verifier.** While an Enhanced Commissioning window is open, PASE
//!   runs against the verifier the administrator supplied — not the factory passcode. A node
//!   that answers with its own is a node whose printed passcode still works after an
//!   administrator deliberately replaced it.
//! * **§4.11.1.1's eviction.** The session a handshake produces has to go somewhere, and when
//!   there is no room the least recently used one is evicted and told so.
//! * **§6.2.3's attestation challenge.** PASE produces it beside the session keys, it never
//!   crosses the wire, and `AttestationRequest` signs over it. A node that forgets to keep it
//!   cannot answer the command that proves it is a genuine device.
//!
//! Every one of those was, until this module existed, the application's to remember — which in
//! this repository meant two hundred lines of `examples/light.rs`, where seven of the
//! interoperability defects found so far have lived.
//!
//! # What it does not own
//!
//! The socket, the clock and the buffers. [`Channel::on_message`] is sans-I/O like everything
//! else here: it is handed the opcode and the body, and it returns what to send. The caller
//! still decides when to read and when to write, and still owns the interaction model above it.

use core::cell::RefCell;

use crate::commissioning::admission::{Admit, PASE_ESTABLISHMENT_TIMEOUT, PaseAdmission};
use crate::commissioning::window::CommissioningWindow;
use crate::config::Config;
use crate::crypto::{KeyStore, Spake2pVerifierData, SymmetricKey};
use crate::error::{Error, ErrorCode, Result};
use crate::exchange::{ExchangeKey, Role as ExchangeRole};
use crate::fabric::FabricTable;
use crate::messaging::{Evicted, Messaging};
use crate::msg::{FabricIndex, SessionId};
use crate::platform::{Duration, Instant, Rng};
use crate::sc::status::{SecureChannelCode, StatusReport};
use crate::sc::{
    CaseResponder, PaseResponder, PbkdfParameters, ResponderConfig, SessionParams, Sigma1, Sigma3,
    opcode,
};
use crate::session::{Role, SecureSession, SessionKind};

/// What the node brings to a handshake: its credentials, its randomness and its clock.
///
/// Borrowed rather than owned, and per call rather than per channel, because every one of these
/// belongs to the node and outlives any one handshake — and because a `Channel` that owned them
/// would need six type parameters to say so.
pub struct ChannelContext<'a, C: Config, const N: usize, K: KeyStore, R: Rng> {
    /// The fabrics `AddNOC` created, which is what CASE resolves a destination identifier
    /// against.
    pub fabrics: &'a RefCell<FabricTable<C, N>>,
    /// A fabric's Identity Protection Keys, from group key set 0
    /// ([`GroupKeys::ipks`](crate::group::GroupKeys::ipks)).
    pub ipks: &'a dyn Fn(&crate::fabric::Fabric) -> super::case::Ipks,
    /// The current time as a Matter `epoch-s`, if the node knows it: what a certificate's
    /// validity period is held to (§3.5.6).
    pub utc: Option<u32>,
    /// Where private keys live: the key store is the platform's, never this crate's.
    pub keys: &'a RefCell<K>,
    /// The only source of randomness the handshakes have.
    pub rng: &'a R,
    /// The commissioning window, which decides whether PASE runs against the factory verifier
    /// or an administrator's (§11.19.8.1), and which closes after twenty failures.
    pub window: &'a RefCell<CommissioningWindow>,
    /// The factory SPAKE2+ verifier, derived from the printed passcode at manufacture.
    pub verifier: &'a Spake2pVerifierData,
    /// The PBKDF parameters that verifier was derived with.
    pub parameters: &'a PbkdfParameters,
    /// What this node tells its peers about itself (§4.13.1).
    pub session_params: SessionParams,
    /// Now. Nothing in this crate reads a clock for itself, so the caller says what time it is.
    pub now: Instant,
}

/// The three buffers a handshake needs, named rather than positional.
///
/// All three are `&mut [u8]`, so passing them in the wrong order type-checks — and the failure
/// would be a reply written into the buffer holding the eviction report, which is a message sent
/// to the wrong peer rather than a compile error. They are named for the same reason
/// [`Sigma2Randomness`](super::case::Sigma2Randomness) is.
pub struct ChannelBuffers<'a> {
    /// Where the answer to this message is written.
    pub reply: &'a mut [u8],
    /// Scratch for framing, when installing a session has to evict one.
    pub frame: &'a mut [u8],
    /// Where §4.11.1.1's `CloseSession` report to the evicted peer is left, ready to send.
    pub evict: &'a mut [u8],
}

/// A session this channel established, and everything the node needs to know about it.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Established {
    /// The local session id it was installed under.
    pub session: SessionId,
    /// Which handshake produced it.
    pub kind: SessionKind,
    /// The fabric, for a CASE session; [`FabricIndex::NONE`] for PASE, which has none until
    /// §11.18.6.8 step 10a binds one.
    pub fabric: FabricIndex,
    /// §6.2.3's attestation challenge, for a PASE session.
    ///
    /// It never crosses the wire and `AttestationRequest` signs over it, so a node that drops it
    /// cannot answer the one command that proves it is a genuine device.
    pub challenge: Option<SymmetricKey>,
}

/// What [`Channel::on_message`] produced.
#[derive(Debug)]
#[non_exhaustive]
pub struct ChannelReply {
    /// The opcode to send back, and how much of the reply buffer it occupies.
    ///
    /// `None` means say nothing: a message for a handshake that is not running is dropped
    /// rather than answered, because answering it would tell a stranger what state the node is
    /// in.
    pub reply: Option<(u8, usize)>,
    /// Whether the answer asks for an acknowledgement. Only `Busy` does not (§4.11.1.5): "Set
    /// the R Flag to 0".
    pub reliable: bool,
    /// Why the handshake failed, when it did. The answer, if there is one, tells the peer less.
    pub refused: Option<Error>,
    /// The session this message completed, if it completed one.
    pub established: Option<Established>,
    /// A session evicted to make room for it (§4.11.1.1), whose peer is owed the report already
    /// framed in the eviction buffer.
    pub evicted: Option<Evicted>,
}

impl ChannelReply {
    const SILENT: Self = Self {
        reply: None,
        reliable: true,
        refused: None,
        established: None,
        evicted: None,
    };

    const fn answer(opcode: u8, len: usize) -> Self {
        Self {
            reply: Some((opcode, len)),
            ..Self::SILENT
        }
    }

    /// "Not now", with how long the peer should wait before it asks again.
    fn busy(wait: Duration, reply: &mut [u8]) -> Result<Self> {
        let wait = u16::try_from(wait.as_millis()).unwrap_or(u16::MAX);
        let len = StatusReport::busy(&wait.to_le_bytes()).encode(reply)?;
        Ok(Self {
            reliable: false,
            ..Self::answer(opcode::STATUS_REPORT, len)
        })
    }

    /// A handshake that ends here, and what the peer is told about it.
    fn refuse(code: SecureChannelCode, why: Option<Error>, reply: &mut [u8]) -> Result<Self> {
        let len = StatusReport::secure_channel(code).encode(reply)?;
        Ok(Self {
            refused: why,
            ..Self::answer(opcode::STATUS_REPORT, len)
        })
    }
}

/// How long a CASE handshake has to itself before another peer's `Sigma1` may take its place.
///
/// `Sigma1` carries nothing that proves who sent it, so a handshake that could be interrupted
/// at once could be interrupted by anybody, and one that never could would let an abandoned
/// `Sigma1` lock every administrator out.
pub const CASE_TAKEOVER_AFTER: Duration = Duration::from_secs(5);

/// The secure channel of one node: §5.5's admission rules, PASE, CASE, and session installation.
///
/// One at a time by construction — §5.5's first rule is that a node runs one handshake at a
/// time, so there is one slot for each kind and the type cannot represent two.
#[derive(Debug)]
pub struct Channel {
    admission: PaseAdmission,
    pase: Option<PaseResponder>,
    pase_local: SessionId,
    /// The exchange the PASE handshake runs on. Nothing on any other can touch it.
    pase_on: Option<ExchangeKey>,
    case: Option<CaseResponder>,
    case_on: Option<ExchangeKey>,
    case_since: Instant,
    case_local: SessionId,
    case_fabric: FabricIndex,
    challenge: Option<SymmetricKey>,
}

impl Default for Channel {
    fn default() -> Self {
        Self::new()
    }
}

impl Channel {
    /// A channel with nothing in flight.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            admission: PaseAdmission::new(),
            pase: None,
            pase_local: SessionId(0),
            pase_on: None,
            case: None,
            case_on: None,
            case_since: Instant::ZERO,
            case_local: SessionId(0),
            case_fabric: FabricIndex::NONE,
            challenge: None,
        }
    }

    /// §6.2.3's attestation challenge from the PASE session in progress or just established.
    #[must_use]
    pub fn attestation_challenge(&self) -> Option<&SymmetricKey> {
        self.challenge.as_ref()
    }

    /// Whether §5.5's channel is currently held by an established PASE session.
    #[must_use]
    pub const fn is_established(&self) -> bool {
        self.admission.is_established()
    }

    /// Whether too many attempts failed: "the Commissionee SHALL exit Commissioning Mode after 20
    /// failed attempts" (§5.5). It ends when a commissioning window is opened.
    #[must_use]
    pub const fn is_locked_out(&self) -> bool {
        self.admission.is_exhausted()
    }

    /// The PASE session holding the channel, if one does.
    #[must_use]
    pub const fn pase_session(&self) -> Option<SessionId> {
        if self.is_established() {
            Some(self.pase_local)
        } else {
            None
        }
    }

    /// Whether a handshake is running on `exchange`.
    #[must_use]
    pub fn is_running_on(&self, exchange: ExchangeKey) -> bool {
        self.pase_on == Some(exchange) || self.case_on == Some(exchange)
    }

    /// Re-admits PASE, which is what *opening* a commissioning window means (§5.5).
    ///
    /// A node commissioned once is not admitting anybody: the channel stays shut from the moment
    /// PASE succeeded until something says otherwise. Without this a node can never be
    /// commissioned twice — `OpenCommissioningWindow` succeeds, the node advertises, and every
    /// `PBKDFParamRequest` comes back `Busy`.
    pub const fn reopen(&mut self) {
        self.admission.reset();
    }

    /// Releases the channel when the PASE session on it closes (§5.5).
    ///
    /// "until session establishment fails or the successfully established PASE session is
    /// terminated on the commissioning channel" — and a commissioner is under no obligation to
    /// say so politely, which is why [`Received::SessionClosed`](crate::messaging::Received)
    /// and a closed commissioning window both end up here.
    pub fn closed(&mut self, session: SessionId) {
        if session == self.pase_local {
            self.admission.closed();
            self.pase = None;
            self.challenge = None;
        }
    }

    /// Abandons a PASE handshake in progress, as `RevokeCommissioning` requires (§11.19.8.3).
    pub fn revoke<C: Config, const S: usize, const X: usize>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
    ) {
        if self.end_pase(stack).is_some() {
            self.admission.closed();
        }
    }

    /// When a handshake in flight runs out of time, if one is running: §5.5's sixty seconds for
    /// PASE, and the same for CASE, which the specification leaves open.
    ///
    /// A deadline like any other, so it goes where the loop's other deadlines go rather than
    /// into a special case: `None` means nothing is waiting.
    #[must_use]
    pub fn deadline(&self) -> Option<Instant> {
        let case = self
            .case_on
            .map(|_| self.case_since.saturating_add(PASE_ESTABLISHMENT_TIMEOUT));
        match (self.admission.deadline(), case) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Drives the deadlines §5.5 puts on a handshake in flight.
    ///
    /// Call it from the run loop. A handshake that was abandoned holds the channel until it is
    /// reaped, and one unanswered request would otherwise lock a device out of commissioning for
    /// good. What comes back is the exchange the handshake ran on, whose peer is owed §5.5's
    /// `INVALID_PARAMETER`.
    pub fn poll<C: Config, const S: usize, const X: usize>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        now: Instant,
        window: &RefCell<CommissioningWindow>,
    ) -> Option<ExchangeKey> {
        if self.case_on.is_some()
            && self.case_since.saturating_add(PASE_ESTABLISHMENT_TIMEOUT) <= now
        {
            self.end_case(stack);
        }
        let failure = self.admission.poll(now)?;
        if failure.exit_commissioning_mode {
            window.borrow_mut().close();
        }
        self.end_pase(stack)
    }

    /// Answers one Secure Channel message (§4.11's opcodes) that arrived on `exchange`.
    ///
    /// `reply` is where the answer is written. `frame` and `evict` are the two buffers
    /// [`Messaging::install_session`] needs when a session has to be evicted to make room —
    /// §4.11.1.1's report is framed under the evicted session's own keys, so it has to be built
    /// before that session goes away, and the caller sends it afterwards.
    ///
    /// A message for a handshake that is not running on that exchange comes back with no reply
    /// at all: it tells a stranger nothing about the node, and it changes nothing. A handshake
    /// that fails is answered with a `StatusReport` and says why in [`ChannelReply::refused`].
    pub fn on_message<C, const S: usize, const X: usize, const N: usize, K, R>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        exchange: ExchangeKey,
        opcode: u8,
        body: &[u8],
        ctx: &ChannelContext<'_, C, N, K, R>,
        buffers: &mut ChannelBuffers<'_>,
    ) -> Result<ChannelReply>
    where
        C: Config,
        K: KeyStore,
        R: Rng,
    {
        // Sessions are established on the unsecured one, by whoever initiated the exchange.
        if exchange.session != SessionId::UNSECURED || exchange.role != ExchangeRole::Responder {
            return Ok(ChannelReply::SILENT);
        }
        let pase = self.pase_on == Some(exchange);
        let case = self.case_on == Some(exchange);
        match opcode {
            opcode::PBKDF_PARAM_REQUEST if !pase && !case => {
                self.pbkdf_param_request(stack, exchange, body, ctx, buffers.reply)
            }
            opcode::PAKE1 if pase => self.pake1(stack, body, ctx, buffers.reply),
            opcode::PAKE3 if pase => self.pake3(stack, body, ctx, buffers),
            opcode::SIGMA1 if !pase && !case => {
                self.sigma1(stack, exchange, body, ctx, buffers.reply)
            }
            opcode::SIGMA3 if case => self.sigma3(stack, body, ctx, buffers),
            // The initiator gave up. Waiting out the minute would only keep others away.
            opcode::STATUS_REPORT if pase => {
                self.fail_pase(stack, ctx.window);
                Ok(ChannelReply::SILENT)
            }
            opcode::STATUS_REPORT if case => {
                self.end_case(stack);
                Ok(ChannelReply::SILENT)
            }
            _ => Ok(ChannelReply::SILENT),
        }
    }

    /// §5.5's gate, then §4.14.1's first message.
    fn pbkdf_param_request<C, const S: usize, const X: usize, const N: usize, K, R>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        exchange: ExchangeKey,
        body: &[u8],
        ctx: &ChannelContext<'_, C, N, K, R>,
        reply: &mut [u8],
    ) -> Result<ChannelReply>
    where
        C: Config,
        K: KeyStore,
        R: Rng,
    {
        self.poll(stack, ctx.now, ctx.window);
        // A node with a fabric answers PASE only while an administrator has a window open.
        // Otherwise the printed passcode would stay a way in for the device's whole life.
        let commissionable =
            ctx.window.borrow().open(ctx.now).is_some() || ctx.fabrics.borrow().is_empty();
        match self.admission.admit(commissionable, ctx.now) {
            Admit::Admitted => {}
            // `Busy` says "not now", which is true while another commissioner holds the channel.
            // The rest will not change until the device is put back into commissioning mode.
            Admit::Busy => {
                let wait = self
                    .admission
                    .deadline()
                    .map_or(PASE_ESTABLISHMENT_TIMEOUT, |d| {
                        d.saturating_duration_since(ctx.now)
                    });
                return ChannelReply::busy(wait, reply);
            }
            _ => return ChannelReply::refuse(SecureChannelCode::InvalidParameter, None, reply),
        }

        self.pase_on = Some(exchange);
        stack.hold(exchange, true);
        match self.start_pase(stack, body, ctx, reply) {
            Ok(len) => Ok(ChannelReply::answer(opcode::PBKDF_PARAM_RESPONSE, len)),
            // A request this node could not parse is a failed attempt like any other: it frees
            // the channel, and it counts towards the twenty.
            Err(e) => {
                self.fail_pase(stack, ctx.window);
                ChannelReply::refuse(SecureChannelCode::InvalidParameter, Some(e), reply)
            }
        }
    }

    fn start_pase<C, const S: usize, const X: usize, const N: usize, K, R>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        body: &[u8],
        ctx: &ChannelContext<'_, C, N, K, R>,
        reply: &mut [u8],
    ) -> Result<usize>
    where
        C: Config,
        K: KeyStore,
        R: Rng,
    {
        // §11.19.8.1: an Enhanced window runs PASE against the verifier the *administrator*
        // supplied, with that command's salt and iteration count. A Basic window carries no
        // verifier and falls back to the factory one, which is what makes it Basic.
        let ephemeral = ctx.window.borrow().ephemeral(ctx.now).and_then(|e| {
            let verifier = Spake2pVerifierData::from_bytes(&e.verifier).ok()?;
            let parameters = PbkdfParameters::new(e.iterations, &e.salt).ok()?;
            Some((verifier, parameters))
        });
        let (verifier, parameters) = match ephemeral {
            Some(pair) => pair,
            None => (*ctx.verifier, ctx.parameters.clone()),
        };
        let mut responder = PaseResponder::new(
            ResponderConfig {
                verifier,
                parameters,
                session_params: Some(ctx.session_params),
            },
            stack.sessions_mut().allocate_id()?,
        );
        let mut random = [0u8; 32];
        ctx.rng.fill(&mut random)?;
        let len = responder.on_pbkdf_param_request(body, &random, reply)?;
        self.pase_local = responder.local_session_id();
        self.pase = Some(responder);
        Ok(len)
    }

    fn pake1<C, const S: usize, const X: usize, const N: usize, K, R>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        body: &[u8],
        ctx: &ChannelContext<'_, C, N, K, R>,
        reply: &mut [u8],
    ) -> Result<ChannelReply>
    where
        C: Config,
        K: KeyStore,
        R: Rng,
    {
        let Some(pase) = self.pase.as_mut() else {
            return Ok(ChannelReply::SILENT);
        };
        let mut random = [0u8; 32];
        match ctx
            .rng
            .fill(&mut random)
            .and_then(|()| pase.on_pake1(body, &random, reply))
        {
            Ok(len) => Ok(ChannelReply::answer(opcode::PAKE2, len)),
            Err(e) => {
                self.fail_pase(stack, ctx.window);
                ChannelReply::refuse(SecureChannelCode::InvalidParameter, Some(e), reply)
            }
        }
    }

    /// The last PASE message, and the session it produces.
    fn pake3<C, const S: usize, const X: usize, const N: usize, K, R>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        body: &[u8],
        ctx: &ChannelContext<'_, C, N, K, R>,
        buffers: &mut ChannelBuffers<'_>,
    ) -> Result<ChannelReply>
    where
        C: Config,
        K: KeyStore,
        R: Rng,
    {
        let Some(mut pase) = self.pase.take() else {
            return Ok(ChannelReply::SILENT);
        };
        let done = pase.on_pake3(body, buffers.reply).and_then(|(len, keys)| {
            let challenge = keys.attestation_challenge.clone();
            let mut session = SecureSession::new(
                self.pase_local,
                pase.peer_session_id(),
                SessionKind::Pase,
                Role::Responder,
                keys,
                ctx.rng.next_u32()?,
                ctx.now,
            );
            if let Some(params) = pase.peer_session_params() {
                session.mrp = params.to_mrp();
            }
            let evicted = stack.install_session(
                session,
                ctx.now,
                ctx.rng.next_u32()?,
                buffers.frame,
                buffers.evict,
            )?;
            Ok((len, challenge, evicted))
        });
        let (len, challenge, evicted) = match done {
            Ok(done) => done,
            Err(e) => {
                self.fail_pase(stack, ctx.window);
                return ChannelReply::refuse(
                    SecureChannelCode::InvalidParameter,
                    Some(e),
                    buffers.reply,
                );
            }
        };
        self.end_pase(stack);
        self.challenge = Some(challenge.clone());
        // §5.5 rule 1 holds "or has successfully established a session": the channel stays shut
        // until that session is closed.
        self.admission.established();
        Ok(ChannelReply {
            established: Some(Established {
                session: self.pase_local,
                kind: SessionKind::Pase,
                fabric: FabricIndex::NONE,
                challenge: Some(challenge),
            }),
            evicted,
            ..ChannelReply::answer(opcode::STATUS_REPORT, len)
        })
    }

    /// §4.14.2.3's Sigma1, answered against the fabric its destination identifier names.
    ///
    /// Nothing about a handshake in flight changes until this one has been accepted: a `Sigma1`
    /// that names no fabric here must not cost the one that did its answer.
    fn sigma1<C, const S: usize, const X: usize, const N: usize, K, R>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        exchange: ExchangeKey,
        body: &[u8],
        ctx: &ChannelContext<'_, C, N, K, R>,
        reply: &mut [u8],
    ) -> Result<ChannelReply>
    where
        C: Config,
        K: KeyStore,
        R: Rng,
    {
        // The same peer starting over is not in anybody's way but its own.
        if let Some(on) = self.case_on
            && on.link() != exchange.link()
        {
            let age = ctx.now.saturating_duration_since(self.case_since);
            if age < CASE_TAKEOVER_AFTER {
                return ChannelReply::busy(CASE_TAKEOVER_AFTER.saturating_sub(age), reply);
            }
        }
        let local = stack.sessions_mut().allocate_id()?;
        let mut responder_random = [0u8; 32];
        let mut ephemeral = [0u8; 32];
        let mut resumption = [0u8; 16];
        ctx.rng.fill(&mut responder_random)?;
        ctx.rng.fill(&mut ephemeral)?;
        ctx.rng.fill(&mut resumption)?;

        let accepted = Sigma1::decode(body).and_then(|sigma1| {
            super::case::accept_sigma1(
                &sigma1,
                &ctx.fabrics.borrow(),
                ctx.ipks,
                &mut *ctx.keys.borrow_mut(),
                local,
                Some(ctx.session_params),
                &super::case::Sigma2Randomness {
                    ephemeral: &ephemeral,
                    responder: &responder_random,
                    resumption: &resumption,
                },
                reply,
            )
        });
        match accepted {
            Ok((responder, fabric, len)) => {
                self.end_case(stack);
                self.case_local = local;
                self.case_fabric = fabric;
                self.case = Some(responder);
                self.case_on = Some(exchange);
                self.case_since = ctx.now;
                stack.hold(exchange, true);
                Ok(ChannelReply::answer(opcode::SIGMA2, len))
            }
            // §4.14.2.3: no fabric matched, which is the ordinary answer to a Sigma1 meant for
            // another node on the link. Anything else is this Sigma1's own fault.
            Err(e) => {
                let code = if e.code() == ErrorCode::NoSession {
                    SecureChannelCode::NoSharedTrustRoots
                } else {
                    SecureChannelCode::InvalidParameter
                };
                ChannelReply::refuse(code, Some(e), reply)
            }
        }
    }

    /// Sigma3, validated against the root of the fabric Sigma1 resolved.
    fn sigma3<C, const S: usize, const X: usize, const N: usize, K, R>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        body: &[u8],
        ctx: &ChannelContext<'_, C, N, K, R>,
        buffers: &mut ChannelBuffers<'_>,
    ) -> Result<ChannelReply>
    where
        C: Config,
        K: KeyStore,
        R: Rng,
    {
        let Some(mut responder) = self.case.take() else {
            return Ok(ChannelReply::SILENT);
        };
        self.end_case(stack);
        // The fabric is the one Sigma1 resolved, by index: a fabric id is the administrator's to
        // choose, and two roots may choose the same one.
        let done = Sigma3::decode(body).and_then(|sigma3| {
            let fabrics = ctx.fabrics.borrow();
            let (outcome, len) = responder.accept_sigma3(
                &sigma3,
                &fabrics,
                self.case_fabric,
                ctx.utc,
                buffers.reply,
            )?;
            // `local_node_id` is the one identity that cannot be left out: §4.9.2's nonce carries
            // the sender's operational node id, which is never in the header, so a session
            // without it encrypts everything unreadably.
            let fabric = fabrics
                .find(self.case_fabric)
                .ok_or(Error::new(ErrorCode::NoSession))?;
            let session =
                outcome.into_session(self.case_local, fabric, ctx.rng.next_u32()?, ctx.now);
            let evicted = stack.install_session(
                session,
                ctx.now,
                ctx.rng.next_u32()?,
                buffers.frame,
                buffers.evict,
            )?;
            Ok((len, evicted))
        });
        match done {
            Ok((len, evicted)) => Ok(ChannelReply {
                established: Some(Established {
                    session: self.case_local,
                    kind: SessionKind::Case,
                    fabric: self.case_fabric,
                    challenge: None,
                }),
                evicted,
                ..ChannelReply::answer(opcode::STATUS_REPORT, len)
            }),
            Err(e) => {
                ChannelReply::refuse(SecureChannelCode::InvalidParameter, Some(e), buffers.reply)
            }
        }
    }

    /// Forgets the PASE handshake, and lets go of the exchange it ran on.
    fn end_pase<C: Config, const S: usize, const X: usize>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
    ) -> Option<ExchangeKey> {
        self.pase = None;
        let on = self.pase_on.take()?;
        stack.hold(on, false);
        Some(on)
    }

    fn end_case<C: Config, const S: usize, const X: usize>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
    ) {
        self.case = None;
        if let Some(on) = self.case_on.take() {
            stack.hold(on, false);
        }
    }

    /// §5.5's failure path: the attempt frees the channel, counts towards the twenty, and closes
    /// the window when it reaches them.
    fn fail_pase<C: Config, const S: usize, const X: usize>(
        &mut self,
        stack: &mut Messaging<C, S, X>,
        window: &RefCell<CommissioningWindow>,
    ) {
        self.end_pase(stack);
        if self.admission.failed().exit_commissioning_mode {
            window.borrow_mut().close();
        }
    }
}
