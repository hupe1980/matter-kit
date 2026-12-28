//! The interaction-model path: one message in, at most one reply out (§8, §10.2.3).

use heapless::Vec;

use super::{
    AccessList, ChangeLog, Device, EventLog, Flight, GroupKeyStore, Notice, REPORT_LIMIT, Runtime,
    SUBSCRIPTION_PATHS, random,
};
use crate::acl::SubjectDescriptor;
use crate::clusters::groupcast::{GroupcastTestResultEnum, TestEvent, TestMode};
use crate::config::{Config, MAX_UDP_PAYLOAD};
use crate::crypto::{KeyStore, SymmetricKey};
use crate::error::{Error, ErrorCode, Result};
use crate::exchange::ExchangeKey;
use crate::im::{
    ArrayIter, AttributePath, ClusterHandler, CommandData, EventPath, InteractionContext,
    InvokeRequest, NewSubscription, ReadCursor, ReportReason, Request, Served, Server, Status,
    StatusResponse, SubscribeResponse, SubscriptionPolicy, opcode,
};
use crate::msg::{FabricIndex, NodeIdKind, ProtocolId, SessionId};
use crate::platform::{Duration, Instant, PeerAddr, Rng};
use crate::session::SessionKind;

/// How long a subscription whose report could not be built waits before the next attempt.
const REPORT_RETRY: Duration = Duration::from_secs(1);

/// Who is asking, read from the session an interaction arrived on (§6.6.6.3).
struct Asker {
    subject: SubjectDescriptor,
    fabric: Option<FabricIndex>,
    peer: Option<crate::msg::NodeId>,
    /// §6.2.3's attestation challenge, "derived during session establishment of the current
    /// secure session" — the session's own, never whichever handshake ran last. Taking it from
    /// the PASE channel leaves a CASE session with none, so a `CSRRequest` over CASE — the
    /// UpdateNOC rotation — is refused outright.
    challenge: Option<SymmetricKey>,
    kind: Option<SessionKind>,
}

/// How soon a command that had no answer yet is served again.
const COMMAND_RETRY: Duration = Duration::from_millis(100);

/// Whether the runtime can serve this request again later: one concrete command, not Timed. The
/// others in a batch would run twice, and a Timed window is used up by its first message.
fn may_wait(op: u8, body: &[u8]) -> bool {
    let Ok(request) = InvokeRequest::decode(body) else {
        return false;
    };
    let one = |mut commands: ArrayIter<'_, CommandData<'_>>| {
        let concrete = commands
            .next()
            .is_some_and(|c| c.is_ok_and(|c| c.path.endpoint.is_some()));
        concrete && commands.next().is_none()
    };
    op == opcode::INVOKE_REQUEST && !request.timed_request && request.commands().is_ok_and(one)
}

impl Asker {
    /// The facts an action is served with, all of them the session's.
    ///
    /// In one place, because every field is load-bearing and a second copy forgets one:
    ///
    /// - the **session**: §11.18.6.7 scopes CSR state to the session that requested it — "If
    ///   no context or memory exists of a prior CSRRequest command having been invoked in the
    ///   same secure session" — so without it one administrator's `AddNOC` consumes another's
    ///   `CSRRequest`;
    /// - its **kind**: §11.10.7.6 refuses `CommissioningComplete` "received outside a CASE
    ///   session (e.g., over Group messaging, or PASE session after AddNOC)";
    /// - the **accessing fabric**: §8.8.2.3 step b.v makes every fabric-scoped command
    ///   `UNSUPPORTED_ACCESS` without one, so a node that never sets it commissions and then
    ///   refuses `CommissioningComplete`;
    /// - the **peer node id**: §9.10.9.1's "Exactly one of AdminNodeID and AdminPasscodeID
    ///   SHALL be set, depending on whether the change occurred via a CASE or PASE session";
    /// - the **attestation challenge**: what `AttestationRequest` signs over (§6.2.3).
    fn context(&self, session: SessionId, now: Instant) -> InteractionContext<'_> {
        let mut ctx = InteractionContext::new().at(now).on_session(session);
        if let Some(kind) = self.kind {
            ctx = ctx.over(kind);
        }
        if let Some(fabric) = self.fabric {
            ctx = ctx.with_fabric(fabric);
        }
        if let Some(challenge) = &self.challenge {
            ctx = ctx.with_attestation_challenge(challenge);
        }
        if let Some(peer) = self.peer.filter(|id| id.kind() == NodeIdKind::Operational) {
            ctx = ctx.from_peer(peer);
        }
        ctx
    }
}

impl<
    C: Config,
    const S: usize,
    const X: usize,
    const I: usize,
    const R: usize,
    const Q: usize,
    const B: usize,
    const P: usize,
> Runtime<C, S, X, I, R, Q, B, P>
{
    /// §6.6.6.3 derives the subject from **session metadata**, never from the message: "the id in
    /// a message header is whatever the sender wrote, while the id in a session context is what
    /// CASE proved". Over PASE that is the commissioner; over CASE the peer CASE authenticated,
    /// with its fabric and CATs. A CASE session on the fabric `AddNOC` created and the fail-safe
    /// has not committed still counts as commissioning, which is how a commissioner that moved
    /// from PASE to CASE mid-flow keeps its standing.
    fn asker<K, G, H, Ac, Gk, Ev, V, const F: usize>(
        &self,
        device: &Device<'_, C, K, G, H, Ac, Gk, Ev, V, F>,
        session: SessionId,
        now: Instant,
    ) -> Asker
    where
        K: KeyStore,
        G: Rng,
        H: ClusterHandler,
        Ac: AccessList,
        Gk: GroupKeyStore,
        Ev: EventLog,
        V: ChangeLog,
    {
        let Some(session) = self.stack.sessions().find(session) else {
            return Asker {
                subject: SubjectDescriptor::unauthenticated(),
                fabric: None,
                peer: None,
                challenge: None,
                kind: None,
            };
        };
        let pending = device
            .commissioning
            .fail_safe
            .borrow()
            .armed(now)
            .and_then(|a| a.fabric_index);
        Asker {
            subject: SubjectDescriptor::from_session(session, pending),
            fabric: Some(session.fabric_index).filter(|i| i.0 != 0),
            peer: Some(session.peer_node_id),
            challenge: Some(session.keys.attestation_challenge.clone()),
            kind: Some(session.kind),
        }
    }

    /// Serves one interaction-model message on a session, driving §10.2.3's series and §8.5.2's
    /// subscribe flow. `Ok(None)` means send nothing — a suppressed write, or a `StatusResponse`
    /// acknowledging the last chunk of a finished series.
    pub(super) fn interaction<K, G, H, Ac, Gk, Ev, V, const F: usize>(
        &mut self,
        device: &Device<'_, C, K, G, H, Ac, Gk, Ev, V, F>,
        exchange: ExchangeKey,
        op: u8,
        body: &[u8],
        now: Instant,
    ) -> Result<Option<(u8, usize)>>
    where
        K: KeyStore,
        G: Rng,
        H: ClusterHandler,
        Ac: AccessList,
        Gk: GroupKeyStore,
        Ev: EventLog,
        V: ChangeLog,
    {
        let asker = self.asker(device, exchange.session, now);
        let ctx = asker
            .context(exchange.session, now)
            .under(self.im.load(asker.fabric));
        let deferred = core::cell::Cell::new(false);

        let access = device.access_control.access(device.node, &asker.subject);
        let server = Server::new(device.node, &access, device.handler, REPORT_LIMIT)
            .with_data_versions(device.versions)
            .with_events(device.events.source());

        // A `StatusResponse` answers a report this node sent, or asks for the next chunk of a
        // read (§10.2.3), and this exchange's state says which. One that is not a success ends
        // the series either way.
        let answered = (op == opcode::STATUS_RESPONSE)
            .then(|| StatusResponse::decode(body).is_ok_and(|r| r.status == Status::Success));
        if let Some(succeeded) = answered
            && let Some(at) = self.im.flights.iter().position(|f| f.exchange == exchange)
        {
            let flight = self.im.flights.swap_remove(at);
            if !succeeded {
                self.end_subscription(flight.id);
                return Ok(None);
            }
            return self.report_answered(&server, &ctx, flight, now);
        }
        let interaction = self
            .im
            .interactions
            .get(exchange, now)
            .ok_or(Error::new(ErrorCode::NoSpace))?;
        if answered.is_some() && interaction.retry_at.is_some() {
            return Ok(None);
        }
        interaction.retry_at = None;
        if answered == Some(false) {
            interaction.pending_read.clear();
        }
        if answered.is_some() && interaction.pending_read.is_empty() {
            return Ok(None);
        }

        // The continuation is served from the request this node already has. Copied out, because
        // the series state is updated below with the outcome.
        let continuation: Vec<u8, MAX_UDP_PAYLOAD> = interaction.pending_read.clone();
        let (op, body) = if op == opcode::STATUS_RESPONSE {
            (opcode::READ_REQUEST, &continuation[..])
        } else {
            // A *new* request starts afresh, whatever was pending on this exchange.
            interaction.read_cursor = ReadCursor::START;
            interaction.pending_read.clear();
            (op, body)
        };
        let ctx = InteractionContext {
            deferral: may_wait(op, body).then_some(&deferred),
            ..ctx
        };
        let request = Request {
            opcode: op,
            payload: body,
            session: Some(exchange.session),
            exchange: exchange.id,
            groupcast: false,
        };
        let served = self.im.dispatcher.dispatch(
            &server,
            request,
            &ctx,
            &mut interaction.read_cursor,
            &mut self.buf.scratch,
            &mut self.buf.payload,
        )?;
        if deferred.get() && interaction.pending_read.extend_from_slice(body).is_ok() {
            interaction.retry_at = Some(now.saturating_add(COMMAND_RETRY));
            return Ok(None);
        }
        match served {
            Served::Reply {
                opcode: reply,
                len,
                more_chunks,
            } => {
                if op == opcode::READ_REQUEST {
                    interaction.pending_read.clear();
                    // Keep the request: the client's acknowledgement is the cue for the rest. One
                    // too large to keep ends the series rather than continuing from a truncated
                    // copy — which would serve paths the client never asked for.
                    if more_chunks && interaction.pending_read.extend_from_slice(body).is_err() {
                        interaction.pending_read.clear();
                        let len = StatusResponse::new(Status::ResourceExhausted)
                            .encode(&mut self.buf.payload)?
                            .len();
                        return Ok(Some((opcode::STATUS_RESPONSE, len)));
                    }
                }
                Ok(Some((reply, len)))
            }
            Served::Silent | Served::Unhandled { .. } => Ok(None),
            Served::Subscribe(subscribe) => {
                // §8.5.2's flow is four messages, not two: SubscribeRequest, a priming
                // ReportData, the subscriber's StatusResponse, and only then the
                // SubscribeResponse naming the id and the interval granted.
                let mut paths: Vec<AttributePath, SUBSCRIPTION_PATHS> = Vec::new();
                if let Some(iter) = subscribe.attribute_paths()? {
                    for path in iter {
                        if paths.push(path?).is_err() {
                            return status(Status::ResourceExhausted, &mut self.buf.payload);
                        }
                    }
                }
                let mut event_paths: Vec<EventPath, SUBSCRIPTION_PATHS> = Vec::new();
                if let Some(iter) = subscribe.event_paths()? {
                    for path in iter {
                        if event_paths.push(path?).is_err() {
                            return status(Status::ResourceExhausted, &mut self.buf.payload);
                        }
                    }
                }
                let max_interval_s = SubscriptionPolicy::default().max_interval(
                    subscribe.min_interval_floor_s,
                    subscribe.max_interval_ceiling_s,
                );
                // §8.5.2: "The EventFilters and DataVersionFilters fields in the Subscribe Request
                // are one time parameters for the priming of the subscription." The event
                // filters say where its bookmark starts. The data version filters go into the
                // first priming message's context and are not kept: should it take another, a
                // cluster the subscriber already holds is sent again, which costs a few octets.
                let mut priming = ctx;
                priming.fabric_filtered = subscribe.fabric_filtered;
                priming.data_version_filters = subscribe.data_version_filters_raw();
                priming.event_filters = subscribe.event_filters_raw();
                let min_event_number = server.event_floor(&priming);
                priming.event_filters = None;
                let new = NewSubscription {
                    session: Some(exchange.session),
                    fabric_index: asker.fabric,
                    peer_node_id: asker.peer,
                    fabric_filtered: subscribe.fabric_filtered,
                    keep_subscriptions: subscribe.keep_subscriptions,
                    min_interval_s: subscribe.min_interval_floor_s,
                    max_interval_s,
                    paths: &paths,
                    event_paths: &event_paths,
                    min_event_number,
                };
                let id = match self.im.subscriptions.subscribe(&new, now) {
                    Ok(id) => id,
                    Err(e) => return status(e.status(), &mut self.buf.payload),
                };
                let Some(subscription) = self.im.subscriptions.find_mut(id) else {
                    return Ok(None);
                };
                // §8.5.3.4: the priming report carries "all the attribute and event data that the
                // subscription requested", not a delta — so the subscription starts re-primed.
                subscription.reprime();
                let primed = server.report_chunk(
                    subscription,
                    ReportReason::Data,
                    &priming,
                    &mut self.buf.scratch,
                    &mut self.buf.payload,
                );
                let (len, more) = match primed {
                    Ok((bytes, outcome)) => (bytes.len(), outcome.truncated),
                    Err(e) => {
                        self.im.subscriptions.remove(id);
                        return Err(e);
                    }
                };
                let _ = self.im.flights.push(Flight {
                    id,
                    exchange,
                    begun: now,
                    more,
                    answered: true,
                    grant: Some(max_interval_s),
                });
                self.notify(Notice::Subscribed { id, max_interval_s });
                Ok(Some((opcode::REPORT_DATA, len)))
            }
        }
    }

    /// The subscriber has a message of a report: send the next, or finish.
    fn report_answered<A: crate::im::AccessControl, H: ClusterHandler>(
        &mut self,
        server: &Server<'_, A, H>,
        ctx: &InteractionContext<'_>,
        flight: Flight,
        now: Instant,
    ) -> Result<Option<(u8, usize)>> {
        let Some(subscription) = self.im.subscriptions.find_mut(flight.id) else {
            return Ok(None);
        };
        if flight.more {
            let mut ctx = *ctx;
            ctx.fabric_filtered = subscription.fabric_filtered;
            let next = server.report_chunk(
                subscription,
                ReportReason::Data,
                &ctx,
                &mut self.buf.scratch,
                &mut self.buf.payload,
            );
            return match next {
                Ok((bytes, outcome)) => {
                    let len = bytes.len();
                    let _ = self.im.flights.push(Flight {
                        more: outcome.truncated,
                        ..flight
                    });
                    Ok(Some((opcode::REPORT_DATA, len)))
                }
                Err(e) => {
                    self.report_lost(flight);
                    Err(e)
                }
            };
        }
        let Some(max_interval_s) = flight.grant else {
            subscription.reported(flight.begun);
            return Ok(None);
        };
        // §8.5.3.4: the intervals take effect "upon subscription activation", which is now.
        subscription.reported(now);
        let len = SubscribeResponse::new(flight.id, max_interval_s)
            .encode(&mut self.buf.payload)?
            .len();
        self.im.established = self.im.established.saturating_add(1);
        self.notify(Notice::Granted { id: flight.id });
        Ok(Some((opcode::SUBSCRIBE_RESPONSE, len)))
    }

    /// An acknowledgement arrived, which is all the answer an empty report asks for.
    pub(super) fn empty_report_delivered(&mut self, exchange: ExchangeKey) {
        if self.stack.is_awaiting_ack(exchange) {
            return;
        }
        let delivered = |f: &Flight| f.exchange == exchange && !f.answered;
        if let Some(at) = self.im.flights.iter().position(delivered) {
            let flight = self.im.flights.swap_remove(at);
            if let Some(subscription) = self.im.subscriptions.find_mut(flight.id) {
                subscription.reported(flight.begun);
            }
        }
    }

    /// Finds the reports whose exchange has been closed under them: given up on by MRP, or
    /// acknowledged and then never answered.
    pub(super) fn lost_reports(&mut self) {
        while let Some(at) = self
            .im
            .flights
            .iter()
            .position(|f| self.stack.exchanges().find(f.exchange).is_none())
        {
            let flight = self.im.flights.swap_remove(at);
            self.report_lost(flight);
        }
    }

    fn report_lost(&mut self, flight: Flight) {
        let gone = match self.im.subscriptions.find_mut(flight.id) {
            // A subscription that was never granted is not one.
            Some(_) if flight.grant.is_some() => true,
            Some(subscription) => subscription.undelivered(),
            None => return,
        };
        if gone {
            self.end_subscription(flight.id);
        }
    }

    fn end_subscription(&mut self, id: u32) {
        self.im.subscriptions.remove(id);
        self.im.backoff.retain(|(of, _)| *of != id);
        self.notify(Notice::SubscriptionEnded { id });
    }

    /// §4.16.3: a group datagram belongs to no session, so `Messaging` hands it back rather than
    /// routing it; the key is found by trying every installed one whose Group Session ID matches.
    /// §8.7.2.3 and §1.3.7.1.2: a groupcast is acted on and never answered — one multicast to
    /// twenty lights that each replied would put twenty responses on the link at once.
    pub(super) fn groupcast<K, G, H, Ac, Gk, Ev, V, const F: usize>(
        &mut self,
        device: &Device<'_, C, K, G, H, Ac, Gk, Ev, V, F>,
        datagram: &mut [u8],
        from: PeerAddr,
        now: Instant,
    ) where
        K: KeyStore,
        G: Rng,
        H: ClusterHandler,
        Ac: AccessList,
        Gk: GroupKeyStore,
        Ev: EventLog,
        V: ChangeLog,
    {
        let fabrics = device.credentials.fabrics;
        let compressed = |index: FabricIndex| fabrics.borrow().find(index).map(|f| f.compressed);
        let opened = device.group_keys.open(
            datagram,
            from,
            &mut self.group_peers,
            &compressed,
            &mut self.buf.evict,
        );
        // §11.27.7.6: while a fabric tests listening, what happens to its traffic is an event.
        let testing = device
            .groupcast
            .and_then(|g| Some((g, g.under_test(TestMode::Listener, now)?)));
        let observe = |event: TestEvent| {
            if let Some((g, fabric)) = testing {
                g.record(
                    fabric,
                    &TestEvent {
                        source: Some(from.addr),
                        ..event
                    },
                );
            }
        };
        let message = match opened {
            Ok(crate::group::wire::Received::Message(message)) => message,
            Ok(crate::group::wire::Received::Duplicate(context)) => {
                if testing.is_some_and(|(_, f)| f == context.fabric_index) {
                    observe(TestEvent {
                        group: Some(context.group),
                        ..TestEvent::new(GroupcastTestResultEnum::MessageReplay)
                    });
                    self.turn(device, now);
                }
                return;
            }
            Ok(_) => return,
            Err(e) => {
                observe(TestEvent::new(match e.code() {
                    ErrorCode::NoSession => GroupcastTestResultEnum::NoAvailableKey,
                    ErrorCode::IntegrityCheckFailed => GroupcastTestResultEnum::FailedAuth,
                    _ => GroupcastTestResultEnum::GeneralError,
                }));
                self.notify(Notice::Dropped(e));
                self.turn(device, now);
                return;
            }
        };
        if message.protocol.protocol != ProtocolId::INTERACTION_MODEL {
            return;
        }
        self.im.received = self.im.received.saturating_add(1);
        let group = message.context.group;
        let subject = SubjectDescriptor::group(message.context.fabric_index, group);
        let access = device.access_control.access(device.node, &subject);
        let fabric = message.context.fabric_index;
        let member = |group, endpoint| {
            let mut found = false;
            let mut look = |f, g, e| found |= f == fabric && g == group && e == endpoint;
            if let Some(groups) = device.memberships {
                groups.memberships(&mut look);
            }
            if let Some(groupcast) = device.groupcast {
                groupcast.memberships(&mut look);
            }
            found
        };
        let server = Server::new(device.node, &access, device.handler, REPORT_LIMIT)
            .with_data_versions(device.versions)
            .with_events(device.events.source())
            .with_groups(&member);
        let ctx = InteractionContext::new()
            .at(now)
            .with_fabric(fabric)
            .with_group(group);
        let request = Request {
            opcode: message.protocol.opcode,
            payload: message.payload,
            session: None,
            exchange: message.protocol.exchange_id,
            groupcast: true,
        };
        let mut cursor = ReadCursor::START;
        let served = self.im.dispatcher.dispatch(
            &server,
            request,
            &ctx,
            &mut cursor,
            &mut self.buf.scratch,
            &mut self.buf.payload,
        );
        let invoked = message.protocol.opcode == opcode::INVOKE_REQUEST;
        match served {
            Ok(_) => self.notify(Notice::Groupcast(group)),
            Err(e) => self.notify(Notice::Refused(e)),
        }
        // The suppressed InvokeResponse is still in the buffer: one entry per concrete path.
        if invoked && testing.is_some_and(|(_, f)| f == message.context.fabric_index) {
            let payload = &self.buf.payload;
            let mut reader = crate::tlv::TlvReader::new(payload);
            let paths = reader
                .next_element()
                .and_then(|e| e.ok_or(Error::new(ErrorCode::TlvTruncated)))
                .and_then(|e| reader.skip_value(&e))
                .and_then(|()| {
                    let len = reader.position();
                    let message = payload
                        .get(..len)
                        .ok_or(Error::new(ErrorCode::TlvTruncated))?;
                    crate::im::InvokeResponseMessage::decode(message)?.responses()
                });
            for response in paths.into_iter().flatten().flatten() {
                let (path, allowed) = match response {
                    crate::im::InvokeResponse::Command(data) => (data.path, true),
                    crate::im::InvokeResponse::Status(status) => (
                        status.path,
                        status.status.status != Status::UnsupportedAccess,
                    ),
                };
                observe(TestEvent {
                    group: Some(group),
                    endpoint: path.endpoint,
                    cluster: path.cluster,
                    element: path.command,
                    access_allowed: Some(allowed),
                    ..TestEvent::new(GroupcastTestResultEnum::Success)
                });
            }
        }
        let deferred = self.follow_up(device, crate::msg::SessionId(0), now);
        self.apply(deferred);
    }

    /// §8.5.3: every subscription that is due and free to report, reports.
    ///
    /// A subscription reports when something it covers changed and `MinInterval` has passed, or
    /// when `MaxInterval` is about to — the keep-alive that stops a quiet node being declared
    /// dead. It does not report while one of its reports is on its way, the priming one included:
    /// §8.5.2 makes it active only once the `SubscribeResponse` has been sent, and a second
    /// exchange per tick is how a node fills its exchange table.
    pub(super) fn reports<K, G, H, Ac, Gk, Ev, V, const F: usize>(
        &mut self,
        device: &Device<'_, C, K, G, H, Ac, Gk, Ev, V, F>,
        now: Instant,
    ) where
        K: KeyStore,
        G: Rng,
        H: ClusterHandler,
        Ac: AccessList,
        Gk: GroupKeyStore,
        Ev: EventLog,
        V: ChangeLog,
    {
        self.im.backoff.retain(|(_, retry)| *retry > now);
        let due: Vec<(u32, ReportReason), 15> = self
            .im
            .subscriptions
            .due(now)
            .filter(|(s, _)| {
                !self.im.flights.iter().any(|f| f.id == s.id)
                    && !self.im.backoff.iter().any(|(id, _)| *id == s.id)
            })
            .map(|(s, reason)| (s.id, reason))
            .collect();
        for (id, reason) in due {
            if self.im.flights.is_full() {
                break;
            }
            if let Err(error) = self.report(device, id, reason, now) {
                let _ = self.im.backoff.push((id, now.saturating_add(REPORT_RETRY)));
                self.notify(Notice::ReportFailed { id, error });
            }
        }
    }

    fn report<K, G, H, Ac, Gk, Ev, V, const F: usize>(
        &mut self,
        device: &Device<'_, C, K, G, H, Ac, Gk, Ev, V, F>,
        id: u32,
        reason: ReportReason,
        now: Instant,
    ) -> Result<()>
    where
        K: KeyStore,
        G: Rng,
        H: ClusterHandler,
        Ac: AccessList,
        Gk: GroupKeyStore,
        Ev: EventLog,
        V: ChangeLog,
    {
        let session = self
            .im
            .subscriptions
            .find(id)
            .and_then(|s| s.session)
            .ok_or(Error::new(ErrorCode::NoSession))?;
        // §6.6.6.3 again: a report is served to the *subscriber*, with the standing its session
        // proved, CASE Authenticated Tags included.
        let asker = self.asker(device, session, now);
        let access = device.access_control.access(device.node, &asker.subject);
        let server = Server::new(device.node, &access, device.handler, REPORT_LIMIT)
            .with_data_versions(device.versions)
            .with_events(device.events.source());
        let load = self.im.load(asker.fabric);
        let Some(subscription) = self.im.subscriptions.find_mut(id) else {
            return Ok(());
        };
        let mut ctx = asker.context(session, now).under(load);
        // §8.5.3: "The FabricFiltered parameter from the Subscribe Request SHALL remain in
        // effect for all data reported".
        ctx.fabric_filtered = subscription.fabric_filtered;
        let built = server
            .report_chunk(
                subscription,
                reason,
                &ctx,
                &mut self.buf.scratch,
                &mut self.buf.payload,
            )
            .map(|(bytes, outcome)| (bytes.len(), outcome.truncated));
        let sent = built.and_then(|(len, more)| {
            let exchange = self.send_report(session, len, random(device), now)?;
            Ok((exchange, more))
        });
        match sent {
            Ok((exchange, more)) => {
                let _ = self.im.flights.push(Flight {
                    id,
                    exchange,
                    begun: now,
                    more,
                    answered: matches!(reason, ReportReason::Data),
                    grant: None,
                });
                Ok(())
            }
            Err(e) => {
                // Nothing went out, so what the report covered is still owed.
                if let Some(subscription) = self.im.subscriptions.find_mut(id) {
                    subscription.withdraw();
                }
                Err(e)
            }
        }
    }

    /// Sends the report in the payload buffer on an exchange of its own.
    fn send_report(
        &mut self,
        session: SessionId,
        len: usize,
        randomness: u32,
        now: Instant,
    ) -> Result<ExchangeKey> {
        let exchange = self
            .stack
            .open(session, ProtocolId::INTERACTION_MODEL, now)?;
        let before = self.outbox.len();
        let sent = self.frame(exchange, opcode::REPORT_DATA, len, true, randomness, now);
        if sent.is_ok() && self.outbox.len() > before {
            return Ok(exchange);
        }
        self.stack.close(exchange);
        self.resend.forget(exchange);
        sent?;
        Err(Error::new(ErrorCode::NoSpace))
    }
}

/// A `StatusResponse` as the whole reply.
fn status(status: Status, buf: &mut [u8]) -> Result<Option<(u8, usize)>> {
    let len = StatusResponse::new(status).encode(buf)?.len();
    Ok(Some((opcode::STATUS_RESPONSE, len)))
}
