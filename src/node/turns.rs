//! Gives every cluster its [`Turn`]: timers, events, and readings that change by themselves.

use heapless::Vec;

use super::{AccessList, ChangeLog, Device, EventLog, GroupKeyStore, Notice, Runtime};
use crate::config::Config;
use crate::crypto::KeyStore;
use crate::dm::events::{NewEvent, RecordError, Timestamp};
use crate::dm::{AttributeQualities, Node, Reading, Reporting, Resolved};
use crate::im::{
    ClusterHandler, ClusterId, EndpointId, InteractionContext, Raised, Turn, TurnSink,
};
use crate::platform::{Duration, Instant, Rng};
use crate::tlv::{ContainerKind, Tag, TlvReader, TlvWriter, Value};

/// How often readings that come from the product's hooks are compared with the last ones, unless
/// [`Runtime::with_sampling`] says otherwise.
///
/// One second is the shortest interval the specification's quieter-reporting attributes ask for
/// (App §2.13.6.5: "at most once per second").
pub const SAMPLE_EVERY: Duration = Duration::from_secs(1);

/// The runtime's side of a [`Turn`].
struct Sink<'s, H, Ev, V> {
    node: Node<'s>,
    handler: &'s H,
    events: &'s Ev,
    versions: &'s V,
    scratch: &'s mut [u8],
    now: Instant,
    /// Whether this turn compares readings, or only notes that somebody wants it.
    sampling: bool,
    wanted: bool,
    lost: Vec<Option<RecordError>, 4>,
}

impl<H: ClusterHandler, Ev: EventLog, V: ChangeLog> TurnSink for Sink<'_, H, Ev, V> {
    fn changed(&mut self, endpoint: EndpointId, cluster: ClusterId) {
        self.versions.touch(endpoint, cluster);
    }

    fn sample(&mut self, endpoint: EndpointId, cluster: ClusterId, quiet_for: Duration) {
        self.wanted = true;
        if !self.sampling {
            return;
        }
        let Some(descriptor) = self
            .node
            .endpoint(endpoint)
            .and_then(|e| e.cluster(cluster))
        else {
            return;
        };
        let ctx = InteractionContext::new().at(self.now);
        let (mut prompt, mut quiet) = (Fnv::new(), Fnv::new());
        for attribute in descriptor.attributes {
            // A fixed value cannot move, and a `C` one is by definition not reported when it does.
            if attribute.reporting == Reporting::ChangesOmitted
                || attribute.qualities.contains(AttributeQualities::FIXED)
            {
                continue;
            }
            let resolved = Resolved {
                endpoint,
                cluster: descriptor,
                attribute: attribute.id,
            };
            let mut w = TlvWriter::new_in(self.scratch, ContainerKind::Structure);
            let read = self
                .handler
                .read(&resolved, &ctx, &mut w, Tag::Context(0))
                .is_ok();
            let bytes = if read { w.finish().ok() } else { None };
            let is_null = bytes.is_some_and(|b| {
                TlvReader::new_in(b, ContainerKind::Structure)
                    .next_element()
                    .is_ok_and(|e| e.is_some_and(|e| e.value == Value::Null))
            });
            prompt.write(&attribute.id.to_le_bytes());
            prompt.write(&[u8::from(bytes.is_some()), u8::from(is_null)]);
            let hash = match attribute.reporting {
                Reporting::Quieter => &mut quiet,
                _ => &mut prompt,
            };
            hash.write(bytes.unwrap_or_default());
        }
        let reading = Reading {
            prompt: prompt.0,
            quiet: quiet.0,
        };
        self.versions
            .observe(endpoint, cluster, reading, quiet_for, self.now);
    }

    fn event(&mut self, event: Raised<'_>) {
        // What `EventList` leaves out the node does not have, whatever its cluster raises.
        let served = self
            .node
            .endpoint(event.endpoint)
            .and_then(|e| e.cluster(event.cluster))
            .is_some_and(|c| c.events.iter().any(|e| e.id == event.event));
        if !served {
            return;
        }
        let Ok(data) = event.data else {
            let _ = self.lost.push(None);
            return;
        };
        let recorded = self.events.record(&NewEvent {
            endpoint: event.endpoint,
            cluster: event.cluster,
            event: event.event,
            priority: event.priority,
            timestamp: Timestamp::System(self.now.as_millis()),
            fabric_index: event.fabric_index,
            data,
        });
        if let Err(e) = recorded {
            let _ = self.lost.push(Some(e));
        }
    }
}

/// 32-bit FNV-1a: a change detector, not a digest anyone has to trust.
struct Fnv(u32);

impl Fnv {
    const fn new() -> Self {
        Self(0x811C_9DC5)
    }

    fn write(&mut self, bytes: &[u8]) {
        for byte in bytes {
            self.0 = (self.0 ^ u32::from(*byte)).wrapping_mul(0x0100_0193);
        }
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
    /// Gives every cluster a turn, then hands what changed to the subscriptions.
    ///
    /// Readings are compared when the interval is up, and also right after a command or write
    /// changed something: the command's own effect on a reading then joins the report it caused
    /// instead of making a second one a moment later.
    pub(super) fn turn<K, G, H, Ac, Gk, Ev, V, const F: usize>(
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
        let sampling =
            self.sampling.next.is_none_or(|at| at <= now) || device.versions.has_changes();
        if !self.versions_checked {
            self.versions_checked = true;
            let instances: usize = device.node.endpoints.iter().map(|e| e.clusters.len()).sum();
            if instances > device.versions.capacity() {
                self.notify(Notice::TooFewVersions);
            }
        }
        let utc = self.utc(now);
        let mut sink = Sink {
            node: device.node,
            handler: device.handler,
            events: device.events,
            versions: device.versions,
            scratch: &mut self.buf.scratch,
            now,
            sampling,
            wanted: false,
            lost: Vec::new(),
        };
        device
            .handler
            .turn(&mut Turn::new(now, 0, &mut sink).with_utc(utc));
        let (wanted, lost) = (sink.wanted, sink.lost);
        if sampling {
            self.sampling.next = wanted.then(|| now.saturating_add(self.sampling.every));
        }
        for e in lost {
            self.notify(Notice::EventLost(e));
        }
        self.drain_changes(device);
        self.drain_events(device);
    }

    /// Tells the subscriptions of every event recorded since the last time, whoever recorded it.
    fn drain_events<K, G, H, Ac, Gk, Ev, V, const F: usize>(
        &mut self,
        device: &Device<'_, C, K, G, H, Ac, Gk, Ev, V, F>,
    ) where
        K: KeyStore,
        G: Rng,
        H: ClusterHandler,
        Ac: AccessList,
        Gk: GroupKeyStore,
        Ev: EventLog,
        V: ChangeLog,
    {
        if !self.has_new_events(device) {
            return;
        }
        let source = device.events.source();
        let from = self.im.events_from;
        let subscriptions = &mut self.im.subscriptions;
        let mut next = from;
        source.each_since(from, &mut |record| {
            next = next.max(record.number.saturating_add(1));
            subscriptions.note_event_of(
                record.fabric_index,
                record.endpoint,
                record.cluster,
                record.event,
            );
        });
        self.im.events_from = next;
    }

    /// Whether an event has been recorded that no subscription has been told of.
    pub(super) fn has_new_events<K, G, H, Ac, Gk, Ev, V, const F: usize>(
        &self,
        device: &Device<'_, C, K, G, H, Ac, Gk, Ev, V, F>,
    ) -> bool
    where
        K: KeyStore,
        G: Rng,
        H: ClusterHandler,
        Ac: AccessList,
        Gk: GroupKeyStore,
        Ev: EventLog,
        V: ChangeLog,
    {
        device
            .events
            .source()
            .highest_number()
            .is_some_and(|n| n >= self.im.events_from)
    }
}

/// When readings are next compared.
#[derive(Debug)]
pub(super) struct Sampling {
    pub(super) every: Duration,
    /// `None` when no cluster asked, or before the first turn.
    pub(super) next: Option<Instant>,
}
