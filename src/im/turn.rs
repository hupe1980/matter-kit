//! What a cluster does when nobody asked: timers, events, and readings that change by themselves.
//!
//! A command reaches a cluster through the interaction model. The rest of its life does not: the
//! timed light goes off, the power adjustment ends, the meter's reading moves. The node gives
//! each cluster a [`Turn`] for that, and the cluster says what happened:
//!
//! - [`Turn::changed`] — data this cluster owns changed. The data version moves (§7.10.3) and
//!   subscribers are told (§8.5.3).
//! - [`Turn::raise`] — an event happened (§7.14). It is recorded under the id and priority its
//!   generated payload type carries.
//! - [`Turn::sample`] — this cluster's values come from the product's hooks, which cannot say when
//!   they change. The node compares them with what it saw last and reports a difference.
//!
//! [`node::Runtime`](crate::node::Runtime) hands out the turns: on every
//! [`poll`](crate::node::Runtime::poll), after every message, and at
//! [`ClusterHandler::next_turn`](crate::im::ClusterHandler::next_turn). A cluster that implements
//! [`ClusterHandler::turn`](crate::im::ClusterHandler::turn) needs nothing from the device author.

use crate::dm::EventPriority;
use crate::dm::events::{EVENT_DATA_MAX, Payload};
use crate::error::Result;
use crate::im::{ClusterId, EndpointId, EventId};
use crate::msg::FabricIndex;
use crate::platform::{Duration, Instant};
use crate::tlv::{ContainerKind, Tag, TlvWriter};

/// The least time between two reports of a `Q` attribute, unless its cluster says otherwise.
pub const QUIET_FOR: Duration = Duration::from_secs(10);

/// Where a [`Turn`] sends what a cluster reports. The runtime implements it; so can a test.
pub trait TurnSink {
    /// Data of this cluster instance changed.
    fn changed(&mut self, endpoint: EndpointId, cluster: ClusterId);
    /// This cluster instance's readings should be compared with the last ones.
    /// A changed `Q` attribute is held back until `quiet_for` has passed since the last report.
    fn sample(&mut self, endpoint: EndpointId, cluster: ClusterId, quiet_for: Duration);
    /// An event was raised.
    fn event(&mut self, event: Raised<'_>);
}

/// An event as a cluster raised it. The node adds the timestamp and the number.
#[derive(Debug, Clone, Copy)]
pub struct Raised<'a> {
    /// Which endpoint it happened on.
    pub endpoint: EndpointId,
    /// Which cluster.
    pub cluster: ClusterId,
    /// Which event.
    pub event: EventId,
    /// Its priority.
    pub priority: EventPriority,
    /// The fabric, for a fabric-sensitive event (§7.14.4).
    pub fabric_index: Option<FabricIndex>,
    /// The encoded data, or why it could not be encoded.
    pub data: Result<&'a [u8]>,
}

/// One cluster's chance to act on time and report what happened.
pub struct Turn<'a> {
    now: Instant,
    utc: Option<u32>,
    endpoint: EndpointId,
    sink: &'a mut dyn TurnSink,
}

impl core::fmt::Debug for Turn<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Turn")
            .field("now", &self.now)
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl<'a> Turn<'a> {
    /// A turn at `now` for the clusters of `endpoint`.
    #[must_use]
    pub fn new(now: Instant, endpoint: EndpointId, sink: &'a mut dyn TurnSink) -> Self {
        Self {
            now,
            utc: None,
            endpoint,
            sink,
        }
    }

    /// The same turn on a node that knows the time, as a Matter `epoch-s`.
    #[must_use]
    pub const fn with_utc(mut self, epoch_s: Option<u32>) -> Self {
        self.utc = epoch_s;
        self
    }

    /// The same turn for another endpoint's clusters.
    #[must_use]
    pub fn on(&mut self, endpoint: EndpointId) -> Turn<'_> {
        Turn {
            now: self.now,
            utc: self.utc,
            endpoint,
            sink: &mut *self.sink,
        }
    }

    /// Monotonic time.
    #[must_use]
    pub const fn now(&self) -> Instant {
        self.now
    }

    /// The time as a Matter `epoch-s`, or `None` on a node that was not told
    /// ([`Runtime::set_utc`](crate::node::Runtime::set_utc)).
    #[must_use]
    pub const fn utc(&self) -> Option<u32> {
        self.utc
    }

    /// The endpoint whose clusters are being driven.
    #[must_use]
    pub const fn endpoint(&self) -> EndpointId {
        self.endpoint
    }

    /// Reports that data `cluster` serves on this endpoint changed.
    pub fn changed(&mut self, cluster: ClusterId) {
        self.sink.changed(self.endpoint, cluster);
    }

    /// Asks for `cluster`'s readings on this endpoint to be compared with the last ones.
    ///
    /// A `Q` attribute is reported "at most once every 10 seconds on changes" and when it
    /// becomes or stops being null, the rule most of them share (App §9.3.8.20.2).
    pub fn sample(&mut self, cluster: ClusterId) {
        self.sample_every(cluster, QUIET_FOR);
    }

    /// [`sample`](Self::sample) with another interval for the `Q` attributes.
    pub fn sample_every(&mut self, cluster: ClusterId, quiet_for: Duration) {
        self.sink.sample(self.endpoint, cluster, quiet_for);
    }

    /// Raises an event.
    pub fn raise<P: Payload>(&mut self, payload: &P) {
        self.raise_with(P::CLUSTER, P::EVENT, P::PRIORITY, None, |w| {
            payload.to_tlv(w, Tag::Context(7))
        });
    }

    /// Raises an event whose data `encode` writes under context tag 7: a fabric-sensitive one,
    /// which only `fabric`'s subscribers may see (§7.14.4), or one built from borrowed parts.
    pub fn raise_with(
        &mut self,
        cluster: ClusterId,
        event: EventId,
        priority: EventPriority,
        fabric: Option<FabricIndex>,
        encode: impl FnOnce(&mut TlvWriter<'_>) -> Result<()>,
    ) {
        let mut buf = [0u8; EVENT_DATA_MAX];
        let mut w = TlvWriter::new_in(&mut buf, ContainerKind::Structure);
        let data = encode(&mut w).and_then(|()| w.finish());
        self.sink.event(Raised {
            endpoint: self.endpoint,
            cluster,
            event,
            priority,
            fabric_index: fabric,
            data,
        });
    }
}
