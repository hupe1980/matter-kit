//! What the integration tests share: a cluster's turn, taken without a node around it.

#![allow(dead_code, reason = "each test binary uses its part")]

use matter_kit::dm::EventPriority;
use matter_kit::dm::events::Payload;
use matter_kit::im::{ClusterHandler, ClusterId, EndpointId, EventId, Raised, Turn, TurnSink};
use matter_kit::msg::FabricIndex;
use matter_kit::platform::{Duration, Instant};
use matter_kit::tlv::{ContainerKind, FromTlv, TlvReader};

/// One event a cluster raised.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    pub cluster: ClusterId,
    pub event: EventId,
    pub priority: EventPriority,
    pub fabric_index: Option<FabricIndex>,
    pub data: Vec<u8>,
}

impl Event {
    /// Whether it is a `P`.
    pub fn is<P: Payload>(&self) -> bool {
        (self.cluster, self.event) == (P::CLUSTER, P::EVENT)
    }

    /// Its data, which has to be a `P`'s.
    pub fn get<'a, P: Payload + FromTlv<'a>>(&'a self) -> P {
        assert!(self.is::<P>(), "{self:?} is another event");
        let mut reader = TlvReader::new_in(&self.data, ContainerKind::Structure);
        let element = reader.next_element().unwrap().unwrap();
        P::from_tlv(&mut reader, &element).unwrap()
    }
}

/// Everything one turn reported.
#[derive(Debug, Default)]
pub struct Reported {
    pub events: Vec<Event>,
    pub changed: Vec<(EndpointId, ClusterId)>,
    pub sampled: Vec<(EndpointId, ClusterId)>,
}

impl TurnSink for Reported {
    fn changed(&mut self, endpoint: EndpointId, cluster: ClusterId) {
        self.changed.push((endpoint, cluster));
    }

    fn sample(&mut self, endpoint: EndpointId, cluster: ClusterId, _quiet_for: Duration) {
        self.sampled.push((endpoint, cluster));
    }

    fn event(&mut self, event: Raised<'_>) {
        self.events.push(Event {
            cluster: event.cluster,
            event: event.event,
            priority: event.priority,
            fabric_index: event.fabric_index,
            data: event.data.expect("an event that encodes").to_vec(),
        });
    }
}

/// Gives `cluster` a turn on `endpoint` at `now`, as a node does.
pub fn turn(cluster: &impl ClusterHandler, endpoint: EndpointId, now: Instant) -> Reported {
    turn_at(cluster, endpoint, now, None)
}

/// The same on a node that knows the time.
pub fn turn_at(
    cluster: &impl ClusterHandler,
    endpoint: EndpointId,
    now: Instant,
    utc: Option<u32>,
) -> Reported {
    let mut reported = Reported::default();
    cluster.turn(&mut Turn::new(now, endpoint, &mut reported).with_utc(utc));
    reported
}

/// The events `cluster` has to report at `now`.
pub fn events(cluster: &impl ClusterHandler, now: Instant) -> Vec<Event> {
    turn(cluster, 1, now).events
}
