//! Device types: what an endpoint must be furnished with (the Device Library).
//!
//! An endpoint advertises its device types in the Descriptor cluster's `DeviceTypeList`
//! (§9.5.5), and that list is a *claim*. A commissioner reading "On/Off Light" then expects
//! Identify, Groups, On/Off with its Lighting feature, and Scenes Management to be there — so
//! a device that advertises the type without furnishing it is one that appears in an app and
//! then does not work.
//!
//! These tables are generated from the same CSA XML the clusters are, and
//! [`DeviceType::validate`] is the check: given an endpoint's cluster list, what is missing
//! and what does not belong.

use crate::dm::conformance::{Conform, Conformance, Supports};
use crate::dm::node::Endpoint;
use crate::im::{AttributeId, ClusterId, CommandId, EndpointId, EventId};

/// A cluster a device type requires or allows on the endpoint.
#[derive(Debug, Clone, Copy)]
pub struct RequiredCluster {
    /// The cluster's id.
    pub id: ClusterId,
    /// The readable name — "On/Off".
    pub name: &'static str,
    /// Whether it is the server side. A *client* cluster is a binding target the endpoint
    /// talks to, not something it serves, so a validator must not demand it in the endpoint's
    /// own cluster list.
    pub server: bool,
    /// Whether the endpoint must have it.
    pub conform: Conform,
    /// Feature bits the device type demands beyond the cluster's own conformance, by the
    /// cluster's own short codes.
    ///
    /// This is the part a cluster list alone cannot express: On/Off Light does not merely
    /// require On/Off, it requires On/Off **with Lighting**, and a light that serves the
    /// cluster without the feature has no `StartUpOnOff` — so it comes back on at whatever
    /// state it was in, which is the behaviour the device type exists to rule out.
    pub features: &'static [(&'static str, Conform)],
    /// Attributes the device type demands beyond the cluster's own conformance, by name.
    pub attributes: &'static [(&'static str, Conform)],
    /// Commands it demands, by name.
    pub commands: &'static [(&'static str, Conform)],
    /// Events it demands, by name.
    pub events: &'static [(&'static str, Conform)],
}

/// One device type.
#[derive(Debug, Clone, Copy)]
pub struct DeviceType {
    /// The `DeviceTypeID` that appears in `DeviceTypeList`.
    pub id: u32,
    /// Its name — "On/Off Light".
    pub name: &'static str,
    /// The revision that goes alongside the id in `DeviceTypeList`.
    pub revision: u16,
    /// `simple`, `utility`, `node` or `dynamic utility`. A utility device type may share an
    /// endpoint with another; a *simple* one may not (§9.2), which is the rule a bridge gets
    /// wrong when it puts two lights on one endpoint.
    pub class: &'static str,
    /// `endpoint` or `node`.
    pub scope: &'static str,
    /// What the endpoint must and may serve.
    pub clusters: &'static [RequiredCluster],
    /// The named conditions it defines — Root Node's `GroupcastListenerCond`.
    pub conditions: &'static [&'static str],
    /// The conditions it sets on other device types where it is present: an On/Off Light
    /// sets the Root Node's `GroupcastListenerCond`, which makes Groupcast mandatory there.
    pub sets: &'static [ConditionRequirement],
}

/// A device type's `<conditionRequirement>`: where it is present, a condition on another
/// device type holds — when `conform` is mandatory.
#[derive(Debug, Clone, Copy)]
pub struct ConditionRequirement {
    /// The device type the condition belongs to; `None` is Base Device Type, which every
    /// device type extends.
    pub device_type: Option<u32>,
    /// The condition's name, as the target defines it.
    pub condition: &'static str,
    /// When the requirement applies. `M` sets the condition; `O` leaves it to the product.
    pub conform: Conform,
}

/// Answers the named conditions a device type's conformance refers to.
///
/// `None` is "unknown", which makes an element depending on the condition
/// [`Conformance::Described`]: neither demanded nor forbidden. [`NodeConditions`] derives the
/// ones a node's own structure settles.
pub trait Conditions {
    /// Whether `name` holds for `device_type` (or for Base Device Type, when it is one of its
    /// conditions).
    fn holds(&self, device_type: u32, name: &str) -> Option<bool>;
}

/// Knows no condition.
impl Conditions for () {
    fn holds(&self, _device_type: u32, _name: &str) -> Option<bool> {
        None
    }
}

/// What an endpoint's furnishing got wrong.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defect {
    /// A cluster the device type requires and the endpoint does not serve.
    MissingCluster(ClusterId),
    /// A cluster the device type explicitly disallows.
    DisallowedCluster(ClusterId),
    /// A cluster is present but without a feature the device type demands of it.
    MissingFeature {
        /// Which cluster.
        cluster: ClusterId,
        /// The feature's short code, as the specification names it.
        code: &'static str,
    },
    /// A cluster the device type requires the endpoint to speak *as a client*, and the
    /// endpoint's `ClientList` does not name (§9.5.6.3).
    MissingClient(ClusterId),
    /// A cluster is present but without an element the device type demands of it.
    ///
    /// A device type may tighten its clusters' own conformance: §1.2.6 calls Identify's
    /// `TriggerEffect` optional, and §4.1's On/Off Light makes it mandatory. A check that
    /// only compared cluster ids would pass an endpoint whose app screen has a dead button.
    MissingElement {
        /// Which cluster.
        cluster: ClusterId,
        /// The element's name, as the specification writes it.
        name: &'static str,
    },
}

/// An endpoint, seen as a set of clusters, so device-type conformance can be evaluated.
struct Furnished<'a> {
    endpoint: &'a Endpoint<'a>,
    device_type: u32,
    conditions: &'a dyn Conditions,
}

impl Supports for Furnished<'_> {
    fn feature_map(&self) -> u32 {
        // A device type's conformance is about clusters, never about one cluster's features.
        0
    }

    fn has_attribute(&self, _id: AttributeId) -> bool {
        false
    }

    fn has_command(&self, _id: CommandId) -> bool {
        false
    }

    fn has_event(&self, _id: EventId) -> bool {
        false
    }

    fn has_cluster(&self, id: ClusterId) -> bool {
        self.endpoint
            .clusters
            .iter()
            .any(|cluster| cluster.id == id)
    }

    fn named(&self, name: &str) -> Option<bool> {
        self.conditions.holds(self.device_type, name)
    }
}

impl DeviceType {
    /// The `DeviceTypeList` entry (Core §9.5.5.1) that claims this device type at the revision
    /// the specification defines.
    #[must_use]
    pub const fn entry(&self) -> crate::dm::DeviceType {
        crate::dm::DeviceType::new(self.id, self.revision)
    }

    /// Checks an endpoint against this device type, reporting each defect to `found`.
    ///
    /// Only **server** clusters are checked. A device type's client-side entries name what the
    /// endpoint may *bind to* — an On/Off Light's client Occupancy Sensing is a sensor
    /// somewhere else on the fabric — and demanding one in the endpoint's own list would
    /// reject every conformant light.
    ///
    /// Elements whose conformance is prose are skipped, for the same reason
    /// [`spec::Cluster::validate`](crate::dm::spec::Cluster::validate) skips them.
    pub fn validate(
        &self,
        endpoint: &Endpoint<'_>,
        spec_of: impl Fn(ClusterId) -> Option<&'static crate::dm::spec::Cluster>,
        found: impl FnMut(Defect),
    ) {
        self.validate_with(endpoint, spec_of, &(), found);
    }

    /// [`validate`](Self::validate), with named conditions answered by `conditions` — what
    /// [`clusters::validate_node`](crate::clusters::validate_node) passes, so that a light on
    /// endpoint 1 makes Groupcast mandatory on endpoint 0.
    pub fn validate_with(
        &self,
        endpoint: &Endpoint<'_>,
        spec_of: impl Fn(ClusterId) -> Option<&'static crate::dm::spec::Cluster>,
        conditions: &dyn Conditions,
        mut found: impl FnMut(Defect),
    ) {
        let furnished = Furnished {
            endpoint,
            device_type: self.id,
            conditions,
        };
        for required in self.clusters {
            let verdict = required.conform.verdict(&furnished);
            if !required.server {
                // §9.5.6.3's ClientList is the only evidence an endpoint *consumes* a
                // cluster — a client binding has no descriptor. §6.1's On/Off Light Switch
                // requires On/Off as a client and as nothing else, so skipping this would
                // make a light indistinguishable from the switch that controls it.
                if verdict == Conformance::Mandatory && !endpoint.clients.contains(&required.id) {
                    found(Defect::MissingClient(required.id));
                }
                continue;
            }
            let present = furnished.has_cluster(required.id);
            match verdict {
                Conformance::Mandatory if !present => {
                    found(Defect::MissingCluster(required.id));
                    continue;
                }
                Conformance::Disallowed if present => {
                    found(Defect::DisallowedCluster(required.id));
                    continue;
                }
                _ => {}
            }
            if !present {
                continue;
            }
            Self::check_features(&furnished, required, &spec_of, &mut found);
            Self::check_elements(&furnished, required, &spec_of, &mut found);
        }
    }

    /// The attributes, commands and events a device type demands of a cluster it requires.
    ///
    /// A device type names them by the specification's own names — "TriggerEffect",
    /// "CopyScene" — so resolving one to an id needs the cluster's table, which is what
    /// `spec_of` supplies. An element the caller's library does not define is skipped rather
    /// than guessed at, the same way an unknown cluster is.
    fn check_elements(
        furnished: &Furnished<'_>,
        required: &RequiredCluster,
        spec_of: &impl Fn(ClusterId) -> Option<&'static crate::dm::spec::Cluster>,
        found: &mut impl FnMut(Defect),
    ) {
        if required.attributes.is_empty()
            && required.commands.is_empty()
            && required.events.is_empty()
        {
            return;
        }
        let Some(served) = furnished
            .endpoint
            .clusters
            .iter()
            .find(|cluster| cluster.id == required.id)
        else {
            return;
        };
        let Some(defined) = spec_of(required.id) else {
            return;
        };
        let mut demand = |name: &'static str, conform: &Conform, present: Option<bool>| {
            if conform.verdict(furnished) != Conformance::Mandatory {
                return;
            }
            // `None` is an element the library does not define — nothing to check against.
            if present == Some(false) {
                found(Defect::MissingElement {
                    cluster: required.id,
                    name,
                });
            }
        };
        for (name, conform) in required.attributes {
            let present = defined
                .attributes
                .iter()
                .find(|a| a.name == *name)
                .map(|a| served.attribute(a.id).is_some());
            demand(name, conform, present);
        }
        for (name, conform) in required.commands {
            let present = defined.commands.iter().find(|c| c.name == *name).map(|c| {
                if c.to_server {
                    served.accepted_command(c.id).is_some()
                } else {
                    // A response command is generated, never accepted: §7.13.4's
                    // GeneratedCommandList is derived from the accepted commands' responses,
                    // plus whatever the instance generates unprompted.
                    served.generated_commands.contains(&c.id)
                        || served
                            .accepted_commands
                            .iter()
                            .any(|a| a.response == Some(c.id))
                }
            });
            demand(name, conform, present);
        }
        for (name, conform) in required.events {
            let present = defined
                .events
                .iter()
                .find(|e| e.name == *name)
                .map(|e| served.events.iter().any(|served| served.id == e.id));
            demand(name, conform, present);
        }
    }

    /// The features a device type demands of a cluster it requires.
    ///
    /// Resolving a short code to a bit needs the cluster's own feature table, and `spec_of`
    /// is how the caller supplies it —
    /// [`clusters::validate_endpoint`](crate::clusters::validate_endpoint) passes the
    /// generated library. A parameter rather than a reach into `clusters::generated` because
    /// the data model is the layer *below* the cluster library, and a cluster the caller does
    /// not know is skipped rather than guessed at: a manufacturer-specific cluster on an
    /// endpoint is perfectly legal and has no table anywhere.
    fn check_features(
        furnished: &Furnished<'_>,
        required: &RequiredCluster,
        spec_of: &impl Fn(ClusterId) -> Option<&'static crate::dm::spec::Cluster>,
        found: &mut impl FnMut(Defect),
    ) {
        if required.features.is_empty() {
            return;
        }
        let Some(served) = furnished
            .endpoint
            .clusters
            .iter()
            .find(|cluster| cluster.id == required.id)
        else {
            return;
        };
        let Some(defined) = spec_of(required.id) else {
            return;
        };
        for (code, conform) in required.features {
            if conform.verdict(furnished) != Conformance::Mandatory {
                continue;
            }
            let Some(feature) = defined.feature(code) else {
                continue;
            };
            if feature.bit < 32 && served.feature_map & (1u32 << feature.bit) == 0 {
                found(Defect::MissingFeature {
                    cluster: required.id,
                    code,
                });
            }
        }
    }

    /// Whether an endpoint is furnished for this device type.
    #[must_use]
    pub fn is_satisfied_by(
        &self,
        endpoint: &Endpoint<'_>,
        spec_of: impl Fn(ClusterId) -> Option<&'static crate::dm::spec::Cluster>,
    ) -> bool {
        let mut ok = true;
        self.validate(endpoint, spec_of, |_| ok = false);
        ok
    }
}

// --- Node-wide conditions -----------------------------------------------------------------

/// The Root Node, whose conditions most requirements set.
const ROOT_NODE: u32 = 0x0016;
/// Groups: "This condition SHALL be supported if any endpoint implements the Groups cluster
/// server on an endpoint" (Root Node, `GroupcastListenerCond`).
const GROUPS: ClusterId = 0x0004;
/// Binding: the same sentence, for `GroupcastSenderCond`.
const BINDING: ClusterId = 0x001E;
/// ICD Management, mandatory exactly when the node is an intermittently connected device.
const ICD_MANAGEMENT: ClusterId = 0x0046;
/// ICD Management's `LITS` feature (bit 2).
const LONG_IDLE_TIME_SUPPORT: u32 = 1 << 2;

/// Why a condition holds on a node.
#[derive(Debug, Clone, Copy)]
pub enum Reason {
    /// A device type on this endpoint sets it.
    DeviceType {
        /// The endpoint.
        endpoint: EndpointId,
        /// The device type that sets it.
        device_type: &'static DeviceType,
    },
    /// A cluster this endpoint serves makes it hold: Groups for `GroupcastListenerCond`,
    /// Binding for `GroupcastSenderCond`.
    Cluster {
        /// The endpoint.
        endpoint: EndpointId,
        /// The cluster.
        cluster: ClusterId,
    },
    /// Whether the node serves ICD Management settles `Active`, `SIT` and `LIT`.
    Icd,
}

impl core::fmt::Display for Reason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DeviceType {
                endpoint,
                device_type,
            } => write!(f, "endpoint {endpoint} claims {}", device_type.name),
            Self::Cluster { endpoint, cluster } => {
                write!(f, "endpoint {endpoint} serves cluster {cluster:#06x}")
            }
            Self::Icd => f.write_str("of the node's ICD Management cluster"),
        }
    }
}

/// The named conditions a node's own structure settles.
///
/// Three sources, and nothing else:
///
/// - a `<conditionRequirement>` of a device type on any endpoint whose conformance is
///   mandatory there (an On/Off Light sets the Root Node's `GroupcastListenerCond`);
/// - the Root Node's own rule that a Groups server makes the node a Groupcast listener and a
///   Binding server makes it a sender;
/// - ICD Management: absent, the node is `Active`; present, it is `LIT` with `LITS` and `SIT`
///   without.
///
/// Every other condition stays unknown, so an element depending on it stays
/// [`Conformance::Described`] — a validator that guessed would demand or permit wrongly.
pub struct NodeConditions<'n> {
    node: &'n crate::dm::Node<'n>,
    find: fn(u32) -> Option<&'static DeviceType>,
}

impl<'n> NodeConditions<'n> {
    /// Derives conditions for `node`, resolving device type ids with `find` — the generated
    /// library's [`device_types::find`](crate::clusters::generated::device_types::find).
    #[must_use]
    pub const fn new(
        node: &'n crate::dm::Node<'n>,
        find: fn(u32) -> Option<&'static DeviceType>,
    ) -> Self {
        Self { node, find }
    }

    /// Whether `name` holds for `device_type`, and why; `None` when the node cannot say.
    #[must_use]
    pub fn why(&self, device_type: u32, name: &str) -> Option<(bool, Option<Reason>)> {
        if let Some(intrinsic) = self.intrinsic(name) {
            return Some((intrinsic, Some(Reason::Icd)));
        }
        let mut maybe = false;
        for endpoint in self.node.endpoints {
            for claimed in endpoint.device_types {
                let Some(setter) = (self.find)(claimed.device_type) else {
                    continue;
                };
                let furnished = Furnished {
                    endpoint,
                    device_type: setter.id,
                    conditions: &Intrinsic(self),
                };
                for requirement in setter.sets {
                    let applies = requirement.condition == name
                        && requirement.device_type.is_none_or(|id| id == device_type);
                    if !applies {
                        continue;
                    }
                    match requirement.conform.verdict(&furnished) {
                        Conformance::Mandatory => {
                            return Some((
                                true,
                                Some(Reason::DeviceType {
                                    endpoint: endpoint.id,
                                    device_type: setter,
                                }),
                            ));
                        }
                        Conformance::Disallowed => {}
                        _ => maybe = true,
                    }
                }
            }
        }
        let cluster = match name {
            "GroupcastListenerCond" if device_type == ROOT_NODE => GROUPS,
            "GroupcastSenderCond" if device_type == ROOT_NODE => BINDING,
            _ => return None,
        };
        if let Some(endpoint) = self
            .node
            .endpoints
            .iter()
            .find(|e| e.clusters.iter().any(|c| c.id == cluster))
        {
            return Some((
                true,
                Some(Reason::Cluster {
                    endpoint: endpoint.id,
                    cluster,
                }),
            ));
        }
        // Defined as "at least one endpoint where some Device Type … needs" it: with no
        // device type setting it and none that may, it does not hold.
        if maybe { None } else { Some((false, None)) }
    }

    /// `Active`, `SIT` and `LIT`, which ICD Management's presence settles.
    fn intrinsic(&self, name: &str) -> Option<bool> {
        let icd = self
            .node
            .endpoints
            .iter()
            .flat_map(|e| e.clusters)
            .find(|c| c.id == ICD_MANAGEMENT);
        let lit = icd.is_some_and(|c| c.feature_map & LONG_IDLE_TIME_SUPPORT != 0);
        match name {
            "Active" => Some(icd.is_none()),
            "LIT" => Some(lit),
            "SIT" => Some(icd.is_some() && !lit),
            _ => None,
        }
    }

    /// The condition, if any, that made `defect` a defect of `device_type`, and why it holds.
    #[must_use]
    pub fn because(
        &self,
        device_type: &DeviceType,
        defect: &Defect,
    ) -> Option<(&'static str, Reason)> {
        let (cluster, element) = match *defect {
            Defect::MissingCluster(id)
            | Defect::DisallowedCluster(id)
            | Defect::MissingClient(id) => (id, None),
            Defect::MissingFeature { cluster, code } => (cluster, Some(code)),
            Defect::MissingElement { cluster, name } => (cluster, Some(name)),
        };
        let required = device_type.clusters.iter().find(|c| c.id == cluster)?;
        let conform = match element {
            None => required.conform,
            Some(name) => required
                .features
                .iter()
                .chain(required.attributes)
                .chain(required.commands)
                .chain(required.events)
                .find(|(n, _)| *n == name)
                .map(|(_, c)| *c)?,
        };
        let mut answer = None;
        for clause in conform.clauses {
            visit_named(&clause.when, &mut |name| {
                if let Some((true, Some(reason))) = self.why(device_type.id, name) {
                    answer = Some((name, reason));
                    return true;
                }
                false
            });
            if answer.is_some() {
                break;
            }
        }
        answer
    }
}

impl Conditions for NodeConditions<'_> {
    fn holds(&self, device_type: u32, name: &str) -> Option<bool> {
        self.why(device_type, name).map(|(holds, _)| holds)
    }
}

/// Only the conditions a node settles without reading requirements, so evaluating a
/// requirement's own conformance ("M if Active") cannot recurse.
struct Intrinsic<'a>(&'a NodeConditions<'a>);

impl Conditions for Intrinsic<'_> {
    fn holds(&self, _device_type: u32, name: &str) -> Option<bool> {
        self.0.intrinsic(name)
    }
}

/// Calls `f` on every named condition in `condition` until it returns `true`.
fn visit_named(condition: &crate::dm::Condition, f: &mut impl FnMut(&'static str) -> bool) -> bool {
    use crate::dm::Condition;
    match condition {
        Condition::Named(name) => f(name),
        Condition::Not(inner) => visit_named(inner, f),
        Condition::All(terms) | Condition::Any(terms) | Condition::ExactlyOne(terms) => {
            terms.iter().any(|term| visit_named(term, f))
        }
        _ => false,
    }
}

/// What [`clusters::validate_node`](crate::clusters::validate_node) found wrong with a node.
#[derive(Debug, Clone, Copy)]
pub enum NodeDefect {
    /// An endpoint claims a standard device type id the Device Library does not define.
    UnknownDeviceType {
        /// The endpoint.
        endpoint: EndpointId,
        /// The id it claims.
        device_type: u32,
    },
    /// An endpoint claims a device type at a revision other than the one this library
    /// implements.
    WrongRevision {
        /// The endpoint.
        endpoint: EndpointId,
        /// The device type.
        device_type: &'static DeviceType,
        /// The revision its `DeviceTypeList` entry states.
        found: u16,
    },
    /// An endpoint is not furnished for a device type it claims.
    Furnishing {
        /// The endpoint.
        endpoint: EndpointId,
        /// The device type.
        device_type: &'static DeviceType,
        /// What is wrong.
        defect: Defect,
        /// The condition that made it a defect, and why that condition holds — a Groupcast
        /// server missing on endpoint 0 *because* endpoint 1 is a light.
        because: Option<(&'static str, Reason)>,
    },
}

impl core::fmt::Display for NodeDefect {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnknownDeviceType {
                endpoint,
                device_type,
            } => write!(
                f,
                "endpoint {endpoint} claims device type {device_type:#06x}, which the Device Library does not define"
            ),
            Self::WrongRevision {
                endpoint,
                device_type,
                found,
            } => write!(
                f,
                "endpoint {endpoint} claims {} at revision {found}; the Device Library defines revision {}",
                device_type.name, device_type.revision
            ),
            Self::Furnishing {
                endpoint,
                device_type,
                defect,
                because,
            } => {
                let cluster = |id: ClusterId| {
                    device_type
                        .clusters
                        .iter()
                        .find(|c| c.id == id)
                        .map_or("a cluster", |c| c.name)
                };
                write!(f, "endpoint {endpoint} ({}): ", device_type.name)?;
                match *defect {
                    Defect::MissingCluster(id) => {
                        write!(f, "{} ({id:#06x}) is required and not served", cluster(id))
                    }
                    Defect::DisallowedCluster(id) => {
                        write!(f, "{} ({id:#06x}) is not allowed", cluster(id))
                    }
                    Defect::MissingFeature { cluster: id, code } => {
                        write!(f, "{} lacks the {code} feature", cluster(id))
                    }
                    Defect::MissingClient(id) => {
                        write!(f, "{} ({id:#06x}) must be in ClientList", cluster(id))
                    }
                    Defect::MissingElement { cluster: id, name } => {
                        write!(f, "{} lacks {name}", cluster(id))
                    }
                }?;
                if let Some((condition, reason)) = because {
                    write!(f, ", because {condition} holds: {reason}")?;
                }
                Ok(())
            }
        }
    }
}
