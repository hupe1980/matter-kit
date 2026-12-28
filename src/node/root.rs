//! The root endpoint of a Matter device, and the tables every device keeps.

use core::cell::RefCell;

use super::Device;
use crate::acl::{Acl, Auxiliary};
use crate::clusters::access_control::{self, AccessControl};
use crate::clusters::administrator_commissioning::{self, AdministratorCommissioning};
use crate::clusters::basic_information::{Attributes, BasicInformation, Location, Product};
use crate::clusters::descriptor::{self, Descriptor};
use crate::clusters::general_commissioning::{self, GeneralCommissioning, RegulatoryLocation};
use crate::clusters::general_diagnostics::{self, Diagnostics, GeneralDiagnostics};
use crate::clusters::group_key_management::{self, GroupKeyManagement, GroupName, GroupTable};
use crate::clusters::groupcast::Groupcasting;
use crate::clusters::operational_credentials::{self, DeviceAttestation, OperationalCredentials};
use crate::commissioning::failsafe::{BasicCommissioningInfo, FailSafe};
use crate::commissioning::window::CommissioningWindow;
use crate::config::{Config, DefaultConfig};
use crate::crypto::{KeyStore, PBKDF_SALT_MIN_BYTES, Spake2pVerifierData};
use crate::dm::events::{EventNumbers, EventStore};
use crate::dm::spec::{Conforming, Optional};
use crate::dm::{ClusterDescriptor, DataVersions, Node, Resolved, ResolvedCommand};
use crate::error::{Error, ErrorCode, Result};
use crate::fabric::FabricTable;
use crate::group::GroupKeys;
use crate::im::{
    ClusterHandler, CommandId, EndpointId, InteractionContext, Lifecycle, Status, StatusIb, Turn,
    WriteOp,
};
use crate::msg::{FabricIndex, GroupId};
use crate::platform::{Instant, Rng};
use crate::sc::PbkdfParameters;
use crate::tlv::{Tag, TlvWriter};

/// The most clusters [`Root::clusters`] lists: the root's own and the product's.
pub const MAX_ROOT_CLUSTERS: usize = 24;

/// The event log [`Tables`] keeps: how many critical, info and debug events.
pub type Events = EventStore<8, 8, 4>;

/// Everything a device keeps that is not a cluster: fabrics, keys, access control, events.
///
/// The clusters of a [`Root`] borrow it, so it is built first and outlives them. The sizes are
/// the specification's minimums for [`DefaultConfig`]: `F` fabrics, `A` access control entries,
/// `KS` group key sets, `GM` group key mappings. `V` is the number of data versions, one for
/// each cluster on each endpoint; [`Root::device`] checks that it is enough.
#[derive(Debug)]
pub struct Tables<
    K,
    R,
    C: Config = DefaultConfig,
    const F: usize = 5,
    const V: usize = 64,
    const A: usize = 20,
    const KS: usize = 15,
    const GM: usize = 20,
> {
    /// The fabrics the node is on.
    pub fabrics: RefCell<FabricTable<C, F>>,
    /// Private keys.
    pub keys: RefCell<K>,
    /// Randomness.
    pub rng: RefCell<R>,
    /// The commissioning fail-safe.
    pub fail_safe: RefCell<FailSafe>,
    /// The commissioning window.
    pub window: RefCell<CommissioningWindow>,
    /// The access control list.
    pub acl: RefCell<Acl<C, A, 4, 3>>,
    /// Group key sets, each fabric's Identity Protection Key among them.
    pub group_keys: RefCell<GroupKeys<C, KS, GM>>,
    /// The event log.
    pub events: RefCell<Events>,
    /// The data versions.
    pub versions: DataVersions<V>,
    /// Where the node is, as its commissioner set it.
    pub location: Location,
}

impl<
    K: KeyStore,
    R: Rng,
    C: Config,
    const F: usize,
    const V: usize,
    const A: usize,
    const KS: usize,
    const GM: usize,
> Tables<K, R, C, F, V, A, KS, GM>
{
    /// Empty tables, as on a device that has just been reset to factory settings.
    ///
    /// Event numbers start at zero. A device that keeps them across a reboot, as Core §7.14.1.1
    /// asks, replaces [`events`](Self::events) with a log made from the number it stored.
    pub fn new(keys: K, rng: R) -> Result<Self> {
        let seed = rng.next_u32()?;
        let mut numbers = EventNumbers::restore(0);
        if let Some(owed) = numbers.reservation() {
            numbers.reserved(owed);
        }
        Ok(Self {
            fabrics: RefCell::new(FabricTable::new()),
            keys: RefCell::new(keys),
            rng: RefCell::new(rng),
            fail_safe: RefCell::new(FailSafe::new(BasicCommissioningInfo::default())),
            window: RefCell::new(CommissioningWindow::new()),
            acl: RefCell::new(Acl::new()),
            group_keys: RefCell::new(GroupKeys::new()),
            events: RefCell::new(EventStore::new(numbers)),
            versions: DataVersions::new(seed),
            location: Location::region_agnostic(),
        })
    }
}

/// What a device keeps of its setup passcode: the verifier, and the parameters it was made with.
#[derive(Debug, Clone)]
pub struct Passcode {
    /// The SPAKE2+ verifier.
    pub verifier: Spake2pVerifierData,
    /// The salt and iteration count, which a commissioner asks for.
    pub parameters: PbkdfParameters,
}

impl Passcode {
    /// The verifier for `passcode`, over a salt drawn from `rng`.
    ///
    /// This is a step of manufacturing: a product ships with the result and not the passcode.
    /// Core §3.9 allows 1,000 to 100,000 iterations. Every pairing pays for them once, and so
    /// does every guess of someone who got hold of the verifier.
    pub fn new(passcode: u32, iterations: u32, rng: &impl Rng) -> Result<Self> {
        let mut salt = [0u8; PBKDF_SALT_MIN_BYTES];
        rng.fill(&mut salt)?;
        Ok(Self {
            verifier: Spake2pVerifierData::from_passcode(passcode, &salt, iterations)?,
            parameters: PbkdfParameters::new(iterations, &salt)?,
        })
    }
}

/// The node's groups, wherever they are kept.
#[derive(Clone, Copy, Default)]
struct AllGroups<'a> {
    groups: Option<&'a dyn GroupTable>,
    groupcast: Option<&'a dyn Groupcasting>,
}

impl GroupTable for AllGroups<'_> {
    fn memberships(&self, each: &mut dyn FnMut(FabricIndex, GroupId, EndpointId)) {
        if let Some(groups) = self.groups {
            groups.memberships(each);
        }
        if let Some(groupcast) = self.groupcast {
            groupcast.memberships(each);
        }
    }

    fn name(&self, fabric: FabricIndex, group: GroupId) -> Option<GroupName> {
        self.groups
            .and_then(|g| g.name(fabric, group))
            .or_else(|| self.groupcast.and_then(|g| g.name(fabric, group)))
    }
}

/// The clusters the Root Node device type requires of every device, wired to one another.
///
/// Descriptor, Access Control, Basic Information, General Commissioning, General Diagnostics,
/// Administrator Commissioning, Operational Credentials and Group Key Management. A product
/// adds what else its endpoint 0 has:
///
/// 1. [`clusters`](Self::clusters) lists the descriptors of both, for the endpoint;
/// 2. [`serving`](Self::serving) joins the handlers of both;
/// 3. [`device`](Self::device) puts the finished node together for
///    [`Runtime`](super::Runtime).
pub struct Root<
    'a,
    K: KeyStore,
    R: Rng,
    D: Diagnostics,
    C: Config = DefaultConfig,
    const F: usize = 5,
    const V: usize = 64,
    const A: usize = 20,
    const KS: usize = 15,
    const GM: usize = 20,
> {
    tables: &'a Tables<K, R, C, F, V, A, KS, GM>,
    passcode: &'a Passcode,
    attributes: Attributes,
    diagnostics_set: Conforming<12, 4, 4, 4>,
    group_keys_set: Conforming<5, 4, 2, 0>,
    basic: BasicInformation<'a>,
    commissioning: GeneralCommissioning<'a>,
    windows: AdministratorCommissioning<'a>,
    credentials: OperationalCredentials<'a, C, K, R, F>,
    access: AccessControl<'a, C, A, 4, 3>,
    diagnostics: GeneralDiagnostics<'a, D>,
    group_keys: GroupKeyManagement<'a, C, AllGroups<'a>, KS, GM>,
    groups: AllGroups<'a>,
}

impl<
    K: KeyStore,
    R: Rng,
    D: Diagnostics,
    C: Config,
    const F: usize,
    const V: usize,
    const A: usize,
    const KS: usize,
    const GM: usize,
> core::fmt::Debug for Root<'_, K, R, D, C, F, V, A, KS, GM>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Root")
            .field("groups", &self.groups.groups.is_some())
            .field("groupcast", &self.groups.groupcast.is_some())
            .finish_non_exhaustive()
    }
}

impl<
    'a,
    K: KeyStore,
    R: Rng,
    D: Diagnostics,
    C: Config,
    const F: usize,
    const V: usize,
    const A: usize,
    const KS: usize,
    const GM: usize,
> Root<'a, K, R, D, C, F, V, A, KS, GM>
{
    /// The root endpoint of `product`, for use indoors and outdoors.
    pub fn new(
        tables: &'a Tables<K, R, C, F, V, A, KS, GM>,
        product: &'a Product<'a>,
        attestation: DeviceAttestation<'a>,
        passcode: &'a Passcode,
        diagnostics: &'a D,
    ) -> Result<Self> {
        let groups = AllGroups::default();
        Ok(Self {
            tables,
            passcode,
            attributes: Attributes::new(product, false, false),
            diagnostics_set: general_diagnostics::conforming(0, &Optional::NONE)?,
            group_keys_set: Self::group_keys_set(0)?,
            basic: BasicInformation::new(product, &tables.location),
            commissioning: GeneralCommissioning::new(
                &tables.location,
                RegulatoryLocation::IndoorOutdoor,
                &tables.fail_safe,
                &tables.window,
            ),
            windows: AdministratorCommissioning::new(
                &tables.window,
                &tables.fail_safe,
                &tables.fabrics,
            ),
            credentials: OperationalCredentials::new(
                &tables.fabrics,
                &tables.keys,
                &tables.rng,
                &tables.fail_safe,
                attestation,
            ),
            access: AccessControl::new(&tables.acl),
            diagnostics: GeneralDiagnostics::new(diagnostics, 0),
            group_keys: GroupKeyManagement::new(&tables.group_keys, groups),
            groups,
        })
    }

    fn group_keys_set(features: u32) -> Result<Conforming<5, 4, 2, 0>> {
        GroupKeyManagement::<'_, C, (), KS, GM>::conforming(features, &Optional::NONE)
    }

    /// Joins the groups that the node's Groups clusters keep. Without this the node belongs to
    /// them and never hears a message sent to them.
    #[must_use]
    pub fn with_groups(mut self, groups: &'a dyn GroupTable) -> Self {
        self.groups.groups = Some(groups);
        self.group_keys = self.group_keys.with_table(self.groups);
        self
    }

    /// Adds Groupcast, whose memberships also grant access (Core §11.27.10). The cluster itself
    /// goes among the product's own in [`clusters`](Self::clusters) and
    /// [`serving`](Self::serving).
    pub fn with_groupcast<G: Groupcasting + Auxiliary>(mut self, groupcast: &'a G) -> Result<Self> {
        self.groups.groupcast = Some(groupcast);
        self.group_keys_set = Self::group_keys_set(group_key_management::FEATURE_GROUPCAST)?;
        self.group_keys = self.group_keys.with_table(self.groups).with_groupcast();
        self.access = self.access.with_auxiliary(groupcast);
        Ok(self)
    }

    /// The tables this root serves.
    #[must_use]
    pub const fn tables(&self) -> &'a Tables<K, R, C, F, V, A, KS, GM> {
        self.tables
    }

    /// Basic Information, for the state a product changes itself, such as its `NodeLabel`.
    #[must_use]
    pub const fn basic_information(&self) -> &BasicInformation<'a> {
        &self.basic
    }

    /// The descriptors of endpoint 0: the root's clusters and the product's `own`, in the order
    /// [`Endpoint`](crate::dm::Endpoint) needs.
    ///
    /// Fails if there are more than [`MAX_ROOT_CLUSTERS`], or if `own` has one of the root's.
    pub fn clusters<'s>(
        &'s self,
        own: &[ClusterDescriptor<'s>],
    ) -> Result<heapless::Vec<ClusterDescriptor<'s>, MAX_ROOT_CLUSTERS>> {
        let access = if self.groups.groupcast.is_some() {
            access_control::cluster_with_auxiliary()
        } else {
            access_control::cluster()
        };
        let mut all = heapless::Vec::<ClusterDescriptor<'s>, MAX_ROOT_CLUSTERS>::from_slice(&[
            descriptor::cluster(),
            access,
            self.attributes.cluster(),
            general_commissioning::cluster(),
            self.diagnostics_set.descriptor(),
            administrator_commissioning::cluster(),
            operational_credentials::cluster(),
            self.group_keys_set.descriptor(),
        ])
        .map_err(|_| Error::new(ErrorCode::NoSpace))?;
        for cluster in own {
            if all.iter().any(|c| c.id == cluster.id) {
                return Err(Error::new(ErrorCode::InvalidArgument));
            }
            all.push(*cluster)
                .map_err(|_| Error::new(ErrorCode::NoSpace))?;
        }
        all.sort_unstable_by_key(|c| c.id);
        Ok(all)
    }

    /// The handler of endpoint 0: the root's clusters, and `own` for every other one. `own` is a
    /// tuple of clusters, or `()`.
    pub const fn serving<'s, H: ClusterHandler>(
        &'s self,
        node: Node<'s>,
        own: H,
    ) -> RootHandler<'s, 'a, H, K, R, D, C, F, V, A, KS, GM> {
        RootHandler {
            root: self,
            descriptor: Descriptor::new(node, 0),
            own,
        }
    }

    /// The finished device.
    ///
    /// Fails if the node is malformed ([`Node::validate`]) or has more clusters than there are
    /// data versions, which are mistakes of the program and found at the first start.
    pub fn device<'s, H: ClusterHandler>(
        &'s self,
        node: Node<'s>,
        handler: &'s H,
    ) -> Result<RootDevice<'s, 'a, H, K, R, C, F, V, A, KS, GM>> {
        node.validate()
            .map_err(|_| Error::new(ErrorCode::InvalidArgument))?;
        let instances: usize = node.endpoints.iter().map(|e| e.clusters.len()).sum();
        if instances > V {
            return Err(Error::new(ErrorCode::NoSpace));
        }
        Ok(Device {
            node,
            handler,
            credentials: &self.credentials,
            commissioning: &self.commissioning,
            access_control: &self.access,
            group_keys: &self.tables.group_keys,
            events: &self.tables.events,
            versions: &self.tables.versions,
            verifier: &self.passcode.verifier,
            parameters: &self.passcode.parameters,
            memberships: self.groups.groups,
            groupcast: self.groups.groupcast,
        })
    }
}

/// What [`Root::device`] makes. Inferred, so an application never spells it.
pub type RootDevice<
    's,
    'a,
    H,
    K,
    R,
    C,
    const F: usize,
    const V: usize,
    const A: usize,
    const KS: usize,
    const GM: usize,
> = Device<
    's,
    C,
    K,
    R,
    H,
    AccessControl<'a, C, A, 4, 3>,
    RefCell<GroupKeys<C, KS, GM>>,
    RefCell<Events>,
    DataVersions<V>,
    F,
>;

/// Endpoint 0's handler, made by [`Root::serving`].
pub struct RootHandler<
    's,
    'a,
    H,
    K: KeyStore,
    R: Rng,
    D: Diagnostics,
    C: Config,
    const F: usize,
    const V: usize,
    const A: usize,
    const KS: usize,
    const GM: usize,
> {
    root: &'s Root<'a, K, R, D, C, F, V, A, KS, GM>,
    descriptor: Descriptor<'s>,
    own: H,
}

/// Runs `$call` on the root's clusters if one of them has the id, and on the product's if not.
macro_rules! route {
    ($self:ident, $id:expr, $h:ident => $call:expr) => {{
        let root = $self.root;
        match $id {
            descriptor::ID => {
                let $h = &$self.descriptor;
                $call
            }
            access_control::ID => {
                let $h = &root.access;
                $call
            }
            crate::clusters::basic_information::ID => {
                let $h = &root.basic;
                $call
            }
            general_commissioning::ID => {
                let $h = &root.commissioning;
                $call
            }
            general_diagnostics::ID => {
                let $h = &root.diagnostics;
                $call
            }
            administrator_commissioning::ID => {
                let $h = &root.windows;
                $call
            }
            operational_credentials::ID => {
                let $h = &root.credentials;
                $call
            }
            group_key_management::ID => {
                let $h = &root.group_keys;
                $call
            }
            _ => {
                let $h = &$self.own;
                $call
            }
        }
    }};
}

impl<
    H,
    K: KeyStore,
    R: Rng,
    D: Diagnostics,
    C: Config,
    const F: usize,
    const V: usize,
    const A: usize,
    const KS: usize,
    const GM: usize,
> core::fmt::Debug for RootHandler<'_, '_, H, K, R, D, C, F, V, A, KS, GM>
{
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RootHandler").finish_non_exhaustive()
    }
}

impl<
    H: ClusterHandler,
    K: KeyStore,
    R: Rng,
    D: Diagnostics,
    C: Config,
    const F: usize,
    const V: usize,
    const A: usize,
    const KS: usize,
    const GM: usize,
> RootHandler<'_, '_, H, K, R, D, C, F, V, A, KS, GM>
{
    /// Every cluster of the endpoint, for what concerns all of them. Basic Information comes
    /// first: its `StartUp` should be the first event after a boot (Core §11.1.6.1).
    fn all(&self) -> [&dyn ClusterHandler; 9] {
        [
            &self.root.basic,
            &self.root.diagnostics,
            &self.descriptor,
            &self.root.access,
            &self.root.commissioning,
            &self.root.windows,
            &self.root.credentials,
            &self.root.group_keys,
            &self.own,
        ]
    }
}

impl<
    H: ClusterHandler,
    K: KeyStore,
    R: Rng,
    D: Diagnostics,
    C: Config,
    const F: usize,
    const V: usize,
    const A: usize,
    const KS: usize,
    const GM: usize,
> ClusterHandler for RootHandler<'_, '_, H, K, R, D, C, F, V, A, KS, GM>
{
    fn read(
        &self,
        resolved: &Resolved<'_>,
        ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> core::result::Result<(), Status> {
        route!(self, resolved.cluster.id, h => h.read(resolved, ctx, w, tag))
    }

    fn write(
        &self,
        resolved: &Resolved<'_>,
        data: &[u8],
        op: WriteOp,
        ctx: &InteractionContext<'_>,
    ) -> core::result::Result<(), Status> {
        route!(self, resolved.cluster.id, h => h.write(resolved, data, op, ctx))
    }

    fn invoke(
        &self,
        resolved: &ResolvedCommand<'_>,
        fields: Option<&[u8]>,
        ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> core::result::Result<Option<CommandId>, StatusIb> {
        route!(self, resolved.cluster.id, h => h.invoke(resolved, fields, ctx, w, tag))
    }

    fn on_lifecycle(&self, event: Lifecycle) {
        for handler in self.all() {
            handler.on_lifecycle(event);
        }
    }

    fn turn(&self, turn: &mut Turn<'_>) {
        for handler in self.all() {
            handler.turn(turn);
        }
    }

    fn next_turn(&self) -> Option<Instant> {
        self.all().iter().filter_map(|h| h.next_turn()).min()
    }
}
