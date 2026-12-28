//! Access Control's `AUX` feature over Groupcast memberships (Core §9.10.6.10, §11.27.10).
//!
//! A membership with `HasAuxiliaryACL` grants its group Operate on its endpoints, through
//! entries nobody writes and everybody with Administer can read. The tests check the grant
//! from the access decision itself, not through a controller, and check that it ends in the
//! same call that ends the membership.

#![cfg(all(feature = "std", feature = "rustcrypto"))]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

mod common;

use core::cell::RefCell;

use matter_kit::DefaultConfig;
use matter_kit::acl::{Acl, AuthMode, Auxiliary, Entry, SubjectDescriptor};
use matter_kit::clusters::access_control::{self, AccessControl};
use matter_kit::clusters::generated::access_control::AuxiliaryAccessUpdatedEvent;
use matter_kit::clusters::groupcast::{self as gc, FEATURE_LISTENER, Groupcast};
use matter_kit::dm::access::Privilege;
use matter_kit::dm::{ClusterDescriptor, Endpoint, Node};
use matter_kit::group::keys::GroupKeys;
use matter_kit::im::{ClusterHandler, InteractionContext, Outcome, Status, WriteOp};
use matter_kit::msg::{FabricIndex, GroupId, NodeId};
use matter_kit::platform::Instant;
use matter_kit::tlv::{ContainerKind, Tag, TlvReader, TlvWriter, Value};

const F1: FabricIndex = FabricIndex(1);
const F2: FabricIndex = FabricIndex(2);
const ON_OFF: u32 = 0x0006;
const ADMIN: NodeId = NodeId(0x0000_0000_0000_1111);

type Keys = GroupKeys<DefaultConfig>;
type Cast<'a> = Groupcast<'a, DefaultConfig, 8, 4>;
type List = Acl<DefaultConfig, 20, 4, 3>;

fn leak<T>(value: T) -> &'static T {
    Box::leak(Box::new(value))
}

/// Endpoint 0 with Groupcast and Access Control (`AUX`); endpoints 1–3 with nothing in particular.
fn node() -> Node<'static> {
    let groupcast =
        leak(Cast::conforming(FEATURE_LISTENER, &matter_kit::dm::spec::Optional::NONE).unwrap())
            .descriptor();
    let root: &'static [ClusterDescriptor<'static>] =
        leak([access_control::cluster_with_auxiliary(), groupcast]);
    Node::new(leak([
        Endpoint::new(0, root),
        Endpoint::new(1, &[]),
        Endpoint::new(2, &[]),
        Endpoint::new(3, &[]),
    ]))
}

fn admin(fabric: FabricIndex) -> InteractionContext<'static> {
    InteractionContext::default()
        .with_fabric(fabric)
        .with_privilege(Privilege::Administer)
        .from_peer(ADMIN)
}

/// A `JoinGroup` with a fresh key set per group, so each join stands alone.
fn join(group: u16, endpoints: &[u16], use_acl: Option<bool>) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut w = TlvWriter::new_in(&mut buf, ContainerKind::Structure);
    w.start_structure(Tag::Context(1)).unwrap();
    w.unsigned(Tag::Context(0), u64::from(group)).unwrap();
    w.start_array(Tag::Context(1)).unwrap();
    for endpoint in endpoints {
        w.unsigned(Tag::Anonymous, u64::from(*endpoint)).unwrap();
    }
    w.end_container().unwrap();
    w.unsigned(Tag::Context(2), u64::from(group)).unwrap();
    w.octets(Tag::Context(3), &[group as u8; 16]).unwrap();
    if let Some(use_acl) = use_acl {
        w.bool(Tag::Context(4), use_acl).unwrap();
    }
    w.end_container().unwrap();
    w.finish().unwrap().to_vec()
}

/// A `JoinGroup` adding endpoints to a group whose key set exists.
fn extend(group: u16, endpoints: &[u16]) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let mut w = TlvWriter::new_in(&mut buf, ContainerKind::Structure);
    w.start_structure(Tag::Context(1)).unwrap();
    w.unsigned(Tag::Context(0), u64::from(group)).unwrap();
    w.start_array(Tag::Context(1)).unwrap();
    for endpoint in endpoints {
        w.unsigned(Tag::Anonymous, u64::from(*endpoint)).unwrap();
    }
    w.end_container().unwrap();
    w.unsigned(Tag::Context(2), u64::from(group)).unwrap();
    w.end_container().unwrap();
    w.finish().unwrap().to_vec()
}

fn leave(group: u16) -> Vec<u8> {
    let mut buf = [0u8; 64];
    let mut w = TlvWriter::new_in(&mut buf, ContainerKind::Structure);
    w.start_structure(Tag::Context(1)).unwrap();
    w.unsigned(Tag::Context(0), u64::from(group)).unwrap();
    w.end_container().unwrap();
    w.finish().unwrap().to_vec()
}

fn configure(group: u16, on: bool) -> Vec<u8> {
    let mut buf = [0u8; 64];
    let mut w = TlvWriter::new_in(&mut buf, ContainerKind::Structure);
    w.start_structure(Tag::Context(1)).unwrap();
    w.unsigned(Tag::Context(0), u64::from(group)).unwrap();
    w.bool(Tag::Context(1), on).unwrap();
    w.end_container().unwrap();
    w.finish().unwrap().to_vec()
}

fn invoke(
    node: &Node<'_>,
    cast: &Cast<'_>,
    command: u32,
    fields: &[u8],
    ctx: &InteractionContext<'_>,
) -> Result<(), Status> {
    let resolved = node.resolve_command(0, gc::ID, command).unwrap();
    let mut buf = [0u8; 256];
    let mut w = TlvWriter::new(&mut buf);
    cast.invoke(&resolved, Some(fields), ctx, &mut w, Tag::Anonymous)
        .map(|_| ())
        .map_err(|s| s.status)
}

/// Whether a group-session action from `group` on `fabric` holds `privilege` on `endpoint`.
fn allowed(
    acl: &List,
    node: &Node<'_>,
    auxiliary: &dyn Auxiliary,
    fabric: FabricIndex,
    group: u16,
    endpoint: u16,
    privilege: Privilege,
) -> bool {
    let subject = SubjectDescriptor::group(fabric, GroupId(group));
    acl.allows_with(node, &subject, endpoint, ON_OFF, privilege, auxiliary) == Outcome::Granted
}

#[test]
fn leaving_the_group_withdraws_access_in_the_same_call() {
    let node = node();
    let keys = RefCell::new(Keys::new());
    let cast = Cast::new(&keys, FEATURE_LISTENER);
    let acl = List::new();
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(1, &[1], Some(true)),
        &admin(F1),
    )
    .unwrap();
    assert!(allowed(&acl, &node, &cast, F1, 1, 1, Privilege::Operate));

    invoke(&node, &cast, gc::LEAVE_GROUP, &leave(1), &admin(F1)).unwrap();
    assert!(!allowed(&acl, &node, &cast, F1, 1, 1, Privilege::Operate));

    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(2, &[1], Some(true)),
        &admin(F1),
    )
    .unwrap();
    assert!(allowed(&acl, &node, &cast, F1, 2, 1, Privilege::Operate));
    invoke(
        &node,
        &cast,
        gc::CONFIGURE_AUXILIARY_ACL,
        &configure(2, false),
        &admin(F1),
    )
    .unwrap();
    assert!(!allowed(&acl, &node, &cast, F1, 2, 1, Privilege::Operate));
}

#[test]
fn auxiliary_grants_are_operate_group_and_scoped() {
    let node = node();
    let keys = RefCell::new(Keys::new());
    let cast = Cast::new(&keys, FEATURE_LISTENER);
    let acl = List::new();
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(1, &[1, 2], Some(true)),
        &admin(F1),
    )
    .unwrap();
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(2, &[3], Some(true)),
        &admin(F2),
    )
    .unwrap();
    // Joined without auxiliary ACL: no grant at all.
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(3, &[1], None),
        &admin(F1),
    )
    .unwrap();

    let granted = [(F1, 1, 1), (F1, 1, 2), (F2, 2, 3)];
    for fabric in [F1, F2] {
        for group in 1..=3 {
            for endpoint in 0..=3 {
                for privilege in [
                    Privilege::View,
                    Privilege::ProxyView,
                    Privilege::Operate,
                    Privilege::Manage,
                    Privilege::Administer,
                ] {
                    let expected = granted.contains(&(fabric, group, endpoint))
                        && Privilege::Operate.grants(privilege);
                    assert_eq!(
                        allowed(&acl, &node, &cast, fabric, group, endpoint, privilege),
                        expected,
                        "fabric {fabric:?}, group {group}, endpoint {endpoint}, {privilege:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_case_session_gets_nothing_from_a_membership() {
    let node = node();
    let keys = RefCell::new(Keys::new());
    let cast = Cast::new(&keys, FEATURE_LISTENER);
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(1, &[1], Some(true)),
        &admin(F1),
    )
    .unwrap();
    let case = SubjectDescriptor::case(F1, NodeId(1));
    assert_eq!(
        List::new().allows_with(&node, &case, 1, ON_OFF, Privilege::View, &cast),
        Outcome::Denied
    );
}

#[test]
fn manage_cannot_turn_on_auxiliary_acl() {
    let node = node();
    let keys = RefCell::new(Keys::new());
    let cast = Cast::new(&keys, FEATURE_LISTENER);
    let manager = InteractionContext::default()
        .with_fabric(F1)
        .with_privilege(Privilege::Manage);
    assert_eq!(
        invoke(
            &node,
            &cast,
            gc::JOIN_GROUP,
            &join(1, &[1], Some(true)),
            &manager
        ),
        Err(Status::UnsupportedAccess)
    );
    let mut any = false;
    cast.each(&mut |_, _, _| any = true);
    assert!(!any);
    // ConfigureAuxiliaryACL is Administer in the cluster's own table.
    let command = node
        .resolve_command(0, gc::ID, gc::CONFIGURE_AUXILIARY_ACL)
        .unwrap();
    assert_eq!(command.command.access.invoke, Some(Privilege::Administer));
}

/// The `ACL` attribute's write of one entry, as an administrator sends it.
fn acl_write(fields: impl FnOnce(&mut TlvWriter<'_>)) -> Vec<u8> {
    let mut buf = [0u8; 128];
    let mut w = TlvWriter::new_in(&mut buf, ContainerKind::Structure);
    w.start_array(Tag::Context(2)).unwrap();
    w.start_structure(Tag::Anonymous).unwrap();
    w.unsigned(Tag::Context(1), 3).unwrap();
    w.unsigned(Tag::Context(2), AuthMode::Group as u64).unwrap();
    w.start_array(Tag::Context(3)).unwrap();
    w.unsigned(Tag::Anonymous, 1).unwrap();
    w.end_container().unwrap();
    w.null(Tag::Context(4)).unwrap();
    fields(&mut w);
    w.end_container().unwrap();
    w.end_container().unwrap();
    w.finish().unwrap().to_vec()
}

#[test]
fn a_written_entry_cannot_claim_to_be_auxiliary() {
    let node = node();
    let acl = RefCell::new(List::new());
    let cluster = AccessControl::new(&acl);
    let resolved = node
        .resolve(0, access_control::ID, access_control::ACL)
        .unwrap();
    let claiming = acl_write(|w| w.unsigned(Tag::Context(5), 1).unwrap());
    assert_eq!(
        cluster.write(&resolved, &claiming, WriteOp::Replace, &admin(F1)),
        Err(Status::ConstraintError)
    );
    assert_eq!(acl.borrow().len_of_fabric(F1), 0);
    // The same entry without the field is an ordinary one.
    let plain = acl_write(|_| {});
    assert_eq!(
        cluster.write(&resolved, &plain, WriteOp::Replace, &admin(F1)),
        Ok(())
    );
}

#[test]
fn auxiliary_entries_do_not_count_against_the_fabric_limit() {
    let node = node();
    let keys = RefCell::new(Keys::new());
    let cast = Cast::new(&keys, FEATURE_LISTENER);
    let mut acl = List::new();
    for i in 0..<DefaultConfig as matter_kit::Config>::ACL_ENTRIES_PER_FABRIC {
        acl.add(
            Entry::case(F1, Privilege::View)
                .with_subject(NodeId(0x100 + i as u64))
                .unwrap(),
        )
        .unwrap();
    }
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(1, &[1], Some(true)),
        &admin(F1),
    )
    .unwrap();
    assert_eq!(
        acl.len_of_fabric(F1),
        <DefaultConfig as matter_kit::Config>::ACL_ENTRIES_PER_FABRIC
    );
    assert!(allowed(&acl, &node, &cast, F1, 1, 1, Privilege::Operate));
}

/// The fabrics and administrators of the pending `AuxiliaryAccessUpdated` events.
fn updates(
    cluster: &AccessControl<'_, DefaultConfig, 20, 4, 3>,
) -> Vec<(FabricIndex, Option<u64>)> {
    common::events(cluster, Instant::ZERO)
        .iter()
        .filter(|event| event.is::<AuxiliaryAccessUpdatedEvent>())
        .map(|event| {
            let update = event.get::<AuxiliaryAccessUpdatedEvent>();
            (
                event.fabric_index.expect("a fabric-sensitive event"),
                update.admin_node_id.0.map(|id| id.0),
            )
        })
        .collect()
}

#[test]
fn each_auxiliary_change_is_one_event_on_its_fabric() {
    let node = node();
    let keys = RefCell::new(Keys::new());
    let cast = Cast::new(&keys, FEATURE_LISTENER);
    let acl = RefCell::new(List::new());
    let cluster = AccessControl::new(&acl).with_auxiliary(&cast);
    let one = vec![(F1, Some(ADMIN.0))];

    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(1, &[1], Some(true)),
        &admin(F1),
    )
    .unwrap();
    assert_eq!(updates(&cluster), one);
    invoke(&node, &cast, gc::JOIN_GROUP, &extend(1, &[2]), &admin(F1)).unwrap();
    assert_eq!(updates(&cluster), one);
    invoke(
        &node,
        &cast,
        gc::CONFIGURE_AUXILIARY_ACL,
        &configure(1, false),
        &admin(F1),
    )
    .unwrap();
    assert_eq!(updates(&cluster), one);
    // Off already: leaving changes no auxiliary entry.
    invoke(&node, &cast, gc::LEAVE_GROUP, &leave(1), &admin(F1)).unwrap();
    assert_eq!(updates(&cluster), vec![]);
}

#[test]
fn a_plain_join_or_a_departing_fabric_raises_no_auxiliary_event() {
    let node = node();
    let keys = RefCell::new(Keys::new());
    let cast = Cast::new(&keys, FEATURE_LISTENER);
    let acl = RefCell::new(List::new());
    let cluster = AccessControl::new(&acl).with_auxiliary(&cast);
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(1, &[1], None),
        &admin(F1),
    )
    .unwrap();
    assert_eq!(updates(&cluster), vec![]);
    // §9.10.9.4: "Leaving a Fabric SHALL NOT generate this event."
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(2, &[1], Some(true)),
        &admin(F2),
    )
    .unwrap();
    cast.remove_fabric(F2);
    assert_eq!(updates(&cluster), vec![]);
}

/// Every entry of an `AuxiliaryACL` read: `(fabric, group, endpoints)`.
fn read_auxiliary(
    node: &Node<'_>,
    cluster: &AccessControl<'_, DefaultConfig, 20, 4, 3>,
    ctx: &InteractionContext<'_>,
    buf: &mut [u8],
) -> Result<Vec<(u64, u64, Vec<u64>)>, Status> {
    let resolved = node
        .resolve(0, access_control::ID, access_control::AUXILIARY_ACL)
        .unwrap();
    let mut w = TlvWriter::new(buf);
    cluster.read(&resolved, ctx, &mut w, Tag::Anonymous)?;
    let bytes = w.finish().unwrap().to_vec();
    let mut reader = TlvReader::new(&bytes);
    reader.next_element().unwrap().unwrap();
    let mut entries = Vec::new();
    loop {
        let element = reader.next_element().unwrap().unwrap();
        if element.value == Value::EndOfContainer {
            break;
        }
        let (mut fabric, mut group, mut endpoints, mut kind) = (0, 0, Vec::new(), None);
        loop {
            let field = reader.next_element().unwrap().unwrap();
            if field.value == Value::EndOfContainer {
                break;
            }
            match field.tag.context() {
                Some(1) => assert_eq!(field.unsigned().unwrap(), 3, "Operate"),
                Some(2) => assert_eq!(field.unsigned().unwrap(), AuthMode::Group as u64),
                Some(3) => {
                    group = reader.next_element().unwrap().unwrap().unsigned().unwrap();
                    reader.next_element().unwrap();
                }
                Some(4) => loop {
                    let target = reader.next_element().unwrap().unwrap();
                    if target.value == Value::EndOfContainer {
                        break;
                    }
                    reader.next_element().unwrap(); // cluster: null
                    endpoints.push(reader.next_element().unwrap().unwrap().unsigned().unwrap());
                    reader.next_element().unwrap(); // device type: null
                    reader.next_element().unwrap(); // end of target
                },
                Some(5) => kind = Some(field.unsigned().unwrap()),
                Some(254) => fabric = field.unsigned().unwrap(),
                other => panic!("unexpected field {other:?}"),
            }
        }
        assert_eq!(kind, Some(1), "AuxiliaryType Groupcast");
        entries.push((fabric, group, endpoints));
    }
    Ok(entries)
}

#[test]
fn a_full_auxiliary_acl_is_read_in_chunks() {
    let node = node();
    let keys = RefCell::new(Keys::new());
    let cast = Cast::new(&keys, FEATURE_LISTENER);
    let acl = RefCell::new(List::new());
    let cluster = AccessControl::new(&acl).with_auxiliary(&cast);
    // Four endpoints per membership and three targets per entry: two entries each.
    for group in 1..=3u16 {
        invoke(
            &node,
            &cast,
            gc::JOIN_GROUP,
            &join(group, &[1, 2, 3, 4], Some(true)),
            &admin(F1),
        )
        .unwrap();
    }
    invoke(
        &node,
        &cast,
        gc::JOIN_GROUP,
        &join(9, &[1], Some(true)),
        &admin(F2),
    )
    .unwrap();

    let mut buf = [0u8; 1024];
    let entries = read_auxiliary(&node, &cluster, &admin(F1).fabric_filtered(), &mut buf).unwrap();
    assert_eq!(entries.len(), 6);
    assert!(entries.iter().all(|(f, _, e)| *f == 1 && e.len() <= 3));
    for group in 1..=3u64 {
        let covered: Vec<u64> = entries
            .iter()
            .filter(|(_, g, _)| *g == group)
            .flat_map(|(_, _, e)| e.clone())
            .collect();
        assert_eq!(covered, vec![1, 2, 3, 4]);
    }
    // Too small a message is RESOURCE_EXHAUSTED, which the server's list chunking resumes from.
    let mut small = [0u8; 64];
    assert_eq!(
        read_auxiliary(&node, &cluster, &admin(F1).fabric_filtered(), &mut small),
        Err(Status::ResourceExhausted)
    );
    // Without a source the attribute does not exist.
    let plain = AccessControl::new(&acl);
    assert_eq!(
        read_auxiliary(&node, &plain, &admin(F1), &mut buf),
        Err(Status::UnsupportedAttribute)
    );
}
