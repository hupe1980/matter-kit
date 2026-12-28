//! What somebody without a session can do to a node: nothing that outlasts the datagram.

use super::*;
use matter_kit::sc::{SecureChannelCode, StatusReport, opcode as scop};

impl Controller {
    fn bare_at(index: u8, counter: u32) -> Self {
        let mut c = Self::bare(index);
        c.stack = Messaging::new(
            0x3000 + u16::from(index) * 16,
            0x400 + u16::from(index) * 64,
            counter,
        );
        c
    }
}
/// One unsecured secure-channel message on a fresh unsecured context.
fn sc_first(
    dut: &mut impl Drive,
    c: &mut Controller,
    op: u8,
    body: &[u8],
    now: Instant,
) -> ExchangeKey {
    let e = c
        .stack
        .open_unsecured(
            ProtocolId::SECURE_CHANNEL,
            now,
            0xE0E0_1234_5678_9A00 | u64::from(c.addr.addr[15]),
        )
        .unwrap();
    c.send(e, op, body, now);
    pump(dut, &mut [c], now);
    e
}
fn pbkdf(c: &Controller) -> (matter_kit::sc::PaseInitiator, Vec<u8>) {
    let mut i = matter_kit::sc::PaseInitiator::new(20_202_021, c.session, None, None);
    let mut p = [0u8; 1024];
    let n = i.start(&[0x11; 32], &mut p).unwrap();
    (i, p[..n].to_vec())
}
fn garbage_pake3() -> Vec<u8> {
    let mut b = [0u8; 64];
    let mut w = TlvWriter::new(&mut b);
    w.start_structure(Tag::Anonymous).unwrap();
    w.octets(Tag::Context(1), &[0x77; 32]).unwrap();
    w.end_container().unwrap();
    w.finish().unwrap().to_vec()
}

#[test]
fn a_commissioned_node_with_no_window_refuses_pase() {
    fixture!(device, rt, parts);
    let mut first = Controller::new(2, &mut rt, None, NodeId(0));
    let mut intruder = Controller::bare(4);
    let mut dut = bind(&mut rt, &device);
    let index = commission(&mut dut, &mut first, at(10));
    let mut case = Controller::new(3, dut.rt(), Some(index), NodeId(CASE_ADMIN_SUBJECT));
    call(
        &mut dut,
        &mut case,
        general_commissioning::ID,
        general_commissioning::COMMISSIONING_COMPLETE,
        &fields(|_| {}),
        at(20),
    )
    .unwrap();
    assert!(parts.window.borrow().ephemeral(at(1000)).is_none());
    assert!(!dut.notices().contains(&Notice::WindowOpened));
    let (_, p) = pbkdf(&intruder);
    sc_first(
        &mut dut,
        &mut intruder,
        scop::PBKDF_PARAM_REQUEST,
        &p,
        at(1_000),
    );
    let refusal = intruder.take();
    assert_eq!(refusal.opcode, scop::STATUS_REPORT);
    assert_eq!(
        refused_with(&refusal.payload),
        Some(SecureChannelCode::InvalidParameter)
    );
}

#[test]
fn case_lands_on_the_fabric_sigma1_named_when_two_share_an_id() {
    use matter_kit::sc::case::{CaseInitiator, Sigma2};
    fixture!(device, rt, parts);
    // Fabric 1: another root, same 64-bit Fabric ID.
    let (key, public) = parts
        .keys
        .borrow_mut()
        .generate(KeyPurpose::Operational, &[0x31; 32])
        .unwrap();
    let victim = Fabric::new(
        FabricIndex(1),
        FabricIdentity {
            fabric_id: FABRIC_ID,
            node_id: DEVICE_NODE_ID,
            root_public_key: public,
            admin_vendor_id: VendorId(0xFFF1),
        },
        key,
        Credentials::new(&[1], &[2]).unwrap(),
    )
    .unwrap();
    let victim = parts.fabrics.borrow_mut().insert(victim).unwrap();
    let mut c = Controller::new(2, &mut rt, None, NodeId(0));
    let mut attacker = Controller::bare(4);
    let mut dut = bind(&mut rt, &device);
    let own = commission(&mut dut, &mut c, at(10));
    assert_ne!(own, victim);
    // The admin of `own` mints itself a NOC and runs CASE.
    let root = MatterCertificate::decode(RCAC).unwrap();
    let mut keys = Store::new();
    let (h, pk) = keys.generate(KeyPurpose::Operational, &[0x42; 32]).unwrap();
    let mut noc = [0u8; CERT_TLV_MAX];
    let n = issue_noc(NODE_A, pk, &mut noc);
    let me = Fabric::new(
        FabricIndex(1),
        FabricIdentity {
            fabric_id: FABRIC_ID,
            node_id: NODE_A,
            root_public_key: root.public_key,
            admin_vendor_id: VendorId(0xFFF1),
        },
        h,
        Credentials::new(&noc[..n], RCAC)
            .unwrap()
            .with_icac(ICAC)
            .unwrap(),
    )
    .unwrap();
    let mut i = CaseInitiator::new(attacker.session, None);
    let mut m = [0u8; 1100];
    let l = i
        .start(
            &me,
            &ipk_of(&me, IPK_EPOCH),
            DEVICE_NODE_ID,
            &mut keys,
            &[1; 32],
            &[2; 32],
            &mut m,
        )
        .unwrap();
    let e = sc_first(&mut dut, &mut attacker, scop::SIGMA1, &m[..l], at(20));
    let s2 = attacker.take();
    assert_eq!(s2.opcode, scop::SIGMA2);
    let (l, _) = i
        .handle_sigma2(
            &Sigma2::decode(&s2.payload).unwrap(),
            &me,
            &root,
            &noc[..n],
            Some(ICAC),
            &mut keys,
            None,
            &mut m,
        )
        .unwrap();
    attacker.send(e, scop::SIGMA3, &m[..l], at(20));
    pump(&mut dut, &mut [&mut attacker], at(20));
    let got = dut
        .notices()
        .into_iter()
        .find_map(|n| match n {
            Notice::Established {
                kind: SessionKind::Case,
                fabric,
                session,
            } => Some((fabric, session)),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        got.0, own,
        "the fabric whose root the certificates chain to"
    );
    assert_eq!(
        dut.rt()
            .messaging()
            .sessions()
            .find(got.1)
            .unwrap()
            .fabric_index,
        own
    );
}

#[test]
fn one_peers_high_counter_does_not_lock_out_another() {
    fixture!(device, rt, _parts);
    let mut noise = Controller::bare_at(9, 0x0FFF_FFF0);
    let mut honest = Controller::bare_at(2, 0x0100_0000);
    let mut dut = bind(&mut rt, &device);
    sc_first(&mut dut, &mut noise, 0x7E, &[], at(10));
    // an hour later
    let (_, p) = pbkdf(&honest);
    dut.tick(at(3_600_000));
    sc_first(
        &mut dut,
        &mut honest,
        scop::PBKDF_PARAM_REQUEST,
        &p,
        at(3_600_000),
    );
    assert_eq!(honest.take().opcode, scop::PBKDF_PARAM_RESPONSE);
}

#[test]
fn a_strangers_datagram_does_not_disturb_a_handshake() {
    fixture!(device, rt, _parts);
    let mut honest = Controller::bare_at(2, 0x0100_0000);
    let mut noise = Controller::bare_at(9, 0x0100_0010);
    let mut dut = bind(&mut rt, &device);
    let (mut i, p) = pbkdf(&honest);
    let e = sc_first(&mut dut, &mut honest, scop::PBKDF_PARAM_REQUEST, &p, at(10));
    let r = honest.take();
    let mut buf = [0u8; 1024];
    let n = i
        .on_pbkdf_param_response(&r.payload, &[0x33; 32], &mut buf)
        .unwrap();
    sc_first(&mut dut, &mut noise, scop::PAKE1, &[0x15, 0x18], at(11));
    honest.send(e, scop::PAKE1, &buf[..n], at(12));
    pump(&mut dut, &mut [&mut honest], at(12));
    assert_eq!(honest.take().opcode, scop::PAKE2);
}

#[test]
fn a_stray_pake3_does_not_release_the_pase_channel() {
    fixture!(device, rt, _parts);
    let mut first = Controller::bare(2);
    let mut noise = Controller::bare(3);
    let mut second = Controller::bare(4);
    let mut dut = bind(&mut rt, &device);
    pase(&mut dut, &mut first, &mut [], at(10)).unwrap();
    sc_first(&mut dut, &mut noise, scop::PAKE3, &garbage_pake3(), at(20));
    let (_, p) = pbkdf(&second);
    sc_first(&mut dut, &mut second, scop::PBKDF_PARAM_REQUEST, &p, at(30));
    assert_eq!(
        refused_with(&second.take().payload),
        Some(SecureChannelCode::Busy)
    );
    assert_eq!(
        dut.rt()
            .messaging()
            .sessions()
            .iter()
            .filter(|s| s.kind == SessionKind::Pase)
            .count(),
        1
    );
}

#[test]
fn busy_is_unreliable_and_says_how_long_to_wait() {
    fixture!(device, rt, _parts);
    let mut first = Controller::bare(2);
    let mut second = Controller::bare(4);
    let mut dut = bind(&mut rt, &device);
    pase(&mut dut, &mut first, &mut [], at(10)).unwrap();
    let (_, p) = pbkdf(&second);
    let e = second
        .stack
        .open_unsecured(ProtocolId::SECURE_CHANNEL, at(30), 0xE0E0_1234_5678_9A04)
        .unwrap();
    second.send(e, scop::PBKDF_PARAM_REQUEST, &p, at(30));
    let mut d = second.outbox.pop().unwrap();
    dut.rx(&mut d, second.addr, at(30));
    let (_, mut busy) = dut.tx().unwrap();
    match second
        .stack
        .receive(&mut busy, Peer::Udp(second.addr), at(30))
        .unwrap()
    {
        Received::Message {
            header, payload, ..
        } => {
            assert_eq!(header.opcode, scop::STATUS_REPORT);
            assert!(!header.reliability, "§4.11.1.5: \"Set the R Flag to 0\"");
            assert_eq!(payload.len(), 10, "§4.11.1.5: a two-octet wait time");
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn a_failed_pake3_is_answered_with_invalid_parameter() {
    fixture!(device, rt, _parts);
    let mut c = Controller::bare(2);
    let mut dut = bind(&mut rt, &device);
    let (mut i, p) = pbkdf(&c);
    let e = sc_first(&mut dut, &mut c, scop::PBKDF_PARAM_REQUEST, &p, at(10));
    let r = c.take();
    let mut buf = [0u8; 1024];
    let n = i
        .on_pbkdf_param_response(&r.payload, &[0x33; 32], &mut buf)
        .unwrap();
    c.send(e, scop::PAKE1, &buf[..n], at(10));
    pump(&mut dut, &mut [&mut c], at(10));
    assert_eq!(c.take().opcode, scop::PAKE2);
    c.send(e, scop::PAKE3, &garbage_pake3(), at(10));
    pump(&mut dut, &mut [&mut c], at(10));
    assert_eq!(
        refused_with(&c.take().payload),
        Some(SecureChannelCode::InvalidParameter)
    );
}

#[test]
fn a_replayed_datagram_does_not_redirect_the_session() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let path = [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)];
    subscribe_all(&mut dut, &mut a, &subscribe(&path, 0, 60), at(10));
    let e = a.request(opcode::READ_REQUEST, &read(&path, false), at(20));
    let captured = a.outbox[0].clone();
    pump(&mut dut, &mut [&mut a], at(20));
    a.take();
    a.ack(e, at(20));
    pump(&mut dut, &mut [&mut a], at(20));
    let evil = PeerAddr::new([0xFD, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xEE]);
    dut.rx(&mut captured.clone(), evil, at(30));
    while dut.tx().is_some() {}
    dut.tick(at(61_000));
    let (to, _) = dut.tx().expect("the subscription report");
    assert_eq!(to, Peer::Udp(a.addr));
    assert_ne!(to, Peer::Udp(evil));
}

#[test]
fn strangers_cannot_fill_the_exchange_table() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut noise = Controller::bare(9);
    let mut dut = bind(&mut rt, &device);
    for _ in 0..200 {
        let Ok(e) =
            noise
                .stack
                .open_unsecured(ProtocolId::SECURE_CHANNEL, at(10), 0xE0E0_1234_5678_9A09)
        else {
            break;
        };
        let (mut s, mut o) = ([0u8; 1280], [0u8; 1280]);
        let (n, _) = noise
            .stack
            .send(e, 0x7E, false, &[], at(10), 0, &mut s, &mut o)
            .unwrap();
        noise.stack.close(e);
        dut.rx(&mut o[..n], noise.addr, at(10));
    }
    let path = [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)];
    a.request(opcode::READ_REQUEST, &read(&path, false), at(20));
    pump(&mut dut, &mut [&mut a], at(20));
    assert_eq!(a.take().opcode, opcode::REPORT_DATA);
}

fn refused_with(payload: &[u8]) -> Option<SecureChannelCode> {
    StatusReport::decode(payload).unwrap().secure_channel_code()
}

/// §5.5: "the Commissionee SHALL terminate the current session establishment using the
/// INVALID_PARAMETER status code".
#[test]
fn an_abandoned_pase_handshake_is_ended_aloud() {
    fixture!(device, rt, _parts);
    let mut c = Controller::bare(2);
    let mut dut = bind(&mut rt, &device);
    let (_, p) = pbkdf(&c);
    let e = sc_first(&mut dut, &mut c, scop::PBKDF_PARAM_REQUEST, &p, at(10));
    assert_eq!(c.take().opcode, scop::PBKDF_PARAM_RESPONSE);
    c.ack(e, at(20));
    pump(&mut dut, &mut [&mut c], at(20));
    dut.tick(at(61_000));
    pump(&mut dut, &mut [&mut c], at(61_000));
    assert_eq!(
        refused_with(&c.take().payload),
        Some(SecureChannelCode::InvalidParameter)
    );
}

/// A commissioner that goes away after PASE, with no window open: its session ends, and nothing
/// is left due in the past for a driver to spin on.
#[test]
fn an_abandoned_pase_session_ends_without_a_window() {
    fixture!(device, rt, _parts);
    let mut c = Controller::bare(2);
    let mut next = Controller::bare(4);
    let mut dut = bind(&mut rt, &device);
    pase(&mut dut, &mut c, &mut [], at(10)).unwrap();
    dut.tick(at(31_000));
    assert!(dut.notices().contains(&Notice::ChannelReleased));
    assert_eq!(dut.rt().messaging().sessions().len(), 0);
    pase(&mut dut, &mut next, &mut [], at(32_000)).unwrap();
}

fn ipk_of(fabric: &Fabric, epoch: [u8; 16]) -> SymmetricKey {
    matter_kit::fabric::operational_group_key(&SymmetricKey::new(epoch), fabric.compressed).unwrap()
}

/// The `KeySetWrite` fields for one epoch key, as a client sends them: §7.19.1.8 has it leave
/// `FabricIndex` out.
fn key_set_write(id: u64, epoch: &[u8; 16], with_fabric_index: bool) -> Vec<u8> {
    fields(|w| {
        w.start_structure(Tag::Context(0)).unwrap();
        w.unsigned(Tag::Context(0), id).unwrap();
        w.unsigned(Tag::Context(1), 0).unwrap();
        w.octets(Tag::Context(2), epoch).unwrap();
        w.unsigned(Tag::Context(3), 1_000).unwrap();
        for tag in 4..8 {
            w.null(Tag::Context(tag)).unwrap();
        }
        if with_fabric_index {
            w.unsigned(Tag::Context(254), 0).unwrap();
        }
        w.end_container().unwrap();
    })
}

/// §4.14.2.6.1: the Identity Protection Key is group key set 0, so rotating that set is what
/// decides who can start CASE.
#[test]
fn a_rotated_identity_protection_key_is_the_one_case_uses() {
    use matter_kit::sc::case::CaseInitiator;
    fixture!(device, rt, parts);
    let mut c = Controller::new(2, &mut rt, None, NodeId(0));
    let mut with_new = Controller::bare_at(4, 0x0100_0000);
    let mut with_old = Controller::bare_at(5, 0x0200_0000);
    let mut dut = bind(&mut rt, &device);
    let index = commission(&mut dut, &mut c, at(10));
    let mut admin = Controller::new(3, dut.rt(), Some(index), NodeId(CASE_ADMIN_SUBJECT));
    let new = [0x99u8; 16];
    let r = call(
        &mut dut,
        &mut admin,
        group_key_management::ID,
        group_key_management::KEY_SET_WRITE,
        &key_set_write(0, &new, false),
        at(20),
    );
    assert_eq!(r, Err(Status::Success), "the rotation is accepted");
    let root = MatterCertificate::decode(RCAC).unwrap();
    for (ctl, epoch, answer) in [
        (&mut with_new, new, scop::SIGMA2),
        (&mut with_old, IPK_EPOCH, scop::STATUS_REPORT),
    ] {
        let mut keys = Store::new();
        let (h, _) = keys.generate(KeyPurpose::Operational, &[0x42; 32]).unwrap();
        let me = Fabric::new(
            FabricIndex(1),
            FabricIdentity {
                fabric_id: FABRIC_ID,
                node_id: NODE_A,
                root_public_key: root.public_key,
                admin_vendor_id: VendorId(0xFFF1),
            },
            h,
            Credentials::new(&[1], RCAC).unwrap(),
        )
        .unwrap();
        let mut m = [0u8; 1100];
        let l = CaseInitiator::new(ctl.session, None)
            .start(
                &me,
                &ipk_of(&me, epoch),
                DEVICE_NODE_ID,
                &mut keys,
                &[1; 32],
                &[2; 32],
                &mut m,
            )
            .unwrap();
        // Later than the first, which would otherwise hold the channel.
        let now = at(if epoch == new { 30 } else { 30_000 });
        dut.tick(now);
        sc_first(&mut dut, ctl, scop::SIGMA1, &m[..l], now);
        assert_eq!(ctl.take().opcode, answer);
    }
}

/// One toggle to `LIGHTS` under `key`, as `sender` sends it.
fn toggle_from(sender: u64, key: &matter_kit::group::OperationalKey) -> Vec<u8> {
    let header = matter_kit::msg::ProtocolHeader {
        initiator: true,
        acknowledged_counter: None,
        reliability: false,
        exchange_id: matter_kit::msg::ExchangeId(1),
        protocol: ProtocolId::INTERACTION_MODEL,
        opcode: opcode::INVOKE_REQUEST,
    };
    let (mut scratch, mut datagram) = ([0u8; 1280], [0u8; 1280]);
    let n = matter_kit::group::wire::Sender::new(NodeId(sender), 1, 1)
        .send(
            key,
            LIGHTS,
            &header,
            &invoke(1, on_off::ID, on_off::TOGGLE, None),
            false,
            &mut scratch,
            &mut datagram,
        )
        .unwrap();
    datagram[..n].to_vec()
}

#[test]
fn a_key_for_one_group_does_not_command_another() {
    use matter_kit::group::{GroupKeySecurityPolicy, GroupKeySet};
    use matter_kit::msg::GroupId;
    fixture!(device, rt, parts);
    let (f1, _) = group_toggle(&parts);
    let compressed = parts.fabrics.borrow().find(f1).unwrap().compressed;
    let other = GroupId(2);
    let set = |id| {
        let key = SymmetricKey::new([0x55; 16]);
        GroupKeySet::single(f1, id, GroupKeySecurityPolicy::TrustFirst, key, 1)
    };
    let mut keys = parts.group_keys.borrow_mut();
    keys.write_key_set(set(8)).unwrap();
    keys.map_group(f1, other, 8).unwrap();
    let key = keys.sending_key(f1, compressed, other, None).unwrap();
    // §11.2.5.3: a map entry "SHALL NOT accept GroupKeySetID of 0, which is reserved for the IPK".
    keys.write_key_set(set(0)).unwrap();
    assert_eq!(
        keys.map_group(f1, GroupId(9), 0),
        Err(Status::ConstraintError)
    );
    drop(keys);
    let mut dut = bind(&mut rt, &device);
    dut.rx(&mut toggle_from(0xBBBB, &key), GROUP_SENDER, at(10));
    assert!(!dut.notices().contains(&Notice::Groupcast(LIGHTS)));
}

/// §4.18.2: "at least 10 entries per supported fabric".
#[test]
fn ten_switches_can_command_one_group() {
    fixture!(device, rt, parts);
    let (f1, _) = group_toggle(&parts);
    let compressed = parts.fabrics.borrow().find(f1).unwrap().compressed;
    let key = parts
        .group_keys
        .borrow()
        .sending_key(f1, compressed, LIGHTS, None)
        .unwrap();
    let mut dut = bind(&mut rt, &device);
    for sender in 1..=10 {
        dut.rx(&mut toggle_from(sender, &key), GROUP_SENDER, at(10));
        assert!(
            dut.notices().contains(&Notice::Groupcast(LIGHTS)),
            "switch {sender}"
        );
    }
}

#[test]
fn a_fabric_scoped_field_a_client_leaves_out_is_the_accessing_fabric() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    for with_fabric_index in [false, true] {
        let r = call(
            &mut dut,
            &mut a,
            group_key_management::ID,
            group_key_management::KEY_SET_WRITE,
            &key_set_write(7, &[9; 16], with_fabric_index),
            at(20),
        );
        assert_eq!(r, Err(Status::Success));
    }
    assert!(parts.group_keys.borrow().key_set(f1, 7).is_some());
}

#[test]
fn a_certificate_out_of_date_gets_no_session_once_the_node_knows_the_time() {
    use matter_kit::sc::case::{CaseInitiator, Sigma2};
    let root = MatterCertificate::decode(RCAC).unwrap();
    let icac = MatterCertificate::decode(ICAC).unwrap();
    // A node that was never told the time does not look (§6.4.5.1), so the same handshake works.
    for (utc, admitted) in [
        (None, true),
        (Some(icac.not_after.saturating_sub(60)), true),
        (Some(icac.not_after.saturating_add(60)), false),
    ] {
        fixture!(device, rt, parts);
        let mut c = Controller::new(2, &mut rt, None, NodeId(0));
        let mut peer = Controller::bare(4);
        let mut dut = bind(&mut rt, &device);
        commission(&mut dut, &mut c, at(10));
        if let Some(utc) = utc {
            dut.rt().set_utc(utc, at(19));
        }
        let mut keys = Store::new();
        let (h, pk) = keys.generate(KeyPurpose::Operational, &[0x42; 32]).unwrap();
        let mut noc = [0u8; CERT_TLV_MAX];
        let n = issue_noc(NODE_A, pk, &mut noc);
        let me = Fabric::new(
            FabricIndex(1),
            FabricIdentity {
                fabric_id: FABRIC_ID,
                node_id: NODE_A,
                root_public_key: root.public_key,
                admin_vendor_id: VendorId(0xFFF1),
            },
            h,
            Credentials::new(&noc[..n], RCAC)
                .unwrap()
                .with_icac(ICAC)
                .unwrap(),
        )
        .unwrap();
        let mut i = CaseInitiator::new(peer.session, None);
        let mut m = [0u8; 1100];
        let l = i
            .start(
                &me,
                &ipk_of(&me, IPK_EPOCH),
                DEVICE_NODE_ID,
                &mut keys,
                &[1; 32],
                &[2; 32],
                &mut m,
            )
            .unwrap();
        let e = sc_first(&mut dut, &mut peer, scop::SIGMA1, &m[..l], at(20));
        let s2 = peer.take();
        assert_eq!(s2.opcode, scop::SIGMA2);
        let (l, _) = i
            .handle_sigma2(
                &Sigma2::decode(&s2.payload).unwrap(),
                &me,
                &root,
                &noc[..n],
                Some(ICAC),
                &mut keys,
                None,
                &mut m,
            )
            .unwrap();
        let _ = dut.notices();
        peer.send(e, scop::SIGMA3, &m[..l], at(20));
        pump(&mut dut, &mut [&mut peer], at(20));
        let established = dut.notices().iter().any(|n| {
            matches!(
                n,
                Notice::Established {
                    kind: SessionKind::Case,
                    ..
                }
            )
        });
        assert_eq!(established, admitted, "at {utc:?}");
    }
}
