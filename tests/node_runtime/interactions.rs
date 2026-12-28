//! Subscriptions, writes and access as a controller meets them on a running node.

use super::*;
use matter_kit::dm::DataVersionSource;
use matter_kit::dm::events::{NewEvent, Timestamp};
use matter_kit::im::EventPath;

fn reports_of(c: &mut Controller) -> Vec<Msg> {
    let (r, rest): (Vec<_>, Vec<_>) = c
        .inbox
        .drain(..)
        .partition(|m| m.opcode == opcode::REPORT_DATA);
    c.inbox = rest;
    r
}
fn events_in(m: &Msg) -> usize {
    ReportData::decode(&m.payload)
        .unwrap()
        .event_reports()
        .unwrap()
        .map_or(0, |e| e.count())
}
fn ev(ep: u16, cl: u32, e: u32, urgent: bool) -> EventPath {
    EventPath {
        is_urgent: Some(urgent),
        ..EventPath::event(ep, cl, e)
    }
}
fn sub_ev(paths: &[EventPath], min: u16, max: u16) -> Vec<u8> {
    let mut b = [0u8; 512];
    im::encode_subscribe_request(&mut b, [], paths.iter().copied(), min, max, true, false)
        .unwrap()
        .to_vec()
}
fn record(parts: &Parts<'_>, cluster: u32, event: u32, fabric: Option<FabricIndex>) {
    let mut b = [0u8; 64];
    let mut w = TlvWriter::new_in(&mut b, ContainerKind::Structure);
    w.start_structure(Tag::Context(7)).unwrap();
    w.end_container().unwrap();
    let d = w.finish().unwrap().to_vec();
    parts
        .events
        .borrow_mut()
        .record(&NewEvent {
            endpoint: 0,
            cluster,
            event,
            priority: EventPriority::Info,
            timestamp: Timestamp::System(5),
            fabric_index: fabric,
            data: &d,
        })
        .unwrap();
}

/// §10.2.3 for a report: each message waits for its answer, and the last one arrives.
#[test]
fn a_report_larger_than_one_message_is_completed() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let (id, primed) = subscribe_all(
        &mut dut,
        &mut a,
        &subscribe(&[AttributePath::wildcard()], 0, 60),
        at(10),
    );
    for c in [
        access_control::ID,
        0x0028,
        general_commissioning::ID,
        opcreds::ID,
    ] {
        device.versions.touch(0, c);
    }
    let expected: Vec<_> = primed
        .iter()
        .filter(|p| {
            p.endpoint == Some(0)
                && [
                    access_control::ID,
                    0x0028,
                    general_commissioning::ID,
                    opcreds::ID,
                ]
                .contains(&p.cluster.unwrap())
        })
        .collect();
    let mut got = Vec::new();
    for t in 1..30u64 {
        dut.tick(at(1000 * t));
        pump(&mut dut, &mut [&mut a], at(1000 * t));
        for m in reports_of(&mut a) {
            let (p, _, sid) = report(&m.payload);
            assert_eq!(sid, Some(id));
            got.extend(p);
            a.ok(m.exchange, at(1000 * t));
        }
        pump(&mut dut, &mut [&mut a], at(1000 * t));
    }

    assert!(got.len() >= expected.len());
}

/// A CASE Authenticated Tag grants the reports what it granted the priming.
#[test]
fn a_subscriber_with_a_tag_keeps_its_access_in_reports() {
    use matter_kit::acl::Entry;
    use matter_kit::msg::CaseAuthenticatedTag;
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    let cat = CaseAuthenticatedTag::from_node_id(NodeId(0xFFFF_FFFD_0001_0001)).unwrap();
    parts
        .acl
        .borrow_mut()
        .add(
            Entry::case(f1, Privilege::Administer)
                .with_subject(cat.to_node_id())
                .unwrap(),
        )
        .unwrap();
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    {
        let s = rt
            .messaging_mut()
            .sessions_mut()
            .find_mut(SessionId(0x1002))
            .unwrap();
        let _ = s.peer_cats.push(cat);
    }
    let mut dut = bind(&mut rt, &device);
    let path = [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)];
    let (_, primed) = subscribe_all(&mut dut, &mut a, &subscribe(&path, 0, 60), at(10));
    assert_eq!(primed.len(), 1);
    device.versions.touch(1, on_off::ID);
    dut.tick(at(2000));
    pump(&mut dut, &mut [&mut a], at(2000));
    let r = reports_of(&mut a);
    let rd = ReportData::decode(&r[0].payload).unwrap();
    let first = rd
        .attribute_reports()
        .unwrap()
        .unwrap()
        .next()
        .unwrap()
        .unwrap();

    assert!(matches!(first, im::AttributeReport::Data(_)));
}

/// §8.5.2: `KeepSubscriptions` false ends "all existing or pending subscriptions on the publisher
/// for this subscriber", whichever session they were made on.
#[test]
fn a_restarting_controller_can_always_resubscribe() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let path = [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)];
    let mut b = [0u8; 512];
    let req = im::encode_subscribe_request(&mut b, path, [], 0, 60, false, false)
        .unwrap()
        .to_vec(); // KeepSubscriptions = false
    let mut t = 10u64;
    for i in 2..5u8 {
        let mut c = Controller::new(i, &mut rt, Some(f1), NODE_A);
        let mut dut = bind(&mut rt, &device);
        subscribe_all(&mut dut, &mut c, &req, at(t));
        c.deaf = true; // the controller process restarts; the session is gone at its end
        t += 1000;
    }
    // two hours of nobody acknowledging anything
    let mut dut = bind(&mut rt, &device);
    let end = t + 7_200_000;
    while t < end {
        dut.tick(at(t));
        while dut.tx().is_some() {}
        t += 500;
    }

    let mut c = Controller::new(7, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let e = c.request(opcode::SUBSCRIBE_REQUEST, &req, at(t));
    pump(&mut dut, &mut [&mut c], at(t));
    let m = c.take();
    assert_eq!(m.exchange, e);
    assert_eq!(m.opcode, opcode::REPORT_DATA);
}

/// §8.4.3.2 step 4.c.i: what the subject may not read is discarded.
#[test]
fn a_wildcard_event_path_respects_the_access_control_list() {
    use matter_kit::acl::{Entry, Target};
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    parts
        .acl
        .borrow_mut()
        .add(
            Entry::case(f1, Privilege::View)
                .with_subject(NODE_B)
                .unwrap()
                .with_target(Target::cluster(basic_information::ID))
                .unwrap(),
        )
        .unwrap();
    record(
        &parts,
        access_control::ID,
        access_control::ACCESS_CONTROL_ENTRY_CHANGED,
        Some(f1),
    );
    let mut b = Controller::new(2, &mut rt, Some(f1), NODE_B);
    let mut dut = bind(&mut rt, &device);
    for (what, p) in [
        (
            "concrete",
            EventPath::event(
                0,
                access_control::ID,
                access_control::ACCESS_CONTROL_ENTRY_CHANGED,
            ),
        ),
        (
            "wildcard",
            EventPath {
                endpoint: None,
                cluster: None,
                event: None,
                ..EventPath::event(0, 0, 0)
            },
        ),
    ] {
        let mut buf = [0u8; 256];
        let r = im::encode_read_request(&mut buf, [], [p], true)
            .unwrap()
            .to_vec();
        let e = b.request(opcode::READ_REQUEST, &r, at(20));
        pump(&mut dut, &mut [&mut b], at(20));
        let m = b.take();
        assert_eq!(m.exchange, e);
        let rd = ReportData::decode(&m.payload).unwrap();
        let evs: Vec<_> = rd
            .event_reports()
            .unwrap()
            .map(|i| i.map(|x| format!("{:?}", x.unwrap())).collect())
            .unwrap_or_default();

        if what == "wildcard" {
            // The start-up the node recorded, in the cluster it was granted, and nothing of the one beside it.
            assert_eq!(evs.len(), 1, "{evs:?}");
            let granted = format!("cluster: Some({})", basic_information::ID);
            assert!(evs[0].contains(&granted), "{evs:?}");
        }
    }
}

/// §8.5: an event not marked urgent waits for the maximum interval, and no longer. Recorded by the
/// application, straight into the store.
#[test]
fn queued_events_are_delivered_by_the_maximum_interval() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    dut.tick(at(5)); // the node's own StartUp, which the priming report carries
    subscribe_all(
        &mut dut,
        &mut a,
        &sub_ev(&[ev(0, 0x0028, 0, false)], 0, 60),
        at(10),
    );
    record(&parts, 0x0028, 0, None);
    let mut n = 0;
    for t in 1..62u64 {
        dut.tick(at(t * 1000));
        pump(&mut dut, &mut [&mut a], at(t * 1000));
        for m in reports_of(&mut a) {
            n += events_in(&m);
            a.ok(m.exchange, at(t * 1000));
        }
        pump(&mut dut, &mut [&mut a], at(t * 1000));
    }

    assert_eq!(n, 1);
}

/// §8.5.3.4's bookmark holds for every event path of a subscription.
#[test]
fn an_event_is_sent_once_whichever_path_asked_for_it() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    dut.tick(at(5));
    record(&parts, 0x0028, 0, None);
    let mut b = [0u8; 512];
    let req = im::encode_subscribe_request(
        &mut b,
        [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)],
        [ev(0, 0x0028, 2, false), ev(0, 0x0028, 0, false)],
        0,
        60,
        true,
        false,
    )
    .unwrap()
    .to_vec();
    subscribe_all(&mut dut, &mut a, &req, at(10));
    let mut again = 0;
    for t in 1..6u64 {
        device.versions.touch(1, on_off::ID);
        dut.tick(at(t * 1000));
        pump(&mut dut, &mut [&mut a], at(t * 1000));
        for m in reports_of(&mut a) {
            again += events_in(&m);
            a.ok(m.exchange, at(t * 1000));
        }
        pump(&mut dut, &mut [&mut a], at(t * 1000));
    }

    assert_eq!(again, 0);
}

fn w_one(path: AttributePath, dv: Option<u32>, v: &[u8]) -> Vec<u8> {
    let mut b = [0u8; 512];
    im::encode_write_request(
        &mut b,
        [matter_kit::im::AttributeData {
            data_version: dv,
            path,
            data: v,
        }],
        false,
        false,
    )
    .unwrap()
    .to_vec()
}
fn val(f: impl FnOnce(&mut TlvWriter<'_>)) -> Vec<u8> {
    let mut b = [0u8; 128];
    let mut w = TlvWriter::new_in(&mut b, ContainerKind::Structure);
    f(&mut w);
    w.finish().unwrap().to_vec()
}
fn write_statuses(m: &Msg) -> Vec<(AttributePath, Status)> {
    im::WriteResponse::decode(&m.payload)
        .unwrap()
        .statuses()
        .unwrap()
        .map(|s| {
            let s = s.unwrap();
            (s.path, s.status.status)
        })
        .collect()
}

/// §8.7.3.2 step b.vi.
#[test]
fn a_stale_data_version_refuses_a_write() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let v = device.versions.version(0, 0x0028);
    a.request(
        opcode::WRITE_REQUEST,
        &w_one(
            AttributePath::attribute(0, 0x0028, 5),
            Some(v.wrapping_sub(5)),
            &val(|w| w.utf8(Tag::Context(2), "x").unwrap()),
        ),
        at(10),
    );
    pump(&mut dut, &mut [&mut a], at(10));
    let s = write_statuses(&a.take());
    assert_eq!(s[0].1, Status::DataVersionMismatch);
}

/// §8.9.2.7: only the endpoint of a write may be a wildcard.
#[test]
fn a_wildcard_endpoint_write_is_reported_and_other_wildcards_refused() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    subscribe_all(
        &mut dut,
        &mut a,
        &subscribe(&[AttributePath::attribute(0, 0x0028, 5)], 0, 3600),
        at(10),
    );
    let p = AttributePath {
        endpoint: None,
        ..AttributePath::attribute(0, 0x0028, 5)
    };
    a.request(
        opcode::WRITE_REQUEST,
        &w_one(p, None, &val(|w| w.utf8(Tag::Context(2), "x").unwrap())),
        at(20),
    );
    pump(&mut dut, &mut [&mut a], at(20));
    dut.tick(at(5000));
    pump(&mut dut, &mut [&mut a], at(5000));
    assert_eq!(reports_of(&mut a).len(), 1);
    assert_eq!(a.take().opcode, opcode::WRITE_RESPONSE);
    let p = AttributePath {
        cluster: None,
        attribute: None,
        ..AttributePath::attribute(0, 0, 0)
    };
    a.request(
        opcode::WRITE_REQUEST,
        &w_one(p, None, &val(|w| w.utf8(Tag::Context(2), "DE").unwrap())),
        at(6000),
    );
    pump(&mut dut, &mut [&mut a], at(6000));
    let m = a.take();
    assert_eq!(m.opcode, opcode::STATUS_RESPONSE);
}

/// §11.10.7.6: "InvalidAuthentication SHALL be responded" to one received on a "PASE session after
/// AddNOC".
#[test]
fn commissioning_complete_over_pase_is_refused() {
    fixture!(device, rt, parts);
    let mut p = Controller::new(2, &mut rt, None, NodeId(0));
    let mut dut = bind(&mut rt, &device);
    commission(&mut dut, &mut p, at(10));
    p.request(
        opcode::INVOKE_REQUEST,
        &invoke(
            0,
            general_commissioning::ID,
            general_commissioning::COMMISSIONING_COMPLETE,
            Some(&fields(|_| {})),
        ),
        at(20),
    );
    pump(&mut dut, &mut [&mut p], at(20));
    let r = invoke_response(&p.take().payload).unwrap();
    let code = noc_status(&r);

    assert_eq!(code, 2);
    assert!(
        parts.fail_safe.borrow().is_armed(at(20)),
        "what PASE installed is still undone if nobody completes it"
    );
}

/// §11.19.8.3: the PASE session goes, and the fail-safe it held is cleaned up after.
#[test]
fn revoke_commissioning_ends_the_pase_session() {
    use matter_kit::clusters::administrator_commissioning as ac;
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut p = Controller::new(3, &mut rt, None, NodeId(0));
    let mut dut = bind(&mut rt, &device);
    parts
        .window
        .borrow_mut()
        .install(matter_kit::commissioning::window::OpenWindow {
            status: matter_kit::commissioning::window::WindowStatus::EnhancedOpen,
            expires_at: at(300_000),
            admin_fabric: Some(f1),
            admin_vendor: None,
            discriminator: 1,
            ephemeral: None,
        });
    assert!(
        call(
            &mut dut,
            &mut p,
            general_commissioning::ID,
            general_commissioning::ARM_FAIL_SAFE,
            &arm_fail_safe(120),
            at(10)
        )
        .is_ok()
    );
    csr(&mut dut, &mut p, at(11));
    add_root(&mut dut, &mut p, at(12));
    assert!(parts.fail_safe.borrow().armed(at(13)).is_some());
    // timed revoke
    let mut b = [0u8; 64];
    let tr = im::TimedRequest::new(5000).encode(&mut b).unwrap().to_vec();
    let e = a.request(opcode::TIMED_REQUEST, &tr, at(20));
    pump(&mut dut, &mut [&mut a, &mut p], at(20));
    a.take();
    let mut b = [0u8; 256];
    let ef = fields(|_| {});
    let data = CommandData {
        fields: Some(&ef[..]),
        ..CommandData::new(CommandPath::command(0, ac::ID, ac::REVOKE_COMMISSIONING))
    };
    let rq = im::encode_invoke_request(&mut b, [data], true, false)
        .unwrap()
        .to_vec();
    a.send(e, opcode::INVOKE_REQUEST, &rq, at(21));
    pump(&mut dut, &mut [&mut a, &mut p], at(21));

    let alive = dut
        .rt()
        .messaging()
        .sessions()
        .find(SessionId(0x1003))
        .is_some();

    assert!(!alive);
    assert!(parts.fail_safe.borrow().armed(at(22)).is_none());
    assert!(dut.notices().contains(&Notice::RolledBack));
}

/// §8.2.5.3.
#[test]
fn a_malformed_action_is_answered_invalid_action() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    a.request(opcode::READ_REQUEST, &[0x15, 0x18], at(10)); // a ReadRequest without FabricFiltered
    pump(&mut dut, &mut [&mut a], at(10));
    let answer = a.take();
    assert_eq!(answer.opcode, opcode::STATUS_RESPONSE);
    assert_eq!(
        StatusResponse::decode(&answer.payload).unwrap().status,
        Status::InvalidAction
    );
}

#[test]
fn an_abandoned_pase_session_leaves_no_deadline_in_the_past() {
    fixture!(device, rt, parts);
    let mut p = Controller::bare(2);
    let mut dut = bind(&mut rt, &device);
    pase(&mut dut, &mut p, &mut [], at(10)).unwrap();
    let mut late = Vec::new();
    for t in [1_000u64, 31_000, 60_000, 600_000] {
        dut.tick(at(t));
        while dut.tx().is_some() {}
        let d = rt_deadline(&mut dut, &device);
        if d.is_some_and(|d| d <= at(t)) {
            late.push(t)
        }
    }
    assert!(late.is_empty(), "deadline in the past at {late:?}");
}

/// §8.5: the next report includes "all deltas since the last successful Report Data transaction".
#[test]
fn a_report_that_did_not_arrive_is_sent_again() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let path = [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)];
    subscribe_all(&mut dut, &mut a, &subscribe(&path, 0, 60), at(10));
    a.deaf = true;
    device.versions.touch(1, on_off::ID);
    let mut t = 1000;
    let mut gone = false;
    while !gone && t < 50_000 {
        dut.tick(at(t));
        pump(&mut dut, &mut [&mut a], at(t));
        gone = dut
            .notices()
            .iter()
            .any(|n| matches!(n, Notice::Abandoned(_)));
        t += 250;
    }
    a.deaf = false;
    let mut data = 0;
    while t < 400_000 {
        dut.tick(at(t));
        pump(&mut dut, &mut [&mut a], at(t));
        for m in reports_of(&mut a) {
            data += usize::from(!report(&m.payload).0.is_empty());
            a.ok(m.exchange, at(t));
        }
        pump(&mut dut, &mut [&mut a], at(t));
        t += 500;
    }

    assert!(data > 0);
}

#[test]
fn a_change_while_priming_is_not_lost() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let path = [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)];
    let e = a.request(opcode::SUBSCRIBE_REQUEST, &subscribe(&path, 0, 60), at(10));
    pump(&mut dut, &mut [&mut a], at(10));
    assert_eq!(a.take().opcode, opcode::REPORT_DATA);
    device.versions.touch(1, on_off::ID);
    dut.tick(at(15)); // switched on at the wall, after the priming report was built
    a.ok(e, at(20));
    pump(&mut dut, &mut [&mut a], at(20));
    assert_eq!(a.take().opcode, opcode::SUBSCRIBE_RESPONSE);
    let mut data = 0;
    for t in 1..300u64 {
        dut.tick(at(t * 1000));
        pump(&mut dut, &mut [&mut a], at(t * 1000));
        for m in reports_of(&mut a) {
            data += report(&m.payload).0.len();
            a.ok(m.exchange, at(t * 1000));
        }
        pump(&mut dut, &mut [&mut a], at(t * 1000));
    }
    assert!(data > 0);
}

/// A socket that fails on one kind of datagram, as one with too small a buffer does.
struct Truncating<'n>(SimNode<'n>);
impl Udp for Truncating<'_> {
    async fn recv_from(&self, buf: &mut [u8]) -> matter_kit::Result<(usize, PeerAddr)> {
        let r = self.0.recv_from(buf).await?;
        if r.0 > 100 && buf[0] == 0xEE {
            return Err(matter_kit::Error::new(
                matter_kit::ErrorCode::BufferTooSmall,
            ));
        }
        Ok(r)
    }
    async fn send_to(&self, buf: &[u8], to: PeerAddr) -> matter_kit::Result<()> {
        self.0.send_to(buf, to).await
    }
}
#[test]
fn a_receive_error_does_not_stop_the_node() {
    fixture!(device, rt, parts);
    let net = SimNet::new(1);
    let matter = net.node(1);
    let addr = matter.addr();
    let matter = Truncating(matter);
    let mdns = net.node(9);
    let evil = net.node(8);
    let honest = net.node(4);
    let (answered, failed) = (Cell::new(false), Cell::new(false));
    let mut adv = Advertiser::<5, 6>::new(IDENTITY, &net).unwrap();
    block_on(&net, async {
        let l = rt.run(
            &device,
            &matter,
            Mdns {
                socket: &mdns,
                group: mdns.addr(),
                interface: 0,
            },
            &mut adv,
            &net,
            |notice| {
                if matches!(notice, Notice::Socket(_)) {
                    failed.set(true);
                }
            },
        );
        race(l, async {
            net.sleep(Duration::from_millis(10)).await;
            let _ = evil.send_to(&[0xEE; 200], addr).await;
            net.sleep(Duration::from_secs(5)).await;
            // Whoever comes next is answered as if nothing had happened.
            let mut later = Controller::bare(4);
            let request = later
                .stack
                .open_unsecured(ProtocolId::SECURE_CHANNEL, at(5_000), 0xE0E0_1234_5678_9A04)
                .unwrap();
            let mut pase =
                matter_kit::sc::PaseInitiator::new(20_202_021, later.session, None, None);
            let mut body = [0u8; 256];
            let n = pase.start(&[0x11; 32], &mut body).unwrap();
            let opcode = matter_kit::sc::opcode::PBKDF_PARAM_REQUEST;
            later.send(request, opcode, &body[..n], at(5_000));
            let datagram = later.outbox.pop().unwrap();
            honest.send_to(&datagram, addr).await.unwrap();
            let mut answer = [0u8; 1280];
            let (n, from) = honest.recv_from(&mut answer).await.unwrap();
            assert!(n > 0);
            assert_eq!(from, addr);
            answered.set(true);
        })
        .await;
    });
    assert!(answered.get(), "the node went deaf");
    assert!(failed.get(), "the socket never failed");
}

#[test]
fn every_write_in_a_request_is_answered() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let vals: Vec<Vec<u8>> = (1..=30u64)
        .map(|i| val(|w| w.unsigned(Tag::Context(2), i).unwrap()))
        .collect();
    let mut b = [0u8; 1200];
    let rq = im::encode_write_request(
        &mut b,
        vals.iter().map(|v| matter_kit::im::AttributeData {
            data_version: None,
            path: AttributePath::attribute(0, general_commissioning::ID, 0),
            data: v,
        }),
        false,
        false,
    )
    .unwrap()
    .to_vec();
    a.request(opcode::WRITE_REQUEST, &rq, at(10));
    pump(&mut dut, &mut [&mut a], at(10));
    let s = write_statuses(&a.take());

    assert_eq!(s.len(), 30);
}

#[test]
fn a_change_from_another_task_wakes_the_running_node() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let net = SimNet::new(1);
    let matter = net.node(1);
    let mdns = net.node(9);
    let mut a = SimController {
        c: Controller::new(2, &mut rt, Some(f1), NODE_A),
        socket: net.node(2),
        device: matter.addr(),
        sent: Vec::new(),
    };
    let mut adv = Advertiser::<5, 6>::new(IDENTITY, &net).unwrap();
    let path = [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)];
    let versions = device.versions;
    let took = block_on(&net, async {
        let l = rt.run(
            &device,
            &matter,
            Mdns {
                socket: &mdns,
                group: mdns.addr(),
                interface: 0,
            },
            &mut adv,
            &net,
            |_| {},
        );
        race(l, async {
            let now = net.now();
            let e = a.c.open(now);
            a.send(e, opcode::SUBSCRIBE_REQUEST, &subscribe(&path, 0, 600), now);
            loop {
                let m = a.next(&net, e).await;
                if m.opcode == opcode::SUBSCRIBE_RESPONSE {
                    a.c.ack(e, net.now());
                    a.flush().await;
                    break;
                }
                let mut b = [0u8; 16];
                let ok = StatusResponse::new(Status::Success)
                    .encode(&mut b)
                    .unwrap()
                    .to_vec();
                a.send(e, opcode::STATUS_RESPONSE, &ok, net.now());
            }
            net.sleep(Duration::from_secs(5)).await;
            versions.touch(1, on_off::ID);
            let t0 = net.now();
            loop {
                let mut b = [0u8; 1280];
                if let Ok((n, _)) = a.socket.recv_from(&mut b).await {
                    a.c.deliver(&b[..n], net.now());
                }
                if let Some(m) = a.c.inbox.pop()
                    && m.opcode == opcode::REPORT_DATA
                {
                    break;
                }
            }
            net.now().saturating_duration_since(t0)
        })
        .await
    });

    assert!(took < Duration::from_secs(2));
}

/// §8.2.1.6.
#[test]
fn a_groupcast_reaches_only_member_endpoints() {
    use matter_kit::group::wire::Sender;
    use matter_kit::msg::{ExchangeId, ProtocolHeader};
    fixture!(device, rt, parts);
    let (f1, _) = group_toggle(&parts); // key + ACL entry; NO endpoint is a member of the group
    let compressed = parts.fabrics.borrow().find(f1).unwrap().compressed;
    let key = parts
        .group_keys
        .borrow()
        .sending_key(f1, compressed, LIGHTS, None)
        .unwrap();
    let mut b = [0u8; 128];
    let cmd = CommandData::new(CommandPath {
        endpoint: None,
        ..CommandPath::command(0, on_off::ID, on_off::TOGGLE)
    });
    let body = im::encode_invoke_request(&mut b, [cmd], false, true)
        .unwrap()
        .to_vec();
    let header = ProtocolHeader {
        initiator: true,
        acknowledged_counter: None,
        reliability: false,
        exchange_id: ExchangeId(0x1234),
        protocol: ProtocolId::INTERACTION_MODEL,
        opcode: opcode::INVOKE_REQUEST,
    };
    let (mut s, mut d) = ([0u8; 1280], [0u8; 1280]);
    let n = Sender::new(NodeId(0xAAAA), 1, 1)
        .send(&key, LIGHTS, &header, &body, false, &mut s, &mut d)
        .unwrap();
    let mut dut = bind(&mut rt, &device);
    dut.rx(&mut d[..n], GROUP_SENDER, at(10));

    assert!(!parts.lamp.on.get());
}

/// §8.5: on "a status code that is not SUCCESS, the publisher SHALL terminate the Subscribe
/// interaction".
#[test]
fn a_refused_report_ends_the_subscription() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    admin(&parts, f1, NODE_A);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let path = [AttributePath::attribute(1, on_off::ID, on_off::ON_OFF)];
    subscribe_all(&mut dut, &mut a, &subscribe(&path, 0, 60), at(10));
    device.versions.touch(1, on_off::ID);
    dut.tick(at(1000));
    pump(&mut dut, &mut [&mut a], at(1000));
    let m = reports_of(&mut a).remove(0);
    let mut b = [0u8; 16];
    let no = StatusResponse::new(Status::InvalidSubscription)
        .encode(&mut b)
        .unwrap()
        .to_vec();
    a.send(m.exchange, opcode::STATUS_RESPONSE, &no, at(1001));
    pump(&mut dut, &mut [&mut a], at(1001));
    assert_eq!(dut.rt().subscriptions().len(), 0);
    let e = a.request(
        opcode::SUBSCRIBE_REQUEST,
        &subscribe(&path, 0, 60),
        at(2000),
    );
    pump(&mut dut, &mut [&mut a], at(2000));
    a.take();
    a.send(e, opcode::STATUS_RESPONSE, &no, at(2001));
    pump(&mut dut, &mut [&mut a], at(2001));

    assert_eq!(dut.rt().subscriptions().len(), 0);
}

#[test]
fn an_abandoned_pase_session_does_not_make_the_loop_spin() {
    fixture!(device, rt, parts);
    let mut p = Controller::bare(2);
    {
        let mut dut = bind(&mut rt, &device);
        pase(&mut dut, &mut p, &mut [], at(10)).unwrap();
        while dut.tx().is_some() {}
    }
    let net = SimNet::new(1);
    let matter = net.node(1);
    let mdns = net.node(9);
    let mut adv = Advertiser::<5, 6>::new(IDENTITY, &net).unwrap();
    let polls = core::cell::Cell::new(0u64);
    block_on(&net, async {
        let l = rt.run(
            &device,
            &matter,
            Mdns {
                socket: &mdns,
                group: mdns.addr(),
                interface: 0,
            },
            &mut adv,
            &net,
            |_| {},
        );
        let mut l = core::pin::pin!(l);
        let end = core::pin::pin!(net.sleep(Duration::from_secs(40)));
        let mut end = end;
        core::future::poll_fn(|cx| {
            polls.set(polls.get() + 1);
            assert!(polls.get() < 200_000, "the loop is spinning");
            let _ = l.as_mut().poll(cx);
            end.as_mut().poll(cx)
        })
        .await;
    });
}

fn acl_entries(m: &Msg) -> Vec<(u8, bool)> {
    let mut out = Vec::new();
    let report = ReportData::decode(&m.payload).unwrap();
    for r in report.attribute_reports().unwrap().unwrap() {
        let im::AttributeReport::Data(d) = r.unwrap() else {
            panic!("a status");
        };
        let mut reader = TlvReader::new_in(d.data, ContainerKind::Structure);
        let mut fabric = None;
        let mut sensitive = false;
        while let Some(e) = reader.next_element().unwrap() {
            match (e.tag, &e.value) {
                (Tag::Context(254), _) => fabric = Some(e.unsigned().unwrap()),
                (Tag::Context(1), _) => sensitive = true,
                _ => {}
            }
            if e.value == matter_kit::tlv::Value::EndOfContainer
                && let Some(fabric) = fabric.take()
            {
                out.push((u8::try_from(fabric).unwrap(), sensitive));
                sensitive = false;
            }
        }
    }
    out
}

/// §8.5.3: a subscription's reports are filtered as it asked. §8.4.3.3: unfiltered, another
/// fabric's entries are there with nothing fabric-sensitive in them, which leaves the index.
#[test]
fn another_fabrics_access_control_entries_are_not_disclosed() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    let f2 = synthetic_fabric(&parts, 2);
    admin(&parts, f1, NODE_A);
    admin(&parts, f2, NODE_B);
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);
    let path = [AttributePath::attribute(
        0,
        access_control::ID,
        access_control::ACL,
    )];
    let own = vec![(f1.0, true)];
    let all = vec![(f1.0, true), (f2.0, false)];
    for (filtered, expected) in [(true, &own), (false, &all)] {
        let e = a.request(opcode::READ_REQUEST, &read(&path, filtered), at(5));
        pump(&mut dut, &mut [&mut a], at(5));
        assert_eq!(
            &acl_entries(&a.take()),
            expected,
            "read, filtered: {filtered}"
        );
        a.ack(e, at(5));
        let mut b = [0u8; 512];
        let request = im::encode_subscribe_request(&mut b, path, [], 0, 60, true, filtered)
            .unwrap()
            .to_vec();
        let e = a.request(opcode::SUBSCRIBE_REQUEST, &request, at(10));
        pump(&mut dut, &mut [&mut a], at(10));
        assert_eq!(
            &acl_entries(&a.take()),
            expected,
            "priming, filtered: {filtered}"
        );
        a.ok(e, at(10));
        pump(&mut dut, &mut [&mut a], at(10));
        a.take();
        a.ack(e, at(10));
        pump(&mut dut, &mut [&mut a], at(10));
    }
}

/// §10.2.3: the rest of a chunked read is made from the request, so one too large to keep ends the
/// read. Going on from part of it would report paths as if they were all that was asked for.
#[test]
fn a_chunked_read_whose_request_cannot_be_kept_ends_with_an_error() {
    fixture!(device, rt, parts);
    let f1 = synthetic_fabric(&parts, 1);
    parts
        .acl
        .borrow_mut()
        .add_admin_for_fabric(f1, NODE_A)
        .unwrap();
    let mut a = Controller::new(2, &mut rt, Some(f1), NODE_A);
    let mut dut = bind(&mut rt, &device);

    // More than an IPv6 datagram holds; only a stream transport delivers it.
    let everything = [AttributePath::default(); 1_000];
    let mut buf = [0u8; 8192];
    let request = im::encode_read_request(&mut buf, everything.iter().copied(), [], true).unwrap();
    assert!(request.len() > 1280);
    let exchange = a.open(at(10));
    let (mut scratch, mut out) = ([0u8; 8192], [0u8; 8192]);
    let (n, _) = a
        .stack
        .send(
            exchange,
            opcode::READ_REQUEST,
            true,
            request,
            at(10),
            0,
            &mut scratch,
            &mut out,
        )
        .unwrap();
    dut.rx(&mut out[..n], a.addr, at(10));
    pump(&mut dut, &mut [&mut a], at(10));
    let answer = a.take();
    assert_eq!(answer.opcode, opcode::STATUS_RESPONSE);
    assert_eq!(
        StatusResponse::decode(&answer.payload).unwrap().status,
        Status::ResourceExhausted
    );
    assert!(a.inbox.is_empty());
}
