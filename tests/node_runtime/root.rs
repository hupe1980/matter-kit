//! `Root` and `Tables`: a device made the way an application makes one, and what its clusters do
//! when nobody asks.

use super::*;
use matter_kit::attestation::factory::{DevelopmentAttestation, TEST_PRODUCT_ID};
use matter_kit::clusters::Cluster;
use matter_kit::clusters::electrical_measurement::{
    ElectricalPowerMeasurement, PowerMeterHooks, power,
};
use matter_kit::clusters::general_diagnostics::{self, Unknown};
use matter_kit::dm::{ClusterDescriptor, CommandDescriptor, Resolved, ResolvedCommand};
use matter_kit::im::{CommandId, EventPath, InteractionContext, StatusIb};
use matter_kit::node::{Passcode, Root, Tables};

/// A meter whose reading a test sets.
#[derive(Debug, Default)]
struct Meter(core::cell::Cell<i64>);

impl PowerMeterHooks for Meter {
    fn accuracy(&self) -> &[power::MeasurementAccuracyStruct<'_>] {
        &[]
    }
    fn active_power(&self) -> Option<i64> {
        Some(self.0.get())
    }
}

/// A cluster with one command, which takes as many tries as the test says.
#[derive(Debug, Default)]
struct Slow {
    tries: core::cell::Cell<u32>,
    asked: core::cell::Cell<u32>,
}

const SLOW: u32 = 0xFFF1_FC01;

const fn slow_cluster() -> ClusterDescriptor<'static> {
    ClusterDescriptor {
        id: SLOW,
        revision: 1,
        feature_map: 0,
        attributes: &[],
        accepted_commands: const { &[CommandDescriptor::new(0)] },
        generated_commands: &[],
        events: &[],
    }
}

impl ClusterHandler for Slow {
    fn read(
        &self,
        _: &Resolved<'_>,
        _: &InteractionContext<'_>,
        _: &mut TlvWriter<'_>,
        _: Tag,
    ) -> Result<(), Status> {
        Err(Status::UnsupportedAttribute)
    }
    fn invoke(
        &self,
        _: &ResolvedCommand<'_>,
        _: Option<&[u8]>,
        ctx: &InteractionContext<'_>,
        _: &mut TlvWriter<'_>,
        _: Tag,
    ) -> Result<Option<CommandId>, StatusIb> {
        self.asked.set(self.asked.get() + 1);
        if self.asked.get() < self.tries.get() {
            return Err(ctx.defer().into());
        }
        Ok(None)
    }
}

impl Cluster for Slow {
    const ID: u32 = SLOW;
}

/// A lighting On/Off on endpoint 1 and a meter on each of endpoints 1 and 2, over [`Root`]:
/// `rooted!(dut, a, tables, lamp, meters, slow)` with an administrator `a` on fabric 1.
macro_rules! rooted {
    ($dut:ident, $a:ident, $tables:ident, $lamp:ident, $meters:ident, $slow:ident) => {
        let $tables =
            Tables::<_, _>::new(SoftKeyStore::<8>::new(), SimRng::new(7)).expect("tables");
        let attestation = DevelopmentAttestation::generate(
            &mut *$tables.keys.borrow_mut(),
            &SimRng::new(8),
            TEST_PRODUCT_ID,
            700_000_000,
        )
        .expect("attestation");
        let passcode = Passcode::new(20_202_021, 1000, &SimRng::new(9)).expect("passcode");
        let root = Root::new(
            &$tables,
            &PRODUCT,
            attestation.device(),
            &passcode,
            &Unknown,
        )
        .expect("root");
        let $lamp = Lamp::default();
        let on_off = OnOff::new(&$lamp, on_off::feature::LIGHTING, None);
        let $meters = [Meter::default(), Meter::default()];
        let clusters = [
            ElectricalPowerMeasurement::new(&$meters[0]),
            ElectricalPowerMeasurement::new(&$meters[1]),
        ];
        let on_off_set =
            OnOff::<Lamp>::conforming(on_off::feature::LIGHTING, &Optional::NONE).unwrap();
        let power_set = ElectricalPowerMeasurement::<Meter>::conforming(
            power::feature::ALTERNATING_CURRENT,
            &Optional::NONE,
        )
        .unwrap();
        let root_clusters = root.clusters(&[]).expect("root clusters");
        let one = [
            on_off_set.descriptor(),
            descriptor::cluster(),
            power_set.descriptor(),
        ];
        let two = [
            descriptor::cluster(),
            power_set.descriptor(),
            slow_cluster(),
        ];
        let $slow = Slow::default();
        let endpoints = [
            Endpoint::new(0, &root_clusters).with_device_types(ROOT),
            Endpoint::new(1, &one).with_device_types(LIGHT),
            Endpoint::new(2, &two),
        ];
        let node = Node::new(&endpoints);
        let handler = Endpoints((
            At::new(0, root.serving(node, ())),
            At::new(1, (&on_off, Descriptor::new(node, 1), &clusters[0])),
            At::new(2, (Descriptor::new(node, 2), &clusters[1], &$slow)),
        ));
        let device = root.device(node, &handler).expect("a device");
        let mut rt = Rt::new(&SimRng::new(10)).expect("runtime");
        $tables
            .acl
            .borrow_mut()
            .add_admin_for_fabric(FabricIndex(1), NODE_A)
            .expect("admin");
        let mut $a = Controller::new(2, &mut rt, Some(FabricIndex(1)), NODE_A);
        let mut $dut = bind(&mut rt, &device);
        let _ = (&mut $a, &$lamp, &$meters, &$slow); // not every test looks at every part
    };
}

/// The attribute data under `path` in a report.
fn values(m: &Msg) -> Vec<(AttributePath, Vec<u8>)> {
    let report = ReportData::decode(&m.payload).unwrap();
    let Some(reports) = report.attribute_reports().unwrap() else {
        return Vec::new();
    };
    reports
        .filter_map(|r| match r.unwrap() {
            im::AttributeReport::Data(d) => Some((d.path, d.data.to_vec())),
            im::AttributeReport::Status(_) => None,
        })
        .collect()
}

/// Everything the device reports to `a` at `now`, answered.
fn reports_at(dut: &mut impl Drive, a: &mut Controller, now: Instant) -> Vec<Msg> {
    dut.tick(now);
    pump(dut, &mut [a], now);
    let got: Vec<Msg> = core::mem::take(&mut a.inbox);
    for m in &got {
        assert_eq!(m.opcode, opcode::REPORT_DATA);
        a.ok(m.exchange, now);
    }
    pump(dut, &mut [a], now);
    got
}

fn path(endpoint: u16, cluster: u32, attribute: u32) -> AttributePath {
    AttributePath::attribute(endpoint, cluster, attribute)
}

/// Every attribute a root lists can be read: what `AttributeList` promises, the handlers serve.
#[test]
fn every_attribute_the_root_lists_can_be_read() {
    rooted!(dut, a, tables, lamp, meters, slow);
    let mut listed = 0;
    for endpoint in dut.device.node.endpoints {
        for cluster in endpoint.clusters {
            for attribute in cluster.attributes {
                listed += 1;
                let e = a.request(
                    opcode::READ_REQUEST,
                    &read(&[path(endpoint.id, cluster.id, attribute.id)], true),
                    at(10),
                );
                pump(&mut dut, &mut [&mut a], at(10));
                let msg = a.take();
                assert!(
                    msg.opcode == opcode::REPORT_DATA && !values(&msg).is_empty(),
                    "{}/{:#06x}/{:#06x} is listed and not served",
                    endpoint.id,
                    cluster.id,
                    attribute.id
                );
                a.ack(e, at(10));
                pump(&mut dut, &mut [&mut a], at(10));
                a.stack.close(e);
            }
        }
    }
    assert!(listed > 60, "only {listed} attributes");
}

/// Core §11.1.6.1 and §11.12.8.4: a node says that it started, and why, once.
#[test]
fn a_node_records_its_start_once() {
    rooted!(dut, a, tables, lamp, meters, slow);
    for t in [1, 1000, 5000] {
        dut.tick(at(t));
    }
    let mut seen = Vec::new();
    let events = tables.events.borrow();
    matter_kit::dm::events::EventSource::each_since(&*events, 0, &mut |r| {
        seen.push((r.cluster, r.event));
    });
    seen.sort_unstable();
    assert_eq!(seen, [(0x0028, 0), (general_diagnostics::ID, 3)]);
}

/// A root whose clusters the product repeats, or a node with more clusters than versions, is a
/// mistake of the program and is refused at the start.
#[test]
fn a_repeated_root_cluster_is_refused() {
    let tables = Tables::<_, _>::new(SoftKeyStore::<8>::new(), SimRng::new(7)).unwrap();
    let passcode = Passcode::new(20_202_021, 1000, &SimRng::new(9)).unwrap();
    let attestation = DevelopmentAttestation::generate(
        &mut *tables.keys.borrow_mut(),
        &SimRng::new(8),
        TEST_PRODUCT_ID,
        700_000_000,
    )
    .unwrap();
    let root = Root::new(&tables, &PRODUCT, attestation.device(), &passcode, &Unknown).unwrap();
    assert!(root.clusters(&[]).is_ok());
    assert!(root.clusters(&[access_control::cluster()]).is_err());

    let small =
        Tables::<_, _, DefaultConfig, 5, 4>::new(SoftKeyStore::<8>::new(), SimRng::new(7)).unwrap();
    let root = Root::new(&small, &PRODUCT, attestation.device(), &passcode, &Unknown).unwrap();
    let clusters = root.clusters(&[]).unwrap();
    let endpoints = [Endpoint::new(0, &clusters).with_device_types(ROOT)];
    let node = Node::new(&endpoints);
    let handler = Endpoints((At::new(0, root.serving(node, ())),));
    assert!(
        root.device(node, &handler).is_err(),
        "eight clusters, four versions"
    );
}

/// Core §11.12.5.7: the runtime counts what it does, and the accessing fabric sees its share.
#[test]
fn the_device_load_counts_subscriptions_and_messages() {
    rooted!(dut, a, tables, lamp, meters, slow);
    tables
        .acl
        .borrow_mut()
        .add_admin_for_fabric(FabricIndex(2), NODE_B)
        .unwrap();
    let mut b = Controller::new(3, dut.rt(), Some(FabricIndex(2)), NODE_B);
    let load = |dut: &mut Dut<'_, '_, _>, c: &mut Controller| {
        let e = c.request(
            opcode::READ_REQUEST,
            &read(
                &[path(
                    0,
                    general_diagnostics::ID,
                    general_diagnostics::DEVICE_LOAD_STATUS,
                )],
                true,
            ),
            at(20),
        );
        pump(dut, &mut [&mut *c], at(20));
        let msg = c.take();
        c.ack(e, at(20));
        pump(dut, &mut [&mut *c], at(20));
        c.stack.close(e);
        let data = values(&msg).remove(0).1;
        let mut r = TlvReader::new_in(&data, ContainerKind::Structure);
        r.next_element().unwrap().unwrap();
        [(); 5].map(|()| r.next_element().unwrap().unwrap().unsigned().unwrap())
    };
    // The read itself is the first message received, and its answer is not sent yet.
    assert_eq!(load(&mut dut, &mut a), [0, 0, 0, 0, 1]);

    let on_off = [path(1, on_off::ID, on_off::ON_OFF)];
    subscribe_all(&mut dut, &mut a, &subscribe(&on_off, 0, 60), at(20));
    subscribe_all(&mut dut, &mut b, &subscribe(&on_off, 0, 60), at(20));
    // Each subscription is a request and a status in, a report and a response out.
    assert_eq!(load(&mut dut, &mut a), [2, 1, 2, 5, 6]);
    assert_eq!(load(&mut dut, &mut b), [2, 1, 2, 6, 7]);
}

/// App §1.5.7.6: `OnWithTimedOff` ends by itself. Nothing arrives at the node in between, so it
/// is the node's own deadline that has to bring it round.
#[test]
fn a_timed_light_goes_off_with_no_traffic_and_says_so() {
    rooted!(dut, a, tables, lamp, meters, slow);
    let on_off = path(1, on_off::ID, on_off::ON_OFF);
    subscribe_all(&mut dut, &mut a, &subscribe(&[on_off], 0, 600), at(10));

    let timed = fields(|w| {
        w.unsigned(Tag::Context(0), 0).unwrap();
        w.unsigned(Tag::Context(1), 20).unwrap(); // OnTime, tenths of a second
        w.unsigned(Tag::Context(2), 0).unwrap();
    });
    let e = a.request(
        opcode::INVOKE_REQUEST,
        &invoke(1, on_off::ID, on_off::ON_WITH_TIMED_OFF, Some(&timed)),
        at(20),
    );
    pump(&mut dut, &mut [&mut a], at(20));
    a.ack(e, at(20));
    for m in core::mem::take(&mut a.inbox) {
        if m.opcode == opcode::REPORT_DATA {
            a.ok(m.exchange, at(20));
        }
    }
    pump(&mut dut, &mut [&mut a], at(20));
    a.stack.close(e);
    assert!(lamp.on.get());

    // The loop sleeps until the deadline the runtime names, and does nothing in between.
    let mut now = at(20);
    let mut off = None;
    for _ in 0..200 {
        let next = dut.rt.next_deadline(dut.device).expect("a deadline");
        now = Instant::from_micros(next.as_micros().max(now.as_micros() + 1));
        for m in reports_at(&mut dut, &mut a, now) {
            for (p, _) in values(&m) {
                assert_eq!(p, on_off);
                off = Some(now);
            }
        }
        if off.is_some() {
            break;
        }
    }
    assert!(!lamp.on.get());
    let off = off.expect("a report that the light went off").as_millis();
    assert!((2000..2400).contains(&off), "at {off} ms");
}

/// Core §7.10.3 and App §2.13.6.5: a reading that comes from the product's hooks is noticed when
/// it moves, on the endpoint where it moved, and an unchanged one is not reported.
#[test]
fn a_reading_that_moves_is_reported_and_one_that_does_not_is_not() {
    rooted!(dut, a, tables, lamp, meters, slow);
    let of = |endpoint| path(endpoint, power::ID, power::ACTIVE_POWER);
    subscribe_all(
        &mut dut,
        &mut a,
        &subscribe(&[of(1), of(2)], 0, 600),
        at(10),
    );

    let mut run = |from: u64, to: u64, a: &mut Controller| {
        let mut seen = Vec::new();
        for t in (from..to).step_by(500) {
            for m in reports_at(&mut dut, a, at(t)) {
                seen.extend(values(&m).into_iter().map(|(p, _)| (t, p.endpoint)));
            }
        }
        seen
    };
    assert_eq!(run(1000, 15_000, &mut a), [], "nothing moved");

    meters[1].0.set(5_000);
    let seen = run(15_000, 20_000, &mut a);
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].1, Some(2));

    // Readings that move all the time are reported "at most once per second".
    let mut seen = Vec::new();
    for t in (20_000..30_000).step_by(100) {
        meters[1].0.set(i64::try_from(t).unwrap());
        for m in reports_at(&mut dut, &mut a, at(t)) {
            seen.push((t, values(&m).len()));
        }
    }
    assert!((9..=11).contains(&seen.len()), "{seen:?}");
}

/// A battery device compares its readings as seldom as it likes; a command still brings its own
/// effect along.
#[test]
fn a_longer_sampling_interval_is_kept() {
    rooted!(dut, a, tables, lamp, meters, slow);
    let slower = Rt::new(&SimRng::new(10))
        .expect("runtime")
        .with_sampling(Duration::from_secs(30));
    *dut.rt = slower;
    a = Controller::new(2, dut.rt, Some(FabricIndex(1)), NODE_A);
    let of = path(2, power::ID, power::ACTIVE_POWER);
    subscribe_all(&mut dut, &mut a, &subscribe(&[of], 0, 600), at(10));
    let mut told = Vec::new();
    for t in (1_000..65_000).step_by(1_000) {
        meters[1].0.set(i64::try_from(t).unwrap());
        if !reports_at(&mut dut, &mut a, at(t)).is_empty() {
            told.push(t);
        }
    }
    assert!((1..=3).contains(&told.len()), "{told:?}");
    assert!(told.windows(2).all(|w| w[1] - w[0] >= 30_000), "{told:?}");
}

/// The `Q` rule most attributes share: "at most once every 10 seconds on changes". A change held
/// back is not forgotten, and one that is not `Q` does not wait.
#[test]
fn a_quiet_reading_waits_ten_seconds_and_a_prompt_one_does_not() {
    use matter_kit::dm::Reading;

    let versions = DataVersions::<4>::new(1);
    let seen = |prompt, quiet, ms| {
        versions.observe(
            1,
            2,
            Reading { prompt, quiet },
            Duration::from_secs(10),
            at(ms),
        );
        !versions.drain_changes().is_empty()
    };
    assert!(!seen(0, 0, 0), "the first reading is the baseline");
    assert!(!seen(0, 1, 9_999), "held back");
    assert!(seen(0, 1, 10_000), "and then told");
    assert!(!seen(0, 1, 30_000), "nothing moved");
    assert!(seen(0, 2, 30_001), "the last report is long ago");
    assert!(seen(1, 2, 30_002), "not a quiet one");
}

/// A cluster's event reaches a subscriber that marked it urgent without waiting for the maximum
/// interval.
#[test]
fn an_urgent_event_goes_out_at_once() {
    rooted!(dut, a, tables, lamp, meters, slow);
    dut.tick(at(1));
    let mut b = [0u8; 512];
    let acl_changed = EventPath {
        is_urgent: Some(true),
        ..EventPath::event(0, access_control::ID, 0)
    };
    let request = im::encode_subscribe_request(&mut b, [], [acl_changed], 0, 600, true, false)
        .unwrap()
        .to_vec();
    subscribe_all(&mut dut, &mut a, &request, at(10));
    assert!(reports_at(&mut dut, &mut a, at(1000)).is_empty());
    let mut data = [0u8; 16];
    let mut w = TlvWriter::new_in(&mut data, ContainerKind::Structure);
    w.start_structure(Tag::Context(7)).unwrap();
    w.end_container().unwrap();
    let data = w.finish().unwrap();
    tables
        .events
        .borrow_mut()
        .record(&matter_kit::dm::events::NewEvent {
            endpoint: 0,
            cluster: access_control::ID,
            event: 0,
            priority: EventPriority::Info,
            timestamp: matter_kit::dm::events::Timestamp::System(1500),
            fabric_index: Some(FabricIndex(1)),
            data,
        })
        .unwrap();
    let reports = reports_at(&mut dut, &mut a, at(1500));
    assert_eq!(reports.len(), 1);
    let mut answer = im::ReportAssembler::<512>::new();
    let report = ReportData::decode(&reports[0].payload).unwrap();
    assert!(answer.push(&report).unwrap());
    assert_eq!(answer.attributes().count(), 0);
    assert!(matches!(
        answer.events().next(),
        Some(Ok(im::EventReport::Data(_)))
    ));
}

/// A command that takes a while is acknowledged and answered when it is done, and the node serves
/// others in the meantime.
#[test]
fn a_slow_command_is_answered_when_it_is_done() {
    rooted!(dut, a, tables, lamp, meters, slow);
    tables
        .acl
        .borrow_mut()
        .add_admin_for_fabric(FabricIndex(2), NODE_B)
        .unwrap();
    let mut b = Controller::new(3, dut.rt(), Some(FabricIndex(2)), NODE_B);
    slow.tries.set(4);
    let command = invoke(2, SLOW, 0, None);
    let e = a.request(opcode::INVOKE_REQUEST, &command, at(10));
    pump(&mut dut, &mut [&mut a], at(10));
    assert!(a.inbox.is_empty(), "no answer yet");
    assert!(dut.rt.next_deadline(dut.device).unwrap() <= at(110));
    toggle(&mut dut, &mut b, at(20));
    assert!(lamp.on.get());

    let mut answered = None;
    for t in (30..1000).step_by(10) {
        dut.tick(at(t));
        pump(&mut dut, &mut [&mut a], at(t));
        if !a.inbox.is_empty() {
            answered = Some(t);
            break;
        }
    }
    let msg = a.take();
    assert_eq!(msg.exchange, e);
    assert_eq!(invoke_response(&msg.payload), Err(Status::Success));
    assert!((300..400).contains(&answered.unwrap()), "{answered:?}");
    assert_eq!(slow.asked.get(), 4);

    // Two in one request would run the first one again, so there it is Busy.
    slow.tries.set(100);
    slow.asked.set(0);
    let mut buf = [0u8; 256];
    let one = |reference| CommandData {
        command_ref: Some(reference),
        ..CommandData::new(CommandPath::command(2, SLOW, 0))
    };
    let two = im::encode_invoke_request(&mut buf, [one(1), one(2)], false, false).unwrap();
    a.request(opcode::INVOKE_REQUEST, two, at(2000));
    pump(&mut dut, &mut [&mut a], at(2000));
    assert!(!a.inbox.is_empty(), "answered at once");
}

/// Core §11.18.6.8 makes `ICACValue` optional. Home Assistant's Matter server sends it empty when
/// its root signs node certificates directly, and that means the same as leaving it out.
#[test]
fn an_empty_intermediate_certificate_is_no_intermediate_certificate() {
    use matter_kit::ca::{CertAuthority, Identity, Validity};

    let mut store = Store::new();
    let root_key = store
        .import(KeyPurpose::Operational, &ICAC_PRIVATE_KEY)
        .unwrap();
    let ca = CertAuthority::new(root_key, 0xCA);
    let validity = Validity::years(700_000_000, 10);
    let mut rcac = [0u8; CERT_TLV_MAX];
    let rcac = ca.self_signed_root(&store, &mut rcac, validity).unwrap();

    for icac in [None, Some(&[][..])] {
        fixture!(device, rt, parts);
        parts.open_window();
        let mut c = Controller::new(1, &mut rt, None, NodeId(0));
        let mut dut = bind(&mut rt, &device);
        call(
            &mut dut,
            &mut c,
            general_commissioning::ID,
            general_commissioning::ARM_FAIL_SAFE,
            &arm_fail_safe(120),
            at(10),
        )
        .expect("armed");
        let public = csr(&mut dut, &mut c, at(10));
        let added = call(
            &mut dut,
            &mut c,
            opcreds::ID,
            opcreds::ADD_TRUSTED_ROOT_CERTIFICATE,
            &fields(|w| w.octets(Tag::Context(0), rcac).unwrap()),
            at(10),
        );
        assert_eq!(added, Err(Status::Success));
        let mut noc = [0u8; CERT_TLV_MAX];
        let noc = ca
            .issue_noc(
                &store,
                &mut noc,
                &Identity::new(FABRIC_ID, DEVICE_NODE_ID),
                &public,
                validity,
            )
            .unwrap();
        let f = fields(|w| {
            w.octets(Tag::Context(0), noc).unwrap();
            if let Some(icac) = icac {
                w.octets(Tag::Context(1), icac).unwrap();
            }
            w.octets(Tag::Context(2), &IPK_EPOCH).unwrap();
            w.unsigned(Tag::Context(3), CASE_ADMIN_SUBJECT).unwrap();
            w.unsigned(Tag::Context(4), 0xFFF1).unwrap();
        });
        let status = noc_status(
            &call(&mut dut, &mut c, opcreds::ID, opcreds::ADD_NOC, &f, at(10)).expect("add noc"),
        );
        assert_eq!(status, NocStatus::Ok.value(), "{icac:?}");
    }
}
