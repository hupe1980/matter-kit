//! The DNS-SD set a node publishes, for each of the states that decide it (§4.3.1, §4.3.2,
//! §11.19.7).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use heapless::String;
use matter_kit::discovery::advertiser::{Advertiser, Identity, OpenWindow};
use matter_kit::discovery::dns::{
    DnsWriter, FLAGS_QUERY, FLAGS_RESPONSE, Questions, Record, RecordData, Section,
};
use matter_kit::discovery::{
    COMMISSIONABLE_SERVICE, CommissioningMode, MDNS_PORT, MrpAdvertisement, OPERATIONAL_SERVICE,
    ReadData, RecordType, ResourceRecords,
};
use matter_kit::msg::VendorId;
use matter_kit::platform::sim::SimRng;
use matter_kit::platform::{Duration, Instant, PeerAddr};

const IDENTITY: Identity = Identity {
    discriminator: 3840,
    vendor_id: VendorId(0xFFF1),
    product_id: 0x8000,
    port: 5540,
};

fn advertiser(seed: u64) -> Advertiser<5, 6> {
    Advertiser::new(IDENTITY, &SimRng::new(seed)).expect("advertiser")
}

fn rng() -> SimRng {
    SimRng::new(99)
}

fn fabric(i: u8) -> (String<33>, String<18>) {
    let mut name = String::new();
    let _ = core::fmt::Write::write_fmt(&mut name, format_args!("{i:016X}-{i:016X}"));
    let mut subtype = String::new();
    let _ = core::fmt::Write::write_fmt(&mut subtype, format_args!("_I{i:016X}"));
    (name, subtype)
}

fn txt_has(txt: &[u8], key_value: &str) -> bool {
    let mut rest = txt;
    while let Some((&len, tail)) = rest.split_first() {
        let (entry, next) = tail.split_at(usize::from(len).min(tail.len()));
        if entry == key_value.as_bytes() {
            return true;
        }
        rest = next;
    }
    false
}

#[test]
fn a_fresh_node_is_commissionable_with_its_factory_discriminator() {
    let a = advertiser(1);
    let set = a.advertisements();
    assert_eq!(set.len(), 1);
    assert_eq!(set[0].service, COMMISSIONABLE_SERVICE);
    assert!(set[0].subtypes.contains(&"_L3840"));
    assert!(set[0].subtypes.contains(&"_S15"));
    assert!(set[0].subtypes.contains(&"_CM"));
    assert!(txt_has(set[0].txt, "D=3840"));
    assert!(txt_has(set[0].txt, "CM=1"));
}

#[test]
fn three_fabrics_publish_three_operational_records_and_nothing_commissionable() {
    let mut a = advertiser(1);
    a.refresh([fabric(1), fabric(2), fabric(3)], None, &rng())
        .unwrap();
    let set = a.advertisements();
    assert_eq!(set.len(), 3, "one per fabric, not only the first");
    for (i, ad) in set.iter().enumerate() {
        assert_eq!(ad.service, OPERATIONAL_SERVICE);
        assert_eq!(ad.instance, fabric(u8::try_from(i + 1).unwrap()).0.as_str());
    }
    assert!(!a.is_commissionable(), "commissioned and no window open");
}

#[test]
fn a_commissioned_node_with_an_enhanced_window_advertises_both() {
    let mut a = advertiser(1);
    let window = OpenWindow {
        discriminator: 1234,
        mode: CommissioningMode::Enhanced,
    };
    a.refresh([fabric(1)], Some(window), &rng()).unwrap();
    let set = a.advertisements();
    assert_eq!(set.len(), 2);
    assert_eq!(
        set[0].service, OPERATIONAL_SERVICE,
        "the fabric keeps reaching it"
    );
    let commissionable = &set[1];
    assert_eq!(commissionable.service, COMMISSIONABLE_SERVICE);
    assert!(
        commissionable.subtypes.contains(&"_L1234"),
        "the window's discriminator, not the factory one"
    );
    assert!(txt_has(commissionable.txt, "CM=2"));
}

#[test]
fn the_window_closing_withdraws_the_commissionable_record() {
    let mut a = advertiser(1);
    let window = OpenWindow {
        discriminator: 1234,
        mode: CommissioningMode::Basic,
    };
    a.refresh([fabric(1)], Some(window), &rng()).unwrap();
    assert!(a.is_commissionable());
    a.refresh([fabric(1)], None, &rng()).unwrap();
    assert!(!a.is_commissionable());
}

#[test]
fn two_advertisers_draw_different_instance_names() {
    // §4.3.1.1: "a dynamic, pseudo-randomly selected, 64-bit temporary unique identifier". A
    // constant one is shared by every node built from the same code, and two of them on one link
    // make one unreachable.
    let a = advertiser(1);
    let b = advertiser(2);
    assert_ne!(a.instance(), b.instance());
    assert_ne!(a.host(), b.host());
    assert_eq!(a.instance().unwrap().len(), 16);
}

// --- The responder (RFC 6762) --------------------------------------------------------------------

const LINK_LOCAL: [u8; 16] = [
    0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0xF5, 0x15, 0x57, 0x6F, 0x97, 0x83, 0x3F, 0x30,
];
const SERVICE: [&str; 3] = ["_matterc", "_udp", "local"];
const OPERATIONAL: [&str; 3] = ["_matter", "_tcp", "local"];

fn at(millis: u64) -> Instant {
    Instant::ZERO.saturating_add(Duration::from_millis(millis))
}

/// A node on the link that takes part in Multicast DNS.
fn neighbour() -> PeerAddr {
    PeerAddr::with_port(LINK_LOCAL, MDNS_PORT)
}

/// A plain resolver, asking from a port of its own.
fn resolver() -> PeerAddr {
    PeerAddr::with_port(LINK_LOCAL, 40_000)
}

/// One record, in words: owner, data, TTL.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seen {
    section: Section,
    name: std::string::String,
    kind: RecordType,
    ttl: u32,
    flush: bool,
}

fn read(message: &[u8]) -> Vec<Seen> {
    ResourceRecords::decode(message)
        .expect("a header")
        .map(|r| {
            let r = r.expect("every record decodes");
            Seen {
                section: r.section,
                name: r.name.to_string(),
                kind: r.kind.expect("a type this crate writes"),
                ttl: r.ttl,
                flush: r.cache_flush,
            }
        })
        .collect()
}

fn answers(message: &[u8]) -> Vec<RecordType> {
    read(message)
        .iter()
        .filter(|r| r.section == Section::Answer)
        .map(|r| r.kind)
        .collect()
}

fn query(id: u16, questions: &[(&[&str], RecordType, bool)]) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut w = DnsWriter::new(&mut buf).unwrap();
    for (name, kind, unicast) in questions {
        w.question(name, *kind, *unicast).unwrap();
    }
    w.finish(id, FLAGS_QUERY).unwrap().to_vec()
}

fn browse() -> Vec<u8> {
    query(0, &[(&SERVICE, RecordType::Ptr, false)])
}

/// A probe for `name`: the question, and in the Authority section an SRV the prober wants to own.
fn probe(name: &[&str], unicast: bool) -> Vec<u8> {
    let mut message = query(0, &[(name, RecordType::Any, unicast)]);
    message[9] = 1; // NSCOUNT
    // Owner: a pointer to the question. SRV, IN, 120 s, 9 octets: port 5540 at `x.`
    message.extend_from_slice(&[0xC0, 12, 0, 33, 0, 1, 0, 0, 0, 120, 0, 9]);
    message.extend_from_slice(&[0, 0, 0, 0, 0x15, 0xA4, 1, b'x', 0]);
    message
}

/// Everything the advertiser sends to the group from now to `until`, with the time of each.
fn run(a: &mut Advertiser<5, 6>, from: Instant, until: Instant) -> Vec<(Instant, Vec<u8>)> {
    let mut sent = Vec::new();
    let mut buf = [0u8; 1280];
    let mut now = from;
    loop {
        while let Some(message) = a.poll(now, &mut buf) {
            sent.push((now, message.to_vec()));
            assert!(sent.len() < 100, "a responder that does not stop");
        }
        match a.next_deadline() {
            Some(next) if next <= until => now = now.max(next),
            _ => return sent,
        }
    }
}

/// An advertiser past its announcements, at ten minutes.
fn settled(seed: u64) -> (Advertiser<5, 6>, Instant) {
    let mut a = advertiser(seed).with_address(LINK_LOCAL).unwrap();
    run(&mut a, at(0), at(5_000));
    (a, at(600_000))
}

fn ask(a: &mut Advertiser<5, 6>, message: &[u8], from: &PeerAddr, now: Instant) -> Option<Vec<u8>> {
    let mut buf = [0u8; 1280];
    a.receive(message, from, now, &mut buf).map(<[u8]>::to_vec)
}

#[test]
fn a_new_node_announces_everything_twice_and_then_is_quiet() {
    // §8.3: "at least two unsolicited responses, one second apart", and nothing periodic.
    let mut a = advertiser(1).with_address(LINK_LOCAL).unwrap();
    let sent = run(&mut a, at(0), at(3_600_000));
    let times: Vec<_> = sent.iter().map(|(t, _)| *t).collect();
    assert_eq!(times, [at(0), at(1_000)]);
    for (_, message) in &sent {
        let records = read(message);
        assert!(records.iter().all(|r| r.section == Section::Answer));
        assert_eq!(
            records
                .iter()
                .filter(|r| r.kind == RecordType::Aaaa)
                .count(),
            1
        );
        // §10.2: set on what only this node owns, clear on what every Matter node does.
        for record in &records {
            assert_eq!(record.flush, record.kind != RecordType::Ptr, "{record:?}");
        }
    }
    assert_eq!(a.next_deadline(), None);
}

#[test]
fn a_browse_is_answered_to_the_group_after_a_random_delay() {
    // §6: 20-120 ms for a shared record, so that a link of Matter nodes does not answer at once.
    // §6.2: with what the querier asks for next.
    let (mut a, now) = settled(1);
    assert_eq!(ask(&mut a, &browse(), &neighbour(), now), None);
    let due = a.next_deadline().expect("an answer is due");
    assert!(due >= now.saturating_add(Duration::from_millis(20)));
    assert!(due <= now.saturating_add(Duration::from_millis(120)));
    let sent = run(&mut a, now, due);
    assert_eq!(sent.len(), 1);
    let kinds: Vec<_> = read(&sent[0].1).iter().map(|r| r.kind).collect();
    assert_eq!(
        kinds,
        [
            RecordType::Ptr,
            RecordType::Srv,
            RecordType::Txt,
            RecordType::Aaaa
        ]
    );
    assert_eq!(answers(&sent[0].1), [RecordType::Ptr]);
    let questions = Questions::decode(&sent[0].1).unwrap();
    assert_eq!(
        questions.id(),
        0,
        "RFC 6762 §18.1: zero in a multicast response"
    );
    assert_eq!(questions.count(), 0, "RFC 6762 §6: no question is repeated");
}

#[test]
fn names_are_matched_in_any_case() {
    let (mut a, now) = settled(1);
    let shouted = query(
        0,
        &[(&["_MATTERC", "_UDP", "LOCAL"], RecordType::Ptr, false)],
    );
    ask(&mut a, &shouted, &neighbour(), now);
    assert!(a.next_deadline().is_some());
}

#[test]
fn a_subtype_browse_finds_only_its_own_devices() {
    // §4.3.1.3: "enables filtering of results to find only Commissionees that match".
    for (subtype, found) in [
        ("_L3840", true),
        ("_S15", true),
        ("_CM", true),
        ("_V65521", true),
        ("_L3841", false),
    ] {
        let (mut a, now) = settled(1);
        let name = [subtype, "_sub", "_matterc", "_udp", "local"];
        ask(
            &mut a,
            &query(0, &[(&name, RecordType::Ptr, false)]),
            &neighbour(),
            now,
        );
        assert_eq!(a.next_deadline().is_some(), found, "{subtype}");
    }
}

#[test]
fn what_is_not_ours_or_not_a_question_is_not_answered() {
    // §6: a responder with nothing to say "MUST NOT send any response".
    let (mut a, now) = settled(1);
    let printer = query(
        0,
        &[(&["_printer", "_tcp", "local"], RecordType::Ptr, false)],
    );
    let mut response = browse();
    response[2] |= 0x80;
    for message in [&printer[..], &response, &[], &[0; 12], &browse()[..20]] {
        for from in [neighbour(), resolver()] {
            assert_eq!(ask(&mut a, message, &from, now), None);
            assert_eq!(a.next_deadline(), None, "{message:?}");
        }
    }
}

#[test]
fn records_go_to_the_group_at_most_once_a_second() {
    // §6: "A Multicast DNS responder MUST NOT ... multicast a record ... until at least one second
    // has elapsed since the last time that record was multicast".
    let (mut a, now) = settled(1);
    ask(&mut a, &browse(), &neighbour(), now);
    let first = run(&mut a, now, now.saturating_add(Duration::from_millis(200)));
    let again = first[0].0.saturating_add(Duration::from_millis(1));
    ask(&mut a, &browse(), &neighbour(), again);
    ask(&mut a, &browse(), &neighbour(), again);
    let second = run(&mut a, again, at(700_000));
    assert_eq!(second.len(), 1, "both askers are served by one answer");
    assert!(second[0].0 >= first[0].0.saturating_add(Duration::from_secs(1)));
}

#[test]
fn a_known_answer_is_left_out() {
    // §7.1: suppressed "if the answer it would give is already included in the Answer Section with
    // an RR TTL at least half the correct value".
    for (ttl, silent) in [(4500, true), (2250, true), (2249, false)] {
        let (mut a, now) = settled(1);
        let instance = a.instance().unwrap().to_owned();
        let target = [instance.as_str(), "_matterc", "_udp", "local"];
        let mut buf = [0u8; 512];
        let mut w = DnsWriter::new(&mut buf).unwrap();
        w.question(&SERVICE, RecordType::Ptr, false).unwrap();
        w.answer(&Record {
            name: &SERVICE,
            kind: RecordType::Ptr,
            ttl,
            cache_flush: false,
            data: RecordData::Ptr(&target),
        })
        .unwrap();
        let message = w.finish(0, FLAGS_QUERY).unwrap().to_vec();
        ask(&mut a, &message, &neighbour(), now);
        assert_eq!(a.next_deadline().is_none(), silent, "a TTL of {ttl}");
    }
}

#[test]
fn a_question_for_a_unicast_answer_gets_one_when_the_link_heard_the_records_lately() {
    // §5.4: to the asker, unless the record was not multicast "within one quarter of its TTL" -
    // then to the group, so that the caches on the link stay fresh.
    let qu = query(0, &[(&SERVICE, RecordType::Ptr, true)]);
    let mut a = advertiser(1).with_address(LINK_LOCAL).unwrap();
    run(&mut a, at(0), at(5_000));
    let reply = ask(&mut a, &qu, &neighbour(), at(10_000)).expect("to the asker");
    assert_eq!(answers(&reply), [RecordType::Ptr]);
    assert_eq!(a.next_deadline(), None);

    assert_eq!(ask(&mut a, &qu, &neighbour(), at(600_000)), None);
    assert!(a.next_deadline().is_some(), "to the group");
}

#[test]
fn a_plain_resolver_is_answered_as_plain_dns() {
    // §6.7: "the query ID MUST be the same", "MUST repeat the question", the cache-flush bit "MUST
    // NOT be set", and a TTL of ten seconds at most.
    let (mut a, now) = settled(1);
    let asked = query(0x1234, &[(&SERVICE, RecordType::Ptr, false)]);
    let reply = ask(&mut a, &asked, &resolver(), now).expect("straight back");
    let questions = Questions::decode(&reply).unwrap();
    assert_eq!(questions.id(), 0x1234);
    let repeated: Vec<_> = questions.map(Result::unwrap).collect();
    assert_eq!(repeated.len(), 1);
    assert!(repeated[0].name.is(&SERVICE));
    let records = read(&reply);
    assert_eq!(records.len(), 4);
    assert!(
        records.iter().all(|r| r.ttl <= 10 && !r.flush),
        "{records:?}"
    );
    assert_eq!(a.next_deadline(), None, "and nothing to the group");
}

#[test]
fn one_host_has_its_address_in_a_message_once() {
    let mut a = advertiser(1).with_address(LINK_LOCAL).unwrap();
    let window = a.factory_window();
    a.refresh([fabric(1), fabric(2)], Some(window), &rng())
        .unwrap();
    run(&mut a, at(0), at(5_000));
    let host = a.host().to_owned();
    let both = query(
        7,
        &[
            (&SERVICE, RecordType::Ptr, false),
            (&OPERATIONAL, RecordType::Ptr, false),
            (&[&host, "local"], RecordType::Aaaa, false),
        ],
    );
    let reply = ask(&mut a, &both, &resolver(), at(600_000)).unwrap();
    let kinds: Vec<_> = read(&reply).iter().map(|r| r.kind).collect();
    let count = |kind| kinds.iter().filter(|k| **k == kind).count();
    assert_eq!(count(RecordType::Ptr), 3);
    assert_eq!(count(RecordType::Srv), 3);
    assert_eq!(count(RecordType::Aaaa), 1);
}

#[test]
fn every_address_is_published() {
    // §4.3.1.4: "Nodes SHALL publish AAAA records for all available IPv6 addresses".
    let global = [0x20, 1, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let (mut a, now) = settled(1);
    a.set_addresses(&[LINK_LOCAL, global]).unwrap();
    let sent = run(&mut a, now, now);
    let addresses: Vec<[u8; 16]> = ResourceRecords::decode(&sent[0].1)
        .unwrap()
        .filter_map(|r| match r.unwrap().data {
            Some(ReadData::Aaaa(address)) => Some(address),
            _ => None,
        })
        .collect();
    assert_eq!(addresses, [LINK_LOCAL, global]);
    assert!(a.set_addresses(&[LINK_LOCAL; 5]).is_err());
}

#[test]
fn a_probe_for_our_name_is_answered_at_once() {
    // §6: the prober waits 250 ms and then the name is its own, so neither the shared-record delay
    // nor the one-second limit applies.
    let (mut a, now) = settled(1);
    let instance = a.instance().unwrap().to_uppercase();
    let name = [instance.as_str(), "_MATTERC", "_udp", "local"];
    assert_eq!(ask(&mut a, &probe(&name, false), &neighbour(), now), None);
    assert_eq!(a.next_deadline(), Some(now));
    assert_eq!(run(&mut a, now, now).len(), 1);
    let soon = now.saturating_add(Duration::from_millis(250));
    ask(&mut a, &probe(&name, false), &neighbour(), soon);
    assert_eq!(a.next_deadline(), Some(soon));

    let (mut a, now) = settled(1);
    assert!(
        ask(&mut a, &probe(&name, true), &neighbour(), now).is_some(),
        "a probe asks for a unicast answer, and gets it"
    );
}

#[test]
fn a_window_gets_a_new_name_and_leaves_with_a_goodbye() {
    // §4.3.1: "A new instance name SHALL be selected whenever the Node enters Commissioning mode",
    // and RFC 6762 §10.1 for the way out: a TTL of zero.
    let mut a = advertiser(1).with_address(LINK_LOCAL).unwrap();
    let rng = rng();
    let window = a.factory_window();
    a.refresh([fabric(1)], Some(window), &rng).unwrap();
    let first = a.instance().unwrap().to_owned();
    a.refresh([fabric(1)], Some(window), &rng).unwrap();
    assert_eq!(
        a.instance(),
        Some(first.as_str()),
        "and no other while open"
    );
    run(&mut a, at(0), at(5_000));

    a.refresh([fabric(1)], None, &rng).unwrap();
    let sent = run(&mut a, at(6_000), at(6_000));
    let goodbye = read(&sent[0].1);
    assert!(goodbye.iter().all(|r| r.ttl == 0));
    assert!(goodbye.iter().any(|r| r.name.starts_with(&first)));
    assert!(
        goodbye.iter().all(|r| r.kind != RecordType::Aaaa),
        "the host is still there"
    );
    assert!(read(&sent[1].1).iter().all(|r| r.ttl > 0));

    a.refresh([fabric(1)], Some(window), &rng).unwrap();
    assert_ne!(a.instance(), Some(first.as_str()));
}

#[test]
fn a_fabric_that_is_removed_leaves_with_a_goodbye() {
    let mut a = advertiser(1);
    a.refresh([fabric(1), fabric(2)], None, &rng()).unwrap();
    run(&mut a, at(0), at(5_000));
    a.refresh([fabric(2)], None, &rng()).unwrap();
    let sent = run(&mut a, at(6_000), at(6_000));
    let goodbye = read(&sent[0].1);
    let gone = fabric(1).0;
    assert!(goodbye.iter().all(|r| r.ttl == 0));
    assert!(goodbye.iter().any(|r| r.name.starts_with(gone.as_str())));
    let kept = fabric(2).0;
    assert!(!goodbye.iter().any(|r| r.name.starts_with(kept.as_str())));
}

/// Somebody else's announcement of our instance name.
fn squatter(instance: &str, host: &str) -> Vec<u8> {
    let mut buf = [0u8; 512];
    let mut w = DnsWriter::new(&mut buf).unwrap();
    let name = [instance, "_matterc", "_udp", "local"];
    let target = [host, "local"];
    w.answer(&Record {
        name: &name,
        kind: RecordType::Srv,
        ttl: 120,
        cache_flush: true,
        data: RecordData::Srv {
            port: 5540,
            target: &target,
        },
    })
    .unwrap();
    w.finish(0, FLAGS_RESPONSE).unwrap().to_vec()
}

#[test]
fn a_name_somebody_else_has_is_given_up() {
    // §4.3.1: on a collision "a new pseudo-randomly selected 64-bit temporary unique identifier
    // SHALL be generated".
    let (mut a, now) = settled(1);
    let rng = rng();
    let window = Some(a.factory_window());
    let ours = a.instance().unwrap().to_owned();
    let host = a.host().to_owned();

    ask(&mut a, &squatter(&ours, &host), &neighbour(), now);
    a.refresh([], window, &rng).unwrap();
    assert_eq!(a.instance(), Some(ours.as_str()), "our own announcement");

    ask(&mut a, &squatter(&ours, "0123456789AB"), &neighbour(), now);
    a.refresh([], window, &rng).unwrap();
    let second = a.instance().unwrap().to_owned();
    assert_ne!(second, ours);
    for (_, message) in run(&mut a, now, now) {
        assert!(
            read(&message).iter().all(|r| r.ttl > 0),
            "no goodbye for a name that is another node's"
        );
    }

    // Whoever forges conflicts must not keep the name changing.
    ask(
        &mut a,
        &squatter(&second, "0123456789AB"),
        &neighbour(),
        now,
    );
    a.refresh([], window, &rng).unwrap();
    assert_eq!(a.instance(), Some(second.as_str()));
}

#[test]
fn timings_device_type_and_long_idle_time_are_published() {
    // §4.3.4's common keys, in both records.
    let mut a = advertiser(1).with_device_type(0x0100);
    a.set_mrp(MrpAdvertisement {
        idle_interval_ms: Some(5_000),
        active_interval_ms: Some(300),
        active_threshold_ms: Some(4_000),
    })
    .unwrap();
    a.set_long_idle_time(true).unwrap();
    let window = a.factory_window();
    a.refresh([fabric(1)], Some(window), &rng()).unwrap();
    let set = a.advertisements();
    for ad in &set {
        assert!(txt_has(ad.txt, "SII=5000"));
        assert!(txt_has(ad.txt, "SAI=300"));
        assert!(txt_has(ad.txt, "SAT=4000"));
    }
    assert!(txt_has(set[0].txt, "ICD=1"));
    assert!(txt_has(set[1].txt, "DT=256"));
    assert!(set[1].subtypes.contains(&"_T256"));
}

#[test]
fn a_node_with_everything_to_say_says_it_in_messages_that_fit() {
    let mut a = advertiser(1).with_address(LINK_LOCAL).unwrap();
    let window = a.factory_window();
    a.refresh((1..=5).map(fabric), Some(window), &rng())
        .unwrap();
    let mut buf = [0u8; 600];
    let mut instances = std::collections::BTreeSet::new();
    let mut messages = 0;
    while let Some(message) = a.poll(at(0), &mut buf) {
        messages += 1;
        instances.extend(
            read(message)
                .into_iter()
                .filter(|r| r.kind == RecordType::Srv)
                .map(|r| r.name),
        );
    }
    assert!(messages > 1);
    assert_eq!(instances.len(), 6);
}
