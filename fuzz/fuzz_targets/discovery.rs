//! The DNS-SD responder against arbitrary queries.
//!
//! A Multicast DNS responder parses packets from **anyone on the link**, before any Matter
//! security exists — earlier in a device's life than even the message header decoder, because
//! it runs before commissioning. And DNS name compression is the classic decompression-loop
//! surface: a pointer that points at itself, at a later name, or into the middle of a record.
//!
//! Five properties:
//!
//! 1. **Nothing panics** on any input, and no buffer is overrun.
//! 2. **Decoding terminates.** A name is followed through pointers that must each go strictly
//!    backwards, so a cycle is impossible rather than merely bounded — but a fuzzer is what
//!    says so about the code rather than about the argument.
//! 3. **Whatever is produced decodes.** A response a querier cannot parse would poison its
//!    cache, and half a record is worse than none.
//! 4. **A response is never produced for a response.** Two responders answering each other is
//!    a way to keep a link busy forever, and it needs only one malformed packet to start.
//! 5. **It falls silent.** Whatever arrives, the group gets a bounded number of messages for it.

#![no_main]

use libfuzzer_sys::fuzz_target;
use matter_kit::discovery::MDNS_PORT;
use matter_kit::discovery::advertiser::{Advertiser, Identity};
use matter_kit::discovery::dns::{Questions, ResourceRecords, Section};
use matter_kit::discovery::txt::TxtReader;
use matter_kit::msg::VendorId;
use matter_kit::platform::sim::SimRng;
use matter_kit::platform::{Duration, Instant, PeerAddr};

const LINK_LOCAL: [u8; 16] = [
    0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0xF5, 0x15, 0x57, 0x6F, 0x97, 0x83, 0x3F, 0x30,
];

fuzz_target!(|data: &[u8]| {
    // Reading questions and records must never panic or hang, whatever the bytes are.
    if let Ok(questions) = Questions::decode(data) {
        let _ = questions.id();
        let _ = questions.is_response();
        for question in questions {
            let _ = question;
        }
    }
    if let Ok(records) = ResourceRecords::decode(data) {
        for record in records {
            if let Ok(record) = record {
                // A TXT record's payload is attacker-chosen too.
                if let Some(matter_kit::discovery::ReadData::Txt(bytes)) = record.data {
                    for pair in TxtReader::new(bytes) {
                        let _ = pair;
                    }
                    let _ = TxtReader::new(bytes).decimal("D");
                }
            }
        }
    }
    // Reading one section must terminate too, and must not lose the errors.
    for section in [Section::Answer, Section::Authority, Section::Additional] {
        if let Ok(records) = ResourceRecords::decode(data) {
            let mut seen = 0usize;
            for record in records.section(section) {
                seen = seen.saturating_add(1);
                assert!(seen < 200_000, "iteration did not terminate");
                if let Ok(record) = record {
                    assert_eq!(record.section, section);
                }
            }
        }
    }

    let identity = Identity {
        discriminator: 840,
        vendor_id: VendorId(0xFFF1),
        product_id: 0x8000,
        port: 5540,
    };
    // The names are the seed's, so a corpus entry that asks for one keeps asking for it.
    let rng = SimRng::new(1);
    let mut advertiser = Advertiser::<2, 3>::new(identity, &rng)
        .expect("a fixed identity")
        .with_link_layer_address(&[0xB7, 0x5A, 0xFB, 0x45, 0x8E, 0xCD])
        .expect("six octets")
        .with_address(LINK_LOCAL)
        .expect("room for one");
    let window = Some(advertiser.factory_window());
    let fabric = (
        "2906C908D115D362-8FC7772401CD0696"
            .try_into()
            .expect("fits"),
        "_I2906C908D115D362".try_into().expect("fits"),
    );
    advertiser
        .refresh([fabric], window, &rng)
        .expect("a fixed state");
    let mut buf = [0u8; 1280];
    let mut now = Instant::ZERO;
    while advertiser.poll(now, &mut buf).is_some() {}
    now = now.saturating_add(Duration::from_secs(2));
    while advertiser.poll(now, &mut buf).is_some() {}

    let is_response = data.get(2).copied().unwrap_or(0) & 0x80 != 0;
    for port in [MDNS_PORT, 40_000] {
        let from = PeerAddr::with_port(LINK_LOCAL, port);
        if let Some(reply) = advertiser.receive(data, &from, now, &mut buf) {
            assert!(!is_response, "a responder must not answer a response");
            check(reply);
        }
    }
    if is_response {
        assert_eq!(advertiser.next_deadline(), None);
    }
    advertiser.refresh([], window, &rng).expect("a fixed state");
    let mut sent = 0usize;
    while let Some(next) = advertiser.next_deadline() {
        now = now.max(next);
        while let Some(message) = advertiser.poll(now, &mut buf) {
            check(message);
            sent = sent.saturating_add(1);
            assert!(sent < 16, "a responder that does not fall silent");
        }
    }
});

/// Property 3: a querier can read all of it.
fn check(message: &[u8]) {
    assert!(Questions::decode(message).expect("a header").is_response());
    for record in ResourceRecords::decode(message).expect("a header") {
        let record = record.expect("every record we wrote decodes");
        assert!(record.kind.is_some(), "we only write types we model");
    }
}
