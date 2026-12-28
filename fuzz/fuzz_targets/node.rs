//! A whole node, driven by a script of steps.
//!
//! The other targets hand one parser or one cluster one input. The defects between the parts need
//! a history: a subscription and then a removed fabric, a fail-safe that lapses under a write in
//! pieces, a report nobody acknowledges. Here the input is that history. Two administrators and a
//! commissioner, each with a session the node accepts, send it messages, acknowledge or ignore
//! what it answers, and let time pass; anybody else sends it raw datagrams.
//!
//! Properties:
//!
//! 1. **Nothing panics**, whatever the order.
//! 2. **It settles.** One datagram, or one timer, leads to a bounded number of messages.
//! 3. **It sleeps.** After `poll` the next deadline is in the future. One that is not is a device
//!    that never sleeps again.
//! 4. **What it sends can be read** by the peer it sent it to, and fits a datagram.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use matter_kit::DefaultConfig;
use matter_kit::clusters::basic_information::Product;
use matter_kit::clusters::descriptor::{self, Descriptor};
use matter_kit::clusters::general_diagnostics::Unknown;
use matter_kit::clusters::generated::device_types as dt;
use matter_kit::clusters::on_off::{self, OnOff, OnOffHooks};
use matter_kit::clusters::operational_credentials::DeviceAttestation;
use matter_kit::clusters::{At, Endpoints};
use matter_kit::crypto::SoftKeyStore;
use matter_kit::crypto::SymmetricKey;
use matter_kit::crypto::{KeyPurpose, KeyStore};
use matter_kit::dm::spec::Optional;
use matter_kit::dm::{DeviceType, Endpoint, Node};
use matter_kit::exchange::ExchangeKey;
use matter_kit::im::{self, CommandData, CommandPath, opcode};
use matter_kit::messaging::{Messaging, Received};
use matter_kit::msg::{FabricIndex, NodeId, ProtocolId, SessionId, SessionKeys, VendorId};
use matter_kit::node::{Passcode, Root, Runtime, Tables};
use matter_kit::platform::sim::SimRng;
use matter_kit::platform::{Duration, Instant, Peer, PeerAddr};
use matter_kit::session::{EstablishedKeys, Role, SecureSession, SessionKind};

const PRODUCT: Product<'static> =
    Product::new("Test Vendor", VendorId(0xFFF1), "fuzzed", 0x8000, "0001");
const ROOT: &[DeviceType] = &[dt::ROOT_NODE.entry()];
const LIGHT: &[DeviceType] = &[dt::ON_OFF_LIGHT.entry()];
const DAC: [u8; 32] = [0x42; 32];
const DER: &[u8] = &[0x30, 0x03, 0x02, 0x01, 0x01];
const DEVICE: Peer = Peer::Udp(PeerAddr::new([0xFD; 16]));

struct Lamp;
impl OnOffHooks for Lamp {
    fn set(&self, _: bool) {}
}

/// Somebody with a session.
struct Controller {
    stack: Messaging<DefaultConfig>,
    addr: PeerAddr,
    session: SessionId,
    /// The exchange the node last spoke on.
    last: Option<ExchangeKey>,
}

impl Controller {
    fn new(index: u8, rt: &mut Runtime<DefaultConfig>, fabric: Option<FabricIndex>) -> Self {
        let keys = || EstablishedKeys {
            i2r: SessionKeys::from_encryption_key(SymmetricKey::new([index; 16])).expect("key"),
            r2i: SessionKeys::from_encryption_key(SymmetricKey::new([!index; 16])).expect("key"),
            attestation_challenge: SymmetricKey::new([index ^ 0x5A; 16]),
        };
        let kind = match fabric {
            Some(_) => SessionKind::Case,
            None => SessionKind::Pase,
        };
        let theirs = SessionId(0x1000 | u16::from(index));
        let ours = SessionId(0x2000 | u16::from(index));
        let mut near = SecureSession::new(
            ours,
            theirs,
            kind,
            Role::Initiator,
            keys(),
            1,
            Instant::ZERO,
        );
        let mut far = SecureSession::new(
            theirs,
            ours,
            kind,
            Role::Responder,
            keys(),
            1,
            Instant::ZERO,
        );
        if let Some(fabric) = fabric {
            let node = NodeId(0x1111 * u64::from(index));
            near.local_node_id = node;
            near.peer_node_id = NodeId(0xDE);
            near.fabric_index = fabric;
            far.local_node_id = NodeId(0xDE);
            far.peer_node_id = node;
            far.fabric_index = fabric;
        }
        let addr = PeerAddr::new([index; 16]);
        far.peer = Some(Peer::Udp(addr));
        rt.messaging_mut().sessions_mut().insert(far).expect("room");
        let mut stack = Messaging::new(u16::from(index) << 8, 0x400, u32::from(index) << 24);
        stack.sessions_mut().insert(near).expect("room");
        Self {
            stack,
            addr,
            session: ours,
            last: None,
        }
    }

    /// A message for the node, on the exchange it last used or a new one.
    fn send(&mut self, code: u8, payload: &[u8], reply: bool, now: Instant) -> Option<Vec<u8>> {
        let exchange = match self.last.filter(|_| reply) {
            Some(exchange) => exchange,
            None => self
                .stack
                .open(self.session, ProtocolId::INTERACTION_MODEL, now)
                .ok()?,
        };
        let mut scratch = [0u8; 1280];
        let mut out = [0u8; 1280];
        let (n, _) = self
            .stack
            .send(
                exchange,
                code,
                true,
                payload,
                now,
                0,
                &mut scratch,
                &mut out,
            )
            .ok()?;
        Some(out[..n].to_vec())
    }
}

/// Takes what a script is made of off the front of the input.
struct Script<'a>(&'a [u8]);

impl<'a> Script<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn bytes(&mut self) -> &'a [u8] {
        let n = usize::from(self.byte().unwrap_or(0)).min(self.0.len());
        let (taken, rest) = self.0.split_at(n);
        self.0 = rest;
        taken
    }
}

fn passcode() -> &'static Passcode {
    static PASSCODE: OnceLock<Passcode> = OnceLock::new();
    PASSCODE.get_or_init(|| Passcode::new(20_202_021, 1000, &SimRng::new(9)).expect("passcode"))
}

fuzz_target!(|data: &[u8]| {
    let mut store = SoftKeyStore::<8>::new();
    let dac_key = store
        .import(KeyPurpose::DeviceAttestation, &DAC)
        .expect("a key");
    let tables = Tables::<_, _>::new(store, SimRng::new(7)).expect("tables");
    let attestation = DeviceAttestation {
        dac: DER,
        pai: DER,
        certification_declaration: DER,
        dac_key,
        firmware_information: None,
    };
    let root = Root::new(&tables, &PRODUCT, attestation, passcode(), &Unknown).expect("root");
    let on_off = OnOff::new(&Lamp, on_off::feature::LIGHTING, None);
    let set = OnOff::<Lamp>::conforming(on_off::feature::LIGHTING, &Optional::NONE).expect("set");
    let zero = root.clusters(&[]).expect("clusters");
    let one = [set.descriptor(), descriptor::cluster()];
    let endpoints = [
        Endpoint::new(0, &zero).with_device_types(ROOT),
        Endpoint::new(1, &one).with_device_types(LIGHT),
    ];
    let node = Node::new(&endpoints);
    let handler = Endpoints((
        At::new(0, root.serving(node, ())),
        At::new(1, (&on_off, Descriptor::new(node, 1))),
    ));
    let device = root.device(node, &handler).expect("a device");
    let mut rt = Box::new(Runtime::<DefaultConfig>::new(&SimRng::new(10)).expect("runtime"));
    for (index, id) in [(1, 0x1111), (2, 0x2222)] {
        tables
            .acl
            .borrow_mut()
            .add_admin_for_fabric(FabricIndex(index), NodeId(id))
            .expect("room");
    }
    let mut controllers = [
        Controller::new(1, &mut rt, Some(FabricIndex(1))),
        Controller::new(2, &mut rt, Some(FabricIndex(2))),
        Controller::new(3, &mut rt, None),
    ];

    let mut now = Instant::ZERO.saturating_add(Duration::from_secs(1));
    let mut script = Script(data);
    let mut steps = 0usize;
    while let Some(step) = script.byte() {
        steps += 1;
        if steps > 64 {
            break;
        }
        let who = usize::from(step >> 4) % controllers.len();
        let c = &mut controllers[who];
        let datagram = match step & 0x0F {
            // Time passes: a tick, a retransmission's worth, a fail-safe's, an hour.
            wait @ 0..=3 => {
                let by = u64::from(script.byte().unwrap_or(1));
                now = now.saturating_add(Duration::from_millis(
                    by * [1, 100, 1_000, 15_000][usize::from(wait)],
                ));
                None
            }
            // Anybody's bytes.
            4 => Some(script.bytes().to_vec()),
            // Any payload, under a session.
            5 | 6 => {
                let code = script.byte().unwrap_or(0) % 12;
                c.send(code, script.bytes(), step & 1 == 0, now)
            }
            // SUCCESS: the next chunk, or a report received.
            7 | 8 => {
                let mut buf = [0u8; 16];
                let ok = im::StatusResponse::new(im::Status::Success)
                    .encode(&mut buf)
                    .expect("fits");
                c.send(opcode::STATUS_RESPONSE, ok, true, now)
            }
            // A command that exists, with fields that may not.
            9..=12 => {
                let endpoint = &node.endpoints[usize::from(step & 1)];
                let which = usize::from(script.byte().unwrap_or(0));
                let cluster = &endpoint.clusters[which % endpoint.clusters.len()];
                let command = usize::from(script.byte().unwrap_or(0));
                let command = command
                    .checked_rem(cluster.accepted_commands.len())
                    .map_or(0, |i| cluster.accepted_commands[i].id);
                // Its fields: a structure with these insides.
                let mut fields = vec![0x35, 1];
                fields.extend_from_slice(script.bytes());
                fields.push(0x18);
                let command = CommandData {
                    fields: Some(&fields),
                    ..CommandData::new(CommandPath::command(endpoint.id, cluster.id, command))
                };
                let mut buf = [0u8; 1024];
                im::encode_invoke_request(&mut buf, [command], false, false)
                    .ok()
                    .and_then(|payload| c.send(opcode::INVOKE_REQUEST, payload, false, now))
            }
            // Everything: a report in as many pieces as it takes, once or from now on.
            _ => {
                let mut buf = [0u8; 64];
                let all = [im::AttributePath::default()];
                if step & 1 == 0 {
                    im::encode_read_request(&mut buf, all, [], true)
                        .ok()
                        .and_then(|p| c.send(opcode::READ_REQUEST, p, false, now))
                } else {
                    im::encode_subscribe_request(&mut buf, all, [], 0, 60, true, true)
                        .ok()
                        .and_then(|p| c.send(opcode::SUBSCRIBE_REQUEST, p, false, now))
                }
            }
        };
        if let Some(mut bytes) = datagram {
            let from = Peer::Udp(c.addr);
            rt.receive(&device, &mut bytes, from, now);
        }

        // Properties 2 and 3.
        let mut rounds = 0usize;
        loop {
            rt.poll(&device, now);
            while let Some((peer, bytes)) = rt.transmit() {
                rounds += 1;
                assert!(rounds < 256, "one step, and it does not stop talking");
                assert!(bytes.len() <= 1280);
                let Some(c) = controllers.iter_mut().find(|c| peer == Peer::Udp(c.addr)) else {
                    continue;
                };
                // Property 4. Only what is not under the session may fail to decrypt.
                let mut bytes = bytes.to_vec();
                let secured = bytes[1..3] != [0, 0];
                match c.stack.receive(&mut bytes, DEVICE, now) {
                    Ok(Received::Message { exchange, .. }) => c.last = Some(exchange),
                    Ok(_) => {}
                    Err(e) => assert!(!secured, "unreadable: {e:?}"),
                }
            }
            while rt.notice().is_some() {}
            match rt.next_deadline(&device) {
                Some(at) if at <= now => rounds += 1,
                _ => break,
            }
            assert!(rounds < 256, "a deadline that is always now");
        }
    }
});
