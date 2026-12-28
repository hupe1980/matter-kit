//! The DNS-SD records a node publishes, computed from its state (§4.3.1, §4.3.2, §11.19.7).
//!
//! Which records a node answers with is a function of three facts — whether it is on any
//! fabric, which fabrics, and whether a commissioning window is open — and each of the three
//! has been got wrong by assembling the set by hand:
//!
//! - **One operational record per fabric.** §4.3.2 names each instance from that fabric's
//!   compressed id and the node id it issued, so a node on three fabrics publishes three.
//!   Advertising only the first leaves every later fabric unable to resolve the node: `AddNOC`
//!   succeeds, and operational discovery then finds nothing.
//! - **Commissionable only when it should be.** A node with no fabric is commissionable; a
//!   commissioned one is not, unless a window is open — and then §11.19.7 has it advertise
//!   *both*, because the operational record is how its existing fabrics reach it and the
//!   commissionable one is the only way a new administrator can.
//! - **The window's discriminator, not the factory one.** §11.19.8.1: the `Discriminator` of
//!   `OpenCommissioningWindow` is "used by the Node as the long discriminator for DNS-SD
//!   advertisement", and the window's mode decides `CM`.
//!
//! [`Advertiser`] owns the strings an [`Advertisement`] borrows, so the set needs no allocation,
//! and it is the node's whole Multicast DNS responder: [`Advertiser::receive`] takes what arrives
//! on port 5353, [`Advertiser::poll`] says what to send to the group, and
//! [`Advertiser::next_deadline`] when to ask again. [`Runtime::run`](crate::node::Runtime::run)
//! does that; a caller with its own loop makes the same three calls.
//!
//! # When it speaks
//!
//! - A new or changed record is announced twice, one second apart (RFC 6762 §8.3). One that went
//!   away gets a goodbye (§10.1), so a closed window does not stay in every cache on the link for
//!   seventy-five minutes.
//! - An answer goes to the group, not before 20–120 ms when other nodes answer the same question
//!   (§6), and not more than once a second.
//! - It goes to the asker instead when the question allows that and the link has heard the records
//!   lately (§5.4), or when the asker is a plain resolver (§6.7).
//! - What the asker says it knows already is left out (§7.1).
//!
//! # Names are not probed for
//!
//! RFC 6762 §8.1 has a responder probe for its names unless it "knows by other means" that nobody
//! else uses them. An operational name holds the node id its fabric gave this node alone, and the
//! commissionable and host names are 64 random bits each. Should two nodes still draw the same
//! commissionable name, the first to hear the other's record draws again, as §4.3.1 asks.

use heapless::{String, Vec};

use super::dns::{Questions, ReadData, ResourceRecords, Section};
use super::responder::{self, Advertisement, Form, Records, Set};
use super::{
    COMMISSIONABLE_SERVICE, CommissionableSubtypes, CommissionableTxt, CommissioningMode,
    HOST_NAME_MAX, HOST_RECORD_TTL, INSTANCE_NAME_LEN, INSTANCE_NAME_MAX, MDNS_PORT,
    MrpAdvertisement, OPERATIONAL_SERVICE, OperationalTxt, SUBTYPE_MAX, TxtWriter,
    commissionable_instance_name, host_name,
};
use crate::error::{Error, ErrorCode, Result};
use crate::msg::VendorId;
use crate::platform::{Duration, Instant, PeerAddr, Rng};

/// The time between the two announcements of a record, and the least between two sends of it.
const SECOND: Duration = Duration::from_secs(1);

/// The least between two sends of a record to a node that is probing for its name: it decides
/// within 750 ms (RFC 6762 §6).
const DEFEND_INTERVAL: Duration = Duration::from_millis(250);

/// How long an answer that other nodes also give waits, at least; up to 100 ms are added.
const SHARED_DELAY: Duration = Duration::from_millis(20);

/// How recently the link must have heard a record for a unicast answer to do: a quarter of its TTL
/// (RFC 6762 §5.4).
const HEARD_LATELY: Duration = Duration::from_secs(HOST_RECORD_TTL as u64 / 4);

/// The least between two draws of the commissionable name after a conflict, so that whoever
/// forges conflicts cannot keep a node from being found.
const REDRAW_INTERVAL: Duration = Duration::from_secs(5);

/// What a node says about itself in every commissionable record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Identity {
    /// §5.1.1.3's 12-bit discriminator printed on the label, used while no window overrides it.
    pub discriminator: u16,
    /// `VP`'s vendor id.
    pub vendor_id: VendorId,
    /// `VP`'s product id.
    pub product_id: u16,
    /// The UDP port Matter listens on — [`crate::PORT`] unless the platform says otherwise.
    pub port: u16,
}

/// How the node may be commissioned right now, as far as advertising cares.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenWindow {
    /// The long discriminator to advertise.
    pub discriminator: u16,
    /// `Basic` or `Enhanced`.
    pub mode: CommissioningMode,
}

/// One commissionable record's own strings.
#[derive(Debug)]
struct Commissionable {
    window: OpenWindow,
    instance: String<INSTANCE_NAME_LEN>,
    subtypes: CommissionableSubtypes,
    txt: TxtWriter,
}

/// One fabric's instance name and `_I` subtype.
type Operational = (String<INSTANCE_NAME_MAX>, String<SUBTYPE_MAX>);

/// Records on their way to the group.
#[derive(Debug, Clone, Copy)]
struct Due {
    records: Set,
    at: Instant,
}

/// The node's DNS-SD records and the responder that publishes them, for `F` fabrics and up to `A`
/// advertisements.
///
/// `A` must exceed `F` — every fabric's operational record plus one commissionable — which is
/// asserted when the advertiser is built. `Advertiser<5, 6>` fits [`DefaultConfig`].
///
/// [`DefaultConfig`]: crate::config::DefaultConfig
#[derive(Debug)]
pub struct Advertiser<const F: usize, const A: usize> {
    identity: Identity,
    device_type: Option<u32>,
    host: String<HOST_NAME_MAX>,
    addresses: Vec<[u8; 16], { responder::ADDRESSES_MAX }>,
    mrp: MrpAdvertisement,
    long_idle_time_icd: Option<bool>,

    operational: Vec<Operational, F>,
    operational_txt: TxtWriter,
    commissionable: Option<Commissionable>,
    /// What was withdrawn and has not had its goodbye yet.
    gone: Vec<Operational, F>,
    gone_commissionable: Option<Commissionable>,

    /// Indexed like [`Advertiser::advertisements`].
    due: [Option<Due>; A],
    sent: [Option<Instant>; A],
    /// When the announcement is repeated.
    again: Option<Instant>,
    /// The set changed since it was last announced.
    changed: bool,
    /// Whether anything was ever sent; before that there is nobody to say goodbye to.
    spoke: bool,
    /// Somebody else has the commissionable name.
    conflict: bool,
    redraw_at: Instant,
    /// For the delays, which only have to differ between nodes.
    jitter: u32,
}

impl<const F: usize, const A: usize> Advertiser<F, A> {
    /// An advertiser for a node on no fabric, with host and instance names drawn from `rng`.
    ///
    /// # Errors
    ///
    /// The `rng` fails, or a TXT record does not fit — neither of which a well-formed
    /// [`Identity`] can cause.
    pub fn new(identity: Identity, rng: &impl Rng) -> Result<Self> {
        const {
            assert!(
                A > F,
                "one operational record per fabric and one commissionable"
            );
        }
        let mut advertiser = Self {
            identity,
            device_type: None,
            host: commissionable_instance_name(rng.next_u64()?),
            addresses: Vec::new(),
            mrp: MrpAdvertisement::default(),
            long_idle_time_icd: None,
            operational: Vec::new(),
            operational_txt: TxtWriter::new(),
            commissionable: None,
            gone: Vec::new(),
            gone_commissionable: None,
            due: [None; A],
            sent: [None; A],
            again: None,
            changed: true,
            spoke: false,
            conflict: false,
            redraw_at: Instant::ZERO,
            jitter: rng.next_u32()?,
        };
        let factory = advertiser.factory_window();
        advertiser.refresh(core::iter::empty(), Some(factory), rng)?;
        Ok(advertiser)
    }

    /// Publishes an AAAA record for `address`, beside those already given.
    ///
    /// §4.3.1.4 wants one for every address the node accepts Matter messages on. Without any, a
    /// resolver gets an SRV naming a host it cannot reach, and the node looks absent. A device
    /// whose addresses change calls [`Advertiser::set_addresses`].
    ///
    /// # Errors
    ///
    /// There are [`ADDRESSES_MAX`](responder::ADDRESSES_MAX) already.
    pub fn with_address(mut self, address: [u8; 16]) -> Result<Self> {
        self.addresses
            .push(address)
            .map_err(|_| Error::new(ErrorCode::NoSpace))?;
        Ok(self)
    }

    /// Names the host after a link-layer address, as §4.3.1.1 asks: 6 octets for Ethernet and
    /// Wi-Fi, 8 for Thread.
    ///
    /// The randomised address where the device randomises it. Until this is called the name is
    /// sixteen random digits, for a platform that does not tell its address.
    ///
    /// # Errors
    ///
    /// `address` has another length.
    pub fn with_link_layer_address(mut self, address: &[u8]) -> Result<Self> {
        self.host = host_name(address)?;
        Ok(self)
    }

    /// Publishes the node's primary device type, as `DT` and the `_T` subtype.
    #[must_use]
    pub fn with_device_type(mut self, device_type: u32) -> Self {
        self.device_type = Some(device_type);
        self.commissionable = None;
        self
    }

    /// Publishes whether the node is a Long Idle Time ICD (§4.3.4's `ICD` key). For a node that
    /// supports that mode; the others leave the key out.
    ///
    /// # Errors
    ///
    /// The TXT record does not fit.
    pub fn set_long_idle_time(&mut self, active: bool) -> Result<()> {
        if self.long_idle_time_icd != Some(active) {
            self.long_idle_time_icd = Some(active);
            self.retext()?;
        }
        Ok(())
    }

    /// Replaces the addresses, and announces the change.
    ///
    /// # Errors
    ///
    /// There are more than [`ADDRESSES_MAX`](responder::ADDRESSES_MAX).
    pub fn set_addresses(&mut self, addresses: &[[u8; 16]]) -> Result<()> {
        if self.addresses != addresses {
            self.addresses =
                Vec::from_slice(addresses).map_err(|_| Error::new(ErrorCode::NoSpace))?;
            self.changed = true;
        }
        Ok(())
    }

    /// The retransmission timings peers should use (§4.3.4). The runtime passes its own.
    ///
    /// # Errors
    ///
    /// An interval is over §4.3.4's hour.
    pub fn set_mrp(&mut self, mrp: MrpAdvertisement) -> Result<()> {
        if self.mrp != mrp {
            self.mrp = mrp;
            self.retext()?;
        }
        Ok(())
    }

    /// Rebuilds both TXT records after something they hold changed.
    fn retext(&mut self) -> Result<()> {
        self.operational_txt = OperationalTxt {
            mrp: self.mrp,
            long_idle_time_icd: self.long_idle_time_icd,
            ..OperationalTxt::default()
        }
        .encode()?;
        if let Some(mut c) = self.commissionable.take() {
            c.txt = self.commissionable_txt(c.window)?;
            self.commissionable = Some(c);
        }
        self.changed = true;
        Ok(())
    }

    fn commissionable_txt(&self, window: OpenWindow) -> Result<TxtWriter> {
        CommissionableTxt {
            discriminator: window.discriminator,
            vendor_id: Some(self.identity.vendor_id),
            product_id: Some(self.identity.product_id),
            commissioning_mode: window.mode,
            device_type: self.device_type,
            mrp: self.mrp,
            ..CommissionableTxt::default()
        }
        .encode()
    }

    /// How a node fresh from the factory may be commissioned: by the discriminator on its label.
    #[must_use]
    pub const fn factory_window(&self) -> OpenWindow {
        OpenWindow {
            discriminator: self.identity.discriminator,
            mode: CommissioningMode::Basic,
        }
    }

    /// Brings the set up to the node's current state. Cheap when nothing changed.
    ///
    /// `operational` is each fabric's `(instance name, _I subtype)` — what
    /// [`Fabric::instance_name`] and [`CompressedFabricId::subtype`] return. `window` is how the
    /// node may be commissioned: the open window, [`Advertiser::factory_window`] while it is on no
    /// fabric, or `None`. Whenever that begins a new instance name is drawn (§4.3.1), and it stays
    /// until it ends.
    ///
    /// Fabrics past `F` are not advertised; `F` is the fabric table's own capacity.
    ///
    /// # Errors
    ///
    /// The `rng` fails, or a TXT record does not fit.
    ///
    /// [`Fabric::instance_name`]: crate::fabric::Fabric::instance_name
    /// [`CompressedFabricId::subtype`]: crate::fabric::CompressedFabricId::subtype
    pub fn refresh(
        &mut self,
        operational: impl IntoIterator<Item = (String<INSTANCE_NAME_MAX>, String<SUBTYPE_MAX>)>,
        window: Option<OpenWindow>,
        rng: &impl Rng,
    ) -> Result<()> {
        let now: Vec<Operational, F> = operational.into_iter().take(F).collect();
        if now != self.operational {
            for old in core::mem::replace(&mut self.operational, now) {
                if self.spoke && !self.operational.contains(&old) {
                    // More than one goodbye round behind: that one is left to its TTL.
                    let _ = self.gone.push(old);
                }
            }
            self.changed = true;
        }
        if self.commissionable.as_ref().map(|c| c.window) != window || self.conflict {
            let next = match window {
                Some(window) => Some(self.commissionable_for(window, rng)?),
                None => None,
            };
            let old = core::mem::replace(&mut self.commissionable, next);
            // The name is somebody else's in a conflict: they still want it.
            if self.spoke && !self.conflict && old.is_some() {
                self.gone_commissionable = old;
            }
            self.conflict = false;
            self.changed = true;
        }
        Ok(())
    }

    fn commissionable_for(&self, window: OpenWindow, rng: &impl Rng) -> Result<Commissionable> {
        let mut subtypes = CommissionableSubtypes::new(window.discriminator, window.mode)
            .with_vendor(self.identity.vendor_id);
        if let Some(device_type) = self.device_type {
            subtypes = subtypes.with_device_type(device_type);
        }
        Ok(Commissionable {
            window,
            instance: commissionable_instance_name(rng.next_u64()?),
            subtypes,
            txt: self.commissionable_txt(window)?,
        })
    }

    /// The host name label, without the domain.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The commissionable instance name, while there is one.
    #[must_use]
    pub fn instance(&self) -> Option<&str> {
        self.commissionable.as_ref().map(|c| c.instance.as_str())
    }

    /// Whether the set currently includes a commissionable record.
    #[must_use]
    pub const fn is_commissionable(&self) -> bool {
        self.commissionable.is_some()
    }

    /// What the node publishes — operational first, then commissionable.
    #[must_use]
    pub fn advertisements(&self) -> Vec<Advertisement<'_>, A> {
        self.operational
            .iter()
            .map(|fabric| self.operational_advertisement(fabric))
            .chain(
                self.commissionable
                    .iter()
                    .map(|c| self.commissionable_advertisement(c)),
            )
            .take(A)
            .collect()
    }

    fn operational_advertisement<'s>(&'s self, fabric: &'s Operational) -> Advertisement<'s> {
        let (instance, subtype) = fabric;
        let mut a = Advertisement::new(
            instance,
            OPERATIONAL_SERVICE,
            &self.host,
            self.identity.port,
            self.operational_txt.finish(),
        );
        a.subtypes.push(subtype).ok();
        a.addresses = self.addresses.clone();
        a
    }

    fn commissionable_advertisement<'s>(&'s self, c: &'s Commissionable) -> Advertisement<'s> {
        let mut a = Advertisement::new(
            &c.instance,
            COMMISSIONABLE_SERVICE,
            &self.host,
            self.identity.port,
            c.txt.finish(),
        );
        a.subtypes = c.subtypes.labels().take(responder::SUBTYPES_MAX).collect();
        a.addresses = self.addresses.clone();
        a
    }

    /// Takes a message that arrived on port 5353, from anybody.
    ///
    /// Returns what to send straight back to `from`, if the answer goes there. One for the group
    /// is scheduled, and [`Advertiser::poll`] hands it out. A message that is not DNS, or asks
    /// nothing of this node, changes nothing (RFC 6762 §6: "it MUST NOT send any response").
    pub fn receive<'b>(
        &mut self,
        message: &[u8],
        from: &PeerAddr,
        now: Instant,
        buf: &'b mut [u8],
    ) -> Option<&'b [u8]> {
        let questions = Questions::decode(message).ok()?;
        // Answering a response is how two responders start talking to each other and do not stop.
        if questions.is_response() {
            self.watch(message, now);
            return None;
        }
        let legacy = from.port != MDNS_PORT;
        let probe = questions.is_probe();
        let delay = self.delay();

        let advertisements = self.advertisements();
        let mut back: Vec<(Records<'_>, Set), A> = Vec::new();
        let mut due = self.due;
        for (index, advertisement) in advertisements.iter().enumerate() {
            let records = Records::new(advertisement);
            let wanted = records.wanted(message);
            if wanted.records.is_empty() {
                continue;
            }
            let sent = self.sent.get(index).copied().flatten();
            let heard = sent.is_some_and(|sent| now < sent.saturating_add(HEARD_LATELY));
            if legacy || (!wanted.multicast && (heard || probe)) {
                back.push((records, wanted.records)).ok();
                continue;
            }
            let mut at = now;
            if wanted.records.intersects(Set::SHARED) && !probe {
                at = at.saturating_add(delay);
            }
            if let Some(sent) = sent {
                let least = if probe { DEFEND_INTERVAL } else { SECOND };
                at = at.max(sent.saturating_add(least));
            }
            if let Some(slot) = due.get_mut(index) {
                let (records, at) = match *slot {
                    Some(due) => (due.records | wanted.records, due.at.min(at)),
                    None => (wanted.records, at),
                };
                *slot = Some(Due { records, at });
            }
        }
        let form = if legacy {
            Form::Legacy(message)
        } else {
            Form::Response
        };
        let reply = responder::write(&back, form, buf).ok().flatten();
        drop(back);
        drop(advertisements);
        self.due = due;
        reply.map(|(bytes, _)| bytes)
    }

    /// 20–120 ms, different each time and on each node (RFC 6762 §6).
    fn delay(&mut self) -> Duration {
        // A step of Numerical Recipes' generator; nothing here has to be unpredictable.
        self.jitter = self
            .jitter
            .wrapping_mul(1_664_525)
            .wrapping_add(1_013_904_223);
        SHARED_DELAY.saturating_add(Duration::from_millis(u64::from(self.jitter >> 16) % 101))
    }

    /// Looks for the commissionable name in somebody else's response (RFC 6762 §9).
    fn watch(&mut self, message: &[u8], now: Instant) {
        let Some(c) = &self.commissionable else {
            return;
        };
        let Ok(records) = ResourceRecords::decode(message) else {
            return;
        };
        let name = Advertisement::new(&c.instance, COMMISSIONABLE_SERVICE, &self.host, 0, &[]);
        let taken = records
            .section(Section::Answer)
            .map_while(Result::ok)
            .any(|record| {
                // This node's own records come back to it, with its own host in them.
                record.name.is(&name.instance_name())
                    && record.ttl > 0
                    && matches!(record.data, Some(ReadData::Srv { target, .. })
                        if !target.is(&name.host_name()))
            });
        if taken && now >= self.redraw_at {
            self.conflict = true;
            self.redraw_at = now.saturating_add(REDRAW_INTERVAL);
        }
    }

    /// The next message for the group, if one is due. Call until it returns `None`.
    pub fn poll<'b>(&mut self, now: Instant, buf: &'b mut [u8]) -> Option<&'b [u8]> {
        // Goodbyes first: a renamed instance is gone before the new one is there.
        if !self.gone.is_empty() || self.gone_commissionable.is_some() {
            let gone = core::mem::take(&mut self.gone);
            let gone_commissionable = self.gone_commissionable.take();
            let advertisements: Vec<Advertisement<'_>, A> = gone
                .iter()
                .map(|fabric| self.operational_advertisement(fabric))
                .chain(
                    gone_commissionable
                        .iter()
                        .map(|c| self.commissionable_advertisement(c)),
                )
                .take(A)
                .collect();
            // The host stays, and with it its addresses.
            let entries: Vec<_, A> = advertisements
                .iter()
                .map(|a| (Records::new(a), Set::all().difference(Set::ADDRESSES)))
                .collect();
            if let Ok(Some((bytes, _))) = responder::write(&entries, Form::Goodbye, buf) {
                return Some(bytes);
            }
            return None;
        }

        if core::mem::take(&mut self.changed) {
            self.again = Some(now.saturating_add(SECOND));
            // The positions mean other advertisements now, and all of them are about to be sent.
            self.sent = [None; A];
            self.announce(now);
        } else if self.again.is_some_and(|at| at <= now) {
            self.again = None;
            self.announce(now);
        }

        let advertisements = self.advertisements();
        let mut entries: Vec<(Records<'_>, Set), A> = Vec::new();
        let mut from: Vec<usize, A> = Vec::new();
        for (index, advertisement) in advertisements.iter().enumerate() {
            if let Some(Some(due)) = self.due.get(index)
                && due.at <= now
            {
                entries
                    .push((Records::new(advertisement), due.records))
                    .ok();
                from.push(index).ok();
            }
        }
        // One that does not fit any message by itself would be tried for ever.
        let (bytes, done) = match responder::write(&entries, Form::Response, buf) {
            Ok(Some((bytes, done))) => (Some(bytes), done),
            _ => (None, entries.len()),
        };
        drop(entries);
        drop(advertisements);
        for index in from.iter().take(done) {
            if let Some(slot) = self.due.get_mut(*index) {
                *slot = None;
            }
            if let Some(slot) = self.sent.get_mut(*index) {
                *slot = Some(now);
            }
        }
        self.spoke |= bytes.is_some();
        bytes
    }

    fn announce(&mut self, at: Instant) {
        let count = self
            .operational
            .len()
            .saturating_add(usize::from(self.commissionable.is_some()));
        for (index, slot) in self.due.iter_mut().enumerate() {
            *slot = (index < count).then_some(Due {
                records: Set::all(),
                at,
            });
        }
    }

    /// When [`Advertiser::poll`] next has something to send.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.changed || !self.gone.is_empty() || self.gone_commissionable.is_some() {
            return Some(Instant::ZERO);
        }
        self.due
            .iter()
            .flatten()
            .map(|due| due.at)
            .chain(self.again)
            .min()
    }
}
