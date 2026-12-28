//! Turning a Matter advertisement into DNS records, and a query into a response
//! (Core §4.3, RFC 6762, RFC 6763).
//!
//! An [`Advertisement`] is the specification's record listing, as data:
//!
//! ```text
//! _matterc._udp.local.                    PTR   DD200C20D25AE5F7._matterc._udp.local.
//! _S3._sub._matterc._udp.local.           PTR   DD200C20D25AE5F7._matterc._udp.local.
//! _L840._sub._matterc._udp.local.         PTR   DD200C20D25AE5F7._matterc._udp.local.
//! _CM._sub._matterc._udp.local.           PTR   DD200C20D25AE5F7._matterc._udp.local.
//! DD200C20D25AE5F7._matterc._udp.local.   SRV   0 0 11111 B75AFB458ECD.local.
//! DD200C20D25AE5F7._matterc._udp.local.   TXT   "D=840" "CM=2"
//! B75AFB458ECD.local.                     AAAA  fe80::f515:576f:9783:3f30
//! ```
//!
//! — §4.3.1.14's own first example, which is also a test.
//!
//! This module says *what* a message holds: which records a question matches, which of those the
//! querier already knows, and what goes beside them. *When* one is sent is
//! [`Advertiser`](super::Advertiser)'s.
//!
//! # The cache-flush bit is not set on everything
//!
//! RFC 6762 §10.2's bit tells a receiver to discard everything it had for a name and type. A
//! responder sets it on records it is uniquely authoritative for — its own SRV, TXT and AAAA —
//! and **clears it on the shared PTRs**, where every Matter device on the link legitimately
//! owns `_matterc._udp.local.` Setting it there would tell every receiver to forget the other
//! devices, which is a way to make a link's worth of commissionable nodes disappear by
//! advertising on it.

use heapless::Vec;

use super::dns::{
    DnsWriter, FLAGS_RESPONSE, Questions, ReadData, Record, RecordData, RecordType,
    ResourceRecords, Section,
};
use super::{HOST_RECORD_TTL, LOCAL_DOMAIN, OTHER_RECORD_TTL, SUBTYPE_LABEL};
use crate::error::{Error, ErrorCode, Result};

/// How many subtypes one advertisement may carry.
///
/// §4.3.1.3 defines five for commissionable discovery — `_L`, `_S`, `_V`, `_T`, `_CM` — and
/// §4.3.2 two for operational. Six covers either with room to spare.
pub const SUBTYPES_MAX: usize = 6;

/// How many IPv6 addresses one advertisement may carry.
///
/// "Nodes SHALL publish AAAA records for all available IPv6 addresses upon which they are
/// willing to accept Matter commissioning messages" (§4.3.1.4) — a link-local, a global, and a
/// unique-local is the usual set.
pub const ADDRESSES_MAX: usize = 4;

/// One Matter service instance, as the records that describe it.
///
/// The label slices are borrowed, not owned: the instance name, the service type, the host
/// name and every subtype outlive the responder, and a record set that copied them would be a
/// second place for them to be wrong.
#[derive(Debug, Clone)]
pub struct Advertisement<'a> {
    /// The instance label — sixteen hex digits for commissionable discovery,
    /// `<compressed>-<node>` for operational.
    pub instance: &'a str,
    /// The service type, as its two labels: `["_matterc", "_udp"]` or `["_matter", "_tcp"]`.
    pub service: [&'a str; 2],
    /// The host name label, without the domain — §4.3.1.1's twelve or sixteen hex digits.
    pub host: &'a str,
    /// The port the service listens on.
    pub port: u16,
    /// The encoded TXT record.
    pub txt: &'a [u8],
    /// Subtype labels, each including its leading underscore: `_S3`, `_L840`, `_CM`, `_I…`.
    pub subtypes: Vec<&'a str, SUBTYPES_MAX>,
    /// Every IPv6 address the node accepts Matter messages on.
    pub addresses: Vec<[u8; 16], ADDRESSES_MAX>,
}

impl<'a> Advertisement<'a> {
    /// An advertisement with no subtypes and no addresses yet.
    #[must_use]
    pub fn new(
        instance: &'a str,
        service: [&'a str; 2],
        host: &'a str,
        port: u16,
        txt: &'a [u8],
    ) -> Self {
        Self {
            instance,
            service,
            host,
            port,
            txt,
            subtypes: Vec::new(),
            addresses: Vec::new(),
        }
    }

    /// Adds a subtype label.
    pub fn with_subtype(mut self, subtype: &'a str) -> Result<Self> {
        self.subtypes
            .push(subtype)
            .map_err(|_| Error::new(ErrorCode::NoSpace))?;
        Ok(self)
    }

    /// Adds an IPv6 address.
    pub fn with_address(mut self, address: [u8; 16]) -> Result<Self> {
        self.addresses
            .push(address)
            .map_err(|_| Error::new(ErrorCode::NoSpace))?;
        Ok(self)
    }

    /// `<service>.<proto>.local.` — the name a browse asks for.
    #[must_use]
    pub fn service_name(&self) -> [&'a str; 3] {
        [self.service[0], self.service[1], LOCAL_DOMAIN]
    }

    /// `<instance>.<service>.<proto>.local.` — the name an SRV and TXT hang off.
    #[must_use]
    pub fn instance_name(&self) -> [&'a str; 4] {
        [
            self.instance,
            self.service[0],
            self.service[1],
            LOCAL_DOMAIN,
        ]
    }

    /// `<host>.local.` — the name an AAAA hangs off.
    #[must_use]
    pub fn host_name(&self) -> [&'a str; 2] {
        [self.host, LOCAL_DOMAIN]
    }

    /// `<subtype>._sub.<service>.<proto>.local.` — RFC 6763 §7.1's subtype name.
    #[must_use]
    pub fn subtype_name(&self, subtype: &'a str) -> [&'a str; 5] {
        [
            subtype,
            SUBTYPE_LABEL,
            self.service[0],
            self.service[1],
            LOCAL_DOMAIN,
        ]
    }
}

/// A record of the advertisement, with the names it needs kept alive alongside it.
///
/// The label arrays have to live somewhere while a record borrows them, and a record set is
/// built and consumed within one call — so they live here, and [`Records`] is what a caller
/// iterates.
#[derive(Debug)]
pub struct Records<'a> {
    service: [&'a str; 3],
    instance: [&'a str; 4],
    host: [&'a str; 2],
    subtypes: Vec<[&'a str; 5], SUBTYPES_MAX>,
    advertisement: &'a Advertisement<'a>,
}

impl<'a> Records<'a> {
    /// Builds the name arrays for an advertisement.
    #[must_use]
    pub fn new(advertisement: &'a Advertisement<'a>) -> Self {
        let mut subtypes = Vec::new();
        for subtype in &advertisement.subtypes {
            let _ = subtypes.push(advertisement.subtype_name(subtype));
        }
        Self {
            service: advertisement.service_name(),
            instance: advertisement.instance_name(),
            host: advertisement.host_name(),
            subtypes,
            advertisement,
        }
    }

    /// The service PTR — what a browse for `_matterc._udp.local.` is answered with.
    ///
    /// Shared, so the cache-flush bit is clear: every Matter device on the link owns this name.
    #[must_use]
    pub fn service_ptr(&self) -> Record<'_> {
        Record {
            name: &self.service,
            kind: RecordType::Ptr,
            ttl: OTHER_RECORD_TTL,
            cache_flush: false,
            data: RecordData::Ptr(&self.instance),
        }
    }

    /// One PTR per subtype, each equally shared.
    pub fn subtype_ptrs(&self) -> impl Iterator<Item = Record<'_>> {
        self.subtypes.iter().map(|name| Record {
            name,
            kind: RecordType::Ptr,
            ttl: OTHER_RECORD_TTL,
            cache_flush: false,
            data: RecordData::Ptr(&self.instance),
        })
    }

    /// The SRV: priority 0, weight 0, the port, and the host.
    #[must_use]
    pub fn srv(&self) -> Record<'_> {
        Record {
            name: &self.instance,
            kind: RecordType::Srv,
            ttl: HOST_RECORD_TTL,
            cache_flush: true,
            data: RecordData::Srv {
                port: self.advertisement.port,
                target: &self.host,
            },
        }
    }

    /// The TXT record.
    #[must_use]
    pub fn txt(&self) -> Record<'_> {
        Record {
            name: &self.instance,
            kind: RecordType::Txt,
            // RFC 6762 §10 puts TXT with the long-lived records: it does not go stale when an
            // address changes, and a Matter TXT changes only when the node's state does.
            ttl: OTHER_RECORD_TTL,
            cache_flush: true,
            data: RecordData::Txt(self.advertisement.txt),
        }
    }

    /// One AAAA per address.
    pub fn addresses(&self) -> impl Iterator<Item = Record<'_>> {
        self.advertisement.addresses.iter().map(|address| Record {
            name: &self.host,
            kind: RecordType::Aaaa,
            ttl: HOST_RECORD_TTL,
            cache_flush: true,
            data: RecordData::Aaaa(*address),
        })
    }

    /// Which records `query` asks for, less those it says it knows.
    ///
    /// A question that does not decode ends the search: what came before it still counts.
    pub(crate) fn wanted(&self, query: &[u8]) -> Wanted {
        let mut wanted = Wanted::default();
        let Ok(questions) = Questions::decode(query) else {
            return wanted;
        };
        for question in questions.map_while(Result::ok) {
            let mut matched = Set::empty();
            if RecordType::Ptr.answers(question.kind) {
                if question.name.is(&self.service) {
                    matched |= Set::SERVICE;
                }
                for (index, subtype) in self.subtypes.iter().enumerate() {
                    if question.name.is(subtype) {
                        matched |= Set::subtype(index);
                    }
                }
            }
            if question.name.is(&self.instance) {
                if RecordType::Srv.answers(question.kind) {
                    matched |= Set::SRV;
                }
                if RecordType::Txt.answers(question.kind) {
                    matched |= Set::TXT;
                }
            }
            if question.name.is(&self.host)
                && RecordType::Aaaa.answers(question.kind)
                && !self.advertisement.addresses.is_empty()
            {
                matched |= Set::ADDRESSES;
            }
            wanted.records |= matched;
            wanted.multicast |= !matched.is_empty() && !question.unicast;
        }
        if !wanted.records.is_empty() {
            wanted.records = wanted.records.difference(self.known(query));
        }
        wanted
    }

    /// RFC 6762 §7.1's known answers: the records the querier listed "with an RR TTL at least half
    /// the correct value".
    fn known(&self, query: &[u8]) -> Set {
        let mut known = Set::empty();
        let mut addresses = 0usize;
        let Ok(records) = ResourceRecords::decode(query) else {
            return known;
        };
        for record in records.section(Section::Answer).map_while(Result::ok) {
            let fresh = |ttl: u32| record.ttl >= ttl / 2;
            match record.data {
                Some(ReadData::Ptr(target))
                    if fresh(OTHER_RECORD_TTL) && target.is(&self.instance) =>
                {
                    if record.name.is(&self.service) {
                        known |= Set::SERVICE;
                    }
                    for (index, subtype) in self.subtypes.iter().enumerate() {
                        if record.name.is(subtype) {
                            known |= Set::subtype(index);
                        }
                    }
                }
                Some(ReadData::Srv { port, target })
                    if fresh(HOST_RECORD_TTL)
                        && record.name.is(&self.instance)
                        && port == self.advertisement.port
                        && target.is(&self.host) =>
                {
                    known |= Set::SRV;
                }
                Some(ReadData::Txt(bytes))
                    if fresh(OTHER_RECORD_TTL)
                        && record.name.is(&self.instance)
                        && bytes == self.advertisement.txt =>
                {
                    known |= Set::TXT;
                }
                Some(ReadData::Aaaa(address))
                    if fresh(HOST_RECORD_TTL)
                        && record.name.is(&self.host)
                        && self.advertisement.addresses.contains(&address) =>
                {
                    addresses = addresses.saturating_add(1);
                }
                _ => {}
            }
        }
        if addresses >= self.advertisement.addresses.len() {
            known |= Set::ADDRESSES;
        }
        known
    }

    /// The records of `which`, in the order §4.3.1.14 lists them. The addresses are not among
    /// them: several advertisements share one host, and its addresses go in once.
    fn chosen(&self, which: Set) -> impl Iterator<Item = Record<'_>> {
        which
            .contains(Set::SERVICE)
            .then(|| self.service_ptr())
            .into_iter()
            .chain(
                self.subtype_ptrs()
                    .enumerate()
                    .filter(move |(index, _)| which.contains(Set::subtype(*index)))
                    .map(|(_, record)| record),
            )
            .chain(which.contains(Set::SRV).then(|| self.srv()))
            .chain(which.contains(Set::TXT).then(|| self.txt()))
    }
}

bitflags::bitflags! {
    /// Some of an advertisement's records.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub(crate) struct Set: u16 {
        const SERVICE = 1 << 0;
        /// The first of [`SUBTYPES_MAX`] bits, one per subtype.
        const SUBTYPE_0 = 1 << 1;
        const SRV = 1 << 7;
        const TXT = 1 << 8;
        const ADDRESSES = 1 << 9;
        /// Everything whose owner name other nodes own too.
        const SHARED = 0b0111_1111;
    }
}

impl Set {
    /// The bit of one subtype.
    fn subtype(index: usize) -> Self {
        if index < SUBTYPES_MAX {
            Self::from_bits_retain(Self::SUBTYPE_0.bits() << index)
        } else {
            Self::empty()
        }
    }
}

/// What a query wants of one advertisement.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Wanted {
    /// The records.
    pub records: Set,
    /// Whether any of them was asked for without RFC 6762 §5.4's unicast-response bit.
    pub multicast: bool,
}

/// How a message is sent, where that changes what is in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Form<'q> {
    /// To the group, or to a querier that takes part in Multicast DNS.
    Response,
    /// RFC 6762 §6.7: to a plain resolver, answering this query.
    Legacy(&'q [u8]),
    /// RFC 6762 §10.1: the records are going away.
    Goodbye,
}

/// The longest a plain resolver should keep an answer (RFC 6762 §6.7).
const LEGACY_TTL: u32 = 10;

impl Form<'_> {
    fn apply<'r>(self, mut record: Record<'r>) -> Record<'r> {
        match self {
            Self::Response => {}
            Self::Legacy(_) => {
                record.ttl = record.ttl.min(LEGACY_TTL);
                record.cache_flush = false;
            }
            Self::Goodbye => record.ttl = 0,
        }
        record
    }
}

/// Writes a response with the chosen records of each advertisement.
///
/// Returns the message, and how many of the entries it holds in full: a message that is too
/// small for all of them ends early, and the caller sends the rest in another. `None` when it
/// holds none.
pub(crate) fn write<'b>(
    entries: &[(Records<'_>, Set)],
    form: Form<'_>,
    buf: &'b mut [u8],
) -> Result<Option<(&'b [u8], usize)>> {
    let mut writer = DnsWriter::new(buf)?;
    let mut id = 0;
    if let Form::Legacy(query) = form {
        id = Questions::decode(query)?.id();
        writer.repeat_questions(query)?;
    }
    let mut done = 0usize;
    let mut hosts: Option<&Records<'_>> = None;
    'entries: for (records, which) in entries {
        for record in records.chosen(*which) {
            if writer.answer(&form.apply(record)).is_err() {
                break 'entries;
            }
        }
        // Every advertisement of a node has the same host.
        if which.contains(Set::ADDRESSES) && hosts.is_none() {
            for record in records.addresses() {
                if writer.answer(&form.apply(record)).is_err() {
                    break 'entries;
                }
            }
            hosts = Some(records);
        }
        done = done.saturating_add(1);
    }
    if done == 0 {
        return Ok(None);
    }
    // RFC 6762 §6.2: what the querier will ask for next. A PTR answer implies the SRV and TXT;
    // either of those implies the addresses. It turns three round trips into one, and it is
    // optional: what does not fit is left out.
    for (records, which) in entries.iter().take(done) {
        if form == Form::Goodbye {
            break;
        }
        if which.intersects(Set::SHARED) {
            let beside = (Set::SRV | Set::TXT).difference(*which);
            for record in records.chosen(beside) {
                let _ = writer.additional(&form.apply(record));
            }
        }
        if which.intersects(Set::SHARED | Set::SRV) && hosts.is_none() {
            for record in records.addresses() {
                let _ = writer.additional(&form.apply(record));
            }
            hosts = Some(records);
        }
    }
    writer
        .finish(id, FLAGS_RESPONSE)
        .map(|bytes| Some((bytes, done)))
}
