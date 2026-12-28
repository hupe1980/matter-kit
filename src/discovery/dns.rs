//! DNS messages, as much of them as Matter's DNS-SD needs (RFC 1035, RFC 6762).
//!
//! Matter "requires no modifications to IETF Standard DNS-SD" (§4.3), so this is ordinary
//! DNS on the wire: a header, questions, and resource records, with names as sequences of
//! length-prefixed labels.
//!
//! # Names are slices of labels, not strings
//!
//! `DD200C20D25AE5F7._matterc._udp.local.` is four labels, and nothing here ever joins them
//! into a string. That is not only to avoid allocating: the wire format is label-by-label,
//! compression points *at* a label boundary, and a dotted string would have to be split again
//! at every one of those points — reintroducing the question of what a dot inside a label
//! means. A DNS-SD instance name may legitimately contain dots.
//!
//! # Compression is what makes a response fit
//!
//! A Matter commissionable advertisement is four PTR records, an SRV, a TXT and an AAAA, all
//! naming `…_matterc._udp.local.` I RFC 1035 §4.1.4's pointers turn every repeat of that
//! suffix into two octets. [`DnsWriter`] remembers the names it has written and emits the
//! longest suffix match it can, which is the difference between a response that fits one
//! datagram and one that does not.
//!
//! # Reading is hostile-input territory
//!
//! A compression pointer can point anywhere, including backwards into itself — the classic
//! decompression loop. [`Name`] refuses any pointer that does not point strictly backwards,
//! which makes a cycle impossible rather than merely bounded.
//!
//! A name that was read stays in the message: [`Name`] is where it starts, and comparing walks
//! it. Any name RFC 1035 allows can therefore be read, however many labels it has. A query for
//! this node often shares its message with questions about somebody else's names.

use heapless::Vec;

use crate::error::{Error, ErrorCode, Result, bail};

/// The IANA record types Matter's DNS-SD uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u16)]
#[non_exhaustive]
pub enum RecordType {
    /// `A` — an IPv4 address. Matter does not use IPv4, but a query may still ask.
    A = 1,
    /// `PTR` — a service instance, or a subtype's member.
    Ptr = 12,
    /// `TXT` — the key/value pairs of §4.3.4.
    Txt = 16,
    /// `AAAA` — an IPv6 address. "Matter software discovering other Matter instances SHALL
    /// process DNS AAAA (IPv6 address) records" (§4.3).
    Aaaa = 28,
    /// `SRV` — priority, weight, port and target host.
    Srv = 33,
    /// `NSEC` — "this name has these types and no others", RFC 6762 §6.1's way of saying
    /// "there is no AAAA here" without silence.
    Nsec = 47,
    /// `ANY` — only ever a *question* type. RFC 6762 §6 makes it the ordinary way to ask for
    /// everything a responder knows about one name.
    Any = 255,
}

impl RecordType {
    /// The wire value.
    #[must_use]
    pub const fn value(self) -> u16 {
        self as u16
    }

    /// Decodes a wire value, or `None` for a type this crate does not model.
    ///
    /// An unknown type is not an error: a responder simply has no records of it, and RFC 6762
    /// §6 says "if the responder has no records that answer the question, it MUST NOT send
    /// any response".
    #[must_use]
    pub const fn from_value(value: u16) -> Option<Self> {
        match value {
            1 => Some(Self::A),
            12 => Some(Self::Ptr),
            16 => Some(Self::Txt),
            28 => Some(Self::Aaaa),
            33 => Some(Self::Srv),
            47 => Some(Self::Nsec),
            255 => Some(Self::Any),
            _ => None,
        }
    }

    /// Whether a record of this type answers a question of `asked`.
    ///
    /// `ANY` matches everything; otherwise the types must be equal.
    #[must_use]
    pub const fn answers(self, asked: Self) -> bool {
        matches!(asked, Self::Any) || (self as u16) == (asked as u16)
    }
}

/// `IN` — the Internet class, the only one Matter uses.
pub const CLASS_IN: u16 = 1;

/// RFC 6762 §10.2's cache-flush bit, the top bit of a resource record's class.
///
/// "the most significant bit of the rrclass for a record in a Multicast DNS response message
/// is the cache-flush bit" — it tells a receiver to discard everything it already had for
/// this name and type. A responder sets it on records it is authoritative for, which for a
/// Matter node is all of them except the shared PTRs.
pub const CACHE_FLUSH: u16 = 0x8000;

/// RFC 6762 §5.4's unicast-response bit, the top bit of a question's class.
///
/// "a special bit in the rrclass field of the question … indicating that the querier is
/// willing to accept unicast replies". A responder that honours it sends one datagram back to
/// the asker rather than to the whole link.
pub const UNICAST_RESPONSE: u16 = 0x8000;

/// The longest label RFC 1035 §2.3.4 admits.
pub const LABEL_MAX: usize = 63;

/// The longest name, counting each label's length octet and the root's (RFC 1035 §2.3.4).
pub const NAME_MAX: usize = 255;

/// How many compression pointers may be followed before the message is declared malformed.
///
/// Each pointer must go strictly backwards, so a cycle is already impossible; this bounds the
/// *work* a hostile message can cause.
const POINTER_LIMIT: usize = 16;

/// A domain name inside a message.
///
/// Two names are equal when their labels are, ignoring case: RFC 1035 §2.3.3, which RFC 6762 §16
/// repeats for Multicast DNS. A responder that compared bytes would miss a query for
/// `_MATTERC._UDP.local.`, which a querier may send.
#[derive(Clone, Copy)]
pub struct Name<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Name<'a> {
    /// Reads the name at `at`, following compression pointers.
    ///
    /// Returns the name and the offset just past it *in the original stream* — which is not
    /// where the name ended if a pointer was followed.
    pub fn decode(buf: &'a [u8], at: usize) -> Result<(Self, usize)> {
        let mut labels = Labels::new(buf, at);
        let mut length = 1usize;
        while let Some(label) = labels.advance()? {
            // The label and its length octet.
            length = length.saturating_add(label.len()).saturating_add(1);
            if length > NAME_MAX {
                bail!(DnsMalformed)
            }
        }
        Ok((Self { buf, at }, labels.end.unwrap_or(labels.cursor)))
    }

    /// The labels, outermost first.
    pub fn labels(&self) -> impl Iterator<Item = &'a [u8]> + use<'a> {
        let mut labels = Labels::new(self.buf, self.at);
        // `decode` walked it once, so there is no error left to meet.
        core::iter::from_fn(move || labels.advance().ok().flatten())
    }

    /// Whether this is the name with these labels, ignoring case.
    #[must_use]
    pub fn is(&self, labels: &[&str]) -> bool {
        self.labels()
            .map(Some)
            .chain(core::iter::once(None))
            .zip(labels.iter().map(Some).chain(core::iter::once(None)))
            .all(|pair| match pair {
                (Some(a), Some(b)) => a.eq_ignore_ascii_case(b.as_bytes()),
                (None, None) => true,
                _ => false,
            })
    }
}

impl PartialEq for Name<'_> {
    fn eq(&self, other: &Self) -> bool {
        let mut theirs = other.labels();
        self.labels()
            .all(|a| theirs.next().is_some_and(|b| a.eq_ignore_ascii_case(b)))
            && theirs.next().is_none()
    }
}

impl Eq for Name<'_> {}

impl core::fmt::Display for Name<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for label in self.labels() {
            for octet in label {
                write!(f, "{}", core::ascii::escape_default(*octet))?;
            }
            f.write_str(".")?;
        }
        Ok(())
    }
}

impl core::fmt::Debug for Name<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(self, f)
    }
}

/// Walks a name label by label.
struct Labels<'a> {
    buf: &'a [u8],
    cursor: usize,
    /// Where the name ends in the stream, once a pointer has left it.
    end: Option<usize>,
    jumps: usize,
}

impl<'a> Labels<'a> {
    const fn new(buf: &'a [u8], at: usize) -> Self {
        Self {
            buf,
            cursor: at,
            end: None,
            jumps: 0,
        }
    }

    /// The next label, or `None` at the root.
    fn advance(&mut self) -> Result<Option<&'a [u8]>> {
        loop {
            let length = *self.buf.get(self.cursor).ok_or_else(truncated)?;
            let next = self.cursor.checked_add(1).ok_or_else(malformed)?;
            match length & 0xC0 {
                0x00 if length == 0 => {
                    self.cursor = next;
                    return Ok(None);
                }
                0x00 => {
                    let stop = next
                        .checked_add(usize::from(length))
                        .ok_or_else(malformed)?;
                    let label = self.buf.get(next..stop).ok_or_else(truncated)?;
                    self.cursor = stop;
                    return Ok(Some(label));
                }
                0xC0 => {
                    // RFC 1035 §4.1.4: a two-octet pointer, fourteen bits of offset.
                    let low = *self.buf.get(next).ok_or_else(truncated)?;
                    let target = (usize::from(length & 0x3F) << 8) | usize::from(low);
                    // Each jump has to reach a smaller offset, so there is no loop to be in.
                    if target >= self.cursor {
                        bail!(DnsMalformed)
                    }
                    self.jumps = self.jumps.saturating_add(1);
                    if self.jumps > POINTER_LIMIT {
                        bail!(DnsMalformed)
                    }
                    if self.end.is_none() {
                        self.end = Some(next.checked_add(1).ok_or_else(malformed)?);
                    }
                    self.cursor = target;
                }
                // 0x40 and 0x80 are reserved (RFC 6891 retired the one that used 0x40).
                _ => bail!(DnsMalformed),
            }
        }
    }
}

fn truncated() -> Error {
    Error::new(ErrorCode::DnsTruncated)
}

fn malformed() -> Error {
    Error::new(ErrorCode::DnsMalformed)
}

/// One resource record, as a responder holds it before encoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Record<'a> {
    /// The owner name, as labels.
    pub name: &'a [&'a str],
    /// The record type.
    pub kind: RecordType,
    /// Seconds. RFC 6762 §10: 120 for host records, 4500 for the rest.
    pub ttl: u32,
    /// RFC 6762 §10.2's cache-flush bit.
    ///
    /// Set for records a responder is uniquely authoritative for — its SRV, TXT and AAAA —
    /// and **clear** for the shared PTRs, where several devices legitimately own the same
    /// name. Setting it on a PTR would tell every receiver to forget the other devices on the
    /// link.
    pub cache_flush: bool,
    /// The record's data.
    pub data: RecordData<'a>,
}

/// The RDATA of the record types Matter's DNS-SD uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordData<'a> {
    /// `PTR` — a target name.
    Ptr(&'a [&'a str]),
    /// `SRV` — priority, weight, port, target. Matter always uses priority 0 and weight 0.
    Srv {
        /// The port the service listens on. §4.3.1.14: "services are not constrained to use a
        /// single predetermined well-known port."
        port: u16,
        /// The target host name.
        target: &'a [&'a str],
    },
    /// `TXT` — the encoded key/value strings.
    Txt(&'a [u8]),
    /// `AAAA` — a 128-bit address.
    Aaaa([u8; 16]),
    /// `A` — a 32-bit address. Matter never publishes one; it is here so a reader can skip it.
    A([u8; 4]),
}

impl RecordData<'_> {
    /// The record type this data belongs to.
    #[must_use]
    pub const fn kind(&self) -> RecordType {
        match self {
            Self::Ptr(_) => RecordType::Ptr,
            Self::Srv { .. } => RecordType::Srv,
            Self::Txt(_) => RecordType::Txt,
            Self::Aaaa(_) => RecordType::Aaaa,
            Self::A(_) => RecordType::A,
        }
    }
}

/// How many name suffixes a writer remembers for compression.
///
/// Compression only pays for a suffix that repeats: the domain, the service, the host and the
/// instance. One that is not remembered is written out again, which costs octets and nothing
/// else.
const COMPRESSION_SLOTS: usize = 16;

/// Writes a DNS message, compressing names as it goes.
///
/// The compression is RFC 1035 §4.1.4's: a name whose *suffix* has already been written is
/// emitted as its own leading labels followed by a two-octet pointer to that suffix. For a
/// Matter commissionable response — four PTRs, an SRV, a TXT and an AAAA, all ending in
/// `_matterc._udp.local.` — that is the difference between fitting one datagram and not.
pub struct DnsWriter<'a, 'n> {
    buf: &'a mut [u8],
    at: usize,
    /// `(offset, labels)` for every name suffix written so far.
    seen: Vec<(u16, &'n [&'n str]), COMPRESSION_SLOTS>,
    counts: [u16; 4],
}

impl<'a, 'n> DnsWriter<'a, 'n> {
    /// Starts a message with a twelve-octet header, to be filled in by [`DnsWriter::finish`].
    pub fn new(buf: &'a mut [u8]) -> Result<Self> {
        if buf.len() < HEADER_LEN {
            bail!(NoSpace)
        }
        let mut writer = Self {
            buf,
            at: 0,
            seen: Vec::new(),
            counts: [0; 4],
        };
        // The header is written last, once the counts are known — but the space has to be
        // reserved first, because every compression offset is relative to the message start.
        writer.at = HEADER_LEN;
        Ok(writer)
    }

    /// Repeats the questions of `query`, which RFC 6762 §6.7 asks of a legacy response.
    ///
    /// They go where they were, directly after the header, so a pointer between them still
    /// points at the same thing.
    pub fn repeat_questions(&mut self, query: &[u8]) -> Result<()> {
        if self.at != HEADER_LEN {
            bail!(InvalidState)
        }
        let end = ResourceRecords::decode(query)?.at;
        self.bytes(query.get(HEADER_LEN..end).ok_or_else(truncated)?)?;
        if let (Some(slot), Some(&[high, low])) = (
            self.counts.get_mut(0),
            query.get(4..6).and_then(|n| n.first_chunk()),
        ) {
            *slot = u16::from_be_bytes([high, low]);
        }
        Ok(())
    }

    /// Writes a question.
    ///
    /// Questions come before answers; a writer that has already written an answer refuses,
    /// because the header's counts would no longer describe the message.
    pub fn question(&mut self, name: &'n [&'n str], kind: RecordType, unicast: bool) -> Result<()> {
        if self.counts.get(1).copied().unwrap_or(0) != 0 {
            bail!(InvalidState)
        }
        self.name(name)?;
        self.u16(kind.value())?;
        self.u16(if unicast {
            CLASS_IN | UNICAST_RESPONSE
        } else {
            CLASS_IN
        })?;
        self.bump(0)
    }

    /// Writes a record into the Answer section.
    ///
    /// One that does not fit is an error that leaves the message as it was.
    pub fn answer(&mut self, record: &Record<'n>) -> Result<()> {
        // The sections follow each other on the wire.
        if self.counts.get(3).copied().unwrap_or(0) != 0 {
            bail!(InvalidState)
        }
        self.record(record)?;
        self.bump(1)
    }

    /// Writes a record into the Additional section.
    ///
    /// RFC 6762 §6.2: a responder "SHOULD include in the Additional Section" the records a
    /// querier will need next — the SRV and TXT for a PTR it answered, the AAAA for an SRV.
    /// Doing so is what turns a three-round-trip discovery into one.
    ///
    /// One that does not fit is an error that leaves the message as it was.
    pub fn additional(&mut self, record: &Record<'n>) -> Result<()> {
        self.record(record)?;
        self.bump(3)
    }

    /// How many records are in each section: questions, answers, authority, additional.
    #[must_use]
    pub const fn counts(&self) -> [u16; 4] {
        self.counts
    }

    /// Fills in the header and returns the message.
    ///
    /// `id` is the transaction id, which RFC 6762 §18.1 makes zero for an unsolicited
    /// announcement and the query's id for a response to one.
    pub fn finish(self, id: u16, flags: u16) -> Result<&'a [u8]> {
        let header = [
            id.to_be_bytes(),
            flags.to_be_bytes(),
            self.counts.first().copied().unwrap_or(0).to_be_bytes(),
            self.counts.get(1).copied().unwrap_or(0).to_be_bytes(),
            self.counts.get(2).copied().unwrap_or(0).to_be_bytes(),
            self.counts.get(3).copied().unwrap_or(0).to_be_bytes(),
        ];
        let slot = self.buf.get_mut(..HEADER_LEN).ok_or_else(no_space)?;
        for (index, pair) in header.iter().enumerate() {
            let start = index.saturating_mul(2);
            let end = start.saturating_add(2);
            if let Some(target) = slot.get_mut(start..end) {
                target.copy_from_slice(pair);
            }
        }
        self.buf.get(..self.at).ok_or_else(no_space)
    }

    fn bump(&mut self, section: usize) -> Result<()> {
        let slot = self.counts.get_mut(section).ok_or_else(malformed)?;
        *slot = slot.checked_add(1).ok_or_else(no_space)?;
        Ok(())
    }

    fn record(&mut self, record: &Record<'n>) -> Result<()> {
        let (at, seen) = (self.at, self.seen.len());
        let written = self.try_record(record);
        if written.is_err() {
            self.at = at;
            self.seen.truncate(seen);
        }
        written
    }

    fn try_record(&mut self, record: &Record<'n>) -> Result<()> {
        self.name(record.name)?;
        self.u16(record.data.kind().value())?;
        self.u16(if record.cache_flush {
            CLASS_IN | CACHE_FLUSH
        } else {
            CLASS_IN
        })?;
        self.u32(record.ttl)?;
        // RDLENGTH is not known until the RDATA is written, and the RDATA may itself contain a
        // compressed name — so the length is written as a placeholder and patched.
        let length_at = self.at;
        self.u16(0)?;
        let start = self.at;
        match record.data {
            RecordData::Ptr(target) => self.name(target)?,
            RecordData::Srv { port, target } => {
                // Priority and weight are both zero: Matter advertises one instance per
                // service, so there is nothing to prioritise between.
                self.u16(0)?;
                self.u16(0)?;
                self.u16(port)?;
                // RFC 2782 says an SRV target must not be compressed; RFC 6762 §18.14 says
                // Multicast DNS responders MAY compress it, and every deployed one does.
                self.name(target)?;
            }
            RecordData::Txt(bytes) => self.bytes(bytes)?,
            RecordData::Aaaa(address) => self.bytes(&address)?,
            RecordData::A(address) => self.bytes(&address)?,
        }
        let length = self.at.checked_sub(start).ok_or_else(malformed)?;
        let length = u16::try_from(length).map_err(|_| no_space())?;
        if let Some(slot) = self.buf.get_mut(length_at..length_at.saturating_add(2)) {
            slot.copy_from_slice(&length.to_be_bytes());
        }
        Ok(())
    }

    /// Writes a name, compressing against the longest suffix already written.
    ///
    /// Label by label: at each position, ask whether the *remaining* suffix has been written
    /// before. If it has, emit a pointer to it and stop — the labels before it are already on
    /// the wire, because this loop put them there. Writing them again is the mistake that
    /// makes a message decode to a name with every label doubled.
    fn name(&mut self, labels: &'n [&'n str]) -> Result<()> {
        for skip in 0..labels.len() {
            let tail = labels.get(skip..).unwrap_or(&[]);
            if let Some(offset) = self.find(tail) {
                return self.u16(0xC000 | offset);
            }
            // Not found: remember where this suffix will start, then write its first label.
            let offset = u16::try_from(self.at).ok();
            // RFC 1035's pointer is fourteen bits, so a name past 0x3FFF cannot be pointed at.
            // Recording it anyway would emit a pointer with the top bits truncated.
            if let Some(offset) = offset.filter(|value| *value < 0x4000) {
                let _ = self.seen.push((offset, tail));
            }
            let label = labels.get(skip).ok_or_else(malformed)?;
            self.label(label)?;
        }
        self.byte(0)
    }

    fn find(&self, tail: &[&str]) -> Option<u16> {
        self.seen
            .iter()
            .find(|(_, seen)| {
                seen.len() == tail.len()
                    && seen
                        .iter()
                        .zip(tail.iter())
                        .all(|(a, b)| a.as_bytes().eq_ignore_ascii_case(b.as_bytes()))
            })
            .map(|(offset, _)| *offset)
    }

    fn label(&mut self, label: &str) -> Result<()> {
        let bytes = label.as_bytes();
        if bytes.is_empty() || bytes.len() > LABEL_MAX {
            bail!(InvalidArgument)
        }
        self.byte(u8::try_from(bytes.len()).map_err(|_| no_space())?)?;
        self.bytes(bytes)
    }

    fn byte(&mut self, value: u8) -> Result<()> {
        self.bytes(&[value])
    }

    fn u16(&mut self, value: u16) -> Result<()> {
        self.bytes(&value.to_be_bytes())
    }

    fn u32(&mut self, value: u32) -> Result<()> {
        self.bytes(&value.to_be_bytes())
    }

    fn bytes(&mut self, value: &[u8]) -> Result<()> {
        let end = self.at.checked_add(value.len()).ok_or_else(no_space)?;
        let slot = self.buf.get_mut(self.at..end).ok_or_else(no_space)?;
        slot.copy_from_slice(value);
        self.at = end;
        Ok(())
    }
}

/// The twelve-octet DNS header (RFC 1035 §4.1.1).
pub const HEADER_LEN: usize = 12;

/// `QR | AA` — the flags on a Multicast DNS response (RFC 6762 §18.2, §18.4).
///
/// "In response messages the Authoritative Answer bit MUST be set to one", and multicast DNS
/// has no notion of a non-authoritative answer.
pub const FLAGS_RESPONSE: u16 = 0x8400;

/// The flags on a Multicast DNS query: all zero (RFC 6762 §18.1–18.11).
pub const FLAGS_QUERY: u16 = 0x0000;

fn no_space() -> Error {
    Error::new(ErrorCode::NoSpace)
}

/// One question read from a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Question<'a> {
    /// The name asked about.
    pub name: Name<'a>,
    /// The type asked for. `ANY` is ordinary in Multicast DNS.
    pub kind: RecordType,
    /// RFC 6762 §5.4's unicast-response bit.
    pub unicast: bool,
}

/// Reads the questions from a DNS message.
///
/// The records after them — the answers the querier already knows — are
/// [`ResourceRecords`]'s.
#[derive(Debug, Clone)]
pub struct Questions<'a> {
    buf: &'a [u8],
    at: usize,
    left: u16,
}

impl<'a> Questions<'a> {
    /// Reads a message's header and positions at its first question.
    pub fn decode(buf: &'a [u8]) -> Result<Self> {
        let header = buf.get(..HEADER_LEN).ok_or_else(truncated)?;
        let count = u16::from_be_bytes([
            header.get(4).copied().ok_or_else(truncated)?,
            header.get(5).copied().ok_or_else(truncated)?,
        ]);
        Ok(Self {
            buf,
            at: HEADER_LEN,
            left: count,
        })
    }

    /// The message's transaction id.
    #[must_use]
    pub fn id(&self) -> u16 {
        u16::from_be_bytes([
            self.buf.first().copied().unwrap_or(0),
            self.buf.get(1).copied().unwrap_or(0),
        ])
    }

    /// Whether this message is a response — RFC 1035's `QR` bit.
    ///
    /// A responder ignores responses: RFC 6762 §6 has it answer queries only, and answering a
    /// response would be an easy way to make two devices talk to each other forever.
    #[must_use]
    pub fn is_response(&self) -> bool {
        self.buf.get(2).copied().unwrap_or(0) & 0x80 != 0
    }
}

impl Questions<'_> {
    /// Whether this is a probe (RFC 6762 §8.1): a query with a proposed record in its Authority
    /// Section, from a node about to use the name it asks for.
    #[must_use]
    pub fn is_probe(&self) -> bool {
        !self.is_response() && self.buf.get(8..10).is_some_and(|count| count != [0, 0])
    }
}

impl<'a> Iterator for Questions<'a> {
    type Item = Result<Question<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.left == 0 {
            return None;
        }
        self.left = self.left.saturating_sub(1);
        Some(self.read())
    }
}

impl<'a> Questions<'a> {
    fn read(&mut self) -> Result<Question<'a>> {
        let (name, after) = Name::decode(self.buf, self.at)?;
        let kind_at = after;
        let class_at = kind_at.checked_add(2).ok_or_else(malformed)?;
        let end = class_at.checked_add(2).ok_or_else(malformed)?;
        let kind = u16::from_be_bytes([
            self.buf.get(kind_at).copied().ok_or_else(truncated)?,
            self.buf
                .get(kind_at.saturating_add(1))
                .copied()
                .ok_or_else(truncated)?,
        ]);
        let class = u16::from_be_bytes([
            self.buf.get(class_at).copied().ok_or_else(truncated)?,
            self.buf
                .get(class_at.saturating_add(1))
                .copied()
                .ok_or_else(truncated)?,
        ]);
        self.at = end;
        // A question for a class other than IN is not for us. It is not an error either —
        // "if the responder has no records that answer the question, it MUST NOT send any
        // response" — so it decodes as a type nothing matches.
        let kind = if class & !UNICAST_RESPONSE == CLASS_IN {
            RecordType::from_value(kind)
        } else {
            None
        };
        Ok(Question {
            name,
            kind: kind.unwrap_or(RecordType::Nsec),
            unicast: class & UNICAST_RESPONSE != 0,
        })
    }
}

/// Which section of a message a record was read from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Section {
    /// Answer — what the message asserts.
    Answer,
    /// Authority — for a probe query, the records the prober wants to own (RFC 6762 §8.2).
    Authority,
    /// Additional — what the sender thinks the receiver will want next (§6.2).
    Additional,
}

/// One resource record read from a message.
///
/// Everything is borrowed from the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReadRecord<'a> {
    /// Which section the record came from.
    pub section: Section,
    /// The record class, with RFC 6762 §10.2's cache-flush bit masked off.
    pub class: u16,
    /// The owner name.
    pub name: Name<'a>,
    /// The record type, or `None` for one this crate does not model.
    ///
    /// Not an error: "Nodes SHALL silently ignore TXT record keys that they do not recognize"
    /// is the same spirit as ignoring a record type, and a responder on the link may publish
    /// anything.
    pub kind: Option<RecordType>,
    /// Seconds. Zero is RFC 6762 §10.1's goodbye — "this record is going away".
    pub ttl: u32,
    /// RFC 6762 §10.2's cache-flush bit.
    pub cache_flush: bool,
    /// The decoded data, for the types this crate models.
    pub data: Option<ReadData<'a>>,
}

/// The decoded RDATA of a read record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadData<'a> {
    /// `PTR` — the target name.
    Ptr(Name<'a>),
    /// `SRV` — the port and the target host.
    Srv {
        /// The advertised port.
        port: u16,
        /// The target host name.
        target: Name<'a>,
    },
    /// `TXT` — the raw key/value strings, to be read with
    /// [`TxtReader`](crate::discovery::txt::TxtReader).
    Txt(&'a [u8]),
    /// `AAAA` — an IPv6 address.
    Aaaa([u8; 16]),
    /// `A` — an IPv4 address. Matter "does not use IPv4"; a reader still has to step over one.
    A([u8; 4]),
}

/// Reads the resource records of a message, in wire order across all three sections.
///
/// A Matter commissioner needs this: a `_matterc._udp` browse answers with a PTR, and the
/// Additional section carries the SRV, TXT and AAAA that turn it into an address and a port.
#[derive(Debug, Clone)]
pub struct ResourceRecords<'a> {
    buf: &'a [u8],
    at: usize,
    /// How many records remain in each of Answer, Authority and Additional, in wire order.
    left: [u32; 3],
    /// Set once a record failed to decode: the cursor is no longer at a record boundary, so
    /// everything after it is noise.
    stopped: bool,
}

impl<'a> ResourceRecords<'a> {
    /// Positions at the first record, skipping the questions.
    pub fn decode(buf: &'a [u8]) -> Result<Self> {
        let header = buf.get(..HEADER_LEN).ok_or_else(truncated)?;
        let count_at = |index: usize| -> Result<u16> {
            let start = index.saturating_mul(2);
            Ok(u16::from_be_bytes([
                header.get(start).copied().ok_or_else(truncated)?,
                header
                    .get(start.saturating_add(1))
                    .copied()
                    .ok_or_else(truncated)?,
            ]))
        };
        let questions = count_at(2)?;
        let left = [
            u32::from(count_at(3)?),
            u32::from(count_at(4)?),
            u32::from(count_at(5)?),
        ];

        // Step over the questions: each is a name plus four octets.
        let mut at = HEADER_LEN;
        for _ in 0..questions {
            let (_, after) = Name::decode(buf, at)?;
            at = after.checked_add(4).ok_or_else(malformed)?;
        }
        Ok(Self {
            buf,
            at,
            left,
            stopped: false,
        })
    }

    /// Only the records of one section.
    ///
    /// Errors are **kept**, not filtered out, so "there is none" and "the message is malformed"
    /// stay different answers. The iteration stops at its first error, so at most one arrives.
    pub fn section(self, section: Section) -> impl Iterator<Item = Result<ReadRecord<'a>>> {
        self.filter(move |record| !matches!(record, Ok(record) if record.section != section))
    }
}

impl<'a> Iterator for ResourceRecords<'a> {
    type Item = Result<ReadRecord<'a>>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.stopped {
            return None;
        }
        let index = self.left.iter().position(|left| *left != 0)?;
        if let Some(left) = self.left.get_mut(index) {
            *left = left.saturating_sub(1);
        }
        let section = match index {
            0 => Section::Answer,
            1 => Section::Authority,
            _ => Section::Additional,
        };
        // One error ends the iteration. After a record that did not decode, `at` is no longer
        // at a record boundary, so every further "record" is an arbitrary reading of whatever
        // follows — and a header claiming 65535 records would otherwise buy 65535 of them.
        let record = self.read(section);
        self.stopped = record.is_err();
        Some(record)
    }
}

impl<'a> ResourceRecords<'a> {
    fn read(&mut self, section: Section) -> Result<ReadRecord<'a>> {
        let (name, after) = Name::decode(self.buf, self.at)?;
        let be16 = |at: usize| -> Result<u16> {
            Ok(u16::from_be_bytes([
                self.buf.get(at).copied().ok_or_else(truncated)?,
                self.buf
                    .get(at.saturating_add(1))
                    .copied()
                    .ok_or_else(truncated)?,
            ]))
        };
        let kind_value = be16(after)?;
        let class = be16(after.checked_add(2).ok_or_else(malformed)?)?;
        let ttl_at = after.checked_add(4).ok_or_else(malformed)?;
        let ttl = u32::from_be_bytes([
            self.buf.get(ttl_at).copied().ok_or_else(truncated)?,
            self.buf
                .get(ttl_at.saturating_add(1))
                .copied()
                .ok_or_else(truncated)?,
            self.buf
                .get(ttl_at.saturating_add(2))
                .copied()
                .ok_or_else(truncated)?,
            self.buf
                .get(ttl_at.saturating_add(3))
                .copied()
                .ok_or_else(truncated)?,
        ]);
        let length_at = ttl_at.checked_add(4).ok_or_else(malformed)?;
        let length = usize::from(be16(length_at)?);
        let start = length_at.checked_add(2).ok_or_else(malformed)?;
        let end = start.checked_add(length).ok_or_else(malformed)?;
        let rdata = self.buf.get(start..end).ok_or_else(truncated)?;
        self.at = end;

        let kind = RecordType::from_value(kind_value);
        let data = match kind {
            // A name inside RDATA may point anywhere in the message, so it is decoded against
            // the whole buffer rather than against the RDATA slice.
            Some(RecordType::Ptr) => Some(ReadData::Ptr(Name::decode(self.buf, start)?.0)),
            Some(RecordType::Srv) => {
                let port = be16(start.checked_add(4).ok_or_else(malformed)?)?;
                let target = Name::decode(self.buf, start.checked_add(6).ok_or_else(malformed)?)?.0;
                Some(ReadData::Srv { port, target })
            }
            Some(RecordType::Txt) => Some(ReadData::Txt(rdata)),
            Some(RecordType::Aaaa) => {
                let address: [u8; 16] = rdata.try_into().map_err(|_| malformed())?;
                Some(ReadData::Aaaa(address))
            }
            Some(RecordType::A) => {
                let address: [u8; 4] = rdata.try_into().map_err(|_| malformed())?;
                Some(ReadData::A(address))
            }
            _ => None,
        };

        Ok(ReadRecord {
            section,
            class: class & !CACHE_FLUSH,
            name,
            kind,
            ttl,
            cache_flush: class & CACHE_FLUSH != 0,
            data,
        })
    }
}
