//! Commodity Price, cluster `0x0095` (Application Cluster §9.9).
//!
//! > The Commodity Price Cluster provides the mechanism for communicating Gas, Energy, or Water
//! > pricing information within the premises.
//!
//! An energy manager that knows the household's price for each quarter hour — a day-ahead
//! market price, a time-of-use rate — hands this cluster the schedule once, and it publishes the
//! period covering the clock as `CurrentPrice`, the ones after it as `PriceForecast`, and a
//! `PriceChange` event each time the clock crosses into another. The schedule's ordering rules
//! are the [`schedule`] module's.
//!
//! # Details on request
//!
//! §9.9.6.3: "The Description and Components fields SHALL be omitted in this attribute's value",
//! and the same for `PriceForecast`. They come back only through `GetDetailedPriceRequest` and
//! `GetDetailedForecastRequest`, and only the ones the request's `Details` bitmap names.
//!
//! # Driving it
//!
//! ```text
//! price.load(&schedule)?;                    // checked, then served
//! if price.tick(now_epoch_s) { versions.touch(endpoint, commodity_price::ID) }
//! if let Some(event) = price.take_event(endpoint, timestamp, &mut buf) { events.record(&event) }
//! sleep_until(price.wake_at());               // the next period boundary
//! ```

use core::cell::Cell;

use crate::clusters::generated::commodity_price as spec_price;
use crate::dm::meta::EventPriority;
use crate::dm::spec::{Conforming, Optional};
use crate::dm::{Resolved, ResolvedCommand};
use crate::im::{ClusterHandler, ClusterId, CommandId, InteractionContext, Status, StatusIb};
use crate::platform::Instant;
use crate::tlv::{Tag, TlvWriter, ToTlv};

use super::Cluster;
use super::schedule::{self, Period, ScheduleRule};

pub use crate::clusters::generated::globals::{
    CurrencyStruct, TariffPriceTypeEnum, TariffUnitEnum,
};
pub use spec_price::attribute::{CURRENCY, CURRENT_PRICE, PRICE_FORECAST, TARIFF_UNIT};
pub use spec_price::command::{
    GET_DETAILED_FORECAST_REQUEST, GET_DETAILED_FORECAST_RESPONSE, GET_DETAILED_PRICE_REQUEST,
    GET_DETAILED_PRICE_RESPONSE,
};
pub use spec_price::event::PRICE_CHANGE;
pub use spec_price::{
    CommodityPriceComponentStruct, CommodityPriceDetailBitmap, ID, PICS, REVISION, feature,
};

/// "max 32" — `Description` (§9.9.5.2, §9.9.5.3).
pub const DESCRIPTION_MAX: usize = 32;
/// "max 10" — `Components` (§9.9.5.3).
pub const COMPONENTS_MAX: usize = 10;

/// One priced period (§9.9.5.3's `CommodityPriceStruct`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PricePeriod<'a> {
    /// `PeriodStart`, `epoch-s`.
    pub start: u32,
    /// `PeriodEnd` — the last second covered, `None` for no definite end.
    pub end: Option<u32>,
    /// `Price` per `TariffUnit`, in the currency's minor units.
    pub price: Option<i64>,
    /// `PriceLevel`.
    pub level: Option<i16>,
    /// `Description`, "max 32".
    pub description: Option<&'a str>,
    /// `Components`, "max 10"; when not empty "the Price fields in the list SHALL sum to the
    /// value in the Price field".
    pub components: &'a [CommodityPriceComponentStruct<'a>],
}

impl PricePeriod<'_> {
    /// A period at `price`, with nothing else.
    #[must_use]
    pub const fn at(start: u32, end: Option<u32>, price: i64) -> Self {
        Self {
            start,
            end,
            price: Some(price),
            level: None,
            description: None,
            components: &[],
        }
    }

    fn write(
        &self,
        w: &mut TlvWriter<'_>,
        tag: Tag,
        details: CommodityPriceDetailBitmap,
    ) -> crate::error::Result<()> {
        w.start_structure(tag)?;
        w.unsigned(Tag::Context(0), u64::from(self.start))?;
        match self.end {
            Some(end) => w.unsigned(Tag::Context(1), u64::from(end))?,
            None => w.null(Tag::Context(1))?,
        }
        if let Some(price) = self.price {
            w.signed(Tag::Context(2), price)?;
        }
        if let Some(level) = self.level {
            w.signed(Tag::Context(3), i64::from(level))?;
        }
        if details.contains(CommodityPriceDetailBitmap::DESCRIPTION)
            && let Some(description) = self.description
        {
            w.utf8(Tag::Context(4), description)?;
        }
        if details.contains(CommodityPriceDetailBitmap::COMPONENTS) && !self.components.is_empty() {
            w.start_array(Tag::Context(5))?;
            for component in self.components {
                component.to_tlv(w, Tag::Anonymous)?;
            }
            w.end_container()?;
        }
        w.end_container()
    }
}

impl Period for PricePeriod<'_> {
    fn start(&self) -> u32 {
        self.start
    }
    fn end(&self) -> Option<u32> {
        self.end
    }
}

/// Why a price schedule was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PriceRule {
    /// The schedule's ordering (§9.9.6.4).
    Schedule(ScheduleRule),
    /// Neither `Price` nor `PriceLevel` (§9.9.5.3: both `O.b+`, so at least one).
    NoPrice(usize),
    /// A `Description` over 32 bytes.
    Description(usize),
    /// More than ten components.
    TooManyComponents(usize),
    /// The components do not sum to `Price`.
    ComponentSum(usize),
}

/// Checks a schedule against §9.9's rules.
///
/// # Errors
///
/// The first rule it breaks.
pub fn check(periods: &[PricePeriod<'_>]) -> Result<(), PriceRule> {
    schedule::check(periods).map_err(PriceRule::Schedule)?;
    for (index, period) in periods.iter().enumerate() {
        if period.price.is_none() && period.level.is_none() {
            return Err(PriceRule::NoPrice(index));
        }
        let too_long = |text: Option<&str>| text.is_some_and(|t| t.len() > DESCRIPTION_MAX);
        if too_long(period.description) || period.components.iter().any(|c| too_long(c.description))
        {
            return Err(PriceRule::Description(index));
        }
        if period.components.len() > COMPONENTS_MAX {
            return Err(PriceRule::TooManyComponents(index));
        }
        if !period.components.is_empty() {
            let sum = period
                .components
                .iter()
                .try_fold(0i64, |sum, c| sum.checked_add(c.price));
            if sum.is_none() || sum != period.price {
                return Err(PriceRule::ComponentSum(index));
            }
        }
    }
    Ok(())
}

/// The Commodity Price server.
#[derive(Debug)]
pub struct CommodityPrice<'a> {
    unit: TariffUnitEnum,
    currency: Option<CurrencyStruct>,
    periods: Cell<&'a [PricePeriod<'a>]>,
    now: Cell<Option<u32>>,
    /// What `CurrentPrice` was at the last tick, to tell a change from a tick.
    reported: Cell<Option<Option<PricePeriod<'a>>>>,
    dirty: Cell<bool>,
    event_pending: Cell<bool>,
    /// Whether a tick changed something no turn has reported.
    unreported: Cell<bool>,
    follow: schedule::Follow,
}

impl<'a> CommodityPrice<'a> {
    /// A server pricing in `unit` and `currency` (`None` is §9.9.6.2's null, "unknown").
    #[must_use]
    pub const fn new(unit: TariffUnitEnum, currency: Option<CurrencyStruct>) -> Self {
        Self {
            unit,
            currency,
            periods: Cell::new(&[]),
            now: Cell::new(None),
            reported: Cell::new(None),
            dirty: Cell::new(false),
            event_pending: Cell::new(false),
            unreported: Cell::new(false),
            follow: schedule::Follow::new(),
        }
    }

    /// The descriptor, derived from the specification's tables. `FORE` brings `PriceForecast`
    /// and `GetDetailedForecastRequest`; `PriceChange` and `GetDetailedPriceRequest` are
    /// optional and named in `optional`.
    ///
    /// # Errors
    ///
    /// A feature or optional element the specification does not allow.
    pub fn conforming(
        feature_map: u32,
        optional: &Optional<'_>,
    ) -> crate::error::Result<Conforming<8, 8, 4, 2>> {
        Conforming::new(&spec_price::CLUSTER, feature_map, optional)
    }

    /// Replaces the schedule, after checking it. A refused schedule leaves the old one served.
    ///
    /// # Errors
    ///
    /// The rule the schedule breaks.
    pub fn load(&self, periods: &'a [PricePeriod<'a>]) -> Result<(), PriceRule> {
        check(periods)?;
        self.periods.set(periods);
        self.dirty.set(true);
        Ok(())
    }

    /// The period covering the clock — `CurrentPrice` — or `None` before the first tick, with no
    /// clock, or in a gap.
    #[must_use]
    pub fn current(&self) -> Option<PricePeriod<'a>> {
        let now = self.now.get()?;
        let periods = self.periods.get();
        schedule::current(periods, now).and_then(|index| periods.get(index).copied())
    }

    /// The periods after the clock — `PriceForecast` (§9.9.6.4: empty when the current price has
    /// no end).
    pub fn forecast(&self) -> impl Iterator<Item = &'a PricePeriod<'a>> + 'a {
        let now = self.now.get();
        let open_now = self.current().is_some_and(|c| c.end.is_none());
        let periods = self.periods.get();
        now.filter(|_| !open_now)
            .into_iter()
            .flat_map(move |now| schedule::upcoming(periods, now))
    }

    /// Moves the clock to `now` (`epoch-s`, UTC). Returns whether an attribute changed.
    ///
    /// A node that knows the time does this by itself
    /// ([`Runtime::set_utc`](crate::node::Runtime::set_utc)).
    pub fn tick(&self, now: u32) -> bool {
        self.now.set(Some(now));
        let current = self.current();
        let changed = self.reported.get() != Some(current);
        if changed {
            if self.reported.get().is_some() {
                self.event_pending.set(true);
            }
            self.reported.set(Some(current));
        }
        // A first tick or a new schedule changes the forecast even when the current period
        // stays the same.
        let changed = self.dirty.replace(false) || changed;
        if changed {
            self.unreported.set(true);
        }
        changed
    }

    /// The next instant `tick` would change something, `epoch-s`.
    #[must_use]
    pub fn wake_at(&self) -> Option<u32> {
        schedule::next_boundary(self.periods.get(), self.now.get()?)
    }

    fn details(fields: Option<&[u8]>) -> Result<CommodityPriceDetailBitmap, StatusIb> {
        let fields = fields.ok_or(StatusIb::from(Status::InvalidCommand))?;
        let decoded: spec_price::GetDetailedPriceRequestFields = super::decode_fields(fields)?;
        Ok(decoded.details)
    }
}

fn write_nullable_price(
    w: &mut TlvWriter<'_>,
    tag: Tag,
    period: Option<&PricePeriod<'_>>,
) -> crate::error::Result<()> {
    match period {
        Some(period) => period.write(w, tag, CommodityPriceDetailBitmap::empty()),
        None => w.null(tag),
    }
}

impl ClusterHandler for CommodityPrice<'_> {
    fn turn(&self, turn: &mut crate::im::Turn<'_>) {
        self.follow.turn(turn, |utc| {
            self.tick(utc);
            self.wake_at()
        });
        if self.unreported.replace(false) {
            turn.changed(ID);
        }
        if self.event_pending.replace(false) {
            let current = self.current();
            turn.raise_with(ID, PRICE_CHANGE, EventPriority::Info, None, |w| {
                w.start_structure(Tag::Context(7))?;
                write_nullable_price(w, Tag::Context(0), current.as_ref())?;
                w.end_container()
            });
        }
    }

    fn next_turn(&self) -> Option<Instant> {
        if self.unreported.get() || self.event_pending.get() {
            return Some(Instant::ZERO);
        }
        self.follow.next(self.dirty.get())
    }

    fn read(
        &self,
        resolved: &Resolved<'_>,
        _ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Result<(), Status> {
        let full = |r: crate::error::Result<()>| r.map_err(|_| Status::ResourceExhausted);
        match resolved.attribute {
            TARIFF_UNIT => full(w.unsigned(tag, u64::from(self.unit.value()))),
            CURRENCY => full(match &self.currency {
                Some(currency) => currency.to_tlv(w, tag),
                None => w.null(tag),
            }),
            CURRENT_PRICE => full(write_nullable_price(w, tag, self.current().as_ref())),
            PRICE_FORECAST => {
                full(w.start_array(tag))?;
                for period in self.forecast() {
                    full(period.write(w, Tag::Anonymous, CommodityPriceDetailBitmap::empty()))?;
                }
                full(w.end_container())
            }
            _ => Err(Status::UnsupportedAttribute),
        }
    }

    fn invoke(
        &self,
        resolved: &ResolvedCommand<'_>,
        fields: Option<&[u8]>,
        _ctx: &InteractionContext<'_>,
        w: &mut TlvWriter<'_>,
        tag: Tag,
    ) -> Result<Option<CommandId>, StatusIb> {
        // §9.9.7: a response that does not fit is RESOURCE_EXHAUSTED, never a truncated list.
        let full =
            |r: crate::error::Result<()>| r.map_err(|_| StatusIb::from(Status::ResourceExhausted));
        match resolved.command.id {
            GET_DETAILED_PRICE_REQUEST => {
                let details = Self::details(fields)?;
                full(w.start_structure(tag))?;
                full(match self.current() {
                    Some(period) => period.write(w, Tag::Context(0), details),
                    None => w.null(Tag::Context(0)),
                })?;
                full(w.end_container())?;
                Ok(Some(GET_DETAILED_PRICE_RESPONSE))
            }
            GET_DETAILED_FORECAST_REQUEST => {
                let details = Self::details(fields)?;
                full(w.start_structure(tag))?;
                full(w.start_array(Tag::Context(0)))?;
                for period in self.forecast() {
                    full(period.write(w, Tag::Anonymous, details))?;
                }
                full(w.end_container())?;
                full(w.end_container())?;
                Ok(Some(GET_DETAILED_FORECAST_RESPONSE))
            }
            _ => Err(Status::UnsupportedCommand.into()),
        }
    }
}

/// So a tuple of clusters can dispatch to it by id.
impl Cluster for CommodityPrice<'_> {
    const ID: ClusterId = ID;
}
