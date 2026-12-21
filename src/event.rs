//! The event envelope: one event value, in the CloudEvents 1.0 JSON format.
//!
//! Field by field against the envelope as `cdrv` carries it today:
//!
//! | `cevt` field | CloudEvents attribute | `cdrv` field |
//! |---|---|---|
//! | `id` | `id` | `id` (transparent string) |
//! | `at` | `time` (RFC 3339, millisecond precision) | `at` (milliseconds since the Unix epoch) |
//! | `source` | `source` | `source` |
//! | `kind` | `type` | `kind` |
//! | [`Subject`] | `subject` (`host`, `<kind>`, or `<kind>/<id>`) | `subject` (see below) |
//! | `data` | `data` | `data` |
//! | `host` | `host` (extension) | `host` |
//! | `seq` | `seq` (extension) | `seq` |
//! | `severity` | `severity` (extension) | `severity` |
//! | `trace` | `traceid` (extension, omitted when absent) | `trace` |
//!
//! `specversion` is always `"1.0"` on write; on read anything else is
//! rejected. Reading also rejects what cannot be carried back without loss:
//! a `time` with sub-millisecond precision or without an offset, a
//! `datacontenttype` other than `application/json` when present, an empty
//! `id`/`source`/`type`/`host`, and a `seq` that is not a non-negative
//! integer. Unknown attributes are ignored (CloudEvents allows extensions
//! this crate does not know); the known ones above must all be present for a
//! value to read back into an [`Event`].
//!
//! The subject needs one translation. `cdrv` writes it as an externally
//! tagged object — `{"instance":"example-vm"}`, `"host"` for no id — while
//! CloudEvents writes a plain string. Here `subject` is `host`,
//! `<kind>` when there is no id, and `<kind>/<id>` otherwise, split at the
//! first `/` on read, so an id may itself contain `/` (a dataset name such
//! as `pool/example` does). The kind of a subject is an open string: the
//! six shapes `cdrv` knows are named below, and any family can add its own
//! without a crate change. The pre-`cevt` shape is preserved exactly by
//! [`crate::LegacyEvent`].

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use serde_json::Value;

/// Whether `kind` is a dotted kind an emitter may use: non-empty, and
/// composed of lowercase ASCII letters, digits, `_`, `-` and `.`, starting
/// with a letter. This is the shape every kind in use today has
/// (`instance.running`, `admission.granted`, ...); it is a naming rule for
/// new kinds, enforced by the catalogue and by [`EventLog::try_emit`], not
/// by deserialisation, which reads what was written.
#[must_use]
pub fn is_valid_kind(kind: &str) -> bool {
    let mut chars = kind.chars();
    match chars.next() {
        Some(c) if c.is_ascii_lowercase() => {}
        _ => return false,
    }
    kind.bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.'))
        && !kind.ends_with('.')
        && !kind.contains("..")
}

/// A kind (or source, or severity word) that cannot be used as given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidKind(pub String);

impl fmt::Display for InvalidKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid kind {:?}: lowercase dotted name expected",
            self.0
        )
    }
}

impl std::error::Error for InvalidKind {}

/// Milliseconds since the Unix epoch, UTC.
///
/// The same value and the same API `cdrv` uses today (`from_millis`,
/// `from_secs`, `as_millis`), owned here so the envelope needs nothing of
/// the VM/GPU vocabulary. Its own serde form is the transparent number, as
/// before; in an [`Event`] the instant travels as the CloudEvents `time`
/// attribute (RFC 3339 at millisecond precision).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Timestamp(
    /// Milliseconds since the Unix epoch.
    pub u64,
);

impl Timestamp {
    /// A timestamp at `millis` milliseconds after the Unix epoch.
    #[must_use]
    pub const fn from_millis(millis: u64) -> Self {
        Self(millis)
    }

    /// The instant at `secs` whole seconds after the Unix epoch.
    #[must_use]
    pub const fn from_secs(secs: u64) -> Self {
        Self(secs.saturating_mul(1000))
    }

    /// The value in whole milliseconds.
    #[must_use]
    pub const fn as_millis(self) -> u64 {
        self.0
    }

    /// The RFC 3339 form CloudEvents carries: `YYYY-MM-DDTHH:MM:SS.mmmZ`,
    /// always UTC, always exactly millisecond precision, so what is written
    /// reads back to the same milliseconds.
    #[must_use]
    pub fn to_rfc3339(self) -> String {
        let millis_total = self.0;
        let secs = millis_total / 1000;
        let millis = millis_total % 1000;
        let days = (secs / 86_400) as i64;
        let secs_of_day = secs % 86_400;
        let (year, month, day) = civil_from_days(days);
        format!(
            "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{millis:03}Z",
            secs_of_day / 3600,
            (secs_of_day % 3600) / 60,
            secs_of_day % 60,
        )
    }

    /// Read an RFC 3339 `time` back. Only the exact form
    /// [`Self::to_rfc3339`] writes is accepted: UTC (`Z`), millisecond
    /// precision, so the value round-trips to the same milliseconds. Any
    /// offset, any other precision, or a date that does not exist is an
    /// error rather than a silent rounding.
    pub fn from_rfc3339(text: &str) -> Result<Self, TimestampError> {
        let err = |msg: &str| TimestampError {
            input: text.to_owned(),
            message: msg.to_owned(),
        };
        let bytes = text.as_bytes();
        // YYYY-MM-DDTHH:MM:SS.mmmZ is 24 bytes.
        if bytes.len() != 24 {
            return Err(err("expected YYYY-MM-DDTHH:MM:SS.mmmZ"));
        }
        if bytes[4] != b'-'
            || bytes[7] != b'-'
            || bytes[10] != b'T'
            || bytes[13] != b':'
            || bytes[16] != b':'
            || bytes[19] != b'.'
            || bytes[23] != b'Z'
        {
            return Err(err("expected YYYY-MM-DDTHH:MM:SS.mmmZ"));
        }
        let digits = |start: usize, len: usize| -> Result<u64, TimestampError> {
            let slice = &text[start..start + len];
            if !slice.bytes().all(|b| b.is_ascii_digit()) {
                return Err(err("non-digit where a number belongs"));
            }
            slice.parse::<u64>().map_err(|_| err("number out of range"))
        };
        let year = digits(0, 4)?;
        let month = digits(5, 2)?;
        let day = digits(8, 2)?;
        let hour = digits(11, 2)?;
        let minute = digits(14, 2)?;
        let second = digits(17, 2)?;
        let millis = digits(20, 3)?;
        if !(1..=12).contains(&month)
            || hour > 23
            || minute > 59
            || second > 59
            || day < 1
            || day > days_in_month(year, month)
        {
            return Err(err("no such date or time"));
        }
        let days = days_from_civil(year as i64, month as u32, day as u32);
        if days < 0 {
            return Err(err("before the Unix epoch"));
        }
        let secs = (days as u64)
            .saturating_mul(86_400)
            .saturating_add(hour * 3600 + minute * 60 + second);
        Ok(Self(secs.saturating_mul(1000).saturating_add(millis)))
    }
}

/// Why an RFC 3339 `time` could not be read back exactly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TimestampError {
    /// The input that was rejected.
    pub input: String,
    /// What was wrong with it.
    pub message: String,
}

impl fmt::Display for TimestampError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid timestamp {:?}: {}", self.input, self.message)
    }
}

impl std::error::Error for TimestampError {}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year as i64) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days from 1970-01-01 to `year-month-day` in the proleptic Gregorian
/// calendar (Howard Hinnant's algorithm).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp as i64 + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The inverse of [`days_from_civil`].
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { y + 1 } else { y }, month, day)
}

/// The component that emitted an event: an open name, not a closed set.
///
/// A plain string, so any family can emit under its own name without a crate
/// change. The seven names in use today are constants; the earlier
/// name of the storage component, `cdsk`, is still read and normalised to
/// `czfs`, exactly as the closed enum read it before.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Source(
    /// The component name, as written.
    pub String,
);

/// A source name that is empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSource(pub String);

impl fmt::Display for InvalidSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid source {:?}: a non-empty name expected", self.0)
    }
}

impl std::error::Error for InvalidSource {}

impl Source {
    /// The conductor.
    pub const CDCT: &'static str = "cdct";
    /// The workload runtime.
    pub const CWLD: &'static str = "cwld";
    /// The storage component (the earlier name `cdsk` is still accepted
    /// and normalised to this one).
    pub const CZFS: &'static str = "czfs";
    /// The Linux driver.
    pub const CLNX: &'static str = "clnx";
    /// The BSD driver.
    pub const CBSD: &'static str = "cbsd";
    /// The Darwin driver.
    pub const CDWN: &'static str = "cdwn";
    /// The Windows NT driver.
    pub const CWNT: &'static str = "cwnt";

    /// A source from a name; the old storage name `cdsk` reads as `czfs`.
    /// An empty name is rejected.
    pub fn new(name: impl Into<String>) -> Result<Self, InvalidSource> {
        let name = name.into();
        if name.is_empty() {
            return Err(InvalidSource(name));
        }
        Ok(Self(normalise(name)))
    }

    /// A source from a name without checking; the empty check belongs to
    /// `new`. `cdsk` still normalises to `czfs`.
    #[must_use]
    pub fn from_name(name: impl Into<String>) -> Self {
        Self(normalise(name.into()))
    }

    /// The source name.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether this source is one of the seven in use today.
    #[must_use]
    pub fn is_known(&self) -> bool {
        matches!(
            self.0.as_str(),
            Self::CDCT
                | Self::CWLD
                | Self::CZFS
                | Self::CLNX
                | Self::CBSD
                | Self::CDWN
                | Self::CWNT
        )
    }
}

fn normalise(name: String) -> String {
    if name == "cdsk" {
        "czfs".to_owned()
    } else {
        name
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for Source {
    fn from(value: &str) -> Self {
        Self::from_name(value)
    }
}

impl From<String> for Source {
    fn from(value: String) -> Self {
        Self::from_name(value)
    }
}

impl Serialize for Source {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for Source {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.is_empty() {
            return Err(de::Error::custom("source must not be empty"));
        }
        Ok(Self::from_name(text))
    }
}

/// How urgent an event is for a human or a tile. Unchanged from `cdrv`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Normal state change.
    #[default]
    Info,
    /// Something needs attention but the system continues.
    Warn,
    /// Something failed.
    Error,
}

impl Severity {
    /// The word as written on the wire (`info`, `warn`, `error`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warn => "warn",
            Self::Error => "error",
        }
    }

    /// Read the wire word back; anything else is rejected, not guessed.
    pub fn from_word(word: &str) -> Result<Self, InvalidSeverity> {
        match word {
            "info" => Ok(Self::Info),
            "warn" => Ok(Self::Warn),
            "error" => Ok(Self::Error),
            _ => Err(InvalidSeverity(word.to_owned())),
        }
    }
}

/// A severity word that is not `info`, `warn` or `error`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSeverity(pub String);

impl fmt::Display for InvalidSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid severity {:?}: info, warn or error expected",
            self.0
        )
    }
}

impl std::error::Error for InvalidSeverity {}

/// What an event is about: an open `{kind, id}`.
///
/// The six kinds `cdrv` knows today have named constructors
/// ([`Self::instance`], [`Self::holder`], [`Self::device`],
/// [`Self::dataset`], [`Self::tenant`], [`Self::host`]); any other subject
/// is [`Self::new`]. In this crate's own CloudEvents form the subject is a
/// string (`host`, `<kind>`, `<kind>/<id>`); in the pre-`cevt` form it is
/// the object `cdrv` wrote. Both are lossless — see [`crate::LegacyEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Subject {
    /// The subject kind: `instance`, `holder`, `device`, `dataset`,
    /// `tenant`, `host`, or a family's own.
    pub kind: String,
    /// The subject's identifier, when the kind has one. `host` has none.
    pub id: Option<String>,
}

/// A subject that cannot be written: an empty kind, or a kind carrying the
/// `/` separator the CloudEvents string form splits on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidSubject(pub String);

impl fmt::Display for InvalidSubject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid subject {:?}: a non-empty kind without '/' expected",
            self.0
        )
    }
}

impl std::error::Error for InvalidSubject {}

impl Subject {
    /// The whole host.
    #[must_use]
    pub fn host() -> Self {
        Self {
            kind: "host".to_owned(),
            id: None,
        }
    }

    /// One instance, by its identifier text.
    #[must_use]
    pub fn instance(id: impl Into<String>) -> Self {
        Self::with_id("instance", id)
    }

    /// One admission holder, by its identifier text.
    #[must_use]
    pub fn holder(id: impl Into<String>) -> Self {
        Self::with_id("holder", id)
    }

    /// One device, by its hardware-layer name.
    #[must_use]
    pub fn device(id: impl Into<String>) -> Self {
        Self::with_id("device", id)
    }

    /// One dataset or disk, by its name.
    #[must_use]
    pub fn dataset(id: impl Into<String>) -> Self {
        Self::with_id("dataset", id)
    }

    /// One GPU tenant, by its name.
    #[must_use]
    pub fn tenant(id: impl Into<String>) -> Self {
        Self::with_id("tenant", id)
    }

    /// A subject of a family's own kind, with an identifier.
    #[must_use]
    pub fn with_id(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: Some(id.into()),
        }
    }

    /// A subject of a family's own kind, without an identifier.
    #[must_use]
    pub fn with_kind(kind: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: None,
        }
    }

    /// A subject checked for the string form: the kind must be non-empty
    /// and carry no `/`.
    pub fn new(kind: impl Into<String>, id: Option<String>) -> Result<Self, InvalidSubject> {
        let kind = kind.into();
        if kind.is_empty() || kind.contains('/') {
            return Err(InvalidSubject(kind));
        }
        Ok(Self { kind, id })
    }

    /// Whether this is the host subject.
    #[must_use]
    pub fn is_host(&self) -> bool {
        self.kind == "host" && self.id.is_none()
    }

    /// The CloudEvents string form: `host`, `<kind>`, or `<kind>/<id>`.
    #[must_use]
    pub fn to_cloud_string(&self) -> String {
        match &self.id {
            Some(id) => format!("{}/{id}", self.kind),
            None => self.kind.clone(),
        }
    }

    /// Read the CloudEvents string form back, splitting at the first `/`
    /// so an id may itself contain `/`.
    pub fn from_cloud_string(text: &str) -> Result<Self, InvalidSubject> {
        if text.is_empty() {
            return Err(InvalidSubject(text.to_owned()));
        }
        match text.split_once('/') {
            Some((kind, id)) => {
                if kind.is_empty() {
                    return Err(InvalidSubject(text.to_owned()));
                }
                Ok(Self {
                    kind: kind.to_owned(),
                    id: Some(id.to_owned()),
                })
            }
            None => Ok(Self {
                kind: text.to_owned(),
                id: None,
            }),
        }
    }
}

impl Serialize for Subject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_cloud_string())
    }
}

impl<'de> Deserialize<'de> for Subject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::from_cloud_string(&text).map_err(de::Error::custom)
    }
}

/// An opaque, unique identifier for one event.
///
/// The producer assigns it; [`EventLog`] uses the host name and the
/// host-scoped sequence number, which is unique without a UUID dependency.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct EventId(
    /// The opaque identifier text.
    pub String,
);

impl EventId {
    /// Borrow the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for EventId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for EventId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// An opaque identifier that ties events of one operation together.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct TraceId(
    /// The opaque trace identifier text.
    pub String,
);

impl TraceId {
    /// Borrow the identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TraceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl From<&str> for TraceId {
    fn from(value: &str) -> Self {
        Self(value.to_owned())
    }
}

impl From<String> for TraceId {
    fn from(value: String) -> Self {
        Self(value)
    }
}

/// The envelope each component wraps every state change in.
///
/// `kind` is dotted (`admission.granted`, `instance.running`, ...), and
/// `data` carries the kind-specific payload. Serialised, this is a
/// CloudEvents 1.0 JSON event (see the module table); the fields above are
/// the values, the attributes are the wire.
#[derive(Debug, Clone, PartialEq)]
pub struct Event {
    /// Unique event identifier.
    pub id: EventId,
    /// When the event happened.
    pub at: Timestamp,
    /// The host that emitted it (a host fact, private in a deployment).
    pub host: String,
    /// The emitting component.
    pub source: Source,
    /// The dotted kind.
    pub kind: String,
    /// What the event is about.
    pub subject: Subject,
    /// Its urgency.
    pub severity: Severity,
    /// Per-host, monotonic, never given twice. A gap is an event that is
    /// missing: lost on the way, or never written by a writer that was killed
    /// after taking the number.
    pub seq: u64,
    /// The kind-specific payload.
    pub data: Value,
    /// An optional trace this event belongs to.
    pub trace: Option<TraceId>,
}

impl Serialize for Event {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("specversion", "1.0")?;
        map.serialize_entry("id", &self.id.0)?;
        map.serialize_entry("source", &self.source.0)?;
        map.serialize_entry("type", &self.kind)?;
        map.serialize_entry("subject", &self.subject.to_cloud_string())?;
        map.serialize_entry("time", &self.at.to_rfc3339())?;
        map.serialize_entry("host", &self.host)?;
        map.serialize_entry("seq", &self.seq)?;
        map.serialize_entry("severity", &self.severity.as_str())?;
        if let Some(trace) = &self.trace {
            map.serialize_entry("traceid", &trace.0)?;
        }
        map.serialize_entry("datacontenttype", "application/json")?;
        map.serialize_entry("data", &self.data)?;
        map.end()
    }
}

/// The CloudEvents attributes as a map, for deserialisation.
#[derive(Deserialize)]
struct CloudFields {
    specversion: String,
    id: String,
    source: String,
    #[serde(rename = "type")]
    kind: String,
    subject: Option<String>,
    time: String,
    host: String,
    seq: Value,
    severity: String,
    traceid: Option<String>,
    datacontenttype: Option<String>,
    #[serde(default)]
    data: Value,
}

impl<'de> Deserialize<'de> for Event {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        // Read as a map so unknown attributes are tolerated (CloudEvents
        // extensions) while the known ones must be present and exact.
        let value = Value::deserialize(deserializer)?;
        if !value.is_object() {
            return Err(de::Error::custom("event must be a JSON object"));
        }
        // Unknown attributes are ignored by the derived struct.
        let fields: CloudFields = serde_json::from_value(value).map_err(de::Error::custom)?;
        if fields.specversion != "1.0" {
            return Err(de::Error::custom(format!(
                "unsupported specversion {:?}: 1.0 expected",
                fields.specversion
            )));
        }
        if fields.id.is_empty() {
            return Err(de::Error::custom("id must not be empty"));
        }
        if fields.source.is_empty() {
            return Err(de::Error::custom("source must not be empty"));
        }
        if fields.kind.is_empty() {
            return Err(de::Error::custom("type must not be empty"));
        }
        if fields.host.is_empty() {
            return Err(de::Error::custom("host must not be empty"));
        }
        if let Some(content_type) = &fields.datacontenttype
            && content_type != "application/json"
        {
            return Err(de::Error::custom(format!(
                "datacontenttype {content_type:?}: application/json expected"
            )));
        }
        let seq = fields
            .seq
            .as_u64()
            .ok_or_else(|| de::Error::custom("seq must be a non-negative integer"))?;
        let severity = Severity::from_word(&fields.severity).map_err(de::Error::custom)?;
        let at =
            Timestamp::from_rfc3339(&fields.time).map_err(|e| de::Error::custom(e.to_string()))?;
        let subject = match &fields.subject {
            Some(text) => Subject::from_cloud_string(text).map_err(de::Error::custom)?,
            None => Subject::host(),
        };
        Ok(Event {
            id: EventId(fields.id),
            at,
            host: fields.host,
            source: Source::from_name(fields.source),
            kind: fields.kind,
            subject,
            severity,
            seq,
            data: fields.data,
            trace: fields.traceid.map(TraceId),
        })
    }
}

/// Assigns host, source and monotonic sequence numbers, and builds [`Event`]s.
///
/// One log per component per host. The next sequence number can be seeded
/// from persisted state so the per-host sequence survives a restart.
#[derive(Debug, Clone)]
pub struct EventLog {
    host: String,
    source: Source,
    next_seq: u64,
}

impl EventLog {
    /// A log for `host` and `source` whose first event carries `first_seq`.
    #[must_use]
    pub fn new(host: impl Into<String>, source: impl Into<Source>, first_seq: u64) -> Self {
        Self {
            host: host.into(),
            source: source.into(),
            next_seq: first_seq,
        }
    }

    /// The host this log emits for.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The source this log emits as.
    #[must_use]
    pub fn source(&self) -> &Source {
        &self.source
    }

    /// The sequence number the next event will carry.
    #[must_use]
    pub const fn next_seq(&self) -> u64 {
        self.next_seq
    }

    /// Build the next event, advancing the sequence number. The kind is
    /// taken as given; use [`Self::try_emit`] where a malformed kind must
    /// be refused instead of written.
    pub fn emit(
        &mut self,
        at: Timestamp,
        kind: impl Into<String>,
        subject: Subject,
        severity: Severity,
        data: Value,
    ) -> Event {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        Event {
            id: EventId(format!("{}/{seq}", self.host)),
            at,
            host: self.host.clone(),
            source: self.source.clone(),
            kind: kind.into(),
            subject,
            severity,
            seq,
            data,
            trace: None,
        }
    }

    /// Build the next event, refusing a kind that is not a dotted
    /// lowercase name ([`is_valid_kind`]) or a subject whose kind cannot
    /// be written. On refusal the sequence does not advance.
    pub fn try_emit(
        &mut self,
        at: Timestamp,
        kind: impl Into<String>,
        subject: Subject,
        severity: Severity,
        data: Value,
    ) -> Result<Event, InvalidKind> {
        let kind = kind.into();
        if !is_valid_kind(&kind) {
            return Err(InvalidKind(kind));
        }
        if subject.kind.is_empty() || subject.kind.contains('/') {
            return Err(InvalidKind(subject.kind));
        }
        Ok(self.emit(at, kind, subject, severity, data))
    }

    /// Attach a trace identifier to an event.
    #[must_use]
    pub fn with_trace(mut event: Event, trace: impl Into<String>) -> Event {
        event.trace = Some(TraceId(trace.into()));
        event
    }
}
