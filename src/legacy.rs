//! The pre-`cevt` wire shape: the envelope as `cdrv` writes it today.
//!
//! This module is the bridge, and only the bridge. [`LegacyEvent`] carries
//! exactly the fields, names and shapes of `cdrv`'s `Event` — closed
//! [`LegacySource`] with the `cdsk` alias, closed [`LegacySubject`] objects,
//! transparent millisecond `at`, `trace` always present (null when absent) —
//! so a value produced by a current emitter deserialises here unchanged, and
//! a value serialised here is byte-identical to what that emitter wrote.
//!
//! Conversions both ways go through [`Event::from_legacy`] and
//! [`Event::to_legacy`]. They are lossless for every value `cdrv` can
//! express: the seven sources (with `cdsk` normalised to `czfs`, as `cdrv`
//! itself read it), the six subjects (the five with ids, and `host`), all
//! three severities and trace present or absent. What they refuse, instead
//! of silently dropping, is an open value the closed side cannot name: a
//! source or subject kind the legacy shape has no word for. A `cevt` event
//! with a new source or a new subject kind converts to [`LegacyEvent`] only
//! when a caller states what legacy word to use — see
//! [`Event::to_legacy_named`].
//!
//! During a rolling migration, [`Event::from_value_dual`],
//! [`Event::from_json_dual`], and the [`dual`] serde field adapter module let
//! readers accept both CloudEvents 1.0 JSON and legacy JSON.

use std::collections::BTreeMap;
use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;

use crate::event::{Event, EventId, Severity, Source, Subject, Timestamp, TraceId};

/// Why a conversion between the two shapes was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConversionError {
    /// A closed-shape value (source, or a subject kind) has no word in the
    /// other shape.
    UnknownName {
        /// Which name could not be carried: `source` or `subject`.
        what: &'static str,
        /// The name that was refused.
        name: String,
    },
    /// A subject with no id whose kind is not `host`, or `host` with an
    /// id: the legacy shape has no such subject.
    UnrepresentableSubject(Subject),
}

impl fmt::Display for ConversionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownName { what, name } => {
                write!(f, "cannot carry {what} {name:?} into the legacy shape")
            }
            Self::UnrepresentableSubject(subject) => {
                write!(f, "cannot carry subject {subject:?} into the legacy shape")
            }
        }
    }
}

impl std::error::Error for ConversionError {}

/// The closed source set, as `cdrv` writes it today.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LegacySource {
    /// The conductor (`cdct`).
    Cdct,
    /// The workload runtime (`cwld`).
    Cwld,
    /// The storage component (`czfs`; `cdsk` is read as this).
    Czfs,
    /// The Linux driver (`clnx`).
    Clnx,
    /// The BSD driver (`cbsd`).
    Cbsd,
    /// The Darwin driver (`cdwn`).
    Cdwn,
    /// The Windows NT driver (`cwnt`).
    Cwnt,
}

impl LegacySource {
    /// The seven names, in one place.
    pub const ALL: [Self; 7] = [
        Self::Cdct,
        Self::Cwld,
        Self::Czfs,
        Self::Clnx,
        Self::Cbsd,
        Self::Cdwn,
        Self::Cwnt,
    ];

    /// The wire word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Cdct => "cdct",
            Self::Cwld => "cwld",
            Self::Czfs => "czfs",
            Self::Clnx => "clnx",
            Self::Cbsd => "cbsd",
            Self::Cdwn => "cdwn",
            Self::Cwnt => "cwnt",
        }
    }

    /// The word as [`Source`] carries it.
    #[must_use]
    pub fn to_source(self) -> Source {
        Source::from_name(self.as_str())
    }

    /// Read a wire word; `cdsk` is the old storage name and reads as `czfs`.
    pub fn from_word(word: &str) -> Result<Self, ConversionError> {
        match word {
            "cdct" => Ok(Self::Cdct),
            "cwld" => Ok(Self::Cwld),
            "czfs" | "cdsk" => Ok(Self::Czfs),
            "clnx" => Ok(Self::Clnx),
            "cbsd" => Ok(Self::Cbsd),
            "cdwn" => Ok(Self::Cdwn),
            "cwnt" => Ok(Self::Cwnt),
            other => Err(ConversionError::UnknownName {
                what: "source",
                name: other.to_owned(),
            }),
        }
    }
}

impl fmt::Display for LegacySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl Serialize for LegacySource {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for LegacySource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = LegacySource;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a legacy source name")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<LegacySource, E> {
                LegacySource::from_word(v).map_err(|_| de::Error::custom("unknown legacy source"))
            }
        }
        deserializer.deserialize_str(V)
    }
}

/// The closed subject shapes, as `cdrv` writes them today.
///
/// Wire form: five externally-tagged objects (`{"instance":"…"}`,
/// `{"holder":…}`, `{"device":…}`, `{"dataset":…}`, `{"tenant":…}`) and the
/// bare string `"host"` for no id.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum LegacySubject {
    /// One instance.
    Instance(String),
    /// One admission holder.
    Holder(String),
    /// One device, by its hardware-layer name.
    Device(String),
    /// One dataset or disk.
    Dataset(String),
    /// One GPU tenant, by its name.
    Tenant(String),
    /// The whole host.
    Host,
}

impl LegacySubject {
    /// The six shapes, with example ids.
    pub const NAMES: [&'static str; 6] =
        ["instance", "holder", "device", "dataset", "tenant", "host"];

    /// The subject as [`Subject`] carries it.
    #[must_use]
    pub fn to_subject(&self) -> Subject {
        match self {
            Self::Instance(id) => Subject::instance(id.clone()),
            Self::Holder(id) => Subject::holder(id.clone()),
            Self::Device(id) => Subject::device(id.clone()),
            Self::Dataset(id) => Subject::dataset(id.clone()),
            Self::Tenant(id) => Subject::tenant(id.clone()),
            Self::Host => Subject::host(),
        }
    }

    /// Read an open [`Subject`] as one of the six; anything else is refused,
    /// not dropped.
    pub fn from_subject(subject: &Subject) -> Result<Self, ConversionError> {
        match (subject.kind.as_str(), &subject.id) {
            ("instance", Some(id)) => Ok(Self::Instance(id.clone())),
            ("holder", Some(id)) => Ok(Self::Holder(id.clone())),
            ("device", Some(id)) => Ok(Self::Device(id.clone())),
            ("dataset", Some(id)) => Ok(Self::Dataset(id.clone())),
            ("tenant", Some(id)) => Ok(Self::Tenant(id.clone())),
            ("host", None) => Ok(Self::Host),
            _ => Err(ConversionError::UnrepresentableSubject(subject.clone())),
        }
    }

    /// The kind word (`instance`, ..., `host`).
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Instance(_) => "instance",
            Self::Holder(_) => "holder",
            Self::Device(_) => "device",
            Self::Dataset(_) => "dataset",
            Self::Tenant(_) => "tenant",
            Self::Host => "host",
        }
    }

    /// The identifier, when the shape has one.
    #[must_use]
    pub fn id(&self) -> Option<&str> {
        match self {
            Self::Instance(v)
            | Self::Holder(v)
            | Self::Device(v)
            | Self::Dataset(v)
            | Self::Tenant(v) => Some(v),
            Self::Host => None,
        }
    }
}

impl Serialize for LegacySubject {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Host => serializer.serialize_str("host"),
            other => {
                let mut map = BTreeMap::new();
                map.insert(other.kind(), other.id().unwrap_or_default());
                map.serialize(serializer)
            }
        }
    }
}

impl<'de> Deserialize<'de> for LegacySubject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = Value::deserialize(deserializer)?;
        match &value {
            Value::String(text) if text == "host" => Ok(Self::Host),
            Value::Object(map) if map.len() == 1 => {
                let (kind, id) = map.iter().next().expect("one entry");
                let id = id
                    .as_str()
                    .ok_or_else(|| de::Error::custom("legacy subject id must be a string"))?
                    .to_owned();
                match kind.as_str() {
                    "instance" => Ok(Self::Instance(id)),
                    "holder" => Ok(Self::Holder(id)),
                    "device" => Ok(Self::Device(id)),
                    "dataset" => Ok(Self::Dataset(id)),
                    "tenant" => Ok(Self::Tenant(id)),
                    _ => Err(de::Error::custom("unknown legacy subject kind")),
                }
            }
            _ => Err(de::Error::custom(
                "legacy subject must be \"host\" or one tagged id",
            )),
        }
    }
}

/// One event in the pre-`cevt` (`cdrv`) wire shape. Serde through this type
/// is byte-identical to `cdrv`'s `Event` for the same value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LegacyEvent {
    /// Unique event identifier.
    pub id: EventId,
    /// When the event happened (milliseconds since the Unix epoch; the
    /// `cdrv` field is called `at` and travels as a transparent number).
    pub at: Timestamp,
    /// The host that emitted it.
    pub host: String,
    /// The emitting component.
    pub source: LegacySource,
    /// The dotted kind.
    pub kind: String,
    /// What the event is about.
    pub subject: LegacySubject,
    /// Its urgency.
    pub severity: Severity,
    /// Per-host, monotonic; a gap is a bug.
    pub seq: u64,
    /// The kind-specific payload.
    pub data: Value,
    /// A trace this event belongs to; always present, null when absent
    /// (the `cdrv` field is `trace`, an `Option<TraceId>` serialised as
    /// the string or null, with no default).
    pub trace: Option<TraceId>,
}

impl Event {
    /// Carry a legacy event into the CloudEvents envelope. Lossless for
    /// every value the legacy shape can express.
    #[must_use]
    pub fn from_legacy(legacy: LegacyEvent) -> Self {
        Self {
            id: legacy.id,
            at: legacy.at,
            host: legacy.host,
            source: legacy.source.to_source(),
            kind: legacy.kind,
            subject: legacy.subject.to_subject(),
            severity: legacy.severity,
            seq: legacy.seq,
            data: legacy.data,
            trace: legacy.trace,
        }
    }

    /// Carry this event back into the legacy shape. Refuses, rather than
    /// drops, a source or subject the closed shape cannot name.
    pub fn to_legacy(&self) -> Result<LegacyEvent, ConversionError> {
        let source = LegacySource::from_word(self.source.as_str())?;
        let subject = LegacySubject::from_subject(&self.subject)?;
        Ok(LegacyEvent {
            id: self.id.clone(),
            at: self.at,
            host: self.host.clone(),
            source,
            kind: self.kind.clone(),
            subject,
            severity: self.severity,
            seq: self.seq,
            data: self.data.clone(),
            trace: self.trace.clone(),
        })
    }

    /// Carry this event into the legacy shape under names the caller
    /// states, for an open source or subject kind that has a legacy word
    /// by agreement. The stated names are checked against the closed set;
    /// an unlisted source or subject is still refused.
    pub fn to_legacy_named(
        &self,
        source_names: &BTreeMap<&str, LegacySource>,
        subject_names: &BTreeMap<&str, &'static str>,
    ) -> Result<LegacyEvent, ConversionError> {
        let source = match LegacySource::from_word(self.source.as_str()) {
            Ok(found) => found,
            Err(_) => *source_names.get(self.source.as_str()).ok_or_else(|| {
                ConversionError::UnknownName {
                    what: "source",
                    name: self.source.as_str().to_owned(),
                }
            })?,
        };
        let subject = match LegacySubject::from_subject(&self.subject) {
            Ok(found) => found,
            Err(_) => {
                let word = subject_names
                    .get(self.subject.kind.as_str())
                    .ok_or_else(|| ConversionError::UnrepresentableSubject(self.subject.clone()))?;
                match (*word, &self.subject.id) {
                    ("instance", Some(id)) => LegacySubject::Instance(id.clone()),
                    ("holder", Some(id)) => LegacySubject::Holder(id.clone()),
                    ("device", Some(id)) => LegacySubject::Device(id.clone()),
                    ("dataset", Some(id)) => LegacySubject::Dataset(id.clone()),
                    ("tenant", Some(id)) => LegacySubject::Tenant(id.clone()),
                    ("host", None) => LegacySubject::Host,
                    _ => {
                        return Err(ConversionError::UnrepresentableSubject(
                            self.subject.clone(),
                        ));
                    }
                }
            }
        };
        Ok(LegacyEvent {
            id: self.id.clone(),
            at: self.at,
            host: self.host.clone(),
            source,
            kind: self.kind.clone(),
            subject,
            severity: self.severity,
            seq: self.seq,
            data: self.data.clone(),
            trace: self.trace.clone(),
        })
    }

    /// Read an event from either wire shape: CloudEvents 1.0 JSON when the
    /// object carries a `"specversion"` key, or the pre-`cevt` legacy JSON
    /// shape otherwise.
    ///
    /// A non-object JSON value is refused. When `"specversion"` is present,
    /// the value is parsed strictly as CloudEvents 1.0 — an unsupported
    /// `specversion` or malformed CloudEvents field returns an error rather
    /// than falling back to [`LegacyEvent`].
    pub fn from_value_dual(value: Value) -> Result<Self, serde_json::Error> {
        let is_cloud = match value.as_object() {
            Some(map) => map.contains_key("specversion"),
            None => return Err(de::Error::custom("event must be a JSON object")),
        };
        if is_cloud {
            serde_json::from_value::<Self>(value)
        } else {
            serde_json::from_value::<LegacyEvent>(value).map(Self::from_legacy)
        }
    }

    /// Read an event from JSON text in either the CloudEvents 1.0 shape or
    /// the pre-`cevt` legacy shape. See [`Self::from_value_dual`].
    pub fn from_json_dual(text: &str) -> Result<Self, serde_json::Error> {
        let value: Value = serde_json::from_str(text)?;
        Self::from_value_dual(value)
    }
}

/// Serde field adapters for reading both event shapes and writing the
/// pre-`cevt` legacy shape during a rolling migration.
///
/// Annotate an [`Event`] field with
/// `#[serde(deserialize_with = "cevt::legacy::dual::deserialize", serialize_with = "cevt::legacy::dual::serialize_legacy")]`
/// to accept both CloudEvents 1.0 and legacy JSON while continuing to emit
/// byte-identical legacy JSON. Drop `serialize_with` when switching emission
/// to CloudEvents 1.0.
pub mod dual {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de, ser};
    use serde_json::Value;

    use crate::event::Event;

    /// Deserialise an [`Event`] from either CloudEvents 1.0 JSON or the
    /// pre-`cevt` legacy JSON shape via [`Event::from_value_dual`].
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Event, D::Error> {
        let value = Value::deserialize(deserializer)?;
        Event::from_value_dual(value).map_err(de::Error::custom)
    }

    /// Serialise an [`Event`] in the pre-`cevt` legacy JSON shape via
    /// [`Event::to_legacy`], returning a serde error rather than dropping an
    /// unrepresentable open source or subject.
    pub fn serialize_legacy<S: Serializer>(
        event: &Event,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let legacy = event.to_legacy().map_err(ser::Error::custom)?;
        legacy.serialize(serializer)
    }
}
