//! The catalogue's shape as data: every event kind that exists or is
//! planned, who emits and consumes it, and how it travels.
//!
//! The catalogue is data, not code: it serialises to JSON, validates as a
//! whole, and an emitter can run [`Catalogue::check_emitted`] over every
//! kind it emits so a kind nobody declared fails its test instead of
//! travelling unlisted. [`Catalogue::builtin`] seeds the entries the events
//! cut recorded for the envelope's own kinds; fields the cut left UNKNOWN
//! (a consumer nobody found, a payload shape nobody read) stay empty or
//! unset — they are filled in as emitters take this crate, not invented
//! here.

use crate::recorder::EVENTS_LOST;
use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::event::{EventLog, Severity, Source, Subject, Timestamp, is_valid_kind};

/// The version-controlled machines' event catalogue as raw JSON, embedded from
/// `catalogue/machines.json`.
pub const MACHINES_JSON: &str = include_str!("../catalogue/machines.json");

/// Whether a catalogue entry describes code that exists or a decision that
/// is planned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryState {
    /// Emitted by running code today.
    Exists,
    /// Named by a brief or a decision; nothing emits it yet.
    Planned,
}

/// One field of a kind's payload, as far as it is known.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadField {
    /// The field name in the payload object.
    pub name: String,
    /// What the field carries, in the emitter's words.
    pub description: String,
}

/// One catalogue entry: a kind and its edges.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CatalogueEntry {
    /// The dotted kind (`instance.running`, ...).
    pub kind: String,
    /// The emitting component's name (a [`crate::Source`] word).
    pub emitter: String,
    /// Further components that emit the same kind; omitted when empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub also_emitted_by: Vec<String>,
    /// The consuming components, by name; empty where no consumer is known
    /// yet (the cut records several as UNKNOWN).
    #[serde(default)]
    pub consumers: Vec<String>,
    /// How the event travels today (`rust channel`, `cdct protocol`,
    /// `json line on standard error`, ...).
    pub carrier: String,
    /// The urgency the emitter uses, when every emission uses one; `None`
    /// where the cut recorded none, and then left out when written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// The payload fields, as far as known; empty means not recorded, not
    /// "payload is empty". An emitter need not send all of them in every
    /// event, and may send no other (see
    /// [`Catalogue::check_emitted_fields`]).
    #[serde(default)]
    pub payload_fields: Vec<PayloadField>,
    /// Whether the kind exists in code or is only planned.
    #[serde(default = "defaults_to_exists")]
    pub state: EntryState,
    /// How the emitter or a reader reads the state back, when the carrier
    /// alone is not the proof; `None` where not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_by: Option<String>,
    /// Owning family, letter or component (for example `chqv`, `chqf`,
    /// `chqh`); `None` where not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ownership: Option<String>,
    /// Data classification (`internal`, `host-fact`, ...); `None` where not
    /// recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sensitivity: Option<String>,
    /// Ordering guarantee (for example `per-host monotonic seq`); `None` where
    /// not recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ordering_scope: Option<String>,
    /// Synthetic example payload objects or CloudEvents samples; omitted when
    /// empty.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub examples: Vec<Value>,
}

fn defaults_to_exists() -> EntryState {
    EntryState::Exists
}

impl CatalogueEntry {
    /// A bare entry: kind, emitter, carrier, exists; nothing else claimed.
    #[must_use]
    pub fn new(
        kind: impl Into<String>,
        emitter: impl Into<String>,
        carrier: impl Into<String>,
    ) -> Self {
        Self {
            kind: kind.into(),
            emitter: emitter.into(),
            also_emitted_by: Vec::new(),
            consumers: Vec::new(),
            carrier: carrier.into(),
            severity: None,
            payload_fields: Vec::new(),
            state: EntryState::Exists,
            confirmed_by: None,
            ownership: None,
            sensitivity: None,
            ordering_scope: None,
            examples: Vec::new(),
        }
    }

    /// This entry, planned rather than existing.
    #[must_use]
    pub fn planned(mut self) -> Self {
        self.state = EntryState::Planned;
        self
    }

    /// This entry with the further components that emit the kind.
    #[must_use]
    pub fn with_also_emitted_by(mut self, emitters: &[&str]) -> Self {
        self.also_emitted_by = emitters.iter().map(|e| (*e).to_owned()).collect();
        self
    }

    /// This entry with its consumers stated.
    #[must_use]
    pub fn with_consumers(mut self, consumers: &[&str]) -> Self {
        self.consumers = consumers.iter().map(|c| (*c).to_owned()).collect();
        self
    }

    /// This entry with the one severity every emission uses.
    #[must_use]
    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    /// This entry with how the emitter or a reader reads the state back.
    #[must_use]
    pub fn with_confirmed_by(mut self, confirmed_by: impl Into<String>) -> Self {
        self.confirmed_by = Some(confirmed_by.into());
        self
    }

    /// This entry with its owning family, letter or component stated.
    #[must_use]
    pub fn with_ownership(mut self, ownership: impl Into<String>) -> Self {
        self.ownership = Some(ownership.into());
        self
    }

    /// This entry with its data classification stated.
    #[must_use]
    pub fn with_sensitivity(mut self, sensitivity: impl Into<String>) -> Self {
        self.sensitivity = Some(sensitivity.into());
        self
    }

    /// This entry with its ordering guarantee stated.
    #[must_use]
    pub fn with_ordering_scope(mut self, ordering_scope: impl Into<String>) -> Self {
        self.ordering_scope = Some(ordering_scope.into());
        self
    }

    /// This entry with one synthetic example payload or CloudEvents sample
    /// appended.
    #[must_use]
    pub fn with_example(mut self, example: Value) -> Self {
        self.examples.push(example);
        self
    }

    /// This entry with one known payload field appended.
    #[must_use]
    pub fn with_payload_field(
        mut self,
        name: impl Into<String>,
        description: impl Into<String>,
    ) -> Self {
        self.payload_fields.push(PayloadField {
            name: name.into(),
            description: description.into(),
        });
        self
    }
}

/// The whole catalogue as data.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Catalogue {
    /// Every entry, by kind.
    pub entries: Vec<CatalogueEntry>,
}

/// Why a catalogue did not validate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CatalogueError {
    /// A kind that is not a dotted lowercase name.
    InvalidKind(String),
    /// The same kind twice.
    DuplicateKind(String),
    /// An entry that names one emitter twice.
    RepeatedEmitter {
        /// The entry's kind.
        kind: String,
        /// The repeated name.
        emitter: String,
    },
    /// An empty required field or a whitespace-only optional metadata field.
    EmptyField {
        /// The entry's kind.
        kind: String,
        /// Which field was empty.
        field: &'static str,
    },
    /// An emitted kind with no entry.
    Uncatalogued(Vec<String>),
    /// Payload fields that the kind's entry does not name.
    UncataloguedFields {
        /// The emitted kind.
        kind: String,
        /// The fields nobody declared, sorted.
        fields: Vec<String>,
    },
    /// A payload that is neither an object nor null, so has no fields.
    PayloadNotAnObject(String),
    /// A kind check asked about that is not a valid kind at all.
    BadQuery(String),
}

impl fmt::Display for CatalogueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKind(kind) => write!(f, "invalid catalogue kind {kind:?}"),
            Self::DuplicateKind(kind) => write!(f, "kind {kind:?} appears twice in the catalogue"),
            Self::RepeatedEmitter { kind, emitter } => {
                write!(
                    f,
                    "catalogue entry {kind:?} names emitter {emitter:?} twice"
                )
            }
            Self::EmptyField { kind, field } => {
                write!(f, "catalogue entry {kind:?} has an empty {field}")
            }
            Self::Uncatalogued(kinds) => {
                write!(
                    f,
                    "emitted kinds missing from the catalogue: {}",
                    kinds.join(", ")
                )
            }
            Self::UncataloguedFields { kind, fields } => write!(
                f,
                "payload fields of {kind:?} missing from the catalogue: {}",
                fields.join(", ")
            ),
            Self::PayloadNotAnObject(kind) => {
                write!(f, "the payload of {kind:?} is not an object")
            }
            Self::BadQuery(kind) => write!(f, "invalid kind {kind:?}"),
        }
    }
}

impl std::error::Error for CatalogueError {}

impl Catalogue {
    /// An empty catalogue.
    #[must_use]
    pub fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// The version-controlled catalogue of the machines' events, parsed from
    /// [`MACHINES_JSON`] (`catalogue/machines.json`).
    pub fn machines() -> Result<Self, String> {
        serde_json::from_str(MACHINES_JSON).map_err(|err| err.to_string())
    }

    /// The catalogue seeded from the events cut's envelope kinds: the
    /// kinds the four current emitters emit (instance lifecycle and drift,
    /// plan, job, admission/holder, GPU tenants, storage), plus the
    /// watchdog's planned kinds. Consumers, severities and payload fields
    /// are stated only where the cut records them; UNKNOWN stays empty.
    #[must_use]
    pub fn builtin() -> Self {
        let chan = "rust channel and in-process stream";
        let mut entries: Vec<CatalogueEntry> = Vec::new();
        // instance lifecycle (clnx translates libvirt events; cwld emits)
        for kind in [
            "instance.defined",
            "instance.starting",
            "instance.running",
            "instance.paused",
            "instance.stopping",
            "instance.stopped",
            "instance.failed",
            "instance.undefined",
            "instance.drift",
            "instance.dirty",
            "instance.reset",
            "instance.hard_stop",
        ] {
            entries.push(CatalogueEntry::new(kind, "cwld", chan));
        }
        // the driver emits the lifecycle kinds as well as the runtime
        for index in [0, 1, 2, 4, 5, 6] {
            entries[index].also_emitted_by = vec!["clnx".to_owned()];
        }
        // paused and undefined come from the driver alone
        entries[3].emitter = "clnx".to_owned();
        entries[7].emitter = "clnx".to_owned();
        // plan and CI job kinds (cwld)
        for kind in [
            "plan.started",
            "plan.step_failed",
            "plan.handoff_failed",
            "plan.completed",
            "plan.incomplete",
            "job.started",
            "job.finished",
        ] {
            entries.push(CatalogueEntry::new(
                kind,
                "cwld",
                "return value of the plan executor",
            ));
        }
        // admission, holder and GPU kinds (cdct protocol)
        for kind in [
            "admission.granted",
            "holder.released",
            "holder.reconciled",
            "gpu.tenant_shed",
            "gpu.tenant_restored",
            "gpu.device_plugin_restart",
        ] {
            entries.push(CatalogueEntry::new(
                kind,
                "cdct",
                "cdct protocol event message",
            ));
        }
        // consumers stay empty here: the cut names clients for these rows
        // without a crate that can be checked, and an empty list means
        // "not recorded", which the emitter fills in when it takes cevt.
        // storage kinds (czfs: one JSON line per event on standard error)
        for kind in [
            "dataset.converged",
            "dataset.drift",
            "disk.created",
            "disk.reset",
            "image.cloned",
            "snapshot.created",
            "layout.verified",
            "layout.drift",
            "save.removed",
            "save.failed_restore",
        ] {
            entries.push(CatalogueEntry::new(
                kind,
                "czfs",
                "one JSON line per event on standard error",
            ));
        }
        // the watchdog's planned kinds (letter h; the heartbeat exists, the kinds do not)
        for kind in ["node.silent", "node.power_cycle", "node.recovered"] {
            entries.push(
                CatalogueEntry::new(
                    kind,
                    "cnwd",
                    "planned: carrier to be declared by the emitter",
                )
                .planned(),
            );
        }
        Self { entries }
    }

    /// Add an entry; validation happens in [`Self::validate`] so a whole
    /// catalogue is checked at once.
    pub fn add(&mut self, entry: CatalogueEntry) {
        self.entries.push(entry);
    }

    /// Every kind in the catalogue, in catalogue order.
    pub fn kinds(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|e| e.kind.as_str())
    }

    /// The entry for a kind, if the catalogue has one.
    #[must_use]
    pub fn get(&self, kind: &str) -> Option<&CatalogueEntry> {
        self.entries.iter().find(|e| e.kind == kind)
    }

    /// Whether the catalogue has an entry for a kind.
    #[must_use]
    pub fn contains(&self, kind: &str) -> bool {
        self.get(kind).is_some()
    }

    /// Validate the whole catalogue: kinds are dotted lowercase names,
    /// kinds are unique, and every entry names its emitter and carrier.
    pub fn validate(&self) -> Result<(), CatalogueError> {
        let mut seen = BTreeSet::new();
        for entry in &self.entries {
            if !is_valid_kind(&entry.kind) {
                return Err(CatalogueError::InvalidKind(entry.kind.clone()));
            }
            if !seen.insert(entry.kind.clone()) {
                return Err(CatalogueError::DuplicateKind(entry.kind.clone()));
            }
            if entry.emitter.is_empty() {
                return Err(CatalogueError::EmptyField {
                    kind: entry.kind.clone(),
                    field: "emitter",
                });
            }
            let mut emitters = BTreeSet::from([entry.emitter.as_str()]);
            for emitter in &entry.also_emitted_by {
                if emitter.trim().is_empty() {
                    return Err(CatalogueError::EmptyField {
                        kind: entry.kind.clone(),
                        field: "also_emitted_by",
                    });
                }
                if !emitters.insert(emitter) {
                    return Err(CatalogueError::RepeatedEmitter {
                        kind: entry.kind.clone(),
                        emitter: emitter.clone(),
                    });
                }
            }
            if entry.carrier.is_empty() {
                return Err(CatalogueError::EmptyField {
                    kind: entry.kind.clone(),
                    field: "carrier",
                });
            }
            for (field, value) in [
                ("confirmed_by", &entry.confirmed_by),
                ("ownership", &entry.ownership),
                ("sensitivity", &entry.sensitivity),
                ("ordering_scope", &entry.ordering_scope),
            ] {
                if let Some(text) = value
                    && text.trim().is_empty()
                {
                    return Err(CatalogueError::EmptyField {
                        kind: entry.kind.clone(),
                        field,
                    });
                }
            }
        }
        Ok(())
    }

    /// The check an emitter runs over every kind it emits: each must be a
    /// valid kind and have an entry. Returns the missing kinds, sorted, so
    /// a failure names every gap at once.
    pub fn check_emitted<'a>(
        &self,
        emitted: impl IntoIterator<Item = &'a str>,
    ) -> Result<(), CatalogueError> {
        let mut missing = BTreeSet::new();
        for kind in emitted {
            if !is_valid_kind(kind) {
                return Err(CatalogueError::BadQuery(kind.to_owned()));
            }
            if !self.contains(kind) {
                missing.insert(kind.to_owned());
            }
        }
        if missing.is_empty() {
            Ok(())
        } else {
            Err(CatalogueError::Uncatalogued(missing.into_iter().collect()))
        }
    }

    /// The check an emitter runs over the payload of each event it emits:
    /// the kind must have an entry and the entry must name every field of
    /// `data`. A `null` payload has no fields, and an entry that names none
    /// allows none. Not every named field has to be sent. The count of lost
    /// events ([`EVENTS_LOST`]), which a
    /// [`Recorder`](crate::Recorder) adds, needs no entry.
    ///
    /// ```
    /// use cevt::Catalogue;
    /// use serde_json::json;
    ///
    /// let catalogue = Catalogue::machines().expect("the machines catalogue");
    /// let data = json!({"instance": "example-vm", "snapshot": "clean"});
    /// assert!(catalogue.check_emitted_fields("disk.reset", &data).is_ok());
    /// let data = json!({"instance": "example-vm", "took_ms": 12});
    /// assert!(catalogue.check_emitted_fields("disk.reset", &data).is_err());
    /// ```
    pub fn check_emitted_fields(&self, kind: &str, data: &Value) -> Result<(), CatalogueError> {
        self.check_emitted([kind])?;
        let sent = match data {
            Value::Null => return Ok(()),
            Value::Object(sent) => sent,
            _ => return Err(CatalogueError::PayloadNotAnObject(kind.to_owned())),
        };
        let named: BTreeSet<&str> = self
            .get(kind)
            .into_iter()
            .flat_map(|entry| &entry.payload_fields)
            .map(|field| field.name.as_str())
            .collect();
        let fields: BTreeSet<&String> = sent
            .keys()
            .filter(|name| !named.contains(name.as_str()) && *name != EVENTS_LOST)
            .collect();
        if fields.is_empty() {
            Ok(())
        } else {
            Err(CatalogueError::UncataloguedFields {
                kind: kind.to_owned(),
                fields: fields.into_iter().cloned().collect(),
            })
        }
    }

    /// The entries that `source` emits, as the emitter or as one of the
    /// further ones, in catalogue order.
    #[must_use]
    pub fn by_emitter(&self, source: &str) -> Vec<&CatalogueEntry> {
        self.entries
            .iter()
            .filter(|e| e.emitter == source || e.also_emitted_by.iter().any(|s| s == source))
            .collect()
    }

    /// Render the catalogue as a deterministic GitHub-Flavored Markdown table
    /// in entry order.
    ///
    /// When an entry carries `confirmed_by`, `; confirmed by: <rule>` is
    /// appended to its Carrier cell. Pipes (`|`) and newlines inside cells are
    /// escaped so every entry stays on one table row.
    #[must_use]
    pub fn to_markdown(&self, title: &str) -> String {
        use std::fmt::Write as _;

        let mut out = String::new();
        let _ = writeln!(out, "# {}\n", escape_md_line(title));
        out.push_str("| Kind | Emitter | Carrier | Consumers | Payload fields | State |\n");
        out.push_str("|---|---|---|---|---|---|\n");
        for entry in &self.entries {
            let kind = escape_md_cell(&entry.kind);
            let mut emitter = format!("`{}`", escape_md_cell(&entry.emitter));
            for (index, further) in entry.also_emitted_by.iter().enumerate() {
                let joint = if index == 0 { ", also " } else { ", " };
                let _ = write!(emitter, "{joint}`{}`", escape_md_cell(further));
            }
            let mut carrier = escape_md_cell(&entry.carrier);
            if let Some(rule) = &entry.confirmed_by {
                carrier.push_str("; confirmed by: ");
                carrier.push_str(&escape_md_cell(rule));
            }
            let consumers = if entry.consumers.is_empty() {
                "—".to_owned()
            } else {
                entry
                    .consumers
                    .iter()
                    .map(|c| format!("`{}`", escape_md_cell(c)))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let payload_fields = if entry.payload_fields.is_empty() {
                "—".to_owned()
            } else {
                entry
                    .payload_fields
                    .iter()
                    .map(|f| {
                        format!(
                            "`{}`: {}",
                            escape_md_cell(&f.name),
                            escape_md_cell(&f.description)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("; ")
            };
            let state = match entry.state {
                EntryState::Exists => "exists",
                EntryState::Planned => "planned",
            };
            let _ = writeln!(
                out,
                "| `{kind}` | {emitter} | {carrier} | {consumers} | {payload_fields} | {state} |"
            );
        }
        out
    }

    /// Render one canonical CloudEvents 1.0 JSON line per example across all
    /// entries in catalogue order, using synthetic `host`, monotonic sequence
    /// numbers starting at `1`, and timestamps `base_at + seq` milliseconds.
    ///
    /// Pure and deterministic: validates the catalogue first, reads no clock,
    /// and performs no I/O.
    pub fn to_cloudevents_jsonl(
        &self,
        host: &str,
        base_at: Timestamp,
    ) -> Result<String, CatalogueError> {
        self.validate()?;
        let mut out = String::new();
        let mut seq = 1u64;
        for entry in &self.entries {
            let subject = example_subject(entry);
            let severity = entry.severity.unwrap_or(Severity::Info);
            for example in &entry.examples {
                let mut log = EventLog::new(host, Source::from_name(&entry.emitter), seq);
                let event = log
                    .try_emit(
                        Timestamp::from_millis(base_at.as_millis().saturating_add(seq)),
                        entry.kind.clone(),
                        subject.clone(),
                        severity,
                        example.clone(),
                    )
                    .map_err(|err| CatalogueError::InvalidKind(err.0))?;
                // Serialising a catalogue example cannot fail: the payload is
                // already a JSON value and every other field is a string.
                let line = serde_json::to_string(&event).expect("event serialises");
                out.push_str(&line);
                out.push('\n');
                seq = seq.saturating_add(1);
            }
        }
        Ok(out)
    }
}

/// The synthetic subject an entry's examples are emitted about.
///
/// Deterministic and derived only from the entry: the family (`ownership`)
/// decides first where it names a shape, then the well-known kind prefixes,
/// and anything else is about one synthetic instance.
fn example_subject(entry: &CatalogueEntry) -> Subject {
    match entry.ownership.as_deref() {
        Some("chqf") if entry.kind.starts_with("save.") => Subject::instance("example-vm"),
        Some("chqf") => Subject::dataset("pool/example"),
        Some("chqh") => Subject::with_id("node", "node-0"),
        Some("chqn") => Subject::with_id("net", "example-unit"),
        Some("cid") => Subject::with_id("ref", "main"),
        Some("chqq") => Subject::with_id("head", "0000000000000000000000000000000000000000"),
        Some("chqb") => Subject::with_id("backup", "example-db"),
        Some("chqr") => Subject::with_id("drill", "openbao"),
        _ if entry.kind.starts_with("gpu.") => Subject::tenant("gpu-tenant-0"),
        _ if entry.kind.starts_with("holder.") || entry.kind.starts_with("admission.") => {
            Subject::holder("gpu-holder-0")
        }
        _ if entry.kind.starts_with("job.") || entry.kind.starts_with("plan.") => Subject::host(),
        _ => Subject::instance("example-vm"),
    }
}

fn escape_md_line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}

fn escape_md_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '|' => out.push_str(r"\|"),
            '\r' => {
                if chars.peek() == Some(&'\n') {
                    chars.next();
                }
                out.push(' ');
            }
            '\n' => out.push(' '),
            other => out.push(other),
        }
    }
    out
}
