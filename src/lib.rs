//! The envelope library of the machines' events: the letter `e` (`chqe`) of
//! the `chq` family.
//!
//! One event value crosses every boundary — from an emitter in a machine
//! tool, over a socket or a log line, to whatever follows it. `cevt` defines
//! that value once, in the [CloudEvents](https://cloudevents.io/) 1.0 JSON
//! format, together with the three things that belong with it:
//!
//! - the envelope itself ([`Event`], [`EventLog`]): who emitted it, when,
//!   about what, how urgent, in which order, with what payload;
//! - a lossless conversion to and from the wire shape the envelope had in
//!   `cdrv` before this crate existed ([`LegacyEvent`]), together with a
//!   dual-format reader ([`Event::from_json_dual`], [`Event::from_value_dual`])
//!   and serde field adapter ([`legacy::dual`]) so consumers can accept both
//!   shapes during a rolling migration without loss;
//! - the catalogue's shape as data ([`Catalogue`]): which kinds exist, who
//!   emits and consumes them, and how they travel;
//! - the retry rule as a pure policy ([`RetryPolicy`]): an event is a hint,
//!   the state is the truth, and a sender retries with a growing pause,
//!   bounded, until the receiver reports the state it announced.
//!
//! `cevt` reads no wall clock. Its only I/O is the one writer of an events
//! file ([`events_file`]), which keeps the sequence number beside the file and
//! measures a wait for its lock only where a limit is set, and the
//! [`Recorder`], which runs that writer on a thread of its own so that
//! recording never holds up or stops the emitter's work. An emitter owns its
//! clock and its sending; a receiver owns the reported state. The rest of the
//! library only carries values and decides pure questions over them.
//!
//! ```
//! use cevt::{EventLog, RetryPolicy, Severity, Source, Subject, Timestamp};
//! use serde_json::json;
//!
//! let mut log = EventLog::new("host-a", Source::CDCT, 1);
//! let event = log.emit(
//!     Timestamp::from_secs(1_700_000_000),
//!     "instance.running",
//!     Subject::instance("example-vm"),
//!     Severity::Info,
//!     json!({"vcpus": 8}),
//! );
//! assert_eq!(event.seq, 1);
//! assert_eq!(event.id.as_str(), "host-a/1");
//!
//! // the sender retries, bounded, until the receiver reports the state
//! let policy = RetryPolicy::relay();
//! let waits: Vec<_> = policy.waits().map(|w| w.as_secs()).collect();
//! assert_eq!(waits, [2, 4, 8, 16, 32, 64, 64, 64, 46]);
//! ```
#![forbid(unsafe_code)]

pub mod catalogue;
pub mod event;
pub mod events_file;
pub mod legacy;
pub mod recorder;
pub mod retry;

pub use catalogue::{
    Catalogue, CatalogueEntry, CatalogueError, EntryState, MACHINES_JSON, PayloadField,
};
pub use event::{
    Event, EventId, EventLog, InvalidKind, InvalidSeverity, InvalidSource, InvalidSubject,
    Severity, Source, Subject, Timestamp, TimestampError, TraceId, is_valid_kind,
};
pub use events_file::{EventsFile, EventsFileError, host_name};
pub use legacy::{ConversionError, LegacyEvent, LegacySource, LegacySubject};
pub use recorder::{EVENTS_LOST, Recorder, Unrecorded};
pub use retry::{
    CheckState, Decision, Exhausted, RetryClock, RetryError, RetryPolicy, RunOutcome,
    run_until_confirmed,
};
