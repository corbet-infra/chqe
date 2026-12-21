//! The one writer of an events file. This is the only part of the crate that
//! touches the file system.
//!
//! An events file holds one event per line, in the CloudEvents 1.0 JSON
//! format, appended. Beside `<FILE>` stand `<FILE>.seq` with the number of
//! the next event as plain decimal text and the empty `<FILE>.lock` that
//! writers take turns through. Whatever rotates the events file moves `<FILE>`
//! alone: the other two stay where they are while an emitter runs.
//!
//! ```no_run
//! use cevt::{EventsFile, Severity, Subject, Timestamp, host_name};
//! use serde_json::json;
//!
//! let host = host_name(None)?; // or the configured name: Some("host-a")
//! let events = EventsFile::new("/var/lib/example/net.jsonl", &host, "netevents")?;
//! // an error is reported, never fatal: the tool carries on with its work
//! if let Err(error) = events.append(
//!     Timestamp::from_secs(1_700_000_000),
//!     "net.link",
//!     Subject::with_id("net", "example-routes.service"),
//!     Severity::Info,
//!     json!({"pattern_kind": "link", "unit": "example-routes.service", "line": "eth0 UP"}),
//! ) {
//!     eprintln!("event not recorded: {error}");
//! }
//! # Ok::<(), cevt::EventsFileError>(())
//! ```
//!
//! What holds:
//!
//! - **Numbers continue.** The next number is the larger of what `<FILE>.seq`
//!   says and one past the last event in the file, and 1 when neither says
//!   anything. So it survives a restart, a lost or outdated `.seq` and a
//!   rotation of the file that keeps `.seq`.
//! - **No number is given twice.** Appends take turns through a lock on
//!   `<FILE>.lock`, and a number is taken in `.seq` before its event is
//!   written. A writer that is killed in between leaves a gap. A consumer
//!   tells events apart by source and id, so a deployment gives each source
//!   on a host one events file.
//! - **An `Err` means that no event was appended.** Its number goes to the next
//!   one, unless `.seq` cannot be put back, which leaves a gap.
//! - **What is written reads back.** An event that [`Event`] could not be read
//!   from again is refused.
//! - **The file is only appended to**, and opened anew for each event, so
//!   rotating it away needs no signal. A line that a crash left unfinished
//!   stays on its own line.
//! - **Nothing is made before the first event**: a dry run that appends
//!   nothing leaves no file.
//! - **An append waits** as long as another writer has the lock, so a stopped
//!   writer holds up the others.
//! - **`Ok` is not synced to the disk.** A power cut can lose the last events,
//!   and their numbers may then be given again.

use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::event::{
    Event, EventId, InvalidKind, InvalidSource, InvalidSubject, Severity, Source, Subject,
    Timestamp, is_valid_kind,
};

/// Where Linux states the name of the machine.
const KERNEL_HOST_NAME: &str = "/proc/sys/kernel/hostname";

/// The largest end of a file that is searched for the last event.
const TAIL_MAX: u64 = 16 << 20;

/// Why an event was not recorded. The caller reports it and carries on.
#[derive(Debug)]
#[non_exhaustive]
pub enum EventsFileError {
    /// No usable host name: none at all, or one that does not name this
    /// machine, such as `localhost`.
    Host(String),
    /// An empty source.
    Source(InvalidSource),
    /// A kind that is not a dotted lowercase name.
    Kind(InvalidKind),
    /// A subject that cannot be written: an empty kind or id, or a `/` in
    /// the kind.
    Subject(InvalidSubject),
    /// `<FILE>.seq` is missing or holds no number, and no event to continue
    /// from was found at the end of the events file. Writing the next number
    /// into it, or 1 to start anew, lets the appends go on.
    Seed(PathBuf),
    /// The line would not read back as an event: a time after the year 9999,
    /// for example, or a payload nested too deeply.
    Unreadable(serde_json::Error),
    /// The file system refused.
    Io {
        /// The events file.
        path: PathBuf,
        /// What happened.
        error: io::Error,
    },
}

impl fmt::Display for EventsFileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Host(name) => write!(f, "no host name for the events: {name:?}"),
            Self::Source(error) => error.fmt(f),
            Self::Kind(error) => error.fmt(f),
            Self::Subject(error) => error.fmt(f),
            Self::Seed(path) => write!(
                f,
                "{}: no number in it, and no event found to continue from",
                path.display()
            ),
            Self::Unreadable(error) => write!(f, "the event would not read back: {error}"),
            Self::Io { path, error } => write!(f, "events file {}: {error}", path.display()),
        }
    }
}

impl std::error::Error for EventsFileError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { error, .. } => Some(error),
            Self::Unreadable(error) => Some(error),
            _ => None,
        }
    }
}

/// The host name an emitter writes under: the configured one, and without one
/// (`None`, or empty) the name the Linux kernel has.
///
/// `localhost` and its forms name no machine in particular and are refused:
/// two machines writing under it would give their events the same ids. There
/// is no kernel name to fall back to outside Linux.
pub fn host_name(configured: Option<&str>) -> Result<String, EventsFileError> {
    let name = match configured.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => name.to_owned(),
        None => fs::read_to_string(KERNEL_HOST_NAME)
            .unwrap_or_default()
            .trim()
            .to_owned(),
    };
    check_host(&name)?;
    Ok(name)
}

fn check_host(name: &str) -> Result<(), EventsFileError> {
    let unusable = name.is_empty()
        || name == "(none)"
        || name == "localhost"
        || name.starts_with("localhost.")
        || name
            .chars()
            .any(|c| c == '/' || c.is_whitespace() || c.is_control());
    if unusable {
        return Err(EventsFileError::Host(name.to_owned()));
    }
    Ok(())
}

/// One events file, and the host and source that write it. See the
/// [module](self) for what holds.
///
/// The value keeps no number of its own: every append reads where the file
/// stands, so it can be shared, cloned and made anew at any time.
#[derive(Debug, Clone)]
pub struct EventsFile {
    path: PathBuf,
    host: String,
    source: Source,
}

impl EventsFile {
    /// The writer of the events file at `path` for `source` on `host`
    /// (see [`host_name`]). Touches nothing.
    pub fn new(
        path: impl Into<PathBuf>,
        host: &str,
        source: impl Into<Source>,
    ) -> Result<Self, EventsFileError> {
        check_host(host)?;
        let source = source.into();
        if source.as_str().is_empty() {
            return Err(EventsFileError::Source(InvalidSource(String::new())));
        }
        Ok(Self {
            path: path.into(),
            host: host.to_owned(),
            source,
        })
    }

    /// The events file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Append one event and return it as written, with its number and id.
    ///
    /// Missing parent directories are made. An `Err` means that nothing was
    /// appended and no number was used.
    pub fn append(
        &self,
        at: Timestamp,
        kind: impl Into<String>,
        subject: Subject,
        severity: Severity,
        data: Value,
    ) -> Result<Event, EventsFileError> {
        self.write(Event {
            id: EventId(String::new()),
            at,
            host: self.host.clone(),
            source: self.source.clone(),
            kind: kind.into(),
            subject,
            severity,
            seq: 0,
            data,
            trace: None,
        })
    }

    /// Append an event that already exists, as a library that builds events
    /// with an [`EventLog`](crate::EventLog) hands them on.
    ///
    /// Its `host`, `seq` and `id` are replaced by the file's; everything
    /// else, the source and the trace included, stays. Returns the event as
    /// written.
    pub fn append_event(&self, event: Event) -> Result<Event, EventsFileError> {
        self.write(event)
    }

    fn write(&self, mut event: Event) -> Result<Event, EventsFileError> {
        event.host.clone_from(&self.host);
        number(&mut event, 0);
        check(&event)?;
        let failed = |error| EventsFileError::Io {
            path: self.path.clone(),
            error,
        };

        if let Some(parent) = self.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(failed)?;
        }
        // The turn is held on a file of its own, which nothing rotates, and the
        // events file is opened only then: the one that is there now.
        let turn = open(&beside(&self.path, ".lock")).map_err(failed)?;
        turn.lock().map_err(failed)?;
        let mut file = open(&self.path).map_err(failed)?;
        let length = file.metadata().map_err(failed)?.len();
        let (last, unfinished, searched_all) = tail(&mut file, length).map_err(failed)?;

        let seed = beside(&self.path, ".seq");
        let after_last = last.map(|seq| seq.saturating_add(1));
        let seq = match fs::read_to_string(&seed) {
            Ok(text) => match text.trim().parse::<u64>() {
                Ok(said) => said.max(after_last.unwrap_or(1)).max(1),
                Err(_) => after_last.ok_or_else(|| EventsFileError::Seed(seed.clone()))?,
            },
            // 1 is right only for a file known to hold no event.
            Err(error) if error.kind() == io::ErrorKind::NotFound => after_last
                .or(searched_all.then_some(1))
                .ok_or_else(|| EventsFileError::Seed(seed.clone()))?,
            Err(error) => after_last.ok_or_else(|| failed(error))?,
        };

        number(&mut event, seq);
        let mut line = if unfinished {
            "\n".to_owned()
        } else {
            String::new()
        };
        line.push_str(&serde_json::to_string(&event).map_err(|error| failed(error.into()))?);
        line.push('\n');
        // The number is taken before the line is written: a writer that stops
        // here or later cannot leave it to be given again.
        self.write_seed(&seed, seq.saturating_add(1))
            .map_err(failed)?;
        if let Err(error) = file.write_all(line.as_bytes()) {
            // Take back what of the line arrived, and the number with it. The
            // error of the append is the one to report.
            let _ = file.set_len(length);
            let _ = self.write_seed(&seed, seq);
            return Err(failed(error));
        }
        Ok(event)
    }

    /// Replace the sequence file in one step, so that it is never half written.
    fn write_seed(&self, seed: &Path, next: u64) -> io::Result<()> {
        let part = beside(&self.path, ".seq.tmp");
        fs::write(&part, format!("{next}\n"))?;
        fs::rename(&part, seed)
    }
}

/// The number of an event and the id that carries it.
fn number(event: &mut Event, seq: u64) {
    event.id = EventId(format!("{}/{seq}", event.host));
    event.seq = seq;
}

/// Open for reading and appending, and make the file if there is none.
fn open(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .create(true)
        .open(path)
}

/// What the `machine-event` schema asks of the values a caller gives, and that
/// the line can be read back.
fn check(event: &Event) -> Result<(), EventsFileError> {
    if event.source.as_str().is_empty() {
        return Err(EventsFileError::Source(InvalidSource(String::new())));
    }
    if !is_valid_kind(&event.kind) {
        return Err(EventsFileError::Kind(InvalidKind(event.kind.clone())));
    }
    let subject = &event.subject;
    if subject.kind.is_empty() || subject.kind.contains('/') || subject.id.as_deref() == Some("") {
        return Err(EventsFileError::Subject(InvalidSubject(
            subject.to_cloud_string(),
        )));
    }
    serde_json::to_string(event)
        .and_then(|line| serde_json::from_str::<Event>(&line))
        .map_err(EventsFileError::Unreadable)?;
    Ok(())
}

/// `<path><suffix>`.
fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// The number of the last event in the file, whether the file ends in the
/// middle of a line, and whether the search reached the start of the file.
fn tail(file: &mut File, length: u64) -> io::Result<(Option<u64>, bool, bool)> {
    let mut window = 4096;
    loop {
        let start = length.saturating_sub(window);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        Read::by_ref(file)
            .take(length - start)
            .read_to_end(&mut bytes)?;
        let unfinished = bytes.last().is_some_and(|&byte| byte != b'\n');
        // A window that starts inside the file starts inside a line.
        let skipped = if start == 0 {
            0
        } else {
            bytes
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(bytes.len(), |end| end + 1)
        };
        let whole = &bytes[skipped..];
        let last = whole.rsplit(|&byte| byte == b'\n').find_map(|line| {
            serde_json::from_slice::<Value>(line)
                .ok()?
                .get("seq")?
                .as_u64()
        });
        if last.is_some() || start == 0 || window >= TAIL_MAX {
            return Ok((last, unfinished, start == 0));
        }
        window *= 16;
    }
}
