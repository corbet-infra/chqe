//! The one writer of an events file. This is the only part of the crate that
//! touches the file system.
//!
//! An events file holds one event per line, in the CloudEvents 1.0 JSON
//! format, appended. Beside `<FILE>` stand `<FILE>.seq` with the number of
//! the next event as plain decimal text and the empty `<FILE>.lock` that
//! writers take turns through.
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
//! - **`Ok` means the line is in the file and synced.** An `Err` means that no
//!   event was appended. Its number goes to the next one, unless `.seq` cannot
//!   be put back, or the sync failed: then a reader may already have taken the
//!   line, which is cut off and leaves a gap. The directory is not synced, so
//!   after a power cut `.seq` may be an older one; if the file was rotated
//!   since, a number can come again.
//! - **One event per line, each readable.** An event that [`Event`] could not
//!   be read from again is refused. A line that a writer did not finish was
//!   never reported as written: the next writer moves it to `<FILE>.torn`. A
//!   last line without a newline is therefore not to be read yet.
//! - **Rotation needs no signal**: the file is opened anew for each event.
//!   Whatever moves, cuts or removes it holds a lock on `<FILE>.lock` while it
//!   does (`flock <FILE>.lock mv <FILE> <FILE>.1`), so that nothing is written
//!   behind its back. `.seq` and `.lock` stay.
//! - **A link is followed**: `.seq`, `.lock` and `.torn` stand beside the file
//!   it leads to, so every name of one file shares the numbers.
//! - **Nothing is made before the first event**: a dry run that appends
//!   nothing leaves no file.
//! - **An append waits** as long as another writer or a rotation has the lock,
//!   so a stopped or slow holder holds up the others. A tool that must go on
//!   sets a limit ([`EventsFile::with_wait_limit`]); past it the append is
//!   [`Busy`](EventsFileError::Busy) and nothing is appended.

use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use serde::de::IgnoredAny;
use serde_json::Value;

use crate::event::{
    Event, EventId, InvalidKind, InvalidSource, InvalidSubject, Severity, Source, Subject,
    Timestamp, is_valid_kind,
};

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
    /// There is no number to go on from: `<FILE>.seq` is missing or holds
    /// none, and no event was found at the end of the events file, or the last
    /// number there is has been reached. Writing the next number into `.seq`,
    /// or 1 to start anew, lets the appends go on.
    Seed(PathBuf),
    /// The line would not read back as an event: a time after the year 9999,
    /// for example, or a payload nested too deeply.
    Unreadable(serde_json::Error),
    /// The lock was held by another for longer than the limit set with
    /// [`EventsFile::with_wait_limit`].
    Busy(PathBuf),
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
            Self::Seed(path) => write!(f, "{}: no number to go on from", path.display()),
            Self::Unreadable(error) => write!(f, "the event would not read back: {error}"),
            Self::Busy(path) => write!(
                f,
                "{}: its lock was held for longer than the wait limit",
                path.display()
            ),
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
/// (`None`, or empty) the name the kernel has, asked with `uname`: a file that
/// states it exists on Linux only, and not in FreeBSD's Linux layer. Outside
/// Unix there is no name to fall back to.
///
/// `localhost` and its forms name no machine in particular and are refused:
/// two machines writing under it would give their events the same ids.
pub fn host_name(configured: Option<&str>) -> Result<String, EventsFileError> {
    let name = match configured.map(str::trim).filter(|name| !name.is_empty()) {
        Some(name) => name.to_owned(),
        None => kernel_host_name(),
    };
    check_host(&name)?;
    Ok(name)
}

#[cfg(unix)]
fn kernel_host_name() -> String {
    let said = rustix::system::uname();
    said.nodename()
        .to_str()
        .unwrap_or_default()
        .trim()
        .to_owned()
}

#[cfg(not(unix))]
fn kernel_host_name() -> String {
    String::new()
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
    wait_limit: Option<Duration>,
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
            wait_limit: None,
        })
    }

    /// This writer, with a limit on how long an append waits for its turn.
    /// Past it the append returns [`EventsFileError::Busy`] and nothing is
    /// appended. Without a limit an append waits as long as the lock is held.
    #[must_use]
    pub fn with_wait_limit(mut self, limit: Duration) -> Self {
        self.wait_limit = Some(limit);
        self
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
        let event = Event {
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
        };
        self.write(event, |_| || {})
    }

    /// Append an event that already exists, as a library that builds events
    /// with an [`EventLog`](crate::EventLog) hands them on.
    ///
    /// Its `host`, `seq` and `id` are replaced by the file's; everything
    /// else, the source and the trace included, stays. Returns the event as
    /// written.
    pub fn append_event(&self, event: Event) -> Result<Event, EventsFileError> {
        self.write(event, |_| || {})
    }

    /// [`append_event`](EventsFile::append_event) with work that goes with the
    /// line while no other writer has the turn: `turn` may add to the payload
    /// just before the line is written, and what it returns runs only once the
    /// line is in the file.
    pub(crate) fn write<D: FnOnce()>(
        &self,
        mut event: Event,
        turn: impl FnOnce(&mut Value) -> D,
    ) -> Result<Event, EventsFileError> {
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
        let path = resolve(&self.path);
        // The turn is held on a file of its own, which nothing rotates, and the
        // events file is opened only then: the one that is there now.
        let lock = open(&beside(&path, ".lock")).map_err(failed)?;
        match self.wait_limit {
            None => lock.lock().map_err(failed)?,
            Some(limit) => {
                if !lock_within(&lock, limit).map_err(failed)? {
                    return Err(EventsFileError::Busy(self.path.clone()));
                }
            }
        }
        let mut file = open(&path).map_err(failed)?;
        let end = tail(&mut file).map_err(failed)?;

        let seed = beside(&path, ".seq");
        let after_last = end.last.map(|seq| seq.saturating_add(1));
        let seq = match fs::read_to_string(&seed) {
            Ok(text) => match text.trim().parse::<u64>() {
                Ok(said) => said.max(after_last.unwrap_or(1)).max(1),
                Err(_) => after_last.ok_or_else(|| EventsFileError::Seed(seed.clone()))?,
            },
            // 1 is right only for a file known to hold no event.
            Err(error) if error.kind() == io::ErrorKind::NotFound => after_last
                .or(end.searched_all.then_some(1))
                .ok_or_else(|| EventsFileError::Seed(seed.clone()))?,
            Err(error) => after_last.ok_or_else(|| failed(error))?,
        };

        // A line that a writer did not finish goes to `<FILE>.torn`; where it
        // cannot be moved, it stays as a line of its own.
        let newline_first = match end.torn {
            Some((at, bytes)) => set_aside(&path, &file, at, &bytes).is_err(),
            None => end.open,
        };

        if seq == u64::MAX {
            return Err(EventsFileError::Seed(seed));
        }
        number(&mut event, seq);
        let written = turn(&mut event.data);
        let mut line = if newline_first {
            "\n".to_owned()
        } else {
            String::new()
        };
        line.push_str(&serde_json::to_string(&event).map_err(|error| failed(error.into()))?);
        line.push('\n');
        put(&path, &mut file, &line, seq, File::sync_data).map_err(failed)?;
        written();
        Ok(event)
    }
}

/// The file the path leads to, so that every name of one events file meets on
/// one lock and one sequence file. A file that does not exist yet is followed
/// through a link that leads nowhere and placed in its resolved directory.
pub(crate) fn resolve(path: &Path) -> PathBuf {
    if let Ok(real) = fs::canonicalize(path) {
        return real;
    }
    let mut path = path.to_path_buf();
    // As many links as the kernel follows; a loop fails at open.
    for _ in 0..40 {
        let Ok(target) = fs::read_link(&path) else {
            break;
        };
        // An absolute target replaces the whole path.
        path = path.parent().unwrap_or(Path::new("")).join(target);
    }
    let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else {
        return path;
    };
    let dir = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    match fs::canonicalize(dir) {
        Ok(dir) => dir.join(name),
        Err(_) => path,
    }
}

/// Whether the lock was had within `limit`. No call waits for a lock with a
/// limit, so it is tried again, in steps that grow to 10 ms.
pub(crate) fn lock_within(file: &File, limit: Duration) -> io::Result<bool> {
    let started = Instant::now();
    let mut step = Duration::from_micros(100);
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(true),
            Err(TryLockError::Error(error)) => return Err(error),
            Err(TryLockError::WouldBlock) => {}
        }
        let left = limit.saturating_sub(started.elapsed());
        if left.is_zero() {
            return Ok(false);
        }
        thread::sleep(step.min(left));
        step = (step * 2).min(Duration::from_millis(10));
    }
}

/// Append the line of the event with number `seq`, which is below `u64::MAX`,
/// to the events file of `path`, open as `file`, and make it last with `sync`.
/// On an error the line is cut off again; the error of the append is the one to
/// report.
fn put(
    path: &Path,
    file: &mut File,
    line: &str,
    seq: u64,
    sync: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<()> {
    let length = file.metadata()?.len();
    // The number is taken before the line is written: a writer that stops here
    // or later cannot leave it to be given again.
    write_seed(path, seq + 1)?;
    if let Err(error) = file.write_all(line.as_bytes()) {
        // no reader had the line, so the number goes back too
        let _ = file.set_len(length);
        let _ = write_seed(path, seq);
        return Err(error);
    }
    if let Err(error) = sync(file) {
        // a reader may have taken the line: its number stays taken
        let _ = file.set_len(length);
        return Err(error);
    }
    Ok(())
}

/// Replace the sequence file in one step, so that it is never half written.
fn write_seed(path: &Path, next: u64) -> io::Result<()> {
    let part = beside(path, ".seq.tmp");
    let mut file = File::create(&part)?;
    file.write_all(format!("{next}\n").as_bytes())?;
    file.sync_data()?;
    fs::rename(&part, beside(path, ".seq"))
}

/// Move the unfinished last line, which begins at `at`, to `<FILE>.torn`.
fn set_aside(path: &Path, file: &File, at: u64, bytes: &[u8]) -> io::Result<()> {
    let mut aside = open(&beside(path, ".torn"))?;
    let length = aside.metadata()?.len();
    let kept = aside
        .write_all(bytes)
        .and_then(|()| aside.write_all(b"\n"))
        .and_then(|()| aside.sync_data());
    if let Err(error) = kept {
        // half a copy would stay, and the next try would add to it
        let _ = aside.set_len(length);
        return Err(error);
    }
    file.set_len(at)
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
pub(crate) fn beside(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(suffix);
    PathBuf::from(name)
}

/// What the end of an events file says.
struct End {
    /// The number of the last event found.
    last: Option<u64>,
    /// The file ends without a newline.
    open: bool,
    /// The last line when it is not a whole value, and where it begins: what a
    /// writer left that stopped in the middle of it.
    torn: Option<(u64, Vec<u8>)>,
    /// The search reached the start of the file.
    searched_all: bool,
}

fn tail(file: &mut File) -> io::Result<End> {
    let length = file.metadata()?.len();
    let mut window = 4096;
    loop {
        let start = length.saturating_sub(window);
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = Vec::new();
        Read::by_ref(file)
            .take(length - start)
            .read_to_end(&mut bytes)?;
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
            // Where the last line begins, if it is within what was read.
            let begin = bytes
                .iter()
                .rposition(|&byte| byte == b'\n')
                .map(|end| end + 1)
                .or((start == 0).then_some(0));
            let torn = begin.and_then(|begin| {
                let line = &bytes[begin..];
                (!line.is_empty() && serde_json::from_slice::<IgnoredAny>(line).is_err())
                    .then(|| (start + begin as u64, line.to_vec()))
            });
            return Ok(End {
                last,
                open: bytes.last().is_some_and(|&byte| byte != b'\n'),
                torn,
                searched_all: start == 0,
            });
        }
        window *= 16;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A reader may take a line as soon as it is written, so the number of a
    /// line that could not be synced is not given again.
    #[test]
    fn a_failed_sync_leaves_a_gap() {
        let dir = std::env::temp_dir().join(format!("cevt-sync-{}", std::process::id()));
        fs::create_dir_all(&dir).expect("make a directory");
        let path = dir.join("net.jsonl");
        let mut file = open(&path).expect("the events file");

        let mut seen = String::new();
        let failed = put(&path, &mut file, "a line\n", 3, |_| {
            seen = fs::read_to_string(&path)?;
            Err(io::Error::other("no sync"))
        });

        assert!(failed.is_err());
        assert_eq!(seen, "a line\n", "a reader could take it");
        assert_eq!(fs::read_to_string(&path).expect("read"), "");
        let seed = fs::read_to_string(beside(&path, ".seq")).expect("read");
        assert_eq!(seed, "4\n");
        fs::remove_dir_all(&dir).expect("clean up");
    }
}
