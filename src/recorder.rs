//! [`Recorder`]: events recorded beside the work, never in its way.
//!
//! [`EventsFile`] writes where it is called, so its caller waits for the lock
//! and, on a dead disk, for good. A program whose work must not depend on its
//! events hands them to a recorder instead, which writes them on a thread of
//! its own.
//!
//! ```no_run
//! use cevt::{Recorder, Severity, Subject, Timestamp};
//! use serde_json::json;
//!
//! // `None`: the machine's own name; Some("host-a"): the configured one
//! let events = Recorder::new("/var/lib/example/net.jsonl", None, "netevents");
//! events.record(
//!     Timestamp::from_secs(1_700_000_000),
//!     "net.link",
//!     Subject::with_id("net", "example-routes.service"),
//!     Severity::Info,
//!     json!({"pattern_kind": "link", "unit": "example-routes.service", "line": "eth0 UP"}),
//! );
//! if let Some(lost) = events.finish() {
//!     // for the program's final report
//! }
//! ```
//!
//! What holds:
//!
//! - **The work is never stopped.** Making a recorder and handing it an event
//!   never fail, never panic and never wait for the file.
//! - **Events keep their time** and are written in the order handed over, as
//!   [`EventsFile`] writes them.
//! - **The host name is looked for anew** whenever events are written. While
//!   there is none, the events wait, at most 256 of them; the recorder looks
//!   again every second and writes them when it is there.
//! - **A lost event is counted.** The next event that gets through carries the
//!   number in its payload as [`events_lost`](EVENTS_LOST). Until then the
//!   recorder holds the number and, within a second or so, puts it into
//!   `<FILE>.lost`, where a later run finds it. That file is changed only
//!   under a lock on itself, so writers that share an events file keep one
//!   count. A number leaves it only when the event that tells it is in the
//!   events file; the file stays, empty.
//! - **The first loss is said on standard error**, and the next one only after
//!   an event got through in between. A thread of its own writes there: the
//!   caller never waits for it, and nothing else waits more than 1 s for a
//!   standard error nobody reads.
//! - **The end waits at most 6 s** for what is not written yet, and 1 s to say
//!   what was lost: dropping the recorder, or [`finish`](Recorder::finish).
//!   `std::process::exit` and a signal skip the drop, so call `finish` first.
//!   An event waits 5 s for the lock; once the lock was not had, those after
//!   it only try.
//! - **A disk that never answers is beyond this.** No thread can be ended in
//!   the middle of such a call, so the process stays after its end until the
//!   call returns, through any signal. Whoever waits for such a program sets a
//!   time limit of their own.

use std::collections::VecDeque;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::event::{Event, EventId, Severity, Source, Subject, Timestamp};
use crate::events_file::{EventsFile, EventsFileError, beside, host_name, lock_within, resolve};

/// The payload field in which an event says how many events before it were
/// not written.
pub const EVENTS_LOST: &str = "events_lost";

/// How many events may wait, for the disk or for a host name.
const WAITING: usize = 256;

/// How long a message waits for standard error to take it.
const SAY_WAIT: Duration = Duration::from_secs(1);

/// The times a recorder waits. Only the tests use others.
#[derive(Debug, Clone, Copy)]
struct Waits {
    /// For the lock of the events file; one synced line takes far less.
    lock: Duration,
    /// For the lock of `<FILE>.lost`, held to read and write one number.
    owed: Duration,
    /// Before looking again for a host name, and before a count of lost events
    /// goes into `<FILE>.lost`.
    pause: Duration,
    /// Of the end for the writer: one wait for the lock, and the rest.
    end: Duration,
}

const WAITS: Waits = Waits {
    lock: Duration::from_secs(5),
    owed: Duration::from_secs(1),
    pause: Duration::from_secs(1),
    end: Duration::from_secs(6),
};

/// What a recorder did not get into the file.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Unrecorded {
    /// How many of the events handed over are not in the file.
    pub events: u64,
    /// Why the last of them is not.
    pub why: String,
}

impl fmt::Display for Unrecorded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "events not recorded: {} ({})", self.events, self.why)
    }
}

/// Records events in an events file without ever holding up its caller. See
/// the [module](self) for what holds.
#[derive(Debug)]
pub struct Recorder {
    queue: Option<SyncSender<Event>>,
    ended: Mutex<Receiver<()>>,
    state: Arc<State>,
    open: bool,
    end_wait: Duration,
}

/// What the caller and the writing thread share.
#[derive(Debug)]
struct State {
    source: Source,
    handed: AtomicU64,
    written: AtomicU64,
    /// Lost and not yet told: neither in an event nor in `<FILE>.lost`.
    lost: AtomicU64,
    /// Why the latest event that was not written was not.
    why: Mutex<String>,
    /// Set by a loss until an event gets through: said once while set.
    failing: AtomicBool,
    /// To the thread that writes standard error, started with the first
    /// message; `None` when there is no thread.
    sayer: OnceLock<Option<SyncSender<Message>>>,
}

/// One line for standard error, and where to say that it is written.
type Message = (String, Sender<()>);

impl State {
    fn why(&self) -> String {
        self.why
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_why(&self, why: String) {
        *self.why.lock().unwrap_or_else(PoisonError::into_inner) = why;
    }

    /// Note why an event was not written, and say it if it is the first since
    /// one got through. `wait` is false on the caller's thread.
    fn fail(&self, why: impl fmt::Display, wait: bool) {
        let why = why.to_string();
        self.set_why(why.clone());
        if !self.failing.swap(true, SeqCst) {
            self.say(
                format_args!("events are not getting into the events file: {why}"),
                wait,
            );
        }
    }

    /// Not `eprintln!`, which panics when standard error cannot be written. A
    /// standard error that nobody reads holds a write for good, so a thread of
    /// its own writes, and is waited for only briefly or not at all.
    fn say(&self, what: fmt::Arguments<'_>, wait: bool) {
        let sayer = self.sayer.get_or_init(|| {
            let (sayer, messages) = sync_channel::<Message>(8);
            let write = move || {
                for (line, written) in messages {
                    let _ = io::stderr().write_all(line.as_bytes());
                    let _ = written.send(());
                }
            };
            thread::Builder::new().spawn(write).ok().map(|_| sayer)
        });
        let (written, done) = channel();
        let line = format!("{}: {what}\n", self.source);
        let sent = sayer
            .as_ref()
            .is_some_and(|sayer| sayer.try_send((line, written)).is_ok());
        if sent && wait {
            let _ = done.recv_timeout(SAY_WAIT);
        }
    }
}

impl Recorder {
    /// The recorder of the events file at `path` for `source`, on the
    /// configured `host` or, with `None`, the machine's own name (see
    /// [`host_name`]).
    pub fn new(path: impl Into<PathBuf>, host: Option<&str>, source: impl Into<Source>) -> Self {
        let host = host.map(str::to_owned);
        Self::start(path.into(), source.into(), WAITS, move || {
            host_name(host.as_deref())
        })
    }

    fn start(
        path: PathBuf,
        source: Source,
        waits: Waits,
        mut name: impl FnMut() -> Result<String, EventsFileError> + Send + 'static,
    ) -> Self {
        let state = Arc::new(State {
            source,
            handed: AtomicU64::new(0),
            written: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            why: Mutex::new(String::new()),
            failing: AtomicBool::new(false),
            sayer: OnceLock::new(),
        });
        if let Err(error) = name() {
            state.set_why(error.to_string());
        }
        let (queue, events) = sync_channel(WAITING);
        let (done, ended) = channel();
        let writer = Writer {
            path,
            name,
            state: Arc::clone(&state),
            waiting: VecDeque::new(),
            busy: false,
            waits,
        };
        let started = thread::Builder::new()
            .name("events".to_owned())
            .spawn(move || {
                writer.run(events);
                let _ = done.send(());
            });
        let queue = match started {
            Ok(_) => Some(queue),
            Err(error) => {
                state.set_why(format!("no thread to write them: {error}"));
                None
            }
        };
        Self {
            queue,
            ended: Mutex::new(ended),
            state,
            open: true,
            end_wait: waits.end,
        }
    }

    /// Why an event handed over now would not get into the file, as far as is
    /// known: right after [`new`](Recorder::new) that there is no host name,
    /// later that the last event did not get through.
    ///
    /// The recorder says a loss on standard error itself. A caller that writes
    /// this there before its work can be held by a standard error that nobody
    /// reads.
    #[must_use]
    pub fn trouble(&self) -> Option<String> {
        let known = self.state.failing.load(SeqCst) || self.state.handed.load(SeqCst) == 0;
        known
            .then(|| self.state.why())
            .filter(|why| !why.is_empty())
    }

    /// Hand over one event that happened at `at`. Returns at once.
    pub fn record(
        &self,
        at: Timestamp,
        kind: impl Into<String>,
        subject: Subject,
        severity: Severity,
        data: Value,
    ) {
        self.record_event(Event {
            id: EventId(String::new()),
            at,
            host: String::new(),
            source: self.state.source.clone(),
            kind: kind.into(),
            subject,
            severity,
            seq: 0,
            data,
            trace: None,
        });
    }

    /// Hand over an event that already exists, as
    /// [`EventsFile::append_event`] takes it. Returns at once.
    pub fn record_event(&self, event: Event) {
        self.state.handed.fetch_add(1, SeqCst);
        let why = match &self.queue {
            Some(queue) if queue.try_send(event).is_ok() => return,
            Some(_) => "the events file does not keep up".to_owned(),
            None => self.state.why(),
        };
        self.state.lost.fetch_add(1, SeqCst);
        // this is the caller's thread: nothing here waits
        self.state.fail(why, false);
    }

    /// Wait, at most 6 s, for the events handed over, and say what did not get
    /// into the file. A recorder that is only dropped waits the same and says
    /// it on standard error.
    ///
    /// Call this before `std::process::exit`, which drops nothing.
    #[must_use]
    pub fn finish(mut self) -> Option<Unrecorded> {
        self.end()
    }

    fn end(&mut self) -> Option<Unrecorded> {
        if !std::mem::replace(&mut self.open, false) {
            return None;
        }
        self.queue = None;
        let ended = self
            .ended
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .recv_timeout(self.end_wait);
        let events = self
            .state
            .handed
            .load(SeqCst)
            .saturating_sub(self.state.written.load(SeqCst));
        let why = if ended == Err(RecvTimeoutError::Timeout) {
            "the events file did not take them in time".to_owned()
        } else {
            self.state.why()
        };
        (events > 0).then_some(Unrecorded { events, why })
    }
}

impl Drop for Recorder {
    fn drop(&mut self) {
        if let Some(lost) = self.end() {
            self.state.say(format_args!("{lost}"), true);
        }
    }
}

/// The thread that writes.
struct Writer<N> {
    path: PathBuf,
    name: N,
    state: Arc<State>,
    /// Events not written yet: there was no host name for them.
    waiting: VecDeque<Event>,
    /// The lock was not had the last time.
    busy: bool,
    waits: Waits,
}

impl<N: FnMut() -> Result<String, EventsFileError>> Writer<N> {
    fn run(mut self, events: Receiver<Event>) {
        let mut stored = Instant::now();
        loop {
            // While something waits, for a host name or to be stored, it is
            // looked at again after a pause.
            let next = if self.waiting.is_empty() && self.state.lost.load(SeqCst) == 0 {
                events.recv().map_err(RecvTimeoutError::from)
            } else {
                events.recv_timeout(self.waits.pause)
            };
            match next {
                Ok(event) if self.waiting.len() < WAITING => self.waiting.push_back(event),
                Ok(_) => {
                    self.state.lost.fetch_add(1, SeqCst);
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            self.write_waiting();
            if stored.elapsed() >= self.waits.pause {
                self.owe(self.state.lost.swap(0, SeqCst));
                stored = Instant::now();
            }
        }
        // the end: once more, and what is left is lost
        self.write_waiting();
        self.owe(self.waiting.len() as u64 + self.state.lost.swap(0, SeqCst));
    }

    fn write_waiting(&mut self) {
        if self.waiting.is_empty() {
            return;
        }
        // looked for anew: it may have come since, or changed
        let file = (self.name)()
            .and_then(|host| EventsFile::new(&self.path, &host, self.state.source.clone()));
        let file = match file {
            Ok(file) => file,
            Err(error) => return self.state.fail(error, true),
        };
        while let Some(event) = self.waiting.pop_front() {
            // a stopped holder of the lock costs one wait, not one per event
            let wait = if self.busy {
                Duration::ZERO
            } else {
                self.waits.lock
            };
            let mine = self.state.lost.swap(0, SeqCst);
            let (path, patience) = (&self.path, self.waits.owed);
            let mut told = true;
            // the number in `<FILE>.lost` is read and taken out under the turn,
            // so that no other writer tells it too
            let appended = file.clone().with_wait_limit(wait).write(event, |data| {
                let owed = peek_owed(path, patience);
                told = tell(data, mine.saturating_add(owed));
                let owed = if told { owed } else { 0 };
                move || settle_owed(path, owed, patience)
            });
            match appended {
                Ok(_) => {
                    self.busy = false;
                    self.state.written.fetch_add(1, SeqCst);
                    self.state.failing.store(false, SeqCst);
                    if !told {
                        self.state.lost.fetch_add(mine, SeqCst);
                    }
                }
                Err(error) => {
                    self.busy = matches!(error, EventsFileError::Busy(_));
                    self.state.lost.fetch_add(mine + 1, SeqCst);
                    self.state.fail(error, true);
                }
            }
        }
    }

    /// Keep a number of lost events where the next writer of the file finds it;
    /// where that cannot be done, the recorder keeps it.
    fn owe(&self, lost: u64) {
        if lost > 0 && add_owed(&self.path, lost, self.waits.owed).is_err() {
            self.state.lost.fetch_add(lost, SeqCst);
        }
    }
}

/// `<FILE>.lost`, locked. It is never renamed or removed, so a lock on the file
/// itself holds for every writer.
fn lock_owed(path: &Path, create: bool, wait: Duration) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .truncate(false)
        .open(beside(&resolve(path), ".lost"))?;
    if !lock_within(&file, wait)? {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(file)
}

/// The number a `<FILE>.lost` holds.
fn read_owed(file: &mut File) -> io::Result<u64> {
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text
        .lines()
        .filter_map(|line| line.parse::<u64>().ok())
        .fold(0, u64::saturating_add))
}

/// Put `number` into an open `<FILE>.lost`, in place; nothing for 0.
fn write_owed(file: &mut File, number: u64) -> io::Result<()> {
    let text = if number == 0 {
        String::new()
    } else {
        format!("{number}\n")
    };
    file.seek(SeekFrom::Start(0))?;
    file.write_all(text.as_bytes())?;
    file.set_len(text.len() as u64)
}

/// Add to the number in `<FILE>.lost`.
fn add_owed(path: &Path, lost: u64, wait: Duration) -> io::Result<()> {
    let mut file = lock_owed(path, true, wait)?;
    let sum = read_owed(&mut file)?.saturating_add(lost);
    write_owed(&mut file, sum)
}

/// The number `<FILE>.lost` holds; 0 when it cannot be had.
fn peek_owed(path: &Path, wait: Duration) -> u64 {
    lock_owed(path, false, wait)
        .and_then(|mut file| read_owed(&mut file))
        .unwrap_or(0)
}

/// Take a number that has been told out of `<FILE>.lost`, which others may
/// have added to since. Where that fails it is told again: more, not less.
fn settle_owed(path: &Path, told: u64, wait: Duration) {
    if told == 0 {
        return;
    }
    if let Ok(mut file) = lock_owed(path, false, wait)
        && let Ok(now) = read_owed(&mut file)
    {
        let _ = write_owed(&mut file, now.saturating_sub(told));
    }
}

/// Put the number of lost events into a payload; `false` when the payload
/// cannot carry it.
fn tell(data: &mut Value, lost: u64) -> bool {
    if lost == 0 {
        return true;
    }
    if data.is_null() {
        *data = json!({});
    }
    let Some(data) = data.as_object_mut() else {
        return false;
    };
    data.insert(EVENTS_LOST.to_owned(), lost.into());
    true
}

#[cfg(test)]
mod tests;
