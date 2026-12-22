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
//! if let Some(why) = events.trouble() {
//!     // to be said in the program's own words; it goes on either way
//! }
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
//! - **The host name is looked for anew** for each event. While there is none,
//!   the events wait, at most 256 of them, and are written when it is there.
//! - **A lost event is counted.** The next event that gets through carries the
//!   number in its payload as [`events_lost`](EVENTS_LOST). Until then the
//!   number stands in `<FILE>.lost`, where a later run finds it; where not
//!   even that file can be written, it lasts as long as the recorder.
//! - **The first loss is said on standard error**, and the next one only after
//!   an event got through in between. A standard error that cannot be written
//!   is ignored.
//! - **The end waits at most 6 s** for what is not written yet: dropping the
//!   recorder, or [`finish`](Recorder::finish). An event waits 5 s for the
//!   lock; once the lock was not had, those after it only try.

use std::collections::VecDeque;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::SeqCst};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, channel, sync_channel};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::Duration;

use serde_json::{Value, json};

use crate::event::{Event, EventId, Severity, Source, Subject, Timestamp};
use crate::events_file::{EventsFile, EventsFileError, beside, host_name, resolve};

/// The payload field in which an event says how many events before it were
/// not written.
pub const EVENTS_LOST: &str = "events_lost";

/// How many events may wait, for the disk or for a host name.
const WAITING: usize = 256;

/// How long an event waits for the lock of the events file; one synced line
/// takes far less.
const LOCK_WAIT: Duration = Duration::from_secs(5);

/// How long the end waits for the writer: one wait for the lock, and the rest.
const END_WAIT: Duration = Duration::from_secs(6);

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
}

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

    fn fail(&self, why: impl fmt::Display) {
        let why = why.to_string();
        self.set_why(why.clone());
        if !self.failing.swap(true, SeqCst) {
            self.say(format_args!(
                "events are not getting into the events file: {why}"
            ));
        }
    }

    /// Not `eprintln!`, which panics when standard error cannot be written.
    fn say(&self, what: fmt::Arguments<'_>) {
        let _ = writeln!(std::io::stderr(), "{}: {what}", self.source);
    }
}

impl Recorder {
    /// The recorder of the events file at `path` for `source`, on the
    /// configured `host` or, with `None`, the machine's own name (see
    /// [`host_name`]).
    pub fn new(path: impl Into<PathBuf>, host: Option<&str>, source: impl Into<Source>) -> Self {
        let host = host.map(str::to_owned);
        Self::start(path.into(), source.into(), move || {
            host_name(host.as_deref())
        })
    }

    fn start(
        path: PathBuf,
        source: Source,
        mut name: impl FnMut() -> Result<String, EventsFileError> + Send + 'static,
    ) -> Self {
        let state = Arc::new(State {
            source,
            handed: AtomicU64::new(0),
            written: AtomicU64::new(0),
            lost: AtomicU64::new(0),
            why: Mutex::new(String::new()),
            failing: AtomicBool::new(false),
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
        }
    }

    /// Why an event handed over now would not get into the file, as far as is
    /// known: right after [`new`](Recorder::new) that there is no host name,
    /// later that the last event did not get through.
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
        self.state.fail(why);
    }

    /// Wait, at most 6 s, for the events handed over, and say what did not get
    /// into the file. A recorder that is only dropped waits the same and says
    /// it on standard error.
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
            .recv_timeout(END_WAIT);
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
            self.state.say(format_args!("{lost}"));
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
}

impl<N: FnMut() -> Result<String, EventsFileError>> Writer<N> {
    fn run(mut self, events: Receiver<Event>) {
        for event in events {
            if self.waiting.len() < WAITING {
                self.waiting.push_back(event);
            } else {
                self.state.lost.fetch_add(1, SeqCst);
            }
            self.write_waiting();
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
            Err(error) => return self.state.fail(error),
        };
        while let Some(mut event) = self.waiting.pop_front() {
            // a stopped holder of the lock costs one wait, not one per event
            let wait = if self.busy { Duration::ZERO } else { LOCK_WAIT };
            let lost = self.state.lost.swap(0, SeqCst) + claim(&self.path);
            let told = tell(&mut event.data, lost);
            match file.clone().with_wait_limit(wait).append_event(event) {
                Ok(_) => {
                    self.busy = false;
                    self.state.written.fetch_add(1, SeqCst);
                    self.state.failing.store(false, SeqCst);
                    if !told {
                        self.owe(lost);
                    }
                }
                Err(error) => {
                    self.busy = matches!(error, EventsFileError::Busy(_));
                    self.state.fail(error);
                    self.owe(lost + 1);
                }
            }
        }
    }

    /// Keep a number of lost events where the next writer of the file finds it.
    fn owe(&self, lost: u64) {
        if lost == 0 {
            return;
        }
        let kept = OpenOptions::new()
            .append(true)
            .create(true)
            .open(beside(&resolve(&self.path), ".lost"))
            .and_then(|mut file| file.write_all(format!("{lost}\n").as_bytes()));
        if kept.is_err() {
            self.state.lost.fetch_add(lost, SeqCst);
        }
    }
}

/// Take the number `<FILE>.lost` holds, so that no other writer tells it too.
fn claim(path: &Path) -> u64 {
    let path = resolve(path);
    let mine = beside(&path, &format!(".lost.{}", std::process::id()));
    if fs::rename(beside(&path, ".lost"), &mine).is_err() {
        return 0;
    }
    let lost = fs::read_to_string(&mine)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| line.parse::<u64>().ok())
        .fold(0, u64::saturating_add);
    let _ = fs::remove_file(mine);
    lost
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
mod tests {
    use std::time::Instant;

    use super::*;

    #[test]
    fn events_wait_for_a_host_name_and_keep_their_time() {
        let dir = std::env::temp_dir().join(format!("cevt-waiting-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let file = dir.join("events.jsonl");
        let named = Arc::new(AtomicBool::new(false));
        let asked = Arc::clone(&named);
        let events = Recorder::start(file.clone(), Source::from("tool"), move || {
            host_name(Some(if asked.load(SeqCst) {
                "host-a"
            } else {
                "localhost"
            }))
        });
        assert!(events.trouble().unwrap().contains("localhost"));
        let record = |secs| {
            events.record(
                Timestamp::from_secs(secs),
                "net.link",
                Subject::with_id("net", "example"),
                Severity::Info,
                json!({}),
            );
        };
        record(1);
        record(2);
        let started = Instant::now();
        while events.state.why.lock().unwrap().is_empty() || !events.state.failing.load(SeqCst) {
            assert!(started.elapsed() < Duration::from_secs(60));
            thread::sleep(Duration::from_millis(5));
        }
        assert!(!file.exists());
        named.store(true, SeqCst);
        record(3);
        assert_eq!(events.finish(), None);

        let written: Vec<Value> = fs::read_to_string(&file)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        let times: Vec<&str> = written
            .iter()
            .map(|e| e["time"].as_str().unwrap())
            .collect();
        assert_eq!(
            times,
            [1, 2, 3].map(|s| format!("1970-01-01T00:00:0{s}.000Z"))
        );
        assert!(written.iter().all(|e| e["host"] == "host-a"));
        assert!(written.iter().all(|e| e["data"] == json!({})));
        fs::remove_dir_all(&dir).unwrap();
    }
}
