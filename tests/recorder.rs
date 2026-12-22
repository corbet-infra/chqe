//! The recorder never holds up its caller, and counts what it loses. Through
//! the public interface, with what comes out the same on a machine of any
//! speed; the rest is tested beside the recorder.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cevt::{EVENTS_LOST, Recorder, Severity, Subject, Timestamp};
use serde_json::json;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "cevt-recorder-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn record(events: &Recorder, count: u64) {
    for n in 0..count {
        events.record(
            Timestamp::from_secs(n),
            "net.link",
            Subject::with_id("net", "example"),
            Severity::Info,
            json!({"unit": "example"}),
        );
    }
}

#[test]
fn the_count_of_lost_events_needs_no_entry_in_the_catalogue() {
    let catalogue = cevt::Catalogue::machines().unwrap();
    let data = json!({"pattern_kind": "link", EVENTS_LOST: 3});
    assert!(catalogue.check_emitted_fields("net.link", &data).is_ok());
}

#[test]
fn a_file_that_cannot_be_written_is_only_reported() {
    let dir = TempDir::new();
    let blocked = dir.0.join("blocked");
    fs::write(&blocked, "").unwrap();
    let events = Recorder::new(blocked.join("events.jsonl"), Some("host-a"), "tool");
    record(&events, 3);
    assert_eq!(events.finish().unwrap().events, 3);
}

/// A recorder whose writer blocks for good on reading the number, as it would
/// on a sync on a dead disk.
#[cfg(unix)]
fn on_a_hanging_disk(dir: &TempDir) -> Recorder {
    let made = std::process::Command::new("mkfifo")
        .arg(dir.0.join("events.jsonl.seq"))
        .status()
        .unwrap();
    assert!(made.success());
    Recorder::new(dir.0.join("events.jsonl"), Some("host-a"), "tool")
}

#[cfg(unix)]
#[test]
fn a_disk_that_hangs_costs_the_caller_nothing_and_the_end_is_bounded() {
    let dir = TempDir::new();
    let events = on_a_hanging_disk(&dir);
    // were the caller held up, this would not come back at all
    record(&events, 1000);
    assert!(events.trouble().unwrap().contains("keep up"));
    let lost = events.finish().unwrap();
    assert_eq!(lost.events, 1000);
    assert!(lost.why.contains("in time"), "{lost}");
}

/// How the test binary is run as a process whose standard error nobody reads.
const DEAF: &str = "CEVT_TEST_DEAF_DIR";

/// Not a test of its own: the body of the process of the test below. Without
/// the variable it does nothing.
#[cfg(unix)]
#[test]
fn deaf_child() {
    use std::io::Write as _;

    let Ok(dir) = std::env::var(DEAF) else {
        return;
    };
    let dir = TempDir(dir.into());
    // more than a pipe holds: the write never returns and keeps the lock of
    // standard error
    std::thread::spawn(|| std::io::stderr().write_all(&vec![b'.'; 16 << 20]));
    std::thread::sleep(std::time::Duration::from_millis(200));
    let events = on_a_hanging_disk(&dir);
    record(&events, 1000);
    writeln!(std::io::stdout(), "handed over").unwrap();
    drop(events);
    writeln!(std::io::stdout(), "ended").unwrap();
    std::process::exit(0);
}

#[cfg(unix)]
#[test]
fn a_standard_error_that_nobody_reads_holds_up_neither_caller_nor_end() {
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = TempDir::new();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["deaf_child", "--exact", "--nocapture"])
        .env(DEAF, &dir.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // only ends a test that has failed
    let started = Instant::now();
    while child.try_wait().unwrap().is_none() {
        if started.elapsed() > Duration::from_secs(600) {
            child.kill().unwrap();
            panic!("the recorder waits for standard error");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    let said = String::from_utf8_lossy(&output.stdout);
    assert!(
        said.contains("handed over") && said.contains("ended"),
        "{said}"
    );
}

/// How the test binary is run as a process that records onto a hanging disk and
/// then lives on.
const LIVING: &str = "CEVT_TEST_LIVING_DIR";

/// Not a test of its own: the body of the process of the test below. Without
/// the variable it does nothing.
#[cfg(unix)]
#[test]
fn living_child() {
    let Ok(dir) = std::env::var(LIVING) else {
        return;
    };
    let dir = TempDir(dir.into());
    let events = on_a_hanging_disk(&dir);
    record(&events, 1000);
    // the recorder has not ended; only ends a test that has failed
    std::thread::sleep(std::time::Duration::from_secs(600));
}

/// A service that never ends must not lose events in silence.
#[cfg(unix)]
#[test]
fn a_disk_that_hangs_is_said_while_the_recorder_lives() {
    use std::io::{BufRead as _, BufReader};
    use std::process::{Command, Stdio};

    let dir = TempDir::new();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["living_child", "--exact", "--nocapture"])
        .env(LIVING, &dir.0)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let said = BufReader::new(child.stderr.take().unwrap())
        .lines()
        .map(Result::unwrap)
        .find(|line| line.contains("keep up"));
    let lived = child.try_wait().unwrap().is_none();
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(said.is_some() && lived, "{said:?}");
}
