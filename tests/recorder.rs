//! The recorder never holds up its caller, and counts what it loses.

use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use cevt::{EVENTS_LOST, Recorder, Severity, Subject, Timestamp};
use serde_json::{Value, json};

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

fn lines(file: &Path) -> Vec<Value> {
    fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn owed(file: &Path) -> u64 {
    fs::read_to_string(file.with_extension("jsonl.lost"))
        .unwrap_or_default()
        .lines()
        .map(|line| line.parse::<u64>().unwrap())
        .sum()
}

#[test]
fn without_a_host_name_nothing_is_written_and_the_next_run_tells_the_count() {
    let dir = TempDir::new();
    let file = dir.0.join("events.jsonl");
    let events = Recorder::new(&file, Some("localhost"), "tool");
    assert!(events.trouble().unwrap().contains("localhost"));
    record(&events, 2);
    let lost = events.finish().unwrap();
    assert_eq!(lost.events, 2);
    assert!(lost.why.contains("localhost"), "{lost}");
    assert!(!file.exists());
    assert_eq!(owed(&file), 2);

    let events = Recorder::new(&file, Some("host-a"), "tool");
    assert_eq!(events.trouble(), None);
    record(&events, 2);
    assert_eq!(events.finish(), None);
    let written = lines(&file);
    assert_eq!(
        written[0]["data"],
        json!({"unit": "example", EVENTS_LOST: 2})
    );
    assert_eq!(written[1]["data"], json!({"unit": "example"}));
    assert_eq!(written[0]["seq"], 1);
    assert_eq!(owed(&file), 0);
}

#[test]
fn the_count_of_lost_events_needs_no_entry_in_the_catalogue() {
    let catalogue = cevt::Catalogue::machines().unwrap();
    let data = json!({"pattern_kind": "link", EVENTS_LOST: 3});
    assert!(catalogue.check_emitted_fields("net.link", &data).is_ok());
}

#[test]
fn a_held_lock_costs_the_caller_nothing_and_the_count_is_kept() {
    let dir = TempDir::new();
    let file = dir.0.join("events.jsonl");
    let holder = File::create(dir.0.join("events.jsonl.lock")).unwrap();
    holder.lock().unwrap();
    let events = Recorder::new(&file, Some("host-a"), "tool");
    let started = Instant::now();
    record(&events, 5);
    assert!(started.elapsed() < Duration::from_secs(4));
    assert_eq!(events.finish().unwrap().events, 5);
    // one wait for the lock, then each is only tried: all are counted
    let started = Instant::now();
    while owed(&file) < 5 {
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "{}",
            owed(&file)
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    holder.unlock().unwrap();
    let events = Recorder::new(&file, Some("host-a"), "tool");
    record(&events, 1);
    assert_eq!(events.finish(), None);
    assert_eq!(lines(&file)[0]["data"][EVENTS_LOST], 5);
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

#[cfg(unix)]
#[test]
fn a_disk_that_hangs_costs_the_caller_nothing_and_the_end_is_bounded() {
    let dir = TempDir::new();
    let file = dir.0.join("events.jsonl");
    // reading the number blocks for good, as a sync on a dead disk does
    let made = std::process::Command::new("mkfifo")
        .arg(dir.0.join("events.jsonl.seq"))
        .status()
        .unwrap();
    assert!(made.success());
    let events = Recorder::new(&file, Some("host-a"), "tool");
    let started = Instant::now();
    record(&events, 1000);
    assert!(started.elapsed() < Duration::from_secs(4));
    assert!(events.trouble().unwrap().contains("keep up"));
    let lost = events.finish().unwrap();
    assert_eq!(lost.events, 1000);
    assert!(lost.why.contains("in time"), "{lost}");
}
