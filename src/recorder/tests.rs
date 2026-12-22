//! What needs other waits than the recorder's own: no test here depends on how
//! fast the disk or the machine is.

use std::fs;

use super::*;

/// Waits long enough for any machine, and pauses too short to wait for.
const PATIENT: Waits = Waits {
    lock: Duration::from_secs(600),
    owed: Duration::from_secs(600),
    pause: Duration::from_millis(1),
    end: Duration::from_secs(600),
};

/// An empty directory, removed again when it goes.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cevt-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn file(&self) -> PathBuf {
        self.0.join("events.jsonl")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn recorder(file: PathBuf, host: &'static str, waits: Waits) -> Recorder {
    Recorder::start(file, Source::from("tool"), waits, move || {
        host_name(Some(host))
    })
}

fn record(events: &Recorder, secs: u64) {
    events.record(
        Timestamp::from_secs(secs),
        "net.link",
        Subject::with_id("net", "example"),
        Severity::Info,
        json!({}),
    );
}

fn lines(file: &Path) -> Vec<Value> {
    fs::read_to_string(file)
        .unwrap_or_default()
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect()
}

fn owed(file: &Path) -> u64 {
    fs::read_to_string(beside(file, ".lost"))
        .unwrap_or_default()
        .lines()
        .map(|line| line.parse::<u64>().unwrap())
        .sum()
}

/// Wait for something that another thread does; the limit only ends a test
/// that has failed.
fn until(what: &str, mut done: impl FnMut() -> bool) {
    let started = Instant::now();
    while !done() {
        assert!(started.elapsed() < Duration::from_secs(600), "{what}");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn events_that_wait_for_a_host_name_are_written_when_it_comes() {
    let dir = Scratch::new("waiting");
    let file = dir.file();
    let named = Arc::new(AtomicBool::new(false));
    let asked = Arc::clone(&named);
    let events = Recorder::start(file.clone(), Source::from("tool"), PATIENT, move || {
        host_name(Some(if asked.load(SeqCst) {
            "host-a"
        } else {
            "localhost"
        }))
    });
    assert!(events.trouble().unwrap().contains("localhost"));
    record(&events, 1);
    record(&events, 2);
    until("the writer found no name", || {
        events.state.failing.load(SeqCst)
    });
    assert!(!file.exists());

    // no further event: the recorder looks again by itself
    named.store(true, SeqCst);
    until("the events were not written", || lines(&file).len() == 2);
    assert_eq!(events.finish(), None);

    let written = lines(&file);
    let times: Vec<&str> = written
        .iter()
        .map(|e| e["time"].as_str().unwrap())
        .collect();
    assert_eq!(times, [1, 2].map(|s| format!("1970-01-01T00:00:0{s}.000Z")));
    assert!(written.iter().all(|e| e["host"] == "host-a"));
    assert!(written.iter().all(|e| e["data"] == json!({})));
}

#[test]
fn without_a_host_name_nothing_is_written_and_the_next_run_tells_the_count() {
    let dir = Scratch::new("unnamed");
    let file = dir.file();
    let events = recorder(file.clone(), "localhost", PATIENT);
    assert!(events.trouble().unwrap().contains("localhost"));
    record(&events, 1);
    record(&events, 2);
    let lost = events.finish().unwrap();
    assert_eq!(lost.events, 2);
    assert!(lost.why.contains("localhost"), "{lost}");
    assert!(!file.exists());
    assert_eq!(owed(&file), 2);

    let events = recorder(file.clone(), "host-a", PATIENT);
    assert_eq!(events.trouble(), None);
    record(&events, 3);
    record(&events, 4);
    assert_eq!(events.finish(), None);
    let written = lines(&file);
    assert_eq!(written[0]["data"], json!({EVENTS_LOST: 2}));
    assert_eq!(written[1]["data"], json!({}));
    assert_eq!(written[0]["seq"], 1);
    assert_eq!(owed(&file), 0);
}

/// A long-running recorder does not keep the count to its end, where a signal
/// would take it along.
#[test]
fn the_count_goes_into_its_file_while_the_recorder_lives() {
    let dir = Scratch::new("stored");
    let file = dir.file();
    let holder = File::create(dir.0.join("events.jsonl.lock")).unwrap();
    holder.lock().unwrap();
    let waits = Waits {
        lock: Duration::ZERO,
        ..PATIENT
    };
    let events = recorder(file.clone(), "host-a", waits);
    record(&events, 1);
    record(&events, 2);
    // read under the lock of the file, so never half written
    until("the count is not in the file", || {
        lock_owed(&file, false, Duration::from_secs(600))
            .and_then(|mut owed| read_owed(&mut owed))
            .is_ok_and(|owed| owed == 2)
    });
    holder.unlock().unwrap();
    record(&events, 3);
    assert_eq!(events.finish().unwrap().events, 2);
    assert_eq!(lines(&file)[0]["data"], json!({EVENTS_LOST: 2}));
    assert_eq!(owed(&file), 0);
}

#[test]
fn recorders_that_share_a_file_lose_no_count() {
    const RECORDERS: u64 = 4;
    const EVENTS: u64 = 2000;
    let dir = Scratch::new("shared");
    let file = dir.file();
    let holder = File::create(dir.0.join("events.jsonl.lock")).unwrap();
    holder.lock().unwrap();
    let waits = Waits {
        lock: Duration::ZERO,
        ..PATIENT
    };
    thread::scope(|scope| {
        for _ in 0..RECORDERS {
            scope.spawn(|| {
                let events = recorder(file.clone(), "host-a", waits);
                for secs in 0..EVENTS {
                    record(&events, secs);
                }
                assert_eq!(events.finish().unwrap().events, EVENTS);
            });
        }
    });
    assert_eq!(owed(&file), RECORDERS * EVENTS);
    holder.unlock().unwrap();

    let events = recorder(file.clone(), "host-a", PATIENT);
    record(&events, 1);
    assert_eq!(events.finish(), None);
    assert_eq!(lines(&file)[0]["data"][EVENTS_LOST], RECORDERS * EVENTS);
    assert_eq!(owed(&file), 0);
}

/// How the test binary is run as a process that cannot write a single byte.
const FULL: &str = "CEVT_TEST_FULL_DISK";

/// Not a test of its own: the body of the process of the test below. Without
/// the variable it does nothing.
#[test]
fn full_disk_child() {
    let Some(file) = std::env::var_os(FULL) else {
        return;
    };
    let events = recorder(file.into(), "host-a", PATIENT);
    record(&events, 1);
    assert_eq!(events.finish().unwrap().events, 1);
}

/// On a full disk a file can still be emptied, but nothing written back.
#[cfg(unix)]
#[test]
fn an_older_count_of_lost_events_survives_a_full_disk() {
    let dir = Scratch::new("full");
    let file = dir.file();
    fs::write(beside(&file, ".lost"), "7\n").unwrap();
    // no file of the process may grow past nothing
    let output = std::process::Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().unwrap())
        .args(["recorder::tests::full_disk_child", "--exact", "--nocapture"])
        .env(FULL, &file)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{said}");
    assert!(
        said.contains("events not recorded") || said.contains("not getting into"),
        "{said}"
    );
    assert_eq!(owed(&file), 7);

    let events = recorder(file.clone(), "host-a", PATIENT);
    record(&events, 2);
    assert_eq!(events.finish(), None);
    assert_eq!(lines(&file)[0]["data"][EVENTS_LOST], 7);
    assert_eq!(owed(&file), 0);
}
