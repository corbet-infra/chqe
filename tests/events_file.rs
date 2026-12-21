//! The one writer of an events file, through its public interface.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::Duration;

use cevt::{
    Event, EventLog, EventsFile, EventsFileError, Severity, Source, Subject, Timestamp, host_name,
};
use serde_json::{Value, json};

/// An empty directory of this test's own, below cargo's temporary directory.
fn scratch(test: &str) -> PathBuf {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(test);
    if dir.exists() {
        fs::remove_dir_all(&dir).expect("clear the scratch directory");
    }
    fs::create_dir_all(&dir).expect("make the scratch directory");
    dir
}

fn writer(path: &std::path::Path) -> EventsFile {
    EventsFile::new(path, "host-a", "netevents").expect("a writer")
}

fn link(events: &EventsFile) -> Result<Event, EventsFileError> {
    events.append(
        Timestamp::from_millis(1_700_000_000_123),
        "net.link",
        Subject::with_id("net", "example-routes.service"),
        Severity::Info,
        json!({"unit": "example-routes.service"}),
    )
}

fn number(events: &EventsFile) -> u64 {
    link(events).expect("appended").seq
}

fn lines(path: &std::path::Path) -> Vec<String> {
    let text = fs::read_to_string(path).expect("the events file");
    text.lines().map(str::to_owned).collect()
}

fn seed(path: &std::path::Path) -> String {
    let mut name = path.as_os_str().to_owned();
    name.push(".seq");
    fs::read_to_string(name)
        .expect("the sequence file")
        .trim()
        .to_owned()
}

#[test]
fn events_file_holds_one_event_per_line_and_the_next_number_beside_it() {
    let path = scratch("lines").join("deeper/net.jsonl");
    let events = writer(&path);
    assert!(!path.exists(), "nothing is made before the first event");

    let first = link(&events).expect("appended");
    let second = link(&events).expect("appended");

    assert_eq!(
        (first.id.as_str(), second.id.as_str()),
        ("host-a/1", "host-a/2")
    );
    let read: Vec<Event> = lines(&path)
        .iter()
        .map(|line| serde_json::from_str(line).expect("one event per line"))
        .collect();
    assert_eq!(read, [first, second]);
    assert_eq!(seed(&path), "3");
    assert!(fs::read_to_string(&path).expect("read").ends_with('\n'));
}

#[test]
fn events_file_numbers_continue_after_a_restart() {
    let dir = scratch("restart");
    let path = dir.join("net.jsonl");
    assert_eq!(number(&writer(&path)), 1);
    assert_eq!(number(&writer(&path)), 2);

    // what the earlier writers of the tools left, with and without a newline
    for (name, left) in [("with.jsonl", "42\n"), ("without.jsonl", "42")] {
        let path = dir.join(name);
        fs::write(dir.join(format!("{name}.seq")), left).expect("an old sequence file");
        assert_eq!(number(&writer(&path)), 42);
        assert_eq!(seed(&path), "43");
    }
}

#[test]
fn events_file_numbers_survive_a_rotation_and_a_lost_or_outdated_sequence_file() {
    let dir = scratch("rotation");
    let path = dir.join("net.jsonl");
    let events = writer(&path);
    assert_eq!(number(&events), 1);
    assert_eq!(number(&events), 2);

    fs::rename(&path, dir.join("net.jsonl.1")).expect("rotate");
    assert_eq!(number(&events), 3);

    let sequence = dir.join("net.jsonl.seq");
    for spoil in [Some("1"), Some(""), Some("no number"), None] {
        let next = lines(&path).len() as u64 + 3;
        match spoil {
            Some(text) => fs::write(&sequence, text).expect("spoil"),
            None => fs::remove_file(&sequence).expect("lose"),
        }
        assert_eq!(number(&events), next, "after {spoil:?}");
    }
}

#[test]
fn events_file_finds_the_last_number_behind_a_long_line() {
    let dir = scratch("long");
    let path = dir.join("net.jsonl");
    let events = writer(&path);
    events
        .append(
            Timestamp::from_secs(1),
            "net.link",
            Subject::host(),
            Severity::Info,
            json!({"line": "x".repeat(200_000)}),
        )
        .expect("a long event");
    fs::remove_file(dir.join("net.jsonl.seq")).expect("lose");
    assert_eq!(number(&events), 2);

    // beyond what is searched, nothing says where the numbers were
    events
        .append(
            Timestamp::from_secs(1),
            "net.link",
            Subject::host(),
            Severity::Info,
            json!({"line": "x".repeat(17 << 20)}),
        )
        .expect("a very long event");
    fs::remove_file(dir.join("net.jsonl.seq")).expect("lose");
    assert!(matches!(link(&events), Err(EventsFileError::Seed(_))));
}

#[test]
fn events_file_uses_up_no_number_when_an_append_fails() {
    let dir = scratch("failed");
    let path = dir.join("net.jsonl");
    let events = writer(&path);
    assert_eq!(number(&events), 1);

    // the events file cannot be opened
    let kept = fs::read(&path).expect("read");
    fs::remove_file(&path).expect("remove");
    fs::create_dir(&path).expect("in the way");
    assert!(matches!(link(&events), Err(EventsFileError::Io { .. })));
    fs::remove_dir(&path).expect("out of the way");
    fs::write(&path, &kept).expect("restore");
    assert_eq!(seed(&path), "2");

    // the sequence file cannot be written: nothing is appended
    let in_the_way = dir.join("net.jsonl.seq.tmp");
    fs::create_dir(&in_the_way).expect("in the way");
    assert!(matches!(link(&events), Err(EventsFileError::Io { .. })));
    assert_eq!(fs::read(&path).expect("read"), kept);
    fs::remove_dir(&in_the_way).expect("out of the way");

    assert_eq!(number(&events), 2);
}

/// The line itself cannot be written: a full disk, by way of `/dev/full`.
#[cfg(target_os = "linux")]
#[test]
fn events_file_uses_up_no_number_when_the_disk_is_full() {
    let dir = scratch("full");
    let path = dir.join("net.jsonl");
    std::os::unix::fs::symlink("/dev/full", &path).expect("a full disk");
    let events = writer(&path);
    let Err(EventsFileError::Io { error, .. }) = link(&events) else {
        panic!("the append must fail");
    };
    assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);

    fs::remove_file(&path).expect("room again");
    assert_eq!(number(&events), 1);
}

#[test]
fn events_file_does_not_start_anew_when_nothing_says_where_it_was() {
    let dir = scratch("seed");
    let path = dir.join("net.jsonl");
    fs::write(dir.join("net.jsonl.seq"), "no number").expect("spoil");
    assert!(matches!(
        link(&writer(&path)),
        Err(EventsFileError::Seed(_))
    ));
    assert_eq!(fs::read(&path).unwrap_or_default(), b"");
}

#[test]
fn events_file_keeps_an_unfinished_line_apart() {
    let path = scratch("unfinished").join("net.jsonl");
    let events = writer(&path);
    assert_eq!(number(&events), 1);
    let mut text = fs::read_to_string(&path).expect("read");
    text.push_str("{\"specversion\":\"1.0\",\"id\":\"host-a/");
    fs::write(&path, text).expect("a crash in the middle of a line");

    assert_eq!(number(&events), 2);
    let lines = lines(&path);
    assert_eq!(lines.len(), 3);
    let last: Event = serde_json::from_str(&lines[2]).expect("the new event is whole");
    assert_eq!(last.seq, 2);
}

#[test]
fn events_file_writers_never_share_a_number() {
    let path = scratch("concurrent").join("net.jsonl");
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| {
                let events = writer(&path);
                for _ in 0..25 {
                    number(&events);
                }
            });
        }
    });
    let numbers: Vec<u64> = lines(&path)
        .iter()
        .map(|line| {
            serde_json::from_str::<Event>(line)
                .expect("a whole line")
                .seq
        })
        .collect();
    assert_eq!(numbers, (1..=200).collect::<Vec<_>>());
}

#[test]
fn events_file_takes_the_number_of_the_file_for_an_event_built_elsewhere() {
    let path = scratch("handed-on").join("disk.jsonl");
    let events = EventsFile::new(&path, "host-a", Source::CZFS).expect("a writer");
    let mut log = EventLog::new("elsewhere", Source::CZFS, 900);
    let built = EventLog::with_trace(
        log.emit(
            Timestamp::from_secs(5),
            "disk.created",
            Subject::dataset("pool/example"),
            Severity::Warn,
            json!({"size_mib": 1}),
        ),
        "switch-1",
    );

    let written = events.append_event(built.clone()).expect("appended");

    assert_eq!(
        (written.id.as_str(), written.seq, written.host.as_str()),
        ("host-a/1", 1, "host-a")
    );
    assert_eq!(
        Event {
            id: built.id.clone(),
            seq: built.seq,
            host: built.host.clone(),
            ..written.clone()
        },
        built
    );
    let line: Value = serde_json::from_str(&lines(&path)[0]).expect("json");
    assert_eq!(line, serde_json::to_value(written).expect("serialise"));
}

#[test]
fn events_file_needs_a_host_name() {
    let path = scratch("host").join("net.jsonl");
    for name in [
        "",
        "localhost",
        "localhost.localdomain",
        "(none)",
        "a/b",
        "a b",
    ] {
        assert!(
            matches!(
                EventsFile::new(&path, name, "netevents"),
                Err(EventsFileError::Host(_))
            ),
            "{name:?}"
        );
    }
    assert_eq!(host_name(Some("host-a")).expect("given"), "host-a");
    assert!(host_name(Some("localhost")).is_err());
    // without a configured name: the kernel's, or an error, never a stand-in
    for absent in [None, Some("")] {
        if let Ok(name) = host_name(absent) {
            EventsFile::new(&path, &name, "netevents").expect("a usable name");
        }
    }
    assert!(matches!(
        EventsFile::new(&path, "host-a", ""),
        Err(EventsFileError::Source(_))
    ));
}

#[test]
fn events_file_refuses_what_the_schema_would() {
    let path = scratch("refused").join("net.jsonl");
    let events = writer(&path);
    let append = |kind: &str, subject: Subject| {
        events.append(
            Timestamp::from_secs(1),
            kind,
            subject,
            Severity::Info,
            Value::Null,
        )
    };
    assert!(matches!(
        append("Net Link", Subject::host()),
        Err(EventsFileError::Kind(_))
    ));
    for subject in [
        Subject::with_id("net", ""),
        Subject::with_id("a/b", "c"),
        Subject::with_kind(""),
    ] {
        assert!(matches!(
            append("net.link", subject),
            Err(EventsFileError::Subject(_))
        ));
    }
    assert!(!path.exists(), "a refused event makes no file");
}

/// The numbers of the events in `path` and in every file it was moved to.
fn numbers_of_all(path: &Path) -> Vec<u64> {
    let name = path.file_name().expect("a name").to_str().expect("UTF-8");
    let mut numbers = Vec::new();
    for entry in fs::read_dir(path.parent().expect("a directory")).expect("list") {
        let entry = entry.expect("an entry").path();
        let found = entry.file_name().expect("a name").to_str().expect("UTF-8");
        let moved = found
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix('.'))
            .is_some_and(|rest| rest.parse::<u32>().is_ok());
        if found == name || moved {
            numbers.extend(lines(&entry).iter().map(|line| {
                serde_json::from_str::<Event>(line)
                    .expect("a whole line")
                    .seq
            }));
        }
    }
    numbers.sort_unstable();
    numbers
}

#[cfg(unix)]
#[test]
fn events_file_writers_share_no_number_while_the_file_is_rotated() {
    let dir = scratch("rotating");
    let path = dir.join("net.jsonl");
    let done = AtomicBool::new(false);
    let results = thread::scope(|scope| {
        scope.spawn(|| {
            let mut moved = 0;
            while !done.load(Ordering::Relaxed) {
                if fs::rename(&path, dir.join(format!("net.jsonl.{moved}"))).is_ok() {
                    moved += 1;
                }
                thread::sleep(Duration::from_millis(1));
            }
        });
        let writers: Vec<_> = (0..6)
            .map(|_| {
                scope.spawn(|| {
                    let events = writer(&path);
                    for _ in 0..100 {
                        number(&events);
                    }
                })
            })
            .collect();
        let results: Vec<_> = writers.into_iter().map(|writer| writer.join()).collect();
        done.store(true, Ordering::Relaxed);
        results
    });
    assert!(results.iter().all(Result::is_ok), "an append failed");
    assert_eq!(numbers_of_all(&path), (1..=600).collect::<Vec<_>>());
}

/// Whoever waits for its turn opens the events file only when it has it: the
/// event lands in the file that is there then.
#[cfg(unix)]
#[test]
fn events_file_is_opened_only_when_its_turn_has_come() {
    let dir = scratch("turn");
    let path = dir.join("net.jsonl");
    let events = writer(&path);
    assert_eq!(number(&events), 1);
    let turn = fs::File::options()
        .read(true)
        .append(true)
        .create(true)
        .open(dir.join("net.jsonl.lock"))
        .expect("the lock file");
    turn.lock().expect("take the turn");

    let (early, seq) = thread::scope(|scope| {
        let waiting = scope.spawn(|| number(&events));
        thread::sleep(Duration::from_millis(100));
        let early = waiting.is_finished();
        fs::remove_file(&path).expect("remove while it waits");
        turn.unlock().expect("give up the turn");
        (early, waiting.join().expect("appended"))
    });

    assert!(!early, "the append did not wait for its turn");
    assert_eq!(seq, 2);
    assert_eq!(numbers_of_all(&path), [2]);
}

/// A reader that sees an event finds its number already taken in `.seq`, so a
/// writer that stops at any point cannot leave the number to be given again.
#[test]
fn events_file_takes_a_number_before_its_event_can_be_seen() {
    let path = scratch("taken").join("net.jsonl");
    let events = writer(&path);
    number(&events);
    let late = thread::scope(|scope| {
        let writing = scope.spawn(|| {
            for _ in 0..2000 {
                number(&events);
            }
        });
        let mut late = None;
        while late.is_none() && !writing.is_finished() {
            let text = fs::read_to_string(&path).expect("the events file");
            let whole = &text[..text.rfind('\n').expect("a line")];
            let last = whole.rsplit('\n').next().expect("a line");
            let last = serde_json::from_str::<Event>(last).expect("an event").seq;
            let said: u64 = seed(&path).parse().expect("a number");
            if said <= last {
                late = Some((last, said));
            }
        }
        late
    });
    assert_eq!(late, None, "an event was there before its number was taken");
}

#[test]
fn events_file_writes_nothing_it_could_not_read_back() {
    let path = scratch("unreadable").join("net.jsonl");
    let events = writer(&path);
    let mut deep = json!(0);
    for _ in 0..200 {
        deep = json!([deep]);
    }
    // microseconds taken for milliseconds, and a payload nested too deeply
    for (at, data) in [
        (Timestamp::from_millis(1_700_000_000_000_000), Value::Null),
        (Timestamp::from_secs(1), deep),
    ] {
        let refused = events.append(at, "net.link", Subject::host(), Severity::Info, data);
        assert!(
            matches!(refused, Err(EventsFileError::Unreadable(_))),
            "{refused:?}"
        );
    }
    assert!(!path.exists(), "a refused event makes no file");
    assert_eq!(number(&events), 1);
}
