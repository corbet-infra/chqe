//! The one writer of an events file, through its public interface.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant};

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

/// The line itself cannot be written in full: a limit on the size of the file
/// lets only a part of it through.
#[cfg(unix)]
#[test]
fn events_file_keeps_whole_lines_only_when_a_write_falls_short() {
    let path = scratch("short").join("net.jsonl");
    let output = Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 4; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().expect("this test binary"))
        .args(CHILD)
        .env("CEVT_TEST_EVENTS_FILE", &path)
        .env("CEVT_TEST_APPENDS", "100")
        .output()
        .expect("a writer under a limit");
    let said = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(
        said.contains("refused"),
        "the limit was not reached: {said}"
    );
    let written: Vec<u64> = said.lines().filter_map(reported).collect();
    assert!(!written.is_empty(), "{said}");

    let text = fs::read_to_string(&path).expect("the events file");
    assert!(text.ends_with('\n'), "a part of a line stayed");
    assert_eq!(numbers_of_all(&path), written);
    // and the next append takes the number the refused one gave back
    let next = written.len() as u64 + 1;
    assert_eq!(number(&writer(&path)), next);
}

/// The same limit stops the unfinished line on its way to `<FILE>.torn`: what
/// arrived there goes again, or each retry would add to it.
#[cfg(unix)]
#[test]
fn events_file_keeps_no_half_copy_of_a_torn_line() {
    let dir = scratch("half");
    let path = dir.join("net.jsonl");
    let torn = "x".repeat(8000);
    fs::write(&path, &torn).expect("an unfinished line");
    fs::write(dir.join("net.jsonl.torn"), "earlier\n").expect("an earlier one");
    fs::write(dir.join("net.jsonl.seq"), "1").expect("set");
    let output = Command::new("sh")
        .args(["-c", "trap '' XFSZ; ulimit -f 4; exec \"$0\" \"$@\""])
        .arg(std::env::current_exe().expect("this test binary"))
        .args(CHILD)
        .env("CEVT_TEST_EVENTS_FILE", &path)
        .env("CEVT_TEST_APPENDS", "1")
        .output()
        .expect("a writer under a limit");
    let said = String::from_utf8(output.stdout).expect("UTF-8");
    assert!(said.contains("refused"), "{said}");
    let aside = || fs::read_to_string(dir.join("net.jsonl.torn")).expect("set aside");
    assert_eq!(aside(), "earlier\n");
    assert_eq!(fs::read_to_string(&path).expect("the events file"), torn);

    // with room again the line moves over, once
    assert_eq!(number(&writer(&path)), 1);
    assert_eq!(aside(), format!("earlier\n{torn}\n"));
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

    // the last number there is could only be given again and again
    fs::write(dir.join("net.jsonl.seq"), u64::MAX.to_string()).expect("set");
    assert!(matches!(
        link(&writer(&path)),
        Err(EventsFileError::Seed(_))
    ));
    assert_eq!(fs::read(&path).unwrap_or_default(), b"");
}

#[test]
fn events_file_sets_an_unfinished_line_aside() {
    let dir = scratch("unfinished");
    let path = dir.join("net.jsonl");
    let events = writer(&path);
    assert_eq!(number(&events), 1);
    // longer than the first stretch that is searched
    let torn = format!(
        "{{\"specversion\":\"1.0\",\"data\":\"{}",
        "x".repeat(10_000)
    );
    let mut text = fs::read_to_string(&path).expect("read");
    text.push_str(&torn);
    fs::write(&path, text).expect("a writer that stopped in the middle of a line");

    assert_eq!(number(&events), 2);
    assert_eq!(numbers_of_all(&path), [1, 2]);
    let aside = fs::read_to_string(dir.join("net.jsonl.torn")).expect("set aside");
    assert_eq!(aside, format!("{torn}\n"));

    // a whole value that only lacks its newline stays where it is
    let text = fs::read_to_string(&path).expect("read");
    fs::write(&path, text.trim_end()).expect("cut the newline");
    assert_eq!(number(&events), 3);
    assert_eq!(numbers_of_all(&path), [1, 2, 3]);
}

#[cfg(unix)]
#[test]
fn events_file_and_a_link_to_it_share_their_numbers() {
    let dir = scratch("link");
    let path = dir.join("net.jsonl");
    let link = dir.join("alias.jsonl");
    std::os::unix::fs::symlink(&path, &link).expect("a link to a file not yet there");

    assert_eq!(number(&writer(&link)), 1);
    assert_eq!(number(&writer(&path)), 2);
    assert_eq!(seed(&path), "3");
    assert!(!dir.join("alias.jsonl.seq").exists());
    assert!(!dir.join("alias.jsonl.lock").exists());

    fs::rename(&path, dir.join("net.jsonl.0")).expect("rotate the file");
    assert_eq!(number(&writer(&link)), 3);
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
    #[cfg(unix)]
    {
        let said = std::process::Command::new("uname")
            .arg("-n")
            .output()
            .expect("uname");
        assert!(said.status.success());
        let said = String::from_utf8(said.stdout).expect("utf-8");
        let kernel = said.trim();
        let usable = EventsFile::new(&path, kernel, "netevents").is_ok();
        for absent in [None, Some("")] {
            assert_eq!(host_name(absent).ok().as_deref(), usable.then_some(kernel));
        }
    }
    #[cfg(not(unix))]
    for absent in [None, Some("")] {
        assert!(host_name(absent).is_err());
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
            for _ in 0..300 {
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

/// With a limit, a lock that is not given up fails the append instead of
/// holding up the tool for good.
#[test]
fn events_file_gives_up_waiting_at_the_limit_set() {
    let dir = scratch("limit");
    let path = dir.join("net.jsonl");
    let events = writer(&path).with_wait_limit(Duration::from_millis(200));
    assert_eq!(number(&events), 1);
    let turn = fs::File::options()
        .read(true)
        .append(true)
        .open(dir.join("net.jsonl.lock"))
        .expect("the lock file");

    turn.lock().expect("take the turn");
    let started = Instant::now();
    let refused = link(&events);
    assert!(
        matches!(refused, Err(EventsFileError::Busy(_))),
        "{refused:?}"
    );
    assert!(started.elapsed() >= Duration::from_millis(200));
    assert_eq!(seed(&path), "2", "no number was taken");
    assert_eq!(numbers_of_all(&path), [1]);
    turn.unlock().expect("give up the turn");
    assert_eq!(number(&events), 2);

    // a lock that is given up in time is waited for
    let patient = writer(&path).with_wait_limit(Duration::from_secs(60));
    turn.lock().expect("take the turn");
    let seq = thread::scope(|scope| {
        let waiting = scope.spawn(|| number(&patient));
        thread::sleep(Duration::from_millis(50));
        turn.unlock().expect("give up the turn");
        waiting.join().expect("appended")
    });
    assert_eq!(seq, 3);
}

/// How the test binary is run as a process that only writes events.
const CHILD: [&str; 3] = ["events_file_child_writer", "--exact", "--nocapture"];

/// Not a test of its own: the body of the writer processes of the tests here,
/// which say every number that was reported to them as written. Without the
/// variables it does nothing.
#[test]
fn events_file_child_writer() {
    let (Ok(path), Ok(appends)) = (
        std::env::var("CEVT_TEST_EVENTS_FILE"),
        std::env::var("CEVT_TEST_APPENDS"),
    ) else {
        return;
    };
    let events = writer(Path::new(&path));
    let mut out = std::io::stdout();
    for _ in 0..appends.parse::<u32>().expect("a number") {
        match link(&events) {
            Ok(event) => writeln!(out, "written {}", event.seq).expect("report"),
            Err(error) => {
                writeln!(out, "refused {error}").expect("report");
                break;
            }
        }
        // long enough a run for the file to be rotated under it many times
        thread::sleep(Duration::from_millis(1));
    }
}

/// The number in a line a writer process said.
fn reported(line: &str) -> Option<u64> {
    line.rsplit_once("written ")?.1.parse().ok()
}

/// Rotate until told to stop, in both the ways it is done: the file is moved
/// away, or copied and emptied while the rotating side has the lock. Returns
/// how many files that made.
fn rotate_until(path: &Path, done: &AtomicBool) -> u32 {
    let lock = fs::File::options()
        .read(true)
        .append(true)
        .create(true)
        .open(path.with_extension("jsonl.lock"))
        .expect("the lock file");
    let mut made = 0;
    while !done.load(Ordering::Relaxed) {
        let old = path.with_extension(format!("jsonl.{made}"));
        if made % 2 == 0 {
            if fs::rename(path, &old).is_ok() {
                made += 1;
            }
        } else {
            lock.lock().expect("take the turn");
            // read and written, not cloned: a clone of unsynced blocks can wait
            // seconds for the disk on some file systems, with the lock held
            if let Ok(bytes) = fs::read(path) {
                fs::write(&old, bytes).expect("copy");
                let file = fs::File::options().write(true).open(path);
                file.and_then(|file| file.set_len(0)).expect("empty");
                made += 1;
            }
            lock.unlock().expect("give up the turn");
        }
        thread::sleep(Duration::from_millis(3));
    }
    made
}

/// Sets the flag when it goes, so that a failed assertion ends the rotation.
struct Stop<'a>(&'a AtomicBool);

impl Drop for Stop<'_> {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Several processes write while the file is rotated and one of them is
/// killed. No number comes twice, the numbers rise from file to file, and
/// whatever was reported as written is there.
#[cfg(unix)]
#[test]
fn events_file_holds_through_rotation_and_a_killed_writer() {
    let dir = scratch("processes");
    let path = dir.join("net.jsonl");
    let spawn = |appends: u32| {
        Command::new(std::env::current_exe().expect("this test binary"))
            .args(CHILD)
            .env("CEVT_TEST_EVENTS_FILE", &path)
            .env("CEVT_TEST_APPENDS", appends.to_string())
            .stdout(Stdio::piped())
            .spawn()
            .expect("a writer process")
    };

    let done = AtomicBool::new(false);
    let (said, made) = thread::scope(|scope| {
        let rotating = scope.spawn(|| rotate_until(&path, &done));
        let stop = Stop(&done);
        let mut victim = spawn(1_000_000);
        let others: Vec<_> = (0..3).map(|_| spawn(60)).collect();

        let mut out = BufReader::new(victim.stdout.take().expect("piped"))
            .lines()
            .map(|line| line.expect("a line"));
        let mut said: Vec<u64> = out.by_ref().filter_map(|l| reported(&l)).take(30).collect();
        assert_eq!(said.len(), 30, "the writer to be killed stopped early");
        victim.kill().expect("kill it in the middle of its work");
        victim.wait().expect("gone");
        said.extend(out.filter_map(|l| reported(&l)));
        for other in others {
            let output = other.wait_with_output().expect("ends");
            assert!(output.status.success());
            let text = String::from_utf8(output.stdout).expect("UTF-8");
            let written: Vec<u64> = text.lines().filter_map(reported).collect();
            assert_eq!(written.len(), 60, "{text}");
            said.extend(written);
        }
        drop(stop);
        (said, rotating.join().expect("rotated"))
    });
    assert!(made >= 4, "only {made} rotations");

    // file by file in the order of the rotation, the current one last
    let mut files: Vec<PathBuf> = (0..made)
        .map(|n| path.with_extension(format!("jsonl.{n}")))
        .collect();
    files.push(path.clone());
    let mut found = Vec::new();
    for file in files {
        let text = fs::read_to_string(file).unwrap_or_default();
        // what follows the last newline was never reported to anyone
        let whole = &text[..text.rfind('\n').map_or(0, |end| end + 1)];
        for line in whole.lines() {
            let event: Event = serde_json::from_str(line).expect("every line is an event");
            found.push(event.seq);
        }
    }
    assert!(
        found.windows(2).all(|pair| pair[0] < pair[1]),
        "a number came twice or fell back: {found:?}"
    );
    for seq in said {
        assert!(
            found.binary_search(&seq).is_ok(),
            "{seq} was reported, not kept"
        );
    }
}
