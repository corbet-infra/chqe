# chqe

<!-- ccid:security:begin (rendered by ccid render; do not edit by hand) -->
**Security and dependencies:** watched by Renovate (with OSV vulnerability alerts); an update is merged only when its tests pass. See the [security policy](SECURITY.md).
<!-- ccid:security:end -->

Events: the machines' events as code. This repository is the letter `e` of the `chq` family (the machines and what
runs them). It holds packages; each keeps its own directory, its own licence files and its own manifest. Today there
is one, at the repository root.

| Package | Kind | What | Where | Consumer |
|---|---|---|---|---|
| `cevt` | Rust crate: library, no binaries | The one event envelope in the CloudEvents 1.0 JSON format, a lossless conversion to and from the envelope's earlier wire shape, the catalogue of the machines' events as data, the one writer of an events file, a recorder that keeps it out of the emitter's way, and the retry rule as a pure policy. Its only I/O is that writer; no wall clock reads; only the recorder starts a thread | `.` (`src/`, `tests/`) | the machine tools that emit or follow events today in `cdrv`'s envelope (the conductor, the workload runtime, the storage component and the Linux driver), and later the `cid` and `cot` families, each as a git dependency |

## `cevt`

One event value crosses every boundary — from an emitter in a machine tool, over a socket or a log line, to whatever
follows it. `cevt` defines that value once.

**Input.** Values handed in by an emitter in-process: host, source, dotted kind, subject, severity, payload, an
optional trace; the path of an events file; catalogue entries as JSON data; elapsed time and attempt counts for the
retry decision.

**Output.** One event value whose serde form is a CloudEvents 1.0 JSON event; a conversion to and from the earlier
wire shape; one line per event in an events file, with the next number beside it; catalogue validation and lookup; a
bounded retry schedule. Sending, timing and rotating belong to the caller; the reported state of the receiver is the
truth the sender retries against.

**Where it runs.** Inside every emitter and consumer process that takes `cevt` as a dependency. **State.** Only what
the events file writer keeps: the file, its `.seq`, its `.lock`, after a writer died mid-line its `.torn`, and after a recorder lost events its `.lost`. An `EventLog` holds the host, the source and the next sequence
number in memory, for events that go over a socket or a stream.

### What it carries

- The envelope: `id`, `at`, `host`, `source`, `kind`, `subject`, `severity`, `seq`, `data`, `trace`. On the wire
  these are the CloudEvents attributes `id`, `time`, `source`, `type`, `subject`, `data`, plus the extension
  attributes `host`, `seq`, `severity` and `traceid`; `specversion` is always `"1.0"`. `time` is RFC 3339 at
  millisecond precision, written and read back exactly.
- An **open source**: a plain name, so any family emits under its own name with no crate change. The seven names in
  use today (`cdct`, `cwld`, `czfs`, `clnx`, `cbsd`, `cdwn`, `cwnt`) are constants, and the storage component's old
  name `cdsk` still reads as `czfs`.
- An **open subject**: `{kind, id}`. The six shapes in use today have named constructors (`instance`, `holder`,
  `device`, `dataset`, `tenant`, and `host` with no id); a family's own subject kind is one call. On the wire the
  subject is `host`, `<kind>`, or `<kind>/<id>`, split at the first `/` on read, so an id may contain `/`.
- The **earlier shape**, losslessly: `LegacyEvent` carries the envelope exactly as `cdrv` writes it today (closed
  source and subject, transparent millisecond `at`, `trace` always present). Every event the current emitters can
  express converts there and back without loss, proven against a golden corpus produced by the real `cdrv` crate —
  the crate itself takes no dependency on `cdrv`; the direction stays from the library letter to this one. An open
  source or subject kind the closed shape cannot name is refused, never dropped; a caller may state the legacy word
  to use explicitly. For rolling migrations, `Event::from_json_dual` (and `Event::from_value_dual`) reads either
  CloudEvents 1.0 or legacy JSON, and `cevt::legacy::dual` provides matching serde field adapters.
- The **catalogue as data**: `Catalogue`/`CatalogueEntry` (kind, emitter, consumers, carrier, severity, payload
  fields, exists/planned, plus optional `also_emitted_by` (further components that emit the kind), `confirmed_by`, `ownership`, `sensitivity`, `ordering_scope` and
  `examples`), with whole-catalogue validation, lookup, and two checks an emitter runs in its tests:
  `check_emitted(kinds)` over every kind it emits and `check_emitted_fields(kind, data)` over every payload — a kind
  nobody declared, or a field its entry does not name, fails the test instead of travelling unlisted. The
  version-controlled machines' catalogue lives in `catalogue/machines.json` (embedded as `MACHINES_JSON` and parsed
  by `Catalogue::machines()`), covering all 59 machine kinds (46 existing, 13 planned: the watchdog's, the landing
  queue's, backups, restore drills and the emergency door) with metadata and synthetic payload examples; `Catalogue::builtin()` remains
  as the minimal seed for backward compatibility. An absent severity or optional metadata field is left out when
  written, never written as `null`; an older `null` still reads. `Catalogue::to_markdown()` renders any catalogue into a
  deterministic GitHub-Flavored Markdown table. `catalogue/MACHINES.md` and
  `tests/golden/machines.cloudevents.jsonl` are generated from `catalogue/machines.json` and checked byte-for-byte
  by `cargo test`.
- The **retry rule**: a sender knows the state it announced and retries, bounded and with a growing pause, until the
  receiver reports that state; the receiver converges on the newest pointer, never on the payload.
  `RetryPolicy::relay()` carries the landed numbers (first wait 2 s, doubling to 64 s, 300 s bound) and
  `decide()` answers from elapsed time, attempts and the reported state alone. `jittered_wait()` scales a wait by a
  deterministic, caller-supplied sample within the bound. `run_until_confirmed()` drives the loop over a caller-supplied
  `RetryClock` (real sleeping in production, a virtual clock in tests) with a state-reader and re-poke callback, and
  returns `Exhausted` work — announced state, last reported state, attempts and elapsed time — instead of dropping it
  when the bound expires. No sleeping, no I/O, no clock reads of its own.

### Use

```rust
use cevt::{EventLog, RetryPolicy, Severity, Source, Subject, Timestamp};
use serde_json::json;

let mut log = EventLog::new("host-a", Source::from_name(Source::CDCT), 1);
let event = log.emit(
    Timestamp::from_secs(1_700_000_000),
    "instance.running",
    Subject::instance("example-vm"),
    Severity::Info,
    json!({"vcpus": 8}),
);
let waits: Vec<_> = RetryPolicy::relay().waits().map(|w| w.as_secs()).collect();
assert_eq!((event.seq, waits.len()), (1, 9));
```

Take it as a git dependency on this repository's `main` (no revision pins
between our own pieces):

```toml
cevt = { git = "https://git.corbet.ch/corbet-infra/chqe.git", branch = "main" }
```

### The events file

An emitter whose work must not depend on its events, which is the rule for every tool, hands them to a
`Recorder`. It writes them with the one writer, on a thread of its own:

```rust
use cevt::{Recorder, Severity, Subject};

let events = Recorder::new(path, configured_host, "netevents"); // never fails
events.record(at, "net.link", Subject::with_id("net", unit), Severity::Info, data); // returns at once
let lost = events.finish(); // at most 6 s; None when all are in the file
```

| Item | What it does |
|---|---|
| `Recorder::new(path, host, source)` | the recorder; `None` as host is the machine's own name |
| `events.record(at, kind, subject, severity, data)` | hands one event over; `record_event` takes a built one |
| `events.trouble()` | why an event would not get into the file now, as far as known. The recorder says losses itself: writing this to standard error before the work can hold the work, when nobody reads there |
| `events.finish()` | waits for what was handed over and returns what is not in the file (`Unrecorded`); dropping does the same and says it on standard error |
| `EVENTS_LOST` | the payload field, `events_lost`, in which the next event tells how many were lost |

- Nothing here stops, delays or crashes the work, and an event keeps the time it was given.
- The host name is looked for anew whenever events are written. While there is none, events wait, at most 256 of them,
  and the recorder looks again every second.
- A lost event is counted: the next one that gets through carries `events_lost`. Until then the recorder holds the number
  and, within a second or so, puts it into `<FILE>.lost`, which is changed only under a lock on itself; where that cannot
  be done, the number lasts as long as the recorder. A number leaves `<FILE>.lost` only when the event that tells it is in
  the events file. What a killed process had not written or put there is not counted.
- The end is what writes the last events: `std::process::exit` and a signal skip the drop, so call `finish` before them.
- The first loss is said on standard error, the next only after an event got through in between. A standard error
  that cannot be written is ignored.
- An event waits 5 s for the lock; once it was not had, those after it only try. The end waits at most 6 s.
- A disk that never answers is beyond this: no thread can be ended in the middle of such a call, so the process stays
  after its end until the call returns, through any signal. Whoever waits for such a program sets a time limit of their
  own.

The writer itself, for a program that needs the line that was written, or an answer at once:

```rust
use cevt::{EventsFile, Severity, Subject, host_name};

let events = EventsFile::new(path, &host_name(configured)?, "netevents")?;
if let Err(error) = events.append(at, "net.link", Subject::with_id("net", unit), Severity::Info, data) {
    eprintln!("event not recorded: {error}"); // reported, never fatal
}
```

| Item | What it does |
|---|---|
| `host_name(configured)` | the configured name, else the kernel's (`uname`); `localhost` and no name are errors |
| `EventsFile::new(path, host, source)` | the writer; touches nothing |
| `events.append(at, kind, subject, severity, data)` | appends one event and returns it with its number and id |
| `events.append_event(event)` | the same for an event built with an `EventLog`; host, number and id become the file's |
| `events.path()` | the events file |
| `events.with_wait_limit(duration)` | the writer, giving up an append that has waited this long for the lock |
| `EventsFileError` | why nothing was appended: host, source, kind, subject, unreadable event, sequence file, lock wait, file system |

What holds, in `<FILE>` (one CloudEvents 1.0 JSON event per line), `<FILE>.seq` (the next number as decimal text)
and the empty `<FILE>.lock` that writers take turns through:

- The next number is the larger of what `.seq` says and one past the last event in the file, else 1. It survives a
  restart, a lost or outdated `.seq` and a rotation that keeps `.seq`.
- No number is given twice: it is taken in `.seq` before its event is written. A writer killed in between leaves a
  gap. Consumers tell events apart by source and id: a deployment gives each source on a host one events file.
- `Ok` means the line is in the file and synced. An `Err` means nothing was appended; the number goes to the next
  event, unless `.seq` cannot be put back, or the sync failed: then a reader may already have taken the line, which is
  cut off and leaves a gap. The directory is not synced, so after a power cut `.seq` may be an older one; if the file
  was rotated since, a number can come again.
- Each line is one readable event: an event that could not be read again (a time after the year 9999, a payload nested
  too deeply) is refused. A line a writer did not finish was never reported; the next writer moves it to
  `<FILE>.torn`, so a reader takes only lines that end in a newline.
- Rotation needs no signal, because the file is opened anew for each event. Whatever moves, cuts or removes it holds a
  lock on `<FILE>.lock` while it does (`flock <FILE>.lock mv <FILE> <FILE>.1`); `.seq` and `.lock` stay.
- A link is followed: `.seq`, `.lock` and `.torn` stand beside the file it leads to.
- Nothing is made before the first event.
- An append waits as long as another writer or a rotation has the lock, so a stopped or slow holder holds up the
  others. A tool that must go on sets a limit with `with_wait_limit`: past it the append is `Busy` and nothing is
  appended.

### Schemas

The shapes a reader or writer in another language needs are JSON Schemas (draft 2020-12) in `schemas/`, each with
one accepted and one refused file in `examples/`; `tests/schemas.rs` holds the crate to them.

| Schema | What it describes |
|---|---|
| `machine-event` | one event as `cevt::Event` writes it, one per line in a file or stream |
| `machine-event-legacy` | the earlier wire shape `cevt` still reads and can still write |
| `event-catalogue` | `catalogue/machines.json`, and any catalogue of the same shape |

A subject with an empty id (`{"dataset":""}`) is a value of the legacy shape only. `cevt` reads it and writes it
back unchanged; converted, it reads `dataset/`, which the `machine-event` schema and the events file writer refuse.

## Checks and releases

`.ci/ccid.toml` declares every check (rendered with `ccid render`; the
generated files are never edited by hand). The `verify` job runs
`cargo fmt`, `cargo test` and `cargo clippy` with warnings denied, plus the
file-name check `portable-paths` that ccid adds. Locally:

```sh
cargo fmt --check
cargo test
cargo clippy --all-targets -- -D warnings
```

`cevt` is a library and has no release: nothing is built or published when
it changes.

The generated `.forgejo/workflows/` files are not in this repository yet:
`ccid render` must run first (the dispatcher does it after review).

## Licences

`LGPL-3.0-only WITH LGPL-3.0-linking-exception`. See `LICENSE`.
