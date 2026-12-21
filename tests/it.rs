//! End to end through the public interface: the envelope in its CloudEvents
//! form, the lossless conversion to and from the pre-`cevt` shape (golden
//! corpus produced by the real `cdrv` crate), the catalogue as data and the
//! retry rule as a policy.

use std::collections::BTreeSet;
use std::time::Duration;

use cevt::{
    Catalogue, CatalogueEntry, CatalogueError, CheckState, ConversionError, Decision, EntryState,
    Event, EventId, EventLog, Exhausted, LegacyEvent, LegacySource, LegacySubject, MACHINES_JSON,
    RetryClock, RetryError, RetryPolicy, RunOutcome, Severity, Source, Subject, Timestamp, TraceId,
    is_valid_kind, run_until_confirmed,
};
use serde_json::{Value, json};

fn round_trip<T>(value: &T) -> T
where
    T: serde::Serialize + serde::de::DeserializeOwned,
{
    let text = serde_json::to_string(value).expect("serialise");
    serde_json::from_str(&text).expect("deserialise")
}

#[test]
fn the_envelope_assigns_monotonic_sequences_and_carries_a_trace() {
    let mut log = EventLog::new("synthetic-host", Source::from_name(Source::CDCT), 7);
    let event = log.emit(
        Timestamp::from_secs(1_700_000_000),
        "admission.granted",
        Subject::holder("gpu"),
        Severity::Info,
        json!({"instance": "example-gpu-vm"}),
    );
    assert_eq!(event.seq, 7);
    assert_eq!(event.id, EventId::from("synthetic-host/7"));
    assert_eq!(log.next_seq(), 8);
    assert_eq!(log.source().as_str(), "cdct");
    assert_eq!(round_trip(&event), event);

    let second = EventLog::with_trace(
        log.emit(
            Timestamp::from_secs(1_700_000_001),
            "holder.released",
            Subject::instance("example-gpu-vm"),
            Severity::Warn,
            json!({"reason": "reconciled"}),
        ),
        "switch-1",
    );
    assert_eq!(second.seq, 8);
    assert_eq!(second.trace, Some(TraceId::from("switch-1")));
    assert_eq!(round_trip(&second), second);
}

#[test]
fn try_emit_refuses_a_malformed_kind_without_advancing_the_sequence() {
    let mut log = EventLog::new("h", Source::CWLD, 3);
    for bad in [
        "",
        "Instance.running",
        "instance..running",
        "instance.",
        "1instance.running",
        "instance running",
    ] {
        assert!(
            log.try_emit(
                Timestamp::from_millis(0),
                bad,
                Subject::host(),
                Severity::Info,
                json!(null)
            )
            .is_err(),
            "{bad:?}"
        );
        assert_eq!(
            log.next_seq(),
            3,
            "a refused kind must not burn a sequence number"
        );
    }
    let ok = log
        .try_emit(
            Timestamp::from_millis(0),
            "instance.running",
            Subject::instance("vm-1"),
            Severity::Info,
            json!(null),
        )
        .expect("a dotted lowercase kind");
    assert_eq!(ok.seq, 3);
    assert!(is_valid_kind("gpu.tenant_shed"));
    assert!(is_valid_kind("a"));
    assert!(is_valid_kind("a_b-c.d9"));
}

#[test]
fn the_wire_form_is_a_cloudevents_1_event() {
    let mut log = EventLog::new("synthetic-host", Source::CLNX, 41);
    let event = EventLog::with_trace(
        log.emit(
            Timestamp::from_millis(1_700_000_000_250),
            "instance.running",
            Subject::instance("example-vm"),
            Severity::Info,
            json!({"vcpus": 8}),
        ),
        "switch-1",
    );
    let value = serde_json::to_value(&event).expect("serialise");
    let object = value.as_object().expect("an object");
    assert_eq!(object["specversion"], json!("1.0"));
    assert_eq!(object["id"], json!("synthetic-host/41"));
    assert_eq!(object["source"], json!("clnx"));
    assert_eq!(object["type"], json!("instance.running"));
    assert_eq!(object["subject"], json!("instance/example-vm"));
    assert_eq!(object["time"], json!("2023-11-14T22:13:20.250Z"));
    assert_eq!(object["datacontenttype"], json!("application/json"));
    assert_eq!(object["host"], json!("synthetic-host"));
    assert_eq!(object["seq"], json!(41));
    assert_eq!(object["severity"], json!("info"));
    assert_eq!(object["traceid"], json!("switch-1"));
    assert_eq!(object["data"], json!({"vcpus": 8}));
    // and it reads back to exactly the same value
    let back: Event = serde_json::from_value(value).expect("deserialise");
    assert_eq!(back, event);
}

#[test]
fn reading_refuses_what_it_cannot_carry_back_without_loss() {
    let good = json!({
        "specversion": "1.0", "id": "h/1", "source": "cwld", "type": "job.finished",
        "subject": "host", "time": "1970-01-01T00:00:00.000Z", "host": "h", "seq": 1,
        "severity": "info", "datacontenttype": "application/json", "data": null,
    });
    assert!(serde_json::from_value::<Event>(good.clone()).is_ok());

    let cases: Vec<(&str, Value)> = vec![
        ("specversion", {
            let mut v = good.clone();
            v["specversion"] = json!("0.3");
            v
        }),
        ("sub-millisecond time", {
            let mut v = good.clone();
            v["time"] = json!("1970-01-01T00:00:00.000000Z");
            v
        }),
        ("offset time", {
            let mut v = good.clone();
            v["time"] = json!("1970-01-01T00:00:00.000+01:00");
            v
        }),
        ("no such date", {
            let mut v = good.clone();
            v["time"] = json!("2023-02-29T00:00:00.000Z");
            v
        }),
        ("content type", {
            let mut v = good.clone();
            v["datacontenttype"] = json!("text/plain");
            v
        }),
        ("negative seq", {
            let mut v = good.clone();
            v["seq"] = json!(-1);
            v
        }),
        ("fractional seq", {
            let mut v = good.clone();
            v["seq"] = json!(1.5);
            v
        }),
        ("unknown severity", {
            let mut v = good.clone();
            v["severity"] = json!("fatal");
            v
        }),
        ("missing host", {
            let mut v = good.clone();
            v.as_object_mut().expect("object").remove("host");
            v
        }),
    ];
    for (name, value) in cases {
        assert!(
            serde_json::from_value::<Event>(value).is_err(),
            "{name} must be refused"
        );
    }
    // an unknown CloudEvents extension attribute is tolerated
    let mut extended = good.clone();
    extended["otherextension"] = json!("kept by others");
    assert!(serde_json::from_value::<Event>(extended).is_ok());
}

#[test]
fn timestamps_convert_both_ways_at_millisecond_precision() {
    for (millis, text) in [
        (0u64, "1970-01-01T00:00:00.000Z"),
        (999, "1970-01-01T00:00:00.999Z"),
        (1_700_000_000_000, "2023-11-14T22:13:20.000Z"),
        (1_700_000_000_250, "2023-11-14T22:13:20.250Z"),
        (1_709_208_000_000, "2024-02-29T12:00:00.000Z"),
    ] {
        let at = Timestamp::from_millis(millis);
        assert_eq!(at.to_rfc3339(), text);
        assert_eq!(Timestamp::from_rfc3339(text).expect("read back"), at);
    }
    for bad in [
        "2023-02-29T00:00:00.000Z",
        "2023-13-01T00:00:00.000Z",
        "2023-11-14T24:00:00.000Z",
        "2023-11-14 22:13:20.000Z",
        "2023-11-14T22:13:20Z",
        "2023-11-14T22:13:20.00Z",
        "1969-12-31T23:59:59.999Z",
        "",
    ] {
        assert!(Timestamp::from_rfc3339(bad).is_err(), "{bad:?}");
    }
    assert_eq!(Timestamp::from_secs(42).as_millis(), 42_000);
}

#[test]
fn every_legacy_source_and_subject_maps_across_without_loss() {
    let sources = LegacySource::ALL;
    let subjects = [
        LegacySubject::Instance("example-vm".to_owned()),
        LegacySubject::Holder("gpu-holder-1".to_owned()),
        LegacySubject::Device("example-gpu".to_owned()),
        LegacySubject::Dataset("pool/example".to_owned()),
        LegacySubject::Tenant("gpu-desktop".to_owned()),
        LegacySubject::Host,
    ];
    let severities = [Severity::Info, Severity::Warn, Severity::Error];
    let payloads = [
        json!({"instance": "example-vm", "vcpus": 8}),
        json!(null),
        json!([1, 2, 3]),
        json!("text payload"),
        json!({"nested": {"ok": true}}),
    ];
    let mut seq = 0u64;
    for source in sources {
        for subject in &subjects {
            for severity in severities {
                for (i, data) in payloads.iter().enumerate() {
                    seq += 1;
                    let legacy = LegacyEvent {
                        id: EventId::from(format!("synthetic-host/{seq}")),
                        at: Timestamp::from_millis(1_700_000_000_000 + seq),
                        host: "synthetic-host".to_owned(),
                        source,
                        kind: "instance.running".to_owned(),
                        subject: subject.clone(),
                        severity,
                        seq,
                        data: data.clone(),
                        trace: if i % 2 == 0 {
                            Some(TraceId::from(format!("trace-{seq}")))
                        } else {
                            None
                        },
                    };
                    let event = Event::from_legacy(legacy.clone());
                    let back = event.to_legacy().expect("every legacy value converts back");
                    assert_eq!(back, legacy, "value round trip");
                    // value-level byte equality, not just fields: serialise, read, serialise
                    assert_eq!(
                        serde_json::to_string(&back).expect("serialise"),
                        serde_json::to_string(&legacy).expect("serialise")
                    );
                    // the CloudEvents form of the converted event also round trips
                    assert_eq!(round_trip(&event), event);
                }
            }
        }
    }
    // the corpus is the full cross product, not a sample
    assert_eq!(seq, 7 * 6 * 3 * 5);
}

#[test]
fn the_golden_corpus_from_cdrv_converts_both_ways_byte_for_byte() {
    let corpus = include_str!("golden/legacy.jsonl");
    let mut count = 0usize;
    for line in corpus.lines().filter(|l| !l.trim().is_empty()) {
        count += 1;
        let legacy: LegacyEvent = serde_json::from_str(line).expect("a cdrv line reads");
        assert_eq!(
            serde_json::to_string(&legacy).expect("serialise"),
            line,
            "the legacy type writes byte-identical JSON to cdrv",
        );
        let event = Event::from_legacy(legacy.clone());
        let back = event.to_legacy().expect("converts back");
        assert_eq!(back, legacy);
        assert_eq!(serde_json::to_string(&back).expect("serialise"), line);
        assert_eq!(round_trip(&event), event);
    }
    assert_eq!(count, 43, "7 sources x 6 subjects, plus one extra");
    // every source and every subject shape appears in the corpus
    let text = corpus;
    for word in ["cdct", "cwld", "czfs", "clnx", "cbsd", "cdwn", "cwnt"] {
        assert!(text.contains(&format!("\"source\":\"{word}\"")), "{word}");
    }
    for word in ["instance", "holder", "device", "dataset", "tenant"] {
        assert!(text.contains(&format!("\"{word}\":")), "{word}");
    }
    assert!(text.contains("\"subject\":\"host\""));
}

#[test]
fn the_old_storage_name_still_reads_as_czfs() {
    let line = r#"{"id":"synthetic-host/900","at":1700000000000,"host":"synthetic-host","source":"cdsk","kind":"disk.created","subject":{"dataset":"pool/example"},"severity":"info","seq":900,"data":null,"trace":null}"#;
    let legacy: LegacyEvent = serde_json::from_str(line).expect("cdsk reads");
    assert_eq!(legacy.source, LegacySource::Czfs);
    let event = Event::from_legacy(legacy);
    assert_eq!(event.source.as_str(), "czfs");
    assert_eq!(event.to_legacy().expect("back").source, LegacySource::Czfs);
    // and the open source reads it too (the CloudEvents reader normalises)
    let cloud = json!({
        "specversion": "1.0", "id": "h/1", "source": "cdsk", "type": "disk.created",
        "subject": "dataset/pool/example", "time": "2023-11-14T22:13:20.000Z",
        "host": "h", "seq": 1, "severity": "info", "data": null,
    });
    let read: Event = serde_json::from_value(cloud).expect("cdsk as a CloudEvents source");
    assert_eq!(read.source.as_str(), "czfs");
    assert_eq!(read.subject, Subject::dataset("pool/example"));
    assert_eq!(read.to_legacy().expect("legacy").source, LegacySource::Czfs);
}

#[test]
fn open_names_are_refused_instead_of_dropped_on_the_way_back() {
    let mut log = EventLog::new("h", Source::from_name("cnwd"), 1);
    let event = log.emit(
        Timestamp::from_millis(0),
        "node.silent",
        Subject::with_kind("node"),
        Severity::Warn,
        json!(null),
    );
    let err = event
        .to_legacy()
        .expect_err("an open source has no legacy word");
    assert_eq!(
        err,
        ConversionError::UnknownName {
            what: "source",
            name: "cnwd".to_owned(),
        }
    );
    // a named mapping converts it, checked against the closed set
    let sources = std::collections::BTreeMap::from([("cnwd", LegacySource::Cdct)]);
    let subjects = std::collections::BTreeMap::from([("node", "host")]);
    let legacy = event
        .to_legacy_named(&sources, &subjects)
        .expect("named mapping");
    assert_eq!(legacy.source, LegacySource::Cdct);
    assert_eq!(legacy.subject, LegacySubject::Host);
    // an unlisted subject kind is still refused
    let mut other = event.clone();
    other.subject = Subject::with_id("rack", "fra-1");
    assert!(matches!(
        other.to_legacy_named(&sources, &subjects),
        Err(ConversionError::UnrepresentableSubject(_))
    ));
}

#[test]
fn subject_strings_split_at_the_first_slash_only() {
    for subject in [
        Subject::host(),
        Subject::instance("vm-1"),
        Subject::dataset("pool/example/deep"),
        Subject::with_kind("node"),
        Subject::with_id("rack", "fra/1"),
    ] {
        assert_eq!(
            Subject::from_cloud_string(&subject.to_cloud_string()).expect("read back"),
            subject
        );
        assert_eq!(round_trip(&subject), subject);
    }
    assert!(Subject::from_cloud_string("").is_err());
    assert!(Subject::from_cloud_string("/vm-1").is_err());
    assert!(Subject::new("", None).is_err());
    assert!(Subject::new("a/b", None).is_err());
}

#[test]
fn the_catalogue_validates_looks_up_and_checks_emitted_kinds() {
    let catalogue = Catalogue::builtin();
    catalogue
        .validate()
        .expect("the built-in catalogue validates");
    assert!(catalogue.contains("instance.running"));
    assert!(catalogue.contains("save.failed_restore"));
    assert_eq!(
        catalogue.get("node.silent").expect("planned").state,
        EntryState::Planned
    );
    assert_eq!(catalogue.by_emitter("czfs").len(), 10);
    assert_eq!(catalogue.by_emitter("cdct").len(), 6);
    // every kind this crate's examples emit is catalogued
    catalogue
        .check_emitted(["instance.running", "disk.created", "node.recovered"])
        .expect("all catalogued");
    let missing = catalogue
        .check_emitted(["instance.running", "rack.powered"])
        .expect_err("one kind is not catalogued");
    assert_eq!(
        missing,
        CatalogueError::Uncatalogued(vec!["rack.powered".to_owned()])
    );
    assert!(matches!(
        catalogue.check_emitted(["Not A Kind"]),
        Err(CatalogueError::BadQuery(_))
    ));

    let mut broken = Catalogue::new();
    broken.add(CatalogueEntry::new("instance.running", "cwld", "channel"));
    broken.add(CatalogueEntry::new("instance.running", "cwld", "channel"));
    assert!(matches!(
        broken.validate(),
        Err(CatalogueError::DuplicateKind(_))
    ));
    let mut broken = Catalogue::new();
    broken.add(CatalogueEntry::new("Not A Kind", "cwld", "channel"));
    assert!(matches!(
        broken.validate(),
        Err(CatalogueError::InvalidKind(_))
    ));
    let mut broken = Catalogue::new();
    broken.add(CatalogueEntry::new("instance.running", "", "channel"));
    assert!(matches!(
        broken.validate(),
        Err(CatalogueError::EmptyField {
            field: "emitter",
            ..
        })
    ));

    // the catalogue is data: it survives JSON as a whole
    assert_eq!(round_trip(&catalogue), catalogue);
}

#[test]
fn a_catalogue_without_confirmed_by_serialises_byte_identically() {
    // Old JSON (no `confirmed_by` key at all) must parse and re-serialise
    // to the identical text, so stored catalogues and goldens do not change.
    let old = r#"{"entries":[{"kind":"instance.running","emitter":"cwld","consumers":[],"carrier":"rust channel","payload_fields":[],"state":"exists"}]}"#;
    let catalogue: Catalogue = serde_json::from_str(old).expect("an old catalogue reads");
    assert_eq!(catalogue.entries[0].confirmed_by, None);
    assert_eq!(
        serde_json::to_string(&catalogue).expect("serialise"),
        old,
        "old JSON re-serialises byte-identically (no confirmed_by key invented)"
    );
    // the built-in catalogue, serialised, carries no confirmed_by key either
    let builtin = serde_json::to_string(&Catalogue::builtin()).expect("serialise");
    assert!(!builtin.contains("confirmed_by"));
}

#[test]
fn a_catalogue_entry_with_confirmed_by_round_trips() {
    let entry = CatalogueEntry::new("instance.running", "cwld", "channel").with_confirmed_by(
        "the status read back from the forge (the state is the truth, the status its carrier)",
    );
    let text = serde_json::to_string(&entry).expect("serialise");
    assert!(text.contains(r#""confirmed_by":"the status read back from the forge"#));
    let back: CatalogueEntry = serde_json::from_str(&text).expect("reads back");
    assert_eq!(back, entry);
    let mut catalogue = Catalogue::new();
    catalogue.add(entry);
    catalogue
        .validate()
        .expect("a stated confirmation validates");
    assert_eq!(round_trip(&catalogue), catalogue);
}

#[test]
fn a_null_confirmed_by_parses_as_none_and_serialises_without_the_key() {
    let text = r#"{"kind":"instance.running","emitter":"cwld","consumers":[],"carrier":"channel","severity":null,"payload_fields":[],"state":"exists","confirmed_by":null}"#;
    let entry: CatalogueEntry = serde_json::from_str(text).expect("null parses");
    assert_eq!(entry.confirmed_by, None);
    let out = serde_json::to_string(&entry).expect("serialise");
    assert!(
        !out.contains("confirmed_by"),
        "no key written for None: {out}"
    );
}

#[test]
fn validation_refuses_an_empty_or_whitespace_only_confirmed_by() {
    for bad in ["", "   ", " \t\n "] {
        let mut catalogue = Catalogue::new();
        catalogue
            .add(CatalogueEntry::new("instance.running", "cwld", "channel").with_confirmed_by(bad));
        assert_eq!(
            catalogue.validate(),
            Err(CatalogueError::EmptyField {
                kind: "instance.running".to_owned(),
                field: "confirmed_by",
            }),
            "{bad:?} must be refused"
        );
    }
    // a value with surrounding whitespace and real text is accepted as-is
    let mut catalogue = Catalogue::new();
    catalogue.add(
        CatalogueEntry::new("instance.running", "cwld", "channel")
            .with_confirmed_by("  the status read back  "),
    );
    catalogue
        .validate()
        .expect("non-empty after trim validates");
}

#[test]
fn the_relay_schedule_is_bounded_and_the_decision_follows_the_reported_state() {
    let policy = RetryPolicy::relay();
    assert_eq!(policy.initial(), Duration::from_secs(2));
    assert_eq!(policy.max_wait(), Duration::from_secs(64));
    assert_eq!(policy.bound(), Duration::from_secs(300));
    let waits: Vec<Duration> = policy.waits().collect();
    assert_eq!(
        waits.iter().map(|w| w.as_secs()).collect::<Vec<_>>(),
        [2, 4, 8, 16, 32, 64, 64, 64, 46]
    );
    assert_eq!(
        waits.iter().sum::<Duration>(),
        Duration::from_secs(300),
        "the schedule lands exactly on the bound"
    );
    assert_eq!(policy.wait_for(0), Duration::from_secs(2));
    assert_eq!(policy.wait_for(5), Duration::from_secs(64));
    assert_eq!(policy.wait_for(99), Duration::from_secs(64));

    // the receiver reports the state: done, however early
    assert_eq!(policy.decide(0, Duration::ZERO, true), Decision::Done);
    assert_eq!(
        policy.decide(3, Duration::from_secs(14), true),
        Decision::Done
    );
    // no report yet: wait, cut to the bound
    assert_eq!(
        policy.decide(0, Duration::ZERO, false),
        Decision::Wait(Duration::from_secs(2))
    );
    assert_eq!(
        policy.decide(8, Duration::from_secs(254), false),
        Decision::Wait(Duration::from_secs(46))
    );
    // the bound is reached: give up once, never extend it silently
    assert_eq!(
        policy.decide(9, Duration::from_secs(300), false),
        Decision::GiveUp
    );
    assert_eq!(
        policy.decide(9, Duration::from_secs(301), false),
        Decision::GiveUp
    );
    // a reported state at the bound still counts as done
    assert_eq!(
        policy.decide(9, Duration::from_secs(300), true),
        Decision::Done
    );

    // a small policy, checked by hand
    let small = RetryPolicy::new(
        Duration::from_secs(1),
        Duration::from_secs(4),
        Duration::from_secs(10),
    )
    .expect("a valid policy");
    let waits: Vec<u64> = small.waits().map(|w| w.as_secs()).collect();
    assert_eq!(waits, [1, 2, 4, 3]);

    assert!(matches!(
        RetryPolicy::new(
            Duration::ZERO,
            Duration::from_secs(1),
            Duration::from_secs(10)
        ),
        Err(RetryError::InvalidWait { .. })
    ));
    assert!(matches!(
        RetryPolicy::new(
            Duration::from_secs(5),
            Duration::from_secs(1),
            Duration::from_secs(10)
        ),
        Err(RetryError::InvalidWait { .. })
    ));
    assert!(matches!(
        RetryPolicy::new(
            Duration::from_secs(1),
            Duration::from_secs(4),
            Duration::ZERO
        ),
        Err(RetryError::ZeroBound)
    ));
    assert_eq!(RetryPolicy::default(), RetryPolicy::relay());
}

#[test]
fn dual_reader_parses_every_golden_legacy_line_identically() {
    let corpus = include_str!("golden/legacy.jsonl");
    let mut count = 0usize;
    for line in corpus.lines().filter(|l| !l.trim().is_empty()) {
        count += 1;
        let expected =
            Event::from_legacy(serde_json::from_str::<LegacyEvent>(line).expect("legacy line"));
        let dual = Event::from_json_dual(line).expect("dual parses legacy line");
        assert_eq!(dual, expected);
        let value: Value = serde_json::from_str(line).expect("json value");
        assert_eq!(
            Event::from_value_dual(value).expect("dual value parses legacy line"),
            expected
        );
    }
    assert_eq!(count, 43);
}

#[test]
fn dual_reader_normalises_cdsk_alias_in_both_formats() {
    let legacy_line = r#"{"id":"synthetic-host/901","at":1700000000000,"host":"synthetic-host","source":"cdsk","kind":"disk.created","subject":{"dataset":"pool/example"},"severity":"info","seq":901,"data":null,"trace":null}"#;
    let from_legacy = Event::from_json_dual(legacy_line).expect("legacy cdsk reads");
    assert_eq!(from_legacy.source, Source::from_name(Source::CZFS));

    let cloud_line = r#"{"specversion":"1.0","id":"synthetic-host/901","source":"cdsk","type":"disk.created","subject":"dataset/pool/example","time":"2023-11-14T22:13:20.000Z","host":"synthetic-host","seq":901,"severity":"info","datacontenttype":"application/json","data":null}"#;
    let from_cloud = Event::from_json_dual(cloud_line).expect("cloud cdsk reads");
    assert_eq!(from_cloud.source, Source::from_name(Source::CZFS));
    assert_eq!(from_cloud, from_legacy);
}

#[test]
fn dual_reader_parses_cloudevents_with_open_names_and_extensions() {
    let cloud_text = serde_json::to_string(&json!({
        "specversion": "1.0",
        "id": "synthetic-host/500",
        "source": "cnwd",
        "type": "node.silent",
        "subject": "node/n-1",
        "time": "2023-11-14T22:13:20.250Z",
        "host": "synthetic-host",
        "seq": 500,
        "severity": "warn",
        "traceid": "trace-open",
        "datacontenttype": "application/json",
        "data": {"missed_beats": 3},
        "customextension": "preserved-by-other-readers"
    }))
    .expect("serialise");

    let expected: Event = serde_json::from_str(&cloud_text).expect("direct CloudEvents parse");
    let dual = Event::from_json_dual(&cloud_text).expect("dual CloudEvents parse");
    assert_eq!(dual, expected);
    assert_eq!(dual.source, Source::from_name("cnwd"));
    assert_eq!(dual.subject, Subject::with_id("node", "n-1"));
    assert_eq!(dual.trace, Some(TraceId::from("trace-open")));
}

#[test]
fn dual_serde_adapter_reads_both_formats_and_writes_legacy_byte_identically() {
    #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
    struct WireMessage {
        #[serde(
            deserialize_with = "cevt::legacy::dual::deserialize",
            serialize_with = "cevt::legacy::dual::serialize_legacy"
        )]
        event: Event,
    }

    let corpus = include_str!("golden/legacy.jsonl");
    let mut count = 0usize;
    for line in corpus.lines().filter(|l| !l.trim().is_empty()) {
        count += 1;
        let expected =
            Event::from_legacy(serde_json::from_str::<LegacyEvent>(line).expect("legacy line"));

        let legacy_wrapped = format!(r#"{{"event":{line}}}"#);
        let from_legacy: WireMessage =
            serde_json::from_str(&legacy_wrapped).expect("wrapper reads legacy");
        assert_eq!(from_legacy.event, expected);

        let cloud_json = serde_json::to_string(&expected).expect("cloud json");
        let cloud_wrapped = format!(r#"{{"event":{cloud_json}}}"#);
        let from_cloud: WireMessage =
            serde_json::from_str(&cloud_wrapped).expect("wrapper reads CloudEvents");
        assert_eq!(from_cloud.event, expected);

        let re_emitted = serde_json::to_string(&from_cloud).expect("wrapper writes legacy");
        assert_eq!(
            re_emitted, legacy_wrapped,
            "wrapper emits byte-identical legacy JSON"
        );
    }
    assert_eq!(count, 43);

    // Open source must fail to serialise through serialize_legacy instead of dropping data
    let open_source_msg = WireMessage {
        event: EventLog::new("synthetic-host", Source::from_name("cnwd"), 1).emit(
            Timestamp::from_secs(1_700_000_000),
            "node.silent",
            Subject::host(),
            Severity::Warn,
            json!(null),
        ),
    };
    assert!(
        serde_json::to_string(&open_source_msg).is_err(),
        "unrepresentable open source must be refused"
    );

    // Open subject must also fail to serialise through serialize_legacy
    let open_subject_msg = WireMessage {
        event: EventLog::new("synthetic-host", Source::from_name(Source::CDCT), 2).emit(
            Timestamp::from_secs(1_700_000_000),
            "node.silent",
            Subject::with_id("node", "n-1"),
            Severity::Warn,
            json!(null),
        ),
    };
    assert!(
        serde_json::to_string(&open_subject_msg).is_err(),
        "unrepresentable open subject must be refused"
    );
}

#[test]
fn dual_reader_rejects_malformed_inputs_in_both_paths() {
    // Non-object JSON values
    for bad in ["null", "[]", "42", r#""text""#, "true", "{not json"] {
        assert!(
            Event::from_json_dual(bad).is_err(),
            "{bad:?} must be refused"
        );
    }
    for bad in [
        json!(null),
        json!([]),
        json!(42),
        json!("text"),
        json!(true),
    ] {
        let err = Event::from_value_dual(bad.clone()).expect_err("non-object refused");
        assert!(
            err.to_string().contains("event must be a JSON object"),
            "unexpected error for {bad:?}: {err}"
        );
    }

    let valid_cloud = json!({
        "specversion": "1.0",
        "id": "synthetic-host/1",
        "source": "cwld",
        "type": "job.finished",
        "subject": "host",
        "time": "2023-11-14T22:13:20.000Z",
        "host": "synthetic-host",
        "seq": 1,
        "severity": "info",
        "datacontenttype": "application/json",
        "data": null,
    });
    assert!(Event::from_value_dual(valid_cloud.clone()).is_ok());

    let valid_legacy = json!({
        "id": "synthetic-host/1",
        "at": 1_700_000_000_000u64,
        "host": "synthetic-host",
        "source": "cwld",
        "kind": "job.finished",
        "subject": "host",
        "severity": "info",
        "seq": 1,
        "data": null,
        "trace": null,
    });
    assert!(Event::from_value_dual(valid_legacy.clone()).is_ok());

    // Unsupported specversion must NOT fall back to legacy even if legacy fields are present
    let mut unsupported_with_legacy = valid_legacy.clone();
    unsupported_with_legacy["specversion"] = json!("0.3");
    assert!(
        Event::from_value_dual(unsupported_with_legacy).is_err(),
        "specversion 0.3 must not fall back to legacy"
    );

    let mut unsupported_cloud = valid_cloud.clone();
    unsupported_cloud["specversion"] = json!("0.3");
    assert!(
        Event::from_value_dual(unsupported_cloud).is_err(),
        "specversion 0.3 must be refused"
    );

    // Missing required CloudEvents fields
    for field in ["id", "source", "type", "time", "host", "seq", "severity"] {
        let mut v = valid_cloud.clone();
        v.as_object_mut().expect("object").remove(field);
        assert!(
            Event::from_value_dual(v).is_err(),
            "missing CloudEvents field {field} must be refused"
        );
    }

    // Missing required legacy fields
    for field in [
        "id", "at", "host", "source", "kind", "subject", "severity", "seq",
    ] {
        let mut v = valid_legacy.clone();
        v.as_object_mut().expect("object").remove(field);
        assert!(
            Event::from_value_dual(v).is_err(),
            "missing legacy field {field} must be refused"
        );
    }

    // Invalid timestamps in CloudEvents path
    for bad_time in [
        json!("2023-11-14T22:13:20.000+01:00"),
        json!("2023-11-14T22:13:20.000000Z"),
        json!("2023-02-29T00:00:00.000Z"),
        json!("not-a-timestamp"),
        json!(1_700_000_000_000u64),
    ] {
        let mut v = valid_cloud.clone();
        v["time"] = bad_time.clone();
        assert!(
            Event::from_value_dual(v).is_err(),
            "invalid CloudEvents time {bad_time:?} must be refused"
        );
    }

    // Invalid timestamps in legacy path
    for bad_at in [
        json!(-1),
        json!(1.5),
        json!("2023-11-14T22:13:20.000Z"),
        json!(null),
    ] {
        let mut v = valid_legacy.clone();
        v["at"] = bad_at.clone();
        assert!(
            Event::from_value_dual(v).is_err(),
            "invalid legacy at {bad_at:?} must be refused"
        );
    }
}

#[test]
fn machines_catalogue_parses_validates_and_matches_builtin_kinds_exactly() {
    assert!(!MACHINES_JSON.trim().is_empty());
    let machines = Catalogue::machines().expect("catalogue/machines.json parses");
    machines
        .validate()
        .expect("catalogue/machines.json validates");

    let builtin = Catalogue::builtin();
    let machine_kinds: BTreeSet<&str> = machines.kinds().collect();
    let builtin_kinds: BTreeSet<&str> = builtin.kinds().collect();
    assert_eq!(machine_kinds.len(), 54);
    assert!(
        builtin_kinds.is_subset(&machine_kinds),
        "every builtin kind must be in machines.json"
    );

    for entry in &machines.entries {
        let builtin_entry = match builtin.get(&entry.kind) {
            Some(b) => b,
            None => continue,
        };
        assert_eq!(
            entry.emitter, builtin_entry.emitter,
            "primary emitter for {} must match builtin",
            entry.kind
        );
        assert_eq!(
            entry.state, builtin_entry.state,
            "state for {} must match builtin",
            entry.kind
        );
        assert!(
            entry
                .ownership
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "{} must state non-empty ownership",
            entry.kind
        );
        assert!(
            entry
                .sensitivity
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "{} must state non-empty sensitivity",
            entry.kind
        );
        assert!(
            entry
                .ordering_scope
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty()),
            "{} must state non-empty ordering_scope",
            entry.kind
        );
        assert!(
            !entry.examples.is_empty(),
            "{} must carry at least one synthetic example",
            entry.kind
        );
    }

    assert_eq!(round_trip(&machines), machines);
}

#[test]
fn machines_catalogue_examples_round_trip_through_cloudevents_dual_and_legacy() {
    let machines = Catalogue::machines().expect("catalogue/machines.json parses");
    let mut seq = 1u64;
    let mut legacy_checked = 0usize;
    let mut open_checked = 0usize;

    for entry in &machines.entries {
        let source = Source::from_name(&entry.emitter);
        let subject = match entry.ownership.as_deref() {
            Some("chqf") => Subject::dataset("pool/example"),
            Some("chqh") => Subject::with_id("node", "node-0"),
            _ if entry.kind.starts_with("gpu.") => Subject::tenant("gpu-tenant-0"),
            _ if entry.kind.starts_with("holder.") || entry.kind.starts_with("admission.") => {
                Subject::holder("gpu-holder-0")
            }
            _ if entry.kind.starts_with("job.") || entry.kind.starts_with("plan.") => {
                Subject::host()
            }
            _ => Subject::instance("example-vm"),
        };
        let severity = entry.severity.unwrap_or(Severity::Info);

        for example in &entry.examples {
            let mut log = EventLog::new("synthetic-host", source.clone(), seq);
            let event = log
                .try_emit(
                    Timestamp::from_millis(1_700_000_000_000 + seq),
                    entry.kind.clone(),
                    subject.clone(),
                    severity,
                    example.clone(),
                )
                .expect("catalogued kind and subject emit cleanly");
            seq += 1;

            // CloudEvents 1.0 JSON round-trip
            let cloud_json = serde_json::to_string(&event).expect("serialise CloudEvents");
            let from_cloud: Event =
                serde_json::from_str(&cloud_json).expect("deserialise CloudEvents");
            assert_eq!(
                from_cloud, event,
                "CloudEvents round-trip for {}",
                entry.kind
            );

            // Dual reader round-trip on CloudEvents JSON
            let from_dual_cloud =
                Event::from_json_dual(&cloud_json).expect("dual parses CloudEvents");
            assert_eq!(
                from_dual_cloud, event,
                "dual CloudEvents round-trip for {}",
                entry.kind
            );

            // Legacy codec + dual reader round-trip for the 7 legacy sources
            if source.is_known() {
                let legacy = event
                    .to_legacy()
                    .expect("known legacy source converts without loss");
                let legacy_json = serde_json::to_string(&legacy).expect("serialise legacy");
                let from_dual_legacy =
                    Event::from_json_dual(&legacy_json).expect("dual parses legacy JSON");
                assert_eq!(
                    from_dual_legacy, event,
                    "legacy -> JSON -> dual round-trip for {}",
                    entry.kind
                );
                legacy_checked += 1;
            } else {
                assert!(
                    event.to_legacy().is_err(),
                    "non-legacy emitter {} must not silently convert",
                    entry.emitter
                );
                open_checked += 1;
            }
        }
    }

    assert_eq!(legacy_checked, 35);
    assert_eq!(open_checked, 19);
}

#[test]
fn catalogue_to_markdown_is_deterministic_complete_and_escapes_cells() {
    let machines = Catalogue::machines().expect("catalogue/machines.json parses");
    let first = machines.to_markdown("The machines catalogue");
    let second = machines.to_markdown("The machines catalogue");
    assert_eq!(first, second, "to_markdown must be deterministic");

    assert!(first.starts_with("# The machines catalogue\n\n"));
    assert!(first.contains("| Kind | Emitter | Carrier | Consumers | Payload fields | State |\n"));
    assert!(first.contains("|---|---|---|---|---|---|\n"));

    for entry in &machines.entries {
        let mut emitters = format!("`{}`", entry.emitter);
        if !entry.also_emitted_by.is_empty() {
            emitters += &format!(", also `{}`", entry.also_emitted_by.join("`, `"));
        }
        let row_prefix = format!("| `{}` | {emitters} |", entry.kind);
        let row = first
            .lines()
            .find(|line| line.starts_with(&row_prefix))
            .unwrap_or_else(|| panic!("missing Markdown row for {}", entry.kind));
        if let Some(rule) = &entry.confirmed_by {
            assert!(
                row.contains(&format!("; confirmed by: {rule}")),
                "row for {} must include confirmed_by rule: {row}",
                entry.kind
            );
        }
    }

    // Escaping of pipes and newlines keeps each entry on a single table row
    let mut custom = Catalogue::new();
    custom.add(
        CatalogueEntry::new("example.event", "cwld", "line 1\nline 2 | pipe")
            .with_consumers(&["a|b", "c\nd"])
            .with_payload_field("field|1", "first line\r\nsecond | line")
            .with_confirmed_by("check | readback\nvia api")
            .with_ownership("chqv")
            .with_sensitivity("internal")
            .with_ordering_scope("per-host monotonic seq")
            .with_example(json!({"field|1": "ok"})),
    );
    let md = custom.to_markdown("Escaped\nTitle");
    let lines: Vec<&str> = md.lines().collect();
    // Heading, blank line, header row, separator row, 1 data row = 5 lines total
    assert_eq!(lines.len(), 5, "escaped cell must stay on one row: {md}");
    assert_eq!(lines[0], "# Escaped Title");
    assert!(lines[4].contains(r"line 1 line 2 \| pipe; confirmed by: check \| readback via api"));
    assert!(lines[4].contains(r"`a\|b`, `c d`"));
    assert!(lines[4].contains(r"`field\|1`: first line second \| line"));
}

#[test]
fn validation_refuses_empty_or_whitespace_optional_metadata_fields() {
    for bad in ["", "   ", " \t\n "] {
        let mut c = Catalogue::new();
        c.add(CatalogueEntry::new("instance.running", "cwld", "channel").with_ownership(bad));
        assert_eq!(
            c.validate(),
            Err(CatalogueError::EmptyField {
                kind: "instance.running".to_owned(),
                field: "ownership",
            })
        );

        let mut c = Catalogue::new();
        c.add(CatalogueEntry::new("instance.running", "cwld", "channel").with_sensitivity(bad));
        assert_eq!(
            c.validate(),
            Err(CatalogueError::EmptyField {
                kind: "instance.running".to_owned(),
                field: "sensitivity",
            })
        );

        let mut c = Catalogue::new();
        c.add(CatalogueEntry::new("instance.running", "cwld", "channel").with_ordering_scope(bad));
        assert_eq!(
            c.validate(),
            Err(CatalogueError::EmptyField {
                kind: "instance.running".to_owned(),
                field: "ordering_scope",
            })
        );
    }

    // Builders round-trip cleanly and omit absent optional fields
    let bare = CatalogueEntry::new("instance.running", "cwld", "channel");
    let bare_json = serde_json::to_string(&bare).expect("serialise bare");
    for absent in [
        "confirmed_by",
        "ownership",
        "sensitivity",
        "ordering_scope",
        "examples",
    ] {
        assert!(
            !bare_json.contains(absent),
            "absent optional field {absent} must be omitted: {bare_json}"
        );
    }

    let rich = bare
        .with_ownership("chqv")
        .with_sensitivity("host-fact")
        .with_ordering_scope("per-host monotonic seq")
        .with_payload_field("state", "target state")
        .with_example(json!({"state": "running"}));
    let mut catalogue = Catalogue::new();
    catalogue.add(rich);
    catalogue.validate().expect("rich entry validates");
    assert_eq!(round_trip(&catalogue), catalogue);
}

#[test]
fn machines_catalogue_carries_the_new_emitters_kinds() {
    let machines = Catalogue::machines().expect("catalogue/machines.json parses");
    machines
        .validate()
        .expect("catalogue/machines.json validates");
    assert_eq!(machines.entries.len(), 54);

    let netevents = [
        "net.rule_deleted",
        "net.table_route_deleted",
        "net.route_deleted_dev",
        "net.link",
        "net.link_deleted",
        "net.uplink_addr",
        "net.uplink_route",
    ];
    let cidq = ["queue.landed", "queue.rejected", "queue.superseded"];
    let fra_train = ["train.verified", "train.failed"];

    assert_eq!(machines.by_emitter("netevents").len(), 7);
    assert_eq!(machines.by_emitter("cidq").len(), 3);
    assert_eq!(machines.by_emitter("fra-train").len(), 2);

    let net_kinds: Vec<&str> = machines
        .by_emitter("netevents")
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    assert_eq!(net_kinds, netevents);
    let queue_kinds: Vec<&str> = machines
        .by_emitter("cidq")
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    assert_eq!(queue_kinds, cidq);
    let train_kinds: Vec<&str> = machines
        .by_emitter("fra-train")
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    assert_eq!(train_kinds, fra_train);

    machines
        .check_emitted(netevents)
        .expect("netevents kinds are catalogued");
    machines
        .check_emitted(cidq)
        .expect("cidq kinds are catalogued");
    machines
        .check_emitted(fra_train)
        .expect("fra-train kinds are catalogued");

    for entry in machines.by_emitter("netevents") {
        assert_eq!(entry.state, EntryState::Exists, "{}", entry.kind);
    }
    for entry in machines.by_emitter("fra-train") {
        assert_eq!(entry.state, EntryState::Exists, "{}", entry.kind);
    }
    for entry in machines.by_emitter("cidq") {
        assert_eq!(entry.state, EntryState::Planned, "{}", entry.kind);
    }
    for entry in machines
        .by_emitter("netevents")
        .into_iter()
        .chain(machines.by_emitter("cidq"))
        .chain(machines.by_emitter("fra-train"))
    {
        assert_eq!(
            entry.ordering_scope.as_deref(),
            Some("per-host monotonic seq"),
            "{}",
            entry.kind
        );
        assert_eq!(
            entry.sensitivity.as_deref(),
            Some("host-fact"),
            "{}",
            entry.kind
        );
        assert!(!entry.examples.is_empty(), "{}", entry.kind);
        let declared: BTreeSet<&str> = entry
            .payload_fields
            .iter()
            .map(|f| f.name.as_str())
            .collect();
        for example in &entry.examples {
            let object = example
                .as_object()
                .unwrap_or_else(|| panic!("example for {} must be an object", entry.kind));
            for key in object.keys() {
                assert!(
                    declared.contains(key.as_str()),
                    "example key {key:?} for {} is not a declared payload field",
                    entry.kind
                );
            }
        }
    }

    let markdown = machines.to_markdown("The machines catalogue");
    for kind in ["net.rule_deleted", "queue.landed", "train.verified"] {
        assert!(markdown.contains(kind), "markdown must contain {kind}");
    }

    assert_eq!(round_trip(&machines), machines);
}

#[test]
fn generated_machines_markdown_matches_catalogue_exactly() {
    let committed = include_str!("../catalogue/MACHINES.md");
    let generated = Catalogue::machines()
        .expect("catalogue/machines.json parses")
        .to_markdown("The machines catalogue");
    assert_eq!(
        committed, generated,
        "catalogue/MACHINES.md must be regenerated from catalogue/machines.json"
    );
    assert!(generated.ends_with('\n'));
    assert_eq!(generated.lines().count(), 58);
}

#[test]
fn generated_machines_cloudevents_fixtures_match_catalogue_and_round_trip() {
    let machines = Catalogue::machines().expect("catalogue/machines.json parses");
    let committed = include_str!("golden/machines.cloudevents.jsonl");
    let generated = machines
        .to_cloudevents_jsonl("synthetic-host", Timestamp::from_millis(1_700_000_000_000))
        .expect("the machines catalogue renders examples");
    assert_eq!(
        committed, generated,
        "tests/golden/machines.cloudevents.jsonl must be regenerated from catalogue/machines.json"
    );
    assert!(generated.ends_with('\n'));

    let lines: Vec<&str> = generated.lines().collect();
    assert_eq!(lines.len(), 54);
    let kinds: Vec<&str> = machines.kinds().collect();
    assert_eq!(kinds.len(), 54);

    let mut legacy_checked = 0usize;
    let mut open_checked = 0usize;
    for (index, line) in lines.iter().enumerate() {
        let expected_seq = (index + 1) as u64;
        let value: Value = serde_json::from_str(line).expect("fixture line is JSON");
        assert_eq!(value["specversion"], json!("1.0"), "line {}", index + 1);
        let direct: Event = serde_json::from_str(line).expect("direct CloudEvents parse");
        let dual = Event::from_json_dual(line).expect("dual CloudEvents parse");
        assert_eq!(dual, direct, "line {} dual/direct mismatch", index + 1);
        assert_eq!(direct.seq, expected_seq, "line {} seq", index + 1);
        assert_eq!(direct.kind, kinds[index], "line {} kind", index + 1);
        assert_eq!(direct.host, "synthetic-host", "line {} host", index + 1);
        if direct.source.is_known() {
            let legacy = direct.to_legacy().expect("known source converts to legacy");
            let legacy_json = serde_json::to_string(&legacy).expect("serialise legacy");
            let round_tripped =
                Event::from_json_dual(&legacy_json).expect("dual parses legacy round-trip");
            assert_eq!(
                round_tripped,
                direct,
                "line {} legacy round-trip",
                index + 1
            );
            legacy_checked += 1;
        } else {
            assert!(
                direct.to_legacy().is_err(),
                "line {} open source {} must be refused in legacy form",
                index + 1,
                direct.source.as_str()
            );
            open_checked += 1;
        }
    }
    assert_eq!(legacy_checked, 35);
    assert_eq!(open_checked, 19);
}

struct FakeClock {
    elapsed: Duration,
}

impl FakeClock {
    fn new() -> Self {
        Self {
            elapsed: Duration::ZERO,
        }
    }
}

impl RetryClock for FakeClock {
    fn elapsed(&self) -> Duration {
        self.elapsed
    }

    fn sleep(&mut self, duration: Duration) {
        self.elapsed += duration;
    }
}

#[test]
fn run_until_confirmed_confirms_after_two_repokes() {
    let policy = RetryPolicy::relay();
    let mut clock = FakeClock::new();
    let mut reads = [
        CheckState::Reported("booting"),
        CheckState::Unavailable,
        CheckState::Reported("running"),
    ]
    .into_iter();
    let mut pokes = Vec::new();
    let outcome = run_until_confirmed(
        &policy,
        "running",
        &mut clock,
        || reads.next().expect("enough reads"),
        |attempt| pokes.push(attempt),
    );
    assert_eq!(pokes, [1, 2]);
    assert_eq!(
        outcome,
        RunOutcome::Confirmed {
            attempts: 2,
            elapsed: Duration::from_secs(14),
        }
    );
}

#[test]
fn run_until_confirmed_first_read_confirmation_needs_no_repoke() {
    let policy = RetryPolicy::relay();
    let mut clock = FakeClock::new();
    let mut pokes = 0u32;
    let outcome = run_until_confirmed(
        &policy,
        "running",
        &mut clock,
        || CheckState::Reported("running"),
        |_| pokes += 1,
    );
    assert_eq!(pokes, 0);
    assert_eq!(
        outcome,
        RunOutcome::Confirmed {
            attempts: 0,
            elapsed: Duration::from_secs(2),
        }
    );
}

#[test]
fn run_until_confirmed_superseded_stops_mid_wait() {
    let policy = RetryPolicy::relay();
    let mut clock = FakeClock::new();
    let mut reads = [CheckState::Reported("booting"), CheckState::Superseded].into_iter();
    let mut pokes = Vec::new();
    let outcome = run_until_confirmed(
        &policy,
        "running",
        &mut clock,
        || reads.next().expect("enough reads"),
        |attempt| pokes.push(attempt),
    );
    assert_eq!(pokes, [1]);
    assert_eq!(
        outcome,
        RunOutcome::Superseded {
            attempts: 1,
            elapsed: Duration::from_secs(6),
        }
    );
}

#[test]
fn run_until_confirmed_exhausted_at_relay_bound_keeps_work() {
    let policy = RetryPolicy::relay();
    let mut clock = FakeClock::new();
    let mut pokes = Vec::new();
    let outcome = run_until_confirmed(
        &policy,
        "running",
        &mut clock,
        || CheckState::Reported("booting"),
        |attempt| pokes.push(attempt),
    );
    let expected = Exhausted {
        announced: "running",
        last_reported: Some("booting"),
        attempts: 8,
        elapsed_ms: 300_000,
    };
    assert_eq!(outcome, RunOutcome::Exhausted(expected.clone()));
    assert_eq!(pokes, [1, 2, 3, 4, 5, 6, 7, 8]);
    let owned = Exhausted {
        announced: "running".to_owned(),
        last_reported: Some("booting".to_owned()),
        attempts: 8,
        elapsed_ms: 300_000,
    };
    assert_eq!(round_trip(&owned), owned);
    // The whole outcome round-trips too, in every variant.
    let confirmed: RunOutcome<String> = RunOutcome::Confirmed {
        attempts: 2,
        elapsed: Duration::from_secs(14),
    };
    assert_eq!(round_trip(&confirmed), confirmed);
    let superseded: RunOutcome<String> = RunOutcome::Superseded {
        attempts: 1,
        elapsed: Duration::from_secs(6),
    };
    assert_eq!(round_trip(&superseded), superseded);
    let exhausted: RunOutcome<String> = RunOutcome::Exhausted(owned.clone());
    assert_eq!(round_trip(&exhausted), exhausted);
}

#[test]
fn jittered_wait_stays_within_bound_and_never_returns_zero() {
    let policy = RetryPolicy::relay();
    assert_eq!(
        policy.jittered_wait(0, Duration::ZERO, 10, 0.0),
        Some(Duration::from_millis(1800))
    );
    assert_eq!(
        policy.jittered_wait(0, Duration::ZERO, 10, 0.5),
        Some(Duration::from_secs(2))
    );
    assert_eq!(
        policy.jittered_wait(0, Duration::ZERO, 10, 1.0),
        Some(Duration::from_millis(2200))
    );
    // Out-of-range samples and a NaN fold to the clamped endpoints / centre.
    assert_eq!(
        policy.jittered_wait(0, Duration::ZERO, 10, -3.0),
        Some(Duration::from_millis(1800))
    );
    assert_eq!(
        policy.jittered_wait(0, Duration::ZERO, 10, 99.0),
        Some(Duration::from_millis(2200))
    );
    assert_eq!(
        policy.jittered_wait(0, Duration::ZERO, 10, f64::NAN),
        Some(Duration::from_secs(2))
    );
    // A percentage above 50 clamps to 50, and the last wait is cut to the bound.
    assert_eq!(
        policy.jittered_wait(0, Duration::ZERO, 200, 1.0),
        Some(Duration::from_secs(3))
    );
    assert_eq!(
        policy.jittered_wait(8, Duration::from_secs(254), 50, 1.0),
        Some(Duration::from_secs(46))
    );
    assert_eq!(
        policy.jittered_wait(0, Duration::from_secs(300), 10, 0.5),
        None
    );

    // The scaled result is always positive and never passes the bound.
    for attempt in 0..12 {
        for sample in [0.0, 0.25, 0.5, 0.75, 1.0, f64::NAN] {
            let elapsed = Duration::from_secs(u64::from(attempt) * 10);
            if let Some(wait) = policy.jittered_wait(attempt, elapsed, 50, sample) {
                assert!(wait > Duration::ZERO, "wait for attempt {attempt}");
                assert!(
                    elapsed + wait <= policy.bound(),
                    "attempt {attempt}, sample {sample}"
                );
            }
        }
    }

    // Within 1 ms of the bound the remainder wins over the floor: the
    // result is the remainder itself, never a panic from an inverted clamp.
    let near_bound = policy.bound() - Duration::from_micros(500);
    assert_eq!(
        policy.jittered_wait(8, near_bound, 10, 0.5),
        Some(Duration::from_micros(500))
    );
    assert_eq!(
        policy.jittered_wait(0, near_bound, 50, 0.0),
        Some(Duration::from_micros(500))
    );

    // A base below 1 ms keeps the base as its floor, never zero.
    let tiny = RetryPolicy::new(
        Duration::from_micros(500),
        Duration::from_millis(1),
        Duration::from_secs(1),
    )
    .expect("a valid policy");
    assert_eq!(
        tiny.jittered_wait(0, Duration::ZERO, 50, 0.0),
        Some(Duration::from_micros(500))
    );
}
