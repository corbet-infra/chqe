//! The shapes in `schemas/` hold for what this crate writes and reads, and
//! the examples beside them in `examples/` behave as their names say.

use std::path::PathBuf;

use cevt::{Catalogue, Event, EventsFile, LegacyEvent, MACHINES_JSON};
use jsonschema::Validator;
use serde_json::Value;

const EVENT: &str = include_str!("../schemas/machine-event.schema.json");
const LEGACY: &str = include_str!("../schemas/machine-event-legacy.schema.json");
const CATALOGUE: &str = include_str!("../schemas/event-catalogue.schema.json");

/// Every line the catalogue renders, in the CloudEvents shape.
const CLOUD_LINES: &str = include_str!("golden/machines.cloudevents.jsonl");
/// The corpus of the shape before `cevt`.
const LEGACY_LINES: &str = include_str!("golden/legacy.jsonl");

fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("valid JSON")
}

fn validator(schema: &str) -> Validator {
    jsonschema::draft202012::new(&json(schema)).expect("the schema compiles")
}

fn assert_valid(validator: &Validator, value: &Value) {
    if let Err(error) = validator.validate(value) {
        panic!("{error}: {value}");
    }
}

#[test]
fn every_written_event_fits_the_machine_event_schema() {
    let schema = validator(EVENT);
    for line in CLOUD_LINES.lines() {
        assert_valid(&schema, &json(line));
    }
    // every source, subject shape, severity and trace of the corpus, as this
    // crate writes it
    let mut refused = Vec::new();
    for line in LEGACY_LINES.lines() {
        let event = Event::from_json_dual(line).expect("a corpus line reads");
        let value = serde_json::to_value(event).expect("serialise");
        if !schema.is_valid(&value) {
            refused.push(value["subject"].clone());
        }
    }
    // The one known exception: the corpus carries an old subject with an empty
    // id. It is converted to `<kind>/` so that nothing is lost, but it is a
    // legacy value only (see `an_empty_subject_id_is_a_legacy_value_only`).
    assert_eq!(refused, ["dataset/"]);

    let valid = include_str!("../examples/machine-event.valid.json");
    assert_valid(&schema, &json(valid));
    serde_json::from_str::<Event>(valid).expect("the valid example reads");
    let invalid = include_str!("../examples/machine-event.invalid.json");
    assert!(!schema.is_valid(&json(invalid)));
    assert!(serde_json::from_str::<Event>(invalid).is_err());
}

#[test]
fn every_legacy_event_fits_the_legacy_schema() {
    let schema = validator(LEGACY);
    for line in LEGACY_LINES.lines() {
        assert_valid(&schema, &json(line));
    }

    let valid = include_str!("../examples/machine-event-legacy.valid.json");
    assert_valid(&schema, &json(valid));
    serde_json::from_str::<LegacyEvent>(valid).expect("the valid example reads");
    let invalid = include_str!("../examples/machine-event-legacy.invalid.json");
    assert!(!schema.is_valid(&json(invalid)));
    assert!(serde_json::from_str::<LegacyEvent>(invalid).is_err());

    // the reader needs `data`, so the schema does too
    let mut without_data = json(valid);
    without_data
        .as_object_mut()
        .expect("an object")
        .remove("data");
    assert!(!schema.is_valid(&without_data));
    assert!(serde_json::from_value::<LegacyEvent>(without_data).is_err());
}

#[test]
fn an_empty_subject_id_is_a_legacy_value_only() {
    let mut old = json(include_str!("../examples/machine-event-legacy.valid.json"));
    old["subject"] = serde_json::json!({"dataset": ""});
    assert_valid(&validator(LEGACY), &old);

    // read, and written back in the old shape as it was
    let event = Event::from_value_dual(old.clone()).expect("reads");
    let back = event.to_legacy().expect("converts back");
    assert_eq!(
        serde_json::to_value(back).expect("serialise")["subject"],
        old["subject"]
    );
    // neither the new shape nor the events file takes it
    let new = serde_json::to_value(&event).expect("serialise");
    assert!(!validator(EVENT).is_valid(&new));
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("empty-subject-id.jsonl");
    let _ = std::fs::remove_file(&path);
    let events = EventsFile::new(&path, "host-a", event.source.clone()).expect("a writer");
    assert!(events.append_event(event).is_err());
    assert!(!path.exists());
}

#[test]
fn the_catalogue_fits_the_catalogue_schema() {
    let schema = validator(CATALOGUE);
    assert_valid(&schema, &json(MACHINES_JSON));
    let written = serde_json::to_value(Catalogue::machines().expect("parses")).expect("serialise");
    assert_valid(&schema, &written);
    // most built-in entries state no severity: it is left out, never `null`
    let builtin = serde_json::to_value(Catalogue::builtin()).expect("serialise");
    assert_valid(&schema, &builtin);
    let read: Catalogue = serde_json::from_value(serde_json::json!({"entries": [
        {"kind": "instance.running", "emitter": "cwld", "carrier": "channel",
         "severity": null, "payload_fields": []}
    ]}))
    .expect("an older `null` still reads");
    assert_valid(&schema, &serde_json::to_value(read).expect("serialise"));

    let valid = include_str!("../examples/event-catalogue.valid.json");
    assert_valid(&schema, &json(valid));
    serde_json::from_str::<Catalogue>(valid)
        .expect("the valid example reads")
        .validate()
        .expect("the valid example validates");
    let invalid = include_str!("../examples/event-catalogue.invalid.json");
    assert!(!schema.is_valid(&json(invalid)));
    assert!(serde_json::from_str::<Catalogue>(invalid).is_err());

    // further emitters are a list of names, each once
    let mut entry = json(valid);
    entry["entries"][0]["also_emitted_by"] = serde_json::json!(["clnx"]);
    assert_valid(&schema, &entry);
    for bad in [serde_json::json!([""]), serde_json::json!(["clnx", "clnx"])] {
        entry["entries"][0]["also_emitted_by"] = bad;
        assert!(!schema.is_valid(&entry), "{entry}");
    }
}
