//! The shapes in `schemas/` hold for what this crate writes and reads, and
//! the examples beside them in `examples/` behave as their names say.

use cevt::{Catalogue, Event, LegacyEvent, MACHINES_JSON};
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
    // The one known exception: the corpus carries a subject with an empty id,
    // which stays `<kind>/` so that the conversion loses nothing. The schema
    // wants an id behind the `/`; the events file writer refuses such a one.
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
}

#[test]
fn the_catalogue_fits_the_catalogue_schema() {
    let schema = validator(CATALOGUE);
    assert_valid(&schema, &json(MACHINES_JSON));
    let written = serde_json::to_value(Catalogue::machines().expect("parses")).expect("serialise");
    assert_valid(&schema, &written);

    let valid = include_str!("../examples/event-catalogue.valid.json");
    assert_valid(&schema, &json(valid));
    serde_json::from_str::<Catalogue>(valid)
        .expect("the valid example reads")
        .validate()
        .expect("the valid example validates");
    let invalid = include_str!("../examples/event-catalogue.invalid.json");
    assert!(!schema.is_valid(&json(invalid)));
    assert!(serde_json::from_str::<Catalogue>(invalid).is_err());
}
