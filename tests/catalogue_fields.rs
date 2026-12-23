//! The payload fields of the machines' catalogue: what the emitters send, and
//! nothing they do not.

use std::collections::{BTreeMap, BTreeSet};

use cevt::{Catalogue, CatalogueEntry, CatalogueError, EntryState, Severity};
use serde_json::{Map, Value, json};

/// The payload shapes of each kind as the emitting code builds them: one list
/// of field names per place that emits it.
const SENT: &[(&str, &[&[&str]])] = &[
    ("instance.defined", &[&[], &["state"]]),
    ("instance.starting", &[&[], &["state", "detail"]]),
    ("instance.running", &[&[], &["state"]]),
    ("instance.paused", &[&["state", "detail"]]),
    ("instance.stopping", &[&[], &["state"]]),
    ("instance.stopped", &[&[], &["state", "detail"]]),
    (
        "instance.failed",
        &[
            &["state", "detail"],
            &["reason", "detail"],
            &["reason", "needs_human", "detail"],
        ],
    ),
    ("instance.undefined", &[&["state"]]),
    ("instance.drift", &[&["from", "to"]]),
    (
        "instance.dirty",
        &[
            &["reason", "at", "detail", "action"],
            &["reason", "at", "detail", "ephemeral", "action"],
        ],
    ),
    ("instance.reset", &[&[], &["source"]]),
    (
        "instance.hard_stop",
        &[&["reason", "clean_stop_secs", "detail"]],
    ),
    ("plan.started", &[&["target", "steps"]]),
    ("plan.step_failed", &[&["target", "index", "step", "error"]]),
    ("plan.handoff_failed", &[&["target", "error"]]),
    ("plan.completed", &[&["target", "steps"]]),
    (
        "plan.incomplete",
        &[&[
            "target",
            "executed",
            "uncertain",
            "not_started",
            "started_at",
        ]],
    ),
    ("job.started", &[&["program", "args"]]),
    ("job.finished", &[&["status", "exit", "reset"]]),
    (
        "admission.granted",
        &[&[
            "instance",
            "tenant",
            "class",
            "priority",
            "memory_mib",
            "devices",
            "displaced",
        ]],
    ),
    ("holder.released", &[&["instance", "tenant", "reason"]]),
    (
        "holder.reconciled",
        &[&["instance", "tenant", "reason"], &["reason"]],
    ),
    (
        "gpu.tenant_shed",
        &[&["tenant", "ladder", "signal", "vram"]],
    ),
    (
        "gpu.tenant_restored",
        &[&["tenant", "ladder", "replicas", "vram"]],
    ),
    ("gpu.device_plugin_restart", &[&["signals"]]),
    (
        "dataset.converged",
        &[&["path"], &["path", "carve_out", "detail"], &["properties"]],
    ),
    (
        "dataset.drift",
        &[
            &["reason", "detail"],
            &["property", "current", "desired", "source"],
            &["path", "reason", "detail"],
            &["path", "field", "desired", "recursive", "paths"],
            &["path", "field", "current", "desired"],
            &["path", "field", "current", "desired", "detail"],
        ],
    ),
    ("disk.created", &[&["size_mib", "sector"]]),
    ("disk.reset", &[&["instance", "snapshot", "removed_save"]]),
    ("image.cloned", &[&["base", "snapshot"]]),
    ("snapshot.created", &[&["snapshot"]]),
    ("layout.verified", &[&["skipped"], &["device"]]),
    ("layout.drift", &[&["device", "failed", "detail"]]),
    ("save.removed", &[&["save_image", "reason"]]),
    ("save.failed_restore", &[&["save_image", "kept", "detail"]]),
    ("net.rule_deleted", &[&["pattern_kind", "unit", "line"]]),
    (
        "net.table_route_deleted",
        &[&["pattern_kind", "unit", "line"]],
    ),
    (
        "net.route_deleted_dev",
        &[&["pattern_kind", "unit", "line"]],
    ),
    ("net.link", &[&["pattern_kind", "unit", "line"]]),
    ("net.link_deleted", &[&["pattern_kind", "unit", "line"]]),
    ("net.uplink_addr", &[&["pattern_kind", "unit", "line"]]),
    ("net.uplink_route", &[&["pattern_kind", "unit", "line"]]),
    ("train.verified", &[&["head", "round"]]),
    ("train.failed", &[&["head", "round", "reason"]]),
    ("node.silent", &[&["node", "vm", "reason"]]),
    (
        "node.power_cycle",
        &[&["node", "vm", "attempt", "outcome", "reason"]],
    ),
    ("node.recovered", &[&["node", "vm", "attempt", "outcome"]]),
    (
        "credential.rotated",
        &[&["family", "key_id", "expires_at", "persisted", "resumed"]],
    ),
    (
        "credential.rotation_failed",
        &[
            &["family", "stage", "parked", "reason"],
            &["stage", "parked", "reason"],
        ],
    ),
    (
        "door.requested",
        &[&[
            "agent",
            "session",
            "user",
            "verb",
            "object",
            "namespace",
            "cluster",
            "machine",
            "replicas",
            "to",
            "in_git",
            "reason",
            "seen",
        ]],
    ),
    ("door.acting", &[&["opening", "before", "way_back"]]),
    (
        "door.closed",
        &[&[
            "opening",
            "outcome",
            "detail",
            "exit",
            "after",
            "open_point",
            "key_revoked",
        ]],
    ),
    ("drill.finished", &[&["drill"], &["drill", "warnings"]]),
    (
        "drill.failed",
        &[&["drill", "reason"], &["drill", "reason", "warnings"]],
    ),
];

fn payload(names: &[&str]) -> Value {
    names
        .iter()
        .map(|name| ((*name).to_owned(), Value::Null))
        .collect::<Map<_, _>>()
        .into()
}

fn refused(catalogue: &Catalogue, kind: &str, data: &Value) -> Vec<String> {
    match catalogue.check_emitted_fields(kind, data) {
        Err(CatalogueError::UncataloguedFields { fields, .. }) => fields,
        other => panic!("{kind} {data}: expected refused fields, got {other:?}"),
    }
}

#[test]
fn check_emitted_fields_refuses_a_field_the_catalogue_does_not_name() {
    let catalogue = Catalogue::machines().expect("parses");
    assert_eq!(
        refused(
            &catalogue,
            "disk.created",
            &json!({"size_mib": 1, "path": "pool/example", "base": null})
        ),
        ["base", "path"]
    );
    // fields the catalogue named before, which no code sends
    for (kind, field) in [
        ("admission.granted", "reason"),
        ("gpu.tenant_shed", "replicas"),
        ("gpu.device_plugin_restart", "vram"),
        ("plan.handoff_failed", "index"),
        ("job.finished", "exit_code"),
    ] {
        let data = payload(&[field]);
        assert_eq!(refused(&catalogue, kind, &data), [field], "{kind}");
    }

    catalogue
        .check_emitted_fields("disk.created", &Value::Null)
        .expect("no payload, no fields");
    for not_an_object in [json!(1), json!("text"), json!([])] {
        assert!(matches!(
            catalogue.check_emitted_fields("disk.created", &not_an_object),
            Err(CatalogueError::PayloadNotAnObject(_))
        ));
    }
    assert!(matches!(
        catalogue.check_emitted_fields("rack.powered", &json!({})),
        Err(CatalogueError::Uncatalogued(_))
    ));
    // an entry that names no field allows none
    assert_eq!(
        refused(
            &Catalogue::builtin(),
            "disk.created",
            &json!({"size_mib": 1})
        ),
        ["size_mib"]
    );
}

#[test]
fn check_emitted_fields_passes_what_the_emitters_send_and_the_catalogue_names_no_more() {
    let catalogue = Catalogue::machines().expect("parses");
    let mut seen = BTreeSet::new();
    for (kind, places) in SENT {
        assert!(seen.insert(*kind), "{kind} twice");
        let mut sent = BTreeSet::new();
        for names in *places {
            catalogue
                .check_emitted_fields(kind, &payload(names))
                .unwrap_or_else(|error| panic!("{error}"));
            sent.extend(names.iter().copied());
        }
        let named: BTreeSet<&str> = catalogue
            .get(kind)
            .expect("catalogued")
            .payload_fields
            .iter()
            .map(|field| field.name.as_str())
            .collect();
        assert_eq!(named, sent, "{kind}");
    }
    // nothing that exists is left out of the table above
    let unlisted: Vec<&str> = catalogue
        .entries
        .iter()
        .filter(|entry| entry.state == EntryState::Exists && !seen.contains(entry.kind.as_str()))
        .map(|entry| entry.kind.as_str())
        .collect();
    assert!(unlisted.is_empty(), "{unlisted:?}");
}

#[test]
fn check_emitted_fields_holds_for_every_example_of_the_catalogue() {
    let catalogue = Catalogue::machines().expect("parses");
    for entry in &catalogue.entries {
        assert!(!entry.examples.is_empty(), "{}", entry.kind);
        for example in &entry.examples {
            catalogue
                .check_emitted_fields(&entry.kind, example)
                .unwrap_or_else(|error| panic!("{error}"));
        }
    }
}

#[test]
fn the_catalogue_names_backups_and_drills_and_the_driver_as_emitter() {
    let catalogue = Catalogue::machines().expect("parses");
    let new: BTreeMap<&str, (&str, Option<Severity>)> = catalogue
        .entries
        .iter()
        .filter(|entry| entry.kind.starts_with("backup.") || entry.kind.starts_with("drill."))
        .map(|entry| {
            (
                entry.kind.as_str(),
                (entry.emitter.as_str(), entry.severity),
            )
        })
        .collect();
    assert_eq!(
        new,
        BTreeMap::from([
            ("backup.failed", ("cbkp", Some(Severity::Error))),
            ("backup.finished", ("cbkp", Some(Severity::Info))),
            ("backup.flagged", ("cbkp", Some(Severity::Warn))),
            ("backup.proven", ("cbkp", Some(Severity::Info))),
            ("drill.failed", ("drill", Some(Severity::Error))),
            ("drill.finished", ("drill", None)),
        ])
    );
    assert_eq!(
        catalogue.get("instance.paused").expect("in").emitter,
        "clnx"
    );
    for entry in catalogue.by_emitter("czfs") {
        assert!(
            !entry.consumers.iter().any(|c| c == "cwld"),
            "{}",
            entry.kind
        );
    }
}

#[test]
fn a_kind_names_its_further_emitters() {
    let driver = [
        "instance.defined",
        "instance.starting",
        "instance.running",
        "instance.paused",
        "instance.stopping",
        "instance.stopped",
        "instance.failed",
        "instance.undefined",
    ];
    for catalogue in [Catalogue::machines().expect("parses"), Catalogue::builtin()] {
        let kinds: Vec<&str> = catalogue
            .by_emitter("clnx")
            .iter()
            .map(|entry| entry.kind.as_str())
            .collect();
        assert_eq!(kinds, driver);
        let running = catalogue.get("instance.running").expect("in");
        assert_eq!(running.emitter, "cwld");
        assert_eq!(running.also_emitted_by, ["clnx"]);
        assert!(
            catalogue
                .to_markdown("t")
                .contains("| `instance.running` | `cwld`, also `clnx` |")
        );
        // left out where there is none
        let paused = catalogue.get("instance.paused").expect("in");
        let written = serde_json::to_string(paused).expect("serialise");
        assert!(!written.contains("also_emitted_by"), "{written}");
    }

    for bad in [&[""][..], &["  "], &["cwld"], &["clnx", "clnx"]] {
        let mut catalogue = Catalogue::new();
        catalogue.add(
            CatalogueEntry::new("instance.running", "cwld", "channel").with_also_emitted_by(bad),
        );
        assert!(catalogue.validate().is_err(), "{bad:?}");
    }
}
