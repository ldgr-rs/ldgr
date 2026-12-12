// Test target per 08-engineering 5.1: unwrap/expect are allowed in test code;
// clone/collect style lints are also relaxed under -D warnings.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::redundant_clone,
    clippy::needless_collect
)]
use ledger_adapters::envelope::{EntryMapping, EnvelopeHeader, Fidelity, InterchangeEnvelope};
use ledger_format::EntryKind;

fn sample_envelope(f: Fidelity) -> InterchangeEnvelope {
    InterchangeEnvelope::new(
        EnvelopeHeader::new("application/json".into(), "test-emitter".into()),
        vec![
            EntryMapping {
                kind: EntryKind::Outcome.into(),
                external_type: "otel.span".into(),
                fidelity: f,
            },
            EntryMapping {
                kind: EntryKind::Send.into(),
                external_type: "otel.event".into(),
                fidelity: f,
            },
        ],
    )
}

#[test]
fn envelope_roundtrip_bit_exact() {
    let e = sample_envelope(Fidelity::BitExact);
    let b = e.to_canonical_bytes().unwrap();
    let d = InterchangeEnvelope::from_bytes(&b).unwrap();
    assert_eq!(e, d);
    assert_eq!(d.fidelity(), Fidelity::BitExact);
}

#[test]
fn envelope_roundtrip_lineage() {
    let e = sample_envelope(Fidelity::LineageOnly);
    let b = e.to_canonical_bytes().unwrap();
    let d = InterchangeEnvelope::from_bytes(&b).unwrap();
    assert_eq!(e, d);
    assert_eq!(d.fidelity(), Fidelity::LineageOnly);
}

#[test]
fn envelope_magic_rejects() {
    let e = sample_envelope(Fidelity::BitExact);
    let mut w = e.clone();
    w.header.magic = *b"BAD!";
    assert!(InterchangeEnvelope::from_bytes(&w.to_canonical_bytes().unwrap()).is_err());
}

#[test]
fn envelope_version_rejects() {
    let mut e = sample_envelope(Fidelity::BitExact);
    e.header.version = 99;
    let err = InterchangeEnvelope::from_bytes(&e.to_canonical_bytes().unwrap()).unwrap_err();
    assert!(matches!(
        err,
        ledger_adapters::AdapterError::UnsupportedVersion(99)
    ));
}

#[test]
fn envelope_fidelity_aggregate() {
    let e = InterchangeEnvelope::new(
        EnvelopeHeader::new("t".into(), "e".into()),
        vec![
            EntryMapping {
                kind: EntryKind::Outcome.into(),
                external_type: "a".into(),
                fidelity: Fidelity::BitExact,
            },
            EntryMapping {
                kind: EntryKind::Send.into(),
                external_type: "b".into(),
                fidelity: Fidelity::LineageOnly,
            },
        ],
    );
    assert_eq!(e.fidelity(), Fidelity::LineageOnly);
}

#[test]
fn envelope_empty_fidelity_bit_exact() {
    let e = InterchangeEnvelope::new(EnvelopeHeader::new("t".into(), "e".into()), vec![]);
    assert_eq!(e.fidelity(), Fidelity::BitExact);
}

#[test]
fn serialization_error_propagated() {
    // Corrupt JSON via invalid envelope bytes.
    let e = sample_envelope(Fidelity::BitExact);
    let mut b = e.to_canonical_bytes().unwrap();
    // Corrupt JSON part.
    if b.len() > 10 {
        b[10] = 0xFF;
        b[11] = 0xFF;
    }
    let err = InterchangeEnvelope::from_bytes(&b).unwrap_err();
    assert!(matches!(
        err,
        ledger_adapters::AdapterError::Serialization(_)
    ));
}
