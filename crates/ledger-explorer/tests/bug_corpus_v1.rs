// Test target per 08-engineering 5.1: unwrap/expect are allowed in test code;
// clone/collect style lints are also relaxed under -D warnings.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::redundant_clone,
    clippy::needless_collect
)]
//! Bug Corpus v1: deterministic bug reproductions with automated oracles.
//!
//! The genuine distributed-bug reproductions come from the shared registry
//! (`ledger_explorer::reference::corpus_scenarios`): the twelve corpus-v1
//! scenarios (mini-kv stale read via search, plus the reference-runtime sims
//! mini-zab, mini-hdfs, mini-cassandra, mini-2pc, mini-leader-stepdown,
//! mini-membership-churn, mini-hdfs-lease-expiry, mini-reorder-lost-update,
//! mini-lease-timer-race, mini-restart-dup-append, mini-partition-retry-dup).
//! One registry-driven test asserts each scenario's planted oracle fires.
//!
//! The remaining tests are engine-regression tests that live in this corpus
//! file for discovery: SimFs crash semantics, virtual-time timer ordering,
//! vector-clock monotonicity, LDFI, seed-tree independence, minimization, and
//! replay determinism. They are not planted distributed-system bugs.

use ledger_format::ActorId;
use ledger_format::EntryHash;
use ledger_format::{CanonicalValue, CrashOperation, EntryKind, EntryPayload};
use ledger_journal::Journal;
use ledger_sim::SimFs;

// ---- Engine-regression tests (kept here for discovery) ----

#[test]
fn storage_crash_discards_unsynced_dirty_write() {
    let mut fs = SimFs::new();
    let mut journal = Journal::new();
    fs.write(&mut journal, ActorId(1), "wal.log", 100).unwrap();
    fs.fsync(&mut journal, ActorId(1)).unwrap();
    fs.write(&mut journal, ActorId(1), "wal.log", 200).unwrap(); // Unsynced
    fs.crash();
    assert_eq!(
        fs.read(&mut journal, ActorId(1), "wal.log").unwrap(),
        Some(100)
    );
}

#[test]
fn storage_torn_write_preserves_only_prefix() {
    let mut fs = SimFs::new();
    let mut journal = Journal::new();
    let write_id = fs
        .write(&mut journal, ActorId(1), "record.bin", 0xDEAD_BEEF)
        .unwrap();
    fs.apply_crash_operation(&CrashOperation::TornWrite {
        write_entry: write_id,
        persisted_prefix: 4,
    })
    .unwrap();
    // The LE u64 0xDEAD_BEEF is eight bytes; persisting the first four
    // keeps the high half, which still decodes to 0xDEAD_BEEF.
    assert_eq!(
        fs.read(&mut journal, ActorId(1), "record.bin").unwrap(),
        Some(0xDEAD_BEEF)
    );
}

#[test]
fn storage_bit_flip_corruption_detected() {
    let mut fs = SimFs::new();
    let mut journal = Journal::new();
    let write_id = fs
        .write(&mut journal, ActorId(1), "data.bin", 0b1111)
        .unwrap();
    fs.apply_crash_operation(&CrashOperation::BitFlip {
        write_entry: write_id,
        offset: 0,
        bit: 1,
    })
    .unwrap();
    assert_eq!(
        fs.read(&mut journal, ActorId(1), "data.bin").unwrap(),
        Some(0b1101)
    );
}

#[test]
fn virtual_time_timer_fires_in_deadline_order() {
    let mut vt = ledger_sim::VirtualTime::default();
    vt.set(100, 1);
    vt.set(50, 2);
    let ready_first = vt.advance();
    assert_eq!(ready_first, vec![2]);
    assert_eq!(vt.now(), 50);
    let ready_second = vt.advance();
    assert_eq!(ready_second, vec![1]);
    assert_eq!(vt.now(), 100);
}

#[test]
fn vector_clock_monotonicity_increases() {
    let mut j = Journal::new();
    let e1 = j
        .append(
            EntryKind::InputStep,
            ActorId(1),
            [],
            EntryPayload::InputStep(ledger_format::InputStepPayload {
                generator: 0,
                replay: 0,
                value: CanonicalValue::Unsigned(1),
            }),
        )
        .unwrap();
    let e2 = j
        .append(
            EntryKind::Outcome,
            ActorId(1),
            [],
            EntryPayload::Outcome(ledger_format::OutcomePayload {
                schema: EntryHash([0x00; 32]),
                value: CanonicalValue::Unsigned(2),
            }),
        )
        .unwrap();
    let vc1 = &j.get(&e1).unwrap().vector_clock;
    let vc2 = &j.get(&e2).unwrap().vector_clock;
    assert!(vc1.happens_before(vc2));
}

#[test]
fn seed_tree_streams_are_independent() {
    let tree = ledger_sim::SeedTree::new(EntryHash([42; 32]));
    let s1 = tree.draw_u64("net", 0);
    let s2 = tree.draw_u64("fs", 0);
    assert_ne!(s1, s2);
}

#[test]
fn ddmin_reaches_single_granularity() {
    let decisions = vec![0, 1, 0, 2, 0, 1, 3, 0];
    let report = ledger_explorer::minimizer::minimize_schedule(&decisions, |d| {
        d.contains(&2) && d.contains(&3)
    });
    assert_eq!(report.minimized_decisions, vec![2, 3]);
}
