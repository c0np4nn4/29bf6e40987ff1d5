use crate::group;
use crate::ledger::{Cmd, Format, Ledger, Policy, Status};
use crate::participant::{Participant, Staged, Variant};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

static SERIAL: AtomicUsize = AtomicUsize::new(0);
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("vess-fixed-test-{}-{}",
            std::process::id(), SERIAL.fetch_add(1, Ordering::Relaxed))))
    }
}
impl Drop for Temp {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}
fn reserve(l: &Ledger, t: u32, o: &[u32], serve: Option<Vec<u32>>) -> Cmd {
    Cmd::Reserve { rev: l.rev + 1, root: l.root, nonce: "n".into(), digest: "d".into(),
        t_a: t, o_add: o.to_vec(), serve, fmt: None }
}
fn append(path: &std::path::Path, data: &[u8]) {
    let mut f = OpenOptions::new().append(true).open(path).unwrap();
    f.write_all(data).unwrap();
    f.sync_all().unwrap();
}

#[test]
fn threshold_cannot_change_under_a_registered_nonce() {
    for policy in [Policy::Cum, Policy::Per] {
        for fmt in [Format::Diff, Format::Snap] {
            let temp = Temp::new();
            let mut l = Ledger::create(&temp.0, 20, 1, &[], policy, fmt);
            assert_eq!(l.submit(&reserve(&l, 3, &[1], None)).0, Status::Ok);
            let before = fs::read(temp.0.join("log")).unwrap();
            assert_eq!(l.submit(&reserve(&l, 10, &[2, 3], None)).0, Status::NonceReuse);
            assert_eq!(before, fs::read(temp.0.join("log")).unwrap());
            let l = Ledger::open(&temp.0);
            l.invariants();
            assert_eq!(l.att["n"].t, 3);
            assert_eq!(l.att["n"].o.iter().copied().collect::<Vec<_>>(), vec![1]);
        }
    }
}

#[test]
fn quorum_counts_only_distinct_committee_dealers() {
    let temp = Temp::new();
    let mut l = Ledger::create(&temp.0, 8, 1, &[], Policy::Cum, Format::Diff);
    let (_, cert) = l.submit(&reserve(&l, 3, &[9], Some(vec![11, 12, 13])));
    for i in [11, 12, 13] { assert!(l.deliver("n", i)); assert!(l.ack("n", i)); }
    for j in [4, 100, 101, 102, u32::MAX] { assert!(!l.release("n", 9, &cert, j)); }
    let commit = Cmd::Commit { rev: 2, root: l.root, nonce: "n".into() };
    assert_eq!(l.submit(&commit).0, Status::RecordsMissing);
    for j in [0, 0, 1] { assert!(l.release("n", 9, &cert, j)); }
    assert_eq!(l.submit(&commit).0, Status::RecordsMissing);
    assert!(l.release("n", 9, &cert, 2));
    assert_eq!(l.submit(&commit).0, Status::Ok);
    Ledger::open(&temp.0).invariants();
}

#[test]
fn recovery_handles_every_partial_last_command_and_allows_new_appends() {
    let reference = Temp::new();
    let mut l = Ledger::create(&reference.0, 8, 1, &[], Policy::Cum, Format::Diff);
    l.submit(&reserve(&l, 5, &[1], None));
    let text = format!("{}\n", reserve(&l, 5, &[2], None).encode());
    for end in 0..=text.len() {
        let temp = Temp::new();
        let mut l = Ledger::create(&temp.0, 8, 1, &[], Policy::Cum, Format::Diff);
        l.submit(&reserve(&l, 5, &[1], None));
        append(&temp.0.join("log"), &text.as_bytes()[..end]);
        let mut l = Ledger::open(&temp.0);
        assert_eq!(l.rev, if end == text.len() { 2 } else { 1 });
        if l.rev == 1 { assert_eq!(l.submit(&reserve(&l, 5, &[2], None)).0, Status::Ok); }
        let l = Ledger::open(&temp.0);
        assert_eq!(l.rev, 2);
        assert_eq!(l.att["n"].o.len(), 2);
        l.invariants();
    }
}

#[test]
fn world_tail_is_removed_without_losing_complete_records() {
    let temp = Temp::new();
    let mut l = Ledger::create(&temp.0, 8, 1, &[], Policy::Cum, Format::Diff);
    let (_, cert) = l.submit(&reserve(&l, 5, &[1], None));
    assert!(l.release("n", 1, &cert, 0));
    append(&temp.0.join("world"), b"pub n 1 ");
    let mut l = Ledger::open(&temp.0);
    assert_eq!(l.dealers_of("n", 1), 1);
    assert!(l.release("n", 1, &cert, 1));
    assert_eq!(Ledger::open(&temp.0).dealers_of("n", 1), 2);
}

#[test]
fn malformed_complete_log_record_is_not_silently_discarded() {
    let temp = Temp::new();
    Ledger::create(&temp.0, 8, 1, &[], Policy::Cum, Format::Diff);
    append(&temp.0.join("log"), b"reserve 2\n");
    let before = fs::read(temp.0.join("log")).unwrap();
    assert!(std::panic::catch_unwind(|| Ledger::open(&temp.0)).is_err());
    assert_eq!(before, fs::read(temp.0.join("log")).unwrap());
}

fn cm(v: u64, r: u64) -> u64 { group::evaluation_commitment(&[vec![v]], &[vec![r]], 11) }
fn token(tgt: &str, src: &str, epoch: u64, diff: bool, v: u64, rho: u64) -> Staged {
    Staged { nonce: tgt.into(), src: src.into(), tgt: tgt.into(), epoch, diff, v, rho }
}
fn participant(temp: &Temp) -> Participant {
    let p = Participant::create(&temp.0, Variant::Correct, "s0", 0, 10, 20);
    assert!(p.trust_state("s1", 1, cm(30, 40)));
    assert!(p.trust_state("s2", 2, cm(50, 60)));
    p
}

#[test]
fn participant_rejects_invalid_or_unregistered_tokens() {
    let temp = Temp::new();
    let p = participant(&temp);
    assert!(!p.trust_state("s1", 1, cm(999, 999)));
    assert!(!p.stage(token("unknown", "s0", 1, false, 30, 40)));
    assert!(!p.stage(token("s1", "s0", 2, false, 30, 40)));
    assert!(!p.stage(token("s1", "s0", 1, false, 999, 999)));
    assert!(!p.stage(token("s1", "s0", 1, true, 21, 20)));
    assert_eq!(p.load().n, 0);
    assert!(p.stage(token("s1", "s0", 1, true, 20, 20)));
    fs::write(temp.0.join("pstaged"), "s1 s0 s1 1 diff 21 20").unwrap();
    let p = Participant::open(&temp.0, Variant::Correct);
    assert_eq!(p.on_commit("s1", None), "INVALID_TOKEN");
    assert_eq!(p.load().sid, "s0");
    assert_eq!(p.load().n, 0);
}

#[test]
fn future_difference_is_verified_when_source_becomes_available() {
    let temp = Temp::new();
    let p = participant(&temp);
    assert!(p.stage(token("s2", "s1", 2, true, 21, 20)));
    assert_eq!(p.on_commit("s2", None), "KEPT");
    assert!(p.stage(token("s1", "s0", 1, true, 20, 20)));
    assert_eq!(p.on_commit("s1", None), "OK");
    let p = Participant::open(&temp.0, Variant::Correct);
    assert_eq!(p.on_commit("s2", None), "INVALID_TOKEN");
    assert_eq!(p.load().n, 1);
    assert!(p.stage(token("s2", "s1", 2, true, 20, 20)));
    assert_eq!(p.on_commit("s2", None), "OK");
    assert_eq!(p.load().n, 2);
}

#[test]
fn verified_snapshot_can_skip_states_but_never_roll_back() {
    let temp = Temp::new();
    let p = participant(&temp);
    assert!(p.stage(token("s2", "s1", 2, false, 50, 60)));
    assert_eq!(p.on_commit("s2", None), "OK");
    let p = Participant::open(&temp.0, Variant::Correct);
    assert!(p.stage(token("s2", "s1", 2, false, 50, 60)));
    assert_eq!(p.on_commit("s2", None), "KEPT");
    assert!(p.stage(token("s1", "s0", 1, false, 30, 40)));
    assert_eq!(p.on_commit("s1", None), "KEPT");
    assert_eq!(p.load().sid, "s2");
    assert_eq!(p.load().n, 1);
}

#[test]
fn abort_tombstone_and_nonce_binding_survive_restart() {
    let temp = Temp::new();
    let p = participant(&temp);
    assert!(p.stage(token("s1", "s0", 1, true, 20, 20)));
    assert!(!p.stage(token("s1", "other", 1, false, 30, 40)));
    assert_eq!(p.on_abort("s1"), "ABORTED");
    let p = Participant::open(&temp.0, Variant::Correct);
    assert!(!p.stage(token("s1", "s0", 1, true, 20, 20)));
    assert_eq!(p.on_commit("s1", None), "ABORTED");
    assert_eq!(p.load().n, 0);
    assert!(fs::read_to_string(temp.0.join("pstaged")).unwrap().is_empty());
}

#[test]
fn late_abort_cannot_erase_a_committed_install() {
    let temp = Temp::new();
    let p = participant(&temp);
    assert!(p.stage(token("s1", "s0", 1, true, 20, 20)));
    assert_eq!(p.on_commit("s1", None), "OK");
    let p = Participant::open(&temp.0, Variant::Correct);
    assert_eq!(p.on_abort("s1"), "ALREADY_COMMITTED");
    assert_eq!(p.load().sid, "s1");
}

#[test]
fn commit_without_service_registration_is_refused() {
    let temp = Temp::new();
    let mut l = Ledger::create(&temp.0, 8, 1, &[], Policy::Cum, Format::Diff);
    assert_eq!(l.submit(&reserve(&l, 3, &[], None)).0, Status::Ok);
    let c = Cmd::Commit { rev: l.rev + 1, root: l.root, nonce: "n".into() };
    assert_eq!(l.submit(&c).0, Status::TooFewServed);
}

#[test]
fn zero_identifiers_and_service_rebinding_are_refused() {
    let temp = Temp::new();
    let mut l = Ledger::create(&temp.0, 8, 1, &[], Policy::Cum, Format::Diff);
    assert_eq!(l.submit(&reserve(&l, 3, &[0], None)).0, Status::InvalidCommand);
    assert_eq!(l.submit(&reserve(&l, 3, &[], Some(vec![1, 2, 3]))).0, Status::Ok);
    assert_eq!(l.submit(&reserve(&l, 3, &[], Some(vec![4, 5, 6]))).0, Status::NonceReuse);
}
