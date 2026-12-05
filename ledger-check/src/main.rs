
mod group;
mod ledger;
mod participant;
#[cfg(test)]
mod regression;

use ledger::{Cmd, Format, Ledger, Policy, Status};
use participant::{Participant, Staged, Variant};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicUsize, Ordering};
static VERIFIED_ABORTS: AtomicUsize = AtomicUsize::new(0);

fn assert_abort(status: ExitStatus) {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(6), "expected SIGABRT, got {}", status);
    }
    #[cfg(not(unix))]
    assert!(!status.success(), "expected abnormal termination");
    VERIFIED_ABORTS.fetch_add(1, Ordering::Relaxed);
}

fn disk_usage(path: &Path) -> (u64, u64) {
    let mut total = (0, 0);
    for entry in fs::read_dir(path).unwrap() {
        let entry = entry.unwrap();
        let meta = entry.metadata().unwrap();
        let item = if meta.is_dir() { disk_usage(&entry.path()) } else { (1, meta.len()) };
        total.0 += item.0; total.1 += item.1;
    }
    total
}

enum Val {
    S(String),
    I(i64),
    B(bool),
    L(Vec<Val>),
}

impl Val {
    fn canon(&self) -> String {
        match self {
            Val::S(s) => s.clone(),
            Val::I(i) => i.to_string(),
            Val::B(b) => if *b { "true".into() } else { "false".into() },
            Val::L(v) => format!("[{}]", v.iter().map(|x| x.canon()).collect::<Vec<_>>().join(",")),
        }
    }
}

fn st(s: Status) -> Val {
    Val::S(s.text().into())
}
fn ints<I: IntoIterator<Item = u32>>(it: I) -> Val {
    Val::L(it.into_iter().map(|x| Val::I(x as i64)).collect())
}

fn reserve(l: &Ledger, rev: u64, nonce: &str, digest: &str, t_a: u32, o_add: &[u32], serve: Option<&[u32]>) -> Cmd {
    Cmd::Reserve {
        rev,
        root: l.root,
        nonce: nonce.into(),
        digest: digest.into(),
        t_a,
        o_add: o_add.to_vec(),
        serve: serve.map(|s| s.to_vec()),
        fmt: None,
    }
}

fn with_fmt(cmd: Cmd, f: Format) -> Cmd {
    match cmd {
        Cmd::Reserve { rev, root, nonce, digest, t_a, o_add, serve, .. } => {
            Cmd::Reserve { rev, root, nonce, digest, t_a, o_add, serve, fmt: Some(f) }
        }
        other => other,
    }
}

fn crash_in_child(dir: &Path, cmd: &Cmd) -> String {
    let exe = std::env::current_exe().expect("current exe");
    let status = Command::new(exe).arg("child").arg(dir).arg(cmd.encode()).status().expect("spawn child");
    if status.success() {
        "REFUSED".into()
    } else {
        assert_abort(status);
        "CRASH".into()
    }
}

fn child(args: &[String]) {
    let dir = PathBuf::from(&args[0]);
    let cmd = Cmd::decode(&args[1]);
    let mut l = Ledger::open(&dir);
    let st = l.submit_then_abort(&cmd);  
    eprintln!("child: command refused with {}", st.text());
}

fn participant_child_crash(dir: &Path, variant: Variant, crash: &str, nonce: &str) -> String {
    let exe = std::env::current_exe().expect("current exe");
    let status = Command::new(exe)
        .arg("pchild")
        .arg(dir)
        .arg(variant.text())
        .arg(crash)
        .arg(nonce)
        .status()
        .expect("spawn child");
    if status.success() { "NO_CRASH".into() } else { assert_abort(status); "CRASH".into() }
}

fn participant_child(args: &[String]) {
    let p = Participant::open(Path::new(&args[0]), Variant::parse(&args[1]));
    p.on_commit(&args[3], Some(args[2].as_str()));
}

fn participant_case(dir: &Path, fmt: Format, variant: Variant, crash: &str) -> (bool, u64) {
    let (i, kd, t) = (11u64, 2usize, 8usize);
    let mut rng = group::Rng::new(11);
    let (a_s, m_s) = group::random_state(&mut rng, kd, t);
    let (a_a, m_a) = group::random_state(&mut rng, kd, t);
    let (vs, rs) = group::share(&a_s, &m_s, i);
    let (va, ra) = group::share(&a_a, &m_a, i);
    let p = Participant::create(dir, variant, "nu0", 0, vs, rs);
    assert!(p.trust_state("nu2", 1, group::evaluation_commitment(&a_a, &m_a, i)));
    let diff = fmt == Format::Diff;
    let (tv, tr) = if diff { (group::sub(va, vs), group::sub(ra, rs)) } else { (va, ra) };
    assert!(p.stage(Staged { nonce: "nu2".into(), src: "nu0".into(), tgt: "nu2".into(), epoch: 1, diff, v: tv, rho: tr }));
    let crashed = participant_child_crash(dir, variant, crash, "nu2");
    assert_eq!(crashed, "CRASH");
    let p = Participant::open(dir, variant);  
    p.on_commit("nu2", None);
    let s = p.load();
    assert_eq!(s.sid, "nu2");
    (group::verify_share(&a_a, &m_a, i, s.v, s.rho), s.n)
}

struct Return {
    states: Vec<(Vec<Vec<u64>>, Vec<Vec<u64>>)>,
    diff: bool,
}

const RET_I: u64 = 11;
const RET_KD: usize = 3;
const RET_ND: u64 = 7;

impl Return {
    fn new(fmt: Format) -> Return {
        let mut rng = group::Rng::new(13);
        let states = (0..3).map(|_| group::random_state(&mut rng, RET_KD, 8)).collect();
        Return { states, diff: fmt == Format::Diff }
    }
    fn token(&self, k: usize) -> Staged {
        let zs: Vec<u64> = (1..=RET_ND).take(RET_KD).collect();
        let parts: Vec<(u64, u64)> = zs
            .iter()
            .map(|&z| {
                let (v, r) = group::partial(&self.states[k].0, &self.states[k].1, z, RET_I);
                if self.diff {
                    let (vp, rp) = group::partial(&self.states[k - 1].0, &self.states[k - 1].1, z, RET_I);
                    (group::sub(v, vp), group::sub(r, rp))
                } else {
                    (v, r)
                }
            })
            .collect();
        let (v, rho) = group::combine(&zs, &parts);
        Staged {
            nonce: format!("nu{}", k),
            src: format!("nu{}", k - 1),
            tgt: format!("nu{}", k),
            epoch: k as u64,
            diff: self.diff,
            v,
            rho,
        }
    }
}

fn return_child(args: &[String]) {
    let dir = Path::new(&args[0]);
    let p = Participant::open(dir, Variant::parse(&args[1]));
    let fmt = if args[2] == "diff" { Format::Diff } else { Format::Snap };
    let r = Return::new(fmt);
    let start = if fmt == Format::Snap { 2 } else { 1 };
    fs::write(dir.join("preads"), format!("{}", RET_KD * (3 - start))).unwrap();
    for k in start..3 {
        assert!(p.stage(r.token(k)));
        p.on_commit(&format!("nu{}", k), if k == 2 { Some("after") } else { None });
    }
}

fn return_case(dir: &Path, fmt: Format, variant: Variant) -> (u64, String, u64, bool) {
    let r = Return::new(fmt);
    let (v0, r0) = group::share(&r.states[0].0, &r.states[0].1, RET_I);
    let p = Participant::create(dir, variant, "nu0", 0, v0, r0);
    for k in 1..3 {
        assert!(p.trust_state(&format!("nu{}", k), k as u64,
            group::evaluation_commitment(&r.states[k].0, &r.states[k].1, RET_I)));
    }
    let exe = std::env::current_exe().expect("current exe");
    let fmt_text = if fmt == Format::Diff { "diff" } else { "snap" };
    let exit = Command::new(exe).arg("rchild").arg(dir).arg(variant.text()).arg(fmt_text).status().expect("spawn child");
    if fmt == Format::Snap && variant == Variant::Source {
        assert!(exit.success());
    } else {
        assert_abort(exit);
    }
    let reads: u64 = fs::read_to_string(dir.join("preads")).unwrap().trim().parse().unwrap();
    let p = Participant::open(dir, variant);  
    for k in [2usize, 1] {
        assert!(p.stage(r.token(k)));
        p.on_commit(&format!("nu{}", k), None);
    }
    let s = p.load();
    let (a, m) = &r.states[s.epoch as usize];
    (reads, s.sid.clone(), s.n, group::verify_share(a, m, RET_I, s.v, s.rho))
}

fn schedule(base: &Path, policy: Policy, fmt: Format) -> Vec<Val> {
    let mut obs = Vec::new();
    let online: Vec<u32> = (11..19).collect();  
    let dir = base.join("source");
    let mut l = Ledger::create(&dir, 8, 1, &[1, 2], policy, fmt);

    l.precheck(8, &[3, 4], online.len());
    let c1 = reserve(&l, 1, "nu1", "digA", 8, &[3, 4], Some(&online));
    l.submit(&c1);
    let add = reserve(&l, 2, "nu1", "digA", 8, &[5], None);
    let crash = crash_in_child(&dir, &add);
    drop(l);
    let mut l = Ledger::open(&dir);  
    let o_nu1: Vec<u32> = l.att["nu1"].o.iter().copied().collect();
    obs.push(Val::L(vec![
        Val::S(crash),
        Val::I(l.rev as i64),
        ints(o_nu1),
        Val::I((l.released_world.len() + l.direct_world.len()) as i64),
    ]));
    let (s, cert) = l.submit(&add);
    obs.push(st(s));
    obs.push(Val::B(l.release("nu1", 5, &cert, 0)));

    for i in [3, 4] {
        l.release("nu1", i, &cert, 0);
    }
    for &i in &online {
        l.deliver("nu1", i);
    }
    l.invariants();
    let abort = Cmd::Abort { rev: 3, root: l.root, nonce: "nu1".into() };
    l.submit(&abort);
    l.precheck(8, &[6], online.len());
    let c6 = reserve(&l, 4, "nu2", "digB", 8, &[6], Some(&online));
    let (s6, cert6) = l.submit(&c6);
    obs.push(st(s6));
    let c7 = reserve(&l, l.rev + 1, "nu2", "digB", 8, &[7], None);
    let (s7, cert7) = l.submit(&c7);
    obs.push(st(s7));
    let c8 = reserve(&l, l.rev + 1, "nu2", "digB", 8, &[8], None);
    let (s8, cert8) = l.submit(&c8);
    obs.push(st(s8));
    let last = [cert6, cert7, cert8].into_iter().flatten().last();
    let reserved: Vec<u32> = last.as_ref().map(|c| c.o.clone()).unwrap_or_default();
    for i in reserved {
        for j in 0..(l.n_d - l.f_d) {
            l.release("nu2", i, &last, j);
        }
    }
    let mut charged = l.o_source.clone();
    charged.extend(l.charged());
    obs.push(ints(charged));

    for &i in &online {
        l.deliver("nu2", i);
    }
    for &i in &online[..online.len() - 1] {
        l.ack("nu2", i);
    }
    let commit = Cmd::Commit { rev: l.rev + 1, root: l.root, nonce: "nu2".into() };
    obs.push(st(l.submit(&commit).0));
    let defer = Cmd::Defer { rev: l.rev + 1, root: l.root, nonce: "nu2".into(), i: *online.last().unwrap() };
    obs.push(st(l.submit(&defer).0));
    let commit = Cmd::Commit { rev: l.rev + 1, root: l.root, nonce: "nu2".into() };
    let s = l.submit(&commit).0;
    l.invariants();
    let a = l.att["nu2"].clone();
    let served = a.serve.as_ref().unwrap().union(&a.o).count();
    obs.push(Val::L(vec![st(s), Val::I(served as i64), ints(a.deferred.iter().copied())]));
    let statuses: Vec<Val> = l.att.values().map(|x| Val::S(x.status.text().into())).collect();
    let mut charged = l.o_source.clone();
    charged.extend(l.charged());
    obs.push(Val::L(vec![Val::I(l.rev as i64), Val::L(statuses), ints(charged)]));
    drop(l);
    let l = Ledger::open(&dir);
    assert_eq!(l.att["nu2"].status, ledger::AttStatus::Committed);
    l.invariants();
    obs.push(Val::B(group::reissue_check(*online.last().unwrap() as u64)));

    let o_next: Vec<u32> = a.o.iter().copied().collect();
    let mut n = Ledger::create(&base.join("next1"), 8, 1, &o_next, policy, fmt);
    let ok = n.precheck(3, &[21], 6);
    let c = reserve(&n, 1, "nu3", "digC", 3, &[21], Some(&[11, 12, 13]));
    let (s, cert_n) = n.submit(&c);
    for i in [11, 12, 13] {
        n.deliver("nu3", i);
        n.ack("nu3", i);
    }
    for j in 0..(n.n_d - n.f_d) {
        n.release("nu3", 21, &cert_n, j);
    }
    let commit = Cmd::Commit { rev: 2, root: n.root, nonce: "nu3".into() };
    obs.push(Val::L(vec![st(ok), st(s), st(n.submit(&commit).0)]));
    let mut n2 = Ledger::create(&base.join("next2"), 8, 1, &o_next, policy, fmt);
    let refused = n2.precheck(2, &[21], 6);
    obs.push(Val::L(vec![
        st(refused),
        Val::I(n2.candidates as i64),
        Val::I((n2.released_world.len() + n2.direct_world.len()) as i64),
    ]));

    let mut e = Ledger::create(&base.join("next3"), 8, 1, &o_next, policy, fmt);
    let serve: Vec<u32> = (11..20).collect();
    e.precheck(8, &[], serve.len());
    let c = reserve(&e, 1, "nu4", "digD", 8, &[], Some(&serve));
    let (_, cert_e) = e.submit(&c);
    let delivered = serve.iter().filter(|&&i| e.deliver("nu4", i)).count();
    let public = e.release("nu4", 11, &cert_e, 0);
    for &i in &serve[..serve.len() - 1] {
        e.ack("nu4", i);
    }
    let defer = Cmd::Defer { rev: 2, root: e.root, nonce: "nu4".into(), i: *serve.last().unwrap() };
    e.submit(&defer);
    let commit = Cmd::Commit { rev: 3, root: e.root, nonce: "nu4".into() };
    let s = e.submit(&commit).0;
    e.invariants();
    let ea = &e.att["nu4"];
    let served = ea.serve.as_ref().unwrap().union(&ea.o).count();
    obs.push(Val::L(vec![Val::I(delivered as i64), Val::B(public), st(s), Val::I(served as i64)]));

    let mut res = Vec::new();
    for (name, agnostic) in [("mixed", false), ("mixed-agnostic", true)] {
        let mut g = Ledger::create(&base.join(name), 8, 1, &[1, 2], policy, fmt);
        g.fmt_agnostic = agnostic;
        let c = with_fmt(reserve(&g, 1, "nu5", "digS", 8, &[3, 4, 5], None), Format::Snap);
        g.submit(&c);
        let abort = Cmd::Abort { rev: 2, root: g.root, nonce: "nu5".into() };
        g.submit(&abort);
        let c = with_fmt(reserve(&g, 3, "nu6", "digD", 8, &[6, 7], None), Format::Diff);
        let s = g.submit(&c).0;
        g.invariants();
        let mut charged = g.o_source.clone();
        charged.extend(g.charged());
        res.push((s, charged));
    }
    obs.push(Val::L(vec![st(res[0].0), ints(res[0].1.iter().copied()), st(res[1].0)]));

    let mut cases = Vec::new();
    for (variant, crash) in [
        (Variant::Correct, "before"),
        (Variant::Correct, "after"),
        (Variant::NoGuard, "after"),
        (Variant::Split, "between"),
    ] {
        let dir = base.join(format!("participant-{}-{}", variant.text(), crash));
        let (ok, n) = participant_case(&dir, fmt, variant, crash);
        cases.push(Val::L(vec![Val::B(ok), Val::I(n as i64)]));
    }
    obs.push(Val::L(cases));

    let (reads, sid, n, ok) = return_case(&base.join("return-correct"), fmt, Variant::Correct);
    let mut vals = vec![Val::L(vec![Val::I(reads as i64), Val::S(sid), Val::I(n as i64), Val::B(ok)])];
    for variant in [Variant::Source, Variant::NoOrder] {
        let (_, sid, n, _) = return_case(&base.join(format!("return-{}", variant.text())), fmt, variant);
        vals.push(Val::L(vec![Val::S(sid), Val::I(n as i64)]));
    }
    obs.push(Val::L(vals));
    obs
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    match args.get(1).map(|s| s.as_str()) {
        Some("child") => child(&args[2..]),
        Some("pchild") => participant_child(&args[2..]),
        Some("rchild") => return_child(&args[2..]),
        Some("schedule") | Some("benchmark") => {
            let benchmark = args[1] == "benchmark";
            let base = std::env::temp_dir().join(format!("ledger-rs-{}", std::process::id()));
            for (name, policy, fmt) in [
                ("cum-diff", Policy::Cum, Format::Diff),
                ("per-diff", Policy::Per, Format::Diff),
                ("cum-snap", Policy::Cum, Format::Snap),
                ("per-snap", Policy::Per, Format::Snap),
            ] {
                let dir = base.join(name);
                let before = VERIFIED_ABORTS.load(Ordering::Relaxed);
                let started = std::time::Instant::now();
                let observations = schedule(&dir, policy, fmt);
                let elapsed = started.elapsed().as_nanos();
                if benchmark {
                    let (files, bytes) = disk_usage(&dir);
                    println!("{},{},{},{},{},{}", name, elapsed,
                        VERIFIED_ABORTS.load(Ordering::Relaxed) - before, files, bytes, observations.len());
                } else {
                for (k, v) in observations.iter().enumerate() {
                    println!("{}|{:02}|{}", name, k, v.canon());
                }
                }
            }
            let _ = std::fs::remove_dir_all(&base);
        }
        _ => {
            eprintln!("usage: ledger-rs schedule | benchmark");
            std::process::exit(2);
        }
    }
}
