
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Policy {
    Cum,
    Per,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Diff,
    Snap,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Status {
    Ok,
    Idempotent,
    Outdated,
    Closed,
    NonceReuse,
    Busy,
    TargetRefused,
    SourceRefused,
    NotServed,
    AckMissing,
    TooFewServed,
    RecordsMissing,
    PrecheckRefused,
    InvalidCommand,
}

impl Status {
    pub fn text(&self) -> &'static str {
        match self {
            Status::Ok => "OK",
            Status::Idempotent => "IDEMPOTENT",
            Status::Outdated => "OUTDATED",
            Status::Closed => "CLOSED",
            Status::NonceReuse => "NONCE_REUSE",
            Status::Busy => "BUSY",
            Status::TargetRefused => "TARGET_REFUSED",
            Status::SourceRefused => "SOURCE_REFUSED",
            Status::NotServed => "NOT_SERVED",
            Status::AckMissing => "ACK_MISSING",
            Status::TooFewServed => "TOO_FEW_SERVED",
            Status::RecordsMissing => "RECORDS_MISSING",
            Status::PrecheckRefused => "PRECHECK_REFUSED",
            Status::InvalidCommand => "INVALID_COMMAND",
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Cmd {
    Reserve {
        rev: u64,
        root: u64,
        nonce: String,
        digest: String,
        t_a: u32,
        o_add: Vec<u32>,
        serve: Option<Vec<u32>>,
        fmt: Option<Format>,
    },
    Defer { rev: u64, root: u64, nonce: String, i: u32 },
    Abort { rev: u64, root: u64, nonce: String },
    Commit { rev: u64, root: u64, nonce: String },
}

fn csv(v: &[u32]) -> String {
    if v.is_empty() {
        "-".to_string()
    } else {
        v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",")
    }
}

fn fmt_text(f: &Option<Format>) -> &'static str {
    match f {
        Some(Format::Diff) => "diff",
        Some(Format::Snap) => "snap",
        None => "*",
    }
}

fn parse_fmt(s: Option<&&str>) -> Option<Format> {
    match s {
        Some(&"diff") => Some(Format::Diff),
        Some(&"snap") => Some(Format::Snap),
        _ => None,
    }
}

fn parse_csv(s: &str) -> Vec<u32> {
    if s == "-" {
        vec![]
    } else {
        s.split(',').map(|x| x.parse().expect("number")).collect()
    }
}

impl Cmd {
    pub fn encode(&self) -> String {
        match self {
            Cmd::Reserve { rev, root, nonce, digest, t_a, o_add, serve, fmt } => format!(
                "reserve {} {} {} {} {} {} {} {}",
                rev,
                root,
                nonce,
                digest,
                t_a,
                csv(o_add),
                match serve {
                    Some(s) => csv(s),
                    None => "*".to_string(),
                },
                fmt_text(fmt)
            ),
            Cmd::Defer { rev, root, nonce, i } => format!("defer {} {} {} {}", rev, root, nonce, i),
            Cmd::Abort { rev, root, nonce } => format!("abort {} {} {}", rev, root, nonce),
            Cmd::Commit { rev, root, nonce } => format!("commit {} {} {}", rev, root, nonce),
        }
    }

    pub fn decode(line: &str) -> Cmd {
        let f: Vec<&str> = line.split_whitespace().collect();
        let rev: u64 = f[1].parse().unwrap();
        let root: u64 = f[2].parse().unwrap();
        let nonce = f[3].to_string();
        match f[0] {
            "reserve" => Cmd::Reserve {
                rev,
                root,
                nonce,
                digest: f[4].to_string(),
                t_a: f[5].parse().unwrap(),
                o_add: parse_csv(f[6]),
                serve: if f[7] == "*" { None } else { Some(parse_csv(f[7])) },
                fmt: parse_fmt(f.get(8)),
            },
            "defer" => Cmd::Defer { rev, root, nonce, i: f[4].parse().unwrap() },
            "abort" => Cmd::Abort { rev, root, nonce },
            "commit" => Cmd::Commit { rev, root, nonce },
            other => panic!("unknown command {}", other),
        }
    }

    fn rev(&self) -> u64 {
        match self {
            Cmd::Reserve { rev, .. } | Cmd::Defer { rev, .. } | Cmd::Abort { rev, .. } | Cmd::Commit { rev, .. } => *rev,
        }
    }
    fn root(&self) -> u64 {
        match self {
            Cmd::Reserve { root, .. } | Cmd::Defer { root, .. } | Cmd::Abort { root, .. } | Cmd::Commit { root, .. } => *root,
        }
    }
    fn nonce(&self) -> &str {
        match self {
            Cmd::Reserve { nonce, .. } | Cmd::Defer { nonce, .. } | Cmd::Abort { nonce, .. } | Cmd::Commit { nonce, .. } => nonce,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Cert {
    pub kind: String,
    pub rev: u64,
    pub root_old: u64,
    pub nonce: String,
    pub digest: String,
    pub fmt: Option<Format>,
    pub o: Vec<u32>,
    pub i: Option<u32>,
    pub root_new: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AttStatus {
    Active,
    Aborted,
    Committed,
}

impl AttStatus {
    pub fn text(&self) -> &'static str {
        match self {
            AttStatus::Active => "ACTIVE",
            AttStatus::Aborted => "ABORTED",
            AttStatus::Committed => "COMMITTED",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Attempt {
    pub digest: String,
    pub fmt: Format,
    pub t: u32,
    pub o: BTreeSet<u32>,
    pub status: AttStatus,
    pub serve: Option<BTreeSet<u32>>,
    pub acked: BTreeSet<u32>,
    pub deferred: BTreeSet<u32>,
}

fn fnv(s: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

pub struct Ledger {
    dir: PathBuf,
    pub t: u32,
    pub delta: u32,
    pub o_source: BTreeSet<u32>,
    pub policy: Policy,
    pub fmt: Format,
    pub n_d: u32,
    pub f_d: u32,
    pub fmt_agnostic: bool,
    pub rev: u64,
    pub root: u64,
    pub att: BTreeMap<String, Attempt>,
    applied: BTreeMap<u64, (Cmd, Cert)>,
    pub candidates: u32,
    pub released_world: BTreeSet<(String, u32)>,
    pub direct_world: BTreeSet<(String, u32)>,
    pub records: BTreeSet<(String, u32, u32)>,
}

fn sync_append(path: &Path, line: &str) {
    let mut f = OpenOptions::new().create(true).append(true).open(path).expect("open for append");
    writeln!(f, "{}", line).expect("write");
    f.sync_all().expect("fsync");
}

fn recover_tail(path: &Path) -> String {
    let data = fs::read(path).expect("read log");
    let end = data.iter().rposition(|&b| b == b'\n').map_or(0, |i| i + 1);
    if end < data.len() {
        let f = OpenOptions::new().write(true).open(path).expect("open log for recovery");
        f.set_len(end as u64).expect("truncate incomplete log tail");
        f.sync_all().expect("sync recovered log");
    }
    String::from_utf8(data[..end].to_vec()).expect("invalid complete log record")
}

impl Ledger {
    pub fn create(dir: &Path, t: u32, delta: u32, o_source: &[u32], policy: Policy, fmt: Format) -> Ledger {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir).expect("create dir");
        let params = format!(
            "{} {} {} {} {} 4 1",
            t,
            delta,
            csv(o_source),
            if policy == Policy::Cum { "cum" } else { "per" },
            if fmt == Format::Diff { "diff" } else { "snap" }
        );
        sync_append(&dir.join("params"), &params);
        File::create(dir.join("log")).unwrap().sync_all().unwrap();
        File::create(dir.join("world")).unwrap().sync_all().unwrap();
        File::open(dir).unwrap().sync_all().unwrap();
        Ledger::open(dir)
    }

    pub fn open(dir: &Path) -> Ledger {
        let p = fs::read_to_string(dir.join("params")).expect("params");
        let f: Vec<&str> = p.split_whitespace().collect();
        let mut l = Ledger {
            dir: dir.to_path_buf(),
            t: f[0].parse().unwrap(),
            delta: f[1].parse().unwrap(),
            o_source: parse_csv(f[2]).into_iter().collect(),
            policy: if f[3] == "cum" { Policy::Cum } else { Policy::Per },
            fmt: if f[4] == "diff" { Format::Diff } else { Format::Snap },
            n_d: f.get(5).map_or(4, |x| x.parse().unwrap()),
            f_d: f.get(6).map_or(1, |x| x.parse().unwrap()),
            fmt_agnostic: false,
            rev: 0,
            root: fnv("genesis"),
            att: BTreeMap::new(),
            applied: BTreeMap::new(),
            candidates: 0,
            released_world: BTreeSet::new(),
            direct_world: BTreeSet::new(),
            records: BTreeSet::new(),
        };
        for line in recover_tail(&dir.join("log")).lines() {
            if !line.trim().is_empty() {
                l.apply(&Cmd::decode(&line));
            }
        }
        for line in recover_tail(&dir.join("world")).lines() {
            let w: Vec<&str> = line.split_whitespace().collect();
            if w.len() == 4 && w[0] == "pub" {
                let i: u32 = w[2].parse().unwrap();
                l.released_world.insert((w[1].to_string(), i));
                l.records.insert((w[1].to_string(), i, w[3].parse().unwrap()));
            } else if w.len() == 3 && w[0] == "dir" {
                l.direct_world.insert((w[1].to_string(), w[2].parse().unwrap()));
            } else if !line.trim().is_empty() {
                panic!("invalid complete world record");
            }
        }
        l
    }

    pub fn charged(&self) -> BTreeSet<u32> {
        let mut s = BTreeSet::new();
        for a in self.att.values() {
            let keep = (a.fmt == Format::Diff || self.fmt_agnostic)
                && match self.policy {
                    Policy::Cum => true,
                    Policy::Per => a.status != AttStatus::Aborted,
                };
            if keep {
                s.extend(a.o.iter().copied());
            }
        }
        s
    }

    pub fn dealers_of(&self, nonce: &str, i: u32) -> usize {
        self.records.iter().filter(|(n, r, _)| n == nonce && *r == i).count()
    }

    fn active(&self) -> bool {
        self.att.values().any(|a| a.status == AttStatus::Active)
    }

    fn apply(&mut self, cmd: &Cmd) -> Cert {
        let mut cert = Cert {
            kind: String::new(),
            rev: cmd.rev(),
            root_old: cmd.root(),
            nonce: cmd.nonce().to_string(),
            digest: String::new(),
            fmt: None,
            o: vec![],
            i: None,
            root_new: 0,
        };
        let default_fmt = self.fmt;
        match cmd {
            Cmd::Reserve { nonce, digest, t_a, o_add, serve, fmt, .. } => {
                let a = self.att.entry(nonce.clone()).or_insert_with(|| Attempt {
                    digest: digest.clone(),
                    fmt: fmt.unwrap_or(default_fmt),
                    t: *t_a,
                    o: BTreeSet::new(),
                    status: AttStatus::Active,
                    serve: serve.as_ref().map(|s| s.iter().copied().collect()),
                    acked: BTreeSet::new(),
                    deferred: BTreeSet::new(),
                });
                a.o.extend(o_add.iter().copied());
                cert.kind = "reserve".into();
                cert.digest = digest.clone();
                cert.fmt = Some(a.fmt);
                cert.o = a.o.iter().copied().collect();
            }
            Cmd::Defer { nonce, i, .. } => {
                let a = self.att.get_mut(nonce).unwrap();
                if let Some(s) = a.serve.as_mut() {
                    s.remove(i);
                }
                a.deferred.insert(*i);
                cert.kind = "defer".into();
                cert.i = Some(*i);
            }
            Cmd::Abort { nonce, .. } => {
                self.att.get_mut(nonce).unwrap().status = AttStatus::Aborted;
                cert.kind = "abort".into();
            }
            Cmd::Commit { nonce, .. } => {
                self.att.get_mut(nonce).unwrap().status = AttStatus::Committed;
                cert.kind = "commit".into();
            }
        }
        self.rev = cmd.rev();
        let charged: Vec<u32> = self.charged().into_iter().collect();
        self.root = fnv(&format!(
            "{:?}|{:?}|{:?}",
            (&cert.kind, cert.rev, cert.root_old, &cert.nonce, &cert.digest, cert.fmt, &cert.o, cert.i),
            charged,
            cmd
        ));
        cert.root_new = self.root;
        self.applied.insert(cmd.rev(), (cmd.clone(), cert.clone()));
        cert
    }

    pub fn check(&self, cmd: &Cmd) -> (Status, Option<Cert>) {
        let rev = cmd.rev();
        if let Some((c, cert)) = self.applied.get(&rev) {
            return if c == cmd { (Status::Idempotent, Some(cert.clone())) } else { (Status::Outdated, None) };
        }
        if rev != self.rev + 1 || cmd.root() != self.root {
            return (Status::Outdated, None);
        }
        if self.att.values().any(|a| a.status == AttStatus::Committed) {
            return (Status::Closed, None);
        }
        let a = self.att.get(cmd.nonce());
        match cmd {
            Cmd::Reserve { digest, t_a, o_add, fmt, serve, .. } => {
                if *t_a == 0 || o_add.contains(&0) || serve.as_ref().map_or(false, |s| s.contains(&0)) {
                    return (Status::InvalidCommand, None);
                }
                if let Some(a) = a {
                    if &a.digest != digest || *t_a != a.t || fmt.map_or(false, |f| f != a.fmt) {
                        return (Status::NonceReuse, None);
                    }
                    if let Some(s) = serve {
                        if a.serve.as_ref() != Some(&s.iter().copied().collect()) {
                            return (Status::NonceReuse, None);
                        }
                    }
                    if a.status != AttStatus::Active {
                        return (Status::Closed, None);
                    }
                } else if self.active() {
                    return (Status::Busy, None);
                }
                let mut o_new: BTreeSet<u32> = a.map(|a| a.o.clone()).unwrap_or_default();
                o_new.extend(o_add.iter().copied());
                if !(self.delta as usize + o_new.len() < *t_a as usize) {
                    return (Status::TargetRefused, None);
                }
                let fmt_a = a.map(|a| a.fmt).unwrap_or(fmt.unwrap_or(self.fmt));
                if fmt_a == Format::Diff {
                    let mut src: BTreeSet<u32> = self.o_source.clone();
                    if self.policy == Policy::Cum {
                        src.extend(self.charged());
                    }
                    src.extend(o_new.iter().copied());
                    if !(self.delta as usize + src.len() < self.t as usize) {
                        return (Status::SourceRefused, None);
                    }
                }
            }
            _ => {
                let a = match a {
                    Some(a) if a.status == AttStatus::Active => a,
                    _ => return (Status::Closed, None),
                };
                match cmd {
                    Cmd::Defer { i, .. } => {
                        if !a.serve.as_ref().map_or(false, |s| s.contains(i)) {
                            return (Status::NotServed, None);
                        }
                    }
                    Cmd::Commit { .. } => {
                        if a.serve.is_none() {
                            return (Status::TooFewServed, None);
                        }
                        if let Some(s) = &a.serve {
                            if !s.difference(&a.o).all(|i| a.acked.contains(i)) {
                                return (Status::AckMissing, None);
                            }
                            if s.union(&a.o).count() < a.t as usize {
                                return (Status::TooFewServed, None);
                            }
                            let quorum = (self.n_d - self.f_d) as usize;
                            if a.o.iter().any(|&i| self.dealers_of(cmd.nonce(), i) < quorum) {
                                return (Status::RecordsMissing, None);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        (Status::Ok, None)
    }

    pub fn submit(&mut self, cmd: &Cmd) -> (Status, Option<Cert>) {
        let (st, cert) = self.check(cmd);
        if st != Status::Ok {
            return (st, cert);
        }
        sync_append(&self.dir.join("log"), &cmd.encode());
        let cert = self.apply(cmd);
        (Status::Ok, Some(cert))
    }

    pub fn submit_then_abort(&mut self, cmd: &Cmd) -> Status {
        let (st, _) = self.check(cmd);
        if st != Status::Ok {
            return st;
        }
        sync_append(&self.dir.join("log"), &cmd.encode());
        std::process::abort();
    }

    pub fn precheck(&mut self, t_a: u32, o_planned: &[u32], n_served: usize) -> Status {
        let o: BTreeSet<u32> = o_planned.iter().copied().collect();
        if self.delta as usize + o.len() < t_a as usize && n_served >= t_a as usize {
            self.candidates += 1;
            Status::Ok
        } else {
            Status::PrecheckRefused
        }
    }

    pub fn deliver(&mut self, nonce: &str, i: u32) -> bool {
        let ok = matches!(self.att.get(nonce),
            Some(a) if a.status == AttStatus::Active && a.serve.as_ref().map_or(false, |s| s.contains(&i)));
        if ok {
            sync_append(&self.dir.join("world"), &format!("dir {} {}", nonce, i));
            self.direct_world.insert((nonce.to_string(), i));
        }
        ok
    }

    pub fn ack(&mut self, nonce: &str, i: u32) -> bool {
        let delivered = self.direct_world.contains(&(nonce.to_string(), i));
        match self.att.get_mut(nonce) {
            Some(a) if a.status == AttStatus::Active && a.serve.as_ref().map_or(false, |s| s.contains(&i)) && delivered => {
                a.acked.insert(i);
                true
            }
            _ => false,
        }
    }

    pub fn release(&mut self, nonce: &str, i: u32, cert: &Option<Cert>, j: u32) -> bool {
        let cert = match cert {
            Some(c) => c,
            None => return false,
        };
        let confirmed = j < self.n_d && cert.kind == "reserve"
            && self.applied.get(&cert.rev).map_or(false, |(_, c)| c == cert)
            && cert.nonce == nonce
            && cert.o.contains(&i)
            && matches!(self.att.get(nonce), Some(a) if a.status == AttStatus::Active);
        if confirmed {
            sync_append(&self.dir.join("world"), &format!("pub {} {} {}", nonce, i, j));
            self.released_world.insert((nonce.to_string(), i));
            self.records.insert((nonce.to_string(), i, j));
        }
        confirmed
    }

    pub fn invariants(&self) {
        for (n, i) in &self.released_world {
            assert!(self.att.get(n).map_or(false, |a| a.o.contains(i)), "public record for an unreserved recipient");
        }
        for (n, i) in &self.direct_world {
            assert!(
                self.att.get(n).map_or(false, |a| a.serve.as_ref().map_or(false, |s| s.contains(i)) || a.deferred.contains(i)),
                "private token outside the registered set"
            );
        }
        let mut src = self.o_source.clone();
        if self.policy == Policy::Cum {
            for a in self.att.values().filter(|a| a.fmt == Format::Diff) {
                src.extend(a.o.iter().copied());
            }
        } else {
            src.extend(self.charged());
        }
        assert!((self.delta as usize) + src.len() < self.t as usize, "source bound");
        for a in self.att.values() {
            assert!((self.delta as usize) + a.o.len() < a.t as usize, "candidate bound");
        }
        assert!(self.att.values().filter(|a| a.status == AttStatus::Active).count() <= 1, "more than one active attempt");
    }
}
