
use crate::group;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Variant {
    Correct,
    NoGuard,
    Split,
    Source,
    NoOrder,
}

impl Variant {
    pub fn text(&self) -> &'static str {
        match self {
            Variant::Correct => "correct",
            Variant::NoGuard => "noguard",
            Variant::Split => "split",
            Variant::Source => "source",
            Variant::NoOrder => "noorder",
        }
    }
    pub fn parse(s: &str) -> Variant {
        match s {
            "correct" => Variant::Correct,
            "noguard" => Variant::NoGuard,
            "split" => Variant::Split,
            "source" => Variant::Source,
            "noorder" => Variant::NoOrder,
            other => panic!("unknown variant {}", other),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Staged {
    pub nonce: String,
    pub src: String,
    pub tgt: String,
    pub epoch: u64,
    pub diff: bool,
    pub v: u64,
    pub rho: u64,
}

pub struct State {
    pub sid: String,
    pub epoch: u64,
    pub v: u64,
    pub rho: u64,
    pub n: u64,
    pub installed: Vec<String>,
}

pub struct Participant {
    dir: PathBuf,
    pub variant: Variant,
}

fn replace(path: &Path, content: &str) {
    let tmp = path.with_extension("tmp");
    {
        let mut f = File::create(&tmp).expect("create tmp");
        f.write_all(content.as_bytes()).expect("write tmp");
        f.sync_all().expect("fsync tmp");
    }
    fs::rename(&tmp, path).expect("rename");
    File::open(path.parent().unwrap()).unwrap().sync_all().unwrap();
}

fn crash_if(point: Option<&str>, here: &str) {
    if point == Some(here) {
        std::process::abort();
    }
}

impl Participant {
    pub fn create(dir: &Path, variant: Variant, sid: &str, epoch: u64, v: u64, rho: u64) -> Participant {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir).expect("create dir");
        let p = Participant { dir: dir.to_path_buf(), variant };
        if variant == Variant::Split {
            replace(&p.dir.join("pshare"), &format!("{} {} 0", v, rho));
            replace(&p.dir.join("pid"), &format!("{} {}", sid, epoch));
        } else {
            replace(&p.dir.join("pstate"), &format!("{} {} {} {} 0", sid, epoch, v, rho));
        }
        replace(&p.dir.join("pstaged"), "");
        replace(&p.dir.join("pcommitments"), "");
        replace(&p.dir.join("pbindings"), "");
        replace(&p.dir.join("paborted"), "");
        p
    }

    pub fn open(dir: &Path, variant: Variant) -> Participant {
        Participant { dir: dir.to_path_buf(), variant }
    }

    pub fn load(&self) -> State {
        if self.variant == Variant::Split {
            let id = fs::read_to_string(self.dir.join("pid")).unwrap();
            let id: Vec<&str> = id.split_whitespace().collect();
            let s = fs::read_to_string(self.dir.join("pshare")).unwrap();
            let f: Vec<u64> = s.split_whitespace().map(|x| x.parse().unwrap()).collect();
            State { sid: id[0].to_string(), epoch: id[1].parse().unwrap(), v: f[0], rho: f[1], n: f[2], installed: vec![] }
        } else {
            let s = fs::read_to_string(self.dir.join("pstate")).unwrap();
            let f: Vec<&str> = s.split_whitespace().collect();
            State {
                sid: f[0].to_string(),
                epoch: f[1].parse().unwrap(),
                v: f[2].parse().unwrap(),
                rho: f[3].parse().unwrap(),
                n: f[4].parse().unwrap(),
                installed: f.get(5).filter(|&&s| s != "-").map_or(vec![], |s| s.split(',').map(str::to_owned).collect()),
            }
        }
    }

    fn staged(&self) -> Vec<Staged> {
        fs::read_to_string(self.dir.join("pstaged"))
            .unwrap()
            .lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| {
                let f: Vec<&str> = l.split_whitespace().collect();
                Staged {
                    nonce: f[0].into(),
                    src: f[1].into(),
                    tgt: f[2].into(),
                    epoch: f[3].parse().unwrap(),
                    diff: f[4] == "diff",
                    v: f[5].parse().unwrap(),
                    rho: f[6].parse().unwrap(),
                }
            })
            .collect()
    }

    fn write_staged(&self, all: &[Staged]) {
        let text: Vec<String> = all
            .iter()
            .map(|s| {
                format!(
                    "{} {} {} {} {} {} {}",
                    s.nonce,
                    s.src,
                    s.tgt,
                    s.epoch,
                    if s.diff { "diff" } else { "snap" },
                    s.v,
                    s.rho
                )
            })
            .collect();
        replace(&self.dir.join("pstaged"), &text.join("\n"));
    }

    pub fn trust_state(&self, tgt: &str, epoch: u64, commitment: u64) -> bool {
        if tgt.is_empty() || tgt.chars().any(char::is_whitespace)
            || commitment == 0 || commitment >= group::P
            || group::powmod(commitment, group::Q, group::P) != 1 {
            return false;
        }
        if let Some(old) = self.commitment(tgt) {
            return old == (epoch, commitment);
        }
        let mut data = fs::read_to_string(self.dir.join("pcommitments")).unwrap();
        data.push_str(&format!("{} {} {}\n", tgt, epoch, commitment));
        replace(&self.dir.join("pcommitments"), &data);
        true
    }

    fn commitment(&self, tgt: &str) -> Option<(u64, u64)> {
        fs::read_to_string(self.dir.join("pcommitments")).unwrap().lines().find_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f[0] == tgt { Some((f[1].parse().unwrap(), f[2].parse().unwrap())) } else { None }
        })
    }

    pub fn stage(&self, token: Staged) -> bool {
        if [&token.nonce, &token.src, &token.tgt].iter().any(|s| s.is_empty() || s.contains(',') || s.chars().any(char::is_whitespace)) {
            return false;
        }
        if self.is_aborted(&token.nonce) { return false; }
        let binding = format!("{} {} {} {} {}", token.nonce, token.src, token.tgt, token.epoch, token.diff);
        let mut bindings = fs::read_to_string(self.dir.join("pbindings")).unwrap();
        if let Some(old) = bindings.lines().find(|s| s.split_whitespace().next() == Some(token.nonce.as_str())) {
            if old != binding { return false; }
        }
        let expected = match self.commitment(&token.tgt) {
            Some((epoch, c)) if epoch == token.epoch => c,
            _ => return false,
        };
        if token.v >= group::Q || token.rho >= group::Q { return false; }
        let cur = self.load();
        if !token.diff && !group::verify_commitment(expected, token.v, token.rho) { return false; }
        if token.diff && cur.sid == token.src
            && !group::verify_commitment(expected, group::add(cur.v, token.v), group::add(cur.rho, token.rho)) {
            return false;
        }
        if !bindings.lines().any(|s| s == binding) {
            bindings.push_str(&format!("{}\n", binding));
            replace(&self.dir.join("pbindings"), &bindings);
        }
        let mut all: Vec<Staged> = self.staged().into_iter().filter(|s| s.nonce != token.nonce).collect();
        all.push(token);
        self.write_staged(&all);
        true
    }

    fn is_aborted(&self, nonce: &str) -> bool {
        fs::read_to_string(self.dir.join("paborted")).unwrap().lines().any(|s| s == nonce)
    }

    pub fn on_abort(&self, nonce: &str) -> &'static str {
        if self.load().installed.iter().any(|n| n == nonce) { return "ALREADY_COMMITTED"; }
        if !self.is_aborted(nonce) {
            let mut text = fs::read_to_string(self.dir.join("paborted")).unwrap();
            text.push_str(&format!("{}\n", nonce));
            replace(&self.dir.join("paborted"), &text);
        }
        self.write_staged(&self.staged().into_iter().filter(|s| s.nonce != nonce).collect::<Vec<_>>());
        "ABORTED"
    }

    fn applicable(&self, cur: &State, tok: &Staged) -> bool {
        match self.variant {
            Variant::NoGuard => true,
            Variant::Source => cur.sid == tok.src,
            Variant::NoOrder => !tok.diff || cur.sid == tok.src,
            Variant::Correct | Variant::Split => tok.epoch > cur.epoch && (!tok.diff || cur.sid == tok.src),
        }
    }

    fn install(&self, tok: &Staged, v: u64, rho: u64, n: u64, crash: Option<&str>) {
        if self.variant == Variant::Split {
            replace(&self.dir.join("pshare"), &format!("{} {} {}", v, rho, n));
            crash_if(crash, "between");
            replace(&self.dir.join("pid"), &format!("{} {}", tok.tgt, tok.epoch));
        } else {
            let mut history = self.load().installed;
            if !history.contains(&tok.nonce) { history.push(tok.nonce.clone()); }
            replace(&self.dir.join("pstate"), &format!("{} {} {} {} {} {}", tok.tgt, tok.epoch, v, rho, n, history.join(",")));
        }
    }

    pub fn on_commit(&self, nonce: &str, crash: Option<&str>) -> &'static str {
        if self.is_aborted(nonce) { return "ABORTED"; }
        let all = self.staged();
        let tok = match all.iter().find(|s| s.nonce == nonce) {
            Some(t) => t.clone(),
            None => return "NOTHING_STAGED",
        };
        let cur = self.load();
        let applied = self.applicable(&cur, &tok);
        if applied {
            let (nv, nr) =
                if tok.diff { (group::add(cur.v, tok.v), group::add(cur.rho, tok.rho)) } else { (tok.v, tok.rho) };
            if !matches!(self.variant, Variant::NoGuard | Variant::Split) {
                match self.commitment(&tok.tgt) {
                    Some((epoch, c)) if epoch == tok.epoch && group::verify_commitment(c, nv, nr) => {},
                    _ => return "INVALID_TOKEN",
                }
            }
            crash_if(crash, "before");
            self.install(&tok, nv, nr, cur.n + 1, crash);
            crash_if(crash, "after");
        }
        let now = self.load();
        let rest: Vec<Staged> = all
            .into_iter()
            .filter(|s| !((s.nonce == tok.nonce && applied) || s.epoch <= now.epoch))
            .collect();
        self.write_staged(&rest);
        if applied { "OK" } else { "KEPT" }
    }
}
