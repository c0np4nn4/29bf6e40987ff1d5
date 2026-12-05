use crate::{
    crypto::*,
    record::{self, ArchivedRecord, Record},
    rpc::LedgerEndpoint,
    state::{self, Contribution, PublicState},
};
use anyhow::{bail, ensure, Context, Result};
use ark_ff::Zero;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    path::{Path, PathBuf},
};
use zeroize::Zeroize;

const ZERO: &str = "0000000000000000000000000000000000000000000000000000000000000000";
#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Params {
    pub n: usize,
    pub k: usize,
    pub f: usize,
    pub ledger: LedgerEndpoint,
    pub board: LedgerEndpoint,
    pub owner: String,
}
#[derive(Serialize, Deserialize, Default)]
struct Run {
    source: String,
    t: usize,
    key: String,
    owner: Vec<String>,
    received: BTreeMap<u64, Vec<String>>,
    outgoing: Option<Contribution>,
}
impl Drop for Run {
    fn drop(&mut self) {
        self.key.zeroize();
        self.owner.zeroize();
        for v in self.received.values_mut() {
            v.zeroize();
        }
    }
}
#[derive(Serialize, Deserialize, Default)]
struct Partial {
    seen: BTreeSet<u64>,
    pairs: BTreeMap<u64, (String, String, String)>,
    reads: usize,
    rejected: usize,
    localized: bool,
}
#[derive(Serialize, Deserialize)]
pub struct Actor {
    pub role: String,
    pub id: u64,
    enc: String,
    signing: String,
    generation: u64,
    params: Option<Params>,
    current: String,
    epoch: u64,
    share: Vec<String>,
    rows: BTreeMap<String, Vec<Vec<String>>>,
    staged: BTreeMap<String, Vec<String>>,
    aborted: BTreeSet<String>,
    active_runs: BTreeSet<String>,
    owner_hash: String,
    #[serde(skip)]
    runs: BTreeMap<String, Run>,
    #[serde(skip)]
    states: BTreeMap<String, PublicState>,
    #[serde(skip)]
    partial: BTreeMap<String, Partial>,
    #[serde(skip)]
    directory: PathBuf,
    #[serde(skip)]
    private_fault: bool,
}
fn s<'a>(v: &'a Value, k: &str) -> Result<&'a str> {
    v[k].as_str().with_context(|| format!("missing {k}"))
}
fn u(v: &Value, k: &str) -> Result<u64> {
    v[k].as_u64().with_context(|| format!("missing {k}"))
}
fn digest(domain: &str, parts: &[Vec<u8>]) -> [u8; 32] {
    let mut b = tag(domain).to_vec();
    for p in parts {
        b.extend(p);
    }
    hash(&b)
}
fn pair(v: &[String]) -> Result<(Scalar, Scalar)> {
    ensure!(v.len() == 2, "pair length");
    Ok((scalar(&v[0])?, scalar(&v[1])?))
}
fn combine(p: &BTreeMap<u64, (String, String, String)>, k: usize) -> Result<(Scalar, Scalar)> {
    ensure!(p.len() >= k, "insufficient partials");
    let ids: Vec<_> = p.keys().take(k).map(|i| Scalar::from(*i)).collect();
    let w = weights(&ids)?;
    let mut out = (Scalar::zero(), Scalar::zero());
    for ((_, (a, b, _)), w) in p.iter().take(k).zip(w) {
        out.0 += scalar(a)? * w;
        out.1 += scalar(b)? * w;
    }
    Ok(out)
}
fn abi_u64(b: &[u8]) -> Result<u64> {
    ensure!(
        b.len() == 32 && b[..24].iter().all(|v| *v == 0),
        "ABI uint overflow"
    );
    Ok(u64::from_be_bytes(b[24..].try_into().unwrap()))
}
fn delivery_digest(
    nonce: &str,
    recipient: u64,
    dealer: u64,
    mode: &str,
    pk: Point,
) -> Result<[u8; 32]> {
    ensure!(
        mode == "issue" || mode == "private",
        "private delivery mode"
    );
    Ok(digest(
        "VESS_PRIVATE_DELIVERY_V1",
        &[
            bytes32(nonce)?.to_vec(),
            word(recipient).to_vec(),
            word(dealer).to_vec(),
            word(if mode == "issue" { 0 } else { 1 }).to_vec(),
            point_bytes(pk).to_vec(),
        ],
    ))
}
impl Actor {
    pub fn open(directory: &Path, role: &str, id: u64) -> Result<Self> {
        fs::create_dir_all(directory)?;
        fs::create_dir_all(directory.join("public"))?;
        let path = directory.join("private.json");
        let mut a = if path.exists() {
            let mut a: Self = serde_json::from_slice(&fs::read(path)?)?;
            ensure!(a.role == role && a.id == id, "actor identity changed");
            a.aborted.extend(a.active_runs.iter().cloned());
            a.active_runs.clear();
            a
        } else {
            Self {
                role: role.into(),
                id,
                enc: sf(random_scalar()),
                signing: sf(random_scalar()),
                generation: 0,
                params: None,
                current: ZERO.into(),
                epoch: 0,
                share: vec![],
                rows: BTreeMap::new(),
                staged: BTreeMap::new(),
                aborted: BTreeSet::new(),
                active_runs: BTreeSet::new(),
                owner_hash: String::new(),
                runs: BTreeMap::new(),
                states: BTreeMap::new(),
                partial: BTreeMap::new(),
                directory: directory.into(),
                private_fault: false,
            }
        };
        a.directory = directory.into();
        a.persist()?;
        Ok(a)
    }
    fn persist(&self) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = self.directory.join("private.next");
        let mut file = fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(&serde_json::to_vec(self)?)?;
        file.sync_all()?;
        fs::rename(path, self.directory.join("private.json"))?;
        fs::File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
    fn p(&self) -> Result<&Params> {
        self.params.as_ref().context("not configured")
    }
    fn public(&mut self, nonce: &str) -> Result<PublicState> {
        if !self.states.contains_key(nonce) {
            let st: PublicState = serde_json::from_slice(&fs::read(
                self.directory.join("public").join(format!("{nonce}.json")),
            )?)?;
            st.validate_anchored()?;
            self.states.insert(nonce.into(), st);
        }
        Ok(self.states[nonce].clone())
    }
    fn store_public(&mut self, st: PublicState) -> Result<()> {
        st.validate_anchored()?;
        let path = self
            .directory
            .join("public")
            .join(format!("{}.json", st.nonce));
        fs::write(path, serde_json::to_vec(&st)?)?;
        self.states.insert(st.nonce.clone(), st);
        Ok(())
    }
    fn key(&self, dealer: u64, generation: u64) -> Result<Point> {
        let v = self.p()?.ledger.call(
            "recordKey(uint256,uint256)",
            vec![word(dealer), word(generation)],
        )?;
        point(&hex::encode(v), true)
    }
    fn authenticated_state(&mut self, v: &Value) -> Result<PublicState> {
        let st: PublicState = serde_json::from_value(v.clone())?;
        ensure!(
            self.p()?
                .ledger
                .call("stateDigest(bytes32)", vec![bytes32(&st.nonce)?])?
                == bytes32(&st.digest)?,
            "uncertified state"
        );
        if st.source != ZERO {
            let source = if st.format == 0 {
                Some(self.public(&st.source)?)
            } else {
                None
            };
            for j in 1..=st.n {
                ensure!(
                    hex::encode(record::row_hash(&st.token_row(j as u64, source.as_ref())?))
                        == st.token_hashes[j - 1],
                    "token row mismatch"
                );
            }
        }
        self.store_public(st.clone())?;
        Ok(st)
    }
    fn token_expected(&mut self, st: &PublicState, dealer: u64) -> Result<Point> {
        let source = if st.source != ZERO {
            Some(self.public(&st.source)?)
        } else {
            None
        };
        Ok(point_eval(
            &st.token_row(dealer, source.as_ref())?,
            Scalar::from(self.id),
        ))
    }
    fn token_c0(&mut self, st: &PublicState) -> Result<Point> {
        let mut target = st.c0_point(self.id)?;
        if st.format == 0 && st.source != ZERO {
            target -= self.public(&st.source)?.c0_point(self.id)?;
        }
        Ok(target)
    }
    fn token_values(
        &mut self,
        nonce: &str,
        recipient: u64,
        pk: Point,
        mode: &str,
        fault: &str,
    ) -> Result<(PublicState, Vec<Point>, Scalar, Scalar, Point)> {
        ensure!(self.role == "dealer", "dealer operation");
        let st = self.public(nonce)?;
        let method = match mode {
            "issue" => "canIssue(bytes32,uint256)",
            "release" => "canRelease(bytes32,uint256)",
            _ => "canDeliver(bytes32,uint256)",
        };
        ensure!(
            self.p()?
                .ledger
                .truth(method, vec![bytes32(nonce)?, word(recipient)])?,
            "ledger release denied"
        );
        let registry = self.p()?.ledger.call(
            if mode == "issue" {
                "pending(uint256)"
            } else {
                "identities(uint256)"
            },
            vec![word(recipient)],
        )?;
        ensure!(
            registry.len() >= 96 && registry[31] == 1 && registry[32..96] == point_bytes(pk),
            "recipient encryption key differs from registry"
        );
        let own = self.rows.get(nonce).context("candidate row unavailable")?;
        let mut values: Vec<_> = own.iter().map(|x| pair(x)).collect::<Result<_>>()?;
        let source = if mode != "issue" && st.source != ZERO {
            Some(self.public(&st.source)?)
        } else {
            None
        };
        if mode != "issue" && st.format == 0 {
            let old = self
                .rows
                .get(&st.source)
                .context("source row erased or unavailable")?;
            values.resize(
                values.len().max(old.len()),
                (Scalar::zero(), Scalar::zero()),
            );
            for (l, x) in old.iter().enumerate() {
                let p = pair(x)?;
                values[l].0 -= p.0;
                values[l].1 -= p.1;
            }
        }
        let row = if mode == "issue" {
            state::decode_points(&st.rows[self.id as usize - 1])?
        } else {
            st.token_row(self.id, source.as_ref())?
        };
        let x = Scalar::from(recipient);
        let mut v = poly_eval(&values.iter().map(|p| p.0).collect::<Vec<_>>(), x);
        let r = poly_eval(&values.iter().map(|p| p.1).collect::<Vec<_>>(), x);
        let mut evaluation = point_eval(&row, x);
        if fault == "wrong_evaluation" {
            v += Scalar::from(1u64);
            evaluation += g();
        }
        if fault == "bad_opening" {
            v += Scalar::from(1u64);
        }
        Ok((st, row, v, r, evaluation))
    }
    fn make_record(
        &mut self,
        nonce: &str,
        recipient: u64,
        pk: Point,
        mode: &str,
        fault: &str,
    ) -> Result<Record> {
        let (st, row, v, r, evaluation) = self.token_values(nonce, recipient, pk, mode, fault)?;
        let mut record = Record {
            source: if mode == "issue" {
                nonce.into()
            } else {
                st.source.clone()
            },
            nonce: nonce.into(),
            format: if mode == "issue" { 1 } else { st.format },
            dealer: self.id,
            recipient,
            row_hash: hex::encode(record::row_hash(&row)),
            evaluation: pf(evaluation),
            generation: self.generation,
            header: Header {
                v: String::new(),
                vp: String::new(),
                pop: Proof {
                    a: String::new(),
                    b: String::new(),
                    s: String::new(),
                },
            },
            component: Component {
                recipient,
                pk: pf(pk),
                c: vec![],
            },
            signature: sign(scalar(&self.signing)?, [0; 32]),
        };
        let ct = encrypt(record.ad()?, &[(recipient, pk, vec![v, r])])?;
        record.header = ct.header;
        record.component = ct.components[0].clone();
        if fault == "bad_pop" {
            record.header.pop.s = sf(scalar(&record.header.pop.s)? + Scalar::from(1u64));
        }
        if fault == "bad_encoding" {
            record.component.c[0] = "ff".repeat(32);
        }
        if fault == "bad_header" {
            record.header.v = "ff".repeat(64);
        }
        record.signature = sign(scalar(&self.signing)?, record.digest()?);
        Ok(record)
    }
    pub fn command(&mut self, v: Value) -> Result<Value> {
        match s(&v, "op")? {
            "keys" => Ok(
                json!({"id":self.id,"role":self.role,"enc":pf(g()*scalar(&self.enc)?),"signer":pf(g()*scalar(&self.signing)?),"generation":self.generation}),
            ),
            "configure" => {
                ensure!(self.params.is_none(), "configuration immutable");
                let p: Params = serde_json::from_value(v["params"].clone())?;
                ensure!(
                    p.k > p.f && p.n >= 3 * p.f + 1 && p.n >= p.k + 2 * p.f,
                    "committee"
                );
                self.params = Some(p);
                self.persist()?;
                Ok(json!(true))
            }
            "register_state_blobs" => {
                let nonce = s(&v, "nonce")?;
                let blobs: Vec<crate::blob::BlobProof> =
                    serde_json::from_value(v["blobs"].clone())?;
                let count = abi_u64(
                    &self
                        .p()?
                        .ledger
                        .call("stateBlobCount(bytes32)", vec![bytes32(nonce)?])?,
                )?;
                ensure!(
                    count > 0 && blobs.len() == count as usize,
                    "state blob count"
                );
                let mut bytes = Vec::new();
                for (i, blob) in blobs.iter().enumerate() {
                    let expected = self.p()?.ledger.call(
                        "stateBlobHash(bytes32,uint256)",
                        vec![bytes32(nonce)?, word(i as u64)],
                    )?;
                    ensure!(
                        expected == bytes32(&blob.versioned_hash)?,
                        "state blob not published"
                    );
                    let data = crate::blob::body(blob)?;
                    let root = crate::merkle::Tree::new(&[hash(&data).to_vec()])?.root();
                    ensure!(root == bytes32(&blob.y)?, "state payload root");
                    bytes.extend(data);
                }
                let state = crate::encoding::decode(&bytes)?;
                ensure!(state["nonce"] == nonce, "state nonce");
                let st = self.authenticated_state(&state)?;
                Ok(
                    json!({"registered":st.nonce,"verified_state_blobs":count,"payload_bytes":bytes.len()}),
                )
            }
            "register_state" => {
                let st = self.authenticated_state(&v["state"])?;
                Ok(json!({"digest":st.digest}))
            }
            "start_run" => {
                ensure!(self.role == "dealer", "dealer operation");
                let nonce = s(&v, "nonce")?;
                let source = s(&v, "source")?;
                let t = u(&v, "t")? as usize;
                ensure!(
                    !self.aborted.contains(nonce)
                        && !self.active_runs.contains(nonce)
                        && !self.rows.contains_key(nonce),
                    "nonce reused/abandoned"
                );
                let r = self
                    .p()?
                    .board
                    .call("runs(bytes32)", vec![bytes32(nonce)?])?;
                ensure!(
                    r.len() >= 192
                        && r[..32] == bytes32(source)?
                        && abi_u64(&r[32..64])? == t as u64,
                    "run board binding"
                );
                let key = random_scalar();
                let pk = pf(g() * key);
                let d = digest(
                    "VESS_RUN_KEY_V1",
                    &[
                        bytes32(source)?.to_vec(),
                        bytes32(nonce)?.to_vec(),
                        word(t as u64).to_vec(),
                        word(self.id).to_vec(),
                        point_bytes(g() * key).to_vec(),
                        word(self.generation).to_vec(),
                    ],
                );
                self.runs.insert(
                    nonce.into(),
                    Run {
                        source: source.into(),
                        t,
                        key: sf(key),
                        owner: vec![],
                        received: BTreeMap::new(),
                        outgoing: None,
                    },
                );
                self.active_runs.insert(nonce.into());
                self.persist()?;
                Ok(json!({"pk":pk,"signature":sign(scalar(&self.signing)?,d)}))
            }
            "owner_setup" => {
                ensure!(
                    self.role == "owner" && self.owner_hash.is_empty(),
                    "owner setup once"
                );
                let nonce = s(&v, "nonce")?;
                let k = self.p()?.k;
                let mut a: Vec<_> = (0..k).map(|_| random_field()).collect();
                let mut b: Vec<_> = (0..k).map(|_| random_field()).collect();
                self.owner_hash = hex::encode(digest(
                    "VESS_SECRET_CHECK_V1",
                    &[field_bytes(a[0]).to_vec(), field_bytes(b[0]).to_vec()],
                ));
                let c: Vec<_> = a.iter().zip(&b).map(|(a, b)| commit(*a, *b)).collect();
                let ad = digest(
                    "VESS_OWNER_SETUP_V1",
                    &[
                        bytes32(nonce)?.to_vec(),
                        state::point_tree(&c)?.root().to_vec(),
                    ],
                );
                let mut messages = vec![];
                for x in v["keys"].as_array().context("keys")? {
                    let i = u(x, "id")?;
                    messages.push((
                        i,
                        point(s(x, "pk")?, true)?,
                        vec![
                            poly_eval(&a, Scalar::from(i)),
                            poly_eval(&b, Scalar::from(i)),
                        ],
                    ));
                }
                let ct = encrypt(ad, &messages)?;
                for x in &mut a {
                    *x = Scalar::zero();
                }
                for x in &mut b {
                    *x = Scalar::zero();
                }
                self.persist()?;
                Ok(
                    json!({"coefficients":c.iter().map(|p|pf(*p)).collect::<Vec<_>>(),"ciphertext":ct,"signature":sign(scalar(&self.signing)?,ad)}),
                )
            }
            "receive_owner" => {
                let nonce = s(&v, "nonce")?;
                let coefficients: Vec<String> =
                    serde_json::from_value(v["package"]["coefficients"].clone())?;
                let c = state::decode_points(&coefficients)?;
                let ad = digest(
                    "VESS_OWNER_SETUP_V1",
                    &[
                        bytes32(nonce)?.to_vec(),
                        state::point_tree(&c)?.root().to_vec(),
                    ],
                );
                let sig: Signature = serde_json::from_value(v["package"]["signature"].clone())?;
                ensure!(
                    verify_signature(point(&self.p()?.owner, true)?, ad, &sig)?,
                    "owner signature"
                );
                let ct: Ciphertext = serde_json::from_value(v["package"]["ciphertext"].clone())?;
                let run = self.runs.get_mut(nonce).context("run unavailable")?;
                ensure!(run.source == ZERO, "owner initial only");
                let component = ct
                    .components
                    .iter()
                    .find(|x| x.recipient == self.id)
                    .context("missing owner component")?;
                let plain = decrypt(ad, &ct.header, component, scalar(&run.key)?)?;
                ensure!(
                    plain.len() == 2
                        && commit(plain[0], plain[1]) == point_eval(&c, Scalar::from(self.id)),
                    "owner commitment"
                );
                run.owner = plain.iter().map(|p| sf(*p)).collect();
                Ok(json!(true))
            }
            "make_contribution" => {
                let nonce = s(&v, "nonce")?;
                let run = self.runs.get(nonce).context("run unavailable")?;
                let (source, t) = (run.source.clone(), run.t);
                let k = self.p()?.k;
                let n = self.p()?.n;
                let base = if source == ZERO {
                    (Scalar::zero(), Scalar::zero())
                } else {
                    pair(&self.rows.get(&source).context("source row")?[0])?
                };
                let mut a: Vec<Vec<Scalar>> = (0..t)
                    .map(|_| (0..k).map(|_| random_field()).collect())
                    .collect();
                let mut b = a.clone();
                for row in &mut b {
                    for x in row {
                        *x = random_field();
                    }
                }
                a[0][0] = base.0;
                b[0][0] = base.1;
                if v["fault"] == "bad_constant" {
                    a[0][0] += Scalar::from(1u64);
                }
                let coefficients: Vec<Vec<String>> = a
                    .iter()
                    .zip(&b)
                    .map(|(a, b)| a.iter().zip(b).map(|(a, b)| pf(commit(*a, *b))).collect())
                    .collect();
                let flat: Vec<Point> = coefficients
                    .iter()
                    .flatten()
                    .map(|s| point(s, false))
                    .collect::<Result<_>>()?;
                let tree = state::point_tree(&flat)?;
                let ad = state::run_ad(&source, nonce, self.id, t)?;
                let mut messages = vec![];
                for i in 1..=n {
                    let pk = self.p()?.board.call(
                        "runKey(bytes32,uint256)",
                        vec![bytes32(nonce)?, word(i as u64)],
                    )?;
                    let pk = point(&hex::encode(pk), false)?;
                    if pk.is_zero() {
                        continue;
                    }
                    let mut m = Vec::new();
                    for l in 0..t {
                        m.push(poly_eval(&a[l], Scalar::from(i as u64)));
                        m.push(poly_eval(&b[l], Scalar::from(i as u64)));
                    }
                    if v["fault"] == "bad_subshare" && i as u64 == v["victim"].as_u64().unwrap_or(1)
                    {
                        let at = 2.min(m.len() - 1);
                        m[at] += Scalar::from(1u64);
                    }
                    messages.push((i as u64, pk, m));
                }
                let ciphertext = encrypt(ad, &messages)?;
                let mut c = Contribution {
                    dealer: self.id,
                    generation: self.generation,
                    coefficients,
                    root: hex::encode(tree.root()),
                    record_root: ZERO.into(),
                    ciphertext,
                    signature: sign(scalar(&self.signing)?, [0; 32]),
                };
                if v["fault"] == "bad_pop" {
                    c.ciphertext.header.pop.s =
                        sf(scalar(&c.ciphertext.header.pop.s)? + Scalar::from(1u64));
                }
                if v["fault"] == "bad_encoding" {
                    c.ciphertext.components[0].c[0] = "ff".repeat(32);
                }
                if v["fault"] == "bad_length" {
                    c.ciphertext.components[0].c.pop();
                }
                if v["fault"] == "bad_header" {
                    c.ciphertext.header.v = "ff".repeat(64);
                }
                c.record_root = hex::encode(c.record_tree(n)?.root());
                c.signature = sign(scalar(&self.signing)?, c.digest(&source, nonce, t)?);
                for row in &mut a {
                    for x in row {
                        *x = Scalar::zero();
                    }
                }
                for row in &mut b {
                    for x in row {
                        *x = Scalar::zero();
                    }
                }
                let source_proof = if source != ZERO {
                    let st = self.public(&source)?;
                    let row = state::decode_points(&st.rows[self.id as usize - 1])?;
                    json!({"point":pf(row[0]),"opening":state::point_tree(&row)?.opening(0)})
                } else {
                    json!({"point":pf(Point::zero()),"opening":{"index":0,"count":0,"siblings":[]}})
                };
                self.runs.get_mut(nonce).context("run")?.outgoing = Some(c.clone());
                if v["publication_only"] == true {
                    c.ciphertext.components.clear();
                }
                Ok(json!({"contribution":c,"source_proof":source_proof}))
            }
            "get_contribution" => {
                ensure!(v["peer_role"] == "dealer", "authenticated dealer required");
                let recipient = u(&v, "peer_id")?;
                let nonce = s(&v, "nonce")?;
                let mut c = self
                    .runs
                    .get(nonce)
                    .context("run")?
                    .outgoing
                    .clone()
                    .context("no outgoing contribution")?;
                ensure!(
                    recipient > 0 && recipient <= self.p()?.n as u64,
                    "dealer id"
                );
                let proof = c.record_tree(self.p()?.n)?.opening(recipient as usize - 1);
                c.ciphertext.components.retain(|x| x.recipient == recipient);
                ensure!(
                    c.ciphertext.components.len() == 1,
                    "dealer has no listed key"
                );
                Ok(json!({"contribution":c,"record_proof":proof}))
            }
            "receive_contribution" => {
                let nonce = s(&v, "nonce")?;
                let c: Contribution = serde_json::from_value(v["contribution"].clone())?;
                let run = self.runs.get(nonce).context("run unavailable")?;
                let (source, t, key) = (run.source.clone(), run.t, scalar(&run.key)?);
                let flat: Vec<Point> = c
                    .coefficients
                    .iter()
                    .flatten()
                    .map(|s| point(s, false))
                    .collect::<Result<_>>()?;
                let tree = state::point_tree(&flat)?;
                let ad = state::run_ad(&source, nonce, c.dealer, t)?;
                ensure!(
                    c.coefficients.len() == t
                        && c.coefficients
                            .iter()
                            .all(|x| x.len() == self.p().unwrap().k),
                    "contribution dimensions"
                );
                let component = c
                    .ciphertext
                    .components
                    .iter()
                    .find(|x| x.recipient == self.id)
                    .context("missing encrypted contribution")?;
                let record_proof: crate::merkle::Opening = if v.get("record_proof").is_some() {
                    ensure!(
                        c.ciphertext.components.len() == 1,
                        "one recipient component"
                    );
                    serde_json::from_value(v["record_proof"].clone())?
                } else {
                    c.record_tree(self.p()?.n)?.opening(self.id as usize - 1)
                };
                ensure!(
                    tree.root() == bytes32(&c.root)?
                        && record_proof.count == self.p()?.n
                        && record_proof.index == self.id as usize - 1
                        && crate::merkle::verify(
                            bytes32(&c.record_root)?,
                            &state::component_digest(ad, &c.ciphertext.header, component)?,
                            &record_proof
                        )?,
                    "contribution roots"
                );
                ensure!(
                    self.p()?.board.call(
                        "contributionRoot(bytes32,uint256)",
                        vec![bytes32(nonce)?, word(c.dealer)]
                    )? == bytes32(&c.root)?,
                    "unposted contribution"
                );
                ensure!(
                    self.p()?.board.call(
                        "runRecordRoot(bytes32,uint256)",
                        vec![bytes32(nonce)?, word(c.dealer)]
                    )? == bytes32(&c.record_root)?,
                    "unposted ciphertext"
                );
                ensure!(
                    verify_signature(
                        self.key(c.dealer, c.generation)?,
                        c.digest(&source, nonce, t)?,
                        &c.signature
                    )?,
                    "contribution signature"
                );
                let component = c
                    .ciphertext
                    .components
                    .iter()
                    .find(|x| x.recipient == self.id)
                    .context("missing encrypted contribution")?;
                if !verify_pop(ad, &c.ciphertext.header).unwrap_or(false) {
                    return Ok(
                        json!({"valid":false,"bad_pop":true,"record_proof":record_proof.clone()}),
                    );
                }
                if component.c.len() != 2 * t || component.c.iter().any(|x| scalar(x).is_err()) {
                    return Ok(
                        json!({"valid":false,"bad_encoding":true,"record_proof":record_proof.clone()}),
                    );
                }
                let m = decrypt(ad, &c.ciphertext.header, component, key)?;
                ensure!(m.len() == 2 * t, "subshare count");
                let pairs: Vec<_> = m.chunks_exact(2).map(|p| (p[0], p[1])).collect();
                let expected: Vec<_> = c
                    .coefficients
                    .iter()
                    .map(|r| Ok(point_eval(&state::decode_points(r)?, Scalar::from(self.id))))
                    .collect::<Result<_>>()?;
                if !batch_open(&pairs, &expected, ad) {
                    let l = pairs
                        .iter()
                        .zip(&expected)
                        .position(|((a, b), p)| commit(*a, *b) != *p)
                        .context("batch failure without witness")?;
                    return Ok(
                        json!({"valid":false,"decryption":prove_decryption(ad,&c.ciphertext.header,key)?,"coefficient":l,"commitments":c.coefficients[l],"proofs":(0..self.p()?.k).map(|j|tree.opening(l*self.p().unwrap().k+j)).collect::<Vec<_>>(),"record_proof":record_proof.clone()}),
                    );
                }
                self.runs
                    .get_mut(nonce)
                    .unwrap()
                    .received
                    .insert(c.dealer, m.iter().map(|p| sf(*p)).collect());
                Ok(json!({"valid":true}))
            }
            "contribution_witness" => {
                let nonce = s(&v, "nonce")?;
                let c: Contribution = serde_json::from_value(v["contribution"].clone())?;
                let run = self.runs.get(nonce).context("run")?;
                let ad = state::run_ad(&run.source, nonce, c.dealer, run.t)?;
                let l = u(&v, "coefficient")? as usize;
                let flat: Vec<Point> = c
                    .coefficients
                    .iter()
                    .flatten()
                    .map(|s| point(s, false))
                    .collect::<Result<_>>()?;
                let tree = state::point_tree(&flat)?;
                Ok(
                    json!({"decryption":prove_decryption(ad,&c.ciphertext.header,scalar(&run.key)?)?,"coefficient":l,"commitments":c.coefficients[l],"proofs":(0..self.p()?.k).map(|j|tree.opening(l*self.p().unwrap().k+j)).collect::<Vec<_>>(),"record_proof":c.record_tree(self.p()?.n)?.opening(self.id as usize-1)}),
                )
            }
            "complain_missing" => {
                let nonce = s(&v, "nonce")?;
                let dealer = u(&v, "dealer")?;
                ensure!(
                    !self
                        .runs
                        .get(nonce)
                        .context("run")?
                        .received
                        .contains_key(&dealer),
                    "already received"
                );
                Ok(
                    json!({"signature":sign(scalar(&self.signing)?,digest("VESS_MISSING_V1",&[bytes32(nonce)?.to_vec(),word(dealer).to_vec(),word(self.id).to_vec()]))}),
                )
            }
            "finish_run" => {
                let nonce = s(&v, "nonce")?;
                ensure!(
                    self.p()?
                        .board
                        .truth("finished(bytes32)", vec![bytes32(nonce)?])?,
                    "qualification pending"
                );
                let encoded = self
                    .p()?
                    .board
                    .call("qualifiedDealers(bytes32)", vec![bytes32(nonce)?])?;
                ensure!(encoded.len() >= 64, "qualified ABI");
                let count = abi_u64(&encoded[32..64])? as usize;
                ensure!(encoded.len() == 64 + 32 * count, "qualified ABI size");
                if count < self.p()?.n - self.p()?.f {
                    self.runs.remove(nonce);
                    self.active_runs.remove(nonce);
                    self.aborted.insert(nonce.into());
                    self.persist()?;
                    bail!("generation aborted; ephemeral keys erased");
                }
                let q: Vec<u64> = encoded[64..]
                    .chunks_exact(32)
                    .map(abi_u64)
                    .collect::<Result<_>>()?;
                let run = self.runs.get(nonce).context("run abandoned")?;
                let source = run.source.clone();
                let t = run.t;
                let k = self.p()?.k;
                let w = weights(&q[..k].iter().map(|j| Scalar::from(*j)).collect::<Vec<_>>())?;
                let mut row = vec![(Scalar::zero(), Scalar::zero()); t];
                for (index, j) in q.iter().enumerate() {
                    let m = run
                        .received
                        .get(j)
                        .context("qualified contribution missing locally")?;
                    ensure!(m.len() == 2 * t, "subshare size");
                    for l in 0..t {
                        let a = scalar(&m[2 * l])?;
                        let b = scalar(&m[2 * l + 1])?;
                        if l > 0 {
                            row[l].0 += a;
                            row[l].1 += b;
                        } else if source != ZERO && index < k {
                            row[0].0 += a * w[index];
                            row[0].1 += b * w[index];
                        }
                    }
                }
                if source == ZERO {
                    row[0] = pair(&run.owner)?;
                }
                let old = if source == ZERO {
                    None
                } else {
                    Some(self.public(&source)?)
                };
                let contributions: Vec<Contribution> =
                    serde_json::from_value(v["contributions"].clone())?;
                let owner: Option<Vec<String>> =
                    serde_json::from_value(v["owner_coefficients"].clone())?;
                let st = state::build(
                    nonce.into(),
                    old.as_ref(),
                    t,
                    u(&v, "epoch")?,
                    u(&v, "format")?,
                    self.p()?.n,
                    k,
                    &q,
                    &contributions,
                    owner.as_deref(),
                )?;
                for (l, (a, b)) in row.iter().enumerate() {
                    ensure!(
                        commit(*a, *b) == point(&st.rows[self.id as usize - 1][l], false)?,
                        "combined row commitment"
                    );
                }
                self.rows.insert(
                    nonce.into(),
                    row.iter().map(|(a, b)| vec![sf(*a), sf(*b)]).collect(),
                );
                self.store_public(st.clone())?;
                self.runs.remove(nonce);
                self.active_runs.remove(nonce);
                self.persist()?;
                Ok(
                    json!({"state":st,"signature":sign(scalar(&self.signing)?,bytes32(&st.digest)?),"qualified":q,"run_key_erased":true}),
                )
            }
            "sign_certificate" => {
                ensure!(self.role == "dealer", "dealer");
                let source = s(&v, "source")?;
                let revision = u(&v, "revision")?;
                let bytes = self.p()?.ledger.call(
                    "certificate(bytes32,uint256)",
                    vec![bytes32(source)?, word(revision)],
                )?;
                ensure!(
                    bytes.len() == 32 && bytes.iter().any(|b| *b != 0),
                    "certificate before durable ledger command"
                );
                let d: [u8; 32] = bytes.try_into().unwrap();
                Ok(
                    json!({"dealer":self.id,"generation":self.generation,"digest":hex::encode(d),"signature":sign(scalar(&self.signing)?,d)}),
                )
            }
            "verify_certificate" => {
                let tuple = &v["tuple"];
                let ids: Vec<u64> = serde_json::from_value(tuple["recipients"].clone())?;
                let mut list = Vec::new();
                let mut seen = BTreeSet::new();
                for i in ids {
                    ensure!(i > 0 && seen.insert(i), "certificate recipient set");
                    list.extend(word(i));
                }
                let d = digest(
                    "VESS_RESERVATION_CERTIFICATE_V1",
                    &[
                        bytes32(s(tuple, "source")?)?.to_vec(),
                        word(u(tuple, "revision")?).to_vec(),
                        bytes32(s(tuple, "old_root")?)?.to_vec(),
                        bytes32(s(tuple, "nonce")?)?.to_vec(),
                        bytes32(s(tuple, "state_digest")?)?.to_vec(),
                        word(u(tuple, "format")?).to_vec(),
                        hash(&list).to_vec(),
                        bytes32(s(tuple, "new_root")?)?.to_vec(),
                    ],
                );
                let signatures = v["signatures"]
                    .as_array()
                    .context("certificate signatures")?;
                ensure!(
                    signatures.len() >= self.p()?.n - self.p()?.f,
                    "certificate quorum"
                );
                let mut previous = 0;
                for entry in signatures {
                    let dealer = u(entry, "dealer")?;
                    let generation = u(entry, "generation")?;
                    ensure!(
                        dealer > previous && dealer <= self.p()?.n as u64,
                        "certificate signer order"
                    );
                    previous = dealer;
                    let current = self
                        .p()?
                        .ledger
                        .call("keyGeneration(uint256)", vec![word(dealer)])?;
                    ensure!(
                        abi_u64(&current)? == generation,
                        "stale certificate signing generation"
                    );
                    let sig: Signature = serde_json::from_value(entry["signature"].clone())?;
                    ensure!(
                        verify_signature(self.key(dealer, generation)?, d, &sig)?,
                        "certificate signature"
                    );
                }
                Ok(json!({"valid":true,"digest":hex::encode(d)}))
            }
            "state_manifest" => {
                ensure!(self.role == "dealer", "dealer manifest");
                let st = self.public(s(&v, "nonce")?)?;
                let (_, roots) = crate::encoding::state_chunks(&st)?;
                let flat: Vec<u8> = roots.iter().flat_map(|r| r.iter().copied()).collect();
                let d = digest(
                    "VESS_STATE_BLOBS_V1",
                    &[
                        bytes32(&st.nonce)?.to_vec(),
                        bytes32(&st.digest)?.to_vec(),
                        hash(&flat).to_vec(),
                    ],
                );
                Ok(
                    json!({"roots":roots.iter().map(hex::encode).collect::<Vec<_>>(),"signature":sign(scalar(&self.signing)?,d)}),
                )
            }
            "set_private_fault" => {
                ensure!(self.role == "dealer", "dealer fault hook");
                self.private_fault = v["enabled"] == true;
                Ok(json!(true))
            }
            "private_delivery_request" => {
                ensure!(self.role == "participant", "participant request");
                let sk = scalar(&self.enc)?;
                let pk = g() * sk;
                let nonce = s(&v, "nonce")?;
                let mode = s(&v, "mode")?;
                let dealer = u(&v, "dealer")?;
                let proof = sign(sk, delivery_digest(nonce, self.id, dealer, mode, pk)?);
                Ok(
                    json!({"op":"make_subshare","nonce":nonce,"mode":mode,"recipient":self.id,"pk":pf(pk),"key_proof":proof}),
                )
            }
            "make_subshare" => {
                ensure!(
                    v["peer_role"] == "participant" && u(&v, "peer_id")? == u(&v, "recipient")?,
                    "authenticated participant required"
                );
                let nonce = s(&v, "nonce")?;
                let mode = s(&v, "mode")?;
                ensure!(
                    mode == "issue" || mode == "private",
                    "private subshare mode"
                );
                let pk = point(s(&v, "pk")?, true)?;
                let proof: Signature = serde_json::from_value(v["key_proof"].clone())
                    .context("fresh delivery key proof required")?;
                ensure!(
                    verify_signature(
                        pk,
                        delivery_digest(nonce, u(&v, "recipient")?, self.id, mode, pk)?,
                        &proof
                    )?,
                    "fresh delivery key proof"
                );
                let (st, _, a, b, _) = self.token_values(
                    nonce,
                    u(&v, "recipient")?,
                    point(s(&v, "pk")?, true)?,
                    mode,
                    "",
                )?;
                Ok(
                    json!({"nonce":nonce,"source":st.source,"format":st.format,"dealer":self.id,"recipient":u(&v,"recipient")?,"mode":mode,"pair":[sf(if self.private_fault {a+Scalar::from(1u64)}else{a}),sf(b)]}),
                )
            }
            "receive_subshare" => self.receive_subshare(&v),
            "make_record" => {
                let r = self.make_record(
                    s(&v, "nonce")?,
                    u(&v, "recipient")?,
                    point(s(&v, "pk")?, true)?,
                    s(&v, "mode")?,
                    v["fault"].as_str().unwrap_or(""),
                )?;
                Ok(
                    json!({"record":r,"digest":hex::encode(r.digest()?),"header_hash":hex::encode(record::header_hash(&r.header)?),"cipher_hash":hex::encode(record::cipher_hash(&r.component)?)}),
                )
            }
            "receive_record" => self.receive_record(&v),
            "commit" => {
                let nonce = s(&v, "nonce")?;
                ensure!(
                    self.p()?
                        .ledger
                        .truth("isCommitted(bytes32)", vec![bytes32(nonce)?])?,
                    "ledger not committed"
                );
                let st = self.public(nonce)?;
                if self.current == nonce {
                    return Ok(json!({"installed":true,"duplicate":true}));
                }
                ensure!(
                    self.current == ZERO || st.epoch > self.epoch,
                    "epoch regression"
                );
                if self.role == "participant" {
                    if st.format == 0 {
                        ensure!(
                            self.current == st.source,
                            "difference source not installed; token remains staged"
                        );
                    }
                    let token = self
                        .staged
                        .remove(nonce)
                        .context("no durable staged token")?;
                    let p = pair(&token)?;
                    let value = if st.format == 0 {
                        ensure!(self.current == st.source, "difference source mismatch");
                        let old = pair(&self.share)?;
                        (old.0 + p.0, old.1 + p.1)
                    } else {
                        p
                    };
                    ensure!(
                        commit(value.0, value.1) == st.c0_point(self.id)?,
                        "installed commitment"
                    );
                    self.share.zeroize();
                    self.share = vec![sf(value.0), sf(value.1)];
                }
                self.current = nonce.into();
                self.epoch = st.epoch;
                if self.role == "dealer" {
                    let old: Vec<_> = self
                        .rows
                        .keys()
                        .filter(|x| x.as_str() != nonce)
                        .cloned()
                        .collect();
                    for key in old {
                        if let Some(mut row) = self.rows.remove(&key) {
                            for pair in &mut row {
                                pair.zeroize();
                            }
                        }
                    }
                }
                let staged_ids: Vec<_> = self.staged.keys().cloned().collect();
                for id in staged_ids {
                    if self.public(&id)?.epoch <= st.epoch {
                        if let Some(mut token) = self.staged.remove(&id) {
                            token.zeroize();
                        }
                    }
                }
                if v["crash"] == "before_persist" {
                    std::process::abort();
                }
                self.persist()?;
                if v["crash"] == "after_persist" {
                    std::process::abort();
                }
                Ok(json!({"installed":true,"epoch":self.epoch}))
            }
            "abort" => {
                let nonce = s(&v, "nonce")?;
                ensure!(
                    self.p()?
                        .ledger
                        .truth("isAborted(bytes32)", vec![bytes32(nonce)?])?,
                    "ledger not aborted"
                );
                self.aborted.insert(nonce.into());
                if let Some(mut p) = self.staged.remove(nonce) {
                    p.zeroize();
                }
                if let Some(mut r) = self.rows.remove(nonce) {
                    for p in &mut r {
                        p.zeroize();
                    }
                }
                self.runs.remove(nonce);
                self.active_runs.remove(nonce);
                self.partial.remove(nonce);
                self.persist()?;
                Ok(json!(true))
            }
            "status" => Ok(
                json!({"current":self.current,"epoch":self.epoch,"staged":self.staged.keys().collect::<Vec<_>>(),"aborted":self.aborted,"active_runs":self.active_runs,"rows":self.rows.keys().collect::<Vec<_>>() }),
            ),
            "rotate_record_key" => {
                ensure!(self.role == "dealer", "dealer");
                self.signing.zeroize();
                self.signing = sf(random_scalar());
                self.generation += 1;
                self.persist()?;
                Ok(json!({"pk":pf(g()*scalar(&self.signing)?),"generation":self.generation}))
            }
            "renew_identity" => {
                ensure!(self.role == "participant", "participant");
                self.enc.zeroize();
                self.signing.zeroize();
                self.enc = sf(random_scalar());
                self.signing = sf(random_scalar());
                self.share.zeroize();
                self.share.clear();
                for (_, p) in &mut self.staged {
                    p.zeroize();
                }
                self.staged.clear();
                self.current = ZERO.into();
                self.partial.clear();
                self.persist()?;
                self.command(json!({"op":"keys"}))
            }
            "reconstruction_share" => {
                ensure!(
                    self.role == "participant" && self.current == s(&v, "nonce")?,
                    "reconstruction state"
                );
                let st = self.public(&self.current.clone())?;
                let p = pair(&self.share)?;
                ensure!(
                    commit(p.0, p.1) == st.c0_point(self.id)?,
                    "share commitment"
                );
                let ad = digest(
                    "VESS_RECONSTRUCT_V1",
                    &[bytes32(&self.current)?.to_vec(), word(self.id).to_vec()],
                );
                let ct = encrypt(ad, &[(1, point(&self.p()?.owner, true)?, vec![p.0, p.1])])?;
                Ok(
                    json!({"id":self.id,"ciphertext":ct,"signature":sign(scalar(&self.signing)?,ad)}),
                )
            }
            "reconstruct" => {
                ensure!(self.role == "owner", "owner");
                let nonce = s(&v, "nonce")?;
                let st = self.public(nonce)?;
                let mut values = BTreeMap::new();
                for entry in v["shares"].as_array().context("shares")? {
                    let id = u(entry, "id")?;
                    ensure!(
                        id > 0 && !values.contains_key(&id),
                        "duplicate reconstruction point"
                    );
                    let ct: Ciphertext = serde_json::from_value(entry["ciphertext"].clone())?;
                    let ad = digest(
                        "VESS_RECONSTRUCT_V1",
                        &[bytes32(nonce)?.to_vec(), word(id).to_vec()],
                    );
                    let m = decrypt(ad, &ct.header, &ct.components[0], scalar(&self.signing)?)?;
                    ensure!(
                        m.len() == 2 && commit(m[0], m[1]) == st.c0_point(id)?,
                        "reconstruction opening"
                    );
                    values.insert(id, (sf(m[0]), sf(m[1]), String::new()));
                }
                let result = combine(&values, st.t)?;
                let found = hex::encode(digest(
                    "VESS_SECRET_CHECK_V1",
                    &[
                        field_bytes(result.0).to_vec(),
                        field_bytes(result.1).to_vec(),
                    ],
                ));
                ensure!(found == self.owner_hash, "secret mismatch");
                Ok(
                    json!({"same_secret":true,"verified_shares":values.len(),"threshold":st.t,"epoch":st.epoch}),
                )
            }
            "availability_signature" => {
                let nonce = s(&v, "nonce")?;
                let dealer = u(&v, "dealer")?;
                let address = hex::decode(s(&v, "claimant")?.trim_start_matches("0x"))?;
                ensure!(address.len() == 20, "address");
                let mut padded = vec![0; 12];
                padded.extend(address);
                let d = digest(
                    "VESS_AVAILABILITY_V1",
                    &[
                        bytes32(nonce)?.to_vec(),
                        word(self.id).to_vec(),
                        word(dealer).to_vec(),
                        padded,
                    ],
                );
                Ok(json!({"signature":sign(scalar(&self.signing)?,d)}))
            }
            "decryption_proof" => {
                let r: Record = serde_json::from_value(v["record"].clone())?;
                ensure!(r.recipient == self.id, "recipient");
                Ok(serde_json::to_value(prove_decryption(
                    r.ad()?,
                    &r.header,
                    scalar(&self.enc)?,
                )?)?)
            }
            _ => bail!("unknown actor operation"),
        }
    }
    fn receive_record(&mut self, v: &Value) -> Result<Value> {
        ensure!(self.role == "participant", "participant");
        let mode = s(v, "mode")?;
        let nonce = s(v, "nonce")?;
        let st = self.public(nonce)?;
        ensure!(!self.aborted.contains(nonce), "aborted nonce");
        if mode == "issue" {
            ensure!(
                self.p()?.ledger.truth(
                    "canIssue(bytes32,uint256)",
                    vec![bytes32(nonce)?, word(self.id)]
                )?,
                "issuance closed"
            );
        } else if mode == "private" {
            ensure!(
                self.p()?.ledger.truth(
                    "canDeliver(bytes32,uint256)",
                    vec![bytes32(nonce)?, word(self.id)]
                )?,
                "delivery closed"
            );
        } else {
            ensure!(
                self.p()?
                    .ledger
                    .truth("isCommitted(bytes32)", vec![bytes32(nonce)?])?,
                "archive recovery before commit"
            );
        }
        if mode == "archive" && st.format == 0 {
            ensure!(
                self.current == st.source,
                "difference source mismatch before read"
            );
        }
        let r: Record = if mode == "archive" {
            serde_json::from_value::<ArchivedRecord>(v["archived"].clone())?.record
        } else {
            serde_json::from_value(v["record"].clone())?
        };
        ensure!(
            r.nonce == nonce
                && r.recipient == self.id
                && r.dealer > 0
                && r.dealer <= self.p()?.n as u64,
            "record identity"
        );
        let source = if mode == "issue" { nonce } else { &st.source };
        let fmt = if mode == "issue" { 1 } else { st.format };
        ensure!(
            r.source == source && r.format == fmt && r.component.pk == pf(g() * scalar(&self.enc)?),
            "record AD/key binding"
        );
        let expected_row = if mode == "issue" {
            state::decode_points(&st.rows[r.dealer as usize - 1])?
        } else {
            let old = if st.format == 0 {
                Some(self.public(&st.source)?)
            } else {
                None
            };
            st.token_row(r.dealer, old.as_ref())?
        };
        ensure!(
            r.row_hash == hex::encode(record::row_hash(&expected_row)),
            "row hash binding"
        );
        let signer = self.key(r.dealer, r.generation)?;
        if mode == "archive" {
            let archived: ArchivedRecord = serde_json::from_value(v["archived"].clone())?;
            let admission = self.p()?.ledger.call(
                "admission(bytes32,uint256,uint256)",
                vec![bytes32(nonce)?, word(self.id), word(r.dealer)],
            )?;
            ensure!(
                admission.len() == 192
                    && admission[..32] != [0; 32]
                    && abi_u64(&admission[96..128])? == r.generation,
                "record not admitted"
            );
            ensure!(
                archived.authenticated(
                    &hex::encode(&admission[32..64]),
                    admission[..32].try_into().unwrap(),
                    signer
                )?,
                "archive authentication"
            );
        } else {
            let generation = self
                .p()?
                .ledger
                .call("keyGeneration(uint256)", vec![word(r.dealer)])?;
            ensure!(
                abi_u64(&generation)? == r.generation && r.verify(signer)?,
                "current signature"
            );
        }
        let partial = self.partial.entry(nonce.into()).or_default();
        if !partial.seen.insert(r.dealer) {
            return Ok(json!({"ready":false,"duplicate":true,"reads":partial.reads}));
        }
        partial.reads += 1;
        let m = match decrypt(r.ad()?, &r.header, &r.component, scalar(&self.enc)?) {
            Ok(m) => m,
            Err(e) => {
                self.partial.get_mut(nonce).unwrap().rejected += 1;
                return Ok(json!({"ready":false,"rejected":e.to_string()}));
            }
        };
        if m.len() != 2 || commit(m[0], m[1]) != point(&r.evaluation, false)? {
            self.partial.get_mut(nonce).unwrap().rejected += 1;
            return Ok(json!({"ready":false,"rejected":"plaintext opening"}));
        }
        self.partial
            .get_mut(nonce)
            .unwrap()
            .pairs
            .insert(r.dealer, (sf(m[0]), sf(m[1]), r.evaluation));
        self.finish_partial(nonce, mode, &st)
    }
    fn receive_subshare(&mut self, v: &Value) -> Result<Value> {
        ensure!(self.role == "participant", "participant");
        let nonce = s(v, "nonce")?;
        let mode = s(v, "mode")?;
        ensure!(mode == "issue" || mode == "private", "private mode");
        let st = self.public(nonce)?;
        let packet = &v["subshare"];
        let dealer = u(v, "authenticated_dealer")?;
        ensure!(
            dealer > 0
                && dealer <= self.p()?.n as u64
                && u(packet, "dealer")? == dealer
                && u(packet, "recipient")? == self.id
                && s(packet, "nonce")? == nonce
                && s(packet, "source")? == st.source
                && u(packet, "format")? == st.format
                && s(packet, "mode")? == mode,
            "TLS subshare context"
        );
        ensure!(!self.aborted.contains(nonce), "aborted nonce");
        ensure!(
            self.p()?.ledger.truth(
                if mode == "issue" {
                    "canIssue(bytes32,uint256)"
                } else {
                    "canDeliver(bytes32,uint256)"
                },
                vec![bytes32(nonce)?, word(self.id)]
            )?,
            "private release closed"
        );
        let values: Vec<String> = serde_json::from_value(packet["pair"].clone())?;
        ensure!(values.len() == 2, "subshare pair");
        let (a, b) = pair(&values)?;
        let partial = self.partial.entry(nonce.into()).or_default();
        if !partial.seen.insert(dealer) {
            return Ok(json!({"ready":false,"duplicate":true,"reads":partial.reads}));
        }
        partial.reads += 1;
        partial
            .pairs
            .insert(dealer, (sf(a), sf(b), pf(commit(a, b))));
        self.finish_partial(nonce, mode, &st)
    }
    fn finish_partial(&mut self, nonce: &str, mode: &str, st: &PublicState) -> Result<Value> {
        let k = self.p()?.k;
        if self.partial[nonce].pairs.len() < k {
            return Ok(json!({"ready":false,"reads":self.partial[nonce].reads}));
        }
        if mode != "archive" {
            let mut expected = Vec::new();
            let mut pairs = Vec::new();
            let mut context = bytes32(&st.digest)?.to_vec();
            context.extend(word(self.id));
            for (&dealer, (a, b, _)) in &self.partial[nonce].pairs {
                pairs.push((scalar(a)?, scalar(b)?));
                context.extend(word(dealer));
                let row = if mode == "issue" {
                    state::decode_points(&st.rows[dealer as usize - 1])?
                } else {
                    st.token_row(dealer, self.states.get(&st.source))?
                };
                expected.push(point_eval(&row, Scalar::from(self.id)));
            }
            if !batch_open(&pairs, &expected, hash(&context)) {
                let bad: Vec<_> = self.partial[nonce]
                    .pairs
                    .keys()
                    .copied()
                    .zip(pairs.iter().zip(&expected))
                    .filter(|(_, ((a, b), e))| commit(*a, *b) != **e)
                    .map(|(id, _)| id)
                    .collect();
                for dealer in bad {
                    self.partial.get_mut(nonce).unwrap().pairs.remove(&dealer);
                    self.partial.get_mut(nonce).unwrap().rejected += 1;
                }
                return Ok(
                    json!({"ready":false,"rejected":"private batch opening","reads":self.partial[nonce].reads}),
                );
            }
        }
        let expected = if mode == "issue" {
            st.c0_point(self.id)?
        } else {
            self.token_c0(&st)?
        };
        let mut token = combine(&self.partial[nonce].pairs, k)?;
        if commit(token.0, token.1) != expected {
            self.partial.get_mut(nonce).unwrap().localized = true;
            let mut bad = Vec::new();
            for (&dealer, (_, _, e)) in &self.partial[nonce].pairs {
                let ex = if mode == "issue" {
                    point_eval(
                        &state::decode_points(&st.rows[dealer as usize - 1])?,
                        Scalar::from(self.id),
                    )
                } else {
                    let old = self.states.get(&st.source);
                    point_eval(&st.token_row(dealer, old)?, Scalar::from(self.id))
                };
                if point(e, false)? != ex {
                    bad.push(dealer);
                }
            }
            for dealer in bad {
                self.partial.get_mut(nonce).unwrap().pairs.remove(&dealer);
                self.partial.get_mut(nonce).unwrap().rejected += 1;
            }
            if self.partial[nonce].pairs.len() < k {
                return Ok(
                    json!({"ready":false,"localized":true,"reads":self.partial[nonce].reads}),
                );
            }
            token = combine(&self.partial[nonce].pairs, k)?;
            ensure!(
                commit(token.0, token.1) == expected,
                "aggregate verification"
            );
        }
        let progress = self.partial.remove(nonce).unwrap();
        let encoded = vec![sf(token.0), sf(token.1)];
        let sig = if mode == "issue" {
            self.share.zeroize();
            self.share = encoded;
            self.current = nonce.into();
            self.epoch = st.epoch;
            sign(
                scalar(&self.signing)?,
                digest(
                    "VESS_ISSUED_V1",
                    &[
                        bytes32(nonce)?.to_vec(),
                        word(self.id).to_vec(),
                        point_bytes(g() * scalar(&self.enc)?).to_vec(),
                        point_bytes(g() * scalar(&self.signing)?).to_vec(),
                    ],
                ),
            )
        } else {
            self.staged.insert(nonce.into(), encoded);
            sign(
                scalar(&self.signing)?,
                digest(
                    "VESS_ACK_V1",
                    &[bytes32(nonce)?.to_vec(), word(self.id).to_vec()],
                ),
            )
        };
        self.persist()?;
        Ok(
            json!({"ready":true,"signature":sig,"reads":progress.reads,"rejected":progress.rejected,"localized":progress.localized}),
        )
    }
}
