use crate::{crypto::*, merkle::Tree, record};
use anyhow::{ensure, Result};
use ark_ff::Zero;
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Contribution {
    pub dealer: u64,
    pub generation: u64,
    pub coefficients: Vec<Vec<String>>,
    pub root: String,
    pub record_root: String,
    pub ciphertext: Ciphertext,
    pub signature: Signature,
}
pub fn run_ad(source: &str, nonce: &str, dealer: u64, t: usize) -> Result<[u8; 32]> {
    let mut d = tag("VESS_RUN_AD_V1").to_vec();
    d.extend(bytes32(source)?);
    d.extend(bytes32(nonce)?);
    d.extend(word(dealer));
    d.extend(word(t as u64));
    Ok(hash(&d))
}
pub fn component_digest(ad: [u8; 32], header: &Header, c: &Component) -> Result<[u8; 32]> {
    let mut d = tag("VESS_GEN_COMPONENT_V1").to_vec();
    d.extend(ad);
    d.extend(word(c.recipient));
    d.extend(point_bytes(point(&c.pk, true)?));
    d.extend(record::header_hash(header)?);
    d.extend(record::cipher_hash(c)?);
    Ok(hash(&d))
}
impl Contribution {
    pub fn digest(&self, source: &str, nonce: &str, t: usize) -> Result<[u8; 32]> {
        let mut d = tag("VESS_CONTRIBUTION_V1").to_vec();
        d.extend(bytes32(source)?);
        d.extend(bytes32(nonce)?);
        d.extend(word(self.dealer));
        d.extend(word(t as u64));
        d.extend(bytes32(&self.root)?);
        d.extend(bytes32(&self.record_root)?);
        d.extend(word(self.generation));
        Ok(hash(&d))
    }
    pub fn record_tree(&self, n: usize) -> Result<Tree> {
        let mut leaves = vec![vec![0; 32]; n];
        let ad = bytes32(&self.ciphertext.ad)?;
        for c in &self.ciphertext.components {
            ensure!(c.recipient > 0 && (c.recipient as usize) <= n, "recipient");
            leaves[c.recipient as usize - 1] =
                component_digest(ad, &self.ciphertext.header, c)?.to_vec();
        }
        Tree::new(&leaves)
    }
}
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct PublicState {
    pub nonce: String,
    pub source: String,
    pub t: usize,
    pub epoch: u64,
    pub format: u64,
    pub n: usize,
    pub k: usize,
    pub coefficients: Vec<Vec<String>>,
    pub rows: Vec<Vec<String>>,
    pub c0: Vec<String>,
    pub row_roots: Vec<String>,
    pub token_hashes: Vec<String>,
    pub c0_root: String,
    pub digest: String,
}
impl PublicState {
    pub fn calculate_digest(&self) -> Result<[u8; 32]> {
        let mut d = tag("VESS_STATE_V1").to_vec();
        d.extend(bytes32(&self.source)?);
        d.extend(bytes32(&self.nonce)?);
        d.extend(word(self.t as u64));
        d.extend(word(self.epoch));
        d.extend(word(self.format));
        d.extend(bytes32(&self.c0_root)?);
        let mut roots = Vec::new();
        for x in &self.row_roots {
            roots.extend(bytes32(x)?);
        }
        d.extend(hash(&roots));
        roots.clear();
        for x in &self.token_hashes {
            roots.extend(bytes32(x)?);
        }
        d.extend(hash(&roots));
        Ok(hash(&d))
    }
    pub fn validate_anchored(&self) -> Result<()> {
        ensure!(
            self.format <= 1
                && self.t > 0
                && self.n > 0
                && self.k > 0
                && self.rows.len() == self.n
                && self.c0.len() == self.t
                && self.coefficients.len() == self.t,
            "state dimensions"
        );
        ensure!(
            self.row_roots.len() == self.n && self.token_hashes.len() == self.n,
            "state roots"
        );
        let c0 = decode_points(&self.c0)?;
        ensure!(
            hex::encode(point_tree(&c0)?.root()) == self.c0_root,
            "C0 root"
        );
        for (j, row) in self.rows.iter().enumerate() {
            ensure!(row.len() == self.t, "row degree");
            let row = decode_points(row)?;
            ensure!(
                hex::encode(point_tree(&row)?.root()) == self.row_roots[j],
                "row root"
            );
        }
        ensure!(
            hex::encode(self.calculate_digest()?) == self.digest,
            "state digest"
        );
        Ok(())
    }
    pub fn validate(&self) -> Result<()> {
        self.validate_anchored()?;
        let c0 = decode_points(&self.c0)?;
        for (l, c) in self.coefficients.iter().enumerate() {
            ensure!(c.len() == self.k, "coefficient degree");
            let c = decode_points(c)?;
            ensure!(c[0] == c0[l], "C0 coefficients");
            for j in 0..self.n {
                ensure!(
                    point_eval(&c, Scalar::from((j + 1) as u64)) == point(&self.rows[j][l], false)?,
                    "inconsistent public rows"
                );
            }
        }
        Ok(())
    }
    pub fn token_row(&self, dealer: u64, source: Option<&PublicState>) -> Result<Vec<Point>> {
        ensure!(dealer > 0 && dealer <= self.n as u64, "dealer");
        let target = decode_points(&self.rows[dealer as usize - 1])?;
        if self.format == 1 || self.source == "00".repeat(32) {
            return Ok(target);
        }
        let source = decode_points(
            &source
                .ok_or_else(|| anyhow::anyhow!("difference source commitments missing"))?
                .rows[dealer as usize - 1],
        )?;
        Ok((0..target.len().max(source.len()))
            .map(|i| {
                target.get(i).copied().unwrap_or_else(Point::zero)
                    - source.get(i).copied().unwrap_or_else(Point::zero)
            })
            .collect())
    }
    pub fn c0_point(&self, i: u64) -> Result<Point> {
        Ok(point_eval(&decode_points(&self.c0)?, Scalar::from(i)))
    }
}
pub fn decode_points(v: &[String]) -> Result<Vec<Point>> {
    v.iter().map(|s| point(s, false)).collect()
}
pub fn point_tree(v: &[Point]) -> Result<Tree> {
    Tree::new(
        &v.iter()
            .map(|p| point_bytes(*p).to_vec())
            .collect::<Vec<_>>(),
    )
}
pub fn build(
    nonce: String,
    source: Option<&PublicState>,
    t: usize,
    epoch: u64,
    format: u64,
    n: usize,
    k: usize,
    q: &[u64],
    contributions: &[Contribution],
    owner_c0: Option<&[String]>,
) -> Result<PublicState> {
    ensure!(
        q.len() >= k && q.windows(2).all(|x| x[0] < x[1]),
        "qualified set"
    );
    let ws = weights(&q[..k].iter().map(|x| Scalar::from(*x)).collect::<Vec<_>>())?;
    let mut coefficients = vec![vec![Point::zero(); k]; t];
    for (index, id) in q.iter().enumerate() {
        let c = contributions
            .iter()
            .find(|c| c.dealer == *id)
            .ok_or_else(|| anyhow::anyhow!("missing contribution"))?;
        ensure!(
            c.coefficients.len() == t && c.coefficients.iter().all(|r| r.len() == k),
            "contribution dimensions"
        );
        for l in 0..t {
            for z in 0..k {
                let p = point(&c.coefficients[l][z], false)?;
                if l > 0 {
                    coefficients[l][z] += p;
                } else if source.is_some() && index < k {
                    coefficients[0][z] += p * ws[index];
                }
            }
        }
    }
    if source.is_none() {
        let owner = decode_points(owner_c0.ok_or_else(|| anyhow::anyhow!("owner commitments"))?)?;
        ensure!(owner.len() == k, "owner degree");
        coefficients[0] = owner;
    }
    let mut rows = Vec::new();
    let mut row_roots = Vec::new();
    for j in 1..=n {
        let row: Vec<_> = coefficients
            .iter()
            .map(|c| point_eval(c, Scalar::from(j as u64)))
            .collect();
        row_roots.push(hex::encode(point_tree(&row)?.root()));
        rows.push(row.iter().map(|p| pf(*p)).collect());
    }
    let c0: Vec<_> = coefficients.iter().map(|c| c[0]).collect();
    let mut state = PublicState {
        nonce,
        source: source.map_or("00".repeat(32), |s| s.nonce.clone()),
        t,
        epoch,
        format,
        n,
        k,
        coefficients: coefficients
            .iter()
            .map(|c| c.iter().map(|p| pf(*p)).collect())
            .collect(),
        rows,
        c0: c0.iter().map(|p| pf(*p)).collect(),
        row_roots,
        token_hashes: Vec::new(),
        c0_root: hex::encode(point_tree(&c0)?.root()),
        digest: String::new(),
    };
    for j in 1..=n {
        state.token_hashes.push(hex::encode(record::row_hash(
            &state.token_row(j as u64, source)?,
        )));
    }
    state.digest = hex::encode(state.calculate_digest()?);
    state.validate()?;
    Ok(state)
}
