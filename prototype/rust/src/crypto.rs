use anyhow::{ensure, Result};
use ark_bn254::{Fq, Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup, Group};
use ark_ff::{BigInteger, Field, PrimeField, UniformRand, Zero};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

pub type Point = G1Projective;
pub type Scalar = Fr;
pub fn hash(bytes: &[u8]) -> [u8; 32] {
    Keccak256::digest(bytes).into()
}
pub fn tag(s: &str) -> [u8; 32] {
    hash(s.as_bytes())
}
pub fn word(n: u64) -> [u8; 32] {
    let mut b = [0; 32];
    b[24..].copy_from_slice(&n.to_be_bytes());
    b
}
pub fn field_bytes<F: PrimeField>(x: F) -> [u8; 32] {
    let v = x.into_bigint().to_bytes_be();
    let mut b = [0; 32];
    b[32 - v.len()..].copy_from_slice(&v);
    b
}
pub fn scalar(s: &str) -> Result<Fr> {
    let b = hex::decode(s.trim_start_matches("0x"))?;
    ensure!(b.len() == 32, "scalar length");
    let x = Fr::from_be_bytes_mod_order(&b);
    ensure!(field_bytes(x).as_slice() == b, "noncanonical scalar");
    Ok(x)
}
pub fn sf(x: Fr) -> String {
    hex::encode(field_bytes(x))
}
pub fn point_bytes(p: Point) -> [u8; 64] {
    let a = p.into_affine();
    let mut b = [0; 64];
    if !a.is_zero() {
        b[..32].copy_from_slice(&field_bytes(a.x));
        b[32..].copy_from_slice(&field_bytes(a.y));
    }
    b
}
pub fn pf(p: Point) -> String {
    hex::encode(point_bytes(p))
}
pub fn point(s: &str, nonzero: bool) -> Result<Point> {
    let b = hex::decode(s.trim_start_matches("0x"))?;
    ensure!(b.len() == 64, "point length");
    if b.iter().all(|x| *x == 0) {
        ensure!(!nonzero, "identity not allowed");
        return Ok(Point::zero());
    }
    let x = Fq::from_be_bytes_mod_order(&b[..32]);
    let y = Fq::from_be_bytes_mod_order(&b[32..]);
    ensure!(
        field_bytes(x).as_slice() == &b[..32] && field_bytes(y).as_slice() == &b[32..],
        "noncanonical coordinate"
    );
    let a = G1Affine::new_unchecked(x, y);
    ensure!(
        a.is_on_curve() && a.is_in_correct_subgroup_assuming_on_curve(),
        "invalid point"
    );
    Ok(a.into_group())
}
pub fn bytes32(s: &str) -> Result<[u8; 32]> {
    let b = hex::decode(s.trim_start_matches("0x"))?;
    ensure!(b.len() == 32, "digest length");
    Ok(b.try_into().unwrap())
}
pub fn random_field() -> Fr {
    Fr::rand(&mut OsRng)
}
pub fn random_scalar() -> Fr {
    loop {
        let x = Fr::rand(&mut OsRng);
        if !x.is_zero() {
            return x;
        }
    }
}
pub fn g() -> Point {
    Point::generator()
}
pub fn hash_to_group(domain: [u8; 32], ad: [u8; 32], v: Point) -> Point {
    for counter in 0u64.. {
        let mut b = Vec::new();
        b.extend(domain);
        b.extend(ad);
        b.extend(point_bytes(v));
        b.extend(word(counter));
        let x = Fq::from_be_bytes_mod_order(&hash(&b));
        if let Some(mut y) = (x * x * x + Fq::from(3u64)).sqrt() {
            if y.into_bigint().is_odd() {
                y = -y;
            }
            let p = G1Affine::new_unchecked(x, y).into_group();
            if !p.is_zero() {
                return p;
            }
        }
    }
    unreachable!()
}
pub fn h() -> Point {
    static H: std::sync::OnceLock<Point> = std::sync::OnceLock::new();
    *H.get_or_init(|| hash_to_group(tag("VESS_PEDERSEN_H_V1"), [0; 32], g()))
}
pub fn commit(v: Fr, r: Fr) -> Point {
    g() * v + h() * r
}
pub fn poly_eval(p: &[Fr], x: Fr) -> Fr {
    p.iter().rev().fold(Fr::zero(), |v, c| v * x + c)
}
pub fn point_eval(p: &[Point], x: Fr) -> Point {
    p.iter().rev().fold(Point::zero(), |v, c| v * x + c)
}
pub fn weights(xs: &[Fr]) -> Result<Vec<Fr>> {
    ensure!(!xs.is_empty(), "no interpolation points");
    let mut out = Vec::new();
    for (j, x) in xs.iter().enumerate() {
        ensure!(!x.is_zero(), "zero coordinate");
        let (mut num, mut den) = (Fr::from(1u64), Fr::from(1u64));
        for (m, y) in xs.iter().enumerate() {
            if m != j {
                ensure!(x != y, "duplicate coordinate");
                num *= -*y;
                den *= *x - y;
            }
        }
        out.push(num * den.inverse().unwrap());
    }
    Ok(out)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Proof {
    pub a: String,
    pub b: String,
    pub s: String,
}
fn challenge(
    domain: &str,
    ad: [u8; 32],
    b1: Point,
    p1: Point,
    b2: Point,
    p2: Point,
    a: Point,
    b: Point,
) -> Fr {
    let mut data = Vec::new();
    data.extend(tag(domain));
    data.extend(ad);
    for p in [b1, p1, b2, p2, a, b] {
        data.extend(point_bytes(p));
    }
    Fr::from_be_bytes_mod_order(&hash(&data))
}
pub fn prove(domain: &str, ad: [u8; 32], b1: Point, b2: Point, secret: Fr) -> Proof {
    let r = random_scalar();
    let (p1, p2, a, b) = (b1 * secret, b2 * secret, b1 * r, b2 * r);
    let c = challenge(domain, ad, b1, p1, b2, p2, a, b);
    Proof {
        a: pf(a),
        b: pf(b),
        s: sf(r + c * secret),
    }
}
pub fn verify(
    domain: &str,
    ad: [u8; 32],
    b1: Point,
    p1: Point,
    b2: Point,
    p2: Point,
    proof: &Proof,
) -> Result<bool> {
    if b1.is_zero() || b2.is_zero() || p1.is_zero() || p2.is_zero() {
        return Ok(false);
    }
    let a = point(&proof.a, false)?;
    let b = point(&proof.b, false)?;
    let s = scalar(&proof.s)?;
    let c = challenge(domain, ad, b1, p1, b2, p2, a, b);
    Ok(b1 * s == a + p1 * c && b2 * s == b + p2 * c)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Signature {
    pub r: String,
    pub s: String,
}
fn sig_challenge(digest: [u8; 32], pk: Point, r: Point) -> Fr {
    let mut data = Vec::new();
    data.extend(tag("VESS_SIGNATURE_V1"));
    data.extend(digest);
    data.extend(point_bytes(pk));
    data.extend(point_bytes(r));
    Fr::from_be_bytes_mod_order(&hash(&data))
}
pub fn sign(secret: Fr, digest: [u8; 32]) -> Signature {
    let nonce = random_scalar();
    let r = g() * nonce;
    Signature {
        r: pf(r),
        s: sf(nonce + sig_challenge(digest, g() * secret, r) * secret),
    }
}
pub fn verify_signature(pk: Point, digest: [u8; 32], sig: &Signature) -> Result<bool> {
    if pk.is_zero() {
        return Ok(false);
    }
    let r = point(&sig.r, true)?;
    let s = scalar(&sig.s)?;
    Ok(g() * s == r + pk * sig_challenge(digest, pk, r))
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Header {
    pub v: String,
    pub vp: String,
    pub pop: Proof,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Component {
    pub recipient: u64,
    pub pk: String,
    pub c: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Ciphertext {
    pub ad: String,
    pub header: Header,
    pub components: Vec<Component>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Decryption {
    pub k: String,
    pub proof: Proof,
}
pub fn pad(ad: [u8; 32], i: u64, pk: Point, v: Point, k: Point, len: usize) -> Vec<Fr> {
    (0..len)
        .map(|index| {
            let mut b = Vec::new();
            b.extend(tag("VESS_PAD_V1"));
            b.extend(ad);
            b.extend(word(i));
            for p in [pk, v, k] {
                b.extend(point_bytes(p));
            }
            b.extend(word(index as u64));
            Fr::from_be_bytes_mod_order(&hash(&b))
        })
        .collect()
}
pub fn encrypt(ad: [u8; 32], messages: &[(u64, Point, Vec<Fr>)]) -> Result<Ciphertext> {
    ensure!(!messages.is_empty(), "no recipients");
    let secret = random_scalar();
    let v = g() * secret;
    let gp = hash_to_group(tag("VESS_POP_BASE_V1"), ad, v);
    let vp = gp * secret;
    let header = Header {
        v: pf(v),
        vp: pf(vp),
        pop: prove("VESS_POP_V1", ad, g(), gp, secret),
    };
    let mut seen = std::collections::BTreeSet::new();
    let mut components = Vec::new();
    for (i, pk, m) in messages {
        ensure!(
            *i > 0 && seen.insert(*i) && !pk.is_zero() && !m.is_empty(),
            "invalid recipient"
        );
        let pads = pad(ad, *i, *pk, v, *pk * secret, m.len());
        components.push(Component {
            recipient: *i,
            pk: pf(*pk),
            c: m.iter().zip(pads).map(|(a, b)| sf(*a + b)).collect(),
        });
    }
    Ok(Ciphertext {
        ad: hex::encode(ad),
        header,
        components,
    })
}
pub fn verify_pop(ad: [u8; 32], header: &Header) -> Result<bool> {
    let v = point(&header.v, true)?;
    let vp = point(&header.vp, true)?;
    let gp = hash_to_group(tag("VESS_POP_BASE_V1"), ad, v);
    verify("VESS_POP_V1", ad, g(), v, gp, vp, &header.pop)
}
pub fn decrypt(ad: [u8; 32], header: &Header, c: &Component, secret: Fr) -> Result<Vec<Fr>> {
    ensure!(verify_pop(ad, header)?, "invalid PoP");
    let pk = point(&c.pk, true)?;
    ensure!(pk == g() * secret, "recipient key mismatch");
    let v = point(&header.v, true)?;
    let pads = pad(ad, c.recipient, pk, v, v * secret, c.c.len());
    c.c.iter()
        .zip(pads)
        .map(|(s, p)| Ok(scalar(s)? - p))
        .collect()
}
pub fn prove_decryption(ad: [u8; 32], header: &Header, secret: Fr) -> Result<Decryption> {
    ensure!(verify_pop(ad, header)?, "invalid PoP");
    let v = point(&header.v, true)?;
    Ok(Decryption {
        k: pf(v * secret),
        proof: prove("VESS_DECRYPT_V1", ad, g(), v, secret),
    })
}
pub fn public_decrypt(
    ad: [u8; 32],
    header: &Header,
    c: &Component,
    proof: &Decryption,
) -> Result<Vec<Fr>> {
    ensure!(verify_pop(ad, header)?, "invalid PoP");
    let (v, pk, k) = (
        point(&header.v, true)?,
        point(&c.pk, true)?,
        point(&proof.k, true)?,
    );
    ensure!(
        verify("VESS_DECRYPT_V1", ad, g(), pk, v, k, &proof.proof)?,
        "invalid decryption proof"
    );
    let pads = pad(ad, c.recipient, pk, v, k, c.c.len());
    c.c.iter()
        .zip(pads)
        .map(|(s, p)| Ok(scalar(s)? - p))
        .collect()
}
pub fn batch_open(pairs: &[(Fr, Fr)], expected: &[Point], context: [u8; 32]) -> bool {
    if pairs.len() != expected.len() || pairs.is_empty() {
        return false;
    }
    let mut tr = Vec::new();
    tr.extend(tag("VESS_BATCH_OPEN_V1"));
    tr.extend(context);
    for ((v, r), c) in pairs.iter().zip(expected) {
        tr.extend(field_bytes(*v));
        tr.extend(field_bytes(*r));
        tr.extend(point_bytes(*c));
    }
    let digest = hash(&tr);
    let (mut v, mut r, mut c) = (Fr::zero(), Fr::zero(), Point::zero());
    for (index, ((a, b), e)) in pairs.iter().zip(expected).enumerate() {
        let mut d = digest.to_vec();
        d.extend(word(index as u64));
        let beta = Fr::from_be_bytes_mod_order(&hash(&d));
        v += *a * beta;
        r += *b * beta;
        c += *e * beta;
    }
    commit(v, r) == c
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn real_multi_recipient_encryption_and_proofs() -> Result<()> {
        let ad = tag("example-run");
        let keys = [random_scalar(), random_scalar(), random_scalar()];
        let messages: Vec<_> = keys
            .iter()
            .enumerate()
            .map(|(i, k)| {
                (
                    (i + 1) as u64,
                    g() * *k,
                    vec![
                        random_scalar(),
                        random_scalar(),
                        random_scalar(),
                        random_scalar(),
                    ],
                )
            })
            .collect();
        let ct = encrypt(ad, &messages)?;
        for (index, key) in keys.iter().enumerate() {
            assert_eq!(
                decrypt(ad, &ct.header, &ct.components[index], *key)?,
                messages[index].2
            );
            let dp = prove_decryption(ad, &ct.header, *key)?;
            assert_eq!(
                public_decrypt(ad, &ct.header, &ct.components[index], &dp)?,
                messages[index].2
            );
            assert!(
                public_decrypt(tag("different-run"), &ct.header, &ct.components[index], &dp)
                    .is_err()
            );
            let mut bad = dp.clone();
            bad.proof.s = sf(scalar(&bad.proof.s)? + Fr::from(1u64));
            assert!(public_decrypt(ad, &ct.header, &ct.components[index], &bad).is_err());
        }
        let mut bad = ct.header.clone();
        bad.pop.s = sf(scalar(&bad.pop.s)? + Fr::from(1u64));
        assert!(!verify_pop(ad, &bad)?);
        assert!(prove_decryption(ad, &bad, keys[0]).is_err());
        let mut bad = ct.components[0].clone();
        bad.c[0] = sf(scalar(&bad.c[0])? + Fr::from(1u64));
        assert_ne!(decrypt(ad, &ct.header, &bad, keys[0])?, messages[0].2);
        assert!(decrypt(ad, &ct.header, &ct.components[0], keys[1]).is_err());
        Ok(())
    }
    #[test]
    fn group_signatures_and_binding() -> Result<()> {
        assert!(point(&"ff".repeat(64), true).is_err());
        assert!(point(&"00".repeat(64), true).is_err());
        assert!(scalar(&"ff".repeat(32)).is_err());
        let key = random_scalar();
        let d = tag("signed");
        let sig = sign(key, d);
        assert!(verify_signature(g() * key, d, &sig)?);
        assert!(!verify_signature(g() * key, tag("changed"), &sig)?);
        let v = random_scalar();
        let r = random_scalar();
        assert_eq!(point(&pf(commit(v, r)), false)?, commit(v, r));
        assert!(batch_open(&[(v, r)], &[commit(v, r)], d));
        assert!(!batch_open(&[(v + Fr::from(1u64), r)], &[commit(v, r)], d));
        assert!(weights(&[Fr::from(1u64), Fr::from(1u64)]).is_err());
        Ok(())
    }
}
