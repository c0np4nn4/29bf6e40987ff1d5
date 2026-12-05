
pub const P: u64 = 4_611_686_018_427_377_339;  
pub const Q: u64 = 2_305_843_009_213_688_669;  
pub const G: u64 = 4;
pub const H: u64 = 9;

fn mulmod(a: u64, b: u64, m: u64) -> u64 {
    ((a as u128 * b as u128) % m as u128) as u64
}

pub fn powmod(mut b: u64, mut e: u64, m: u64) -> u64 {
    let mut r = 1u64;
    b %= m;
    while e > 0 {
        if e & 1 == 1 {
            r = mulmod(r, b, m);
        }
        b = mulmod(b, b, m);
        e >>= 1;
    }
    r
}

fn addq(a: u64, b: u64) -> u64 {
    ((a as u128 + b as u128) % Q as u128) as u64
}
fn subq(a: u64, b: u64) -> u64 {
    addq(a, Q - b % Q)
}
fn mulq(a: u64, b: u64) -> u64 {
    mulmod(a, b, Q)
}
fn invq(a: u64) -> u64 {
    powmod(a, Q - 2, Q)
}

pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Self {
        Rng(seed)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn scalar(&mut self) -> u64 {
        self.next() % Q
    }
}

fn bev(c: &[Vec<u64>], z: u64, x: u64) -> u64 {
    let mut acc = 0u64;
    let mut zk = 1u64;
    for row in c {
        let mut xl = 1u64;
        for &a in row {
            acc = addq(acc, mulq(mulq(a, zk), xl));
            xl = mulq(xl, x % Q);
        }
        zk = mulq(zk, z % Q);
    }
    acc
}

fn cev(cm: &[Vec<u64>], z: u64, x: u64) -> u64 {
    let mut acc = 1u64;
    let mut zk = 1u64;
    for row in cm {
        let mut xl = 1u64;
        for &c in row {
            acc = mulmod(acc, powmod(c, mulq(zk, xl), P), P);
            xl = mulq(xl, x % Q);
        }
        zk = mulq(zk, z % Q);
    }
    acc
}

pub fn add(a: u64, b: u64) -> u64 {
    addq(a, b)
}
pub fn sub(a: u64, b: u64) -> u64 {
    subq(a, b)
}

pub fn random_state(rng: &mut Rng, kd: usize, t: usize) -> (Vec<Vec<u64>>, Vec<Vec<u64>>) {
    let a: Vec<Vec<u64>> = (0..kd).map(|_| (0..t).map(|_| rng.scalar()).collect()).collect();
    let m: Vec<Vec<u64>> = (0..kd).map(|_| (0..t).map(|_| rng.scalar()).collect()).collect();
    (a, m)
}

pub fn share(a: &[Vec<u64>], m: &[Vec<u64>], i: u64) -> (u64, u64) {
    (bev(a, 0, i), bev(m, 0, i))
}

pub fn partial(a: &[Vec<u64>], m: &[Vec<u64>], z: u64, i: u64) -> (u64, u64) {
    (bev(a, z, i), bev(m, z, i))
}

pub fn combine(zs: &[u64], parts: &[(u64, u64)]) -> (u64, u64) {
    let (mut v, mut rho) = (0u64, 0u64);
    for (j, &zj) in zs.iter().enumerate() {
        let (mut num, mut den) = (1u64, 1u64);
        for (k, &zk) in zs.iter().enumerate() {
            if k != j {
                num = mulq(num, subq(0, zk));
                den = mulq(den, subq(zj, zk));
            }
        }
        let l = mulq(num, invq(den));
        v = addq(v, mulq(l, parts[j].0));
        rho = addq(rho, mulq(l, parts[j].1));
    }
    (v, rho)
}

pub fn evaluation_commitment(a: &[Vec<u64>], m: &[Vec<u64>], i: u64) -> u64 {
    let cm: Vec<Vec<u64>> = a
        .iter()
        .zip(m)
        .map(|(ra, rm)| ra.iter().zip(rm).map(|(&x, &y)| mulmod(powmod(G, x, P), powmod(H, y, P), P)).collect())
        .collect();
    cev(&cm, 0, i)
}

pub fn verify_commitment(expected: u64, v: u64, rho: u64) -> bool {
    v < Q && rho < Q && mulmod(powmod(G, v, P), powmod(H, rho, P), P) == expected
}

pub fn verify_share(a: &[Vec<u64>], m: &[Vec<u64>], i: u64, v: u64, rho: u64) -> bool {
    verify_commitment(evaluation_commitment(a, m, i), v, rho)
}

pub fn reissue_check(i: u64) -> bool {
    let (kd, t) = (2usize, 8usize);
    let mut rng = Rng::new(7);
    let a: Vec<Vec<u64>> = (0..kd).map(|_| (0..t).map(|_| rng.scalar()).collect()).collect();
    let m: Vec<Vec<u64>> = (0..kd).map(|_| (0..t).map(|_| rng.scalar()).collect()).collect();
    let cm: Vec<Vec<u64>> = (0..kd)
        .map(|k| (0..t).map(|l| mulmod(powmod(G, a[k][l], P), powmod(H, m[k][l], P), P)).collect())
        .collect();
    let z = [1u64, 2, 3, 4];
    let answering = [1usize, 3];  
    for &j in &answering {
        let (vj, rj) = (bev(&a, z[j], i), bev(&m, z[j], i));
        if mulmod(powmod(G, vj, P), powmod(H, rj, P), P) != cev(&cm, z[j], i) {
            return false;
        }
    }
    let (z1, z2) = (z[answering[0]], z[answering[1]]);
    let l1 = mulq(z2, invq(subq(z2, z1)));
    let l2 = mulq(z1, invq(subq(z1, z2)));
    let v = addq(mulq(l1, bev(&a, z1, i)), mulq(l2, bev(&a, z2, i)));
    let rho = addq(mulq(l1, bev(&m, z1, i)), mulq(l2, bev(&m, z2, i)));
    let lhs = mulmod(powmod(G, v, P), powmod(H, rho, P), P);
    lhs == cev(&cm, 0, i) && v == bev(&a, 0, i)
}
