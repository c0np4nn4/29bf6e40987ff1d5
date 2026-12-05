use crate::crypto::{field_bytes, hash, word, Scalar};
use anyhow::{ensure, Result};
use ark_ff::PrimeField;
use serde::{Deserialize, Serialize};

pub fn mh(data: &[u8]) -> [u8; 32] {
    field_bytes(Scalar::from_be_bytes_mod_order(&hash(data)))
}
pub fn leaf(index: usize, value: &[u8]) -> [u8; 32] {
    let mut b = vec![0];
    b.extend(word(index as u64));
    b.extend(value);
    mh(&b)
}
pub fn node(left: [u8; 32], right: [u8; 32]) -> [u8; 32] {
    let mut b = vec![1];
    b.extend(left);
    b.extend(right);
    mh(&b)
}
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Opening {
    pub index: usize,
    pub count: usize,
    pub siblings: Vec<String>,
}
pub struct Tree {
    pub levels: Vec<Vec<[u8; 32]>>,
}
impl Tree {
    pub fn new(values: &[Vec<u8>]) -> Result<Self> {
        ensure!(!values.is_empty(), "empty Merkle tree");
        let mut levels = vec![values
            .iter()
            .enumerate()
            .map(|(i, v)| leaf(i, v))
            .collect::<Vec<_>>()];
        while levels.last().unwrap().len() > 1 {
            let p = levels.last().unwrap();
            levels.push(
                (0..p.len())
                    .step_by(2)
                    .map(|i| node(p[i], p[(i + 1).min(p.len() - 1)]))
                    .collect(),
            );
        }
        Ok(Self { levels })
    }
    pub fn root(&self) -> [u8; 32] {
        *self.levels.last().unwrap().first().unwrap()
    }
    pub fn opening(&self, mut index: usize) -> Opening {
        let start = index;
        let mut siblings = Vec::new();
        for level in &self.levels[..self.levels.len() - 1] {
            siblings.push(hex::encode(level[(index ^ 1).min(level.len() - 1)]));
            index /= 2;
        }
        Opening {
            index: start,
            count: self.levels[0].len(),
            siblings,
        }
    }
}
pub fn verify(root: [u8; 32], value: &[u8], proof: &Opening) -> Result<bool> {
    if proof.count == 0 || proof.index >= proof.count {
        return Ok(false);
    }
    let depth = (usize::BITS - (proof.count - 1).leading_zeros()) as usize;
    if depth != proof.siblings.len() {
        return Ok(false);
    }
    let mut h = leaf(proof.index, value);
    let mut index = proof.index;
    for item in &proof.siblings {
        let other = crate::crypto::bytes32(item)?;
        h = if index % 2 == 0 {
            node(h, other)
        } else {
            node(other, h)
        };
        index /= 2;
    }
    Ok(h == root)
}
