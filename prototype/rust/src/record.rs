use crate::{crypto::*, merkle};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct Record {
    pub source: String,
    pub nonce: String,
    pub format: u64,
    pub dealer: u64,
    pub recipient: u64,
    pub row_hash: String,
    pub evaluation: String,
    pub generation: u64,
    pub header: Header,
    pub component: Component,
    pub signature: Signature,
}
pub fn row_hash(row: &[Point]) -> [u8; 32] {
    let mut b = tag("VESS_ROW_V1").to_vec();
    b.extend(word(row.len() as u64));
    for p in row {
        b.extend(point_bytes(*p));
    }
    hash(&b)
}
pub fn header_hash(h: &Header) -> Result<[u8; 32]> {
    let mut b = Vec::new();
    for s in [&h.v, &h.vp, &h.pop.a, &h.pop.b] {
        let raw = hex::decode(s.trim_start_matches("0x"))?;
        ensure!(raw.len() == 64, "header point encoding");
        b.extend(raw);
    }
    b.extend(bytes32(&h.pop.s)?);
    Ok(hash(&b))
}
pub fn cipher_hash(c: &Component) -> Result<[u8; 32]> {
    let mut b = word(c.c.len() as u64).to_vec();
    for x in &c.c {
        b.extend(bytes32(x)?);
    }
    Ok(hash(&b))
}
impl Record {
    pub fn ad(&self) -> Result<[u8; 32]> {
        ensure!(
            self.format <= 1 && self.dealer > 0 && self.recipient > 0,
            "invalid record identifiers"
        );
        let mut b = tag("VESS_RECORD_AD_V1").to_vec();
        b.extend(bytes32(&self.source)?);
        b.extend(bytes32(&self.nonce)?);
        b.extend(word(self.format));
        b.extend(word(self.dealer));
        b.extend(word(self.recipient));
        b.extend(bytes32(&self.row_hash)?);
        b.extend(point_bytes(point(&self.evaluation, false)?));
        Ok(hash(&b))
    }
    pub fn digest(&self) -> Result<[u8; 32]> {
        ensure!(
            self.component.recipient == self.recipient && self.component.c.len() == 2,
            "record component binding"
        );
        let mut b = tag("VESS_RECORD_SIGNATURE_V1").to_vec();
        b.extend(self.ad()?);
        b.extend(point_bytes(point(&self.component.pk, true)?));
        b.extend(header_hash(&self.header)?);
        b.extend(cipher_hash(&self.component)?);
        b.extend(word(self.generation));
        Ok(hash(&b))
    }
    pub fn verify(&self, pk: Point) -> Result<bool> {
        verify_signature(pk, self.digest()?, &self.signature)
    }
}
#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct ArchivedRecord {
    pub record: Record,
    pub opening: merkle::Opening,
    pub blob: crate::blob::BlobProof,
}
impl ArchivedRecord {
    pub fn authenticated(
        &self,
        expected_blob_hash: &str,
        expected_digest: [u8; 32],
        signer: Point,
    ) -> Result<bool> {
        Ok(self.blob.versioned_hash == expected_blob_hash
            && crate::blob::verify(&self.blob)?
            && self.record.digest()? == expected_digest
            && self.record.verify(signer)?
            && merkle::verify(
                bytes32(&self.blob.y)?,
                &self.record.digest()?,
                &self.opening,
            )?)
    }
}
