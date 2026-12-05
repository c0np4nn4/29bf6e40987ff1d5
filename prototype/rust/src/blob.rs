use anyhow::{ensure, Result};
use c_kzg::{ethereum_kzg_settings, Blob, Bytes32, Bytes48};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BlobProof {
    pub blob: String,
    pub commitment: String,
    pub proof: String,
    pub blob_proof: String,
    pub versioned_hash: String,
    pub z: String,
    pub y: String,
}
pub fn create(root: &[u8; 32], body: &[u8]) -> Result<BlobProof> {
    ensure!(body.len() + 8 <= 4095 * 31, "blob capacity");
    let mut bytes = vec![0u8; 131072];
    bytes[..32].copy_from_slice(root);
    let mut data = (body.len() as u64).to_be_bytes().to_vec();
    data.extend(body);
    for (i, chunk) in data.chunks(31).enumerate() {
        bytes[(i + 1) * 32 + 1..(i + 1) * 32 + 1 + chunk.len()].copy_from_slice(chunk);
    }
    let blob = Blob::from_bytes(&bytes)?;
    let settings = ethereum_kzg_settings(0);
    let commitment = settings.blob_to_kzg_commitment(&blob)?.to_bytes();
    let mut z = [0; 32];
    z[31] = 1;
    let z = Bytes32::from_bytes(&z)?;
    let (proof, y) = settings.compute_kzg_proof(&blob, &z)?;
    ensure!(y.as_ref() == root, "blob first evaluation is not root");
    let proof = proof.to_bytes();
    let bp = settings
        .compute_blob_kzg_proof(&blob, &commitment)?
        .to_bytes();
    ensure!(
        settings.verify_kzg_proof(&commitment, &z, &y, &proof)?,
        "KZG self check"
    );
    let mut vh: [u8; 32] = Sha256::digest(commitment.as_ref()).into();
    vh[0] = 1;
    Ok(BlobProof {
        blob: hex::encode(bytes),
        commitment: hex::encode(commitment.as_ref()),
        proof: hex::encode(proof.as_ref()),
        blob_proof: hex::encode(bp.as_ref()),
        versioned_hash: hex::encode(vh),
        z: hex::encode(z.as_ref()),
        y: hex::encode(y.as_ref()),
    })
}
pub fn verify(p: &BlobProof) -> Result<bool> {
    let c = Bytes48::from_bytes(&hex::decode(&p.commitment)?)?;
    let z = Bytes32::from_bytes(&hex::decode(&p.z)?)?;
    let y = Bytes32::from_bytes(&hex::decode(&p.y)?)?;
    let proof = Bytes48::from_bytes(&hex::decode(&p.proof)?)?;
    let mut vh: [u8; 32] = Sha256::digest(c.as_ref()).into();
    vh[0] = 1;
    Ok(hex::encode(vh) == p.versioned_hash
        && ethereum_kzg_settings(0).verify_kzg_proof(&c, &z, &y, &proof)?)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn real_blob_root_and_tampering() -> Result<()> {
        let mut root = [0u8; 32];
        root[31] = 91;
        let p = create(&root, b"authenticated record bytes")?;
        assert!(verify(&p)?);
        let mut wrong = p.clone();
        wrong.y = "00".repeat(32);
        assert!(!verify(&wrong)?);
        Ok(())
    }
}

pub fn body(p: &BlobProof) -> Result<Vec<u8>> {
    ensure!(verify(p)? && p.z == format!("{:064x}", 1), "blob opening");
    let bytes = hex::decode(&p.blob)?;
    let blob = Blob::from_bytes(&bytes)?;
    let commitment = Bytes48::from_bytes(&hex::decode(&p.commitment)?)?;
    ensure!(
        ethereum_kzg_settings(0).verify_blob_kzg_proof(
            &blob,
            &commitment,
            &Bytes48::from_bytes(&hex::decode(&p.blob_proof)?)?
        )?,
        "full blob proof"
    );
    ensure!(bytes[..32] == hex::decode(&p.y)?, "blob root");
    let mut data = Vec::new();
    for chunk in bytes[32..].chunks_exact(32) {
        ensure!(chunk[0] == 0, "payload field encoding");
        data.extend(&chunk[1..]);
    }
    let n = u64::from_be_bytes(data[..8].try_into()?) as usize;
    ensure!(n <= data.len() - 8, "payload length");
    ensure!(data[8 + n..].iter().all(|b| *b == 0), "blob padding");
    Ok(data[8..8 + n].to_vec())
}
