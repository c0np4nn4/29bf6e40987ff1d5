mod actor;
mod blob;
mod crypto;
mod encoding;
mod merkle;
mod peer;
mod record;
mod rpc;
mod state;
mod transport;
use anyhow::{bail, Result};
use ark_bn254::Fr;
use serde_json::{json, Value};
use std::io::{self, BufRead};
fn command(v: Value) -> Result<Value> {
    match v["op"].as_str().unwrap_or("") {
        "vectors" => {
            let sk = Fr::from(42u64);
            let ad = crypto::tag("cross-language-vector");
            let messages = vec![(
                7,
                crypto::g() * sk,
                vec![Fr::from(123u64), Fr::from(456u64)],
            )];
            let ct = crypto::encrypt(ad, &messages)?;
            let dec = crypto::prove_decryption(ad, &ct.header, sk)?;
            let digest = crypto::tag("cross-language-signature");
            Ok(
                json!({"ad":hex::encode(ad),"ciphertext":ct,"decryption":dec,"expected":["123","456"],"commitment":crypto::pf(crypto::commit(Fr::from(123u64),Fr::from(456u64))),"h":crypto::pf(crypto::h()),"signature":crypto::sign(sk,digest),"signer":crypto::pf(crypto::g()*sk),"digest":hex::encode(digest)}),
            )
        }
        "screen_evaluations" => {
            use ark_ff::{PrimeField, Zero};
            let target: state::PublicState = serde_json::from_value(v["target"].clone())?;
            let source: Option<state::PublicState> = serde_json::from_value(v["source"].clone())?;
            let dealer = v["dealer"].as_u64().unwrap();
            let row = target.token_row(dealer, source.as_ref())?;
            let records: Vec<record::Record> = serde_json::from_value(v["records"].clone())?;
            let mut transcript = crypto::tag("VESS_EVALUATION_BATCH_V1").to_vec();
            transcript.extend(crypto::bytes32(&target.row_roots[dealer as usize - 1])?);
            transcript.extend(if let Some(s) = source {
                crypto::bytes32(&s.row_roots[dealer as usize - 1])?
            } else {
                [0; 32]
            });
            for r in &records {
                anyhow::ensure!(
                    r.dealer == dealer && r.nonce == target.nonce,
                    "batch record context"
                );
                transcript.extend(crypto::word(r.recipient));
                transcript.extend(crypto::point_bytes(crypto::point(&r.evaluation, false)?));
            }
            let base = crypto::hash(&transcript);
            let mut lhs = crypto::Point::zero();
            let mut scalars = vec![Fr::zero(); row.len()];
            for (index, r) in records.iter().enumerate() {
                let mut tr = base.to_vec();
                tr.extend(crypto::word(index as u64));
                let beta = Fr::from_be_bytes_mod_order(&crypto::hash(&tr));
                lhs += crypto::point(&r.evaluation, false)? * beta;
                let mut power = Fr::from(1u64);
                for c in &mut scalars {
                    *c += beta * power;
                    power *= Fr::from(r.recipient);
                }
            }
            let rhs = row
                .iter()
                .zip(scalars)
                .fold(crypto::Point::zero(), |sum, (p, s)| sum + *p * s);
            Ok(json!({"valid":lhs==rhs,"records":records.len(),"degree":row.len()}))
        }
        "trace" => {
            use ark_ff::Zero;
            let row: Vec<String> = serde_json::from_value(v["row"].clone())?;
            let row = state::decode_points(&row)?;
            let i = Fr::from(v["recipient"].as_u64().unwrap());
            let mut power = Fr::from(1u64);
            let mut trace = vec![crypto::Point::zero()];
            for c in row {
                trace.push(*trace.last().unwrap() + c * power);
                power *= i;
            }
            if let Some(offset) = v["offset"].as_u64() {
                let at = v["offset_at"].as_u64().unwrap_or(trace.len() as u64 - 1) as usize;
                for p in &mut trace[at..] {
                    *p += crypto::g() * Fr::from(offset);
                }
            }
            let tree = state::point_tree(&trace)?;
            Ok(
                json!({"values":trace.iter().map(|p|crypto::pf(*p)).collect::<Vec<_>>(),"root":hex::encode(tree.root()),"openings":(0..trace.len()).map(|i|tree.opening(i)).collect::<Vec<_>>()}),
            )
        }
        "token_row" => {
            let target: state::PublicState = serde_json::from_value(v["target"].clone())?;
            let source: Option<state::PublicState> = serde_json::from_value(v["source"].clone())?;
            Ok(json!(target
                .token_row(v["dealer"].as_u64().unwrap(), source.as_ref())?
                .iter()
                .map(|p| crypto::pf(*p))
                .collect::<Vec<_>>()))
        }
        "merkle" => {
            let values: Vec<Vec<u8>> = v["values"]
                .as_array()
                .ok_or_else(|| anyhow::anyhow!("values"))?
                .iter()
                .map(|v| Ok(hex::decode(v.as_str().unwrap_or(""))?))
                .collect::<Result<_>>()?;
            let tree = merkle::Tree::new(&values)?;
            Ok(
                json!({"root":hex::encode(tree.root()),"openings":(0..values.len()).map(|i|tree.opening(i)).collect::<Vec<_>>()}),
            )
        }
        "encode_payload" => {
            let data = encoding::encode(&v["value"])?;
            Ok(
                json!({"bytes":hex::encode(&data),"length":data.len(),"capacity":encoding::CAPACITY}),
            )
        }
        "decode_payload" => encoding::decode(&hex::decode(v["bytes"].as_str().unwrap_or(""))?),
        "state_blobs" => {
            let st: state::PublicState = serde_json::from_value(v["state"].clone())?;
            let (chunks, roots) = encoding::state_chunks(&st)?;
            let blobs = chunks
                .iter()
                .zip(roots)
                .map(|(c, r)| blob::create(&r, c))
                .collect::<Result<Vec<_>>>()?;
            Ok(json!({"blobs":blobs,"payload_bytes":chunks.iter().map(Vec::len).sum::<usize>()}))
        }
        "blob" => Ok(serde_json::to_value(blob::create(
            &crypto::bytes32(v["root"].as_str().unwrap_or(""))?,
            &hex::decode(v["body"].as_str().unwrap_or(""))?,
        )?)?),
        "verify_blob" => {
            Ok(json!({"valid":blob::verify(&serde_json::from_value(v["proof"].clone())?)?}))
        }
        _ => bail!("unknown command"),
    }
}
fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("serve") {
        return transport::serve(std::path::Path::new(&args[2]));
    }
    let mut actor = if args.get(1).map(String::as_str) == Some("actor") {
        Some(actor::Actor::open(
            std::path::Path::new(&args[2]),
            &args[3],
            args[4].parse()?,
        )?)
    } else {
        None
    };
    for line in io::stdin().lock().lines() {
        let line = line?;
        let result = serde_json::from_str(&line)
            .map_err(anyhow::Error::from)
            .and_then(|v| {
                if let Some(a) = actor.as_mut() {
                    a.command(v)
                } else {
                    command(v)
                }
            });
        println!(
            "{}",
            match result {
                Ok(v) => json!({"ok":true,"result":v}),
                Err(e) => json!({"ok":false,"error":e.to_string()}),
            }
        );
    }
    Ok(())
}
