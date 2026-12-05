use anyhow::{bail, ensure, Result};
use serde_json::{Map, Value};
pub const CAPACITY: usize = 4095 * 31 - 8;
fn length(n: usize, out: &mut Vec<u8>) -> Result<()> {
    ensure!(n <= u32::MAX as usize, "length");
    out.extend((n as u32).to_be_bytes());
    Ok(())
}
fn put(v: &Value, out: &mut Vec<u8>) -> Result<()> {
    match v {
        Value::Null => out.push(0),
        Value::Bool(b) => out.push(if *b { 2 } else { 1 }),
        Value::Number(n) => {
            out.push(3);
            out.extend(
                n.as_u64()
                    .ok_or_else(|| anyhow::anyhow!("unsigned integer"))?
                    .to_be_bytes(),
            );
        }
        Value::String(s) => {
            let hex = s.len() >= 64
                && s.len() % 2 == 0
                && s.bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
            out.push(if hex { 5 } else { 4 });
            let bytes = if hex {
                hex::decode(s)?
            } else {
                s.as_bytes().to_vec()
            };
            length(bytes.len(), out)?;
            out.extend(bytes);
        }
        Value::Array(a) => {
            out.push(6);
            length(a.len(), out)?;
            for v in a {
                put(v, out)?;
            }
        }
        Value::Object(m) => {
            out.push(7);
            length(m.len(), out)?;
            for (k, v) in m {
                put(&Value::String(k.clone()), out)?;
                put(v, out)?;
            }
        }
    }
    Ok(())
}
pub fn encode(v: &Value) -> Result<Vec<u8>> {
    let mut out = b"VESSBIN1".to_vec();
    put(v, &mut out)?;
    Ok(out)
}
fn take<'a>(b: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    ensure!(b.len() >= n, "truncated payload");
    let (v, rest) = b.split_at(n);
    *b = rest;
    Ok(v)
}
fn n(b: &mut &[u8]) -> Result<usize> {
    Ok(u32::from_be_bytes(take(b, 4)?.try_into()?) as usize)
}
fn get(b: &mut &[u8], depth: usize) -> Result<Value> {
    ensure!(depth < 64, "payload depth");
    Ok(match take(b, 1)?[0] {
        0 => Value::Null,
        1 => Value::Bool(false),
        2 => Value::Bool(true),
        3 => Value::from(u64::from_be_bytes(take(b, 8)?.try_into()?)),
        t @ (4 | 5) => {
            let len = n(b)?;
            let bytes = take(b, len)?;
            Value::String(if t == 5 {
                hex::encode(bytes)
            } else {
                std::str::from_utf8(bytes)?.into()
            })
        }
        6 => {
            let count = n(b)?;
            ensure!(count <= b.len(), "array length");
            let mut a = Vec::new();
            for _ in 0..count {
                a.push(get(b, depth + 1)?);
            }
            Value::Array(a)
        }
        7 => {
            let count = n(b)?;
            ensure!(count <= b.len() / 2, "map length");
            let mut m = Map::new();
            for _ in 0..count {
                let k = get(b, depth + 1)?
                    .as_str()
                    .ok_or_else(|| anyhow::anyhow!("map key"))?
                    .to_owned();
                ensure!(!m.contains_key(&k), "duplicate key");
                m.insert(k, get(b, depth + 1)?);
            }
            Value::Object(m)
        }
        _ => bail!("payload tag"),
    })
}
pub fn decode(bytes: &[u8]) -> Result<Value> {
    let mut b = bytes;
    ensure!(take(&mut b, 8)? == b"VESSBIN1", "payload version");
    let v = get(&mut b, 0)?;
    ensure!(b.is_empty(), "trailing payload");
    ensure!(encode(&v)? == bytes, "noncanonical payload");
    Ok(v)
}
pub fn state_chunks(st: &crate::state::PublicState) -> Result<(Vec<Vec<u8>>, Vec<[u8; 32]>)> {
    let bytes = encode(&serde_json::to_value(st)?)?;
    let chunks: Vec<Vec<u8>> = bytes.chunks(CAPACITY).map(|x| x.to_vec()).collect();
    let roots = chunks
        .iter()
        .map(|b| Ok(crate::merkle::Tree::new(&[crate::crypto::hash(b).to_vec()])?.root()))
        .collect::<Result<Vec<_>>>()?;
    Ok((chunks, roots))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_roundtrip() {
        let v = serde_json::json!({"a":[null,true,5,"00".repeat(32)],"z":"hello"});
        let b = encode(&v).unwrap();
        assert_eq!(decode(&b).unwrap(), v);
        let mut bad = b.clone();
        bad.push(0);
        assert!(decode(&bad).is_err());
        assert!(decode(&b[..b.len() - 1]).is_err());
    }
}
