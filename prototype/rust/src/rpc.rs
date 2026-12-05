use crate::crypto;
use anyhow::{ensure, Result};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicU64, Ordering};
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};
static RX: AtomicU64 = AtomicU64::new(0);
static TX: AtomicU64 = AtomicU64::new(0);
static CALLS: AtomicU64 = AtomicU64::new(0);
pub fn stats() -> Value {
    json!({"http_rx_bytes":RX.load(Ordering::Relaxed),"http_tx_bytes":TX.load(Ordering::Relaxed),"rpc_calls":CALLS.load(Ordering::Relaxed)})
}
#[derive(Clone, serde::Serialize, serde::Deserialize, Default, Debug)]
pub struct LedgerEndpoint {
    pub address: String,
    pub contract: String,
}
impl LedgerEndpoint {
    pub fn call_batch(&self, method: &str, args: &[Vec<[u8; 32]>]) -> Result<Vec<Vec<u8>>> {
        ensure!(
            !self.address.is_empty() && !self.contract.is_empty(),
            "ledger not configured"
        );
        let selector = &crypto::hash(method.as_bytes())[..4];
        let requests:Vec<_>=args.iter().enumerate().map(|(i,words)| {let mut data=selector.to_vec();for w in words {data.extend(w);}json!({"jsonrpc":"2.0","id":i,"method":"eth_call","params":[{"to":self.contract,"data":format!("0x{}",hex::encode(data))},"latest"]})}).collect();
        let body = serde_json::to_vec(&requests)?;
        let mut socket = TcpStream::connect(&self.address)?;
        socket.set_read_timeout(Some(Duration::from_secs(120)))?;
        let header=format!("POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",self.address,body.len());
        socket.write_all(header.as_bytes())?;
        socket.write_all(&body)?;
        TX.fetch_add((header.len() + body.len()) as u64, Ordering::Relaxed);
        CALLS.fetch_add(args.len() as u64, Ordering::Relaxed);
        let mut response = Vec::new();
        socket.read_to_end(&mut response)?;
        RX.fetch_add(response.len() as u64, Ordering::Relaxed);
        let split = response
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| anyhow::anyhow!("invalid HTTP response"))?;
        let header = std::str::from_utf8(&response[..split])?;
        ensure!(
            header.starts_with("HTTP/1.1 200"),
            "RPC HTTP status: {}",
            header
        );
        let data = &response[split + 4..];
        let responses: Vec<Value> = serde_json::from_slice(data)?;
        let mut result = vec![Vec::new(); args.len()];
        for x in responses {
            ensure!(x.get("error").is_none(), "eth_call: {}", x);
            let id = x["id"].as_u64().unwrap() as usize;
            ensure!(id < result.len(), "RPC id");
            result[id] = hex::decode(x["result"].as_str().unwrap().trim_start_matches("0x"))?;
        }
        Ok(result)
    }
    pub fn call(&self, method: &str, args: Vec<[u8; 32]>) -> Result<Vec<u8>> {
        Ok(self.call_batch(method, &[args])?.remove(0))
    }
    pub fn truth(&self, method: &str, args: Vec<[u8; 32]>) -> Result<bool> {
        let result = self.call(method, args)?;
        Ok(result.len() == 32 && result[31] == 1 && result[..31].iter().all(|x| *x == 0))
    }
    pub fn require_all(&self, method: &str, nonce: [u8; 32], ids: &[u64]) -> Result<()> {
        if ids.is_empty() {
            return Ok(());
        }
        for batch in ids.chunks(128) {
            let args: Vec<_> = batch
                .iter()
                .map(|i| vec![nonce, crypto::word(*i)])
                .collect();
            for x in self.call_batch(method, &args)? {
                ensure!(
                    x.len() == 32 && x[31] == 1 && x[..31].iter().all(|x| *x == 0),
                    "ledger refused release/delivery"
                );
            }
        }
        Ok(())
    }
}
