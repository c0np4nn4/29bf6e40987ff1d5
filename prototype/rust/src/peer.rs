use crate::crypto::{bytes32, hash};
use anyhow::{ensure, Context, Result};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
    ClientConfig, ClientConnection, RootCertStore, StreamOwned,
};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    net::TcpStream,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};
#[derive(Default)]
pub struct Traffic {
    pub tx: AtomicU64,
    pub rx: AtomicU64,
    pub app_tx: AtomicU64,
    pub app_rx: AtomicU64,
    pub requests: AtomicU64,
}
struct Socket {
    socket: TcpStream,
    stats: Arc<Traffic>,
}
impl Read for Socket {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.socket.read(b)?;
        self.stats.rx.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}
impl Write for Socket {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.socket.write(b)?;
        self.stats.tx.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.socket.flush()
    }
}
pub struct Peers {
    pub entries: Mutex<BTreeMap<String, Value>>,
    config: Arc<ClientConfig>,
    pub stats: Arc<Traffic>,
}
impl Peers {
    pub fn new(cfg: &Value) -> Result<Self> {
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(fs::read(
            cfg["ca"].as_str().context("ca")?,
        )?))?;
        let config = ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
            .with_root_certificates(roots)
            .with_client_auth_cert(
                vec![CertificateDer::from(fs::read(
                    cfg["certificate"].as_str().context("cert")?,
                )?)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(
                    cfg["key"].as_str().context("key")?,
                )?)),
            )?;
        Ok(Self {
            entries: Mutex::new(BTreeMap::new()),
            config: Arc::new(config),
            stats: Arc::new(Traffic::default()),
        })
    }
    pub fn install(&self, entries: &Value) -> Result<Value> {
        for e in entries.as_array().context("peers")? {
            let key = format!(
                "{}-{}",
                e["role"].as_str().context("role")?,
                e["id"].as_u64().context("id")?
            );
            bytes32(e["fingerprint"].as_str().context("pin")?)?;
            self.entries.lock().unwrap().insert(key, e.clone());
        }
        Ok(json!(true))
    }
    pub fn get(&self, key: &str) -> Result<Value> {
        self.entries
            .lock()
            .unwrap()
            .get(key)
            .cloned()
            .context("unconfigured peer")
    }
    pub fn identity(&self, pin: [u8; 32]) -> Option<Value> {
        self.entries
            .lock()
            .unwrap()
            .values()
            .find(|v| bytes32(v["fingerprint"].as_str().unwrap_or("")).ok() == Some(pin))
            .cloned()
    }
    pub fn call(&self, key: &str, request: Value) -> Result<Value> {
        let peer = self.get(key)?;
        let raw = TcpStream::connect_timeout(
            &peer["address"].as_str().context("address")?.parse()?,
            Duration::from_secs(5),
        )?;
        raw.set_nodelay(true)?;
        raw.set_read_timeout(Some(Duration::from_secs(180)))?;
        let mut conn =
            ClientConnection::new(self.config.clone(), ServerName::try_from("localhost")?)?;
        let mut socket = Socket {
            socket: raw,
            stats: self.stats.clone(),
        };
        while conn.is_handshaking() {
            conn.complete_io(&mut socket)?;
        }
        ensure!(
            hash(conn.peer_certificates().context("server certificate")?[0].as_ref())
                == bytes32(peer["fingerprint"].as_str().context("pin")?)?,
            "peer server pin"
        );
        let mut stream = StreamOwned::new(conn, socket);
        let data = serde_json::to_vec(&request)?;
        stream.write_all(&(data.len() as u32).to_be_bytes())?;
        stream.write_all(&data)?;
        stream.flush()?;
        self.stats
            .app_tx
            .fetch_add((data.len() + 4) as u64, Ordering::Relaxed);
        self.stats.requests.fetch_add(1, Ordering::Relaxed);
        let mut len = [0; 4];
        stream.read_exact(&mut len)?;
        let n = u32::from_be_bytes(len) as usize;
        ensure!(n <= 128 * 1024 * 1024, "peer frame");
        let mut data = vec![0; n];
        stream.read_exact(&mut data)?;
        self.stats
            .app_rx
            .fetch_add((n + 4) as u64, Ordering::Relaxed);
        let result: Value = serde_json::from_slice(&data)?;
        ensure!(result["ok"] == true, "peer error: {}", result["error"]);
        Ok(result["result"].clone())
    }
    pub fn metrics(&self) -> Value {
        let s = &self.stats;
        json!({"tls_tx_bytes":s.tx.load(Ordering::Relaxed),"tls_rx_bytes":s.rx.load(Ordering::Relaxed),"application_request_bytes":s.app_tx.load(Ordering::Relaxed),"application_response_bytes":s.app_rx.load(Ordering::Relaxed),"requests":s.requests.load(Ordering::Relaxed)})
    }
}
