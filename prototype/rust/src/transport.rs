use crate::actor::Actor;
use crate::crypto::{bytes32, hash};
use anyhow::{ensure, Context, Result};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    server::WebPkiClientVerifier,
    RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
#[derive(Default)]
struct Counters {
    read: AtomicU64,
    written: AtomicU64,
    requests: AtomicU64,
    errors: AtomicU64,
    ns: AtomicU64,
}
struct Counted {
    socket: TcpStream,
    counters: Arc<Counters>,
}
impl Read for Counted {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let n = self.socket.read(b)?;
        self.counters.read.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
}
impl Write for Counted {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.socket.write(b)?;
        self.counters.written.fetch_add(n as u64, Ordering::Relaxed);
        Ok(n)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.socket.flush()
    }
}
enum Service {
    Actor(Actor),
    Archive(PathBuf),
}
fn archive_key(v: &Value) -> Result<String> {
    let nonce = v["nonce"].as_str().context("nonce")?;
    bytes32(nonce)?;
    let i = v["recipient"].as_u64().context("recipient")?;
    let j = v["dealer"].as_u64().context("dealer")?;
    Ok(format!("{nonce}-{i}-{j}.json"))
}
impl Service {
    fn call(&mut self, v: Value) -> Result<Value> {
        match self {
            Service::Actor(a) => a.command(v),
            Service::Archive(dir) => match v["op"].as_str().unwrap_or("") {
                "put_state" => {
                    let state: crate::state::PublicState =
                        serde_json::from_value(v["state"].clone())?;
                    state.validate_anchored()?;
                    bytes32(&state.nonce)?;
                    let path = dir.join(format!("state-{}.json", state.nonce));
                    let data = serde_json::to_vec(&state)?;
                    if path.exists() {
                        ensure!(fs::read(path)? == data, "immutable public state conflict");
                    } else {
                        let temp = path.with_extension("next");
                        let mut f = fs::File::create(&temp)?;
                        f.write_all(&data)?;
                        f.sync_all()?;
                        fs::rename(temp, path)?;
                        fs::File::open(dir)?.sync_all()?;
                    }
                    Ok(json!({"stored_bytes":data.len()}))
                }
                "put_state_blobs" => {
                    let nonce = v["nonce"].as_str().context("nonce")?;
                    bytes32(nonce)?;
                    let data = serde_json::to_vec(&v["blobs"])?;
                    let path = dir.join(format!("state-blobs-{nonce}.json"));
                    if path.exists() {
                        ensure!(fs::read(path)? == data, "immutable state blobs");
                    } else {
                        let temp = path.with_extension("next");
                        let mut f = fs::File::create(&temp)?;
                        f.write_all(&data)?;
                        f.sync_all()?;
                        fs::rename(temp, path)?;
                        fs::File::open(dir)?.sync_all()?;
                    }
                    Ok(json!(true))
                }
                "get_state_blobs" => {
                    let nonce = v["nonce"].as_str().context("nonce")?;
                    bytes32(nonce)?;
                    Ok(serde_json::from_slice(&fs::read(
                        dir.join(format!("state-blobs-{nonce}.json")),
                    )?)?)
                }
                "get_state" => {
                    let nonce = v["nonce"].as_str().context("state nonce")?;
                    bytes32(nonce)?;
                    Ok(serde_json::from_slice(&fs::read(
                        dir.join(format!("state-{nonce}.json")),
                    )?)?)
                }
                "put_blob" => {
                    let versioned = v["versioned_hash"].as_str().context("blob hash")?;
                    bytes32(versioned)?;
                    let path = dir.join(format!("blob-{versioned}.json"));
                    let data = serde_json::to_vec(&v["blob"])?;
                    if path.exists() {
                        ensure!(fs::read(path)? == data, "blob conflict");
                    } else {
                        let mut f = fs::File::create(path)?;
                        f.write_all(&data)?;
                        f.sync_all()?;
                        fs::File::open(dir)?.sync_all()?;
                    }
                    Ok(json!(true))
                }
                "put" => {
                    let path = dir.join(archive_key(&v)?);
                    let data = serde_json::to_vec(&v["archived"])?;
                    if path.exists() {
                        ensure!(fs::read(path)? == data, "immutable archive conflict");
                    } else {
                        let temp = path.with_extension("next");
                        let mut f = fs::File::create(&temp)?;
                        f.write_all(&data)?;
                        f.sync_all()?;
                        fs::rename(temp, path)?;
                        fs::File::open(dir)?.sync_all()?;
                    }
                    Ok(json!({"stored_bytes":data.len()}))
                }
                "get" => {
                    let path = dir.join(archive_key(&v)?);
                    Ok(serde_json::from_slice(&fs::read(path)?)?)
                }
                _ => anyhow::bail!("archive operation"),
            },
        }
    }
}
pub fn serve(config_path: &Path) -> Result<()> {
    let cfg: Value = serde_json::from_slice(&fs::read(config_path)?)?;
    let dir = Path::new(cfg["directory"].as_str().context("directory")?);
    fs::create_dir_all(dir)?;
    let role = cfg["role"].as_str().context("role")?;
    let id = cfg["id"].as_u64().context("id")?;
    let peers = Arc::new(crate::peer::Peers::new(&cfg)?);
    let service = Arc::new(Mutex::new(if role == "archive" {
        Service::Archive(dir.into())
    } else {
        Service::Actor(Actor::open(dir, role, id)?)
    }));
    let cert = CertificateDer::from(fs::read(
        cfg["certificate"].as_str().context("certificate")?,
    )?);
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(fs::read(
        cfg["key"].as_str().context("key")?,
    )?));
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(fs::read(
        cfg["ca"].as_str().context("ca")?,
    )?))?;
    let verifier = WebPkiClientVerifier::builder(Arc::new(roots)).build()?;
    let mut config = ServerConfig::builder_with_protocol_versions(&[&rustls::version::TLS13])
        .with_client_cert_verifier(verifier)
        .with_single_cert(vec![cert], key)?;
    config.max_early_data_size = 0;
    let config = Arc::new(config);
    let pin = bytes32(cfg["controller_fingerprint"].as_str().context("pin")?)?;
    let listener = TcpListener::bind(cfg["listen"].as_str().context("listen")?)?;
    let counters = Arc::new(Counters::default());
    println!(
        "{}",
        json!({"ready":true,"address":listener.local_addr()?.to_string(),"pid":std::process::id()})
    );
    std::io::stdout().flush()?;
    for socket in listener.incoming() {
        let socket = socket?;
        socket.set_nodelay(true)?;
        socket.set_read_timeout(Some(Duration::from_secs(180)))?;
        let (config, service, counters) = (config.clone(), service.clone(), counters.clone());
        let peers = peers.clone();
        std::thread::spawn(move || {
            let result = (|| -> Result<()> {
                let mut connection = ServerConnection::new(config)?;
                let mut socket = Counted {
                    socket,
                    counters: counters.clone(),
                };
                while connection.is_handshaking() {
                    connection.complete_io(&mut socket)?;
                }
                let peer = connection
                    .peer_certificates()
                    .context("client certificate missing")?;
                ensure!(!peer.is_empty(), "client certificate");
                let client_pin = hash(peer[0].as_ref());
                let controller = client_pin == pin;
                let identity = peers.identity(client_pin);
                ensure!(
                    controller || identity.is_some(),
                    "controller or configured peer pin"
                );
                socket.socket.set_read_timeout(None)?;
                let mut stream = StreamOwned::new(connection, socket);
                loop {
                    let mut len = [0u8; 4];
                    match stream.read_exact(&mut len) {
                        Ok(()) => {}
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::UnexpectedEof
                                    | std::io::ErrorKind::ConnectionReset
                            ) =>
                        {
                            break
                        }
                        Err(e) => return Err(e.into()),
                    }
                    let len = u32::from_be_bytes(len) as usize;
                    ensure!(len <= 128 * 1024 * 1024, "frame too large");
                    let mut data = vec![0; len];
                    stream.read_exact(&mut data)?;
                    let before_peer = peers.metrics();
                    let started = Instant::now();
                    let mut v: Value = serde_json::from_slice(&data)?;
                    let op = v["op"].as_str().unwrap_or("").to_owned();
                    let authorized = if controller {
                        op != "make_subshare"
                            && op != "receive_subshare"
                            && op != "get_contribution"
                            && op != "private_delivery_request"
                    } else {
                        let id = identity.as_ref().unwrap();
                        (id["role"] == "participant"
                            && ((op == "make_subshare" && v["recipient"] == id["id"])
                                || op == "get"
                                || op == "get_state"
                                || op == "get_state_blobs"))
                            || (id["role"] == "owner" && op == "reconstruction_share")
                            || (id["role"] == "dealer" && op == "get_contribution")
                    };
                    v.as_object_mut()
                        .context("request object")?
                        .remove("peer_role");
                    v.as_object_mut().unwrap().remove("peer_id");
                    if !controller {
                        let id = identity.as_ref().unwrap();
                        v["peer_role"] = id["role"].clone();
                        v["peer_id"] = id["id"].clone();
                    }
                    let result = if !authorized {
                        Err(anyhow::anyhow!("peer operation denied"))
                    } else if op == "set_peers" {
                        peers.install(&v["peers"])
                    } else if op == "pull_contribution" {
                        (|| -> Result<Value> {
                            let dealer = v["dealer"].as_u64().context("dealer")?;
                            let packet = peers.call(
                                &format!("dealer-{dealer}"),
                                json!({"op":"get_contribution","nonce":v["nonce"]}),
                            )?;
                            service.lock().unwrap().call(json!({"op":"receive_contribution","nonce":v["nonce"],"contribution":packet["contribution"],"record_proof":packet["record_proof"]}))
                        })()
                    } else if op == "pull_subshare" {
                        (|| -> Result<Value> {
                            let dealer = v["dealer"].as_u64().context("dealer")?;
                            let request=service.lock().unwrap().call(json!({"op":"private_delivery_request","nonce":v["nonce"],"mode":v["mode"],"dealer":dealer}))?;
                            let packet = peers.call(&format!("dealer-{dealer}"), request)?;
                            service.lock().unwrap().call(json!({"op":"receive_subshare","nonce":v["nonce"],"mode":v["mode"],"authenticated_dealer":dealer,"subshare":packet}))
                        })()
                    } else if op == "fetch_state" {
                        (|| -> Result<Value> {
                            if v["blobs"] == true {
                                let packet = peers.call(
                                    v["peer"].as_str().context("archive")?,
                                    json!({"op":"get_state_blobs","nonce":v["nonce"]}),
                                )?;
                                service.lock().unwrap().call(json!({"op":"register_state_blobs","nonce":v["nonce"],"blobs":packet}))
                            } else {
                                let packet = peers.call(
                                    v["peer"].as_str().context("archive")?,
                                    json!({"op":"get_state","nonce":v["nonce"]}),
                                )?;
                                service
                                    .lock()
                                    .unwrap()
                                    .call(json!({"op":"register_state","state":packet}))
                            }
                        })()
                    } else if op == "recover_archives" {
                        recover_archives(&service, &peers, &v)
                    } else if op == "pull_reconstruction" {
                        (|| -> Result<Value> {
                            let mut shares = Vec::new();
                            for id in v["participants"].as_array().context("participants")? {
                                shares.push(peers.call(
                                    &format!("participant-{}", id.as_u64().context("id")?),
                                    json!({"op":"reconstruction_share","nonce":v["nonce"]}),
                                )?);
                            }
                            service.lock().unwrap().call(
                                json!({"op":"reconstruct","nonce":v["nonce"],"shares":shares}),
                            )
                        })()
                    } else if v["op"] == "transport_stats" {
                        Ok(
                            json!({"tls_rx_bytes":counters.read.load(Ordering::Relaxed),"tls_tx_bytes":counters.written.load(Ordering::Relaxed),"requests":counters.requests.load(Ordering::Relaxed),"errors":counters.errors.load(Ordering::Relaxed),"operation_ns":counters.ns.load(Ordering::Relaxed),"ethereum_rpc":crate::rpc::stats(),"outbound_peer":peers.metrics()}),
                        )
                    } else {
                        if let Some(delay) = v["delay_ms"].as_u64() {
                            std::thread::sleep(Duration::from_millis(delay.min(10000)));
                        }
                        service.lock().unwrap().call(v)
                    };
                    let ns = started.elapsed().as_nanos() as u64;
                    counters.ns.fetch_add(ns, Ordering::Relaxed);
                    counters.requests.fetch_add(1, Ordering::Relaxed);
                    let mut response = match result {
                        Ok(value) => json!({"ok":true,"result":value,"operation_ns":ns}),
                        Err(e) => {
                            counters.errors.fetch_add(1, Ordering::Relaxed);
                            json!({"ok":false,"error":format!("{e:#}"),"operation_ns":ns})
                        }
                    };
                    let after_peer = peers.metrics();
                    let mut delta = serde_json::Map::new();
                    for (key, value) in after_peer.as_object().unwrap() {
                        delta.insert(
                            key.clone(),
                            json!(value
                                .as_u64()
                                .unwrap()
                                .saturating_sub(before_peer[key].as_u64().unwrap())),
                        );
                    }
                    response["peer_traffic"] = Value::Object(delta);
                    let encoded = serde_json::to_vec(&response)?;
                    stream.write_all(&(encoded.len() as u32).to_be_bytes())?;
                    stream.write_all(&encoded)?;
                    stream.flush()?;
                }
                Ok(())
            })();
            if let Err(e) = result {
                eprintln!("TLS connection: {e:#}");
            }
        });
    }
    Ok(())
}

fn recover_archives(
    service: &Arc<Mutex<Service>>,
    peers: &Arc<crate::peer::Peers>,
    v: &Value,
) -> Result<Value> {
    let id = match &*service.lock().unwrap() {
        Service::Actor(a) => {
            ensure!(a.role == "participant", "participant recovery");
            a.id
        }
        _ => anyhow::bail!("actor"),
    };
    let started = Instant::now();
    let (tx, rx) = std::sync::mpsc::channel();
    for dealer in v["dealers"].as_array().context("dealers")? {
        for archive in v["archives"].as_array().context("archives")? {
            let peers = peers.clone();
            let tx = tx.clone();
            let nonce = v["nonce"].clone();
            let j = dealer.as_u64().context("dealer")?;
            let a = archive.as_u64().context("archive")?;
            let delay = v["delays"][format!("{a}-{j}")].as_u64().unwrap_or(0);
            std::thread::spawn(move || {
                let r = peers.call(
                    &format!("archive-{a}"),
                    json!({"op":"get","nonce":nonce,"recipient":id,"dealer":j,"delay_ms":delay}),
                );
                let _ = tx.send((j, r));
            });
        }
    }
    drop(tx);
    let mut seen = std::collections::BTreeSet::new();
    let mut unmatched = 0;
    let mut last = json!(null);
    for (j, packet) in rx {
        if seen.contains(&j) {
            continue;
        }
        let packet = match packet {
            Ok(p) => p,
            Err(_) => continue,
        };
        if packet["record"]["dealer"].as_u64() != Some(j) {
            unmatched += 1;
            continue;
        }

        match service.lock().unwrap().call(
            json!({"op":"receive_record","nonce":v["nonce"],"mode":"archive","archived":packet}),
        ) {
            Ok(mut result) => {
                seen.insert(j);
                if result["ready"] == true {
                    result["completion_ns"] = json!(started.elapsed().as_nanos() as u64);
                    result["unmatched_answers"] = json!(unmatched);
                    return Ok(result);
                }
                last = result;
            }
            Err(_) => {
                unmatched += 1;
            }
        }
    }
    anyhow::bail!("archive recovery failed: {last}")
}
