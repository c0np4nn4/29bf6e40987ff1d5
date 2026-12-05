import datetime as dt
import json
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import threading
import time
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from web3 import Web3
from common import BINARY, save


class Authority:
    def __init__(self, directory):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "VESS local experiment CA")
        ])
        now = dt.datetime.now(dt.timezone.utc)
        self.cert = (
            x509
            .CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(self.key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=7))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=None,
                    decipher_only=None,
                ),
                critical=True,
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.key.public_key()
                ),
                critical=False,
            )
            .sign(self.key, hashes.SHA256())
        )
        (self.directory / "ca.der").write_bytes(
            self.cert.public_bytes(serialization.Encoding.DER)
        )
        (self.directory / "ca.pem").write_bytes(
            self.cert.public_bytes(serialization.Encoding.PEM)
        )
        self.controller = self.issue("controller", client=True)
        self.context = ssl.create_default_context(
            ssl.Purpose.SERVER_AUTH, cafile=str(self.directory / "ca.pem")
        )
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.context.maximum_version = ssl.TLSVersion.TLSv1_3
        self.context.load_cert_chain(self.controller["pem"], self.controller["key_pem"])

    def issue(self, name, client=False):
        key = ec.generate_private_key(ec.SECP256R1())
        now = dt.datetime.now(dt.timezone.utc)
        cert = (
            x509
            .CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
            .issuer_name(self.cert.subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=7))
            .add_extension(
                x509.BasicConstraints(ca=False, path_length=None), critical=True
            )
            .add_extension(
                x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
                critical=False,
            )
            .add_extension(
                x509.AuthorityKeyIdentifier.from_issuer_public_key(
                    self.key.public_key()
                ),
                critical=False,
            )
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False
            )
            .add_extension(
                x509.ExtendedKeyUsage(
                    [ExtendedKeyUsageOID.CLIENT_AUTH]
                    if client
                    else [
                        ExtendedKeyUsageOID.SERVER_AUTH,
                        ExtendedKeyUsageOID.CLIENT_AUTH,
                    ]
                ),
                critical=False,
            )
            .sign(self.key, hashes.SHA256())
        )
        result = {}
        for suffix, data in [
            ("der", cert.public_bytes(serialization.Encoding.DER)),
            ("pem", cert.public_bytes(serialization.Encoding.PEM)),
            (
                "key_der",
                key.private_bytes(
                    serialization.Encoding.DER,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
            ),
            (
                "key_pem",
                key.private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                ),
            ),
        ]:
            path = self.directory / f"{name}.{suffix}"
            path.write_bytes(data)
            path.chmod(0o600)
            result[suffix] = str(path)
        result["fingerprint"] = Web3.keccak(
            cert.public_bytes(serialization.Encoding.DER)
        ).hex()
        return result


class Process:
    def __init__(self, authority, directory, role, id):
        self.authority = authority
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.role = role
        self.id = id
        self.lock = threading.Lock()
        self.calls = []
        self.socket = None
        self.peer_descriptors = {}
        cert = authority.issue(f"{role}-{id}")
        self.certificate = Path(cert["der"]).read_bytes()
        self.config = dict(
            role=role,
            id=id,
            directory=str(self.directory / "state"),
            certificate=cert["der"],
            key=cert["key_der"],
            ca=str(authority.directory / "ca.der"),
            controller_fingerprint=authority.controller["fingerprint"],
            listen="127.0.0.1:0",
        )
        save(self.directory / "server.json", self.config)
        self.start()

    def start(self):
        self.log = (self.directory / "stderr.log").open("a")
        self.proc = subprocess.Popen(
            [
                str(getattr(self.authority, "binary", BINARY)),
                "serve",
                str(self.directory / "server.json"),
            ],
            stdout=subprocess.PIPE,
            stderr=self.log,
            text=True,
        )
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(
                f"{self.role}-{self.id} failed: {(self.directory / 'stderr.log').read_text()}"
            )
        ready = json.loads(line)
        host, port = ready["address"].split(":")
        self.address = (host, int(port))
        self.connect()
        if self.peer_descriptors:
            self.call("set_peers", peers=list(self.peer_descriptors.values()))

    def descriptor(self):
        return dict(
            role=self.role,
            id=self.id,
            address=f"{self.address[0]}:{self.address[1]}",
            fingerprint=Web3.keccak(self.certificate).hex(),
        )

    def connect(self):
        raw = socket.create_connection(self.address, timeout=180)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.socket = self.authority.context.wrap_socket(
            raw, server_hostname="localhost"
        )
        if self.socket.getpeercert(binary_form=True) != self.certificate:
            raise RuntimeError("actor certificate pin mismatch")

    def _read(self, n):
        chunks = []
        while n:
            chunk = self.socket.recv(n)
            if not chunk:
                raise EOFError(f"{self.role}-{self.id} closed")
            chunks.append(chunk)
            n -= len(chunk)
        return b"".join(chunks)

    def call(self, op, **args):
        if op == "set_peers":
            for entry in args["peers"]:
                self.peer_descriptors[(entry["role"], entry["id"])] = entry
        with self.lock:
            data = json.dumps(dict(op=op, **args), separators=(",", ":")).encode()
            started = time.perf_counter_ns()
            self.socket.sendall(struct.pack("!I", len(data)) + data)
            response = self._read(struct.unpack("!I", self._read(4))[0])
            result = json.loads(response)
            self.calls.append(
                dict(
                    op=op,
                    wall_ns=time.perf_counter_ns() - started,
                    operation_ns=result.get("operation_ns"),
                    request_bytes=len(data) + 4,
                    response_bytes=len(response) + 4,
                    ok=result["ok"],
                    error=result.get("error"),
                    peer_traffic=result.get("peer_traffic", {}),
                )
            )
            if not result["ok"]:
                raise RuntimeError(result["error"])
            return result["result"]

    def call_parallel(self, op, **args):
        raw = socket.create_connection(self.address, timeout=180)
        raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        with self.authority.context.wrap_socket(
            raw, server_hostname="localhost"
        ) as stream:
            if stream.getpeercert(binary_form=True) != self.certificate:
                raise RuntimeError("actor pin")

            def read(n):
                chunks = []
                while n:
                    c = stream.recv(n)
                    if not c:
                        raise EOFError("archive EOF")
                    chunks.append(c)
                    n -= len(c)
                return b"".join(chunks)

            data = json.dumps(dict(op=op, **args), separators=(",", ":")).encode()
            started = time.perf_counter_ns()
            stream.sendall(struct.pack("!I", len(data)) + data)
            response = read(struct.unpack("!I", read(4))[0])
            result = json.loads(response)
            self.calls.append(
                dict(
                    op=op,
                    wall_ns=time.perf_counter_ns() - started,
                    operation_ns=result.get("operation_ns"),
                    request_bytes=len(data) + 4,
                    response_bytes=len(response) + 4,
                    ok=result["ok"],
                    error=result.get("error"),
                    peer_traffic=result.get("peer_traffic", {}),
                )
            )
            if not result["ok"]:
                raise RuntimeError(result["error"])
            return result["result"]

    def metrics(self):
        transport = self.call("transport_stats")
        status = Path(f"/proc/{self.proc.pid}/status").read_text()
        rss = {
            line.split(":")[0]: int(line.split()[1])
            for line in status.splitlines()
            if line.startswith(("VmRSS:", "VmHWM:"))
        }
        stat = Path(f"/proc/{self.proc.pid}/stat").read_text().split()
        ticks = os.sysconf("SC_CLK_TCK")
        return dict(
            role=self.role,
            id=self.id,
            pid=self.proc.pid,
            transport=transport,
            memory_kib=rss,
            cpu_seconds=(int(stat[13]) + int(stat[14])) / ticks,
            durable_bytes=sum(
                p.stat().st_size
                for p in (self.directory / "state").rglob("*")
                if p.is_file()
            ),
            calls=self.calls,
        )

    def restart(self):
        if self.socket:
            self.socket.close()
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=10)
        self.log.close()
        self.start()

    def close(self):
        if self.socket:
            self.socket.close()
        if self.proc.poll() is None:
            self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()
