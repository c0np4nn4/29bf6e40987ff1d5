import json
import rlp
import requests
import threading
from pathlib import Path
import socket
import subprocess
import time
from web3 import Web3
from eth_account import Account

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "rust/target/release/vess-prototype"
ZERO = b"\0" * 32


def raw(s):
    return bytes.fromhex(s.removeprefix("0x"))


def point(s):
    b = raw(s)
    assert len(b) == 64
    return (int.from_bytes(b[:32], "big"), int.from_bytes(b[32:], "big"))


def proof(p):
    return (point(p["a"]), point(p["b"]), int(p["s"], 16))


def header(h):
    return (point(h["v"]), point(h["vp"]), proof(h["pop"]))


def signature(s):
    return (point(s["r"]), int(s["s"], 16))


def decryption(p):
    return (point(p["k"]), proof(p["proof"]))


def opening(p):
    return (p["index"], p["count"], [raw(x) for x in p["siblings"]])


def json_default(x):
    if isinstance(x, bytes):
        return "0x" + x.hex()
    if hasattr(x, "items"):
        return dict(x)
    raise TypeError(type(x).__name__)


def save(path, data):
    Path(path).write_text(json.dumps(data, indent=2, default=json_default) + "\n")


class Native:
    def __init__(self):
        self.proc = subprocess.Popen(
            [str(BINARY)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )

    def call(self, op, **args):
        self.proc.stdin.write(json.dumps(dict(op=op, **args)) + "\n")
        self.proc.stdin.flush()
        result = json.loads(self.proc.stdout.readline())
        if not result["ok"]:
            raise RuntimeError(result["error"])
        return result["result"]

    def close(self):
        self.proc.stdin.close()
        self.proc.wait(timeout=10)

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()


class CountedSession(requests.Session):
    def __init__(self):
        super().__init__()
        self.request_bytes = 0
        self.response_bytes = 0
        self.calls = 0
        self.lock = threading.Lock()

    def send(self, request, **kwargs):
        response = super().send(request, **kwargs)
        body = request.body or b""
        if isinstance(body, str):
            body = body.encode()
        with self.lock:
            self.request_bytes += len(body)
            self.response_bytes += len(response.content)
            self.calls += 1
        return response


class Chain:
    def __init__(self, out):
        self.out = Path(out)
        self.out.mkdir(parents=True, exist_ok=True)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        self.log = (self.out / "anvil.log").open("w")
        self.proc = subprocess.Popen(
            [
                "anvil",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
                "--accounts",
                "32",
                "--balance",
                "10000",
                "--hardfork",
                "cancun",
                "--disable-block-gas-limit",
                "--silent",
            ],
            stdout=self.log,
            stderr=subprocess.STDOUT,
        )
        self.session = CountedSession()
        self.w3 = Web3(
            Web3.HTTPProvider(
                f"http://127.0.0.1:{self.port}",
                request_kwargs={"timeout": 120},
                session=self.session,
            )
        )
        for _ in range(200):
            if self.w3.is_connected():
                break
            if self.proc.poll() is not None:
                raise RuntimeError("anvil failed")
            time.sleep(0.05)
        else:
            raise RuntimeError("anvil startup timeout")
        self.accounts = self.w3.eth.accounts
        self.receipts = []
        Account.enable_unaudited_hdwallet_features()
        self.signer = Account.from_mnemonic(
            "test test test test test test test test test test test junk"
        )
        assert self.signer.address == self.accounts[0]

    def deploy(self, name, args=(), sender=None, value=0):
        p = next((ROOT / "contracts/out").glob(f"*/{name}.json"))
        artifact = json.loads(p.read_text())
        contract = self.w3.eth.contract(
            abi=artifact["abi"], bytecode=artifact["bytecode"]["object"]
        )
        receipt = self.send(
            contract.constructor(*args), f"deploy:{name}", sender=sender, value=value
        )
        return self.w3.eth.contract(
            address=receipt.contractAddress, abi=artifact["abi"]
        )

    def send(self, fn, label, sender=None, value=0, expect_success=True, blobs=None):
        sender = sender or self.accounts[0]
        started = time.perf_counter_ns()
        txn = fn.build_transaction({
            "from": sender,
            "value": value,
            "gas": 100_000_000,
            "nonce": self.w3.eth.get_transaction_count(sender),
            "chainId": self.w3.eth.chain_id,
        })
        if blobs is not None:
            assert sender == self.signer.address
            txn.pop("gasPrice", None)
            txn.update(
                type=3,
                maxFeePerBlobGas=10**12,
                maxFeePerGas=10**12,
                maxPriorityFeePerGas=1,
            )
            txn["blobVersionedHashes"] = [raw(b["versioned_hash"]) for b in blobs]
            signed = self.signer.sign_transaction(txn)
            body = rlp.decode(bytes(signed.raw_transaction)[1:])
            wire = b"\x03" + rlp.encode([
                body,
                [raw(b["blob"]) for b in blobs],
                [raw(b["commitment"]) for b in blobs],
                [raw(b["blob_proof"]) for b in blobs],
            ])
            tx_hash = self.w3.eth.send_raw_transaction(wire)
        else:
            tx_hash = self.w3.eth.send_transaction(txn)
        receipt = self.w3.eth.wait_for_transaction_receipt(
            tx_hash, timeout=180, poll_latency=0.002
        )
        self.receipts.append(
            dict(
                label=label,
                wall_ns=time.perf_counter_ns() - started,
                receipt=dict(receipt),
                calldata_bytes=len(raw(txn.get("data", "0x"))),
                blob_payload_bytes=131072 * len(blobs or []),
                transaction=txn,
            )
        )
        with (self.out / "receipts.jsonl").open("a") as stream:
            stream.write(json.dumps(self.receipts[-1], default=json_default) + "\n")
        if bool(receipt.status) != expect_success:
            raise AssertionError((label, receipt))
        return receipt

    def advance(self, seconds):
        self.w3.provider.make_request("evm_increaseTime", [seconds])
        self.w3.provider.make_request("evm_mine", [])

    def close(self):
        save(self.out / "receipts.json", self.receipts)
        save(
            self.out / "controller_rpc_metrics.json",
            dict(
                request_body_bytes=self.session.request_bytes,
                response_body_bytes=self.session.response_bytes,
                calls=self.session.calls,
            ),
        )
        self.proc.terminate()
        self.proc.wait(timeout=10)
        self.log.close()

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.close()
