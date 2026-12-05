import argparse, copy, json, socket, ssl, struct

from e2e import Experiment
from common import raw, signature, save
from test_protocol import expect_error


def run(out):
    exp = Experiment(out)
    checks = []
    try:
        ids = list(range(1, 33))
        offline = ids[16:]
        online = ids[:16]
        root = exp.generation("initial", None, 20, 0, 1)
        exp.enroll(ids, root)
        nonce = exp.generation("revision", root, 20, 1, 0, offline, ids)
        exp.reserve(nonce, ids, offline)
        p = exp.participants[1]
        expect_error(
            lambda: exp.dealers[0].call(
                "make_subshare",
                nonce=nonce,
                recipient=1,
                pk=exp.keys[1]["enc"],
                mode="private",
                peer_role="participant",
                peer_id=1,
            ),
            "denied",
        )
        expect_error(
            lambda: p.call(
                "receive_subshare",
                nonce=nonce,
                mode="private",
                authenticated_dealer=1,
                subshare={},
            ),
            "denied",
        )
        certdir = exp.ca.directory
        ctx = ssl.create_default_context(cafile=str(certdir / "ca.pem"))
        ctx.load_cert_chain(
            str(certdir / "participant-1.pem"), str(certdir / "participant-1.key_pem")
        )
        with (
            socket.create_connection(exp.dealers[0].address) as sock,
            ctx.wrap_socket(sock, server_hostname="localhost") as stream,
        ):
            data = json.dumps(
                dict(
                    op="make_subshare",
                    nonce=nonce,
                    recipient=2,
                    pk=exp.keys[2]["enc"],
                    mode="private",
                )
            ).encode()
            stream.sendall(struct.pack("!I", len(data)) + data)

            def read(n):
                out = b""
                while len(out) < n:
                    out += stream.recv(n - len(out))
                return out

            result = json.loads(read(struct.unpack("!I", read(4))[0]))
            assert not result["ok"] and "denied" in result["error"]
            data = json.dumps(
                dict(
                    op="make_subshare",
                    nonce=nonce,
                    recipient=1,
                    pk=exp.keys[1]["enc"],
                    mode="private",
                    key_proof=dict(r=exp.keys[1]["enc"], s="00" * 32),
                )
            ).encode()
            stream.sendall(struct.pack("!I", len(data)) + data)
            result = json.loads(read(struct.unpack("!I", read(4))[0]))
            assert not result["ok"] and "fresh delivery key proof" in result["error"]
        checks.append(
            dict(test="TLS-peer-capability-and-controller-plaintext-denial", pass_=True)
        )
        checks.append(
            dict(
                test="TLS-identity-alone-cannot-read-without-current-registry-delivery-secret",
                pass_=True,
            )
        )
        exp.dealers[0].call("set_private_fault", enabled=True)
        for d in exp.dealers[:2]:
            result = p.call("pull_subshare", nonce=nonce, mode="private", dealer=d.id)
        assert not result["ready"] and result["rejected"] == "private batch opening"
        result = p.call("pull_subshare", nonce=nonce, mode="private", dealer=3)
        assert result["ready"] and result["rejected"] == 1
        exp.dealers[0].call("set_private_fault", enabled=False)
        exp.tx(
            exp.ledger.functions.ack(raw(nonce), [1], [signature(result["signature"])]),
            "fault-repair-ack",
        )
        exp.deliver(nonce, online[1:])
        exp.publish(nonce, offline)
        checks.append(
            dict(
                test="actual-TLS-bad-subshare-rejected-and-k-honest-recovered",
                pass_=True,
            )
        )
        paths = list(exp.out.glob(f"blob-{nonce}-*.json"))
        assert len(paths) == 1 and len(exp.last_packets) == 64
        checks.append(
            dict(
                test="64-signed-records-packed-in-one-blob-exceeding-old-32-limit",
                pass_=True,
            )
        )
        exp.commit(nonce, online)
        recipient = 17
        rp = exp.participants[recipient]
        bundle = exp.archives[0].call("get_state_blobs", nonce=nonce)
        corrupt = copy.deepcopy(bundle)
        data = bytearray.fromhex(corrupt[0]["blob"])
        data[100] ^= 1
        corrupt[0]["blob"] = data.hex()
        expect_error(
            lambda: rp.call("register_state_blobs", nonce=nonce, blobs=corrupt), "proof"
        )
        expect_error(
            lambda: rp.call("register_state_blobs", nonce=nonce, blobs=[]), "count"
        )
        for archive in exp.archives:
            (archive.directory / "state" / f"state-{nonce}.json").unlink()
        exp.archives[0].proc.kill()
        exp.archives[0].proc.wait(timeout=10)
        result = exp.recover_one(nonce, recipient)
        assert result["ready"] and result["reads"] == 2
        exp.archives[0].restart()
        exp.recover(nonce, offline[1:])
        exp.reconstruct(nonce)
        checks.append(
            dict(
                test="full-state-blob-verification-and-direct-recovery-with-archive-killed-and-JSON-state-removed",
                pass_=True,
            )
        )
        for x in exp.participants.values():
            for call in x.calls:
                if call["op"] == "pull_subshare":
                    assert call["peer_traffic"]["requests"] == 1
        nonce2 = exp.generation("all-online", nonce, 20, 2, 0, [], ids)
        exp.reserve(nonce2, ids, [])
        exp.deliver(nonce2, ids)
        exp.publish(nonce2, [])
        exp.commit(nonce2, ids)
        exp.reconstruct(nonce2)
        assert exp.ledger.functions.stateBlobsPosted(raw(nonce2)).call() > 0
        checks.append(
            dict(test="all-online-refresh-still-publishes-state-blobs", pass_=True)
        )
        for file in exp.out.glob("generation-*.json"):
            for c in json.loads(file.read_text())["contributions"]:
                assert not c["ciphertext"]["components"]
        for dealer in exp.dealers:
            for call in dealer.calls:
                if call["op"] == "pull_contribution":
                    assert call["peer_traffic"]["requests"] == 1
        checks.append(
            dict(
                test="generation-recipient-only-components-over-direct-TLS", pass_=True
            )
        )
        save(exp.out / "revision_summary.json", dict(status="pass", checks=checks))
    finally:
        exp.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--out", required=True)
    a = p.parse_args()
    run(a.out)
