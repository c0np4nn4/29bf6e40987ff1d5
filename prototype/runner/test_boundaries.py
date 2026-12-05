import socket
import ssl
import struct
from common import ROOT, raw, save
from e2e import Experiment
from test_protocol import expect_error


def run(out, n, k, f):
    exp = Experiment(out, n=n, k=k, f=f)
    checks = []
    try:
        ids = list(range(1, 17))
        root = exp.generation("initial", None, 8, 0, 1)
        exp.enroll(ids, root)
        rogue = exp.ca.issue("rogue-client", client=True)
        ctx = ssl.create_default_context(cafile=str(exp.ca.directory / "ca.pem"))
        ctx.load_cert_chain(rogue["pem"], rogue["key_pem"])

        def unauthorized(context):
            with socket.create_connection(exp.owner.address, timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname="localhost") as channel:
                    data = b'{"op":"keys"}'
                    channel.sendall(struct.pack("!I", len(data)) + data)
                    answer = channel.recv(4)
                    if not answer:
                        raise PermissionError("peer rejected")
                    return True

        expect_error(lambda: unauthorized(ctx))
        plain = ssl.create_default_context(cafile=str(exp.ca.directory / "ca.pem"))
        expect_error(lambda: unauthorized(plain))
        checks.append(
            dict(test="mTLS-missing-cert-and-wrong-pinned-identity", pass_=True)
        )
        nonce = exp.generation("shrink", root, 5, 1, 0, [16], ids)
        exp.reserve(nonce, ids, [16])
        expect_error(
            lambda: exp.dealers[0].call(
                "make_record",
                nonce=nonce,
                recipient=16,
                pk=exp.keys[15]["enc"],
                mode="release",
            ),
            "differs from registry",
        )
        checks.append(
            dict(test="dealer-refuses-recipient-key-substitution", pass_=True)
        )
        exp.deliver(nonce, ids[:-1])
        all_dealers = exp.dealers
        exp.dealers = all_dealers[: n - f]
        try:
            exp.publish(nonce, [16], {j: "bad_opening" for j in range(1, f + 1)})
        finally:
            exp.dealers = all_dealers
        exp.commit(nonce, ids[:-1])
        assert exp.ledger.functions.recordCount(raw(nonce), 16).call() == n - f
        exp.public_state(exp.participants[16], nonce)
        result = None
        for j in range(1, k + f + 1):
            record = exp.archives[0].call_parallel(
                "get", nonce=nonce, recipient=16, dealer=j
            )
            result = exp.participants[16].call(
                "receive_record", nonce=nonce, mode="archive", archived=record
            )
            if j < k + f:
                assert not result["ready"]
        assert result["ready"] and result["reads"] == k + f
        exp.participants[16].call("commit", nonce=nonce)
        exp.reconstruct(nonce)
        checks.append(
            dict(
                test="threshold-shrink-with-max-fault-read-bound",
                n=n,
                k=k,
                f=f,
                source_t=8,
                target_t=5,
                **result,
            )
        )
        save(exp.out / "boundaries_summary.json", dict(status="pass", checks=checks))
    finally:
        exp.close()


if __name__ == "__main__":
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--n", type=int, default=13)
    p.add_argument("--k", type=int, default=5)
    p.add_argument("--f", type=int, default=4)
    p.add_argument("--out", default=str(ROOT / "results/boundaries_n13_final"))
    a = p.parse_args()
    run(a.out, a.n, a.k, a.f)
