import copy
import json
from pathlib import Path
from common import *

import argparse

p = argparse.ArgumentParser()
p.add_argument("--out", default=str(ROOT / "results/crypto_cross_final"))
args = p.parse_args()
out = Path(args.out)
with Native() as native, Chain(out) as chain:
    v = native.call("vectors")
    save(out / "vectors.json", v)
    verifier = chain.deploy("CryptoVerifier")
    ad = raw(v["ad"])
    ct = v["ciphertext"]
    c = ct["components"][0]
    assert verifier.functions.pedersenH().call() == point(v["h"])
    assert verifier.functions.verifyPoP(ad, header(ct["header"])).call()
    assert not verifier.functions.verifyPoP(
        bytes([1]) * 32, header(ct["header"])
    ).call()
    assert verifier.functions.verifySignature(
        point(v["signer"]), raw(v["digest"]), signature(v["signature"])
    ).call()
    assert not verifier.functions.verifySignature(
        point(v["signer"]), bytes([2]) * 32, signature(v["signature"])
    ).call()
    values = [int(s, 16) for s in c["c"]]
    fn = verifier.functions.verifiableDecrypt(
        ad,
        c["recipient"],
        point(c["pk"]),
        header(ct["header"]),
        values,
        decryption(v["decryption"]),
    )
    ok, plain = fn.call()
    assert ok and plain == [123, 456]
    chain.send(fn, "verifiable_decryption")
    assert verifier.functions.opening(point(v["commitment"]), *plain).call()
    assert not verifier.functions.opening(
        point(v["commitment"]), plain[0] + 1, plain[1]
    ).call()
    wrong = copy.deepcopy(v["decryption"])
    wrong["proof"]["s"] = f"{int(wrong['proof']['s'], 16) + 1:064x}"
    ok, _ = verifier.functions.verifiableDecrypt(
        ad,
        c["recipient"],
        point(c["pk"]),
        header(ct["header"]),
        values,
        decryption(wrong),
    ).call()
    assert not ok
    wrong = copy.deepcopy(ct["header"])
    wrong["pop"]["s"] = f"{int(wrong['pop']['s'], 16) + 1:064x}"
    assert not verifier.functions.verifyPoP(ad, header(wrong)).call()
    b = native.call("blob", root="00" * 31 + "07", body=b"actual record body".hex())
    payload = b"".join(
        raw(b[k]) for k in ("versioned_hash", "z", "y", "commitment", "proof")
    )
    assert len(payload) == 192 and verifier.functions.kzg(payload).call()
    bad = bytearray(payload)
    bad[95] ^= 1
    assert not verifier.functions.kzg(bytes(bad)).call()
    chain.send(verifier.functions.kzg(payload), "point_evaluation_precompile")
    receipt = chain.send(
        verifier.functions.kzg(payload), "actual_blob_transaction", blobs=[b]
    )
    assert receipt["blobGasUsed"] == 131072
    save(
        out / "summary.json",
        dict(
            status="pass",
            tests=[
                "same_hash_to_curve_H",
                "valid_pop",
                "wrong_ad_rejected",
                "signature",
                "wrong_signature_digest_rejected",
                "verifiable_decryption",
                "invalid_decryption_proof_rejected",
                "opening",
                "wrong_opening_rejected",
                "invalid_pop_rejected",
                "KZG_root_opening",
                "wrong_KZG_value_rejected",
                "real_type3_blob_transaction",
            ],
            receipts=len(chain.receipts),
            blob_gas=int(receipt["blobGasUsed"]),
        ),
    )
    print(json.dumps(json.loads((out / "summary.json").read_text()), indent=2))
