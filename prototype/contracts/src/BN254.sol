pragma solidity ^0.8.30;

library BN254 {
    uint256 internal constant P = 21888242871839275222246405745257275088696311157297823662689037894645226208583;
    uint256 internal constant Q = 21888242871839275222246405745257275088548364400416034343698204186575808495617;

    struct Point {
        uint256 x;
        uint256 y;
    }

    struct Proof {
        Point a;
        Point b;
        uint256 s;
    }

    struct Signature {
        Point r;
        uint256 s;
    }

    struct Header {
        Point v;
        Point vp;
        Proof pop;
    }

    struct DecProof {
        Point k;
        Proof proof;
    }

    function generator() internal pure returns (Point memory) {
        return Point(1, 2);
    }

    function equal(Point memory a, Point memory b) internal pure returns (bool) {
        return a.x == b.x && a.y == b.y;
    }

    function zero(Point memory a) internal pure returns (bool) {
        return a.x == 0 && a.y == 0;
    }

    function valid(Point memory a, bool nonzero) internal pure returns (bool) {
        if (zero(a)) return !nonzero;
        return a.x < P && a.y < P && mulmod(a.y, a.y, P) == addmod(mulmod(mulmod(a.x, a.x, P), a.x, P), 3, P);
    }

    function add(Point memory a, Point memory b) internal view returns (Point memory c) {
        uint256[4] memory input = [a.x, a.y, b.x, b.y];
        uint256[2] memory output;
        bool ok;
        assembly ("memory-safe") { ok := staticcall(gas(), 6, input, 128, output, 64) }
        require(ok, "ECADD");
        c = Point(output[0], output[1]);
    }

    function neg(Point memory a) internal pure returns (Point memory) {
        return zero(a) ? a : Point(a.x, a.y == 0 ? 0 : P - a.y);
    }

    function sub(Point memory a, Point memory b) internal view returns (Point memory) {
        return add(a, neg(b));
    }

    function mul(Point memory a, uint256 s) internal view returns (Point memory c) {
        uint256[3] memory input = [a.x, a.y, s];
        uint256[2] memory output;
        bool ok;
        assembly ("memory-safe") { ok := staticcall(gas(), 7, input, 96, output, 64) }
        require(ok, "ECMUL");
        c = Point(output[0], output[1]);
    }

    function pow(uint256 b, uint256 e, uint256 m) internal view returns (uint256 result) {
        uint256[6] memory input = [uint256(32), 32, 32, b, e, m];
        uint256[1] memory output;
        bool ok;
        assembly ("memory-safe") { ok := staticcall(gas(), 5, input, 192, output, 32) }
        require(ok, "MODEXP");
        return output[0];
    }

    function hashToGroup(bytes32 domain, bytes32 ad, Point memory v) internal view returns (Point memory) {
        for (uint256 counter = 0; counter < 256; counter++) {
            uint256 x = uint256(keccak256(abi.encode(domain, ad, v, counter))) % P;
            uint256 square = addmod(mulmod(mulmod(x, x, P), x, P), 3, P);
            uint256 y = pow(square, (P + 1) / 4, P);
            if (mulmod(y, y, P) == square) {
                if (y % 2 == 1) y = P - y;
                return Point(x, y);
            }
        }
        revert("hash-to-group exhausted");
    }

    function h() internal view returns (Point memory) {
        return hashToGroup(keccak256("VESS_PEDERSEN_H_V1"), bytes32(0), generator());
    }

    function commit(uint256 v, uint256 r) internal view returns (Point memory) {
        return add(mul(generator(), v), mul(h(), r));
    }

    function verify(
        bytes32 domain,
        bytes32 ad,
        Point memory b1,
        Point memory p1,
        Point memory b2,
        Point memory p2,
        Proof memory proof
    ) internal view returns (bool) {
        if (
            !valid(b1, true) || !valid(p1, true) || !valid(b2, true) || !valid(p2, true) || !valid(proof.a, false)
                || !valid(proof.b, false) || proof.s >= Q
        ) return false;
        uint256 c = uint256(keccak256(abi.encode(domain, ad, b1, p1, b2, p2, proof.a, proof.b))) % Q;
        return equal(mul(b1, proof.s), add(proof.a, mul(p1, c))) && equal(mul(b2, proof.s), add(proof.b, mul(p2, c)));
    }

    function signature(Point memory pk, bytes32 digest, Signature memory sig) internal view returns (bool) {
        if (!valid(pk, true) || !valid(sig.r, true) || sig.s >= Q) return false;
        uint256 c = uint256(keccak256(abi.encode(keccak256("VESS_SIGNATURE_V1"), digest, pk, sig.r))) % Q;
        return equal(mul(generator(), sig.s), add(sig.r, mul(pk, c)));
    }

    function pop(bytes32 ad, Header memory header) internal view returns (bool) {
        if (!valid(header.v, true) || !valid(header.vp, true)) return false;
        Point memory gp = hashToGroup(keccak256("VESS_POP_BASE_V1"), ad, header.v);
        return verify(keccak256("VESS_POP_V1"), ad, generator(), header.v, gp, header.vp, header.pop);
    }

    function pad(bytes32 ad, uint256 i, Point memory pk, Point memory v, Point memory k, uint256 index)
        internal
        pure
        returns (uint256)
    {
        return uint256(keccak256(abi.encode(keccak256("VESS_PAD_V1"), ad, i, pk, v, k, index))) % Q;
    }

    function decrypt(
        bytes32 ad,
        uint256 i,
        Point memory pk,
        Header memory header,
        uint256[] memory ciphertext,
        DecProof memory proof
    ) internal view returns (bool, uint256[] memory) {
        uint256[] memory clear = new uint256[](ciphertext.length);
        if (
            !pop(ad, header)
                || !verify(keccak256("VESS_DECRYPT_V1"), ad, generator(), pk, header.v, proof.k, proof.proof)
        ) {
            return (false, clear);
        }
        for (uint256 n = 0; n < ciphertext.length; n++) {
            if (ciphertext[n] >= Q) return (false, clear);
            clear[n] = addmod(ciphertext[n], Q - pad(ad, i, pk, header.v, proof.k, n), Q);
        }
        return (true, clear);
    }
}

contract CryptoVerifier {
    function pedersenH() external view returns (BN254.Point memory) {
        return BN254.h();
    }

    function verifyPoP(bytes32 ad, BN254.Header calldata header) external view returns (bool) {
        return BN254.pop(ad, header);
    }

    function verifySignature(BN254.Point calldata pk, bytes32 digest, BN254.Signature calldata sig)
        external
        view
        returns (bool)
    {
        return BN254.signature(pk, digest, sig);
    }

    function verifiableDecrypt(
        bytes32 ad,
        uint256 i,
        BN254.Point calldata pk,
        BN254.Header calldata header,
        uint256[] calldata ciphertext,
        BN254.DecProof calldata proof
    ) external view returns (bool, uint256[] memory) {
        return BN254.decrypt(ad, i, pk, header, ciphertext, proof);
    }

    function opening(BN254.Point calldata expected, uint256 v, uint256 r) external view returns (bool) {
        return BN254.valid(expected, false) && v < BN254.Q && r < BN254.Q && BN254.equal(expected, BN254.commit(v, r));
    }

    function kzg(bytes calldata input) external view returns (bool) {
        (bool ok, bytes memory out) = address(10).staticcall(input);
        return ok && out.length == 64;
    }
}
