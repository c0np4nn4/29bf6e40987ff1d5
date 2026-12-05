pragma solidity ^0.8.30;
import "./BN254.sol";

library Merkle {
    struct Opening {
        uint256 index;
        uint256 count;
        bytes32[] siblings;
    }

    function leaf(uint256 i, bytes memory value) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encodePacked(bytes1(0), i, value))) % BN254.Q);
    }

    function node(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return bytes32(uint256(keccak256(abi.encodePacked(bytes1(uint8(1)), a, b))) % BN254.Q);
    }

    function verify(bytes32 root, bytes memory value, Opening memory p) internal pure returns (bool) {
        if (p.count == 0 || p.index >= p.count) return false;
        uint256 n = p.count - 1;
        uint256 depth;
        while (n > 0) {
            depth++;
            n >>= 1;
        }
        if (depth != p.siblings.length) return false;
        bytes32 x = leaf(p.index, value);
        uint256 i = p.index;
        for (uint256 j = 0; j < depth; j++) {
            x = i % 2 == 0 ? node(x, p.siblings[j]) : node(p.siblings[j], x);
            i >>= 1;
        }
        return x == root;
    }

    function rootPoints(BN254.Point[] memory points) internal pure returns (bytes32) {
        require(points.length > 0, "empty tree");
        bytes32[] memory level = new bytes32[](points.length);
        for (uint256 i = 0; i < points.length; i++) {
            level[i] = leaf(i, abi.encode(points[i]));
        }
        uint256 n = points.length;
        while (n > 1) {
            for (uint256 i = 0; i < n; i += 2) {
                level[i / 2] = node(level[i], level[i + 1 < n ? i + 1 : i]);
            }
            n = (n + 1) / 2;
        }
        return level[0];
    }
}
