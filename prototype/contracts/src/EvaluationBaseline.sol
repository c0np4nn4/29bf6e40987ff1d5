pragma solidity ^0.8.30;
import "./VessLedger.sol";

contract EvaluationBaseline {
    VessLedger public immutable ledger;

    constructor(address endpoint) {
        ledger = VessLedger(endpoint);
    }

    function evaluate(
        bytes32 nonce,
        uint256 dealer,
        uint256 recipient,
        BN254.Point calldata expected,
        BN254.Point[] calldata target,
        BN254.Point[] calldata source
    ) external view returns (bool) {
        (uint256 t,, bytes32 parent,, uint256 format,,) = ledger.states(nonce);
        require(target.length == t && Merkle.rootPoints(target) == ledger.rowRoot(nonce, dealer), "target anchor");
        uint256 old;
        if (format == 0) {
            old = ledger.threshold(parent);
            require(
                source.length == old && Merkle.rootPoints(source) == ledger.rowRoot(parent, dealer), "source anchor"
            );
        }
        uint256 length = t > old ? t : old;
        uint256 power = 1;
        BN254.Point memory result;
        for (uint256 l = 0; l < length; l++) {
            BN254.Point memory coefficient;
            if (l < t) {
                coefficient = target[l];
            }
            if (l < old) {
                coefficient = BN254.sub(coefficient, source[l]);
            }
            result = BN254.add(result, BN254.mul(coefficient, power));
            power = mulmod(power, recipient, BN254.Q);
        }
        return BN254.equal(result, expected);
    }
}
