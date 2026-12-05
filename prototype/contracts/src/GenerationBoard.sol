pragma solidity ^0.8.30;
import "./BN254.sol";
import "./Merkle.sol";

interface ILedgerForGeneration {
    function controller() external view returns (address);
    function nD() external view returns (uint256);
    function kD() external view returns (uint256);
    function fD() external view returns (uint256);
    function delta() external view returns (uint256);
    function currentState() external view returns (bytes32);
    function keyGeneration(uint256) external view returns (uint256);
    function recordKey(uint256, uint256) external view returns (BN254.Point memory);
    function rowRoot(bytes32, uint256) external view returns (bytes32);
    function threshold(bytes32) external view returns (uint256);
}

contract GenerationBoard {
    ILedgerForGeneration public immutable ledger;
    address public immutable controller;
    uint256 public immutable nD;
    uint256 public immutable kD;
    uint256 public immutable fD;
    uint256 public immutable delta;

    constructor(address endpoint) {
        ledger = ILedgerForGeneration(endpoint);
        controller = ledger.controller();
        nD = ledger.nD();
        kD = ledger.kD();
        fD = ledger.fD();
        delta = ledger.delta();
    }
    modifier onlyController() {
        require(msg.sender == controller, "controller");
        _;
    }

    function checkSigner(uint256 dealer, bytes32 digest, BN254.Signature memory sig) internal view returns (bool) {
        return dealer > 0 && dealer <= nD
            && BN254.signature(ledger.recordKey(dealer, ledger.keyGeneration(dealer)), digest, sig);
    }

    struct Run {
        bytes32 source;
        uint256 t;
        uint256 deadline;
        bool closed;
        bool finished;
        uint256 listed;
    }
    mapping(bytes32 => Run) public runs;
    mapping(bytes32 => mapping(uint256 => BN254.Point)) public runKey;
    mapping(bytes32 => mapping(uint256 => bool)) public hasRunKey;
    mapping(bytes32 => mapping(uint256 => bool)) public contributed;
    mapping(bytes32 => mapping(uint256 => bool)) public disqualified;
    mapping(bytes32 => mapping(uint256 => bytes32)) public contributionRoot;
    mapping(bytes32 => mapping(uint256 => bytes32)) public runRecordRoot;
    mapping(bytes32 => mapping(uint256 => mapping(uint256 => bool))) public missing;
    mapping(bytes32 => mapping(uint256 => mapping(uint256 => bool))) public answered;
    mapping(bytes32 => uint256[]) internal qualified;
    event Contribution(bytes32 indexed nonce, uint256 indexed dealer, BN254.Point[] coefficients, bytes32 recordsRoot);
    event CiphertextAnswer(bytes32 indexed nonce, uint256 indexed dealer, uint256 indexed recipient, bytes ciphertext);
    event GenerationQualified(bytes32 indexed nonce, uint256[] dealers);

    function startRun(
        bytes32 nonce,
        bytes32 source,
        uint256 t,
        uint256 duration,
        uint256 plannedOffline,
        uint256 plannedServed
    ) external onlyController {
        require(
            nonce != bytes32(0) && runs[nonce].t == 0 && t > delta && duration > 0 && delta + plannedOffline < t
                && plannedServed >= t,
            "run precheck"
        );
        require(source == bytes32(0) || source == ledger.currentState(), "source");
        runs[nonce] = Run(source, t, block.timestamp + duration, false, false, 0);
    }

    function postRunKey(bytes32 nonce, uint256 dealer, BN254.Point calldata pk, BN254.Signature calldata sig) external {
        Run storage r = runs[nonce];
        require(r.t > 0 && !r.closed && !hasRunKey[nonce][dealer] && BN254.valid(pk, true), "key phase");
        bytes32 d = keccak256(
            abi.encode(keccak256("VESS_RUN_KEY_V1"), r.source, nonce, r.t, dealer, pk, ledger.keyGeneration(dealer))
        );
        require(checkSigner(dealer, d, sig), "signature");
        runKey[nonce][dealer] = pk;
        hasRunKey[nonce][dealer] = true;
        r.listed++;
    }

    function closeRunKeys(bytes32 nonce) external onlyController {
        Run storage r = runs[nonce];
        require(!r.closed && r.listed >= nD - fD, "key quorum");
        r.closed = true;
    }

    function runAD(bytes32 nonce, uint256 dealer) public view returns (bytes32) {
        Run storage r = runs[nonce];
        return keccak256(abi.encode(keccak256("VESS_RUN_AD_V1"), r.source, nonce, dealer, r.t));
    }

    function postContribution(
        bytes32 nonce,
        uint256 dealer,
        BN254.Point[] calldata coefficients,
        bytes32 recordsRoot,
        BN254.Signature calldata sig,
        BN254.Point calldata sourceConstant,
        Merkle.Opening calldata sourceOpening
    ) external {
        Run storage r = runs[nonce];
        require(
            r.closed && !r.finished && hasRunKey[nonce][dealer] && !contributed[nonce][dealer]
                && block.timestamp <= r.deadline,
            "contribution phase"
        );
        require(coefficients.length == r.t * kD, "coefficient count");
        for (uint256 i = 0; i < coefficients.length; i++) {
            require(BN254.valid(coefficients[i], false), "curve");
        }
        bytes32 root = Merkle.rootPoints(coefficients);
        bytes32 d = keccak256(
            abi.encode(
                keccak256("VESS_CONTRIBUTION_V1"),
                r.source,
                nonce,
                dealer,
                r.t,
                root,
                recordsRoot,
                ledger.keyGeneration(dealer)
            )
        );
        require(checkSigner(dealer, d, sig), "signature");
        contributed[nonce][dealer] = true;
        contributionRoot[nonce][dealer] = root;
        runRecordRoot[nonce][dealer] = recordsRoot;
        if (r.source == bytes32(0)) {
            if (!BN254.zero(coefficients[0])) disqualified[nonce][dealer] = true;
        } else {
            require(
                sourceOpening.index == 0 && sourceOpening.count == ledger.threshold(r.source)
                    && Merkle.verify(ledger.rowRoot(r.source, dealer), abi.encode(sourceConstant), sourceOpening),
                "source anchor"
            );
            if (!BN254.equal(sourceConstant, coefficients[0])) disqualified[nonce][dealer] = true;
        }
        emit Contribution(nonce, dealer, coefficients, recordsRoot);
    }

    function complainMissing(bytes32 nonce, uint256 dealer, uint256 recipient, BN254.Signature calldata sig) external {
        Run storage r = runs[nonce];
        require(
            !r.finished && block.timestamp <= r.deadline && hasRunKey[nonce][recipient] && dealer > 0 && dealer <= nD,
            "complaint phase"
        );
        bytes32 d = keccak256(abi.encode(keccak256("VESS_MISSING_V1"), nonce, dealer, recipient));
        require(checkSigner(recipient, d, sig), "complainant");
        missing[nonce][dealer][recipient] = true;
    }

    function genRecordDigest(
        bytes32 nonce,
        uint256 dealer,
        uint256 recipient,
        BN254.Header memory header,
        uint256[] memory ciphertext
    ) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("VESS_GEN_COMPONENT_V1"),
                runAD(nonce, dealer),
                recipient,
                runKey[nonce][recipient],
                keccak256(abi.encode(header)),
                keccak256(abi.encodePacked(uint256(ciphertext.length), ciphertext))
            )
        );
    }

    function answerMissing(
        bytes32 nonce,
        uint256 dealer,
        uint256 recipient,
        BN254.Header calldata header,
        uint256[] calldata ciphertext,
        Merkle.Opening calldata proof
    ) external {
        Run storage r = runs[nonce];
        require(!r.finished && block.timestamp <= r.deadline && missing[nonce][dealer][recipient], "missing");
        bytes32 digest = genRecordDigest(nonce, dealer, recipient, header, ciphertext);
        require(
            proof.index == recipient - 1 && proof.count == nD
                && Merkle.verify(runRecordRoot[nonce][dealer], abi.encode(digest), proof),
            "ciphertext anchor"
        );
        answered[nonce][dealer][recipient] = true;
        emit CiphertextAnswer(nonce, dealer, recipient, abi.encode(header, ciphertext));
    }

    function complainPublic(
        bytes32 nonce,
        uint256 dealer,
        uint256 recipient,
        BN254.Header calldata header,
        uint256[] calldata ciphertext,
        Merkle.Opening calldata proof
    ) external returns (bool validComplaint) {
        Run storage r = runs[nonce];
        require(!r.finished && block.timestamp <= r.deadline, "complaint phase");
        bytes32 d = genRecordDigest(nonce, dealer, recipient, header, ciphertext);
        require(
            proof.index == recipient - 1 && proof.count == nD
                && Merkle.verify(runRecordRoot[nonce][dealer], abi.encode(d), proof),
            "record anchor"
        );
        validComplaint = ciphertext.length != 2 * r.t || !BN254.pop(runAD(nonce, dealer), header);
        for (uint256 i = 0; i < ciphertext.length; i++) {
            if (ciphertext[i] >= BN254.Q) validComplaint = true;
        }
        if (validComplaint) disqualified[nonce][dealer] = true;
    }

    function complainInvalid(
        bytes32 nonce,
        uint256 dealer,
        uint256 recipient,
        BN254.Header calldata header,
        uint256[] calldata ciphertext,
        Merkle.Opening calldata recordProof,
        BN254.DecProof calldata dec,
        uint256 coefficient,
        BN254.Point[] calldata commitments,
        Merkle.Opening[] calldata proofs
    ) external returns (bool validComplaint) {
        Run storage r = runs[nonce];
        require(
            !r.finished && block.timestamp <= r.deadline && recipient > 0 && recipient <= nD && coefficient < r.t,
            "complaint phase"
        );
        require(ciphertext.length == 2 * r.t && commitments.length == kD && proofs.length == kD, "length");
        bytes32 digest = genRecordDigest(nonce, dealer, recipient, header, ciphertext);
        require(
            recordProof.index == recipient - 1 && recordProof.count == nD
                && Merkle.verify(runRecordRoot[nonce][dealer], abi.encode(digest), recordProof),
            "record anchor"
        );
        (bool ok, uint256[] memory plaintext) =
            BN254.decrypt(runAD(nonce, dealer), recipient, runKey[nonce][recipient], header, ciphertext, dec);
        if (!ok) return false;
        BN254.Point memory expected;
        uint256 power = 1;
        for (uint256 j = 0; j < kD; j++) {
            require(
                proofs[j].index == coefficient * kD + j && proofs[j].count == r.t * kD
                    && Merkle.verify(contributionRoot[nonce][dealer], abi.encode(commitments[j]), proofs[j]),
                "coefficient anchor"
            );
            expected = BN254.add(expected, BN254.mul(commitments[j], power));
            power = mulmod(power, recipient, BN254.Q);
        }
        validComplaint =
            !BN254.equal(BN254.commit(plaintext[2 * coefficient], plaintext[2 * coefficient + 1]), expected);
        if (validComplaint) disqualified[nonce][dealer] = true;
    }

    function finishRun(bytes32 nonce) external onlyController returns (uint256[] memory) {
        Run storage r = runs[nonce];
        require(r.closed && !r.finished && block.timestamp > r.deadline, "complaint window");
        r.finished = true;
        for (uint256 j = 1; j <= nD; j++) {
            bool good = hasRunKey[nonce][j] && contributed[nonce][j] && !disqualified[nonce][j];
            for (uint256 i = 1; i <= nD; i++) {
                if (missing[nonce][j][i] && !answered[nonce][j][i]) good = false;
            }
            if (good) qualified[nonce].push(j);
        }
        if (qualified[nonce].length < nD - fD) delete qualified[nonce];
        emit GenerationQualified(nonce, qualified[nonce]);
        return qualified[nonce];
    }

    function qualifiedDealers(bytes32 nonce) external view returns (uint256[] memory) {
        return qualified[nonce];
    }

    function finished(bytes32 nonce) external view returns (bool) {
        return runs[nonce].finished;
    }

    function source(bytes32 nonce) external view returns (bytes32) {
        return runs[nonce].source;
    }

    function threshold(bytes32 nonce) external view returns (uint256) {
        return runs[nonce].t;
    }
}
