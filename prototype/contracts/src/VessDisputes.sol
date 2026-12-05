pragma solidity ^0.8.30;
import "./VessLedger.sol";

contract VessDisputes {
    VessLedger public immutable ledger;
    uint256 public constant DEPOSIT = 1e15;
    uint256 public constant SERVICE_FEE = 1e12;
    uint256 public immutable window;
    mapping(address => uint256) public credit;
    uint256 public nextId = 1;

    struct Evidence {
        VessLedger.RecordMetadata record;
        bytes kzg;
        Merkle.Opening opening;
    }

    struct Endpoints {
        bytes32 root;
        BN254.Point first;
        BN254.Point last;
        Merkle.Opening firstProof;
        Merkle.Opening lastProof;
    }

    struct Game {
        address claimant;
        uint256 dealer;
        bytes32 nonce;
        uint256 recipient;
        uint256 length;
        uint256 lo;
        uint256 hi;
        BN254.Point low;
        BN254.Point claimantHigh;
        BN254.Point dealerHigh;
        bytes32 claimantRoot;
        bytes32 dealerRoot;
        uint256 deadline;
        uint8 outcome;
        bool closed;
        bool responded;
        bool claimantMid;
        bool dealerMid;
        BN254.Point cv;
        BN254.Point dv;
    }
    mapping(uint256 => Game) public games;

    struct Availability {
        address claimant;
        bytes32 nonce;
        uint256 recipient;
        uint256 dealer;
        uint256 deadline;
        uint8 status;
    }
    mapping(uint256 => Availability) public availability;
    event Judgment(uint256 indexed id, uint256 indexed dealer, uint8 outcome, bool nonResponse, string kind);
    event AvailabilityAnswered(uint256 indexed id, bytes record);

    constructor(address endpoint, uint256 duration) {
        require(duration > 0, "window");
        ledger = VessLedger(endpoint);
        window = duration;
    }

    function withdraw() external {
        uint256 amount = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: amount}("");
        require(ok, "withdraw");
    }

    function authenticate(Evidence calldata e) external view returns (bool) {
        VessLedger.Admission memory a = ledger.admission(e.record.nonce, e.record.recipient, e.record.dealer);
        if (
            a.digest == bytes32(0) || a.digest != ledger.recordDigest(e.record) || a.generation != e.record.generation
                || e.kzg.length != 192
        ) return false;
        bytes32 versioned;
        bytes32 z;
        bytes32 y;
        bytes calldata k = e.kzg;
        assembly ("memory-safe") {
            versioned := calldataload(k.offset)
            z := calldataload(add(k.offset, 32))
            y := calldataload(add(k.offset, 64))
        }
        if (
            versioned != a.blobHash || y != a.blobRoot || z != bytes32(uint256(1)) || e.opening.count != a.blobCount
                || e.opening.index != a.index
        ) return false;
        (bool ok, bytes memory out) = address(10).staticcall(e.kzg);
        return ok && out.length == 64 && Merkle.verify(a.blobRoot, abi.encode(a.digest), e.opening)
            && BN254.signature(ledger.recordKey(e.record.dealer, a.generation), a.digest, e.record.signature);
    }

    function admitted(Evidence calldata e) internal view returns (bool) {
        try this.authenticate(e) returns (bool ok) {
            return ok;
        } catch {
            return false;
        }
    }

    function immediate(uint256 dealer, uint8 outcome, string memory kind) internal returns (uint256 id) {
        id = nextId++;
        if (outcome == 2) {
            ledger.slash{value: msg.value}(dealer, msg.sender, msg.value);
        } else {
            address payee = ledger.dealerPayee(dealer);
            credit[payee] += msg.value;
        }
        emit Judgment(id, dealer, outcome, false, kind);
    }

    function plaintext(
        Evidence calldata e,
        BN254.Header calldata h,
        uint256[] calldata ciphertext,
        BN254.DecProof calldata proof
    ) external payable returns (uint256 id) {
        require(msg.value == DEPOSIT, "deposit");
        if (
            !admitted(e) || e.record.headerHash != keccak256(abi.encode(h))
                || e.record.cipherHash != keccak256(abi.encodePacked(uint256(ciphertext.length), ciphertext))
        ) return immediate(e.record.dealer, 1, "inadmissible");
        if (ciphertext.length != 2) return immediate(e.record.dealer, 2, "plaintext-encoding");
        for (uint256 j = 0; j < ciphertext.length; j++) {
            if (ciphertext[j] >= BN254.Q) return immediate(e.record.dealer, 2, "plaintext-encoding");
        }
        bytes32 ad = ledger.recordAD(e.record);
        if (!BN254.pop(ad, h)) return immediate(e.record.dealer, 2, "plaintext-pop");
        (bool valid, uint256[] memory p) = BN254.decrypt(ad, e.record.recipient, e.record.pk, h, ciphertext, proof);
        uint8 outcome = valid && !BN254.equal(BN254.commit(p[0], p[1]), e.record.evaluation) ? 2 : 1;
        return immediate(e.record.dealer, outcome, "plaintext");
    }

    function stateParameters(bytes32 nonce) internal view returns (uint256 t, bytes32 source, uint256 format) {
        (t,, source,, format,,) = ledger.states(nonce);
    }

    function endpoints(Endpoints calldata e, uint256 length, bool claimant, BN254.Point memory evaluation)
        internal
        pure
        returns (bool)
    {
        return BN254.zero(e.first) && BN254.valid(e.last, false) && e.firstProof.index == 0
            && e.lastProof.index == length && e.firstProof.count == length + 1 && e.lastProof.count == length + 1
            && Merkle.verify(e.root, abi.encode(e.first), e.firstProof)
            && Merkle.verify(e.root, abi.encode(e.last), e.lastProof)
            && (claimant ? !BN254.equal(e.last, evaluation) : BN254.equal(e.last, evaluation));
    }

    function openEvaluation(Evidence calldata e, Endpoints calldata trace) external payable returns (uint256 id) {
        require(msg.value == DEPOSIT, "deposit");
        if (!admitted(e)) return immediate(e.record.dealer, 1, "inadmissible");
        (uint256 t, bytes32 source, uint256 format) = stateParameters(e.record.nonce);
        uint256 old = ledger.threshold(source);
        uint256 length = format == 0 && old > t ? old : t;
        if (!endpoints(trace, length, true, e.record.evaluation)) {
            return immediate(e.record.dealer, 1, "claimant-endpoints");
        }
        id = nextId++;
        Game storage g = games[id];
        g.claimant = msg.sender;
        g.dealer = e.record.dealer;
        g.nonce = e.record.nonce;
        g.recipient = e.record.recipient;
        g.length = length;
        g.hi = length;
        g.claimantHigh = trace.last;
        g.dealerHigh = e.record.evaluation;
        g.claimantRoot = trace.root;
        g.deadline = block.timestamp + window;
    }

    function settle(uint256 id, uint8 outcome, bool nonResponse) internal {
        Game storage g = games[id];
        require(!g.closed, "closed");
        g.closed = true;
        g.outcome = outcome;
        if (outcome == 2) {
            ledger.slash{value: DEPOSIT}(g.dealer, g.claimant, DEPOSIT);
        } else if (outcome == 3) {
            ledger.slash(g.dealer, address(0), 0);
            credit[address(0)] += DEPOSIT;
        } else {
            credit[ledger.dealerPayee(g.dealer)] += DEPOSIT;
        }
        emit Judgment(id, g.dealer, outcome, nonResponse, "evaluation");
    }

    function respondEvaluation(uint256 id, Endpoints calldata trace) external {
        Game storage g = games[id];
        require(
            !g.closed && !g.responded && msg.sender == ledger.dealerPayee(g.dealer) && block.timestamp <= g.deadline,
            "dealer response"
        );
        if (!endpoints(trace, g.length, false, g.dealerHigh)) {
            settle(id, 2, false);
            return;
        }
        g.dealerRoot = trace.root;
        g.responded = true;
        g.deadline = block.timestamp + window;
    }

    function midpoint(uint256 id, BN254.Point calldata value, Merkle.Opening calldata proof) external {
        Game storage g = games[id];
        require(!g.closed && g.responded && g.hi > g.lo + 1 && block.timestamp <= g.deadline, "midpoint phase");
        bool claimant = msg.sender == g.claimant;
        require(claimant || msg.sender == ledger.dealerPayee(g.dealer), "party");
        require(claimant ? !g.claimantMid : !g.dealerMid, "duplicate midpoint");
        uint256 mid = (g.lo + g.hi) / 2;
        bytes32 root = claimant ? g.claimantRoot : g.dealerRoot;
        if (
            !BN254.valid(value, false) || proof.index != mid || proof.count != g.length + 1
                || !Merkle.verify(root, abi.encode(value), proof)
        ) {
            settle(id, claimant ? 1 : 2, false);
            return;
        }
        if (claimant) {
            g.claimantMid = true;
            g.cv = value;
        } else {
            g.dealerMid = true;
            g.dv = value;
        }
        if (g.claimantMid && g.dealerMid) {
            if (BN254.equal(g.cv, g.dv)) {
                g.lo = mid;
                g.low = g.cv;
            } else {
                g.hi = mid;
                g.claimantHigh = g.cv;
                g.dealerHigh = g.dv;
            }
            g.claimantMid = false;
            g.dealerMid = false;
            g.deadline = block.timestamp + window;
        }
    }

    function rowEntry(
        bytes32 nonce,
        uint256 dealer,
        uint256 index,
        BN254.Point calldata p,
        Merkle.Opening calldata proof
    ) internal view returns (BN254.Point memory) {
        uint256 t = ledger.threshold(nonce);
        if (index >= t) {
            require(BN254.zero(p) && proof.count == 0, "padding");
            return p;
        }
        require(
            BN254.valid(p, false) && proof.index == index && proof.count == t
                && Merkle.verify(ledger.rowRoot(nonce, dealer), abi.encode(p), proof),
            "row anchor"
        );
        return p;
    }

    function finishEvaluation(
        uint256 id,
        BN254.Point calldata target,
        Merkle.Opening calldata targetProof,
        BN254.Point calldata sourcePoint,
        Merkle.Opening calldata sourceProof
    ) external {
        Game storage g = games[id];
        require(!g.closed && g.responded && g.hi == g.lo + 1 && block.timestamp <= g.deadline, "final step");
        (, bytes32 source, uint256 format) = stateParameters(g.nonce);
        BN254.Point memory coefficient = rowEntry(g.nonce, g.dealer, g.lo, target, targetProof);
        if (format == 0) {
            coefficient = BN254.sub(coefficient, rowEntry(source, g.dealer, g.lo, sourcePoint, sourceProof));
        }
        BN254.Point memory expected = BN254.add(g.low, BN254.mul(coefficient, BN254.pow(g.recipient, g.lo, BN254.Q)));
        uint8 outcome = (BN254.equal(expected, g.claimantHigh) ? 0 : 1) | (BN254.equal(expected, g.dealerHigh) ? 0 : 2);
        require(outcome != 0, "interval invariant");
        settle(id, outcome, false);
    }

    function timeoutEvaluation(uint256 id) external {
        Game storage g = games[id];
        require(g.claimant != address(0) && !g.closed && block.timestamp > g.deadline, "deadline");
        uint8 outcome = !g.responded ? 2 : (g.hi == g.lo + 1 ? 3 : ((g.claimantMid ? 0 : 1) | (g.dealerMid ? 0 : 2)));
        settle(id, outcome, true);
    }

    function openAvailability(bytes32 nonce, uint256 recipient, uint256 dealer, BN254.Signature calldata signature)
        external
        payable
        returns (uint256 id)
    {
        require(
            msg.value == DEPOSIT && ledger.isCommitted(nonce) && ledger.reserved(nonce, recipient) && dealer > 0
                && dealer <= ledger.nD(),
            "availability scope/deposit"
        );
        (,, BN254.Point memory signer,) = ledger.identities(recipient);
        bytes32 d = keccak256(abi.encode(keccak256("VESS_AVAILABILITY_V1"), nonce, recipient, dealer, msg.sender));
        require(BN254.signature(signer, d, signature), "recipient signature");
        id = nextId++;
        availability[id] = Availability(msg.sender, nonce, recipient, dealer, block.timestamp + window, 0);
    }

    function answerAvailability(uint256 id, Evidence calldata e, BN254.Header calldata h, uint256[] calldata ciphertext)
        external
        returns (bool)
    {
        Availability storage a = availability[id];
        require(a.status == 0 && block.timestamp <= a.deadline, "availability phase");
        if (
            e.record.nonce != a.nonce || e.record.recipient != a.recipient || e.record.dealer != a.dealer
                || !admitted(e) || e.record.headerHash != keccak256(abi.encode(h))
                || e.record.cipherHash != keccak256(abi.encodePacked(uint256(ciphertext.length), ciphertext))
        ) return false;
        a.status = 1;
        credit[a.claimant] += DEPOSIT - SERVICE_FEE;
        credit[ledger.dealerPayee(a.dealer)] += SERVICE_FEE;
        emit AvailabilityAnswered(id, abi.encode(e.record, h, ciphertext, e.kzg, e.opening));
        return true;
    }

    function timeoutAvailability(uint256 id) external {
        Availability storage a = availability[id];
        require(a.claimant != address(0) && a.status == 0 && block.timestamp > a.deadline, "availability deadline");
        a.status = 2;
        ledger.slash{value: DEPOSIT}(a.dealer, a.claimant, DEPOSIT);
        emit Judgment(id, a.dealer, 2, true, "availability");
    }
}
