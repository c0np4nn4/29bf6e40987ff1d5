pragma solidity ^0.8.30;
import "./BN254.sol";
import "./Merkle.sol";

interface IGenerationBoard {
    function finished(bytes32) external view returns (bool);
    function source(bytes32) external view returns (bytes32);
    function threshold(bytes32) external view returns (uint256);
    function qualifiedDealers(bytes32) external view returns (uint256[] memory);
}

contract VessLedger {
    using BN254 for BN254.Point;
    address public immutable controller;
    uint256 public immutable nD;
    uint256 public immutable kD;
    uint256 public immutable fD;
    uint256 public immutable delta;
    bool public immutable cumulative;
    mapping(uint256 => uint256) public keyGeneration;
    mapping(uint256 => mapping(uint256 => BN254.Point)) internal recordKeys;
    mapping(uint256 => address) public dealerPayee;
    mapping(uint256 => uint256) public dealerBond;
    mapping(address => uint256) public credit;
    address public adjudicator;
    IGenerationBoard public board;

    function setBoard(address value) external onlyController {
        require(address(board) == address(0), "board immutable");
        board = IGenerationBoard(value);
    }

    function threshold(bytes32 nonce) external view returns (uint256) {
        return states[nonce].t;
    }
    bytes32 public currentState;

    struct State {
        uint256 t;
        uint256 epoch;
        bytes32 parent;
        bytes32 digest;
        uint256 format;
        bytes32 c0Root;
        bool exists;
    }
    mapping(bytes32 => State) public states;
    mapping(bytes32 => mapping(uint256 => bytes32)) public rowRoot;
    mapping(bytes32 => mapping(uint256 => bytes32)) public tokenRowHash;

    struct SourceLog {
        uint256 revision;
        bytes32 root;
        bytes32 active;
        bool closed;
        uint256 chargedCount;
    }
    mapping(bytes32 => SourceLog) public logs;
    mapping(bytes32 => mapping(uint256 => bool)) public charged;
    mapping(bytes32 => mapping(uint256 => bool)) public incoming;
    mapping(bytes32 => uint256[]) internal incomingIds;
    mapping(bytes32 => mapping(uint256 => bytes32)) internal applied;
    mapping(bytes32 => mapping(uint256 => bytes32)) public appliedRoot;
    mapping(bytes32 => mapping(uint256 => bytes32)) public certificate;

    struct Attempt {
        uint8 status;
        bytes32 source;
        bytes32 serveHash;
        uint256[] serve;
        uint256[] offline;
    }
    mapping(bytes32 => Attempt) internal attempts;
    mapping(bytes32 => mapping(uint256 => bool)) public served;
    mapping(bytes32 => mapping(uint256 => bool)) public reserved;
    mapping(bytes32 => mapping(uint256 => bool)) public acknowledged;
    mapping(bytes32 => mapping(uint256 => bool)) public deferred;

    struct Identity {
        bool issued;
        BN254.Point pk;
        BN254.Point signer;
        bytes32 state;
    }

    struct Pending {
        bool exists;
        BN254.Point pk;
        BN254.Point signer;
        bytes32 state;
        uint256 deadline;
    }
    mapping(uint256 => Identity) public identities;
    mapping(uint256 => Pending) public pending;
    mapping(bytes32 => uint256) public pendingCount;
    mapping(bytes32 => bool) public usedKeys;

    struct Admission {
        bytes32 digest;
        bytes32 blobHash;
        bytes32 blobRoot;
        uint256 generation;
        uint256 blobCount;
        uint256 index;
    }
    mapping(bytes32 => mapping(uint256 => mapping(uint256 => Admission))) public admitted;
    mapping(bytes32 => mapping(uint256 => uint256)) public recordCount;
    mapping(bytes32 => mapping(bytes32 => bool)) public publishedBlob;
    event Transition(bytes32 indexed nonce, uint8 status, uint256 revision, bytes32 root);
    event BlobPublished(bytes32 indexed nonce, bytes32 indexed versionedHash, bytes32 root, uint256 count);
    modifier onlyController() {
        require(msg.sender == controller, "controller");
        _;
    }

    constructor(uint256 n, uint256 k, uint256 f, uint256 d, bool policy) {
        require(n >= 3 * f + 1 && k > f && n - 2 * f >= k, "committee");
        controller = msg.sender;
        nD = n;
        kD = k;
        fD = f;
        delta = d;
        cumulative = policy;
    }

    function setAdjudicator(address a) external onlyController {
        require(adjudicator == address(0) && a != address(0), "adjudicator immutable");
        adjudicator = a;
    }

    function registerDealer(uint256 dealer, BN254.Point calldata pk, address payee) external payable onlyController {
        require(dealer > 0 && dealer <= nD && BN254.valid(pk, true) && BN254.zero(recordKeys[dealer][0]), "dealer");
        recordKeys[dealer][0] = pk;
        dealerPayee[dealer] = payee;
        dealerBond[dealer] += msg.value;
    }

    function fundDealer(uint256 dealer) external payable {
        require(!BN254.zero(recordKeys[dealer][keyGeneration[dealer]]), "dealer");
        dealerBond[dealer] += msg.value;
    }

    function rotateDealer(uint256 dealer, BN254.Point calldata pk) external onlyController {
        require(dealer > 0 && dealer <= nD && BN254.valid(pk, true), "key");
        uint256 gen = ++keyGeneration[dealer];
        recordKeys[dealer][gen] = pk;
    }

    function recordKey(uint256 dealer, uint256 generation) external view returns (BN254.Point memory) {
        return recordKeys[dealer][generation];
    }

    function checkSigner(uint256 dealer, bytes32 d, BN254.Signature memory sig) internal view returns (bool) {
        return dealer > 0 && dealer <= nD && BN254.signature(recordKeys[dealer][keyGeneration[dealer]], d, sig);
    }

    function slash(uint256 dealer, address claimant, uint256 fee) external payable {
        require(msg.sender == adjudicator && msg.value == fee, "adjudicator/fee");
        uint256 value = dealerBond[dealer];
        dealerBond[dealer] = 0;
        credit[claimant] += value + fee;
    }

    function withdraw() external {
        uint256 value = credit[msg.sender];
        credit[msg.sender] = 0;
        (bool ok,) = msg.sender.call{value: value}("");
        require(ok, "withdraw");
    }

    function candidateDigest(
        bytes32 nonce,
        bytes32 source,
        uint256 t,
        uint256 epoch,
        uint256 format,
        bytes32 c0,
        bytes32[] memory roots,
        bytes32[] memory tokenHashes
    ) public pure returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("VESS_STATE_V1"),
                source,
                nonce,
                t,
                epoch,
                format,
                c0,
                keccak256(abi.encodePacked(roots)),
                keccak256(abi.encodePacked(tokenHashes))
            )
        );
    }

    function registerCandidate(
        bytes32 nonce,
        bytes32 source,
        uint256 t,
        uint256 epoch,
        uint256 format,
        BN254.Point[] calldata c0,
        bytes32[] calldata roots,
        bytes32[] calldata tokenHashes,
        uint256[] calldata signers,
        BN254.Signature[] calldata signatures
    ) external {
        require(
            !states[nonce].exists && board.finished(nonce) && board.qualifiedDealers(nonce).length >= nD - fD,
            "generation"
        );
        require(
            board.source(nonce) == source && board.threshold(nonce) == t && t > delta && format <= 1
                && roots.length == nD && tokenHashes.length == nD && c0.length == t,
            "state"
        );
        require(
            source == bytes32(0)
                ? currentState == bytes32(0) && epoch == 0
                : source == currentState && epoch == states[source].epoch + 1,
            "source/epoch"
        );
        for (uint256 i = 0; i < c0.length; i++) {
            require(BN254.valid(c0[i], false), "C0 curve");
        }
        bytes32 root = Merkle.rootPoints(c0);
        bytes32 d = candidateDigest(nonce, source, t, epoch, format, root, roots, tokenHashes);
        require(signers.length >= nD - fD && signers.length == signatures.length, "certificate quorum");
        uint256 previous;
        for (uint256 i = 0; i < signers.length; i++) {
            require(signers[i] > previous && checkSigner(signers[i], d, signatures[i]), "state signer");
            previous = signers[i];
        }
        states[nonce] = State(t, epoch, source, d, format, root, true);
        for (uint256 j = 1; j <= nD; j++) {
            rowRoot[nonce][j] = roots[j - 1];
            tokenRowHash[nonce][j] = tokenHashes[j - 1];
        }
        if (source == bytes32(0)) {
            attempts[nonce].status = 3;
            currentState = nonce;
            logs[nonce].root = keccak256(abi.encode("VESS_SOURCE_LOG_V1", nonce));
        }
    }

    function stateDigest(bytes32 nonce) external view returns (bytes32) {
        return states[nonce].digest;
    }

    function status(bytes32 nonce) external view returns (uint8) {
        return attempts[nonce].status;
    }

    function isCommitted(bytes32 nonce) external view returns (bool) {
        return attempts[nonce].status == 3;
    }

    function isAborted(bytes32 nonce) external view returns (bool) {
        return attempts[nonce].status == 2;
    }

    function isActive(bytes32 nonce) external view returns (bool) {
        return attempts[nonce].status == 1;
    }

    function precheck(uint256 t, uint256 offlineCount, uint256 participants) external view returns (bool) {
        return delta + offlineCount < t && participants >= t;
    }

    function ordered(uint256[] memory ids) internal pure {
        uint256 prev;
        for (uint256 i = 0; i < ids.length; i++) {
            require(ids[i] > prev && ids[i] < BN254.Q, "identifier order");
            prev = ids[i];
        }
    }

    function reserve(
        bytes32 source,
        uint256 revision,
        bytes32 oldRoot,
        bytes32 nonce,
        uint256[] calldata serveIds,
        uint256[] calldata additions
    ) external onlyController returns (bytes32) {
        State storage st = states[nonce];
        SourceLog storage l = logs[source];
        Attempt storage a = attempts[nonce];
        ordered(serveIds);
        ordered(additions);
        bytes32 request =
            keccak256(abi.encode("RESERVE", source, revision, oldRoot, nonce, st.digest, serveIds, additions));
        if (applied[source][revision] != bytes32(0)) {
            require(applied[source][revision] == request, "outdated revision");
            return appliedRoot[source][revision];
        }
        require(
            source == currentState && !l.closed && revision == l.revision + 1 && oldRoot == l.root && st.exists
                && st.parent == source,
            "CAS/source"
        );
        require((a.status == 0 && (l.active == bytes32(0) || l.active == nonce)) || a.status == 1, "active attempt");
        bytes32 serveHash = keccak256(abi.encodePacked(serveIds));
        if (a.status != 0) require(a.serveHash == serveHash, "service set immutable");
        uint256 newOffline = a.offline.length;
        uint256 newCharge = l.chargedCount;
        for (uint256 i = 0; i < additions.length; i++) {
            if (!reserved[nonce][additions[i]]) {
                newOffline++;
                if (!charged[source][additions[i]]) newCharge++;
            }
        }
        require(delta + newOffline < st.t, "candidate bound");
        if (st.format == 0) {
            if (cumulative) {
                require(delta + newCharge < states[source].t, "source bound");
            } else {
                uint256 count = incomingIds[source].length;
                for (uint256 i = 0; i < a.offline.length; i++) {
                    if (!incoming[source][a.offline[i]]) count++;
                }
                for (uint256 i = 0; i < additions.length; i++) {
                    if (!reserved[nonce][additions[i]] && !incoming[source][additions[i]]) count++;
                }
                require(delta + count < states[source].t, "source bound");
            }
        }
        if (a.status == 0) {
            a.status = 1;
            a.source = source;
            a.serveHash = serveHash;
            a.serve = serveIds;
            for (uint256 i = 0; i < serveIds.length; i++) {
                served[nonce][serveIds[i]] = true;
            }
        }
        for (uint256 i = 0; i < additions.length; i++) {
            if (!reserved[nonce][additions[i]]) {
                uint256 recipient = additions[i];
                reserved[nonce][recipient] = true;
                a.offline.push(recipient);
                if (st.format == 0 && cumulative && !charged[source][recipient]) {
                    charged[source][recipient] = true;
                    l.chargedCount++;
                }
            }
        }
        l.active = nonce;
        l.revision = revision;
        l.root = keccak256(abi.encode(oldRoot, revision, request, l.chargedCount));
        applied[source][revision] = request;
        appliedRoot[source][revision] = l.root;
        certify(source, revision, oldRoot, nonce);
        emit Transition(nonce, 1, revision, l.root);
        return l.root;
    }

    function canDeliver(bytes32 nonce, uint256 recipient) external view returns (bool) {
        return attempts[nonce].status == 1 && served[nonce][recipient] && !deferred[nonce][recipient];
    }

    function canRelease(bytes32 nonce, uint256 recipient) external view returns (bool) {
        return attempts[nonce].status == 1 && reserved[nonce][recipient];
    }

    function ack(bytes32 nonce, uint256[] calldata participants, BN254.Signature[] calldata signatures) external {
        require(attempts[nonce].status == 1 && participants.length == signatures.length, "ack phase");
        for (uint256 j = 0; j < participants.length; j++) {
            uint256 i = participants[j];
            require(served[nonce][i] && !deferred[nonce][i] && identities[i].issued, "not served");
            require(
                BN254.signature(
                    identities[i].signer, keccak256(abi.encode(keccak256("VESS_ACK_V1"), nonce, i)), signatures[j]
                ),
                "ack signature"
            );
            acknowledged[nonce][i] = true;
        }
    }

    function certify(bytes32 source, uint256 revision, bytes32 oldRoot, bytes32 nonce) internal {
        State storage st = states[nonce];
        certificate[source][revision] = keccak256(
            abi.encode(
                keccak256("VESS_RESERVATION_CERTIFICATE_V1"),
                source,
                revision,
                oldRoot,
                nonce,
                st.digest,
                st.format,
                keccak256(abi.encodePacked(attempts[nonce].offline)),
                logs[source].root
            )
        );
    }

    function defer(bytes32 nonce, uint256 revision, bytes32 oldRoot, uint256 recipient) external onlyController {
        Attempt storage a = attempts[nonce];
        SourceLog storage l = logs[a.source];
        bytes32 request = keccak256(abi.encode("DEFER", nonce, revision, oldRoot, recipient));
        if (applied[a.source][revision] != bytes32(0)) {
            require(applied[a.source][revision] == request, "outdated revision");
            return;
        }
        require(
            a.status == 1 && served[nonce][recipient] && !deferred[nonce][recipient] && revision == l.revision + 1
                && oldRoot == l.root,
            "defer"
        );
        deferred[nonce][recipient] = true;
        l.revision = revision;
        l.root = keccak256(abi.encode(oldRoot, "DEFER", nonce, recipient, revision));
        applied[a.source][revision] = request;
        appliedRoot[a.source][revision] = l.root;
        certify(a.source, revision, oldRoot, nonce);
        emit Transition(nonce, 1, revision, l.root);
    }

    function abort(bytes32 nonce, uint256 revision, bytes32 oldRoot) external onlyController {
        Attempt storage a = attempts[nonce];
        SourceLog storage l = logs[a.source];
        bytes32 request = keccak256(abi.encode("ABORT", nonce, revision, oldRoot));
        if (applied[a.source][revision] != bytes32(0)) {
            require(applied[a.source][revision] == request, "outdated revision");
            return;
        }
        require(a.status == 1 && revision == l.revision + 1 && oldRoot == l.root, "abort");
        a.status = 2;
        l.active = bytes32(0);
        l.revision = revision;
        l.root = keccak256(abi.encode(oldRoot, "ABORT", nonce, revision));
        applied[a.source][revision] = request;
        appliedRoot[a.source][revision] = l.root;
        certify(a.source, revision, oldRoot, nonce);
        emit Transition(nonce, 2, revision, l.root);
    }

    function commit(bytes32 nonce, uint256 revision, bytes32 oldRoot) external onlyController {
        Attempt storage a = attempts[nonce];
        SourceLog storage l = logs[a.source];
        bytes32 request = keccak256(abi.encode("COMMIT", nonce, revision, oldRoot));
        if (applied[a.source][revision] != bytes32(0)) {
            require(applied[a.source][revision] == request, "outdated revision");
            return;
        }
        require(
            a.status == 1 && a.source == currentState && revision == l.revision + 1 && oldRoot == l.root
                && pendingCount[a.source] == 0,
            "commit state/pending"
        );
        uint256 count = a.offline.length;
        for (uint256 j = 0; j < a.offline.length; j++) {
            require(recordCount[nonce][a.offline[j]] >= nD - fD, "record quorum");
        }
        for (uint256 j = 0; j < a.serve.length; j++) {
            uint256 i = a.serve[j];
            if (!deferred[nonce][i] && !reserved[nonce][i]) {
                require(acknowledged[nonce][i], "ack missing");
                count++;
            }
        }
        require(count >= states[nonce].t, "served threshold");
        a.status = 3;
        l.closed = true;
        l.active = bytes32(0);
        l.revision = revision;
        l.root = keccak256(abi.encode(oldRoot, "COMMIT", nonce, revision));
        applied[a.source][revision] = request;
        appliedRoot[a.source][revision] = l.root;
        certify(a.source, revision, oldRoot, nonce);
        currentState = nonce;
        logs[nonce].root = keccak256(abi.encode("VESS_SOURCE_LOG_V1", nonce));
        for (uint256 j = 0; j < a.offline.length; j++) {
            uint256 i = a.offline[j];
            incoming[nonce][i] = true;
            incomingIds[nonce].push(i);
            charged[nonce][i] = true;
            logs[nonce].chargedCount++;
        }
        emit Transition(nonce, 3, revision, l.root);
    }

    function beginIssue(
        uint256 i,
        bytes32 source,
        BN254.Point calldata pk,
        BN254.Point calldata signer,
        uint256 deadline,
        bool reissue
    ) external onlyController {
        require(
            i > 0 && i < BN254.Q && source == currentState && attempts[source].status == 3 && deadline > block.timestamp
                && !pending[i].exists,
            "issuance"
        );
        require(identities[i].issued == reissue && BN254.valid(pk, true) && BN254.valid(signer, true), "identity/key");
        bytes32 key = keccak256(abi.encode(pk));
        require(!usedKeys[key], "key reused");
        usedKeys[key] = true;
        pending[i] = Pending(true, pk, signer, source, deadline);
        pendingCount[source]++;
    }

    function canIssue(bytes32 source, uint256 i) external view returns (bool) {
        return pending[i].exists && pending[i].state == source && source == currentState
            && block.timestamp <= pending[i].deadline;
    }

    function finishIssue(uint256 i, BN254.Signature calldata sig) external {
        Pending memory p = pending[i];
        require(p.exists && p.state == currentState && block.timestamp <= p.deadline, "pending");
        bytes32 d = keccak256(abi.encode(keccak256("VESS_ISSUED_V1"), p.state, i, p.pk, p.signer));
        require(BN254.signature(p.signer, d, sig), "issue acknowledgment");
        identities[i] = Identity(true, p.pk, p.signer, p.state);
        pendingCount[p.state]--;
        delete pending[i];
    }

    function expireIssue(uint256 i) external {
        Pending memory p = pending[i];
        require(p.exists && block.timestamp > p.deadline, "deadline");
        pendingCount[p.state]--;
        delete pending[i];
    }

    struct RecordMetadata {
        bytes32 nonce;
        uint256 dealer;
        uint256 recipient;
        BN254.Point pk;
        BN254.Point evaluation;
        bytes32 headerHash;
        bytes32 cipherHash;
        uint256 generation;
        BN254.Signature signature;
    }

    function recordAD(RecordMetadata memory r) public view returns (bytes32) {
        State storage st = states[r.nonce];
        return keccak256(
            abi.encode(
                keccak256("VESS_RECORD_AD_V1"),
                st.parent,
                r.nonce,
                st.format,
                r.dealer,
                r.recipient,
                tokenRowHash[r.nonce][r.dealer],
                r.evaluation
            )
        );
    }

    function recordDigest(RecordMetadata memory r) public view returns (bytes32) {
        return keccak256(
            abi.encode(
                keccak256("VESS_RECORD_SIGNATURE_V1"), recordAD(r), r.pk, r.headerHash, r.cipherHash, r.generation
            )
        );
    }

    mapping(bytes32 => bytes32[]) internal stateBlobRoots;
    mapping(bytes32 => mapping(uint256 => bytes32)) public stateBlobHash;
    mapping(bytes32 => uint256) public stateBlobsPosted;
    event StateBlobPublished(bytes32 indexed nonce, uint256 index, bytes32 versionedHash);

    function stateBlobCount(bytes32 nonce) external view returns (uint256) {
        return stateBlobRoots[nonce].length;
    }

    function certifyStateBlobs(
        bytes32 nonce,
        bytes32[] calldata roots,
        uint256[] calldata signers,
        BN254.Signature[] calldata signatures
    ) external {
        require(
            attempts[nonce].status == 1 && roots.length > 0 && stateBlobRoots[nonce].length == 0,
            "state publication phase"
        );
        require(signers.length >= nD - fD && signers.length == signatures.length, "state blob quorum");
        bytes32 d = keccak256(
            abi.encode(
                keccak256("VESS_STATE_BLOBS_V1"), nonce, states[nonce].digest, keccak256(abi.encodePacked(roots))
            )
        );
        uint256 previous;
        for (uint256 j = 0; j < signers.length; j++) {
            require(signers[j] > previous && checkSigner(signers[j], d, signatures[j]), "state blob signature");
            previous = signers[j];
        }
        stateBlobRoots[nonce] = roots;
    }

    function publishStateBlob(bytes32 nonce, uint256 index, uint256 blobIndex, bytes calldata proof) external {
        require(
            attempts[nonce].status == 1 && index < stateBlobRoots[nonce].length
                && stateBlobHash[nonce][index] == bytes32(0) && proof.length == 192,
            "state blob phase/index"
        );
        bytes32 versioned;
        bytes32 z;
        bytes32 root;
        assembly ("memory-safe") {
            versioned := calldataload(proof.offset)
            z := calldataload(add(proof.offset, 32))
            root := calldataload(add(proof.offset, 64))
        }
        require(
            versioned != bytes32(0) && versioned == blobhash(blobIndex) && z == bytes32(uint256(1))
                && root == stateBlobRoots[nonce][index],
            "state blob binding"
        );
        (bool ok, bytes memory output) = address(10).staticcall(proof);
        require(ok && output.length == 64, "state blob KZG");
        stateBlobHash[nonce][index] = versioned;
        stateBlobsPosted[nonce]++;
        emit StateBlobPublished(nonce, index, versioned);
    }

    function publish(
        bytes32 nonce,
        uint256 blobIndex,
        bytes calldata kzgOpening,
        RecordMetadata[] calldata records,
        Merkle.Opening[] calldata proofs
    ) external {
        require(
            attempts[nonce].status == 1 && records.length > 0 && records.length == proofs.length
                && kzgOpening.length == 192,
            "publication phase"
        );
        bytes32 versioned;
        bytes32 z;
        bytes32 root;
        assembly ("memory-safe") {
            versioned := calldataload(kzgOpening.offset)
            z := calldataload(add(kzgOpening.offset, 32))
            root := calldataload(add(kzgOpening.offset, 64))
        }
        require(
            versioned == blobhash(blobIndex) && versioned != bytes32(0) && z == bytes32(uint256(1)),
            "blob transaction binding"
        );
        (bool ok, bytes memory output) = address(10).staticcall(kzgOpening);
        require(ok && output.length == 64, "KZG proof");
        require(!publishedBlob[nonce][versioned], "blob reused");
        publishedBlob[nonce][versioned] = true;
        for (uint256 j = 0; j < records.length; j++) {
            RecordMetadata memory r = records[j];
            require(
                r.nonce == nonce && r.dealer > 0 && r.dealer <= nD && reserved[nonce][r.recipient]
                    && r.generation == keyGeneration[r.dealer],
                "record metadata"
            );
            require(
                identities[r.recipient].issued && BN254.equal(identities[r.recipient].pk, r.pk)
                    && BN254.valid(r.evaluation, false),
                "recipient/evaluation"
            );
            require(admitted[nonce][r.recipient][r.dealer].digest == bytes32(0), "duplicate record");
            bytes32 d = recordDigest(r);
            require(BN254.signature(recordKeys[r.dealer][r.generation], d, r.signature), "record signature");
            require(
                proofs[j].count == records.length && proofs[j].index == j
                    && Merkle.verify(root, abi.encode(d), proofs[j]),
                "record opening"
            );
            admitted[nonce][r.recipient][r.dealer] = Admission(d, versioned, root, r.generation, records.length, j);
            recordCount[nonce][r.recipient]++;
        }
        emit BlobPublished(nonce, versioned, root, records.length);
    }

    function admission(bytes32 nonce, uint256 recipient, uint256 dealer) external view returns (Admission memory) {
        return admitted[nonce][recipient][dealer];
    }
}
