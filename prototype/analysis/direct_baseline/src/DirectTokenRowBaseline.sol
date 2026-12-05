pragma solidity ^0.8.30;
interface ITokenRowAnchor {
    function tokenRowHash(bytes32 nonce,uint256 dealer) external view returns(bytes32);
}
contract DirectTokenRowBaseline {
    struct Point {uint256 x; uint256 y;}

    ITokenRowAnchor public immutable ledger;

    uint256 constant Q=21888242871839275222246405745257275088548364400416034343698204186575808495617;

    constructor(address endpoint){ledger=ITokenRowAnchor(endpoint);}

    function evaluate(bytes32 nonce,uint256 dealer,uint256 recipient,Point calldata expected,Point[] calldata row) external view returns(bool){
        require(recipient>0 && recipient<Q && row.length>0,"identifier/row");

        bytes32 domain=keccak256("VESS_ROW_V1");

        bytes memory material=new bytes(64+64*row.length);

        assembly ("memory-safe") {
            mstore(add(material,32),domain)
            mstore(add(material,64),row.length)
            calldatacopy(add(material,96),row.offset,mul(row.length,64))
        }

        require(keccak256(material)==ledger.tokenRowHash(nonce,dealer),"certified token row");

        uint256[4] memory scratch;

        uint256 rx;uint256 ry;uint256 power=1;

        for(uint256 i=0;i<row.length;i++){
            scratch[0]=row[i].x;scratch[1]=row[i].y;scratch[2]=power;

            bool ok;

            assembly ("memory-safe") {ok:=staticcall(gas(),7,scratch,96,scratch,64)}

            require(ok,"ECMUL");

            scratch[2]=rx;scratch[3]=ry;

            assembly ("memory-safe") {ok:=staticcall(gas(),6,scratch,128,scratch,64)}

            require(ok,"ECADD");

            rx=scratch[0];ry=scratch[1];power=mulmod(power,recipient,Q);
        }

        return rx==expected.x && ry==expected.y;
    }
}
