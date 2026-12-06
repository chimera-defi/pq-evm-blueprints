// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.37;
import "../contracts/LeanPcs8288VerifierV6.sol";
interface Vm {
 function readFile(string calldata) external view returns(string memory);
 function parseJsonBytes(string calldata,string calldata) external pure returns(bytes memory);
 function parseJsonBytes32(string calldata,string calldata) external pure returns(bytes32);
 function parseJsonUint(string calldata,string calldata) external pure returns(uint256);
 function parseJsonString(string calldata,string calldata) external pure returns(string memory);
 function toString(uint256) external pure returns(string memory);
 function toString(bool) external pure returns(string memory);
 function toString(bytes calldata) external pure returns(string memory);
 function lastCallGas() external view returns(uint64 gasLimit,uint64 gasTotalUsed,uint64 gasMemoryUsed,int64 gasRefunded,uint64 gasRemaining);
}
contract V6Gas {
 Vm constant vm=Vm(address(uint160(uint256(keccak256('hevm cheat code')))));
 event log(string);
 function input(string memory j,string memory p) internal pure returns(bytes32 h,uint32 n,bytes memory proof) {
  h=vm.parseJsonBytes32(j,string.concat(p,'.depsHash')); n=uint32(vm.parseJsonUint(j,string.concat(p,'.claimCount'))); proof=vm.parseJsonBytes(j,string.concat(p,'.whirProofHex'));
 }
 function testVectors() public {
  string memory j=vm.readFile('artifacts/vectors-v4.json'); LeanPcs8288VerifierV6 v=new LeanPcs8288VerifierV6();
  string[6] memory ps=[string('mca128'),'mca128','mca128','mca128','johnson128','johnson128'];
  string[6] memory ks=[string('64'),'64-2','1','256','64','64-2'];
  for(uint i;i<6;i++) { (bytes32 h,uint32 n,bytes memory proof)=input(j,string.concat('.',ps[i],'[\"',ks[i],'\"]'));
   bytes memory data=abi.encodeCall(v.verify8288BatchProfile,(h,n,uint8(i<4?1:2),proof)); uint beforeGas=gasleft(); (bool ok,bytes memory ret)=address(v).call(data); uint delta=beforeGas-gasleft(); (,uint64 used,,,)=vm.lastCallGas(); bool value=ok&&ret.length==32&&abi.decode(ret,(bool));
   emit log(string.concat('MEASURE v6 ',ps[i],' ',ks[i],' bytes=',vm.toString(data.length),' exec=',vm.toString(used),' calldata=',vm.toString(data.length*16),' sum=',vm.toString(uint(used)+data.length*16),' delta=',vm.toString(delta),' success=',vm.toString(ok),' value=',vm.toString(value),' return=',vm.toString(ret))); require(value,'vector rejected');
  }
 }
 function testRejects() public {string memory j=vm.readFile('artifacts/vectors-v4.json'); LeanPcs8288VerifierV6 v=new LeanPcs8288VerifierV6(); for(uint i;i<16;i++) {string memory p=string.concat('.rejectCases[',vm.toString(i),']'); (bytes32 h,uint32 n,bytes memory proof)=input(j,p); uint8 profile=uint8(vm.parseJsonUint(j,string.concat(p,'.profileId'))); string memory code=vm.parseJsonString(j,string.concat(p,'.expectedCode')); (bool ok,bytes memory data)=address(v).call(abi.encodeCall(v.verify8288BatchProfile,(h,n,profile,proof))); require(!ok,'reject accepted'); bytes4 expected=keccak256(bytes(code))==keccak256('final')?LeanPcs8288VerifierV6.InvalidWhirProof.selector:bytes4(vm.parseJsonBytes(j,string.concat(p,'.expectedCode'))); require(keccak256(data)==keccak256(abi.encodePacked(expected)),'wrong rejection'); }}
 function testProfileAndState() public {string memory j=vm.readFile('artifacts/vectors-v4.json'); (bytes32 h,uint32 n,bytes memory proof)=input(j,'.mca128[\"64\"]'); LeanPcs8288VerifierV6 v=new LeanPcs8288VerifierV6(); (bool ok,bytes memory ret)=address(v).call(abi.encodeCall(v.verify8288BatchProfile,(h,n,0,proof))); require(!ok&&bytes4(ret)==LeanPcs8288VerifierV6.InvalidProfile.selector); require(v.verify8288BatchProfile(h,n,1,proof)); bytes32 root; assembly {root:=mload(add(proof,32))} require(v.verifiedDepsHash()==h&&v.verifiedClaimCount()==n&&v.verifiedProfileId()==1&&v.verifiedCommitmentRoot()==root); require(v.verify8288BatchCommitted(root,h,n,1,proof)); (ok,)=address(v).call(abi.encodeCall(v.verify8288BatchCommitted,(bytes32(uint256(root)^1),h,n,1,proof))); require(!ok); }
}
