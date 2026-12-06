// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.37;
import "../contracts/LeanPcs8288VerifierV6.sol";
import "../contracts/LeanPcs8288VerifierV7.sol";
interface VmW {
 function readFile(string calldata) external view returns(string memory);
 function parseJsonBytes(string calldata,string calldata) external pure returns(bytes memory);
 function parseJsonBytes32(string calldata,string calldata) external pure returns(bytes32);
 function parseJsonUint(string calldata,string calldata) external pure returns(uint256);
 function toString(uint256) external pure returns(string memory);
 function toString(bytes calldata) external pure returns(string memory);
 function lastCallGas() external view returns(uint64 gasLimit,uint64 gasTotalUsed,uint64 gasMemoryUsed,int64 gasRefunded,uint64 gasRemaining);
}
/// Vectors whose committed polynomial is not constant after round 0, so rounds 1..3 folds,
/// the final polynomial and the final coefficient fold see distinct values.
contract WideWitness {
 VmW constant vm=VmW(address(uint160(uint256(keccak256('hevm cheat code')))));
 event log(string);
 function run(address v,string memory name) internal {
  string memory j=vm.readFile('artifacts/vectors-v4-wide.json');
  string[2] memory ps=[string('mca128'),'johnson128'];
  for(uint i;i<2;i++) { string memory p=string.concat('.',ps[i],'[\"64\"]');
   bytes32 h=vm.parseJsonBytes32(j,string.concat(p,'.depsHash')); uint32 n=uint32(vm.parseJsonUint(j,string.concat(p,'.claimCount'))); bytes memory proof=vm.parseJsonBytes(j,string.concat(p,'.whirProofHex'));
   bytes memory data=abi.encodeCall(LeanPcs8288VerifierV6.verify8288BatchProfile,(h,n,uint8(i+1),proof)); (bool ok,bytes memory ret)=v.call(data); (,uint64 used,,,)=vm.lastCallGas();
   emit log(string.concat('MEASURE wide ',name,' ',ps[i],' exec=',vm.toString(used),' sum=',vm.toString(uint(used)+data.length*16),' return=',vm.toString(ret)));
   require(ok&&ret.length==32&&abi.decode(ret,(bool)),'wide vector rejected');
  }
 }
 function testV6AcceptsWide() public { run(address(new LeanPcs8288VerifierV6()),'v6'); }
 function testV7AcceptsWide() public { run(address(new LeanPcs8288VerifierV7()),'v7'); }
}
