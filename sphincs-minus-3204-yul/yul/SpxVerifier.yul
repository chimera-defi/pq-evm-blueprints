object "SpxVerifier" {
 code { datacopy(0, dataoffset("runtime_deployed"), datasize("runtime_deployed")) return(0, datasize("runtime_deployed")) }
 // _deployed suffix: runtime optimizer_runs apply
 object "runtime_deployed" { code {
 {
  if iszero(eq(calldatasize(),3300)) { mstore(0,0) return(0,32) }
  let mask := 0xffffffffffffffffffffffffffffffff00000000000000000000000000000000
  // SPEC 1: message digest, last FORS index and leaf.
  mstore(0,and(calldataload(96),mask)) mstore(32,calldataload(0)) mstore(64,calldataload(32)) mstore(96,calldataload(64))
  let D := keccak256(0,128)
  if and(shr(144,D),65535) { mstore(0,0) return(0,32) }
  let leaf := and(shr(160,D),8191)
  let seed := calldataload(0)
  mstore(0,seed) mstore(128,seed)
  let leafAdr := shl(192,leaf)
  // SPEC 2: nine FORS auth paths, tenth leaf.
  let off := 112
  let rootPtr := 192
  let treeAdr := or(shl(224,3),leafAdr)
  for {} 1 {} {
   let idx := and(D,65535) D := shr(16,D)
   let base := treeAdr
   mstore(32,or(base,shl(128,idx)))
   mstore(64,and(calldataload(off),mask)) off := add(off,16)
   let node := and(keccak256(0,96),mask)
   node := auth(or(base,shl(128,idx)),off,add(off,256),node)
   off := add(off,256)
   mstore(rootPtr,node) rootPtr := add(rootPtr,32)
   if eq(rootPtr,480) { break }
   treeAdr := add(treeAdr,shl(168,1))
  }
  mstore(32,or(or(shl(224,3),leafAdr),shl(160,2304)))
  mstore(64,and(calldataload(2560),mask)) mstore(rootPtr,and(keccak256(0,96),mask))
  mstore(160,or(shl(224,4),leafAdr))
  let fp := and(keccak256(128,384),mask)
  // SPEC 3: WOTS digest, sum check and chain completion.
  mstore(32,or(shl(224,5),leafAdr)) mstore(64,fp) mstore(96,shr(224,calldataload(3088)))
  let d := keccak256(0,128)
  // SPEC 3: sum the 32 low nibbles (lanes <=480).
  let sum := add(and(d,0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f),and(shr(4,d),0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f))
  sum := add(and(sum,0x00ff00ff00ff00ff00ff00ff00ff00ff),and(shr(8,sum),0x00ff00ff00ff00ff00ff00ff00ff00ff))
  sum := add(sum,shr(16,sum))
  sum := add(sum,shr(32,sum))
  sum := add(sum,shr(64,sum))
  if iszero(eq(and(sum,65535),335)) { mstore(0,0) return(0,32) }
  off := 2576 rootPtr := 192
  let base := leafAdr
  for {} 1 {} {
   let p := and(d,15) d := shr(4,d)
   let v := chain(base,p,off) off := add(off,16)
   mstore(rootPtr,v) rootPtr := add(rootPtr,32) base := add(base,shl(160,1))
   if eq(off,3088) { break }
  }
  mstore(160,or(shl(224,1),leafAdr))
  let node := and(keccak256(128,1088),mask)
  // SPEC 4, 5: Merkle path and root compare.
  let idx := leaf let adrs := shl(224,2)
  node := auth(or(adrs,shl(128,idx)),sub(calldatasize(),208),calldatasize(),node)
  mstore(0,eq(node,calldataload(32))) return(0,32)
 }
  // SPEC 2/4: shared auth path, two levels per loop.
  // a packs ADRS fields; idx>>1 fits 15 bits.
  // Low halves stay zero: no T16 mask on siblings.
  function auth(a,off,end,node) -> result {
   mstore(96,0)
   // Merkle has 13 levels: peel one; FORS has 16.
   if and(sub(end,off),16) {
    let side := and(shr(123,a),32)
    mstore(add(64,side),node)
    calldatacopy(sub(96,side),off,16)
    a := or(add(and(a,0xffffffffffffffffffffffff0000000000000000000000000000000000000000),shl(160,1)),and(shr(1,a),0x7fff00000000000000000000000000000000))
    mstore(32,a)
    node := and(keccak256(0,128),0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
    off := add(off,16)
   }
   for {} 1 {} {
   {
    let side := and(shr(123,a),32)
    mstore(add(64,side),node)
    calldatacopy(sub(96,side),off,16)
    a := or(add(and(a,0xffffffffffffffffffffffff0000000000000000000000000000000000000000),shl(160,1)),and(shr(1,a),0x7fff00000000000000000000000000000000))
    mstore(32,a)
    node := and(keccak256(0,128),0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
    off := add(off,16)
   }
   {
    let side := and(shr(123,a),32)
    mstore(add(64,side),node)
    calldatacopy(sub(96,side),off,16)
    a := or(add(and(a,0xffffffffffffffffffffffff0000000000000000000000000000000000000000),shl(160,1)),and(shr(1,a),0x7fff00000000000000000000000000000000))
    mstore(32,a)
    node := and(keccak256(0,128),0xffffffffffffffffffffffffffffffff00000000000000000000000000000000)
    off := add(off,16)
   }
    if eq(off,end) { break }
   }
   result := node
  }
  // SPEC 3: finish a WOTS chain after the sum check.
  function chain(base,p,off) -> result {
   calldatacopy(64,off,16)
   let adrs := or(base,shl(128,p))
   let end := or(base,shl(128,15))
   // 15-p steps: peel odd count, then pairs (p=15 none).
   if iszero(and(p,1)) {
    mstore(32,adrs)
    mstore(64,and(keccak256(0,96),0xffffffffffffffffffffffffffffffff00000000000000000000000000000000))
    adrs := add(adrs,shl(128,1))
   }
   for {} lt(adrs,end) {} {
    mstore(32,adrs)
    mstore(64,and(keccak256(0,96),0xffffffffffffffffffffffffffffffff00000000000000000000000000000000))
    adrs := add(adrs,shl(128,1))
    mstore(32,adrs)
    mstore(64,and(keccak256(0,96),0xffffffffffffffffffffffffffffffff00000000000000000000000000000000))
    adrs := add(adrs,shl(128,1))
   }
   result := mload(64)
  }
 } }
}
