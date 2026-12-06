import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {prove,replay,foldCoset} from '../src/whir-v7.mjs';
import {replay as replayV4} from '../src/whir-v4.mjs';
import {P,FP5_ONE,fp5Add,fp5Sub,fp5Mul,fp5Scale,fp5Equals,fp5FromBase,fpPow,fpInv,bitReverse} from '../src/koalabear5.mjs';
const vectors=JSON.parse(fs.readFileSync(new URL('../artifacts/vectors-v7.json',import.meta.url)));
test('all six vectors replay',()=>{ assert.equal(Object.keys(vectors.mca128).length+Object.keys(vectors.johnson128).length,6); for(const name of ['mca128','johnson128']) for(const v of Object.values(vectors[name])) assert.equal(replay(v.profileId,v.depsHash,v.claimCount,v.whirProofHex).accepted,true); });
test('reject cases return recorded codes',()=>{ assert.equal(vectors.rejectCases.length,16); for(const v of vectors.rejectCases) assert.deepEqual(replay(v.profileId,v.depsHash,v.claimCount,v.whirProofHex),{accepted:false,code:v.expectedCode},v.name); });
test('prover regenerates mca128 64',()=>{const v=vectors.mca128['64']; assert.equal(prove(v.profileId,v.depsHash,v.claimCount).whirProofHex,v.whirProofHex);});
test('binding rejects changed opening and honest different polynomial at the first sumcheck',()=>{ for(const name of ['yOod0','honest different polynomial']) assert.equal(vectors.rejectCases.find(v=>v.name===name).expectedCode,'0x82880006'); });
test('foldCoset matches an explicit-points fold on a degree-7 polynomial',()=>{
 const depth=20, w=fpPow(3n,(P-1n)/(1n<<23n)), zeta=fpPow(w,BigInt(2**depth)); const index=12345;
 const x=fpPow(w,BigInt(bitReverse(index,depth))), cs=[5n,7n,11n,13n,17n,19n,23n,29n], alphas=[[2n,1n,0n,0n,0n],[3n,0n,1n,0n,0n],[5n,0n,0n,0n,1n]];
 const ev=z=>cs.reduceRight((a,c)=>fp5Add(fp5Scale(a,z),fp5FromBase(c)),[0n,0n,0n,0n,0n]);
 let pts=Array.from({length:8},(_,i)=>x*fpPow(zeta,BigInt(bitReverse(i,3)))%P), vals=pts.map(z=>ev(z));
 const got=foldCoset(vals,index,depth,w,alphas);
 for(let s=0;s<3;s++){ const nv=[],np=[]; for(let j=0;j<vals.length/2;j++){ const u=vals[2*j],v=vals[2*j+1],sum=fp5Add(u,v),yi=fpInv(pts[2*j]);
   nv.push(fp5Add(sum,fp5Mul(alphas[s],fp5Sub(fp5Scale(fp5Sub(u,v),yi),sum)))); np.push(pts[2*j]*pts[2*j]%P);} vals=nv; pts=np; }
 assert.ok(fp5Equals(got.value,fp5Scale(vals[0],fpInv(8n)))); assert.equal(got.point,pts[0]);
});
test('v4 and v7 exports keep their own parameters in one process',()=>{
 const v4=JSON.parse(fs.readFileSync(new URL('../artifacts/vectors-v4.json',import.meta.url))).mca128['64'], v7=vectors.mca128['64'];
 const run=(f,v)=>f(v.profileId,v.depsHash,v.claimCount,v.whirProofHex).accepted;
 assert.deepEqual([run(replayV4,v4),run(replay,v7),run(replayV4,v7),run(replay,v4),run(replayV4,v4)],[true,true,false,false,true]);
});
