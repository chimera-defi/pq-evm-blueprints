import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {prove,replay} from '../src/whir-v4.mjs';
const vectors=JSON.parse(fs.readFileSync(new URL('../artifacts/vectors-v4.json',import.meta.url)));
test('all six vectors replay',()=>{ assert.equal(Object.keys(vectors.mca128).length+Object.keys(vectors.johnson128).length,6); for(const name of ['mca128','johnson128']) for(const v of Object.values(vectors[name])) assert.equal(replay(v.profileId,v.depsHash,v.claimCount,v.whirProofHex).accepted,true); });
test('reject cases return recorded codes',()=>{ assert.equal(vectors.rejectCases.length,16); for(const v of vectors.rejectCases) assert.deepEqual(replay(v.profileId,v.depsHash,v.claimCount,v.whirProofHex),{accepted:false,code:v.expectedCode},v.name); });
test('prover regenerates mca128 64',()=>{const v=vectors.mca128['64']; assert.equal(prove(v.profileId,v.depsHash,v.claimCount).whirProofHex,v.whirProofHex);});
test('binding rejects changed opening and honest different polynomial at the first sumcheck',()=>{ for(const name of ['yOod0','honest different polynomial']) assert.equal(vectors.rejectCases.find(v=>v.name===name).expectedCode,'0x82880006'); });
