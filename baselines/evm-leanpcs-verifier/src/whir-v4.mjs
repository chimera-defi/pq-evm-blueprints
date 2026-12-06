import fs from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {performance} from 'node:perf_hooks';
// Shared field, Keccak-256 and exact assembly transcript primitives. No dependencies.
import {
  P, FP5_ZERO as ZERO, FP5_ONE as ONE, fp5Add as add, fp5Sub as sub,
  fp5Mul as mul, fp5Scale as scale, fp5Equals as eq, fpPow, fpInv,
  fp5ToBytes20, bytes20ToFp5, bitReverse, fp5Pow as pow,
} from './koalabear5.mjs';

const MASK64 = (1n << 64n) - 1n;
const ROT = [0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14];
const RC = [1n,0x8082n,0x800000000000808an,0x8000000080008000n,0x808bn,
  0x80000001n,0x8000000080008081n,0x8000000000008009n,0x8an,0x88n,
  0x80008009n,0x8000000an,0x8000808bn,0x800000000000008bn,
  0x8000000000008089n,0x8000000000008003n,0x8000000000008002n,
  0x8000000000000080n,0x800an,0x800000008000000an,0x8000000080008081n,
  0x8000000000008080n,0x80000001n,0x8000000080008008n];
function permute(a) {
  const rot = (v, n) => n === 0 ? v : ((v << BigInt(n)) | (v >> BigInt(64-n))) & MASK64;
  for (const rc of RC) {
    const c = Array.from({length:5}, (_, x) => a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20]);
    const d = c.map((_, x) => c[(x+4)%5] ^ rot(c[(x+1)%5],1));
    const b = Array(25);
    for (let y=0;y<5;y++) for (let x=0;x<5;x++) {
      const i=x+5*y;
      b[y+5*((2*x+3*y)%5)] = rot(a[i]^d[x],ROT[i]);
    }
    for (let y=0;y<5;y++) for (let x=0;x<5;x++) {
      a[x+5*y] = b[x+5*y] ^ ((~b[(x+1)%5+5*y]) & b[(x+2)%5+5*y]);
    }
    a[0] ^= rc;
  }
}
export function keccak(...parts) {
  const input = Buffer.concat(parts.map(p => Buffer.from(p)));
  const padded = Buffer.alloc(Math.ceil((input.length+1)/136)*136);
  input.copy(padded); padded[input.length] = 1; padded[padded.length-1] |= 128;
  const a = Array(25).fill(0n);
  for (let off=0;off<padded.length;off+=136) {
    for (let i=0;i<17;i++) a[i] ^= padded.readBigUInt64LE(off+8*i);
    permute(a);
  }
  const out=Buffer.alloc(32);
  for (let i=0;i<4;i++) out.writeBigUInt64LE(a[i],i*8);
  return out;
}
export const hex = b => '0x'+Buffer.from(b).toString('hex');
export const unhex = s => Buffer.from(s.replace(/^0x/,''),'hex');
export const enc = a => Buffer.from(fp5ToBytes20(a));
export function uint(n, bytes) {
  const b=Buffer.alloc(bytes); let v=BigInt(n);
  for (let i=bytes-1;i>=0;i--) { b[i]=Number(v&255n); v>>=8n; }
  return b;
}
export function sample(h) {
  const v=BigInt(hex(h)), mask=(1n<<50n)-1n;
  return Array.from({length:5},(_,i)=>(v>>BigInt(50*i)&mask)%P);
}
let variant = 'v4';
// The variant is set only for the duration of one call (all calls are synchronous), so the v4 exports of this
// module and the v7 exports of whir-v7.mjs can be used in one process.
export const withVariant = (v,f) => (...args) => { if (!['v4','v7'].includes(v)) throw Error('InvalidVariant'); const prev=variant; variant=v; try { return f(...args); } finally { variant=prev; } };
function params(profileId) {
 if (![1,2].includes(profileId)) throw Error('InvalidProfile');
 return {queries:variant==='v7' ? (profileId===1?[21,15,13,10]:[42,30,26,19]) : (profileId===1?[22,16,14,13]:[44,32,28,25]),logDomains:variant==='v7'?[23,22,20,20]:[23,22,20,18],finalVars:6,powBits:Array(4).fill(variant==='v7'?30:24)};
}
export function statement(profileId, depsHash, claimCount) {
  if (!Number.isInteger(claimCount)||claimCount<=0||claimCount>0xffffffff ||
      !/^0x[0-9a-fA-F]{64}$/.test(depsHash)||BigInt(depsHash)===0n) throw Error('InvalidClaimCount');
  const h=unhex(depsHash), n=uint(claimCount,4);
  const a=[BigInt(hex(keccak(Buffer.from('8288-pub0'),h,n)))%P,0n,0n,0n,0n];
  const b=[BigInt(hex(keccak(Buffer.from('8288-pub1'),h,n)))%P,0n,0n,0n,0n];
  return {a,b,transcript:new Transcript(keccak(Buffer.from(`leanPCS-WHIR-KoalaBear5-${variant}`),uint(profileId,1),h,n))};
}
export class Transcript {
  constructor(state) { this.state=state; }
  absorb(...parts) { this.state=keccak(this.state,...parts); }
  squeeze(tag) {
    const h=keccak(this.state,uint(tag,1)); this.state=keccak(this.state,uint(0,1)); return h;
  }
  field() { return sample(this.squeeze(1)); }
  indices(count,depth,width=32,slots=8) {
    const out=[], mask=(1n<<BigInt(depth))-1n;
    while (out.length<count) {
      const h=BigInt(hex(this.squeeze(2)));
      for (let s=0;s<slots && out.length<count;s++) {
        const v=Number(h>>BigInt(s*width)&mask); if (!out.includes(v)) out.push(v);
      }
    }
    return out.sort((a,b)=>a-b);
  }
}
export const omega = log => fpPow(3n,(P-1n)/(1n<<BigInt(log)));
export const decode = b => bytes20ToFp5(b);

class Failure extends Error {
  constructor(code,offset) { super(code); this.code=code; this.offset=offset; }
}
export function replay(profileId,depsHash,claimCount,proofHex) {
  const sections=[]; let pos=0;
  try {
    if (!Number.isInteger(claimCount) || claimCount<=0 || claimCount>0xffffffff || !/^0x[0-9a-fA-F]{64}$/.test(depsHash) || BigInt(depsHash)===0n) return {accepted:false,code:hex(keccak(Buffer.from('InvalidClaimCount()')).subarray(0,4))};
    if (![1,2].includes(profileId)) return {accepted:false,code:hex(keccak(Buffer.from('InvalidProfile()')).subarray(0,4))};
    const p=params(profileId), proof=unhex(proofHex);
    const fail=code=>{throw new Failure('0x828800'+code,pos);};
    function bytes(n,code) {
      if(pos+n>proof.length) fail(code);
      const b=proof.subarray(pos,pos+n); pos+=n; return b;
    }
    function field(code) {
      const v=decode(bytes(20,code)); if(v.some(x=>x>=P)) fail(code); return v;
    }
    function section(name,fn) {
      const start=pos; const v=fn(); sections.push({name,start,end:pos}); return v;
    }
    const {a,b,transcript:t}=statement(profileId,depsHash,claimCount);
    const zs=[], gammas=[], alphas=[], shifts=[];
    let root=section('root0',()=>bytes(32,'01')); t.absorb(root);
    const gPub=t.field(); zs.push(t.field());
    const y0=section('ood0',()=>field('02')); t.absorb(enc(y0)); gammas.push(t.field());
    let claim=add(add(a,mul(gPub,b)),mul(gammas[0],y0));
    let finalCoeffs;
    function sumcheck(n,prefix,final=false) {
      for(let s=0;s<n;s++) {
        const cs=section(`${prefix}.${s}`,()=>[field(final?'11':'03'),field(final?'12':'04'),field(final?'13':'05')]);
        if(!eq(add(add(cs[0],cs[0]),add(cs[1],cs[2])),claim)) fail(final?'14':'06');
        t.absorb(...cs.map(enc)); const alpha=t.field(); alphas.push(alpha);
        claim=add(cs[0],mul(alpha,add(cs[1],mul(alpha,cs[2]))));
      }
    }
    for(let r=0;r<4;r++) {
      sumcheck(3,`r${r}.sumcheck`);
      let nextRoot, yNext;
      if(r<3) {
        nextRoot=section(`root${r+1}`,()=>bytes(32,'07')); t.absorb(nextRoot);
        zs.push(t.field());
        yNext=section(`ood${r+1}`,()=>field('08')); t.absorb(enc(yNext));
      } else {
        finalCoeffs=section('finalCoefficients',()=>Array.from({length:2**p.finalVars},()=>field('09')));
        t.absorb(...finalCoeffs.map(enc));
      }
      section(`r${r}.pow`,()=>{
        const nonce=bytes(8,'0a'), st=keccak(t.state,nonce);
        if(BigInt(hex(st))>>BigInt(256-p.powBits[r])) fail('0b'); t.state=st;
      });
      const depth=p.logDomains[r]-3, indices=t.indices(p.queries[r],depth,32,8);
      const hashes=[], folded=[], points=[];
      section(`r${r}.leaves`,()=>{
        for(const idx of indices) {
          const size=r===0?32:160; if(pos+size>proof.length) fail('0c');
          hashes.push(keccak(proof.subarray(pos,pos+size)));
          const vals=r===0?Array.from({length:8},()=>{const v=BigInt(bytes(4,'0d').readUInt32BE()); if(v>=P) fail('0d'); return [v,0n,0n,0n,0n];}):Array.from({length:8},()=>field('0d'));
          const {value,point}=foldCoset(vals,idx,depth,omega(p.logDomains[r]),alphas.slice(r*3,r*3+3));
          folded.push(value); points.push(point);
        }
      });
      section(`r${r}.multiproof`,()=>{
        const n=bytes(2,'0e').readUInt16BE(), sibs=bytes(n*32,'0e'); let sp=0;
        let active=indices.map((idx,i)=>({idx,h:hashes[i]})).sort((a,b)=>a.idx-b.idx);
        for(let d=0;d<depth;d++) {
          const out=[];
          for(let i=0;i<active.length;) {
            const {idx,h}=active[i]; let left,right;
            if(i+1<active.length && (active[i+1].idx>>1)===(idx>>1)) {
              left=h; right=active[i+1].h; i+=2;
            } else {
              if(sp+32>sibs.length) fail('0e'); const sib=sibs.subarray(sp,sp+32); sp+=32;
              [left,right]=idx&1?[sib,h]:[h,sib]; i++;
            }
            out.push({idx:idx>>1,h:keccak(left,right)});
          }
          active=out;
        }
        if(sp!==sibs.length || active.length!==1 || active[0].idx!==0 || !active[0].h.equals(root)) fail('0e');
      });
      shifts.push(points);
      if(r<3) {
        const g=t.field(); gammas.push(g); claim=add(claim,mul(g,yNext));
        let gp=mul(g,g);
        for(const v of folded) { claim=add(claim,mul(gp,v)); gp=mul(gp,g); }
        root=nextRoot;
      } else {
        for(let q=0;q<folded.length;q++) if(!eq(folded[q],evalPoly(finalCoeffs,points[q]))) fail('0f');
      }
    }
    sumcheck(p.finalVars,'final.sumcheck',true);
    let coeffs=finalCoeffs;
    for(const alpha of alphas.slice(12)) {
      const next=[];
      for(let i=0;i<coeffs.length;i+=2) next.push(add(coeffs[i],mul(alpha,sub(coeffs[i+1],coeffs[i]))));
      coeffs=next;
    }
    if(pos!==proof.length) fail('10');
    let w=add(ONE,mul(alphas[0],sub(gPub,ONE)));
    for(const alpha of alphas.slice(1)) w=mul(w,sub(ONE,alpha));
    w=add(w,mul(gammas[0],kernel(alphas,zs[0])));
    for(let r=1;r<4;r++) {
      const tail=alphas.slice(3*r), g=gammas[r];
      w=add(w,mul(g,kernel(tail,zs[r]))); let gp=mul(g,g);
      for(const point of shifts[r-1]) { w=add(w,mul(gp,kernel(tail,[point,0n,0n,0n,0n]))); gp=mul(gp,g); }
    }
    return {accepted:eq(claim,mul(coeffs[0],w)),code:eq(claim,mul(coeffs[0],w))?'OK':'final'};
  } catch(e) {
    return {accepted:false,code:e.code??e.message};
  }
}
export function kernel(alphas,z) {
  let acc=ONE;
  for(const a of alphas) { acc=mul(acc,add(ONE,mul(a,sub(z,ONE)))); z=mul(z,z); }
  return acc;
}
export function evalPoly(cs,z) {
  let acc=ZERO;
  for(let i=cs.length-1;i>=0;i--) acc=add(scale(acc,z),cs[i]);
  return acc;
}
export function foldCoset(vals,index,depth,w,alphas) {
  const x=fpPow(w,BigInt(bitReverse(index,depth)));
  let inv=fpInv(x), buf=vals;
  const zeta=fpPow(w,BigInt(2**depth)); const lut=Array.from({length:4},(_,j)=>fpInv(fpPow(zeta,BigInt(bitReverse(2*j,3)))));
  for(let s=0;s<3;s++) {
    const next=[];
    for(let j=0;j<buf.length/2;j++) {
      const u=buf[j*2],v=buf[j*2+1], sum=add(u,v);
      const yi=inv*fpPow(lut[j*2**s],BigInt(2**s))%P;
      next.push(add(sum,mul(alphas[s],sub(scale(sub(u,v),yi),sum))));
    }
    buf=next; inv=inv*inv%P;
  }
  return {value:scale(buf[0],fpInv(8n)),point:fpPow(x,8n)};
}

const helper=fileURLToPath(new URL('./.pow-helper',import.meta.url));
function native(args) {
  const source=fileURLToPath(new URL('./whir-v4-helper.c',import.meta.url));
  if(!fs.existsSync(helper) || fs.statSync(source).mtimeMs>fs.statSync(helper).mtimeMs) {
    const cc=spawnSync('cc',['-O3','-march=native','-fopenmp','-std=c11','-Wall','-Wextra','-o',helper,source],{encoding:'utf8'});
    if(cc.status!==0) throw Error(`cc: ${cc.stderr}`);
  }
  const result=spawnSync(helper,args.map(String),{maxBuffer:80*1024*1024});
  if(result.status!==0) throw Error(`helper: ${result.error??result.stderr.toString()}`);
  return result.stdout;
}
function constantTree(depth,value) {
  const leaf=Buffer.concat(Array(8).fill(enc(value))), hashes=[keccak(leaf)];
  for(let d=0;d<depth;d++) hashes.push(keccak(hashes[d],hashes[d]));
  return {root:hashes[depth],leaf:()=>leaf,node:(level)=>hashes[level]};
}
function initialTree(logDomain,a,b) {
  const depth=logDomain-3, size=2**depth;
  const tree=native(['tree',logDomain,...a,...b]);
  const w=omega(logDomain),zeta=fpPow(w,BigInt(size));
  const zs=Array.from({length:8},(_,m)=>fpPow(zeta,BigInt(bitReverse(m,3))));
  return {
    root:tree.subarray(32,64),
    node:(level,index)=>tree.subarray((size/2**level+index)*32,(size/2**level+index+1)*32),
    leaf:index=>{
      const x=fpPow(w,BigInt(bitReverse(index,depth)));
      return Buffer.concat(zs.map(z=>uint((a[0]+b[0]*x*z)%P,4)));
    },
  };
}
function evalSparse(cs,z) {
  let value=ZERO;
  for(const [j,c] of cs) value=add(value,typeof z==='bigint'?scale(c,fpPow(z,BigInt(j))):mul(c,pow(z,BigInt(j))));
  return value;
}
function sparseTree(logDomain,cs,elem) {
  const depth=logDomain-3,size=2**depth;
  const tree=native(['stree',logDomain,elem,cs.size,...Array.from(cs,([j,c])=>[j,...c]).flat()]);
  const w=omega(logDomain),zeta=fpPow(w,BigInt(size));
  const zs=Array.from({length:8},(_,m)=>fpPow(zeta,BigInt(bitReverse(m,3))));
  return {
    root:tree.subarray(32,64),
    node:(level,index)=>tree.subarray((size/2**level+index)*32,(size/2**level+index+1)*32),
    leaf:index=>{
      const x=fpPow(w,BigInt(bitReverse(index,depth)));
      return Buffer.concat(zs.map(z=>{const v=evalSparse(cs,x*z%P);return elem===1?uint(v[0],4):enc(v);}));
    },
  };
}
function multiproof(tree,indices,depth) {
  let active=indices.slice().sort((a,b)=>a-b); const sibs=[];
  for(let level=0;level<depth;level++) {
    const next=[];
    for(let i=0;i<active.length;) {
      const idx=active[i];
      if(i+1<active.length && (active[i+1]>>1)===(idx>>1)) i+=2;
      else { sibs.push(tree.node(level,idx^1)); i++; }
      next.push(idx>>1);
    }
    active=next;
  }
  if(sibs.length>65535) throw Error('Too many siblings');
  return Buffer.concat([uint(sibs.length,2),...sibs]);
}

function proveInternal(profileId,depsHash,claimCount,forged=false,{wide=variant==='v7'}={}) {
  const p=params(profileId);
  let {a,b,transcript:t}=statement(profileId,depsHash,claimCount);
  if(forged) a=add(a,ONE);
  const parts=[], put=buf=>{parts.push(buf);};
  let polynomial=new Map([[0,a],[1,b]]);
  if(wide) for(const [i,j] of [2,77,4099,70001,143210,262143].entries()) {
    const value=1n+BigInt(hex(keccak(Buffer.from('8288-wide'),unhex(depsHash),uint(claimCount,4),uint(i,1))))%(P-1n);
    polynomial.set(j,[value,0n,0n,0n,0n]);
  }
  let tree=wide?sparseTree(p.logDomains[0],polynomial,1):initialTree(p.logDomains[0],a,b);
  put(tree.root); t.absorb(tree.root);
  const gPub=t.field(),z0=t.field(),y0=evalSparse(polynomial,z0);
  put(enc(y0)); t.absorb(enc(y0)); const g0=t.field();
  // Each weight is amp * product_i(1 + u_i * (z^(2^i) - 1)).
  // Public weight has first factor 1 + u0*(gPub-1), then factors 1-ui.
  const terms=[{amp:ONE,z:gPub,public:true},{amp:g0,z:z0}];
  let claim=add(add(a,mul(gPub,b)),mul(g0,y0));
  function sumcheck() {
    const groups=new Map();
    for(const [j,c] of polynomial) {
      const m=j>>1;
      if(!groups.has(m)) groups.set(m,[ZERO,ZERO]);
      groups.get(m)[j&1]=c;
    }
    let c0=ZERO,c1=ZERO,c2=ZERO;
    const weights=terms.map(t=>({...t,z2:mul(t.z,t.z)}));
    for(const [m,[f0,f1]] of groups) {
      const slope=sub(f1,f0); let w0=ZERO,w1=ZERO;
      for(const term of weights) {
        const k=term.public?(m===0?ONE:ZERO):pow(term.z2,BigInt(m));
        const amp=mul(term.amp,k);
        w0=add(w0,amp); w1=add(w1,mul(amp,sub(term.z,ONE)));
      }
      c0=add(c0,mul(f0,w0));
      c1=add(c1,add(mul(f0,w1),mul(slope,w0)));
      c2=add(c2,mul(slope,w1));
    }
    if(!add(add(c0,c0),add(c1,c2)).every((v,i)=>v===claim[i])) throw Error('Internal sumcheck sum mismatch');
    const bytes=Buffer.concat([enc(c0),enc(c1),enc(c2)]); put(bytes); t.absorb(bytes);
    const alpha=t.field();
    const next=new Map();
    for(const [m,[f0,f1]] of groups) {
      const c=add(f0,mul(alpha,sub(f1,f0)));
      if(!eq(c,ZERO)) next.set(m,c);
    }
    polynomial=next;
    for(const term of terms) {
      term.amp=mul(term.amp,add(ONE,mul(alpha,sub(term.z,ONE))));
      term.z=term.public?ZERO:mul(term.z,term.z);
    }
    claim=add(c0,mul(alpha,add(c1,mul(alpha,c2))));
    return alpha;
  }
  for(let r=0;r<4;r++) {
    const alphas=[];
    for(let s=0;s<3;s++) alphas.push(sumcheck());
    let nextTree,zNext,yNext;
    if(r<3) {
      nextTree=wide?sparseTree(p.logDomains[r+1],polynomial,5):constantTree(p.logDomains[r+1]-3,polynomial.get(0)??ZERO);
      put(nextTree.root); t.absorb(nextTree.root);
      zNext=t.field(); yNext=evalSparse(polynomial,zNext); put(enc(yNext)); t.absorb(enc(yNext));
    } else {
      if(Array.from(polynomial.keys()).some(j=>j>=2**p.finalVars)) throw Error('Final polynomial degree overflow');
      const coeffs=Buffer.concat(Array.from({length:2**p.finalVars},(_,j)=>enc(polynomial.get(j)??ZERO)));
      put(coeffs); t.absorb(coeffs);
    }
    const nonce=Buffer.from(native(['pow',t.state.toString('hex'),p.powBits[r]]).toString().trim(),'hex');
    put(nonce); t.absorb(nonce);
    const depth=p.logDomains[r]-3,indices=t.indices(p.queries[r],depth,32,8);
    for(const idx of indices) put(tree.leaf(idx));
    put(multiproof(tree,indices,depth));
    if(r<3) {
      const g=t.field(); terms.push({amp:g,z:zNext});
      claim=add(claim,mul(g,yNext)); let gp=mul(g,g);
      const w=omega(p.logDomains[r]);
      for(const idx of indices) {
        const point=fpPow(w,BigInt(bitReverse(idx,depth))*8n);
        terms.push({amp:gp,z:[point,0n,0n,0n,0n]});
        const v=evalSparse(polynomial,point),leaf=tree.leaf(idx);
        const values=Array.from({length:8},(_,i)=>r===0?[BigInt(leaf.readUInt32BE(i*4)),0n,0n,0n,0n]:decode(leaf.subarray(i*20,i*20+20)));
        if(!eq(v,foldCoset(values,idx,depth,w,alphas).value)) throw Error('Internal coset fold mismatch');
        claim=add(claim,mul(gp,v)); gp=mul(gp,g);
      }
      tree=nextTree;
    }

  }
  for(let s=0;s<p.finalVars;s++) sumcheck();
  const proof=Buffer.concat(parts);
  const result={profileId,depsHash,claimCount,whirProofHex:hex(proof),whirProofBytes:proof.length};
  return result;
}

export function prove(profileId,depsHash,claimCount,options) { return proveInternal(profileId,depsHash,claimCount,false,options); }
function layout(v) {
 const b=unhex(v.whirProofHex), q=params(v.profileId).queries, rounds=[]; let pos=52;
 for(let r=0;r<4;r++) { const sums=pos; pos+=180; const next=pos; pos+=r<3?52:1280; const pow=pos; pos+=8; const leaves=pos; pos+=q[r]*(r===0?32:160); const mp=pos; pos+=2+32*b.readUInt16BE(pos); rounds.push({sums,next,pow,leaves,mp}); }
 return {rounds,final:pos};
}
export function suite() {
 const h1=hex(keccak(Buffer.from('v4-vector-1'))),h2=hex(keccak(Buffer.from('v4-vector-2')));
 const out={schema:`leanpcs-vectors-${variant}`,mca128:{},johnson128:{},rejectCases:[]};
 for(const [name,id,key,h,n] of [['mca128',1,'64',h1,64],['mca128',1,'64-2',h2,64],['mca128',1,'1',h1,1],['mca128',1,'256',h1,256],['johnson128',2,'64',h1,64],['johnson128',2,'64-2',h2,64]]) {
  const t=performance.now(),v=prove(id,h,n); out[name][key]=v; console.log(`PROVE ${name}.${key} bytes=${v.whirProofBytes} seconds=${((performance.now()-t)/1000).toFixed(3)}`);
 }
 const base=out.mca128['64'],l=layout(base),b=unhex(base.whirProofHex),R=l.rounds;
 function make(name,fn) {let x=Buffer.from(b),h=base.depsHash; const result=fn(x); if(typeof result==='string') h=result; if(Buffer.isBuffer(result)) x=result; const whirProofHex=hex(x),check=replay(1,h,64,whirProofHex); if(check.accepted) throw Error(`mutation accepted: ${name}`); if(name==='yOod0' && check.code!=='0x82880006') throw Error('unexpected yOod0 code'); out.rejectCases.push({name,profileId:1,depsHash:h,claimCount:64,whirProofHex,expectedCode:check.code}); }
 const bit=(off)=>x=>{x[off]^=1;};
 make('different depsHash',()=>h2); make('round 0 sumcheck coefficient',bit(R[0].sums+19)); make('final sumcheck coefficient',bit(l.final+19)); make('yOod0',bit(51)); make('later yOod',bit(R[0].next+51));
 make('noncanonical field',x=>{x.writeUInt32BE(Number(P),R[0].sums+16);}); make('round 0 nonce',bit(R[0].pow+7)); make('round 0 leaf bit',bit(R[0].leaves+3)); make('round 0 leaf noncanonical',x=>{x.writeUInt32BE(Number(P),R[0].leaves);}); make('round 2 leaf bit',bit(R[2].leaves+19)); make('merkle sibling',bit(R[0].mp+2)); make('sibling count increased',x=>{x.writeUInt16BE(x.readUInt16BE(R[0].mp)+1,R[0].mp);}); make('final coefficient',bit(R[3].next+19)); make('truncated',x=>x.subarray(0,x.length-1)); make('extra byte',x=>Buffer.concat([x,Buffer.from([0])]));
 const forgedStart=performance.now(),bad=proveInternal(1,h1,64,true); console.log(`PROVE wrong-polynomial bytes=${bad.whirProofBytes} seconds=${((performance.now()-forgedStart)/1000).toFixed(3)}`); const check=replay(1,h1,64,bad.whirProofHex); if(check.code!=='0x82880006') throw Error('unexpected forged polynomial code'); out.rejectCases.push({name:'honest different polynomial',profileId:1,depsHash:h1,claimCount:64,whirProofHex:bad.whirProofHex,expectedCode:check.code});
 fs.writeFileSync(new URL(`../artifacts/vectors-${variant}.json`,import.meta.url),JSON.stringify(out,null,2)+'\n');
}
if(process.argv[1] && import.meta.url===pathToFileURL(process.argv[1]).href && process.argv[2]==='--suite') suite();
