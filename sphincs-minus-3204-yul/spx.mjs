// SPX-3204: keygen (seed 7*32) -> sign (R grind, FORS+C, ctr grind, WOTS+C, Merkle)
// -> verify+count. Word = 32 B, value on top. Usage: node spx.mjs <i>
import {keccak_256 as K} from '@noble/hashes/sha3.js'
let c=0,C=(...a)=>Buffer.concat(a),Z=Buffer.alloc(16)
let H=(...a)=>(c++,Buffer.from(K(C(...a))))
let W=x=>{let b=Buffer.alloc(32);b.writeUInt32BE(x,28);return b}
let A=(...f)=>{let b=Buffer.alloc(32);f.forEach((v,i)=>b.writeUInt32BE(v,4*i));return b}
let N=x=>C(x.slice(0,16),Z),B=b=>BigInt('0x'+b.toString('hex'))
let G=(d,s,m)=>Number(d>>BigInt(s)&BigInt(m)),S=Buffer.alloc(32,7),ps=H(S,W(1))
let P=a=>N(H(S,a)),T=(a,...p)=>N(H(ps,a,...p))
let U=(n,f)=>n.filter((_,k)=>!(k&1)).map((x,k)=>T(f(k),x,n[2*k+1]))
let X=d=>Array.from({length:32},(_,j)=>G(d,4*j,15))
let L=[[...Array(8192)].map((_,l)=>T(A(1,l),...[...Array(32)].map((_,j)=>{let v=P(A(0,l,j,0));for(let p=0;p<15;p++)v=T(A(0,l,j,p),v);return v})))]
for(let h=1;h<14;h++)L.push(U(L[h-1],k=>A(2,0,h,k)))
let pr=N(L[13][0])
function sign(m){let R,D,i=0,e=[],q=[]
 do{R=P(A(6,0,0,i++));D=B(H(R,ps,pr,m))}while(G(D,144,65535))
 let l=G(D,160,8191),o=[R],r=[],a=(...f)=>A(3,l,...f)
 for(let i=0;i<9;i++){let x=G(D,16*i,65535),n=[...Array(65536)].map((_,k)=>T(a(256*i,k),P(a(256*i,k))))
  o.push(P(a(256*i,x)))
  for(let h=0;h<16;h++){o.push(n[x^1]);n=U(n,k=>a(256*i+h+1,k));x>>=1}
  r.push(n[0])}
 let s=P(a(2304,0));o.push(s);r.push(T(a(2304,0),s))
 let f=T(A(4,l),...r),t=0,g
 while(1){g=X(B(H(ps,A(5,l),f,W(t))));if(g.reduce((u,v)=>u+v)==335)break;t++}
 for(let j=0;j<32;j++){let v=P(A(0,l,j,0));for(let p=0;p<g[j];p++)v=T(A(0,l,j,p),v);o.push(v)}
 o=o.map(x=>x.slice(0,16));o.push(W(t).slice(28))
 for(let j=0,x=l;j<13;j++,x>>=1)o.push(L[j][x^1].slice(0,16))
 return C(...o)}
function verify(ps,pr,m,s){c=0;let T=(a,...p)=>N(H(ps,a,...p)),q=o=>N(s.slice(o,o+16)),M=(x,a,v)=>x&1?[a,v]:[v,a]
 let D=B(H(N(s),ps,pr,m));if(s.length!=3204||G(D,144,65535))return[0,c]
 let l=G(D,160,8191),r=[]
 for(let i=0;i<9;i++){let x=G(D,16*i,65535),o=16+272*i,v=T(A(3,l,256*i,x),q(o))
  for(let j=0;j<16;j++){v=T(A(3,l,256*i+j+1,x>>1),...M(x,q(o+16+16*j),v));x>>=1}
  r.push(v)}
 r.push(T(A(3,l,2304,0),q(2464)))
 let f=T(A(4,l),...r),g=X(B(H(ps,A(5,l),f,W(s.readUInt32BE(2992)))))
 if(g.reduce((u,v)=>u+v)!=335)return[0,c]
 let e=g.map((p,j)=>{let v=q(2480+16*j);for(;p<15;p++)v=T(A(0,l,j,p),v);return v})
 let v=T(A(1,l),...e)
 for(let j=0,x=l;j<13;j++,x>>=1)v=T(A(2,0,j+1,x>>1),...M(x,q(2996+16*j),v))
 return[v.equals(pr),c]}
let m=W(+process.argv[2]),s=sign(m)
console.log('0x'+C(ps,pr,m,s).toString('hex'))
console.error(verify(ps,pr,m,s))
