// Offline Keccak-256 helper: deterministic PoW grinding and degree-one Merkle tree.
// cc -O3 -std=c11 -Wall -Wextra -o .pow-helper pow.c
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdatomic.h>
#include <omp.h>

static const uint64_t RC[24] = {
  0x1ULL,0x8082ULL,0x800000000000808aULL,0x8000000080008000ULL,
  0x808bULL,0x80000001ULL,0x8000000080008081ULL,0x8000000000008009ULL,
  0x8aULL,0x88ULL,0x80008009ULL,0x8000000aULL,0x8000808bULL,
  0x800000000000008bULL,0x8000000000008089ULL,0x8000000000008003ULL,
  0x8000000000008002ULL,0x8000000000000080ULL,0x800aULL,
  0x800000008000000aULL,0x8000000080008081ULL,0x8000000000008080ULL,
  0x80000001ULL,0x8000000080008008ULL
};
static const unsigned ROT[25] = {
  0,1,62,28,27,36,44,6,55,20,3,10,43,25,39,41,45,15,21,8,18,2,61,56,14
};
static uint64_t rol(uint64_t a, unsigned n) {
  return n ? (a<<n)|(a>>(64-n)) : a;
}
static void permute(uint64_t a[25]) {
  for (int round=0; round<24; round++) {
    uint64_t c[5],d[5],b[25];
    for (int x=0;x<5;x++) c[x]=a[x]^a[x+5]^a[x+10]^a[x+15]^a[x+20];
    for (int x=0;x<5;x++) d[x]=c[(x+4)%5]^rol(c[(x+1)%5],1);
    for (int y=0;y<5;y++) for (int x=0;x<5;x++)
      b[y+5*((2*x+3*y)%5)]=rol(a[x+5*y]^d[x],ROT[x+5*y]);
    for (int y=0;y<5;y++) for (int x=0;x<5;x++)
      a[x+5*y]=b[x+5*y]^((~b[(x+1)%5+5*y])&b[(x+2)%5+5*y]);
    a[0]^=RC[round];
  }
}
static void keccak(const unsigned char *in, size_t n, unsigned char out[32]) {
  uint64_t a[25]={0};
  while (n>=136) {
    for (size_t i=0;i<136;i++) a[i/8]^=(uint64_t)in[i]<<((i%8)*8);
    permute(a); in+=136; n-=136;
  }
  for (size_t i=0;i<n;i++) a[i/8]^=(uint64_t)in[i]<<((i%8)*8);
  a[n/8]^=1ULL<<((n%8)*8); a[16]^=0x8000000000000000ULL;
  permute(a);
  for (int i=0;i<32;i++) out[i]=(unsigned char)(a[i/8]>>((i%8)*8));
}
static void die(const char *msg) { fprintf(stderr,"%s\n",msg); exit(1); }
static unsigned number(const char *s) {
  char *end; errno=0; unsigned long n=strtoul(s,&end,10);
  if (errno || *end || !*s || n>0xffffffffUL) die("Invalid unsigned integer");
  return (unsigned)n;
}
static unsigned char nybble(char c) {
  if (c>='0'&&c<='9') return c-'0';
  if (c>='a'&&c<='f') return c-'a'+10;
  if (c>='A'&&c<='F') return c-'A'+10;
  die("Invalid hex"); return 0;
}
typedef uint64_t v4 __attribute__((vector_size(32)));
#define ROL4(a,n) (((a) << (n)) | ((a) >> (64-(n))))
static void permute4(v4 a[25]) {
  for (int round=0; round<24; round++) {
    v4 c[5], d[5], b[25];
    c[0]=a[0]^a[5]^a[10]^a[15]^a[20];
    c[1]=a[1]^a[6]^a[11]^a[16]^a[21];
    c[2]=a[2]^a[7]^a[12]^a[17]^a[22];
    c[3]=a[3]^a[8]^a[13]^a[18]^a[23];
    c[4]=a[4]^a[9]^a[14]^a[19]^a[24];
    d[0]=c[4]^ROL4(c[1],1);
    d[1]=c[0]^ROL4(c[2],1);
    d[2]=c[1]^ROL4(c[3],1);
    d[3]=c[2]^ROL4(c[4],1);
    d[4]=c[3]^ROL4(c[0],1);
    b[0]=(a[0]^d[0]);
    b[10]=ROL4((a[1]^d[1]),1);
    b[20]=ROL4((a[2]^d[2]),62);
    b[5]=ROL4((a[3]^d[3]),28);
    b[15]=ROL4((a[4]^d[4]),27);
    b[16]=ROL4((a[5]^d[0]),36);
    b[1]=ROL4((a[6]^d[1]),44);
    b[11]=ROL4((a[7]^d[2]),6);
    b[21]=ROL4((a[8]^d[3]),55);
    b[6]=ROL4((a[9]^d[4]),20);
    b[7]=ROL4((a[10]^d[0]),3);
    b[17]=ROL4((a[11]^d[1]),10);
    b[2]=ROL4((a[12]^d[2]),43);
    b[12]=ROL4((a[13]^d[3]),25);
    b[22]=ROL4((a[14]^d[4]),39);
    b[23]=ROL4((a[15]^d[0]),41);
    b[8]=ROL4((a[16]^d[1]),45);
    b[18]=ROL4((a[17]^d[2]),15);
    b[3]=ROL4((a[18]^d[3]),21);
    b[13]=ROL4((a[19]^d[4]),8);
    b[14]=ROL4((a[20]^d[0]),18);
    b[24]=ROL4((a[21]^d[1]),2);
    b[9]=ROL4((a[22]^d[2]),61);
    b[19]=ROL4((a[23]^d[3]),56);
    b[4]=ROL4((a[24]^d[4]),14);
    #pragma GCC unroll 5
    for (int y=0;y<25;y+=5) {
      a[y]=b[y]^((~b[y+1])&b[y+2]);
      a[y+1]=b[y+1]^((~b[y+2])&b[y+3]);
      a[y+2]=b[y+2]^((~b[y+3])&b[y+4]);
      a[y+3]=b[y+3]^((~b[y+4])&b[y]);
      a[y+4]=b[y+4]^((~b[y])&b[y+1]);
    }
    a[0]^=(v4){RC[round],RC[round],RC[round],RC[round]};
  }
}
#undef ROL4
static void grind(const char *state, unsigned bits) {
  if (strlen(state)!=64 || bits>32) die("Expected state hex and powBits <= 32");
  uint64_t prefix[4]={0};
  for (int i=0;i<32;i++)
    prefix[i/8]|=(uint64_t)(nybble(state[2*i])*16+nybble(state[2*i+1]))<<((i%8)*8);
  const uint64_t chunk=1ULL<<22;
  for (uint64_t base=0;;) {
    uint64_t winner=UINT64_MAX, count=0;
    int found=0;
    #pragma omp parallel reduction(min:winner) reduction(|:found) shared(count)
    {
      #pragma omp single
      {
        uint64_t window=(uint64_t)omp_get_num_threads()*chunk;
        count=UINT64_MAX-base<window-1 ? UINT64_MAX-base+1 : window;
      }
      uint64_t start=(uint64_t)omp_get_thread_num()*chunk;
      uint64_t end=start+chunk<count ? start+chunk : count;
      for (uint64_t off=start;off<end;off+=4) {
        uint64_t n=base+off;
        v4 a[25]={0};
        for (int i=0;i<4;i++) a[i]=(v4){prefix[i],prefix[i],prefix[i],prefix[i]};
        a[4]=(v4){__builtin_bswap64(n),__builtin_bswap64(n+1),
                  __builtin_bswap64(n+2),__builtin_bswap64(n+3)};
        a[5]=(v4){1,1,1,1};
        a[16]=(v4){1ULL<<63,1ULL<<63,1ULL<<63,1ULL<<63};
        permute4(a);
        for (unsigned lane=0;lane<4 && off+lane<end;lane++) {
          uint32_t top=__builtin_bswap32((uint32_t)a[0][lane]);
          if (!bits || (top>>(32-bits))==0) {
            winner=n+lane; found=1; break;
          }
        }
        if (found) break;
      }
    }
    if (found) { printf("%016llx\n",(unsigned long long)winner); return; }
    if (UINT64_MAX-base==count-1) die("Nonce space exhausted");
    base+=count;
  }
}
#define PRIME 2130706433ULL
static uint64_t fp_pow(uint64_t a, uint64_t n) {
  uint64_t r=1;
  while(n) { if(n&1) r=r*a%PRIME; a=a*a%PRIME; n>>=1; }
  return r;
}
static unsigned reverse(unsigned x, unsigned bits) {
  unsigned r=0;
  for(unsigned i=0;i<bits;i++) { r=(r<<1)|(x&1); x>>=1; }
  return r;
}
static void tree(unsigned log_domain, char **args) {
  if (log_domain<5 || log_domain>24) die("Expected logDomain in [5,24]");
  uint64_t a[5],b[5];
  for (int k=0;k<5;k++) {
    a[k]=number(args[k]); b[k]=number(args[k+5]);
    if(a[k]>=PRIME || b[k]>=PRIME) die("Noncanonical field limb");
  }
  unsigned depth=log_domain-3, leaves=1U<<depth;
  size_t size=(size_t)leaves*2*32;
  unsigned char *nodes=calloc(1,size), leaf[32];
  if(!nodes) die("Tree allocation failed");
  uint64_t w=fp_pow(3,(PRIME-1)/(1ULL<<log_domain)), zs[8];
  uint64_t zeta=fp_pow(w,leaves);
  for(unsigned m=0;m<8;m++) zs[m]=fp_pow(zeta,reverse(m,3));
  for(unsigned q=0;q<leaves;q++) {
    uint64_t x=fp_pow(w,reverse(q,depth));
    for(unsigned m=0;m<8;m++) {
      uint64_t z=x*zs[m]%PRIME;
      uint32_t v=(a[0]+b[0]*z)%PRIME;
      unsigned off=m*4;
      leaf[off]=v>>24; leaf[off+1]=v>>16; leaf[off+2]=v>>8; leaf[off+3]=v;
    }
    keccak(leaf,32,nodes+(size_t)(leaves+q)*32);
  }
  for(unsigned i=leaves-1;i>0;i--) keccak(nodes+(size_t)(2*i)*32,64,nodes+(size_t)i*32);
  if(fwrite(nodes,1,size,stdout)!=size) die("Tree output failed");
  free(nodes);
}
// Sparse Fp5 polynomial evaluated on the bit-reversed coset domain.
static void stree(unsigned log_domain, unsigned elem, unsigned k, char **args) {
  if (log_domain<5 || log_domain>24 || (elem!=1 && elem!=5) || k>8)
    die("Expected stree logDomain [5,24], elem 1|5, K <= 8");
  unsigned n=1U<<log_domain, leaves=n/8, depth=log_domain-3, idx[8];
  uint64_t cs[8][5];
  for (unsigned j=0;j<k;j++) {
    idx[j]=number(args[j*6]);
    if (idx[j]>=n) die("Sparse index outside domain");
    for (unsigned l=0;l<5;l++) {
      cs[j][l]=number(args[j*6+1+l]);
      if (cs[j][l]>=PRIME || (elem==1 && l && cs[j][l])) die("Noncanonical field limb");
    }
  }
  size_t size=(size_t)leaves*2*32;
  unsigned char *nodes=calloc(1,size);
  uint32_t *powers=malloc((size_t)n*sizeof(*powers));
  if (!nodes || !powers) die("Sparse tree allocation failed");
  uint64_t w=fp_pow(3,(PRIME-1)/n);
  powers[0]=1;
  for (unsigned i=1;i<n;i++) powers[i]=(uint64_t)powers[i-1]*w%PRIME;
  #pragma omp parallel for schedule(static)
  for (unsigned q=0;q<leaves;q++) {
    unsigned char leaf[160];
    unsigned x=reverse(q,depth);
    for (unsigned m=0;m<8;m++) {
      uint64_t v[5]={0};
      unsigned e=x+leaves*reverse(m,3);
      for (unsigned j=0;j<k;j++) {
        uint64_t z=powers[((uint64_t)e*idx[j])&(n-1)];
        for (unsigned l=0;l<elem;l++) v[l]=(v[l]+cs[j][l]*z)%PRIME;
      }
      for (unsigned l=0;l<elem;l++) {
        unsigned off=(m*elem+elem-1-l)*4;
        leaf[off]=v[l]>>24; leaf[off+1]=v[l]>>16;
        leaf[off+2]=v[l]>>8; leaf[off+3]=v[l];
      }
    }
    keccak(leaf,8*elem*4,nodes+(size_t)(leaves+q)*32);
  }
  for (unsigned level=leaves/2;level;level/=2) {
    #pragma omp parallel for schedule(static)
    for (unsigned i=level;i<2*level;i++)
      keccak(nodes+(size_t)(2*i)*32,64,nodes+(size_t)i*32);
  }
  if (fwrite(nodes,1,size,stdout)!=size) die("Tree output failed");
  free(powers); free(nodes);
}
int main(int argc, char **argv) {
  if(argc==4 && !strcmp(argv[1],"pow")) grind(argv[2],number(argv[3]));
  else if(argc==13 && !strcmp(argv[1],"tree")) tree(number(argv[2]),argv+3);
  else if(argc>=5 && !strcmp(argv[1],"stree")) {
    unsigned k=number(argv[4]);
    if (k>8 || argc!=5+(int)k*6) die("Invalid stree coefficient count");
    stree(number(argv[2]),number(argv[3]),k,argv+5);
  }
  else die("Usage: .pow-helper pow STATEHEX BITS | tree LOGDOMAIN a0..a4 b0..b4 | stree LOGDOMAIN ELEM K (idx c0..c4){K}");
  return 0;
}
