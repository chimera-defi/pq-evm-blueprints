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
static void grind(const char *state, unsigned bits) {
  if (strlen(state)!=64 || bits>32) die("Expected state hex and powBits <= 32");
  unsigned char prefix[32];
  for (int i=0;i<32;i++) prefix[i]=nybble(state[2*i])*16+nybble(state[2*i+1]);
  const uint64_t blockSize = 1ULL << 20;
  uint64_t winner = UINT64_MAX;
  for (uint64_t base = 0;;) {
    uint64_t count = UINT64_MAX - base < blockSize - 1
      ? UINT64_MAX - base + 1 : blockSize;
    atomic_uint_fast64_t best = UINT64_MAX;
    atomic_int found = 0;
    #pragma omp parallel
    {
      unsigned char msg[40], h[32];
      memcpy(msg, prefix, 32);
      #pragma omp for schedule(static)
      for (uint64_t offset = 0; offset < count; offset++) {
        uint64_t nonce = base + offset;
        if (nonce > atomic_load_explicit(&best, memory_order_relaxed)) continue;
        for (int i=0;i<8;i++) msg[32+i]=(unsigned char)(nonce>>((7-i)*8));
        keccak(msg,40,h);
        uint32_t top=((uint32_t)h[0]<<24)|((uint32_t)h[1]<<16)|((uint32_t)h[2]<<8)|h[3];
        if (!bits || (top>>(32-bits))==0) {
          atomic_store_explicit(&found, 1, memory_order_relaxed);
          uint_fast64_t old = atomic_load_explicit(&best, memory_order_relaxed);
          while (nonce < old && !atomic_compare_exchange_weak_explicit(
              &best, &old, nonce, memory_order_relaxed, memory_order_relaxed)) {}
        }
      }
    }
    winner = atomic_load(&best);
    if (atomic_load(&found)) break;
    if (count < blockSize || UINT64_MAX - base < blockSize) die("Nonce space exhausted");
    base += blockSize;
  }
  printf("%016llx\n",(unsigned long long)winner);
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
int main(int argc, char **argv) {
  if(argc==4 && !strcmp(argv[1],"pow")) grind(argv[2],number(argv[3]));
  else if(argc==13 && !strcmp(argv[1],"tree")) tree(number(argv[2]),argv+3);
  else die("Usage: .pow-helper pow STATEHEX BITS | tree LOGDOMAIN a0..a4 b0..b4");
  return 0;
}
