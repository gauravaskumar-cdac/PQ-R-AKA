#include <pqraka.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <openssl/rand.h>
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec*1e6+t.tv_nsec/1e3;}
static int cmp(const void*a,const void*b){double x=*(double*)a,y=*(double*)b;return x<y?-1:x>y;}
int main(void){
  printf("sizeof slot=%zu sub=%zu\n",sizeof(pqraka_cache_slot_t),sizeof(pqraka_hn_sub_t));
  unsigned dm[]={10,50,100,200};
  for(int d=0;d<4;d++){
    pqraka_cfg_t cfg={PQRAKA_VARIANT_PP,dm[d]};
    uint8_t pk[PQRAKA_KEM_PK_LEN],sk[PQRAKA_KEM_SK_LEN],k[32],supi[8]={0,0x10,0x10,0,0,0,0,0xf1},boot[1200],rnd[16];size_t bl;
    pqraka_hn_keygen(pk,sk);RAND_bytes(k,32);RAND_bytes(rnd,16);
    double v[400];
    for(int i=0;i<400;i++){
      pqraka_ue_t ue;pqraka_hn_sub_t s,*sp=&s,*m;pqraka_ue_init(&ue,supi,8,k,pk);pqraka_hn_sub_init(&s,supi,8,k,dm[d]);
      pqraka_ue_bootstrap(&cfg,&ue,boot,&bl);pqraka_hn_bootstrap(&cfg,sk,&sp,1,boot,bl,&m);
      double t0=now();pqraka_hn_confirm_rand(&cfg,&s,rnd);v[i]=now()-t0;pqraka_hn_sub_free(&s);}
    qsort(v,400,sizeof(double),cmp);
    printf("delta_max=%u window_bytes=%zu commit_seed_us_median=%.1f\n",dm[d],dm[d]*sizeof(pqraka_cache_slot_t),v[200]);
  }
}
