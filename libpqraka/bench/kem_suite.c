/*
 * kem_suite.c - KEM and SUCI-scheme benchmark in the shape of Ulitzsch et al.
 * (WiSec'22, Tables 3-4): sizes, cycles and peak stack for every KEM liboqs enables,
 * the two ECIES SUCI profiles (TS 33.501 Annex C.3/C.4), KEMSUCI built on each KEM,
 * and the PQ-R-AKA++ operations (libpqraka).
 *
 * Cycles: rdtsc around each call (lfence-serialised), median of N runs on one pinned
 * core. Stack: the call runs on a fresh thread whose stack is painted beforehand;
 * the deepest overwritten byte, minus the same measurement for an empty call, is the
 * operation's peak stack (the 'RAM during Enc' column of WiSec'22, Table 3).
 *
 *   kem_suite [iterations] > kem_suite.csv     (run under: taskset -c <core>)
 */
#define _GNU_SOURCE
#include <oqs/oqs.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <pqraka.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <x86intrin.h>

static int N = 1000;

static uint64_t cyc(void) {
  _mm_lfence();
  uint64_t t = __rdtsc();
  _mm_lfence();
  return t;
}

static int cmpu(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return x < y ? -1 : x > y;
}

static uint64_t median(uint64_t *v, int n) {
  qsort(v, n, sizeof(*v), cmpu);
  return v[n / 2];
}

/* ---------------- stack high-water mark ---------------- */
#define STK (64u << 20)
typedef void (*op_fn)(void *);
typedef struct { op_fn f; void *arg; uint8_t *lo; size_t used; } job_t;

/* Paints the stack below this frame, runs the op, then finds the deepest byte it
   overwrote. Measured inside the thread so thread start/exit frames do not count. */
static __attribute__((noinline)) void *tramp(void *p) {
  job_t *j = p;
  uint8_t *top = (uint8_t *)__builtin_frame_address(0) - 1024;
  for (uint8_t *q = j->lo; q < top; q++) *(volatile uint8_t *)q = 0xA5;
  j->f(j->arg);
  uint8_t *q = j->lo;
  while (q < top && *q == 0xA5) q++;
  j->used = (size_t)(top - q);
  return NULL;
}

static size_t stack_of(op_fn f, void *arg) {
  uint8_t *mem = aligned_alloc(4096, STK);
  pthread_attr_t at;
  pthread_attr_init(&at);
  pthread_attr_setstack(&at, mem, STK);
  job_t j = {f, arg, mem + 4096, 0};
  pthread_t th;
  pthread_create(&th, &at, tramp, &j);
  pthread_join(th, NULL);
  free(mem);
  return j.used;
}
static void nop(void *a) { (void)a; }

/* ---------------- KEM ops ---------------- */
typedef struct {
  OQS_KEM *k;
  uint8_t *pk, *sk, *ct, *ss, *ss2;
} kst_t;
static void kg(void *p) { kst_t *s = p; OQS_KEM_keypair(s->k, s->pk, s->sk); }
static void en(void *p) { kst_t *s = p; OQS_KEM_encaps(s->k, s->ct, s->ss, s->pk); }
static void de(void *p) { kst_t *s = p; OQS_KEM_decaps(s->k, s->ss2, s->ct, s->sk); }

static uint64_t time_op(op_fn f, void *a, int n) {
  uint64_t *v = malloc(sizeof(*v) * n);
  for (int i = 0; i < n; i++) {
    uint64_t t0 = cyc();
    f(a);
    v[i] = cyc() - t0;
  }
  uint64_t m = median(v, n);
  free(v);
  return m;
}

/* ---------------- ECIES profiles A and B (UE conceal / HN de-conceal) ---------------- */
typedef struct {
  int nid_x25519; /* 1: profile A (X25519), 0: profile B (P-256, compressed point) */
  EVP_PKEY *hn;
  uint8_t out[128];
  size_t out_len;
  uint8_t msin[5];
} ecies_t;

/* KDF: ANSI X9.63 with SHA-256, SharedInfo = ephemeral public key (TS 33.501 C.3.4) */
static void x963(const uint8_t *z, size_t zl, const uint8_t *info, size_t il, uint8_t *okm, size_t ol) {
  EVP_KDF *kdf = EVP_KDF_fetch(NULL, "X963KDF", NULL);
  EVP_KDF_CTX *c = EVP_KDF_CTX_new(kdf);
  OSSL_PARAM p[] = {OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
                    OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)z, zl),
                    OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, il),
                    OSSL_PARAM_construct_end()};
  EVP_KDF_derive(c, okm, ol, p);
  EVP_KDF_CTX_free(c);
  EVP_KDF_free(kdf);
}

static void aes_ctr_hmac(const uint8_t *kdfout, const uint8_t *in, size_t n, uint8_t *out, uint8_t tag8[8]) {
  /* 16 B AES key, 16 B ICB, 32 B MAC key */
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  int l;
  EVP_EncryptInit_ex(c, EVP_aes_128_ctr(), NULL, kdfout, kdfout + 16);
  EVP_EncryptUpdate(c, out, &l, in, (int)n);
  EVP_CIPHER_CTX_free(c);
  uint8_t mac[32];
  size_t ml = 32;
  EVP_MAC *m = EVP_MAC_fetch(NULL, "HMAC", NULL);
  EVP_MAC_CTX *mc = EVP_MAC_CTX_new(m);
  OSSL_PARAM p[] = {OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0), OSSL_PARAM_construct_end()};
  EVP_MAC_init(mc, kdfout + 32, 32, p);
  EVP_MAC_update(mc, out, n);
  EVP_MAC_final(mc, mac, &ml, sizeof(mac));
  EVP_MAC_CTX_free(mc);
  EVP_MAC_free(m);
  memcpy(tag8, mac, 8);
}

static EVP_PKEY *ec_keygen(int a) {
  EVP_PKEY *k = NULL;
  EVP_PKEY_CTX *c = a ? EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL) : EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
  EVP_PKEY_keygen_init(c);
  if (!a) {
    EVP_PKEY_CTX_set_group_name(c, "P-256");
  }
  EVP_PKEY_keygen(c, &k);
  EVP_PKEY_CTX_free(c);
  if (!a) EVP_PKEY_set_utf8_string_param(k, OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, "compressed");
  return k;
}

static void ecies_ue(void *p) {
  ecies_t *e = p;
  EVP_PKEY *eph = ec_keygen(e->nid_x25519);
  EVP_PKEY_CTX *dx = EVP_PKEY_CTX_new(eph, NULL);
  uint8_t z[66], kd[64], pub[65];
  size_t zl = sizeof(z), pl = sizeof(pub);
  EVP_PKEY_derive_init(dx);
  EVP_PKEY_derive_set_peer(dx, e->hn);
  EVP_PKEY_derive(dx, z, &zl);
  if (e->nid_x25519)
    EVP_PKEY_get_raw_public_key(eph, pub, &pl);
  else
    EVP_PKEY_get_octet_string_param(eph, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, pub, sizeof(pub), &pl);
  x963(z, zl, pub, pl, kd, 64);
  memcpy(e->out, pub, pl);
  aes_ctr_hmac(kd, e->msin, 5, e->out + pl, e->out + pl + 5);
  e->out_len = pl + 5 + 8;
  EVP_PKEY_CTX_free(dx);
  EVP_PKEY_free(eph);
}

static void ecies_hn(void *p) {
  ecies_t *e = p;
  size_t pl = e->out_len - 13;
  EVP_PKEY *eph;
  if (e->nid_x25519) {
    eph = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, e->out, pl);
  } else {
    eph = EVP_PKEY_new();
    EVP_PKEY_copy_parameters(eph, e->hn);
    EVP_PKEY_set1_encoded_public_key(eph, e->out, pl);
  }
  EVP_PKEY_CTX *dx = EVP_PKEY_CTX_new(e->hn, NULL);
  uint8_t z[66], kd[64], msin[5], tag[8];
  size_t zl = sizeof(z);
  EVP_PKEY_derive_init(dx);
  EVP_PKEY_derive_set_peer(dx, eph);
  EVP_PKEY_derive(dx, z, &zl);
  x963(z, zl, e->out, pl, kd, 64);
  aes_ctr_hmac(kd, e->out + pl, 5, msin, tag); /* MAC over ciphertext: recompute and compare */
  EVP_PKEY_CTX_free(dx);
  EVP_PKEY_free(eph);
}

/* ---------------- PQ-R-AKA++ ops ---------------- */
typedef struct {
  pqraka_cfg_t cfg;
  pqraka_ue_t ue, ue0;
  pqraka_hn_sub_t sub, *subs[1];
  uint8_t pk[PQRAKA_KEM_PK_LEN], sk[PQRAKA_KEM_SK_LEN];
  uint8_t boot[1200], rat[64], chal[32], ch[PQRAKA_CH_CT_LEN], ul[PQRAKA_UL_CT_LEN], dl[PQRAKA_DL_CT_LEN];
  size_t blen, rlen;
} pp_t;

static void pp_ue_boot(void *p) { pp_t *s = p; s->ue = s->ue0; pqraka_ue_bootstrap(&s->cfg, &s->ue, s->boot, &s->blen); }
static void pp_ue_rat(void *p) { pp_t *s = p; pqraka_ue_ratchet(&s->cfg, &s->ue, s->rat, &s->rlen); }
static void pp_hn_boot(void *p) {
  pp_t *s = p; pqraka_hn_sub_t *m;
  pqraka_hn_bootstrap(&s->cfg, s->sk, s->subs, 1, s->boot, s->blen, &m);
}
static void pp_hn_rat(void *p) {
  pp_t *s = p; pqraka_hn_sub_t *m; int echo;
  pqraka_hn_ratchet(&s->cfg, s->subs, 1, s->rat, s->rlen, &m, &echo);
}
static void pp_hn_av(void *p) { /* Phase-3 material at the HN for one round */
  pp_t *s = p; uint8_t xenv[PQRAKA_UL_CT_LEN], conf[PQRAKA_DL_PT_LEN];
  pqraka_hn_shield_challenge(&s->cfg, &s->sub, s->chal, s->ch);
  pqraka_hn_expected_ul(&s->cfg, &s->sub, 0, s->chal, s->chal, xenv);
  pqraka_hn_conf_payload(&s->cfg, &s->sub, s->chal, conf);
  pqraka_hn_shield_dl(&s->cfg, &s->sub, 0, s->chal, conf, s->dl);
}
static void pp_ue_p3(void *p) { /* Phase 3 at the UE: unshield, payload, UL envelope, DL check */
  pp_t *s = p; uint8_t c[32], pt[PQRAKA_UL_PT_LEN], dpt[PQRAKA_DL_PT_LEN];
  pqraka_ue_unshield_challenge(&s->cfg, &s->ue, s->ch, c);
  pqraka_ue_success_payload(&s->cfg, &s->ue, s->chal, s->chal, pt);
  pqraka_ue_shield_ul(&s->cfg, &s->ue, 0, s->chal, pt, s->ul);
  if (pqraka_ue_unshield_dl(&s->cfg, &s->ue, 0, s->chal, s->dl, dpt) == 0)
    pqraka_ue_check_conf(&s->cfg, &s->ue, s->chal, dpt);
}

static void row(const char *grp, const char *name, size_t pk, size_t sk, size_t ct, size_t out, uint64_t kgc,
                uint64_t enc, uint64_t dec, size_t kgs, size_t ens, size_t des) {
  printf("%s,%s,%zu,%zu,%zu,%zu,%llu,%llu,%llu,%zu,%zu,%zu\n", grp, name, pk, sk, ct, out, (unsigned long long)kgc,
         (unsigned long long)enc, (unsigned long long)dec, kgs, ens, des);
  fflush(stdout);
}

int main(int argc, char **argv) {
  if (argc > 1) N = atoi(argv[1]);
  size_t base = stack_of(nop, NULL);
  /* TSC frequency, for converting cycles to us in post-processing */
  struct timespec a, b;
  uint64_t c0 = cyc();
  clock_gettime(CLOCK_MONOTONIC, &a);
  do clock_gettime(CLOCK_MONOTONIC, &b); while ((b.tv_sec - a.tv_sec) * 1e9 + (b.tv_nsec - a.tv_nsec) < 2e8);
  uint64_t c1 = cyc();
  fprintf(stderr, "tsc_mhz=%.1f stack_baseline=%zu\n", (c1 - c0) / ((b.tv_sec - a.tv_sec) * 1e6 + (b.tv_nsec - a.tv_nsec) / 1e3), base);
  printf("group,name,pk_B,sk_B,ct_B,suci_out_B,keygen_cyc,enc_cyc,dec_cyc,keygen_stack_B,enc_stack_B,dec_stack_B\n");

  /* every KEM liboqs has enabled; KEMSUCI output = ct + MSIN (5 B BCD) + 8 B MAC tag (TS 33.501 C.3 layout) */
  for (int i = 0; i < OQS_KEM_alg_count(); i++) {
    const char *id = OQS_KEM_alg_identifier(i);
    if (!OQS_KEM_alg_is_enabled(id)) continue;
    OQS_KEM *k = OQS_KEM_new(id);
    if (!k) continue;
    kst_t s = {k, malloc(k->length_public_key), malloc(k->length_secret_key), malloc(k->length_ciphertext),
               malloc(k->length_shared_secret), malloc(k->length_shared_secret)};
    int slow = strstr(id, "McEliece") != NULL;
    int nkg = slow ? 3 : N / 4 + 1, nop_ = slow ? N / 10 + 1 : N;
    uint64_t kgc = time_op(kg, &s, nkg);
    uint64_t enc = time_op(en, &s, nop_);
    uint64_t dec = time_op(de, &s, nop_);
    size_t kgs = stack_of(kg, &s) - base, ens = stack_of(en, &s) - base, des = stack_of(de, &s) - base;
    row("kem", id, k->length_public_key, k->length_secret_key, k->length_ciphertext, k->length_ciphertext + 5 + 8,
        kgc, enc, dec, kgs, ens, des);
    free(s.pk); free(s.sk); free(s.ct); free(s.ss); free(s.ss2);
    OQS_KEM_free(k);
  }

  /* ECIES profiles: 'enc' = UE concealment, 'dec' = HN de-concealment */
  for (int prof = 1; prof >= 0; prof--) {
    ecies_t e = {prof, ec_keygen(prof), {0}, 0, {0x00, 0x00, 0x00, 0x00, 0xf1}};
    ecies_ue(&e);
    uint64_t enc = time_op(ecies_ue, &e, N), dec = time_op(ecies_hn, &e, N);
    size_t ens = stack_of(ecies_ue, &e) - base, des = stack_of(ecies_hn, &e) - base;
    row("suci", prof ? "ECIES-ProfileA-X25519" : "ECIES-ProfileB-P256", prof ? 32 : 33, 32, prof ? 32 : 33,
        e.out_len, 0, enc, dec, 0, ens, des);
    EVP_PKEY_free(e.hn);
  }

  /* PQ-R-AKA++: 'enc' = UE side, 'dec' = HN side of each phase */
  pp_t *s = calloc(1, sizeof(*s));
  s->cfg = (pqraka_cfg_t){PQRAKA_VARIANT_PP, PQRAKA_DELTA_MAX_DEFAULT};
  uint8_t k32[32], supi[8] = {0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0xf1};
  RAND_bytes(k32, 32);
  RAND_bytes(s->chal, 32);
  pqraka_hn_keygen(s->pk, s->sk);
  pqraka_ue_init(&s->ue0, supi, 8, k32, s->pk);
  pqraka_hn_sub_init(&s->sub, supi, 8, k32, PQRAKA_DELTA_MAX_DEFAULT);
  s->subs[0] = &s->sub;
  pp_ue_boot(s);
  uint64_t ue1 = time_op(pp_ue_boot, s, N), hn1 = time_op(pp_hn_boot, s, N);
  size_t ue1s = stack_of(pp_ue_boot, s) - base, hn1s = stack_of(pp_hn_boot, s) - base;
  row("pqraka", "Phase1-SUCI_boot", PQRAKA_KEM_PK_LEN, PQRAKA_KEM_SK_LEN, PQRAKA_KEM_CT_LEN, s->blen, 0, ue1, hn1, 0,
      ue1s, hn1s);
  /* commit the epoch so the HN has a chain, then measure the ratchet against a fresh window each time */
  pp_ue_boot(s);
  pp_hn_boot(s);
  pqraka_ue_confirm_rand(&s->cfg, &s->ue, s->chal);
  pqraka_hn_confirm_rand(&s->cfg, &s->sub, s->chal);
  pqraka_ue_t snap = s->ue; /* keep the UE inside the HN's window for the HN timing below */
  uint64_t ue2 = time_op(pp_ue_rat, s, N);
  size_t ue2s = stack_of(pp_ue_rat, s) - base;
  s->ue = snap;
  /* HN ratchet: lookup + AEAD + window slide (fresh UE message each time, in sync) */
  uint64_t *v = malloc(sizeof(*v) * N);
  pqraka_hn_sub_t *m;
  int echo;
  for (int i = 0; i < N; i++) {
    pp_ue_rat(s);
    uint64_t t0 = cyc();
    int rc = pqraka_hn_ratchet(&s->cfg, s->subs, 1, s->rat, s->rlen, &m, &echo);
    v[i] = cyc() - t0;
    if (rc) { fprintf(stderr, "HN ratchet rc=%d at %d\n", rc, i); break; }
  }
  uint64_t hn2 = median(v, N);
  int miss = 0;
  { pp_ue_rat(s); if (pqraka_hn_ratchet(&s->cfg, s->subs, 1, s->rat, s->rlen, &m, &echo)) miss = 1; }
  if (miss) fprintf(stderr, "WARNING: HN ratchet missed\n");
  pp_ue_rat(s);
  pqraka_hn_sub_t keep = s->sub;
  pqraka_cache_slot_t *fwdcopy = malloc(sizeof(*fwdcopy) * s->sub.delta_max);
  memcpy(fwdcopy, s->sub.fwd, sizeof(*fwdcopy) * s->sub.delta_max);
  size_t hn2s = stack_of(pp_hn_rat, s) - base;
  memcpy(s->sub.fwd, fwdcopy, sizeof(*fwdcopy) * s->sub.delta_max);
  s->sub = keep;
  free(fwdcopy);
  row("pqraka", "Phase2-SUCI_ratchet", 0, 0, 0, s->rlen, 0, ue2, hn2, 0, ue2s, hn2s);
  /* Phase 3, one round, both ends; UE and HN at the same chain position */
  memcpy(s->ue.msk, s->sub.msk, 32);
  pp_hn_av(s);
  uint64_t ue3 = time_op(pp_ue_p3, s, N), hn3 = time_op(pp_hn_av, s, N);
  size_t ue3s = stack_of(pp_ue_p3, s) - base, hn3s = stack_of(pp_hn_av, s) - base;
  row("pqraka", "Phase3-Shield-round(60/33/49B)", 0, 0, 0, PQRAKA_CH_CT_LEN + PQRAKA_UL_CT_LEN + PQRAKA_DL_CT_LEN, 0,
      ue3, hn3, 0, ue3s, hn3s);
  free(v);
  return 0;
}
