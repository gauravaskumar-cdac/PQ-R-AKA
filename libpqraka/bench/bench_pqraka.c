/*
 * bench_pqraka.c - cost of each protocol step with production primitives
 * (liboqs ML-KEM-768, OpenSSL HKDF/AES-GCM), plus an ECIES Profile A
 * (X25519 + ANSI-X9.63-style KDF + AES-128-CTR + HMAC-SHA-256) baseline,
 * i.e. what today's SUCI costs. Reports median and p99 in microseconds.
 *
 * Usage: bench_pqraka [iterations]   (pin to one core: taskset -c 2 ...)
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <oqs/kem_ml_kem.h>

#include "pqraka.h"

static double now_us(void) {
  struct timespec t;
  clock_gettime(CLOCK_MONOTONIC_RAW, &t);
  return t.tv_sec * 1e6 + t.tv_nsec / 1e3;
}

static int cmpd(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return x < y ? -1 : x > y;
}

static void report(const char *name, double *v, int n, const char *bytes) {
  qsort(v, n, sizeof(double), cmpd);
  double mean = 0;
  for (int i = 0; i < n; i++) mean += v[i];
  mean /= n;
  printf("%-46s %9.2f %9.2f %9.2f   %s\n", name, v[n / 2], v[(int)(n * 0.99)], mean, bytes);
}

/* ECIES Profile A (TS 33.501 Annex C.3), UE side: ephemeral X25519, KDF, AES-128-CTR, HMAC. */
static void ecies_a_ue(EVP_PKEY *hn_pub, const uint8_t *supi, size_t supi_len, uint8_t *out) {
  EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  EVP_PKEY *eph = NULL;
  EVP_PKEY_keygen_init(kg);
  EVP_PKEY_keygen(kg, &eph);
  EVP_PKEY_CTX *dx = EVP_PKEY_CTX_new(eph, NULL);
  uint8_t z[32], keys[64], mac[32];
  size_t zl = 32, pl = 32;
  EVP_PKEY_derive_init(dx);
  EVP_PKEY_derive_set_peer(dx, hn_pub);
  EVP_PKEY_derive(dx, z, &zl);
  EVP_PKEY_get_raw_public_key(eph, out, &pl);
  /* X9.63 KDF with SHA-256: K = H(Z||ctr||SharedInfo), two blocks */
  for (uint32_t c = 1; c <= 2; c++) {
    uint8_t in[32 + 4 + 32];
    memcpy(in, z, 32);
    in[32] = 0; in[33] = 0; in[34] = 0; in[35] = (uint8_t)c;
    memcpy(in + 36, out, 32);
    EVP_Digest(in, sizeof(in), keys + 32 * (c - 1), NULL, EVP_sha256(), NULL);
  }
  EVP_CIPHER_CTX *cc = EVP_CIPHER_CTX_new();
  int l;
  EVP_EncryptInit_ex(cc, EVP_aes_128_ctr(), NULL, keys, keys + 16);
  EVP_EncryptUpdate(cc, out + 32, &l, supi, (int)supi_len);
  unsigned int ml = 32;
  HMAC(EVP_sha256(), keys + 32, 32, out + 32, supi_len, mac, &ml);
  memcpy(out + 32 + supi_len, mac, 8);
  EVP_CIPHER_CTX_free(cc);
  EVP_PKEY_CTX_free(dx);
  EVP_PKEY_CTX_free(kg);
  EVP_PKEY_free(eph);
}

static void ecies_a_hn(EVP_PKEY *hn_priv, const uint8_t *in, size_t supi_len, uint8_t *supi) {
  EVP_PKEY *eph = EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, NULL, in, 32);
  EVP_PKEY_CTX *dx = EVP_PKEY_CTX_new(hn_priv, NULL);
  uint8_t z[32], keys[64], mac[32];
  size_t zl = 32;
  EVP_PKEY_derive_init(dx);
  EVP_PKEY_derive_set_peer(dx, eph);
  EVP_PKEY_derive(dx, z, &zl);
  for (uint32_t c = 1; c <= 2; c++) {
    uint8_t b[32 + 4 + 32];
    memcpy(b, z, 32);
    b[32] = 0; b[33] = 0; b[34] = 0; b[35] = (uint8_t)c;
    memcpy(b + 36, in, 32);
    EVP_Digest(b, sizeof(b), keys + 32 * (c - 1), NULL, EVP_sha256(), NULL);
  }
  unsigned int ml = 32;
  HMAC(EVP_sha256(), keys + 32, 32, in + 32, supi_len, mac, &ml);
  EVP_CIPHER_CTX *cc = EVP_CIPHER_CTX_new();
  int l;
  EVP_DecryptInit_ex(cc, EVP_aes_128_ctr(), NULL, keys, keys + 16);
  EVP_DecryptUpdate(cc, supi, &l, in + 32, (int)supi_len);
  EVP_CIPHER_CTX_free(cc);
  EVP_PKEY_CTX_free(dx);
  EVP_PKEY_free(eph);
}

int main(int argc, char **argv) {
  int n = argc > 1 ? atoi(argv[1]) : 5000;
  double *v = malloc(sizeof(double) * n);
  uint8_t pk[PQRAKA_KEM_PK_LEN], sk[PQRAKA_KEM_SK_LEN], ct[PQRAKA_KEM_CT_LEN], ss[32];
  uint8_t k[32], msg[1200], chal[32], pt[PQRAKA_UL_PT_LEN] = {0}, ul[PQRAKA_UL_CT_LEN];
  uint8_t dpt[PQRAKA_DL_PT_LEN] = {0}, dl[PQRAKA_DL_CT_LEN], got[64];
  const uint8_t supi[8] = {0x00, 0x10, 0x10, 0, 0, 0, 0, 1};
  size_t len;
  int echo;
  pqraka_hn_sub_t sub, *subs[1] = {&sub}, *m;
  pqraka_ue_t ue;

  RAND_bytes(k, 32);
  RAND_bytes(chal, 32);
  pqraka_hn_keygen(pk, sk);

  printf("iterations=%d   values in microseconds\n", n);
  printf("%-46s %9s %9s %9s   %s\n", "operation", "median", "p99", "mean", "wire");

  for (int pass = 0; pass < 3; pass++) {
    pqraka_cfg_t cfg = {pass == 2 ? PQRAKA_VARIANT_PP : pass ? PQRAKA_VARIANT_FIXED : PQRAKA_VARIANT_PAPER,
                        PQRAKA_DELTA_MAX_DEFAULT};
    printf("--- variant %s\n", pass == 2 ? "PP (PQ-R-AKA++)" : pass ? "FIXED" : "PAPER");

    if (!pass) {
      for (int i = 0; i < n; i++) {
        double t = now_us();
        OQS_KEM_ml_kem_768_encaps(ct, ss, pk);
        v[i] = now_us() - t;
      }
      report("ML-KEM-768 encaps (liboqs)", v, n, "1088 B ct");
      for (int i = 0; i < n; i++) {
        double t = now_us();
        OQS_KEM_ml_kem_768_decaps(ss, ct, sk);
        v[i] = now_us() - t;
      }
      report("ML-KEM-768 decaps (liboqs)", v, n, "");
    }

    pqraka_ue_init(&ue, supi, 8, k, pk);
    for (int i = 0; i < n; i++) {
      double t = now_us();
      pqraka_ue_bootstrap(&cfg, &ue, msg, &len);
      v[i] = now_us() - t;
    }
    report("Phase 1 UE: build SUCI_boot", v, n, pass == 2 ? "1113 B" : "1114 B");

    for (int i = 0; i < n; i++) {
      pqraka_hn_sub_init(&sub, supi, 8, k, cfg.delta_max);
      pqraka_ue_init(&ue, supi, 8, k, pk);
      pqraka_ue_bootstrap(&cfg, &ue, msg, &len);
      double t = now_us();
      pqraka_hn_bootstrap(&cfg, sk, subs, 1, msg, len, &m);
      pqraka_hn_confirm_rand(&cfg, &sub, chal); /* includes seeding 50 forward-cache slots */
      v[i] = now_us() - t;
      pqraka_hn_sub_free(&sub);
    }
    report("Phase 1 HN: decaps+AEAD+seed 50 slots", v, n, "");

    pqraka_hn_sub_init(&sub, supi, 8, k, cfg.delta_max);
    pqraka_ue_init(&ue, supi, 8, k, pk);
    pqraka_ue_bootstrap(&cfg, &ue, msg, &len);
    pqraka_hn_bootstrap(&cfg, sk, subs, 1, msg, len, &m);
    pqraka_hn_confirm_rand(&cfg, &sub, chal);
    pqraka_ue_confirm_rand(&cfg, &ue, chal);

    double *vh = malloc(sizeof(double) * n);
    for (int i = 0; i < n; i++) {
      double t = now_us();
      pqraka_ue_ratchet(&cfg, &ue, msg, &len);
      v[i] = now_us() - t;
      t = now_us();
      pqraka_hn_ratchet(&cfg, subs, 1, msg, len, &m, &echo);
      vh[i] = now_us() - t;
    }
    report("Phase 2 UE: ratchet + SUCI_ratchet", v, n, "41 B");
    report("Phase 2 HN: lookup+AEAD+slide 1 slot", vh, n, "");

    for (int i = 0; i < n; i++) {
      double t = now_us();
      pqraka_ue_shield_ul(&cfg, &ue, 0, chal, pt, ul);
      pqraka_hn_unshield_ul(&cfg, &sub, 0, chal, ul, got);
      pqraka_hn_shield_dl(&cfg, &sub, 0, chal, dpt, dl);
      pqraka_ue_unshield_dl(&cfg, &ue, 0, chal, dl, got);
      v[i] = now_us() - t;
    }
    report("Phase 3 Shield round (UL+DL, both ends)", v, n, "33 B / 49 B");
    free(vh);
    pqraka_hn_sub_free(&sub);
  }

  /* classical baseline */
  EVP_PKEY_CTX *kg = EVP_PKEY_CTX_new_id(EVP_PKEY_X25519, NULL);
  EVP_PKEY *hn = NULL;
  EVP_PKEY_keygen_init(kg);
  EVP_PKEY_keygen(kg, &hn);
  uint8_t e[32 + 8 + 8], s2[8];
  printf("--- baseline: today's SUCI\n");
  for (int i = 0; i < n; i++) {
    double t = now_us();
    ecies_a_ue(hn, supi, 8, e);
    v[i] = now_us() - t;
  }
  report("ECIES Profile A UE (X25519)", v, n, "48 B scheme output");
  for (int i = 0; i < n; i++) {
    double t = now_us();
    ecies_a_hn(hn, e, 8, s2);
    v[i] = now_us() - t;
  }
  report("ECIES Profile A HN", v, n, "");
  EVP_PKEY_free(hn);
  EVP_PKEY_CTX_free(kg);
  free(v);
  return 0;
}
