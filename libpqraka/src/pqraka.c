/*
 * pqraka.c - PQ-R-AKA+ cryptographic core. See include/pqraka.h.
 *
 * Primitives: ML-KEM-768 (liboqs), HKDF-SHA-256 built on HMAC-SHA-256 over the
 * liboqs SHA-256 (liboqs built with OQS_USE_OPENSSL=OFF, statically linked),
 * AES-256-GCM (OpenSSL EVP; liboqs has no GCM). Labels are the paper's labels (section 4.2).
 */
#include "pqraka.h"

#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <oqs/kem_ml_kem.h>
#include <oqs/sha2_ops.h>

/* liboqs SHA-256 (exported by the static library; not declared in installed headers) */
void OQS_SHA2_sha256_inc_init(OQS_SHA2_sha256_ctx *state);
void OQS_SHA2_sha256_inc(OQS_SHA2_sha256_ctx *state, const uint8_t *in, size_t len);
void OQS_SHA2_sha256_inc_finalize(uint8_t *out, OQS_SHA2_sha256_ctx *state, const uint8_t *in, size_t inlen);

#define LBL(s) (const uint8_t *)(s), (sizeof(s) - 1)

/* ------------------------------------------------------------------ */
/* primitives                                                          */
/* ------------------------------------------------------------------ */

void pqraka_secure_zero(void *p, size_t n) {
  volatile uint8_t *v = (volatile uint8_t *)p;
  while (n--) *v++ = 0;
}

/* HMAC-SHA-256 (RFC 2104) over the liboqs SHA-256; keys longer than one block are hashed. */
static void hmac_sha256(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                        uint8_t out[32]) {
  uint8_t k0[64] = {0}, pad[64], ih[32];
  OQS_SHA2_sha256_ctx c;
  if (key_len > 64) {
    OQS_SHA2_sha256_inc_init(&c);
    OQS_SHA2_sha256_inc_finalize(k0, &c, key, key_len);
  } else {
    memcpy(k0, key, key_len);
  }
  for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x36;
  OQS_SHA2_sha256_inc_init(&c);
  OQS_SHA2_sha256_inc(&c, pad, 64);
  OQS_SHA2_sha256_inc_finalize(ih, &c, msg, msg_len);
  for (int i = 0; i < 64; i++) pad[i] = k0[i] ^ 0x5c;
  OQS_SHA2_sha256_inc_init(&c);
  OQS_SHA2_sha256_inc(&c, pad, 64);
  OQS_SHA2_sha256_inc_finalize(out, &c, ih, 32);
  pqraka_secure_zero(k0, sizeof(k0));
  pqraka_secure_zero(pad, sizeof(pad));
  pqraka_secure_zero(ih, sizeof(ih));
}

int pqraka_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                        uint8_t prk[32]) {
  static const uint8_t zero[32];
  if (!salt || salt_len == 0) {
    salt = zero;
    salt_len = sizeof(zero);
  }
  hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
  return PQRAKA_OK;
}

int pqraka_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len, uint8_t *okm,
                       size_t okm_len) {
  uint8_t t[32], buf[32 + 128 + 1];
  size_t done = 0, tlen = 0;
  uint8_t ctr = 1;
  if (okm_len > 255 * 32 || info_len > 128) return PQRAKA_ERR_PARAM;
  while (done < okm_len) {
    size_t n = 0;
    memcpy(buf, t, tlen);
    n += tlen;
    memcpy(buf + n, info, info_len);
    n += info_len;
    buf[n++] = ctr++;
    hmac_sha256(prk, 32, buf, n, t);
    tlen = 32;
    size_t take = okm_len - done < 32 ? okm_len - done : 32;
    memcpy(okm + done, t, take);
    done += take;
  }
  pqraka_secure_zero(t, sizeof(t));
  pqraka_secure_zero(buf, sizeof(buf));
  return PQRAKA_OK;
}

/* info = label || extra */
static int expand2(const uint8_t prk[32], const uint8_t *lbl, size_t lbl_len, const uint8_t *extra,
                   size_t extra_len, uint8_t *okm, size_t okm_len) {
  uint8_t info[128];
  if (lbl_len + extra_len > sizeof(info)) return PQRAKA_ERR_PARAM;
  memcpy(info, lbl, lbl_len);
  if (extra_len) memcpy(info + lbl_len, extra, extra_len);
  return pqraka_hkdf_expand(prk, info, lbl_len + extra_len, okm, okm_len);
}

static int gcm_seal(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                    size_t aad_len, const uint8_t *pt, size_t pt_len, uint8_t *ct,
                    uint8_t tag[16]) {
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  int len, ok = c && EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) &&
                (aad_len == 0 || EVP_EncryptUpdate(c, NULL, &len, aad, (int)aad_len)) &&
                EVP_EncryptUpdate(c, ct, &len, pt, (int)pt_len) &&
                EVP_EncryptFinal_ex(c, ct + len, &len) &&
                EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_GET_TAG, 16, tag);
  EVP_CIPHER_CTX_free(c);
  return ok ? PQRAKA_OK : PQRAKA_ERR_CRYPTO;
}

static int gcm_open(const uint8_t key[32], const uint8_t nonce[12], const uint8_t *aad,
                    size_t aad_len, const uint8_t *ct, size_t ct_len, const uint8_t tag[16],
                    uint8_t *pt) {
  EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();
  int len, ok = c && EVP_DecryptInit_ex(c, EVP_aes_256_gcm(), NULL, key, nonce) &&
                (aad_len == 0 || EVP_DecryptUpdate(c, NULL, &len, aad, (int)aad_len)) &&
                EVP_DecryptUpdate(c, pt, &len, ct, (int)ct_len) &&
                EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_GCM_SET_TAG, 16, (void *)tag);
  if (ok) ok = EVP_DecryptFinal_ex(c, pt + len, &len) > 0;
  EVP_CIPHER_CTX_free(c);
  return ok ? PQRAKA_OK : PQRAKA_ERR_AUTH;
}

static void put_be32(uint8_t b[4], uint32_t v) {
  b[0] = v >> 24; b[1] = v >> 16; b[2] = v >> 8; b[3] = v;
}

/* MSK-INIT || gen(4, big endian) */
static void msk_salt(uint32_t gen, uint8_t salt[12]) {
  memcpy(salt, "MSK-INIT", 8);
  put_be32(salt + 8, gen);
}

/* chain step and per-position leaves (Figure 2) */
static int ratchet_step(const uint8_t msk[32], uint8_t next[32]) {
  return pqraka_hkdf_expand(msk, LBL("RATCHET"), next, 32);
}

static int derive_pid(const uint8_t msk[32], uint8_t pid[16]) {
  uint8_t full[32];
  int rc = pqraka_hkdf_expand(msk, LBL("PID"), full, 32);
  memcpy(pid, full, 16);
  pqraka_secure_zero(full, sizeof(full));
  return rc;
}

static int derive_enc(const uint8_t prk[32], uint8_t k[32], uint8_t n[12]) {
  int rc = pqraka_hkdf_expand(prk, LBL("ENC"), k, 32);
  return rc ? rc : pqraka_hkdf_expand(prk, LBL("NONCE"), n, 12);
}

/* Shield key + nonce for one direction. PAPER: nonce = Expand(K, "NONCE"||r).
 * FIXED (F2): nonce = Expand(K, "NONCE"||r||RAND||AUTN). */
static int shield_kn(const pqraka_cfg_t *cfg, const uint8_t msk[32], int ul, int round,
                     const uint8_t chal[32], uint8_t key[32], uint8_t nonce[12]) {
  uint8_t extra[33];
  size_t extra_len = 1;
  int rc = ul ? pqraka_hkdf_expand(msk, LBL("SHIELD-UL"), key, 32)
              : pqraka_hkdf_expand(msk, LBL("SHIELD-DL"), key, 32);
  if (rc) return rc;
  extra[0] = (uint8_t)round;
  if (cfg->variant != PQRAKA_VARIANT_PAPER) {
    memcpy(extra + 1, chal, 32);
    extra_len = 33;
  }
  return expand2(key, LBL("NONCE"), extra, extra_len, nonce, 12);
}

/* v3.2 (PP) UL: K_ul,chal = Expand(Expand(MSK,"SHIELD-UL"), "UL-CHAL"||round||chal);
   per envelope key/nonce = Expand(K_ul,chal, "UL-KEY"/"UL-NONCE" || n), n fresh per envelope. */
static int ul_chal_key(const uint8_t msk[32], int round, const uint8_t chal[32], uint8_t kc[32]) {
  uint8_t base[32], extra[33];
  int rc = pqraka_hkdf_expand(msk, LBL("SHIELD-UL"), base, 32);
  extra[0] = (uint8_t)round;
  memcpy(extra + 1, chal, 32);
  if (!rc) rc = expand2(base, LBL("UL-CHAL"), extra, 33, kc, 32);
  pqraka_secure_zero(base, sizeof(base));
  return rc;
}
static int ul_env_kn(const uint8_t kc[32], const uint8_t n[PQRAKA_UL_NONCE_LEN], uint8_t key[32],
                     uint8_t nonce[12]) {
  int rc = expand2(kc, LBL("UL-KEY"), n, PQRAKA_UL_NONCE_LEN, key, 32);
  return rc ? rc : expand2(kc, LBL("UL-NONCE"), n, PQRAKA_UL_NONCE_LEN, nonce, 12);
}

/* R2 (PP): AAD = CTX || RAND with CTX = Expand(MSK_s, "CTX", 16); empty otherwise. */
static size_t shield_aad(const pqraka_cfg_t *cfg, const uint8_t msk[32], const uint8_t chal[32],
                         uint8_t aad[32]) {
  if (cfg->variant != PQRAKA_VARIANT_PP) return 0;
  if (pqraka_hkdf_expand(msk, LBL("CTX"), aad, 16)) return 0;
  memcpy(aad + 16, chal, 16);
  return 32;
}

static const uint8_t *ue_session_msk(const pqraka_cfg_t *cfg, const pqraka_ue_t *ue) {
  return (cfg->variant == PQRAKA_VARIANT_PP && ue->boot_pending) ? ue->pend_pre : ue->msk;
}

int pqraka_hn_keygen(uint8_t pk[PQRAKA_KEM_PK_LEN], uint8_t sk[PQRAKA_KEM_SK_LEN]) {
  return OQS_KEM_ml_kem_768_keypair(pk, sk) == OQS_SUCCESS ? PQRAKA_OK : PQRAKA_ERR_CRYPTO;
}

/* ------------------------------------------------------------------ */
/* UE side                                                             */
/* ------------------------------------------------------------------ */

int pqraka_ue_init(pqraka_ue_t *ue, const uint8_t *supi, size_t supi_len,
                   const uint8_t k[PQRAKA_KEY_LEN], const uint8_t pk_hn[PQRAKA_KEM_PK_LEN]) {
  if (!ue || !supi || supi_len == 0 || supi_len > PQRAKA_SUPI_MAX) return PQRAKA_ERR_PARAM;
  memset(ue, 0, sizeof(*ue));
  memcpy(ue->supi, supi, supi_len);
  ue->supi_len = supi_len;
  memcpy(ue->k, k, PQRAKA_KEY_LEN);
  memcpy(ue->pk_hn, pk_hn, PQRAKA_KEM_PK_LEN);
  return PQRAKA_OK;
}

int pqraka_ue_bootstrap(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, uint8_t *out, size_t *out_len) {
  uint8_t ss[32], ct[PQRAKA_KEM_CT_LEN], salt[12], pre[32], kenc[32], n0[12], msk0[32];
  uint8_t aad[1 + PQRAKA_KEM_CT_LEN + 1], ikm[64];
  uint32_t gen;
  int rc;

  if (cfg->variant == PQRAKA_VARIANT_PP) {
    /* R1: no gen; identity key from ss only; root derived after AKA (confirm_rand) */
    if (OQS_KEM_ml_kem_768_encaps(ct, ss, ue->pk_hn) != OQS_SUCCESS) return PQRAKA_ERR_CRYPTO;
    if ((rc = pqraka_hkdf_extract(LBL("PQRAKA-PRE"), ss, 32, pre))) return rc;
    if ((rc = derive_enc(pre, kenc, n0))) return rc;
    size_t n = 0;
    out[n++] = PQRAKA_SCHEME_BOOT;
    memcpy(out + n, ct, sizeof(ct));
    n += sizeof(ct);
    if ((rc = gcm_seal(kenc, n0, out, n, ue->supi, ue->supi_len, out + n, out + n + ue->supi_len)))
      return rc;
    n += ue->supi_len + PQRAKA_TAG_LEN;
    memcpy(ue->pend_ss, ss, 32);
    memcpy(ue->pend_pre, pre, 32);
    ue->boot_pending = 1;
    memcpy(ue->tx_buf, out, n);
    ue->tx_len = n;
    *out_len = n;
    pqraka_secure_zero(ss, sizeof(ss));
    pqraka_secure_zero(pre, sizeof(pre));
    pqraka_secure_zero(kenc, sizeof(kenc));
    return PQRAKA_OK;
  }

  if (cfg->variant == PQRAKA_VARIANT_FIXED) {
    /* F3: reuse the same gen for every retry until the HN confirms */
    if (!ue->boot_pending) {
      ue->gen_pending = ue->gen + 1;
      ue->boot_pending = 1;
    }
    gen = ue->gen_pending;
  } else {
    gen = ++ue->gen; /* paper: gen advances on every bootstrap attempt */
  }

  if (OQS_KEM_ml_kem_768_encaps(ct, ss, ue->pk_hn) != OQS_SUCCESS) return PQRAKA_ERR_CRYPTO;
  msk_salt(gen, salt);

  if (cfg->variant == PQRAKA_VARIANT_FIXED) {
    /* F1: identity key from ss alone (the SIDF must decrypt before it knows K);
       epoch root bound to K so an attacker-made bootstrap yields no usable chain */
    if ((rc = pqraka_hkdf_extract(LBL("PQRAKA-PRE"), ss, 32, pre))) return rc;
    if ((rc = derive_enc(pre, kenc, n0))) return rc;
    memcpy(ikm, ss, 32);
    memcpy(ikm + 32, ue->k, 32);
    if ((rc = pqraka_hkdf_extract(salt, sizeof(salt), ikm, 64, msk0))) return rc;
  } else {
    if ((rc = pqraka_hkdf_extract(salt, sizeof(salt), ss, 32, msk0))) return rc;
    if ((rc = derive_enc(msk0, kenc, n0))) return rc;
  }

  size_t n = 0;
  out[n++] = PQRAKA_SCHEME_BOOT;
  memcpy(out + n, ct, sizeof(ct));
  n += sizeof(ct);
  out[n++] = (uint8_t)(gen & 0x0f); /* gen_hint, plaintext */
  aad[0] = PQRAKA_SCHEME_BOOT;
  memcpy(aad + 1, ct, sizeof(ct));
  aad[1 + sizeof(ct)] = out[n - 1];
  if ((rc = gcm_seal(kenc, n0, aad, sizeof(aad), ue->supi, ue->supi_len, out + n,
                     out + n + ue->supi_len)))
    return rc;
  n += ue->supi_len + PQRAKA_TAG_LEN;

  memcpy(ue->msk, msk0, 32);
  ue->has_msk = 1;
  ue->idx = 0;
  memcpy(ue->tx_buf, out, n);
  ue->tx_len = n;
  *out_len = n;

  pqraka_secure_zero(ss, sizeof(ss));
  pqraka_secure_zero(pre, sizeof(pre));
  pqraka_secure_zero(kenc, sizeof(kenc));
  pqraka_secure_zero(msk0, sizeof(msk0));
  pqraka_secure_zero(ikm, sizeof(ikm));
  return PQRAKA_OK;
}

int pqraka_ue_ratchet(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, uint8_t *out, size_t *out_len) {
  uint8_t next[32], pid[16], kenc[32], n[12], aad[17];
  int rc;
  (void)cfg;
  if (!ue->has_msk) return PQRAKA_ERR_STATE;
  if ((rc = ratchet_step(ue->msk, next))) return rc;
  if ((rc = derive_pid(next, pid)) || (rc = derive_enc(next, kenc, n))) return rc;

  size_t o = 0;
  out[o++] = PQRAKA_SCHEME_RATCHET;
  memcpy(out + o, pid, 16);
  o += 16;
  aad[0] = PQRAKA_SCHEME_RATCHET;
  memcpy(aad + 1, pid, 16);
  if ((rc = gcm_seal(kenc, n, aad, sizeof(aad), ue->supi, ue->supi_len, out + o,
                     out + o + ue->supi_len)))
    return rc;
  o += ue->supi_len + PQRAKA_TAG_LEN;

  /* erase-and-replace (Table 2) */
  pqraka_secure_zero(ue->msk, 32);
  memcpy(ue->msk, next, 32);
  ue->idx++;
  memcpy(ue->tx_buf, out, o);
  ue->tx_len = o;
  *out_len = o;
  pqraka_secure_zero(next, sizeof(next));
  pqraka_secure_zero(kenc, sizeof(kenc));
  return PQRAKA_OK;
}

int pqraka_ue_macfail_payload(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t chal[32],
                              uint8_t payload[PQRAKA_UL_PT_LEN]) {
  payload[0] = PQRAKA_OUT_MAC_FAIL;
  if (cfg->variant != PQRAKA_VARIANT_PAPER) {
    uint8_t kul[32];
    const uint8_t *m = (cfg->variant == PQRAKA_VARIANT_PP && ue->boot_pending) ? ue->pend_pre : ue->msk;
    int rc = pqraka_hkdf_expand(m, LBL("SHIELD-UL"), kul, 32);
    if (!rc) rc = expand2(kul, LBL("PAD"), chal, 32, payload + 1, 16);
    pqraka_secure_zero(kul, sizeof(kul));
    return rc;
  }
  return RAND_bytes(payload + 1, 16) == 1 ? PQRAKA_OK : PQRAKA_ERR_CRYPTO;
}

int pqraka_ue_shield_ul(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, int round,
                        const uint8_t chal[32], const uint8_t payload[PQRAKA_UL_PT_LEN],
                        uint8_t out[PQRAKA_UL_CT_LEN]) {
  uint8_t key[32], nonce[12];
  int rc;
  uint8_t aad[32];
  const uint8_t *m = ue_session_msk(cfg, ue);
  if (!ue->has_msk && !(cfg->variant == PQRAKA_VARIANT_PP && ue->boot_pending)) return PQRAKA_ERR_STATE;
  uint8_t *n = out, *ct = out + PQRAKA_UL_NONCE_LEN;
  if (cfg->variant == PQRAKA_VARIANT_PP) {
    uint8_t kc[32];
    if (RAND_bytes(n, PQRAKA_UL_NONCE_LEN) != 1) return PQRAKA_ERR_CRYPTO;
    rc = ul_chal_key(m, round, chal, kc);
    if (!rc) rc = ul_env_kn(kc, n, key, nonce);
    pqraka_secure_zero(kc, sizeof(kc));
    if (rc) return rc;
  } else {
    memset(n, 0, PQRAKA_UL_NONCE_LEN);
    if ((rc = shield_kn(cfg, m, 1, round, chal, key, nonce))) return rc;
  }
  size_t al = shield_aad(cfg, m, chal, aad);
  rc = gcm_seal(key, nonce, al ? aad : NULL, al, payload, PQRAKA_UL_PT_LEN, ct, ct + PQRAKA_UL_PT_LEN);
  pqraka_secure_zero(key, sizeof(key));
  return rc;
}

int pqraka_ue_unshield_dl(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, int round,
                          const uint8_t chal[32], const uint8_t in[PQRAKA_DL_CT_LEN],
                          uint8_t payload[PQRAKA_DL_PT_LEN]) {
  uint8_t key[32], nonce[12];
  int rc;
  uint8_t aad[32];
  const uint8_t *m = ue_session_msk(cfg, ue);
  if (!ue->has_msk && !(cfg->variant == PQRAKA_VARIANT_PP && ue->boot_pending)) return PQRAKA_ERR_STATE;
  if ((rc = shield_kn(cfg, m, 0, round, chal, key, nonce))) return rc;
  size_t al = shield_aad(cfg, m, chal, aad);
  rc = gcm_open(key, nonce, al ? aad : NULL, al, in, PQRAKA_DL_PT_LEN, in + PQRAKA_DL_PT_LEN, payload);
  pqraka_secure_zero(key, sizeof(key));
  return rc;
}

int pqraka_ue_confirm(const pqraka_cfg_t *cfg, pqraka_ue_t *ue) {
  if (cfg->variant == PQRAKA_VARIANT_FIXED && ue->boot_pending) {
    ue->gen = ue->gen_pending;
    ue->boot_pending = 0;
  }
  return PQRAKA_OK;
}

/* ------------------------------------------------------------------ */
/* HN side                                                             */
/* ------------------------------------------------------------------ */

int pqraka_hn_sub_init(pqraka_hn_sub_t *s, const uint8_t *supi, size_t supi_len,
                       const uint8_t k[PQRAKA_KEY_LEN], unsigned delta_max) {
  if (!s || supi_len == 0 || supi_len > PQRAKA_SUPI_MAX || delta_max == 0) return PQRAKA_ERR_PARAM;
  memset(s, 0, sizeof(*s));
  memcpy(s->supi, supi, supi_len);
  s->supi_len = supi_len;
  memcpy(s->k, k, PQRAKA_KEY_LEN);
  s->gen_udm = 1;
  s->delta_max = delta_max;
  s->fwd = calloc(delta_max, sizeof(*s->fwd));
  return s->fwd ? PQRAKA_OK : PQRAKA_ERR_CRYPTO;
}

void pqraka_hn_sub_free(pqraka_hn_sub_t *s) {
  if (!s) return;
  if (s->fwd) pqraka_secure_zero(s->fwd, s->delta_max * sizeof(*s->fwd));
  free(s->fwd);
  pqraka_secure_zero(s, sizeof(*s));
}

/* Fill slots [from, delta_max) continuing the chain after `prev` (index prev_idx). */
static int seed_from(pqraka_hn_sub_t *s, unsigned from, const uint8_t prev[32], uint64_t prev_idx) {
  uint8_t cur[32];
  int rc;
  memcpy(cur, prev, 32);
  for (unsigned j = from; j < s->delta_max; j++) {
    if ((rc = ratchet_step(cur, s->fwd[j].msk))) return rc;
    if ((rc = derive_pid(s->fwd[j].msk, s->fwd[j].pid))) return rc;
    s->fwd[j].idx = prev_idx + (j - from) + 1;
    s->fwd[j].valid = 1;
    memcpy(cur, s->fwd[j].msk, 32);
  }
  pqraka_secure_zero(cur, sizeof(cur));
  return PQRAKA_OK;
}

static void commit_epoch(pqraka_hn_sub_t *s, const uint8_t msk0[32], uint32_t gen) {
  memcpy(s->msk, msk0, 32);
  s->has_msk = 1;
  s->idx = 0;
  s->gen_udm = gen + 1;
  s->echo_valid = 0;
  seed_from(s, 0, s->msk, 0);
}

/* gen_hint is authenticated (it is in the AAD); accept the window candidate it names. */
static int gen_in_window(const pqraka_hn_sub_t *s, uint8_t hint, uint32_t *gen_out) {
  for (uint32_t g = s->gen_udm; g < s->gen_udm + PQRAKA_GEN_WINDOW; g++)
    if ((g & 0x0f) == hint) {
      *gen_out = g;
      return 1;
    }
  return 0;
}

int pqraka_hn_bootstrap(const pqraka_cfg_t *cfg, const uint8_t sk[PQRAKA_KEM_SK_LEN],
                        pqraka_hn_sub_t **subs, size_t n_subs, const uint8_t *in, size_t in_len,
                        pqraka_hn_sub_t **matched) {
  uint8_t ss[32], salt[12], pre[32], kenc[32], n0[12], msk0[32], ikm[64];
  uint8_t supi[PQRAKA_SUPI_MAX];
  const size_t fixed = 1 + PQRAKA_KEM_CT_LEN + 1 + PQRAKA_TAG_LEN;
  int rc = PQRAKA_ERR_AUTH;

  *matched = NULL;
  if (in_len <= fixed || in_len - fixed > PQRAKA_SUPI_MAX || in[0] != PQRAKA_SCHEME_BOOT)
    return PQRAKA_ERR_FORMAT;
  const uint8_t *ct = in + 1;
  const uint8_t hint = in[1 + PQRAKA_KEM_CT_LEN];
  const size_t clen = in_len - fixed;
  const uint8_t *c = in + 1 + PQRAKA_KEM_CT_LEN + 1, *tag = c + clen;

  if (OQS_KEM_ml_kem_768_decaps(ss, ct, sk) != OQS_SUCCESS) return PQRAKA_ERR_CRYPTO;

  if (cfg->variant == PQRAKA_VARIANT_PP) {
    /* R1: one AEAD trial, no gen window; nothing committed until AKA succeeds */
    const size_t clen_pp = in_len - (1 + PQRAKA_KEM_CT_LEN + PQRAKA_TAG_LEN);
    const uint8_t *c_pp = in + 1 + PQRAKA_KEM_CT_LEN, *tag_pp = c_pp + clen_pp;
    pqraka_hkdf_extract(LBL("PQRAKA-PRE"), ss, 32, pre);
    derive_enc(pre, kenc, n0);
    if (clen_pp <= PQRAKA_SUPI_MAX &&
        gcm_open(kenc, n0, in, 1 + PQRAKA_KEM_CT_LEN, c_pp, clen_pp, tag_pp, supi) == PQRAKA_OK) {
      for (size_t i = 0; i < n_subs; i++) {
        pqraka_hn_sub_t *s = subs[i];
        if (s->supi_len != clen_pp || memcmp(s->supi, supi, clen_pp)) continue;
        memcpy(s->pend_ss, ss, 32);
        memcpy(s->pend_msk, pre, 32);
        s->has_pend = 1;
        *matched = s;
        rc = PQRAKA_OK;
        break;
      }
    }
  } else if (cfg->variant == PQRAKA_VARIANT_FIXED) {
    pqraka_hkdf_extract(LBL("PQRAKA-PRE"), ss, 32, pre);
    derive_enc(pre, kenc, n0);
    if (gcm_open(kenc, n0, in, 1 + PQRAKA_KEM_CT_LEN + 1, c, clen, tag, supi) == PQRAKA_OK) {
      for (size_t i = 0; i < n_subs; i++) {
        pqraka_hn_sub_t *s = subs[i];
        uint32_t g;
        if (s->supi_len != clen || memcmp(s->supi, supi, clen)) continue;
        if (!gen_in_window(s, hint, &g)) break;
        msk_salt(g, salt);
        memcpy(ikm, ss, 32);
        memcpy(ikm + 32, s->k, 32);
        pqraka_hkdf_extract(salt, sizeof(salt), ikm, 64, msk0);
        /* F1/F3: hold as pending; the old chain stays live until Phase 3 succeeds */
        memcpy(s->pend_msk, msk0, 32);
        s->pend_gen = g;
        s->has_pend = 1;
        *matched = s;
        rc = PQRAKA_OK;
        break;
      }
    }
  } else {
    /* Paper: K_enc,0 depends on gen, but gen_UDM is per-subscriber and the subscriber
       is only known after decryption, so every candidate subscriber's window must be
       tried (O(n_subs * 5) AEAD trials). */
    for (size_t i = 0; i < n_subs && rc != PQRAKA_OK; i++) {
      pqraka_hn_sub_t *s = subs[i];
      if (s->supi_len != clen) continue;
      for (int pass = 0; pass < 2 && rc != PQRAKA_OK; pass++)
        for (uint32_t g = s->gen_udm; g < s->gen_udm + PQRAKA_GEN_WINDOW; g++) {
          if ((pass == 0) != ((g & 0x0f) == hint)) continue;
          msk_salt(g, salt);
          pqraka_hkdf_extract(salt, sizeof(salt), ss, 32, msk0);
          derive_enc(msk0, kenc, n0);
          if (gcm_open(kenc, n0, in, 1 + PQRAKA_KEM_CT_LEN + 1, c, clen, tag, supi) ==
                  PQRAKA_OK &&
              !memcmp(supi, s->supi, clen)) {
            commit_epoch(s, msk0, g); /* paper: cache seeded before Phase 3 */
            *matched = s;
            rc = PQRAKA_OK;
            break;
          }
        }
    }
  }
  pqraka_secure_zero(ss, sizeof(ss));
  pqraka_secure_zero(pre, sizeof(pre));
  pqraka_secure_zero(kenc, sizeof(kenc));
  pqraka_secure_zero(msk0, sizeof(msk0));
  pqraka_secure_zero(ikm, sizeof(ikm));
  return rc;
}

int pqraka_hn_ratchet(const pqraka_cfg_t *cfg, pqraka_hn_sub_t **subs, size_t n_subs,
                      const uint8_t *in, size_t in_len, pqraka_hn_sub_t **matched,
                      int *echo_hit) {
  const size_t fixed = 1 + PQRAKA_PID_LEN + PQRAKA_TAG_LEN;
  uint8_t kenc[32], n[12], supi[PQRAKA_SUPI_MAX];
  (void)cfg;
  *matched = NULL;
  *echo_hit = 0;
  if (in_len <= fixed || in_len - fixed > PQRAKA_SUPI_MAX || in[0] != PQRAKA_SCHEME_RATCHET)
    return PQRAKA_ERR_FORMAT;
  const uint8_t *pid = in + 1, *c = in + 1 + PQRAKA_PID_LEN;
  const size_t clen = in_len - fixed;

  /* A deployment indexes PID -> slot in the linearizable store; linear scan here. */
  for (size_t i = 0; i < n_subs; i++) {
    pqraka_hn_sub_t *s = subs[i];
    for (unsigned j = 0; j < s->delta_max; j++) {
      pqraka_cache_slot_t *sl = &s->fwd[j];
      if (!sl->valid || memcmp(sl->pid, pid, PQRAKA_PID_LEN)) continue;
      derive_enc(sl->msk, kenc, n);
      if (gcm_open(kenc, n, in, 1 + PQRAKA_PID_LEN, c, clen, c + clen, supi) != PQRAKA_OK ||
          clen != s->supi_len || memcmp(supi, s->supi, clen))
        return PQRAKA_ERR_AUTH;
      /* consume slot j and everything below it, slide the window */
      memcpy(s->msk, sl->msk, 32);
      s->idx = sl->idx;
      unsigned keep = s->delta_max - (j + 1);
      memmove(s->fwd, s->fwd + j + 1, keep * sizeof(*s->fwd));
      const uint8_t *last = keep ? s->fwd[keep - 1].msk : s->msk;
      uint64_t last_idx = keep ? s->fwd[keep - 1].idx : s->idx;
      uint8_t tmp[32];
      memcpy(tmp, last, 32);
      seed_from(s, keep, tmp, last_idx);
      pqraka_secure_zero(tmp, sizeof(tmp));
      memcpy(s->echo_pid, pid, PQRAKA_PID_LEN);
      s->echo_valid = 1;
      s->has_pend = 0; /* the UE is evidently still on the committed chain */
      *matched = s;
      pqraka_secure_zero(kenc, sizeof(kenc));
      return PQRAKA_OK;
    }
  }
  for (size_t i = 0; i < n_subs; i++)
    if (subs[i]->echo_valid && !memcmp(subs[i]->echo_pid, pid, PQRAKA_PID_LEN)) {
      *matched = subs[i];
      *echo_hit = 1;
      return PQRAKA_OK;
    }
  return PQRAKA_ERR_MISS;
}

static const uint8_t *session_msk(const pqraka_hn_sub_t *s) {
  return s->has_pend ? s->pend_msk : s->msk;
}

int pqraka_hn_unshield_ul(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, int round,
                          const uint8_t chal[32], const uint8_t in[PQRAKA_UL_CT_LEN],
                          uint8_t payload[PQRAKA_UL_PT_LEN]) {
  uint8_t key[32], nonce[12];
  int rc;
  if (!s->has_msk && !s->has_pend) return PQRAKA_ERR_STATE;
  const uint8_t *ct = in + PQRAKA_UL_NONCE_LEN;
  if (cfg->variant == PQRAKA_VARIANT_PP) {
    uint8_t kc[32];
    rc = ul_chal_key(session_msk(s), round, chal, kc);
    if (!rc) rc = ul_env_kn(kc, in, key, nonce);
    pqraka_secure_zero(kc, sizeof(kc));
    if (rc) return rc;
  } else if ((rc = shield_kn(cfg, session_msk(s), 1, round, chal, key, nonce))) return rc;
  uint8_t aad[32];
  size_t al = shield_aad(cfg, session_msk(s), chal, aad);
  rc = gcm_open(key, nonce, al ? aad : NULL, al, ct, PQRAKA_UL_PT_LEN, ct + PQRAKA_UL_PT_LEN, payload);
  pqraka_secure_zero(key, sizeof(key));
  return rc;
}

int pqraka_hn_shield_dl(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, int round,
                        const uint8_t chal[32], const uint8_t payload[PQRAKA_DL_PT_LEN],
                        uint8_t out[PQRAKA_DL_CT_LEN]) {
  uint8_t key[32], nonce[12];
  int rc;
  if (!s->has_msk && !s->has_pend) return PQRAKA_ERR_STATE;
  if ((rc = shield_kn(cfg, session_msk(s), 0, round, chal, key, nonce))) return rc;
  uint8_t aad[32];
  size_t al = shield_aad(cfg, session_msk(s), chal, aad);
  rc = gcm_seal(key, nonce, al ? aad : NULL, al, payload, PQRAKA_DL_PT_LEN, out, out + PQRAKA_DL_PT_LEN);
  if (!rc) memcpy(s->echo_msg, out, PQRAKA_DL_CT_LEN);
  pqraka_secure_zero(key, sizeof(key));
  return rc;
}

int pqraka_hn_confirm(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s) {
  if (cfg->variant == PQRAKA_VARIANT_FIXED && s->has_pend) {
    uint8_t m[32];
    memcpy(m, s->pend_msk, 32);
    s->has_pend = 0;
    commit_epoch(s, m, s->pend_gen);
    pqraka_secure_zero(m, sizeof(m));
    pqraka_secure_zero(s->pend_msk, 32);
  }
  return PQRAKA_OK;
}

/* ------------------------------------------------------------------ */
/* SUPI encoding                                                       */
/* ------------------------------------------------------------------ */

int pqraka_imsi_to_tbcd(const char *imsi, uint8_t *out, size_t out_cap) {
  size_t n = strlen(imsi), len = (n + 1) / 2;
  if (n == 0 || len > out_cap) return PQRAKA_ERR_PARAM;
  for (size_t i = 0; i < len; i++) {
    uint8_t lo = imsi[2 * i] - '0';
    uint8_t hi = 2 * i + 1 < n ? imsi[2 * i + 1] - '0' : 0x0f;
    if (lo > 9 || (hi > 9 && hi != 0x0f)) return PQRAKA_ERR_PARAM;
    out[i] = (uint8_t)(hi << 4 | lo);
  }
  return (int)len;
}

int pqraka_tbcd_to_imsi(const uint8_t *in, size_t len, char *out) {
  size_t o = 0;
  for (size_t i = 0; i < len; i++) {
    uint8_t lo = in[i] & 0x0f, hi = in[i] >> 4;
    if (lo > 9) return PQRAKA_ERR_FORMAT;
    out[o++] = (char)('0' + lo);
    if (hi == 0x0f) break;
    if (hi > 9) return PQRAKA_ERR_FORMAT;
    out[o++] = (char)('0' + hi);
  }
  out[o] = 0;
  return (int)o;
}

/* ------------------------------------------------------------------ */
/* PQ-R-AKA++ (PP): root bound to K and RAND (R1), shielded challenge (R4) */
/* ------------------------------------------------------------------ */

static int root_from(const uint8_t ss[32], const uint8_t k[32], const uint8_t rand16[16], uint8_t root[32]) {
  uint8_t ikm[32 + 32 + 16];
  memcpy(ikm, ss, 32);
  memcpy(ikm + 32, k, 32);
  memcpy(ikm + 64, rand16, 16);
  int rc = pqraka_hkdf_extract(LBL("MSK-INIT"), ikm, sizeof(ikm), root);
  pqraka_secure_zero(ikm, sizeof(ikm));
  return rc;
}

int pqraka_ue_confirm_rand(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t rand16[16]) {
  if (cfg->variant != PQRAKA_VARIANT_PP) return pqraka_ue_confirm(cfg, ue);
  if (!ue->boot_pending) return PQRAKA_OK; /* a ratchet session: nothing to commit */
  int rc = root_from(ue->pend_ss, ue->k, rand16, ue->msk);
  if (rc) return rc;
  ue->has_msk = 1;
  ue->idx = 0;
  ue->boot_pending = 0;
  pqraka_secure_zero(ue->pend_ss, 32);
  pqraka_secure_zero(ue->pend_pre, 32);
  return PQRAKA_OK;
}

int pqraka_hn_confirm_rand(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t rand16[16]) {
  if (cfg->variant != PQRAKA_VARIANT_PP) return pqraka_hn_confirm(cfg, s);
  if (!s->has_pend) return PQRAKA_OK;
  uint8_t root[32];
  int rc = root_from(s->pend_ss, s->k, rand16, root);
  if (rc) return rc;
  s->has_pend = 0;
  commit_epoch(s, root, 0);
  pqraka_secure_zero(root, sizeof(root));
  pqraka_secure_zero(s->pend_ss, 32);
  pqraka_secure_zero(s->pend_msk, 32);
  return PQRAKA_OK;
}

/* R4: the HN may challenge one chain position several times (re-authentication),
   so the challenge envelope carries a fresh random nonce. */
int pqraka_hn_shield_challenge(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t chal[32],
                               uint8_t out[PQRAKA_CH_CT_LEN]) {
  uint8_t key[32], aad[16];
  int rc;
  (void)cfg;
  if (!s->has_msk && !s->has_pend) return PQRAKA_ERR_STATE;
  if ((rc = pqraka_hkdf_expand(session_msk(s), LBL("SHIELD-CH"), key, 32))) return rc;
  if ((rc = pqraka_hkdf_expand(session_msk(s), LBL("CTX"), aad, 16))) return rc;
  if (RAND_bytes(out, 12) != 1) return PQRAKA_ERR_CRYPTO;
  rc = gcm_seal(key, out, aad, 16, chal, 32, out + 12, out + 12 + 32);
  pqraka_secure_zero(key, sizeof(key));
  return rc;
}

int pqraka_ue_unshield_challenge(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t in[PQRAKA_CH_CT_LEN],
                                 uint8_t chal[32]) {
  uint8_t key[32], aad[16];
  int rc;
  const uint8_t *m = ue_session_msk(cfg, ue);
  if ((rc = pqraka_hkdf_expand(m, LBL("SHIELD-CH"), key, 32))) return rc;
  if ((rc = pqraka_hkdf_expand(m, LBL("CTX"), aad, 16))) return rc;
  rc = gcm_open(key, in, aad, 16, in + 12, 32, in + 12 + 32, chal);
  pqraka_secure_zero(key, sizeof(key));
  return rc;
}

/* ------------------------------------------------------------------ */
/* PQ-R-AKA++ (PP): Phase-3 payloads with key confirmation (C11)       */
/* ------------------------------------------------------------------ */

/* The chain value this Phase-3 session confirms: the root about to be committed
   (bootstrap: Extract(ss || K || RAND)) or the current chain state (ratchet). */
static int confirm_msk(int boot, const uint8_t ss[32], const uint8_t k[32], const uint8_t *msk,
                       const uint8_t rand16[16], uint8_t out[32]) {
  if (boot) return root_from(ss, k, rand16, out);
  memcpy(out, msk, 32);
  return PQRAKA_OK;
}

/* 0x00 || Trunc16(HMAC(Expand(MSK', "CONF-UL"), RES*)): binds RES* (K) to the chain value,
   so a relay holding SK_HN cannot move a response between two bootstraps. */
static int success_payload(const uint8_t m[32], const uint8_t res16[16], uint8_t payload[PQRAKA_UL_PT_LEN]) {
  uint8_t key[32], tag[32];
  int rc = pqraka_hkdf_expand(m, LBL("CONF-UL"), key, 32);
  if (rc) return rc;
  hmac_sha256(key, 32, res16, 16, tag);
  payload[0] = PQRAKA_OUT_SUCCESS;
  memcpy(payload + 1, tag, 16);
  pqraka_secure_zero(key, sizeof(key));
  pqraka_secure_zero(tag, sizeof(tag));
  return PQRAKA_OK;
}

/* 0x00 || HMAC(Expand(MSK', "CONF-DL"), K || RAND): the HN's confirmation (DL continuation). */
static int conf_payload(const uint8_t m[32], const uint8_t k[32], const uint8_t rand16[16],
                        uint8_t payload[PQRAKA_DL_PT_LEN]) {
  uint8_t key[32], msg[48];
  int rc = pqraka_hkdf_expand(m, LBL("CONF-DL"), key, 32);
  if (rc) return rc;
  memcpy(msg, k, 32);
  memcpy(msg + 32, rand16, 16);
  payload[0] = PQRAKA_OUT_SUCCESS;
  hmac_sha256(key, 32, msg, sizeof(msg), payload + 1);
  pqraka_secure_zero(key, sizeof(key));
  pqraka_secure_zero(msg, sizeof(msg));
  return PQRAKA_OK;
}

int pqraka_ue_success_payload(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t rand16[16],
                              const uint8_t res16[16], uint8_t payload[PQRAKA_UL_PT_LEN]) {
  uint8_t m[32];
  int rc;
  if (cfg->variant != PQRAKA_VARIANT_PP) {
    payload[0] = PQRAKA_OUT_SUCCESS;
    memcpy(payload + 1, res16, 16);
    return PQRAKA_OK;
  }
  if ((rc = confirm_msk(ue->boot_pending, ue->pend_ss, ue->k, ue->msk, rand16, m))) return rc;
  rc = success_payload(m, res16, payload);
  pqraka_secure_zero(m, sizeof(m));
  return rc;
}

int pqraka_hn_success_payload(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t rand16[16],
                              const uint8_t xres16[16], uint8_t payload[PQRAKA_UL_PT_LEN]) {
  uint8_t m[32];
  int rc;
  if (cfg->variant != PQRAKA_VARIANT_PP) {
    payload[0] = PQRAKA_OUT_SUCCESS;
    memcpy(payload + 1, xres16, 16);
    return PQRAKA_OK;
  }
  if ((rc = confirm_msk(s->has_pend, s->pend_ss, s->k, s->msk, rand16, m))) return rc;
  rc = success_payload(m, xres16, payload);
  pqraka_secure_zero(m, sizeof(m));
  return rc;
}

int pqraka_hn_conf_payload(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t rand16[16],
                           uint8_t payload[PQRAKA_DL_PT_LEN]) {
  uint8_t m[32];
  int rc;
  /* PP: the root this run commits; other variants: the session's chain value */
  if ((rc = confirm_msk(cfg->variant == PQRAKA_VARIANT_PP && s->has_pend, s->pend_ss, s->k,
                        session_msk(s), rand16, m)))
    return rc;
  rc = conf_payload(m, s->k, rand16, payload);
  pqraka_secure_zero(m, sizeof(m));
  return rc;
}

int pqraka_ue_check_conf(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t rand16[16],
                         const uint8_t payload[PQRAKA_DL_PT_LEN]) {
  uint8_t m[32], want[PQRAKA_DL_PT_LEN];
  int rc;
  if ((rc = confirm_msk(cfg->variant == PQRAKA_VARIANT_PP && ue->boot_pending, ue->pend_ss, ue->k,
                        ue->msk, rand16, m)))
    return rc;
  rc = conf_payload(m, ue->k, rand16, want);
  if (!rc && OQS_MEM_secure_bcmp(want, payload, PQRAKA_DL_PT_LEN) != 0) rc = PQRAKA_ERR_AUTH;
  pqraka_secure_zero(m, sizeof(m));
  pqraka_secure_zero(want, sizeof(want));
  return rc;
}

/* The UL envelope the HN expects for a success in this round. The Shield AEAD is
   deterministic (nonce and AAD are derived), so an AUSF holding only this value can
   verify the UE's response by byte comparison, as it compares XRES* today. */
int pqraka_hn_expected_ul(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, int round,
                          const uint8_t chal[32], const uint8_t xres16[16],
                          uint8_t out[PQRAKA_UL_CT_LEN]) {
  uint8_t pt[PQRAKA_UL_PT_LEN], key[32], nonce[12], aad[32];
  int rc;
  if (cfg->variant == PQRAKA_VARIANT_PP) return PQRAKA_ERR_PARAM; /* v3.2: use the token */
  if (!s->has_msk && !s->has_pend) return PQRAKA_ERR_STATE;
  if ((rc = pqraka_hn_success_payload(cfg, s, chal, xres16, pt))) return rc;
  if ((rc = shield_kn(cfg, session_msk(s), 1, round, chal, key, nonce))) return rc;
  size_t al = shield_aad(cfg, session_msk(s), chal, aad);
  memset(out, 0, PQRAKA_UL_NONCE_LEN);
  rc = gcm_seal(key, nonce, al ? aad : NULL, al, pt, PQRAKA_UL_PT_LEN, out + PQRAKA_UL_NONCE_LEN,
                out + PQRAKA_UL_NONCE_LEN + PQRAKA_UL_PT_LEN);
  pqraka_secure_zero(key, sizeof(key));
  pqraka_secure_zero(pt, sizeof(pt));
  return rc;
}

/* v3.2 (PP): the UE's envelope carries a fresh nonce, so the AUSF cannot compare bytes. It keeps
   a per-challenge token instead: K_ul,chal (valid for this one challenge and round only), the
   AAD and the expected success payload, and opens the envelope to compare payloads. */
int pqraka_hn_ul_token(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, int round,
                       const uint8_t chal[32], const uint8_t xres16[16],
                       uint8_t token[PQRAKA_UL_TOKEN_LEN]) {
  int rc;
  if (cfg->variant != PQRAKA_VARIANT_PP) return PQRAKA_ERR_PARAM;
  if (!s->has_msk && !s->has_pend) return PQRAKA_ERR_STATE;
  if ((rc = ul_chal_key(session_msk(s), round, chal, token))) return rc;
  if (shield_aad(cfg, session_msk(s), chal, token + 32) != 32) return PQRAKA_ERR_CRYPTO;
  return pqraka_hn_success_payload(cfg, s, chal, xres16, token + 64);
}

int pqraka_ul_token_verify(const uint8_t token[PQRAKA_UL_TOKEN_LEN], const uint8_t env[PQRAKA_UL_CT_LEN]) {
  uint8_t key[32], nonce[12], pt[PQRAKA_UL_PT_LEN];
  const uint8_t *ct = env + PQRAKA_UL_NONCE_LEN;
  int rc = ul_env_kn(token, env, key, nonce);
  if (!rc) rc = gcm_open(key, nonce, token + 32, 32, ct, PQRAKA_UL_PT_LEN, ct + PQRAKA_UL_PT_LEN, pt);
  if (!rc && OQS_MEM_secure_bcmp(pt, token + 64, PQRAKA_UL_PT_LEN) != 0) rc = PQRAKA_ERR_AUTH;
  pqraka_secure_zero(key, sizeof(key));
  pqraka_secure_zero(pt, sizeof(pt));
  return rc;
}

/* ------------------------------------------------------------------ */
/* v3: forward secrecy of K_SEAF relative to K (FS-binding)            */
/* ------------------------------------------------------------------ */

/* K_AUSF' = HMAC(Expand(MSK', "SEAF-FS"), K_AUSF). MSK' is the chain value this run
   confirms; both ends erase it when the chain advances, so a later compromise of K
   alone does not give past K_AUSF' (and hence K_SEAF). Other variants: unchanged. */
static int fs_bind(const uint8_t m[32], uint8_t kausf[32]) {
  uint8_t key[32], out[32];
  int rc = pqraka_hkdf_expand(m, LBL("SEAF-FS"), key, 32);
  if (rc) return rc;
  hmac_sha256(key, 32, kausf, 32, out);
  memcpy(kausf, out, 32);
  pqraka_secure_zero(key, sizeof(key));
  pqraka_secure_zero(out, sizeof(out));
  return PQRAKA_OK;
}

int pqraka_ue_fs_kausf(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t rand16[16], uint8_t kausf[32]) {
  uint8_t m[32];
  int rc;
  if (cfg->variant != PQRAKA_VARIANT_PP) return PQRAKA_OK;
  if ((rc = confirm_msk(ue->boot_pending, ue->pend_ss, ue->k, ue->msk, rand16, m))) return rc;
  rc = fs_bind(m, kausf);
  pqraka_secure_zero(m, sizeof(m));
  return rc;
}

int pqraka_hn_fs_kausf(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t rand16[16], uint8_t kausf[32]) {
  uint8_t m[32];
  int rc;
  if (cfg->variant != PQRAKA_VARIANT_PP) return PQRAKA_OK;
  if ((rc = confirm_msk(s->has_pend, s->pend_ss, s->k, s->msk, rand16, m))) return rc;
  rc = fs_bind(m, kausf);
  pqraka_secure_zero(m, sizeof(m));
  return rc;
}
