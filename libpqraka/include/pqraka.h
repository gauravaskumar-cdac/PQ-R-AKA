/*
 * pqraka.h - PQ-R-AKA+ cryptographic core (UE side and home-network side).
 *
 * One library is linked into both ends of the testbed:
 *   - UE side:  OAI nr-uesoftmodem NAS layer (openair3/NAS/NR_UE)
 *   - HN side:  Open5GS UDM/SIDF (src/udm) running in WSL2 on the other PC
 *
 * Wire formats follow PQ_R_AKA.pdf section 4 byte-for-byte:
 *   SUCI_boot    = 0x03 | ct(1088) | gen_hint(1) | C(|SUPI|) | T(16)   = 1114 B for 8-B SUPI
 *   SUCI_ratchet = 0x04 | PID(16)  | C(|SUPI|)   | T(16)               =   41 B for 8-B SUPI
 *   Shield UL    = AES-256-GCM(17-B payload)                            =   33 B
 *   Shield DL    = AES-256-GCM(33-B payload)                            =   49 B
 *
 * Two variants are selectable at run time through pqraka_cfg_t:
 *   - PQRAKA_VARIANT_PAPER : exactly as specified in the paper.
 *   - PQRAKA_VARIANT_FIXED : the corrections from EVALUATION.md
 *       F1  bootstrap root bound to the long-term key K (authenticated bootstrap)
 *       F2  Shield nonce and MAC-failure padding bound to the challenge RAND||AUTN
 *           (removes AES-GCM nonce reuse when one chain position answers >1 challenge)
 *       F3  gen is only advanced on the UE after the HN confirms (0x00 continuation)
 * The paper variant is kept so the testbed can reproduce the attacks.
 */
#ifndef PQRAKA_H
#define PQRAKA_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQRAKA_KEM_PK_LEN 1184
#define PQRAKA_KEM_SK_LEN 2400
#define PQRAKA_KEM_CT_LEN 1088
#define PQRAKA_KEY_LEN 32
#define PQRAKA_NONCE_LEN 12
#define PQRAKA_TAG_LEN 16
#define PQRAKA_PID_LEN 16
#define PQRAKA_SUPI_MAX 16
#define PQRAKA_DELTA_MAX_DEFAULT 50
#define PQRAKA_GEN_WINDOW 5

#define PQRAKA_SCHEME_BOOT 0x03
#define PQRAKA_SCHEME_RATCHET 0x04

#define PQRAKA_UL_PT_LEN 17
/* v3.2 UL envelope: n(16, fresh, UE-chosen, in clear) || ct(17) || tag(16) = 49 B.
   PP keys the AEAD with KDF(MSK, round, RAND||AUTN, n) so a replayed challenge never
   repeats a key/nonce pair (fix for GUTI chain-value reuse). Other variants: n = 0. */
#define PQRAKA_UL_NONCE_LEN 16
#define PQRAKA_UL_CT_LEN (PQRAKA_UL_NONCE_LEN + PQRAKA_UL_PT_LEN + PQRAKA_TAG_LEN)
/* PP: what the AUSF keeps instead of an expected envelope: K_ul,chal(32) || AAD(32) || payload(17) */
#define PQRAKA_UL_TOKEN_LEN (32 + 32 + PQRAKA_UL_PT_LEN)
#define PQRAKA_DL_PT_LEN 33
#define PQRAKA_DL_CT_LEN (PQRAKA_DL_PT_LEN + PQRAKA_TAG_LEN)

/* Phase-3 outcome codes (first payload byte). */
#define PQRAKA_OUT_SUCCESS 0x00
#define PQRAKA_OUT_SYNC_FAIL 0x01
#define PQRAKA_OUT_MAC_FAIL 0x02

/* PAPER: as in the paper.  FIXED: review fixes F1-F3.  PP: PQ-R-AKA++ (revised/SPEC.md):
   epoch root bound to K and to the authenticating RAND (R1), context-bound Shield (R2),
   shielded challenge (R4). */
typedef enum { PQRAKA_VARIANT_PAPER = 0, PQRAKA_VARIANT_FIXED = 1, PQRAKA_VARIANT_PP = 2 } pqraka_variant_t;

typedef enum {
  PQRAKA_OK = 0,
  PQRAKA_ERR_PARAM = -1,
  PQRAKA_ERR_CRYPTO = -2,
  PQRAKA_ERR_AUTH = -3,     /* AEAD verification failed */
  PQRAKA_ERR_MISS = -4,     /* forward cache and echo cache both missed */
  PQRAKA_ERR_FORMAT = -5,
  PQRAKA_ERR_STATE = -6,
} pqraka_rc_t;

typedef struct {
  pqraka_variant_t variant;
  unsigned delta_max; /* forward-cache depth, paper default 50 */
} pqraka_cfg_t;

/* ---------------- UE (USIM) state: Table 2 of the paper ---------------- */
typedef struct {
  uint8_t supi[PQRAKA_SUPI_MAX];
  size_t supi_len;
  uint8_t k[PQRAKA_KEY_LEN];            /* long-term key K (used by FIXED variant, F1) */
  uint8_t pk_hn[PQRAKA_KEM_PK_LEN];
  uint32_t gen;                         /* non-volatile */
  uint32_t gen_pending;                 /* F3: gen used by an unconfirmed bootstrap */
  int boot_pending;
  uint64_t idx;                         /* i_UE, non-volatile */
  uint8_t msk[PQRAKA_KEY_LEN];          /* current chain state, non-volatile */
  int has_msk;
  /* PP (R1): bootstrap waiting for AKA success */
  uint8_t pend_ss[32];
  uint8_t pend_pre[32];
  /* TX buffer (volatile): last SUCI sent, for quick resends */
  uint8_t tx_buf[PQRAKA_KEM_CT_LEN + 64];
  size_t tx_len;
} pqraka_ue_t;

/* ---------------- HN (UDM/SIDF) per-subscriber state ---------------- */
typedef struct {
  uint8_t pid[PQRAKA_PID_LEN];
  uint8_t msk[PQRAKA_KEY_LEN];
  uint64_t idx;
  int valid;
} pqraka_cache_slot_t;

typedef struct {
  uint8_t supi[PQRAKA_SUPI_MAX];
  size_t supi_len;
  uint8_t k[PQRAKA_KEY_LEN];
  uint32_t gen_udm;
  uint8_t msk[PQRAKA_KEY_LEN];   /* chain state of the last validated attach */
  uint64_t idx;
  int has_msk;
  pqraka_cache_slot_t *fwd;      /* delta_max slots */
  unsigned delta_max;
  /* completion echo cache (one entry, short TTL handled by caller) */
  uint8_t echo_pid[PQRAKA_PID_LEN];
  uint8_t echo_msg[PQRAKA_DL_CT_LEN];
  int echo_valid;
  /* F1/F3: a bootstrap is held as pending until Phase 3 succeeds */
  uint8_t pend_msk[PQRAKA_KEY_LEN];   /* FIXED: pending root;  PP: pending PRE */
  uint32_t pend_gen;
  int has_pend;
  uint8_t pend_ss[32];                 /* PP: pending KEM secret */
} pqraka_hn_sub_t;

/* ---------------- key generation ---------------- */
int pqraka_hn_keygen(uint8_t pk[PQRAKA_KEM_PK_LEN], uint8_t sk[PQRAKA_KEM_SK_LEN]);

/* ---------------- UE side ---------------- */
int pqraka_ue_init(pqraka_ue_t *ue, const uint8_t *supi, size_t supi_len,
                   const uint8_t k[PQRAKA_KEY_LEN], const uint8_t pk_hn[PQRAKA_KEM_PK_LEN]);
/* Phase 1: build SUCI_boot into out (needs >= 1 + 1088 + 1 + supi_len + 16 bytes). */
int pqraka_ue_bootstrap(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, uint8_t *out, size_t *out_len);
/* Phase 2: advance the ratchet one step and build SUCI_ratchet. */
int pqraka_ue_ratchet(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, uint8_t *out, size_t *out_len);
/* Phase 3 uplink: wrap the 17-byte outcome payload under K_shield-UL.
 * chal = RAND(16) || AUTN(16) of the challenge being answered. */
int pqraka_ue_shield_ul(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, int round,
                        const uint8_t chal[32], const uint8_t payload[PQRAKA_UL_PT_LEN],
                        uint8_t out[PQRAKA_UL_CT_LEN]);
/* Phase 3 downlink: unwrap the 49-byte continuation. */
int pqraka_ue_unshield_dl(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, int round,
                          const uint8_t chal[32], const uint8_t in[PQRAKA_DL_CT_LEN],
                          uint8_t payload[PQRAKA_DL_PT_LEN]);

/* ---------------- HN side ---------------- */
int pqraka_hn_sub_init(pqraka_hn_sub_t *s, const uint8_t *supi, size_t supi_len,
                       const uint8_t k[PQRAKA_KEY_LEN], unsigned delta_max);
void pqraka_hn_sub_free(pqraka_hn_sub_t *s);
/* Phase 1 receive. subs/n_subs is the candidate subscriber set (the SIDF learns which
 * subscriber only after AEAD verification, exactly as with ECIES SUCI). */
int pqraka_hn_bootstrap(const pqraka_cfg_t *cfg, const uint8_t sk[PQRAKA_KEM_SK_LEN],
                        pqraka_hn_sub_t **subs, size_t n_subs,
                        const uint8_t *in, size_t in_len, pqraka_hn_sub_t **matched);
/* Phase 2 receive: forward-cache lookup, then echo-cache check. */
int pqraka_hn_ratchet(const pqraka_cfg_t *cfg, pqraka_hn_sub_t **subs, size_t n_subs,
                      const uint8_t *in, size_t in_len, pqraka_hn_sub_t **matched,
                      int *echo_hit);
int pqraka_hn_unshield_ul(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, int round,
                          const uint8_t chal[32],
                          const uint8_t in[PQRAKA_UL_CT_LEN], uint8_t payload[PQRAKA_UL_PT_LEN]);
/* Called after RES* verified: commits a pending bootstrap (FIXED variant). */
int pqraka_hn_confirm(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s);
/* Called on the UE after a valid 0x00 continuation: commits gen (FIXED variant). */
int pqraka_ue_confirm(const pqraka_cfg_t *cfg, pqraka_ue_t *ue);
/* PP (R1): AKA succeeded with challenge RAND; derive and commit MSK_0 = Extract(ss||K||RAND). */
int pqraka_ue_confirm_rand(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t rand16[16]);
int pqraka_hn_confirm_rand(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t rand16[16]);
/* PP (R4): shield / unshield the challenge RAND||AUTN (32 B) -> 12 B nonce | 32 B | 16 B tag = 60 B. */
#define PQRAKA_CH_CT_LEN (12 + 32 + PQRAKA_TAG_LEN)
int pqraka_hn_shield_challenge(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t chal[32],
                               uint8_t out[PQRAKA_CH_CT_LEN]);
int pqraka_ue_unshield_challenge(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t in[PQRAKA_CH_CT_LEN],
                                 uint8_t chal[32]);
/* Builds the paper's MAC-failure padding (random in PAPER, PRF of challenge in FIXED). */
int pqraka_ue_macfail_payload(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t chal[32],
                              uint8_t payload[PQRAKA_UL_PT_LEN]);
int pqraka_hn_shield_dl(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, int round,
                        const uint8_t chal[32], const uint8_t payload[PQRAKA_DL_PT_LEN],
                        uint8_t out[PQRAKA_DL_CT_LEN]);

/* PP Phase-3 payloads (C11). UL success = 0x00 || Trunc16(HMAC(Expand(MSK',"CONF-UL"), RES*)),
 * MSK' = root about to be committed (bootstrap) or chain state (ratchet); other variants send
 * 0x00 || RES*. DL confirmation = 0x00 || HMAC(Expand(MSK',"CONF-DL"), K || RAND). */
int pqraka_ue_success_payload(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t rand16[16],
                              const uint8_t res16[16], uint8_t payload[PQRAKA_UL_PT_LEN]);
int pqraka_hn_success_payload(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t rand16[16],
                              const uint8_t xres16[16], uint8_t payload[PQRAKA_UL_PT_LEN]);
int pqraka_hn_conf_payload(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t rand16[16],
                           uint8_t payload[PQRAKA_DL_PT_LEN]);
/* HN, non-PP variants: the UL envelope a successful UE response must equal. PP: refused
   (the envelope carries a fresh UE nonce); use pqraka_hn_ul_token + pqraka_ul_token_verify. */
int pqraka_hn_expected_ul(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, int round,
                          const uint8_t chal[32], const uint8_t xres16[16],
                          uint8_t out[PQRAKA_UL_CT_LEN]);
/* PP v3.2: the per-challenge verification token for a successful response (the AUSF keeps
   it in place of XRES*), and the check of a received envelope against it (PQRAKA_OK = match). */
int pqraka_hn_ul_token(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, int round,
                       const uint8_t chal[32], const uint8_t xres16[16],
                       uint8_t token[PQRAKA_UL_TOKEN_LEN]);
int pqraka_ul_token_verify(const uint8_t token[PQRAKA_UL_TOKEN_LEN], const uint8_t env[PQRAKA_UL_CT_LEN]);
/* v3 FS-binding: K_AUSF' = HMAC(Expand(MSK', "SEAF-FS"), K_AUSF), in place (PP only). */
int pqraka_ue_fs_kausf(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t rand16[16], uint8_t kausf[32]);
int pqraka_hn_fs_kausf(const pqraka_cfg_t *cfg, pqraka_hn_sub_t *s, const uint8_t rand16[16], uint8_t kausf[32]);
int pqraka_ue_check_conf(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, const uint8_t rand16[16],
                         const uint8_t payload[PQRAKA_DL_PT_LEN]);

/* ---------------- SUPI <-> plaintext (TBCD, as in the 5GS mobile identity) ---------------- */
/* "001010000000001" -> 8 bytes, low nibble first, 0xF filler. Returns length or <0. */
int pqraka_imsi_to_tbcd(const char *imsi, uint8_t *out, size_t out_cap);
/* inverse; out must hold 2*len+1 chars */
int pqraka_tbcd_to_imsi(const uint8_t *in, size_t len, char *out);

/* Testbed SUCI protection-scheme IDs (operator-specific range 0xC-0xF of TS 23.003). */
#define PQRAKA_SUCI_SCHEME_BOOT 0xC
#define PQRAKA_SUCI_SCHEME_RATCHET 0xD

/* ---------------- primitives (exported for tests/benchmarks) ---------------- */
int pqraka_hkdf_extract(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len,
                        uint8_t prk[32]);
int pqraka_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
                       uint8_t *okm, size_t okm_len);
void pqraka_secure_zero(void *p, size_t n);

#ifdef __cplusplus
}
#endif
#endif
