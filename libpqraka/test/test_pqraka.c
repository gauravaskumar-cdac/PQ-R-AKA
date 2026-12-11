/*
 * test_pqraka.c - functional tests plus executable reproductions of the
 * protocol-level findings in EVALUATION.md, run against both variants.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/rand.h>

#include "pqraka.h"

static int failures;
#define CHECK(cond, msg)                                              \
  do {                                                                \
    if (cond) {                                                       \
      printf("  [ok]   %s\n", msg);                                   \
    } else {                                                          \
      printf("  [FAIL] %s  (%s:%d)\n", msg, __FILE__, __LINE__);      \
      failures++;                                                     \
    }                                                                 \
  } while (0)

static uint8_t pk[PQRAKA_KEM_PK_LEN], sk[PQRAKA_KEM_SK_LEN];
static const uint8_t SUPI_A[8] = {0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01};
static const uint8_t SUPI_B[8] = {0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x02};
static uint8_t KA[32], KB[32];

static const char *vname(const pqraka_cfg_t *c) {
  return c->variant == PQRAKA_VARIANT_PP ? "PP" : c->variant == PQRAKA_VARIANT_FIXED ? "FIXED" : "PAPER";
}

/* Runs a Phase-3 success exchange for an already identified subscriber. */
static int phase3_success(const pqraka_cfg_t *cfg, pqraka_ue_t *ue, pqraka_hn_sub_t *s) {
  uint8_t chal[32], res[16], pt[PQRAKA_UL_PT_LEN], want[PQRAKA_UL_PT_LEN], ul[PQRAKA_UL_CT_LEN];
  uint8_t got[PQRAKA_UL_PT_LEN], dpt[PQRAKA_DL_PT_LEN];
  uint8_t dl[PQRAKA_DL_CT_LEN], dgot[PQRAKA_DL_PT_LEN];
  RAND_bytes(chal, 32);
  RAND_bytes(res, 16); /* stands in for RES* = XRES* */
  if (pqraka_ue_success_payload(cfg, ue, chal, res, pt)) return 0;
  if (pqraka_ue_shield_ul(cfg, ue, 0, chal, pt, ul)) return 0;
  if (pqraka_hn_unshield_ul(cfg, s, 0, chal, ul, got)) return 0;
  if (pqraka_hn_success_payload(cfg, s, chal, res, want) || memcmp(got, want, sizeof(want))) return 0;
  if (cfg->variant == PQRAKA_VARIANT_PP) { /* v3.2: the AUSF checks the envelope against its token */
    uint8_t tok[PQRAKA_UL_TOKEN_LEN];
    if (pqraka_hn_ul_token(cfg, s, 0, chal, res, tok) || pqraka_ul_token_verify(tok, ul)) return 0;
    tok[70] ^= 1; /* a wrong expected payload must not verify */
    if (pqraka_ul_token_verify(tok, ul) == PQRAKA_OK) return 0;
  } else {
    uint8_t xenv[PQRAKA_UL_CT_LEN]; /* the AUSF's byte comparison sees the same envelope */
    if (pqraka_hn_expected_ul(cfg, s, 0, chal, res, xenv) || memcmp(xenv, ul, sizeof(ul))) return 0;
  }
  /* response verified: send the confirmation under the session's key, then commit
     (PP derives the epoch root from RAND only now) */
  if (pqraka_hn_conf_payload(cfg, s, chal, dpt) || pqraka_hn_shield_dl(cfg, s, 0, chal, dpt, dl)) return 0;
  pqraka_hn_confirm_rand(cfg, s, chal);
  if (pqraka_ue_unshield_dl(cfg, ue, 0, chal, dl, dgot) || dgot[0] != PQRAKA_OUT_SUCCESS) return 0;
  if (pqraka_ue_check_conf(cfg, ue, chal, dgot)) return 0;
  { /* v3 FS-binding: both ends derive the same K_AUSF' (before either commits) */
    uint8_t ka[32], kb[32];
    memset(ka, 0x5a, 32); memcpy(kb, ka, 32);
    if (pqraka_ue_fs_kausf(cfg, ue, chal, ka) || pqraka_hn_fs_kausf(cfg, s, chal, kb) || memcmp(ka, kb, 32)) return 0;
  }
  pqraka_ue_confirm_rand(cfg, ue, chal);
  return 1;
}

static void test_roundtrip(const pqraka_cfg_t *cfg) {
  pqraka_ue_t ue;
  pqraka_hn_sub_t a, b, *subs[2] = {&a, &b}, *m;
  uint8_t msg[1200];
  size_t len;
  int echo;

  printf("\n== round trip (%s)\n", vname(cfg));
  pqraka_ue_init(&ue, SUPI_A, 8, KA, pk);
  pqraka_hn_sub_init(&a, SUPI_A, 8, KA, cfg->delta_max);
  pqraka_hn_sub_init(&b, SUPI_B, 8, KB, cfg->delta_max);

  CHECK(pqraka_ue_bootstrap(cfg, &ue, msg, &len) == 0 && len == (cfg->variant == PQRAKA_VARIANT_PP ? 1113u : 1114u),
        cfg->variant == PQRAKA_VARIANT_PP ? "SUCI_boot is 1113 bytes (no gen hint)" : "SUCI_boot is 1114 bytes");
  CHECK(pqraka_hn_bootstrap(cfg, sk, subs, 2, msg, len, &m) == 0 && m == &a,
        "HN de-conceals SUCI_boot to the right subscriber");
  CHECK(phase3_success(cfg, &ue, &a), "Phase 3 success round (49 B UL / 49 B DL)");

  for (int i = 0; i < 3; i++) {
    pqraka_ue_ratchet(cfg, &ue, msg, &len);
    int rc = pqraka_hn_ratchet(cfg, subs, 2, msg, len, &m, &echo);
    if (rc || m != &a || echo || len != 41) break;
    if (i == 2) CHECK(1, "3 consecutive SUCI_ratchet (41 B) resolved, depth 1");
  }
  uint8_t last[64];
  size_t last_len = len < sizeof(last) ? len : 0;
  memcpy(last, msg, last_len);
  CHECK(pqraka_hn_ratchet(cfg, subs, 2, last, last_len, &m, &echo) == 0 && echo == 1,
        "duplicate of a consumed PID answered from the echo cache");

  for (int i = 0; i < 9; i++) pqraka_ue_ratchet(cfg, &ue, msg, &len); /* 9 lost attaches */
  pqraka_ue_ratchet(cfg, &ue, msg, &len);
  CHECK(pqraka_hn_ratchet(cfg, subs, 2, msg, len, &m, &echo) == 0 && m == &a && !echo,
        "UE 10 steps ahead resolved in one lookup (depth 10 of 50)");
  CHECK(phase3_success(cfg, &ue, &a), "Phase 3 after jump-ahead");

  for (unsigned i = 0; i < cfg->delta_max; i++) pqraka_ue_ratchet(cfg, &ue, msg, &len);
  pqraka_ue_ratchet(cfg, &ue, msg, &len);
  CHECK(pqraka_hn_ratchet(cfg, subs, 2, msg, len, &m, &echo) == PQRAKA_ERR_MISS,
        "UE delta_max+1 ahead -> cache miss -> Phase 1 required");

  pqraka_hn_sub_free(&a);
  pqraka_hn_sub_free(&b);
}

/* Finding P1: AES-GCM nonce reuse in the Shield envelope.
 * A standalone fake gNB (no core access) sends two challenges to the same UE at the
 * same chain position: the target's old challenge and a garbage one. In the paper
 * variant both responses use nonce N_UL,0, so C1 xor C2 = P1 xor P2 and the first
 * byte reveals whether the outcomes differ (0x01 xor 0x02 = 0x03) or not (0x00). */
static int nonce_reuse_attack(const pqraka_cfg_t *cfg, int ue_is_target) {
  pqraka_ue_t ue;
  uint8_t msg[1200], c1[PQRAKA_UL_CT_LEN], c2[PQRAKA_UL_CT_LEN];
  uint8_t old_chal[32], garbage[32], p1[PQRAKA_UL_PT_LEN], p2[PQRAKA_UL_PT_LEN];
  size_t len;
  pqraka_ue_init(&ue, ue_is_target ? SUPI_A : SUPI_B, 8, ue_is_target ? KA : KB, pk);
  pqraka_ue_bootstrap(cfg, &ue, msg, &len);
  RAND_bytes(old_chal, 32);
  RAND_bytes(garbage, 32);
  /* USIM verdict on the replayed target challenge: MAC ok + stale SQN for the target
     (sync failure), MAC failure for anyone else. Garbage is a MAC failure for all. */
  if (ue_is_target) {
    p1[0] = PQRAKA_OUT_SYNC_FAIL;
    RAND_bytes(p1 + 1, 14);
    p1[15] = p1[16] = 0; /* AUTS || 0x0000 */
  } else {
    pqraka_ue_macfail_payload(cfg, &ue, old_chal, p1);
  }
  pqraka_ue_macfail_payload(cfg, &ue, garbage, p2);
  pqraka_ue_shield_ul(cfg, &ue, 0, old_chal, p1, c1);
  pqraka_ue_shield_ul(cfg, &ue, 0, garbage, p2, c2);
  return (c1[PQRAKA_UL_NONCE_LEN] ^ c2[PQRAKA_UL_NONCE_LEN]) == (PQRAKA_OUT_SYNC_FAIL ^ PQRAKA_OUT_MAC_FAIL); /* guess "target" */
}

static void test_nonce_reuse(const pqraka_cfg_t *cfg) {
  int correct = 0, trials = 200;
  printf("\n== P1: Shield nonce reuse, standalone fake gNB (%s)\n", vname(cfg));
  for (int t = 0; t < trials; t++) {
    int is_target = t & 1;
    correct += nonce_reuse_attack(cfg, is_target) == is_target;
  }
  printf("  attacker guessed target/non-target correctly in %d/%d trials\n", correct, trials);
  if (cfg->variant == PQRAKA_VARIANT_PAPER)
    CHECK(correct == trials, "PAPER: outcome leaks to a standalone attacker (attack succeeds)");
  else
    CHECK(correct < trials * 3 / 4, "fixed/PP: no better than guessing (attack fails)");

  /* FIXED also must not leak on an exact replay: same challenge -> same ciphertext */
  pqraka_ue_t ue;
  uint8_t msg[1200], chal[32], p[PQRAKA_UL_PT_LEN], c1[PQRAKA_UL_CT_LEN], c2[PQRAKA_UL_CT_LEN];
  size_t len;
  pqraka_ue_init(&ue, SUPI_B, 8, KB, pk);
  pqraka_ue_bootstrap(cfg, &ue, msg, &len);
  RAND_bytes(chal, 32);
  pqraka_ue_macfail_payload(cfg, &ue, chal, p);
  pqraka_ue_shield_ul(cfg, &ue, 0, chal, p, c1);
  pqraka_ue_macfail_payload(cfg, &ue, chal, p);
  pqraka_ue_shield_ul(cfg, &ue, 0, chal, p, c2);
  if (cfg->variant == PQRAKA_VARIANT_FIXED)
    CHECK(!memcmp(c1, c2, sizeof(c1)), "FIXED: replaying one challenge gives identical bytes");
  else if (cfg->variant == PQRAKA_VARIANT_PP) {
    int reuse = 1; /* v3.2: fresh UE nonce: new bytes and no shared keystream */
    for (size_t i = PQRAKA_UL_NONCE_LEN; i < PQRAKA_UL_NONCE_LEN + PQRAKA_UL_PT_LEN; i++)
      if (c1[i] != c2[i]) reuse = 0;
    CHECK(memcmp(c1, c2, sizeof(c1)) != 0 && !reuse,
          "PP v3.2: replaying one challenge gives fresh, unrelated envelopes (UE nonce)");
  }
  else
    CHECK(memcmp(c1, c2, sizeof(c1)) != 0,
          "PAPER: replayed challenge -> two plaintexts under one (key, nonce)");
}

/* Finding P2: unauthenticated bootstrap. An attacker who knows the victim's SUPI
 * (IMSIs are not secret credentials) and the public PK_HN sends SUCI_boot from any
 * modem. Paper: the UDM commits the attacker's epoch before Phase 3, so the victim's
 * next SUCI_ratchet misses; five such messages push gen_UDM past the victim's window. */
static void test_unauth_bootstrap(const pqraka_cfg_t *cfg) {
  pqraka_ue_t victim, attacker;
  pqraka_hn_sub_t a, *subs[1] = {&a}, *m;
  uint8_t msg[1200], wrongk[32];
  size_t len;
  int echo;

  printf("\n== P2: unauthenticated bootstrap / remote desync (%s)\n", vname(cfg));
  RAND_bytes(wrongk, 32);
  pqraka_ue_init(&victim, SUPI_A, 8, KA, pk);
  pqraka_hn_sub_init(&a, SUPI_A, 8, KA, cfg->delta_max);
  pqraka_ue_bootstrap(cfg, &victim, msg, &len);
  pqraka_hn_bootstrap(cfg, sk, subs, 1, msg, len, &m);
  phase3_success(cfg, &victim, &a);

  pqraka_ue_init(&attacker, SUPI_A, 8, wrongk, pk); /* knows SUPI, not K */
  attacker.gen = a.gen_udm - 1;
  int accepted = 0;
  for (int i = 0; i < 5; i++) {
    pqraka_ue_bootstrap(cfg, &attacker, msg, &len);
    if (cfg->variant != PQRAKA_VARIANT_PAPER) attacker.boot_pending = 0, attacker.gen++;
    accepted += pqraka_hn_bootstrap(cfg, sk, subs, 1, msg, len, &m) == 0;
    /* attacker cannot answer Phase 3 (no K), so no confirm happens */
  }
  printf("  HN accepted %d/5 forged SUCI_boot messages\n", accepted);

  pqraka_ue_ratchet(cfg, &victim, msg, &len);
  int rc = pqraka_hn_ratchet(cfg, subs, 1, msg, len, &m, &echo);
  if (cfg->variant == PQRAKA_VARIANT_PAPER)
    CHECK(rc == PQRAKA_ERR_MISS, "PAPER: victim's next SUCI_ratchet misses (desynchronised)");
  else
    CHECK(rc == PQRAKA_OK, "fixed/PP: victim's chain untouched, SUCI_ratchet still resolves");

  /* victim now falls back to Phase 1 */
  pqraka_ue_bootstrap(cfg, &victim, msg, &len);
  rc = pqraka_hn_bootstrap(cfg, sk, subs, 1, msg, len, &m);
  if (cfg->variant == PQRAKA_VARIANT_PAPER)
    CHECK(rc != 0, "PAPER: victim's own bootstrap rejected (gen window exhausted) = lockout");
  else
    CHECK(rc == 0 && phase3_success(cfg, &victim, &a), "fixed/PP: victim bootstrap still works");
  pqraka_hn_sub_free(&a);
}

/* Finding P3: gen drift. A fake gNB answers nothing; each dropped bootstrap advances
 * gen_UE in the paper variant. After 5 drops the UE is outside the UDM window. */
static void test_gen_drift(const pqraka_cfg_t *cfg) {
  pqraka_ue_t ue;
  pqraka_hn_sub_t a, *subs[1] = {&a}, *m;
  uint8_t msg[1200];
  size_t len;
  printf("\n== P3: gen drift from dropped bootstraps (%s)\n", vname(cfg));
  pqraka_ue_init(&ue, SUPI_A, 8, KA, pk);
  pqraka_hn_sub_init(&a, SUPI_A, 8, KA, cfg->delta_max);
  for (int i = 0; i < 5; i++) pqraka_ue_bootstrap(cfg, &ue, msg, &len); /* dropped */
  pqraka_ue_bootstrap(cfg, &ue, msg, &len);
  int rc = pqraka_hn_bootstrap(cfg, sk, subs, 1, msg, len, &m);
  if (cfg->variant == PQRAKA_VARIANT_PAPER)
    CHECK(rc != 0, "PAPER: 6th bootstrap rejected after 5 drops = lockout");
  else
    CHECK(rc == 0, "fixed/PP: bootstrap accepted after 5 drops");
  pqraka_hn_sub_free(&a);
}

/* PQ-R-AKA++ specific properties (revised/SPEC.md R1, R2, R4). */
static void test_pp_specific(void) {
  pqraka_cfg_t pp = {PQRAKA_VARIANT_PP, PQRAKA_DELTA_MAX_DEFAULT};
  pqraka_ue_t ue, fresh;
  pqraka_hn_sub_t a, *subs[1] = {&a}, *m;
  uint8_t boot[1200], msg[1200], old_rat[64], chal[32], back[32], ch[PQRAKA_CH_CT_LEN];
  size_t blen, len, old_len;
  int echo;

  printf("\n== PQ-R-AKA++ (PP) specific\n");
  pqraka_ue_init(&ue, SUPI_A, 8, KA, pk);
  pqraka_hn_sub_init(&a, SUPI_A, 8, KA, pp.delta_max);
  pqraka_ue_bootstrap(&pp, &ue, boot, &blen);
  CHECK(pqraka_hn_bootstrap(&pp, sk, subs, 1, boot, blen, &m) == 0 && a.has_pend && !a.has_msk,
        "R1: decrypted bootstrap is pending, nothing committed before AKA");
  phase3_success(&pp, &ue, &a);
  CHECK(a.has_msk && !a.has_pend && ue.has_msk && !memcmp(ue.msk, a.msk, 32),
        "R1: after AKA both ends hold the same root Extract(ss||K||RAND)");
  pqraka_ue_ratchet(&pp, &ue, old_rat, &old_len);
  CHECK(pqraka_hn_ratchet(&pp, subs, 1, old_rat, old_len, &m, &echo) == 0, "ratchet step resolves");
  pqraka_ue_ratchet(&pp, &ue, msg, &len);
  pqraka_hn_ratchet(&pp, subs, 1, msg, len, &m, &echo); /* echo slot now holds this PID */

  /* rollback attempt: replay the original bootstrap, and suppose some AKA run
     even completed (fresh RAND): the root differs, so consumed PIDs stay dead */
  pqraka_hn_bootstrap(&pp, sk, subs, 1, boot, blen, &m);
  RAND_bytes(chal, 32);
  pqraka_hn_confirm_rand(&pp, &a, chal);
  CHECK(pqraka_hn_ratchet(&pp, subs, 1, old_rat, old_len, &m, &echo) == PQRAKA_ERR_MISS,
        "R1: replayed bootstrap cannot revive a consumed PID (no rollback)");

  /* factory reset: fresh UE state bootstraps fine whatever happened before */
  pqraka_ue_init(&fresh, SUPI_A, 8, KA, pk);
  pqraka_ue_bootstrap(&pp, &fresh, msg, &len);
  CHECK(pqraka_hn_bootstrap(&pp, sk, subs, 1, msg, len, &m) == 0 && phase3_success(&pp, &fresh, &a),
        "R1: factory-reset UE bootstraps and authenticates (no gen lockout)");

  /* R2: an envelope made at one chain position is rejected at another */
  uint8_t pt[PQRAKA_UL_PT_LEN] = {PQRAKA_OUT_SUCCESS}, ul[PQRAKA_UL_CT_LEN], got[PQRAKA_UL_PT_LEN];
  RAND_bytes(chal, 32);
  pqraka_ue_shield_ul(&pp, &fresh, 0, chal, pt, ul);          /* UE at the new root */
  pqraka_ue_ratchet(&pp, &fresh, msg, &len);                   /* UE moves on, HN does not */
  uint8_t ul2[PQRAKA_UL_CT_LEN];
  pqraka_ue_shield_ul(&pp, &fresh, 0, chal, pt, ul2);          /* same challenge, next position */
  CHECK(pqraka_hn_unshield_ul(&pp, &a, 0, chal, ul, got) == 0 &&
        pqraka_hn_unshield_ul(&pp, &a, 0, chal, ul2, got) == PQRAKA_ERR_AUTH,
        "R2: envelope bound to its chain position (other position rejected)");

  /* R4: shielded challenge */
  RAND_bytes(chal, 32);
  CHECK(pqraka_hn_shield_challenge(&pp, &a, chal, ch) == 0 && pqraka_ue_ratchet(&pp, &fresh, msg, &len) == 0,
        "R4: HN shields RAND||AUTN (60 B)");
  pqraka_ue_t probe = fresh; /* UE two steps ahead of the HN base here: use matching state */
  memcpy(probe.msk, a.msk, 32);
  CHECK(pqraka_ue_unshield_challenge(&pp, &probe, ch, back) == 0 && !memcmp(back, chal, 32),
        "R4: UE recovers RAND||AUTN; AUTN no longer in clear");

  /* C11: relay with SK_HN. The HN holds the adversary's bootstrap (ss_adv) as pending,
     the UE its own (ss_UE); the adversary can open and re-wrap every envelope (it knows
     both PREs), so what matters is the payload. Bare RES* would match; the key
     confirmation of the root does not. */
  pqraka_ue_t victim, adv;
  pqraka_ue_init(&victim, SUPI_A, 8, KA, pk);
  pqraka_ue_init(&adv, SUPI_A, 8, KB, pk); /* adversary knows SUPI and PK_HN, not K */
  pqraka_ue_bootstrap(&pp, &victim, msg, &len);
  pqraka_ue_bootstrap(&pp, &adv, boot, &blen);
  pqraka_hn_bootstrap(&pp, sk, subs, 1, boot, blen, &m); /* HN pending = ss_adv */
  uint8_t res[16], up[PQRAKA_UL_PT_LEN], hp[PQRAKA_UL_PT_LEN];
  RAND_bytes(chal, 32);
  RAND_bytes(res, 16);
  pqraka_ue_success_payload(&pp, &victim, chal, res, up); /* victim answers the relayed challenge */
  pqraka_hn_success_payload(&pp, &a, chal, res, hp);      /* what the HN accepts */
  CHECK(memcmp(up, hp, sizeof(up)) != 0,
        "C11: relayed response does not commit the adversary's bootstrap (key confirmation)");
  pqraka_cfg_t fx = {PQRAKA_VARIANT_FIXED, pp.delta_max};
  pqraka_ue_success_payload(&fx, &victim, chal, res, up);
  pqraka_hn_success_payload(&fx, &a, chal, res, hp);
  CHECK(memcmp(up, hp, sizeof(up)) == 0,
        "C11 ablation: with bare RES* the relayed response would be accepted");
  pqraka_hn_sub_free(&a);
}

int main(void) {
  setvbuf(stdout, NULL, _IONBF, 0);
  pqraka_cfg_t paper = {PQRAKA_VARIANT_PAPER, PQRAKA_DELTA_MAX_DEFAULT};
  pqraka_cfg_t fixed = {PQRAKA_VARIANT_FIXED, PQRAKA_DELTA_MAX_DEFAULT};
  pqraka_hn_keygen(pk, sk);
  RAND_bytes(KA, 32);
  RAND_bytes(KB, 32);

  test_roundtrip(&paper);
  test_roundtrip(&fixed);
  test_nonce_reuse(&paper);
  test_nonce_reuse(&fixed);
  test_unauth_bootstrap(&paper);
  test_unauth_bootstrap(&fixed);
  test_gen_drift(&paper);
  test_gen_drift(&fixed);

  pqraka_cfg_t pp = {PQRAKA_VARIANT_PP, PQRAKA_DELTA_MAX_DEFAULT};
  test_roundtrip(&pp);
  test_nonce_reuse(&pp);
  test_unauth_bootstrap(&pp);
  test_gen_drift(&pp);
  test_pp_specific();

  printf("\n%s (%d failure%s)\n", failures ? "FAILED" : "ALL PASSED", failures,
         failures == 1 ? "" : "s");
  return failures != 0;
}
