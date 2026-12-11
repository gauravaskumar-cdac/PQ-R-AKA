/*
 * guti_reuse_demo.c - library-level reproduction of the GUTI chain-value-reuse
 * finding (Tamarin: unlink_v31 -DUNIFORM -DGUTI -DGUTISH -DGUTIREUSE, falsified).
 *
 * v3.1 runs GUTI-triggered Phase 3 under the CURRENT chain value, i.e. the value
 * the last SUCI-triggered session used. The UL Shield key is Expand(MSK, SHIELD-UL)
 * and the nonce Expand(key, NONCE || round || chal): both deterministic. An
 * adversary that replays the reference session's challenge into the GUTI session
 * makes the UE seal a DIFFERENT payload (sync failure: the USIM sees a stale SQN)
 * under the SAME AES-GCM key and nonce as the reference response.
 * Consequences: C_ref xor C_new = P_ref xor P_new (byte 0 = 0x00 xor 0x01), which a
 * decoy (B) matches only with probability 1/256; and GCM nonce reuse exposes the
 * GHASH key.
 * Against v3.2 (UE nonce in the UL envelope) the same test must show no reuse and ~1/256.
 */
#include <stdio.h>
#include <string.h>
#include <openssl/rand.h>
#include "pqraka.h"

/* ciphertext offset: v3.1 envelopes had none; v3.2 prefixes a 16-byte UE nonce */
#define O PQRAKA_UL_NONCE_LEN

int main(void) {
  pqraka_cfg_t pp = {PQRAKA_VARIANT_PP, PQRAKA_DELTA_MAX_DEFAULT};
  uint8_t pk[PQRAKA_KEM_PK_LEN], sk[PQRAKA_KEM_SK_LEN], KA[32], msg[1200];
  static const uint8_t SUPI_A[8] = {0x00, 0x10, 0x10, 0x00, 0x00, 0x00, 0x00, 0x01};
  pqraka_ue_t ue;
  pqraka_hn_sub_t a, *subs[1] = {&a}, *m;
  size_t len;
  int echo, trials = 1000, hits_A = 0, hits_B = 0, same_nonce = 1;

  RAND_bytes(KA, 32);
  pqraka_hn_keygen(pk, sk);
  pqraka_hn_sub_init(&a, SUPI_A, 8, KA, pp.delta_max);
  pqraka_ue_init(&ue, SUPI_A, 8, KA, pk);

  /* epoch bootstrap, committed (round-0 success) */
  uint8_t chal[32], res[16], pt[PQRAKA_UL_PT_LEN], ul[PQRAKA_UL_CT_LEN];
  pqraka_ue_bootstrap(&pp, &ue, msg, &len);
  if (pqraka_hn_bootstrap(&pp, sk, subs, 1, msg, len, &m)) { puts("bootstrap failed"); return 1; }
  RAND_bytes(chal, 32); RAND_bytes(res, 16);
  pqraka_ue_success_payload(&pp, &ue, chal, res, pt);
  pqraka_ue_shield_ul(&pp, &ue, 0, chal, pt, ul);
  pqraka_hn_confirm_rand(&pp, &a, chal);
  pqraka_ue_confirm_rand(&pp, &ue, chal);

  /* one SUCI-triggered ratchet session (the reference the adversary observes) */
  pqraka_ue_ratchet(&pp, &ue, msg, &len);
  if (pqraka_hn_ratchet(&pp, subs, 1, msg, len, &m, &echo)) { puts("ratchet failed"); return 1; }

  for (int t = 0; t < trials; t++) {
    uint8_t rchal[32], rres[16], p_ref[PQRAKA_UL_PT_LEN], c_ref[PQRAKA_UL_CT_LEN];
    uint8_t p_new[PQRAKA_UL_PT_LEN], c_new[PQRAKA_UL_CT_LEN], decoy[PQRAKA_UL_CT_LEN];
    RAND_bytes(rchal, 32); RAND_bytes(rres, 16);
    /* reference session: success response under the current chain value */
    pqraka_ue_success_payload(&pp, &ue, rchal, rres, p_ref);
    pqraka_ue_shield_ul(&pp, &ue, 0, rchal, p_ref, c_ref);
    /* later GUTI-triggered session under the SAME chain value; the adversary replays
       rchal; the USIM reports a sync failure: payload 0x01 || AUTS (random here) */
    p_new[0] = PQRAKA_OUT_SYNC_FAIL; RAND_bytes(p_new + 1, PQRAKA_UL_PT_LEN - 1);
    pqraka_ue_shield_ul(&pp, &ue, 0, rchal, p_new, c_new);
    /* B (different chain value) answers the unopenable challenge with a decoy */
    RAND_bytes(decoy, sizeof(decoy));
    /* distinguisher: first ciphertext byte xor equals 0x00 xor 0x01 */
    hits_A += (uint8_t)(c_ref[O] ^ c_new[O]) == 0x01;
    hits_B += (uint8_t)(c_ref[O] ^ decoy[O]) == 0x01;
    /* nonce reuse check: xor of ciphertexts equals xor of plaintexts on every byte */
    for (int i = 0; i < PQRAKA_UL_PT_LEN; i++)
      if ((c_ref[O + i] ^ c_new[O + i]) != (p_ref[i] ^ p_new[i])) same_nonce = 0;
  }
  printf("GUTI chain-value reuse, challenge replay, %d trials\n", trials);
  printf("  keystream reuse (C_ref^C_new == P_ref^P_new on all 17 bytes, every trial): %s\n",
         same_nonce ? "YES" : "no");
  printf("  distinguisher byte0 test: A (same chain value) %d/%d, B (decoy) %d/%d\n",
         hits_A, trials, hits_B, trials);
  return 0;
}
