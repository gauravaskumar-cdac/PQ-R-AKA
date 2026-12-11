# Testbed results (first campaigns, 7 Oct 2026)

Setup:
- **RAN:** OAI 2.2.0 gNB + nrUE (RF simulator, band n78, 106 PRB, µ = 1) on the Ubuntu PC
  (i7-10700).
- **Core:** Open5GS 2.8.0 + PQ-R-AKA SIDF in Docker on the same PC (stand-in for the
  WSL2 core).
- **Crypto:** liboqs 0.14 ML-KEM-768 and OpenSSL 3.0 (UE side); the same library is in
  the container.

Each run is a fresh nrUE process doing a SUCI-based initial registration. Raw logs and
per-run CSVs are under `logs/<mode>_<tag>/`.

## 1. Registration (Phase A, reduced size)

Times are UE-side timestamps, median (p95), in ms. "RRC→Auth" is RRCSetupComplete sent →
Authentication Request received: SUCI over the air + AMF + AUSF + UDM/SIDF + back.

| Scheme | n | SUCI scheme output | RRCSetupComplete | RRC→Auth | Auth→Accept | RA→Accept |
|---|---|---|---|---|---|---|
| Null scheme (cleartext MSIN) | 20 | 5 B (BCD) | 33 B | 30.1 (44.8) | 78.5 (102.0) | 124.6 (162.7) |
| PQ-R-AKA+ Phase 2 (SUCI_ratchet, fixed) | 19 | 41 B | 69 B | 38.8 (181.4) | 87.1 (155.5) | 155.8 (311.2) |
| PQ-R-AKA+ Phase 1 (SUCI_boot, fixed) | 1 | 1,114 B | 1,143 B | 93.3 | 68.3 | 176.1 |
| ML-KEM on every attach (KEMSUCI-style: `PQRAKA_FORCE_BOOT=1`) | 10 | 1,114 B | 1,143 B | 34.8 (58.7) | 87.5 (144.1) | 141.6 (227.3) |

All 50 registrations were accepted (`logs/null_c1`, `logs/fixed_c1`,
`logs/fixed_kemsuci_c2`).

Reading:
- On the RF simulator, a 1,143-byte RRCSetupComplete costs **no measurable latency**
  relative to the 69-byte one. The ML-KEM-every-attach median is even lower than Phase 2,
  within run-to-run jitter.
- The paper's bandwidth amortisation therefore has to be argued from air-interface
  *resource* usage (PRBs, UL grants, RACH/Msg5 load under contention and BLER), not from
  latency. That needs the BLER experiment (Phase B) and/or real radios.
- n is small and the tails are wide. For a paper, run ≥200 per scheme, alternate the
  schemes, and pin the gNB/UE threads (run with sudo for SYS_NICE).

SIDF de-concealment inside the UDM (`udm.log`, container):
- Phase 2: 25–130 µs.
- Phase 1: 55–450 µs warm, with single-digit ms for the first call after start
  (configuration and key loading).
- UE-side SUCI generation (`us=` in the UE log): 1.7–4 ms per run. That is cold-start
  cost (each run is a new process: OpenSSL 3 provider loading, first ML-KEM call). The
  warm cost is 18 µs (Phase 1) / 7.7 µs (Phase 2), per `pqraka-lib/bench_results_i7-10700.txt`.

## 2. Implementation observations that matter for the paper

1. **The OAI UE could not send a PQ SUCI at all.** RRCSetupComplete was built in a fixed
   100-byte buffer (`rrc_UE.c`), which asserted with the 1,114-byte SUCI_boot. Fixed in
   the patch. Real stacks may size the initial NAS container for classical SUCI too.
2. **Open5GS's AMF hard-rejects unknown protection schemes in three places**
   (`lib/nas/5gs/conv.c`, `src/amf/context.c`, `src/amf/gmm-handler.c` ×2) with cause 95.
   A deployment needs the serving AMF patched as well (supports P10/P11 in
   `EVALUATION.md`).
3. **The UDM resolves the same SUCI twice per registration** (`udm/context.c` and
   `udm-sm.c`). Exactly-once consumption (Prop. 7.13) is incompatible with that unless
   resolution is idempotent. The SIDF therefore caches byte-identical SUCIs (`phase=dup`
   in the log). Without that cache, the paper variant rejects its own bootstrap on the
   second resolution.
4. **The full Registration Request is sent again inside Security Mode Complete**, so a
   SUCI_boot crosses the uplink twice.
5. **Factory reset ⇒ lockout (P3b).** A UE with fresh state (`gen = 0`) is rejected
   forever once the UDM has committed any epoch (`logs/fixed_kemsuci_c1`).

## 3. Attack P2 (unauthenticated bootstrap) over the air

`./attack_unauth_bootstrap.sh <paper|fixed>`: the attacker runs an nrUE with the victim's
IMSI and a wrong K.

| Step | Paper design (`logs/attack_paper_a1`) | Fixed design (`logs/attack_fixed_a2`, attacker sweeps all 16 gen hints) |
|---|---|---|
| victim ×2 | accepted | accepted |
| attacker forged SUCI_boot | 5 of 6 de-concealed **and installed** as the subscriber's epoch (AKA then fails) | 5 of 17 de-concealed, held as *pending*, **0 committed** |
| victim SUCI_ratchet | **rejected** (`MISS`) | accepted (idx 7, 8) |
| victim fallback SUCI_boot | **rejected** (`gen` window exhausted): locked out | not needed |

UDM log for the paper design (each message is resolved twice):

```
phase=1 bytes=1114 supi=imsi-001010000000001 idx=0      <- victim bootstrap
phase=2 bytes=41   supi=imsi-001010000000001 idx=1      <- victim ratchet
phase=1 bytes=1114 result=REJECT                        <- attacker gen 1 (outside window)
phase=1 bytes=1114 supi=imsi-001010000000001 idx=0  x5  <- attacker gens 2..6 installed
phase=2 bytes=41   result=MISS(phase1-required)          <- victim desynchronised
phase=1 bytes=1114 result=REJECT                        <- victim locked out
```
