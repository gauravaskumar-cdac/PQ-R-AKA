# PQ-R-AKA

Companion code and a representative slice of results for **PQ-R-AKA**, a post-quantum,
ratchet-based 5G Authentication and Key Agreement (AKA) design: a ML-KEM bootstrap on first
attach followed by a cheap symmetric ratchet on every subsequent registration, so that only the
first attach pays a KEM exchange.

The code and models use the identifier `pqraka`; that is this design, called PQ-R-AKA in the
paper.

This is a **trimmed artifact**: enough to rebuild the library, re-run the formal models, and
re-derive the headline numbers from a representative sample of the raw logs, without the full
multi-hundred-megabyte sweep of every experimental run. Paths in logs are rewritten to `$HOME`
for privacy.

## Layout

| Directory | Contents |
|---|---|
| `libpqraka/` | C library: key schedule, SUCI build/resolve, Shield envelope, SIDF window; unit tests and micro-benchmarks |
| `tamarin/models/` | Tamarin-Prover source models: `pqraka_v32.spthy` (main model, trace lemmas), `pqraka_v32_ext.spthy` (malicious serving network), `pqraka_v32_c.spthy` / `pqraka_v32_bounded.spthy` (helper/bounded variants), `pqraka_v3*.spthy` (v3 line, incl. the SQN component model `pqraka_v3_sqn.spthy`), `unlink_session.spthy`, `unlink_pending.spthy`, `unlink_failure.spthy`, `unlink_pqraka.spthy` (observational-equivalence unlinkability models) |
| `tamarin/scripts/` | `run_unlink.sh` (the reported unlinkability cells), `lemma_table.py` (regenerates the trace-lemma table from `summary.tsv`), `make_bounded_table.py` |
| `tamarin/results/` | `summary.tsv` per run (lemma name, result, steps, resources) for every proof campaign referenced above — the raw `.log`/`.time` files for each run are omitted here for size but follow the same naming |
| `testbed/patches/` | OpenAirInterface v2.2.0 and Open5GS v2.8.0 patches implementing PQ-R-AKA (protocol versions v3 and v3.2) |
| `testbed/scripts/` | gNB/UE launchers, campaign drivers, log parsers, the K-holder observer (`e1_kholder_v32.sh` / `e1_attack.py`), the forged-bootstrap test (`attack_unauth_bootstrap.sh`), configs and public test keys |
| `testbed/results/` | A representative sample of campaign output: `C_clean_paper` (clean-channel latency baseline), `E_attack_paper` (forged-bootstrap attack test), `E3_20261203_1643` (a deployment test), `E1v32_20261204_1947` (K-holder observer), `v3_fs_check` (forward-secrecy check), plus the top-level `e1.log` and `attack_{pqraka,ecies}.jsonl` summaries |
| `crypto/` | KEM-suite and SUCI micro-benchmarks (i7-10700, Xeon 8592V) |

## Requirements

- **Formal models:** Tamarin Prover 1.12.0, Maude 3.5.1.
- **Library / testbed:** liboqs ≥ 0.14, OpenSSL 3, CMake, a C toolchain; the OpenAirInterface and
  Open5GS build dependencies if you want to apply the patches and run the testbed end to end.

## Reproducing the results

### 1. Build and test the library

```sh
cd libpqraka
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
./build/test/test_pqraka          # unit tests
./build/bench/bench_pqraka        # reproduces crypto/bench_i7-10700_3variants.txt
```

### 2. Re-run the formal models

Each `.spthy` file can be checked directly:

```sh
tamarin-prover --prove tamarin/models/pqraka_v32.spthy
```

For the unlinkability cells (observational equivalence, `--diff`), use the driver, which runs all
four reported adversary-flag combinations and writes `summary.tsv`:

```sh
PATH=<tamarin-bin>:<maude-bin>:$PATH tamarin/scripts/run_unlink.sh 12G
```

Expect roughly 1-2h on an 8-core machine, under 12GB per cell. `tamarin/scripts/lemma_table.py`
regenerates a results table from any `summary.tsv`.

### 3. Apply the testbed patches

```sh
# against your own OpenAirInterface v2.2.0 and Open5GS v2.8.0 checkouts
patch -p1 -d <oai-checkout>     < testbed/patches/oai-v2.2.0-pqraka-v32.patch
patch -p1 -d <open5gs-checkout> < testbed/patches/open5gs-v2.8.0-pqraka-v32.patch
```

Then use `testbed/scripts/run_gnb.sh` / `run_ue.sh` to bring up the RF-simulator radio and
`testbed/scripts/campaign.sh` / `run_all_campaigns.sh` to drive registration campaigns; see
`testbed/scripts/RESULTS.md` for the measurement methodology and how the reported latency numbers
were derived from the raw per-run CSVs (`testbed/scripts/breakdown.py`,
`testbed/scripts/parse_logs.py`).

## Model names used in the models and in the results

| File | What it models |
|---|---|
| `pqraka_v32.spthy` | Main protocol model, trace lemmas (secrecy, authentication) |
| `pqraka_v32_ext.spthy` | Main model extended with a malicious serving network |
| `pqraka_v3_sqn.spthy` | SQN/resynchronisation component model |
| `unlink_session.spthy`, `unlink_pending.spthy`, `unlink_failure.spthy` | Unlinkability under session/pending/failure adversary scenarios |
| `unlink_pqraka.spthy` | Full-session unlinkability under SUCI-key theft (observational equivalence); see `tamarin/README.md` for the adversary flags (`KLEAK`, `SKLEAK`, `HNFALLBACK`, `UEFALLBACK`) |

## License

No license file is included yet; treat this as "all rights reserved, shared for research
transparency" until a license is added.
