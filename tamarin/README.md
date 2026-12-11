# Tamarin artifact: unlinkability of PQ-R-AKA++ under SUCI-key theft

`models/unlink_pqraka.spthy` checks full-session unlinkability of PQ-R-AKA++ in the
steady state (Phase 2 SUCI, Shield envelope, R3) as observational equivalence
(`tamarin-prover --diff`). World LEFT: the test UE is subscriber A; world RIGHT:
subscriber B. The adversary sees one complete reference session of A, can replay
any of its messages, and can submit any SUCI to the home network.

Adversary flags (any combination):

| flag | meaning |
|---|---|
| `KLEAK` | the adversary knows the long-term keys K_A, K_B |
| `SKLEAK` | the home network's SUCI private key is stolen |
| `HNFALLBACK` | the HN also runs plain 5G-AKA for a null-scheme / legacy SUCI |
| `UEFALLBACK` | the UE also answers a plain 5G-AKA challenge (what R7 forbids; not among the reported cells) |

Run all four reported cells (sequential; about 1-2 h on an 8-core laptop, < 12 GB each):

    PATH=<tamarin>:<maude>:$PATH scripts/run_unlink.sh 12G

Results go to `results/unlink/` (`<cell>.log`, `<cell>.time`, `summary.tsv`).
Tamarin 1.12.0, Maude 3.5.1.

`scripts/lemma_table.py` regenerates the trace-lemma table (`paper/tables/tamarin_v32.tex`)
from the server's `summary.tsv` files.
