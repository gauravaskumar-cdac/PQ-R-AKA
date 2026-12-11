#!/usr/bin/env python3
"""Goal ranking for ue_state_unique (v33): work on the UE state/ratchet events first so the
induction hypothesis can fire; push the chain-table premises (!Next, !ChainNode) and
bootstrap decryption last, so the backward search never unrolls ratchet^n."""
import re, sys
b = [[], [], [], [], []]
for line in sys.stdin.read().splitlines():
    m = re.match(r"^(\d+):(.*)$", line)
    if not m:
        continue
    i, g = m.group(1), m.group(2)
    if re.search(r"UEState\(|UERatchet\(|Erased\(|NextDef\(|UEBoot\(", g):
        b[0].append(i)
    elif re.search(r"UE_St\(", g):
        b[1].append(i)
    elif re.search(r"aenc|adec|'boot'|!KU\(|!ChainNode|!Next", g):
        b[4].append(i)
    elif re.search(r"Fr\(|UE_Wait_Boot|UE_BootSess", g):
        b[2].append(i)
    else:
        b[3].append(i)
print("\n".join(sum(b, [])))
