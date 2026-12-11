#!/usr/bin/env python3
"""
Turns a directory of nrUE logs (run with --log_config.global_log_options level,nocolor,time)
into per-run CSV rows plus a per-phase summary.

Columns (ms unless noted):
  access_to_rrc_complete : RA start -> RRCSetupComplete sent (radio access, scheme independent)
  rrc_complete_to_auth   : RRCSetupComplete -> Authentication Request received
                           (= SUCI over the air + AMF + AUSF + UDM/SIDF de-concealment + back)
  auth_to_accept         : Authentication Request -> Registration Accept (AKA + SMC)
  total                  : RA start -> Registration Accept
  rrc_complete_bytes     : size of RRCSetupComplete (carries the Registration Request with the SUCI)
  ue_suci_us             : UE-side SUCI_boot / SUCI_ratchet generation time (us)

Usage: parse_logs.py <logdir> [--summary]
"""
import re, statistics, sys
from pathlib import Path

PAT = {
    "ra": re.compile(r"^(\d+\.\d+) .*Initialization of 4-Step CBRA"),
    "rrc_complete": re.compile(r"^(\d+\.\d+) .*Generating RRCSetupComplete \(bytes(\d+)\)"),
    "dl_nas": re.compile(r"^(\d+\.\d+) .*Received NAS_DOWNLINK_DATA_IND"),
    "accept": re.compile(r"^(\d+\.\d+) .*Received REGISTRATION ACCEPT"),
    "reject": re.compile(r"Registration reject"),
    "pq": re.compile(r"\[PQRAKA\] UE phase=(\w) scheme=(\w) bytes=(\d+) us=([\d.]+)"),
}


def parse(path):
    r = {"run": path.stem, "phase": "null", "accepted": 0}
    for line in path.read_text(errors="replace").splitlines():
        if "ra" not in r and (m := PAT["ra"].match(line)):
            r["ra"] = float(m.group(1))
        elif "rrc_complete" not in r and (m := PAT["rrc_complete"].match(line)):
            r["rrc_complete"], r["rrc_complete_bytes"] = float(m.group(1)), int(m.group(2))
        elif "rrc_complete" in r and "auth" not in r and (m := PAT["dl_nas"].match(line)):
            r["auth"] = float(m.group(1))
        elif "accept_t" not in r and (m := PAT["accept"].match(line)):
            r["accept_t"], r["accepted"] = float(m.group(1)), 1
        elif PAT["reject"].search(line):
            r["accepted"] = -1
        if (m := PAT["pq"].search(line)):
            r["phase"] = "eciesA" if m.group(1) == "A" else f"pq{m.group(1)}"
            r["suci_bytes"], r["ue_suci_us"] = int(m.group(3)), float(m.group(4))

    def d(a, b):
        return round((r[b] - r[a]) * 1e3, 3) if a in r and b in r else ""

    return {
        "run": r["run"], "phase": r["phase"], "accepted": r["accepted"],
        "suci_bytes": r.get("suci_bytes", ""), "rrc_complete_bytes": r.get("rrc_complete_bytes", ""),
        "ue_suci_us": r.get("ue_suci_us", ""),
        "access_to_rrc_complete": d("ra", "rrc_complete"),
        "rrc_complete_to_auth": d("rrc_complete", "auth"),
        "auth_to_accept": d("auth", "accept_t"),
        "total": d("ra", "accept_t"),
    }


def summary(rows):
    out = []
    keys = ["rrc_complete_to_auth", "auth_to_accept", "total", "ue_suci_us"]
    for ph in sorted({r["phase"] for r in rows}):
        sel = [r for r in rows if r["phase"] == ph and r["accepted"] == 1]
        if not sel:
            continue
        line = {"phase": ph, "n": len(sel), "rrc_complete_bytes": sel[0]["rrc_complete_bytes"]}
        for k in keys:
            v = [x[k] for x in sel if x[k] != ""]
            if v:
                line[k + "_median"] = round(statistics.median(v), 3)
                line[k + "_p95"] = round(sorted(v)[max(0, int(0.95 * len(v)) - 1)], 3)
        out.append(line)
    return out


def main():
    d = Path(sys.argv[1])
    rows = [parse(p) for p in sorted(d.glob("run_*.log"))]
    if not rows:
        sys.exit(f"no run_*.log in {d}")
    cols = list(rows[0].keys())
    print(",".join(cols))
    for r in rows:
        print(",".join(str(r[c]) for c in cols))
    if "--summary" in sys.argv:
        for s in summary(rows):
            print("# " + " ".join(f"{k}={v}" for k, v in s.items()), file=sys.stderr)


if __name__ == "__main__":
    main()
