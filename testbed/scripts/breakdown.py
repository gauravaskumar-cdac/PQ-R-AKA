#!/usr/bin/env python3
"""
Per-registration timeline across the two hosts (HPQC-style step breakdown).

Joins the UE's [PQT] events (this PC, CLOCK_REALTIME) with the core's [PQT] events
(compute server, CLOCK_REALTIME) using the offset measured by clock_probe.py at the
start and end of the block (linear interpolation between the two). A core event
belongs to a run if it falls inside that run's UE window.

Columns (ms unless *_us):
  ue_suci_us     SUCI concealment on the UE (SUCI_boot / SUCI_ratchet; null: 0)
  sidf_us        SUCI de-concealment in the UDM/SIDF (null: 0)
  hn_av_us       PQ-R-AKA++ Phase-3 material in the UDM (shield challenge, expected UL, DL)
  ue_aka_us      AUTN verification + response on the UE (PP: unshield, USIM checks, envelope)
  suci_tx        RRCSetupComplete sent -> AMF has the Registration Request (air + N2)
  suci_to_udm    RRCSetupComplete sent -> UDM starts resolving (air + N2 + AMF + N12 + N13)
  autn_tx        UDM sends the AV -> UE has the Authentication Request (N13 + N12 + N2 + air)
  resp_tx        UE sends the response -> AMF has it (air + N2)
  confirm        AMF has the response -> AMF sends SMC (AUSF/UDM confirmation, Auth Result)
  rounds         challenge rounds (2 = R3 re-challenge)
  reg_total      RRCSetupComplete sent -> Registration Accept received

Usage: breakdown.py <block_dir> [--summary]   (needs <block_dir>/clock_start.json, clock_end.json)
"""
import json, re, statistics, sys
from pathlib import Path

PQT = re.compile(r"\[PQT\] ev=(\w+) t=(\d+\.\d+)")
UE_SUCI = re.compile(r"\[PQRAKA\] UE phase=([12A]) scheme=\w bytes=(\d+) us=([\d.]+)")
UE_P3 = re.compile(r"\[PQRAKA\] UE phase=3 round=(\d) outcome=(\w+) .* us=([\d.]+)")
UE_PLAIN = re.compile(r"\[PQRAKA\] UE aka plain us=([\d.]+)")
SIDF = re.compile(r"\[PQRAKA\] phase=([12A]|dup|echo) scheme=\w bytes=(\d+) us=([\d.]+)")
AV = re.compile(r"\[PQRAKA\] phase=3 av round=(\d) us=([\d.]+)")
STAMP = re.compile(r"^(\d\d)/(\d\d) (\d\d):(\d\d):(\d\d\.\d+)")


def core_events(block, off):
    """[(pc_time, kind, value)] from the core logs; PQRAKA lines are dated by the
    nearest preceding [PQT] in the same file (Open5GS log stamps are ms only)."""
    ev = []
    for nf in ("amf", "udm", "ausf"):
        f = block / f"{nf}.log"
        if not f.exists():
            continue
        last = None
        for line in f.read_text(errors="replace").splitlines():
            if m := PQT.search(line):
                t = float(m.group(2))
                last = t
                ev.append((off(t), m.group(1), None))
            elif last is not None and (m := SIDF.search(line)):
                ev.append((off(last), "sidf", float(m.group(3))))
            elif last is not None and (m := AV.search(line)):
                ev.append((off(last), "av", float(m.group(2))))
    return sorted(ev)


def ue_run(path):
    r = {"run": path.stem, "events": {}, "rounds": 0}
    for line in path.read_text(errors="replace").splitlines():
        if m := PQT.search(line):
            r["events"].setdefault(m.group(1), float(m.group(2)))
            if m.group(1).startswith("ue_auth_req_rx"):
                r["rounds"] += 1
                r["events"]["last_auth_req_rx"] = float(m.group(2))
            if m.group(1) == "ue_auth_resp_tx":
                r["events"]["last_auth_resp_tx"] = float(m.group(2))
        elif m := UE_SUCI.search(line):
            r["phase"] = "eciesA" if m.group(1) == "A" else f"pq{m.group(1)}"
            r["ue_suci_us"] = float(m.group(3))
        elif m := UE_P3.search(line):
            r["ue_aka_us"] = r.get("ue_aka_us", 0) + float(m.group(3))
            r.setdefault("outcomes", []).append(m.group(2))
        elif m := UE_PLAIN.search(line):
            r["ue_aka_us"] = float(m.group(1))
    r.setdefault("phase", "null")
    return r


def main():
    block = Path(sys.argv[1])
    c0 = json.loads((block / "clock_start.json").read_text())
    c1 = json.loads((block / "clock_end.json").read_text())

    def off(t_server):  # server realtime -> PC realtime, offset interpolated in time
        a = (t_server - c0["offset_s"] - c0["pc_realtime"]) / max(1e-9, c1["pc_realtime"] - c0["pc_realtime"])
        a = min(1.0, max(0.0, a))
        return t_server - (c0["offset_s"] + a * (c1["offset_s"] - c0["offset_s"]))

    cev = core_events(block, off)
    rows = []
    for sch in sorted(p for p in block.iterdir() if p.is_dir()):
        for f in sorted(sch.glob("run_*.log")):
            r = ue_run(f)
            e = r["events"]
            if "ue_rrc_setup_complete_tx" not in e or "ue_reg_accept_rx" not in e:
                rows.append({"scheme": sch.name, "run": r["run"], "accepted": 0})
                continue
            lo, hi = e["ue_rrc_setup_complete_tx"] - 0.5, e["ue_reg_accept_rx"] + 0.5
            mine = [x for x in cev if lo <= x[0] <= hi]

            def first(kind):
                return next((t for t, k, _ in mine if k == kind), None)

            def ms(a, b):
                return round((b - a) * 1e3, 3) if a is not None and b is not None else ""

            t_rrc = e["ue_rrc_setup_complete_tx"]
            sidf = [v for _, k, v in mine if k == "sidf"]
            av = [v for _, k, v in mine if k == "av"]
            t_resolve = first("sidf_rx") or first("udm_av_req_rx")
            rows.append({
                "scheme": sch.name, "run": r["run"], "accepted": 1, "phase": r["phase"],
                "rounds": r["rounds"], "outcomes": "/".join(r.get("outcomes", [])),
                "ue_suci_us": r.get("ue_suci_us", 0.0),
                "sidf_us": sidf[0] if sidf and r["phase"] != "null" else 0.0,
                "hn_av_us": round(sum(av), 1) if av else 0.0,
                "ue_aka_us": round(r.get("ue_aka_us", 0.0), 1),
                "suci_tx": ms(t_rrc, first("amf_reg_req_rx")),
                "suci_to_udm": ms(t_rrc, t_resolve),
                "autn_tx": ms(first("udm_av_tx"), e.get("ue_auth_req_rx", e.get("ue_auth_req_rx_shielded"))),
                "resp_tx": ms(e.get("last_auth_resp_tx"), [t for t, k, _ in mine if k == "amf_auth_resp_rx"][-1]
                              if any(k == "amf_auth_resp_rx" for _, k, _ in mine) else None),
                "confirm": ms([t for t, k, _ in mine if k == "amf_auth_resp_rx"][-1]
                              if any(k == "amf_auth_resp_rx" for _, k, _ in mine) else None, first("amf_smc_tx")),
                "reg_total": ms(t_rrc, e["ue_reg_accept_rx"]),
                # offset-free: same-host differences only (valid whatever the clock drift)
                "udm_res": ms(t_resolve, first("udm_av_tx")),
                "amf_res_chal": ms(first("amf_reg_req_rx"), first("amf_auth_req_tx")),
                "amf_res_conf": ms([t for t, k, _ in mine if k == "amf_auth_resp_rx"][-1]
                                   if any(k == "amf_auth_resp_rx" for _, k, _ in mine) else None, first("amf_smc_tx")),
                "ue_chal_leg": ms(t_rrc, e.get("ue_auth_req_rx", e.get("ue_auth_req_rx_shielded"))),
                "ue_conf_leg": ms(e.get("last_auth_resp_tx"), e.get("ue_smc_rx")),
            })
    cols = ["scheme", "run", "accepted", "phase", "rounds", "outcomes", "ue_suci_us", "sidf_us", "hn_av_us",
            "ue_aka_us", "suci_tx", "suci_to_udm", "autn_tx", "resp_tx", "confirm", "reg_total",
            "udm_res", "amf_res_chal", "amf_res_conf", "ue_chal_leg", "ue_conf_leg"]
    print(",".join(cols))
    for r in rows:
        print(",".join(str(r.get(c, "")) for c in cols))
    if "--summary" in sys.argv:
        num = cols[6:]
        for key in sorted({(r["scheme"], r.get("phase", "")) for r in rows if r["accepted"]}):
            sel = [r for r in rows if r["accepted"] and (r["scheme"], r.get("phase")) == key]
            parts = [f"scheme={key[0]} phase={key[1]} n={len(sel)}"]
            for c in num:
                v = [r[c] for r in sel if r.get(c, "") != ""]
                if v:
                    parts.append(f"{c}={statistics.median(v):.3f}")
            print("# " + " ".join(parts), file=sys.stderr)


if __name__ == "__main__":
    main()
