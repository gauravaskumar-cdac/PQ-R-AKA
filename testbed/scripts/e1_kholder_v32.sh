#!/usr/bin/env bash
# E1: the K-holder attack, end to end (single host, core in Docker on this PC).
# Captures N2 inside the core container while UEs register, then runs the
# K-holding observer (v3/testbed/e1/e1_attack.py) on the capture.
#   modes (interleaved round by round):
#     ecies   : today's ECIES Profile A SUCI + 5G-AKA            (core SHIELD_ONLY=0)
#     kemsuci : ML-KEM SUCI + plain 5G-AKA on the air (v3 UE answering the
#               UDM's unshielded vectors, PQRAKA_ATTACK_PLAIN=1)
#     pqraka  : PQ-R-AKA++ v3.2 (Phase 1 then Phase 2)
#   v3.2 variant: core image 2.8.0-v32 for every block; UE v32 except the plain-AKA control.
#   ./e1_kholder.sh [N]   N rounds (default 30)
set -u
N=${1:-30}
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
BIN=$ROOT/v3/testbed/bin; E1=$ROOT/v3/testbed/e1
OUT=$ROOT/results/testbed/E1v32_$(date +%Y%m%d_%H%M); mkdir -p "$OUT"
DOCK=$HERE/../open5gs/docker
export CORE=local UE_EXTRA="--log_config.global_log_options level,nocolor,time" ECIES_A_KEY=$HERE/keys/hn_ecies_a_local.pub
K=fec86ba6eb707ed08905757b1bb44b8f; OPC=c42449363bbad02b66d16bc975d77cc1; IMSI=001010000000001
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$OUT/e1.log"; }

core() { # <shield_only> <attack_plain>   (IMAGE from env, default v32)
  "$HERE/stop.sh" all > /dev/null 2>&1
  rm -f "$DOCK/state/pqraka_pp.state"
  (cd "$DOCK" && IMAGE=${IMAGE:-pqraka/open5gs:2.8.0-v32} PQRAKA_SHIELD_ONLY=$1 PQRAKA_ATTACK_PLAIN=$2 VARIANT=pp \
     docker compose up -d --force-recreate open5gs > /dev/null 2>&1)
  until docker exec pq-open5gs pgrep open5gs-bsfd > /dev/null 2>&1; do sleep 1; done; sleep 3
  docker cp "$DOCK/../tools/add_subscriber.sh" pq-mongo:/tmp/add_subscriber.sh > /dev/null 2>&1
  docker exec pq-mongo bash /tmp/add_subscriber.sh > /dev/null 2>&1
  cp "$DOCK/export/hn.pk" "$HERE/keys/hn.pk"
  rm -f "$HERE/logs/gnb.log"
  (setsid "$HERE/run_gnb.sh" 192.168.80.20 192.168.80.1 > /dev/null 2>&1 < /dev/null &)
  for _ in $(seq 1 60); do grep -qE "Received NGSetupResponse" "$HERE/logs/gnb.log" 2>/dev/null && break; sleep 1; done
  sleep 4
}

reg() { # <label> <bin> <mode> <state>
  local L=$OUT/$1.log a
  for a in 1 2 3; do
    (UE_BIN="$2" PQRAKA_STATE="$4" setsid "$HERE/run_ue.sh" "$3" "$L" > /dev/null 2>&1 < /dev/null &)
    for _ in $(seq 1 225); do
      grep -qE "REGISTRATION ACCEPT|Registration reject|Authentication Reject|Security Mode refused|Assertion" "$L" 2>/dev/null && break
      sleep 0.2
    done
    sleep 1.5; "$HERE/stop.sh" ue > /dev/null 2>&1; sleep 2
    grep -q "ue_rrc_setup_complete_tx" "$L" && break
  done
}

block() { # <mode> <shield_only> <attack_plain> <bin> <uemode>
  local m=$1
  log "block $m"
  core "$2" "$3"
  docker exec -d pq-open5gs sh -c "tcpdump -i eth0 -U -w /tmp/n2_$m.pcap sctp > /dev/null 2>&1"
  sleep 2
  rm -f "$HERE/state/e1_$m.state"
  for i in $(seq 1 "$N"); do reg "${m}_$i" "$4" "$5" "$HERE/state/e1_$m.state"; done
  sleep 2; docker exec pq-open5gs pkill tcpdump; sleep 1
  docker cp pq-open5gs:/tmp/n2_$m.pcap "$OUT/n2_$m.pcap" > /dev/null
  for nf in udm amf ausf; do docker exec pq-open5gs cat /var/log/open5gs/$nf.log > "$OUT/$m.$nf.log"; done
  python3 "$E1/e1_attack.py" "$OUT/n2_$m.pcap" $K $OPC $IMSI --db "${DB:-1000000}" > "$OUT/attack_$m.jsonl"
  log "$m: $(python3 - "$OUT/attack_$m.jsonl" <<'PY'
import json,sys
rs=[json.loads(l) for l in open(sys.argv[1])]
n=len(rs); idn=sum(r.get('identified',False) for r in rs)
smc=sum(r.get('smc_mac_ok',False) for r in rs); acc=sum(r.get('accept_mac_ok',False) for r in rs)
gutis=sorted({r['guti'] for r in rs if r.get('guti')})
print(f"challenges={n} identified={idn} smc_mac_verified={smc} accept_mac_verified={acc} distinct_gutis_read={len(gutis)}")
PY
)"
}

# the three modes, one block each (a block needs its own core configuration)
for m in ${MODES:-ecies kemsuci pqraka}; do case $m in
  ecies)   block ecies 0 0 "$BIN/nr-uesoftmodem.v32" eciesa ;;
  kemsuci) block kemsuci 0 1 "$BIN/nr-uesoftmodem.v3" pp ;;
  pqraka)  block pqraka 1 0 "$BIN/nr-uesoftmodem.v32" pp ;;
esac; done
"$HERE/stop.sh" all > /dev/null 2>&1
log "E1 DONE -> $OUT"
