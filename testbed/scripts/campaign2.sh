#!/usr/bin/env bash
# One testbed campaign block: N rounds, schemes interleaved round by round.
#   ./campaign.sh <block_name> <core_variant: fixed|paper|pp> <N> <scheme>...
# scheme = null (a trailing digit, e.g. chain2, keeps a separate log directory)
# scheme = null | ecies | chain | boot | chainmac | chainsync | bootdrop | chaindrop
#   *drop : the UE ignores the Authentication Result (lost DL continuation; epoch-boundary block)
#   chainmac / chainsync: SUCI_ratchet with a forced round-0 MAC / sync failure (R3 timing)
#   null  : standard null-scheme SUCI (baseline)
#   ecies : ECIES Profile A SUCI (today's 5G SUCI), standard 5G-AKA
#   chain : PQ-R-AKA with the core's variant; first run bootstraps, then SUCI_ratchet
#   boot  : same variant, SUCI_boot on every attach (KEMSUCI-style per-attach ML-KEM)
# chain and boot share ONE UE state (one subscriber, one chain), as a real UE would.
# Environment: GNB_UL_NOISE=<dB> (uplink AWGN at the gNB), UE_DL_CONF=<ue conf with
# channelmod> (downlink AWGN at the UE). Output: ../../results/testbed/<block_name>/
set -uo pipefail
BLOCK=${1:?block}; VARIANT=${2:?variant}; N=${3:?N}; shift 3; SCHEMES=("$@")
HERE=$(cd "$(dirname "$0")" && pwd)
ROOT=$(cd "$HERE/../.." && pwd)
OUT=$ROOT/results/testbed/$BLOCK; mkdir -p "$OUT"
DOCK=$HERE/../open5gs/docker
STATE=$OUT/ue_${VARIANT}.state
TO=${TIMEOUT:-40}

echo "block=$BLOCK variant=$VARIANT N=$N schemes=${SCHEMES[*]} ul_noise=${GNB_UL_NOISE:-none} dl_conf=${UE_DL_CONF:-none}" | tee "$OUT/block.txt"

# Core location: CORE=local (Docker on this PC, default) or CORE=remote (rootless core on
# the compute server, ../open5gs/server/core_ctl.sh; gNB here, AMF there over N2/SCTP).
CORE=${CORE:-local}
REMOTE_HOST=${REMOTE_HOST:-server}; REMOTE_DIR=${REMOTE_DIR:-pqaka/core2}
SERVER_IP=${SERVER_IP:-10.252.5.209}; GNB_LAN_IP=${GNB_LAN_IP:-10.252.6.55}
core_reset() {   # fresh SIDF state for $1, NFs restarted, hn.pk copied to the UE side
  if [ "$CORE" = remote ]; then
    ssh "$REMOTE_HOST" "cd $REMOTE_DIR && ./core_ctl.sh restart $1" > /dev/null
    scp -q "$REMOTE_HOST:$REMOTE_DIR/rootfs-core/etc/open5gs/pqraka/hn.pk" "$HERE/keys/hn.pk"
  else
    docker exec pq-open5gs rm -f "/var/lib/open5gs/pqraka_$1.state" 2>/dev/null
    (cd "$DOCK" && VARIANT=$1 docker compose up -d --force-recreate open5gs > /dev/null 2>&1)
    until docker exec pq-open5gs pgrep open5gs-bsfd > /dev/null 2>&1; do sleep 1; done
    sleep 3
    cp "$DOCK/export/hn.pk" "$HERE/keys/hn.pk"
  fi
}
core_log() {     # print /var/log/open5gs/$1.log of the core
  if [ "$CORE" = remote ]; then ssh "$REMOTE_HOST" "cat $REMOTE_DIR/rootfs-core/var/log/open5gs/$1.log"
  else docker exec pq-open5gs cat "/var/log/open5gs/$1.log"; fi
}
gnb_start() {
  if [ "$CORE" = remote ]; then (setsid "$HERE/run_gnb.sh" "$SERVER_IP" "$GNB_LAN_IP" > /dev/null 2>&1 < /dev/null &)
  else (setsid "$HERE/run_gnb.sh" 192.168.80.20 192.168.80.1 > /dev/null 2>&1 < /dev/null &); fi
  for _ in $(seq 1 60); do grep -qE "Received NGSetupResponse" "$HERE/logs/gnb.log" 2>/dev/null && break; sleep 1; done
  sleep 4
}

# 1. clean core for this variant: drop the UDM's PQ state for it, restart the NFs
"$HERE/stop.sh" all
core_reset "$VARIANT"
echo "core=$CORE" >> "$OUT/block.txt"
if [ "$CORE" = remote ]; then python3 "$HERE/clock_probe.py" "$REMOTE_HOST" "$SERVER_IP" > "$OUT/clock_start.json"
else python3 -c "import json,time;print(json.dumps({'offset_s':0.0,'pc_realtime':time.time()}))" > "$OUT/clock_start.json"; fi

# 2. gNB (optionally with uplink noise)
gnb_start
cp "$HERE/logs/gnb.rendered.conf" "$OUT/gnb.conf"

# 3. rounds
EXTRA="--log_config.global_log_options level,nocolor,time"
[ -n "${UE_DL_CONF:-}" ] && EXTRA="--rfsimulator.options chanmod $EXTRA"
for i in $(seq -f "%03g" 1 "$N"); do
  for sch in "${SCHEMES[@]}"; do
    mkdir -p "$OUT/$sch"; L=$OUT/$sch/run_$i.log
    sch_dir=$sch; sch=${sch%%[0-9]}   # chain1, chain2, ...: same scheme, own log directory
    mode=$VARIANT; force=0
    [ "$sch" = null ] && mode=null
    [ "$sch" = ecies ] && mode=eciesa
    ff=${PQRAKA_FORCE_FAIL:-}
    [ "$sch" = chainmac ] && ff=mac
    [ "$sch" = chainsync ] && ff=sync
    drop=0
    [ "$sch" = boot ] && force=1
    [ "$sch" = bootdrop ] && { force=1; drop=1; }
    [ "$sch" = chaindrop ] && drop=1
    ( PQRAKA_DROP_RESULT=$drop PQRAKA_FORCE_FAIL=$ff PQRAKA_STATE=$STATE PQRAKA_FORCE_BOOT=$force UE_CONF=${UE_DL_CONF:-$HERE/ue.pqraka.conf} \
      UE_EXTRA="$EXTRA" setsid "$HERE/run_ue.sh" "$mode" "$L" > /dev/null 2>&1 < /dev/null & )
    for _ in $(seq 1 $((TO*5))); do
      grep -qE "REGISTRATION ACCEPT|Registration reject|Assertion|Exiting execution" "$L" 2>/dev/null && break
      sleep 0.2
    done
    sleep 1; "$HERE/stop.sh" ue
    sch=$sch_dir
    printf "%s %-6s %s\n" "$i" "$sch" "$(grep -q 'REGISTRATION ACCEPT' "$L" && echo ok || echo FAIL)" >> "$OUT/progress.txt"
    sleep "${GAP:-1}"
  done
done

# 4. collect
if [ "$CORE" = remote ]; then python3 "$HERE/clock_probe.py" "$REMOTE_HOST" "$SERVER_IP" > "$OUT/clock_end.json"
else python3 -c "import json,time;print(json.dumps({'offset_s':0.0,'pc_realtime':time.time()}))" > "$OUT/clock_end.json"; fi
for sch in "${SCHEMES[@]}"; do
  python3 "$HERE/parse_logs.py" "$OUT/$sch" --summary > "$OUT/$sch/results.csv" 2> "$OUT/$sch/summary.txt"
done
core_log udm > "$OUT/udm.log" 2>/dev/null
core_log amf > "$OUT/amf.log" 2>/dev/null
core_log ausf > "$OUT/ausf.log" 2>/dev/null
cp "$HERE/logs/gnb.log" "$OUT/gnb.log"
grep -h "\[PQRAKA\] phase" "$OUT/udm.log" > "$OUT/sidf_events.txt" 2>/dev/null
python3 "$HERE/breakdown.py" "$OUT" --summary > "$OUT/breakdown.csv" 2> "$OUT/breakdown_summary.txt"
echo "done $(date)" >> "$OUT/block.txt"
cat "$OUT"/*/summary.txt
