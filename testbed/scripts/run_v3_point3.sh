#!/usr/bin/env bash
# v3 point 3, after V3_R3_interleaved: epoch-boundary block and fading-channel blocks,
# two-node (gNB/UE here, core on the server). Rebuilds nrUE first (PQRAKA_DROP_RESULT hook).
set -u
HERE=$(cd "$(dirname "$0")" && pwd); ROOT=$(cd "$HERE/../.." && pwd)
export CORE=remote ECIES_A_KEY=$HERE/keys/hn_ecies_a.pub
LOG=$ROOT/results/testbed/v3_point3.log
log() { echo "[$(date +%H:%M:%S)] $*" | tee -a "$LOG"; }
log "rebuild nrUE"
(cd ~/openairinterface5g/cmake_targets/ran_build/build && make -j8 nr-uesoftmodem > "$ROOT/results/testbed/v3_uebuild.log" 2>&1) || { log "build failed"; exit 1; }
for ch in tdla30 tdlc300 tdlc300n4; do
  log "V3_chan_$ch: null ecies chain boot, N=${NCH:-40}"
  UE_DL_CONF=$HERE/chan/ue.$ch.conf "$HERE/campaign2.sh" V3_chan_$ch pp "${NCH:-40}" null ecies chain boot
done
log "V3_epoch: chain1 boot chain2 bootdrop chain3 chaindrop chain4, N=${NE:-50}"
"$HERE/campaign2.sh" V3_epoch pp "${NE:-50}" chain1 boot chain2 bootdrop chain3 chaindrop chain4
log "ALL V3 POINT-3 BLOCKS DONE"
