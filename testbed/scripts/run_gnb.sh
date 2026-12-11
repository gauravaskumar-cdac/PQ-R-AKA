#!/usr/bin/env bash
# Starts the OAI gNB (RF simulator server) against a remote AMF.
#   ./run_gnb.sh <AMF_IP> <GNB_IP>
#   local Docker core : ./run_gnb.sh 192.168.80.20 192.168.80.1
#   WSL core (wg tun) : ./run_gnb.sh 10.200.0.2 10.200.0.1
set -euo pipefail
AMF_IP=${1:?AMF_IP}; GNB_IP=${2:?GNB_IP}
OAI=${OAI:-$HOME/openairinterface5g}
HERE=$(cd "$(dirname "$0")" && pwd)
LOGDIR=${LOGDIR:-$HERE/logs}; mkdir -p "$LOGDIR"
CONF=$LOGDIR/gnb.rendered.conf
sed "s/@AMF_IP@/$AMF_IP/; s/@GNB_IP@/$GNB_IP/g" "$HERE/gnb.sa.band78.106prb.rfsim.pqraka.conf" > "$CONF"
# Optional AWGN on the uplink the gNB receives: GNB_UL_NOISE=<noise_power_dB>
if [ -n "${GNB_UL_NOISE:-}" ]; then
  cat >> "$CONF" <<EOF
channelmod = {
  max_chan = 10;
  modellist = "modellist_rfsimu_1";
  modellist_rfsimu_1 = (
    { model_name = "rfsimu_channel_ue0";  type = "AWGN"; ploss_dB = 0; noise_power_dB = ${GNB_UL_NOISE}; forgetfact = 0; offset = 0; ds_tdl = 0; },
    { model_name = "rfsimu_channel_enB0"; type = "AWGN"; ploss_dB = 0; noise_power_dB = -10; forgetfact = 0; offset = 0; ds_tdl = 0; }
  );
};
EOF
  GNB_EXTRA="--rfsimulator.options chanmod ${GNB_EXTRA:-}"
fi
cd "$LOGDIR"   # OAI writes nrMAC_stats.log into the cwd
exec "$OAI/cmake_targets/ran_build/build/nr-softmodem" -O "$CONF" --rfsim --rfsimulator.serveraddr server ${GNB_EXTRA:-} 2>&1 | tee "$LOGDIR/gnb.log"
