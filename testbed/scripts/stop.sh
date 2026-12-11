#!/usr/bin/env bash
# Stops the UE and/or gNB by exact process name. Usage: ./stop.sh [ue|gnb|all]
what=${1:-all}
stop() { pkill -INT "^$1" 2>/dev/null; for _ in 1 2 3 4 5 6; do pgrep "^$1" >/dev/null || return 0; sleep 0.5; done; pkill -9 "^$1" 2>/dev/null; true; }
case $what in ue) stop nr-uesoftmode ;; gnb) stop nr-softmodem ;; *) stop nr-uesoftmode; stop nr-softmodem ;; esac
