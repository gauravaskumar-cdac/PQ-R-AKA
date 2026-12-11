#!/usr/bin/env bash
# Check the tools and that every model (with every flag combination used) loads
# and passes Tamarin's well-formedness checks. Takes a few minutes.
set -u
HERE=$(cd "$(dirname "$0")" && pwd); cd "$HERE/models"
TIMEOUT=timeout; command -v timeout > /dev/null || TIMEOUT=gtimeout
for t in tamarin-prover maude; do
  command -v $t > /dev/null || { echo "ERROR: $t not on PATH (e.g. export PATH=\$HOME/tools/tamarin:\$HOME/tools/maude:\$PATH)"; exit 1; }
done
command -v $TIMEOUT > /dev/null || { echo "ERROR: GNU timeout missing (macOS: brew install coreutils)"; exit 1; }
echo "tamarin: $(tamarin-prover --version 2> /dev/null | head -1)   (results were produced with 1.12.0)"
echo "maude:   $(maude --version 2> /dev/null)   (results were produced with 3.5.1)"
command -v python3 > /dev/null || echo "WARNING: python3 missing (needed by oracle_auth.py)"
free -g 2> /dev/null | sed -n 2p
chk() { local f=$1; shift
  r=$($TIMEOUT 600 tamarin-prover --derivcheck-timeout=0 "$@" "$f" 2>&1 | grep -E 'wellformedness|rror|unexpected' | head -1)
  printf "%-26s %-28s %s\n" "$f" "$*" "${r:-NO OUTPUT (timeout?)}"; }
chk pqraka_v3.spthy
chk pqraka_v3.spthy -DBWS
chk pqraka_v3.spthy -DDEPTH5
chk pqraka_v3_ext.spthy
chk pqraka_v3_sqn.spthy
chk pqraka_v3_sqn.spthy -DCLEAR
chk unlink_session.spthy --diff -DKLEAK
chk unlink_failure.spthy --diff -DPP
