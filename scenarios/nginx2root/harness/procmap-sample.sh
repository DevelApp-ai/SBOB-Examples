#!/bin/bash
# SBOB-EXAMPLES DEMO WATERMARK — scenario D harness (M11, issue #25): sample
# the WORKLOAD CONTAINER's processes from the node, for container attribution.
#
# The node-side observer cannot attribute a short-lived audit record to the
# container after the fact (its /proc entry is gone by capture time), so the
# lane samples the container's LIVE process set while the capture windows run.
# This script runs ON THE CI NODE (sudo), writing one line per observed
# container process per tick:
#   <epoch.seconds> pid=<host pid> comm=<comm> cgroup=<cgroup path>
#
# Membership test: the container's PID NAMESPACE inode. Docker on cgroup-v2
# runners uses a private cgroup namespace, and /proc/<pid>/cgroup of such
# processes renders the container-relative path ("0::/"), which cannot be
# matched against the host-side docker-<id>.scope path — the pid-namespace
# inode is the stable, kernel-level container boundary (the same membership a
# pid-namespace-aware observer would use), and it is read from the host's
# /proc regardless of cgroupns mode. The cgroup path is still recorded as
# evidence (whatever it renders as).
#
# Long-lived container processes (nginx master/workers, the harness bash) are
# captured every tick; SHORT-LIVED drift-leg processes may fall between ticks —
# those are attributed transitively by check_attribution.py's pid-chain walk
# through the window's own exec records (an honest residual, documented in
# docs/nginx2root/container-attribution.md).
#
# Best-effort by design: sampling failures are skipped, never fatal (the
# attribution checker is the loud gate). NOT -e.
#
# Usage: procmap-sample.sh <container-init-pid> <outfile> <seconds> [interval]
#   <container-init-pid>  host pid of the container's init (docker inspect
#                         -f '{{.State.Pid}}') — defines the pid-ns inode
#   <outfile>              appended-to file (the lane appends across windows)
set -uo pipefail

INIT_PID="$1"; OUT="$2"; SECS="$3"; IV="${4:-0.25}"

NS_LINK="$(readlink "/proc/$INIT_PID/ns/pid" 2>/dev/null)" || NS_LINK=""
if [ -z "$NS_LINK" ]; then
  echo "FAIL: cannot read /proc/$INIT_PID/ns/pid (container init not running?)" >&2
  exit 1
fi
echo "[procmap] container pid-namespace: $NS_LINK (init pid $INIT_PID)"

deadline=$(( $(date +%s) + SECS ))
touch "$OUT"
while [ "$(date +%s)" -lt "$deadline" ]; do
  now="$(date +%s.%N)"
  for p in /proc/[0-9]*; do
    [ -r "$p/ns/pid" ] || continue
    link="$(readlink "$p/ns/pid" 2>/dev/null)" || continue
    [ "$link" = "$NS_LINK" ] || continue
    pid="${p#/proc/}"
    comm="$(cat "$p/comm" 2>/dev/null)" || comm='?'
    cg="$(cat "$p/cgroup" 2>/dev/null)" || cg='?'
    printf '%s pid=%s comm=%s cgroup=%s\n' "$now" "$pid" "$comm" "$cg" >> "$OUT"
  done
  sleep "$IV" || true
done
echo "[procmap] sampling window closed ($SECS s) -> $OUT"
