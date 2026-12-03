#!/bin/bash
# SBOB-EXAMPLES DEMO WATERMARK — scenario D harness: M11 pid-namespace-aware
# observer poller (issue #25). Runs ON THE CI NODE (host), not inside the
# workload container.
#
# While the harness behaviors execute inside the container, this poller
# records "GLOBAL LOCAL" pid pairs for every process in the workload
# container's cgroup: from the init pid namespace, /proc/<pid>/status shows
# "NSpid: <global> ... <local>" for a containerized process, so the pair is
# read straight off NSpid. check_capture.py then attributes node-side audit
# records (whose pid= field is the GLOBAL pid) back to the container: a
# worker record is container-attributed iff its pid appears in this map, and
# a behavior leg is manifest-attributed iff the mapped LOCAL pid is one the
# harness recorded for that behavior (pids.txt, written by run-behaviors.sh).
#
# The behavior processes are deliberately kept observable: run-behaviors.sh
# gives each behavior process a 0.4s tail, and the poller scans at 0.2s
# intervals, so every behavior is caught at least once even though its
# visible syscall is long finished (the audit record carries the pid; the
# poller only needs the pid-to-namespace mapping, not the syscall itself).
#
# Usage: nspid-poll.sh <container-id> <out-file> <seconds>
#   <container-id>  full docker container id (docker inspect -f '{{.Id}}')
#   <out-file>      receives sorted unique "GLOBAL LOCAL" pairs
#   <seconds>       poll duration; the lane starts the poller before the
#                   workload run and either lets it self-terminate or kills
#                   it (TERM/INT/EXIT all flush the sorted output)
set -uo pipefail

CID="$1"; OUT="$2"; DUR="${3:-30}"
TMP="$(mktemp)"
flush() { sort -u "$TMP" > "$OUT" 2>/dev/null || true; rm -f "$TMP"; }
trap flush EXIT TERM INT

end=$(( $(date +%s) + DUR ))
while [ "$(date +%s)" -lt "$end" ]; do
  for d in /proc/[0-9]*; do
    { cg=$(<"$d/cgroup"); } 2>/dev/null || continue
    case "$cg" in
      *"$CID"*) ;;
      *) continue ;;
    esac
    awk '/^NSpid:/ { print $2, $NF; exit }' "$d/status" 2>/dev/null >> "$TMP" || true
  done
  sleep 0.2
done
