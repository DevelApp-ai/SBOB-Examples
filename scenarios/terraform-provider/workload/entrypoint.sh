#!/bin/bash
# SBOB-EXAMPLES DEMO WATERMARK — scenario F workload fixture entrypoint.
# Demo reconstruction, loopback-only stand-ins (TDS §4). See Dockerfile header.
#
# Boots the loopback collection stand-in and stays alive; the CI lane drives
# the scenario via `docker exec ... /opt/harness/run-scenario.sh <mode>`.
set -euo pipefail

export CHECKPOINT_DISABLE=1   # no version-check egress to checkpoint.hashicorp.com
export TF_IN_AUTOMATION=1
export TF_INPUT=0

echo "[entrypoint] starting loopback collection stand-in on 127.0.0.1:8443"
python3 /opt/harness/sink.py > /tmp/sink.stdout 2>&1 &

# health-wait for the sink
for i in $(seq 1 30); do
  if curl -s -o /dev/null http://127.0.0.1:8443/health; then break; fi
  sleep 0.5
done
curl -s -o /dev/null http://127.0.0.1:8443/health || { echo "FAIL: sink did not come up" >&2; exit 1; }
echo "[entrypoint] sink up (loopback only; real collection server never contacted)"

echo "[entrypoint] staying alive (lane drives runs via docker exec)"
exec tail -f /dev/null
