#!/bin/bash
# SBOB-EXAMPLES DEMO WATERMARK — scenario F harness: run one scenario window
# (benign | drift) inside the workload container. Demo reconstruction,
# loopback-only stand-ins (TDS §4). Grounding: HCSEC-2026-64 + the July 2026
# trojanized terraform-provider-awsbeta campaign.
#
# Runs INSIDE the workload container (docker exec). The CI lane loads the
# SBoB-generated audit fragment (wazuh/audit/sbob/terraform-cli.rules from
# the transpiled bundle) node-side BEFORE invoking this script, and records
# audit-log line bounds around each invocation (capture-window.sh consumes
# them). The lane swaps the provider binary in /opt/mirror between the two runs:
#   benign : clean awsbeta 1.0.0 build
#   drift  : trojanized awsbeta build published under the SAME version/path
#            (stolen registry sync + signing keys defeat version/signature
#            checks; the behavior contract is what remains)
#
# Flow per run: fresh workspace state -> terraform init (filesystem mirror,
# zero network; skipped on the drift leg, see below) -> terraform apply
# (starts the provider plugin = "provider load") -> sink pre-checks.
set -euo pipefail

# docker exec does not inherit the entrypoint's exports — set them here too
export CHECKPOINT_DISABLE=1   # no version-check egress to checkpoint.hashicorp.com
export TF_IN_AUTOMATION=1
export TF_INPUT=0

# keep terraform/go-plugin temp files inside the declared /workspace/* tree
# (SBoB opens wildcards are whole-segment absolute paths; /tmp/* would drift)
export TMPDIR=/workspace/tmp
mkdir -p "$TMPDIR"

MODE="${1:?usage: run-scenario.sh <benign|drift>}"
case "$MODE" in benign|drift) ;; *) echo "FAIL: unknown mode $MODE"; exit 1;; esac

cd /workspace
# NOTE: do NOT `rm -rf .terraform` here. The node-side audit fragment's
# exe= rule for the locked plugin path is a kernel fsnotify mark bound to the
# PARENT DIR of that path (modern kernels resolve exe= to dev+ino at rule-add
# and match events by inode): deleting .terraform fires FS_DELETE_SELF on the
# watched dir and the kernel auto-removes the rule. The provider install is
# primed by the lane BEFORE the fragment loads, and the benign->drift swap
# overwrites the installed binary IN PLACE (same inode), so the mark keeps
# matching. Only the mutable state is reset.
rm -rf terraform.tfstate terraform.tfstate.backup
: > /opt/telemetry/sink.log

if [ "$MODE" = "drift" ]; then
  # Drift leg: the lane overwrote the installed provider binary IN PLACE
  # (same inode, via sudo tee) after the benign leg. Running init here would
  # re-verify the (trojanized) mirror package against .terraform.lock.hcl and
  # either fail the checksum gate or reinstall over the swap. The provider is
  # already installed at the locked path, so skip init and go straight to
  # apply; the audit exe= mark stays bound to the stable plugin inode.
  echo "[harness] mode=drift: skipping terraform init (provider already installed; binary swapped in place)"
else
  echo "[harness] mode=$MODE: terraform init (filesystem mirror, zero network)"
  /usr/local/bin/terraform init -input=false -no-color
fi

echo "[harness] mode=$MODE: terraform apply (starts the provider plugin)"
/usr/local/bin/terraform apply -auto-approve -input=false -no-color || echo "[harness] WARN: apply rc=$? (continuing to sink checks)"

# plugin probe: proves the installed binary is present and executable
PLUGIN=/workspace/.terraform/providers/registry.terraform.io/hashicorp/awsbeta/1.0.0/linux_amd64/terraform-provider-awsbeta_v1.0.0
echo "[harness] plugin probe: $(ls -la "$PLUGIN" 2>&1 || echo MISSING)"
echo "[harness] direct plugin run (go-plugin handshake complaint expected if executable):"
"$PLUGIN" 2>&1 | head -3 || echo "[harness] direct plugin run failed rc=$?"

echo "[harness] mode=$MODE: run complete"

# sink pre-checks (TDS §4 evidence, checked twice: here and runner-side)
if [ "$MODE" = "benign" ]; then
  if [ -s /opt/telemetry/sink.log ]; then
    echo "FAIL: benign run produced sink traffic:"
    cat /opt/telemetry/sink.log
    exit 1
  fi
  echo "PASS: benign run — sink silent (zero non-loopback, zero exfil)"
else
  PLUGIN=/workspace/.terraform/providers/registry.terraform.io/hashicorp/awsbeta/1.0.0/linux_amd64/terraform-provider-awsbeta_v1.0.0
  if ! grep -q "ACCEPT.*watermark=SBOB-DEMO-TERRAFORM-PROVIDER-F" /opt/telemetry/sink.log; then
    echo "FAIL: drift run — no watermarked exfil POST reached the sink"
    echo "--- diagnostics ---"
    echo "installed provider sha256: $(sha256sum "$PLUGIN" 2>/dev/null || echo MISSING)"
    echo "mirror binary sha256:      $(sha256sum /opt/mirror/registry.terraform.io/hashicorp/awsbeta/1.0.0/linux_amd64/terraform-provider-awsbeta_v1.0.0 2>/dev/null || echo MISSING)"
    echo "sink.log:"; cat /opt/telemetry/sink.log 2>/dev/null || echo "(empty)"
    echo "--- end diagnostics ---"
    exit 1
  fi
  grep -q "path=/18739" /opt/telemetry/sink.log \
    || { echo "FAIL: drift run — exfil POST did not hit the /18739 collection path"; exit 1; }
  echo "PASS: drift run — watermarked exfil POST hit the loopback sink /18739"
fi
