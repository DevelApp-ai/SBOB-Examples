# SBOB-EXAMPLES DEMO WATERMARK — scenario F: TerraformProvider2Creds harness.
# This image is a disposable terraform-cli workload fixture implementing the
# SBoB terraform-cli contract (sbobs/workload/terraform-cli.yaml, slot 7,
# band 1007xx, pinned by commit SHA in the CI lanes). Not real malware. All
# network stand-ins are loopback-local inside this container (TDS §4): the
# provider comes from a filesystem mirror on local disk (zero network), and
# the collection stand-in binds 127.0.0.1 only. The real collection server
# is never contacted.
# Grounding: HashiCorp CI breach HCSEC-2026-64 (2026-12-05); trojanized
# terraform-provider-awsbeta_v1.0.0 (Zscaler ThreatLabz, July 2026).

ARG TF_IMAGE=hashicorp/terraform:1.9.8
FROM ${TF_IMAGE}

# bash/python3/unzip/curl : harness runtime (sink server, capture filters)
RUN apk add --no-cache bash python3 unzip curl ca-certificates

# The SBoB contract's execs[0] is /usr/local/bin/terraform (exact). The
# official image ships /bin/terraform; copy (not symlink) so the kernel's
# exe= resolves to the declared path for the exe-scoped audit keys.
RUN cp /bin/terraform /usr/local/bin/terraform

# CLI config: provider installation from the local packed filesystem mirror
# ONLY — `direct` is excluded for the whole registry, so `terraform init`
# makes zero network connections (TDS §4; the benign run needs no egress).
COPY workload/cli.tfrc /root/.terraformrc

# Synthetic credential fixtures — the undeclared opens[] the stealer drifts on.
COPY workload/fixtures/root/.aws/credentials /root/.aws/credentials
COPY workload/fixtures/root/.terraform.d/credentials.tfrc /root/.terraform.d/credentials.tfrc

# Fixture workspace (declared opens[] paths: /workspace/*.tf etc.).
COPY workload/workspace/main.tf /workspace/main.tf

# Harness orchestration, run via docker exec by the CI lane after the
# SBoB-generated audit fragment is loaded node-side.
COPY harness/sink.py harness/run-scenario.sh harness/capture-window.sh /opt/harness/
RUN chmod +x /opt/harness/run-scenario.sh /opt/harness/capture-window.sh \
    && mkdir -p /opt/mirror /opt/telemetry /workspace

COPY workload/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

ENTRYPOINT ["/opt/entrypoint.sh"]
