# Scenario F: TerraformProvider2Creds (M14, issue #39)

Trojanized/poisoned Terraform provider replay, grounded in the 2026-12-05
HashiCorp CI breach (HCSEC-2026-64) and the July 2026 trojanized
`terraform-provider-awsbeta` campaign (Zscaler ThreatLabz).

SBOB-EXAMPLES DEMO WATERMARK — demo reconstruction, loopback-only stand-ins
(TDS §4). Not real malware; the real collection server is never contacted.

## Layout

| path | role |
|---|---|
| `workload/` | the terraform-cli fixture implementing `sbobs/workload/terraform-cli.yaml` (slot 7, band 1007xx): Dockerfile, entrypoint, CLI config, workspace, synthetic credential fixtures, CONTRACT.md |
| `provider-src/` | Go source for the fixture provider `hashicorp/awsbeta` v1.0.0: `benign/` (clean control) and `trojanized/` (awsbeta-shaped stealer: runs on plugin load, reads synthetic credential fixtures + env sweep, POSTs zlib+base64 JSON to the loopback sink). Built and zipped by the CI lanes |
| `harness/` | in-container orchestration: `sink.py` (loopback collection stand-in 127.0.0.1:8443, watermark-checked), `run-scenario.sh` (benign / drift run: init + apply), `capture-window.sh` (audit-log window extraction + TDS §4 safety assertions) |
| `telemetry/` | capture contract (windows, expected keys, safety assertions) |
| `.github/workflows/terraform-detection.yml` | layer-2 lane: transpile the terraform-cli bundle from the SHA-pinned SBoB repo, replay the live-captured auditd windows |
| `.github/workflows/terraform-enforce.yml` | layer-3 lane: profile-limited egress fails the exfil POST closed, benign unaffected |

The harness mirrors the real incident shape: with the registry sync token
stolen, the poisoned build is published under the SAME version (1.0.0), so
version pins and signature checks are defeated — the lane swaps the mirror
payload between the benign and drift runs at the identical provider path.

## Safety boundary (TDS §4 applies in full)

- The collection stand-in binds `127.0.0.1:8443` only and requires the
  watermark header `X-SBoB-Demo`; the real collection server
  (`32.197.127[.]15:8443/18739`) is never contacted.
- Provider installation is a `filesystem_mirror` on local disk with `direct`
  excluded for the registry: `terraform init` makes ZERO network connections,
  so the benign run never leaves the container and needs no declared egress.
- All credentials are synthetic fixtures under `/root/` in the disposable
  image. Zero non-loopback sockets is asserted on every captured window.
- Everything runs in disposable CI containers on a recycled runner (TDS §7).

## How to run

```sh
# build the two provider zips into the packed mirror layout (CI does this):
#   /opt/mirror/registry.terraform.io/hashicorp/awsbeta/1.0.0/linux_amd64/
#     terraform-provider-awsbeta_1.0.0_linux_amd64.zip
docker build -f scenarios/terraform-provider/workload/Dockerfile -t sbob-tf:local scenarios/terraform-provider
docker run -d --name sbob-tf sbob-tf:local
docker exec sbob-tf bash /opt/harness/run-scenario.sh benign
docker exec sbob-tf bash /opt/harness/run-scenario.sh drift
```

CI: `.github/workflows/terraform-detection.yml` and `terraform-enforce.yml`.
Committed evidence: `docs/terraform-provider/`.
