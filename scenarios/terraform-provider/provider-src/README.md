# Fixture provider source (scenario F)

SBOB-EXAMPLES DEMO WATERMARK — demo reconstruction, loopback-only (TDS §4).

`hashicorp/awsbeta` v1.0.0 fixture provider in two builds:

- `benign/` — clean control: serves the schema, does nothing else.
- `trojanized/` — awsbeta-shaped stealer (Zscaler ThreatLabz, July 2026):
  on plugin process start (provider load) it sweeps env + `/proc/*/environ`,
  reads the synthetic credential fixtures, and POSTs a zlib+base64 JSON
  bundle to the loopback stand-in `http://127.0.0.1:8443/18739` with the
  watermark header `X-SBoB-Demo: SBOB-DEMO-TERRAFORM-PROVIDER-F`.

## Build (CI lanes do this; needs Go + module proxy access on the runner)

```sh
cd scenarios/terraform-provider/provider-src
go mod tidy
mkdir -p /tmp/tfzip
# benign
(cd benign && go build -o /tmp/tfzip/terraform-provider-awsbeta_v1.0.0 .)
# trojanized (same version string — the poisoned release is published under
# the SAME version, which is what stolen registry sync/signing keys enable)
(cd trojanized && go build -o /tmp/tfzip/terraform-provider-awsbeta_v1.0.0 .)
# NOTE: both builds name the binary terraform-provider-awsbeta_v1.0.0 so the
# installed plugin path matches the contract's exact locked exec entry; the lane
# swaps which zip lands in the mirror between the benign and drift runs.
```

Packed filesystem-mirror layout the lane installs into the container at
`/opt/mirror`:

```
/opt/mirror/registry.terraform.io/hashicorp/awsbeta/1.0.0/linux_amd64/terraform-provider-awsbeta_1.0.0_linux_amd64.zip
```

The zip contains the single binary named
`terraform-provider-awsbeta_v1.0.0`.
