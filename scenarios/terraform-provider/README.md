# Scenario F: TerraformProvider2Creds (M14, issue #39)

Trojanized/poisoned Terraform provider replay, grounded in the 2026-12-05
HashiCorp CI breach (HCSEC-2026-64) and the July 2026 trojanized
`terraform-provider-awsbeta` campaign (Zscaler ThreatLabz).

Scaffold only; the harness, lanes and evidence land with the M14 increments.
Safety boundary per TDS §4: loopback-only sink, synthetic credentials,
zero non-loopback sockets, watermark headers, disposable container only.
