# Telemetry (scenario F: TerraformProvider2Creds)

SBOB-EXAMPLES DEMO WATERMARK — scenario F telemetry captures. Demo
reconstruction, loopback-only stand-ins (TDS §4).

This directory documents the capture contract; the captured windows are
per-run CI artifacts (the lane can never push them to the repo), and the
committed evidence lives in `docs/terraform-provider/`.

## What is captured

The CI lane records node-side audit-log line bounds around each
`docker exec ... /opt/harness/run-scenario.sh <mode>` invocation and
`harness/capture-window.sh` extracts two windows:

| window | run | expected telemetry |
|---|---|---|
| `benign.audit` | clean awsbeta 1.0.0 | declared behavior only: `/workspace/*.tf`, `.terraform.lock.hcl`, `/workspace/.terraform/*`, state files, `/etc/resolv.conf` opens; plugin exec (declared, exact + glob); zero connect events (filesystem mirror = zero network) |
| `drift.audit` | trojanized build under the same version/path | everything benign does, PLUS undeclared opens of `/root/.aws/credentials` and `/root/.terraform.d/credentials.tfrc` (opens drift, band 10072x/10073x) and a connect to the loopback sink `127.0.0.1:8443` (egress base 10073x/1007xx event-level, issue #50) |

Honest expected absences (asserted, per TDS §9 discipline): no exec drift
for the provider plugin (its path is declared — scenario A 100211
precedent); no DNS-resolution leg (SBoB is DNS-blind on the connect side,
TDS 9.3); the egress base fires event-level on wazuh 4.14.6 and cannot
distinguish the sink peer from a declared peer (issue #50) — peer precision
is the enforcement layer's job (terraform-enforce.yml).

## Safety assertions (TDS §4 hard rules, enforced twice)

1. In-container (`run-scenario.sh`): sink log must be empty on benign, and
   watermarked on drift.
2. Capture (`capture-window.sh`): every `SOCKADDR` in both windows must
   decode to loopback (`…7F000001`); any other destination fails the run.
   The real collection server `32.197.127[.]15:8443/18739` is never
   contacted; the stand-in carries the same port and `/18739` path.

## Observer model

Same as scenario B: auditd runs node-side on the recycled CI runner (the
audit netlink cannot be held in a GitHub-hosted runner container), the
SBoB-generated audit fragment is loaded with node `auditctl -R`, and
`/var/log/audit` is bind-mounted read-only into the workload container as
`/host-audit`. Mode A exe-scoped keys (`sbob-exec/open/connect-terraform-cli`)
cover both declared exact exec paths: `/usr/local/bin/terraform` AND the
locked provider plugin path, so the plugin process's opens/connects are
tagged and visible.
