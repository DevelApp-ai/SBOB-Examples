# Workload fixture: the SBoB terraform-cli contract (slot 7, band 1007xx)

SBOB-EXAMPLES DEMO WATERMARK — scenario F workload image spec. Demo
reconstruction, loopback-only stand-ins (TDS §4).

This fixture implements the workload contract declared in
`sbobs/workload/terraform-cli.yaml` (namespace `infra-tier`).

| section | declaration | fixture implementation |
|---|---|---|
| image | `docker.io/hashicorp/terraform` digest-style imageID | built from `hashicorp/terraform:1.9.8`; the lane records the resolved digest (digest pinning of the fixture image is what `sbobctl enforce` verifies, an M7 concern) |
| `execs[]` | `/usr/local/bin/terraform` (exact) + locked plugin path (exact) + `/workspace/.terraform/providers/*` (glob) | official image binary copied to `/usr/local/bin/terraform`; the fixture provider installs to the exact locked path `/workspace/.terraform/providers/registry.terraform.io/hashicorp/awsbeta/1.0.0/linux_amd64/terraform-provider-awsbeta_v1.0.0` |
| `opens[]` | `/workspace/*` (rw — whole working tree incl. `TMPDIR=/workspace/tmp`: *.tf sources, lock file, .terraform/ cache, state files, go-plugin temp files), `/etc/resolv.conf`, `/root/.terraformrc`, `/root/.terraform.d/credentials.tfrc`, `/sys/kernel/mm/transparent_hugepage/hpage_pmd_size`, `/proc/sys/net/core/somaxconn`, `/etc/localtime`, `/usr/share/zoneinfo/*`, `/opt/hostedtoolcache/*` (runner-GOROOT zoneinfo lookup) | the fixture workspace and the terraform/Go steady-state reads match these; the cloud-credential fixture `/root/.aws/` and `/proc/*/environ` are deliberately UNDECLARED — stealer reads drift |
| `egress[]` | `registry.terraform.io` + `releases.hashicorp.com` (external, TCP 443, DNS-only) | NOT exercised by the harness: `terraform init` uses a `filesystem_mirror` with `direct` excluded, so the benign run makes zero network connections. DNS-only entries are not evaluable from node auditd SOCKADDR (TDS 8); on wazuh 4.14.6 the egress base is event-level (issue #50) and fires on every `sbob-connect` event — the drift run's POST to the loopback sink is what fires it |
| `ingress[]` | absent | the CLI accepts no inbound connections |

## Process model

`terraform` (exe `/usr/local/bin/terraform`) execs the provider plugin
(exe under `/workspace/.terraform/providers/...`). Both exact exec paths are
in the audit fragment's Mode A exe-scoped keys, so the plugin process's
opens/connects ARE tagged `sbob-open-terraform-cli` / `sbob-connect-terraform-cli`
node-side. The plugin's execve is declared (exact path + glob), so it is
not exec drift (scenario A 100211 precedent): the stealer's observable legs are
the undeclared credential-file opens and the sink connect.

## Observer model

Same as scenario B: GitHub-hosted runner containers cannot hold the audit
netlink, so the CI lane runs auditd node-side and bind-mounts
`/var/log/audit` read-only into the container as `/host-audit`. The audit
rules exist only for the lifetime of the CI job on a recycled runner.

Kernel mechanics (verified against torvalds/linux `kernel/audit_fsnotify.c`,
observed live on the runners 2026-12-13): on these kernels an audit `-F exe=`
filter is an fsnotify MARK, not a string — at rule-add the kernel resolves the
path node-side (`kern_path_parent`, ENOENT if it does not exist, which aborts
`auditctl -R` at the first offending line) and matches events by the executed
file's dev+ino. Consequences the lane encodes:

- node-side auditd records a container process's `exe=` as the IN-CONTAINER
  path (verified live with a catch-all execve probe), and
- the lane bind-mounts a node-side `/workspace` into the container at
  `/workspace` and PRIMES the locked provider install (a real
  `terraform init` from the filesystem mirror) BEFORE loading the fragment, so
  the plugin path exists node-side at rule-add and the container's plugin
  exec shares the node file's dev+ino, so the Mode A exe-scoped rules tag the
  plugin process directly;
- after the fragment loads, the `.terraform/providers` tree is never deleted
  (FS_DELETE_SELF on the watched parent dir would auto-remove the exe rule);
  the benign→drift swap overwrites the installed plugin binary in place
  (same inode), so the mark keeps matching.
