# Scenario D: NGINX2Root — live post-RCE behavior vs SBoB detection (worker + host scope)

SBOB-EXAMPLES DEMO WATERMARK — scenario D harness (M9, issue #15). Demo
reconstruction, loopback-only stand-ins (TDS §4).

The question (TDS §1, scenario D): **NGINX2Root** (Xint, disclosed 2026-11-18) —
five unauthenticated nginx RCEs (CVE-2026-123007 on HTTP/2, plus
CVE-2026-123634 / CVE-2026-123633 / CVE-2026-121810 / CVE-2026-113425; every
release 1.9.5–1.31.8 affected, fix in 1.31.9), chained with a Linux-kernel
SCTP-subsystem LPE to root on the host, including escaping a Docker container
running nginx. Like scenarios B/C there is no release to gate — the entry
vector is a CVE in a widely deployed server. Post-exploit behavior is the
catchable surface, at TWO scopes: the nginx worker (container) and the host
(node).

## Layout

| path | role |
|---|---|
| `workload/` | the nginx fixture (official nginx image): Dockerfile, nginx.conf, entrypoint, `www/index.html` |
| `harness/run-behaviors.sh` | in-container orchestration: warm-up, benign window, post-RCE drift window (executed as worker uid 101), capture, pre-checks, pid manifest (M11) |
| `harness/capture-window.sh` | audit-log window extraction (worker keys uid=101; node-scoped signature keys uid=0; the sctp-socket creation key worker uid=101, M10) |
| `harness/attribution.rules` | M11 harness-owned uid-101 fragment (same contract keys) — keys the live containerized worker syscalls node-side, which the exe-scoped generated fragment cannot do (overlay2 inode) |
| `harness/nspid-poll.sh` | M11 host-side NSpid poller — records (GLOBAL, LOCAL) pid pairs for the container cgroup so node-side records can be attributed back to the container |
| `harness/check_capture.py` | runner-side parity + safety checker; with `--pids`/`--pid-map` (M11) it also refuses any worker record that does not trace back to the container and requires every drift leg to be manifest-attributed |
| `harness/logtest-replay.ts` | file-driven logtest-API replay (vendored; session-based, `--repeats` for sustained children) |
| `telemetry/` | recorded corpus: `nginx-benign.audit`, `nginx-drift.audit`, `host-escape.audit` |
| `.github/workflows/nginx-detection.yml` | the M9 CI lane |
| `sbobs/workload/nginx-worker.yaml` / `sbobs/workload/node-host.yaml` | the worker (slot 4) and host (slot 5) SBoB contracts |

## The post-RCE chain, mapped rule-for-rule

| # | behavior | scope | contract violation | rule (slot) |
|---|---|---|---|---|
| 1 | worker shell spawn (execve `/bin/sh` from the worker) | worker | `execs[]` = `/usr/sbin/nginx` only | 100411 (sustained 100412) |
| 2 | recon reads `/etc/passwd`, `/etc/shadow` | worker | not in `opens[]`; shadow trips the sensitive-file overlay | 100421 + **100401** (100422 sustained) |
| 3 | first SCTP socket → `request_module` autoloads the sctp kernel module (fresh host) | **host** | module-load signature, node-scoped key, uid-0 modprobe | **100460** |
| 3b | the SCTP socket creation itself — observable whether or not the module was already loaded (worker uid 101) | **host** (node-scoped key, worker-attributed) | sctp-socket signature (SBoB (6,5), M10) | **100465** |
| 4 | container escape → root shell on the host; uid-0 reads | **host** | root shell in no host SBoB (slot 5) | 100511 / 100521 + **100501** (100512/100522 sustained) |
| 5 | C2 callback (loopback stand-in `127.0.0.1:4446`) | worker | `egress[]` = upstream `10.96.100.40:8080` only declared peer | 100431 (sustained 100432) |

## Honest gaps (committed findings, not superhero claims)

- **The kernel LPE work is invisible to userspace audit.** Two observables
  exist for the SCTP pivot, covering both module states (M10): the
  module-load *event* (sctp autoload, rule 100460 — fires only on a fresh
  host; on already-loaded hosts there is no event at all) and the SCTP
  socket *creation* (rule 100465 — node-scoped key, worker-attributed,
  observable in BOTH states). The lane exercises both variants
  deterministically: `modprobe -r sctp` normalizes the first window to the
  fresh-host variant (100460 + 100465 live), `modprobe sctp` precedes the
  second window where 100460 must stay silent and 100465 must fire alone.
  The kernel exploit work itself remains invisible in all variants.
- **delta-7 analog — closed for the worker legs (M11, issue #25).** The
  generated fragment is exe-scoped and the kernel `exe=` filter pins the
  rule-add-time inode, so it can never tag the containerized worker (overlay2
  inode). M11 lands worker-uid syscall scoping (`harness/attribution.rules`,
  same contract keys) plus pid-namespace observer correlation
  (`harness/nspid-poll.sh` + the harness pid manifest): the live worker legs
  (exec, recon opens, SCTP socket, C2 connect) are now keyed node-side,
  attributed back to the container by `check_capture.py`, and gated live
  (100411/100421/100431 + 100401 + sustained children) in both sctp module
  states. Kernel audit containerid and cgroup rule-matching were evaluated
  and rejected (never merged / no cgroup filter field — evidence doc). The
  host escape exec leg is exe-tagged live via systemd-run (systemd is a
  declared node-host exe on the runner); the host OPEN legs stay
  corpus-proven (`sh`/`head` are not declared exes).

## Safety boundary (TDS §4 applies in full)

- The C2 stand-in binds `127.0.0.1:4446` and logs what it receives; the real
  C2 is never contacted. The declared upstream `10.96.100.40` is aliased onto
  the container's `lo`. Capture-level and lane-level assertions reject any
  other destination. No actual kernel exploit is run — the LPE phase is
  recorded as a finding, and the escape phase is a benign root-shell *shape*
  (`id`, `head -1 /etc/shadow`) on the disposable CI node.
- Everything runs in disposable CI containers / on the recycled runner; audit
  rules exist only for the lifetime of the job.

## How to run

```sh
docker build -f scenarios/nginx2root/workload/Dockerfile -t sbob-nginx2root:local scenarios/nginx2root
sudo auditctl -R dist/nginx/wazuh/audit/sbob/nginx-worker.rules
sudo auditctl -R scenarios/nginx2root/harness/attribution.rules   # M11: live worker-leg attribution
docker run --cap-add=NET_ADMIN -v /var/log/audit:/host-audit:ro -d --name sbob-nginx sbob-nginx2root:local
# M11: start the NSpid poller before the behaviors (arg 1 = container id from docker inspect)
bash scenarios/nginx2root/harness/nspid-poll.sh "$(docker inspect -f '{{.Id}}' sbob-nginx)" ./nspid-map.txt 60 &
docker exec -e AUDIT_LOG=/host-audit/audit.log sbob-nginx bash /opt/harness/run-behaviors.sh
kill %1 2>/dev/null  # stop the NSpid poller (its EXIT/TERM trap flushes the map)
docker cp sbob-nginx:/opt/telemetry/benign.audit ./benign.audit
docker cp sbob-nginx:/opt/telemetry/drift.audit ./drift.audit
docker cp sbob-nginx:/opt/telemetry/pids.txt ./pids.txt
python3 scenarios/nginx2root/harness/check_capture.py benign.audit drift.audit --pids pids.txt --pid-map nspid-map.txt
```

Full flow in CI: `.github/workflows/nginx-detection.yml`. Evidence:
`docs/nginx2root/detection-evidence.md`.
