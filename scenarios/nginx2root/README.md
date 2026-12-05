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
| `harness/run-behaviors.sh` | in-container orchestration: warm-up, benign window, post-RCE drift window (executed as worker uid 101), capture, pre-checks (incl. the M11 attribution-fragment leg records) |
| `harness/capture-window.sh` | audit-log window extraction (worker keys uid=101; node-scoped signature keys uid=0; the sctp-socket creation key worker uid=101, M10) |
| `harness/container-attribution.rules` | M11 HARNESS-ONLY audit fragment: euid-scoped (no exe filter) worker rules reusing the workload keys; the escape-sim host legs are window-scoped euid rules loaded by the lane (exe-scoped host rules proven inert live on this runner kernel) |
| `harness/procmap-sample.sh` | M11: samples the container's live process set by pid-namespace inode while the windows run |
| `harness/check_attribution.py` | M11: per-record container-attribution checker (pid-ns procmap + pid-chain walk) |
| `harness/capture-escape-window.sh` | M11: extracts the escape-sim window (window-scoped euid-tagged host legs) from the node audit log |
| `harness/check_capture.py` | runner-side parity + safety checker |
| `harness/logtest-replay.ts` | file-driven logtest-API replay (vendored; records joined per audit serial into multi-line events — the production agent shape, M12; session-based, `--repeats` for sustained children, `--benign-allowed` for the event-level egress base) |
| `telemetry/` | recorded corpus: `nginx-benign.audit`, `nginx-drift.audit`, `host-escape.audit` |
| `.github/workflows/nginx-detection.yml` | the M9 CI lane (M10 + M11 + M12 gates included) |
| `sbobs/workload/nginx-worker.yaml` / `sbobs/workload/node-host.yaml` | the worker (slot 4) and host (slot 5) SBoB contracts |
| `../../docs/nginx2root/container-attribution.md` | the M11 mechanism doc (adoption guide for scenarios B/C) |

## The post-RCE chain, mapped rule-for-rule

| # | behavior | scope | contract violation | rule (slot) |
|---|---|---|---|---|
| 1 | worker shell spawn (execve `/bin/sh` from the worker) | worker | `execs[]` = `/usr/sbin/nginx` only | 100411 (sustained 100412) |
| 2 | recon reads `/etc/passwd`, `/etc/shadow` | worker | not in `opens[]`; shadow trips the sensitive-file overlay | 100421 + **100401** (100422 sustained) |
| 3 | first SCTP socket → `request_module` autoloads the sctp kernel module (fresh host) | **host** | module-load signature, node-scoped key, uid-0 modprobe | **100460** |
| 3b | the SCTP socket creation itself — observable whether or not the module was already loaded (worker uid 101) | **host** (node-scoped key, worker-attributed) | sctp-socket signature (SBoB (6,5), M10) | **100465** |
| 4 | container escape → root shell on the host; uid-0 reads | **host** | root shell in no host SBoB (slot 5) | 100511 / 100521 + **100501** (100512/100522 sustained) |
| 5 | C2 callback (loopback stand-in `127.0.0.1:4446`) | worker | `egress[]` = upstream `10.96.100.40:8443`… only declared peer | **100430** (event-level egress base, Base-only — the per-peer drift chain 100431/100432 is removed upstream, [SBoB #50](https://github.com/DevelApp-ai/Software-Bill-of-Behavior/issues/50)/PR #53) |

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
- **delta-7 analog — harness side closed by M11, production gap honest.**
  exe-scoped audit keys cannot tag the containerized nginx worker observed
  node-side, so the worker-scope rules were proven on the recorded corpus and
  the behaviors lived by side effects only. M11 (issue #25) landed
  container-aware attribution on the node-side observer
  (docs/nginx2root/container-attribution.md): a harness-owned euid-scoped
  fragment reusing the workload keys tags the live worker legs, and every
  tagged record is proven to belong to THIS container (pid-namespace procmap
  sampled live + pid-chain walk). The worker-scope rules now fire LIVE
  (100411/100421 + event-level egress base 100430 + overlay 100401) and the escape-sim host legs are
  tagged live by window-scoped euid rules (100511/100521/100501); exe-scoped
  host rules were tried live and proven inert on this runner kernel
  (zero syscall matches, an honest finding extending the M9 overlay2
  boundary to the host vantage). Residual, stated honestly: the
  rule scope is worker-uid, not container (attribution is proven per record
  observer-side), the b32 leg is unproven live (x86_64 harness), and the
  shipped exe-scoped bundle alone still cannot tag a containerized worker
  node-side — a container-scoped audit rule backend is upstream SBoB roadmap
  material.

## Safety boundary (TDS §4 applies in full)

- The C2 stand-in binds `127.0.0.1:4446` and logs what it receives; the real
  C2 is never contacted. The declared upstream `10.96.100.40` is aliased onto
  the container's `lo`. Capture-level and lane-level assertions reject any
  other network destination (AF_UNIX local namespace IPC, e.g. the worker
  NSS machinery, cannot leave the container — it is filtered out of the
  captured windows at capture time, a discipline introduced when the
  pre-Base-only connect-decoder treated an AF_UNIX saddr as a srcip and
  fired the then-existing connect-drift rule on a silent window, run
  47205826265; AF_INET sockaddrs are normalized to the canonical
  zero-padded spelling at capture, a discipline introduced when the
  runner kernel's non-zero sin_zero padding bytes defeated the
  then-existing exact-spelling egress CDB keys, run 47207091721 — since
  upstream PR #53 the egress leg is event-level Base-only and neither
  mechanism can fire a per-peer rule anymore; both filters stay as window
  hygiene and honest history).
  No actual kernel exploit is run — the LPE phase is
  recorded as a finding, and the escape phase is a benign root-shell *shape*
  (`id`, `head -1 /etc/shadow`) on the disposable CI node.
- Everything runs in disposable CI containers / on the recycled runner; audit
  rules exist only for the lifetime of the job.

## How to run

```sh
docker build -f scenarios/nginx2root/workload/Dockerfile -t sbob-nginx2root:local scenarios/nginx2root
sudo auditctl -R dist/nginx/wazuh/audit/sbob/nginx-worker.rules
# M11 harness attribution fragment (worker legs euid-scoped; the escape-sim
# host legs are window-scoped euid rules loaded by the lane, not this file):
sudo auditctl -R scenarios/nginx2root/harness/container-attribution.rules
docker run --cap-add=NET_ADMIN -v /var/log/audit:/host-audit:ro -d --name sbob-nginx sbob-nginx2root:local
docker exec -e AUDIT_LOG=/host-audit/audit.log sbob-nginx bash /opt/harness/run-behaviors.sh
# M11 attribution proof (run the procmap sampler while the windows run, then):
python3 scenarios/nginx2root/harness/check_attribution.py \
  --procmap m11-procmap.txt --drift drift.audit --benign benign.audit
```

Full flow in CI: `.github/workflows/nginx-detection.yml`. Evidence:
`docs/nginx2root/detection-evidence.md`.
