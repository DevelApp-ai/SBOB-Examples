# Scenario D detection evidence — NGINX2Root (CVE-2026-123007 + kernel SCTP LPE chain) vs SBoB detection

**Milestone:** M9 (issue #15) — NGINX2Root detection replay, worker + host scope; M10 (issue #24) — the SCTP already-loaded silent window closed; M11 (issue #25) — node-side container attribution for the overlay2 boundary (live worker legs + exe-tagged live escape leg).
**Lane:** `.github/workflows/nginx-detection.yml` · **Harness:** `scenarios/nginx2root/`
**Workload contracts:** `sbobs/workload/nginx-worker.yaml` (slot 4, band `1004xx`) · `sbobs/workload/node-host.yaml` (slot 5, band `1005xx`)

SBOB-EXAMPLES DEMO WATERMARK — demo reconstruction, loopback-only stand-ins
(TDS §4). The RCE/LPE entry vectors are NOT simulated; the post-RCE behaviors
run for real (worker activity as the nginx worker uid 101 inside the
disposable container; the escape phase as a benign root-shell shape on the
recycled CI node).

## The real timeline vs the demo timeline

| Real event (NGINX2Root, Xint 2026-11-18) | Demo counterpart |
|---|---|
| 2026-11-18: five unauthenticated nginx RCEs disclosed (CVE-2026-123007 on HTTP/2, CVE-2026-123634, CVE-2026-123633, CVE-2026-121810, CVE-2026-113425); every release 1.9.5–1.31.8 affected; fix in 1.31.9 | The RCE is not simulated — SBoB makes no claim about the exploit. The demo starts at the post-RCE worker stage and executes the chain's behaviors for real. |
| Commands run with the privileges of the nginx worker process | Worker-scope behaviors executed as uid 101 (the nginx worker user) inside the disposable container. |
| Chained with a kernel SCTP-subsystem LPE to root on the host, including Docker-container escape (AWS/GCP/Azure/bare metal) | The SCTP socket open (module autoload) is executed for real; the kernel exploit work itself is invisible to userspace audit (finding below). The escape phase is a root-shell *shape* on the CI node, observed via the host-scope corpus + a live exe-tagged node record of the exec leg (M11: run through systemd-run). |

## What the lane proves, rule for rule

Worker scope (slot 4), recorded corpus `nginx-drift.audit` replayed through the
pinned wazuh-manager 4.14.6:

| behavior | rule | sustained child |
|---|---|---|
| worker shell spawn (`execve /bin/sh`) | **100411** | 100412 (8/120s) |
| recon open `/etc/passwd` | **100421** | 100422 |
| recon open `/etc/shadow` | 100421 + sensitive-file overlay **100401** (level 12) | 100422 / 100409 |
| first SCTP socket → sctp module autoload (uid-0 modprobe, node-scoped key) | host-scope **100460** (fresh host only) | — |
| the SCTP socket creation itself — worker uid 101, node-scoped key | **100465** (BOTH module states, M10) | — |
| C2 callback (loopback stand-in) | **100431** | 100432 (8/120s) |

Host scope (slot 5), recorded corpus `host-escape.audit`:

| post-escape behavior (uid 0) | rule | sustained child |
|---|---|---|
| root `/bin/sh` execve on the host | **100511** | 100512 |
| uid-0 read `/etc/passwd` | **100521** | 100522 |
| uid-0 read `/etc/shadow` | 100521 + overlay **100501** (level 12) | 100522 / 100509 |

Gates: corpus-benign silent (×8, one session); corpus-drift expects
100411/100421/100431/100401/100460 with sustained 100412/100422/100432 and
asserts 100465 absent (the recorded M9 corpus predates the sctp-socket key —
honest recorded-vs-live boundary); corpus-escape expects 100511/100521/100501
with sustained 100512/100522. Live (M11): the live benign window stays silent
with its now-non-empty declared worker legs; BOTH live drift windows (fresh
host and deterministic already-loaded alike) must fire the live worker legs
100411/100421/100431 + overlay 100401 + sustained 100412/100422/100432 plus
100465 always, with 100460 only in the fresh-host window; the parity checker
additionally requires every worker record to trace back to the container via
the NSpid map + pid manifest (an unattributed record fails the lane); the
live host gate expects 100511 + sustained 100512 on the systemd-run escape
window. Safety: every SOCKADDR in every window is the declared upstream or
loopback (parity checker + TDS §4).

## Committed findings (honest gaps, not superhero claims)

1. **The kernel LPE is invisible to userspace audit — but both SCTP pivot
   observables are now gated.** The module-load *event* (rule 100460) fires
   only on a fresh host; on hosts where the sctp module is already loaded
   there is no event at all. M10 closed that silent window: the SCTP socket
   *creation* is keyed node-side by the sctp-socket signature (rule 100465,
   SBoB (6,5), landed upstream as
   [Software-Bill-of-Behavior#49](https://github.com/DevelApp-ai/Software-Bill-of-Behavior/issues/49)
   via PR #48, pin `d9604a73`) — observable in BOTH module states, attributed
   to the worker (uid 101). The lane exercises both variants DETERMINISTICALLY
   (modprobe -r sctp → fresh-host window: 100460 + 100465; modprobe sctp →
   already-loaded window: 100460 silent, 100465 alone). The residual true
   blind spot is unchanged and stated honestly: the kernel exploit work
   itself is invisible in all variants. The b32 audit leg of the new
   signature carries the same a0/a2 filters (upstream-tested) but is unproven
   live — every process in this harness is x86_64.
2. **M11 closed the delta-7 analog for the worker legs — mechanism evaluation
   recorded honestly.** The gap: the generated fragment is exe-scoped, and
   the kernel audit `exe=` filter pins the rule-add-time INODE of the
   declared path; a containerized nginx worker runs a *different* inode (the
   overlay2 image layer), so the generated rules can never tag the worker
   observed node-side. Three mechanisms were evaluated:
   - **kernel audit container ID** (`/proc/<pid>/audit_containerid` +
     `-F containerid=`): **rejected** — the ghak90 patchset (11 revisions
     through 2021) was never merged into mainline (linux-audit RFE
     https://github.com/linux-audit/audit-kernel/wiki/RFE-Audit-ContainerID);
     the proc interface does not exist on the runner kernel, so neither the
     ID nor the rule filter exists.
   - **cgroup-based audit rule matching**: **rejected** — kernel audit
     rules have no cgroup filter field (cgroup membership is observable from
     userspace, not from the rule engine).
   - **LANDED: worker-uid syscall scoping + pid-namespace observer
     correlation.** A harness-owned fragment
     (`scenarios/nginx2root/harness/attribution.rules`, same contract keys,
     `uid=101`-scoped, arch=b64) keys the live worker syscalls node-side,
     and `harness/nspid-poll.sh` records (GLOBAL, LOCAL) NSpid pairs for the
     container cgroup while the behaviors run (0.2s scan; behaviors hold
     0.4s tails and append their container-local pids to a manifest), so
     `check_capture.py` refuses any worker record whose global pid does not
     trace back to the container — a shared-node uid-101 worker from a
     *different* container would fail exactly this check.
   Result: the live worker legs (shell exec, passwd+shadow recon opens, SCTP
   socket, C2 connect) now fire 100411/100421/100431 + overlay 100401 (+
   sustained 100412/100422/100432) in BOTH sctp module states, and the live
   benign window carries the declared worker legs (declared opens + declared
   upstream connect) instead of being vacuously empty. Honest residuals: the
   kernel exploit work remains invisible (unchanged); the b32 leg of every
   rule stays unproven live (all harness processes are x86_64); the fragment
   is arch-scoped to b64 deliberately.
3. **The host escape legs are split by what the mechanism can tag.** The
   exec leg is now LIVE: the escape-sim runs via `systemd-run`, so pid 1
   (exe `/usr/lib/systemd/systemd`, a declared node-host exe on the runner,
   same inode) forks and execs the root shell — the execing process matches
   the exe-scoped host rule at syscall entry while the record displays the
   post-exec undeclared `exe="/bin/sh"`, exactly the corpus shape; the live
   host gate expects **100511 + sustained 100512** on the extracted live
   window. The OPEN legs (passwd/shadow reads by the transient `sh` and its
   children) stay corpus-proven: `sh`/`head` are not declared node-host exes,
   so their syscalls are untagged (recorded residual, unchanged).
4. **DNS-blind egress** (TDS §9.3) applies as in the other scenarios; the
   fixture uses numeric literals, so no resolver leg exists here.

### M11 mechanism (adoptable by scenarios B/C)

The attribution pattern is deliberately harness-generic and does not depend
on nginx: (1) scope a uid-scoped audit fragment to the workload's runtime
user with the SAME contract keys as the generated bundle, loaded alongside
it (audit exit rules are first-match-wins, but the exe-scoped generated
rules never match the containerized inode, so ordering is cosmetic); (2)
poll `/proc/<pid>/status` NSpid pairs filtered by the container's cgroup id
while the workload runs, and have each behavior record its container-local
pid; (3) refuse any keyed record whose global pid does not map back. Scenarios
B (php) and C (java) can adopt it by substituting their runtime uid and
contract keys; the checker's closure via SYSCALL `ppid` linkage already
handles short-lived helpers the poller cannot sample.

## Run evidence

<!-- STAMP: recorded from the lane's fully green run
     https://github.com/DevelApp-ai/SBOB-Examples/actions/runs/47067163973
     (nginx-detection, PR #30 — M10 increment 2, FIRST-RUN green;
     doc-stamp rerun also green: 47068254072, whose m10-sctp-state /
     m10-live-drift / m10-live-already-loaded notice annotations confirm:
     0 sctp module entries after the normalize step, fresh-host branch taken
     with 100460 + 100465 live, already-loaded window 100465-alone):
| gate | verdict | detail |
|------|---------|--------|
| workload capture + parity/safety | PASS | b1/b5 side effects present, benign drift-free, loopback-only sockets; keyed `sbob-sctp-socket` record present in every drift window (run-behaviors M10 pre-check) |
| corpus-benign | PASS | nginx-benign.audit ×8 one session: zero alerts |
| corpus-drift (worker) | PASS | 100411 + 100421 + 100431 + overlay 100401 + host module-load 100460 all fired; sustained 100412/100422/100432 fired; 100465 honestly absent (the recorded M9 corpus predates the sctp-socket key) |
| live gates (fresh-host window) | PASS | 100465 fired LIVE (socket-creation signature, worker-attributed uid 101 — the first node-side live capture of a containerized process's syscall in this scenario) AND 100460 fired alongside (sctp autoloaded: fresh-host branch confirmed by the m10-live-drift annotation) |
| live gates (already-loaded window, deterministic) | PASS | 100460 silent (no module-load event exists), 100465 fired ALONE — the M10 silent window is closed; exe-scoped worker legs correctly absent (delta-7 analog); benign live silent |
| corpus-escape (host, host-only ruleset) | PASS | 100511 + 100521 + overlay 100501 fired; sustained 100512/100522 fired |

Recorded lane finding: with both bundles installed, the opens base rules match
on record type (not key), so the lowest-slot open rule shadowed the host one —
the escape gate therefore runs against the host-only ruleset (production
shape: one workload's rules per agent group). Lane iterations recorded:
44833195857 / 44833913061 (shadowing, then the flattened sbob_* rule
filename in the swap) / 44834477759 (M9 fully green incl. live 100460) /
47067163973 (M10 increment 2, first-run green). Local pre-push proof: both
workloads transpile at pin d9604a73 with the expected rule ids incl. 100465;
harness scripts syntax-checked; selector + checker proven against synthetic
sctp-socket records (positive, wrong-uid negative, committed-corpus
regression). -->


Lane artifacts on every run: `nginx2root-telemetry` (transpile logs, build
log, workload run log, escape-sim log, parity check, first captured windows,
NSpid map + pid manifest, live host escape window) and
`nginx2root-telemetry-late` (preloaded windows + their attribution inputs,
wazuh gate logs, live host gate log — captured by the second always-on
upload, M11).
