# Container attribution on the node-side observer (M11, issue #25)

SBOB-EXAMPLES DEMO WATERMARK — scenario D harness mechanism doc. Written so
the scenarios B/C harnesses (php2shell, java2shell) can adopt the same
mechanism later; the scenario D lane (`.github/workflows/nginx-detection.yml`)
is the reference implementation.

## The problem (the delta-7 boundary)

SBoB's Mode A audit rules are **exe-scoped** (`-F exe=/usr/sbin/nginx`): the
kernel resolves a task's exe against its mount, and a containerized process's
exe is an overlay2 path node-side, so the shipped fragment cannot tag the
containerized workload from the node observer. Until M11 the worker-scope
rules were therefore proven only on the **recorded corpus** while the live
behaviors were proven by **side effects** (the `.pwned` marker, the C2
stand-in's log). The M9 evidence doc recorded this honestly as the
scenario-D delta-7 analog (finding 2).

## The mechanism ladder (cheapest that works wins)

Evaluated in-repo during M11, per issue #25:

| candidate | verdict | why |
|---|---|---|
| audit rules keyed on the container's cgroup path | **unavailable** | mainline `auditctl` has no cgroup filter field; the lane probes `-F cgroup=` every run and records the rejection (see the `m11-cgroup-field` notice). Cgroup attribution therefore has to be observer-side. |
| kernel audit container ID (`/proc/<pid>/audit_containerid`, `contid=` fields) | **probed, absent** | mainline kernels do not ship it (RHEL downstream does); the lane probes the proc file every run and `check_attribution.py` reports `contid=` presence as informational if a future runner gains it. |
| **LANDED: euid-scoped attribution fragment + observer-side pid-namespace correlation** | **works on any kernel, deterministic** | no exe filter, so overlay2 resolution does not matter; container membership is proven by the pid namespace, which is readable from the host `/proc` regardless of cgroupns mode. |

## What landed

1. **The attribution fragment** (`harness/container-attribution.rules`,
   HARNESS-ONLY, never part of a shipped bundle): worker-uid-scoped syscall
   rules with **no exe filter** that REUSE the workload bundle's audit keys
   (`sbob-exec-nginx-worker` etc.):
   ```
   -a always,exit -F arch=b64 -S execve -F euid=101 -k sbob-exec-nginx-worker
   -a always,exit -F arch=b64 -S open,openat -F euid=101 -k sbob-open-nginx-worker
   -a always,exit -F arch=b64 -S connect -F euid=101 -k sbob-connect-nginx-worker
   ```
   Reusing the keys means the transpiled Wazuh rules fire on the live records
   (exec drift is key-based; open/connect drift match the PATH/SOCKADDR
   record types and fire regardless of the key). The escape-sim host legs use
   WINDOW-SCOPED euid rules (euid=0 execve / open,openat, keys
   `sbob-exec-node-host` / `sbob-open-node-host`, loaded only between E0 and
   E1 by the lane): exe-scoped host rules (`/usr/bin/sudo`, `/usr/bin/head`)
   were attempted live and are INERT on this runner kernel — they load with
   res=1 but matched zero real syscalls (diag filter-isolation runs
   47201875828/47203508132/47204555269: exe-only rules emitted only their own
   CONFIG_CHANGE add/remove records while euid-only rules matched 28 execve /
   911 openat). That extends the M9 finding-2 boundary to the host vantage:
   exe-scoped attribution is unprovable live on this runner in either
   vantage. The landed host-leg attribution mirrors the node-scoped
   signature-key model: the rule lifetime is the attribution boundary, so
   every record carrying the keys is an escape-sim leg by construction.

2. **Live container-process sampling** (`harness/procmap-sample.sh`): while
   the capture windows run, the lane samples the container's process set from
   the node every 250 ms. **Membership is the pid-namespace inode**: on
   cgroup-v2 runners Docker uses a private cgroup namespace, and
   `/proc/<pid>/cgroup` of such processes renders the container-relative path
   (`0::/`), which cannot be matched against the host-side
   `docker-<id>.scope`; the pid-namespace inode
   (`readlink /proc/<init>/ns/pid`) is the stable kernel-level boundary and is
   read from the host's `/proc` regardless of cgroupns mode. Long-lived
   container processes (nginx master/workers, the harness bash) are sampled
   directly.

3. **Per-record attribution proof** (`harness/check_attribution.py`): every
   sbob-tagged record in a captured window must chain to a
   pid-namespace-sampled container process. The pid-chain is walked through
   the window's OWN records (each SYSCALL record carries `pid`/`ppid`; every
   container drift process that produced a tagged record also produced a
   tagged exec record in the same window), so short-lived legs (setpriv, sh,
   cat, head, python3) are attributed transitively even though their `/proc`
   entries are gone by capture time. The checker fails loudly if any tagged
   record does not attribute, and asserts the three M11 acceptance legs per
   drift window: the b1 shell-spawn execve (`EXECVE a0="/bin/sh"`), the b2
   recon opens (`PATH /etc/passwd`, `PATH /etc/shadow`), and the b5 C2
   connect (`SOCKADDR` of the loopback stand-in).

## What this buys (and what it does not)

- The live worker-scope legs now produce node-side events attributed to the
  container, and the worker-scope Wazuh rules fire LIVE (100411/100421/100431
  + the sensitive-file overlay 100401), not just on the recorded corpus.
- The benign live window becomes a REAL capture (declared worker behavior,
  tagged and replayed silent) — the pre-M11 empty-window benign pass was
  vacuous.

Honest residuals, stated for reuse:

- **The rule scope is worker-uid, not container.** Mainline audit cannot
  scope a syscall rule by container; on a shared node any other uid-101
  process would also be tagged. The container attribution is proven per
  record by the observer (pid-ns sample + pid-chain), not by the rule. A
  container-scoped rule backend would be upstream SBoB toolchain material.
- **Chain inference limits:** the pid-chain walk relies on the window's own
  exec records for short-lived processes; a process whose parent produced no
  tagged record in the window fails the check loudly (correct, conservative
  behavior). Sampling catches processes alive ≥ one 250 ms tick; anything
  shorter must chain.
- **b32 legs** are deliberately not emitted by the fragment: every harness
  process is x86_64, so a b32 leg would be unprovable live (the same honest
  residual as the M10 sctp-socket b32 note).
- The shipped exe-scoped bundle alone still cannot tag a containerized
  worker node-side. This fragment is the harness proof of what a
  container-aware audit backend buys in production.

## Adopting in scenarios B/C (php2shell, java2shell)

1. Commit an attribution fragment next to the harness with the scenario's
   workload keys and workload uid (php-fpm worker uid 33 on the official
   image; the java2shell workload uid is whatever the fixture runs as), and
   `sudo auditctl -R` it after the bundle fragment in the detection lane.
2. Start `procmap-sample.sh <container-init-pid> <out> 60 &` in the same step
   that runs the behavior harness (append to one file across windows).
3. Add the M11 pre-checks to the behavior script (keyed leg records present
   per drift window) and a `check_attribution.py` step after the last
   capture; adjust the three leg predicates to the scenario's behaviors.
4. Move the live-gate expectations from expect-absent to expect for the
  workload-scope rules, and record the benign-window upgrade in the evidence
  doc (the empty-window branch can stay as a no-fragment fallback).
