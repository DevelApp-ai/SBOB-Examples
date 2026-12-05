# Scenario D detection evidence — NGINX2Root (CVE-2026-123007 + kernel SCTP LPE chain) vs SBoB detection

**Milestone:** M9 (issue #15) — NGINX2Root detection replay, worker + host scope; M10 (issue #24) — the SCTP already-loaded silent window closed; M11 (issue #25) — container-aware attribution on the node-side observer; M12 (issue #26) — cross-bundle rule shadowing fixed (upstream key-scoped bases + event-level egress), both-bundles single-manager gates restored, cross-bundle regression guard added.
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
| Chained with a kernel SCTP-subsystem LPE to root on the host, including Docker-container escape (AWS/GCP/Azure/bare metal) | The SCTP socket open (module autoload) is executed for real; the kernel exploit work itself is invisible to userspace audit (finding below). The escape phase is a root-shell *shape* on the CI node, observed via the host-scope corpus + live node record. |

## What the lane proves, rule for rule

Worker scope (slot 4), recorded corpus `nginx-drift.audit` replayed through the
pinned wazuh-manager 4.14.6 — and, since M11, ALSO proven live: the
attribution fragment tags the live legs and the live gates replay them:

| behavior | rule | sustained child |
|---|---|---|
| worker shell spawn (`execve /bin/sh`) | **100411** | 100412 (8/120s) |
| recon open `/etc/passwd` | **100421** | 100422 |
| recon open `/etc/shadow` | 100421 + sensitive-file overlay **100401** (level 12) | 100422 / 100409 |
| first SCTP socket → sctp module autoload (uid-0 modprobe, node-scoped key) | host-scope **100460** (fresh host only) | — |
| the SCTP socket creation itself — worker uid 101, node-scoped key | **100465** (BOTH module states, M10) | — |
| C2 callback (loopback stand-in) | **100430** — event-level egress base, level 3 (M12 pin: Base-only, upstream [SBoB #50](https://github.com/DevelApp-ai/Software-Bill-of-Behavior/issues/50)/PR #53; the per-peer drift chain 100431/100432 is removed upstream — the joined production event decodes no SOCKADDR-sourced field on wazuh 4.14.6) | — |

Host scope (slot 5), recorded corpus `host-escape.audit` — plus, since M11, the
live escape gate replays the window-scoped euid-tagged escape-sim window (same ruleset):

| post-escape behavior (uid 0) | rule | sustained child |
|---|---|---|
| root `/bin/sh` execve on the host | **100511** | 100512 |
| uid-0 read `/etc/passwd` | **100521** | 100522 |
| uid-0 read `/etc/shadow` | 100521 + overlay **100501** (level 12) | 100522 / 100509 |

Gates (M12 pin `e0271464`, all against the BOTH-BUNDLES single manager —
the M9 host-only swap is retired): corpus-benign silent except the
benign-allowed event-level egress base 100430, which fires on the window's
DECLARED upstream connect (upstream `benignAllowedIds` analog; ×8, one
session); corpus-drift expects 100411/100421/100430/100401/100460 with
sustained 100412/100422 and asserts 100465 absent (the recorded M9 corpus
predates the sctp-socket key — honest recorded-vs-live boundary);
corpus-escape expects 100511/100521/100501 with sustained 100512/100522;
live benign REPLAYED SILENT on a now-REAL window (since M11 the
attribution fragment tags the containerized workers' declared opens + the
declared upstream connect — silence on everything except the
benign-allowed 100430 is non-vacuous declared-behavior proof); live drift
fires 100460 iff the sctp autoload actually happened on this runner PLUS
100465 always PLUS the worker legs 100411/100421/100430/100401 (M11
attribution fragment, container attribution proven per record by
check_attribution.py); the deterministic already-loaded window (M10) must
stay silent for 100460 and fire 100465 + the worker legs; the live escape
gate replays the window-scoped euid-tagged escape-sim window
(100511/100521/100501 + sustained 100512/100522) against the same
both-bundles ruleset; a cross-bundle regression guard asserts per-slot resolution on that same
both-bundles manager — synthetic joined open + connect events under each
slot’s key: worker open → 100421, host open → 100521, worker connect →
100430, host connect → the node-host egress base at its lane-measured band
offset 100533 — with the other slot silent each time. Since the M12 pin the harness
replays auditd records as JOINED per-serial multi-line events (the
production agent shape, upstream reassembly-lab census #50): the
key-scoped bases decode `audit.key` + `audit.file.name` from the joined
event, which a per-line replay cannot feed them. Safety: every SOCKADDR in
every window is the declared upstream or loopback, in the canonical
zero-padded spelling (parity checker + TDS §4). Two live findings shaped
the window discipline, both firing the then-existing per-peer
connect-drift rule on the benign window (both superseded for gate purposes
by the Base-only redesign — the filters stay as window hygiene and honest
history):
- AF_UNIX local namespace IPC (the worker-uid NSS connects to
  /var/run/nscd/socket the M11 attribution fragment surfaces, first
  observed live run 47199515904) is FILTERED OUT at capture (run
  47205826265, the first run where the benign live gate executed — in M10
  its silence was vacuous because the inert exe-scoped fragment tagged
  nothing): the pre-Base-only connect-decoder treated an AF_UNIX saddr as
  a srcip outside the egress CDB.
- the runner kernel emits AF_INET SOCKADDR saddr= with NON-ZERO sockaddr_in
  padding (uninitialized sin_zero memory): a declared upstream connect
  reads saddr=02001F900A606428<garbage>, which was not an egress CDB key
  (the keys were the zero-padded 32-hex and truncated 16-hex spellings),
  so the DECLARED peer itself fired the then-existing connect-drift rule
  even with the AF_UNIX legs already filtered (run 47207091721). The
  harness normalizes every AF_INET sockaddr to the canonical zero-padded
  spelling at capture — address and port preserved byte-for-byte, only
  the non-semantic padding rewritten.
The safety loop and parity checker fail loudly on any AF_UNIX in a window
and on any non-canonical saddr spelling (exact match, not prefix). The
sin_zero finding fed the upstream saddr-observability census
([SBoB #50](https://github.com/DevelApp-ai/Software-Bill-of-Behavior/issues/50)):
the exact-spelling egress CDB model was fragile against real-kernel padding
garbage AND unobservable in the joined production event — the landed
Base-only redesign (upstream PR #53) is the census-driven answer: the
egress base alerts on the keyed connect event itself.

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
2. **delta-7 analog — the harness side closed by M11, the production gap
   stated honestly.** exe-scoped audit keys cannot tag the containerized
   nginx worker observed node-side (overlay2 exe resolution), so the
   worker-scope rules were originally proven only on the recorded corpus
   while the live behaviors were proven by side effects. M11 (issue #25)
   landed container-aware attribution on the node-side observer
   (docs/nginx2root/container-attribution.md): a HARNESS-OWNED attribution
   fragment (euid-scoped, NO exe filter, reusing the workload bundle keys so
   the transpiled Wazuh rules fire on the live records) tags the worker's
   live syscalls, and check_attribution.py proves every tagged record
   belongs to THIS container (pid-namespace procmap sampled live +
   pid-chain walk through the window's own exec records). The worker-scope
   rules now fire LIVE: 100411 (shell spawn), 100421 + overlay 100401
   (recon), 100430 (C2, event-level egress base), in both sctp module
   states. The host-scope
   escape-sim legs are tagged live by WINDOW-SCOPED euid rules (loaded only
   for the escape window; the live escape gate replays the captured window:
   100511/100521/100501 + sustained children). exe-scoped host rules were
   attempted live and are INERT on this runner kernel: exe-only diag rules
   loaded res=1 but matched ZERO real syscalls across three runs
   (47201875828/47203508132/47204555269 — they emitted only their own
   CONFIG_CHANGE add/remove records, which also carry the keys and initially
   misled the counts) while euid-only rules matched 28 execve / 911 openat.
   This extends the M9 finding-2 boundary to the host vantage: exe-scoped
   attribution is unprovable live on this runner in either vantage, an
   honest recorded finding. Tried and rejected/recorded per run: mainline auditctl has no cgroup rule field
   (probe rejects `-F cgroup=`), and the runner kernel has no audit
   containerid (`/proc/self/audit_containerid` absent; the checker reports
   contid= fields as informational if a future runner gains them).
   Residuals: the RULE scope is worker-uid, not container (on a shared node
   any other uid-101 process would also be tagged; per-record attribution is
   observer-side); short-lived drift legs are attributed transitively
   (pid-chain), so a leg whose parent left no tagged record in the window
   fails loudly rather than mis-attributing; the b32 leg of the attribution
   fragment is unproven live (every harness process is x86_64); and the
   SHIPPED exe-scoped bundle alone still cannot tag a containerized worker
   node-side — a container-scoped audit rule backend is upstream SBoB
   toolchain roadmap material, this fragment is the harness proof of what it
   buys.
3. **DNS-blind egress** (TDS §9.3) applies as in the other scenarios; the
   fixture uses numeric literals, so no resolver leg exists here.
4. **Cross-bundle shadowing — root-caused upstream and fixed (M12, issue
   #26).** The M9 finding: with both workload bundles (slots 4 and 5)
   installed on one wazuh-manager, the opens base rules matched on record
   type rather than audit key, so the lowest-slot open rule shadowed the
   host one (run 44833195857); the egress base had the same class even
   though the M9 corpus never hit it. Root cause and fix live upstream:
   [Software-Bill-of-Behavior#50](https://github.com/DevelApp-ai/Software-Bill-of-Behavior/issues/50)
   (the reassembly-lab census + decision), PR #52 (key-scoped bases, merged
   by Lars) and PR #53 (Egress leg Base-only, squash `e0271464` — this
   lane's pin since M12). Consequences landed here: every base matches its
   workload's audit key, so both bundles coexist in ONE manager — the
   host-only swap workaround is RETIRED and all gates including both
   escape gates run against the both-bundles ruleset; the egress leg is
   event-level (rule 100430 alerts on every sbob-connect event, declared
   or not — benign-allowed in the gates, the upstream benignAllowedIds
   analog); and a cross-bundle regression guard replays synthetic joined open +
   connect events under each slot’s key against the both-bundles manager
   each run, asserting per-slot rule resolution with zero cross-slot
   firing, so a future slot-6+ bundle cannot reintroduce shadowing
   silently. Residual, stated honestly: the joined-replay shape (records
   grouped per audit serial) matches the production agent event, and
   coexistence is proven for the slot-4/slot-5 pair the guard exercises —
   it does NOT
   prove an arbitrary future bundle is well-formed, only that the
   guard fails loudly if its rules shadow (the upstream fail-closed
   multi-bundle lint remains a tracked decision item on #50).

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

Recorded lane finding (M9, since FIXED — see committed finding 4): with both
bundles installed, the opens base rules matched on record type (not key), so
the lowest-slot open rule shadowed the host one — the escape gate therefore
ran against the host-only ruleset (production shape: one workload's rules per
agent group) until M12. Lane iterations recorded:
44833195857 / 44833913061 (shadowing, then the flattened sbob_* rule
filename in the swap) / 44834477759 (M9 fully green incl. live 100460) /
47067163973 (M10 increment 2, first-run green). Local pre-push proof: both
workloads transpile at pin d9604a73 with the expected rule ids incl. 100465;
harness scripts syntax-checked; selector + checker proven against synthetic
sctp-socket records (positive, wrong-uid negative, committed-corpus
regression). -->

<!-- M11 STAMP: recorded from the lane's fully green run with the
     container-attribution fragment loaded —
     https://github.com/DevelApp-ai/SBOB-Examples/actions/runs/47224496594
     (nginx-detection, PR #31, job 144675089731, 3m33s, success): the M11
     gates all green on the first merged-state run —
| gate | verdict | detail |
|------|---------|--------|
| workload capture + attribution pre-checks | PASS | b1/b2/b5 legs tagged by the attribution fragment (workload keys, uid 101); side effects present; benign drift-free |
| M11 attribution check (pid-ns procmap + pid-chain) | PASS | every tagged record in both window pairs attributed to THIS container; the three worker legs each proven attributed |
| live drift window | PASS | worker legs fire LIVE: 100411 + 100421 + 100431 + overlay 100401 (pre-M12 pin: per-peer connect drift), 100460 + 100465 on the fresh-host branch |
| live escape window | PASS | escape-sim legs tagged live by window-scoped euid rules; 100511 + 100521 + overlay 100501 + sustained 100512/100522 fire LIVE |
| mechanism probes (recorded per run) | PASS | auditctl rejects `-F cgroup=` (no cgroup rule field on mainline); `/proc/self/audit_containerid` absent on the runner kernel — observer-side pid-namespace attribution is the landed mechanism |
Three diagnostic runs recorded the exe-vs-euid filter isolation on this
runner kernel (47201875828 / 47203508132 / 47204555269: exe-only rules
loaded res=1 but matched ZERO real syscalls; euid-only rules matched 28
execve / 911 openat) and two benign-window connect findings
(47205826265 AF_UNIX, 47207091721 sin_zero padding, both at the pre-Base-only
pin) — all recorded in the harness comments and committed finding 2. -->

<!-- M12 STAMP: recorded from the lane's fully green run
     https://github.com/DevelApp-ai/SBOB-Examples/actions/runs/47506150328
     (nginx-detection, PR #33 — M12, pin e0271464):
| gate | verdict | detail |
|------|---------|--------|
| corpus-benign (--allow 100430) | PASS | zero disallowed alerts across 8 passes; the event-level egress base alerts on the declared connect and is allow-listed (Base-only, upstream #50) |
| corpus-drift (worker, joined events) | PASS | 100411 + 100421 + 100430 + overlay 100401 + 100460 fired; sustained 100412/100422 fired; 100465 honestly absent (recorded M9 corpus predates the key) |
| live gates (fresh + already-loaded windows) | PASS | worker legs + sctp signatures fire live with joined replay (100430 replacing 100431; 100432 dropped — removed upstream) |
| cross-bundle regression guard (M12) | PASS | BOTH bundles installed: worker open -> 100421 (host silent), host open -> 100521 (worker silent), worker connect -> 100430 (host silent), host connect -> 100533 (worker silent) — no lowest-slot shadowing; the node-host egress base resolves at band offset 33 (lane-measured) |
| corpus-escape + live escape (both-bundles ruleset, host-only swap RETIRED) | PASS | 100511 + 100521 + overlay 100501 fired with BOTH slots installed; sustained 100512/100522 fired |

The host-only ruleset swap is retired: the escape gate proves the host rules
resolve on the same manager that carries the worker bundle.

Delivery history (recorded honestly): a parallel M12 track (PR #32, branch
m12-cross-bundle-shadowing) reached a green run at the same pin
(47494122588) with a registry-driven all-slots guard and was superseded by
PR #33. Its three root-caused flake iterations are recorded here because the
first is real in THIS lane too and is fixed by this follow-up: run 47491957859
(capture window bounds at ns precision vs ms-truncated audit stamps silently
cut the window-head records, breaking the pid-chain attribution walk — fixed
with %3N-aligned bounds in run-behaviors.sh), run 47492813587 (docker-exec
SIGPIPE under `set -o pipefail` flipped a clean ruleset reload into a false
"analysisd NOT running" — a CI-authoring lesson, not reachable in this lane's
shape), run 47493407038 (the logtest verdict reports the highest-LEVEL winner
per event, so a sensitive-file overlay structurally hides its L9 drift
parent — this lane's guard avoids the class with neutral-path synthetic
events).
-->


Lane artifacts on every run: `nginx2root-telemetry` (transpile logs, build
log, workload run logs, escape-sim + escape-capture logs, parity checks, the
M11 attribution check + pid-namespace procmap, captured windows incl. the
window-scoped euid-tagged escape window, gate logs incl. the M12
cross-bundle guard log).
