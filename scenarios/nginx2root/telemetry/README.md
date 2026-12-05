# Scenario D telemetry contract

SBOB-EXAMPLES DEMO WATERMARK — recorded harness corpus for scenario D
(NGINX2Root, issue #15), in the SBoB repo's `test/corpus/php-*.audit` record
shape (SYSCALL + EXECVE/PATH/SOCKADDR aux records per event, serial-grouped).

| file | scope | content |
|---|---|---|
| `nginx-benign.audit` | worker (slot 4) | one benign request round: `/etc/nginx/nginx.conf` read, `/var/www/html/index.html` read, `/var/log/nginx/access.log` create, `/etc/resolv.conf` read, declared upstream connect `10.96.100.40:8080` (saddr `02001F900A606428`) |
| `nginx-drift.audit` | worker + host signature | the post-RCE chain: `/bin/sh` execve (100411), `/etc/passwd` + `/etc/shadow` opens (100421 + overlay 100401), sctp autoload `init_module` as uid-0 modprobe with node-scoped key `sbob-module-load` (100460), C2 stand-in connect `127.0.0.1:4446` (saddr `0200115E7F000001`, event-level egress base 100430 — the per-peer drift chain 100431/100432 is removed upstream, Base-only [SBoB #50](https://github.com/DevelApp-ai/Software-Bill-of-Behavior/issues/50)/PR #53) |
| `host-escape.audit` | host (slot 5) | the post-LPE phase: root `/bin/sh` execve (100511), uid-0 reads of `/etc/passwd` / `/etc/shadow` (100521 + overlay 100501) |

M10 note: this recorded corpus predates the sctp-socket signature (SBoB (6,5),
pin `d9604a73`) — the drift window carries the module-load record but no keyed
socket record, so rule 100465 is asserted ABSENT on the corpus replay (honest
recorded-vs-live boundary) and proven LIVE in both sctp module states by the
lane's live gates. Per-run captured windows (which do carry
`key="sbob-sctp-socket"`) land in the `nginx2root-telemetry` CI artifact.

M11 note: the recorded corpus also predates the harness container-attribution
fragment (euid-scoped, no exe filter, issue #25) — its windows carry the
workload keys on exe="/usr/sbin/nginx" records (the corpus's synthetic shape),
while the LIVE captured windows carry the same keys on the real post-RCE leg
processes (setpriv/sh/python3, uid 101) plus, since M11, the containerized
workers' declared benign opens. Per-run live artifacts additionally include
the pid-namespace procmap (`m11-procmap.txt`) and the exe-tagged escape window
(`escape-live.audit`); the live attribution proof is
`harness/check_attribution.py` (see docs/nginx2root/container-attribution.md).

M12 note: at the pre-M12 pin the corpus replayed per-line and the opens/egress
bases routed on record type; at pin `e0271464` the bases are KEY-scoped
(upstream PR #52/#53) and the harness replays records as JOINED per-serial
multi-line events (the production agent shape) — the key-scoped bases decode
`audit.key` + `audit.file.name` from the joined event. The benign window's
declared upstream connect fires the event-level egress base 100430 (level 3),
which the gates treat as benign-allowed (the upstream `benignAllowedIds`
analog); every other alert fails the benign gates.
