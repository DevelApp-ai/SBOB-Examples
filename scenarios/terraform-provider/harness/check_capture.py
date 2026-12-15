#!/usr/bin/env python3
"""SBOB-EXAMPLES DEMO WATERMARK — scenario F harness: capture parity checker.

Demo reconstruction, loopback-only stand-ins (TDS §4). Grounding:
HCSEC-2026-64 + the July 2026 trojanized terraform-provider-awsbeta campaign.

Runs on the CI runner (stdlib only) against the two captured telemetry
windows BEFORE any replay, asserting:

  safety  every SOCKADDR in both windows decodes to loopback (127.0.0.1) —
          the scenario-F TDS §4 hard rule: no socket in this demo ever leaves
          the container (the provider comes from a filesystem mirror, so even
          benign init makes zero network connections)
  shape   record types and auditd field shapes match the corpora
          (SYSCALL/EXECVE/PATH/SOCKADDR, key=, exe=, saddr=)
  benign  negative legs only: NO /root/.aws/ reads, NO /proc/<pid>/environ
          sweep, NO connect key, and a non-empty /workspace/ window. A
          path-by-path "declared-only" assertion is impossible here: the
          audit fragment's exe= mark tags the WHOLE terraform/plugin process,
          so the window also contains runtime opens (ld.so.cache, locale,
          ...) that the contract does not list; the authoritative benign
          purity check is the live replay gate, which asserts ZERO alerts on
          this window (drift fires rule-side on the undeclared sensitive
          overlay, not on every runtime open)
  drift   the stealer legs MUST be present: an open of /root/.aws/credentials,
          a /proc/<pid>/environ sweep, and a connect to the loopback sink
          127.0.0.1:8443

Exit 0 = parity OK; exit 1 with diagnostics = fail loudly.

Usage: check_capture.py <benign.audit> <drift.audit>
"""

from __future__ import annotations

import re
import sys

DECLARED_OPEN_PREFIXES = (
    "/workspace/",
    "/etc/resolv.conf",
    "/root/.terraformrc",
    "/root/.terraform.d/credentials.tfrc",
    "/sys/kernel/mm/transparent_hugepage/hpage_pmd_size",
)
WORKLOAD_KEYS = (
    "sbob-exec-terraform-cli",
    "sbob-open-terraform-cli",
    "sbob-connect-terraform-cli",
)
SINK = ("127.0.0.1", 8443)

AUDIT_FIELD = re.compile(r'\b(\w+)=("[^"]*"|\S+)')


def fields(line: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for key, val in AUDIT_FIELD.findall(line):
        if key not in out:
            out[key] = val.strip('"')
    return out


def load(path: str) -> list[str]:
    with open(path, encoding="utf-8", errors="replace") as fh:
        return [ln.rstrip("\n") for ln in fh if ln.strip() and not ln.lstrip().startswith("#")]


def decode_saddr(hexstr: str) -> tuple[str, int] | None:
    try:
        b = bytes.fromhex(hexstr)
    except ValueError:
        return None
    if len(b) < 8 or b[0:2] != b"\x02\x00":  # AF_INET
        return None
    port = (b[2] << 8) | b[3]
    ip = ".".join(str(x) for x in b[4:8])
    return ip, port


def check(path: str, expect_drift: bool) -> list[str]:
    lines = load(path)
    syscalls = [ln for ln in lines if ln.startswith("type=SYSCALL")]
    paths = [ln for ln in lines if ln.startswith("type=PATH")]
    sockaddrs = [ln for ln in lines if ln.startswith("type=SOCKADDR")]
    problems: list[str] = []

    for ln in sockaddrs:
        dec = decode_saddr(fields(ln).get("saddr", ""))
        if dec is None:
            continue
        if dec[0] != "127.0.0.1":
            problems.append(f"{path}: non-loopback socket {dec[0]}:{dec[1]}: {ln}")

    for ln in syscalls:
        k = fields(ln).get("key", "")
        if k and k not in WORKLOAD_KEYS and k.startswith("sbob-"):
            problems.append(f"{path}: unexpected sbob key {k}: {ln}")

    path_names = [fields(ln).get("name", "") for ln in paths]

    if expect_drift:
        if not any(n == "/root/.aws/credentials" for n in path_names):
            problems.append(f"{path}: no open of /root/.aws/credentials (opens-drift leg 100721)")
        if not any(re.match(r"^/proc/[0-9]+/environ$", n) for n in path_names):
            problems.append(f"{path}: no /proc/<pid>/environ sweep (opens-drift leg)")
        if not any(decode_saddr(fields(ln).get("saddr", "")) == SINK for ln in sockaddrs):
            problems.append(f"{path}: no connect to loopback sink 127.0.0.1:8443 (egress-base leg 100730)")
    else:
        for n in path_names:
            if n.startswith("/root/.aws/") or re.match(r"^/proc/[0-9]+/environ$", n):
                problems.append(f"{path}: benign window reads credential/env path {n}")
        if any(fields(ln).get("key", "").startswith("sbob-connect") for ln in syscalls):
            problems.append(f"{path}: connect key in benign window")
        if not any(n.startswith("/workspace/") for n in path_names):
            problems.append(f"{path}: benign window has no /workspace/ open (capture empty?)")
        runtime = sum(1 for n in path_names if not n.startswith(DECLARED_OPEN_PREFIXES))
        print(f"  note: {runtime} runtime opens outside the declared prefixes "
              f"(tagged by the exe= mark; filtered rule-side, live gate asserts zero alerts)")

    print(f"== {path} ==")
    print(f"  records: {len(lines)} (SYSCALL {len(syscalls)}, PATH {len(paths)}, SOCKADDR {len(sockaddrs)})")
    keys: dict[str, int] = {}
    for ln in syscalls:
        k = fields(ln).get("key", "?")
        keys[k] = keys.get(k, 0) + 1
    for k in sorted(keys):
        print(f"  key {k}: {keys[k]}")
    for ln in sockaddrs:
        dec = decode_saddr(fields(ln).get("saddr", ""))
        if dec:
            print(f"  socket dst {dec[0]}:{dec[1]}")
    for p in problems:
        print(f"  PROBLEM {p}")
    return problems


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    problems = check(sys.argv[1], expect_drift=False) + check(sys.argv[2], expect_drift=True)
    if problems:
        print(f"FAIL: {len(problems)} capture parity problem(s)")
        return 1
    print("PASS: capture parity + safety (drift legs present; benign negative legs clean; loopback-only sockets)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
