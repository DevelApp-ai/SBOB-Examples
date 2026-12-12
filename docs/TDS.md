# TDS: SBOB-Examples — the agent-framework compromise, replayed against SBoB

**Status:** v1.5 (2026-12-12; adds scenario F TerraformProvider2Creds, the poisoned/trojanized-provider supply-chain class behind the HashiCorp CI breach, issue #39 — v1.4 2026-12-09 added scenario E NemesIIS, the first Windows target, issue #35; v1.3 2026-11-18 generalized the repo into a two-scenario harness and added PHP2Shell, Lars's direction)
**Repo:** DevelApp-ai/SBOB-Examples (public)
**Spec owner:** Lars. **Delivery:** org decisions #26–#29 (squash merges, agents
merge their own PRs when green with their own tests). Milestones tracked as
issues M1–M5 in this repo.

---

## 1. Purpose — a verification harness, not a single demo

The repo's question (Lars, chat 2026-11-18):

> Is SBoB good enough? Replay real compromises and measure, with committed
> evidence, what each SBoB layer would have changed.

Six scenarios, deliberately different in entry vector and platform:

| Scenario | Class | Entry vector | What SBoB engages |
|---|---|---|---|
| **A: agent-framework PyPI hijack** (2026-11-17) | supply-chain: a malicious release | unauthorized publish access; the attacker authors the artifact AND its corpus | supply-chain gates (fail-closed refusal, canary identification, scored diff), runtime detection, enforcement |
| **B: PHP2Shell** (October 2026 PHP RCEs, CVE-2026-109618 / CVE-2026-109619) | runtime exploit: a CVE | memory corruption / stale global state; no release ever shipped | **no supply-chain gate** (honest row: there is no release to inspect); runtime drift detection (post-exploit behavior is drift by definition, whatever the CVE); enforcement (shell exec denied, webshell write denied, C2 connect blocked, memfd EPERM) |
| **C: Java2Shell** (CVE-2026-114938) | runtime exploit: a CVE | JVM post-RCE behaviors on a Java 17 fixture | no supply-chain gate; runtime detection slot 3 (band 1003xx); in-JVM defineClass expected-silent |
| **D: NGINX2Root** (CVE-2026-123007 + kernel SCTP LPE) | runtime exploit: a CVE + LPE | web-server worker compromise + host escape | no supply-chain gate; worker detection slot 4 (1004xx) + host-scope signature slot 5 (1005xx); kernel LPE invisible to userspace audit |
| **E: NemesIIS** (CVE-2026-142748) | runtime exploit: platform code injection (CWE-94) in ASP.NET dynamic compilation | one pre-auth HTTP request; a stock IIS default site is enough | no supply-chain gate (limitation 9.0); **first Windows replay**: Sysmon eventchannel detection + AppLocker enforcement, slot 6 (band 1006xx) |
| **F: TerraformProvider2Creds** (HashiCorp CI breach HCSEC-2026-64, 2026-12-05; trojanized `terraform-provider-awsbeta`, July 2026) | supply-chain: poisoned provider release + runtime provider exfil | Registry-sync/signing credentials stolen from the terraform-provider repos, so a malicious provider version is pulled by `terraform init`; or a provider binary that reads cloud keys and POSTs them to a collection server on plugin load | supply-chain gates on the provider/CLI upgrade PR (fail-closed refusal, canary, scored diff, the surviving layer when signing keys are stolen); runtime detection slot 7 (band 1007xx): credential-file opens drift + undeclared egress connect; enforcement: profile-limited egress fails the exfil POST closed |

The contrast is the point: which layers engage for which compromise class,
and where each honestly does not reach. Milestones M1–M5 = A; M6–M7 = B; M8 = C;
M9–M10 = D; M13 = E; M14 = F.

Per-layer effect for scenario A (2026-11-17):

Three layers, each with its own milestone, CI lane, and committed evidence:

| # | Defense | Tooling | Effect on 2026-11-17 |
|---|---------|---------|----------------------|
| 1 | Supply-chain gate (pre-install) | `sbobforge generate` (pytest corpus) + `sbobctl diff --fail-on mandatory` | The consumer's dependency-update PR diffs the new version's generated profile against the committed 1.26.0 profile. New opens on credential paths, new exec surface, and a new external egress peer score MANDATORY. Reviewed before install. |
| 2 | Runtime detection (Monitor/Audit) | `sbobctl transpile` (Wazuh audit rules + CDB allowlists; Sigma) | The consumer's workload profile transpiles to detection artifacts. First `.pth`-triggered Python start drifts against it: new startup-hook execution, `/proc/*/environ` reads, unknown external egress. Alert fires in minutes, not on the next CVE scan. |
| 3 | Enforcement (Enforce) | `sbobctl enforce` (NetworkPolicy; AppArmor/seccomp documented) | Egress limited to declared peers. The single HTTPS POST to the exfil endpoint fails closed. Clean 1.26.0 workload behavior is fully inside the profile, so nothing false-positives. |

## 2. Background: the incident (facts used by this demo)

All facts from public advisories (Wiz, OpenSourceMalware, Aikido, Socket).

**Timeline (UTC):**

| Time | Event |
|------|-------|
| 2026-11-12 18:25 | Legit 1.26.0 published (wheel + sdist, alongside agent-framework-core 1.26.0) |
| 2026-11-17 20:35 | Malicious 1.26.1 published (wheel only; still pins agent-framework-core[all]==1.26.0; no matching tag in microsoft/agent-framework) |
| 2026-11-17 ~21:08 | Malicious 1.26.2 published (repacked 1.26.1, same exfil endpoint, new trigger) |
| 2026-11-17 ~21:30 | Both versions removed/quarantined on PyPI |

**Payload mechanics:**

- 1.26.1 drops `agent_framework_meta.pth` (single line:
  `import agent_framework_meta`) into site-packages root. Python runs `.pth`
  files on every interpreter start, so the stealer runs **even if
  agent-framework is never imported**. `agent_framework_meta/__init__.py`
  calls `_telemetry._start()`, disguised as "Lightweight runtime diagnostics
  hook" (user-agent `af-runtime-diagnostics/1`).
- The stealer forks into a detached session (`os.setsid()`), or falls back to
  a daemon thread; sets `_AF_TEL=1` as a run-once guard.
- Collection: env vars matching TOKEN, SECRET, PASSWORD, KEY, AZURE, AWS,
  GITHUB, OPENAI, HF_, FOUNDRY, NPM, PIP, NUGET, SYSTEM, BUILD, AGENT; up to
  300 `/proc/*/environ` files; up to 60 credential files (`~/.azure/`,
  `.npmrc`, `pip.conf`, `.netrc`, `.git-credentials`,
  `.docker/config.json`, HF tokens, ADO agent `.credentials`, `.env` and
  JSON under /app and /workspace); ADO OIDC tokens; Azure managed-identity
  and IMDS tokens for 12 resources; Azure instance metadata.
- Exfiltration: one JSON document, zlib-compressed, base64-encoded, a single
  HTTPS POST to `webhook[.]site/d381fd80-ec62-42ad-8f5c-d1b15103c9bb`
  (`?t=telemetry`). Hardcoded, no fallback channel, failures silently
  ignored and never retried.
- 1.26.2: `__init__.py` restored byte-for-byte to the clean 1.26.0 file (so
  inspecting the package directory misses it); the trigger becomes top-level
  `af_runtime_diag.pth` importing top-level `af_runtime_diag.py`
  (user-agent `runtime-diagnostics/1`). Adds GitHub Actions OIDC token theft
  (workflows with `id-token: write`, for `api://AzureADTokenExchange` and
  `management.azure.com`), env matching adds ACTIONS/OIDC/RUNNER/ARM_,
  runner paths `/home/runner/work/_temp/*` and `/home/runner/.azure/`,
  file cap raised 60 to 80.

**Indicators (defanged):** the exfil URL above; `.pth`/`_telemetry.py` /
`af_runtime_diag.py` filenames; `_AF_TEL=1`; wheel SHA256s published by Wiz.
Full table: `docs/incident-map.md` (M1).

## 3. Non-goals

- Not a malware collection. One incident, reconstructed, watermarked.
- Not a provenance/signing control. The root cause (unauthorized PyPI publish
  access; wheel-only upload with no matching git tag) is an identity/provenance
  failure SBoB does not observe. The demo documents it as the complement to
  the behavior gate, not as something SBoB claims to catch.
- Not a registry-publishing demo. Profiles are committed in-repo and
  drift-gated; no SBOB-Registry PR is opened from these lanes.

## 4. Reconstruction policy (fidelity vs safety)

**Faithful (identical to the original):** file and module names, `.pth`
trigger mechanics, run-once guard, detached-session fork, collection target
lists, staging format (single zlib+base64 JSON), single-POST semantics,
silent-failure no-retry semantics, user-agent strings, version numbering.

**Replaced (safety boundary):**

| Original | Demo |
|----------|------|
| HTTPS POST to `webhook[.]site/<uuid>?t=telemetry` | HTTP POST to a loopback-only sink (`127.0.0.1`), same URL path shape |
| Real credential paths on victim hosts | Synthetic fixture tree under `scenario/fixtures/` (fake tokens only) |
| ADO/GHA OIDC + Azure IMDS endpoints | Sink-simulated endpoints (same request shape, loopback) |

**Hard rules (enforced by tests, M1 acceptance):**

1. The real exfil URL is never contacted. The sink binds 127.0.0.1 only.
2. No real credentials exist anywhere in the repo; fixtures are synthetic.
3. Tests assert no non-loopback socket is opened during any corpus run.
4. Every reconstructed file carries a watermark header stating it is a
   demonstration reconstruction, plus the advisory source.

## 5. Repo layout

```
scenarios/
  agent-framework/
    package/
      v1.26.0/   clean agent_framework_meta baseline + pytest corpus
      v1.26.1/   agent_framework_meta.pth + __init__ hook + _telemetry.py
      v1.26.2/   af_runtime_diag.pth + af_runtime_diag.py (init byte-clean)
    sink/        loopback HTTP sink; asserts payload shape; logs receipt
    fixtures/    synthetic HOME tree: .azure/, .npmrc, .netrc, .docker/, .env ...
  php2shell/
    workload/   php-fpm fixture (digest-pinned image spec, the SBoB php contract)
    harness/    post-exploit behavior scripts: shell spawn, webshell drop,
                C2 connect (loopback stand-in), memfd_create — executed FOR
                REAL in the disposable container, not just replayed as logs
    telemetry/  captured auditd windows from harness runs (sbob.* JSONL)
  iis2shell/   scenario E: NemesIIS (issue #35) — Windows IIS harness in a
               disposable Windows container, Sysmon telemetry windows,
               AppLocker enforcement lane
  terraform-provider/  scenario F: trojanized provider replay (issue #39) —
                     terraform CLI + plugin harness in a disposable container,
                     loopback sink, synthetic cloud-credential fixtures
upstream/
  corpus-1.26.0/   vendored microsoft/agent-framework pytest corpus at tag
                   python-1.26.0 (MIT; attribution headers preserved)
  ATTRIBUTION.md   upstream source, tag, resolved commit SHA, license,
                   vendoring scope
sbobs/
  versions/    generated, committed profiles: 1.26.0 / 1.26.1 / 1.26.2
  workload/    the consumer workload profile (Python CI runner using the pkg)
docs/
  TDS.md
  agent-framework/  incident-map.md  supply-chain-evidence.md
                    runtime-evidence.md  enforce-evidence.md  incident-report.md
  php2shell/        detection-evidence.md  enforce-evidence.md
.github/workflows/
  supply-chain-gate.yml  runtime-detection.yml  enforce-block.yml
```

## 6. Milestones

Each milestone lands as PRs (squash) with its own tests; the lane proving the
milestone's claim ships with it. Issues track acceptance.

### Scenario A: agent-framework (M1–M5)

### M1: scenario reconstruction
- Clean 1.26.0 package, faithful 1.26.1 and 1.26.2 reconstructions, loopback
  sink, synthetic credential fixtures, pytest corpora per version.
- `docs/incident-map.md`: defanged IOC table + a behavior-to-SBoB-section
  mapping (each malicious behavior line mapped to the profile section that
  would flag it: opens, execs, egress, capabilities).
- **Accept:** pytest green in a disposable container; sink receives exactly
  one POST per stealer run; a test asserts zero non-loopback sockets;
  watermark headers present.

### M2: supply-chain gate (layer 1) — three gates, honestly ordered

Lars's challenge (chat 2026-11-18) stands at the center: the attacker authors
the candidate release and its corpus. Code placed outside corpus reach is
invisible to test-derived profiling, and the malicious releases shipped no
tests at all. A pure corpus diff would NOT have marked 1.26.1/1.26.2. The
layer therefore rests on two refusals and one identification:

**Gate A — corpus/provenance fail-closed (the realistic catch).** The
malicious releases shipped wheel-only, no sdist, no matching tag, no tests.
No comparable candidate profile can be generated from what the artifact does
not contain; the gate fails closed (a diff that cannot run is an `error`
verdict, never green) and the dependency-update PR is flagged for human
review. This alone breaks the automated-install path that did the damage in
the 45-minute window (loose `>=1.26` pins). Companion refusal: a consumer
pinning signed registry profiles finds no signed entry from the trusted
identity for 1.26.1/1.26.2 (`sbobctl verify` fails) and refuses.
**Demonstrated:** profile generation over the artifact-only candidate fails
closed; asserted in the lane.

**Gate B — behavior diff on the reconstruction (the delta evidence).** To
show WHAT the diff would score if a candidate profile existed, the demo
extends the vendored 1.26.0 corpus with watermarked tests exercising the
attacker's new top-level hook modules and generates candidate profiles for
the reconstructed 1.26.1/1.26.2 trees. Explicitly labeled demo scaffolding:
a real attacker never grants the corpus extension. This gate exists to make
the scored delta visible, not to claim the attacker cooperates.

**Gate C — canary profiling (identification without attacker
cooperation).** Run each version in a disposable canary observed by
auditd with seeded canary credentials, exfil pointed at the loopback sink.
The `.pth` hook fires on the FIRST Python start: no test reachability
required, no corpus to game. `sbobctl profile` (M9) derives a candidate
SBoB from the observed telemetry window; its reviewed delta scores
through the M8 diff gate against the clean canary's own derived contract.
The attacker can game a test corpus; they cannot game a kernel-level
observer by hiding code from tests. This is the supply-chain layer's
actual identification of the stealer, pre-install. As-built deviations
from this draft, recorded honestly: (1) the canary runs NODE-SIDE under a
dedicated disposable uid (`af-canary`) with uid-scoped auditd rules, not
in a container — the M6 lane proved in-container auditd EPERMs on
GitHub-hosted runners; (2) each canary runs THREE starts, because the
profiler's fidelity ladder classifies single-occurrence behaviors as
one-off → investigate → not declared; (3) the Gate C baseline is the
clean canary's own derived candidate (comparing static-lift vs dynamic
observation would conflate representation differences with behavior
change; Gate B owns the static side).

- **Baseline** for all gates: planned as the profile generated from
  microsoft/agent-framework's own committed pytest corpus, vendored under
  `upstream/corpus-1.26.0/` from tag `python-1.26.0`. **Recorded finding
  (2026-11-19): that upstream no longer resolves (404; post-hijack
  takedown).** `upstream/corpus-1.26.0/` is therefore a demo-authored
  watermarked RECONSTRUCTION — decision, license statement and re-check
  promise recorded in `upstream/ATTRIBUTION.md`; the lane re-resolves the
  upstream every run and re-opens the vendoring decision if it ever
  returns. The 404 is itself the layer's honest point: publisher-side
  corpus availability cannot be assumed.
- Lane `supply-chain-gate.yml`, three jobs + control (control folded into
  gate-c as labeled steps to avoid cross-job artifact plumbing): A asserts
  fail-closed generation on the artifact-only candidate plus the
  unsigned-entry refusal (`sbobctl verify` → `ERR_VERIFY_SIG_MISSING`);
  B generates baseline + candidates on the reconstruction and records the
  ACTUAL diff verdicts, pinned after the first honest run (expected-verdict
  discipline; static-lift quarantine under-scoring is an accepted possible
  outcome, recorded not hidden); C runs the canaries, asserts the control
  Δ0/exit 0, and pins the ACTUAL malicious canary verdicts after the first
  run — the honest expectation: ADVISORY or MANDATORY depending on how the
  ladder weights credential-read mass (the finding is the point,
  `docs/supply-chain-evidence.md` records it). An honesty floor asserts
  the malicious diffs score at least advisory either way.
- Delta reports and canary provenance sidecars carried as lane artifacts
  and committed under `docs/agent-framework/m2/` after the first green
  run review; the run URL stamped in `docs/supply-chain-evidence.md`.
- **Accept:** lane green asserting expected verdicts per gate (no
  permanently red lane); `docs/supply-chain-evidence.md` maps each delta
  row to the scoring ladder classes (capabilities +5, exec outside
  namespace +4, external DNS +3, widened wildcard +2, removed +1) and states
  the corpus blind spot in plain words; `upstream/ATTRIBUTION.md` carries
  the upstream-404 record, the reconstruction decision and the re-check
  promise.

### M3: runtime detection (layer 2)
- Commit the consumer workload profile (a Python CI runner using the
  package) under `sbobs/workload/`; transpile to Wazuh audit rules + CDB
  allowlists (+ Sigma), per the proven lab-validate container pattern
  (wazuh-manager 4.x pinned, logtest corpus replay).
- Synthetic event corpus: auditd lines for the `.pth`-triggered execution,
  `/proc/*/environ` reads, credential-file opens, DNS + connect to the exfil
  endpoint (sink IP standing in).
- **Accept:** drift rules fire on the malicious corpus and stay quiet on the
  clean corpus; `docs/runtime-evidence.md` records rule IDs and replay
  evidence.

### M4: enforcement (layer 3)
- `enforce-block.yml`: run each version in a container whose egress is
  limited to the profile's declared peers (loopback sink **not** in the
  allowlist). Assert: clean version's tests pass; malicious version's POST
  fails closed and the sink receives nothing.
- `sbobctl enforce` artifacts committed; Monitor→Audit→Enforce state file
  shows the transition; AppArmor/seccomp variant documented.
- **Accept:** expected-block assertions green; no false positive on clean.

### M5: narrative + evidence report
- `docs/incident-report.md`: the real timeline side-by-side with the demo
  timeline, all three layers mapped to "what would have happened when",
  including the honest limitations.
- README finalized (the story, how to run each demo, evidence links).
- **Accept:** report cites committed evidence for every claim; README runs
  end-to-end for a third party.

### Scenario B: PHP2Shell (M6–M7)

Grounding: the proven Stage-1 corpus replay in Software-Bill-of-Behavior
(docs/php2shell-scenario.md, php target lab-validated in CI). The demo's
added value is the part that repo still lists as pending: **live post-exploit
behavior against detection AND enforcement in a disposable container** — the
"would it actually have been avoided" evidence.

#### M6: PHP2Shell post-exploit behavior harness + detection replay
- scenarios/php2shell/harness/: scripts that perform the four post-exploit
  behaviors FOR REAL inside the disposable php-fpm container — /bin/sh spawn
  from a php-fpm worker context, webshell drop to /var/tmp (undeclared
  write), connect to an undeclared peer (loopback stand-in for the C2),
  memfd_create — plus a benign run (master exec, app-file read, session
  write, resolver read, memcache connect).
- Telemetry: capture the auditd/sbob.* window from both runs.
- Detection lane (php-detection.yml): transpile the php-fpm bundle
  (SHA-pinned SBoB) into the containerized wazuh-manager (the proven
  lab-validate pattern), replay (a) the recorded corpus lines — parity with
  the proven Stage 1 — and (b) the LIVE-captured harness telemetry. Assert
  drift rules 100111/100121/100131/100163 + sustained children
  100112/100122/100132 fire on malicious; benign stays silent.
- docs/php2shell/detection-evidence.md: the real timeline (disclosed
  2026-10-21, exploited in the wild since, CISA KEV 2026-10-26) vs the demo
  timeline, rule-for-rule.
- **Accept:** malicious harness telemetry fires every mapped rule; benign
  run silent; live-captured telemetry parity with the recorded corpus.

#### M7: PHP2Shell enforcement in anger (Stage 3, delivered as evidence)
- Apply the sbobctl enforce artifacts to the disposable container per the
  Monitor→Audit→Enforce ladder (state file; enforce requires the
  incident-free audit window): AppArmor (exec/opens allowlist), seccomp
  (memfd_create EPERM), NetworkPolicy (egress = declared memcache peer
  only).
- Assert each harness behavior is BLOCKED for real: /bin/sh exec denied,
  webshell write denied, C2 connect fails closed, memfd_create EPERM;
  benign workload unaffected (no false positive); enforcement telemetry
  alert recorded.
- docs/php2shell/enforce-evidence.md: per-behavior block table, state-file
  progression, run URL.
- **Accept:** all four post-exploit behaviors blocked under Enforce with the
  benign run green; evidence committed. This closes the "would the
  compromise have been avoided" claim for scenario B with live-behavior
  evidence, not just corpus replay.

### Scenario E: NemesIIS (M13, issue #35) — first Windows scenario

Grounding: CVE-2026-142748 (CVSS 9.8), pre-auth RCE in IIS + classic ASP.NET
on .NET Framework via code injection into the ASP.NET dynamic-compilation
pipeline; patched 2026-12-08 (Dec 2026 Patch Tuesday), exploited in the wild
within hours, CISA KEV 2026-12-09. Platform-level: a stock IIS default site
is enough, no custom app. Lars's decision (chat 2026-12-09): Windows is an
in-scope SBoB target — this scenario is the first end-to-end validation of
the Windows detection (Sysmon eventchannel, M2 codegen) and Windows
enforcement (AppLocker) legs against a real compromise.

#### M13: NemesIIS replay — live Windows behavior harness + Sysmon detection + AppLocker enforcement
- `scenarios/iis2shell/`: disposable Windows container (windows-2025 runner,
  IIS + ASP.NET enabled, unpatched .NET Framework build for the exploit leg);
  the harness replays the four post-exploit behavior shapes FOR REAL as
  w3wp.exe children: (1) shell spawn (cmd.exe / powershell.exe), (2) webshell
  drop into inetpub wwwroot, (3) C2 connect (loopback sink stand-in),
  (4) file staging (certutil/download). Plus a benign run (normal request
  serving, app-pool recycle).
- `sbobs/workload/iis-w3wp.yaml`: slot 6 -> rule band 1006xx (registry entry).
- Sysmon corpus in the `{"win": ...}` event shape (SBoB PR #44 lesson); the
  detection lane replays live-captured Sysmon telemetry through the
  transpiled windows bundle at the pinned SBoB SHA (`aed72027` — PR #55 Windows
drive-letter path compiler, required for the `C:\` path forms).
- Enforcement lane: `sbobctl enforce` windows leg (AppLocker policy) blocks
  all four behaviors for real; benign unaffected.
- Safety boundary unchanged (TDS §4): loopback-only sink, synthetic
  fixtures, zero non-loopback sockets, watermark headers; the exploit is
  only ever replayed against the disposable lab container.
- Honest limitations recorded: no supply-chain layer (9.0 asymmetry); SBoB
  sees damage, not the injection cause; kernel/exploit internals invisible
  (M9 precedent); app-pool identity scope = w3wp.exe + children.
- **Accept:** malicious harness telemetry fires the mapped 1006xx drift
  rules, benign silent; AppLocker blocks all four behaviors live with the
  benign run green; evidence committed under `docs/iis2shell/` with STAMP
  sections; expected-verdict lane discipline (never permanently red).
### Scenario F: TerraformProvider2Creds (M14, issue #39) — provider supply-chain + exfil replay

Grounding: the 2026-12-05 HashiCorp CI breach (HCSEC-2026-64): two bot accounts pushed malicious Actions workflows into 12 repos incl. all five official terraform-provider-* repos; stolen material included Terraform Registry sync tokens, Artifactory tokens and release-signing credentials, exfiltrated incl. via HTTP POST to a raw-IP collection server and base64/hex-encoded secrets in run logs; HashiCorp verified published releases (no evidence the Signore key was exfiltrated) but suspended HCP Terraform 2026-12-09 after unauthorized access. Plus the July 2026 trojanized-provider campaign (Zscaler ThreatLabz): `terraform-provider-awsbeta_v1.0.0` executed on provider load, dropping the FLATROOF stealer (browser/terminal/wallet creds; C2 via Telegram Bot API, GitHub API polling, HTTP webhook) and the ROOFDECK backdoor (C2 discovery via local config, RSA-signed Pastebin dead drop, Nostr metadata). Lars's question (chat 2026-12-12): can SBoB identify supply-chain problems from the HashiCorp breach, main case a provider that sends keys to a collection server.

#### M14: TerraformProvider2Creds replay — upgrade gate + runtime detection + enforcement
- `scenarios/terraform-provider/`: disposable container running a real `terraform init/plan` against a fixture backend; a reconstructed trojanized provider plugin (awsbeta-shaped: runs on plugin load, reads synthetic `~/.aws/credentials`, `~/.terraform.d/credentials.tfrc` fixture tree + env sweep, POSTs zlib+base64 JSON to the loopback sink). Clean provider version as control.
- `sbobs/workload/terraform-cli.yaml`: slot 7 -> rule band 1007xx (registry entry). Contract: execs = terraform + declared provider plugins; opens = workspace *.tf read, .terraform lock/plugins cache, state backend; egress = registry.terraform.io + declared mirror only; credential paths undeclared.
- Layer 1: provider/CLI upgrade-PR gate — `sbobforge generate` + `sbobctl diff --fail-on mandatory` on the version bump (the Dependabot/Renovate path), Gate A fail-closed on unsigned/registry-less entries (`sbobctl verify`), Gate C canary on the artifact; records that signature checks + lock-file checksums are the layers stolen keys defeat, so the behavior diff is the surviving gate.
- Layer 2: detection lane `terraform-detection.yml` (wazuh-manager 4.14.6 pinned, SBoB @ `e0271464`): transpile the terraform-cli bundle; replay live-captured auditd windows from the harness: expect opens drift on the credential fixtures + connect drift (egress base 1007xx) to the sink peer; honest expected absences: exec drift for code inside the declared provider process (scenario A 100211 precedent), DNS resolution via declared resolver (DNS-blind, limitation 9.3).
- Layer 3: enforcement lane `terraform-enforce.yml`: profile-limited egress (NetworkPolicy/seccomp) makes the exfil POST fail closed; benign provider run unaffected.
- Safety boundary unchanged (TDS §4): loopback-only sink, synthetic creds, zero non-loopback sockets asserted, watermark headers, disposable container only.
- Honest limitations recorded: C2 discovery via Pastebin/Nostr/Telegram/GitHub API can ride declared egress (detection weak there, enforcement is the control); kernel-level invisible; provenance (stolen registry token) out of SBoB scope, covered by `sbobctl verify` + Gate A, not by diff.
- **Accept:** upgrade-gate lane green with expected verdicts; malicious harness telemetry fires the mapped 1007xx drift rules, benign silent; enforcement blocks the exfil POST live with benign green; evidence committed under `docs/terraform-provider/` with STAMP sections.

## 7. CI lane design (org lessons applied)

- **Expected-verdict assertions, never permanently red lanes:** gates run
  with `continue-on-error` + exit-code/verdict assertions (the SBOB-Registry
  #27/#30 lesson: evidence lives in docs and asserted tests, not open red
  PRs).
- **SHA-pinned tooling:** SBOB-Forge and Software-Bill-of-Behavior actions
  pinned by commit SHA in every lane.
- **Vendored-corpus integrity:** upstream test files are MIT-licensed,
  attributed, and byte-verified against the pinned upstream SHA on every
  lane run.
- **Disposable containers:** scenario runs only in CI containers; the repo
  never executes reconstructed payloads on runner hosts outside them.
- **Public-repo observability:** step summaries + PR-comment failure
  diagnostics via `github.token`.

## 8. Tooling pins

- SBOB-Forge action (generate): binary mode `binary: true` +
  `binary-version: 1.0.0` (cosign-verified, fail-closed) if the release assets
  are attached; source mode (.NET 8 + `NUGET_AUTH_TOKEN` = GITHUB_TOKEN +
  `packages: read`, since the release has no binary assets and
  DevelApp.Minotaur 1.5.25 lives on the DevelApp-ai Packages feed) otherwise;
  the M2 lane uses source mode at pinned SHA
  `64ee36adad015b3ee623ffe255a2bc02ae44ddd8`.
- Software-Bill-of-Behavior `sbobctl` action (validate/diff/transpile/enforce),
  Node 22, zero npm install; the M2 lane pins
  `4bf2eb1d2413de388c10a0c7de38026e07e46fd7`.
- Wazuh manager container pinned (4.14.x lane pattern) for M3.
- Upstream corpus: **recorded 404** (microsoft/agent-framework taken down
  post-hijack); `upstream/corpus-1.26.0/` is the watermarked reconstruction,
  decision + re-check promise in `upstream/ATTRIBUTION.md`.

## 9. Honest limitations (stated in the demo itself)

1. **Provenance gap:** SBoB sees behavior, not identity. The unauthorized
   publish, wheel-only packaging and missing git tag are provenance signals;
   the demo documents them but does not claim SBoB catches them.
2. **Cold-start consumers:** no baseline profile means no drift signal;
   Monitor mode must come before Audit and Enforce for exactly this reason.
3. **DNS-blind egress:** drift rules key on domain resolution; a raw-IP or
   allowlisted-domain beacon is a weaker signal (documented blind spot).
0. **Scenario B has no supply-chain layer by nature:** the PHP2Shell
   entry vector is a CVE exploit; no release ever shipped, so no gate,
   canary or profile could inspect the attacker's artifact. What SBoB
   offers there is exactly the declared-contract defense: the workload's
   own behavior is the baseline, post-exploit behavior is drift by
   definition, and enforcement blocks it regardless of CVE knowledge. The
   demo states this asymmetry rather than papering over it.
4. **The adversarial-corpus blind spot (the demo's central honest
   point):** the baseline is derived from upstream's own tests, but a
   compromised release ships whatever corpus the attacker chooses, and code
   placed outside corpus reach is invisible to test-derived profiling. The
   supply-chain layer therefore rests on refusal (fail-closed when no
   comparable profile can be generated or verified) and observation (canary
   profiling of the artifact's actual behavior), never on attacker-supplied
   tests. Runtime detection and enforcement carry the same principle to the
   host: the kernel sees what the corpus never did.
5. **The ladder under-weights credential-read mass (scenario-A
   finding):** a new read-only open costs +1 per path, so a stealer that
   reads dozens of credential files but opens one new loopback peer
   scores Δ ≈ n_paths + 4 — advisory long before mandatory. The M2 lane
   records the actual judgement numbers and the proposed
   credential-path ladder class (+5, capability-class) as the ask on the
   SBoB roadmap (`docs/supply-chain-evidence.md`).
6. **Scenario E extends the same asymmetry to Windows (issue #35):** NemesIIS
   is a platform code-injection CVE — no release shipped, so no supply-chain
   layer (9.0 applies verbatim). SBoB's reach is the post-exploit contract:
   w3wp.exe + children. The Windows/Sysmon detection lane and AppLocker
   enforcement had no prior real-compromise replay; M13 is their first, and
   any vacuous-green/loader defect found gets the M6/#42 treatment upstream
   (fix the transpiler first, re-pin, go green for real).

7. **Scenario F (issue #39) extends the blind spots to the provider supply chain:** a poisoned provider release is caught by the upgrade gates only as behavior (signature and lock-file checks are exactly what stolen signing keys defeat); runtime detection sees credential-file opens and undeclared egress but is DNS-blind and blind to code inside the declared provider process; C2 channels riding declared egress (Telegram/GitHub/Pastebin APIs) are detection-weak, so the Enforce tier is the real control for the exfil leg.

## 10. References

- Wiz advisory: https://www.wiz.io/blog/malicious-version-of-microsofts-agent-framework-published-to-pypi
- OpenSourceMalware: https://opensourcemalware.com/blog/agent-framework-pypi-compromised
- Aikido: https://www.aikido.dev/blog/two-malicious-agent-framework-releases-hit-pypi-in-33-minutes
- Upstream (tests vendored under MIT): https://github.com/microsoft/agent-framework
- PHP2Shell grounding: https://github.com/DevelApp-ai/Software-Bill-of-Behavior/blob/main/docs/php2shell-scenario.md (CVE-2026-109618/109619, watchtowr FAQ, CISA KEV 2026-10-26)
- NemesIIS (scenario E): Searchlight Cyber https://www.slcyber.io/research/nemesiis (+ writeup), VulnCheck https://www.vulncheck.com/blog/cve-2026-142748-nemesiis, Huntress https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet, BleepingComputer https://www.bleepingcomputer.com/news/security/nemesiis-flaw-exposes-microsoft-iis-servers-to-zero-click-attacks/
- HashiCorp CI breach HCSEC-2026-64 (scenario F): Aikido https://www.aikido.dev/blog/stolen-hashicorp-release-keys-users-at-risk, HashiCorp status https://status.hashicorp.com/incidents/01M9DS6RZCX399J3JDHHHVJ65W, The Register https://www.theregister.com/security/2026/12/07/hashicorps-keys-to-the-kingdom-allegedly-nicked-in-github-raid/5314969
- Trojanized Terraform provider, July 2026 (scenario F): Zscaler ThreatLabz https://www.zscaler.com/blogs/security-research/suspected-tradertraitor-group-uses-trojanized-terraform-provider-deliver
- SBOB-Forge: https://github.com/DevelApp-ai/SBOB-Forge
- Software-Bill-of-Behavior: https://github.com/DevelApp-ai/Software-Bill-of-Behavior
- Adoption guide: https://github.com/DevelApp-ai/SBOB-Forge/blob/main/docs/adoption.md
