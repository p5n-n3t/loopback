# Security integration and acceptance — 23 December 2026

The development base is the 4.1.0 candidate and handover at `91f2f97`. The final tested runtime commit is `d05f817683a97c95e7809f46751de1475134c6b1`, runtime tree `007d104b5669f88da590cbbe6f2f133f4da0dee4`, on `codex/loopback-integration`. Production release and provider changes require their own verified rollout. The original endpoints and sandbox authorization choices are part of the compatibility contract.

## Owner-facing controls

- Security → Admission controls pauses an OAuth grant family, API token ID, named tool, local or named fleet target, or all new MCP tool calls. Choose the stable reference from the owner-only reference list. Gateway pauses use the wildcard reference. A separate authenticated owner dashboard can restore a control. Overlapping controls must each be lifted before the affected work resumes.
- A pause applies at admission to new MCP tool calls. Already running processes, established external sessions, direct SSH access and shared connector processes are outside this gate. Do not treat a successful pause as proof that a previously dispatched command terminated.
- Security → Resource admission shows disk state and aggregate job and terminal limits. The optional admission guard checks new local jobs and terminals. Existing per-owner quotas, sandbox settings and command policy continue to apply. Synchronous local execute now drains stdout/stderr with bounded retained bytes, verified owned-process cleanup, and an explicit truncated outcome when inherited pipes remain open. Windows reader cleanup and descendants outside an owned process group remain limited. OS-wide CPU, RAM, cgroup and remote limits remain unverified.
- Security → Behavior baseline is opt-in. It uses bounded counts in completed fifteen-minute audit windows, omits missing windows and excludes incident windows from the median. At least eight eligible observations are required. Freeze fixes the baseline period while audit history remains available. Reset begins a fresh period. Alerts are advisory.
- Security → Events combines recent, bounded gateway, authentication and Shield records. An event's attribution remains unknown when the source cannot establish identity. Exact IP information remains subject to the existing authenticated Shield and authentication views.
- Security → Security advisories reports the offline store and stale/unknown coverage. To import a separately verified bundle in an approved development configuration, use `python runtime/security_advisories.py --config-dir PATH --bundle FILE --expected-sha256 DIGEST`. The expected digest must be obtained independently. A digest check detects content mismatch and does not authenticate its source. Automatic signed feed updates and executable enforcement are absent.
- Security → Usage & value shows local audit record counts and comparison estimates only when the corresponding data is available. The owner can import verified numeric records through the JSON file picker or the session- and CSRF-protected `POST /api/admin/security/value/import` endpoint. Records persist in a bounded private SQLite ledger, exact replay is idempotent, conflicting copies are rejected, and a partial record load suppresses spending comparisons. No real Web or Codex benchmarking data was collected during this phase.

## Local usage import example

The following is fictional fixture data. An actual owner import must contain verified receipts and independently accepted outcomes. Monetary values use decimal strings. A billing state of `unknown` requires a null charge. The ledger does not turn an imported record into a verified paired experiment.

```json
{
  "records": [
    {
      "type": "attempt",
      "attempt_id": "fixture-attempt",
      "receipt_id": "fixture-receipt",
      "task_id": "fixture-task",
      "arm": "cli",
      "task_type": "reconcile",
      "billing": "known_incremental",
      "charge": "2.00",
      "currency": "USD",
      "provenance": "receipt"
    },
    {
      "type": "job",
      "task_id": "fixture-task",
      "arm": "cli",
      "accepted": true,
      "inclusion_reason": "verified",
      "task_type": "reconcile"
    }
  ]
}
```

The owner JSON upload is capped at 512 KiB and 500 records. Import errors and audit entries return counts or fixed messages. Job acceptance, billing provenance and pricing must come from independently collected evidence. The UI presents cost by arm and retains unknown measurements. The comparison headline stays suppressed.

## Evidence and verdicts

The local private run logs are under `Local/security-20261223/`. Each row describes the scope actually exercised. Historical initial failures are retained.

| Scope | Verdict | Evidence |
| --- | --- | --- |
| Final Python regression | PASS | 894 cases, 874 passed, 20 skipped, zero failures at d05f817: python-d05f817.log |
| Dashboard source regressions | PASS | 32 JavaScript cases at 62c770d: js-62c770d.log |
| Actual browser acceptance | PASS | 20 views, 215/215 observed controls, 42/42 checks, zero page errors: browser-62c770d/browser-report.json |
| Advisory/security follow-up | PASS | 13/13 observed controls, zero page errors: browser-advisory/browser-report.json |
| Behavior baseline follow-up | PASS | 18/18 observed controls, zero page errors: browser-learning/browser-report.json |
| MCP acceptance | PASS | 53/53 registered tools across ten synthetic fixture groups at 62c770d: mcp-final/mcp-tools.json |
| Durable usage and retention | PASS | 104 cases: ledger-retention-final.log |
| Bounded subprocess output | PASS | 23 cases including synchronized inherited-pipe fixture: output-regression-final.log |
| Security ledger and owner API | PASS | 297 cases at 62c770d: security-ledger-integrated-2.log, focused browser 19/19 at browser-ledger-2/browser-report.json |
| Explicit unknown coverage | UNKNOWN | Skipped discovery scenarios, genuine Web/Codex benchmarking, remote OS confinement, authenticated advisory feed, automatic threat response and fresh ARM security installation/reboot/rollback |

The browser and MCP snapshots precede d05f817, which changes ledger retention and test timing only. The subsequent full Python regression exercises the final runtime. An earlier full Python run failed one inherited-pipe fixture under parallel browser load. Its parent startup timeout could expire before the helper process was created. The updated fixture requires a readiness marker and confirms the parent completed before asserting incomplete capture. Both the targeted and final full suite passed.

The earlier browser run caught an icon startup crash, the first JavaScript regression caught missing source slicing boundaries, and the initial browser inventory missed a dynamic Resume button. Each failure was corrected and the affected suite rerun. The first value review identified billing and comparison defects. A second review found inconsistent rounded labels and a zero-success reason mismatch. Their regressions are in the updated tests. The original OpenCode patch unexpectedly replaced the handover and duplicated the advisory module, so it remains on its own branch and was excluded from integration.

This development acceptance record describes the observed scope and retains unknowns for the remaining gates. Review the full architecture in [the handover](../handoff/2026-12-22/SECURITY-AND-VALUE.md).


## Remaining scope and recovery

| Capability | State |
| --- | --- |
| Automatic signed advisory feeds | UNKNOWN — local verified-digest ingestion exists. A trusted source, pinned signing keys and freshness/rollback verification remain to be established. |
| Intrusion monitoring and automatic containment | Partial — local aggregate advisory and scoped owner pause work. Provider-specific verified visitor identity, automated cooldowns and third-party network sensors require further implementation and independent fixtures. |
| Host-wide enforcement | UNKNOWN — local admission and bounded output do not establish hard CPU/RAM quotas, isolation for already-running work, or remote OS enforcement. |
| AI-assisted defense and honeypots | Deferred — deterministic controls are operational in fixtures. No provider key, paid inference, prompt poisoning or production decoys used. |
| Live Web vs CLI comparison | UNKNOWN — numeric import, receipt deduplication, provenance and comparison gates exist. The real experiment, token attribution and economic estimate remain unperformed. |
| Dedicated ARM validation | UNKNOWN for this new security candidate. Previous 4.1.0 evidence cannot certify the new runtime. |
| Hosted CI, publish and production rollout | UNKNOWN — local development verification only. |

The original production services were active at the concluding read-only check. The original PR #26 tree matches the preserved audit checkout. The existing 4.1.0 distribution checksums match their historical release. Its version and assets predate this security candidate.

The verified archive under `.git/loopback-local/archive/security-20261223/` retains the worker branch history. All eleven linked clean worktrees were retired and the before/after Git refs matched. Rejected patches remain branch history. External worker availability limited some independent reviews. Claude Code reported Sonnet 4.6. Kiro's authority review was blocked on a Codeg permission. Grok rejected follow-up requests, Antigravity reported insufficient credits and OpenCode's review returned no substantive findings. The orchestrator separately ran the acceptance tests and reviewed the integration. All fresh outcomes in this report indicate the stated fixture scope only.
