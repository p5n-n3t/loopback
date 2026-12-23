# Loopback security and usage value

**Decision record and implementation handover · 22 December 2026 · Planning only**

Start with one owner action that works end to end. Select a connection on the map, see which grant and target it can use, pause new work from that grant, verify the denial, then restore access from a separate owner session. Keep ordinary work flowing for everyone else. This exercises attribution, permission checks, recovery, logging and the dashboard before introducing any adaptive feature.

The most important risk is a **valid credential asking Loopback to do the wrong thing**. A mistaken instruction, an untrusted document, a compromised agent and an unrestricted model can all produce the same valid tool call. The gateway must enforce the same authority limits regardless of the model's name or intentions. AI can help an owner interpret events. It gets no authority to grant access, execute tools or cut connectivity.

## 1. What exists and what this plan covers

The development base is `codex/loopback-integration` at `dab6c71`, runtime tree `08080ed184c9dbc4702fa6012019a30e15fbcb6c`. The [4.1.0 acceptance matrix](../../reports/ACCEPTANCE-MATRIX.md), [ARM report](../../reports/ORACLE-ARM-INSTALL-REPORT.md) and [validation digests](../../reports/evidence-2026-12-21/validation-summary.json) cover that candidate. The PR #26 production reference has a different tree, `1e333c83d6e6a44a946b14c95a16a8be8b4121dd`. Preserve the current installation, sandbox choices, ordinary sudo, configured hostname, tunnel routes and the public `/admin` and `/mcp` paths. No production rollout is authorized by this handover.

The [security guide](../../../SECURITY.md), [permissions](../../PERMISSIONS.md) and [authentication guide](../../AUTHENTICATION.md) are the starting contracts. Verify each against the running candidate in disposable fixtures. Every new control and benchmark in this document starts **UNKNOWN**. This is a prioritized threat model, with residual risks and test obligations. It cannot certify the absence of other threats.

| Existing implementation | Reuse and extend |
| --- | --- |
| `runtime/shield.py`, `config.py` | Shield already provides best-effort HTTP screening, bounded rate tracking, temporary address and network blocks and private SQLite events. The source defaults include 5,000 tracked addresses, 15 minutes of blocking and 30 days of retention. Shield can fall through on error. Keep mandatory authorization independent. |
| `auth.py`, `auth_http.py`, `server.py`, `admin_api.py` | Preserve OAuth with PKCE, scoped API tokens, independent bootstrap credentials, dashboard sessions, CSRF checks, approval and revocation. Keep admin changes out of machine tools. |
| `policy.py`, `sandbox.py`, `jobs.py`, `workers.py`, `ssh_targets.py` | Keep profiles, per-target roots, approvals, hard denies, timeouts, output limits, process ownership and sandbox self-test. New installs default to required enforcement. Preserve deliberate migration choices. |
| `ingress.py`, `machine_identity.py`, `route_selection.py`, `topology.py`, `traffic.py` | Reuse configured routes, confidence in identity and actual directional counter deltas. Reachability is only one input to an authorized route. |
| `audit.py`, `redaction.py`, `traces.py`, `maintenance.py` | Correlate existing receipts, security events, cleanup, backup, diagnostics and recovery. Use additive migrations in existing stores. No new always-on daemon, database server, queue or frontend framework. |
| `runtime/static/app.js`, `topology.js`, `app.css`, `auth_http.py` | Extend the existing map, inspector, security views, login and enrollment. Use the same safe endpoint label across all of them. |

## 2. Trust boundaries and priorities

Use the [OWASP threat modeling method](https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html) for every new tool, route, update source and privileged UI action. The best skill match for future design reviews is the official [Codex Security threat-model skill](https://github.com/openai/plugins/blob/main/plugins/codex-security/skills/threat-model/SKILL.md). Review and pin a version before use. Its scope here is architecture, evidence and controls. No skill installation or repository upload is required. The cached AWS review workflow would need separate approval for its external workspace transfer.

```mermaid
flowchart LR
  R["Remote client or model"] --> E["Cloudflare, private Serve or public Funnel"]
  E --> G["Ingress identity and Shield"]
  L["Local client or browser"] --> G
  G --> A["Authenticated principal and current grant"]
  A --> P["Policy, target, approvals and resource limits"]
  P --> W["Owned local job and sandbox"]
  P --> F["Authorized fleet route and remote policy"]
  O["Owner dashboard or local recovery"] --> C["Versioned controls"]
  C --> A
  C --> P
  G -. events .-> D["Bounded audit and trace receipts"]
  A -. events .-> D
  P -. events .-> D
  W -. outcome .-> D
  F -. outcome .-> D
  D --> V["Owner map, event list and usage"]
  M["Observed network counters"] --> V
  D -. optional sanitized summary .-> H["Advisor with no tools"]
```

Solid edges describe the design. Only measured counters may animate as bytes in the product. Treat the endpoint, operator browser, agent, connector, remote machine, package source and optional advisor as separate trust domains.

| Priority and exposure | What can go wrong | Required protection and acceptance evidence |
| --- | --- | --- |
| P0 · Public website, OAuth and MCP | Credential theft, confused client consent, replay, stale connections or wrong audience | Bind issuer, resource, client, grant and scope. Prove wrong-resource and revoked requests do no work, including reconnect and queued work. |
| P0 · Dashboard, enrollment and recovery | A stolen browser session, unsafe display content or unintended cross-origin change takes control | Distinct admin session, fresh owner verification, CSRF and origin enforcement, single-use setup, safe rendering, session list and revoke. Test readback from a second session. |
| P0 · Valid model or human with excessive authority | A document, webpage, tool result or mistaken request causes an unwanted write, execution or data transfer | Enforce capability, target, destination and effect limits. Require exact, short-lived approval for sensitive operations. A model cannot approve itself. |
| P0 · Files, credentials, shell, terminal, browser and desktop | Data loss, confidential reads, persistent workers, unintended process control or broad desktop access | Per-target roots, least privilege, isolated automation identity, scoped worker lifecycle, write previews and protected secrets. Verify unrelated files and processes remain unchanged. |
| P0 · Resource exhaustion | Disk, inodes, RAM, CPU, descriptors, child processes, queues or logs crowd out the owner | Bound work before allocation and during execution. Reserve capacity for recovery. Exercise synthetic capacity signals with a separate owner path. |
| P0 · Fleet and route changes | Ambiguous identity, changed SSH trust, lost route or mixed networks select a different machine | Authorize stable target and allowed path before ranking. Require verified host identity. On conflict stop the operation and identify the ambiguity. Never retry an uncertain write automatically. |
| P1 · Shared proxy, direct origin and local clients | False attribution penalizes innocent users or makes a local request seem trusted | Distinguish socket peer, asserted visitor and authenticated principal. Unverifiable identity cannot authorize or trigger address-wide containment. |
| P1 · Connectors, boot, upgrades and maintenance | Recovery undoes a pause, restarts an unwanted connector or affects unrelated services | Persist desired state and ownership. Make watchdog, installer and reconciliation respect it across restart, reboot and rollback. |
| P1 · Logs, exports, extensions and updates | Private data leaks, altered records, malicious dependencies or stale rules | Minimize fields, limit access and retention, show gaps and source, verify releases, retain known-good versions and test restore. |
| P2 · Baselines, model advice and savings | Feedback poisoning, false alerts, unexpected inference bills or fabricated savings | Optional bounded observation, no autonomous model action, explicit budgets, provenance, uncertainty and independently graded outcomes. |

**Residual limits.** A compromised OS administrator, an owner-equivalent local process, a stolen owner recovery credential or a compromised remote host may defeat local assurances. A gateway cannot observe all upstream drops, uninstrumented local file changes or model-internal activity. Third-party account and device security, independent protected backups, OS patching and MFA on provider accounts remain owner responsibilities. Show gaps explicitly.

## 3. Make the gateway decide every action

1. **Resolve the connection.** Pin the configured public origin and explicit aliases. Validate HTTP Host and browser Origin against that configuration. For clients legitimately omitting Origin use the negotiated transport rules and full authentication. Keep loopback binding by default. Limit body size, stream count, duration, parsing depth, idle time and concurrency before expensive parsing. Use separate budgets for owner recovery, authentication, discovery, streams and tool work.
2. **Authenticate the correct audience.** Preserve PKCE S256, exact registered redirects, one-time authorization codes, consent per client and resource, refresh rotation and family revocation. Validate resource, issuer, expiry and scopes. Never pass an incoming token to the next service. Fetch client metadata only through a bounded destination policy. Keep older supported transports behind an explicit compatibility matrix and test discovery before changing registration behavior. See [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization), [security practices](https://modelcontextprotocol.io/specification/latest/basic/security_best_practices), [transports](https://modelcontextprotocol.io/specification/latest/basic/transports) and [OAuth security BCP](https://www.rfc-editor.org/rfc/rfc9700.html).
3. **Resolve effective authority.** Take the intersection of current grant, profile, allowed tool version, canonical target, path or destination, sandbox requirement, active restrictions and budget. Reject unknown actions or changed schemas pending review. Separate listing tools from executing them. Bind streams, receipts, terminals, file handles and jobs to a principal and target. A session identifier, network location or descriptive tool annotation grants nothing.
4. **Approve the actual effect.** Show the owner target, resolved destination, affected resources, size, reversibility and expiry. Bind a one-use approval to the normalized operation and arguments, initiating principal, policy revision and target identity. Consume atomically. Recheck current authority immediately before dispatch, queued starts, resumed tools and fresh terminal input. On a policy race discard the approval. Stop further output delivery after revocation. Record uncertain outcomes separately from safe-to-retry denials.
5. **Separate the owner plane.** Keep security mutations dashboard-only with fresh verification or a separate locally authenticated owner CLI. No MCP tool, including a powerful shell, should hold a dashboard session, recovery token or writable policy file. Use a separate worker OS identity where the intended boundary requires it. Avoid exposing control sockets or inherited credentials. If a deliberately unrestricted same-user shell can reach owner files, display that fact prominently. Apply secure cookie attributes appropriate to the origin, session rotation, expiry, CSRF, strict content policy, escaped text and safe downloads. Prefer optional passkeys with tested recovery. Follow [OWASP authorization](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html), [authentication](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html) and [session guidance](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html).

### Ingress, SSH and outbound traffic

| Path | Enforce at the right layer |
| --- | --- |
| [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/) | Preserve the dedicated route and verify its configured hostname and origin. Optionally protect the admin path with [Access](https://developers.cloudflare.com/cloudflare-one/access-controls/) and [validate its assertion](https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/validating-json/) when relied upon. Test discovery, callbacks and MCP separately before introducing any interactive edge challenge. Keep app authentication. Apply edge volume controls at the edge. |
| [Tailscale Serve](https://tailscale.com/docs/features/tailscale-serve) | Prefer private access when the client can reach the tailnet. Restrict sources, services and ports with [grants](https://tailscale.com/docs/features/access-control/grants). Report device posture or identity only from a validated source. Reconcile node churn and expired authorization. |
| [Funnel](https://tailscale.com/docs/features/tailscale-funnel), public proxies or custom domains | Explicit public-exposure consent, visible public label and full application checks. Never silently fall back from a private path to a public one. Maintain one safe canonical host per configured entry point, including a port where needed. |
| Localhost and other local programs | Treat local callers as distinct principals. Only accept forwarded identity on a verified connector path with header replacement and exclusive origin access. A loopback peer alone cannot prove which program sent a header. Match [Cloudflare header semantics](https://developers.cloudflare.com/fundamentals/reference/http-request-headers/) and show untrusted data as unavailable. |
| SSH, mesh and alternate routes | Resolve stable machine ID plus verified host key or equivalent trusted device proof. Do not merge on a matching name or IP alone. A path change must retain destination identity, policy and exposure. Show local and remote sandbox evidence separately. Require target-side enforcement or mark it unknown. |
| Browser, downloads, redirects, connector metadata and external tools | Allow intended destinations explicitly. Revalidate addresses at connection and redirect boundaries, constrain protocols, response sizes and time, block unintended internal and metadata access. Give approved private fleet routes a distinct policy. Restrict arbitrary child networking through an actual OS boundary when required. A URL check only covers traffic passing through it. See [OWASP destination controls](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html). |

**Fail2ban decision.** [Fail2ban](https://github.com/fail2ban/fail2ban) is optional for a separately administered, directly reachable SSH service with trustworthy host logs, a suitable firewall and an independent recovery path. No default installation, root helper or gateway-driven firewall rule. A local ban against a shared connector can disconnect everyone. Prefer per-grant limits inside Loopback, edge controls for public exposure and tailnet grants for private access. Never infer an offender from a shared address alone. If an operator already runs [Suricata](https://docs.suricata.io/en/latest/) or [CrowdSec](https://www.crowdsec.net/), consider a bounded read-only alert adapter after the core works. Expose sensor placement and encrypted visibility gaps. No mandatory packet capture.

## 4. Prevent local accidents and preserve owner control

| Resource | Proposed prevention | Prove on disposable data |
| --- | --- | --- |
| Files and disks | Open relative to approved directories with platform-safe handle checks. Revalidate identity on mutation. Account for links, mounts, replacement races, archives and expansion. Deny raw devices and control files by default. Preview bulk, overwrite and destructive changes. Offer atomic replacement, versioned recovery or an explicit irreversible warning. | Verify unchanged outside-root sentinels, bounded temp files, restoration of original contents and metadata, and safe behavior with incomplete copies or low space. |
| Secrets and untrusted content | Keep private keys, browser profiles, recovery state, agent sockets and gateway config out of worker roots and inherited environments. Limit output and sensitive reads before response delivery. Isolate browser profiles, bound downloads and keep desktop/browser opt-in with separate permissions for clipboard, screen and input. | Synthetic markers must stay out of tool responses, logging, exports, UI and advisor payloads. Explain when an owner override removes isolation. |
| Shell, jobs, PTYs and processes | Apply policy to all entry points. Track a server-issued job ID, owner, target, start identity and owned process group or scope. Recheck before signaling. Cancel within that scope only. Never signal by a reused PID or command-name match. Preserve normal interactive sudo outside the worker. | Check revoked sessions, orphan cleanup, concurrent jobs and owner recovery. A running unconfined job cannot be retroactively confined. Quiesce or end it explicitly before relaunch. |
| RAM, CPU, process count, descriptors and time | Start with per-principal and aggregate concurrency, bounded queues, output, time and backpressure. On capable Linux hosts use delegated per-job [cgroup v2](https://docs.kernel.org/admin-guide/cgroup-v2.html) controls such as MemoryHigh, MemoryMax, CPUQuota and TasksMax through [systemd](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html). Separate gateway and job budgets. | Read back effective limits, including controller availability. Synthetic pressure should refuse costly new work and leave owner recovery responsive. Never exhaust the host to test a limit. |
| Disk, database and history | One capacity assessment per relevant filesystem, including free bytes, inodes, WAL, logs, uploads, backups and temp. Separate warning, refusal and recovery thresholds. Reserve recovery headroom. Prune only owned expired data. | Simulate read-only, busy and full states. Refuse unsafe writes, show degraded evidence, avoid a restart loop and retain the last usable recovery point. |

**Sandbox controls.** Extend existing profiles with a per-target editor showing requested backend, required or optional enforcement, actual backend and capability, last self-test, effective roots and which jobs inherit a change. [Landlock](https://docs.kernel.org/userspace-api/landlock.html) capability depends on OS and ABI. Do not promise universal network isolation, memory limits or remote enforcement from a local filesystem sandbox. Keep required enforcement fail-closed. Offer existing supported backends and an explicit acknowledged `none` choice where policy allows. No automatic downgrade. Show emergency restore and proposed diff before saving.

Provide **Disable optional defenses** as a reviewed change set with a checklist, duration, consequences and a saved restore point. Include Shield, optional adaptive alerts, integrations, learning, advisor, extra retention and automation. Let owners make an explicit persistent sandbox exception through the existing acknowledgement flow. Distinguish stopping collection from erasing history. An owner can turn off every new optional layer. The action never implicitly removes authentication, ownership checks, hard denies, normal sudo or audit records of security changes. If complete disconnection is desired, offer a clearly separate pause of remote work.

## 5. Detect, explain, contain and recover

### Evidence contract

Have one gateway resolver produce a typed connection context for Shield, login, OAuth, MCP and audit. Link existing stores through opaque server-generated IDs. Introduce a small versioned event contract and an indexed projection for the dashboard. Do not duplicate raw requests. A proposed synthetic example follows.

```json
{
  "schema": 1, "sequence": 73, "time_utc": "2026-12-22T10:00:01Z",
  "source": "gateway", "ingress": "private-serve", "peer_class": "connector",
  "visitor_ip": null, "ip_confidence": "unknown", "principal_ref": "actor-7",
  "grant_ref": "grant-4", "trace_ref": "trace-9", "target_ref": "node-2",
  "operation": "job.start", "decision": "deny", "reason": "grant_paused",
  "policy_revision": 12, "control_ref": "pause-1", "latency_ms": 4,
  "count": 1, "loss_count": 0
}
```

- Count every observed attempt at each instrumented boundary. Distinguish edge rejection, gateway receipt, authentication, admission, dispatch, outcome and client-reported result. Deduplicate by event and receipt, never by IP alone. A missing edge feed means unknown upstream activity. Show which sources were connected and when.
- Record socket peer, verified client IP when available, provenance, confidence, ingress, time, outcome, response class, route, affected principal, policy revision and correlation IDs. Restrict exact IPs to the owner with short configurable retention, masked views and audited reveals. Proposed fresh-install starting points are 24 hours for detailed IPs, 30 days for grouped signals and 90 days for security changes, subject to size caps and local policy. Review every store, rotated log and backup together. Preserve installed retention choices until explicitly changed.
- Allowlist structured fields and bound their length. Never log passwords, credential material, full URLs or queries, cookies, bearer values, prompts, arguments, shell output, clipboard contents, raw headers or arbitrary model text. Escape displays and spreadsheet exports. Test redaction end to end against synthetic sentinels. Follow the [OWASP logging guidance](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html).
- Bound the writer queue, per-source cardinality, row count, bytes and time. Keep critical control records separate from coalesced high-volume events. Preserve first, last, total, dropped count and explicit gaps during overload. Use short transactions. Require a durable intent before widening access. Keep restrictive decisions and owner recovery possible on audit failure. Show a visible degraded state and reconcile afterward. Local history is not independent proof against a privileged writer. Offer optional redacted checkpoints to an owner-controlled external sink with consent.

### Response ladder

| Level | Trigger and action | Recovery invariant |
| --- | --- | --- |
| Observe | A new route, unusual volume or anomalous tool combination creates an explanation and evidence link. | No policy mutation. Dismissal or correction is audited. |
| Enforce | A definite scope, identity, quota or policy failure denies that request. Existing deterministic rate limits remain available. | Explain deciding rule, time and retry conditions. No collective punishment of a shared connector. |
| Contain | Owner pauses a session, grant, tool, target or all new remote work. Optional owner-authored rules can impose a short scoped cooldown for verified repeated denials. | Automation defaults off. Simulate impact first, cap duration and frequency, require reliable attribution and an independently proven recovery path. |
| Revoke or stop | Fresh owner verification for revocation, owned job cancellation or isolation of a dedicated ingress. Show affected clients, open jobs and alternative recovery first. | Revoked credentials stay revoked. Resuming work requires valid authority. Shared or unknown connector ownership prohibits connector stop. |

Persist each pause with scope, revision, initiator, reason, start, expiry, desired state and observed effect. Apply by compare-and-swap with an idempotency key. Effective restrictions are cumulative. On restart reload before accepting work. Handle clock changes conservatively, reconcile expiry and show disagreement. An acknowledgement means requested until independently read back. Pausing admission, cutting further terminal input, ending a stream, cancelling a job and stopping ingress are separate effects. Report already running and uncertain remote work honestly.

For automatic containment, close the affected **logical admission path** first. Keep provider routes, shared processes, SSH, DNS and owner recovery intact. A later optional physical stop requires provable sole ownership, an independent working owner path, an explicit owner action, persisted maintenance intent, bounded restoration and a supervised recovery drill in a dedicated guest. If ownership or recovery is uncertain, refuse it. Test watchdog and installer reconciliation against that intent. Follow the platform's [process ownership and kill semantics](https://www.freedesktop.org/software/systemd/man/latest/systemd.kill.html).

### Learning, advisory updates and tooling decisions

| Option | Recommendation |
| --- | --- |
| Local learning | Start with transparent per-principal and per-tool counts, new destinations, denials, data volume and job duration. Use bounded rolling windows, minimum observations and robust medians. Separate new installations and maintenance periods. Exclude incidents, untrusted feedback and quarantined intervals from learning. Cap drift, preview adjustments, keep reset/freeze/export and explain each alert. Never learn permissions. |
| Optional AI | Add only after a measured improvement over simple rules. Local inference first. For a user-supplied key use server-side secret storage outside worker reach, explicit destination, payload preview, spending ceiling including retries, rate and timeout limits and an off switch. Send only approved aggregate fields. No secret, prompt, raw IP, document, command or untrusted free text. Validate a fixed response schema and render advice as inert text. No tools, update rights or enforcement. Offline failure leaves deterministic checks working. [OWASP prompt injection guidance](https://cheatsheetseries.owasp.org/cheatsheets/LLM_Prompt_Injection_Prevention_Cheat_Sheet.html) explains why a classifier alone cannot secure this boundary. |
| Decoys | Optional inert canary identifiers in disposable fixtures with no credentials, listening service or route. Count recognition as a weak signal. No retaliatory prompts, poisoned responses, production traps or automatic bans. |
| Fresh threats | Build an inventory of exact package and runtime versions in release CI. Use [OSV](https://osv.dev/), [Dependabot](https://docs.github.com/en/code-security/dependabot/dependabot-alerts/about-dependabot-alerts) where available, [CISA KEV](https://github.com/cisagov/kev-data) and vendor release advisories. Match affected versions and exposure, deduplicate and show evidence, confidence, fix status, last successful refresh and stale data. Avoid sending private inventories upstream without consent. |
| Delivery | Reuse maintenance scheduling for a daily, conditional advisory refresh with backoff and an offline option. Separate information from enforcement rules and executable upgrades. Prefer a maintained verifier following [The Update Framework](https://theupdateframework.io/docs/security/) for signed, expiring, versioned data. Pin trust roots, validate schema and compatibility, cap size, reject rollback and replay, stage in observation mode and retain last known good. If verification is unavailable, restrict to reviewed manually imported information. No remote code or automatic policy widening. Roll back by approving a newer signed revision restoring known-good content. |
| Evaluation tools | Promptfoo 0.128.0 was found locally by package metadata. Consider [deterministic assertions](https://www.promptfoo.dev/docs/configuration/expected-outputs/) on synthetic, pre-recorded responses only after reviewing the installed version, provider configuration and [privacy terms](https://www.promptfoo.dev/privacy/). Start with existing Python and browser fixtures. No model spend needed. |
| Other tools | If “cardio proxy” means [Caido](https://docs.caido.io/), its prospective role is manual inspection of synthetic traffic in a separate lab. Do not put interception or certificates on the owner's laptop. [ZAP baseline](https://www.zaproxy.org/docs/docker/baseline-scan/) makes requests, so it is outside this offline plan. If “Red Aman” means [RedAmon](https://github.com/samugit83/redamon), it and [PentAGI](https://github.com/pentagi-oss/pentagi) are autonomous testing platforms outside the product and acceptance workflow. No exploitation, real-target probing, offensive kit deployment or unrestricted model accounts are needed. |

Use local isolated fixtures for policy and UI. Reserve a dedicated disposable VM for systemd, kernel limits, provider compatibility, fresh install, reboot and rollback only after a fresh environment check. Never copy production configuration, use shared routes, repurpose servers or treat a previous lab enrollment as standing access.

## 6. One live dashboard

Keep **Security** as the owner control surface. The current topology, connections, trace details and usage view should all open the same filtered inspector. Provide an accessible table with the same actions. Do not hide essential state in a hover effect.

| Surface | Visible evidence and interaction |
| --- | --- |
| Before sign-in | Show the validated public hostname, provider and public or private exposure only. If uncertain show “Exposure unknown”. No IP list, account names, security counts, topology or internal destinations. Match login, enrollment, consent and post-login branding across custom domains. |
| Live map and accessible list | Keep arrows for measured directional traffic. Direction, rate, sample age and measurement scope come from counters. Idle is zero only after a valid interval. Counter reset, stale data or unmeasured paths show unknown. Distinguish peer-wide Tailscale bytes from tool-specific traffic. Never infer per-client Cloudflare bandwidth from request counts. |
| Event overlay | Use a separate marker with text, icon, count, severity and timestamp. Denied work has no invented traffic arrow. A click opens the causal timeline, decision rule, attribution, coverage and control history. An unattributed event stays in the list. Keep pause, reduced motion, focus and keyboard selection synchronized. |
| Owner controls | For each setting show configured value, observed state, effective protection, target, dependencies and last verification. Preview impact, require appropriate verification, apply, read back, display errors, expire or undo. Include session list, revoke, emergency pause, restore, sandbox self-test, Shield, retention, updates and advisor budget. |
| Usage | Show accepted outcomes, failed attempts, elapsed and active time, measured charges, allocation choices and confidence. Offer a trace-to-task drill-down, date range and clear, separately labeled comparison scenarios. No running dollar counter inferred from animation or uptime. |

Use an authenticated cursor-based delta feed with small bounded pages and a snapshot on gaps. Reuse existing refresh infrastructure first. A proposed visible-tab target is two seconds for fresh local decisions. Back off when hidden, mark stale on disconnect, clear owner data on logout and rebuild from authoritative state after reconnect. Never replay a state-changing action during refresh. Test 360 px, tablet and desktop, reduced motion, large text, keyboard navigation, contrast and live-region rate limiting.

**Size gate.** The [older benchmark](../../reports/INTEGRATION-BENCHMARKS.md) records 256,444 bytes for five files. [The dashboard test](../../../tests/test_dashboard.py) counts seven including both images and requires strictly less than 262,144. The checkout totals 261,364 bytes, leaving **779 usable bytes**. First remove duplication, reuse controls and measure. Count all assets including deferred chunks. No budget bypass by hiding files or moving UI strings to the server. If the target remains infeasible, present the measured trade-off for an explicit decision.

## 7. Estimate value without pretending to see inside ChatGPT

**Future experiment only.** Compare the cost and quality of completing a specific job in ChatGPT Web through Loopback versus Codex CLI. A result compares workflows. It cannot identify a hidden Web model, its reasoning setting, token consumption or actual provider cost. To isolate the contribution of Loopback itself, add a separately consented third arm using the same Web interface and manual file transfer where the task is feasible. Otherwise label the comparison “Web + Loopback vs CLI”.

### Experiment protocol

1. Freeze a manifest with a task ID, fixture version, allowed tools, start state, acceptance tests, operator help rules, deadline, retry cap, cost ceiling, pricing snapshot and stop rule. Use fresh private fixtures per run. Include representative work such as a CSV reconciliation with exact totals, a small bug fix with hidden tests, document extraction with a fixed answer key, a constrained multi-file edit and a synthetic incident summary with blinded grading. No production inputs.
2. Pair equivalent independent copies. Randomize arm order and rotate time windows. Stratify by difficulty. Record available client, displayed model and settings, shared subscription or quota, network path, tool access and cold or warm state. Separate matched-capability comparisons from normal workflow comparisons. A CLI with local filesystem access may have a different advantage. Keep it visible.
3. Use a human-operated Web session and consented Loopback receipts. No Web scraping, hidden telemetry or automated collection of Web output. Check [applicable terms](https://openai.com/policies/terms-of-use/) before execution. Import only allowlisted usage totals from supported [CLI JSON Lines completion events](https://developers.openai.com/codex/noninteractive/) when present. Deduplicate turns and retries, distinguish incremental versus cumulative counters and discard content. Record absent fields as unknown.
4. Judge both artifacts with the same independent checks. Record first-pass and eventual success, partials, failures, timeouts, retries, rescues, edits, review minutes, end-to-end elapsed time, queue time and active operator time. A background job's six-hour duration does not establish six hours of work saved. Merge overlapping human activity intervals. Disclose rejected runs and report rescue separately. Keep incurred costs.
5. Start with a small instrumentation pilot excluded from claims. Pre-register a sample size from pilot variability and the smallest useful difference. For an initial descriptive report require at least 30 independent matched task pairs across at least three task types, with per-type counts. Repeating one prompt 30 times is one task cluster. Report acceptance differences, medians, p90, coverage, and paired 95% uncertainty intervals by resampling task clusters. Include both-arm failures in the rate and cost metrics. Label paired time on jointly successful tasks as conditional. Suppress a savings headline when quality regresses beyond the agreed tolerance, coverage is incomplete, the interval crosses zero or task mix changes.

### Accounting contract

A **job** is one user outcome with an independent acceptance record. One job can have many calls, receipts, turns or retries. An ungrouped call is activity only. The local ledger needs an opaque task ID, arm, timestamps, outcome, inclusion reason, attempt IDs, provenance of each measurement, currency, price snapshot, confidence, evidence coverage and operator-approved corrections. Store numeric records only. Keep identifiers separate from the security feed.

```text
A = number of accepted jobs in an arm
direct cost per success = sum(all attributable billed charges, including failures) / A
allocated fee per success = period fee × documented share for this arm / A
active minutes per success = total non-overlapping active minutes for this arm / A
difference per success = CLI cost per success − Web + Loopback cost per success
labor scenario = (CLI active minutes per success − Web active minutes per success)
                 × owner-selected hourly value / 60

uncached input = inclusive input − cached input
API equivalent = (uncached input × input rate + cached input × cached rate
                  + billable output × output rate) / 1,000,000
                 + separately priced items
```

- **Actual incremental spend** comes from receipts or confirmed billing. Count credits and fees once. Distinguish included allowance from separately paid overage. A known included task can have zero incremental charge while still consuming a subscription. A missing bill is unknown. If A is zero, show total spend and no unit rate.
- **Allocated cost** is an optional view of direct charges plus allocated fixed costs. Allocate a shared subscription only once across both arms and other uses. Show the allocation rule, unallocated remainder and low, central and high utilization assumptions. Do not charge a subscription twice or treat the same fixed fee as cash saved. Check [ChatGPT Plus](https://help.openai.com/en/articles/6950777-what-is-chatgpt-plus) and [Codex plan terms](https://help.openai.com/en/articles/11369540-using-codex-with-your-chatgpt-plan) at measurement time.
- **API equivalent** is a counterfactual. Only apply the formula to known compatible units. Confirm inclusive input and output semantics, reject invalid counts, avoid double-counting reasoning tokens and handle tier, context length, cache writes and separately billed tools per turn. Use versioned [API pricing](https://developers.openai.com/api/docs/pricing/), currency and retrieval date. Preserve the original estimate when prices change. A matched CLI token range may illustrate alternative CLI work. Never assign those tokens to Web.
- **Time value** is a separate scenario. Quote active and elapsed time independently. Do not add API equivalence or overlapping labor to an actual savings total. Show a negative delta as additional cost. Aggregate by observed task mix and period with counts, never multiply a token guess by hours connected.

**Worked illustration, fictional numbers.** Across ten matched jobs per arm, suppose each accepts eight. Verified marginal charges including retries total $4 for CLI and $0 for Web. Direct cost per success is $0.50 and $0.00 respectively. If both used only included quota, the marginal difference would be $0. If billing cannot be established the difference is unknown. Independently, a CLI turn with 10,000 inclusive input, 2,000 cached and 1,000 output at fictional rates of $2, $0.50 and $8 per million has a $0.025 API equivalent. It is never added to the $4. Eight observed jobs cannot support a general savings claim.

The live view starts with calls, measured time, known charges and missingness. Update completed-job totals on an acceptance event. Show pending until settlement, retain corrections and provide a computation drill-down. Scope by account, grant, provider, period and task type. A comparison becomes available only for the corresponding validated population. Do not benchmark or enable paid inference as a side effect of installing the dashboard.

## 8. Build sequence, ownership and release gates

The orchestrator owns interfaces, changes to trust, migration and recovery decisions, integration, independent validation and the journal. Use Codeg `delegate_to_agent` only, with the explicitly named third-party routes. Discover effective models, costs and availability first. OpenCode's subscription, Zen and downstream providers are distinct. Verify provider identity and billing before use. Keep low-cost routes on routine work, bound contexts and retries, never forward private evidence and never silently fall back to native agents. If a route fails, record it and redistribute within the approved routes.

**Prior review.** Claude Code reported Sonnet 4.6. Opus 4.6 was requested and could not be selected through the available route. It remains an optional second opinion, with no Opus sign-off. OpenCode supplied logging and disk-pressure advice after a cancelled attempt. Kiro challenged IP-wide blocking and recovery assumptions. Grok reviewed accounting and overlapping pauses. Antigravity reviewed map access and statistical bias. These are design opinions. No worker certified runtime behavior.

| Stage | Bounded owner and difficulty | Deliverable and independent check |
| --- | --- | --- |
| 0 · Freeze | Orchestrator, high | Recheck Git, owner constraints, current tool inventory, migration compatibility, seven-file size and isolation. Define event, authority, pause and accounting contracts, redaction fixtures, state transitions and failure responses. Assign non-overlapping files before dispatch. |
| 1 · First working slice | Claude Code, high, and OpenCode, medium | Claude handles current-grant enforcement and scoped pause. OpenCode handles typed evidence and resource accounting. Kiro independently verifies denial, unrelated grant success, stale session behavior and owner restore. |
| 2 · Host and recovery | Kiro, high | Per-job limits, per-target enforcement reporting and crash-safe reconciliation. Claude independently checks platform boundaries and overlap with normal service management. |
| 3 · Dashboard | Antigravity, medium to high | Begin by recovering asset space. Build map, table, inspector, controls, attribution, login consistency and accessible recovery. Grok independently drives the interaction inventory in disposable fixtures. |
| 4 · Value | Grok, medium | Typed accounting, arithmetic fixtures and comparison gates. Antigravity reviews bias, missing data and accessibility. Run only fictional arithmetic until the owner separately starts a benchmark. |
| 5 · Updates and optional intelligence | OpenCode, medium, with orchestrator review | Versioned advisory data, staleness, rollback and optional offline baseline. Kiro tests rollback and data minimization. Defer AI integration until privacy, cost and incremental quality are demonstrated. |
| 6 · Release | Independent validators for each component, high | Rerun all isolated suites on the integrated commit and repeat changed lifecycle paths in a freshly approved lab. Report residual gaps, cost, resource deltas, migrations and rollback. No self-certification. |

Parallelize independent work after contracts freeze. Keep one permanent checkout. For simultaneous edits use only temporary isolated worktrees beneath locally excluded `Local/worktrees/`, or clean tracked exports with patch return for workers needing no Git. Give no worker access to private archives or production. Preserve drafts and verify patches before retiring worktrees. Never scatter siblings across the Desktop again.

### Acceptance ledger

Use **PASS** for observed expected behavior with evidence, **FAIL** for a contradiction and **UNKNOWN** for missing capability, ambiguity, stale evidence or an unrun test. Record commit and runtime tree, platform, build manifest, independent tester, scope, fixture, expected and observed states, timestamp, sanitized evidence digest, cleanup and limitations. Never promote old results to a new commit.

| Gate | Required proof on the integrated build |
| --- | --- |
| Isolation | Start from a clean tracked export. Validate [the isolated runner](../../../scripts/isolated-tests.sh) before execution. No production HOME, sockets, credentials, routes, host writes, VM access or external egress. Use local synthetic issuers, peers, files, quotas and mock providers. Stop if isolation is uncertain. |
| Authorization | Table-driven allow and deny outcomes at every entry point. Include current and revoked grants, concurrent revisions, stale approvals, stream reconnect, queued work, cross-owner reads and absent remote enforcement. Verify absence of side effects with independent fixture state. |
| Operations | Exercise pause A, unaffected B, gateway pause, lift A, verify B still paused, lift gateway and verify authorized B. Confirm restart persistence, recovery without affected ingress, expired controls, unknown ownership refusal, bounded logs and no surprise restart. |
| Dashboard | Re-enumerate every page, modal, keyboard action and actionable element on the new build. Drive every reachable action and cancel path with disposable data. Assert server readback, actual effect, refresh persistence and undo where possible. Record blocked controls separately. Historical 20 views, 188 observed controls and 42 checks do not establish full behavior coverage. |
| MCP | Enumerate the current catalog per profile, including optional dependencies. Exercise each available tool with disposable success and denial fixtures, verify actual results and cleanup. Reconcile the delta against [the prior 53-tool inventory](../../reports/ISOLATED-MCP-2026-12-21.md). Keep skipped tools and [unresolved discovery scenarios](../../reports/SCAN-COVERAGE.md) visible. |
| Evidence and value | Test null and stale inputs, address provenance, redaction, log pressure, duplicate receipts, retries, zero accepted jobs, corrections, cached input, shared fees, price changes, negative savings, latency and sample gates. Validate arithmetic independently. |
| Reliability and footprint | Compare repeated idle RSS, CPU, storage growth, p50 and p95 handler latency, 16/100/500-node rendering, refresh cadence and all static bytes against [the previous measurements](../../reports/INTEGRATION-BENCHMARKS.md). Require no unbounded growth, no new mandatory daemon and a recorded decision for material regressions. |
| Lab and release | After isolated acceptance, verify a disposable guest and separate owner recovery before any provider action. Exercise genuine prompts, prerequisites, OAuth, private and public lab ingress, service persistence, reboot, upgrades and rollback as applicable. Preserve original production paths and settings. Unknown lab permissions or unavailable fixtures remain UNKNOWN. |

Ship in reversible increments. Add schema fields before readers depend on them. Prove older readers tolerate new state or require an explicit compatibility guard. Snapshot private state with restricted permissions before migration. Never let rollback silently lift a pause or restore a revoked grant. If previous software cannot enforce active protections, keep affected admission closed until the owner resolves it. Document feature flags, fresh-install defaults, migration behavior, owner recovery and test evidence at each checkpoint.

## 9. Restart prompt

```text
Continue Loopback in ~/Desktop/projects/loopback on codex/loopback-integration. Read docs/handoff/2026-12-22/SECURITY-AND-VALUE.md and Local/README.md first. Verify the branch, runtime tree, working changes and isolation. Implement the handover in reversible stages, starting with one grant pause, independent denial proof, unaffected second grant, owner restore and a live map inspector. Use only Codeg delegate_to_agent for Claude Code, OpenCode, Kiro, Antigravity and Grok, with inexpensive verified third-party routes first. No native workers, unapproved spend or recursive delegation. Keep coordination and final verification with the orchestrator. Separate builders and validators, keep temporary work under the project, and journal PASS, FAIL and UNKNOWN with evidence. Preserve production, existing endpoints, sandbox choices and sudo. Use disposable defensive fixtures. Do not start paid AI, live Web comparisons, offensive tests, provider changes or deployment. Complete all independently verifiable work and report remaining gates.
```
