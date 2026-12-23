# Loopback integration journal

## 2026-12-21 — plan approved, implementation begins

- Integration branch `codex/loopback-integration` from PR26 commit `f2af36b93ce00f84ba1307f5f9cf5ce0ffabdb3e`. Verified deployed source tree `1e333c83d6e6a44a946b14c95a16a8be8b4121dd`. Original checkout remains main at `6e392a6`.
- Approved planning brief at https://chatgpt.com/space/page_2d92f464eb108191a3cc094dec423cc4, with linked audit and acceptance matrix.
- Separate worktrees under the project's parent directory. Six original workstreams are implemented by external OpenCode workers. Identity and routing use DeepSeek V4.1 Flash Free, graph and installer use Mimo V2.6 Flash Free, verification uses Nemotron Lightning Free, diagnostics uses HY4 Flash Free. Each is assigned separate source areas and asked to avoid live tests, production state and unrelated files. Individual outputs require review and integration.
- OpenCode desktop-bundled CLI 2.6.0 located during planning. Free model responded in a generic planning exercise. Cloudflare Workers AI model streamed an invalid response during independent traffic review. Kiro Qwen3 Coder Next review of isolation runner is pending. No inference on Claude Bedrock; Antigravity sign-in was missing in planning.
- Linux containment runner `scripts/isolated-tests.sh` uses Bubblewrap namespaces, disposable user identity/home, empty run directory, source copy, dependency venv, deny-only command wrappers and loopback-only network. Its preflight proved distinct network namespace, fixture passwd/home, no inherited credential variables, no runtime sockets, outbound connection failure and blocked bare/absolute Funnel commands. Test log details remain outside Git in private state directory `~/.local/state/loopback-next-20261221`.
- PASS, isolated JavaScript baseline 32/32. Python baseline pending. All candidate product acceptance, UI interactions, MCP execution and Oracle ARM acceptance remain UNKNOWN.
- At planning time the Oracle environment was undecided. Approval and the resulting isolation boundary are recorded below.

## Baseline evidence

- First isolated Python run: 450 tests, one failure, 13 skipped. The SSH guard returned a generic exit status, so topology correctly classified it as degraded while the fixture expected unreachable. The runner now supplies a documented synthetic connection refusal for SSH. The targeted six fabric API checks passed. The complete rerun passed 437 tests with 13 skips, each skip remains unavailable until its specific coverage is established.
- JavaScript baseline: 32 passed, no skips. All tests executed using the namespace runner on Python 3.12.3 and Node 26.15.0.
- Kiro Qwen3 Coder Next reviewed isolation. Explicit net/PID namespaces and a separate bind mount for guard output were added. Recommendations to bind the host's /proc and /dev were rejected because they would undermine the private namespace. The strengthened preflight passed.
- The baseline benchmark used the isolated gateway and a short five-second idle interval while development workers were active. Observed 85.8 MiB idle RSS, 0.0% sampled idle CPU, 242.7 KiB static payload, 18.5 ms median machine-info, 130.0 ms median execute true, 48.9 ms server-side dashboard first load and 104.3 ms topology refresh without remote peers. These are preliminary comparative measurements only. Repeat with stable host load before release.
- Initial verification worker generated a pytest fixture with a nonexistent Python dashboard renderer and proposed installing Playwright despite its delegated scope. Stopped that worker, preserved its draft in the verification worktree for replacement by a separate worker. Lead is provisioning Playwright into a dedicated test-only venv.
- OpenRouter trial using its listed free model was rate-limited. Cloudflare Workers AI trial terminated with invalid stream event. Kiro successfully completed a review and is assigned isolated MCP acceptance and optional dependency library tasks. No paid top-up or Bedrock inference was initiated.
- CI now includes Python and JavaScript checks through the containment runner. Hosted CI execution remains UNKNOWN.

## Integration and resumption

- JQ approved implementation and selected third-party workers to preserve native quota. The original planning audits preceded that instruction. The verified release tree and original checkout are unchanged. No production service, DNS route, sudo rule or owner sandbox setting is part of this change.
- `d39e630` enforces discovery exclusions on retained records and workers. `d1c5b2b` adds explicit identity links. `dfa5ec1` joins measured local peer traffic, graph rendering and route recommendations. `0d71e5a` prevents alias reassignment from carrying identity approval into a new destination and rechecks plans at apply and rollback. Five adversarial fixtures failed before that correction.
- `9c2108d` exercises local MCP calls with temporary files, jobs, terminals and processes. Six grouped cases passed. Browser, desktop, SSH, remote nodes and the complete approval matrix still required independent exercises at this point.
- `13ffc7d` starts Chromium inside the same network namespace as the disposable server. `4c3b4a4` displays configured ingress provider and address on the sign-in page and in the authenticated dashboard, with an explicit fallback for unrecognized authorities. The request cannot supply a new trusted hostname. Targeted dashboard and authentication checks passed.
- `bf5ea31` limits stored audit details after redaction, preserves valid JSON on truncation and keeps the newest records when pruning. The client report path already discarded raw error text. The audit path needed work. Targeted audit and trace suites passed 42 tests.
- Last broad intermediate Python run passed 458 of 471 tests. Thirteen skips were UNKNOWN. This was before subsequent connector and browser work. No final result is inferred from this run.

## Provider and review notes

- OpenCode CLI 2.6.0 has its own console provider and separate credentials for downstream routes. Catalog visibility is distinct from usable credit. Free trials hit limits. Go and Zen subscription entitlement remain UNKNOWN. No credit top-up was made.
- OpenCode listed five Cloudflare Workers AI profiles with one active. Two model requests failed during stream decoding. Inactive accounts were left untouched. The independent Requesty route worked. OpenRouter free quota was exhausted. Copilot's listed Haiku route did not accept a request. No standalone Ollama Cloud profile was visible on this CLI. Grok Build and Antigravity requested login. Claude Code routed to Bedrock credits. It was excluded from routine work.
- Kiro CLI 3.13 and OpenCode with Requesty performed further reviews and proposed fixture code. Their recommendations are checked against source and exercised independently. Six simultaneous CLI processes caused swapping on this development laptop. Concurrency was reduced to one or two external CLI jobs alongside local testing.
- Independent findings included stale enrollment plans, a PID substring match, stopped connector units, startup dependencies selected too late and acceptance tests that needed a real fixture server. Some draft tests referred to unavailable functions and were discarded.

## Oracle development boundary

JQ authorized selecting one of three Oracle ARM hosts and testing Cloudflare and Tailscale in a dedicated environment. Read-only capacity checks showed the following approximate values.

| Host | Available memory | Free disk | Load | Observation |
| --- | ---: | ---: | ---: | --- |
| ORA6 | 21.3 GiB | 67 GiB | 0.58 | Existing workloads |
| ORA7 | 19.5 GiB | 112 GiB | 0.29 | Existing tunnel services |
| ORA8 | 21 GiB | 103 GiB | 0.01 | Lowest load and adequate disk |

ORA8 has active containers, nginx, Tailscale and a preexisting lab account. These were left alone. A new private directory holds extracted QEMU packages and a separate ARM64 Ubuntu Noble guest with two virtual cores, 3 GiB RAM and a 16 GiB sparse disk. The transient user unit limits CPU to 165% and memory to 4 GiB. There are no host mounts and SSH binds only to host loopback. Only the guest may reboot. The official cloud image, kernel and initrd were checked against the signed sums. Firmware boot stalled, so the guest boots the verified kernel and initrd directly. Software emulation makes timings unsuitable for production comparisons.

Initial boot completed with systemd, a fresh unprivileged user and normal sudo password authorization. The guest had no Loopback install, cloudflared or Tailscale. Installation, public OAuth, tunnel recovery and reboot acceptance remained UNKNOWN at this checkpoint. No production configuration was copied.

## Connector and browser checkpoint

- `ad4a8b5` serializes connector changes, retains ownership of a stopped independent systemd unit, checks process birth and exact configuration paths, and uses Linux PID file descriptors for signals where supported. Matching external processes can be observed. The previous test expecting automatic adoption was changed to require preservation. The gateway's existing maintenance loop retries its own failed connector after 30 seconds, doubling to a maximum of ten minutes. Unrelated and disabled connectors are excluded.
- A new negative test reproduced stale registration lines qualifying a subsequent launch. Verification now reads only the new log segment. Rollback restores previous YAML or removes a newly generated file. The isolated startup, installer, provider and maintenance group passed 54 tests, including termination and recovery of a real disposable child process and no second start on the next maintenance tick.
- Chromium run 4 opened 20 views and observed 182 live controls. PASS 89, FAIL 0, UNKNOWN 93 at that checkpoint. Eight layout checks passed and no page exceptions were observed. Earlier interaction testing found the backup creation response lacked the archive name read by the dashboard. This is corrected in the working tree. The report and screenshots are retained in the private evidence directory until sanitized for publication.

## Route selection and MCP acceptance

- `501e135` ties probes and command approvals to the registered destination and credential revision. A remote tool's approval and the gateway's command approval are separate. A second real gateway supplied the authenticated MCP catalog. The targeted run passed 34 cases.
- `7a0c36e` exercised the 53 tools in the observed catalog in 10 grouped cases. See [isolated MCP evidence](ISOLATED-MCP-2026-12-21.md). Chromium, a disposable X11 desktop, pinned local SSH fixture, and two gateways lived inside the network namespace. The test Chromium launch option belongs to the nested fixture alone.
- `0e62bf3` preserves nondefault HTTPS ports in the configured authority. Auth, dashboard and installer checks passed 78 cases. Production Cloudflare routing was left alone.

## Bootstrap, provider safety and recovery

- `c26cc2f` introduced explicit optional tool provisioning and inventory, private Tailscale enrollment, validated Cloudflare route import, separate sudo and boot consent, and per-provider readiness. News of a locally healthy gateway is separate from evidence of an OAuth client grant. Later tests must still establish public behavior.
- Requesty identified shell input and pip failure cases and contributed a stateful synthetic Tailscale CLI. Kiro also reviewed route ownership. Reproduced two failures, partial listener creation and success without a rule. Verified the resulting status after mutations and restored the prior listener on failure. The revised focused set passed 41 tests. Existing and foreground listeners are protected. External edits concurrent with an installer are outside its lock.
- A streamed Bash fixture with a real controlling terminal uncovered an unavailable awk in the minimal environment. The checksum reader now uses Bash, rejects mismatched archives and validates only the exact name. Seven shell checks passed. The installer, ingress, CLI, policy and maintenance group passed 114 tests. An earlier invocation named a nonexistent test_cli_help module. The corrected invocation used the actual CLI suites.
- Verified the pinned Linux x86-64 native agent-browser 0.45.1 archive by copying its single executable inside a separate network namespace, checking its mode and running its version command. ARM and macOS packages were still untested here.
- Direct SSH into the legacy ORA8 smoke account was refused. No key was added and the original harness remains restricted to its intended host and account. The dedicated ARM guest is independent, with an unprivileged account and its own normal sudo authentication.
- `ae80a99` coalesces simultaneous topology refreshes per event loop and rejects invalid credential data. Overlapping calls, a cancelled waiter, failed batch recovery, exclusions, damaged metadata and route selection passed 54 checks.
- `8f499f2` fixes the skip link, Follow system theme and New service focus. Chromium run 5 opened 20 views. Shared and responsive checks passed 42 cases. The initial inventory was 182 controls, 112 PASS and 70 UNKNOWN. No page errors. This is an intermediate result. A full-page screenshot taken after a link click exposed a retained scroll position. The next iteration must reset that position and examine actual viewport screenshots.

## Independent acceptance and ARM lab preparation

- `ebc9a69` fixes dashboard backup restore. It validates settings and policy, preserves sensitive live files, and recovers from a failed second write. The independent 17-test maintenance and restore run passed.
- `ff460b6` limits legacy trace imports to bounded transactions and preserves receipt ownership. It also bounds audit metadata, scrubs legacy reads and accounts for SQLite sidecars. Trace and audit runs passed 19 and 10 tests respectively.
- `afcebae` fixes the SSH route selector, manual discovery form labels, credential request retries and missing worker redaction dependency. SVG text measurements are batched. All 27 service controls passed in a disposable Chromium instance, including a real local worker health check, credential panel and binding cleanup.
- Python discovery result at the previous integrated revision was 542 PASS, 0 FAIL and 16 skipped of 558. The automation-profile run exercised all 53 MCP tools in ten groups, all PASS. JS tests against the updated candidate were 32 PASS. The 13 old deferred discovery scenarios retain their skipped/UNKNOWN status until individually verified.
- The browser benchmark intercepted the actual topology endpoints and confirmed each button POST with refreshed data. For 16, 100 and 500 peers, the measured median refresh/render times were 183, 254 and 4291 ms before glyph batching, and 509, 522 and 1899 ms afterward. Concurrent workload affected these samples, especially smaller graphs. These are browser refresh/render measurements with synthetic data, not network latency.
- Independent external workers used Kiro, Claude Code through Bedrock and direct Cloudflare Workers AI. Grok Build returned a useful account-test draft but later reported a spending limit. Other provider failures were recorded in private runner logs. No production configuration was used in the tests.
- The dedicated QEMU guest on Oracle ARM has Ubuntu 24.04.5, a normal non-root account, 13 GB free and a clean Loopback config directory. A new dedicated Cloudflare named tunnel and corresponding private YAML were prepared for this guest. Public DNS and actual interactive installation are still pending.
- Private run evidence lives under `~/.local/state/loopback-next-20261221/validators` in `restore-2`, `traces-1`, `audit-final`, `python-final-1`, `node-final-1`, `mcp-final-1`, `ui-security-2`, `ui-auth-4`, `ui-life-4`, `ui-services-final-6`, `graphbench-2` and `graphbench-3`. The complete UI matrix is in progress.

## Full candidate acceptance

- A full-run-only stale service snapshot exposed a race after binding creation. `6caded2` invalidates the worker cache after save and refreshes persisted bindings when reading cached worker measurements. The independent 13-test worker suite and all 27 service controls passed.
- Full Chromium candidate run `validators/ui-candidate-full` passed all 20 views and all 188 observed controls, plus 42 shared/responsive behavior checks. No browser console exceptions. Earlier full-run failures are retained in the private evidence. The subsequent shield label visual correction `d6a3feb` passed its own six-control topology rerun, including measured label width.
- Final Python candidate run `validators/python-candidate-final` passed 543 of 559 tests, with 16 explicit skips and zero failures. Three automation-profile skips were covered by the independent ten-group, 53-tool MCP fixture run. Thirteen discovery scenario placeholders retain UNKNOWN; see [the coverage map](SCAN-COVERAGE.md).
- Actual HTTP client fixture `validators/oracle-client-fixture-2` passed 19 checks including dashboard session endpoint identity, unauthenticated rejection, PKCE consent via connector key, access and refresh exchange, MCP machine information and rejection after family revocation. The client accepts only the dedicated lab authorities. This is local fixture evidence.
- Oracle ARM cancellation reached the actual installer ingress menu and disconnected with exit 255 before creating config or token. The fresh provision attempt answered both-provider and Python prerequisite prompts and used ordinary guest sudo authorization. The Ubuntu package update fetched indexes and progressed to dpkg. The outer SSH connection then dropped. Guest package state is being checked before resuming. DNS for the dedicated lab hostname was created via the new tunnel. Gateway and external provider reachability remain UNKNOWN at this point.

## Oracle ARM acceptance on 2026-12-22

- The dedicated ORA8 guest completed real interactive package provisioning and Tailscale enrollment with ordinary sudo. The initial install returned FAIL because its 30-second readiness window expired before the gateway became healthy. Both ingress paths subsequently passed 19 live checks each, and a separate external validator repeated them.
- A guarded Cloudflare connector crash recovered to a new process and public health. The first recovery probe returned UNKNOWN because its HTTP client could not establish public health; the corrected probe used the installed HTTP client and passed.
- `f40f8ae` extends the cold installation readiness budget to at least 180 seconds and displays it. Independent focused tests passed 6 of 6. The full Python run passed 549, skipped 16 and failed 0 of 565. Local interactive installation and recovery acceptance passed.
- The guest's sole Serve rule was verified as belonging to Loopback before a lab-only reset. The original private installation state is being preserved for inspection while the corrected source is installed freshly. See the [ARM acceptance report](ORACLE-ARM-INSTALL-REPORT.md) for current verdicts.


## Final versioned acceptance on 2026-12-22

- The deployed-source branch and tree were rechecked at the end of integration. PR 26 remained at `f2af36b93ce00f84ba1307f5f9cf5ce0ffabdb3e` with tree `1e333c83d6e6a44a946b14c95a16a8be8b4121dd`. Remote main remained at `6e392a6`.
- `f40f8ae` corrected the observed cold-install timeout. `1e0786f` applied the startup budget to lifecycle recovery. The 4.0.1 candidate passed a clean guest installation, live ingress, reboot, upgrade and rollback. Earlier failures remain in the [ARM report](ORACLE-ARM-INSTALL-REPORT.md).
- `e5996d2` prepared version 4.1.0 across the runtime and packaging manifests. A distinct version allows health checks to distinguish the previous 4.0.1 runtime during an upgrade. No release was published.
- Independent external runs against the versioned candidate passed 556 Python cases with 16 skips, 32 JavaScript cases, all 53 MCP tools in ten groups, and the full browser matrix of 20 views, 188 controls and 42 behavior checks. The isolated interactive installer and failure recovery also passed. Three Python skips were covered by the MCP fixture suite. Thirteen discovery placeholders remain UNKNOWN.
- A clean 4.1.0 application install in the dedicated ARM guest passed. Both live ingress paths passed 19 checks after installation, after reboot and after rollback. Real local Tailscale inventory and counters, a loopback-only SSH peer and host-key refusal, and 26 sandbox tests passed.
- The first reboot probe sampled before the guest was ready and failed its health and Tailscale checks. A later check confirmed recovery. A repeated reboot with a bounded readiness wait passed. Interactive 4.1.1 upgrade and 4.1.0 rollback preserved credentials and policy. Scoped connector termination recovered public health. `oracle-410-independent` confirmed the recorded results and current service state.
- The [acceptance matrix](ACCEPTANCE-MATRIX.md), [UI report](UI-ACCEPTANCE.md), [benchmarks](INTEGRATION-BENCHMARKS.md) and [reuse decisions](../REUSE-DECISIONS.md) record the final evidence. [Validation digests](evidence-2026-12-21/validation-summary.json) identify the private logs.
- Local benchmark results showed 86.0 MiB idle RSS and 255.2 KiB for all static files on the candidate. The five dashboard budget files total 256,444 bytes. Load varied between runs, so the timing results are preliminary.
- Temporary guest credential copies and the ephemeral SSH fixture were removed. The approved guest, lab tunnel and private Tailscale enrollment remain active. Production was unchanged. The legacy host-only harness, a controlled physical-peer ACL denial, owner-selected production sandbox behavior and hosted CI remain UNKNOWN.

## Release archive verification

- `release-410-final` built the 4.1.0 archive from clean documentation commit `76d75f9`. All three SHA-256 checksums passed. The archive contained the expected runtime version and route-selection module.
- The local archive was built only for verification. No tag, push, release, npm publication or production deployment was performed. The final documentation-only commit was followed by another clean build and checksum verification.
