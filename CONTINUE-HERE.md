# ORA1 release handoff · 4.2.0 · 26 December 2026

Base 87c84b7 plus installer snapshot d2f133d. Compare running files with runtime/ and check the service after upgrade. Roll back with the local Loopback rollback command and the pre-upgrade snapshot if health or discovery fails. Never copy production credentials to fixtures.

OpenAI listed tools at 05:27 UTC before browser and desktop switches changed at 09:12–09:13. No later OAuth list was observed by 10:32. Both switches off reproduce the connector’s 41 names. Fresh local and Cloudflare lists matched all 53. Refresh the connector catalog and compare the next tools/list audit fingerprint. Client preflight remains unknown.

Six primary groups retain the original deep links. Security → System isolation governs new shell processes. File tool restrictions alone do not confine commands. API tokens created before this upgrade retain existing permissions. Review and replace any legacy admin-scoped token.

Candidate checks passed 1,065 Python tests (16 skipped), 33 JS tests, 53 tool fixtures including isolated X11, independent gateway processes and offline installation/rollback. Chromium and WebKit screenshots exercise fixture data. Cloudflare mutation and browser login in the new installer still need a disposable live zone. No production desktop or remote enrollment assumed.

# Loopback remote branch audit

Compared all 20 non-main heads advertised by GitHub with `origin/main` at `87c84b7`. GitHub PR states and merge commit IDs were checked with `gh pr list`. For merged PRs, every path changed between branch and merge base has identical content at the branch tip and the cited squash commit. Counts below refer to those paths. Later changes on main were checked independently for the four open PRs.

| Branch | Tip | Evidence and disposition |
| --- | --- | --- |
| `codex/automatic-failure-tracing` | `e67cc86` | PR #19 squash `2598b92`, 20/20 paths identical. |
| `codex/enrich-repo-docs` | `219e22c` | PR #20 squash `fadc582`, 11/11. |
| `codex/live-ingress-hostnames` | `ee11fe1` | PR #22 squash `6e392a6`, 4/4. |
| `codex/loopback-v2-2026-10-06` | `a849ec0` | PR #1 squash `827f4b4`, 24/24. |
| `codex/loopback-v2-platform-2026-10-06` | `e701347` | Divergent v3-era implementation, no PR, 35 branch-side commits. Current CI, auth, MCP, policy, and packaging independently supersede its old runtime. Its exact `requirements-dev.txt`, `tests/test_server_smoke.py`, `docs/CLIENTS.md`, and `docs/POLICY.md` are absent on main. Any desired coverage or documentation would need a targeted port to the current architecture. |
| `codex/loopback-v3-agent-fabric` | `07b0f76` | Tip is a direct ancestor of main. |
| `codex/loopback-v3-desktop-2026-10-06` | `37b0328` | PR #3 squash `82b9fc9`, 13/13. |
| `codex/loopback-v3-extras-2026-10-06` | `485fb70` | PR #2 squash `ad94b0b`, 14/14. |
| `codex/ngrok-route-discovery` | `8863b0b` | PR #17 squash `4ad742e`, 4/4. |
| `codex/recovery-validation-20261101` | `590510f` | PR #16 squash `bf2f08c`, 38/38. |
| `codex/release-v4.0.1` | `e6b0ad6` | PR #21 squash `5e1f9b3`, 12/12. |
| `codex/ssh-execution-receipts` | `2e8c237` | PR #18 squash `41a9e4a`, 4/4. |
| `fix/discovered-tailnet-topology` | `72024d8` | PR #24 remains open. MagicDNS fallback, discovery tests and unmanaged peer rendering are in main. Current refresh uses `list_if_stale`, with broader topology reconciliation of registered endpoints, machine identity and provider records. No outstanding branch feature identified. |
| `fix/landlock-privilege-diagnostics` | `376e7f4` | PR #25 remains open. All added nonblank lines from docs, sandbox, server and trace tests are in main. The server file contains other later edits. |
| `fix/production-readiness-20261220` | `f2af36b` | PR #26 remains open. Its 20 touched paths were checked. Main includes the public OAuth checks, topology, diagnostic traces, dashboard sandbox and connector lifecycle work. Remaining literal differences are superseded by the OAuth reporter's boolean result, broader topology reconciliation and `IngressManager._systemd_connector` ownership checks while stopped. No outstanding branch feature identified. |
| `fix/public-oauth-install-readiness` | `59923f5` | PR #23 remains open. Main contains the route documentation, OAuth probe tests, metadata checks and upgraded boolean reporting. Installer commit `cde36c0` further gates advertised endpoints on health and discovery. |
| `ls/1-so-i-am-starting-this-prompt-task-with-t-_EO8` | `30f0030` | Latest PR #7 squash `d3e00db`, 2/2. Earlier PRs #4–#6 merged. |
| `ls/16-review-handoff-and-update-dashboard-desi-1o9R` | `fafca24` | Latest PR #14 squash `1071bb4`, 16/16. Earlier PRs #8 and #10–#13 merged. |
| `ls/17-continue-my-existing-loopback-project-us-Mdy5` | `8ac4dbf` | PR #9 squash `66c4891`, 46/46. |
| `ls/26-continue-loopback-using-claude-opus-5-5--P5uJ` | `411eaee` | PR #15 squash `c1c7967`, 38/38. |

The four open PRs are covered by main's `3b8037a` source integration and subsequent code. Their GitHub state remains open. Branches, PRs, and the integration worktree were left untouched.


# Continue Loopback here

## Fresh connection acceptance — 31 October 2026

PR 12 is merged. The owner confirms the updated runtime works through Claude.
Claude passes all eight coding, terminal, job, HTTPS, and ora8 checks without prompts.
ChatGPT's original connection still reports only `loopback:read` after the upgrade.
The owner confirms they retained that connection rather than completing fresh authorization.
A fresh `Loopback Coding` connection shows all four scopes on the consent page.
After consent, ChatGPT reports all four scopes and passes directory creation, file write, readback, and Python execution.
No further runtime change is necessary for this recovery.
Use the new connection. The old in-chat reconnect dialog remains unverified and is not the successful recovery path.
Read [the acceptance record](docs/reports/FRESH-CONNECTION-ACCEPTANCE-2026-10-31.md) and [the new failure report](docs/reports/CHATGPT-WRITING-BLOCK-2026-10-31.md).
ChatGPT's full eight-step suite, repeated conversations, and timed token refresh remain acceptance checks.
The sections below retain the earlier investigation state.

## Scope recovery — 31 October 2026

PR 11 is merged. This branch continues from main `3e71531`.
The new ChatGPT report records successful reads and a write-triggered reconnect.
The supplied Claude file repeats the October 29 report, including its original date.
The candidate removes the read-only discovery hint and publishes each tool's OAuth scope.
Insufficient OAuth scopes return a tool-level authentication challenge before execution.
API token denials and machine policy approvals retain their separate behavior.
`permissions` reports the caller's grant scopes without credentials.
Read [the investigation](docs/reports/SCOPE-RECOVERY-2026-10-31.md).
Desktop deployment and an actual ChatGPT browser retry remain required.

## Reconnect investigation — 29 October 2026

PR 10 is merged. This branch continues from main `38c280b`.
Claude reports seven passing test groups. ChatGPT reconnect remains unresolved.
The candidate corrects invalid-token challenges and validates refresh scope before rotation.
All 234 tests pass. Both fixture client catalogs contain the same 40 tools.
Read [the investigation](docs/reports/RECONNECT-INVESTIGATION-2026-10-29.md) and [protocol evidence](docs/proof/RECONNECT-2026-10-29.json).
The candidate needs the supported desktop updater, then a ChatGPT metadata refresh and a fresh conversation.
The older rollout sections below retain their historical scope.

## Current rollout — 28 October 2026

PR [10](https://github.com/p5n-n3t/loopback/pull/10) is open on `ls/16-review-handoff-and-update-dashboard-desi-1o9R`.
The owner deployed source `41a7c0f` on the desktop through the supported updater.
The running desktop uses Python 3.13.14, retains Landlock, and advertises public, Basic-secret, and form-secret OAuth clients.
The owner recovered dashboard access and installed the ora8 worker through Fleet.
All 12 ora8 worker runtime hashes match the reviewed source. Setup, telemetry, and read-only discovery pass.
Ora8 has no configured bindings. Zero managed processes is expected.
Read [the rollout evidence](docs/proof/ROLLOUT-2026-10-28.json) and [the current checkpoint](docs/CONTINUATION-2026-10-28-RESUMED.md).

## Validation

The owner reports `invalid_client_metadata` during ChatGPT web authorization.
ChatGPT's published CIMD document offers `none` but prefers `private_key_jwt`.
The candidate fix selects the shared public method. It preserves PKCE and rejects unsupported JWT assertions.
All 230 tests pass. Real HTTP consent, exchange, refresh, MCP access, and revocation pass in an isolated gateway.
Read [the CIMD evidence](docs/proof/CHATGPT-CIMD-2026-10-28.json).
This fix still needs the desktop updater and an actual ChatGPT browser retry.

- All 230 local tests pass with the CIMD correction. The prior revision passes PR 10 CI.
- The separate ora8 lab run passes all 13 checks, including real OAuth/MCP, recovery, upgrade, rollback, and cleanup.
- Public health and OAuth metadata return 200 with a descriptive Loopback user-agent.
- Cloudflare rejects Python's default user-agent with error 1010. No Cloudflare setting changes occur.
- Existing RotoXY routes remain unchanged. ora2 and ora4 remain excluded.

## Remaining acceptance

Actual ChatGPT/Claude browser authorization and refresh, live ngrok connectivity, and rollout verification for other workers remain open.
Ora8 worker setup does not create or expose an MCP service. Do not invent a service or public route.
The current MCP connection proves existing agent access, not fresh provider browser authorization.
Use supported account access. Keep credentials and enrollment links out of Git and chat.
The historical checkpoint sections retain earlier blockers. The current rollout evidence supersedes their undeployed-desktop and missing-ora8 statements.
