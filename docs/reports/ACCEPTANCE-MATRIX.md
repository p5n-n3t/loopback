# Integration acceptance matrix

The code candidate is `e5996d2` with version 4.1.0, verified on 2026-12-22. Later documentation commits do not change runtime behavior. PASS describes the stated scope. FAIL records observed failures. UNKNOWN identifies coverage that was not established.

| ID | Requirement | Expected and observed | Verdict | Evidence |
| --- | --- | --- | --- | --- |
| U01 | Python regression and security | 572 cases ran, 556 passed, 16 skipped, zero failed | PASS | `python-410-final` |
| U02 | JavaScript regression | 32 passed, zero failed or skipped | PASS | `mcp-js-410-final` |
| U03 | MCP tools | 53 catalog tools exercised in 10 grouped cases with disposable fixtures | PASS | [MCP report](ISOLATED-MCP-2026-12-21.md), `mcp-js-410-final` |
| U04 | Dashboard interaction | 20 views, 188 observed controls, 42 behavior checks, zero console errors | PASS | [UI report](UI-ACCEPTANCE.md), `ui-version-410-full` |
| U05 | Deferred discovery scenarios | 13 placeholders remain skipped. Related tests provide narrower coverage | UNKNOWN | [Scenario coverage](SCAN-COVERAGE.md) |
| U06 | Automation-profile skips | Three Python skips were exercised by the separate MCP fixture suite | PASS | [MCP report](ISOLATED-MCP-2026-12-21.md) |
| U07 | Interactive local lifecycle | Cancellation, clean install, repeat install, upgrade, rollback and failed dependency recovery | PASS | `installer-410-final` |
| U08 | Performance and size | Five dashboard files total 256,444 bytes against a 262,144-byte limit | PASS | [Benchmarks](INTEGRATION-BENCHMARKS.md), `candidate-benchmark-final` |
| L01 | Fresh ARM installation and ingress | Real terminal prompts, normal sudo, Cloudflare and private Tailscale OAuth and MCP | PASS | [ARM report](ORACLE-ARM-INSTALL-REPORT.md) |
| L02 | Boot persistence | Guest boot ID changed and service, linger, health and Tailscale recovered | PASS | [ARM report](ORACLE-ARM-INSTALL-REPORT.md) |
| L03 | Upgrade and rollback | Interactive version changes, service health and credential and policy preservation | PASS | [ARM report](ORACLE-ARM-INSTALL-REPORT.md) |
| L04 | Connector recovery | The guest's owned connector was stopped and a replacement restored public health | PASS | [ARM report](ORACLE-ARM-INSTALL-REPORT.md) |
| L05 | Real discovery and sandbox | Local Tailscale inventory and counter sampling, loopback SSH host-key refusal, 26 sandbox tests | PASS | [ARM report](ORACLE-ARM-INSTALL-REPORT.md) |
| L06 | Multi-host SSH and ACL-blocked service | No dedicated second physical lab peer or controlled ACL denial was available | UNKNOWN | [Scenario coverage](SCAN-COVERAGE.md) |
| L07 | Legacy ORA8-only smoke harness | Its required host account could not be accessed | UNKNOWN | [ARM report](ORACLE-ARM-INSTALL-REPORT.md) |
| L08 | Owner-selected production sandbox | Configuration left unchanged. Policy fixtures and ARM Landlock enforcement passed | UNKNOWN | [ARM report](ORACLE-ARM-INSTALL-REPORT.md) |
| R01 | Release archive and checksums | Local build and integrity verification recorded in the journal | PASS | [Integration journal](INTEGRATION-JOURNAL-2026-12-21.md) |
| R02 | Hosted CI and production rollout | No hosted run or deployment has been performed | UNKNOWN | [Integration journal](INTEGRATION-JOURNAL-2026-12-21.md) |

The names in the evidence column identify private runs under `~/.local/state/loopback-next-20261221/validators`. The [validation summary](evidence-2026-12-21/validation-summary.json) records the candidate commit, runtime tree and private log digests. The public evidence files contain only fixture screenshots, control results, tool names and sanitized lab assertions. The initial failed installation and premature reboot probe are retained in the ARM report.
