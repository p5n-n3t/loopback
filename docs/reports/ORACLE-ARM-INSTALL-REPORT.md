# Oracle ARM installation acceptance

## Environment and scope

The approved development environment is a dedicated Ubuntu 24.04.5 ARM guest on ORA8. It runs under an unprivileged, scoped QEMU user service with two virtual CPUs and 3 GiB of guest memory. It has its own disk, account and normal sudo authorization. SSH forwarding binds to the host loopback interface.

The lab uses a new Cloudflare tunnel at [loopback-lab.ziopsyop.tech](https://loopback-lab.ziopsyop.tech/admin) and private Tailscale Serve on the enrolled guest. No production configuration was copied. The production laptop, existing host workloads and original [dashboard](https://loopback.ziopsyop.tech/admin) and [MCP endpoint](https://loopback.ziopsyop.tech/mcp) were left unchanged.

The guest uses software emulation. Its timing is unsuitable for production performance comparisons. The final source candidate is `e5996d2`, version 4.1.0. Later documentation changes leave the runtime tree unchanged.

## Acceptance

| Check | Verdict | Evidence |
| --- | --- | --- |
| Original interactive provisioning | PASS | The first real terminal installation provisioned signed packages, prompted for optional tooling and used normal sudo. The user completed Tailscale sign-in. |
| Original gateway readiness | FAIL | The first installation reported failure after a 30-second health window. The gateway later became healthy. Commit `f40f8ae` increased the cold startup budget. |
| Clean 4.1.0 application installation | PASS | After a guarded guest-only uninstall and state move, the actual installer ran in a PTY, accepted the ingress and service prompts, used normal sudo and exited 0 with new generated credentials. OS packages and the enrolled lab Tailscale identity remained in place. |
| Cloudflare OAuth and MCP | PASS | Nineteen live checks passed after the clean install, after reboot and after rollback. They cover login, endpoint identity, session revocation, OAuth registration and consent, token exchange and refresh, MCP calls and token revocation. |
| Tailscale OAuth and MCP | PASS | The same nineteen checks passed on private Serve at each of the three stages. |
| Local Tailscale inventory and counters | PASS | The scanner listed 12 visible candidates and sampled 12 peer counter records. It made no SSH probes to those peers. |
| SSH discovery and host-key refusal | PASS | A temporary loopback-only SSH server used ephemeral keys. The scanner collected read-only inventory and refused an untrusted host key. |
| Linux sandbox | PASS | The ARM run passed 26 policy and sandbox tests, including actual Landlock enforcement. No owner sandbox setting was changed. |
| Initial 4.1.0 boot probe | FAIL | The first probe ran as soon as SSH returned and found gateway health and Tailscale not yet ready. A later check confirmed both recovered. The test now waits within a bounded readiness window. |
| Reboot with bounded readiness | PASS | A second guest reboot changed the boot ID. The enabled user service, lingering, local gateway health and Tailscale returned. |
| Interactive upgrade and rollback | PASS | The real CLI prompts upgraded to a lab-only 4.1.1 source and rolled back to 4.1.0. Version, service health, and credential and policy hashes were checked. The test source differs only in its runtime version marker. |
| Cloudflare recovery | PASS | A guarded test stopped the single connector owned by the guest's Loopback service and confirmed a new connector and public health. |
| Multiple physical SSH peers and ACL denial | UNKNOWN | The SSH peer was guest-local. A controlled ACL-blocked service and a second dedicated physical peer were unavailable. |
| Legacy ORA8-only harness | UNKNOWN | Access to its required host account was unavailable. The separate guest provided the interactive acceptance evidence. |
| Owner-selected production sandbox | UNKNOWN | The production configuration was preserved. Its behavior was not exercised on the production machine. |

The original 4.0.1 candidate also completed live ingress, reboot, upgrade and rollback checks. The first Cloudflare recovery probe returned UNKNOWN because its HTTP client could not establish public health. The corrected probe used the installed HTTP client and successfully retested connector recovery. Commit `1e0786f` applied the configured cold-start budget to lifecycle recovery operations.

## Evidence and independent validation

The [sanitized 4.1.0 transcript](evidence-2026-12-21/oracle-arm.txt) records the initial probe failure and the successful repeat. The [earlier 4.0.1 transcript](evidence-2026-12-21/oracle-arm-401.txt) records that candidate's checks. An independent external validator ran `oracle-410-independent` and confirmed the recorded acceptance plus the guest's current installed and running version, enabled service and Tailscale state.

Private execution records are under `~/.local/state/loopback-next-20261221/validators`. The dedicated host retains the guarded installer and acceptance logs. The [acceptance matrix](ACCEPTANCE-MATRIX.md) identifies the remaining coverage limits.

## Cleanup receipt

The temporary SSH server and its ephemeral keys were removed by the test. Three guest-side copies of test credentials were removed after validation. The dedicated guest, its Cloudflare tunnel and DNS, private Tailscale enrollment, and the working 4.1.0 service remain available for the requested lab. Prior guest application snapshots and the current generated lab credentials remain in private directories for recovery and access. No production route, service, sudo rule or sandbox setting was changed.
