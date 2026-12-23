# Loopback integration architecture

This design accompanies the December 2026 integration branch. See [the journal](reports/INTEGRATION-JOURNAL-2026-12-21.md) for implementation evidence and the [existing architecture](ARCHITECTURE.md) for the stable gateway contracts.

## Ingress and endpoint identity

```mermaid
flowchart LR
    C["Client browser or MCP client"]
    CF["Configured Cloudflare hostname"]
    TS["Optional Tailscale Serve hostname"]
    G["Loopback on localhost"]
    A["Configured host and provider"]
    D["/admin and /mcp"]
    C --> CF --> G
    C -.-> TS -.-> G
    G --> A --> D
```

The existing public deployment uses [loopback.ziopsyop.tech](https://loopback.ziopsyop.tech/admin). An installation can configure additional ingress providers. The sign-in page and authenticated dashboard show the configured hostname and provider matching the request authority. Unrecognized authorities receive a fallback display and cannot add a trusted hostname. OAuth metadata and MCP authentication use the configured endpoint identity.

## Network observations and authorized operations

```mermaid
flowchart LR
    subgraph G["Loopback gateway"]
        S["Local staged scanner"]
        I["Machine identity and evidence"]
        P["Registered routes and policy"]
        M["Local counter samples"]
        T["Existing topology SVG"]
        R["Route ranking and validation"]
        A["Existing audit and trace store"]
        S --> I
        I --> T
        M --> T
        I --> R
        P --> R
        R --> A
    end
    TS["Local VPN status"] --> S
    TS --> M
    REG["SSH / MCP / worker registries"] --> P
    REG --> S
    U["Authenticated administrator"] --> T
    C["Authenticated MCP caller"] --> R
    R -- "one authorized dispatch" --> D["Registered destination"]
```

Discovery observations are scoped to their provider and account. A machine can have multiple endpoint records. Durable grouping relies on verified identity evidence or an explicit owner mapping. Names and addresses remain useful for identifying possible matches. Registration, observed connectivity, measured traffic and authorization each have independent evidence and freshness.

The traffic graph describes local observed transfers; a zero delta is valid only when both samples support it. A missing, reset or stale counter has unknown throughput. It cannot establish traffic between two arbitrary remote peers. Active probing remains limited to authorized registered targets.

Route recommendation must evaluate the caller, operation, target identity, capability, current exclusion, policy and approval before choosing a route. A route decision is bounded by its evidence at dispatch time. A failed or indeterminate write has an explicit outcome and is never automatically replayed.

## Lifecycle and verification

```mermaid
flowchart TD
    I["Interactive install"] --> P["Inspect prerequisites and saved configuration"]
    P --> C["Review chosen capabilities and ingress"]
    C --> O{"Connector ownership known?"}
    O -- "Independent service" --> E["Preserve owner and validate readiness"]
    O -- "Loopback managed" --> L["Start through the configured supervisor"]
    O -- "Ambiguous" --> H["Report conflict for owner decision"]
    E --> V["Local health, edge, public OAuth and MCP checks"]
    L --> V
    V --> U["Reviewed upgrade or rollback"]
    U --> V
```

The existing production hostname serves the dashboard and MCP paths on one origin. OAuth metadata, login/session and CSRF protection are part of the public endpoint contract. Installation must preserve existing user configuration and service ownership. A fresh installation must retain secure defaults and use ordinary OS authorization.

All integration and acceptance tests run with disposable credentials and fixture state. The local test runner uses a private network namespace and guarded provider executables. Actual public routing, interactive ARM installation, service persistence and reboot require a separately authorized development environment.

## Review ownership

| Workstream | Implementation area |
|---|---|
| Identity | Scanner, identity records and owner reconciliation |
| Visualization | Local traffic sampling, graph, dashboard presentation |
| Routing | Registered endpoint ranking, authorization and dispatch |
| Installer | Dependencies, prompts, connector/service management and rollback |
| Verification | Isolation, independent browser and MCP acceptance |
| Diagnostics | Redaction, monitoring, benchmarks, documentation and release checks |

Each workstream has an independent reviewer and a test report. See the [verification journal](reports/INTEGRATION-JOURNAL-2026-12-21.md) for observed outcomes.
