"""Bounded owner-facing projection of existing security evidence.

Source records have different identity guarantees. The projection deliberately
omits free-text details and does not assign unidentified network events to nodes.
"""
from __future__ import annotations

import math
import re
from typing import Any

_IDENTIFIER = re.compile(r"^[a-zA-Z0-9_.:-]{1,100}$")


def _identifier(value: Any) -> str | None:
    if isinstance(value, str) and _IDENTIFIER.fullmatch(value):
        return value
    return None


def project_events(ctx, limit: int = 100) -> dict[str, Any]:
    limit = max(1, min(limit, 250))
    sources = [
        ("gateway", lambda: ctx.audit.recent(limit + 1)),
        ("authentication", lambda: ctx.auth.recent_events(limit + 1)),
    ]
    gaps = ["Upstream and uninstrumented local activity is unknown."]
    if ctx.shield is not None:
        sources.append(("shield", lambda: ctx.shield.store.events(limit + 1)))
    else:
        gaps.append("Shield evidence unavailable.")
    events = []
    truncated = False
    for source, read in sources:
        try:
            rows = read()
        except Exception:
            gaps.append(f"{source} evidence unavailable.")
            continue
        truncated |= len(rows) > limit
        for row in rows[:limit]:
            ts = row.get("ts")
            if type(ts) not in (int, float) or not math.isfinite(ts):
                continue
            if source == "gateway":
                status = row.get("status")
                tool = row.get("tool")
                if status not in {"control_denied", "insufficient_scope", "policy_denied", "denied", "request_too_large", "quota_exceeded"} and tool not in {"security_control.pause", "security_control.resume", "sandbox.change", "policy.change", "admin.ingress.cloudflare", "admin.node.add", "admin.node.delete"}:
                    continue
                detail = row.get("detail")
                control = _identifier(detail.get("control_id")) if isinstance(detail, dict) else None
                operation = _identifier(tool)
                decision = "deny" if status != "ok" else "pause" if tool.endswith(".pause") else "resume" if tool.endswith(".resume") else "changed"
                reason = _identifier(status)
            elif source == "authentication":
                operation = _identifier(row.get("event"))
                decision = "observed"
                reason = operation
                control = None
            else:
                operation = _identifier(row.get("kind"))
                decision = _identifier(row.get("action")) or "unknown"
                reason = operation
                control = None
            events.append({
                "ts": ts, "source": source, "operation": operation,
                "decision": decision, "reason": reason,
                "control_ref": control, "principal_ref": None,
                "grant_ref": None, "target_ref": None, "ip_confidence": "unknown",
            })
    events.sort(key=lambda row: row["ts"], reverse=True)
    return {"events": events[:limit], "truncated": truncated or len(events) > limit,
            "coverage": "Recent local source records; upstream coverage unknown.",
            "gaps": gaps}
