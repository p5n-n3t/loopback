"""Read-only checks against the current discovery exclusion policy."""

from __future__ import annotations

from typing import Any

from scan import identity_tokens, is_excluded


def ssh_exclusion(ctx: Any, target: str, record: dict[str, Any] | None = None) -> str | None:
    """Match a registered alias and endpoint without DNS resolution or network I/O.

    Use the current configuration at the point of contact. Exclusion of a
    destination applies even when a previously collected sample exists.
    """
    config = getattr(getattr(ctx, "config", None), "data", {}) or {}
    excluded = (config.get("discovery") or {}).get("excluded_targets") or []
    if target == "local" or not excluded:
        return None
    if record is None:
        lookup = getattr(getattr(ctx, "ssh", None), "get", None)
        if callable(lookup):
            try:
                record = lookup(target)
            except KeyError:
                record = None
    record = record or {}
    endpoint = record.get("host")
    tokens = identity_tokens({
        "provider": "ssh_config",
        "record_id": target,
        "name": target,
        "addresses": [endpoint] if endpoint else [],
        "ssh": {"alias": target, "endpoint": endpoint},
    })
    return is_excluded(tokens, excluded)
