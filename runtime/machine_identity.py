"""Stable machine identity for staged discovery.

The durable identity of a discovery record is its ``(provider, account, record_id)``
tuple. Addresses, DNS names and aliases are *attributes* of that identity, not
identities themselves: a DHCP lease or a shared NAT address does not prove two
records describe one machine. Weak matches (shared short name, address, DNS name
or SSH endpoint) therefore produce conflicts only.

Two distinct identities are grouped only when an administrator records an
explicit, verified owner mapping (``identity_links`` in the discovery state).
Mappings are stored as identity tuples, not derived host IDs, so they survive
renames and can be removed to split the group again.

This module is pure: no I/O, no clock, no environment access. All ordering is
deterministic so state, snapshots and tests are reproducible.
"""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
from typing import Any, Iterable

IDENTITY_VERSION = 1
PROVIDER_ORDER = ("worker", "ssh_target", "mcp_node", "tailscale", "mesh", "ssh_config", "manual")


def _text(value: Any) -> str:
    return "" if value is None else str(value).strip()


def normalize_address(value: Any) -> str:
    """Normalize an IP literal or lower-case a host name for comparison."""
    text = _text(value).strip("[]").split("%", 1)[0]
    if not text:
        return ""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return text.rstrip(".").lower()


def normalize_dns(value: Any) -> str:
    return _text(value).rstrip(".").lower()


def is_ip(value: Any) -> bool:
    try:
        ipaddress.ip_address(_text(value).strip("[]"))
        return True
    except ValueError:
        return False


def identity_key_from(provider: Any, account: Any, record_id: Any) -> str:
    """Canonical legacy-compatible basis: ``provider|account|record_id``."""
    return "|".join(_text(value).replace("%", "%25").replace("|", "%7C")
                    for value in (provider, account, record_id))


def identity_key(record: dict[str, Any]) -> str:
    provider = _text(record.get("provider"))
    record_id = _text(record.get("record_id"))
    if not provider or not record_id:
        raise ValueError("a discovery record needs both provider and record_id")
    return identity_key_from(provider, record.get("account"), record_id)


def split_identity_key(key: str) -> tuple[str, str, str]:
    parts = str(key).split("|")
    if len(parts) != 3:
        return "", "", ""
    return tuple(part.replace("%7C", "|").replace("%25", "%") for part in parts)


def member_from_key(key: str) -> dict[str, Any]:
    provider, account, record_id = split_identity_key(key)
    return {"provider": provider, "account": account or None, "record_id": record_id}


def members_from_keys(keys: Iterable[str]) -> list[dict[str, Any]]:
    return [member_from_key(k) for k in sorted(set(str(k) for k in keys))]


def canonical_members(members: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    by_key: dict[str, dict[str, Any]] = {}
    for member in members:
        if not isinstance(member, dict):
            continue
        provider, record_id = _text(member.get("provider")), _text(member.get("record_id"))
        if not provider or not record_id:
            continue
        key = identity_key_from(provider, member.get("account"), record_id)
        by_key[key] = {"provider": provider, "account": member.get("account") or None, "record_id": record_id}
    return [by_key[k] for k in sorted(by_key)]


def _digest(fields: Any) -> str:
    return hashlib.sha256(json.dumps(fields, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def route_binding(kind: str, record: dict[str, Any]) -> str:
    """Bind probe evidence to a registry destination, excluding labels and secrets."""
    if kind == "node":
        return _digest([kind, record.get("url"), record.get("credential_revision")])
    return _digest([kind, record.get("host"), int(record.get("port") or 22), record.get("user"),
                    bool(record.get("use_ssh_config")), record.get("identity_file")])


def source_binding(record: dict[str, Any]) -> str | None:
    """Owner links to mutable aliases must expire when an endpoint is reassigned."""
    if record.get("provider") not in {"ssh_target", "ssh_config", "mcp_node", "manual", "worker"}:
        return None
    return _digest([record.get("route_binding"), record.get("ssh"), record.get("dns_name"),
                    sorted(record.get("addresses") or [])])


def host_binding(host: dict[str, Any]) -> str:
    return _digest([sorted(host.get("identity_keys") or []), host.get("ssh"),
                    sorted(host.get("addresses") or []), sorted(host.get("dns_names") or []),
                    {identity_key(s): source_binding(s) for s in host.get("sources") or []}])


def endpoint_id(record: dict[str, Any]) -> str:
    return "ep_" + hashlib.sha256(identity_key(record).encode("utf-8")).hexdigest()[:16]


def endpoint_record(record: dict[str, Any]) -> dict[str, Any]:
    """Return an endpoint record retaining every field of the source record."""
    key = identity_key(record)
    eid = "ep_" + hashlib.sha256(key.encode("utf-8")).hexdigest()[:16]
    data = copy.deepcopy(record)
    data["id"] = eid
    data["endpoint_id"] = eid
    data["identity_key"] = key
    data["provider"] = _text(record.get("provider"))
    data["account"] = record.get("account") or None
    data["record_id"] = _text(record.get("record_id"))
    addresses = sorted({normalize_address(a) for a in record.get("addresses") or [] if normalize_address(a)})
    data["addresses"] = addresses
    dns = normalize_dns(record.get("dns_name"))
    data["dns_name"] = dns or None
    data["name"] = _text(record.get("name")) or None
    return data


def machine_id_for_keys(keys: Iterable[str]) -> str:
    """Stable machine ID.

    A single provider identity keeps the original ``host_id_for`` value so
    existing state, probe results and exclusions retain their IDs. A verified
    group hashes the sorted identity keys, which makes ordering irrelevant.
    """
    unique = sorted(set(str(k) for k in keys))
    if len(unique) == 1:
        basis = unique[0]
    else:
        basis = json.dumps(unique, separators=(",", ":"), ensure_ascii=True)
    return "h_" + hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def link_id_for(members: Iterable[dict[str, Any]] | Iterable[str]) -> str:
    pairs: list[tuple[str, str, str]] = []
    for member in members:
        if isinstance(member, str):
            provider, account, record_id = split_identity_key(member)
        elif isinstance(member, dict):
            provider, account, record_id = _text(member.get("provider")), _text(member.get("account")), _text(member.get("record_id"))
        else:
            continue
        if provider and record_id:
            pairs.append((provider, account, record_id))
    basis = json.dumps(sorted(set(pairs)), separators=(",", ":"), ensure_ascii=True)
    return "lnk_" + hashlib.sha256(basis.encode("utf-8")).hexdigest()[:12]


def _timestamp(value: Any) -> float:
    try:
        return float(value or 0)
    except (ValueError, TypeError):
        return 0.0


def dedupe_records(records: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Collapse exact duplicate provider identities, preserving first-seen order."""
    by_key: dict[str, dict[str, Any]] = {}
    order: list[str] = []
    for record in records:
        if not isinstance(record, dict):
            continue
        try:
            key = identity_key(record)
        except ValueError:
            continue
        if key not in by_key:
            by_key[key] = copy.deepcopy(record)
            order.append(key)
            continue
        base = by_key[key]
        merged_addresses = sorted({normalize_address(a) for a in [*(base.get("addresses") or []), *(record.get("addresses") or [])]
                                   if normalize_address(a)})
        if _timestamp(record.get("observed_at")) >= _timestamp(base.get("observed_at")):
            newer = copy.deepcopy(record)
            base.update(newer)
        base["addresses"] = merged_addresses
        # Keep the freshest non-empty DNS name if the newer record omitted it.
        if not base.get("dns_name") and record.get("dns_name"):
            base["dns_name"] = record["dns_name"]
    return [by_key[k] for k in order]


def _find(parent: dict[str, str], key: str) -> str:
    root = key
    while parent[root] != root:
        root = parent[root]
    while parent[key] != root:
        parent[key], key = root, parent[key]
    return root


def _union(parent: dict[str, str], a: str, b: str) -> None:
    ra, rb = _find(parent, a), _find(parent, b)
    if ra == rb:
        return
    # Deterministic root: lexicographically smaller key wins.
    if ra < rb:
        parent[rb] = ra
    else:
        parent[ra] = rb


def _conflict_tokens(machine: dict[str, Any]) -> tuple[set[str], set[str], set[str]]:
    addresses: set[str] = set()
    dns_names: set[str] = set()
    short_names: set[str] = set()
    for rec in machine.get("records") or []:
        for value in rec.get("addresses") or []:
            addr = normalize_address(value)
            if addr:
                addresses.add(addr)
        dns = normalize_dns(rec.get("dns_name"))
        if dns:
            dns_names.add(dns)
            short_names.add(dns.split(".", 1)[0])
        name = normalize_dns(rec.get("name"))
        if name:
            short_names.add(name.split(".", 1)[0])
        ssh = rec.get("ssh") or {}
        endpoint = ssh.get("endpoint")
        if endpoint:
            if is_ip(endpoint):
                addresses.add(normalize_address(endpoint))
            else:
                dns = normalize_dns(endpoint)
                if dns:
                    dns_names.add(dns)
                    short_names.add(dns.split(".", 1)[0])
        alias = ssh.get("alias")
        if alias:
            short_names.add(normalize_dns(alias).split(".", 1)[0])
    return addresses, dns_names, short_names


def conflicts_for(machines: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    """Weak matches across distinct machines: report, never merge."""
    address_index: dict[str, set[str]] = {}
    dns_index: dict[str, set[str]] = {}
    short_index: dict[str, set[str]] = {}
    for machine in machines:
        mid = machine["machine_id"]
        addrs, dns, shorts = _conflict_tokens(machine)
        for value in addrs:
            address_index.setdefault(value, set()).add(mid)
        for value in dns:
            dns_index.setdefault(value, set()).add(mid)
        for value in shorts:
            short_index.setdefault(value, set()).add(mid)
    conflicts: list[dict[str, Any]] = []
    for address, ids in sorted(address_index.items()):
        if len(ids) > 1:
            ordered = sorted(ids)
            conflicts.append({"kind": "shared_address", "address": address, "host_ids": ordered, "machine_ids": ordered,
                              "resolution": "Records share an address but not a provider identity. They stay separate until "
                                            "an administrator verifies and links them."})
    for dns, ids in sorted(dns_index.items()):
        if len(ids) > 1:
            ordered = sorted(ids)
            conflicts.append({"kind": "shared_dns_name", "dns_name": dns, "host_ids": ordered, "machine_ids": ordered,
                              "resolution": "Records share a DNS name but not a provider identity. They stay separate until "
                                            "an administrator verifies and links them."})
    for short, ids in sorted(short_index.items()):
        if len(ids) > 1:
            ordered = sorted(ids)
            conflicts.append({"kind": "same_short_name", "name": short, "host_ids": ordered, "machine_ids": ordered,
                              "resolution": "Hosts share a short name but no provider identity. They stay separate until "
                                            "an administrator verifies and links them."})
    conflicts.sort(key=lambda c: (c["kind"], str(c.get("name") or c.get("address") or c.get("dns_name") or "")))
    return conflicts


def group_records(records: Iterable[dict[str, Any]], links: Iterable[dict[str, Any]] | None = None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Group records by stable provider identity plus explicit owner mappings.

    Returns ``(machines, conflicts)``. Each machine carries its machine ID, the
    sorted identity keys, its endpoints (one per retained source record) and
    every source record. Distinct identities are never merged on addresses or
    names; exact duplicate identities collapse into one.
    """
    unique = dedupe_records(records)
    by_key = {identity_key(rec): rec for rec in unique}
    keys = sorted(by_key)
    parent = {key: key for key in keys}
    link_by_key: dict[str, set[str]] = {}
    for link in links or []:
        if not isinstance(link, dict) or link.get("kind") != "owner_verified":
            continue
        member_keys: list[str] = []
        for member in link.get("members") or []:
            if not isinstance(member, dict):
                continue
            try:
                key = identity_key(member)
            except ValueError:
                continue
            if key in parent:
                member_keys.append(key)
        member_keys = sorted(set(member_keys))
        expected = link.get("bindings") or {}
        if any(source_binding(by_key[k]) != expected.get(k) for k in member_keys):
            continue
        if len(member_keys) < 2:
            continue
        lid = str(link.get("id") or link_id_for(member_keys))
        for key in member_keys[1:]:
            _union(parent, member_keys[0], key)
        for key in member_keys:
            link_by_key.setdefault(key, set()).add(lid)
    groups: dict[str, list[str]] = {}
    for key in keys:
        groups.setdefault(_find(parent, key), []).append(key)
    machines: list[dict[str, Any]] = []
    for _root, member_keys in sorted(groups.items(), key=lambda item: item[1][0]):
        member_keys = sorted(member_keys)
        recs = [by_key[k] for k in member_keys]
        link_ids = sorted({lid for key in member_keys for lid in link_by_key.get(key, set())})
        machines.append({
            "machine_id": machine_id_for_keys(member_keys),
            "identity_keys": member_keys,
            "link_id": link_ids[0] if len(link_ids) == 1 else None,
            "link_ids": link_ids,
            "records": recs,
            "endpoints": [endpoint_record(rec) for rec in recs],
        })
    return machines, conflicts_for(machines)


__all__ = ["IDENTITY_VERSION", "PROVIDER_ORDER", "normalize_address", "normalize_dns", "is_ip", "identity_key_from",
           "identity_key", "split_identity_key", "member_from_key", "members_from_keys", "canonical_members",
           "endpoint_id", "endpoint_record", "machine_id_for_keys", "link_id_for", "dedupe_records", "conflicts_for",
           "group_records"]
