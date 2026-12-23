"""Local usage-value ledger. Hypothetical arithmetic only.

This module never calls a provider, never benchmarks a live model, and never
treats a counterfactual or an allocated fee as cash spent. Identifiers stay
on the ledger records. The summary is numeric and read-only.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_EVEN
from types import MappingProxyType
from typing import Iterable, Mapping

SCHEMA = 1
MILLION = Decimal(1_000_000)
MONEY = Decimal("0.00000001")
ZERO_MONEY = Decimal("0.00000000")
ARMS = ("cli", "web_loopback")
BILLING_STATUSES = frozenset({"known_incremental", "known_included", "unknown"})
SCOPE_FIELDS = ("account", "grant_ref", "provider", "period", "task_type")
ALLOCATION_SINGLE_SCOPE_FIELDS = ("account", "grant_ref", "provider", "period")
UTILIZATION_KEYS = frozenset({"low", "central", "high"})

# A descriptive comparison is not a savings claim. Eight accepted jobs cannot
# support one. These floors match the handover's minimum descriptive report.
MIN_MATCHED_PAIRS = 30
MIN_TASK_TYPES = 3


class LedgerError(ValueError):
    """Rejected synthetic record. Nothing was stored."""


def _quantize(amount: Decimal, *, name: str = "amount") -> Decimal:
    if not isinstance(amount, Decimal):
        raise LedgerError(f"invalid {name}")
    try:
        if amount.is_snan() or not amount.is_finite():
            raise LedgerError(f"non-finite {name}")
        quantized = amount.quantize(MONEY, rounding=ROUND_HALF_EVEN)
    except InvalidOperation as exc:
        raise LedgerError(f"invalid {name}") from exc
    return ZERO_MONEY if quantized == 0 else quantized


def _text_amount(amount: Decimal) -> str:
    if amount == 0:
        amount = ZERO_MONEY
    return format(amount, "f")


def _raw_decimal(value: Decimal | int | str, *, name: str = "amount") -> Decimal:
    if isinstance(value, bool) or not isinstance(value, (Decimal, int, str)):
        raise LedgerError(f"invalid {name}")
    if isinstance(value, str) and not value.strip():
        raise LedgerError(f"invalid {name}")
    try:
        amount = value if isinstance(value, Decimal) else Decimal(value if isinstance(value, int) else value.strip())
        if amount.is_snan() or not amount.is_finite():
            raise LedgerError(f"non-finite {name}")
    except InvalidOperation as exc:
        raise LedgerError(f"invalid {name}") from exc
    return Decimal(0) if amount == 0 else amount


def _money(value: Decimal | int | str, *, name: str = "amount") -> Decimal:
    return _quantize(_raw_decimal(value, name=name), name=name)


def _text(value: str, *, name: str, limit: int = 80) -> str:
    if not isinstance(value, str):
        raise LedgerError(f"invalid {name}")
    stripped = value.strip()
    if not stripped or len(stripped) > limit:
        raise LedgerError(f"invalid {name}")
    return stripped


def _opt_text(value: str, *, name: str, limit: int = 80) -> str:
    if not isinstance(value, str):
        raise LedgerError(f"invalid {name}")
    if value == "":
        return ""
    stripped = value.strip()
    if not stripped or len(stripped) > limit:
        raise LedgerError(f"invalid {name}")
    return stripped


def _nullable_text(value: str | None, *, name: str, limit: int = 80) -> str | None:
    if value is None:
        return None
    return _text(value, name=name, limit=limit)


def _currency(value: str) -> str:
    return _text(value, name="currency", limit=8).upper()


def _bool(value: bool, *, name: str) -> bool:
    if type(value) is not bool:
        raise LedgerError(f"invalid {name}")
    return value


def _count(value: int | None, *, name: str) -> int | None:
    if value is None:
        return None
    if type(value) is not int or value < 0:
        raise LedgerError(f"invalid {name}")
    return value


def _required_count(value: int, *, name: str) -> int:
    if type(value) is not int or value < 0:
        raise LedgerError(f"invalid {name}")
    return value


def _validate_billing_charge(billing: str, charge: Decimal | int | str | None) -> tuple[str, Decimal | None]:
    if not isinstance(billing, str) or billing not in BILLING_STATUSES:
        raise LedgerError("unknown billing status")
    if billing == "unknown":
        if charge is not None:
            raise LedgerError("unknown billing cannot carry a charge")
        return billing, None
    if charge is None:
        if billing == "known_included":
            raise LedgerError("included allowance has zero incremental charge")
        raise LedgerError("known incremental charge required")
    raw = _raw_decimal(charge, name="charge")
    if billing == "known_included":
        if raw != 0:
            raise LedgerError("included allowance has zero incremental charge")
        return billing, ZERO_MONEY
    if raw < 0:
        raise LedgerError("negative charge")
    return billing, _quantize(raw, name="charge")


def _parse_iso_instant(value: str, *, name: str) -> tuple[str, date | datetime]:
    text = _text(value, name=name, limit=40)
    if "T" not in text and "t" not in text and " " not in text:
        try:
            parsed_date = date.fromisoformat(text)
        except ValueError as exc:
            raise LedgerError(f"invalid {name}") from exc
        if parsed_date.isoformat() != text:
            raise LedgerError(f"invalid {name}")
        return ("date", parsed_date)
    normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        parsed_dt = datetime.fromisoformat(normalized)
    except ValueError as exc:
        raise LedgerError(f"invalid {name}") from exc
    if parsed_dt.tzinfo is None or parsed_dt.utcoffset() is None:
        raise LedgerError(f"timezone required for {name}")
    return ("datetime", parsed_dt.astimezone(timezone.utc))


def _is_before(left: str, right: str, *, left_name: str, right_name: str) -> bool:
    l_kind, l_val = _parse_iso_instant(left, name=left_name)
    r_kind, r_val = _parse_iso_instant(right, name=right_name)
    if l_kind == "date" and r_kind == "date":
        return l_val < r_val  # type: ignore[operator]
    if l_kind == "datetime" and r_kind == "datetime":
        return l_val < r_val  # type: ignore[operator]
    if l_kind == "date" and r_kind == "datetime":
        return l_val < r_val.date()  # type: ignore[union-attr,operator]
    return l_val.date() < r_val  # type: ignore[union-attr,operator]


def _is_possibly_after(observed_at: str, fresh_until: str) -> bool:
    o_kind, o_val = _parse_iso_instant(observed_at, name="observed_at")
    f_kind, f_val = _parse_iso_instant(fresh_until, name="fresh_until")
    if o_kind == "date" and f_kind == "date":
        return o_val > f_val  # type: ignore[operator]
    if o_kind == "datetime" and f_kind == "datetime":
        return o_val > f_val  # type: ignore[operator]
    if o_kind == "datetime" and f_kind == "date":
        return o_val.date() > f_val  # type: ignore[union-attr,operator]
    # Date-only observed_at vs timestamp fresh_until on the same day is ambiguous: fail closed.
    return o_val >= f_val.date()  # type: ignore[union-attr,operator]


def merge_intervals(intervals: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Merge inclusive-start, exclusive-end second intervals. Overlap counts once."""
    if isinstance(intervals, (str, bytes)):
        raise LedgerError("invalid active interval")
    validated: list[tuple[int, int]] = []
    try:
        iterator = iter(intervals)
    except TypeError as exc:
        raise LedgerError("invalid active interval") from exc
    for item in iterator:
        if not isinstance(item, (tuple, list)) or len(item) != 2:
            raise LedgerError("invalid active interval")
        start, end = item
        if type(start) is not int or type(end) is not int or start < 0 or end < start:
            raise LedgerError("invalid active interval")
        validated.append((start, end))
    ordered = sorted(validated)
    merged: list[tuple[int, int]] = []
    for start, end in ordered:
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


def active_seconds(intervals: Iterable[tuple[int, int]]) -> int:
    return sum(end - start for start, end in merge_intervals(intervals))


@dataclass(frozen=True)
class PriceSnapshot:
    """Versioned counterfactual rates. Not a bill."""

    snapshot_id: str
    currency: str
    retrieved_at: str
    input_per_million: Decimal
    cached_input_per_million: Decimal
    output_per_million: Decimal
    fresh_until: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "snapshot_id", _text(self.snapshot_id, name="snapshot_id"))
        object.__setattr__(self, "currency", _currency(self.currency))
        retrieved_at = _text(self.retrieved_at, name="retrieved_at", limit=40)
        _parse_iso_instant(retrieved_at, name="retrieved_at")
        object.__setattr__(self, "retrieved_at", retrieved_at)
        for name in ("input_per_million", "cached_input_per_million", "output_per_million"):
            raw = _raw_decimal(getattr(self, name), name=name)
            if raw < 0:
                raise LedgerError(f"negative {name}")
            object.__setattr__(self, name, _quantize(raw, name=name))
        if self.fresh_until is not None:
            fresh_until = _text(self.fresh_until, name="fresh_until", limit=40)
            if _is_before(fresh_until, retrieved_at, left_name="fresh_until", right_name="retrieved_at"):
                raise LedgerError("fresh_until precedes retrieved_at")
            object.__setattr__(self, "fresh_until", fresh_until)


@dataclass(frozen=True)
class TokenUse:
    """Known compatible units for one turn. Missing fields stay unknown."""

    inclusive_input: int | None
    cached_input: int | None
    billable_output: int | None
    reasoning_tokens: int | None = None
    output_includes_reasoning: bool = False
    cache_write_tokens: int | None = None
    cache_write_included_in_input: bool = False
    separately_priced: Decimal = Decimal(0)
    compatible: bool = True

    def __post_init__(self) -> None:
        for name in (
            "inclusive_input",
            "cached_input",
            "billable_output",
            "reasoning_tokens",
            "cache_write_tokens",
        ):
            object.__setattr__(self, name, _count(getattr(self, name), name=name))
        for name in ("output_includes_reasoning", "cache_write_included_in_input", "compatible"):
            object.__setattr__(self, name, _bool(getattr(self, name), name=name))
        raw_extra = _raw_decimal(self.separately_priced, name="separately_priced")
        if raw_extra < 0:
            raise LedgerError("negative separately priced item")
        object.__setattr__(self, "separately_priced", _quantize(raw_extra, name="separately_priced"))
        if (
            self.inclusive_input is not None
            and self.cached_input is not None
            and self.cached_input > self.inclusive_input
        ):
            raise LedgerError("cached input exceeds inclusive input")
        if (
            self.output_includes_reasoning
            and self.billable_output is not None
            and self.reasoning_tokens is not None
            and self.reasoning_tokens > self.billable_output
        ):
            raise LedgerError("reasoning tokens exceed billable output")
        if (
            self.cache_write_included_in_input
            and self.inclusive_input is not None
            and self.cache_write_tokens is not None
        ):
            if self.cache_write_tokens > self.inclusive_input:
                raise LedgerError("cache write tokens exceed inclusive input")
            if self.cached_input is not None and self.cached_input + self.cache_write_tokens > self.inclusive_input:
                raise LedgerError("cached and cache write tokens exceed inclusive input")


def api_equivalent(tokens: TokenUse, price: PriceSnapshot) -> Decimal | None:
    """Counterfactual only. Returns None when units are not fully known."""
    if not isinstance(tokens, TokenUse):
        raise LedgerError("invalid tokens")
    if not isinstance(price, PriceSnapshot):
        raise LedgerError("invalid price snapshot")
    if not tokens.compatible:
        return None
    if None in (tokens.inclusive_input, tokens.cached_input, tokens.billable_output):
        return None
    assert tokens.inclusive_input is not None
    assert tokens.cached_input is not None
    assert tokens.billable_output is not None
    uncached = tokens.inclusive_input - tokens.cached_input
    output = tokens.billable_output
    # Reasoning already inside billable output must not be added again.
    if tokens.reasoning_tokens and not tokens.output_includes_reasoning:
        output += tokens.reasoning_tokens
    cache_write = 0
    if tokens.cache_write_tokens and not tokens.cache_write_included_in_input:
        cache_write = tokens.cache_write_tokens
    try:
        raw = (
            Decimal(uncached) * price.input_per_million
            + Decimal(tokens.cached_input) * price.cached_input_per_million
            + Decimal(output) * price.output_per_million
            + Decimal(cache_write) * price.input_per_million
        ) / MILLION + tokens.separately_priced
    except InvalidOperation as exc:
        raise LedgerError("invalid api equivalent") from exc
    return _quantize(raw, name="api_equivalent")


@dataclass(frozen=True)
class Attempt:
    attempt_id: str
    receipt_id: str
    task_id: str
    arm: str
    task_type: str
    billing: str  # known_incremental, known_included, unknown
    charge: Decimal | None
    currency: str
    provenance: str
    is_retry: bool = False
    tokens: TokenUse | None = None
    price_snapshot_id: str | None = None
    active_intervals: tuple[tuple[int, int], ...] = ()
    elapsed_seconds: int | None = None
    token_subject: str | None = None
    observed_at: str = ""
    account: str = ""
    grant_ref: str = ""
    provider: str = ""
    period: str = ""

    def __post_init__(self) -> None:
        for name in ("attempt_id", "receipt_id", "task_id", "task_type", "provenance"):
            object.__setattr__(self, name, _text(getattr(self, name), name=name))
        if self.arm not in ARMS:
            raise LedgerError("unknown arm")
        if self.token_subject is not None and self.token_subject not in ARMS:
            raise LedgerError("unknown token subject")
        object.__setattr__(self, "is_retry", _bool(self.is_retry, name="is_retry"))
        if self.tokens is not None and not isinstance(self.tokens, TokenUse):
            raise LedgerError("invalid tokens")
        if self.price_snapshot_id is not None:
            object.__setattr__(self, "price_snapshot_id", _text(self.price_snapshot_id, name="price_snapshot_id"))
        object.__setattr__(self, "currency", _currency(self.currency))
        billing, charge = _validate_billing_charge(self.billing, self.charge)
        object.__setattr__(self, "billing", billing)
        object.__setattr__(self, "charge", charge)
        if self.elapsed_seconds is not None:
            object.__setattr__(self, "elapsed_seconds", _count(self.elapsed_seconds, name="elapsed_seconds"))
        object.__setattr__(self, "active_intervals", tuple(merge_intervals(self.active_intervals)))
        observed_at = _opt_text(self.observed_at, name="observed_at", limit=40)
        if observed_at:
            _parse_iso_instant(observed_at, name="observed_at")
        object.__setattr__(self, "observed_at", observed_at)
        for name in ALLOCATION_SINGLE_SCOPE_FIELDS:
            object.__setattr__(self, name, _opt_text(getattr(self, name), name=name))


@dataclass(frozen=True)
class Job:
    task_id: str
    arm: str
    accepted: bool
    inclusion_reason: str
    task_type: str
    pair_id: str | None = None
    account: str = ""
    grant_ref: str = ""
    provider: str = ""
    period: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(self, "task_id", _text(self.task_id, name="task_id"))
        object.__setattr__(self, "inclusion_reason", _text(self.inclusion_reason, name="inclusion_reason"))
        object.__setattr__(self, "task_type", _text(self.task_type, name="task_type"))
        object.__setattr__(self, "accepted", _bool(self.accepted, name="accepted"))
        if self.arm not in ARMS:
            raise LedgerError("unknown arm")
        if self.pair_id is not None:
            object.__setattr__(self, "pair_id", _text(self.pair_id, name="pair_id"))
        for name in ALLOCATION_SINGLE_SCOPE_FIELDS:
            object.__setattr__(self, name, _opt_text(getattr(self, name), name=name))


@dataclass(frozen=True)
class Correction:
    attempt_id: str
    charge: Decimal | None
    billing: str
    reason: str
    approved: bool

    def __post_init__(self) -> None:
        object.__setattr__(self, "attempt_id", _text(self.attempt_id, name="attempt_id"))
        object.__setattr__(self, "reason", _text(self.reason, name="reason", limit=200))
        object.__setattr__(self, "approved", _bool(self.approved, name="approved"))
        billing, charge = _validate_billing_charge(self.billing, self.charge)
        object.__setattr__(self, "billing", billing)
        object.__setattr__(self, "charge", charge)


@dataclass(frozen=True)
class Allocation:
    """One shared period fee, split once. Remainder is not assigned to either arm."""

    period_fee: Decimal
    currency: str
    shares: Mapping[str, Decimal]
    rule: str
    account: str | None = None
    grant_ref: str | None = None
    provider: str | None = None
    period: str | None = None
    task_type: str | None = None

    def __post_init__(self) -> None:
        raw_fee = _raw_decimal(self.period_fee, name="period_fee")
        if raw_fee < 0:
            raise LedgerError("negative period fee")
        object.__setattr__(self, "period_fee", _quantize(raw_fee, name="period_fee"))
        object.__setattr__(self, "currency", _currency(self.currency))
        object.__setattr__(self, "rule", _text(self.rule, name="rule", limit=200))
        if not isinstance(self.shares, Mapping):
            raise LedgerError("invalid shares")
        cleaned: dict[str, Decimal] = {}
        total = Decimal(0)
        for arm, share in self.shares.items():
            if arm not in ARMS and arm != "other":
                raise LedgerError("unknown allocation arm")
            raw_share = _raw_decimal(share, name="share")
            if raw_share < 0:
                raise LedgerError("negative share")
            cleaned[arm] = raw_share
            total += raw_share
        if total > 1:
            raise LedgerError("shares exceed one subscription")
        object.__setattr__(self, "shares", MappingProxyType(cleaned))
        for name in SCOPE_FIELDS:
            object.__setattr__(self, name, _nullable_text(getattr(self, name), name=name))

    @property
    def unallocated_remainder(self) -> Decimal:
        return _quantize(Decimal(1) - sum(self.shares.values(), Decimal(0)), name="unallocated_remainder")


def _receipt_key(attempt: Attempt) -> tuple[str, str, str, str, str]:
    return (attempt.account, attempt.grant_ref, attempt.provider, attempt.period, attempt.receipt_id)


def _receipt_signature(attempt: Attempt) -> tuple:
    return (
        attempt.task_id,
        attempt.arm,
        attempt.task_type,
        attempt.billing,
        attempt.charge,
        attempt.currency,
        attempt.provenance,
        attempt.is_retry,
        attempt.tokens,
        attempt.price_snapshot_id,
        attempt.active_intervals,
        attempt.elapsed_seconds,
        attempt.token_subject,
        attempt.observed_at,
        attempt.account,
        attempt.grant_ref,
        attempt.provider,
        attempt.period,
    )


def _check_record_compatibility(a: Attempt | Job, b: Attempt | Job, *, context: str) -> None:
    if a.task_type != b.task_type:
        raise LedgerError(f"{context} task_type mismatch")
    for name in ALLOCATION_SINGLE_SCOPE_FIELDS:
        va = getattr(a, name)
        vb = getattr(b, name)
        if va and vb and va != vb:
            raise LedgerError(f"{context} {name} mismatch")


def _validate_utilization(utilization: Mapping[str, Decimal] | None) -> dict[str, Decimal]:
    if utilization is None:
        return {"low": Decimal("0.5"), "central": Decimal(1), "high": Decimal("1.5")}
    if not isinstance(utilization, Mapping):
        raise LedgerError("invalid utilization")
    if set(utilization.keys()) != UTILIZATION_KEYS:
        raise LedgerError("invalid utilization keys")
    cleaned: dict[str, Decimal] = {}
    for key in ("low", "central", "high"):
        raw = _raw_decimal(utilization[key], name=f"utilization.{key}")
        if raw <= 0:
            raise LedgerError("utilization must be positive")
        cleaned[key] = raw
    if not (cleaned["low"] <= cleaned["central"] <= cleaned["high"]):
        raise LedgerError("utilization must satisfy low <= central <= high")
    return cleaned


@dataclass
class UsageValueLedger:
    """In-memory numeric ledger. Recording is local. summary() does not mutate."""

    prices: dict[str, PriceSnapshot] = field(default_factory=dict)
    attempts: dict[str, Attempt] = field(default_factory=dict)
    receipts: dict[tuple[str, str, str, str, str], str] = field(default_factory=dict)
    jobs: dict[tuple[str, str], Job] = field(default_factory=dict)
    corrections: list[Correction] = field(default_factory=list)
    duplicates_ignored: int = 0
    duplicate_records: list[Attempt] = field(default_factory=list)
    estimates: dict[str, Decimal] = field(default_factory=dict)

    def add_price(self, price: PriceSnapshot) -> None:
        if not isinstance(price, PriceSnapshot):
            raise LedgerError("invalid price snapshot")
        if price.snapshot_id in self.prices:
            raise LedgerError("price snapshot already stored")
        self.prices[price.snapshot_id] = price

    def record_attempt(self, attempt: Attempt) -> str:
        if not isinstance(attempt, Attempt):
            raise LedgerError("invalid attempt")
        if attempt.attempt_id in self.attempts:
            raise LedgerError("duplicate attempt id")
        if attempt.price_snapshot_id is not None:
            price = self.prices.get(attempt.price_snapshot_id)
            if price is None:
                raise LedgerError("unknown price snapshot")
            if price.currency != attempt.currency:
                raise LedgerError("currency mismatch between attempt and price snapshot")
        existing_job = self.jobs.get((attempt.task_id, attempt.arm))
        if existing_job is not None:
            _check_record_compatibility(attempt, existing_job, context="attempt/job")
        key = _receipt_key(attempt)
        if key in self.receipts:
            existing = self.attempts[self.receipts[key]]
            if _receipt_signature(attempt) != _receipt_signature(existing):
                raise LedgerError("conflicting duplicate receipt")
            self.duplicates_ignored += 1
            self.duplicate_records.append(attempt)
            return "duplicate"
        self.attempts[attempt.attempt_id] = attempt
        self.receipts[key] = attempt.attempt_id
        if attempt.tokens is not None and attempt.price_snapshot_id is not None:
            estimate = api_equivalent(attempt.tokens, self.prices[attempt.price_snapshot_id])
            if estimate is not None:
                self.estimates[attempt.attempt_id] = estimate
        return "recorded"

    def record_job(self, job: Job) -> None:
        if not isinstance(job, Job):
            raise LedgerError("invalid job")
        key = (job.task_id, job.arm)
        if key in self.jobs:
            raise LedgerError("duplicate job")
        if job.pair_id is not None:
            for existing in self.jobs.values():
                if existing.pair_id != job.pair_id:
                    continue
                if existing.arm == job.arm:
                    raise LedgerError("duplicate pair arm")
                _check_record_compatibility(job, existing, context="pair")
        for attempt in self.attempts.values():
            if attempt.task_id == job.task_id and attempt.arm == job.arm:
                _check_record_compatibility(attempt, job, context="attempt/job")
        self.jobs[key] = job

    def correct(self, correction: Correction) -> None:
        if not isinstance(correction, Correction):
            raise LedgerError("invalid correction")
        if correction.attempt_id not in self.attempts:
            raise LedgerError("unknown attempt")
        self.corrections.append(correction)

    def effective_charge(self, attempt: Attempt) -> tuple[str, Decimal | None]:
        billing, charge = _validate_billing_charge(attempt.billing, attempt.charge)
        for correction in self.corrections:
            if correction.attempt_id != attempt.attempt_id or not correction.approved:
                continue
            billing, charge = _validate_billing_charge(correction.billing, correction.charge)
        return billing, charge

    def summary(
        self,
        *,
        allocation: Allocation | None = None,
        hourly_value: Decimal | int | str | None = None,
        quality_regressed: bool = False,
        coverage_complete: bool = False,
        interval_crosses_zero: bool = True,
        task_mix_changed: bool = False,
        account: str | None = None,
        grant_ref: str | None = None,
        provider: str | None = None,
        period: str | None = None,
        task_type: str | None = None,
        utilization: Mapping[str, Decimal] | None = None,
    ) -> dict:
        """Read-only integration contract. Does not record, reprice, or call out."""
        _bool(quality_regressed, name="quality_regressed")
        _bool(coverage_complete, name="coverage_complete")
        _bool(interval_crosses_zero, name="interval_crosses_zero")
        _bool(task_mix_changed, name="task_mix_changed")
        if allocation is not None and not isinstance(allocation, Allocation):
            raise LedgerError("invalid allocation")

        scope = {
            "account": _nullable_text(account, name="account"),
            "grant_ref": _nullable_text(grant_ref, name="grant_ref"),
            "provider": _nullable_text(provider, name="provider"),
            "period": _nullable_text(period, name="period"),
            "task_type": _nullable_text(task_type, name="task_type"),
        }

        def visible(row: Attempt | Job) -> bool:
            return all(scope[name] is None or getattr(row, name) == scope[name] for name in SCOPE_FIELDS)

        attempts = [row for row in self.attempts.values() if visible(row)]
        jobs = [row for row in self.jobs.values() if visible(row)]
        dup_count = sum(1 for row in self.duplicate_records if visible(row))

        currencies = {row.currency for row in attempts}
        for row in attempts:
            if row.price_snapshot_id is not None:
                price = self.prices.get(row.price_snapshot_id)
                if price is not None and price.currency != row.currency:
                    raise LedgerError("currency mismatch between attempt and price snapshot")
        if len(currencies) > 1:
            raise LedgerError("mixed currencies")
        summary_currency = next(iter(currencies)) if currencies else None

        if allocation is not None:
            if summary_currency is not None and allocation.currency != summary_currency:
                raise LedgerError("allocation currency mismatch")
            if summary_currency is None:
                summary_currency = allocation.currency
            for name in SCOPE_FIELDS:
                alloc_val = getattr(allocation, name)
                scope_val = scope[name]
                if alloc_val != scope_val:
                    raise LedgerError(f"allocation scope mismatch for {name}")
            rows: list[Attempt | Job] = [*attempts, *jobs]
            for name in ALLOCATION_SINGLE_SCOPE_FIELDS:
                if getattr(allocation, name) is None:
                    distinct = {getattr(row, name) for row in rows}
                    if len(distinct) > 1:
                        raise LedgerError(f"allocation spans multiple {name} values")

        util = _validate_utilization(utilization)
        raw_rate: Decimal | None = None
        if hourly_value is not None:
            raw_rate = _raw_decimal(hourly_value, name="hourly_value")
            if raw_rate < 0:
                raise LedgerError("negative hourly_value")

        arms: dict[str, dict] = {}
        raw_arms: dict[str, dict] = {}
        for arm in ARMS:
            arm_summary, raw_metrics = _arm_summary(
                arm,
                [row for row in attempts if row.arm == arm],
                [row for row in jobs if row.arm == arm],
                self,
                allocation,
                util,
            )
            arms[arm] = arm_summary
            raw_arms[arm] = raw_metrics

        comparison = _comparison(raw_arms, allocation, util, raw_rate)
        pair_stats = _pair_stats(jobs)
        gate = claim_gate(
            matched_pairs=pair_stats["matched_pairs"],
            task_types=pair_stats["task_types"],
            coverage_complete=coverage_complete,
            quality_regressed=quality_regressed,
            interval_crosses_zero=interval_crosses_zero,
            task_mix_changed=task_mix_changed,
            billing_known=all(arms[arm]["billing"] == "known" for arm in ARMS),
        )
        if any(arms[arm]["accepted_jobs"] == 0 for arm in ARMS):
            gate["reasons"].append("zero_accepted_jobs")
            gate["status"] = "SUPPRESS"
        gate["jointly_accepted_pairs"] = pair_stats["jointly_accepted_pairs"]
        gate["task_type_counts"] = pair_stats["task_type_counts"]
        comparison["claim_gate"] = gate
        comparison["headline"] = None if gate["status"] != "PASS" else "descriptive_only"
        return {
            "schema": SCHEMA,
            "read_only": True,
            "hypothetical": True,
            "provider_calls": 0,
            "currency": summary_currency,
            "scope": scope,
            "duplicates_ignored": dup_count,
            "arms": arms,
            "comparison": comparison,
            "notes": [
                "API equivalent is a counterfactual and is not added to incremental spend.",
                "Allocated fees are not cash saved and are not added to incremental spend.",
                "Labor value is a separate scenario and is not added to incremental spend.",
                "Web token counts are never taken from a CLI turn.",
            ],
        }


def _pair_stats(jobs: list[Job]) -> dict:
    by_pair: dict[str, dict[str, Job]] = {}
    conflicts: set[str] = set()
    for job in jobs:
        if not job.pair_id:
            continue
        bucket = by_pair.setdefault(job.pair_id, {})
        if job.arm in bucket:
            conflicts.add(job.pair_id)
            continue
        bucket[job.arm] = job
    task_type_counts: dict[str, int] = {}
    matched_pairs = 0
    jointly_accepted_pairs = 0
    for pair_id, bucket in by_pair.items():
        if pair_id in conflicts or set(bucket.keys()) != set(ARMS):
            continue
        cli_job = bucket["cli"]
        web_job = bucket["web_loopback"]
        if cli_job.task_type != web_job.task_type:
            continue
        if any(
            getattr(cli_job, name) and getattr(web_job, name) and getattr(cli_job, name) != getattr(web_job, name)
            for name in ALLOCATION_SINGLE_SCOPE_FIELDS
        ):
            continue
        matched_pairs += 1
        if cli_job.accepted and web_job.accepted:
            jointly_accepted_pairs += 1
        task_type_counts[cli_job.task_type] = task_type_counts.get(cli_job.task_type, 0) + 1
    ordered_counts = {key: task_type_counts[key] for key in sorted(task_type_counts)}
    return {
        "matched_pairs": matched_pairs,
        "jointly_accepted_pairs": jointly_accepted_pairs,
        "task_types": len(ordered_counts),
        "task_type_counts": ordered_counts,
    }


def _arm_summary(
    arm: str,
    attempts: list[Attempt],
    jobs: list[Job],
    ledger: UsageValueLedger,
    allocation: Allocation | None,
    utilization: Mapping[str, Decimal],
) -> tuple[dict, dict]:
    accepted = sum(1 for job in jobs if job.accepted)
    job_task_ids = {job.task_id for job in jobs}
    attempt_task_ids = {attempt.task_id for attempt in attempts}
    missing_receipts = (not attempts) or bool(job_task_ids - attempt_task_ids)
    missing_jobs = (not jobs) or bool(attempt_task_ids - job_task_ids)

    billing_known = not (missing_receipts or missing_jobs)
    elapsed_known = not (missing_receipts or missing_jobs)
    active_known = not (missing_receipts or missing_jobs)
    api_known = not (missing_receipts or missing_jobs)

    incremental = Decimal(0)
    included = 0
    retries = 0
    active: list[tuple[int, int]] = []
    elapsed = 0
    api_total = Decimal(0)
    priced = 0
    stale = False

    for attempt in attempts:
        if attempt.is_retry:
            retries += 1
        status, charge = ledger.effective_charge(attempt)
        if status == "unknown" or charge is None:
            billing_known = False
        else:
            incremental += charge
            if status == "known_included":
                included += 1
        active.extend(attempt.active_intervals)
        if attempt.elapsed_seconds is None:
            elapsed_known = False
        else:
            elapsed += attempt.elapsed_seconds
        estimate = ledger.estimates.get(attempt.attempt_id)
        if attempt.token_subject and attempt.token_subject != arm:
            # A matched CLI token range illustrates CLI work only.
            estimate = None
            api_known = False
        elif attempt.tokens is None or estimate is None:
            if attempt.tokens is not None or attempt.price_snapshot_id:
                api_known = False
        else:
            api_total += estimate
            priced += 1
            price = ledger.prices.get(attempt.price_snapshot_id or "")
            if price is not None and price.fresh_until is not None:
                if not attempt.observed_at or _is_possibly_after(attempt.observed_at, price.fresh_until):
                    stale = True

    raw_minutes: Decimal | None = None
    raw_minutes_per_success: Decimal | None = None
    if active_known:
        raw_minutes = Decimal(active_seconds(active)) / Decimal(60)
        if accepted > 0:
            raw_minutes_per_success = raw_minutes / Decimal(accepted)

    raw_unit: Decimal | None = None
    if accepted > 0 and billing_known:
        raw_unit = incremental / Decimal(accepted)

    reason = None
    if accepted == 0:
        reason = "zero_accepted_jobs"
    elif not billing_known:
        reason = "unknown_billing"

    share = Decimal(0) if allocation is None else allocation.shares.get(arm, Decimal(0))
    allocated: dict[str, Decimal | None] | None = None
    if allocation is not None and accepted > 0:
        try:
            allocated = {
                name: _quantize(
                    allocation.period_fee * share / (Decimal(accepted) * factor),
                    name="allocated_fee_per_success",
                )
                for name, factor in utilization.items()
            }
        except InvalidOperation as exc:
            raise LedgerError("invalid allocated fee") from exc
    elif allocation is not None:
        allocated = {name: None for name in utilization}

    summary = {
        "arm": arm,
        "accepted_jobs": accepted,
        "recorded_jobs": len(jobs),
        "attempts": len(attempts),
        "retries": retries,
        "billing": "known" if billing_known else "unknown",
        "incremental_spend": None if not billing_known else _text_amount(_quantize(incremental, name="incremental_spend")),
        "known_subtotal": _text_amount(_quantize(incremental, name="known_subtotal")),
        "included_allowance_attempts": included,
        "direct_cost_per_success": None if raw_unit is None else _text_amount(_quantize(raw_unit, name="direct_cost_per_success")),
        "unit_rate_reason": reason,
        "active_minutes": None if raw_minutes is None else _text_amount(_quantize(raw_minutes, name="active_minutes")),
        "active_minutes_per_success": None
        if raw_minutes_per_success is None
        else _text_amount(_quantize(raw_minutes_per_success, name="active_minutes_per_success")),
        "elapsed_seconds": None if not elapsed_known else elapsed,
        "api_equivalent": None if not api_known or priced == 0 else _text_amount(_quantize(api_total, name="api_equivalent")),
        "api_equivalent_turns": priced,
        "price_stale": stale,
        "allocated_fee_per_success": None
        if allocated is None
        else {key: None if value is None else _text_amount(value) for key, value in allocated.items()},
    }
    raw_metrics = {
        "direct_cost_per_success": raw_unit,
        "active_minutes_per_success": raw_minutes_per_success,
    }
    return summary, raw_metrics


def _comparison(
    raw_arms: dict[str, dict],
    allocation: Allocation | None,
    utilization: Mapping[str, Decimal],
    hourly: Decimal | None,
) -> dict:
    cli_cost = raw_arms["cli"]["direct_cost_per_success"]
    web_cost = raw_arms["web_loopback"]["direct_cost_per_success"]
    difference: Decimal | None = None
    label = "unknown"
    if cli_cost is not None and web_cost is not None:
        raw_difference = cli_cost - web_cost
        difference = _quantize(raw_difference, name="direct_difference_per_success")
        if difference > 0:
            label = "lower_web_direct_cost"
        elif difference < 0:
            label = "additional_cost"
        else:
            label = "zero_marginal_difference"
    labor: str | None = None
    cli_minutes = raw_arms["cli"]["active_minutes_per_success"]
    web_minutes = raw_arms["web_loopback"]["active_minutes_per_success"]
    if hourly is not None and cli_minutes is not None and web_minutes is not None:
        try:
            raw_labor = (cli_minutes - web_minutes) * hourly / Decimal(60)
        except InvalidOperation as exc:
            raise LedgerError("invalid labor scenario") from exc
        labor = _text_amount(_quantize(raw_labor, name="labor_scenario_per_success"))
    return {
        "direct_difference_per_success": None if difference is None else _text_amount(difference),
        "difference_label": label,
        "spends_include_api_equivalent": False,
        "spends_include_allocated_fee": False,
        "spends_include_labor": False,
        "labor_scenario_per_success": labor,
        "allocation_rule": None if allocation is None else allocation.rule,
        "unallocated_remainder": None if allocation is None else _text_amount(allocation.unallocated_remainder),
        "utilization": {key: _text_amount(value) for key, value in utilization.items()},
    }


def claim_gate(
    *,
    matched_pairs: int,
    task_types: int,
    coverage_complete: bool,
    quality_regressed: bool,
    interval_crosses_zero: bool,
    task_mix_changed: bool,
    billing_known: bool,
) -> dict:
    """Coverage gate. PASS means a descriptive table may be shown, never a savings headline by itself."""
    matched_pairs = _required_count(matched_pairs, name="matched_pairs")
    task_types = _required_count(task_types, name="task_types")
    if task_types > matched_pairs:
        raise LedgerError("task_types cannot exceed matched_pairs")
    coverage_complete = _bool(coverage_complete, name="coverage_complete")
    quality_regressed = _bool(quality_regressed, name="quality_regressed")
    interval_crosses_zero = _bool(interval_crosses_zero, name="interval_crosses_zero")
    task_mix_changed = _bool(task_mix_changed, name="task_mix_changed")
    billing_known = _bool(billing_known, name="billing_known")

    reasons: list[str] = []
    if matched_pairs < MIN_MATCHED_PAIRS:
        reasons.append("sample_below_minimum")
    if task_types < MIN_TASK_TYPES:
        reasons.append("task_types_below_minimum")
    if not coverage_complete:
        reasons.append("coverage_incomplete")
    if quality_regressed:
        reasons.append("quality_regressed")
    if interval_crosses_zero:
        reasons.append("interval_crosses_zero")
    if task_mix_changed:
        reasons.append("task_mix_changed")
    if not billing_known:
        reasons.append("billing_unknown")
    return {
        "status": "PASS" if not reasons else "SUPPRESS",
        "reasons": reasons,
        "matched_pairs": matched_pairs,
        "task_types": task_types,
        "minimum_pairs": MIN_MATCHED_PAIRS,
        "minimum_task_types": MIN_TASK_TYPES,
        "savings_headline": False,
    }


def reprice(tokens: TokenUse, price: PriceSnapshot) -> Decimal | None:
    """A later price snapshot. Callers keep the original estimate separately."""
    return api_equivalent(tokens, price)
