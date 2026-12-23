"""Synthetic usage-value arithmetic. No provider, network, or live benchmark."""
from __future__ import annotations

import unittest
from decimal import Decimal

from helpers import RUNTIME  # noqa: F401
from security_value import (
    Allocation,
    Attempt,
    Correction,
    Job,
    LedgerError,
    PriceSnapshot,
    TokenUse,
    UsageValueLedger,
    api_equivalent,
    claim_gate,
    merge_intervals,
    reprice,
)

RATES = PriceSnapshot(
    "price-fictional",
    "USD",
    "2026-12-22",
    Decimal(2),
    Decimal("0.50"),
    Decimal(8),
    fresh_until="2026-12-31",
)
LATER = PriceSnapshot("price-later", "USD", "2027-01-02", Decimal(4), Decimal(1), Decimal(16))
TOKENS = TokenUse(10_000, 2_000, 1_000)


def attempt(i: int, arm: str, **kwargs) -> Attempt:
    base = dict(
        attempt_id=f"{arm}-{i}",
        receipt_id=f"receipt-{arm}-{i}",
        task_id=f"task-{i}",
        arm=arm,
        task_type="reconcile",
        billing="known_incremental",
        charge=Decimal(0),
        currency="USD",
        provenance="synthetic-receipt",
    )
    base.update(kwargs)
    return Attempt(**base)


class SecurityValueTests(unittest.TestCase):
    def test_worked_illustration(self):
        ledger = UsageValueLedger()
        ledger.add_price(RATES)
        # Ten matched jobs, eight accepted. Marginal charges include retries.
        for i in range(10):
            accepted = i < 8
            ledger.record_job(Job(f"task-{i}", "cli", accepted, "matched", "reconcile", pair_id=f"p{i}"))
            ledger.record_job(Job(f"task-{i}", "web_loopback", accepted, "matched", "reconcile", pair_id=f"p{i}"))
            ledger.record_attempt(attempt(i, "cli", charge=Decimal("0.32")))
            ledger.record_attempt(
                attempt(i, "web_loopback", billing="known_included", charge=Decimal(0))
            )
        # Retries sit on the first CLI job and must be counted in the $4.
        self.assertEqual(
            ledger.record_attempt(attempt(0, "cli", attempt_id="cli-retry", receipt_id="receipt-cli-retry",
                                          charge=Decimal("0.80"), is_retry=True, task_id="task-0")),
            "recorded",
        )
        # Identical receipt payload is ignored as a duplicate.
        self.assertEqual(
            ledger.record_attempt(attempt(99, "cli", attempt_id="cli-dup", receipt_id="receipt-cli-0",
                                          charge=Decimal("0.32"), task_id="task-0")),
            "duplicate",
        )
        # Conflicting payload for the same receipt is rejected without incrementing duplicates.
        with self.assertRaises(LedgerError):
            ledger.record_attempt(attempt(99, "cli", attempt_id="cli-conflict", receipt_id="receipt-cli-0",
                                          charge=Decimal("9"), task_id="task-0"))
        turn = attempt(
            7, "cli", attempt_id="cli-tokens", receipt_id="receipt-cli-tokens", charge=Decimal(0),
            billing="known_included", tokens=TOKENS, price_snapshot_id="price-fictional", task_id="task-7",
        )
        ledger.record_attempt(turn)
        summary = ledger.summary(coverage_complete=False)
        self.assertEqual(summary["schema"], 1)
        self.assertTrue(summary["read_only"])
        self.assertEqual(summary["provider_calls"], 0)
        self.assertEqual(summary["currency"], "USD")
        self.assertEqual(summary["duplicates_ignored"], 1)
        cli, web = summary["arms"]["cli"], summary["arms"]["web_loopback"]
        self.assertEqual(cli["accepted_jobs"], 8)
        self.assertEqual(cli["incremental_spend"], "4.00000000")
        self.assertEqual(cli["direct_cost_per_success"], "0.50000000")
        self.assertEqual(cli["retries"], 1)
        self.assertEqual(web["incremental_spend"], "0.00000000")
        self.assertEqual(web["direct_cost_per_success"], "0.00000000")
        self.assertEqual(summary["comparison"]["direct_difference_per_success"], "0.50000000")
        self.assertFalse(summary["comparison"]["spends_include_api_equivalent"])
        self.assertEqual(api_equivalent(TOKENS, RATES), Decimal("0.02500000"))
        self.assertEqual(cli["api_equivalent"], "0.02500000")
        self.assertNotEqual(cli["incremental_spend"], cli["api_equivalent"])
        self.assertEqual(summary["comparison"]["claim_gate"]["status"], "SUPPRESS")
        self.assertIn("sample_below_minimum", summary["comparison"]["claim_gate"]["reasons"])
        self.assertEqual(summary["comparison"]["claim_gate"]["matched_pairs"], 10)
        self.assertEqual(summary["comparison"]["claim_gate"]["jointly_accepted_pairs"], 8)
        self.assertEqual(summary["comparison"]["claim_gate"]["task_type_counts"], {"reconcile": 10})
        self.assertIsNone(summary["comparison"]["headline"])

    def test_unknown_billing_included_quota_and_zero_accepted(self):
        ledger = UsageValueLedger()
        ledger.record_job(Job("t", "cli", False, "failed", "bugfix"))
        ledger.record_job(Job("t", "web_loopback", False, "failed", "bugfix"))
        ledger.record_attempt(attempt(1, "cli", task_id="t", task_type="bugfix", billing="unknown", charge=None))
        ledger.record_attempt(attempt(1, "web_loopback", task_id="t", task_type="bugfix", billing="known_included", charge=0))
        summary = ledger.summary()
        self.assertIsNone(summary["arms"]["cli"]["incremental_spend"])
        self.assertEqual(summary["arms"]["cli"]["unit_rate_reason"], "zero_accepted_jobs")
        self.assertIsNone(summary["arms"]["cli"]["direct_cost_per_success"])
        self.assertEqual(summary["comparison"]["difference_label"], "unknown")
        both_included = UsageValueLedger()
        for arm in ("cli", "web_loopback"):
            both_included.record_job(Job("t", arm, True, "quota", "bugfix", pair_id="only"))
            both_included.record_attempt(attempt(1, arm, task_id="t", task_type="bugfix", billing="known_included", charge=0))
        zero = both_included.summary()
        self.assertEqual(zero["comparison"]["direct_difference_per_success"], "0.00000000")
        self.assertEqual(zero["comparison"]["difference_label"], "zero_marginal_difference")

    def test_missing_receipts_and_jobs_mark_billing_time_and_api_unknown(self):
        # Job with no receipts at all.
        no_receipt = UsageValueLedger()
        no_receipt.record_job(Job("t1", "cli", True, "matched", "bugfix"))
        s = no_receipt.summary(hourly_value=60)
        cli = s["arms"]["cli"]
        self.assertEqual(cli["billing"], "unknown")
        self.assertIsNone(cli["incremental_spend"])
        self.assertIsNone(cli["direct_cost_per_success"])
        self.assertEqual(cli["unit_rate_reason"], "unknown_billing")
        self.assertIsNone(cli["elapsed_seconds"])
        self.assertIsNone(cli["active_minutes"])
        self.assertIsNone(cli["active_minutes_per_success"])
        self.assertIsNone(cli["api_equivalent"])
        self.assertIsNone(s["comparison"]["labor_scenario_per_success"])

        # Partial missing receipt: t1 has receipt with charge/time/tokens, t2 has none.
        partial = UsageValueLedger()
        partial.add_price(RATES)
        partial.record_job(Job("t1", "cli", True, "matched", "bugfix"))
        partial.record_job(Job("t2", "cli", True, "matched", "bugfix"))
        partial.record_attempt(attempt(
            1, "cli", task_id="t1", task_type="bugfix", charge=Decimal(2),
            tokens=TOKENS, price_snapshot_id="price-fictional",
            active_intervals=((0, 60),), elapsed_seconds=120, observed_at="2026-12-25",
        ))
        ps = partial.summary(hourly_value=60)["arms"]["cli"]
        self.assertEqual(ps["billing"], "unknown")
        self.assertEqual(ps["known_subtotal"], "2.00000000")
        self.assertIsNone(ps["incremental_spend"])
        self.assertIsNone(ps["direct_cost_per_success"])
        self.assertIsNone(ps["elapsed_seconds"])
        self.assertIsNone(ps["active_minutes"])
        self.assertIsNone(ps["active_minutes_per_success"])
        self.assertIsNone(ps["api_equivalent"])

        # Attempt with no job record (orphan receipt alongside matched job).
        orphan = UsageValueLedger()
        orphan.add_price(RATES)
        orphan.record_job(Job("t1", "cli", True, "matched", "bugfix"))
        orphan.record_attempt(attempt(
            1, "cli", task_id="t1", task_type="bugfix", charge=Decimal(1),
            tokens=TOKENS, price_snapshot_id="price-fictional",
            active_intervals=((0, 60),), elapsed_seconds=60, observed_at="2026-12-25",
        ))
        orphan.record_attempt(attempt(
            2, "cli", task_id="t2", task_type="bugfix", charge=Decimal(5),
            active_intervals=((60, 120),), elapsed_seconds=60,
        ))
        os_ = orphan.summary(hourly_value=60)["arms"]["cli"]
        self.assertEqual(os_["billing"], "unknown")
        self.assertEqual(os_["known_subtotal"], "6.00000000")
        self.assertIsNone(os_["incremental_spend"])
        self.assertIsNone(os_["direct_cost_per_success"])
        self.assertIsNone(os_["elapsed_seconds"])
        self.assertIsNone(os_["active_minutes"])
        self.assertIsNone(os_["active_minutes_per_success"])
        self.assertIsNone(os_["api_equivalent"])

    def test_allocated_fee_once_and_negative_savings(self):
        ledger = UsageValueLedger()
        ledger.record_job(Job("t", "cli", True, "matched", "extract", pair_id="a"))
        ledger.record_job(Job("t", "web_loopback", True, "matched", "extract", pair_id="a"))
        ledger.record_attempt(attempt(1, "cli", task_id="t", task_type="extract", charge=Decimal(1)))
        ledger.record_attempt(attempt(1, "web_loopback", task_id="t", task_type="extract", charge=Decimal(3)))
        allocation = Allocation(
            Decimal(20), "USD", {"cli": Decimal("0.25"), "web_loopback": Decimal("0.25"), "other": Decimal("0.40")},
            "documented share of one subscription",
        )
        summary = ledger.summary(allocation=allocation, hourly_value=Decimal(60))
        self.assertEqual(allocation.unallocated_remainder, Decimal("0.10000000"))
        # Lower utilization spreads the fixed fee over fewer jobs -> higher cost per success.
        self.assertEqual(summary["arms"]["cli"]["allocated_fee_per_success"]["low"], "10.00000000")
        self.assertEqual(summary["arms"]["cli"]["allocated_fee_per_success"]["central"], "5.00000000")
        self.assertEqual(summary["arms"]["cli"]["allocated_fee_per_success"]["high"], "3.33333333")
        self.assertEqual(summary["arms"]["cli"]["incremental_spend"], "1.00000000")
        self.assertFalse(summary["comparison"]["spends_include_allocated_fee"])
        self.assertEqual(summary["comparison"]["difference_label"], "additional_cost")
        self.assertEqual(summary["comparison"]["direct_difference_per_success"], "-2.00000000")
        with self.assertRaises(LedgerError):
            Allocation(Decimal(10), "USD", {"cli": Decimal("0.7"), "web_loopback": Decimal("0.7")}, "double")
        with self.assertRaises(TypeError):
            allocation.shares["cli"] = Decimal(1)  # type: ignore[index]

    def test_utilization_validation_and_scoped_allocation(self):
        ledger = UsageValueLedger()
        ledger.record_job(Job("t1", "cli", True, "matched", "reconcile", account="a", period="2026-12"))
        ledger.record_attempt(attempt(1, "cli", task_id="t1", charge=Decimal(1), account="a", period="2026-12"))
        ledger.record_job(Job("t2", "cli", True, "matched", "reconcile", account="a", period="2026-11"))
        ledger.record_attempt(attempt(2, "cli", task_id="t2", charge=Decimal(2), account="a", period="2026-11"))
        ledger.record_job(Job("t3", "cli", True, "matched", "bugfix", account="a", period="2026-12"))
        ledger.record_attempt(attempt(3, "cli", task_id="t3", task_type="bugfix", charge=Decimal(3), account="a", period="2026-12"))

        unscoped = Allocation(Decimal(20), "USD", {"cli": Decimal("0.5")}, "monthly")
        scoped = Allocation(Decimal(20), "USD", {"cli": Decimal("0.5")}, "monthly", account="a", period="2026-12")

        # Unscoped allocation cannot span multiple periods.
        with self.assertRaises(LedgerError):
            ledger.summary(allocation=unscoped)
        # Unscoped allocation cannot be applied to a scoped summary.
        with self.assertRaises(LedgerError):
            ledger.summary(allocation=unscoped, account="a", period="2026-12")
        # Scoped allocation requires matching scope on summary.
        with self.assertRaises(LedgerError):
            ledger.summary(allocation=scoped)
        with self.assertRaises(LedgerError):
            ledger.summary(allocation=scoped, account="a", period="2026-11")
        # Scoped allocation applies across multiple task types in the same account/period.
        ok = ledger.summary(allocation=scoped, account="a", period="2026-12")
        self.assertEqual(ok["arms"]["cli"]["allocated_fee_per_success"]["central"], "5.00000000")
        # Cannot slice a period allocation to one task type unless allocation specifies it.
        with self.assertRaises(LedgerError):
            ledger.summary(allocation=scoped, account="a", period="2026-12", task_type="bugfix")

        # Invalid utilization mappings fail closed.
        for bad in (
            {"low": Decimal(0), "central": Decimal(1), "high": Decimal(2)},
            {"low": Decimal("-0.5"), "central": Decimal(1), "high": Decimal(2)},
            {"low": Decimal(2), "central": Decimal(1), "high": Decimal(3)},
            {"low": Decimal("0.5"), "central": Decimal(1)},
            {"low": Decimal("0.5"), "central": Decimal(1), "high": Decimal(2), "extra": Decimal(3)},
            {"low": True, "central": Decimal(1), "high": Decimal(2)},
        ):
            with self.assertRaises(LedgerError):
                ledger.summary(allocation=scoped, account="a", period="2026-12", utilization=bad)

        # Tiny positive utilization is preserved without pre-rounding to zero.
        tiny = ledger.summary(
            allocation=scoped,
            account="a",
            period="2026-12",
            utilization={"low": Decimal("0.000000004"), "central": Decimal(1), "high": Decimal(2)},
        )
        self.assertEqual(tiny["arms"]["cli"]["allocated_fee_per_success"]["central"], "5.00000000")
        self.assertEqual(tiny["comparison"]["utilization"]["low"], "0.000000004")

    def test_mixed_currency_rejected(self):
        eur_price = PriceSnapshot("price-eur", "EUR", "2026-12-22", Decimal(2), Decimal("0.50"), Decimal(8))
        ledger = UsageValueLedger()
        ledger.add_price(RATES)
        ledger.add_price(eur_price)
        with self.assertRaises(LedgerError):
            ledger.record_attempt(attempt(1, "cli", currency="USD", price_snapshot_id="price-eur", tokens=TOKENS))

        ledger.record_job(Job("t1", "cli", True, "matched", "reconcile", account="us"))
        ledger.record_attempt(attempt(1, "cli", task_id="t1", currency="USD", charge=Decimal(1), account="us"))
        ledger.record_job(Job("t2", "web_loopback", True, "matched", "reconcile", account="eu"))
        ledger.record_attempt(attempt(2, "web_loopback", task_id="t2", currency="EUR", charge=Decimal(1), account="eu"))
        # Unscoped summary mixes USD and EUR.
        with self.assertRaises(LedgerError):
            ledger.summary()
        # Separate scoped summaries remain valid.
        self.assertEqual(ledger.summary(account="us")["currency"], "USD")
        self.assertEqual(ledger.summary(account="eu")["currency"], "EUR")
        # Allocation currency mismatch is rejected.
        with self.assertRaises(LedgerError):
            ledger.summary(
                account="us",
                allocation=Allocation(Decimal(10), "EUR", {"cli": Decimal("0.5")}, "wrong currency", account="us"),
            )

    def test_inconsistent_corrections_rejected(self):
        with self.assertRaises(LedgerError):
            Correction("cli-1", Decimal(1), "unknown", "bad unknown", True)
        with self.assertRaises(LedgerError):
            Correction("cli-1", Decimal(1), "known_included", "bad included", True)
        with self.assertRaises(LedgerError):
            Correction("cli-1", None, "known_included", "missing zero", True)
        with self.assertRaises(LedgerError):
            Correction("cli-1", None, "known_incremental", "missing charge", True)
        with self.assertRaises(LedgerError):
            Correction("cli-1", Decimal("-1"), "known_incremental", "negative", True)
        with self.assertRaises(LedgerError):
            Correction("cli-1", Decimal(1), "known_incremental", "bad flag", "yes")  # type: ignore[arg-type]

        ledger = UsageValueLedger()
        ledger.record_job(Job("t1", "cli", True, "matched", "reconcile"))
        rec = attempt(1, "cli", task_id="t1", charge=Decimal(4))
        ledger.record_attempt(rec)
        # Approved correction to unknown clears known billing.
        ledger.correct(Correction("cli-1", None, "unknown", "disputed invoice", True))
        self.assertEqual(ledger.summary()["arms"]["cli"]["billing"], "unknown")
        self.assertIsNone(ledger.summary()["arms"]["cli"]["incremental_spend"])
        # Defense in depth if a Correction is mutated after creation.
        mutated = Correction("cli-1", Decimal(1), "known_incremental", "tampered", True)
        object.__setattr__(mutated, "charge", Decimal("-5"))
        ledger.corrections.append(mutated)
        with self.assertRaises(LedgerError):
            ledger.effective_charge(rec)

    def test_dedup_conflicts_and_scope(self):
        ledger = UsageValueLedger()
        ledger.record_job(Job("t1", "cli", True, "matched", "reconcile", account="acct-a", provider="p1"))
        ledger.record_job(Job("t2", "cli", True, "matched", "reconcile", account="acct-b", provider="p1"))
        ledger.record_job(Job("t3", "cli", True, "matched", "reconcile", account="acct-a", provider="p2"))
        a1 = attempt(1, "cli", task_id="t1", receipt_id="shared-rcpt", charge=Decimal("1.00"), account="acct-a", provider="p1")
        self.assertEqual(ledger.record_attempt(a1), "recorded")
        # Same receipt ID in different account or provider does not collide.
        a2 = attempt(2, "cli", task_id="t2", receipt_id="shared-rcpt", charge=Decimal("2.00"), account="acct-b", provider="p1")
        a3 = attempt(3, "cli", task_id="t3", receipt_id="shared-rcpt", charge=Decimal("3.00"), account="acct-a", provider="p2")
        self.assertEqual(ledger.record_attempt(a2), "recorded")
        self.assertEqual(ledger.record_attempt(a3), "recorded")
        # Identical duplicate in acct-a/p1 is ignored and counted only in that scope.
        dup = attempt(4, "cli", task_id="t1", receipt_id="shared-rcpt", charge=Decimal("1.00"), account="acct-a", provider="p1")
        self.assertEqual(ledger.record_attempt(dup), "duplicate")
        self.assertEqual(ledger.summary(account="acct-a", provider="p1")["duplicates_ignored"], 1)
        self.assertEqual(ledger.summary(account="acct-b", provider="p1")["duplicates_ignored"], 0)
        # Conflict in same scope raises without changing duplicate count.
        conflict = attempt(5, "cli", task_id="t1", receipt_id="shared-rcpt", charge=Decimal("9.00"), account="acct-a", provider="p1")
        with self.assertRaises(LedgerError):
            ledger.record_attempt(conflict)
        self.assertEqual(ledger.duplicates_ignored, 1)

    def test_overlap_correction_cache_and_price_change(self):
        self.assertEqual(merge_intervals([(0, 50), (40, 70), (90, 100)]), [(0, 70), (90, 100)])
        ledger = UsageValueLedger()
        ledger.add_price(RATES)
        ledger.add_price(LATER)
        ledger.record_job(Job("t", "cli", True, "pilot", "incident"))
        ledger.record_attempt(attempt(
            1, "cli", task_id="t", task_type="incident", charge=Decimal(4),
            tokens=TOKENS, price_snapshot_id="price-fictional",
            active_intervals=((0, 120), (60, 180)), elapsed_seconds=600,
            observed_at="2027-01-05",
        ))
        ledger.correct(Correction("cli-1", Decimal("1.50"), "known_incremental", "operator approved", True))
        ledger.correct(Correction("cli-1", Decimal(99), "known_incremental", "not approved", False))
        # CLI illustration must not become a Web charge or Web token total.
        ledger.record_job(Job("t", "web_loopback", True, "pilot", "incident"))
        ledger.record_attempt(attempt(
            1, "web_loopback", task_id="t", task_type="incident", billing="known_included", charge=0,
            tokens=TOKENS, price_snapshot_id="price-fictional", token_subject="cli",
        ))
        summary = ledger.summary(hourly_value=0)
        self.assertEqual(summary["arms"]["cli"]["incremental_spend"], "1.50000000")
        self.assertEqual(summary["arms"]["cli"]["active_minutes"], "3.00000000")
        self.assertEqual(summary["arms"]["cli"]["elapsed_seconds"], 600)
        self.assertNotEqual(
            summary["arms"]["cli"]["active_minutes_per_success"],
            str(Decimal(600) / Decimal(60)),
        )
        self.assertTrue(summary["arms"]["cli"]["price_stale"])
        self.assertEqual(summary["arms"]["cli"]["api_equivalent"], "0.02500000")
        self.assertIsNone(summary["arms"]["web_loopback"]["api_equivalent"])
        self.assertEqual(reprice(TOKENS, LATER), Decimal("0.05000000"))
        self.assertEqual(summary["arms"]["cli"]["api_equivalent"], "0.02500000")
        self.assertEqual(summary["comparison"]["labor_scenario_per_success"], "0.00000000")
        self.assertFalse(summary["comparison"]["spends_include_labor"])

    def test_paired_task_types_counts_and_fail_closed_inputs(self):
        ledger = UsageValueLedger()
        types = ("reconcile", "bugfix", "extract")
        for i in range(30):
            tt = types[i % 3]
            cli_ok = i != 29
            web_ok = True
            ledger.record_job(Job(f"t-{i}", "cli", cli_ok, "matched", tt, pair_id=f"p-{i}"))
            ledger.record_job(Job(f"t-{i}", "web_loopback", web_ok, "matched", tt, pair_id=f"p-{i}"))
            ledger.record_attempt(attempt(i, "cli", task_id=f"t-{i}", task_type=tt, charge=Decimal(1)))
            ledger.record_attempt(attempt(i, "web_loopback", task_id=f"t-{i}", task_type=tt, billing="known_included", charge=0))
        # Unmatched single-arm jobs with distinct task types must not affect pair counts or task_types.
        ledger.record_job(Job("solo-1", "cli", False, "unpaired", "incident", pair_id="solo"))
        ledger.record_attempt(attempt(100, "cli", task_id="solo-1", task_type="incident", charge=Decimal(0)))

        # Mismatched pair task_type and duplicate pair arm are rejected.
        ledger.record_job(Job("m-1", "cli", True, "matched", "bugfix", pair_id="mp"))
        with self.assertRaises(LedgerError):
            ledger.record_job(Job("m-2", "web_loopback", True, "matched", "extract", pair_id="mp"))
        with self.assertRaises(LedgerError):
            ledger.record_job(Job("m-3", "cli", True, "matched", "bugfix", pair_id="mp"))

        # Mismatched attempt/job task_type is rejected.
        with self.assertRaises(LedgerError):
            ledger.record_attempt(attempt(200, "cli", task_id="m-1", task_type="extract", charge=Decimal(0)))
        ledger.record_attempt(attempt(201, "cli", task_id="m-1", task_type="bugfix", charge=Decimal(0)))

        s = ledger.summary(
            coverage_complete=True,
            quality_regressed=False,
            interval_crosses_zero=False,
            task_mix_changed=False,
        )
        gate = s["comparison"]["claim_gate"]
        self.assertEqual(gate["status"], "PASS")
        self.assertEqual(gate["matched_pairs"], 30)
        self.assertEqual(gate["jointly_accepted_pairs"], 29)
        self.assertEqual(gate["task_types"], 3)
        self.assertEqual(gate["task_type_counts"], {"bugfix": 10, "extract": 10, "reconcile": 10})

        # Unpaired single-arm task types cannot lift a 1-type cohort above MIN_TASK_TYPES.
        single_type = UsageValueLedger()
        for i in range(30):
            single_type.record_job(Job(f"t-{i}", "cli", True, "matched", "reconcile", pair_id=f"p-{i}"))
            single_type.record_job(Job(f"t-{i}", "web_loopback", True, "matched", "reconcile", pair_id=f"p-{i}"))
            single_type.record_attempt(attempt(i, "cli", task_id=f"t-{i}", task_type="reconcile", charge=Decimal(1)))
            single_type.record_attempt(attempt(i, "web_loopback", task_id=f"t-{i}", task_type="reconcile", billing="known_included", charge=0))
        single_type.record_job(Job("u1", "cli", False, "unpaired", "bugfix", pair_id="u1"))
        single_type.record_attempt(attempt(91, "cli", task_id="u1", task_type="bugfix", charge=Decimal(0)))
        single_type.record_job(Job("u2", "cli", False, "unpaired", "extract", pair_id="u2"))
        single_type.record_attempt(attempt(92, "cli", task_id="u2", task_type="extract", charge=Decimal(0)))
        sg = single_type.summary(coverage_complete=True, quality_regressed=False, interval_crosses_zero=False)["comparison"]["claim_gate"]
        self.assertEqual(sg["status"], "SUPPRESS")
        self.assertEqual(sg["task_types"], 1)
        self.assertIn("task_types_below_minimum", sg["reasons"])

        # Fail-closed unknown/non-bool/impossible inputs to claim_gate, summary, and merge_intervals.
        for bad_kwargs in (
            dict(matched_pairs=True),
            dict(task_types=True),
            dict(matched_pairs=2, task_types=3),
            dict(coverage_complete=None),
            dict(quality_regressed=None),
            dict(interval_crosses_zero=None),
            dict(task_mix_changed=None),
            dict(billing_known="yes"),
        ):
            params = dict(
                matched_pairs=30, task_types=3, coverage_complete=True,
                quality_regressed=False, interval_crosses_zero=False,
                task_mix_changed=False, billing_known=True,
            )
            params.update(bad_kwargs)
            with self.assertRaises(LedgerError):
                claim_gate(**params)  # type: ignore[arg-type]

        with self.assertRaises(LedgerError):
            ledger.summary(quality_regressed=None)  # type: ignore[arg-type]
        with self.assertRaises(LedgerError):
            ledger.summary(hourly_value=Decimal("-0.000000004"))
        with self.assertRaises(LedgerError):
            merge_intervals([(1, "bad"), (0, 2)])  # type: ignore[list-item]
        with self.assertRaises(LedgerError):
            merge_intervals([(-1, 2)])

    def test_invalid_counts_and_nulls(self):
        with self.assertRaises(LedgerError):
            TokenUse(100, 101, 1)
        with self.assertRaises(LedgerError):
            TokenUse(-1, 0, 0)
        with self.assertRaises(LedgerError):
            TokenUse(100, 0, 50, reasoning_tokens=51, output_includes_reasoning=True)
        with self.assertRaises(LedgerError):
            TokenUse(100, 0, 10, cache_write_tokens=101, cache_write_included_in_input=True)
        with self.assertRaises(LedgerError):
            TokenUse(100, 60, 10, cache_write_tokens=50, cache_write_included_in_input=True)
        with self.assertRaises(LedgerError):
            TokenUse(10, 0, 1, compatible=1)  # type: ignore[arg-type]
        self.assertIsNone(api_equivalent(TokenUse(None, 0, 1), RATES))
        self.assertIsNone(api_equivalent(TokenUse(10, 0, 1, compatible=False), RATES))
        # Reasoning already inside output is not added. A separate reasoning count is.
        inside = api_equivalent(TokenUse(0, 0, 1_000_000, reasoning_tokens=1_000_000, output_includes_reasoning=True), RATES)
        outside = api_equivalent(TokenUse(0, 0, 1_000_000, reasoning_tokens=1_000_000), RATES)
        self.assertEqual(inside, Decimal("8.00000000"))
        self.assertEqual(outside, Decimal("16.00000000"))
        # Cache write tokens counted once whether included or separate.
        cw_inc = api_equivalent(TokenUse(1_000_000, 0, 0, cache_write_tokens=500_000, cache_write_included_in_input=True), RATES)
        cw_sep = api_equivalent(TokenUse(500_000, 0, 0, cache_write_tokens=500_000, cache_write_included_in_input=False), RATES)
        self.assertEqual(cw_inc, Decimal("2.00000000"))
        self.assertEqual(cw_sep, Decimal("2.00000000"))
        gate = claim_gate(
            matched_pairs=30, task_types=3, coverage_complete=True, quality_regressed=True,
            interval_crosses_zero=False, task_mix_changed=False, billing_known=True,
        )
        self.assertEqual(gate["status"], "SUPPRESS")
        self.assertIn("quality_regressed", gate["reasons"])
        self.assertFalse(gate["savings_headline"])
        open_gate = claim_gate(
            matched_pairs=30, task_types=3, coverage_complete=True, quality_regressed=False,
            interval_crosses_zero=False, task_mix_changed=False, billing_known=True,
        )
        self.assertEqual(open_gate["status"], "PASS")
        self.assertFalse(open_gate["savings_headline"])

    def test_pricing_staleness_and_preround_invariants(self):
        # Invalid snapshot timestamps / ordering rejected.
        with self.assertRaises(LedgerError):
            PriceSnapshot("bad1", "USD", "not-a-date", Decimal(1), Decimal(0), Decimal(1))
        with self.assertRaises(LedgerError):
            PriceSnapshot("bad2", "USD", "2026-12-22T10:00:00", Decimal(1), Decimal(0), Decimal(1))
        with self.assertRaises(LedgerError):
            PriceSnapshot("bad3", "USD", "2026-12-22", Decimal(1), Decimal(0), Decimal(1), fresh_until="2026-12-21")

        # Timezone-aware staleness comparison.
        ts_price = PriceSnapshot(
            "ts-price", "USD", "2026-12-31T08:00:00Z",
            Decimal(2), Decimal("0.50"), Decimal(8),
            fresh_until="2026-12-31T09:00:00Z",
        )
        fresh = UsageValueLedger()
        fresh.add_price(ts_price)
        fresh.record_job(Job("t", "cli", True, "pilot", "reconcile"))
        fresh.record_attempt(attempt(
            1, "cli", task_id="t", tokens=TOKENS, price_snapshot_id="ts-price",
            observed_at="2026-12-31T10:00:00+02:00",  # 08:00Z <= 09:00Z
        ))
        self.assertFalse(fresh.summary()["arms"]["cli"]["price_stale"])

        stale = UsageValueLedger()
        stale.add_price(ts_price)
        stale.record_job(Job("t", "cli", True, "pilot", "reconcile"))
        stale.record_attempt(attempt(
            1, "cli", task_id="t", tokens=TOKENS, price_snapshot_id="ts-price",
            observed_at="2026-12-31T12:00:00+02:00",  # 10:00Z > 09:00Z
        ))
        self.assertTrue(stale.summary()["arms"]["cli"]["price_stale"])

        # Missing observed_at when fresh_until is set fails closed as stale.
        missing_obs = UsageValueLedger()
        missing_obs.add_price(ts_price)
        missing_obs.record_job(Job("t", "cli", True, "pilot", "reconcile"))
        missing_obs.record_attempt(attempt(
            1, "cli", task_id="t", tokens=TOKENS, price_snapshot_id="ts-price",
        ))
        self.assertTrue(missing_obs.summary()["arms"]["cli"]["price_stale"])

        # Date-only observed_at on same day as timestamp fresh_until fails closed as stale.
        ambig = UsageValueLedger()
        ambig.add_price(ts_price)
        ambig.record_job(Job("t", "cli", True, "pilot", "reconcile"))
        ambig.record_attempt(attempt(
            1, "cli", task_id="t", tokens=TOKENS, price_snapshot_id="ts-price",
            observed_at="2026-12-31",
        ))
        self.assertTrue(ambig.summary()["arms"]["cli"]["price_stale"])

        # Pre-round invariants reject sub-MONEY negative/nonzero/over-1 inputs and non-finite values.
        with self.assertRaises(LedgerError):
            attempt(1, "cli", charge=Decimal("-0.000000004"))
        with self.assertRaises(LedgerError):
            attempt(1, "cli", billing="known_included", charge=Decimal("0.000000004"))
        with self.assertRaises(LedgerError):
            Correction("cli-1", Decimal("-0.000000004"), "known_incremental", "tiny neg", True)
        with self.assertRaises(LedgerError):
            Correction("cli-1", Decimal("0.000000004"), "known_included", "tiny nonzero", True)
        with self.assertRaises(LedgerError):
            PriceSnapshot("p", "USD", "2026-12-22", Decimal("-0.000000004"), Decimal(0), Decimal(1))
        with self.assertRaises(LedgerError):
            TokenUse(10, 0, 1, separately_priced=Decimal("-0.000000004"))
        with self.assertRaises(LedgerError):
            Allocation(Decimal("-0.000000004"), "USD", {"cli": Decimal("0.5")}, "tiny neg fee")
        with self.assertRaises(LedgerError):
            Allocation(Decimal(10), "USD", {"cli": Decimal("-0.000000004")}, "tiny neg share")
        with self.assertRaises(LedgerError):
            Allocation(
                Decimal(10), "USD",
                {"cli": Decimal("0.333333334"), "web_loopback": Decimal("0.333333334"), "other": Decimal("0.333333334")},
                "sum > 1 pre-round",
            )
        for bad_num in (True, 1.5, Decimal("NaN"), Decimal("sNaN"), Decimal("Infinity"), " "):
            with self.assertRaises(LedgerError):
                attempt(1, "cli", charge=bad_num)  # type: ignore[arg-type]

        # The label must agree with the reported rounded currency value.
        tiny_diff = UsageValueLedger()
        for i in range(3):
            tiny_diff.record_job(Job(f"t-{i}", "cli", True, "m", "reconcile"))
            tiny_diff.record_job(Job(f"t-{i}", "web_loopback", True, "m", "reconcile"))
            tiny_diff.record_attempt(attempt(i, "cli", task_id=f"t-{i}", charge=Decimal("0.00000001") if i == 0 else Decimal(0)))
            tiny_diff.record_attempt(attempt(i, "web_loopback", task_id=f"t-{i}", billing="known_included", charge=0))
        td = tiny_diff.summary()["comparison"]
        self.assertEqual(td["direct_difference_per_success"], "0.00000000")
        self.assertEqual(td["difference_label"], "zero_marginal_difference")

    def test_known_billing_without_accepted_jobs_explains_gate(self):
        ledger = UsageValueLedger()
        for arm in ("cli", "web_loopback"):
            ledger.record_job(Job("fixture", arm, False, "matched", "reconcile", pair_id="fixture-pair"))
            ledger.record_attempt(attempt(1, arm, task_id="fixture", charge=Decimal(1)))
        result = ledger.summary()["comparison"]["claim_gate"]
        self.assertIn("zero_accepted_jobs", result["reasons"])
        self.assertNotIn("billing_unknown", result["reasons"])
        self.assertEqual(result["status"], "SUPPRESS")

    def test_summary_is_read_only(self):
        ledger = UsageValueLedger()
        ledger.record_attempt(attempt(1, "cli", charge=Decimal(1)))
        before = len(ledger.attempts)
        ledger.summary(account="missing")
        self.assertEqual(len(ledger.attempts), before)
        scoped = ledger.summary(account="none")
        self.assertEqual(scoped["arms"]["cli"]["attempts"], 0)
        self.assertEqual(ledger.summary()["arms"]["cli"]["attempts"], 1)


if __name__ == "__main__":
    unittest.main()
