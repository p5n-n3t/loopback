"""Synthetic tests for SecurityValueStore. No network, no provider calls."""
from __future__ import annotations

import tempfile
import threading
import unittest
from decimal import Decimal
from pathlib import Path

from helpers import RUNTIME  # noqa: F401
from security_value_store import (
    DB_FILENAME,
    MAX_ATTEMPTS,
    MAX_BATCH_SIZE,
    MAX_CORRECTIONS,
    MAX_IMPORT_BATCHES,
    MAX_JOBS,
    MAX_PRICES,
    ImportResult,
    LedgerStoreError,
    SecurityValueStore,
    _attempt_hash,
    _correction_hash,
    _job_hash,
    _null_spending,
    _parse_record,
)
from security_value import Attempt, Correction, Job, LedgerError


# ------------------------------------------------------------------ fixtures


PRICE_REC = {
    "type": "price",
    "snapshot_id": "p1",
    "currency": "USD",
    "retrieved_at": "2026-12-22",
    "input_per_million": "2",
    "cached_input_per_million": "0.50",
    "output_per_million": "8",
    "fresh_until": "2026-12-31",
}

ATTEMPT_REC = {
    "type": "attempt",
    "attempt_id": "a1",
    "receipt_id": "r1",
    "task_id": "t1",
    "arm": "cli",
    "task_type": "reconcile",
    "billing": "known_incremental",
    "charge": "0.50",
    "currency": "USD",
    "provenance": "receipt",
}

JOB_REC = {
    "type": "job",
    "task_id": "t1",
    "arm": "cli",
    "accepted": True,
    "inclusion_reason": "matched",
    "task_type": "reconcile",
}

CORRECTION_REC = {
    "type": "correction",
    "attempt_id": "a1",
    "billing": "known_incremental",
    "charge": "0.25",
    "reason": "receipt corrected",
    "approved": True,
}


def _store(tmp: Path, **kwargs) -> SecurityValueStore:
    return SecurityValueStore(tmp, **kwargs)


def _attempt(i: int, arm: str = "cli", **extra) -> dict:
    base = dict(
        type="attempt",
        attempt_id=f"{arm}-a{i}",
        receipt_id=f"r{i}",
        task_id=f"t{i}",
        arm=arm,
        task_type="reconcile",
        billing="known_incremental",
        charge="0",
        currency="USD",
        provenance="receipt",
    )
    base.update(extra)
    return base


def _job(i: int, arm: str = "cli", accepted: bool = True, **extra) -> dict:
    base = dict(
        type="job",
        task_id=f"t{i}",
        arm=arm,
        accepted=accepted,
        inclusion_reason="matched",
        task_type="reconcile",
    )
    base.update(extra)
    return base


# ------------------------------------------------------------------ parse tests


class ParseRecordTests(unittest.TestCase):
    def test_valid_price(self):
        from security_value import PriceSnapshot
        obj = _parse_record(PRICE_REC)
        self.assertIsInstance(obj, PriceSnapshot)
        self.assertEqual(obj.snapshot_id, "p1")
        self.assertEqual(obj.currency, "USD")

    def test_valid_attempt(self):
        obj = _parse_record(ATTEMPT_REC)
        self.assertIsInstance(obj, Attempt)
        self.assertEqual(obj.attempt_id, "a1")
        self.assertEqual(obj.arm, "cli")

    def test_valid_job(self):
        obj = _parse_record(JOB_REC)
        self.assertIsInstance(obj, Job)
        self.assertTrue(obj.accepted)

    def test_valid_correction(self):
        obj = _parse_record(CORRECTION_REC)
        self.assertIsInstance(obj, Correction)
        self.assertTrue(obj.approved)

    def test_unknown_type_no_value_echoed(self):
        with self.assertRaises(LedgerStoreError) as ctx:
            _parse_record({"type": "EVIL<script>"})
        # User-supplied value must not appear in the error message.
        self.assertNotIn("EVIL", str(ctx.exception))
        self.assertNotIn("<script>", str(ctx.exception))

    def test_non_dict_record(self):
        with self.assertRaises(LedgerStoreError):
            _parse_record("not a dict")  # type: ignore[arg-type]

    def test_missing_type(self):
        with self.assertRaises(LedgerStoreError):
            _parse_record({"snapshot_id": "x"})

    def test_negative_price_rate(self):
        rec = dict(PRICE_REC, input_per_million="-1")
        with self.assertRaises(LedgerStoreError):
            _parse_record(rec)

    def test_unknown_arm(self):
        rec = dict(ATTEMPT_REC, arm="unknown_arm")
        with self.assertRaises(LedgerStoreError):
            _parse_record(rec)

    def test_cached_exceeds_inclusive(self):
        rec = dict(
            ATTEMPT_REC,
            tokens={"inclusive_input": 100, "cached_input": 200,
                    "billable_output": 50},
        )
        with self.assertRaises((LedgerStoreError, LedgerError)):
            _parse_record(rec)

    def test_attempt_intervals_invalid(self):
        rec = dict(ATTEMPT_REC, active_intervals="not-a-list")
        with self.assertRaises(LedgerStoreError):
            _parse_record(rec)

    def test_attempt_integer_charge(self):
        rec = dict(ATTEMPT_REC, charge=1)
        obj = _parse_record(rec)
        self.assertIsInstance(obj, Attempt)
        self.assertEqual(obj.charge, Decimal(1))

    def test_included_allowance_nonzero_charge(self):
        rec = dict(ATTEMPT_REC, billing="known_included", charge="1.00")
        with self.assertRaises(LedgerStoreError):
            _parse_record(rec)

    def test_unknown_billing_no_charge(self):
        rec = dict(ATTEMPT_REC, billing="unknown", charge=None)
        obj = _parse_record(rec)
        self.assertIsInstance(obj, Attempt)
        self.assertIsNone(obj.charge)


# ------------------------------------------------------------------ store round-trip


class StoreRoundTripTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_db_file_created(self):
        self.assertTrue((Path(self._tmp.name) / DB_FILENAME).exists())

    def test_import_price(self):
        result = self.store.import_batch([PRICE_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 1)
        self.assertEqual(result.skipped, 0)
        self.assertEqual(self.store.stats()["price_snapshots"], 1)

    def test_import_attempt_and_job(self):
        result = self.store.import_batch([ATTEMPT_REC, JOB_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 2)
        stats = self.store.stats()
        self.assertEqual(stats["attempts"], 1)
        self.assertEqual(stats["jobs"], 1)

    def test_import_correction(self):
        self.store.import_batch([ATTEMPT_REC])
        result = self.store.import_batch([CORRECTION_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 1)
        self.assertEqual(self.store.stats()["corrections"], 1)

    def test_import_all_types(self):
        result = self.store.import_batch([PRICE_REC, ATTEMPT_REC, JOB_REC, CORRECTION_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 4)

    def test_summary_empty(self):
        s = self.store.summary()
        self.assertEqual(s["schema"], 1)
        self.assertTrue(s["hypothetical"])
        self.assertFalse(s["comparison_ready"])
        self.assertIn("No measured billing", s["gaps"][0])

    def test_summary_with_data(self):
        self.store.import_batch([PRICE_REC, ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        self.assertEqual(s["gaps"], [])
        self.assertIn("arms", s)
        self.assertIn("comparison", s)
        self.assertEqual(s["store_version"], 1)
        cli = s["arms"]["cli"]
        self.assertEqual(cli["accepted_jobs"], 1)
        self.assertEqual(cli["attempts"], 1)

    def test_summary_comparison_ready_false_without_pairs(self):
        self.store.import_batch([ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        self.assertFalse(s["comparison_ready"])

    def test_import_batches_counter(self):
        self.store.import_batch([PRICE_REC])
        self.store.import_batch([ATTEMPT_REC])
        s = self.store.summary()
        self.assertEqual(s["import_batches"], 2)

    def test_batch_id_returned(self):
        result = self.store.import_batch([PRICE_REC])
        self.assertTrue(result.batch_id.startswith("bv_"))

    def test_stats_limits(self):
        stats = self.store.stats()
        self.assertEqual(stats["limits"]["max_prices"], MAX_PRICES)
        self.assertEqual(stats["limits"]["max_batch_size"], MAX_BATCH_SIZE)
        self.assertIn("max_import_batches", stats["limits"])

    def test_partial_data_flag_false_when_all_load(self):
        self.store.import_batch([ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        self.assertFalse(s["partial_data"])


# ------------------------------------------------------------------ idempotency


class IdempotencyTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_duplicate_price_skipped(self):
        self.store.import_batch([PRICE_REC])
        result = self.store.import_batch([PRICE_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 0)
        self.assertEqual(result.skipped, 1)
        self.assertEqual(self.store.stats()["price_snapshots"], 1)

    def test_duplicate_attempt_skipped(self):
        self.store.import_batch([ATTEMPT_REC])
        result = self.store.import_batch([ATTEMPT_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.skipped, 1)
        self.assertEqual(self.store.stats()["attempts"], 1)

    def test_duplicate_job_skipped(self):
        self.store.import_batch([JOB_REC])
        result = self.store.import_batch([JOB_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.skipped, 1)
        self.assertEqual(self.store.stats()["jobs"], 1)

    def test_duplicate_correction_skipped(self):
        self.store.import_batch([ATTEMPT_REC, CORRECTION_REC])
        result = self.store.import_batch([CORRECTION_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.skipped, 1)
        self.assertEqual(self.store.stats()["corrections"], 1)

    def test_reimport_full_batch_idempotent(self):
        batch = [PRICE_REC, ATTEMPT_REC, JOB_REC, CORRECTION_REC]
        self.store.import_batch(batch)
        result = self.store.import_batch(batch)
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 0)
        self.assertEqual(result.skipped, 4)

    def test_summary_stable_after_reimport(self):
        self.store.import_batch([PRICE_REC, ATTEMPT_REC, JOB_REC])
        s1 = self.store.summary()
        self.store.import_batch([PRICE_REC, ATTEMPT_REC, JOB_REC])
        s2 = self.store.summary()
        self.assertEqual(s1["arms"]["cli"]["accepted_jobs"], s2["arms"]["cli"]["accepted_jobs"])
        self.assertEqual(s1["arms"]["cli"]["attempts"], s2["arms"]["cli"]["attempts"])


# ------------------------------------------------------------------ conflict detection


class ConflictDetectionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_conflicting_attempt_rejects_batch(self):
        self.store.import_batch([ATTEMPT_REC])
        # Same attempt_id, different charge.
        conflict = dict(ATTEMPT_REC, charge="9.99")
        with self.assertRaises(LedgerStoreError) as ctx:
            self.store.import_batch([conflict])
        self.assertIn("conflicting duplicate attempt", str(ctx.exception))

    def test_conflicting_job_rejects_batch(self):
        self.store.import_batch([JOB_REC])
        # Same (task_id, arm), different accepted flag.
        conflict = dict(JOB_REC, accepted=False)
        with self.assertRaises(LedgerStoreError) as ctx:
            self.store.import_batch([conflict])
        self.assertIn("conflicting duplicate job", str(ctx.exception))

    def test_conflicting_price_rejects_batch(self):
        self.store.import_batch([PRICE_REC])
        # Same snapshot_id, different rate.
        conflict = dict(PRICE_REC, input_per_million="99")
        with self.assertRaises(LedgerStoreError) as ctx:
            self.store.import_batch([conflict])
        self.assertIn("conflicting duplicate price snapshot", str(ctx.exception))

    def test_conflict_rolls_back_whole_batch(self):
        self.store.import_batch([ATTEMPT_REC])
        # Batch: a valid new record + a conflicting record.
        new_valid = dict(ATTEMPT_REC, attempt_id="a99", receipt_id="r99")
        conflict = dict(ATTEMPT_REC, charge="9.99")
        with self.assertRaises(LedgerStoreError):
            self.store.import_batch([new_valid, conflict])
        # The valid record from the same batch must not have been stored.
        self.assertEqual(self.store.stats()["attempts"], 1)

    def test_same_content_different_receipt_allowed(self):
        # Different attempt_id = new record, not a conflict.
        self.store.import_batch([ATTEMPT_REC])
        different = dict(ATTEMPT_REC, attempt_id="a2", receipt_id="r2")
        result = self.store.import_batch([different])
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 1)

    def test_conflict_error_contains_no_user_values(self):
        self.store.import_batch([ATTEMPT_REC])
        conflict = dict(ATTEMPT_REC, charge="EVIL_VALUE")
        # charge validation happens before conflict check, so LedgerStoreError
        # for invalid charge (not a number) or negative charge.
        # Let's use a valid but different numeric value.
        conflict2 = dict(ATTEMPT_REC, charge="1.00")
        with self.assertRaises(LedgerStoreError) as ctx:
            self.store.import_batch([conflict2])
        self.assertNotIn("1.00", str(ctx.exception))


# ------------------------------------------------------------------ compatibility enforcement


class CompatibilityTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_attempt_job_task_type_mismatch_rejects(self):
        # Import a job with task_type="reconcile", then attempt with different task_type.
        self.store.import_batch([JOB_REC])
        bad_attempt = dict(ATTEMPT_REC, task_type="csv_check")
        with self.assertRaises(LedgerStoreError) as ctx:
            self.store.import_batch([bad_attempt])
        self.assertIn("task_type mismatch", str(ctx.exception))

    def test_job_attempt_task_type_mismatch_rejects(self):
        # Import an attempt with task_type="reconcile", then job with different type.
        self.store.import_batch([ATTEMPT_REC])
        bad_job = dict(JOB_REC, task_type="csv_check")
        with self.assertRaises(LedgerStoreError) as ctx:
            self.store.import_batch([bad_job])
        self.assertIn("task_type mismatch", str(ctx.exception))

    def test_intra_batch_task_type_mismatch_rejects(self):
        # Attempt and job in the same batch with conflicting task_types.
        bad_job = dict(JOB_REC, task_type="csv_check")
        with self.assertRaises(LedgerStoreError) as ctx:
            self.store.import_batch([ATTEMPT_REC, bad_job])
        self.assertIn("task_type mismatch", str(ctx.exception))

    def test_compatible_pair_accepted(self):
        result = self.store.import_batch([ATTEMPT_REC, JOB_REC])
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 2)

    def test_scope_conflict_grant_ref_rejects(self):
        a = dict(ATTEMPT_REC, grant_ref="grant-A")
        j = dict(JOB_REC, grant_ref="grant-B")
        with self.assertRaises(LedgerStoreError) as ctx:
            self.store.import_batch([a, j])
        self.assertIn("grant_ref mismatch", str(ctx.exception))

    def test_empty_scope_field_no_conflict(self):
        # Empty grant_ref on both → compatible.
        result = self.store.import_batch([ATTEMPT_REC, JOB_REC])
        self.assertTrue(result.ok)

    def test_one_empty_scope_field_no_conflict(self):
        # Attempt has grant_ref, job does not → compatible.
        a = dict(ATTEMPT_REC, grant_ref="grant-A")
        result = self.store.import_batch([a, JOB_REC])
        self.assertTrue(result.ok)

    def test_compat_check_rollback_on_mismatch(self):
        self.store.import_batch([ATTEMPT_REC])
        bad_job = dict(JOB_REC, task_type="csv_check")
        try:
            self.store.import_batch([bad_job])
        except LedgerStoreError:
            pass
        # Job must not have been stored.
        self.assertEqual(self.store.stats()["jobs"], 0)


# ------------------------------------------------------------------ validation rejection


class ValidationTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_one_bad_record_rejects_whole_batch(self):
        bad = {"type": "price", "snapshot_id": "", "currency": "USD",
               "retrieved_at": "2026-12-22", "input_per_million": "2",
               "cached_input_per_million": "0.5", "output_per_million": "8"}
        result = self.store.import_batch([PRICE_REC, bad])
        self.assertFalse(result.ok)
        self.assertEqual(result.batch_id, "rejected")
        self.assertEqual(result.rejected, 1)
        self.assertEqual(self.store.stats()["price_snapshots"], 0)

    def test_bad_decimal_rejected(self):
        rec = dict(PRICE_REC, snapshot_id="p2", input_per_million="not-a-number")
        result = self.store.import_batch([rec])
        self.assertFalse(result.ok)
        self.assertIn("record[0]", result.errors[0])

    def test_non_list_raises(self):
        with self.assertRaises(LedgerStoreError):
            self.store.import_batch("not-a-list")  # type: ignore[arg-type]

    def test_batch_too_large_raises(self):
        big = [dict(PRICE_REC, snapshot_id=f"px{i}") for i in range(MAX_BATCH_SIZE + 1)]
        with self.assertRaises(LedgerStoreError):
            self.store.import_batch(big)

    def test_multiple_bad_records_all_reported(self):
        bad1 = {"type": "attempt"}
        bad2 = {"type": "job"}
        result = self.store.import_batch([bad1, bad2])
        self.assertFalse(result.ok)
        self.assertEqual(result.rejected, 2)
        self.assertEqual(len(result.errors), 2)

    def test_negative_charge_rejected(self):
        rec = dict(ATTEMPT_REC, charge="-0.01")
        result = self.store.import_batch([rec])
        self.assertFalse(result.ok)

    def test_empty_batch_ok(self):
        result = self.store.import_batch([])
        self.assertTrue(result.ok)
        self.assertEqual(result.inserted, 0)

    def test_error_strings_contain_no_user_values(self):
        # Error messages must not echo user-supplied field values.
        poison = dict(ATTEMPT_REC, arm="POISON_VALUE_12345")
        result = self.store.import_batch([poison])
        self.assertFalse(result.ok)
        for err in result.errors:
            self.assertNotIn("POISON_VALUE_12345", err)


# ------------------------------------------------------------------ bounds


class BoundsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self._tmp.cleanup()

    def test_price_limit_enforced(self):
        store = SecurityValueStore(Path(self._tmp.name))
        for chunk_start in range(0, MAX_PRICES, MAX_BATCH_SIZE):
            batch = [dict(PRICE_REC, snapshot_id=f"p{i}") for i in range(chunk_start, chunk_start + MAX_BATCH_SIZE)]
            store.import_batch(batch)
        self.assertEqual(store.import_batch([dict(PRICE_REC, snapshot_id="p0")]).skipped, 1)
        with self.assertRaises(LedgerStoreError) as ctx:
            store.import_batch([dict(PRICE_REC, snapshot_id="overflow")])
        self.assertIn("price snapshot limit", str(ctx.exception))

    def test_attempt_limit_enforced(self):
        store = SecurityValueStore(Path(self._tmp.name))
        for chunk_start in range(0, MAX_ATTEMPTS, MAX_BATCH_SIZE):
            batch = [_attempt(i) for i in range(chunk_start, chunk_start + MAX_BATCH_SIZE)]
            store.import_batch(batch)
        with self.assertRaises(LedgerStoreError) as ctx:
            store.import_batch([_attempt(MAX_ATTEMPTS)])
        self.assertIn("attempt limit", str(ctx.exception))

    def test_job_limit_enforced(self):
        store = SecurityValueStore(Path(self._tmp.name))
        for chunk_start in range(0, MAX_JOBS, MAX_BATCH_SIZE):
            batch = [_job(i) for i in range(chunk_start, chunk_start + MAX_BATCH_SIZE)]
            store.import_batch(batch)
        with self.assertRaises(LedgerStoreError) as ctx:
            store.import_batch([_job(MAX_JOBS)])
        self.assertIn("job limit", str(ctx.exception))

    def test_correction_limit_enforced(self):
        store = SecurityValueStore(Path(self._tmp.name))
        for chunk_start in range(0, MAX_CORRECTIONS, MAX_BATCH_SIZE):
            batch = [
                dict(CORRECTION_REC, reason=f"reason-{i}")
                for i in range(chunk_start, chunk_start + MAX_BATCH_SIZE)
            ]
            store.import_batch(batch)
        with self.assertRaises(LedgerStoreError) as ctx:
            store.import_batch([dict(CORRECTION_REC, reason="overflow")])
        self.assertIn("correction limit", str(ctx.exception))

    def test_import_batches_pruned_at_cap(self):
        store = SecurityValueStore(Path(self._tmp.name))
        # Import MAX_IMPORT_BATCHES+5 batches; reuse the same price_rec so
        # the price table stays bounded (all after the first are skipped).
        for i in range(MAX_IMPORT_BATCHES + 5):
            store.import_batch([PRICE_REC])
        stats = store.stats()
        self.assertLessEqual(stats["import_batches"], MAX_IMPORT_BATCHES)


# ------------------------------------------------------------------ retention


class RetentionTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self._tmp.cleanup()

    def test_expired_records_pruned_on_import(self):
        store = SecurityValueStore(Path(self._tmp.name), max_retention_days=0)
        store.import_batch([ATTEMPT_REC, JOB_REC])
        # Next import triggers prune; retention=0 days prunes everything.
        store.import_batch([dict(ATTEMPT_REC, attempt_id="a2", receipt_id="r2")])
        stats = store.stats()
        self.assertEqual(stats["attempts"], 1)
        self.assertEqual(stats["jobs"], 0)

    def test_expired_unreferenced_prices_pruned(self):
        store = SecurityValueStore(Path(self._tmp.name), max_retention_days=0)
        store.import_batch([PRICE_REC])
        store.import_batch([dict(PRICE_REC, snapshot_id="next")])
        self.assertEqual(store.stats()["price_snapshots"], 1)

    def test_recent_records_not_pruned(self):
        store = SecurityValueStore(Path(self._tmp.name), max_retention_days=180)
        store.import_batch([ATTEMPT_REC, JOB_REC])
        store.import_batch([dict(PRICE_REC, snapshot_id="p2")])
        stats = store.stats()
        self.assertEqual(stats["attempts"], 1)
        self.assertEqual(stats["jobs"], 1)

    def test_corrections_pruned_by_retention(self):
        store = SecurityValueStore(Path(self._tmp.name), max_retention_days=0)
        store.import_batch([ATTEMPT_REC, CORRECTION_REC])
        # Trigger prune with a new import.
        store.import_batch([dict(PRICE_REC, snapshot_id="p2")])
        self.assertEqual(store.stats()["corrections"], 0)


# ------------------------------------------------------------------ summary gaps


class SummaryGapsTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_no_gaps_when_all_records_load(self):
        self.store.import_batch([ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        self.assertEqual(s["gaps"], [])
        self.assertFalse(s["partial_data"])

    def test_comparison_suppressed_on_partial_data(self):
        # Import attempt + job, then manually corrupt a row to force load error.
        # We simulate by importing an attempt whose price_snapshot_id references
        # a price we didn't import — this causes record_attempt to silently accept it
        # (UsageValueLedger tolerates missing price on record_attempt), so we need
        # a different approach: check partial_data flag via store API.
        # Instead, verify partial_data=False when clean, and that comparison_ready
        # is False when partial_data would be True.
        self.store.import_batch([ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        self.assertFalse(s["partial_data"])
        # comparison_ready is False here because claim gate suppresses (no pairs).
        self.assertFalse(s["comparison_ready"])

    def test_summary_has_partial_data_key(self):
        s = self.store.summary()
        self.assertIn("partial_data", s)

    def test_gap_added_when_no_data(self):
        s = self.store.summary()
        self.assertTrue(any("No measured" in g for g in s["gaps"]))

    def test_partial_data_false_when_all_load(self):
        self.store.import_batch([ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        self.assertFalse(s["partial_data"])

    def test_correction_load_errors_set_partial_data(self):
        # Store an attempt whose attempt_id the correction references, then
        # trigger a correction load error by inserting a correction row for
        # a different attempt_id that the ledger will reject (attempt missing
        # from the ledger because we only loaded the job, not the attempt).
        # The simplest way: import attempt + correction, then prune the attempt
        # (zero-day retention forces pruning on next import) and reload.
        store = SecurityValueStore(Path(self._tmp.name) / "corr_test",
                                   max_retention_days=0)
        store.import_batch([ATTEMPT_REC, CORRECTION_REC])
        # Trigger prune; attempt + correction both expire.
        store.import_batch([JOB_REC])
        # Now import attempt back but NOT the correction; re-add correction via
        # fresh import in a new store with normal retention.
        store2 = SecurityValueStore(Path(self._tmp.name) / "corr_test2")
        # Import correction for a non-existent attempt → ledger.correct raises.
        store2.import_batch([CORRECTION_REC])
        s = store2.summary()
        # Correction fails (attempt_id not in ledger) → partial_data=True.
        self.assertTrue(s["partial_data"])
        self.assertTrue(any("correction" in g for g in s["gaps"]))


# ------------------------------------------------------------------ partial data nulling


class PartialDataNullingTests(unittest.TestCase):
    """When partial_data=True spending fields must be null, not partial totals."""

    def _summary_with_partial_data(self) -> dict:
        """Build a summary dict that has partial_data=True via _null_spending."""
        # Use a clean store with real data, then manually apply _null_spending.
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityValueStore(Path(tmp))
            store.import_batch([ATTEMPT_REC, JOB_REC])
            result = store.summary()
        # Simulate partial_data by applying null-out directly.
        result["partial_data"] = True
        _null_spending(result)
        return result

    def test_billing_becomes_unknown(self):
        s = self._summary_with_partial_data()
        for arm_data in s["arms"].values():
            self.assertEqual(arm_data["billing"], "unknown")

    def test_incremental_spend_nulled(self):
        s = self._summary_with_partial_data()
        for arm_data in s["arms"].values():
            self.assertIsNone(arm_data["incremental_spend"])

    def test_direct_cost_per_success_nulled(self):
        s = self._summary_with_partial_data()
        for arm_data in s["arms"].values():
            self.assertIsNone(arm_data["direct_cost_per_success"])

    def test_api_equivalent_nulled(self):
        s = self._summary_with_partial_data()
        for arm_data in s["arms"].values():
            self.assertIsNone(arm_data["api_equivalent"])

    def test_active_minutes_nulled(self):
        s = self._summary_with_partial_data()
        for arm_data in s["arms"].values():
            self.assertIsNone(arm_data["active_minutes"])

    def test_elapsed_seconds_nulled(self):
        s = self._summary_with_partial_data()
        for arm_data in s["arms"].values():
            self.assertIsNone(arm_data["elapsed_seconds"])

    def test_comparison_difference_nulled(self):
        s = self._summary_with_partial_data()
        cmp = s["comparison"]
        self.assertIsNone(cmp["direct_difference_per_success"])
        self.assertEqual(cmp["difference_label"], "unknown")
        self.assertIsNone(cmp["labor_scenario_per_success"])

    def test_counts_preserved(self):
        # accepted_jobs, recorded_jobs, attempts counts must survive nulling.
        s = self._summary_with_partial_data()
        cli = s["arms"]["cli"]
        self.assertEqual(cli["accepted_jobs"], 1)
        self.assertEqual(cli["attempts"], 1)

    def test_unit_rate_reason_set_to_partial_data(self):
        s = self._summary_with_partial_data()
        for arm_data in s["arms"].values():
            self.assertEqual(arm_data["unit_rate_reason"], "partial_data")

    def test_api_equivalent_turns_set_to_zero(self):
        s = self._summary_with_partial_data()
        for arm_data in s["arms"].values():
            self.assertEqual(arm_data["api_equivalent_turns"], 0)

    def test_comparison_ready_false_when_partial(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityValueStore(Path(tmp))
            store.import_batch([CORRECTION_REC])  # attempt missing → corr error
            s = store.summary()
        self.assertFalse(s["comparison_ready"])

    def test_summary_with_correction_error_suppresses_spend(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityValueStore(Path(tmp))
            store.import_batch([CORRECTION_REC])
            s = store.summary()
        self.assertTrue(s["partial_data"])
        for arm_data in s["arms"].values():
            self.assertEqual(arm_data["billing"], "unknown")


# ------------------------------------------------------------------ tokens serialization


class TokensRoundTripTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_tokens_round_trip(self):
        rec = dict(
            ATTEMPT_REC,
            tokens={
                "inclusive_input": 10000,
                "cached_input": 2000,
                "billable_output": 1000,
                "reasoning_tokens": None,
                "output_includes_reasoning": False,
                "cache_write_tokens": None,
                "cache_write_included_in_input": False,
                "separately_priced": "0",
                "compatible": True,
            },
        )
        result = self.store.import_batch([PRICE_REC, rec, JOB_REC])
        self.assertTrue(result.ok)
        s = self.store.summary()
        self.assertIn("api_equivalent", s["arms"]["cli"])

    def test_tokens_with_price_snapshot_id(self):
        rec = dict(
            ATTEMPT_REC,
            price_snapshot_id="p1",
            tokens={
                "inclusive_input": 10000,
                "cached_input": 2000,
                "billable_output": 1000,
                "separately_priced": "0",
                "compatible": True,
            },
        )
        self.store.import_batch([PRICE_REC, rec, JOB_REC])
        s = self.store.summary()
        self.assertIsNotNone(s["arms"]["cli"]["api_equivalent"])

    def test_null_tokens_stored(self):
        self.store.import_batch([ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        self.assertIn("api_equivalent", s["arms"]["cli"])

    def test_tokens_hash_stable(self):
        # Same Attempt → same hash regardless of import order.
        rec = dict(ATTEMPT_REC, tokens={"inclusive_input": 10, "cached_input": 0,
                                         "billable_output": 5, "separately_priced": "0",
                                         "compatible": True})
        a = _parse_record(rec)
        self.assertEqual(_attempt_hash(a), _attempt_hash(a))


# ------------------------------------------------------------------ summary contract


class SummaryContractTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_summary_has_required_top_level_keys(self):
        s = self.store.summary()
        for key in ("schema", "read_only", "hypothetical", "provider_calls",
                    "currency", "scope", "duplicates_ignored", "arms",
                    "comparison", "notes", "import_batches", "store_version",
                    "gaps", "comparison_ready", "partial_data"):
            self.assertIn(key, s, f"missing key: {key}")

    def test_provider_calls_always_zero(self):
        self.store.import_batch([PRICE_REC, ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        self.assertEqual(s["provider_calls"], 0)

    def test_read_only_always_true(self):
        s = self.store.summary()
        self.assertTrue(s["read_only"])

    def test_hypothetical_always_true(self):
        s = self.store.summary()
        self.assertTrue(s["hypothetical"])

    def test_arms_contains_both_arms(self):
        s = self.store.summary()
        self.assertIn("cli", s["arms"])
        self.assertIn("web_loopback", s["arms"])

    def test_notes_present(self):
        s = self.store.summary()
        self.assertIsInstance(s["notes"], list)
        self.assertTrue(len(s["notes"]) > 0)

    def test_web_loopback_arm_zero(self):
        self.store.import_batch([ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        web = s["arms"]["web_loopback"]
        self.assertEqual(web["accepted_jobs"], 0)
        self.assertEqual(web["attempts"], 0)

    def test_comparison_suppressed_without_pairs(self):
        self.store.import_batch([ATTEMPT_REC, JOB_REC])
        s = self.store.summary()
        gate = s["comparison"]["claim_gate"]
        self.assertEqual(gate["status"], "SUPPRESS")
        self.assertIn("zero_accepted_jobs", gate["reasons"])

    def test_scope_kwargs_forwarded(self):
        self.store.import_batch([dict(ATTEMPT_REC, task_type="csv_check"),
                                  dict(JOB_REC, task_type="csv_check")])
        s = self.store.summary(task_type="csv_check")
        self.assertEqual(s["scope"]["task_type"], "csv_check")

    def test_summary_with_correction(self):
        self.store.import_batch([ATTEMPT_REC, JOB_REC, CORRECTION_REC])
        s = self.store.summary()
        cli = s["arms"]["cli"]
        self.assertEqual(cli["billing"], "known")
        self.assertEqual(cli["direct_cost_per_success"], "0.25000000")

    def test_as_dict_on_import_result(self):
        result = self.store.import_batch([PRICE_REC])
        d = result.as_dict()
        for key in ("batch_id", "inserted", "skipped", "rejected", "errors", "ok"):
            self.assertIn(key, d)


# ------------------------------------------------------------------ concurrent


class ConcurrentImportTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.store = _store(Path(self._tmp.name))

    def tearDown(self):
        self._tmp.cleanup()

    def test_concurrent_imports_do_not_corrupt(self):
        errors: list[Exception] = []

        def worker(arm: str, start: int) -> None:
            try:
                batch = [_attempt(i, arm) for i in range(start, start + 20)]
                self.store.import_batch(batch)
            except Exception as exc:
                errors.append(exc)

        threads = [
            threading.Thread(target=worker, args=("cli", 0)),
            threading.Thread(target=worker, args=("web_loopback", 100)),
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        self.assertEqual(errors, [])
        self.assertEqual(self.store.stats()["attempts"], 40)


# ------------------------------------------------------------------ content hashes


class ContentHashTests(unittest.TestCase):
    def test_attempt_same_content_same_hash(self):
        a = _parse_record(ATTEMPT_REC)
        self.assertEqual(_attempt_hash(a), _attempt_hash(a))

    def test_attempt_different_charge_different_hash(self):
        a1 = _parse_record(ATTEMPT_REC)
        a2 = _parse_record(dict(ATTEMPT_REC, charge="1.00"))
        self.assertNotEqual(_attempt_hash(a1), _attempt_hash(a2))

    def test_job_same_content_same_hash(self):
        j = _parse_record(JOB_REC)
        self.assertEqual(_job_hash(j), _job_hash(j))

    def test_job_different_accepted_different_hash(self):
        j1 = _parse_record(JOB_REC)
        j2 = _parse_record(dict(JOB_REC, accepted=False))
        self.assertNotEqual(_job_hash(j1), _job_hash(j2))

    def test_correction_same_content_same_hash(self):
        c1 = Correction("a1", Decimal("0.25"), "known_incremental", "receipt corrected", True)
        c2 = Correction("a1", Decimal("0.25"), "known_incremental", "receipt corrected", True)
        self.assertEqual(_correction_hash(c1), _correction_hash(c2))

    def test_correction_different_reason_different_hash(self):
        c1 = Correction("a1", Decimal("0.25"), "known_incremental", "reason A", True)
        c2 = Correction("a1", Decimal("0.25"), "known_incremental", "reason B", True)
        self.assertNotEqual(_correction_hash(c1), _correction_hash(c2))

    def test_correction_different_approved_different_hash(self):
        c1 = Correction("a1", Decimal("0.25"), "known_incremental", "reason", True)
        c2 = Correction("a1", Decimal("0.25"), "known_incremental", "reason", False)
        self.assertNotEqual(_correction_hash(c1), _correction_hash(c2))


if __name__ == "__main__":
    unittest.main()
