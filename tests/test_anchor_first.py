"""The anchor runs before anything is spent, and says so while it runs.

Three things, and the middle one is the reason for the other two.

**Cost-ascending.** The negative controls take seconds and answer whether the
instrument works. The anchor takes close to two hours on a 62.9 GB archive and
answers whether the file works, spending nothing. Collection takes about two
hours and is the first step that costs the operator anything -- roughly 72,000
requests against one provider's quota. An anchor that cannot verify used to be
discovered after all of that had been spent.

**Zero requests, not "few".** The strict reading is the testable one: a run whose
anchor did not verify must issue no provider request at all. "Almost none" is a
figure that drifts into "a few dozen" on a real run and nobody notices.

**A pass that says nothing is indistinguishable from a wedged one.** Nothing in
the derivation emitted anything, and a run cannot be resumed, so a single
mistaken Ctrl-C at minute forty costs the whole pass plus the download. No
fixture can surface that: derivation over a 32-slot archive is instantaneous.
Which is why the heartbeat tests below assert a *rate* with the interval passed
in small, and assert the production intervals separately as values. A test
asserting "some event was emitted" against a production interval would be
asserting a property of the fixture's size.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.assessment import GateStatus
from slot_audit.audit import NOT_COLLECTED_ANCHOR_UNVERIFIED
from slot_audit.evidence import EvidenceStore, sha256_file
from slot_audit.groundtruth import (
    DIGEST_HEARTBEAT_BYTES,
    PARSE_HEARTBEAT_SECTIONS,
    CarBlockHeaderExtractor,
    GroundTruthError,
    derive_ground_truth,
)
from slot_audit.negative_controls import build_simulated_epoch
from tests.epoch_support import run_audit


class RecordingObserver:
    def __init__(self) -> None:
        self.digests: list[tuple[int, int]] = []
        self.parses: list[tuple[int, int]] = []

    def digesting(self, bytes_read: int, bytes_total: int) -> None:
        self.digests.append((bytes_read, bytes_total))

    def parsing(self, sections_read: int, headers_derived: int) -> None:
        self.parses.append((sections_read, headers_derived))


class AFailedAnchorCostsNothingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_no_provider_is_asked_anything(self) -> None:
        run = await run_audit(
            directory=self.tmp_path / "failed",
            write_car=False,
            run_negative_controls=True,
        )

        self.assertFalse(run.ground_truth.verified)
        for stats in run.request_stats:
            with self.subTest(provider=stats.provider):
                self.assertEqual(stats.attempts, 0)
                self.assertEqual(stats.logical_calls, 0)
        self.assertEqual(sum(item.attempts for item in run.request_stats), 0)
        # And nothing was collected, so nothing can be mistaken for coverage.
        self.assertEqual([item.ranges for item in run.collections], [])

    async def test_every_way_of_failing_the_anchor_costs_the_same(self) -> None:
        """`write_car=False` is one exit of six, and the others are assumed.

        `_unverified` is returned from fourteen places and every one of them
        reaches the same `verified=False`. Whether the skip path treats them
        alike is a property of that convergence, not of the exit that happens to
        be easiest to construct in a test.
        """

        import dataclasses
        import hashlib

        from slot_audit.negative_controls import build_simulated_epoch

        epoch = build_simulated_epoch()
        cases = {
            # The archive is not there at all.
            "car_present": dict(write_car=False),
            # It is there and is not the pinned file.
            "car_sha256": dict(
                epoch=dataclasses.replace(
                    epoch, spec=dataclasses.replace(epoch.spec, car_sha256="0" * 64)
                )
            ),
            # It is the pinned file and declares a different root.
            "car_root_cid": dict(
                epoch=dataclasses.replace(
                    epoch,
                    spec=dataclasses.replace(
                        epoch.spec,
                        car_root_cid=(
                            "bafyreibqt2nvroysxlxctgb52xxn27ectsllv2xyka4qar7ga6vupmbs3i"
                        ),
                    ),
                )
            ),
            # It parses and its contents disagree with the declared counts.
            "produced_block_count": dict(
                epoch=dataclasses.replace(
                    epoch,
                    spec=dataclasses.replace(
                        epoch.spec,
                        produced_blocks=epoch.spec.produced_blocks - 1,
                        skipped_slots=epoch.spec.skipped_slots + 1,
                    ),
                )
            ),
        }
        self.assertEqual(hashlib.sha256(b"").hexdigest()[:0], "")  # keep import used

        for step, options in cases.items():
            with self.subTest(failing_step=step):
                run = await run_audit(
                    directory=self.tmp_path / f"exit-{step}", **options
                )

                self.assertFalse(run.ground_truth.verified)
                self.assertIn(step, {item.step for item in run.ground_truth.failures})
                self.assertEqual(sum(s.attempts for s in run.request_stats), 0)
                self.assertEqual(run.conclusion.result.value, "NO_CONCLUSION")
                frozen = json.loads(
                    (run.evidence_root / run.frozen_inference.relative_path).read_text(
                        "utf-8"
                    )
                )
                self.assertEqual(frozen["collections_given"], 0)
                self.assertEqual(
                    frozen["not_performed_reason"], NOT_COLLECTED_ANCHOR_UNVERIFIED
                )

    async def test_a_verified_anchor_still_spends(self) -> None:
        """Assert the corpus. Zero requests in every run would prove nothing."""

        run = await run_audit(directory=self.tmp_path / "ok")

        self.assertTrue(run.ground_truth.verified)
        self.assertGreater(sum(item.attempts for item in run.request_stats), 0)

    async def test_the_operator_is_told_the_quota_was_not_spent(self) -> None:
        from slot_audit.progress import ProgressSink

        class Collecting(ProgressSink):
            def __init__(self) -> None:
                self.events: list = []

            def emit(self, event) -> None:  # type: ignore[no-untyped-def]
                self.events.append(event)

        sink = Collecting()
        await run_audit(
            directory=self.tmp_path / "told", write_car=False, progress=sink
        )
        ids = [event.event_id for event in sink.events]

        self.assertIn("collection_skipped", ids)
        self.assertNotIn("collection_started", ids)
        self.assertNotIn("hash_link_started", ids)

    async def test_the_run_still_seals_and_concludes_nothing(self) -> None:
        """Failing cheaply must not mean failing silently."""

        run = await run_audit(
            directory=self.tmp_path / "sealed",
            write_car=False,
            run_negative_controls=True,
        )

        self.assertEqual(run.conclusion.result.value, "NO_CONCLUSION")
        self.assertIsNotNone(run.manifest)
        self.assertTrue((run.evidence_root / "artifacts" / "result.json").is_file())
        self.assertTrue((run.evidence_root / "artifacts" / "summary.md").is_file())


class TheOrchestratorActuallyWiresTheObserverTests(unittest.IsolatedAsyncioTestCase):
    """Testing the derivation cannot see whether the run reaches it.

    Every heartbeat test above calls `derive_ground_truth` directly and passes an
    observer itself, so all of them stayed green when `run_epoch_audit` was made
    to pass `observer=None`. A real run would have gone silent for an hour and a
    half with nothing in the suite to notice. Found by mutation `t07`; the same
    shape as `P6`, one layer down.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_a_run_reports_the_anchor_pass_through_its_own_sink(self) -> None:
        from slot_audit.progress import ProgressSink

        class Collecting(ProgressSink):
            def __init__(self) -> None:
                self.events: list = []

            def emit(self, event) -> None:  # type: ignore[no-untyped-def]
                self.events.append(event)

        sink = Collecting()
        await run_audit(
            directory=self.tmp_path / "wired",
            progress=sink,
            # Small enough for a fixture to reach. The production interval is
            # asserted separately, as a value.
            anchor_heartbeat_sections=4,
        )
        parsing = [
            event for event in sink.events if event.event_id == "anchor_parsing"
        ]

        self.assertTrue(parsing, "the run never reported the anchor pass")
        for event in parsing:
            self.assertGreater(event.counts["sections_read"], 0)
        # Non-decreasing, so a reader watching them can tell progress from noise.
        read = [event.counts["sections_read"] for event in parsing]
        self.assertEqual(read, sorted(read))

    async def test_the_default_interval_is_the_production_one(self) -> None:
        """The wiring passes the declared constant, not something of its own."""

        import inspect

        from slot_audit.audit import run_epoch_audit

        parameters = inspect.signature(run_epoch_audit).parameters

        self.assertEqual(
            parameters["anchor_heartbeat_sections"].default, PARSE_HEARTBEAT_SECTIONS
        )
        self.assertEqual(
            parameters["anchor_heartbeat_bytes"].default, DIGEST_HEARTBEAT_BYTES
        )


class TheEmptyFreezeSaysWhyItIsEmptyTests(unittest.IsolatedAsyncioTestCase):
    """Zero providers means two opposite things and used to be the same bytes.

    This is the fourth site in this repository where "nothing measured" and
    "nothing found" shared a representation, so the fix is a lookup rather than a
    design: the artifact must distinguish "no input" from "input, empty result".
    The test for that is distinguishability -- two causes, two artifacts a reader
    can tell apart -- not the existence of a field.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    def frozen(self, run) -> dict:
        return json.loads(
            (run.evidence_root / run.frozen_inference.relative_path).read_text("utf-8")
        )

    async def test_a_skipped_collection_is_distinguishable_from_a_performed_one(
        self,
    ) -> None:
        skipped = await self.frozen_for("skipped", write_car=False)
        performed = await self.frozen_for("performed", write_car=True)

        self.assertEqual(skipped["collections_given"], 0)
        self.assertEqual(skipped["not_performed_reason"], NOT_COLLECTED_ANCHOR_UNVERIFIED)
        self.assertEqual(performed["collections_given"], 2)
        self.assertIsNone(performed["not_performed_reason"])
        # Distinguishable, which is the property under test -- not that a field
        # exists, which would be satisfied by writing the same value in both.
        self.assertNotEqual(
            (skipped["collections_given"], skipped["not_performed_reason"]),
            (performed["collections_given"], performed["not_performed_reason"]),
        )
        self.assertNotEqual(skipped["note"], performed["note"])

    async def frozen_for(self, name: str, *, write_car: bool) -> dict:
        run = await run_audit(
            directory=self.tmp_path / name, write_car=write_car
        )
        return self.frozen(run)

    async def test_the_reason_is_deterministic_so_a_replay_reproduces_it(self) -> None:
        """The artifact is re-performed and compared byte for byte.

        A reason carrying a timestamp, a path or a duration would differ on the
        second run and refuse it, so the vocabulary is declared identifiers.
        """

        first = await self.frozen_for("a", write_car=False)
        second = await self.frozen_for("b", write_car=False)

        self.assertEqual(first, second)
        self.assertEqual(first["not_performed_reason"], "anchor_unverified")
        self.assertNotIn(":", first["not_performed_reason"])

    async def test_it_is_written_rather_than_omitted(self) -> None:
        """An absent artifact and a lost one are the same absence."""

        run = await run_audit(directory=self.tmp_path / "written", write_car=False)

        self.assertTrue(
            (run.evidence_root / run.frozen_inference.relative_path).is_file()
        )


class TheOrderIsCostAscendingTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_the_controls_run_before_the_anchor(self) -> None:
        """Seconds before hours: the instrument is checked before the file is."""

        run = await run_audit(
            directory=self.tmp_path / "order",
            write_car=False,
            run_negative_controls=True,
        )

        # The controls reached a verdict even though the anchor never did.
        self.assertTrue(run.negative_controls)
        for control in run.negative_controls:
            with self.subTest(control=control.control_id):
                self.assertTrue(control.detected)
        self.assertIs(
            run.assessment.gate("negative_control_provider_hole").status,
            GateStatus.PASS,
        )
        self.assertFalse(run.ground_truth.verified)


class TheAnchorSaysWhereItHasGotToTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch()
        self.car_path = self.tmp_path / "epoch.car"
        self.car_path.write_bytes(self.epoch.car_bytes)

    def derive(self, observer, **intervals):
        return derive_ground_truth(
            self.car_path,
            spec=self.epoch.spec,
            extractor=CarBlockHeaderExtractor(
                source_commit=self.epoch.spec.source_commit
            ),
            evidence=EvidenceStore(self.tmp_path / f"ev{len(intervals)}{id(observer)}"),
            observer=observer,
            **intervals,
        )

    def test_the_digest_reports_at_least_once_per_interval(self) -> None:
        """A rate, not a count. The interval is the parameter under test."""

        observer = RecordingObserver()
        interval = 512
        total = self.car_path.stat().st_size
        self.assertGreater(total, interval * 4, "fixture too small to test a rate")

        truth = self.derive(observer, heartbeat_bytes=interval)

        self.assertTrue(truth.verified)
        self.assertGreaterEqual(len(observer.digests), total // interval - 1)
        for read, reported_total in observer.digests:
            self.assertEqual(reported_total, total)
            self.assertLessEqual(read, total)
        self.assertEqual(observer.digests, sorted(observer.digests))

    def test_the_parse_reports_at_least_once_per_interval(self) -> None:
        observer = RecordingObserver()
        interval = 8
        sections = len(self.epoch.headers) * 4  # blocks, entries and structure

        truth = self.derive(observer, heartbeat_sections=interval)

        self.assertTrue(truth.verified)
        self.assertGreaterEqual(len(observer.parses), sections // interval - 2)
        self.assertEqual(observer.parses, sorted(observer.parses))

    def test_a_larger_interval_reports_less_often(self) -> None:
        """The interval is what decides, which is the property production needs."""

        often = RecordingObserver()
        rarely = RecordingObserver()

        self.derive(often, heartbeat_sections=4)
        self.derive(rarely, heartbeat_sections=64)

        self.assertGreater(len(often.parses), len(rarely.parses))

    def test_an_unusable_parse_interval_is_refused_not_divided_by(self) -> None:
        """Zero would be a ZeroDivisionError an hour into an unresumable pass.

        Two intervals were introduced together and only the digest one was
        guarded. A crash in the middle of a derivation is not a refusal: the
        refusal has to happen before the file is opened, the way its counterpart
        does.
        """

        for bad in (0, -1):
            with self.subTest(interval=bad):
                with self.assertRaisesRegex(GroundTruthError, "at least one section"):
                    self.derive(RecordingObserver(), heartbeat_sections=bad)

    def test_an_unusable_digest_interval_is_refused_too(self) -> None:
        """Its counterpart, asserted beside it so the pair cannot drift apart."""

        for bad in (0, -1):
            with self.subTest(interval=bad):
                with self.assertRaisesRegex(GroundTruthError, "at least one byte"):
                    self.derive(RecordingObserver(), heartbeat_bytes=bad)

    def test_a_bad_interval_with_no_observer_is_not_an_error(self) -> None:
        """Nothing reports, so nothing needs an interval. The guard is scoped."""

        truth = self.derive(None, heartbeat_sections=0, heartbeat_bytes=0)

        self.assertTrue(truth.verified)

    def test_an_unobserved_zero_byte_interval_does_not_forge_a_digest_mismatch(
        self,
    ) -> None:
        """The clamp at the chunk size is load-bearing, and nothing reached it.

        `heartbeat_bytes` is consulted whether or not anyone observes, because it
        also sizes the digest's chunk. Without the clamp, zero makes
        `stream.read(0)` return empty on the first call, the loop ends, and the
        digest is the sha256 of nothing -- which the next check reports as the
        archive not matching its pinned digest. A correct archive, never read,
        blamed for being the wrong file. Under this branch's ordering that costs
        the whole run and seals a NO_CONCLUSION naming the wrong cause.
        """

        truth = self.derive(None, heartbeat_bytes=0)

        self.assertTrue(truth.verified, [step.detail for step in truth.failures])
        self.assertEqual(truth.car_sha256, sha256_file(self.car_path))
        # Specifically not the digest of nothing.
        self.assertNotEqual(
            truth.car_sha256,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        )

    def test_no_observer_means_no_reporting_and_no_cost(self) -> None:
        truth = self.derive(None)

        self.assertTrue(truth.verified)

    def test_the_production_intervals_are_declared(self) -> None:
        """Asserted as values, because no fixture can reach them.

        A 62.9 GB archive digests in about sixty reports and streams roughly
        about 179,000,000 sections in 179 -- one every thirty seconds or so through
        a pass that would otherwise say nothing for roughly ninety minutes.

        The section count is **derived, not measured**: 62,937,661,471 bytes
        divided by the 352 bytes per section measured over a 268 MB window. Both
        inputs are measurements; the division is not. It becomes a measurement
        after the first full pass.
        """

        derived_sections = 62_937_661_471 // 352

        self.assertEqual(DIGEST_HEARTBEAT_BYTES, 1 << 30)
        self.assertEqual(PARSE_HEARTBEAT_SECTIONS, 1_000_000)
        self.assertGreaterEqual(62_937_661_471 // DIGEST_HEARTBEAT_BYTES, 50)
        reports = derived_sections // PARSE_HEARTBEAT_SECTIONS
        self.assertEqual(reports, 178)
        # Ninety minutes of parsing across those reports is one every ~30s,
        # which is the figure the interval is chosen for.
        self.assertLessEqual(90 * 60 // reports, 35)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
