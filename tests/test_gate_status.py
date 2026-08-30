"""A gate that measured nothing must not say it passed, nor that it failed.

The status used to be two-valued, so every gate whose subject never happened had
to pick a side. Both sides are wrong in a way that survives into a sealed
artifact.

Saying ``PASS`` is the older mistake and the quieter one: ``hash_link_continuity``
reported ``PASS`` with a detail reading "NO links were validated; this gate
establishes nothing" -- a gate approving of a measurement it admitted it had not
made.

Saying ``FAIL`` is worse, and it is the reason this is a status rather than a
detail string. :attr:`RunConclusion.blocked_by` lists failed mandatory gates by
id and is sealed into ``conclusion.json`` as ``blocked_by_failed_gates``. A
``request_budget_respected`` that failed because no request was ever issued would
be written into a permanent record as the reason the run stopped, when the reason
was that the anchor could not be verified. The field name says ``failed``. That
is a misattribution in the evidence, not a rendering choice.

So the two are separated, and both block a mandatory gate -- otherwise "not
evaluated" would be a way to make a mandatory gate stop mattering, which is the
downgrade ``assert_gate_set`` already exists to prevent by another route.
"""

from __future__ import annotations

import dataclasses
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.assessment import (
    ALL_PASSES_PERFORMED,
    MANDATORY_GATES,
    GateStatus,
    InstrumentAssessment,
    PerformedPasses,
    RunConclusion,
    RunResult,
    build_gate,
)
from slot_audit.audit import build_assessment
from slot_audit.groundtruth import (
    BOUNDARY_ORIGIN_SEALED_BUNDLE,
    BoundaryEvidence,
    CarBlockHeaderExtractor,
)
from slot_audit.negative_controls import build_simulated_epoch
from tests.epoch_support import run_audit


class AGateThatMeasuredNothingTests(unittest.TestCase):
    def test_it_is_neither_passed_nor_evaluated(self) -> None:
        gate = build_gate(
            "hash_link_continuity",
            "t",
            passed=False,
            evaluated=False,
            detail="nothing was checked",
        )

        self.assertIs(gate.status, GateStatus.NOT_EVALUATED)
        self.assertFalse(gate.passed)
        self.assertFalse(gate.evaluated)

    def test_it_cannot_also_have_passed(self) -> None:
        """The one combination that would let the distinction be laundered."""

        with self.assertRaisesRegex(ValueError, "cannot be both not evaluated"):
            build_gate(
                "hash_link_continuity", "t", passed=True, evaluated=False, detail=""
            )

    def test_an_evaluated_gate_still_answers_the_old_way(self) -> None:
        passed = build_gate("hash_link_continuity", "t", passed=True, detail="")
        failed = build_gate("hash_link_continuity", "t", passed=False, detail="")

        self.assertIs(passed.status, GateStatus.PASS)
        self.assertTrue(passed.passed)
        self.assertTrue(passed.evaluated)
        self.assertIs(failed.status, GateStatus.FAIL)
        self.assertFalse(failed.passed)
        self.assertTrue(failed.evaluated)


class ItBlocksWithoutBeingBlamedTests(unittest.IsolatedAsyncioTestCase):
    """The whole point of the branch, asserted end to end on a real assessment."""

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _fully_passing_run(self, name: str):
        """A run with every mandatory gate passing, so one crafted change is the
        only thing under test.

        Assert the corpus first: if the baseline already had a failed mandatory
        gate, every assertion below about "this one blocks" would pass for free.
        """

        epoch = build_simulated_epoch(include_boundary_row=False)
        boundary = BoundaryEvidence(
            slot=epoch.predecessor.slot,
            blockhash=epoch.predecessor.blockhash,
            origin=BOUNDARY_ORIGIN_SEALED_BUNDLE,
            artifact_name="epoch-99.car",
            artifact_root_cid="bafyreiaeafkdrqruc56zdfirgqnnbw6btvnr3xm7yhteoedttbj2ses42e",
            extractor=CarBlockHeaderExtractor(
                source_commit=epoch.spec.source_commit
            ).identity,
        )
        run = await run_audit(
            directory=self.tmp_path / name,
            epoch=epoch,
            boundary=boundary,
            run_negative_controls=True,
        )
        self.assertIs(run.assessment.status, GateStatus.PASS)
        self.assertEqual(run.conclusion.blocked_by, ())
        return run

    async def _assessment_with_one_gate_not_evaluated(
        self, gate_id: str
    ) -> InstrumentAssessment:
        run = await self._fully_passing_run(f"base-{gate_id}")
        replaced = tuple(
            dataclasses.replace(
                gate, status=GateStatus.NOT_EVALUATED, detail="not evaluated: crafted"
            )
            if gate.gate_id == gate_id
            else gate
            for gate in run.assessment.gates
        )
        return InstrumentAssessment(gates=replaced)

    async def test_a_mandatory_gate_that_measured_nothing_still_blocks(self) -> None:
        assessment = await self._assessment_with_one_gate_not_evaluated(
            "request_budget_respected"
        )

        self.assertFalse(assessment.passed)
        self.assertIs(assessment.status, GateStatus.NOT_EVALUATED)

    async def test_but_it_is_not_named_as_a_failed_gate(self) -> None:
        assessment = await self._assessment_with_one_gate_not_evaluated(
            "request_budget_respected"
        )
        conclusion = RunConclusion(
            assessment=assessment, finding_count=0, indeterminate_count=0
        )

        self.assertNotIn("request_budget_respected", conclusion.blocked_by)
        self.assertEqual(conclusion.not_evaluated, ("request_budget_respected",))
        self.assertIs(conclusion.result, RunResult.NO_CONCLUSION)

    async def test_the_sealed_conclusion_keeps_the_two_lists_apart(self) -> None:
        """``conclusion.json`` is permanent; the wrong list there is a wrong record."""

        assessment = await self._assessment_with_one_gate_not_evaluated(
            "request_budget_respected"
        )
        payload = RunConclusion(
            assessment=assessment, finding_count=0, indeterminate_count=0
        ).to_payload()

        self.assertEqual(payload["blocked_by_failed_gates"], [])
        self.assertEqual(
            payload["blocked_by_not_evaluated_gates"], ["request_budget_respected"]
        )
        self.assertEqual(payload["instrument_validation_status"], "NOT_EVALUATED")

    async def test_a_real_failure_is_still_blamed_on_the_gate_that_failed(self) -> None:
        """The contrast. Without it the test above passes on an assessment that
        blames nothing for anything."""

        run = await run_audit(
            directory=self.tmp_path / "broken", write_car=False, run_negative_controls=False
        )

        self.assertIs(run.assessment.status, GateStatus.FAIL)
        self.assertIn("ground_truth_provenance_binding", run.conclusion.blocked_by)
        # The gates that measured nothing are named, and are named separately.
        # Both lists are non-empty here, which is the case that would expose a
        # confusion between them.
        self.assertEqual(
            set(run.conclusion.not_evaluated),
            {
                "request_budget_respected",
                "finding_evidence_completeness",
                # No provider was asked anything, so there are no ranges to
                # check for gaps. "This tool tiled the epoch correctly" is not
                # true, false, or a shrug here -- it was never asked.
                "enumeration_tiling",
                # No provider was asked anything, so nothing states what "no
                # findings" would have been measured over.
                "findings_denominator_stated",
            },
        )
        self.assertFalse(
            set(run.conclusion.blocked_by) & set(run.conclusion.not_evaluated)
        )

    async def test_a_gate_whose_input_was_produced_still_fails_honestly(self) -> None:
        """The criterion is per gate, not "did the collection run".

        On the skip path `indeterminate_threshold` has its input: every
        scheduled position was classified, and with no anchor every one of them
        is indeterminate. That is a measured 100% and an honest FAIL. A rule that
        said "collection did not run, so nothing is evaluated" would swallow it
        and replace a real measurement with a shrug.
        """

        run = await run_audit(
            directory=self.tmp_path / "criterion",
            write_car=False,
            run_negative_controls=False,
        )
        gate = run.assessment.gate("indeterminate_threshold")

        self.assertIs(gate.status, GateStatus.FAIL)
        self.assertIn("indeterminate_threshold", run.conclusion.blocked_by)
        self.assertNotIn("indeterminate_threshold", run.conclusion.not_evaluated)
        self.assertEqual(
            gate.metrics["numerator"], gate.metrics["denominator"]
        )

    async def test_failed_gate_lists_exclude_the_ones_that_measured_nothing(
        self,
    ) -> None:
        assessment = await self._assessment_with_one_gate_not_evaluated(
            "request_budget_respected"
        )

        names = {gate.gate_id for gate in assessment.failed_gates}
        mandatory = {gate.gate_id for gate in assessment.failed_mandatory_gates}

        self.assertNotIn("request_budget_respected", names)
        self.assertNotIn("request_budget_respected", mandatory)
        self.assertEqual(
            {gate.gate_id for gate in assessment.not_evaluated_mandatory_gates},
            {"request_budget_respected"},
        )
        # The crafted gate is one of the twelve, not an invention of this test.
        self.assertIn("request_budget_respected", MANDATORY_GATES)


class TheVacuousContinuityGateTests(unittest.IsolatedAsyncioTestCase):
    """The one gate that already had this condition, and reported PASS for it."""

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_no_links_validated_is_not_a_pass(self) -> None:
        run = await run_audit(
            directory=self.tmp_path / "run", write_car=False, run_negative_controls=False
        )
        gate = run.assessment.gate("hash_link_continuity")

        self.assertIs(gate.status, GateStatus.NOT_EVALUATED)
        self.assertFalse(gate.passed)
        self.assertEqual(gate.metrics["links_checked"], "0")
        self.assertIn("not evaluated", gate.detail)

    async def test_links_that_were_validated_still_pass(self) -> None:
        """Assert the corpus first: a gate that is NOT_EVALUATED in every run
        would satisfy the test above for free."""

        run = await run_audit(directory=self.tmp_path / "healthy")
        gate = run.assessment.gate("hash_link_continuity")

        self.assertIs(gate.status, GateStatus.PASS)
        self.assertGreater(int(gate.metrics["links_checked"]), 0)

    async def test_the_status_reaches_the_sealed_result(self) -> None:
        run = await run_audit(
            directory=self.tmp_path / "run", write_car=False, run_negative_controls=False
        )
        sealed = json.loads(
            (run.evidence_root / "artifacts" / "assessment.json").read_text(
                encoding="utf-8"
            )
        )
        statuses = {item["gate_id"]: item["status"] for item in sealed["gates"]}

        self.assertEqual(statuses["hash_link_continuity"], "NOT_EVALUATED")


class TheSameEmptySetMeansTwoThingsTests(unittest.IsolatedAsyncioTestCase):
    """The criterion is whether the input was produced, not whether it is empty.

    This is the test that keeps a later branch from being blocked by its own
    success. The machine-readable claim becomes a complete-epoch enumeration, and
    its **good** outcome is zero conclusive findings -- reported as
    ``NO ENUMERATION FINDINGS``. That arrives at
    ``finding_evidence_completeness`` as an empty sequence, exactly as a run that
    never enumerated anything would. A gate deciding by emptiness would mark the
    clean run unevaluated, and because the gate is mandatory it would block every
    clean enumeration on the grounds that it found nothing wrong.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _assess(self, name: str, performed: PerformedPasses):
        from tests.test_gate_coverage import _assessment_arguments, _StoreView

        sink: list = []
        run = await run_audit(
            directory=self.tmp_path / name,
            run_negative_controls=True,
            resolved_sink=sink,
        )
        arguments = _assessment_arguments(run, sink[0], _StoreView(run.evidence_root))
        arguments["findings"] = ()
        arguments["performed"] = performed
        return build_assessment(**arguments)

    async def test_the_continuity_gate_reads_the_pass_flag_not_the_failure_list(
        self,
    ) -> None:
        """The second of the two tests owed since branch 1b's sweep.

        `n10` and `n11` shared all five of their killing tests, so the sweep
        proved one thing where it reported two. The code-level argument that
        separates them, per `E24`'s rule: `n10` breaks the GATE -- it drops the
        `performed.hash_link_validation` conjunct, so a run with no chain
        failures reports PASS whether or not any link was validated. `n11` breaks
        the ORCHESTRATOR -- it hands the assessment `ALL_PASSES_PERFORMED`
        regardless of whether the anchor verified.

        Every existing test reached the gate THROUGH the orchestrator, so both
        mutations arrived at the same observable and killed the same five. This
        one calls `build_assessment` directly with a clean continuity result and
        `hash_link_validation=False`, which is a state the orchestrator cannot
        produce. `n11` is not on this path at all.

        The distinction is the one the gate exists for: NOT_EVALUATED is not a
        weaker PASS. A gate that approves of a measurement nobody made is the
        defect this whole status was introduced to remove.
        """

        assessment = await self._assess(
            "unvalidated", PerformedPasses(hash_link_validation=False)
        )
        gate = assessment.gate("hash_link_continuity")

        self.assertIs(gate.status, GateStatus.NOT_EVALUATED)
        self.assertIn("not evaluated", gate.detail)
        # And the reason, not just the status: a reader must be able to tell an
        # unmeasured link from a measured one that happened to be consistent.
        self.assertIn("no link had anything to be consistent", gate.detail)

    async def test_zero_findings_after_a_performed_pass_is_a_pass(self) -> None:
        assessment = await self._assess("clean", ALL_PASSES_PERFORMED)
        gate = assessment.gate("finding_evidence_completeness")

        self.assertIs(gate.status, GateStatus.PASS)
        self.assertIn("0 conclusive finding(s)", gate.detail)

    async def test_zero_findings_with_no_pass_is_not_evaluated(self) -> None:
        assessment = await self._assess(
            "skipped", PerformedPasses(findings=False)
        )
        gate = assessment.gate("finding_evidence_completeness")

        self.assertIs(gate.status, GateStatus.NOT_EVALUATED)
        self.assertIn("not evaluated", gate.detail)

    async def test_the_input_to_both_was_the_same_empty_sequence(self) -> None:
        """Named so the point cannot be lost: nothing about the findings
        differed between the two runs above. Only the record of what ran did."""

        passed = await self._assess("same-a", ALL_PASSES_PERFORMED)
        unevaluated = await self._assess("same-b", PerformedPasses(findings=False))

        self.assertEqual(
            passed.gate("finding_evidence_completeness").metrics["findings"], "0"
        )
        self.assertEqual(
            unevaluated.gate("finding_evidence_completeness").metrics["findings"], "0"
        )
        self.assertIsNot(
            passed.gate("finding_evidence_completeness").status,
            unevaluated.gate("finding_evidence_completeness").status,
        )

    async def test_a_budget_nobody_could_spend_is_not_a_budget_respected(self) -> None:
        assessment = await self._assess("budget", PerformedPasses(collection=False))
        gate = assessment.gate("request_budget_respected")

        self.assertIs(gate.status, GateStatus.NOT_EVALUATED)
        self.assertIn("no request was issued", gate.detail)
        # It is mandatory, so it blocks -- and it is not blamed for failing.
        self.assertIn("request_budget_respected", MANDATORY_GATES)
        conclusion = RunConclusion(
            assessment=assessment, finding_count=0, indeterminate_count=0
        )
        self.assertNotIn("request_budget_respected", conclusion.blocked_by)
        self.assertIn("request_budget_respected", conclusion.not_evaluated)


class TheGateCountsAddUpTests(unittest.IsolatedAsyncioTestCase):
    """A two-way count silently absorbs the third state.

    ``passed_gates`` is sealed. With only that number and a total, a reader of
    "10 of 12" cannot tell two failures from two gates that measured nothing --
    and the payload cannot be re-asked later.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_the_three_counts_partition_the_gate_set(self) -> None:
        run = await run_audit(
            directory=self.tmp_path / "run", write_car=False, run_negative_controls=False
        )
        payload = run.assessment.to_payload()

        self.assertEqual(
            payload["passed_gates"]
            + payload["failed_gates"]
            + payload["not_evaluated_gates"],
            payload["gate_count"],
        )
        # Assert the corpus: this run really does have one of the third kind,
        # or the partition above would hold for free.
        self.assertGreater(payload["not_evaluated_gates"], 0)

    async def test_a_gate_that_measured_nothing_is_not_counted_as_failed(self) -> None:
        run = await run_audit(
            directory=self.tmp_path / "run", write_car=False, run_negative_controls=False
        )
        payload = run.assessment.to_payload()
        statuses = [item["status"] for item in payload["gates"]]

        self.assertEqual(payload["failed_gates"], statuses.count("FAIL"))
        self.assertEqual(payload["not_evaluated_gates"], statuses.count("NOT_EVALUATED"))
        self.assertEqual(payload["passed_gates"], statuses.count("PASS"))

    async def test_the_progress_event_says_how_many_were_not_evaluated(self) -> None:
        from slot_audit.progress import ProgressSink

        class Recorder(ProgressSink):
            def __init__(self) -> None:
                self.events: list = []

            def emit(self, event) -> None:  # type: ignore[no-untyped-def]
                self.events.append(event)

        sink = Recorder()
        await run_audit(
            directory=self.tmp_path / "run",
            write_car=False,
            run_negative_controls=False,
            progress=sink,
        )
        completed = next(
            event for event in sink.events if event.event_id == "run_completed"
        )

        self.assertGreater(completed.counts["gates_not_evaluated"], 0)
        self.assertLessEqual(
            completed.counts["gates_passed"] + completed.counts["gates_not_evaluated"],
            completed.counts["gates_total"],
        )


class ThePreflightGatesAreHeldToTheSameRuleTests(unittest.IsolatedAsyncioTestCase):
    """A second gate set with a two-valued status would be the same defect,
    in the module nobody was watching -- which is why ``assert_gate_set`` was
    lifted out and shared in the first place."""

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_a_preflight_gate_that_measured_nothing_blocks_without_blame(
        self,
    ) -> None:
        from slot_audit.preflight import PreflightAssessment
        from tests.preflight_support import run_preflight_fixture

        report = await run_preflight_fixture(directory=self.tmp_path / "pf")
        self.assertTrue(report.passed, "the baseline preflight must pass first")

        crafted = PreflightAssessment(
            gates=tuple(
                dataclasses.replace(
                    gate,
                    status=GateStatus.NOT_EVALUATED,
                    detail="not evaluated: crafted",
                )
                if gate.gate_id == "preflight_call_budget_respected"
                else gate
                for gate in report.assessment.gates
            )
        )

        self.assertFalse(crafted.passed)
        self.assertIs(crafted.status, GateStatus.NOT_EVALUATED)
        self.assertEqual(
            [gate.gate_id for gate in crafted.failed_mandatory_gates], []
        )
        self.assertEqual(
            [gate.gate_id for gate in crafted.not_evaluated_mandatory_gates],
            ["preflight_call_budget_respected"],
        )
        payload = crafted.to_payload()
        self.assertEqual(payload["failed_mandatory_gates"], [])
        self.assertEqual(
            payload["not_evaluated_mandatory_gates"],
            ["preflight_call_budget_respected"],
        )


class TheReportSaysWhichOfTheThreeTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_the_summary_prints_the_gate_s_own_word(self) -> None:
        from slot_audit.report import render_summary

        run = await run_audit(
            directory=self.tmp_path / "run", write_car=False, run_negative_controls=False
        )
        summary = render_summary(run, results_dir=self.tmp_path)

        self.assertIn("`NOT_EVALUATED`", summary)
        # And the older collapse is gone: this gate must not be printed as FAIL.
        row = next(
            line
            for line in summary.splitlines()
            if line.startswith("| `hash_link_continuity`")
        )
        self.assertIn("NOT_EVALUATED", row)
        self.assertNotIn("`FAIL`", row)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
