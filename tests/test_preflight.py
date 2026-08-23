"""The live preflight, attacked from every direction it can be attacked from.

The preflight exists to say one thing: *these specific endpoints answer these
specific codes the way this build's table says they do*. Every way that sentence
could quietly become false is a test here -- an endpoint that answers with a code
nobody declared, one that ignores the constraint the token pass depends on, one
that serves a block it just said it did not have, one that pruned the epoch under
audit, a budget too small to finish, a probe that could not be built at all, and
an endpoint that tries to write prose into a report people read.

Two of these deserve naming, because they are the ones a lenient implementation
would get wrong:

* "not performed" must never read as "passed". A probe that could not be built
  establishes nothing, and the gate that notices is separate from the gate that
  checks answers, so the two failures cannot be confused for each other.
* a confirmation is about an endpoint. There is deliberately no way to ask this
  module which codes are confirmed without saying whose, and a passing preflight
  leaves the codes table marked unverified.
"""

from __future__ import annotations

import json
import unittest
from dataclasses import dataclass
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from slot_audit.assessment import GateStatus
from slot_audit.evidence import SHARDS_DIR, verify_manifest, verify_shard
from slot_audit.preflight import (
    DEFAULT_PREFLIGHT_ATTEMPTS,
    MAX_PREFLIGHT_ATTEMPTS,
    MIN_PREFLIGHT_ATTEMPTS,
    PREFLIGHT_GATE_REGISTRY,
    PREFLIGHT_MANDATORY_GATES,
    PROBE_PLAN,
    RESULT,
    PreflightError,
    _first_available_block,
    build_preflight_assessment,
    build_preflight_gate,
    minimum_budget,
    validate_budget,
    validate_window,
    write_preflight_report,
)
from slot_audit.solana_codes import TABLE_PROVENANCE
from tests.preflight_support import (
    SIMULATED_FINALIZED_SLOT,
    EndpointBehaviour,
    ServesRaw,
    block_cleaned_up_message,
    run_preflight_fixture,
)


class PreflightTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _run(self, name: str = "pf", **kwargs: Any):
        return await run_preflight_fixture(directory=self.tmp_path / name, **kwargs)

    def assert_gate(self, report, gate_id: str, status: GateStatus) -> None:
        gate = report.assessment.gate(gate_id)
        self.assertIs(
            gate.status,
            status,
            f"{gate_id} was {gate.status.value}, expected {status.value}; "
            f"detail was {gate.detail!r}",
        )


class ConformingEndpointTests(PreflightTestCase):
    async def test_a_conforming_endpoint_passes_every_gate(self) -> None:
        report = await self._run()

        self.assertTrue(report.passed, report.describe())
        for gate_id in PREFLIGHT_MANDATORY_GATES:
            self.assert_gate(report, gate_id, GateStatus.PASS)
        for endpoint in report.endpoints:
            self.assertEqual(
                [item.probe_id for item in endpoint.observations],
                [probe.probe_id for probe in PROBE_PLAN],
            )
            self.assertTrue(all(item.within_table for item in endpoint.observations))

    async def test_the_confirmed_codes_are_the_two_the_plan_can_confirm(self) -> None:
        report = await self._run()

        for endpoint in report.endpoints:
            self.assertEqual(endpoint.confirmed_codes(), (-32016, -32007))

    async def test_a_passing_preflight_cannot_have_established_nothing(self) -> None:
        """The shape of a vacuous pass, closed off explicitly.

        Two probes admit only error codes, so if the run passes they were both
        performed and both answered in the table -- which means every endpoint
        confirmed at least two codes. A pass with an empty confirmation list
        would be the preflight reporting success at having asked nothing.
        """

        report = await self._run()

        self.assertTrue(report.passed, report.describe())
        for endpoint in report.endpoints:
            with self.subTest(provider=endpoint.provider):
                self.assertGreaterEqual(len(endpoint.confirmed_codes()), 2)
        code_only = [
            probe
            for probe in PROBE_PLAN
            if all(isinstance(item, int) for item in probe.admissible)
        ]
        self.assertEqual(
            [probe.probe_id for probe in code_only],
            ["min_context_slot_enforced", "skipped_slot_denial"],
        )

    async def test_the_declared_minimum_budget_actually_completes_the_plan(self) -> None:
        """The floor has to be a floor that works, not one that looks tidy.

        One probe deliberately elicits -32016, which the table classifies
        retryable, so the transport retries it to its ceiling. A floor of
        one-attempt-per-probe passes validation and then runs out mid-plan.
        """

        report = await self._run(budget=MIN_PREFLIGHT_ATTEMPTS)

        self.assertTrue(report.passed, report.describe())
        for endpoint in report.endpoints:
            self.assertFalse(endpoint.budget_exhausted)
            self.assertLessEqual(endpoint.attempts, MIN_PREFLIGHT_ATTEMPTS)
        self.assertEqual(MIN_PREFLIGHT_ATTEMPTS, minimum_budget())

    async def test_every_probe_response_is_retained_and_the_store_verifies(self) -> None:
        report = await self._run()

        self.assertTrue(verify_manifest(report.evidence_root).ok)
        for endpoint in report.endpoints:
            for observation in endpoint.observations:
                with self.subTest(probe=observation.probe_id):
                    self.assertTrue(observation.evidence)
                    for ref in observation.evidence:
                        self.assertTrue((report.evidence_root / ref.relative_path).is_file())

    async def test_each_endpoint_gets_its_own_sealed_shard(self) -> None:
        """A preflight cut short after one endpoint still has that endpoint."""

        report = await self._run()

        shards = sorted((report.evidence_root / SHARDS_DIR).iterdir())
        self.assertEqual(
            [path.name for path in shards],
            ["preflight-control-a", "preflight-control-b"],
        )
        for path in shards:
            self.assertTrue(verify_shard(path).ok)

    async def test_the_preflight_still_concludes_under_transient_faults(self) -> None:
        """A tidy fixture would only prove it works on a perfect endpoint."""

        from tests.epoch_support import realistic_noise

        report = await self._run(
            handler_wrappers={
                "control-a": realistic_noise(seed=11, failure_rate=0.15),
                "control-b": realistic_noise(seed=29, failure_rate=0.15),
            }
        )

        self.assertTrue(report.passed, report.describe())
        # Retries really happened -- otherwise this test proves nothing.
        self.assertTrue(
            any(endpoint.attempts > minimum_budget() for endpoint in report.endpoints),
            [endpoint.attempts for endpoint in report.endpoints],
        )


class OutOfTableTests(PreflightTestCase):
    """An endpoint that uses these codes differently is one to refuse."""

    async def test_a_real_code_in_the_wrong_place_fails_the_table_gate(self) -> None:
        report = await self._run(
            behaviours={
                "control-a": EndpointBehaviour(skipped_slot_code=-32011),
            }
        )

        self.assertFalse(report.passed)
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.FAIL)
        detail = report.assessment.gate(
            "preflight_observations_within_table"
        ).metrics["outside_table"]
        self.assertIn("control-a:skipped_slot_denial=-32011", detail)
        self.assertIn("-32007", detail)  # the admissible set is named too
        # The other endpoint is untouched: the report is specific.
        self.assertEqual(report.endpoints[1].outside_table, ())

    async def test_a_code_the_table_has_never_heard_of_fails(self) -> None:
        report = await self._run(
            behaviours={"control-b": EndpointBehaviour(skipped_slot_code=-32099)}
        )

        self.assertFalse(report.passed)
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.FAIL)
        observation = next(
            item
            for item in report.endpoints[1].observations
            if item.probe_id == "skipped_slot_denial"
        )
        self.assertEqual(observation.outcome, -32099)
        self.assertFalse(observation.within_table)
        self.assertIn("unrecognised RPC error code", observation.detail)

    async def test_an_endpoint_that_ignores_min_context_slot_fails(self) -> None:
        """The sharp one: this is what the token pass's exactness rests on.

        An endpoint that accepts minContextSlot and answers anyway would serve
        today's account state while the audit believed it was reading epoch 100.
        A returned result here is a hard failure, never a lenient pass.
        """

        report = await self._run(
            behaviours={"control-a": EndpointBehaviour(min_context_code=None)}
        )

        self.assertFalse(report.passed)
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.FAIL)
        observation = next(
            item
            for item in report.endpoints[0].observations
            if item.probe_id == "min_context_slot_enforced"
        )
        self.assertEqual(observation.outcome, RESULT)
        self.assertFalse(observation.within_table)
        self.assertNotIn(-32016, report.endpoints[0].confirmed_codes())

    async def test_an_endpoint_that_serves_a_slot_it_omitted_fails(self) -> None:
        """Contradicting its own enumeration is the audit's whole subject."""

        report = await self._run(
            behaviours={"control-a": EndpointBehaviour(skipped_slot_code=None)}
        )

        self.assertFalse(report.passed)
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.FAIL)
        observation = next(
            item
            for item in report.endpoints[0].observations
            if item.probe_id == "skipped_slot_denial"
        )
        self.assertEqual(observation.outcome, RESULT)

    async def test_a_malformed_slot_answer_is_not_a_result(self) -> None:
        report = await self._run(
            behaviours={"control-a": EndpointBehaviour(finalized_slot="soon")}
        )

        self.assertFalse(report.passed)
        observation = next(
            item
            for item in report.endpoints[0].observations
            if item.probe_id == "finalized_slot"
        )
        self.assertEqual(observation.outcome, "malformed_result")
        self.assertFalse(observation.within_table)
        # And the probes built from it are named as unbuildable, not skipped.
        self.assert_gate(report, "preflight_probe_plan_completed", GateStatus.FAIL)


class NotPerformedIsNotPassedTests(PreflightTestCase):
    """The failure mode a lenient preflight has: silence read as assent."""

    async def test_a_window_with_no_skipped_position_is_not_performed(self) -> None:
        report = await self._run(
            behaviours={"control-a": EndpointBehaviour(has_skips=False)}
        )

        self.assertFalse(report.passed)
        self.assert_gate(report, "preflight_probe_plan_completed", GateStatus.FAIL)
        # Crucially, the *answers* gate still passes: nothing was outside the
        # table, because nothing was asked. Conflating the two would let a
        # missing probe borrow the credibility of a clean one.
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.PASS)
        observation = next(
            item
            for item in report.endpoints[0].observations
            if item.probe_id == "skipped_slot_denial"
        )
        self.assertFalse(observation.performed)
        self.assertEqual(observation.not_performed_reason, "precondition_missing")
        self.assertIn("widen the probe window", observation.detail)
        self.assertIsNone(observation.confirmed_code)

    async def test_an_unreachable_endpoint_fails_reachability_and_the_plan(self) -> None:
        report = await self._run(
            behaviours={
                "control-b": EndpointBehaviour(
                    dead_methods=frozenset(
                        {"getVersion", "getSlot", "getBlocks", "getBlock", "getAccountInfo"}
                    )
                )
            }
        )

        self.assertFalse(report.passed)
        self.assert_gate(report, "preflight_endpoint_reachable", GateStatus.FAIL)
        self.assert_gate(report, "preflight_probe_plan_completed", GateStatus.FAIL)
        self.assertFalse(report.endpoints[1].reachable)
        self.assertEqual(report.endpoints[1].confirmed_codes(), ())
        # And it says so, rather than producing an empty-but-confident sentence.
        statement = report.endpoints[1].scoped_confirmation()
        self.assertIn("confirmed no error codes", statement)
        self.assertIn("remains unverified against any live endpoint", statement)
        self.assertIn(report.endpoints[1].endpoint_fingerprint, statement)
        # Reachable endpoints are still reported as reachable.
        self.assertTrue(report.endpoints[0].reachable)

    async def test_a_budget_exhausted_mid_plan_fails_and_names_the_unasked(self) -> None:
        from tests.epoch_support import realistic_noise

        report = await self._run(
            budget=MIN_PREFLIGHT_ATTEMPTS,
            handler_wrappers={"control-a": realistic_noise(seed=3, failure_rate=0.6)},
        )

        self.assertFalse(report.passed)
        self.assert_gate(report, "preflight_call_budget_respected", GateStatus.FAIL)
        self.assert_gate(report, "preflight_probe_plan_completed", GateStatus.FAIL)
        self.assertTrue(report.endpoints[0].budget_exhausted)
        unasked = [item.probe_id for item in report.endpoints[0].not_performed]
        self.assertTrue(unasked)
        detail = report.assessment.gate("preflight_probe_plan_completed").metrics[
            "not_performed"
        ]
        for probe_id in unasked:
            self.assertIn(probe_id, detail)
        self.assertIn("budget_exhausted", detail)


class BudgetDisciplineTests(unittest.TestCase):
    def test_a_budget_that_cannot_complete_the_plan_is_refused(self) -> None:
        with self.assertRaisesRegex(PreflightError, "cut short"):
            validate_budget(MIN_PREFLIGHT_ATTEMPTS - 1)

    def test_a_budget_above_the_hard_ceiling_is_refused(self) -> None:
        with self.assertRaisesRegex(PreflightError, "hard ceiling"):
            validate_budget(MAX_PREFLIGHT_ATTEMPTS + 1)

    def test_the_default_sits_between_the_floor_and_the_ceiling(self) -> None:
        self.assertLessEqual(MIN_PREFLIGHT_ATTEMPTS, DEFAULT_PREFLIGHT_ATTEMPTS)
        self.assertLessEqual(DEFAULT_PREFLIGHT_ATTEMPTS, MAX_PREFLIGHT_ATTEMPTS)
        self.assertEqual(validate_budget(DEFAULT_PREFLIGHT_ATTEMPTS), DEFAULT_PREFLIGHT_ATTEMPTS)

    def test_an_unusable_window_is_refused(self) -> None:
        for bad in (0, 7, 5_001):
            with self.subTest(window=bad), self.assertRaises(PreflightError):
                validate_window(bad)


class RefusedBeforeAnyRequestTests(PreflightTestCase):
    """A refusal has to happen before the first packet, not after it."""

    async def test_a_bad_budget_sends_nothing(self) -> None:
        endpoints: dict = {}

        with self.assertRaises(PreflightError):
            await self._run(budget=1, endpoint_sink=endpoints)

        self.assertTrue(endpoints)
        for endpoint in endpoints.values():
            self.assertEqual(endpoint.calls, [])

    async def test_a_bad_window_sends_nothing(self) -> None:
        endpoints: dict = {}

        with self.assertRaises(PreflightError):
            await self._run(window=2, endpoint_sink=endpoints)

        for endpoint in endpoints.values():
            self.assertEqual(endpoint.calls, [])


class PrunedEpochTests(PreflightTestCase):
    async def test_a_pruned_epoch_fails_its_own_gate_only(self) -> None:
        report = await self._run(
            behaviours={
                "control-a": EndpointBehaviour(
                    epoch_reach="pruned", first_available_block=390_000_000
                )
            }
        )

        self.assertFalse(report.passed)
        self.assert_gate(report, "preflight_reaches_configured_epoch", GateStatus.FAIL)
        # -32001 is an answer the table declares possible here, so the table
        # gate is untouched. Two different questions, two different gates.
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.PASS)
        self.assert_gate(report, "preflight_probe_plan_completed", GateStatus.PASS)
        self.assertTrue(report.endpoints[0].prunes_configured_epoch)
        self.assertEqual(report.endpoints[0].first_available_block, 390_000_000)
        self.assertIn(
            "390000000",
            report.assessment.gate("preflight_reaches_configured_epoch").metrics[
                "endpoint_reported_first_available_block"
            ],
        )

    async def test_a_skipped_first_slot_is_not_a_pruned_epoch(self) -> None:
        report = await self._run(
            behaviours={"control-a": EndpointBehaviour(epoch_reach="skipped")}
        )

        self.assertTrue(report.passed, report.describe())
        self.assertFalse(report.endpoints[0].prunes_configured_epoch)


class ServedBlockShapeTests(PreflightTestCase):
    """A successful response is not the same thing as a served block.

    ``configured_epoch_reach`` is the only probe admitting ``RESULT`` whose
    passing answer is a *claim*: that this endpoint still holds the epoch the
    audit is about to spend twenty hours collecting. Taking any 200 as that
    claim is how a preflight hands back a false ready.
    """

    async def _epoch_answered_with(self, name: str, value: Any):
        return await self._run(
            name, behaviours={"control-a": EndpointBehaviour(epoch_reach=ServesRaw(value))}
        )

    def _epoch_observation(self, report, index: int = 0):
        return next(
            item
            for item in report.endpoints[index].observations
            if item.probe_id == "configured_epoch_reach"
        )

    async def test_a_bare_integer_is_not_a_served_epoch(self) -> None:
        """The reviewer's attack: the endpoint answers this probe with 42."""

        report = await self._epoch_answered_with("scalar", 42)

        self.assertFalse(report.passed, report.describe())
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.FAIL)
        observation = self._epoch_observation(report)
        self.assertEqual(observation.outcome, "malformed_result")
        self.assertFalse(observation.within_table)
        # Named, with the admissible set beside it, in the gate's own metrics.
        outside = report.assessment.gate(
            "preflight_observations_within_table"
        ).metrics["outside_table"]
        self.assertIn("control-a:configured_epoch_reach=malformed_result", outside)
        self.assertIn("result", outside)  # the admissible set is spelled out
        # It confirms nothing, and it is not a pruned endpoint either: the
        # retention gate must not absorb a shape failure.
        self.assertIsNone(observation.confirmed_code)
        self.assertFalse(report.endpoints[0].prunes_configured_epoch)
        self.assert_gate(report, "preflight_reaches_configured_epoch", GateStatus.PASS)
        # The other endpoint answered honestly and is untouched.
        self.assertEqual(report.endpoints[1].outside_table, ())

    async def test_an_object_with_no_block_in_it_is_not_a_served_epoch(self) -> None:
        """The obvious second move once a scalar stops working."""

        report = await self._epoch_answered_with("shapeless", {"status": "ok"})

        self.assertFalse(report.passed, report.describe())
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.FAIL)
        self.assertEqual(self._epoch_observation(report).outcome, "malformed_result")

    async def test_an_honest_block_through_the_same_path_still_passes(self) -> None:
        """The control. Without it the two tests above prove only that
        ``ServesRaw`` breaks things, rather than that the shape check does."""

        report = await self._epoch_answered_with(
            "honest",
            {
                "blockhash": "simulated-blockhash-1",
                "previousBlockhash": "simulated-blockhash-0",
                "parentSlot": 0,
                "blockHeight": 1,
            },
        )

        self.assertTrue(report.passed, report.describe())
        observation = self._epoch_observation(report)
        self.assertEqual(observation.outcome, RESULT)
        self.assertTrue(observation.within_table)
        for gate_id in PREFLIGHT_MANDATORY_GATES:
            self.assert_gate(report, gate_id, GateStatus.PASS)

    async def test_a_null_block_is_refused_here_though_the_audit_accepts_one(
        self,
    ) -> None:
        """A deliberate asymmetry, pinned so it stays deliberate.

        ``audit.py``'s ``confirms_absence`` reads a null ``getBlock`` result as the
        provider saying "no block here" -- a real shape, with a real meaning, that
        the collection pass handles. This probe refuses it, so an endpoint that
        answers null instead of -32007 fails the preflight even though the audit
        proper could have worked with it.

        That follows the module's declared stance rather than contradicting it:
        an endpoint using these codes differently is one this instrument cannot
        reason about, and the retention question in particular ("do you still
        hold this epoch") must not be satisfiable by an absence. It errs toward
        refusing a workable endpoint, never toward clearing an unworkable one.

        It is recorded here rather than argued in a comment because it is the
        most plausible real-world trigger of the new refusal, and because the
        alternative -- admitting null as a fourth kind of denial -- is a change
        to the declared probe plan, which is not something to drift into.
        """

        report = await self._epoch_answered_with("null", None)

        self.assertFalse(report.passed, report.describe())
        observation = self._epoch_observation(report)
        self.assertEqual(observation.outcome, "malformed_result")
        self.assertIn("NoneType", observation.detail)

    async def test_the_refusal_quotes_no_provider_bytes(self) -> None:
        """A new refusal path is a new place for prose to escape."""

        leak = "api-key=epoch-shape-leak"
        report = await self._epoch_answered_with("prose", {"note": leak})

        detail = self._epoch_observation(report).detail
        self.assertNotIn(leak, detail)
        self.assertIn("dict", detail)  # the type name, and nothing else
        self.assertNotIn(leak, json.dumps(report.to_payload()["assessment"]))


class ExactPinnedSlotTests(PreflightTestCase):
    """The probe that says, in one call, whether the token pass can ever conclude.

    The audit's `exact_pinned_slot_support` gate is mandatory and tests the
    served context slot for *equality* with the pinned slot. `minContextSlot` is
    a floor rather than a pin, and standard JSON-RPC has no as-of-historical-slot
    query, so an ordinary endpoint answers from whatever bank it is on. Measured
    against two real mainnet endpoints on 2026-08-23: asked for epoch 100's
    pinned slot 43631999, both returned their current slot, around 441056921.

    A preflight that went green in front of that would be handing back a false
    ready twenty-two hours before the audit refused to conclude -- the same shape
    as the scalar-42 defect this module already shipped once.
    """

    def _observation(self, report, index: int = 0):
        return next(
            item
            for item in report.endpoints[index].observations
            if item.probe_id == "exact_pinned_slot_context"
        )

    async def test_an_ordinary_endpoint_fails_the_pinned_slot_gate(self) -> None:
        """The real-world case, and the reason this probe exists."""

        report = await self._run(
            "ordinary",
            behaviours={"control-a": EndpointBehaviour(serves_pinned_context=False)},
        )

        self.assertFalse(report.passed, report.describe())
        self.assert_gate(report, "preflight_serves_exact_pinned_slot", GateStatus.FAIL)
        endpoint = report.endpoints[0]
        self.assertFalse(endpoint.serves_pinned_slot)
        self.assertEqual(endpoint.pinned_context_slot, SIMULATED_FINALIZED_SLOT)
        self.assertNotEqual(endpoint.pinned_context_slot, endpoint.pinned_slot)
        # Named, with both numbers, in the gate's own metrics.
        metrics = report.assessment.gate("preflight_serves_exact_pinned_slot").metrics
        self.assertIn("control-a", metrics["off_pin"])
        self.assertIn(str(endpoint.pinned_slot), metrics["off_pin"])
        # Answering at the wrong slot is not answering with a code the table has
        # never heard of. Two questions, two gates.
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.PASS)
        self.assert_gate(report, "preflight_probe_plan_completed", GateStatus.PASS)
        self.assertTrue(report.endpoints[1].serves_pinned_slot)

    async def test_an_archival_endpoint_passes(self) -> None:
        """The control. Without it the test above shows only that a knob works."""

        report = await self._run("archival")

        self.assertTrue(report.passed, report.describe())
        for endpoint in report.endpoints:
            with self.subTest(provider=endpoint.provider):
                self.assertTrue(endpoint.serves_pinned_slot)
                self.assertEqual(endpoint.pinned_context_slot, endpoint.pinned_slot)
        self.assertEqual(self._observation(report).outcome, RESULT)

    async def test_a_scalar_where_a_context_should_be_is_refused(self) -> None:
        """U3's lesson, applied before this probe could repeat it."""

        report = await self._run(
            "scalar",
            behaviours={"control-a": EndpointBehaviour(pinned_answer=ServesRaw(42))},
        )

        self.assertFalse(report.passed, report.describe())
        observation = self._observation(report)
        self.assertEqual(observation.outcome, "malformed_result")
        self.assertFalse(observation.within_table)
        self.assert_gate(report, "preflight_observations_within_table", GateStatus.FAIL)
        self.assertIn(
            "control-a:exact_pinned_slot_context=malformed_result",
            report.assessment.gate("preflight_observations_within_table").metrics[
                "outside_table"
            ],
        )
        self.assertIsNone(report.endpoints[0].pinned_context_slot)

    async def test_a_context_without_a_slot_is_refused(self) -> None:
        """The obvious second move once a bare scalar stops working."""

        report = await self._run(
            "noslot",
            behaviours={
                "control-a": EndpointBehaviour(
                    pinned_answer=ServesRaw({"context": {}, "value": None})
                )
            },
        )

        self.assertEqual(self._observation(report).outcome, "malformed_result")
        self.assertFalse(report.passed)

    async def test_a_boolean_is_not_a_slot(self) -> None:
        """`True` is an `int` in Python and would otherwise read as slot 1."""

        report = await self._run(
            "boolslot",
            behaviours={
                "control-a": EndpointBehaviour(
                    pinned_answer=ServesRaw({"context": {"slot": True}, "value": None})
                )
            },
        )

        self.assertEqual(self._observation(report).outcome, "malformed_result")
        self.assertIsNone(report.endpoints[0].pinned_context_slot)

    async def test_the_refusal_quotes_no_provider_bytes(self) -> None:
        leak = "api-key=pinned-slot-leak"
        report = await self._run(
            "prose",
            behaviours={
                "control-a": EndpointBehaviour(
                    pinned_answer=ServesRaw({"context": {"note": leak}})
                )
            },
        )

        detail = self._observation(report).detail
        self.assertNotIn(leak, detail)
        self.assertIn("dict", detail)
        self.assertNotIn(leak, json.dumps(report.to_payload()["assessment"]))

    async def test_the_report_says_both_numbers_so_a_reader_can_check(self) -> None:
        report = await self._run(
            "payload",
            behaviours={"control-a": EndpointBehaviour(serves_pinned_context=False)},
        )
        endpoint = report.to_payload()["endpoints"][0]

        self.assertEqual(endpoint["pinned_slot"], report.endpoints[0].pinned_slot)
        self.assertEqual(endpoint["endpoint_served_context_slot"], SIMULATED_FINALIZED_SLOT)
        self.assertFalse(endpoint["serves_pinned_slot"])

    def test_admitting_a_retryable_code_does_not_inflate_the_budget_floor(self) -> None:
        """A regression guard on a defect this probe introduced and then fixed.

        The floor is derived from the plan. Its first form counted every probe
        whose admissible set contained a retryable code, and this probe admits
        -32016 without ever eliciting it, so the floor jumped from 10 to 13 and
        demanded headroom no honest run spends. Only probes built to *elicit* a
        retryable answer are counted now.
        """

        from slot_audit.preflight import PROBE_PLAN

        eliciting = [probe.probe_id for probe in PROBE_PLAN if probe.elicits_retryable]
        self.assertEqual(eliciting, ["min_context_slot_enforced"])
        self.assertEqual(minimum_budget(max_retries=3), len(PROBE_PLAN) + 3)


class FirstAvailableBlockTests(PreflightTestCase):
    """The -32001 message as a node writes it, not as a parser would prefer it."""

    #: Transcribed from agave ``rpc/src/rpc_custom_error.rs``,
    #: ``RpcCustomError::BlockCleanedUp``. Spelled out here rather than imported
    #: from the fixture on purpose: a test that asks the fixture what the wire
    #: says can only ever establish that the fixture and the parser agree with
    #: each other, which is the thing that already went wrong once.
    MAINNET_MESSAGE = (
        "Block 250000000 cleaned up, does not exist on node. "
        "First available block: 283712345"
    )

    def test_the_message_a_real_node_sends_is_parsed(self) -> None:
        self.assertEqual(_first_available_block(self.MAINNET_MESSAGE), 283712345)

    def test_the_fixture_speaks_the_wire_s_words_and_not_the_parser_s(self) -> None:
        """A guard on the cause, not just the symptom.

        The regex stayed case-sensitive for as long as it did because the fixture
        wrote the phrase in lower case, so nothing in the suite could see the
        gap. Re-wording the fixture to suit some future parser would reopen
        exactly that hole, and this fails the moment someone does.
        """

        message = block_cleaned_up_message(250_000_000, 283_712_345)

        self.assertEqual(message, self.MAINNET_MESSAGE)
        self.assertIn("First available block: 283712345", message)
        self.assertNotIn("first available block", message)


class ScopedProvenanceTests(PreflightTestCase):
    """A confirmation is about an endpoint. There is no wider claim available."""

    async def test_a_confirmation_names_its_endpoint_and_refuses_to_generalise(
        self,
    ) -> None:
        report = await self._run()

        for endpoint in report.endpoints:
            statement = endpoint.scoped_confirmation()
            with self.subTest(provider=endpoint.provider):
                self.assertIn(endpoint.endpoint_fingerprint, statement)
                self.assertIn(endpoint.host_fingerprint, statement)
                self.assertIn("1.18.22", statement)
                self.assertIn("not a statement about", statement)
                self.assertIn("about Solana", statement)
                self.assertIn("remains marked unverified", statement)

    async def test_a_code_confirmed_on_one_endpoint_is_not_confirmed_on_the_other(
        self,
    ) -> None:
        report = await self._run(
            behaviours={"control-b": EndpointBehaviour(skipped_slot_code=-32009)}
        )

        self.assertTrue(report.passed, report.describe())
        first, second = report.endpoints
        self.assertEqual(first.confirmed_codes(), (-32016, -32007))
        self.assertEqual(second.confirmed_codes(), (-32016, -32009))
        self.assertNotIn("-32009", first.scoped_confirmation())
        self.assertNotIn("-32007", second.scoped_confirmation())

    async def test_no_confirmation_exists_without_an_endpoint_to_attach_it_to(
        self,
    ) -> None:
        """Structural, not stylistic: the payload has no unattached claim."""

        report = await self._run()
        payload = report.to_payload()

        self.assertNotIn("confirmed_codes", payload)
        self.assertNotIn("scoped_confirmation", payload)
        for endpoint in payload["endpoints"]:
            self.assertTrue(endpoint["endpoint_fingerprint"])
            self.assertIn("confirmed_codes", endpoint)
            self.assertIn(endpoint["endpoint_fingerprint"], endpoint["scoped_confirmation"])

    async def test_a_passing_preflight_leaves_the_codes_table_unverified(self) -> None:
        report = await self._run()

        self.assertTrue(report.passed)
        self.assertFalse(TABLE_PROVENANCE.verified_against_live_endpoint)
        payload = report.to_payload()
        self.assertFalse(
            payload["codes_table_provenance"]["verified_against_live_endpoint"]
        )
        self.assertEqual(
            report.assessment.gate("preflight_observations_within_table").metrics[
                "codes_table_verified"
            ],
            "False",
        )

    async def test_the_probe_plan_declares_which_probes_discriminate(self) -> None:
        """A broad admissible set must not borrow a sharp probe's credibility."""

        report = await self._run()
        plan = {item["probe_id"]: item for item in report.to_payload()["probe_plan"]}

        self.assertFalse(plan["configured_epoch_reach"]["discriminating"])
        self.assertTrue(plan["min_context_slot_enforced"]["discriminating"])
        self.assertTrue(plan["skipped_slot_denial"]["discriminating"])


class ProviderProseTests(PreflightTestCase):
    """A new output channel is a new place for a credential to escape."""

    LEAK = "api-key=preflight-leak-token"

    async def _prose_run(self, name: str):
        directory = self.tmp_path / name
        report = await run_preflight_fixture(
            directory=directory,
            behaviours={
                "control-a": EndpointBehaviour(
                    epoch_reach="pruned",
                    error_prose=f"(seen at https://provider.invalid/?{self.LEAK})",
                ),
                "control-b": EndpointBehaviour(
                    error_prose=f"(seen at https://provider.invalid/?{self.LEAK})"
                ),
            },
        )
        write_preflight_report(report, results_dir=directory)
        return report, directory

    async def test_provider_prose_never_reaches_the_preflight_report(self) -> None:
        """Everything this module composes is free of provider prose.

        The two exemptions are the evidence store's own ``raw/`` and ``meta/``
        records, and they are exempt for different reasons -- see the two tests
        below, which pin both rather than letting this scan quietly cover for
        them.
        """

        report, directory = await self._prose_run("prose")

        scanned = 0
        for path in sorted(directory.rglob("*")):
            posix = path.as_posix()
            if not path.is_file() or "/raw/" in posix or "/meta/" in posix:
                continue
            scanned += 1
            body = path.read_bytes().decode("utf-8", errors="replace")
            self.assertNotIn(self.LEAK, body, path)
            self.assertNotIn("https://provider.invalid", body, path)
        # preflight.json twice, the scope echo, the plan, the table provenance,
        # provenance.json, the root manifest and two shard manifests.
        self.assertGreaterEqual(scanned, 8)
        self.assertIn("BLOCK_CLEANED_UP", report.describe())

    async def test_the_retained_response_bytes_do_hold_what_the_endpoint_said(
        self,
    ) -> None:
        """Byte fidelity is the point of ``raw/``; sanitising it would be wrong.

        A reviewer who wants the endpoint's actual words reads them here. If this
        stopped being true, the report's refusal to copy prose would have turned
        from a boundary into data loss.
        """

        _report, directory = await self._prose_run("prose-raw")

        hits = [
            path
            for path in sorted(directory.rglob("*"))
            if path.is_file()
            and "/raw/" in path.as_posix()
            and self.LEAK in path.read_text(encoding="utf-8", errors="replace")
        ]

        self.assertTrue(hits, "the prose never reached the endpoint at all")

    async def test_the_meta_record_copies_provider_prose_and_that_is_a_finding(
        self,
    ) -> None:
        """A pre-existing property of the evidence layer, pinned here, not fixed.

        ``AuditRpcClient`` passes the provider's own error *message* into
        ``EvidenceStore.record_call(error=...)``, which writes it verbatim into
        the sanitized request record. The module docstring calls that record one
        that "never contains a credential", and for every fixture this repository
        had until now that was true, because no fixture put prose in an error
        message.

        It is a disclosure path: the operator's API key travels in the request
        URL, so an endpoint that quotes the URL it was called on -- which real
        services do in diagnostics -- writes that key into an evidence directory
        people hand to reviewers. The raw bytes would carry it regardless and
        must; the meta copy is a *derived* duplicate that need not.

        This is reported rather than repaired here. Changing what the evidence
        store records changes evidence digests, and doing that as a side effect
        of a preflight work item is exactly the kind of quiet scope creep this
        project's review history exists to prevent. The test pins the current
        behaviour so the decision is deliberate: if someone sanitises that field,
        this test fails and forces the question to be answered rather than
        drifted through.
        """

        _report, directory = await self._prose_run("prose-meta")

        leaking = [
            path
            for path in sorted(directory.rglob("*"))
            if path.is_file()
            and "/meta/" in path.as_posix()
            and self.LEAK in path.read_text(encoding="utf-8", errors="replace")
        ]

        self.assertTrue(leaking)
        payload = json.loads(leaking[0].read_text(encoding="utf-8"))
        # Only the error field. The rest of the record is constructed by us.
        self.assertIn(self.LEAK, str(payload["error"]))
        self.assertNotIn(self.LEAK, json.dumps(payload["params"]))
        self.assertEqual(len(payload["endpoint_fingerprint"]), 64)

    async def test_a_version_string_that_is_not_a_version_is_refused(self) -> None:
        directory = self.tmp_path / "version"
        report = await run_preflight_fixture(
            directory=directory,
            behaviours={
                "control-a": EndpointBehaviour(
                    version={"solana-core": f"1.18.22 https://x.invalid/?{self.LEAK}"}
                )
            },
        )
        write_preflight_report(report, results_dir=directory)

        endpoint = report.endpoints[0]
        self.assertIsNone(endpoint.node_version)
        self.assertTrue(endpoint.node_version_refused)
        self.assertIn("did not match the accepted shape", endpoint.observations[0].detail)
        for path in sorted(directory.rglob("*")):
            if not path.is_file() or "/raw/" in path.as_posix():
                continue
            self.assertNotIn(self.LEAK, path.read_bytes().decode("utf-8", "replace"), path)

    async def test_a_refused_version_is_still_a_reachable_endpoint(self) -> None:
        """Refusing to copy a string is not the same as failing to reach a node."""

        report = await self._run(
            behaviours={"control-a": EndpointBehaviour(version={"solana-core": "!!!"})}
        )

        self.assertTrue(report.passed, report.describe())
        self.assertTrue(report.endpoints[0].reachable)
        self.assertIn(
            "an unreported version", report.endpoints[0].scoped_confirmation()
        )

    async def test_the_whole_preflight_output_tree_carries_no_credential(self) -> None:
        directory = self.tmp_path / "creds"
        urls = (
            "https://alpha.invalid/rpc?api-key=alpha-preflight-secret",
            "https://bravo.invalid/rpc?api-key=bravo-preflight-secret",
        )
        report = await run_preflight_fixture(directory=directory, urls=urls)
        write_preflight_report(report, results_dir=directory)

        scanned = 0
        for path in sorted(directory.rglob("*")):
            if not path.is_file():
                continue
            scanned += 1
            body = path.read_bytes().decode("utf-8", errors="replace")
            for url in urls:
                self.assertNotIn(url, body, path)
            self.assertNotIn("alpha-preflight-secret", body, path)
            self.assertNotIn("bravo-preflight-secret", body, path)
            self.assertNotIn("api-key", body, path)
        self.assertGreater(scanned, 20)


class GateRegistryDisciplineTests(unittest.TestCase):
    def test_a_preflight_gate_cannot_be_built_outside_its_registry(self) -> None:
        with self.assertRaisesRegex(ValueError, "PREFLIGHT_GATE_REGISTRY"):
            build_preflight_gate("invented_preflight_gate", "t", passed=True, detail="")

    def test_the_audit_registry_cannot_build_a_preflight_gate(self) -> None:
        """Two registries, and neither can reach into the other."""

        from slot_audit.assessment import build_gate

        with self.assertRaisesRegex(ValueError, "not in GATE_REGISTRY"):
            build_gate("preflight_endpoint_reachable", "t", passed=True, detail="")

    def test_every_preflight_gate_states_why_it_exists(self) -> None:
        for spec in PREFLIGHT_GATE_REGISTRY:
            with self.subTest(gate=spec.gate_id):
                self.assertTrue(spec.rationale)
                self.assertTrue(spec.title)

    def test_the_preflight_gates_are_not_the_audit_gates(self) -> None:
        from slot_audit.assessment import MANDATORY_GATES

        self.assertFalse(set(PREFLIGHT_MANDATORY_GATES) & set(MANDATORY_GATES))
        self.assertEqual(len(PREFLIGHT_MANDATORY_GATES), 7)


@dataclass(frozen=True, slots=True)
class PreflightFailScenario:
    gate_id: str
    why: str
    behaviours: dict
    budget: int = DEFAULT_PREFLIGHT_ATTEMPTS
    noisy: bool = False
    damage_evidence: bool = False


PREFLIGHT_SCENARIOS: tuple[PreflightFailScenario, ...] = (
    PreflightFailScenario(
        "preflight_endpoint_reachable",
        "an endpoint whose every method fails at the transport level",
        {
            "control-b": EndpointBehaviour(
                dead_methods=frozenset(
                    {"getVersion", "getSlot", "getBlocks", "getBlock", "getAccountInfo"}
                )
            )
        },
    ),
    PreflightFailScenario(
        "preflight_probe_plan_completed",
        "an endpoint that omits nothing, so the denial probe cannot be built",
        {"control-a": EndpointBehaviour(has_skips=False)},
    ),
    PreflightFailScenario(
        "preflight_observations_within_table",
        "an endpoint that ignores minContextSlot and answers anyway",
        {"control-a": EndpointBehaviour(min_context_code=None)},
    ),
    PreflightFailScenario(
        "preflight_call_budget_respected",
        "a floor budget against an endpoint failing most of the time",
        {},
        budget=MIN_PREFLIGHT_ATTEMPTS,
        noisy=True,
    ),
    PreflightFailScenario(
        "preflight_reaches_configured_epoch",
        "an endpoint that has pruned the audited epoch",
        {"control-a": EndpointBehaviour(epoch_reach="pruned")},
    ),
    PreflightFailScenario(
        "preflight_serves_exact_pinned_slot",
        "an ordinary mainnet endpoint, which answers a pinned historical slot "
        "from whatever bank it is on",
        {"control-a": EndpointBehaviour(serves_pinned_context=False)},
    ),
    PreflightFailScenario(
        "preflight_evidence_retained",
        "a cited response deleted after the fact",
        {},
        damage_evidence=True,
    ),
)

SCENARIOS_BY_GATE = {scenario.gate_id: scenario for scenario in PREFLIGHT_SCENARIOS}


class PreflightGateCoverageTests(PreflightTestCase):
    """Every preflight gate must have a test that watches it fail.

    The audit's gates earned this rule the hard way: the most consequential one
    shipped with no FAIL-path test and an outside reviewer had to find it. A
    second gate set with no such rule would simply be the same mistake in a new
    module.
    """

    def test_every_mandatory_preflight_gate_has_a_scenario(self) -> None:
        self.assertEqual(set(SCENARIOS_BY_GATE), set(PREFLIGHT_MANDATORY_GATES))

    async def test_each_preflight_gate_actually_fails_in_its_scenario(self) -> None:
        from tests.epoch_support import realistic_noise

        for gate_id in PREFLIGHT_MANDATORY_GATES:
            scenario = SCENARIOS_BY_GATE[gate_id]
            with self.subTest(gate=gate_id, why=scenario.why):
                from slot_audit.evidence import EvidenceStore

                wrappers = (
                    {"control-a": realistic_noise(seed=3, failure_rate=0.6)}
                    if scenario.noisy
                    else None
                )
                store = EvidenceStore(self.tmp_path / gate_id / "evidence")
                report = await run_preflight_fixture(
                    directory=self.tmp_path / gate_id,
                    behaviours=scenario.behaviours,
                    budget=scenario.budget,
                    handler_wrappers=wrappers,
                    evidence=store,
                )
                if scenario.damage_evidence:
                    # Delete a response the report cites, then ask the same gate
                    # builder the same question over the same store.
                    victim = (
                        report.evidence_root
                        / report.endpoints[0].observations[0].evidence[0].relative_path
                    )
                    victim.unlink()
                    assessment = build_preflight_assessment(
                        report.endpoints, evidence=store
                    )
                else:
                    assessment = report.assessment

                gate = assessment.gate(gate_id)
                self.assertIs(
                    gate.status,
                    GateStatus.FAIL,
                    f"{gate_id} did not fail in its declared scenario "
                    f"({scenario.why}); detail was {gate.detail!r}",
                )


class EvidenceRetentionTests(PreflightTestCase):
    """Deleting a cited response and editing one are different attacks."""

    async def _damaged(self, name: str, mutate) -> Any:
        from slot_audit.evidence import EvidenceStore

        store = EvidenceStore(self.tmp_path / name / "evidence")
        report = await run_preflight_fixture(
            directory=self.tmp_path / name, evidence=store
        )
        self.assertTrue(report.passed, report.describe())
        ref = report.endpoints[0].observations[0].evidence[0]
        mutate(report.evidence_root / ref.relative_path)
        return build_preflight_assessment(report.endpoints, evidence=store), ref

    async def test_a_deleted_cited_response_fails_the_retention_gate(self) -> None:
        assessment, ref = await self._damaged("deleted", lambda path: path.unlink())

        gate = assessment.gate("preflight_evidence_retained")
        self.assertIs(gate.status, GateStatus.FAIL)
        self.assertIn("missing", gate.metrics["evidence_failures"])
        self.assertIn(ref.relative_path, gate.metrics["evidence_failures"])

    async def test_an_edited_cited_response_fails_the_retention_gate(self) -> None:
        """The same length, different bytes: only the digest notices."""

        def edit(path: Path) -> None:
            original = path.read_bytes()
            edited = original.replace(b"1.18.22", b"9.99.99")
            assert len(edited) == len(original), "the edit must not change length"
            assert edited != original, "the edit must actually change something"
            path.write_bytes(edited)

        assessment, ref = await self._damaged("edited", edit)

        gate = assessment.gate("preflight_evidence_retained")
        self.assertIs(gate.status, GateStatus.FAIL)
        self.assertIn("modified", gate.metrics["evidence_failures"])
        self.assertIn(ref.relative_path, gate.metrics["evidence_failures"])


class ReportShapeTests(PreflightTestCase):
    async def test_the_readable_copy_matches_the_sealed_one(self) -> None:
        directory = self.tmp_path / "shape"
        report = await run_preflight_fixture(directory=directory)
        path = write_preflight_report(report, results_dir=directory)

        beside = json.loads(path.read_text(encoding="utf-8"))
        sealed = json.loads(
            (report.evidence_root / "artifacts" / "preflight.json").read_text(
                encoding="utf-8"
            )
        )

        # The sealed copy is written before the manifest closes, so it carries a
        # null manifest; everything else is identical, and this says which.
        self.assertIsNone(sealed["manifest"])
        self.assertIsNotNone(beside["manifest"])
        self.assertEqual(
            {k: v for k, v in beside.items() if k not in {"manifest", "provenance"}},
            {k: v for k, v in sealed.items() if k not in {"manifest", "provenance"}},
        )

    async def test_the_scope_echo_declares_the_budget_and_the_ceiling(self) -> None:
        report = await self._run()

        self.assertEqual(
            report.scope["declared_attempt_budget_per_endpoint"],
            DEFAULT_PREFLIGHT_ATTEMPTS,
        )
        self.assertEqual(report.scope["hard_attempt_ceiling"], MAX_PREFLIGHT_ATTEMPTS)
        self.assertEqual(report.scope["minimum_attempt_budget"], MIN_PREFLIGHT_ATTEMPTS)
        self.assertEqual(report.scope["declared_probe_count"], len(PROBE_PLAN))
        # Endpoints appear as fingerprints and as the *name* of the environment
        # variable they came from -- never as a URL.
        echoed = json.dumps(report.scope)
        self.assertNotIn("https://", echoed)
        self.assertNotIn("api-key", echoed)
        for provider in report.scope["providers"]:
            self.assertEqual(
                set(provider),
                {"name", "url_env", "rps", "endpoint_fingerprint", "host_fingerprint"},
            )
            self.assertEqual(len(provider["endpoint_fingerprint"]), 64)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
