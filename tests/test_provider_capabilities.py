"""One chunk size per provider, because the two endpoints are not alike.

Measured on 2026-08-24: one audited endpoint served a 5,000-slot ``getBlocks``
span in a single call, and the other refused any span with ``end - start > 5``.
A single global chunk size can only be the smaller of those, which imposes the
narrow endpoint's 72,000 calls on the wide one -- roughly two hours of wall clock
spent for nothing, against 87 calls that would have taken seconds.

So the number is a property of the provider. These tests assert that it stays
one: that each endpoint is actually asked in its own sized batches, that the
figure reaches the scope echo, the evidence and the assessment, and that a run
which cannot state how it chunked cannot claim to have been re-performed.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.config import EpochProviderConfig
from slot_audit.negative_controls import (
    CONTROL_GETBLOCKS_POSITIONS,
    build_control_config,
    build_simulated_epoch,
)
from tests.epoch_support import run_audit


def spans(run, provider: str) -> list[tuple[int, int]]:
    collection = next(item for item in run.collections if item.provider == provider)
    return [(item.start_slot, item.end_slot) for item in collection.ranges]


class EachProviderIsAskedItsOwnWayTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch()

    async def test_the_narrow_provider_is_chunked_and_the_wide_one_is_not(self) -> None:
        run = await run_audit(directory=self.tmp_path / "run", epoch=self.epoch)

        spec = self.epoch.spec
        positions = spec.scheduled_slot_positions
        wide = spans(run, "control-a")
        narrow = spans(run, "control-b")

        self.assertEqual(
            wide,
            [(spec.first_slot, spec.last_slot)],
            "the wide provider should have been asked once",
        )
        # Ceiling division, not floor. The fixture's numbers happen to divide
        # exactly, and a floor here would agree with them while being wrong for
        # every set of numbers that does not -- including the real ones, where
        # 432,000 positions at 6 per call is 72,000 exactly only by luck of the
        # arithmetic. The capability bounds the *count* of inclusive positions
        # in a batch, which is why provider-b's six is spelled end - start <= 5.
        self.assertEqual(len(narrow), -(-positions // CONTROL_GETBLOCKS_POSITIONS))
        for start, end in narrow:
            self.assertLessEqual(
                end - start + 1,
                CONTROL_GETBLOCKS_POSITIONS,
                "a batch holding more positions than the provider declared",
            )
        # The assertion an off-by-one cannot slip past: chunking narrows the
        # calls, never the scope, so the batches must tile the epoch exactly --
        # no position asked for twice and none left out.
        covered = [slot for start, end in narrow for slot in range(start, end + 1)]
        self.assertEqual(
            covered, list(range(spec.first_slot, spec.last_slot + 1))
        )

    async def test_the_run_wide_ceiling_still_wins_when_it_is_smaller(self) -> None:
        """``--chunk-size`` bounds the request; the capability bounds the endpoint.

        The run takes the smaller of the two, so an operator can always ask for
        less and can never ask an endpoint for more than it declared.
        """

        run = await run_audit(
            directory=self.tmp_path / "capped", epoch=self.epoch, chunk_size=2
        )

        for provider in ("control-a", "control-b"):
            with self.subTest(provider=provider):
                for start, end in spans(run, provider):
                    self.assertLessEqual(end - start + 1, 2)

    async def test_a_capability_wider_than_the_epoch_is_still_one_call(self) -> None:
        config = build_control_config(self.epoch)
        widened = config.model_copy(
            update={
                "providers": [
                    EpochProviderConfig(
                        name=provider.name,
                        url_env=provider.url_env,
                        rps=provider.rps,
                        max_getblocks_positions=500_000,
                    )
                    for provider in config.providers
                ]
            }
        )

        run = await run_audit(
            directory=self.tmp_path / "wide", epoch=self.epoch, config=widened
        )

        for provider in ("control-a", "control-b"):
            with self.subTest(provider=provider):
                self.assertEqual(len(spans(run, provider)), 1)


class TheChunkingIsPartOfTheRecordTests(unittest.IsolatedAsyncioTestCase):
    """A resumed or replayed run has to chunk the way the original did.

    Every one of these surfaces is compared by something: the scope echo is
    re-performed byte for byte when a store is reopened, the gate metric is
    diffed by replay, and the request record is what an operator reads to see
    where the call count came from.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_the_scope_echo_states_what_each_provider_was_asked_for(self) -> None:
        epoch = build_simulated_epoch()
        run = await run_audit(directory=self.tmp_path / "run", epoch=epoch)

        collection = run.scope["collection"]

        self.assertEqual(
            collection["getblocks_positions_per_call"],
            {
                "control-a": epoch.spec.scheduled_slot_positions,
                "control-b": CONTROL_GETBLOCKS_POSITIONS,
            },
        )
        # And it is on disk, which is the copy a reopened store re-performs
        # against. A scope echo that omitted this could not tell a resumed run
        # that re-chunked from one that did not.
        sealed = json.loads(
            (run.evidence_root / "artifacts" / "scope.json").read_text(encoding="utf-8")
        )
        self.assertEqual(
            sealed["collection"]["getblocks_positions_per_call"],
            collection["getblocks_positions_per_call"],
        )

    async def test_the_capability_reaches_the_scope_echo_as_a_provider_property(
        self,
    ) -> None:
        epoch = build_simulated_epoch()
        run = await run_audit(directory=self.tmp_path / "run", epoch=epoch)

        declared = {
            item["name"]: item["max_getblocks_positions"]
            for item in run.scope["providers"]
        }

        self.assertEqual(declared["control-b"], CONTROL_GETBLOCKS_POSITIONS)
        self.assertEqual(declared["control-a"], epoch.spec.scheduled_slot_positions)

    async def test_the_assessment_carries_the_effective_figure(self) -> None:
        """Replay diffs every gate metric it has not declared volatile."""

        epoch = build_simulated_epoch()
        run = await run_audit(directory=self.tmp_path / "run", epoch=epoch)

        gate = run.assessment.gate("request_budget_respected")

        self.assertEqual(
            gate.metrics["getblocks_positions_per_call"],
            f"control-a={epoch.spec.scheduled_slot_positions}, "
            f"control-b={CONTROL_GETBLOCKS_POSITIONS}",
        )

    async def test_the_request_record_says_how_each_provider_was_batched(self) -> None:
        epoch = build_simulated_epoch()
        run = await run_audit(directory=self.tmp_path / "run", epoch=epoch)

        stats = {item.provider: item for item in run.request_stats}

        self.assertEqual(
            stats["control-b"].getblocks_positions_per_call, CONTROL_GETBLOCKS_POSITIONS
        )
        self.assertEqual(
            stats["control-b"].to_payload()["getblocks_positions_per_call"],
            CONTROL_GETBLOCKS_POSITIONS,
        )


class TheCapabilityIsRequiredAndBoundedTests(unittest.TestCase):
    def test_a_provider_without_a_declared_capability_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            EpochProviderConfig(name="p", url_env="P_URL", rps=1.0)

    def test_an_out_of_range_capability_is_refused(self) -> None:
        for bad in (0, -1, 500_001):
            with self.subTest(value=bad), self.assertRaises(ValueError):
                EpochProviderConfig(
                    name="p", url_env="P_URL", rps=1.0, max_getblocks_positions=bad
                )

    def test_the_shipped_configuration_states_both_measured_capabilities(self) -> None:
        """The two figures the 2026-08-24 measurement produced, and no default.

        Written down here because the difference between them is the whole
        reason the field exists: if they were ever equal, a global chunk size
        would be adequate and this test should be deleted along with the field.
        """

        import yaml

        config = yaml.safe_load(
            (Path(__file__).resolve().parents[1] / "config.epoch-100.yaml").read_text()
        )
        declared = {
            item["name"]: item["max_getblocks_positions"]
            for item in config["providers"]
        }

        self.assertEqual(declared, {"provider-a": 5_000, "provider-b": 6})


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
