"""A coverage figure is a claim about one named provider.

The audit's assertion is what *named* providers reported. A result assembled from
two endpoints and filed under one of them is not a less precise version of that
assertion; it is a false statement about that provider. These tests hold the
distinction structurally rather than by convention, because convention is what
`E30`'s ledger says gets bypassed.

The scenario is not hypothetical and does not feel like cheating from inside a
run. Covering epoch 100 takes about 72,000 `getBlocks` calls at the narrower
endpoint's ceiling, and a rate-limited batch leaves a hole. Patching it from a
public endpoint makes coverage read complete; refusing to leaves a two-hour run
reporting a gap. The instrument has to decide that in advance, once, in a place
that cannot be talked out of it at hour two.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.audit import AuditError, ProviderCollection, RangeResponse
from slot_audit.evidence import EvidenceRef


def _ref(name: str) -> EvidenceRef:
    return EvidenceRef(relative_path=f"raw/{name}.json", sha256="0" * 64, byte_length=2)


def _range(provider: str, start: int, end: int, *, succeeded: bool = True) -> RangeResponse:
    return RangeResponse(
        provider=provider,
        start_slot=start,
        end_slot=end,
        succeeded=succeeded,
        present_count=end - start + 1,
        raw=_ref(f"{provider}-{start}"),
        request=_ref(f"{provider}-{start}-req"),
    )


def _collection(provider: str, ranges: tuple[RangeResponse, ...]) -> ProviderCollection:
    return ProviderCollection(
        provider=provider,
        endpoint_fingerprint="sha256:" + "a" * 8,
        ranges=ranges,
        present_slots=frozenset(),
        version_evidence=None,
        version_text=None,
    )


class OneProviderPerCollectionTests(unittest.TestCase):
    def test_a_collection_of_one_providers_answers_is_accepted(self) -> None:
        """Assert the corpus: the refusal below is not refusing everything."""

        collection = _collection(
            "provider-a", (_range("provider-a", 100, 105), _range("provider-a", 106, 111))
        )

        self.assertTrue(collection.covers(103))
        self.assertEqual(len(collection.ranges), 2)

    def test_a_hole_patched_from_a_public_endpoint_is_refused(self) -> None:
        """The exact shape the constraint names: filling gaps, filed as one provider."""

        with self.assertRaises(AuditError) as caught:
            _collection(
                "provider-a",
                (
                    _range("provider-a", 100, 105),
                    # The batch provider-a never answered, fetched elsewhere.
                    _range("api.mainnet-beta.solana.com", 106, 111),
                ),
            )

        message = str(caught.exception)
        self.assertIn("provider-a", message)
        self.assertIn("api.mainnet-beta.solana.com", message)
        self.assertIn("false statement about it", message)

    def test_the_refusal_names_every_foreign_answerer_not_just_the_first(self) -> None:
        """A run that patched from two sources must not read as having patched from one."""

        with self.assertRaises(AuditError) as caught:
            _collection(
                "provider-a",
                (
                    _range("provider-a", 100, 105),
                    _range("api.mainnet-beta.solana.com", 106, 111),
                    _range("provider-b", 112, 117),
                ),
            )

        message = str(caught.exception)
        self.assertIn("2 range(s)", message)
        self.assertIn("api.mainnet-beta.solana.com", message)
        self.assertIn("provider-b", message)

    def test_a_failed_batch_from_the_provider_itself_is_not_a_foreign_answer(
        self,
    ) -> None:
        """The refusal is about WHO answered, not about whether the answer worked.

        A provider's own failed batch is a coverage gap and must stay visible as
        one. Refusing it here would push a run toward discarding its own failures,
        which is the opposite of the intent.
        """

        collection = _collection(
            "provider-a",
            (_range("provider-a", 100, 105), _range("provider-a", 106, 111, succeeded=False)),
        )

        self.assertFalse(collection.covers(108))
        self.assertTrue(collection.covers(103))


class CoverageIsNeverCombinedButAgreementMayBeTests(unittest.IsolatedAsyncioTestCase):
    """The distinction `L14` turns on, pinned before the enumeration is built.

    The naive form of this assertion -- *every* coverage metric key is
    provider-prefixed -- goes red, and the reason it goes red is the point.
    `combined_inference_agreement`, `combined_inference_numerator`,
    `combined_inference_denominator`, `denominator_policy` and
    `minimum_provider_agreement` are unprefixed and correctly so.

    **Agreement may be combined across providers. Coverage may not.** Combining
    agreement is what a two-provider audit is *for*: the question "do these two
    independently say the same thing" has no per-provider answer. Combining
    coverage answers a different question -- "how much of the epoch was examined"
    -- and a union there attributes one provider's answers to another, which is
    the laundering `L14` forbids.

    This pins a property the code already has rather than adding one, so `L14`'s
    union clause stops being prose before there is an enumeration to violate it.
    """

    async def test_no_coverage_metric_is_reported_without_a_provider(self) -> None:
        from tests.epoch_support import run_audit

        with TemporaryDirectory() as directory:
            run = await run_audit(directory=Path(directory) / "run")

        providers = {agreement.provider for agreement in run.provider_agreements}
        self.assertGreaterEqual(len(providers), 2)

        offenders = []
        for gate in run.assessment.gates:
            for key in gate.metrics:
                if "coverage" not in key and "covered" not in key:
                    continue
                if not any(key.startswith(f"{name}.") for name in providers):
                    offenders.append(f"{gate.gate_id}:{key}")

        self.assertEqual(
            offenders,
            [],
            "a coverage figure with no provider in its name is a claim about "
            "nobody, and the only way to compute one is a union",
        )

    async def test_the_unprefixed_combined_keys_are_agreement_and_not_coverage(
        self,
    ) -> None:
        """Named individually, so adding a sixth is a decision rather than a drift."""

        from tests.epoch_support import run_audit

        with TemporaryDirectory() as directory:
            run = await run_audit(directory=Path(directory) / "run")

        metrics = run.assessment.gate("per_provider_agreement").metrics
        unprefixed = {
            key for key in metrics
            if not any(key.startswith(f"{a.provider}.") for a in run.provider_agreements)
        }

        self.assertEqual(
            unprefixed,
            {
                "combined_inference_agreement",
                "combined_inference_numerator",
                "combined_inference_denominator",
                "denominator_policy",
                "minimum_provider_agreement",
            },
        )

    async def test_provider_coverage_holds_one_entry_per_resolved_provider(
        self,
    ) -> None:
        """A coverage map is per-provider by construction, not by convention."""

        from tests.epoch_support import run_audit

        with TemporaryDirectory() as directory:
            run = await run_audit(directory=Path(directory) / "run")

        names = {agreement.provider for agreement in run.provider_agreements}
        self.assertEqual(set(run.tally.provider_coverage), names)
        self.assertEqual(len(run.tally.provider_coverage), len(names))


class SilenceIsNeverFilledByAnotherProviderTests(unittest.IsolatedAsyncioTestCase):
    """The combined inference's safety is a property, not a coincidence of the loop.

    `L14` names `combined_inference_denominator` as the least visible place the
    laundering could appear: it is an existing key, with an existing declared
    policy, answering the question "over how many positions did we combine". A
    coverage figure fed into it without per-provider decomposition would arrive
    wearing that authority.

    Today the loop is safe because a position is inferred `ABSENT` only when
    *every* provider covered it -- one provider's silence cannot be answered by
    another's presence. That is currently a consequence of how the condition is
    written. Asserting it means a later refactor that weakens `all` to `any`
    cannot pass, which is exactly the edit an enumeration under time pressure
    invites.
    """

    async def test_one_providers_gap_makes_the_position_indeterminate_not_absent(
        self,
    ) -> None:
        from slot_audit.audit import ExistenceInference, ProviderSlotState
        from slot_audit.negative_controls import build_simulated_epoch
        from slot_audit.transport import TransportError
        from tests.epoch_support import build_control_config, run_audit

        epoch = build_simulated_epoch()
        produced = set(epoch.produced_slots)
        # A position the epoch says was never produced. Asked, both providers
        # would answer ABSENT and the combined inference would be ABSENT too.
        target = next(
            slot
            for slot in range(epoch.spec.first_slot, epoch.spec.last_slot + 1)
            if slot not in produced
        )

        def refuse_the_batch_covering_the_target(handler):
            def wrapped(url, method, params):
                if method == "getBlocks" and params[0] <= target <= params[1]:
                    raise TransportError("simulated rate limit, every attempt")
                return handler(url, method, params)

            return wrapped

        with TemporaryDirectory() as directory:
            run = await run_audit(
                directory=Path(directory) / "run",
                epoch=epoch,
                config=build_control_config(epoch),
                handler_wrappers={"control-b": refuse_the_batch_covering_the_target},
            )

        states = {
            collection.provider: collection.state_at(target)
            for collection in run.collections
        }
        # One asked and was answered; one never got an answer at all.
        self.assertIs(states["control-a"], ProviderSlotState.ABSENT)
        self.assertIs(states["control-b"], ProviderSlotState.UNCOVERED)

        outcome = next(
            item for item in run.tally.indeterminate_outcomes if item.slot == target
        )
        self.assertIs(outcome.combined_inference, ExistenceInference.INDETERMINATE)


class OnlyAuditedProvidersReachTheClassificationTests(unittest.TestCase):
    """A separate type is a label until something checks it.

    `L14`'s corroboration record needs to be structurally incapable of raising a
    coverage figure. The obvious construction -- its own class, no `covers()` --
    is enforced by nothing: `classify_epoch` is annotated
    `Sequence[ProviderCollection]`, Python checks annotations at no point, and
    everything the classifier reaches for is `provider` and `state_at`.

    Measured before the refusal existed: a record for
    `api.mainnet-beta.solana.com` was accepted, appeared in `provider_coverage`
    with 32 covered positions, and drove every position to `EXISTS`. It would have
    been a label on a ledger where every label has been bypassed.
    """

    def _tally(self, collections):
        from slot_audit.audit import classify_epoch
        from slot_audit.negative_controls import build_simulated_epoch

        epoch = build_simulated_epoch()
        produced = set(epoch.produced_slots)

        class GroundTruthStub:
            verified = True
            headers: dict[int, object] = {}

            def is_produced(self, slot: int) -> bool:
                return slot in produced

        return classify_epoch(
            spec=epoch.spec,
            ground_truth=GroundTruthStub(),
            collections=collections,
            denominator_policy="all_scheduled_positions",
        )

    def test_a_duck_typed_corroboration_record_is_refused(self) -> None:
        from slot_audit.audit import ProviderSlotState

        class CorroborationRecord:
            """Has exactly what the classifier reaches for, and nothing else."""

            provider = "api.mainnet-beta.solana.com"

            def state_at(self, slot: int) -> ProviderSlotState:
                return ProviderSlotState.PRESENT

        with self.assertRaises(AuditError) as caught:
            self._tally([CorroborationRecord()])

        message = str(caught.exception)
        self.assertIn("CorroborationRecord", message)
        self.assertIn("nobody audited", message)

    def test_a_foreign_record_beside_real_collections_is_refused(self) -> None:
        """The dangerous shape: not instead of the providers, but alongside them."""

        from slot_audit.audit import ProviderSlotState

        class CorroborationRecord:
            provider = "api.mainnet-beta.solana.com"

            def state_at(self, slot: int) -> ProviderSlotState:
                return ProviderSlotState.PRESENT

        real = _collection("provider-a", (_range("provider-a", 100, 105),))

        with self.assertRaises(AuditError) as caught:
            self._tally([real, CorroborationRecord()])

        self.assertIn("alongside 1 provider collection", str(caught.exception))

    def test_real_collections_alone_still_classify(self) -> None:
        """Assert the corpus: the refusal is not refusing everything."""

        tally = self._tally(
            [
                _collection("provider-a", (_range("provider-a", 100, 105),)),
                _collection("provider-b", (_range("provider-b", 100, 105),)),
            ]
        )

        self.assertEqual(set(tally.provider_coverage), {"provider-a", "provider-b"})
