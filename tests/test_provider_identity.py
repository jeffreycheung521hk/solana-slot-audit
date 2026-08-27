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
