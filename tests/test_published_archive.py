"""The only tests here whose bytes this repository did not author.

Every other CAR in this suite is built by ``cbor_encode`` from this repository's
own idea of the node shape. That is how 421 tests stayed green while the
extractor recognised nothing in the published archive: the idea was wrong, so the
fixtures were wrong in the same direction, and agreement between them proved
only that the mistake was consistent. It is REVIEW-LOG pattern ``P1`` --
tidy fixtures hide the defects that matter -- in its most expensive form.

``tests/data/epoch-100-head.car`` is a prefix of the real thing. Its 1,336 nodes
were copied byte for byte out of the published 62.9 GB epoch-100 archive on
2026-08-24 and wrapped in a fresh CAR v1 header; nothing inside was re-encoded.
Because nodes are content addressed, every copied CID still verifies against its
own bytes, so the archive is structurally genuine and not merely plausible.

It carries the first three blocks of epoch 100 with all 757 of their entries and
576 of their transactions, the ``rewards`` sentinel exactly as the archive spells
it, and a ``block_height`` of null -- which is what an epoch from October 2020
has, and which no fixture written from the schema alone would have thought to
include.

The oracle is independent of this code in one direction for certain: the archive
does not store these hashes, so they cannot have been copied out of it. In the
other direction it is independent for two of the three. Slots 43,200,001 and
43,200,002 appear in no artifact of this repository predating 2026-08-24, so
deriving them and then asking two providers was a blind prediction. **Slot
43,200,000 was not blind.** The `U6` preflight pinned that slot on 2026-08-22 and
its answer has been in
``live-runs/preflight-2026-08-22/evidence/shards/preflight-provider-a/raw/000009-provider-a-getBlock.json``
ever since, blockhash, ``parentSlot``, ``blockTime`` and null ``blockHeight``
included. It is kept here because reproducing it is still required and still
falsifiable; it is not counted as evidence that the rule generalises. See ``L3``
and ``E19`` in the review log.

Two blind blocks of 402,076, consecutive, both inside the first 1,336 of about
196,980,689 sections, none across a skipped position, none with rewards actually
present. That is what this file establishes, and it is the one place in this suite
where agreement means anything at all.
"""

from __future__ import annotations

import unittest
from pathlib import Path

from slot_audit.car import iter_car_blocks, read_car_header
from slot_audit.evidence import sha256_file
from slot_audit.groundtruth import (
    BLOCK_NODE_KIND,
    ENTRY_NODE_KIND,
    CarBlockHeaderExtractor,
    probe_car,
)

FIXTURE = Path(__file__).parent / "data" / "epoch-100-head.car"

#: Carved 2026-08-24 from the archive whose own digest is
#: 9f6d631833a8dfe0a4253ceede8e4af18a63603f0131a71ca5e947ba77eaec5a.
FIXTURE_SHA256 = "87f90892ecab77928547b5526d10418cd68208a0116717823247045d5e483132"

#: Confirmed against Helius and api.mainnet-beta.solana.com on 2026-08-24. Which
#: of these were blind is asserted by ``BlindnessOfTheOracleTests`` below, not by
#: this comment.
RPC_CONFIRMED = {
    43_200_000: "HVHEgGRbukDHtRysZFfbfy4ssdWKW1gDY6gsngCycrvf",
    43_200_001: "J7UD9kKfgnFg6a2JngPhVvaZVrfc9mvBBgjY6uUB9dv6",
    43_200_002: "HpcmotLus17wJha4XgTcuBWJt1yvLe6oSt9Bt1NWqQ3H",
}

#: The same two providers reported this for slot 43,200,000, and the epoch-100
#: archive cannot supply it: the parent is slot 43,199,999, in epoch 99.
EPOCH_99_BOUNDARY_BLOCKHASH = "47PrqQ4MJrT4G2GB7uHk5CdZadTKspB5HgDszzxHPJc2"

SOURCE_COMMIT = "a69a0d2e189006608e3b73b7659a957b00b3567e"


def _derive() -> list:
    extractor = CarBlockHeaderExtractor(source_commit=SOURCE_COMMIT)
    with FIXTURE.open("rb") as stream:
        read_car_header(stream)
        headers = list(extractor.extract(iter_car_blocks(stream, verify=True)))
    return [headers, extractor]


class PublishedBytesTests(unittest.TestCase):
    def test_the_fixture_is_the_bytes_that_were_carved(self) -> None:
        """If this fails, the fixture is not what the rest of this file claims."""

        self.assertEqual(sha256_file(FIXTURE), FIXTURE_SHA256)

    def test_every_node_is_addressed_by_its_own_bytes(self) -> None:
        """Content addressing survived the carve, so the nodes are genuine."""

        with FIXTURE.open("rb") as stream:
            read_car_header(stream)
            # iter_car_blocks(verify=True) raises on the first mismatch.
            nodes = sum(1 for _ in iter_car_blocks(stream, verify=True))

        self.assertEqual(nodes, 1_336)


class DerivationAgainstPublishedBytesTests(unittest.TestCase):
    def test_the_extractor_reproduces_the_rpc_confirmed_blockhashes(self) -> None:
        """The claim this whole branch exists to support."""

        headers, _ = _derive()

        self.assertEqual(
            {header.slot: header.blockhash for header in headers}, RPC_CONFIRMED
        )

    def test_the_derived_chain_links(self) -> None:
        headers, _ = _derive()

        self.assertEqual([header.slot for header in headers], sorted(RPC_CONFIRMED))
        for child, parent in zip(headers[1:], headers[:-1], strict=True):
            self.assertEqual(child.parent_slot, parent.slot)
            self.assertEqual(child.previous_blockhash, parent.blockhash)

    def test_the_first_block_has_no_previous_blockhash_in_this_archive(self) -> None:
        """Absent, not invented.

        Slot 43,200,000's parent is 43,199,999, which belongs to epoch 99 and is
        not in this archive. Two providers report its hash as
        ``47PrqQ4M...``, but taking that from RPC would make the anchor depend on
        the thing the anchor exists to check.
        """

        headers, _ = _derive()

        self.assertEqual(headers[0].slot, 43_200_000)
        self.assertEqual(headers[0].parent_slot, 43_199_999)
        self.assertIsNone(headers[0].previous_blockhash)
        self.assertNotIn(EPOCH_99_BOUNDARY_BLOCKHASH, str(headers))

    def test_the_census_accounts_for_every_node_it_passed_over(self) -> None:
        headers, extractor = _derive()
        census = extractor.census

        self.assertEqual(census.nodes, 1_336)
        self.assertEqual(census.by_kind[BLOCK_NODE_KIND], len(headers))
        self.assertEqual(census.by_kind[ENTRY_NODE_KIND], 757)
        self.assertEqual(census.by_kind[0], 576)  # transactions
        self.assertEqual(census.unkinded, 0)
        self.assertEqual(census.non_dag_cbor, 0)
        self.assertEqual(
            sum(census.by_kind.values()) + census.unkinded + census.non_dag_cbor,
            census.nodes,
        )

    def test_the_entry_buffer_stays_the_size_of_one_block(self) -> None:
        """What makes a 62.9 GB archive readable in one pass without an index."""

        _, extractor = _derive()

        # The first block carries 265 entries; nothing accumulates across blocks.
        self.assertEqual(extractor.census.entries_buffered_peak, 265)

    def test_the_extractor_records_which_field_it_computed(self) -> None:
        """previousBlockhash is derived, so a check against it cannot fail."""

        _, extractor = _derive()

        self.assertEqual(extractor.identity.derived_fields, ("previousBlockhash",))
        self.assertIn(
            "previousBlockhash", extractor.identity.to_payload()["derived_fields"]
        )
        self.assertFalse(extractor.identity.validated_against_published_car)


#: Slot 43,199,999, the last block of epoch 99 and the parent of epoch 100's
#: first. Derived on 2026-08-24 by walking the officially published epoch-99
#: root, and reported by both audited providers on 2026-08-22 -- which is why the
#: assertion about it points the opposite way to the ones above.
BOUNDARY_BLOCKHASH = "47PrqQ4MJrT4G2GB7uHk5CdZadTKspB5HgDszzxHPJc2"


class BlindnessOfTheOracleTests(unittest.TestCase):
    """Which of the three confirmations were predictions, checked rather than said.

    Recorded as ``E19``: the measurement record counted three slots and six
    comparisons, and one of the three was a value this repository already held.
    Prose corrections decay; this one is asserted against the artifacts, so the
    day someone adds a preflight covering 43,200,001 the claim stops being true
    here too.
    """

    LIVE_RUNS = Path(__file__).resolve().parents[1] / "live-runs"

    #: The derivation ran on this date, so only runs recorded *before* it can bear
    #: on whether a value was known in advance. Scanning everything under
    #: `live-runs/` would make a future run able to falsify a fixed historical
    #: fact: adding a 2026-09 preflight that happens to cover slot 43,200,001
    #: would turn "it was a blind prediction on 2026-08-24" into a red test.
    DERIVATION_DATE = "2026-08-24"

    def _runs_predating_the_derivation(self) -> list[Path]:
        return sorted(
            path
            for path in self.LIVE_RUNS.iterdir()
            if path.is_dir()
            and path.name.startswith("preflight-")
            and path.name.removeprefix("preflight-") < self.DERIVATION_DATE
        )

    def _corpus(self) -> list[Path]:
        return [
            path
            for run in self._runs_predating_the_derivation()
            for path in run.rglob("*")
            if path.is_file()
        ]

    def _artifacts_naming(self, blockhash: str) -> list[str]:
        return [
            str(path.relative_to(self.LIVE_RUNS))
            for path in self._corpus()
            if blockhash in path.read_text(errors="ignore")
        ]

    def test_the_first_slot_s_answer_was_already_here(self) -> None:
        """Also the guard against the next test passing for free.

        The two tests share one corpus. If it ever became empty -- a rename, a
        moved directory, a cutoff that excludes everything -- "appears nowhere"
        would be true of nothing at all, and only this test would notice.
        """

        self.assertEqual(
            [run.name for run in self._runs_predating_the_derivation()],
            ["preflight-2026-08-22", "preflight-2026-08-23"],
        )
        found = self._artifacts_naming(RPC_CONFIRMED[43_200_000])

        self.assertEqual(len(found), 4)
        self.assertTrue(any("preflight-2026-08-22" in name for name in found))

    def test_the_other_two_appear_in_no_earlier_artifact(self) -> None:
        self.assertTrue(self._corpus(), "the corpus is empty; nothing is being checked")
        for slot in (43_200_001, 43_200_002):
            with self.subTest(slot=slot):
                self.assertEqual(self._artifacts_naming(RPC_CONFIRMED[slot]), [])

    def test_the_boundary_hash_was_here_before_the_bundle_was_carved(self) -> None:
        """The same check as the first, on the slot the whole boundary exists for.

        Slot 43,199,999's blockhash was in this repository on 2026-08-22, in four
        retained preflight responses from both audited providers. The bundle that
        derives it from published epoch-99 bytes was carved on 2026-08-25.
        Whoever carved it knew the answer and knew which block to take.

        **Two claims that must not merge.** True: the value is derived by walking
        officially published bytes from their published root, and is not taken
        from a provider under audit. False, and the more impressive sentence:
        that deriving it and finding it agreed with two providers was a blind
        prediction. What happened is a confirmation -- official bytes agreeing
        with what two providers said three days earlier. That is worth having; it
        is not a second independent oracle, and it says nothing about whether the
        derivation rule generalises.

        The assertion points the opposite way to the others in this class: this
        value MUST appear in the pre-derivation corpus, and the day it stops
        doing so, the claim written around it has changed and this test says so.
        `E19` is what happens when a correction like this lives in prose.
        """

        found = self._artifacts_naming(BOUNDARY_BLOCKHASH)

        self.assertEqual(len(found), 4, "the boundary hash left the earlier corpus")
        self.assertTrue(any("preflight-2026-08-22" in name for name in found))
        # Both audited providers, so it is not one endpoint's answer.
        self.assertTrue(any("provider-a" in name for name in found))
        self.assertTrue(any("provider-b" in name for name in found))

    def test_the_boundary_hash_is_not_derived_from_that_corpus(self) -> None:
        """Known in advance is not the same as taken from there.

        The value the bundle carries comes from walking published epoch-99 bytes.
        `BOUNDARY_ORIGIN_AUDITED_PROVIDER` is a recognised origin that
        constructing boundary evidence refuses, so the prior knowledge cannot
        become the source however convenient that would be.
        """

        from slot_audit.groundtruth import (
            ACCEPTED_BOUNDARY_ORIGINS,
            BOUNDARY_ORIGIN_AUDITED_PROVIDER,
        )

        self.assertNotIn(BOUNDARY_ORIGIN_AUDITED_PROVIDER, ACCEPTED_BOUNDARY_ORIGINS)


class ProbeAgainstPublishedBytesTests(unittest.TestCase):
    def test_the_probe_recognises_the_published_shape(self) -> None:
        """The command the README tells an operator to run before a real run."""

        census = probe_car(FIXTURE)

        self.assertTrue(census.schema_present)
        self.assertEqual(census.recognized_block_nodes, len(RPC_CONFIRMED))
        self.assertEqual(census.node_kind_counts[str(BLOCK_NODE_KIND)], 3)
        self.assertIn("tuple[6]", census.key_signature_counts)
        self.assertIn("is present in the scanned prefix", census.describe())

    def test_a_prefix_shorter_than_one_block_reports_the_shape_absent(self) -> None:
        """True, and a trap worth naming.

        Entries precede the block that owns them, and the first block of this
        archive is node 474. An operator who probes a short prefix is told the
        shape is missing when it is merely further in.
        """

        census = probe_car(FIXTURE, max_blocks=100)

        self.assertFalse(census.schema_present)
        self.assertTrue(census.stopped_early)
        self.assertIn("was NOT seen", census.describe())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
