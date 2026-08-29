"""The ground-truth anchor: what may and may not be called verified."""

from __future__ import annotations

import dataclasses
import hashlib
import io
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.base58 import base58_encode
from slot_audit.car import (
    RAW_CODEC,
    CarBlock,
    Cid,
    base58_decode,
    cbor_encode,
    encode_car,
    iter_car_blocks,
    read_car_header,
)
from slot_audit.evidence import EvidenceStore, sha256_hex
from slot_audit.groundtruth import (
    BLOCK_NODE_KIND,
    ENTRY_NODE_KIND,
    EPOCH_100_GROUND_TRUTH,
    EPOCH_NODE_KIND,
    PINNED_EPOCH_GROUND_TRUTH,
    SUBSET_NODE_KIND,
    ArchivalProbeWindow,
    CarBlockHeaderExtractor,
    EpochGroundTruthSpec,
    GroundTruthError,
    GroundTruthHeader,
    derive_ground_truth,
    pinned_spec,
)
from slot_audit.negative_controls import build_simulated_epoch


def _digest(label: str) -> bytes:
    return hashlib.sha256(label.encode()).digest()


def _hash(label: str) -> str:
    return base58_encode(_digest(label))


def build_archive(
    headers: list[GroundTruthHeader],
    *,
    epoch: int,
    subsets: int = 2,
    orphan_blocks: int = 0,
    phantom_blocks: int = 0,
    phantom_subsets: int = 0,
    malformed_subset: bool = False,
    root_is_a_block: bool = False,
) -> tuple[bytes, Cid]:
    """Build a deterministic CAR carrying exactly the supplied headers.

    ``subsets`` splits the blocks the way the published archive does --
    Epoch -> Subset -> Block, never Epoch -> Block. Two by default, because one
    would never exercise the choice of which subset covers a slot.

    ``orphan_blocks`` appends block nodes that no subset names: bytes that are in
    the file, hash correctly and decode as blocks, while the pinned root reaches
    nothing of them. That is the case reachability exists to catch, and without
    it the check cannot be shown to do anything.

    The other three malformations are the directions an orphan does not cover.
    ``phantom_blocks`` has a subset name block CIDs that are not in the file --
    the root reaching further than the derivation read. ``phantom_subsets`` has
    the epoch node name a subset that is not in the file. ``malformed_subset``
    puts something that is not a list of links where the links belong.
    ``root_is_a_block`` declares a block node as the archive's root, so the root
    is present and content-addressed and still names no subsets.
    """

    blocks: list[CarBlock] = []
    child_cids: list[Cid] = []

    def emit(node: object) -> Cid:
        data = cbor_encode(node)
        cid = Cid.for_data(data)
        blocks.append(CarBlock(cid=cid, data=data))
        return cid

    for header in headers:
        # A block's hash lives where the archive puts it -- in the last of its
        # entries -- so the header's blockhash is decoded back to the 32 bytes an
        # Entry carries. A fixture that stored it on the block would let a reader
        # pass here and find nothing in the published file.
        entry_cids = [
            emit([ENTRY_NODE_KIND, 12_500, _digest(f"lead/{header.slot}"), []]),
            emit([ENTRY_NODE_KIND, 12_500, base58_decode(header.blockhash), []]),
        ]
        child_cids.append(
            emit(
                [
                    BLOCK_NODE_KIND,
                    header.slot,
                    [[0, -1]],
                    entry_cids,
                    [header.parent_slot, 1_603_254_141, None],
                    Cid(1, RAW_CODEC, 0x00, b""),
                ]
            )
        )
    for index in range(orphan_blocks):
        # A well-formed block that no subset will name. It is emitted after the
        # real ones so slot ordering stays plausible to the extractor.
        slot = headers[-1].slot + 1 + index
        orphan_entries = [
            emit([ENTRY_NODE_KIND, 12_500, _digest(f"orphan/{slot}"), []]),
        ]
        emit(
            [
                BLOCK_NODE_KIND,
                slot,
                [[0, -1]],
                orphan_entries,
                [headers[-1].slot, 1_603_254_141, None],
                Cid(1, RAW_CODEC, 0x00, b""),
            ]
        )

    width = (len(child_cids) + subsets - 1) // subsets
    groups = [child_cids[start : start + width] for start in range(0, len(child_cids), width)]
    if phantom_blocks:
        # CIDs of nodes that were never emitted: the root reaches further than
        # the file goes.
        groups[0] = [
            *groups[0],
            *(
                Cid.for_data(cbor_encode([BLOCK_NODE_KIND, -1, index]))
                for index in range(phantom_blocks)
            ),
        ]
    subset_cids = [
        emit(
            [SUBSET_NODE_KIND, 0, 0, "not-a-list-of-links" if malformed_subset else group]
        )
        for group in groups
        if group
    ]
    subset_cids += [
        Cid.for_data(cbor_encode([SUBSET_NODE_KIND, index, index, []]))
        for index in range(phantom_subsets)
    ]
    root_cid = emit([EPOCH_NODE_KIND, epoch, subset_cids])
    if root_is_a_block:
        # The declared root is a block node: present, content-addressed, and
        # naming no subsets at all.
        root_cid = child_cids[0]
    return encode_car([root_cid], blocks), root_cid


class PublishedEpoch100Tests(unittest.TestCase):
    def test_pinned_constants_are_unchanged(self) -> None:
        """A change detector, NOT external verification.

        Restating the same literals in a test file proves only that nobody
        edited them by accident. It cannot establish that they are correct,
        because there is no authority in this repository to check them against.
        That gap is what :meth:`test_the_constants_declare_that_nobody_verified_them`
        asserts is disclosed, and what the mandatory
        ``ground_truth_constants_provenance`` gate blocks on.
        """

        spec = EPOCH_100_GROUND_TRUTH

        self.assertEqual(spec.epoch, 100)
        self.assertEqual(spec.first_slot, 43_200_000)
        self.assertEqual(spec.last_slot, 43_631_999)
        self.assertEqual(spec.scheduled_slot_positions, 432_000)
        self.assertEqual(spec.produced_blocks, 402_076)
        self.assertEqual(spec.skipped_slots, 29_924)
        self.assertEqual(spec.predecessor_boundary_slot, 43_199_999)
        self.assertEqual(spec.slots_file_name, "100.slots.txt")
        self.assertEqual(
            spec.car_root_cid,
            "bafyreibqt2nvroysxlxctgb52xxn27ectsllv2xyka4qar7ga6vupmbs3i",
        )
        self.assertEqual(
            spec.car_sha256,
            "9f6d631833a8dfe0a4253ceede8e4af18a63603f0131a71ca5e947ba77eaec5a",
        )
        self.assertEqual(spec.source_commit, "a69a0d2e189006608e3b73b7659a957b00b3567e")

    def test_the_constants_declare_exactly_what_is_still_unverified(self) -> None:
        """The repository must not present unsourced numbers as established —
        and must not keep saying nothing is sourced once three of four are.

        This test previously asserted the note's original wording: that the
        values came from "the specification that commissioned this tool" and that
        NOTHING was independently verified. Both were true when written and are
        now false. Three constants have published sources and the archive was
        downloaded in full and hashed.

        A note that outlives its facts is worse than no note, because a reader
        trusts it — so what is asserted here is the *narrower* claim that
        replaced it, and this test fails again the day that one goes stale too.
        """

        provenance = EPOCH_100_GROUND_TRUTH.provenance

        # No longer blocked -- and the residual is what this test now guards,
        # because the flag going true is what makes a stale note dangerous
        # rather than merely wrong.
        self.assertTrue(provenance.verified_against_archive)
        self.assertIn("car_sha256", provenance.verified_by)

        # The source names the artefacts, so each reconciliation is re-runnable
        # rather than recorded.
        self.assertIn("metadata.yaml", provenance.source)
        self.assertIn("100.slots.txt", provenance.source)
        self.assertIn("2026-08-24", provenance.source)

        # The note says what is still unverified, and says the old claim was
        # overtaken rather than quietly dropping it.
        self.assertIn("IS NOW FALSE", provenance.note)
        self.assertIn("SHA-256", provenance.note)
        self.assertIn("MEASURED_ARTIFACT_FACT", provenance.note)
        # Held is not parsed: the distinction the README now carries too.
        self.assertIn("never fully PARSED", provenance.note)
        self.assertIn("inverts the check", provenance.note)

    def test_a_specification_without_stated_provenance_is_unverified(self) -> None:
        from slot_audit.groundtruth import UNVERIFIED_PROVENANCE

        spec = EpochGroundTruthSpec(
            epoch=7,
            first_slot=100,
            last_slot=131,
            scheduled_slot_positions=32,
            produced_blocks=30,
            skipped_slots=2,
            predecessor_boundary_slot=99,
            slots_file_name="7.slots.txt",
            car_root_cid=EPOCH_100_GROUND_TRUTH.car_root_cid,
            car_sha256=EPOCH_100_GROUND_TRUTH.car_sha256,
            source_commit=EPOCH_100_GROUND_TRUTH.source_commit,
            probe_window=ArchivalProbeWindow(
                first_slot=100, last_slot=103, skipped_slot=103, source="fixture"
            ),
        )

        self.assertIs(spec.provenance, UNVERIFIED_PROVENANCE)
        self.assertFalse(spec.provenance.verified_against_archive)

    def test_the_epoch_100_slot_arithmetic_is_right(self) -> None:
        """Epoch 100 really is slots 43,200,000-43,631,999 on a 432,000 schedule.

        Carried over from the epoch-schedule tests when the reconnaissance pass
        was removed. Nothing in the audit computes epoch boundaries any more --
        they are pinned constants -- but the constants still have to be the
        boundaries Solana's schedule actually produces.
        """

        slots_per_epoch = 432_000
        spec = EPOCH_100_GROUND_TRUTH

        self.assertEqual(spec.first_slot, spec.epoch * slots_per_epoch)
        self.assertEqual(spec.last_slot, (spec.epoch + 1) * slots_per_epoch - 1)
        self.assertEqual(spec.first_slot // slots_per_epoch, 100)
        self.assertEqual(spec.last_slot // slots_per_epoch, 100)
        self.assertEqual(spec.predecessor_boundary_slot // slots_per_epoch, 99)
        self.assertEqual((spec.last_slot + 1) // slots_per_epoch, 101)

    def test_the_declared_figures_are_internally_consistent(self) -> None:
        spec = EPOCH_100_GROUND_TRUTH

        self.assertEqual(spec.produced_blocks + spec.skipped_slots, 432_000)
        self.assertEqual(spec.last_slot - spec.first_slot + 1, 432_000)
        self.assertEqual(spec.predecessor_boundary_slot + 1, spec.first_slot)

    def test_an_inconsistent_specification_cannot_be_constructed(self) -> None:
        with self.assertRaises(GroundTruthError):
            EpochGroundTruthSpec(
                epoch=100,
                first_slot=43_200_000,
                last_slot=43_631_999,
                scheduled_slot_positions=432_000,
                produced_blocks=402_077,  # one too many
                skipped_slots=29_924,
                predecessor_boundary_slot=43_199_999,
                slots_file_name="100.slots.txt",
                car_root_cid=EPOCH_100_GROUND_TRUTH.car_root_cid,
                car_sha256=EPOCH_100_GROUND_TRUTH.car_sha256,
                source_commit=EPOCH_100_GROUND_TRUTH.source_commit,
                probe_window=EPOCH_100_GROUND_TRUTH.probe_window,
            )

    def test_the_pinned_probe_window_matches_the_published_slot_list(self) -> None:
        """The window is a constant like the block counts, and traces the same way.

        43,200,019-43,200,023 appear in ``100.slots.txt`` and 43,200,024 does
        not; ``end - start`` is five, which is exactly the widest getBlocks span
        the narrower audited endpoint accepts.
        """

        window = EPOCH_100_GROUND_TRUTH.probe_window

        self.assertEqual(window.first_slot, 43_200_019)
        self.assertEqual(window.last_slot, 43_200_024)
        self.assertEqual(window.skipped_slot, 43_200_024)
        self.assertEqual(window.positions, 6)
        self.assertEqual(window.last_slot - window.first_slot, 5)
        self.assertEqual(
            window.expected_present,
            (43_200_019, 43_200_020, 43_200_021, 43_200_022, 43_200_023),
        )
        self.assertIn("100.slots.txt", window.source)

    def test_a_window_whose_skipped_position_is_not_in_it_is_refused(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "lies outside"):
            ArchivalProbeWindow(
                first_slot=10, last_slot=15, skipped_slot=16, source="test"
            )

    def test_a_window_with_no_stated_source_is_refused(self) -> None:
        """A pinned range with no provenance is a number somebody typed."""

        with self.assertRaisesRegex(GroundTruthError, "name the artifact"):
            ArchivalProbeWindow(first_slot=10, last_slot=15, skipped_slot=15, source="")

    def test_a_window_outside_the_epoch_cannot_be_pinned_to_it(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "is not inside epoch"):
            dataclasses.replace(
                EPOCH_100_GROUND_TRUTH,
                probe_window=ArchivalProbeWindow(
                    first_slot=EPOCH_100_GROUND_TRUTH.last_slot - 2,
                    last_slot=EPOCH_100_GROUND_TRUTH.last_slot + 3,
                    skipped_slot=EPOCH_100_GROUND_TRUTH.last_slot + 3,
                    source="test",
                ),
            )

    def test_only_pinned_epochs_can_be_anchored(self) -> None:
        self.assertIs(pinned_spec(100), EPOCH_100_GROUND_TRUTH)
        self.assertEqual(set(PINNED_EPOCH_GROUND_TRUTH), {100})
        with self.assertRaises(GroundTruthError):
            pinned_spec(101)


class DerivationTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch()
        self.car_path = self.tmp_path / "epoch.car"
        self.car_path.write_bytes(self.epoch.car_bytes)
        self._store_index = 0

    def store(self) -> EvidenceStore:
        self._store_index += 1
        return EvidenceStore(self.tmp_path / f"evidence-{self._store_index}")

    def extractor(self, commit: str | None = None) -> CarBlockHeaderExtractor:
        return CarBlockHeaderExtractor(
            source_commit=commit or self.epoch.spec.source_commit
        )

    def derive(self, *, spec=None, path=None, extractor=None):
        return derive_ground_truth(
            path or self.car_path,
            spec=spec or self.epoch.spec,
            extractor=extractor or self.extractor(),
            evidence=self.store(),
        )


class SuccessfulDerivationTests(DerivationTestCase):
    def test_a_matching_archive_verifies_with_exact_coverage(self) -> None:
        truth = self.derive()

        self.assertTrue(truth.verified, truth.failures)
        self.assertEqual(truth.produced_count, self.epoch.spec.produced_blocks)
        self.assertEqual(truth.skipped_count, self.epoch.spec.skipped_slots)
        self.assertEqual(
            truth.produced_count + truth.skipped_count,
            self.epoch.spec.scheduled_slot_positions,
        )

    def test_the_predecessor_boundary_row_is_filtered_explicitly_and_counted(self) -> None:
        truth = self.derive()

        self.assertEqual(truth.filtered_predecessor_rows, 1)
        self.assertNotIn(self.epoch.spec.predecessor_boundary_slot, truth.headers)
        self.assertIsNotNone(truth.predecessor_header)
        assert truth.predecessor_header is not None
        self.assertEqual(
            truth.predecessor_header.slot, self.epoch.spec.predecessor_boundary_slot
        )
        # It is still reachable as a parent, which is why it is kept at all.
        self.assertIsNotNone(
            truth.header_for(self.epoch.spec.predecessor_boundary_slot)
        )
        # The count is data in the record, not a passed step in the chain: see
        # test_no_step_of_a_passing_chain_is_one_that_could_not_have_failed.
        self.assertNotIn(
            "predecessor_boundary_row", {item.step for item in truth.trust_chain}
        )

    def test_the_derived_records_are_retained_with_digest_and_length(self) -> None:
        truth = self.derive()

        self.assertTrue(truth.evidence_refs)
        for ref in truth.evidence_refs:
            self.assertEqual(len(ref.sha256), 64)
            self.assertGreater(ref.byte_length, 0)
        derived = next(
            ref for ref in truth.evidence_refs if ref.relative_path.endswith(".jsonl")
        )
        self.assertIn("ground-truth", derived.relative_path)

    def test_the_trust_chain_is_bound_to_the_archive_and_nothing_else(self) -> None:
        truth = self.derive()

        steps = {item.step for item in truth.trust_chain}
        self.assertEqual(
            steps,
            {
                "extractor_pinned",
                "car_present",
                "car_sha256",
                "car_structure",
                "car_root_cid",
                "car_block_integrity",
                "car_root_block_present",
                "car_root_reachability",
                "car_file_stable",
                "in_range_only",
                "unique_slots",
                "produced_block_count",
                "skipped_slot_count",
                "boundary_evidence_consistent",
                "derived_artifact_retained",
            },
        )
        # No step can be satisfied by an RPC endpoint answering anything at all:
        # derivation never contacts one.
        self.assertNotIn("rpc", " ".join(steps))
        self.assertNotIn("version", " ".join(steps))

    def test_no_step_of_a_passing_chain_is_one_that_could_not_have_failed(self) -> None:
        """`predecessor_boundary_row` used to sit here asserting nothing.

        It was appended with passed=True and a count that is zero for every
        published single-epoch archive, so it reported a number and checked
        nothing. A trust chain is the list of things that could have gone wrong;
        an entry that cannot go wrong dilutes it.
        """

        truth = self.derive()

        self.assertNotIn(
            "predecessor_boundary_row", {item.step for item in truth.trust_chain}
        )
        # The count itself is still reported -- as data, not as a passed check.
        self.assertEqual(truth.filtered_predecessor_rows, 1)


class StreamingDerivationTests(DerivationTestCase):
    """The published archive is 62.9 GB; nothing may load it whole."""

    def test_the_archive_is_never_read_into_memory(self) -> None:
        import pathlib as _pathlib

        original = _pathlib.Path.read_bytes
        calls: list[str] = []

        def refuse(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            if self.suffix == ".car":
                calls.append(str(self))
                raise AssertionError(
                    f"{self.name} was read into memory; derivation must stream"
                )
            return original(self, *args, **kwargs)

        _pathlib.Path.read_bytes = refuse  # type: ignore[method-assign]
        try:
            truth = self.derive()
        finally:
            _pathlib.Path.read_bytes = original  # type: ignore[method-assign]

        self.assertTrue(truth.verified, truth.failures)
        self.assertEqual(calls, [])
        self.assertEqual(truth.produced_count, self.epoch.spec.produced_blocks)

    def test_the_streaming_digest_agrees_with_the_in_memory_one(self) -> None:
        from slot_audit.evidence import sha256_file

        self.assertEqual(
            sha256_file(self.car_path), sha256_hex(self.car_path.read_bytes())
        )
        # A chunk size below the file length exercises the incremental path.
        self.assertEqual(
            sha256_file(self.car_path, chunk_bytes=7),
            sha256_hex(self.car_path.read_bytes()),
        )

    def test_the_derivation_record_reports_the_archive_size_and_block_count(self) -> None:
        truth = self.derive()

        derivation = next(
            ref for ref in truth.evidence_refs if ref.relative_path.endswith(".json")
        )
        payload = json.loads(
            (self.tmp_path / "evidence-1" / derivation.relative_path).read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(payload["car_byte_length"], len(self.epoch.car_bytes))
        self.assertEqual(
            payload["derived_row_count"], self.epoch.spec.produced_blocks + 1
        )
        self.assertEqual(payload["filtered_predecessor_rows"], 1)
        self.assertGreater(payload["car_block_count"], self.epoch.spec.produced_blocks)


class RejectedAnchorTests(DerivationTestCase):
    def test_an_arbitrary_file_whose_digest_a_user_supplied_cannot_verify(self) -> None:
        """A digest a user typed is not authority; the pinned digest is."""

        arbitrary = self.tmp_path / "arbitrary.bin"
        arbitrary.write_bytes(b"this is not an Old Faithful CAR file")
        user_supplied_digest = sha256_hex(arbitrary.read_bytes())
        # The operator has faithfully copied the file's own digest into config.
        self.assertNotEqual(user_supplied_digest, self.epoch.spec.car_sha256)

        truth = self.derive(path=arbitrary)

        self.assertFalse(truth.verified)
        failed = {step.step for step in truth.failures}
        self.assertEqual(failed, {"car_sha256"})
        self.assertEqual(truth.car_sha256, user_supplied_digest)
        self.assertEqual(truth.produced_count, 0)

    def test_matching_the_digest_is_not_enough_the_root_cid_must_match_too(self) -> None:
        """Pin the arbitrary file's digest; structure still rejects it."""

        arbitrary = self.tmp_path / "arbitrary.car"
        arbitrary.write_bytes(b"still not a CAR file, but now the digest agrees")
        forged = EpochGroundTruthSpec(
            epoch=self.epoch.spec.epoch,
            first_slot=self.epoch.spec.first_slot,
            last_slot=self.epoch.spec.last_slot,
            scheduled_slot_positions=self.epoch.spec.scheduled_slot_positions,
            produced_blocks=self.epoch.spec.produced_blocks,
            skipped_slots=self.epoch.spec.skipped_slots,
            predecessor_boundary_slot=self.epoch.spec.predecessor_boundary_slot,
            slots_file_name=self.epoch.spec.slots_file_name,
            car_root_cid=self.epoch.spec.car_root_cid,
            car_sha256=sha256_hex(arbitrary.read_bytes()),
            source_commit=self.epoch.spec.source_commit,
            probe_window=self.epoch.spec.probe_window,
        )

        truth = self.derive(spec=forged, path=arbitrary)

        self.assertFalse(truth.verified)
        self.assertEqual({step.step for step in truth.failures}, {"car_structure"})

    def test_a_yaml_like_file_containing_the_expected_substrings_cannot_verify(self) -> None:
        text = (
            f"car_root_cid: {self.epoch.spec.car_root_cid}\n"
            f"car_sha256: {self.epoch.spec.car_sha256}\n"
            f"source_commit: {self.epoch.spec.source_commit}\n"
            f"produced_blocks: {self.epoch.spec.produced_blocks}\n"
        )
        decoy = self.tmp_path / "ground-truth.yaml"
        decoy.write_text(text, encoding="utf-8")

        truth = self.derive(path=decoy)

        self.assertFalse(truth.verified)
        self.assertIn("car_sha256", {step.step for step in truth.failures})

    def test_a_wrong_root_cid_is_rejected_even_with_a_valid_archive(self) -> None:
        other_epoch = build_simulated_epoch(
            epoch=self.epoch.spec.epoch,
            first_slot=self.epoch.spec.first_slot,
            positions=self.epoch.spec.scheduled_slot_positions,
            produced=self.epoch.spec.produced_blocks,
        )
        mismatched = dataclasses.replace(
            other_epoch.spec,
            car_root_cid="bafyreibqt2nvroysxlxctgb52xxn27ectsllv2xyka4qar7ga6vupmbs3i",
        )

        truth = self.derive(spec=mismatched)

        self.assertFalse(truth.verified)
        self.assertEqual({step.step for step in truth.failures}, {"car_root_cid"})

    def test_a_missing_archive_is_unverified_rather_than_assumed(self) -> None:
        truth = self.derive(path=self.tmp_path / "absent.car")

        self.assertFalse(truth.verified)
        self.assertEqual({step.step for step in truth.failures}, {"car_present"})

    def test_an_unpinned_extractor_is_refused_before_the_archive_is_read(self) -> None:
        truth = self.derive(extractor=self.extractor("d" * 40))

        steps = [item.step for item in truth.trust_chain]

        self.assertFalse(truth.verified)
        self.assertEqual(steps[0], "extractor_pinned")
        self.assertFalse(truth.trust_chain[0].passed)
        # Nothing about the archive was examined: no digest, no structure, no
        # root. The refusal happens before the file is opened.
        self.assertNotIn("car_present", steps)
        self.assertNotIn("car_sha256", steps)
        # The chain nevertheless ends with the retention step, because retention
        # now happens on every path rather than only after the last check passed.
        self.assertEqual(steps[-1], "derived_artifact_retained")

    def test_a_short_produced_count_fails_full_epoch_coverage(self) -> None:
        headers = [self.epoch.predecessor, *self.epoch.headers.values()][:-1]
        archive, root = build_archive(headers, epoch=self.epoch.spec.epoch)
        path = self.tmp_path / "short.car"
        path.write_bytes(archive)
        # `**spec.to_payload()` would rebuild provenance as a plain dict, which
        # only stays invisible while the derivation fails before touching it.
        spec = dataclasses.replace(
            self.epoch.spec, car_root_cid=root.encode(), car_sha256=sha256_hex(archive)
        )

        truth = self.derive(spec=spec, path=path)

        self.assertFalse(truth.verified)
        self.assertEqual({step.step for step in truth.failures}, {"produced_block_count"})
        self.assertIn("expected exactly", truth.failures[0].detail)

    def test_a_slot_outside_the_epoch_is_refused(self) -> None:
        stray = GroundTruthHeader(
            slot=self.epoch.spec.last_slot + 5,
            blockhash=_hash("stray"),
            previous_blockhash=_hash("stray-parent"),
            # The archive must be internally consistent for the range gate to be
            # what fails: a stray block whose parent is not the block before it
            # would be refused by the extractor first, and this test would then
            # be measuring the wrong refusal.
            parent_slot=max(self.epoch.headers),
        )
        headers = [self.epoch.predecessor, *self.epoch.headers.values(), stray]
        archive, root = build_archive(headers, epoch=self.epoch.spec.epoch)
        path = self.tmp_path / "stray.car"
        path.write_bytes(archive)
        # `**spec.to_payload()` would rebuild provenance as a plain dict, which
        # only stays invisible while the derivation fails before touching it.
        spec = dataclasses.replace(
            self.epoch.spec, car_root_cid=root.encode(), car_sha256=sha256_hex(archive)
        )

        truth = self.derive(spec=spec, path=path)

        self.assertFalse(truth.verified)
        self.assertEqual({step.step for step in truth.failures}, {"in_range_only"})

    def test_an_archive_without_the_boundary_row_still_covers_its_own_epoch(self) -> None:
        """The behaviour this branch exists to change.

        A published single-epoch archive cannot contain the block before its
        epoch. Requiring it to left the anchor unverified -- which said that the
        epoch's own produced blocks could not be trusted because of one row that
        belongs to a different epoch. The boundary is a separate question, and
        `boundary_parent_verified` is where it is now asked.
        """

        headers = list(self.epoch.headers.values())
        archive, root = build_archive(headers, epoch=self.epoch.spec.epoch)
        path = self.tmp_path / "no-boundary.car"
        path.write_bytes(archive)
        # `**spec.to_payload()` would rebuild provenance as a plain dict, which
        # only stays invisible while the derivation fails before touching it.
        spec = dataclasses.replace(
            self.epoch.spec, car_root_cid=root.encode(), car_sha256=sha256_hex(archive)
        )

        truth = self.derive(spec=spec, path=path)

        self.assertTrue(truth.verified)
        self.assertEqual(truth.failures, ())
        self.assertEqual(truth.produced_count, spec.produced_blocks)
        self.assertIsNone(truth.boundary)
        self.assertIsNone(truth.predecessor_header)
        self.assertEqual(truth.filtered_predecessor_rows, 0)

    def test_a_corrupted_archive_byte_fails_block_integrity(self) -> None:
        corrupted = bytearray(self.epoch.car_bytes)
        corrupted[-1] ^= 0xFF
        path = self.tmp_path / "corrupt.car"
        path.write_bytes(bytes(corrupted))
        spec = dataclasses.replace(
            self.epoch.spec, car_sha256=sha256_hex(bytes(corrupted))
        )

        truth = self.derive(spec=spec, path=path)

        self.assertFalse(truth.verified)
        self.assertEqual({step.step for step in truth.failures}, {"car_block_integrity"})


class SchemaProbeTests(DerivationTestCase):
    """The probe answers a question about the file; it asserts nothing."""

    def test_the_probe_finds_the_shape_this_build_derives_from(self) -> None:
        from slot_audit.groundtruth import BLOCK_NODE_FIELDS, BLOCK_NODE_SCHEMA, probe_car

        census = probe_car(self.car_path)

        self.assertTrue(census.schema_present)
        self.assertEqual(census.expected_schema, BLOCK_NODE_SCHEMA)
        self.assertEqual(
            census.recognized_block_nodes, self.epoch.spec.produced_blocks + 1
        )
        self.assertEqual(census.declared_roots, (self.epoch.spec.car_root_cid,))
        self.assertTrue(census.root_seen)
        self.assertIn(f"tuple[{BLOCK_NODE_FIELDS}]", census.key_signature_counts)
        self.assertIn(str(BLOCK_NODE_KIND), census.node_kind_counts)
        self.assertIn("the shape this build derives from is present", census.describe())

    def test_an_archive_without_the_shape_is_reported_as_such(self) -> None:
        from slot_audit.car import CarBlock, Cid, cbor_encode, encode_car
        from slot_audit.groundtruth import probe_car

        # A structurally valid CAR whose nodes are a different shape entirely.
        blocks = []
        for index in range(4):
            data = cbor_encode({"kind": 9, "index": index, "payload": b"\x00"})
            blocks.append(CarBlock(cid=Cid.for_data(data), data=data))
        path = self.tmp_path / "other-shape.car"
        path.write_bytes(encode_car([blocks[0].cid], blocks))

        census = probe_car(path)

        self.assertFalse(census.schema_present)
        self.assertEqual(census.recognized_block_nodes, 0)
        self.assertEqual(census.node_kind_counts, {"9": 4})
        self.assertIn("NOT seen", census.describe())
        self.assertIn("conclude nothing", census.describe())

    def test_a_prefix_scan_stops_where_asked(self) -> None:
        from slot_audit.groundtruth import probe_car

        census = probe_car(self.car_path, max_blocks=5)

        self.assertEqual(census.blocks_scanned, 5)
        self.assertTrue(census.stopped_early)
        self.assertIn("limit of 5 blocks", str(census.stop_reason))
        self.assertLess(census.bytes_scanned, len(self.epoch.car_bytes))

    def test_the_probe_never_loads_the_archive(self) -> None:
        import pathlib as _pathlib

        from slot_audit.groundtruth import probe_car

        original = _pathlib.Path.read_bytes

        def refuse(self, *args, **kwargs):  # type: ignore[no-untyped-def]
            if self.suffix == ".car":
                raise AssertionError("the probe must stream, not load")
            return original(self, *args, **kwargs)

        _pathlib.Path.read_bytes = refuse  # type: ignore[method-assign]
        try:
            census = probe_car(self.car_path)
        finally:
            _pathlib.Path.read_bytes = original  # type: ignore[method-assign]

        self.assertTrue(census.schema_present)

    def test_a_truncated_archive_is_reported_not_raised(self) -> None:
        from slot_audit.groundtruth import probe_car

        path = self.tmp_path / "truncated.car"
        path.write_bytes(self.epoch.car_bytes[: len(self.epoch.car_bytes) // 2])

        census = probe_car(path)

        self.assertTrue(census.stopped_early)
        self.assertIsNotNone(census.stop_reason)
        self.assertGreater(census.blocks_scanned, 0)

    def test_a_non_car_file_is_a_clear_error(self) -> None:
        from slot_audit.groundtruth import GroundTruthError, probe_car

        path = self.tmp_path / "notes.txt"
        path.write_text("this is not a CAR file", encoding="utf-8")

        with self.assertRaisesRegex(GroundTruthError, "not a readable CAR"):
            probe_car(path)


class ExtractorRefusalTests(unittest.TestCase):
    """Every way a block can fail to describe itself, and the refusal it earns.

    None of these may be a skip. A block that quietly disappears from ground truth
    is indistinguishable, downstream, from a slot the protocol never produced --
    which is the single false finding this instrument exists to prevent. So each
    malformation below is required to stop the derivation, and each of these tests
    exists because removing the guard it covers left the suite green.
    """

    COMMIT = "c0000000000000000000000000000000000000c1"
    SENTINEL = Cid(1, RAW_CODEC, 0x00, b"")

    def entry(self, label: str) -> list:
        return [ENTRY_NODE_KIND, 12_500, _digest(label), []]

    def block(self, slot: int, entry_cids: list[Cid], *, parent: int | None = None) -> list:
        return [
            BLOCK_NODE_KIND,
            slot,
            [[0, -1]],
            entry_cids,
            [slot - 1 if parent is None else parent, 1_603_254_141, None],
            self.SENTINEL,
        ]

    def cid_of(self, node: object) -> Cid:
        return Cid.for_data(cbor_encode(node))

    def extract(self, nodes: list[object]) -> list[GroundTruthHeader]:
        blocks = [
            CarBlock(cid=Cid.for_data(cbor_encode(node)), data=cbor_encode(node))
            for node in nodes
        ]
        stream = io.BytesIO(encode_car([blocks[-1].cid], blocks))
        read_car_header(stream)
        extractor = CarBlockHeaderExtractor(source_commit=self.COMMIT)
        return list(extractor.extract(iter_car_blocks(stream, verify=True)))

    # -- the happy path these malformations are measured against ------------

    def test_a_well_formed_pair_yields_one_header(self) -> None:
        entry = self.entry("a")
        headers = self.extract([entry, self.block(10, [self.cid_of(entry)])])

        self.assertEqual(len(headers), 1)
        self.assertEqual(headers[0].slot, 10)
        self.assertEqual(headers[0].blockhash, base58_encode(_digest("a")))
        self.assertIsNone(headers[0].previous_blockhash)

    # -- the block node ------------------------------------------------------

    def test_a_block_tuple_of_the_wrong_arity_is_refused(self) -> None:
        entry = self.entry("a")
        short = self.block(10, [self.cid_of(entry)])[:-1]

        with self.assertRaisesRegex(GroundTruthError, "elements, not the 6"):
            self.extract([entry, short])

    def test_a_block_listing_no_entries_is_refused(self) -> None:
        entry = self.entry("a")

        with self.assertRaisesRegex(GroundTruthError, "lists no entries"):
            self.extract([entry, self.block(10, [])])

    def test_a_block_whose_entry_link_is_not_a_cid_is_refused(self) -> None:
        entry = self.entry("a")
        node = self.block(10, [self.cid_of(entry)])
        node[3] = ["not-a-cid"]

        with self.assertRaisesRegex(GroundTruthError, "non-CID entry link"):
            self.extract([entry, node])

    def test_a_block_with_a_malformed_meta_tuple_is_refused(self) -> None:
        entry = self.entry("a")
        node = self.block(10, [self.cid_of(entry)])
        node[4] = [9]  # parent_slot only; no blocktime, no block height

        with self.assertRaisesRegex(GroundTruthError, "malformed meta tuple"):
            self.extract([entry, node])

    def test_a_block_with_a_non_integer_slot_is_refused(self) -> None:
        entry = self.entry("a")
        node = self.block(10, [self.cid_of(entry)])
        node[1] = True  # a bool is an int in Python; it is not a slot

        with self.assertRaisesRegex(GroundTruthError, "slot is not an integer"):
            self.extract([entry, node])

    # -- the chain -----------------------------------------------------------

    def test_a_parent_slot_that_is_not_the_preceding_block_is_refused(self) -> None:
        """The one chain check that is not true by construction.

        previousBlockhash is computed from the preceding block, so comparing them
        proves nothing. parent_slot is stored in the archive and the ordering is
        independent of it, so requiring those to agree is a real check -- and it
        is the only one this reader has.
        """

        first, second = self.entry("a"), self.entry("b")
        nodes = [
            first,
            self.block(10, [self.cid_of(first)]),
            second,
            self.block(20, [self.cid_of(second)], parent=17),
        ]

        with self.assertRaisesRegex(GroundTruthError, "preceding block in the archive is slot 10"):
            self.extract(nodes)

    def test_skipped_slots_do_not_disturb_the_parent_check(self) -> None:
        """parent_slot names the last *produced* block, not the last position."""

        first, second = self.entry("a"), self.entry("b")
        headers = self.extract(
            [
                first,
                self.block(10, [self.cid_of(first)]),
                second,
                self.block(20, [self.cid_of(second)], parent=10),
            ]
        )

        self.assertEqual([header.slot for header in headers], [10, 20])
        self.assertEqual(headers[1].previous_blockhash, headers[0].blockhash)

    # -- the entry buffer ----------------------------------------------------

    def test_a_last_entry_that_did_not_precede_the_block_is_refused(self) -> None:
        """The buffering assumption, made falsifiable.

        This is the failure that would appear if the archive were ever written in
        a different order. It must be an error and not a guess, because guessing
        would put a wrong blockhash into the anchor.
        """

        orphan = self.entry("elsewhere")
        entry = self.entry("a")
        node = self.block(10, [self.cid_of(entry), self.cid_of(orphan)])

        with self.assertRaisesRegex(GroundTruthError, "did not appear before it"):
            self.extract([entry, node])

    def test_the_buffer_is_dropped_between_blocks(self) -> None:
        """An entry belonging to an earlier block must not resolve a later one."""

        first, second = self.entry("a"), self.entry("b")
        nodes = [
            first,
            self.block(10, [self.cid_of(first)]),
            second,
            # References the FIRST block's entry, which has been dropped.
            self.block(20, [self.cid_of(first)], parent=10),
        ]

        with self.assertRaisesRegex(GroundTruthError, "did not appear before it"):
            self.extract(nodes)

    # -- the entry node ------------------------------------------------------

    def test_an_entry_tuple_of_the_wrong_arity_is_refused(self) -> None:
        entry = self.entry("a")[:-1]

        with self.assertRaisesRegex(GroundTruthError, "elements, not the 4"):
            self.extract([entry, self.block(10, [self.cid_of(entry)])])

    def test_an_entry_whose_hash_is_not_32_bytes_is_refused(self) -> None:
        entry = self.entry("a")
        entry[2] = b"\x01" * 31

        with self.assertRaisesRegex(GroundTruthError, "32-byte hash"):
            self.extract([entry, self.block(10, [self.cid_of(entry)])])

    # -- what is not a node at all -------------------------------------------

    def test_a_bool_in_the_kind_position_is_not_a_kind(self) -> None:
        """``True`` is an ``int`` in Python and ``True == 1``, which is an Entry.

        The impostor is the block's own last entry, so the consequence is not
        academic: a reader that accepted it would put its bytes into the anchor as
        a real blockhash. The first version of this test placed the impostor where
        nothing referenced it, and the mutant that removes the guard survived.
        """

        impostor = [True, 12_500, _digest("impostor"), []]

        with self.assertRaisesRegex(GroundTruthError, "did not appear before it"):
            self.extract([impostor, self.block(10, [self.cid_of(impostor)])])

    def test_nodes_that_are_not_tuples_are_counted_not_ignored(self) -> None:
        entry = self.entry("a")
        extractor = CarBlockHeaderExtractor(source_commit=self.COMMIT)
        nodes = [{"kind": 2, "slot": 10}, entry, self.block(10, [self.cid_of(entry)])]
        blocks = [
            CarBlock(cid=Cid.for_data(cbor_encode(node)), data=cbor_encode(node))
            for node in nodes
        ]
        stream = io.BytesIO(encode_car([blocks[-1].cid], blocks))
        read_car_header(stream)

        headers = list(extractor.extract(iter_car_blocks(stream, verify=True)))

        self.assertEqual(len(headers), 1)
        self.assertEqual(extractor.census.unkinded, 1)
        self.assertEqual(extractor.census.nodes, 3)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
