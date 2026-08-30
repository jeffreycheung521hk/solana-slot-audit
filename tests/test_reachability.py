"""A block in the file is not a block in the DAG.

Content addressing proves each section is the bytes its CID claims. It says
nothing about whether the archive's declared root *reaches* that section. A CAR
is a bag of blocks with a declared root, so a block can sit in the file, hash
correctly, decode as a `Block`, and be named by nothing at all -- and a reader
that dispatches on node kind, as this one does, will extract it as ground truth.

The pinned root is what the constants vouch for. Without this check the anchor is
whatever block-shaped bytes happen to be in the file, which is a weaker claim
than the one the trust chain makes.

The positive direction is not the test. On a fixture whose nodes are all
correctly linked, "every derived block is reachable" holds however the check is
written, including not at all. What establishes that the check does something is
the counter-example: a block no subset names must stop the derivation.
"""

from __future__ import annotations

import dataclasses
import hashlib
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.evidence import EvidenceStore
from slot_audit.groundtruth import (
    CarBlockHeaderExtractor,
    derive_ground_truth,
)
from slot_audit.negative_controls import build_simulated_epoch
from tests.test_groundtruth import build_archive


class ReachabilityTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch()
        self.headers = [self.epoch.predecessor, *self.epoch.headers.values()]

    def derive_archive(self, name: str, **archive_options):
        data, root = build_archive(
            self.headers, epoch=self.epoch.spec.epoch, **archive_options
        )
        path = self.tmp_path / f"{name}.car"
        path.write_bytes(data)
        spec = dataclasses.replace(
            self.epoch.spec,
            car_sha256=hashlib.sha256(data).hexdigest(),
            car_root_cid=root.encode(),
        )
        return derive_ground_truth(
            path,
            spec=spec,
            extractor=CarBlockHeaderExtractor(source_commit=spec.source_commit),
            evidence=EvidenceStore(self.tmp_path / f"{name}-evidence"),
        )

    def failed(self, truth) -> set[str]:
        return {step.step for step in truth.failures}


class ABlockNobodyNamesTests(ReachabilityTestCase):
    def test_an_orphan_block_stops_the_derivation(self) -> None:
        """The defect reachability exists for, and the only proof it works."""

        truth = self.derive_archive("orphan", orphan_blocks=1)

        self.assertFalse(truth.verified)
        self.assertEqual(self.failed(truth), {"car_root_reachability"})
        step = next(
            item
            for item in truth.trust_chain
            if item.step == "car_root_reachability"
        )
        self.assertIn("no subset the pinned root reaches names them", step.detail)
        self.assertIn("does not claim", step.detail)

    def test_it_contributes_no_header(self) -> None:
        """Not merely reported: an unreachable block must not become anchor data."""

        truth = self.derive_archive("orphan2", orphan_blocks=2)
        beyond = self.headers[-1].slot

        self.assertFalse(truth.verified)
        self.assertEqual(truth.headers, {})
        self.assertIsNone(truth.header_for(beyond + 1))
        self.assertIsNone(truth.header_for(beyond + 2))

    def test_the_same_archive_without_the_orphan_verifies(self) -> None:
        """Assert the corpus. Otherwise the test above passes on any archive."""

        truth = self.derive_archive("clean")

        self.assertTrue(truth.verified, [s.detail for s in truth.failures])
        self.assertEqual(len(truth.headers), len(self.epoch.headers))


class TheRootMustReachEverythingTheDerivationRead(ReachabilityTestCase):
    """The three directions an orphan block does not cover.

    An orphan is the file reaching further than the root. These are the root
    reaching further than the file, the root naming a subset that is not there,
    and a root that is present and content-addressed and still names nothing.
    """

    def test_a_root_that_is_not_an_epoch_node_reaches_nothing(self) -> None:
        """Present, hashing correctly, and naming no subsets is not enough.

        `car_root_cid` and `car_root_block_present` both pass here: the archive
        really does declare this root and really does contain it. What it is not
        is the node that names the epoch's subsets.
        """

        truth = self.derive_archive("block-root", root_is_a_block=True)

        self.assertFalse(truth.verified)
        self.assertEqual(self.failed(truth), {"car_root_reachability"})
        step = next(
            item for item in truth.trust_chain if item.step == "car_root_reachability"
        )
        self.assertIn("is not an epoch node", step.detail)

    def test_a_root_naming_a_subset_that_is_not_there_is_refused(self) -> None:
        truth = self.derive_archive("phantom-subset", phantom_subsets=1)

        self.assertFalse(truth.verified)
        self.assertEqual(self.failed(truth), {"car_root_reachability"})
        step = next(
            item for item in truth.trust_chain if item.step == "car_root_reachability"
        )
        self.assertIn("this archive does not contain", step.detail)

    def test_a_block_the_root_names_but_the_pass_never_read_is_refused(self) -> None:
        """The hole in the pass, which silently dropping would hide."""

        truth = self.derive_archive("phantom-block", phantom_blocks=2)

        self.assertFalse(truth.verified)
        self.assertEqual(self.failed(truth), {"car_root_reachability"})
        step = next(
            item for item in truth.trust_chain if item.step == "car_root_reachability"
        )
        self.assertIn("the derivation never", step.detail)
        self.assertIn("2 block(s)", step.detail)

    def test_a_subset_that_is_not_shaped_like_one_stops_the_pass(self) -> None:
        """It raises rather than yielding no links.

        Returning an empty tuple would make every block under that subset
        unreachable and fail the run for the wrong reason -- reported as an
        archive that contains blocks it does not claim, when what actually
        happened is that the pinned schema no longer describes the file.
        """

        truth = self.derive_archive("malformed", malformed_subset=True)

        self.assertFalse(truth.verified)
        self.assertEqual(self.failed(truth), {"extraction"})
        step = next(item for item in truth.trust_chain if item.step == "extraction")
        self.assertIn("subset node", step.detail)
        self.assertIn("does not carry a list of links", step.detail)


class TheStructureIsRecordedInOnePassTests(ReachabilityTestCase):
    def test_the_extractor_reports_the_edges_it_passed_over(self) -> None:
        extractor = CarBlockHeaderExtractor(
            source_commit=self.epoch.spec.source_commit
        )
        data, root = build_archive(self.headers, epoch=self.epoch.spec.epoch)
        path = self.tmp_path / "edges.car"
        path.write_bytes(data)
        spec = dataclasses.replace(
            self.epoch.spec,
            car_sha256=hashlib.sha256(data).hexdigest(),
            car_root_cid=root.encode(),
        )

        derive_ground_truth(
            path,
            spec=spec,
            extractor=extractor,
            evidence=EvidenceStore(self.tmp_path / "edges-evidence"),
        )
        structure = extractor.structure

        self.assertEqual(list(structure.epoch_subsets), [root])
        # Two subsets, both carrying blocks: one would never exercise the choice.
        subsets = structure.epoch_subsets[root]
        self.assertEqual(len(subsets), 2)
        for subset in subsets:
            with self.subTest(subset=subset.encode()):
                self.assertGreater(len(structure.subset_blocks[subset]), 0)
        named = [cid for subset in subsets for cid in structure.subset_blocks[subset]]
        self.assertEqual(sorted(named, key=str), sorted(structure.block_slots, key=str))

    def test_the_fixture_epoch_is_two_subsets_deep(self) -> None:
        """The fixture must have the shape the archive has, or it hides defects.

        `build_simulated_epoch` linked Epoch straight to Block until this branch,
        so every test that thought it was reading a published-shaped archive was
        reading one a published archive has never looked like.
        """

        from slot_audit.car import iter_car_blocks, read_car_header

        path = self.tmp_path / "fixture.car"
        path.write_bytes(self.epoch.car_bytes)
        with path.open("rb") as stream:
            read_car_header(stream)
            kinds = [
                node[0]
                for node in (section.decode() for section in iter_car_blocks(stream))
                if isinstance(node, list) and node
            ]

        self.assertEqual(kinds.count(4), 1, "exactly one epoch node")
        self.assertEqual(kinds.count(3), 2, "two subset nodes")
        self.assertEqual(kinds.count(2), len(self.headers))

    def test_the_fixture_epoch_NAMES_its_subsets_rather_than_merely_holding_them(
        self,
    ) -> None:
        """Presence is not membership, and the test above only had presence.

        Owed since `8e2af5c`, where the reviewer found it. The counts above are
        satisfied by an archive whose epoch node links STRAIGHT TO BLOCKS with
        the two subset nodes still emitted alongside -- one epoch, two subsets,
        one block per header, all three counts pass, and the shape is the pre-`2b`
        one `U21` exists to refuse. What the real archive is checked against is
        membership: `_reachability_failure` walks from the pinned root and asks
        what the epoch NAMES.

        The route to finding it is the part worth keeping. The mutation severing
        the subset layer killed 101 tests across eleven files and ZERO in this
        module, while a milder mutation killed nine here. **A severer mutation
        killing fewer of the tests that own the property is the signal** -- the
        module whose name matches the defect is the one to check first, not last.
        """

        from slot_audit.car import iter_car_blocks, read_car_header

        path = self.tmp_path / "fixture.car"
        path.write_bytes(self.epoch.car_bytes)

        epoch_node = None
        subset_cids = set()
        with path.open("rb") as stream:
            read_car_header(stream)
            for section in iter_car_blocks(stream):
                node = section.decode()
                if not (isinstance(node, list) and node):
                    continue
                if node[0] == 4:
                    epoch_node = node
                elif node[0] == 3:
                    subset_cids.add(section.cid.encode())

        self.assertIsNotNone(epoch_node, "no epoch node in the fixture")
        assert epoch_node is not None
        self.assertEqual(len(subset_cids), 2)

        named = {link.encode() for link in epoch_node[2]}

        # Equality, not containment. Containment passes for an epoch that names
        # its subsets AND links blocks directly beside them, which is the hybrid
        # the severing mutation would produce.
        self.assertEqual(
            named,
            subset_cids,
            "the epoch node must name exactly the subset nodes in the archive",
        )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
