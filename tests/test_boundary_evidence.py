"""The block before the epoch: separate evidence, separately asked for.

An archive of one epoch contains that epoch. The parent of its first block is in
the epoch before it, and no amount of care with the archive will put it there.
The derivation used to demand that row anyway, so a correct published archive
left the anchor unverified -- and the failure said ``predecessor_header_available``,
which reads as "the archive is deficient" rather than "you have not supplied the
one thing this archive cannot contain".

Two questions were wearing one gate, and they are now asked separately:

``ground_truth_full_epoch_coverage``
    does the archive establish presence, slot and parent for every scheduled
    position of its own epoch? This must be answerable from the archive alone.

``boundary_parent_verified``
    is the hash of the block before the epoch available, from evidence outside
    that archive, so the epoch's first hash link can be checked at all?

The second may not be answered by an audited provider. Both will supply the
missing hash on request, and using it would close the chain by making the anchor
depend on its own subject -- so that origin is a recognised value that
:class:`BoundaryEvidence` refuses to be constructed with.
"""

from __future__ import annotations

import dataclasses
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.assessment import GateStatus, RunResult
from slot_audit.continuity import LinkOutcome
from slot_audit.evidence import EvidenceStore, sha256_hex
from slot_audit.groundtruth import (
    ACCEPTED_DIGEST_PROVENANCE,
    BOUNDARY_BUNDLE_SCHEMA,
    BOUNDARY_ORIGIN_AUDITED_PROVIDER,
    BOUNDARY_ORIGIN_IN_ARCHIVE,
    BOUNDARY_ORIGIN_SEALED_BUNDLE,
    DIGEST_ABSENT,
    DIGEST_LOCALLY_MEASURED,
    BoundaryEvidence,
    CarBlockHeaderExtractor,
    ExtractorIdentity,
    GroundTruthError,
    derive_ground_truth,
    load_boundary_evidence,
)
from slot_audit.negative_controls import build_simulated_epoch

from .epoch_support import run_audit

EXTRACTOR = ExtractorIdentity(
    name="epoch-99-reader",
    version="test/1",
    source_commit="b" * 40,
    command="derive(epoch-99.car)",
    node_schema="slot-audit/oldfaithful-tuple-block-v1",
)


#: Published by Old Faithful; no epoch has a published SHA-256, which is why the
#: digest field is optional and this one is not.
OFFICIAL_EPOCH_99_ROOT = "bafyreiaeafkdrqruc56zdfirgqnnbw6btvnr3xm7yhteoedttbj2ses42e"


def _evidence(blockhash: str, *, slot: int, origin: str = BOUNDARY_ORIGIN_SEALED_BUNDLE):
    return BoundaryEvidence(
        slot=slot,
        blockhash=blockhash,
        origin=origin,
        artifact_name="epoch-99.car",
        # The officially published root of epoch 99, decoded from Old Faithful's
        # metadata.yaml. A real value even in a fixture, because the whole point
        # of this field is that it is a citation rather than a local computation.
        artifact_root_cid=OFFICIAL_EPOCH_99_ROOT,
        extractor=EXTRACTOR,
        note="last block node of the preceding epoch's archive",
    )


class WhatMayCountAsBoundaryEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.epoch = build_simulated_epoch()
        self.hash = self.epoch.predecessor.blockhash
        self.slot = self.epoch.predecessor.slot

    def test_an_audited_provider_is_refused_by_name(self) -> None:
        """The prohibition is a value, not a comment.

        Leaving this origin unnamed would mean an operator holding only a
        provider's answer picks whichever label passes.
        """

        with self.assertRaisesRegex(GroundTruthError, "may not come from an audited provider"):
            _evidence(self.hash, slot=self.slot, origin=BOUNDARY_ORIGIN_AUDITED_PROVIDER)

    def test_an_unrecognised_origin_is_refused(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "is not one of"):
            _evidence(self.hash, slot=self.slot, origin="somebody_told_me")

    def test_evidence_must_name_the_artifact_it_came_from(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "must name the artifact"):
            dataclasses.replace(_evidence(self.hash, slot=self.slot), artifact_name="")

    def test_evidence_must_carry_that_artifact_s_digest(self) -> None:
        """Without it the record asserts a hash on its own say-so."""

        for digest in ("", "not-hex" + "0" * 57, "0" * 63):
            with self.subTest(digest=digest), self.assertRaisesRegex(GroundTruthError, "sha256"):
                dataclasses.replace(_evidence(self.hash, slot=self.slot), artifact_sha256=digest)

    def test_evidence_must_record_a_pinned_extractor(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "pinned extractor"):
            dataclasses.replace(
                _evidence(self.hash, slot=self.slot),
                extractor=dataclasses.replace(EXTRACTOR, source_commit=""),
            )

    def test_a_hash_that_is_not_a_blockhash_is_refused(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "32-byte base58"):
            _evidence("not-a-hash", slot=self.slot)


class SealedBundleTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch()

    def _write(self, **overrides: object) -> Path:
        payload = {
            "schema": BOUNDARY_BUNDLE_SCHEMA,
            "slot": self.epoch.predecessor.slot,
            "blockhash": self.epoch.predecessor.blockhash,
            "origin": BOUNDARY_ORIGIN_SEALED_BUNDLE,
            "artifact_name": "epoch-99.car",
            "artifact_root_cid": OFFICIAL_EPOCH_99_ROOT,
            "extractor": {
                "name": EXTRACTOR.name,
                "version": EXTRACTOR.version,
                "source_commit": EXTRACTOR.source_commit,
                "command": EXTRACTOR.command,
                "node_schema": EXTRACTOR.node_schema,
                "derived_fields": [],
            },
            "note": "written by this test",
        }
        payload.update(overrides)
        path = self.tmp_path / "boundary.json"
        path.write_text(json.dumps(payload), encoding="utf-8")
        return path

    def test_a_complete_bundle_round_trips(self) -> None:
        boundary = load_boundary_evidence(self._write())

        self.assertEqual(boundary.slot, self.epoch.predecessor.slot)
        self.assertEqual(boundary.blockhash, self.epoch.predecessor.blockhash)
        self.assertEqual(boundary.origin, BOUNDARY_ORIGIN_SEALED_BUNDLE)
        self.assertEqual(boundary.extractor.source_commit, EXTRACTOR.source_commit)

    def test_a_bundle_declaring_another_schema_is_refused(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "declares schema"):
            load_boundary_evidence(self._write(schema="something/else"))

    def test_a_bundle_missing_a_field_is_refused(self) -> None:
        path = self._write()
        payload = json.loads(path.read_text())
        del payload["artifact_root_cid"]
        path.write_text(json.dumps(payload), encoding="utf-8")

        with self.assertRaisesRegex(GroundTruthError, "is missing artifact_root_cid"):
            load_boundary_evidence(path)

    def test_a_bundle_with_no_archive_digest_is_accepted(self) -> None:
        """Absent is the honest value, and it is the value epoch 99 has.

        Old Faithful publishes no SHA-256 for any epoch. Requiring one would
        leave two ways to satisfy the field: download 56.5 GB for a number with
        no external authority -- reproducing on epoch 99 the exact gap `L2`
        leaves open on epoch 100 -- or write something that is not that file's
        digest.
        """

        boundary = load_boundary_evidence(self._write())

        self.assertIsNone(boundary.artifact_sha256)
        self.assertEqual(boundary.artifact_sha256_provenance, DIGEST_ABSENT)
        self.assertEqual(boundary.artifact_root_cid, OFFICIAL_EPOCH_99_ROOT)

    def test_a_digest_without_its_provenance_is_refused(self) -> None:
        """"Locally measured" is a field, not a note a reader may skim past."""

        with self.assertRaisesRegex(GroundTruthError, "disagree"):
            load_boundary_evidence(self._write(artifact_sha256="c" * 64))

    def test_a_provenance_without_its_digest_is_refused(self) -> None:
        """The other direction: a measurement nobody made."""

        with self.assertRaisesRegex(GroundTruthError, "disagree"):
            load_boundary_evidence(
                self._write(artifact_sha256_provenance=DIGEST_LOCALLY_MEASURED)
            )

    def test_a_locally_measured_digest_is_carried_with_its_marker(self) -> None:
        boundary = load_boundary_evidence(
            self._write(
                artifact_sha256="c" * 64,
                artifact_sha256_provenance=DIGEST_LOCALLY_MEASURED,
            )
        )

        self.assertEqual(boundary.artifact_sha256, "c" * 64)
        self.assertEqual(
            boundary.artifact_sha256_provenance, DIGEST_LOCALLY_MEASURED
        )
        self.assertIn("locally_measured", boundary.to_payload()["artifact_sha256_provenance"])

    def test_there_is_no_way_to_say_a_digest_was_published(self) -> None:
        """No epoch has one, so a vocabulary entry naming that would have no
        honest use. It is added on the day one exists, not before."""

        self.assertEqual(
            set(ACCEPTED_DIGEST_PROVENANCE),
            {DIGEST_ABSENT, DIGEST_LOCALLY_MEASURED},
        )
        for invented in ("published", "official", "verified"):
            with self.subTest(value=invented):
                with self.assertRaisesRegex(GroundTruthError, "not one of"):
                    load_boundary_evidence(
                        self._write(
                            artifact_sha256="c" * 64,
                            artifact_sha256_provenance=invented,
                        )
                    )

    def test_a_root_cid_this_reader_cannot_check_is_refused(self) -> None:
        """The lock has to be one the walk can actually turn.

        Both refusals come from `Cid.decode`: one for a string that is not a CID
        at all, one for a CID whose multihash cannot be checked against bytes.
        The second is the `rewards` sentinel `U13` was about -- a real CID that
        appears in every published block node, decodable and unverifiable -- so
        it is exactly the value someone might paste in believing it valid.
        """

        from slot_audit.car import RAW_CODEC, Cid

        unverifiable = Cid(1, RAW_CODEC, 0x00, b"").encode()

        for value in ("not-a-cid", unverifiable):
            with self.subTest(root=value):
                with self.assertRaisesRegex(
                    GroundTruthError, "not a CID this reader can read"
                ):
                    load_boundary_evidence(self._write(artifact_root_cid=value))

    def test_a_digest_of_the_wrong_shape_is_refused(self) -> None:
        """Optional does not mean unchecked. When a digest is stated it must be
        a digest, and both fields that can carry one are held to it."""

        for field in ("artifact_sha256", "bundle_sha256"):
            for bad in ("c" * 63, "c" * 65, "C" * 64, "z" * 64):
                with self.subTest(field=field, value=bad[:8]):
                    overrides = {field: bad}
                    if field == "artifact_sha256":
                        overrides["artifact_sha256_provenance"] = DIGEST_LOCALLY_MEASURED
                    with self.assertRaisesRegex(
                        GroundTruthError, f"{field} must be 64 lowercase hex"
                    ):
                        load_boundary_evidence(self._write(**overrides))

    def test_a_well_formed_digest_is_accepted_in_either_field(self) -> None:
        """Assert the corpus: a check that refused everything would pass above."""

        boundary = load_boundary_evidence(
            self._write(
                artifact_sha256="c" * 64,
                artifact_sha256_provenance=DIGEST_LOCALLY_MEASURED,
                bundle_sha256="d" * 64,
            )
        )

        self.assertEqual(boundary.artifact_sha256, "c" * 64)
        self.assertEqual(boundary.bundle_sha256, "d" * 64)

    def test_a_bundle_claiming_a_provider_origin_is_refused(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "audited provider"):
            load_boundary_evidence(self._write(origin=BOUNDARY_ORIGIN_AUDITED_PROVIDER))

    def test_a_missing_bundle_is_a_clean_error(self) -> None:
        with self.assertRaisesRegex(GroundTruthError, "was not found"):
            load_boundary_evidence(self.tmp_path / "absent.json")


class DerivationWithBoundaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch(include_boundary_row=False)
        self.car = self.tmp_path / "epoch.car"
        self.car.write_bytes(self.epoch.car_bytes)

    def derive(self, boundary: BoundaryEvidence | None):
        return derive_ground_truth(
            self.car,
            spec=self.epoch.spec,
            extractor=CarBlockHeaderExtractor(source_commit=self.epoch.spec.source_commit),
            boundary=boundary,
            evidence=EvidenceStore(self.tmp_path / f"evidence-{id(boundary)}"),
        )

    def test_without_evidence_the_epoch_still_verifies_and_the_boundary_is_absent(self) -> None:
        truth = self.derive(None)

        self.assertTrue(truth.verified)
        self.assertIsNone(truth.boundary)
        self.assertEqual(truth.produced_count, self.epoch.spec.produced_blocks)

    def test_evidence_for_the_wrong_slot_refuses_the_anchor(self) -> None:
        boundary = _evidence(self.epoch.predecessor.blockhash, slot=self.epoch.spec.first_slot)

        truth = self.derive(boundary)

        self.assertFalse(truth.verified)
        self.assertEqual(
            {step.step for step in truth.failures}, {"boundary_evidence_consistent"}
        )

    def test_correct_evidence_is_carried_with_its_provenance(self) -> None:
        boundary = _evidence(
            self.epoch.predecessor.blockhash, slot=self.epoch.predecessor.slot
        )

        truth = self.derive(boundary)

        self.assertTrue(truth.verified)
        self.assertIsNotNone(truth.boundary)
        self.assertEqual(truth.boundary.blockhash, self.epoch.predecessor.blockhash)
        self.assertEqual(truth.boundary.origin, BOUNDARY_ORIGIN_SEALED_BUNDLE)
        self.assertEqual(truth.boundary.artifact_name, "epoch-99.car")
        self.assertIn("boundary", truth.to_payload())

    def test_the_first_block_still_states_no_previous_blockhash(self) -> None:
        """Supplying the boundary must not be written back into the header.

        Filling it in would make the anchor's own chain check compare a value
        against the value it was filled from, which is the tautology this branch
        is trying not to add a second instance of.
        """

        boundary = _evidence(
            self.epoch.predecessor.blockhash, slot=self.epoch.predecessor.slot
        )

        truth = self.derive(boundary)

        first = min(truth.headers)
        self.assertIsNone(truth.headers[first].previous_blockhash)
        self.assertEqual(truth.headers[first].parent_slot, boundary.slot)


class BoundaryDisagreementTests(unittest.TestCase):
    """An archive that does carry the row, against evidence that disagrees."""

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch()
        self.car = self.tmp_path / "epoch.car"
        self.car.write_bytes(self.epoch.car_bytes)

    def derive(self, boundary: BoundaryEvidence | None):
        return derive_ground_truth(
            self.car,
            spec=self.epoch.spec,
            extractor=CarBlockHeaderExtractor(source_commit=self.epoch.spec.source_commit),
            boundary=boundary,
            evidence=EvidenceStore(self.tmp_path / f"evidence-{id(boundary)}"),
        )

    def test_the_archive_s_own_row_becomes_evidence_when_nothing_else_is_given(self) -> None:
        truth = self.derive(None)

        self.assertTrue(truth.verified)
        self.assertEqual(truth.boundary.origin, BOUNDARY_ORIGIN_IN_ARCHIVE)
        self.assertEqual(truth.boundary.blockhash, self.epoch.predecessor.blockhash)
        self.assertEqual(truth.boundary.artifact_sha256, self.epoch.spec.car_sha256)

    def test_agreement_keeps_the_stronger_provenance(self) -> None:
        boundary = _evidence(
            self.epoch.predecessor.blockhash, slot=self.epoch.predecessor.slot
        )

        truth = self.derive(boundary)

        self.assertTrue(truth.verified)
        self.assertEqual(truth.boundary.origin, BOUNDARY_ORIGIN_SEALED_BUNDLE)
        self.assertEqual(truth.boundary.artifact_name, "epoch-99.car")

    def test_disagreement_refuses_the_anchor(self) -> None:
        """Absence is not a failure; contradiction is."""

        wrong = _evidence(
            self.epoch.headers[self.epoch.produced_slots[3]].blockhash,
            slot=self.epoch.predecessor.slot,
        )

        truth = self.derive(wrong)

        self.assertFalse(truth.verified)
        self.assertEqual(
            {step.step for step in truth.failures}, {"boundary_evidence_consistent"}
        )
        self.assertIn("but the supplied evidence gives", truth.failures[0].detail)


class BoundaryThroughTheWholeRunTests(unittest.IsolatedAsyncioTestCase):
    """The acceptance conditions, driven through ``run_epoch_audit`` itself."""

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch(include_boundary_row=False)

    def gate(self, run, gate_id: str):
        return next(gate for gate in run.assessment.gates if gate.gate_id == gate_id)

    async def test_an_archive_without_the_boundary_still_covers_its_epoch(self) -> None:
        run = await run_audit(directory=self.tmp_path / "a", epoch=self.epoch)

        self.assertIs(self.gate(run, "ground_truth_full_epoch_coverage").status, GateStatus.PASS)

    async def test_no_evidence_reports_the_boundary_unavailable_and_blocks(self) -> None:
        run = await run_audit(directory=self.tmp_path / "b", epoch=self.epoch)

        gate = self.gate(run, "boundary_parent_verified")
        self.assertIs(gate.status, GateStatus.FAIL)

    async def test_a_missing_boundary_is_a_failure_not_an_unevaluated_gate(self) -> None:
        """The first place the third status could be misapplied, and must not be.

        `NOT_EVALUATED` is for a gate whose input was never produced because an
        earlier decision made producing it moot. An absent boundary is the
        opposite: the input was required and is missing, and the run still claims
        a hash link at every produced block including the first. Unevaluated here
        would let a run conclude having never examined the boundary.
        """

        run = await run_audit(directory=self.tmp_path / "unevaluated", epoch=self.epoch)
        gate = self.gate(run, "boundary_parent_verified")

        self.assertIs(gate.status, GateStatus.FAIL)
        self.assertIsNot(gate.status, GateStatus.NOT_EVALUATED)
        self.assertTrue(gate.evaluated)
        # It blames the gate, in the list whose key says failed.
        self.assertIn("boundary_parent_verified", run.conclusion.blocked_by)
        self.assertNotIn("boundary_parent_verified", run.conclusion.not_evaluated)
        self.assertIn("boundary unavailable", gate.detail)
        self.assertIn("no predecessor was invented", gate.detail)
        self.assertIs(run.conclusion.result, RunResult.NO_CONCLUSION)
        self.assertIn("boundary_parent_verified", run.conclusion.blocked_by)

    async def test_correct_evidence_passes_the_gate_and_checks_the_first_link(self) -> None:
        boundary = _evidence(
            self.epoch.predecessor.blockhash, slot=self.epoch.predecessor.slot
        )

        run = await run_audit(directory=self.tmp_path / "c", epoch=self.epoch, boundary=boundary)

        self.assertIs(self.gate(run, "boundary_parent_verified").status, GateStatus.PASS)
        first = self.epoch.produced_slots[0]
        provider_links = [
            link
            for result in run.continuity
            if result.population.startswith("provider_chain:")
            for link in result.links
            if link.slot == first
        ]
        self.assertTrue(provider_links, "the epoch's first link was never examined")
        for link in provider_links:
            self.assertIs(link.outcome, LinkOutcome.OK)
            self.assertEqual(link.parent_blockhash, self.epoch.predecessor.blockhash)

    async def test_a_wrong_boundary_hash_is_caught_at_the_first_link(self) -> None:
        """Acceptance condition four: bad evidence must not pass quietly."""

        wrong = _evidence(
            self.epoch.headers[self.epoch.produced_slots[5]].blockhash,
            slot=self.epoch.predecessor.slot,
        )

        run = await run_audit(directory=self.tmp_path / "d", epoch=self.epoch, boundary=wrong)

        first = self.epoch.produced_slots[0]
        mismatches = [
            link
            for result in run.continuity
            if result.population.startswith("provider_chain:")
            for link in result.mismatches
            if link.slot == first
        ]
        self.assertTrue(mismatches, "a wrong boundary hash produced no mismatch")
        self.assertIs(run.conclusion.result, RunResult.NO_CONCLUSION)


    async def test_a_finding_on_the_first_block_carries_the_boundary_and_says_so(self) -> None:
        """The value is usable; the provenance must not be laundered.

        A finding at the epoch's first produced block has a previousBlockhash
        only because boundary evidence supplied it. Attributing that to the CAR
        would put a correct value behind a wrong source, and the finding would
        then claim to be re-performable from an archive that does not contain it.
        """

        from slot_audit.negative_controls import LedgerDefects

        boundary = _evidence(
            self.epoch.predecessor.blockhash, slot=self.epoch.predecessor.slot
        )
        first = self.epoch.produced_slots[0]

        run = await run_audit(
            directory=self.tmp_path / "f",
            epoch=self.epoch,
            boundary=boundary,
            defects={"control-a": LedgerDefects(dropped_slots=frozenset({first}))},
        )

        finding = next(item for item in run.findings if item.slot == first)
        self.assertEqual(finding.previous_blockhash, self.epoch.predecessor.blockhash)
        self.assertIn("boundary_evidence:", finding.source)
        self.assertIn(BOUNDARY_ORIGIN_SEALED_BUNDLE, finding.source)
        self.assertTrue(finding.evidence)
        self.assertTrue(finding.complete)

    async def test_without_the_boundary_that_position_is_indeterminate_not_a_crash(
        self,
    ) -> None:
        """A defect this branch uncovered rather than introduced.

        ``BlockFinding`` has always refused a null previousBlockhash and told the
        caller to record an indeterminate matter instead. Nothing did, because
        until the node shape was measured the field could never be null. It can
        be now, and a hole at the epoch's first block used to end the run with
        ``AuditError`` rather than a recorded indeterminate.
        """

        from slot_audit.negative_controls import LedgerDefects

        first = self.epoch.produced_slots[0]

        run = await run_audit(
            directory=self.tmp_path / "g",
            epoch=self.epoch,
            defects={"control-a": LedgerDefects(dropped_slots=frozenset({first}))},
        )

        self.assertEqual([item for item in run.findings if item.slot == first], [])
        reasons = [item.reason for item in run.indeterminate if item.slot == first]
        self.assertTrue(
            any("outside this archive" in reason for reason in reasons),
            f"the boundary was not named as the reason; got {reasons}",
        )
        self.assertTrue(
            any("no boundary evidence was supplied" in reason for reason in reasons)
        )
        self.assertIs(run.conclusion.result, RunResult.NO_CONCLUSION)

    async def test_the_anchor_s_own_first_link_is_unverifiable_not_broken(self) -> None:
        """The archive states no previousBlockhash there, so nothing is claimed."""

        boundary = _evidence(
            self.epoch.predecessor.blockhash, slot=self.epoch.predecessor.slot
        )

        run = await run_audit(directory=self.tmp_path / "e", epoch=self.epoch, boundary=boundary)

        anchor = next(
            result for result in run.continuity if result.population.startswith("anchor_chain::")
        )
        first = self.epoch.produced_slots[0]
        link = next(link for link in anchor.links if link.slot == first)
        self.assertIs(link.outcome, LinkOutcome.PREVIOUS_BLOCKHASH_UNAVAILABLE)
        self.assertEqual(anchor.mismatches, ())


class BoundaryEvidenceIsSealedTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_the_boundary_and_its_provenance_reach_the_evidence(self) -> None:
        epoch = build_simulated_epoch(include_boundary_row=False)
        boundary = _evidence(epoch.predecessor.blockhash, slot=epoch.predecessor.slot)

        run = await run_audit(directory=self.tmp_path / "run", epoch=epoch, boundary=boundary)

        payload = run.ground_truth.to_payload()
        self.assertTrue(payload["boundary_available"])
        self.assertEqual(payload["boundary"]["origin"], BOUNDARY_ORIGIN_SEALED_BUNDLE)
        # The lock that reaches the evidence is the published root CID. The
        # archive digest is absent and says so, which is the honest record for an
        # archive nobody has hashed -- and it is sealed as absent rather than
        # omitted, so a reader cannot mistake a missing field for a lost one.
        self.assertEqual(
            payload["boundary"]["artifact_root_cid"], OFFICIAL_EPOCH_99_ROOT
        )
        self.assertIsNone(payload["boundary"]["artifact_sha256"])
        self.assertEqual(
            payload["boundary"]["artifact_sha256_provenance"], DIGEST_ABSENT
        )
        self.assertEqual(
            payload["boundary"]["extractor"]["source_commit"], EXTRACTOR.source_commit
        )
        derivation = next(
            path
            for path in (self.tmp_path / "run").rglob("*derivation.json")
            if path.is_file()
        )
        recorded = json.loads(derivation.read_text())
        self.assertEqual(recorded["boundary"]["blockhash"], epoch.predecessor.blockhash)
        self.assertEqual(len(sha256_hex(derivation.read_bytes())), 64)


class TheClaimDecidesWhetherTheBoundaryMayBeMissingTests(unittest.TestCase):
    """Why this gate is mandatory rather than advisory.

    Nothing about a boundary is inherently blocking. What blocks is the
    combination: the shipped configuration declares a *complete population* and
    validates hash links over *all produced blocks*, and the epoch's first link
    has one end outside the archive. Concluding without the boundary would then
    report a complete chain of which one link was never examined.

    These assertions exist so that narrowing the claim and leaving the gate
    mandatory -- or widening it and making the gate advisory -- cannot happen
    quietly in separate commits.
    """

    def setUp(self) -> None:
        import yaml

        self.config = yaml.safe_load(
            (Path(__file__).resolve().parents[1] / "config.epoch-100.yaml").read_text()
        )

    def test_the_shipped_configuration_claims_a_complete_population(self) -> None:
        self.assertIn("Every scheduled slot position", self.config["population"]["definition"])
        self.assertIn("Complete population, not a sample", self.config["population"]["description"])

    def test_it_validates_hash_links_over_every_produced_block(self) -> None:
        self.assertEqual(
            self.config["continuity"]["hash_link_validation_population"], "all_produced_blocks"
        )

    def test_so_the_boundary_gate_is_mandatory(self) -> None:
        from slot_audit.assessment import GATE_REGISTRY, MANDATORY_GATES

        self.assertIn("boundary_parent_verified", MANDATORY_GATES)
        spec = next(
            item for item in GATE_REGISTRY if item.gate_id == "boundary_parent_verified"
        )
        self.assertTrue(spec.mandatory)
        self.assertIn("claims a complete chain", spec.rationale)

    def test_and_the_shipped_configuration_now_supplies_one(self) -> None:
        """It did not, and that was `L11`: the run could not conclude at all.

        The value is a sentinel and not a path, because what it names is a
        resource inside the installed package rather than a file an operator has
        to have. The run does not read it as a claim -- it walks it from epoch
        99's officially published root, which is pinned in code rather than in
        the file, so the bundle is never checked against itself.
        """

        from slot_audit.groundtruth import PACKAGED_BOUNDARY_BUNDLE

        self.assertEqual(
            self.config["ground_truth"]["boundary_bundle_path"],
            PACKAGED_BOUNDARY_BUNDLE,
        )
        self.assertEqual(self.config["ground_truth"]["predecessor_boundary_slot"], 43_199_999)

    def test_the_shipped_bundle_walks_to_the_slot_the_config_names(self) -> None:
        """The config and the artifact must agree about which slot this is for.

        A bundle that walked to a different slot would satisfy every check in the
        walker and still be evidence about the wrong boundary.
        """

        from slot_audit.groundtruth import packaged_boundary_bundle, walk_boundary_bundle

        with packaged_boundary_bundle() as artifact:
            walk = walk_boundary_bundle(artifact)

        self.assertEqual(
            walk.slot, self.config["ground_truth"]["predecessor_boundary_slot"]
        )
        self.assertEqual(walk.slot + 1, self.config["scope"]["first_slot"])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


class WhatTheSealedRecordSaysAboutTheArtifactTests(unittest.IsolatedAsyncioTestCase):
    """Which artifact answered, recorded where it outlives the run.

    **These three assertions exist because a sweep found nothing holding them.**
    The walk's guards protect a run: an unkilled mutation there means a bad bundle
    might pass. These protect what a reader believes six months later, when the run
    cannot be repeated and the archive may not be reachable -- and an unkilled
    mutation here is worse in kind, because a good run produces a record that
    cannot say which artifact supplied the hash, and nothing about the run looks
    wrong. Dropping the root CID from the source string, or either artifact field
    from the gate's metrics, left the whole suite green.

    The root CID specifically, and not the artifact's name: "derived from epoch
    99's bytes" and "derived from *this* epoch 99 archive" are different claims,
    and only the second survives a publisher reissuing a file under the same name.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch(include_boundary_row=False)
        self.boundary = _evidence(
            self.epoch.predecessor.blockhash, slot=self.epoch.predecessor.slot
        )

    async def run_with_a_finding_at_the_first_block(self):
        from slot_audit.negative_controls import LedgerDefects

        first = self.epoch.produced_slots[0]
        run = await run_audit(
            directory=self.tmp_path / "run",
            epoch=self.epoch,
            boundary=self.boundary,
            defects={"control-a": LedgerDefects(dropped_slots=frozenset({first}))},
        )
        return run, next(item for item in run.findings if item.slot == first)

    async def test_the_source_names_the_artifact_by_its_published_root(self) -> None:
        _, finding = await self.run_with_a_finding_at_the_first_block()

        # The composed form, not merely the presence of the parts: the root must
        # be attached to the artifact it identifies.
        self.assertIn(f"@{OFFICIAL_EPOCH_99_ROOT}", finding.source)
        self.assertIn(f"epoch-99.car@{OFFICIAL_EPOCH_99_ROOT}", finding.source)

    async def test_the_gate_metrics_name_the_artifact_root_cid(self) -> None:
        run, _ = await self.run_with_a_finding_at_the_first_block()

        gate = run.assessment.gate("boundary_parent_verified")
        self.assertEqual(gate.metrics["boundary_artifact_root_cid"], OFFICIAL_EPOCH_99_ROOT)
        self.assertEqual(gate.metrics["boundary_artifact"], "epoch-99.car")

    async def test_the_gate_metrics_carry_the_bundle_digest_field(self) -> None:
        """Present even when there is no bundle file, and saying so.

        A field that vanishes when it has no value is indistinguishable from a
        field somebody forgot, which is the same rule the absent archive digest
        follows.
        """

        run, _ = await self.run_with_a_finding_at_the_first_block()

        gate = run.assessment.gate("boundary_parent_verified")
        self.assertIn("boundary_bundle_sha256", gate.metrics)
        self.assertEqual(gate.metrics["boundary_bundle_sha256"], "None")
