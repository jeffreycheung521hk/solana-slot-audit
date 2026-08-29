"""A derivation that failed must leave a record of having failed.

`derive_ground_truth` has fourteen ways to stop early and used to retain nothing
on any of them. That was not an oversight in one branch: the retention lived
after the last check had already passed, and `_unverified` was never given the
evidence store, so a failed derivation *could not* have retained anything. The
reasons reached `result.json`, which a human reads, and nothing at all reached
the artifact replay reconstructs from -- so a fail-closed instrument sealed a
conclusion it could not re-perform.

Retention is now a single funnel outside the function that returns. These tests
hold two things: that every failure path retains, and that what it retains
distinguishes one failure from another.

The second matters more than it looks. Every failed derivation writes a zero-row
records file, so those files are byte-identical and their digests are a constant;
an integrity assertion against them is constant-against-constant and establishes
nothing. What carries information is the trust chain in the derivation record.
"""

from __future__ import annotations

import dataclasses
import json
import os
import shutil
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.car import CarBlock, encode_car
from slot_audit.evidence import EvidenceStore, sha256_hex
from slot_audit.groundtruth import (
    CarBlockHeaderExtractor,
    derive_ground_truth,
)
from slot_audit.negative_controls import build_simulated_epoch


def _car_with_a_corrupt_first_section(epoch) -> bytes:
    """A CAR whose first section does not hash to the CID addressing it.

    Built rather than byte-flipped so the corruption lands on the *first*
    section deterministically: `iter_car_blocks` refuses it before the extractor
    is handed anything, which is the case under test.
    """

    import io

    from slot_audit.car import cbor_encode, iter_car_blocks, read_car_header

    stream = io.BytesIO(epoch.car_bytes)
    header = read_car_header(stream)
    blocks = list(iter_car_blocks(stream, verify=True))
    first = blocks[0]
    # Same CID, different bytes: the section is addressed by something it is not.
    blocks[0] = CarBlock(cid=first.cid, data=cbor_encode([9, 9, 9]))
    return encode_car(list(header.roots), blocks)


class DerivationRecordTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.epoch = build_simulated_epoch()
        self.car_path = self.tmp_path / "epoch.car"
        self.car_path.write_bytes(self.epoch.car_bytes)

    def derive(self, *, name: str, spec=None, path=None, commit=None):
        """Derive into a fresh store and hand back the retained record."""

        spec = spec or self.epoch.spec
        store = EvidenceStore(self.tmp_path / name)
        truth = derive_ground_truth(
            self.car_path if path is None else path,
            spec=spec,
            extractor=CarBlockHeaderExtractor(
                source_commit=commit or spec.source_commit
            ),
            evidence=store,
        )
        artifacts = store.root / "artifacts"
        record_path = artifacts / f"ground-truth-epoch-{spec.epoch}-derivation.json"
        rows_path = artifacts / f"ground-truth-epoch-{spec.epoch}.jsonl"
        return truth, json.loads(record_path.read_text("utf-8")), rows_path


class EveryFailurePathRetainsTests(DerivationRecordTestCase):
    def test_a_missing_archive_still_leaves_a_record(self) -> None:
        truth, record, rows = self.derive(
            name="missing", path=self.tmp_path / "absent.car"
        )

        self.assertFalse(truth.verified)
        self.assertTrue(rows.is_file())
        self.assertFalse(record["verified"])
        self.assertEqual(
            [step["step"] for step in record["trust_chain"] if not step["passed"]],
            ["car_present"],
        )

    def test_a_wrong_digest_still_leaves_a_record(self) -> None:
        wrong = dataclasses.replace(self.epoch.spec, car_sha256="0" * 64)

        truth, record, _rows = self.derive(name="digest", spec=wrong)

        self.assertFalse(truth.verified)
        self.assertFalse(record["verified"])
        self.assertEqual(
            [step["step"] for step in record["trust_chain"] if not step["passed"]],
            ["car_sha256"],
        )

    def test_an_unpinned_extractor_still_leaves_a_record(self) -> None:
        truth, record, _rows = self.derive(name="commit", commit="d" * 40)

        self.assertFalse(truth.verified)
        self.assertFalse(record["verified"])
        self.assertEqual(
            [step["step"] for step in record["trust_chain"] if not step["passed"]],
            ["extractor_pinned"],
        )


class TheRecordDistinguishesOneFailureFromAnotherTests(DerivationRecordTestCase):
    """The point of the branch, and the reason the chain is in the record."""

    def test_the_zero_row_files_are_identical_so_they_prove_nothing(self) -> None:
        """Asserted, not assumed: it is why the chain has to carry the difference."""

        _t1, _r1, rows_a = self.derive(name="a", path=self.tmp_path / "absent.car")
        _t2, _r2, rows_b = self.derive(
            name="b", spec=dataclasses.replace(self.epoch.spec, car_sha256="0" * 64)
        )

        self.assertEqual(rows_a.read_bytes(), b"")
        self.assertEqual(rows_a.read_bytes(), rows_b.read_bytes())

    def test_but_the_records_differ_in_the_chain(self) -> None:
        _t1, record_a, _a = self.derive(name="a", path=self.tmp_path / "absent.car")
        _t2, record_b, _b = self.derive(
            name="b", spec=dataclasses.replace(self.epoch.spec, car_sha256="0" * 64)
        )

        failed_a = [s["step"] for s in record_a["trust_chain"] if not s["passed"]]
        failed_b = [s["step"] for s in record_b["trust_chain"] if not s["passed"]]

        self.assertNotEqual(failed_a, failed_b)
        self.assertEqual(failed_a, ["car_present"])
        self.assertEqual(failed_b, ["car_sha256"])


class TheRecordCountsWhatItWroteTests(DerivationRecordTestCase):
    def test_the_row_count_matches_the_file_without_a_boundary_row(self) -> None:
        """The over-count, and the case every published archive is in.

        `len(headers) + 1` assumed a predecessor row that a single-epoch archive
        cannot contain, so the record claimed one row more than the file held.
        """

        epoch = build_simulated_epoch(include_boundary_row=False)
        path = self.tmp_path / "no-boundary.car"
        path.write_bytes(epoch.car_bytes)

        truth, record, rows = self.derive(
            name="nb", spec=epoch.spec, path=path
        )

        lines = [line for line in rows.read_text("utf-8").splitlines() if line.strip()]
        self.assertTrue(truth.verified)
        self.assertEqual(record["derived_row_count"], len(lines))
        self.assertEqual(record["filtered_predecessor_rows"], 0)
        self.assertEqual(record["derived_row_count"], len(epoch.headers))

    def test_the_row_count_matches_the_file_with_a_boundary_row(self) -> None:
        """The other half: the count must not be short when the row is there."""

        truth, record, rows = self.derive(name="wb")

        lines = [line for line in rows.read_text("utf-8").splitlines() if line.strip()]
        self.assertTrue(truth.verified)
        self.assertEqual(record["derived_row_count"], len(lines))
        self.assertEqual(record["filtered_predecessor_rows"], 1)
        self.assertEqual(record["derived_row_count"], len(self.epoch.headers) + 1)


class TheRecordSaysWhatTheExtractorSawTests(DerivationRecordTestCase):
    def test_the_census_reaches_the_record(self) -> None:
        _truth, record, _rows = self.derive(name="census")
        census = record["extraction_census"]

        self.assertIsNotNone(census)
        self.assertGreater(census["nodes"], 0)
        self.assertGreater(census["entries_buffered_peak"], 0)
        # Block nodes and entry nodes both counted, by kind.
        self.assertIn("2", census["by_kind"])
        self.assertIn("1", census["by_kind"])
        self.assertEqual(census["by_kind"]["2"], len(self.epoch.headers) + 1)

    def test_a_derivation_that_never_extracted_says_so_rather_than_lying(self) -> None:
        _truth, record, _rows = self.derive(
            name="none", path=self.tmp_path / "absent.car"
        )

        self.assertIsNone(record["extraction_census"])
        self.assertIsNone(record["car_block_count"])

    def test_asked_and_read_nothing_is_not_the_same_as_never_asked(self) -> None:
        """`nodes: 0` and `null` look alike and mean opposite things.

        A derivation whose very first section fails its own CID check called the
        extractor and got nothing; a derivation that never opened the archive
        never called it. The boundary is whether ``extract()`` ran, not whether
        it read anything -- guarding retention on the node count would collapse
        the first case into the second, which is the ambiguity this record exists
        to remove.
        """

        corrupt = self.tmp_path / "first-section-corrupt.car"
        corrupt.write_bytes(_car_with_a_corrupt_first_section(self.epoch))
        spec = dataclasses.replace(
            self.epoch.spec, car_sha256=sha256_hex(corrupt.read_bytes())
        )

        truth, record, _rows = self.derive(name="corrupt", spec=spec, path=corrupt)
        census = record["extraction_census"]

        self.assertFalse(truth.verified)
        self.assertEqual(
            [step["step"] for step in record["trust_chain"] if not step["passed"]],
            ["car_block_integrity"],
        )
        self.assertIsNotNone(census, "extract() ran; the census must not be null")
        self.assertEqual(census["nodes"], 0)
        self.assertEqual(census["by_kind"], {})
        self.assertEqual(record["car_block_count"], 0)

    def test_a_partial_extraction_records_how_far_it_got(self) -> None:
        """The census is a record of the pass, not of its output."""

        data = bytearray(self.epoch.car_bytes)
        data[len(data) // 2] ^= 0xFF
        halfway = self.tmp_path / "halfway.car"
        halfway.write_bytes(bytes(data))
        spec = dataclasses.replace(
            self.epoch.spec, car_sha256=sha256_hex(bytes(data))
        )

        truth, record, rows = self.derive(name="halfway", spec=spec, path=halfway)
        census = record["extraction_census"]

        self.assertFalse(truth.verified)
        self.assertGreater(census["nodes"], 0)
        self.assertGreater(int(census["by_kind"]["2"]), 0)
        # All three are true at once and none of them is the others: the census
        # says how far the pass got, the headers say what survived it, and the
        # records file says what was written. A reader who took by_kind for
        # partial ground truth would be reading the wrong one.
        self.assertEqual(truth.headers, {})
        self.assertEqual(rows.read_bytes(), b"")
        self.assertEqual(record["derived_row_count"], 0)


class _TouchesTheArchiveMidRead:
    """An extractor that modifies the archive while the parse is reading it.

    A real writer can rewrite or touch a file a reader already has open, and the
    reader will not notice: the descriptor keeps working. That is exactly the
    case one descriptor does *not* rule out -- it guarantees the two passes read
    the same open file, not that the file held still between them.
    """

    def __init__(self, *, source_commit: str, path: Path) -> None:
        self._inner = CarBlockHeaderExtractor(source_commit=source_commit)
        self._path = path
        self.touched = False

    @property
    def identity(self):
        return self._inner.identity

    @property
    def census(self):
        return self._inner.census

    def extract(self, blocks):
        for header in self._inner.extract(blocks):
            if not self.touched:
                stat = self._path.stat()
                os.utime(
                    self._path,
                    ns=(stat.st_atime_ns, stat.st_mtime_ns + 1_000_000),
                )
                self.touched = True
            yield header


class BothPassesReadOneFileTests(DerivationRecordTestCase):
    def test_an_archive_that_changes_mid_read_is_caught(self) -> None:
        """The digest would otherwise describe bytes the parse never saw."""

        store = EvidenceStore(self.tmp_path / "moved")
        extractor = _TouchesTheArchiveMidRead(
            source_commit=self.epoch.spec.source_commit, path=self.car_path
        )

        truth = derive_ground_truth(
            self.car_path,
            spec=self.epoch.spec,
            extractor=extractor,
            evidence=store,
        )

        self.assertTrue(extractor.touched, "the fixture never modified the archive")
        self.assertFalse(truth.verified)
        self.assertEqual({step.step for step in truth.failures}, {"car_file_stable"})
        step = next(
            item for item in truth.trust_chain if item.step == "car_file_stable"
        )
        self.assertIn("changed while it was being read", step.detail)

    def test_an_untouched_archive_is_not_flagged(self) -> None:
        """Assert the corpus: a step that always failed would prove nothing."""

        truth, _record, _rows = self.derive(name="untouched")
        step = next(
            item for item in truth.trust_chain if item.step == "car_file_stable"
        )

        self.assertTrue(step.passed)
        self.assertTrue(truth.verified)

    def test_the_chain_states_that_they_did(self) -> None:
        truth, _record, _rows = self.derive(name="stable")
        step = next(
            item for item in truth.trust_chain if item.step == "car_file_stable"
        )

        self.assertTrue(step.passed)
        self.assertIn("one open descriptor", step.detail)

    def test_the_byte_length_is_measured_from_the_descriptor(self) -> None:
        _truth, record, _rows = self.derive(name="length")

        self.assertEqual(record["car_byte_length"], len(self.epoch.car_bytes))


class AFailedRunCanBeReplayedTests(unittest.IsolatedAsyncioTestCase):
    """A fail-closed instrument that seals a conclusion it cannot re-perform.

    This was true at `03d1b52` and was not caused by any later work: a run whose
    anchor did not verify retained no derivation record, and `reconstruct_spec`
    requires one, so replay refused with "no ground-truth derivation record was
    retained". The fix is the retention funnel; the assertion is here.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _run_and_replay(self, name: str, *, write_car: bool):
        from slot_audit.replay import replay_audit
        from tests.epoch_support import run_audit

        run = await run_audit(
            directory=self.tmp_path / name,
            write_car=write_car,
            run_negative_controls=True,
        )
        result, replayed = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / f"{name}-replay"
        )
        return run, result, replayed

    async def test_a_sealed_no_conclusion_replays_and_reproduces(self) -> None:
        run, result, _replayed = await self._run_and_replay("failed", write_car=False)

        self.assertEqual(run.conclusion.result.value, "NO_CONCLUSION")
        self.assertFalse(run.ground_truth.verified)
        self.assertTrue(result.reproduced, result.describe())

    async def test_the_replay_states_that_the_verdict_reproduced(self) -> None:
        _run, _result, replayed = await self._run_and_replay("verdict", write_car=False)
        step = next(
            item
            for item in replayed.ground_truth.trust_chain
            if item.step == "original_verdict_reproduced"
        )

        self.assertTrue(step.passed)
        self.assertIn("unverified", step.detail)

    async def test_the_two_chains_are_not_the_same_and_the_step_says_so(self) -> None:
        """Only the verdict is compared, and the difference is not hidden.

        The original was unverified because the archive was absent. The replay is
        unverified because it recovered no produced blocks. Same verdict, and
        deliberately different accounting: replay never reads an archive, so it
        cannot re-perform `car_present` and must not claim to.
        """

        run, _result, replayed = await self._run_and_replay("books", write_car=False)

        original = {s.step for s in run.ground_truth.trust_chain if not s.passed}
        replay_side = {
            s.step
            for s in replayed.ground_truth.trust_chain
            if not s.passed and s.step != "original_verdict_reproduced"
        }
        step = next(
            item
            for item in replayed.ground_truth.trust_chain
            if item.step == "original_verdict_reproduced"
        )

        self.assertEqual(original, {"car_present"})
        self.assertEqual(replay_side, {"produced_block_count"})
        self.assertNotEqual(original, replay_side)
        # Both sets are named in the record, so the difference is inspectable.
        self.assertIn("car_present", step.detail)
        self.assertIn("produced_block_count", step.detail)
        self.assertIn("not step-for-step comparable", step.detail)

    async def test_a_disagreeing_verdict_is_reported_as_one(self) -> None:
        """The comparison must be able to fail, or it is decoration.

        Constructed rather than forged: the evidence tree is copied out from
        under its manifest and the copy's record is edited to claim the original
        derivation verified. `reconstruct_ground_truth` reads files rather than
        checking the manifest -- `replay_audit` does that, and would refuse this
        tree -- so this exercises the comparison itself, which is the only part
        under test here.
        """

        from slot_audit.replay import reconstruct_ground_truth
        from tests.epoch_support import run_audit

        run = await run_audit(
            directory=self.tmp_path / "disagree",
            write_car=False,
            run_negative_controls=True,
        )
        self.assertFalse(run.ground_truth.verified)

        copied = self.tmp_path / "edited"
        shutil.copytree(run.evidence_root, copied)
        record_path = next(
            (copied / "artifacts").glob("ground-truth-epoch-*-derivation.json")
        )
        record = json.loads(record_path.read_text("utf-8"))
        self.assertFalse(record["verified"], "the fixture must start out unverified")
        record["verified"] = True
        record_path.write_text(json.dumps(record), encoding="utf-8")

        rebuilt = reconstruct_ground_truth(copied)
        step = next(
            item
            for item in rebuilt.trust_chain
            if item.step == "original_verdict_reproduced"
        )

        self.assertFalse(step.passed)
        self.assertIn("the original derivation was verified", step.detail)
        self.assertIn("this replay is unverified", step.detail)

    async def test_a_record_with_no_retained_chain_cannot_be_compared(self) -> None:
        """Evidence sealed before this branch states no verdict, and says so."""

        from slot_audit.replay import reconstruct_ground_truth
        from tests.epoch_support import run_audit

        run = await run_audit(
            directory=self.tmp_path / "legacy", run_negative_controls=True
        )
        copied = self.tmp_path / "legacy-copy"
        shutil.copytree(run.evidence_root, copied)
        record_path = next(
            (copied / "artifacts").glob("ground-truth-epoch-*-derivation.json")
        )
        record = json.loads(record_path.read_text("utf-8"))
        del record["verified"]
        del record["trust_chain"]
        record_path.write_text(json.dumps(record), encoding="utf-8")

        rebuilt = reconstruct_ground_truth(copied)
        step = next(
            item
            for item in rebuilt.trust_chain
            if item.step == "original_verdict_reproduced"
        )

        self.assertFalse(step.passed)
        self.assertIn("states no verdict", step.detail)

    async def test_a_verified_run_reproduces_its_verdict_too(self) -> None:
        """Assert the corpus: a step that failed in every run would prove nothing."""

        _run, result, replayed = await self._run_and_replay("healthy", write_car=True)
        step = next(
            item
            for item in replayed.ground_truth.trust_chain
            if item.step == "original_verdict_reproduced"
        )

        self.assertTrue(step.passed)
        self.assertIn("the original derivation was verified", step.detail)
        self.assertTrue(result.reproduced, result.describe())


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
