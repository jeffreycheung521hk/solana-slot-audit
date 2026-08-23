"""Reopening an interrupted evidence store, attacked as a way to launder bytes.

Resuming is the first thing this instrument does that reads state it did not
write. Everything it takes on trust from a directory is something an attacker --
or an ordinary filesystem fault -- gets to choose, so the tests here are about
what the reopen refuses rather than what it recovers.

Two of them exist because the W1 review said they must.

* ``finalize()``'s ``if unsealed:`` refusal has been unreachable code since it
  was written: only ``seal_shard()`` clears the open shard, so an unsealed shard
  was always *the* open shard and was stopped by the check above it. Rebuilding
  state from disk is what produces the state it guards. The disposition chosen
  is to make it reachable and keep it, and the first test below is the kill-test
  the review asked for.
* Replaying a version 1 store had no test. It is in ``tests/test_replay.py``,
  beside the other replay tests, rather than here.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.evidence import (
    MANIFEST_NAME,
    SHARD_MANIFEST_NAME,
    SHARDS_DIR,
    EvidenceError,
    EvidenceStore,
    build_provenance,
    resume_evidence_store,
)

STARTED = "2026-01-01T00:00:00.000000Z"


def provenance():
    return build_provenance(resolved_config_sha256="a" * 64, started_at=STARTED)


class ResumeTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    def interrupted_store(self, name: str = "run", *, crash: bool = True) -> Path:
        """Two sealed shards, one root artifact, and optionally a crash.

        The crash is modelled exactly as the real one is: a shard opened, files
        written into it, and then nothing -- no seal, no finalize. ``shard()``
        has no ``finally`` for precisely this reason.
        """

        root = self.tmp_path / name / "evidence"
        store = EvidenceStore(root)
        store.set_provenance(provenance())
        store.record_json_artifact("scope.json", {"epoch": 100})
        for shard_id in ("segment-a", "segment-b"):
            with store.shard(shard_id, slot_range=(1, 9)):
                store.record_artifact(f"{shard_id}.bin", b"sealed bytes " + shard_id.encode())
        if crash:
            store.open_shard("segment-c", slot_range=(10, 19))
            store.record_artifact("partial.bin", b"written but never sealed")
        return root


class TheRefusalThatWasDeadCodeTests(ResumeTestCase):
    """Acceptance condition one, from the W1 review."""

    def test_a_shard_that_never_sealed_makes_finalize_refuse(self) -> None:
        """The kill-test for ``if unsealed:``. It fires here and nowhere else."""

        root = self.interrupted_store()
        store, inspection = resume_evidence_store(root)

        self.assertEqual(inspection.unsealed_shard_ids, ("segment-c",))
        self.assertFalse(inspection.resumable)
        self.assertIsNone(store.open_shard_id)

        with self.assertRaises(EvidenceError) as caught:
            store.finalize(provenance=provenance())

        message = str(caught.exception)
        self.assertIn("segment-c", message)
        self.assertIn("never sealed", message)
        # And specifically *not* the branch above it, which is the one every
        # route through the public API used to hit instead.
        self.assertNotIn("still open", message)

    def test_the_same_refusal_is_unreachable_without_a_rebuild_from_disk(self) -> None:
        """Why the branch was dead, executed rather than argued.

        Every way of leaving a shard unsealed inside one process leaves it
        *open*, so the check above catches it first and this one never runs.
        Only state rebuilt from a directory separates the two.
        """

        store = EvidenceStore(self.tmp_path / "live" / "evidence")
        store.set_provenance(provenance())
        store.open_shard("segment-a")

        with self.assertRaises(EvidenceError) as caught:
            store.finalize()

        self.assertIn("still open", str(caught.exception))
        self.assertNotIn("never sealed", str(caught.exception))

    def test_an_unsealed_shard_contributes_no_entries(self) -> None:
        """Its bytes are of unknown completeness, so they are not evidence."""

        root = self.interrupted_store()
        store, _inspection = resume_evidence_store(root)

        self.assertTrue((root / SHARDS_DIR / "segment-c" / "artifacts").exists())
        adopted = [path for path in store.entries if "segment-c" in path]
        self.assertEqual(adopted, [])


class SealedShardsAreReVerifiedTests(ResumeTestCase):
    """The iron rule: never trust on-disk state."""

    def test_an_intact_store_resumes_and_says_what_it_verified(self) -> None:
        root = self.interrupted_store("clean", crash=False)
        store, inspection = resume_evidence_store(root)

        self.assertEqual([ref.shard_id for ref in inspection.verified_shards],
                         ["segment-a", "segment-b"])
        self.assertEqual(inspection.unsealed_shard_ids, ())
        self.assertTrue(inspection.resumable)
        self.assertEqual(len(store.sealed_shards), 2)
        # The sealed shards' own entries came back, by digest.
        self.assertTrue(any("segment-a.bin" in path for path in store.entries))

    def test_a_flipped_byte_inside_a_sealed_shard_refuses_the_resume(self) -> None:
        root = self.interrupted_store("flipped", crash=False)
        victim = root / SHARDS_DIR / "segment-a" / "artifacts" / "segment-a.bin"
        original = victim.read_bytes()
        victim.write_bytes(original.replace(b"sealed", b"forged"))
        self.assertEqual(len(victim.read_bytes()), len(original))

        with self.assertRaises(EvidenceError) as caught:
            resume_evidence_store(root)

        message = str(caught.exception)
        self.assertIn("segment-a", message)
        self.assertIn("does not verify", message)

    def test_a_deleted_file_inside_a_sealed_shard_refuses_the_resume(self) -> None:
        root = self.interrupted_store("deleted", crash=False)
        (root / SHARDS_DIR / "segment-a" / "artifacts" / "segment-a.bin").unlink()

        with self.assertRaises(EvidenceError) as caught:
            resume_evidence_store(root)

        self.assertIn("segment-a", str(caught.exception))


class WhatResumingCannotEstablishTests(ResumeTestCase):
    """Reported as a limit, pinned by a test, not quietly repaired."""

    def test_a_tampered_root_level_entry_is_adopted_and_that_is_a_disclosure(
        self,
    ) -> None:
        """Root-level material has no manifest until the run finalizes.

        So there is nothing to check it against, and this reopen adopts whatever
        is on disk by re-hashing it. Anyone with write access between the crash
        and the resume can substitute it undetectably -- the same shape as the
        unsigned manifest, and disclosed the same way rather than papered over.
        The count is returned so a caller cannot fail to know.
        """

        root = self.interrupted_store("rooted", crash=False)
        victim = root / "artifacts" / "scope.json"
        victim.write_text(json.dumps({"epoch": 999}), encoding="utf-8")

        store, inspection = resume_evidence_store(root)

        self.assertIn("artifacts/scope.json", inspection.uncorroborated_root_entries)
        self.assertGreater(len(inspection.uncorroborated_root_entries), 0)
        adopted = store.entries["artifacts/scope.json"]
        self.assertEqual(adopted.byte_length, victim.stat().st_size)
        self.assertIn("999", victim.read_text(encoding="utf-8"))

    def test_a_shard_rewritten_to_be_self_consistent_is_not_detected_here(self) -> None:
        """Named for what it establishes, which is a limit, not a control.

        A forger who edits a file inside a sealed shard *and* rewrites that
        shard's manifest to bless the new bytes produces a shard that verifies,
        because verification is internal to the shard by design -- that is what
        makes an interrupted run's finished part checkable at all. In a
        *finalized* run the root manifest records the shard manifest's own
        digest and catches this. A resumed run has no root manifest yet, so
        nothing does.

        This is the resume-time face of the standing unsigned-manifest limit.
        It is pinned rather than repaired because repairing it means signing,
        which is out of scope until after the live run.
        """

        import hashlib

        root = self.interrupted_store("rewritten", crash=False)
        forged = b"forged bytes segment-a"
        victim = root / SHARDS_DIR / "segment-a" / "artifacts" / "segment-a.bin"
        victim.write_bytes(forged)
        manifest_path = root / SHARDS_DIR / "segment-a" / SHARD_MANIFEST_NAME
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        blessed = 0
        for entry in payload["entries"]:
            if entry["relative_path"].endswith("segment-a.bin"):
                entry["byte_length"] = len(forged)
                entry["sha256"] = hashlib.sha256(forged).hexdigest()
                blessed += 1
        self.assertEqual(blessed, 1, "the forgery did not find its target")
        manifest_path.write_text(json.dumps(payload), encoding="utf-8")

        _store, inspection = resume_evidence_store(root)

        self.assertEqual(len(inspection.verified_shards), 2)
        self.assertEqual(victim.read_bytes(), forged)

    def test_the_disclosure_is_in_the_payload_a_caller_reads(self) -> None:
        root = self.interrupted_store("payload", crash=False)
        _store, inspection = resume_evidence_store(root)

        payload = inspection.to_payload()
        self.assertIn("uncorroborated_root_entry_count", payload)
        self.assertGreater(payload["uncorroborated_root_entry_count"], 0)
        self.assertIn("adopted", inspection.describe())


class ResumeRefusalsTests(ResumeTestCase):
    def test_a_finalized_run_is_verified_never_resumed(self) -> None:
        root = self.interrupted_store("done", crash=False)
        store, _inspection = resume_evidence_store(root)
        store.finalize(provenance=provenance())
        self.assertTrue((root / MANIFEST_NAME).is_file())

        with self.assertRaises(EvidenceError) as caught:
            resume_evidence_store(root)

        self.assertIn("finalized", str(caught.exception))
        self.assertIn("verify_manifest", str(caught.exception))

    def test_a_directory_that_does_not_exist_is_refused(self) -> None:
        with self.assertRaises(EvidenceError):
            resume_evidence_store(self.tmp_path / "absent")


class SequenceContinuityTests(ResumeTestCase):
    def test_a_resumed_store_never_reuses_a_sequence_number(self) -> None:
        """A collision would overwrite retained bytes, which is unrecoverable."""

        root = self.tmp_path / "seq" / "evidence"
        store = EvidenceStore(root)
        store.set_provenance(provenance())
        for _ in range(3):
            store.record_call(
                provider="control-a",
                method="getBlock",
                params=[1],
                endpoint_fingerprint="b" * 64,
                raw_response=b'{"result":null}',
                http_status=200,
                started_at=STARTED,
                completed_at=STARTED,
            )
        before = sorted(store.entries)

        resumed, inspection = resume_evidence_store(root)
        self.assertEqual(inspection.next_sequence, 4)
        resumed.record_call(
            provider="control-a",
            method="getBlock",
            params=[2],
            endpoint_fingerprint="b" * 64,
            raw_response=b'{"result":null}',
            http_status=200,
            started_at=STARTED,
            completed_at=STARTED,
        )

        after = sorted(resumed.entries)
        self.assertEqual(len(after), len(before) + 2)
        self.assertTrue(any("000004-" in path for path in after))
        for path in before:
            with self.subTest(path=path):
                self.assertIn(path, after)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
