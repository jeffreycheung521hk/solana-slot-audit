"""Sharded evidence (format v2): sealing, isolation, and attacks on both.

The point of a shard is that it seals early and verifies alone, so a run that
dies at hour twenty still has nineteen hours of checkable evidence. Every claim
in that sentence is a place to attack, and this module attacks all of them:
tamper inside a shard, tamper with the shard's own manifest, tamper with the
root that vouches for the shard manifests, stop the run mid-shard, and smuggle a
whole extra shard in afterwards. A shard format that cannot name which shard and
which file went wrong is worse than no shards at all, because it converts one
specific failure into a general shrug.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.evidence import (
    MANIFEST_NAME,
    MANIFEST_VERSION,
    SHARD_MANIFEST_NAME,
    SHARDS_DIR,
    EvidenceError,
    EvidenceStore,
    build_provenance,
    canonical_json,
    sha256_hex,
    utc_now,
    verify_manifest,
    verify_shard,
)


class ShardTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    def _store(self, name: str = "evidence") -> EvidenceStore:
        return EvidenceStore(self.tmp_path / name)

    def _record(self, store: EvidenceStore, slot: int) -> None:
        store.record_call(
            provider="provider-a",
            method="getBlock",
            params=[slot, {"commitment": "finalized"}],
            endpoint_fingerprint="f" * 64,
            raw_response=b'{"jsonrpc":"2.0","id":1,"result":{"parentSlot":%d}}' % slot,
            http_status=200,
            started_at=utc_now(),
            completed_at=utc_now(),
        )

    def _sharded_store(self, *, finalize: bool = True) -> EvidenceStore:
        """Two sealed shards of two calls each, plus root-level artifacts."""

        store = self._store()
        store.record_json_artifact("scope.json", {"epoch": 100})
        with store.shard("slots-0000000100-0000000101", slot_range=(100, 101)):
            self._record(store, 100)
            self._record(store, 101)
        with store.shard("slots-0000000102-0000000103", slot_range=(102, 103)):
            self._record(store, 102)
            self._record(store, 103)
        store.record_json_artifact("conclusion.json", {"result": "NO_CONCLUSION"})
        if finalize:
            store.finalize(
                provenance=build_provenance(
                    resolved_config_sha256="a" * 64, started_at=utc_now()
                ).completed(utc_now())
            )
        return store

    def _shard_dir(self, store: EvidenceStore, shard_id: str) -> Path:
        return store.root / SHARDS_DIR / shard_id

    def _first_shard(self) -> str:
        return "slots-0000000100-0000000101"

    def _second_shard(self) -> str:
        return "slots-0000000102-0000000103"


class ShardLayoutTests(ShardTestCase):
    def test_a_shards_evidence_lands_under_that_shard_not_at_the_root(self) -> None:
        store = self._sharded_store()

        sharded = [path for path in store.entries if path.startswith(f"{SHARDS_DIR}/")]

        self.assertEqual(len(sharded), 8)  # two shards x two calls x raw+meta
        self.assertTrue((store.root / SHARDS_DIR / self._first_shard() / "raw").is_dir())
        # The root's own raw/ never received the sharded calls: nothing was
        # written there at all, so the segment directory is the whole record.
        self.assertFalse((store.root / "raw").exists())
        self.assertFalse((store.root / "meta").exists())

    def test_the_root_manifest_lists_shard_manifests_not_shard_contents(self) -> None:
        store = self._sharded_store()

        manifest = json.loads((store.root / MANIFEST_NAME).read_text(encoding="utf-8"))

        self.assertEqual(manifest["manifest_version"], 2)
        self.assertEqual(manifest["manifest_kind"], "root")
        root_paths = {entry["relative_path"] for entry in manifest["entries"]}
        # Not one of the 1.6 million per-slot files is listed here; that is the
        # whole point of the format change.
        self.assertTrue(all(not path.startswith(SHARDS_DIR) for path in root_paths))
        self.assertEqual(
            root_paths,
            {"artifacts/scope.json", "artifacts/conclusion.json", "provenance.json"},
        )
        self.assertEqual(manifest["shard_count"], 2)
        self.assertEqual(manifest["entry_count"], len(root_paths))
        self.assertEqual(manifest["total_entry_count"], len(store.entries))
        # Every declared shard manifest is described by digest, so the root is a
        # manifest of manifests rather than a copy of them.
        for shard in manifest["shards"]:
            path = store.root / shard["manifest_path"]
            data = path.read_bytes()
            self.assertEqual(shard["sha256"], sha256_hex(data))
            self.assertEqual(shard["byte_length"], len(data))
            self.assertEqual(shard["entry_count"], 4)

    def test_a_shard_manifest_names_its_slot_range_and_its_own_files(self) -> None:
        store = self._sharded_store()

        payload = json.loads(
            (self._shard_dir(store, self._first_shard()) / SHARD_MANIFEST_NAME).read_text(
                encoding="utf-8"
            )
        )

        self.assertEqual(payload["manifest_version"], MANIFEST_VERSION)
        self.assertEqual(payload["manifest_kind"], "shard")
        self.assertEqual(payload["shard_id"], self._first_shard())
        self.assertEqual(payload["slot_range"], [100, 101])
        # Shard-relative, so the shard verifies without knowing where it lives.
        for entry in payload["entries"]:
            self.assertFalse(entry["relative_path"].startswith(SHARDS_DIR))
            self.assertTrue(
                entry["relative_path"].startswith(("raw/", "meta/", "artifacts/"))
            )

    def test_an_intact_sharded_store_verifies(self) -> None:
        store = self._sharded_store()

        verification = verify_manifest(store.root)

        self.assertTrue(verification.ok)
        self.assertTrue(verification.root_sealed)
        self.assertEqual(verification.manifest_version, 2)
        self.assertEqual(len(verification.shards), 2)
        self.assertEqual(verification.unsealed_shards, ())
        self.assertIn("2 shard(s) verified", verification.describe())

    def test_a_sealed_shard_verifies_on_its_own(self) -> None:
        store = self._sharded_store()

        result = verify_shard(self._shard_dir(store, self._first_shard()))

        self.assertTrue(result.ok)
        self.assertEqual(result.shard_id, self._first_shard())
        self.assertEqual(result.entry_count, 4)
        self.assertIn("verified", result.describe())

    def test_an_empty_shard_may_be_sealed_and_verifies(self) -> None:
        """A slot segment that produced nothing is still a segment that closed."""

        store = self._store()
        with store.shard("slots-empty", slot_range=(1, 2)):
            pass
        store.finalize(
            provenance=build_provenance(
                resolved_config_sha256="a" * 64, started_at=utc_now()
            ).completed(utc_now())
        )

        self.assertTrue(verify_manifest(store.root).ok)
        self.assertEqual(verify_shard(store.root / SHARDS_DIR / "slots-empty").entry_count, 0)


class TamperingInsideAShardTests(ShardTestCase):
    """Attack one file in one shard; the report must name both."""

    def test_a_modified_file_names_its_shard_and_its_path(self) -> None:
        store = self._sharded_store()
        victim = sorted(self._shard_dir(store, self._first_shard()).glob("raw/*.json"))[0]
        victim.write_bytes(b'{"jsonrpc":"2.0","id":1,"result":{"parentSlot":999}}')

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        failed = verification.failed_shards
        self.assertEqual([shard.shard_id for shard in failed], [self._first_shard()])
        self.assertEqual(failed[0].modified, (f"raw/{victim.name}",))
        described = verification.describe()
        self.assertIn(self._first_shard(), described)
        self.assertIn(victim.name, described)
        # The untouched shard is still reported as intact: naming is specific.
        intact = [shard for shard in verification.shards if shard.ok]
        self.assertEqual([shard.shard_id for shard in intact], [self._second_shard()])

    def test_a_length_preserving_edit_inside_a_shard_is_still_caught(self) -> None:
        store = self._sharded_store()
        victim = sorted(self._shard_dir(store, self._first_shard()).glob("raw/*.json"))[0]
        original = victim.read_bytes()
        edited = original.replace(b'"parentSlot":100', b'"parentSlot":900')
        self.assertEqual(len(edited), len(original))
        victim.write_bytes(edited)

        self.assertEqual(
            verify_manifest(store.root).failed_shards[0].modified, (f"raw/{victim.name}",)
        )

    def test_a_deleted_file_inside_a_shard_is_named_as_missing(self) -> None:
        store = self._sharded_store()
        victim = sorted(self._shard_dir(store, self._first_shard()).glob("meta/*.json"))[0]
        victim.unlink()

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertEqual(
            verification.failed_shards[0].missing, (f"meta/{victim.name}",)
        )
        self.assertIn(victim.name, verification.describe())

    def test_a_smuggled_file_inside_a_shard_is_named_as_unexpected(self) -> None:
        store = self._sharded_store()
        (self._shard_dir(store, self._second_shard()) / "raw" / "smuggled.json").write_text(
            "{}", encoding="utf-8"
        )

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertEqual([s.shard_id for s in verification.failed_shards], [self._second_shard()])
        self.assertEqual(verification.failed_shards[0].unexpected, ("raw/smuggled.json",))
        # Reported by the shard that owns it, not as a root-level stray: the two
        # closed worlds are separate, and each has to be complete on its own.
        self.assertEqual(verification.unexpected, ())

    def test_a_root_level_unmanifested_file_is_still_caught_alongside_shards(
        self,
    ) -> None:
        """The root's own closed world did not get looser by gaining shards."""

        store = self._sharded_store()
        (store.root / "artifacts" / "smuggled.json").write_text("{}", encoding="utf-8")

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertEqual(verification.unexpected, ("artifacts/smuggled.json",))
        self.assertEqual(verification.failed_shards, ())

    def test_an_isolated_shard_check_catches_the_same_edit(self) -> None:
        """The shard does not need the root to notice its own damage."""

        store = self._sharded_store()
        victim = sorted(self._shard_dir(store, self._first_shard()).glob("raw/*.json"))[0]
        victim.write_bytes(b"tampered")

        result = verify_shard(self._shard_dir(store, self._first_shard()))

        self.assertFalse(result.ok)
        self.assertEqual(result.modified, (f"raw/{victim.name}",))


class TamperingWithAShardManifestTests(ShardTestCase):
    """Attack the shard's own manifest; the root must refuse the shard."""

    def _forge_shard_manifest(self, store: EvidenceStore, shard_id: str) -> Path:
        """Tamper with a file *and* fix the shard manifest, as a forger would."""

        directory = self._shard_dir(store, shard_id)
        victim = sorted(directory.glob("raw/*.json"))[0]
        forged = b'{"jsonrpc":"2.0","id":1,"result":{"parentSlot":666}}'
        victim.write_bytes(forged)
        manifest_path = directory / SHARD_MANIFEST_NAME
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
        for entry in payload["entries"]:
            if entry["relative_path"] == f"raw/{victim.name}":
                entry["sha256"] = sha256_hex(forged)
                entry["byte_length"] = len(forged)
        manifest_path.write_bytes(canonical_json(payload) + b"\n")
        return manifest_path

    def test_a_rewritten_shard_manifest_is_rejected_by_the_root(self) -> None:
        store = self._sharded_store()
        manifest_path = self._forge_shard_manifest(store, self._first_shard())

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        failed = verification.failed_shards
        self.assertEqual([shard.shard_id for shard in failed], [self._first_shard()])
        self.assertFalse(failed[0].manifest_ok)
        detail = failed[0].manifest_detail
        self.assertIn(sha256_hex(manifest_path.read_bytes()), detail)
        self.assertIn("root manifest declares", detail)
        # A rejected shard manifest means the shard's contents were NOT checked.
        # Saying "verified" or "clean" here would be the dangerous half-truth.
        self.assertIn("not checked", detail)
        self.assertIn("manifest REJECTED", verification.describe())

    def test_the_shard_alone_still_believes_the_forgery_and_the_root_is_why(
        self,
    ) -> None:
        """Isolated verification is exactly as strong as the shard manifest.

        This is the reason the root records shard-manifest digests at all: an
        attacker with write access to one shard directory can make that shard
        self-consistent, and only the root notices.
        """

        store = self._sharded_store()
        self._forge_shard_manifest(store, self._first_shard())

        self.assertTrue(verify_shard(self._shard_dir(store, self._first_shard())).ok)
        self.assertFalse(verify_manifest(store.root).ok)

    def test_a_deleted_shard_manifest_is_named_not_ignored(self) -> None:
        store = self._sharded_store()
        (self._shard_dir(store, self._first_shard()) / SHARD_MANIFEST_NAME).unlink()

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertEqual(verification.unsealed_shards, (self._first_shard(),))
        self.assertIn("not on disk", verification.failed_shards[0].manifest_detail)

    def test_a_truncated_shard_manifest_is_refused_by_type_name(self) -> None:
        store = self._sharded_store()
        path = self._shard_dir(store, self._first_shard()) / SHARD_MANIFEST_NAME
        data = path.read_bytes()
        path.write_bytes(data[: len(data) // 2])

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertFalse(verification.failed_shards[0].manifest_ok)

    def test_a_swapped_shard_manifest_is_refused_by_identity(self) -> None:
        """Two valid manifests, each in the wrong directory, is still a forgery."""

        store = self._sharded_store()
        first = self._shard_dir(store, self._first_shard()) / SHARD_MANIFEST_NAME
        second = self._shard_dir(store, self._second_shard()) / SHARD_MANIFEST_NAME
        first_bytes, second_bytes = first.read_bytes(), second.read_bytes()
        first.write_bytes(second_bytes)
        second.write_bytes(first_bytes)

        isolated = verify_shard(self._shard_dir(store, self._first_shard()))

        self.assertFalse(isolated.ok)
        self.assertIn("belongs to some other shard", isolated.manifest_detail)
        self.assertFalse(verify_manifest(store.root).ok)

    def test_a_forger_who_also_rewrites_the_root_is_not_detected(self) -> None:
        """The honest limit of an unsigned format, restated for shards.

        Sharding raises the cost of forgery -- three files now have to agree
        instead of two -- but it does not change the kind of guarantee on offer.
        A format that quietly implied otherwise would be worse than the flat one.
        """

        store = self._sharded_store()
        shard_manifest = self._forge_shard_manifest(store, self._first_shard())
        data = shard_manifest.read_bytes()
        root_path = store.root / MANIFEST_NAME
        root = json.loads(root_path.read_text(encoding="utf-8"))
        for shard in root["shards"]:
            if shard["shard_id"] == self._first_shard():
                shard["sha256"] = sha256_hex(data)
                shard["byte_length"] = len(data)
        root_path.write_bytes(canonical_json(root) + b"\n")

        self.assertTrue(verify_manifest(store.root).ok)
        import slot_audit.evidence as evidence_module

        self.assertIn("not signed", evidence_module.__doc__ or "")


class UndeclaredShardTests(ShardTestCase):
    def test_a_whole_extra_shard_added_afterwards_is_named(self) -> None:
        store = self._sharded_store()
        smuggled = store.root / SHARDS_DIR / "slots-9999999999-9999999999"
        (smuggled / "raw").mkdir(parents=True)
        body = b'{"result":"invented"}'
        (smuggled / "raw" / "000099-provider-a-getBlock.json").write_bytes(body)
        (smuggled / SHARD_MANIFEST_NAME).write_bytes(
            canonical_json(
                {
                    "manifest_version": MANIFEST_VERSION,
                    "manifest_kind": "shard",
                    "shard_id": "slots-9999999999-9999999999",
                    "slot_range": [9999999999, 9999999999],
                    "opened_at": utc_now(),
                    "sealed_at": utc_now(),
                    "entry_count": 1,
                    "write_order": ["raw/000099-provider-a-getBlock.json"],
                    "entries": [
                        {
                            "relative_path": "raw/000099-provider-a-getBlock.json",
                            "sha256": sha256_hex(body),
                            "byte_length": len(body),
                        }
                    ],
                }
            )
            + b"\n"
        )

        verification = verify_manifest(store.root)

        # Internally consistent, and still refused: the root never declared it.
        self.assertTrue(verify_shard(smuggled).ok)
        self.assertFalse(verification.ok)
        self.assertEqual(
            verification.undeclared_shards, ("slots-9999999999-9999999999",)
        )
        self.assertIn("undeclared shard(s)", verification.describe())

    def test_a_declared_shard_directory_that_vanished_is_named(self) -> None:
        import shutil

        store = self._sharded_store()
        shutil.rmtree(self._shard_dir(store, self._second_shard()))

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertIn("is not on disk", verification.failed_shards[0].manifest_detail)
        self.assertIn(self._second_shard(), verification.describe())

    def test_a_stray_file_in_the_shards_directory_is_unexpected(self) -> None:
        store = self._sharded_store()
        (store.root / SHARDS_DIR / "loose.json").write_text("{}", encoding="utf-8")

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertIn(f"{SHARDS_DIR}/loose.json", verification.unexpected)


class InterruptedRunTests(ShardTestCase):
    """The case the format exists for: the process dies at hour twenty."""

    def _interrupted(self) -> EvidenceStore:
        store = self._store()
        store.record_json_artifact("scope.json", {"epoch": 100})
        with store.shard("slots-0000000100-0000000101", slot_range=(100, 101)):
            self._record(store, 100)
            self._record(store, 101)
        # ... and then the process is killed mid-segment.
        store.open_shard("slots-0000000102-0000000103", slot_range=(102, 103))
        self._record(store, 102)
        return store

    def test_the_sealed_shard_survives_and_the_unsealed_one_is_named(self) -> None:
        store = self._interrupted()

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertFalse(verification.root_sealed)
        self.assertEqual(verification.unsealed_shards, (self._second_shard(),))
        sealed = [shard for shard in verification.shards if shard.ok]
        self.assertEqual([shard.shard_id for shard in sealed], [self._first_shard()])
        described = verification.describe()
        self.assertIn("never sealed", described)
        self.assertIn("NOT SEALED", described)
        self.assertIn(self._second_shard(), described)

    def test_the_sealed_shard_still_verifies_entirely_on_its_own(self) -> None:
        store = self._interrupted()

        result = verify_shard(self._shard_dir(store, self._first_shard()))

        self.assertTrue(result.ok)
        self.assertEqual(result.entry_count, 4)

    def test_the_unverifiable_root_files_are_reported_not_called_unexpected(
        self,
    ) -> None:
        store = self._interrupted()

        verification = verify_manifest(store.root)

        self.assertIn("artifacts/scope.json", verification.unverified_root_files)
        self.assertEqual(verification.unexpected, ())

    def test_an_interrupted_store_with_no_shards_at_all_is_still_an_error(self) -> None:
        store = self._store("bare")
        store.record_json_artifact("scope.json", {"epoch": 100})

        with self.assertRaisesRegex(EvidenceError, MANIFEST_NAME):
            verify_manifest(store.root)

    def test_the_context_manager_does_not_seal_a_shard_that_raised(self) -> None:
        store = self._store()

        class Injected(RuntimeError):
            pass

        with self.assertRaises(Injected):
            with store.shard("slots-0000000100-0000000101", slot_range=(100, 101)):
                self._record(store, 100)
                raise Injected("the epoch ended early")

        self.assertEqual(store.unsealed_shard_ids, ("slots-0000000100-0000000101",))
        self.assertFalse(
            (self._shard_dir(store, "slots-0000000100-0000000101") / SHARD_MANIFEST_NAME).exists()
        )

    def test_finalizing_over_an_unsealed_shard_is_refused_by_name(self) -> None:
        store = self._interrupted()

        with self.assertRaisesRegex(EvidenceError, self._second_shard()):
            store.finalize(
                provenance=build_provenance(
                    resolved_config_sha256="a" * 64, started_at=utc_now()
                ).completed(utc_now())
            )

    def test_a_deleted_root_manifest_cannot_masquerade_as_an_interruption(self) -> None:
        """Removing the root of a sealed run is still not a pass."""

        store = self._sharded_store()
        (store.root / MANIFEST_NAME).unlink()

        verification = verify_manifest(store.root)

        self.assertFalse(verification.ok)
        self.assertFalse(verification.root_sealed)


class ShardDisciplineTests(ShardTestCase):
    def test_a_traversing_shard_id_is_refused(self) -> None:
        store = self._store()

        for bad in ("../escape", "a/b", "", ".", "..", "shard id"):
            with self.subTest(shard_id=bad), self.assertRaises(EvidenceError):
                store.open_shard(bad)
        self.assertIsNone(store.open_shard_id)

    def test_opening_a_second_shard_while_one_is_open_is_refused(self) -> None:
        store = self._store()
        store.open_shard("slots-a")

        with self.assertRaisesRegex(EvidenceError, "still open"):
            store.open_shard("slots-b")

    def test_a_shard_id_is_never_reopened(self) -> None:
        store = self._store()
        with store.shard("slots-a"):
            self._record(store, 1)

        with self.assertRaisesRegex(EvidenceError, "already opened"):
            store.open_shard("slots-a")

    def test_sealing_with_no_shard_open_is_refused(self) -> None:
        store = self._store()

        with self.assertRaisesRegex(EvidenceError, "no shard is open"):
            store.seal_shard()

    def test_a_finalized_store_refuses_to_open_a_shard(self) -> None:
        store = self._sharded_store()

        with self.assertRaisesRegex(EvidenceError, "finalized"):
            store.open_shard("slots-late")

    def test_a_backwards_slot_range_is_refused(self) -> None:
        store = self._store()

        with self.assertRaisesRegex(EvidenceError, "slot_range"):
            store.open_shard("slots-bad", slot_range=(200, 100))

    def test_the_same_path_in_two_shards_is_two_distinct_entries(self) -> None:
        """Shard scoping must not weaken the store's no-overwrite rule."""

        store = self._store()
        with store.shard("slots-a"):
            store.record_json_artifact("note.json", {"n": 1})
        with store.shard("slots-b"):
            store.record_json_artifact("note.json", {"n": 2})

        self.assertIn(f"{SHARDS_DIR}/slots-a/artifacts/note.json", store.entries)
        self.assertIn(f"{SHARDS_DIR}/slots-b/artifacts/note.json", store.entries)

    def test_recording_the_same_path_twice_inside_one_shard_is_refused(self) -> None:
        store = self._store()
        store.open_shard("slots-a")
        store.record_json_artifact("note.json", {"n": 1})

        with self.assertRaisesRegex(EvidenceError, "already recorded"):
            store.record_json_artifact("note.json", {"n": 2})

    def test_the_shard_manifests_are_structural_not_unmanifested_intruders(self) -> None:
        store = self._sharded_store(finalize=False)

        self.assertEqual(
            store.structural_paths,
            frozenset(
                {MANIFEST_NAME}
                | {
                    f"{SHARDS_DIR}/{shard_id}/{SHARD_MANIFEST_NAME}"
                    for shard_id in (self._first_shard(), self._second_shard())
                }
            ),
        )


class ManifestVersionTests(ShardTestCase):
    """A version field only helps if the reader actually refuses on it."""

    def _v1_store(self, name: str = "v1") -> Path:
        root = self.tmp_path / name
        (root / "raw").mkdir(parents=True)
        (root / "artifacts").mkdir(parents=True)
        files = {
            "raw/000001-provider-a-getBlocks.json": b'{"jsonrpc":"2.0","result":[1,2]}',
            "artifacts/scope.json": b'{"epoch":100}\n',
        }
        for relative, data in files.items():
            (root / relative).write_bytes(data)
        (root / MANIFEST_NAME).write_bytes(
            canonical_json(
                {
                    "manifest_version": 1,
                    "generated_at": utc_now(),
                    "entry_count": len(files),
                    "write_order": list(files),
                    "entries": [
                        {
                            "relative_path": relative,
                            "sha256": sha256_hex(data),
                            "byte_length": len(data),
                        }
                        for relative, data in sorted(files.items())
                    ],
                }
            )
            + b"\n"
        )
        return root

    def test_a_version_1_store_is_still_read_as_version_1(self) -> None:
        root = self._v1_store()

        verification = verify_manifest(root)

        self.assertTrue(verification.ok)
        self.assertEqual(verification.manifest_version, 1)
        self.assertEqual(verification.shards, ())

    def test_tampering_is_still_caught_in_a_version_1_store(self) -> None:
        root = self._v1_store()
        (root / "artifacts" / "scope.json").write_bytes(b'{"epoch":999}\n')

        self.assertEqual(verify_manifest(root).modified, ("artifacts/scope.json",))

    def test_a_version_1_manifest_never_reinterprets_a_shard_tree(self) -> None:
        """The dangerous misread: v1 reader, v2 tree, silent under-reporting."""

        root = self._v1_store()
        (root / SHARDS_DIR / "slots-a" / "raw").mkdir(parents=True)
        (root / SHARDS_DIR / "slots-a" / "raw" / "smuggled.json").write_text(
            "{}", encoding="utf-8"
        )

        verification = verify_manifest(root)

        self.assertFalse(verification.ok)
        self.assertIn(
            f"{SHARDS_DIR}/slots-a/raw/smuggled.json", verification.unexpected
        )

    def test_an_unknown_manifest_version_is_refused_by_name(self) -> None:
        root = self._v1_store("v3")
        path = root / MANIFEST_NAME
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["manifest_version"] = 3
        path.write_bytes(canonical_json(payload) + b"\n")

        with self.assertRaisesRegex(EvidenceError, "version 3"):
            verify_manifest(root)

    def test_a_manifest_with_no_version_is_refused(self) -> None:
        root = self._v1_store("noversion")
        path = root / MANIFEST_NAME
        payload = json.loads(path.read_text(encoding="utf-8"))
        del payload["manifest_version"]
        path.write_bytes(canonical_json(payload) + b"\n")

        with self.assertRaisesRegex(EvidenceError, "unsupported or invalid"):
            verify_manifest(root)

    def test_a_shard_manifest_placed_at_the_root_is_refused(self) -> None:
        store = self._sharded_store()
        shard_manifest = (
            self._shard_dir(store, self._first_shard()) / SHARD_MANIFEST_NAME
        ).read_bytes()
        (store.root / MANIFEST_NAME).write_bytes(shard_manifest)

        with self.assertRaisesRegex(EvidenceError, "not 'root'"):
            verify_manifest(store.root)

    def test_a_shard_manifest_claiming_version_1_is_refused(self) -> None:
        store = self._sharded_store()
        path = self._shard_dir(store, self._first_shard()) / SHARD_MANIFEST_NAME
        payload = json.loads(path.read_text(encoding="utf-8"))
        payload["manifest_version"] = 1
        path.write_bytes(canonical_json(payload) + b"\n")

        result = verify_shard(self._shard_dir(store, self._first_shard()))

        self.assertFalse(result.manifest_ok)
        self.assertIn("found version 1", result.manifest_detail)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
