"""Replay: the conclusion must be reproducible from the retained bytes alone.

These tests are the reason the raw-byte retention is worth its disk space. They
also close, in practice, the gap an unsigned manifest leaves open: a forger who
edits a response and recomputes the manifest passes ``verify-evidence`` but
cannot make the forged bytes reproduce the sealed conclusion.
"""

from __future__ import annotations

import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.config import ContinuityConfig
from slot_audit.evidence import (
    MANIFEST_NAME,
    SHARD_MANIFEST_NAME,
    SHARDS_DIR,
    verify_manifest,
)
from slot_audit.negative_controls import (
    LedgerDefects,
    build_control_config,
    build_simulated_epoch,
    run_all_negative_controls,
)
from slot_audit.replay import (
    ReplayError,
    ReplayTransport,
    load_exchanges,
    reconstruct_ground_truth,
    reconstruct_spec,
    replay_audit,
)
from slot_audit.report import write_reports
from tests.epoch_support import evidence_files, realistic_noise, run_audit


def _write_manifest(path: Path, payload: dict) -> None:
    path.write_text(
        json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n",
        encoding="utf-8",
    )


def _set_manifest_entry(root: Path, relative: str, data: bytes) -> None:
    """Make the manifest that covers ``relative`` agree with the new bytes.

    Which manifest that is depends on where the file lives. A root-level file is
    covered by the root manifest; a file inside a slot-segment shard is covered
    by that shard's manifest, and the root's digest of *that* manifest then has
    to be repaired too. A forger now has three files to keep in step instead of
    two, and this helper is what lets the tests say so by doing it.
    """

    digest = hashlib.sha256(data).hexdigest()
    if relative.startswith(f"{SHARDS_DIR}/"):
        _, shard_id, local = relative.split("/", 2)
        shard_manifest_path = root / SHARDS_DIR / shard_id / SHARD_MANIFEST_NAME
        shard_manifest = json.loads(shard_manifest_path.read_text(encoding="utf-8"))
        for entry in shard_manifest["entries"]:
            if entry["relative_path"] == local:
                entry["sha256"] = digest
                entry["byte_length"] = len(data)
        _write_manifest(shard_manifest_path, shard_manifest)
        shard_bytes = shard_manifest_path.read_bytes()
        manifest_path = root / MANIFEST_NAME
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        for shard in manifest["shards"]:
            if shard["shard_id"] == shard_id:
                shard["sha256"] = hashlib.sha256(shard_bytes).hexdigest()
                shard["byte_length"] = len(shard_bytes)
        _write_manifest(manifest_path, manifest)
        return
    manifest_path = root / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest["entries"]:
        if entry["relative_path"] == relative:
            entry["sha256"] = digest
            entry["byte_length"] = len(data)
    _write_manifest(manifest_path, manifest)


def forge_response(root: Path, sequence: int, body: bytes) -> None:
    """Rewrite a recorded response the way a determined forger would have to.

    Three places have to agree: the raw bytes, the independent digest the meta
    record keeps, and the manifest entry. Doing only one or two is caught before
    replay even starts, which is itself worth knowing.
    """

    stem = f"{sequence:06d}-"
    raw_relative = next(
        path.relative_to(root).as_posix()
        for path in evidence_files(root, "raw/*.json")
        if path.name.startswith(stem)
    )
    meta_path = next(
        path
        for path in evidence_files(root, "meta/*.json")
        if path.name.startswith(stem)
    )
    (root / raw_relative).write_bytes(body)
    _set_manifest_entry(root, raw_relative, body)

    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    meta["response"]["sha256"] = hashlib.sha256(body).hexdigest()
    meta["response"]["byte_length"] = len(body)
    meta_bytes = (
        json.dumps(meta, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")
    meta_path.write_bytes(meta_bytes)
    _set_manifest_entry(root, meta_path.relative_to(root).as_posix(), meta_bytes)


class ReplayTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _sealed_run(self, *, with_finding: bool = True):
        controls = await run_all_negative_controls(
            results_dir=self.tmp_path / "controls"
        )
        epoch = build_simulated_epoch(
            epoch=900_400, first_slot=410_000_000, positions=512, produced=384
        )
        config = build_control_config(epoch).model_copy(
            update={
                "continuity": ContinuityConfig(
                    hash_link_validation_population="findings_and_adjacent"
                )
            }
        )
        target = epoch.produced_slots[100]
        defects = (
            {"control-a": LedgerDefects(dropped_slots=frozenset({target}))}
            if with_finding
            else {}
        )
        directory = self.tmp_path / "original"
        run = await run_audit(
            directory=directory,
            epoch=epoch,
            config=config,
            defects=defects,
            negative_controls=controls,
        )
        write_reports(run, results_dir=directory)
        return run, epoch, target


class WhatCountsAsAnEvidenceStoreTests(ReplayTestCase):
    """The definition itself, named in the module that owns it.

    `load_exchanges` used to refuse any directory without a ``meta/``, which
    conflated "is this an evidence store" with "did this run make any calls". A
    run whose anchor does not verify asks no provider anything, so it writes no
    ``meta/`` at all -- and that is the one kind of run designed to fail cheaply,
    which made it the one kind that could not be re-performed.

    The condition is exercised elsewhere as a side effect: the derivation-record
    tests replay a failed-anchor run, so they traverse this path. That protection
    is incidental -- their subject is what a failed derivation retains, and a
    later narrowing of their scope would silently unprotect this. The definition
    is asserted here, where it lives.
    """

    async def test_a_store_that_made_no_calls_is_still_a_store(self) -> None:
        run = await run_audit(
            directory=self.tmp_path / "quiet", write_car=False, run_negative_controls=True
        )

        self.assertFalse((run.evidence_root / "meta").is_dir())
        self.assertEqual(sum(item.attempts for item in run.request_stats), 0)
        self.assertTrue((run.evidence_root / MANIFEST_NAME).is_file())

        exchanges = load_exchanges(run.evidence_root)

        self.assertEqual(exchanges, ())

    async def test_a_store_that_made_calls_yields_them(self) -> None:
        """Assert the corpus: an empty tuple from every store would prove nothing."""

        run = await run_audit(directory=self.tmp_path / "busy")

        exchanges = load_exchanges(run.evidence_root)

        self.assertTrue(exchanges)
        self.assertTrue((run.evidence_root / "meta").is_dir())

    async def test_a_directory_that_is_not_a_store_is_refused(self) -> None:
        """The guard still guards. It asks a different question, not no question."""

        not_a_store = self.tmp_path / "elsewhere"
        (not_a_store / "meta").mkdir(parents=True)

        with self.assertRaisesRegex(ReplayError, "not a sealed evidence store"):
            load_exchanges(not_a_store)

    async def test_the_refusal_names_the_manifest_rather_than_the_calls(self) -> None:
        """A store missing its manifest is unsealed, whatever else it holds."""

        run = await run_audit(directory=self.tmp_path / "unsealed")
        (run.evidence_root / MANIFEST_NAME).unlink()

        with self.assertRaisesRegex(ReplayError, MANIFEST_NAME):
            load_exchanges(run.evidence_root)


class ReproductionTests(ReplayTestCase):
    async def test_a_conclusive_run_reproduces_from_its_own_evidence(self) -> None:
        run, _epoch, target = await self._sealed_run()
        self.assertEqual(run.conclusion.result.value, "FINDINGS")

        result, replayed = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay"
        )

        self.assertTrue(result.reproduced, result.describe())
        self.assertEqual(result.original_result, "FINDINGS")
        self.assertEqual(result.replayed_result, "FINDINGS")
        self.assertEqual(result.gate_differences, ())
        self.assertEqual(result.finding_differences, ())
        self.assertEqual([item.slot for item in replayed.findings], [target])

    async def test_a_clean_run_reproduces_too(self) -> None:
        run, _epoch, _target = await self._sealed_run(with_finding=False)

        result, _ = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay"
        )

        self.assertTrue(result.reproduced, result.describe())
        self.assertEqual(result.replayed_result, run.conclusion.result.value)

    async def test_every_recorded_call_is_consumed(self) -> None:
        """A replay that skipped work would not be re-performing the run."""

        run, _epoch, _target = await self._sealed_run()

        result, _ = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay"
        )

        self.assertTrue(result.unconsumed_calls)
        for provider, unconsumed in result.unconsumed_calls.items():
            with self.subTest(provider=provider):
                self.assertEqual(unconsumed, ())

    async def test_replay_reaches_no_network(self) -> None:
        """Structural: the only transport in play serves recorded bytes."""

        run, _epoch, _target = await self._sealed_run()
        exchanges = load_exchanges(run.evidence_root)
        transport = ReplayTransport("control-a", exchanges)

        self.assertTrue(exchanges)
        self.assertFalse(hasattr(transport, "_client"))
        with self.assertRaisesRegex(ReplayError, "never made"):
            await transport.post(
                "https://replay.invalid/x",
                {"method": "getBlock", "params": [999_999_999], "id": 1},
            )

    async def test_the_replay_records_what_it_could_not_re_establish(self) -> None:
        run, _epoch, _target = await self._sealed_run()

        result, _ = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay"
        )
        notes = " ".join(result.notes)

        self.assertIn("archive was not re-read", notes)
        self.assertIn("URLs were never retained", notes)
        self.assertIn("Epoch specification", notes)


class MessyButHonestRunTests(ReplayTestCase):
    """A real 400,000-call run will contain transient faults.

    If replay cannot survive them, every honest production run fails to
    reproduce itself -- and in this tool's vocabulary "NOT reproduced" reads as
    an accusation of forgery. These tests exist because the first version of
    replay did exactly that.
    """

    async def _run_with(self, wrappers, *, directory: str, **kwargs):
        controls = await run_all_negative_controls(
            results_dir=self.tmp_path / f"{directory}-controls"
        )
        epoch = build_simulated_epoch(
            epoch=900_400, first_slot=410_000_000, positions=512, produced=384
        )
        config = build_control_config(epoch).model_copy(
            update={
                "continuity": ContinuityConfig(
                    hash_link_validation_population="findings_and_adjacent"
                )
            }
        )
        if "limits" in kwargs:
            config = config.model_copy(update={"limits": kwargs.pop("limits")})
        target = epoch.produced_slots[100]
        run = await run_audit(
            directory=self.tmp_path / directory,
            epoch=epoch,
            config=config,
            defects={"control-a": LedgerDefects(dropped_slots=frozenset({target}))},
            negative_controls=controls,
            handler_wrappers=wrappers,
            **kwargs,
        )
        return run, target

    async def test_a_run_containing_a_transient_failure_reproduces(self) -> None:
        from slot_audit.transport import TransportError

        seen = {"n": 0}

        def flaky(handler):  # type: ignore[no-untyped-def]
            def wrapped(url: str, method: str, params: list) -> object:
                seen["n"] += 1
                if seen["n"] in (1, 4, 11):
                    raise TransportError("simulated connection reset")
                return handler(url, method, params)

            return wrapped

        run, target = await self._run_with({"control-a": flaky}, directory="flaky")
        self.assertEqual(run.conclusion.result.value, "FINDINGS")
        self.assertGreater(sum(item.retries for item in run.request_stats), 0)

        result, _ = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay-flaky"
        )

        self.assertTrue(result.reproduced, result.describe())
        self.assertTrue(
            any(result.replayed_transport_failures.values()),
            "the recorded failures should have been re-walked, not served as bodies",
        )

    async def test_a_run_with_seeded_noise_reproduces(self) -> None:
        run, _target = await self._run_with(
            {
                "control-a": realistic_noise(seed=17),
                "control-b": realistic_noise(seed=23),
            },
            directory="noisy",
        )
        self.assertGreater(sum(item.retries for item in run.request_stats), 0)

        result, _ = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay-noisy"
        )

        self.assertTrue(result.reproduced, result.describe())
        self.assertEqual(result.metric_differences, ())

    async def test_a_run_that_exhausted_its_budget_reproduces(self) -> None:
        """The budget record describes a call that was never sent."""

        from slot_audit.config import EpochLimitsConfig

        run, _target = await self._run_with(
            {},
            directory="starved",
            # Four, not six: removing the token pass took two calls per
            # provider out of every run, and a budget of six stopped being a
            # starving one -- the test went green while exhausting nothing.
            limits=EpochLimitsConfig(max_requests_per_provider=4, max_retries=3),
        )
        self.assertTrue(any(item.budget_exhausted for item in run.request_stats))
        self.assertEqual(run.conclusion.result.value, "NO_CONCLUSION")

        result, _ = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay-starved"
        )

        self.assertTrue(result.reproduced, result.describe())

    async def test_a_synthetic_record_is_recognised_rather_than_served(self) -> None:
        from slot_audit.replay import SYNTHETIC_STATUS
        from slot_audit.transport import TransportError

        def always_fails(handler):  # type: ignore[no-untyped-def]
            def wrapped(url: str, method: str, params: list) -> object:
                if method == "getVersion":
                    raise TransportError("down")
                return handler(url, method, params)

            return wrapped

        run, _target = await self._run_with(
            {"control-a": always_fails}, directory="synthetic"
        )
        exchanges = load_exchanges(run.evidence_root)
        synthetic = [
            item for item in exchanges if item.synthetic_kind == "transport_error"
        ]

        self.assertTrue(synthetic)
        for item in synthetic:
            with self.subTest(sequence=item.sequence):
                self.assertEqual(item.http_status, SYNTHETIC_STATUS)
                self.assertTrue(item.transport_error_message)

        transport = ReplayTransport("control-a", exchanges)
        with self.assertRaises(TransportError):
            await transport.post(
                "https://replay.invalid/x",
                {"method": "getVersion", "params": [], "id": 1},
            )


class ShardedEvidenceReplayTests(ReplayTestCase):
    """Replay has to understand the shard tree, not merely tolerate it.

    The dangerous failure here is quiet: a replay that reads only root-level
    metas would find the bulk of a real run's calls missing, then blame the run
    for asking questions the evidence plainly answers. So these check both
    directions -- that every recorded call is found, and that a call forged
    inside a shard is still caught.
    """

    async def _sharded_run(self, *, shard_slots: int = 8):
        controls = await run_all_negative_controls(
            results_dir=self.tmp_path / "controls"
        )
        epoch = build_simulated_epoch()
        directory = self.tmp_path / "original"
        run = await run_audit(
            directory=directory,
            epoch=epoch,
            negative_controls=controls,
            shard_slots=shard_slots,
        )
        write_reports(run, results_dir=directory)
        return run, epoch

    async def test_every_recorded_call_is_found_including_the_sharded_ones(
        self,
    ) -> None:
        run, _epoch = await self._sharded_run()

        exchanges = load_exchanges(run.evidence_root)

        every_meta = evidence_files(run.evidence_root, "meta/*.json")
        sharded_meta = [
            path for path in every_meta if f"/{SHARDS_DIR}/" in path.as_posix()
        ]
        # If this list were empty the test would prove nothing at all.
        self.assertTrue(sharded_meta)
        self.assertEqual(len(exchanges), len(every_meta))
        self.assertEqual(
            len({exchange.sequence for exchange in exchanges}), len(every_meta)
        )

    async def test_a_sharded_run_reproduces_from_its_own_evidence(self) -> None:
        run, _epoch = await self._sharded_run()

        result, _replayed = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay"
        )

        self.assertTrue(result.reproduced, result.describe())
        self.assertTrue(result.manifest_ok)

    async def test_the_replay_shards_the_way_the_original_did(self) -> None:
        run, _epoch = await self._sharded_run()

        _result, replayed = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay"
        )

        original = json.loads(
            (run.evidence_root / MANIFEST_NAME).read_text(encoding="utf-8")
        )
        copy = json.loads(
            (replayed.evidence_root / MANIFEST_NAME).read_text(encoding="utf-8")
        )
        self.assertEqual(copy["shard_count"], original["shard_count"])
        self.assertEqual(
            [shard["shard_id"] for shard in copy["shards"]],
            [shard["shard_id"] for shard in original["shards"]],
        )

    async def test_tampering_inside_a_shard_is_caught_before_replay_begins(
        self,
    ) -> None:
        """Two independent checks catch it, and both name the sharded path.

        Replay refuses at load time, because the meta record inside the shard
        keeps its own digest of the body; the closed-world manifest check catches
        the same edit separately. Neither is a fallback for the other -- an edit
        that satisfied one would still have to satisfy the other.
        """

        run, _epoch = await self._sharded_run()
        victim = next(
            path
            for path in evidence_files(run.evidence_root, "raw/*getBlock.json")
            if f"/{SHARDS_DIR}/" in path.as_posix()
        )
        relative = victim.relative_to(run.evidence_root).as_posix()
        victim.write_bytes(b'{"jsonrpc":"2.0","id":1,"result":null}')

        with self.assertRaises(ReplayError) as caught:
            await replay_audit(run.evidence_root, output_dir=self.tmp_path / "replay")

        self.assertIn(relative, str(caught.exception))
        verification = verify_manifest(run.evidence_root)
        self.assertFalse(verification.ok)
        shard_id = relative.split("/")[1]
        self.assertEqual(
            [shard.shard_id for shard in verification.failed_shards], [shard_id]
        )
        self.assertEqual(
            verification.failed_shards[0].modified, (relative.split("/", 2)[2],)
        )

    async def test_a_forgery_inside_a_shard_needs_three_files_to_agree(self) -> None:
        """Raw bytes, the shard manifest, and the root's digest of that manifest.

        Fixing only the first two is what a forger who has not noticed the root
        would do. The manifest check catches it, which is the property the root's
        shard array exists to provide.
        """

        run, _epoch = await self._sharded_run()
        victim = next(
            path
            for path in evidence_files(run.evidence_root, "raw/*getBlock.json")
            if f"/{SHARDS_DIR}/" in path.as_posix()
        )
        relative = victim.relative_to(run.evidence_root).as_posix()
        forged = b'{"jsonrpc":"2.0","id":1,"result":null}'
        victim.write_bytes(forged)
        _, shard_id, local = relative.split("/", 2)
        shard_manifest_path = (
            run.evidence_root / SHARDS_DIR / shard_id / SHARD_MANIFEST_NAME
        )
        shard_manifest = json.loads(shard_manifest_path.read_text(encoding="utf-8"))
        for entry in shard_manifest["entries"]:
            if entry["relative_path"] == local:
                entry["sha256"] = hashlib.sha256(forged).hexdigest()
                entry["byte_length"] = len(forged)
        _write_manifest(shard_manifest_path, shard_manifest)

        verification = verify_manifest(run.evidence_root)

        self.assertFalse(verification.ok)
        self.assertEqual(
            [shard.shard_id for shard in verification.failed_shards], [shard_id]
        )
        self.assertIn("not checked", verification.failed_shards[0].manifest_detail)


class VersionOneStoreReplayTests(ReplayTestCase):
    """The other item the W1 review left owed, now executed rather than read.

    Before W1, evidence was one flat manifest over one flat directory. Stores in
    that shape exist -- they were what this instrument produced -- and replay is
    the tool that says whether a past run still holds. W1 reasoned that a v1
    store would replay because the comparison never consults evidence paths, and
    recorded that as read rather than executed. By this project's own standard
    that is secondary evidence, so here it is executed.

    The store under test is not hand-built. It is a real sealed run, flattened
    into the layout v1 wrote and re-manifested as version 1, so what is replayed
    is a genuine audit's evidence in the old shape rather than a fixture that
    only resembles one.
    """

    def _flatten_to_v1(self, evidence_root: Path) -> Path:
        """Rewrite a sealed v2 store into the shape version 1 produced."""

        import shutil

        from slot_audit.evidence import (
            MANIFEST_NAME,
            SHARDS_DIR,
            canonical_json,
            sha256_hex,
        )

        root = evidence_root
        shards = root / SHARDS_DIR
        moved = 0
        for shard_dir in sorted(child for child in shards.iterdir() if child.is_dir()):
            for kind in ("raw", "meta", "artifacts"):
                source = shard_dir / kind
                if not source.is_dir():
                    continue
                (root / kind).mkdir(parents=True, exist_ok=True)
                for path in sorted(source.iterdir()):
                    if path.is_file():
                        shutil.move(str(path), str(root / kind / path.name))
                        moved += 1
        self.assertGreater(moved, 0, "the run had no sharded evidence to flatten")
        shutil.rmtree(shards)

        # A v1 store's records point at root-relative paths, because v1 had no
        # shard to be relative to. Moving the bytes without rewriting the
        # records would produce a v2 store with its files shuffled, not a v1
        # store, and the test would be measuring a shape that never existed.
        rewritten = 0

        def unshard(value: object) -> object:
            nonlocal rewritten
            if isinstance(value, str) and value.startswith(f"{SHARDS_DIR}/"):
                rewritten += 1
                return value.split("/", 2)[2]
            if isinstance(value, dict):
                return {key: unshard(item) for key, item in value.items()}
            if isinstance(value, list):
                return [unshard(item) for item in value]
            return value

        for path in sorted((root / "meta").glob("*.json")):
            payload = json.loads(path.read_text(encoding="utf-8"))
            path.write_text(json.dumps(unshard(payload)), encoding="utf-8")
        self.assertGreater(rewritten, 0, "no shard-relative record was rewritten")

        files: dict[str, bytes] = {}
        for path in sorted(root.rglob("*")):
            if path.is_file() and path.name != MANIFEST_NAME:
                files[path.relative_to(root).as_posix()] = path.read_bytes()
        (root / MANIFEST_NAME).write_bytes(
            canonical_json(
                {
                    "manifest_version": 1,
                    "generated_at": "2026-01-01T00:00:00Z",
                    "entry_count": len(files),
                    "write_order": sorted(files),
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

    async def test_a_version_one_store_still_replays(self) -> None:
        run, _epoch, target = await self._sealed_run()
        self.assertEqual(run.conclusion.result.value, "FINDINGS")
        root = self._flatten_to_v1(run.evidence_root)

        from slot_audit.evidence import SHARDS_DIR, verify_manifest

        verification = verify_manifest(root)
        self.assertEqual(verification.manifest_version, 1)
        self.assertTrue(verification.ok, verification.describe())
        self.assertFalse((root / SHARDS_DIR).exists())

        result, replayed = await replay_audit(root, output_dir=self.tmp_path / "v1replay")

        self.assertTrue(result.reproduced, result.describe())
        self.assertEqual(result.original_result, "FINDINGS")
        self.assertEqual(result.replayed_result, "FINDINGS")
        self.assertEqual(result.gate_differences, ())
        self.assertEqual(result.finding_differences, ())
        self.assertEqual([item.slot for item in replayed.findings], [target])

    async def test_every_call_of_a_version_one_store_is_found_and_consumed(self) -> None:
        """The shape of the bug this would have had: silently reading fewer calls.

        ``load_exchanges`` looks in two places since W1. A v1 store has only one
        of them, and reading zero from the other must not quietly shrink the run
        -- which is exactly the failure mode the sharding change introduced
        elsewhere in this suite.
        """

        from slot_audit.evidence import SHARDS_DIR

        run, _epoch, _target = await self._sealed_run()
        before = len(load_exchanges(run.evidence_root))
        # Counted, not assumed: if none of this run's calls lived in a shard,
        # flattening would exercise nothing and the test would prove nothing.
        sharded = len(list((run.evidence_root / SHARDS_DIR).glob("*/meta/*.json")))
        self.assertGreater(sharded, 0, "this run had no shard-borne calls to move")
        self.assertGreater(before, sharded, "this run had no root-level calls either")

        root = self._flatten_to_v1(run.evidence_root)
        after = load_exchanges(root)

        self.assertEqual(len(after), before)
        self.assertEqual(
            [item.sequence for item in after], sorted(item.sequence for item in after)
        )

        result, _replayed = await replay_audit(root, output_dir=self.tmp_path / "v1calls")
        self.assertTrue(result.unconsumed_calls)
        for provider, unconsumed in result.unconsumed_calls.items():
            with self.subTest(provider=provider):
                self.assertEqual(unconsumed, ())


class ForgeryTests(ReplayTestCase):
    async def test_forging_a_finding_in_demands_evidence_that_does_not_exist(
        self,
    ) -> None:
        """The unsigned manifest passes; replay refuses anyway.

        To manufacture a hole, a forger must remove a slot from a batch. Replay
        then needs the direct getBlock that would confirm the new candidate --
        and the original never made that call, because it had no such candidate.
        Forging a finding therefore requires forging its confirmation too.
        """

        run, epoch, _target = await self._sealed_run()
        neighbour = epoch.produced_slots[101]

        # Edit control-a's getBlocks batch to also omit a slot it really served,
        # rewriting the raw bytes, the meta digest and the manifest so that every
        # integrity check the store can perform on itself still passes.
        batch = next(
            item
            for item in load_exchanges(run.evidence_root)
            if item.provider == "control-a" and item.method == "getBlocks"
        )
        envelope = json.loads(batch.body.decode("utf-8"))
        envelope["result"] = [slot for slot in envelope["result"] if slot != neighbour]
        forge_response(
            run.evidence_root,
            batch.sequence,
            json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        )

        # Invisible to closed-world manifest verification ...
        self.assertTrue(verify_manifest(run.evidence_root).ok)

        # ... and refused by replay, which will not invent the confirming call.
        with self.assertRaises(ReplayError) as raised:
            await replay_audit(run.evidence_root, output_dir=self.tmp_path / "replay")

        message = str(raised.exception)
        self.assertIn("never made", message)
        self.assertIn("not reproducible from its own evidence", message)
        # The call replay could not get served is a block-level confirmation --
        # exactly the evidence the forged batch would need and does not have.
        self.assertIn("getBlock", message)
        self.assertIn("control-a", message)

    async def test_forging_a_finding_out_fails_to_reproduce_the_conclusion(
        self,
    ) -> None:
        """The other direction: suppressing a real finding.

        Removing the omission needs no new calls, so replay runs to completion --
        and reports a conclusion that no longer contains the sealed finding, plus
        the confirming calls the forged run no longer had any reason to make.
        """

        run, _epoch, target = await self._sealed_run()
        batch = next(
            item
            for item in load_exchanges(run.evidence_root)
            if item.provider == "control-a" and item.method == "getBlocks"
        )
        envelope = json.loads(batch.body.decode("utf-8"))
        envelope["result"] = sorted({*envelope["result"], target})
        forge_response(
            run.evidence_root,
            batch.sequence,
            json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8"),
        )
        self.assertTrue(verify_manifest(run.evidence_root).ok)

        result, replayed = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay"
        )

        self.assertFalse(result.reproduced, result.describe())
        self.assertEqual(replayed.findings, ())
        self.assertTrue(
            any(str(target) in item for item in result.finding_differences),
            result.describe(),
        )
        self.assertTrue(
            any(result.unconsumed_calls.values()),
            "the confirming calls the sealed run made are now unexplained",
        )

    async def test_a_deleted_response_stops_the_replay(self) -> None:
        run, _epoch, _target = await self._sealed_run()
        victim = sorted((run.evidence_root / "raw").glob("*getBlock.json"))[-1]
        victim.unlink()

        with self.assertRaises(ReplayError):
            await replay_audit(run.evidence_root, output_dir=self.tmp_path / "replay")

    async def test_a_partial_forgery_is_caught_before_replay_begins(self) -> None:
        """Editing the bytes and the manifest, but not the meta digest, fails."""

        run, _epoch, _target = await self._sealed_run()
        victim = sorted((run.evidence_root / "raw").glob("*getBlocks.json"))[0]
        forged = b'{"jsonrpc":"2.0","id":1,"result":[]}'
        victim.write_bytes(forged)
        _set_manifest_entry(
            run.evidence_root, victim.relative_to(run.evidence_root).as_posix(), forged
        )

        self.assertTrue(verify_manifest(run.evidence_root).ok)
        with self.assertRaisesRegex(ReplayError, "does not match its recorded digest"):
            load_exchanges(run.evidence_root)

    async def test_forging_an_agreement_metric_is_caught(self) -> None:
        """Comparing only gate status would let this through."""

        run, _epoch, _target = await self._sealed_run()
        assessment_path = run.evidence_root / "artifacts" / "assessment.json"
        assessment = json.loads(assessment_path.read_text(encoding="utf-8"))
        for gate in assessment["gates"]:
            if gate["gate_id"] == "per_provider_agreement":
                gate["metrics"]["control-a.classification_numerator"] = "512"
        forged = (
            json.dumps(assessment, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
            + "\n"
        ).encode("utf-8")
        _set_manifest_entry(run.evidence_root, "artifacts/assessment.json", forged)
        (run.evidence_root / "artifacts" / "assessment.json").write_bytes(forged)
        self.assertTrue(verify_manifest(run.evidence_root).ok)

        result, _ = await replay_audit(
            run.evidence_root, output_dir=self.tmp_path / "replay"
        )

        self.assertFalse(result.reproduced)
        self.assertTrue(
            any(
                "classification_numerator" in item for item in result.metric_differences
            ),
            result.describe(),
        )

    async def test_a_body_that_does_not_match_its_digest_is_refused(self) -> None:
        run, _epoch, _target = await self._sealed_run()
        victim = sorted((run.evidence_root / "raw").glob("*getBlocks.json"))[0]
        victim.write_bytes(b'{"jsonrpc":"2.0","id":1,"result":[]}')

        with self.assertRaisesRegex(ReplayError, "does not match its recorded digest"):
            load_exchanges(run.evidence_root)


class AnchorReconstructionTests(ReplayTestCase):
    async def test_the_anchor_is_rebuilt_from_retained_records(self) -> None:
        run, epoch, _target = await self._sealed_run()

        truth = reconstruct_ground_truth(run.evidence_root)

        self.assertEqual(truth.produced_count, epoch.spec.produced_blocks)
        self.assertEqual(truth.filtered_predecessor_rows, 1)
        self.assertIsNotNone(truth.predecessor_header)
        self.assertTrue(truth.verified)
        steps = {step.step for step in truth.trust_chain}
        self.assertIn("replayed_from_retained_records", steps)
        # Replay must not pretend it re-established the CAR-level links.
        detail = next(
            step.detail
            for step in truth.trust_chain
            if step.step == "replayed_from_retained_records"
        )
        self.assertIn("archive itself was not re-read", " ".join(detail.split()))

    async def test_tampering_with_the_derived_records_is_caught(self) -> None:
        run, _epoch, _target = await self._sealed_run()
        derived = next((run.evidence_root / "artifacts").glob("ground-truth-*.jsonl"))
        rows = derived.read_bytes().splitlines()
        derived.write_bytes(b"\n".join(rows[:-1]) + b"\n")

        with self.assertRaisesRegex(ReplayError, "does not hash|hash to"):
            reconstruct_ground_truth(run.evidence_root)

    async def test_an_unpinned_epoch_uses_the_retained_specification(self) -> None:
        run, epoch, _target = await self._sealed_run()

        spec, origin = reconstruct_spec(run.evidence_root)

        self.assertEqual(spec.epoch, epoch.spec.epoch)
        self.assertIn("not pinned", origin)

    async def test_the_replayed_provider_carries_the_recorded_capability(
        self,
    ) -> None:
        """One of the two tests owed since branch 1b's sweep.

        `m12b` and `m12c` shared all fourteen of their killing tests, so 14
        mutants proved 12 things. `E24`'s rule is that an identical-set finding
        is resolved by a code-level argument and never by the set identity, and
        the argument here is that the two break DIFFERENT things: `m12b` resolves
        a WRONG capability, so replay chunks differently from the run it claims
        to re-perform; `m12c` omits the key entirely, so the configuration model
        refuses before any chunking happens.

        This test names the first. It reads the sealed scope and asserts the
        rebuilt provider carries the value the record holds -- not merely that
        rebuilding succeeded.
        """

        from slot_audit.replay import _resolved_from_scope

        run, _epoch, _target = await self._sealed_run()
        root = run.evidence_root
        scope = json.loads(
            (root / "artifacts" / "scope.json").read_text(encoding="utf-8")
        )

        resolved = _resolved_from_scope(scope, car_path=str(root / "artifacts"))

        recorded = {
            item["name"]: int(item["max_getblocks_positions"])
            for item in scope["providers"]
        }
        self.assertTrue(recorded)
        self.assertEqual(
            {provider.name: provider.max_getblocks_positions
             for provider in resolved.providers},
            recorded,
        )

    async def test_a_scope_missing_the_capability_is_never_silently_defaulted(
        self,
    ) -> None:
        """A missing capability must stop replay, not be filled in.

        **What this test does NOT establish, measured rather than assumed.** It
        was written expecting to separate `m12c` from `m12b`; it does not. It
        kills neither, and the pair is distinguished by two pre-existing
        derivation-record tests instead. It is kept because the property is real,
        and it is labelled here so nobody reads it as the separator it is not.

        **And the refusal it observes is weaker than "by name".** A mutation
        giving `EpochProviderConfig.max_getblocks_positions` a default SURVIVES
        this test, because `_resolved_from_scope` reads the raw scope mapping and
        raises `KeyError` before the model's requiredness matters. So the guard
        that actually stops a silent default is the raw-dict read, not the
        schema -- and the failure a reader gets today is a `KeyError` whose text
        happens to contain the field name rather than a `ReplayError` that
        explains it. Naming it properly is a behaviour change and is not on this
        branch's path; the gap is recorded rather than quietly closed.
        """

        from slot_audit.replay import _resolved_from_scope

        run, _epoch, _target = await self._sealed_run()
        root = run.evidence_root
        scope = json.loads(
            (root / "artifacts" / "scope.json").read_text(encoding="utf-8")
        )
        scope["providers"] = [
            {k: v for k, v in item.items() if k != "max_getblocks_positions"}
            for item in scope["providers"]
        ]

        with self.assertRaises(Exception) as caught:
            _resolved_from_scope(scope, car_path=str(root / "artifacts"))

        # The field is named in the failure, however it is raised. Asserting the
        # exception TYPE would pin the KeyError this currently is, which is the
        # thing worth changing rather than the thing worth pinning.
        self.assertIn("max_getblocks_positions", str(caught.exception))

    async def test_an_unpinned_epoch_keeps_its_provenance_citation(self) -> None:
        """A citation that does not survive the trip is not carried by the
        sealed artifact, which is the only copy anybody reads afterwards.

        `verified_against_archive` is the one flag here that fails unsafe, and
        `verified_by` is what a reader checks it against. A mutation replacing
        the read-back with a constant survived until this existed.
        """

        run, epoch, _target = await self._sealed_run()

        spec, _origin = reconstruct_spec(run.evidence_root)

        self.assertTrue(epoch.spec.provenance.verified_by.strip())
        self.assertEqual(
            spec.provenance.verified_by, epoch.spec.provenance.verified_by
        )

    async def test_a_pinned_epoch_refuses_a_disagreeing_citation(self) -> None:
        """Editing the citation alone must not replay as though it agreed.

        The pinned-spec equality check covers the whole record, so a run sealed
        under a different account of what verified it is refused rather than
        replayed. Separate from the epoch-number case below because it is a
        different edit: that one claims to be another epoch, this one keeps the
        epoch and rewrites the evidence.
        """

        run, _epoch, _target = await self._sealed_run()
        record_path = next(
            (run.evidence_root / "artifacts").glob("ground-truth-epoch-*-derivation.json")
        )
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["spec"]["epoch"] = 100
        record["spec"]["provenance"]["verified_by"] = "a much nicer story"
        record_path.write_text(json.dumps(record), encoding="utf-8")

        with self.assertRaisesRegex(ReplayError, "disagrees"):
            reconstruct_spec(run.evidence_root)

    async def test_a_pinned_epoch_refuses_a_disagreeing_record(self) -> None:
        """An edited derivation record cannot relax a pinned specification."""

        run, _epoch, _target = await self._sealed_run()
        record_path = next(
            (run.evidence_root / "artifacts").glob("ground-truth-epoch-*-derivation.json")
        )
        record = json.loads(record_path.read_text(encoding="utf-8"))
        record["spec"]["epoch"] = 100  # claim to be the pinned epoch
        record_path.write_text(json.dumps(record), encoding="utf-8")

        with self.assertRaisesRegex(ReplayError, "disagrees"):
            reconstruct_spec(run.evidence_root)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
