"""An interrupted audit, continued -- and held to the uninterrupted one.

The acceptance line, fixed in review before this was written: a run interrupted
and resumed must reach the same result as one that was never interrupted, its
resume must be verifiable in the evidence it seals, being interrupted twice must
not be worse than once, and the interruption must be forced somewhere ugly
rather than somewhere convenient.

"The same result" needs saying precisely, because it cannot mean byte equality
of the whole tree. The evidence layer stamps every call with its own wall clock,
and a resumed run necessarily contains *more* than an uninterrupted one: the
records of the calls it made before it was interrupted are still there, sealed,
and so are the ones it made afterwards. What must be identical is everything the
run concludes -- gates, findings, counts, classification -- and what must
additionally be true is that the retained bytes the conclusion cites are the
same bytes.
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.evidence import (
    MANIFEST_NAME,
    EvidenceStore,
    resume_for_run,
    verify_manifest,
)
from slot_audit.negative_controls import build_simulated_epoch
from tests.epoch_support import SimulatedInterruption, interrupt_after, run_audit

FIXED = "2026-01-01T00:00:00.000000Z"


def conclusion_of(run) -> dict:
    """Everything the run concluded, with nothing that varies between runs."""

    return {
        "result": run.conclusion.result.value,
        "gates": [(g.gate_id, g.status.value) for g in run.assessment.gates],
        "findings": [
            (f.slot, f.classification.value if hasattr(f, "classification") else None)
            for f in run.findings
        ],
        "finding_count": len(run.findings),
        "indeterminate": run.conclusion.indeterminate_count,
        "tally": run.tally.to_payload(),
    }


class ResumeRunTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def uninterrupted(self, name: str = "whole", **kwargs):
        return await run_audit(
            directory=self.tmp_path / name,
            epoch=build_simulated_epoch(),
            shard_slots=4,
            **kwargs,
        )

    async def interrupted_then_resumed(self, name: str, *, after: int, rounds: int = 1):
        """Run, crash, reopen, continue -- as many times as asked."""

        directory = self.tmp_path / name
        epoch = build_simulated_epoch()
        for attempt in range(rounds):
            store = (
                EvidenceStore(directory / "evidence")
                if attempt == 0
                else None
            )
            events = ()
            if store is None:
                store, events = resume_for_run(directory / "evidence", now=lambda: FIXED)
            with self.assertRaises(SimulatedInterruption):
                await run_audit(
                    directory=directory,
                    epoch=epoch,
                    shard_slots=4,
                    evidence=store,
                    resume_events=events,
                    interrupt=interrupt_after(after * (attempt + 1)),
                )
        store, chain = resume_for_run(directory / "evidence", now=lambda: FIXED)
        run = await run_audit(
            directory=directory,
            epoch=epoch,
            shard_slots=4,
            evidence=store,
            resume_events=chain,
        )
        return run, chain


class TheResumedRunConcludesTheSameThingTests(ResumeRunTestCase):
    async def test_an_interrupted_run_reaches_the_uninterrupted_conclusion(self) -> None:
        whole = await self.uninterrupted("whole")
        resumed, events = await self.interrupted_then_resumed("broken", after=6)

        self.assertTrue(events, "the run was never actually interrupted")
        self.assertEqual(conclusion_of(resumed), conclusion_of(whole))

    async def test_the_blocks_it_did_not_re_ask_for_link_the_same_way(self) -> None:
        """The sealed segments are decoded rather than re-collected.

        The headers themselves are internal, so what is compared is the thing
        built out of them: the hash-link chains. A header decoded wrongly, or a
        segment silently skipped, shows up here as a mismatch or as a chain
        shorter than the one the uninterrupted run validated. The link counts
        are asserted non-zero so that two empty chains cannot agree with each
        other -- which is how the first version of this test passed while
        comparing nothing at all.
        """

        whole = await self.uninterrupted("whole-h")
        resumed, _events = await self.interrupted_then_resumed("broken-h", after=7)

        by_population = {
            item.to_payload()["population"]: item.to_payload() for item in whole.continuity
        }
        resumed_by_population = {
            item.to_payload()["population"]: item.to_payload()
            for item in resumed.continuity
        }

        provider_chains = [
            name for name in by_population if name.startswith("provider_chain:")
        ]
        self.assertTrue(provider_chains, "no provider chain was validated at all")
        for name in provider_chains:
            with self.subTest(population=name):
                self.assertGreater(
                    by_population[name]["links_checked"],
                    0,
                    "an empty chain proves nothing by matching another empty one",
                )
                self.assertEqual(resumed_by_population[name], by_population[name])

    async def test_being_interrupted_twice_is_no_worse_than_once(self) -> None:
        whole = await self.uninterrupted("whole-2")
        once, first_events = await self.interrupted_then_resumed("once", after=6)
        twice, second_events = await self.interrupted_then_resumed(
            "twice", after=4, rounds=2
        )

        self.assertGreater(len(second_events), len(first_events))
        self.assertEqual(conclusion_of(twice), conclusion_of(whole))
        self.assertEqual(conclusion_of(twice), conclusion_of(once))

        # The property that matters lives in the sealed record, not in this
        # test's local list: a run interrupted twice must *say* so, with both
        # reopenings' own discard counts, oldest first. The first version of
        # this test held the chain in a variable while the sealed record
        # admitted to one resume -- the reviewer's double-crash attack caught
        # it, because provenance seals only at finalize and the first event
        # died with the second crash. See U9.
        sealed_twice = json.loads(
            (twice.evidence_root / "provenance.json").read_text(encoding="utf-8")
        )
        self.assertEqual(sealed_twice["resume_count"], 2)
        self.assertEqual(
            [item["at"] for item in sealed_twice["resume_events"]],
            [event.at for event in second_events],
        )
        self.assertEqual(
            sealed_twice["resume_events"],
            [event.to_payload() for event in second_events],
        )
        sealed_once = json.loads(
            (once.evidence_root / "provenance.json").read_text(encoding="utf-8")
        )
        self.assertEqual(sealed_once["resume_count"], 1)


class TheResumeIsInTheEvidenceTests(ResumeRunTestCase):
    async def test_the_sealed_run_says_it_was_resumed_and_how_often(self) -> None:
        resumed, events = await self.interrupted_then_resumed("recorded", after=7)

        sealed = json.loads(
            (resumed.evidence_root / "provenance.json").read_text(encoding="utf-8")
        )
        self.assertEqual(sealed["resume_count"], 1)
        recorded = sealed["resume_events"][0]
        self.assertEqual(recorded["at"], FIXED)
        self.assertGreater(recorded["trusted_root_entries"], 0)
        # The interruption landed inside a shard, so one was discarded.
        self.assertTrue(recorded["discarded_shards"])
        self.assertGreater(recorded["discarded_files"], 0)
        self.assertEqual(recorded, events[-1].to_payload())

    async def test_an_uninterrupted_run_says_it_was_not(self) -> None:
        whole = await self.uninterrupted("clean")

        sealed = json.loads(
            (whole.evidence_root / "provenance.json").read_text(encoding="utf-8")
        )
        self.assertEqual(sealed["resume_count"], 0)
        self.assertEqual(sealed["resume_events"], [])

    async def test_the_journal_and_the_sealed_chain_are_the_same_record(self) -> None:
        """Each reopening journals its event into the store as it happens.

        The journal is what lets the chain survive the crash *between* resumes;
        provenance is the run's own sealed summary of it. They must agree --
        two records of the same history that disagree would be worse than
        either alone -- and both are inside the manifest's closed world.
        """

        resumed, events = await self.interrupted_then_resumed(
            "journalled", after=4, rounds=2
        )

        journal_dir = resumed.evidence_root / "artifacts" / "resume-events"
        journalled = [
            json.loads(path.read_text(encoding="utf-8"))
            for path in sorted(journal_dir.glob("*.json"))
        ]
        sealed = json.loads(
            (resumed.evidence_root / "provenance.json").read_text(encoding="utf-8")
        )
        self.assertEqual(journalled, sealed["resume_events"])
        self.assertEqual(len(journalled), 2)

    async def test_the_resumed_evidence_tree_verifies_whole(self) -> None:
        resumed, _events = await self.interrupted_then_resumed("verify", after=6)

        self.assertTrue((resumed.evidence_root / MANIFEST_NAME).is_file())
        verification = verify_manifest(resumed.evidence_root)

        self.assertTrue(verification.ok, verification.describe())
        self.assertEqual(verification.unsealed_shards, ())


class TheInterruptionLandsSomewhereUglyTests(ResumeRunTestCase):
    """P1's rule: the convenient interruption point proves the least."""

    async def _crash_at(self, name: str, after: int):
        directory = self.tmp_path / name
        epoch = build_simulated_epoch()
        store = EvidenceStore(directory / "evidence")
        with self.assertRaises(SimulatedInterruption):
            await run_audit(
                directory=directory,
                epoch=epoch,
                shard_slots=4,
                evidence=store,
                interrupt=interrupt_after(after),
            )
        return directory, epoch

    async def test_interrupting_inside_a_shard_discards_the_work_it_held(self) -> None:
        directory, _epoch = await self._crash_at("midshard", 7)

        _store, events = resume_for_run(directory / "evidence", now=lambda: FIXED)

        event = events[-1]
        self.assertTrue(event.discarded_shards, "nothing was in flight to discard")
        self.assertGreater(
            event.discarded_files, 0, "the discarded segment held no evidence"
        )
        self.assertTrue(event.verified_shards, "no completed segment survived")

    async def test_interrupting_on_a_shard_boundary_discards_an_empty_one(self) -> None:
        """The uglier of the two, and the one a convenient test would miss.

        A shard directory is created the moment it opens, before any call is
        recorded into it, so a crash on the first call of a segment leaves a
        shard that exists, is unsealed, and holds nothing at all. It must still
        be discarded and still be named -- zero files removed is a fact about
        the segment, not a reason to stay quiet about it.
        """

        directory, epoch = await self._crash_at("boundary", 6)

        store, events = resume_for_run(directory / "evidence", now=lambda: FIXED)

        event = events[-1]
        self.assertTrue(event.discarded_shards, "the empty segment was not named")
        self.assertEqual(event.discarded_files, 0)
        self.assertEqual(len(event.verified_shards), 2)
        # And it resumes from there to the same conclusion.
        run = await run_audit(
            directory=directory, epoch=epoch, shard_slots=4,
            evidence=store, resume_events=events,
        )
        whole = await self.uninterrupted("boundary-whole")
        self.assertEqual(conclusion_of(run), conclusion_of(whole))

    async def test_interrupting_on_the_very_first_call_still_resumes(self) -> None:
        """No shard has been opened, and nothing has been sealed."""

        directory = self.tmp_path / "first"
        epoch = build_simulated_epoch()
        store = EvidenceStore(directory / "evidence")
        with self.assertRaises(SimulatedInterruption):
            await run_audit(
                directory=directory,
                epoch=epoch,
                shard_slots=4,
                evidence=store,
                interrupt=interrupt_after(0),
            )

        store, events = resume_for_run(directory / "evidence", now=lambda: FIXED)
        run = await run_audit(
            directory=directory, epoch=epoch, shard_slots=4,
            evidence=store, resume_events=events,
        )
        whole = await self.uninterrupted("first-whole")

        self.assertEqual(conclusion_of(run), conclusion_of(whole))

    async def test_a_block_that_would_not_decode_still_will_not_after_a_resume(
        self,
    ) -> None:
        """A resumed run must not get a cleaner answer for having been interrupted.

        The bytes of an undecodable block are retained and the shard holding them
        seals normally, so on resume that segment is decoded rather than
        re-collected — and the decode fails again, exactly as it did the first
        time. Swallowing it there would quietly drop an indeterminate finding
        that the uninterrupted run reports, which is a resumed run reaching a
        *better* conclusion than the evidence supports.
        """

        from tests.epoch_support import get_block_answers

        epoch = build_simulated_epoch()
        target = epoch.produced_slots[1]
        broken = {"control-a": get_block_answers(target, {"blockhash": 1234})}

        whole = await run_audit(
            directory=self.tmp_path / "broken-whole",
            epoch=epoch,
            shard_slots=4,
            handler_wrappers=broken,
        )
        undecodable = [
            item for item in whole.indeterminate
            if item.subject.startswith("provider_header:") and item.slot == target
        ]
        self.assertTrue(
            undecodable, "the fixture did not actually produce an undecodable block"
        )

        directory = self.tmp_path / "broken-resumed"
        store = EvidenceStore(directory / "evidence")
        with self.assertRaises(SimulatedInterruption):
            await run_audit(
                directory=directory, epoch=epoch, shard_slots=4,
                handler_wrappers=broken, evidence=store,
                interrupt=interrupt_after(7),
            )
        store, events = resume_for_run(directory / "evidence", now=lambda: FIXED)
        resumed = await run_audit(
            directory=directory, epoch=epoch, shard_slots=4,
            handler_wrappers=broken, evidence=store, resume_events=events,
        )

        recovered = [
            item for item in resumed.indeterminate
            if item.subject.startswith("provider_header:") and item.slot == target
        ]
        self.assertEqual(len(recovered), len(undecodable))
        self.assertEqual(recovered[0].reason, undecodable[0].reason)
        self.assertEqual(conclusion_of(resumed), conclusion_of(whole))

    async def test_a_re_performed_artifact_that_disagrees_refuses_the_run(self) -> None:
        """The check that makes "trust and disclose" more than a disclosure."""

        directory = self.tmp_path / "disagree"
        epoch = build_simulated_epoch()
        store = EvidenceStore(directory / "evidence")
        with self.assertRaises(SimulatedInterruption):
            await run_audit(
                directory=directory, epoch=epoch, shard_slots=4,
                evidence=store, interrupt=interrupt_after(6),
            )

        # Someone edits an adopted artifact between the crash and the resume.
        scope = directory / "evidence" / "artifacts" / "scope.json"
        payload = json.loads(scope.read_text(encoding="utf-8"))
        payload["collection"]["getblocks_chunk_size"] = 1
        scope.write_text(json.dumps(payload), encoding="utf-8")

        store, events = resume_for_run(directory / "evidence", now=lambda: FIXED)

        with self.assertRaises(Exception) as caught:
            await run_audit(
                directory=directory, epoch=epoch, shard_slots=4,
                evidence=store, resume_events=events,
            )
        self.assertIn("not a continuation", str(caught.exception))


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
