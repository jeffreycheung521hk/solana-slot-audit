"""The progress channel, attacked as a disclosure path and as a back door.

Two dangers, unrelated to each other, and each gets its own class here.

The first is that a new output channel is a new place for a credential to
escape. The operator's API key travels in the request URL and providers quote
that URL in their diagnostics, so anything that formats prose, exception text,
or a URL puts the key on a terminal. The tests below attack the channel with a
URL, with ``str(exc)``, and with a whole audit run against credential-bearing
endpoints.

The second is that a log becomes evidence. A log is unsealed, unhashed, outside
the manifest and mutable; the moment a verdict consults one, an unverifiable
artifact is deciding the answer. That is attacked structurally, by reading the
module's imports, and behaviourally, by running the same audit twice and
showing that attaching a sink changes no retained byte and no gate.
"""

from __future__ import annotations

import ast
import hashlib
import io
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

from slot_audit.progress import (
    EVENT_REGISTRY,
    EVENT_SPECS,
    NULL_PROGRESS,
    NullProgress,
    ProgressError,
    ProgressEvent,
    ProgressSink,
    StreamProgress,
    build_event,
)
from tests.epoch_support import run_audit

#: A credential in the shape the evidence layer has already shown providers
#: produce: quoted back inside the endpoint's own diagnostic prose.
LEAK = "api-key=progress-leak-token"
LEAKING_URLS = (
    f"https://alpha.invalid/rpc?{LEAK}-a",
    f"https://bravo.invalid/rpc?{LEAK}-b",
)

#: A fixed clock, so the only run-to-run variation left is the per-call
#: wall-clock stamp the evidence layer writes itself.
FIXED_CLOCK = lambda: "2026-01-01T00:00:00.000000Z"  # noqa: E731

SOURCE_ROOT = Path(__file__).resolve().parents[1] / "src" / "slot_audit"


#: Events an ordinary fixture run cannot produce, each for a stated reason.
#:
#: ``header_decode_failed`` needs a defect. ``collection_skipped`` needs an
#: anchor that does not verify, which by definition is not a clean run. The two
#: anchor heartbeats are the interesting ones: they fire once per interval, and
#: the production intervals are a gigabyte and a million sections. A 32-slot
#: fixture is a few hundred sections and a few hundred kilobytes, so it cannot
#: reach either -- which is exactly why the tests for those assert a *rate* with
#: the interval passed in small, rather than asserting that some event appeared.
#: Listing them here rather than widening the set keeps that reasoning visible.
_EVENTS_A_CLEAN_FIXTURE_RUN_CANNOT_REACH = frozenset(
    {
        "header_decode_failed",
        "collection_skipped",
        "anchor_digesting",
        "anchor_parsing",
        # Reachable only when this tool's own chunker is wrong, which a fixture
        # run cannot be without injecting the defect. Its scenario lives in
        # `test_gate_coverage.py::_a_chunking_gap`, where `_chunks` is patched.
        "findings_skipped",
    }
)


class RecordingProgress:
    """A sink that keeps what it was told, so a test can read it back."""

    def __init__(self) -> None:
        self.events: list[ProgressEvent] = []

    def emit(self, event: ProgressEvent) -> None:
        self.events.append(event)

    @property
    def rendered(self) -> str:
        return "\n".join(event.render() for event in self.events)

    def ids(self) -> set[str]:
        return {event.event_id for event in self.events}


def evidence_tree(root: Path) -> dict[str, str]:
    return {
        str(path.relative_to(root)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in sorted(root.rglob("*"))
        if path.is_file()
    }


class ProgressTestCase(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)


class VocabularyTests(unittest.TestCase):
    """A fixed vocabulary, for the same reason the gate registry has one."""

    def test_an_event_outside_the_registry_cannot_be_built(self) -> None:
        with self.assertRaisesRegex(ProgressError, "EVENT_REGISTRY"):
            build_event("everything_is_fine", slot=1)

    def test_a_count_the_event_never_declared_is_refused(self) -> None:
        with self.assertRaisesRegex(ProgressError, "does not declare"):
            build_event("run_started", providers=2, first_slot=1, last_slot=2, mood=3)

    def test_a_count_that_is_not_an_integer_is_refused(self) -> None:
        """The obvious way prose would arrive: as the value of a number."""

        with self.assertRaisesRegex(ProgressError, "must be an int"):
            ProgressEvent(event_id="run_started", counts={"providers": f"two {LEAK}"})

    def test_a_boolean_is_not_a_count(self) -> None:
        with self.assertRaisesRegex(ProgressError, "must be an int"):
            ProgressEvent(event_id="run_started", counts={"providers": True})

    def test_every_declared_event_states_why_it_exists(self) -> None:
        for spec in EVENT_REGISTRY:
            with self.subTest(event=spec.event_id):
                self.assertTrue(spec.title)
                self.assertTrue(spec.rationale)
                self.assertTrue(spec.counts)


class CredentialsCannotReachThisChannelTests(unittest.TestCase):
    """The attack this module was told to expect: prose on the logging path."""

    def test_an_exception_message_cannot_be_passed_as_an_error_type(self) -> None:
        """``str(exc)`` is exactly how a quoted request URL would arrive."""

        message = f"TransportError: POST https://alpha.invalid/rpc?{LEAK} failed"

        with self.assertRaisesRegex(ProgressError, "type name only"):
            build_event("header_decode_failed", error_type=message, slot=1)

    def test_a_url_cannot_be_passed_as_an_endpoint_identity(self) -> None:
        with self.assertRaisesRegex(ProgressError, "fingerprint"):
            build_event(
                "collection_started",
                endpoint_fingerprint=LEAKING_URLS[0],
                first_slot=1,
                last_slot=2,
            )

    def test_a_provider_name_is_not_an_endpoint_identity_either(self) -> None:
        """Operators name providers after accounts. Only the digest travels."""

        with self.assertRaisesRegex(ProgressError, "fingerprint"):
            build_event(
                "collection_started", endpoint_fingerprint="control-a", first_slot=1, last_slot=2
            )

    def test_the_event_has_no_field_that_could_hold_prose(self) -> None:
        """Guard on the cause, not the symptom.

        Every test above attacks a field that exists. This one fails when a new
        field appears, because the guarantee is not "the current fields are
        validated" but "there is nowhere to put prose". Adding a ``detail`` or
        ``message`` field would pass every other test in this file and reopen
        the entire hole, so the field set itself is pinned.
        """

        self.assertEqual(
            set(ProgressEvent.__dataclass_fields__),
            {"event_id", "counts", "endpoint_fingerprint", "error_type"},
        )


class StructuralIsolationTests(unittest.TestCase):
    """What actually keeps a log out of a verdict, asserted rather than claimed.

    The first version of this class was named for a claim that is false on its
    face: that nothing building a :class:`Gate` imports this module. ``audit.py``
    does, fourteen gates' worth, and must -- it is the orchestrator, and nothing
    can report on a run from outside it. The test passed only because it checked
    four modules chosen by hand and the counterexample was not among them.

    So the check no longer takes a list from anybody. It scans every module in
    the package and pins the exact set that knows about this one, which cannot
    miss a module the way a blocklist can. And the guarantee that does the real
    work -- that the sink cannot be read back -- is asserted directly.
    """

    @staticmethod
    def _imported_modules(path: Path) -> set[str]:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        found: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom):
                # level > 0 is a relative import, i.e. inside this package.
                if node.level:
                    found.add(node.module or "")
            elif isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("slot_audit"):
                        found.add(alias.name)
        return found

    def test_the_progress_module_imports_nothing_from_this_package(self) -> None:
        """It cannot read evidence, gates or configuration: it has no handle.

        This is the structural half of "a log is never evidence". A module with
        no reference to the evidence store cannot consult one, and no later
        edit can quietly give it one without failing here.
        """

        self.assertEqual(self._imported_modules(SOURCE_ROOT / "progress.py"), set())

    def test_only_the_orchestrator_and_the_cli_know_this_module_exists(self) -> None:
        """An allowlist over the whole package, not a blocklist over four files.

        ``audit.py`` is in the set openly: it emits, so it imports. What matters
        is that the set stops there -- ``assessment.py`` builds the gates,
        ``verdict.py`` decides, ``report.py`` renders, ``evidence.py`` seals and
        ``preflight.py`` runs its own six gates, and none of them has any way to
        name this module, let alone read from it.
        """

        importers = {
            path.name
            for path in sorted(SOURCE_ROOT.glob("*.py"))
            if "progress" in self._imported_modules(path)
        }

        self.assertEqual(importers, {"audit.py", "cli.py"})
        # Named individually as well, so a failure says which line was crossed
        # rather than only that the set changed.
        for name in (
            "assessment.py",
            "verdict.py",
            "report.py",
            "evidence.py",
            "preflight.py",
            "replay.py",
            "continuity.py",
        ):
            with self.subTest(module=name):
                self.assertTrue((SOURCE_ROOT / name).is_file(), f"{name} moved")
                self.assertNotIn("progress", self._imported_modules(SOURCE_ROOT / name))

    def test_the_sink_protocol_offers_no_way_to_read_what_was_emitted(self) -> None:
        """The guarantee that survives ``audit.py`` importing this module.

        Isolation here is not a module boundary -- the orchestrator is on both
        sides of it. It is that there is nothing to read: one write-only method,
        and no sink that keeps anything a caller can ask for. Adding
        ``events()`` or ``last()`` is what would let a gate consult a log, so
        the method set is pinned and adding one has to be deliberate.
        """

        self.assertEqual(
            {name for name in dir(ProgressSink) if not name.startswith("_")},
            {"emit"},
        )
        for sink in (NullProgress(), StreamProgress(io.StringIO())):
            with self.subTest(sink=type(sink).__name__):
                public = {name for name in dir(sink) if not name.startswith("_")}
                self.assertEqual(public, {"emit"}, "this sink can be read back")


class LogsAreNotEvidenceTests(ProgressTestCase):
    """Attaching a sink must change nothing that a conclusion rests on."""

    async def _paired_runs(self) -> tuple[Any, Any, Any, RecordingProgress]:
        sink = RecordingProgress()
        quiet_a = await run_audit(
            directory=self.tmp_path / "quiet-a", progress=NULL_PROGRESS, now=FIXED_CLOCK
        )
        quiet_b = await run_audit(
            directory=self.tmp_path / "quiet-b", progress=NULL_PROGRESS, now=FIXED_CLOCK
        )
        loud = await run_audit(
            directory=self.tmp_path / "loud", progress=sink, now=FIXED_CLOCK
        )
        return quiet_a, quiet_b, loud, sink

    async def test_a_sink_introduces_no_divergence_a_second_quiet_run_would_not(
        self,
    ) -> None:
        """The honest form of "changes no evidence byte".

        The evidence layer stamps each call with its own wall clock, so two
        identical quiet runs already differ in 62 files. Claiming byte equality
        would therefore be false. What is true, and what matters, is that
        attaching a sink adds nothing to that set: every file that differs
        between the quiet run and the logging run already differs between two
        quiet runs.
        """

        quiet_a, quiet_b, loud, sink = await self._paired_runs()
        a, b, c = (
            evidence_tree(quiet_a.evidence_root),
            evidence_tree(quiet_b.evidence_root),
            evidence_tree(loud.evidence_root),
        )

        self.assertTrue(sink.events, "the logging run recorded nothing to compare")
        self.assertEqual(set(a), set(b))
        self.assertEqual(set(a), set(c), "logging changed which files exist")

        volatile = {path for path in a if a[path] != b[path]}
        with_logging = {path for path in a if a[path] != c[path]}
        self.assertEqual(
            sorted(with_logging - volatile),
            [],
            "attaching a progress sink changed a file that is otherwise stable",
        )

    async def test_every_retained_response_byte_is_identical(self) -> None:
        """The bytes the audit actually reasons about do not move at all."""

        quiet_a, _quiet_b, loud, _sink = await self._paired_runs()
        a, c = evidence_tree(quiet_a.evidence_root), evidence_tree(loud.evidence_root)

        raw = [path for path in a if "raw/" in path]
        # Non-empty on purpose: a glob that finds nothing would pass silently,
        # which is how this repository's sharding change once hid a dead test.
        self.assertGreater(len(raw), 20, "no retained responses were compared")
        for path in raw:
            with self.subTest(path=path):
                self.assertEqual(a[path], c[path])

    async def test_a_sink_changes_no_gate_and_no_conclusion(self) -> None:
        quiet_a, _quiet_b, loud, _sink = await self._paired_runs()

        self.assertEqual(
            [(gate.gate_id, gate.status) for gate in quiet_a.assessment.gates],
            [(gate.gate_id, gate.status) for gate in loud.assessment.gates],
        )
        self.assertEqual(
            quiet_a.conclusion.to_payload(), loud.conclusion.to_payload()
        )
        self.assertEqual(len(quiet_a.findings), len(loud.findings))

    async def test_nothing_the_channel_said_appears_in_the_sealed_tree(self) -> None:
        """The direction the divergence test above cannot see.

        Comparing a quiet run against a logging run catches a sink that
        *changes* the evidence. It cannot catch a run that writes progress into
        the evidence store unconditionally, because then both runs carry it and
        the comparison is clean. That gap was found by mutation -- recording an
        artifact into the store survived every other test in this file -- so
        the property is asserted directly here: nothing this channel said is in
        the sealed tree.

        It matters because a progress record inside the manifest is an
        operational note wearing evidence's authority. The audit's conclusions
        rest on retained provider bytes, and a line this module composed about
        its own progress is not one of those.
        """

        sink = RecordingProgress()
        run = await run_audit(directory=self.tmp_path / "nomix", progress=sink)

        self.assertTrue(sink.events)
        spoken = sorted({event.event_id for event in sink.events})
        self.assertGreater(len(spoken), 3, "too few events to make this a real scan")

        # Whole-token matching, because the manifest legitimately carries
        # ``run_started_at`` and a substring scan would call that a leak.
        patterns = {event_id: re.compile(rf"\b{event_id}\b") for event_id in spoken}
        lines = [event.render() for event in sink.events]

        scanned = 0
        for path in sorted(run.evidence_root.rglob("*")):
            if not path.is_file():
                continue
            scanned += 1
            body = path.read_bytes().decode("utf-8", "replace")
            for event_id, pattern in patterns.items():
                self.assertIsNone(
                    pattern.search(body), f"{event_id} reached {path}"
                )
            for line in lines:
                self.assertNotIn(line, body, path)
        self.assertGreater(scanned, 50, "the evidence tree was not actually scanned")

    async def test_the_log_is_written_outside_the_sealed_tree(self) -> None:
        """An operational file, in an operational place."""

        directory = self.tmp_path / "onfile"
        directory.mkdir(parents=True)
        log_path = directory / "progress.log"
        with log_path.open("w", encoding="utf-8") as handle:
            run = await run_audit(
                directory=directory / "run",
                progress=StreamProgress(handle, now=FIXED_CLOCK),
                now=FIXED_CLOCK,
            )

        self.assertTrue(log_path.read_text(encoding="utf-8").strip())
        self.assertNotIn(run.evidence_root, log_path.parents)
        # And nothing in the sealed tree quotes it.
        for path in run.evidence_root.rglob("*"):
            if path.is_file():
                self.assertNotIn(
                    "progress.log", path.read_bytes().decode("utf-8", "replace"), path
                )


class EmissionTests(ProgressTestCase):
    """A declared event nobody emits is dead vocabulary, and says so here."""

    async def test_a_clean_run_emits_every_event_that_does_not_need_a_defect(
        self,
    ) -> None:
        sink = RecordingProgress()
        await run_audit(directory=self.tmp_path / "clean", progress=sink)

        self.assertEqual(
            sink.ids(),
            set(EVENT_SPECS) - _EVENTS_A_CLEAN_FIXTURE_RUN_CANNOT_REACH,
            "an event is declared but never reached by an ordinary run",
        )
        # Progress is stated as sealed work, not attempted work: a shard's
        # count only advances once the shard closes.
        sealed = [item for item in sink.events if item.event_id == "shard_sealed"]
        self.assertTrue(sealed)
        for event in sealed:
            self.assertLessEqual(event.counts["slots_done"], event.counts["slots_total"])

    async def test_a_decode_failure_reports_the_type_name_and_the_evidence_keeps_the_rest(
        self,
    ) -> None:
        """The asymmetry the channel is built on, executed rather than asserted.

        The indeterminate record keeps the decoder's whole sentence, because a
        reviewer needs it. The progress line gets the exception's type name and
        nothing else, because an operator's terminal is not a place to put text
        an endpoint influenced.
        """

        from slot_audit.negative_controls import build_simulated_epoch
        from tests.epoch_support import get_block_answers

        epoch = build_simulated_epoch()
        target = epoch.produced_slots[5]
        sink = RecordingProgress()
        run = await run_audit(
            directory=self.tmp_path / "decode",
            epoch=epoch,
            handler_wrappers={"control-a": get_block_answers(target, {"blockhash": 1234})},
            progress=sink,
        )

        failures = [item for item in sink.events if item.event_id == "header_decode_failed"]
        self.assertTrue(failures, "the decode failure never reached the channel")
        self.assertEqual(failures[0].error_type, "HeaderDecodeError")
        self.assertEqual(failures[0].counts["slot"], target)
        self.assertNotIn(" ", failures[0].error_type)
        # The full sentence survives where it belongs.
        matters = [
            item for item in run.indeterminate if item.subject.startswith("provider_header:")
        ]
        self.assertTrue(matters)
        self.assertIn("getBlock result", matters[0].reason)


class CredentialBearingRunTests(ProgressTestCase):
    """The whole channel, against endpoints whose URLs carry a key."""

    async def test_a_run_against_credential_bearing_endpoints_logs_no_credential(
        self,
    ) -> None:
        sink = RecordingProgress()
        stream = io.StringIO()
        run = await run_audit(
            directory=self.tmp_path / "creds",
            provider_urls=LEAKING_URLS,
            progress=sink,
        )
        for event in sink.events:
            StreamProgress(stream, now=FIXED_CLOCK).emit(event)

        for body in (sink.rendered, stream.getvalue()):
            self.assertNotIn(LEAK, body)
            self.assertNotIn("api-key", body)
            self.assertNotIn("https://", body)
            self.assertNotIn("alpha.invalid", body)
            self.assertNotIn("bravo.invalid", body)
        # The endpoints were named -- as digests, which is the whole point.
        named = {item.endpoint_fingerprint for item in sink.events if item.endpoint_fingerprint}
        self.assertEqual(len(named), 2)
        for fingerprint in named:
            self.assertEqual(len(fingerprint), 64)
            self.assertTrue(all(char in "0123456789abcdef" for char in fingerprint))
        self.assertTrue(run.evidence_root.is_dir())


class StreamProgressTests(unittest.TestCase):
    def test_each_event_is_one_flushed_line(self) -> None:
        flushes: list[int] = []

        class CountingStream(io.StringIO):
            def flush(self) -> None:
                flushes.append(self.tell())

        stream = CountingStream()
        sink = StreamProgress(stream, now=FIXED_CLOCK)
        sink.emit(build_event("run_started", providers=2, first_slot=1, last_slot=9))
        sink.emit(build_event("run_completed", gates_passed=1, gates_total=2, findings=0))

        lines = stream.getvalue().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertEqual(len(flushes), 2, "a buffered progress line is not progress")
        self.assertTrue(all(line.startswith("2026-01-01T") for line in lines))
        self.assertIn("run_started first_slot=1 last_slot=9 providers=2", lines[0])


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
