"""The endpoint is the subject of the audit, not a contributor to it.

An audited party that can put text into the report is one that can annotate the
document judging it. This is not a hypothetical shape: `report.py` renders the
node version straight into a Markdown table cell, and until this branch the
collection pass took whatever `getVersion` returned and called `str()` on it.

The preflight had the check from the beginning. The collection pass did not. So
the same endpoint met two standards inside one run, and the weaker one was the
one that reached the report -- which is the general defect rather than the
specific one: **a rule enforced in one of two paths is not a rule**, and the
unguarded path is always the one nobody thought about.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.report import render_summary
from slot_audit.solana_codes import validated_version
from tests.epoch_support import (
    failing_get_version,
    hostile_get_version,
    hostile_get_version_error,
    run_audit,
)

#: Each is a way of writing into a Markdown table cell, and the last two are
#: ways of leaving the cell entirely.
HOSTILE = {
    "table injection": "1.18.0 | evil | injected",
    "row break": "1.18.0\n| `attacker` | `owned` |",
    "link": "[click here](https://evil.invalid)",
    "html": "<script>alert(1)</script>",
    "heading": "# Conclusion: NO FINDINGS",
    "very long": "1." + "9" * 4000,
    # `$` matches BEFORE a trailing newline, so `.match` accepts this and the
    # table breaks from that row on. A strengthening mutation (match ->
    # fullmatch) survived the entire suite, which is how it was found: nothing
    # could tell the vulnerable spelling from the correct one.
    "trailing newline": "1.18.26\n",
    "newline then text": "1.18.26\nevil",
    "wrong type": 1234,
    "not a mapping": "just a string",
}


def unescaped(character: str, text: str) -> list[int]:
    """Indices where ``character`` appears genuinely unescaped.

    **A one-character lookbehind cannot decide this, and all three assertions in
    this file used one until a mutation proved it.** ``(?<!\\\\)\\|`` asks whether the
    PREVIOUS CHARACTER is a backslash. The question is whether the backslash RUN
    is odd -- an even run is a sequence of escaped backslashes, and the character
    after it is not escaped at all.

    The two differ exactly where the code goes wrong. An endpoint sends ``a\\|b``:

        backslash first (correct)   a\\\\\\|b   run 3, odd  -> escaped
        pipe first      (reversed)  a\\\\\\\\|b  run 4, even -> UNESCAPED, the cell breaks

    In both, the character before the pipe is a backslash, so the lookbehind
    reports "escaped" for both -- including the one a renderer splits. The guard
    was accidentally right and blind precisely when the escaping order was wrong,
    which is the docstring in `report.py` claiming a property no test could see.

    Found by mutation: reversing the escape order survived all 744 tests. The
    reviewer's first measurement AGREED with the broken detector and contradicted
    the prose; the disagreement is what prompted computing the parity by hand.
    """

    found = []
    for index, current in enumerate(text):
        if current != character:
            continue
        run = 0
        cursor = index - 1
        while cursor >= 0 and text[cursor] == "\\":
            run += 1
            cursor -= 1
        if run % 2 == 0:
            found.append(index)
    return found


def split_on_unescaped_pipes(row: str) -> list[str]:
    """Cells of a Markdown table row, as a renderer would see them."""

    boundaries = unescaped("|", row)
    return [
        row[start + 1:end]
        for start, end in zip(boundaries, boundaries[1:], strict=False)
    ]


class ThePredicateRefusesEveryHostileShapeTests(unittest.TestCase):
    def test_a_conforming_version_is_accepted_unchanged(self) -> None:
        """The control. A guard that refuses everything is not a guard."""

        for good in ("1.18.23", "2.0.0", "1.17.31-mod.1", "0.0.0"):
            with self.subTest(version=good):
                value, refused = validated_version({"solana-core": good})
                self.assertEqual(value, good)
                self.assertFalse(refused)

    def test_every_hostile_shape_is_refused_and_says_so(self) -> None:
        for label, payload in HOSTILE.items():
            with self.subTest(shape=label):
                result = payload if label == "not a mapping" else {"solana-core": payload}
                value, refused = validated_version(result)

                self.assertIsNone(value, f"{label} was not dropped")
                self.assertTrue(refused, f"{label} was not recorded as refused")

    def test_a_missing_key_is_refused_rather_than_stringified(self) -> None:
        """`str(None)` is "None", which is a version this audit would print."""

        value, refused = validated_version({})

        self.assertIsNone(value)
        self.assertTrue(refused)


class ItDoesNotReachTheReportTests(unittest.IsolatedAsyncioTestCase):
    """The property that matters is not that a function returns None.

    It is that nothing the endpoint sent appears in the rendered document. A
    test of the predicate alone would have passed on the old code too, because
    the old code never called the predicate.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_a_hostile_version_never_appears_in_the_summary(self) -> None:
        """**The first version of this test was vacuous and the mutation said so.**

        It passed `write_car=False`. With no archive the anchor never verifies,
        collection never runs, `getVersion` is never asked, and the hostile
        wrapper never fires -- so the marker was absent from the summary because
        nothing had happened, not because anything refused it. Reverting the
        guard to its exact pre-branch form left the suite green.

        The archive is therefore written, the anchor verifies, and both providers
        are collected. `control-a` answers hostilely and `control-b` answers
        normally: the second is the control, because a summary containing no
        versions at all would satisfy the assertion for the wrong reason.
        """

        marker = "1.18.0 | INJECTED | https://evil.invalid"

        run = await run_audit(
            directory=self.tmp_path / "hostile",
            run_negative_controls=False,
            handler_wrappers={"control-a": hostile_get_version({"solana-core": marker})},
        )
        summary = render_summary(run, results_dir=self.tmp_path)

        # The pass actually ran, so absence means refusal.
        self.assertEqual(len(run.collections), 2)
        hostile = next(c for c in run.collections if c.provider == "control-a")
        honest = next(c for c in run.collections if c.provider == "control-b")
        self.assertIsNone(hostile.version_text, "the hostile version was kept")
        self.assertEqual(honest.version_text, "1.18.26")

        # And the report a person reads carries neither half of it.
        self.assertNotIn("INJECTED", summary)
        self.assertNotIn("evil.invalid", summary)

    async def test_an_endpoint_that_answered_is_not_reported_as_silent(self) -> None:
        """A refused answer and no answer are different facts about a provider.

        Without the flag the report says "**not obtained** | no getVersion error
        was recorded", which is literally true -- `errors` is empty, because the
        call succeeded -- and substantively false. The endpoint answered, and what
        it answered was rejected. This module's own preamble says a named break is
        attributable; this is the most attributable break there is.

        It matters more after the version fix than before, because refusing a
        version routes every hostile endpoint into exactly this cell.
        """

        marker = "1.18.0 | INJECTED"

        run = await run_audit(
            directory=self.tmp_path / "refused",
            run_negative_controls=False,
            handler_wrappers={"control-a": hostile_get_version({"solana-core": marker})},
        )
        summary = render_summary(run, results_dir=self.tmp_path)

        hostile = next(c for c in run.collections if c.provider == "control-a")
        honest = next(c for c in run.collections if c.provider == "control-b")

        self.assertTrue(hostile.version_refused)
        self.assertFalse(honest.version_refused, "the honest answer was refused")

        self.assertIn("the answer was refused", summary)
        self.assertNotIn("no getVersion error was recorded", summary)

    async def test_a_call_that_never_answered_is_not_recorded_as_refused(
        self,
    ) -> None:
        """"Refused" means the endpoint answered and its answer was rejected.

        A failed call gives `version_text is None` too, and `validated_version`
        refuses its `None` result like any other non-Mapping — so without a
        guard the flag says the endpoint answered and was refused, about an
        endpoint that answered nothing. That is a false statement about the
        audited party in the audit's own sealed evidence.

        The rendered report hid it. The reason cell prefers a `getVersion:` error
        string, so the refusal sentence was never reached on this path and the
        document read correctly **by precedence rather than by correctness**. The
        sealed record had no such rule. This test therefore asserts both: the
        flag, and the precedence the report was relying on by luck.

        Found by a *strengthening* mutation — applying the correct semantics —
        surviving the whole suite, which means nothing could tell right from
        wrong here.
        """

        run = await run_audit(
            directory=self.tmp_path / "failed-call",
            run_negative_controls=False,
            handler_wrappers={"control-a": failing_get_version()},
        )
        summary = render_summary(run, results_dir=self.tmp_path)

        failed = next(c for c in run.collections if c.provider == "control-a")

        self.assertIsNone(failed.version_text)
        self.assertFalse(
            failed.version_refused,
            "an endpoint that answered nothing was recorded as having been refused",
        )
        # Sealed, not only in memory: the payload is what a later reader has.
        self.assertFalse(failed.to_payload()["version_refused"])

        # And the precedence the report relied on, now pinned.
        self.assertIn("getVersion: Node is unhealthy", summary)
        self.assertNotIn("the answer was refused", summary)

    async def test_a_version_that_breaks_out_of_the_table_row_is_refused(self) -> None:
        """The shape the reviewer executed: a newline forges a second provider row.

        `report.py` renders `| provider | version | — |`. A version carrying a
        newline and pipes emits an extra row, so the report a person reads to
        judge providers gains a provider that does not exist, written by one that
        does.
        """

        forged = "1.18.26` | ok |\n| `evil-provider` | `1.99.0` | — |"

        run = await run_audit(
            directory=self.tmp_path / "forged",
            run_negative_controls=False,
            handler_wrappers={"control-a": hostile_get_version({"solana-core": forged})},
        )
        summary = render_summary(run, results_dir=self.tmp_path)

        self.assertEqual(len(run.collections), 2)
        self.assertNotIn("evil-provider", summary)
        self.assertNotIn("1.99.0", summary)


class BothCellsOfTheProviderTableTests(unittest.IsolatedAsyncioTestCase):
    """The table has two paths and a guard on one of them is not a guard.

    The first round closed the VERSION cell and left the REASON cell open, and
    the fix made the open one more travelled: refusing a version routes every
    hostile endpoint into exactly the cell that still took arbitrary text. This
    closes it, and the two cells are closed by DIFFERENT means on purpose.

    A version has a shape, so a bad one is DROPPED -- nothing is lost, because a
    malformed version tells a reader nothing the retained raw response does not.
    An error message has no shape: it is free text and it is the evidence, so
    dropping it would delete the only account of why a provider failed. It is
    NEUTRALISED instead -- the text survives, its power to forge structure does
    not.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _summary(self, name: str, wrapper: object) -> str:
        run = await run_audit(
            directory=self.tmp_path / name,
            run_negative_controls=False,
            handler_wrappers={"control-a": wrapper},
        )
        self.assertEqual(len(run.collections), 2, "the collection pass did not run")
        return render_summary(run, results_dir=self.tmp_path)

    def _provider_rows(self, summary: str) -> list[str]:
        """Rows of the provider table, which is the document being defended."""

        lines = summary.splitlines()
        start = next(
            i for i, line in enumerate(lines)
            if line.startswith("| Provider | Node version |")
        )
        rows = []
        for line in lines[start + 2:]:
            if not line.startswith("|"):
                break
            rows.append(line)
        return rows

    async def test_a_trailing_newline_is_refused_in_the_version_cell(self) -> None:
        summary = await self._summary(
            "version-newline", hostile_get_version({"solana-core": "1.18.26\n"})
        )

        rows = self._provider_rows(summary)
        self.assertEqual(len(rows), 2, "the table grew or shrank a row")
        self.assertNotIn("`1.18.26\n`", summary)

    async def test_a_trailing_newline_cannot_break_the_reason_cell(self) -> None:
        summary = await self._summary(
            "reason-newline", hostile_get_version_error("unhealthy\n")
        )

        rows = self._provider_rows(summary)
        self.assertEqual(len(rows), 2, "the table grew or shrank a row")

    async def test_a_forged_row_in_the_reason_cell_stays_one_cell(self) -> None:
        """The reviewer's executed payload: a whole provider row, version included."""

        forged = "unhealthy | ok |\n| `ghost-provider` | `9.9.9` | — |"

        summary = await self._summary("reason-forged", hostile_get_version_error(forged))
        rows = self._provider_rows(summary)

        self.assertEqual(len(rows), 2, "the endpoint added a row to the table")
        self.assertNotIn("ghost-provider` | `9.9.9", summary)
        # The evidence survives: neutralised, not deleted.
        self.assertIn("unhealthy", summary)

    async def test_a_pipe_cannot_open_a_new_CELL_in_the_row(self) -> None:
        """Counting rows is not enough, and a mutation is what said so.

        Letting pipes through survived the row-count assertions: a pipe does not
        end a row, it ends a CELL, so the table keeps three rows and the attacked
        row silently grows extra columns. The header declares three cells, so the
        assertion is on cell count within the row.
        """

        summary = await self._summary(
            "cells", hostile_get_version_error("unhealthy | forged | extra")
        )

        for row in self._provider_rows(summary):
            with self.subTest(row=row[:40]):
                # Split on UNESCAPED pipes only. A first version of this split on
                # every "|" and reported 5 cells where the rendered table has 3 --
                # because `\|` is an escaped pipe that Markdown renders as a
                # literal character and never as a cell break. The naive split
                # measured the raw text; what the guard defends is the rendered
                # table, so the assertion has to agree with the renderer.
                cells = split_on_unescaped_pipes(row)
                self.assertEqual(len(cells), 3, "the endpoint opened a cell")

    async def test_a_link_and_raw_html_cannot_survive_the_reason_cell(self) -> None:
        """`[` opens a link and `<` opens raw HTML. Both are Markdown structure.

        Both shapes are named hostile in `HOSTILE` above -- and until this test
        the repository refused them in the VERSION cell and passed them through
        the cell beside it. Two cells of one table, a rule enforced on one: the
        branch's own thesis failing inside a single feature.

        The omission was never a decision. A *strengthening* mutation adding the
        neutralisation survived the whole suite, which is the signal that nothing
        pinned the permissive behaviour either -- so shipping the extension
        without an assertion would leave the new behaviour exactly as unpinned as
        the old, and a reverse mutation would survive.

        **Asserted through the pipeline, not on the helper.** A unit call on
        `_endpoint_cell` is what the version cell already had while the
        collection pass was unguarded: the predicate passing says nothing about
        whether anything calls it.

        **And asserted as UNESCAPED occurrences.** `](` survives every candidate
        neutralisation -- escaping to `\\[` leaves it, and substituting `(` for
        `[` leaves it too -- so a substring test would be measuring the raw text
        again rather than what a renderer does. What the guard claims is that no
        `[` or `<` remains able to open anything.
        """

        attack = "down [click here](https://evil.invalid) <script>alert(1)</script>"

        summary = await self._summary(
            "link-and-html", hostile_get_version_error(attack)
        )
        rows = self._provider_rows(summary)

        self.assertEqual(len(rows), 2, "the table grew or shrank a row")
        for row in rows:
            for cell in split_on_unescaped_pipes(row):
                with self.subTest(cell=cell.strip()[:40]):
                    self.assertEqual(
                        unescaped("[", cell), [], "an unescaped [ can open a link"
                    )
                    self.assertEqual(
                        unescaped("<", cell), [], "an unescaped < can open HTML"
                    )

        # The evidence still survives, which is the whole reason this cell
        # neutralises rather than refuses.
        self.assertIn("click here", summary)
        self.assertIn("evil.invalid", summary)

    async def test_a_backslash_before_a_pipe_cannot_break_the_cell(self) -> None:
        """The payload that makes the escaping ORDER visible.

        `report.py` claims the backslash replacement must run first. It is true
        and no test could see it: reversing those two lines survived all 744
        tests, because every assertion here used a one-character lookbehind that
        cannot tell an odd backslash run from an even one.

        This is the input that separates them. The endpoint sends a backslash
        immediately before a pipe:

            backslash first (correct)   run 3, odd  -> the pipe is escaped
            pipe first      (reversed)  run 4, even -> the pipe is LIVE

        A renderer splits the second. `unescaped()` computes the run parity, so
        the reversed order now fails here rather than passing everywhere.
        """

        summary = await self._summary("backslash", hostile_get_version_error("down a\\|b"))
        rows = self._provider_rows(summary)

        self.assertEqual(len(rows), 2, "the table grew or shrank a row")
        for row in rows:
            with self.subTest(row=row[:40]):
                self.assertEqual(
                    len(split_on_unescaped_pipes(row)), 3, "the endpoint opened a cell"
                )

        # The evidence survives the escaping, backslash and all.
        self.assertIn("down a", summary)

    async def test_a_truncated_cell_does_not_end_in_a_live_bracket(self) -> None:
        """The marker is escaped like everything else, because it is text too.

        It used to be appended AFTER escaping, so a cell over the limit ended in
        an unescaped `[` -- and the endpoint decided whether that happened, by
        sending more than the limit. The per-cell invariant the tests assert was
        false on input the audited party controls.
        """

        summary = await self._summary("long", hostile_get_version_error("y" * 400))
        rows = self._provider_rows(summary)

        self.assertEqual(len(rows), 2)
        for row in rows:
            for cell in split_on_unescaped_pipes(row):
                with self.subTest(cell=cell.strip()[:30]):
                    self.assertEqual(unescaped("[", cell), [])
        self.assertIn("truncated", summary)

    async def test_the_honest_provider_is_unaffected_by_its_neighbour(self) -> None:
        """The control. A report that rendered nothing would pass every
        assertion above for the wrong reason."""

        summary = await self._summary(
            "control", hostile_get_version_error("unhealthy | ok |\n| `x` | `1` | — |")
        )

        self.assertIn("| `control-b` | `1.18.26` | — |", summary)


class TheProgressChannelValidatorsAreAnchoredTests(unittest.TestCase):
    """Two anchored patterns were checked with ``match``, and nothing noticed.

    `progress.py` guards what may reach an operator's terminal or log collector:
    an endpoint identity must be a sha256 fingerprint and never a URL, and an
    error must be a type name and never a message. Both patterns are anchored
    ``^...$`` and both were checked with ``.match``, which in Python accepts one
    trailing newline -- exactly the character that ends a record in every
    line-oriented format such a value might arrive from.

    Weakening either back to ``.match`` survived the whole suite before these
    tests existed, which is the same measurement that found the version defect:
    a *strengthening* that survives means nothing can tell the two spellings
    apart.
    """

    def test_a_fingerprint_with_a_trailing_newline_is_refused(self) -> None:
        from slot_audit.progress import _FINGERPRINT

        self.assertIsNotNone(_FINGERPRINT.fullmatch("a" * 64))
        self.assertIsNone(_FINGERPRINT.fullmatch("a" * 64 + "\n"))

    def test_a_type_name_with_a_trailing_newline_is_refused(self) -> None:
        from slot_audit.progress import _TYPE_NAME

        self.assertIsNotNone(_TYPE_NAME.fullmatch("ValueError"))
        self.assertIsNone(_TYPE_NAME.fullmatch("ValueError\n"))

    def test_the_channel_refuses_an_event_carrying_either(self) -> None:
        """Through the constructor, not the pattern: the guard is what runs."""

        from slot_audit.progress import ProgressError, build_event

        with self.assertRaises(ProgressError):
            build_event("collection_started", endpoint_fingerprint="a" * 64 + "\n")

        with self.assertRaises(ProgressError):
            build_event("collection_started", error_type="ValueError\n")


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
