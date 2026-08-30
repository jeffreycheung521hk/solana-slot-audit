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
from tests.epoch_support import hostile_get_version, run_audit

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


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
