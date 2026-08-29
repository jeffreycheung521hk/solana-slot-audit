"""Structural checks on REVIEW-LOG.md itself.

The log's rule is that every statement in it is reconstructible. That rule is
worth nothing if the document silently loses structure -- a table split in two,
an anchor pointing at a heading that no longer exists, a count of pending marks
that has drifted from the marks actually present. Each of those has happened.

The contiguity check in particular exists because two earlier attempts at it
did not work. The first counted rows and headers across a section and reported
one header and every row while a blank line had cut the Author table in two and
left the second half headerless. The second walked the lines in order but
tracked only rows *inside* a table, so the orphaned half was not reported as a
second table -- it was dropped, and the check passed on the exact defect it had
been written for. What catches it is comparing every row present in the section
against the rows some header actually owns.
"""

from __future__ import annotations

import re
import unittest
from pathlib import Path

LOG = Path(__file__).resolve().parents[1] / "REVIEW-LOG.md"
REQUIRED_FIELDS = (
    "**Claim.**",
    "**Attacked.**",
    "**Failure.**",
    "**Fixed.**",
    "**Residual.**",
    "**Verdict.**",
)
NUMBER_WORDS = {
    "Four": 4, "Five": 5, "Six": 6, "Seven": 7, "Eight": 8,
    "Nine": 9, "Ten": 10, "Eleven": 11, "Twelve": 12,
}


class ReviewLogStructureTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = LOG.read_text(encoding="utf-8")
        cls.lines = cls.text.splitlines()

    def _section(self, heading: str) -> list[str]:
        start = next(i for i, line in enumerate(self.lines) if line.strip() == heading)
        end = next(
            (
                i
                for i, line in enumerate(self.lines[start + 1 :], start + 1)
                if line.startswith("### ")
                or line.startswith("## ")
                or line.strip() == "---"
            ),
            len(self.lines),
        )
        return self.lines[start:end]

    def test_every_error_row_belongs_to_a_table(self) -> None:
        """A headerless fragment renders as body text and reads as a table."""

        for heading in ("### Author", "### Reviewer", "### Instruction channel"):
            body = self._section(heading)
            present = [x.split("|")[1].strip() for x in body if x.startswith("| E")]
            self.assertTrue(present, f"{heading} has no rows at all")

            owned: list[str] = []
            current: list[str] = []
            in_table = False
            for line in body:
                if line.startswith("| # |"):
                    owned.extend(current)
                    current, in_table = [], True
                elif line.startswith("| E") and in_table:
                    current.append(line.split("|")[1].strip())
                elif not line.strip():
                    owned.extend(current)
                    current, in_table = [], False
            owned.extend(current)

            with self.subTest(table=heading):
                self.assertEqual(
                    [row for row in present if row not in owned],
                    [],
                    f"{heading}: rows sit outside any table; a blank line or a "
                    "missing header has cut them off",
                )

    def test_the_pending_count_matches_the_marks_present(self) -> None:
        """The sourcing rule names its marks and states how many remain."""

        marks = [
            i + 1
            for i, line in enumerate(self.lines)
            if "PENDING" in line and "are marked" not in line
        ]
        claimed = re.search(r"\b(\w+) marks remain", self.text)
        self.assertIsNotNone(claimed, "the sourcing rule no longer states a count")
        assert claimed is not None
        self.assertIn(claimed.group(1), NUMBER_WORDS, "count is not a known number word")
        self.assertEqual(
            NUMBER_WORDS[claimed.group(1)],
            len(marks),
            f"the log claims {claimed.group(1)} pending marks; {len(marks)} are present "
            f"at lines {marks}",
        )

    def test_every_internal_link_resolves_to_a_heading(self) -> None:
        headings = {
            re.sub(r"[^a-z0-9 -]", "", h.lower()).replace(" ", "-")
            for h in re.findall(r"^#{2,4} (.+)$", self.text, re.M)
        }
        links = set(re.findall(r"\]\(#([a-z0-9-]+)\)", self.text))
        self.assertTrue(links, "the log has no internal links left to check")
        self.assertEqual(sorted(link for link in links if link not in headings), [])

    def test_the_last_chronology_row_states_the_real_test_count(self) -> None:
        """The column had drifted once, so it is counted rather than proof-read.

        A row written before a test file landed said 429 where the commit
        actually had 433 — exactly the four tests in this file. A number in a
        table that nobody recomputes is a claim, and this log's rule is that
        claims are checkable.
        """

        rows = [
            line
            for line in self.lines
            if line.startswith("| ") and line.rstrip().endswith(" |")
            and re.search(r"\|\s*(\d+)\s*\|$", line.rstrip())
        ]
        self.assertTrue(rows, "no chronology row carries a test count")
        stated = int(re.search(r"\|\s*(\d+)\s*\|$", rows[-1].rstrip()).group(1))

        counted = 0
        for path in sorted((LOG.parent / "tests").glob("test_*.py")):
            counted += len(
                re.findall(r"^\s*(?:async )?def (test_\w+)", path.read_text(encoding="utf-8"), re.M)
            )

        self.assertEqual(
            stated,
            counted,
            f"the last chronology row says {stated} tests; the suite defines "
            f"{counted}. Update the row, or explain the difference in it.",
        )

    def test_every_finding_carries_the_fields_the_log_promises(self) -> None:
        """"How to read an entry" lists six. An entry missing one is not one."""

        labels = sorted(
            set(re.findall(r"^### (U\d+)", self.text, re.M)), key=lambda x: int(x[1:])
        )
        self.assertTrue(labels, "no upgrade-round findings found")
        for label in labels:
            body = self.text.split(f"### {label} ", 1)[1].split("\n### ", 1)[0]
            with self.subTest(finding=label):
                self.assertEqual(
                    [field for field in REQUIRED_FIELDS if field not in body], []
                )


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


class EveryIdentifierIsDefinedOnceAndResolvesTests(unittest.TestCase):
    """This log is read by following references, so both directions must hold.

    **A duplicated identifier and a dangling one are the same defect from
    opposite sides**, and neither was checked. A second `### L14` sat twenty-one
    lines below the first for one commit: the new rule did not reuse an old number,
    it collided with the end of the series it was extending.

    Two reasons nothing caught it, and the second is the larger.

    `test_every_finding_carries_the_fields_the_log_promises` collects into a
    `set`, so a duplicate is gone before anything can see it -- which is why these
    checks **count** rather than collect. But that test's pattern is `^### (U\\d+)`:
    it scans the `U` series alone. `L`, `P` and `E` had never been scanned at all,
    so the duplicate did not slip past a guard, there was no guard on that path.

    And the reverse check is half-present rather than absent.
    `test_every_internal_link_resolves_to_a_heading` sees only markdown links of
    the form `](#...)`. References in prose and in chronology rows are backticked
    identifiers -- ``L14`` -- which it cannot see, so a reference with no entry
    behind it is unguarded in exactly the form this log most often uses.
    """

    SERIES = ("U", "L", "P", "E")

    @classmethod
    def setUpClass(cls) -> None:
        cls.text = LOG.read_text(encoding="utf-8")

    def _defined(self) -> list[str]:
        pattern = rf"^#{{3}} ({'|'.join(self.SERIES)})(\d+) "
        return [f"{s}{n}" for s, n in re.findall(pattern, self.text, re.M)]

    def test_no_identifier_is_defined_twice(self) -> None:
        defined = self._defined()
        self.assertTrue(defined, "no entries found; the pattern has drifted")

        duplicates = sorted({name for name in defined if defined.count(name) > 1})
        self.assertEqual(
            duplicates,
            [],
            "an identifier defined twice makes every reference to it ambiguous, "
            "and a reader following one lands on whichever came first",
        )


    #: `E` is deliberately absent. Its rows are partitioned across three tables by
    #: AUTHORSHIP rather than by number, so document order jumps — 1, 2, 3, 4, 7,
    #: 8, 9, 10, 11, 16, 25, 26 — and they do not ascend within their own tables
    #: either, because new rows are inserted beside the rows they relate to rather
    #: than appended. Measured on `main`: Author 27 rows not ascending, Reviewer 11
    #: rows not ascending. `E` carries no ordering property, and a check that
    #: included it would go red on correct work, which is `E27` in the instrument
    #: written to prevent a different defect.
    ORDERED_SERIES = ("U", "L", "P")

    def test_identifiers_appear_in_ascending_order(self) -> None:
        """The invariant a merge broke that neither side got wrong.

        `main` appended a new `L14` at the end of section 3; `enumeration-claim`
        renumbered the enumeration entry to `L15` in its own position. Both edits
        were locally correct and faithfully applied, git composed them correctly,
        and the result read `L13, L15, L14`.

        **No review could have caught it.** The reviewer read the branch; the
        author read `main`; the defect existed in neither and appeared only in
        their composition. It is an invariant owned by the whole and enforced by
        no part: git composes regions, and a property over the document is
        invisible to it by construction rather than by oversight.

        Which is why this is a test and not a review instruction. A whole-document
        invariant can only be checked after composition, so review is structurally
        the wrong instrument — there is no moment at which anyone stands in the
        right place to see it.

        **Ascending, not contiguous.** There are no gaps today, but the old `L14`
        was deleted and its number reused; the next retirement without reuse opens
        one, and a contiguity check would then be permanently red on correct work.
        The invariant that broke was ordering, so ordering is what is asserted.
        """

        for series in self.ORDERED_SERIES:
            numbers = [
                int(n) for n in re.findall(rf"^#{{3}} {series}(\d+) ", self.text, re.M)
            ]
            with self.subTest(series=series):
                self.assertTrue(numbers, f"no {series} entries found; the pattern drifted")
                self.assertEqual(
                    numbers,
                    sorted(numbers),
                    f"{series} identifiers are out of order in the document. This log "
                    "is read by following references, and an entry a reader cannot "
                    "find is a reference that does not resolve in practice",
                )

    def test_every_referenced_identifier_has_an_entry(self) -> None:
        """Backticked references, which is how this log actually cites itself."""

        defined = set(self._defined())
        # Error-log rows live in tables rather than under headings.
        defined |= {
            f"E{n}" for n in re.findall(r"^\| E(\d+) \|", self.text, re.M)
        }
        referenced = {
            f"{s}{n}"
            for s, n in re.findall(
                rf"`({'|'.join(self.SERIES)})(\d+)`", self.text
            )
        }
        self.assertTrue(referenced, "the log cites nothing; the pattern has drifted")

        dangling = sorted(referenced - defined, key=lambda x: (x[0], int(x[1:])))
        self.assertEqual(
            dangling,
            [],
            "a reference with no entry behind it sends a reader nowhere, which is "
            "worse than an unmarked claim because it looks sourced",
        )


class NothingMergesWithoutACitableReviewTests(unittest.TestCase):
    """The never-self-merge rule, made mechanical rather than remembered.

    The chronology's `Reviewed` column holds a hash for nine rounds and `—` for
    nineteen. It is therefore **in use**, so `—` records an absence rather than an
    unused field -- and by this log's own convention a reviewed round cites an
    artifact that entered the repository, not a memory of a conversation.

    Nothing checked that a *merged* round had one. That is the same shape this
    branch has spent its length on: a rule everyone believes, enforced nowhere,
    on the instrument that reads this very file. It passes today at nine of nine,
    which is what makes it worth writing now rather than after the first row that
    would have failed it.

    It deliberately says nothing about unmerged rounds. A branch may sit
    unreviewed for as long as it likes; what it may not do is reach merged history
    that way.
    """

    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = [
            line
            for line in LOG.read_text(encoding="utf-8").split("\n")
            if line.startswith("| ")
            and line.count("|") == 8
            and "---" not in line
            and not line.startswith("| Round")
        ]

    @staticmethod
    def _cells(row: str) -> tuple[str, str, str]:
        parts = row.split("|")
        return parts[1].strip(), parts[3].strip(), parts[4].strip()

    def test_the_reviewed_column_is_in_use(self) -> None:
        """Assert the corpus: if nothing populated it, the check below is vacuous."""

        populated = [row for row in self.rows if self._cells(row)[1] not in ("—", "")]

        self.assertTrue(self.rows, "no chronology rows parsed; the shape has drifted")
        self.assertGreaterEqual(
            len(populated),
            8,
            "the Reviewed column looks unused, which would make an absence in it "
            "mean nothing",
        )

    def test_no_round_reached_merged_history_without_a_review_artifact(self) -> None:
        unreviewed_merges = [
            (name, merged)
            for name, reviewed, merged in map(self._cells, self.rows)
            if merged not in ("—", "") and reviewed in ("—", "")
        ]

        self.assertEqual(
            unreviewed_merges,
            [],
            "a round in merged history with no cited review is a self-merge, "
            "whatever the intent was at the time",
        )
