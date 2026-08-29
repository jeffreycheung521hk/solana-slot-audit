"""The provenance vocabulary is closed, justified, and may be extended.

**Closed, not fixed in size.** An earlier reading of the taxonomy as "exactly
four" would have refused two classes this branch had to add: the format-level one
that `groundtruth.py`'s own note promised would arrive "in the branch that labels
the rest", and `DERIVED_FROM_PUBLISHED`, the register the epoch-100 length and
counts belong to. Under that reading a constant gets a label that misdescribes
it — the exact defect the taxonomy exists to prevent, arriving through the test
written to protect it.

So the check refuses an **unlisted** label rather than a fifth one, and two guards
stop that degrading into "add it to the list first":

* every class carries a `reason`, written in the commit that adds it, so an
  addition is reviewable as itself rather than as a line in a list;
* every class carries a `scope` — **what breaks when a claim of this class is
  wrong**, and which neighbours it sits between. A class that cannot say what its
  being wrong costs is a synonym, and is refused exactly as an unlisted label is.
"""

from __future__ import annotations

import unittest

from slot_audit.groundtruth import (
    DERIVED_FROM_PUBLISHED,
    ESTABLISHED_BY,
    FORMAT_GUARANTEE,
    MEASURED_ARTIFACT_FACT,
    PINNED_IMPLEMENTATION_INVARIANT,
    POLICY,
    PROVENANCE_CLASSES,
    PUBLISHED_BY_AUTHORITY,
    WRONG_BREAKS,
    GroundTruthError,
    ProvenanceClass,
)


class TheVocabularyIsClosedTests(unittest.TestCase):
    def test_every_exported_label_is_in_the_registry(self) -> None:
        """A constant that is not a key is a label nothing can be held against."""

        exported = {
            PUBLISHED_BY_AUTHORITY,
            FORMAT_GUARANTEE,
            PINNED_IMPLEMENTATION_INVARIANT,
            DERIVED_FROM_PUBLISHED,
            MEASURED_ARTIFACT_FACT,
            POLICY,
        }

        self.assertEqual(exported, set(PROVENANCE_CLASSES))

    def test_an_unlisted_label_is_not_a_provenance_class(self) -> None:
        """The check the ruling asks for: unlisted is refused, a sixth is not."""

        self.assertNotIn("plausible", PROVENANCE_CLASSES)
        self.assertNotIn("verified", PROVENANCE_CLASSES)
        # `published` was refused by name for the boundary bundle's digests
        # because no epoch this build knows about has a published one, so the
        # value would exist only to be misused.
        self.assertNotIn("published", PROVENANCE_CLASSES)


class EveryClassSaysWhatItsBeingWrongCostsTests(unittest.TestCase):
    """`scope` is the field that stops the list growing carelessly."""

    def test_every_class_carries_a_reason_and_a_scope(self) -> None:
        for label, item in sorted(PROVENANCE_CLASSES.items()):
            with self.subTest(provenance_class=label):
                self.assertTrue(item.reason.strip(), "no reason")
                self.assertTrue(item.scope.strip(), "no scope")

    def test_every_scope_names_what_breaks(self) -> None:
        """Not a length check: the scope must say what a wrong claim costs."""

        for label, item in sorted(PROVENANCE_CLASSES.items()):
            with self.subTest(provenance_class=label):
                self.assertIn(
                    "wrong means",
                    item.scope,
                    "a scope must say what breaks when a claim of this class is "
                    "wrong, not merely describe the class again",
                )

    def test_every_class_states_both_axes_from_the_declared_sets(self) -> None:
        """Two axes, because the classes are not totally ordered.

        An earlier version of this test required each class to place itself as
        "stronger than X, weaker than Y". The reviewer refused it with the tree's
        own counter-example: `groundtruth.py` says `PUBLISHED_BY_AUTHORITY` and
        the format class are "both citable to an outside authority; only one
        invalidates the instrument" — same establisher, different cost, and
        neither weaker *simpliciter*.

        The second counter-example is one this repository lived through.
        Block-local ordering moved from `PINNED_IMPLEMENTATION_INVARIANT` to
        `MEASURED_ARTIFACT_FACT`: scope narrowed, evidence strengthened. Calling
        that a downgrade picks the scope axis; calling it an upgrade picks the
        evidence axis. A single ordering field forces one arbitrarily, and a test
        asserting it makes the arbitrary choice authoritative.

        So the axes are separate and each is drawn from a declared set — which
        still delivers what the guard is for, that a reader learns what breaks.
        """

        for label, item in sorted(PROVENANCE_CLASSES.items()):
            with self.subTest(provenance_class=label):
                self.assertIn(item.established_by, ESTABLISHED_BY)
                self.assertIn(item.wrong_breaks, WRONG_BREAKS)

    def test_the_two_axes_together_tell_every_class_apart(self) -> None:
        """Otherwise two names describe one situation and one of them is spare."""

        pairs = [
            (item.established_by, item.wrong_breaks)
            for item in PROVENANCE_CLASSES.values()
        ]

        self.assertEqual(len(pairs), len(set(pairs)))

    def test_the_same_establisher_may_carry_different_costs(self) -> None:
        """The tree's own counter-example, asserted so it cannot be flattened.

        If a later change collapsed these two into one class, or gave them the
        same `wrong_breaks`, this fails — which is the distinction the format
        class was added to preserve.
        """

        published = PROVENANCE_CLASSES[PUBLISHED_BY_AUTHORITY]
        fmt = PROVENANCE_CLASSES[FORMAT_GUARANTEE]

        self.assertEqual(published.established_by, fmt.established_by)
        self.assertNotEqual(published.wrong_breaks, fmt.wrong_breaks)

    def test_an_axis_value_outside_the_declared_set_is_refused(self) -> None:
        """Both axes, separately.

        A first version of this test passed a bad `established_by` only, and a
        mutation deleting the `wrong_breaks` membership check survived it: the
        constructor refused before ever reaching the second axis. Two cases, so
        each check is the one under test.
        """

        cases = {
            "established_by": {"established_by": "a hunch"},
            "wrong_breaks": {"wrong_breaks": "somebody's afternoon"},
        }
        good = {
            "established_by": "this project's choice",
            "wrong_breaks": "one run",
        }

        for axis, override in cases.items():
            with self.subTest(axis=axis):
                with self.assertRaises(GroundTruthError) as caught:
                    ProvenanceClass(
                        "invented",
                        reason="because",
                        scope="wrong means something",
                        **{**good, **override},
                    )

                self.assertIn(override[axis], str(caught.exception))

    def test_a_class_with_an_empty_field_is_refused_at_construction(self) -> None:
        with self.assertRaises(GroundTruthError) as caught:
            ProvenanceClass(
                "invented",
                reason="because",
                scope="   ",
                established_by="this project's choice",
                wrong_breaks="one run",
            )

        self.assertIn("synonym", str(caught.exception))
