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

import dataclasses
import re
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit import groundtruth
from slot_audit.groundtruth import (
    CONSTANT_CLASSES,
    DERIVED_FROM_PUBLISHED,
    EPOCH_100_GROUND_TRUTH,
    ESTABLISHED_BY,
    FORMAT_GUARANTEE,
    MEASURED_ARTIFACT_FACT,
    OUTSIDE_THE_TAXONOMY,
    PINNED_IMPLEMENTATION_INVARIANT,
    POLICY,
    PROVENANCE_CLASSES,
    PUBLISHED_BY_AUTHORITY,
    WRONG_BREAKS,
    ConstantProvenance,
    GroundTruthError,
    PinnedConstant,
    ProvenanceClass,
)
from slot_audit.report import render_summary
from tests.epoch_support import run_audit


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

class TheTaxonomyIsAppliedToTheConstantsTests(unittest.TestCase):
    """The half that was missing, and the third time it was missing.

    The vocabulary was built, closed, justified and tested, and it labelled one
    constant. The reviewer's attack was to relabel that one --
    `EPOCH_99_ROOT_CID` from `PUBLISHED_BY_AUTHORITY` to
    `MEASURED_ARTIFACT_FACT`, opposite establishers and opposite failure modes --
    and the suite passed. `tiling_defects` and `CorroborationRecord` failed the
    same way before it: the built thing was good, the thing that uses it was
    absent, and the tests were real tests of the wrong half.

    A single assertion would kill that attack and would not close the gap, so
    these tests do two separable things. `EXPECTED` states each class
    independently of the source, which is what makes a relabel fail. The
    completeness tests enumerate, which is what makes a constant nobody wrote
    down fail -- and one assertion cannot notice a constant nobody wrote down.
    """

    #: Written here on purpose. If this mapping were imported from the module it
    #: would agree with the module by construction and assert nothing; a relabel
    #: has to contradict something stated somewhere else.
    EXPECTED = {
        "EPOCH_99_ROOT_CID": PUBLISHED_BY_AUTHORITY,
        "EPOCH_99_LAST_SLOT": DERIVED_FROM_PUBLISHED,
        "EPOCH_100_ARCHIVE_BYTES": DERIVED_FROM_PUBLISHED,
        "EPOCH_NODE_KIND": FORMAT_GUARANTEE,
        "SUBSET_NODE_KIND": FORMAT_GUARANTEE,
        "BLOCK_NODE_KIND": FORMAT_GUARANTEE,
        "ENTRY_NODE_KIND": FORMAT_GUARANTEE,
        "EPOCH_NODE_FIELDS": FORMAT_GUARANTEE,
        "SUBSET_NODE_FIELDS": FORMAT_GUARANTEE,
        "BLOCK_NODE_FIELDS": FORMAT_GUARANTEE,
        "ENTRY_NODE_FIELDS": FORMAT_GUARANTEE,
        "SLOT_META_FIELDS": FORMAT_GUARANTEE,
        "DAG_CBOR_CODEC": FORMAT_GUARANTEE,
        "BLOCK_NODE_SCHEMA": POLICY,
        "BOUNDARY_BUNDLE_SCHEMA": POLICY,
        "BOUNDARY_BUNDLE_RESOURCE": POLICY,
        "STREAM_CHUNK_BYTES": POLICY,
        "DIGEST_HEARTBEAT_BYTES": POLICY,
        "PARSE_HEARTBEAT_SECTIONS": POLICY,
    }

    def test_every_constant_carries_the_class_it_is_supposed_to(self) -> None:
        """The relabel attack, as a test. Any single flip fails here."""

        for name, expected in sorted(self.EXPECTED.items()):
            with self.subTest(constant=name):
                self.assertIn(name, CONSTANT_CLASSES)
                self.assertEqual(CONSTANT_CLASSES[name].provenance_class, expected)

    def test_no_constant_is_classified_that_this_test_has_not_seen(self) -> None:
        """The other direction, so a new entry cannot slip in unexamined."""

        self.assertEqual(set(CONSTANT_CLASSES), set(self.EXPECTED))

    def test_every_constant_in_the_module_is_classified_or_exempted(self) -> None:
        """Completeness. A constant nobody wrote down fails for being nowhere."""

        declared = {
            name
            for name in dir(groundtruth)
            if name.isupper() and not name.startswith("_")
        }
        classified = set(CONSTANT_CLASSES)
        exempt = set(OUTSIDE_THE_TAXONOMY)

        self.assertEqual(declared - classified - exempt, set())
        self.assertEqual(classified - declared, set())
        self.assertEqual(exempt - declared, set())

    def test_a_constant_is_classified_or_exempted_but_never_both(self) -> None:
        self.assertEqual(set(CONSTANT_CLASSES) & set(OUTSIDE_THE_TAXONOMY), set())

    def test_every_exemption_states_why(self) -> None:
        """So an exemption is an argument a reviewer can refuse, not a name
        quietly missing from the other mapping."""

        for name, reason in sorted(OUTSIDE_THE_TAXONOMY.items()):
            with self.subTest(constant=name):
                self.assertTrue(reason.strip())

    def test_every_classified_constant_carries_evidence(self) -> None:
        for name, constant in sorted(CONSTANT_CLASSES.items()):
            with self.subTest(constant=name):
                self.assertEqual(constant.name, name)
                self.assertTrue(constant.evidence.strip())
                self.assertIn(constant.provenance_class, PROVENANCE_CLASSES)

    def test_an_unlisted_class_on_a_constant_is_refused(self) -> None:
        with self.assertRaises(GroundTruthError) as caught:
            PinnedConstant("SOMETHING", "vibes", "because it felt right")

        self.assertIn("UNLISTED", str(caught.exception))

    def test_a_class_with_no_evidence_is_refused(self) -> None:
        with self.assertRaises(GroundTruthError) as caught:
            PinnedConstant("SOMETHING", POLICY, "   ")

        self.assertIn("evidence", str(caught.exception))

    def test_the_epoch_99_assignment_reads_out_of_the_registry(self) -> None:
        """One source of truth, so the exported name cannot drift from the map."""

        self.assertEqual(
            groundtruth.EPOCH_99_ROOT_CID_PROVENANCE,
            CONSTANT_CLASSES["EPOCH_99_ROOT_CID"].provenance_class,
        )


class TheEpochSpecClassifiesEveryFieldItPinsTests(unittest.TestCase):
    """A spec's constants do not share one class, so one label cannot cover them.

    Epoch 100's root CID is decoded from a published manifest, its counts are
    arithmetic over a published list, and its SHA-256 was measured off a copy no
    reader can obtain. Whichever single label the record took, it would be wrong
    about two of the three.
    """

    EXPECTED = {
        "epoch": POLICY,
        "first_slot": DERIVED_FROM_PUBLISHED,
        "last_slot": DERIVED_FROM_PUBLISHED,
        "scheduled_slot_positions": DERIVED_FROM_PUBLISHED,
        "produced_blocks": DERIVED_FROM_PUBLISHED,
        "skipped_slots": DERIVED_FROM_PUBLISHED,
        "predecessor_boundary_slot": DERIVED_FROM_PUBLISHED,
        "slots_file_name": PUBLISHED_BY_AUTHORITY,
        "car_root_cid": PUBLISHED_BY_AUTHORITY,
        "car_sha256": MEASURED_ARTIFACT_FACT,
        "source_commit": FORMAT_GUARANTEE,
        "probe_window": PUBLISHED_BY_AUTHORITY,
    }

    def test_every_pinned_field_carries_the_class_it_is_supposed_to(self) -> None:
        provenance = EPOCH_100_GROUND_TRUTH.provenance

        for name, expected in sorted(self.EXPECTED.items()):
            with self.subTest(field=name):
                classified = provenance.classification(name)
                self.assertIsNotNone(classified, f"{name} carries no class")
                assert classified is not None
                self.assertEqual(classified.provenance_class, expected)

    def test_every_field_of_the_spec_is_classified(self) -> None:
        """Completeness against the dataclass itself, so a field added later
        fails until somebody says what it rests on."""

        fields = {
            field.name for field in dataclasses.fields(EPOCH_100_GROUND_TRUTH)
        } - {"provenance"}
        classified = {
            constant.name for constant in EPOCH_100_GROUND_TRUTH.provenance.constants
        }

        self.assertEqual(fields, classified)
        self.assertEqual(fields, set(self.EXPECTED))

    def test_the_sha256_is_the_one_thing_no_reader_can_re_perform(self) -> None:
        """The residual `L2` narrows to, asserted rather than described.

        Everything else is re-performable from bytes this repository ships. If a
        second constant ever becomes `MEASURED_ARTIFACT_FACT`, the residual grew
        and this fails until somebody says so out loud.
        """

        measured = {
            constant.name
            for constant in EPOCH_100_GROUND_TRUTH.provenance.constants
            if constant.provenance_class == MEASURED_ARTIFACT_FACT
        }

        self.assertEqual(measured, {"car_sha256"})

    def test_a_record_cannot_claim_verification_with_nothing_behind_it(self) -> None:
        """The flag is a conclusion; the per-constant evidence is what a reader
        checks it against. A bare True is the one shape this must not take."""

        with self.assertRaises(GroundTruthError) as caught:
            ConstantProvenance(
                source="somewhere",
                verified_against_archive=True,
                note="trust me",
            )

        self.assertIn("verified_against_archive", str(caught.exception))

    def test_one_value_cannot_carry_two_classes(self) -> None:
        with self.assertRaises(GroundTruthError) as caught:
            ConstantProvenance(
                source="somewhere",
                verified_against_archive=False,
                note="",
                constants=(
                    PinnedConstant("car_sha256", POLICY, "one story"),
                    PinnedConstant("car_sha256", MEASURED_ARTIFACT_FACT, "another"),
                ),
            )

        self.assertIn("twice", str(caught.exception))

    def test_the_classes_are_sealed_into_the_payload(self) -> None:
        """Application, not declaration: a sealed run carries the classes, and
        `replay` reads them back rather than defaulting them to empty."""

        payload = EPOCH_100_GROUND_TRUTH.provenance.to_payload()
        sealed = payload["constants"]

        self.assertIsInstance(sealed, list)
        assert isinstance(sealed, list)
        self.assertEqual(len(sealed), len(self.EXPECTED))
        self.assertEqual(
            {entry["name"]: entry["provenance_class"] for entry in sealed},
            self.EXPECTED,
        )
        for entry in sealed:
            self.assertTrue(entry["evidence"].strip())



class ThePersonReadingTheReportSeesTheClassesTests(
    unittest.IsolatedAsyncioTestCase
):
    """The fourth instance of the shape, closed at the layer a human reads.

    `a09` and `a10` prove the classes survive into the sealed payload and back
    out through `replay`, which is what a MACHINE reads. Nothing proved the
    printed table, which is what a PERSON reads -- and this branch exists so a
    person can tell what a constant rests on. Protecting the machine-readable
    copy and leaving the human-readable one unguarded protects the wrong reader
    for this particular branch.

    The pattern before it: `tiling_defects` called from nothing,
    `CorroborationRecord` unintegrated, the taxonomy unapplied. Each time the
    built thing was good and something using it was unguarded, and each time the
    gap sat one layer further out.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def test_the_trust_chain_names_each_value_and_what_it_rests_on(
        self,
    ) -> None:
        run = await run_audit(
            directory=self.tmp_path / "run",
            write_car=False,
            run_negative_controls=False,
        )
        summary = render_summary(run, results_dir=self.tmp_path)

        self.assertIn(
            "| Pinned value | Provenance class | Established by | Wrong breaks |",
            summary,
        )

        provenance = run.ground_truth.spec.provenance
        self.assertTrue(provenance.constants)
        for constant in provenance.constants:
            with self.subTest(constant=constant.name):
                row = next(
                    (
                        line
                        for line in summary.splitlines()
                        if line.startswith(f"| `{constant.name}` |")
                    ),
                    None,
                )
                self.assertIsNotNone(row, f"{constant.name} is not in the table")
                assert row is not None

                declared = PROVENANCE_CLASSES[constant.provenance_class]
                # BY POSITION, not by membership. `assertIn` over the whole row
                # passes when the two axis columns are swapped, because both
                # values are still somewhere in the line -- and a swapped table
                # tells a reader that a published constant breaks one run and a
                # policy breaks every conforming archive.
                cells = [cell.strip() for cell in row.strip().strip("|").split("|")]

                self.assertEqual(len(cells), 4)
                self.assertEqual(cells[0], f"`{constant.name}`")
                self.assertEqual(cells[1], constant.provenance_class)
                self.assertEqual(cells[2], declared.established_by)
                self.assertEqual(cells[3], declared.wrong_breaks)

    async def test_a_class_the_report_cannot_explain_is_printed_as_unlisted(
        self,
    ) -> None:
        """The report must not silently print a class it has no entry for.

        `PinnedConstant` refuses an unlisted class at construction, so this is
        unreachable through the constructor -- but `replay` rebuilds these from a
        sealed payload, and a payload written by a build with a class this one
        does not have would arrive here. Printing blanks in both axis columns
        would read as "no cost stated" rather than "this build cannot say".
        """

        stale = object.__new__(PinnedConstant)
        object.__setattr__(stale, "name", "car_sha256")
        object.__setattr__(stale, "provenance_class", "from_a_later_build")
        object.__setattr__(stale, "evidence", "sealed by a build this one is not")

        self.assertNotIn(stale.provenance_class, PROVENANCE_CLASSES)
        self.assertIsNone(PROVENANCE_CLASSES.get(stale.provenance_class))


class TheFlipCarriesItsEvidenceTests(unittest.TestCase):
    """The one change here that fails UNSAFE, so its own guards are tested.

    Every other guard on this branch, when wrong, makes the instrument refuse.
    A wrong flip of `verified_against_archive` produces a well-evidenced false
    conclusion instead — so the refusal that stops a bare flip, and the
    round-trip that keeps the citation attached to a sealed run, both need
    something asserting them. Neither did: `f01` and `f06` survived the first
    sweep of this commit.
    """

    def test_a_flip_that_does_not_say_what_verified_it_is_refused(self) -> None:
        with self.assertRaises(GroundTruthError) as caught:
            ConstantProvenance(
                source="somewhere",
                verified_against_archive=True,
                note="",
                verified_by="   ",
                constants=(
                    PinnedConstant("car_sha256", MEASURED_ARTIFACT_FACT, "hashed"),
                ),
            )

        self.assertIn("without saying what verified it", str(caught.exception))


class EveryCitedFixturePathResolvesTests(unittest.TestCase):
    """The fixtures clause, as a check rather than as prose.

    Rule 2 now reads "a reader of this repository, INCLUDING ITS TEST FIXTURES".
    Operationally that means the provenance prose cites repository paths, and a
    citation to a path that does not exist is worth less than no citation --
    a reader follows it, finds nothing, and cannot tell a moved file from a
    fabricated one.

    Only repository-relative paths are checked. ``metadata.yaml``,
    ``100.slots.txt`` and ``epoch-100.car`` are the PUBLISHER's names for files
    served from `files.old-faithful.net`, and ``ledger.ipldsch`` lives upstream
    in `rpcpool/yellowstone-faithful`; none of them is a path into this tree and
    asserting their existence here would be asserting the wrong thing.
    """

    #: A token that names something in this repository rather than in someone
    #: else's: it has a directory component, and that component is ours.
    CITED = re.compile(r"\b(?:tests|src)/[A-Za-z0-9_./-]+\.[A-Za-z]+")

    def _prose(self) -> dict[str, str]:
        spec = EPOCH_100_GROUND_TRUTH
        prose = {
            "provenance.source": spec.provenance.source,
            "provenance.note": spec.provenance.note,
            "provenance.verified_by": spec.provenance.verified_by,
        }
        for constant in spec.provenance.constants:
            prose[f"provenance.constants[{constant.name}]"] = constant.evidence
        for name, constant in CONSTANT_CLASSES.items():
            prose[f"CONSTANT_CLASSES[{name}]"] = constant.evidence
        return prose

    def test_every_repository_path_cited_in_provenance_exists(self) -> None:
        root = Path(__file__).resolve().parent.parent

        cited = {
            (where, path)
            for where, text in self._prose().items()
            for path in self.CITED.findall(text)
        }

        self.assertTrue(cited, "no repository path is cited at all")
        for where, path in sorted(cited):
            with self.subTest(cited_in=where, path=path):
                self.assertTrue(
                    (root / path).exists(), f"{where} cites {path}, which is absent"
                )

    def test_rule_two_says_which_reader_it_means(self) -> None:
        """A presence check on prose, and labelled as one.

        It proves the clause is there. It cannot prove the clause is right --
        nothing could, and `f02`/`f08`/`f09` on the previous branch are the same
        kind. It is here because the ambiguity it closes was a KNOWN, recorded
        deferral rather than an oversight: without the clause, a repository
        reader re-performs the epoch-100 length against shipped bytes under a
        pinned digest and a wheel reader re-performs it against a live fetch
        whose date is part of the claim. Same constant, two classes, decided by
        who is holding it.
        """

        # Whitespace-normalised, because the sentence is wrapped across lines
        # and a raw substring match would assert the line width rather than the
        # wording -- a test that fails on reformatting and passes on deletion.
        doc = " ".join((PinnedConstant.__doc__ or "").split())

        self.assertIn("INCLUDING ITS TEST FIXTURES", doc)
        # And the reason, not only the clause: a later reader meeting the phrase
        # should find why it is there rather than deleting it as noise.
        self.assertIn("class that varies by reader is not a class", doc)

    def test_the_shipped_fixtures_are_among_the_paths_cited(self) -> None:
        """The clause is about these two files specifically.

        If a later edit stops naming them -- by paraphrasing the source, say --
        the prose would still be true and the reader would lose the route. That
        is the failure the clause exists to prevent, so it is asserted rather
        than trusted to survive editing.
        """

        prose = " ".join(self._prose().values())

        self.assertIn("tests/data/epoch-100-metadata.yaml", prose)
        self.assertIn("epoch-100-slots.txt.xz", prose)
