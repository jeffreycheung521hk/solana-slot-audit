"""Walking a bundle from an externally published root, and refusing to be read to.

Content addressing proves each node in a file is the bytes its CID names. It is
necessary and it is not sufficient: four genuine but unrelated nodes pass it. What
makes a path a path is the link chain, and a walker that verifies CIDs without
following links would read one of these bundles and report success.

Three controls, and they fail at three different points on purpose. The material
is real published bytes in every case -- `tests/data/epoch-100-head.car` supplies
three genuine epoch-100 block nodes whose CIDs are not named by anything in epoch
99, and epoch 100's published root CID is already a pinned constant here. Nothing
in these controls was written by this project, which is the `P1` antidote applied
to the controls themselves rather than only to the fixture they attack.

**A fourth control was specified and deliberately not built.** Substituting
`entries[0]` for `entries[-1]` cannot be constructed from local bytes -- the
block's entries array is fixed by the block's own CID, so the block cannot be
repointed, and entry 0's node is not in the bundle. Any construction that made it
testable would be a repo-written block, subset and epoch: a `P1` fixture testing
the walker against this project's idea of the shape, which is the failure this
branch exists to have escaped. It is also redundant. The index choice is proven
by the primary assertion -- take `entries[0]` and the derived hash is not
`47Prq...`, so `test_the_walk_derives_the_boundary_hash` fails -- and a dedicated
control would be a second mutation on one condition, the shape dropped from 2d's
plan.
"""

from __future__ import annotations

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from slot_audit.car import CarBlock, encode_car, iter_car_blocks, read_car_header
from slot_audit.groundtruth import (
    BLOCK_NODE_KIND,
    ENTRY_NODE_KIND,
    EPOCH_99_LAST_SLOT,
    EPOCH_99_ROOT_CID,
    EPOCH_100_GROUND_TRUTH,
    EPOCH_NODE_KIND,
    SUBSET_NODE_KIND,
    GroundTruthError,
    packaged_boundary_bundle,
    walk_boundary_bundle,
)

BOUNDARY_BLOCKHASH = "47PrqQ4MJrT4G2GB7uHk5CdZadTKspB5HgDszzxHPJc2"
HEAD_FIXTURE = Path(__file__).parent / "data" / "epoch-100-head.car"


def sections(path) -> tuple[object, list[CarBlock]]:
    with Path(path).open("rb") as stream:
        header = read_car_header(stream)
        return header, list(iter_car_blocks(stream, verify=True))


def a_genuine_foreign_block() -> CarBlock:
    """A real published epoch-100 block node. Not named by anything in epoch 99."""

    _header, blocks = sections(HEAD_FIXTURE)
    for block in blocks:
        node = block.decode()
        if isinstance(node, list) and node and node[0] == BLOCK_NODE_KIND:
            return block
    raise AssertionError("the head fixture carries no block node")


class TheWalkTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        with packaged_boundary_bundle() as bundle:
            self.header, self.blocks = sections(bundle)

    def rebuild(self, name: str, blocks, roots=None) -> Path:
        path = self.tmp_path / f"{name}.car"
        path.write_bytes(encode_car(list(roots or self.header.roots), list(blocks)))
        return path

    def without_the_block(self) -> list[CarBlock]:
        return [
            block
            for block in self.blocks
            if not (
                isinstance(block.decode(), list)
                and block.decode()
                and block.decode()[0] == BLOCK_NODE_KIND
            )
        ]


class TheUntouchedBundleWalksTests(TheWalkTestCase):
    """Assert the corpus. Every control below would pass on a walker that
    refused everything."""

    def test_the_walk_derives_the_boundary_hash(self) -> None:
        with packaged_boundary_bundle() as bundle:
            walk = walk_boundary_bundle(bundle)

        self.assertEqual(walk.blockhash, BOUNDARY_BLOCKHASH)
        self.assertEqual(walk.slot, EPOCH_99_LAST_SLOT)
        self.assertEqual(walk.epoch, 99)
        self.assertEqual(walk.root_cid, EPOCH_99_ROOT_CID)

    def test_the_walk_reports_the_path_it_took(self) -> None:
        """Every field read off the archive, none restated from the bundle."""

        with packaged_boundary_bundle() as bundle:
            walk = walk_boundary_bundle(bundle)

        self.assertEqual(walk.subset_first_slot, 43_190_077)
        self.assertEqual(walk.subset_last_slot, EPOCH_99_LAST_SLOT)
        self.assertEqual(walk.subset_block_count, 9_345)
        self.assertEqual(walk.entries, 228)
        self.assertEqual(walk.parent_slot, 43_199_998)
        self.assertEqual(walk.sections_read, 4)


class ItFollowsTheLinkTests(TheWalkTestCase):
    """Control (a): the block is REPLACED by a genuine foreign one.

    The subset still names the CID of the block that was removed, and that CID is
    now absent, so the walk cannot complete. This is what separates a walker from
    a reader that takes whatever block node it finds.
    """

    def test_a_swapped_block_cannot_be_walked_to(self) -> None:
        foreign = a_genuine_foreign_block()
        path = self.rebuild("swapped", [*self.without_the_block(), foreign])

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        self.assertIn("contains 0 of them", str(caught.exception))
        self.assertIn("9345", str(caught.exception))

    def test_the_foreign_block_is_genuine_published_bytes(self) -> None:
        """Otherwise the control is this project testing its own idea of a block."""

        foreign = a_genuine_foreign_block()
        node = foreign.decode()

        self.assertTrue(foreign.cid.matches(foreign.data))
        self.assertEqual(node[1], 43_200_000)
        self.assertNotIn(foreign.cid, {block.cid for block in self.blocks})


class ItRejectsUnreachableContentTests(TheWalkTestCase):
    """Control (b): a genuine foreign block is ADDED alongside the real one.

    Every step of the path still succeeds, every CID still verifies, and the walk
    still derives the right hash -- measured doing exactly that before this check
    existed. Only a test of what else is in the file catches it, and this is the
    harder control precisely because nothing on the path fails.
    """

    def test_an_added_block_the_root_reaches_nothing_of_is_refused(self) -> None:
        foreign = a_genuine_foreign_block()
        path = self.rebuild("added", [*self.blocks, foreign])

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        message = str(caught.exception)
        self.assertIn("reaches nothing of", message)
        self.assertIn(foreign.cid.encode(), message)

    def test_the_path_itself_is_intact_in_that_bundle(self) -> None:
        """The point of the control: nothing on the path is wrong.

        Asserted by removing the stray and watching the same bytes walk.
        """

        foreign = a_genuine_foreign_block()
        with_stray = self.rebuild("with-stray", [*self.blocks, foreign])
        without = self.rebuild("without-stray", self.blocks)

        with self.assertRaises(GroundTruthError):
            walk_boundary_bundle(with_stray)
        self.assertEqual(walk_boundary_bundle(without).blockhash, BOUNDARY_BLOCKHASH)


class TheSubsetMustBeOneTheEpochNamesTests(TheWalkTestCase):
    """Membership in the epoch's link array, not presence in the file.

    None of the other controls reaches this step. Relaxing it from membership to
    presence survives every one of them: the untouched bundle has one subset and
    it is named, so both readings find one; the two block controls leave the
    subset untouched and fail further down; and both root controls fail at step 1
    before this step runs.

    **The obvious control does not discriminate either**, and that is the point of
    this class. Add a subset the epoch does not name and *both* readings refuse --
    the correct one because the node is unreachable, the relaxed one because it
    now counts two subsets. A test asserting only "the walk was refused" passes
    against both and proves nothing.

    So this asserts *which step* refused. That is the counterpart to the rule the
    other controls follow: removing the fault and watching the same bytes walk
    proves the refusal was about the fault; naming the step proves it was about
    the fault you meant. When two code paths both reject, "it was rejected" is not
    a discriminating assertion.

    **The stray subset is derived from the real one, not authored.** An authored
    node would be a subset only because `SUBSET_NODE_KIND` says so, and that
    coupling fails silently rather than loudly: were the constant ever wrong, the
    relaxed reading would not recognise the node as a subset at all, would count
    one, would pass this step, and would refuse at the stray check with the same
    message the correct code gives -- so this control would go *green* against
    the mutation it exists to catch. The belief is anchored elsewhere, in
    `test_epoch99_boundary_path.py`, but a control that discriminates only while
    another test stays where it is has a dependency nothing announces.

    Flipping one byte inside the last of the real subset's 9,345 block links
    removes the dependency instead of documenting it. The CBOR structure is
    untouched -- same tuple, same arity, same kind byte -- so the node is kind 3
    because Old Faithful's bytes are, not because a constant here says so. Its CID
    changes, so the epoch node no longer names it, which is the whole point. And
    the one link now pointing at a CID nothing holds never matters: the node is a
    stray and is never walked through.
    """

    def a_subset_the_epoch_does_not_name(self) -> CarBlock:
        from slot_audit.car import Cid

        real = next(
            block
            for block in self.blocks
            if isinstance(block.decode(), list)
            and block.decode()
            and block.decode()[0] == SUBSET_NODE_KIND
        )
        data = bytearray(real.data)
        data[-1] ^= 0x01
        derived = CarBlock(cid=Cid.for_data(bytes(data)), data=bytes(data))
        # It is still the published shape, and it is no longer the published node.
        assert derived.decode()[0] == real.decode()[0]
        assert len(derived.decode()[3]) == len(real.decode()[3])
        assert derived.cid != real.cid
        return derived

    def test_an_unnamed_subset_is_refused_as_unreachable_not_as_a_second_subset(
        self,
    ) -> None:
        path = self.rebuild(
            "stray-subset", [*self.blocks, self.a_subset_the_epoch_does_not_name()]
        )

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        message = str(caught.exception)
        # The correct refusal: the node is not on the path.
        self.assertIn("reaches nothing of", message)
        # The refusal a presence-based reading would give instead. Asserting its
        # absence is what makes this control discriminating rather than merely
        # red.
        self.assertNotIn("contains 2 of them", message)

    def test_removing_the_stray_subset_lets_the_same_bytes_walk(self) -> None:
        """The other half, as every control here has: the refusal was about it."""

        stray = self.a_subset_the_epoch_does_not_name()
        with_stray = self.rebuild("with-stray-subset", [*self.blocks, stray])
        without = self.rebuild("without-stray-subset", self.blocks)

        with self.assertRaises(GroundTruthError):
            walk_boundary_bundle(with_stray)
        self.assertEqual(walk_boundary_bundle(without).blockhash, BOUNDARY_BLOCKHASH)


class TheDeclaredRootMustBeThePinnedOneTests(TheWalkTestCase):
    """Control (c), in two variants that fail at different distances.

    The pin is external, so the file's own declaration is the thing being
    checked. Neither variant needs a foreign Epoch node -- step 1 compares CIDs
    before a node is read.
    """

    def test_a_root_from_another_archive_is_refused(self) -> None:
        """Epoch 100's published root: genuine, pinned here, and not in this file."""

        path = self.rebuild(
            "other-epoch", self.blocks, roots=[
                __import__("slot_audit.car", fromlist=["Cid"]).Cid.decode(
                    EPOCH_100_GROUND_TRUTH.car_root_cid
                )
            ]
        )

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        self.assertIn("not the pinned", str(caught.exception))

    def test_a_genuine_node_of_this_archive_declared_as_root_is_refused(self) -> None:
        """The sharper variant: everything verifies and only the role is wrong.

        The subset's own CID is a real node of the right archive, present in the
        file, addressed by its own bytes. It is simply not what the publisher
        declared the root to be.
        """

        subset = next(
            block
            for block in self.blocks
            if isinstance(block.decode(), list) and block.decode()[0] == 3
        )
        path = self.rebuild("subset-as-root", self.blocks, roots=[subset.cid])

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        message = str(caught.exception)
        self.assertIn("not the pinned", message)
        self.assertIn(EPOCH_99_ROOT_CID, message)

    def test_a_bundle_declaring_a_second_root_is_refused_even_when_one_is_pinned(
        self,
    ) -> None:
        """The count and the identity are two conditions, and this separates them.

        A distinctness detector found the two mutations on this guard -- removing
        it entirely, and keeping only the count -- killed by exactly the same two
        tests, so nineteen mutants were proving eighteen things. That is `E24`'s
        rule arriving as a *missing test* rather than as a retracted claim: a
        nameable separating state that does not exist is a gap identified for
        free, and writing it makes the score true by work.

        The second root here is genuine -- this archive's own subset node -- so
        the bundle is refused for declaring *two* roots and not for declaring a
        foreign one, which is the condition the sibling tests already cover.
        """

        second = self.node_of_kind(SUBSET_NODE_KIND).cid
        path = self.rebuild(
            "two_roots", self.blocks, roots=[*self.header.roots, second]
        )

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        message = str(caught.exception)
        self.assertIn("declares root(s)", message)
        self.assertIn(second.encode(), message)

    def node_of_kind(self, kind: int) -> CarBlock:
        return next(
            block
            for block in self.blocks
            if isinstance(block.decode(), list)
            and block.decode()
            and block.decode()[0] == kind
        )





class TheBlockMustBeTheSlotAskedForTests(TheWalkTestCase):
    """Step 5: the block reached and the slot requested must be the same slot.

    **The control moves the request, not the artifact, and that is a real choice
    rather than a convenience.** The guard asserts an agreement between two
    sides, and an agreement can be broken from either. Perturbing the artifact
    side is the construction that cannot be built cheaply: step 4 reaches the
    block by *membership* -- the one block node present that the subset names --
    so a substitute must be a genuine block from the same subset's 9,345 links.
    Editing this block's slot changes its CID and it is no longer named, which is
    the very membership the control has to preserve; the two requirements are in
    direct opposition and no perturbation escapes it. The material would have to
    be a second real block node, which is a range request against Old Faithful.

    Moving the request needs no new material and leaves every published byte
    alone. It is not a lesser control for mutation purposes -- the guard is one
    comparison, and a walker that has lost it is undefended from both sides.

    What it does *not* cover is stated plainly, because a control that is silent
    about its reach is how a gap becomes a claim: this proves the comparison
    happens, not that a bundle carrying a wrongly-named-but-genuine block is
    refused. That case needs the second block node and is recorded as the cost it
    is, not as a thing already done.
    """

    def test_a_walk_asked_for_another_slot_is_refused(self) -> None:
        with packaged_boundary_bundle() as bundle:
            with self.assertRaises(GroundTruthError) as caught:
                walk_boundary_bundle(bundle, expected_slot=EPOCH_99_LAST_SLOT - 1)

        message = str(caught.exception)
        # Discriminating: it names both sides, so it cannot be confused with the
        # membership refusals above, which name counts of links.
        self.assertIn(str(EPOCH_99_LAST_SLOT), message)
        self.assertIn(str(EPOCH_99_LAST_SLOT - 1), message)
        self.assertIn("this walk was asked for", message)

    def test_the_same_bytes_walk_when_the_slot_asked_for_is_the_one_present(
        self,
    ) -> None:
        """The refusal above is about the slot, not about the bundle."""

        with packaged_boundary_bundle() as bundle:
            walk = walk_boundary_bundle(bundle, expected_slot=EPOCH_99_LAST_SLOT)

        self.assertEqual(walk.slot, EPOCH_99_LAST_SLOT)


class TheBundleIsFoundHoweverThePackageIsLoadedTests(unittest.TestCase):
    """The bundle must be found through the loader, not through the filesystem.

    `packaged_boundary_bundle` resolves the artifact with `importlib.resources`.
    The obvious-looking alternative, `Path(__file__).parent / "data" / ...`,
    behaves identically almost everywhere: in a source tree, and in an installed
    wheel, which `pip` unpacks into a real directory. Measured, not assumed --
    both spellings walk the bundle from a clean virtualenv with the source tree
    nowhere on the path. So the procedure that was supposed to control this guard
    does not, and until this test existed the guard had no control anywhere: the
    whole point of the packaging move was covered by nothing.

    What separates them is a loader with no filesystem behind it. Importing the
    package from a zip gives `slot_audit.__file__` a path that does not exist,
    and only the loader-aware lookup still finds the data. That is the difference
    the guard exists for, and it costs a subprocess and a temporary zip -- no
    wheel build, no network, no `pip`.

    The package is located through `slot_audit.__file__` rather than a path
    relative to this repository, so the test measures whatever `slot_audit` the
    run has actually imported -- the `E21` rule, and the reason it stays honest
    under the mutation harness.
    """

    def zipped_package(self, directory: Path) -> Path:
        import zipfile

        import slot_audit

        package = Path(slot_audit.__file__).parent
        archive = directory / "pkg.zip"
        with zipfile.ZipFile(archive, "w") as bundle:
            for item in package.rglob("*"):
                if item.is_file() and "__pycache__" not in item.parts:
                    bundle.write(item, item.relative_to(package.parent))
        return archive

    def test_the_bundle_walks_when_the_package_is_imported_from_a_zip(self) -> None:
        import subprocess
        import sys

        with TemporaryDirectory() as directory:
            archive = self.zipped_package(Path(directory))
            probe = (
                "import sys; sys.path.insert(0, sys.argv[1]);\n"
                "import slot_audit\n"
                "from slot_audit.groundtruth import (\n"
                "    packaged_boundary_bundle, walk_boundary_bundle)\n"
                "assert type(slot_audit.__loader__).__name__ == 'zipimporter', (\n"
                "    'the probe did not import from the zip')\n"
                "with packaged_boundary_bundle() as path:\n"
                "    walk = walk_boundary_bundle(path)\n"
                "print(walk.slot, walk.blockhash)\n"
            )
            done = subprocess.run(
                [sys.executable, "-c", probe, str(archive)],
                capture_output=True,
                text=True,
                cwd=directory,
            )

        self.assertEqual(done.returncode, 0, done.stderr)
        slot, blockhash = done.stdout.split()
        # Compared against the ordinary walk rather than a literal: the claim is
        # that the loader changes nothing, and a fourth copy of the hash would be
        # one more place for it to drift.
        with packaged_boundary_bundle() as path:
            expected = walk_boundary_bundle(path)
        self.assertEqual(int(slot), expected.slot)
        self.assertEqual(int(slot), EPOCH_99_LAST_SLOT)
        self.assertEqual(blockhash, expected.blockhash)


class TheRootMustResolveToAnEpochNodeTests(TheWalkTestCase):
    """Steps 2 and 6, and the omissions that reach them.

    These three guards look defensive rather than load-bearing, and the sweep
    that first covered this branch left all three alive. They are reachable, and
    every control below is built from the published bundle by *leaving something
    out* or by *asking the walk a different question* -- no node is authored, and
    the two techniques between them reach guards that perturbation cannot.

    The distinction that matters: a node the walk reaches is always genuine, because
    step 1 pins the root to a published CID and every link is content-verified on
    the way down. So no control here can make a reached node *malformed*; what it
    can do is make a reached node *absent*, or make the walk ask for a node of the
    wrong sort. Those are the two shapes below, and they are the only two.
    """

    def node_of_kind(self, kind: int) -> CarBlock:
        return next(
            block
            for block in self.blocks
            if isinstance(block.decode(), list)
            and block.decode()
            and block.decode()[0] == kind
        )

    def without_kind(self, kind: int) -> list[CarBlock]:
        return [block for block in self.blocks if block is not self.node_of_kind(kind)]

    def test_a_root_that_is_declared_but_absent_is_refused(self) -> None:
        """A CAR may declare a root it does not contain. Step 1 passes; step 2 must not."""

        path = self.rebuild("no_epoch", self.without_kind(EPOCH_NODE_KIND))

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        message = str(caught.exception)
        self.assertIn("declared but not present", message)
        self.assertIn(EPOCH_99_ROOT_CID, message)

    def test_a_genuine_node_of_the_wrong_kind_as_root_is_refused(self) -> None:
        """The subset is real, published, and present -- and it is not an epoch node.

        Asked for as the root, it passes step 1 by construction, so the only thing
        that can refuse it is the kind check.
        """

        subset = self.node_of_kind(SUBSET_NODE_KIND)
        path = self.rebuild("subset_as_root", self.blocks, roots=[subset.cid])

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path, expected_root_cid=subset.cid.encode())

        message = str(caught.exception)
        self.assertIn(f"kind {SUBSET_NODE_KIND}", message)
        self.assertIn("not the epoch node it must be", message)

    def test_a_last_entry_that_is_absent_is_refused(self) -> None:
        """The hash cannot be derived from bytes the artifact does not carry."""

        path = self.rebuild("no_entry", self.without_kind(ENTRY_NODE_KIND))

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        message = str(caught.exception)
        self.assertIn("last entry", message)
        self.assertIn("is not present in the artifact", message)


class NothingTheRootDoesNotReachTests(TheWalkTestCase):
    """Step 8 over every section, not only the ones the walker can follow.

    `ItRejectsUnreachableContentTests` above adds a genuine foreign *block*, which
    is a positional tuple like every node on the path. That control passes against
    a step 8 built from the walker's own comprehension of the file, and so proves
    less than it appears to: what it establishes is that a stray node of a shape
    the walker parses is caught.

    A smuggled node need not be that shape. A DAG-CBOR map, a bare integer, or a
    raw non-DAG-CBOR block is a node in the artifact and reaches nothing, and each
    was measured walking unnoticed -- the bundle establishing a path plus
    something else and reporting a path, which is exactly what step 8 exists to
    refuse. These controls are the shapes the walker does *not* understand,
    because those are the ones a check built from its understanding cannot see.
    """

    def bundle_carrying(self, name: str, payload: object) -> Path:
        from slot_audit.car import Cid, cbor_encode

        data = cbor_encode(payload)
        stray = CarBlock(cid=Cid.for_data(data), data=data)
        return self.rebuild(name, [*self.blocks, stray])

    def test_a_map_node_the_root_reaches_nothing_of_is_refused(self) -> None:
        path = self.bundle_carrying("map", {"smuggled": "payload"})

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        self.assertIn("reaches nothing of", str(caught.exception))

    def test_a_scalar_node_the_root_reaches_nothing_of_is_refused(self) -> None:
        path = self.bundle_carrying("scalar", 1234567890)

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        self.assertIn("reaches nothing of", str(caught.exception))

    def test_the_path_itself_still_walks_once_the_stray_is_gone(self) -> None:
        """The refusals above are about the stray, not about the rebuild."""

        walk = walk_boundary_bundle(self.rebuild("clean", self.blocks))

        self.assertEqual(walk.slot, EPOCH_99_LAST_SLOT)


class ExactlyOneOfEachOnThePathTests(TheWalkTestCase):
    """Steps 3 and 4 must find *one*, and the stray check cannot cover for them.

    Every other control here carries one foreign node, and step 8 refuses it for
    being unreached. That is why relaxing `!= 1` to `< 1` survived a full sweep:
    with one stray the outcome never changes, because the stray was never
    reachable in the first place.

    The case these two guards uniquely defend is a *second genuinely named* node.
    The epoch names 18 subsets and the covering subset names 9,345 blocks, so a
    bundle can carry two of either and step 8 stays silent -- both are reachable,
    and nothing is unaccounted for. What such a bundle establishes is not one path
    but a choice of paths, and a walker taking `[0]` from a list of two is
    picking, not following.

    **The siblings are published bytes, and their sibling-hood is asserted rather
    than assumed.** `tests/data/epoch-99-named-siblings.car` holds subset
    `[42,768,000 .. 42,792,510]` and the block at slot 43,198,168, fetched from
    the publisher's CDN by one range request over the archive's last 268 MB. Each
    is checked here against the link array of the *shipped bundle's own* node --
    not against a constant in this repository, and not against the file they came
    from. A node is a sibling because the artifact under test names it.
    """

    SIBLINGS = Path(__file__).parent / "data" / "epoch-99-named-siblings.car"

    def siblings(self) -> dict[int, CarBlock]:
        with self.SIBLINGS.open("rb") as stream:
            read_car_header(stream)
            found = {}
            for block in iter_car_blocks(stream, verify=True):
                node = block.decode()
                found[node[0]] = block
        return found

    def node_of_kind(self, kind: int) -> CarBlock:
        return next(
            block
            for block in self.blocks
            if isinstance(block.decode(), list)
            and block.decode()
            and block.decode()[0] == kind
        )

    def test_the_siblings_are_named_by_the_bundle_that_ships(self) -> None:
        """Assert the corpus. Both controls below are vacuous if this is false."""

        found = self.siblings()
        epoch = self.node_of_kind(EPOCH_NODE_KIND).decode()
        subset = self.node_of_kind(SUBSET_NODE_KIND).decode()

        self.assertIn(found[SUBSET_NODE_KIND].cid, epoch[2])
        self.assertIn(found[BLOCK_NODE_KIND].cid, subset[3])
        # And they are not the nodes already on the path.
        self.assertNotEqual(found[SUBSET_NODE_KIND].cid, self.node_of_kind(SUBSET_NODE_KIND).cid)
        self.assertNotEqual(found[BLOCK_NODE_KIND].cid, self.node_of_kind(BLOCK_NODE_KIND).cid)

    def test_a_second_named_subset_is_refused_as_a_count(self) -> None:
        path = self.rebuild("two_subsets", [*self.blocks, self.siblings()[SUBSET_NODE_KIND]])

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        message = str(caught.exception)
        # Discriminating: refused for being two, not for being unreached, and not
        # downstream at the block level once the wrong subset was picked.
        self.assertIn("contains 2 of them", message)
        self.assertIn("names 18 subsets", message)
        self.assertNotIn("reaches nothing of", message)

    def test_a_second_named_block_is_refused_as_a_count(self) -> None:
        path = self.rebuild("two_blocks", [*self.blocks, self.siblings()[BLOCK_NODE_KIND]])

        with self.assertRaises(GroundTruthError) as caught:
            walk_boundary_bundle(path)

        message = str(caught.exception)
        self.assertIn("contains 2 of them", message)
        self.assertIn("names 9345 blocks", message)
        # Not the slot refusal: a walker that took [0] and fell through to step 5
        # would raise there instead, and that is the mutation this control exists
        # to catch rather than to be satisfied by.
        self.assertNotIn("this walk was asked for", message)
        self.assertNotIn("reaches nothing of", message)
if __name__ == "__main__":  # pragma: no cover
    unittest.main()
