"""The four real nodes of the path from epoch 99's published root to its last block.

``tests/data/epoch-99-boundary-path.car`` is 394,514 bytes of published archive,
not a fixture written from the schema. Its provenance, so that it is an artifact
with a source rather than a file somebody had:

    source        https://files.old-faithful.net/99/epoch-99.car
    byte range    bytes=56236021249-56504456704  (268,435,456 of 56,504,456,705)
    fetched       2026-08-24, over HTTP range requests
    official root bafyreiaeafkdrqruc56zdfirgqnnbw6btvnr3xm7yhteoedttbj2ses42e
                  decoded from `originalCarHeader` in
                  https://files.old-faithful.net/99/metadata.yaml
    sha256        3a7c26fbac849294e646dd9ed8c9b36cf50f0e0c702210023c8388ce2a5b49f6

The full account is in ``~/Downloads/solana-slot-audit-2026-08-24/epoch99-recon/
RECON-RECORD.md``. Four nodes -- Epoch, Subset, Block and the block's last Entry
-- were copied out **verbatim with their original CIDs**; nothing was re-encoded,
so the path re-walks from this file alone and every CID still addresses its own
bytes.

Why the root matters more than the digest. Re-hashing a file and comparing it
against a digest recorded beside it proves only that the two were written
together. The root CID here is published by Old Faithful, and the same manifest
independently reproduces epoch 100's pinned root character for character -- so
the method was validated against an answer already known before being used on an
answer that was not. That is what makes this an *external* pin.

What this file is not: it is 0.48% of one archive, four nodes of roughly two
hundred million. It establishes the shape and one path. It does not verify epoch
99, and nothing here should be read as doing so.
"""

from __future__ import annotations

import unittest
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from slot_audit.base58 import base58_encode
from slot_audit.car import iter_car_blocks, read_car_header
from slot_audit.evidence import sha256_file
from slot_audit.groundtruth import (
    BLOCK_NODE_FIELDS,
    BLOCK_NODE_KIND,
    ENTRY_NODE_FIELDS,
    ENTRY_NODE_KIND,
    EPOCH_NODE_FIELDS,
    EPOCH_NODE_KIND,
    SUBSET_NODE_FIELDS,
    SUBSET_NODE_KIND,
    packaged_boundary_bundle,
)


#: Resolved through the package, never through the repository.
#:
#: A repo-relative path would read the ORIGINAL tree from inside the mutation
#: harness's copy -- `E21` with a different noun, failing the same silent way:
#: green tests proving nothing about the code under test. Because this derives
#: from the module's own location, `E21`'s existing assertion that the copy
#: imports its own `slot_audit` covers the data file for free, and the bundle
#: travels with the code the harness controls.
@contextmanager
def fixture() -> Iterator[Path]:
    with packaged_boundary_bundle() as path:
        yield path

#: Published by Old Faithful, decoded from the base64 `originalCarHeader` in
#: epoch 99's metadata.yaml on 2026-08-24. Not computed here.
OFFICIAL_EPOCH_99_ROOT = (
    "bafyreiaeafkdrqruc56zdfirgqnnbw6btvnr3xm7yhteoedttbj2ses42e"
)

#: Computed here, over the bytes in this repository.
FIXTURE_SHA256 = "3a7c26fbac849294e646dd9ed8c9b36cf50f0e0c702210023c8388ce2a5b49f6"

#: The last slot of epoch 99, and the parent of epoch 100's first block.
BOUNDARY_SLOT = 43_199_999


def walk() -> dict[object, object]:
    with fixture() as path, path.open("rb") as stream:
        header = read_car_header(stream)
        nodes = {block.cid: block.decode() for block in iter_car_blocks(stream, verify=True)}
    return {"roots": header.roots, "nodes": nodes}


class TheFixtureIsTheBytesItClaimsTests(unittest.TestCase):
    def test_the_file_hashes_to_the_recorded_digest(self) -> None:
        """A change detector on the artifact itself, as `epoch-100-head.car` has."""

        with fixture() as path:
            self.assertEqual(sha256_file(path), FIXTURE_SHA256)
            self.assertEqual(path.stat().st_size, 394_514)

    def test_its_declared_root_is_the_officially_published_one(self) -> None:
        """The pin is external: this string came from Old Faithful, not from here."""

        walked = walk()
        roots = walked["roots"]

        self.assertEqual(len(roots), 1)
        self.assertEqual(roots[0].encode(), OFFICIAL_EPOCH_99_ROOT)

    def test_every_section_still_addresses_its_own_bytes(self) -> None:
        """Nothing was re-encoded, so content addressing survives the carve."""

        walked = walk()

        self.assertEqual(len(walked["nodes"]), 4)
        for cid, node in walked["nodes"].items():
            with self.subTest(cid=cid.encode()):
                self.assertTrue(cid.matches(__import__(
                    "slot_audit.car", fromlist=["cbor_encode"]
                ).cbor_encode(node)))


class TheShapeIsEpochSubsetBlockEntryTests(unittest.TestCase):
    """Measured against real bytes, which is how `U14` should have been caught."""

    def setUp(self) -> None:
        self.walked = walk()
        self.nodes = self.walked["nodes"]
        self.root = self.walked["roots"][0]

    def test_the_root_is_an_epoch_node_naming_subsets(self) -> None:
        epoch = self.nodes[self.root]

        self.assertEqual(epoch[0], EPOCH_NODE_KIND)
        self.assertEqual(len(epoch), EPOCH_NODE_FIELDS)
        self.assertEqual(epoch[1], 99)
        self.assertEqual(len(epoch[2]), 18)

    def test_a_subset_names_a_slot_range_and_its_blocks(self) -> None:
        epoch = self.nodes[self.root]
        subset_cid = next(cid for cid in epoch[2] if cid in self.nodes)
        subset = self.nodes[subset_cid]

        self.assertEqual(subset[0], SUBSET_NODE_KIND)
        self.assertEqual(len(subset), SUBSET_NODE_FIELDS)
        self.assertEqual(subset[1], 43_190_077)
        self.assertEqual(subset[2], BOUNDARY_SLOT)
        self.assertEqual(len(subset[3]), 9_345)

    def test_the_block_carries_no_blockhash_of_its_own(self) -> None:
        """`U15`, against the published bytes rather than against the schema."""

        block = next(
            node
            for node in self.nodes.values()
            if isinstance(node, list) and node and node[0] == BLOCK_NODE_KIND
        )

        self.assertEqual(len(block), BLOCK_NODE_FIELDS)
        self.assertEqual(block[1], BOUNDARY_SLOT)
        self.assertEqual(len(block[3]), 228)
        self.assertEqual(block[4], [43_199_998, 1_603_254_140, None])
        self.assertNotIn("blockhash", str(block[:3]))

    def test_the_blockhash_is_the_last_entry_s_hash(self) -> None:
        """The whole derivation rule, executed on published bytes."""

        block = next(
            node
            for node in self.nodes.values()
            if isinstance(node, list) and node and node[0] == BLOCK_NODE_KIND
        )
        entry = self.nodes[block[3][-1]]

        self.assertEqual(entry[0], ENTRY_NODE_KIND)
        self.assertEqual(len(entry), ENTRY_NODE_FIELDS)
        self.assertEqual(len(entry[2]), 32)
        self.assertEqual(
            base58_encode(entry[2]), "47PrqQ4MJrT4G2GB7uHk5CdZadTKspB5HgDszzxHPJc2"
        )


class WhatThisFileDoesNotEstablishTests(unittest.TestCase):
    def test_it_carries_four_nodes_of_an_archive_with_millions(self) -> None:
        """Stated as a test so the limit travels with the fixture.

        A reader who found four real nodes here could mistake them for a verified
        epoch. They are one path: 0.48% of the archive was fetched to obtain it,
        and no block other than the boundary was examined.
        """

        self.assertEqual(len(walk()["nodes"]), 4)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()
