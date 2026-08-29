"""The epoch-100 constants, reconciled against what the publisher published.

`L2` records that the archive was fetched and measured on 2026-08-24 and that
every pinned constant matched — and that `verified_against_archive` stayed
`False`, because a measurement nobody can reproduce is not a check.

Three of the four constants need no such measurement. Old Faithful publishes a
manifest and a slot list, and the root CID, the byte length and both block counts
follow from them by decoding and arithmetic. **Those artefacts are now shipped**,
on the same principle as `epoch-99-boundary-path.car`: real published bytes this
project did not author, so the reconciliation happens against a source rather
than against this repository's own idea of one.

**Three provenance classes, kept apart because collapsing any two makes a claim
nobody can check** — the distinction `U23` drew for the boundary bundle's three
digests:

    PUBLISHED_BY_AUTHORITY   the root CID. Decoded out of `originalCarHeader`.
                             The publisher states it.
    DERIVED_FROM_PUBLISHED   the byte length and the counts. Arithmetic over
                             published artefacts. Correct, and stated nowhere:
                             the manifest lists three piece sizes and a header
                             size, and no total.
    MEASURED_ARTIFACT_FACT   the SHA-256. Measured against the archive on a
                             rented machine on 2026-08-24, with no published
                             counterpart. **Not reproducible here**, which is why
                             `L2` narrows rather than discharges.

**What the pin establishes, and what it does not.** The decompressed digest was
cross-checked by the reviewer against `epoch99-recon/`, the 2026-08-24 fetch
itself, byte-identical on both artefacts. That establishes the shipped file **is
that fetch**. It does *not* establish that the 2026-08-24 fetch matches what
`files.old-faithful.net` serves today, and nothing short of re-fetching would.
The class is therefore a fact about **a copy taken on a date**, not about the
publisher's current state — the same distinction the 62.9 GB SHA-256 carries, and
the reason a digest and a date travel together here.

**Why the compressed file's digest is not the load-bearing one.** The slot list
ships `.xz` because 3.6 MB of ASCII is 115 KB of information — 393,325 of its
gaps are exactly 1. But a digest of the compressed file attests the *compression*:
recompressing at another preset changes it while the content is identical, and a
digest of a *different* slot list compressed is perfectly self-consistent and says
nothing about Old Faithful. So the decompressed digest is the provenance claim and
the compressed one is a convenience.
"""

from __future__ import annotations

import base64
import hashlib
import lzma
import re
import unittest
from pathlib import Path

DATA = Path(__file__).parent / "data"

#: Fetched 2026-08-24 from the publisher. The date is part of the claim: these
#: pins attest a copy taken then, not the publisher's state now.
SLOTS_URL = "https://files.old-faithful.net/100/100.slots.txt"
METADATA_URL = "https://files.old-faithful.net/100/metadata.yaml"

#: The load-bearing pin: the sha256 of what came off the publisher, not of what
#: this repository stores. Already recorded in `groundtruth.py` as a comment
#: before this file existed; shipping the artefact is what lets it be checked.
SLOTS_SHA256 = "69dd731f4dba073534f82a110a46e44b978e4b5a8356486db9583f1121cc10bd"
SLOTS_BYTES = 3_618_693
#: A convenience, and deliberately the weaker of the two.
SLOTS_XZ_SHA256 = "c7038fc0d9eed737c1d8a49e0b017c6ddeebe870170f8e141339dd3b2f7defd6"
METADATA_SHA256 = "4a0e7ffafe97e9a77ff876912f82efd298fd8a019243fa7ff946fd96485102b8"


def published_slots() -> bytes:
    with lzma.open(DATA / "epoch-100-slots.txt.xz") as handle:
        return handle.read()


def published_metadata() -> str:
    return (DATA / "epoch-100-metadata.yaml").read_text(encoding="utf-8")


class TheShippedArtefactsAreTheOnesThatWereFetchedTests(unittest.TestCase):
    """Assert the corpus. Every reconciliation below is worthless if these are
    not the published bytes."""

    def test_the_slot_list_decompresses_to_what_the_publisher_served(self) -> None:
        content = published_slots()

        self.assertEqual(len(content), SLOTS_BYTES)
        self.assertEqual(hashlib.sha256(content).hexdigest(), SLOTS_SHA256)

    def test_the_compressed_file_is_pinned_too_but_is_not_the_claim(self) -> None:
        """It attests what is in the repository; the decompressed digest attests
        what came off the publisher."""

        stored = (DATA / "epoch-100-slots.txt.xz").read_bytes()

        self.assertEqual(hashlib.sha256(stored).hexdigest(), SLOTS_XZ_SHA256)
        # And the two are not interchangeable: this one would still be satisfied
        # by a different slot list compressed, which is why it is not the claim.
        self.assertNotEqual(SLOTS_XZ_SHA256, SLOTS_SHA256)

    def test_the_manifest_is_the_one_that_was_fetched(self) -> None:
        raw = (DATA / "epoch-100-metadata.yaml").read_bytes()

        self.assertEqual(hashlib.sha256(raw).hexdigest(), METADATA_SHA256)


class ThePinnedConstantsFollowFromThePublishedArtefactsTests(unittest.TestCase):
    """Three of four, each by the route its provenance class names."""

    def test_the_root_cid_is_the_one_the_publisher_states(self) -> None:
        """`PUBLISHED_BY_AUTHORITY`: decoded, not derived and not measured."""

        from slot_audit.car import Cid
        from slot_audit.groundtruth import EPOCH_100_GROUND_TRUTH

        match = re.search(r"originalCarHeader:\s*([A-Za-z0-9+/=]+)", published_metadata())
        self.assertIsNotNone(match, "the manifest has no originalCarHeader")
        header = base64.b64decode(match.group(1))

        # The CAR v1 header is a varint length then DAG-CBOR {roots, version}.
        # The root is located by its own multihash prefix rather than by parsing
        # the varint, so a mis-parse of the length cannot silently change which
        # bytes are read.
        prefix = b"\x01\x71\x12\x20"
        at = header.find(prefix)
        self.assertNotEqual(at, -1, "no CIDv1/dag-cbor/sha2-256 link in the header")
        cid = Cid.decode(EPOCH_100_GROUND_TRUTH.car_root_cid)

        self.assertEqual(header[at : at + 36], prefix + cid.digest)

    def test_the_pinned_cid_is_the_publishers_canonical_spelling(self) -> None:
        """A separate test because it is a separate property, not to be counted.

        base32 pads. The final character of a 36-byte CID carries three
        significant bits and two of padding, so `…mbs3i` and `…mbs3j` decode to
        **the same digest** and `Cid.decode` round-trips the second back to the
        first. A digest comparison alone therefore accepts either spelling —
        measured, not reasoned: a one-character mutation of the constant survived
        the digest test before this existed.

        That matters to this branch specifically. The claim is that the constant
        *is what the publisher published*, and a string that merely decodes to the
        right bytes is a weaker thing than the publisher's own spelling of them.

        **Split from the digest test deliberately**, and this is the case the
        `r05`/`r06` ruling does *not* cover. There, a white-box assertion on a
        single-writer, single-reader internal would have existed only to move a
        count from 12 to 13 — scoring, not testing. Here the two properties have
        different names a reader would look for, and the second was a real gap a
        mutation found. The split follows from merit; that the distinctness
        detector can now see two conditions where it saw one is a consequence and
        not the reason.
        """

        from slot_audit.car import Cid
        from slot_audit.groundtruth import EPOCH_100_GROUND_TRUTH

        cid = Cid.decode(EPOCH_100_GROUND_TRUTH.car_root_cid)

        self.assertEqual(cid.encode(), EPOCH_100_GROUND_TRUTH.car_root_cid)

    def test_the_byte_length_is_the_sum_the_manifest_implies(self) -> None:
        """`DERIVED_FROM_PUBLISHED`: the manifest states the parts, never the total."""

        from slot_audit.groundtruth import EPOCH_100_ARCHIVE_BYTES

        text = published_metadata()
        pieces = [int(x) for x in re.findall(r"contentSize:\s*(\d+)", text)]
        header = [int(x) for x in re.findall(r"originalCarHeaderSize:\s*(\d+)", text)]

        self.assertEqual(len(pieces), 3)
        self.assertEqual(len(header), 1)
        # The per-piece `headerSize` fields belong to the Filecoin pieces and are
        # NOT part of the original CAR. Including them overstates by 78.
        self.assertEqual(sum(pieces) + sum(header), EPOCH_100_ARCHIVE_BYTES)

    def test_the_block_counts_follow_from_the_published_slot_list(self) -> None:
        """`DERIVED_FROM_PUBLISHED`, and the subtraction is the trap.

        The list's FIRST row is 43,199,999 — epoch 99's last block, the boundary
        this project spent a branch on. It is in the file because the list is
        inclusive of the predecessor, and it is not an epoch-100 position. A test
        that subtracts one without saying which row reads as an off-by-one, and
        the next reader "fixes" it.
        """

        from slot_audit.groundtruth import EPOCH_100_GROUND_TRUTH as spec

        rows = [int(x) for x in published_slots().split()]

        self.assertEqual(rows[0], spec.predecessor_boundary_slot)
        self.assertEqual(rows[-1], spec.last_slot)
        produced = len(rows) - 1
        self.assertEqual(produced, spec.produced_blocks)
        self.assertEqual(spec.scheduled_slot_positions - produced, spec.skipped_slots)


class TheDigestIsTheOneConstantThatCannotBeReconciledHereTests(unittest.TestCase):
    """The limit `L2` narrows to, stated as a test so it cannot quietly lapse."""

    def test_the_manifest_publishes_no_digest_of_the_archive(self) -> None:
        """If this ever fails, Old Faithful began publishing one and `L2` can close."""

        text = published_metadata()

        self.assertNotIn("sha256", text.lower())
        self.assertNotIn("checksum", text.lower())
