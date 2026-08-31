"""Ground truth for one complete epoch, bound to a verified Old Faithful CAR.

The anchor exists to answer one question that two RPC providers cannot answer
between them: when both omit a slot, was the slot *skipped by the protocol* or
*lost by both providers*?  An anchor that can be satisfied by an arbitrary file
answers nothing, so the binding here is deliberately narrow.

Trust chain
-----------
1. The expected CAR digest, root CID and extractor commit are pinned **in this
   source tree** (:data:`PINNED_EPOCH_GROUND_TRUTH`).  Configuration must repeat
   them -- an unstated scoping value is a defect -- but configuration is never
   the authority.  Re-stating a wrong value fails the run; it cannot bless a file.
2. The archive must hash to the pinned digest, parse as CAR v1, and declare
   exactly the pinned root CID.  Every block is content-addressed on read, so a
   single flipped byte anywhere in the archive is fatal.
3. Records are produced by a pinned extractor whose identity is retained.  The
   derived record file is written into evidence with its own SHA-256 and byte
   length, so the derivation is re-performable without the archive.
4. Coverage is asserted against the declared epoch constants: the predecessor
   boundary row is filtered *explicitly* and counted, and the number of in-range
   produced blocks must equal the declared figure exactly.

Step 1 is only as strong as the provenance of the pinned values themselves. See
:class:`ConstantProvenance`: a specification whose constants are not traceable to
an authority fails the mandatory ``ground_truth_constants_provenance`` gate, and
the run concludes nothing.

Any failed step leaves the anchor unverified, and an unverified anchor is not
allowed to produce a conclusive classification.
"""

from __future__ import annotations

import os
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from importlib import resources
from pathlib import Path
from typing import Any, Protocol

from .base58 import base58_encode
from .car import (
    DAG_CBOR_CODEC,
    CarBlock,
    CarError,
    Cid,
    is_base58_hash,
    iter_car_blocks,
    read_car_header,
)
from .evidence import (
    STREAM_CHUNK_BYTES,
    EvidenceRef,
    EvidenceStore,
    is_sha256_hex,
    sha256_file,
    sha256_stream,
)

#: Old Faithful node kinds, from ``iplddecoders`` in rpcpool/yellowstone-faithful:
#: Transaction 0, Entry 1, Block 2, Subset 3, Epoch 4, Rewards 5, DataFrame 6.
BLOCK_NODE_KIND = 2
ENTRY_NODE_KIND = 1
SUBSET_NODE_KIND = 3
EPOCH_NODE_KIND = 4

#: A ``Block`` is ``[kind, slot, shredding, entries, meta, rewards]`` and an
#: ``Entry`` is ``[kind, numHashes, hash, transactions]`` -- positional tuples,
#: because every type in ``ledger.ipldsch`` ends ``representation tuple``.
BLOCK_NODE_FIELDS = 6
ENTRY_NODE_FIELDS = 4

#: ``Epoch = [kind, epoch, subsets[Link]]`` and
#: ``Subset = [kind, first, last, blocks[Link]]``. Measured on 2026-08-24 by
#: reading the four real nodes of `epoch-99-boundary-path.car` with this reader:
#: Epoch(99) carries 18 subsets and Subset[43,190,077..43,199,999] carries 9,345
#: block links.
EPOCH_NODE_FIELDS = 3
SUBSET_NODE_FIELDS = 4

#: ``meta`` is ``SlotMeta = [parent_slot, blocktime, block_height]``, the last
#: nullable; epoch 100 predates block heights and carries null there.
SLOT_META_FIELDS = 3

#: Schema identifier for the node shape :class:`CarBlockHeaderExtractor` reads.
#: Changed when the declared shape was replaced by the measured one: the previous
#: value named a named-key map that matches nothing in the published archive.
BLOCK_NODE_SCHEMA = "slot-audit/oldfaithful-tuple-block-v1"


#: How often the derivation reports its position while digesting and while
#: parsing. A real archive is 62.9 GB and, at the 352 bytes per section measured
#: over a 268 MB window; the first real run counted 196,980,689 -- so these produce on the
#: order of sixty and 179 reports respectively, one every thirty seconds or so
#: through a pass that otherwise says nothing for about ninety minutes. Calling
#: an observer per chunk or per section instead would cost a hundred and
#: seventy-nine million method calls to say the same thing.
#:
#: **They are parameters, not constants, and that is deliberate.** An interval
#: chosen for production is one no fixture can reach: a 32-slot archive is a few
#: hundred sections, so a test asserting "some event was emitted" against the
#: production interval asserts nothing about the interval at all -- it passes or
#: fails on a property of the fixture's size. What is testable is the *rate*:
#: at least one report per interval, with the interval set small. The production
#: values are asserted separately, as values.
DIGEST_HEARTBEAT_BYTES = 1 << 30
PARSE_HEARTBEAT_SECTIONS = 1_000_000


class DerivationObserver(Protocol):
    """Told how far the derivation has got, in numbers and nothing else.

    Deliberately **not** a progress sink. `groundtruth.py` has no reference to
    :mod:`slot_audit.progress` and is not acquiring one: the allowlist saying
    which modules can name that one is part of "a log is never evidence", and it
    is checked over the whole package. The derivation reports integers; the
    orchestrator decides they are progress events.

    Why this exists at all: with the anchor moved ahead of collection, the first
    thing a real run does is spend close to two hours reading a 62.9 GB file, and
    nothing in it emitted anything. An operator watching a silent terminal at
    minute forty has no way to tell a working pass from a wedged one -- and
    since a run cannot be resumed, the cheap response to that doubt costs the
    forty minutes over again. No fixture can surface this: derivation over a
    32-slot archive is instantaneous.
    """

    def digesting(self, bytes_read: int, bytes_total: int) -> None: ...

    def parsing(self, sections_read: int, headers_derived: int) -> None: ...


class GroundTruthError(ValueError):
    """Ground truth could not be derived in a way that can be defended."""


#: How a claim in this build came to be believed. Four values, closed, and every
#: claim carries one -- not only every constant.
#:
#: Introduced here rather than in the branch that will apply it everywhere,
#: because this branch adds the first externally published constant this
#: repository has ever pinned, and a label retrofitted later is a documentation
#: chore where a label written with the constant is a discipline. The remaining
#: constants are unlabelled until that branch; that is a known gap, not a claim
#: that they need no label.
#:
#: ``PUBLISHED_BY_AUTHORITY``
#:                         published by an outside authority and citable to it.
#: ``PINNED_IMPLEMENTATION_INVARIANT``
#:                         true of the upstream implementation this build reads,
#:                         pinned at a commit, and not guaranteed by any spec.
#: ``MEASURED_ARTIFACT_FACT``
#:                         measured here from bytes, with no published
#:                         counterpart to check it against.
#: ``POLICY``              a choice this project made, defensible but not a fact.
#:
#: **The first value is deliberately not called a spec guarantee.** Nothing
#: specifies that epoch 99's root is ``bafyrei...``; Old Faithful published it,
#: which is a different and weaker thing. The distinction the name protects is
#: *scope*, and scope is what tells a reader what breaks when a claim is wrong: a
#: rule of the format being wrong breaks the reader for every archive, while a
#: published per-file value being wrong makes one pin stale and one run refuse.
#: Both are citable to an outside authority; only one invalidates the instrument.
#:
#: A format-level category is **not** added here on speculation. The first real
#: instance is a branch away -- ``BLOCK_NODE_FIELDS``, ``SLOT_META_FIELDS`` and
#: the node-kind numbers are rules of the shape, citable to the pinned upstream
#: schema -- and it is added when it arrives, in the branch that labels the rest.
#: What this name does is stop the existing word from covering both, which it
#: would have done silently once a second constant copied the first as precedent.
PUBLISHED_BY_AUTHORITY = "published_by_authority"
PINNED_IMPLEMENTATION_INVARIANT = "pinned_implementation_invariant"
MEASURED_ARTIFACT_FACT = "measured_artifact_fact"
POLICY = "policy"
#: Added on `constants-trace-to-the-published-manifest`, the branch the note
#: above promised would add it. `BLOCK_NODE_FIELDS`, `SLOT_META_FIELDS` and the
#: node-kind numbers are rules of the *shape*, citable to the pinned upstream
#: schema rather than to a file the publisher served.
FORMAT_GUARANTEE = "format_guarantee"
#: Also added here. Neither published nor measured: arithmetic over published
#: artefacts. The epoch-100 length is the sum of three `contentSize` values and
#: `originalCarHeaderSize` -- Old Faithful states the parts and never the total --
#: and the counts are a published row count minus the boundary row. Labelling
#: either `PUBLISHED_BY_AUTHORITY` claims the publisher said something it did not;
#: labelling either `MEASURED_ARTIFACT_FACT` claims somebody weighed the archive.
DERIVED_FROM_PUBLISHED = "derived_from_published"


#: What established a claim. Five values, because a derivation over published
#: figures is neither the publisher speaking nor anyone measuring.
ESTABLISHED_BY = (
    "the publisher",
    "the pinned producer",
    "this project's arithmetic over published values",
    "this project's measurement of an artefact",
    "this project's choice",
)

#: What a wrong claim of this class costs. This is the operator's actual
#: requirement -- a reader learns what breaks -- and it is the axis the tree's own
#: note already used: "a rule of the format being wrong breaks the reader for
#: every archive, while a published per-file value being wrong makes one pin stale
#: and one run refuse."
WRONG_BREAKS = (
    "every conforming archive",
    "every artefact from that producer",
    "one artefact",
    "one run",
)


@dataclass(frozen=True, slots=True)
class ProvenanceClass:
    """One label, on two axes, because the classes are not totally ordered.

    **The vocabulary is closed and justified, not fixed in size.** Reading it as
    "exactly four" would have refused both the format-level class this module's
    own note promised and the register the epoch-100 length and counts occupy, so
    a constant would carry a label that misdescribes it -- the defect the taxonomy
    exists to prevent, arriving through the guard written to protect it.

    **Two axes rather than one ordering.** An earlier version of this class asked
    each entry to place itself as "stronger than X, weaker than Y". That bakes in
    a total order the classes do not have, and this module's own note is the
    counter-example: `PUBLISHED_BY_AUTHORITY` and `FORMAT_GUARANTEE` are "both
    citable to an outside authority; only one invalidates the instrument". Same
    establisher, different cost. Neither is weaker *simpliciter*.

    The second counter-example is one this repository lived through. Block-local
    ordering moved from `PINNED_IMPLEMENTATION_INVARIANT` to
    `MEASURED_ARTIFACT_FACT`: a **narrowing of scope**, from every archive that
    producer makes to two files, and simultaneously a **strengthening of
    evidence**, because the measured version was observed where the pinned one was
    inferred about a producer nothing pins. Call it a downgrade and you have
    picked the scope axis; call it an upgrade and you have picked the evidence
    axis. A single "weaker than" field forces one arbitrarily -- and a test
    asserting it would then make the arbitrary choice authoritative.

    So `established_by` and `wrong_breaks` are separate, each drawn from a
    declared set, and `scope` carries the prose a reader actually needs.
    `reason` records why the class was added, in the commit that added it.
    """

    label: str
    reason: str
    scope: str
    established_by: str
    wrong_breaks: str

    def __post_init__(self) -> None:
        for field_name in ("label", "reason", "scope"):
            if not getattr(self, field_name).strip():
                raise GroundTruthError(
                    f"provenance class {self.label!r} has an empty {field_name}; a "
                    "class that cannot say what its being wrong costs is a synonym"
                )
        if self.established_by not in ESTABLISHED_BY:
            raise GroundTruthError(
                f"{self.label!r} claims to be established by "
                f"{self.established_by!r}, which is not one of "
                f"{', '.join(ESTABLISHED_BY)}"
            )
        if self.wrong_breaks not in WRONG_BREAKS:
            raise GroundTruthError(
                f"{self.label!r} says a wrong claim breaks {self.wrong_breaks!r}, "
                f"which is not one of {', '.join(WRONG_BREAKS)}"
            )


#: The closed vocabulary. Every provenance string in this build is one of these
#: keys, and the completeness test refuses an UNLISTED label rather than a fifth
#: one -- the distinction is the whole point, because two of these six were added
#: by the branch the test now guards.
PROVENANCE_CLASSES: Mapping[str, ProvenanceClass] = {
    item.label: item
    for item in (
        ProvenanceClass(
            PUBLISHED_BY_AUTHORITY,
            established_by="the publisher",
            wrong_breaks="one artefact",
            reason=(
                "the publisher stated this value and it is citable to them; no "
                "specification guarantees it and nothing here measured it"
            ),
            scope=(
                "wrong means the publisher is misquoted, so one pin is stale and one run anchors "
                "against a value nobody published. The instrument itself is unharmed: every other "
                "archive still reads correctly"
            ),
        ),
        ProvenanceClass(
            FORMAT_GUARANTEE,
            established_by="the publisher",
            wrong_breaks="every conforming archive",
            reason=(
                "a rule of the shape rather than a fact about a file, citable to "
                "the pinned upstream schema; added on the branch this module's own "
                "note said would add it"
            ),
            scope=(
                "wrong means the reader misunderstands the format, so every archive it reads is "
                "misread the same way and no per-file check catches it. Same establisher as "
                "PUBLISHED_BY_AUTHORITY and a different cost entirely, which is why the two are "
                "separate names"
            ),
        ),
        ProvenanceClass(
            PINNED_IMPLEMENTATION_INVARIANT,
            established_by="the pinned producer",
            wrong_breaks="every artefact from that producer",
            reason=(
                "a property of the producer's implementation at a pinned commit, "
                "true of what it emits rather than of what any specification requires"
            ),
            scope=(
                "wrong means the producer changed, so a NEW archive is misread while every archive "
                "already parsed stays correct. The failure arrives with the next file rather than "
                "on re-reading an old one"
            ),
        ),
        ProvenanceClass(
            DERIVED_FROM_PUBLISHED,
            established_by="this project's arithmetic over published values",
            wrong_breaks="one artefact",
            reason=(
                "arithmetic over published artefacts: correct, reproducible from "
                "them, and stated by nobody. The epoch-100 length and block counts "
                "are of this kind"
            ),
            scope=(
                "wrong means the arithmetic is wrong rather than the sources, so re-fetching the "
                "artefacts proves nothing and only redoing the derivation finds it. The published "
                "inputs stay trustworthy while the figure built from them is not"
            ),
        ),
        ProvenanceClass(
            MEASURED_ARTIFACT_FACT,
            established_by="this project's measurement of an artefact",
            wrong_breaks="one artefact",
            reason=(
                "measured here against a copy held at a stated time, with no "
                "published counterpart to check it against"
            ),
            scope=(
                "wrong means either the measurement was wrong or the copy was not what the "
                "publisher serves, and NOTHING in this repository can tell those two apart. The "
                "date is part of the claim for that reason"
            ),
        ),
        ProvenanceClass(
            POLICY,
            established_by="this project's choice",
            wrong_breaks="one run",
            reason=(
                "a decision this project made, true because it was chosen rather "
                "than because anything outside asserts it"
            ),
            scope=(
                "wrong means the choice was poor, not that a fact is false. No external evidence "
                "can refute it, no re-fetch is relevant, and changing it invalidates no past "
                "measurement -- only the runs made under it"
            ),
        ),
    )
}


@dataclass(frozen=True, slots=True)
class PinnedConstant:
    """One pinned value, the class its claim is made under, and its evidence.

    **Two rules, in this order, and neither is sufficient alone.**

    1. *The taxonomy classes CLAIMS, not values.* It says what is being
       classified.
    2. *The class names the strongest route a reader of THIS repository,
       INCLUDING ITS TEST FIXTURES, can re-perform.* It says which class that
       thing takes.

    **The fixtures clause is not decoration, and it was added after the fact.**
    ``tests/`` does not ship: ``pyproject.toml`` declares
    ``packages = ["src/slot_audit"]``, so ``epoch-100-metadata.yaml``,
    ``epoch-100-slots.txt.xz`` and ``tests/test_published_manifest.py`` are all
    outside the wheel. Without the clause, "a reader of this repository" reads
    two ways and they disagree.

    A repository reader re-performs the epoch-100 length by arithmetic over the
    shipped manifest -- offline, forever, against bytes under a pinned digest. A
    wheel reader is NOT left with nothing, which is what makes the ambiguity
    dangerous rather than merely loose: this module cites the publisher's URL, so
    they have a route, and it is a live fetch whose date is part of the claim.
    Same constant, two routes, two classes, decided by who is holding it. **A
    class that varies by reader is not a class** -- and this is the one sentence
    that decides every assignment nobody has written yet.

    The clause fixes the reading to the fixtures, because that is what the
    reconciliations actually re-perform against and what a digest pins. A reader
    who has only the wheel cannot check these constants, which is a true and
    separate fact about distribution, not a licence to relabel them.

    Rule 2 without rule 1 classifies the wrong object. Applied to
    ``source_commit`` it would classify "``a69a0d2e`` is the commit we chose",
    which is a value and a choice, and ``POLICY`` would look right. Apply rule 1
    first and the thing being classified is *the node shapes this reader
    implements are the ones ``ledger.ipldsch`` declares at ``a69a0d2e``* -- and
    only then does rule 2 have anything to work on. The ``wrong_breaks`` axis
    then answers it without anyone weighing anything: being wrong about what the
    schema declares misreads every conforming archive, where a ``POLICY`` being
    wrong costs one run.

    Take the one that forced it. ``EPOCH_100_ARCHIVE_BYTES`` is
    ``DERIVED_FROM_PUBLISHED`` -- summed from ``metadata.yaml``'s piece sizes,
    because the manifest states no total. On 2026-08-29 the publisher's own
    ``HEAD`` for ``epoch-100.car`` answered ``content-length: 62937661471``,
    which is that constant to the byte. The publisher does state it, so
    ``PUBLISHED_BY_AUTHORITY`` looks defensible. It is not: no reader of this
    repository can re-perform a header read from 2026-08-29, while every reader
    can redo the arithmetic over the shipped manifest. Labelling it published
    would name a route nobody downstream can take, which is the failure the
    taxonomy exists to prevent one level up. The header is corroboration by a
    route that shares none of the derivation's inputs, and that belongs in
    ``evidence`` with its date -- not in the class.

    ``evidence`` is required and non-empty for the same reason ``scope`` is on
    ``ProvenanceClass``: a label with nothing behind it is a label a reader
    trusts and cannot check.
    """

    name: str
    provenance_class: str
    evidence: str

    def __post_init__(self) -> None:
        for field_name in ("name", "evidence"):
            if not getattr(self, field_name).strip():
                raise GroundTruthError(
                    f"pinned constant {self.name!r} has an empty {field_name}; a "
                    "class with no evidence behind it is a label, not provenance"
                )
        if self.provenance_class not in PROVENANCE_CLASSES:
            raise GroundTruthError(
                f"pinned constant {self.name!r} claims the UNLISTED provenance "
                f"class {self.provenance_class!r}; the vocabulary is closed, and "
                "adding to it means adding a ProvenanceClass with its reason"
            )

    def to_payload(self) -> dict[str, str]:
        return {
            "name": self.name,
            "provenance_class": self.provenance_class,
            "evidence": self.evidence,
        }


def _pinned(
    name: str, provenance_class: str, evidence: str
) -> tuple[str, PinnedConstant]:
    return name, PinnedConstant(name, provenance_class, evidence)


#: Every module-level constant here that makes a claim about the world, with the
#: class it makes that claim under.
#:
#: The comment above used to say the remaining constants were "unlabelled until
#: that branch; a known gap, not a claim that they need no label". This is that
#: branch, and this is how the gap closes: not by writing labels into comments,
#: which is where the last three mislabels lived and survived, but into a mapping
#: a test enumerates. A relabel here fails a test that states the class
#: independently; a new constant that appears in neither this mapping nor
#: `OUTSIDE_THE_TAXONOMY` fails for being unclassified at all.
CONSTANT_CLASSES: Mapping[str, PinnedConstant] = dict(
    (
        _pinned(
            "EPOCH_99_ROOT_CID",
            PUBLISHED_BY_AUTHORITY,
            "decoded from the base64 originalCarHeader in epoch 99's "
            "metadata.yaml, fetched 2026-08-24; Old Faithful published it and no "
            "specification guarantees it",
        ),
        _pinned(
            "EPOCH_99_LAST_SLOT",
            DERIVED_FROM_PUBLISHED,
            "43,200,000 minus one: the position before epoch 100's first, which "
            "is arithmetic over a published boundary rather than a published "
            "figure",
        ),
        _pinned(
            "EPOCH_100_ARCHIVE_BYTES",
            DERIVED_FROM_PUBLISHED,
            "summed from the three carPieces contentSize values plus "
            "originalCarHeaderSize in the shipped metadata.yaml, re-performed by "
            "tests/test_published_manifest.py; the manifest states no total. "
            "Corroborated 2026-08-29 by the publisher's HEAD for epoch-100.car "
            "answering content-length 62937661471, a route no reader can repeat",
        ),
        _pinned(
            "EPOCH_NODE_KIND",
            FORMAT_GUARANTEE,
            "ledger.ipldsch at a69a0d2e numbers the node kinds; being wrong "
            "misreads every conforming archive, not one",
        ),
        _pinned("SUBSET_NODE_KIND", FORMAT_GUARANTEE, "as EPOCH_NODE_KIND"),
        _pinned("BLOCK_NODE_KIND", FORMAT_GUARANTEE, "as EPOCH_NODE_KIND"),
        _pinned("ENTRY_NODE_KIND", FORMAT_GUARANTEE, "as EPOCH_NODE_KIND"),
        _pinned(
            "EPOCH_NODE_FIELDS",
            FORMAT_GUARANTEE,
            "the tuple arity ledger.ipldsch declares for this node kind",
        ),
        _pinned("SUBSET_NODE_FIELDS", FORMAT_GUARANTEE, "as EPOCH_NODE_FIELDS"),
        _pinned("BLOCK_NODE_FIELDS", FORMAT_GUARANTEE, "as EPOCH_NODE_FIELDS"),
        _pinned("ENTRY_NODE_FIELDS", FORMAT_GUARANTEE, "as EPOCH_NODE_FIELDS"),
        _pinned("SLOT_META_FIELDS", FORMAT_GUARANTEE, "as EPOCH_NODE_FIELDS"),
        _pinned(
            "DAG_CBOR_CODEC",
            FORMAT_GUARANTEE,
            "0x71 is dag-cbor in the multicodec table, which is published and "
            "applies to every archive rather than to this one",
        ),
        _pinned(
            "BLOCK_NODE_SCHEMA",
            POLICY,
            "this project's name for what its extractor implements; changing it "
            "invalidates no measurement, only the runs sealed under it",
        ),
        _pinned("BOUNDARY_BUNDLE_SCHEMA", POLICY, "as BLOCK_NODE_SCHEMA"),
        _pinned(
            "BOUNDARY_BUNDLE_RESOURCE",
            POLICY,
            "the filename this package ships the carved path under; a choice, "
            "and no fact about the archive depends on it",
        ),
        _pinned(
            "STREAM_CHUNK_BYTES",
            POLICY,
            "a read size chosen for throughput; a different value changes how "
            "long a run takes and nothing it concludes",
        ),
        _pinned("DIGEST_HEARTBEAT_BYTES", POLICY, "as STREAM_CHUNK_BYTES"),
        _pinned("PARSE_HEARTBEAT_SECTIONS", POLICY, "as STREAM_CHUNK_BYTES"),
    )
)


#: Module-level constants that carry no provenance class, each with why -- so an
#: exemption is a stated argument rather than a name quietly missing from
#: `CONSTANT_CLASSES`. The completeness test requires every constant to appear in
#: exactly one of the two.
OUTSIDE_THE_TAXONOMY: Mapping[str, str] = {
    "PUBLISHED_BY_AUTHORITY": "a class name; it is the vocabulary, not a claim",
    "PINNED_IMPLEMENTATION_INVARIANT": "as PUBLISHED_BY_AUTHORITY",
    "MEASURED_ARTIFACT_FACT": "as PUBLISHED_BY_AUTHORITY",
    "POLICY": "as PUBLISHED_BY_AUTHORITY",
    "FORMAT_GUARANTEE": "as PUBLISHED_BY_AUTHORITY",
    "DERIVED_FROM_PUBLISHED": "as PUBLISHED_BY_AUTHORITY",
    "ESTABLISHED_BY": "an axis of the vocabulary",
    "WRONG_BREAKS": "an axis of the vocabulary",
    "PROVENANCE_CLASSES": "the vocabulary itself",
    "CONSTANT_CLASSES": "the mapping that carries the classes",
    "OUTSIDE_THE_TAXONOMY": "this mapping",
    "EPOCH_99_ROOT_CID_PROVENANCE": (
        "not a constant with a class but a class assignment, now read out of "
        "CONSTANT_CLASSES so the two cannot drift apart"
    ),
    "BOUNDARY_ORIGIN_IN_ARCHIVE": (
        "an internal vocabulary token naming a case this code distinguishes; it "
        "asserts nothing about the world that could be right or wrong"
    ),
    "BOUNDARY_ORIGIN_SEALED_BUNDLE": "as BOUNDARY_ORIGIN_IN_ARCHIVE",
    "BOUNDARY_ORIGIN_AUDITED_PROVIDER": "as BOUNDARY_ORIGIN_IN_ARCHIVE",
    "ACCEPTED_BOUNDARY_ORIGINS": "as BOUNDARY_ORIGIN_IN_ARCHIVE",
    "DIGEST_ABSENT": "as BOUNDARY_ORIGIN_IN_ARCHIVE",
    "DIGEST_LOCALLY_MEASURED": "as BOUNDARY_ORIGIN_IN_ARCHIVE",
    "ACCEPTED_DIGEST_PROVENANCE": "as BOUNDARY_ORIGIN_IN_ARCHIVE",
    "PACKAGED_BOUNDARY_BUNDLE": "as BOUNDARY_ORIGIN_IN_ARCHIVE",
    "UNVERIFIED_PROVENANCE": (
        "a composite; the safe default carries no constants at all, which is "
        "what makes it safe"
    ),
    "EPOCH_100_GROUND_TRUTH": (
        "a composite whose pinned fields carry their own classes, one each, in "
        "its provenance.constants"
    ),
    "PINNED_EPOCH_GROUND_TRUTH": "as EPOCH_100_GROUND_TRUTH",
}


@dataclass(frozen=True, slots=True)
class ConstantProvenance:
    """Where the pinned constants came from, and whether anyone checked them.

    This matters more than it looks. The anchor's strength rests entirely on the
    pinned digest: "the archive hashes to the pinned value" only means something
    if the pinned value itself traces to an authority. If it does not, the check
    degrades to "the archive matches a number somebody typed", and an operator
    whose real file disagrees has no move except to edit the constant -- at which
    point the anchor is whatever file they already had.

    So provenance is recorded, and an unverified constant blocks the run.
    """

    source: str
    verified_against_archive: bool
    note: str
    #: What makes `verified_against_archive` true, named in a field rather than
    #: argued in a note. Required non-empty when the flag is set: this is the one
    #: change on this branch that fails UNSAFE -- every earlier guard, when
    #: wrong, made the instrument refuse, while a wrong flip here produces a
    #: well-evidenced false conclusion. A conclusion that flips must say in a
    #: field what flipped it.
    verified_by: str = ""
    #: One entry per pinned field of the spec this provenance belongs to, each
    #: naming the class its claim is made under. A spec's constants do not share
    #: one class -- epoch 100's root CID is published, its counts are derived and
    #: its SHA-256 is measured -- so a single label on the whole record would be
    #: wrong about two of the three whichever value it took.
    constants: tuple[PinnedConstant, ...] = ()

    def __post_init__(self) -> None:
        seen: set[str] = set()
        for constant in self.constants:
            if constant.name in seen:
                raise GroundTruthError(
                    f"{constant.name!r} is classified twice in one provenance "
                    "record; two classes for one value is no class"
                )
            seen.add(constant.name)
        if self.verified_against_archive and not self.verified_by.strip():
            raise GroundTruthError(
                "provenance claims verified_against_archive without saying what "
                "verified it; the flip from refusing to concluding is the one "
                "change here that fails unsafe, so it carries its evidence in a "
                "field or it does not happen"
            )
        if self.verified_against_archive and not self.constants:
            raise GroundTruthError(
                "provenance claims verified_against_archive with no constants "
                "classified; the flag is the conclusion and the per-constant "
                "evidence is what a reader checks it against, so a bare True is "
                "the one shape this record must not take"
            )

    def to_payload(self) -> dict[str, object]:
        return {
            "source": self.source,
            "verified_against_archive": self.verified_against_archive,
            "note": self.note,
            "verified_by": self.verified_by,
            "constants": [constant.to_payload() for constant in self.constants],
        }

    def classification(self, name: str) -> PinnedConstant | None:
        """The class a named field's claim is made under, if it carries one."""

        for constant in self.constants:
            if constant.name == name:
                return constant
        return None


#: The safe default. A spec that does not state its provenance is unverified.
UNVERIFIED_PROVENANCE = ConstantProvenance(
    source="unstated",
    verified_against_archive=False,
    note="no provenance was recorded for these constants",
)


@dataclass(frozen=True, slots=True)
class ArchivalProbeWindow:
    """A pinned range inside the epoch whose last position was never produced.

    The live preflight needs a position an endpoint should deny. It used to find
    one by enumerating a few hundred *recent* slots and taking whatever gap
    turned up, which has two defects. A recent window tests the endpoint's
    behaviour at the head of the chain while the audit reads history, and it
    finds nothing at all if every recent position happens to hold a block --
    which is a property of the last minute, not of the endpoint.

    A window taken from the audited epoch's own published slot list has neither
    problem. It is in the epoch the audit will actually read, the skipped
    position is known in advance rather than discovered, and the endpoint's
    answer can be compared against ground truth instead of only against itself.

    ``source`` names the artifact the window was read from, because a pinned
    range with no provenance is a number somebody typed.
    """

    first_slot: int
    last_slot: int
    skipped_slot: int
    source: str

    def __post_init__(self) -> None:
        if self.last_slot < self.first_slot:
            raise GroundTruthError("probe window last_slot must not precede first_slot")
        if not self.first_slot <= self.skipped_slot <= self.last_slot:
            raise GroundTruthError(
                f"probe window skipped slot {self.skipped_slot} lies outside "
                f"{self.first_slot}-{self.last_slot}"
            )
        if self.positions < 2:
            raise GroundTruthError(
                "a probe window needs at least one position the endpoint should "
                "list and one it should not"
            )
        if not self.source:
            raise GroundTruthError("a probe window must name the artifact it came from")

    @property
    def positions(self) -> int:
        """Inclusive positions, which is also the getBlocks span plus one."""

        return self.last_slot - self.first_slot + 1

    @property
    def expected_present(self) -> tuple[int, ...]:
        return tuple(
            slot
            for slot in range(self.first_slot, self.last_slot + 1)
            if slot != self.skipped_slot
        )

    def to_payload(self) -> dict[str, object]:
        return {
            "first_slot": self.first_slot,
            "last_slot": self.last_slot,
            "skipped_slot": self.skipped_slot,
            "positions": self.positions,
            "source": self.source,
        }


@dataclass(frozen=True, slots=True)
class EpochGroundTruthSpec:
    """In-source constants for one complete epoch, with their provenance."""

    epoch: int
    first_slot: int
    last_slot: int
    scheduled_slot_positions: int
    produced_blocks: int
    skipped_slots: int
    predecessor_boundary_slot: int
    slots_file_name: str
    car_root_cid: str
    car_sha256: str
    source_commit: str
    probe_window: ArchivalProbeWindow
    provenance: ConstantProvenance = UNVERIFIED_PROVENANCE

    def __post_init__(self) -> None:
        if self.last_slot < self.first_slot:
            raise GroundTruthError("last_slot must not precede first_slot")
        span = self.last_slot - self.first_slot + 1
        if span != self.scheduled_slot_positions:
            raise GroundTruthError(
                f"epoch {self.epoch} spans {span} slots but declares "
                f"{self.scheduled_slot_positions} scheduled positions"
            )
        if self.produced_blocks + self.skipped_slots != self.scheduled_slot_positions:
            raise GroundTruthError(
                "produced_blocks + skipped_slots must equal scheduled_slot_positions"
            )
        if self.predecessor_boundary_slot != self.first_slot - 1:
            raise GroundTruthError(
                "predecessor_boundary_slot must be the slot immediately before the epoch"
            )
        if not is_sha256_hex(self.car_sha256):
            raise GroundTruthError("car_sha256 must be 64 lowercase hex characters")
        window = self.probe_window
        if not (self.contains(window.first_slot) and self.contains(window.last_slot)):
            raise GroundTruthError(
                f"the probe window {window.first_slot}-{window.last_slot} is not "
                f"inside epoch {self.epoch}"
            )
        Cid.decode(self.car_root_cid)

    def contains(self, slot: int) -> bool:
        return self.first_slot <= slot <= self.last_slot

    def to_payload(self) -> dict[str, object]:
        return {
            "epoch": self.epoch,
            "first_slot": self.first_slot,
            "last_slot": self.last_slot,
            "scheduled_slot_positions": self.scheduled_slot_positions,
            "produced_blocks": self.produced_blocks,
            "skipped_slots": self.skipped_slots,
            "predecessor_boundary_slot": self.predecessor_boundary_slot,
            "slots_file_name": self.slots_file_name,
            "car_root_cid": self.car_root_cid,
            "car_sha256": self.car_sha256,
            "source_commit": self.source_commit,
            "probe_window": self.probe_window.to_payload(),
            "provenance": self.provenance.to_payload(),
        }


#: The archive's length in bytes. **Derived from the published manifest, not
#: measured here and not stated by the publisher**: `metadata.yaml` lists three
#: `contentSize` values and one `originalCarHeaderSize`, and no total. The sum is
#: this number. The per-piece `headerSize` fields are Filecoin piece framing and
#: are not part of the original CAR — including them overstates by 78.
#:
#: Kept as a constant rather than a comment because it is now checkable:
#: `tests/test_published_manifest.py` reconciles it against the shipped manifest.
#: A fact nobody can check is what this log calls a claim.
EPOCH_100_ARCHIVE_BYTES = 62_937_661_471

EPOCH_100_GROUND_TRUTH = EpochGroundTruthSpec(
    epoch=100,
    first_slot=43_200_000,
    last_slot=43_631_999,
    scheduled_slot_positions=432_000,
    produced_blocks=402_076,
    skipped_slots=29_924,
    predecessor_boundary_slot=43_199_999,
    slots_file_name="100.slots.txt",
    car_root_cid="bafyreibqt2nvroysxlxctgb52xxn27ectsllv2xyka4qar7ga6vupmbs3i",
    car_sha256="9f6d631833a8dfe0a4253ceede8e4af18a63603f0131a71ca5e947ba77eaec5a",
    #: **Pins the SCHEMA, not the producer of this archive.** `a69a0d2e` is a
    #: commit of `rpcpool/yellowstone-faithful`, where `ledger.ipldsch` defines
    #: the node shapes this reader implements. Two different facts were carried
    #: under one field: that the shapes are as that schema says
    #: (`FORMAT_GUARANTEE`, citable upstream), and that THIS archive was produced
    #: by that commit's code (which nothing here establishes -- Old Faithful
    #: publishes no producer version per epoch, and the manifest carries none).
    #: Only the first is claimed.
    source_commit="a69a0d2e189006608e3b73b7659a957b00b3567e",
    # Read off 100.slots.txt, the official slot list Old Faithful publishes for
    # this epoch (402,077 lines, sha256 69dd731f...cc10bd, fetched 2026-08-24):
    # 43,200,019 through 43,200,023 appear in it and 43,200,024 does not. The
    # span is five, so end - start is exactly the widest getBlocks range the
    # narrower of the two audited endpoints accepts -- one window therefore
    # exercises enumeration, skipped-slot denial and the real chunk ceiling at
    # once.
    probe_window=ArchivalProbeWindow(
        first_slot=43_200_019,
        last_slot=43_200_024,
        skipped_slot=43_200_024,
        source="100.slots.txt (Old Faithful, fetched 2026-08-24)",
    ),
    provenance=ConstantProvenance(
        source=(
            "root CID decoded from originalCarHeader in metadata.yaml; length "
            "summed from its three carPieces contentSize values plus "
            "originalCarHeaderSize; both counts derived from 100.slots.txt. Both "
            "artefacts fetched 2026-08-24 and shipped at "
            "tests/data/epoch-100-metadata.yaml and epoch-100-slots.txt.xz, so "
            "each reconciliation is re-runnable rather than recorded. The SHA-256 "
            "has no published counterpart and was measured against a full copy of "
            "the archive on a rented machine on 2026-08-24"
        ),
        verified_against_archive=True,
        verified_by=(
            "THE PROVENANCE OF THE CONSTANTS, WHICH IS WHAT THIS FLAG IS ABOUT "
            "-- not the run's chain, which does not carry it. Eleven of the "
            "twelve pinned fields trace to Old Faithful by a route a reader of "
            "this repository can re-perform against bytes it ships: the root CID "
            "decoded from metadata.yaml, the counts and bounds derived from "
            "100.slots.txt, the probe window read off that list, the slot list's "
            "own name, and the schema at a69a0d2e. Each carries its class and "
            "its evidence in constants below, and "
            "tests/test_published_manifest.py re-performs the reconciliations "
            "rather than recording them. "
            "THE TWELFTH IS car_sha256 AND IT DOES NOT TRACE ANYWHERE, because "
            "Old Faithful publishes no digest -- asserted by a test that fails "
            "the day one appears. "
            "AN ARGUMENT THIS FLAG DOES NOT MAKE, recorded because an earlier "
            "draft of this field made it and it is wrong: that the run's chain "
            "proves the archive is the publisher's by content addressing. The "
            "chain does check the archive's header and root node against the "
            "pinned root CID, which is published -- but that check sits AFTER "
            "the sha256 check and cannot fire independently of it. If the digest "
            "matches, the bytes are the copy hashed on 2026-08-24, so the header "
            "and every block match necessarily. On a spec whose digest and root "
            "describe the same archive the root check can never fail, and a "
            "check that cannot fail proves nothing about the archive. "
            "WHAT THE ROOT CHECK IS ACTUALLY FOR, which is narrower and real. "
            "It is not evidence about the archive; it is a constraint on the "
            "PINS. Without it, someone holding archive X edits car_sha256 to X's "
            "digest -- ONE edit, the run accepts X, and the manifest "
            "reconciliation still passes because car_root_cid was never touched. "
            "With it they must edit car_root_cid too, and that second edit is "
            "the one tests/test_published_manifest.py refuses, because that CID "
            "is published and reconciled against shipped bytes. The check "
            "converts one undetected edit into two, the second of which is "
            "detected. Both halves are true at once: it establishes nothing "
            "about what it examines, and it still forces an attacker off the "
            "undetected path. "
            "WHAT THIS FLAG DOES NOT SAY: that the archive has been fully "
            "parsed (it has not -- L12), that the SHA-256 was checked against "
            "any published counterpart (there is none), that the 2026-08-24 "
            "fetch matches what the CDN serves today, or that a passing run "
            "establishes anything about the archive beyond its being "
            "byte-identical to that copy."
        ),
        note=(
            "THE ORIGINAL NOTE HERE WAS TRUE WHEN WRITTEN AND IS NOW FALSE. It "
            "said no citation existed and that nobody had held the archive, so "
            "the SHA-256 could not have been measured. Both halves have since "
            "been overtaken: three of the four constants each have a published "
            "source, and the archive WAS downloaded in full and hashed. A note "
            "that outlives its facts is worse than no note, because a reader "
            "trusts it. "
            "What remains true is narrower and is the whole of the residual: the "
            "SHA-256 is a MEASURED_ARTIFACT_FACT about one copy taken on one day "
            "and it is not reproducible from anything in this repository, because "
            "Old Faithful publishes no digest for either epoch. The archive was "
            "held; it was never fully PARSED, which is a different claim and is "
            "recorded as L12. Editing these constants to match a file you already "
            "hold still does not resolve anything -- it inverts the check."
        ),
        constants=(
            PinnedConstant(
                "epoch",
                POLICY,
                "which epoch this build audits is a choice, not a fact about "
                "the world; changing it invalidates no measurement, only the "
                "runs sealed under it. Classified rather than skipped, so the "
                "coverage test needs no exemption list of its own",
            ),
            PinnedConstant(
                "car_root_cid",
                PUBLISHED_BY_AUTHORITY,
                "decoded from the base64 originalCarHeader in the shipped "
                "metadata.yaml; test_published_manifest re-performs the decode "
                "and separately asserts the pin is the publisher's canonical "
                "base32 spelling",
            ),
            PinnedConstant(
                "car_sha256",
                MEASURED_ARTIFACT_FACT,
                "measured over a full copy of the 62.9 GB archive on a rented "
                "machine on 2026-08-24. Old Faithful publishes no digest for "
                "either epoch -- asserted as a test that fails the day one "
                "appears -- so NO reader of this repository can re-perform it, "
                "and the date is part of the claim",
            ),
            PinnedConstant(
                "produced_blocks",
                DERIVED_FROM_PUBLISHED,
                "counted from the shipped 100.slots.txt, which lists the "
                "predecessor as well, so the count is the lines that fall inside "
                "the epoch rather than the line count",
            ),
            PinnedConstant(
                "skipped_slots",
                DERIVED_FROM_PUBLISHED,
                "scheduled_slot_positions minus produced_blocks, over the same "
                "published list",
            ),
            PinnedConstant(
                "scheduled_slot_positions",
                DERIVED_FROM_PUBLISHED,
                "last_slot minus first_slot plus one, over published bounds",
            ),
            PinnedConstant(
                "first_slot",
                DERIVED_FROM_PUBLISHED,
                "the smallest in-epoch slot in the published list",
            ),
            PinnedConstant(
                "last_slot",
                DERIVED_FROM_PUBLISHED,
                "first_slot plus the published epoch length, minus one",
            ),
            PinnedConstant(
                "predecessor_boundary_slot",
                DERIVED_FROM_PUBLISHED,
                "first_slot minus one; the position the boundary bundle exists "
                "to establish",
            ),
            PinnedConstant(
                "slots_file_name",
                PUBLISHED_BY_AUTHORITY,
                "the name Old Faithful serves the slot list under at "
                "files.old-faithful.net/100/",
            ),
            PinnedConstant(
                "source_commit",
                FORMAT_GUARANTEE,
                "a69a0d2e pins ledger.ipldsch in rpcpool/yellowstone-faithful, "
                "which is the SCHEMA this reader implements. That THIS archive "
                "came from that commit's code is a different claim and is not "
                "made: Old Faithful publishes no producer version per epoch",
            ),
            PinnedConstant(
                "probe_window",
                PUBLISHED_BY_AUTHORITY,
                "43,200,019 through 43,200,023 appear in the shipped slot list "
                "and 43,200,024 does not; the window is read off it. That a "
                "five-slot span also exercises the narrower endpoint's chunk "
                "ceiling is POLICY -- a choice about which published window to "
                "take, not a fact about the epoch",
            ),
        ),
    ),
)

#: Epochs this build is allowed to anchor against, keyed by epoch number.
PINNED_EPOCH_GROUND_TRUTH: Mapping[int, EpochGroundTruthSpec] = {
    EPOCH_100_GROUND_TRUTH.epoch: EPOCH_100_GROUND_TRUTH,
}


def pinned_spec(epoch: int) -> EpochGroundTruthSpec:
    try:
        return PINNED_EPOCH_GROUND_TRUTH[epoch]
    except KeyError:
        raise GroundTruthError(
            f"epoch {epoch} has no pinned ground-truth specification in this build"
        ) from None


@dataclass(frozen=True, slots=True)
class GroundTruthHeader:
    """One produced block's identity, as derived from the archive.

    ``previous_blockhash`` is ``None`` -- and only ``None`` -- when the parent
    block is not in the archive being read, which for a single-epoch archive is
    true of its very first block and of nothing else. The archive stores no
    ``previousBlockhash`` field; the value is the preceding block's own
    ``blockhash``, so where there is no preceding block there is no value, and a
    type that could not say so would force this reader to invent one.
    """

    slot: int
    blockhash: str
    previous_blockhash: str | None
    parent_slot: int

    def __post_init__(self) -> None:
        if self.slot < 0 or self.parent_slot < 0:
            raise GroundTruthError("slots must be non-negative")
        if self.parent_slot >= self.slot:
            raise GroundTruthError("parent_slot must precede slot")
        if not is_base58_hash(self.blockhash):
            raise GroundTruthError(f"blockhash for slot {self.slot} is not a 32-byte base58 value")
        if self.previous_blockhash is not None and not is_base58_hash(self.previous_blockhash):
            raise GroundTruthError(
                f"previousBlockhash for slot {self.slot} is not a 32-byte base58 value"
            )

    def to_payload(self) -> dict[str, object]:
        return {
            "slot": self.slot,
            "blockhash": self.blockhash,
            "previousBlockhash": self.previous_blockhash,
            "parentSlot": self.parent_slot,
        }


@dataclass(frozen=True, slots=True)
class ExtractorIdentity:
    """Identity of the pinned tool that turned archive bytes into records.

    ``derived_fields`` names the header fields this extractor *computes* rather
    than reads. It exists because the distinction changes what a downstream check
    can claim: a field compared against the value it was computed from cannot
    disagree with it, and a chain validated on such a field is true by
    construction. Recording it in the evidence keeps that from being forgotten by
    whoever reads the trust chain later.
    """

    name: str
    version: str
    source_commit: str
    command: str
    node_schema: str
    binary_sha256: str | None = None
    validated_against_published_car: bool = False
    derived_fields: tuple[str, ...] = ()

    def to_payload(self) -> dict[str, object]:
        return {
            "name": self.name,
            "version": self.version,
            "source_commit": self.source_commit,
            "command": self.command,
            "node_schema": self.node_schema,
            "binary_sha256": self.binary_sha256,
            "validated_against_published_car": self.validated_against_published_car,
            "derived_fields": list(self.derived_fields),
        }


#: Where the hash of the block before an epoch may come from.
#:
#: ``audited_provider`` is named here and refused rather than left off the list.
#: Leaving it unnamed would mean an operator holding only a provider's answer
#: reaches for whichever label passes; naming it means they get an error that
#: says why instead.
BOUNDARY_ORIGIN_IN_ARCHIVE = "in_archive_boundary_row"
BOUNDARY_ORIGIN_SEALED_BUNDLE = "sealed_bundle"
BOUNDARY_ORIGIN_AUDITED_PROVIDER = "audited_provider"
ACCEPTED_BOUNDARY_ORIGINS = (BOUNDARY_ORIGIN_IN_ARCHIVE, BOUNDARY_ORIGIN_SEALED_BUNDLE)


#: Epoch 99's root CID, decoded from the base64 ``originalCarHeader`` in
#: ``https://files.old-faithful.net/99/metadata.yaml`` on 2026-08-24.
#: ``PUBLISHED_BY_AUTHORITY``: Old Faithful published it and it is citable to
#: them; no specification guarantees it, and nothing here measured it. The same
#: field for epoch 100 reproduces this build's pinned
#: root character for character, so the method was validated against an answer
#: already known before being used on one that was not.
#:
#: **It lives here rather than in the bundle, and that is the whole argument.**
#: A bundle that carried its own root would be checked against itself.
EPOCH_99_ROOT_CID = "bafyreiaeafkdrqruc56zdfirgqnnbw6btvnr3xm7yhteoedttbj2ses42e"
EPOCH_99_ROOT_CID_PROVENANCE = CONSTANT_CLASSES["EPOCH_99_ROOT_CID"].provenance_class

#: The slot the boundary bundle exists to establish: the last of epoch 99, and
#: the parent of epoch 100's first block.
EPOCH_99_LAST_SLOT = 43_199_999

#: The carved path this package ships, inside the package rather than beside it.
BOUNDARY_BUNDLE_RESOURCE = "epoch-99-boundary-path.car"


@contextmanager
def packaged_boundary_bundle() -> Iterator[Path]:
    """Locate the shipped bundle the way an installed package has to.

    **Not ``Path(__file__).parent``**, and the difference is invisible to every
    test that could be written in a source tree. That expression resolves
    correctly here, and resolves correctly again inside an ordinary unpacked
    wheel, so a source-tree test and an installed run would agree with the right
    answer for the wrong reason -- and go on agreeing until the package is
    installed somewhere that is not a directory of loose files.

    This is the first packaged-data read in this codebase, so there is no local
    precedent to copy and no existing test that would catch getting it wrong.
    What stands behind it is not this docstring: it is the acceptance check of
    building a wheel, installing it into a clean virtualenv, and reading the
    bundle from there.
    """

    resource = resources.files("slot_audit").joinpath("data", BOUNDARY_BUNDLE_RESOURCE)
    with resources.as_file(resource) as path:
        yield path


#: Schema identifier a sealed boundary bundle must declare. Version 2: the lock
#: on a content-addressed archive is its published root CID, so `artifact_sha256`
#: stopped being required and `artifact_root_cid` became so.
BOUNDARY_BUNDLE_SCHEMA = "slot-audit/boundary-evidence-v2"

#: Where an archive's SHA-256 came from, when one is stated at all. A locally
#: measured digest and a published one are different claims, and the difference
#: has to be a field rather than a note: a reader who skims prose and takes a
#: local measurement for an authority has made exactly the mistake `L2` records.
#:
#: There is deliberately no ``published`` value. Old Faithful publishes no digest
#: for any epoch this build knows about, so a value naming one would be a
#: vocabulary entry with no honest use. It is added on the day one exists.
DIGEST_ABSENT = "absent_no_published_digest_exists"
DIGEST_LOCALLY_MEASURED = "locally_measured_no_published_counterpart"
ACCEPTED_DIGEST_PROVENANCE = (DIGEST_ABSENT, DIGEST_LOCALLY_MEASURED)


@dataclass(frozen=True, slots=True)
class BoundaryEvidence:
    """The blockhash of the block before an epoch, and where it was obtained.

    An epoch's archive contains that epoch and nothing else, so the parent of its
    first block is not in it. That is a fact about single-epoch archives, not a
    defect in one, and it is why this is a separate input rather than a row the
    derivation is required to find: an archive that cannot contain the row must
    still be able to establish everything else about its own epoch.

    **It may not come from a provider under audit.** Two providers will answer
    with the missing hash on request, and using it would close the chain -- by
    making the anchor depend on the thing the anchor exists to check. The
    prohibition is structural: :data:`BOUNDARY_ORIGIN_AUDITED_PROVIDER` is a
    recognised value that constructing this class refuses.

    **Three different digests are in play and none of them is the others.**
    Conflating any two produces a claim nobody can check, so they are named apart
    here rather than only in someone's head.

    ``artifact_root_cid`` is the *published* root CID of the archive the hash was
    read from. It is a citation: for epoch 99 it decodes out of Old Faithful's
    ``metadata.yaml``, and the same method reproduces epoch 100's pinned root
    character for character. This is the required field, and it is the right lock
    for a content-addressed archive -- not because a digest is unavailable, but
    because it is *stronger*. A root CID is a commitment to a whole DAG whose
    every node is addressed by its own bytes, so a file claiming a root has a
    structure that can be walked. A file claiming a SHA-256 only has bytes that
    match.

    ``artifact_sha256`` is the digest of that whole archive -- 56,504,456,705
    bytes for epoch 99. Optional, and **absent** there: Old Faithful publishes no
    SHA-256 for either epoch, and computing one locally would mean downloading
    the whole thing to obtain a number with no external authority to check it
    against, which is precisely the gap `L2` leaves open on epoch 100. Absent is
    honest; invented is the failure this class exists to refuse. When a value is
    present its provenance is a **field**, not a note, because a locally measured
    digest read as a published one is the same overclaim wearing better clothes.

    ``bundle_sha256`` is the digest of the carved file this evidence ships with,
    and it is a third thing. Content addressing protects each node *inside* that
    file; it does not protect the *set* of nodes, so two different carvings can
    declare the same root CID. The file digest is what closes that, and it is the
    one digest this repository can and therefore must compute.

    What stops the evidence asserting a hash on its own say-so is no longer a
    digest at all. It is ``artifact_root_cid`` together with a walk from that root
    to the block -- and until something walks, that is a limit rather than a
    property. See `L13`.

    **It may not come from a provider under audit**, and that prohibition is
    unchanged and structural.
    """

    slot: int
    blockhash: str
    origin: str
    artifact_name: str
    #: The published root CID of the archive this hash was read from.
    artifact_root_cid: str
    extractor: ExtractorIdentity
    #: The whole archive's digest, when one exists to state. ``None`` is the
    #: honest value for an archive nobody has hashed.
    artifact_sha256: str | None = None
    #: Where that digest came from. Refused unless it agrees with the digest's
    #: presence, so "locally measured" cannot be omitted by accident.
    artifact_sha256_provenance: str = DIGEST_ABSENT
    #: The digest of the carved file, when this evidence ships with one.
    bundle_sha256: str | None = None
    note: str = ""

    def __post_init__(self) -> None:
        if self.origin == BOUNDARY_ORIGIN_AUDITED_PROVIDER:
            raise GroundTruthError(
                "boundary evidence may not come from an audited provider: the anchor "
                "exists to check those providers, so a boundary taken from one would "
                "make the check depend on its own subject"
            )
        if self.origin not in ACCEPTED_BOUNDARY_ORIGINS:
            raise GroundTruthError(
                f"boundary origin {self.origin!r} is not one of "
                f"{', '.join(ACCEPTED_BOUNDARY_ORIGINS)}"
            )
        if self.slot < 0:
            raise GroundTruthError("boundary slot must be non-negative")
        if not is_base58_hash(self.blockhash):
            raise GroundTruthError(
                f"boundary blockhash for slot {self.slot} is not a 32-byte base58 value"
            )
        if not self.artifact_name:
            raise GroundTruthError("boundary evidence must name the artifact it came from")
        try:
            # `Cid.decode` already refuses a CID this reader could not check a
            # node against -- "a pinned CID must be verifiable" -- which is the
            # same rule for the same reason: a lock the walk cannot turn is not a
            # lock. Re-checking `is_verifiable` here looked like defence in depth
            # and was unreachable, so it is gone rather than kept as a condition
            # no mutation can kill.
            Cid.decode(self.artifact_root_cid)
        except CarError as exc:
            raise GroundTruthError(
                f"boundary evidence must carry the published root CID of the "
                f"artifact it came from, and {self.artifact_root_cid!r} is not a "
                f"CID this reader can read: {exc}"
            ) from None
        for label, digest in (
            ("artifact_sha256", self.artifact_sha256),
            ("bundle_sha256", self.bundle_sha256),
        ):
            if digest is not None and not is_sha256_hex(digest):
                raise GroundTruthError(f"{label} must be 64 lowercase hex characters")
        if self.artifact_sha256_provenance not in ACCEPTED_DIGEST_PROVENANCE:
            raise GroundTruthError(
                f"artifact_sha256_provenance {self.artifact_sha256_provenance!r} is "
                f"not one of {', '.join(ACCEPTED_DIGEST_PROVENANCE)}"
            )
        # The marker and the value must agree. A digest present but recorded as
        # absent reads as unmeasured; a digest absent but recorded as measured
        # claims a measurement nobody made.
        if (self.artifact_sha256 is None) != (
            self.artifact_sha256_provenance == DIGEST_ABSENT
        ):
            raise GroundTruthError(
                "artifact_sha256 and artifact_sha256_provenance disagree: a digest "
                "must be marked as measured, and an absent one marked absent"
            )
        if not self.extractor.source_commit:
            raise GroundTruthError("boundary evidence must record a pinned extractor")

    def to_payload(self) -> dict[str, object]:
        return {
            "slot": self.slot,
            "blockhash": self.blockhash,
            "origin": self.origin,
            "artifact_name": self.artifact_name,
            "artifact_root_cid": self.artifact_root_cid,
            "artifact_sha256": self.artifact_sha256,
            "artifact_sha256_provenance": self.artifact_sha256_provenance,
            "bundle_sha256": self.bundle_sha256,
            "extractor": self.extractor.to_payload(),
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class BoundaryWalk:
    """What walking a bundle from an externally published root established.

    Every field here was read off the archive during the walk. Nothing in it is
    copied from the bundle's own claims, which is the point: a record that
    restated what it was told would be checking a file against itself.
    """

    root_cid: str
    epoch: int
    subset_first_slot: int
    subset_last_slot: int
    subset_block_count: int
    slot: int
    parent_slot: int
    entries: int
    blockhash: str
    sections_read: int

    def to_payload(self) -> dict[str, object]:
        return {
            "root_cid": self.root_cid,
            "epoch": self.epoch,
            "subset_first_slot": self.subset_first_slot,
            "subset_last_slot": self.subset_last_slot,
            "subset_block_count": self.subset_block_count,
            "slot": self.slot,
            "parent_slot": self.parent_slot,
            "entries": self.entries,
            "blockhash": self.blockhash,
            "sections_read": self.sections_read,
        }


def walk_boundary_bundle(
    car_path: str | Path,
    *,
    expected_root_cid: str = EPOCH_99_ROOT_CID,
    expected_slot: int = EPOCH_99_LAST_SLOT,
) -> BoundaryWalk:
    """Follow an externally published root to one block, and derive its hash.

    **Content addressing alone is not enough, and this is the distinction the
    whole branch turns on.** Checking that every node in a file hashes to its own
    CID proves the file is internally content-addressed. It is necessary and it
    is *not* sufficient: four genuine but unrelated nodes pass it. What makes a
    path a path is the link chain, and every step of it is asserted here.

    1. the file's declared CAR root equals the externally pinned root
    2. that root resolves to a node in the file which decodes as an ``Epoch``
    3. the subset present is one the ``Epoch`` node *names* -- membership in its
       link array, not mere presence in the file
    4. the block present is one that subset names -- the same test, against
       9,345 links
    5. the block's own ``slot`` field is the slot expected
    6. the entry taken is ``entries[-1]``, the last specifically
    7. the blockhash is *derived* from that entry's 32 bytes rather than read
       from anywhere

    Step 3 is the one a cheap implementation skips. A bundle whose block node
    were swapped for a genuine block from another slot would pass every CID check
    and fail here, because the subset still names the CID of the block that was
    replaced.

    **The shape checks are for artifacts nobody here has held.** Walked from epoch
    99's root, the arity and kind assertions below cannot fire: every node reached
    is content-verified, so it is the published bytes this repository has already
    inspected. They are not defence against a break in content addressing. They
    matter when ``expected_root_cid`` names a *different* archive -- which is what
    a later epoch is -- because a pinned ``source_commit`` records the producer
    Old Faithful states rather than anything checked here, so "published bytes
    match the pinned schema" is an assumption about that producer. These are the
    only place at runtime where it is tested, and the difference they make is a
    refusal naming the malformed node instead of an ``IndexError`` out of a tuple
    unpack.
    """

    path = Path(car_path)
    if not path.is_file():
        raise GroundTruthError(f"boundary artifact {path.name} was not found")

    expected = Cid.decode(expected_root_cid)
    nodes: dict[Cid, list[Any]] = {}
    # **Every section, not every section this walker understands.** ``nodes``
    # holds only what decodes to a positional tuple, because that is all the link
    # chain can be followed through. Step 8's claim is the other one -- that the
    # artifact contains nothing the root does not reach -- and a set built from
    # the walker's own comprehension cannot make it: a DAG-CBOR map, an integer,
    # or a raw block is a node in the artifact and would never appear in
    # ``nodes``. Measured passing unnoticed before this set existed, which is the
    # same defect as step 8 once living inside the broken-path branch: a bundle
    # establishing a path *plus something else*, reported as a path.
    present: set[Cid] = set()
    sections = 0
    with path.open("rb") as stream:
        try:
            header = read_car_header(stream)
            for block in iter_car_blocks(stream, verify=True):
                sections += 1
                present.add(block.cid)
                if block.cid.codec != DAG_CBOR_CODEC:
                    continue
                node = block.decode()
                if isinstance(node, list):
                    nodes[block.cid] = node
        except CarError as exc:
            raise GroundTruthError(
                f"boundary artifact {path.name} is not a readable CAR: {exc}"
            ) from None

    # 1. The pin is external; the file's own declaration must match it.
    if len(header.roots) != 1 or header.roots[0] != expected:
        found = ", ".join(root.encode() for root in header.roots) or "none"
        raise GroundTruthError(
            f"boundary artifact declares root(s) [{found}], not the pinned "
            f"{expected_root_cid}"
        )

    # 2. The root must be present and be an epoch node.
    epoch_node = nodes.get(expected)
    if epoch_node is None:
        raise GroundTruthError(
            f"the pinned root {expected_root_cid} is declared but not present in "
            "the artifact, so nothing can be walked from it"
        )
    if _node_kind(epoch_node) != EPOCH_NODE_KIND or len(epoch_node) != EPOCH_NODE_FIELDS:
        raise GroundTruthError(
            f"the pinned root resolves to a node of kind {_node_kind(epoch_node)}, "
            f"not the epoch node it must be"
        )
    subsets = _links_of(
        CarBlock(cid=expected, data=b""), epoch_node, EPOCH_NODE_FIELDS, 2, "epoch"
    )

    # 3. Membership, not presence: the subset must be one this epoch names.
    present_subsets = [
        cid for cid in subsets if _node_kind(nodes.get(cid, [])) == SUBSET_NODE_KIND
    ]
    if len(present_subsets) != 1:
        raise GroundTruthError(
            f"the epoch node names {len(subsets)} subsets and the artifact "
            f"contains {len(present_subsets)} of them; a boundary path needs "
            "exactly the one covering its slot"
        )
    subset_cid = present_subsets[0]
    subset = nodes[subset_cid]
    if len(subset) != SUBSET_NODE_FIELDS:
        raise GroundTruthError(
            f"subset node {subset_cid.encode()} has {len(subset)} elements, not "
            f"the {SUBSET_NODE_FIELDS} of the pinned schema"
        )
    block_links = _links_of(
        CarBlock(cid=subset_cid, data=b""), subset, SUBSET_NODE_FIELDS, 3, "subset"
    )

    # 4. Same test one level down.
    present_blocks = [
        cid for cid in block_links if _node_kind(nodes.get(cid, [])) == BLOCK_NODE_KIND
    ]
    if len(present_blocks) != 1:
        raise GroundTruthError(
            f"the subset names {len(block_links)} blocks and the artifact "
            f"contains {len(present_blocks)} of them; a boundary path needs "
            "exactly the one covering its slot"
        )
    block_cid = present_blocks[0]
    block = nodes[block_cid]
    if len(block) != BLOCK_NODE_FIELDS:
        raise GroundTruthError(
            f"block node {block_cid.encode()} has {len(block)} elements, not the "
            f"{BLOCK_NODE_FIELDS} of the pinned schema"
        )

    # 5. The block must be the slot this walk was asked for.
    slot = _as_slot(block[1], f"block node {block_cid.encode()} slot")
    if slot != expected_slot:
        raise GroundTruthError(
            f"the block the pinned root reaches is slot {slot}, not the "
            f"{expected_slot} this walk was asked for"
        )
    meta = block[4]
    if not isinstance(meta, list) or len(meta) != SLOT_META_FIELDS:
        raise GroundTruthError(f"block node at slot {slot} has a malformed meta tuple")

    entries = block[3]
    if not isinstance(entries, list) or not entries:
        raise GroundTruthError(f"block node at slot {slot} lists no entries")
    if not all(isinstance(entry, Cid) for entry in entries):
        raise GroundTruthError(f"block node at slot {slot} has a non-CID entry link")

    # 6. The LAST entry, specifically. A block's hash is its final PoH hash, so
    #    taking any other entry derives a real hash of the wrong thing.
    last = entries[-1]
    entry_node = nodes.get(last)
    if entry_node is None:
        raise GroundTruthError(
            f"the block's last entry {last.encode()} is not present in the "
            "artifact, so its hash cannot be derived from these bytes"
        )
    if _node_kind(entry_node) != ENTRY_NODE_KIND:
        raise GroundTruthError(
            f"entries[-1] of slot {slot} resolves to kind "
            f"{_node_kind(entry_node)}, not an entry node"
        )

    # 8. Nothing in the file that the root does not reach -- a TOTAL claim over
    #    every section, which is the one `_reachability_failure` deliberately does
    #    not make about the 62.9 GB archive. There it is scoped to blocks, because
    #    a section that produces no header cannot corrupt the anchor and the census
    #    counts it anyway. Here the file is four nodes and the question is whether
    #    it establishes a path *plus something else*, so the claim is total and the
    #    set it rests on must be too.
    #
    # **This is the step the path itself cannot supply.** Every check above
    # follows a link and succeeds or fails on that link; none of them looks at
    # what else is in the file. A genuine block node from another archive, added
    # alongside the real one, passes all seven: every CID verifies, the subset
    # still names the right block, the walk still derives the right hash. It was
    # measured doing exactly that before this step existed. What such a bundle
    # would establish is one path plus an unaccounted node, and a reader has no
    # way to tell which of the two the boundary hash came from.
    #
    # An earlier version of this check lived inside the broken-path branch above,
    # so it reported strays only when the walk had already failed -- which is the
    # one case where it adds nothing.
    reachable: set[Cid] = {expected, subset_cid, block_cid, last}
    reachable.update(subsets)
    reachable.update(block_links)
    reachable.update(entries)
    unreachable = sorted(cid.encode() for cid in present - reachable)
    if unreachable:
        raise GroundTruthError(
            f"the artifact contains {len(unreachable)} node(s) the pinned root "
            f"reaches nothing of: {', '.join(unreachable[:3])}. Every node must be "
            "on the path, or the bundle establishes a path plus something else"
        )

    # 7. Derived, never read from a field. The archive does not store it.
    digest = _entry_hash(CarBlock(cid=last, data=b""), entry_node)
    return BoundaryWalk(
        root_cid=expected_root_cid,
        epoch=int(epoch_node[1]),
        subset_first_slot=_as_slot(subset[1], "subset first slot"),
        subset_last_slot=_as_slot(subset[2], "subset last slot"),
        subset_block_count=len(block_links),
        slot=slot,
        parent_slot=_as_slot(meta[0], f"block node at slot {slot} parent_slot"),
        entries=len(entries),
        blockhash=base58_encode(digest),
        sections_read=sections,
    )


#: The configuration value meaning "the bundle this package ships". A sentinel
#: rather than a path, because a path in a config file is the operator's to get
#: wrong and this one is not: it names a resource inside the installed package.
PACKAGED_BOUNDARY_BUNDLE = "packaged"


def boundary_from_walk(
    car_path: str | Path,
    *,
    extractor: ExtractorIdentity,
    expected_root_cid: str = EPOCH_99_ROOT_CID,
    expected_slot: int = EPOCH_99_LAST_SLOT,
    artifact_name: str | None = None,
) -> BoundaryEvidence:
    """Build boundary evidence by walking an artifact, not by reading a claim.

    Every field is derived or externally pinned; none is taken from the file's own
    say-so. The blockhash comes out of the walk, the root CID is the constant its
    publisher published -- held here rather than in the bundle, so the bundle is
    not checked against itself -- and the file's own digest is computed from the
    bytes on disk. That is what `L13` asked for: not a recorded root, a walked one.
    """

    path = Path(car_path)
    walk = walk_boundary_bundle(
        path, expected_root_cid=expected_root_cid, expected_slot=expected_slot
    )
    return BoundaryEvidence(
        slot=walk.slot,
        blockhash=walk.blockhash,
        origin=BOUNDARY_ORIGIN_SEALED_BUNDLE,
        artifact_name=artifact_name or path.name,
        artifact_root_cid=walk.root_cid,
        extractor=extractor,
        # Absent, and honestly so: no epoch has a published archive digest.
        artifact_sha256=None,
        artifact_sha256_provenance=DIGEST_ABSENT,
        # The carved file's own digest, a different thing and the one this
        # repository can compute: content addressing protects each node inside
        # the file, not the set of nodes it contains.
        bundle_sha256=sha256_file(path),
        note=(
            f"walked from the published root {walk.root_cid} through epoch "
            f"{walk.epoch} and subset "
            f"[{walk.subset_first_slot}..{walk.subset_last_slot}] to slot "
            f"{walk.slot}; blockhash derived from entries[-1] of {walk.entries}"
        ),
    )


def load_boundary_evidence(path: str | Path) -> BoundaryEvidence:
    """Read a sealed boundary bundle, refusing anything it cannot check.

    The bundle is a small JSON document rather than an archive because the hash
    it carries is one value; what makes it usable is not its size but that it
    states which artifact the value was read from, that artifact's digest, and
    the pinned extractor that read it. A bundle missing any of those is refused
    here rather than downgraded to a warning.
    """

    import json

    bundle_path = Path(path)
    if not bundle_path.is_file():
        raise GroundTruthError(f"boundary bundle {bundle_path} was not found")
    try:
        payload = json.loads(bundle_path.read_text("utf-8"))
    except (OSError, ValueError) as exc:
        raise GroundTruthError(
            f"boundary bundle {bundle_path.name} is not readable JSON: {exc}"
        ) from None
    if not isinstance(payload, dict):
        raise GroundTruthError(f"boundary bundle {bundle_path.name} is not a JSON object")
    if payload.get("schema") != BOUNDARY_BUNDLE_SCHEMA:
        raise GroundTruthError(
            f"boundary bundle {bundle_path.name} declares schema "
            f"{payload.get('schema')!r}, not {BOUNDARY_BUNDLE_SCHEMA!r}"
        )
    missing = [
        key
        for key in (
            "slot",
            "blockhash",
            "origin",
            "artifact_name",
            "artifact_root_cid",
            "extractor",
        )
        if key not in payload
    ]
    if missing:
        raise GroundTruthError(
            f"boundary bundle {bundle_path.name} is missing {', '.join(missing)}"
        )
    extractor = payload["extractor"]
    if not isinstance(extractor, dict):
        raise GroundTruthError(f"boundary bundle {bundle_path.name} has a malformed extractor")
    slot = payload["slot"]
    if isinstance(slot, bool) or not isinstance(slot, int):
        raise GroundTruthError(f"boundary bundle {bundle_path.name} has a non-integer slot")
    return BoundaryEvidence(
        slot=slot,
        blockhash=str(payload["blockhash"]),
        origin=str(payload["origin"]),
        artifact_name=str(payload["artifact_name"]),
        artifact_root_cid=str(payload["artifact_root_cid"]),
        artifact_sha256=(
            None
            if payload.get("artifact_sha256") is None
            else str(payload["artifact_sha256"])
        ),
        artifact_sha256_provenance=str(
            payload.get("artifact_sha256_provenance", DIGEST_ABSENT)
        ),
        bundle_sha256=(
            None
            if payload.get("bundle_sha256") is None
            else str(payload["bundle_sha256"])
        ),
        extractor=ExtractorIdentity(
            name=str(extractor.get("name", "")),
            version=str(extractor.get("version", "")),
            source_commit=str(extractor.get("source_commit", "")),
            command=str(extractor.get("command", "")),
            node_schema=str(extractor.get("node_schema", "")),
            binary_sha256=extractor.get("binary_sha256"),
            validated_against_published_car=bool(
                extractor.get("validated_against_published_car", False)
            ),
            derived_fields=tuple(extractor.get("derived_fields", ()) or ()),
        ),
        note=str(payload.get("note", "")),
    )


class GroundTruthExtractor(Protocol):
    """Turns verified CAR blocks into block-header records, and says what it saw.

    ``census`` is part of the contract rather than an implementation detail of
    one extractor. An extractor walks a hundred and seventy-nine million nodes and returns some
    headers, so by construction it passed over almost everything it read; an
    extractor that cannot say what it ignored cannot be told apart from one that
    failed to recognise anything, which is exactly the silence `U14` produced.
    """

    @property
    def identity(self) -> ExtractorIdentity: ...

    @property
    def census(self) -> ExtractionCensus: ...

    @property
    def structure(self) -> CarStructure: ...

    def extract(self, blocks: Iterable[CarBlock]) -> Iterator[GroundTruthHeader]: ...


def _node_kind(node: object) -> int | None:
    """The kind of a tuple-represented node, or ``None`` if it is not one.

    Every Old Faithful node is an array whose first element is a small integer
    kind -- the upstream decoder reads exactly that position. ``bool`` is excluded
    explicitly because it is an ``int`` in Python, and a ``True`` sitting there
    would otherwise be read as an ``Entry``.
    """

    if not isinstance(node, list) or not node:
        return None
    kind = node[0]
    if isinstance(kind, bool) or not isinstance(kind, int):
        return None
    return kind


def _as_slot(value: object, what: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise GroundTruthError(f"{what} is not an integer")
    if value < 0:
        raise GroundTruthError(f"{what} is negative")
    return value


def _links_of(
    block: CarBlock, node: list[Any], arity: int, position: int, what: str
) -> tuple[Cid, ...]:
    """The CID links a structural node carries, refusing anything else.

    A node that says it is a ``Subset`` and is not shaped like one means the
    pinned schema no longer describes the archive. Guessing which element held
    the links would be the `U14` mistake told from the other end, so this raises
    instead -- and it raises rather than returning an empty tuple, because an
    empty tuple here would silently make every block under that node
    unreachable and fail the run for the wrong reason.
    """

    where = block.cid.encode()
    if len(node) != arity:
        raise GroundTruthError(
            f"{what} node {where} has {len(node)} elements, not the {arity} of "
            "the pinned schema"
        )
    links = node[position]
    if not isinstance(links, list):
        raise GroundTruthError(f"{what} node {where} does not carry a list of links")
    if not all(isinstance(link, Cid) for link in links):
        raise GroundTruthError(f"{what} node {where} has a non-CID link")
    return tuple(links)


def _entry_hash(block: CarBlock, node: list[Any]) -> bytes:
    """The 32-byte PoH hash an ``Entry`` node carries.

    A node that says it is an ``Entry`` and is not shaped like one means the
    pinned schema no longer describes the archive, which is a reason to stop
    rather than to guess at which element the hash might be in.
    """

    where = block.cid.encode()
    if len(node) != ENTRY_NODE_FIELDS:
        raise GroundTruthError(
            f"entry node {where} has {len(node)} elements, not the "
            f"{ENTRY_NODE_FIELDS} of the pinned schema"
        )
    digest = node[2]
    if not isinstance(digest, (bytes, bytearray)) or len(digest) != 32:
        raise GroundTruthError(f"entry node {where} does not carry a 32-byte hash")
    return bytes(digest)


@dataclass(slots=True)
class CarStructure:
    """How the archive *addresses* the nodes an extractor read.

    Separate from :class:`ExtractionCensus`, which counts what was read. This
    records the edges: which subsets an epoch node names, which blocks a subset
    names, and which block nodes actually produced a header. Reachability is
    then a set comparison rather than a traversal, which is what keeps it to one
    forward pass.

    **Order-independent by construction.** An epoch node is written last in the
    archives measured so far, so a reader that checked reachability as it went
    would have to find that node first and therefore read the file twice --
    roughly 1.7 hours again on a 62.9 GB archive. Accumulating the edges and
    comparing at the end costs one pass and does not depend on where the epoch
    node sits: last is an observation about two files, not a guarantee.

    **What it costs.** For a real epoch this holds every block CID twice over --
    once as derived, once as named by a subset -- which is roughly 30 MB against
    the archive's 62.9 GB. That is far more than the one-slot entry buffer the
    derivation is otherwise bounded by, and it is a deliberate trade against
    reading the archive a second time.
    """

    #: Every ``Epoch`` node seen, by its own CID, mapped to the subsets it names.
    epoch_subsets: dict[Cid, tuple[Cid, ...]] = field(default_factory=dict)
    #: Every ``Subset`` node seen, by its own CID, mapped to the blocks it names.
    subset_blocks: dict[Cid, tuple[Cid, ...]] = field(default_factory=dict)
    #: Every ``Block`` node that produced a header, by its own CID, to its slot.
    block_slots: dict[Cid, int] = field(default_factory=dict)


@dataclass(slots=True)
class ExtractionCensus:
    """What one extraction pass saw, so that nothing it ignored is invisible.

    An extractor that walks a hundred and seventy-nine million nodes and returns
    some headers
    has, by construction, passed over almost everything it read. The difference
    between *ignoring a transaction* and *failing to recognise a block* is the
    whole difference between a working instrument and one that reports every
    produced block as a protocol skip, and it cannot be told apart from the
    outside without these counts.
    """

    nodes: int = 0
    non_dag_cbor: int = 0
    by_kind: dict[int, int] = field(default_factory=dict)
    unkinded: int = 0
    entries_buffered_peak: int = 0

    def saw(self, kind: int) -> None:
        self.by_kind[kind] = self.by_kind.get(kind, 0) + 1

    def to_payload(self) -> dict[str, object]:
        return {
            "nodes": self.nodes,
            "non_dag_cbor": self.non_dag_cbor,
            "by_kind": {str(kind): count for kind, count in sorted(self.by_kind.items())},
            "unkinded": self.unkinded,
            "entries_buffered_peak": self.entries_buffered_peak,
        }


class CarBlockHeaderExtractor:
    """Read block headers from the tuple-shaped nodes Old Faithful writes.

    **The shape is measured, not declared.** Every type in the upstream schema
    (``ledger.ipldsch`` in rpcpool/yellowstone-faithful) ends ``representation
    tuple``, so a node is a positional array whose first element is its kind::

        Block = [2, slot, shredding, entries[Link], meta, rewards]
        Entry = [1, numHashes, hash, transactions[Link]]
        meta  = [parent_slot, blocktime, block_height]

    **The header is not in the block.** ``Block`` carries no ``blockhash`` and no
    ``previousBlockhash``. A Solana block's hash is the PoH hash of its last
    entry, so this reader follows ``entries[-1]`` to that ``Entry`` and base58s
    its 32-byte ``hash``; ``previousBlockhash`` is the preceding block's own
    derived value. That is what the upstream server does to answer ``getBlock``,
    and on 2026-08-24 it reproduced three archival-RPC-confirmed blockhashes from
    the published epoch-100 archive exactly.

    **One forward pass, bounded memory.** A block's ``Entry`` nodes precede it and
    follow the block before it, so entry hashes are buffered until the block that
    needs them arrives and dropped immediately after: the peak is one slot's
    entries, a few hundred, not an index over the whole archive. If that ordering
    ever fails to hold, the last entry is simply absent from the buffer and this
    reader says so rather than guessing -- see :meth:`_blockhash_of`.

    **Nothing is skipped quietly.** Transactions, rewards and data frames are
    passed over because they are not headers, but every node is counted by kind in
    :attr:`census`, and any node that claims to be a block and then cannot produce
    a complete header raises. A silently dropped block would present as a protocol
    skip, which is the exact false finding this instrument exists to prevent.
    """

    def __init__(self, *, source_commit: str, version: str = "oldfaithful-tuple/1") -> None:
        if not source_commit:
            raise GroundTruthError("extractor source_commit must be pinned")
        self._identity = ExtractorIdentity(
            name="slot-audit.CarBlockHeaderExtractor",
            version=version,
            source_commit=source_commit,
            command="slot_audit.groundtruth.CarBlockHeaderExtractor.extract(car)",
            node_schema=BLOCK_NODE_SCHEMA,
            binary_sha256=None,
            validated_against_published_car=False,
            # blockhash is read (an Entry's stored 32 bytes); previousBlockhash is
            # computed from the preceding block's blockhash, because the archive
            # does not store it. Any check that compares the two therefore cannot
            # fail, and must not be counted as evidence.
            derived_fields=("previousBlockhash",),
        )
        self._census = ExtractionCensus()
        self._structure = CarStructure()

    @property
    def identity(self) -> ExtractorIdentity:
        return self._identity

    @property
    def census(self) -> ExtractionCensus:
        """What the last pass saw. Empty until :meth:`extract` has run."""

        return self._census

    @property
    def structure(self) -> CarStructure:
        """How the last pass's archive addressed what it read."""

        return self._structure

    def extract(self, blocks: Iterable[CarBlock]) -> Iterator[GroundTruthHeader]:
        census = self._census = ExtractionCensus()
        structure = self._structure = CarStructure()
        entry_hashes: dict[Cid, bytes] = {}
        previous: GroundTruthHeader | None = None

        for block in blocks:
            census.nodes += 1
            if block.cid.codec != DAG_CBOR_CODEC:
                census.non_dag_cbor += 1
                continue
            try:
                node = block.decode()
            except CarError as exc:
                raise GroundTruthError(
                    f"CAR block {block.cid.encode()} is not decodable DAG-CBOR: {exc}"
                ) from None

            kind = _node_kind(node)
            if kind is None:
                census.unkinded += 1
                continue
            census.saw(kind)

            if kind == ENTRY_NODE_KIND:
                entry_hashes[block.cid] = _entry_hash(block, node)
                census.entries_buffered_peak = max(
                    census.entries_buffered_peak, len(entry_hashes)
                )
            elif kind == BLOCK_NODE_KIND:
                header = self._header_of(block, node, entry_hashes, previous)
                # The entries this block needed are the only ones any later block
                # can need, so the buffer goes back to empty here. This is what
                # keeps a 62.9 GB archive readable in a few hundred kilobytes.
                #
                # **That is a `MEASURED_ARTIFACT_FACT`, and it was written as
                # though it were a rule of the format.** Block-local physical
                # ordering -- every entry a block references appearing before it,
                # and no later block reaching back -- was observed on TWO files
                # from ONE generator. No schema requires it and no publisher
                # states it. If it is false anywhere in the 62.9 GB, this buffer
                # discards entries a later block needs and the derivation reports
                # a missing entry rather than a wrong hash, so the failure is loud
                # -- but it is a failure, and the assumption is what stands
                # between the single pass and reading the archive twice.
                #
                # Upgradeable only by a full pass. `L12` records that no such
                # pass has been made.
                entry_hashes.clear()
                previous = header
                structure.block_slots[block.cid] = header.slot
                yield header
            elif kind == SUBSET_NODE_KIND:
                structure.subset_blocks[block.cid] = _links_of(
                    block, node, SUBSET_NODE_FIELDS, 3, "subset"
                )
            elif kind == EPOCH_NODE_KIND:
                structure.epoch_subsets[block.cid] = _links_of(
                    block, node, EPOCH_NODE_FIELDS, 2, "epoch"
                )

    # -- one block ---------------------------------------------------------

    def _header_of(
        self,
        block: CarBlock,
        node: list[Any],
        entry_hashes: Mapping[Cid, bytes],
        previous: GroundTruthHeader | None,
    ) -> GroundTruthHeader:
        where = block.cid.encode()
        if len(node) != BLOCK_NODE_FIELDS:
            raise GroundTruthError(
                f"block node {where} has {len(node)} elements, not the "
                f"{BLOCK_NODE_FIELDS} of the pinned schema"
            )
        slot = _as_slot(node[1], f"block node {where} slot")
        entries = node[3]
        if not isinstance(entries, list) or not entries:
            raise GroundTruthError(f"block node {where} at slot {slot} lists no entries")
        if not all(isinstance(entry, Cid) for entry in entries):
            raise GroundTruthError(f"block node {where} at slot {slot} has a non-CID entry link")

        meta = node[4]
        if not isinstance(meta, list) or len(meta) != SLOT_META_FIELDS:
            raise GroundTruthError(
                f"block node {where} at slot {slot} has a malformed meta tuple"
            )
        parent_slot = _as_slot(meta[0], f"block node {where} parent_slot")

        # The archive stores parent_slot, and it stores the blocks in order. Those
        # are two independent facts, so requiring them to agree is a real check --
        # unlike the previousBlockhash chain, which this reader computes and could
        # not contradict. Skipped slots do not disturb it: parent_slot names the
        # last *produced* block, which is the previous block node.
        if previous is not None and parent_slot != previous.slot:
            raise GroundTruthError(
                f"block at slot {slot} declares parent_slot {parent_slot}, but the "
                f"preceding block in the archive is slot {previous.slot}"
            )

        return GroundTruthHeader(
            slot=slot,
            blockhash=self._blockhash_of(entries[-1], slot, where, entry_hashes),
            previous_blockhash=None if previous is None else previous.blockhash,
            parent_slot=parent_slot,
        )

    @staticmethod
    def _blockhash_of(
        last_entry: Cid, slot: int, where: str, entry_hashes: Mapping[Cid, bytes]
    ) -> str:
        digest = entry_hashes.get(last_entry)
        if digest is None:
            raise GroundTruthError(
                f"block node {where} at slot {slot} refers to a last entry "
                f"{last_entry.encode()} that did not appear before it in the archive; "
                "this reader buffers one block's entries at a time and cannot resolve "
                "a link that arrives out of order"
            )
        return base58_encode(digest)


@dataclass(slots=True)
class _StreamCensus:
    """What a single streaming pass observed, without retaining the blocks."""

    blocks: int = 0
    root_seen: bool = False


def _digest_heartbeat(
    observer: DerivationObserver | None, total: int, interval: int
) -> Callable[[int], None] | None:
    """Report the digest's position once per interval, or not at all.

    The interval is not re-checked here. It was, and the duplicate made the
    entry-point guard untestable: removing the check in `derive_ground_truth`
    changed nothing, because this one still fired with the same message. Two
    guards for one condition are one guard and one thing that cannot be shown to
    matter -- and the asymmetry between the two intervals is what produced the
    original defect, so both are now validated in exactly one place, together.
    """

    if observer is None:
        return None
    state = {"next": interval}

    def report(read: int) -> None:
        if read >= state["next"]:
            state["next"] = read + interval
            observer.digesting(read, total)

    return report


def _census_blocks(
    blocks: Iterable[CarBlock],
    expected_root: Cid,
    census: _StreamCensus,
    *,
    observer: DerivationObserver | None = None,
    headers: Mapping[int, GroundTruthHeader] | None = None,
    heartbeat_sections: int = PARSE_HEARTBEAT_SECTIONS,
) -> Iterator[CarBlock]:
    """Count blocks and spot the root while they flow past to the extractor.

    Also where the parse reports its position, because it is the one place that
    sees every section exactly once and is already counting them.

    The interval is validated by the caller before the archive is opened, not
    here: this is a generator, so a check in its body would not run until the
    first section is pulled, and `derive_ground_truth` turns a `GroundTruthError`
    raised during extraction into a failed trust step. A bad interval would
    therefore be reported as an unverifiable archive, which is a true-sounding
    statement about entirely the wrong thing.
    """

    for block in blocks:
        census.blocks += 1
        if block.cid == expected_root:
            census.root_seen = True
        if observer is not None and census.blocks % heartbeat_sections == 0:
            observer.parsing(census.blocks, 0 if headers is None else len(headers))
        yield block


@dataclass(frozen=True, slots=True)
class TrustStep:
    """One named, individually reportable link of the ground-truth chain."""

    step: str
    passed: bool
    detail: str

    def to_payload(self) -> dict[str, object]:
        return {"step": self.step, "passed": self.passed, "detail": self.detail}


@dataclass(frozen=True, slots=True)
class GroundTruth:
    """A derived, coverage-checked epoch ground truth (verified or not)."""

    spec: EpochGroundTruthSpec
    extractor: ExtractorIdentity
    headers: Mapping[int, GroundTruthHeader]
    predecessor_header: GroundTruthHeader | None
    filtered_predecessor_rows: int
    trust_chain: tuple[TrustStep, ...]
    evidence_refs: tuple[EvidenceRef, ...] = ()
    car_sha256: str | None = None
    #: The hash of the block before this epoch, with its provenance, or None when
    #: no evidence for it was supplied. Deliberately NOT part of the trust chain:
    #: an epoch's own completeness does not depend on what came before it, and
    #: conflating the two made an archive that cannot contain the boundary row
    #: unable to establish anything about its own epoch.
    boundary: BoundaryEvidence | None = None

    @property
    def verified(self) -> bool:
        return all(step.passed for step in self.trust_chain) and bool(self.trust_chain)

    @property
    def failures(self) -> tuple[TrustStep, ...]:
        return tuple(step for step in self.trust_chain if not step.passed)

    @property
    def produced_count(self) -> int:
        return len(self.headers)

    @property
    def skipped_count(self) -> int:
        return self.spec.scheduled_slot_positions - self.produced_count

    def is_produced(self, slot: int) -> bool:
        return slot in self.headers

    def header_for(self, slot: int) -> GroundTruthHeader | None:
        if slot == self.spec.predecessor_boundary_slot:
            return self.predecessor_header
        return self.headers.get(slot)

    def to_payload(self) -> dict[str, object]:
        return {
            "spec": self.spec.to_payload(),
            "extractor": self.extractor.to_payload(),
            "car_sha256": self.car_sha256,
            "verified": self.verified,
            "produced_blocks_derived": self.produced_count,
            "skipped_slots_derived": self.skipped_count,
            "filtered_predecessor_rows": self.filtered_predecessor_rows,
            "boundary": None if self.boundary is None else self.boundary.to_payload(),
            "boundary_available": self.boundary is not None,
            "predecessor_header": (
                None if self.predecessor_header is None else self.predecessor_header.to_payload()
            ),
            "trust_chain": [step.to_payload() for step in self.trust_chain],
            "evidence": [ref.to_payload() for ref in self.evidence_refs],
        }


def _reachability_failure(
    structure: CarStructure, expected_root: Cid
) -> TrustStep | None:
    """Hold the derived blocks against the ones the pinned root actually names.

    Content addressing proves each section is the bytes its CID claims. It says
    nothing about whether the archive's own root *reaches* that section. A CAR is
    a bag of blocks with a declared root, so a block can sit in the file, hash
    correctly, decode as a `Block`, and be named by nothing -- and a reader that
    dispatches on node kind will extract it as ground truth. "In the file" and
    "in the DAG" are different claims, and only the second is what the pinned
    root vouches for.

    Both directions are failures. A derived block no subset names is a block the
    archive contains but does not claim; a named block the derivation never read
    is a hole in the pass. Reporting either as a pass would mean the anchor is
    whatever bytes happened to be in the file.

    **This check is scoped to BLOCKS, and deliberately so.** It is not the total
    claim `walk_boundary_bundle`'s step 8 makes -- "no section of this artifact is
    unreached" -- and the two must not be read as the same guarantee under the
    same word. A section that does not decode, or decodes to something unkinded,
    never produces a header, so it cannot reach the anchor and nothing is lost by
    its absence from this comparison. Nor is it invisible: `census.non_dag_cbor`
    and `census.unkinded` count it, and the census is held against the file.

    The scopes differ because the artifacts do. A total claim over roughly
    196,980,689 sections would need the reachability set `CarStructure` explicitly
    trades away -- about 30 MB held for one pass rather than reading 62.9 GB
    twice. A bundle is four nodes, where the total claim is free and is the whole
    point, because there the question is whether the file establishes a path
    *plus something else*.
    """

    subsets = structure.epoch_subsets.get(expected_root)
    if subsets is None:
        return TrustStep(
            "car_root_reachability",
            False,
            "the pinned root is not an epoch node, so nothing in this archive is "
            "reachable from it",
        )

    reachable: set[Cid] = set()
    missing_subsets: list[str] = []
    for subset in subsets:
        blocks = structure.subset_blocks.get(subset)
        if blocks is None:
            missing_subsets.append(subset.encode())
            continue
        reachable.update(blocks)
    if missing_subsets:
        return TrustStep(
            "car_root_reachability",
            False,
            f"the epoch node names {len(missing_subsets)} subset(s) this archive "
            f"does not contain: {', '.join(sorted(missing_subsets)[:4])}",
        )

    derived = set(structure.block_slots)
    orphans = sorted(cid.encode() for cid in derived - reachable)
    unread = sorted(cid.encode() for cid in reachable - derived)
    if orphans:
        return TrustStep(
            "car_root_reachability",
            False,
            f"{len(orphans)} block node(s) produced a header but no subset the "
            f"pinned root reaches names them, so the archive contains blocks it "
            f"does not claim: {', '.join(orphans[:4])}",
        )
    if unread:
        return TrustStep(
            "car_root_reachability",
            False,
            f"the pinned root reaches {len(unread)} block(s) the derivation never "
            f"read: {', '.join(unread[:4])}",
        )
    return None


def _unverified(
    spec: EpochGroundTruthSpec,
    extractor: ExtractorIdentity,
    steps: Sequence[TrustStep],
    *,
    refs: Sequence[EvidenceRef] = (),
    car_sha256: str | None = None,
) -> GroundTruth:
    return GroundTruth(
        spec=spec,
        extractor=extractor,
        headers={},
        predecessor_header=None,
        filtered_predecessor_rows=0,
        trust_chain=tuple(steps),
        evidence_refs=tuple(refs),
        car_sha256=car_sha256,
    )


def _resolve_boundary(
    spec: EpochGroundTruthSpec,
    identity: ExtractorIdentity,
    in_archive: GroundTruthHeader | None,
    supplied: BoundaryEvidence | None,
) -> BoundaryEvidence | None | TrustStep:
    """Reconcile a boundary row the archive happened to carry with evidence given.

    Returns the evidence to use, ``None`` when there is none, or a failed
    :class:`TrustStep` when two sources disagree. Only disagreement is a failure:
    an archive of one epoch is not defective for containing only that epoch, and
    treating its silence as a defect is what stopped a correct archive from
    establishing anything about its own slots.
    """

    from_archive: BoundaryEvidence | None = None
    if in_archive is not None:
        from_archive = BoundaryEvidence(
            slot=in_archive.slot,
            blockhash=in_archive.blockhash,
            origin=BOUNDARY_ORIGIN_IN_ARCHIVE,
            artifact_name=f"epoch-{spec.epoch}.car",
            artifact_root_cid=spec.car_root_cid,
            artifact_sha256=spec.car_sha256,
            # The pinned digest of epoch 100 is a locally measured value with no
            # published counterpart -- exactly what `L2` records. Saying so here
            # keeps the marker honest for the one origin that can state a digest
            # at all.
            artifact_sha256_provenance=DIGEST_LOCALLY_MEASURED,
            extractor=identity,
            note=(
                "the archive carried a block at the boundary slot; true of a fixture "
                "built to contain one, not of a published single-epoch archive"
            ),
        )

    if supplied is not None and supplied.slot != spec.predecessor_boundary_slot:
        return TrustStep(
            "boundary_evidence_consistent",
            False,
            f"boundary evidence is for slot {supplied.slot}, but this epoch's boundary "
            f"is slot {spec.predecessor_boundary_slot}",
        )
    if from_archive is not None and supplied is not None:
        if from_archive.blockhash != supplied.blockhash:
            return TrustStep(
                "boundary_evidence_consistent",
                False,
                f"the archive's own boundary row gives {from_archive.blockhash} for slot "
                f"{from_archive.slot}, but the supplied evidence gives "
                f"{supplied.blockhash}",
            )
        # They agree, so the one that names an artifact outside this archive is
        # kept: same value, stronger provenance.
        return supplied
    return supplied if supplied is not None else from_archive


@dataclass(slots=True)
class _DerivationFacts:
    """What a pass measured about the file, whatever verdict it reached.

    Accumulated as the pass proceeds and read once at the end, so a derivation
    that stopped at the second step still retains the one measurement it made.
    Every field is nullable because the earliest failures happen before there is
    a file to measure.
    """

    artifact_name: str
    car_byte_length: int | None = None
    car_block_count: int | None = None
    census: ExtractionCensus | None = None


def derive_ground_truth(
    car_path: str | Path,
    *,
    spec: EpochGroundTruthSpec,
    extractor: GroundTruthExtractor,
    boundary: BoundaryEvidence | None = None,
    evidence: EvidenceStore | None = None,
    artifact_name: str | None = None,
    observer: DerivationObserver | None = None,
    heartbeat_bytes: int = DIGEST_HEARTBEAT_BYTES,
    heartbeat_sections: int = PARSE_HEARTBEAT_SECTIONS,
) -> GroundTruth:
    """Verify the archive, then derive and coverage-check epoch ground truth.

    The function never raises for an unverifiable archive: an unverified
    :class:`GroundTruth` carrying the failed step is the audit-relevant answer,
    and callers must refuse to draw conclusions from it.

    **Retention happens here, once, whatever :func:`_derive` returned.** The
    derivation has fourteen ways to stop early, and it used to retain nothing on
    any of them: the record was written after the last check had already passed,
    and `_unverified` was not even given the evidence store, so a failed
    derivation could not have retained anything if it had wanted to. Fourteen
    scattered retention calls would be the same defect waiting to happen -- one
    forgotten is a silent hole, and a fifteenth early return would inherit
    nothing. One funnel means a fifteenth inherits retention automatically, and
    that deleting the retention is a single mutation every failure-path test
    sees at once.
    """

    # Refused before anything is opened. Two intervals were introduced together
    # and only the digest one was guarded: `census.blocks % 0` is a
    # ZeroDivisionError raised in the middle of a derivation -- a crash rather
    # than a refusal, potentially an hour into a pass that cannot be resumed --
    # and a negative value reports on a schedule nobody asked for.
    #
    # Scoped to a run that reports -- but that scoping is exact only for
    # `heartbeat_sections`, which is short-circuited on the observer at its one
    # use. `heartbeat_bytes` also reaches the digest's chunk size, observer or
    # not, so with no observer it is unvalidated and still consequential: zero
    # would make `stream.read(0)` return empty at once and the archive would be
    # reported as failing `car_sha256` having never been read. The `max(1, ...)`
    # at that call site is what stands in front of that, and it is load-bearing
    # rather than defensive.
    if observer is not None:
        if heartbeat_sections < 1:
            raise GroundTruthError(
                "the parse heartbeat interval must be at least one section"
            )
        if heartbeat_bytes < 1:
            raise GroundTruthError(
                "the digest heartbeat interval must be at least one byte"
            )

    name = artifact_name or f"ground-truth-epoch-{spec.epoch}.jsonl"
    facts = _DerivationFacts(artifact_name=name)
    truth = _derive(
        car_path,
        spec=spec,
        extractor=extractor,
        boundary=boundary,
        facts=facts,
        observer=observer,
        heartbeat_bytes=heartbeat_bytes,
        heartbeat_sections=heartbeat_sections,
    )
    if evidence is None:
        return replace(
            truth,
            trust_chain=(
                *truth.trust_chain,
                TrustStep(
                    "derived_artifact_retained",
                    False,
                    "no evidence store was supplied, so the derivation was not retained",
                ),
            ),
        )
    return _retain(truth, facts=facts, evidence=evidence)


def _retain(
    truth: GroundTruth, *, facts: _DerivationFacts, evidence: EvidenceStore
) -> GroundTruth:
    """Write what the derivation did, whether or not it succeeded.

    **Two artifacts, and only one of them carries information about a failure.**
    Every failed derivation produces a byte-identical zero-row records file, so
    its digest is a constant and an integrity check against it proves nothing:
    a missing archive, a digest mismatch and an extraction error all hash the
    same. What tells them apart is the trust chain, which is why the chain is in
    the record rather than only in the report a human reads.

    The chain written here is the derivation's own, without the retention step
    appended below -- a record cannot honestly contain the outcome of writing
    itself.
    """

    def _rows() -> Iterator[bytes]:
        # The boundary row is written only when the archive carried one. It used
        # to be unconditional because an earlier gate made its absence
        # impossible; now that a single-epoch archive may legitimately lack it,
        # writing it unconditionally would raise on the real thing.
        if truth.predecessor_header is not None:
            yield _jsonl(truth.predecessor_header.to_payload())
        for slot in sorted(truth.headers):
            yield _jsonl(truth.headers[slot].to_payload())

    derived_ref = evidence.record_artifact_stream(facts.artifact_name, _rows())
    record_ref = evidence.record_json_artifact(
        f"ground-truth-epoch-{truth.spec.epoch}-derivation.json",
        {
            "spec": truth.spec.to_payload(),
            "extractor": truth.extractor.to_payload(),
            "verified": truth.verified,
            # The one field that distinguishes one failure from another.
            "trust_chain": [step.to_payload() for step in truth.trust_chain],
            "car_sha256": truth.car_sha256,
            "car_byte_length": facts.car_byte_length,
            "car_block_count": facts.car_block_count,
            # What the extractor passed over. An extractor that walked the whole
            # archive and recognised nothing looks exactly like one that was
            # never called, unless this is here.
            "extraction_census": (
                None if facts.census is None else facts.census.to_payload()
            ),
            "derived_file": facts.artifact_name,
            "derived_sha256": derived_ref.sha256,
            "derived_byte_length": derived_ref.byte_length,
            # Count what _rows() actually yielded. The predecessor row is
            # conditional, so adding one unconditionally over-counted by exactly
            # one for every archive that does not carry a boundary row -- which
            # is every published single-epoch archive.
            "derived_row_count": (
                len(truth.headers) + (1 if truth.predecessor_header is not None else 0)
            ),
            "filtered_predecessor_rows": truth.filtered_predecessor_rows,
            "boundary": (
                None if truth.boundary is None else truth.boundary.to_payload()
            ),
        },
    )
    return replace(
        truth,
        trust_chain=(
            *truth.trust_chain,
            TrustStep(
                "derived_artifact_retained",
                True,
                f"derived records retained as {facts.artifact_name} "
                f"(sha256={derived_ref.sha256}, {derived_ref.byte_length} bytes)",
            ),
        ),
        evidence_refs=(derived_ref, record_ref),
    )


def _derive(
    car_path: str | Path,
    *,
    spec: EpochGroundTruthSpec,
    extractor: GroundTruthExtractor,
    boundary: BoundaryEvidence | None,
    facts: _DerivationFacts,
    observer: DerivationObserver | None = None,
    heartbeat_bytes: int = DIGEST_HEARTBEAT_BYTES,
    heartbeat_sections: int = PARSE_HEARTBEAT_SECTIONS,
) -> GroundTruth:
    """Every early exit lives in here. Nothing in here retains anything."""

    identity = extractor.identity
    steps: list[TrustStep] = []
    path = Path(car_path)

    if identity.source_commit != spec.source_commit:
        steps.append(
            TrustStep(
                "extractor_pinned",
                False,
                f"extractor commit {identity.source_commit} != pinned {spec.source_commit}",
            )
        )
        return _unverified(spec, identity, steps)
    steps.append(
        TrustStep("extractor_pinned", True, f"extractor pinned at commit {spec.source_commit}")
    )

    if not path.is_file():
        steps.append(TrustStep("car_present", False, f"archive {path.name} was not found"))
        return _unverified(spec, identity, steps)
    steps.append(TrustStep("car_present", True, f"archive {path.name} is present"))

    # **Both passes read one open descriptor.** They used to open the path
    # twice: digest it, then open it again and parse it. Everything below the
    # digest rests on "this file is the pinned one", and two opens of a path are
    # not two reads of a file -- between them the name can be repointed, or the
    # bytes replaced, and the parse would then be reading something the digest
    # never saw while the trust chain said otherwise. One descriptor, rewound
    # between the passes, makes the two passes the same file by construction;
    # the identity is re-checked below and retained in the record.
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        facts.car_byte_length = before.st_size

        # Pass one: digest without loading. Nothing below is allowed to look at
        # the contents until the file has proved it is the pinned one.
        digest = sha256_stream(
            stream,
            # A report can only be made once per chunk read, so an interval
            # finer than the chunk cannot be honoured. Reading in chunks no
            # larger than the interval is what makes the interval mean what it
            # says. Production is unaffected: a gigabyte is far above the
            # streaming chunk, so this takes the chunk.
            #
            # `max(1, ...)` is load-bearing, not belt-and-braces. This value is
            # consulted whether or not anyone is observing, so the guard above --
            # which is scoped to an observer -- does not cover it here. A zero
            # would make `read(0)` return empty immediately and the digest would
            # be the sha256 of nothing, which the very next check reports as the
            # archive failing to match its pinned digest: a false statement about
            # a file that was never read, and under this branch's ordering it
            # costs the whole run.
            chunk_bytes=min(STREAM_CHUNK_BYTES, max(1, heartbeat_bytes)),
            on_progress=_digest_heartbeat(observer, before.st_size, heartbeat_bytes),
        )
        if digest != spec.car_sha256:
            steps.append(
                TrustStep(
                    "car_sha256",
                    False,
                    f"archive sha256 {digest} != pinned {spec.car_sha256}",
                )
            )
            return _unverified(spec, identity, steps, car_sha256=digest)
        steps.append(TrustStep("car_sha256", True, f"archive sha256 matches pinned {digest}"))

        expected_root = Cid.decode(spec.car_root_cid)
        headers: dict[int, GroundTruthHeader] = {}
        predecessor: GroundTruthHeader | None = None
        filtered = 0
        census = _StreamCensus()

        # Pass two: stream the blocks from the same descriptor. Each block is
        # content-addressed as it is read and discarded immediately, so peak
        # memory is one block plus the derived header table -- not the archive.
        stream.seek(0)
        try:
            header = read_car_header(stream)
        except CarError as exc:
            steps.append(TrustStep("car_structure", False, f"not a CAR v1 archive: {exc}"))
            return _unverified(spec, identity, steps, car_sha256=digest)
        steps.append(TrustStep("car_structure", True, "archive parses as CAR v1"))

        if len(header.roots) != 1 or header.roots[0] != expected_root:
            found = ", ".join(root.encode() for root in header.roots)
            steps.append(
                TrustStep(
                    "car_root_cid",
                    False,
                    f"archive roots [{found}] != pinned {spec.car_root_cid}",
                )
            )
            return _unverified(spec, identity, steps, car_sha256=digest)
        steps.append(TrustStep("car_root_cid", True, f"archive root is {spec.car_root_cid}"))

        blocks = _census_blocks(
            iter_car_blocks(stream, verify=True),
            expected_root,
            census,
            observer=observer,
            headers=headers,
            heartbeat_sections=heartbeat_sections,
        )
        try:
            for record in extractor.extract(blocks):
                if record.slot == spec.predecessor_boundary_slot:
                    # Explicitly filtered: the boundary row belongs to the previous
                    # epoch and must never inflate the in-range produced count. It
                    # is retained separately so the epoch's first block can still be
                    # hash-link validated against its real parent.
                    filtered += 1
                    if predecessor is not None and predecessor != record:
                        steps.append(
                            TrustStep(
                                "predecessor_boundary_row",
                                False,
                                "conflicting predecessor boundary rows were derived",
                            )
                        )
                        return _unverified(spec, identity, steps, car_sha256=digest)
                    predecessor = record
                    continue
                if not spec.contains(record.slot):
                    steps.append(
                        TrustStep(
                            "in_range_only",
                            False,
                            f"derived slot {record.slot} lies outside epoch {spec.epoch}",
                        )
                    )
                    return _unverified(spec, identity, steps, car_sha256=digest)
                if record.slot in headers:
                    steps.append(
                        TrustStep(
                            "unique_slots",
                            False,
                            f"slot {record.slot} was derived more than once",
                        )
                    )
                    return _unverified(spec, identity, steps, car_sha256=digest)
                headers[record.slot] = record
        except CarError as exc:
            steps.append(TrustStep("car_block_integrity", False, str(exc)))
            return _unverified(spec, identity, steps, car_sha256=digest)
        except GroundTruthError as exc:
            steps.append(TrustStep("extraction", False, str(exc)))
            return _unverified(spec, identity, steps, car_sha256=digest)
        finally:
            # **The boundary is whether extract() was called, not whether it read
            # anything.** A derivation whose very first section is corrupt reports
            # `nodes: 0`, which looks like the absent census a derivation that
            # never reached the stream records -- and means the opposite: asked
            # and read nothing, against never asked. Setting this from inside a
            # `finally` is what keeps the two apart, because every exit from the
            # extraction loop passes through here and no exit before it does.
            # Guarding this on `census.nodes` would fold the first case into the
            # second and reintroduce the ambiguity this branch exists to remove.
            facts.census = extractor.census
            facts.car_block_count = census.blocks

        # The descriptor made the two passes the same *open file*. This says the
        # file did not change underneath them: a writer can truncate or rewrite
        # in place while a reader holds it open, and the digest would then
        # describe bytes the parse never saw.
        after = os.fstat(stream.fileno())
        identity_before = (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns)
        identity_after = (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns)
        if identity_before != identity_after:
            steps.append(
                TrustStep(
                    "car_file_stable",
                    False,
                    "the archive changed while it was being read: it was "
                    f"{before.st_size} bytes at mtime {before.st_mtime_ns} when it "
                    f"was digested and {after.st_size} bytes at mtime "
                    f"{after.st_mtime_ns} when the parse finished, so the digest "
                    "does not describe the bytes that were parsed",
                )
            )
            return _unverified(spec, identity, steps, car_sha256=digest)
        steps.append(
            TrustStep(
                "car_file_stable",
                True,
                f"the digest pass and the parse pass read one open descriptor on "
                f"device {before.st_dev} inode {before.st_ino}, unchanged at "
                f"{before.st_size} bytes across both",
            )
        )

    steps.append(
        TrustStep(
            "car_block_integrity",
            True,
            f"all {census.blocks} blocks are content-addressed by their own CID",
        )
    )
    if not census.root_seen:
        steps.append(
            TrustStep(
                "car_root_block_present",
                False,
                "the declared root block is not in the archive",
            )
        )
        return _unverified(spec, identity, steps, car_sha256=digest)
    steps.append(TrustStep("car_root_block_present", True, "the declared root block is present"))

    reachability = _reachability_failure(extractor.structure, expected_root)
    if reachability is not None:
        steps.append(reachability)
        return _unverified(spec, identity, steps, car_sha256=digest)
    steps.append(
        TrustStep(
            "car_root_reachability",
            True,
            f"every one of the {len(extractor.structure.block_slots)} derived "
            f"blocks is named by a subset the pinned root reaches, and the root "
            "reaches no block the derivation did not read",
        )
    )
    steps.append(
        TrustStep("in_range_only", True, f"all derived slots lie inside epoch {spec.epoch}")
    )
    steps.append(TrustStep("unique_slots", True, "no slot was derived twice"))
    # `predecessor_boundary_row` used to be appended here with passed=True and a
    # count that may be zero. Since a published single-epoch archive cannot carry
    # the row, zero became the expected value and the step asserted nothing --
    # a trust chain entry that could not fail. It is gone. The one thing it could
    # still detect, two conflicting rows at the boundary slot, keeps its failing
    # step where that conflict is found; the count itself is data and is reported
    # as `filtered_predecessor_rows`, not as a passed check.

    produced = len(headers)
    if produced != spec.produced_blocks:
        steps.append(
            TrustStep(
                "produced_block_count",
                False,
                f"derived {produced} in-range produced blocks, expected exactly "
                f"{spec.produced_blocks}",
            )
        )
        return _unverified(spec, identity, steps, car_sha256=digest)
    steps.append(
        TrustStep(
            "produced_block_count",
            True,
            f"derived exactly {spec.produced_blocks} in-range produced blocks",
        )
    )

    skipped = spec.scheduled_slot_positions - produced
    if skipped != spec.skipped_slots:
        steps.append(
            TrustStep(
                "skipped_slot_count",
                False,
                f"derived {skipped} skipped slots, expected {spec.skipped_slots}",
            )
        )
        return _unverified(spec, identity, steps, car_sha256=digest)
    steps.append(
        TrustStep("skipped_slot_count", True, f"derived exactly {spec.skipped_slots} skipped slots")
    )

    # The boundary is evidence about the epoch BEFORE this one, so its absence is
    # not a defect in this epoch's ground truth and does not make the anchor
    # unverified. What would be a defect is two sources disagreeing about it, and
    # that is what this step checks.
    resolved_boundary = _resolve_boundary(spec, identity, predecessor, boundary)
    if isinstance(resolved_boundary, TrustStep):
        steps.append(resolved_boundary)
        return _unverified(spec, identity, steps, car_sha256=digest)
    steps.append(
        TrustStep(
            "boundary_evidence_consistent",
            True,
            "no boundary evidence was supplied"
            if resolved_boundary is None
            else (
                f"boundary for slot {resolved_boundary.slot} is "
                f"{resolved_boundary.blockhash} from {resolved_boundary.origin}"
            ),
        )
    )

    return GroundTruth(
        spec=spec,
        extractor=identity,
        headers=headers,
        predecessor_header=predecessor,
        filtered_predecessor_rows=filtered,
        boundary=resolved_boundary,
        trust_chain=tuple(steps),
        car_sha256=digest,
    )


# ---------------------------------------------------------------------------
# Schema probe
#
# This build derives ground truth from a declared node shape. Whether the
# published archive actually uses that shape is a question about a 62.9 GB file
# nobody wants to read twice, so the probe answers it factually and cheaply:
# stream a prefix, report what is genuinely there, and let the operator compare.
# It asserts nothing about what *should* be present.
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class CarCensus:
    """What a streaming prefix scan actually observed in an archive."""

    path_name: str
    blocks_scanned: int
    bytes_scanned: int
    stopped_early: bool
    stop_reason: str | None
    declared_roots: tuple[str, ...]
    root_seen: bool
    codec_counts: Mapping[str, int]
    node_kind_counts: Mapping[str, int]
    key_signature_counts: Mapping[str, int]
    expected_schema: str
    recognized_block_nodes: int

    @property
    def schema_present(self) -> bool:
        """True only if the shape this build derives from was actually seen."""

        return self.recognized_block_nodes > 0

    def to_payload(self) -> dict[str, object]:
        return {
            "archive": self.path_name,
            "blocks_scanned": self.blocks_scanned,
            "bytes_scanned": self.bytes_scanned,
            "stopped_early": self.stopped_early,
            "stop_reason": self.stop_reason,
            "declared_roots": list(self.declared_roots),
            "root_block_seen": self.root_seen,
            "codec_counts": dict(self.codec_counts),
            "node_kind_counts": dict(self.node_kind_counts),
            "key_signature_counts": dict(self.key_signature_counts),
            "expected_schema": self.expected_schema,
            "recognized_block_nodes": self.recognized_block_nodes,
            "schema_present": self.schema_present,
        }

    def describe(self) -> str:
        lines = [
            f"archive: {self.path_name}",
            f"blocks scanned: {self.blocks_scanned} ({self.bytes_scanned} bytes)",
            f"declared roots: {', '.join(self.declared_roots) or 'none'}",
            f"root block seen in scanned prefix: {self.root_seen}",
        ]
        if self.stopped_early:
            lines.append(f"scan stopped early: {self.stop_reason}")
        lines.append("codecs:")
        for codec, count in sorted(self.codec_counts.items()):
            lines.append(f"  {codec}: {count}")
        if self.node_kind_counts:
            lines.append("dag-cbor node 'kind' values:")
            for kind, count in sorted(self.node_kind_counts.items()):
                lines.append(f"  {kind}: {count}")
        if self.key_signature_counts:
            lines.append("dag-cbor node signatures:")
            for signature, count in sorted(
                self.key_signature_counts.items(), key=lambda item: (-item[1], item[0])
            )[:20]:
                lines.append(f"  [{signature}]: {count}")
        lines.append("")
        lines.append(f"expected block-header schema: {self.expected_schema}")
        lines.append(f"nodes matching it: {self.recognized_block_nodes}")
        if self.schema_present:
            lines.append(
                "RESULT: the shape this build derives from is present in the scanned "
                "prefix."
            )
        else:
            lines.append(
                "RESULT: the shape this build derives from was NOT seen. Ground-truth "
                "derivation would fail the produced-block count gate and the run would "
                "conclude nothing. Do not treat this archive as anchored."
            )
        return "\n".join(lines)


def _matches_block_header_schema(node: object) -> bool:
    """Whether a node is the ``Block`` tuple this build derives headers from.

    Note what it deliberately does not look for: a blockhash. The archive carries
    none, so a probe that required one would report the schema absent from an
    archive that has it -- which is precisely what this predicate did until it was
    measured against the published file.
    """

    if _node_kind(node) != BLOCK_NODE_KIND or len(node) != BLOCK_NODE_FIELDS:
        return False
    slot, entries, meta = node[1], node[3], node[4]
    if isinstance(slot, bool) or not isinstance(slot, int):
        return False
    if not isinstance(entries, list) or not entries:
        return False
    if not all(isinstance(entry, Cid) for entry in entries):
        return False
    if not isinstance(meta, list) or len(meta) != SLOT_META_FIELDS:
        return False
    parent_slot = meta[0]
    return not isinstance(parent_slot, bool) and isinstance(parent_slot, int)


def probe_car(
    car_path: str | Path,
    *,
    max_blocks: int | None = None,
    expected_schema: str = BLOCK_NODE_SCHEMA,
) -> CarCensus:
    """Stream a prefix of an archive and report what is in it.

    The archive is neither trusted nor verified here -- that is what
    :func:`derive_ground_truth` is for. The probe exists so an operator holding
    the real file can confirm the extractor's assumption in one command, against
    a prefix, before committing to a full run.
    """

    path = Path(car_path)
    if not path.is_file():
        raise GroundTruthError(f"archive {path} was not found")

    codec_counts: dict[str, int] = {}
    kind_counts: dict[str, int] = {}
    signature_counts: dict[str, int] = {}
    blocks = 0
    scanned = 0
    recognized = 0
    root_seen = False
    stopped_early = False
    stop_reason: str | None = None
    roots: tuple[str, ...] = ()

    with path.open("rb") as stream:
        try:
            header = read_car_header(stream)
        except CarError as exc:
            raise GroundTruthError(f"{path.name} is not a readable CAR v1 file: {exc}") from None
        roots = tuple(root.encode() for root in header.roots)
        root_cids = set(header.roots)
        try:
            for block in iter_car_blocks(stream, verify=True):
                blocks += 1
                scanned += len(block.data)
                if block.cid in root_cids:
                    root_seen = True
                codec = f"0x{block.cid.codec:02x}"
                codec_counts[codec] = codec_counts.get(codec, 0) + 1
                if block.cid.codec == DAG_CBOR_CODEC:
                    try:
                        node = block.decode()
                    except CarError:
                        signature_counts["<undecodable>"] = (
                            signature_counts.get("<undecodable>", 0) + 1
                        )
                        node = None
                    tuple_kind = _node_kind(node)
                    if tuple_kind is not None:
                        # The real archive's shape: a positional array whose first
                        # element is the kind. Reported by arity, because that is
                        # what distinguishes the node types from one another.
                        signature = f"tuple[{len(node)}]"
                        signature_counts[signature] = signature_counts.get(signature, 0) + 1
                        kind_counts[str(tuple_kind)] = kind_counts.get(str(tuple_kind), 0) + 1
                        if _matches_block_header_schema(node):
                            recognized += 1
                    elif isinstance(node, dict):
                        signature = ",".join(sorted(node))
                        signature_counts[signature] = signature_counts.get(signature, 0) + 1
                        kind = node.get("kind")
                        label = str(kind) if isinstance(kind, int) else "<none>"
                        kind_counts[label] = kind_counts.get(label, 0) + 1
                    elif node is not None:
                        name = f"<{type(node).__name__}>"
                        signature_counts[name] = signature_counts.get(name, 0) + 1
                if max_blocks is not None and blocks >= max_blocks:
                    stopped_early = True
                    stop_reason = f"reached the requested limit of {max_blocks} blocks"
                    break
        except CarError as exc:
            stopped_early = True
            stop_reason = str(exc)

    return CarCensus(
        path_name=path.name,
        blocks_scanned=blocks,
        bytes_scanned=scanned,
        stopped_early=stopped_early,
        stop_reason=stop_reason,
        declared_roots=roots,
        root_seen=root_seen,
        codec_counts=codec_counts,
        node_kind_counts=kind_counts,
        key_signature_counts=signature_counts,
        expected_schema=expected_schema,
        recognized_block_nodes=recognized,
    )


def _jsonl(payload: Mapping[str, object]) -> bytes:
    from .evidence import canonical_json

    return canonical_json(payload) + b"\n"


__all__ = [
    "ArchivalProbeWindow",
    "ACCEPTED_BOUNDARY_ORIGINS",
    "BOUNDARY_BUNDLE_SCHEMA",
    "BOUNDARY_ORIGIN_AUDITED_PROVIDER",
    "BOUNDARY_ORIGIN_IN_ARCHIVE",
    "BOUNDARY_ORIGIN_SEALED_BUNDLE",
    "BLOCK_NODE_FIELDS",
    "BLOCK_NODE_KIND",
    "BoundaryEvidence",
    "ENTRY_NODE_FIELDS",
    "ENTRY_NODE_KIND",
    "EPOCH_NODE_KIND",
    "ExtractionCensus",
    "SLOT_META_FIELDS",
    "load_boundary_evidence",
    "BLOCK_NODE_SCHEMA",
    "EPOCH_100_ARCHIVE_BYTES",
    "EPOCH_100_GROUND_TRUTH",
    "PINNED_EPOCH_GROUND_TRUTH",
    "UNVERIFIED_PROVENANCE",
    "CarBlockHeaderExtractor",
    "CarCensus",
    "ConstantProvenance",
    "EpochGroundTruthSpec",
    "ExtractorIdentity",
    "GroundTruth",
    "GroundTruthError",
    "GroundTruthExtractor",
    "GroundTruthHeader",
    "TrustStep",
    "derive_ground_truth",
    "pinned_spec",
    "probe_car",
]
