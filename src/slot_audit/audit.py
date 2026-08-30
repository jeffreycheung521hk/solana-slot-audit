"""Single-epoch orchestration: collect, freeze, anchor, classify, conclude.

This module is the production path.  The shipped negative controls call
:func:`run_epoch_audit` exactly as a live run does -- same collection, same
classification, same finding construction, same assessment -- so a control that
passes is evidence about *this* code rather than about a helper written to make
the control pass.

Order matters and is enforced here:

1. Collect from both providers and retain the raw bytes of every call.
2. **Freeze** the provider-only inference into an artifact.  It is written
   before the anchor is read, so nobody can later claim the inference was shaped
   by the answer it is about to be compared against.
3. Derive ground truth from the verified archive.
4. Classify, and only then construct findings.
5. Assess the instrument, and derive the conclusion from that assessment alone.
"""

from __future__ import annotations

import json
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path

from .assessment import (
    ALL_PASSES_PERFORMED,
    CombinedInferenceAgreement,
    Gate,
    InstrumentAssessment,
    PerformedPasses,
    ProviderAgreement,
    RunConclusion,
    at_least,
    build_gate,
    exact_rate,
    format_percent,
    format_rate,
    within_threshold,
)
from .config import ResolvedEpochAuditConfig, ResolvedProvider
from .continuity import (
    BlockHeader,
    ContinuityResult,
    HeaderDecodeError,
    decode_block_header,
    validate_hash_links,
)
from .evidence import (
    EvidenceRef,
    EvidenceStore,
    ResumeEvent,
    ToolProvenance,
    build_provenance,
    utc_now,
)
from .groundtruth import (
    DIGEST_HEARTBEAT_BYTES,
    MEASURED_ARTIFACT_FACT,
    PARSE_HEARTBEAT_SECTIONS,
    BoundaryEvidence,
    CarBlockHeaderExtractor,
    EpochGroundTruthSpec,
    GroundTruth,
    GroundTruthExtractor,
    GroundTruthHeader,
    derive_ground_truth,
    pinned_spec,
)
from .progress import NULL_PROGRESS, ProgressSink, build_event
from .solana_codes import (
    DENIAL_CODES,
    denies_block,
    describe,
    is_retention_limit,
    validated_version,
)
from .transport import AuditRpcClient, RecordedCall
from .verdict import ExistenceInference, GroundTruthState, ProviderSlotState, Verdict

DEFAULT_GETBLOCKS_CHUNK = 500_000

#: How many slots one evidence shard covers.
#:
#: The hash-link pass is where an epoch's ~1.6 million evidence files come from
#: and where its ~22 hours are spent, so it is what decides how much work an
#: interrupted run loses. At epoch 100's scale a 5,000-slot segment is roughly
#: fifteen minutes of collection and roughly ten thousand files, which keeps both
#: the loss window and the per-directory file count modest. It is a flag, not a
#: law: the real value is the one the first live run says it should be.
DEFAULT_EVIDENCE_SHARD_SLOTS = 5_000

ClientFactory = Callable[[ResolvedProvider], AuditRpcClient]


def _slot_segments(slots: Sequence[int], width: int) -> list[tuple[int, int, list[int]]]:
    """Group slots into aligned regions of ``width`` slots.

    Aligning on the slot number rather than on position in the list means a
    shard's identity is a property of the epoch, not of how many blocks happened
    to be produced before it. Two runs over the same epoch shard the same way.
    """

    if width < 1:
        raise AuditError("evidence shard width must be at least one slot")
    buckets: dict[int, list[int]] = {}
    for slot in slots:
        buckets.setdefault(slot // width, []).append(slot)
    return [
        (index * width, index * width + width - 1, buckets[index])
        for index in sorted(buckets)
    ]


def _shard_id(provider: str, first_slot: int, last_slot: int) -> str:
    """Name a shard after the provider and slot region it holds."""

    safe_provider = "".join(
        character if character.isalnum() or character in "._-" else "_"
        for character in provider
    )
    return f"{safe_provider}-slots-{first_slot:012d}-{last_slot:012d}"


class AuditError(RuntimeError):
    """The audit could not be run at all (as distinct from concluding nothing)."""


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RangeResponse:
    """One ``getBlocks`` batch, kept so a finding can cite the exact answer."""

    provider: str
    start_slot: int
    end_slot: int
    succeeded: bool
    present_count: int
    raw: EvidenceRef
    request: EvidenceRef
    error: str | None = None

    def covers(self, slot: int) -> bool:
        return self.start_slot <= slot <= self.end_slot

    def to_payload(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "start_slot": self.start_slot,
            "end_slot": self.end_slot,
            "succeeded": self.succeeded,
            "present_count": self.present_count,
            "error": self.error,
            "raw_response": self.raw.to_payload(),
            "request": self.request.to_payload(),
        }


@dataclass(frozen=True, slots=True)
class ProviderCollection:
    """Everything ONE provider said about the epoch, plus where it is stored.

    **One provider, and the type refuses to hold two.** This audit's entire claim
    is about what *named* providers reported, so a collection assembled from more
    than one endpoint is not a weaker version of that claim -- it is a false
    statement about whichever provider it is filed under.

    The pressure toward assembling one is real and it does not feel like cheating.
    Covering 432,000 positions takes about 72,000 ``getBlocks`` calls at the
    narrower endpoint's ceiling of 6, and any rate-limited or failed batch leaves a
    hole. Filling that hole from a public endpoint makes coverage read complete,
    and the alternative is reporting incomplete coverage after two hours of
    spending. Diligence and laundering look identical from inside the run.

    A public endpoint may corroborate a sample as a *third party*; that is a
    separate record which is never a `ProviderCollection` and can never raise a
    coverage figure. What it may not do is answer for an audited provider.

    Structurally this is `P11`: a position filled from elsewhere and a position
    that was never missing are the same bytes in a coverage record, unless the
    record carries per-provider provenance. Every ``RangeResponse`` already names
    the provider that answered it, so the check below costs nothing and closes the
    gap between "we intend not to mix" and "this cannot be mixed".
    """

    provider: str
    endpoint_fingerprint: str
    ranges: tuple[RangeResponse, ...]
    present_slots: frozenset[int]
    version_evidence: EvidenceRef | None
    version_text: str | None
    #: The endpoint answered and its answer was REFUSED for shape. Distinct from
    #: ``version_text is None``, which also covers a call that failed and one
    #: that was never made. Without it the report says "not obtained ... no
    #: getVersion error was recorded", which is literally true and substantively
    #: false: the endpoint answered, and what it answered was rejected. The
    #: preflight has carried this as a field since it was written; the collection
    #: pass dropped it, which is the same asymmetry this module was fixed to end.
    version_refused: bool = False
    errors: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        foreign = sorted({
            item.provider for item in self.ranges if item.provider != self.provider
        })
        if foreign:
            raise AuditError(
                f"a collection filed under {self.provider!r} holds "
                f"{len(foreign)} range(s) answered by "
                f"{', '.join(repr(name) for name in foreign)}. Coverage is a claim "
                "about one named provider; a union reported as that provider's "
                "coverage is a false statement about it, not a rounded one"
            )

    def covers(self, slot: int) -> bool:
        return any(item.succeeded and item.covers(slot) for item in self.ranges)

    def range_response_for(self, slot: int) -> RangeResponse | None:
        """The answer to cite for this slot, preferring one that succeeded.

        Both call sites build findings, where this becomes the evidence a slot's
        verdict rests on. Today at most one range covers a position -- retries
        happen inside a request cycle, not as a second ``RangeResponse`` -- so
        returning the first match was correct. It stops being correct the moment
        a failed batch is re-requested as a new batch, and then a finding could
        cite the *failed attempt* as the provider's answer.

        Latent rather than open, and fixed here because the re-request is the
        thing that opens it: a succeeded range wins, and two succeeded ranges
        disagreeing about one position is refused rather than resolved by order.
        """

        covering = [item for item in self.ranges if item.covers(slot)]
        if not covering:
            return None
        answered = [item for item in covering if item.succeeded]
        if len(answered) > 1:
            raise AuditError(
                f"{len(answered)} successful ranges of {self.provider!r} cover "
                f"slot {slot}. Which one a finding cites would decide what the "
                "provider is recorded as having said, and picking by position in "
                "a list is not a decision anyone made"
            )
        return answered[0] if answered else covering[0]

    def tiling_defects(self, *, first_slot: int, last_slot: int) -> tuple[str, ...]:
        """Did this tool ask about every scheduled position exactly once?

        **A different question from coverage, and the distinction is the point.**
        ``covers`` and ``covered_count`` consider only ranges that *succeeded*, so
        they answer "did the provider answer everything it was asked". This walks
        every range whether it succeeded or not, so it answers "did we ask about
        everything". A failed batch keeps its ``start_slot`` and ``end_slot``, so
        both questions are computable from the same objects -- and computing them
        from the same *subset* would collapse two causes into one observable.

        The cause this exists to isolate is a chunking bug **in this tool**. The
        audited endpoints accept six and five thousand positions per ``getBlocks``,
        so their batch boundaries never align, and a systematic off-by-one at a
        batch edge scatters single-position disagreements that read exactly like
        provider holes. Every other producer of "the enumeration did not cover the
        epoch" is a fact about the world and yields a refusal or an indeterminate.
        This one is a fact about the reader, and it yields a false finding that
        looks well evidenced -- the only outcome that damages someone other than
        the operator.

        Checked against the *scheduled set*, never against the other provider:
        comparing providers is what folds this cause into the provider-hole cause.
        """

        ordered = sorted(self.ranges, key=lambda item: (item.start_slot, item.end_slot))
        defects: list[str] = []
        for item in ordered:
            if item.start_slot < first_slot or item.end_slot > last_slot:
                defects.append(
                    f"range {item.start_slot}-{item.end_slot} falls outside the "
                    f"scheduled span {first_slot}-{last_slot}"
                )
            if item.end_slot < item.start_slot:
                defects.append(f"range {item.start_slot}-{item.end_slot} is inverted")
        cursor = first_slot
        for item in ordered:
            if item.start_slot > cursor:
                defects.append(
                    f"positions {cursor}-{item.start_slot - 1} were never asked about"
                )
            elif item.start_slot < cursor:
                defects.append(
                    f"positions {item.start_slot}-{min(cursor, item.end_slot + 1) - 1} "
                    "were asked about more than once"
                )
            cursor = max(cursor, item.end_slot + 1)
        if cursor <= last_slot:
            defects.append(f"positions {cursor}-{last_slot} were never asked about")
        return tuple(defects)

    def state_at(self, slot: int) -> ProviderSlotState:
        if not self.covers(slot):
            return ProviderSlotState.UNCOVERED
        return ProviderSlotState.PRESENT if slot in self.present_slots else ProviderSlotState.ABSENT

    @property
    def covered_count(self) -> int:
        return sum(
            item.end_slot - item.start_slot + 1 for item in self.ranges if item.succeeded
        )

    def to_payload(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "endpoint_fingerprint": self.endpoint_fingerprint,
            "version": self.version_text,
            "version_refused": self.version_refused,
            "version_evidence": (
                None if self.version_evidence is None else self.version_evidence.to_payload()
            ),
            "present_slots": len(self.present_slots),
            "covered_positions": self.covered_count,
            "range_responses": [item.to_payload() for item in self.ranges],
            "errors": list(self.errors),
        }


#: What a findings denominator is a denominator *of*. A closed vocabulary rather
#: than a free string, following `ACCEPTED_BOUNDARY_ORIGINS`: an unvalidated label
#: drifts, and by this project's own ledger a label is what gets bypassed.
#:
#: Deliberately NOT `denominator_policy`'s vocabulary. That policy governs
#: `combined_inference_denominator` and answers whether unclassifiable positions
#: count toward an *agreement score* -- a scoring choice. This is a statement of
#: fact about which positions a provider answered. Two incomparable figures under
#: near-identical labels in one artifact is how a reader comes to compare them.
FINDINGS_BASIS_ANSWERED = "positions_this_provider_answered"
ACCEPTED_FINDINGS_BASES = (FINDINGS_BASIS_ANSWERED,)


@dataclass(frozen=True, slots=True)
class FindingsDenominator:
    """What "no findings" was measured over, for ONE provider.

    **`NO_FINDINGS` is the only good outcome this instrument produces**, and
    everything else in this branch fails toward a refusal that stops the audit
    conspicuously. A defect here does the opposite: it makes the audit look
    successful, and nobody investigates a clean bill. That asymmetry is why the
    denominator is sealed as a record rather than reported as a rate.

    Zero findings over 432,000 answered positions and zero over 431,600 with 400
    unanswered are the same sentence and different audits. `unanswered_positions`
    is therefore **counted independently** -- by walking the scheduled set and
    counting positions no succeeded range covers -- and not stored as
    `scheduled - answered`. Stored by subtraction, the arithmetic below would hold
    by construction and detect nothing: one count wearing two fields, which is the
    consistency relation `P8` warns about, where terms sharing an origin cannot
    catch an error common to both.

    `asked_in_full` records this provider's tiling verdict. It is a *field* and not
    part of any pass condition: `enumeration_tiling` already skips finding
    construction on a defect, so every run reaching here has it true by
    construction, and requiring it again would be a second guard on one condition
    with the second unobservable. It is kept because a reader six months on cannot
    otherwise know the tool proved it asked about everything -- which is what makes
    the denominator mean "positions this provider answered, out of a scheduled set
    the tool provably asked about in full" rather than merely "positions answered".
    """

    provider: str
    scheduled_positions: int
    answered_positions: int
    unanswered_positions: int
    #: Positions this provider answered where the run reached no verdict. A
    #: divergence seen and abandoned -- a conflict, an unconfirmed hole -- becomes
    #: an `IndeterminateMatter` and is counted here, and it sits INSIDE
    #: `answered_positions` by construction: the provider did answer.
    #:
    #: Stored as a fourth number rather than subtracted out of `answered_positions`,
    #: because those are different facts and a reader needs both. "Answered" is
    #: what the provider said; "answered and adjudicated" is what this run could
    #: conclude from it, and collapsing them would make a run that abandoned four
    #: thousand conflicts read exactly like one that had none to abandon.
    indeterminate_positions: int
    asked_in_full: bool
    basis: str = FINDINGS_BASIS_ANSWERED

    def __post_init__(self) -> None:
        if self.basis not in ACCEPTED_FINDINGS_BASES:
            raise AuditError(
                f"findings denominator basis {self.basis!r} is not one of "
                f"{', '.join(ACCEPTED_FINDINGS_BASES)}"
            )
        if self.indeterminate_positions > self.answered_positions:
            raise AuditError(
                f"{self.provider}: {self.indeterminate_positions} indeterminate "
                f"positions exceeds {self.answered_positions} answered; an "
                "indeterminate position is one the provider answered"
            )
        for name in (
            "scheduled_positions",
            "answered_positions",
            "unanswered_positions",
            "indeterminate_positions",
        ):
            if getattr(self, name) < 0:
                raise AuditError(f"{name} cannot be negative")

    @property
    def adjudicated_positions(self) -> int:
        """What the run could actually conclude over -- derived, and labelled so."""

        return self.answered_positions - self.indeterminate_positions

    @property
    def consistent(self) -> bool:
        """Two independently derived counts held against each other."""

        return self.answered_positions + self.unanswered_positions == self.scheduled_positions

    def to_payload(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "scheduled_positions": self.scheduled_positions,
            "answered_positions": self.answered_positions,
            "unanswered_positions": self.unanswered_positions,
            "indeterminate_positions": self.indeterminate_positions,
            "adjudicated_positions": self.adjudicated_positions,
            "asked_in_full": self.asked_in_full,
            "basis": self.basis,
        }


def findings_denominator(
    collection: ProviderCollection,
    *,
    first_slot: int,
    last_slot: int,
    asked_in_full: bool,
    indeterminate_positions: int,
) -> FindingsDenominator:
    """Derive the two counts from genuinely different computations.

    **Not storing `unanswered` as `scheduled - answered` is necessary and was not
    sufficient.** A first version counted both in one loop over one predicate --
    `covers(slot)` incrementing one counter or the other -- which partitions by
    construction, so their sum was `scheduled` whatever `covers` did. The relation
    could not fail, the gate clause checking it was dead, and a mutation replacing
    the whole thing with subtraction survived the suite because there was nothing
    to distinguish. One loop is one origin, which is `P8`'s rule reached by a
    second route.

    So `answered` is **range arithmetic** -- the widths of the succeeded ranges,
    clipped to the scheduled span -- and `unanswered` is a **walk of the scheduled
    positions** counting those no succeeded range covers. A sum of widths and a set
    walk disagree when the range bookkeeping is wrong: overlapping succeeded
    ranges inflate the first and not the second, and the gate sees it.
    """

    answered = sum(
        min(item.end_slot, last_slot) - max(item.start_slot, first_slot) + 1
        for item in collection.ranges
        if item.succeeded and item.end_slot >= first_slot and item.start_slot <= last_slot
    )
    unanswered = sum(
        1 for slot in range(first_slot, last_slot + 1) if not collection.covers(slot)
    )
    return FindingsDenominator(
        provider=collection.provider,
        scheduled_positions=last_slot - first_slot + 1,
        answered_positions=answered,
        unanswered_positions=unanswered,
        indeterminate_positions=indeterminate_positions,
        asked_in_full=asked_in_full,
    )


@dataclass(frozen=True, slots=True)
class CorroborationRecord:
    """A third party's sample, structurally unable to raise a coverage figure.

    **The operator's constraint, in their words:** a public endpoint may
    corroborate a small sample as a third party, but may not be used to fill
    positions an audited provider did not answer with the union then reported as
    that provider's coverage. `L15` records why that would be violated helpfully
    -- covering 432,000 positions takes about 72,000 `getBlocks` calls at the
    narrower ceiling, any rate-limited batch leaves a hole, and patching it from a
    public endpoint makes coverage read complete.

    **The separation is enforced in three places and named in none of them alone.**
    A distinct class is a label, and this project's ledger says every label has
    been bypassed while every refusal has held:

    1. `classify_epoch` refuses anything that is not a `ProviderCollection`, at
       the point the coverage union is actually formed. That is what stops a
       record like this participating, and it was measured accepting a duck-typed
       one before the check existed -- credited with 32 covered positions and
       driving every position to `EXISTS`.
    2. This type has no `covers`, no `state_at` and no `covered_count`. Not as a
       guarantee -- duck typing defeats that -- but so the omission is visible to
       a reader deciding whether to add one.
    3. `__post_init__` refuses an endpoint that is under audit, by fingerprint and
       by name, because a corroborator that *is* one of the two audited providers
       is not a third party and the whole value of the record is its
       independence.

    **What it is for.** A sample, deliberately small, from an endpoint nobody is
    auditing, recorded so a reader can see that someone outside the audited set
    agreed or disagreed at those positions. It is evidence about the *finding*,
    never about the *coverage*, and the sealed payload labels it as such.
    """

    endpoint: str
    endpoint_fingerprint: str
    sampled_positions: tuple[int, ...]
    present_positions: frozenset[int]
    audited_endpoints: tuple[str, ...] = ()
    audited_fingerprints: tuple[str, ...] = ()
    note: str = ""

    def __post_init__(self) -> None:
        if not self.sampled_positions:
            raise AuditError(
                "a corroboration record with no sampled positions corroborates "
                "nothing; omit it rather than sealing an empty one"
            )
        if self.endpoint in self.audited_endpoints:
            raise AuditError(
                f"{self.endpoint!r} is under audit, so it cannot corroborate: a "
                "third party that is one of the audited providers is not a third "
                "party, and the record's whole value is its independence"
            )
        if self.endpoint_fingerprint in self.audited_fingerprints:
            raise AuditError(
                f"the corroborating endpoint fingerprints as one of the audited "
                f"providers ({self.endpoint_fingerprint}). Two names for one "
                "endpoint is the same defect as using an audited provider "
                "outright, and harder to see"
            )
        stray = sorted(self.present_positions - set(self.sampled_positions))
        if stray:
            raise AuditError(
                f"{len(stray)} position(s) reported present were never sampled: "
                f"{stray[:3]}. A corroborator cannot report on what it was not "
                "asked, and a record that does is not a sample"
            )

    @property
    def sampled_count(self) -> int:
        return len(self.sampled_positions)

    def to_payload(self) -> dict[str, object]:
        return {
            "endpoint": self.endpoint,
            "endpoint_fingerprint": self.endpoint_fingerprint,
            "sampled_positions": self.sampled_count,
            "present_positions": len(self.present_positions),
            "note": self.note,
            # Stated in the artifact, not only in the code, because a reader six
            # months on meets this field beside per-provider coverage figures and
            # would otherwise have no way to know it is not one of them.
            "is_coverage": False,
            "basis": "third_party_sample_not_coverage",
        }


def _chunks(first: int, last: int, size: int) -> list[tuple[int, int]]:
    if size < 1:
        raise AuditError("getBlocks chunk size must be at least one")
    out: list[tuple[int, int]] = []
    cursor = first
    while cursor <= last:
        end = min(last, cursor + size - 1)
        out.append((cursor, end))
        cursor = end + 1
    return out


async def collect_provider(
    client: AuditRpcClient,
    *,
    endpoint_fingerprint: str,
    first_slot: int,
    last_slot: int,
    chunk_size: int = DEFAULT_GETBLOCKS_CHUNK,
) -> ProviderCollection:
    """Enumerate one provider across the epoch, retaining every batch answer."""

    version_call = await client.get_version()
    # Through the SAME predicate the preflight uses. This path used to do
    # str(result.get("solana-core")) with no shape check, so one endpoint met two
    # standards in one run and the weaker one reached report.py, which
    # interpolates the value into a Markdown table cell. A refused version is
    # dropped, not repaired: the raw response is retained either way, so nothing
    # is lost but the endpoint's opportunity to write into the report judging it.
    version_text, refused_for_shape = validated_version(version_call.result)
    # A call that FAILED did not answer badly -- it did not answer. Both give
    # ``version_text is None`` and ``validated_version`` refuses a failed call's
    # ``None`` result like any other non-Mapping, so without this clause the flag
    # says "the endpoint answered and its answer was refused" about an endpoint
    # that answered nothing. The rendered report hid it: the reason cell prefers
    # a "getVersion:" error string, so the refusal sentence was never reached on
    # that path. The SEALED record has no such precedence and stated it plainly.
    version_refused = refused_for_shape and not version_call.failed

    ranges: list[RangeResponse] = []
    present: set[int] = set()
    errors: list[str] = []
    for start, end in _chunks(first_slot, last_slot, chunk_size):
        call = await client.get_blocks(start, end)
        succeeded = not call.failed and isinstance(call.result, list)
        count = 0
        error = call.error_message
        # Accumulate into a scratch set. A batch that fails validation half-way
        # through must contribute nothing, or the slots read before the failure
        # would survive into the frozen inference artifact while the range itself
        # is excluded from coverage -- an internally inconsistent record.
        batch_present: set[int] = set()
        if succeeded:
            for slot in call.result:
                if isinstance(slot, bool) or not isinstance(slot, int):
                    succeeded = False
                    error = "getBlocks returned a non-integer slot"
                    break
                if start <= slot <= end:
                    batch_present.add(slot)
                    count += 1
                else:
                    succeeded = False
                    error = f"getBlocks returned slot {slot} outside the requested range"
                    break
        elif error is None:
            error = "getBlocks did not return a list"
        if succeeded:
            present |= batch_present
        else:
            count = 0
            errors.append(f"{start}-{end}: {error}")
        ranges.append(
            RangeResponse(
                provider=client.provider,
                start_slot=start,
                end_slot=end,
                succeeded=succeeded,
                present_count=count,
                raw=call.raw_ref,
                request=call.request_ref,
                error=None if succeeded else error,
            )
        )
    if version_call.failed:
        errors.append(f"getVersion: {version_call.error_message}")

    return ProviderCollection(
        provider=client.provider,
        endpoint_fingerprint=endpoint_fingerprint,
        ranges=tuple(ranges),
        present_slots=frozenset(present),
        version_evidence=version_call.raw_ref,
        version_text=version_text,
        version_refused=version_refused,
        errors=tuple(errors),
    )


def _run_length_encode(slots: Iterable[int]) -> list[list[int]]:
    runs: list[list[int]] = []
    for slot in sorted(slots):
        if runs and slot == runs[-1][1] + 1:
            runs[-1][1] = slot
        else:
            runs.append([slot, slot])
    return runs


#: Why a freeze holds no providers. A declared identifier rather than free text,
#: because this value is written into a deterministic artifact that a resumed or
#: replayed run re-performs and compares byte for byte -- anything carrying a
#: timestamp, a path or a duration would differ on the second run and refuse it.
NOT_COLLECTED_ANCHOR_UNVERIFIED = "anchor_unverified"


def freeze_provider_inference(
    collections: Sequence[ProviderCollection],
    *,
    first_slot: int,
    last_slot: int,
    evidence: EvidenceStore,
    not_performed_reason: str | None = None,
    name: str = "provider-only-inference.json",
) -> EvidenceRef:
    """Retain the providers' own answer before ground truth is consulted.

    The encoding is run-length but lossless: the exact present-slot set and the
    exact successfully covered ranges are both recoverable, so the frozen
    artifact can be replayed against any later anchor.

    **An empty freeze says why it is empty.** Zero providers can mean two
    opposite things -- the collection ran and found nothing, or the collection
    never ran -- and as a bare empty mapping those are the same bytes. That
    ambiguity has now cost this project four separate fixes, so the artifact
    carries the count it was given and, when that count is zero for a reason,
    the reason. It is a declared identifier, not prose, because this artifact is
    re-performed and compared byte for byte.
    """

    combined_exists: set[int] = set()
    for collection in collections:
        combined_exists |= collection.present_slots
    payload = {
        "kind": "provider_only_inference",
        "note": (
            "Frozen from the providers' answers alone: this function is given the "
            "collections and nothing else, so no anchor can have shaped it. "
            "Encoding is run-length but lossless: [start, end] pairs are inclusive."
            if not_performed_reason is None
            else "No provider was asked anything, so there is no inference to "
            "freeze. This artifact is written rather than omitted because an "
            "absent artifact and a lost one are the same absence."
        ),
        "collections_given": len(collections),
        "not_performed_reason": not_performed_reason,
        "first_slot": first_slot,
        "last_slot": last_slot,
        "providers": [
            {
                "provider": collection.provider,
                "endpoint_fingerprint": collection.endpoint_fingerprint,
                "present_slot_runs": _run_length_encode(collection.present_slots),
                "covered_ranges": [
                    [item.start_slot, item.end_slot]
                    for item in collection.ranges
                    if item.succeeded
                ],
                "failed_ranges": [
                    [item.start_slot, item.end_slot]
                    for item in collection.ranges
                    if not item.succeeded
                ],
                "present_slot_count": len(collection.present_slots),
            }
            for collection in collections
        ],
        "combined_existence_runs": _run_length_encode(combined_exists),
        "combined_existence_count": len(combined_exists),
    }
    return evidence.record_json_artifact(name, payload)


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SlotOutcome:
    """A materialized classification for one interesting slot position."""

    slot: int
    ground_truth: GroundTruthState
    provider_states: Mapping[str, ProviderSlotState]
    combined_inference: ExistenceInference
    verdicts: Mapping[str, Verdict]

    def to_payload(self) -> dict[str, object]:
        return {
            "slot": self.slot,
            "ground_truth": self.ground_truth.value,
            "provider_states": {
                name: state.value for name, state in self.provider_states.items()
            },
            "combined_inference": self.combined_inference.value,
            "verdicts": {name: verdict.value for name, verdict in self.verdicts.items()},
        }


@dataclass(frozen=True, slots=True)
class PositionOutcome:
    """What one provider's answer at one position means, as a value.

    Pulling this out of the counting loop is not tidying. The previous version
    computed "classification agreement" and "availability agreement" inside a
    432,000-iteration accumulator, where nobody could see that the two were the
    same predicate written twice -- and nobody did, for two review rounds. A nine
    -cell function has an input domain small enough to tabulate exhaustively, so
    a duplicated definition shows up as two identical columns in a test.
    """

    verdict: Verdict
    #: True when the provider's unaided inference matched the anchor, False when
    #: it did not, and None when the position is not scoreable at all.
    agrees_with_anchor: bool | None
    #: The provider answered for this position, whatever the anchor says.
    covered: bool

    @property
    def determinate(self) -> bool:
        return self.verdict is not Verdict.INDETERMINATE


def classify_position(
    state: ProviderSlotState, truth: GroundTruthState
) -> PositionOutcome:
    """Classify one (provider answer, ground truth) pair. Total over all nine."""

    covered = state is not ProviderSlotState.UNCOVERED
    if not covered or truth is GroundTruthState.UNKNOWN:
        # Either we did not ask, or we cannot check. Both are unscoreable, and
        # collapsing them into "disagreement" would let coverage gaps read as
        # provider error.
        return PositionOutcome(Verdict.INDETERMINATE, None, covered)

    present = state is ProviderSlotState.PRESENT
    produced = truth is GroundTruthState.PRODUCED
    if present and produced:
        verdict = Verdict.PRESENT
    elif present:
        verdict = Verdict.GROUND_TRUTH_CONFLICT
    elif produced:
        verdict = Verdict.PROVIDER_HOLE
    else:
        verdict = Verdict.PROTOCOL_SKIPPED

    # A provider on its own can only say "present" or "missing, so presumably
    # skipped". It agrees exactly when that unaided reading matches the anchor.
    return PositionOutcome(verdict, present == produced, covered)


@dataclass(frozen=True, slots=True)
class ClassificationTally:
    """Counters over all scheduled positions, plus the positions worth naming."""

    scheduled_positions: int
    ground_truth_produced: int
    ground_truth_skipped: int
    ground_truth_unknown: int
    verdict_counts: Mapping[str, Mapping[str, int]]
    inference_counts: Mapping[str, int]
    indeterminate_positions: int
    candidate_holes: tuple[SlotOutcome, ...]
    conflicts: tuple[SlotOutcome, ...]
    indeterminate_outcomes: tuple[SlotOutcome, ...]
    provider_coverage: Mapping[str, int]
    #: Per provider: positions it answered that the run could not adjudicate.
    #: A strict subset of `provider_coverage`, unlike the raw INDETERMINATE
    #: verdict count, which also counts positions the provider never covered.
    provider_indeterminate_covered: Mapping[str, int]
    provider_classification: Mapping[str, tuple[int, int]]
    combined_agreement: tuple[int, int]

    def to_payload(self) -> dict[str, object]:
        return {
            "scheduled_positions": self.scheduled_positions,
            "ground_truth": {
                "produced": self.ground_truth_produced,
                "skipped": self.ground_truth_skipped,
                "unknown": self.ground_truth_unknown,
            },
            "verdict_counts": {
                provider: dict(counts) for provider, counts in self.verdict_counts.items()
            },
            "combined_inference_counts": dict(self.inference_counts),
            "indeterminate_positions": self.indeterminate_positions,
            "candidate_holes": [item.to_payload() for item in self.candidate_holes],
            "ground_truth_conflicts": [item.to_payload() for item in self.conflicts],
        }


def classify_epoch(
    *,
    spec: EpochGroundTruthSpec,
    ground_truth: GroundTruth,
    collections: Sequence[ProviderCollection],
    denominator_policy: str,
) -> ClassificationTally:
    """Classify every scheduled position of the epoch.

    Counters are accumulated rather than materialized: an epoch has 432,000
    positions and only a handful of them are ever individually interesting.

    **The element type is checked at runtime, because the annotation checks
    nothing.** `Sequence[ProviderCollection]` is a hint; Python enforces it at no
    point, and everything this function needs from an element is `provider` and
    `state_at`. Anything with those two participates fully -- in `provider_coverage`,
    in `all_covered`, in the combined inference -- and was measured doing so: a
    third-party record for `api.mainnet-beta.solana.com` was accepted as a
    provider, credited with 32 covered positions, and drove every position to
    `EXISTS`.

    That matters because `L15`'s corroboration record is exactly such an object.
    Giving it its own class and withholding `covers()` would be a *label*, and this
    project's ledger says every rule left as a label has been bypassed while every
    rule wired into a refusal has held. So the refusal is here, where the union
    would actually be formed, rather than in the naming of a type.
    """

    foreign = sorted({
        type(item).__name__
        for item in collections
        if not isinstance(item, ProviderCollection)
    })
    if foreign:
        raise AuditError(
            f"classify_epoch was given {', '.join(foreign)} alongside "
            f"{len(collections) - len(foreign)} provider collection(s). Only an "
            "audited provider's own answers may reach the classification: a "
            "corroborating record that gets this far is counted as coverage, and "
            "the epoch's inference is then partly a claim about an endpoint "
            "nobody audited"
        )

    names = [collection.provider for collection in collections]
    verdict_counts: dict[str, dict[str, int]] = {
        name: {verdict.value: 0 for verdict in Verdict} for name in names
    }
    inference_counts = {value.value: 0 for value in ExistenceInference}
    covered_positions = {name: 0 for name in names}
    indeterminate_covered = {name: 0 for name in names}
    classification_hits = {name: 0 for name in names}
    classification_total = {name: 0 for name in names}
    combined_hits = 0
    combined_total = 0
    produced = skipped = unknown = 0
    indeterminate_positions = 0
    candidate_holes: list[SlotOutcome] = []
    conflicts: list[SlotOutcome] = []
    indeterminate_outcomes: list[SlotOutcome] = []
    anchored = ground_truth.verified
    count_all = denominator_policy == "all_scheduled_positions"

    for slot in range(spec.first_slot, spec.last_slot + 1):
        if not anchored:
            truth = GroundTruthState.UNKNOWN
        elif ground_truth.is_produced(slot):
            truth = GroundTruthState.PRODUCED
        else:
            truth = GroundTruthState.SKIPPED
        if truth is GroundTruthState.PRODUCED:
            produced += 1
        elif truth is GroundTruthState.SKIPPED:
            skipped += 1
        else:
            unknown += 1

        states = {
            collection.provider: collection.state_at(slot) for collection in collections
        }
        present_anywhere = any(state is ProviderSlotState.PRESENT for state in states.values())
        # `all()` over an empty set is True, so a run with no collections at all
        # inferred ABSENT at every position -- "the providers, taken together,
        # said no block exists here" with nobody asked. Unreachable while the
        # configuration required two providers; reachable the moment a run can
        # skip collection, which is exactly when it would be least true.
        all_covered = bool(states) and all(
            state is not ProviderSlotState.UNCOVERED for state in states.values()
        )
        if present_anywhere:
            inference = ExistenceInference.EXISTS
        elif all_covered:
            inference = ExistenceInference.ABSENT
        else:
            inference = ExistenceInference.INDETERMINATE
        inference_counts[inference.value] += 1

        verdicts: dict[str, Verdict] = {}
        # With no provider asked, nothing about this position was determined.
        # The per-provider loop below cannot say so because it does not run, and
        # a position nobody examined counted as determinate would put a measured
        # zero into `indeterminate_threshold` -- a mandatory gate passing on a
        # run that measured nothing.
        position_indeterminate = not states
        for name, state in states.items():
            # The judgment is a pure function; this loop only folds over it.
            outcome = classify_position(state, truth)
            verdict = outcome.verdict
            verdicts[name] = verdict
            verdict_counts[name][verdict.value] += 1
            if not outcome.determinate:
                position_indeterminate = True
            if outcome.covered:
                covered_positions[name] += 1
                # **Answered but not adjudicated**, which is a different number
                # from this provider's indeterminate verdicts. An UNCOVERED
                # position also classifies INDETERMINATE, so the raw verdict count
                # includes positions the provider never answered -- measured at 20
                # against 12 answered on a starved run. What a findings
                # denominator needs is the subset the provider did answer and the
                # run still could not conclude over.
                if not outcome.determinate:
                    indeterminate_covered[name] += 1
            if outcome.agrees_with_anchor is not None:
                classification_total[name] += 1
                if outcome.agrees_with_anchor:
                    classification_hits[name] += 1
            elif count_all:
                classification_total[name] += 1

        if inference is not ExistenceInference.INDETERMINATE and (
            truth is not GroundTruthState.UNKNOWN
        ):
            combined_total += 1
            if (inference is ExistenceInference.EXISTS) == (
                truth is GroundTruthState.PRODUCED
            ):
                combined_hits += 1
        elif count_all:
            combined_total += 1

        if position_indeterminate:
            indeterminate_positions += 1

        outcome: SlotOutcome | None = None
        if any(verdict is Verdict.PROVIDER_HOLE for verdict in verdicts.values()):
            outcome = SlotOutcome(slot, truth, states, inference, verdicts)
            candidate_holes.append(outcome)
        if any(verdict is Verdict.GROUND_TRUTH_CONFLICT for verdict in verdicts.values()):
            outcome = outcome or SlotOutcome(slot, truth, states, inference, verdicts)
            conflicts.append(outcome)
        if position_indeterminate and len(indeterminate_outcomes) < 1000:
            indeterminate_outcomes.append(
                outcome or SlotOutcome(slot, truth, states, inference, verdicts)
            )

    return ClassificationTally(
        scheduled_positions=spec.scheduled_slot_positions,
        ground_truth_produced=produced,
        ground_truth_skipped=skipped,
        ground_truth_unknown=unknown,
        verdict_counts=verdict_counts,
        inference_counts=inference_counts,
        indeterminate_positions=indeterminate_positions,
        candidate_holes=tuple(candidate_holes),
        conflicts=tuple(conflicts),
        indeterminate_outcomes=tuple(indeterminate_outcomes),
        provider_coverage=dict(covered_positions),
        provider_indeterminate_covered=dict(indeterminate_covered),
        provider_classification={
            name: (classification_hits[name], classification_total[name]) for name in names
        },
        combined_agreement=(combined_hits, combined_total),
    )


# ---------------------------------------------------------------------------
# Findings
# ---------------------------------------------------------------------------

REQUIRED_FINDING_EVIDENCE = (
    "range_response",
    "direct_response",
    "ground_truth_header",
)

#: Re-exported from :mod:`slot_audit.solana_codes`, which carries the reasoning
#: for every code and the exhaustive test over it.
SLOT_ABSENT_RPC_CODES = DENIAL_CODES


#: A bare ``null`` is a *successful* response, so the transport never retries it.
#: Solana defines it as "block not confirmed", but gateway layers have been known
#: to return it for an edge-cache miss on a slot they do hold. One unretried read
#: is therefore not enough, and a confirming re-read is required before a null is
#: accepted as a denial.
#:
#: The re-read is **in-band**: same client, same endpoint, seconds later. It
#: catches a transient miss, which is the failure mode it exists for. It cannot
#: catch a gateway that consistently returns null for a slot it holds -- no
#: same-endpoint check can. That residual assumption is stated in the finding's
#: own inference text so a reader is not left to infer a stronger check than was
#: performed.
NULL_CONFIRMATION_READS = 2


def confirms_absence(call: RecordedCall) -> tuple[bool, str, str | None]:
    """Does this direct answer actually assert that no block exists?

    A failure caused by *us* -- an exhausted request budget, a transport fault, a
    node that never became healthy -- is not the provider saying "no block". It
    is the audit failing to ask. Treating the two alike is how an instrument
    manufactures findings out of its own limitations, so this function only
    accepts a semantically meaningful denial.
    """

    if not call.failed and call.result is None:
        return True, "the provider returned a null block for this slot", "null"
    if denies_block(call.error_code):
        return (
            True,
            f"the provider answered {describe(call.error_code)} for this slot "
            f"({call.error_message})",
            "explicit_denial",
        )
    if is_retention_limit(call.error_code):
        return (
            False,
            f"the provider answered {describe(call.error_code)} "
            f"({call.error_message}); that is a storage-window limitation, not a "
            "demonstrated data hole",
            None,
        )
    if call.failed:
        return (
            False,
            f"the direct getBlock did not produce a usable answer "
            f"({call.error_message}) after {call.attempts} attempt(s); this run "
            "could not establish that the provider lacks the block",
            None,
        )
    return (
        False,
        "the direct getBlock returned a block, contradicting the batch omission",
        None,
    )


@dataclass(frozen=True, slots=True)
class BlockFinding:
    """A conclusive block-level finding.  Every field below must be populated."""

    slot: int
    provider: str
    verdict: Verdict
    blockhash: str
    previous_blockhash: str
    parent_slot: int
    source: str
    inference: str
    evidence: Mapping[str, EvidenceRef]
    corroborating_providers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in ("blockhash", "previous_blockhash", "source", "inference"):
            if not getattr(self, name):
                raise AuditError(
                    f"a conclusive finding must not have a null {name}; record an "
                    "indeterminate matter instead"
                )
        if self.parent_slot is None or self.parent_slot < 0:
            raise AuditError("a conclusive finding must have a real parentSlot")

    @property
    def missing_evidence(self) -> tuple[str, ...]:
        return tuple(name for name in REQUIRED_FINDING_EVIDENCE if name not in self.evidence)

    @property
    def complete(self) -> bool:
        return not self.missing_evidence

    def to_payload(self) -> dict[str, object]:
        return {
            "slot": self.slot,
            "provider": self.provider,
            "verdict": self.verdict.value,
            "blockhash": self.blockhash,
            "previousBlockhash": self.previous_blockhash,
            "parentSlot": self.parent_slot,
            "source": self.source,
            "inference": self.inference,
            "corroborating_providers": list(self.corroborating_providers),
            "evidence": {
                name: ref.to_payload() for name, ref in sorted(self.evidence.items())
            },
            "evidence_complete": self.complete,
            "missing_evidence": list(self.missing_evidence),
        }


@dataclass(frozen=True, slots=True)
class IndeterminateMatter:
    """Something the run could not determine, recorded rather than guessed."""

    slot: int | None
    subject: str
    reason: str
    evidence: tuple[EvidenceRef, ...] = ()

    def to_payload(self) -> dict[str, object]:
        return {
            "slot": self.slot,
            "subject": self.subject,
            "reason": self.reason,
            "evidence": [ref.to_payload() for ref in self.evidence],
        }


# ---------------------------------------------------------------------------
# The run
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class NegativeControlResult:
    """The outcome of one shipped, end-to-end negative control."""

    control_id: str
    title: str
    detected: bool
    detail: str
    observed: Mapping[str, object] = field(default_factory=dict)
    evidence: tuple[EvidenceRef, ...] = ()

    def to_payload(self) -> dict[str, object]:
        return {
            "control_id": self.control_id,
            "title": self.title,
            "detected": self.detected,
            "detail": self.detail,
            "observed": dict(self.observed),
            "evidence": [ref.to_payload() for ref in self.evidence],
        }


@dataclass(frozen=True, slots=True)
class RequestStats:
    """How much work a provider actually cost, and whether it was cut short."""

    provider: str
    logical_calls: int
    attempts: int
    retries: int
    budget_limit: int | None
    budget_exhausted: bool
    #: Inclusive positions this run asked this provider for per ``getBlocks``
    #: call. Recorded because it decides the call count, and therefore what a
    #: budget of N attempts can actually cover.
    getblocks_positions_per_call: int | None = None

    def to_payload(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "logical_calls": self.logical_calls,
            "attempts": self.attempts,
            "retries": self.retries,
            "budget_limit": self.budget_limit,
            "budget_exhausted": self.budget_exhausted,
            "getblocks_positions_per_call": self.getblocks_positions_per_call,
        }


@dataclass(frozen=True, slots=True)
class AuditRun:
    """Everything one run produced, including its own self-assessment."""

    scope: Mapping[str, object]
    spec: EpochGroundTruthSpec
    ground_truth: GroundTruth
    collections: tuple[ProviderCollection, ...]
    #: Third-party samples. Sealed in the payload and consumed by nothing: they
    #: are evidence about a finding, never about coverage.
    corroboration: tuple[CorroborationRecord, ...]
    #: What "no findings" was measured over, per provider. On `AuditRun` rather
    #: than only in gate metrics because the summary must render the sealed
    #: figures, not reverse-parse a flat namespace on "." -- a provider name may
    #: legally contain one.
    findings_denominators: tuple[FindingsDenominator, ...]
    frozen_inference: EvidenceRef
    tally: ClassificationTally
    findings: tuple[BlockFinding, ...]
    indeterminate: tuple[IndeterminateMatter, ...]
    continuity: tuple[ContinuityResult, ...]
    provider_agreements: tuple[ProviderAgreement, ...]
    combined_agreement: CombinedInferenceAgreement
    negative_controls: tuple[NegativeControlResult, ...]
    request_stats: tuple[RequestStats, ...]
    assessment: InstrumentAssessment
    conclusion: RunConclusion
    provenance: ToolProvenance
    evidence_root: Path
    manifest: EvidenceRef | None = None
    summary_evidence: EvidenceRef | None = None
    result_evidence: EvidenceRef | None = None

    def to_payload(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "conclusion": self.conclusion.to_payload(),
            "scope": dict(self.scope),
            "provenance": self.provenance.to_payload(),
            "ground_truth": self.ground_truth.to_payload(),
            "providers": [item.to_payload() for item in self.collections],
            # `to_payload` on the record had no caller: the three numbers survived
            # only as stringified gate metrics, which is not a home in the sealed
            # artifact for the thing "no findings" was measured over.
            "findings_denominators": [
                item.to_payload() for item in self.findings_denominators
            ],
            # Sealed beside the providers and labelled apart from them. Each
            # record carries `is_coverage: false` in its own payload, because a
            # reader meets this list next to per-provider coverage figures.
            "corroboration": [item.to_payload() for item in self.corroboration],
            "frozen_provider_only_inference": self.frozen_inference.to_payload(),
            "classification": self.tally.to_payload(),
            "agreement": {
                "per_provider": [item.to_payload() for item in self.provider_agreements],
                "combined_two_provider_existence_inference": (
                    self.combined_agreement.to_payload()
                ),
            },
            "findings": [item.to_payload() for item in self.findings],
            "indeterminate_matters": [item.to_payload() for item in self.indeterminate],
            "continuity": [item.to_payload() for item in self.continuity],
            "negative_controls": [item.to_payload() for item in self.negative_controls],
            "request_stats": [item.to_payload() for item in self.request_stats],
            "assessment": self.assessment.to_payload(),
            "manifest": None if self.manifest is None else self.manifest.to_payload(),
            "sealing_note": (
                "This copy was serialized before the evidence manifest closed -- "
                "which is precisely what allows it to be sealed inside that "
                "manifest. `manifest` and `provenance.run_completed_at` are "
                "therefore null here by construction, not by omission. The "
                "completed provenance is in provenance.json and the manifest "
                "digest in manifest.json, both alongside this file."
                if self.manifest is None
                else "This copy was serialized after the manifest closed."
            ),
            "sealed_reports": {
                "summary": (
                    None if self.summary_evidence is None
                    else self.summary_evidence.to_payload()
                ),
                "result": (
                    None if self.result_evidence is None
                    else self.result_evidence.to_payload()
                ),
            },
        }


class _AnchorProgress:
    """Turns the derivation's counts into progress events.

    The adapter exists so ``groundtruth.py`` never names the progress module.
    That allowlist -- audit.py and cli.py, checked over the whole package -- is
    part of "a log is never evidence", and the derivation reports integers to a
    caller rather than acquiring a channel of its own.
    """

    __slots__ = ("_progress",)

    def __init__(self, progress: ProgressSink) -> None:
        self._progress = progress

    def digesting(self, bytes_read: int, bytes_total: int) -> None:
        self._progress.emit(
            build_event(
                "anchor_digesting", bytes_read=bytes_read, bytes_total=bytes_total
            )
        )

    def parsing(self, sections_read: int, headers_derived: int) -> None:
        self._progress.emit(
            build_event(
                "anchor_parsing",
                sections_read=sections_read,
                headers_derived=headers_derived,
            )
        )


def _hash_link_population(
    *,
    policy: str,
    ground_truth: GroundTruth,
    candidate_slots: Sequence[int],
) -> tuple[int, ...]:
    if policy == "all_produced_blocks":
        return tuple(sorted(ground_truth.headers))
    wanted: set[int] = set()
    produced = sorted(ground_truth.headers)
    index = {slot: position for position, slot in enumerate(produced)}
    for slot in candidate_slots:
        for neighbour in (slot - 1, slot, slot + 1):
            if neighbour in index:
                wanted.add(neighbour)
        position = index.get(slot)
        if position is not None:
            if position > 0:
                wanted.add(produced[position - 1])
            if position + 1 < len(produced):
                wanted.add(produced[position + 1])
    return tuple(sorted(wanted))


def _headers_from_sealed_shard(
    evidence: EvidenceStore,
    shard_id: str,
    *,
    provider: str,
    indeterminate: list[IndeterminateMatter],
) -> dict[int, BlockHeader]:
    """Rebuild one segment's headers from bytes that are already sealed.

    A resumed run does not re-ask for blocks it already has. It decodes them
    from the retained responses -- the same bytes, through the same decoder,
    reaching the same headers -- which is what makes an interrupted run's result
    equal to an uninterrupted one rather than merely similar.

    Those bytes were re-hashed against the shard's own manifest when the store
    was reopened, so this reads verified evidence rather than whatever is on
    disk. A decode that fails here is recorded as indeterminate exactly as it
    would have been the first time: the run does not get a cleaner answer for
    having been interrupted.
    """

    from .evidence import SHARDS_DIR

    headers: dict[int, BlockHeader] = {}
    shard_root = evidence.root / SHARDS_DIR / shard_id
    for meta_path in sorted((shard_root / "meta").glob("*.json")):
        record = json.loads(meta_path.read_text(encoding="utf-8"))
        if record.get("method") != "getBlock":
            continue
        params = record.get("params") or []
        if not params:
            continue
        slot = int(params[0])
        response = record.get("response") or {}
        relative = response.get("relative_path")
        if not relative:
            continue
        raw_ref = EvidenceRef(
            str(relative), str(response["sha256"]), int(response["byte_length"])
        )
        body = json.loads((evidence.root / relative).read_bytes().decode("utf-8"))
        try:
            headers[slot] = decode_block_header(
                body.get("result"),
                slot=slot,
                source=f"provider:{provider}",
                evidence=(raw_ref,),
            )
        except HeaderDecodeError as exc:
            indeterminate.append(
                IndeterminateMatter(
                    slot=slot,
                    subject=f"provider_header:{provider}",
                    reason=str(exc),
                    evidence=(raw_ref,),
                )
            )
    return headers


async def run_epoch_audit(
    resolved: ResolvedEpochAuditConfig,
    *,
    evidence: EvidenceStore,
    client_factory: ClientFactory,
    results_dir: str | Path,
    spec: EpochGroundTruthSpec | None = None,
    extractor: GroundTruthExtractor | None = None,
    negative_controls: Sequence[NegativeControlResult] | None = None,
    ground_truth_loader: Callable[[EvidenceStore], GroundTruth] | None = None,
    boundary: BoundaryEvidence | None = None,
    run_negative_controls: bool = True,
    chunk_size: int = DEFAULT_GETBLOCKS_CHUNK,
    shard_slots: int = DEFAULT_EVIDENCE_SHARD_SLOTS,
    now: Callable[[], str] = utc_now,
    progress: ProgressSink = NULL_PROGRESS,
    anchor_heartbeat_bytes: int = DIGEST_HEARTBEAT_BYTES,
    anchor_heartbeat_sections: int = PARSE_HEARTBEAT_SECTIONS,
    resume_events: Sequence[ResumeEvent] = (),
    #: Third-party samples, sealed and otherwise inert. They reach the record and
    #: NOTHING else -- not `classify_epoch`, which refuses them by type, and not
    #: any coverage figure. Accepting them here is what makes that assertable:
    #: while no run could hold one, the test claiming coverage is unaffected by a
    #: record compared a run against itself.
    corroboration: Sequence[CorroborationRecord] = (),
) -> AuditRun:
    """Run one complete single-epoch audit and self-assess it.

    ``resume_events`` continues an interrupted run. Pass the chain
    :func:`slot_audit.evidence.resume_for_run` returned alongside the store it
    reopened, and the audit will decode the segments that already sealed instead
    of re-asking for them, while re-performing everything else. The whole chain
    goes into provenance, oldest first, so a resumed run is distinguishable from
    an uninterrupted one in its own sealed record -- and a twice-interrupted run
    carries two events rather than admitting only to the second. The chain
    survives the crashes between runs because each reopening journals its event
    into the store the moment it happens; see :func:`resume_for_run` and U9.

    **What is re-performed and what is adopted, because the line matters.**
    Deterministic artifacts -- the scope echo, the frozen inference, the derived
    ground truth -- are re-performed, and the store compares them byte for byte
    against the copies it adopted: identical is a no-op, different refuses the
    run. Retained *call records* are not re-performed, because a network
    response is not deterministic and a re-asked call would take a new sequence
    number, leaving the adopted and re-performed copies side by side with
    nothing to say which the run used.

    ``progress`` is operational only. Nothing emitted through it is read back by
    this function, enters the evidence store, or reaches a gate; the default
    says nothing at all, so attaching a sink cannot change what this run
    concludes. See :mod:`slot_audit.progress`.

    The two ``anchor_heartbeat_*`` arguments say how often the derivation reports
    its position. They are parameters here, and not only in the derivation,
    because otherwise the wiring between the two is untestable: a fixture cannot
    reach a production interval, so nothing would notice this function ceasing
    to pass an observer at all. That is exactly what a mutation found -- see
    `P6`, which is this same shape one layer up.
    """

    started_at = now()
    model = resolved.config
    chosen_spec = spec if spec is not None else pinned_spec(model.scope.epoch)
    _assert_config_matches_spec(resolved, chosen_spec)
    chosen_extractor = (
        extractor
        if extractor is not None
        else CarBlockHeaderExtractor(source_commit=chosen_spec.source_commit)
    )
    scope_payload = resolved.scope_payload()
    if shard_slots < 1:
        raise AuditError("evidence shard width must be at least one slot")
    # What each provider will actually be asked for, which is not one number.
    # ``chunk_size`` is the run-wide ceiling an operator asked for; a provider's
    # declared capability is a hard limit below it. The effective figure is
    # echoed per provider so a resumed or replayed run chunks the way this one
    # did rather than merely reaching the same conclusion.
    positions_per_call = {
        provider.name: min(chunk_size, provider.max_getblocks_positions)
        for provider in resolved.providers
    }
    scope_payload["collection"] = {
        "getblocks_chunk_size": chunk_size,
        "getblocks_positions_per_call": dict(sorted(positions_per_call.items())),
        "hash_link_validation_population": model.continuity.hash_link_validation_population,
        "evidence_shard_slots": shard_slots,
    }
    provenance = build_provenance(
        resolved_config_sha256=resolved.config_sha256(), started_at=started_at
    )
    for resume_event in resume_events:
        provenance = provenance.resumed(resume_event)
    evidence.set_provenance(provenance)
    evidence.record_json_artifact("scope.json", scope_payload)
    progress.emit(
        build_event(
            "run_started",
            providers=len(resolved.providers),
            first_slot=model.scope.first_slot,
            last_slot=model.scope.last_slot,
        )
    )

    controls: tuple[NegativeControlResult, ...]
    if negative_controls is not None:
        controls = tuple(negative_controls)
    elif run_negative_controls:
        from .negative_controls import run_all_negative_controls

        controls = await run_all_negative_controls(
            results_dir=Path(results_dir) / "negative-controls", now=now
        )
    else:
        controls = ()
    # Re-bind each control to the artifact in *this* store, so a gate never cites
    # an evidence path that only exists inside the control's own directory.
    rebound: list[NegativeControlResult] = []
    for control in controls:
        ref = evidence.record_json_artifact(
            f"negative-control-{control.control_id}.json", control.to_payload()
        )
        rebound.append(replace(control, evidence=(ref,)))
    controls = tuple(rebound)

    clients = {provider.name: client_factory(provider) for provider in resolved.providers}
    collections: list[ProviderCollection] = []
    provider_headers: dict[str, dict[int, BlockHeader]] = {}
    indeterminate: list[IndeterminateMatter] = []

    try:
        # **Cost-ascending, deliberately.** The negative controls run first and
        # take seconds: they answer whether the instrument works at all. The
        # anchor runs next and takes close to two hours on a real archive, but
        # spends nothing: it answers whether the file works. Collection runs
        # last because it is the first step that costs the operator anything --
        # roughly 72,000 requests against one provider's quota. An anchor that
        # cannot verify used to be discovered after all of that had been spent.
        #
        # **"Freeze before you compare" survives the move**, because it was
        # never really about write order. `freeze_provider_inference` is handed
        # only the collections and has no access to ground truth, so the frozen
        # artifact cannot be shaped by the anchor whenever it is written. The
        # write-order claim that used to stand here was not checkable in any
        # case: artifacts carry no sequence number and the manifest records no
        # order.
        if ground_truth_loader is not None:
            # Replay rebuilds the anchor from retained records, which is what
            # lets a run be re-performed without the archive.
            ground_truth = ground_truth_loader(evidence)
        else:
            ground_truth = derive_ground_truth(
                resolved.car_path,
                spec=chosen_spec,
                extractor=chosen_extractor,
                boundary=boundary,
                evidence=evidence,
                observer=_AnchorProgress(progress),
                heartbeat_bytes=anchor_heartbeat_bytes,
                heartbeat_sections=anchor_heartbeat_sections,
            )
        if not ground_truth.verified:
            for step in ground_truth.failures:
                indeterminate.append(
                    IndeterminateMatter(
                        slot=None,
                        subject="ground_truth",
                        reason=f"{step.step}: {step.detail}",
                        evidence=ground_truth.evidence_refs,
                    )
                )

        # An anchor that cannot verify makes every later pass unusable: there is
        # nothing to classify against, nothing to compare a hash link to, and no
        # header a finding could cite. Asking anyway would spend the operator's
        # quota to produce records no gate can read.
        collection_performed = ground_truth.verified
        if not collection_performed:
            progress.emit(
                build_event(
                    "collection_skipped",
                    reason_steps=len(ground_truth.failures),
                )
            )
        for provider in resolved.providers if collection_performed else ():
            client = clients[provider.name]
            progress.emit(
                build_event(
                    "collection_started",
                    endpoint_fingerprint=provider.endpoint_fingerprint,
                    first_slot=model.scope.first_slot,
                    last_slot=model.scope.last_slot,
                )
            )
            collected = await collect_provider(
                client,
                endpoint_fingerprint=provider.endpoint_fingerprint,
                first_slot=model.scope.first_slot,
                last_slot=model.scope.last_slot,
                chunk_size=positions_per_call[provider.name],
            )
            collections.append(collected)
            span = model.scope.last_slot - model.scope.first_slot + 1
            progress.emit(
                build_event(
                    "collection_completed",
                    endpoint_fingerprint=provider.endpoint_fingerprint,
                    produced=len(collected.present_slots),
                    omitted=span - len(collected.present_slots),
                    attempts=int(getattr(client, "attempt_count", 0)),
                )
            )

        # Frozen even when it is empty: the artifact is what a later reader
        # compares against, and its absence would be indistinguishable from a
        # run that lost it.
        frozen = freeze_provider_inference(
            collections,
            first_slot=model.scope.first_slot,
            last_slot=model.scope.last_slot,
            evidence=evidence,
            not_performed_reason=(
                None if collection_performed else NOT_COLLECTED_ANCHOR_UNVERIFIED
            ),
        )

        tally = classify_epoch(
            spec=chosen_spec,
            ground_truth=ground_truth,
            collections=collections,
            denominator_policy=model.thresholds.denominator_policy,
        )

        population = _hash_link_population(
            policy=model.continuity.hash_link_validation_population,
            ground_truth=ground_truth,
            candidate_slots=[item.slot for item in tally.candidate_holes],
        )
        # The hash-link pass is the long one: one call per produced block per
        # provider, which is where the epoch's ~1.6 million evidence files and
        # ~22 hours come from. Each slot region is sealed as its own shard the
        # moment it completes, so an interrupted run keeps the segments it
        # finished instead of losing every hour that preceded the crash. It is
        # skipped for the same reason collection is: with no anchor, every link
        # would be compared against nothing.
        for provider in resolved.providers if collection_performed else ():
            client = clients[provider.name]
            headers: dict[int, BlockHeader] = {}
            slots_total = len(population)
            slots_done = 0
            progress.emit(
                build_event(
                    "hash_link_started",
                    endpoint_fingerprint=provider.endpoint_fingerprint,
                    slots_total=slots_total,
                )
            )
            sealed_ids = {ref.shard_id for ref in evidence.sealed_shards}
            for first_slot, last_slot, segment in _slot_segments(population, shard_slots):
                shard_id = _shard_id(provider.name, first_slot, last_slot)
                if shard_id in sealed_ids:
                    # Already collected, already sealed, already re-verified on
                    # the way in. Decoding the retained bytes reaches the same
                    # headers the calls did, without spending the calls again.
                    headers.update(
                        _headers_from_sealed_shard(
                            evidence,
                            shard_id,
                            provider=provider.name,
                            indeterminate=indeterminate,
                        )
                    )
                    slots_done += len(segment)
                    progress.emit(
                        build_event(
                            "shard_sealed",
                            endpoint_fingerprint=provider.endpoint_fingerprint,
                            first_slot=first_slot,
                            last_slot=last_slot,
                            slots_done=slots_done,
                            slots_total=slots_total,
                        )
                    )
                    continue
                with evidence.shard(
                    shard_id,
                    slot_range=(first_slot, last_slot),
                ):
                    for slot in segment:
                        call = await client.get_block(slot)
                        try:
                            headers[slot] = decode_block_header(
                                call.result,
                                slot=slot,
                                source=f"provider:{provider.name}",
                                evidence=(call.raw_ref, call.request_ref),
                            )
                        except HeaderDecodeError as exc:
                            indeterminate.append(
                                IndeterminateMatter(
                                    slot=slot,
                                    subject=f"provider_header:{provider.name}",
                                    reason=str(exc),
                                    evidence=(call.raw_ref,),
                                )
                            )
                            # The evidence record above keeps the decoder's own
                            # words. This channel gets the type name only.
                            progress.emit(
                                build_event(
                                    "header_decode_failed",
                                    endpoint_fingerprint=provider.endpoint_fingerprint,
                                    error_type=type(exc).__name__,
                                    slot=slot,
                                )
                            )
                # Emitted after the shard closes, so "done" means sealed rather
                # than merely attempted: an interruption keeps exactly the work
                # this line has already claimed.
                slots_done += len(segment)
                progress.emit(
                    build_event(
                        "shard_sealed",
                        endpoint_fingerprint=provider.endpoint_fingerprint,
                        first_slot=first_slot,
                        last_slot=last_slot,
                        slots_done=slots_done,
                        slots_total=slots_total,
                    )
                )
            provider_headers[provider.name] = headers

        # **Tiling is checked before findings exist, not at assessment time.**
        # A gate that merely FAILs is too late here: the findings would already be
        # constructed and sealed, and the artifact would carry divergences
        # accusing providers next to a gate saying this tool's own enumeration was
        # defective. A reader can take the first and skip the second, which is the
        # sixth producer landing exactly as designed -- a false finding that looks
        # well evidenced.
        #
        # `2c` settled this shape for the anchor: an unverified anchor does not
        # collect and then fail, it skips collection, issues zero requests, and
        # seals NO_CONCLUSION with the gate failing honestly. A tiling defect gets
        # the same treatment for the same reason -- everything downstream of it is
        # uninterpretable, so nothing downstream is built.
        tiling_defects = {
            collection.provider: collection.tiling_defects(
                first_slot=chosen_spec.first_slot, last_slot=chosen_spec.last_slot
            )
            for collection in collections
        }
        tiling_ok = not any(tiling_defects.values())
        if collection_performed and not tiling_ok:
            progress.emit(
                build_event(
                    "findings_skipped",
                    providers_not_tiling=sum(
                        1 for item in tiling_defects.values() if item
                    ),
                )
            )

        findings: tuple[BlockFinding, ...] = ()
        if collection_performed and tiling_ok:
            findings, more_indeterminate = await build_findings(
                tally=tally,
                ground_truth=ground_truth,
                collections=collections,
                clients=clients,
                evidence=evidence,
            )
            indeterminate.extend(more_indeterminate)
    finally:
        request_stats = tuple(
            RequestStats(
                provider=name,
                logical_calls=getattr(client, "call_count", 0),
                attempts=getattr(client, "attempt_count", 0),
                retries=getattr(client, "retry_count", 0),
                budget_limit=getattr(client, "max_requests", None),
                budget_exhausted=bool(getattr(client, "budget_exhausted", False)),
                getblocks_positions_per_call=positions_per_call.get(name),
            )
            for name, client in clients.items()
        )
        for client in clients.values():
            await client.aclose()

    for stats in request_stats:
        if stats.budget_exhausted:
            # A budget cut-off leaves real coverage gaps. Saying so is the
            # difference between "the provider had nothing" and "we stopped
            # asking", and only one of those is a statement about the provider.
            indeterminate.append(
                IndeterminateMatter(
                    slot=None,
                    subject=f"request_budget:{stats.provider}",
                    reason=(
                        f"the configured request budget of {stats.budget_limit} was "
                        f"exhausted after {stats.attempts} attempts; any coverage gap "
                        "beyond that point is this run's doing, not the provider's"
                    ),
                )
            )

    continuity = _validate_continuity(
        ground_truth=ground_truth,
        provider_headers=provider_headers,
        population=population,
        population_name=model.continuity.hash_link_validation_population,
    )

    evidence.record_json_artifact(
        "classification.json",
        {
            "tally": tally.to_payload(),
            "findings": [item.to_payload() for item in findings],
            "indeterminate_matters": [item.to_payload() for item in indeterminate],
            "continuity": [item.to_payload() for item in continuity],
        },
    )

    provider_agreements, combined_agreement = _build_agreements(
        tally=tally,
        collections=collections,
        denominator_policy=model.thresholds.denominator_policy,
    )
    findings_denominators, _ = build_findings_denominators(
        resolved=resolved,
        spec=chosen_spec,
        collections=collections,
        tally=tally,
        tiling_by_provider=tiling_defects,
    )
    assessment = build_assessment(
        # Per gate, not per run. `indeterminate_threshold` is deliberately absent
        # from this record: its input *was* produced -- every scheduled position
        # was classified, and with no anchor every one of them is indeterminate,
        # which is a measured 100% and an honest FAIL. Folding it into "the
        # collection did not run" would replace a real measurement with a
        # shrug.
        performed=PerformedPasses(
            collection=collection_performed,
            hash_link_validation=ground_truth.verified,
            # Findings are not merely empty when tiling fails -- they were never
            # built. `NO_FINDINGS` over a run that skipped construction is `P11`
            # exactly: nothing found and nothing looked at, the same bytes.
            findings=collection_performed and tiling_ok,
        ),
        resolved=resolved,
        spec=chosen_spec,
        ground_truth=ground_truth,
        tally=tally,
        findings=findings,
        continuity=continuity,
        request_stats=request_stats,
        collections=collections,
        controls=controls,
        provider_agreements=provider_agreements,
        combined_agreement=combined_agreement,
        evidence=evidence,
        provenance=provenance,
        frozen_inference=frozen,
    )
    reasons = tuple(
        f"{gate.gate_id}: {gate.detail}" for gate in assessment.failed_mandatory_gates
    )
    conclusion = RunConclusion(
        assessment=assessment,
        finding_count=len(findings),
        indeterminate_count=tally.indeterminate_positions,
        reasons=reasons,
    )
    evidence.record_json_artifact("assessment.json", assessment.to_payload())
    evidence.record_json_artifact("conclusion.json", conclusion.to_payload())
    progress.emit(
        build_event(
            "run_completed",
            gates_passed=sum(1 for gate in assessment.gates if gate.passed),
            gates_not_evaluated=len(assessment.not_evaluated_gates),
            gates_total=len(assessment.gates),
            findings=len(findings),
        )
    )

    draft = AuditRun(
        scope=scope_payload,
        spec=chosen_spec,
        ground_truth=ground_truth,
        collections=tuple(collections),
        corroboration=tuple(corroboration),
        findings_denominators=findings_denominators,
        frozen_inference=frozen,
        tally=tally,
        findings=findings,
        indeterminate=tuple(indeterminate),
        continuity=continuity,
        provider_agreements=provider_agreements,
        combined_agreement=combined_agreement,
        negative_controls=controls,
        request_stats=request_stats,
        assessment=assessment,
        conclusion=conclusion,
        provenance=provenance,
        evidence_root=evidence.root,
    )

    # The two documents a human actually reads are sealed inside the manifest,
    # not left beside it. Rendering them before finalize is what lets the
    # closed-world check cover the conclusion as well as the raw material.
    from .report import render_result_bytes, render_summary

    summary_bytes = render_summary(draft, results_dir=results_dir).encode("utf-8")
    result_bytes = render_result_bytes(draft)
    summary_ref = evidence.record_artifact("summary.md", summary_bytes)
    result_ref = evidence.record_artifact("result.json", result_bytes)

    completed = provenance.completed(now())
    manifest = evidence.finalize(provenance=completed)

    return replace(
        draft,
        provenance=completed,
        manifest=manifest,
        summary_evidence=summary_ref,
        result_evidence=result_ref,
    )


def _assert_config_matches_spec(
    resolved: ResolvedEpochAuditConfig, spec: EpochGroundTruthSpec
) -> None:
    """Configuration must *restate* the pinned constants, never redefine them."""

    model = resolved.config
    mismatches: list[str] = []
    checks = (
        ("scope.epoch", model.scope.epoch, spec.epoch),
        ("scope.first_slot", model.scope.first_slot, spec.first_slot),
        ("scope.last_slot", model.scope.last_slot, spec.last_slot),
        (
            "scope.scheduled_slot_positions",
            model.scope.scheduled_slot_positions,
            spec.scheduled_slot_positions,
        ),
        ("ground_truth.car_sha256", model.ground_truth.car_sha256, spec.car_sha256),
        ("ground_truth.car_root_cid", model.ground_truth.car_root_cid, spec.car_root_cid),
        ("ground_truth.source_commit", model.ground_truth.source_commit, spec.source_commit),
        (
            "ground_truth.slots_file_name",
            model.ground_truth.slots_file_name,
            spec.slots_file_name,
        ),
        (
            "ground_truth.predecessor_boundary_slot",
            model.ground_truth.predecessor_boundary_slot,
            spec.predecessor_boundary_slot,
        ),
        ("ground_truth.produced_blocks", model.ground_truth.produced_blocks, spec.produced_blocks),
        ("ground_truth.skipped_slots", model.ground_truth.skipped_slots, spec.skipped_slots),
    )
    for name, configured, pinned in checks:
        if configured != pinned:
            mismatches.append(f"{name}: config says {configured!r}, this build pins {pinned!r}")
    if mismatches:
        raise AuditError(
            "Configuration disagrees with the pinned ground-truth specification. The "
            "pinned values are authoritative; restating them wrongly cannot change them. "
            + "; ".join(mismatches)
        )


async def build_findings(
    *,
    tally: ClassificationTally,
    ground_truth: GroundTruth,
    collections: Sequence[ProviderCollection],
    clients: Mapping[str, AuditRpcClient],
    evidence: EvidenceStore,
) -> tuple[tuple[BlockFinding, ...], list[IndeterminateMatter]]:
    """Turn candidate holes into findings, or into honest indeterminate matters."""

    by_name = {collection.provider: collection for collection in collections}
    findings: list[BlockFinding] = []
    indeterminate: list[IndeterminateMatter] = []

    for outcome in tally.candidate_holes:
        slot = outcome.slot
        header = ground_truth.header_for(slot)
        for provider, verdict in outcome.verdicts.items():
            if verdict is not Verdict.PROVIDER_HOLE:
                continue
            collection = by_name[provider]
            range_response = collection.range_response_for(slot)
            direct = await clients[provider].get_block(slot)
            refs: dict[str, EvidenceRef] = {"direct_response": direct.raw_ref}
            if range_response is not None:
                refs["range_response"] = range_response.raw
                refs["range_request"] = range_response.request
            refs["direct_request"] = direct.request_ref

            peers = [
                name
                for name, state in outcome.provider_states.items()
                if name != provider and state is ProviderSlotState.PRESENT
            ]
            for peer in peers:
                peer_call = await clients[peer].get_block(slot)
                refs["peer_response"] = peer_call.raw_ref
                break

            confirmed, absence_detail, basis = confirms_absence(direct)
            if confirmed and basis == "null":
                # A null is not retried by the transport, so a single one is a
                # single unreplicated observation. Re-read before founding a
                # conclusive finding on it. In-band only; see the note on
                # NULL_CONFIRMATION_READS for what that cannot establish.
                second = await clients[provider].get_block(slot)
                refs["direct_response_confirmation"] = second.raw_ref
                again, second_detail, second_basis = confirms_absence(second)
                if not again:
                    confirmed = False
                    absence_detail = (
                        "the first direct read returned null but a confirming "
                        f"re-read did not agree ({second_detail}); a single "
                        "unreplicated null is not evidence that the provider lacks "
                        "the block"
                    )
                else:
                    absence_detail = (
                        f"{absence_detail}, and a confirming re-read against the "
                        f"same endpoint agreed ({second_basis}). Both reads are "
                        "in-band, so this rules out a transient miss but not an "
                        "endpoint that consistently returns null for a slot it holds"
                    )
            if not confirmed:
                indeterminate.append(
                    IndeterminateMatter(
                        slot=slot,
                        subject=f"provider_hole:{provider}",
                        reason=absence_detail,
                        evidence=tuple(refs.values()),
                    )
                )
                continue

            if header is None:
                indeterminate.append(
                    IndeterminateMatter(
                        slot=slot,
                        subject=f"provider_hole:{provider}",
                        reason=(
                            "the ground-truth header for this slot could not be retrieved or "
                            "derived, so no conclusive PROVIDER_HOLE may be emitted"
                        ),
                        evidence=tuple(refs.values()),
                    )
                )
                continue
            refs["ground_truth_header"] = evidence.record_json_artifact(
                f"ground-truth-header-{slot}.json", header.to_payload()
            )
            parent_header = ground_truth.header_for(header.parent_slot)
            parent_hash, parent_source = _parent_hash_for(ground_truth, header)
            if parent_header is not None:
                refs["parent_response"] = evidence.record_json_artifact(
                    f"ground-truth-parent-{slot}.json", parent_header.to_payload()
                )
            elif (
                ground_truth.boundary is not None
                and header.parent_slot == ground_truth.boundary.slot
            ):
                # The parent is outside the archive, so what is attached is the
                # boundary evidence and its provenance rather than a derived row.
                refs["parent_response"] = evidence.record_json_artifact(
                    f"ground-truth-boundary-{slot}.json",
                    ground_truth.boundary.to_payload(),
                )
            if parent_hash is None:
                # BlockFinding refuses a null previousBlockhash and says to record
                # an indeterminate matter instead; nothing did, because before the
                # node shape was measured the field was never null. It can be now:
                # the epoch's first block has its parent outside the archive, and
                # with no boundary evidence there is no hash to state. Inventing
                # one, or emitting a finding without it, are both worse than
                # saying the position cannot be concluded.
                indeterminate.append(
                    IndeterminateMatter(
                        slot=slot,
                        subject=f"provider_hole:{provider}",
                        reason=(
                            f"slot {slot} is the first produced block of the epoch and its "
                            f"parent {header.parent_slot} lies outside this archive; no "
                            "boundary evidence was supplied, so the header has no "
                            "previousBlockhash and no conclusive finding may be emitted"
                        ),
                        evidence=tuple(refs.values()),
                    )
                )
                continue
            inference = (
                "ground truth derived from the verified Old Faithful CAR shows a produced "
                f"block at slot {slot}"
            )
            if peers:
                inference += f"; peer provider(s) {', '.join(sorted(peers))} returned it"
            inference += (
                f"; {provider} successfully enumerated the range containing slot {slot} "
                f"and omitted it, and {absence_detail}"
            )
            findings.append(
                BlockFinding(
                    slot=slot,
                    provider=provider,
                    verdict=Verdict.PROVIDER_HOLE,
                    blockhash=header.blockhash,
                    previous_blockhash=parent_hash,
                    parent_slot=header.parent_slot,
                    source=parent_source,
                    inference=inference,
                    evidence=refs,
                    corroborating_providers=tuple(sorted(peers)),
                )
            )

    for outcome in tally.conflicts:
        for provider, verdict in outcome.verdicts.items():
            if verdict is Verdict.GROUND_TRUTH_CONFLICT:
                collection = by_name[provider]
                range_response = collection.range_response_for(outcome.slot)
                indeterminate.append(
                    IndeterminateMatter(
                        slot=outcome.slot,
                        subject=f"ground_truth_conflict:{provider}",
                        reason=(
                            f"{provider} returned a block at slot {outcome.slot} but the "
                            "anchor classifies that position as skipped"
                        ),
                        evidence=() if range_response is None else (range_response.raw,),
                    )
                )
    return tuple(findings), indeterminate


def _parent_hash_for(
    ground_truth: GroundTruth, header: GroundTruthHeader
) -> tuple[str | None, str]:
    """The header's previousBlockhash and an honest name for where it came from.

    A block whose parent is outside the archive has no previousBlockhash in the
    archive. When boundary evidence supplies one, the value is usable and the
    source has to say so: attributing a bundle's hash to the CAR would put a
    correct value behind a wrong provenance, which is the failure mode this tool
    is built to refuse everywhere else.
    """

    source = "old_faithful_car_derived_ground_truth"
    if header.previous_blockhash is not None:
        return header.previous_blockhash, source
    boundary = ground_truth.boundary
    if boundary is not None and boundary.slot == header.parent_slot:
        # **Which archive, not merely which category.** This value is derived
        # either way -- but derived from a *different* archive, and a record that
        # cannot separate "derived from epoch 99's bytes" from "derived from this
        # one" is the conflation the boundary machinery exists to prevent,
        # arriving in the one artifact that outlives the run. The archive is
        # named by the root its publisher published, which is what the walk was
        # anchored at.
        return boundary.blockhash, (
            f"{source}+boundary_evidence:{boundary.origin}"
            f":{boundary.artifact_name}@{boundary.artifact_root_cid}"
        )
    return None, source


def _validate_continuity(
    *,
    ground_truth: GroundTruth,
    provider_headers: Mapping[str, Mapping[int, BlockHeader]],
    population: Sequence[int],
    population_name: str,
) -> tuple[ContinuityResult, ...]:
    """Validate the anchor's own chain, then each provider's headers against it."""

    anchor_headers: dict[int, BlockHeader] = {}
    for slot, header in ground_truth.headers.items():
        anchor_headers[slot] = BlockHeader(
            slot=header.slot,
            blockhash=header.blockhash,
            previous_blockhash=header.previous_blockhash,
            parent_slot=header.parent_slot,
            source="ground_truth",
            evidence=ground_truth.evidence_refs,
        )
    boundary = ground_truth.boundary
    if boundary is not None:
        # The boundary is a reference point, not a link of its own: it exists so a
        # provider's previousBlockhash at the epoch's first block has something
        # independent to be checked against. Its own parent is outside every
        # archive in play, so it states no previousBlockhash.
        anchor_headers[boundary.slot] = BlockHeader(
            slot=boundary.slot,
            blockhash=boundary.blockhash,
            previous_blockhash=None,
            parent_slot=max(boundary.slot - 1, 0),
            source=f"boundary_evidence:{boundary.origin}",
            evidence=ground_truth.evidence_refs,
        )
    expected_parents = {
        slot: header.parent_slot for slot, header in ground_truth.headers.items()
    }

    results = [
        validate_hash_links(
            anchor_headers,
            population=sorted(ground_truth.headers),
            population_name=f"anchor_chain::{population_name}",
        )
    ]
    for provider, headers in sorted(provider_headers.items()):
        merged = dict(anchor_headers)
        merged.update(headers)
        results.append(
            validate_hash_links(
                merged,
                population=[slot for slot in population if slot in headers],
                population_name=f"provider_chain:{provider}::{population_name}",
                expected_parents=expected_parents,
            )
        )
    return tuple(results)


def _build_agreements(
    *,
    tally: ClassificationTally,
    collections: Sequence[ProviderCollection],
    denominator_policy: str,
) -> tuple[tuple[ProviderAgreement, ...], CombinedInferenceAgreement]:
    agreements: list[ProviderAgreement] = []
    for collection in collections:
        name = collection.provider
        classification_hits, classification_total = tally.provider_classification[name]
        indeterminate = tally.verdict_counts[name][Verdict.INDETERMINATE.value]
        agreements.append(
            ProviderAgreement(
                provider=name,
                classification_numerator=classification_hits,
                classification_denominator=classification_total,
                covered_positions=tally.provider_coverage[name],
                scheduled_positions=tally.scheduled_positions,
                indeterminate_count=indeterminate,
                denominator_policy=denominator_policy,
            )
        )
    hits, total = tally.combined_agreement
    combined = CombinedInferenceAgreement(
        numerator=hits,
        denominator=total,
        indeterminate_count=tally.inference_counts[ExistenceInference.INDETERMINATE.value],
        denominator_policy=denominator_policy,
    )
    return tuple(agreements), combined


def build_findings_denominators(
    *,
    resolved: ResolvedEpochAuditConfig,
    spec: EpochGroundTruthSpec,
    collections: Sequence[ProviderCollection],
    tally: ClassificationTally,
    tiling_by_provider: Mapping[str, tuple[str, ...]],
) -> tuple[tuple[FindingsDenominator, ...], tuple[str, ...]]:
    """The records and their defects, built once so both the assessment and the
    run's own payload read the same figures rather than each deriving them."""

    by_provider = {item.provider: item for item in collections}
    denominators: list[FindingsDenominator] = []
    denominator_defects: list[str] = []
    # Iterating the RESOLVED providers, not the records. Quantifying over records
    # would let a provider that produced no collection pass by absence -- it
    # contributes no inconsistency because it contributes nothing -- and a vacuous
    # pass here is an affirmative claim about a provider nobody heard from.
    #
    # **No path reaches that state today, and the change that opens it is
    # nameable.** `collect_provider` either returns a collection or raises the
    # whole run, so a configured provider always has a record. The trigger is a
    # "continue on total provider failure" path: on a two-hour run issuing 72,000
    # calls, not losing the entire pass because one endpoint died is exactly the
    # change someone will reasonably want. The day it lands, a configured provider
    # can reach this gate with no record, and the run would report NO_FINDINGS
    # measured over one provider while naming two. This loop is what stands
    # between that change and that artifact -- which is why it is written as a
    # named trigger rather than as defence against something that cannot happen.
    for provider in resolved.providers:
        collection = by_provider.get(provider.name)
        if collection is None:
            denominator_defects.append(
                f"{provider.name}: configured but produced no collection, so "
                "there is nothing 'no findings' was measured over"
            )
            continue
        record = findings_denominator(
            collection,
            first_slot=spec.first_slot,
            last_slot=spec.last_slot,
            asked_in_full=not tiling_by_provider.get(provider.name, ()),
            indeterminate_positions=tally.provider_indeterminate_covered.get(
                provider.name, 0
            ),
        )
        denominators.append(record)
        # A third, independently accumulated figure: `classify_epoch` counted
        # covered positions one at a time while walking the epoch. Holding the
        # clipped width sum against it turns a duplicate into a cross-check, and
        # is what `basis` is asserting when it says these are answered positions.
        counted = tally.provider_coverage.get(provider.name)
        if counted is not None and counted != record.answered_positions:
            denominator_defects.append(
                f"{provider.name}: {record.answered_positions} answered by range "
                f"arithmetic but {counted} counted position by position"
            )
        if not record.consistent:
            denominator_defects.append(
                f"{provider.name}: {record.answered_positions} answered + "
                f"{record.unanswered_positions} unanswered != "
                f"{record.scheduled_positions} scheduled"
            )
    return tuple(denominators), tuple(denominator_defects)


def build_assessment(
    *,
    resolved: ResolvedEpochAuditConfig,
    spec: EpochGroundTruthSpec,
    ground_truth: GroundTruth,
    tally: ClassificationTally,
    findings: Sequence[BlockFinding],
    continuity: Sequence[ContinuityResult],
    request_stats: Sequence[RequestStats],
    collections: Sequence[ProviderCollection],
    controls: Sequence[NegativeControlResult],
    provider_agreements: Sequence[ProviderAgreement],
    combined_agreement: CombinedInferenceAgreement,
    evidence: EvidenceStore,
    provenance: ToolProvenance,
    frozen_inference: EvidenceRef,
    performed: PerformedPasses = ALL_PASSES_PERFORMED,
) -> InstrumentAssessment:
    """Build the one assessment object the conclusion and summary both consume.

    ``performed`` says which passes produced input. Gates whose input was never
    produced report ``NOT_EVALUATED`` rather than guessing from an empty
    sequence -- see :class:`~slot_audit.assessment.PerformedPasses` for why the
    two tests give opposite answers on a clean run.
    """

    thresholds = resolved.config.thresholds
    gates: list[Gate] = []
    control_by_id = {control.control_id: control for control in controls}

    for gate_id, control_id, title in (
        (
            "negative_control_provider_hole",
            "removed_known_block",
            "Removing a known block yields PROVIDER_HOLE, not PROTOCOL_SKIPPED",
        ),
        (
            "negative_control_previous_blockhash",
            "corrupted_previous_blockhash",
            "A corrupted previousBlockhash surfaces as PREVIOUS_BLOCKHASH_MISMATCH",
        ),
    ):
        control = control_by_id.get(control_id)
        if control is None:
            gates.append(
                build_gate(
                    gate_id,
                    title,
                    passed=False,
                    detail=f"negative control {control_id!r} was not run",
                )
            )
        else:
            gates.append(
                build_gate(
                    gate_id,
                    title,
                    passed=control.detected,
                    detail=control.detail,
                    evidence=control.evidence,
                    metrics={
                        key: str(value) for key, value in sorted(control.observed.items())
                    },
                )
            )

    constants = spec.provenance
    gates.append(
        build_gate(
            "ground_truth_constants_provenance",
            "The pinned constants trace to an authority",
            passed=constants.verified_against_archive,
            detail=(
                f"source: {constants.source}. {constants.note}"
                if not constants.verified_against_archive
                else f"verified; source: {constants.source}"
            ),
            metrics={
                "source": constants.source,
                "verified_against_archive": str(constants.verified_against_archive),
                # What a reader can re-perform, and what they cannot. A run that
                # concludes on constants nobody downstream can check should say
                # so in the gate rather than only in a note.
                "constants_classified": str(len(constants.constants)),
                "constants_not_reproducible_by_a_reader": ", ".join(
                    sorted(
                        constant.name
                        for constant in constants.constants
                        if constant.provenance_class == MEASURED_ARTIFACT_FACT
                    )
                )
                or "none",
                "car_sha256": spec.car_sha256,
                "produced_blocks": str(spec.produced_blocks),
            },
        )
    )

    binding_failures = [f"{step.step}: {step.detail}" for step in ground_truth.failures]
    gates.append(
        build_gate(
            "ground_truth_provenance_binding",
            "Ground truth is bound to the pinned Old Faithful archive",
            passed=ground_truth.verified,
            detail=(
                "every link of the trust chain passed"
                if ground_truth.verified
                else "; ".join(binding_failures)
            ),
            evidence=ground_truth.evidence_refs,
            metrics={
                "car_sha256_expected": spec.car_sha256,
                "car_sha256_observed": str(ground_truth.car_sha256),
                "car_root_cid": spec.car_root_cid,
                "extractor_commit": ground_truth.extractor.source_commit,
                "extractor": ground_truth.extractor.name,
            },
        )
    )

    coverage_ok = (
        ground_truth.verified
        and ground_truth.produced_count == spec.produced_blocks
        and ground_truth.skipped_count == spec.skipped_slots
        and tally.ground_truth_unknown == 0
    )
    gates.append(
        build_gate(
            "ground_truth_full_epoch_coverage",
            "Ground truth covers every scheduled position of the epoch",
            passed=coverage_ok,
            detail=(
                f"derived {ground_truth.produced_count} produced and "
                f"{ground_truth.skipped_count} skipped positions across "
                f"{spec.scheduled_slot_positions} scheduled positions"
            ),
            evidence=ground_truth.evidence_refs,
            metrics={
                "produced_expected": str(spec.produced_blocks),
                "produced_derived": str(ground_truth.produced_count),
                "skipped_expected": str(spec.skipped_slots),
                "skipped_derived": str(ground_truth.skipped_count),
                "positions_without_ground_truth": str(tally.ground_truth_unknown),
                "filtered_predecessor_rows": str(ground_truth.filtered_predecessor_rows),
            },
        )
    )

    # The boundary is a separate question from the epoch's own completeness, and
    # it is asked separately. An archive of one epoch cannot contain the block
    # before it; requiring it to used to make a correct archive fail, and the
    # failure named the wrong thing.
    boundary = ground_truth.boundary
    first_produced = min(ground_truth.headers) if ground_truth.headers else None
    boundary_ok = (
        boundary is not None
        and boundary.slot == spec.predecessor_boundary_slot
        and first_produced is not None
        and ground_truth.headers[first_produced].parent_slot == boundary.slot
    )
    if boundary is None:
        boundary_detail = (
            f"boundary unavailable: no evidence was supplied for slot "
            f"{spec.predecessor_boundary_slot}, which lies outside the archive for "
            f"epoch {spec.epoch}. The first hash link of the epoch is unverifiable "
            f"and no predecessor was invented in its place."
        )
    elif not boundary_ok:
        boundary_detail = (
            f"boundary evidence is for slot {boundary.slot} from {boundary.origin}, "
            f"which is not the parent of the epoch's first produced block"
        )
    else:
        boundary_detail = (
            f"slot {boundary.slot} blockhash {boundary.blockhash} from "
            f"{boundary.origin}, read from {boundary.artifact_name} "
            f"(root {boundary.artifact_root_cid[:16]}...)"
        )
    gates.append(
        build_gate(
            "boundary_parent_verified",
            "The hash of the block before the epoch comes from evidence outside it",
            passed=boundary_ok,
            detail=boundary_detail,
            # **A missing bundle is a FAIL and never NOT_EVALUATED**, and this
            # is the first place the third status could be misapplied.
            # NOT_EVALUATED is for a gate whose input was never produced because
            # an earlier decision made producing it moot -- the budget gate on a
            # run that issued no requests. An absent boundary is not that: the
            # input was *required* and is missing, and the run claims a hash link
            # at every produced block including the first. A gate that went
            # unevaluated here would let a run conclude having never examined the
            # boundary, which is the vacuity `03d1b52` closed, reopened in a new
            # gate.
            evaluated=True,
            evidence=ground_truth.evidence_refs,
            metrics={
                "boundary_available": str(boundary is not None),
                "boundary_slot": str(spec.predecessor_boundary_slot),
                "boundary_origin": "none" if boundary is None else boundary.origin,
                "boundary_artifact": (
                    "none" if boundary is None else boundary.artifact_name
                ),
                "boundary_artifact_root_cid": (
                    "none" if boundary is None else boundary.artifact_root_cid
                ),
                "boundary_bundle_sha256": (
                    "none" if boundary is None else str(boundary.bundle_sha256)
                ),
            },
        )
    )

    minimum = thresholds.minimum_provider_agreement
    agreement_metrics: dict[str, str] = {}
    agreement_ok = bool(provider_agreements)
    for agreement in provider_agreements:
        classification = agreement.classification_rate
        agreement_metrics[f"{agreement.provider}.classification_agreement"] = format_rate(
            classification
        )
        agreement_metrics[f"{agreement.provider}.classification_numerator"] = str(
            agreement.classification_numerator
        )
        agreement_metrics[f"{agreement.provider}.classification_denominator"] = str(
            agreement.classification_denominator
        )
        agreement_metrics[f"{agreement.provider}.coverage_completeness"] = format_rate(
            agreement.coverage_rate
        )
        agreement_metrics[f"{agreement.provider}.covered_positions"] = str(
            agreement.covered_positions
        )
        agreement_metrics[f"{agreement.provider}.indeterminate"] = str(
            agreement.indeterminate_count
        )
        if not at_least(classification, minimum):
            agreement_ok = False
    agreement_metrics["combined_inference_agreement"] = format_rate(combined_agreement.rate)
    agreement_metrics["combined_inference_numerator"] = str(combined_agreement.numerator)
    agreement_metrics["combined_inference_denominator"] = str(combined_agreement.denominator)
    agreement_metrics["denominator_policy"] = combined_agreement.denominator_policy
    agreement_metrics["minimum_provider_agreement"] = str(minimum)
    gates.append(
        build_gate(
            "per_provider_agreement",
            "Each provider separately meets the configured minimum agreement",
            passed=agreement_ok,
            detail=(
                "; ".join(
                    f"{item.provider} classification agreement="
                    f"{format_percent(item.classification_rate)} "
                    f"({item.classification_numerator}/{item.classification_denominator}), "
                    f"coverage={format_percent(item.coverage_rate)} "
                    f"({item.covered_positions}/{item.scheduled_positions})"
                    for item in provider_agreements
                )
                or "no provider agreement could be computed"
            ),
            evidence=(frozen_inference,),
            metrics=agreement_metrics,
        )
    )

    # **Did this tool ask about every scheduled position?** A separate question
    # from whether the providers answered, and the only one of the six producers
    # of "the enumeration did not cover the epoch" that is a defect in the reader
    # rather than a fact about the world. See `L15`.
    tiling_by_provider = {
        collection.provider: collection.tiling_defects(
            first_slot=spec.first_slot, last_slot=spec.last_slot
        )
        for collection in collections
    }
    tiling_metrics: dict[str, str] = {}
    for name, defects in sorted(tiling_by_provider.items()):
        # Provider-prefixed, following `coverage_completeness`. A single
        # `tiling_completeness` averaged across providers would be a
        # cross-provider coverage figure wearing a new name, inside the gate
        # written to prevent exactly that -- the same move as
        # `combined_inference_denominator`, where laundering arrives in an
        # aggregate under an existing pattern's authority.
        tiling_metrics[f"{name}.tiling_defects"] = str(len(defects))
        tiling_metrics[f"{name}.tiles_the_epoch"] = str(not defects)
        if defects:
            tiling_metrics[f"{name}.first_defect"] = defects[0]
    gates.append(
        build_gate(
            "enumeration_tiling",
            "This tool asked each provider about every scheduled position exactly once",
            # ANY provider failing fails the gate. Not a rate and not an average:
            # one provider's ranges tiling correctly says nothing about another's,
            # and a figure that let them compensate would be the union `L15`
            # forbids.
            #
            # Conjoined with `performed.collection` because `any([])` is False and
            # would otherwise report a *pass* on a run that never enumerated
            # anything -- which `build_gate_in` refuses outright, correctly: a gate
            # that measured nothing has nothing to have passed.
            passed=performed.collection and not any(tiling_by_provider.values()),
            evaluated=performed.collection,
            detail=(
                "; ".join(
                    f"{name}: {len(defects)} defect(s), first: {defects[0]}"
                    for name, defects in sorted(tiling_by_provider.items())
                    if defects
                )
                or "every provider's requested ranges tile the epoch exactly"
            ),
            evidence=(frozen_inference,),
            metrics=tiling_metrics,
        )
    )

    # **What "no findings" was measured over.** `NO_FINDINGS` is the only good
    # outcome this instrument produces; everything else fails toward a refusal that
    # stops the audit conspicuously. A defect here makes the audit look successful,
    # and nobody investigates a clean bill.
    denominators, denominator_defects = build_findings_denominators(
        resolved=resolved,
        spec=spec,
        collections=collections,
        tally=tally,
        tiling_by_provider=tiling_by_provider,
    )
    denominator_metrics: dict[str, str] = {}
    for record in denominators:
        # Provider-prefixed, and there is deliberately no aggregate key: a single
        # figure across providers would be the cross-provider union `L15` forbids,
        # in the gate that exists to make coverage legible.
        name = record.provider
        denominator_metrics[f"{name}.findings_scheduled"] = str(record.scheduled_positions)
        denominator_metrics[f"{name}.findings_answered"] = str(record.answered_positions)
        denominator_metrics[f"{name}.findings_unanswered"] = str(record.unanswered_positions)
        denominator_metrics[f"{name}.findings_indeterminate"] = str(
            record.indeterminate_positions
        )
        denominator_metrics[f"{name}.findings_adjudicated"] = str(
            record.adjudicated_positions
        )
        denominator_metrics[f"{name}.findings_asked_in_full"] = str(record.asked_in_full)
        denominator_metrics[f"{name}.findings_basis"] = record.basis
    gates.append(
        build_gate(
            "findings_denominator_stated",
            "Every provider's findings are stated against a counted denominator",
            # `asked_in_full` is deliberately NOT in this predicate.
            # `enumeration_tiling` already skips finding construction on a defect,
            # so it is true by construction here; requiring it again would be a
            # second guard on one condition with the second unobservable.
            # `bool(denominators)` is the house form, as at `classify_epoch`'s
            # `bool(states) and all(...)`. Without it a run with no configured
            # provider PASSES with the detail "no provider was configured" --
            # walking around the same principle `build_gate_in` enforces, that a
            # gate which measured nothing has nothing to have passed.
            passed=performed.collection
            and bool(denominators)
            and not denominator_defects,
            evaluated=performed.collection,
            detail=(
                "; ".join(denominator_defects)
                or "; ".join(
                    f"{item.provider}: {item.answered_positions} answered, "
                    f"{item.unanswered_positions} unanswered of "
                    f"{item.scheduled_positions}"
                    for item in denominators
                )
                or "no provider was configured"
            ),
            evidence=(frozen_inference,),
            metrics=denominator_metrics,
        )
    )

    indeterminate_rate = exact_rate(
        tally.indeterminate_positions, spec.scheduled_slot_positions
    )
    indeterminate_ok = within_threshold(
        indeterminate_rate, thresholds.indeterminate_threshold
    )
    gates.append(
        build_gate(
            "indeterminate_threshold",
            "Indeterminate positions stay within the configured threshold",
            passed=indeterminate_ok,
            detail=(
                f"{tally.indeterminate_positions}/{spec.scheduled_slot_positions} positions "
                f"({format_percent(indeterminate_rate)}) are indeterminate against a "
                f"threshold of {thresholds.indeterminate_threshold}"
            ),
            metrics={
                "numerator": str(tally.indeterminate_positions),
                "denominator": str(spec.scheduled_slot_positions),
                "rate": format_rate(indeterminate_rate),
                "threshold": str(thresholds.indeterminate_threshold),
                "denominator_policy": thresholds.denominator_policy,
            },
        )
    )

    starved = [
        f"{item.provider} ({item.attempts}/{item.budget_limit})"
        for item in request_stats
        if item.budget_exhausted
    ]
    gates.append(
        build_gate(
            "request_budget_respected",
            "No provider's configured request budget was exhausted",
            passed=not starved and performed.collection,
            evaluated=performed.collection,
            detail=(
                f"{len(starved)} provider(s) exhausted the configured budget"
                if starved
                else "every provider completed its collection inside the budget"
                if performed.collection
                else "not evaluated: no collection pass was performed, so no "
                "request was issued and no budget could be spent"
            ),
            metrics={
                "exhausted": ", ".join(starved) or "none",
                "attempts": ", ".join(
                    f"{item.provider}={item.attempts}" for item in request_stats
                )
                or "none",
                "budget_limit": ", ".join(
                    f"{item.provider}={item.budget_limit}" for item in request_stats
                )
                or "none",
                # A replay that chunked differently would issue a different
                # number of calls against the same budget, so this is compared
                # rather than merely printed: replay diffs every gate metric it
                # has not explicitly declared volatile.
                "getblocks_positions_per_call": ", ".join(
                    f"{item.provider}={item.getblocks_positions_per_call}"
                    for item in sorted(request_stats, key=lambda item: item.provider)
                )
                or "none",
            },
        )
    )

    fingerprints = {provider.endpoint_fingerprint for provider in resolved.providers}
    hosts = {provider.host_fingerprint for provider in resolved.providers}
    anchor_fingerprint = resolved.anchor_endpoint_fingerprint
    distinct_ok = (
        len(fingerprints) == len(resolved.providers)
        and len(hosts) == len(resolved.providers)
        and (anchor_fingerprint is None or anchor_fingerprint not in fingerprints)
    )
    gates.append(
        build_gate(
            "distinct_endpoints",
            "The two providers, and the anchor, are genuinely distinct sources",
            passed=distinct_ok,
            detail=(
                f"{len(fingerprints)} distinct endpoint fingerprint(s) and {len(hosts)} "
                f"distinct host fingerprint(s) across {len(resolved.providers)} providers"
            ),
            metrics={
                **{
                    f"{provider.name}.endpoint_fingerprint": provider.endpoint_fingerprint
                    for provider in resolved.providers
                },
                **{
                    f"{provider.name}.host_fingerprint": provider.host_fingerprint
                    for provider in resolved.providers
                },
                "anchor.endpoint_fingerprint": str(anchor_fingerprint),
            },
        )
    )

    incomplete = [finding for finding in findings if not finding.complete]
    null_fields = [
        finding
        for finding in findings
        if not (finding.blockhash and finding.previous_blockhash and finding.source)
    ]
    evidence_ok = not incomplete and not null_fields
    # Zero findings is a PASS when the pass that produces findings ran: it is
    # the answer "nothing diverged". It is NOT_EVALUATED only when that pass did
    # not run. Deciding this from `len(findings) == 0` would mark a clean
    # complete enumeration unevaluated and block it on its own success.
    gates.append(
        build_gate(
            "finding_evidence_completeness",
            "Every conclusive finding carries the evidence needed to re-perform it",
            passed=evidence_ok and performed.findings,
            evaluated=performed.findings,
            detail=(
                f"{len(findings)} conclusive finding(s); "
                f"{len(incomplete)} missing required evidence; "
                f"{len(null_fields)} with a null header field"
                if performed.findings
                else "not evaluated: no finding-construction pass was performed, "
                "so there is no finding whose evidence could be incomplete"
            ),
            metrics={
                "findings": str(len(findings)),
                "incomplete": str(len(incomplete)),
                "required_evidence": ", ".join(REQUIRED_FINDING_EVIDENCE),
                **{
                    f"slot_{finding.slot}.missing": ", ".join(finding.missing_evidence)
                    for finding in incomplete
                },
            },
        )
    )

    integrity_failures: list[str] = []
    for relative, ref in sorted(evidence.entries.items()):
        path = evidence.root / relative
        if not path.is_file():
            integrity_failures.append(f"missing {relative}")
            continue
        data = path.read_bytes()
        from .evidence import sha256_hex

        if sha256_hex(data) != ref.sha256 or len(data) != ref.byte_length:
            integrity_failures.append(f"modified {relative}")
    declared = set(evidence.entries)
    from .evidence import PROVENANCE_NAME

    on_disk = {
        path.relative_to(evidence.root).as_posix()
        for path in evidence.root.rglob("*")
        if path.is_file()
    }
    # Shard manifests carry the structure rather than being listed by it: the
    # root manifest records each one by digest in its shards array. Neither they
    # nor the root manifest itself are unmanifested intruders.
    unexpected = sorted(
        on_disk - declared - evidence.structural_paths - {PROVENANCE_NAME}
    )
    provenance_ok = provenance.package_version and provenance.run_started_at
    manifest_ok = not integrity_failures and not unexpected and bool(provenance_ok)
    gates.append(
        build_gate(
            "manifest_provenance_completeness",
            "Evidence is complete, unmodified and fully attributed",
            passed=manifest_ok,
            detail=(
                f"{len(declared)} manifested artifact(s); "
                f"{len(integrity_failures)} integrity failure(s); "
                f"{len(unexpected)} unexpected file(s)"
            ),
            metrics={
                "manifested_entries": str(len(declared)),
                "integrity_failures": ", ".join(integrity_failures) or "none",
                "unexpected_files": ", ".join(unexpected) or "none",
                "package_version": provenance.package_version,
                "source_tree_sha256": provenance.source_tree_sha256,
                "python_version": provenance.python_version,
                "resolved_config_sha256": provenance.resolved_config_sha256,
                "run_started_at": provenance.run_started_at,
            },
        )
    )

    # Materiality. Previously this configured value was validated, echoed and
    # printed but never consumed, which invited a reader to assume the numbers
    # below had been weighed against it. They now are.
    materiality = thresholds.materiality_threshold
    finding_rate = exact_rate(len(findings), spec.scheduled_slot_positions)
    material_reasons: list[str] = []
    if finding_rate is not None and not within_threshold(finding_rate, materiality):
        material_reasons.append(
            f"{len(findings)} finding(s) over {spec.scheduled_slot_positions} "
            f"scheduled positions ({format_percent(finding_rate)}) exceeds the "
            f"materiality threshold {materiality}"
        )
    gates.append(
        build_gate(
            "materiality_assessment",
            "Observed discrepancies weighed against the configured materiality",
            passed=not material_reasons,
            detail=(
                "; ".join(material_reasons)
                if material_reasons
                else (
                    f"nothing observed exceeds the materiality threshold "
                    f"{materiality}; weighed against "
                    f"{spec.scheduled_slot_positions} SCHEDULED positions, which "
                    "is not any provider's answered coverage -- see "
                    "findings_denominator_stated for what each provider actually "
                    "answered"
                )
            ),
            mandatory=False,
            metrics={
                "materiality_threshold": str(materiality),
                "finding_count": str(len(findings)),
                "finding_rate": format_rate(finding_rate),
                # **Named, because this rate has an epoch-wide denominator and
                # every other coverage figure in this artifact is per provider.**
                # It is not an `L15` violation -- it does not union anyone's
                # coverage, it divides by the epoch's own scheduled count -- but a
                # reader meeting a bare percentage beside per-provider
                # denominators would reasonably assume they share a basis. Saying
                # which denominator was used is the whole remedy; switching it
                # silently to a coverage figure would be the defect.
                "finding_rate_denominator": "scheduled_slot_positions",
                "material": str(bool(material_reasons)),
            },
        )
    )

    chain_failures = [
        result for result in continuity if not (result.clean or result.vacuous)
    ]
    vacuous = [result for result in continuity if result.vacuous]
    checked = sum(result.checked for result in continuity)
    # Zero links checked was a PASS, with a detail saying "this gate establishes
    # nothing" -- a gate approving of a measurement it admitted it had not made.
    # The condition is read off the pass, not off the link count: a link has
    # nothing to be consistent with until an anchor exists, and when one does
    # exist the anchor's own chain is always validated, so the two are the same
    # fact stated at different distances from the cause. This gate is advisory,
    # so nothing about what blocks a run changes here.
    gates.append(
        build_gate(
            "hash_link_continuity",
            "Validated hash links are consistent with the anchor",
            passed=not chain_failures and performed.hash_link_validation,
            evaluated=performed.hash_link_validation,
            detail=(
                "; ".join(
                    f"{result.population}: {sorted(result.outcomes)}"
                    for result in chain_failures
                )
                or (
                    f"all {checked} validated link(s) matched"
                    if performed.hash_link_validation
                    else "not evaluated: the anchor never verified, so no link "
                    "had anything to be consistent or inconsistent with"
                )
            ),
            mandatory=False,
            metrics={
                "links_checked": str(checked),
                "vacuous_populations": ", ".join(item.population for item in vacuous)
                or "none",
                **{
                    result.population: (
                        f"{result.checked} checked, {len(result.mismatches)} mismatched"
                    )
                    for result in continuity
                },
            },
        )
    )
    return InstrumentAssessment(gates=tuple(gates))


__all__ = [
    "DEFAULT_EVIDENCE_SHARD_SLOTS",
    "DEFAULT_GETBLOCKS_CHUNK",
    "NOT_COLLECTED_ANCHOR_UNVERIFIED",
    "REQUIRED_FINDING_EVIDENCE",
    "SLOT_ABSENT_RPC_CODES",
    "AuditError",
    "AuditRun",
    "BlockFinding",
    "ClassificationTally",
    "PositionOutcome",
    "IndeterminateMatter",
    "NegativeControlResult",
    "ProviderCollection",
    "RangeResponse",
    "RequestStats",
    "SlotOutcome",
    "build_assessment",
    "build_findings",
    "classify_epoch",
    "classify_position",
    "collect_provider",
    "confirms_absence",
    "freeze_provider_inference",
    "run_epoch_audit",
]
