"""A tiny, budgeted live probe of the endpoints an audit would use.

The audit's most load-bearing piece of domain knowledge is
:mod:`slot_audit.solana_codes`: which JSON-RPC error code denies that a block
exists, which is transient, which describes a retention window. That table was
transcribed from upstream source and has never been checked against a live node
from this repository. Until it is, every conclusion the audit reaches rests on a
reading of an enum.

This module closes as much of that gap as is honestly closable, and no more.

**What it does.** It sends a handful of calls -- six per endpoint -- each
declared in advance with the set of answers the table says it may produce. A
probe that gets one of those answers *confirms* something, and what it confirms
is recorded against the fingerprint of the endpoint that answered. A probe that
gets anything else fails the run.

**What it deliberately does not do.** It never writes back to the codes table,
and no code path anywhere flips
:data:`slot_audit.solana_codes.TABLE_PROVENANCE.verified_against_live_endpoint`.
Two endpoints answering as expected is a fact about two endpoints. Generalising
it to "Solana" would need a population this instrument does not have and has no
way to sample. The confirmation record is therefore keyed by endpoint
fingerprint by construction: there is no function here that returns confirmed
codes without saying whose they are.

**Fail-closed, specifically.** An answer outside a probe's declared admissible
set is a gate failure, not an interesting note. The audit's whole argument is
that a ``-32007`` means one particular thing; an endpoint that uses these codes
differently is one this instrument cannot reason about, and the useful moment to
discover that is now rather than in hour twenty of a 22-hour run.

**Nothing an endpoint says is copied into the report.** The report carries error
*codes*, a validated version string, and integers parsed under a strict pattern.
Provider-supplied prose stays where it belongs: in the retained response bytes,
which a reviewer can read directly. A new output channel is a new place for a
credential to escape, and the cheapest way to keep prose from leaking through
one is not to put prose in it.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .assessment import Gate, GateSpec, GateStatus, assert_gate_set, build_gate_in
from .config import EpochAuditConfig, ResolvedProvider
from .evidence import (
    EvidenceRef,
    EvidenceStore,
    ToolProvenance,
    build_provenance,
    canonical_json,
    sha256_hex,
    utc_now,
)
from .solana_codes import TABLE_PROVENANCE, RpcErrorCode, describe, is_retryable
from .transport import MAX_RETRIES, AuditRpcClient, RecordedCall


class PreflightError(RuntimeError):
    """The preflight cannot be performed as configured."""


#: The sentinel for "a successful result" in a probe's admissible set. A probe
#: may legitimately admit both a result and one or more error codes; the point
#: is that the set is declared in advance either way.
RESULT = "result"

#: The system program account: present on every Solana cluster, tiny, and owned
#: by nobody. Probing it means the only thing that can make the call fail is the
#: constraint under test, rather than the account's own existence.
SYSTEM_PROGRAM = "11111111111111111111111111111111"

#: Added to the endpoint's own finalized slot to build a slot it cannot have
#: reached. Roughly twelve years of slots, so no plausible clock skew or fork
#: choice closes the gap while the probe is in flight.
UNREACHABLE_SLOT_DISTANCE = 1_000_000_000

#: How many recent slots the enumeration probe covers when looking for a
#: position the endpoint says was skipped.
DEFAULT_PROBE_WINDOW_SLOTS = 256
MIN_PROBE_WINDOW_SLOTS = 8
MAX_PROBE_WINDOW_SLOTS = 5_000

#: The hard ceiling on attempts per endpoint. Not a default -- a maximum. A
#: preflight that needs more than this is not a preflight.
MAX_PREFLIGHT_ATTEMPTS = 32
#: The default leaves room above :data:`MIN_PREFLIGHT_ATTEMPTS` for the
#: transient faults a real endpoint has, without leaving room for a runaway.
DEFAULT_PREFLIGHT_ATTEMPTS = 16

#: Accepted shape for a version string before it is copied into the report.
#: Anything else is refused and recorded as refused, because the alternative is
#: pasting whatever an endpoint felt like sending into a document people read.
_VERSION_PATTERN = re.compile(r"^[0-9]{1,4}(?:\.[0-9]{1,6}){0,3}[A-Za-z0-9.+-]{0,32}$")

#: The one integer worth lifting out of a -32001 message. Nothing else from the
#: message is kept.
#:
#: Case-insensitive because on the wire the phrase begins a sentence. agave's
#: ``RpcCustomError::BlockCleanedUp`` formats "Block {slot} cleaned up, does not
#: exist on node. First available block: {n}", so a case-sensitive pattern read
#: every real mainnet -32001 as having said nothing at all -- and said so
#: quietly, since the field is descriptive and no gate reads it.
_FIRST_AVAILABLE_BLOCK = re.compile(
    r"first available block[^0-9]{0,16}([0-9]{1,20})", re.IGNORECASE
)


class NotPerformed:
    """Reasons a probe produced no observation. A fixed vocabulary, on purpose."""

    NO_ANSWER = "no_answer"
    BUDGET_EXHAUSTED = "budget_exhausted"
    PRECONDITION_MISSING = "precondition_missing"


@dataclass(frozen=True, slots=True)
class ProbeSpec:
    """One declared question, and the answers the codes table permits to it."""

    probe_id: str
    title: str
    method: str
    #: Error codes and/or :data:`RESULT`. Declared before the call is made, so
    #: "within the table" is a comparison rather than a judgement after the fact.
    admissible: frozenset[object]
    #: What observing each admissible outcome establishes -- about the endpoint
    #: that produced it, never about anything wider.
    confirms: Mapping[object, str]
    rationale: str
    #: ``True`` marks a probe built to *elicit* a retryable answer, so the
    #: transport will retry it to its ceiling every time it works as intended.
    #: Admitting a retryable code is not the same thing: the pinned-slot probe
    #: admits -32016 but a working endpoint never produces it, and counting
    #: those retries into the budget floor would demand headroom no honest run
    #: ever spends.
    elicits_retryable: bool = False
    #: ``False`` marks a probe whose admissible set is broad because the honest
    #: answer varies by endpoint. It still fails on anything outside that set,
    #: but it is descriptive rather than discriminating, and says so rather than
    #: borrowing credibility from the sharp probes beside it.
    discriminating: bool = True

    def __post_init__(self) -> None:
        if not self.admissible:
            raise PreflightError(f"probe {self.probe_id!r} admits nothing at all")
        unknown = [
            outcome
            for outcome in self.confirms
            if outcome not in self.admissible
        ]
        if unknown:
            raise PreflightError(
                f"probe {self.probe_id!r} claims to confirm something on "
                f"{unknown}, which it does not admit"
            )

    def to_payload(self) -> dict[str, object]:
        return {
            "probe_id": self.probe_id,
            "title": self.title,
            "method": self.method,
            "admissible": sorted(str(item) for item in self.admissible),
            "discriminating": self.discriminating,
            "rationale": self.rationale,
        }


PROBE_PLAN: tuple[ProbeSpec, ...] = (
    ProbeSpec(
        probe_id="endpoint_version",
        title="The endpoint identifies the software answering these probes",
        method="getVersion",
        admissible=frozenset({RESULT}),
        confirms={
            RESULT: (
                "this endpoint reported a node version, so every confirmation "
                "below is scoped to that version as well as to this endpoint"
            )
        },
        rationale=(
            "a code confirmation without the version that produced it is a "
            "claim with no shelf life"
        ),
    ),
    ProbeSpec(
        probe_id="finalized_slot",
        title="The endpoint reports a finalized slot",
        method="getSlot",
        admissible=frozenset({RESULT}),
        confirms={
            RESULT: "this endpoint serves finalized-commitment queries",
        },
        rationale=(
            "two later probes are constructed from this number; without it "
            "they cannot be built, and a probe that cannot be built is not one "
            "that quietly passes"
        ),
    ),
    ProbeSpec(
        probe_id="min_context_slot_enforced",
        title="The endpoint enforces minContextSlot rather than ignoring it",
        method="getAccountInfo",
        admissible=frozenset({int(RpcErrorCode.MIN_CONTEXT_SLOT_NOT_REACHED)}),
        confirms={
            int(RpcErrorCode.MIN_CONTEXT_SLOT_NOT_REACHED): (
                "this endpoint answers -32016 for a context slot it has not "
                "reached, which is what the token pass's require_exact_pinned_slot "
                "policy relies on to know it is reading state at the pinned slot "
                "and not at some later one"
            )
        },
        rationale=(
            "the token reconciliation is only meaningful at an exact historical "
            "slot. An endpoint that accepts minContextSlot and ignores it would "
            "return today's state and the audit would compare it against an "
            "epoch-100 supply, so a returned result here is a hard failure "
            "rather than a lenient pass"
        ),
        # Built to elicit -32016, which the table classifies retryable, so this
        # probe alone spends its retry ceiling on every healthy run.
        elicits_retryable=True,
    ),
    ProbeSpec(
        probe_id="recent_range_enumeration",
        title="The endpoint enumerates a recent slot range",
        method="getBlocks",
        admissible=frozenset({RESULT}),
        confirms={
            RESULT: (
                "this endpoint answers the range enumeration the audit's "
                "collection pass is built on"
            )
        },
        rationale=(
            "the next probe needs a position this endpoint itself says holds no "
            "block; asking it to enumerate is how one is found without assuming "
            "anything about the chain"
        ),
    ),
    ProbeSpec(
        probe_id="skipped_slot_denial",
        title="A position the endpoint omitted is denied with a denial code",
        method="getBlock",
        admissible=frozenset(
            {
                int(RpcErrorCode.SLOT_SKIPPED),
                int(RpcErrorCode.LONG_TERM_STORAGE_SLOT_SKIPPED),
            }
        ),
        confirms={
            int(RpcErrorCode.SLOT_SKIPPED): (
                "this endpoint answers -32007 for a position it omitted from an "
                "enumeration, matching the denial semantics the audit reads into "
                "that code"
            ),
            int(RpcErrorCode.LONG_TERM_STORAGE_SLOT_SKIPPED): (
                "this endpoint answers -32009 for a position it omitted from an "
                "enumeration, matching the denial semantics the audit reads into "
                "that code"
            ),
        },
        rationale=(
            "this is the single most consequential code in the tool: -32007 is "
            "what separates a protocol skip from a provider hole. An endpoint "
            "that returns a block here would be contradicting its own "
            "enumeration, which is the very shape the audit exists to detect and "
            "is not something a preflight may wave through"
        ),
    ),
    ProbeSpec(
        probe_id="configured_epoch_reach",
        title="The endpoint still holds the configured epoch",
        method="getBlock",
        admissible=frozenset(
            {
                RESULT,
                int(RpcErrorCode.BLOCK_CLEANED_UP),
                int(RpcErrorCode.SLOT_SKIPPED),
                int(RpcErrorCode.LONG_TERM_STORAGE_SLOT_SKIPPED),
            }
        ),
        confirms={
            RESULT: "this endpoint served a block from the configured epoch",
            int(RpcErrorCode.SLOT_SKIPPED): (
                "this endpoint reaches the configured epoch and states this "
                "position was skipped"
            ),
            int(RpcErrorCode.LONG_TERM_STORAGE_SLOT_SKIPPED): (
                "this endpoint reaches the configured epoch's long-term storage "
                "and states this position was skipped"
            ),
            int(RpcErrorCode.BLOCK_CLEANED_UP): (
                "this endpoint has pruned the configured epoch and cannot be "
                "audited over it"
            ),
        },
        rationale=(
            "an endpoint whose retention window starts after the configured "
            "epoch cannot answer the audit's questions at all. Six calls is a "
            "better place to learn that than hour twenty"
        ),
        # Broad by design: all four answers are things a real endpoint honestly
        # does. What it discriminates is handled by its own gate, not by this
        # flag.
        discriminating=False,
    ),
    ProbeSpec(
        probe_id="exact_pinned_slot_context",
        title="The endpoint serves account state at the configured pinned slot",
        method="getAccountInfo",
        admissible=frozenset(
            {RESULT, int(RpcErrorCode.MIN_CONTEXT_SLOT_NOT_REACHED)}
        ),
        confirms={
            RESULT: (
                "this endpoint answered one of the two calls the token pass "
                "makes, and reported the slot its answer was served at"
            ),
            int(RpcErrorCode.MIN_CONTEXT_SLOT_NOT_REACHED): (
                "this endpoint has not reached the configured pinned slot, so it "
                "cannot serve the token reconciliation at all"
            ),
        },
        rationale=(
            "the token reconciliation is only meaningful at an exact historical "
            "slot: the audit's mandatory exact_pinned_slot_support gate requires "
            "the response's context slot to *equal* the pinned slot. "
            "minContextSlot is a floor rather than a pin, and standard JSON-RPC "
            "has no as-of-historical-slot state query, so an ordinary endpoint "
            "answers at whatever slot its bank is on. Learning that here costs "
            "one call; learning it from the audit costs twenty-two hours and "
            "then concludes nothing. This probe asks the mint account exactly as "
            "the token pass asks it, rather than a cheaper stand-in, because "
            "what is under test is the context the real call comes back with"
        ),
    ),
)

PROBES_BY_ID: Mapping[str, ProbeSpec] = {probe.probe_id: probe for probe in PROBE_PLAN}


PREFLIGHT_GATE_REGISTRY: tuple[GateSpec, ...] = (
    GateSpec(
        "preflight_endpoint_reachable",
        "Every configured endpoint answered",
        True,
        "an endpoint that does not answer has not been checked, and an unchecked "
        "endpoint must never read as a checked one",
    ),
    GateSpec(
        "preflight_probe_plan_completed",
        "Every declared probe was performed against every endpoint",
        True,
        "a probe that could not be built or could not be sent establishes "
        "nothing; counting the plan as complete anyway is how a partial check "
        "becomes a claimed one",
    ),
    GateSpec(
        "preflight_observations_within_table",
        "Every answer fell inside the codes table's declared possibilities",
        True,
        "the audit's conclusions are readings of these codes; an endpoint that "
        "uses them differently is one this instrument cannot reason about",
    ),
    GateSpec(
        "preflight_call_budget_respected",
        "No endpoint's declared call budget was exhausted",
        True,
        "a budget cut-off mid-plan leaves probes unasked, and unasked is not the "
        "same as answered",
    ),
    GateSpec(
        "preflight_reaches_configured_epoch",
        "Every endpoint still holds the configured epoch",
        True,
        "an endpoint that has pruned the audited epoch cannot be audited over "
        "it, and discovering that after twenty hours of collection helps nobody",
    ),
    GateSpec(
        "preflight_serves_exact_pinned_slot",
        "Every endpoint served account state at the configured pinned slot",
        True,
        "the audit's exact_pinned_slot_support gate is mandatory and compares "
        "the served context slot against the pinned slot for equality; an "
        "endpoint that answers at a later slot would have the audit weigh "
        "today's supply against a historical enumeration, and the run would "
        "refuse to conclude after the collection rather than before it",
    ),
    GateSpec(
        "preflight_evidence_retained",
        "Every observation cites retained bytes that still hash correctly",
        True,
        "an observation with no retained response is an assertion, and this "
        "instrument does not trade in assertions",
    ),
)

PREFLIGHT_GATE_SPECS: Mapping[str, GateSpec] = {
    spec.gate_id: spec for spec in PREFLIGHT_GATE_REGISTRY
}

PREFLIGHT_MANDATORY_GATES: tuple[str, ...] = tuple(
    spec.gate_id for spec in PREFLIGHT_GATE_REGISTRY if spec.mandatory
)


def build_preflight_gate(gate_id: str, title: str, **kwargs: Any) -> Gate:
    return build_gate_in(
        PREFLIGHT_GATE_SPECS,
        gate_id,
        title,
        registry_name="PREFLIGHT_GATE_REGISTRY",
        **kwargs,
    )


@dataclass(frozen=True, slots=True)
class PreflightAssessment:
    """Whether the preflight established what it set out to establish."""

    gates: tuple[Gate, ...]

    def __post_init__(self) -> None:
        assert_gate_set(self.gates, PREFLIGHT_MANDATORY_GATES)

    def gate(self, gate_id: str) -> Gate:
        for gate in self.gates:
            if gate.gate_id == gate_id:
                return gate
        raise KeyError(gate_id)

    @property
    def failed_mandatory_gates(self) -> tuple[Gate, ...]:
        return tuple(gate for gate in self.gates if gate.mandatory and not gate.passed)

    @property
    def status(self) -> GateStatus:
        return GateStatus.FAIL if self.failed_mandatory_gates else GateStatus.PASS

    @property
    def passed(self) -> bool:
        return self.status is GateStatus.PASS

    def to_payload(self) -> dict[str, object]:
        return {
            "status": self.status.value,
            "gate_count": len(self.gates),
            "passed_gates": sum(1 for gate in self.gates if gate.passed),
            "failed_mandatory_gates": [
                gate.gate_id for gate in self.failed_mandatory_gates
            ],
            "gates": [gate.to_payload() for gate in self.gates],
        }


@dataclass(frozen=True, slots=True)
class ProbeObservation:
    """What one probe asked, what came back, and whether that was permitted."""

    probe_id: str
    performed: bool
    #: An error code, :data:`RESULT`, or ``None`` when the probe was not performed.
    outcome: object | None
    not_performed_reason: str = ""
    #: Only ever a string this module composed. Never provider-supplied prose.
    detail: str = ""
    evidence: tuple[EvidenceRef, ...] = ()
    attempts: int = 0

    @property
    def spec(self) -> ProbeSpec:
        return PROBES_BY_ID[self.probe_id]

    @property
    def within_table(self) -> bool:
        return self.performed and self.outcome in self.spec.admissible

    @property
    def confirmed_code(self) -> int | None:
        """The code this observation confirms, if it confirms one."""

        if not self.within_table or not isinstance(self.outcome, int):
            return None
        return int(self.outcome)

    def to_payload(self) -> dict[str, object]:
        return {
            "probe_id": self.probe_id,
            "performed": self.performed,
            "outcome": None if self.outcome is None else str(self.outcome),
            "within_table": self.within_table,
            "not_performed_reason": self.not_performed_reason,
            "detail": self.detail,
            "attempts": self.attempts,
            "admissible": sorted(str(item) for item in self.spec.admissible),
            "evidence": [ref.to_payload() for ref in self.evidence],
        }

    def describe(self) -> str:
        if not self.performed:
            return (
                f"{self.probe_id}: NOT PERFORMED ({self.not_performed_reason}) "
                f"-- {self.detail}"
            )
        verdict = "within table" if self.within_table else "OUTSIDE TABLE"
        return f"{self.probe_id}: {self.outcome} [{verdict}] -- {self.detail}"


@dataclass(frozen=True, slots=True)
class EndpointPreflight:
    """One endpoint's probe results, and the confirmations they license.

    Every confirmation this class produces names the endpoint fingerprint it
    belongs to. That is not a formatting convention: there is no method here, and
    no function in this module, that yields confirmed codes without one.
    """

    provider: str
    endpoint_fingerprint: str
    host_fingerprint: str
    node_version: str | None
    node_version_refused: bool
    finalized_slot: int | None
    first_available_block: int | None
    #: The slot the audit will demand account state at, echoed so the record is
    #: self-contained, and the slot this endpoint actually served it at.
    pinned_slot: int
    pinned_context_slot: int | None
    observations: tuple[ProbeObservation, ...]
    attempts: int
    budget: int
    budget_exhausted: bool

    @property
    def reachable(self) -> bool:
        return any(
            observation.probe_id == "endpoint_version" and observation.within_table
            for observation in self.observations
        )

    @property
    def outside_table(self) -> tuple[ProbeObservation, ...]:
        return tuple(
            observation
            for observation in self.observations
            if observation.performed and not observation.within_table
        )

    @property
    def not_performed(self) -> tuple[ProbeObservation, ...]:
        return tuple(
            observation for observation in self.observations if not observation.performed
        )

    @property
    def prunes_configured_epoch(self) -> bool:
        for observation in self.observations:
            if observation.probe_id != "configured_epoch_reach":
                continue
            return observation.outcome == int(RpcErrorCode.BLOCK_CLEANED_UP)
        return False

    @property
    def serves_pinned_slot(self) -> bool:
        """Whether this endpoint answered *at* the pinned slot, not merely after it.

        Equality, because that is what the audit's own
        ``exact_pinned_slot_support`` gate tests. ``None`` -- no context slot
        obtained at all -- is not equality, and is not treated as one.
        """

        return self.pinned_context_slot == self.pinned_slot

    def confirmed_codes(self) -> tuple[int, ...]:
        """Codes this endpoint answered as the table says it may."""

        return tuple(
            sorted(
                {
                    observation.confirmed_code
                    for observation in self.observations
                    if observation.confirmed_code is not None
                }
            )
        )

    def scoped_confirmation(self) -> str:
        """The provenance sentence, and the only one this module will produce."""

        codes = self.confirmed_codes()
        version = self.node_version or "an unreported version"
        if not codes:
            return (
                f"endpoint {self.endpoint_fingerprint} (host {self.host_fingerprint}, "
                f"{version}) confirmed no error codes; the codes table remains "
                "unverified against any live endpoint"
            )
        named = ", ".join(f"{code} ({describe(code).split(' (')[0]})" for code in codes)
        return (
            f"endpoint {self.endpoint_fingerprint} (host {self.host_fingerprint}, "
            f"{version}) answered {named} as this build's codes table declares. "
            "That is a statement about this endpoint at this version and this "
            "moment. It is not a statement about the other configured endpoint, "
            "about any other provider, or about Solana, and it does not alter "
            "the codes table, which remains marked unverified."
        )

    def to_payload(self) -> dict[str, object]:
        return {
            "provider": self.provider,
            "endpoint_fingerprint": self.endpoint_fingerprint,
            "host_fingerprint": self.host_fingerprint,
            "node_version": self.node_version,
            "node_version_refused": self.node_version_refused,
            "finalized_slot": self.finalized_slot,
            "endpoint_reported_first_available_block": self.first_available_block,
            "pinned_slot": self.pinned_slot,
            "endpoint_served_context_slot": self.pinned_context_slot,
            "serves_pinned_slot": self.serves_pinned_slot,
            "attempts": self.attempts,
            "budget": self.budget,
            "budget_exhausted": self.budget_exhausted,
            "confirmed_codes": list(self.confirmed_codes()),
            "scoped_confirmation": self.scoped_confirmation(),
            "observations": [item.to_payload() for item in self.observations],
        }


@dataclass(frozen=True, slots=True)
class PreflightReport:
    """The whole preflight: what was asked, what answered, and the verdict."""

    endpoints: tuple[EndpointPreflight, ...]
    assessment: PreflightAssessment
    provenance: ToolProvenance
    scope: Mapping[str, object] = field(default_factory=dict)
    evidence_root: Path | None = None
    manifest: EvidenceRef | None = None

    @property
    def passed(self) -> bool:
        return self.assessment.passed

    def to_payload(self) -> dict[str, object]:
        return {
            "preflight_version": 1,
            "status": self.assessment.status.value,
            "scope": dict(self.scope),
            "codes_table_provenance": TABLE_PROVENANCE.to_payload(),
            "probe_plan": [probe.to_payload() for probe in PROBE_PLAN],
            "endpoints": [item.to_payload() for item in self.endpoints],
            "assessment": self.assessment.to_payload(),
            "provenance": self.provenance.to_payload(),
            "manifest": None if self.manifest is None else self.manifest.to_payload(),
        }

    def describe(self) -> str:
        lines = [f"preflight: {self.assessment.status.value}"]
        for endpoint in self.endpoints:
            lines.append(
                f"\n{endpoint.provider} (endpoint {endpoint.endpoint_fingerprint[:16]}…, "
                f"{endpoint.attempts}/{endpoint.budget} attempts)"
            )
            lines.extend(f"  {item.describe()}" for item in endpoint.observations)
            lines.append(f"  provenance: {endpoint.scoped_confirmation()}")
        lines.append("")
        for gate in self.assessment.gates:
            lines.append(f"[{gate.status.value}] {gate.gate_id}: {gate.detail}")
        return "\n".join(lines)


# -- performing the plan ----------------------------------------------------


def _validated_version(result: Any) -> tuple[str | None, bool]:
    """Extract a node version, or refuse it. Never copy it unchecked.

    Returns ``(version, refused)``. A version that does not match the expected
    shape is dropped rather than pasted into a document people read: the raw
    response is retained either way, so nothing is lost but the opportunity for
    an endpoint to write arbitrary text into this report.
    """

    if not isinstance(result, Mapping):
        return None, True
    raw = result.get("solana-core")
    if not isinstance(raw, str) or not _VERSION_PATTERN.match(raw):
        return None, True
    return raw, False


def _served_block(result: Any) -> bool:
    """Whether a ``getBlock`` result is shaped like a block at all.

    Not a decode -- the audit's decoder does that later, over retained bytes.
    This is the discipline ``getSlot``'s answer already gets: a returned value of
    the wrong kind is not an answer to the question that was asked. An endpoint
    replying ``42`` to "do you still hold the configured epoch" has served no
    block, and a preflight that reads it as one emits the false-ready signal this
    module exists to prevent.

    ``blockhash`` is the field to test because it is the one a node cannot omit:
    it is non-optional in ``UiConfirmedBlock``, so it survives the
    ``transactionDetails: none`` and ``rewards: false`` this probe asks for. An
    endpoint that drops it is one whose blocks the collection pass could not
    decode either, which is a thing to learn in six calls rather than in hour
    twenty.
    """

    return isinstance(result, Mapping) and isinstance(result.get("blockhash"), str)


def _served_context_slot(result: Any) -> int | None:
    """The slot a context-carrying response says it was served at, or ``None``.

    The same discipline :func:`_served_block` applies, for the same reason: this
    probe's passing answer is a *claim* -- that this endpoint can serve state at
    the configured pinned slot -- and a probe whose claim can be satisfied by an
    arbitrary 200 is the false-ready shape this module has already shipped once.
    A result that is not a mapping, or whose ``context.slot`` is not an integer,
    has not told us which slot it answered at and is not read as if it had.

    ``bool`` is excluded explicitly: it is an ``int`` in Python and ``True``
    would otherwise be read as slot 1.
    """

    if not isinstance(result, Mapping):
        return None
    context = result.get("context")
    if not isinstance(context, Mapping):
        return None
    slot = context.get("slot")
    if isinstance(slot, bool) or not isinstance(slot, int) or slot < 0:
        return None
    return int(slot)


def _first_available_block(message: str | None) -> int | None:
    """Lift the one integer worth keeping out of a -32001 message.

    The endpoint's own claim about where its retention window starts, recorded
    as a number and nothing else. It is not corroborated by anything.
    """

    if not message:
        return None
    match = _FIRST_AVAILABLE_BLOCK.search(message)
    if match is None:
        return None
    try:
        return int(match.group(1))
    except ValueError:  # pragma: no cover - the pattern only matches digits
        return None


def _outcome_of(call: RecordedCall) -> tuple[object | None, str]:
    """Classify a completed call as a code, a result, or no answer at all."""

    if call.error_code is not None:
        return int(call.error_code), ""
    if call.error_message is None:
        return RESULT, ""
    if "budget" in call.error_message and "exhausted" in call.error_message:
        return None, NotPerformed.BUDGET_EXHAUSTED
    return None, NotPerformed.NO_ANSWER


def _observe(probe_id: str, call: RecordedCall, *, detail: str) -> ProbeObservation:
    outcome, failure = _outcome_of(call)
    if outcome is None:
        return ProbeObservation(
            probe_id=probe_id,
            performed=False,
            outcome=None,
            not_performed_reason=failure,
            detail=(
                "the endpoint returned no RPC error code and no result, so "
                "nothing was observed; the retained response bytes say what "
                "arrived"
                if failure == NotPerformed.NO_ANSWER
                else "the declared call budget was spent before this probe could "
                "be sent"
            ),
            evidence=call.all_refs(),
            attempts=call.attempts,
        )
    composed = detail
    if isinstance(outcome, int):
        composed = f"{describe(outcome)}. {detail}".strip()
    return ProbeObservation(
        probe_id=probe_id,
        performed=True,
        outcome=outcome,
        detail=composed,
        evidence=call.all_refs(),
        attempts=call.attempts,
    )


def _not_built(probe_id: str, detail: str) -> ProbeObservation:
    return ProbeObservation(
        probe_id=probe_id,
        performed=False,
        outcome=None,
        not_performed_reason=NotPerformed.PRECONDITION_MISSING,
        detail=detail,
    )


async def probe_endpoint(
    client: AuditRpcClient,
    *,
    provider: ResolvedProvider,
    configured_first_slot: int,
    token_mint: str,
    pinned_slot: int,
    window: int,
    budget: int,
) -> EndpointPreflight:
    """Run the declared plan against one endpoint, in order, and observe it."""

    observations: list[ProbeObservation] = []
    node_version: str | None = None
    version_refused = False
    finalized_slot: int | None = None
    first_available: int | None = None

    version_call = await client.get_version()
    node_version, version_refused = _validated_version(version_call.result)
    observations.append(
        _observe(
            "endpoint_version",
            version_call,
            detail=(
                f"the endpoint reported version {node_version}"
                if node_version is not None
                else "the endpoint's reported version did not match the accepted "
                "shape and was not copied into this report; the retained "
                "response holds what it actually sent"
            ),
        )
    )

    slot_call = await client.get_slot()
    if isinstance(slot_call.result, int) and slot_call.result > 0:
        finalized_slot = int(slot_call.result)
        slot_detail = f"the endpoint's finalized slot was {finalized_slot}"
    else:
        slot_detail = "the endpoint did not return a positive integer slot"
    observations.append(_observe("finalized_slot", slot_call, detail=slot_detail))
    if finalized_slot is None and observations[-1].within_table:
        # A "result" that is not a usable slot is not an answer to this probe.
        observations[-1] = ProbeObservation(
            probe_id="finalized_slot",
            performed=True,
            outcome="malformed_result",
            detail=slot_detail,
            evidence=observations[-1].evidence,
            attempts=observations[-1].attempts,
        )

    if finalized_slot is None:
        observations.append(
            _not_built(
                "min_context_slot_enforced",
                "no finalized slot was obtained, so no unreachable context slot "
                "could be constructed",
            )
        )
    else:
        context_call = await client.get_account_info(
            SYSTEM_PROGRAM, min_context_slot=finalized_slot + UNREACHABLE_SLOT_DISTANCE
        )
        observations.append(
            _observe(
                "min_context_slot_enforced",
                context_call,
                detail=(
                    "asked for the system program at a context slot "
                    f"{UNREACHABLE_SLOT_DISTANCE} beyond the endpoint's own "
                    "finalized slot"
                ),
            )
        )

    enumerated: list[int] | None = None
    if finalized_slot is None:
        observations.append(
            _not_built(
                "recent_range_enumeration",
                "no finalized slot was obtained, so no recent range could be "
                "constructed",
            )
        )
    else:
        last = finalized_slot
        first = max(0, last - window + 1)
        range_call = await client.get_blocks(first, last)
        if isinstance(range_call.result, list) and all(
            isinstance(item, int) for item in range_call.result
        ):
            enumerated = [int(item) for item in range_call.result]
        observations.append(
            _observe(
                "recent_range_enumeration",
                range_call,
                detail=(
                    f"enumerated slots {first}-{last}; the endpoint returned "
                    f"{len(enumerated)} of {last - first + 1} positions"
                    if enumerated is not None
                    else f"enumerated slots {first}-{last}"
                ),
            )
        )

    skipped: int | None = None
    if enumerated is not None and finalized_slot is not None:
        present = set(enumerated)
        last = finalized_slot
        first = max(0, last - window + 1)
        for candidate in range(first, last + 1):
            if candidate not in present:
                skipped = candidate
                break
    if skipped is None:
        observations.append(
            _not_built(
                "skipped_slot_denial",
                "the endpoint returned a block for every position in the probed "
                "window, so it named no position to ask about; widen the probe "
                "window and run again",
            )
        )
    else:
        denial_call = await client.get_block(skipped)
        observations.append(
            _observe(
                "skipped_slot_denial",
                denial_call,
                detail=(
                    f"slot {skipped} was absent from this endpoint's own "
                    "enumeration of the window"
                ),
            )
        )

    epoch_call = await client.get_block(configured_first_slot)
    if epoch_call.error_code == int(RpcErrorCode.BLOCK_CLEANED_UP):
        first_available = _first_available_block(epoch_call.error_message)
    observations.append(
        _observe(
            "configured_epoch_reach",
            epoch_call,
            detail=(
                f"asked for the configured epoch's first slot {configured_first_slot}"
                + (
                    f"; the endpoint claims its first available block is "
                    f"{first_available}"
                    if first_available is not None
                    else ""
                )
            ),
        )
    )
    if observations[-1].outcome == RESULT and not _served_block(epoch_call.result):
        # The same rule finalized_slot gets, for the same reason. This probe is
        # the only one admitting RESULT whose passing answer is a *claim* -- that
        # the endpoint still holds the epoch -- so accepting any successful
        # response as one lets an endpoint answer the audit's single most
        # expensive precondition with anything at all. Only the type name is
        # reported; what actually arrived is in the retained bytes.
        observations[-1] = ProbeObservation(
            probe_id="configured_epoch_reach",
            performed=True,
            outcome="malformed_result",
            detail=(
                f"asked for the configured epoch's first slot "
                f"{configured_first_slot}; the endpoint returned a "
                f"{type(epoch_call.result).__name__} with no block in it, which "
                "is not a served block and is not being read as one"
            ),
            evidence=observations[-1].evidence,
            attempts=observations[-1].attempts,
        )

    pinned_call = await client.get_account_info(token_mint, min_context_slot=pinned_slot)
    pinned_context = _served_context_slot(pinned_call.result)
    observations.append(
        _observe(
            "exact_pinned_slot_context",
            pinned_call,
            detail=(
                f"asked for the configured token mint at the pinned slot "
                f"{pinned_slot}"
                + (
                    f"; the endpoint served its answer at slot {pinned_context}"
                    if pinned_context is not None
                    else ""
                )
            ),
        )
    )
    if observations[-1].outcome == RESULT and pinned_context is None:
        observations[-1] = ProbeObservation(
            probe_id="exact_pinned_slot_context",
            performed=True,
            outcome="malformed_result",
            detail=(
                f"asked for the configured token mint at the pinned slot "
                f"{pinned_slot}; the endpoint returned a "
                f"{type(pinned_call.result).__name__} carrying no context slot, "
                "so it has not said which slot it answered at and is not being "
                "read as if it had"
            ),
            evidence=observations[-1].evidence,
            attempts=observations[-1].attempts,
        )

    return EndpointPreflight(
        provider=provider.name,
        endpoint_fingerprint=provider.endpoint_fingerprint,
        host_fingerprint=provider.host_fingerprint,
        node_version=node_version,
        node_version_refused=version_refused,
        finalized_slot=finalized_slot,
        first_available_block=first_available,
        pinned_slot=pinned_slot,
        pinned_context_slot=pinned_context,
        observations=tuple(observations),
        attempts=int(getattr(client, "attempt_count", 0)),
        budget=budget,
        budget_exhausted=bool(getattr(client, "budget_exhausted", False)),
    )


def build_preflight_assessment(
    endpoints: Sequence[EndpointPreflight], *, evidence: EvidenceStore
) -> PreflightAssessment:
    """Seven gates, each of which can be made to fail by a real endpoint.

    The count is stated because it is checked: every mandatory gate must have a
    declared failure scenario, and a docstring naming a number the registry has
    outgrown is the shape of a claim that reads as evidence for itself.
    """

    gates: list[Gate] = []

    unreachable = [item.provider for item in endpoints if not item.reachable]
    gates.append(
        build_preflight_gate(
            "preflight_endpoint_reachable",
            "Every configured endpoint answered",
            passed=bool(endpoints) and not unreachable,
            detail=(
                f"{len(endpoints)} endpoint(s) probed; "
                f"{len(unreachable)} did not answer"
            ),
            metrics={
                "endpoints": str(len(endpoints)),
                "unreachable": ", ".join(unreachable) or "none",
            },
        )
    )

    incomplete = [
        f"{item.provider}:{observation.probe_id}({observation.not_performed_reason})"
        for item in endpoints
        for observation in item.not_performed
    ]
    gates.append(
        build_preflight_gate(
            "preflight_probe_plan_completed",
            "Every declared probe was performed against every endpoint",
            passed=bool(endpoints) and not incomplete,
            detail=(
                f"{len(PROBE_PLAN)} declared probe(s) x {len(endpoints)} endpoint(s); "
                f"{len(incomplete)} not performed"
            ),
            metrics={
                "declared_probes": str(len(PROBE_PLAN)),
                "not_performed": ", ".join(incomplete) or "none",
            },
        )
    )

    outside = [
        f"{item.provider}:{observation.probe_id}={observation.outcome}"
        f" (admissible {sorted(str(x) for x in observation.spec.admissible)})"
        for item in endpoints
        for observation in item.outside_table
    ]
    gates.append(
        build_preflight_gate(
            "preflight_observations_within_table",
            "Every answer fell inside the codes table's declared possibilities",
            passed=not outside,
            detail=(
                f"{len(outside)} answer(s) outside the declared admissible set"
                if outside
                else "every answer was one the codes table declares possible"
            ),
            metrics={
                "outside_table": ", ".join(outside) or "none",
                "codes_table_verified": str(
                    TABLE_PROVENANCE.verified_against_live_endpoint
                ),
            },
        )
    )

    spent = [
        f"{item.provider} ({item.attempts}/{item.budget})"
        for item in endpoints
        if item.budget_exhausted or item.attempts > item.budget
    ]
    gates.append(
        build_preflight_gate(
            "preflight_call_budget_respected",
            "No endpoint's declared call budget was exhausted",
            passed=not spent,
            detail=(
                f"{len(spent)} endpoint(s) spent their declared budget"
                if spent
                else "every endpoint completed the plan inside its declared budget"
            ),
            metrics={
                "exhausted": ", ".join(spent) or "none",
                "attempts": ", ".join(
                    f"{item.provider}={item.attempts}/{item.budget}"
                    for item in endpoints
                )
                or "none",
            },
        )
    )

    pruned = [item.provider for item in endpoints if item.prunes_configured_epoch]
    gates.append(
        build_preflight_gate(
            "preflight_reaches_configured_epoch",
            "Every endpoint still holds the configured epoch",
            passed=not pruned,
            detail=(
                f"{len(pruned)} endpoint(s) answered BLOCK_CLEANED_UP for the "
                "configured epoch's first slot"
                if pruned
                else "no endpoint reported the configured epoch as pruned"
            ),
            metrics={
                "pruned": ", ".join(pruned) or "none",
                "endpoint_reported_first_available_block": ", ".join(
                    f"{item.provider}={item.first_available_block}"
                    for item in endpoints
                    if item.first_available_block is not None
                )
                or "none",
            },
        )
    )

    off_pin = [
        f"{item.provider}=served {item.pinned_context_slot} for pinned {item.pinned_slot}"
        for item in endpoints
        if not item.serves_pinned_slot
    ]
    gates.append(
        build_preflight_gate(
            "preflight_serves_exact_pinned_slot",
            "Every endpoint served account state at the configured pinned slot",
            passed=bool(endpoints) and not off_pin,
            detail=(
                f"{len(off_pin)} endpoint(s) answered at a slot other than the "
                "configured pinned slot"
                if off_pin
                else "every endpoint served its answer at the pinned slot"
            ),
            metrics={
                "off_pin": ", ".join(off_pin) or "none",
                "pinned_slot": str(endpoints[0].pinned_slot) if endpoints else "none",
                "served_context_slot": ", ".join(
                    f"{item.provider}={item.pinned_context_slot}" for item in endpoints
                )
                or "none",
            },
        )
    )

    missing_evidence: list[str] = []
    for item in endpoints:
        for observation in item.observations:
            if not observation.performed and not observation.evidence:
                # A probe that was never built has nothing to retain, and saying
                # otherwise would be the lie. It is caught by the plan gate.
                continue
            if not observation.evidence:
                missing_evidence.append(f"{item.provider}:{observation.probe_id}: none")
                continue
            for ref in observation.evidence:
                path = evidence.root / ref.relative_path
                if not path.is_file():
                    missing_evidence.append(
                        f"{item.provider}:{observation.probe_id}: missing "
                        f"{ref.relative_path}"
                    )
                    continue
                data = path.read_bytes()
                if sha256_hex(data) != ref.sha256 or len(data) != ref.byte_length:
                    missing_evidence.append(
                        f"{item.provider}:{observation.probe_id}: modified "
                        f"{ref.relative_path}"
                    )
    gates.append(
        build_preflight_gate(
            "preflight_evidence_retained",
            "Every observation cites retained bytes that still hash correctly",
            passed=not missing_evidence,
            detail=(
                f"{len(missing_evidence)} observation(s) cite missing or modified "
                "evidence"
                if missing_evidence
                else "every observation cites retained bytes that still hash correctly"
            ),
            metrics={"evidence_failures": ", ".join(missing_evidence) or "none"},
        )
    )

    return PreflightAssessment(gates=tuple(gates))


def preflight_scope_payload(
    *,
    config: EpochAuditConfig,
    providers: Sequence[ResolvedProvider],
    window: int,
    budget: int,
) -> dict[str, object]:
    """The credential-free echo of what this preflight was scoped to do."""

    return {
        "epoch": config.scope.epoch,
        "configured_first_slot": config.scope.first_slot,
        "commitment": config.scope.commitment,
        "probe_window_slots": window,
        "declared_attempt_budget_per_endpoint": budget,
        "minimum_attempt_budget": minimum_budget(),
        "hard_attempt_ceiling": MAX_PREFLIGHT_ATTEMPTS,
        "declared_probe_count": len(PROBE_PLAN),
        "providers": [provider.to_payload() for provider in providers],
    }


def minimum_budget(*, max_retries: int = MAX_RETRIES) -> int:
    """The smallest budget that can complete the plan without a cut-off.

    Not simply one attempt per probe. ``min_context_slot_enforced`` deliberately
    elicits -32016, and the codes table classifies -32016 retryable, so the
    transport will retry it to its ceiling before the answer is recorded. A floor
    of one-per-probe looks right, passes validation, and then runs out of budget
    in the middle of the plan -- which is precisely the failure this module calls
    a gate failure when an endpoint causes it. Derived from the plan rather than
    written down, so adding a probe that elicits a retryable code cannot leave a
    stale number behind.
    """

    retried = sum(
        1
        for probe in PROBE_PLAN
        if probe.elicits_retryable
        and any(isinstance(item, int) and is_retryable(item) for item in probe.admissible)
    )
    return len(PROBE_PLAN) + retried * max_retries


#: The floor a declared budget may not go below. See :func:`minimum_budget`.
MIN_PREFLIGHT_ATTEMPTS = minimum_budget()


def validate_budget(budget: int, *, floor: int | None = None) -> int:
    """Refuse an unusable budget before a single request is sent."""

    required = minimum_budget() if floor is None else floor
    if budget < required:
        raise PreflightError(
            f"a declared budget of {budget} attempt(s) cannot complete the "
            f"{len(PROBE_PLAN)} declared probe(s), which need at least "
            f"{required} attempt(s) because one of them elicits a code the "
            "table classifies retryable; the plan would be cut short and a "
            "cut-short plan must never read as a completed one"
        )
    if budget > MAX_PREFLIGHT_ATTEMPTS:
        raise PreflightError(
            f"a declared budget of {budget} attempt(s) exceeds the hard ceiling "
            f"of {MAX_PREFLIGHT_ATTEMPTS}; a preflight is meant to be small, and "
            "a large one is a different thing wearing its name"
        )
    return budget


def validate_window(window: int) -> int:
    if not MIN_PROBE_WINDOW_SLOTS <= window <= MAX_PROBE_WINDOW_SLOTS:
        raise PreflightError(
            f"the probe window must be between {MIN_PROBE_WINDOW_SLOTS} and "
            f"{MAX_PROBE_WINDOW_SLOTS} slots, not {window}"
        )
    return window


ClientFactory = Callable[[ResolvedProvider, int], AuditRpcClient]


async def run_preflight(
    *,
    config: EpochAuditConfig,
    providers: Sequence[ResolvedProvider],
    evidence: EvidenceStore,
    client_factory: ClientFactory,
    window: int = DEFAULT_PROBE_WINDOW_SLOTS,
    budget: int = DEFAULT_PREFLIGHT_ATTEMPTS,
    now: Callable[[], str] = utc_now,
) -> PreflightReport:
    """Probe every configured endpoint, retaining everything, and judge it."""

    if not providers:
        raise PreflightError("a preflight needs at least one configured endpoint")
    validate_window(window)
    validate_budget(budget)

    started_at = now()
    scope = preflight_scope_payload(
        config=config, providers=providers, window=window, budget=budget
    )
    scope_digest = hashlib.sha256(
        json.dumps(scope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    provenance = build_provenance(
        resolved_config_sha256=scope_digest, started_at=started_at
    )
    evidence.set_provenance(provenance)
    evidence.record_json_artifact("preflight-scope.json", scope)
    evidence.record_json_artifact(
        "codes-table-provenance.json", TABLE_PROVENANCE.to_payload()
    )
    evidence.record_json_artifact(
        "probe-plan.json", [probe.to_payload() for probe in PROBE_PLAN]
    )

    results: list[EndpointPreflight] = []
    for provider in providers:
        client = client_factory(provider, budget)
        try:
            # One shard per endpoint: each endpoint's probe record seals on its
            # own and verifies without the others, so a preflight interrupted
            # after the first endpoint still has the first endpoint's answers.
            with evidence.shard(f"preflight-{provider.name}"):
                results.append(
                    await probe_endpoint(
                        client,
                        provider=provider,
                        configured_first_slot=config.scope.first_slot,
                        token_mint=config.token.mint,
                        pinned_slot=config.scope.pinned_slot,
                        window=window,
                        budget=budget,
                    )
                )
        finally:
            await client.aclose()

    assessment = build_preflight_assessment(results, evidence=evidence)
    report = PreflightReport(
        endpoints=tuple(results),
        assessment=assessment,
        provenance=provenance,
        scope=scope,
        evidence_root=evidence.root,
    )
    payload = report.to_payload()
    evidence.record_artifact("preflight.json", canonical_json(payload) + b"\n")
    completed = provenance.completed(now())
    manifest = evidence.finalize(provenance=completed)
    return PreflightReport(
        endpoints=report.endpoints,
        assessment=assessment,
        provenance=completed,
        scope=scope,
        evidence_root=evidence.root,
        manifest=manifest,
    )


def write_preflight_report(report: PreflightReport, *, results_dir: str | Path) -> Path:
    """Write the readable copy beside the evidence, as the audit does."""

    directory = Path(results_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "preflight.json"
    path.write_bytes(canonical_json(report.to_payload()) + b"\n")
    return path


__all__ = [
    "DEFAULT_PREFLIGHT_ATTEMPTS",
    "DEFAULT_PROBE_WINDOW_SLOTS",
    "MAX_PREFLIGHT_ATTEMPTS",
    "MIN_PREFLIGHT_ATTEMPTS",
    "MAX_PROBE_WINDOW_SLOTS",
    "MIN_PROBE_WINDOW_SLOTS",
    "PREFLIGHT_GATE_REGISTRY",
    "PREFLIGHT_GATE_SPECS",
    "PREFLIGHT_MANDATORY_GATES",
    "PROBES_BY_ID",
    "PROBE_PLAN",
    "RESULT",
    "SYSTEM_PROGRAM",
    "UNREACHABLE_SLOT_DISTANCE",
    "EndpointPreflight",
    "NotPerformed",
    "PreflightAssessment",
    "PreflightError",
    "PreflightReport",
    "ProbeObservation",
    "ProbeSpec",
    "build_preflight_assessment",
    "build_preflight_gate",
    "minimum_budget",
    "preflight_scope_payload",
    "probe_endpoint",
    "run_preflight",
    "validate_budget",
    "validate_window",
    "write_preflight_report",
]
