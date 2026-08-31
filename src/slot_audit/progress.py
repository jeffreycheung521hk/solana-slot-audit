"""Operational progress reporting: never evidence, and never read by a gate.

The hash-link pass issues one call per produced block per provider -- about
402,000 each for epoch 100 -- and runs for roughly twenty-two hours. An operator
watching that has no way to tell a working run from a wedged one, which is a real
operational problem and the reason this module exists.

It is also the single most dangerous kind of addition this instrument can take,
for two reasons that have nothing to do with each other.

**A new output channel is a new place for a credential to escape.** The
operator's API key travels in the request URL, and providers quote the URL they
were called on in their diagnostics -- the live preflight's evidence records
already demonstrate that shape. A logger that formats provider prose, exception
text, or a URL puts that key on the operator's terminal and into whatever
collects it. So this module accepts no free text at all. An event is a declared
identifier plus integers, optionally an endpoint *fingerprint*, optionally the
*name* of an exception type. Each of those is validated against a pattern that
credential-bearing text cannot satisfy. There is no field to put prose in, which
is a stronger guarantee than a rule saying not to.

**A log must never become evidence.** The audit's conclusions rest on sealed,
hashed, replayable bytes. A log is none of those: it is unsealed, unhashed,
outside the manifest, and mutable by anyone with the file. The moment a gate or
a finding consults one, an unverifiable artifact is deciding a verdict.

Two things hold that line, and neither of them is a module boundary. The first
is that this module imports nothing from the rest of the package: it cannot read
the evidence store, the gate registry or the configuration, because it holds no
reference to any of them. The second, and the one that does the real work, is
that :class:`ProgressSink` is write-only. It has ``emit`` and nothing else --
no method returns what was emitted, and no sink here retains anything a caller
can ask for. So even where the channel is in scope it cannot be read back.

That distinction matters because :mod:`slot_audit.audit` both builds gates and
emits progress, and must: it is the orchestrator, and there is no way to report
on a run without being inside it. An earlier draft of this docstring claimed
that nothing constructing a :class:`Gate` imports this module. That was false
on its face -- ``audit.py`` does fourteen times over -- and the test named after
the claim checked four hand-picked modules that happened not to include the
counterexample. What is asserted now is the true shape: exactly which modules
know about this one, checked across the whole package rather than a list
somebody chose, and that the sink protocol offers no way to read.

What follows from both: enabling progress reporting changes nothing that is
evidence. A run with a sink attached and the same run with :data:`NULL_PROGRESS`
produce the same findings, the same gate outcomes, and the same evidence bytes.
That equality is the property the kill-tests are built around, because it is the
one an operator has to be able to rely on before turning any of this on.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol, TextIO


class ProgressError(RuntimeError):
    """A progress event was constructed outside its declared vocabulary."""


#: An exception *type name*, and nothing else. Python identifiers cannot contain
#: ``:``, ``/``, ``?``, ``=`` or a space, so no URL and no ``str(exc)`` carrying
#: one can satisfy this. That is the point: the restriction is what makes
#: "type-name-only errors" a property rather than a promise.
#: Both patterns below are anchored and both are checked with ``fullmatch``,
#: never ``match``. Python's ``$`` matches BEFORE a trailing newline, so
#: ``_FINGERPRINT.match("a" * 64 + "\n")`` was True and ``_TYPE_NAME.match(
#: "Foo\n")`` was True -- an anchored pattern that admits exactly one extra
#: character, which is the one that ends a line in every line-oriented format a
#: value might arrive from. Measured, not supposed: a *strengthening* mutation
#: from ``match`` to ``fullmatch`` survived the whole suite on the sibling
#: pattern in ``solana_codes``, which is what proved no test could tell the two
#: spellings apart.
_TYPE_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")

#: A sha256 hex digest, which is the only form an endpoint's identity takes
#: outside the operator's own environment.
_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")


@dataclass(frozen=True, slots=True)
class EventSpec:
    """One declared thing worth saying, and the integers it may say it with."""

    event_id: str
    title: str
    #: The count names this event admits. Declared in advance so a caller cannot
    #: invent a field, and so the renderer never meets a key it has no width for.
    counts: frozenset[str]
    rationale: str
    #: ``True`` for the events that repeat inside a loop. An operator throttling
    #: output needs to know which those are without matching on the identifier.
    periodic: bool = False


EVENT_REGISTRY: tuple[EventSpec, ...] = (
    EventSpec(
        "run_started",
        "The audit began",
        frozenset({"providers", "first_slot", "last_slot"}),
        "the slot range and provider count are what an operator checks first "
        "when a run does not look like the one they asked for",
    ),
    EventSpec(
        "anchor_digesting",
        "The archive is being digested before anything reads it",
        frozenset({"bytes_read", "bytes_total"}),
        "the anchor now runs before collection, so this is the first thing a "
        "real run does and the pass an operator would otherwise watch in "
        "silence; a 62.9 GB digest says nothing for minutes without it",
        periodic=True,
    ),
    EventSpec(
        "anchor_parsing",
        "The archive is being streamed and its headers derived",
        frozenset({"sections_read", "headers_derived"}),
        "196,980,689 sections at the 17,800 a second the first real run measured "
        "is about three hours "
        "of a run that cannot be resumed. An operator with no output has no way "
        "to tell this from a wedged process, and the cheap response to that "
        "doubt costs the whole pass over again",
        periodic=True,
    ),
    EventSpec(
        "findings_skipped",
        "No finding was constructed, because this tool's own enumeration is suspect",
        frozenset({"providers_not_tiling"}),
        "a tiling defect is a defect in this tool, so every divergence downstream "
        "of it would accuse a provider of something the reader did; the run says "
        "it declined to interpret rather than reporting nothing found",
    ),
    EventSpec(
        "collection_skipped",
        "No provider was asked anything, because the anchor did not verify",
        frozenset({"reason_steps"}),
        "the run is about to conclude nothing, and the operator's quota was not "
        "spent finding that out; saying so is what distinguishes this from a "
        "collection that failed",
    ),
    EventSpec(
        "collection_started",
        "A provider's range enumeration began",
        frozenset({"first_slot", "last_slot"}),
        "the enumeration precedes the long pass, so an operator watching a run "
        "that appears stalled needs to know which of the two it is in",
    ),
    EventSpec(
        "collection_completed",
        "A provider's range enumeration finished",
        frozenset({"produced", "omitted", "attempts"}),
        "the omission count is the first number that says whether this run will "
        "have anything to reason about at all",
    ),
    EventSpec(
        "hash_link_started",
        "The long per-block pass began for a provider",
        frozenset({"slots_total"}),
        "this is the twenty-two hour pass; the total is what every later "
        "heartbeat is a fraction of",
    ),
    EventSpec(
        "shard_sealed",
        "One slot segment's evidence was sealed",
        frozenset({"first_slot", "last_slot", "slots_done", "slots_total"}),
        "a sealed shard is the unit of work that survives an interruption, so "
        "it is the honest unit of progress -- unlike a slot counter, which "
        "would report work that a crash would discard",
        periodic=True,
    ),
    EventSpec(
        "header_decode_failed",
        "A block header could not be decoded",
        frozenset({"slot"}),
        "an operator seeing these accumulate can stop a run that is going to "
        "reach no conclusion, hours before it says so itself",
        periodic=True,
    ),
    EventSpec(
        "run_completed",
        "The audit finished and assessed itself",
        frozenset(
            {"gates_passed", "gates_not_evaluated", "gates_total", "findings"}
        ),
        "the run's own verdict, said once, so the terminal shows the same thing "
        "the report does rather than requiring the operator to go and look",
    ),
)

EVENT_SPECS: Mapping[str, EventSpec] = {spec.event_id: spec for spec in EVENT_REGISTRY}


@dataclass(frozen=True, slots=True)
class ProgressEvent:
    """Something worth saying about a run in flight. Integers and identifiers.

    Every field is validated on construction. There is deliberately no field of
    free text, so there is no place for a credential, a URL, or provider prose
    to be passed in by a caller who meant well.
    """

    event_id: str
    counts: Mapping[str, int] = field(default_factory=dict)
    #: The endpoint this is about, as a fingerprint. Never a URL, never a name
    #: an operator chose that might echo their provider account.
    endpoint_fingerprint: str = ""
    #: The *name* of an exception type -- ``type(exc).__name__`` -- never
    #: ``str(exc)``, which is where provider prose and URLs live.
    error_type: str = ""

    def __post_init__(self) -> None:
        spec = EVENT_SPECS.get(self.event_id)
        if spec is None:
            raise ProgressError(
                f"progress event {self.event_id!r} is not in EVENT_REGISTRY; "
                "declare it there so it has an identity the suite can require "
                "a rendering test for"
            )
        undeclared = sorted(set(self.counts) - spec.counts)
        if undeclared:
            raise ProgressError(
                f"progress event {self.event_id!r} was given {undeclared}, which "
                f"it does not declare; it admits {sorted(spec.counts)}"
            )
        for name, value in self.counts.items():
            # bool is an int in Python and would render as True/False among
            # numbers. Rejecting it keeps the vocabulary honestly numeric.
            if isinstance(value, bool) or not isinstance(value, int):
                raise ProgressError(
                    f"progress count {name!r} must be an int, not "
                    f"{type(value).__name__}; this channel carries numbers and "
                    "identifiers, and nothing that could carry a credential"
                )
        if self.endpoint_fingerprint and not _FINGERPRINT.fullmatch(self.endpoint_fingerprint):
            raise ProgressError(
                "endpoint identity on this channel is a sha256 fingerprint; "
                f"{type(self.endpoint_fingerprint).__name__} of length "
                f"{len(self.endpoint_fingerprint)} is not one, and a URL must "
                "never reach an operator's terminal or their log collector"
            )
        if self.error_type and not _TYPE_NAME.fullmatch(self.error_type):
            raise ProgressError(
                "errors on this channel are reported as a type name only; the "
                "value given is not an identifier, and str(exc) is exactly how "
                "a provider's quoted request URL -- API key included -- would "
                "reach this channel"
            )

    @property
    def spec(self) -> EventSpec:
        return EVENT_SPECS[self.event_id]

    def render(self) -> str:
        """One line, composed here, from validated fields only."""

        parts = [self.event_id]
        if self.endpoint_fingerprint:
            parts.append(f"endpoint={self.endpoint_fingerprint[:16]}…")
        parts.extend(f"{name}={self.counts[name]}" for name in sorted(self.counts))
        if self.error_type:
            parts.append(f"error_type={self.error_type}")
        return " ".join(parts)


def build_event(
    event_id: str,
    *,
    endpoint_fingerprint: str = "",
    error_type: str = "",
    **counts: int,
) -> ProgressEvent:
    """Construct an event against the declared registry, and only against one."""

    return ProgressEvent(
        event_id=event_id,
        counts=dict(counts),
        endpoint_fingerprint=endpoint_fingerprint,
        error_type=error_type,
    )


class ProgressSink(Protocol):
    """Somewhere for an event to go, and no way to get one back.

    ``emit`` is deliberately the whole interface. A reader -- ``events()``,
    ``last()``, ``count()`` -- is what would let a gate consult the channel, so
    the absence is the guarantee rather than an omission, and the suite pins the
    method set so that adding one is a decision somebody has to make on purpose.
    """

    def emit(self, event: ProgressEvent) -> None: ...


class NullProgress:
    """The default. A run that was never asked to report says nothing."""

    def emit(self, event: ProgressEvent) -> None:  # noqa: ARG002 - the point
        return None


#: The default for every entry point, so adding this module changed no
#: behaviour anywhere until an operator asks for it.
NULL_PROGRESS: ProgressSink = NullProgress()


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class StreamProgress:
    """Write one line per event to a stream, and flush it.

    Flushing matters more than it looks: the failure this module exists to
    prevent is an operator unable to tell a working run from a wedged one, and a
    buffered stream reproduces exactly that.
    """

    def __init__(self, stream: TextIO, *, now: object = utc_now) -> None:
        self._stream = stream
        self._now = now

    def emit(self, event: ProgressEvent) -> None:
        self._stream.write(f"{self._now()} {event.render()}\n")  # type: ignore[operator]
        self._stream.flush()


__all__ = [
    "EVENT_REGISTRY",
    "EVENT_SPECS",
    "NULL_PROGRESS",
    "EventSpec",
    "NullProgress",
    "ProgressError",
    "ProgressEvent",
    "ProgressSink",
    "StreamProgress",
    "build_event",
]
