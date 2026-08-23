"""A configurable simulated endpoint for attacking the live preflight.

The preflight cannot be run against a real provider from here -- there are no
credentials, and running it is the operator's action, not this repository's. So
every property it claims has to be established against endpoints that behave
badly on purpose: one that ignores ``minContextSlot``, one that serves a block it
just omitted from its own enumeration, one that has pruned the audited epoch, one
that answers with a code the table has never heard of, one that answers the
epoch-reach question with a bare integer, one that answers a pinned historical
slot from whatever bank it happens to be on -- which is what every ordinary
mainnet endpoint does -- and one that writes a URL into its version string.

Each of those is a real thing an endpoint does. The fixture exists so that the
preflight's fail-closed behaviour is executed rather than asserted.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from slot_audit.config import EpochAuditConfig, ResolvedProvider, resolve_providers
from slot_audit.evidence import EvidenceStore
from slot_audit.negative_controls import (
    PROVIDER_A_URL,
    PROVIDER_B_URL,
    build_control_config,
    build_simulated_epoch,
)
from slot_audit.preflight import (
    DEFAULT_PREFLIGHT_ATTEMPTS,
    DEFAULT_PROBE_WINDOW_SLOTS,
    SYSTEM_PROGRAM,
    PreflightReport,
    run_preflight,
)
from slot_audit.transport import AuditRpcClient, ScriptedRpcError, ScriptedTransport

#: Above the fixture epoch's slots, so the configured epoch is genuinely in this
#: simulated endpoint's past.
SIMULATED_FINALIZED_SLOT = 400_000_000

#: Positions the simulated endpoint says it never produced. Deterministic so the
#: probe finds the same one on every machine.
SKIP_MODULUS = 7


def block_cleaned_up_message(slot: int, first_available_block: int) -> str:
    """The words a real node puts on the wire with -32001.

    Transcribed from agave's ``RpcCustomError::BlockCleanedUp``, sentence-initial
    capital and all. This fixture's job is to imitate the endpoint, and never to
    fit the parser reading it: the lowercase paraphrase that stood here before
    matched a case-sensitive regex perfectly, so the suite stayed green while
    every real mainnet -32001 parsed to nothing.
    """

    return (
        f"Block {slot} cleaned up, does not exist on node. "
        f"First available block: {first_available_block}"
    )


@dataclass(frozen=True)
class ServesRaw:
    """Answer the configured-epoch probe with this value, whatever it is.

    Distinct from an ``int`` ``epoch_reach``, which means an error *code*: this
    is a successful JSON-RPC ``result`` carrying whatever the endpoint felt like
    sending. Real deployments produce this -- a caching layer or a load balancer
    answering in front of the node, a gateway that rewrites responses -- and the
    audit's most expensive precondition ("this endpoint still holds the epoch")
    is exactly the one that must not be satisfiable by an arbitrary 200.
    """

    value: Any


@dataclass
class EndpointBehaviour:
    """Everything about the simulated endpoint a test might want to break."""

    version: Any = field(
        default_factory=lambda: {"solana-core": "1.18.22", "feature-set": 4215500110}
    )
    finalized_slot: Any = SIMULATED_FINALIZED_SLOT
    #: ``False`` makes the endpoint enumerate every position, so the probe that
    #: needs a skipped one cannot be built.
    has_skips: bool = True
    #: ``None`` means the endpoint ignores minContextSlot and answers anyway.
    min_context_code: int | None = -32016
    #: The code returned for a position the endpoint omitted from getBlocks.
    skipped_slot_code: int | None = -32007
    #: "served", "skipped", "pruned", an int error code to raise instead, or a
    #: :class:`ServesRaw` holding a successful result that is not a block.
    epoch_reach: Any = "served"
    #: ``True`` models an archival endpoint that can serve state *at* a
    #: historical slot, so ``context.slot`` comes back equal to the requested
    #: ``minContextSlot``. ``False`` models an ordinary mainnet RPC, which
    #: answers from whatever bank it is on and reports that slot instead --
    #: measured against two real endpoints on 2026-08-23, both of which returned
    #: their current slot for a pinned slot five years in the past.
    serves_pinned_context: bool = True
    #: Override the pinned-slot probe's answer entirely. A
    #: :class:`ServesRaw` here makes the endpoint reply with any successful
    #: value, which is how the shape discipline is attacked.
    pinned_answer: Any = None
    first_available_block: int = 380_000_000
    #: Text the endpoint puts in its error messages. Provider-controlled prose.
    error_prose: str = ""
    #: Methods that should fail at the transport level every time.
    dead_methods: frozenset[str] = frozenset()

    def skipped(self, slot: int) -> bool:
        return self.has_skips and slot % SKIP_MODULUS == 0


class SimulatedEndpoint:
    """A handler for :class:`ScriptedTransport` with configurable misbehaviour."""

    def __init__(
        self, behaviour: EndpointBehaviour, *, configured_first_slot: int
    ) -> None:
        self.behaviour = behaviour
        self.configured_first_slot = configured_first_slot
        self.calls: list[tuple[str, list[Any]]] = []

    def _prose(self, base: str) -> str:
        extra = self.behaviour.error_prose
        return f"{base} {extra}".strip()

    def handle(self, url: str, method: str, params: Sequence[Any]) -> Any:
        from slot_audit.transport import TransportError

        self.calls.append((method, list(params)))
        behaviour = self.behaviour
        if method in behaviour.dead_methods:
            raise TransportError("transport failure: SimulatedFailure")
        if method == "getVersion":
            return behaviour.version
        if method == "getSlot":
            return behaviour.finalized_slot
        if method == "getAccountInfo":
            options = params[1] if len(params) > 1 else {}
            requested = int(options.get("minContextSlot", 0))
            # A test may make finalized_slot deliberately malformed. The
            # pinned-slot probe does not depend on it and is sent anyway, so
            # this comparison has to survive a value that is not a number
            # instead of raising inside the fixture.
            try:
                horizon = int(behaviour.finalized_slot)
            except (TypeError, ValueError):
                horizon = None
            if (
                behaviour.min_context_code is not None
                and horizon is not None
                and requested > horizon
            ):
                raise ScriptedRpcError(
                    behaviour.min_context_code,
                    self._prose("Minimum context slot has not been reached"),
                )
            if isinstance(behaviour.pinned_answer, ServesRaw):
                # Only the pinned-slot probe asks about a pubkey that is not the
                # system program, so this override cannot disturb the -32016
                # probe beside it.
                if str(params[0]) != SYSTEM_PROGRAM:
                    return behaviour.pinned_answer.value
            # Not coerced: a test may make finalized_slot deliberately malformed,
            # and this handler must echo that rather than raise inside the
            # fixture, which would hide the behaviour under test.
            served = (
                requested if behaviour.serves_pinned_context else behaviour.finalized_slot
            )
            return {"context": {"slot": served}, "value": None}
        if method == "getBlocks":
            first, last = int(params[0]), int(params[1])
            return [
                slot for slot in range(first, last + 1) if not behaviour.skipped(slot)
            ]
        if method == "getBlock":
            slot = int(params[0])
            if slot == self.configured_first_slot:
                return self._epoch_answer(slot)
            if behaviour.skipped(slot):
                if behaviour.skipped_slot_code is None:
                    return self._block(slot)
                raise ScriptedRpcError(
                    behaviour.skipped_slot_code,
                    self._prose(f"Slot {slot} was skipped, or missing due to ledger jump"),
                )
            return self._block(slot)
        raise ScriptedRpcError(-32601, self._prose("Method not found"))

    def _epoch_answer(self, slot: int) -> Any:
        reach = self.behaviour.epoch_reach
        if reach == "served":
            return self._block(slot)
        if reach == "skipped":
            raise ScriptedRpcError(
                -32007, self._prose(f"Slot {slot} was skipped, or missing due to ledger jump")
            )
        if reach == "pruned":
            raise ScriptedRpcError(
                -32001,
                self._prose(
                    block_cleaned_up_message(
                        slot, self.behaviour.first_available_block
                    )
                ),
            )
        if isinstance(reach, ServesRaw):
            # Checked before the int branch: a raw 42 is a *result*, not a code.
            return reach.value
        if isinstance(reach, int):
            raise ScriptedRpcError(reach, self._prose("something else entirely"))
        raise AssertionError(f"unknown epoch_reach {reach!r}")

    def _block(self, slot: int) -> dict[str, Any]:
        return {
            "blockhash": f"simulated-blockhash-{slot}",
            "previousBlockhash": f"simulated-blockhash-{slot - 1}",
            "parentSlot": slot - 1,
            "blockHeight": slot,
        }


def control_providers(
    config: EpochAuditConfig, *, urls: tuple[str, str] = (PROVIDER_A_URL, PROVIDER_B_URL)
) -> tuple[ResolvedProvider, ...]:
    """Resolve the fixture providers through the production resolver."""

    environment = {
        provider.url_env: url for provider, url in zip(config.providers, urls, strict=True)
    }
    return resolve_providers(config, environment=environment)


async def run_preflight_fixture(
    *,
    directory: Path,
    behaviours: Mapping[str, EndpointBehaviour] | None = None,
    budget: int = DEFAULT_PREFLIGHT_ATTEMPTS,
    window: int = DEFAULT_PROBE_WINDOW_SLOTS,
    urls: tuple[str, str] = (PROVIDER_A_URL, PROVIDER_B_URL),
    handler_wrappers: Mapping[str, Any] | None = None,
    endpoint_sink: dict[str, SimulatedEndpoint] | None = None,
    evidence: EvidenceStore | None = None,
    max_retries: int = 3,
) -> PreflightReport:
    """Run the production preflight against simulated endpoints."""

    epoch = build_simulated_epoch()
    config = build_control_config(epoch)
    providers = control_providers(config, urls=urls)
    store = evidence or EvidenceStore(Path(directory) / "evidence")
    endpoints = {
        provider.name: SimulatedEndpoint(
            (behaviours or {}).get(provider.name, EndpointBehaviour()),
            configured_first_slot=config.scope.first_slot,
        )
        for provider in providers
    }
    if endpoint_sink is not None:
        endpoint_sink.update(endpoints)

    def client_factory(provider: ResolvedProvider, declared: int) -> AuditRpcClient:
        handler = endpoints[provider.name].handle
        wrapper = (handler_wrappers or {}).get(provider.name)
        if wrapper is not None:
            handler = wrapper(handler)
        return AuditRpcClient(
            provider=provider.name,
            url=provider.rpc_url,
            endpoint_fingerprint=provider.endpoint_fingerprint,
            transport=ScriptedTransport(handler),
            evidence=store,
            max_requests=declared,
            max_retries=max_retries,
            backoff_base=0.0,
        )

    return await run_preflight(
        config=config,
        providers=providers,
        evidence=store,
        client_factory=client_factory,
        window=window,
        budget=budget,
    )


__all__ = [
    "SIMULATED_FINALIZED_SLOT",
    "SKIP_MODULUS",
    "EndpointBehaviour",
    "ServesRaw",
    "SimulatedEndpoint",
    "block_cleaned_up_message",
    "control_providers",
    "run_preflight_fixture",
]
