"""End-to-end negative controls that run the production audit.

A control that calls a helper proves the helper works.  These controls build a
deterministic offline epoch, hand it to an injectable transport, and then call
:func:`slot_audit.audit.run_epoch_audit` -- the same function a live run calls.
Collection, freezing, anchoring, classification, finding construction, evidence
retention and assessment all execute unmodified.  The only substitution is the
socket.

Each control injects one specific defect and asserts that the *final* output
names it:

``removed_known_block``
    A block that demonstrably exists is removed from one provider.  The run must
    emit ``PROVIDER_HOLE`` -- never ``PROTOCOL_SKIPPED`` -- and the finding must
    cite the range response, the direct response and the ground-truth header.

``corrupted_previous_blockhash``
    A ``previousBlockhash`` is corrupted in the raw response.  The run must
    report ``PREVIOUS_BLOCKHASH_MISMATCH`` rather than pass quietly.

The fixtures are generated from fixed seeds, so the archive bytes, its digest
and its root CID are identical on every machine and every run.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from pydantic import SecretStr

from .assessment import GateStatus
from .audit import AuditRun, NegativeControlResult, run_epoch_audit
from .base58 import base58_encode
from .car import RAW_CODEC, CarBlock, Cid, cbor_encode, encode_car
from .config import (
    ContinuityConfig,
    EpochAuditConfig,
    EpochLimitsConfig,
    EpochProviderConfig,
    GroundTruthConfig,
    PopulationConfig,
    ResolvedEpochAuditConfig,
    ResolvedProvider,
    ScopeConfig,
    ThresholdConfig,
)
from .continuity import LinkOutcome
from .evidence import EvidenceStore, endpoint_fingerprint, endpoint_host_fingerprint, utc_now
from .groundtruth import (
    BLOCK_NODE_KIND,
    ENTRY_NODE_KIND,
    EPOCH_NODE_KIND,
    MEASURED_ARTIFACT_FACT,
    SUBSET_NODE_KIND,
    ArchivalProbeWindow,
    CarBlockHeaderExtractor,
    ConstantProvenance,
    EpochGroundTruthSpec,
    GroundTruthHeader,
    PinnedConstant,
)
from .transport import AuditRpcClient, ScriptedRpcError, ScriptedTransport
from .verdict import Verdict

CONTROL_SOURCE_COMMIT = "c0000000000000000000000000000000000000c1"
CONTROL_EPOCH = 900_100
CONTROL_FIRST_SLOT = 388_843_200
CONTROL_POSITIONS = 32
CONTROL_PRODUCED = 24
#: One fixture provider is given a narrow getBlocks capability, the way the real
#: provider-b has one, so the fixture epoch is collected in several calls from
#: one endpoint and a single call from the other -- the difference a global chunk
#: size cannot express. Four rather than the real six, because the fixture skips
#: every fourth position and the window has to end on a skipped one: a six-wide
#: window over a period-four skip pattern does not exist.
CONTROL_GETBLOCKS_POSITIONS = 4
PROVIDER_A_URL = "https://control-a.invalid/rpc?api-key=control-a"
PROVIDER_B_URL = "https://control-b.invalid/rpc?api-key=control-b"

_SKIPPED_SLOT_ERROR = (
    -32009,
    "Slot {slot} was skipped, or missing due to ledger jump to recent snapshot",
)


def _deterministic_digest(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()


def _deterministic_hash(label: str) -> str:
    return base58_encode(_deterministic_digest(label))


#: Entries per simulated block. More than one on purpose: "the last entry" has to
#: be a choice the reader makes, not the only entry there was.
CONTROL_ENTRIES_PER_BLOCK = 3

#: Any fixed time; the fixture asserts nothing about it, but the real archive
#: carries one and a tuple that omitted it would not be the real shape.
CONTROL_BLOCKTIME = 1_603_254_141

#: The "this block has no rewards" link, exactly as the published archive spells
#: it: raw codec, identity multihash, empty digest. Kept here so that the fixture
#: exercises the CID the reader must carry rather than a convenient stand-in.
CONTROL_REWARDS_SENTINEL = Cid(1, RAW_CODEC, 0x00, b"")


@dataclass(frozen=True, slots=True)
class SimulatedEpoch:
    """A complete, tiny, deterministic epoch with its own verifiable archive."""

    spec: EpochGroundTruthSpec
    headers: Mapping[int, GroundTruthHeader]
    predecessor: GroundTruthHeader
    car_bytes: bytes

    @property
    def produced_slots(self) -> tuple[int, ...]:
        return tuple(sorted(self.headers))

    def header_for(self, slot: int) -> GroundTruthHeader | None:
        """Every block this fixture knows of, boundary included.

        The boundary block is a fact about the world whether or not the archive
        contains it, so the fixture keeps it either way. Only the archive bytes
        change with ``include_boundary_row``.
        """

        if slot == self.predecessor.slot:
            return self.predecessor
        return self.headers.get(slot)


def build_simulated_epoch(
    *,
    epoch: int = CONTROL_EPOCH,
    first_slot: int = CONTROL_FIRST_SLOT,
    positions: int = CONTROL_POSITIONS,
    produced: int = CONTROL_PRODUCED,
    include_boundary_row: bool = True,
) -> SimulatedEpoch:
    """Build the fixture epoch and the CAR that is its ground truth.

    The archive's digest and root CID are computed from the bytes just built, so
    the pinned specification below describes this archive and no other.

    ``include_boundary_row=False`` builds the archive a published single-epoch
    one actually is: containing its own epoch and nothing before it. The epoch's
    coverage must still be establishable from it, and the hash of the block before
    the epoch must come from somewhere else or be reported unavailable.
    """

    if not 0 < produced <= positions:
        raise ValueError("produced must be within the scheduled positions")
    last_slot = first_slot + positions - 1
    # A fixed, spread-out skip pattern: every fourth position after the first.
    all_positions = list(range(first_slot, last_slot + 1))
    skipped = {
        slot for index, slot in enumerate(all_positions) if index % 4 == 3
    }
    produced_slots = [slot for slot in all_positions if slot not in skipped]
    while len(produced_slots) > produced:
        skipped.add(produced_slots.pop())
    if len(produced_slots) != produced:
        raise ValueError("could not build the requested produced-block count")

    predecessor_slot = first_slot - 1
    # Nothing precedes the boundary block inside this archive, and the archive is
    # the only thing a derivation may read, so its previousBlockhash is absent.
    predecessor = GroundTruthHeader(
        slot=predecessor_slot,
        blockhash=_deterministic_hash(f"block/{predecessor_slot}"),
        previous_blockhash=None,
        parent_slot=predecessor_slot - 1,
    )
    headers: dict[int, GroundTruthHeader] = {}
    parent = predecessor
    for slot in produced_slots:
        header = GroundTruthHeader(
            slot=slot,
            blockhash=_deterministic_hash(f"block/{slot}"),
            # The first block's predecessor is only stateable when the archive
            # carries it. Leaving the fixture's value in place while the archive
            # omitted the row would make the fixture disagree with its own bytes.
            previous_blockhash=(
                parent.blockhash if include_boundary_row or parent is not predecessor else None
            ),
            parent_slot=parent.slot,
        )
        headers[slot] = header
        parent = header

    # The archive is written the way the published one is: every node a positional
    # tuple, a block's entries emitted immediately before the block that owns
    # them, and the epoch node last. A fixture that arranged any of that
    # differently would let a reader pass here and fail on the real file.
    blocks: list[CarBlock] = []
    child_cids: list[Cid] = []

    def _emit(node: object) -> Cid:
        data = cbor_encode(node)
        cid = Cid.for_data(data)
        blocks.append(CarBlock(cid=cid, data=data))
        return cid

    emitted = (
        (predecessor, *(headers[slot] for slot in produced_slots))
        if include_boundary_row
        else tuple(headers[slot] for slot in produced_slots)
    )
    emitted_slots = [header.slot for header in emitted]
    for header in emitted:
        entry_cids: list[Cid] = []
        for index in range(CONTROL_ENTRIES_PER_BLOCK):
            # The block's hash is its LAST entry's hash, so only that entry is
            # labelled for the block; the others exist to make "the last one" a
            # real selection rather than the only candidate.
            last = index == CONTROL_ENTRIES_PER_BLOCK - 1
            label = f"block/{header.slot}" if last else f"entry/{header.slot}/{index}"
            entry_cids.append(
                _emit([ENTRY_NODE_KIND, 12_500, _deterministic_digest(label), []])
            )
        child_cids.append(
            _emit(
                [
                    BLOCK_NODE_KIND,
                    header.slot,
                    [[0, -1]],
                    entry_cids,
                    [header.parent_slot, CONTROL_BLOCKTIME, None],
                    CONTROL_REWARDS_SENTINEL,
                ]
            )
        )
    # **Two subsets, both carrying blocks.** The published archive is
    # Epoch -> Subset -> Block, and epoch 99 has eighteen subsets of roughly
    # 24,000 slots each. A fixture with one subset would never exercise the
    # choice of *which* subset covers a slot: it would only prove that a reader
    # can follow the single link there is -- the same reason each block here
    # carries three entries rather than one. Two is the smallest number that
    # makes picking the wrong one possible.
    halfway = (len(child_cids) + 1) // 2
    parts = (
        list(zip(child_cids, emitted_slots, strict=True))[:halfway],
        list(zip(child_cids, emitted_slots, strict=True))[halfway:],
    )
    subset_cids = [
        _emit(
            [
                SUBSET_NODE_KIND,
                part[0][1],
                part[-1][1],
                [cid for cid, _slot in part],
            ]
        )
        for part in parts
    ]
    root_cid = _emit([EPOCH_NODE_KIND, epoch, subset_cids])
    car_bytes = encode_car([root_cid], blocks)

    # The fixture's probe window is read off the fixture's own skip pattern, the
    # way the pinned one is read off the published slot list: the last position
    # is skipped and every earlier one is produced. Computed rather than typed,
    # because a typed window would silently stop matching the moment the skip
    # pattern changed.
    window_last = next(
        slot
        for slot in sorted(skipped)
        if slot - CONTROL_GETBLOCKS_POSITIONS + 1 >= first_slot
        and all(
            candidate in headers
            for candidate in range(slot - CONTROL_GETBLOCKS_POSITIONS + 1, slot)
        )
    )
    probe_window = ArchivalProbeWindow(
        first_slot=window_last - CONTROL_GETBLOCKS_POSITIONS + 1,
        last_slot=window_last,
        skipped_slot=window_last,
        source=f"build_simulated_epoch skip pattern for epoch {epoch}",
    )

    spec = EpochGroundTruthSpec(
        epoch=epoch,
        first_slot=first_slot,
        last_slot=last_slot,
        scheduled_slot_positions=positions,
        produced_blocks=len(headers),
        skipped_slots=positions - len(headers),
        predecessor_boundary_slot=predecessor_slot,
        slots_file_name=f"{epoch}.slots.txt",
        car_root_cid=root_cid.encode(),
        car_sha256=hashlib.sha256(car_bytes).hexdigest(),
        source_commit=CONTROL_SOURCE_COMMIT,
        probe_window=probe_window,
        provenance=ConstantProvenance(
            source=(
                "generated deterministically by build_simulated_epoch in this "
                "repository"
            ),
            verified_against_archive=True,
            verified_by=(
                "the archive bytes this function had just written, in this "
                "process. Tautological, and honestly so: the fixture measures "
                "its own output and says that is what verified it, rather than "
                "claiming an archive verified it"
            ),
            note=(
                "The digest and root CID are computed from the archive bytes that "
                "were just built, so they describe this archive by construction."
            ),
            constants=tuple(
                PinnedConstant(
                    name,
                    MEASURED_ARTIFACT_FACT,
                    "computed by build_simulated_epoch from the bytes it had "
                    "just written, in this process",
                )
                for name in (
                    "epoch",
                    "first_slot",
                    "last_slot",
                    "scheduled_slot_positions",
                    "produced_blocks",
                    "skipped_slots",
                    "predecessor_boundary_slot",
                    "slots_file_name",
                    "car_root_cid",
                    "car_sha256",
                    "source_commit",
                    "probe_window",
                )
            ),
        ),
    )

    return SimulatedEpoch(
        spec=spec,
        headers=headers,
        predecessor=predecessor,
        car_bytes=car_bytes,
    )


@dataclass(slots=True)
class LedgerDefects:
    """The defects a control injects into one provider's answers."""

    dropped_slots: frozenset[int] = frozenset()
    corrupted_previous_blockhash: Mapping[int, str] = field(default_factory=dict)


class SimulatedProviderLedger:
    """A provider's whole view of the fixture epoch, defects included."""

    def __init__(
        self,
        epoch: SimulatedEpoch,
        *,
        defects: LedgerDefects | None = None,
        version: str = "1.18.26",
    ) -> None:
        self.epoch = epoch
        self.defects = defects or LedgerDefects()
        self.version = version

    def visible_slots(self) -> list[int]:
        return [
            slot for slot in self.epoch.produced_slots if slot not in self.defects.dropped_slots
        ]

    def handle(self, url: str, method: str, params: list[Any]) -> Any:
        if method == "getVersion":
            return {"solana-core": self.version, "feature-set": 3_241_752_244}
        if method == "getBlocks":
            start, end = int(params[0]), int(params[1])
            return [slot for slot in self.visible_slots() if start <= slot <= end]
        if method == "getBlock":
            return self._get_block(int(params[0]))
        raise ScriptedRpcError(-32601, f"Method not found: {method}")

    def _get_block(self, slot: int) -> Any:
        header = self.epoch.headers.get(slot)
        if header is None or slot in self.defects.dropped_slots:
            code, template = _SKIPPED_SLOT_ERROR
            raise ScriptedRpcError(code, template.format(slot=slot))
        previous = header.previous_blockhash
        if previous is None:
            # A provider answers out of its own ledger, so it states a
            # previousBlockhash even where this epoch's archive cannot supply
            # one. A fixture that returned null here would make the boundary
            # untestable at exactly the block it needs testing at.
            parent = self.epoch.header_for(header.parent_slot)
            previous = None if parent is None else parent.blockhash
        previous = self.defects.corrupted_previous_blockhash.get(slot, previous)
        return {
            "blockhash": header.blockhash,
            "previousBlockhash": previous,
            "parentSlot": header.parent_slot,
            "blockHeight": slot - self.epoch.spec.first_slot,
            "blockTime": 1_600_000_000 + slot,
        }

def build_control_config(epoch: SimulatedEpoch) -> EpochAuditConfig:
    """Restate the fixture spec as a complete, defaults-free configuration."""

    spec = epoch.spec
    return EpochAuditConfig(
        schema_version=1,
        population=PopulationConfig(
            definition=(
                f"every scheduled slot position of epoch {spec.epoch} "

            ),
            unit="scheduled slot position",
            description="deterministic offline fixture epoch used by the negative controls",
        ),
        scope=ScopeConfig(
            epoch=spec.epoch,
            first_slot=spec.first_slot,
            last_slot=spec.last_slot,
            scheduled_slot_positions=spec.scheduled_slot_positions,
            commitment="finalized",
        ),
        thresholds=ThresholdConfig(
            indeterminate_threshold="0.01",
            denominator_policy="determinate_positions_only",
            materiality_threshold="0.0001",
            minimum_provider_agreement="0.99",
        ),
        continuity=ContinuityConfig(hash_link_validation_population="all_produced_blocks"),
        limits=EpochLimitsConfig(max_requests_per_provider=5_000, max_retries=3),
        ground_truth=GroundTruthConfig(
            source="old_faithful_car",
            car_path_env="CONTROL_CAR_PATH",
            car_sha256=spec.car_sha256,
            car_root_cid=spec.car_root_cid,
            source_commit=spec.source_commit,
            slots_file_name=spec.slots_file_name,
            predecessor_boundary_slot=spec.predecessor_boundary_slot,
            produced_blocks=spec.produced_blocks,
            skipped_slots=spec.skipped_slots,
            extractor="car_block_header",
            endpoint_env=None,
            boundary_bundle_path=None,
        ),
        providers=[
            # Deliberately unequal, and deliberately narrow on one side: the two
            # audited endpoints differ here by three orders of magnitude, and a
            # fixture giving both the same capability could not tell a run that
            # chunks per provider from one that chunks globally.
            EpochProviderConfig(
                name="control-a",
                url_env="CONTROL_PROVIDER_A_URL",
                rps=50.0,
                max_getblocks_positions=spec.scheduled_slot_positions,
            ),
            EpochProviderConfig(
                name="control-b",
                url_env="CONTROL_PROVIDER_B_URL",
                rps=50.0,
                max_getblocks_positions=CONTROL_GETBLOCKS_POSITIONS,
            ),
        ],
    )


def resolve_control_config(
    config: EpochAuditConfig,
    *,
    car_path: Path,
    urls: tuple[str, str] = (PROVIDER_A_URL, PROVIDER_B_URL),
) -> ResolvedEpochAuditConfig:
    """Resolve a fixture configuration without consulting the environment.

    ``urls`` is a parameter so a fixture can construct the degenerate case of two
    providers resolving to one endpoint. :func:`resolve_epoch_config` refuses to
    build that from real configuration, which is why the ``distinct_endpoints``
    gate needs another route to be exercised at all.
    """

    providers = tuple(
        ResolvedProvider(
            name=model.name,
            url_env=model.url_env,
            url=SecretStr(url),
            rps=model.rps,
            max_getblocks_positions=model.max_getblocks_positions,
            endpoint_fingerprint=endpoint_fingerprint(url),
            host_fingerprint=endpoint_host_fingerprint(url),
        )
        for model, url in zip(config.providers, urls, strict=True)
    )
    return ResolvedEpochAuditConfig(
        config=config,
        providers=providers,
        car_path=str(car_path),
        anchor_endpoint=None,
        anchor_endpoint_fingerprint=None,
        anchor_host_fingerprint=None,
    )


def _materialize_fixture(directory: Path, epoch: SimulatedEpoch) -> Path:
    """Write the fixture archive to disk (synchronously, before the run)."""

    directory.mkdir(parents=True, exist_ok=True)
    car_path = directory / f"epoch-{epoch.spec.epoch}.car"
    car_path.write_bytes(epoch.car_bytes)
    return car_path


async def run_control_audit(
    *,
    directory: Path,
    epoch: SimulatedEpoch,
    defects_by_provider: Mapping[str, LedgerDefects],
    now: Callable[[], str] = utc_now,
    run_negative_controls: bool = False,
) -> AuditRun:
    """Run the real audit against the fixture epoch through a scripted transport."""

    car_path = _materialize_fixture(directory, epoch)
    config = build_control_config(epoch)
    resolved = resolve_control_config(config, car_path=car_path)
    ledgers = {
        provider.name: SimulatedProviderLedger(
            epoch,
            defects=defects_by_provider.get(provider.name, LedgerDefects()),
        )
        for provider in resolved.providers
    }
    evidence = EvidenceStore(directory / "evidence")

    def client_factory(provider: ResolvedProvider) -> AuditRpcClient:
        ledger = ledgers[provider.name]
        return AuditRpcClient(
            provider=provider.name,
            url=provider.rpc_url,
            endpoint_fingerprint=provider.endpoint_fingerprint,
            transport=ScriptedTransport(ledger.handle),
            evidence=evidence,
            clock=now,
            max_requests=config.limits.max_requests_per_provider,
            max_retries=config.limits.max_retries,
        )

    return await run_epoch_audit(
        resolved,
        evidence=evidence,
        client_factory=client_factory,
        results_dir=directory,
        spec=epoch.spec,
        extractor=CarBlockHeaderExtractor(source_commit=epoch.spec.source_commit),
        run_negative_controls=run_negative_controls,
        chunk_size=epoch.spec.scheduled_slot_positions,
        now=now,
    )


async def control_removed_known_block(
    *, directory: Path, now: Callable[[], str] = utc_now
) -> NegativeControlResult:
    """Remove a block that provably exists and require a PROVIDER_HOLE."""

    epoch = build_simulated_epoch()
    produced = epoch.produced_slots
    target = produced[len(produced) // 2]
    run = await run_control_audit(
        directory=directory,
        epoch=epoch,
        defects_by_provider={"control-a": LedgerDefects(dropped_slots=frozenset({target}))},
        now=now,
    )
    matching = [
        finding
        for finding in run.findings
        if finding.slot == target and finding.provider == "control-a"
    ]
    finding = matching[0] if matching else None
    verdicts = {
        outcome.slot: dict(outcome.verdicts)
        for outcome in run.tally.candidate_holes
    }
    observed_verdict = verdicts.get(target, {}).get("control-a")
    skipped_count = run.tally.verdict_counts["control-a"][Verdict.PROTOCOL_SKIPPED.value]
    expected_skips = epoch.spec.skipped_slots
    detected = (
        finding is not None
        and finding.verdict is Verdict.PROVIDER_HOLE
        and observed_verdict is Verdict.PROVIDER_HOLE
        and finding.complete
        and bool(finding.blockhash and finding.previous_blockhash)
        and finding.parent_slot >= 0
        and skipped_count == expected_skips
        and "range_response" in finding.evidence
        and "direct_response" in finding.evidence
        and "ground_truth_header" in finding.evidence
    )
    detail = (
        f"removed produced slot {target} from control-a; "
        + (
            f"classified {observed_verdict} with evidence "
            f"{sorted(finding.evidence)}"
            if finding is not None
            else "no finding was produced"
        )
    )
    return NegativeControlResult(
        control_id="removed_known_block",
        title="Removing a block known to exist yields PROVIDER_HOLE",
        detected=detected,
        detail=detail,
        observed={
            "removed_slot": target,
            "finding_count": len(run.findings),
            "verdict": None if observed_verdict is None else observed_verdict.value,
            "became_protocol_skipped": observed_verdict is Verdict.PROTOCOL_SKIPPED,
            "protocol_skipped_count": skipped_count,
            "expected_protocol_skipped_count": expected_skips,
            "finding_blockhash": None if finding is None else finding.blockhash,
            "finding_previous_blockhash": (
                None if finding is None else finding.previous_blockhash
            ),
            "finding_parent_slot": None if finding is None else finding.parent_slot,
            "finding_source": None if finding is None else finding.source,
            "evidence_keys": sorted(finding.evidence) if finding else [],
            "evidence_refs": (
                {
                    name: ref.describe()
                    for name, ref in sorted(finding.evidence.items())
                }
                if finding
                else {}
            ),
            "control_manifest_ok": run.evidence_root.exists(),
        },
    )


async def control_corrupted_previous_blockhash(
    *, directory: Path, now: Callable[[], str] = utc_now
) -> NegativeControlResult:
    """Corrupt a previousBlockhash in the raw response and require detection."""

    epoch = build_simulated_epoch()
    produced = epoch.produced_slots
    target = produced[2]
    corrupted = _deterministic_hash(f"corrupt/{target}")
    run = await run_control_audit(
        directory=directory,
        epoch=epoch,
        defects_by_provider={
            "control-a": LedgerDefects(
                corrupted_previous_blockhash={target: corrupted}
            )
        },
        now=now,
    )
    mismatched = [
        link
        for result in run.continuity
        for link in result.links
        if link.outcome is LinkOutcome.PREVIOUS_BLOCKHASH_MISMATCH
    ]
    gate = run.assessment.gate("hash_link_continuity")
    detected = (
        any(link.slot == target for link in mismatched)
        and gate.status is GateStatus.FAIL
    )
    return NegativeControlResult(
        control_id="corrupted_previous_blockhash",
        title="A corrupted previousBlockhash surfaces as PREVIOUS_BLOCKHASH_MISMATCH",
        detected=detected,
        detail=(
            f"corrupted previousBlockhash of slot {target} in control-a's raw getBlock "
            f"response; {len(mismatched)} mismatch(es) reported, continuity gate "
            f"{gate.status.value}"
        ),
        observed={
            "corrupted_slot": target,
            "injected_previous_blockhash": corrupted,
            "expected_previous_blockhash": epoch.headers[target].previous_blockhash,
            "mismatch_count": len(mismatched),
            "mismatched_slots": sorted({link.slot for link in mismatched}),
            "outcome": LinkOutcome.PREVIOUS_BLOCKHASH_MISMATCH.value,
            "continuity_gate_status": gate.status.value,
            "silently_passed": not mismatched,
        },
    )


CONTROLS: tuple[tuple[str, Callable[..., Any]], ...] = (
    ("removed_known_block", control_removed_known_block),
    ("corrupted_previous_blockhash", control_corrupted_previous_blockhash),
)


async def run_all_negative_controls(
    *, results_dir: str | Path, now: Callable[[], str] = utc_now
) -> tuple[NegativeControlResult, ...]:
    """Run every shipped control through the production audit path."""

    root = Path(results_dir)
    results: list[NegativeControlResult] = []
    for name, control in CONTROLS:
        results.append(await control(directory=root / name, now=now))
    return tuple(results)


__all__ = [
    "CONTROLS",
    "CONTROL_EPOCH",
    "LedgerDefects",
    "SimulatedEpoch",
    "SimulatedProviderLedger",
    "build_control_config",
    "build_simulated_epoch",
    "control_corrupted_previous_blockhash",
    "control_removed_known_block",
    "resolve_control_config",
    "run_all_negative_controls",
    "run_control_audit",
]
