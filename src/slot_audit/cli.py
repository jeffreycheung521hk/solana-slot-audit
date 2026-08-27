"""Command-line entry point for the single-epoch audit."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable, Mapping, Sequence
from functools import partial
from pathlib import Path

import anyio

from .audit import DEFAULT_EVIDENCE_SHARD_SLOTS
from .config import MAX_GETBLOCKS_POSITIONS, ConfigError
from .preflight import DEFAULT_PREFLIGHT_ATTEMPTS, MAX_PREFLIGHT_ATTEMPTS

EXIT_COMPLETE = 0
EXIT_PARTIAL = 1
EXIT_FAILED = 2

#: Solana's inclusive ``getBlocks`` range ceiling, and therefore the widest
#: batch this command will ask for. It is a ceiling on the *request*, not a
#: capability: what each endpoint can actually serve is
#: ``providers[].max_getblocks_positions`` in the configuration, and the run
#: takes the smaller of the two. Aliased to the configuration's constant so the
#: two cannot drift into disagreeing about the same number.
MAX_GET_BLOCKS_SLOTS = MAX_GETBLOCKS_POSITIONS


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="solana-slot-audit",
        description="Evidence-focused Solana RPC slot auditing",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    audit_parser = subparsers.add_parser(
        "audit",
        help=(
            "run the fail-closed single-epoch audit: two distinct providers and "
            "one Old Faithful ground-truth anchor"
        ),
    )
    audit_parser.add_argument(
        "--config",
        "-c",
        default="config.epoch-100.yaml",
        help="epoch-audit YAML configuration path",
    )
    audit_parser.add_argument(
        "--results-dir",
        "--results",
        "-o",
        default="results/epoch-audit",
        help="output directory; an existing evidence run is never overwritten",
    )
    audit_parser.add_argument(
        "--chunk-size",
        type=int,
        default=MAX_GET_BLOCKS_SLOTS,
        help=f"inclusive getBlocks chunk size (1-{MAX_GET_BLOCKS_SLOTS})",
    )
    audit_parser.add_argument(
        "--progress",
        action="store_true",
        help=(
            "report progress on stderr while the run is in flight. Operational "
            "only: nothing it prints is evidence, no gate reads it, and stdout "
            "is unchanged by this flag so a runbook parsing the verdict lines "
            "sees exactly the same bytes either way"
        ),
    )
    audit_parser.add_argument(
        "--shard-slots",
        type=int,
        default=DEFAULT_EVIDENCE_SHARD_SLOTS,
        help=(
            "how many slots one evidence shard covers; each shard seals its own "
            "manifest as it completes, so this is also how much collection an "
            f"interrupted run leaves unsealed (default {DEFAULT_EVIDENCE_SHARD_SLOTS})"
        ),
    )

    audit_parser.add_argument(
        "--resume",
        action="store_true",
        help=(
            "continue an interrupted run in --results-dir instead of refusing it. "
            "Shards that sealed are kept and re-verified on the way in; a shard "
            "left open is of unknown completeness and is discarded by the "
            "instrument, counted, and named in the resumed run's own provenance"
        ),
    )

    preflight_parser = subparsers.add_parser(
        "preflight",
        help=(
            "send a handful of declared probes to the configured endpoints and "
            "check that they use this build's error codes the way it reads them"
        ),
    )
    preflight_parser.add_argument(
        "--config",
        "-c",
        default="config.epoch-100.yaml",
        help="epoch-audit YAML configuration path",
    )
    preflight_parser.add_argument(
        "--results-dir",
        "--results",
        "-o",
        default="results/preflight",
        help="output directory; an existing evidence run is never overwritten",
    )
    preflight_parser.add_argument(
        "--budget",
        type=int,
        default=DEFAULT_PREFLIGHT_ATTEMPTS,
        help=(
            "hard per-endpoint attempt budget; refused below the plan's needs "
            f"and above the ceiling of {MAX_PREFLIGHT_ATTEMPTS} "
            f"(default {DEFAULT_PREFLIGHT_ATTEMPTS})"
        ),
    )
    preflight_parser.add_argument(
        "--json", action="store_true", help="emit the report as JSON"
    )

    probe_parser = subparsers.add_parser(
        "probe-car",
        help=(
            "stream a prefix of an Old Faithful CAR and report the node shapes it "
            "actually contains"
        ),
    )
    probe_parser.add_argument("--car", required=True, help="path to the CAR file")
    probe_parser.add_argument(
        "--max-blocks",
        type=int,
        default=None,
        help="stop after this many blocks (omit to scan the whole archive)",
    )
    probe_parser.add_argument(
        "--json", action="store_true", help="emit the census as JSON"
    )

    replay_parser = subparsers.add_parser(
        "replay",
        help=(
            "re-perform a sealed run from its own evidence, without touching the "
            "network, and check that the conclusion reproduces"
        ),
    )
    replay_parser.add_argument(
        "--evidence-dir", required=True, help="the evidence directory to replay"
    )
    replay_parser.add_argument(
        "--output-dir",
        required=True,
        help="where to write the replay's own evidence and reports",
    )
    replay_parser.add_argument(
        "--json", action="store_true", help="emit the comparison as JSON"
    )

    verify_parser = subparsers.add_parser(
        "verify-evidence",
        help="closed-world verification of an evidence manifest",
    )
    verify_parser.add_argument(
        "--evidence-dir",
        required=True,
        help="the evidence directory containing manifest.json",
    )
    verify_parser.add_argument(
        "--results-dir",
        default=None,
        help=(
            "also compare summary.md and result.json in this directory against the "
            "sealed copies inside the evidence store (defaults to the evidence "
            "directory's parent)"
        ),
    )
    return parser


async def run_epoch_audit_command(
    config_path: str,
    results_dir: str,
    *,
    chunk_size: int,
    shard_slots: int = DEFAULT_EVIDENCE_SHARD_SLOTS,
    resume: bool = False,
    environment: Mapping[str, str] | None = None,
    progress: bool = False,
    transport_factory: Callable[[], object] | None = None,
) -> int:
    """Load, resolve and run one single-epoch audit, then write the reports.

    ``progress`` writes to **stderr**, never stdout. The four lines this command
    prints are what a runbook reads, and interleaving twenty-two hours of
    heartbeat into them would turn a machine-readable surface into something
    that has to be grepped. Redirecting stderr is how an operator files the
    heartbeat; nothing about it is evidence.

    ``transport_factory`` is the seam ``preflight_command`` already declares, for
    the same reason it declares it: the socket is a parameter by design, so this
    command can be executed end to end against a simulated endpoint rather than
    being the one layer no test reaches.
    """

    from .audit import run_epoch_audit
    from .config import load_epoch_config, read_environment, resolve_epoch_config
    from .evidence import EvidenceStore, resume_for_run
    from .progress import NULL_PROGRESS, StreamProgress
    from .report import write_reports
    from .transport import AuditRpcClient, HttpxTransport

    model = load_epoch_config(config_path)
    merged = read_environment(config_path, environment=environment)
    resolved = resolve_epoch_config(model, environment=merged)
    output_dir = Path(results_dir)
    if resume:
        evidence, resume_events = resume_for_run(output_dir / "evidence")
    else:
        evidence, resume_events = EvidenceStore(output_dir / "evidence"), ()

    build_transport = transport_factory or HttpxTransport

    def client_factory(provider):  # type: ignore[no-untyped-def]
        return AuditRpcClient(
            provider=provider.name,
            url=provider.rpc_url,
            endpoint_fingerprint=provider.endpoint_fingerprint,
            transport=build_transport(),  # type: ignore[operator]
            evidence=evidence,
            commitment=model.scope.commitment,
            rps=provider.rps,
            max_requests=model.limits.max_requests_per_provider,
            max_retries=model.limits.max_retries,
        )

    boundary = None
    bundle_path = resolved.config.ground_truth.boundary_bundle_path
    if bundle_path:
        from .groundtruth import (
            PACKAGED_BOUNDARY_BUNDLE,
            CarBlockHeaderExtractor,
            boundary_from_walk,
            packaged_boundary_bundle,
            pinned_spec,
        )

        identity = CarBlockHeaderExtractor(
            source_commit=pinned_spec(model.scope.epoch).source_commit
        ).identity
        # The evidence is built by walking the artifact, never by reading a
        # document that says what the artifact would have shown. A bundle that
        # states its own root would be checked against itself.
        if bundle_path == PACKAGED_BOUNDARY_BUNDLE:
            with packaged_boundary_bundle() as artifact:
                boundary = boundary_from_walk(artifact, extractor=identity)
        else:
            boundary = boundary_from_walk(bundle_path, extractor=identity)

    run = await run_epoch_audit(
        resolved,
        evidence=evidence,
        boundary=boundary,
        client_factory=client_factory,
        results_dir=output_dir,
        chunk_size=chunk_size,
        shard_slots=shard_slots,
        progress=StreamProgress(sys.stderr) if progress else NULL_PROGRESS,
        resume_events=resume_events,
    )
    summary_path, result_path = write_reports(run, results_dir=output_dir)
    print(f"instrument validation: {run.assessment.status.value}")
    print(f"result: {run.conclusion.result.value}")
    print(f"summary: {summary_path}")
    print(f"machine-readable result: {result_path}")
    return EXIT_COMPLETE if run.conclusion.result.value != "NO_CONCLUSION" else EXIT_PARTIAL


async def replay_command(
    evidence_dir: str, output_dir: str, *, as_json: bool
) -> int:
    """Re-perform a run from its evidence and report whether it reproduced."""

    from .replay import replay_audit
    from .report import write_reports

    result, run = await replay_audit(evidence_dir, output_dir=output_dir)
    write_reports(run, results_dir=output_dir)
    if as_json:
        print(json.dumps(result.to_payload(), indent=2, sort_keys=True))
    else:
        print(result.describe())
    return EXIT_COMPLETE if result.reproduced else EXIT_FAILED


async def preflight_command(
    config_path: str,
    results_dir: str,
    *,
    budget: int,
    as_json: bool,
    environment: Mapping[str, str] | None = None,
    transport_factory: Callable[[], object] | None = None,
) -> int:
    """Probe the configured endpoints, retain everything, and report.

    There is no window option. The window is a pinned property of the audited
    epoch -- read off that epoch's published slot list, stating which of its
    positions was never produced -- so it is looked up, not chosen. An operator
    who could widen it could turn the one probe that compares an endpoint's
    enumeration against ground truth into a probe of an epoch nobody is auditing.

    ``transport_factory`` is the same seam the audit already declares: the
    instrument's whole design is that the socket is a parameter, so the command
    itself can be driven end to end against a simulated endpoint rather than
    being the one layer nobody exercises.
    """

    from .config import load_epoch_config, read_environment, resolve_providers
    from .evidence import EvidenceStore
    from .groundtruth import pinned_spec
    from .preflight import (
        run_preflight,
        validate_budget,
        validate_probe_window,
        write_preflight_report,
    )
    from .transport import AuditRpcClient, HttpxTransport

    model = load_epoch_config(config_path)
    merged = read_environment(config_path, environment=environment)
    probe_window = pinned_spec(model.scope.epoch).probe_window
    # All three are checked before anything is created or sent. A refusal that
    # has already opened an evidence directory is a refusal that left a mess.
    validate_budget(budget)
    providers = resolve_providers(model, environment=merged)
    validate_probe_window(probe_window, providers=providers)

    output_dir = Path(results_dir)
    evidence = EvidenceStore(output_dir / "evidence")
    build_transport = transport_factory or HttpxTransport

    def client_factory(provider, declared: int):  # type: ignore[no-untyped-def]
        return AuditRpcClient(
            provider=provider.name,
            url=provider.rpc_url,
            endpoint_fingerprint=provider.endpoint_fingerprint,
            transport=build_transport(),  # type: ignore[operator]
            evidence=evidence,
            commitment=model.scope.commitment,
            rps=provider.rps,
            max_requests=declared,
            max_retries=model.limits.max_retries,
        )

    report = await run_preflight(
        config=model,
        providers=providers,
        evidence=evidence,
        client_factory=client_factory,
        probe_window=probe_window,
        budget=budget,
    )
    report_path = write_preflight_report(report, results_dir=output_dir)
    if as_json:
        print(json.dumps(report.to_payload(), indent=2, sort_keys=True))
    else:
        print(report.describe())
    print(f"preflight report: {report_path}")
    print(f"evidence: {report.evidence_root}")
    return EXIT_COMPLETE if report.passed else EXIT_FAILED


def probe_car_command(car: str, *, max_blocks: int | None, as_json: bool) -> int:
    """Report what an archive contains, so a schema assumption can be checked."""

    from .groundtruth import probe_car

    census = probe_car(car, max_blocks=max_blocks)
    if as_json:
        print(json.dumps(census.to_payload(), indent=2, sort_keys=True))
    else:
        print(census.describe())
    return EXIT_COMPLETE if census.schema_present else EXIT_PARTIAL


def verify_evidence_command(evidence_dir: str, results_dir: str | None = None) -> int:
    from .evidence import verify_manifest
    from .report import verify_reports

    verification = verify_manifest(evidence_dir)
    print(verification.describe())

    reports_dir = Path(results_dir) if results_dir else Path(evidence_dir).parent
    reports = verify_reports(reports_dir, evidence_dir)
    lines = reports.describe()
    for line in lines:
        print(line)
    if not lines:
        print("no readable report copies were found or sealed")
    return EXIT_COMPLETE if verification.ok and reports.ok else EXIT_FAILED


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "verify-evidence":
        from .evidence import EvidenceError

        try:
            return verify_evidence_command(args.evidence_dir, args.results_dir)
        except EvidenceError as exc:
            print(f"error: {exc}")
            return EXIT_FAILED
    if args.command == "replay":
        from .evidence import EvidenceError
        from .replay import ReplayError

        try:
            operation = partial(
                replay_command,
                args.evidence_dir,
                args.output_dir,
                as_json=args.json,
            )
            return anyio.run(operation, backend="asyncio")
        except (ReplayError, EvidenceError, ConfigError, ValueError) as exc:
            print(f"error: {exc}")
            return EXIT_FAILED
    if args.command == "preflight":
        from .evidence import EvidenceError
        from .groundtruth import GroundTruthError
        from .preflight import PreflightError

        try:
            operation = partial(
                preflight_command,
                args.config,
                args.results_dir,
                budget=args.budget,
                as_json=args.json,
            )
            return anyio.run(operation, backend="asyncio")
        except (
            PreflightError,
            ConfigError,
            EvidenceError,
            GroundTruthError,
            ValueError,
        ) as exc:
            print(f"error: {exc}")
            return EXIT_FAILED
    if args.command == "probe-car":
        from .groundtruth import GroundTruthError

        try:
            return probe_car_command(
                args.car, max_blocks=args.max_blocks, as_json=args.json
            )
        except GroundTruthError as exc:
            print(f"error: {exc}")
            return EXIT_FAILED

    from .audit import AuditError
    from .evidence import EvidenceError

    try:
        operation = partial(
            run_epoch_audit_command,
            args.config,
            args.results_dir,
            chunk_size=args.chunk_size,
            shard_slots=args.shard_slots,
            resume=args.resume,
            progress=args.progress,
        )
        return anyio.run(operation, backend="asyncio")
    except (ConfigError, AuditError, EvidenceError, ValueError) as exc:
        print(f"error: {exc}")
        return EXIT_FAILED


__all__ = [
    "EXIT_COMPLETE",
    "EXIT_FAILED",
    "EXIT_PARTIAL",
    "MAX_GET_BLOCKS_SLOTS",
    "build_parser",
    "main",
    "preflight_command",
    "probe_car_command",
    "replay_command",
    "run_epoch_audit_command",
    "verify_evidence_command",
]
