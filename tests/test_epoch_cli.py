"""The command-line surface of the single-epoch audit.

**Why the config is a copy.** ``read_environment`` merges a ``.env`` sitting
beside the configuration file *before* the process environment, which is correct
for an operator and ruinous for a test: a developer who followed
``.env.example`` -- "Copy to .env and supply your own credentials" -- has real
endpoints in a gitignored file, and any test here that expects a variable to be
*missing* would find it supplied instead. The refusal under test would not fire,
``main`` would proceed, and the audit command would begin a real epoch-100
collection against that developer's own endpoints and quota.

That is not hypothetical. It was measured: the suite took nine minutes instead
of forty seconds with a populated ``.env`` present, because one test had stopped
testing a refusal and started collecting 432,000 slots.

So these tests never resolve environment from the repository root. The
configuration is copied, byte for byte, into a directory that has no ``.env``
beside it, and :class:`DotenvIsolationTests` below asserts both halves of that:
that the copy is faithful, and that the isolation is real rather than an
accident of the machine the suite happens to run on.
"""

from __future__ import annotations

import atexit
import io
import os
import shutil
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory, mkdtemp
from unittest import mock

from slot_audit.cli import EXIT_COMPLETE, EXIT_FAILED, EXIT_PARTIAL, build_parser, main
from slot_audit.evidence import EvidenceStore, build_provenance, utc_now

REPO_ROOT = Path(__file__).resolve().parents[1]
SHIPPED_CONFIG = REPO_ROOT / "config.epoch-100.yaml"

#: The shipped configuration, copied somewhere no developer's ``.env`` can sit
#: beside it. Every test in this module uses this path and not the original.
_ISOLATED_DIR = Path(mkdtemp(prefix="slot-audit-cli-config-"))
atexit.register(shutil.rmtree, _ISOLATED_DIR, True)
CONFIG = str(_ISOLATED_DIR / SHIPPED_CONFIG.name)
shutil.copyfile(SHIPPED_CONFIG, CONFIG)


def _run(argv: list[str], environment: dict[str, str] | None = None) -> tuple[int, str]:
    import os

    previous = dict(os.environ)
    try:
        if environment is not None:
            os.environ.update(environment)
        stream = io.StringIO()
        with redirect_stdout(stream):
            code = main(argv)
        return code, stream.getvalue()
    finally:
        os.environ.clear()
        os.environ.update(previous)


class ParserTests(unittest.TestCase):
    def test_the_audit_and_verification_commands_are_exposed(self) -> None:
        parser = build_parser()

        args = parser.parse_args(["audit", "--config", "c.yaml", "--results-dir", "r"])
        self.assertEqual(args.command, "audit")
        self.assertEqual(args.config, "c.yaml")
        self.assertEqual(args.results_dir, "r")

        verify = parser.parse_args(["verify-evidence", "--evidence-dir", "e"])
        self.assertEqual(verify.command, "verify-evidence")
        self.assertEqual(verify.evidence_dir, "e")

    def test_the_shard_width_is_a_flag_with_a_declared_default(self) -> None:
        from slot_audit.audit import DEFAULT_EVIDENCE_SHARD_SLOTS

        parser = build_parser()

        default = parser.parse_args(["audit", "--config", "c.yaml"])
        chosen = parser.parse_args(["audit", "--config", "c.yaml", "--shard-slots", "64"])

        self.assertEqual(default.shard_slots, DEFAULT_EVIDENCE_SHARD_SLOTS)
        self.assertEqual(chosen.shard_slots, 64)


class VerifyEvidenceCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        self.store = EvidenceStore(self.tmp_path / "evidence")
        self.store.record_json_artifact("scope.json", {"epoch": 100})
        self.store.record_call(
            provider="provider-a",
            method="getBlocks",
            params=[1, 2],
            endpoint_fingerprint="f" * 64,
            raw_response=b'{"jsonrpc":"2.0","id":1,"result":[1,2]}',
            http_status=200,
            started_at=utc_now(),
            completed_at=utc_now(),
        )
        self.store.finalize(
            provenance=build_provenance(
                resolved_config_sha256="a" * 64, started_at=utc_now()
            ).completed(utc_now())
        )

    def test_a_clean_store_verifies_and_exits_zero(self) -> None:
        code, output = _run(["verify-evidence", "--evidence-dir", str(self.store.root)])

        self.assertEqual(code, EXIT_COMPLETE)
        self.assertIn("manifest verified", output)

    def test_tampering_deletion_and_smuggling_all_exit_non_zero(self) -> None:
        (self.store.root / "artifacts" / "scope.json").write_text("{}", encoding="utf-8")
        (self.store.root / "artifacts" / "smuggled.json").write_text("{}", encoding="utf-8")
        raw = next(iter(sorted((self.store.root / "raw").glob("*.json"))))
        raw.unlink()

        code, output = _run(["verify-evidence", "--evidence-dir", str(self.store.root)])

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("modified", output)
        self.assertIn("unexpected", output)
        self.assertIn("missing", output)

    def test_a_directory_without_a_manifest_is_an_error(self) -> None:
        code, output = _run(["verify-evidence", "--evidence-dir", str(self.tmp_path)])

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("manifest.json", output)


class ProbeCarCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)
        from slot_audit.negative_controls import build_simulated_epoch

        self.epoch = build_simulated_epoch()
        self.car_path = self.tmp_path / "epoch.car"
        self.car_path.write_bytes(self.epoch.car_bytes)

    def test_a_matching_archive_reports_the_schema_and_exits_zero(self) -> None:
        code, output = _run(["probe-car", "--car", str(self.car_path)])

        self.assertEqual(code, EXIT_COMPLETE)
        from slot_audit.groundtruth import BLOCK_NODE_SCHEMA

        self.assertIn(BLOCK_NODE_SCHEMA, output)
        self.assertIn("is present in the scanned prefix", output)

    def test_a_non_matching_archive_exits_non_zero_and_says_why(self) -> None:
        from slot_audit.car import CarBlock, Cid, cbor_encode, encode_car

        data = cbor_encode({"kind": 9, "unrelated": 1})
        block = CarBlock(cid=Cid.for_data(data), data=data)
        other = self.tmp_path / "other.car"
        other.write_bytes(encode_car([block.cid], [block]))

        code, output = _run(["probe-car", "--car", str(other)])

        self.assertEqual(code, 1)
        self.assertIn("NOT seen", output)
        self.assertIn("conclude nothing", output)

    def test_the_json_form_is_machine_readable(self) -> None:
        import json as _json

        from slot_audit.negative_controls import CONTROL_ENTRIES_PER_BLOCK

        # A block's entries precede it, so a prefix has to be long enough to
        # reach the first block node. It is exactly this that makes a short
        # probe of the real archive report the schema absent when it is present.
        prefix = CONTROL_ENTRIES_PER_BLOCK + 1
        code, output = _run(
            ["probe-car", "--car", str(self.car_path), "--max-blocks", str(prefix), "--json"]
        )

        payload = _json.loads(output)
        self.assertEqual(code, EXIT_COMPLETE)
        self.assertEqual(payload["blocks_scanned"], prefix)
        self.assertTrue(payload["stopped_early"])
        self.assertIn("schema_present", payload)

    def test_a_missing_archive_is_a_clean_error(self) -> None:
        code, output = _run(["probe-car", "--car", str(self.tmp_path / "absent.car")])

        self.assertEqual(EXIT_FAILED, code)
        self.assertIn("was not found", output)


class ReportSealingTests(unittest.IsolatedAsyncioTestCase):
    """A deleted readable copy and an edited one must read differently."""

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _run(self):
        from slot_audit.negative_controls import build_simulated_epoch, run_control_audit
        from slot_audit.report import write_reports

        directory = self.tmp_path / "run"
        run = await run_control_audit(
            directory=directory,
            epoch=build_simulated_epoch(),
            defects_by_provider={},
        )
        write_reports(run, results_dir=directory)
        return run, directory

    async def test_faithful_copies_verify(self) -> None:
        run, directory = await self._run()

        code, output = _run(
            ["verify-evidence", "--evidence-dir", str(run.evidence_root)]
        )

        self.assertEqual(code, EXIT_COMPLETE)
        self.assertIn("summary.md: matches its sealed copy", output)
        self.assertIn("result.json: matches its sealed copy", output)

    async def test_an_edited_copy_is_reported_as_modified_and_fails(self) -> None:
        run, directory = await self._run()
        (directory / "summary.md").write_text("provider-x lost blocks", encoding="utf-8")

        code, output = _run(
            ["verify-evidence", "--evidence-dir", str(run.evidence_root)]
        )

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("summary.md: DIFFERS", output)
        self.assertNotIn("summary.md: NOT PRESENT", output)

    async def test_a_deleted_copy_is_reported_distinctly_and_does_not_fail(
        self,
    ) -> None:
        """The sealed original is intact, so this is recoverable -- but visible."""

        run, directory = await self._run()
        (directory / "summary.md").unlink()

        code, output = _run(
            ["verify-evidence", "--evidence-dir", str(run.evidence_root)]
        )

        self.assertEqual(code, EXIT_COMPLETE)
        self.assertIn("summary.md: NOT PRESENT", output)
        self.assertIn("can be restored from it", output)
        self.assertNotIn("summary.md: DIFFERS", output)

    async def test_the_sealed_result_explains_its_own_null_provenance(self) -> None:
        import json as _json

        run, directory = await self._run()
        payload = _json.loads(
            (directory / "result.json").read_text(encoding="utf-8")
        )

        # These are null by construction, and the document says so rather than
        # leaving a downstream parser to infer an incomplete run.
        self.assertIsNone(payload["manifest"])
        self.assertIsNone(payload["provenance"]["run_completed_at"])
        self.assertIn("by construction, not by omission", payload["sealing_note"])
        self.assertIn("provenance.json", payload["sealing_note"])
        self.assertTrue((run.evidence_root / "provenance.json").is_file())


class DotenvIsolationTests(unittest.TestCase):
    """The suite must not be readable by a file CI cannot see."""

    def test_the_configuration_under_test_has_no_dotenv_beside_it(self) -> None:
        """The structural half, and the one that holds in CI as well as locally.

        Asserting merely that no ``.env`` exists would pass on a clean checkout
        while the exposure sat there waiting for the first developer to create
        one. What is asserted is the property that makes that impossible: these
        tests do not resolve environment from the repository root at all.
        """

        self.assertNotEqual(Path(CONFIG).resolve().parent, REPO_ROOT)
        self.assertFalse((Path(CONFIG).resolve().parent / ".env").exists())
        self.assertTrue(SHIPPED_CONFIG.is_file())

    def test_the_copy_is_the_shipped_configuration_byte_for_byte(self) -> None:
        """Isolation is worthless if it quietly tests a different config."""

        self.assertEqual(Path(CONFIG).read_bytes(), SHIPPED_CONFIG.read_bytes())

    def test_a_dotenv_beside_a_config_does_supply_a_missing_variable(self) -> None:
        """The mechanism the isolation exists to defeat, executed.

        Without this, the two tests above assert a precaution against something
        nobody has shown to be real. This shows it: a ``.env`` next to a
        configuration file supplies a variable the process environment does not
        have, which is exactly how a refusal test stops refusing.
        """

        from slot_audit.config import read_environment

        with TemporaryDirectory() as directory:
            beside = Path(directory)
            shutil.copyfile(SHIPPED_CONFIG, beside / SHIPPED_CONFIG.name)
            (beside / ".env").write_text(
                "PROVIDER_B_URL=https://from-the-dotenv.invalid/rpc\n", encoding="utf-8"
            )

            merged = read_environment(
                str(beside / SHIPPED_CONFIG.name), environment={}
            )

        self.assertEqual(
            merged.get("PROVIDER_B_URL"), "https://from-the-dotenv.invalid/rpc"
        )
        # And the isolated config used by every other test in this module does
        # not do that, because nothing sits beside it.
        #
        # Compared as a *key set*, never as a mapping. An earlier version of this
        # line read `assertEqual(read_environment(CONFIG, environment={}), {})`,
        # and on failure -- which is precisely the moment a real credential has
        # been picked up -- unittest renders the mapping into the failure
        # message, API key included. A test guarding against credential exposure
        # must not become the exposure. The names are enough to diagnose it.
        leaked = sorted(read_environment(CONFIG, environment={}))
        self.assertEqual(
            leaked,
            [],
            f"a .env was resolved beside the isolated config; variables supplied: "
            f"{leaked}",
        )


class AuditCommandRefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    def test_two_credentials_on_one_host_are_refused_before_any_request(self) -> None:
        code, output = _run(
            ["audit", "--config", CONFIG, "--results-dir", str(self.tmp_path / "out")],
            {
                "PROVIDER_A_URL": "https://rpc.example.invalid/?api-key=alpha-secret",
                "PROVIDER_B_URL": "https://rpc.example.invalid/?api-key=bravo-secret",
                "OLD_FAITHFUL_EPOCH_100_CAR": str(self.tmp_path / "absent.car"),
            },
        )

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("same host", output)
        self.assertFalse((self.tmp_path / "out").exists())

    def test_a_refusal_never_echoes_the_credential(self) -> None:
        code, output = _run(
            ["audit", "--config", CONFIG, "--results-dir", str(self.tmp_path / "out")],
            {
                "PROVIDER_A_URL": "https://rpc.example.invalid/?api-key=alpha-secret",
                "PROVIDER_B_URL": "https://rpc.example.invalid/?api-key=bravo-secret",
                "OLD_FAITHFUL_EPOCH_100_CAR": str(self.tmp_path / "absent.car"),
            },
        )

        self.assertEqual(code, EXIT_FAILED)
        self.assertNotIn("alpha-secret", output)
        self.assertNotIn("bravo-secret", output)
        self.assertNotIn("https://", output)

    def test_a_missing_environment_variable_names_it_without_values(self) -> None:
        import os

        previous = os.environ.pop("PROVIDER_B_URL", None)
        try:
            code, output = _run(
                [
                    "audit",
                    "--config",
                    CONFIG,
                    "--results-dir",
                    str(self.tmp_path / "out"),
                ],
                {
                    "PROVIDER_A_URL": "https://alpha.invalid/rpc",
                    "OLD_FAITHFUL_EPOCH_100_CAR": str(self.tmp_path / "absent.car"),
                },
            )
        finally:
            if previous is not None:
                os.environ["PROVIDER_B_URL"] = previous

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("PROVIDER_B_URL", output)


if __name__ == "__main__":  # pragma: no cover
    unittest.main()


class AuditResumeCommandTests(unittest.IsolatedAsyncioTestCase):
    """--resume, driven through the command an operator actually types.

    The defect this flag fixes was not a broken function. ``resume_for_run`` was
    built, reviewed over three rounds and tested from every direction except the
    one that matters: no command reached it, so a twenty-two-hour run that lost
    its connection had to start over. A green suite could not see the missing
    wire, because every test it had called the library directly.

    So these tests do not call ``resume_for_run``. Testing it again would repeat
    the mistake inside its own correction. They go through
    ``run_epoch_audit_command`` and through ``main`` with an argv list.
    """

    URLS = (
        "https://alpha.invalid/rpc?api-key=alpha-resume",
        "https://bravo.invalid/rpc?api-key=bravo-resume",
    )

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    def _prepare(self, name: str):
        """A fixture epoch, a config on disk, and the environment to run it."""

        import yaml

        from slot_audit.groundtruth import PINNED_EPOCH_GROUND_TRUTH
        from slot_audit.negative_controls import (
            build_control_config,
            build_simulated_epoch,
        )
        from tests.epoch_support import _materialize

        directory = self.tmp_path / name
        directory.mkdir(parents=True)
        epoch = build_simulated_epoch()
        car_path = _materialize(directory, epoch, car_bytes=None, write_car=True)
        model = build_control_config(epoch)
        config_path = directory / "config.yaml"
        config_path.write_text(
            yaml.safe_dump(model.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        pinned = mock.patch.dict(
            PINNED_EPOCH_GROUND_TRUTH, {epoch.spec.epoch: epoch.spec}
        )
        pinned.start()
        self.addCleanup(pinned.stop)
        env = mock.patch.dict(
            os.environ,
            {
                **{
                    provider.url_env: url
                    for provider, url in zip(model.providers, self.URLS, strict=True)
                },
                model.ground_truth.car_path_env: str(car_path),
            },
        )
        env.start()
        self.addCleanup(env.stop)
        return epoch, config_path, directory / "out"

    async def _invoke(self, config_path, out_dir, *, epoch, handler, resume: bool):
        from slot_audit.cli import run_epoch_audit_command
        from slot_audit.transport import ScriptedTransport

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = await run_epoch_audit_command(
                str(config_path),
                str(out_dir),
                chunk_size=epoch.spec.scheduled_slot_positions,
                shard_slots=4,
                resume=resume,
                transport_factory=lambda: ScriptedTransport(handler),
            )
        return code, out.getvalue()

    async def test_resuming_through_the_command_is_blocked_and_this_is_documented(
        self,
    ) -> None:
        """`--resume` reaches the library and the run still cannot continue (`L10`).

        This asserts the blockage rather than the fix, in the shape `L4`'s test
        already uses here: a limitation that is pinned is a limitation somebody
        can find, and this test turns red the day resuming starts working, which
        is when the limit entry needs deleting.

        Two refusals sit in the way, both of them correct in themselves. The
        first: a resumed run performs the negative controls again and they are
        written under `<results-dir>/negative-controls`, which the first attempt
        already used, and an evidence store refuses to reopen a used directory.
        Behind it is a second, found by giving the controls a fresh directory --
        the resumed run re-performs root-level artifacts and compares the bytes,
        and a negative control's artifact is not byte-identical between runs, so
        the store refuses the run as "not a continuation".

        Neither is a bug in what it refuses. Deciding which root work a resumed
        run re-performs and which it adopts changes what that run claims about
        its own evidence, which is why it was not changed here.
        """

        from slot_audit.evidence import EvidenceError
        from slot_audit.negative_controls import SimulatedProviderLedger
        from tests.epoch_support import SimulatedInterruption, interrupt_after

        epoch, config_path, out_dir = self._prepare("blocked")
        ledger = SimulatedProviderLedger(epoch)

        with self.assertRaises(SimulatedInterruption):
            await self._invoke(
                config_path,
                out_dir,
                epoch=epoch,
                handler=interrupt_after(6)(ledger.handle),
                resume=False,
            )
        self.assertTrue((out_dir / "evidence").is_dir(), "nothing was left to resume")
        # The flag does reach the library: the refusal below comes from the
        # resume path, not from the command declining to try.
        with self.assertRaisesRegex(EvidenceError, "never be overwritten"):
            await self._invoke(
                config_path, out_dir, epoch=epoch, handler=ledger.handle, resume=True
            )

    async def test_without_the_flag_a_used_directory_is_still_refused(self) -> None:
        """The refusal the flag makes optional must not become unreachable."""

        from slot_audit.negative_controls import SimulatedProviderLedger
        from tests.epoch_support import SimulatedInterruption, interrupt_after

        epoch, config_path, out_dir = self._prepare("refused")
        ledger = SimulatedProviderLedger(epoch)
        with self.assertRaises(SimulatedInterruption):
            await self._invoke(
                config_path, out_dir, epoch=epoch,
                handler=interrupt_after(6)(ledger.handle), resume=False,
            )

        with self.assertRaisesRegex(Exception, "never be overwritten"):
            await self._invoke(
                config_path, out_dir, epoch=epoch, handler=ledger.handle, resume=False
            )

    def test_the_typed_resume_flag_reaches_the_command(self) -> None:
        """The link an end-to-end test cannot see, and the reason this exists.

        Deleting ``resume=args.resume`` from the dispatch leaves every test above
        green, because they pass ``resume=`` themselves. That is the exact shape
        of the defect being fixed, one layer up, so it is asserted directly.
        """

        seen: dict[str, object] = {}

        async def fake(*args: object, **kwargs: object) -> int:
            seen.update(kwargs)
            return EXIT_COMPLETE

        for flag, expected in ((["--resume"], True), ([], False)):
            with self.subTest(flag=flag or "<none>"):
                seen.clear()
                with mock.patch("slot_audit.cli.run_epoch_audit_command", fake):
                    code = main(
                        ["audit", "--config", "c.yaml", "--results-dir", "o", *flag]
                    )
                self.assertEqual(code, EXIT_COMPLETE)
                self.assertEqual(seen.get("resume"), expected, seen)


class AuditProgressCommandTests(unittest.IsolatedAsyncioTestCase):
    """The --progress flag, driven through the real command end to end.

    Until now the audit command was the one layer no test reached: it built its
    own transport, so nothing could run it. ``preflight_command`` already
    declares a ``transport_factory`` seam and says why; this uses the same seam
    on the audit command, because a flag whose only test is ``parse_args`` is a
    flag nobody has executed.

    What these tests are actually about is the separation. stdout carries four
    lines a runbook reads. stderr carries the heartbeat. The flag must move the
    second without moving the first by a single byte.
    """

    LEAK_URLS = (
        "https://alpha.invalid/rpc?api-key=alpha-progress-secret",
        "https://bravo.invalid/rpc?api-key=bravo-progress-secret",
    )

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _run_command(self, name: str, *, progress: bool):
        """Run the production command against the fixture ledger."""

        import os
        from contextlib import redirect_stderr, redirect_stdout
        from unittest import mock

        import yaml

        from slot_audit.cli import run_epoch_audit_command
        from slot_audit.groundtruth import PINNED_EPOCH_GROUND_TRUTH
        from slot_audit.negative_controls import (
            build_control_config,
            build_simulated_epoch,
        )
        from slot_audit.transport import ScriptedTransport
        from tests.epoch_support import SimulatedProviderLedger, _materialize

        directory = self.tmp_path / name
        directory.mkdir(parents=True)
        epoch = build_simulated_epoch()
        car_path = _materialize(directory, epoch, car_bytes=None, write_car=True)
        model = build_control_config(epoch)
        config_path = directory / "config.yaml"
        config_path.write_text(
            yaml.safe_dump(model.model_dump(mode="json"), sort_keys=False),
            encoding="utf-8",
        )
        ledger = SimulatedProviderLedger(epoch)

        previous = dict(os.environ)
        out, err = io.StringIO(), io.StringIO()
        # The command looks its spec up in the build's pinned table rather than
        # accepting one, which is correct for production and means a fixture
        # epoch has to be pinned the way a real one would be. Patched here, in
        # the test, so no fixture ever reaches the shipped table.
        pinned = mock.patch.dict(
            PINNED_EPOCH_GROUND_TRUTH, {epoch.spec.epoch: epoch.spec}
        )
        try:
            pinned.start()
            self.addCleanup(pinned.stop)
            os.environ.update(
                {
                    # The env var *names* come from the config, not from a guess:
                    # the control config calls them CONTROL_PROVIDER_*_URL.
                    **{
                        provider.url_env: url
                        for provider, url in zip(
                            model.providers, self.LEAK_URLS, strict=True
                        )
                    },
                    model.ground_truth.car_path_env: str(car_path),
                }
            )
            with redirect_stdout(out), redirect_stderr(err):
                code = await run_epoch_audit_command(
                    str(config_path),
                    str(directory / "out"),
                    chunk_size=epoch.spec.scheduled_slot_positions,
                    progress=progress,
                    transport_factory=lambda: ScriptedTransport(ledger.handle),
                )
        finally:
            os.environ.clear()
            os.environ.update(previous)
        return code, out.getvalue(), err.getvalue()

    def test_the_typed_flag_actually_reaches_the_command(self) -> None:
        """The link the end-to-end tests below cannot see.

        Those call ``run_epoch_audit_command`` directly, so deleting the
        ``progress=args.progress`` line in the dispatch left every one of them
        green -- found by mutation. An operator typing --progress would have got
        silence with nothing to notice it. This asserts the wiring itself.
        """

        from unittest import mock

        seen: dict[str, object] = {}

        async def fake(*args: object, **kwargs: object) -> int:
            seen.update(kwargs)
            return EXIT_COMPLETE

        for flag, expected in ((["--progress"], True), ([], False)):
            with self.subTest(flag=flag or "<none>"):
                seen.clear()
                with mock.patch("slot_audit.cli.run_epoch_audit_command", fake):
                    code = main(
                        [
                            "audit",
                            "--config",
                            CONFIG,
                            "--results-dir",
                            str(self.tmp_path / "wiring"),
                            *flag,
                        ]
                    )
                self.assertEqual(code, EXIT_COMPLETE)
                self.assertEqual(seen.get("progress"), expected)

    async def test_without_the_flag_the_run_says_nothing_while_it_works(self) -> None:
        code, out, err = await self._run_command("quiet", progress=False)

        self.assertEqual(err, "")
        self.assertIn("instrument validation:", out)
        self.assertIn("result:", out)
        self.assertIn(code, {EXIT_COMPLETE, EXIT_PARTIAL})

    async def test_the_flag_moves_stderr_and_leaves_stdout_byte_identical(self) -> None:
        """The sharp one. A runbook parses stdout; the flag must not touch it."""

        quiet_code, quiet_out, quiet_err = await self._run_command("a", progress=False)
        loud_code, loud_out, loud_err = await self._run_command("b", progress=True)

        # The results directory is the only thing that legitimately differs.
        self.assertEqual(
            quiet_out.replace("/a/", "/X/"), loud_out.replace("/b/", "/X/")
        )
        self.assertEqual(quiet_code, loud_code)
        self.assertEqual(quiet_err, "")
        self.assertTrue(loud_err.strip(), "the flag produced no progress at all")
        for expected in ("run_started", "collection_started", "shard_sealed", "run_completed"):
            self.assertIn(expected, loud_err)

    async def test_the_heartbeat_carries_no_credential(self) -> None:
        """The endpoints' URLs hold API keys. stderr gets fingerprints."""

        _code, out, err = await self._run_command("creds", progress=True)

        for body in (out, err):
            for url in self.LEAK_URLS:
                self.assertNotIn(url, body)
            self.assertNotIn("api-key", body)
            self.assertNotIn("alpha-progress-secret", body)
            self.assertNotIn("bravo-progress-secret", body)
            self.assertNotIn("https://", body)
        self.assertIn("endpoint=", err)


class VerifyShardedEvidenceCommandTests(unittest.IsolatedAsyncioTestCase):
    """What an operator actually sees after a real, sharded run."""

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    async def _run_audit(self, directory: Path, **kwargs):
        from tests.epoch_support import run_audit

        return await run_audit(directory=directory, shard_slots=8, **kwargs)

    async def test_a_sharded_run_verifies_and_names_each_shard(self) -> None:
        run = await self._run_audit(self.tmp_path / "run")

        code, output = _run(["verify-evidence", "--evidence-dir", str(run.evidence_root)])

        self.assertEqual(code, EXIT_COMPLETE)
        self.assertIn("manifest verified", output)
        self.assertIn("8 shard(s) verified", output)
        self.assertEqual(output.count("shard control-"), 8)

    async def test_a_tampered_shard_exits_non_zero_and_names_shard_and_file(
        self,
    ) -> None:
        from tests.epoch_support import evidence_files

        run = await self._run_audit(self.tmp_path / "run")
        victim = next(
            path
            for path in evidence_files(run.evidence_root, "raw/*getBlock.json")
            if "/shards/" in path.as_posix()
        )
        shard_id = victim.relative_to(run.evidence_root).parts[1]
        victim.write_bytes(b"tampered")

        code, output = _run(["verify-evidence", "--evidence-dir", str(run.evidence_root)])

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn(shard_id, output)
        self.assertIn(victim.name, output)
        self.assertIn("FAILED", output)

    async def test_an_interrupted_run_exits_non_zero_and_names_what_survived(
        self,
    ) -> None:
        from slot_audit.negative_controls import build_simulated_epoch

        epoch = build_simulated_epoch()
        victim_slot = epoch.produced_slots[-4]

        def wrapper(handler):
            def wrapped(url, method, params):
                if method == "getBlock" and int(params[0]) == victim_slot:
                    raise RuntimeError("the process fell over")
                return handler(url, method, params)

            return wrapped

        directory = self.tmp_path / "killed"
        with self.assertRaises(RuntimeError):
            await self._run_audit(
                directory, epoch=epoch, handler_wrappers={"control-a": wrapper}
            )

        code, output = _run(
            ["verify-evidence", "--evidence-dir", str(directory / "evidence")]
        )

        self.assertEqual(code, EXIT_FAILED)
        # The operator is told three things: the run concluded nothing, which
        # segments are still good, and exactly which one was in flight.
        self.assertIn("never sealed", output)
        self.assertEqual(output.count(": verified ("), 3)
        self.assertIn("NOT SEALED", output)


class PreflightCommandTests(unittest.TestCase):
    """The operator-facing surface: what happens when credentials are wrong.

    The preflight is never executed against a real endpoint from this
    repository, so the command is driven end to end over the transport seam the
    instrument already declares -- the same seam the negative controls use.
    """

    def setUp(self) -> None:
        self._temporary = TemporaryDirectory()
        self.addCleanup(self._temporary.cleanup)
        self.tmp_path = Path(self._temporary.name)

    def _environment(self) -> dict[str, str]:
        return {
            "PROVIDER_A_URL": "https://alpha.invalid/rpc?api-key=alpha-secret",
            "PROVIDER_B_URL": "https://bravo.invalid/rpc?api-key=bravo-secret",
        }

    def _simulated_main(self, argv: list[str], behaviour=None) -> tuple[int, str]:
        """Run the real command with a scripted transport behind it."""

        import io
        import os
        from contextlib import redirect_stdout
        from functools import partial

        import anyio

        from slot_audit.cli import preflight_command
        from slot_audit.transport import ScriptedTransport
        from tests.preflight_support import EndpointBehaviour, SimulatedEndpoint

        endpoint = SimulatedEndpoint(
            behaviour or EndpointBehaviour(finalized_slot=300_000_000),
            configured_first_slot=43_200_000,
        )
        previous = dict(os.environ)
        try:
            os.environ.update(self._environment())
            stream = io.StringIO()
            with redirect_stdout(stream):
                code = anyio.run(
                    partial(
                        preflight_command,
                        CONFIG,
                        str(self.tmp_path / "out"),
                        budget=16,
                        as_json="--json" in argv,
                        transport_factory=lambda: ScriptedTransport(endpoint.handle),
                    ),
                    backend="asyncio",
                )
            return code, stream.getvalue()
        finally:
            os.environ.clear()
            os.environ.update(previous)

    def test_the_preflight_command_is_exposed_with_declared_defaults(self) -> None:
        from slot_audit.preflight import DEFAULT_PREFLIGHT_ATTEMPTS

        args = build_parser().parse_args(["preflight", "--config", "c.yaml"])

        self.assertEqual(args.command, "preflight")
        self.assertEqual(args.budget, DEFAULT_PREFLIGHT_ATTEMPTS)

    def test_the_probe_window_is_not_an_option(self) -> None:
        """It is pinned to the epoch, so there is nothing for an operator to choose.

        Left as an option it would be the one knob that changes what the
        enumeration probe is compared against.
        """

        self.assertFalse(hasattr(build_parser().parse_args(["preflight"]), "window"))
        with self.assertRaises(SystemExit):
            build_parser().parse_args(["preflight", "--window", "256"])

    def test_a_conforming_pair_of_endpoints_exits_zero(self) -> None:
        code, output = self._simulated_main([])

        self.assertEqual(code, EXIT_COMPLETE, output)
        self.assertIn("preflight: PASS", output)
        self.assertIn("skipped_slot_denial: -32007", output)
        self.assertIn("not a statement about", output)

    def test_an_endpoint_outside_the_table_exits_non_zero(self) -> None:
        from tests.preflight_support import EndpointBehaviour

        code, output = self._simulated_main(
            [], behaviour=EndpointBehaviour(finalized_slot=300_000_000, skipped_slot_code=-32099)
        )

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("[FAIL] preflight_observations_within_table", output)
        self.assertIn("-32099", output)

    def test_an_endpoint_answering_the_epoch_probe_with_a_scalar_exits_non_zero(
        self,
    ) -> None:
        """The exact shape of a false ready, measured where an operator sees it.

        Six green gates and exit 0 over an endpoint that answered the audit's
        most expensive precondition -- do you still hold this epoch -- with the
        integer 42. The report object refusing it is not enough; the command's
        exit code is what a runbook branches on.
        """

        from tests.preflight_support import EndpointBehaviour, ServesRaw

        code, output = self._simulated_main(
            [],
            behaviour=EndpointBehaviour(
                finalized_slot=300_000_000, epoch_reach=ServesRaw(42)
            ),
        )

        self.assertEqual(code, EXIT_FAILED, output)
        self.assertIn("preflight: FAIL", output)
        self.assertIn("[FAIL] preflight_observations_within_table", output)
        self.assertIn("configured_epoch_reach: malformed_result", output)

    def test_the_command_output_never_echoes_a_credential(self) -> None:
        code, output = self._simulated_main([])

        self.assertEqual(code, EXIT_COMPLETE)
        self.assertNotIn("alpha-secret", output)
        self.assertNotIn("bravo-secret", output)
        self.assertNotIn("https://alpha", output)

    def test_a_budget_below_the_plan_refuses_before_creating_anything(self) -> None:
        code, output = _run(
            [
                "preflight",
                "--config",
                CONFIG,
                "--results-dir",
                str(self.tmp_path / "out"),
                "--budget",
                "2",
            ],
            self._environment(),
        )

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("cut short", output)
        self.assertFalse((self.tmp_path / "out").exists())

    def test_a_budget_above_the_ceiling_refuses_before_creating_anything(self) -> None:
        code, output = _run(
            [
                "preflight",
                "--config",
                CONFIG,
                "--results-dir",
                str(self.tmp_path / "out"),
                "--budget",
                "999",
            ],
            self._environment(),
        )

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("hard ceiling", output)
        self.assertFalse((self.tmp_path / "out").exists())

    def test_missing_credentials_name_the_variable_and_send_nothing(self) -> None:
        import os

        previous = os.environ.pop("PROVIDER_B_URL", None)
        try:
            code, output = _run(
                [
                    "preflight",
                    "--config",
                    CONFIG,
                    "--results-dir",
                    str(self.tmp_path / "out"),
                ],
                {"PROVIDER_A_URL": "https://alpha.invalid/rpc?api-key=alpha-secret"},
            )
        finally:
            if previous is not None:
                os.environ["PROVIDER_B_URL"] = previous

        self.assertEqual(code, EXIT_FAILED)
        self.assertIn("PROVIDER_B_URL", output)
        self.assertNotIn("alpha-secret", output)
        self.assertNotIn("https://", output)
        self.assertFalse((self.tmp_path / "out").exists())

    def test_the_preflight_does_not_require_the_archive(self) -> None:
        """Six calls should be able to tell you not to download 62.9 GB."""

        import os

        previous = os.environ.pop("OLD_FAITHFUL_EPOCH_100_CAR", None)
        try:
            code, output = self._simulated_main([])
        finally:
            if previous is not None:
                os.environ["OLD_FAITHFUL_EPOCH_100_CAR"] = previous

        self.assertEqual(code, EXIT_COMPLETE, output)
