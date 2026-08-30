"""Self-contained, re-performable evidence retention.

Every supporting RPC call is stored twice: the exact response bytes as they left
the provider, and a sanitized request record that never contains a credential.
A run therefore stands on its own -- a reviewer can recompute every digest in the
summary without contacting a provider and without trusting this process.

Three properties are load-bearing for audit use:

* **Byte fidelity.** Raw payloads are written verbatim.  Nothing is re-encoded,
  re-ordered, or pretty-printed, so a SHA-256 in the summary is a digest of what
  the provider actually returned.
* **Closed-world verification.** :meth:`EvidenceStore.verify` reports missing,
  modified *and* unexpected unmanifested files.  An artifact that nobody
  declared is a finding, not a curiosity.

  The manifest is **not signed**, and without a key it cannot be. It detects
  accidental corruption, partial loss and naive editing -- someone who changes a
  retained response but not the manifest. It does **not** detect an editor who
  also recomputes the affected digest and rewrites the manifest, and the same
  applies to ``write_order``, which is ordinary JSON inside that manifest. The
  guarantee is integrity against damage and casual tampering, not authenticity
  against a motivated forger with write access to the directory.
* **Append-only runs.** A store refuses to open on a directory that already
  holds evidence, so a re-run can never quietly overwrite the record it is
  supposed to be checked against.
* **Incremental sealing.** A full epoch is ~1.6 million files and a single
  manifest describing them is ~322 MB written once, at the very end. A run that
  dies in its twentieth hour would leave every one of those files unsealed and
  therefore unverifiable. Evidence is instead written into *shards* -- one per
  slot segment -- and each shard seals its own manifest the moment it completes.
  :meth:`EvidenceStore.finalize` then writes a root manifest that is a manifest
  of manifests. A sealed shard verifies on its own, without the root and without
  its neighbours, so an interrupted run keeps everything it had finished; the
  shards it had not finished are named as unsealed rather than silently ignored.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform
import shutil
import sys
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO

MANIFEST_NAME = "manifest.json"
PROVENANCE_NAME = "provenance.json"
SHARD_MANIFEST_NAME = "shard-manifest.json"
SHARDS_DIR = "shards"

#: The format this build writes. Version 1 was a single flat manifest listing
#: every file in the store; version 2 adds the shard tree described in the
#: module docstring.
MANIFEST_VERSION = 2

#: Formats this build will read. A manifest whose version is outside this set is
#: refused by name -- never read on a best-effort basis, because a v1 reader
#: turned loose on a v2 store would see the shard tree as unmanifested files and
#: a v2 reader turned loose on a v1 store would see no shards and call the run
#: complete. Both failure modes are silent, which is the one thing an evidence
#: format may not be.
SUPPORTED_MANIFEST_VERSIONS = (1, 2)

ROOT_MANIFEST_KIND = "root"
SHARD_MANIFEST_KIND = "shard"

#: Shard identifiers become directory names and are echoed in manifests, so they
#: are restricted to a conservative, case-sensitive, path-safe alphabet.
_SHARD_ID_CHARACTERS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
)
_SHARD_ID_MAX_LENGTH = 128

_RAW_DIR = "raw"
_META_DIR = "meta"
_ARTIFACT_DIR = "artifacts"


class EvidenceError(RuntimeError):
    """Evidence could not be retained, located, or verified."""


def _validate_shard_id(shard_id: object) -> str:
    """Refuse anything that could escape the store or collide with structure."""

    if not isinstance(shard_id, str) or not shard_id:
        raise EvidenceError("shard id must be a non-empty string")
    if len(shard_id) > _SHARD_ID_MAX_LENGTH:
        raise EvidenceError(
            f"shard id must be at most {_SHARD_ID_MAX_LENGTH} characters"
        )
    if shard_id in {".", ".."}:
        raise EvidenceError("shard id must not be a filesystem traversal")
    bad = sorted(set(shard_id) - _SHARD_ID_CHARACTERS)
    if bad:
        raise EvidenceError(
            f"shard id {shard_id!r} contains disallowed character(s): {bad}"
        )
    return shard_id


def _validate_slot_range(slot_range: object) -> tuple[int, int] | None:
    if slot_range is None:
        return None
    try:
        first, last = slot_range  # type: ignore[misc]
        first_slot = int(first)  # type: ignore[arg-type]
        last_slot = int(last)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        raise EvidenceError("slot_range must be a pair of integers") from None
    if last_slot < first_slot:
        raise EvidenceError("slot_range must not end before it starts")
    return (first_slot, last_slot)


#: Read granularity for digesting files that do not fit in memory.
STREAM_CHUNK_BYTES = 4 * 1024 * 1024


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


#: The one contract, decided rather than inherited from whichever site was
#: copied last. See ``is_sha256_hex``.
_SHA256_HEX_ALPHABET = frozenset("0123456789abcdef")


def is_sha256_hex(value: str) -> bool:
    """Exactly 64 lowercase hexadecimal characters. Both halves, always.

    **This replaced five hand-written copies that had drifted into three
    contracts**, measured rather than read:

    - ``config.validate_digest`` checked the CHARACTER SET and never the length
      -- its length came from a pydantic ``Field`` on the same attribute, so the
      validator's message claimed more than the validator checked. It also
      accepted uppercase and silently lowercased it, while saying "lowercase".
    - ``EpochGroundTruthSpec`` checked the LENGTH and never the character set, so
      ``dataclasses.replace(EPOCH_100_GROUND_TRUTH, car_sha256="z" * 64)`` built
      a specification.
    - the two ``evidence.py`` sites and the one on the boundary branch checked
      both and rejected uppercase.

    **The decision, stated because consolidating silently would have picked a
    winner without making one.** The contract is length AND character set, and
    the case policy is REJECT, not normalise.

    Rejecting is right for three reasons and the third is the one that decides
    it. Three of the five sites already rejected, so it is the smaller change.
    It makes ``config.py``'s existing message true, where today that message is
    a guard claiming more than it checks -- the disease this repository names by
    that phrase. And normalising is specifically wrong for THIS instrument: after
    ``.strip().lower()``, a digest the operator typed correctly and one they
    typed wrongly are the same bytes, so the record cannot tell them apart. That
    is `P11` at the input boundary, on the one value whose entire job is to be
    compared byte-for-byte against a pinned constant.

    **The user-visible consequence, stated rather than discovered:** a ``.env``
    carrying an uppercase digest, or one with surrounding whitespace, now fails
    at configuration load instead of being silently corrected. The failure names
    the value's shape and is cheap to fix; the silent correction was not
    detectable at all.

    Deliberately NOT a validator, an exception or a normaliser. It answers one
    question so each caller can raise its own error naming its own field --
    which is why five sites existed rather than one call, and why collapsing
    their *messages* would have been the wrong consolidation.
    """

    return len(value) == 64 and _SHA256_HEX_ALPHABET.issuperset(value)


def sha256_stream(
    stream: BinaryIO,
    *,
    chunk_bytes: int = STREAM_CHUNK_BYTES,
    on_progress: Callable[[int], None] | None = None,
) -> str:
    """Digest an already-open file from its current position, without loading it.

    Separate from :func:`sha256_file` so a caller that must prove it digested
    and then read *the same file* can hold one descriptor across both passes.
    Opening a path twice digests one file and reads whatever the name points at
    the second time, which is not the same claim.
    """

    digest = hashlib.sha256()
    read = 0
    while True:
        chunk = stream.read(chunk_bytes)
        if not chunk:
            break
        digest.update(chunk)
        read += len(chunk)
        if on_progress is not None:
            # A plain callable, not a sink: this module has no way to name the
            # progress module and is not gaining one. It reports a number.
            on_progress(read)
    return digest.hexdigest()


def sha256_file(path: str | Path, *, chunk_bytes: int = STREAM_CHUNK_BYTES) -> str:
    """Digest a file without loading it.

    The epoch-100 archive is reported to be 62.9 GB. Reading a file that size
    into memory would put the anchor out of reach of the machines most likely to
    be checking it, so every read path here is incremental.
    """

    with Path(path).open("rb") as stream:
        return sha256_stream(stream, chunk_bytes=chunk_bytes)


def utc_now() -> str:
    return datetime.now(UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")


def endpoint_fingerprint(url: str) -> str:
    """Fingerprint a full endpoint, credentials included, without disclosing it.

    Two providers that differ only by API key produce different values here but
    the same :func:`endpoint_host_fingerprint`, which is what actually decides
    whether they are independent sources.
    """

    if not isinstance(url, str) or not url:
        raise EvidenceError("endpoint URL must be a non-empty string")
    return hashlib.sha256(b"slot-audit-endpoint\x00" + url.encode("utf-8")).hexdigest()


def endpoint_host_fingerprint(url: str) -> str:
    """Fingerprint only scheme, host and port: the upstream identity."""

    from urllib.parse import urlsplit

    if not isinstance(url, str) or not url:
        raise EvidenceError("endpoint URL must be a non-empty string")
    parsed = urlsplit(url)
    host = (parsed.hostname or "").casefold()
    port = parsed.port
    if port is None:
        port = 443 if parsed.scheme.casefold() == "https" else 80
    identity = f"{parsed.scheme.casefold()}://{host}:{port}"
    return hashlib.sha256(b"slot-audit-host\x00" + identity.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class EvidenceRef:
    """A pointer that is sufficient on its own to re-verify one artifact."""

    relative_path: str
    sha256: str
    byte_length: int

    def __post_init__(self) -> None:
        if not self.relative_path or self.relative_path.startswith("/"):
            raise EvidenceError("evidence path must be a non-empty relative path")
        if ".." in Path(self.relative_path).parts:
            raise EvidenceError("evidence path must not traverse outside the store")
        if not is_sha256_hex(self.sha256):
            raise EvidenceError("evidence sha256 must be 64 lowercase hex characters")
        if self.byte_length < 0:
            raise EvidenceError("evidence byte_length cannot be negative")

    def to_payload(self) -> dict[str, object]:
        return {
            "relative_path": self.relative_path,
            "sha256": self.sha256,
            "byte_length": self.byte_length,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> EvidenceRef:
        try:
            return cls(
                relative_path=str(payload["relative_path"]),
                sha256=str(payload["sha256"]),
                byte_length=int(payload["byte_length"]),  # type: ignore[arg-type]
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EvidenceError(f"invalid evidence reference: {type(exc).__name__}") from None

    def describe(self) -> str:
        """Render the three fields the summary is required to display."""

        return f"{self.relative_path} (sha256={self.sha256}, {self.byte_length} bytes)"


@dataclass(frozen=True, slots=True)
class CallEvidence:
    """Both halves of one recorded RPC call."""

    sequence: int
    provider: str
    method: str
    raw: EvidenceRef
    request: EvidenceRef

    def refs(self) -> tuple[EvidenceRef, EvidenceRef]:
        return (self.raw, self.request)


@dataclass(frozen=True, slots=True)
class ShardRef:
    """The root manifest's whole record of one sealed shard.

    The root deliberately does **not** copy the shard's per-file digests: that is
    the 322 MB monolith this format exists to avoid. It records the digest of the
    shard's own manifest, which is enough to detect a rewritten shard manifest,
    and the shard manifest is in turn enough to verify the shard's contents.
    """

    shard_id: str
    index: int
    manifest_path: str
    sha256: str
    byte_length: int
    entry_count: int
    opened_at: str
    sealed_at: str
    slot_range: tuple[int, int] | None = None

    def __post_init__(self) -> None:
        _validate_shard_id(self.shard_id)
        if not is_sha256_hex(self.sha256):
            raise EvidenceError("shard manifest sha256 must be 64 lowercase hex characters")
        if self.byte_length < 0 or self.entry_count < 0 or self.index < 0:
            raise EvidenceError("shard counters cannot be negative")

    def to_payload(self) -> dict[str, object]:
        return {
            "shard_id": self.shard_id,
            "index": self.index,
            "manifest_path": self.manifest_path,
            "sha256": self.sha256,
            "byte_length": self.byte_length,
            "entry_count": self.entry_count,
            "opened_at": self.opened_at,
            "sealed_at": self.sealed_at,
            "slot_range": None if self.slot_range is None else list(self.slot_range),
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> ShardRef:
        try:
            raw_range = payload.get("slot_range")
            return cls(
                shard_id=str(payload["shard_id"]),
                index=int(payload["index"]),  # type: ignore[arg-type]
                manifest_path=str(payload["manifest_path"]),
                sha256=str(payload["sha256"]),
                byte_length=int(payload["byte_length"]),  # type: ignore[arg-type]
                entry_count=int(payload["entry_count"]),  # type: ignore[arg-type]
                opened_at=str(payload["opened_at"]),
                sealed_at=str(payload["sealed_at"]),
                slot_range=_validate_slot_range(raw_range),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise EvidenceError(f"invalid shard reference: {type(exc).__name__}") from None

    def describe(self) -> str:
        span = (
            "" if self.slot_range is None
            else f" slots {self.slot_range[0]}-{self.slot_range[1]}"
        )
        return (
            f"shard {self.shard_id}{span}: {self.entry_count} entr(ies), manifest "
            f"{self.manifest_path} (sha256={self.sha256}, {self.byte_length} bytes)"
        )


@dataclass(frozen=True, slots=True)
class ShardVerification:
    """One shard measured against its own sealed manifest."""

    shard_id: str
    sealed: bool = True
    manifest_ok: bool = True
    manifest_detail: str = ""
    entry_count: int = 0
    file_count: int = 0
    missing: tuple[str, ...] = ()
    modified: tuple[str, ...] = ()
    unexpected: tuple[str, ...] = ()

    @property
    def ok(self) -> bool:
        return (
            self.sealed
            and self.manifest_ok
            and not (self.missing or self.modified or self.unexpected)
        )

    def to_payload(self) -> dict[str, object]:
        return {
            "shard_id": self.shard_id,
            "ok": self.ok,
            "sealed": self.sealed,
            "manifest_ok": self.manifest_ok,
            "manifest_detail": self.manifest_detail,
            "entry_count": self.entry_count,
            "file_count": self.file_count,
            "missing": list(self.missing),
            "modified": list(self.modified),
            "unexpected": list(self.unexpected),
        }

    def describe(self) -> str:
        if not self.sealed:
            return (
                f"shard {self.shard_id}: NOT SEALED -- {self.file_count} file(s) are "
                "present but no shard manifest was written, so none of them can be "
                f"verified ({self.manifest_detail})"
            )
        if not self.manifest_ok:
            return f"shard {self.shard_id}: manifest REJECTED -- {self.manifest_detail}"
        if self.ok:
            return f"shard {self.shard_id}: verified ({self.entry_count} entries)"
        parts = []
        if self.missing:
            parts.append(f"missing={list(self.missing)}")
        if self.modified:
            parts.append(f"modified={list(self.modified)}")
        if self.unexpected:
            parts.append(f"unexpected={list(self.unexpected)}")
        return f"shard {self.shard_id}: FAILED -- " + "; ".join(parts)


@dataclass(frozen=True, slots=True)
class ManifestVerification:
    """The closed-world comparison of a manifest against the filesystem."""

    missing: tuple[str, ...] = ()
    modified: tuple[str, ...] = ()
    unexpected: tuple[str, ...] = ()
    #: ``False`` when no root manifest exists: the run was interrupted before it
    #: could seal. Sealed shards are still verified and reported; nothing about
    #: the run as a whole is asserted.
    root_sealed: bool = True
    manifest_version: int = MANIFEST_VERSION
    shards: tuple[ShardVerification, ...] = ()
    #: Shard directories on disk that the root manifest does not declare.
    undeclared_shards: tuple[str, ...] = ()
    #: Root-level files that exist but cannot be checked because the run never
    #: sealed. Reported rather than called "unexpected": nobody promised them.
    unverified_root_files: tuple[str, ...] = ()

    @property
    def failed_shards(self) -> tuple[ShardVerification, ...]:
        return tuple(shard for shard in self.shards if not shard.ok)

    @property
    def unsealed_shards(self) -> tuple[str, ...]:
        return tuple(shard.shard_id for shard in self.shards if not shard.sealed)

    @property
    def ok(self) -> bool:
        return (
            self.root_sealed
            and not (self.missing or self.modified or self.unexpected)
            and not self.undeclared_shards
            and all(shard.ok for shard in self.shards)
        )

    def to_payload(self) -> dict[str, object]:
        return {
            "ok": self.ok,
            "root_sealed": self.root_sealed,
            "manifest_version": self.manifest_version,
            "missing": list(self.missing),
            "modified": list(self.modified),
            "unexpected": list(self.unexpected),
            "undeclared_shards": list(self.undeclared_shards),
            "unsealed_shards": list(self.unsealed_shards),
            "unverified_root_files": list(self.unverified_root_files),
            "shards": [shard.to_payload() for shard in self.shards],
        }

    def describe(self) -> str:
        shard_lines = [shard.describe() for shard in self.shards]
        if self.ok:
            head = (
                "manifest verified: no missing, modified or unexpected files "
                "(unsigned: this rules out damage and naive edits, not a forger "
                "who also rewrote the manifest)"
            )
            if self.shards:
                head += f"; {len(self.shards)} shard(s) verified"
            return "\n".join([head, *shard_lines])
        parts = []
        if not self.root_sealed:
            parts.append(
                f"the run was never sealed: there is no {MANIFEST_NAME}, so "
                f"{len(self.unverified_root_files)} root-level file(s) cannot be "
                "verified at all and the run as a whole concludes nothing"
            )
        if self.missing:
            parts.append(f"missing={list(self.missing)}")
        if self.modified:
            parts.append(f"modified={list(self.modified)}")
        if self.unexpected:
            parts.append(f"unexpected={list(self.unexpected)}")
        if self.undeclared_shards:
            parts.append(f"undeclared shard(s)={list(self.undeclared_shards)}")
        if self.unsealed_shards:
            parts.append(f"unsealed shard(s)={list(self.unsealed_shards)}")
        failed = [shard.shard_id for shard in self.failed_shards if shard.sealed]
        if failed:
            parts.append(f"failed shard(s)={failed}")
        head = "manifest verification failed: " + "; ".join(parts)
        return "\n".join([head, *shard_lines])


@dataclass(frozen=True, slots=True)
class ResumeEvent:
    """One reopening of an interrupted store, and every decision it made.

    Nothing on this instrument happens without a trace. A run that continued
    over work it did not perform, or that deleted a partial shard to get past
    it, has to say so where the claim is sealed -- not in a terminal an operator
    has since closed.

    ``trusted_root_entries`` is the honest name for the disposition chosen for
    root-level material. No manifest covers it until a run finalizes, so nothing
    corroborates it and re-performing it would produce something with exactly
    the same standing. It is adopted, and the count is recorded so that a reader
    knows how much of the finished run rests on bytes the run itself did not
    write. What would actually raise this is signing, and signing is out of
    scope until after a live run.
    """

    at: str
    verified_shards: tuple[str, ...]
    trusted_root_entries: int
    discarded_shards: tuple[str, ...]
    discarded_files: int
    next_sequence: int

    def to_payload(self) -> dict[str, object]:
        return {
            "at": self.at,
            "verified_shard_count": len(self.verified_shards),
            "verified_shards": list(self.verified_shards),
            "trusted_root_entries": self.trusted_root_entries,
            "discarded_shards": list(self.discarded_shards),
            "discarded_files": self.discarded_files,
            "next_sequence": self.next_sequence,
        }

    @classmethod
    def from_payload(cls, payload: Mapping[str, object]) -> ResumeEvent:
        return cls(
            at=str(payload.get("at") or ""),
            verified_shards=tuple(str(x) for x in payload.get("verified_shards") or []),
            trusted_root_entries=int(payload.get("trusted_root_entries") or 0),
            discarded_shards=tuple(str(x) for x in payload.get("discarded_shards") or []),
            discarded_files=int(payload.get("discarded_files") or 0),
            next_sequence=int(payload.get("next_sequence") or 0),
        )


@dataclass(frozen=True, slots=True)
class ToolProvenance:
    """Everything needed to identify the instrument that produced a run."""

    package_version: str
    source_tree_sha256: str
    python_version: str
    platform: str
    resolved_config_sha256: str
    run_started_at: str
    run_completed_at: str | None = None
    #: Every reopening this run made, oldest first. Empty for a run that was
    #: performed in one go, which is what makes a resumed run visibly different
    #: from an uninterrupted one in its own sealed record.
    resume_events: tuple[ResumeEvent, ...] = ()

    def to_payload(self) -> dict[str, object]:
        return {
            "package_version": self.package_version,
            "source_tree_sha256": self.source_tree_sha256,
            "python_version": self.python_version,
            "platform": self.platform,
            "resolved_config_sha256": self.resolved_config_sha256,
            "run_started_at": self.run_started_at,
            "run_completed_at": self.run_completed_at,
            "resume_count": len(self.resume_events),
            "resume_events": [event.to_payload() for event in self.resume_events],
        }

    def completed(self, timestamp: str) -> ToolProvenance:
        return replace(self, run_completed_at=timestamp)

    def resumed(self, event: ResumeEvent) -> ToolProvenance:
        """Append a reopening. Appended, never replaced: a run interrupted
        twice has two of them, and collapsing them would hide the second."""

        return replace(self, resume_events=(*self.resume_events, event))

    @property
    def is_complete(self) -> bool:
        return bool(
            self.package_version
            and len(self.source_tree_sha256) == 64
            and self.python_version
            and len(self.resolved_config_sha256) == 64
            and self.run_started_at
            and self.run_completed_at
        )


def source_tree_sha256(package_root: Path | None = None) -> str:
    """Hash the instrument's own source so a run pins the code that made it.

    An immutable VCS revision would be preferable, but this repository is not
    guaranteed to be a checkout, so the content hash is the honest fallback and
    is recorded as such.
    """

    root = Path(__file__).resolve().parent if package_root is None else Path(package_root)
    digest = hashlib.sha256()
    for path in sorted(root.rglob("*.py")):
        if "__pycache__" in path.parts:
            continue
        digest.update(path.relative_to(root).as_posix().encode("utf-8"))
        digest.update(b"\x00")
        digest.update(path.read_bytes())
        digest.update(b"\x00")
    return digest.hexdigest()


def build_provenance(*, resolved_config_sha256: str, started_at: str) -> ToolProvenance:
    from . import __version__

    return ToolProvenance(
        package_version=__version__,
        source_tree_sha256=source_tree_sha256(),
        python_version=f"{platform.python_implementation()} {sys.version.split()[0]}",
        platform=f"{platform.system()} {platform.release()} {platform.machine()}",
        resolved_config_sha256=resolved_config_sha256,
        run_started_at=started_at,
    )


def _atomic_write_bytes(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def canonical_json(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


class EvidenceStore:
    """An append-only, manifest-backed directory of audit evidence."""

    def __init__(self, root: str | Path, *, allow_existing: bool = False) -> None:
        self.root = Path(root)
        if self.root.exists():
            existing = [child for child in self.root.iterdir()]
            if existing and not allow_existing:
                raise EvidenceError(
                    f"evidence directory {self.root} is not empty; a previous run must "
                    "never be overwritten. Choose a new directory."
                )
        self.root.mkdir(parents=True, exist_ok=True)
        self._entries: dict[str, EvidenceRef] = {}
        self._calls: list[CallEvidence] = []
        self._sequence = 0
        self._provenance: ToolProvenance | None = None
        self._finalized = False
        self._open_shard: str | None = None
        self._shard_order: list[str] = []
        self._shard_local: dict[str, list[str]] = {}
        self._shard_slot_range: dict[str, tuple[int, int] | None] = {}
        self._shard_opened_at: dict[str, str] = {}
        self._sealed_shards: dict[str, ShardRef] = {}
        #: Only a store rebuilt from disk tolerates a re-performed write of
        #: identical bytes. A fresh run recording the same path twice is a bug
        #: and stays loudly refused, which is the guarantee this flag exists to
        #: keep rather than to weaken.
        self._resumed = False

    @property
    def call_count(self) -> int:
        return len(self._calls)

    @property
    def calls(self) -> tuple[CallEvidence, ...]:
        return tuple(self._calls)

    @property
    def entries(self) -> Mapping[str, EvidenceRef]:
        """Every retained entry, root-level and sharded alike, by store path."""

        return dict(self._entries)

    @property
    def open_shard_id(self) -> str | None:
        return self._open_shard

    @property
    def sealed_shards(self) -> tuple[ShardRef, ...]:
        return tuple(
            self._sealed_shards[shard_id]
            for shard_id in self._shard_order
            if shard_id in self._sealed_shards
        )

    @property
    def unsealed_shard_ids(self) -> tuple[str, ...]:
        return tuple(
            shard_id for shard_id in self._shard_order if shard_id not in self._sealed_shards
        )

    @property
    def structural_paths(self) -> frozenset[str]:
        """Files that carry the manifest structure rather than being listed by it.

        The root manifest cannot list itself, and it records each shard manifest
        by digest in its ``shards`` array rather than as an ordinary entry. A
        closed-world check therefore has to know about these by name instead of
        treating them as unmanifested intruders.
        """

        return frozenset(
            {MANIFEST_NAME}
            | {ref.manifest_path for ref in self._sealed_shards.values()}
            | {
                f"{SHARDS_DIR}/{shard_id}/{SHARD_MANIFEST_NAME}"
                for shard_id in self._shard_order
            }
        )

    def shard_entries(self, shard_id: str) -> tuple[str, ...]:
        """The store paths recorded into one shard, in write order."""

        if shard_id not in self._shard_local:
            raise EvidenceError(f"no shard {shard_id!r} was opened in this store")
        return tuple(
            f"{SHARDS_DIR}/{shard_id}/{local}" for local in self._shard_local[shard_id]
        )

    # -- shards -------------------------------------------------------------

    def open_shard(
        self, shard_id: str, *, slot_range: tuple[int, int] | None = None
    ) -> str:
        """Begin a shard; everything recorded until it seals belongs to it."""

        if self._finalized:
            raise EvidenceError("evidence store is finalized; no further writes are allowed")
        if self._open_shard is not None:
            raise EvidenceError(
                f"shard {self._open_shard!r} is still open; seal it before opening "
                f"{shard_id!r}"
            )
        _validate_shard_id(shard_id)
        if shard_id in self._shard_local:
            raise EvidenceError(
                f"shard {shard_id!r} was already opened in this store; a shard is "
                "sealed once and never reopened"
            )
        checked_range = _validate_slot_range(slot_range)
        self._open_shard = shard_id
        self._shard_order.append(shard_id)
        self._shard_local[shard_id] = []
        self._shard_slot_range[shard_id] = checked_range
        self._shard_opened_at[shard_id] = utc_now()
        # Created eagerly, and deliberately: a shard directory with no manifest
        # in it is exactly the signal that a run stopped here.
        (self.root / SHARDS_DIR / shard_id).mkdir(parents=True, exist_ok=True)
        return shard_id

    def seal_shard(self) -> ShardRef:
        """Write the open shard's manifest atomically and close it forever."""

        if self._open_shard is None:
            raise EvidenceError("no shard is open, so there is nothing to seal")
        shard_id = self._open_shard
        locals_in_order = list(self._shard_local[shard_id])
        slot_range = self._shard_slot_range[shard_id]
        opened_at = self._shard_opened_at[shard_id]
        sealed_at = utc_now()
        payload = {
            "manifest_version": MANIFEST_VERSION,
            "manifest_kind": SHARD_MANIFEST_KIND,
            "shard_id": shard_id,
            "slot_range": None if slot_range is None else list(slot_range),
            "opened_at": opened_at,
            "sealed_at": sealed_at,
            "entry_count": len(locals_in_order),
            # Shard-relative, so a shard verifies without knowing where it lives.
            "write_order": locals_in_order,
            "entries": [
                {
                    "relative_path": local,
                    "sha256": self._entries[f"{SHARDS_DIR}/{shard_id}/{local}"].sha256,
                    "byte_length": self._entries[
                        f"{SHARDS_DIR}/{shard_id}/{local}"
                    ].byte_length,
                }
                for local in sorted(locals_in_order)
            ],
        }
        data = canonical_json(payload) + b"\n"
        manifest_path = f"{SHARDS_DIR}/{shard_id}/{SHARD_MANIFEST_NAME}"
        _atomic_write_bytes(self.root / manifest_path, data)
        ref = ShardRef(
            shard_id=shard_id,
            index=self._shard_order.index(shard_id),
            manifest_path=manifest_path,
            sha256=sha256_hex(data),
            byte_length=len(data),
            entry_count=len(locals_in_order),
            opened_at=opened_at,
            sealed_at=sealed_at,
            slot_range=slot_range,
        )
        self._sealed_shards[shard_id] = ref
        self._open_shard = None
        return ref

    @contextmanager
    def shard(
        self, shard_id: str, *, slot_range: tuple[int, int] | None = None
    ) -> Iterator[EvidenceStore]:
        """Open a shard and seal it **only** if the body completes.

        There is no ``finally`` here on purpose. If the body raises, the shard is
        left open and unsealed, which is what makes an interrupted run legible:
        the work that finished is sealed and verifiable, and the segment that was
        in flight is named as unsealed rather than passed off as complete.
        """

        self.open_shard(shard_id, slot_range=slot_range)
        yield self
        self.seal_shard()

    def discard_unsealed_shard(self, shard_id: str) -> int:
        """Delete a shard that was opened and never sealed, and say how much.

        The only disposition available before this existed was deleting the
        directory by hand and reopening, which left no trace anywhere -- the
        finished run would carry no sign that a partial segment had been thrown
        away. There are no untraceable operations on this instrument, so the
        deletion is performed here and the caller records it in the resume event
        that reaches provenance.

        Refuses a sealed shard and refuses the open one. Returns the number of
        files removed, which is what the record needs in order to say how much
        collected work was discarded rather than merely that some was.
        """

        if shard_id in self._sealed_shards:
            raise EvidenceError(
                f"shard {shard_id!r} is sealed and verified; a sealed shard is "
                "never discarded"
            )
        if shard_id == self._open_shard:
            raise EvidenceError(
                f"shard {shard_id!r} is open in this process; seal it or let it "
                "fail, but do not discard it underneath itself"
            )
        if shard_id not in self._shard_order:
            raise EvidenceError(f"shard {shard_id!r} is not known to this store")

        directory = self.root / SHARDS_DIR / shard_id
        removed = 0
        if directory.is_dir():
            for path in sorted(directory.rglob("*")):
                if path.is_file():
                    path.unlink()
                    removed += 1
            shutil.rmtree(directory, ignore_errors=True)
        self._shard_order.remove(shard_id)
        self._shard_local.pop(shard_id, None)
        self._shard_slot_range.pop(shard_id, None)
        self._shard_opened_at.pop(shard_id, None)
        for path in [key for key in self._entries if key.startswith(f"{SHARDS_DIR}/{shard_id}/")]:
            del self._entries[path]
        return removed

    def set_provenance(self, provenance: ToolProvenance) -> None:
        self._provenance = provenance

    @property
    def provenance(self) -> ToolProvenance | None:
        return self._provenance

    def _reserve(self, local_path: str) -> tuple[str, str | None]:
        """Route a store-local path into the open shard, refusing double writes."""

        if self._finalized:
            raise EvidenceError("evidence store is finalized; no further writes are allowed")
        shard = self._open_shard
        relative_path = (
            local_path if shard is None else f"{SHARDS_DIR}/{shard}/{local_path}"
        )
        if relative_path in self._entries:
            raise EvidenceError(f"evidence path {relative_path!r} is already recorded")
        return relative_path, shard

    def already_holds(self, local_path: str, data: bytes) -> bool:
        """Whether this exact path already holds exactly these bytes.

        Resuming re-performs the cheap root-level work -- the scope echo, the
        frozen inference, the derived ground truth -- rather than taking the
        adopted copy on faith. Where the re-performance is deterministic this
        turns "trusted" into "trusted, and checked by re-doing it", which costs
        nothing and is strictly more than the disclosure alone.

        This applies **only to a store reopened by**
        :func:`resume_evidence_store`. A fresh run that records the same path
        twice is a bug, and stays loudly refused: weakening that for every store
        in order to serve resume would trade a real safety property for a
        convenience, and the convenience is only needed in one place.

        Identical bytes make the write a no-op. **Different** bytes at a path
        the store already holds are not smoothed over: the caller is told, and
        :meth:`record_artifact` refuses, because a re-performance that disagrees
        with what is on disk is the most interesting thing this store could
        possibly find.
        """

        if not self._resumed:
            return False
        existing = self._entries.get(local_path)
        if existing is None:
            return False
        if existing.sha256 == sha256_hex(data) and existing.byte_length == len(data):
            return True
        raise EvidenceError(
            f"re-performing {local_path!r} produced different bytes than the "
            f"copy this store adopted on resume ({len(data)} bytes against "
            f"{existing.byte_length}); the run is not a continuation of the one "
            "that wrote them"
        )

    def _register(
        self, relative_path: str, local_path: str, shard: str | None, ref: EvidenceRef
    ) -> EvidenceRef:
        self._entries[relative_path] = ref
        if shard is not None:
            self._shard_local[shard].append(local_path)
        return ref

    def _store(self, local_path: str, data: bytes) -> EvidenceRef:
        relative_path, shard = self._reserve(local_path)
        ref = EvidenceRef(relative_path, sha256_hex(data), len(data))
        _atomic_write_bytes(self.root / relative_path, data)
        return self._register(relative_path, local_path, shard, ref)

    def record_artifact(self, name: str, data: bytes) -> EvidenceRef:
        """Retain a derived artifact (frozen inference, ground truth, controls)."""

        if not isinstance(data, (bytes, bytearray)):
            raise EvidenceError("artifact data must be bytes")
        local_path = f"{_ARTIFACT_DIR}/{name}"
        if self._resumed and self._open_shard is None and self.already_holds(
            local_path, bytes(data)
        ):
            # Re-performed on resume and identical. Nothing to write, and the
            # existing ref is the one the manifest will carry.
            return self._entries[local_path]
        return self._store(local_path, bytes(data))

    def record_json_artifact(self, name: str, value: object) -> EvidenceRef:
        return self.record_artifact(name, canonical_json(value) + b"\n")

    def record_artifact_stream(self, name: str, chunks: Iterable[bytes]) -> EvidenceRef:
        """Retain a derived artifact that is produced incrementally.

        Used for the derived ground-truth records: an epoch can carry hundreds
        of thousands of rows, and materializing them only to hash them would
        reintroduce the memory ceiling streaming exists to remove.
        """

        local_path = f"{_ARTIFACT_DIR}/{name}"
        adopted = self._entries.get(local_path) if self._resumed else None
        if adopted is not None and self._open_shard is None:
            # Re-performed on resume. The bytes cannot be compared before they
            # exist, so they are streamed to a temporary and compared there:
            # identical, and the adopted copy stands; different, and the run is
            # refused, the same rule record_artifact applies without streaming.
            return self._compare_streamed_artifact(local_path, adopted, chunks)
        relative_path, shard = self._reserve(local_path)
        target = self.root / relative_path
        target.parent.mkdir(parents=True, exist_ok=True)
        digest = hashlib.sha256()
        length = 0
        descriptor, temporary_name = tempfile.mkstemp(
            dir=target.parent, prefix=f".{target.name}.", suffix=".tmp"
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                for chunk in chunks:
                    stream.write(chunk)
                    digest.update(chunk)
                    length += len(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
        except BaseException:
            temporary.unlink(missing_ok=True)
            raise
        ref = EvidenceRef(relative_path, digest.hexdigest(), length)
        return self._register(relative_path, local_path, shard, ref)

    def _compare_streamed_artifact(
        self, local_path: str, adopted: EvidenceRef, chunks: Iterable[bytes]
    ) -> EvidenceRef:
        """Re-perform a streamed artifact and hold it against the adopted copy.

        The temporary is always removed. Nothing is written over the adopted
        file, whether the comparison passes or fails: a resume that agreed with
        what it found has no reason to rewrite it, and one that disagreed must
        not touch it at all.
        """

        target = self.root / adopted.relative_path
        digest = hashlib.sha256()
        length = 0
        descriptor, temporary_name = tempfile.mkstemp(
            dir=target.parent, prefix=f".{target.name}.check.", suffix=".tmp"
        )
        temporary = Path(temporary_name)
        try:
            with os.fdopen(descriptor, "wb") as stream:
                for chunk in chunks:
                    stream.write(chunk)
                    digest.update(chunk)
                    length += len(chunk)
        finally:
            temporary.unlink(missing_ok=True)
        if digest.hexdigest() == adopted.sha256 and length == adopted.byte_length:
            return adopted
        raise EvidenceError(
            f"re-performing {local_path!r} produced different bytes than the "
            f"copy this store adopted on resume ({length} bytes against "
            f"{adopted.byte_length}); the run is not a continuation of the one "
            "that wrote them"
        )

    def record_call(
        self,
        *,
        provider: str,
        method: str,
        params: Sequence[object],
        endpoint_fingerprint: str,
        raw_response: bytes,
        http_status: int,
        started_at: str,
        completed_at: str,
        error: str | None = None,
    ) -> CallEvidence:
        """Retain the exact response bytes plus credential-free call metadata."""

        self._sequence += 1
        sequence = self._sequence
        safe_provider = "".join(
            character if character.isalnum() or character in "._-" else "_"
            for character in provider
        )
        stem = f"{sequence:06d}-{safe_provider}-{method}"
        raw_ref = self._store(f"{_RAW_DIR}/{stem}.json", bytes(raw_response))
        request_payload = {
            "sequence": sequence,
            "provider": provider,
            "method": method,
            "params": json.loads(json.dumps(params, default=str)),
            "endpoint_fingerprint": endpoint_fingerprint,
            "http_status": http_status,
            "started_at": started_at,
            "completed_at": completed_at,
            "response": raw_ref.to_payload(),
            "error": error,
        }
        request_ref = self._store(
            f"{_META_DIR}/{stem}.json", canonical_json(request_payload) + b"\n"
        )
        call = CallEvidence(
            sequence=sequence,
            provider=provider,
            method=method,
            raw=raw_ref,
            request=request_ref,
        )
        self._calls.append(call)
        return call

    def finalize(self, *, provenance: ToolProvenance | None = None) -> EvidenceRef:
        """Write provenance and the manifest, then seal the store."""

        if self._finalized:
            raise EvidenceError("evidence store is already finalized")
        if self._open_shard is not None:
            # Sealing the shard here would paper over exactly the case this
            # format exists to expose: a segment that never finished.
            raise EvidenceError(
                f"shard {self._open_shard!r} is still open; a run may not be sealed "
                "while a shard is in flight"
            )
        unsealed = self.unsealed_shard_ids
        if unsealed:
            raise EvidenceError(
                f"shard(s) {list(unsealed)} were opened but never sealed; a run may "
                "not be sealed over an unsealed shard"
            )
        chosen = provenance if provenance is not None else self._provenance
        if chosen is None:
            raise EvidenceError("tool provenance must be recorded before finalizing")
        self._provenance = chosen
        self._store(PROVENANCE_NAME, canonical_json(chosen.to_payload()) + b"\n")
        root_level = [
            path for path in self._entries if not path.startswith(f"{SHARDS_DIR}/")
        ]
        manifest = {
            "manifest_version": MANIFEST_VERSION,
            "manifest_kind": ROOT_MANIFEST_KIND,
            "generated_at": utc_now(),
            "entry_count": len(root_level),
            # The root manifest lists root-level entries only; a shard's entries
            # live in the shard manifest it sealed for itself. This count is the
            # total across both, so a reader can tell at a glance whether the
            # shards it can see account for the whole run.
            "total_entry_count": len(self._entries),
            "shard_count": len(self._sealed_shards),
            "shards": [ref.to_payload() for ref in self.sealed_shards],
            # Entries are sorted so the manifest is stable and diffable, but the
            # order in which evidence was *created* is itself audit-relevant:
            # it is what shows that a frozen inference preceded the ground truth
            # it is later compared against.
            "write_order": root_level,
            "entries": [
                self._entries[path].to_payload() for path in sorted(root_level)
            ],
        }
        data = canonical_json(manifest) + b"\n"
        manifest_ref = EvidenceRef(MANIFEST_NAME, sha256_hex(data), len(data))
        _atomic_write_bytes(self.root / MANIFEST_NAME, data)
        self._finalized = True
        return manifest_ref

    def verify(self) -> ManifestVerification:
        return verify_manifest(self.root)


def _declared_entries(payload: Mapping[str, object], *, what: str) -> dict[str, EvidenceRef]:
    raw_entries = payload.get("entries")
    if not isinstance(raw_entries, list):
        raise EvidenceError(f"{what} entries are invalid")
    declared: dict[str, EvidenceRef] = {}
    for item in raw_entries:
        if not isinstance(item, Mapping):
            raise EvidenceError(f"{what} entries are invalid")
        ref = EvidenceRef.from_payload(item)
        declared[ref.relative_path] = ref
    return declared


def _compare(
    base: Path, declared: Mapping[str, EvidenceRef], present: set[str]
) -> tuple[list[str], list[str], list[str]]:
    missing = sorted(set(declared) - present)
    unexpected = sorted(present - set(declared))
    modified: list[str] = []
    for relative in sorted(set(declared) & present):
        data = (base / relative).read_bytes()
        ref = declared[relative]
        if sha256_hex(data) != ref.sha256 or len(data) != ref.byte_length:
            modified.append(relative)
    return missing, modified, unexpected


def _files_under(base: Path) -> set[str]:
    return {
        path.relative_to(base).as_posix() for path in base.rglob("*") if path.is_file()
    }


def _root_level_files(base: Path) -> set[str]:
    """Files outside the shard tree, without descending into it.

    Equivalent to filtering :func:`_files_under`, but it never walks the shards.
    At epoch scale that subtree is ~1.6 million files, and each shard is walked
    again by its own verification, so filtering afterwards would mean walking
    almost the whole store twice to answer a question about the small part of it.
    """

    found: set[str] = set()
    for child in sorted(base.iterdir()):
        if child.is_file():
            found.add(child.name)
        elif child.is_dir() and child.name != SHARDS_DIR:
            for path in child.rglob("*"):
                if path.is_file():
                    found.add(path.relative_to(base).as_posix())
    return found


@dataclass(frozen=True, slots=True)
class ResumeInspection:
    """What reopening an interrupted store found, and what it refused to trust.

    Every number here is a statement about what was *verified*, except
    :attr:`uncorroborated_root_entries`, which is the opposite: the count of
    files this reopen adopted without any manifest attesting them. It is
    reported rather than hidden because it is the honest limit of what resuming
    can establish -- see :func:`resume_evidence_store`.
    """

    root: Path
    verified_shards: tuple[ShardRef, ...]
    unsealed_shard_ids: tuple[str, ...]
    uncorroborated_root_entries: tuple[str, ...]
    next_sequence: int

    @property
    def resumable(self) -> bool:
        """Whether a run may continue here without first deciding something."""

        return not self.unsealed_shard_ids

    def to_payload(self) -> dict[str, object]:
        return {
            "verified_shard_count": len(self.verified_shards),
            "verified_shards": [ref.shard_id for ref in self.verified_shards],
            "unsealed_shards": list(self.unsealed_shard_ids),
            "uncorroborated_root_entry_count": len(self.uncorroborated_root_entries),
            "next_sequence": self.next_sequence,
            "resumable": self.resumable,
        }

    def to_event(
        self,
        *,
        at: str,
        discarded_shards: Sequence[str] = (),
        discarded_files: int = 0,
    ) -> ResumeEvent:
        """Turn this inspection into the record that reaches provenance.

        The inspection is what was found; the event is what was found *and what
        was decided about it*. They are separate types because the second is
        sealed into a run's own evidence and the first is not.
        """

        return ResumeEvent(
            at=at,
            verified_shards=tuple(ref.shard_id for ref in self.verified_shards),
            trusted_root_entries=len(self.uncorroborated_root_entries),
            discarded_shards=tuple(discarded_shards),
            discarded_files=discarded_files,
            next_sequence=self.next_sequence,
        )

    def describe(self) -> str:
        lines = [
            f"{len(self.verified_shards)} sealed shard(s) re-verified against their "
            "own manifests",
            f"{len(self.uncorroborated_root_entries)} root-level entry/entries "
            "adopted with nothing attesting them",
        ]
        if self.unsealed_shard_ids:
            lines.append(
                f"shard(s) {list(self.unsealed_shard_ids)} were opened and never "
                "sealed; this store cannot be finalized until that is decided"
            )
        return "\n".join(lines)


def resume_evidence_store(root: str | Path) -> tuple[EvidenceStore, ResumeInspection]:
    """Reopen an interrupted evidence directory, trusting none of it on sight.

    A crash at hour twenty leaves a directory nobody has attested: sealed shards
    with their own manifests, at most one shard that was in flight, and
    root-level material written before any manifest could cover it. Resuming is
    only worth having if it refuses to turn any of that into evidence by
    assumption, so this re-derives every digest it can and says plainly what it
    cannot.

    **Sealed shards are re-verified, not believed.** Each one goes through
    :func:`verify_shard`, which re-reads and re-hashes every file it lists. A
    shard whose bytes have moved since it sealed is refused by name, and the
    reopen fails rather than continuing over it. This is the whole reason W1
    made a shard verifiable in isolation.

    **A shard that never sealed is never sealed here.** It is recorded as
    unsealed and its files are deliberately *not* adopted, so the store cannot
    be finalized while it is present -- see :meth:`EvidenceStore.finalize`. That
    refusal was unreachable code until this function existed; making it
    reachable, rather than deleting it, is the disposition chosen, because the
    state it guards is exactly the one a rebuild from disk can produce.

    **What this cannot establish, stated rather than glossed.** Root-level
    entries -- the range enumerations, the ground truth, the artifacts -- are
    adopted by re-hashing whatever is on disk, because no manifest covers them
    until the run finalizes. Nothing corroborates them. Anyone with write access
    to the directory between the crash and the resume can substitute them
    undetectably, exactly as the unsigned manifest lets a forger rewrite a
    finished run. The count is returned in
    :attr:`ResumeInspection.uncorroborated_root_entries` so a caller cannot fail
    to know, and a test pins that this is a disclosure and not a control.
    """

    base = Path(root)
    if not base.is_dir():
        raise EvidenceError(f"evidence directory {base} does not exist")
    if (base / MANIFEST_NAME).is_file():
        raise EvidenceError(
            f"{base} holds a finalized run; a sealed run is verified, never "
            "resumed. Use verify_manifest instead."
        )

    store = EvidenceStore(base, allow_existing=True)
    store._resumed = True

    sealed: list[tuple[str, ShardRef]] = []
    unsealed: list[str] = []
    shards_root = base / SHARDS_DIR
    if shards_root.is_dir():
        stray = sorted(
            child.name for child in shards_root.iterdir() if not child.is_dir()
        )
        if stray:
            # Previously invisible here and caught only after finalize, by the
            # closed-world check. Fail-closed held, but a reopen that reports
            # what it found should not have a blind spot in the one directory
            # it exists to read.
            raise EvidenceError(
                f"{SHARDS_DIR}/ holds {stray}, which are not shard directories; "
                "a resume will not adopt files it cannot attribute to a shard"
            )
        for shard_dir in sorted(child for child in shards_root.iterdir() if child.is_dir()):
            shard_id = shard_dir.name
            _validate_shard_id(shard_id)
            manifest_path = shard_dir / SHARD_MANIFEST_NAME
            if not manifest_path.is_file():
                unsealed.append(shard_id)
                continue
            verification = verify_shard(shard_dir)
            if not verification.ok:
                raise EvidenceError(
                    f"shard {shard_id!r} does not verify against its own manifest "
                    f"and cannot be resumed over: {verification.describe()}"
                )
            data = manifest_path.read_bytes()
            payload = json.loads(data.decode("utf-8"))
            slot_range = _validate_slot_range(
                None
                if payload.get("slot_range") is None
                else tuple(payload["slot_range"])
            )
            sealed.append(
                (
                    str(payload.get("opened_at") or ""),
                    ShardRef(
                        shard_id=shard_id,
                        # Placeholder; replaced once the write order is known.
                        index=0,
                        manifest_path=f"{SHARDS_DIR}/{shard_id}/{SHARD_MANIFEST_NAME}",
                        sha256=sha256_hex(data),
                        byte_length=len(data),
                        entry_count=int(payload.get("entry_count") or 0),
                        opened_at=str(payload.get("opened_at") or ""),
                        sealed_at=str(payload.get("sealed_at") or ""),
                        slot_range=slot_range,
                    ),
                )
            )

    # Write order is audit-relevant, and a directory listing is alphabetical
    # rather than chronological. The shard manifests carry the time they opened,
    # so the original order is recoverable rather than guessed at.
    sealed.sort(key=lambda item: (item[0], item[1].shard_id))
    for index, (_opened, ref) in enumerate(sealed):
        placed = replace(ref, index=index)
        store._shard_order.append(placed.shard_id)
        store._sealed_shards[placed.shard_id] = placed
        locals_in_order: list[str] = []
        shard_payload = json.loads(
            (base / placed.manifest_path).read_text(encoding="utf-8")
        )
        for local in shard_payload.get("write_order") or []:
            locals_in_order.append(str(local))
        store._shard_local[placed.shard_id] = locals_in_order
        store._shard_slot_range[placed.shard_id] = placed.slot_range
        store._shard_opened_at[placed.shard_id] = placed.opened_at
        for entry in shard_payload.get("entries") or []:
            local = str(entry["relative_path"])
            store._entries[f"{SHARDS_DIR}/{placed.shard_id}/{local}"] = EvidenceRef(
                f"{SHARDS_DIR}/{placed.shard_id}/{local}",
                str(entry["sha256"]),
                int(entry["byte_length"]),
            )

    for shard_id in unsealed:
        # Registered, and deliberately empty: the files inside are of unknown
        # completeness, so they are not adopted as evidence. finalize() refuses
        # while this is here, which is the point.
        store._shard_order.append(shard_id)
        store._shard_local[shard_id] = []
        store._shard_slot_range[shard_id] = None
        store._shard_opened_at[shard_id] = ""

    uncorroborated: list[str] = []
    highest = 0
    for path in sorted(base.rglob("*")):
        if not path.is_file():
            continue
        relative = path.relative_to(base).as_posix()
        if relative.startswith(f"{SHARDS_DIR}/") or relative == MANIFEST_NAME:
            continue
        data = path.read_bytes()
        store._entries[relative] = EvidenceRef(relative, sha256_hex(data), len(data))
        uncorroborated.append(relative)
        highest = max(highest, _sequence_of(relative))
    for relative in store._entries:
        highest = max(highest, _sequence_of(relative))
    store._sequence = highest

    inspection = ResumeInspection(
        root=base,
        verified_shards=tuple(store._sealed_shards[i] for i in store._shard_order
                              if i in store._sealed_shards),
        unsealed_shard_ids=tuple(unsealed),
        uncorroborated_root_entries=tuple(sorted(uncorroborated)),
        next_sequence=highest + 1,
    )
    return store, inspection


#: Where each reopening writes its event, the moment it happens. Provenance is
#: sealed only at finalize, so a second crash would otherwise take the first
#: resume's record with it -- which is exactly what happened; see U9.
_RESUME_JOURNAL_DIR = "resume-events"


def _adopted_resume_events(store: EvidenceStore) -> tuple[ResumeEvent, ...]:
    """The events earlier reopenings journalled into this store, oldest first.

    Read back from the adopted root-level artifacts. Like everything at the
    root, nothing attests them until the run finalizes -- the journal shares
    the store's disclosed limit, it does not escape it.
    """

    journal = store.root / _ARTIFACT_DIR / _RESUME_JOURNAL_DIR
    if not journal.is_dir():
        return ()
    events = []
    for path in sorted(journal.glob("*.json")):
        payload = json.loads(path.read_text(encoding="utf-8"))
        events.append((path.name, ResumeEvent.from_payload(payload)))
    return tuple(event for _name, event in events)


def resume_for_run(
    root: str | Path, *, now: Callable[[], str] = utc_now
) -> tuple[EvidenceStore, tuple[ResumeEvent, ...]]:
    """Reopen an interrupted store and settle it, ready for a run to continue.

    Reopening reports; this decides. A shard that was opened and never sealed is
    of unknown completeness, so it is discarded -- by the instrument, counted,
    and named in the event this returns, never by a hand at a shell. Everything
    that sealed is kept, having been re-verified against its own manifest on the
    way in.

    Returns the **whole chain** of resume events, oldest first, this one last.
    Provenance is sealed only at finalize, so an event that lived nowhere else
    would die with the process on a second crash -- and the sealed record of a
    twice-interrupted run would then admit to one resume, understating its own
    history and losing the first reopening's discard counts. So each event is
    journalled into the store as a root-level artifact *here, at the moment it
    happens*, and earlier reopenings' journalled events are read back and
    carried forward. The chain is the caller's to put into provenance, oldest
    first: it is returned rather than applied because the store does not own the
    run's provenance, and a resume that silently rewrote it would be doing the
    untraceable thing this whole path exists to avoid.
    """

    store, inspection = resume_evidence_store(root)
    prior = _adopted_resume_events(store)
    discarded: list[str] = []
    files = 0
    for shard_id in inspection.unsealed_shard_ids:
        files += store.discard_unsealed_shard(shard_id)
        discarded.append(shard_id)
    event = inspection.to_event(
        at=now(), discarded_shards=discarded, discarded_files=files
    )
    store.record_json_artifact(
        f"{_RESUME_JOURNAL_DIR}/{len(prior) + 1:04d}.json", event.to_payload()
    )
    return store, (*prior, event)


def _sequence_of(relative_path: str) -> int:
    """The call sequence a retained filename encodes, or zero.

    Reused rather than reinvented on resume: a new call must never be handed a
    number an existing file already owns, and the number lives in the name.
    """

    name = relative_path.rsplit("/", 1)[-1]
    head = name.split("-", 1)[0]
    return int(head) if head.isdigit() else 0


def verify_shard(shard_dir: str | Path) -> ShardVerification:
    """Verify one shard against its own sealed manifest, in isolation.

    This takes no root manifest, no sibling shards and no run context. That is
    the point: it is what lets the finished part of an interrupted run still be
    checked. Failures are returned, never raised, so a caller sweeping a whole
    store names every bad shard instead of stopping at the first.
    """

    directory = Path(shard_dir)
    shard_id = directory.name
    manifest_path = directory / SHARD_MANIFEST_NAME
    present = _files_under(directory) - {SHARD_MANIFEST_NAME}
    if not manifest_path.is_file():
        return ShardVerification(
            shard_id=shard_id,
            sealed=False,
            manifest_ok=False,
            manifest_detail=(
                f"{SHARD_MANIFEST_NAME} is absent; the run stopped before this "
                "segment was sealed"
            ),
            file_count=len(present),
        )
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        return ShardVerification(
            shard_id=shard_id,
            manifest_ok=False,
            manifest_detail=f"{SHARD_MANIFEST_NAME} could not be read: {type(exc).__name__}",
            file_count=len(present),
        )
    if not isinstance(payload, Mapping):
        return ShardVerification(
            shard_id=shard_id,
            manifest_ok=False,
            manifest_detail=f"{SHARD_MANIFEST_NAME} is not an object",
            file_count=len(present),
        )
    version = payload.get("manifest_version")
    if version != MANIFEST_VERSION or payload.get("manifest_kind") != SHARD_MANIFEST_KIND:
        return ShardVerification(
            shard_id=shard_id,
            manifest_ok=False,
            manifest_detail=(
                f"expected a version {MANIFEST_VERSION} {SHARD_MANIFEST_KIND} manifest, "
                f"found version {version!r} kind {payload.get('manifest_kind')!r}"
            ),
            file_count=len(present),
        )
    declared_id = payload.get("shard_id")
    if declared_id != shard_id:
        return ShardVerification(
            shard_id=shard_id,
            manifest_ok=False,
            manifest_detail=(
                f"the manifest in this directory calls itself {declared_id!r}, so it "
                "belongs to some other shard"
            ),
            file_count=len(present),
        )
    try:
        declared = _declared_entries(payload, what="shard manifest")
    except EvidenceError as exc:
        return ShardVerification(
            shard_id=shard_id,
            manifest_ok=False,
            manifest_detail=str(exc),
            file_count=len(present),
        )
    missing, modified, unexpected = _compare(directory, declared, present)
    return ShardVerification(
        shard_id=shard_id,
        entry_count=len(declared),
        file_count=len(present),
        missing=tuple(missing),
        modified=tuple(modified),
        unexpected=tuple(unexpected),
    )


def _shard_directories(base: Path) -> dict[str, Path]:
    shards_root = base / SHARDS_DIR
    if not shards_root.is_dir():
        return {}
    return {
        child.name: child for child in sorted(shards_root.iterdir()) if child.is_dir()
    }


def _stray_shard_files(base: Path) -> list[str]:
    """Files sitting directly in ``shards/`` where only directories belong."""

    shards_root = base / SHARDS_DIR
    if not shards_root.is_dir():
        return []
    return sorted(
        child.relative_to(base).as_posix()
        for child in shards_root.iterdir()
        if child.is_file()
    )


def verify_manifest(root: str | Path) -> ManifestVerification:
    """Compare a manifest against the directory in both directions.

    Unsigned, so this establishes that the directory is internally consistent
    with its own manifest -- not that either is authentic. See the module
    docstring for what that does and does not rule out.

    The manifest's own ``manifest_version`` decides how it is read. Version 1
    (a single flat manifest) and version 2 (the shard tree) are both read
    exactly as written; anything else is refused by name. A store with no root
    manifest at all is an interrupted run rather than an error, and is reported
    as such: its sealed shards are still verified, its unsealed ones named.
    """

    base = Path(root)
    manifest_path = base / MANIFEST_NAME
    if not manifest_path.is_file():
        if not (base / SHARDS_DIR).is_dir():
            raise EvidenceError(f"no {MANIFEST_NAME} in {base}")
        return _verify_interrupted(base)
    try:
        payload = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise EvidenceError(f"could not read {MANIFEST_NAME}: {type(exc).__name__}") from None
    if not isinstance(payload, dict):
        raise EvidenceError("unsupported or invalid manifest version")
    version = payload.get("manifest_version")
    if version == 1:
        return _verify_v1(base, payload)
    if version == 2:
        return _verify_v2(base, payload)
    raise EvidenceError(
        f"unsupported or invalid manifest version {version!r}; this build reads "
        f"manifest versions {list(SUPPORTED_MANIFEST_VERSIONS)}"
    )


def _verify_v1(base: Path, payload: Mapping[str, object]) -> ManifestVerification:
    """Read a version 1 store exactly as version 1 wrote it.

    A v1 manifest is a closed world over the entire directory. It has no concept
    of a shard, so if a shard tree is present here it is by definition an
    unmanifested intruder and is reported as one -- this reader never
    reinterprets a v1 manifest as if it were describing shards.
    """

    declared = _declared_entries(payload, what="manifest")
    present = _files_under(base) - {MANIFEST_NAME}
    missing, modified, unexpected = _compare(base, declared, present)
    return ManifestVerification(
        missing=tuple(missing),
        modified=tuple(modified),
        unexpected=tuple(unexpected),
        manifest_version=1,
    )


def _verify_v2(base: Path, payload: Mapping[str, object]) -> ManifestVerification:
    if payload.get("manifest_kind") != ROOT_MANIFEST_KIND:
        raise EvidenceError(
            f"{MANIFEST_NAME} declares kind {payload.get('manifest_kind')!r}, not "
            f"{ROOT_MANIFEST_KIND!r}"
        )
    declared = _declared_entries(payload, what="manifest")
    raw_shards = payload.get("shards")
    if not isinstance(raw_shards, list):
        raise EvidenceError("manifest shard references are invalid")
    shard_refs = [ShardRef.from_payload(item) for item in raw_shards]

    prefix = f"{SHARDS_DIR}/"
    present = _root_level_files(base) - {MANIFEST_NAME}
    missing, modified, unexpected = _compare(base, declared, present)
    unexpected.extend(_stray_shard_files(base))
    unexpected.sort()

    on_disk = _shard_directories(base)
    verifications: list[ShardVerification] = []
    for ref in shard_refs:
        directory = on_disk.pop(ref.shard_id, None)
        if directory is None:
            verifications.append(
                ShardVerification(
                    shard_id=ref.shard_id,
                    manifest_ok=False,
                    manifest_detail=(
                        f"the root manifest declares this shard but {prefix}"
                        f"{ref.shard_id}/ is not on disk"
                    ),
                )
            )
            continue
        manifest_file = base / ref.manifest_path
        if not manifest_file.is_file():
            verifications.append(
                ShardVerification(
                    shard_id=ref.shard_id,
                    sealed=False,
                    manifest_ok=False,
                    manifest_detail=(
                        f"the root manifest declares {ref.manifest_path}, which is "
                        "not on disk"
                    ),
                    file_count=len(_files_under(directory)),
                )
            )
            continue
        data = manifest_file.read_bytes()
        observed = sha256_hex(data)
        if observed != ref.sha256 or len(data) != ref.byte_length:
            # The shard manifest is the only thing standing behind this shard's
            # contents. Once it disagrees with the root, nothing inside can be
            # taken on its word, so the contents are not "checked and clean" --
            # they are unchecked, and this says so rather than implying either.
            verifications.append(
                ShardVerification(
                    shard_id=ref.shard_id,
                    manifest_ok=False,
                    manifest_detail=(
                        f"{ref.manifest_path} hashes to {observed} "
                        f"({len(data)} bytes), but the root manifest declares "
                        f"{ref.sha256} ({ref.byte_length} bytes); the shard's own "
                        "contents were therefore not checked against it"
                    ),
                    file_count=len(_files_under(directory)),
                )
            )
            continue
        verifications.append(verify_shard(directory))

    undeclared = sorted(on_disk)
    for shard_id in undeclared:
        verifications.append(verify_shard(on_disk[shard_id]))
    return ManifestVerification(
        missing=tuple(missing),
        modified=tuple(modified),
        unexpected=tuple(unexpected),
        manifest_version=2,
        shards=tuple(verifications),
        undeclared_shards=tuple(undeclared),
    )


def _verify_interrupted(base: Path) -> ManifestVerification:
    """Report what survived a run that never reached :meth:`finalize`.

    Nothing here is a pass. The run concluded nothing, and ``ok`` is ``False``
    no matter how clean the shards are. What this buys is that the shards which
    *did* seal are still verified individually and named as intact, so twenty
    hours of collection is evidence rather than rubble.
    """

    unverified = sorted(_root_level_files(base))
    unverified.extend(_stray_shard_files(base))
    directories = _shard_directories(base)
    verifications = [verify_shard(directory) for _id, directory in sorted(directories.items())]
    return ManifestVerification(
        root_sealed=False,
        unverified_root_files=tuple(sorted(unverified)),
        shards=tuple(verifications),
    )


def describe_refs(refs: Iterable[EvidenceRef]) -> list[str]:
    return [ref.describe() for ref in refs]


__all__ = [
    "MANIFEST_NAME",
    "MANIFEST_VERSION",
    "ResumeEvent",
    "ResumeInspection",
    "PROVENANCE_NAME",
    "ROOT_MANIFEST_KIND",
    "SHARDS_DIR",
    "SHARD_MANIFEST_KIND",
    "SHARD_MANIFEST_NAME",
    "SUPPORTED_MANIFEST_VERSIONS",
    "resume_evidence_store",
    "resume_for_run",
    "CallEvidence",
    "EvidenceError",
    "EvidenceRef",
    "EvidenceStore",
    "ManifestVerification",
    "ShardRef",
    "ShardVerification",
    "ToolProvenance",
    "build_provenance",
    "canonical_json",
    "describe_refs",
    "endpoint_fingerprint",
    "endpoint_host_fingerprint",
    "STREAM_CHUNK_BYTES",
    "sha256_file",
    "sha256_stream",
    "sha256_hex",
    "source_tree_sha256",
    "utc_now",
    "verify_manifest",
    "verify_shard",
]
