# solana-slot-audit

Jeffrey Cheung · <https://github.com/jeffreycheung521hk>

**Conformance measurement, not an exposé.** It reports whether named
endpoints' answers conform to the archive and the protocol; it alleges
nothing about anyone's conduct.

**Published once, as is.** No warranty, no maintenance, no support channel,
and nothing here is professional advice.

**The status block below is part of the claim.** Read it before quoting
anything in this repository.

`solana-slot-audit` measures whether a Solana RPC provider is missing finalized
blocks, and says so in a form somebody else can re-perform. Solana returns the
same `-32007` for a protocol-skipped slot and for data discarded during a ledger
jump, so an error message is never evidence of provider loss.

> ### Status: the instrument is complete; no real measurement has been made
>
> **`LIVE FULL-EPOCH RUN: NOT EXECUTED`.** No epoch-100 audit has been performed
> against mainnet or against the real Old Faithful archive. Every number in this
> repository's example output comes from a 32-slot deterministic fixture whose
> purpose is to test the instrument, not to measure any provider.
>
> The code, the validation gates and the offline tests are finished and green.
> The inputs are not available here: the 62.9 GB archive, and credentials for two
> genuinely distinct archive-capable providers. See
> [What this does not prove](#what-this-does-not-prove) for the full list.
>
> **Updated 2026-08-24.** The archive has since been held and read, and the
> assumption that used to sit here — that the extractor's declared node shape was
> the archive's — was false and is fixed. An epoch-100 run still concludes
> nothing, for a different and narrower reason: the blockhash of the block before
> the epoch is in epoch 99's archive, no evidence for it has been supplied, and it
> may not be obtained from a provider under audit.
>
> Do not cite this repository as evidence about any provider.

The tool is a fail-closed instrument scoped to exactly one complete epoch and
exactly two genuinely distinct RPC providers, anchored to a verified Old Faithful
CAR. It measures **block presence and hash-link continuity**. It does not measure
account state — see
[What this does not measure](#what-this-does-not-measure-and-how-that-was-established),
which states how that was established rather than asserting it.

It used to ship a second, cheaper pass as well: a cross-provider diff with no
anchor and no direct confirmation. That pass could only ever produce candidates,
but it shared this one's vocabulary, and sharing a vocabulary across two
evidence standards is how a mere discrepancy came to be labelled a proven
`PROVIDER_HOLE`. Renaming fixed the symptom; removing the pass fixed the cause.
An unanchored run of this audit produces the same reconnaissance as indeterminate
matters, correctly labelled.

The canonical package is `src/slot_audit/` (see `pyproject.toml`). The
distribution is named `solana-slot-audit`; the importable module is `slot_audit`.

## Running an audit

```bash
PYTHONPATH=src python3 -m slot_audit audit \
  --config config.epoch-100.yaml \
  --results-dir results/epoch-100
```

It writes `results/epoch-100/evidence/` (raw bytes, sanitized request metadata,
derived artifacts, provenance and a manifest), plus `summary.md` and
`result.json` beside it.

### Evidence seals as it goes

A full epoch is roughly 1.6 million evidence files. Describing all of them in a
single manifest written once, at the end, meant a run that died in its twentieth
hour left every one of them unsealed and unverifiable — twenty hours of
collection, zero evidence.

Evidence is therefore written in **shards**, one per slot segment. Each shard
seals its own manifest atomically the moment its segment completes, and
`finalize()` writes a root manifest that is a manifest of manifests: root-level
entries by digest as before, plus each shard manifest by digest. The root never
copies a shard's per-file digests, which is what keeps it small.

```
evidence/
  manifest.json                      root: root-level entries + shard digests
  provenance.json
  artifacts/…                        scope, frozen inference, anchor, conclusion
  shards/
    control-a-slots-000388843200-000388843207/
      shard-manifest.json            sealed when this segment finished
      raw/…  meta/…
    control-a-slots-000388843208-000388843215/…
```

A sealed shard verifies on its own — no root, no neighbours:

```bash
PYTHONPATH=src python3 -m slot_audit verify-evidence \
  --evidence-dir results/epoch-100/evidence
```

reports each shard by name, and so does an interrupted run: the shards that
sealed are verified individually, the one that was in flight is named as
unsealed, and the run as a whole still concludes nothing (`ok` is false, exit
code 2). What sharding buys is that an interrupted run keeps the segments it
finished; it does not let a partial run claim to be a whole one.

`--shard-slots` sets the segment width (default 5,000 slots, roughly fifteen
minutes of collection at epoch-100 scale). It is also the size of the loss
window: a crash leaves at most one segment unsealed. The right value is the one
the first live run says it should be.

### Before any of that: check the endpoints in six calls

The audit reads meaning into Solana's RPC error codes — `-32007` denies that a
block exists, `-32005` is transient, `-32001` is a retention window. That table
was transcribed from upstream source and has never been checked against a live
node from this repository, so until it is, every conclusion rests on a reading of
an enum.

```bash
PYTHONPATH=src python3 -m slot_audit preflight \
  --config config.epoch-100.yaml \
  --results-dir results/preflight
```

Six declared probes per endpoint, each carrying in advance the set of answers the
table says it may produce. It needs the two provider credentials and **not** the
62.9 GB archive: finding out that an endpoint has pruned epoch 100 should cost
six calls, not a download. Every probe response is retained in an ordinary
evidence store, one shard per endpoint, verifiable with `verify-evidence`.

An answer outside a probe's declared set fails the run. One of the probes is
worth naming:

- **`skipped_slot_denial`** asks for a position the endpoint itself omitted from
  its own `getBlocks` enumeration. It must answer `-32007` or `-32009`. This is
  the single most consequential code in the tool.

A probe that could not be *built* — no skipped position in the probed window, no
finalized slot to construct from — is reported as **not performed**, and that
fails a different gate from the one that checks answers. Not asking is not
evidence, and it must never borrow the credibility of a clean answer.

**What a passing preflight does not establish.** It confirms codes *for the
endpoints it probed, at the version they reported, at that moment*, and the
confirmation is recorded against each endpoint's fingerprint. It does not upgrade
the codes table: `TABLE_PROVENANCE.verified_against_live_endpoint` is a constant
`false` and no code path flips it. Two endpoints agreeing is a fact about two
endpoints; "Solana" is a population this instrument cannot sample. The report
says exactly that, in the sentence that carries the confirmation.

Nothing an endpoint says is copied into the report — codes, a version string
validated against a strict pattern, and one integer lifted out of a `-32001`
message. Provider prose stays in the retained response bytes, where a reviewer
can read it and where it cannot end up in a document that gets forwarded.

### Re-performance is a command, not an adjective

Every call's exact bytes are retained, and `replay` is the path that consumes
them. It does not reimplement anything — reimplementing would only prove the
copy agrees with itself. It runs the same `run_epoch_audit`, with a transport
that serves recorded responses instead of a socket and an anchor rebuilt from
the retained derived records, then compares the recomputed conclusion against
the sealed one:

```bash
PYTHONPATH=src python3 -m slot_audit replay \
  --evidence-dir results/epoch-100/evidence \
  --output-dir results/epoch-100-replay
```

Four things are checked rather than promised: a call the original never made is
refused, a recorded call the replay never consumed is reported, the result and
every gate *status* must match, and so must every gate *metric* — comparing only
statuses would let a forged agreement figure through as long as it stayed on the
passing side of a threshold. Two metric families are exempt, listed with their
reasons in `replay.VOLATILE_GATE_METRICS`; the list was derived by diffing an
honest replay, not by guessing.

The negative controls are re-run rather than taken from the sealed verdicts, and
the two are compared: the sealed values say what the code did that day, a fresh
run says what today's code does, and both answers are worth having.

Not every retained record is a response. A call that could not be sent — a
dropped socket, a spent budget — leaves a synthetic record so the gap is
explicable. Replay recognises those and re-walks the identical retry path
instead of serving them as bodies. A 400,000-call run will contain several
transient faults, and an earlier version of replay reported every such honest
run as unreproducible — which, in this tool's vocabulary, reads as an accusation
of forgery.

This is also the practical answer to the unsigned manifest. A forger who edits a
response, its meta digest and the manifest passes `verify-evidence` — and then
has to make the forged bytes reproduce the sealed conclusion. Forging a finding
*in* fails immediately, because replay asks for the confirming `getBlock` the
original never made. Forging one *out* fails too, because the confirming calls
the original did make are left unconsumed. Both are tested.

### A zero-finding result is only meaningful if the instrument passed

The run produces exactly one authoritative
`InstrumentAssessment`. `RunConclusion` is derived from it and `summary.md`
renders it; neither recomputes a gate. Any failed mandatory gate forces
`NO_CONCLUSION` **even when there are zero findings**:

| Gate | What it asserts |
| --- | --- |
| `negative_control_provider_hole` | Removing a block known to exist yields `PROVIDER_HOLE`, never `PROTOCOL_SKIPPED` |
| `negative_control_previous_blockhash` | A corrupted `previousBlockhash` surfaces as `PREVIOUS_BLOCKHASH_MISMATCH` |
| `ground_truth_constants_provenance` | The pinned constants trace to an authority — **currently fails for epoch 100** |
| `ground_truth_provenance_binding` | The archive is the pinned one, structurally and by digest |
| `ground_truth_full_epoch_coverage` | Every scheduled position of the epoch is accounted for |
| `per_provider_agreement` | Each provider separately meets the configured minimum |
| `indeterminate_threshold` | Indeterminate positions stay within the configured exact-decimal threshold |
| `request_budget_respected` | No provider's configured request budget was exhausted |
| `distinct_endpoints` | The two providers, and the anchor, are independent sources |
| `finding_evidence_completeness` | Every conclusive finding carries what a reviewer needs to re-perform it |
| `manifest_provenance_completeness` | Evidence is complete, unmodified and fully attributed |

Gates are declared in `assessment.GATE_REGISTRY`, which is the only source of
`MANDATORY_GATES`; a gate cannot be constructed outside it, nor against its
registered status. `tests/test_gate_coverage.py` then requires that **every
mandatory gate has a scenario that executes and observes it failing**, and
records whether that scenario drives the full orchestration or re-assesses a
crafted input. Adding a mandatory gate without a failure test breaks the build —
which is the specific gap that shipped once and had to be caught by review.

The same question is asked of the controls themselves. A control reporting
`detected=True` could be right for the wrong reason, so
`tests/test_negative_controls.py::ControlSensitivityTests` breaks
`classify_epoch` and `validate_hash_links` in turn — the way a
plausible regression would — and requires the matching control to go blind and
to name the sabotage in what it observed. A control that has quietly stopped
depending on the code it claims to exercise fails there.

`hash_link_continuity` and `materiality_assessment` are reported but are
**not** mandatory: their failure is a *finding about the
providers*, not a malfunction of the instrument, and conflating the two would
make every real finding suppress its own result. `materiality_assessment` in
particular will fail on any run that reports something — that is it doing its
job, and it does not block the conclusion.

### The ground-truth trust chain

The anchor answers the one question two providers cannot answer between them:
when both omit a slot, was it skipped by the protocol or lost by both? An anchor
that an arbitrary file can satisfy answers nothing, so the binding is narrow.

1. **The pinned constants live in `src/slot_audit/groundtruth.py`**, not in
   configuration. `config.epoch-100.yaml` must restate every one of them — an
   unstated assumption is not auditable — but restating a *wrong* value fails the
   run rather than redefining the constant. **A digest a user typed can never
   bless a file.**

   > **The epoch-100 constants trace to the publisher, and the run is no longer
   > blocked on them.** One sentence per fact, one provenance class per sentence,
   > because an earlier version of this block collapsed four different situations
   > into "nobody here has held the archive" — which is now false and was
   > load-bearing.
   >
   > - **Root CID** `bafyrei…mbs3i` — `PUBLISHED_BY_AUTHORITY`. Decoded from
   >   `originalCarHeader` in the shipped `metadata.yaml`.
   > - **Archive length** 62,937,661,471 bytes — `DERIVED_FROM_PUBLISHED`. The
   >   sum of that manifest's three `contentSize` values and
   >   `originalCarHeaderSize`; the manifest states the parts and never the total.
   > - **402,076 produced / 29,924 skipped** — `DERIVED_FROM_PUBLISHED`. From the
   >   shipped `100.slots.txt`, whose first row is epoch 99's boundary block and
   >   is not an epoch-100 position.
   > - **CAR SHA-256** `9f6d63…ec5a` — `MEASURED_ARTIFACT_FACT`. The archive
   >   **was held**: downloaded in full and hashed on a rented machine on
   >   2026-08-24. Old Faithful publishes no digest for either epoch, so nothing
   >   in this repository can re-derive it and the date is part of the claim.
   > - **Source commit** `a69a0d2e…` — `FORMAT_GUARANTEE`, and it pins the
   >   **schema**, not this archive's producer. That the shapes match
   >   `ledger.ipldsch` is citable upstream; that this archive came from that
   >   commit's code is not established anywhere.
   >
   > **Held is not parsed.** The archive was downloaded in full and hashed; it
   > has never been read block by block, which is a separate claim and is `L12`.
   >
   > **Eleven of the twelve pinned fields trace to Old Faithful by a route you
   > can re-perform against bytes this repository ships.** They are recorded as
   > `verified_against_archive: true`, and the mandatory
   > `ground_truth_constants_provenance` gate passes.
   >
   > **The twelfth is the SHA-256 and it traces nowhere.** No published digest
   > exists to check it against.
   >
   > **The flag is about the constants, not about the run's chain** — and an
   > argument an earlier draft of this block made is wrong, so it is corrected
   > here rather than deleted. The chain does check the archive's header and root
   > node against the pinned root CID, which *is* published. But that check sits
   > **after** the SHA-256 check and cannot fire independently of it: if the
   > digest matches, the bytes are the copy hashed on 2026-08-24, so the header
   > and every block match necessarily. On a spec whose digest and root describe
   > the same archive, the root check can never fail — and a check that cannot
   > fail proves nothing about the archive. "The chain proves this is the
   > publisher's by content addressing" was over-claiming.
   >
   > **What the root check is actually for**, which is narrower and real: it is
   > not evidence about the archive, it is a constraint on the *pins*. Without
   > it, someone holding archive X edits `car_sha256` to X's digest — **one**
   > edit, the run accepts X, and the manifest reconciliation still passes
   > because `car_root_cid` was never touched. With it they must edit
   > `car_root_cid` too, and that second edit is the one the manifest test
   > refuses, because that CID is published and reconciled against shipped
   > bytes. It converts one undetected edit into two, the second of which is
   > detected. Both halves hold at once: it establishes nothing about what it
   > examines, and it still forces an attacker off the undetected path.
   >
   > **What the flag does not say.** Not that the archive has been parsed — it
   > has not (`L12`). Not that the SHA-256 was checked against a published
   > counterpart — there is none. Not that the 2026-08-24 fetch matches what the
   > CDN serves today. Not that a passing run establishes anything about the
   > archive beyond its being byte-identical to that copy.
   >
   > **This is the one change in this repository that fails unsafe.** Every other
   > guard, when wrong, makes the instrument refuse; a wrong flip here produces a
   > well-evidenced false conclusion. Editing the constants to match a file you
   > already hold is still *not* the fix for anything — it inverts the check and
   > turns the anchor into whatever archive you started with.
2. **The archive must be the archive.** It must hash to the pinned digest, parse
   as CAR v1, declare exactly the pinned root CID, contain that root block, and
   every block must be addressed by its own CID. A single flipped byte anywhere
   is fatal (`car_block_integrity`).
3. **Records come from a pinned extractor.** `CarBlockHeaderExtractor` reads
   block nodes directly from the verified archive. Its name, version, pinned
   commit, command, node schema and **which header fields it computes rather than
   reads** are retained, and the derived record file is written into evidence with
   its own SHA-256 and byte length, so the derivation is re-performable without
   the 62.9 GB archive.

   Both the digest pass and the parse pass **stream**. The archive is never
   loaded into memory, so anchoring a 62.9 GB CAR needs disk, not RAM.

   The node shape is the one the archive uses, measured against it on 2026-08-24
   and against the upstream schema (`ledger.ipldsch` in
   `rpcpool/yellowstone-faithful`, where every type ends `representation tuple`).
   A node is a positional array whose first element is its kind:

   ```
   Block = [2, slot, shredding, entries[Link], meta, rewards]
   Entry = [1, numHashes, hash, transactions[Link]]
   meta  = [parent_slot, blocktime, block_height]
   ```

   **The block node carries no blockhash.** A Solana block's hash is the PoH hash
   of its last entry, so the extractor follows `entries[-1]` to that `Entry` and
   base58-encodes its 32 bytes. `previousBlockhash` is stored nowhere in the
   archive at all: it is the value derived for the block at `meta.parent_slot`,
   which this reader requires to be the immediately preceding block node and
   refuses otherwise. Because that field is **computed rather than read**, a check
   comparing it against the value it was computed from cannot fail — so
   `derived_fields` names it in the evidence, and the anchor's own chain check is
   recorded as the tautology it now is. The check that stays real is
   `meta.parent_slot` against the preceding block's slot: two facts the archive
   stores independently.

   `probe-car` answers what is actually in a file, against a prefix, in one
   command:

   ```bash
   PYTHONPATH=src python3 -m slot_audit probe-car \
     --car "$OLD_FAITHFUL_EPOCH_100_CAR" --max-blocks 5000
   ```

   It reports the codecs, node kinds and node signatures actually present, and
   says plainly whether the shape this build derives from is among them. It
   asserts nothing about what *should* be there. **Give it enough blocks to reach
   one:** a block's entries precede it, and in the published archive the first
   block node is section #474, so a short prefix reports the shape absent when it
   is merely further in.
4. **Coverage is asserted, not assumed.** The number of in-range produced blocks
   must equal 402,076 exactly, and the implied skip count must equal 29,924
   exactly. This is answered from the archive alone.
5. **The block before the epoch is a separate question.** An archive of one epoch
   does not contain slot 43,199,999 — that block is in epoch 99 — so the first
   hash link of epoch 100 has one end outside every byte the run reads. The
   mandatory gate `boundary_parent_verified` asks for it separately, and
   `BoundaryEvidence` is what may answer: a slot and blockhash carrying the
   artifact they were read from, that artifact's digest, and the pinned extractor
   that read it.

   **It may not come from a provider under audit.** Both configured endpoints will
   answer for slot 43,199,999 on request, and using that answer would close the
   chain by making the anchor depend on its own subject. The prohibition is a
   value rather than advice: `audited_provider` is a recognised origin that
   constructing `BoundaryEvidence` refuses.

   The bundle's `artifact_sha256` is **recorded, not recomputed** — the archive it
   names is not present when the bundle is read. A bundle therefore establishes
   who claims the hash, from what, and with which extractor; it does not establish
   that the artifact exists or that the hash was derived from it. See `L13` in the
   review log.

Nothing in that chain can be satisfied by an RPC endpoint returning a version
string, by a text file containing the expected substrings, or by a slot list
that happens to match. Derivation never contacts a network at all.

### Freeze before you compare

The providers' own answer is written to
`evidence/artifacts/provider-only-inference.json` **before** the anchor is read.
The manifest records `write_order`, so a reviewer can confirm the inference was
frozen before the result it is compared against existed. The encoding is
run-length but lossless.

### Agreement, reported once per provider

Each provider gets **one** agreement figure: how often its unaided
"present, so produced / missing, so skipped" inference matched the anchor, over
positions where both were determinate. Against a binary ground truth there is
only one such quantity — a provider is right about availability exactly when
that inference is right — so reporting an "availability agreement" beside it
would be one measurement printed twice. An earlier version of this tool did
exactly that; it was corrected.

Alongside it, **coverage completeness**: how much of the epoch the provider
successfully enumerated at all, over every scheduled position, independent of
the anchor. That is genuinely different — a provider can agree perfectly about
the tenth of the epoch it managed to answer for.

Separately again, the **combined two-provider existence inference agreement**,
a different quantity and labelled as one. Each figure carries numerator,
denominator, rate, indeterminate count and the declared denominator policy.

### Evidence

Every supporting RPC call retains the exact response bytes plus a sanitized
request record holding an endpoint *fingerprint* — never a URL. Two providers
differing only by API key produce different endpoint fingerprints but the same
host fingerprint, and a shared host is rejected: that is one upstream wearing two
names.

A conclusive `PROVIDER_HOLE` additionally requires the provider to **answer**
that it has no block: `-32007`/`-32009`, or a null result confirmed by a re-read.
A bare null is a *successful* response, so the transport never retries it, and
gateway layers have been observed returning one for an edge-cache miss on a slot
they do hold — one unreplicated null is not enough. The re-read is **in-band**:
same client, same endpoint, seconds later. It catches a transient miss; it cannot
catch an endpoint that *consistently* returns null for a slot it holds, and no
same-endpoint check could. Each finding's `inference` text says so. A direct
`getBlock` that failed for any other reason — an exhausted request budget, a
transport fault, a node that never became healthy, or `-32001` "below retention"
— is the audit failing to ask, not the provider failing to serve. Those record an
indeterminate matter instead. Not asking is not evidence of absence.

Every conclusive block finding carries non-null `slot`, `blockhash`,
`previousBlockhash`, `parentSlot`, `source` and `inference`, and references the
`getBlocks` batch that demonstrated the omission, the direct `getBlock`
response, the ground-truth header, and the peer and parent responses where used.
If a required ground-truth header cannot be retrieved or derived, the run records
an indeterminate matter and concludes nothing — it never emits a hole with null
hashes.

`summary.md` and `result.json` are themselves manifested artifacts. The copies
beside the evidence directory are byte-identical to the sealed ones, so editing
the readable conclusion is detectable — `verify-evidence` compares them and
distinguishes a modified copy (a failure) from a deleted one (recoverable from
the sealed original, but reported). Because sealing must happen before the
manifest closes, the sealed `result.json` necessarily carries a null `manifest`
and a null `provenance.run_completed_at`; it says so in its own `sealing_note`,
and the completed values live in `provenance.json` and `manifest.json`.

Manifest verification is closed-world (missing, modified **and** unexpected
unmanifested files), inside shards as well as at the root, and a store refuses to
open on a directory that already holds a run, so evidence is never silently
overwritten. Manifests carry a `manifest_version` and the reader dispatches on
it: version 1 stores are read exactly as version 1 wrote them, and any version
this build does not know is refused by name rather than read on a best-effort
basis.

The manifest is **unsigned**: it rules out damage, partial loss and naive
editing, but not an editor who also recomputes the affected digest and rewrites
the manifest. Sharding raises the cost of that forgery — the raw bytes, the
shard manifest and the root's digest of that shard manifest all have to agree,
where two files used to suffice — but it does not change the kind of guarantee
on offer. It is an integrity check, not an authenticity one.

```bash
PYTHONPATH=src python3 -m slot_audit verify-evidence \
  --evidence-dir results/epoch-100/evidence
```

### Request policy

Each provider gets its own token bucket, bounded retry and hard request budget,
required in `limits:`. They are configuration because each one changes what the
run can observe: a throttled run manufactures false indeterminates, an unbounded
retry produces coverage nobody can characterise, and a budget cut-off leaves
gaps that are the audit's doing rather than the provider's — which the run
records explicitly and reports in `## Request cost and limits`.

**Calls are issued one at a time, and there is no concurrency setting.** The
audit is rate-limited rather than latency-bound, so concurrency would buy
little, and it would cost two things the instrument argues from: the evidence
store's write order is what shows the provider-only inference was frozen before
the anchor was read, and replay matches recorded responses to requests in order.
Deterministic sequencing is what makes that matching sound rather than lucky.

Retries are retained individually. A call that succeeded on its fourth attempt
is a different observation from one that succeeded immediately, and the evidence
store keeps both attempts so it cannot be presented as the latter.

### No silent defaults

Every scoping and judgment value is required in configuration and echoed into
`result.json` and `summary.md`: population definition, epoch and inclusive slot
bounds, commitment, indeterminate threshold and denominator policy, materiality
threshold, minimum provider agreement, hash-link validation population, request
limits, and the ground-truth source and expected hashes.
Unknown keys fail; missing keys fail. `materiality_threshold` is applied by the
`materiality_assessment` gate, which weighs the finding rate against it.

Thresholds must be quoted (`"0.01"`). An unquoted YAML `0.01` is a binary float
and is rejected: comparisons use `Decimal` and exact `Fraction` arithmetic
end-to-end, and a configured threshold is never converted to `float`.

## Install

Python 3.11 or newer.

```bash
python3.12 -m venv .venv
.venv/bin/python -m pip install -e '.[dev]'
cp .env.example .env
```

## Review history

`REVIEW-LOG.md` records four rounds of adversarial review: thirty-four claims
and design decisions examined, twenty-four changed, ten that held, eight limits
that remain — the log states how those numbers are counted so they can be
checked against its own headings. It is organised by finding, and every entry
cites the commit, test name or command that substantiates it; statements
traceable only to correspondence are marked pending rather than written as
fact. The error log records both sides.

## Fixtures are deliberately messy

Three defects reached review because every fixture answered perfectly on the
first attempt: the conclusive-`FINDINGS` path was unreachable, the constants gate
had no failure test, and replay could not survive one transient blip. The
fixtures were not wrong, they were *tidy*, and a tidy fixture only exercises the
path its author already had in mind.

`tests/epoch_support.realistic_noise()` injects seeded, retryable faults, and the
end-to-end test classes each carry a noisy variant. A run under noise must reach
the same conclusion, with the same counts, as the clean one.

## Tests

Deterministic and fully offline — no network access is required, and the shipped
negative controls run against generated fixtures whose archive bytes, digest and
root CID are identical on every machine.

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -v
```

## License

Apache License 2.0 — see [`LICENSE`](LICENSE). One license covers the whole
repository: the code, this file, `REVIEW-LOG.md`, and the tool-produced
output committed under `live-runs/`.

Two of its terms are worth stating here rather than leaving to be looked up.
Section 4(b) requires a modified copy to carry a prominent notice that its
files were changed: in an instrument whose value is that its gates refuse, a
redistributed build with loosened gates has to say that it is one. Sections 7
and 8 disclaim warranty and limit liability, which is the legal form of the
as-is line at the top of this file.

This repository was published under the MIT License from its first commit
(`9af7707`) until this change. Anyone who obtained a copy under those terms
keeps them for the commits they took; the change speaks for what is published
after it.

## Disclosure policy, registered before any result existed

**Registered 2026-08-23.** This section was written and committed before the
first live full-epoch run was performed — before the archive had been downloaded,
before its digest had been checked, and before any measurement of any provider
existed. Its purpose is to fix the answers to two questions while they can still
be answered on their merits, because after a result is in hand every answer to
them is contaminated by the result.

**Will a report name the providers it measured?** **Yes.** Findings will name the
provider they are about. A measurement that cannot say who it measured is not
re-performable, and anonymising a conformance result would make it impossible for
the named party to check or rebut.

**What happens between finding something and publishing it?** A provider will be
notified privately first, with the evidence needed to re-perform the finding — the
sealed evidence tree, the commit, and the command. **Publication follows fourteen
days later regardless of whether they reply.** Not conditional on their agreement,
not extended if they engage, not shortened if they do not. Fourteen days is enough
time to check a re-performable claim and answer it; making the deadline movable
would make it negotiable.

**What was not known when this was decided**, stated so the registration can be
checked rather than trusted:

- No full-epoch run had been executed, against any provider, ever. The status
  block at the top of this file said `LIVE FULL-EPOCH RUN: NOT EXECUTED` and it
  still does.
- The 62.9 GB archive had not been downloaded, and its digest had not been
  compared against the pinned `car_sha256`. That check could still fail, in which
  case the ground-truth premise changes and there is no run to disclose.
- No provider had been measured, so no finding, no discrepancy and no null result
  existed to be disclosed or withheld.
- `ground_truth_constants_provenance` was failing, so the instrument as shipped
  could not have concluded anything about anyone.

**One operating decision belongs here rather than in a runbook.** The run is
configured at 10 requests per second and will not be raised, though the endpoints
permit more and the run takes about twenty-two hours as a result. Twenty-two hours
is machine time. Raising the rate buys back hours in exchange for rate-limit
rejections and retry noise in the evidence — and somebody who is about to publish
an evaluation of two providers should not be running at the edge of those
providers' rate limits while doing it. The measurement should cost the measured
party as little as the method allows.

**A null result is a result.** If every provider tested comes back clean, that is
the finding, it will be published in the same form and with the same evidence as
any other, and it is not a failed run.

## What this does not measure, and how that was established

This instrument measures block presence and hash-link continuity. It does not
measure account state at any slot. That is a scope decision, and the reason is
written here in a form somebody else can re-perform rather than as an assertion.

**What was wanted.** The removed pass reconciled every token account of one mint
against that mint's declared supply, at one exact historical slot. It needed one
capability: *enumerate every token account of a given mint, across all owners, as
of an exact past slot*. It shipped for months without that capability existing.

**What was checked, on 2026-08-23, against vendor documentation only.**

| Provider | Enumerate a mint across all owners? | Pin it to an exact past slot? |
| --- | --- | --- |
| Alchemy | No — `getProgramAccounts` is current-bank only; the DAS `getTokenAccounts` requires `ownerAddress` | Account Archive implements **`getAccountInfo` only**, and only back to July 2025 |
| Helius | **Yes** — DAS `getTokenAccounts` takes a `mint` | No — the method has no slot parameter at all |
| QuickNode | No — `getProgramAccounts` takes `pubkey`, `commitment`, `minContextSlot`, `withContext`, `filters`, `dataSlice`, `encoding` | No |
| Triton / Old Faithful | n/a | n/a — the public archive is ledger data, built from RocksDB |

Sources, each checked directly rather than through a summary:
[Alchemy Account Archive](https://www.alchemy.com/docs/solana/account-archive) ·
[Alchemy getProgramAccounts](https://www.alchemy.com/docs/chains/solana/solana-api-endpoints/get-program-accounts) ·
[Alchemy getTokenAccountsByOwnerAtSlot](https://www.alchemy.com/docs/chains/solana/solana-api-endpoints/get-token-accounts-by-owner-at-slot) ·
[Helius getTokenAccounts](https://www.helius.dev/docs/api-reference/das/gettokenaccounts) ·
[QuickNode getProgramAccounts](https://www.quicknode.com/docs/solana/getProgramAccounts) ·
[Old Faithful](https://docs.old-faithful.net/)

**The gap is on the time axis, not the enumeration axis.** This is the precise
finding, and it is worth stating precisely because the imprecise version — "no
provider can do it" — is false. Helius enumerates every token account of a mint
across all owners today; Alchemy serves any single account's state at any slot
since July 2025. Neither does both. The missing capability is not enumeration
and it is not history; it is enumeration *and* history in the same query.

**One trap, recorded because it is easy to fall into.** Every provider's
`getProgramAccounts` lists a `minContextSlot` parameter, and it is tempting to
read that as historical access. Solana's own specification defines it as *"The
minimum slot that the request can be evaluated at"* —
[solana.com](https://solana.com/docs/rpc/http/getprogramaccounts). It is a floor
that makes a node refuse to answer from a stale bank; it cannot make a node
answer as of a past slot. Two documentation summarisers consulted while checking
this both glossed it as enabling historical reads. Both were wrong, and the
quoted primary text is why the error was caught.

**A near miss, and why it was still refused.**
[SolArchive](https://huggingface.co/datasets/solarchive/solarchive) publishes a
free public archive of Solana account snapshots including token accounts,
covering October 2020 onward — which does reach epoch 100. It was refused on two
counts: it is partitioned **by day, not by slot**, so it cannot answer a question
pinned to an exact slot; and it is derived from Google BigQuery's public Solana
dataset with no documented verification method, which is a re-derivation of a
re-derivation, and this instrument's ground truth must trace to an authority.

**Two things were not determined, and are marked as such rather than assumed.**

- The exact earliest slot Alchemy's Account Archive indexes. The documentation
  states "July 2025" and its `-32020` error names an "earliest indexed slot", but
  no slot number is published. **ND.**
- Whether Google BigQuery's public Solana dataset carries historical account
  state, and at what granularity. The schema was not read inside the time
  allotted. **ND.**

**Not asking is not evidence of absence.** Four vendors were checked and one
non-RPC path was checked. That is a statement about those five things on that
date. A provider not listed here was not checked, and a capability that did not
exist on 2026-08-23 may exist later. If it does, the missing piece is a mint-wide
enumeration that accepts a slot — and this section, not a rumour, is the record
of what was true when the pass was removed.

## What this does not prove

**LIVE FULL-EPOCH RUN: NOT EXECUTED.** No epoch-100 measurement has been
performed. The code, the gates and the deterministic integration tests are
complete; the inputs are not. To run it for real you need:

0. **provenance for the pinned constants** — a citation to a published Old
   Faithful source establishing the epoch-100 digest, root CID and block counts.
   Without it the mandatory `ground_truth_constants_provenance` gate fails and
   nothing else matters;
1. the Old Faithful epoch-100 CAR reported to be 62.9 GB, at
   `$OLD_FAITHFUL_EPOCH_100_CAR`;
2. credentials for two genuinely distinct archive-capable providers whose
   retention covers slots 43,200,000–43,631,999, in `$PROVIDER_A_URL` and
   `$PROVIDER_B_URL` — different hosts, not two keys on one host. Run
   [`preflight`](#before-any-of-that-check-the-endpoints-in-six-calls) first: it
   answers point 2 in five calls per endpoint, before anything is downloaded or
   spent;
3. permission to spend the request budget: with
   `hash_link_validation_population: all_produced_blocks`, the run issues
   402,076 `getBlock` calls **per provider**.

Additionally, and this is the blocker today: **the epoch-100 configuration cannot
conclude, and the reason is not the archive.** The archive was obtained and read on
2026-08-24; its length, SHA-256, root CID and block counts all match the pinned
constants, and `CarBlockHeaderExtractor` now reads the shape the file actually
uses (`slot-audit/oldfaithful-tuple-block-v1`), reproducing blockhashes that two
archival RPC providers report for the same slots. What is missing is one value the
archive cannot contain: the blockhash of slot 43,199,999, which is in epoch 99.
`boundary_bundle_path` is `null` in `config.epoch-100.yaml`, the mandatory gate
`boundary_parent_verified` therefore fails, and the run concludes nothing — see
`L11` in the review log. That hash may not be obtained by asking either provider
under audit.

Two further limits sit behind that one. `validated_against_published_car` is still
`false` and must stay false until the flag is made settable and set in a change
that says what it is claiming; the flag is hardcoded and no gate reads it.
And of the three derived blockhashes confirmed against RPC, only two are blind:
slot 43,200,000's answer was already in this repository, in the 2026-08-22
preflight evidence, before the derivation ran. See `L3`.

Run `probe-car` against the real archive before committing to a full run. Give it
enough blocks to reach one — the first block node of the published archive is
section #474.

The RPC error-code table has also never been checked against a live node from
here. `preflight` is what checks it, and what it establishes is scoped to the
endpoints it probed — see above for what that does and does not license.

Residual assumptions worth knowing before citing any future finding:

- A provider's own error *message* is copied verbatim into the sanitized request
  record beside each retained response. An endpoint that quotes the URL it was
  called on would therefore write the operator's API key into an evidence
  directory. The raw response bytes carry it regardless and must; the copy in the
  request record is a derived duplicate that need not, and is a known open item.
  Nothing else in the output tree carries provider prose.
- The null confirmation re-read is in-band. An endpoint that consistently
  returns null for a slot it holds would still produce a conclusive finding.
- The evidence manifest is unsigned. It detects damage and naive edits, not a
  forger with write access who also rewrites the manifest — three files rather
  than two, once evidence is sharded, but still no signature.

Beyond that: measuring block presence does not establish that anyone was harmed
by a missing block. This audit does not prove transaction-level completeness,
fork or reorg semantics, market-wide provider quality, or anything about
endpoints other than the two configured ones.
