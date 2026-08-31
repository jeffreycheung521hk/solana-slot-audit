# Review log

This tool exists to keep claims inside the evidence that supports them. This
document applies the same rule to the tool's own development.

Four rounds of adversarial review ran against this repository between
2026-08-20 and 2026-08-21. Thirty-four claims and design decisions were
examined. Twenty-four did not survive and were changed; ten were attacked and
held; ten limits remain, stated rather than removed.

**How those numbers are counted**, so a reader can check them against the
headings rather than take them on trust. The twenty-four are the labels in
[section 1](#1-claims-that-did-not-hold): `F1`–`F10` from the first round,
`R1`–`R5` from the second, `H1`–`H3` from the third round's re-verification,
and `A1`–`A6`. The A entries are architectural findings rather than falsified
claims — nothing the code said was untrue, but each named a design that cost
the instrument something and each was changed, so they are counted and kept
alongside the rest. `R2`–`R5` share one heading, which is why section 1 carries
21 headings for 24 labels, and `F10` is one label covering four smaller
defects, listed individually in its table. The ten that held are the ten rows
of the table in [section 2](#2-claims-that-were-attacked-and-held). The ten
limits are `L1`–`L10` in [section 3](#3-limits-that-remain).

**Eight further rounds ran on 2026-08-22 and 2026-08-23**, and are counted
separately because their subject is different: they reviewed *upgrades* to a
verified instrument rather than the instrument itself. `W1` sharded the evidence
format, `W2` added the live preflight, `W3` added progress reporting, one round
repaired the test suite's dependence on a developer's `.env`, one added the
pinned-slot probe that the second live run called for, and `W4` made an
interrupted evidence store reopenable over three commits — checkpointing, then
resume semantics, then resume wired into the audit. They are the eight branch
rows of the upgrade table in [Appendix A](#appendix-a--chronology), which is how
the count is checked rather than trusted. Nine claims did not survive them —
`U1`–`U9` in [section 1](#1-claims-that-did-not-hold) — and each was fixed on
its branch before merge, except `U1`, which was found in `W1` and discharged in
`W4`. A tenth, `U10`, came later and out of a removal rather than an addition:
taking the token pass out exposed a refusal that had been arriving accidentally.
`W5` was decided rather than built, for the reasons Appendix A gives. The
paragraph above is left as it was written, describing rounds one to four, rather
than restated with numbers that would have to be re-derived.

**A live preflight ran for the first time on 2026-08-22.** It is the first
observation this repository has made that did not come from a fixture, and it
changes what `L1` and `L7` say. What it established — and the larger part, what
it still does not — is in
[section 4](#the-live-preflight-as-built-and-as-run).

## How to read an entry

Entries are organised by **finding**, not by round, because the question a
reader has is "does this claim hold *now*", not "what happened on Thursday". A
thin chronology is in [Appendix A](#appendix-a--chronology) for the patterns
that are only visible on a timeline.

Every entry carries:

| Field | Meaning |
| --- | --- |
| **Claim** | What the code or documentation asserted, quoted from the artifact that asserted it |
| **Attacked** | `executed` (a test or command was run) or `read` (source inspection), with the artifact |
| **Failure** | The concrete scenario: specific inputs or state, and the specific wrong output |
| **Fixed** | The commit |
| **Residual** | What is still true afterwards that a reader must know |
| **Verdict** | `Held` · `Fixed` · `Accepted limit` · `Not fixed` |

### Sourcing rule

**Every statement here must be reconstructible from this repository** — a
commit, a test name, or a command anyone can re-run. Statements that trace only
to review correspondence are marked **⚠ PENDING** and are not written as
established fact. That mark is not a doubt about the reviewer; it is the same
standard the code is held to, applied to its own history.

Seven marks remain. The list names them rather than counting them, so a reader
checks it by reading the entries, not by trusting a number:

- `F3` and `H1` — a demonstration the review ran by hand whose script is not in
  this repository. In both cases the repository carries a stronger equivalent,
  named in the entry itself.
- `E5` — a statement about the correspondence, which cannot be anything else.
- One specimen listed in [`P3`](#p3--output-that-looks-right-is-not-evidence-the-thing-happened)
  — a drafting error caught before it was committed, so no artifact of it
  exists.
- The attribution on the [preflight acceptance criteria](#acceptance-criteria-for-the-live-preflight)
  — the criteria themselves are now an artifact; who proposed them is not.
- The specimen count in [`P1`](#p1--tidy-fixtures-hide-the-defects-that-matter)
  — the review calls `U2` the fifth of its kind and this log identifies four.
- The word "reviewer" throughout [`U1`](#u1--a-refusal-that-could-not-be-reached)
  to [`U4`](#u4--a-structural-claim-that-was-false-on-its-face) — that these
  defects were found by an independent review, rather than by the author, traces
  to correspondence. What is reconstructible in each case is the defect, the
  commit that fixed it, and a command that demonstrates both.

`E12` and `E13` carried marks until the reviewer confirmed both against its own
ledger; they are now stated, with the entries recording that this is the basis.

Two earlier marks are closed rather than explained. The construction behind
`F7` is reproducible in
[Appendix B](#appendix-b--reproducing-the-checks-cited-here), and the control
kill-tests behind [section 2](#2-claims-that-were-attacked-and-held) are now
`tests/test_negative_controls.py::ControlSensitivityTests`.

Commands used below assume `PYTHONPATH=src` and the project's virtualenv.

---

## 1. Claims that did not hold

### F1 — The reconnaissance pass reported unconfirmed omissions as proven holes

**Claim.** The class was documented as "Conclusive Pass-A evidence that one
provider omitted a real block", carried `verdict = Verdict.PROVIDER_HOLE`, and
emitted reasoning ending "proving that the block existed and that this omission
is a provider data hole".

*Sources.* `git show 9af7707:src/slot_audit/enumerate.py` — the docstring at
line 306, the verdict default at line 312, the reasoning at lines 519-523. The
reasoning is split across two source lines, so the full phrase is greppable only
in the assertion that pinned it:
`git show 9af7707:tests/test_enumerate.py | sed -n '141p'`.

**Attacked.** `read` — the emitting path issued no direct `getBlock` and
obtained no denial from the provider.

**Failure.** From `c768982`: "on the strength of cross-provider presence alone
— no direct getBlock, no explicit denial, no anchor. Silent gateway truncation
produces an identical signature, so a truncating proxy would have yielded
thousands of rows reading as proven data loss." This was the only output the
tool could then produce against a real provider.

**Fixed.** `c768982` renamed the verdict to `UNCONFIRMED_OMISSION`, put
`confirmed: false`, `conclusive: false` and `direct_getblock_issued: false` at
the top level of every row, and added an `unexcluded_explanations` list naming
truncation first. `b5f64da` removed the `CrossProviderHole` alias. `0439147`
removed the pass entirely.

**Residual.** None in this repository — the subsystem is gone. `Verdict` now
has no member reachable without an anchor
(`src/slot_audit/verdict.py` module docstring).

**Verdict.** `Fixed`

### F2 — The anchor's pinned constants were presented as published figures

**Claim.** The epoch-100 constants (402,076 produced blocks, CAR SHA-256
`9f6d63…ec5a`, root CID `bafyrei…mbs3i`, source commit `a69a0d2e…`) were
described in the module's trust-chain docstring as "the published epoch
constants", against which coverage "must equal the published figure exactly",
and the test that restated them was named
`test_pinned_constants_match_the_published_epoch_100_figures`.
*Sources: `git show 9af7707:src/slot_audit/groundtruth.py` lines 20 and 22;
`git show 9af7707:tests/test_groundtruth.py`.*

**Attacked.** `read` — no citation to any Old Faithful release, index or
announcement appears anywhere in the repository, and the test restated the same
literals, which is tautology rather than verification.

**Failure.** From `c768982`: "The epoch-100 constants came from the
commissioning specification with no citation, and nobody here has held the
archive, so the pinned SHA-256 cannot have been measured." The consequence is
worse than a documentation slip: an operator whose real archive disagrees has
no move except to edit the constant, at which point the anchor becomes whatever
file they already had.

**Fixed.** `c768982` added `ConstantProvenance`, marked epoch 100
`verified_against_archive=False`, and added the mandatory gate
`ground_truth_constants_provenance`. The test was renamed
`test_pinned_constants_are_unchanged` with a docstring stating it is a change
detector, not verification. `b5f64da` added the gate's FAIL-path tests.

Verify: `tests/test_groundtruth.py::PublishedEpoch100Tests::test_the_constants_declare_that_nobody_verified_them`
and `tests/test_epoch_audit.py::ConstantProvenanceGateTests` (six tests).

**Residual.** **An epoch-100 run concludes nothing today.** The gate fails, and
that is intended. See [Accepted limit L2](#l2--the-epoch-100-constants-are-unverified).

**Verdict.** `Fixed` (the defect was presenting them as established; the
underlying unverifiability is L2)

### F3 — Two "independent" agreement metrics were one measurement twice

**Claim.** The report presented per-provider "classification agreement" and
"availability agreement" as separate figures, with a source comment asserting
"Keeping the denominators distinct is the point."
*Source: `git show 9af7707:src/slot_audit/audit.py`.*

**Attacked.** `executed` — the review reported running clean, dropped-block,
failed-range, no-anchor and `all_scheduled_positions` scenarios and observing
identical numerator/denominator pairs in every one. ⚠ PENDING — that run is not
in this repository. What *is* reconstructible: the two predicates are provably
equal over the nine-cell input domain, tabulated in
`tests/test_classification.py::ClassificationTableTests`.

**Failure.** From `c768982`: "Against a binary ground truth, availability
agreement and classification agreement are provably the same quantity, and a
reader could have cited both as corroboration."

**Fixed.** `c768982` reports agreement once, beside **coverage completeness**
(positions successfully enumerated over all scheduled positions), which does not
depend on the anchor. `cbb81ab` extracted `classify_position` so the definition
has an identity a test can address.

Verify: `tests/test_epoch_audit.py::AgreementReportingTests::test_agreement_is_reported_once_not_as_two_lookalike_metrics`,
`::test_coverage_and_agreement_diverge_when_a_provider_cannot_answer`, and
`tests/test_classification.py::ClassificationTableTests::test_agreement_and_coverage_are_not_the_same_column`.

**Residual.** Agreement against a binary ground truth remains a single quantity.
Any future second agreement figure must show, in a table test, that it differs.

**Verdict.** `Fixed`

### F4 — One unretried null result founded a conclusive denial

**Claim.** `confirms_absence` accepted a `null` `getBlock` result as the
provider denying the block exists.
*Source: `src/slot_audit/audit.py`, `confirms_absence`.*

**Attacked.** `read` — a null is a *successful* response, so the transport's
retry policy never applies to it.

**Failure.** From `c768982`: "gateways return one for an edge-cache miss on a
slot they hold." A provider returning null for fifty slots it holds would, with
agreement still above threshold, have produced fifty conclusive findings that
vanish on re-query.

**Fixed.** `c768982` requires a confirming re-read; disagreement records an
indeterminate matter.

Verify: `tests/test_epoch_audit.py::AbsenceConfirmationTests::test_a_single_unreplicated_null_is_not_enough`
and `::test_a_null_block_answer_confirms_absence_only_after_a_second_read`.

**Residual.** The re-read is **in-band** — same client, same endpoint, seconds
later. See [L5](#l5--the-null-confirmation-re-read-is-in-band).

**Verdict.** `Fixed`

### F5 — The documents a human reads were outside the closed world

**Claim.** "Manifest verification is closed-world (missing, modified **and**
unexpected unmanifested files)".
*Source: `git show 9af7707:README.md`.*

**Attacked.** `executed` — rewriting `summary.md` beside the evidence directory
and re-running `verify-evidence` returned `ok`.

**Failure.** From `c768982`: "Rewriting the conclusion beside the evidence used
to pass verification." The closed world covered the raw material but not the
conclusion drawn from it.

**Fixed.** `c768982` seals `summary.md` and `result.json` as manifested
artifacts before the manifest closes; the readable copies are byte-copies of the
sealed ones. `b5f64da` made a deleted copy report differently from a modified
one.

Verify: `tests/test_epoch_cli.py::ReportSealingTests` (four tests).

**Residual.** Sealing must precede the manifest closing, so the sealed
`result.json` necessarily carries a null `manifest` and null
`provenance.run_completed_at`. It says so in its own `sealing_note`
(`b5f64da`), verified by
`tests/test_epoch_cli.py::ReportSealingTests::test_the_sealed_result_explains_its_own_null_provenance`.

**Verdict.** `Fixed`

### F6 — A required judgment value was never consumed

**Claim.** `materiality_threshold` was required in configuration, validated,
and printed in the summary.

**Attacked.** `read` — no gate, comparison or branch referenced it.

**Failure.** From `c768982`: "materiality_threshold was required, validated,
printed and never consumed." It was rendered in the summary's threshold block
between `indeterminate_threshold` and `minimum_provider_agreement`, both of
which did drive gates, so its presence in that list implied a judgment that no
code made. A required-but-ignored value is the mirror image of a silent
default.

*Sources.* `git show 9af7707:src/slot_audit/report.py | sed -n '84,87p'` for the
print; at that commit the name appeared in no module that could consume it
(Appendix B carries the traversal).

**Fixed.** `c768982` added the `materiality_assessment` gate over the finding
rate and the token discrepancy.

**Residual.** The gate is advisory. It fails on any run that reports something,
which is it working, and it does not block the conclusion
(`README.md`, gate table).

**Verdict.** `Fixed`

### F7 — A mandatory gate could be constructed as advisory

**Claim.** `InstrumentAssessment.__post_init__` enforced that all mandatory
gates were present.

**Attacked.** `executed` — an assessment whose `per_provider_agreement` gate is
`FAIL` but `mandatory=False` constructs without complaint at `9af7707` and
reports `status: PASS result: FINDINGS`. The review found this by hand; the
reproduction in [Appendix B](#appendix-b--reproducing-the-checks-cited-here)
builds that assessment in a worktree at `9af7707`, and the same script run
against `HEAD` raises instead.

**Failure.** Presence was checked; the flag was not. A refactor could have
demoted a gate and left the suite green.

**Fixed.** `c768982` rejects a mandatory gate constructed as advisory.
`cbb81ab` moved gate identity into `GATE_REGISTRY` and made `build_gate` refuse
both an unregistered id and a status contradicting the registry.

Verify: `tests/test_epoch_audit.py::SingleAssessmentTests::test_a_mandatory_gate_cannot_be_relabelled_advisory`
and `tests/test_gate_coverage.py::GateCoverageMetaTests::test_a_gate_cannot_be_built_against_its_registered_status`.

**Verdict.** `Fixed`

### F8 — The manifest's guarantee was stated absolutely

**Claim.** "detect missing, modified and unexpected" — without qualification.
*Source: `git show 9af7707:src/slot_audit/evidence.py`.*

**Attacked.** `executed` — editing a retained file and recomputing its manifest
entry passes verification.

**Failure.** An unsigned manifest cannot distinguish the run's own record from a
consistent rewrite of it.

**Fixed.** `c768982` states the limit precisely in the module docstring and in
`ManifestVerification.describe()`, and **added a test asserting the limit
exists** rather than only documenting it:
`tests/test_evidence.py::ClosedWorldManifestTests::test_a_recomputed_manifest_is_not_detected_and_this_is_documented`.

`cbb81ab` addressed it in practice: a forger must also make the forged bytes
reproduce the sealed conclusion under `replay`. See
[A1](#a1--replay-re-performance-as-a-command).

**Residual.** Still unsigned. See [L4](#l4--the-evidence-manifest-is-unsigned).

**Verdict.** `Accepted limit`, with the overclaim `Fixed`

### F9 — One code path decided trustworthiness with a float

**Claim.** "thresholds are exact Decimal/Fraction comparisons, never float"
(`9af7707` commit message).

**Attacked.** `read` — the reconnaissance path used a float literal
`INDETERMINATE_TRUST_THRESHOLD = 0.01` and float division.

**Failure.** The claim was true of the audit path and false of the shipped
package.

**Fixed.** `c768982` made both exact. `0439147` removed the path entirely.

**Residual.** None. `tests/test_epoch_audit.py::SingleAssessmentTests::test_the_report_module_evaluates_no_thresholds`
enforces that the renderer contains no threshold symbols at all.

**Verdict.** `Fixed`

### F10 — Four smaller defects

All `read`, all fixed in `c768982`.

| Defect | Failure | Verify |
| --- | --- | --- |
| A batch failing validation mid-response left already-read slots in the frozen inference artifact | The frozen artifact disagreed with its own coverage ranges | `src/slot_audit/audit.py`, `collect_provider` scratch set |
| CAR header length unbounded; deep CBOR nesting escaped as `RecursionError` | A hostile archive could crash the probe outside the error taxonomy | `tests/test_car.py::HostileInputTests` |
| A hash-link population with zero links reported "all validated links matched" | True and misleading | `tests/test_epoch_audit.py::VacuousChainTests` |
| Dead `epoch_override` parameter | — | removed |

**Verdict.** `Fixed`

### R1 — The gate that blocks every epoch-100 run had no failure test

**Claim.** `ground_truth_constants_provenance` blocks a run whose constants are
unverified (added in `c768982`).

**Attacked.** `executed` — a suite-wide search found the gate id only in a name
list and a docstring. No test observed it failing.

**Failure.** From `b5f64da`: "a typo in its `passed=` expression or a flipped
default on ConstantProvenance would have silently unblocked a run whose anchor
traces to nothing, with the suite still green."

**Fixed.** `b5f64da` added `ConstantProvenanceGateTests` (six tests), including
a complete, defensible `PROVIDER_HOLE` on a clean archive that still cannot be
reported. `cbb81ab` generalised the guard: every mandatory gate must now have a
scenario that executes and observes it failing —
`tests/test_gate_coverage.py`.

**Residual.** Two of the twelve scenarios are assessment-level rather than
orchestration-level, and each declares which
(`tests/test_gate_coverage.py`, `GateFailScenario.level`).

**Verdict.** `Fixed`

### R2–R5 — Residual findings from the second round

All fixed in `b5f64da`.

| # | Claim | Failure | Verify |
| --- | --- | --- | --- |
| R2 | `verify_reports` checks the readable copies | A *deleted* copy was silent; deletion and tampering are different events | `tests/test_epoch_cli.py::ReportSealingTests::test_a_deleted_copy_is_reported_distinctly_and_does_not_fail` |
| R3 | The sealed `result.json` is the record | Its null `manifest` and null `run_completed_at` read to a parser as an unfinished run | `::test_the_sealed_result_explains_its_own_null_provenance` |
| R4 | "a second **independent** read" | Same client, same endpoint, seconds apart — not independent | `tests/test_epoch_audit.py::AbsenceConfirmationTests::test_a_null_block_answer_confirms_absence_only_after_a_second_read` asserts the finding text states the limit |
| R5 | `CrossProviderHole` alias retained for compatibility | Kept the over-claiming name importable | alias removed |

**Verdict.** `Fixed`

### H1 — Replay reported every honest run containing a transient fault as unreproducible

The most serious defect found after the tool's core was considered sound.

**Claim.** `replay` distinguishes a faithful record from a forged one
(`cbb81ab`).

**Attacked.** `executed` — an otherwise clean 512-position run with one
simulated connection reset, retried and successful, concluding `FINDINGS/PASS`.

**Failure.** Quoted from `0963ebd`: "one simulated connection reset in an
otherwise clean 512-position run turned FINDINGS/PASS into NO_CONCLUSION/FAIL,
with unconsumed calls and finding differences — the same output shape, and the
same wording, as a detected forgery."

Mechanism, from the same commit: "A failed send leaves a synthetic record with
http_status 0 so the gap is explicable; ReplayTransport served that record as if
it were a response, the replaying client read HTTP 0 as a hard error, and the
classification cascaded."

Why it mattered: "A real 400,000-call epoch will contain several such faults, so
as shipped, every honest production run would have failed its own replay. In
this tool's vocabulary 'NOT reproduced' reads as an accusation of forgery, which
makes this the family of error the whole project exists to avoid: a confident
wrong answer, aimed at an honest operator."

**Fixed.** `0963ebd`. `ReplayTransport` recognises synthetic records: a
transport-error record is re-raised so the client walks the identical retry
path; a budget-exhausted record is excluded from the queue and from unconsumed
accounting. Replay also stops sleeping through the original's backoff.

Verify: `tests/test_replay.py::MessyButHonestRunTests` — four tests covering a
transient failure, seeded noise, an exhausted budget, and the recognition of a
synthetic record itself.

**Residual.** None known. The reviewer reported re-running their original attack
script against the fix and observing reproduction. ⚠ PENDING — that script is
not in this repository; the equivalent is
`::test_a_run_containing_a_transient_failure_reproduces`.

**Verdict.** `Fixed`

### H2 — Replay compared gate status but not gate metrics

**Claim.** Replay compares "result, every gate status and every finding field"
(`cbb81ab`).

**Attacked.** `read` — a forged agreement figure that stayed on the passing side
of its threshold would not change any status.

**Fixed.** `0963ebd`. Metrics are compared, with a two-family exemption list in
`replay.VOLATILE_GATE_METRICS` **derived by diffing an honest replay rather than
guessed** — the first run of the new comparison found a third volatile family
(control `evidence_refs`, which carry meta digests containing timestamps), which
was added with its reason.

Verify: `tests/test_replay.py::ForgeryTests::test_forging_an_agreement_metric_is_caught`.

**Residual.** Three metric families are exempt from comparison, each with a
stated reason in `VOLATILE_GATE_METRICS`.

**Verdict.** `Fixed`

### H3 — Replay took the sealed negative-control verdicts on trust

**Claim.** Replay re-performs the run.

**Attacked.** `read` — controls were read from `negative-control-*.json` rather
than re-run, so replay inherited the day's verdict without checking today's code.

**Fixed.** `0963ebd`. Controls are re-run and compared against the sealed
verdicts, which answers both questions instead of choosing one. They are offline
and deterministic, so this costs nothing.

**Verdict.** `Fixed`

### A1 — Replay: re-performance as a command

**Claim.** "re-performable" (`README.md`, `9af7707`).

**Attacked.** `read` — the raw bytes of every call were retained and *nothing
consumed them*. Checking a conclusion meant 400,000 fresh RPC calls.

**Fixed.** `cbb81ab` added `slot_audit replay`. It does not reimplement
collection, classification or assessment — from the commit: "that would only
prove the copy agrees with itself" — but drives the same `run_epoch_audit`
through a transport serving recorded responses.

Verify: `tests/test_replay.py::ReproductionTests` (five tests) and
`::ForgeryTests` (six tests). The two forgery directions:

* forging a finding **in** fails because replay asks for the confirming
  `getBlock` the original never made
  (`::test_forging_a_finding_in_demands_evidence_that_does_not_exist`);
* forging one **out** fails because the confirming calls the original did make
  go unconsumed
  (`::test_forging_a_finding_out_fails_to_reproduce_the_conclusion`).

**Residual.** Replay does not re-read the archive. See [L6](#l6--replay-does-not-re-read-the-archive).

**Verdict.** `Fixed`

### A2 — Gates had no addressable identity

**Claim.** Gate names lived in `assessment.py`; their fourteen evaluations lived
inside a 450-line builder in `audit.py`, tied together only by a runtime check.

**Attacked.** `read`. From `cbb81ab`: "the missing FAIL-path test was not an
oversight but a structural certainty — nobody could ask which gates lacked one."

**Fixed.** `cbb81ab`. `GATE_REGISTRY` is the single source of
`MANDATORY_GATES`; `build_gate` refuses an unregistered id or a contradicting
status; the suite requires every mandatory gate to have an executing failure
scenario.

Verify: `tests/test_gate_coverage.py` (eight tests). The meta-test bites: adding
an unregistered mandatory gate fails
`::test_every_mandatory_gate_has_a_failure_scenario`.

**Verdict.** `Fixed`

### A3 — Solana error-code semantics were scattered across three modules

**Claim.** Which code is a denial, which is transient, which is a storage limit
— the most safety-critical domain knowledge in the tool.

**Attacked.** `read` — `confirms_absence` in `audit.py`, `RETRYABLE_RPC_CODES`
in `rpc.py`, and `-32001` message parsing in a third place, with no statement of
the reasoning.

**Fixed.** `cbb81ab` created `src/slot_audit/solana_codes.py`: sixteen codes,
mutually exclusive semantics enforced in `__post_init__`, exhaustive test.
`c764757` completed the wiring — see `E3` in the [error log](#author).

Verify: `tests/test_classification.py::CodeSemanticsTableTests` (six tests).

**Residual.** The table is transcribed from Solana's `RpcCustomError`, not
verified against a live node. See [L7](#l7--the-error-code-table-is-transcribed-not-verified).

**Verdict.** `Fixed`

### A4 — The definition of agreement was buried in a counting loop

**Claim.** See F3.

**Attacked.** `read`. From `cbb81ab`: "F3 survived two review rounds because the
definition of agreement lived inside a 432,000-iteration accumulator where two
identical predicates were invisible."

**Fixed.** `cbb81ab` extracted `classify_position` as a pure nine-cell function.
The input domain is small enough to tabulate exhaustively, so a duplicated
definition appears as two identical columns.

Verify: `tests/test_classification.py::ClassificationTableTests` (seven tests).

**Verdict.** `Fixed`

### A5 — Two evidence standards shared one vocabulary

**Claim.** The package shipped a reconnaissance pass and an anchored audit
sharing one `Verdict` enum, one README and one name.

**Attacked.** `read`. Renaming the verdict (F1) fixed the symptom; the structure
that produced it remained.

**Fixed.** `0439147` removed the pass: 4,927 deletions across 28 files, 22 files
removed outright, `cli.py` reduced by 976 of 1,236 lines. Merged in `e58a056`.

The reconnaissance is not lost: an unanchored run of the audit produces the same
list as indeterminate matters, correctly labelled
(`tests/test_epoch_audit.py::UnverifiableAnchorTests`).

**Residual.** None. Every `Verdict` member is now anchored
(`src/slot_audit/verdict.py` module docstring).

**Verdict.** `Fixed`

### A6 — Async was half-used

**Claim.** The transport carried a semaphore and a concurrency parameter.

**Attacked.** `read` — collection was sequential regardless, so the complexity
bought nothing.

**Fixed.** `0963ebd` removed the semaphore and removed `max_concurrency` from
configuration entirely rather than leaving it required-but-ignored, which is the
defect F6 already had once.

**Residual.** Sequential issue is now load-bearing, not incidental: the evidence
write order is what shows the frozen inference preceded the anchor, and replay's
in-order matching is sound only because ordering is deterministic
(`src/slot_audit/transport.py`, `AuditRpcClient` docstring).

**Verdict.** `Fixed`

⚠ PENDING — the four entries below say that an independent review found these
defects. That is a statement about correspondence and cannot be anything else.
What *is* reconstructible in each case, and is what the entries are built from:
the defect itself, the commit that fixed it, and a command that demonstrates
both. Read them as findings whose discovery is unattributable rather than as
findings whose substance is unsupported.

### U1 — A refusal that could not be reached

**Claim.** `finalize()` in `src/slot_audit/evidence.py` refuses to seal a run
over a shard that was opened and never sealed.

**Attacked.** `executed` — the reviewer mutated the verification code during the
`W1` round; three mutations died and this one survived. Recorded in the merge:
`git log -1 37fd2fd --format=%B | grep "unreachable today"`.

**Failure.** The branch is correct but unreachable. Only `seal_shard()` clears
the open shard, so an unsealed shard was necessarily *the* open shard and was
stopped by the check above it. A defensive branch no test can reach is, by this
repository's standard, a finding rather than a safeguard. The author re-derived
this by execution rather than by reading before acting on it: every route
through the public API, including a `shard()` context that raises mid-body,
refuses via "still open" and never via "never sealed".

**Fixed.** Not in merged history. `b6ea132` on `w4-checkpoint-resume` makes it
reachable — `resume_evidence_store` rebuilds state from disk, which is the only
way to hold an unsealed shard with no shard open — and adds the kill-test
`tests/test_resume.py::TheRefusalThatWasDeadCodeTests::test_a_shard_that_never_sealed_makes_finalize_refuse`.
That branch is unreviewed, so this row records the finding as open in merged
history.

**Residual.** The disposition chosen was to keep the branch and make it
reachable rather than delete it. Deleting would have been wrong for a state
that a rebuild from disk can now produce.

**Verdict.** `Not fixed` in merged history; fix pending review.

### U2 — The retention message was read in a case the wire does not use

**Claim.** The preflight lifts the endpoint's own first-available-block number
out of a `-32001` message.

**Attacked.** `executed` — a reviewer attack replayed the message agave actually
sends.

**Failure.** The pattern was case-sensitive:
`git show fd55816:src/slot_audit/preflight.py | grep "first available block"`.
On the wire the phrase begins a sentence — agave's
`RpcCustomError::BlockCleanedUp` formats `Block {slot} cleaned up, does not
exist on node. First available block: {n}` — so every real mainnet `-32001`
parsed to `None`, silently, because the field is descriptive and no gate reads
it. The suite could not see it because the fixture wrote the phrase in lower
case: `git show fd55816:tests/preflight_support.py | grep "first available block"`.

**Fixed.** `cae74d2`, merged in `b1738b1`. The fixture now emits the upstream
message verbatim, and
`tests/test_preflight.py::FirstAvailableBlockTests::test_the_fixture_speaks_the_wire_s_words_and_not_the_parser_s`
fails if it is ever reworded to suit a parser again.

**Residual.** The number is still uncorroborated by anything and `search` takes
the first match, so an endpoint can place a false number earlier in the
sentence. Descriptive only; no gate reads it.

**Verdict.** `Fixed`.

### U3 — Any successful response counted as a served block

**Claim.** The `configured_epoch_reach` probe establishes that an endpoint still
holds the epoch about to be audited.

**Attacked.** `executed` — the reviewer's endpoint answered
`getBlock(first_slot)` with the integer `42`. All six gates passed and the
command exited 0.

**Failure.** The probe did no shape validation at all:
`git show fd55816:src/slot_audit/preflight.py | grep -c "_served_block"` → `0`.
`getVersion` validated its string against a pattern and `getSlot` demanded a
positive integer; this was the one probe in the plan with no shape discipline,
and the only one admitting a result whose passing answer is a *claim*. A false
ready here is the specific failure the preflight exists to prevent.

**Fixed.** `cd2d84c`, merged in `b1738b1`. A non-block result is classified
`malformed_result`, falls outside the declared admissible set, and fails
`preflight_observations_within_table` by name. The check is `Mapping` and a
string `blockhash` — one step stricter than the review prescribed, disclosed in
the commit rather than smuggled, and load-bearing: dropping the `blockhash`
requirement kills two tests.

**Residual.** A null `getBlock` result is refused here while
`confirms_absence` (`grep -n 'def confirms_absence' src/slot_audit/audit.py`)
reads that same shape as a
legitimate denial. The asymmetry errs toward refusing a usable endpoint rather
than clearing an unusable one, and is pinned by
`tests/test_preflight.py::ServedBlockShapeTests::test_a_null_block_is_refused_here_though_the_audit_accepts_one`.
`recent_range_enumeration` still records a garbage `getBlocks` result as within
table and fails via the plan gate instead; examined and accepted as
non-blocking.

**Verdict.** `Fixed`.

### U4 — A structural claim that was false on its face

**Claim.** `src/slot_audit/progress.py` stated, in its module docstring and in a
test named after the claim, that nothing constructing a `Gate` imports it:
`git show 5154778:src/slot_audit/progress.py | grep "nothing that constructs"`.

**Attacked.** `read`, then `executed` — the reviewer read the import graph, and
the fix was then mutation-verified in both directions.

**Failure.** `audit.py` builds fourteen gates (`grep -c "build_gate(" src/slot_audit/audit.py`)
and imports the module (`grep -c "from .progress import" src/slot_audit/audit.py`),
because it is the orchestrator and cannot emit progress from outside itself. The
test checked four modules chosen by hand and the counterexample was not among
them, so a test named for a false claim was reading as evidence for it. Same
family as `E9` below: substance right, letter wrong — and worse, because here
the letter was load-bearing.

**Fixed.** `c77171e`, merged in `fc0f61d`. The import check now scans every
module in the package and pins the exact set that names this one — `audit.py`
and `cli.py`, with `audit.py` in it openly — and the guarantee that actually
holds the line is asserted directly: `ProgressSink` is write-only, so nothing
can read the channel back even where it is in scope. Mutation-verified: giving
`preflight.py` a progress import passes the old four-module assertion and fails
the new one.

**Residual.** None. The docstring keeps the false sentence and explains why it
was false rather than replacing it, so a reader of the earlier version can see
what changed.

**Verdict.** `Fixed`.

### U5 — The suite read a file CI cannot see, and started a real collection

**Claim.** `AuditCommandRefusalTests::test_a_missing_environment_variable_names_it_without_values`
verifies that the audit command refuses when a required endpoint variable is
absent.

**Attacked.** `executed` — the suite was run on a machine where the operator had
followed `.env.example` and created a real `.env`.

**Failure.** `read_environment` merges a `.env` beside the configuration file
*before* the process environment, by design and correctly for an operator. The
test pops `PROVIDER_B_URL` from the process environment; with a `.env` present
the variable is supplied from the file instead, the refusal never fires, and
`main` proceeds. The audit command then began a real epoch-100 collection —
432,000 `getBlocks` slots against whatever endpoints that file names, on the
developer's own quota. Measured at nine minutes against a normal forty seconds.
The test had stopped testing a refusal and started performing an audit, and its
result depended on a gitignored file no continuous integration can see.

**Fixed.** `7900854`, merged in `ef61d7c`. These tests no longer resolve
environment from the repository root: the shipped configuration is copied into a
temporary directory with no `.env` beside it, and `DotenvIsolationTests` asserts
that the config under test is outside the repository root, that the copy is the
shipped file byte for byte, and — executed rather than assumed — that a `.env`
beside a config really does supply a variable the process environment lacks.
`.gitignore` now covers `.env.*` with `!.env.example` kept.

**Residual.** One sub-finding, `F-DI-1`, found in review before the branch was
committed: the isolation guard ended with
`assertEqual(read_environment(CONFIG, environment={}), {})`, and unittest
renders the mapping into the failure message — at exactly the moment a real
credential has been picked up. Reproduced directly: the full API key appeared,
not a truncated form. The guard against credential exposure had become the
exposure. It now compares the sorted key *set* and names only which variables
were supplied. Verified adversarially against the real file's value, host and
query parameter.

**Verdict.** `Fixed`.

### U6 — A green preflight in front of an audit that could not conclude

**Claim.** The preflight tells an operator, in a handful of calls, whether a
configured audit can run.

**Attacked.** `executed` — against the two configured mainnet endpoints, and by
reading the audit's mandatory gate list against the declared probe plan.

**Failure.** The preflight went green on 2026-08-22 — exit 0, six gates — for
two endpoints against which the audit's mandatory `exact_pinned_slot_support`
gate cannot pass. It had no probe for it. That gate compares the served context
slot against the pinned slot for **equality**; `minContextSlot` is a floor
rather than a pin, and standard JSON-RPC has no as-of-historical-slot state
query, so an ordinary endpoint answers from whatever bank it is on. Measured,
asking both endpoints for epoch 100's pinned slot 43631999:

    provider-a=served 441062472 for pinned 43631999
    provider-b=served 441062479 for pinned 43631999

The run it cleared would have collected for twenty-two hours and then refused to
conclude. That is the same false-ready shape as [`U3`](#u3--any-successful-response-counted-as-a-served-block).

**Fixed.** A seventh probe asks the configured token mint at the pinned slot —
one of the two calls `_audit_token` makes, chosen over a cheaper stand-in
because what is under test is the context the real call comes back with, and
over the `getProgramAccounts` beside it because enumerating every account of the
mint is not a preflight-sized request. A seventh mandatory gate,
`preflight_serves_exact_pinned_slot`, fails when any endpoint answers at a
different slot and names both numbers. Shape discipline is applied at the same
time: a result that is not a mapping, or whose `context.slot` is not a
non-negative integer, is `malformed_result`, and `bool` is excluded explicitly
because it is an `int` in Python. The 2026-08-23 run is committed at
`live-runs/preflight-2026-08-23/`.

**Residual.** The gate is mandatory on purpose and **will fail for any
historical epoch against standard RPC**. That is a true statement about the
world, not a defect in the probe; advisory would restore the false ready. It
also means the epoch-100 configuration this repository ships cannot conclude
with either configured endpoint, and obtaining the archive named in
[`L2`](#l2--the-epoch-100-constants-are-unverified) would not change that. One
sub-defect was introduced and fixed in the same commit: `minimum_budget()`
counted every probe whose admissible set contained a retryable code, and this
probe admits `-32016` without ever eliciting one, so the floor rose from 10 to
13 and demanded headroom no honest run spends. `ProbeSpec.elicits_retryable`
now distinguishes the two.

**Verdict.** `Fixed`.

### U7 — Resuming had no way to say what it had decided

**Claim.** An interrupted run can be reopened and continued.

**Attacked.** `executed` — by trying to continue one.

**Failure.** Two gaps, both about the record rather than the mechanism. The only
disposition available for a shard opened and never sealed was deleting the
directory by hand and reopening, which left the finished run carrying no sign
that collected work had been thrown away — an untraceable operation on an
instrument whose whole argument is that it has none. And re-recording a
root-level path the reopen had adopted was refused as `already recorded`, so a
continuation could not re-perform even the cheap deterministic work; the choice
was between trusting adopted bytes blindly and building an invalidation API that
does not exist.

**Fixed.** `EvidenceStore.discard_unsealed_shard` performs the deletion, refuses
a sealed or open shard, and returns the file count. `ResumeEvent` carries the
inspection's findings *and the decisions made about them* — which shards were
re-verified, which were discarded and how many files went with them, and how
many root-level entries were adopted on trust — and `ToolProvenance.resumed`
appends it, so a run interrupted twice carries two events and a run performed in
one go carries none.

The disposition for root-level material is **trust and disclose**, because
re-performing it would produce something of exactly the same standing: no
manifest covers it until a run finalizes, so a substitution is equally
undetectable either way, and an invalidation API would add surface and failure
modes for no gain in what can be proved. Signing is what would raise it, and
signing is deferred until after a live run.

One step further than that requires: a resumed store accepts a re-performed
write of **identical** bytes as a no-op and refuses one whose bytes **differ**.
Where re-performance is deterministic this turns "trusted" into "trusted, and
checked by re-doing it" at no cost. Narrowed to resumed stores on purpose — a
fresh run recording the same path twice is a bug and stays loudly refused, and
relaxing every store to serve one path would trade a guarantee for a
convenience.

Two residuals named in review close with it: a file directly under `shards/` was
invisible to the inspection and caught only after finalize, and `describe()`
misspelled its own plural.

The structural checks on this log are now
`tests/test_review_log.py`, run with the suite rather than by hand, because the
blank line that split the Author error table survived two attempts at a checker
— one that counted totals and could not see fragmentation, and one that walked
the lines but tracked only rows already inside a table, so the orphaned half was
dropped instead of reported. The version that works compares every row present
against the rows a header actually owns, and it was verified by putting the
blank line back.

**Residual.** This is the store layer only. Wiring it into `run_epoch_audit`
remains, and the acceptance criteria stated for that work in review — an
interrupted-and-resumed run byte-equal to an uninterrupted one after
normalisation, the resume event verifiable in the evidence tree, double
interruption not degrading, and interruption forced at the ugliest points —
apply to that commit rather than to this one.

**Verdict.** `Fixed`.

### U8 — A resumed run could have reached a cleaner conclusion than its evidence

**Claim.** An interrupted audit, continued, reaches the same result as one that
was never interrupted.

**Attacked.** `executed` — by interrupting real runs at chosen points and
comparing conclusions, and by mutating the continuation.

**Failure.** Two, one of them only visible under mutation. The wiring did not
exist at all: a continued run had no way to use the segments that had already
sealed, so "resume" meant re-collecting everything the interruption had already
paid for. And in the first version of the wiring, a block whose retained bytes
do not decode was silently dropped when the segment was replayed from evidence
— so a run interrupted after collecting an undecodable block would report one
fewer indeterminate matter than the uninterrupted run, **concluding something
cleaner than its own evidence supports**. Nothing caught it, because no test
had put an undecodable block inside a shard that then sealed.

**Fixed.** Sealed segments are decoded from their retained bytes rather than
re-collected — the same bytes, the same decoder, the same headers — and a decode
that fails is recorded as indeterminate exactly as it was the first time. The
resume event goes into provenance, so a resumed run is distinguishable from an
uninterrupted one in its own sealed record.

The line between what is re-performed and what is adopted is now explicit, and
it is the one review fixed in advance: deterministic artifacts are re-performed
and compared byte for byte against the adopted copies, while retained *call
records* are not, because a network response is not deterministic and a re-asked
call would take a new sequence number, leaving two copies with nothing to say
which the run used. Streamed artifacts get the same comparison, through a
temporary that is always removed and never written over the adopted file.

**Acceptance, as fixed in review before the work started.** An
interrupted-and-resumed run reaches the uninterrupted conclusion — gates,
findings, tally, indeterminate count — and the hash-link chains it validates are
identical, asserted non-empty so two empty chains cannot agree with each other.
The resume is verifiable in the sealed tree: `resume_count`, the event, and a
manifest that verifies whole with no unsealed shard. Interrupting twice is no
worse than once. And the interruption is forced somewhere ugly rather than
convenient: inside a shard with work in it, on a shard boundary where the
directory exists and holds nothing at all, on the very first call before any
shard opens, and with an undecodable block already sealed into an earlier
segment.

**Residual.** A run is compared on what it concludes and on the bytes its
conclusion cites, not on the whole tree, and this is a real limit rather than a
convenience: a resumed tree legitimately contains *more* than an uninterrupted
one — the records of the calls made before the interruption are still sealed
there — and every call record carries its own wall clock. Byte equality of the
directory is therefore not available and would be the wrong thing to assert.

**Verdict.** `Fixed`.

### U9 — A twice-interrupted run's sealed record admitted to one resume

**Claim.** A run interrupted twice carries two resume events and a run performed
in one go carries none — stated as the design of `ToolProvenance.resumed` when
the store-level semantics shipped, and repeated in `U7`.

**Attacked.** `executed` — the reviewer crashed a run, resumed it, crashed the
resumed run, resumed again, finished, and read the sealed `provenance.json`. It
said `resume_count: 1`.

**Failure.** The first reopening's event lived only in process memory: provenance
is sealed at finalize and nowhere before, so the second crash took the first
resume's record — including its discarded-shard and discarded-file counts — with
it. The chain type supported two events; the wiring could never deliver more
than the last one, because `run_epoch_audit` took a single event and rebuilt
provenance from scratch on every attempt. The double-interruption test asserted
conclusion equality and the length of a *test-side list* of events, never the
sealed count — the truth lived in a local variable while the sealed record
disagreed, the same shape as the two blind spots `U4`'s round recorded: a
comparison that cannot see what both runs carry, and an assertion aimed at
something other than the artifact.

**Fixed.** Each reopening journals its event into the store as a root-level
artifact — `artifacts/resume-events/0001.json` onward — *at the moment it
happens*, so the record survives the crash between resumes the same way sealed
shards do. `resume_for_run` reads the journalled events of earlier reopenings
back, and returns the whole chain, oldest first; `run_epoch_audit` takes the
chain and applies every event to provenance in order. The journal shares the
root level's disclosed limit — nothing attests it until finalize — and both
records are inside the manifest's closed world, with a test asserting they are
byte-for-byte the same history. The double-interruption test now asserts the
sealed count and the sealed events, not the local list.

This fix was authored by the **reviewer**, at the user's direction, after its
own attack found the defect — a role inversion recorded here rather than
smoothed over. The commit is therefore unreviewed by the standard this
repository holds until the author has re-executed the reviewer's attack and its
own against it: the sealed `resume_count` after a double crash must read `2`,
with both events' own discard counts, oldest first, and the conclusions must
still equal the uninterrupted run's.

**Residual.** A journal entry is a root-level artifact, so between crashes it is
as unattested as everything else at the root: a hand that edits
`resume-events/0001.json` before the next reopening forges history undetectably,
exactly as it could forge any adopted root entry. Signing is what would raise
that, and signing remains deferred until after a live run. The journal also
counts toward the next reopening's `trusted_root_entries`, which is correct and
slightly circular — the record of trusting is itself trusted — and stated here
rather than hidden.

**Verdict.** `Fixed`, pending the author's re-verification of the reviewer's
commit.

---

### U10 — A control covered two claims; only one was written down

**Claim.** `exact_pinned_slot_support` asserts one thing: that both providers
served account state at the exact pinned slot. *Source: its `GateSpec` rationale,
"account state measured at an unknown slot is not a measurement."*

**Attacked.** `executed`. The token pass was removed under a separate decision,
and `tests/test_replay.py::MessyButHonestRunTests::test_a_run_that_exhausted_its_budget_reproduces`
turned red. The obvious reading was that the fixture's budget needed adjusting,
since removing the pass took two calls per provider out of every run. It was not
that. A sweep of budgets 3 through 11 against the fixture epoch showed the real
shape: `budget=3,4,5 -> exhausted=True, result=NO_FINDINGS, blocked_by=[]`.

**Failure.** A run that exhausted its request budget — that stopped asking
before it had asked what it planned to — concluded `NO_FINDINGS`, with no gate
objecting. The exhaustion was recorded in `RequestStats.budget_exhausted` and
rendered in the report, and `grep budget_exhausted src/` confirmed that on the
audit side nothing read it: it reached a payload and a table and no gate. The
budget was spent during hash-link validation, which produces indeterminate
*matters* rather than indeterminate *positions*, so `indeterminate_threshold`
never saw it either.

Before the removal, that case was caught — by `exact_pinned_slot_support`, whose
first clause was `bool(token_results) and len(token_results) == len(collections)`.
A starved run could not produce token results, so the gate failed and the run
refused to conclude. **That refusal was accidental and undocumented, not
designed.** The gate's rationale claims one thing; its predicate covered two. No
test, no docstring and no log entry recorded the second.

**Fixed.** `request_budget_respected`, a mandatory gate on the audit side,
symmetric with the `preflight_call_budget_respected` gate the preflight already
had. `tests/test_gate_coverage.py` carries its failure scenario, as it requires
of every mandatory gate; the replay test above went green with its assertions
untouched, on the behaviour changing rather than the expectation moving.

**Residual.** The general form is the finding, and it is larger than this
instance: **one control covering two claims while only one is written down means
that deleting the documented claim silently deletes the undocumented coverage.**
Nothing in a green suite reports it, because the tests that covered the second
claim were passing for the first one's reasons. A bounded sweep for other
signals of this genus is recorded under [`Open before publication`](#open-before-publication);
it cleared four candidates by tracing them to a gate transitively and left one
open.

**Verdict.** `Fixed`.

### U11 — The archive was required to contain a block from the epoch before it

**Claim.** Coverage is asserted by filtering the predecessor boundary row out of
the archive, and an archive without one is unverified. *Source: the module
docstring of `src/slot_audit/groundtruth.py`, trust-chain step 4, "the predecessor
boundary row is filtered **explicitly** and counted", and the step
`predecessor_header_available` that enforced it.*

**Attacked.** `executed` — an archive built the way a published single-epoch one
is, containing its own epoch and nothing before it, was put through
`derive_ground_truth`.

**Failure.** Epoch 100 is slots 43,200,000-43,631,999. The parent of its first
block is 43,199,999, which belongs to epoch 99 and is in epoch 99's archive. The
step therefore fails for the published epoch-100 archive whatever the extractor
does, and the anchor is reported unverified — which says the epoch's own 402,076
produced blocks cannot be trusted because of one row belonging to a different
epoch. The two questions had one gate:
`git show 4044de7:src/slot_audit/groundtruth.py | grep -c predecessor_header_available` → `2`.
Nothing in the suite could see it, because the only fixture archive was built by
`build_simulated_epoch`, which wrote the boundary block into the archive
unconditionally — so every test agreed with an assumption no published archive
can satisfy. That is [`P1`](#p1--tidy-fixtures-hide-the-defects-that-matter)
again: the fixture was not tidy by accident, it was tidy in the same direction as
the defect.

**Fixed.** `8a529d6`. `ground_truth_full_epoch_coverage` now answers only what the
archive can answer. A new mandatory gate `boundary_parent_verified` asks the other
question, and `BoundaryEvidence` is what may answer it: a slot and blockhash
carrying the artifact they were read from, that artifact's digest, and the pinned
extractor that read it, any of which missing refuses construction. **It may not
come from a provider under audit** — both configured endpoints answer slot
43,199,999 with `47PrqQ4MJrT4G2GB7uHk5CdZadTKspB5HgDszzxHPJc2` on request, and
taking it would make the anchor depend on its own subject, so
`BOUNDARY_ORIGIN_AUDITED_PROVIDER` is a recognised value that is refused rather
than a value left off a list. In the trust chain only
`boundary_evidence_consistent` remains, and it fails on contradiction alone:
absence leaves the anchor verified and the run blocked at the gate. The boundary
is deliberately **not** written back into the first header — that would make the
anchor's own chain compare a value against the value it was filled from — so
`validate_hash_links` grows `PREVIOUS_BLOCKHASH_UNAVAILABLE` for a header that
states nothing, and the boundary enters as a reference header against which a
*provider's* previousBlockhash is checked. Verify:
`tests/test_boundary_evidence.py` (thirty tests), of which
`BoundaryThroughTheWholeRunTests` drives all four acceptance conditions through
`run_epoch_audit` itself, and `tests/test_gate_coverage.py` carries the
orchestration-level FAIL scenario the new mandatory gate requires. Nine guards
were removed one at a time against a verified-green baseline; nine died.

**Residual.** No boundary evidence exists for epoch 100, so the run still cannot
conclude — [`L11`](#l11--no-boundary-evidence-exists-for-epoch-100). An archive
that *does* contain a block at its boundary slot becomes its own boundary
evidence, which is self-certification; it is bounded only by the pinned archive
digest, and a fixture is the only place it is expected. The gate asks whether the
boundary is *available*, not whether any link was in fact examined with it; a run
with no provider headers at the first slot would pass it having checked nothing.

**Verdict.** `Fixed`.

### U12 — A hole at the epoch's first block ended the run instead of being recorded

**Claim.** A finding with a null `previous_blockhash` is refused and the caller
records an indeterminate matter instead. *Source: `BlockFinding.__post_init__` in
`src/slot_audit/audit.py`, "a conclusive finding must not have a null
previous_blockhash; record an indeterminate matter instead".*

**Attacked.** `executed` — one provider was made to omit the epoch's first
produced block, against an archive with no boundary row and no boundary evidence.

**Failure.** Nothing recorded that matter. The message names a path that was never
built, because until the node shape was measured the field could not be null:
`previousBlockhash` was read from the block node, and every block node had one.
It can be null now — the epoch's first block has its parent outside the archive —
and the run ended with `AuditError`, taking the whole audit down at the point
where it was supposed to record an inconclusive position. The instruction and its
absence, in the same commit:
`git show 4044de7:src/slot_audit/audit.py | grep -c "indeterminate matter instead"` → `1`
(the message is split across two source lines, so it is grepped by its tail),
`git show 4044de7:src/slot_audit/audit.py | grep -c "outside this archive"` → `0`.
Removing the diversion reproduces it in one line; the commands are in
[Appendix B](#appendix-b--reproducing-the-checks-cited-here).

**Fixed.** `8a529d6`. The position is recorded as an `IndeterminateMatter` naming
the boundary as the reason, and the run continues to a `NO_CONCLUSION` it can
explain. Where boundary evidence *is* supplied the finding carries the hash and
says where it came from: `source` becomes
`old_faithful_car_derived_ground_truth+boundary_evidence:<origin>`, because
attributing a bundle's hash to the CAR would put a correct value behind a wrong
provenance, and the finding would claim to be re-performable from an archive that
does not contain it. Verify:
`tests/test_boundary_evidence.py::BoundaryThroughTheWholeRunTests::test_without_the_boundary_that_position_is_indeterminate_not_a_crash`
and `::test_a_finding_on_the_first_block_carries_the_boundary_and_says_so`.

**Residual.** The composed `source` is free text and nothing parses it, so a
reader must notice the suffix rather than be told by a gate. The diversion is
reached only for a provider hole; no other finding type can currently land on a
header without a previousBlockhash, and nothing asserts that this remains true.

**Verdict.** `Fixed`.

### U13 — The reader refused the archive's own sentinel, and refused it twice

**Claim.** The reader accepts CIDv1 with an explicit codec and sha2-256
multihash, and every block of a verified archive is decodable from it. *Source:
the class docstring of `Cid` in `src/slot_audit/car.py`, "A CIDv1 with an explicit
codec and sha2-256 multihash", and trust-chain step 2 of the module docstring of
`src/slot_audit/groundtruth.py`.*

**Attacked.** `executed` — on 2026-08-24 the published 62.9 GB epoch-100 archive
was read on a rented machine, and every node of its first 200,000 sections was
put through this reader.

**Failure.** 390 of those 200,000 nodes did not decode, every one of them shaped
`head=0x86 b1=0x02` — a six-element array whose first element is 2, which is what
an Old Faithful `Block` node is. They occur about every 513 nodes, the first at
section #474, so the archive was undecodable from its opening kilobytes onward.
The cause is the `rewards` link a `Block` carries: for a block with no rewards it
is `CID(codec=0x55, multihash=0x00, digest=0 bytes)`, an identity multihash, and
the constructor rejected it **on two independent grounds**:

    git show 45f7485:src/slot_audit/car.py | sed -n '/def __post_init__/,/32 bytes/p'

    if self.multihash_code != SHA2_256:  -> "only sha2-256 multihashes are supported"
    if len(self.digest) != 32:           -> "sha2-256 digest must be 32 bytes"

Only the first fires. The second is the one a partial fix walks into: removing the
multihash check alone moves the failure two lines down, to a different message
with the same effect. Two things wore one type — a CID that *addresses a section
of the archive*, which must be checkable because content addressing is what every
other guarantee rests on, and a CID that merely *appears as a link inside a
payload*, which this reader never checks against anything.

**Fixed.** `1f0c276`. The multihash policy leaves the constructor and moves to the
places that verify: `Cid.is_verifiable` states whether a CID can be checked at
all, `matches` raises rather than answering `False` for one that cannot — a
`False` there would read as "these bytes are wrong" when the truth is "this reader
cannot tell" — and the section, root and pinned-configuration paths each demand
one that can. The two grounds are merged into
`if self.multihash_code == SHA2_256 and len(self.digest) != 32`, so a sha2-256 CID
still cannot carry a short digest. Verify:
`tests/test_car.py::UnverifiableCidTests` (seven tests). Five guards were removed
one at a time; five died.

**Residual.** `iter_car_blocks(verify=False)` now accepts a section addressed by a
CID it cannot check. No caller passes `False` anywhere in `src` or `tests`, so the
branch is unreachable in this tree — which is itself a parameter with no user and
no test, and is left standing rather than removed on a branch that was about
something else.

**Verdict.** `Fixed`.

### U14 — The node shape was declared, and the declaration matched nothing

**Claim.** The node shape is declared, not guessed: a map carrying `kind` equal to
`BLOCK_NODE_KIND` together with `slot`, `blockhash`, `previousBlockhash` and
`parentSlot`. *Source: the class docstring of `CarBlockHeaderExtractor` in
`src/slot_audit/groundtruth.py`.*

**Attacked.** `read`, then `executed` — the upstream schema was fetched from
`rpcpool/yellowstone-faithful` and compared against nodes dumped from the
published archive.

**Failure.** Every type in `ledger.ipldsch` ends `representation tuple`, so a node
is a positional array whose first element is its kind, and the upstream decoder
reads exactly that position. The declared map matched **zero** nodes of the real
archive. The kind constant was right — `Block` is 2 in `iplddecoders` — which is
what makes the declaration worth quoting: it was specific, it was written down,
and it was wrong about the one thing nobody had checked. The consequence is worse
than the arithmetic suggests. `extract` skips a node it does not recognise, so
against the real archive it yields nothing **and reports nothing**: the anchor
would carry 0 produced blocks and, since skipped positions are the remainder,
432,000 skipped against a declared 402,076 / 29,924. Every produced block in the
epoch would present as a slot the protocol never produced — the exact false
finding this instrument exists to prevent, arrived at silently.

Two things kept it invisible. `U13` masked it: at `45f7485` the extractor raised on
the first `Block` node before shape was ever examined, so the shape defect was
unreachable until the reader was fixed. And every CAR fixture in the suite was
built by `build_simulated_epoch` from this same declaration, so 421 tests agreed
with it. That is [`P1`](#p1--tidy-fixtures-hide-the-defects-that-matter): the
fixtures were not tidy by accident, they were tidy in the direction of the defect.

**Fixed.** `4044de7`. The extractor reads tuples and dispatches on `node[0]`;
`_matches_block_header_schema` and `probe_car` do the same, so `probe-car` reports
a real archive's nodes by kind and arity instead of as an unrecognised blob.
`build_simulated_epoch` now writes tuples, entries before the block that owns
them, epoch node last. Verify: `tests/test_published_archive.py` (ten tests)
reads 1,336 sections of the published archive itself, and
`tests/test_groundtruth.py::ExtractorRefusalTests` (fourteen tests) covers the
malformations. Ten guards were removed one at a time against a verified-green
baseline; ten died.

**Residual.** This defect and [`U15`](#u15--the-block-node-does-not-contain-the-blocks-hash)
are separately necessary fixes but **not separately observable**: both produce
exactly one symptom, `recognized_block_nodes == 0`. Nobody saw three failures;
one silence had three causes.

**Verdict.** `Fixed`.

### U15 — The block node does not contain the block's hash

**Claim.** A block header is read from the block node, which supplies `slot`,
`blockhash`, `previousBlockhash` and `parentSlot`. *Source:
`CarBlockHeaderExtractor.extract` at `45f7485`, which treats a missing one of those
four as an error in the node.*

**Attacked.** `read`, then `executed` — against `ledger.ipldsch` and against a
`Block` node dumped from the published archive.

**Failure.** `Block` is
`[kind, slot, shredding, entries, meta, rewards]`, and `meta` is
`[parent_slot, blocktime, block_height]`. There is no `blockhash` and no
`previousBlockhash` at any position. A Solana block's hash is the PoH hash of its
last entry, so it lives one node away, in the `Entry` that `entries[-1]` points
at; `previousBlockhash` is stored nowhere at all, and the upstream server computes
it when it answers `getBlock`. Two of the four fields the extractor required were
not merely in a different place — one was in a different node and one did not
exist. Measured at section #474, slot 43,200,000: `meta = [43199999, 1603254141,
None]`, 265 entries, `rewards = CID(codec=0x55, multihash=0x00, digest=0B)`.

**Fixed.** `4044de7`. `blockhash` is derived from `entries[-1]` and base58-encoded.
`previousBlockhash` is the value derived for the block at `meta.parent_slot`,
which this reader requires to be the immediately preceding block node and refuses
otherwise — upstream resolves the parent by slot through an index, and requiring
the two to agree is what makes the cheap traversal safe rather than assumed.
Because the field is computed rather than read, `ExtractorIdentity.derived_fields`
names it and the name reaches the evidence: a chain validated on a value compared
against the value it was computed from cannot fail, and `_validate_continuity`'s
pass over the anchor's own chain is now exactly that. The check that remains real
is `meta.parent_slot` against the preceding block's slot, two facts the archive
stores independently. Verify:
`tests/test_published_archive.py::DerivationAgainstPublishedBytesTests`.

**Residual.** The anchor's own chain check is vacuous and is retained, disclosed
rather than deleted. The single-pass property that makes the derivation cheap has
been executed over 1,336 of the 196,980,689 sections the run later counted —
[`L12`](#l12--the-single-pass-derivation-has-not-been-run-over-a-whole-archive).
And the epoch's first block has no `previousBlockhash` at all, which is
[`U11`](#u11--the-archive-was-required-to-contain-a-block-from-the-epoch-before-it).

**Verdict.** `Fixed`.

### U16 — A JSON-RPC error code was read only from a 2xx response

**Claim.** The bytes of every response are retained before anything is parsed,
so a finding can point at what the provider actually said, and `is_retryable`
decides retries from the code the provider returned. *Source: the module
docstring of `src/slot_audit/transport.py`, and `AuditRpcClient._attempt`, which
calls `is_retryable(error_code)`.*

**Attacked.** `executed` — provider-b was asked on 2026-08-24 for a `getBlocks`
span of seven, eight and nine inclusive positions. All three came back HTTP 413
carrying `-32615` and a message naming the limit.

**Failure.** The envelope was read only after the status had been judged. Any
non-2xx short-circuited to a bare status string, so the code and the message
both vanished before anything could see them:
`git show 03d1b52:src/slot_audit/transport.py | grep -c 'error_message = f"HTTP {response.status_code}"'`
→ `2`, and the single place a code is ever extracted sits inside the 2xx branch,
`git show 03d1b52:src/slot_audit/transport.py | grep -c "retryable = is_retryable"`
→ `1`. Two consequences, and the second is worse than the first. Provider-b's
`-32615` was recorded as "the endpoint returned no RPC error code and no result",
which is the observation vocabulary for *silence* — an endpoint that explained
itself precisely was written down as having said nothing. And `is_retryable`
could not see a code that arrived under a non-2xx status at all, so a transient
`-32005` under a 400 would have been treated as terminal while the same code
under a 200 would have been retried. The retained bytes carried the code the
whole time —
`git show 03d1b52:src/slot_audit/transport.py | grep -c "raw_response=response.body"`
→ `1` — so this was a reading defect, not a retention one, which is why no
evidence was lost and why nothing above the transport could tell.

**Fixed.** Not in merged history. On branch
`transport-and-provider-capabilities`, which branches from `03d1b52` and is
unreviewed. The envelope's `error` half is now read whatever status carried it,
and the status is kept beside the code rather than in place of it:
`RecordedCall.http_status` is a separate field, because a bare 413 and a 413
carrying `-32615` are two different observations and only one of them names a
limit. `retryable` is `is_retryable(code) or status_retryable`, so the existing
429/5xx behaviour is unchanged and a retryable code under any status is now
retried. Verify: `tests/test_transport.py::RetryPolicyTests`, four new tests, of
which `test_an_rpc_error_under_a_non_2xx_status_keeps_both_facts` asserts both
facts and re-reads the retained bytes. Three guards were removed one at a time
against a verified-green baseline; three died.

**Residual.** `error_message` now carries the provider's own prose for a non-2xx
answer where it used to carry a fixed string. That prose reaches
`ProviderCollection.errors` and from there `result.json`, which is a channel the
preflight deliberately keeps prose out of; the audit has never had that
restriction and does not gain one here. The status is in the record but no gate
reads it, so an endpoint answering 200 with an error half and one answering 500
with the same half are still judged identically.

**Verdict.** `Fixed`.

### U17 — One chunk size was imposed on two unlike providers

**Claim.** `chunk_size` is the inclusive `getBlocks` batch size for collecting an
epoch, defaulting to Solana's range ceiling. *Source: `MAX_GET_BLOCKS_SLOTS` in
`src/slot_audit/cli.py`, "Solana's inclusive getBlocks range ceiling, and
therefore the default batch size for collecting an epoch", and the
`--chunk-size` argument built from it.*

**Attacked.** `read`, then `executed` — the two configured endpoints were
measured against each other on 2026-08-24.

**Failure.** There is no such thing as *the* ceiling. Provider-a served a
5,000-slot span in one call; provider-b refused any span with `end - start > 5`.
Both figures are correct and they differ by three orders of magnitude, so a
single value can only be the smaller one, and the smaller one costs provider-a
72,000 calls where 87 would do. The value was global in every place it appeared:
`git show 03d1b52:src/slot_audit/audit.py | grep -c "chunk_size=chunk_size"` →
`1`, one call site serving both providers, and
`git show 03d1b52:src/slot_audit/audit.py | grep -c '"getblocks_chunk_size": chunk_size'`
→ `1`, one number in the scope echo. The configuration had no place to say
otherwise:
`git show 03d1b52:src/slot_audit/config.py | grep -c "max_getblocks_positions"`
→ `0`. Left alone, the epoch-100 run would have spent roughly two hours issuing
provider-b's call count against provider-a for no observation it did not already
have — and, because the chunking was not a provider property, a resumed or
replayed run had nothing to reproduce it from except a single number that
described neither endpoint.

**Fixed.** Not in merged history, on the branch named in
[`U16`](#u16--a-json-rpc-error-code-was-read-only-from-a-2xx-response).
`max_getblocks_positions` is a required field of `EpochProviderConfig` — required
rather than defaulted, on the rule the rest of that model already follows — and
it travels through `ResolvedProvider` into the scope echo. The run asks each
provider for `min(chunk_size, capability)`, so `--chunk-size` remains a ceiling
on the *request* and can never widen a batch beyond what an endpoint declared.
The effective per-provider figure is echoed in `scope.json`, carried in
`RequestStats`, and written into the `request_budget_respected` gate's metrics,
which is the surface replay diffs: a replay that chunked differently would both
fail that comparison and ask `ReplayTransport` for a range the original never
made. Verify: `tests/test_provider_capabilities.py` (ten tests).

**Residual.** The two capabilities are configuration, not measurement: nothing in
this repository re-measures them, and an operator who writes 5,000 for
provider-b will discover it at the first 413 rather than at load time. The
figures in `config.epoch-100.yaml` trace to the 2026-08-24 measurement recorded
here and to nothing the code can check. `min()` also means a capability wider
than the epoch is silently harmless rather than refused.

**One fact is carried in two places and only one of them bears load.**
`_resolved_from_scope` reads the recorded capability twice — once into the model
payload that `EpochAuditConfig` validates, once into the `ResolvedProvider` the
run actually chunks from. Corrupting the second kills fourteen tests; corrupting
the first kills none, because nothing reads it. Both were attacked to establish
that, after a first mutation aimed at the non-load-bearing copy survived and was
mistaken for a coverage gap. The copy is left standing rather than removed on a
branch about something else; building the resolved provider from the validated
model, the way `resolve_providers` already does in production, would delete the
second read and the drift with it.

**Verdict.** `Fixed`.

### U18 — The skipped-slot probe searched recent slots the audit never reads

**Claim.** The preflight finds a position the endpoint itself says holds no
block, "without assuming anything about the chain". *Source: the `rationale` of
the `recent_range_enumeration` probe in `src/slot_audit/preflight.py` at
`03d1b52`.*

**Attacked.** `read` — the probe was compared against what the audit does, and
against what happens when the search finds nothing.

**Failure.** Three defects in one probe. It enumerated a window ending at the
endpoint's *finalized* slot, so it measured behaviour at the head of the chain
while the audit reads epoch 100, four years of history away — an endpoint can
serve recent slots perfectly and have pruned the audited epoch, which is a
different gate's subject precisely because the two are unrelated. It depended on
luck: if every position in the window happened to hold a block, no position
could be named and the denial probe — "the single most consequential code in the
tool" by its own rationale — was recorded as unbuildable, with the advice to
`widen the probe window and run again`
(`git show 03d1b52:src/slot_audit/preflight.py | grep -c "widen the probe"` →
`1`). And it was constructed from `getSlot`, so a single malformed slot answer
took two further probes down with it
(`git show 03d1b52:src/slot_audit/preflight.py | grep -c "no finalized slot was obtained"`
→ `1`). Underneath all three: the endpoint's answer was only ever compared
against *itself*. The skipped position came from the endpoint's own enumeration,
so an endpoint omitting a position it should have listed was, by construction,
consistent.

**Fixed.** Not in merged history, on the branch named in
[`U16`](#u16--a-json-rpc-error-code-was-read-only-from-a-2xx-response). The
window is now a pinned constant of the epoch, `ArchivalProbeWindow` on
`EpochGroundTruthSpec`: slots 43,200,019-43,200,024, of which the published
`100.slots.txt` lists the first five and not the last. It is in the audited
epoch, it names the skipped position in advance, and `end - start` is five —
exactly provider-b's ceiling from
[`U17`](#u17--one-chunk-size-was-imposed-on-two-unlike-providers) — so one call
exercises enumeration, the skip and the real chunk limit together. An enumeration
that disagrees with the window is a new outcome, `contradicts_pinned_window`,
outside the admissible set and therefore a gate failure rather than a note. Two
things went with it: `--window` is gone, because a window an operator can widen
is the one knob that changes what the enumeration is compared against; and
`NotPerformed.PRECONDITION_MISSING` is gone with `_not_built`, because no probe
has a precondition any more. `MIN_PROBE_WINDOW_SLOTS` was eight, a number that
made sense only for a search
(`git show 03d1b52:src/slot_audit/preflight.py | grep -c "MIN_PROBE_WINDOW_SLOTS = 8"`
→ `1`); it is two, which is what a window needs to test anything. Verify:
`tests/test_preflight.py::TheWindowIsPinnedNotDiscoveredTests` (three tests) and
`tests/test_groundtruth.py`, four tests on the pinned window and its refusals.
Nine guards were removed one at a time against a verified-green baseline; nine
died.

**Residual.** The window is a pinned constant with the provenance of the other
pinned constants and no better: it traces to `100.slots.txt`, an Old Faithful
artifact that is not in this repository, so nothing here can recompute it —
[`L2`](#l2--the-epoch-100-constants-are-unverified) covers it along with the
rest. The comparison is against the published slot list, not against the
archive: an endpoint agreeing with the window agrees with a file, and this
preflight still never reads the CAR. Only one window is pinned per epoch, so a
single position carries the whole denial claim.

**Verdict.** `Fixed`.

### U19 — A gate that measured nothing reported that it passed

**Claim.** Gate status is two-valued: a gate either passed or failed. *Source:
`GateStatus` in `src/slot_audit/assessment.py` at `03d1b52`, whose whole body is
`PASS = "PASS"` and `FAIL = "FAIL"`, and `_status_word` in
`src/slot_audit/report.py`, which renders anything that is not `PASS` as `FAIL`:
`git show 03d1b52:src/slot_audit/report.py | grep -c 'return "PASS" if status is GateStatus.PASS else "FAIL"'`
→ `1`.*

**Attacked.** `executed` — a run whose archive was absent was driven through
`run_epoch_audit`, and a second assessment was built over an empty provider set
to measure what the gates would say if a collection pass never happened.

**Failure.** Two gaps, and the second is the one that reaches a sealed artifact.
The first is already shipped: `hash_link_continuity` returns `PASS` while its own
detail reads `NO links were validated; this gate establishes nothing`
(`git show 03d1b52:src/slot_audit/audit.py | grep -c "this gate establishes nothing"`
→ `1`) — a gate approving of a measurement it says it did not make. The second is
what a two-valued status forces on any gate whose subject never happens. Measured
over an assessment with no collection at all, six of the twelve mandatory gates
`PASS`:

    ground_truth_constants_provenance  PASS
    indeterminate_threshold            PASS
    request_budget_respected           PASS
    distinct_endpoints                 PASS
    finding_evidence_completeness      PASS
    manifest_provenance_completeness   PASS

Three of those are honestly true; `request_budget_respected` and
`finding_evidence_completeness` are true only because nothing was asked and
nothing was found. Turning those two into `FAIL` is worse than leaving them,
because `RunConclusion.blocked_by` lists failed mandatory gates by identifier and
is sealed into `conclusion.json` under `blocked_by_failed_gates`
(`git show 03d1b52:src/slot_audit/assessment.py | grep -n "blocked_by_failed_gates"`
→ line `419`). A budget gate failing because no request was issued would be
written into a permanent record as the reason the run stopped, when the reason
lay elsewhere. One status carrying both "the budget ran out" and "nothing was
measured" is [`U10`](#u10--a-control-covered-two-claims-only-one-was-written-down)'s
shape: two claims, one word.

**Fixed.** Not in merged history. On branch `gate-status-not-evaluated`, which
branches from `1e11c67` and is unreviewed. `GateStatus` gains `NOT_EVALUATED`.
`Gate.passed` stays true only for a gate that was evaluated and passed, and
`Gate.evaluated` is the new question. A mandatory gate that was not evaluated
**still blocks** — otherwise the status would be a way to make a mandatory gate
stop mattering, which is the downgrade `assert_gate_set` already refuses by
another route — but it is reported in `not_evaluated_mandatory_gates` and
`blocked_by_not_evaluated_gates`, never in the list whose key says `failed`.
`build_gate_in` refuses `passed=True` together with `evaluated=False`, the one
combination that would launder the distinction. `PreflightAssessment` gets the
same three-way treatment, because a second gate set with a two-valued status
would be this defect again in the module nobody is watching. The first production
user is the vacuous continuity gate above.

**Two things the first draft of this fix missed, both found in review.** A third
status cannot be carried by two counts. `passed_gates` in the sealed assessment
payload and `gates_passed` in the `run_completed` event were each the only number
a reader had, so both would silently absorb the new state: "10 of 12 passed"
cannot distinguish two failures from two gates that measured nothing, and neither
payload can be re-asked once written. The assessment now reports three counts
that are asserted to sum to `gate_count`, and the event carries
`gates_not_evaluated` beside `gates_passed`.

And the condition a gate tests must be **whether its input was produced, never
whether its input is empty**. Those give opposite answers on the case that
matters: a complete epoch enumeration finding no divergence produces zero
conclusive findings, which is the intended good outcome, and it reaches
`finding_evidence_completeness` as the same empty sequence a run that enumerated
nothing would. Deciding by emptiness would mark the clean run unevaluated and —
the gate being mandatory — block every clean enumeration on its own success.
`PerformedPasses` states the criterion once, defaults to everything performed so
no existing caller changes, and is what the three gates consult. Verify:
`tests/test_gate_status.py` (twenty tests), of which
`ItBlocksWithoutBeingBlamedTests` drives a crafted mandatory gate through a run
whose gates otherwise all pass — the baseline is asserted first, so "this one
blocks" cannot pass for free — and
`TheSameEmptySetMeansTwoThingsTests::test_the_input_to_both_was_the_same_empty_sequence`
holds the findings input identical across the two and changes only the record of
what ran. Fourteen guards were removed one at a time against a verified-green
baseline; fourteen died. Two of those fourteen are the pair owed from
[`U17`](#u17--one-chunk-size-was-imposed-on-two-unlike-providers) and are
described in its residual.

**Residual.** Only one gate constructs the new status in a real run today, and it
is advisory, so nothing about what blocks a run has changed yet; the mandatory
users arrive with the skip path on `anchor-before-collection`. `PerformedPasses`
therefore ships with two of its three flags exercised only from tests, which is a
parameter ahead of its user — accepted deliberately, because the alternative is
retrofitting the criterion into a branch that has already been reviewed. Replay compares gate status as
a string and therefore distinguishes the three, but that is **not exercised end
to end**: the runs that currently produce a `NOT_EVALUATED` gate are exactly the
runs that cannot be replayed at all, which is a separate defect recorded on the
next branch. Nothing decides, per gate, whether "not evaluated" is even a
possible state for it — a gate could be constructed that way anywhere, and only a
reviewer would notice.

**Verdict.** `Fixed`.

### U20 — A derivation that failed left no record of having failed

**Claim.** The derivation retains what it did, and a run is re-performable from
its own evidence. *Source: the `derived_artifact_retained` trust step in
`derive_ground_truth`, and the module docstring of `src/slot_audit/replay.py`,
"re-perform a sealed run from its own evidence".*

**Attacked.** `executed` — a run whose archive was absent was driven to a sealed
`NO_CONCLUSION` and then handed to `replay_audit`.

**Failure.** It refused:
`REPLAY REFUSED: ReplayError no ground-truth derivation record was retained`
(`git show 03d1b52:src/slot_audit/replay.py | grep -c "no ground-truth derivation record was retained"`
→ `1`). A fail-closed instrument had sealed a conclusion it could not itself
re-perform, and this is **not** a consequence of any later work: it is the state
at `03d1b52`. The cause is structural rather than an omission on one path.
`derive_ground_truth` has fourteen ways to stop early —
`git show 03d1b52:src/slot_audit/groundtruth.py | grep -c "return _unverified("`
→ `14` — and the one place that retains anything sits after the last check has
already passed:
`git show 03d1b52:src/slot_audit/groundtruth.py | grep -n "if evidence is not None:"`
→ line `1060`. `_unverified` was never given the evidence store at all, so a
failed derivation could not have retained anything had it tried: the same
command over its signature returns `0` occurrences of `evidence`. Three smaller
defects sat in the same record. `derived_row_count` was
`len(headers) + 1` — one row more than the file holds for any archive without a
boundary row, which is every published single-epoch archive; measured, `25`
against `24` actual lines. The extraction census was not retained anywhere
(`grep -c "extraction_census"` → `0`), so an extractor that walked the archive
and recognised nothing looked exactly like one that was never called — the
silence `U14` produced. And `predecessor_boundary_row` was appended with
`passed=True` and a count that is zero in the expected case
(`grep -c 'f"filtered {filtered} row(s) for predecessor slot'` → `1`), a chain
entry that could not fail.

**Fixed.** Not in merged history. On branch
`the-record-says-what-the-derivation-did`, which branches from `44235c0` and is
unreviewed. Retention moves outside the function that returns: `_derive` holds
all fourteen exits and retains nothing, and `derive_ground_truth` retains once
whatever came back. Fourteen scattered retention calls would be the same defect
waiting to happen — one forgotten is a silent hole, and a fifteenth exit would
inherit nothing — where one funnel means a fifteenth inherits retention and
deleting it is a single mutation every failure-path test sees at once. The record
now carries the **trust chain**, which is the only part of it that distinguishes
one failure from another: every failed derivation writes a byte-identical
zero-row records file, so a digest assertion against that file is a constant
compared with a constant. It also carries the extraction census, and
`derived_row_count` counts what was actually yielded.

**The census records how far the pass got, not what it produced**, and the two
are easy to confuse because they can both be present at once. A derivation that
failed halfway retains a census showing thousands of nodes read by kind,
alongside zero headers and a zero-row records file — all three true, none of them
the others, and a reader who took `by_kind` for partial ground truth would be
reading the wrong one. Its absence carries the same weight as its contents: the
boundary is whether `extract()` was **called**, not whether it read anything, so
a derivation whose first section fails its own CID check retains a census of
`nodes: 0` while one that never opened the archive retains `null`. Those look
alike and mean opposite things — asked and read nothing, against never asked —
which is why the census is set from a `finally` around the extraction loop rather
than after it, and why guarding retention on the node count would fold the first
case back into the second. `predecessor_boundary_row`
is gone from the passing chain; the conflict it could still detect keeps its
failing step, and the count is reported as data. The digest pass and the parse
pass now read **one open descriptor**, rewound between them, with `fstat` before
and after and a new `car_file_stable` step: two opens of a path are not two reads
of a file, and everything below the digest rests on their being the same bytes.
Verify: `tests/test_derivation_record.py` (nineteen tests), of which
`TheRecordDistinguishesOneFailureFromAnotherTests` asserts both halves — that the
zero-row files are identical, and that the records differ in the chain anyway.
Thirteen guards were removed one at a time against a verified-green baseline. The
first pass over eleven of them left two alive, and both survivors were real gaps
rather than badly chosen mutations. Disabling the file-stability comparison changed nothing because no
test made the archive move under the derivation; disabling the verdict comparison
changed nothing because no test made the two verdicts disagree. Both now have
one: an extractor that touches the archive between the first and last header it
yields, and an evidence tree copied out from under its manifest whose record is
edited to claim a verdict the rows cannot support.

**Residual.** Replay reproduces the **verdict**, not the accounting, and this is
deliberate. `reconstruct_ground_truth` builds its own chain from what a replay
can observe; it never reads the archive, so `car_sha256` and the per-block CID
checks are not re-performed and asserting the two chains equal step for step
would be claiming checks that did not run. A run unverified for `car_present`
therefore replays unverified for `produced_block_count`: same verdict, different
books. `original_verdict_reproduced` compares the one thing that can honestly be
compared and names both sides' failing steps in its detail so the difference is
inspectable rather than invisible. A run sealed before this branch has no
retained chain, and that step reports the absence rather than passing. The
zero-row records file remains a constant; nothing checks it because nothing about
it is checkable.

**Verdict.** `Fixed`.

### U21 — Ground truth was whatever block-shaped bytes the file contained

**Claim.** The archive is bound to the pinned root: the derivation checks that
the declared root CID matches and that the root block is present. *Source: the
`car_root_cid` and `car_root_block_present` trust steps in `derive_ground_truth`,
and trust-chain step 2 of the module docstring of `src/slot_audit/groundtruth.py`.*

**Attacked.** `read`, then `executed` — the real node shape was read off the four
published nodes of `epoch-99-boundary-path.car`, and an archive carrying a block
node that nothing links to was put through `derive_ground_truth`.

**Failure.** Two claims were being run together. Content addressing establishes
that each section is the bytes its CID names; it establishes nothing about
whether the *root* reaches that section. A CAR is a bag of blocks with a declared
root, so a block can sit in the file, hash correctly, decode as a `Block`, and be
named by nothing — and this reader dispatches on node kind alone
(`git show 03d1b52:src/slot_audit/groundtruth.py | grep -c "elif kind == BLOCK_NODE_KIND:"`
→ `1`), so it extracts that block as ground truth. What the root check actually
asked was whether the root block was *present*
(`grep -c "the declared root block is not in the archive"` → `1`), and the census
behind it holds one boolean:

    class _StreamCensus:
        blocks: int = 0
        root_seen: bool = False

"In the file" and "in the DAG" are different claims and only the second is what a
pinned root vouches for. The fixture could not have caught it, because the
fixture did not have the archive's shape: it linked the epoch node straight to
blocks
(`git show 03d1b52:src/slot_audit/negative_controls.py | grep -c "EPOCH_NODE_KIND, epoch, child_cids"`
→ `1`) and this build had no notion of the intervening layer at all
(`grep -c "SUBSET_NODE_KIND"` → `0`), while the published archive is
Epoch → Subset → Block. That is
[`P1`](#p1--tidy-fixtures-hide-the-defects-that-matter) once more, and in the
same direction as the defect for the third time.

**Fixed.** Not in merged history. On branch `reachability-from-the-pinned-root`,
which branches from `49d0f74` and is unreviewed. The extractor records the edges
it passes over — which subsets an epoch node names, which blocks a subset names,
and which block nodes produced a header — and `car_root_reachability` holds the
two sets against each other after the pass. Both directions fail: a derived block
no subset names is a block the archive contains but does not claim, and a named
block the derivation never read is a hole in the pass. `build_simulated_epoch`
now writes **two** subsets, both carrying blocks, for the reason each block
carries three entries: one subset would never exercise the choice of which
subset covers a slot, only the following of the single link there is.
`tests/data/epoch-99-boundary-path.car` joins the suite — 394,514 bytes of
published archive carrying Epoch(99, 18 subsets), Subset[43,190,077..43,199,999]
with 9,345 block links, the boundary Block and its last Entry, verbatim with
their original CIDs. Verify: `tests/test_reachability.py` (nine tests), of which
`test_an_orphan_block_stops_the_derivation` is the one that establishes the check
does anything — on a correctly linked fixture, "every derived block is reachable"
holds however the check is written, including not at all — and
`tests/test_epoch99_boundary_path.py` (eight tests), which pins the artifact's
digest and asserts its declared root is the string Old Faithful publishes.

**Four of the ways this can fail were claimed before they were tested.** The
first sweep killed the orphan case and left four alive: a subset naming blocks
the file does not contain, an epoch node naming a subset that is not there, a
root that is present and content-addressed and still names no subsets, and a
subset whose links field is not a list. Each is now a fixture malformation and a
test. The last of those is why `_links_of` raises instead of returning an empty
tuple: an empty tuple would make every block under that subset unreachable and
fail the run as "the archive contains blocks it does not claim", when what
actually happened is that the pinned schema stopped describing the file.

**Residual.** **The check costs memory, and that is a deliberate trade.** An
epoch node is written last in both archives measured so far, so a reader checking
reachability as it went would have to find that node before it could judge the
block at section #474 — two passes, and roughly 1.7 hours again on a 62.9 GB
archive. Accumulating the edges and comparing at the end keeps one pass at a cost
of about 30 MB for a real epoch, every block CID held twice over. That is far
more than the one-slot entry buffer the derivation is otherwise bounded by, and
enormously less than reading the file twice. It also does not depend on where the
epoch node sits: last is an observation about two files, not a guarantee.

**The rule was executed on published bytes of both epochs by the review on
2026-08-25, and found no orphan.** Not re-derived here; the record and both tools
are in `~/Downloads/solana-slot-audit-2026-08-24/epoch99-recon/REACHABILITY-ON-REAL-BYTES.md`.
Over the 268 MB tail of each archive: epoch 99, 809,002 content-addressed
sections, 18 subsets naming 417,345 blocks; epoch 100, 761,970 sections, 17
subsets naming 402,076 blocks, every payload hashing to its own CID and nothing
undecodable. Block nodes in either window named by no subset in it: **zero**.
Epoch 100's seventeen subsets tile 43,200,000-43,631,999 with no gap and no
overlap, and the counts they imply — 432,000 positions, 402,076 blocks, 29,924
skipped — equal the pinned constants, which makes the archive's own DAG a third
independent source for them after the source literals and `100.slots.txt`.

What that does **not** establish, and the distinction is the one
[`P7`](#p7--a-test-named-after-a-claim-becomes-evidence-for-the-claim) is about.
A subset naming 402,076 CIDs is not 402,076 derivable headers: between the two
sit every block decoding, its last entry being present in the buffer, and the
parent chain linking. The mandatory `produced_block_count` gate demands exactly
402,076 derived headers, so its *necessary* condition is now known to hold before
a run starts — and nothing more than that. Reading "the count matches" as "the
anchor will pass" would be counting a structural claim as a derivation result.

What remains uncovered is the other 99.5% of each file: those block nodes were
not individually read. Their CIDs must fall inside the 402,076 now known, which
is a real constraint and not a check — **a subset naming a CID does not establish
that the node exists in the file or that it decodes.** That is the neighbour of
[`L12`](#l12--the-single-pass-derivation-has-not-been-run-over-a-whole-archive),
and it is what a full pass would close. The new fixture is one path through one
archive; it establishes shape, not epoch 99.

**Verdict.** `Fixed`.

### U22 — The cheapest way to fail was the last thing the run tried

**Claim.** Order matters and is enforced: collect from both providers, freeze the
provider-only inference, then derive ground truth from the verified archive.
*Source: the module docstring of `src/slot_audit/audit.py`, steps 1 to 3, and the
`Frozen before the ground-truth anchor was read` note in
`freeze_provider_inference`.*

**Attacked.** `read` — the ordering was costed against what each step actually
spends on a real run, and the freeze claim was checked against what the evidence
can show.

**Failure.** The order ran cheapest-last. Collection came first
(`git show 03d1b52:src/slot_audit/audit.py | grep -n "collected = await collect_provider"`
→ line `1046`), the freeze after it (line `1065`), and the anchor after that
(line `1078`). On epoch 100 that is roughly 72,000 requests against one
provider's quota and about two hours, spent before the run finds out whether the
archive it is comparing them against verifies at all — a question that costs
nothing but time and needs no provider. Three further things sat behind the same
ordering. The freeze's stated justification was **not checkable**: artifacts
carry no sequence number and the manifest records no order, so "written before
the anchor was read" existed only in prose, and no test asserted it. The
derivation reported nothing while it ran
(`git show 03d1b52:src/slot_audit/groundtruth.py | grep -c "progress\|observer"`
→ `0`), which mattered little when collection went first and the terminal was
already moving, and matters a great deal when the anchor is the first thing a run
does. **About 1.55 hours, derived and not measured** -- and MEASURED on 2026-08-30
as **3 hours 9 minutes**, because the rate came from other hardware: 62,937,661,471 bytes over
the 352 bytes per section measured across a 268 MB window is roughly 179,000,000
(the run counted 196,980,689; see the correction below)
sections, which at the measured 33,300 nodes a second is about 89 minutes, plus
two to four for the digest. Both inputs are measurements and the division between
them is not; it becomes a measurement after the first full pass. With
[`L10`](#l10--a-run-cannot-be-resumed-and---resume-says-so-by-failing)
in force a single mistaken interrupt at minute forty costs the whole pass and the
31-minute download again. And `classify_epoch` inferred `ABSENT` at every
position when handed no collections at all, because `all()` over an empty set is
true
(`git show 03d1b52:src/slot_audit/audit.py | grep -c "all_covered = all(state is not ProviderSlotState.UNCOVERED"`
→ `1`) — unreachable while two providers were mandatory, and reachable the moment
a run could skip collection.

**Fixed.** Not in merged history. On branch `anchor-before-collection`, which
branches from `8e2af5c` and is unreviewed. The order is now cost-ascending and
written down as a decision: controls (seconds, is the instrument sound), anchor
(about 1.55 hours, is the file sound), collection (2 hours, and the first step that
spends anything). An anchor that does not verify skips collection, the hash-link
pass and finding construction entirely, and the invariant is the strict one —
**zero** provider requests, not few. The run still seals a `NO_CONCLUSION` with
its full assessment, because failing cheaply must not mean failing silently.

"Freeze before you compare" is restated rather than dropped. The property is
structural: `freeze_provider_inference` is handed the collections and nothing
else, so it has no parameter through which the anchor could reach it, whenever
it is written. That is now asserted against the function's signature — a claim
the evidence can actually support, unlike the write order.

The derivation reports where it has got to through a `DerivationObserver`, which
is deliberately **not** a progress sink: `groundtruth.py` still cannot name
`slot_audit.progress`, and the allowlist saying which modules can is checked over
the whole package. `classify_epoch` treats an empty provider set as
indeterminate rather than absent. And `load_exchanges` now asks whether a
directory is an evidence store rather than whether it holds calls
(`git show 03d1b52:src/slot_audit/replay.py | grep -c "has no meta/ directory"` →
`1`), which is the second half of
[`U20`](#u20--a-derivation-that-failed-left-no-record-of-having-failed): a
zero-call run is exactly the kind designed to fail cheaply, and it was the one
kind that could not be re-performed.

**The gate criterion stayed per-gate, and that is the point.** On the skip path
`indeterminate_threshold` **fails** — every scheduled position was classified and
every one is indeterminate, a measured 100% — while `request_budget_respected`
and `finding_evidence_completeness` are `NOT_EVALUATED`. A rule saying "collection
did not run, so nothing is evaluated" would have swallowed the honest failure and
replaced a measurement with a shrug. Verify: `tests/test_anchor_first.py` (fifteen
tests) and
`tests/test_gate_status.py::ItBlocksWithoutBeingBlamedTests::test_a_gate_whose_input_was_produced_still_fails_honestly`.
Fifteen guards were removed one at a time against a verified-green baseline. The
first pass killed fourteen and left one alive, and it was a real gap: every
heartbeat test drove the derivation directly and passed an observer itself, so
none of them noticed `run_epoch_audit` being made to pass `observer=None`. That
is [`P6`](#p6--testing-a-command-function-cannot-see-the-wiring-that-reaches-it)
a second time and it is recorded there.

**Residual.** **The heartbeat mechanism is tested at every scale; the chosen
value is arithmetic.** The interval is a parameter, so the tests assert a rate
with it set small, and the production constants are asserted as values. What
1,000,000 buys is calculable rather than untested: 196,980,689 sections
gives 179 reports, and 179 across an 89-minute pass is one every thirty seconds
— a reasonable cadence for a process that runs an hour and a half and cannot be
resumed. **The 179,000,000 was derived from two measurements and has now been
counted: 196,980,689.** It was the last figure in this document still standing on
arithmetic rather than a census, and the census came free with work that had to
happen anyway. The digest is read in chunks no larger than the interval, which
is what makes the interval mean what it says, and is a no-op in production where
a gigabyte is far above the 4 MB streaming chunk.

**The two intervals are not scoped alike, and the comment that said they were is
corrected.** `heartbeat_sections` is short-circuited on the observer at its only
use, so "an interval nothing consults is not a setting" is exactly true of it.
`heartbeat_bytes` also sizes the digest's chunk, observer or not, so with no
observer it is unvalidated and still consequential: zero would make the first
`read` return empty, the digest would be the sha256 of nothing, and the next
check would report the archive as failing to match its pinned digest — a correct
file, never read, blamed for being the wrong one, and under this branch's
ordering that costs the whole run and seals a `NO_CONCLUSION` naming the wrong
cause. The `max(1, ...)` clamp at that call site is the only thing standing in
front of it. It was untested, which is the first kind of survivor and wants a
test rather than a redesign:
`tests/test_anchor_first.py::TheAnchorSaysWhereItHasGotToTests::test_an_unobserved_zero_byte_interval_does_not_forge_a_digest_mismatch`.
Not reachable in production, because `run_epoch_audit` always passes an observer
— but `derive_ground_truth` is public.

The frozen inference artifact of a skipped run is written rather than omitted,
because an absent artifact and a lost one are the same absence — and it now says
*why* it is empty, which is [`P11`](#p11--nothing-measured-and-nothing-found-are-the-same-bytes)
applied rather than rediscovered.

**One planned step is retired by this branch, which is worth recording as an
outcome rather than a deletion.** A standalone anchor dry run was held in reserve
— derive the anchor on a rented machine, alone, before committing to a real run —
and its whole justification was that an anchor failing *after* collection wasted
two hours and 72,000 requests. That justification is gone. A real run whose
anchor fails now costs 31 minutes of download plus at most 1.55 hours of
derivation and **zero** provider calls, which is what the dry run cost, and it
seals a `NO_CONCLUSION` naming the failed step, which the dry run would not. If
the anchor succeeds, the dry run would stop and require a second start where the
real run simply continues into collection. There is no case in which the rehearsal
is the better instrument, so it is not deferred, it is unnecessary.

**Verdict.** `Fixed`.

### U23 — The boundary bundle was locked with a digest nobody publishes

**Claim.** Boundary evidence carries the digest of the artifact it was read from,
and without it the evidence would assert a hash on its own say-so. *Source: the
class docstring of `BoundaryEvidence` in `src/slot_audit/groundtruth.py` —
`git show 03d1b52:src/slot_audit/groundtruth.py | grep -c "assert a hash on its own say-so"`
→ `1` — and the constructor, which required 64 hexadecimal characters:
`grep -c "boundary evidence must carry the sha256 of the artifact it came from"`
→ `1`.*

**Attacked.** `read` — the field was tried against the artifact it exists to
describe, epoch 99's published archive.

**Failure.** It cannot be filled honestly. Old Faithful publishes **no** SHA-256
for either epoch (`grep -c "NOT PUBLISHED"` over `RECON-RECORD.md` → `2`), and
nobody has computed one for epoch 99, which would mean fetching all
56,504,456,705 bytes. So the required field left exactly two moves, and both are
worse than the gap. Downloading the whole archive yields a purely local number
with no external authority to check it against — deliberately reproducing on
epoch 99 the one gap [`L2`](#l2--the-epoch-100-constants-are-unverified) leaves
open on epoch 100, in order to satisfy a validator. Writing anything else is
forgery, and this class exists to refuse exactly that. Meanwhile the field that
*is* published was absent altogether:
`git show 03d1b52:src/slot_audit/groundtruth.py | grep -c "artifact_root_cid"` →
`0`.

**Fixed.** Not in merged history. On branch `the-lock-on-a-car-is-its-root-cid`,
which branches from `3d273e3` and is unreviewed. The lock is the **root CID**,
and it is not a fallback. A root CID is a commitment to a whole DAG whose every
node is addressed by its own bytes, so a file claiming a root has a *structure*
that can be walked; a file claiming a digest has only bytes that match. It is
also a citation rather than a computation: epoch 99's decodes out of Old
Faithful's `metadata.yaml`, and the same method reproduces epoch 100's pinned
root character for character, so the method was validated against a known answer
before being used on an unknown one.

**Three digests are now named apart, because conflating any two produces a claim
nobody can check.** `artifact_root_cid` is the published root of the archive,
required, decoded through `Cid.decode` and required to be one this reader can
verify — a lock the walk cannot turn is not a lock.
`artifact_sha256` is the whole archive's digest, optional and `None` for epoch
99; when present, its provenance is a **field** and not a note, because a locally
measured digest read as a published one is the same overclaim in better clothes,
and the marker and the value are refused unless they agree in both directions.
`bundle_sha256` is the digest of the carved file, and it is a third thing:
content addressing protects each node *inside* a bundle and not the *set* of
nodes, so two different carvings can declare the same root. That digest is the
one this repository can compute and therefore must — the file is here, and
`tests/test_epoch99_boundary_path.py` already pins it at
`3a7c26fbac849294e646dd9ed8c9b36cf50f0e0c702210023c8388ce2a5b49f6`.

The vocabulary has deliberately **no** value meaning "published". No epoch this
build knows about has a published digest, so such a value would exist only to be
misused; it is added the day one exists. Verify:
`tests/test_boundary_evidence.py::SealedBundleTests`, of which
`test_there_is_no_way_to_say_a_digest_was_published` refuses `published`,
`official` and `verified` by name. The schema is `v2`, because a required field
changed.

**The boundary hash was not a blind prediction, and this branch is where that
would have been forgotten.** Slot 43,199,999's blockhash was in this repository
on 2026-08-22, in four retained preflight responses from both audited providers,
and the bundle deriving it from published epoch-99 bytes was carved on
2026-08-25: `grep -rl "47PrqQ4M" live-runs/ | wc -l` → `4`, against
`git log --oneline --diff-filter=A -- tests/data/epoch-99-boundary-path.car` →
`8e2af5c`, dated 08-25. Whoever carved it knew the answer and knew which block to
take. Two claims must not merge. **True:** the value is derived by walking
officially published bytes from their published root, and is not taken from a
provider under audit — `BOUNDARY_ORIGIN_AUDITED_PROVIDER` is refused by name.
**False, and the more impressive sentence:** that deriving it and finding it
agreed with two providers was a blind prediction. What happened is a
confirmation, and a confirmation is worth having — it means the bundle is genuine
and those providers were right about that slot — but it is not a second
independent oracle and says nothing about whether the rule generalises. This is
[`E19`](#author)'s exact shape on a new slot at higher stakes, because supplying
this one hash is the entire purpose of the boundary machinery. It is asserted
rather than written:
`tests/test_published_archive.py::BlindnessOfTheOracleTests::test_the_boundary_hash_was_here_before_the_bundle_was_carved`
requires the value to be **present** in the pre-derivation corpus, the opposite
direction to its neighbours, under the same `DERIVATION_DATE` discipline so a
future preflight cannot retroactively rewrite a fixed historical fact.

**One guard was removed rather than tested, and it is the second of its kind.**
The sweep left `is_verifiable` alive after `Cid.decode`, and the reason is that
`Cid.decode` already refuses a CID that cannot be checked against bytes — for the
same stated reason, that a pinned CID which cannot be checked pins nothing. The
second check was unreachable. That is the third kind of survivor recorded in
[`U22`](#u22--the-cheapest-way-to-fail-was-the-last-thing-the-run-tried), and it
is the more interesting variety: not a condition written twice in one function,
but a rule the package already had, re-implemented by someone who did not look.
The tally is two — `u02` and this — which is short of the three specimens `P10`
required, so it stays a note rather than becoming a pattern. What the review
found while looking for a third is recorded in
[section 4](#4-findings-assessed-and-deferred) instead: the same
"64 lowercase hex" test is hand-written in five places and has drifted into three
different contracts. That is evidence for this lesson rather than a third
instance of it, because those five guard five different fields and every one of
them is killable.

**Corrected after the branch that consolidated them: the count was never
surveyed.** Six implementations, not five, in four contracts, not three.
`progress.py`'s `_FINGERPRINT = re.compile(r"^[0-9a-f]{64}$")` is a sixth, its
own comment calling it a sha256 hex digest, and it diverges: Python's `$` matches
before a trailing newline, so the regex accepts `digest + "\n"` where the
predicate rejects it. Latent -- fingerprints are produced internally by
`sha256_hex` and never carry one -- and it becomes live on any path that takes a
fingerprint from a file, an environment variable, or a line-oriented format.

**Residual.** **This branch moves the lock; it does not turn it.** The
justification the old docstring carried — that the field is what stops the
evidence asserting a hash on its own say-so — has moved to `artifact_root_cid`
*together with a walk from that root to the block*, and nothing walks yet. Until
something does, a bundle still passes by declaring a root it never traversed,
which is [`L13`](#l13--a-boundary-bundles-artifact-root-is-recorded-not-walked)
in its new wording rather than its old one. That is a better limit, not a
discharged one: "recorded, not recomputed" had no achievable discharge condition
while the artifact was absent, and "recorded, not walked" has one, because the
artifact is now in the repository and the traversal exists.

**Verdict.** `Fixed`.

---

### U24 — The boundary bundle was read as a claim, never walked

**Claim.** A sealed bundle establishes the hash of the block before the epoch, so
the first hash link of an epoch-100 run is verifiable. *Source: the resolution
path the command actually took —
`git show HEAD:src/slot_audit/cli.py | grep -c "load_boundary_evidence"` → `2`.*

**Attacked.** `walk` — the artifact was traversed from epoch 99's externally
published root rather than read, and then attacked with bundles built from that
same published material.

**Failure.** Content addressing was doing less than it appeared to. Every node in
a bundle hashing to its own CID proves the file is internally content-addressed;
it does **not** prove the root reaches any of it, and four genuine but unrelated
nodes pass that test. The bundle also named its own root, so the check ran in a
circle: a file passed by declaring a root it never traversed. And
`boundary_bundle_path` was `null` —
`git show HEAD:config.epoch-100.yaml | grep boundary_bundle_path` →
`boundary_bundle_path: null` — so the mandatory gate failed and no epoch-100 run
could conclude at all.

**Fixed.** Not in merged history. On branch `continuity-and-boundary`, unreviewed.
`walk_boundary_bundle` follows the pinned root — held in code, so the bundle is
never checked against itself — to the Epoch node, to a Subset that node *names*,
to a Block that subset names, to `entries[-1]`, and derives the blockhash from
those 32 bytes. **Membership in a link array, not presence in a file**, at every
level. The artifact ships inside the package
(`grep -c "boundary_bundle_path: packaged" config.epoch-100.yaml` → `1`;
`shasum -a 256 src/slot_audit/data/epoch-99-boundary-path.car` →
`3a7c26fbac849294e646dd9ed8c9b36cf50f0e0c702210023c8388ce2a5b49f6`), a missing
bundle reaches the gate as `FAIL` and never `NOT_EVALUATED`, and the derived
record names *which* artifact answered, as `<name>@<root_cid>`.

**Three defects were found by attacking the fix rather than by writing it**, and
each is the same shape: a check that reported success it had not observed.

1. **Step 8 sat inside the broken-path branch**, so it reported strays only when
   the walk had already failed — the one case where it adds nothing. A genuine
   foreign block added alongside the real one walked successfully and returned
   the correct hash. Measured, then made unconditional.
2. **Step 8 could only see nodes it could parse.** Its set was built from the
   walker's own comprehension of the file — `nodes`, which receives a block only
   `if isinstance(node, list)`. A DAG-CBOR map and a bare integer were each
   measured walking unnoticed: the bundle established a path *plus something
   else* and was reported as a path, which is precisely what the step exists to
   refuse. A set that cannot see what the walker cannot parse cannot make the
   claim "nothing here is unreached". It is now built from every section read.
   Pinned by `tests/test_boundary_walk.py::NothingTheRootDoesNotReachTests`.
3. **The procedure meant to verify the packaging verifies something weaker.**
   Building a wheel and installing it into a clean virtualenv was cited as
   establishing that the loader-aware lookup works. It does not: `pip` unpacks a
   wheel into a real directory, where `Path(__file__).parent / "data"` resolves
   just as well. Both spellings were built, installed and measured walking from a
   clean virtualenv. The difference appears only under a loader with no
   filesystem behind it, so the control is a zipimport probe, which needs no
   wheel and no network. `L11`'s wording is corrected accordingly.

**Residual.** Four mutations survive, and none is accepted as covered.

**Two more did survive and no longer do**, which is recorded because the reason
they survived was mine rather than the material's. Relaxing the
exactly-one-subset and exactly-one-block counts from `!= 1` to `< 1` was reported
as wanting a range request that "touches a provider, and this branch has not
asked". `files.old-faithful.net` is the archive **publisher's CDN**, not one of
the two RPC endpoints under audit;
[`BOUNDARY_ORIGIN_AUDITED_PROVIDER`](#u24--the-boundary-bundle-was-read-as-a-claim-never-walked)
prohibits the latter because using an audited answer would make the anchor depend
on its own subject. Fetching published bytes from the archive host is what this
bundle already *is*. Invoking the prohibition for a CDN fetch made two closable
gaps look structural. One range request over the last 268 MB, 25 seconds, no RPC
and no money, produced subset `[42,768,000 .. 42,792,510]` and the block at slot
43,198,168 — both **named by the shipped bundle's own nodes**, which is asserted
rather than assumed. Every control here carries *one* stray, which step 8 catches
anyway; the case these guards uniquely defend is a second *genuinely named* node,
where step 8 is silent because both are reachable and the bundle establishes not
one path but a choice of paths.

- **Four cannot be reached *from this root*.** Subset arity, entry kind, meta
  arity and entries-emptiness cannot fire while the walk is anchored at epoch
  99's published root: every node reached below it is content-verified, so it is
  the genuine published bytes of an artifact this repository has already
  inspected. No cryptographic assumption is doing that work — the bytes are
  simply known.

  It would be wrong to call them defence against a break in content addressing,
  and equally wrong to say a user-supplied bundle reaches them:
  `walk_boundary_bundle`'s `expected_root_cid` is never passed by the shipped
  command (`grep -c "expected_root_cid" src/slot_audit/cli.py` → `0`), so a bundle
  at an operator-chosen *path* is still walked against the same pinned root. A
  different file is not a different DAG.

  What reaches them is a caller supplying a **different root**, and that is what a
  future epoch is. Epoch 101's boundary would pin epoch 100's root — an artifact
  nobody here has held — and these four are then the only runtime test of an
  assumption [`L2`](#l2--the-epoch-100-constants-are-unverified) already names:
  the pinned `source_commit` describes the *producer* Old Faithful states, so
  "published bytes match the pinned schema" is a claim about that producer rather
  than something this repository has checked. Measured, against an artifact walked
  from its own root: a five-element subset raises `subset node … has 5 elements,
  not the 4 of the pinned schema`, and a malformed `meta` raises `block node at
  slot 7 has a malformed meta tuple` — clean refusals naming the node, where the
  alternative is an `IndexError` out of a tuple unpack.

  They are therefore **not** deleted under the `u02` and `w02` precedent
  ([`U23`](#u23--the-boundary-bundle-was-locked-with-a-digest-nobody-publishes)),
  which covers a *duplicated* guard. These are not duplicates and not paranoia:
  they are the schema check for artifacts this build has not inspected,
  unreachable only for the one artifact it has.

The score is therefore **18 of 22 killed, proving 18 conditions** — every kill its
own condition — and the four survivors are named above rather than folded into a
ratio. *Counted, not recalled:* `python3 distinct.py /tmp/sweep-final/logs
plan-branch3-all.json`. The denominator moved from 23 to 22 because one entry was
dropped rather than counted, which is the second half of the story below. The distinctness figure
is not decoration: `E24` bans reporting a kill count as though it were a count of
things established, and this branch is the composition most likely to violate it —
eight sequential guards, in the walk where [`P12`](#p12--a-guard-that-fails-into-another-guard-is-untested-by-a-test-that-only-asks-whether-it-failed)
was discovered, where a weakened guard falling into a later one is by construction
two mutations reaching one observable. Run against the branch, the detector found
two pairs sharing a killing set exactly, and they are different in kind:

- `w01`/`w02` — removing the root check entirely, and keeping only its count half
  — was a **missing test**. A separating state exists: a bundle declaring the
  pinned root *and* this archive's own subset node is refused by the count half
  and walks without it. Written, and the pair is now distinct (`w01` by three
  tests, `w02` by two). `E24`'s rule arriving as a gap identified for free.
- `w14`/`w15` — `if False:` and `present - present` — is a **plan defect** and no
  test can fix it. Both make the stray check never fire, so the mutations are
  semantically identical and no separating state exists. `w15` is therefore
  **dropped**, and recorded in `plan-branch3-dropped.json` with the reason rather
  than quietly deleted: an entry that can never prove anything a sibling does not
  is denominator, not evidence.

**The question that would have caught both is no longer asked of the author.** The
harness README has said since branch 1 to ask at planning time which pairs attack
one condition. It was bypassed in 2d and again here, which is `E30`'s shape — a
rule that survives only by being remembered. `mutate.py` now refuses a plan
outright, in two tiers. **Same site:** two entries carrying one `find` string
attack one line, derivable from what a plan already holds, with no annotation and
no judgement — that alone would have flagged `w01`/`w02` before the sweep ran.
**Same declared condition:** `w14`/`w15` sit on different lines and are
semantically identical, which no structural check can see, so every entry names
the condition it attacks and two may share one only by declaring the state that
separates them. Both refusals were observed against this branch's own plan before
it was annotated.

**The prediction made before the run was wrong, which is worth recording.**
`w09`/`w10` were named as the pair most likely to share, because relaxing step 4's
count sends the walk into step 5's refusal. They are disjoint — and disjoint
*because* `P12`'s countermeasure was already applied: `w09`'s control asserts the
count message and `assertNotIn`s the slot refusal, so the mask that would have
merged them is excluded by name. The pattern written two commits earlier is why
the expected overlap is absent. *Counted, not recalled:*
`python -c "import json;print(sum(len(json.load(open(f))) for f in ('plan-branch3.json','plan-branch3b.json')))"`
→ `22`, plus the step-8 regression run by hand → `23`. An earlier revision of this
entry said "25 of 31"; see [`E26`](#author). `tests/test_boundary_walk.py` holds 19 tests
(`.venv/bin/python -m pytest --collect-only -q tests/test_boundary_walk.py` →
`19`).

**Verdict.** `Fixed`.

---

### U25 — The audited party could write into the version cell of the report

**Claim.** The node version printed beside each provider is a fact about that
provider, obtained from it and reported about it. `preflight.py` had validated it
since it was written, and its docstring named the threat exactly: *"nothing is
lost but the opportunity for an endpoint to write arbitrary text into this
report."*

**Attacked.** A hostile `getVersion`, answering with shapes an endpoint may choose:
a pipe, a newline, a Markdown link, a heading, a four-kilobyte string, a non-string
JSON value, and a value under no `solana-core` key at all.

**Failure.** The collection pass in `audit.py` did not use the guard. It called
`str()` on whatever came back — which coerces even a non-string — and `report.py`
renders the value straight into a Markdown table cell. So one endpoint met two
standards inside a single run and the weaker path fed the document. A version
carrying a newline and pipes emits a second table row: a report a person reads to
judge providers gains a provider that does not exist, written by one that does.
**This is `P11` in its cleanest form to date** — the guard was present, correct,
documented, and reachable by exactly one of its two callers. A rule enforced on one
of two paths is not a rule, and the unguarded path is reliably the one nobody
thought about.

**Fixed.** On `the-audited-party-must-not-write-the-report`. `validated_version`
and `VERSION_PATTERN` now live in `solana_codes` — the module about what Solana
returns, which exists because that knowledge was once spread across three others —
and both callers go through it. A refused version is dropped, never repaired; the
raw response is retained either way, so nothing is lost but the endpoint's
opportunity to write into the document judging it.

**The first test for it was vacuous and a mutation is what said so.** It passed
`write_car=False`. With no archive the anchor never verifies, collection never
runs, `getVersion` is never asked, and the hostile wrapper never fires — so the
marker was absent from the summary because *nothing had happened*. `v01`, which
restores the pre-branch code exactly, SURVIVED with the whole suite green: a fix
whose test could not fail, inside the commit fixing a guard nothing exercised.

**And the review found the guard itself did not hold.** `.match` accepts a trailing
newline, because Python's `$` matches before one. `v03` — the *strengthening*
`match` → `fullmatch` — survived all 732 tests, so nothing could tell the
vulnerable spelling from the correct one. `validated_version({"solana-core":
"1.18.26\n"})` returned `('1.18.26\n', False)`: accepted, not refused, and the
table broken from that row on.

**Second finding of the same review: a refused answer was reported as silence.**
The flag was discarded, so the report said *"**not obtained** | no getVersion error
was recorded"* — literally true, because `errors` is empty when the call succeeds,
and substantively false. The endpoint answered and its answer was rejected. The
preflight has carried `node_version_refused` as a field since it was written; the
collection pass dropped it, which is the same asymmetry this entry is about, one
level down. `ProviderCollection` now carries it and the report names it.

**Round 2 closed three more, and two of the three were found the same way.**

*The reason cell*, `L16`, is closed by NEUTRALISING rather than refusing, and the
difference is deliberate. A version has a shape, so a bad one is dropped and
nothing is lost — the retained raw response says everything a malformed version
could. An error message has no shape: it is free text and it *is* the evidence, so
dropping it would delete the only account of why a provider failed, which is `L9`'s
defect exactly. The text survives and its power to forge structure does not.

*The two remaining `.match` sites*, `_FINGERPRINT` and `_TYPE_NAME` in
`progress.py` — the channel that decides what may reach an operator's terminal.
Both anchored, both checked with `match`, both admitting the one trailing
character that ends a record in every line-oriented format a value might arrive
from. **Two, not three**: `VERSION_PATTERN` was the third and was fixed in round 1,
and "three instances" was written down after that and would have been wrong for
anyone acting on it.

*And a conflation neither round had noticed.* `version_refused` was `True` for a
call that **failed** — `validated_version` refuses a failed call's `None` result
like any other non-Mapping, so the flag could not tell "answered badly" from "did
not answer", which is the exact distinction the field's own docstring claims for
it. The rendered report was correct **by precedence, not by correctness**: the
reason cell prefers a `getVersion:` error string, so the refusal sentence was never
reached on that path. The sealed record had no such rule and said plainly that a
provider which answered nothing had been refused — a false statement about the
audited party in the audit's own evidence. Fixed in **both** modules: `preflight`
is cited as the one that got the version guard right, and the collection pass was
given this field by copying `preflight`'s shape including the half `preflight` had
wrong.

**Strengthening mutations found two of the three.** Applying the *correct*
behaviour as a mutation and watching it survive says no test can tell right from
wrong — a different signal from a defect injection surviving, and the one that
caught both `fullmatch` and this. It is standard here now.

**An equivalent mutant, recorded rather than closed.** The first neutraliser also
replaced `\n`, `\r`, `\r\n` and `\t` explicitly, and a mutation making every one of
those a no-op survived — because `str.isprintable` is false for all four and the
sweep after them already did the work. Redundant guards are not free: they cannot
be killed, so they read as tested when nothing tests them. The redundancy was
removed rather than declared equivalent.

**Residual.** [`L16`](#l16--the-reason-cell-of-the-same-table-takes-arbitrary-endpoint-text):
the *reason* cell of the same table still takes arbitrary endpoint text by the
identical `str()` idiom, and this fix routes every refused version into exactly
that cell — so the safety fix makes the unfixed path more travelled. This entry is
titled "the version cell" for that reason and not for a smaller one.

**Verdict.** Fixed for the version cell, with the table's other path open and named.
5/5 mutations killed, including `v01` and `v03`, which each survived a previous
round. Nine hostile shapes refused and four legitimate versions accepted, so the
guard is not one that refuses everything.

## 2. Claims that were attacked and held

A log of only the falsified claims reads as though the tool was entirely broken.
These were attacked and did not break.

| Claim | Attacked | Verify | Verdict |
| --- | --- | --- | --- |
| An arbitrary file cannot satisfy the anchor — not by matching a user-supplied digest, not by containing the expected substrings, not by any RPC response | `executed` | `tests/test_groundtruth.py::RejectedAnchorTests` (ten tests) | `Held` |
| The negative controls traverse the production path, not a parallel one | `executed` | `tests/test_negative_controls.py::ShippedControlSuiteTests::test_a_full_run_gates_on_its_own_controls`, and `::ControlSensitivityTests` — three mutation tests that break `classify_epoch`, `reconcile_mint` and `validate_hash_links` in turn and require the matching control to report `detected=False` *and* to name the sabotage in its observed payload. The reviewer ran the equivalent by hand during round 4; the repository now carries it as a standing regression guard | `Held` |
| Any failed mandatory gate forces `NO_CONCLUSION`, even with zero findings | `executed` | `tests/test_epoch_audit.py::SingleAssessmentTests::test_zero_findings_with_a_failed_gate_is_still_no_conclusion`; `tests/test_gate_coverage.py::GateFailureExecutionTests` drives all twelve to `FAIL` | `Held` |
| No credential reaches any output | `executed` | `tests/test_epoch_cli.py::AuditCommandRefusalTests::test_a_refusal_never_echoes_the_credential`; `tests/test_evidence.py::FingerprintTests`; `tests/test_transport.py::ScriptedTransportTests::test_the_request_record_never_holds_the_url` | `Held` |
| Threshold arithmetic is exact — a configured threshold never becomes a float | `executed` | `tests/test_epoch_audit.py::DecimalThresholdBoundaryTests` — `1/32` against `"0.03125"` passes and against `"0.031249999999999999"` fails, while both convert to the same float | `Held` |
| The provider-only inference is frozen before the anchor is read | `executed` | `tests/test_epoch_audit.py::ScopeAndOrderingTests::test_provider_inference_is_frozen_before_the_anchor_is_read`, using the manifest's `write_order` | `Held` |
| One assessment object produces both the conclusion and the summary | `executed` | `tests/test_epoch_audit.py::SingleAssessmentTests::test_the_summary_renders_the_assessment_it_is_given` and `::test_the_report_module_evaluates_no_thresholds` | `Held` |
| Every scoping value is required; unknown keys fail | `executed` | `tests/test_epoch_config.py::NoSilentDefaultsTests` — a leaf-by-leaf traversal deleting each field | `Held` |
| Two providers differing only by credential are rejected as one source | `executed` | `tests/test_epoch_config.py::ProviderDistinctnessTests` (nine tests) | `Held` |
| Not asking is not evidence of absence | `executed` | `tests/test_epoch_audit.py::AbsenceConfirmationTests` (seven tests) and `::RequestCostTests::test_a_starved_run_never_reports_a_provider_hole` | `Held` |

---

## 3. Limits that remain

These are stated, not solved. Each is enforced or disclosed in the code.

### L1 — No real full-epoch measurement has been made

`LIVE FULL-EPOCH RUN: NOT EXECUTED`. Every number in this repository's example
output comes from a deterministic fixture whose purpose is to test the
instrument. *Source: `README.md` status block.* **Do not cite this repository as
evidence about any provider.**

**Narrowed on 2026-08-22, not lifted.** A live *preflight* ran against two named
mainnet endpoints — twelve calls per endpoint at most, six probes each. That is
the first non-fixture observation in this repository's history, and it is
recorded in [section 4](#the-live-preflight-as-built-and-as-run). It says
nothing about any epoch's completeness: it asked whether two endpoints answer
the codes this instrument reads, not whether any slot is missing. The banner
stands, and the full-epoch audit remains unexecuted.

**Narrowed again on 2026-08-24, not lifted.** The published epoch-100 archive was
held and read on a rented machine: its length, SHA-256, root CID and block counts
were measured, 200,000 of its sections were censused, and 1,336 of them are now in
this repository as `tests/data/epoch-100-head.car`. That is the first time this
project has read the file it was built for. It measures three blocks of 402,076
and nothing about any provider, and the run that would measure a provider is
blocked at [`L11`](#l11--no-boundary-evidence-exists-for-epoch-100). The banner
stands.

### L2 — The epoch-100 constants are unverified

**DISCHARGED on `constants-trace-to-the-published-manifest`, and this heading is
kept rather than rewritten so the record reads in the order it happened.** The
flag is now `verified_against_archive=True` and the mandatory gate passes. What
remains true is below, and it is narrower than the heading.

The old test — `test_the_shipped_epoch_100_constants_are_unverified_today` — said
in its own failure message that flipping the flag meant updating the README
status block in the same change. That is exactly what happened, and the test is
now `test_the_shipped_epoch_100_constants_now_trace_to_the_publisher`, which
asserts not that the flag is true but that it still says what it does not cover:
that `car_sha256` traces nowhere, that the root CID carries the anchor instead,
and that the flag makes no claim about parsing, about a published digest, or
about what the CDN serves today.

**This is the one change in this repository that fails UNSAFE**, which is why it
is the last commit of the branch and why it carries its evidence in a field
rather than in prose. Every other guard here, when wrong, makes the instrument
refuse; a wrong flip produces a well-evidenced false conclusion. `verified_by` is
required non-empty whenever the flag is set, so the conclusion cannot be asserted
without saying what asserted it.

**What the flip rests on, after the first argument for it was refuted.** The
draft argued that the run's chain carries it: `derive_ground_truth` requires the
archive's header and root node to match the pinned root CID, that CID is
published, so an archive satisfying the chain is the publisher's by content
addressing — a stronger claim than a digest match. The reviewer refused it, and
the refusal is right. That check sits **after** the SHA-256 check and cannot fire
independently of it. If the digest matches, the bytes are the copy hashed on
2026-08-24, so the header and every block match necessarily. On a spec whose
digest and root describe the same archive the root check can never fail, and a
check that cannot fail proves nothing about the archive.

**So the flip rests on the provenance of the CONSTANTS, which is what this flag
is about.** `ConstantProvenance`'s own docstring says it: *"the archive hashes to
the pinned value" only means something if the pinned value itself traces to an
authority*. That is a claim about the constants, not about which check gates a
run — and it is true. Eleven of twelve reach the publisher by a route a reader
can re-perform against shipped bytes; the twelfth is the SHA-256 and is named as
tracing nowhere.

**What the root check IS for, which the sweep measured rather than assumed.** The
reviewer predicted `f07` — deleting the root check — would survive, since no
archive passing the digest can fail the root. It was **killed**, by
`test_a_wrong_root_cid_is_rejected_even_with_a_valid_archive`. Reading that test
resolves the disagreement in both directions: it rebuilds a deterministic archive
so the digest matches, then replaces `car_root_cid` alone. So the check is
reachable only through a spec whose digest and root describe **different**
archives — an edited pin. Which is exactly the failure mode the provenance note
warns about: someone who swaps in an archive they already hold and updates
`car_sha256` to match is caught, because `car_root_cid` is published and
reconciled against shipped bytes.

**The resolution, which is neither position and is sharper than both.** Trace it
without the root check: someone holding archive X edits `car_sha256` to X's
digest. **One** edit, the run accepts X, and the manifest reconciliation still
passes because `car_root_cid` was never touched — nothing catches it. With the
root check they must edit `car_root_cid` too, and that second edit is the one
`tests/test_published_manifest.py` refuses. The check converts one undetected
edit into two, the second of which is detected.

So both halves hold at once, and the log carries both: the check **establishes
nothing about the archive**, because it cannot fail on a consistent spec; and it
is **load-bearing against tampering**, because inconsistency is what tampering
produces. It is not evidence about the archive; it is a constraint on the pins.
`f07`'s only route to reachability — a spec whose digest and root describe
different archives — is exactly the tampered shape, which is why the mutation
dies where it does.

**One ambiguity was known at merge time and deferred, deliberately, by the
operator.** The rule in `PinnedConstant`'s docstring says the class names the
strongest route *"a reader of this repository"* can re-perform. `tests/` does not
ship — `pyproject.toml` declares `packages = ["src/slot_audit"]` — so the shipped
manifest, the slot list and `tests/test_published_manifest.py` are all outside
the wheel. A repository reader can re-perform all three reconciliations. A wheel
reader cannot, and is **not** left with nothing: `groundtruth.py` cites the
publisher's URL, so they get a *different* route — a live fetch whose date is
part of the claim, where the repository reader gets shipped bytes under a pinned
digest. Same constant, two classes, decided by who is holding it. **A class that
varies by reader is not a class**, and this is the one sentence that decides every
assignment nobody has written yet.

The fix is one clause — *"a reader of this repository, including its test
fixtures"*. It is **not** in the merged tree. The operator ruled it lands after
this merge rather than on the branch, so that the tip the reviewer accepted and
the tip that merged are the same commit and a one-sentence docstring change does
not buy a re-verification. The window is therefore open, bounded, and opened on
purpose rather than overlooked; it closes as the first commit of the debts round.
Recorded here because a deferral nobody wrote down is indistinguishable from a
defect nobody noticed — which is [`P11`](#p11--nothing-measured-and-nothing-found-are-the-same-bytes)
applied to this log rather than to a measurement.

**Editing the constants to match a file you already hold is not the fix** — it
inverts the check (`src/slot_audit/groundtruth.py`, `EPOCH_100_GROUND_TRUTH`
provenance note).

**Measured on 2026-08-24, not discharged.** The archive was obtained from the
published Old Faithful source on a rented machine and measured there: length
62,937,661,471 bytes, SHA-256
`9f6d631833a8dfe0a4253ceede8e4af18a63603f0131a71ca5e947ba77eaec5a`, root CID
`bafyreibqt2nvroysxlxctgb52xxn27ectsllv2xyka4qar7ga6vupmbs3i`, and 402,076 /
29,924 against the published slot list — every pinned constant, matching. This is
the reconciliation the note asks for and it is **not** the prohibited move: the
constants were not edited to fit a file, a file was fetched and found to fit the
constants. `verified_against_archive` remained `False` in the source tree for
five days after that, because flipping it was a change to the code and to the
README status block in the same commit, and neither had been made. Both are made
now, in the last commit of this branch.

**Narrowed on `constants-trace-to-the-published-manifest`, not yet discharged.**
Three of the four constants no longer rest on that measurement at all. Old
Faithful's `metadata.yaml` and `100.slots.txt` now ship at
`tests/data/epoch-100-metadata.yaml` and `epoch-100-slots.txt.xz`, and the root
CID is **decoded** from the first while the archive length and both block counts
are **derived** from the pair — so each is re-runnable in the suite rather than
recorded here. What is left is the SHA-256 alone, which has no published
counterpart because Old Faithful publishes no digest for either epoch, pinned by
a test that fails the day one appears.

**The bound on what the shipped artefacts prove, which is narrower than it
looks.** The reviewer cross-checked both against `epoch99-recon/` — the 2026-08-24
fetch itself — and found them byte-identical. That establishes **the shipment is
that fetch**. It does *not* establish that the 2026-08-24 fetch matches what
`files.old-faithful.net` serves today, and nothing short of re-fetching would. The
fetch date is therefore part of the claim, and the pins are `MEASURED_ARTIFACT_FACT`
about a copy taken on a day rather than statements about the publisher's current
state — the same distinction the 62.9 GB digest carries, one level down.

**The one classification worth arguing in prose, because a mapping cannot hold
the argument.** `source_commit` is `FORMAT_GUARANTEE`, and the reviewer's
question is whether it makes a world claim at all: the value is this project's
choice of which schema version to implement against, which pulls toward `POLICY`,
while what it asserts is publisher-established, which pulls toward the format
class. Both readings are available and neither is obviously wrong.

It is classified by what the field asserts rather than by how the value was
chosen, because the taxonomy classes claims. The claim is *the node shapes this
reader implements are the ones `ledger.ipldsch` declares at `a69a0d2e`*, and the
`wrong_breaks` axis settles it: being wrong about that misreads every conforming
archive, where a `POLICY` being wrong costs one run. Choosing a different commit
to pin would be a policy choice; being wrong about what the pinned one says is
not a policy failure at all.

What the field does **not** claim is that this archive was produced by that
commit's code. Old Faithful publishes no producer version per epoch and the
manifest carries none, so nothing here establishes it. That was the third
mislabel, and the class now says which of the two things is being claimed --
which is the question a later reader meeting a pinned commit hash labelled
`format_guarantee` will actually have.

**Two claims this entry used to make that were true and are now false**, corrected
rather than dropped: that no citation existed, and that nobody had held the
archive. The archive **was** held — downloaded in full and hashed. It has never
been fully *parsed*, which is a different claim and is [`L12`](#l12--the-single-pass-derivation-has-not-been-run-over-a-whole-archive).
Holding the two apart is the whole of item 4's correction to the README.

### L3 — The derivation rule is validated on two blocks; the flag that would say so is not

`validated_against_published_car: false`, recorded in the run's own trust chain,
and it must stay false. The flag is hardcoded in `CarBlockHeaderExtractor.__init__`
with no parameter to set it, and no gate reads it — `report.py` prints it. Setting
it true today would put a true statement about a procedure onto a false statement
about this build.

**What was established on 2026-08-24.** The node shape was measured against the
published archive and against the upstream schema, and a reader implementing it
reproduces three blockhashes that two archival RPC providers report for the same
slots ([`U13`](#u13--the-reader-refused-the-archives-own-sentinel-and-refused-it-twice),
[`U14`](#u14--the-node-shape-was-declared-and-the-declaration-matched-nothing),
[`U15`](#u15--the-block-node-does-not-contain-the-blocks-hash)).

**What was not.** Of those three, only two are blind. Slot 43,200,000's blockhash
was already in this repository before the derivation ran — the `U6` preflight
pinned that slot, and its answer is in
`live-runs/preflight-2026-08-22/evidence/shards/preflight-provider-a/raw/000009-provider-a-getBlock.json`
together with the `parentSlot`, `blockTime` and null `blockHeight` later reported
as matching. Slots 43,200,001 and 43,200,002 appear in no artifact predating
2026-08-24 and are genuine predictions. **The claim that survives is two blind
blocks and one confirmed against an answer already on disk**, out of 402,076,
consecutive, all inside the first 1,336 of the 196,980,689 sections, with no
block tested across any of the 29,924 skipped positions and none tested with
rewards actually present.

### L4 — The evidence manifest is unsigned

It detects damage, partial loss and naive editing. It does not detect an editor
who also recomputes the affected digest and rewrites the manifest. This is
asserted, not merely documented:
`tests/test_evidence.py::ClosedWorldManifestTests::test_a_recomputed_manifest_is_not_detected_and_this_is_documented`.

`replay` narrows it in practice (A1): a forger must also make the forged bytes
reproduce the conclusion.

### L5 — The null confirmation re-read is in-band

Same client, same endpoint, seconds later. It catches a transient miss. It
cannot catch an endpoint that *consistently* returns null for a slot it holds,
and no same-endpoint check could. Each finding's `inference` text says so.

### L6 — Replay does not re-read the archive

The anchor is rebuilt from the retained derived records, whose digest is
re-verified against the derivation record. The CAR-level trust steps are carried
over from the original run rather than re-established. Replay reports this in
its own notes (`tests/test_replay.py::ReproductionTests::test_the_replay_records_what_it_could_not_re_establish`).

### L7 — The error-code table is transcribed, not verified

`src/slot_audit/solana_codes.py` transcribes Solana's `RpcCustomError`; the
semantic classifications are this project's reading. Asserted by
`tests/test_classification.py::CodeSemanticsTableTests::test_the_table_states_that_it_is_unverified`.

**Narrowed on 2026-08-22, and deliberately not closed.** The preflight now
exists and has been run. Three codes were observed behaving as the table
declares, each against a named endpoint at a named version, and
`TABLE_PROVENANCE.verified_against_live_endpoint` remains `False` in the run's
own sealed output. That is acceptance criterion 3 of this section being kept
rather than quietly relaxed: two endpoints are not the protocol. The test above
still passes and is expected to keep passing.

### L8 — The instrument does not measure account state

**Scope, established by checking, not assumed.** The token-account
reconciliation was removed on 2026-08-23. It required one capability —
enumerate every token account of a mint, across all owners, as of an exact past
slot — and four vendors plus one non-RPC path were checked against primary
documentation before it was removed. `README.md`'s
`What this does not measure` section carries the table, every source URL, and
the two questions that came back **ND**.

The precise shape of the gap, which matters because the imprecise version is
false: **it is on the time axis, not the enumeration axis.** Helius enumerates a
mint's token accounts across all owners today and cannot pin a past slot;
Alchemy serves any single account at any slot since July 2025 and has no
mint-wide enumeration. Neither offers both in one query.

This closes what `L8` used to say — that the run needed a provider with
as-of-slot support — by removing the claim that needed it rather than by
acquiring one. What replaces it is narrower and true: this instrument measures
block presence and hash-link continuity, and says so where a reader meets it.

### L9 — The node version is recorded, not gated

A provider whose `getVersion` call fails leaves `ProviderCollection.version_text`
unset, and **no gate reads it**. That is deliberate: the node version is not a
measured claim of this instrument, and a run that could not obtain one should
not refuse to conclude over it.

What is not acceptable is leaving the hole unmarked. `summary.md` renders a
`Provider node versions` table that writes `not obtained` together with the
recorded `getVersion:` error, rather than an empty cell — a blank in a record
meant to be re-performed reads as data loss, while a named break is
attributable. Pinned by
`tests/test_epoch_audit.py::...::test_an_unobtained_node_version_is_named_rather_than_left_blank`,
which is mutation-checked: rendering a blank instead of `not obtained` kills it,
and so does dropping the reason.

Found by the bounded sweep that followed
[`U10`](#u10--a-control-covered-two-claims-only-one-was-written-down), as the one
candidate of that genus which survived tracing. `RequestStats.retries`
and `logical_calls` are ungated too and were deliberately left alone: retrying is
normal operation, not incompleteness.

### L10 — A run cannot be resumed, and `--resume` says so by failing

`solana-slot-audit audit --resume` exists, reaches `resume_for_run`, and the run
still cannot continue. Two refusals sit in the way, both correct in themselves:
a resumed run performs the negative controls again under
`<results-dir>/negative-controls`, which the first attempt already used and an
evidence store will not reopen; and behind that, giving the controls a fresh
directory exposes a second — the resumed run re-performs root-level artifacts
and compares their bytes, and a negative control's artifact is not byte-identical
between runs, so the store refuses the run as "not a continuation".

Neither refusal is wrong about what it refuses. Deciding which root work a
resumed run re-performs and which it adopts changes what that run claims about
its own evidence, and that was out of bounds for the change that found it.

**Operationally: a twenty-two-hour run that is interrupted must start over.**
The evidence it wrote is not lost — sealed shards verify on their own — but no
shipped command continues from them. Pinned by
`tests/test_epoch_cli.py::AuditResumeCommandTests::test_resuming_through_the_command_is_blocked_and_this_is_documented`,
which asserts the blockage and therefore turns red on the day resuming starts
working, which is the day this entry should be deleted.

### L11 — No boundary evidence exists for epoch 100

**Discharged on `continuity-and-boundary`, not yet merged.** `boundary_bundle_path`
is `packaged`, naming four nodes copied verbatim out of the published epoch-99
archive and shipped inside `slot_audit` rather than beside it — verified present
and findable by building a wheel, installing it into a clean virtualenv, and
walking the bundle from there with the source tree nowhere on the path. That
procedure proves the file ships; it does **not** prove the lookup is loader-aware,
because `pip` unpacks a wheel into a real directory where a filesystem-relative
lookup works just as well. Measured: both spellings walk from a clean virtualenv.
The difference only appears under a loader with no filesystem behind it, which is
`tests/test_boundary_walk.py::TheBundleIsFoundHoweverThePackageIsLoadedTests`. The run
does not read the file as a claim: it walks it from epoch 99's officially
published root, held in code so the bundle is never checked against itself, and
derives the hash from the block that walk reaches. The prohibition this entry
exists for is untouched — both audited providers answer with this value, and
`BOUNDARY_ORIGIN_AUDITED_PROVIDER` still refuses that origin by name. Pinned by
`tests/test_boundary_evidence.py::TheClaimDecidesWhetherTheBoundaryMayBeMissingTests`
and `tests/test_boundary_walk.py`.

**It was not a blind prediction**, and that is asserted rather than written:
[`U23`](#u23--the-boundary-bundle-was-locked-with-a-digest-nobody-publishes) and
`tests/test_published_archive.py::BlindnessOfTheOracleTests::test_the_boundary_hash_was_here_before_the_bundle_was_carved`.

The entry as it stood:

`boundary_bundle_path: null` in `config.epoch-100.yaml`. The mandatory gate
`boundary_parent_verified` therefore fails and an epoch-100 run concludes nothing,
however good the archive and the extractor are. The block at slot 43,199,999
belongs to epoch 99; its hash has to come from epoch 99's archive, or from a
sealed bundle that names that archive and its digest.

**It may not be obtained by asking a provider.** Both configured endpoints answer
with it, and both are the subject of the audit. That is the whole reason this is a
limit rather than a five-minute errand, and `BoundaryEvidence` refuses the origin
by name so the errand cannot be run by accident.

Pinned by
`tests/test_boundary_evidence.py::TheClaimDecidesWhetherTheBoundaryMayBeMissingTests`,
which asserts the shipped claim (a complete population, hash links over
`all_produced_blocks`) and the gate's mandatory status together, so narrowing one
and leaving the other cannot happen quietly in two commits. Delete this entry on
the day a bundle exists whose provenance traces to epoch 99's archive.

### L12 — The single-pass derivation has not been run over a whole archive

**DISCHARGED 2026-08-30 by the first real run. The heading is kept so the record
reads in the order it happened.**

The property this entry existed for — that a block's `Entry` nodes sit between the
previous block node and its own, so a one-slot buffer suffices and no index is
needed — had been executed over **three blocks of 402,076** and roughly 1,336 of
the archive's sections. A review measured that the two 268 MB tail recons
contained zero references to entry-buffer logic, so they were reachability
evidence and said nothing about ordering. Whether to buy a second sample with a
mid-file range fetch was weighed and declined, on the ground that the fetch bought
wall clock alone.

The run settled it over the whole 62.9 GB:

```
nodes                  196,980,689   all content-addressed, 0 non-DAG-CBOR, 0 unkinded
by_kind                transactions 85,985,993 · entries 110,592,602 · blocks 402,076
                       · subsets 17 · epoch 1
entries_buffered_peak  2,540
headers derived        402,076, matching the pinned produced_blocks exactly
```

**The assumption held everywhere and was never close to failing.** Peak buffering
was 2,540 entries against the 265 measured on the fixture — a larger number, and
still a few hundred kilobytes against an archive of 62.9 GB. The extrapolation
this entry called an extrapolation is now a census.

**Declining the range fetch was right, and is now provably right.** It would have
bought a second sampled region; the run measured every region as a side effect of
work that had to happen anyway. The general form is worth keeping: *a check whose
only product is confidence about a step you are about to take anyway is bought
more cheaply by taking the step.*

**What is NOT discharged.** `entries_buffered_peak` is a census of one archive by
one reader. It says the ordering holds for epoch 100 as Old Faithful published it;
it does not make the ordering a property of the format, which no specification
states and no producer guarantees. The class of that claim is unchanged --
`MEASURED_ARTIFACT_FACT`, now over one whole artefact instead of 0.00068% of it
-- 1,336 sections of 196,980,689. That percentage read 0.00075% when this entry
was first written, because it was divided by the 179,000,000 the same entry
corrects: `E22`'s exact shape, inside the paragraph fixing `E22`. A derived
figure carried forward without re-deriving after its input changed.

**The original entry, as it stood before the run:**

`entries_buffered_peak` is 265, measured over the 1,336 sections of
`tests/data/epoch-100-head.car`. The property that makes the derivation cheap —
that a block's `Entry` nodes sit between the previous block node and its own, so a
buffer of one slot's entries suffices and no index is needed — has been executed
over three blocks of 402,076 and roughly 1,336 of about 179,000,000 sections. It has not
been executed as a pass.

What bounds it is not the measurement but the refusal: a last entry that did not
precede its block is a `GroundTruthError` naming the buffering assumption, so a
violation stops the derivation rather than producing a wrong blockhash. The cost
claim is therefore an extrapolation and the correctness claim is not. Delete this
entry when a full derivation has been run and its census recorded.

**Narrowed on 2026-08-25, not lifted.** The review read the 268 MB tail of both
published archives and found the structure sound: 761,970 content-addressed
sections for epoch 100 and 809,002 for epoch 99, nothing undecodable, and every
block node named by a subset — see
[`U21`](#u21--ground-truth-was-whatever-block-shaped-bytes-the-file-contained).
That establishes what the archive *claims* about itself, over roughly half a
percent of it. It does not derive a single blockhash outside the 1,336-section
fixture, and the property this entry is about — that a block's entries always
precede it, so one slot's buffer suffices — is still executed over three blocks
of 402,076.

**How this entry will be deleted, and by what.** Not by a separate exercise. The
first real run that reaches a verified anchor discharges it, because
[`U20`](#u20--a-derivation-that-failed-left-no-record-of-having-failed) makes the
derivation retain its extraction census on every path, and that census carries
`entries_buffered_peak` over the whole archive rather than over 1,336 sections. A
standalone dry run was planned for this and is retired: since
[`U22`](#u22--the-cheapest-way-to-fail-was-the-last-thing-the-run-tried) a failing
anchor costs a real run exactly what the dry run cost and leaves a sealed record
the dry run would not.

**Could a published index have replaced the pass? Measured 2026-08-29, and the
first answer was wrong.** The cheap check was to ask whether Old Faithful ships a
ready-made epoch-100 index, since one that maps slot to CID would remove the
reason this entry exists. Four `.index` URLs returned 404 and the finding was
first written down as *no index is published*. That is not what was measured, and
it is false. `epoch-100-gsfa.index.tar.zstd` returns `200` at 1,778,742,084 bytes
and its first four bytes are `28 b5 2f fd`, the zstd magic — so an index **is**
published for this epoch. It is the get-signatures-for-address index, which
answers a question this instrument does not ask.

What was actually measured is narrower and holds: at the nine names probed, the
three index kinds that would help — `cid-to-offset-and-size`, `slot-to-cid`,
`sig-to-cid` — are absent, each 404 carrying the storage backend's
`{"code": "not_found"}` body rather than a soft error page. The probe was
calibrated in the same run: `metadata.yaml`, `100.slots.txt` and `epoch-100.car`
all returned `200`, so the 404s distinguish an absent file from an unreachable
host. All of it is `MEASURED_ARTIFACT_FACT` about those URLs on that date, and
the negative is [`P11`](#p11--nothing-measured-and-nothing-found-are-the-same-bytes)
once more: an index that is not published and an index at a name nobody guessed
return the same 404. Nine names is not the name space. The entry stands because
no *useful* index was found, which is a weaker sentence than the one first
written and is the one the evidence supports.

One thing fell out of the calibration. `epoch-100.car` answered `HEAD` with
`content-length: 62937661471`, which is `EPOCH_100_ARCHIVE_BYTES` to the byte —
a figure this repository derives by arithmetic over `metadata.yaml`'s piece
sizes, not one the publisher states in the manifest. The publisher does state it,
in a response header, and the two agree. That does not reclassify the constant:
it is still `DERIVED_FROM_PUBLISHED`, because the derivation is what the code
does and a header read on one day is not a shipped artefact. It is corroboration
of the arithmetic by a route that does not share its inputs.

### L13 — A boundary bundle's artifact root is recorded, not walked

**Reworded on 2026-08-25, and the new form is the one with a discharge
condition.** It read "the artifact digest is recorded, not verified", which named
something unachievable: the digest was of an archive nobody publishes a digest
for and nobody has hashed, and the archive is not present when a bundle is read,
so nothing could ever have recomputed it. See
[`U23`](#u23--the-boundary-bundle-was-locked-with-a-digest-nobody-publishes).

`BoundaryEvidence.artifact_root_cid` is required and is the officially published
root of the preceding epoch's archive. Nothing walks from it. The loader checks
that the value is a CID this reader could verify a node against; it does not
follow a single link, so a bundle passes by declaring a root it never traversed.

**Discharged on `continuity-and-boundary`, not yet merged, and by two walks
rather than one.** This entry is worded over every pinned root, so a bundle-scoped
discharge would not have earned it: the epoch-100 archive has a root too, and it
is the one a real run rests on. Both are now walked, and the citations have to
name both or the limit reads as discharged by the smaller of them.

- **The archive's root**, in `8e2af5c`. `car_root_reachability` records which
  subsets an epoch node names, which blocks a subset names, and which block nodes
  produced a header, then holds the sets against each other after the pass, both
  directions failing. That is a walk. It performs it as one pass and a set
  comparison rather than by following links as it goes, which that commit records
  as a deliberate trade against reading 62.9 GB twice.
- **The bundle's root**, here. `walk_boundary_bundle` follows the externally
  pinned root to the Epoch node, to a Subset that node *names*, to a Block that
  subset names, to `entries[-1]`, and derives the blockhash from those 32 bytes.
  Membership in the link array, not presence in the file. Then one further step
  the path itself cannot supply: every node in the artifact must be on that path,
  because a genuine foreign block added alongside the real one passes all seven
  link checks and still leaves a bundle establishing a path plus something else.
  Measured doing exactly that before the step existed.

Verify: `tests/test_boundary_walk.py` (eight tests), whose three controls fail at
three different points — a block replaced, so the walk cannot complete; a block
added, so the walk completes and the artifact is refused anyway; and a declared
root that is not the pinned one, in two variants. Each asserts both halves: that
the fault is refused, and that removing it lets the same bytes walk, so a control
cannot pass because of something introduced while building it.

The old wording's remaining half is unchanged and still true:

a bundle establishes **who claims the boundary hash, from what, and with which
extractor**, and it does not establish that the artifact exists or that the hash
was derived from it. A bundle asserting a hash with an invented root passes
`boundary_parent_verified`; the wrong hash is then caught at the first link
against a provider's answer, but only where a provider answers that slot. Nothing
in this repository may describe a boundary bundle as verified against a real
artifact until the code walks that artifact and derives the hash from it.

Pinned by `tests/test_boundary_evidence.py::SealedBundleTests`, which asserts the
fields and never the artifact.

**One hazard, stated because the value is in this repository.** The blockhash two
providers give for slot 43,199,999 appears here defensively:
[`U11`](#u11--the-archive-was-required-to-contain-a-block-from-the-epoch-before-it)
quotes it to say why it may not be used, and
`tests/test_published_archive.py::test_the_first_block_has_no_previous_blockhash_in_this_archive`
asserts it does **not** appear in any derived header. Neither is a source. A bundle
built by copying it out of either would carry an origin of `sealed_bundle`, an
artifact name for a file nobody read and a published root for an archive nobody
opened, and — because of this entry's own limit — would pass. That is the shape of the mistake this limit
exists to make visible, and until the digest is recomputed the only thing standing
against it is that somebody would have to write the false provenance by hand.


### L14 — The chronology covers merges, not every commit on `main`

**A scope statement rather than a defect**, recorded so that what the chronology
does *not* claim is written down instead of inferred. Settled between author and
reviewer before the seven-branch merge round and adopted as the rule:

> Every merge on `main` is cited by a chronology row, and every citing row cites a
> review. **Direct commits to `main` are out of scope of the chronology and are
> counted as a stated exemption, not rowed.**

**The count is the whole of the mechanism.** A list would be a second record to
drift; a count is one number anybody can reproduce:

```
git log main --first-parent --no-merges --format="%H %ad" --date=short \
  | awk '$2 >= "2026-08-22"' | wc -l
```

2026-08-22 is the date of the first cited merge, so the window starts where the
convention does. **The count is 8 before this round's housekeeping commit and 9
after it** — that commit is itself a direct commit and takes its own place in the
number, which is what makes the exemption visible rather than silent.

**Two facts about those eight that a reader should not have to discover.**
`45f7485` is simultaneously `main`'s tip before this round, one of the eight, and
**the base every one of the seven branches is built on** — so the exemption is
structural rather than historical, and merging a reviewed stack does not change
that its floor was never reviewed. And `8f35977`, cited elsewhere as the precedent
for committing directly to `REVIEW-LOG` on `main`, is itself one of the eight: the
precedent is an instance of the category it licenses.

**What this entry does not license.** It is a statement about the chronology's
coverage, not a permission. A direct commit that changes `src/` is still work that
reached `main` without review, and the count is where that is visible. The entry
exists so a reader asking "does this table cover everything on `main`" gets *no*,
with a number, rather than a table that looks complete.

**Discharge condition.** This entry is deleted the day the chronology covers every
commit — which would require rows for the eight, and those rows would need reviews
that were never written. It is more likely to be superseded than discharged, and
saying so is more honest than leaving it open-ended.

---

### L15 — The enumeration must never compute a cross-provider coverage union

**Not a limit of the instrument but a constraint on what may be built**, recorded
here because until `enumeration-claim` it had no carrier in this repository at
all. Stated by the operator when the enumeration design was settled:

> 公共 RPC 可以做第三方小量 corroboration，但不能拿它補 QuickNode 沒問的 slots，
> 然後把混合結果算成 QuickNode。那會洗掉 provider identity。

A public endpoint may corroborate a small sample as a third party. It may **not**
answer for positions an audited provider did not, with the union then reported as
that provider's coverage.

**The claim it would break is the whole claim.** This audit asserts what *named*
providers reported. A mixed result filed under one of them is not a rounding of
that assertion; it is a false statement about that provider.

**It would be violated helpfully**, which is why intent is not enough. Covering
432,000 positions takes about 72,000 `getBlocks` calls at the narrower endpoint's
ceiling of six, against 87 at the wider one's five thousand, and any rate-limited
or failed batch leaves a hole. Patching that hole from a public endpoint makes
coverage read complete; the alternative is a run reporting an incomplete
enumeration after two hours of spending. From inside the run, diligence and
laundering look identical. The instrument therefore has to decide once, in
advance, somewhere that cannot be talked out of it at hour two.

**The design rule is stronger than "do not mix": never compute a
**cross-provider** coverage union at all.** Each provider's coverage is its own
claim with its own denominator. Corroboration is a separate record that can never
raise a coverage figure. *If the enumeration ever needs a cross-provider union to
state its result, the result is stated wrong.*

**"Cross-provider" is load-bearing and is not a hedge.** One union must exist, and
it is not written yet because the enumeration loop is not written yet: a single
provider's own requested ranges, unioned, must tile all 432,000 scheduled
positions exactly — no gap, no overlap, nothing out of range. That is a
*per-provider* union and it is required, not tolerated. An earlier phrasing of
this entry said "never compute a coverage union at all", which reads against it.

The order is what makes that dangerous rather than untidy. By the time anyone
writes the tiling assertion this entry will be older, committed and quoted, and a
rule that predates the code it appears to forbid wins arguments it should lose.
The natural resolution — drop the tiling check for compliance — would delete the
only control against the failure below.

**Structurally this is [`P11`](#p11--nothing-measured-and-nothing-found-are-the-same-bytes)
again**, which is what makes it designable rather than merely forbidden: a position
filled from elsewhere and a position that was never missing are the same bytes in
a coverage record, unless the record carries per-provider provenance. It settles
`P11`'s largest outstanding application at the same time — "no enumeration
findings" is meaningful only against a stated per-provider denominator. Zero
findings over 432,000 positions and zero findings over 431,600 with 400 unanswered
are the same sentence and different audits, and the sealed artifact has to make
them different bytes.

**Agreement may be combined across providers; coverage may not.** The naive
statement of the rule — every coverage metric is provider-prefixed — goes red, and
why it goes red is the distinction the entry turns on. Five keys are unprefixed
and correctly so: `combined_inference_agreement`, `combined_inference_numerator`,
`combined_inference_denominator`, `denominator_policy` and
`minimum_provider_agreement`. Combining *agreement* is what a two-provider audit
is for — "do these two independently say the same thing" has no per-provider
answer. Combining *coverage* answers a different question, "how much of the epoch
was examined", and a union there attributes one provider's answers to another.

**A cross-provider denominator already exists**, which is where the enumeration
will be tempted to launder rather than at any new key.
`combined_inference_denominator` comes from `combined_agreement` and is governed by
a declared `denominator_policy`. When enumeration coverage lands, "over how many
positions did we combine" is the question that key already answers, so a coverage
figure fed into it without per-provider decomposition would appear wearing an
existing key's name and an existing policy's authority. That is the least visible
place this defect could surface, and therefore the first place to design against
rather than the last.

Today the combined inference is safe by construction: a position counts as
`ABSENT` only when **every** provider covered it (`all_covered`), so no provider's
silence is filled by another's answer. That property is currently a consequence of
how the loop is written and not something asserted; asserting it is this branch's
work.

**There is a sixth producer of "the enumeration did not cover the epoch", and it
is categorically unlike the other five.** The `P12` mapping for this branch is
gap, overlap, out-of-range position, failed batch, provider hole — five guards
converging on one observable. The sixth is **a chunking bug in this tool**.

The two audited endpoints have incompatible ceilings: one accepts six positions
per `getBlocks`, the other five thousand. Their batch boundaries never align, so a
systematic off-by-one at a batch edge in one provider's chunking produces
*scattered single-position disagreements* rather than a clean contiguous block —
which is precisely what a provider hole looks like. The tool would report a
divergence, cite evidence for it, and seal a finding accusing a provider of a
defect the tool has.

**That is the worst failure this instrument can produce.** Every other guard
failing yields a refusal or an indeterminate — the run says less than it wanted
to. This one yields a *false finding that looks well-evidenced*, which is the only
outcome that damages someone other than the operator. It is also the only one of
the six that is not a fact about the world: the other five are things that
happened to a run, and this one is a thing wrong with the reader.

So it needs a control that runs **before any divergence is interpreted**, and the
control is the per-provider tiling assertion — each provider's own requested
ranges checked against the *scheduled set*, never against the other provider.
Checking one provider's coverage against the other's would fold the sixth cause
into the fifth, which is the confusion the whole entry exists to prevent.

**First carrier, on `enumeration-claim`, unreviewed.** `ProviderCollection` refuses
at construction to hold a `RangeResponse` another endpoint answered, so a patched
hole cannot be filed under the audited provider even by accident. Every
`RangeResponse` already named its answerer, so the check costs nothing; what it
closes is the gap between intending not to mix and being unable to. Pinned by
`tests/test_provider_identity.py`, including the case that keeps it honest in the
other direction: a provider's *own* failed batch is not a foreign answer, because
a rule that discarded those would push a run toward hiding its own gaps. The union
clause is pinned there too, correctly scoped: no metric key naming coverage exists
without a provider prefix, `provider_coverage` holds exactly one entry per
resolved provider, and the five unprefixed combined keys are enumerated by name so
that a sixth is a decision rather than a drift.

**A separate type is a label until something checks it.** `classify_epoch` is
annotated `Sequence[ProviderCollection]`, and Python enforces that at no point.
Everything the classifier needs from an element is `provider` and `state_at`, so
any object with those two participates fully — measured, not reasoned: a
third-party record for `api.mainnet-beta.solana.com` was accepted, credited with
32 covered positions in `provider_coverage`, and drove every position to `EXISTS`.
Giving the corroboration record its own class and withholding `covers()` would
therefore be the fourth label on a ledger where every label has been bypassed and
every refusal has held. `classify_epoch` now refuses a non-`ProviderCollection` at
the point the union is actually formed.

**The corroboration record.** A third party's sample, from an endpoint nobody is
auditing, recorded so a reader can see whether someone outside the audited set
agreed at those positions. It is evidence about a *finding*, never about
*coverage*, and the sealed payload says so in a field rather than only in prose.

The separation is enforced in three places, because a distinct class with no
`covers()` is a **label** and this log's ledger says every label has been bypassed
while every refusal has held. `classify_epoch` refuses anything that is not a
`ProviderCollection`, at the point the union is formed — the refusal that already
caught a duck-typed record being credited with 32 covered positions.
`__post_init__` refuses an endpoint under audit *by name and by fingerprint*,
since two names for one endpoint is the same defect and harder to see. And the
property itself is asserted: **every coverage figure a run seals is byte-identical
with and without a record**, over gate metrics, the per-provider denominators and
the tally.

**That third assertion was vacuous when first written, and this entry called it
the strong one.** The test constructed a record, passed it to nothing, and
compared two identical runs — asserting only that the orchestrator is
deterministic. This entry claimed "the sealed payload says so in a field" while
no payload sealed anything: `CorroborationRecord` appeared nowhere in `src/`
outside its own definition. The test and this text asserted an integration that
did not exist, and the author had pointed the reviewer at that assertion as the
record's strongest, which is the worse half of it.

The fix was to make the property **exercisable** rather than to relabel the test.
`run_epoch_audit` accepts records, carries them on `AuditRun`, and seals them in
the payload beside the providers — reaching `classify_epoch` never, and no
coverage figure ever. Verified by severing the seal in a copied tree: the test
fails, where before it passed against a run compared to itself.

What it proves is bounded, and the docstring now says so: the path that exists
does not move a coverage figure. No assertion can prove that of a path not yet
written.

**The control for that assertion failed first, and the reason is the entry's own
subject one layer down.** It reached for a dropped slot, and a dropped slot moves
no coverage figure: a provider answering `absent` has *answered*. Moving one takes
an **uncovered** position, a batch that never returns. That is the
answered-versus-asked distinction this whole entry rests on, missed in the control
written to test it — *the lever you reach for first is shaped by what you are
testing, not by what would move it.*

**Open until the enumeration itself exists.** The refusals cover assembly,
classification and corroboration; the tiling assertion and the denominator are
built. What is not built is a run that fetches a corroborating sample, because
that is live-run work and not a branch's to do.

---

---


### L16 — The reason cell of the same table takes arbitrary endpoint text

`transport.py` builds `error_message = str(rpc_error.get("message", "RPC error"))`
— the endpoint's own JSON-RPC error message, `str()`, no shape check, the identical
idiom `U24` closed on the version. It reaches `audit.py`'s
`errors.append(f"getVersion: {...}")` and from there the *Why not* cell of the
provider table. An endpoint failing `getVersion` with a message carrying pipes and
a newline forges a whole provider row, version included — verified by the reviewer
by execution.

**And `U25`'s fix makes this path more travelled, not less.** Every refused version
now routes into exactly the branch that renders this cell. A safety fix that
increases traffic through an unfixed path beside it is worth naming as a shape: the
fix is still right, and it changes where the remaining risk sits.

**Closed on the same branch, round 2, by operator ruling.** Neutralised rather than
refused: escaped for the structural characters a cell reader honours, unprintables
folded to spaces, and capped in length. The evidence survives; the forgery does not.
**Round 3 extended it to `[` and `<`, and the omission was never a decision.** The
report is Markdown, so "structure" is enumerated in Markdown's terms: a newline
ends a row, a pipe ends a cell, a backtick closes the code span, `[` opens a link,
and `<` opens raw HTML wherever the document is rendered as HTML. The last two
passed through untouched while both were named hostile four lines apart in the
`HOSTILE` dictionary of the test file covering this feature — so the repository
refused a link in the *version* cell and printed it in the cell beside it. **The
branch's own thesis failing inside a single feature**: a rule enforced on one of
two paths, where the two paths are two cells of one table.

A *strengthening* mutation adding the neutralisation had survived the whole suite,
which is the signal that separates a behaviour that was weighed and permitted from
one that was never considered. This was the second kind. Shipping the extension
without an assertion would have left the new behaviour exactly as unpinned as the
old, so the reverse mutation — the strengthening applied backwards, both escapes
removed — is now killed by an integration test.

**Asserted through the pipeline and as UNESCAPED occurrences, both deliberately.**
A unit call on the neutraliser is what the version cell already had while the
collection pass was unguarded: a predicate passing says nothing about whether
anything calls it. And `](` survives every candidate neutralisation — escaping to
`\[` leaves it, substituting `(` for `[` leaves it too — so a substring test would
have measured the raw text rather than what a renderer does. What the guard claims
is that nothing remains able to *open* anything.

**Round 4 replaced the detector, because the detector could not see the property
the code had just been given.** `report.py` claims the backslash replacement must
run first — a supplied `\|` becomes `\\\|` and not `\\|`, so reversing those two
lines is itself a break-out. The claim is true and **no test could see it**:
reversing the order survived all 744.

The cause was not a missing test but the detector inside the tests that existed.
All three assertions used `(?<!\\)`, a one-character lookbehind, which asks
whether the previous character is a backslash where the question is whether the
backslash **run is odd**. An even run is a sequence of escaped backslashes and the
character after it is live. On both orderings the character before the pipe is a
backslash, so the lookbehind said "escaped" for both — including the one a renderer
splits. **The guard was accidentally right and blind exactly where the code goes
wrong**: this branch's own thesis, now one level below the source, in the
instrument doing the checking.

A parity-aware `unescaped()` replaces it, shared by all three assertions, and the
reversed order now dies. Before shipping it, it was diffed against an independent
left-to-right escape-state walker sharing no machinery with it, over 10,922
comparisons on generated backslash-and-pipe strings: zero disagreements.

**And the truncation marker moved inside the escaping.** `" [truncated]"` was
appended *after* escaping, so a cell over the limit ended in a live `[` — with the
endpoint choosing whether that fired, by sending more than the limit. Not
exploitable, since nothing defines a `[truncated]` reference, but the per-cell
invariant the tests assert was false on input the audited party controls.

An executed ghost-provider payload stays inside one cell, and the assertion
counts cells split on **unescaped** pipes — a first version split on every pipe and
reported five cells where the rendered table has three, because `\|` is an escaped
pipe a renderer shows as a literal. The guard defends the rendered table, so the
assertion had to agree with the renderer rather than with the raw text.

### L17 — A daily quota is retried as though it were transient, and it cost the run

`transport.py` treats HTTP 429 as retryable alongside 5xx. That is right for a
*per-second* rate limit and wrong for a *daily* one, and the instrument cannot
tell them apart because it reads only the status.

Measured on the first real run:

```
provider-b calls   138,007
  HTTP 429          88,008    of which 88,004 carry "daily request limit reached -
                              upgrade your account…" and 4 carry only the status,
                              with no RPC error in the body
  HTTP 200          49,999
first 429           12:23:54Z — 20 minutes in, at call 12,269 of a planned 72,000
```

Four of the 88,008 establish only *429*. For those the evidence does not say "not
today" -- and the distinction is this entry's own subject, because a status with no
body is exactly the case where the instrument cannot tell a daily limit from a
transient one. They are counted apart rather than rounded in.

**The endpoint said it was finished for the day, and the instrument argued with it
for nine and a half hours.** 88,008 of 138,007 calls were re-asking a question
already answered "not today". Collection ran 12:03 to 22:01 and covered about
300,000 of 432,000 positions; the rest were never answered at all.

**This is what made provider B look like a divergence and it is not one.** The
run's own counters read `produced=279,930, omitted=152,070` against ground truth's
`402,076 / 29,924`, which reads as 122,146 positions where a provider denies a
block the archive holds. It is nothing of the kind: those positions were never
asked, because the quota was gone. A count of "omitted" that folds *denied* into
*never answered* is `P11` again — nothing measured and nothing found are the same
bytes — and it is the reason the enumeration was designed to carry per-provider,
per-position provenance rather than a coverage figure.

**THE CAUSE HAS TWO HALVES AND THIS ENTRY FIRST NAMED ONLY ONE.** The retry
policy is a defect and it is real. It is not why the quota was reached. Measured
from the retained parameters of every call:

```
             calls    distinct ranges   retries   width   union covered   tiles
provider-a     103                 87        16   5,000*        432,000    YES
provider-b  138,007             72,000    66,007       6         432,000    YES

* provider A's 87 windows are 86 of width 5,000 and one of 2,000 -- the remainder
  that makes 432,000. Stated because the two rows invite the same multiplication
  and only one survives it: 72,000 x 6 is exactly the epoch, where 87 x 5,000
  overshoots by 3,000. A modal width in a column a reader will multiply is a trap
  the reader falls into, not the writer.
```

**The same epoch and the same 432,000 positions, at 828 times the distinct-call
count.** Provider A's `produced` matched the pinned 402,076 exactly, in twelve
seconds.

**The chunking half stands on distinct calls alone, and needs no other figure:**

```
a six-wide window needs        72,000 calls to tile the epoch
a five-thousand-wide one needs     87
the quota expired at call      12,269
```

So a run configured six-wide **cannot fit the vendor's daily allowance whatever
the retry policy does**. It stops at 12,269 of 72,000 — about 17% of the epoch —
with zero retries. A 429-terminality rule stops the nine hours of arguing; it does
not stop the quota being reached, and it cannot, because the quota is reached by
the calls the configuration requires.

**An earlier draft explained the excess as misalignment, and that was exactly
backwards.** It said the six-wide window "cannot align with runs of produced slots,
so it re-asks across boundaries". Measured: `72,000 × 6 = 432,000` exactly, zero
overlaps and zero gaps — **the tiling is perfect**, and the entire excess is
retries: `828,042 − 432,000 = 396,042 = 66,007 × 6`. Every excess position is a
re-request. The paragraph exists to separate the two halves of the cause, and its
evidence sentence handed the retry half's numbers to the chunking half.

**The instrument would have said so.** `enumeration_tiling` is a shipped gate
asserting that a provider's requested ranges tile the epoch exactly, and both
providers pass it. The draft asserted a misalignment the run's own gate is built to
detect and did not find -- a claim contradicted by evidence already sealed in the
same directory.

So the deferral is narrower than it looked when written: the fix is not merely
unscoped, **it is not yet fully identified**, and scoping the retry half while the
chunking half is unrecorded would decide by omission which of the two gets fixed.
The chunking half is recorded here for that reason and is not scoped either.

**Not fixed here, and the deferral is a recorded decision rather than an
oversight.** The fix is a distinction the code does not currently draw: a 429
whose body names a daily or monthly limit is terminal for the run, and the
provider's coverage should close as *incomplete* immediately rather than after
88,008 retries.

**The operator deferred it at the pause that closes this engagement, leaving it
unscoped on purpose.** The reason is the shape of the fix rather than its size:
distinguishing a daily limit from a per-second one means reading a vendor's error
prose to decide retry policy, and `solana_codes` exists precisely to keep that
coupling explicit and argued rather than incidental. A fix taken in a hurry here
would put vendor strings in the retry path, which is the thing the module was
built to prevent.

So this is written down as open, with its cost measured -- **nine hours and
thirty-seven minutes of wall clock**, 12:23:54Z to 22:01:18Z -- so that whoever
scopes it is choosing between a known cost and a known coupling, and not
discovering either.

**Not "the rehearsal's whole provider budget", which an earlier draft of this
sentence claimed and which is false.** `scope.json` sets
`max_requests_per_provider: 500000`; provider B made 138,008 requests, 27.6% of it,
and the word *budget* appears zero times in the run log. **The instrument's budget
gate never fired.** What was exhausted was the VENDOR's daily quota -- a different
object, and merging the two is exactly what
[`L18`](#l18--the-instrument-runs-three-phases-and-every-estimate-described-two)
separates, since its subject is a budget gate that failed to bound a run it never
stopped.

### L18 — The instrument runs three phases and every estimate described two

`L2`'s discussion sized a run as "anchor (about 1.55 hours, is the file sound),
collection (2 hours, and the first step that spends provider budget)". The real
run has a third phase between them and it is the longest:

```
anchor    08:54 → 12:03    3h 09m    digest and parse
collect   12:03 → 22:01    9h 58m    existence, both providers
hash-link 23:48 → halted   ~22h projected at 303 slots/min for 402,076 slots
```

The third phase fetches each produced block to check its hash link against the
anchor. **It was in no estimate, so its roughly 400,000 further provider calls
passed no budget gate** — the run reached them by falling through the phase that
had one. A budget gate on collection alone does not bound a run that spends after
collection.

### L19 — The two phases that take hours emit no progress

The anchor emits `anchor_digesting` every gigabyte and `anchor_parsing` every
million sections. Collection emits **two lines per provider**: started, completed.
Provider B's ran for nine hours and fifty-eight minutes between them.

So the only way to know a nine-hour phase was alive was to count files on disk,
and the only way to know it was *making progress* was to count them twice. The
hash-link phase is better -- one line per sealed shard, every sixteen minutes --
but that is still the first heartbeat arriving fifteen minutes in.

**The cost is not comfort.** It is that a phase which cannot report cannot be
judged: nothing distinguished "provider B is working through 72,000 calls" from
"provider B has been rate-limited since minute 20 and is retrying", and the
second was true from 12:23 onwards. `L19` and `L17` are one incident seen from
two sides.

### L20 — `classify_epoch` is quadratic in positions × ranges

Not observed in any fixture, because the fixtures are small. Named here from the
run's shape so the next reader is not surprised by it, and left unmeasured rather
than described as measured: the run was halted before classification, so what
this entry records is a reading of the code and not a timing.

## 4. Findings assessed and deferred

Raised in review, not built. Recorded so the reasoning is inspectable.

| # | Finding | Why deferred |
| --- | --- | --- |
| Anchor bundle | Derive the anchor once into a cacheable, sealed bundle so `audit` consumes the bundle rather than the archive | Depends on L2. Caching an anchor that cannot currently conclude buys nothing |
| Summary as a pure function | Seal only `result.json`; define `summary.md` as `render(result.json)` and have `verify-evidence` re-render and diff | Cleaner than the current sealing, but would redo the just-verified F5 fix. The `.get()`-chain fragility it also names is a real separate defect and is **not fixed** |
| Live preflight | A fourth control that probes real endpoints for the behaviours `confirms_absence` assumes, and gates on the result | **Built and run.** Merged `b1738b1`; first live run 2026-08-22. Assessed against its own criteria below |
| The fixture epoch's shape is asserted by presence, not membership | `tests/test_reachability.py::test_the_fixture_epoch_is_two_subsets_deep` counts node kinds present in the archive — one epoch, two subsets, one block per header — and never asserts that the epoch node *names* the subsets. An epoch linked straight to blocks with the subset nodes still emitted passes all three counts, which is the pre-`2b` shape [`U21`](#u21--ground-truth-was-whatever-block-shaped-bytes-the-file-contained) exists to refuse. | **Owed, non-blocking.** Found by the reviewer at `8e2af5c` and recorded in [`REVIEW-VERDICTS.md`](REVIEW-VERDICTS.md). One assertion fixes it: decode the epoch node and require its link list to contain the two subset CIDs — membership, which is what `_reachability_failure` enforces on the real archive. Not written on a reviewed tip. **The route to it is the reusable part:** the mutation severing the subset layer killed 101 tests across eleven files and *zero* in `test_reachability.py`, while the milder mutation killed nine there. A severer mutation killing fewer of the tests that own the property is the signal; the module whose name matches the defect is the one to check first, not last.  **DISCHARGED on `pay-the-recorded-debts`, `3e8c20d`.** The epoch node's link list is now asserted EQUAL to the archive's subset CIDs -- equality rather than containment, because containment passes for an epoch that names its subsets and links blocks directly beside them. `f01`, severing the fixture's subset layer, kills 174 nodes. |
| A 5xx carrying an undecodable body is retried | `transport.py`'s response branch changed behaviour on `transport-and-provider-capabilities`: a 5xx carrying a non-JSON body is now retryable and was not, because the old `if error_message is None:` guard let "response body is not valid JSON" short-circuit the status branch. The change is correct and no test covers it — a 5xx whose body does not decode is not exercised anywhere, so the behaviour is right by construction rather than by check. | **Owed, not deferred.** Found by the reviewer at branch 1's tip and recorded in [`REVIEW-VERDICTS.md`](REVIEW-VERDICTS.md) as non-blocking, on the reasoning that the artifact is right and only unable to say why. It is a merge-message sentence rather than a commit because writing the test on an accepted branch would move a reviewed tip. It is written the first time `transport.py` is opened for another reason, and until then this row is what stands between the behaviour and nobody knowing it was chosen. **The row is named by what the test asserts, not by what it is owed for** — "a 5xx carrying an undecodable body is retried" is writable by someone who never read the exchange that produced it, where "a test for the unstated change" is a row nobody can act on in six months.  **DISCHARGED on `pay-the-recorded-debts`, `d4cbe58`.** Three tests, and the 200 control is the load-bearing one: without it, "anything undecodable is retried" explains the 5xx result equally well. `d01` and `d02` move in opposite directions and each dies to exactly one of the pair. Needed a new `RawBodyTransport`, since `ScriptedStatusTransport` JSON-encodes whatever it is given and so cannot express a body that fails to decode. |
| One sha256-hex predicate | The "64 lowercase hex characters" test is hand-written in five places and has drifted into three contracts. Measured, not read: `config.py` accepts uppercase and silently lowercases it while its message says lowercase, and its length comes from a pydantic `Field` rather than the validator that names it; `EpochGroundTruthSpec` checks the length and not the character set, so `dataclasses.replace(EPOCH_100_GROUND_TRUTH, car_sha256="z"*64)` builds a spec; the two `evidence.py` sites and the one added on `the-lock-on-a-car-is-its-root-cid` check both. Both incomplete guards fail safe today — a bad `car_sha256` from configuration is compared against the pinned constant, and a non-hex spec digest can never equal a real one | **Deferred, deliberately.** Not a redundant-guard defect: these five validate five different fields, each one killable, and removing any is observable. It is one predicate written five times, whose detector is a grep before writing rather than a mutation sweep. It is also the demonstrated cost of `U23`'s `w02` lesson, and `w05` is its fifth instance — the shape assertion went missing precisely because making a field optional meant hand-rolling the predicate once more. Not fixed on the boundary branch: a shared predicate touches `config.py`, `groundtruth.py` and `evidence.py`, and a cross-cutting refactor inside a branch about one subject is how a reviewable stack stops being reviewable. Queued for after `continuity-and-boundary`, or folded into the constants branch, where "a guard whose message claims more than it checks" is the same disease at full size  **DISCHARGED on `pay-the-recorded-debts`, `15a8bfe`, as a decision rather than a merge.** One `is_sha256_hex` in `evidence.py`; contract is length AND character set, case policy REJECT. The reviewer's measurement is what set the scope: one name over two contracts, so consolidating silently would have picked whichever site was copied. `e03` -- restoring `.strip().lower()` -- survived the first sweep and passed the whole suite, which is the finding: the case policy was the half that needed deciding and the half nothing tested. **User-visible:** an uppercase or whitespace-padded digest in `.env` now fails at load instead of being silently corrected. **Three corrections, carried together at the merge because they share one root.** (a) The commit's table row reads "63 chars = accept" for `config.validate_digest`; that is the validator called in isolation and it is FALSE about the model, which refused a short digest through `Field(min_length=64, max_length=64)`. The precise defect was never a missing length check -- it was a length enforced somewhere other than the code whose error message named it. (b) "Five places, three contracts" is six and four; see `U23`. (c) The guard proposed against a seventh copy -- asserting the literal `0123456789abcdef` appears once in `src/` -- was measured and would ship GREEN today while the divergent sixth sits three files away, because it scans spellings rather than fields. The root of all three: nobody counted the population, and three documents inherited one number from an owed row written before the branch existed. |

**Two decisions taken at branch 6's merge, recorded because a decision not to
act is as much a decision as acting.**

**The digest-field guard is adopted in its trust-boundary form, on its own
branch, AFTER the first real run.** The version first proposed scanned for the
*spelling* `0123456789abcdef` and would have shipped green while
`progress.py`'s regex sat three files away — a guard that reads as coverage,
which is worse than none. The replacement enumerates the digest-bearing **fields**
and requires each to validate or to be exempted with a stated reason, which is
exact because a field is in the list or it is not. But the survey that fixed the
design also sized it: **5 call sites validate today and roughly 25 distinct
digest-bearing names exist**, so the guard is not a small addition to a settled
consolidation — it opens about twenty fields nobody has decided about. And the
discriminator is not the field's name but whether the value **crosses a trust
boundary**: `car_sha256` arrives from configuration and a replayed
`endpoint_fingerprint` from a sealed record, while `source_tree_sha256` computed
two lines above its use does not, and an exemption map full of "computed here"
would be twenty rows of ceremony hiding the two that matter. Scheduled after the
first real run so it is designed against fields the run has actually exercised.

**The mid-file range fetch before the rehearsal is SKIPPED, and the reasoning is
recorded so nobody later finds an unmeasured assumption with no trace of anyone
having weighed it.** Block-local ordering is exercised over three blocks of
402,076 — [`L12`](#l12--the-single-pass-derivation-has-not-been-run-over-a-whole-archive)
states this and a review measured it, finding zero references to entry-buffer
logic in either tail recon, so the two 268 MB windows say nothing about ordering.
A range fetch would therefore be the **second** region where ordering is
exercised rather than the third. What decided it against was scoping its value
honestly: an ordering violation raises a `GroundTruthError` naming the
assumption, the slot, the block and the entry CID, so a failing run returns a
**located defect** rather than an opaque refusal. The fetch buys wall clock and
nothing else — not the diagnosis, and not a better one. Against roughly 31
minutes of download plus up to 1.55 hours of anchor whose loss is recoverable as
information, the operator declined it.

### Acceptance criteria for the live preflight

Written before the work starts, which is the whole of their value. Criteria
written afterwards are not criteria; they are a description of whatever got
built. That is the shape of `F2` — reconciling a figure against a file you
already hold inverts the check rather than satisfying it.

1. **Probe responses are evidence, not log lines.** Every observation the
   preflight makes enters the same evidence store under the same discipline as
   an audit run: raw bytes retained, hashed, manifested, endpoint recorded as a
   fingerprint and never as a URL.
2. **Behaviour outside the code table fails closed.** An observed response the
   table does not describe blocks the conclusion. It is not recorded as a
   warning and carried past.
3. **The provenance upgrade is scoped to what was probed.** `solana_codes` may
   move from "transcribed" to "observed consistent against endpoints X and Y on
   a stated date". It may not move to "verified against Solana". Two endpoints
   are not the protocol, and `L7` narrows rather than closes.
4. **Noise and kill-tests ship in the preflight's first commit.** The
   tidy-fixture pattern in [`P1`](#p1--tidy-fixtures-hide-the-defects-that-matter)
   has hit this repository three times. A new subsystem gets no grace period.

⚠ PENDING — these came from the review, and that attribution traces only to
correspondence. The ordering is verifiable: this entry precedes any preflight
commit in this history.

### The live preflight, as built and as run

The preflight was built over `41f2c1b`, `1c29533`, `fd55816`, corrected at
`cae74d2` and `cd2d84c` for `U2` and `U3`, and merged at `b1738b1`. It was run
against two mainnet endpoints on 2026-08-22. The run's whole output is committed
at `live-runs/preflight-2026-08-22/`, so every number below can be checked
rather than believed:

```
python -m slot_audit verify-evidence --evidence-dir live-runs/preflight-2026-08-22/evidence
```

**Against the four criteria, in order.**

1. **Probe responses are evidence, not log lines.** Kept. The run sealed two
   shards of eighteen entries each and both verify in isolation. Endpoints
   appear only as SHA-256 fingerprints; no file in the committed tree contains
   `api-key`, `://`, or either provider's host. One endpoint's URL carried a
   live API key, so this is the first time that property has been exercised
   against a real credential rather than a fixture.
2. **Behaviour outside the code table fails closed.** Not exercised by this run
   — every answer fell inside a declared admissible set, so nothing was there to
   refuse. The refusal path is fixture-tested
   (`tests/test_preflight.py::OutOfTableTests`) and was strengthened by `U3`.
   Recording this as *untested live* rather than as *satisfied*: a criterion no
   observation reached is not one the observation met.
3. **The provenance upgrade is scoped to what was probed.** Kept, and this is
   the criterion most easily lost. `TABLE_PROVENANCE.verified_against_live_endpoint`
   reads `False` in the run's own sealed report
   (`live-runs/preflight-2026-08-22/evidence/artifacts/preflight.json`), the
   payload carries no confirmed-codes field that is not attached to an endpoint
   fingerprint, and `L7` above is narrowed rather than closed.
4. **Noise and kill-tests ship in the preflight's first commit.** Kept —
   `git show 41f2c1b --stat` carries `tests/test_preflight.py` — and then
   tested by two review defects that the shipped kill-tests did *not* catch
   (`U2`, `U3`). The criterion was met and was not sufficient.

**What was observed.** Three codes behaved as the table declares, each recorded
against the endpoint and version that produced it, and the run completed all six
probes against both endpoints with six gates passing:

| Endpoint fingerprint | Version | Codes observed |
| --- | --- | --- |
| `1843f848…f5170` | 4.2.0-rc.1 | `-32016`, `-32009` |
| `d9ac6a03…4ced3` | 4.2.0 | `-32016`, `-32007` |

**The observation worth keeping.** Slot 440943515 was absent from *both*
endpoints' own enumerations, and the two denied it under **different codes** —
`-32009` (long-term storage) from one, `-32007` (skipped, or missing after a
ledger jump) from the other. Both are inside the probe's declared admissible
set, so both are within table and neither is a defect. But it means the same
absence, at the same slot, is denied differently depending on which provider is
asked, and `confirms_absence` treats both as denials
(`src/slot_audit/solana_codes.py`, `DENIAL_CODES`). Neither endpoint confirmed
the other's code, and the scoped confirmation sentences say so. This is the
first evidence in this repository's history that provider disagreement of the
kind the instrument was built to notice is real rather than hypothesised.

**Two things the run corrected in the author's expectations**, recorded because
a prediction that was wrong is worth more than one that was never written down.
Both endpoints served the configured epoch's first slot — 43200000, from
2020-10-21 — with byte-identical `blockhash` and `previousBlockhash`, where the
author had predicted `-32001 BLOCK_CLEANED_UP` from at least the public one. And
that block's `blockHeight` is `null`, which is why the `U3` shape check keys on
`blockhash`: had it keyed on `blockHeight`, this real block would have been
refused as malformed.

**What the run did not do.** The first attempt, at the default `--window 256`,
found no skipped position in either window and so could not build the
`skipped_slot_denial` probe at all. It exited 2 with
`preflight_probe_plan_completed` failing and the other five gates passing — the
instrument declining to call an unasked question answered, which is the property
`tests/test_preflight.py::NotPerformedIsNotPassedTests` exists for, observed
live. The widened run at `--window 5000` is the one committed here.

---

## 5. Patterns

### P1 — Tidy fixtures hide the defects that matter

Three successive gaps had the same shape, visible only on the timeline
([Appendix A](#appendix-a--chronology)):

1. `c768982` — no test had ever asserted a successful conclusive run. A 32-slot
   fixture *cannot* produce one: a single finding drags agreement below the 0.99
   minimum. The case the instrument exists for was structurally unreachable.
2. `b5f64da` — the gate that blocks every epoch-100 run had no failure test.
3. `0963ebd` — replay could not survive a single transient fault.
4. `cae74d2` ([`U2`](#u2--the-retention-message-was-read-in-a-case-the-wire-does-not-use))
   — the fixture wrote a `-32001` message in lower case where the wire writes it
   sentence-initial, so a case-sensitive parser read every real mainnet message
   as saying nothing and no test could see it.

From `0963ebd`: "Every one answered perfectly on the first attempt, so every
test exercised the path its author already had in mind."

⚠ PENDING — the review's own count calls `U2` the *fifth* specimen of this
pattern. This list holds four. The discrepancy is recorded rather than
reconciled: the intermediate specimen traces to correspondence and no artifact
of it is identified here.

**Countermeasure, original.** `tests/epoch_support.realistic_noise(seed=…)`
injects seeded retryable faults; the end-to-end classes each carry a noisy
variant asserting the same conclusion and the same counts as the clean run.

**Countermeasure, added by `U2`, and the more general one.** Noise addresses
fixtures that are too *calm*. `U2` was a fixture that was too *accommodating* —
it matched the implementation reading it rather than the endpoint it stood in
for, and no amount of injected noise would have exposed that. So the fixture's
fidelity to the wire is now itself asserted:
`tests/test_preflight.py::FirstAvailableBlockTests::test_the_fixture_speaks_the_wire_s_words_and_not_the_parser_s`
fails if the message is ever reworded to suit a parser, and the upstream string
is spelled out literally in the test rather than imported from the fixture —
because a test that asks the fixture what the wire says can only establish that
the fixture and the parser agree with each other, which is the failure itself.

### P2 — A claim's wording drifts ahead of its evidence in small steps

F1 and F2 were large overclaims. R4 was the same error at small scale: "a second
**independent** read" describing a same-endpoint retry seconds apart. It reads
as entirely reasonable, which is why it is harder to catch than a large one.

**Countermeasure.** The residual limit is written into the artifact that carries
the claim — each finding's `inference` text states what the re-read cannot
establish — rather than only into documentation a reader may not reach.

### P3 — Output that looks right is not evidence the thing happened

During the merge of `0439147`, `git merge -F -` failed with
`error: could not read file '-'`; `git merge` does not read a message from
stdin. The merge did not occur. The surrounding verification output looked
normal, and the failure was detected only because the test count printed
afterwards was 293 rather than the expected 243.

Three more specimens followed, all inside this document, and they get finer:

- **The front-matter arithmetic.** "Twenty-four claims tested. Fourteen did not
  hold; ten held" could not be derived from the sections beneath it: section 1
  carries 24 labels, section 2 carries 10, and no stated rule produced 14.
  `git show 7810f80:REVIEW-LOG.md | sed -n '6,9p'`, corrected in `f09401f`.
- **A count that counted itself.** The tally of remaining marks in the sourcing
  rule was first written as a `grep -c` command whose own line contained the
  string it searched for, so it returned one more than the sentence claimed.
  ⚠ PENDING — caught in draft and never committed, so this description is the
  only record of it.
- **Its replacement, wrong in the other direction.** The prose that replaced it
  said a search for the mark "also finds this paragraph and the one above it".
  That paragraph names the mark without using it, so only one of the two hits
  it claimed exists. Shipped in `f09401f` and found by review:
  `git show f09401f:REVIEW-LOG.md | grep -n "and the one above it"`.

**Countermeasure.** Verify by observing the state that should have changed, not
by the absence of an error message.

A sentence about a count is the hardest sentence in a document, because it can
change what it counts. The review proposed an accurate one-line repair for the
third specimen; the sentence was removed instead. Any sentence counting
occurrences of a string inside the document that contains it becomes false the
moment someone adds one — as the second bullet above did, which is why the
sourcing rule's tally went from three to four in the same commit that recorded
this pattern. The rule now lists the marks by name instead. A count that
enumerates its members can be checked by reading; a count that asserts the
result of a search cannot.

### P4 — Structural absence of identity produces structural absence of tests

R1 was not an oversight. Gates had no addressable identity, so "which gates lack
a failure test?" was not a question anyone could answer (A2).

**Countermeasure.** `tests/test_gate_coverage.py` makes the question mechanical:
adding a mandatory gate without a failure scenario breaks the build.

### P5 — A test that compares two runs cannot see an unconditional change

Found by mutation during `W3`. The claim was that attaching a progress sink
changes nothing that is evidence, and the test compared a quiet run against a
logging run. Writing progress *into the evidence store on every run* passed it,
because both compared runs then carried the same extra file and the comparison
stayed clean. A differential test can only see what differs.

**Countermeasure.** Assert the property directly as well as differentially.
`tests/test_progress.py::LogsAreNotEvidenceTests::test_nothing_the_channel_said_appears_in_the_sealed_tree`
scans the sealed tree for anything the channel said, and the faithful form of
the mutation — recording the event ids a run actually emitted — dies against it.
A weaker form still survives and should: an artifact whose content has nothing
to do with progress is not a log, and is indistinguishable from the twenty
artifacts an audit legitimately records.

### P6 — Testing a command function cannot see the wiring that reaches it

Also `W3`, also found by mutation. Four end-to-end tests drove
`run_epoch_audit_command` directly and all stayed green when
`progress=args.progress` was deleted from the dispatch in `main`. An operator
typing `--progress` would have got silence, with nothing in the suite to notice.

**Countermeasure.** Test the wiring as its own claim: patch the command, invoke
`main` with the flag present and absent, and assert what was passed through.
`tests/test_epoch_cli.py::AuditProgressCommandTests::test_the_typed_flag_actually_reaches_the_command`.

**A second specimen, one layer down, on `anchor-before-collection`.** Every test
of the anchor's heartbeat called `derive_ground_truth` directly and handed it an
observer, so all of them stayed green when `run_epoch_audit` was mutated to pass
`observer=None`. A real run would have gone silent for the whole 1.55-hour anchor
pass with nothing in the suite to notice — the exact defect the heartbeat was
added to prevent, reintroduced above the layer that was tested. Mutation `t07`.
The fix is the same shape as the first: the reporting interval became a parameter
of `run_epoch_audit` as well as of the derivation, because a fixture cannot reach
a production interval, and a wiring nothing can exercise is a wiring nothing can
check. `tests/test_anchor_first.py::TheOrchestratorActuallyWiresTheObserverTests`.

### P7 — A test named after a claim becomes evidence for the claim

`U4`. The claim "nothing that constructs a `Gate` imports this module" was false
— `audit.py` does, fourteen gates' worth — but a test called
`test_nothing_that_builds_a_gate_imports_progress` sat beside it checking four
modules chosen by hand, none of which was the counterexample. The name asserted
the general statement; the body checked a particular list. A reader, and the
author, took the passing test as evidence for the sentence.

This is [`P2`](#p2--a-claims-wording-drifts-ahead-of-its-evidence-in-small-steps)
with a new carrier. `P2` is a claim drifting ahead of its evidence in prose;
`P7` is the same drift wearing a test name, which is worse, because prose is
read sceptically and a green test is not.

**A second specimen, and the cleanest one, because a mutation numbers it.**
`test_a_root_that_is_not_an_epoch_node_reaches_nothing`, written on
`reachability-from-the-pinned-root`, was named for reachability and satisfied by
`car_root_cid`: it built an archive declaring the epoch node as root and then
pinned a *block* CID, so the earlier guard refused it and the reachability code
was never entered. Deleting reachability entirely left the test green. The
author noticed the two statuses differed, wrote the difference up as "defence in
depth", and moved on — a sentence that reads as coverage and is not. Mutation
`s05` in that branch's first sweep survived and named it exactly. What separates
this specimen from `U4`'s is that both versions of the test exist and can be
compared line by line: the fix is `build_archive(root_is_a_block=True)`, which
puts the block CID in the CAR header as well as the pin, so the earlier guards
pass and only reachability can refuse it.

**Countermeasures, both used in `c77171e`.** Name a test for what it checks, not
for what it would be nice to have proved — and when the shape is "nothing in X
does Y", prefer an **allowlist scanned over the whole package** to a blocklist
someone chose, because a blocklist can only ever miss. The author applied the
same rule to himself two commits later, renaming a `W4` test that claimed a
rewritten shard manifest is refused when what it actually establishes is that it
is *not*: `tests/test_resume.py::WhatResumingCannotEstablishTests::test_a_shard_rewritten_to_be_self_consistent_is_not_detected_here`.

### P8 — An estimate written in the register of fact becomes a fact

Two of the three specimens are the reviewer's, not the author's.

- A CID-to-hash table of "tens of gigabytes" and a random-access index into a
  62.9 GB archive, presented as what the derivation would require. One forward
  pass with a buffer of one slot's entries was what it required.
  [`E17`](#reviewer).
- "Not a few lines of index access, it is a redesign", written in the same
  sentence shape as the measured findings around it. The design it closed off was
  the correct one, and it stayed closed for a round. [`E17`](#reviewer).
- Snapshot storage "about $0.2/week", wrong by roughly four times, cited to
  nothing. [`E18`](#reviewer).

Each was derived from what the architecture seemed to require, written in flat
declarative sentences, and then relied on. Nothing marked them as unmeasured.
[`P3`](#p3--output-that-looks-right-is-not-evidence-the-thing-happened) is the
neighbour and the inverse: `P3` says output that looks right is not evidence the
thing happened; this says a sentence that reads like a measurement is not one. A
hedge that is present can be tested; a hedge that was dropped cannot be recovered.

**Countermeasure.** A quantity carries the command that produced it or the word
that admits it did not. The pending mark this log already uses for a claim
traceable only to correspondence extends to a quantity traceable only to
reasoning; the sourcing rule in section 0 governs both. The
rule binds the reviewer before the author: the estimate that cost the most here
came from the side that audits, and was believed for that reason.

**A consistency relation among figures that share an origin is not a check, and
is worse than no check.** `E26`'s "25 of 31 killed, six survivors named" balanced
— 25 + 6 = 31 — so it read as arithmetic somebody had done. All three numbers came
from one uncounted impression of the same sweep, so the relation could not detect
an error common to all of them, and it converted a miscount into a
*verified-looking* miscount. That is the harm: it did not merely fail to catch the
error, it suppressed the suspicion that would have.

The good case has the same arithmetic form and the opposite evidential value.
`tests/test_published_archive.py` asserts
`sum(census.by_kind.values()) + census.unkinded + census.non_dag_cbor ==
census.nodes`, and that is real evidence because `census.nodes` is incremented
once per block at the top of the extraction loop while `by_kind` is incremented
from `saw(kind)` after decoding — two counters, separately sourced, over one
stream. Only the sourcing distinguishes them; the equation cannot.

**So a balancing relation is evidence exactly to the degree its terms were
measured apart.** Before trusting one, ask where each figure came from — and if
the answer is one act of counting, the relation is decoration.

**Second specimen, and it arrived in a design written to avoid the first.** The
findings denominator was corrected, on review, not to store `unanswered` as
`scheduled - answered`. The correction was taken and the property was not: both
counts went into *one loop over one predicate*, incrementing one counter or the
other, which partitions by construction. The sum was `scheduled` whatever the
predicate did, the gate clause checking it was dead, and a mutation replacing the
whole computation with subtraction survived the suite. One loop is one origin,
however it is spelled. It is now a width sum against a position walk, and an
overlap test proves they can disagree.

**The transferable half is about how corrections are phrased.** The objection said
"do not compute it as `scheduled - answered`" — a mechanism — where the property
was "the two figures must have independent origins". *Any correction phrased as
"do not do X" invites fixing X rather than the class X belongs to*, and both sides
here did that: one wrote the mechanism, the other repaired the mechanism. The
question that would have caught it needs no sweep and no reviewer: **can this
relation fail?** Try to construct an input where the two sides disagree. If none
exists, the relation is an identity wearing a check's clothes.

**A mutant's kill count measures where the code sits, not how well it is
tested.** `d02` — the gate quantifying over records rather than resolved providers
— was killed by 169 tests, and that number says the guard is on the main path and
nothing else. A guard on an edge path kills narrowly however good its coverage,
and a guard on the main path kills broadly however bad. It has one practical
consequence: a 169-kill mutant will share killing sets with nearly every other
broad mutant, which is exactly the population [`E23`](#author)'s display cap used
to hide — so expect it as overlap in the distinctness pass, and expect that
overlap to mean nothing.

**And a two-origin relation has a scope worth stating.** This one catches
bookkeeping, not misclassification: both sides filter on `item.succeeded`, so a
range wrongly marked succeeded moves the same positions in both computations, the
relation still balances, and the gate passes over a false denominator. That is not
a defect but the honest limit — what carries it is `RangeResponse.succeeded` being
set from the transport's own answer rather than inferred.

### P9 — A diagnostic that swallows its own failures cannot tell absent from unreadable

The conclusion "there are no `Block` nodes in the first 20,000,000 sections of the
archive" was drawn from a scan that discarded a decode failure on every `Block`
node, beginning with the file's first at section #474 — roughly 0.007 seconds into
a 305-second run. The construction is one line, `except Exception: continue`, and
five diagnostics of that round carried it: `fastfind.py:38`, `dump_nodes.py:42`
(which binds the exception and then discards it unused), `find_block.py:29`,
`tailscan.py:36`, `tail2.py:28`. None of them is in this repository; that is the
point. The instrument is built to refuse a silent skip, and the tools pointed at
the instrument were not held to it.

Two aggravations are worth separating from the construction itself. The scan was
killed before its summary line ran, so nothing was reported at all — the absence
was a reading of empty output. And the same swallow hid *which* failure it was:
the message it discarded, `only sha2-256 multihashes are supported`, names
[`U13`](#u13--the-reader-refused-the-archives-own-sentinel-and-refused-it-twice)
exactly, and the round spent hours reaching that conclusion by other means.

**Countermeasure.** `kindcensus.py:21` is the identical `except` with
`errs[str(exc)] += 1` in place of `continue`, and that single change is the whole
difference between an absence and a measurement: it printed
`390 x CarError: only sha2-256 multihashes are supported` and the round was over.
The two diagnostics kept as artifacts, `carve-car-fixture.py` and
`repro-car-defects.py`, contain no bare `except ... : continue`, and the first
states the prohibition in its own docstring.

### P10 — A faithful miniature cannot fail the way the real thing will

Distinct from [`P1`](#p1--tidy-fixtures-hide-the-defects-that-matter), and the
antidote is what separates them. A `P1` fixture is **wrong**: built from the same
mistaken belief as the code, so the two agree and the agreement proves only that
the mistake is consistent. Its antidote is bytes this repository did not write.
The fixtures below are **right** — thirty-two positions, two providers, two
subsets, faithful in shape and correct in structure — and still cannot tell two
implementations apart, because the difference between the implementations only
appears at production scale.

`P1`'s antidote is inert here, and the three specimens establish that in three
different registers rather than one. Said separately, because "the real-bytes
fixture distinguishes none of these" is a universal negative and only one third
of it was ever measurable.

- **Measured**, for the specimen that shipped. Reverting the per-provider
  capability to one global chunk size kills four tests, and all four are in
  `tests/test_provider_capabilities.py`; none is in
  `tests/test_published_archive.py`, which was the only reader of
  `epoch-100-head.car` at that commit. The real-bytes fixture is not among the
  things that catch it. Branch 1's sweep, mutation `m04`, complete killing set of
  four — under the six the record then retained, so not a truncation.
- **Reasoning**, for the two caught in design. Neither the two-pass reachability
  check nor the silent anchor pass was ever written, so no fixture could have
  been run against them and no measurement exists. That is the register
  [`P8`](#p8--an-estimate-written-in-the-register-of-fact-becomes-a-fact)
  requires be admitted rather than dressed up.
- **True by construction**, for the scale-dependent half, and this is stronger
  than either. A property that appears only above some size cannot be exhibited
  below it: 1,336 sections cannot distinguish one pass from two, and a derivation
  that completes instantly cannot be silent for ninety minutes. No fixture of
  that size can, whatever bytes it contains.

Three specimens, with their status stated rather than smoothed:

1. **One global `chunk_size` for two providers.** Shipped, in `03d1b52`. Both
   fixture providers were asked once each, so nothing distinguished a per-provider
   figure from a global one. On a real run it would have cost roughly two hours
   imposing the narrow endpoint's 72,000 calls on the wide one.
   [`U17`](#u17--one-chunk-size-was-imposed-on-two-unlike-providers).
2. **A two-pass reachability check.** Caught in design. Checking reachability as
   each block is read needs the epoch node first, and the epoch node is written
   last, so it would have read a 62.9 GB archive twice — 1.7 hours again. Over a
   32-slot fixture, one pass and two are indistinguishable in every respect
   including elapsed time. [`U21`](#u21--ground-truth-was-whatever-block-shaped-bytes-the-file-contained).
3. **About an hour and a half of silence.** Caught in design. With the anchor
   moved ahead of collection, a real run's first output would have come after
   196,980,689 sections and a 62.9 GB digest. Derivation over the fixture
   is instantaneous, so no test could have felt it.
   [`U22`](#u22--the-cheapest-way-to-fail-was-the-last-thing-the-run-tried).

Two of the three are near-misses rather than shipped defects, and that is stated
rather than dropped: [`P8`](#p8--an-estimate-written-in-the-register-of-fact-becomes-a-fact)
rests half on the reviewer's own near-misses too, and the one specimen that did
ship carries a real cost.

**Countermeasure.** When a property only appears at production scale, assert it
as a **structural fact a fixture can check** — how many passes are made over the
file, how many calls each provider receives, how many reports per unit of work —
rather than as a result the fixture is too small to produce. The distinction is
between "an event was emitted" (a property of the fixture's size) and "at least
one event per N units, with N a parameter" (a property of the code).
[`U17`](#u17--one-chunk-size-was-imposed-on-two-unlike-providers) got this right
by accident and is the model: the two fixture providers were given *different*
capabilities, and the test asserts one call against eight. The difference was
built into the fixture, so a fixture that fits in a test could still see it.

### P11 — Nothing measured and nothing found are the same bytes

An empty representation is indistinguishable from an absent one, and every time
this repository has met that ambiguity a reader — or a gate — has resolved it the
same way: as *the work happened and produced nothing*. Never as *the work did not
happen*. That direction is not chance. A value that exists and is empty looks
like a value that was computed.

Four sites, three of them fixed in three consecutive branches:

1. **A mandatory gate over an empty input.** `hash_link_continuity` reported
   `PASS` with a detail reading "NO links were validated; this gate establishes
   nothing", and a zero-collection assessment passed six of twelve mandatory
   gates. Read as: the check ran and approved.
   [`U19`](#u19--a-gate-that-measured-nothing-reported-that-it-passed).
2. **An extraction census that is absent.** A derivation whose first section is
   corrupt records `nodes: 0`; one that never opened the archive records `null`.
   Read as: the same thing.
   [`U20`](#u20--a-derivation-that-failed-left-no-record-of-having-failed).
3. **`classify_epoch` over an empty provider set.** `all()` of nothing is true,
   so every position inferred `ABSENT` — "the providers, taken together, said no
   block exists here", with nobody asked.
   [`U22`](#u22--the-cheapest-way-to-fail-was-the-last-thing-the-run-tried).
4. **An empty frozen-inference artifact.** Zero providers because the collection
   found none, or zero because it never ran: as a bare empty mapping, the same
   bytes. Same entry.

The fourth is the specimen that argues for writing this down. It was first
recorded as an open residual — a thing to think about later — rather than as the
fifth application of a rule already solved three times. That is the cost of an
unwritten pattern: every site is rediscovered from scratch. With it written, the
fix is a lookup.

**Countermeasure.** A representation must distinguish *no input* from *input,
empty result*, and the test for it is **distinguishability between two causes**,
never the presence of a field: two different reasons must produce artifacts a
reader can tell apart. The form is the one used in
[`U20`](#u20--a-derivation-that-failed-left-no-record-of-having-failed) — two
failed derivations whose zero-row files are byte-identical, whose records differ
as `['car_present']` against `['car_sha256']`. In code the same rule is
`PerformedPasses`: a gate is unevaluated when its input was never produced, never
when its input is empty.

**This one is not finished.** The largest application is still ahead:
`NO ENUMERATION FINDINGS` must be distinguishable, in the sealed artifact, from
an enumeration that never ran. An enumeration claim resting on an empty set
nobody can characterise is this pattern at the scale of the whole instrument.

**The quantifier form of this has a house convention, and it is worth naming as
one.** `all([])` is `True` and `any([])` is `False`, so a quantifier used as a
*verdict* over a collection that can empty reports an answer about a measurement
that never happened. It has bitten twice: `classify_epoch` inferred `ABSENT`
everywhere with nobody asked, and `enumeration_tiling` would have reported a
*pass* on a run that enumerated nothing, which `build_gate_in` refused outright.

The convention is `bool(xs) and all(...)`, and it has three precedents rather than
being invented here — `continuity.py`'s link chain, `audit.py`'s provider states,
`groundtruth.py`'s trust chain. A bare quantifier over something that can empty
therefore has a house style to be held against rather than a reviewer's taste.

**But the discriminating question is not "can it be empty".** It is:

> Would a reader of the **sealed artifact** be misled by the vacuous `True`?

`verified: true` from zero steps misleads — nothing was checked. `ok: true` from
zero shards does not: a shardless store genuinely has no bad shard, which is what
the field says. So `evidence.py`'s bare `all(shard.ok ...)` must *stay* bare
rather than merely being permitted to, because guarding it would make a valid
store report not-ok.

An earlier form of this rule asked whether the quantifier *asserts about members*
or *excludes a failure mode*. That discriminates correctly and is unusable by the
next reader: it is a fact about intent, and intent is not at the call site —
`all(shard.ok ...)` and `all(step.passed ...)` are syntactically identical. The
artifact form needs no guess about what the author meant, which is what an
advisory scan requires, since its output is read by people who were not here.

A rule that flagged every bare quantifier would fire on most of the 27 sites in
`src/`, which is [`E27`](#reviewer) in the instrument rather than in a finding.

So this is a periodic grep and deliberately not a test: `quantifiers.py` beside
`inert.py` and `uncollected.py`, three cheap scans whose output needs judgement and
none of which gate anything.

**Which settles a question this project kept answering by instinct.** The line
between a check that gates and one that advises is not importance — it is whether
the predicate is *exact*. `mutate.py`'s anchor check, `check_plan`, the receipt
gate and `commit.py` are exact and all gate. `inert.py`, `uncollected.py` and
`quantifiers.py` are heuristic and all advise. A heuristic that gates becomes
[`E27`](#reviewer) and teaches its reader to route around it; an exact check that
only advises is a prose rule wearing an instrument's clothes, which is the other
half of [`E31`](#author)'s ledger. Importance is what makes a heuristic tempting
to gate, and it is the wrong input. `replay.py`'s `all(step.passed for step in steps)` is
the near-miss it found — the twin of `groundtruth.py`'s guarded chain, written
without the guard. **Not a defect:** `steps` is a list literal with four
unconditional entries. It becomes one the day those entries become conditional,
which is a named trigger rather than a worry.

**Sixth site, one level down, inside a field built to answer the fifth.** The
findings denominator gained a count of positions a provider answered that the run
could not adjudicate. Its first source was
`verdict_counts[provider][INDETERMINATE]`, and that number also counts positions
the provider never covered -- an `UNCOVERED` position classifies `INDETERMINATE`
too. Measured on a starved run: 20 indeterminate against 12 answered, which the
record's own invariant refused. *Answered but unadjudicated* and *never answered*
were arriving as one number, in the field added so that "no findings" could not
mean two things. It is now counted in `classify_epoch` where the distinction
exists, as `provider_indeterminate_covered`, a strict subset of coverage.

The reading is the reviewer's: recorded first as a sourcing mistake, it is this
pattern a third time rather than a slip. **A denominator is not one fact.** Asked,
answered, adjudicated and concluded are four, and any two of them collapsed give a
number that reads as complete.

**Fifth site, and it is in the tooling rather than the instrument.** `commit.py`
substitutes a counted test total for a token in a commit message. `REVIEW-LOG`'s
`E31` then *named* that token in a sentence describing the mechanism, and the
substitution rewrote the documentation into a number — a field to fill and a field
being discussed are the same bytes. The fix fails closed: more than one occurrence
is refused, because several means one is prose and guessing which would be worse
than stopping.

The generalisation is a property of the mechanism, not of this token: **in-band
substitution cannot be discussed in the channel it substitutes in.** Every token
added later inherits it, which is why it is recorded here rather than only in the
`E` row — the next one gets the occurrence check at design time.

---

### P12 — A guard that fails into another guard is untested by a test that only asks whether it failed

Weaken a guard and the run usually still refuses. Something downstream catches
the same input, or an unrelated early exit reaches the same terminal state, and
the test — which asked only whether the thing was refused — stays green. The
guard is now doing nothing and nothing says so.

**The test must name the guard**: by its step, its message, or its recorded
failure. And where a weakened guard would be *masked* by a later one, the mask's
absence must be asserted too, because a positive assertion on the right message
is not enough when the wrong message also contains it.

Four sites. The first three are one shape; the fourth is why this entry is not
about that shape.

1. **The stray subset, step 3.** Relaxing membership to presence makes the walk
   refuse a *second* subset as a count rather than as an unreached node. Both
   refuse. `test_an_unnamed_subset_is_refused_as_unreachable_not_as_a_second_subset`
   asserts `reaches nothing of` **and** `assertNotIn("contains 2 of them")`.
2. **The exactly-one counts, steps 3 and 4.** Relaxing `!= 1` to `< 1` does not
   sail through: `present_blocks[0]` becomes the *earlier* block, so the walk
   falls to step 5 and raises a slot mismatch — a real refusal for the wrong
   reason, and one a loose test accepts.
   `test_a_second_named_block_is_refused_as_a_count` asserts the count message and
   `assertNotIn` on both maskers.
3. **The slot check, step 5.** Nothing else in the walk compares slots, so this
   one discriminates by naming both sides — the slot reached and the slot asked
   for — rather than by excluding a mask.

4. **Four ways of failing the anchor, `78c1d9f`.** `car_present`, `car_sha256`,
   `car_root_cid` and `produced_block_count` are *independent early exits* with no
   fall-through between them, and all four converge on `verified=False`,
   `NO_CONCLUSION` and zero requests. A test asserting any of those three is
   satisfied by all four inputs. The discriminating line is
   `assertIn(step, {item.step for item in run.ground_truth.failures})`, and the
   commit that added it is titled "try every way of failing" — the defect was
   being fixed a branch before it had a name.

**The fourth is what makes this general.** Three instances inside one sequential
walk are defensibly just that walk: eight guards in a row will do this to you. An
independent-exit convergence in another branch shows the shape is not an artifact
of walking. So the thing to look for is not a staircase — it is **any place where
more than one guard can produce one visible outcome**, and there a test asserting
the outcome does not identify the guard.

**Where this lands next is enumeration**, which is why it is written now rather
than after branch 4. A gap, an overlap, an out-of-range position, a failed batch
and a provider hole all converge on "the enumeration did not cover the epoch" —
five guards, one observable, no fall-through. `P11`'s largest outstanding
application, `NO_FINDINGS` being indistinguishable from an enumeration that never
ran, is in the same code. Named on the way in, or rediscovered three times and
written up the third time as a residual, which
[`P11`](#p11--nothing-measured-and-nothing-found-are-the-same-bytes) records as
the cost of an unwritten pattern.

**On when a pattern is ready.** `P10` was written at three specimens and `P11` at
four, so three was already sufficient by this log's own precedent; holding out for
a fourth was stricter than the standard rather than safer. What justified waiting
here was not the count but the *kind* — three instances of one structure is a
description, and the fourth made it a rule.

**Two assertions that could not fail were removed in `3b7ae70`.**
`assertNotIn(foreign.cid, set(self.blocks and []))`, whose container is empty
whenever `self.blocks` is truthy, and `assertEqual(sha256(b"").hexdigest()[:0],
"")`, which asserts `"" == ""` and existed to keep an import used that nothing
else used.

**How they were found, corrected.** An earlier revision of this paragraph said
that collecting these specimens meant re-reading old assertions with one question
in hand and *that this is what found them*. It is not what happened. The first
surfaced because `grep -n assertNotIn` printed line 147 beside the lines being
quoted, and it was read because it looked odd. That is proximity, not method — and
a paragraph about claims outrunning their evidence whose own claim outran its
evidence is [`E20`](#author)'s shape, a row about a miscount that miscounted.

**The general claim survives; the instance does not**, and this log has vocabulary
for that split. *Reasoned, not measured:* producing a pattern entry does force a
targeted re-read, because specimens cannot be collected without going back through
old code with one question in hand, and that is structurally true whether or not
it happened here. What it lacks is a single confirmed instance. Asserting it with
a citation that does not support it is [`E24`](#author)'s rule applied to a
paragraph rather than to a commit message: the claim may well be true, and it was
not shown.

**Discharge condition.** At the next pattern entry, record whether collecting its
specimens surfaced anything not already known — one line either way. `P12`'s own
successor is likely to arrive on the enumeration branch, where five guards already
converge on one observable, so the condition is reachable within a branch rather
than someday. Until then this paragraph is reasoning about method and is marked as
such, which is what [`P8`](#p8--an-estimate-written-in-the-register-of-fact-becomes-a-fact)
asks of any claim that is not a measurement.

**No mutation sweep could have found either.** A sweep changes production code; an
inert assertion is in the test, and the live assertions beside it hold the test
green. The class is invisible to the instrument this project has leaned on hardest.
An AST pass for the shapes now lives beside the harness as `inert.py` — both
arguments constant, a provably empty `assertIn` container, two identical
arguments, a `[:0]` slice — calibrated against those two cases recovered from
`3b7ae70^` before its clean sweep of the other 29 files was believed, because a
clean result from an uncalibrated instrument is [`E21`](#author)'s shape one level
up. It sees shape and not runtime, so it cannot find an assertion made inert by a
computed value.

So deferring a pattern entry defers the re-read as well as the name. That is a
cost the count-based habit does not price.

---

---

### P13 — A measurement that contradicts a careful claim is a fork, not an answer

The reviewer's detector printed "the pipe is escaped" for a reversed escape order;
`report.py`'s docstring said reversing the order is a break-out. One had to be
wrong, and the default move is to believe the measurement and file the prose as an
over-claim — a move that had been correct twice already on this branch, so the
third instance would have looked like a pattern confirming itself.

It was the measurement that was wrong. Both regexes shared the same one-character
lookbehind, so **two tools agreed and were both blind**. What resolved it was
computing the backslash-run parity by hand: a third method sharing no machinery
with either.

**So resolve a fork with a method that shares nothing with the tools that
disagreed.** Two tools agreeing may be agreeing about their common defect. This is
the sibling of [`E35`](#author)'s "two incomplete measurements agreeing is not
agreement", and it is the same day's shape once more — a failed step masked by a
successful one, reading identical to success. The applied form: the parity helper
that fixed this was itself diffed against independent machinery over a generated
corpus before being trusted.

### P14 — A detector that can match itself is measuring its own presence

`pgrep -f PATTERN` from a shell whose command line contains PATTERN always
matches. So does a `grep -c` over a file the grep is writing to, and so does a
scan for a literal in a source tree that contains the scanner. In every case the
detector returns a true answer to a question that is not the one asked, and the
answer is *stable*, which is what makes it convincing.

Three instances, one engagement:

* a `sha256sum` reported as running on the droplet, which was the `pgrep` matching
  itself (`E39`'s neighbourhood);
* the halt watcher above, three watchers deep, each polling a pattern it contained
  (`E41`);
* a guard proposed against a sixth hand-rolled predicate by asserting the literal
  `0123456789abcdef` appears once in `src/` — a scanner that would have counted
  itself had it lived in the tree it scanned.

**The general form: before trusting a detector, ask whether the thing being
detected includes the act of detecting.** Where it can, name the target by
something the detector does not carry — an executable rather than a command line,
a pid captured before the watcher exists, a corpus outside the tree.

It is the same family as [`P13`](#p13--a-measurement-that-contradicts-a-careful-claim-is-a-fork-not-an-answer)
and `E35`: a measurement that is internally consistent and answers the wrong
question. `P13` is about two tools sharing a blind spot; this is about one tool
being inside its own subject.

## 6. Error log

Both sides. A log recording only the author's errors is the reviewer's
autobiography, not a review record.

### Author

| # | Error | Where | Correction |
| --- | --- | --- | --- |
| E1 | The sign-off inventory for the Pass A removal listed 42 removed tests across five files and omitted `test_config.py` entirely, which held nine more. The real figure is 51 removed and one added | Merge commit `e58a056` records the correction | Deletion plans are reconciled against a `discover` run before and after, not tallied by hand per file. Verify: `git show c764757:tests/test_config.py \| grep -c "def test"` → 9 |
| E2 | The share of `cli.py` belonging to the reconnaissance pass was estimated at "about half the module", and that estimate is preserved in the body of `0439147` itself. The actual figure was 976 lines deleted of 1,236, leaving 274 | `git show 0439147 --format="" --numstat -- src/slot_audit/cli.py` → `14  976`; the erroneous estimate: `git log -1 0439147 --format=%B \| grep "about half"` | The commit body is not amended — history is forward-only, and this row is the correction |
| E3 | A commit message claimed `transport.py` read the Solana code table directly. It read it through a re-export in `rpc.py`, because the patch making the import direct sat after an assertion that aborted the script | Self-corrected in `c764757` | Behaviour was already right; the coupling was not. `c764757` also extracted `TokenBucket` so the two subsystems shared no module |
| E4 | `git merge -F -` was used to supply a merge message from stdin, which `git merge` does not support. The merge silently did not happen | See [P3](#p3--output-that-looks-right-is-not-evidence-the-thing-happened) | Detected by the test count, not by the error line |
| E7 | A sentence in the sourcing rule claimed that searching for the pending mark "also finds this paragraph and the one above it". Only the paragraph above contains the mark; the sentence describing it does not. This was the second consecutive wrong answer to the same count | `git show f09401f:REVIEW-LOG.md \| grep -n "and the one above it"`; the pattern and its three siblings are in [P3](#p3--output-that-looks-right-is-not-evidence-the-thing-happened) | Found by review. The sentence was removed rather than repaired, because the class of sentence is fragile, not just this instance |
| E8 | This log quoted a sentence as coming "from `c768982`" that `c768982` does not contain, and that no commit message in the history at the time contained. It came from a review report. `F6` carried it from `7810f80` until `f09401f`. Misattribution is worse than an unmarked claim: it manufactures provenance rather than merely lacking it | `git show 7810f80:REVIEW-LOG.md \| grep -n "naturally infers"` → line 207, and it appears in no commit message that existed when it was written: `git log 7810f80 --format=%H \| while read h; do git log -1 --format=%B "$h" \| grep -q "naturally infers" && echo "$h"; done` → no output. The sweep must be scoped to `7810f80`: run over all history it now returns `f09401f`, which quotes the sentence in order to describe this defect | Found by review. Fixed in `f09401f` by quoting what the commit actually says and sourcing the reader-facing half of the defect separately. This row was added after the fix shipped rather than with it — a smaller instance of the same lapse. The commit that added it: `git log -S"naturally infers" --oneline -- REVIEW-LOG.md` |
| E9 | A fix report and the commit message `cd2d84c` both named `audit.py`'s null-handling function `_denies_block`. It is `confirms_absence`; `denies_block` is the `solana_codes` predicate it calls. The substance of the claim was right and its symbol was wrong, which in a document whose rule is reconstructibility is a defect — a reader following the message finds nothing | `grep -n "def confirms_absence" src/slot_audit/audit.py`; `git log -1 cd2d84c --format=%B \| grep "_denies_block"` | Surfaced by the reviewer using the correct name. Corrected in the merge message `b1738b1`, which travels with the history, rather than by amending a reviewed commit. The same wrong name survived in a test docstring for one further round and is fixed on this branch |
| E10 | The mutation harness attacking `W4` grepped pytest output for `^FAILED` and no error pattern. The mutation that removes `audit.py`'s progress import stops the package importing at all, so pytest reported a collection error and the harness read it as a surviving mutation | The distinction is visible in the full output: the run ends `ERROR ... NameError: name 'NULL_PROGRESS' is not defined`, not in a `FAILED` line | Reported as five-of-five only after re-running and reading the whole output. Attack tooling is subject to the same suspicion as the code it attacks — see the reviewer's `E12`, which is the same class |
| E11 | A `W2` fix report claimed 44 attack tests in `41f2c1b`. The file held 43; the 44th arrived in `fd55816` | `git show 41f2c1b:tests/test_preflight.py \| grep -c "def test"` → 43 | Found by the reviewer's ledger. Counts in reports are now measured immediately before the report is written rather than carried from memory; the practice caught two of the author's own miscounts in the following round before the reviewer saw them |
| E16 | Mutation testing restored `evidence.py` from a backup between iterations, which reset the file's mtime. CPython invalidates `.pyc` on mtime and size, so a restored file the same size as the mutated one kept running the *mutated* bytecode: a test that should have passed failed, and the reverse — a mutation appearing to survive because the unmutated bytecode was still cached — is the same fault pointing the other way and is the dangerous direction | Reproduced by clearing `__pycache__` and re-running: the failure vanished. The six mutations reported for `U7` were re-run from scratch with the cache cleared between every iteration, and each still kills exactly one named test | `cp` is not a safe restore in a Python tree under test. Clear `__pycache__` after every mutation *and* after every restore. This is the fourth tooling trap of the session, after the `^FAILED`-only grep ([`E10`](#author)), a macOS `timeout` that does not exist ([`E15`](#reviewer)), and a structural checker that passed on the very fragmentation it was written to catch — all four had the same shape: the harness reported success it had not observed |
| E25 | An ad-hoc mutation was applied with a one-line `str.replace` whose search string did not match the file, so nothing was substituted. The suite ran green against an **unmutated** copy and the result was very nearly recorded as "the new control does not kill the regression" — the same reading error as [`E21`](#author) reached by a different route: `E21` imported the wrong tree, this mutated no tree at all | Reproduced: `grep -c "set(nodes) - reachable"` over the copy → `0`. After correcting the search string the same two controls fail, as they should | **The instrument was not missing, it was bypassed.** `mutate.py` has refused to proceed on a bad anchor since `m01` — `ANCHOR MATCHED {n} TIMES -- not applied` — and that refusal caught `m01` in branch 1 and `w01` in 2d. So the correction is procedural, not a new assertion: a mutation that does not go through the harness does not get the harness's guarantees, and the moment of greatest temptation to hand-roll one is exactly when checking a single quick thing. The import probe answers "am I testing the copy" and the anchor check answers "is the copy different"; the ad-hoc script had the first and skipped the second. Caught only by disbelieving a clean result — the third time that habit rather than the tooling was the detector, after [`E21`](#author) and [`E23`](#author) |
| E26 | `U24` stated a mutation score of "25 of 31 killed" in `34b5693`. Neither number was counted. The plans hold 22 mutations and one more was run by hand, so the total is 23 and the score is 19 — the ratio was roughly right and both figures were invented, which is worse than a wrong number honestly derived. Written on the same page that defines [`P8`](#p8--an-estimate-written-in-the-register-of-fact-becomes-a-fact), about a quantity sitting in two JSON files a `len()` away | Counted: `python -c "import json;print(sum(len(json.load(open(f))) for f in ('plan-branch3.json','plan-branch3b.json')))"` → `22`, plus the step-8 regression → `23`; survivors `w07`, `w13`, `w17`, `w18` → `19` killed. Corrected in a later commit rather than by amending `34b5693`, because history is forward-only | The test-count column has been counted rather than proof-read since `E1`, and the rule never reached the mutation score in prose. A number in this log is produced by a command or it is marked as an estimate — the sweep summary now carries the command that produces it, the same treatment the chronology column already had |
| E28 | `P12` in `f50b260` stated that collecting its specimens "found two assertions that could not fail at all". It did not. The first surfaced because `grep -n assertNotIn` printed line 147 beside the lines being quoted and it was read because it looked odd — proximity, not method. The paragraph is an argument that claims must not outrun their evidence, and its own claim outran its evidence, which is [`E20`](#author)'s shape one subject up | Self-corrected in the following commit, forward-only. The general claim — producing a pattern entry forces a targeted re-read, because specimens cannot be collected without one — is retained and **marked as reasoning rather than measurement**, with a discharge condition: at the next pattern entry, record whether collecting its specimens surfaced anything not already known | The author wrote the sentence and the reviewer supplied the framing it generalised from, in a message arguing for checking instances; the error is at least as much the reviewer's and is recorded on both sides. [`E24`](#author)'s rule reaches prose, not only commit messages: a claim asserted with a citation that does not support it is the same defect wherever it is written, and the remedy is the same — say which register it is in, and give it a condition that can discharge it |
| E29 | A test written to separate two mutations was inserted after `tests/test_boundary_walk.py`'s `if __name__ == "__main__":` guard, at method indentation, so it became a nested `def` inside that block and was **never collected**. `ruff` passed, the suite passed, and the two mutations came back with identical killing sets again. It was caught only because that result was too consistent with the previous run — a test that is never collected passes for the same reason a vacuous assertion does: nothing about a green suite distinguishes it | `pytest --collect-only` listed the class's other two tests and not the new one. Reproduced by reintroducing a `def test_` inside the guard whose body raises unconditionally: the suite stayed green, which proves it never ran | `inert.py` cannot see this — it reads assertions, and the defect is in where the method sits rather than in what it says. `uncollected.py` joins the harness: every `def test_` under `tests/` must appear in the collection, and it refuses if collection comes back empty rather than reporting that nothing is missing. **Its first version was the defect it exists to find.** It parsed `pytest --collect-only -q`, which this project's configuration renders as per-file counts rather than node ids, so nothing matched `::`, the collected set was empty, and every test in the repository would have been reported as never collected — or, had the comparison run the other way, none would. A check whose failure mode is silent unanimous agreement is the same defect one level up. It now parses the unabbreviated listing and refuses an empty collection outright. A second, purely-AST checker sits beside it, `unreachable_tests.py`, which asks whether a `def test_` is a direct child of a module or class body rather than whether pytest found it: no subprocess, no import, no bytecode, so it can run inside the harness's copied tree without raising [`E21`](#author)'s question of which tree is being read. Both calibrated in both directions before use. **The suite's own greenness is not evidence a new test ran** — the only proof is that it fails against the mutation it was written for, which is the check that caught this one |
| E30 | The commit message of `c947a28` — whose entire subject is that counts must be produced by an instrument rather than by hand — ends "631 tests." The suite held **630**. The log table in the same commit says 630, because that column is written by a command; the prose figure beside it was typed. Third instance of [`P8`](#p8--an-estimate-written-in-the-register-of-fact-becomes-a-fact) in this branch after [`E22`](#author) and [`E26`](#author), and the shortest possible interval: the rule was being stated in the paragraph above the violation | `.venv/bin/python -m pytest --collect-only 2>&1 \| grep -cE "::"` → `630`, against `git log -1 c947a28 --format=%B \| grep "631 tests"`. Corrected here, forward-only | The mechanism that keeps the table right is that nothing types into it — a script substitutes the counted value. Commit prose has no such mechanism and three failures now say it needs one: **the count goes in the message by the same substitution that fills the table, or it does not go in the message at all.** A rule that depends on remembering to apply it has been shown three times not to work |
| E31 | Not a defect but the ledger that predicts them, recorded because it changed the remedy. Every rule this project wired into an instrument has held — the anchor assertion (`m01`, `w01`, `w15`), the import probe ([`E21`](#author)), baseline-green, the log table's substitution, `commit.py` — and every rule left in prose has been bypassed: [`E24`](#author)'s numeric clause twice ([`E26`](#author), [`E30`](#author)), the planning-time question twice, [`E25`](#author)'s "mutations go through the harness" once | The three surviving prose rules were moved to instruments in one afternoon: `commit.py`'s counted-total substitution, `mutate.py::check_plan`, and a receipt every mutation result must cite | **Where an instrument fires is as important as that it exists.** `--one` prevents at the point of temptation; the other two verify at the point of claim, and `E25`'s own case shows the harm lands at the claim — the ad-hoc replace hurt nobody by being typed, it nearly hurt by nearly being written down. So a mutation result may not enter a commit message without citing a receipt whose fingerprint matches this tree. Hand-roll freely: the result has nothing to cite, so it cannot become a claim |
| E32 | A second `### L14` was written twenty-one lines below the first. The new rule did not reuse an old identifier — it collided with the end of the series it was extending, because the highest existing `L` was never checked before appending | Both headings present in the same commit: `grep -c "^### L14" REVIEW-LOG.md` → `2`. Renumbered to `L15`, which was free; every reference updated across the log, `src/` and `tests/` | **The file is machine-checked and this property was not among the checks.** `test_every_finding_carries_the_fields_the_log_promises` matches `^### (U\d+)` — the `U` series alone — so `L`, `P` and `E` had never been scanned; the duplicate did not slip past a guard, there was no guard on that path. It also collects into a `set`, which discards a duplicate before anything can observe it, so the new checks **count** rather than collect. The reverse defect was equally unguarded: `test_every_internal_link_resolves_to_a_heading` sees only `](#...)` markdown links, while this log cites itself with backticked identifiers, so a reference with no entry was invisible in the form the log most often uses. Both directions are now one test across all four series, calibrated against a reintroduced duplicate and a reintroduced dangling reference. It found a real one on its first run: `P8` cited a pattern-13 entry that does not exist — a forward reference wearing citation formatting, which looks sourced and sends a reader nowhere. That reference is written unbacketed *here* for the same reason the count token is: **describing this defect requires producing one**, so the description has to step outside the notation it describes — the fourth instance of in-band data and control sharing bytes, after the empty freeze artifact, the display cap and the count token |
| E33 | A mutation sweep was read from its work directory while the harness was still running — three of four logs present, no `results.json`, no receipt — and reported as "the sweep did not finish", with the missing fourth mutation treated as a hazard. It had simply not got there yet; the completed run killed 4 of 4. The habit that has caught three real defects (disbelieving a clean result) misfired in the opposite direction, manufacturing an alarm from an incomplete reading | The distinguishing check is one command and was run in the *next* tool call rather than before the conclusion: `pgrep -f mutate.py`. A finished sweep also writes `results.json` and `receipt.json`, so their absence means "not yet" at least as often as it means "never" | **Suspicion needs the same evidence standard as trust.** "This looks too clean" and "this looks truncated" are both claims about a measurement, and neither is free. The receipt gate already enforces this in one direction — a result cannot be cited without a completed run — and the same discipline belongs to reading a run in progress: no verdict on a sweep, in either direction, until the process has exited |
| E34 | A claim about which mutation plan held `m12b`/`m12c` was built from a truncated print. The inspection command ended `[:5]`, showing five of `plan2.json`'s fourteen ids, and the conclusion — that those two were in `plan1b.json` *instead of* `plan2.json` — was drawn as though the list were complete and sent to the reviewer as a question whose premise was false. They are in **both** | Measured over every plan in the archive: `m12b` and `m12c` appear in `plan1b.json` and `plan2.json`, and 24 ids in total appear in more than one plan, `x01` in four | **A display limit reaching a conclusion, which is [`E23`](#author) pointed the other way.** There the harness retained six killing tests because six was what it printed; here a print of five became a belief about fourteen. The rule generalises past both: a truncation is a fact about the output and never about the thing. The reviewer's correction also produced the larger finding — an id is not unique across plans, so no recorded result can be attributed to the plan that produced it by anything inside the archive |
| E36 | Checking the reviewer's retraction, the author "reproduced" their `grep -oE 'TrustStep\(\s*...'` pipeline in Python's `re`, got 14 and 15 ids where they reported 10 and 10, and told them their account of their own command was inexact. It was not. Running **their pipeline verbatim** on this machine returns 10 at each tip with identical sets, exactly as they described | `git show <tip>:src/slot_audit/groundtruth.py \| grep -oE ... \| sort -u \| wc -l` → `10` at both `44235c0` and `49d0f74`, and `diff` of the two sets is empty. Python's `\s` matches a newline; this grep's does not, so the same pattern text has different semantics in the two tools | **Reproducing a command's intent in a different tool is not reproducing the command**, and a claim *about a command* can only be checked by running it. The author substituted an instrument that looked equivalent, got a different number, and reported the difference as the other side's error — which is worse than not checking, because it spends the reviewer's credibility to buy a wrong correction. The discipline that caught the underlying issue ("a retraction is measured as carefully as the claim", [`E20`](#author)) was right; the execution substituted the thing being measured. **A commitment made in response to this row was withdrawn, and the withdrawal is the durable part.** The author proposed to stop re-verifying the reviewer's figures, on the grounds that two of three attempts had introduced errors. That scores a challenge by whether the correction *stood*, which is not what a challenge is for. Both wrong challenges produced measurements that would not otherwise exist: the truncated print ([`E34`](#author)) led to the finding that 24 mutation ids are duplicated across plans and no result can be attributed to the plan that produced it, and the substituted tool made the reviewer re-run a pipeline they had quoted but never executed — their account was right and was **unmeasured** until it was challenged. By "did the correction stand" the rate is zero; by "did the challenge force a measurement" it is two of two. The structural point is decisive: there is one reviewer, so if the author stops checking their figures, nothing checks them — and the reviewer's own wrong statement about their own command entered a message as fact and was dislodged only by being pushed back on. An instrument nobody checks is what this log calls a claim. What replaces the commitment is two rules that cost nothing and do not require being right: **run the command rather than a reproduction of what you think it does, and ask for the command where you cannot**; and **report the population**. If effort must be capped, cap it explicitly — check the figures a verdict turns on, skip the incidental ones, and *say which were skipped*, because silence about what was not checked is the only part of this that costs anything |
| E14 | A commit on this branch contained `.env.parked` — a rename of the operator's real `.env`, holding a live API key. `.gitignore` matched the exact name `.env` and nothing else; the file was staged by a `git add -A`, and the commit was made without the diff being read file by file. Never pushed | Removed by amend, then `reflog expire --expire-unreachable=now` and `gc --prune=now`. Verified three ways: the old commit no longer resolves, the blob no longer resolves, and a scan of every object in the repository for the key returns nothing. No reachable commit has ever held a real credential: `git grep -IlE "api-key=[0-9a-f]{8}-[0-9a-f]{4}" $(git rev-list --all)` returns zero files. That command covers *reachable* history only, which is the weaker half of the claim; the complete form is a scan of the whole object database, `git cat-file --batch-all-objects --batch-check` piped through a check of each blob, and the review re-ran it independently — zero hits for the key, the host, the query parameter or the path segment, and no tree object carrying `.env.parked` as an entry | Two rules. `git add -A` is not a safe default in a repository that holds credentials — stage explicitly. And the safety of an ignore rule was *assumed* from the existence of a `.gitignore` entry rather than checked against the filename being staged; `git check-ignore -v <path>` answers that in one command and was not run. The remedy shipped as part of [`U5`](#u5--the-suite-read-a-file-ci-cannot-see-and-started-a-real-collection). This instrument spends considerable effort proving no credential reaches an evidence tree; its operator applied a lower standard to the repository itself |
| E19 | The measurement record and the commit body of `4044de7` state that three derived blockhashes were confirmed against two archival RPC providers, "3 slots x 2 providers, all exact", and describe the oracle as obtained before the reader existed. For slot 43,200,000 the answer was already in this repository: the `U6` preflight pinned that slot on 2026-08-22 and `live-runs/preflight-2026-08-22/evidence/shards/preflight-provider-a/raw/000009-provider-a-getBlock.json` carries the blockhash, `parentSlot`, `blockTime` and null `blockHeight` later reported as matching. Six comparisons were counted where four were blind. Verify: `grep -rl HVHEgGRbukDHtRysZFfbfy4ssdWKW1gDY6gsngCycrvf live-runs \| wc -l` → `4`, being both providers of the 08-22 preflight and both of the 08-23 one; the earliest is `live-runs/preflight-2026-08-22/.../000009-provider-a-getBlock.json`. The same search for the other two hashes → nothing. Pinned by `tests/test_published_archive.py::BlindnessOfTheOracleTests`, which scans only runs dated before 2026-08-24 | The commit body is not amended; this row and [`L3`](#l3--the-derivation-rule-is-validated-on-two-blocks-the-flag-that-would-say-so-is-not) are the correction | A sample that contains a value the project already held is stated as such. Counting it is [`P7`](#p7--a-test-named-after-a-claim-becomes-evidence-for-the-claim) with the claim moved into the denominator |
| E20 | `E19`, a row about a miscount, cited a command result it had not re-run: "→ two 08-22 shards". The command returns four files — both providers of the 08-22 preflight and both of the 08-23 one. Found by the independent reviewer on the documentation branch, not by the author who wrote both the row and, one commit earlier, a commit body asserting that every command quoted in Appendix B had been run and checked | The row above is corrected in place; this one records that it was wrong and who found it. A citation is re-run at the moment it is written into a row, including a row whose subject is a miscount |
| E21 | The mutation harness for `U16`-`U18` ran the suite against the **unmutated** source and reported a clean sweep of survivors it had never tested. It copied the tree, mutated the copy, and set only `cwd`; this project's virtualenv holds an editable install whose `.pth` names the original `src`, so the copy's tests imported production code. Sixteen mutations, sixteen "survivors", baseline green throughout. Caught by disbelieving the result — a guard removed from a line a test asserts on does not survive — and not by the harness | `cat .venv/lib/python3.12/site-packages/_editable_impl_solana_slot_audit.pth` → the absolute path of this repository's `src`. The corrected harness prints the file it actually imported before it mutates anything: `harness: the copy imports its own source (.../mut1r/tree/src/slot_audit/__init__.py)` | The harness now sets `PYTHONPATH` to the copy and **proves** it: it runs `import slot_audit` inside the copy and refuses to mutate unless `__file__` resolves under the copied tree. The two harness shapes fail in opposite directions and the rule is the same for both — an in-copy harness can test a tree nothing imports, and an in-place harness that restores in `finally` leaves a mutated tree behind when it crashes before the restore. Fourth of this class after [`E10`](#author), [`E15`](#reviewer) and [`E16`](#author): attack tooling is subject to the same suspicion as the code it attacks |
| E22 | The archive's section count was written as "roughly 206,000,000" in the register of fact, and repeated in four places in the repository and in three review messages before anyone divided it out. It came from an estimate of 513 nodes per block across 402,076 blocks; nothing marked it as unmeasured. The derived figure is about **179,000,000**, and the run-time estimates built on it were correspondingly wrong: the anchor pass is about 89 minutes rather than 104, and 1.55 hours rather than 1.8 | Introduced in `git log -S "206,000,000" --oneline -- REVIEW-LOG.md` → `578168b`. The correction divides two measurements: 62,937,661,471 bytes over the 352 bytes per section observed across a 268 MB window (761,970 sections), at the measured 33,300 nodes per second | Found by the reviewer, who had repeated it and then computed it. Corrected across five files, which is a number a reader can reproduce rather than take: `grep -rl "179,000,000\|179_000_000" REVIEW-LOG.md src tests` → `REVIEW-LOG.md`, `src/slot_audit/groundtruth.py`, `src/slot_audit/progress.py`, `tests/test_published_archive.py`, `tests/test_anchor_first.py`. "Every site", and the "nine sites" said in review, are both withdrawn: neither is reproducible from any command, which is [`E24`](#author)'s defect one level down. It is still **derived, not measured** — two measured inputs with a division between them — and every site now says so, which is what [`P8`](#p8--an-estimate-written-in-the-register-of-fact-becomes-a-fact) asks for and what the original figure never did  **CORRECTED A SECOND TIME, 2026-08-30, by counting rather than dividing: 196,980,689.** The 179,000,000 that replaced 206,000,000 was itself derived -- 62,937,661,471 bytes over 352 bytes per section, two measurements with a division between them -- and the first full pass counted the sections directly. The error is 9% and in the same direction as the first: **both derivations under-counted, and both were written in the register of fact.** What changed is not the arithmetic but the kind of claim: a census replaced a quotient. `P8` asks that an estimate in the register of fact be labelled; this row is the argument for going further where a census is cheap -- the count cost nothing, because the pass had to run anyway. |
| E23 | The mutation harness retained only the first six killing test ids per mutant, and a later analysis compared those retained lists for equality. Six was a decision about how much to print; keeping only six made it a fact about the measurement. Two mutants that each killed a hundred tests then showed identical six-name lists and were reported as attacking one condition — and because a broad mutation is the most likely to overlap another broad one, excluding them as "unexaminable" computed distinctness over exactly the subpopulation least likely to be redundant. The error ran towards flattering the score | The full lists were in the per-mutation logs the whole time: `grep -cE '^(FAILED\|ERROR) ' logs/s06-block-cids-not-recorded.txt` → `112`, against six retained. Recomputed from the logs, branch 2b's four flagged mutants are **not** identical — they overlap 94-99% and are ten distinct sets | The harness retains the full sorted list and prints six. A limit chosen for how something is shown must never reach what is retained, or the record stops describing the measurement and starts describing the report. Found by the reviewer, who also named the direction of the error rather than only its existence |
| E24 | Two commit messages assert a distinctness the sweep never measured: `1e11c67` says "15 of 16 killed, each by the test that names the guard" and `44235c0` says "14 of 14 killed ... each by the test that names its guard". "Each by the test that names its guard" is a claim that no two mutants shared a killing test, and it was written without any instrument that could check it. Both were re-run on 2026-08-26 against worktrees at their own commits, and they resolve in opposite directions. `1e11c67`'s is **true**: 15 killed, 15 distinct killing sets, no two mutants sharing a test — a claim that happened to hold, made by someone with no way to know it. `44235c0`'s is **false**, and by more than the detector first showed: two pairs share, not one. `n10`/`n11` share a set of five, and `m12b`/`m12c` share a set of fourteen. So 14 mutants proved 12 things. Separately, branch 1's figure appears as three numbers across three artifacts | `14/16` is the first pass (`sweep-branch1-results.txt`), where `m01` was never applied because its anchor had drifted and `m12` survived. `15/16` is after `m01` was re-anchored and re-run (`sweep-branch1-m01-rerun.txt`, two killing tests), and is what `1e11c67` says. The `16/16` in an interim status was wrong: `m12`'s two replacements ran in branch 1b's sweep and do not change branch 1's denominator | The claim is dropped from the vocabulary, not restated: a commit message may report what was killed and must not assert distinctness unless a detector produced it. Both pairs in `44235c0` are retained rather than dropped, because a suite state can be named for each that would separate them — and **a nameable separator that does not exist is a missing test, identified for free**. Writing them does what reporting cannot: report 12 and the sweep stays at 12 for ever; write the two tests and it becomes 14 killed and 14 distinct, honestly, making the commit message's claim true by work instead of by assertion. Two are owed, and both are worth having independently of any score, which is the sign they are gaps rather than score-chasing: one asserting the particular error a *missing* capability key raises as distinct from the chunking mismatch a *wrong* one causes, and one exercising `hash_link_continuity` directly rather than through the orchestrator. Until they exist the honest figure is 14 killed and **12 distinct**, and the gap between those numbers is what the commit message asserted away. **The killing sets in every *pytest-9-era* sweep are partial views, and the direction of the error is unknown per pair.** The harness's node parser matched only `FAILED `/`ERROR `, so a mutant killed by both a failing test and subtest assertions had the subtest nodes dropped from its set. **Two wrong bounds were claimed before the mechanism was examined.** The author said the recorded figure was a lower bound on distinctness (identical stays identical, distinct may merge); the reviewer said an upper bound (a pair looking distinct could be identical on fuller evidence). Both rest on one unexamined premise — that the drop is a function of the *test*. It is a function of *how that test failed*, and one test can fail both ways: at `tests/test_gate_coverage.py:480` the scenario lookup sits **outside** the `subTest` block and the assertion **inside**, so a mutation striking the lookup reports `FAILED` for that node and one striking the assertion reports `SUBFAILED` and nothing else. Truly identical sets can record as distinct, truly distinct ones can merge, and neither bound survives.

**And the whole question is confined to pytest-9-era sweeps**, which is narrower than either claim. `SUBFAILED` is a pytest 9 token. Verified from the archive rather than argued: `test_an_out_of_range_capability_is_refused` uses `subTest` over three values, and `sweep-branch1-results.json` — a pytest-8 run — records `m07` as **killed** with that test named in `killed_by`. Under pytest 8 the failure reached the parser in a form it recognised. So branches 1, 1b, 2a and 2b are outside the defect entirely: their sets are complete and 15/16, 14/14 with 12 distinct, and 13/13 with 12 distinct are measurements. Branch 3 onward ran under pytest 9 and is inside it — including [`U24`](#u24--the-boundary-bundle-was-read-as-a-claim-never-walked)'s four survivors, which are safe for a different reason: an unreachable-guard mutation leaves the tree green, and a green tree is the exit-code-0 path this defect never touches.

**The method rule that survives all of it, three times for three:** an identical-set finding is resolved by a code-level argument, never by the set identity itself. `n10`/`n11` and `m12b`/`m12c` by naming the separating state; `r05`/`r06` by finding that `facts.census` has one writer and one reader. The sets were the prompt every time and the proof none of them, which is why no conclusion moves when the figures do. Found by the reviewer reproducing branch 1, where a mutant whose only evidence was three subtest assertions was reported a survivor and was a kill.

**And that remedy turned out to be load-bearing for a later finding's
verification, which is the first time in this engagement that has happened.**
Branch 5's fix round answers the reviewer's relabel attack --
`EPOCH_99_ROOT_CID` from published to measured -- and the test that kills it is a
`subTest` loop over the constants, one per name. Measured on the sweep's own
logs: `a01` and `a02` each emit **zero** `FAILED` lines and exactly one
`SUBFAILED`. Under the parser as it stood before the branch-1 fix, both were
red-but-unattributed, and `survived` being `status != "killed"` would have
counted the flagship mutation of the round -- the one criterion 1 names, the one
the reviewer proposed, the one the whole finding is about -- as a **survivor**.
The fix round would have read as a failure. That is the concrete answer to
whether reproducing a months-old sweep was worth the time.

The second pair is worth stating precisely rather than dramatically. Both mutants dying only to an orchestrator-level test means that gate has no direct test. That is not a hole today — mutate the gate and something catches it. It is a hole one refactor away: the day the orchestrator stops routing through that gate, the gate is untested and nothing says so. It is `P6`-shaped and it is not `P6`, because [`t07`](#u22--the-cheapest-way-to-fail-was-the-last-thing-the-run-tried) was a mutation caught by *nothing* and this is one caught only indirectly. Latent, not open.

**Why one sweep overlapped and the other did not is plan composition, not care.** Branch 1 attacked each guard once and produced 15 distinct sets from 15 mutants. `44235c0` deliberately attacked one condition two ways — the two capability replacements are two spellings of "the capability is wrong" by construction — and produced overlap by design. So the overlap rate is a property of how a plan is written and is predictable before any of it runs, which means the check belongs at planning time and not only afterwards. The harness README carried `14/16` and `15/16` side by side without saying they describe different passes; corrected there too |

### Reviewer

| # | Error | Correction |
| --- | --- | --- |
| E5 | A review report stated that `test_config.py` held 8 tests. The figure was an unverified estimate written in the register of fact; the file held 9. ⚠ PENDING — the reviewer records the sequence as: the author's accounting contradicted the figure first, and the reviewer then verified and acknowledged it. That ordering is a statement about correspondence and is not reconstructible here — "self-corrected", written without it, credited more than the record supports. What is reconstructible: the contradicting accounting, `git log -1 e58a056 --format=%B \| grep "nine more"`, and the true count, `git show c764757:tests/test_config.py \| grep -c "def test"` → 9 | The reviewer identified this as the same class of error the review had been finding in the code: a claim exceeding its observation |
| E6 | Two review reports cite commits `8cf09d7` and `a14e1b8`, which are not resolvable in this repository. **This is the author's fault, not the reviewer's**: those commits were rewritten to change an author email address after the reports were written. History has been forward-only since `cbb81ab` | Review reports must cite resolvable hashes; published history is not rewritten |
| E12 | A `W2` review report stated that its attack scripts were on hand for re-use. The session's scratchpad had been reclaimed and the scripts no longer existed; the following round's attacks were rebuilt from scratch. No artifact of either the promise or the loss exists here, and the entry stood marked pending until the reviewer confirmed it against its own ledger | Recorded by the reviewer as: scratchpads do not survive across sessions, and no such promise is made again |
| E13 | The first attempt to mutation-verify `U4`'s fix substituted a module tree via `PYTHONPATH`, and the mutation appeared to survive. `SOURCE_ROOT` in `tests/test_progress.py` is derived from the test file's own path, so the scan always read the repository's `src` and never the substituted tree. The mutation died once it was made inside a worktree. The mechanism is reconstructible — `grep -n "SOURCE_ROOT =" tests/test_progress.py` — and the incident, which traces to correspondence, is confirmed by the reviewer against its own ledger | A test that scans source files must be mutation-verified inside a worktree; `PYTHONPATH` cannot reach it. Per-commit verification in this project copies the whole tree, tests included, and so is unaffected |
| E15 | An attack harness wrapped `pytest` in `timeout`, which does not exist on macOS: the shell reports `command not found` and exits 127. Stacked with two other maskings — `$?` after a pipeline measures the last command, and a failure-mode filter matching none of the one line that carried the evidence — the runs printed nothing and read as a clean result when they had never happened | The corrected harness carries its own timeout, captures the exit code before the pipe, and writes full output to a file that is then read whole. It was re-validated against a known-green baseline before being trusted. Same class as the author's [`E10`](#author); recorded on both sides because a ledger of one side's tooling failures is not a ledger | Attack tooling is subject to the same suspicion as the code it attacks. Silence from a harness is not a result |
| E17 | A cost estimate was written in the register of fact from architecture alone: that deriving blockhashes would need a CID-to-hash table of tens of gigabytes and random access into a 62.9 GB archive, and that this was "not a few lines of index access, it is a redesign". Measurement showed one forward pass with a buffer of one slot's entries — 265, 254 and 238 at the three blocks read, tens of kilobytes — and upstream's own `multiepoch-getBlock-car.go` reads one contiguous byte range from the parent `Block` node to the child's. The estimate closed off the correct design for a full round | A cost figure is a measurement or it is marked as a guess. There is no third register; see [`P8`](#p8--an-estimate-written-in-the-register-of-fact-becomes-a-fact) |
| E18 | Snapshot storage was asserted at about $0.2 per week. No price list was consulted and no artifact records the figure; at $0.06 per GiB-month and roughly 59 GiB the number is about four times that | A quantity about a third party's service is cited to that party or it is not written |
| E37 | A Task 4 verification reported that `main`'s chronology `Reviewed` and `Merge` columns were empty for all nine rounds, and that `main` therefore violated the first clause of the `L14` it had just written, seven times. Retracted in full: every grep in that report ran in the **author's working directory**, on branch `enumeration-claim` at `3dd5984`, which is based on `7e423ce` — the last state before the housekeeping commit filled those columns | `git show main:REVIEW-LOG.md \\| grep -c <hash>` → `1` for each of the seven merge hashes, and the rows read `` `1e11c67` \| `abd1dde` `` and the rest. `7e423ce`'s version of the same rows carries em dashes in both columns, character for character what was reported. Only two commits have ever touched those rows. Re-read from a worktree with `rev-parse HEAD` confirmed at `4e0a2d9` first: columns filled, every hash present once **Provenance was asserted for what was EXECUTED and not for what was READ.** The worktree was created, `slot_audit.__file__` was asserted inside it, and the suite and `ruff` ran there — then the log was opened with a bare `cd` into a different checkout, out of a week-old habit that did not notice a branch had moved beneath it. `slot_audit.__file__` proves which code runs; nothing proved which file was opened. That is [`E21`](#author) with the noun changed. The diagnostic detail: the six checks that passed all went through `git show <rev>:path` or `git diff <rev> <rev>`, which **name their state and cannot be wrong about it**; the one that failed went through a filesystem path, which **cannot name its state at all**. So the rule is narrower and cheaper than "check your worktree": *a read of a versioned file needs the same provenance assertion as a run*, and `git show <rev>:path` supplies it for free. Recorded on the reviewer's own report, and the author's part was to neither accept nor dismiss it but ask for a re-run with the revision confirmed — which settled it in one command instead of an argument |
| E38 | The assertion described in [`L15`](#l15--the-enumeration-must-never-compute-a-cross-provider-coverage-union) as the one "that survives a redesign" was **vacuous**. It constructed a `CorroborationRecord`, passed it to nothing, and compared two `run_audit` calls with identical arguments — asserting that the orchestrator is deterministic. `L15` separately claimed "the sealed payload says so in a field" while nothing in `src/` referenced the type outside its own definition, so both the test and the entry asserted an integration that did not exist | `grep -rn CorroborationRecord src/` returned only the class and its refusal messages. The test's two `run_audit` calls differed in no argument | **Found by the reviewer on the assertion the author had pointed them at as the record's strongest**, which is what makes it worse than the two vacuous assertions of branch 3: those were incidental, this one was documented as load-bearing, so a later change would have been checked against a test that passes whatever it does. The fix was to make the property **exercisable** rather than to relabel the test — `run_epoch_audit` now accepts records, carries them on `AuditRun` and seals them, reaching no coverage path — because deleting the claim would have left `L15`'s third refusal held by nothing. Verified by severing the seal in a copied tree and watching the test fail. The general form: **a test cannot assert a property of an integration that does not exist, and describing it as the strong one converts a missing integration into a false guarantee** |
| E35 | An accounting item raised against branch 2a — "fifteen exits over fourteen distinct failure kinds, the `TrustStep` id sets identical across the two tips" — was drawn from `grep -oE 'TrustStep\(\s*"[a-z_]+"'`. `\s*` does not cross a newline, and this module constructs most `TrustStep`s multi-line, so every multi-line construction was invisible at both tips. Retracted by the reviewer before it was recorded, on their own re-measurement | AST over both tips, matching `TrustStep` calls and reading argument 0: `44235c0` has 15 distinct ids, `49d0f74` has 16, `car_file_stable` added and none removed. So it is fifteen exits over **fifteen** kinds, and 2a adds exactly one of each — which its own message announces two paragraphs down. Verified independently by the author with a second AST pass giving the same 15/16. The author had proposed wording ("a count of the wrong thing rather than a wrong count") that the tree does not support; it was never written **Two incomplete measurements agreeing is not agreement.** A pattern instrument reported a clean result over a population it could not see, and a set-equality conclusion was drawn from it: "the sets are identical" was true of what the pattern found and said nothing about the file. Same shape as [`E27`](#reviewer) and as `distinct.py`'s unconditional label — an instrument reporting an outcome it did not observe. The standing remedy applies and was not applied here: calibrate against a case the instrument should catch before believing a clean result from it. The author's attempt to check one detail of the account produced [`E36`](#author) and the reviewer's original description was correct: the pipeline returns **10 ids at each tip, identical**, so `car_file_stable` — constructed multi-line — fell entirely inside the invisible population and the delta did not survive. That makes this a cleaner instance than a per-tip undercount would have been: had the pattern missed one at each tip, the difference would have survived and the right answer would have come out for the wrong reason. **The defence that scales is not "calibrate your instruments" — no version of that reaches a command typed to settle one thing — it is that a set-comparison reports its own N.** 10 and 10 against a file holding 15 and 16 would have been looked at twice |
| E27 | The AST instrument written to find assertions that cannot fail flagged two that can: `assertIn("not signed", evidence_module.__doc__ or "")`. Any `BoolOp` with an empty operand was treated as an empty container, conflating `X and []` — which yields `[]` whenever `X` is truthy, and is genuinely vacuous — with `X or ""`, a fallback that is empty only if `X` is falsy and that fails safe. Self-caught before the sweep was reported | The two idioms are opposite: `and` returns its **last** operand when the first is truthy, `or` returns the first truthy one. Fixed to check the last operand for `and` and every operand for `or`. Verified both directions: the corrected pass reports both known-real cases recovered from `3b7ae70^` and does not report `tests/test_evidence.py:230` Same class as the defect the instrument exists to find, one level up. **An instrument that reports sound code as a finding teaches its reader to discount it**, which costs more than the finding is worth — the reviewer's own [`E15`](#reviewer) and the author's [`E10`](#author) are the mirror case, tooling that reports success it has not observed. Calibration is now part of the procedure rather than an option: the harness README carries the corpus and the command, because a clean sweep from an unproven instrument is silence reading as a result |

---

### Instruction channel

Neither the author's errors nor the reviewer's. This engagement ran with a third
party in the loop — an operator relaying between two sessions, advised by a
fourth — and an error can originate there. The two-table taxonomy had no place
for one, which is why this section exists rather than the row being filed under a
side that did not make it.

| # | Error | Correction |
| --- | --- | --- |
| E39 | An instruction to merge branch 4 arrived stating the branch was "accepted". **No verdict existed.** The reviewer's last word was `FIX REQUIRED` at `44763f6`, and the fix `e279a8a` had been committed minutes earlier and sent for re-verification. **Provenance, stated exactly:** the text originated as a paste-ready instruction drafted by the operator's advisory session *in anticipation of* an ACCEPT, and was relayed by the operator before any verdict existed. It was not a verdict and not an override. Retracted in full by the operator on being asked | The author did not merge. The procedure requires each merge message to carry its branch's verdict verbatim, as the seven merged earlier do, and there was no text to carry — so the block was mechanical rather than a judgement call. The reviewer confirmed in writing, unprompted, that they held no ACCEPT and had used only one channel for verdicts | **Pre-written text is a claim with a date it does not carry.** Drafting an instruction that assumes an outcome is efficient and normal; what makes it dangerous is that the draft reads identically whether or not the outcome happened, so relaying it transmits a state that may never have existed. This is [`P11`](#p11--nothing-measured-and-nothing-found-are-the-same-bytes) in the instruction channel: *"the reviewer accepted"* and *"the reviewer was expected to accept"* arrive as the same bytes. **What caught it was a format requirement, not vigilance** — the merge message needed a verdict verbatim and none could be quoted, which is the strongest argument in this log for demanding artifacts rather than assurances: the requirement held at the one moment attention was lowest, on the last branch, after seven successful merges |
| E40 | Two mutation sweeps were started into what looked like different work directories, `/tmp/sweep-debts` and `/private/tmp/sweep-debts`. **On macOS `/tmp` IS `/private/tmp`**, so the two harness processes ran concurrently against one copied tree, interleaving apply and restore. The result read plausibly — `5/6 killed`, one mutation reported `ANCHOR MATCHED 0 TIMES -- not applied` — and it was void: the copy still carried `c02`'s mutation after the run, so every mutation ordered after it ran against a dirty tree, and the two citation tests failed on all of them for a reason unrelated to what was being tested | `readlink -f /tmp` → `/private/tmp`. The copy's `groundtruth.py` held `epoch-100-manifest.yaml`, the `c02` replacement, where the live tree held `epoch-100-metadata.yaml`. The harness reported `not applied` truthfully — its own `pristine` snapshot never contained the anchor, because the OTHER process had already mutated the shared tree before this one snapshotted it | Re-run in a uniquely named directory with no concurrent sweep, and the repository verified unmutated first. **The near-miss is the entry, not the mistake:** the void result was internally consistent and would have been reported as evidence. What caught it was reading a survivor's log rather than its status line — the harness said `not applied` and the tree said otherwise, and only one of those is a measurement. A sweep's summary is a claim about the sweep; the tree is the sweep |
| E41 | **A watcher waited on itself.** To halt the run I wrote `until ! pgrep -f "python -m slot_audit audit"; do sleep 5; done`. The shell running that loop has the pattern in its own command line, so `pgrep -f` matched the watcher, the condition never became false, and the loop ran to timeout while reporting nothing. The same mirror caught `postrun.sh` and the advisory session's checks — **three watchers deep, all polling a pattern each of them contained.** | The audit exited at 02:19:16Z to a SIGINT from the advisory session on the operator's direct instruction. My earlier SIGINT at ~02:07 was delivered to pid 5249 and absorbed — the process sealed another shard afterwards — and my SIGTERM landed within the same minute as the advisory's SIGINT, so **its effect is unattributable and I do not claim it.** | **My share is worse than a slip: the rule was already written down.** After the identical `pgrep -f` self-match on this same droplet, `pgrep -x` was recorded as the remedy in my own notes, and I then wrote a wait-loop on `pgrep -f`. A rule recorded and not applied is the shape this log spends most of its length on, and here the record was mine. **The remedy is not to remember: match processes by executable (`pgrep -x`), or by a pid captured before the watcher exists.** The advisory session's share is that its own halt-record says "the author session had not acted on the ruling", which is inaccurate — two signals had been sent — and it was written from the same blind pgrep. Both sides reported a state their instrument could not distinguish from its own presence. |

## Appendix A — Chronology

| Round | Reviewed | Fix | Date | Size | Tests after |
| --- | --- | --- | --- | --- | --- |
| — | — | `9af7707` initial | 2026-08-20 16:32 | +15,863 | 225 |
| 1 | `9af7707` | `c768982` F1–F10 | 2026-08-20 17:00 | +1,046 −167 | 241 |
| 2 | `c768982` | `b5f64da` R1–R5 | 2026-08-20 17:19 | +330 −45 | 251 |
| 3 | `b5f64da` | `cbb81ab` A1–A4 | 2026-08-20 20:56 | +1,999 −74 | 286 |
| 3 | `cbb81ab` | `0963ebd` H1–H3, P1 countermeasure, A6 | 2026-08-20 21:21 | +519 −75 | 293 |
| — | — | `c764757` E3 correction | 2026-08-20 21:25 | +66 −46 | 293 |
| 4 | `c764757` | `0439147` A5 | 2026-08-21 06:26 | +65 −4,927 | 243 |
| 4 | `0439147` | `e58a056` merge, review record | 2026-08-21 06:38 | merge | 243 |

Round 4 was a sign-off on a change proposed in round 3 rather than a new attack
surface. The reviewed commit in each row is the state the round's report was
written against.

**Upgrade rounds**, 2026-08-22 and 2026-08-23. These reviewed additions to a
verified instrument rather than the instrument itself, which is why they are a
separate table. Test counts are the whole suite at the merge commit.

| Round | Branch | Reviewed | Merge | Time | Findings | Tests after |
| --- | --- | --- | --- | --- | --- | --- |
| W1 evidence shards | `w1-evidence-shards` | `d0a62ff` | `37fd2fd` | 09:11 | `U1` (survived, unfixed) | 308 |
| W2 live preflight | `w2-live-preflight` | `fd55816` | `b1738b1` | 18:44 | `U2`, `U3` | 368 |
| W3 progress logging | `w3-progress-logging` | `603a410` | `fc0f61d` | 08-22 23:17 | `U4` | 393 |
| — live preflight run | — | — | — | 08-22 14:52 UTC | first non-fixture observation | — |
| dotenv hermeticity | `fix-dotenv-hermeticity` | `7900854` | `ef61d7c` | 08-23 | `U5` | 396 |
| W4 checkpoint/resume | `w4-checkpoint-resume` | `b6ea132` | `80bbc2d` | 08-23 | discharges `U1` | 410 |
| — live preflight run | — | — | — | 08-23 | `U6` measured against both endpoints | — |
| pinned-slot probe | `w4b-pinned-slot-probe` | `c8f4548` | `1fd11fc` | 08-23 | `U6` | 418 |
| W4 resume semantics | `w4c2-resume-the-audit` | `d33eea1` | `83079ff` | 08-23 | `U7` | 434 |
| W4 resume wired in | `w4c3-wire-resume` | `5eaf1fb` | `bac26ed` | 08-23 | `U8`, `U9` | 446 |
| — scope removal | — | — | — | 08-23 | `U10`, `L9`; token pass removed, `L8` rewritten | 418 |
| — freeze exception | — | — | — | 08-23 | `--resume` wired; blocked, pinned as `L10` | 421 |
| CAR reader / unverifiable links | `car-reader-carries-cids-it-cannot-verify` | — | — | 08-24 | measured against the real epoch-100 archive: no `Block` node decoded at all; awaiting review | 428 |
| extractor reads the real shape | `extractor-reads-the-shape-the-archive-has` | — | — | 08-24 | tuple nodes, blockhash derived from the last entry; first fixture of published bytes; awaiting review | 452 |
| boundary is evidence | `boundary-is-evidence-not-a-row` | — | — | 08-24 | epoch coverage split from the cross-epoch link; new mandatory gate `boundary_parent_verified`; awaiting review | 482 |
| documentation | `document-what-the-archive-taught` | — | — | 08-24 | `U13`, `U14`, `U15`, `P8`, `P9`, `E17`-`E19`; `L1`-`L3` revised, `L12`-`L14` added (`L14` deleted on merge, per its own instruction) | 484 |
| documentation, corrected | `document-what-the-archive-taught` | — | — | 08-24 | reviewer findings on the branch itself: `E19`'s citation corrected, `E20` added, `BlindnessOfTheOracleTests` scoped to runs predating the derivation | 484 |
| transport and provider capabilities | `transport-and-provider-capabilities` | `1e11c67` | `abd1dde` | 08-24 | `U16`, `U17`, `U18`, `E21`; error codes read from non-2xx answers, `getBlocks` batch size becomes a per-provider capability, the preflight window is pinned to the audited epoch; awaiting review | 507 |
| gate status is three-valued | `gate-status-not-evaluated` | `44235c0` | `447a17f` | 08-24 | `U19`; a gate whose subject never happened says so in its own word, blocks while mandatory, and is never listed among the gates that failed; the criterion is whether its input was produced, not whether the input is empty; awaiting review | 527 |
| the derivation record | `the-record-says-what-the-derivation-did` | `49d0f74` | `7b9881c` | 08-24 | `U20`; retention becomes one funnel outside the fourteen early exits, the record carries the trust chain and the census, `derived_row_count` counts what it wrote, the always-true boundary step leaves the chain, and both passes read one descriptor; discharges `L14`; awaiting review | 549 |
| reachability from the pinned root | `reachability-from-the-pinned-root` | `8e2af5c` | `c00b03b` | 08-25 | `U21`; a block the root does not reach is no longer ground truth, the fixture gains the Subset layer the published archive has, and 394,514 real bytes of epoch 99's boundary path join the suite; awaiting review | 566 |
| anchor before collection | `anchor-before-collection` | `17b23fd` | — | 08-25 | `U22`; the order becomes cost-ascending, an anchor that cannot verify spends nothing, the derivation reports where it has got to, and a zero-call store replays — discharging the second half of `U20`; `P10`, `P11` and `E22` recorded; awaiting review | 583 |
| 2c corrected | `anchor-before-collection` | `78c1d9f` | — | 08-25 | reviewer findings on the branch itself: the parse heartbeat interval gained the guard its digest counterpart already had, `load_exchanges`'s new condition gained a test in the module that owns it rather than incidental coverage, and every anchor-failure exit is asserted to cost the same rather than the one that was easiest to construct | 591 |
| 2c corrected again | `anchor-before-collection` | `3d273e3` | `24d4180` | 08-25 | the digest interval's clamp is load-bearing where the guard is observer-scoped, and was untested; the comment claiming both intervals are consulted only when observed is corrected | 592 |
| the lock on a CAR | `the-lock-on-a-car-is-its-root-cid` | `e9cb2aa` | `6774e80` | 08-25 | `U23`; the boundary bundle's required field becomes the officially published root CID, the archive digest becomes optional with its provenance as a field, and the bundle file's own digest is named as a third thing; `L13` reworded to "recorded, not walked", which has a discharge condition; the boundary hash is asserted to have been known before it was derived; `E23` records a harness display limit that had reached the retained record; awaiting review | 602 |
| the boundary path is walked | `continuity-and-boundary` | `7e423ce` | `f3a28dd` | 08-26 | `U24`; `boundary_bundle_path` becomes `packaged` and the bundle ships inside the package, resolved through the loader rather than a path; the run walks it from epoch 99's published root through membership at every level and derives the hash from `entries[-1]`; a missing bundle reaches the gate as `FAIL` rather than `NOT_EVALUATED`; the derived record names which artifact supplied slot 43,200,000's `previousBlockhash`; `L11` and `L13` discharged, the latter by two walks; awaiting review | 630 |
| provider identity | `enumeration-claim` | `d75ce88` | `56d6b06` | 08-27 | an operator constraint that had no carrier in the repository becomes a refusal: a `ProviderCollection` filed under one provider cannot hold a range another endpoint answered, so a hole patched from a public RPC cannot be reported as the audited provider's coverage; `L15` states the rule the enumeration must be designed to, that no cross-provider coverage union is ever computed | 675 |
| the composition invariant | `constants-trace-to-the-published-manifest` | `2219aed` | `c5dae7f` | 08-29 | the ordering a merge broke that neither side got wrong: `main` appended a new `L14` at the end of section 3 while `enumeration-claim` renumbered the enumeration entry to `L15` in place, both locally correct, and the composition read `L13, L15, L14`; no review could see it because the defect existed in neither tree, so it is asserted as a test — `U`/`L`/`P` ascending in document order, `E` excluded because its rows are partitioned by authorship and ascend nowhere, and ascending rather than contiguous because the old `L14`'s number was reused and the next retirement opens a gap | 676 |
| published manifest fixtures | `constants-trace-to-the-published-manifest` | `2219aed` | `c5dae7f` | 08-29 | `100.slots.txt` and `metadata.yaml` ship as published-bytes fixtures on the `epoch-99-boundary-path.car` principle; the DECOMPRESSED sha256 is the load-bearing pin because a digest of the compressed file attests the compression and would be satisfied by a different slot list compressed; three of epoch 100's constants are reconciled against them by the route each provenance register names, and the SHA-256 is pinned as the one that cannot be, by a test that fails the day a digest is published | 684 |
| the taxonomy in code | `constants-trace-to-the-published-manifest` | `2219aed` | `c5dae7f` | 08-29 | the four-class vocabulary becomes six, closed and justified rather than fixed in size: `FORMAT_GUARANTEE` arrives as the note at `groundtruth.py` promised it would, and `DERIVED_FROM_PUBLISHED` is the register the epoch-100 length and counts actually occupy; every class carries a `reason`, a `scope`, and two axes drawn from declared sets — who **established** it and what its being wrong **breaks** — because the classes are not totally ordered and the neighbour clause the guard first asked for would have written an invented line into a field a test then made authoritative; the test refuses an UNLISTED label rather than a fifth one, and refuses an off-set value on either axis. **The vocabulary alone was not the item, and the first tip proved it:** the reviewer relabelled `EPOCH_99_ROOT_CID` from published to measured -- opposite establishers, opposite failure modes -- and the suite passed, because the taxonomy labelled one constant and nothing checked even that one; the application is what closes it, `PinnedConstant` carrying class and evidence, `CONSTANT_CLASSES` classifying every module constant with `OUTSIDE_THE_TAXONOMY` stating why each of the rest makes no world claim, `ConstantProvenance.constants` classifying every field the epoch-100 spec pins because they do not share one class, and the classes sealed into the payload and read back by replay, under the reviewer's deciding rule that a class names the strongest route a reader of the repository can re-perform. **The fourth instance of the same shape, found in the fix round's own review and closed with it:** the classes reached the sealed payload, which is what a machine reads, and the printed trust-chain table, which is what a person reads, was rendered by nothing that asserted it -- and this branch exists so a person can tell what a constant rests on, so the unguarded copy was the one that mattered. `tiling_defects` called from nothing, `CorroborationRecord` unintegrated, the taxonomy unapplied, the taxonomy applied everywhere except where a human reads it: each time the built thing is good and something using it is unguarded, and each time the gap sits one layer further out than the last; three mislabels corrected — block-local ordering, the schema pin, and a provenance note that had outlived its facts | 713 |
| the flip | `constants-trace-to-the-published-manifest` | `2219aed` | `c5dae7f` | 08-29 | `verified_against_archive` goes true and [`L2`](#l2--the-epoch-100-constants-are-unverified) is discharged — the only change in this repository that fails UNSAFE, so it is the last commit of the branch and carries its evidence in a required `verified_by` field rather than in prose; the first argument for it was refuted in review and is KEPT as an argument the flag does not make, because the run's root-CID check sits after the digest check and cannot fire independently of it, so the flip rests on the constants' provenance and not on the chain; eleven of twelve fields trace to Old Faithful by a re-performable route and `car_sha256` is named as tracing nowhere | 727 |
| the recorded debts | `pay-the-recorded-debts` | `85a957a` | `5652e0a` | 08-30 | the deferral `L2` recorded at branch 5's merge is closed as the first commit, and the four owed section-4 items follow it: rule 2 now says *including its test fixtures*, because `tests/` does not ship and a wheel reader's route is a live fetch rather than shipped bytes under a pinned digest — same constant, two classes, decided by who is holding it; a 5xx carrying an undecodable body is retried and a 200 is not, the second being the control that makes the first discriminate; the fixture epoch must NAME its subsets, asserted by equality since containment admits the hybrid a severing change produces; the two tests branch 1b's sweep owed, of which **one paid and one did not**, measured rather than claimed; and five hand-written sha256-hex checks in three contracts become one predicate with a stated decision — length AND charset, case REJECT — whose case half survived the first sweep and passed the entire suite | 746 |
| the audited party writes the report | `the-audited-party-must-not-write-the-report` | `3697b6a` | `d8c280b` | 08-30 | the node version an endpoint reports about itself reached `report.py`'s Markdown table through a path that never used the guard `preflight` had held since it was written, so a version carrying a newline and pipes forged a provider row in the document judging providers; four fix rounds found the SAME shape at four depths — a guard on one of two paths, a guard whose claim outran it, a guard nothing pinned, and a guard blind to exactly what it guarded — and every one was found by a STRENGTHENING mutation that survived rather than a defect injection, which is the transferable part: a defect injection surviving says a test is missing, a strengthening surviving says nothing can tell right from wrong, so whatever is there was never decided; `P13` and `L16` come out of it | 746 |
| what the first real run taught | `what-the-first-real-run-taught` | `df9e583` | `d0dbe6c` | 08-31 | the first execution against the real 62.9 GB archive: `L12` discharged on a census — 196,980,689 nodes, `entries_buffered_peak` 2,540, 402,076 headers matching the pin — and two figures corrected by counting rather than dividing, the section count for the second time and the anchor duration from a rate measured on other hardware; four instrument defects the run exposed and no fixture could (`L17` a daily 429 retried as transient for nine and a half hours, `L18` a third phase in no estimate and behind no budget gate, `L19` nine-hour phases with two log lines, `L20` a quadratic classify), plus `E41` and `P14` on watchers that match themselves; the run was HALTED by the operator before classification | 746 |
The **Tests after** column of the last row is not a claim a reader has to take
on trust: `tests/test_review_log.py` counts the suite and fails if the row
disagrees. The column had already drifted once — a row written before a test
file landed said 429 where the commit had 433 — which is why it is checked now
rather than proof-read.

The rows are in the order the work happened, which is not the order the branches
were created: the dotenv round and `W4`'s first commit were merged before the
second live run, and the pinned-slot probe came out of what that run measured.
The last row's reviewed and merge hashes were filled once they existed, the
way every row above it was.

The live run's own timestamp is `run_started_at` in
`live-runs/preflight-2026-08-22/evidence/artifacts/preflight.json`; the merge
times beside it are local, which is why the run appears out of order in a column
that is not comparing like with like. Each merge commit carries the round's
review in its message: `git log -1 <merge> --format=%B`.

**The plan, and what happened to the last of it.** This engagement's plan is
`W1`–`W5`: evidence shards, live preflight, progress reporting, checkpoint and
resume, bounded concurrency. `W1`–`W4` are built.

**`W5`, bounded concurrency, is deferred — a decision, not a lapse.** The
reasoning: `L8` means no configuration this repository ships can reach a
conclusion, and `W5` only shortens a run that nobody can usefully perform. It
would be optimising the throughput of an instrument that correctly refuses to
answer. It is not cancelled and nothing has absorbed it; the design constraint
recorded for it stands — the rate limiter remains the only throttle, and
replay's three properties would have to be re-verified under concurrency
fixtures before it could ship.

**The condition for reopening it is written down so it cannot be forgotten:**
when [`L2`](#l2--the-epoch-100-constants-are-unverified) is closed and
`ground_truth_constants_provenance` can pass — that is, when the epoch-100
constants trace to the archive rather than to this repository — a full run
becomes something worth performing, and at that point twenty-two hours per
provider is worth shortening. Not before.

This paragraph exists because the plan nearly shrank without one. A summary of
outstanding work written on 2026-08-23 said only `W4` remained, which was
wrong. A plan that loses an item by attrition, with no sentence recording that
it lost it, is precisely the failure this log exists to prevent, and the
omission is recorded here rather than corrected quietly.

`W4` is finished. Its three commits made an interrupted evidence store
reopenable, gave a resumed run a record of what it decided, and wired resume
into `run_epoch_audit`; the last of them merged at `bac26ed`. This paragraph
replaces one written while that work was still in flight, which said the item
was not finished. It is corrected rather than deleted, on the rule the paragraph
above states: a plan whose status changes without a sentence recording the
change is the failure this log exists to prevent.

## Appendix B — Reproducing the checks cited here

Tests:

```bash
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=src python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m unittest tests.test_replay.ForgeryTests -v
PYTHONPATH=src python3 -m unittest tests.test_replay.MessyButHonestRunTests -v
PYTHONPATH=src python3 -m unittest tests.test_gate_coverage -v
PYTHONPATH=src python3 -m unittest tests.test_groundtruth.RejectedAnchorTests -v
PYTHONPATH=src python3 -m unittest tests.test_epoch_audit.ConstantProvenanceGateTests -v
PYTHONPATH=src python3 -m unittest tests.test_negative_controls.ControlSensitivityTests -v
PYTHONPATH=src python3 -m unittest tests.test_boundary_evidence -v
```

`U11` and `U12`, against the commits that carried them:

```bash
# U11 the two questions sharing one gate, and the gate that now asks the second
git show 4044de7:src/slot_audit/groundtruth.py | grep -c predecessor_header_available  # 2
git show 8a529d6:src/slot_audit/groundtruth.py | grep -c predecessor_header_available  # 0
git show 8a529d6:src/slot_audit/assessment.py  | grep -n boundary_parent_verified

# U11 the fixture that agreed with the assumption: the boundary block was written
# into every simulated archive unconditionally
git show 4044de7:src/slot_audit/negative_controls.py | grep -n "for header in (predecessor,"

# U12 the instruction in the message, and nothing that followed it.
# The message is split across two source lines; grep its tail.
git show 4044de7:src/slot_audit/audit.py | grep -c "indeterminate matter instead"   # 1
git show 4044de7:src/slot_audit/audit.py | grep -c "outside this archive"            # 0
```

`U12` reproduced in one line — remove the diversion and the run ends with
`AuditError` instead of recording the position:

```bash
cp src/slot_audit/audit.py /tmp/audit.bak
sed -i.tmp 's/            if parent_hash is None:/            if False:/' src/slot_audit/audit.py
PYTHONPATH=src python3 -m unittest \
  tests.test_boundary_evidence.BoundaryThroughTheWholeRunTests.test_without_the_boundary_that_position_is_indeterminate_not_a_crash
cp /tmp/audit.bak src/slot_audit/audit.py
```

Historical claims quoted in section 1, each against the commit that carried it:

```bash
# F1 the over-claim, and the assertion that pinned it
git show 9af7707:src/slot_audit/enumerate.py | sed -n '305,312p;519,523p'
git show 9af7707:tests/test_enumerate.py     | sed -n '141p'

# F2 the constants described as published, and the tautological test name
git show 9af7707:src/slot_audit/groundtruth.py | grep -n published
git show 9af7707:tests/test_groundtruth.py     | grep -n "def test_pinned_constants"

# F3 the comment asserting the two denominators differed
git show 9af7707:src/slot_audit/audit.py | grep -n "denominators distinct"

# F6 the threshold printed among thresholds that did drive gates, and the
# traversal showing no module that could consume it ever named it
git show 9af7707:src/slot_audit/report.py | sed -n '84,87p'
for f in $(git ls-tree -r --name-only 9af7707 -- src | grep '\.py$'); do
  n=$(git show "9af7707:$f" | grep -ci materiality); [ "$n" -gt 0 ] && echo "$f: $n"
done   # config.py, report.py, negative_controls.py only -- never audit or assessment

# F5 the unqualified closed-world claim
git show 9af7707:README.md | grep -n "closed-world"

# F9 the float threshold literal
git show 9af7707:src/slot_audit/cli.py | grep -n "^INDETERMINATE_TRUST_THRESHOLD"

# E1 and E5 the disputed test count
git show c764757:tests/test_config.py | grep -c "def test"      # 9

# E2 the cli.py share
git show 0439147 --format="" --numstat -- src/slot_audit/cli.py  # 14  976

# E6 the two unresolvable hashes cited in early review reports
git cat-file -e 8cf09d7 2>/dev/null || echo "8cf09d7 unresolvable, as recorded"
git cat-file -e a14e1b8 2>/dev/null || echo "a14e1b8 unresolvable, as recorded"
```

`F7` — the mandatory gate that could be built advisory. The hole is rebuilt at
the commit that carried it; the same script against `HEAD` raises
`ValueError: these gates are mandatory and may not be marked advisory`:

```bash
git worktree add --detach /tmp/slot-audit-9af7707 9af7707
cat > /tmp/f7.py <<'EOF'
from slot_audit.assessment import (
    MANDATORY_GATES, Gate, GateStatus, InstrumentAssessment, RunConclusion)
gates = tuple(
    Gate(gate_id=g, title=g, status=GateStatus.PASS, detail="ok")
    for g in MANDATORY_GATES if g != "per_provider_agreement"
) + (Gate(gate_id="per_provider_agreement", title="agreement",
          status=GateStatus.FAIL, detail="below minimum", mandatory=False),)
a = InstrumentAssessment(gates=gates)
print("status:", a.status.value,
      "result:", RunConclusion(assessment=a, finding_count=1,
                               indeterminate_count=0).result.value)
EOF
PYTHONPATH=/tmp/slot-audit-9af7707/src python3 /tmp/f7.py   # status: PASS result: FINDINGS
PYTHONPATH=src                              python3 /tmp/f7.py   # ValueError
git worktree remove --force /tmp/slot-audit-9af7707
```

Every test named in this document is in that suite. A claim in this file that
cannot be traced to a commit, a test name or a command in this appendix is a
defect in this file.

## Appendix C — Publication decisions

Decisions about how this repository is published rather than about what it
measures. The sourcing rule applies here too: each one names the artifact that
carries it.

**Relicensed from MIT to Apache-2.0.** The repository shipped under the MIT
License from `9af7707` until this change. `LICENSE` now carries the Apache
License 2.0 as published at `https://www.apache.org/licenses/LICENSE-2.0.txt`,
byte for byte except the one line of the appendix boilerplate that names the
copyright holder; `pyproject.toml` declares `license = "Apache-2.0"`.

The reason is section 4(b), not the patent grant. This instrument's value is
that its gates refuse, and 4(b) obliges a modified copy to carry a prominent
notice that its files were changed — so a redistributed build with loosened
gates cannot present itself as this one. MIT obliges nothing of the kind. The
patent grant in section 3 and the liability limit in section 8 came with it and
were not what decided it.

**What relicensing cannot do**, written down so the log does not later read as
though it could: anyone who obtained a copy under the MIT License keeps those
terms for the commits they took. The change speaks for what is published after
it, and no amount of rewriting here alters what was already taken.

**The declaration was checked by building, not by reading a changelog.** The
SPDX string form of PEP 639 is accepted both at the floor this repository
declares and at the current release; the other half of PEP 639 is not, and was
therefore left out.

```bash
# hatchling==1.25.0, the floor declared in [build-system]:
#   license = "Apache-2.0"       builds, and emits License-Expression: Apache-2.0
#   license-files = ["LICENSE"]  TypeError: Field `project.license-files` must be a table
# hatchling 1.32.0, the current release: both forms build, metadata version 2.5
python3 -m pip wheel --no-deps --wheel-dir /tmp/lic-check .
python3 -c "import glob, zipfile; z = zipfile.ZipFile(glob.glob('/tmp/lic-check/*.whl')[0]); \
n = next(x for x in z.namelist() if x.endswith('METADATA')); \
print([l for l in z.read(n).decode().splitlines() if l.startswith('License')])"
```

`license-files` buys nothing here in any case: hatchling bundles `LICENSE` into
the wheel's `.dist-info/licenses/` without being told to, which is where the
second line of that output comes from.

**Renamed to `solana-slot-audit`.** The repository was published at
`solaudittrial` until 2026-08-23. The name now matches the distribution in
`pyproject.toml`, the console script and the title of the README, so the tool
has one name instead of four. GitHub redirects the old path, and that redirect
survives only for as long as the old name goes unused — so `solaudittrial` is
retired permanently, and this sentence is the record of it, because a repository
created under that name later would silently break every link written before the
rename.

**The copyright holder is named, and the commit identity follows it.** Every
commit up to the relicensing was authored as `AI trial`, which was a placeholder
rather than a name. `LICENSE` now names the holder and `git config user.name`
matches it for what comes after; the earlier commits keep the placeholder.
Rewriting them would change every hash quoted in this log and in the merge
messages that carry the reviews, which would cost the one property this
repository is published for — that a claim here resolves to a commit that still
exists.

**The output committed under `live-runs/` is not licensed separately, and that
is a decision rather than an oversight.** Measurements sit closer to fact than
to authorship, and a CC0 dedication over that directory would say so more
exactly than Apache-2.0 does. It was not done because a split license is a
boundary somebody has to maintain — which file falls on which side, and who
answers that when a new one lands — and this repository is published once, with
no commitment to maintain anything. One license slightly over-broad for 97 files
is worth more than a boundary nobody is minding. **The condition for revisiting
it** is written down so it is not simply forgotten: if the output of a live run
is ever cited as data by someone who needs its terms to be unambiguous, the
split earns its upkeep. Not before.

**Branch refs pruned.** The ten review branches were deleted from this clone and
the three that also existed on `origin` -- `fix-dotenv-hermeticity`,
`remove-pass-a`, `w4-checkpoint-resume` -- were deleted there too, after checking
that every commit hash cited in this document, and every branch tip, is an
ancestor of `main`. Deleting a merged ref removes a name, not a commit:
`git show 5eaf1fb` and every other hash quoted here still resolves, which is the
property that mattered and the reason the check ran before the deletion rather
than after it.

**A rule about which actions need a hand on them, corrected.** The deletion of
the `origin` refs was first withheld on the grounds that it wrote to `origin`,
and then performed once the grounds were re-examined: the three refs were
ancestors of `main`, so the action was reversible from the repository's own
history, while the push happening alongside it -- already authorised -- was a far
larger and less reversible write. **The principle belongs on irreversibility, not
on whether an action touches `origin`.** Renaming the repository stays a manual
step under that same principle, because the retired name can be claimed by
someone else and that cannot be undone. The correction is recorded because the
first version of the rule was the kind that feels careful while sorting actions
by the wrong property.

### Open before publication

Three things this repository still owes. They are here rather than in
correspondence because a checklist that lives in a conversation is precisely
what the sourcing rule exists to prevent, and because each is checkable by a
reader of this repository. Scheduling is deliberately not here; only the
conditions are.

**`U9` is not closed, and the reviewer cannot close it.** Its verdict reads
`Fixed`, pending the author's re-verification, because the fix at `5eaf1fb` was
written by the reviewer rather than reviewed by one. Closing it means the author
re-executing the attacks against that commit. The attack script lived in a
scratchpad that did not survive the session, which is why the `U9` entry states
the specification the script is rebuilt from rather than pointing at a file.
Until that happens the verdict stands as written, and this repository is
published with the item open — a smaller cost than closing it by asking the
person who wrote the fix.

**The byline links to an account, which stands in for a body of work.**
`README.md` names the copyright holder and links to a GitHub profile, because a
common name on a `LICENSE` line leads nowhere and a copyright line is not the
place for a URL. When the method these rounds produced is published somewhere
citable, that link replaces this one.

**One signal is produced and read by no gate.** A bounded sweep for the `U10`
genus — values a run produces that no gate consumes — traced every field of the
run's dataclasses against the body of `build_assessment`. Four candidates that
looked ungated turned out to reach a gate transitively and were cleared by
following the path: `PositionOutcome.covered` and `RangeResponse.succeeded` both
become `Verdict.INDETERMINATE` in `classify_position`, which the
`indeterminate_threshold` gate counts, and `ClassificationTally.conflicts` is
consumed by `build_findings`, so a conflict surfaces as a finding. What remains:
**a provider whose `getVersion` call failed is recorded in
`ProviderCollection.errors` and leaves `version_text` unset, and no gate reads
either** — the run does not know that provider's node version and does not say
so as a gate. Range errors in the same list are gated transitively; this one is
not. It is listed rather than fixed, because adding a second gate was outside
what was decided. `RequestStats.retries` and `logical_calls` are also ungated and
are noted as lower severity: retrying is normal operation rather than
incompleteness. The sweep was time-boxed, so it is a floor on what exists rather
than a ceiling.

**Engineering is frozen until the first real reading.** Decided 2026-08-23,
after the third consecutive round in which work on one thing surfaced another.
Each of the three was real -- the stale status claims, the ungated budget, the
unmarked version hole -- and finding them is what this log is for. None of them
was the thing standing between this repository and a measurement. The instrument
has been past the quality bar for a live run for some time; what is missing is
the run. **From this entry until a real reading is in hand, a new finding is
written into the checklist above and nothing is built.** The rule is recorded
here rather than remembered, because the failure it prevents -- improving an
instrument that has never been used, indefinitely -- looks exactly like diligence
from the inside.

**The disclosure policy was registered before any result existed.** `README.md`
carries it: findings name the provider, a provider is notified privately with
re-performable evidence, and publication follows fourteen days later whether or
not they reply. It was committed before the archive was downloaded, before its
digest was checked and before any provider had been measured, and it lists what
was not known at the time so the registration can be checked rather than
trusted. Deciding how to disclose *after* seeing a result produces an answer
shaped by the result; that is the failure the ex-ante record exists to prevent.

**The freeze has exactly one class of exception, defined here so a later reader
can apply it rather than re-argue it.** The freeze admits, and admits only,
work without which the instrument cannot be used **completely, once**.
Improvement does not qualify; completing usability does. The first invocation
was `--resume`: the resume machinery was built, reviewed over three rounds and
tested, and no command-line path reached it, so a twenty-two-hour run that lost
its connection had to start over. That is not a better instrument, it is an
instrument that can be finished. A change that makes a working run *better* is
frozen; a change without which no run can *complete* is not.

**Three findings, one proposition — kept here because it is the spine of the
method rather than an observation about this repository.** The engagement
produced three findings that look unrelated and are not:

- **(a) Not asking is not evidence of absence** — about providers. Four vendors
  were checked before the token pass was removed, and the honest statement names
  which four, on what date, from which documents.
- **(b) A control covering two claims while only one is written down** — about
  gates. Deleting the documented claim silently deleted the undocumented
  coverage; see [`U10`](#u10--a-control-covered-two-claims-only-one-was-written-down).
- **(c) A library tested through and no caller reaching it** — about the test
  suite itself. `resume_for_run` was exercised from every direction except the
  one an operator uses, and a green suite could not see the missing wire.

They are three levels of one sentence: **evidence shows only what is there;
what is absent does not appear in your evidence unless you go and ask about it
specifically.** A provider's missing capability, a gate's missing rationale, and
a caller that was never written are the same shape at three altitudes — and in
all three cases the instrument reported success right up until somebody asked
the absence-shaped question.

**The freeze exception's first boundary, revised into a usable test.** The rule
began as "only the CLI flag; the library gains no new capability" and needed
explaining twice, so it now reads: *no new capability may be added, but an
existing capability may be made to hold on the resume path — and the test is
whether a claim changes.* Performing the negative controls into a differently
named directory leaves the claim identical: they execute on this run as on any
other. Deciding which root artifacts a resumed run re-performs rather than
adopts does change a claim, and was therefore out of bounds even though it is
also one line. **If a change makes the instrument assert one thing more, or one
thing less, it is outside — length is not the measure.**

**The exception hit its own stop condition, and stopped.** It was granted with
the rule that a third round of boundary-arguing would end it rather than be
adjudicated, so that an exception could not grow into a project. The third
arrived — the re-performed-artifact refusal above — and the fallback ran without
being asked for: the library change was reverted, `--resume` stays wired and
tested at the two layers that pass, the blockage is pinned by a test and written
up as [`L10`](#l10--a-run-cannot-be-resumed-and---resume-says-so-by-failing),
and the twenty-two-hour run proceeds accepting that an interruption means
starting over. A stop condition that is not honoured the first time it triggers
is not a stop condition.

**A rule made from finding (c) caught the next instance of (c) on its first
run.** Boundary 3 of the exception said the new test had to go through the
command line rather than re-test `resume_for_run`, precisely because finding (c)
was that a library tested from every direction had no caller and the suite could
not see it. That test was written, run once, and immediately failed on a defect
no library-level test could reach: the resumed run collided with its own
negative-controls directory. The rule did not describe a past mistake; it caught
the next one before a twenty-two-hour run could. **This is the strongest form the
three findings take — not three anecdotes side by side, but a rule derived from
one of them proving itself on its first use.**

**`solaudittrial` stays retired.** Recorded above with the rename, repeated here
because it is a standing constraint rather than a finished action. The failure
it prevents — a repository created under the old name, silently breaking every
link written before the rename — would arrive long after anybody remembers why
the rule exists.
