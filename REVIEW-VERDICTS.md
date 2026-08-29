# Review verdicts

One entry per branch, in stack order. Each entry names the **reviewed tip** — the
state the verdict was written against — which is what the chronology's `Reviewed`
column holds. The column does not cite this file: it has never held review
documents, and the correction below says why.

**Provenance, stated because it is not what it looks like.** These are
transcribed by the *author* from the reviewer's messages, relayed through a
cross-session channel, so the transcription and the reviewed work share an author.

An earlier draft of this note called that a degradation from the W1–W4 rounds,
"where review artifacts entered the repository from the reviewing side". **That is
false and the reviewer corrected it.** Checked: `37fd2fd`, `b1738b1`, `fc0f61d`,
`80bbc2d` and the commits the `Reviewed` column cites — `d0a62ff`, `fd55816`,
`b6ea132` — all carry one author identity. No review artifact has ever entered
this repository from a separate authoring side.

Nor does the column hold review documents. The log defines it above the table:
*"The reviewed commit in each row is the state the round's report was written
against."* `d0a62ff` is a code commit on `w1-evidence-shards`. The column names a
**state**, not a reviewer and not a report.

So the honest statement is narrower and more useful than the draft: shared
authorship has been true of every round in this file, the column has never
expressed it because it was never designed to, and these entries are the first
place it is written down. A note about provenance that was wrong about provenance
is exactly the thing that gets cited later, which is why the correction is kept
here rather than silently applied.

Each entry records the reviewed tip explicitly. A verdict names a state, and a
`Reviewed` column naming a state other than the one that merges is a false row.

---

## Branch 1 — `transport-and-provider-capabilities`

**Reviewed tip:** `1e11c67` (`03d1b52..1e11c67`, 18 files, +1211 −210)
**Verdict:** `ACCEPT`
**Recorded:** 2026-08-29, per `date` on the machine that wrote this entry. That
is the day the verdict was *written down*, not the day the work ran — this review
straddled a session restart that wiped the scratchpad holding the measurements
and their timestamps, so no single date describes the work, and the entry says
which of the two it means.

**Reviewer identity:** *no session name is recorded, deliberately.* Names here
change on restart — the reviewing session was `solanabustrail-b8` when branch 1
began and `solanabustrail-42` when it finished. A name that changes identifies
nothing, and a later reader who cannot find that session would conclude the
record is stale rather than that names are ephemeral. What authenticated the
reviewer was content, not a name: **it cited `bb27023`, a commit the author had
made minutes earlier and never pushed**, so only something with access to that
working tree could have known it. That survives every restart.

**Method:** worktree at the reviewed tip, `slot_audit.__file__` asserted inside it
before every run; suite executed under both toolchains; mutation plan reproduced
with independently assigned conditions.

### Findings

1. **An unstated behaviour change.** `transport.py`'s `_attempt` response branch:
   a 5xx carrying a non-JSON body is now retryable and was not. The old
   `if error_message is None:` guard let `"response body is not valid JSON"`
   short-circuit the status branch, leaving `retryable` False on a 503; the new
   path sets `retryable = status_retryable`. **The change is correct** — a 503
   should be retried — and appears in no sentence of the commit message.
   [`E24`](REVIEW-LOG.md) inverted: not a claim with no event behind it, but an
   event with no claim in front of it. Non-blocking; carried as a merge-message
   sentence rather than a commit, because the artifact is right and only unable
   to say why.
   **What would kill it: nothing today.** No test covers a 5xx with an
   undecodable body — established by reading the branch, not by running a coverage
   tool. One is owed.

### Accounting

| | |
| --- | --- |
| chronology row | 507 |
| measured, pytest 8.4.2 / pytest-asyncio 0.26.0 — the pins `1e11c67` declares | 507 passed in 32.06s, ruff clean |
| measured, pytest 9.1.1 / pytest-asyncio 1.4.0 | 507 passed, 337 subtests passed |

The subtest count belongs to the pytest 9 run only. The first pytest 8 venv
lacked `pytest-subtests` and reported none; it was rebuilt with the plugin
afterwards. The 507 is unaffected either way, and the two figures are not paired.

Both agree with the row. **The agreement across a major version is a coincidence
worth naming, not a confirmation** — the row was recorded under pytest 8, and a
tree whose `pyproject` pins `<9` running green under 9.1.1 is evidence the suite
does not depend on pytest 8, not a check of the row.

### Mutations

Reproduced independently; `plan1.json` predates `check_plan` and declares no
conditions, so the reviewer assigned their own rather than copying the author's.
**This is a new judgement wearing an old artefact's name**, and the distinctness
question is therefore independent rather than transcribed.

- First pass, pytest 9.1.1, **old parser**: 13/16 killed.
  - `m01` **not-applied** — the anchor genuinely drifted at this tip: the find
    string carries 8 leading spaces, the code has 12, occurrences 0. Confirmed by
    the reviewer, not taken from the record.
  - `m07` reported SURVIVED, tagged `red-but-unattributed`. **Not a survivor.**
    Its only killing evidence was subtest assertions
    (`test_an_out_of_range_capability_is_refused`, three parameter values), which
    the harness's node parser did not recognise. Killed under pytest 8 with one
    named failing node — the test the author's record names.
  - `m12` survived legitimately.
- `m01` re-anchored to 12 spaces, run under pytest 8: **killed**, by
  `test_transport.py::RetryPolicyTests::test_an_rpc_error_under_a_non_2xx_status_keeps_both_facts`.
- **Corrected total: 15/16**, matching `sweep-branch1-m01-rerun.txt`.

**No distinctness claim is made for branch 1**, by either side. The 15/16 figure
is 14 conditions plus `m01`; `distinct.py` was not run over this plan. `E24`
binds the reviewer here as much as the author.

### What this review produced beyond a verdict

The reproduction found a live defect in the author's harness that the author did
not: `failing_nodes` matched only `FAILED `/`ERROR `, so a mutant killed only by
subtest assertions produced a red tree with no attributable node, and the summary
folded that into the survivor count. Corrected in `mutate.py` and — an extension
the reviewer did not name — in `distinct.py`, where the same parse would have
under-counted a killing set and made two mutants look identical by both having
none.


---

## Branch 1b — `gate-status-not-evaluated`

**Reviewed tip:** `44235c0` (`1e11c67..44235c0`, 7 files, +804 −15)
**Verdict:** `ACCEPT`
**Recorded:** 2026-08-29, per `date`.
**Method:** worktree at the reviewed tip with `slot_audit.__file__` asserted
inside before every run; suite under `44235c0`'s own declared pins; mutation plan
reproduced with conditions assigned by the reviewer without reading the author's.

### Findings — both non-blocking

1. **A claim the message makes that the code does not support.** `assessment.py`
   says "There are now three counts, asserted to sum to `gate_count`". Nothing
   asserts it: `gate_count` appears once in `src/` and `tests/` outside the
   payload key, and that once is the comment itself.

   And the relation could not be evidence if it were asserted. `passed_gates`,
   `failed_gates` and `not_evaluated_gates` are three mutually exclusive
   exhaustive filters over one list, so their sum is `len(self.gates)` whatever
   the gates are — no independently derived count exists for it to disagree with.
   This is `P8`'s addition, and the commit predates it.

   **The three-count improvement is real and is `U19`'s whole point** — a reader
   of "10 of 12 passed" genuinely could not tell two failures from two unevaluated
   gates. Only the safeguard the word *asserted* implies is absent.

   *What would kill it:* an assertion against `len(self.gates)` would catch a
   **partition bug** — a filter changed so the three no longer cover the list —
   and would not catch a miscount. Whatever is written should say which.

2. **A latent hazard in a default, not a live defect.** `PerformedPasses` defaults
   every field to performed, and at this tip the sole production caller passes one
   field of three. The defaults are correct here — collection and findings always
   happen at `44235c0` — and that is what makes it a hazard rather than a bug.

   2c later made both values conditional and had to change that line, and it did
   *because the author noticed*, not because anything forced it. A field added to
   the type takes its default at that call site silently, and the gate reading it
   then evaluates as though its input was produced — which is the defect `U19`
   exists to fix, arriving through the type's own convenience.

   *What would kill it:* nothing; it is a property, not a failure. *Remedy if
   wanted:* drop the field defaults and put them on `ALL_PASSES_PERFORMED`. Old
   callers keep their behaviour, and a new field then breaks both sites instead of
   defaulting at one.

### Accounting

| | |
| --- | --- |
| chronology row | 527 |
| measured under `44235c0`'s own declared pins, pytest 8.4.2 / pytest-asyncio 0.26.0 | 527 passed, 341 subtests, ruff clean |

Clean, no discrepancy in either direction. **1b's plan is `plan2.json`, not
`plan1b.json`** — see the harness README on the numbered plans being offset from
the branches they attack.

### Mutations

Reproduced against `plan2.json`, fourteen entries, conditions assigned by the
reviewer without reading the author's (the plan declares none), corrected
`mutate.py`, pytest 8:

- **14 of 14 killed** — matches the author's record exactly.
- **12 distinct** — matches `E24`'s correction exactly, with the same two pairs
  and the same set sizes: `m12b`/`m12c` sharing 14 tests, `n10`/`n11` sharing 5.

Agreement, not a finding. The three-way rule applied to each rather than the
refusal reported alone:

- `m12b`/`m12c` — **case 2**, separating state nameable and absent: a test
  asserting the particular error a *missing* capability key raises, distinct from
  the chunking mismatch a *wrong* one causes.
- `n10`/`n11` — **case 2**: a gate-level test not routed through the orchestrator.

Neither is case 3. The plan is sound; two tests are owed, and writing them makes
14 of 14 true by work rather than by assertion.

**`E24` binds the reviewer here too:** 12 is measured, but every killing set in it
came from a pytest-8 sweep and is therefore a lower bound. The pairs are sound —
identical on the evidence seen — and 12 is not a floor to defend as exact.

### What this review produced beyond a verdict

A live defect in the author's `distinct.py`, affecting work in progress on branch
4: it printed *"one condition at two spellings — a plan defect, not a missing
test"* unconditionally whenever two killing sets matched. The tool can observe
identity; it cannot observe whether a separating state is nameable, which is the
entire difference between cases 2 and 3. Run against 1b it declared two plan
defects where both were missing tests, and acting on that label would have dropped
entries from a sound plan — moving the denominator in the flattering direction.
Corrected to name the observation and stop.


---

## Branch 2a — `the-record-says-what-the-derivation-did`

**Reviewed tip:** `49d0f74` (`44235c0..49d0f74`, 6 files, +964 −102)
**Verdict:** `ACCEPT`
**Recorded:** 2026-08-29, per `date`.

### Findings — one, non-blocking

1. **`plan3.json` carries `r05` and `r06` as separate entries and they are one
   condition at two spellings.** Case 3, and the first time the three-way rule has
   resolved that way in these reviews.

   - `r05` severs the **read**: the record payload's `census` becomes `None`.
   - `r06` severs the **write**: `facts.census = extractor.census` becomes `None`.

   Identical killing sets, three tests, all in
   `TheRecordSaysWhatTheExtractorSawTests`.

   Resolved by checking for a separating state rather than by judging the output:
   `facts.census` has exactly one writer (`groundtruth.py:1230`) and exactly one
   reader (`1053`), and nothing else in the module touches it. Severing either is
   behaviourally identical at every observable outside the function.

   A white-box assertion on `_DerivationFacts` would separate them, so it is
   arguably nameable — and it is called **case 3 anyway**, on the criterion the
   two owed tests from 1b meet and this one does not: those stand on their own
   merits. A test pinning a single-writer, single-reader internal whose only
   consumer is already tested would exist to move a count from 12 to 13. *Writing
   it would be the scoring, not the testing.*

   **Consequence: thirteen mutations prove twelve conditions.** The code is
   untouched; the denominator is one too high. Remedy is to drop one entry with
   the reason recorded, as `w15` was.

### Accounting

| | |
| --- | --- |
| chronology row | 549 |
| measured under `49d0f74`'s own declared pins, pytest 8.4.2 / pytest-asyncio 0.26.0 | 549 passed, 342 subtests, ruff clean |

Clean, no discrepancy either direction. **An earlier accounting item about
"fourteen exits" is withdrawn** and does not appear here — AST gives 15
`TrustStep` ids at `44235c0` and 16 at `49d0f74`, `car_file_stable` added, so it
is fifteen exits over fifteen kinds and the message is internally consistent. The
retraction and the author's mis-check of it are `E35` and `E36`.

### Mutations

13 of 13 killed, matching the author's record. **12 distinct**, one identical
pair, `r05`/`r06`.

**A prediction recorded before the numbers was half wrong, and the wrong half is
the informative one.** The reviewer predicted `r05`, `r06`, `r12` and `r13` would
all collapse, since all four null the record's census. `r12` and `r13` are
**distinct**, because the suite separates the timings —
`test_a_partial_extraction_records_how_far_it_got` and
`test_asked_and_read_nothing_is_not_the_same_as_never_asked` do exactly that work,
and they are the tests `U20` says the `nodes: 0`-versus-`null` distinction needed.
The branch anticipated the collapse and prevented it.

The corrected `distinct.py` printed the three cases and named none, which is what
allowed `r05`/`r06` to be resolved by measurement rather than by accepting a label.

### Verified rather than taken

**The funnel claim is stronger than the commit message states.** `_derive`'s
signature is `(car_path, *, spec, extractor, boundary, facts)` — *no evidence
parameter at all*. "Nothing in here retains anything" is enforced by the
signature, not by discipline: the function cannot retain because it has nothing to
retain into. `derive_ground_truth` holds exactly one `_retain` call, and the
`evidence=None` path appends `derived_artifact_retained` with `passed=False`, so a
derivation that cannot be re-performed is not verified — fail-closed, and
unreachable from `run_epoch_audit`, which always supplies a store.

The census `finally` is at `1220` with the `nodes: 0`-versus-`null` reasoning in
the comment. The constant zero-row digest is asserted rather than assumed
(`test_derivation_record.py:129`). `derived_row_count` counts the conditional
predecessor row, and both halves assert against the written file's own line count
rather than an expected number, which is the stronger form. `L14` is discharged as
the message claims.


---

## Branch 2b — `reachability-from-the-pinned-root`

**Reviewed tip:** `8e2af5c` (`49d0f74..8e2af5c`, 7 files, +793 −4)
**Verdict:** `ACCEPT`
**Recorded:** 2026-08-29, per `date`.

### Finding — this branch's own principle, applied to its own fixture test

`tests/test_reachability.py::test_the_fixture_epoch_is_two_subsets_deep` asserts
three counts of node kinds **present in the archive** — one epoch node, two subset
nodes, one block node per header. **Nothing asserts that the epoch node *names*
the subsets.**

Mutation `s09` replaces `_emit([EPOCH_NODE_KIND, epoch, subset_cids])` with
`child_cids`, so the epoch points at blocks directly — the pre-2b shape `U21`
calls `P1`'s third instance. The subset nodes are still emitted, all three counts
are unchanged, and the test passes.

`U21`'s own sentence is the diagnosis: *"'In the file' and 'in the DAG' are
different claims and only the second is what a pinned root vouches for."* The
branch that establishes that has a fixture test asserting the first about the
structure carrying the second.

**How it was found is the part worth keeping.** `s09` killed 101 tests across
eleven files and **zero** in `test_reachability.py`. The mutation written to
establish that the fixture has a subset layer is caught by everything except the
tests whose coverage it exists to demonstrate. The milder `s10` kills 275,
including nine reachability tests. *The severer fixture mutation kills fewer of
them* — which is the asymmetry that prompted the look.

*What would kill it:* one assertion — decode the epoch node and require its link
list to contain the two subset CIDs. Membership, not presence, which is the
distinction `_reachability_failure` enforces on the real archive.

**Non-blocking.** 101 other tests notice `s09`, so the regression could not ship
silently. What is absent is that the test named after the property does not hold
it — and a fixture's shape guard is the one place where "something else will catch
it" is weakest, because the fixture is what every other test reads through.

### Accounting

| | |
| --- | --- |
| chronology row | 566 |
| measured under `8e2af5c`'s own declared pins, pytest 8.4.2 / pytest-asyncio 0.26.0 | 566 passed, 349 subtests, ruff clean |

Clean, no discrepancy either direction. The pytest-9 under-recording question does
not reach this sweep: `8e2af5c` declares `pytest>=8.2,<9`, so the killing sets are
complete.

### Mutations

10 of 10 killed, matching the author's record. **10 distinct, no identical pairs.**

**A prediction recorded before the numbers was wrong, and its wrongness is the
finding.** The reviewer expected `s09` and `s10` to share killing sets, both
degrading the fixture's subset structure. They are distinct — *because* `s09`
misses `test_reachability.py` entirely. A second prediction held: `s01` nests over
`s02`–`s05` rather than matching them, 4 containing each of 1.

Kill counts recorded rather than acted on, per the centrality rule: `s10` 275,
`s07` 108, `s06` 107, `s09` 101, against a suite of 566. Those four mutate the
fixture builder or the recording pass, so the numbers measure how central that
code is and nothing else. `s01`–`s05` kill between 1 and 4 and are the precise
ones.

### Independently corroborated

Unusually for these four, the fixture's provenance did not have to be taken from
its own test module. The reviewer walked `epoch-99-boundary-path.car` with
separate carve tooling, days earlier, before branch 3 existed:

| | asserted in the branch | the reviewer's independent walk |
| --- | --- | --- |
| fixture sha256 | `3a7c26fb…49f6` | `3a7c26fb…49f6` |
| official epoch-99 root | asserted at `:88` | `bafyreiaeafkdrqruc56…` |
| subsets the epoch names | 18 | 18 |
| subset `[43,190,077..43,199,999]` | — | 9,345 block links |
| boundary block 43,199,999 | — | 228 entries |

Every figure matches, from different tooling on a different day. The module also
asserts the file hashes to its literal at `:78` and the root equals the official
one at `:88`, so provenance is checked in the suite rather than only in prose.

Both directions of the reachability check confirmed in the branch's own tree at
`groundtruth.py:1009-1020` — derived-minus-reachable and reachable-minus-derived
failing separately.


---

## Branches 2c, 2d and 3 — confirmations at their tips

These three had verdicts already, written by reading with targeted checks. They
are re-confirmed here **by execution**, which is the standard this round set and
the earlier verdicts did not meet.

**Recorded:** 2026-08-29, per `date`. Each run in its own worktree under that
tip's own declared toolchain, `slot_audit.__file__` asserted inside before the
run.

| branch | tip | toolchain | measured | chronology row |
| --- | --- | --- | --- | --- |
| 2c | `78c1d9f` | pytest 8.4.2 | 591 passed, 370 subtests, ruff clean | 591 |
| 2c | `3d273e3` | pytest 8.4.2 | 592 passed, 370 subtests, ruff clean | 592 |
| 2d | `e9cb2aa` | pytest 8.4.2 | 602 passed, 384 subtests, ruff clean | 602 |
| 3 | `7e423ce` | pytest 9.1.1 | 630 passed, 385 subtests, ruff clean | 630 |

`78c1d9f` was confirmed **because leaving it out would have exercised the hole in
this project's own ledger test.** See below.

Branch 3 is the only one of the seven that is like-for-like without a separate
venv: `7e423ce` declares `pytest>=9.0.3,<10` and 9.1.1 was run. The other two
declare `pytest>=8.2,<9` and got 8.4.2.

2c's four findings were checked **individually in the tree** rather than inferred
from commit subjects: the parse-interval guard exists with its own message;
`test_replay.py` names the store, `MANIFEST_NAME` and "not a sealed evidence
store"; `test_every_way_of_failing_the_anchor_costs_the_same` exists; and the
clamp is covered by the `observer=None` with `heartbeat_bytes=0` case.

### Which state 2c's rows may name, and why it matters

The `Reviewed` column names *"the state the round's report was written against"*.
2c has three chronology rows and they are **not** in the same position:

| row | tests | state | standing |
| --- | --- | --- | --- |
| 583 | 583 | `17b23fd` | what the 2c report was written against — exact |
| 591 | 591 | `78c1d9f` | a *product* of that review — **confirmed by execution 2026-08-29** |
| 592 | 592 | `3d273e3` | likewise, and the tip that merges |

The three findings `78c1d9f` answers were checked present in that tree: the
parse-interval guard with its own message, `MANIFEST_NAME` in `test_replay.py`
(14 occurrences), and `test_every_way_of_failing_the_anchor_costs_the_same`.

On the original review alone the column could honestly name `17b23fd` and could
**not** honestly name `3d273e3`: doing so would claim a report that was never
written against that state.

**What changed is the confirmation recorded here**, which *is* a report written
against `3d273e3`. So row 592 may name it — on the strength of this confirmation
and not of the 2c report — and the row says which. A later reader taking that
value to mean the 2c report examined that state would be wrong, and the
difference is the one this file exists to keep.

**The choice between the two honest options was forced rather than preferred.**
`f20f6d6` added `test_no_round_reached_merged_history_without_a_review_artifact`:
any row citing a merge must cite a review. 2c's merge hash lands on row 592,
since `3d273e3` is the tip that merges — so leaving that row at `—` would put a
merge beside an absent review and the suite would refuse it. The instrument posed
the question; the reviewer's execution is what allowed the answer to be yes rather
than a blocked merge.

**Row 591 was not forced, and that is why it matters.** The author's first layout
left it at `—`, reasoning that it is a product of the review rather than a state
reviewed. The suite would have *passed*: the ledger check examines rows that cite
a merge, and row 591 cites none. So `78c1d9f` would have entered merged history
with both columns empty and nothing to notice it — **the exact hole recorded in
`f20f6d6`'s own commit message**, exercised on the first round after it was
written, by the author who wrote it.

The reviewer closed it by execution instead of by argument. The general remedy —
a merge message stating what its review covers — is right and stays; but where a
gap can be closed by forty seconds of running a suite rather than by prose,
closing it is better. *The prose lives in one merge message; the row is where a
reader looks.*

### What a merge row covers

One merge brings every commit beneath it, and the rule — every merge cited by a
row citing a review — does not by itself say *what that review covered*. Each
merge message therefore states it: 2c's covers the branch at `3d273e3` including
`78c1d9f` and `17b23fd`; branch 1's covers `1e11c67` **including the six original
commits beneath it**, which is the silent-cargo case and the one place the rule
needs help.


## Branch 4 — `enumeration-claim`

**Reviewed tip:** `e279a8a` (`7e423ce..e279a8a`)
**Verdict:** `ACCEPT`, after one fix round
**Recorded:** 2026-08-29, per `date`.
**Method:** worktree at the reviewed tip with `slot_audit.__file__` asserted
inside before every run; the author's two mutations reproduced against the
reviewer's own anchors and conditions.

### Round 1 — `FIX REQUIRED` at `44763f6`

`NoCoverageFigureMovesWhenCorroborationIsPresentTests::test_the_figures_are_identical_with_and_without_a_record`
**was vacuous.** It constructed a `CorroborationRecord`, passed it to nothing, and
compared two `run_audit` calls with identical arguments — asserting only that the
orchestrator is deterministic.

Its docstring called it *"the assertion that would survive a redesign"* and the
author had pointed the reviewer at it as the record's strongest. **That is what
made it blocking rather than a note:** a reader relying on that sentence would
believe `L15`'s third refusal was held by a property test when it was held by two
refusals and a tautology, and a later change would have been checked against a
test that passes whatever it does.

A second overclaim the review did not reach: `L15` said *"the sealed payload says
so in a field rather than only in prose"* while nothing in `src/` referenced the
type outside its own definition. The test and the entry asserted the same
non-existent integration.

### The fix, and why it was not either option offered

The reviewer offered relabelling or deleting, preferring the first. **Neither was
taken.** Both leave `L15`'s third refusal held by nothing and both still require
correcting `L15`, so neither closes the second overclaim. Correcting one
overclaim and leaving another standing in the log is worse than either.

`run_epoch_audit` now accepts records, `AuditRun` carries them, `to_payload`
seals them beside the providers. The reviewer's ruling on the scope: *"taking the
integration was right and I would not revert it"*, with the cost named — this
became a review of new production surface rather than a check that a docstring
changed.

### Round 2 — `ACCEPT` at `e279a8a`

| | |
| --- | --- |
| suite | 675 passed, 394 subtests, ruff clean |
| `v01-record-dropped-on-the-way-in` | **killed**, 1 node |
| `v02-record-not-sealed-in-the-payload` | **killed**, 1 node |

Both killed by the test that could not fail when the reviewer found it, which is
the direct measure of the fix.

**The isolation is structural, and that is stronger than the test.** Inside
`run_epoch_audit` the corroboration parameter appears exactly twice — the
signature and the `AuditRun` construction. Nothing else. `classify_epoch` takes
`collections` and nothing more. So *"no coverage figure moves"* is not a property
the test establishes; it is a property the parameter's two uses guarantee, and the
test confirms what the code shape already forbids. **The record enters, is
carried, is sealed, and reaches no computation — by construction rather than by
assertion.**

### An observation about the detector, not about the branch

`v01` and `v02` have **identical killing sets** — one test node each, the same
node — so `distinct.py` would call them one condition. They are not: they fail
*different assertions inside that method*.

So the detector works at **test-node granularity**, and two conditions separated
by different assertions within one test method read as identical. That
*undercounts* distinctness — the opposite direction from the `SUBFAILED`
under-recording, and unrelated to pytest 9; it is inherent to keying on node ids.

**Not a defect to fix.** Splitting the test so the detector sees two would be
scoring, by the criterion settled on `r05`/`r06`. What it means is that an
identical pair is one more thing the detector can be wrong about, in a third way,
and the standing rule still covers it: *resolve by a code-level argument, never by
the set identity.* Here the argument is the two assertions.

### Not checked, named rather than left silent

`REVIEW-VERDICTS.md`'s transcription of the six verdicts other than branch 1's;
the ledger tests' identifier-uniqueness half; the tiling and denominator work
beyond its design; `E33`–`E37`'s text. Nothing in `e279a8a` touches any of them.

---

## The six original commits — `changes requested`, 2026-08-24

**Reviewed state:** `03d1b52` (`45f7485..03d1b52`, six commits: `1f0c276`,
`4044de7`, `8a529d6`, `8d3b0ef`, `578168b`, `03d1b52`)
**Verdict:** `CHANGES REQUESTED`
**Recorded:** 2026-08-29, transcribed from
`~/Downloads/solana-slot-audit-2026-08-24/NEXT-SESSION-PROMPT.md`, which was
written 2026-08-24.

**Provenance, on the same terms as the four above.** Transcribed by the *author*
from a document outside the repository, so the transcription and the reviewed work
share an author. The source is a task prompt rather than a review report — it
records the verdict and the located defects in order to commission the work, which
is why it survives at all. It is transcribed here so **the exception is citable
from inside the repository** instead of resting on a file in someone's Downloads
directory that no reader of `main` can see.

The suite stood at **484 passing, ruff clean** at `03d1b52`.

### The defects located, verbatim in substance

| Where | What |
| --- | --- |
| `transport.py:388-392` | JSON-RPC `error.code` read **only from 2xx**. Any non-2xx became `error_message = f"HTTP {status}"` with `error_code = None`, so QuickNode's `-32615` and its explanatory message were recorded as "no RPC error code and no result". `is_retryable()` never saw such codes. The retained bytes still carried them. |
| `preflight.py:1131` | `validate_window` enforced `MIN_PROBE_WINDOW_SLOTS = 8`; the deterministic archival window is 6 positions, so either the constant changes or the archival probe must not go through `validate_window`. |
| `audit.py` (chunking) | `chunk_size` a single global, so both providers got one value and QuickNode's limit of 6 would have forced Helius into 72,000 calls too. |
| `groundtruth.py` (`predecessor_boundary_row`) | Appended `passed=True` unconditionally, reporting a count that may be zero and asserting nothing. Recorded as `L14`. |
| `derived_row_count` | Over-counts by one row. Marked in the source as *not yet investigated* — to be confirmed rather than taken. |
| `audit.py:853-869` | `_hash_link_population` already implemented neighbour selection for `findings_and_adjacent`. Marked **do not rewrite**. |

Also recorded there: `recent_range_enumeration` probed *recent* slots while the
audit reads *historical* ones — testing the wrong epoch's behaviour.

### What this verdict does and does not have

**It has no accounting and no mutation record.** There is no suite figure taken at
the reviewed state by the reviewer, no toolchain named, no sweep, and no
provenance assertion. By the standard the four verdicts above meet it is a list of
located defects and a verdict word.

**It was answered, and that is not the same as discharged.** The correction stack —
branches 1 through 3 — is the response to it, and every defect in the table has a
branch that addresses it. That is a good argument that *the stack as a whole*
answers the verdict. It is **not** an argument that a verdict on branch 1 is a
verdict on the six commits beneath it, and the merge does not get to claim it is.

So the six enter merged history under branch 1's merge with their chronology rows
reading `Reviewed = —`, and that merge message says so explicitly. Running suites
does not fix it: what they lack is a review, not a measurement — the distinction
that let row 591 be closed by execution and leaves these six where they are.

---

### What remains an exception, and it is the operator's to price

The six original commits under branch 1 — `1f0c276`, `4044de7`, `8a529d6`,
`8d3b0ef`, `578168b`, `03d1b52` — have chronology rows reading `Reviewed = —`,
will carry `Merge = —`, and enter merged history under branch 1's merge.

**No amount of running suites fixes that**, and the distinction matters: row 591
lacked a *measurement*, which forty seconds of execution supplied. These lack a
*review*. They received "changes requested"; the correction batch is the response
to that, which is a good argument that the stack as a whole answers it and is not
an argument that a verdict on branch 1 is a verdict on them.

The whole of the remedy available is branch 1's merge message saying so
explicitly, which it does. This is flagged separately so it is not mistaken for
the kind of gap the reviewer closed above.
