# Live runs

Output from runs against real endpoints, committed so that claims about them are
reconstructible rather than asserted. Everything here was produced by the tool in
this repository; nothing in it was edited by hand.

## `preflight-2026-08-22/`

The first observation this repository has ever made that did not come from a
fixture. Two mainnet endpoints, six declared probes each, `--window 5000`.

Verify it independently, without trusting anything written about it:

```
python -m slot_audit verify-evidence --evidence-dir live-runs/preflight-2026-08-22/evidence
```

`console-output.txt` is what the command printed, kept verbatim.

**What is not here, on purpose.** The endpoints appear only as SHA-256
fingerprints, which is what the tool records — never a URL, and never the API key
one of them carried. That property is asserted by
`tests/test_preflight.py::ProviderProseTests::test_the_whole_preflight_output_tree_carries_no_credential`
against fixtures, and this directory is the first time it has been exercised
against a real credential. The scan that cleared it before committing is
reproducible: no file here contains `api-key`, `://`, or either provider's host.

**What this does not establish.** Two endpoints answering as expected is a fact
about two endpoints. It is not a fact about Solana, and the codes table in this
build still reports itself as unverified — see `REVIEW-LOG.md` `L7`.
