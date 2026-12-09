# Contributing to Agentic Ransomware Defense Auditor

Thanks for helping make Agentic Ransomware Defense Auditor better.
This is a small, dependency-free tool, and contributions that
keep it that way are especially welcome.

## Quick steps

1. Fork the repository and clone your fork.
2. Create a branch for your change:
   `git checkout -b fix/describe-the-change`
3. Make the change. Keep the tool Python standard library only; do not
   add third-party dependencies.
4. Add or update tests in `tests/` for any behaviour you change.
5. Run the full suite and make sure all tests pass:
   `python3 tests/run_tests.py`
6. Run a smoke check of the CLI:
   `python3 agentic_ransomware_defense_auditor.py --events examples/sample-attack.jsonl`
7. Open a pull request describing the change and why it helps. Fill in
   the pull request template.

## What to work on

- A new indicator family, with a MITRE technique, a weight, a
  severity, tests, and a README entry in the indicators table. Do not
  add a family you have not run through the detector: a family
  whose weight breaks the 100-point total, or whose severity is
  wrong for its destructiveness, makes the score lie.
- A corrected weight or threshold for a family that misleads, with
  the reasoning and a test that pins the new numbers. The
  scoring is deliberately simple: every change must come with a
  test that pins the behaviour.
- A new sample event stream (built-in or example JSONL) that models
  a real pre-encryption pattern, with its expected score, grade,
  alert level, and finding count pinned by a test. Use synthetic
  events only, never a real endpoint's stream.
- Better plain-language wording for a finding or its reason.
- Documentation fixes, typo corrections, and clearer examples.
- Bug reports: include the command you ran, the sample involved
  (use the shipped samples or a synthetic stream, never a real
  endpoint's event stream from a production system), and the
  output you got versus what you expected.

## Ground rules

- Only analyse event streams you own or have permission to
  analyse. This tool is for scoring your own endpoints' streams,
  not for reading other people's endpoint data.
- Never include a real endpoint's full event stream in an issue or
  a pull request. Use synthetic examples (the shipped sample
  streams) in examples, as the sample files do. Redact hostnames,
  usernames, and IP addresses first.
- The indicator set is a detection baseline, not an instruction
  manual. Do not add indicators that ask for working malware,
  exploit code, or step-by-step intrusion instructions. Indicators
  stay at the level of observable endpoint events.
- Keep the tool dependency-free (Python standard library only).
- Do not claim MITRE techniques that do not apply. The techniques
  in the indicators table are the real ATT&CK IDs for the behaviour
  each family covers; the mapping and its limits are documented in
  [docs/mitre-mapping.md](docs/mitre-mapping.md).
