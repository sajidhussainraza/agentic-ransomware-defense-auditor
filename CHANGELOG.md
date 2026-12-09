# Changelog

## [1.0.0] - 2026-12-08

### Added
- Agentic Ransomware Defense Auditor: dependency-free Python CLI that
  audits a declared LLM-agent config across six defense layers
  (identity, tools, approvals, filesystem and backup, network,
  monitoring) with 24 weighted controls summing to 100.
- Defense score, grade A-F, verdict, blast-radius risk, per-layer
  scores and a plain-language fix with MITRE ATT&CK mapping for every
  failed control.
- Text, JSON and CSV output, `--fail-below` CI gate, `--list-controls`.
- Three sample agents (hardened 100/A, mixed 45/D, exposed 0/F) with
  recorded outputs, a 45-minute classroom lab guide, and a test suite.
