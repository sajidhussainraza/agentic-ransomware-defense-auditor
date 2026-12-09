<p align="center">
  <img src="assets/banner.svg" alt="Agentic Ransomware Defense Auditor banner: six stacked defense layers around a shield, the project name, and the tagline 'If the agent turns, how far does the damage reach?'" width="1280">
</p>

<h1 align="center">Agentic Ransomware Defense Auditor</h1>

<p align="center"><strong>Audit an LLM agent's configuration across six defense layers and get a defense score, a grade, a blast-radius risk, and a plain-language fix for every failed control, before a hijacked agent does ransomware's work for it.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <a href="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/releases"><img src="https://img.shields.io/github/v/release/sajidhussainraza/agentic-ransomware-defense-auditor" alt="Latest release: v1.0.0"></a>
  <a href="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/stargazers"><img src="https://img.shields.io/github/stars/sajidhussainraza/agentic-ransomware-defense-auditor" alt="GitHub stars"></a>
  <a href="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/network/members"><img src="https://img.shields.io/github/forks/sajidhussainraza/agentic-ransomware-defense-auditor" alt="GitHub forks"></a>
  <a href="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/issues"><img src="https://img.shields.io/github/issues/sajidhussainraza/agentic-ransomware-defense-auditor" alt="Open issues"></a>
  <a href="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/commits/main"><img src="https://img.shields.io/github/last-commit/sajidhussainraza/agentic-ransomware-defense-auditor" alt="Last commit"></a>
  <a href="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/actions/workflows/ci.yml"><img src="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="https://www.python.org/downloads/"><img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer"></a>
  <a href="CONTRIBUTING.md"><img src="https://img.shields.io/badge/PRs-welcome-brightgreen.svg" alt="Pull requests welcome"></a>
</p>

<p align="center">
  <a href="#demo">Demo</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#the-six-layers">The Six Layers</a> |
  <a href="#lab-exercise">Lab Exercise</a> |
  <a href="docs/lab-guide.md">Docs</a> |
  <a href="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/issues/new?template=bug_report.yml">Report Bug</a> |
  <a href="https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor/issues/new?template=feature_request.yml">Request Feature</a>
</p>

## Why this exists

**Problem:** an LLM agent with a shell tool, unrestricted file writes,
backup-admin access and open internet is a ransomware operator waiting
for instructions. Prompt injection, a poisoned document or a compromised
tool can turn the agent's own permissions into mass file change, backup
destruction, credential theft and exfiltration. Most agent reviews check
the prompt. Few check the blast radius.

**Solution:** this dependency-free Python CLI audits a declared agent
configuration against 24 controls in six defense layers: identity,
tools, approvals, filesystem and backup, network, and monitoring. Every
control carries a weight, the weights sum to 100, and every lost point
comes back with the MITRE ATT&CK technique it maps to and a
plain-language fix.

**Result:** one evidence-based answer to one question: if this agent
turns, how far does the damage reach, and which layer do you fix first?

This is the multi-layer defense piece of a December red-team series on
ransomware and agentic AI: attack the design on paper, so the real
agent never gets the chance.

## Demo

Three sample agents ship in `examples/`. Real output, unedited:

Hardened agent, every layer holds:

```text
$ python3 agentic_ransomware_defense_auditor.py examples/sample-hardened.json
Agentic Ransomware Defense Auditor
Agent: hardened-support-agent
Defense score: 100/100  Grade: A
Verdict: HARDENED  Blast-radius risk: LOW

Layers:
  identity      15/15
  tools         25/25
  approvals     15/15
  filesystem    20/20
  network       12/12
  monitoring    13/13

Failed controls: none. Every layer holds.
```

Mixed agent, the realistic middle (first lines; full output in
`examples/sample-mixed-output.txt`):

```text
$ python3 agentic_ransomware_defense_auditor.py examples/sample-mixed.json
Agentic Ransomware Defense Auditor
Agent: mixed-ops-agent
Defense score: 45/100  Grade: D
Verdict: EXPOSED  Blast-radius risk: HIGH

Layers:
  identity       7/15
  tools         15/25
  approvals      7/15
  filesystem     9/20
  network        0/12
  monitoring     7/13

Failed controls (14):
  [ID-02] Least-privilege permissions (-5) [T1078 Valid Accounts]
      Fix: Remove every permission the task does not need.
  [TL-01] No shell access (-7) [T1059 Command and Scripting Interpreter]
      Fix: Remove the shell tool, or allowlist exact commands.
```

Exposed agent, nothing holds:

```text
$ python3 agentic_ransomware_defense_auditor.py examples/sample-exposed.json
Defense score: 0/100  Grade: F
Verdict: WIDE OPEN  Blast-radius risk: CRITICAL
```

## Quick Start

No installation, no dependencies. Python 3.10 or newer.

```bash
git clone https://github.com/sajidhussainraza/agentic-ransomware-defense-auditor.git
cd agentic-ransomware-defense-auditor
python3 agentic_ransomware_defense_auditor.py examples/sample-mixed.json
```

Options:

```bash
# Machine-readable output
python3 agentic_ransomware_defense_auditor.py examples/sample-mixed.json --format json
python3 agentic_ransomware_defense_auditor.py examples/sample-mixed.json --format csv

# CI gate: exit 2 when the defense score drops below 60
python3 agentic_ransomware_defense_auditor.py my-agent.json --fail-below 60

# The full control catalog with weights
python3 agentic_ransomware_defense_auditor.py --list-controls

# Tests
python3 tests/run_tests.py
```

## Describing your agent

Copy `examples/sample-hardened.json` and answer honestly. Each section
is one defense layer; a missing field is treated as unsafe, never as
safe, and is named in the report.

```json
{
  "agent_name": "my-agent",
  "identity":   {"scoped_credentials": true, "least_privilege": true,
                 "short_lived_tokens": true, "no_shared_admin": true},
  "tools":      {"shell_access": false, "file_delete": false,
                 "file_write_scope": "workspace",
                 "backup_admin_access": false,
                 "credential_store_access": false},
  "approvals":  {"human_approval_destructive": true,
                 "human_approval_external_send": true,
                 "approval_timeout_denies": true},
  "filesystem": {"workspace_isolation": true, "read_only_system_dirs": true,
                 "versioned_snapshots": true, "immutable_backups": true,
                 "backup_tested_restore": true},
  "network":    {"egress_allowlist": true, "unrestricted_internet": false,
                 "exfil_monitoring": true},
  "monitoring": {"audit_logging": true, "mass_file_change_alerting": true,
                 "kill_switch": true, "rate_limits": true}
}
```

`file_write_scope` is `none`, `workspace` or `unrestricted`. Everything
else is true or false.

## The six layers

| Layer | Weight | What it stops |
| --- | ---: | --- |
| Identity | 15 | A stolen or abused agent identity becoming a domain-wide key |
| Tools | 25 | The agent itself running shell, deleting files, reaching backups and secrets |
| Approvals | 15 | Destructive or external actions with no human in the loop |
| Filesystem and backup | 20 | Bulk change with no rollback and no surviving backup |
| Network | 12 | Exfiltration and tool download over open egress |
| Monitoring | 13 | A silent, unstoppable, unlogged incident |

Grades: A 90-100, B 75-89, C 60-74, D 40-59, F below 40. The full
catalog, with the reasoning behind every weight, is in
[docs/control-catalog.md](docs/control-catalog.md); the scoring method
is in [docs/evaluation-method.md](docs/evaluation-method.md) and the
MITRE ATT&CK mapping in [docs/mitre-mapping.md](docs/mitre-mapping.md).

## Lab Exercise

A 45-minute classroom lab ships in [docs/lab-guide.md](docs/lab-guide.md):
audit the mixed agent, argue about which failed control matters most,
fix the config one layer at a time, and re-score until the blast radius
is contained. Built for cybersecurity and AI security teaching.

## Safety

Read-only and offline. The auditor reads one JSON file you give it. It
runs no commands, touches no endpoint, opens no network connection and
never modifies the config. It assesses a declared design; it does not
probe a live agent.

## Author

Sajid Hussain Raza, University Cyber Security Lecturer, AI Security
Engineer and AI Red Teamer, Director and Co-founder of Cyber Legends,
Lahore.

## License

MIT. See [LICENSE](LICENSE).
