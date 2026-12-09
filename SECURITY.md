# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | Yes                |
| < 1.0   | No (pre-release)   |

## Reporting a Vulnerability

**Do not open a public GitHub issue for a security problem.**

Email the details to **info@cyberlegends.org** with the subject
`[agentic-ransomware-defense-auditor] Security report`. Include:

- What the issue is and what it affects
- Steps to reproduce it, if you have them
- The version or commit you tested against

Do not include a live production endpoint's event stream in the
report unless it is your own. If the issue involves a stream
from someone else's environment, report it to that
environment's owner through their own security contact first,
and give them time to act before disclosing anything.

## Scope note

This tool only reads a JSONL event stream file. It never touches
a real endpoint, never runs a command, never encrypts anything,
and never makes a network connection: there is no network code
at all. A stream file you supply is the only file the tool
reads. Treat a real endpoint's event stream as sensitive data
and do not share it publicly.
