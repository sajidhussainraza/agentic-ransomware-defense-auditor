# Control catalog

24 controls, six layers, weights sum to 100. Run
`python3 agentic_ransomware_defense_auditor.py --list-controls` for the
live catalog; this page explains the reasoning.

## Identity (15)
Scoped credentials (5) and least privilege (5) decide whose keys the
attacker inherits. Short-lived tokens (3) shrink the window. No shared
admin (2) keeps one agent's compromise from becoming everyone's.

## Tools (25)
The heaviest layer, because tools are what a hijacked agent acts with.
No shell (7) removes the general-purpose weapon. Confined writes (6)
cap mass file change. No delete tool (5), no backup-admin access (4)
and no credential-store access (3) close the classic ransomware moves.

## Approvals (15)
Human approval for destructive actions (7) is the last human checkpoint.
Approval for external sends (4) guards exfiltration. A timeout that
fails closed (4) matters because attackers wait out tired approvers.

## Filesystem and backup (20)
Workspace isolation (5) and immutable backups (5) are the recovery
guarantee. Versioned snapshots (4) enable rollback, read-only system
dirs (3) protect recovery paths, and a tested restore (3) proves the
backup is real.

## Network (12)
An egress allowlist (5) plus no unrestricted internet (4) remove the
exfiltration and tool-download channels. Exfiltration monitoring (3)
catches what the allowlist misses.

## Monitoring (13)
Audit logging (4) and mass-file-change alerting (4) make the incident
visible. A kill switch (3) makes it stoppable. Rate limits (2) make
bulk abuse slow enough to notice.
