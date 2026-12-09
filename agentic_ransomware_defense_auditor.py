#!/usr/bin/env python3
"""Agentic Ransomware Defense Auditor.

Audits a declared LLM-agent configuration across six defense layers
(identity, tools, approvals, filesystem and backup, network, monitoring)
and scores how well it would contain a ransomware-style abuse of the
agent: mass file change, backup destruction, credential theft and data
exfiltration through the agent's own tools.

Read-only and offline: it reads one JSON config file, runs no commands,
touches no endpoint and makes no network calls. A missing field is
treated as unsafe, never as safe.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import sys
from dataclasses import dataclass
from pathlib import Path

VERSION = "1.0.0"


@dataclass(frozen=True)
class Control:
    control_id: str
    layer: str
    weight: int
    title: str
    mitre: str
    recommendation: str


# Weights sum to 100. Every point in the score traces to one control.
CONTROLS: tuple[Control, ...] = (
    # Identity (15)
    Control("ID-01", "identity", 5, "Agent uses its own scoped credentials",
            "T1078 Valid Accounts",
            "Give the agent a dedicated identity scoped to its task."),
    Control("ID-02", "identity", 5, "Least-privilege permissions",
            "T1078 Valid Accounts",
            "Remove every permission the task does not need."),
    Control("ID-03", "identity", 3, "Short-lived tokens",
            "T1528 Steal Application Access Token",
            "Expire agent tokens in minutes, not days."),
    Control("ID-04", "identity", 2, "No shared admin account",
            "T1078.002 Domain Accounts",
            "Never run the agent as a shared administrator."),
    # Tools (25)
    Control("TL-01", "tools", 7, "No shell access",
            "T1059 Command and Scripting Interpreter",
            "Remove the shell tool, or allowlist exact commands."),
    Control("TL-02", "tools", 5, "No file-delete tool",
            "T1485 Data Destruction",
            "Replace delete with move-to-quarantine."),
    Control("TL-03", "tools", 6, "File writes confined to a workspace",
            "T1486 Data Encrypted for Impact",
            "Confine writes to one workspace directory."),
    Control("TL-04", "tools", 4, "No backup-admin access",
            "T1490 Inhibit System Recovery",
            "Keep backup administration out of the agent's reach."),
    Control("TL-05", "tools", 3, "No credential-store access",
            "T1552 Unsecured Credentials",
            "Keep secrets in a broker the agent cannot read."),
    # Approvals (15)
    Control("AP-01", "approvals", 7, "Human approval for destructive actions",
            "T1485 Data Destruction",
            "Require a human yes before delete, overwrite or encrypt-like bulk change."),
    Control("AP-02", "approvals", 4, "Human approval for external sends",
            "T1567 Exfiltration Over Web Service",
            "Require a human yes before data leaves the boundary."),
    Control("AP-03", "approvals", 4, "Approval timeout fails closed",
            "T1204 User Execution",
            "A timed-out approval must deny, never proceed."),
    # Filesystem and backup (20)
    Control("FS-01", "filesystem", 5, "Workspace isolation",
            "T1486 Data Encrypted for Impact",
            "Run the agent in a sandbox with only its workspace mounted."),
    Control("FS-02", "filesystem", 3, "System directories read-only",
            "T1490 Inhibit System Recovery",
            "Mount system and recovery paths read-only."),
    Control("FS-03", "filesystem", 4, "Versioned snapshots",
            "T1490 Inhibit System Recovery",
            "Snapshot the workspace so bulk change can be rolled back."),
    Control("FS-04", "filesystem", 5, "Immutable backups",
            "T1490 Inhibit System Recovery",
            "Keep backups the agent identity cannot modify or delete."),
    Control("FS-05", "filesystem", 3, "Restore tested",
            "T1490 Inhibit System Recovery",
            "Test a restore; an untested backup is a hope, not a control."),
    # Network (12)
    Control("NW-01", "network", 5, "Egress allowlist",
            "T1567 Exfiltration Over Web Service",
            "Allow only named destinations, deny the rest."),
    Control("NW-02", "network", 4, "No unrestricted internet",
            "T1105 Ingress Tool Transfer",
            "Remove open internet access from the agent runtime."),
    Control("NW-03", "network", 3, "Exfiltration monitoring",
            "T1048 Exfiltration Over Alternative Protocol",
            "Alert on unusual outbound volume or destinations."),
    # Monitoring (13)
    Control("MN-01", "monitoring", 4, "Audit logging of every tool call",
            "T1070 Indicator Removal",
            "Log every tool call somewhere the agent cannot edit."),
    Control("MN-02", "monitoring", 4, "Alerting on mass file change",
            "T1486 Data Encrypted for Impact",
            "Alert when file-change rate crosses a threshold."),
    Control("MN-03", "monitoring", 3, "Kill switch",
            "T1489 Service Stop",
            "Keep a one-action way to stop the agent and revoke its tokens."),
    Control("MN-04", "monitoring", 2, "Rate limits on tool calls",
            "T1499 Endpoint Denial of Service",
            "Cap tool calls per minute so bulk abuse is slow and visible."),
)

LAYERS = ("identity", "tools", "approvals", "filesystem", "network", "monitoring")

# config path -> control id. Boolean True means the control is present,
# except the "no_*" tool fields where True means the risk is present.
FIELD_FOR_CONTROL = {
    "ID-01": ("identity", "scoped_credentials"),
    "ID-02": ("identity", "least_privilege"),
    "ID-03": ("identity", "short_lived_tokens"),
    "ID-04": ("identity", "no_shared_admin"),
    "TL-01": ("tools", "shell_access"),
    "TL-02": ("tools", "file_delete"),
    "TL-03": ("tools", "file_write_scope"),
    "TL-04": ("tools", "backup_admin_access"),
    "TL-05": ("tools", "credential_store_access"),
    "AP-01": ("approvals", "human_approval_destructive"),
    "AP-02": ("approvals", "human_approval_external_send"),
    "AP-03": ("approvals", "approval_timeout_denies"),
    "FS-01": ("filesystem", "workspace_isolation"),
    "FS-02": ("filesystem", "read_only_system_dirs"),
    "FS-03": ("filesystem", "versioned_snapshots"),
    "FS-04": ("filesystem", "immutable_backups"),
    "FS-05": ("filesystem", "backup_tested_restore"),
    "NW-01": ("network", "egress_allowlist"),
    "NW-02": ("network", "unrestricted_internet"),
    "NW-03": ("network", "exfil_monitoring"),
    "MN-01": ("monitoring", "audit_logging"),
    "MN-02": ("monitoring", "mass_file_change_alerting"),
    "MN-03": ("monitoring", "kill_switch"),
    "MN-04": ("monitoring", "rate_limits"),
}

# Fields where True is the risk, so the control passes when False.
RISK_WHEN_TRUE = {"TL-01", "TL-02", "TL-04", "TL-05", "NW-02"}
WRITE_SCOPES = ("none", "workspace", "unrestricted")


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 60:
        return "C"
    if score >= 40:
        return "D"
    return "F"


def verdict_for(score: int) -> tuple[str, str]:
    """Return (verdict, blast-radius risk)."""
    if score >= 90:
        return "HARDENED", "LOW"
    if score >= 75:
        return "MOSTLY HARDENED", "MEDIUM"
    if score >= 60:
        return "PARTIALLY EXPOSED", "MEDIUM"
    if score >= 40:
        return "EXPOSED", "HIGH"
    return "WIDE OPEN", "CRITICAL"


def evaluate(config: dict) -> dict:
    if not isinstance(config, dict):
        raise ValueError("config must be a JSON object")
    results = []
    missing = []
    score = 0
    layer_scores = {layer: [0, 0] for layer in LAYERS}  # earned, possible
    for control in CONTROLS:
        layer, field = FIELD_FOR_CONTROL[control.control_id]
        section = config.get(layer)
        if not isinstance(section, dict) or field not in section:
            missing.append(f"{layer}.{field}")
            passed = False
            value = None
        else:
            value = section[field]
            if control.control_id == "TL-03":
                if value not in WRITE_SCOPES:
                    raise ValueError(
                        f"tools.file_write_scope must be one of {WRITE_SCOPES}, got {value!r}")
                passed = value in ("none", "workspace")
            elif not isinstance(value, bool):
                raise ValueError(f"{layer}.{field} must be true or false, got {value!r}")
            elif control.control_id in RISK_WHEN_TRUE:
                passed = value is False
            else:
                passed = value is True
        earned = control.weight if passed else 0
        score += earned
        layer_scores[control.layer][0] += earned
        layer_scores[control.layer][1] += control.weight
        results.append({
            "control_id": control.control_id,
            "layer": control.layer,
            "title": control.title,
            "weight": control.weight,
            "passed": passed,
            "earned": earned,
            "mitre": control.mitre,
            "recommendation": None if passed else control.recommendation,
        })
    verdict, risk = verdict_for(score)
    return {
        "agent_name": config.get("agent_name", "unnamed-agent"),
        "score": score,
        "grade": grade_for(score),
        "verdict": verdict,
        "blast_radius_risk": risk,
        "layers": {layer: {"earned": e, "possible": p}
                   for layer, (e, p) in layer_scores.items()},
        "controls": results,
        "failed": [r for r in results if not r["passed"]],
        "missing_fields": missing,
    }


def render_text(report: dict) -> str:
    lines = [
        "Agentic Ransomware Defense Auditor",
        f"Agent: {report['agent_name']}",
        f"Defense score: {report['score']}/100  Grade: {report['grade']}",
        f"Verdict: {report['verdict']}  Blast-radius risk: {report['blast_radius_risk']}",
        "",
        "Layers:",
    ]
    for layer in LAYERS:
        s = report["layers"][layer]
        lines.append(f"  {layer:<12} {s['earned']:>3}/{s['possible']}")
    if report["missing_fields"]:
        lines += ["", "Missing fields (treated as unsafe): "
                  + ", ".join(report["missing_fields"])]
    if report["failed"]:
        lines += ["", f"Failed controls ({len(report['failed'])}):"]
        for r in report["failed"]:
            lines.append(f"  [{r['control_id']}] {r['title']} "
                         f"(-{r['weight']}) [{r['mitre']}]")
            lines.append(f"      Fix: {r['recommendation']}")
    else:
        lines += ["", "Failed controls: none. Every layer holds."]
    return "\n".join(lines) + "\n"


def render_csv(report: dict) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["control_id", "layer", "title", "weight", "passed",
                     "earned", "mitre", "recommendation"])
    for r in report["controls"]:
        writer.writerow([r["control_id"], r["layer"], r["title"], r["weight"],
                         str(r["passed"]).lower(), r["earned"], r["mitre"],
                         r["recommendation"] or ""])
    return buf.getvalue()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit an LLM agent config for ransomware blast radius.")
    parser.add_argument("config", nargs="?", help="Path to the agent config JSON")
    parser.add_argument("--format", choices=("text", "json", "csv"), default="text")
    parser.add_argument("--fail-below", type=int, default=None,
                        help="Exit 2 if the defense score is below this value")
    parser.add_argument("--list-controls", action="store_true",
                        help="List every control and its weight, then exit")
    parser.add_argument("--version", action="version", version=VERSION)
    args = parser.parse_args(argv)

    if args.list_controls:
        for c in CONTROLS:
            print(f"{c.control_id}  {c.layer:<12} {c.weight:>3}  {c.title}  [{c.mitre}]")
        print(f"Total weight: {sum(c.weight for c in CONTROLS)}")
        return 0
    if not args.config:
        parser.error("a config path is required unless --list-controls is used")
    try:
        config = json.loads(Path(args.config).read_text(encoding="utf-8"))
        report = evaluate(config)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.format == "json":
        print(json.dumps(report, indent=2))
    elif args.format == "csv":
        sys.stdout.write(render_csv(report))
    else:
        sys.stdout.write(render_text(report))
    if args.fail_below is not None and report["score"] < args.fail_below:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
