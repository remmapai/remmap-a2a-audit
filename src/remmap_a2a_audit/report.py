"""Report builders and formatters (text, JSON, SARIF 2.1.0) for remmap-a2a-audit."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .rules import RULES, Finding

SARIF_LEVEL = {"error": "error", "warning": "warning", "info": "note"}


def build_report(
    targets: list[dict[str, Any]],
    findings: list[Finding],
    *,
    offline: bool = True,
    suppressed: int = 0,
) -> dict[str, Any]:
    counts = {"error": 0, "warning": 0, "info": 0}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    return {
        "tool": "remmap-a2a-audit",
        "version": __version__,
        "offline": offline,
        "targets": targets,
        "summary": {
            "targets_audited": len(targets),
            "total_findings": len(findings),
            "suppressed": suppressed,
            "errors": counts["error"],
            "warnings": counts["warning"],
            "info": counts["info"],
        },
        "findings": [f.to_dict() for f in findings],
    }


def render_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    s = report["summary"]
    lines.append(
        f"remmap-a2a-audit {report['version']} — "
        f"{s['targets_audited']} target(s), "
        f"{s['errors']} error(s), {s['warnings']} warning(s), {s['info']} info"
        + (f" ({s['suppressed']} baselined)" if s.get("suppressed") else "")
    )
    for f in report["findings"]:
        loc = f"{f['path']} ({f['field']})" if f.get("field") else f["path"]
        lines.append(f"  [{f['severity'].upper():<7s}] {f['rule_id']} {loc}: {f['message']}")
    if not report["findings"]:
        lines.append("  No findings.")
    return "\n".join(lines) + "\n"


def render_sarif(report: dict[str, Any]) -> str:
    rules_list = [
        {
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["help"]},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(meta["severity"], "warning")},
            "properties": {"category": meta["category"]},
        }
        for rid, meta in RULES.items()
    ]
    results = []
    for f in report["findings"]:
        results.append(
            {
                "ruleId": f["rule_id"],
                "level": SARIF_LEVEL.get(f["severity"], "warning"),
                "message": {"text": f["message"]},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["path"]},
                        }
                    }
                ],
                "partialFingerprints": {"remmapA2aAudit": f.get("fingerprint", "")},
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-a2a-audit",
                        "version": report["version"],
                        "informationUri": "https://github.com/remmapai/remmap-a2a-audit",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"


def render(report: dict[str, Any], fmt: str) -> str:
    if fmt == "json":
        return json.dumps(report, indent=2) + "\n"
    if fmt == "sarif":
        return render_sarif(report)
    return render_text(report)
