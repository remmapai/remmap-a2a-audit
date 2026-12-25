"""File discovery, multi-agent manifest handling, and audit orchestration."""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .auditor import audit_agent_card
from .report import build_report
from .rules import Finding, load_baseline, sort_findings
from .ssrf import SsrfBlockedError, fetch_agent_card_live

SKIP_DIRS = {".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "dist", "build"}
AGENT_CARD_FILENAMES = {"agent-card.json", "agent.json", "a2a.json", "agents.json"}


def _looks_like_agent_card(obj: Any) -> bool:
    if not isinstance(obj, dict):
        return False
    if isinstance(obj.get("agents"), list):
        return True
    keys = set(obj.keys())
    return bool(keys & {"skills", "capabilities", "protocolVersion", "securitySchemes", "defaultInputModes"}) or (
        "name" in keys and "url" in keys
    )


def audit_json_text(text: str, *, path: str = "<stdin>", live_result: Any = None) -> list[Finding]:
    """Parse JSON text as an A2A Agent Card or multi-agent manifest and audit it."""
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        return [
            Finding(
                rule_id="A2A000",
                severity="error",
                message=f"Failed to parse JSON: {exc}",
                path=path,
            )
        ]

    if isinstance(data, dict) and isinstance(data.get("agents"), list):
        all_findings: list[Finding] = []
        for idx, item in enumerate(data["agents"]):
            sub_path = f"{path}#agents[{idx}]"
            if not isinstance(item, dict):
                all_findings.append(
                    Finding(
                        rule_id="A2A000",
                        severity="error",
                        message=f"Multi-agent entry agents[{idx}] is not a JSON object.",
                        path=sub_path,
                    )
                )
            else:
                all_findings.extend(audit_agent_card(item, path=sub_path, live_result=live_result))
        return all_findings

    if not isinstance(data, dict):
        return [
            Finding(
                rule_id="A2A000",
                severity="error",
                message="Agent Card root must be a JSON object.",
                path=path,
            )
        ]

    return audit_agent_card(data, path=path, live_result=live_result)


def discover_files(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if not p.exists():
            raise FileNotFoundError(f"Path not found: {raw}")
        if p.is_file():
            found.append(p)
        elif p.is_dir():
            for root, dirs, files in os.walk(p):
                dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
                for fname in sorted(files):
                    fp = Path(root) / fname
                    if fp.suffix.lower() == ".json":
                        if fname.lower() in AGENT_CARD_FILENAMES or "agent" in fname.lower() or "a2a" in fname.lower():
                            found.append(fp)
                        else:
                            try:
                                sample = json.loads(fp.read_text(encoding="utf-8"))
                                if _looks_like_agent_card(sample):
                                    found.append(fp)
                            except Exception:
                                pass
    return found


def audit_targets(
    targets: list[str],
    *,
    live: bool = False,
    timeout: float = 10.0,
    baseline_path: str | None = None,
) -> dict[str, Any]:
    target_entries: list[dict[str, Any]] = []
    all_findings: list[Finding] = []

    for raw in targets:
        if raw.startswith(("http://", "https://")):
            if not live:
                raise ValueError(f"Target '{raw}' is a URL; pass --live to enable SSRF-safe live fetching.")
            try:
                res = fetch_agent_card_live(raw, timeout=timeout)
                f_list = audit_json_text(res.body, path=res.final_url, live_result=res)
                all_findings.extend(f_list)
                target_entries.append({"target": res.final_url, "mode": "live", "findings": len(f_list)})
            except SsrfBlockedError as exc:
                f = Finding(rule_id="A2A002", severity="error", message=f"Live fetch blocked by SSRF guard: {exc}", path=raw)
                all_findings.append(f)
                target_entries.append({"target": raw, "mode": "live", "findings": 1})
            except Exception as exc:
                f = Finding(rule_id="A2A000", severity="error", message=f"Live fetch failed: {exc}", path=raw)
                all_findings.append(f)
                target_entries.append({"target": raw, "mode": "live", "findings": 1})
            continue

        for fp in discover_files([raw]):
            path_str = str(fp)
            try:
                text = fp.read_text(encoding="utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                f = Finding(rule_id="A2A000", severity="error", message=f"Could not read file as UTF-8: {exc}", path=path_str)
                all_findings.append(f)
                target_entries.append({"target": path_str, "mode": "offline", "findings": 1})
                continue
            f_list = audit_json_text(text, path=path_str)
            all_findings.extend(f_list)
            target_entries.append({"target": path_str, "mode": "offline", "findings": len(f_list)})

    suppressed_count = 0
    if baseline_path:
        baseline_fps = load_baseline(baseline_path)
        kept: list[Finding] = []
        for f in all_findings:
            if f.fingerprint() in baseline_fps:
                suppressed_count += 1
            else:
                kept.append(f)
        all_findings = kept

    return build_report(target_entries, sort_findings(all_findings), offline=not live, suppressed=suppressed_count)
