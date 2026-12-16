"""Stage E candidate verification and deterministic report writing."""
import json
from collections import Counter
from pathlib import Path

from varyroot_v2.core.llm import BudgetCapReached
from .context import load_and_group_candidates
from .verifier import confirm_dynamic, triage_candidate

ORDER = ("confirmed_tp_dynamic", "likely_tp_static", "unconfirmed_dynamic",
         "uncertain", "likely_fp", "skipped_budget")


def _write(path, text):
    path.write_text(text, encoding="utf-8", newline="\n")


def run(findings_path, out_dir, client, *, source_root=None, db_dir=None,
        families=None, include_tests=False, max_candidates=None, dynamic=False):
    candidates = load_and_group_candidates(findings_path, source_root=source_root,
                                           db_dir=db_dir, families=families,
                                           include_tests=include_tests,
                                           max_candidates=max_candidates)
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    results = []
    stopped = False
    for index, candidate in enumerate(candidates):
        base = {key: candidate[key] for key in ("family", "path", "function", "alert_lines")}
        if stopped:
            results.append({**base, "final_verdict": "skipped_budget"})
            continue
        triage = None
        try:
            triage = triage_candidate(candidate, client)
            if triage["verdict"] == "likely_tp" and dynamic:
                dynamic_result = confirm_dynamic(candidate, triage, client,
                                                 reproducer_dir=out / "reproducers" / f"{index:03d}")
            elif triage["verdict"] == "likely_tp":
                dynamic_result = {"final_verdict": "likely_tp_static", "dynamic_status": "disabled"}
            else:
                dynamic_result = {"final_verdict": triage["verdict"],
                                  "dynamic_status": "not_requested"}
            results.append({**base, "alerts": candidate["alerts"], "triage": triage,
                            **dynamic_result})
        except BudgetCapReached:
            stopped = True
            results.append({**base, **({"triage": triage} if triage is not None else {}),
                            "final_verdict": "skipped_budget"})
    counts = Counter(item["final_verdict"] for item in results)
    report = {"status": "budget_exhausted" if stopped else "complete",
              "dynamic_enabled": bool(dynamic), "total_candidates": len(candidates),
              "counts_by_verdict": {name: counts[name] for name in ORDER},
              "llm_calls": client.calls, "usd": client.spent, "results": results}
    json_path = out / "verified_findings.json"
    sarif_path = out / "verified_findings.sarif"
    markdown_path = out / "verification_summary.md"
    _write(json_path, json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    included = [item for item in results if item["final_verdict"] in ORDER[:2]]
    entries = []
    for item in included:
        for alert in item["alerts"]:
            region = {"startLine": alert["sl"], "startColumn": alert.get("sc", 1),
                      "endLine": alert.get("el", alert["sl"]),
                      "endColumn": alert.get("ec", alert.get("sc", 1))}
            entries.append({"ruleId": item["family"] + "/" + alert.get("slot", "alert"),
                            "level": "error" if item["final_verdict"] == "confirmed_tp_dynamic" else "warning",
                            "message": {"text": item["triage"]["mechanism"]},
                            "locations": [{"physicalLocation": {
                                "artifactLocation": {"uri": item["path"]}, "region": region}}],
                            "properties": {"final_verdict": item["final_verdict"]}})
    rules = sorted({entry["ruleId"] for entry in entries})
    sarif = {"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
             "version": "2.1.0", "runs": [{"tool": {"driver": {"name": "VaryRoot v2 Stage E",
             "rules": [{"id": rule} for rule in rules]}}, "results": entries}]}
    _write(sarif_path, json.dumps(sarif, ensure_ascii=False, sort_keys=True, indent=2) + "\n")
    lines = ["# Verification summary", "", f"Status: {report['status']}",
             f"Candidates: {len(candidates)}; LLM calls: {client.calls}; USD: {client.spent:.9f}", "",
             "| Verdict | Family | Location | Function | Evidence |", "|---|---|---|---|---|"]
    for verdict in ORDER:
        for item in results:
            if item["final_verdict"] != verdict:
                continue
            evidence = item.get("triage", {}).get("mechanism", "")
            if item.get("crash_kind"):
                evidence += " " + item["crash_kind"]
            evidence = evidence.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| {verdict} | {item['family']} | {item['path']}:{min(item['alert_lines'])} | "
                         f"{item['function']} | {evidence} |")
    _write(markdown_path, "\n".join(lines) + "\n")
    return {**report, "outputs": {"json": str(json_path), "sarif": str(sarif_path),
                                   "summary": str(markdown_path)}}
