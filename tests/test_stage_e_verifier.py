"""Offline boundary and real sanitizer checks for Stage E."""
import json
import zipfile
from types import SimpleNamespace
from pathlib import Path

import pytest

from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.stage_e.context import load_and_group_candidates
from varyroot_v2.stage_e.verifier import confirm_dynamic, triage_candidate
from varyroot_v2.stage_e.pipeline import run


class StubClient:
    def __init__(self, replies):
        self.replies = iter(replies)
        self.calls = 0
        self.spent = 0.0
        self.messages = []
        self.asks = []

    def ask(self, messages, *, max_tokens=4096, reasoning_effort="high"):
        self.messages.append(messages)
        self.asks.append((max_tokens, reasoning_effort))
        item = next(self.replies)
        if isinstance(item, BaseException):
            raise item
        self.calls += 1
        return item


def _finding(path, line, function="risk"):
    return {"family": "uaf_df", "path": path, "sl": line, "sc": 1,
            "el": line, "ec": 5, "function": function, "slot": "std_free"}


def _write_findings(path, rows):
    path.write_text(json.dumps({"findings": rows}))
    return path


def _triage(verdict="likely_tp", line=3):
    return {"verdict": verdict, "confidence": "high",
            "fp_category": "" if verdict == "likely_tp" else "guarded_upstream",
            "evidence_lines": [line], "mechanism": f"Line {line} accesses freed storage.",
            "suggested_fix": "Keep ownership until access." if verdict == "likely_tp" else ""}


def _candidate(source):
    return {"family": "uaf_df", "path": "src/a.c", "function": "target",
            "alert_lines": [2], "excerpt_start_line": 1,
            "excerpt_end_line": len(source.splitlines()),
            "annotated_excerpt": "1 | " + source,
            "full_function_source": source}


def test_context_groups_lines_and_ignores_braces_in_literals(tmp_path):
    root = tmp_path / "src"
    (root / "lib").mkdir(parents=True)
    code = 'int risk(int *p) {\n  char *s = "}"; /* { */\n  // }\n  return p[0];\n}\n'
    (root / "lib/a.c").write_text(code)
    findings = _write_findings(tmp_path / "findings.json", [
        _finding("lib/a.c", 4), _finding("lib/a.c", 3),
        _finding("tests/a.c", 4)])
    rows = load_and_group_candidates(findings, source_root=root)
    assert len(rows) == 1
    assert rows[0]["alert_lines"] == [3, 4]
    assert rows[0]["full_function_source"] == code
    assert rows[0]["fn_start_line"] == 1 and rows[0]["fn_end_line"] == 5
    assert ">>> 4 |" in rows[0]["annotated_excerpt"]


def test_context_filters_and_rejects_unsafe_paths(tmp_path):
    root = tmp_path / "src"
    (root / "tests").mkdir(parents=True)
    (root / "tests/a.c").write_text("int risk(void) { return 1; }\n")
    findings = _write_findings(tmp_path / "findings.json", [_finding("tests/a.c", 1)])
    assert load_and_group_candidates(findings, source_root=root) == []
    assert len(load_and_group_candidates(findings, source_root=root, include_tests=True)) == 1
    with pytest.raises(ValueError, match="require_exactly_one_source"):
        load_and_group_candidates(findings)
    _write_findings(findings, [_finding("../outside.c", 1)])
    with pytest.raises(ValueError, match="unsafe_source_path"):
        load_and_group_candidates(findings, source_root=root)
    (root / "linked.c").symlink_to(root / "tests/a.c")
    _write_findings(findings, [_finding("linked.c", 1)])
    with pytest.raises(ValueError, match="unsafe_source_path"):
        load_and_group_candidates(findings, source_root=root)


def test_context_zip_requires_unique_safe_member(tmp_path):
    db = tmp_path / "db"
    db.mkdir()
    findings = _write_findings(tmp_path / "findings.json", [_finding("src/a.c", 1)])
    with zipfile.ZipFile(db / "src.zip", "w") as z:
        z.writestr("repo/src/a.c", "int risk(void) { return 1; }\n")
    assert len(load_and_group_candidates(findings, db_dir=db)) == 1
    with zipfile.ZipFile(db / "src.zip", "a") as z:
        z.writestr("other/src/a.c", "int risk(void) { return 1; }\n")
    with pytest.raises(ValueError, match="ambiguous"):
        load_and_group_candidates(findings, db_dir=db)
    _write_findings(findings, [_finding("../a.c", 1)])
    with pytest.raises(ValueError, match="unsafe_source_path"):
        load_and_group_candidates(findings, db_dir=db)


def test_triage_retries_schema_errors_and_checks_evidence_range():
    c = _candidate("int target(void) { return 1; }\n")
    client = StubClient([_triage("bogus", 1), _triage("likely_fp", 1)])
    result = triage_candidate(c, client)
    assert result["verdict"] == "likely_fp" and client.calls == 2
    assert "scope" in str(client.messages[0]).lower()
    bad = StubClient([_triage("likely_tp", 999), _triage("likely_tp", 999)])
    result = triage_candidate(c, bad)
    assert result["verdict"] == "uncertain" and result["triage_error"] == "invalid_evidence_lines"


@pytest.mark.parametrize("source,driver,status,kind", [
    ("int target(int *p) { return p[1]; }", "int main(void) { int *p=malloc(sizeof(int)); int n=target(p); free(p); return n; }", "confirmed_tp_dynamic", "asan:heap-buffer-overflow"),
    ("int target(int *p) { return p[0]; }", "int main(void) { int *p=malloc(sizeof(int)); p[0]=0; int n=target(p); free(p); return n; }", "unconfirmed_dynamic", None),
    ("int target(int *p) { return p[0]; }", "int main(void) { int *p=malloc(sizeof(int)); p[0]=0; target(p); free(p); return p[0]; }", "unconfirmed_dynamic", "asan:heap-use-after-free"),
])
def test_dynamic_uses_verbatim_target_and_target_location(tmp_path, source, driver, status, kind):
    candidate = _candidate(source)
    client = StubClient([{"prefix": "#include <stdlib.h>", "driver": driver, "args": []}])
    result = confirm_dynamic(candidate, _triage("likely_tp", 1), client,
                             reproducer_dir=tmp_path / "repro", max_attempts=1)
    assert result["final_verdict"] == status
    assert result["crash_kind"] == kind
    if status == "confirmed_tp_dynamic":
        assert source in Path(result["reproducer_path"]).read_text()
    else:
        assert result["dynamic_status"] in {"clean_exit", "crash_outside_target"}
    assert not list(TMP_ROOT.iterdir())


def test_dynamic_rejects_bad_prefix_and_compile_failure():
    candidate = _candidate("int target(void) { return 0; }")
    bad = StubClient([{"prefix": "#define target fake\n#if 1", "driver": "int main(void){return target();}", "args": []}])
    result = confirm_dynamic(candidate, _triage("likely_tp", 1), bad, max_attempts=1)
    assert result["final_verdict"] != "confirmed_tp_dynamic"
    assert result["dynamic_status"] == "invalid_stub"
    broken = StubClient([{"prefix": "broken C", "driver": "int main(void){return 0;}", "args": []}])
    result = confirm_dynamic(candidate, _triage("likely_tp", 1), broken, max_attempts=1)
    assert result["final_verdict"] == "likely_tp_static"
    assert result["dynamic_status"] == "compile_failed"


def test_pipeline_reports_and_budget_stop(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "a.c").write_text("int risk(void) { return 1; }\nint safe(void) { return 0; }\n")
    findings = _write_findings(tmp_path / "findings.json", [
        _finding("a.c", 1), _finding("a.c", 2, "safe")])
    client = StubClient([_triage("likely_tp", 1), _triage("likely_fp", 2)])
    report = run(findings, tmp_path / "out", client, source_root=root)
    assert report["counts_by_verdict"]["likely_tp_static"] == 1
    assert report["counts_by_verdict"]["likely_fp"] == 1
    sarif = json.loads((tmp_path / "out/verified_findings.sarif").read_text())
    assert len(sarif["runs"][0]["results"]) == 1
    assert "likely_fp" in (tmp_path / "out/verification_summary.md").read_text()
    stop = StubClient([_triage("likely_tp", 1), BudgetCapReached("budget_cap_reached")])
    report = run(findings, tmp_path / "limited", stop, source_root=root)
    assert report["counts_by_verdict"]["skipped_budget"] == 1
    assert len(json.loads((tmp_path / "limited/verified_findings.json").read_text())["results"]) == 2


def test_context_selects_function_not_inner_block(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    code = "int risk(int x) {\n  if (x) {\n    return x + 1;\n  }\n  return 0;\n}\n"
    (root / "a.c").write_text(code)
    findings = _write_findings(tmp_path / "findings.json", [_finding("a.c", 3)])
    row = load_and_group_candidates(findings, source_root=root)[0]
    assert row["fn_start_line"] == 1 and row["fn_end_line"] == 6
    assert row["full_function_source"] == code


def test_verify_cli_is_registered():
    import subprocess
    result = subprocess.run(["python3", "-m", "varyroot_v2", "verify", "--help"],
                            text=True, capture_output=True)
    assert result.returncode == 0
    assert "--findings" in result.stdout and "--dynamic" in result.stdout


def test_context_filters_case_insensitive_path_segments(tmp_path):
    root = tmp_path / "src"
    (root / "Tests").mkdir(parents=True)
    (root / "Tests/a.c").write_text("int risk(void) { return 1; }\n")
    findings = _write_findings(tmp_path / "findings.json", [_finding("Tests/a.c", 1)])
    assert load_and_group_candidates(findings, source_root=root) == []


def test_triage_retries_wrong_field_types():
    candidate = _candidate("int target(void) { return 1; }\n")
    bad = _triage("likely_tp", 1)
    bad["confidence"] = ["high"]
    client = StubClient([bad, _triage("likely_fp", 1)])
    assert triage_candidate(candidate, client)["verdict"] == "likely_fp"
    assert client.calls == 2


def test_pipeline_preserves_paid_triage_on_dynamic_budget(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "a.c").write_text("int risk(void) { return 1; }\n")
    findings = _write_findings(tmp_path / "findings.json", [_finding("a.c", 1)])
    client = StubClient([_triage("likely_tp", 1), BudgetCapReached("budget_cap_reached")])
    report = run(findings, tmp_path / "out", client, source_root=root, dynamic=True)
    assert report["results"][0]["final_verdict"] == "skipped_budget"
    assert report["results"][0]["triage"]["verdict"] == "likely_tp"


def test_dynamic_rejects_unclosed_conditional():
    candidate = _candidate("int target(void) { return 0; }")
    client = StubClient([{"prefix": "#if 1", "driver": "int main(void){return target();}", "args": []}])
    result = confirm_dynamic(candidate, _triage("likely_tp", 1), client, max_attempts=1)
    assert result["dynamic_status"] == "invalid_stub"
    assert result["dynamic_error"] == "unbalanced_conditionals"


def test_triage_truncation_retries_with_low_effort():
    candidate = _candidate("int target(void) { return 1; }\n")
    client = StubClient([ValueError("truncated_llm_response"), _triage("likely_fp", 1)])
    result = triage_candidate(candidate, client)
    assert result["verdict"] == "likely_fp"
    assert client.asks == [(12288, "high"), (12288, "low")]
    assert "Keep reasoning and JSON concise." in client.messages[1][1]["content"]
    assert "Focus primarily on the reported family and highlighted lines" in client.messages[0][1]["content"]


def test_dynamic_truncation_retry_and_empty_prefix_span(monkeypatch):
    import varyroot_v2.stage_e.verifier as verifier

    candidate = _candidate("int target(void) { return 0; }\n")
    client = StubClient([ValueError("truncated_llm_response"),
                         {"prefix": "", "driver": "int main(void) { return target(); }", "args": []}])
    seen = {}

    def compile_stub(source, binary, **kwargs):
        seen["source"] = source.read_text()

    def run_stub(binary, args, *, timeout):
        return SimpleNamespace(returncode=0, stderr="", stdout="")

    def symbolize_stub(log, binary, *, target_fn_span):
        seen["span"] = target_fn_span
        return {"crash_kind": None, "crash_function": "", "crash_line": None}

    monkeypatch.setattr(verifier, "compile_sanitizer", compile_stub)
    monkeypatch.setattr(verifier, "run_isolated", run_stub)
    monkeypatch.setattr(verifier, "symbolize_sanitizer_log", symbolize_stub)
    result = confirm_dynamic(candidate, _triage("likely_tp", 1), client)
    assert result["dynamic_status"] == "clean_exit"
    assert client.asks == [(16384, "high"), (16384, "low")]
    assert "Keep reasoning and JSON concise." in client.messages[1][1]["content"]
    start, end, name = seen["span"]
    lines = seen["source"].splitlines()
    assert name == "target" and start == end
    assert lines[start - 1] == "int target(void) { return 0; }"
