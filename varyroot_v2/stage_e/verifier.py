"""Bounded source triage and verbatim-function sanitizer confirmation."""
import re
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.families import get_family
from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.core.sandbox import compile_sanitizer, run_isolated, symbolize_sanitizer_log

VERDICTS = {"likely_tp", "likely_fp", "uncertain"}
CONFIDENCES = {"high", "medium", "low"}


def _validate_triage(value, candidate):
    if not isinstance(value, dict):
        raise ValueError("triage_not_object")
    if not isinstance(value.get("verdict"), str) or value["verdict"] not in VERDICTS:
        raise ValueError("invalid_verdict")
    if not isinstance(value.get("confidence"), str) or value["confidence"] not in CONFIDENCES:
        raise ValueError("invalid_confidence")
    category = value.get("fp_category")
    if not isinstance(category, str) or (value["verdict"] != "likely_tp" and not category.strip()):
        raise ValueError("invalid_fp_category")
    evidence = value.get("evidence_lines")
    if (not isinstance(evidence, list) or not evidence
        or any(type(n) is not int or not candidate["excerpt_start_line"] <= n <= candidate["excerpt_end_line"]
               for n in evidence)):
        raise ValueError("invalid_evidence_lines")
    if not isinstance(value.get("mechanism"), str) or not value["mechanism"].strip():
        raise ValueError("invalid_mechanism")
    if not isinstance(value.get("suggested_fix"), str) or (value["verdict"] == "likely_tp"
        and not value["suggested_fix"].strip()):
        raise ValueError("invalid_suggested_fix")
    return {key: value[key] for key in ("verdict", "confidence", "fp_category",
                                       "evidence_lines", "mechanism", "suggested_fix")}


def triage_candidate(candidate, client, *, max_tokens=12288):
    profile = get_family(candidate["family"])
    prompt = (
        "Audit one static-analysis alert using only this source excerpt. Trace control flow, "
        "object identity, ownership, deallocation and guards. Treat missing context as uncertainty. "
        "Focus primarily on the reported family and highlighted lines; if the highlighted pointer, "
        "buffer, or error-handling path in this function exhibits another concrete memory-safety or "
        "undefined-behavior defect (such as buffer overflow/underflow, null dereference, or "
        "double-free), still classify as likely_tp and describe that exact defect. "
        "Do not speculate about unseen callees. "
        "Return one JSON object with verdict (likely_tp, likely_fp, uncertain), confidence "
        "(high, medium, low), fp_category (short label; empty only for likely_tp), "
        "evidence_lines (nonempty integer list within the excerpt), mechanism (cite exact lines), "
        "and suggested_fix (nonempty for likely_tp). Do not invent runtime evidence.\n"
        f"Family scope: {profile.scope_label}. Slot meanings: {profile.slot_descriptions}\n"
        f"Target function: {candidate['function']}\n"
        f"Source excerpt:\n{candidate['annotated_excerpt']}"
    )
    error = "invalid_response"
    for attempt in range(2):
        messages = [{"role": "system", "content": "Return only valid JSON."},
                    {"role": "user", "content": prompt +
                     (f"\nPrevious response failed schema validation: {error}. Correct it."
                      + (" Keep reasoning and JSON concise." if error == "truncated_llm_response" else "")
                      if attempt else "") }]
        try:
            return _validate_triage(client.ask(messages, max_tokens=max_tokens,
                                               reasoning_effort="low" if attempt and error == "truncated_llm_response" else "high"), candidate)
        except BudgetCapReached:
            raise
        except ValueError as exc:
            error = str(exc)
    return {"verdict": "uncertain", "confidence": "low", "fp_category": "other",
            "evidence_lines": candidate["alert_lines"],
            "mechanism": "Triage response failed schema validation.",
            "suggested_fix": "", "triage_error": error}


def _validate_stub(value, target):
    if (not isinstance(value, dict) or not isinstance(value.get("prefix"), str)
        or not isinstance(value.get("driver"), str) or not isinstance(value.get("args"), list)
        or any(not isinstance(arg, str) for arg in value["args"])):
        raise ValueError("invalid_stub_schema")
    name = target.split("(", 1)[0].split("::")[-1]
    if re.search(r"^\s*#\s*define\s+" + re.escape(name) + r"\b", value["prefix"], re.M):
        raise ValueError("target_macro_redefinition")
    depth = 0
    for directive in re.findall(r"^\s*#\s*(if|ifdef|ifndef|endif)\b", value["prefix"], re.M):
        depth += -1 if directive == "endif" else 1
        if depth < 0:
            raise ValueError("unbalanced_conditionals")
    if depth:
        raise ValueError("unbalanced_conditionals")
    return value


def confirm_dynamic(candidate, triage, client, *, reproducer_dir=None,
                    max_tokens=16384, max_attempts=2):
    if triage["verdict"] != "likely_tp":
        raise ValueError("dynamic_requires_likely_tp")
    function = candidate["full_function_source"]
    if not function:
        return {"final_verdict": "likely_tp_static", "dynamic_status": "skipped_function_too_large",
                "crash_kind": None, "reproducer_path": None}
    profile = get_family(candidate["family"])
    target = candidate["function"].split("(", 1)[0]
    prompt = (
        "Construct a minimal sanitizer reproducer for the given source function. "
        "Return JSON with prefix (includes, types and helper definitions before the target), "
        "driver (main and inputs after the target), args (string array). "
        "The target function will be inserted verbatim between prefix and driver. "
        "Do not copy, rewrite, rename or define a macro for it. Make the failure occur inside it. "
        "Use only local synthetic inputs, no network or external files.\n"
        f"Target: {target}\nFunction source:\n{function}\n"
        f"Static evidence: {triage['mechanism']}"
    )
    feedback = ""
    effort = "high"
    last = {"final_verdict": "likely_tp_static", "dynamic_status": "compile_failed",
            "crash_kind": None, "reproducer_path": None}
    for _ in range(max_attempts):
        messages = [{"role": "system", "content": "Return only valid JSON."},
                    {"role": "user", "content": prompt + feedback}]
        try:
            stub = _validate_stub(client.ask(messages, max_tokens=max_tokens,
                                             reasoning_effort=effort), target)
        except BudgetCapReached:
            raise
        except ValueError as exc:
            last = {"final_verdict": "likely_tp_static", "dynamic_status": "invalid_stub",
                    "dynamic_error": str(exc), "crash_kind": None, "reproducer_path": None}
            effort = "low" if str(exc) == "truncated_llm_response" else "high"
            feedback = (f"\nPrevious stub was rejected: {exc}. Return a corrected JSON stub."
                        + (" Keep reasoning and JSON concise." if effort == "low" else ""))
            continue
        effort = "high"
        prefix, driver = stub["prefix"].rstrip(), stub["driver"].rstrip()
        leading = prefix + "\n" if prefix else ""
        assembled = leading + function.rstrip() + "\n" + driver + "\n"
        start = leading.count("\n") + 1
        end = start + len(function.rstrip().splitlines()) - 1
        with TemporaryDirectory(dir=TMP_ROOT) as directory:
            directory = Path(directory)
            source = directory / ("reproducer.cpp" if profile.language == "c++" else "reproducer.c")
            source.write_text(assembled, encoding="utf-8", newline="\n")
            binary = directory / "reproducer.bin"
            try:
                compile_sanitizer(source, binary, language=profile.language, std=profile.std,
                                  sanitizer_flags=profile.sanitizer_flags)
            except RuntimeError as exc:
                last = {"final_verdict": "likely_tp_static", "dynamic_status": "compile_failed",
                        "dynamic_error": str(exc)[-1500:], "crash_kind": None,
                        "reproducer_path": None}
                feedback = "\nPrevious stub failed to compile: " + str(exc)[-1000:]
                continue
            try:
                run = run_isolated(binary, stub["args"], timeout=30)
            except subprocess.TimeoutExpired:
                last = {"final_verdict": "unconfirmed_dynamic", "dynamic_status": "runtime_timeout",
                        "crash_kind": None, "reproducer_path": None}
                feedback = "\nPrevious run timed out. Keep the driver finite and retry."
                continue
            log = run.stderr + "\n" + run.stdout
            crash = symbolize_sanitizer_log(log, binary,
                                             target_fn_span=(start, end, target))
            kind = crash["crash_kind"]
            in_target = target in crash["crash_function"] or (
                crash["crash_line"] is not None and start <= crash["crash_line"] <= end)
            if run.returncode != 0 and kind and kind.startswith(("asan:", "ubsan:")) and in_target:
                repro_path = None
                if reproducer_dir is not None:
                    destination = Path(reproducer_dir)
                    destination.mkdir(parents=True, exist_ok=True)
                    repro_path = destination / source.name
                    repro_path.write_text(assembled, encoding="utf-8", newline="\n")
                return {"final_verdict": "confirmed_tp_dynamic", "dynamic_status": "confirmed",
                        **crash, "sanitizer_log": log, "reproducer_path": str(repro_path) if repro_path else None}
            if run.returncode == 0 and not kind:
                status = "clean_exit"
            elif kind:
                status = "crash_outside_target"
            else:
                status = "nonzero_no_sanitizer"
            last = {"final_verdict": "unconfirmed_dynamic", "dynamic_status": status,
                    **crash, "reproducer_path": None}
            feedback = f"\nPrevious run was {status} (exit {run.returncode}). Make the fault occur inside the target function."
    return last
