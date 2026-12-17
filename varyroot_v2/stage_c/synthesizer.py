"""C3: bounded blind baseline and calibrated CodeQL synthesis."""
import json
import inspect
from copy import deepcopy
from varyroot_v2.core.llm import BudgetCapReached
from . import gates
from .scaffold import HOOK_SIGNATURES, DECLARED_SLOTS
from varyroot_v2.core.families import FAMILIES


def _ask_qll(client,prompt,max_tokens,*,reasoning_effort=None):
    kwargs={"max_tokens":max_tokens}
    params=inspect.signature(client.ask).parameters
    if reasoning_effort is not None and ("reasoning_effort" in params or
        any(p.kind==inspect.Parameter.VAR_KEYWORD for p in params.values())):
        kwargs["reasoning_effort"]=reasoning_effort
    answer=client.ask([{"role":"user","content":prompt}],**kwargs)
    if not isinstance(answer,dict):
        raise ValueError("invalid_synthesis_json")
    qll=answer.get("qll")
    if not isinstance(qll,str) or not qll.strip():
        raise ValueError("invalid_qll")
    return qll


def _q0_error(exc, forbidden_literals=()):
    if str(exc).startswith("codeql_compile_error:"):
        return "codeql_compile_error:"+gates._redact(str(exc).split(":",1)[1],forbidden_literals)
    if str(exc).startswith("ql_antipattern:"):
        return str(exc)
    if str(exc).startswith(("redefined_contract_hook:","missing_contract_reference:")):
        return str(exc)
    code=str(exc).split(":",1)[0]
    return code if code in {"invalid_synthesis_json","invalid_qll","missing_contract_reference",
                            "candidate_query_compile_or_run_failed","truncated_llm_response","ql_antipattern",
                            "training_resource_limit","infra_memory_unmeasured","hardcoded_source_line",
                            "candidate references forbidden training-specific identifier or literal",
                            "undeclared_slot"} else "candidate_query_failed"



def _qstar_semantic_score(diag):
    if diag.startswith(("missing_w_pos:","false_alert_w_neg:")):
        return sum(len([ident for ident in part.split(":",1)[1].split(",") if ident])
                   for part in diag.split(";")
                   if part.startswith(("missing_w_pos:","false_alert_w_neg:")))
    if diag.startswith("contract_probe"):
        return 0
    return None


def _is_repair_diagnostic(diag):
    return diag=="truncated_llm_response" or diag.startswith((
        "codeql_compile_error:","candidate_query_failed:",
        "invalid_qll","invalid_synthesis_json","missing_contract_reference",
        "redefined_contract_hook:","undeclared_slot"))


def _diag_head(diag): return diag.split(":",1)[0].split(";",1)[0]


ALLOWED_ABLATION_MODES = frozenset({"full", "budget_matched_q0", "no_hypcal", "no_wneg"})


def _synthesize_track(client, context, scaffold, base, *, track, hypothesis,
                      evidence, rounds, max_rounds, max_tokens, base_lib,
                      check_w_neg, on_progress):
    mode = "q0_baseline" if track == "q0" else "qstar_calibrated"
    diagnostic = ""
    prompt_qll = ""
    prompt_error = ""
    best_score = None
    best_qll = ""
    best_error = ""
    consec_repair = 0
    recent_failures = []
    last_qll = ""
    probe = None
    guidance = (scaffold.get("synth_guidance") or
                ("Generalize cleanly across arbitrary unseen C++17 codebases: never treat arbitrary uncontracted extern functions, local functions lacking an actual triggering path, or arbitrary arguments of general function calls as sources or sinks."
                 if scaffold.get("language", "c") == "c++" else FAMILIES["npd"].synth_guidance))
    guidance = guidance.replace("compiling_q0_baseline", "an uncalibrated baseline")

    def gate(qll):
        if check_w_neg:
            return gates.run_gates(mode, qll, scaffold, context)
        return gates.run_gates(mode, qll, scaffold, context, check_w_neg=False)

    def error(exc):
        return (_q0_error(exc, context.get("forbidden_literals", ())) if track == "q0"
                else str(exc)[:1600])

    if base_lib is not None:
        try:
            result = gate(base_lib)
        except (ValueError, RuntimeError, KeyError, TypeError) as exc:
            diagnostic = error(exc)
            prompt_qll = base_lib
            prompt_error = diagnostic
            recent_failures.append(f"r0:{diagnostic[:220]}")
            score = _qstar_semantic_score(diagnostic)
            if score is not None:
                best_score, best_qll, best_error = score, base_lib, diagnostic
            rounds.append({"round": 0, "passed": False, "reused_base_pack": True,
                           "diagnostic": diagnostic})
            if str(exc)=="infra_memory_unmeasured":
                return {"lib": None, "diagnostic": diagnostic, "probe": None,
                        "last_qll": "", "budget_exhausted": False,"infra_failed": True}
        else:
            rounds.append({"round": 0, "passed": True, "reused_base_pack": True})
            return {"lib": base_lib, "diagnostic": "", "probe": result["gate5_probe"],
                    "last_qll": "", "budget_exhausted": False,"infra_failed": False}

    for round_no in range(1, max_rounds + 1):
        head = _diag_head(prompt_error)
        repeated = head and sum(_diag_head(item.split(":", 1)[1]) == head
                                for item in recent_failures[-5:] if ":" in item) >= 2
        prompt = (base + ("; S0=" if track == "q0" else "; S_star=")
                  + json.dumps(hypothesis, sort_keys=True)
                  + ("; training_witnesses=" + json.dumps(evidence, sort_keys=True)
                     if track == "qstar" else "")
                  + "; previous_error=" + prompt_error
                  + ("; previous_qll=" + json.dumps(prompt_qll)
                     + "; Make minimal targeted edits to previous_qll to fix previous_error instead of rewriting from scratch."
                     if prompt_qll else "")
                  + "; " + guidance
                  + ("; recent_failures=" + json.dumps(recent_failures[-5:])
                     + " (avoid repeating prior compile errors or antipatterns)"
                     if recent_failures else "")
                  + ("; repeated_error=true (this error category has repeated; change predicate structure or contract hook wiring instead of repeating prior edits)"
                     if repeated else "") + ". JSON only.")
        candidate = None
        try:
            candidate = _ask_qll(client, prompt, max_tokens,
                                 reasoning_effort=("low" if _is_repair_diagnostic(prompt_error)
                                                   else "high"))
            last_qll = candidate
            gate_result = gate(candidate)
        except BudgetCapReached:
            return {"lib": None, "diagnostic": "budget_cap_reached", "probe": None,
                    "last_qll": last_qll, "budget_exhausted": True,"infra_failed": False}
        except (ValueError, RuntimeError, KeyError, TypeError) as exc:
            diagnostic = error(exc)
            rounds.append({"round": round_no, "passed": False, "diagnostic": diagnostic})
            on_progress(diagnostic, last_qll)
            if str(exc)=="infra_memory_unmeasured":
                return {"lib": None, "diagnostic": diagnostic, "probe": None,
                        "last_qll": last_qll, "budget_exhausted": False,"infra_failed": True}
            recent_failures.append(f"r{round_no}:{diagnostic[:220]}")
            recent_failures = recent_failures[-5:]
            score = _qstar_semantic_score(diagnostic)
            if score is not None:
                consec_repair = 0
                if candidate is not None:
                    prompt_qll, prompt_error = candidate, diagnostic
                    if best_score is None or score <= best_score:
                        best_score, best_qll, best_error = score, candidate, diagnostic
            else:
                consec_repair += 1
                if consec_repair >= 2 and best_qll:
                    prompt_qll, prompt_error = best_qll, best_error
                    consec_repair = 0
                else:
                    if candidate is not None:
                        prompt_qll = candidate
                    prompt_error = diagnostic
            continue
        probe = gate_result["gate5_probe"]
        rounds.append({"round": round_no, "passed": True})
        on_progress("", last_qll)
        return {"lib": candidate, "diagnostic": "", "probe": probe,
                "last_qll": last_qll, "budget_exhausted": False,"infra_failed": False}
    return {"lib": None, "diagnostic": diagnostic, "probe": None,
            "last_qll": last_qll, "budget_exhausted": False,"infra_failed": False}


def run_synthesis(client, context, scaffold, *, max_rounds=6, max_tokens=65536,
                  ablation_mode=None, base_q0_lib=None, base_qstar_lib=None, on_progress=None):
    ablation_mode = "full" if ablation_mode is None else ablation_mode
    if ablation_mode not in ALLOWED_ABLATION_MODES:
        raise ValueError("invalid_ablation_mode")
    interface = "Export site(Expr source, Expr sink, string slot), alert(Expr source, Expr sink), gap(Expr source, Expr sink)."
    active_roles = scaffold.get("contract_roles", ())
    contract_sigs = {role: HOOK_SIGNATURES[role] for role in active_roles}
    slots = list(scaffold.get("declared_slots", DECLARED_SLOTS))
    base = ("Return JSON object with qll as complete QLL text and notes as brief rationale. "
            + interface + " Contract signatures=" + json.dumps(contract_sigs, sort_keys=True)
            + "; slots=" + json.dumps(slots) + "; CodeQL card=" + scaffold["spec_card"])
    q0_rounds, qstar_rounds = [], []
    q0 = qstar = None
    last_q0_qll = last_qstar_qll = ""
    usage = {"q0": {"llm_calls": 0, "usd": 0.0},
             "qstar": {"llm_calls": 0, "usd": 0.0}}
    q0_status = qstar_status = "skipped_by_ablation"

    def progress(track, diagnostic, last_qll):
        nonlocal last_q0_qll, last_qstar_qll
        if track == "q0":
            last_q0_qll = last_qll
        else:
            last_qstar_qll = last_qll
        if on_progress is not None:
            on_progress(q0_rounds, qstar_rounds, diagnostic, last_q0_qll, last_qstar_qll)

    def execute(track, hypothesis, evidence, base_lib, check_w_neg=True):
        before_calls = getattr(client, "calls", 0)
        before_spent = getattr(client, "spent", 0.0)
        result = _synthesize_track(client, context, scaffold, base, track=track,
            hypothesis=hypothesis, evidence=evidence,
            rounds=q0_rounds if track == "q0" else qstar_rounds,
            max_rounds=max_rounds, max_tokens=max_tokens, base_lib=base_lib,
            check_w_neg=check_w_neg,
            on_progress=lambda diagnostic, last: progress(track, diagnostic, last))
        usage[track] = {"llm_calls": getattr(client, "calls", 0) - before_calls,
                        "usd": getattr(client, "spent", 0.0) - before_spent}
        return result

    if ablation_mode in {"full", "budget_matched_q0"}:
        q0 = execute("q0", context["s0"], [], base_q0_lib)
        q0_status = ("infra_failed" if q0["infra_failed"] else
                     "budget_exhausted" if q0["budget_exhausted"] else
                     "passed" if q0["lib"] is not None else "failed")
        last_q0_qll = q0["last_qll"]
        if q0["budget_exhausted"]:
            qstar_status = "skipped_budget"
        elif q0["infra_failed"]:
            qstar_status = "skipped_infra"
    if q0_status not in {"budget_exhausted","infra_failed"} and ablation_mode in {"full", "no_hypcal", "no_wneg"}:
        witness_ids = (context["w_pos_ids"] if ablation_mode == "no_wneg" else
                       context["w_pos_ids"] + context["w_neg_ids"])
        evidence = [{"id": ident, "source": context["sources"][ident],
                     "target_sink_spans": context["by_id"][ident]["target_sink_spans"],
                     "mechanical_axis": context["by_id"][ident]["mechanical_axis"],
                     "expected": "alert" if ident in context["w_pos_ids"] else "quiet"}
                    for ident in witness_ids]
        hypothesis = context["s0"] if ablation_mode == "no_hypcal" else context["s_star"]
        if ablation_mode == "no_wneg":
            hypothesis = deepcopy(hypothesis)
            guards = hypothesis.get("guards")
            if isinstance(guards, dict):
                guards["true_guards"] = []
            if "unresolved_scope" in hypothesis:
                hypothesis["unresolved_scope"] = []
            if isinstance(hypothesis.get("resolved_splits"), list):
                hypothesis["resolved_splits"] = [item for item in hypothesis["resolved_splits"]
                                                 if item.get("witness_id") in set(context["w_pos_ids"])]
        qstar = execute("qstar", hypothesis, evidence, base_qstar_lib,
                        check_w_neg=ablation_mode != "no_wneg")
        qstar_status = ("infra_failed" if qstar["infra_failed"] else
                        "budget_exhausted" if qstar["budget_exhausted"] else
                        "passed" if qstar["lib"] is not None else "failed")
        last_qstar_qll = qstar["last_qll"]
    if q0_status == "infra_failed" or qstar_status == "infra_failed":
        status, pack_mode, diagnostic = "synth_failed", None, "infra_memory_unmeasured"
    elif q0_status == "budget_exhausted" or qstar_status == "budget_exhausted":
        status, pack_mode, diagnostic = "synth_failed", None, "budget_cap_reached"
    elif ablation_mode == "budget_matched_q0":
        status = "ready_to_freeze" if q0_status == "passed" else "synth_failed"
        pack_mode = "q0_only" if q0_status == "passed" else None
        diagnostic = "" if q0_status == "passed" else q0["diagnostic"]
    else:
        status = "ready_to_freeze" if qstar_status == "passed" else "synth_failed"
        pack_mode = (("paired" if q0_status == "passed" else "qstar_only")
                     if ablation_mode == "full" and qstar_status == "passed" else
                     "qstar_only" if qstar_status == "passed" else None)
        diagnostic = "" if qstar_status == "passed" else qstar["diagnostic"]
    return {"status": status, "ablation_mode": ablation_mode, "pack_mode": pack_mode,
            "q0_status": q0_status, "qstar_status": qstar_status, "track_usage": usage,
            "q0_rounds": q0_rounds, "qstar_rounds": qstar_rounds,
            "diagnostic": diagnostic,
            "q0_lib": q0["lib"] if q0 is not None else None,
            "qstar_lib": qstar["lib"] if qstar is not None else None,
            "gate5_probe": qstar["probe"] if qstar is not None else None,
            "last_q0_qll": last_q0_qll, "last_qstar_qll": last_qstar_qll}
