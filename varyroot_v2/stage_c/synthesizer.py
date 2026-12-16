"""C3: bounded blind baseline and calibrated CodeQL synthesis."""
import json
import inspect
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
    if str(exc).startswith("redefined_contract_hook:"):
        return str(exc)
    code=str(exc).split(":",1)[0]
    return code if code in {"invalid_synthesis_json","invalid_qll","missing_contract_reference",
                            "candidate_query_compile_or_run_failed","truncated_llm_response","ql_antipattern",
                            "training_resource_limit","hardcoded_source_line",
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


def run_synthesis(client, context, scaffold, *, max_rounds=6, max_tokens=65536,
                  ablation_mode=None, base_q0_lib=None, base_qstar_lib=None, on_progress=None):
    interface="Export site(Expr source, Expr sink, string slot), alert(Expr source, Expr sink), gap(Expr source, Expr sink)."
    active_roles=scaffold.get("contract_roles",())
    contract_sigs={role:HOOK_SIGNATURES[role] for role in active_roles}
    slots=list(scaffold.get("declared_slots",DECLARED_SLOTS))
    base=("Return JSON object with qll as complete QLL text and notes as brief rationale. "
          +interface+" Contract signatures="+json.dumps(contract_sigs,sort_keys=True)
          +"; slots="+json.dumps(slots)
          +"; CodeQL card="+scaffold["spec_card"])
    q0_rounds=[]
    qstar_rounds=[]
    diagnostic=""
    q0_lib=None
    qstar_lib=None
    probe=None
    previous_qll=""
    last_q0_qll=""
    last_qstar_qll=""
    if base_q0_lib:
        try:
            gates.run_gates("q0_baseline",base_q0_lib,scaffold,context)
            q0_lib=base_q0_lib
            q0_rounds.append({"round":0,"passed":True,"reused_base_pack":True})
        except (ValueError,RuntimeError,KeyError,TypeError) as exc:
            previous_qll=base_q0_lib
            diagnostic=_q0_error(exc,context.get("forbidden_literals",()))
            q0_rounds.append({"round":0,"passed":False,"reused_base_pack":True,
                              "diagnostic":diagnostic})
    for round_no in (range(1,6) if q0_lib is None else ()):
        prompt=(base+"; S0="+json.dumps(context["s0"],sort_keys=True)+"; previous_error="+diagnostic
                +("; previous_qll="+json.dumps(previous_qll)+"; Make minimal targeted edits to previous_qll to fix previous_error instead of rewriting from scratch."
                  if previous_qll else "")+". JSON only.")
        try:
            candidate=_ask_qll(client,prompt,max_tokens,reasoning_effort="low")
            last_q0_qll=candidate
            previous_qll=candidate
            gates.run_gates("q0_baseline",candidate,scaffold,context)
        except BudgetCapReached:
            return {"status":"synth_failed","q0_rounds":q0_rounds,"qstar_rounds":qstar_rounds,
                    "diagnostic":"budget_cap_reached","q0_lib":None,"qstar_lib":None,"gate5_probe":None,
                    "last_q0_qll":last_q0_qll,"last_qstar_qll":last_qstar_qll}
        except (ValueError,RuntimeError,KeyError,TypeError) as exc:
            diagnostic=_q0_error(exc,context.get("forbidden_literals",()))
            q0_rounds.append({"round":round_no,"passed":False,"diagnostic":diagnostic})
            if on_progress is not None:
                on_progress(q0_rounds,qstar_rounds,diagnostic,last_q0_qll,last_qstar_qll)
            continue
        q0_lib=candidate
        diagnostic=""
        q0_rounds.append({"round":round_no,"passed":True})
        if on_progress is not None:
            on_progress(q0_rounds,qstar_rounds,diagnostic,last_q0_qll,last_qstar_qll)
        break
    if q0_lib is None:
        return {"status":"synth_failed","q0_rounds":q0_rounds,"qstar_rounds":qstar_rounds,
                "diagnostic":diagnostic,"q0_lib":None,"qstar_lib":None,"gate5_probe":None,
                "last_q0_qll":last_q0_qll,"last_qstar_qll":last_qstar_qll}
    evidence=[{"id":ident,"source":context["sources"][ident],
               "target_sink_spans":context["by_id"][ident]["target_sink_spans"],
               "mechanical_axis":context["by_id"][ident]["mechanical_axis"],
               "expected":"alert" if ident in context["w_pos_ids"] else "quiet"}
              for ident in context["w_pos_ids"]+context["w_neg_ids"]]
    diagnostic=""
    prompt_qll=""
    prompt_error=""
    best_score=None
    best_qll=""
    best_error=""
    consec_repair=0
    recent_failures=[]
    if base_qstar_lib:
        try:
            gate_result=gates.run_gates("qstar_calibrated",base_qstar_lib,scaffold,context)
            qstar_lib=base_qstar_lib
            probe=gate_result["gate5_probe"]
            qstar_rounds.append({"round":0,"passed":True,"reused_base_pack":True})
        except (ValueError,RuntimeError,KeyError,TypeError) as exc:
            diagnostic=str(exc)[:1600]
            prompt_qll=base_qstar_lib
            prompt_error=diagnostic
            recent_failures.append(f"r0:{diagnostic[:220]}")
            score=_qstar_semantic_score(diagnostic)
            if score is not None:
                best_score,best_qll,best_error=score,base_qstar_lib,diagnostic
            qstar_rounds.append({"round":0,"passed":False,"reused_base_pack":True,
                                 "diagnostic":diagnostic})
    for round_no in (range(1,max_rounds+1) if qstar_lib is None else ()):
        head=_diag_head(prompt_error)
        repeated=head and sum(_diag_head(item.split(":",1)[1])==head
                              for item in recent_failures[-5:] if ":" in item)>=2
        prompt=(base+"; S_star="+json.dumps(context["s_star"],sort_keys=True)
                +"; training_witnesses="+json.dumps(evidence,sort_keys=True)
                +"; previous_error="+prompt_error
                +("; previous_qll="+json.dumps(prompt_qll)+"; Make minimal targeted edits to previous_qll to fix previous_error instead of rewriting from scratch."
                  if prompt_qll else "")
                +("; compiling_q0_baseline="+json.dumps(q0_lib)+"; Start from compiling_q0_baseline and calibrate its source, sink, and guard logic to satisfy S_star, all training_witnesses, and the contract hook."
                  if not prompt_qll else "")
                +"; "+(scaffold.get("synth_guidance") or
                       ("Generalize cleanly across arbitrary unseen C++17 codebases without keeping vacuous shortcuts from compiling_q0_baseline: never treat arbitrary uncontracted extern functions, local functions lacking an actual triggering/fault path, or arbitrary arguments of general function calls as sources or sinks."
                        if scaffold.get("language","c")=="c++" else FAMILIES["npd"].synth_guidance))
                +( "; recent_failures="+json.dumps(recent_failures[-5:])
                   +" (avoid repeating prior compile errors or antipatterns)"
                   if recent_failures else "")
                +( "; repeated_error=true (this error category has repeated; change predicate structure or contract hook wiring instead of repeating prior edits)"
                   if repeated else "")
                +". JSON only.")
        candidate=None
        try:
            candidate=_ask_qll(client,prompt,max_tokens,reasoning_effort=(
                "low" if _is_repair_diagnostic(prompt_error) else "high"))
            last_qstar_qll=candidate
            gate_result=gates.run_gates("qstar_calibrated",candidate,scaffold,context)
        except BudgetCapReached:
            diagnostic="budget_cap_reached"
            break
        except (ValueError,RuntimeError,KeyError,TypeError) as exc:
            raw_diag=str(exc)[:1600]
            diagnostic=raw_diag
            qstar_rounds.append({"round":round_no,"passed":False,"diagnostic":raw_diag})
            if on_progress is not None:
                on_progress(q0_rounds,qstar_rounds,diagnostic,last_q0_qll,last_qstar_qll)
            recent_failures.append(f"r{round_no}:{raw_diag[:220]}")
            recent_failures=recent_failures[-5:]
            score=_qstar_semantic_score(raw_diag)
            if score is not None:
                consec_repair=0
                prompt_qll,prompt_error=candidate,raw_diag
                if best_score is None or score<=best_score:
                    best_score,best_qll,best_error=score,candidate,raw_diag
            else:
                consec_repair+=1
                if consec_repair>=2 and best_qll:
                    prompt_qll,prompt_error=best_qll,best_error
                    consec_repair=0
                else:
                    if candidate is not None:
                        prompt_qll=candidate
                    prompt_error=raw_diag
            continue
        qstar_lib=candidate
        probe=gate_result["gate5_probe"]
        diagnostic=""
        qstar_rounds.append({"round":round_no,"passed":True})
        if on_progress is not None:
            on_progress(q0_rounds,qstar_rounds,diagnostic,last_q0_qll,last_qstar_qll)
        break
    return {"status":"ready_to_freeze" if qstar_lib is not None else "synth_failed",
            "q0_rounds":q0_rounds,"qstar_rounds":qstar_rounds,"diagnostic":diagnostic,
            "q0_lib":q0_lib,"qstar_lib":qstar_lib,"gate5_probe":probe,
            "last_q0_qll":last_q0_qll,"last_qstar_qll":last_qstar_qll}
