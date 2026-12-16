"""B1: text-only candidate validation and exclusive preregistration."""
import hashlib
import json
import os
import re
from pathlib import Path
from varyroot_v2.core.families import get_family

def _normalized_hash(source):
    without_comments=re.sub(r"/\*[\s\S]*?\*/|//[^\n]*","",source)
    return hashlib.sha256(re.sub(r"\s+","",without_comments).encode()).hexdigest()

def _canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False)

def generate_and_preregister(client, round_no, out, versions, alive, seed, seen_tags, seen_text_hashes, max_tokens, covered_axes=None, diagnostic="", seen_ids=None, prior_outcomes=None):
    profile=get_family(seed.get("family","npd"))
    mode="disambiguate" if len(alive)>=2 else "stress_survivor"
    active=[v for v in versions if v["id"] in alive]
    prompt_active=[{"id":v["id"],"scope":v["scope"],"clauses":v["clauses"]} for v in active]
    prompt=(f"Return one JSON object with witnesses: 2 to 4 minimal 10-60-line {profile.std.upper()} programs. "
            "Each witness needs id, scenario_tag, source, execution, predictions, model_hints. "
            "The source must define a unique case_<id> function and a main printing VR_RET=<val>. "
            "execution: {mode: argv, trigger_args: array of strings, benign_args: nonempty array of string arrays, "
            "target_op: case_<id>, oracle: "+profile.oracle+"}. Reserve lifecycle_sequence only as schema, do not generate it. "
            "Always set benign_args to execute the target sink safely and trigger_args to execute the guard/mutation/fault branch (if prior_outcomes shows benign_did_not_reach_sink or benign_failed_or_crashed, swap trigger_args and benign_args). "
            "Each prediction contains hypothesis_id, cited_clause_id from that hypothesis's clauses, and verdict vulnerable or safe. Cover every active hypothesis. Do not output any hash or checksum; Python binds predictions to frozen versions. "
            "In disambiguate mode make at least one witness with opposing predictions, and make sure that disambiguating witness follows a provable W+ or W- axis (avoid unprovable no-op/unguarded shapes that evaluate to undetermined and cannot falsify any hypothesis). "
            "Prioritize still-missing axes in covered_axes.missing_for_w_pos and missing_for_w_neg before repeating covered axes. "
            +profile.witness_prompt_guidance+
            "Avoid repeating duplicate_ast and outside_narrow_whitelist patterns from prior_outcomes. "
            "Treat before/after only as root-cause context; do not copy project-specific wrapper helpers or custom free/decode/container wrappers from before/after into generated witnesses. "
            "Place the target sink and standard family operations/guards directly inside case_<id> (unless the family guidance explicitly specifies a helper) so AST sink discovery and crash-line matching succeed inside case_<id> without missing_target_sink or sink_match=False. "
            "After printing VR_RET=<val>, main must return 0 (never return a non-zero value from case_<id>). "
            "Model hints about sink expression or guards are untrusted. "
            "Use only these synthetic source fragments and hypotheses; do not claim to have run the programs. "
            "Mode: "+mode+"; active="+_canonical(prompt_active)+
            "; covered_axes="+_canonical(covered_axes or {})+
            "; previous_validation_error="+diagnostic+
            "; assumptions="+_canonical(seed["assumptions"])+
            "; before="+seed["harness_before"]+"; after="+seed["harness_after"]+
            "; prior_outcomes="+_canonical(prior_outcomes or [])+". JSON only.")
    answer=client.ask([{"role":"user","content":prompt}],max_tokens=max_tokens)
    items=answer.get("witnesses")
    if not isinstance(items,list) or not 2<=len(items)<=4:
        raise ValueError("invalid_witness_count")
    candidate=[]
    local_tags=set()
    local_hashes=set()
    local_ids=set()
    opposed=False
    for item in items:
        if not isinstance(item,dict):
            raise ValueError("invalid_witness")
        ident=item.get("id")
        if not isinstance(ident,str) or not re.fullmatch(r"[a-z0-9_]+",ident):
            raise ValueError("invalid_witness_id")
        if ident in (seen_ids or set()) | local_ids:
            raise ValueError("duplicate_witness_id")
        tag=item.get("scenario_tag")
        source=item.get("source")
        if not isinstance(tag,str) or not tag or not isinstance(source,str):
            raise ValueError("invalid_witness_source")
        line_count=len(source.splitlines())
        if not 10<=line_count<=60:
            raise ValueError(f"wrong_line_count:{line_count}")
        if tag in seen_tags|local_tags:
            raise ValueError("duplicate_scenario_tag")
        text_hash=_normalized_hash(source)
        if text_hash in seen_text_hashes|local_hashes:
            raise ValueError("duplicate_source_text")
        if not re.search(r"\bcase_"+re.escape(ident)+r"\s*\(",source) or not re.search(r"\bmain\s*\(",source) or "VR_RET=" not in source:
            raise ValueError("missing_case_or_main")
        execution=item.get("execution")
        if not isinstance(execution,dict) or execution.get("mode") not in {"argv","lifecycle_sequence"} or execution.get("target_op")!="case_"+ident or execution.get("oracle")!=profile.oracle:
            raise ValueError("invalid_execution")
        if execution["mode"]=="argv" and (not isinstance(execution.get("trigger_args"),list) or not isinstance(execution.get("benign_args"),list) or not execution["benign_args"]):
            raise ValueError("invalid_execution")
        if execution["mode"]=="lifecycle_sequence" and not isinstance(execution.get("steps"),list):
            raise ValueError("invalid_execution")
        predictions=item.get("predictions")
        if not isinstance(predictions,list) or any(not isinstance(p,dict) for p in predictions):
            raise ValueError("invalid_predictions")
        if {p.get("hypothesis_id") for p in predictions}!=alive or len(predictions)!=len(alive):
            raise ValueError(f"incomplete_predictions:expected={sorted(alive)}:got={[p.get('hypothesis_id') for p in predictions]}")
        verdicts=set()
        bound_predictions=[]
        by_id={v["id"]:v for v in active}
        for prediction in predictions:
            version=by_id[prediction["hypothesis_id"]]
            verdict=prediction.get("verdict")
            if verdict not in {"vulnerable","safe"}:
                raise ValueError(f"invalid_verdict:{verdict}")
            clause_id=prediction.get("cited_clause_id")
            if clause_id not in {c["clause_id"] for c in version["clauses"]}:
                raise ValueError(f"invalid_clause_id:{clause_id}")
            supplied_hash=prediction.get("hypothesis_sha256")
            if supplied_hash is not None and supplied_hash!=version["sha256"]:
                raise ValueError("invalid_hypothesis_sha256")
            bound_predictions.append({**prediction,"hypothesis_sha256":version["sha256"]})
            verdicts.add(verdict)
        opposed |= len(verdicts)>=2
        candidate.append({"id":ident,"scenario_tag":tag,"source":source,
                          "source_text_sha256":text_hash,"execution":execution,
                          "predictions":bound_predictions,"model_hints":item.get("model_hints",{})})
        local_tags.add(tag)
        local_hashes.add(text_hash)
        local_ids.add(ident)
    if mode=="disambiguate" and not opposed:
        raise ValueError("no_opposing_prediction")
    prereg={"round":round_no,"mode":mode,"witnesses":candidate}
    prereg["prereg_sha256"]=hashlib.sha256(_canonical(prereg).encode()).hexdigest()
    out=Path(out)
    out.mkdir(parents=True,exist_ok=True)
    path=out/f"round_{round_no}_prereg.json"
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,"w") as stream:
        stream.write(json.dumps(prereg,ensure_ascii=False,indent=2)+"\n")
    seen_tags.update(local_tags)
    seen_text_hashes.update(local_hashes)
    if seen_ids is not None:
        seen_ids.update(local_ids)
    return prereg
