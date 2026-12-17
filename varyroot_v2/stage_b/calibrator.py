"""B3/B4: falsify frozen predictions and assemble calibrated C/NPD contract."""
import hashlib
import json
from varyroot_v2.core.families import get_family
from varyroot_v2.stage_b.blind_eval import blind_evaluate_hypothesis

def proved(observations):
    return [o for o in observations if o["static_expectation"] in {"alert","quiet"}]

def truth(observation):
    return "vulnerable" if observation["static_expectation"]=="alert" else "safe"

def apply_round(prereg, observations, alive, falsification_log):
    by_id={o["witness_id"]:o for o in observations}
    falsified=[]
    for witness in prereg["witnesses"]:
        observation=by_id.get(witness["id"])
        if not observation or observation["static_expectation"] not in {"alert","quiet"}:
            continue
        for prediction in witness["predictions"]:
            ident=prediction["hypothesis_id"]
            if ident not in alive or prediction["verdict"]==truth(observation):
                continue
            event={"event":"prediction_falsified","hypothesis_id":ident,
                   "hypothesis_sha256":prediction["hypothesis_sha256"],
                   "cited_clause_id":prediction["cited_clause_id"],
                   "witness_id":witness["id"],"prereg_sha256":prereg["prereg_sha256"],
                   "predicted":prediction["verdict"],"observed_truth":truth(observation)}
            falsification_log.append(event)
            alive.remove(ident)
            falsified.append(ident)
    return falsified

def revise(client, versions, observations, max_tokens, *, sources_by_id,
           diagnostic="", family="npd", falsification_log=()):
    profile=get_family(family)
    observed_axes=[{"axis":o["mechanical_axis"],"outcome":truth(o)}
                   for o in proved(observations)]
    history=[{"scope":v["scope"],"clauses":v["clauses"]} for v in versions]
    answer=client.ask([{"role":"user","content":
        "Return JSON object with hypothesis: {scope, clauses: [{clause_id, text}]}. "
        "This is a new immutable revision. hypothesis.scope must be a non-empty plain string "
        "(e.g. "+json.dumps(profile.scope_label)+"), and hypothesis.clauses must be a non-empty "
        "JSON array of {\"clause_id\": \"...\", \"text\": \"...\"} objects. "
        "Use the observed axes and historical clause summaries to revise the hypothesis. "
        "family_scope="+profile.scope_label+"; observed_axes="+json.dumps(observed_axes)+
        "; historical_clauses="+json.dumps(history)+
        "; previous_error="+diagnostic+". JSON only."}],max_tokens=max_tokens)
    if not isinstance(answer,dict):
        raise ValueError("invalid_revision:missing_hypothesis_object")
    item=answer.get("hypothesis")
    if not isinstance(item,dict):
        item=answer if "clauses" in answer else None
    if not isinstance(item,dict):
        raise ValueError("invalid_revision:missing_hypothesis_object")
    if not isinstance(item.get("scope"),str) or not item["scope"].strip():
        raise ValueError("invalid_revision:scope_must_be_nonempty_string")
    if not isinstance(item.get("clauses"),list) or not item["clauses"]:
        raise ValueError("invalid_revision:clauses_must_be_nonempty_list")
    if any(not isinstance(c,dict) or any(not isinstance(c.get(k),str) or not c[k].strip()
                                          for k in ("clause_id","text")) for c in item["clauses"]):
        raise ValueError("invalid_revision_clauses:each_clause_needs_clause_id_and_text")
    number=1+sum(v["id"].startswith("H_rev@v") for v in versions)
    consumed={hid for version in versions for hid in version.get("derived_from_ids",())}
    derived_from_ids=sorted({event["hypothesis_id"] for event in falsification_log
                             if isinstance(event,dict) and event.get("hypothesis_id")} - consumed)
    parent_id=derived_from_ids[0] if len(derived_from_ids)==1 else None
    record={"id":f"H_rev@v{number}","version":number,"parent_id":parent_id,
            "derived_from_ids":derived_from_ids,"scope":item["scope"],"clauses":item["clauses"]}
    record["sha256"]=hashlib.sha256(json.dumps(record,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode("utf-8")).hexdigest()
    replay_results=[]
    wrong=[]
    for observation in proved(observations):
        witness_id=observation["witness_id"]
        if witness_id not in sources_by_id:
            raise ValueError("missing_witness_source:"+witness_id)
        target_function=observation.get("target_function")
        if not isinstance(target_function,str) or not target_function.strip():
            raise ValueError("missing_target_function:"+witness_id)
        evaluation=blind_evaluate_hypothesis(client,record,sources_by_id[witness_id],
            target_function=target_function,max_tokens=min(max_tokens,4096))
        expected=truth(observation)
        matched=evaluation["verdict"]==expected
        replay_results.append({"witness_id":witness_id,
                               "cited_clause_id":evaluation["cited_clause_id"],
                               "verdict":evaluation["verdict"],
                               "expected_truth":expected,"matched":matched})
        if not matched:
            wrong.append(witness_id)
    if wrong:
        raise ValueError("revision_blind_replay_failed:wrong="+",".join(sorted(wrong)))
    record["replay_results"]=replay_results
    return record

def split_observations(observations):
    return {"w_pos_ids":[o["witness_id"] for o in observations if o["static_expectation"]=="alert"],
            "w_neg_ids":[o["witness_id"] for o in observations if o["static_expectation"]=="quiet"],
            "undetermined_ids":[o["witness_id"] for o in observations if o["static_expectation"]=="undetermined"]}

def _axis_ready(observations, expectation, min_axes=2, *, allowed_axes=None):
    items=[o for o in observations if o["static_expectation"]==expectation
           and o.get("counts_for_axis_gate")
           and (allowed_axes is None or o.get("mechanical_axis") in allowed_axes)]
    return len({o["mechanical_axis"] for o in items})>=min_axes and len({o["scenario_tag"] for o in items})>=2

def converged(alive, observations, stress_passed, min_pos_axes=2, min_neg_axes=2, *, family="npd"):
    profile=get_family(family)
    return (len(alive)==1 and stress_passed
            and _axis_ready(observations,"alert",min_pos_axes,
                            allowed_axes=profile.pos_axis_catalog)
            and _axis_ready(observations,"quiet",min_neg_axes,
                            allowed_axes=profile.neg_axis_catalog))

def assemble_s_star(winner, observations, falsification_log, family="npd"):
    profile=get_family(family)
    positive=[o for o in observations if o["static_expectation"]=="alert"]
    negative=[o for o in observations if o["static_expectation"]=="quiet"]
    return {"id":"S*","scope":winner["scope"],"winner_id":winner["id"],
            "winner_sha256":winner["sha256"],"clauses":winner["clauses"],
            "guards":{"true_guards":[{"witness_refs":[o["witness_id"]],"axis":o["mechanical_axis"]}
                      for o in negative],
                      "false_guards":[{"witness_refs":[o["witness_id"]],"axis":o["mechanical_axis"],
                                       "falsified_by":[e["hypothesis_id"] for e in falsification_log if e["witness_id"]==o["witness_id"]]}
                                      for o in positive]},
            "resolved_splits":[{"witness_id":o["witness_id"],"truth":truth(o)}
                               for o in positive+negative],
            "unresolved_scope":[o["witness_id"] for o in observations if o["static_expectation"]=="undetermined"],
            "contract_roles":sorted(profile.contract_hooks),"temporal_state":None}
