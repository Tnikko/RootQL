"""B3/B4: falsify frozen predictions and assemble calibrated C/NPD contract."""
import hashlib
import json
from varyroot_v2.core.families import get_family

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

def revise(client, versions, observations, max_tokens, diagnostic="", family="npd"):
    profile=get_family(family)
    examples=[{"witness_id":o["witness_id"],"truth":truth(o),"axis":o["mechanical_axis"]}
              for o in proved(observations)]
    answer=client.ask([{"role":"user","content":
        "Return JSON object with hypothesis: {id: H_rev, scope: "+profile.scope_label+", clauses: [{clause_id, text}], "
        "predictions: [{witness_id, verdict}]}. This is a new immutable revision. "
        "hypothesis.scope must be a non-empty plain string (e.g. "+json.dumps(profile.scope_label)+"), and hypothesis.clauses must be a non-empty JSON array of {\"clause_id\": \"...\", \"text\": \"...\"} objects. "
        "hypothesis.predictions must be a JSON array of objects [{\"witness_id\": \"<id>\", \"verdict\": \"vulnerable\" | \"safe\"}], "
        "not a dictionary; use verdict, not truth or prediction. "
        "Cover every Local evidence witness_id exactly once, with no extra IDs, and set each verdict equal to its truth. "
        "previous_error="+diagnostic+". Local evidence="+json.dumps(examples)+". JSON only."}],max_tokens=max_tokens)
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
    predictions=item.get("predictions") if item.get("predictions") is not None else answer.get("predictions")
    expected={o["witness_id"]:truth(o) for o in proved(observations)}
    if not isinstance(predictions,list):
        raise ValueError("revision_replay_failed:expected_list")
    if any(not isinstance(p,dict) or not isinstance(p.get("witness_id"),str) for p in predictions):
        raise ValueError("revision_replay_failed:wrong=malformed_prediction")
    ids=[p["witness_id"] for p in predictions]
    missing=sorted(expected.keys()-set(ids))
    if missing:
        raise ValueError("revision_replay_failed:missing="+",".join(missing))
    extra=sorted(set(ids)-expected.keys())
    if extra:
        raise ValueError("revision_replay_failed:extra="+",".join(extra))
    duplicates=sorted({ident for ident in ids if ids.count(ident)>1})
    if duplicates:
        raise ValueError("revision_replay_failed:extra=duplicate:"+",".join(duplicates))
    wrong=sorted(p["witness_id"] for p in predictions if p.get("verdict")!=expected[p["witness_id"]])
    if wrong:
        raise ValueError("revision_replay_failed:wrong="+",".join(wrong))
    number=1+sum(v["id"].startswith("H_rev@v") for v in versions)
    parent_id=versions[-1]["id"] if versions else None
    record={"id":f"H_rev@v{number}","version":number,"parent_id":parent_id,
            "scope":item["scope"],"clauses":item["clauses"]}
    record["sha256"]=hashlib.sha256(json.dumps(record,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return record

def split_observations(observations):
    return {"w_pos_ids":[o["witness_id"] for o in observations if o["static_expectation"]=="alert"],
            "w_neg_ids":[o["witness_id"] for o in observations if o["static_expectation"]=="quiet"],
            "undetermined_ids":[o["witness_id"] for o in observations if o["static_expectation"]=="undetermined"]}

def _axis_ready(observations, expectation, min_axes=2):
    items=[o for o in observations if o["static_expectation"]==expectation and o.get("counts_for_axis_gate")]
    return len({o["mechanical_axis"] for o in items})>=min_axes and len({o["scenario_tag"] for o in items})>=2

def converged(alive, observations, stress_passed, min_pos_axes=2, min_neg_axes=2):
    return (len(alive)==1 and stress_passed
            and _axis_ready(observations,"alert",min_pos_axes)
            and _axis_ready(observations,"quiet",min_neg_axes))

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
