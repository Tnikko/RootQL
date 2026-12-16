"""A4: blind competing explanations of the paired observation."""
from varyroot_v2.core.families import get_family
def validate_hypotheses(value):
    hypotheses = value.get("hypotheses")
    if not isinstance(hypotheses,list) or len(hypotheses)<2:
        raise ValueError("missing_competing_hypotheses")
    if any(not isinstance(h, dict) or h.get("prediction") not in {"vulnerable", "safe"} or not isinstance(h.get("distinguishing_scenario"), str) or not h["distinguishing_scenario"].strip() for h in hypotheses):
        raise ValueError("invalid_binary_prediction")
    def valid_clauses(clauses):
        return isinstance(clauses,list) and bool(clauses) and all(
            isinstance(c,dict) and isinstance(c.get("clause_id"),str) and c["clause_id"].strip()
            and isinstance(c.get("text"),str) and c["text"].strip() for c in clauses)
    s0=value.get("s0")
    if not isinstance(s0,dict) or s0.get("id")!="S0" or not isinstance(s0.get("scope"),str) or not s0["scope"].strip() or not valid_clauses(s0.get("clauses")):
        raise ValueError("invalid_s0")
    if any(not isinstance(h.get("id"),str) or not h["id"].strip()
           or not isinstance(h.get("scope"),str) or not h["scope"].strip()
           or not valid_clauses(h.get("clauses")) for h in hypotheses):
        raise ValueError("invalid_hypothesis_structure")
    if len({h["id"] for h in hypotheses})!=len(hypotheses):
        raise ValueError("duplicate_hypothesis_id")
    for i,left in enumerate(hypotheses):
        for right in hypotheses[i+1:]:
            if (left.get("distinguishing_scenario") and
                left.get("distinguishing_scenario")==right.get("distinguishing_scenario") and
                left.get("prediction")!=right.get("prediction")):
                return value
    raise ValueError("hypotheses_lack_opposite_predictions")

def generate(client, seed, assumptions, observations, max_tokens):
    profile = get_family(seed["meta"].get("family", seed.get("family", "npd")))
    prompt = ("Return JSON with s0 as {id: S0, scope: string, clauses: [{clause_id: string, text: string}]} and hypotheses (at least two). Each hypothesis must have id (H1, H2, ...), scope, clauses with clause_id and text, "
              "distinguishing_scenario and prediction; two hypotheses must predict opposite outcomes "
              "for the same new unseen generalization code variant scenario outside the original patch, never restate the tested after(trigger_args) observation. "
              "Keep every hypothesis and distinguishing_scenario strictly within the target family scope ("+profile.scope_label+"), choosing a distinguishing_scenario over standard family fault/guard mechanisms (positive axes: "+", ".join(sorted(profile.pos_axis_catalog))+"; negative axes: "+", ".join(sorted(profile.neg_axis_catalog))+") rather than unrelated bug classes or project-specific data-structure idioms. "
              "Each hypothesis must agree with observed before="+observations["before"]+" and after="+observations["after"]+". "
              "For a shared scenario use exactly prediction=vulnerable or prediction=safe and disagree. "
              "Use only this blind source and local evidence. "
              "Before:\n"+seed["before"]+"\nAfter:\n"+seed["after"]+
              "\nPatch:\n"+seed["patch"].text+"\nAssumptions:\n"+str(assumptions)+
              "\nObservations:\n"+str({k:v for k,v in observations.items() if k not in
              ("before_log","after_log","trigger_regions","benign_regions")})+
              "\nRespond as a JSON object.")
    for _ in range(2):
        value = client.ask([{"role":"user","content":prompt}], max_tokens=max_tokens)
        try:
            return validate_hypotheses(value)
        except ValueError:
            prompt += "\nYour previous JSON must use a shared new untested distinguishing_scenario and opposite binary vulnerable/safe predictions."
    raise ValueError("hypotheses_failed")
