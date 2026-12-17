"""B0: validate disk handoff, freeze hypotheses, and reverify seed witnesses."""
import hashlib
import json
from pathlib import Path
from varyroot_v2.core.schemas import validate_seed_bundle
from varyroot_v2.core.families import FAMILIES
from varyroot_v2.stage_b.adjudicator import adjudicate

def _digest(value):
    return hashlib.sha256(json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()

def _normalized_clauses(item):
    return tuple(sorted(" ".join(c["text"].split()).casefold() for c in item["clauses"]))

def _freeze(item, version=1, parent_id=None):
    record={"id":item["id"]+"@v"+str(version),"version":version,"parent_id":parent_id,
            "scope":item["scope"],"clauses":item["clauses"]}
    scenario=item.get("distinguishing_scenario")
    if isinstance(scenario,str) and scenario.strip():
        record["distinguishing_scenario"]=scenario.strip()
    prediction=item.get("prediction")
    if isinstance(prediction,str) and prediction in {"vulnerable","safe"}:
        record["initial_prediction"]=prediction
    record["sha256"]=_digest(record)
    return record

def load_intake(seed_bundle_path):
    bundle_path=Path(seed_bundle_path).resolve(strict=True)
    bundle=validate_seed_bundle(json.loads(bundle_path.read_text()))
    profile=FAMILIES.get(bundle["family"])
    if (profile is None or bundle["language"]!=profile.language
        or bundle["oracle"]!=profile.oracle or bundle["std"]!=profile.std):
        raise ValueError("unsupported_stage_b_scope")
    if (bundle["status"]!="ready_for_stage_b" or
        bundle["oracle_observations"]["before"]!="confirmed_trigger" or
        bundle["oracle_observations"]["after"] not in {"guarded_on_input","remediated_on_input"}):
        raise ValueError("seed_not_ready_for_stage_b")
    paths={}
    for side in ("before","after"):
        name=bundle["harness_files"][side]
        if not isinstance(name,str) or Path(name).name!=name or not name.startswith("harness_"+side+"."):
            raise ValueError("unsafe_harness_name")
        path=bundle_path.parent/name
        if path.is_symlink() or not path.is_file() or path.resolve().parent!=bundle_path.parent:
            raise ValueError("missing_or_unsafe_harness")
        paths[side]=path
    expected_hash=bundle["toolchain"].get("source_sha256")
    if not isinstance(expected_hash,str) or hashlib.sha256(paths["after"].read_bytes()).hexdigest()!=expected_hash:
        raise ValueError("after_harness_hash_mismatch")
    s0=_freeze(bundle["s0"])
    versions=[s0]
    for hypothesis in bundle["hypotheses"]:
        if _normalized_clauses(hypothesis)==_normalized_clauses(bundle["s0"]):
            continue
        versions.append(_freeze(hypothesis))
    alive={v["id"] for v in versions if v["id"]!="S0@v1"}
    execution={"mode":"argv","trigger_args":bundle["trigger_args"],"benign_args":bundle["benign_args"],
               "target_op":bundle["target_function"],"oracle":bundle["oracle"]}
    seen_ast=set()
    observations=[]
    for side,witness_id in (("before","w_seed_pos"),("after","w_seed_neg")):
        result=adjudicate(witness_id,paths[side],execution,bundle["target_function"],
                          language=bundle["language"],std=bundle["std"],seen_ast=seen_ast,
                          family=bundle["family"])
        result.update({"origin":"seed_intake","prereg_sha256":bundle["source_sha256"],
                       "scenario_tag":"seed_"+side})
        observations.append(result)
    return {"seed":bundle,"paths":paths,"versions":versions,"alive":alive,
            "observations":observations,"seen_ast":seen_ast,"execution":execution}
