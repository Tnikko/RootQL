"""B5: disk-only Stage A handoff and bounded Stage B calibration."""
import copy
import hashlib
import json
import re
from pathlib import Path
from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.core.schemas import validate_calibration_bundle
from varyroot_v2.core.families import get_family, source_ext
from varyroot_v2.stage_b.intake import load_intake
from varyroot_v2.stage_b.witness_gen import generate_and_preregister, _normalized_hash
from varyroot_v2.stage_b.adjudicator import adjudicate
from varyroot_v2.stage_b.calibrator import (apply_round, revise, split_observations,
    converged, assemble_s_star, proved)

def _revise_with_retry(client, versions, observations, max_tokens, *, sources_by_id,
                       falsification_log, family="npd"):
    try:
        return revise(client,versions,observations,max_tokens,sources_by_id=sources_by_id,
                      falsification_log=falsification_log,family=family)
    except ValueError as exc:
        return revise(client,versions,observations,max_tokens,sources_by_id=sources_by_id,
                      falsification_log=falsification_log,diagnostic=str(exc),family=family)

def run(seed_bundle_path, out, client, *, max_rounds=4, max_tokens=16384,
        min_pos_axes=2, min_neg_axes=2, base_bundle=None):
    out=Path(out)
    out.mkdir(parents=True,exist_ok=True)
    context=load_intake(seed_bundle_path)
    seed=context["seed"]
    family=seed.get("family","npd")
    base=None
    if base_bundle is not None:
        base_path=Path(base_bundle)
        if base_path.is_symlink() or not base_path.is_file():
            raise ValueError("incompatible_base_bundle")
        base_dir=base_path.resolve(strict=True).parent
        base=validate_calibration_bundle(json.loads(base_path.read_text()))
        if (base.get("family","npd")!=family or base["seed_id"]!=seed["seed_id"]
            or base["status"]!="calibrated"
            or not base["hypotheses_and_predictions"].get("alive_ids")):
            raise ValueError("incompatible_base_bundle")
    profile=get_family(family)
    language=seed.get("language",profile.language)
    std=seed.get("std",profile.std)
    ext=source_ext(language)
    versions=context["versions"]
    alive=context["alive"]
    observations=context["observations"]
    seen_ast=context["seen_ast"]
    seen_tags={o["scenario_tag"] for o in observations}
    seen_ids={o["witness_id"] for o in observations}
    sources_by_id={}
    seed_bytes={}
    seed_hashes={}
    for side,ident in (("before","w_seed_pos"),("after","w_seed_neg")):
        raw_bytes=context["paths"][side].read_bytes()
        seed_bytes[ident]=raw_bytes
        seed_hashes[ident]=hashlib.sha256(raw_bytes).hexdigest()
        sources_by_id[ident]=raw_bytes.decode("utf-8")
    seen_text_hashes={_normalized_hash(source) for source in sources_by_id.values()}
    witness_dir=out/"witnesses"
    witness_dir.mkdir(exist_ok=True)
    for ident,raw_bytes in seed_bytes.items():
        (witness_dir/(ident+ext)).write_bytes(raw_bytes)
    for observation in observations:
        ident=observation["witness_id"]
        if ident in seed_bytes:
            observation["source_relpath"]=f"witnesses/{ident}{ext}"
            observation["source_sha256"]=seed_hashes[ident]
            observation["source_sha256_origin"]="seed_intake_copy"
    (out/"seed_intake.observations.json").write_text(json.dumps(observations,ensure_ascii=False,indent=2)+"\n")
    if base is not None:
        for obs in base["dynamic_observations"]:
            if (obs.get("origin")!="generated"
                or obs.get("static_expectation") not in {"alert","quiet"}
                or obs["witness_id"] in seen_ids):
                continue
            raw=base_dir/obs["source_relpath"]
            if raw.is_symlink() or not raw.is_file():
                raise ValueError("incompatible_base_bundle")
            resolved=raw.resolve(strict=True)
            if (resolved.is_symlink() or not resolved.is_relative_to(base_dir)
                or not resolved.is_file()):
                raise ValueError("incompatible_base_bundle")
            dst=witness_dir/resolved.name
            if dst.exists():
                raise ValueError("duplicate_witness_file")
            raw_bytes=resolved.read_bytes()
            actual_sha=hashlib.sha256(raw_bytes).hexdigest()
            supplied_sha=obs.get("source_sha256")
            if supplied_sha is not None and (not isinstance(supplied_sha,str)
                or not re.fullmatch(r"[0-9a-f]{64}",supplied_sha) or supplied_sha!=actual_sha):
                raise ValueError("incompatible_base_bundle")
            inherited_source=raw_bytes.decode("utf-8")
            dst.write_bytes(raw_bytes)
            copied=copy.deepcopy(obs)
            copied["source_relpath"]=f"witnesses/{dst.name}"
            copied["source_sha256"]=actual_sha
            if supplied_sha is None:
                copied["source_sha256_origin"]="recomputed_on_legacy_copy"
            elif not isinstance(copied.get("source_sha256_origin"),str) or not copied["source_sha256_origin"]:
                copied["source_sha256_origin"]="inherited_from_base"
            observations.append(copied)
            (out/(copied["witness_id"]+".observation.json")).write_text(
                json.dumps(copied,ensure_ascii=False,indent=2)+"\n")
            seen_ast.add(copied["ast_sha256"])
            seen_tags.add(copied["scenario_tag"])
            seen_ids.add(copied["witness_id"])
            sources_by_id[copied["witness_id"]]=inherited_source
            seen_text_hashes.add(_normalized_hash(inherited_source))
        versions=copy.deepcopy(base["hypotheses_and_predictions"]["versions"])
        alive=set(base["hypotheses_and_predictions"]["alive_ids"])
    falsification_log=(copy.deepcopy(base["hypotheses_and_predictions"]["falsification_log"])
                       if base is not None else [])
    round_receipts=[]
    winner_frozen_round=0 if len(alive)==1 else None
    stress_passed=False
    status="unresolved"
    diagnostic=""
    seed_obs={o["witness_id"]:o for o in observations if o.get("origin")=="seed_intake"}
    pos,neg=seed_obs.get("w_seed_pos"),seed_obs.get("w_seed_neg")
    seed_contradicted=(
        (pos is not None and "sanitizer_exit_code" in pos
         and pos.get("dynamic_verdict")!="confirmed_trigger")
        or (neg is not None and "sanitizer_exit_code" in neg
            and (neg["sanitizer_exit_code"]!=0
                 or neg.get("dynamic_verdict")=="confirmed_trigger"
                 or "runtime error:" in (neg.get("sanitizer_stderr") or "")
                 or "AddressSanitizer" in (neg.get("sanitizer_stderr") or ""))))
    seed_proved=({o["static_expectation"] for o in observations}>={"alert","quiet"})
    seed_dynamic_ok=(bool(alive)
                     and seed.get("oracle_observations",{}).get("before")=="confirmed_trigger"
                     and seed.get("oracle_observations",{}).get("after") in
                     {"guarded_on_input","remediated_on_input"})
    if seed_contradicted or not (seed_proved or seed_dynamic_ok):
        diagnostic="seed_intake_not_proven"
    else:
        if not alive:
            try:
                revision=_revise_with_retry(client,versions,observations,max_tokens,
                    sources_by_id=sources_by_id,falsification_log=falsification_log,family=family)
                versions.append(revision)
                alive.add(revision["id"])
                winner_frozen_round=0
            except (BudgetCapReached,ValueError,RuntimeError,KeyError,TypeError) as exc:
                diagnostic=type(exc).__name__+":"+str(exc)[:200]
        for round_no in range(1,max_rounds+1):
            if not alive:
                break
            prereg=None
            falsified=[]
            round_mode="disambiguate" if len(alive)>=2 else "stress_survivor"
            try:
                prompt_seed={**seed,
                    "harness_before":sources_by_id["w_seed_pos"],
                    "harness_after":sources_by_id["w_seed_neg"]}
                pos_axis_catalog=profile.pos_axis_catalog
                neg_axis_catalog=profile.neg_axis_catalog
                pos_axes={o["mechanical_axis"] for o in observations
                          if o["static_expectation"]=="alert" and o.get("counts_for_axis_gate")
                          and o["mechanical_axis"] in pos_axis_catalog}
                neg_axes={o["mechanical_axis"] for o in observations
                          if o["static_expectation"]=="quiet" and o.get("counts_for_axis_gate")
                          and o["mechanical_axis"] in neg_axis_catalog}
                covered_axes={"w_pos":sorted(pos_axes),"w_neg":sorted(neg_axes),
                              "missing_for_w_pos":sorted(pos_axis_catalog-pos_axes),
                              "missing_for_w_neg":sorted(neg_axis_catalog-neg_axes)}
                prior_outcomes=[
                    {**{"id":o["witness_id"],"scenario_tag":o.get("scenario_tag"),
                        "mechanical_axis":o.get("mechanical_axis"),
                        "static_expectation":o.get("static_expectation"),
                        "proof_kind":o.get("proof_kind"),
                        "dynamic_verdict":o.get("dynamic_verdict")},
                     **({"reason":o["reason"]} if "reason" in o else {})}
                    for o in observations]
                for attempt in range(2):
                    try:
                        prereg=generate_and_preregister(
                            client,round_no,out,versions,alive,prompt_seed,
                            seen_tags,seen_text_hashes,max_tokens,
                            covered_axes=covered_axes,diagnostic=diagnostic,
                            seen_ids=seen_ids,prior_outcomes=prior_outcomes)
                        diagnostic=""
                        break
                    except ValueError as exc:
                        diagnostic=str(exc)
                        if attempt:
                            raise
                witness_dir=out/"witnesses"
                witness_dir.mkdir(exist_ok=True)
                current=[]
                for witness in prereg["witnesses"]:
                    path=witness_dir/(witness["id"]+ext)
                    if path.exists():
                        raise ValueError("duplicate_witness_file")
                    raw_bytes=witness["source"].encode("utf-8")
                    path.write_bytes(raw_bytes)
                    source_sha=hashlib.sha256(raw_bytes).hexdigest()
                    sources_by_id[witness["id"]]=witness["source"]
                    result=adjudicate(witness["id"],path,witness["execution"],
                                      witness["execution"]["target_op"],language=language,std=std,
                                      seen_ast=seen_ast,family=family)
                    result.update({"origin":"generated","prereg_sha256":prereg["prereg_sha256"],
                                   "scenario_tag":witness["scenario_tag"],"round":round_no,
                                   "source_relpath":f"witnesses/{witness['id']}{ext}",
                                   "source_sha256":source_sha,
                                   "source_sha256_origin":"adjudicated_source",
                                   "model_hints":witness["model_hints"]})
                    current.append(result)
                    (out/(witness["id"]+".observation.json")).write_text(json.dumps(result,indent=2)+"\n")
                observations.extend(current)
                falsified=apply_round(prereg,current,alive,falsification_log)
                if not alive:
                    revision=_revise_with_retry(client,versions,observations,max_tokens,
                        sources_by_id=sources_by_id,falsification_log=falsification_log,family=family)
                    versions.append(revision)
                    alive.add(revision["id"])
                    winner_frozen_round=round_no
                    stress_passed=False
                elif len(alive)==1:
                    if winner_frozen_round is None:
                        winner_frozen_round=round_no
                    if (prereg["mode"]=="stress_survivor" and round_no>winner_frozen_round
                        and not falsified and any(o["static_expectation"] in {"alert","quiet"} for o in current)):
                        stress_passed=True
                round_receipts.append({"round":round_no,"mode":prereg["mode"],
                                       "status":"ok","prereg_sha256":prereg["prereg_sha256"],
                                       "witness_ids":[w["id"] for w in prereg["witnesses"]],
                                       "falsified":falsified})
                if converged(alive,observations,stress_passed,min_pos_axes,min_neg_axes,family=family):
                    status="calibrated"
                    break
            except (BudgetCapReached,ValueError,RuntimeError,KeyError,TypeError) as exc:
                diagnostic=type(exc).__name__+":"+str(exc)[:200]
                round_receipts.append({"round":round_no,
                                       "mode":prereg["mode"] if prereg is not None else round_mode,
                                       "status":"error",
                                       "prereg_sha256":prereg["prereg_sha256"] if prereg is not None else None,
                                       "witness_ids":[w["id"] for w in prereg["witnesses"]] if prereg is not None else [],
                                       "falsified":falsified,"error":diagnostic})
                if isinstance(exc,BudgetCapReached):
                    break
                # A rejected model proposal has no preregistration; spend the next bounded round.
                continue
    winner=next((v for v in versions if v["id"] in alive),None) if len(alive)==1 else None
    s_star=assemble_s_star(winner,observations,falsification_log,family=family) if status=="calibrated" else None
    bundle={"seed_id":seed["seed_id"],"family":family,"language":language,"std":std,
            "status":status,
            "hypotheses_and_predictions":{"versions":versions,"alive_ids":sorted(alive),
                                           "falsification_log":falsification_log,
                                           "rounds":round_receipts},
            "dynamic_observations":observations,
            "static_proofs_and_split":{"stage_c_split":split_observations(observations),
                                       "s_star":s_star},
            "diagnostic":diagnostic,"llm_calls":client.calls,"usd":client.spent}
    validate_calibration_bundle(bundle)
    (out/"calibration_bundle.json").write_text(json.dumps(bundle,ensure_ascii=False,indent=2)+"\n")
    return bundle
