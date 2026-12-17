"""Small validation contracts shared by independent stages."""
NPD_STANDARD_HOOKS = frozenset({"customNullableReturn", "customNullableOutputValue", "customNonnullArgument"})
ALLOWED_CONTRACT_HOOKS = NPD_STANDARD_HOOKS | frozenset({"customAllocCall", "customSafeAllocCall", "customFreeCall", "customReallocCall", "customFormatCall", "customFormatWrapperParam", "customSafeFormatTransform", "customBoundedCopyCall", "customAllocWriteSink", "customFixedBufWriteCall", "customMoveConsumeCall", "customOwnerInvalidateCall", "customStringViewCtor", "customVecMutateCall"})

def require(value, keys, name):
    if not isinstance(value, dict) or any(k not in value for k in keys):
        raise ValueError(f"invalid_{name}")
    return value

def validate_seed_bundle(value):
    require(value, ("status", "seed_id", "family", "language", "std", "oracle", "target_function", "harness_files", "toolchain", "source_sha256", "assumptions", "introduced_macros_and_stubs", "trigger_args", "benign_args", "oracle_observations", "s0", "hypotheses"), "seed_bundle")
    if (value["language"] not in {"c", "c++"} or not isinstance(value["harness_files"], dict)
        or set(value["harness_files"]) != {"before", "after"}
        or any(not isinstance(value.get(k),str) or not value[k].strip()
               for k in ("seed_id","family","std","oracle","target_function","source_sha256"))
        or not isinstance(value["toolchain"],dict)):
        raise ValueError("invalid_seed_metadata")
    def valid_clauses(item):
        return (isinstance(item,dict) and isinstance(item.get("scope"),str) and item["scope"].strip()
                and isinstance(item.get("clauses"),list) and bool(item["clauses"])
                and all(isinstance(c,dict) and isinstance(c.get("clause_id"),str) and c["clause_id"]
                        and isinstance(c.get("text"),str) and c["text"] for c in item["clauses"]))
    if not valid_clauses(value["s0"]) or value["s0"].get("id")!="S0" or not isinstance(value["hypotheses"],list) or not all(valid_clauses(h) and isinstance(h.get("id"),str) for h in value["hypotheses"]):
        raise ValueError("invalid_seed_hypotheses")
    if not isinstance(value["trigger_args"], list) or any(not isinstance(x, str) for x in value["trigger_args"]):
        raise ValueError("invalid_trigger_args")
    if not isinstance(value["benign_args"], list) or not value["benign_args"] or any(not isinstance(row, list) or any(not isinstance(x, str) for x in row) for row in value["benign_args"]):
        raise ValueError("invalid_benign_args")
    obs = require(value["oracle_observations"], ("before", "after"), "oracle_observations")
    if obs["before"] != "confirmed_trigger" or obs["after"] not in {"guarded_on_input", "remediated_on_input", "after_clean_run"}:
        raise ValueError("invalid_oracle_observations")
    if not isinstance(value["assumptions"], list) or not isinstance(value["introduced_macros_and_stubs"], list):
        raise ValueError("invalid_seed_bundle")
    return value

def validate_calibration_bundle(value):
    require(value, ("seed_id", "status", "hypotheses_and_predictions", "dynamic_observations", "static_proofs_and_split"), "calibration_bundle")
    split = require(value["static_proofs_and_split"], ("stage_c_split",), "static_proofs_and_split")["stage_c_split"]
    require(split, ("w_pos_ids", "w_neg_ids", "undetermined_ids"), "stage_c_split")
    if not isinstance(value["hypotheses_and_predictions"],dict) or not isinstance(value["dynamic_observations"],list) or any(not isinstance(split[k],list) or any(not isinstance(v,str) for v in split[k]) for k in ("w_pos_ids","w_neg_ids","undetermined_ids")):
        raise ValueError("invalid_calibration_bundle")
    return value

def validate_pack_meta(value):
    return require(value, ("slots", "slot_priorities", "default_priority", "contract_signatures", "contract_file"), "pack_meta")

def validate_paired_eval(value):
    return require(value, ("pairs",), "paired_eval")

# Route 2 boundary contracts. Legacy validators above remain unchanged.
def _route2_clauses(value):
    return (isinstance(value,list) and bool(value) and all(
        isinstance(c,dict) and isinstance(c.get('clause_id'),str) and c['clause_id'].strip()
        and isinstance(c.get('text'),str) and c['text'].strip() for c in value))


def _route2_hypothesis(value, *, competing=False):
    from .roles import validate_role_names
    if (not isinstance(value,dict) or not isinstance(value.get('id'),str) or not value['id'].strip()
        or not isinstance(value.get('scope'),str) or not value['scope'].strip()
        or not _route2_clauses(value.get('clauses'))):
        raise ValueError('invalid_route2_hypothesis')
    validate_role_names(value.get('contract_roles',[]))
    if competing and (not isinstance(value.get('distinguishing_scenario'),str)
                      or not value['distinguishing_scenario'].strip()
                      or value.get('prediction') not in ('vulnerable','safe')):
        raise ValueError('invalid_route2_competing_hypothesis')
    return value


def _route2_language(value):
    language=value.get('language'); std=value.get('std')
    if language not in ('c','c++') or std!=('c11' if language=='c' else 'c++17'):
        raise ValueError('invalid_route2_language')


def validate_patch_driven_seed_bundle(value):
    import re
    from .evidence import NATIVE_FAULT_PROPERTIES, validate_tool_evidence
    if not isinstance(value,dict): raise ValueError('invalid_route2_seed_bundle')
    if value.get('family') is not None: raise ValueError('family_label_forbidden_in_route2')
    if value.get('mode')!='patch_driven' or value.get('status')!='ready_for_stage_b':
        raise ValueError('invalid_route2_seed_mode')
    _route2_language(value)
    for key in ('seed_id','target_function','source_sha256'):
        if not isinstance(value.get(key),str) or not value[key].strip():
            raise ValueError('invalid_route2_seed_metadata')
    if not re.fullmatch(r'[0-9a-f]{64}',value['source_sha256']):
        raise ValueError('invalid_route2_source_sha256')
    files=value.get('harness_files')
    if not isinstance(files,dict) or set(files)!= {'before','after'} or any(not isinstance(x,str) or not x for x in files.values()):
        raise ValueError('invalid_route2_harness_files')
    if not isinstance(value.get('toolchain'),dict) or not isinstance(value.get('assumptions'),list) or not isinstance(value.get('introduced_macros_and_stubs'),list):
        raise ValueError('invalid_route2_seed_metadata')
    if not isinstance(value.get('trigger_args'),list) or any(not isinstance(x,str) for x in value['trigger_args']):
        raise ValueError('invalid_route2_trigger_args')
    benign=value.get('benign_args')
    if not isinstance(benign,list) or not benign or any(not isinstance(row,list) or any(not isinstance(x,str) for x in row) for row in benign):
        raise ValueError('invalid_route2_benign_args')
    context=value.get('patch_context')
    if not isinstance(context,dict) or any(not isinstance(context.get(k),str) or not context[k].strip() for k in ('before_source','after_source','patch_diff')):
        raise ValueError('invalid_route2_patch_context')
    environment=value.get('observation_environment')
    if (not isinstance(environment,dict) or environment.get('role')!='observation_environment_only'
        or not isinstance(environment.get('sanitizer_flags'),list)
        or any(not isinstance(flag,str) for flag in environment['sanitizer_flags'])):
        raise ValueError('invalid_route2_observation_environment')
    if value.get('native_fault_property') not in NATIVE_FAULT_PROPERTIES:
        raise ValueError('invalid_native_fault_property')
    evidence=value.get('seed_evidence')
    if not isinstance(evidence,dict) or set(evidence)!={'seed_before','seed_after'}:
        raise ValueError('invalid_route2_seed_evidence')
    for key,origin,outcome in (('seed_before','seed_before','crash_reproduced'),('seed_after','seed_after','clean_run_observed')):
        record=validate_tool_evidence(evidence[key])
        if (record['origin'],record['method'],record['outcome'])!=(origin,'dynamic_sanitizer_replay',outcome):
            raise ValueError('invalid_route2_seed_evidence')
    s0=_route2_hypothesis(value.get('s0'))
    if s0['id']!='S0': raise ValueError('invalid_route2_s0')
    hypotheses=value.get('hypotheses')
    if not isinstance(hypotheses,list) or len(hypotheses)<2:
        raise ValueError('missing_route2_competing_hypotheses')
    for hypothesis in hypotheses: _route2_hypothesis(hypothesis,competing=True)
    if len({h['id'] for h in hypotheses})!=len(hypotheses):
        raise ValueError('duplicate_route2_hypothesis_id')
    if not any(a['distinguishing_scenario']==b['distinguishing_scenario'] and a['prediction']!=b['prediction']
               for i,a in enumerate(hypotheses) for b in hypotheses[i+1:]):
        raise ValueError('hypotheses_lack_opposite_predictions')
    return value


def _route2_version_sha256(version):
    import hashlib, json
    payload={k:v for k,v in version.items() if k not in ('sha256','replay_results')}
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')).hexdigest()


def validate_patch_driven_calibration_bundle(value):
    import re
    from pathlib import Path
    from .evidence import (NATIVE_FAULT_PROPERTIES, ALLOWED_INFERENCE_STATUSES,
                           ALLOWED_AMBIGUOUS_REASONS, ALLOWED_EVIDENCE_OUTCOMES,
                           validate_tool_evidence)
    from .roles import validate_role_names
    if not isinstance(value,dict): raise ValueError('invalid_route2_calibration_bundle')
    if value.get('family') is not None: raise ValueError('family_label_forbidden_in_route2')
    if value.get('mode')!='patch_driven' or not isinstance(value.get('seed_id'),str) or not value['seed_id']:
        raise ValueError('invalid_route2_calibration_mode')
    _route2_language(value)
    if value.get('native_fault_property') not in NATIVE_FAULT_PROPERTIES:
        raise ValueError('invalid_native_fault_property')
    status=value.get('inference_status')
    if status not in ALLOWED_INFERENCE_STATUSES: raise ValueError('invalid_inference_status')
    reason=value.get('ambiguous_reason')
    if (status=='ambiguous_boundary' and reason not in ALLOWED_AMBIGUOUS_REASONS) or (status!='ambiguous_boundary' and reason is not None):
        raise ValueError('invalid_ambiguous_reason')
    if value.get('eligible_for_stage_c_freeze') is not (status=='calibrated'):
        raise ValueError('invalid_stage_c_gate')
    hyp=value.get('hypotheses_and_predictions')
    if not isinstance(hyp,dict) or any(k not in hyp for k in ('s0','versions','alive_ids','preregistrations','falsification_log')):
        raise ValueError('invalid_route2_hypothesis_history')
    if (not isinstance(hyp['versions'],list) or not isinstance(hyp['alive_ids'],list)
        or not isinstance(hyp['preregistrations'],list) or not isinstance(hyp['falsification_log'],list)):
        raise ValueError('invalid_route2_hypothesis_history')
    alive=hyp['alive_ids']
    if (status=='all_falsified' and len(alive)!=0) or (status=='ambiguous_boundary' and len(alive)<2) or (status in ('calibrated','provisional_survivor') and len(alive)!=1):
        raise ValueError('invalid_alive_cardinality')
    if not isinstance(value.get('prospective_stress_test'),dict) or not isinstance(value.get('round_receipts'),list):
        raise ValueError('invalid_route2_round_history')
    proofs=value.get('static_proofs_and_split')
    if not isinstance(proofs,dict) or not isinstance(proofs.get('stage_c_split'),dict) or 's_star' not in proofs:
        raise ValueError('invalid_route2_split')
    split=proofs['stage_c_split']
    if any(not isinstance(split.get(k),list) for k in ('w_pos_ids','w_neg_ids','undetermined_ids')):
        raise ValueError('invalid_route2_split')
    records=value.get('witness_records')
    if not isinstance(records,list): raise ValueError('invalid_route2_witness_records')
    expected={'alert':set(split['w_pos_ids']),'quiet':set(split['w_neg_ids']),'undetermined':set(split['undetermined_ids'])}
    if any(len(split[key])!=len(expected[label]) for label,key in (('alert','w_pos_ids'),('quiet','w_neg_ids'),('undetermined','undetermined_ids'))):
        raise ValueError('duplicate_route2_split_id')
    seen=set(); actual={'alert':set(),'quiet':set(),'undetermined':set()}
    for record in records:
        required=('witness_id','origin','source_relpath','source_sha256','target_function','sink_line','target_sink_spans','static_expectation','tool_evidences','fused_evidence')
        if not isinstance(record,dict) or any(k not in record for k in required):
            raise ValueError('invalid_route2_witness_record')
        ident=record['witness_id']
        if not isinstance(ident,str) or not re.fullmatch(r'[a-z0-9_]+',ident) or ident in seen:
            raise ValueError('invalid_route2_witness_id')
        seen.add(ident)
        if record['origin'] not in ('counterfactual_witness','prospective_stress_witness'):
            raise ValueError('invalid_route2_witness_origin')
        rel=record['source_relpath']
        if not isinstance(rel,str) or not rel or Path(rel).is_absolute() or '..' in Path(rel).parts or '\\' in rel:
            raise ValueError('invalid_route2_source_relpath')
        if not isinstance(record['source_sha256'],str) or not re.fullmatch(r'[0-9a-f]{64}',record['source_sha256']):
            raise ValueError('invalid_route2_source_sha256')
        if not isinstance(record['target_function'],str) or not record['target_function'] or type(record['sink_line']) is not int or record['sink_line']<1:
            raise ValueError('invalid_route2_target_sink')
        spans=record['target_sink_spans']
        if not isinstance(spans,list) or not spans:
            raise ValueError('invalid_target_sink_spans')
        for span in spans:
            if not isinstance(span,dict) or set(span)!={'begin','end'}:
                raise ValueError('invalid_target_sink_spans')
            begin,end=span['begin'],span['end']
            if (not isinstance(begin,list) or not isinstance(end,list) or len(begin)!=2 or len(end)!=2
                or any(type(n) is not int or n<=0 for n in begin+end) or tuple(begin)>tuple(end)):
                raise ValueError('invalid_target_sink_spans')
        expectation=record['static_expectation']
        if expectation not in actual: raise ValueError('invalid_static_expectation')
        actual[expectation].add(ident)
        if not isinstance(record['tool_evidences'],list): raise ValueError('invalid_tool_evidences')
        for tool in record['tool_evidences']: validate_tool_evidence(tool)
        fused=record['fused_evidence']
        if (not isinstance(fused,dict) or set(fused)!={'origin','method','outcome','scope'}
            or fused['method']!='fused_layered' or fused['outcome'] not in ALLOWED_EVIDENCE_OUTCOMES):
            raise ValueError('invalid_fused_evidence')
    if any(actual[k]!=expected[k] for k in actual) or sum(len(v) for v in expected.values())!=len(records):
        raise ValueError('route2_split_witness_mismatch')
    star=proofs['s_star']
    if status in ('calibrated','provisional_survivor'):
        if not isinstance(star,dict) or star.get('id')!='S*' or star.get('winner_id')!=alive[0]:
            raise ValueError('invalid_route2_s_star')
        version=next((v for v in hyp['versions'] if v.get('id')==alive[0]),None)
        if version is None or version.get('sha256')!=_route2_version_sha256(version) or star.get('winner_sha256')!=version['sha256']:
            raise ValueError('invalid_route2_winner_sha256')
        if not isinstance(star.get('scope'),str) or not _route2_clauses(star.get('clauses')):
            raise ValueError('invalid_route2_s_star')
        validate_role_names(star.get('contract_roles',[]))
    elif star is not None:
        raise ValueError('s_star_for_nonwinner_status')
    return value
