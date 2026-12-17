"""Patch-driven, four-state Stage B calibration without category labels."""
import hashlib
import json
import os
import re
from pathlib import Path

from varyroot_v2.core.languages import get_language_profile
from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.core.roles import GENERIC_API_ROLES, validate_role_names
from varyroot_v2.core.schemas import (validate_patch_driven_seed_bundle,
                                      validate_patch_driven_calibration_bundle)
from .blind_eval import blind_evaluate_hypothesis
from .verifier import (build_bmc_driver, validate_witness_source_hygiene,
                       verify_counterfactual_witness)

_ID = re.compile(r'^[a-z0-9_]+$')


def _canonical_hash(value):
    payload={k:v for k,v in value.items() if k not in ('sha256','replay_results')}
    wire=json.dumps(payload,sort_keys=True,separators=(',',':'),ensure_ascii=False).encode('utf-8')
    return hashlib.sha256(wire).hexdigest()


def _freeze(hypothesis, ident):
    version={k:v for k,v in hypothesis.items() if k not in ('sha256','replay_results')}
    version['id']=ident
    if 'prediction' in version:
        version['initial_prediction']=version['prediction']
    version['contract_roles']=list(validate_role_names(version.get('contract_roles',[])))
    version['sha256']=_canonical_hash(version)
    return version


def _strip_comments(source: str) -> str:
    out=[]; i=0
    while i<len(source):
        if source.startswith('R"',i):
            opening=source.find('(',i+2)
            if opening>=0:
                marker=')'+source[i+2:opening]+'"'
                closing=source.find(marker,opening+1)
                if closing>=0:
                    out.append(source[i:closing+len(marker)])
                    i=closing+len(marker)
                    continue
        char=source[i]
        if char in ('"',"'"):
            start=i; i+=1
            while i<len(source):
                if source[i]=='\\': i+=2; continue
                if source[i]==char:
                    i+=1; break
                i+=1
            out.append(source[start:i])
        elif source.startswith('//',i):
            end=source.find('\n',i+2)
            if end<0: break
            out.append('\n'); i=end+1
        elif source.startswith('/*',i):
            end=source.find('*/',i+2)
            if end<0: break
            out.append(' '+('\n'*source.count('\n',i,end+2)))
            i=end+2
        else:
            out.append(char); i+=1
    return ''.join(out)


def _source_text_hash(source):
    normalized=' '.join(_strip_comments(source).split())
    return hashlib.sha256(normalized.encode('utf-8')).hexdigest()


def _candidate(witness, seen_ids, seen_hashes, std):
    if not isinstance(witness,dict) or any(key not in witness for key in
       ('witness_id','target_source','target_function','sink_line','sink_text','params','scenario_tag')):
        raise ValueError('invalid_witness_json')
    ident=witness['witness_id']; source=witness['target_source']
    if not isinstance(ident,str) or not _ID.fullmatch(ident):
        raise ValueError('invalid_witness_id')
    if ident in seen_ids: raise ValueError('duplicate_witness_id')
    if not isinstance(source,str): raise ValueError('invalid_witness_source')
    validate_witness_source_hygiene(source)
    lines=source.splitlines()
    if not 10<=len(lines)<=60: raise ValueError('invalid_witness_line_count')
    text_hash=_source_text_hash(source)
    if text_hash in seen_hashes: raise ValueError('duplicate_witness_source')
    sink_line=witness['sink_line']; sink_text=witness['sink_text']
    if type(sink_line) is not int or not 1<=sink_line<=len(lines):
        raise ValueError('invalid_sink_line')
    if not isinstance(sink_text,str) or not sink_text or sink_text not in lines[sink_line-1]:
        raise ValueError('sink_text_mismatch')
    if not isinstance(witness['scenario_tag'],str) or not witness['scenario_tag']:
        raise ValueError('invalid_scenario_tag')
    ext=get_language_profile('c++' if std.startswith('c++') else 'c',std).ext
    build_bmc_driver('target'+ext,target_function=witness['target_function'],
                     params=witness['params'],std=std)
    if any('min' in param and 'max' in param and param['min']==param['max']
           for param in witness['params']):
        raise ValueError('collapsed_param_domain')
    col=lines[sink_line-1].index(sink_text)+1
    return {**witness,'source_sha256':hashlib.sha256(source.encode('utf-8')).hexdigest(),
            'normalized_sha256':text_hash,
            'target_sink_spans':[{'begin':[sink_line,col],'end':[sink_line,col+len(sink_text)-1]}],
            'source_relpath':f'witnesses/{ident}{ext}'}


def _request_witnesses(client, bundle, active, phase, seq, seen_ids, seen_hashes, max_tokens,
                       prior_outcomes=None, stress_status=None, last_round_error=""):
    context=bundle['patch_context']
    boundaries=[{'id':v['id'],'scope':v['scope'],'clauses':v['clauses'],
                 'distinguishing_scenario':v.get('distinguishing_scenario')}
                for v in active]
    prompt=('ROUTE2_WITNESS_REQUEST: Return JSON {witnesses:[1 or 2 objects]}. Each object must '
            'contain witness_id matching [a-z0-9_]+, target_source of 10-60 lines, '
            'target_function, sink_line, sink_text, params, scenario_tag. target_source is self-contained '
            'C11 or C++17 and defines int <target_function>(...) with no main. Do not use verifier '
            'intrinsics __CPROVER_, __ESBMC_, __VERIFIER_, VR_ASSUME, or nondet_. '
            'For C++17 target parameters use only int, unsigned int, size_t, uint8_t, const int *, int *; '
            'STL objects may occur inside the function but not as target parameters. '
            'sink_line must identify an independent statement inside braces { ... } where an assertion '
            'can be inserted; sink_text must exactly match text on that line. Every branch requires '
            'braces; avoid header-only and single-line branches. params aligns with target parameters; '
            'each item has name and type, and may have min, max, array_len, nullable. '
            'Field-only example: {"witness_id":"w1","target_source":"...","target_function":"f",'
            '"sink_line":8,"sink_text":"...","params":[{"name":"x","type":"int"}],'
            '"scenario_tag":"boundary"}. Preserve the original patch core operation skeleton and change '
            'only the disputed boundary. Generate fresh source, never reuse a previous witness. '
            'W+ (VULNERABLE defect witness) is a code variant with a missing or partial guard; a wide '
            'symbolic parameter domain such as min:-8,max:8 (min < max) contains an input that executes '
            'the sink and violates native_fault_property. W- (SAFE guarded witness) is a different code '
            'variant with a complete guard: under the same wide domain covering both valid and invalid '
            'inputs, its sink is reachable for valid inputs and safe for every input. W+/W- describe '
            'code safety, never positive or negative numeric inputs. Never set min == max. sink_line must '
            'point to the independent statement that actually performs the guarded or hazardous operation '
            '(array index, pointer dereference, arithmetic/division, or resource operation), not an early '
            'early-return statement or a later result copy. '
            'Verifier attribution requires line_no == sink_line; the reachability probe is inserted directly '
            'before that line. For prospective_stress, return substantively different W+ and W- code '
            'variants, never merely comment or function-name changes. Do not provide evaluator predictions. '
            'phase='+phase+'; seq='+str(seq)+'; native_fault_property='+bundle['native_fault_property']+
            '; before_source=\n'+context['before_source']+'\nafter_source=\n'+context['after_source']+
            '\npatch_diff=\n'+context['patch_diff']+'\nactive_boundaries='+
            json.dumps(boundaries,ensure_ascii=False)+
            '\nrecent_outcomes='+json.dumps((prior_outcomes or [])[-4:],ensure_ascii=False)+
            '\nlast_round_error='+last_round_error+
            ('\nstress_status='+json.dumps(stress_status,sort_keys=True)+
             '; missing_side='+('both_vulnerable_w_pos_and_safe_w_neg'
                                if not stress_status.get('positive_certified') and not stress_status.get('negative_certified')
                                else 'vulnerable_w_pos_defect' if not stress_status.get('positive_certified')
                                else 'safe_w_neg_guarded' if not stress_status.get('negative_certified') else 'none')
             if phase=='prospective_stress' and stress_status is not None else ''))
    diagnostic=''
    for attempt in range(2):
        answer=client.ask([{'role':'user','content':prompt+'\nprevious_error='+diagnostic}],max_tokens=max_tokens)
        try:
            if not isinstance(answer,dict) or not isinstance(answer.get('witnesses'),list) or not 1<=len(answer['witnesses'])<=2:
                raise ValueError('invalid_witness_batch')
            local_ids=set(seen_ids); local_hashes=set(seen_hashes); candidates=[]
            for witness in answer['witnesses']:
                candidate=_candidate(witness,local_ids,local_hashes,bundle['std'])
                local_ids.add(candidate['witness_id']); local_hashes.add(candidate['normalized_sha256'])
                candidates.append(candidate)
            return candidates
        except ValueError as exc:
            diagnostic=str(exc)
            if attempt: raise


def _preregister(out, seq, phase, candidates, active, predictions):
    prereg={'seq':seq,'phase':phase,'active_ids':[v['id'] for v in active],
            'witnesses':[{k:c[k] for k in ('witness_id','source_sha256','normalized_sha256',
                                          'target_function','sink_line','sink_text','target_sink_spans',
                                          'source_relpath','scenario_tag','params')}
                         for c in candidates],
            'blind_predictions':predictions}
    wire=(json.dumps(prereg,indent=2,ensure_ascii=False)+'\n').encode('utf-8')
    rel=f'prereg_round_{seq}.json'; path=out/rel
    descriptor=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(descriptor,'wb') as stream:
        stream.write(wire)
    return {'seq':seq,'path':rel,'sha256':hashlib.sha256(wire).hexdigest()}


def _blind(client, candidates, active, max_tokens):
    results={}
    for candidate in candidates:
        per_hypothesis={}
        for version in active:
            prediction=blind_evaluate_hypothesis(client,version,candidate['target_source'],
                                                 target_function=candidate['target_function'],
                                                 max_tokens=min(max_tokens,4096))
            per_hypothesis[version['id']]=prediction
        results[candidate['witness_id']]=per_hypothesis
    return results


def _record_witness(candidate, result, origin):
    if result['can_certify_w_pos']:
        expectation='alert'; truth='vulnerable'
    elif result['can_certify_w_neg']:
        expectation='quiet'; truth='safe'
    else:
        expectation='undetermined'; truth=None
    record={k:candidate[k] for k in ('witness_id','source_relpath','source_sha256','target_function',
                                     'sink_line','target_sink_spans','scenario_tag')}
    record.update(origin=origin,static_expectation=expectation,expected_truth=truth,
                  tool_evidences=result['tool_evidences'],fused_evidence=result['fused_evidence'],
                  reachability=result['reachability'],can_promote_calibrated=result['can_promote_calibrated'],
                  abstention_reason=result['abstention_reason'])
    return record

def run_patch_driven(seed_bundle_path, out, client, *, max_elim_rounds=4,
                     max_stress_rounds=2, max_revisions=2, max_tokens=16384,
                     unwind_bound=12, timeout_s=20, fuzz_seconds=3,
                     enable_fuzz_fallback=True):
    bundle=json.loads(Path(seed_bundle_path).read_text())
    validate_patch_driven_seed_bundle(bundle)
    sanitizer_flags=tuple((bundle.get('observation_environment') or {}).get('sanitizer_flags') or ())
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    profile=get_language_profile(bundle['language'],bundle['std'])
    s0=_freeze(bundle['s0'],'S0@v1')
    versions=[s0]+[_freeze(h,h['id']+'@v1') for h in bundle['hypotheses']]
    alive_ids=[v['id'] for v in versions[1:]]
    version_by_id={v['id']:v for v in versions}
    records=[]; receipts=[]; preregistrations=[]; falsification=[]; disagreement_ledger=[]
    certified=[]; seen_ids=set(); seen_hashes=set()
    seq=0; last_revision_seq=0; revisions_used=0; stress_used=0
    positive_stress=False; negative_stress=False
    tool_blocked_disambiguation=False; budget_hit=False; transport_aborted=False

    def error_receipt(phase, error):
        receipts.append({'seq':seq,'phase':phase,'status':'error','error':error})

    def execute_round(phase):
        nonlocal seq, budget_hit, tool_blocked_disambiguation, transport_aborted
        seq+=1
        active=[version_by_id[ident] for ident in alive_ids]
        try:
            prior=[{'witness_id':r['witness_id'],'origin':r['origin'],
                    'fused_outcome':r['fused_evidence']['outcome'],'abstention_reason':r['abstention_reason']}
                   for r in records[-4:]]
            last_error=next((r['error'] for r in reversed(receipts) if r['status']=='error'),'')
            stress={'positive_certified':positive_stress,'negative_certified':negative_stress}
            candidates=_request_witnesses(client,bundle,active,phase,seq,seen_ids,seen_hashes,max_tokens,
                prior_outcomes=prior,stress_status=stress,last_round_error=last_error)
            predictions=_blind(client,candidates,active,max_tokens)
        except BudgetCapReached:
            budget_hit=True; error_receipt(phase,'budget_cap_reached'); return None
        except ValueError as exc:
            error_receipt(phase,str(exc)); return None
        except RuntimeError as exc:
            if not str(exc).startswith('llm_transport_'): raise
            tool_blocked_disambiguation=True; transport_aborted=True
            error_receipt(phase,str(exc)); return None
        preregistrations.append(_preregister(out,seq,phase,candidates,active,predictions))
        (out/'witnesses').mkdir(exist_ok=True)
        for candidate in candidates:
            seen_ids.add(candidate['witness_id']); seen_hashes.add(candidate['normalized_sha256'])
            with (out/candidate['source_relpath']).open('x',encoding='utf-8') as stream:
                stream.write(candidate['target_source'])
        assessed=[]
        origin='prospective_stress_witness' if phase=='prospective_stress' else 'counterfactual_witness'
        for candidate in candidates:
            result=verify_counterfactual_witness(
                candidate['target_source'],target_function=candidate['target_function'],
                sink_line=candidate['sink_line'],params=candidate['params'],
                language=bundle['language'],std=bundle['std'],origin=origin,
                expected_fault_property=bundle['native_fault_property'],
                unwind_bound=unwind_bound,timeout_s=timeout_s,fuzz_seconds=fuzz_seconds,
                enable_fuzz_fallback=enable_fuzz_fallback,sanitizer_flags=sanitizer_flags)
            record=_record_witness(candidate,result,origin)
            record['round_seq']=seq
            records.append(record)
            if record['expected_truth'] is not None:
                certified.append({'witness_id':candidate['witness_id'],
                                  'source':candidate['target_source'],
                                  'target_function':candidate['target_function'],
                                  'truth':record['expected_truth']})
            assessed.append((candidate,record,predictions[candidate['witness_id']]))
        receipts.append({'seq':seq,'phase':phase,'status':'ok',
                         'witness_ids':[c['witness_id'] for c in candidates]})
        return assessed

    def attempt_revision():
        nonlocal seq, last_revision_seq, revisions_used, alive_ids, positive_stress, negative_stress, budget_hit, tool_blocked_disambiguation, transport_aborted
        while not alive_ids and revisions_used<max_revisions and not budget_hit and not transport_aborted:
            revisions_used+=1; seq+=1
            context=bundle['patch_context']
            prompt=('ROUTE2_REVISION_REQUEST: Return JSON {hypothesis:{id,scope,clauses,contract_roles}} '
                    'with a repaired precise boundary consistent with every certified historical witness. '
                    'Example id is "id":"H_rev"; clauses is an array of objects such as '
                    '{"clause_id":"C1","text":"..."}. contract_roles defaults to [] and may '
                    'select only relevant roles from '+json.dumps(sorted(GENERIC_API_ROLES))+'. '
                    'before_source=\n'+context['before_source']+'\nafter_source=\n'+context['after_source']+
                    '\npatch_diff=\n'+context['patch_diff']+'\ncertified_history='+
                    json.dumps([{'witness_id':x['witness_id'],'truth':x['truth'],'source':x['source']}
                                for x in certified],ensure_ascii=False))
            try:
                answer=client.ask([{'role':'user','content':prompt}],max_tokens=max_tokens)
                if not isinstance(answer,dict) or not isinstance(answer.get('hypothesis'),dict):
                    raise ValueError('invalid_revision_hypothesis')
                candidate=answer['hypothesis']
                clauses=candidate.get('clauses')
                if (not isinstance(candidate.get('id'),str) or not candidate['id'].strip()
                    or not isinstance(candidate.get('scope'),str) or not candidate['scope'].strip()
                    or not isinstance(clauses,list) or not clauses
                    or not all(isinstance(c,dict) and isinstance(c.get('clause_id'),str)
                               and c['clause_id'].strip() and isinstance(c.get('text'),str)
                               and c['text'].strip() for c in clauses)):
                    raise ValueError('invalid_revision_hypothesis')
                validate_role_names(candidate.get('contract_roles',[]))
                base_id=candidate['id'].split('@',1)[0].strip()
                rev_id=f'{base_id}@v{revisions_used}'
                if rev_id in version_by_id: rev_id=f'H_rev@v{revisions_used}'
                version=_freeze(candidate,rev_id)
                replay=[]
                for witness in certified:
                    prediction=blind_evaluate_hypothesis(client,version,witness['source'],
                                                         target_function=witness['target_function'],
                                                         max_tokens=min(max_tokens,4096))
                    replay.append(prediction)
                    if prediction['verdict']!=witness['truth']:
                        raise ValueError('revision_replay_mismatch')
                version['replay_results']=replay
                versions.append(version); version_by_id[version['id']]=version
                alive_ids=[version['id']]
                last_revision_seq=seq
                positive_stress=False; negative_stress=False
                receipts.append({'seq':seq,'phase':'revision','status':'ok','winner_id':version['id']})
                return True
            except BudgetCapReached:
                budget_hit=True; error_receipt('revision','budget_cap_reached'); return False
            except (ValueError,KeyError,TypeError) as exc:
                error_receipt('revision',str(exc))
            except RuntimeError as exc:
                if not str(exc).startswith('llm_transport_'): raise
                tool_blocked_disambiguation=True; transport_aborted=True
                error_receipt('revision',str(exc)); return False
        return False

    for _ in range(max_elim_rounds):
        if len(alive_ids)<=1 or budget_hit or transport_aborted: break
        batch=execute_round('elimination')
        if batch is None: continue
        round_active_ids=list(alive_ids)
        for candidate,record,predictions in batch:
            round_predictions={ident:predictions[ident]['verdict'] for ident in round_active_ids}
            had_round_disagreement=len(set(round_predictions.values()))>1
            active_before_ids=list(alive_ids)
            blind_verdicts={ident:predictions[ident]['verdict'] for ident in active_before_ids}
            had_disagreement=len(set(blind_verdicts.values()))>1
            eliminated_ids=[]
            if record['expected_truth'] is None:
                if had_round_disagreement: tool_blocked_disambiguation=True
            else:
                for ident in active_before_ids:
                    predicted=blind_verdicts[ident]
                    if predicted!=record['expected_truth']:
                        alive_ids.remove(ident); eliminated_ids.append(ident)
                        falsification.append({'phase':'elimination','witness_id':candidate['witness_id'],
                                              'hypothesis_id':ident,'prediction':predicted,
                                              'certified_truth':record['expected_truth']})
            if len(round_active_ids)>=2:
                disagreement_ledger.append({'round_seq':record['round_seq'],'witness_id':candidate['witness_id'],
                    'round_active_ids':round_active_ids,'round_predictions':round_predictions,
                    'had_round_disagreement':had_round_disagreement,
                    'active_before_ids':active_before_ids,'predictions':blind_verdicts,
                    'had_disagreement':had_disagreement,'certified_truth':record['expected_truth'],
                    'eliminated_ids':eliminated_ids,'survivor_count_after':len(alive_ids)})
        if not alive_ids:
            attempt_revision()
    if len(alive_ids)==1 and not budget_hit and not transport_aborted:
        while stress_used<max_stress_rounds and len(alive_ids)==1 and not budget_hit and not transport_aborted:
            stress_used+=1
            batch=execute_round('prospective_stress')
            if batch is None: continue
            winner=alive_ids[0]
            falsified=False
            for candidate,record,predictions in batch:
                truth=record['expected_truth']
                if truth is None: continue
                predicted=predictions[winner]['verdict']
                if predicted!=truth:
                    falsified=True
                    falsification.append({'phase':'prospective_stress','witness_id':candidate['witness_id'],
                                          'hypothesis_id':winner,'prediction':predicted,
                                          'certified_truth':truth})
                elif truth=='vulnerable':
                    positive_stress=True
                elif truth=='safe' and record['can_promote_calibrated']:
                    negative_stress=True
            if falsified:
                alive_ids=[]
                positive_stress=False; negative_stress=False
                attempt_revision()
                continue
            if positive_stress and negative_stress: break
    if not alive_ids:
        inference_status='all_falsified'; ambiguous_reason=None
    elif len(alive_ids)>=2:
        inference_status='ambiguous_boundary'
        ambiguous_reason='tool_or_budget_exhausted' if tool_blocked_disambiguation or budget_hit else 'no_distinguishing_witness_found'
    elif positive_stress and negative_stress:
        inference_status='calibrated'; ambiguous_reason=None
    else:
        inference_status='provisional_survivor'; ambiguous_reason=None
    if alive_ids and len(alive_ids)==1:
        winner=version_by_id[alive_ids[0]]
        s_star={'id':'S*','winner_id':winner['id'],'winner_sha256':winner['sha256'],
                'scope':winner['scope'],'clauses':winner['clauses'],
                'contract_roles':list(validate_role_names(winner.get('contract_roles',[]))),
                'certified_boundary_witness_ids':[r['witness_id'] for r in records
                    if r['origin']=='prospective_stress_witness' and r['static_expectation']!='undetermined'
                    and r['round_seq']>last_revision_seq]}
    else:
        s_star=None
    split={'w_pos_ids':[r['witness_id'] for r in records if r['static_expectation']=='alert'],
           'w_neg_ids':[r['witness_id'] for r in records if r['static_expectation']=='quiet'],
           'undetermined_ids':[r['witness_id'] for r in records if r['static_expectation']=='undetermined']}
    all_samples=len(disagreement_ledger)
    disagreement_samples_all=sum(row['had_round_disagreement'] for row in disagreement_ledger)
    decisive_samples=sum(row['certified_truth'] is not None for row in disagreement_ledger)
    disagreement_samples_decisive=sum(row['had_round_disagreement'] and row['certified_truth'] is not None
                                     for row in disagreement_ledger)
    rounds_total={row['round_seq'] for row in disagreement_ledger}
    rounds_with_disagreement={row['round_seq'] for row in disagreement_ledger if row['had_round_disagreement']}
    disagreement_summary={'all_samples':all_samples,'disagreement_samples_all':disagreement_samples_all,
        'witness_disagreement_rate_all':disagreement_samples_all/all_samples if all_samples else None,
        'decisive_samples':decisive_samples,'disagreement_samples_decisive':disagreement_samples_decisive,
        'witness_disagreement_rate_decisive':disagreement_samples_decisive/decisive_samples if decisive_samples else None,
        'elimination_rounds_total':len(rounds_total),
        'elimination_rounds_with_disagreement':len(rounds_with_disagreement),
        'round_disagreement_rate':len(rounds_with_disagreement)/len(rounds_total) if rounds_total else None,
        'elimination_error_rounds':sum(r['phase']=='elimination' and r['status']=='error' for r in receipts),
        'dynamic_multi_active_samples':sum(len(row['active_before_ids'])>=2 for row in disagreement_ledger),
        'dynamic_disagreement_samples':sum(len(row['active_before_ids'])>=2 and row['had_disagreement'] for row in disagreement_ledger),
        'total_eliminations':sum(len(row['eliminated_ids']) for row in disagreement_ledger)}
    result={'status':inference_status,'mode':'patch_driven','seed_id':bundle['seed_id'],
            'language':bundle['language'],'std':bundle['std'],
            'native_fault_property':bundle['native_fault_property'],
            'observation_environment':{'sanitizer_flags':list(sanitizer_flags),
                'role':'observation_environment_only'},
            'inference_status':inference_status,'ambiguous_reason':ambiguous_reason,
            'eligible_for_stage_c_freeze':inference_status=='calibrated',
            'hypotheses_and_predictions':{'s0':s0,'versions':versions,'alive_ids':alive_ids,
                                          'preregistrations':preregistrations,
                                          'last_revision_seq':last_revision_seq,
                                          'disagreement_ledger':disagreement_ledger,
                                          'disagreement_summary':disagreement_summary,
                                          'falsification_log':falsification},
            'prospective_stress_test':{'rounds_used':stress_used,'max_rounds':max_stress_rounds,
                                       'positive_certified':positive_stress,
                                       'negative_certified':negative_stress},
            'round_receipts':receipts,'witness_records':records,
            'static_proofs_and_split':{'stage_c_split':split,'s_star':s_star}}
    validate_patch_driven_calibration_bundle(result)
    (out/'calibration_bundle.json').write_text(json.dumps(result,indent=2,ensure_ascii=False)+'\n')
    return result
