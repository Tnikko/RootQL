"""Family-label-free patch observation and competing-boundary intake."""
import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.evidence import make_tool_evidence, classify_native_fault_property
from varyroot_v2.core.languages import get_language_profile
from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.core.roles import GENERIC_API_ROLES, validate_role_names
from varyroot_v2.core.sandbox import (compile_sanitizer, run_isolated,
                                      symbolize_sanitizer_log, measure_coverage_regions)
from varyroot_v2.core.schemas import validate_patch_driven_seed_bundle
from .intake import load_seed
from .harness import assemble, check_harness


def _clean(result):
    return (result.returncode == 0 and 'VR_RET=' in result.stdout
            and not any(mark in result.stderr for mark in ('runtime error:', 'AddressSanitizer', 'LeakSanitizer')))


def _clean_failure(result):
    if _clean(result): return None
    reasons=[]
    if result.returncode!=0: reasons.append(f'rc={result.returncode}')
    if 'VR_RET=' not in result.stdout: reasons.append('missing_VR_RET')
    if any(mark in result.stderr for mark in ('runtime error:', 'AddressSanitizer', 'LeakSanitizer')):
        reasons.append('sanitizer_stderr')
    return ','.join(reasons)

def observe_patch_driven(seed, pair, *, sanitizer_flags, std):
    TMP_ROOT.mkdir(exist_ok=True)
    ext='.cpp' if seed['language']=='c++' else '.c'
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        directory=Path(directory); binaries={}; sources={}
        for side in ('before','after'):
            src=directory/('harness_'+side+ext)
            binary=directory/('harness_'+side+'.bin')
            src.write_text(pair[side])
            compile_sanitizer(src,binary,language=seed['language'],std=std,
                              sanitizer_flags=sanitizer_flags)
            sources[side]=src; binaries[side]=binary
        trigger=[str(x) for x in pair['response']['trigger_args']]
        first=run_isolated(binaries['before'],trigger)
        crash=symbolize_sanitizer_log(first.stderr,binaries['before'],
                                     target_fn_span=(*pair['before_span'],pair['target']))
        line=crash.get('crash_line')
        if (first.returncode==0 or not crash.get('crash_kind')
            or not (pair['target'] in (crash.get('crash_function') or '')
                    or line is not None and pair['before_span'][0]<=line<=pair['before_span'][1])):
            raise ValueError('before_not_confirmed_target_crash')
        benign_before=[]
        for args in pair['response']['benign_args']:
            result=run_isolated(binaries['before'],[str(x) for x in args])
            if (reason:=_clean_failure(result)): raise ValueError('before_benign_not_clean:'+reason)
            benign_before.append(result)
        after_trigger=run_isolated(binaries['after'],trigger)
        if (reason:=_clean_failure(after_trigger)): raise ValueError('after_trigger_not_clean:'+reason)
        benign_after=[]
        for args in pair['response']['benign_args']:
            result=run_isolated(binaries['after'],[str(x) for x in args])
            if (reason:=_clean_failure(result)): raise ValueError('after_benign_not_clean:'+reason)
            benign_after.append(result)
        coverage_trigger=measure_coverage_regions(sources['after'],trigger,language=seed['language'],
                                                  std=std,target_function=pair['target'])
        coverage_benign=measure_coverage_regions(sources['after'],pair['response']['benign_args'][0],
                                                 language=seed['language'],std=std,target_function=pair['target'])
        compiler=get_language_profile(seed['language'],std).compiler_bin
        version=subprocess.run([compiler,'--version'],capture_output=True,text=True,check=True,timeout=10).stdout.splitlines()[0]
        scope={'language':seed['language'],'std':std,'tool':compiler,'tool_version':version,
               'unwind_bound':None,'unwinding_assertions':None,'timeout_s':60,
               'flags':list(sanitizer_flags),'model_assumptions':['fixed_input_dynamic_observation_only']}
        evidence={
            'seed_before':make_tool_evidence(origin='seed_before',method='dynamic_sanitizer_replay',
                                             outcome='crash_reproduced',scope=dict(scope),execution_status='ok'),
            'seed_after':make_tool_evidence(origin='seed_after',method='dynamic_sanitizer_replay',
                                            outcome='clean_run_observed',scope=dict(scope),execution_status='ok')}
        native=classify_native_fault_property((crash.get('crash_kind') or '')+'\n'+first.stderr)
        return {'before':'confirmed_trigger','after':'clean_run_observed',
                'crash':crash,'native_fault_property':native,'seed_evidence':evidence,
                'before_log':first.stderr,'after_log':after_trigger.stderr,
                'before_trigger_stdout':first.stdout,'after_trigger_stdout':after_trigger.stdout,
                'before_benign_stdout':[x.stdout for x in benign_before],
                'after_benign_stdout':[x.stdout for x in benign_after],
                'after_trigger_regions':coverage_trigger['regions'],
                'after_benign_regions':coverage_benign['regions'],
                'tool_version':version}


def _valid_clauses(clauses):
    return (isinstance(clauses,list) and bool(clauses) and all(
        isinstance(c,dict) and isinstance(c.get('clause_id'),str) and c['clause_id'].strip()
        and isinstance(c.get('text'),str) and c['text'].strip() for c in clauses))

def _check_competing(value):
    if not isinstance(value,dict) or not isinstance(value.get('s0'),dict):
        raise ValueError('invalid_route2_hypotheses')
    s0=value['s0']
    if s0.get('id')!='S0' or not isinstance(s0.get('scope'),str) or not s0['scope'].strip():
        raise ValueError('invalid_route2_s0:invalid_id_or_scope')
    if not _valid_clauses(s0.get('clauses')):
        raise ValueError('invalid_route2_s0:clauses_must_be_objects')
    validate_role_names(s0.get('contract_roles',[]))
    hypotheses=value.get('hypotheses')
    if not isinstance(hypotheses,list) or len(hypotheses)<2:
        raise ValueError('missing_competing_hypotheses')
    ids=set()
    for hypothesis in hypotheses:
        prefix='invalid_route2_competing_hypothesis:'
        if not isinstance(hypothesis,dict): raise ValueError(prefix+'must_be_object')
        ident=hypothesis.get('id')
        if not isinstance(ident,str) or not ident.strip() or ident=='S0':
            raise ValueError(prefix+'invalid_id')
        if ident in ids: raise ValueError(prefix+'duplicate_id')
        ids.add(ident)
        scope=hypothesis.get('scope')
        if not isinstance(scope,str) or not scope.strip():
            raise ValueError(prefix+'invalid_scope')
        if not _valid_clauses(hypothesis.get('clauses')):
            raise ValueError(prefix+'clauses_must_be_objects')
        scenario=hypothesis.get('distinguishing_scenario')
        if not isinstance(scenario,str) or not scenario.strip():
            raise ValueError(prefix+'empty_distinguishing_scenario')
        if hypothesis.get('prediction') not in ('vulnerable','safe'):
            raise ValueError(prefix+'invalid_prediction')
        validate_role_names(hypothesis.get('contract_roles',[]))
    if not any(a['distinguishing_scenario']==b['distinguishing_scenario'] and a['prediction']!=b['prediction']
               for i,a in enumerate(hypotheses) for b in hypotheses[i+1:]):
        if len({h['distinguishing_scenario'] for h in hypotheses})>1:
            raise ValueError('hypotheses_lack_opposite_predictions:distinguishing_scenario_must_match_character_for_character')
        raise ValueError('hypotheses_lack_opposite_predictions:predictions_must_be_opposite')
    return value


def generate_competing_hypotheses(client, seed, assumptions, observation, max_tokens,
                                  *, max_attempts=3, attempt_diagnostics=None):
    prompt=('ROUTE2_HYPOTHESES_REQUEST: Return one compact JSON object such as '
            '{"s0":{"id":"S0","scope":"...","clauses":[{"clause_id":"C0","text":"..."}],'
            '"contract_roles":[]},"hypotheses":['
            '{"id":"H1","scope":"...","clauses":[{"clause_id":"C1","text":"..."}],'
            '"contract_roles":[],"distinguishing_scenario":"same code variant",'
            '"prediction":"vulnerable"},'
            '{"id":"H2","scope":"...","clauses":[{"clause_id":"C2","text":"..."}],'
            '"contract_roles":[],"distinguishing_scenario":"same code variant",'
            '"prediction":"safe"}]}. Be concise. Each hypothesis defines a code-level safety boundary '
            'across all inputs through program structure and guards, not a single runtime constant input. '
            'distinguishing_scenario describes one single concrete C/C++ code variant, not a disjunction covering multiple behaviors, such as a partial guard, '
            'alternative guard, or boundary-operation variant. H1 and H2 must copy the identical '
            'distinguishing_scenario string character for character, with no wording or punctuation difference, '
            'and predict vulnerable versus safe. Explain the original patch observations and precise boundaries. '
            'Choose contract_roles only for relevant custom project helpers from GENERIC_API_ROLES='+
            json.dumps(sorted(GENERIC_API_ROLES))+'. before_fn:\n'+seed['before']+
            '\nafter_fn:\n'+seed['after']+'\npatch.diff:\n'+seed['patch'].text+
            '\nassumptions:\n'+json.dumps(assumptions,ensure_ascii=False)+
            '\ndynamic_observation:\n'+json.dumps({k:v for k,v in observation.items()
              if k not in ('before_log','after_log','after_trigger_regions','after_benign_regions')},ensure_ascii=False))
    diagnostics=attempt_diagnostics if attempt_diagnostics is not None else []
    for attempt in range(max_attempts):
        try:
            value=client.ask([{'role':'user','content':prompt}],max_tokens=max_tokens)
            return _check_competing(value)
        except ValueError as exc:
            diagnostic=str(exc)
            diagnostics.append(diagnostic)
            if attempt==max_attempts-1: raise
            prompt+='\nPrevious JSON invalid: '+diagnostic+'. Return corrected JSON.'


def run_patch_driven(seed_dir, out, client, *, max_tokens=16384):
    seed=load_seed(seed_dir)
    if seed['meta'].get('family') is not None:
        raise ValueError('family_label_forbidden_in_route2')
    profile=get_language_profile(seed['language'],seed['meta'].get('std'))
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    diagnostic=''; attempt_diagnostics=[]; observation=None
    for harness_attempts in range(1,4):
        prompt=('ROUTE2_HARNESS_REQUEST: Return JSON with prefix,stubs,driver_main,trigger_args,'
                'benign_args,target_expr,assumptions. Target function is '+seed['meta']['target_function']+'. '
                'Assembly order is prefix + original target source + stubs + driver_main. '
                'Do not copy, redefine, modify, or #define the target function, its name, or body identifiers '
                'in these sections. prefix contains only includes, types, globals and helper forward declarations; '
                'put helper bodies in stubs. driver_main defines int main(int argc,char **argv), parses argv, '
                'calls the target, prints literal VR_RET=<integer> on every clean run, and returns 0. '
                'trigger_args is a string array such as ["-1"]; benign_args is a nonempty 2D string array '
                'such as [["0"]]; assumptions is a list of strings; target_expr is a string. '
                'For C++17 use standard headers. Preserve both target bodies exactly. '
                'before_fn:\n'+seed['before']+'\nafter_fn:\n'+seed['after']+
                '\npatch.diff:\n'+seed['patch'].text+'\nprevious_diagnostic:'+diagnostic)
        try:
            response=client.ask([{'role':'user','content':prompt}],max_tokens=max_tokens)
            if not isinstance(response,dict): raise ValueError('invalid_harness_json')
            trigger=response.get('trigger_args'); benign=response.get('benign_args')
            if (not isinstance(trigger,list) or not all(isinstance(x,str) for x in trigger)
                or not isinstance(benign,list) or not benign
                or not all(isinstance(args,list) and all(isinstance(x,str) for x in args) for args in benign)
                or not isinstance(response.get('assumptions'),list)
                or not all(isinstance(x,str) for x in response['assumptions'])):
                raise ValueError('invalid_trigger_or_benign_args_shape')
            pair=assemble(seed,response)
            observation=None; flags=None
            for candidate in profile.probe_sanitizer_profiles:
                try:
                    check_harness(pair,seed,sanitizer_flags=candidate,std=profile.std)
                    observation=observe_patch_driven(seed,pair,sanitizer_flags=candidate,std=profile.std)
                    flags=candidate
                    break
                except ValueError as exc:
                    diagnostic=str(exc)[:500]
                    if not diagnostic.startswith('before_not_confirmed_target_crash'): break
                except RuntimeError as exc:
                    if not str(exc).startswith('compile_failed:'): raise
                    diagnostic=str(exc)[:500]
                    break
            if observation is None:
                raise ValueError(diagnostic or 'observation_environment_not_found')
            break
        except BudgetCapReached:
            raise
        except ValueError as exc:
            diagnostic=str(exc)[:500]
            attempt_diagnostics.append(diagnostic)
        except RuntimeError as exc:
            if not str(exc).startswith('llm_transport_'): raise
            diagnostic=str(exc)
            attempt_diagnostics.append(diagnostic)
            break
    else:
        observation=None
    if observation is None:
        failed={'status':'harness_failed','mode':'patch_driven','diagnostic':diagnostic,
                'attempts':harness_attempts,'attempt_diagnostics':attempt_diagnostics}
        (out/'seed_bundle.json').write_text(json.dumps(failed,indent=2)+'\n')
        return failed
    hypothesis_diagnostics=[]
    try:
        hypotheses=generate_competing_hypotheses(client,seed,response['assumptions'],observation,max_tokens,
                                                  attempt_diagnostics=hypothesis_diagnostics)
    except BudgetCapReached:
        raise
    except ValueError as exc:
        diagnostic=str(exc)
    except RuntimeError as exc:
        if not str(exc).startswith('llm_transport_'): raise
        diagnostic=str(exc)
        hypothesis_diagnostics.append(diagnostic)
    else:
        diagnostic=''
    if diagnostic:
        failed={'status':'hypotheses_failed','mode':'patch_driven','diagnostic':diagnostic,
                'attempts':len(hypothesis_diagnostics),'attempt_diagnostics':hypothesis_diagnostics,
                'harness_attempts':harness_attempts}
        (out/'seed_bundle.json').write_text(json.dumps(failed,indent=2)+'\n')
        return failed
    ext=profile.ext
    before_name,after_name='harness_before'+ext,'harness_after'+ext
    bundle={'status':'ready_for_stage_b','mode':'patch_driven','seed_id':Path(seed_dir).name,
            'language':profile.language,'std':profile.std,'target_function':seed['meta']['target_function'],
            'source_sha256':seed['source_sha256'],
            'harness_files':{'before':before_name,'after':after_name},
            'toolchain':{'compiler':profile.compiler_bin,'version':observation['tool_version'],
                         'sanitizer_flags':list(flags)},
            'assumptions':response['assumptions'],
            'introduced_macros_and_stubs':[response['prefix'],response['stubs']],
            'trigger_args':response['trigger_args'],'benign_args':response['benign_args'],
            'patch_context':{'before_source':seed['before'],'after_source':seed['after'],
                             'patch_diff':seed['patch'].text},
            'observation_environment':{'sanitizer_flags':list(flags),
                                       'role':'observation_environment_only'},
            'native_fault_property':observation['native_fault_property'],
            'seed_evidence':observation['seed_evidence'],
            'oracle_observations':{k:v for k,v in observation.items()
                if k not in ('before_log','after_log','after_trigger_regions','after_benign_regions')},
            's0':hypotheses['s0'],'hypotheses':hypotheses['hypotheses']}
    validate_patch_driven_seed_bundle(bundle)
    (out/before_name).write_text(pair['before'])
    (out/after_name).write_text(pair['after'])
    (out/'seed_bundle.json').write_text(json.dumps(bundle,indent=2,ensure_ascii=False)+'\n')
    (out/'oracle-observations.json').write_text(json.dumps(bundle['oracle_observations'],indent=2,ensure_ascii=False)+'\n')
    (out/'sanitizer-before.log').write_text(observation['before_log'])
    (out/'sanitizer-after.log').write_text(observation['after_log'])
    return bundle
