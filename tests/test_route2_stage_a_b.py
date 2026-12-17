import difflib
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest

from varyroot_v2.core.llm import BudgetCapReached
from varyroot_v2.core.evidence import make_tool_evidence, fuse_evidences
from varyroot_v2.stage_a import patch_driven as stage_a
from varyroot_v2.stage_b import patch_driven as stage_b
from varyroot_v2.stage_b import verifier
from varyroot_v2.core.schemas import validate_patch_driven_seed_bundle, validate_patch_driven_calibration_bundle

ROOT=Path(__file__).resolve().parents[1]
NULL_PARAMS=[{'name':'p','type':'int *','nullable':True,'array_len':4,'min':0,'max':3}]
INDEX_PARAMS=[{'name':'idx','type':'int','min':-1,'max':4}]
NULL_BEFORE='int target_fn(int *p) {\n    return *p;\n}\n'
NULL_AFTER='int target_fn(int *p) {\n    if (!p) return -1;\n    return *p;\n}\n'
ARRAY_BEFORE='int target_fn(int idx) {\n    int a[4]={1,2,3,4};\n    return a[idx];\n}\n'
ARRAY_AFTER='int target_fn(int idx) {\n    int a[4]={1,2,3,4};\n    if (idx<0 || idx>=4) return -1;\n    return a[idx];\n}\n'
SCOPE=lambda: {'language':'c','std':'c11','tool':'clang-18','tool_version':'18.1.3','unwind_bound':None,'unwinding_assertions':None,'timeout_s':60,'flags':['-fsanitize=address,undefined'],'model_assumptions':['fixed_input_dynamic_observation_only']}


def write_seed(base,mechanism='null',family=None):
    directory=base/'seed'; directory.mkdir(parents=True)
    before,after=(NULL_BEFORE,NULL_AFTER) if mechanism=='null' else (ARRAY_BEFORE,ARRAY_AFTER)
    (directory/'before_fn.c').write_text(before)
    (directory/'after_fn.c').write_text(after)
    diff=''.join(difflib.unified_diff(before.splitlines(keepends=True),after.splitlines(keepends=True),fromfile='before_fn.c',tofile='after_fn.c'))
    (directory/'patch.diff').write_text(diff)
    meta={'target_function':'target_fn','std':'c11'}
    if family is not None: meta['family']=family
    (directory/'seed.json').write_text(json.dumps(meta))
    return directory


def harness_answer(mechanism):
    driver=("int main(int argc,char **argv){int local=7; int *p=(argc>1 && argv[1][0]=='0')?NULL:&local; int out=target_fn(p); printf(\"VR_RET=%d\\n\",out); return 0;}"
            if mechanism=='null' else
            "int main(int argc,char **argv){int idx=atoi(argv[1]); int out=target_fn(idx); printf(\"VR_RET=%d\\n\",out); return 0;}")
    return {'prefix':'#include <stdio.h>\n#include <stdlib.h>','stubs':'','driver_main':driver,
            'trigger_args':['0'] if mechanism=='null' else ['4'],'benign_args':[['1']],
            'target_expr':'*p' if mechanism=='null' else 'a[idx]','assumptions':[]}


def hypotheses(mechanism='null'):
    kind='pointer' if mechanism=='null' else 'index'
    return {'s0':{'id':'S0','scope':'local patch observation','clauses':[{'clause_id':'s0','text':'The observed patch changes a branch.'}],'contract_roles':[]},
            'hypotheses':[
                {'id':'H1','scope':'H1 '+kind+' boundary','clauses':[{'clause_id':'h1','text':'The guard must stop the unsafe access.'}],
                 'distinguishing_scenario':'new guard boundary','prediction':'vulnerable','contract_roles':[]},
                {'id':'H2','scope':'H2 '+kind+' boundary','clauses':[{'clause_id':'h2','text':'A marker-only branch is enough.'}],
                 'distinguishing_scenario':'new guard boundary','prediction':'safe','contract_roles':[]}]}


def witness_source(mechanism='null',guard=False,marker=1):
    if mechanism=='null':
        body=['#include <stddef.h>','int target_fn(int *p) {',f'    int marker={marker};',
              '    marker=marker+1;', '    if (!p) return -1;' if guard else '    if (!p) marker=0;',
              '    marker=marker+1;','    (void)marker;','    int value = *p;','    return value;','}']
        sink='int value = *p;'; params=NULL_PARAMS
    else:
        body=['#include <stddef.h>','int target_fn(int idx) {','    int a[4]={1,2,3,4};',f'    int marker={marker};',
              '    marker=marker+1;', '    if (idx<0 || idx>=4) return -1;' if guard else '    if (idx<0) return -1;',
              '    marker=marker+1;','    (void)marker;','    int value = a[idx];','    return value;','}']
        sink='int value = a[idx];'; params=INDEX_PARAMS
    line=next(i for i,row in enumerate(body,1) if sink in row)
    return '\n'.join(body)+'\n',line,sink,params


def witness(ident,mechanism='null',guard=False,marker=1):
    source,line,sink,params=witness_source(mechanism,guard,marker)
    return {'witness_id':ident,'target_source':source,'target_function':'target_fn','sink_line':line,
            'sink_text':sink,'params':params,'scenario_tag':'new_boundary_'+ident}


class ScriptedClient:
    def __init__(self,mechanism='null',batches=None,revision=None,flip_stress=False,raise_budget=False,same_blind=False):
        self.mechanism=mechanism; self.batches=list(batches or []); self.revision=revision
        self.flip_stress=flip_stress; self.raise_budget=raise_budget; self.same_blind=same_blind; self.prompts=[]
    def ask(self,messages,*,max_tokens):
        prompt=messages[0]['content']; self.prompts.append(prompt)
        if 'ROUTE2_HARNESS_REQUEST' in prompt: return harness_answer(self.mechanism)
        if 'ROUTE2_HYPOTHESES_REQUEST' in prompt: return hypotheses(self.mechanism)
        if prompt.startswith('Evaluate this source against'):
            clause=re.search(r'"clause_id": "([^"]+)"',prompt).group(1)
            source=prompt.split('source=\n',1)[1]
            guarded=('if (!p) return -1;' in source or 'if (idx<0 || idx>=4) return -1;' in source)
            answer='safe' if guarded else 'vulnerable'
            if clause=='h2' and not self.same_blind: answer='vulnerable' if guarded else 'safe'
            if self.flip_stress and ('int marker=102;' in source or 'int marker=103;' in source) and clause=='h1':
                answer='safe' if not guarded else 'vulnerable'
            return {'cited_clause_id':clause,'verdict':answer}
        if 'ROUTE2_REVISION_REQUEST' in prompt:
            return {'hypothesis':self.revision}
        if 'ROUTE2_WITNESS_REQUEST' in prompt:
            if self.raise_budget: raise BudgetCapReached('budget_cap_reached')
            return {'witnesses':self.batches.pop(0) if self.batches else []}
        raise AssertionError('unexpected prompt: '+prompt[:160])


def bundle(base,mechanism='null'):
    before,after=(NULL_BEFORE,NULL_AFTER) if mechanism=='null' else (ARRAY_BEFORE,ARRAY_AFTER)
    prop='null_deref' if mechanism=='null' else 'bounds_overflow'
    evidence={'seed_before':make_tool_evidence(origin='seed_before',method='dynamic_sanitizer_replay',outcome='crash_reproduced',scope=SCOPE(),execution_status='ok'),
              'seed_after':make_tool_evidence(origin='seed_after',method='dynamic_sanitizer_replay',outcome='clean_run_observed',scope=SCOPE(),execution_status='ok')}
    data={'status':'ready_for_stage_b','mode':'patch_driven','seed_id':mechanism+'_seed','language':'c','std':'c11',
          'target_function':'target_fn','source_sha256':hashlib.sha256((before+after).encode()).hexdigest(),
          'harness_files':{'before':'harness_before.c','after':'harness_after.c'},'toolchain':{'compiler':'clang-18'},
          'assumptions':[],'introduced_macros_and_stubs':[],'trigger_args':['0' if mechanism=='null' else '4'],
          'benign_args':[['1']], 'patch_context':{'before_source':before,'after_source':after,'patch_diff':'@@ patch @@'},
          'observation_environment':{'sanitizer_flags':['-fsanitize=address,undefined'],'role':'observation_environment_only'},
          'native_fault_property':prop,'seed_evidence':evidence,**hypotheses(mechanism)}
    base.mkdir(parents=True,exist_ok=True)
    path=base/'seed_bundle.json'; path.write_text(json.dumps(data))
    return path


def fake_verification(kind='positive'):
    from varyroot_v2.core.evidence import make_tool_evidence, fuse_evidences
    scope={**SCOPE(),'tool':'CBMC','unwind_bound':12,'unwinding_assertions':True}
    if kind=='positive':
        rows=[make_tool_evidence(origin='counterfactual_witness',method='bmc_cbmc',outcome='counterexample_found',scope=scope,execution_status='ok')]
    elif kind=='negative':
        rows=[make_tool_evidence(origin='counterfactual_witness',method=m,outcome='verified_within_bound',scope=scope,execution_status='ok') for m in ('bmc_cbmc','bmc_esbmc')]
    elif kind=='fuzz_quiet':
        rows=[make_tool_evidence(origin='counterfactual_witness',method=m,outcome='undetermined',scope=scope,execution_status='timeout') for m in ('bmc_cbmc','bmc_esbmc')]
        rows.append(make_tool_evidence(origin='counterfactual_witness',method='fuzz_libfuzzer_asan_ubsan',outcome='no_counterexample_within_budget',scope={**scope,'unwind_bound':None,'unwinding_assertions':None},execution_status='ok'))
    else:
        rows=[make_tool_evidence(origin='counterfactual_witness',method=m,outcome='undetermined',scope=scope,execution_status='timeout') for m in ('bmc_cbmc','bmc_esbmc')]
    return {**fuse_evidences(rows,language='c',std='c11'),'reachability':{'reachable':None,'by_method':{}}}


def test_route2_stage_a_rejects_family_label_input(tmp_path):
    seed=write_seed(tmp_path,family='npd')
    with pytest.raises(ValueError,match='family_label_forbidden_in_route2'):
        stage_a.run_patch_driven(seed,tmp_path/'out',ScriptedClient())


@pytest.mark.linux_toolchain
def test_route2_stage_a_real_c11_patch_produces_dynamic_anchor_and_no_family_prompt(tmp_path):
    seed=write_seed(tmp_path); client=ScriptedClient()
    result=stage_a.run_patch_driven(seed,tmp_path/'out',client,max_tokens=1024)
    assert result['status']=='ready_for_stage_b' and result['native_fault_property']=='null_deref'
    assert result['patch_context']['before_source'] and result['patch_context']['after_source'] and result['patch_context']['patch_diff']
    assert result['seed_evidence']['seed_before']['outcome']=='crash_reproduced'
    assert result['seed_evidence']['seed_after']['outcome']=='clean_run_observed'
    assert all(len(e['scope'])==9 for e in result['seed_evidence'].values())
    assert all('positive axes:' not in p and 'negative axes:' not in p and 'NPD' not in p for p in client.prompts)
    assert validate_patch_driven_seed_bundle(result)


@pytest.mark.linux_toolchain
def test_verifier_rejects_drifted_fault_property_mismatch_and_handles_cbmc_null_cascade():
    divide='int target_fn(int b) {\n    int x=10;\n    if (b<0) return -1;\n    return x/b;\n}\n'
    div=verifier.verify_counterfactual_witness(divide,target_function='target_fn',sink_line=4,params=[{'name':'b','type':'int','min':0,'max':1}],expected_fault_property='bounds_overflow')
    assert div['abstention_reason']=='fault_property_mismatch' and not div['can_certify_w_pos']
    null_source,line,_,_=witness_source('null',False,1)
    null=verifier.verify_counterfactual_witness(null_source,target_function='target_fn',sink_line=line,params=NULL_PARAMS,expected_fault_property='null_deref')
    assert null['can_certify_w_pos'] and all(e['fault_property']=='null_deref' for e in null['tool_evidences'])
    assert all('bounds_overflow' not in e['fault_properties'] for e in null['tool_evidences'])
    drift=verifier.verify_counterfactual_witness(null_source,target_function='target_fn',sink_line=line,params=NULL_PARAMS,expected_fault_property='bounds_overflow')
    assert drift['abstention_reason']=='fault_property_mismatch' and not drift['can_certify_w_pos']
    arr_source,line,_,_=witness_source('array',False,1)
    arr=verifier.verify_counterfactual_witness(arr_source,target_function='target_fn',sink_line=line,params=INDEX_PARAMS,expected_fault_property='bounds_overflow')
    assert arr['can_certify_w_pos'] and all(e['fault_property']=='bounds_overflow' for e in arr['tool_evidences'])


def test_route2_stage_a_b_zero_direct_or_transitive_families_or_proofs_import():
    script='import sys; import varyroot_v2.stage_a.patch_driven; import varyroot_v2.stage_b.patch_driven; assert "varyroot_v2.core.families" not in sys.modules; assert "varyroot_v2.stage_b.proofs" not in sys.modules; assert hasattr(varyroot_v2.stage_a.patch_driven,"run_patch_driven"); assert hasattr(varyroot_v2.stage_b.patch_driven,"run_patch_driven")'
    p=subprocess.run([sys.executable,'-c',script],cwd=ROOT,capture_output=True,text=True)
    assert p.returncode==0,p.stderr

@pytest.mark.linux_toolchain
def test_route2_stage_b_calibrated_requires_prospective_pos_and_neg_stress_pass(tmp_path):
    path=bundle(tmp_path/'input')
    client=ScriptedClient(batches=[[witness('w_elim',marker=1)],
                                   [witness('w_stress_pos',marker=2),witness('w_stress_neg',guard=True,marker=3)]])
    out=tmp_path/'out'
    result=stage_b.run_patch_driven(path,out,client,max_elim_rounds=1,max_stress_rounds=1,max_revisions=0)
    assert result['inference_status']=='calibrated' and result['eligible_for_stage_c_freeze'] is True
    assert result['static_proofs_and_split']['s_star']['winner_id']=='H1@v1'
    assert len(result['witness_records'])==3
    for row in result['witness_records']:
        source=(out/row['source_relpath']).read_bytes()
        assert hashlib.sha256(source).hexdigest()==row['source_sha256']
        assert isinstance(row['target_sink_spans'][0],dict)
        assert set(row['target_sink_spans'][0])=={'begin','end'}
        assert row['tool_evidences'] and row['fused_evidence']['method']=='fused_layered'
    assert validate_patch_driven_calibration_bundle(result)


def test_route2_stage_b_stress_falsification_triggers_revision_or_all_falsified_never_provisional(tmp_path,monkeypatch):
    path=bundle(tmp_path/'input')
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',lambda source,**kw: fake_verification('negative' if 'if (!p) return -1;' in source else 'positive'))
    batches=[[witness('w_elim',marker=1)],
             [witness('w_stress_pos',marker=102),witness('w_stress_neg',guard=True,marker=103)]]
    failed=stage_b.run_patch_driven(path,tmp_path/'failed',ScriptedClient(batches=batches,flip_stress=True),max_elim_rounds=1,max_stress_rounds=1,max_revisions=0)
    assert failed['inference_status']=='all_falsified' and failed['hypotheses_and_predictions']['alive_ids']==[]
    assert not failed['eligible_for_stage_c_freeze']
    revision={'id':'H_rev','scope':'H_rev repaired boundary','clauses':[{'clause_id':'hr','text':'Guard must stop access.'}],'contract_roles':[]}
    revised=stage_b.run_patch_driven(path,tmp_path/'revised',ScriptedClient(batches=batches,flip_stress=True,revision=revision),max_elim_rounds=1,max_stress_rounds=1,max_revisions=1)
    assert revised['inference_status']=='provisional_survivor' and not revised['eligible_for_stage_c_freeze']
    assert revised['hypotheses_and_predictions']['alive_ids']==['H_rev@v1']
    assert validate_patch_driven_calibration_bundle(revised)


def test_route2_stage_b_fuzz_only_negative_stress_stays_provisional_never_calibrated(tmp_path,monkeypatch):
    path=bundle(tmp_path/'input')
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',lambda source,**kw: fake_verification('fuzz_quiet' if 'if (!p) return -1;' in source else 'positive'))
    batches=[[witness('w_elim',marker=1)],
             [witness('w_stress_pos',marker=2),witness('w_stress_neg',guard=True,marker=3)]]
    result=stage_b.run_patch_driven(path,tmp_path/'out',ScriptedClient(batches=batches),max_elim_rounds=1,max_stress_rounds=1,max_revisions=0)
    assert result['inference_status']=='provisional_survivor' and not result['eligible_for_stage_c_freeze']
    assert any(r['fused_evidence']['outcome']=='no_counterexample_within_budget' for r in result['witness_records'])
    assert validate_patch_driven_calibration_bundle(result)


def test_route2_stage_b_ambiguous_boundary_distinguishes_two_subreasons(tmp_path,monkeypatch):
    path=bundle(tmp_path/'input')
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',lambda source,**kw: fake_verification('positive'))
    same=stage_b.run_patch_driven(path,tmp_path/'same',ScriptedClient(batches=[[witness('w_same',marker=1)]],same_blind=True),max_elim_rounds=1,max_stress_rounds=0)
    assert same['inference_status']=='ambiguous_boundary' and same['ambiguous_reason']=='no_distinguishing_witness_found'
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',lambda source,**kw: fake_verification('undetermined'))
    blocked=stage_b.run_patch_driven(path,tmp_path/'blocked',ScriptedClient(batches=[[witness('w_blocked',marker=1)]]),max_elim_rounds=1,max_stress_rounds=0)
    assert blocked['inference_status']=='ambiguous_boundary' and blocked['ambiguous_reason']=='tool_or_budget_exhausted'
    assert validate_patch_driven_calibration_bundle(same) and validate_patch_driven_calibration_bundle(blocked)


def test_route2_stage_b_budget_cap_finalizes_valid_bundle_with_error_receipt(tmp_path):
    path=bundle(tmp_path/'input')
    result=stage_b.run_patch_driven(path,tmp_path/'out',ScriptedClient(raise_budget=True),max_elim_rounds=1,max_stress_rounds=1)
    assert result['inference_status']=='ambiguous_boundary' and result['ambiguous_reason']=='tool_or_budget_exhausted'
    assert result['round_receipts']==[{'seq':1,'phase':'elimination','status':'error','error':'budget_cap_reached'}]
    assert (tmp_path/'out/calibration_bundle.json').is_file()
    assert validate_patch_driven_calibration_bundle(result)


@pytest.mark.linux_toolchain
def test_route2_stage_b_dual_patch_smoke_produces_distinct_s_star_and_witnesses(tmp_path):
    outcomes=[]
    for mechanism in ('null','array'):
        base=tmp_path/mechanism
        seed=write_seed(base,mechanism)
        client=ScriptedClient(mechanism,batches=[[witness('w_elim',mechanism,marker=1)],
                                                 [witness('w_stress_pos',mechanism,marker=2),witness('w_stress_neg',mechanism,guard=True,marker=3)]])
        a=stage_a.run_patch_driven(seed,base/'stage_a',client,max_tokens=1024)
        assert a['status']=='ready_for_stage_b'
        b=stage_b.run_patch_driven(base/'stage_a/seed_bundle.json',base/'stage_b',client,max_elim_rounds=1,max_stress_rounds=1,max_revisions=0)
        assert b['inference_status']=='calibrated' and b['eligible_for_stage_c_freeze']
        assert all(r['static_expectation']!='undetermined' for r in b['witness_records'])
        outcomes.append((a['native_fault_property'],b['static_proofs_and_split']['s_star'],[r['source_sha256'] for r in b['witness_records']]))
    assert {x[0] for x in outcomes}=={'null_deref','bounds_overflow'}
    assert outcomes[0][1]!=outcomes[1][1] and outcomes[0][2]!=outcomes[1][2]


def test_stage_a_clean_failure_diagnostic_reports_specific_reason():
    from types import SimpleNamespace
    assert stage_a._clean_failure(SimpleNamespace(returncode=0, stdout='VR_RET=0', stderr='')) is None
    result=SimpleNamespace(returncode=7, stdout='', stderr='AddressSanitizer: runtime error: bad')
    assert stage_a._clean_failure(result)=='rc=7,missing_VR_RET,sanitizer_stderr'


def test_stage_a_probe_short_circuits_non_crash_errors_validates_arg_shapes_and_retries_bad_clauses(tmp_path,monkeypatch):
    seed=write_seed(tmp_path)
    answers=[]
    for bad in (['0'], [[3]]):
        value=harness_answer('null'); value['benign_args']=bad; answers.append(value)
    answers.append(harness_answer('null'))
    class Client:
        def __init__(self): self.prompts=[]
        def ask(self,messages,*,max_tokens):
            self.prompts.append(messages[0]['content']); return answers.pop(0)
    calls=[]
    def bad_check(*a,**kw):
        calls.append(kw['sanitizer_flags']); raise ValueError('target_binding_not_exact_1to1')
    monkeypatch.setattr(stage_a,'check_harness',bad_check)
    client=Client(); result=stage_a.run_patch_driven(seed,tmp_path/'out',client)
    assert result['attempt_diagnostics'][:2]==['invalid_trigger_or_benign_args_shape']*2
    assert result['attempt_diagnostics'][2]=='target_binding_not_exact_1to1'
    assert len(calls)==1
    malformed=hypotheses(); malformed['s0']['clauses']=[{'clause_id':'','text':'bad'}]
    class HypClient:
        def __init__(self): self.calls=0
        def ask(self,messages,*,max_tokens):
            self.calls+=1; return malformed if self.calls==1 else hypotheses()
    from varyroot_v2.stage_a.intake import load_seed
    loaded=load_seed(seed); h=HypClient()
    assert stage_a.generate_competing_hypotheses(h,loaded,[],{},100)['s0']['id']=='S0'
    assert h.calls==2


def test_stage_a_harness_and_hypothesis_prompts_state_wire_contract_without_family_words(tmp_path):
    seed=write_seed(tmp_path)
    class Client:
        def __init__(self): self.prompts=[]
        def ask(self,messages,*,max_tokens):
            self.prompts.append(messages[0]['content']); return {} if 'ROUTE2_HARNESS_REQUEST' in self.prompts[-1] else hypotheses()
    client=Client(); stage_a.run_patch_driven(seed,tmp_path/'out',client)
    prompt=client.prompts[0]
    for token in ('target_fn','prefix','stubs','driver_main','["-1"]','[["0"]]','int main(int argc,char **argv)','VR_RET='):
        assert token in prompt
    from varyroot_v2.stage_a.intake import load_seed
    stage_a.generate_competing_hypotheses(client,load_seed(seed),[],{},100)
    prompt=client.prompts[-1]
    for token in ('clause_id','contract_roles','GENERIC_API_ROLES','distinguishing_scenario'):
        assert token in prompt


def test_stage_b_witness_prompt_specifies_params_cpp17_rule_and_passes_cross_round_feedback(tmp_path):
    data=json.loads(bundle(tmp_path/'input').read_text()); data['std']='c++17'; data['language']='c++'
    class Client:
        def ask(self,messages,*,max_tokens):
            self.prompt=messages[0]['content']; return {'witnesses':[witness('w_feedback')]}
    client=Client()
    stage_b._request_witnesses(client,data,data['hypotheses'],'prospective_stress',2,set(),set(),100,
        prior_outcomes=[{'witness_id':'old','origin':'counterfactual_witness','fused_outcome':'undetermined','abstention_reason':'timeout'}],
        stress_status={'positive_certified':True,'negative_certified':False},last_round_error='invalid_sink_line')
    prompt=client.prompt
    for token in ('C++17','unsigned int','size_t','uint8_t','const int *','int *','sink_line','sink_text','__CPROVER_','negative','old','timeout','invalid_sink_line'):
        assert token in prompt


def test_stage_b_revision_rejects_nondict_malformed_clauses_and_avoids_id_collision(tmp_path,monkeypatch):
    path=bundle(tmp_path/'input')
    candidate=stage_b._candidate(witness('w_revision'),set(),set(),'c11')
    monkeypatch.setattr(stage_b,'_request_witnesses',lambda *a,**k:[candidate])
    monkeypatch.setattr(stage_b,'_blind',lambda client,candidates,active,max_tokens:
        {'w_revision':{v['id']:{'verdict':'safe','cited_clause_id':v['clauses'][0]['clause_id']} for v in active}})
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',lambda *a,**k:fake_verification('positive'))
    class Client:
        def __init__(self): self.answers=[None,{'id':'H1','scope':'x','clauses':['bad']},
            {'id':'H1','scope':'repaired','clauses':[{'clause_id':'r','text':'repaired'}],'contract_roles':[]}]
        def ask(self,messages,*,max_tokens):
            if messages[0]['content'].startswith('Evaluate this source against'):
                return {'cited_clause_id':'r','verdict':'vulnerable'}
            return {'hypothesis':self.answers.pop(0)}
    result=stage_b.run_patch_driven(path,tmp_path/'out',Client(),max_elim_rounds=1,max_stress_rounds=0,max_revisions=3)
    errors=[r['error'] for r in result['round_receipts'] if r['status']=='error']
    assert errors[:2]==['invalid_revision_hypothesis']*2
    assert result['hypotheses_and_predictions']['alive_ids']==['H1@v3']
    assert any(r['phase']=='revision' and r['status']=='ok' for r in result['round_receipts'])
    collision={'id':'H1@v1','scope':'repaired','clauses':[{'clause_id':'r','text':'repaired'}],'contract_roles':[]}
    other=Client(); other.answers=[collision]
    reused=stage_b.run_patch_driven(path,tmp_path/'collision',other,max_elim_rounds=1,max_stress_rounds=0,max_revisions=1)
    assert reused['hypotheses_and_predictions']['alive_ids']==['H_rev@v1']


def test_stage_a_phase2_hypothesis_retry_does_not_rerun_harness_and_reports_hypotheses_failed(tmp_path,monkeypatch):
    seed=write_seed(tmp_path)
    monkeypatch.setattr(stage_a,'check_harness',lambda *a,**k:True)
    monkeypatch.setattr(stage_a,'observe_patch_driven',lambda *a,**k:{})
    class Client:
        def __init__(self): self.harness=0; self.hypotheses=0
        def ask(self,messages,*,max_tokens):
            if 'ROUTE2_HARNESS_REQUEST' in messages[0]['content']:
                self.harness+=1; return harness_answer('null')
            self.hypotheses+=1; return {'s0':{'id':'S0','scope':'x','clauses':[]},'hypotheses':[]}
    client=Client(); out=tmp_path/'out'
    result=stage_a.run_patch_driven(seed,out,client)
    assert result['status']=='hypotheses_failed'
    assert result['harness_attempts']==1 and result['attempts']==3
    assert len(result['attempt_diagnostics'])==3
    assert (client.harness,client.hypotheses)==(1,3)
    assert json.loads((out/'seed_bundle.json').read_text())==result


def test_stage_a_check_competing_reports_precise_field_error_and_character_match_requirement():
    bad=hypotheses(); bad['hypotheses'][0]['clauses']=['bad']
    with pytest.raises(ValueError,match='invalid_route2_competing_hypothesis:clauses_must_be_objects'):
        stage_a._check_competing(bad)
    bad=hypotheses(); bad['hypotheses'][0]['prediction']='unknown'
    with pytest.raises(ValueError,match='invalid_route2_competing_hypothesis:invalid_prediction'):
        stage_a._check_competing(bad)
    bad=hypotheses(); bad['hypotheses'][1]['distinguishing_scenario']+='.'
    with pytest.raises(ValueError,match='hypotheses_lack_opposite_predictions:distinguishing_scenario_must_match_character_for_character'):
        stage_a._check_competing(bad)


def test_stage_b_strip_comments_blocks_comment_duplicate_but_preserves_string_literal_differences():
    first=stage_b._candidate(witness('w_first'),set(),set(),'c11')
    second=witness('w_second'); second['target_source']=second['target_source'].replace('int marker=1;', 'int marker=1; /* changed */')
    with pytest.raises(ValueError,match='duplicate_witness_source'):
        stage_b._candidate(second,{'w_first'},{first['normalized_sha256']},'c11')
    source="""const char *s="// kept /* here */"; char c='x'; auto r=R"tag(/* raw // */)tag";"""
    assert stage_b._strip_comments(source)==source
    assert stage_b._source_text_hash('const char *s="a";')!=stage_b._source_text_hash('const char *s="b";')


def test_stage_b_rejects_collapsed_param_domain_for_scalar_and_pointer_params():
    for item in (witness('w_scalar','array'),witness('w_pointer')):
        item['params']=[dict(param) for param in item['params']]
        item['params'][0]['min']=2; item['params'][0]['max']=2
        with pytest.raises(ValueError,match='collapsed_param_domain'):
            stage_b._candidate(item,set(),set(),'c11')


def test_stage_b_records_error_receipt_and_stops_cleanly_on_llm_transport_error(tmp_path,monkeypatch):
    path=bundle(tmp_path/'input')
    calls=[]
    def fail(*args,**kwargs):
        calls.append(1); raise RuntimeError('llm_transport_URLError')
    monkeypatch.setattr(stage_b,'_request_witnesses',fail)
    result=stage_b.run_patch_driven(path,tmp_path/'out',ScriptedClient(),max_elim_rounds=4,max_stress_rounds=2)
    assert len(calls)==1
    assert result['inference_status']=='ambiguous_boundary'
    assert result['ambiguous_reason']=='tool_or_budget_exhausted'
    assert result['round_receipts']==[{'seq':1,'phase':'elimination','status':'error','error':'llm_transport_URLError'}]
    assert (tmp_path/'out/calibration_bundle.json').is_file()
    assert validate_patch_driven_calibration_bundle(result)


def test_route2_prompts_and_cards_contain_no_smoke_case_specific_wording():
    paths=[ROOT/'varyroot_v2/stage_a/patch_driven.py',ROOT/'varyroot_v2/stage_b/patch_driven.py',
           ROOT/'varyroot_v2/core/languages.py']
    texts=[p.read_text() for p in paths]
    forbidden=('answer = -1','answer = value','may retain or omit','isUnsigned','RelationalOperation','regexpFind')
    assert all(term not in text for text in texts for term in forbidden)
    assert 'single concrete C/C++ code variant' in texts[0]
    for card in ('CODEQL_C11_API_CARD','CODEQL_CPP17_API_CARD'):
        assert card in texts[2]
    assert 'IntegralType' in texts[2] and 'Literal' in texts[2] and 'Expr.getParent()' in texts[2]


def _wave1_witness(ident,*,guard=False,marker=1):
    row=witness(ident,guard=guard,marker=marker)
    row['params']=[{'name':'p','type':'int *','nullable':True,'array_len':4,'min':0,'max':3}]
    return row


def test_wave1_stage_b_revisions_reset_certified_boundary_epoch(tmp_path,monkeypatch):
    path=bundle(tmp_path/'input')
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',lambda source,**kw: fake_verification('negative' if 'if (!p) return -1;' in source else 'positive'))
    revision={'id':'H_rev','scope':'revised pointer boundary','clauses':[{'clause_id':'hr','text':'Guard before dereference.'}],'contract_roles':[]}
    client=ScriptedClient(batches=[[_wave1_witness('w_elim',marker=1)],
                                   [_wave1_witness('w_old_pos',marker=102),_wave1_witness('w_old_neg',guard=True,marker=103)],
                                   [_wave1_witness('w_new_pos',marker=2),_wave1_witness('w_new_neg',guard=True,marker=3)]],
                          revision=revision,flip_stress=True)
    result=stage_b.run_patch_driven(path,tmp_path/'out',client,max_elim_rounds=1,max_stress_rounds=2,max_revisions=1)
    revision_seq=next(r['seq'] for r in result['round_receipts'] if r['phase']=='revision' and r['status']=='ok')
    rows={r['witness_id']:r for r in result['witness_records']}
    assert rows['w_old_pos']['round_seq']<revision_seq and rows['w_old_neg']['round_seq']<revision_seq
    assert rows['w_new_pos']['round_seq']>revision_seq and rows['w_new_neg']['round_seq']>revision_seq
    assert result['static_proofs_and_split']['s_star']['certified_boundary_witness_ids']==['w_new_pos','w_new_neg']
    assert result['hypotheses_and_predictions']['last_revision_seq']==revision_seq
    assert validate_patch_driven_calibration_bundle(result)


def test_wave1_stage_b_disagreement_ledger_counts_abstentions_and_errors(tmp_path,monkeypatch):
    path=bundle(tmp_path/'input')
    data=json.loads(path.read_text())
    data['hypotheses'].append({'id':'H3','scope':'third boundary','clauses':[{'clause_id':'h3','text':'A third hypothesis.'}],
                               'distinguishing_scenario':'third boundary','prediction':'safe','contract_roles':[]})
    path.write_text(json.dumps(data))
    batches=[ValueError('invalid_witness_batch'),
             [stage_b._candidate(_wave1_witness('w_abs',marker=1),set(),set(),'c11'),stage_b._candidate(_wave1_witness('w_same',marker=2),set(),set(),'c11')],
             [stage_b._candidate(_wave1_witness('w_diff',marker=3),set(),set(),'c11'),stage_b._candidate(_wave1_witness('w_after',marker=4),set(),set(),'c11')]]
    def request(*args,**kwargs):
        item=batches.pop(0)
        if isinstance(item,Exception): raise item
        return item
    def blind(client,candidates,active,max_tokens):
        verdicts={'w_abs':('vulnerable','safe','vulnerable'),'w_same':('vulnerable','vulnerable','vulnerable'),
                  'w_diff':('vulnerable','safe','safe'),'w_after':('vulnerable','vulnerable','vulnerable')}
        return {c['witness_id']:{h['id']:{'verdict':verdicts[c['witness_id']][i]} for i,h in enumerate(active)} for c in candidates}
    monkeypatch.setattr(stage_b,'_request_witnesses',request)
    monkeypatch.setattr(stage_b,'_blind',blind)
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',lambda source,**kw: fake_verification('undetermined' if 'int marker=1;' in source else 'positive'))
    result=stage_b.run_patch_driven(path,tmp_path/'out',object(),max_elim_rounds=3,max_stress_rounds=0,max_revisions=0)
    ledger=result['hypotheses_and_predictions']['disagreement_ledger']
    summary=result['hypotheses_and_predictions']['disagreement_summary']
    assert [x['witness_id'] for x in ledger]==['w_abs','w_same','w_diff','w_after']
    assert [x['had_disagreement'] for x in ledger]==[True,False,True,False]
    assert [x['had_round_disagreement'] for x in ledger]==[True,False,True,False]
    assert ledger[0]['certified_truth'] is None
    assert summary['all_samples']==4 and summary['disagreement_samples_all']==2
    assert summary['decisive_samples']==3 and summary['disagreement_samples_decisive']==1
    assert summary['witness_disagreement_rate_all']==pytest.approx(1/2)
    assert summary['witness_disagreement_rate_decisive']==pytest.approx(1/3)
    assert summary['elimination_rounds_total']==2
    assert summary['elimination_rounds_with_disagreement']==2
    assert summary['round_disagreement_rate']==pytest.approx(1.0)
    assert summary['elimination_error_rounds']==1
    assert summary['dynamic_multi_active_samples']==3
    assert summary['dynamic_disagreement_samples']==2
    assert summary['total_eliminations']==2
    assert set(summary)=={'all_samples','disagreement_samples_all','witness_disagreement_rate_all',
        'decisive_samples','disagreement_samples_decisive','witness_disagreement_rate_decisive',
        'elimination_rounds_total','elimination_rounds_with_disagreement',
        'round_disagreement_rate','elimination_error_rounds','dynamic_multi_active_samples',
        'dynamic_disagreement_samples','total_eliminations'}
    assert [row['round_seq'] for row in ledger]==[2,2,3,3]
    assert [len(row['round_active_ids']) for row in ledger]==[3,3,3,3]
    assert [len(row['active_before_ids']) for row in ledger]==[3,3,3,1]
    assert ledger[0]['eliminated_ids']==[] and ledger[0]['survivor_count_after']==3
    assert ledger[1]['eliminated_ids']==[] and ledger[1]['survivor_count_after']==3
    assert len(ledger[2]['eliminated_ids'])==2 and ledger[2]['survivor_count_after']==1
    assert ledger[3]['eliminated_ids']==[] and ledger[3]['survivor_count_after']==1
    for row in ledger:
        assert set(row)=={'round_seq','witness_id','round_active_ids','round_predictions',
            'had_round_disagreement','active_before_ids','predictions','had_disagreement',
            'certified_truth','eliminated_ids','survivor_count_after'}
        assert set(row['predictions'])==set(row['active_before_ids'])
        assert set(row['round_predictions'])==set(row['round_active_ids'])
    assert validate_patch_driven_calibration_bundle(result)


def test_wave1_fault_property_assertion_other_is_not_wildcard():
    from varyroot_v2.core.evidence import fault_properties_compatible
    assert fault_properties_compatible('assertion_or_other','assertion_or_other')
    assert not fault_properties_compatible('null_deref','assertion_or_other')
    assert not fault_properties_compatible('assertion_or_other','bounds_overflow')
    assert fault_properties_compatible('null_deref','invalid_or_uninit_ptr')


def test_wave1b_batch_disagreement_statistics_ignore_within_batch_order(tmp_path,monkeypatch):
    def one(order,tag):
        path=bundle(tmp_path/tag/'input')
        rows={ident:stage_b._candidate(_wave1_witness(ident,marker=marker),set(),set(),'c11')
              for ident,marker in (('w1',1),('w2',2))}
        monkeypatch.setattr(stage_b,'_request_witnesses',lambda *a,**k:[rows[ident] for ident in order])
        monkeypatch.setattr(stage_b,'_blind',lambda client,candidates,active,max_tokens:{
            c['witness_id']:{h['id']:{'verdict':'vulnerable' if h['id'].startswith('H1') else 'safe'}
                             for h in active} for c in candidates})
        monkeypatch.setattr(stage_b,'verify_counterfactual_witness',lambda *a,**k:fake_verification('positive'))
        return stage_b.run_patch_driven(path,tmp_path/tag/'out',object(),
            max_elim_rounds=1,max_stress_rounds=0,max_revisions=0)
    forward=one(('w1','w2'),'forward')
    reverse=one(('w2','w1'),'reverse')
    a=forward['hypotheses_and_predictions']['disagreement_summary']
    b=reverse['hypotheses_and_predictions']['disagreement_summary']
    assert a==b
    assert a['all_samples']==2 and a['disagreement_samples_all']==2
    assert a['witness_disagreement_rate_all']==1.0
    assert a['decisive_samples']==2 and a['disagreement_samples_decisive']==2
    assert a['witness_disagreement_rate_decisive']==1.0 and a['round_disagreement_rate']==1.0
    for result in (forward,reverse):
        ledger=result['hypotheses_and_predictions']['disagreement_ledger']
        assert len(ledger)==2 and all(row['had_round_disagreement'] for row in ledger)
        assert [len(row['active_before_ids']) for row in ledger]==[2,1]
        assert result['hypotheses_and_predictions']['disagreement_summary']['dynamic_multi_active_samples']==1
        assert validate_patch_driven_calibration_bundle(result)


def test_closure_stage_b_preserves_observation_sanitizer_flags(tmp_path,monkeypatch):
    path=bundle(tmp_path/'seed')
    data=json.loads(path.read_text())
    flags=['-fsanitize=address,undefined,unsigned-integer-overflow','-ftrivial-auto-var-init=pattern']
    data['observation_environment']['sanitizer_flags']=flags
    path.write_text(json.dumps(data))
    seen=[]
    def verify(source,**kwargs):
        seen.append(kwargs.get('sanitizer_flags'))
        return fake_verification('positive')
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',verify)
    result=stage_b.run_patch_driven(path,tmp_path/'out',ScriptedClient(batches=[
        [_wave1_witness('w_elim',marker=1)]]),max_elim_rounds=1,max_stress_rounds=0,max_revisions=0)
    assert seen==[tuple(flags)]
    assert result['observation_environment']=={'sanitizer_flags':flags,'role':'observation_environment_only'}
    assert json.loads((tmp_path/'out/calibration_bundle.json').read_text())['observation_environment']==result['observation_environment']
