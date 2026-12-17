"""Route 2 Stage C contract tests."""
import hashlib
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory
import pytest
from varyroot_v2.core.codeql import CSV_COLUMNS
from varyroot_v2.core.pack_verify import verify_pack_dir
from varyroot_v2.core.roles import GENERIC_API_ROLES, get_role_ql_signature
from varyroot_v2.core.languages import CODEQL_C11_API_CARD, CODEQL_CPP17_API_CARD
from varyroot_v2.stage_c.clean_background import get_clean_background_cases, check_background_disjoint_from_corpus
from varyroot_v2.stage_c.patch_driven import (load_patch_driven_intake, render_patch_driven_scaffold,
    run_patch_driven_gates, run_patch_driven_synthesis, freeze_patch_driven_pack, run_patch_driven, GateError)


def test_roles_provide_exact_codeql_signatures_matching_all_13_overlay_hooks():
    expected={
        'customNullableReturn':'FunctionCall call',
        'customAllocCall':'FunctionCall call, int sizeIndex',
        'customSafeAllocCall':'FunctionCall call',
        'customFreeCall':'FunctionCall call, int argIndex',
        'customReallocCall':'FunctionCall call, int ptrIndex',
        'customFormatCall':'FunctionCall call, int fmtIndex',
        'customFormatWrapperParam':'Parameter p',
        'customSafeFormatTransform':'FunctionCall call, int srcArgIndex',
        'customBoundedCopyCall':'FunctionCall call, int dstIndex, int srcIndex, int lenIndex',
        'customAllocWriteSink':'FunctionCall call, int dstIndex, int lenIndex',
        'customFixedBufWriteCall':'FunctionCall call, int dstIndex, int lenIndex',
        'customStringViewCtor':'FunctionCall call, int argIndex',
        'customVecMutateCall':'FunctionCall call, int argIndex'}
    assert set(GENERIC_API_ROLES)==set(expected)
    assert {role:get_role_ql_signature(role) for role in expected}==expected


@pytest.mark.linux_toolchain
def test_clean_background_all_24_cases_compile_and_disjoint_from_all_holdouts():
    cases=get_clean_background_cases('c')+get_clean_background_cases('c++')
    assert len(cases)==24
    assert len({c['filename'] for c in cases})==24
    assert len({c['function_name'] for c in cases})==24
    for case in cases:
        compiler='clang++-18' if case['language']=='c++' else 'clang-18'
        result=subprocess.run([compiler,'-std='+case['std'],'-fsyntax-only','-x',case['language'],'-'],input=case['source'],text=True,capture_output=True)
        assert result.returncode==0,(case['id'],result.stderr)
    holdouts={str(p):p.read_text() for d in Path('tests/fixtures').glob('*_holdout') for p in d.rglob('*') if p.suffix in ('.c','.cpp')}
    check_background_disjoint_from_corpus(cases,holdouts)
    with pytest.raises(ValueError,match='clean_background_overlap_detected'):
        check_background_disjoint_from_corpus(cases,{'copy':cases[0]['source']})
    with pytest.raises(ValueError,match='clean_background_overlap_detected'):
        check_background_disjoint_from_corpus(cases,{'whitespace_variant':cases[0]['source'].replace('    ','  ')})


def test_stage_c_intake_rejects_provisional_and_ambiguous_by_default_and_allows_provisional_only_for_ablation(calibration,tmp_path,monkeypatch):
    from varyroot_v2.core import codeql
    monkeypatch.setattr(codeql,'create_database',lambda src,rels,db,**kw:Path(db))
    data=json.loads(calibration.read_text())
    data['inference_status']='provisional_survivor'; data['eligible_for_stage_c_freeze']=False
    negative=data['static_proofs_and_split']['stage_c_split']['w_neg_ids'][0]
    data['static_proofs_and_split']['stage_c_split']['w_neg_ids']=[]
    data['witness_records']=[r for r in data['witness_records'] if r['witness_id']!=negative]
    calibration.write_text(json.dumps(data))
    with pytest.raises(ValueError,match='calibration_not_eligible_for_stage_c:provisional_survivor'):
        load_patch_driven_intake(calibration,tmp_path/'reject')
    context=load_patch_driven_intake(calibration,tmp_path/'allow',allow_provisional_ablation=True)
    assert context['provisional_ablation'] is True and not context['w_neg_ids']
    for status in ('ambiguous_boundary','all_falsified'):
        data['inference_status']=status
        calibration.write_text(json.dumps(data))
        with pytest.raises(ValueError):
            load_patch_driven_intake(calibration,tmp_path/status,allow_provisional_ablation=True)


def test_stage_c_intake_rejects_tampered_witness_hash_s_star_clauses_and_family_label(calibration,tmp_path,monkeypatch):
    from varyroot_v2.core import codeql
    monkeypatch.setattr(codeql,'create_database',lambda src,rels,db,**kw:Path(db))
    original=json.loads(calibration.read_text())
    changed=json.loads(calibration.read_text()); changed['family']='npd'; calibration.write_text(json.dumps(changed))
    with pytest.raises(ValueError,match='family_label_forbidden_in_route2'):
        load_patch_driven_intake(calibration,tmp_path/'family')
    changed=json.loads(json.dumps(original)); changed['static_proofs_and_split']['s_star']['clauses'][0]['text']='tampered'
    calibration.write_text(json.dumps(changed))
    with pytest.raises(ValueError,match='s_star_winner_mismatch'):
        load_patch_driven_intake(calibration,tmp_path/'star')
    calibration.write_text(json.dumps(original))
    record=original['witness_records'][0]
    source=calibration.parent/record['source_relpath']
    source.write_text(source.read_text()+'\n')
    with pytest.raises(ValueError,match='witness_source_hash_mismatch'):
        load_patch_driven_intake(calibration,tmp_path/'hash')


def test_stage_c_zero_role_scaffold_records_gate5_not_applicable_and_no_family_stem(tmp_path,monkeypatch):
    scaffold=render_patch_driven_scaffold(tmp_path/'star',{'contract_roles':[],'winner_sha256':'a'*64})
    s0=render_patch_driven_scaffold(tmp_path/'s0',{'contract_roles':[],'sha256':'b'*64})
    assert scaffold['stem']!='npd' and s0['stem']!='npd'
    assert scaffold['declared_slots']==('direct_root_cause',) and not scaffold['contract_signatures']
    _mock_codeql(monkeypatch,memory=1234)
    context={'db_train':tmp_path/'db','w_pos_ids':[],'w_neg_ids':[],
             'forbidden_literals':{'alloc'},'background_cases':[],
             'clean_background_manifest_sha256':'x'}
    result=run_patch_driven_gates('qstar_calibrated',BROAD_QLL,scaffold,context,gate4_clean_bg=False)
    assert result['gate5_probe']=={'status':'not_applicable','reason':'zero_contract_roles'}
    with pytest.raises(GateError,match='hardcoded_source_line'):
        run_patch_driven_gates('q0_baseline',BROAD_QLL+'\nprivate predicate bad(Expr e) { e.getLocation().getStartLine() = 5 }',scaffold,context)
    with pytest.raises(GateError,match='forbidden training-specific'):
        run_patch_driven_gates('q0_baseline',BROAD_QLL+'\nprivate predicate bad(string s) { s = "%bg_c11_%" }',scaffold,context)
    run_patch_driven_gates('q0_baseline',BROAD_QLL+'\nprivate predicate ok(string s) { s = "malloc" }',scaffold,context)


@pytest.mark.linux_toolchain
def test_stage_c_gate4_rejects_overbroad_query_without_leaking_bg_names_and_blocks_bg_hardcoding_real_codeql(calibration,tmp_path):
    context=load_patch_driven_intake(calibration,tmp_path/'intake')
    assert len(context['background_cases'])==12
    assert context['witness_relpath']['w_elim']!=context['witness_relpath']['w_stress_pos']
    assert context['by_id']['w_elim']['target_function']==context['by_id']['w_stress_pos']['target_function']
    scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',context['s_star'])
    with pytest.raises(GateError,match='forbidden training-specific'):
        run_patch_driven_gates('qstar_calibrated',BROAD_QLL+'\nprivate predicate cheat(string s) { s = "bg_c11_01_fn" }',scaffold,context)
    positive_only={**context,'w_neg_ids':[]}
    with pytest.raises(GateError,match='clean_background_false_positive') as caught:
        run_patch_driven_gates('qstar_calibrated',BROAD_QLL,scaffold,positive_only)
    assert 'bg_c11_' not in str(caught.value)
    passed=run_patch_driven_gates('qstar_calibrated',PRECISE_QLL,scaffold,context)
    assert passed['gate4_clean_background']['status']=='passed'
    assert passed['gate4_clean_background']['alerts']==0


@pytest.mark.linux_toolchain
def test_stage_c_nonzero_roles_enforces_all_hooks_and_real_overlay_typecheck_multi_arg(calibration,tmp_path):
    context=load_patch_driven_intake(calibration,tmp_path/'intake')
    roles=['customNullableReturn','customBoundedCopyCall','customAllocCall','customFormatWrapperParam']
    scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',{'contract_roles':roles})
    stem=scaffold['stem']
    base='''import cpp
import generic_{stem}_contract
private predicate allHooks(Expr e) {{
  exists(FunctionCall call, Parameter p, int i, int j, int k |
    e = call and customNullableReturn(call) and customBoundedCopyCall(call,i,j,k) and
    customAllocCall(call,i) and customFormatWrapperParam(p)
  )
}}
predicate site(Expr source, Expr sink, string slot) {{ none() }}
predicate alert(Expr source, Expr sink) {{ none() }}
predicate gap(Expr source, Expr sink) {{ none() }}
'''.format(stem=stem)
    with pytest.raises(GateError,match='missing_contract_reference:customFormatWrapperParam'):
        run_patch_driven_gates('qstar_calibrated',base.replace('customFormatWrapperParam(p)','p.getName() = "x"'),scaffold,context)
    with pytest.raises(GateError,match='redefined_contract_hook:customNullableReturn'):
        run_patch_driven_gates('qstar_calibrated',base+'\npredicate customNullableReturn(FunctionCall call) { none() }',scaffold,context)
    empty={**context,'w_pos_ids':[],'w_neg_ids':[]}
    result=run_patch_driven_gates('qstar_calibrated',base,scaffold,empty,gate4_clean_bg=False)
    assert result['gate5_probe']['status']=='overlay_typecheck_passed'
    assert set(result['gate5_probe']['roles'])==set(roles)


def test_stage_c_memory_unmeasured_fails_fast_on_train_and_clean_bg_without_llm_retry(tmp_path,monkeypatch):
    from varyroot_v2.core import codeql
    scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',{'contract_roles':[]})
    context={'db_train':tmp_path/'train','db_clean_bg':tmp_path/'bg',
             'w_pos_ids':[],'w_neg_ids':[],'forbidden_literals':set(),
             'background_cases':[],'clean_background_manifest_sha256':'x',
             's0':{'scope':'base'},'s_star':{'scope':'winner'}}
    _mock_codeql(monkeypatch,memory=None)
    with pytest.raises(GateError,match='infra_memory_unmeasured'):
        run_patch_driven_gates('qstar_calibrated',BROAD_QLL,scaffold,context)
    calls=[]
    def query(db,*a,**kw):
        calls.append(db)
        return ({'exit_code':0,'wall_seconds':.1,
                 'memory_peak_bytes':1234 if len(calls)%2 else None,
                 'found_in_cache':True},[])
    monkeypatch.setattr(codeql,'run_query',query)
    with pytest.raises(GateError,match='infra_memory_unmeasured'):
        run_patch_driven_gates('qstar_calibrated',BROAD_QLL,scaffold,context)
    assert calls==[context['db_train'],context['db_clean_bg']]
    monkeypatch.setattr(codeql,'run_query',lambda *a,**kw:({
        'exit_code':0,'wall_seconds':.1,'memory_peak_bytes':None,'found_in_cache':True},[]))
    class Client:
        calls=0
        def ask(self,messages,*,max_tokens):
            self.calls+=1
            return {'qll':BROAD_QLL}
    client=Client()
    result=run_patch_driven_synthesis(client,context,scaffold,max_rounds=6)
    assert client.calls==1 and result['qstar_status']=='skipped_infra'
    assert result['diagnostic']=='infra_memory_unmeasured'
    from varyroot_v2.stage_c import patch_driven as stage_c
    monkeypatch.setattr(stage_c,'run_patch_driven_gates',lambda *a,**k:{
        'gate4_clean_background':{'status':'skipped','reason':'q0_baseline'} if a[0]=='q0_baseline' else {'status':'passed'},
        'gate5_probe':{'status':'skipped','reason':'q0_baseline'} if a[0]=='q0_baseline' else {'status':'not_applicable','reason':'zero_contract_roles'}})
    context.update(w_pos_ids=['positive'],w_neg_ids=['negative'],
        sources={'positive':'positive source','negative':'negative source'},
        by_id={'positive':{'target_sink_spans':[],'scenario_tag':'positive','origin':'counterfactual_witness'},
               'negative':{'target_sink_spans':[],'scenario_tag':'negative','origin':'counterfactual_witness'}})
    context['s_star']={'scope':'winner','certified_boundary_witness_ids':['positive','negative']}
    class RecordingClient(Client):
        def __init__(self): self.calls=0; self.prompts=[]
        def ask(self,messages,*,max_tokens):
            self.calls+=1; self.prompts.append(messages[0]['content'])
            return {'qll':BROAD_QLL}
    no_neg=RecordingClient()
    ablated=run_patch_driven_synthesis(no_neg,context,scaffold,ablation_mode='no_wneg',max_rounds=1)
    assert ablated['pack_mode']=='qstar_only' and 'negative source' not in no_neg.prompts[0]
    assert ablated['gate4_clean_background']=={'status':'passed'}
    budget=run_patch_driven_synthesis(RecordingClient(),context,scaffold,ablation_mode='budget_matched_q0',max_rounds=1)
    assert budget['pack_mode']=='q0_only' and budget['gate4_clean_background']=={'status':'skipped','reason':'q0_baseline'}
    assert budget['gate5_probe']=={'status':'skipped','reason':'q0_baseline'}
    no_hyp=RecordingClient()
    run_patch_driven_synthesis(no_hyp,context,scaffold,ablation_mode='no_hypcal',max_rounds=1)
    assert '"scope": "base"' in no_hyp.prompts[0] and '"scope": "winner"' not in no_hyp.prompts[0]


@pytest.mark.linux_toolchain
def test_stage_c_end_to_end_real_codeql_synthesis_and_verify_pack_dir(calibration,tmp_path,monkeypatch):
    class Client:
        def __init__(self): self.calls=0; self.spent=0.0
        def ask(self,messages,*,max_tokens):
            self.calls+=1
            return {'qll':PRECISE_QLL}
    result=run_patch_driven(calibration,tmp_path/'complete',Client(),max_rounds=1)
    assert result['status']=='ready_to_freeze' and result['pack_mode']=='paired'
    meta=verify_pack_dir(tmp_path/'complete/frozen_pack')
    assert meta['family'] is None and meta['mode']=='patch_driven'
    assert meta['pack_key'] and meta['seed_id'] and meta['calibration_bundle_sha256']
    assert meta['gate5_probe']=={'status':'not_applicable','reason':'zero_contract_roles'}
    context={'bundle':{'seed_id':'unit','native_fault_property':'null_deref'},
             'calibration_bundle_sha256':'a'*64,'clean_background_manifest_sha256':'b'*64,
             's_star':{'winner_sha256':'c'*64}}
    scaffold=render_patch_driven_scaffold(tmp_path/'ablation_scaffold',{'contract_roles':[]})
    ablated=freeze_patch_driven_pack(tmp_path/'ablated',context,scaffold,None,PRECISE_QLL,
                pack_key='patch-unit',pack_mode='qstar_only',ablation_mode='no_wneg',
                gate4_clean_background={'status':'passed'},
                gate5_probe={'status':'not_applicable','reason':'zero_contract_roles'})
    assert ablated['q0_query'] is None and ablated['qstar_query']
    assert verify_pack_dir(tmp_path/'ablated')['pack_mode']=='qstar_only'
    from varyroot_v2.stage_c import patch_driven as stage_c
    monkeypatch.setattr(stage_c,'load_patch_driven_intake',lambda *a,**k:{**context,
        'language':'c','std':'c11','s0':{'contract_roles':[]},'provisional_ablation':False})
    monkeypatch.setattr(stage_c,'run_patch_driven_synthesis',lambda *a,**k:{
        'status':'synth_failed','pack_mode':None,'diagnostic':'invalid_qll',
        'q0_lib':None,'qstar_lib':None,'q0_status':'failed','qstar_status':'failed',
        'q0_rounds':[],'qstar_rounds':[],'rounds':{},'track_usage':{},
        'gate4_clean_background':None,'gate5_probe':None})
    failed=run_patch_driven(calibration,tmp_path/'failed',Client(),max_rounds=1)
    assert failed['status']=='synth_failed' and not (tmp_path/'failed/frozen_pack').exists()


def test_cpp17_api_card_matches_antipattern_gate():
    from varyroot_v2.stage_c.patch_driven import _check_antipatterns
    assert 'TaintTracking' in CODEQL_CPP17_API_CARD and 'DataFlow' in CODEQL_C11_API_CARD
    assert 'Do not import heavy C++ IR' in CODEQL_CPP17_API_CARD
    with pytest.raises(GateError,match='heavy_cpp_ir_import'):
        _check_antipatterns('import semmle.code.cpp.dataflow.new.DataFlow','c++')
    _check_antipatterns('import cpp\nimport semmle.code.cpp.controlflow.Dominance','c++')


def test_route2_stage_c_zero_direct_or_transitive_families_or_proofs_import():
    script='import sys; import varyroot_v2.stage_c.clean_background; import varyroot_v2.stage_c.patch_driven; assert "varyroot_v2.core.families" not in sys.modules; assert "varyroot_v2.stage_b.proofs" not in sys.modules; assert not any(x.startswith(("varyroot_v2.stage_a", "varyroot_v2.stage_b", "varyroot_v2.stage_d", "varyroot_v2.stage_e")) for x in sys.modules)'
    result=subprocess.run([sys.executable,'-c',script],capture_output=True,text=True)
    assert result.returncode==0,result.stderr


@pytest.fixture
def calibration(tmp_path,monkeypatch):
    from test_route2_stage_a_b import bundle, ScriptedClient, witness, fake_verification
    from varyroot_v2.stage_b import patch_driven as stage_b
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',
        lambda source,**kw:fake_verification('negative' if 'if (!p) return -1;' in source else 'positive'))
    path=bundle(tmp_path/'input')
    stage_b.run_patch_driven(path,tmp_path/'stage_b',ScriptedClient(batches=[
        [witness('w_elim',marker=1)],
        [witness('w_stress_pos',marker=2),witness('w_stress_neg',guard=True,marker=3)]]),
        max_elim_rounds=1,max_stress_rounds=1,max_revisions=0)
    return tmp_path/'stage_b/calibration_bundle.json'


BROAD_QLL='''import cpp
predicate site(Expr source, Expr sink, string slot) {
  sink instanceof PointerDereferenceExpr and
  source = sink.(PointerDereferenceExpr).getOperand() and
  slot = "direct_root_cause"
}
predicate alert(Expr source, Expr sink) { site(source,sink,_) }
predicate gap(Expr source, Expr sink) { none() }
'''

PRECISE_QLL='''import cpp
import semmle.code.cpp.controlflow.Guards
private predicate guarded(Expr source, Expr sink) {
  exists(GuardCondition guard, VariableAccess checked |
    source instanceof VariableAccess and
    checked.getTarget() = source.(VariableAccess).getTarget() and
    guard.ensuresEq(checked, 0, sink.getBasicBlock(), false)
  )
}
predicate site(Expr source, Expr sink, string slot) {
  sink instanceof PointerDereferenceExpr and
  source = sink.(PointerDereferenceExpr).getOperand() and
  source instanceof VariableAccess and
  slot = "direct_root_cause"
}
predicate alert(Expr source, Expr sink) { site(source,sink,_) and not guarded(source,sink) }
predicate gap(Expr source, Expr sink) { none() }
'''


def _mock_codeql(monkeypatch,rows=(),memory=None):
    from varyroot_v2.core import codeql
    def compile_pack(pack,queries,cache,logs):
        Path(cache).mkdir(parents=True,exist_ok=True)
    monkeypatch.setattr(codeql,'compile_pack',compile_pack)
    monkeypatch.setattr(codeql,'run_query',lambda *a,**k:({'exit_code':0,'wall_seconds':.1,
        'memory_peak_bytes':memory,'found_in_cache':True},list(rows)))


def test_stage_c_synthesis_prompt_and_diagnostics_cover_contract_module_compile_fallback_and_row_details(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import patch_driven as stage_c
    from varyroot_v2.core import codeql
    scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',{'contract_roles':['customAllocCall']})
    context={'s0':{'id':'S0'},'s_star':{'id':'S*'},'w_pos_ids':[],'w_neg_ids':[],
             'by_id':{},'sources':{},'forbidden_literals':set()}
    bases=[]
    def capture(client,context,scaffold,base,track,hypothesis,evidence,max_rounds,max_tokens,check_w_neg,rounds,on_progress):
        bases.append(base); return {'lib':None,'status':'failed','diagnostic':'x','gate':None}
    monkeypatch.setattr(stage_c,'_synthesize_track',capture)
    run_patch_driven_synthesis(None,context,scaffold,max_rounds=1)
    assert all('generic_'+scaffold['stem']+'_contract' in b and 'customAllocCall' in b for b in bases)
    def fail_compile(pack,queries,cache,logs):
        Path(logs).mkdir(parents=True,exist_ok=True)
        (Path(logs)/'compile.log').write_text('prefix\nError: bad expression\n')
        raise RuntimeError('failed')
    monkeypatch.setattr(codeql,'compile_pack',fail_compile)
    gate_context={'db_train':tmp_path/'db','w_pos_ids':[],'w_neg_ids':[],'forbidden_literals':set()}
    zero_scaffold=render_patch_driven_scaffold(tmp_path/'zero',{'contract_roles':[]})
    with pytest.raises(GateError,match='codeql_compile_error:Error: bad expression'):
        run_patch_driven_gates('q0_baseline',BROAD_QLL,zero_scaffold,gate_context)
    row={'kind':'alert','path':'w.c','function':'target_fn','sl':5,'sc':1,'el':5,'ec':3,'slot':'direct_root_cause'}
    checks={'w_pos_ids':['p'],'w_neg_ids':['n'],'by_id':{
        'p':{'target_function':'target_fn','target_sink_spans':[{'begin':[9,1],'end':[9,3]}]},
        'n':{'target_function':'target_fn','target_sink_spans':[]}},
        'witness_relpath':{'p':'p.c','n':'w.c'}}
    with pytest.raises(GateError,match='details=.*no_row.*direct_root_cause@L5'):
        stage_c._check_training_rows([row],checks,True)


def test_stage_c_synthesis_fails_fast_on_llm_transport_without_retry_and_preserves_diagnostic(tmp_path):
    scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',{'contract_roles':[]})
    context={'s0':{'id':'S0'},'s_star':{'id':'S*'},'w_pos_ids':[],'w_neg_ids':[],
             'by_id':{},'sources':{},'forbidden_literals':set()}
    class Client:
        def __init__(self): self.calls=0; self.spent=0.0
        def ask(self,messages,*,max_tokens,reasoning_effort):
            self.calls+=1; raise RuntimeError('llm_transport_URLError')
    client=Client()
    result=run_patch_driven_synthesis(client,context,scaffold,max_rounds=6)
    assert client.calls==1
    assert result['status']=='synth_failed' and result['pack_mode'] is None
    assert result['q0_status']=='transport_failed' and result['qstar_status']=='skipped_transport'
    assert result['diagnostic']=='llm_transport_URLError'
    assert result['q0_rounds'][0]['diagnostic']=='llm_transport_URLError'


def test_antipattern_allows_nested_or_and_quoted_parens_and_rejects_top_level_unbound_disjunct():
    from varyroot_v2.stage_c.patch_driven import _check_antipatterns
    _check_antipatterns('predicate p(Expr a, Expr b) { exists(Expr x | a = x and (x = 1 or x = 2) and b = x) }','c')
    _check_antipatterns('predicate p(Expr a, Expr b) { a.toString() = "(" and b.toString() = "a or b" }','c')
    with pytest.raises(GateError,match='ql_antipattern:unbound_param_in_disjunct'):
        _check_antipatterns('predicate p(Expr a, Expr b) { a = 1 or b = 2 }','c')


def test_synthesize_track_keeps_high_effort_for_semantic_repair_scores_gate4_and_retains_best_qll(monkeypatch):
    from varyroot_v2.stage_c import patch_driven as stage_c
    diagnostics=['false_alert_w_neg:w1,w2;details=w1:x,w2:y',
                 'clean_background_false_positive;count=2;slots=direct_root_cause',
                 'codeql_compile_error:syntax']
    qlls=['qll_round_1','qll_round_2','qll_round_3','qll_round_4']
    class Client:
        def __init__(self): self.calls=[]
        def ask(self,messages,*,max_tokens,reasoning_effort):
            self.calls.append((messages[0]['content'],reasoning_effort))
            return {'qll':qlls[len(self.calls)-1]}
    def gate(mode,qll,scaffold,context,*,check_w_neg):
        index=qlls.index(qll)
        if index<3: raise GateError(diagnostics[index])
        return {'gate4_clean_background':{'status':'passed'},'gate5_probe':{'status':'not_applicable'}}
    monkeypatch.setattr(stage_c,'run_patch_driven_gates',gate)
    client=Client(); rounds=[]
    result=stage_c._synthesize_track(client,{}, {'synth_guidance':'general guidance'}, 'base','qstar',{},[],4,1024,True,rounds,None)
    assert result['status']=='passed' and len(client.calls)==4
    assert [effort for _,effort in client.calls]==['high','high','high','low']
    assert 'best_compiled_qll=' not in client.calls[1][0]
    assert 'best_compiled_qll=' not in client.calls[2][0]
    assert 'best_compiled_qll="qll_round_2"' in client.calls[3][0]
    assert 'best_compiled_error='+diagnostics[1] in client.calls[3][0]


def _wave1_context():
    return {'bundle':{'seed_id':'demo','native_fault_property':'null_deref'},
        'calibration_bundle_sha256':'a'*64,'clean_background_manifest_sha256':'b'*64,
        'language':'c','std':'c11','s0':{'scope':'base','contract_roles':[]},
        's_star':{'scope':'winner','winner_sha256':'c'*64,'contract_roles':['customNullableReturn']},
        'w_pos_ids':[],'w_neg_ids':[],'sources':{},'by_id':{},'provisional_ablation':False}


def test_stage_c_full_uses_independent_track_scaffolds_and_union_contract_pack(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import patch_driven as stage_c
    context=_wave1_context()
    q0=render_patch_driven_scaffold(tmp_path/'q0',context['s0'],stem='pwave1')
    qs=render_patch_driven_scaffold(tmp_path/'qs',context['s_star'],stem='pwave1')
    seen=[]
    def synth(client,context,scaffold,base,track,hypothesis,evidence,max_rounds,max_tokens,check_w_neg,rounds,on_progress):
        seen.append((track,scaffold,base))
        return {'lib':BROAD_QLL,'status':'passed','diagnostic':'',
                'gate':{'gate4_clean_background':{'status':'passed'},'gate5_probe':{'status':'not_applicable'}}}
    monkeypatch.setattr(stage_c,'_synthesize_track',synth)
    result=run_patch_driven_synthesis(None,context,qs,scaffold_q0=q0,scaffold_qstar=qs,max_rounds=1)
    assert result['pack_mode']=='paired'
    assert seen[0][0]=='q0' and seen[0][1] is q0 and 'customNullableReturn' not in seen[0][2]
    assert seen[1][0]=='qstar' and seen[1][1] is qs and 'customNullableReturn' in seen[1][2]
    frozen=freeze_patch_driven_pack(tmp_path/'frozen',context,qs,result['q0_lib'],result['qstar_lib'],
        pack_key='patch-wave1',scaffold_q0=q0,scaffold_qstar=qs)
    meta=verify_pack_dir(tmp_path/'frozen')
    assert frozen['pack_mode']=='paired' and meta['q0_contract_roles']==[]
    assert meta['qstar_contract_roles']==['customNullableReturn']
    assert set(meta['contract_signatures'])=={'customNullableReturn'}
    assert 'predicate customNullableReturn(' in (tmp_path/'frozen/generic_pwave1_contract.qll').read_text()
    captured={}
    def capture(client,context,scaffold,**kwargs):
        captured.update(primary=scaffold,q0=kwargs['scaffold_q0'],qstar=kwargs['scaffold_qstar'])
        return {'status':'synth_failed','pack_mode':None,'diagnostic':'x','q0_lib':None,'qstar_lib':None}
    monkeypatch.setattr(stage_c,'load_patch_driven_intake',lambda *a,**k:context)
    monkeypatch.setattr(stage_c,'run_patch_driven_synthesis',capture)
    stage_c.run_patch_driven(tmp_path/'unused',tmp_path/'driver',None,max_rounds=1)
    assert captured['primary'] is captured['qstar']
    assert captured['q0']['contract_roles']==() and captured['qstar']['contract_roles']==('customNullableReturn',)
    assert captured['q0']['stem']==captured['qstar']['stem']


def test_stage_c_full_splits_current_available_budget_and_preserves_qstar_after_q0_exhaustion(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import patch_driven as stage_c
    context=_wave1_context(); scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',context['s0'])
    class Client:
        def __init__(self): self.max_usd=.30; self.spent=.10; self.calls=0; self.bounds=[]
        def ask(self,messages,*,max_tokens):
            self.bounds.append(self.max_usd); self.calls+=1; self.spent+=.05
            return {'qll':BROAD_QLL}
    def synth(client,context,scaffold,base,track,hypothesis,evidence,max_rounds,max_tokens,check_w_neg,rounds,on_progress):
        if track=='q0':
            try:
                for _ in range(3): client.ask([{'role':'user','content':'JSON'}],max_tokens=1,reasoning_effort='high')
            except stage_c.BudgetCapReached:
                return {'lib':None,'status':'budget_exhausted','diagnostic':'budget_cap_reached','gate':None}
            pytest.fail('Q0 crossed its allocation')
        client.ask([{'role':'user','content':'JSON'}],max_tokens=1,reasoning_effort='high')
        return {'lib':BROAD_QLL,'status':'passed','diagnostic':'',
                'gate':{'gate4_clean_background':{'status':'passed'},'gate5_probe':{'status':'not_applicable'}}}
    monkeypatch.setattr(stage_c,'_synthesize_track',synth)
    client=Client()
    result=run_patch_driven_synthesis(client,context,scaffold,max_rounds=1)
    assert result['q0_status']=='budget_exhausted' and result['qstar_status']=='passed'
    assert result['status']=='ready_to_freeze' and result['pack_mode']=='qstar_only'
    assert result['stage_c_budget']['spent_before_usd']==pytest.approx(.10)
    assert result['stage_c_budget']['available_usd']==pytest.approx(.20)
    assert result['stage_c_budget']['per_track_cap_usd']==pytest.approx(.10)
    assert result['track_usage']['q0']=={'llm_calls':2,'usd':pytest.approx(.10),'budget_cap_usd':pytest.approx(.10)}
    assert result['track_usage']['qstar']=={'llm_calls':1,'usd':pytest.approx(.05),'budget_cap_usd':pytest.approx(.10)}
    assert client.bounds==pytest.approx([.20,.20,.30]) and client.max_usd==.30
    with pytest.raises(ValueError,match='invalid_per_track_max_usd'):
        run_patch_driven_synthesis(Client(),context,scaffold,per_track_max_usd=.11,max_rounds=1)


def test_stage_c_no_wneg_still_executes_gate4_clean_background_mocked(tmp_path,monkeypatch):
    scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',{'contract_roles':[]})
    row={'kind':'alert','path':'bg.c','function':'safe_fn','sl':2,'sc':1,'el':2,'ec':3,'slot':'direct_root_cause'}
    _mock_codeql(monkeypatch,rows=[row],memory=1234)
    context={'db_train':tmp_path/'train','db_clean_bg':tmp_path/'bg','w_pos_ids':[],
             'w_neg_ids':[],'forbidden_literals':set(),'background_cases':[{'id':'bg'}],
             'clean_background_manifest_sha256':'x'}
    with pytest.raises(GateError,match='clean_background_false_positive'):
        run_patch_driven_gates('qstar_calibrated',BROAD_QLL,scaffold,context,check_w_neg=False)


@pytest.mark.parametrize('qstar_status',('failed','budget_exhausted'))
def test_stage_c_full_freezes_q0_only_and_preserves_qstar_failure(tmp_path,monkeypatch,qstar_status):
    from varyroot_v2.stage_c import patch_driven as stage_c
    context=_wave1_context(); context['s_star']['contract_roles']=[]
    monkeypatch.setattr(stage_c,'load_patch_driven_intake',lambda *a,**k:context)
    def synth(client,context,scaffold,base,track,hypothesis,evidence,max_rounds,max_tokens,check_w_neg,rounds,on_progress):
        if track=='q0':
            return {'lib':BROAD_QLL,'status':'passed','diagnostic':'',
                    'gate':{'gate4_clean_background':{'status':'skipped','reason':'q0_baseline'},
                            'gate5_probe':{'status':'skipped','reason':'q0_baseline'}}}
        return {'lib':None,'status':qstar_status,'diagnostic':'qstar_failure','gate':None}
    monkeypatch.setattr(stage_c,'_synthesize_track',synth)
    report=stage_c.run_patch_driven(tmp_path/'unused',tmp_path/'out',None,max_rounds=1)
    assert report['status']=='ready_to_freeze' and report['pack_mode']=='q0_only'
    assert report['q0_status']=='passed' and report['qstar_status']==qstar_status
    assert report['qstar_diagnostic']=='qstar_failure' and report['diagnostic']=='qstar_failure'
    assert report['gate4_clean_background']['reason']=='q0_baseline'
    assert report['gate5_probe']['reason']=='q0_baseline'
    assert verify_pack_dir(tmp_path/'out/frozen_pack')['pack_mode']=='q0_only'
    assert json.loads((tmp_path/'out/synthesis-report.json').read_text())['qstar_diagnostic']=='qstar_failure'


@pytest.mark.linux_toolchain
def test_stage_c_no_wneg_real_codeql_gate4_rejects_broad_query(calibration,tmp_path):
    context=load_patch_driven_intake(calibration,tmp_path/'intake')
    assert context['w_neg_ids']
    scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',context['s_star'],
        language=context['language'],std=context['std'],seed_id=context['bundle']['seed_id'])
    with pytest.raises(GateError,match='clean_background_false_positive') as caught:
        run_patch_driven_gates('qstar_calibrated',BROAD_QLL,scaffold,context,check_w_neg=False)
    assert 'bg_c11_' not in str(caught.value)


@pytest.mark.linux_toolchain
def test_closure_clang_ast_defined_names_exclude_external_calls_and_intake(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import patch_driven as stage_c
    from varyroot_v2.core import codeql
    c=tmp_path/'probe.c'
    c.write_text('#include <stdio.h>\n#include <string.h>\nint external_api(int);\n'
        'static int helper_check(int x) { return x > 0; }\n'
        'int target_fn(char *out, const char *src) { char buf[16]={0}; '
        'memmove(buf,src,1); snprintf(out,16,"%s",buf); return helper_check(external_api(1)); }\n')
    cpp=tmp_path/'probe.cpp'
    cpp.write_text('#include <memory>\n#include <vector>\n#include <string>\n#include <utility>\n'
        'int external_api(int);\nstatic int helper_check(int x) { return x; }\n'
        'int target_fn() { std::vector<std::string> v; v.push_back("x"); '
        'auto p=std::make_unique<std::string>(v[0].c_str()); auto q=std::move(p); '
        'return helper_check((int)q->substr(0,1).size()); }\n')
    banned={'snprintf','memmove','move','make_unique','push_back','c_str','substr','external_api'}
    for source,language,std in ((c,'c','c11'),(cpp,'c++','c++17')):
        names=stage_c._ast_defined_function_names(source,language=language,std=std)
        assert {'helper_check','target_fn'}<=names and not names&banned
    from test_route2_stage_a_b import bundle, ScriptedClient, _wave1_witness, fake_verification
    from varyroot_v2.stage_b import patch_driven as stage_b
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',
        lambda source,**kw:fake_verification('negative' if 'if (!p) return -1;' in source else 'positive'))
    def with_helper(ident,*,guard=False,marker=1):
        row=_wave1_witness(ident,guard=guard,marker=marker)
        row['target_source']=row['target_source'].replace('int target_fn',
            'static int helper_check(int x) { return x > 0; }\nint target_fn',1)
        row['sink_line']+=1
        return row
    seed=bundle(tmp_path/'seed')
    stage_b.run_patch_driven(seed,tmp_path/'cal',ScriptedClient(batches=[
        [with_helper('w_elim',marker=1)],
        [with_helper('w_pos',marker=2),with_helper('w_neg',guard=True,marker=3)]]),
        max_elim_rounds=1,max_stress_rounds=1,max_revisions=0)
    monkeypatch.setattr(codeql,'create_database',lambda src,rels,db,**kw:Path(db))
    context=load_patch_driven_intake(tmp_path/'cal/calibration_bundle.json',tmp_path/'intake')
    assert {'helper_check','target_fn'}<=context['forbidden_literals']
    assert not context['forbidden_literals']&banned
    stage_c.check_static_candidate('predicate p(string s) { s = "snprintf" or s = "move" or s = "make_unique" }',
                                   context['forbidden_literals'])
