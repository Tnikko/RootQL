"""Patch-driven scan, verification, and CLI boundary tests."""
import csv
import hashlib
import json
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace
import pytest
from varyroot_v2.core.codeql import CSV_COLUMNS


def _stage_report(key):
    return {'status':'complete','packs':{key:{'pack_mode':'qstar_only','q0':None,
        'qstar':{'alert_count':1,'receipt':{'wall_seconds':1.0}},'overlay_clause_counts':{}}}}


def _write_csv(path,rows):
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open('w',newline='') as stream:
        writer=csv.DictWriter(stream,fieldnames=CSV_COLUMNS)
        writer.writeheader(); writer.writerows(rows)


def _row(line,slot='direct_root_cause'):
    return {'path':'src/a.c','sl':line,'sc':3,'el':line,'ec':5,'kind':'alert',
            'source_call':'','slot':slot,'multiplicity':1,'function':'target',
            'source_sl':line,'source_sc':3,'source_el':line,'source_ec':5}


def test_stage_d_finally_verifies_master_db_immutability_even_on_query_exception(tmp_path,monkeypatch):
    from varyroot_v2.stage_d import pipeline
    db=tmp_path/'db'; db.mkdir(); meta=db/'codeql-database.yml'; meta.write_text('original')
    packs=tmp_path/'packs'; packs.mkdir(); pack=packs/'frozen_pack'; pack.mkdir()
    (pack/'qstar.ql').write_text('import cpp')
    payload={'path':pack,'pack_key':'patch-demo','pack_mode':'qstar_only',
             'qstar_query':'qstar.ql','contract_file':'contract.qll','contract_signatures':{}}
    (pack/'contract.qll').write_text('import cpp')
    monkeypatch.setattr(pipeline,'load_packs',lambda _: [payload])
    for action in ('tamper','delete'):
        meta.write_text('original')
        monkeypatch.setattr(pipeline,'count_overlay_clauses',lambda *a:{})
        def fail(*a,**k):
            if action=='tamper': meta.write_text('changed')
            else: meta.unlink()
            raise ValueError('query_failed')
        monkeypatch.setattr(pipeline,'run_pack_queries',fail)
        with pytest.raises(RuntimeError,match='original_database_metadata_changed'):
            pipeline.run(packs,db,tmp_path/action,use_overlay=False)
        assert not (tmp_path/action/'stage_d_report.json').exists()


def test_report_writes_route2_zero_family_pack_with_frozen_pack_dirname_without_typeerror(tmp_path):
    from varyroot_v2.report import write_scan_reports
    key='patch-p1234-seed1'; out=tmp_path/'scan'
    _write_csv(out/key/'qstar.csv',[_row(3)])
    packs=tmp_path/'packs'; (packs/'frozen_pack').mkdir(parents=True)
    (packs/'frozen_pack/pack.json').write_text(json.dumps({'pack_key':key,'family':None,
        'mode':'patch_driven','seed_id':'seed1','native_fault_property':'null_deref',
        'language':'c','std':'c11'}))
    report=write_scan_reports(_stage_report(key),out,packs_dir=packs)
    finding=report['findings'][0]
    assert finding['family'] is None and finding['rule_group']==key
    assert finding['mode']=='patch_driven' and finding['language']=='c' and finding['std']=='c11'
    sarif=json.loads((out/'findings.sarif').read_text())
    assert sarif['runs'][0]['results'][0]['ruleId']==key+'/direct_root_cause'
    assert key in sarif['runs'][0]['results'][0]['message']['text']
    assert key in (out/'summary.md').read_text()


@pytest.mark.linux_toolchain
def test_stage_e_dynamic_aligns_line_and_native_fault_property_and_separates_incidental_defect(tmp_path):
    from varyroot_v2.stage_e.patch_driven import confirm_dynamic_aligned
    class Client:
        def __init__(self): self.calls=0
        def ask(self,messages,*,max_tokens,reasoning_effort):
            self.calls+=1
            return {'prefix':'#include <stdlib.h>',
                    'driver':'int main(void) { int *p=malloc(sizeof(int)); int result=target(p); free(p); return result; }',
                    'args':[]}
    triage={'verdict':'likely_tp','mechanism':'Out-of-bounds read.'}
    source='int target(int *p) {\n  int value = p[1];\n  return value;\n}\n'
    candidate={'function':'target','full_function_source':source,'fn_start_line':10,
               'alert_lines':[11],'native_fault_property':'bounds_overflow',
               'language':'c','std':'c11'}
    aligned=confirm_dynamic_aligned(candidate,triage,Client(),max_attempts=1,
                                    reproducer_dir=tmp_path/'aligned')
    assert aligned['final_verdict']=='confirmed_same_root_cause_dynamic'
    assert aligned['confirmed_real_defect'] and aligned['confirmed_same_root_cause']
    assert aligned['matched_alert_lines']==[11] and aligned['orig_crash_line']==11
    assert source in Path(aligned['reproducer_path']).read_text()
    incidental={**candidate,'full_function_source':
        'int target(int *p) {\n  int first = p[0];\n  int keep = first + 1;\n  int more = keep + 2;\n  return p[1];\n}\n'}
    other=confirm_dynamic_aligned(incidental,triage,Client(),max_attempts=1)
    assert other['final_verdict']=='confirmed_incidental_defect_dynamic'
    assert other['confirmed_real_defect'] and not other['confirmed_same_root_cause']
    assert other['matched_alert_lines']==[] and other['orig_crash_line']!=11
    missing=confirm_dynamic_aligned({**candidate,'native_fault_property':None},triage,Client(),max_attempts=1)
    assert missing['confirmed_real_defect'] and not missing['confirmed_same_root_cause']
    assert missing['final_verdict']=='confirmed_incidental_defect_dynamic'
    class CleanClient(Client):
        def ask(self,messages,*,max_tokens,reasoning_effort):
            return {'prefix':'#include <stdlib.h>',
                    'driver':'int main(void) { int value[2]={0,1}; return target(value); }','args':[]}
    quiet=confirm_dynamic_aligned(candidate,triage,CleanClient(),max_attempts=1)
    assert quiet['final_verdict']=='unconfirmed_dynamic'
    assert not quiet['confirmed_real_defect'] and not quiet['confirmed_same_root_cause']


def test_stage_e_sarif_marks_error_only_on_dynamically_matched_alert_line(tmp_path,monkeypatch):
    from varyroot_v2.stage_e import patch_driven as stage_e
    source_root=tmp_path/'source'; (source_root/'src').mkdir(parents=True)
    code='int target(int *p) {\n  const char *mark="}"; /* { */\n  // }\n  int value=*p;\n  return value;\n}\n'
    (source_root/'src/a.c').write_text(code)
    findings_path=tmp_path/'findings.json'
    findings_path.write_text(json.dumps({'findings':[
        {**_row(4),'pack_key':'patch-demo','rule_group':'patch-demo'},
        {**_row(5),'pack_key':'patch-demo','rule_group':'patch-demo'}]}))
    grouped=stage_e.load_patch_driven_candidates(findings_path,source_root=source_root)
    assert len(grouped)==1 and grouped[0]['alert_lines']==[4,5]
    assert grouped[0]['full_function_source']==code
    assert '>>> 4 |' in grouped[0]['annotated_excerpt']
    archive=tmp_path/'db'; archive.mkdir()
    with zipfile.ZipFile(archive/'src.zip','w') as stream:
        stream.writestr('repo/src/a.c',code)
    assert stage_e.load_patch_driven_candidates(findings_path,db_dir=archive)[0]['alert_lines']==[4,5]
    findings_path.write_text(json.dumps({'findings':[{**_row(4),'pack_key':'patch-demo','path':'../escape.c'}]}))
    with pytest.raises(ValueError,match='unsafe_source_path'):
        stage_e.load_patch_driven_candidates(findings_path,source_root=source_root)
    class TriageClient:
        def __init__(self,replies): self.replies=iter(replies); self.prompts=[]
        def ask(self,messages,*,max_tokens,reasoning_effort):
            self.prompts.append(messages[-1]['content'])
            answer=next(self.replies)
            if isinstance(answer,Exception): raise answer
            return answer
    valid={'verdict':'likely_tp','confidence':'high','fp_category':'',
           'evidence_lines':[10],'mechanism':'specific line','suggested_fix':'add guard'}
    triage_case={'annotated_excerpt':'10 | sink','excerpt_start_line':10,
                 'excerpt_end_line':25,'alert_lines':[10],
                 'native_fault_property':'bounds_overflow'}
    triage_client=TriageClient([{**valid,'evidence_lines':[99]},valid])
    triaged=stage_e.triage_candidate_with_s_star(triage_case,triage_client,
        s_star={'scope':'guarded access','clauses':[{'clause_id':'c1','text':'guard must dominate'}]})
    assert triaged['triage_role']=='internal_s_star_triage_only' and len(triage_client.prompts)==2
    assert 'guarded access' in triage_client.prompts[0]
    from varyroot_v2.core.llm import BudgetCapReached
    with pytest.raises(BudgetCapReached):
        stage_e.triage_candidate_with_s_star(triage_case,TriageClient([BudgetCapReached('budget')]))
    candidate={'pack_key':'patch-demo','rule_group':'patch-demo','seed_id':'seed',
        'native_fault_property':'bounds_overflow','language':'c','std':'c11',
        'path':'src/a.c','function':'target','alert_lines':[10,25],
        'alerts':[_row(10),_row(25)],'annotated_excerpt':'10 | x',
        'excerpt_start_line':10,'excerpt_end_line':25,'full_function_source':'int target(void){return 0;}'}
    monkeypatch.setattr(stage_e,'load_patch_driven_candidates',lambda *a,**k:[candidate])
    monkeypatch.setattr(stage_e,'triage_candidate_with_s_star',lambda *a,**k:{
        'verdict':'likely_tp','triage_role':'internal_s_star_triage_only',
        'mechanism':'specific line'})
    monkeypatch.setattr(stage_e,'confirm_dynamic_aligned',lambda *a,**k:{
        'final_verdict':'confirmed_same_root_cause_dynamic','dynamic_status':'confirmed',
        'confirmed_real_defect':True,'confirmed_same_root_cause':True,
        'matched_alert_lines':[10],'orig_crash_line':10})
    client=SimpleNamespace(calls=1,spent=.01)
    report=stage_e.run_patch_driven_verify(tmp_path/'unused',tmp_path/'out',client,source_root=tmp_path,dynamic=True)
    assert report['internal_s_star_triage_distribution']['not_ground_truth'] is True
    assert report['dynamic_ground_truth_summary']['confirmed_same_root_cause']==1
    entries=json.loads((tmp_path/'out/verified_findings.sarif').read_text())['runs'][0]['results']
    by_line={r['locations'][0]['physicalLocation']['region']['startLine']:r for r in entries}
    assert by_line[10]['level']=='error' and by_line[10]['properties']['matched_dynamic_line']==10
    assert by_line[25]['level']=='warning' and by_line[25]['properties']['matched_dynamic_line'] is None
    assert all(r['properties']['confirmed_real_defect'] for r in entries)
    cases=[candidate,{**candidate,'path':'src/b.c'}]
    monkeypatch.setattr(stage_e,'load_patch_driven_candidates',lambda *a,**k:cases)
    calls=[]
    def budget_triage(*a,**k):
        calls.append(1)
        if len(calls)==2: raise BudgetCapReached('budget')
        return {'verdict':'likely_tp','triage_role':'internal_s_star_triage_only','mechanism':'specific line'}
    monkeypatch.setattr(stage_e,'triage_candidate_with_s_star',budget_triage)
    stopped=stage_e.run_patch_driven_verify(tmp_path/'unused',tmp_path/'budget',client,source_root=tmp_path)
    assert stopped['status']=='budget_exhausted' and stopped['results'][0]['triage']['verdict']=='likely_tp'
    assert stopped['results'][1]['final_verdict']=='skipped_budget'


def test_stage_e_track_b_sampling_and_full_denominator_precision_intervals():
    from varyroot_v2.stage_e.patch_driven import select_track_b_audit_sample, summarize_independent_evaluation
    items=[{'pack_key':'large','path':f'src/{i:03d}.c','sl':i,'function':'f'} for i in range(31)]
    items += [{'pack_key':'small','path':f'src/s{i}.c','sl':i,'function':'g'} for i in range(3)]
    first=select_track_b_audit_sample(items)
    second=select_track_b_audit_sample(list(reversed(items)))
    assert first==second and first['sampled_count']==33 and first['total_alerts']==34
    assert first['by_pack']['large']=={'total':31,'sampled':30,'exhaustive':False}
    assert first['by_pack']['small']=={'total':3,'sampled':3,'exhaustive':True}
    records=[{'real_defect_verdict':'confirmed_true_positive','same_root_cause_verdict':'confirmed_true_positive'},
             {'real_defect_verdict':'confirmed_true_positive','same_root_cause_verdict':'confirmed_false_positive'},
             {'real_defect_verdict':'confirmed_false_positive','same_root_cause_verdict':'confirmed_false_positive'},
             {'real_defect_verdict':'inconclusive','same_root_cause_verdict':'inconclusive'}]
    summary=summarize_independent_evaluation(records)
    assert summary['real_defect']=={'total':4,'tp':2,'fp':1,'inconclusive':1,'decided':3,
        'ground_truth_coverage':.75,'conditional_precision':2/3,
        'full_denominator_precision_interval':[.5,.75]}
    assert summary['same_root_cause']['full_denominator_precision_interval']==[.25,.5]
    with pytest.raises(ValueError,match='inconsistent_ground_truth_verdict'):
        summarize_independent_evaluation([{'real_defect_verdict':'confirmed_false_positive',
            'same_root_cause_verdict':'confirmed_true_positive'}])


def test_route2_end_to_end_stops_when_stage_b_is_provisional_and_scans_when_calibrated(tmp_path,monkeypatch):
    from varyroot_v2 import route2_pipeline as route
    class Client:
        def __init__(self,*args): self.calls=0; self.spent=0.0
    args=(tmp_path/'seed',tmp_path/'out','unused')
    with pytest.raises(ValueError,match='provisional_ablation_requires_ablation_mode'):
        route.run_route2_end_to_end(*args,allow_provisional_ablation=True,client_factory=Client)
    with pytest.raises(ValueError,match='require_at_most_one_scan_target'):
        route.run_route2_end_to_end(*args,db='db',source_root='src',client_factory=Client)
    with pytest.raises(ValueError,match='build_cmd_requires_source_root'):
        route.run_route2_end_to_end(*args,db='db',build_cmd='make',client_factory=Client)
    monkeypatch.setattr(route.stage_a,'run_patch_driven',lambda *a,**k:{'status':'ready_for_stage_b'})
    monkeypatch.setattr(route.stage_b,'run_patch_driven',lambda *a,**k:{'inference_status':'provisional_survivor'})
    stage_c_calls=[]
    def stage_c(*args,**kwargs):
        stage_c_calls.append(1)
        return {'status':'ready_to_freeze','pack_dir':'unused'}
    monkeypatch.setattr(route.stage_c,'run_patch_driven',stage_c)
    stopped=route.run_route2_end_to_end(*args,client_factory=Client)
    assert stopped['status']=='stopped' and stopped['stopped_at']=='stage_b'
    assert stopped['stages']['stage_b']['status']=='provisional_survivor' and not stage_c_calls
    monkeypatch.setattr(route.stage_b,'run_patch_driven',lambda *a,**k:{'inference_status':'calibrated'})
    key='patch-real-key'
    def stage_c_ready(source,out,client,**kwargs):
        path=Path(out)/'frozen_pack'; path.mkdir(parents=True)
        (path/'pack.json').write_text(json.dumps({'pack_key':key,'language':'c','std':'c11'}))
        return {'status':'ready_to_freeze','pack_dir':str(path)}
    monkeypatch.setattr(route.stage_c,'run_patch_driven',stage_c_ready)
    observed=[]
    def scan(packs_dir,db,out,**kwargs):
        observed.append((Path(packs_dir).name,kwargs['pack_key'],kwargs['language']))
        return {'packs':{key:{}}}
    monkeypatch.setattr(route.stage_d,'run',scan)
    monkeypatch.setattr(route,'write_scan_reports',lambda *a,**k:{
        'total_findings':1,'by_family':{key:1}})
    complete=route.run_route2_end_to_end(tmp_path/'seed',tmp_path/'complete','unused',
                                         db=tmp_path/'db',client_factory=Client)
    assert complete['status']=='complete' and observed==[('stage-c',key,'c')]
    assert complete['scan']['total_findings']==1
    assert (tmp_path/'complete/pipeline_report.json').is_file()


def test_cli_route2_subcommands_return_nonzero_exit_code_on_failure(monkeypatch,tmp_path,capsys):
    from varyroot_v2 import __main__ as cli
    from varyroot_v2.stage_a import patch_driven as a
    from varyroot_v2.stage_b import patch_driven as b
    from varyroot_v2.stage_c import patch_driven as c
    from varyroot_v2.stage_e import patch_driven as e
    from varyroot_v2 import route2_pipeline as route
    class Client:
        def __init__(self,*args): self.calls=0; self.spent=0.0
    monkeypatch.setattr(cli,'Client',Client)
    options=[
        ('route2-stage-a',['--seed','x'],a,'run_patch_driven','status','failed','ready_for_stage_b'),
        ('route2-stage-b',['--seed-bundle','x'],b,'run_patch_driven','inference_status','provisional_survivor','calibrated'),
        ('route2-stage-c',['--calibration-bundle','x'],c,'run_patch_driven','status','synth_failed','ready_to_freeze'),
        ('route2-verify',['--findings','x','--source-root','x'],e,'run_patch_driven_verify','status','budget_exhausted','complete'),
        ('route2-run',['--seed','x'],route,'run_route2_end_to_end','status','stopped','complete')]
    for command,extra,module,attribute,key,bad,good in options:
        args=['varyroot_v2',command,*extra,'--out',str(tmp_path/command),'--key-path','unused']
        monkeypatch.setattr(sys,'argv',args)
        monkeypatch.setattr(module,attribute,lambda *a,key=key,bad=bad,**k:{key:bad,'total_candidates':0,'outputs':{}})
        with pytest.raises(SystemExit) as caught: cli.main()
        assert caught.value.code==1
        assert json.loads(capsys.readouterr().out)['status']==bad
        monkeypatch.setattr(module,attribute,lambda *a,key=key,good=good,**k:{key:good,'total_candidates':0,'outputs':{}})
        cli.main()
        assert json.loads(capsys.readouterr().out)['status']==good


@pytest.mark.linux_toolchain
def test_real_stage_d_scans_route2_zero_role_frozen_pack_and_generates_reports(tmp_path):
    from varyroot_v2.core.codeql import create_database
    from varyroot_v2.stage_c.patch_driven import render_patch_driven_scaffold, freeze_patch_driven_pack
    from varyroot_v2.stage_d.pipeline import run as scan
    from varyroot_v2.report import write_scan_reports
    source=tmp_path/'source'; source.mkdir()
    (source/'a.c').write_text('int target(int *p) {\n  return *p;\n}\n')
    db=create_database(source,['a.c'],tmp_path/'db',language='c',std='c11')
    scaffold=render_patch_driven_scaffold(tmp_path/'scaffold',{'contract_roles':[]},stem='p1234')
    qll='''import cpp
predicate site(Expr source, Expr sink, string slot) {
  sink instanceof PointerDereferenceExpr and
  source = sink.(PointerDereferenceExpr).getOperand() and
  slot = "direct_root_cause"
}
predicate alert(Expr source, Expr sink) { site(source,sink,_) }
predicate gap(Expr source, Expr sink) { none() }
'''
    context={'bundle':{'seed_id':'seed1','native_fault_property':'null_deref'},
             'calibration_bundle_sha256':'a'*64,'clean_background_manifest_sha256':'b'*64,
             's_star':{'winner_sha256':'c'*64}}
    pack=freeze_patch_driven_pack(tmp_path/'packs/frozen_pack',context,scaffold,None,qll,
        pack_key='patch-p1234-seed1',pack_mode='qstar_only')
    report=scan(tmp_path/'packs',db,tmp_path/'scan',pack_key=pack['pack_key'],language='c')
    findings=write_scan_reports(report,tmp_path/'scan',packs_dir=tmp_path/'packs',source_root=source)
    assert report['status']=='complete' and findings['total_findings']>=1
    assert findings['findings'][0]['family'] is None
    assert (tmp_path/'scan/findings.sarif').is_file()
    assert (tmp_path/'scan/summary.md').is_file()


def test_route2_pipeline_records_stopped_report_on_llm_transport_error(tmp_path,monkeypatch):
    from varyroot_v2 import route2_pipeline as route
    class Client:
        def __init__(self,*args): self.calls=2; self.spent=.01
    def fail(*args,**kwargs): raise RuntimeError('llm_transport_URLError')
    monkeypatch.setattr(route.stage_a,'run_patch_driven',fail)
    out=tmp_path/'out'
    result=route.run_route2_end_to_end(tmp_path/'seed',out,'unused',client_factory=Client)
    assert result['status']=='stopped' and result['stopped_at']=='stage_a'
    assert result['diagnostic']=='llm_transport_URLError'
    assert result['stages']['stage_a']['status']=='error'
    assert result['total_llm_calls']==2 and result['total_usd']==.01
    assert json.loads((out/'pipeline_report.json').read_text())==result


def _route2_calibration(tmp_path,monkeypatch):
    from test_route2_stage_a_b import bundle, ScriptedClient, _wave1_witness, fake_verification
    from varyroot_v2.stage_b import patch_driven as stage_b
    monkeypatch.setattr(stage_b,'verify_counterfactual_witness',
        lambda source,**kw:fake_verification('negative' if 'if (!p) return -1;' in source else 'positive'))
    seed=bundle(tmp_path/'input')
    stage_b.run_patch_driven(seed,tmp_path/'calibration',ScriptedClient(batches=[
        [_wave1_witness('w_elim',marker=1)],
        [_wave1_witness('w_stress_pos',marker=2),_wave1_witness('w_stress_neg',guard=True,marker=3)]]),
        max_elim_rounds=1,max_stress_rounds=1,max_revisions=0)
    return tmp_path/'calibration/calibration_bundle.json'


def _route2_candidate(pack_key='pack-a',seed_id='null_seed'):
    return {'pack_key':pack_key,'rule_group':pack_key,'seed_id':seed_id,
        'native_fault_property':'null_deref','language':'c','std':'c11',
        'path':'src/a.c','function':'target','alert_lines':[2],
        'alerts':[{**_row(2),'pack_key':pack_key}],
        'annotated_excerpt':'2 | return *p;','excerpt_start_line':1,'excerpt_end_line':3}


def test_route2_verify_binds_real_s_star_from_bare_and_explicit_calibration_paths(tmp_path,monkeypatch):
    from varyroot_v2.stage_e import patch_driven as stage_e
    path=_route2_calibration(tmp_path,monkeypatch)
    star=json.loads(path.read_text())['static_proofs_and_split']['s_star']
    monkeypatch.setattr(stage_e,'load_patch_driven_candidates',lambda *a,**k:[_route2_candidate()])
    seen=[]
    def triage(candidate,client,*,s_star):
        seen.append(s_star); return {'verdict':'likely_fp','mechanism':'checked'}
    monkeypatch.setattr(stage_e,'triage_candidate_with_s_star',triage)
    client=SimpleNamespace(calls=0,spent=0.0)
    for tag,entry in (('bare',str(path)),('explicit','pack-a='+str(path))):
        out=tmp_path/tag
        result=stage_e.run_patch_driven_verify('unused',out,client,source_root=tmp_path,
                                                calibration_bundles=[entry])
        row=json.loads((out/'verified_findings.json').read_text())['results'][0]
        assert row['s_star_bound'] is True and row['s_star_winner_sha256']==star['winner_sha256']
        assert seen[-1]['scope']==star['scope'] and seen[-1]['clauses']==star['clauses']
        assert result['status']=='complete'


def test_route2_verify_fails_closed_before_output_or_llm_for_missing_and_empty_s_star(tmp_path,monkeypatch):
    from varyroot_v2.stage_e import patch_driven as stage_e
    path=_route2_calibration(tmp_path,monkeypatch)
    monkeypatch.setattr(stage_e,'load_patch_driven_candidates',lambda *a,**k:[_route2_candidate()])
    client=SimpleNamespace(calls=0,spent=0.0)
    monkeypatch.setattr(stage_e,'triage_candidate_with_s_star',lambda *a,**k:pytest.fail('LLM reached'))
    out=tmp_path/'missing'
    with pytest.raises(ValueError,match='missing_s_star_for_pack:pack-a'):
        stage_e.run_patch_driven_verify('unused',out,client,source_root=tmp_path,s_star_by_pack={})
    assert not out.exists() and client.calls==0
    data=json.loads(path.read_text()); data['static_proofs_and_split']['s_star']['scope']='   '
    path.write_text(json.dumps(data))
    out=tmp_path/'empty'
    with pytest.raises(ValueError,match='missing_or_empty_s_star'):
        stage_e.run_patch_driven_verify('unused',out,client,source_root=tmp_path,calibration_bundles=[str(path)])
    assert not out.exists() and client.calls==0
    with pytest.raises(ValueError,match='missing_or_empty_s_star'):
        stage_e._validate_s_star(None)


def test_route2_verify_cli_passes_calibration_bundle_and_subprocess_rejects_mismatch(tmp_path,monkeypatch,capsys):
    import subprocess
    from varyroot_v2 import __main__ as cli
    from varyroot_v2.stage_e import patch_driven as stage_e
    path=_route2_calibration(tmp_path,monkeypatch)
    seen=[]
    class Client:
        def __init__(self,*args): self.calls=0; self.spent=0.0
    monkeypatch.setattr(cli,'Client',Client)
    monkeypatch.setattr(stage_e,'run_patch_driven_verify',lambda *a,**k:(seen.append(k.get('calibration_bundles')) or
        {'status':'complete','total_candidates':0,'outputs':{}}))
    monkeypatch.setattr(sys,'argv',['varyroot_v2','route2-verify','--findings','unused',
        '--source-root',str(tmp_path),'--out',str(tmp_path/'cli'),'--key-path','unused',
        '--calibration-bundle',str(path)])
    cli.main(); capsys.readouterr()
    assert seen==[[str(path)]]
    source=tmp_path/'source/src'; source.mkdir(parents=True)
    (source/'a.c').write_text('int target(int *p) {\n return *p;\n}\n')
    findings=tmp_path/'findings.json'
    findings.write_text(json.dumps({'findings':[{**_row(2),'pack_key':'pack-a','seed_id':'other'}]}))
    process=subprocess.run([sys.executable,'-m','varyroot_v2','route2-verify',
        '--findings',str(findings),'--source-root',str(tmp_path/'source'),
        '--out',str(tmp_path/'subprocess'),'--key-path','unused',
        '--calibration-bundle',str(path)],capture_output=True,text=True)
    assert process.returncode!=0 and 'calibration_bundle_pack_key_mismatch' in process.stderr
    assert not (tmp_path/'subprocess').exists()


def test_wave1b_report_and_bundle_provenance_match_or_fail_before_output(tmp_path,monkeypatch):
    from varyroot_v2.report import write_scan_reports
    from varyroot_v2.stage_e import patch_driven as stage_e
    bundle_path=_route2_calibration(tmp_path,monkeypatch)
    raw=bundle_path.read_bytes()
    bundle_sha=hashlib.sha256(raw).hexdigest()
    star=json.loads(raw)['static_proofs_and_split']['s_star']
    key='pack-a'
    source_root=tmp_path/'source'; (source_root/'src').mkdir(parents=True)
    (source_root/'src/a.c').write_text('int target(int *p) {\n return *p;\n}\n')
    scan=tmp_path/'scan'; _write_csv(scan/key/'qstar.csv',[_row(2)])
    packs=tmp_path/'packs'; (packs/'frozen_pack').mkdir(parents=True)
    (packs/'frozen_pack/pack.json').write_text(json.dumps({'pack_key':key,'family':None,
        'mode':'patch_driven','seed_id':'null_seed','native_fault_property':'null_deref',
        'language':'c','std':'c11','calibration_bundle_sha256':bundle_sha,
        's_star_winner_sha256':star['winner_sha256']}))
    payload=write_scan_reports(_stage_report(key),scan,packs_dir=packs)
    finding=payload['findings'][0]
    assert finding['calibration_bundle_sha256']==bundle_sha
    assert finding['s_star_winner_sha256']==star['winner_sha256']
    assert json.loads((scan/'findings.json').read_text())['findings'][0]==finding
    monkeypatch.setattr(stage_e,'triage_candidate_with_s_star',lambda *a,**k:{'verdict':'likely_fp','mechanism':'reviewed'})
    client=SimpleNamespace(calls=0,spent=0.0)
    valid=stage_e.run_patch_driven_verify(scan/'findings.json',tmp_path/'valid',client,
        source_root=source_root,calibration_bundles=[str(bundle_path)])
    item=valid['results'][0]
    assert item['s_star_provenance_status']=='bundle_and_winner_verified'
    assert item['calibration_bundle_sha256']==bundle_sha
    changed=tmp_path/'changed.json'; changed.write_bytes(raw+b'\n')
    for tag,entry in (('bare',str(changed)),('explicit',key+'='+str(changed))):
        out=tmp_path/tag
        with pytest.raises(ValueError,match='calibration_bundle_provenance_mismatch'):
            stage_e.run_patch_driven_verify(scan/'findings.json',out,client,source_root=source_root,
                calibration_bundles=[entry])
        assert not out.exists() and client.calls==0
    mismatched=json.loads((scan/'findings.json').read_text())
    mismatched['findings'][0]['s_star_winner_sha256']='f'*64
    winner_findings=tmp_path/'winner_findings.json'; winner_findings.write_text(json.dumps(mismatched))
    for tag,entry in (('winner_bare',str(bundle_path)),('winner_explicit',key+'='+str(bundle_path))):
        out=tmp_path/tag
        with pytest.raises(ValueError,match='calibration_bundle_provenance_mismatch'):
            stage_e.run_patch_driven_verify(winner_findings,out,client,source_root=source_root,
                calibration_bundles=[entry])
        assert not out.exists() and client.calls==0


def test_wave1b_explicit_s_star_winner_and_mixed_alert_provenance(tmp_path,monkeypatch):
    from varyroot_v2.stage_e import patch_driven as stage_e
    candidate={**_route2_candidate(), 's_star_winner_sha256':'a'*64,
               'calibration_bundle_sha256':None}
    monkeypatch.setattr(stage_e,'load_patch_driven_candidates',lambda *a,**k:[candidate])
    monkeypatch.setattr(stage_e,'triage_candidate_with_s_star',lambda *a,**k:{'verdict':'likely_fp','mechanism':'reviewed'})
    client=SimpleNamespace(calls=0,spent=0.0)
    for tag,star in (('different',{'scope':'boundary','clauses':[{'clause_id':'c','text':'guard'}],
                                       'winner_sha256':'b'*64}),
                     ('missing',{'scope':'boundary','clauses':[{'clause_id':'c','text':'guard'}] })):
        out=tmp_path/tag
        with pytest.raises(ValueError,match='calibration_bundle_provenance_mismatch'):
            stage_e.run_patch_driven_verify('unused',out,client,source_root=tmp_path,
                s_star_by_pack={'pack-a':star})
        assert not out.exists() and client.calls==0
    star={'scope':'boundary','clauses':[{'clause_id':'c','text':'guard'}],
          'winner_sha256':'a'*64}
    result=stage_e.run_patch_driven_verify('unused',tmp_path/'match',client,source_root=tmp_path,
        s_star_by_pack={'pack-a':star})
    assert result['results'][0]['s_star_provenance_status']=='winner_only_verified'
    assert result['results'][0]['calibration_bundle_sha256'] is None
    monkeypatch.undo()
    source_root=tmp_path/'source'; (source_root/'src').mkdir(parents=True)
    (source_root/'src/a.c').write_text('int target(int *p) {\n return *p;\n}\n')
    for tag,values in (('missing',('a'*64,None)),('conflict',('a'*64,'b'*64))):
        rows=[{**_row(2),'pack_key':'pack-a','calibration_bundle_sha256':value}
              for value in values]
        findings=tmp_path/f'{tag}.json'; findings.write_text(json.dumps({'findings':rows}))
        with pytest.raises(ValueError,match='inconsistent_finding_provenance'):
            stage_e.load_patch_driven_candidates(findings,source_root=source_root)


def test_closure_stage_e_uses_calibration_observation_flags_and_explicit_override(tmp_path,monkeypatch):
    from varyroot_v2.stage_e import patch_driven as stage_e
    original=_route2_calibration(tmp_path,monkeypatch)
    data=json.loads(original.read_text())
    flags=['-fsanitize=address,undefined,unsigned-integer-overflow','-ftrivial-auto-var-init=pattern']
    data['observation_environment']={'sanitizer_flags':flags,'role':'observation_environment_only'}
    flagged=tmp_path/'flagged.json'; flagged.write_text(json.dumps(data))
    legacy_data=json.loads(original.read_text()); legacy_data.pop('observation_environment',None)
    legacy=tmp_path/'legacy.json'; legacy.write_text(json.dumps(legacy_data))
    monkeypatch.setattr(stage_e,'load_patch_driven_candidates',lambda *a,**k:[_route2_candidate()])
    monkeypatch.setattr(stage_e,'triage_candidate_with_s_star',lambda *a,**k:{'verdict':'likely_tp','mechanism':'x'})
    seen=[]
    def confirm(candidate,triage,client,**kwargs):
        seen.append(kwargs['sanitizer_flags'])
        return {'final_verdict':'unconfirmed_dynamic','dynamic_status':'not_reproduced',
                'confirmed_real_defect':False,'confirmed_same_root_cause':False,
                'matched_alert_lines':[],'orig_crash_line':None}
    monkeypatch.setattr(stage_e,'confirm_dynamic_aligned',confirm)
    client=SimpleNamespace(calls=0,spent=0.0)
    for tag,bundle_path,override in (('bound',flagged,None),('override',flagged,['-fsanitize=address']),
                                     ('legacy',legacy,None)):
        stage_e.run_patch_driven_verify('unused',tmp_path/tag,client,source_root=tmp_path,
            calibration_bundles=['pack-a='+str(bundle_path)],sanitizer_flags=override,dynamic=True)
    assert seen==[flags,['-fsanitize=address'],None]
    changed=json.loads(flagged.read_text())
    changed['observation_environment']['sanitizer_flags']=['-fsanitize=address']
    conflicting=tmp_path/'conflicting.json'; conflicting.write_text(json.dumps(changed))
    with pytest.raises(ValueError,match='calibration_bundle_pack_key_mismatch'):
        stage_e.load_s_star_by_pack(['pack-a='+str(flagged),'pack-a='+str(conflicting)],[_route2_candidate()])
