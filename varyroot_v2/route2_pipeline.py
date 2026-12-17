"""Top-level orchestration for patch-driven analysis and optional scanning."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .core.codeql import create_project_database
from .core.config import TMP_ROOT
from .core.llm import BudgetCapReached, Client
from .report import write_scan_reports
from .stage_a import patch_driven as stage_a
from .stage_b import patch_driven as stage_b
from .stage_c import patch_driven as stage_c
from .stage_d import pipeline as stage_d


def run_route2_end_to_end(seed_dir,out,key_path,*,max_usd=1.80,
                          stage_a_max_tokens=16384,stage_b_max_elim_rounds=4,
                          stage_b_max_stress_rounds=2,stage_b_max_tokens=16384,
                          stage_c_max_rounds=6,stage_c_max_tokens=65536,
                          ablation_mode='full',allow_provisional_ablation=False,
                          db=None,source_root=None,build_cmd=None,use_overlay=True,
                          timeout=900,client_factory=Client):
    if db is not None and source_root is not None:
        raise ValueError('require_at_most_one_scan_target')
    if db is not None and build_cmd is not None:
        raise ValueError('build_cmd_requires_source_root')
    if allow_provisional_ablation and ablation_mode=='full':
        raise ValueError('provisional_ablation_requires_ablation_mode')
    out=Path(out); out.mkdir(parents=True,exist_ok=True)
    stages={}; calls=0; spent=0.0
    steps=(('stage_a',stage_a.run_patch_driven,seed_dir,
            {'max_tokens':stage_a_max_tokens}),
           ('stage_b',stage_b.run_patch_driven,out/'stage-a'/'seed_bundle.json',
            {'max_elim_rounds':stage_b_max_elim_rounds,
             'max_stress_rounds':stage_b_max_stress_rounds,'max_tokens':stage_b_max_tokens}),
           ('stage_c',stage_c.run_patch_driven,out/'stage-b'/'calibration_bundle.json',
            {'max_rounds':stage_c_max_rounds,'max_tokens':stage_c_max_tokens,
             'ablation_mode':ablation_mode,'allow_provisional_ablation':allow_provisional_ablation}))
    def finish(status,stopped_at=None,diagnostic='',scan=None):
        report={'status':status,'stopped_at':stopped_at,'diagnostic':diagnostic,
                'stages':stages,'total_llm_calls':calls,'total_usd':spent}
        if scan is not None: report['scan']=scan
        (out/'pipeline_report.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
        return report
    for name,runner,stage_input,options in steps:
        stage_out=out/name.replace('_','-')
        client=client_factory(key_path,max(0.0,max_usd-spent),stage_out/'llm-ledger.json')
        try:
            result=runner(stage_input,stage_out,client,**options)
        except (BudgetCapReached,ValueError) as exc:
            stages[name]={'status':'error','out':str(stage_out),'diagnostic':str(exc)}
            calls+=getattr(client,'calls',0); spent+=getattr(client,'spent',0.0)
            return finish('stopped',name,str(exc))
        except RuntimeError as exc:
            if not str(exc).startswith('llm_transport_'): raise
            stages[name]={'status':'error','out':str(stage_out),'diagnostic':str(exc)}
            calls+=getattr(client,'calls',0); spent+=getattr(client,'spent',0.0)
            return finish('stopped',name,str(exc))
        calls+=getattr(client,'calls',0); spent+=getattr(client,'spent',0.0)
        status=result['status'] if name!='stage_b' else result['inference_status']
        stages[name]={'status':status,'out':str(stage_out),'llm_calls':getattr(client,'calls',0),
                      'usd':getattr(client,'spent',0.0),'diagnostic':result.get('diagnostic','')}
        expected=({'ready_for_stage_b'} if name=='stage_a' else
                  {'calibrated','provisional_survivor'} if name=='stage_b' and allow_provisional_ablation else
                  {'calibrated'} if name=='stage_b' else {'ready_to_freeze'})
        if status not in expected or name=='stage_c' and not result.get('pack_dir'):
            return finish('stopped',name,result.get('diagnostic',status))
    if db is None and source_root is None:
        return finish('complete')
    pack_dir=Path(result['pack_dir'])
    meta=json.loads((pack_dir/'pack.json').read_text())
    pack_key=meta['pack_key']; language=meta['language']; std=meta['std']
    scan_out=out/'scan'
    if source_root is not None:
        TMP_ROOT.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=TMP_ROOT) as directory:
            target_db=create_project_database(source_root,Path(directory)/'db',build_cmd=build_cmd,
                                              language=language,std=std,timeout=timeout)
            stage_report=stage_d.run(pack_dir.parent,target_db,scan_out,pack_key=pack_key,
                                     use_overlay=use_overlay,timeout=timeout,language=language)
    else:
        stage_report=stage_d.run(pack_dir.parent,db,scan_out,pack_key=pack_key,
                                 use_overlay=use_overlay,timeout=timeout,language=language)
    findings=write_scan_reports(stage_report,scan_out,packs_dir=pack_dir.parent,source_root=source_root)
    return finish('complete',scan={'packs_scanned':len(stage_report['packs']),
        'total_findings':findings['total_findings'],'by_family':findings['by_family'],
        'outputs':{'stage_d_report':str(scan_out/'stage_d_report.json'),
                   'findings_json':str(scan_out/'findings.json'),
                   'findings_sarif':str(scan_out/'findings.sarif'),
                   'summary_md':str(scan_out/'summary.md')}})
