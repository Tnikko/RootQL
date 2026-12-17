"""Top-level Stage A-D orchestration and zero-LLM scanning."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from .core.codeql import create_project_database
from .core.config import PACKS_DIR, TMP_ROOT
from .core.families import get_family
from .core.llm import BudgetCapReached, Client
from .report import write_scan_reports
from .stage_a import pipeline as stage_a
from .stage_b import pipeline as stage_b
from .stage_c import pipeline as stage_c
from .stage_d import pipeline as stage_d


def run_scan(out, *, db=None, source_root=None, build_cmd=None, language="c",
             std="c11", packs_dir=None, pack_key=None, use_overlay=True, timeout=900):
    if (db is None)==(source_root is None):
        raise ValueError("require_exactly_one_target")
    if db is not None and build_cmd is not None:
        raise ValueError("build_cmd_requires_source_root")
    packs_dir=Path(packs_dir) if packs_dir is not None else PACKS_DIR
    out=Path(out)
    if source_root is not None:
        TMP_ROOT.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=TMP_ROOT) as directory:
            temp_db=Path(directory)/"db"
            create_project_database(source_root,temp_db,build_cmd=build_cmd,
                                    language=language,std=std,timeout=timeout)
            stage_report=stage_d.run(packs_dir,temp_db,out,pack_key=pack_key,
                                     use_overlay=use_overlay,timeout=timeout,language=language)
    else:
        stage_report=stage_d.run(packs_dir,db,out,pack_key=pack_key,
                                 use_overlay=use_overlay,timeout=timeout,language=language)
    findings=write_scan_reports(stage_report,out,packs_dir=packs_dir,source_root=source_root)
    return {"status":"complete","target_mode":"source" if source_root is not None else "db",
            "packs_scanned":len(stage_report["packs"]),
            "total_findings":findings["total_findings"],"by_family":findings["by_family"],
            "outputs":{"stage_d_report":str(out/"stage_d_report.json"),
                       "findings_json":str(out/"findings.json"),
                       "findings_sarif":str(out/"findings.sarif"),
                       "summary_md":str(out/"summary.md")}}


def run_end_to_end(seed_dir, out, key_path, *, holdout_dir=None, max_usd=1.80,
                   stage_a_max_tokens=16384, stage_b_max_rounds=8,
                   stage_b_max_tokens=24576, min_pos_axes=None, min_neg_axes=None,
                   stage_c_max_rounds=8, stage_c_max_tokens=65536, db=None,
                   source_root=None, build_cmd=None, use_overlay=True,
                   timeout=900, client_factory=Client, holdout_ledger_dir=None):
    if db is not None and source_root is not None:
        raise ValueError("require_at_most_one_scan_target")
    if db is not None and build_cmd is not None:
        raise ValueError("build_cmd_requires_source_root")
    out=Path(out)
    out.mkdir(parents=True,exist_ok=True)
    family=json.loads((Path(seed_dir)/"seed.json").read_text())["family"]
    profile=get_family(family)
    if min_pos_axes is None:
        min_pos_axes=min(4,len(profile.pos_axis_catalog))
    if min_neg_axes is None:
        min_neg_axes=min(5,len(profile.neg_axis_catalog))
    stages={}
    total_calls=0
    total_spent=0.0
    stopped_at=None
    diagnostic=""
    steps=[
        ("stage_a",stage_a.run,seed_dir,"ready_for_stage_b",
         {"max_tokens":stage_a_max_tokens}),
        ("stage_b",stage_b.run,out/"stage-a"/"seed_bundle.json","calibrated",
         {"max_rounds":stage_b_max_rounds,"max_tokens":stage_b_max_tokens,
          "min_pos_axes":min_pos_axes,"min_neg_axes":min_neg_axes}),
        ("stage_c",stage_c.run,out/"stage-b"/"calibration_bundle.json","frozen",
         {"holdout_dir":holdout_dir,"max_rounds":stage_c_max_rounds,
          "max_tokens":stage_c_max_tokens,
          **({"holdout_ledger_dir":holdout_ledger_dir} if holdout_ledger_dir is not None else {})}),
    ]
    for name,runner,stage_input,expected,options in steps:
        stage_out=out/name.replace("_","-")
        client=client_factory(key_path,max(0.0,max_usd-total_spent),stage_out/"llm-ledger.json")
        stages[name]={"out":str(stage_out)}
        try:
            result=runner(stage_input,stage_out,client,**options)
        except (BudgetCapReached,ValueError) as exc:
            stopped_at=name
            diagnostic=str(exc)
            stages[name].update({"status":"error","diagnostic":diagnostic})
        else:
            stages[name].update({"status":result["status"],
                                 "diagnostic":result.get("diagnostic","")})
            if result["status"]!=expected:
                stopped_at=name
                diagnostic=result.get("diagnostic",result["status"])
        finally:
            total_calls+=client.calls
            total_spent+=client.spent
            stages[name]["llm_calls"]=client.calls
            stages[name]["usd"]=client.spent
        if stopped_at is not None:
            report={"status":"stopped","stopped_at":stopped_at,
                    "diagnostic":diagnostic,"stages":stages,
                    "total_llm_calls":total_calls,"total_usd":total_spent}
            (out/"pipeline_report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
            return report
    report={"status":"complete","stages":stages,
            "total_llm_calls":total_calls,"total_usd":total_spent}
    if db is not None or source_root is not None:
        pack_dir=Path(result["pack_dir"])
        report["scan"]=run_scan(out/"scan",db=db,source_root=source_root,
                                build_cmd=build_cmd,language=profile.language,
                                std=profile.std,packs_dir=pack_dir.parent,
                                pack_key=pack_dir.name,use_overlay=use_overlay,
                                timeout=timeout)
    (out/"pipeline_report.json").write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    return report
