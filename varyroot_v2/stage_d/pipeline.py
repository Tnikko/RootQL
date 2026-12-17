"""Deterministic Stage D discovery, contract overlay, and paired evaluation."""
import csv
import hashlib
import json
import shutil
from collections import Counter
from pathlib import Path

from varyroot_v2.core.pack_verify import validate_csv_14col
from .contract_overlay import render_overlay
from .pack_loader import load_packs, safe_name
from .paired_eval import paired_eval
from .runner import (run_discovery, count_overlay_clauses, run_pack_queries,
                     run_baseline_query)


def _alert_stats(path):
    with Path(path).open(newline="") as stream:
        alerts=[row for row in csv.DictReader(stream) if row["kind"]=="alert"]
    return {"alert_count":len(alerts),
            "alerts_by_slot":dict(sorted(Counter(row["slot"] for row in alerts).items()))}


def run(packs_dir, db, out, *, pack_key=None, use_overlay=True, timeout=900,
        baseline_csv=None, baseline_pack_dir=None, baseline_query=None,
        baseline_contract_file=None, language=None):
    if (baseline_csv is not None and baseline_pack_dir is not None
        or baseline_pack_dir is None and (baseline_query is not None or baseline_contract_file is not None)
        or baseline_pack_dir is not None and baseline_query is None):
        raise ValueError("invalid_baseline_arguments")
    if pack_key is not None:
        safe_name(pack_key,pack_key=True)
    if baseline_query is not None:
        safe_name(baseline_query,query=True)
    if baseline_contract_file is not None:
        safe_name(baseline_contract_file)
    packs_dir=Path(packs_dir)
    if not packs_dir.is_dir() or packs_dir.is_symlink():
        raise ValueError("empty_pack_set")
    packs=load_packs(packs_dir)
    if not packs:
        raise ValueError("empty_pack_set")
    selected=[]
    for pack in packs:
        key=safe_name(pack.get("pack_key",pack["path"].name),pack_key=True)
        if pack_key is not None and key!=pack_key:
            continue
        if pack_key is None and language is not None and pack.get("language","c") != language:
            continue
        mode=pack.get("pack_mode","paired")
        labels={"paired":("q0","qstar"),"q0_only":("q0",),
                "qstar_only":("qstar",)}[mode]
        for label in labels:
            name=safe_name(pack[label+"_query"],query=True)
            if not (pack["path"]/name).is_file():
                raise ValueError("missing_pack_query")
        selected.append((key,pack))
    if not selected or (baseline_csv is not None or baseline_pack_dir is not None) and len(packs)>1 and pack_key is None:
        raise ValueError("ambiguous_or_missing_pack_key")
    if (baseline_csv is not None or baseline_pack_dir is not None) and any(
            pack.get("pack_mode","paired")!="paired" for _,pack in selected):
        raise ValueError("baseline_requires_paired_pack")
    if baseline_csv is not None:
        validate_csv_14col(baseline_csv)
    db=Path(db)
    meta=db/"codeql-database.yml"
    before=hashlib.sha256(meta.read_bytes()).hexdigest()
    out=Path(out)
    out.mkdir(parents=True,exist_ok=True)
    report_path=out/"stage_d_report.json"
    report_path.unlink(missing_ok=True)
    try:
        if use_overlay:
            receipt,rows,kinds=run_discovery(db,out/"discovery.csv",timeout=timeout)
            discovery={"status":"complete","rows":rows,"kind_counts":kinds,"receipt":receipt}
        else:
            discovery={"status":"skipped_no_overlay"}
        report={"status":"complete","discovery":discovery,"packs":{}}
        for key,pack in selected:
            cell=out/key
            cell.mkdir(parents=True,exist_ok=True)
            contract=(render_overlay(pack,out/"discovery.csv") if use_overlay else
                      (pack["path"]/pack["contract_file"]).read_text())
            (cell/"rendered_contract.qll").write_text(contract)
            clauses=count_overlay_clauses(contract,pack["contract_signatures"])
            q0,qstar,counts=run_pack_queries(pack,db,contract,cell,timeout=timeout)
            mode=pack.get("pack_mode","paired")
            item={"pack_mode":mode,"overlay_clause_counts":clauses,
                  "q0":({"receipt":q0,"row_counts":counts["q0"],**_alert_stats(cell/"q0.csv")}
                        if q0 is not None else None),
                  "qstar":({"receipt":qstar,"row_counts":counts["qstar"],**_alert_stats(cell/"qstar.csv")}
                           if qstar is not None else None)}
            baseline_path=None
            if baseline_csv is not None:
                baseline_path=cell/"baseline.csv"
                shutil.copy2(baseline_csv,baseline_path)
                item["baseline"]=_alert_stats(baseline_path)
                item["baseline_evidence_tier"]="external_csv_reference_only"
            elif baseline_pack_dir is not None:
                baseline_path=cell/"baseline.csv"
                baseline_receipt,baseline_counts,tier=run_baseline_query(
                    baseline_pack_dir,baseline_query,db,baseline_path,pack=pack,
                    baseline_contract_file=baseline_contract_file,contract_text=contract,
                    use_overlay=use_overlay,timeout=timeout)
                item["baseline"]={"receipt":baseline_receipt,"row_counts":baseline_counts,
                                  **_alert_stats(baseline_path)}
                item["baseline_evidence_tier"]=tier
            if mode=="paired":
                paired=paired_eval(pack,cell/"q0.csv",cell/"qstar.csv",baseline_path)
                (cell/"paired_eval.json").write_text(json.dumps(paired,sort_keys=True,indent=2)+"\n")
                item["paired_eval_summary"]=paired["summary"]
                if baseline_path is not None:
                    item["baseline_span_comparison"]=paired["baseline_span_comparison"]
            else:
                item["paired_eval_summary"]=None
            report["packs"][key]=item
    finally:
        try:
            unchanged=meta.is_file() and hashlib.sha256(meta.read_bytes()).hexdigest()==before
        except OSError:
            unchanged=False
        if not unchanged:
            raise RuntimeError("original_database_metadata_changed")
    report_path.write_text(json.dumps(report,sort_keys=True,indent=2)+"\n")
    return report
