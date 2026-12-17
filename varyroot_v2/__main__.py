"""Command-line stage tools and unified run/scan commands."""
import argparse
import json
import sys
from .core.config import CODEQL_DIR, SANDBOX_IMAGE
from .core.llm import Client
from .pipeline import run_end_to_end, run_scan
from .stage_a.pipeline import run as run_stage_a
from .stage_a.fetch_seed import fetch_seed
from .stage_b.pipeline import run as run_stage_b
from .stage_c.pipeline import run as run_stage_c
from .stage_c.synthesizer import ALLOWED_ABLATION_MODES
from .stage_d.pipeline import run as run_stage_d
from .stage_e.pipeline import run as run_stage_e

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command",required=True)
    sub.add_parser("m0-check")
    fetch = sub.add_parser("fetch-seed")
    for flag in ("target-function","family","out"):
        fetch.add_argument("--"+flag,required=True)
    for flag in ("repo","git-dir","before-file","after-file","fix-commit","pre-commit","file","std","provenance-out"):
        fetch.add_argument("--"+flag)

    stage = sub.add_parser("stage-a")
    for flag in ("seed","out","key-path"):
        stage.add_argument("--"+flag,required=True)
    stage.add_argument("--max-tokens",type=int,default=16384)
    stage.add_argument("--max-usd",type=float,default=.10)
    calibrate = sub.add_parser("stage-b")
    for flag in ("seed-bundle","out","key-path"):
        calibrate.add_argument("--"+flag,required=True)
    calibrate.add_argument("--base-bundle")
    calibrate.add_argument("--max-rounds",type=int,default=4)
    calibrate.add_argument("--min-pos-axes",type=int,default=2)
    calibrate.add_argument("--min-neg-axes",type=int,default=2)
    calibrate.add_argument("--max-tokens",type=int,default=16384)
    calibrate.add_argument("--max-usd",type=float,default=.25)
    synth = sub.add_parser("stage-c")
    for flag in ("calibration-bundle","out","key-path"):
        synth.add_argument("--"+flag,required=True)
    synth.add_argument("--holdout-dir")
    synth.add_argument("--base-pack")
    synth.add_argument("--ablation-mode",choices=sorted(ALLOWED_ABLATION_MODES),default=None)
    synth.add_argument("--holdout-ledger-dir")
    synth.add_argument("--max-rounds",type=int,default=6)
    synth.add_argument("--max-tokens",type=int,default=65536)
    synth.add_argument("--max-usd",type=float,default=.60)
    evaluate = sub.add_parser("stage-d")
    for flag in ("packs-dir","db","out"):
        evaluate.add_argument("--"+flag,required=True)
    evaluate.add_argument("--pack-key")
    evaluate.add_argument("--no-overlay",action="store_true")
    evaluate.add_argument("--timeout",type=int,default=900)
    evaluate.add_argument("--baseline-csv")
    evaluate.add_argument("--baseline-pack-dir")
    evaluate.add_argument("--baseline-query")
    evaluate.add_argument("--baseline-contract-file")
    verify = sub.add_parser("verify")
    for flag in ("findings", "out", "key-path"):
        verify.add_argument("--" + flag, required=True)
    verify_source = verify.add_mutually_exclusive_group(required=True)
    verify_source.add_argument("--source-root")
    verify_source.add_argument("--db")
    verify.add_argument("--families")
    verify.add_argument("--include-tests", action="store_true")
    verify.add_argument("--max-candidates", type=int)
    verify.add_argument("--dynamic", action="store_true")
    verify.add_argument("--max-usd", type=float, default=.50)
    unified = sub.add_parser("run")
    for flag in ("seed","out","key-path"):
        unified.add_argument("--"+flag,required=True)
    unified.add_argument("--holdout-dir")
    unified.add_argument("--holdout-ledger-dir")
    unified.add_argument("--max-usd",type=float,default=1.80)
    unified.add_argument("--min-pos-axes",type=int)
    unified.add_argument("--min-neg-axes",type=int)
    unified.add_argument("--stage-b-max-rounds",type=int,default=8)
    unified.add_argument("--stage-c-max-rounds",type=int,default=8)
    unified.add_argument("--db")
    unified.add_argument("--source-root")
    unified.add_argument("--build-cmd")
    unified.add_argument("--no-overlay",action="store_true")
    unified.add_argument("--timeout",type=int,default=900)
    scan = sub.add_parser("scan")
    scan.add_argument("--out",required=True)
    target=scan.add_mutually_exclusive_group(required=True)
    target.add_argument("--db")
    target.add_argument("--source-root")
    scan.add_argument("--build-cmd")
    scan.add_argument("--language",default="c")
    scan.add_argument("--std",default="c11")
    scan.add_argument("--packs-dir")
    scan.add_argument("--pack-key")
    scan.add_argument("--no-overlay",action="store_true")
    scan.add_argument("--timeout",type=int,default=900)
    r2a=sub.add_parser("route2-stage-a")
    for flag in ("seed","out","key-path"):
        r2a.add_argument("--"+flag,required=True)
    r2a.add_argument("--max-tokens",type=int,default=16384)
    r2a.add_argument("--max-usd",type=float,default=.10)
    r2b=sub.add_parser("route2-stage-b")
    for flag in ("seed-bundle","out","key-path"):
        r2b.add_argument("--"+flag,required=True)
    r2b.add_argument("--max-elim-rounds",type=int,default=4)
    r2b.add_argument("--max-stress-rounds",type=int,default=2)
    r2b.add_argument("--max-tokens",type=int,default=16384)
    r2b.add_argument("--max-usd",type=float,default=.25)
    r2c=sub.add_parser("route2-stage-c")
    for flag in ("calibration-bundle","out","key-path"):
        r2c.add_argument("--"+flag,required=True)
    r2c.add_argument("--ablation-mode",choices=("full","budget_matched_q0","no_hypcal","no_wneg"),default="full")
    r2c.add_argument("--allow-provisional-ablation",action="store_true")
    r2c.add_argument("--max-rounds",type=int,default=6)
    r2c.add_argument("--max-tokens",type=int,default=65536)
    r2c.add_argument("--max-usd",type=float,default=.60)
    r2c.add_argument("--per-track-max-usd",type=float,default=None)
    r2v=sub.add_parser("route2-verify")
    for flag in ("findings","out","key-path"):
        r2v.add_argument("--"+flag,required=True)
    r2v_source=r2v.add_mutually_exclusive_group(required=True)
    r2v_source.add_argument("--source-root")
    r2v_source.add_argument("--db")
    r2v.add_argument("--calibration-bundle",action="append",default=None)
    r2v.add_argument("--language",default=None)
    r2v.add_argument("--std",default=None)
    r2v.add_argument("--max-candidates",type=int)
    r2v.add_argument("--dynamic",action="store_true")
    r2v.add_argument("--max-usd",type=float,default=.50)
    r2run=sub.add_parser("route2-run")
    for flag in ("seed","out","key-path"):
        r2run.add_argument("--"+flag,required=True)
    r2run.add_argument("--max-usd",type=float,default=1.80)
    r2run.add_argument("--ablation-mode",choices=("full","budget_matched_q0","no_hypcal","no_wneg"),default="full")
    r2run.add_argument("--allow-provisional-ablation",action="store_true")
    r2run.add_argument("--db")
    r2run.add_argument("--source-root")
    r2run.add_argument("--build-cmd")
    r2run.add_argument("--no-overlay",action="store_true")
    r2run.add_argument("--timeout",type=int,default=900)
    args = parser.parse_args()
    if args.command=="fetch-seed":
        print(json.dumps(fetch_seed(target_function=args.target_function,family=args.family,
            out=args.out,repo=args.repo,git_dir=args.git_dir,before_file=args.before_file,
            after_file=args.after_file,fix_commit=args.fix_commit,pre_commit=args.pre_commit,
            file=args.file,std=args.std,provenance_out=args.provenance_out)))
    elif args.command=="m0-check":
        print(json.dumps({"codeql_dir":str(CODEQL_DIR),"sandbox_image":SANDBOX_IMAGE}))
    elif args.command=="stage-a":
        client = Client(args.key_path,args.max_usd,args.out+"/llm-ledger.json")
        result = run_stage_a(args.seed,args.out,client,max_tokens=args.max_tokens)
        print(json.dumps({"status":result["status"],"calls":client.calls,"usd":client.spent}))
    elif args.command=="stage-b":
        client = Client(args.key_path,args.max_usd,args.out+"/llm-ledger.json")
        result = run_stage_b(args.seed_bundle,args.out,client,max_rounds=args.max_rounds,max_tokens=args.max_tokens,
                             min_pos_axes=args.min_pos_axes,min_neg_axes=args.min_neg_axes,
                             base_bundle=args.base_bundle)
        print(json.dumps({"status":result["status"],"calls":client.calls,"usd":client.spent}))
    elif args.command=="stage-c":
        client = Client(args.key_path,args.max_usd,args.out+"/llm-ledger.json")
        extra={}
        if args.ablation_mode is not None:
            extra["ablation_mode"]=args.ablation_mode
        if args.holdout_ledger_dir is not None:
            extra["holdout_ledger_dir"]=args.holdout_ledger_dir
        result = run_stage_c(args.calibration_bundle,args.out,client,
                             holdout_dir=args.holdout_dir,max_rounds=args.max_rounds,
                             max_tokens=args.max_tokens,base_pack=args.base_pack,**extra)
        print(json.dumps({"status":result["status"],"calls":client.calls,"usd":client.spent}))
    elif args.command=="stage-d":
        result=run_stage_d(args.packs_dir,args.db,args.out,pack_key=args.pack_key,
                           use_overlay=not args.no_overlay,timeout=args.timeout,
                           baseline_csv=args.baseline_csv,baseline_pack_dir=args.baseline_pack_dir,
                           baseline_query=args.baseline_query,
                           baseline_contract_file=args.baseline_contract_file)
        print(json.dumps({"status":result["status"],"packs":len(result["packs"])}))
    elif args.command=="verify":
        client = Client(args.key_path, args.max_usd, args.out + "/llm-ledger.json")
        result = run_stage_e(args.findings, args.out, client,
                             source_root=args.source_root, db_dir=args.db,
                             families=args.families.split(",") if args.families else None,
                             include_tests=args.include_tests,
                             max_candidates=args.max_candidates, dynamic=args.dynamic)
        print(json.dumps({"status": result["status"],
                          "total_candidates": result["total_candidates"],
                          "counts_by_verdict": result["counts_by_verdict"],
                          "calls": client.calls, "usd": client.spent,
                          "outputs": result["outputs"]}))
    elif args.command=="run":
        extra={"holdout_ledger_dir":args.holdout_ledger_dir} if args.holdout_ledger_dir is not None else {}
        result=run_end_to_end(args.seed,args.out,args.key_path,holdout_dir=args.holdout_dir,
                              max_usd=args.max_usd,min_pos_axes=args.min_pos_axes,
                              min_neg_axes=args.min_neg_axes,stage_b_max_rounds=args.stage_b_max_rounds,
                              stage_c_max_rounds=args.stage_c_max_rounds,db=args.db,
                              source_root=args.source_root,build_cmd=args.build_cmd,
                              use_overlay=not args.no_overlay,timeout=args.timeout,**extra)
        print(json.dumps(result))
        if result["status"]!="complete":
            sys.exit(1)
    elif args.command=="route2-stage-a":
        from .stage_a.patch_driven import run_patch_driven
        client=Client(args.key_path,args.max_usd,args.out+"/llm-ledger.json")
        result=run_patch_driven(args.seed,args.out,client,max_tokens=args.max_tokens)
        print(json.dumps({"status":result["status"],"calls":client.calls,"usd":client.spent}))
        if result["status"]!="ready_for_stage_b": sys.exit(1)
    elif args.command=="route2-stage-b":
        from .stage_b.patch_driven import run_patch_driven
        client=Client(args.key_path,args.max_usd,args.out+"/llm-ledger.json")
        result=run_patch_driven(args.seed_bundle,args.out,client,
            max_elim_rounds=args.max_elim_rounds,max_stress_rounds=args.max_stress_rounds,
            max_tokens=args.max_tokens)
        status=result["inference_status"]
        print(json.dumps({"status":status,"calls":client.calls,"usd":client.spent}))
        if status!="calibrated": sys.exit(1)
    elif args.command=="route2-stage-c":
        from .stage_c.patch_driven import run_patch_driven
        client=Client(args.key_path,args.max_usd,args.out+"/llm-ledger.json")
        result=run_patch_driven(args.calibration_bundle,args.out,client,
            ablation_mode=args.ablation_mode,allow_provisional_ablation=args.allow_provisional_ablation,
            max_rounds=args.max_rounds,max_tokens=args.max_tokens,
            per_track_max_usd=args.per_track_max_usd)
        print(json.dumps({"status":result["status"],"calls":client.calls,"usd":client.spent}))
        if result["status"]!="ready_to_freeze": sys.exit(1)
    elif args.command=="route2-verify":
        from .stage_e.patch_driven import run_patch_driven_verify
        client=Client(args.key_path,args.max_usd,args.out+"/llm-ledger.json")
        result=run_patch_driven_verify(args.findings,args.out,client,
            source_root=args.source_root,db_dir=args.db,language=args.language,std=args.std,
            max_candidates=args.max_candidates,dynamic=args.dynamic,
            calibration_bundles=args.calibration_bundle)
        print(json.dumps({"status":result["status"],"total_candidates":result["total_candidates"],
                          "calls":client.calls,"usd":client.spent,"outputs":result["outputs"]}))
        if result["status"]!="complete": sys.exit(1)
    elif args.command=="route2-run":
        from .route2_pipeline import run_route2_end_to_end
        result=run_route2_end_to_end(args.seed,args.out,args.key_path,
            max_usd=args.max_usd,ablation_mode=args.ablation_mode,
            allow_provisional_ablation=args.allow_provisional_ablation,
            db=args.db,source_root=args.source_root,build_cmd=args.build_cmd,
            use_overlay=not args.no_overlay,timeout=args.timeout)
        print(json.dumps(result))
        if result["status"]!="complete": sys.exit(1)
    else:
        result=run_scan(args.out,db=args.db,source_root=args.source_root,
                        build_cmd=args.build_cmd,language=args.language,std=args.std,
                        packs_dir=args.packs_dir,pack_key=args.pack_key,
                        use_overlay=not args.no_overlay,timeout=args.timeout)
        print(json.dumps(result))

if __name__=="__main__":
    main()
