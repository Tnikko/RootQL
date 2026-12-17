"""C5: Stage C orchestration with a pre-synthesis holdout anchor."""
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.pack_verify import verify_pack_dir
from .intake import load_intake
from .scaffold import render_scaffold
from .synthesizer import run_synthesis, ALLOWED_ABLATION_MODES
from .packager import freeze_pack, verify_holdout_dir, evaluate_holdout_once


def run(calibration_bundle, out, client, *, holdout_dir=None, max_rounds=6,
        max_tokens=65536, ablation_mode=None, base_pack=None, holdout_ledger_dir=None):
    ablation_mode = "full" if ablation_mode is None else ablation_mode
    if ablation_mode not in ALLOWED_ABLATION_MODES:
        raise ValueError("invalid_ablation_mode")
    out=Path(out)
    out.mkdir(parents=True,exist_ok=True)
    pre_holdout=None
    if holdout_dir is not None:
        pre_holdout,_=verify_holdout_dir(holdout_dir)
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        context=load_intake(calibration_bundle,Path(temp)/"stage_c")
        scaffold=render_scaffold(Path(temp)/"scaffold",context["s_star"],family=context.get("family","npd"))
        base_q0_lib=base_qstar_lib=None
        if base_pack is not None:
            try:
                meta=verify_pack_dir(base_pack)
            except ValueError as exc:
                raise ValueError("incompatible_base_pack") from exc
            stem=scaffold["stem"]
            base_mode=meta.get("pack_mode","paired")
            needed=({"q0","qstar"} if ablation_mode=="full" else
                    {"q0"} if ablation_mode=="budget_matched_q0" else {"qstar"})
            allowed=({"paired"} if ablation_mode=="full" else
                     {"paired","q0_only"} if ablation_mode=="budget_matched_q0" else
                     {"paired","qstar_only"})
            if meta.get("family")!=context.get("family","npd") or base_mode not in allowed:
                raise ValueError("incompatible_base_pack")
            for track in needed:
                query=f"generic_{stem}_{track}.ql"
                lib=meta["path"]/f"generic_{stem}_{track}_lib.qll"
                if meta.get(track+"_query")!=query or not lib.is_file():
                    raise ValueError("incompatible_base_pack")
                if track=="q0":
                    base_q0_lib=lib.read_text()
                else:
                    base_qstar_lib=lib.read_text()
        def on_progress(q0,qstar,diag,last_q0_qll,last_qstar_qll):
            audit={"status":"in_progress","calibration_bundle_sha256":context["calibration_bundle_sha256"],
                   "ablation_mode":ablation_mode,
                   "q0_rounds":q0,"qstar_rounds":qstar,"llm_calls":client.calls,
                   "usd":client.spent,"diagnostic":diag}
            (out/"synth_audit.json").write_text(json.dumps(audit,sort_keys=True,indent=2)+"\n")
            if q0 and not q0[-1]["passed"] and last_q0_qll:
                (out/"last_failed_q0.qll").write_text(last_q0_qll)
            if qstar and not qstar[-1]["passed"] and last_qstar_qll:
                (out/"last_failed_qstar.qll").write_text(last_qstar_qll)
        synthesis=run_synthesis(client,context,scaffold,max_rounds=max_rounds,
                                max_tokens=max_tokens,ablation_mode=ablation_mode,
                                base_q0_lib=base_q0_lib,base_qstar_lib=base_qstar_lib,
                                on_progress=on_progress)
        frozen=None
        if synthesis["status"]=="ready_to_freeze":
            seed=re.sub(r"[^a-z0-9_-]","-",context["bundle"]["seed_id"].lower())
            key=f"generic-{scaffold['stem']}-{seed}"
            pack_mode=synthesis.get("pack_mode")
            if pack_mode is None:
                pack_mode=("paired" if synthesis.get("q0_lib") is not None and synthesis.get("qstar_lib") is not None else
                           "q0_only" if synthesis.get("q0_lib") is not None else "qstar_only")
            frozen=freeze_pack(out/"pack"/key,context,scaffold,
                               synthesis["q0_lib"],synthesis["qstar_lib"],pack_key=key,
                               pack_mode=pack_mode,ablation_mode=ablation_mode)
            if holdout_dir is not None:
                if holdout_ledger_dir is None:
                    evaluate_holdout_once(frozen["path"],holdout_dir,pre_holdout,
                                          out/"holdout_eval.json")
                else:
                    evaluate_holdout_once(frozen["path"],holdout_dir,pre_holdout,
                                          out/"holdout_eval.json",ledger_dir=holdout_ledger_dir)
    pack_mode=synthesis.get("pack_mode")
    if pack_mode is None and frozen:
        pack_mode=("paired" if synthesis.get("q0_lib") is not None and synthesis.get("qstar_lib") is not None else
                   "q0_only" if synthesis.get("q0_lib") is not None else "qstar_only")
    audit={"status":"frozen" if frozen else "synth_failed",
           "ablation_mode":ablation_mode,"pack_mode":pack_mode,
           "q0_status":synthesis.get("q0_status","passed" if synthesis.get("q0_lib") is not None else "failed"),
           "qstar_status":synthesis.get("qstar_status","passed" if synthesis.get("qstar_lib") is not None else "failed"),
           "track_usage":synthesis.get("track_usage",{"q0":{"llm_calls":0,"usd":0.0},
                                                       "qstar":{"llm_calls":0,"usd":0.0}}),
           "pack_dir":str(frozen["path"]) if frozen else None,
           "calibration_bundle_sha256":context["calibration_bundle_sha256"],
           "q0_rounds":synthesis["q0_rounds"],"qstar_rounds":synthesis["qstar_rounds"],
           "gate5_probe":synthesis["gate5_probe"],"llm_calls":client.calls,
           "usd":client.spent,"diagnostic":synthesis["diagnostic"]}
    (out/"synth_audit.json").write_text(json.dumps(audit,sort_keys=True,indent=2)+"\n")
    if frozen:
        for name in ("last_failed_q0.qll","last_failed_qstar.qll"):
            (out/name).unlink(missing_ok=True)
    ledger=out/"llm-ledger.json"
    if not ledger.exists():
        ledger.write_text(json.dumps(getattr(client,"ledger",[]),indent=2)+"\n")
    return audit
