"""C5: Stage C orchestration with a pre-synthesis holdout anchor."""
import json
import re
from pathlib import Path
from tempfile import TemporaryDirectory
from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.pack_verify import verify_pack_dir
from .intake import load_intake
from .scaffold import render_scaffold
from .synthesizer import run_synthesis
from .packager import freeze_pack, verify_holdout_dir, evaluate_holdout_once


def run(calibration_bundle, out, client, *, holdout_dir=None, max_rounds=6,
        max_tokens=65536, ablation_mode=None, base_pack=None):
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
            q0_path=meta["path"]/f"generic_{stem}_q0_lib.qll"
            qstar_path=meta["path"]/f"generic_{stem}_qstar_lib.qll"
            if (meta.get("family")!=context.get("family","npd")
                or meta.get("q0_query")!=f"generic_{stem}_q0.ql"
                or meta.get("qstar_query")!=f"generic_{stem}_qstar.ql"
                or not q0_path.is_file() or not qstar_path.is_file()):
                raise ValueError("incompatible_base_pack")
            base_q0_lib=q0_path.read_text()
            base_qstar_lib=qstar_path.read_text()
        def on_progress(q0,qstar,diag,last_q0_qll,last_qstar_qll):
            audit={"status":"in_progress","calibration_bundle_sha256":context["calibration_bundle_sha256"],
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
            frozen=freeze_pack(out/"pack"/key,context,scaffold,
                               synthesis["q0_lib"],synthesis["qstar_lib"],pack_key=key)
            if holdout_dir is not None:
                evaluate_holdout_once(frozen["path"],holdout_dir,pre_holdout,
                                      out/"holdout_eval.json")
    audit={"status":"frozen" if frozen else "synth_failed",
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
