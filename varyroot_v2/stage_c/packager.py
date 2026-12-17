"""C4: flat pack freezing and one-time sealed holdout evaluation."""
import hashlib
import json
import os
import re
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from varyroot_v2.core import codeql
from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.pack_verify import verify_pack_dir
from varyroot_v2.core.families import get_family, source_ext
from .intake import _spans, localize_colliding_functions
from .gates import _alerts
from .scaffold import DECLARED_SLOTS, SLOT_PRIORITIES, DEFAULT_PRIORITY, HOOK_SIGNATURES


class HoldoutAlreadyEvaluatedError(RuntimeError):
    pass


def _sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _single_name(value):
    return (isinstance(value,str) and value not in {"",".","..","api.txt","SHA256SUMS"}
            and Path(value).name==value and "\\" not in value)


def freeze_pack(out_pack_dir, context, scaffold, q0_lib, qstar_lib, *, pack_key,
                pack_mode=None, ablation_mode=None):
    if not _single_name(pack_key):
        raise ValueError("invalid_pack_key")
    tracks = (q0_lib is not None, qstar_lib is not None)
    inferred = {(True, True): "paired", (True, False): "q0_only",
                (False, True): "qstar_only"}.get(tracks)
    if pack_mode is None:
        if inferred is None:
            raise ValueError("empty_pack_tracks")
        pack_mode = inferred
    elif pack_mode != inferred:
        raise ValueError("invalid_pack_mode")
    path = Path(out_pack_dir)
    path.mkdir(parents=True)
    stem = scaffold["stem"]
    names = ["qlpack.yml", f"generic_{stem}_contract.qll"]
    if q0_lib is not None:
        names.append(f"generic_{stem}_q0.ql")
    if qstar_lib is not None:
        names.append(f"generic_{stem}_qstar.ql")
    for name in names:
        shutil.copy2(scaffold["root"] / name, path / name)
    if q0_lib is not None:
        (path / f"generic_{stem}_q0_lib.qll").write_text(q0_lib)
    if qstar_lib is not None:
        (path / f"generic_{stem}_qstar_lib.qll").write_text(qstar_lib)
    signatures = {role: HOOK_SIGNATURES[role] for role in scaffold["contract_roles"]}
    meta = {"pack_key": pack_key, "family": scaffold.get("family", "npd"),
            "language": scaffold.get("language", "c"),
            "seed_id": context["bundle"]["seed_id"],
            "calibration_bundle_sha256": context["calibration_bundle_sha256"],
            "pack_mode": pack_mode,
            "q0_query": f"generic_{stem}_q0.ql" if q0_lib is not None else None,
            "qstar_query": f"generic_{stem}_qstar.ql" if qstar_lib is not None else None,
            "contract_file": f"generic_{stem}_contract.qll",
            "contract_signatures": signatures,
            "slots": list(scaffold.get("declared_slots", DECLARED_SLOTS)),
            "slot_priorities": scaffold.get("slot_priorities", SLOT_PRIORITIES),
            "default_priority": scaffold.get("default_priority", DEFAULT_PRIORITY),
            "csv_columns": list(codeql.CSV_COLUMNS)}
    if ablation_mode is not None:
        meta["ablation_mode"] = ablation_mode
    (path / "pack.json").write_text(json.dumps(meta, sort_keys=True, indent=2) + "\n")
    files = sorted(p.name for p in path.iterdir())
    sums = path / "SHA256SUMS"
    sums.write_text("".join(_sha(path / name) + "  " + name + "\n" for name in files))
    verify_pack_dir(path)
    return {"path": path.resolve(), "sha256sums_hash": _sha(sums)}


def verify_holdout_dir(holdout_dir):
    root=Path(holdout_dir)
    if root.is_symlink() or not root.is_dir():
        raise ValueError("unsafe_holdout_dir")
    root=root.resolve(strict=True)
    entries=list(root.iterdir())
    if any(p.is_symlink() or p.is_dir() or p.name=="api.txt" for p in entries):
        raise ValueError("unsafe_holdout_dir")
    sums=root/"SHA256SUMS"
    manifest_path=root/"manifest.json"
    if not sums.is_file() or not manifest_path.is_file():
        raise ValueError("missing_holdout_manifest")
    listed=set()
    for line in sums.read_text().splitlines():
        parts=line.split(maxsplit=1)
        if len(parts)!=2 or not re.fullmatch(r"[0-9a-f]{64}",parts[0]):
            raise ValueError("invalid_holdout_sums")
        digest,name=parts
        name=name.lstrip("*")
        if not _single_name(name) or name in listed or not (root/name).is_file() or _sha(root/name)!=digest:
            raise ValueError("holdout_hash_mismatch")
        listed.add(name)
    if {p.name for p in entries}!=listed|{"SHA256SUMS"}:
        raise ValueError("holdout_file_set_mismatch")
    manifest=json.loads(manifest_path.read_text())
    cases=manifest.get("cases") if isinstance(manifest,dict) else None
    if not isinstance(cases,list) or not cases:
        raise ValueError("invalid_holdout_manifest")
    seen=set()
    for case in cases:
        if not isinstance(case,dict):
            raise ValueError("invalid_holdout_case")
        ident,rel=case.get("case_id"),case.get("source_relpath")
        if (not isinstance(ident,str) or not re.fullmatch(r"[a-z0-9_]+",ident)
            or ident in seen or not _single_name(rel) or rel not in listed
            or not isinstance(case.get("target_function"),str) or not case["target_function"]
            or case.get("expected") not in {"alert","quiet"}
            or not isinstance(case.get("axis"),str) or not case["axis"]):
            raise ValueError("invalid_holdout_case")
        _spans(case.get("target_sink_spans"))
        seen.add(ident)
    return _sha(sums),manifest


def _holdout_query(pack,query,db,work,*,timeout=30):
    cache=work/"cache"
    try:
        codeql.compile_pack(pack,[pack/query],cache,work/"logs")
        receipt,rows=codeql.run_query(db,pack/query,cache=cache,timeout=timeout,
                                      log_path=work/"logs"/"query.log")
        if receipt["exit_code"]!=0 or not receipt["found_in_cache"]:
            raise RuntimeError("holdout_query_failed")
        return rows
    finally:
        codeql.rmtree_readonly(cache)


def _score(rows,cases,*,ext=".c"):
    totals={"tp":0,"fp":0,"fn":0,"tn":0,"case_results":[]}
    for case in cases:
        ident=case["case_id"]
        alerts=_alerts(rows,ident+ext,case["target_function"],
                       case["target_sink_spans"] if case["expected"]=="alert" else None)
        detected=bool(alerts)
        outcome=("tp" if detected else "fn") if case["expected"]=="alert" else (
            "fp" if detected else "tn")
        totals[outcome]+=1
        totals["case_results"].append({"case_id":ident,"expected":case["expected"],
                                       "detected":detected,"outcome":outcome})
    return totals


def evaluate_holdout_once(pack_dir, holdout_dir, pre_synth_holdout_sha256, out_path,
                          *, ledger_dir=None):
    out_path = Path(out_path)
    if ledger_dir is None:
        ledger_dir = os.environ.get("ROOTQL_HOLDOUT_LEDGER_DIR")
    ledger_dir = Path(ledger_dir) if ledger_dir else None
    if ledger_dir is not None and (ledger_dir.is_symlink() or
                                   ledger_dir.exists() and not ledger_dir.is_dir()):
        raise ValueError("unsafe_ledger_dir")
    if out_path.exists():
        raise HoldoutAlreadyEvaluatedError("holdout_already_evaluated")
    post, manifest = verify_holdout_dir(holdout_dir)
    if post != pre_synth_holdout_sha256:
        raise ValueError("holdout_changed_after_synthesis")
    pack = verify_pack_dir(pack_dir)
    pack_mode = pack.get("pack_mode", "paired")
    labels = {"paired": ("q0", "qstar"), "q0_only": ("q0",),
              "qstar_only": ("qstar",)}[pack_mode]
    ledger_path = None
    if ledger_dir is not None:
        ledger_dir.mkdir(parents=True, exist_ok=True)
        ledger_path = ledger_dir / f"{pre_synth_holdout_sha256}.lock"
        try:
            fd = os.open(ledger_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError as exc:
            raise HoldoutAlreadyEvaluatedError("holdout_already_evaluated_in_ledger") from exc
        with os.fdopen(fd, "w") as stream:
            stream.write(json.dumps({"status": "claimed", "holdout_sha256":
                                     pre_synth_holdout_sha256}) + "\n")
    out_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        fd = os.open(out_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    except FileExistsError as exc:
        if ledger_path is not None:
            ledger_path.unlink()
        raise HoldoutAlreadyEvaluatedError("holdout_already_evaluated") from exc
    with os.fdopen(fd, "w") as stream:
        stream.write(json.dumps({"status": "claimed", "holdout_sha256":
                                 pre_synth_holdout_sha256}) + "\n")

    family = pack.get("family", "npd")
    profile = get_family(family)
    language = pack.get("language", "c")
    std = profile.std
    ext = source_ext(language)
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        work = Path(temp)
        src_dir = work / "holdout_src"
        src_dir.mkdir()
        cases = manifest["cases"]
        sources = {case["case_id"]: (Path(holdout_dir) / case["source_relpath"]).read_text()
                   for case in cases}
        localized = (localize_colliding_functions(sources,
            {case["case_id"]: case["target_sink_spans"] for case in cases})
            if language == "c" else sources)
        for case in cases:
            (src_dir / (case["case_id"] + ext)).write_text(localized[case["case_id"]])
        db = codeql.create_database(src_dir, [c["case_id"] + ext for c in cases],
                                    work / "db_holdout", language=language, std=std)
        scores = {}
        for label in labels:
            cell = work / label
            cell.mkdir()
            kw = {"timeout": 120} if language == "c++" else {}
            rows = _holdout_query(pack["path"], pack[label + "_query"], db, cell, **kw)
            scores[label] = _score(rows, cases, ext=ext)
    result = {"pre_synth_holdout_sha256": pre_synth_holdout_sha256,
              "post_freeze_holdout_sha256": post, "holdout_locked_before_synth": True,
              "pack_sha256sums_hash": _sha(pack["path"] / "SHA256SUMS"),
              "evaluated_once": True, "pack_mode": pack_mode, **scores}
    out_path.write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
    return result
