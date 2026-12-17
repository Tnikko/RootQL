"""C0: bind proven Stage B witnesses and build a flat training database."""
import hashlib
from collections import Counter
import json
import re
from pathlib import Path
from varyroot_v2.core.codeql import create_database
from varyroot_v2.core.schemas import validate_calibration_bundle
from varyroot_v2.core.families import get_family, source_ext

_STANDARD={"main","malloc","calloc","realloc","strdup","fopen","free","strcmp","strncmp","memcmp",
           "strlen","memcpy","memmove","memset","strcpy","strncpy","strcat",
           "printf","fprintf","snprintf","sprintf","vsnprintf","vprintf",
           "vfprintf","vsprintf","strchr","stderr","stdout","puts","abort","exit",
           "__builtin_mul_overflow","__builtin_add_overflow","reallocarray","strtoull",
           "move","forward","swap","make_unique","make_shared","get","reset",
           "release","unique_ptr","shared_ptr","static_cast","dynamic_cast",
           "reinterpret_cast","const_cast","operator","bool",
           "atoi","strtol","string","basic_string","string_view","basic_string_view","vector",
           "c_str","data","size","length","capacity","empty","front","back","begin","end",
           "substr","append","assign","clear","resize","reserve","push_back","emplace_back",
           "pop_back","insert","erase","replace","shrink_to_fit"}
_C_KEYWORDS={"if","while","for","switch","return","sizeof"}


_FUNC_LINE=re.compile(
    r"^(?P<storage>(?:static|extern)[ \t]+)?"
    r"(?!(?:typedef|if|for|while|switch|return)\b)"
    r"[A-Za-z_]\w*(?:[ \t*]+[A-Za-z_]\w*)*[ \t*]+"
    r"(?P<name>[A-Za-z_]\w*)\s*\([^;{}]*\)\s*(?P<end>[{;])")


def localize_colliding_functions(sources_by_id, spans_by_id=None):
    """Make repeated file-level C definitions private in temporary database copies."""
    defined={ident:{m["name"] for line in source.splitlines()
                    if (m:=_FUNC_LINE.match(line)) and m["end"]=="{"
                    and m["storage"] is None and m["name"]!="main"}
             for ident,source in sources_by_id.items()}
    counts=Counter(name for names in defined.values() for name in names)
    colliding={name for name,count in counts.items() if count>=2}
    localized={}
    for ident,source in sources_by_id.items():
        active=defined[ident]&colliding
        spans=(spans_by_id or {}).get(ident,[])
        lines=source.splitlines(keepends=True)
        for index,line in enumerate(lines):
            m=_FUNC_LINE.match(line)
            if (not m or m["name"] not in active or m["storage"] and m["storage"].strip()=="static"
                or any(span["begin"][0]<=index+1<=span["end"][0] for span in spans)):
                continue
            lines[index]="static "+line[m.end("storage"):] if m["storage"] else "static "+line
        localized[ident]="".join(lines)
    return localized


def _spans(value):
    if not isinstance(value,list) or not value:
        raise ValueError("invalid_target_sink_spans")
    for span in value:
        if not isinstance(span,dict):
            raise ValueError("invalid_target_sink_spans")
        begin,end=span.get("begin"),span.get("end")
        if (not isinstance(begin,list) or not isinstance(end,list)
            or len(begin)!=2 or len(end)!=2
            or any(type(n) is not int or n<=0 for n in begin+end)
            or tuple(begin)>tuple(end)):
            raise ValueError("invalid_target_sink_spans")


def _source(bundle_dir, rel):
    if not isinstance(rel,str) or not rel:
        raise ValueError("invalid_source_relpath")
    part=Path(rel)
    if part.is_absolute() or ".." in part.parts or "\\" in rel:
        raise ValueError("invalid_source_relpath")
    path=bundle_dir/part
    if (not path.resolve().is_relative_to(bundle_dir)
        or any(p.is_symlink() for p in (path,*path.parents) if p==bundle_dir or p.is_relative_to(bundle_dir))
        or not path.is_file()):
        raise ValueError("invalid_source_relpath")
    return path


def load_intake(calibration_bundle, work_root):
    path=Path(calibration_bundle).resolve(strict=True)
    raw=path.read_bytes()
    bundle=validate_calibration_bundle(json.loads(raw))
    split=bundle["static_proofs_and_split"]["stage_c_split"]
    pos,neg,undetermined=(split["w_pos_ids"],split["w_neg_ids"],split["undetermined_ids"])
    s_star=bundle["static_proofs_and_split"].get("s_star")
    if (bundle["status"]!="calibrated" or not isinstance(s_star,dict)
        or not s_star or not pos or not neg):
        raise ValueError("invalid_calibrated_input")
    versions=bundle["hypotheses_and_predictions"].get("versions")
    if (not isinstance(versions,list)
        or sum(isinstance(v,dict) and v.get("id")=="S0@v1" for v in versions)!=1):
        raise ValueError("missing_s0")
    s0=next(v for v in versions if isinstance(v,dict) and v.get("id")=="S0@v1")
    by_id={}
    for observation in bundle["dynamic_observations"]:
        ident=observation.get("witness_id") if isinstance(observation,dict) else None
        if not isinstance(ident,str) or not ident or ident in by_id:
            raise ValueError("duplicate_witness_id")
        by_id[ident]=observation
    all_split=pos+neg+undetermined
    if len(all_split)!=len(set(all_split)) or set(all_split)!=set(by_id):
        raise ValueError("split_observation_set_mismatch")
    if (any(by_id[ident].get("static_expectation")!="alert" for ident in pos)
        or any(by_id[ident].get("static_expectation")!="quiet" for ident in neg)
        or any(by_id[ident].get("static_expectation")!="undetermined" for ident in undetermined)):
        raise ValueError("split_expectation_mismatch")
    alive_ids=bundle["hypotheses_and_predictions"].get("alive_ids")
    if (not isinstance(alive_ids,list) or len(alive_ids)!=1
        or not isinstance(alive_ids[0],str) or not alive_ids[0]
        or alive_ids[0]=="S0@v1" or s_star.get("winner_id")!=alive_ids[0]):
        raise ValueError("s_star_winner_mismatch")
    winners=[v for v in versions if isinstance(v,dict) and v.get("id")==alive_ids[0]]
    if len(winners)!=1:
        raise ValueError("s_star_winner_mismatch")
    winner=winners[0]
    winner_sha=winner.get("sha256")
    star_sha=s_star.get("winner_sha256")
    if (not isinstance(winner_sha,str) or not re.fullmatch(r"[0-9a-f]{64}",winner_sha)
        or not isinstance(star_sha,str) or not re.fullmatch(r"[0-9a-f]{64}",star_sha)
        or winner_sha!=star_sha):
        raise ValueError("s_star_winner_mismatch")
    payload={k:v for k,v in winner.items() if k not in {"sha256","replay_results"}}
    actual_winner_sha=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":"),
                                    ensure_ascii=False).encode("utf-8")).hexdigest()
    if (actual_winner_sha!=winner_sha
        or not isinstance(winner.get("scope"),str) or not winner["scope"].strip()
        or s_star.get("scope")!=winner["scope"]
        or not isinstance(winner.get("clauses"),list) or not winner["clauses"]
        or s_star.get("clauses")!=winner["clauses"]):
        raise ValueError("s_star_winner_mismatch")
    family=bundle.get("family","npd")
    profile=get_family(family)
    language=bundle.get("language",profile.language)
    std=bundle.get("std",profile.std)
    ext=source_ext(language)
    sources={}
    witness_sha256s={}
    witness_relpath={}
    for ident in pos+neg:
        observation=by_id[ident]
        if not re.fullmatch(r"[a-z0-9_]+",ident):
            raise ValueError("invalid_witness_id")
        source_path=_source(path.parent,observation.get("source_relpath"))
        if not isinstance(observation.get("target_function"),str) or not observation["target_function"]:
            raise ValueError("missing_target_function")
        _spans(observation.get("target_sink_spans"))
        expected_sha=observation.get("source_sha256")
        if not isinstance(expected_sha,str) or not re.fullmatch(r"[0-9a-f]{64}",expected_sha):
            raise ValueError("missing_witness_source_sha256")
        raw_witness=source_path.read_bytes()
        actual_sha=hashlib.sha256(raw_witness).hexdigest()
        if actual_sha!=expected_sha:
            raise ValueError("witness_source_hash_mismatch")
        sources[ident]=raw_witness.decode("utf-8")
        witness_sha256s[ident]=actual_sha
        witness_relpath[ident]=ident+ext
    work=Path(work_root)
    src_dir=work/"db_train_src"
    src_dir.mkdir(parents=True,exist_ok=True)
    localized=(localize_colliding_functions(sources,
        {ident:by_id[ident]["target_sink_spans"] for ident in sources})
        if language=="c" else sources)
    for ident,source in localized.items():
        (src_dir/witness_relpath[ident]).write_text(source)
    db=create_database(src_dir,list(witness_relpath.values()),work/"db_train",
                       language=language,std=std)
    forbidden={"harness_before"+ext,"harness_after"+ext,*witness_relpath.values()}
    forbidden.update(by_id[ident]["target_function"] for ident in pos+neg)
    for source in sources.values():
        forbidden.update(name for name in re.findall(r"\b([A-Za-z_]\w*)\s*\(",source)
                         if len(name) >= 3 and name not in _STANDARD|_C_KEYWORDS)
    return {"bundle":bundle,"family":family,"language":language,"std":std,
            "s0":s0,"s_star":bundle["static_proofs_and_split"]["s_star"],
            "by_id":by_id,"w_pos_ids":pos,"w_neg_ids":neg,"sources":sources,
            "witness_sha256s":witness_sha256s,
            "witness_relpath":witness_relpath,"db_train":db,
            "forbidden_literals":forbidden,
            "calibration_bundle_sha256":hashlib.sha256(raw).hexdigest()}
