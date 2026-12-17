"""Verify flat frozen packs shared by Stage C and Stage D."""
import csv
import hashlib
import json
import re
from pathlib import Path
from .schemas import ALLOWED_CONTRACT_HOOKS, validate_pack_meta
from .codeql import CSV_COLUMNS


def validate_csv_14col(csv_path):
    with Path(csv_path).open(newline="") as stream:
        header=tuple(next(csv.reader(stream),()))
    if header!=CSV_COLUMNS:
        raise ValueError("wrong_csv_header")
    return True


def verify_pack_dir(pack_dir):
    path=Path(pack_dir)
    if path.is_symlink() or not path.is_dir():
        raise ValueError("unsafe_pack_entry")
    path=path.resolve(strict=True)
    entries=list(path.iterdir())
    if any(p.is_symlink() or p.is_dir() or p.name=="api.txt" for p in entries):
        raise ValueError("unsafe_pack_entry")
    meta_path=path/"pack.json"
    if not meta_path.is_file():
        raise ValueError("missing_pack_meta")
    meta=validate_pack_meta(json.loads(meta_path.read_text()))
    def query_name(value):
        return (isinstance(value, str) and value.endswith(".ql")
                and value not in {".ql", "..ql", "api.txt"}
                and Path(value).name == value and "\\" not in value)

    if "pack_mode" in meta:
        mode = meta["pack_mode"]
        tracks = {"paired": ("q0", "qstar"), "q0_only": ("q0",),
                  "qstar_only": ("qstar",)}
        if mode not in tracks:
            raise ValueError("invalid_pack_mode")
        for track in ("q0", "qstar"):
            query = meta.get(track + "_query")
            if track in tracks[mode]:
                if (not query_name(query) or not (path / query).is_file()
                    or not (path / (query[:-3] + "_lib.qll")).is_file()):
                    raise ValueError("missing_pack_query")
            elif query is not None:
                raise ValueError("invalid_pack_mode")
    else:
        for track in ("q0", "qstar"):
            query = meta.get(track + "_query")
            if query is not None and (not query_name(query) or not (path / query).is_file()):
                raise ValueError("missing_pack_query")
    contract=meta["contract_file"]
    if (not isinstance(contract,str) or Path(contract).name!=contract
        or contract in {"",".","..","api.txt"} or "\\" in contract
        or not (path/contract).is_file()):
        raise ValueError("invalid_contract_file")
    qlpack=path/"qlpack.yml"
    if not qlpack.is_file() or not re.search(r"(?m)^\s*codeql/cpp-all:\s*12\.2\.0\s*$",qlpack.read_text()):
        raise ValueError("wrong_cpp_all_version")
    signatures=meta["contract_signatures"]
    if not isinstance(signatures,dict) or not set(signatures)<=ALLOWED_CONTRACT_HOOKS:
        raise ValueError("unknown_contract_hook")
    if any(not isinstance(v,str) or not v.strip() for v in signatures.values()):
        raise ValueError("invalid_contract_signature")
    if tuple(meta.get("csv_columns",()))!=CSV_COLUMNS:
        raise ValueError("wrong_csv_header")
    sums=path/"SHA256SUMS"
    if not sums.is_file():
        raise ValueError("missing_sha256sums")
    listed=set()
    for line in sums.read_text().splitlines():
        parts=line.split(maxsplit=1)
        if len(parts)!=2 or not re.fullmatch(r"[0-9a-f]{64}",parts[0]):
            raise ValueError("invalid_sha256sums")
        digest,rel=parts
        rel=rel.lstrip("*")
        if (Path(rel).name!=rel or rel in {"",".","..","api.txt","SHA256SUMS"}
            or "\\" in rel):
            raise ValueError("unsafe_manifest_filename")
        target=path/rel
        if rel in listed or not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest()!=digest:
            raise ValueError("pack_hash_mismatch")
        listed.add(rel)
    actual={p.name for p in entries}
    if actual!=listed|{"SHA256SUMS"}:
        raise ValueError("pack_file_set_mismatch")
    return {"path":path,**meta}
