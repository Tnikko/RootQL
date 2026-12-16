"""Offline Stage D discovery and isolated CodeQL query cells."""
import csv
import re
import shutil
import stat
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

from varyroot_v2.core import codeql
from varyroot_v2.core.config import TMP_ROOT
from .contract_overlay import COLUMNS
from .pack_loader import safe_name


def _write_csv(path, columns, rows):
    path=Path(path)
    path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("w",newline="") as stream:
        writer=csv.DictWriter(stream,fieldnames=columns)
        writer.writeheader()
        writer.writerows(rows)


def _counts(rows):
    return dict(sorted(Counter(row["kind"] for row in rows).items()))


def run_discovery(master_db, out_csv, *, timeout=900):
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        work=Path(directory)
        pack=work/"pack"
        pack.mkdir()
        query=pack/"discover_project_helpers.ql"
        shutil.copy2(Path(__file__).parent/"ql"/query.name,query)
        (pack/"qlpack.yml").write_text(
            "name: varyroot/stage-d-discovery\nversion: 0.0.1\n"
            "dependencies:\n  codeql/cpp-all: 12.2.0\n")
        cache=work/"cache"
        try:
            codeql.compile_pack(pack,[query],cache,work/"logs")
            receipt,rows=codeql.run_query(master_db,query,cache=cache,
                expected_columns=COLUMNS,timeout=timeout,log_path=work/"query.log")
        finally:
            codeql.rmtree_readonly(cache)
            codeql.rmtree_readonly(pack)
    _write_csv(out_csv,COLUMNS,rows)
    return receipt,len(rows),_counts(rows)


def count_overlay_clauses(contract_text, signatures):
    counts={}
    for name in signatures:
        match=re.search(r"\bpredicate\s+"+re.escape(name)+r"\s*\([^)]*\)\s*\{(.*?)\n\}",
                        contract_text,re.S)
        body=match.group(1).strip() if match else "none()"
        counts[name]=0 if body=="none()" else body.count(" or\n    ")+1
    return counts


def run_pack_queries(pack, master_db, contract_text, out_dir, *, timeout=900):
    TMP_ROOT.mkdir(exist_ok=True)
    out_dir=Path(out_dir)
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        work=Path(directory)
        work_pack=work/"pack"
        work_pack.mkdir()
        cache0=work/"cache_q0"
        cachestar=work/"cache_qstar"
        try:
            for source in Path(pack["path"]).iterdir():
                if source.name!="SHA256SUMS":
                    shutil.copy2(source,work_pack/source.name)
            contract=work_pack/pack["contract_file"]
            contract.chmod(contract.stat().st_mode|stat.S_IWUSR)
            contract.write_text(contract_text)
            q0=work_pack/pack["q0_query"]
            qstar=work_pack/pack["qstar_query"]
            codeql.compile_pack(work_pack,[q0],cache0,work/"logs_q0")
            r0,rows0=codeql.run_query(master_db,q0,cache=cache0,timeout=timeout,
                                       log_path=work/"q0.log")
            codeql.rmtree_readonly(cache0)
            codeql.compile_pack(work_pack,[qstar],cachestar,work/"logs_qstar")
            rstar,rowsstar=codeql.run_query(master_db,qstar,cache=cachestar,timeout=timeout,
                                            log_path=work/"qstar.log")
        finally:
            codeql.rmtree_readonly(cache0)
            codeql.rmtree_readonly(cachestar)
            codeql.rmtree_readonly(work_pack)
    _write_csv(out_dir/"q0.csv",codeql.CSV_COLUMNS,rows0)
    _write_csv(out_dir/"qstar.csv",codeql.CSV_COLUMNS,rowsstar)
    return r0,rstar,{"q0":_counts(rows0),"qstar":_counts(rowsstar)}


def _normalized_signatures(text):
    text=re.sub(r"/\*.*?\*/|//[^\n]*","",text,flags=re.S)
    found=re.findall(r"\bpredicate\s+(\w+)\s*\(([^)]*)\)\s*\{",text)
    norm=lambda sig:re.sub(r"\s*([(),])\s*",r"\1",re.sub(r"\s+"," ",sig).strip())
    return {(name,norm(sig)) for name,sig in found}


def run_baseline_query(baseline_pack_dir, baseline_query, master_db, out_csv, *,
                       pack=None, baseline_contract_file=None, contract_text=None,
                       use_overlay=True, timeout=900):
    safe_name(baseline_query,query=True)
    if baseline_contract_file is not None:
        safe_name(baseline_contract_file)
    root=Path(baseline_pack_dir)
    if (root.is_symlink() or not root.is_dir()
        or any(p.is_symlink() or p.name=="api.txt" for p in root.rglob("*"))
        or not (root/"qlpack.yml").is_file() or not (root/baseline_query).is_file()):
        raise ValueError("unsafe_baseline_pack")
    tier="same_run_same_db_contract_unverified"
    overlay_contract_text=contract_text
    if use_overlay and baseline_contract_file is not None:
        original=root/baseline_contract_file
        if not original.is_file():
            raise ValueError("baseline_contract_signature_mismatch")
        expected=_normalized_signatures("\n".join(
            f"predicate {name}({sig}) {{ none() }}" for name,sig in pack["contract_signatures"].items()))
        original_text=original.read_text()
        baseline_sigs=_normalized_signatures(original_text)
        uncommented=re.sub(r"/\*.*?\*/|//[^\n]*","",original_text,flags=re.S)
        heads=re.findall(r"\bpredicate\s+(\w+)\s*\(([^)]*)\)\s*\{",uncommented)
        flat=re.findall(r"\bpredicate\s+(\w+)\s*\(([^)]*)\)\s*\{([^{}]*)\}",uncommented)
        if len(flat)!=len(heads) or len(flat)!=len(baseline_sigs):
            raise ValueError("baseline_contract_signature_mismatch")
        norm=lambda sig:re.sub(r"\s*([(),])\s*",r"\1",re.sub(r"\s+"," ",sig).strip())
        shared=expected&baseline_sigs
        if ((not expected<=baseline_sigs and not shared) or any(name in {n for n,_ in expected}
                              for name,sig in baseline_sigs-shared)):
            raise ValueError("baseline_contract_signature_mismatch")
        extras=[(name,raw_sig,body) for name,raw_sig,body in flat
                if (name,norm(raw_sig)) in baseline_sigs-shared]
        if len(extras)!=len(baseline_sigs-shared) or any(
                body.strip()!="none()" for _,_,body in extras):
            raise ValueError("baseline_contract_signature_mismatch")
        extra_text="".join(
            f"predicate {name}({raw_sig.strip()}) {{ none() }}\n"
            for name,raw_sig,_ in sorted(extras))
        if expected<=baseline_sigs:
            if extras:
                overlay_contract_text=contract_text.rstrip()+"\n"+extra_text
            tier="same_run_same_db_same_contract"
        else:
            overlay_uncommented=re.sub(r"/\*.*?\*/|//[^\n]*","",contract_text,flags=re.S)
            blocks=[m.group(0) for m in re.finditer(
                r"\bpredicate\s+(\w+)\s*\(([^)]*)\)\s*\{([^{}]*)\}",
                overlay_uncommented)
                if (m.group(1),norm(m.group(2))) in shared]
            if len(blocks)!=len(shared):
                raise ValueError("baseline_contract_signature_mismatch")
            overlay_contract_text="import cpp\n\n"+"".join(
                block.rstrip()+"\n" for block in blocks)+extra_text
            tier="same_run_same_db_shared_contract_subset"
    if (use_overlay and baseline_contract_file is None and pack is not None
        and not pack.get("contract_signatures")):
        local = [root/baseline_query]
        text = local[0].read_text()
        clean = re.sub(r"/\*.*?\*/|//[^\n]*", "", text, flags=re.S)
        for name in re.findall(r"\bimport\s+([A-Za-z_][A-Za-z_0-9]*)\b", clean):
            path = root/(name+".qll")
            if path.is_file():
                local.append(path)
        if all(not re.search(r"\bimport\s+\w+_contract\b",
                             re.sub(r"/\*.*?\*/|//[^\n]*", "", path.read_text(),
                                    flags=re.S))
               for path in local):
            tier="same_run_same_db_same_contract"
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as directory:
        work=Path(directory)
        work_pack=work/"pack"
        cache=work/"cache"
        try:
            shutil.copytree(root,work_pack,copy_function=shutil.copy2)
            if baseline_contract_file is not None and tier in {
                "same_run_same_db_same_contract",
                "same_run_same_db_shared_contract_subset"}:
                contract=work_pack/baseline_contract_file
                contract.chmod(contract.stat().st_mode|stat.S_IWUSR)
                contract.write_text(overlay_contract_text)
            query=work_pack/baseline_query
            codeql.compile_pack(work_pack,[query],cache,work/"logs")
            receipt,rows=codeql.run_query(master_db,query,cache=cache,
                expected_columns=codeql.CSV_COLUMNS,timeout=timeout,
                log_path=work/"query.log",allow_legacy_10col=True)
        finally:
            codeql.rmtree_readonly(cache)
            codeql.rmtree_readonly(work_pack)
    _write_csv(out_csv,codeql.CSV_COLUMNS,rows)
    return receipt,_counts(rows),tier
