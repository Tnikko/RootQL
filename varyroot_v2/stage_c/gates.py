"""C2: bounded CodeQL training gates and independent contract probe."""
import json
import re
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory
from varyroot_v2.core import codeql
from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.families import FAMILIES, source_ext
from .scaffold import DECLARED_SLOTS, CONTRACT_SLOTS, HOOK_SIGNATURES


class GateError(ValueError):
    pass


def _redact(text, forbidden_literals):
    for word in sorted((word for word in forbidden_literals if word),key=len,reverse=True):
        text=text.replace(word,"<redacted>")
    return text[:800]


def spans_intersect(q_span, ast_span):
    if isinstance(q_span,dict):
        a=(int(q_span["sl"]),int(q_span["sc"]))
        b=(int(q_span["el"]),int(q_span["ec"]))
    else:
        a,b=(tuple(map(int,point)) for point in q_span)
    c=tuple(ast_span["begin"])
    d=tuple(ast_span["end"])
    if any(type(n) is not int or n<=0 for n in (*a,*b,*c,*d)) or a>b or c>d:
        raise ValueError("invalid_sink_span")
    return a<=d and c<=b


def _without_comments(text):
    out=[]
    i=0
    quoted=False
    while i<len(text):
        if quoted:
            out.append(text[i])
            if text[i]=="\\" and i+1<len(text):
                i+=1
                out.append(text[i])
            elif text[i]=='"':
                quoted=False
        elif text[i]=='"':
            quoted=True
            out.append(text[i])
        elif text.startswith("//",i):
            i=text.find("\n",i)
            if i<0:
                break
            out.append("\n")
        elif text.startswith("/*",i):
            end=text.find("*/",i+2)
            i=len(text) if end<0 else end+2
            continue
        else:
            out.append(text[i])
        i+=1
    return "".join(out)


def check_static_candidate(qll, forbidden_literals):
    text=_without_comments(qll)
    if re.search(r"get(?:Start|End)Line\(\)\s*=\s*\d+",text):
        raise GateError("hardcoded_source_line")
    for quoted in re.findall(r'"(?:\\.|[^"\\])*"',text):
        try:
            literal=json.loads(quoted)
        except ValueError:
            literal=quoted[1:-1]
        if (literal=="__NULL__" or literal.startswith(
            ("case_","w_seed_","w_pos_","w_neg_","vr_probe_"))
            or any(name and name in literal for name in forbidden_literals)):
            raise GateError("candidate references forbidden training-specific identifier or literal")


def _split_top(text, sep_re):
    sep=re.compile(sep_re)
    parts=[]
    start=depth=i=0
    while i<len(text):
        if text[i]=="(":
            depth+=1
        elif text[i]==")":
            depth-=1
        elif depth==0:
            match=sep.match(text,i)
            if match:
                parts.append(text[start:i].strip())
                i=match.end()
                start=i
                continue
        i+=1
    parts.append(text[start:].strip())
    return parts


def _matching_paren(text, open_pos):
    depth=0
    for i in range(open_pos,len(text)):
        if text[i]=="(":
            depth+=1
        elif text[i]==")":
            depth-=1
            if depth==0:
                return i
    return -1


def _check_antipatterns(qll, *, language="c"):
    text=_without_comments(qll)
    if language=="c++" and re.search(r"semmle\.code\.cpp\.(?:dataflow\.(?:new\.)?(?:DataFlow|TaintTracking)|ir\.|controlflow\.(?:IR)?Guards)",text):
        raise GateError("ql_antipattern:heavy_cpp_ir_import")
    if re.search(r"getASuccessor\s*\+\s*\(|getAPredecessor\s*\+\s*\(",text):
        raise GateError("ql_antipattern:transitive_successor_closure")
    if "bindingset[" in text and "pragma[noinline]" in text:
        raise GateError("ql_antipattern:bindingset_with_pragma_noinline")
    scans=0
    reasons=[]
    for match in re.finditer(r"\bpredicate\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*\{",text):
        name,params=match.group(1,2)
        depth=1
        end=match.end()
        while depth and end<len(text):
            if text[end]=="{": depth+=1
            elif text[end]=="}": depth-=1
            end+=1
        body=text[match.end():end-1]
        if ".getAChild(" in body and re.search(rf"\b{re.escape(name)}\s*\(",body):
            reason=f"recursive_getAChild[predicate={name}]"
            if reason not in reasons:
                reasons.append(reason)
        if ("BasicBlock" in params and
            (".ensuresLt(" in body or ".ensuresEq(" in body) and
            "bbDominates(" in body):
            reason=(f"unanchored_guard_bbdominates[predicate={name}] (pass sink/use BasicBlock directly "
                    "to GuardCondition.ensuresLt/ensuresEq without bbDominates)")
            if reason not in reasons:
                reasons.append(reason)
        exprs=re.findall(r"\bExpr\s+([A-Za-z_][A-Za-z0-9_]*)",params)
        if len(exprs)>=2 and "DataFlow" not in body:
            disjuncts=_split_top(body,r"\bor\b")
            if len(disjuncts)>=2 and any(
                re.fullmatch(rf"(?:{re.escape(a)}\s*=\s*{re.escape(b)}|{re.escape(b)}\s*=\s*{re.escape(a)})",d)
                for d in disjuncts for i,a in enumerate(exprs) for b in exprs[i+1:]):
                reason=f"unbounded_expr_identity[predicate={name}]"
                if reason not in reasons:
                    reasons.append(reason)
        pnames=re.findall(r"\b(?:BasicBlock|Expr)\s+([A-Za-z_][A-Za-z0-9_]*)",params)
        if len(pnames)>=2:
            stripped=body.strip()
            while stripped.startswith("(") and _matching_paren(stripped,0)==len(stripped)-1:
                stripped=stripped[1:-1].strip()
            top=_split_top(stripped,r"\bor\b")
            bad_params=[]
            if len(top)>=2:
                bad_params=[p for p in pnames if any(
                    not re.search(rf"\b{re.escape(p)}\b",d) for d in top)]
            else:
                om=re.match(r"exists\s*\(",stripped)
                if om and _matching_paren(stripped,om.end()-1)==len(stripped)-1:
                    segs=_split_top(stripped[om.end():-1],r"\|")
                    if len(segs) in {2,3}:
                        guard=segs[1] if len(segs)==3 else ""
                        disj=_split_top(segs[-1],r"\bor\b")
                        if len(disj)>=2:
                            bad_params=[p for p in pnames if
                                not re.search(rf"\b{re.escape(p)}\b",guard) and
                                any(not re.search(rf"\b{re.escape(p)}\b",d) for d in disj)]
            if bad_params:
                reason=(f"unbound_param_in_disjunct[predicate={name},params={','.join(bad_params)}] "
                        "(a predicate leaves an Expr/BasicBlock "
                        "parameter unbound in an or-disjunct, causing whole-database "
                        "Cartesian blowup; anchor all BasicBlock-parameterized guard, "
                        "clamp, and bounds helpers to a small candidate-site relation "
                        "binding each candidate Expr, its sink BasicBlock, and its "
                        "buffer/container before any or/exists, never joining buffers "
                        "across functions only by integer capacity)")
                if reason not in reasons:
                    reasons.append(reason)
        scans+=("IfStmt" in body and "bbDominates" in body)
    if scans>=4:
        reasons.append("excessive_ifstmt_bbdominates_scans; prefer GuardCondition")
    if reasons:
        raise GateError("ql_antipattern: "+"; ".join(reasons))


def _alerts(rows, relpath, function, spans=None):
    selected=[r for r in rows if r["kind"]=="alert" and
              r["path"]==relpath and r["function"]==function]
    if spans is not None:
        selected=[r for r in selected if any(spans_intersect(r,s) for s in spans)]
    return selected


def check_training_rows(mode, rows, context, *, check_w_neg=True):
    if mode=="qstar_calibrated":
        missing=[]
        false_neg=[]
        for ident in context["w_pos_ids"]:
            observation=context["by_id"][ident]
            if not _alerts(rows,context["witness_relpath"][ident],
                           observation["target_function"],observation["target_sink_spans"]):
                missing.append(ident)
        if check_w_neg:
            for ident in context["w_neg_ids"]:
                observation=context["by_id"][ident]
                if _alerts(rows,context["witness_relpath"][ident],observation["target_function"]):
                    false_neg.append(ident)
        parts=[]
        if missing:
            parts.append("missing_w_pos:"+",".join(missing))
        if false_neg:
            parts.append("false_alert_w_neg:"+",".join(false_neg))
        if parts:
            n_alert=sum(row["kind"]=="alert" for row in rows)
            n_gap=sum(row["kind"]=="gap" for row in rows)
            details=[]
            for ident in missing:
                observation=context["by_id"][ident]
                same=[r for r in rows if r["path"]==context["witness_relpath"][ident]
                      and r["function"]==observation["target_function"]]
                alerts=[r for r in same if r["kind"]=="alert"]
                gaps=[r for r in same if r["kind"]=="gap"]
                if alerts:
                    hits=sorted({f"{r.get('slot') or '?'}@L{r['sl']}" for r in alerts})[:4]
                    detail="wrong_span:"+",".join(hits)
                elif gaps:
                    hits=sorted({f"{r.get('slot') or '?'}@L{r['sl']}" for r in gaps})[:4]
                    detail="gap:"+",".join(hits)
                else:
                    detail="no_row"
                details.append(f"miss:{ident}[{detail}]")
            for ident in false_neg:
                observation=context["by_id"][ident]
                alerts=_alerts(rows,context["witness_relpath"][ident],
                               observation["target_function"])
                hits=sorted({f"{r.get('slot') or '?'}@L{r['sl']}" for r in alerts})[:6]
                details.append(f"false:{ident}[{','.join(hits)}]")
            raise GateError(";".join(parts)+f";rows(alert={n_alert},gap={n_gap})"
                            +";details="+"|".join(details))


def _compile_and_run(pack, query, db, logs, *, timeout=30):
    cache=pack.parent/"cache"
    try:
        codeql.compile_pack(pack,[query],cache,logs)
        receipt,rows=codeql.run_query(db,query,cache=cache,timeout=timeout,
                                      log_path=logs/"query.log")
        if receipt["exit_code"]!=0 or not receipt["found_in_cache"]:
            raise GateError("query_cache_or_exit_failed")
        return receipt,rows
    finally:
        codeql.rmtree_readonly(cache)


def _candidate_cell(mode,qll,scaffold,db,*,forbidden_literals=()):
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        work=Path(temp)
        pack=work/"pack"
        pack.mkdir()
        stem=scaffold["stem"]
        for name in ("qlpack.yml",f"generic_{stem}_contract.qll",
                     f"generic_{stem}_{'q0' if mode=='q0_baseline' else 'qstar'}.ql"):
            shutil.copy2(scaffold["root"]/name,pack/name)
        track="q0" if mode=="q0_baseline" else "qstar"
        (pack/f"generic_{stem}_{track}_lib.qll").write_text(qll)
        logs=work/"logs"
        try:
            kw={"timeout":120} if scaffold.get("language")=="c++" else {}
            receipt,rows=_compile_and_run(pack,pack/f"generic_{stem}_{track}.ql",db,logs,**kw)
            allowed_slots=scaffold.get("declared_slots",DECLARED_SLOTS)
            if any(row["slot"] not in allowed_slots for row in rows):
                raise GateError("undeclared_slot")
            return receipt,rows
        except GateError:
            raise
        except (RuntimeError,ValueError) as exc:
            compile_failed=str(exc)=="codeql_pack_compile_failed"
            compile_log=logs/"compile.log"
            query_log=logs/"query.log"
            if mode=="q0_baseline":
                if compile_failed and compile_log.exists():
                    lines=[line for line in compile_log.read_text(errors="replace").splitlines() if "ERROR:" in line]
                    if not lines:
                        lines=[line for line in compile_log.read_text(errors="replace").splitlines() if line.strip()][-1:]
                    raise GateError("codeql_compile_error:"+_redact("\n".join(lines),forbidden_literals)) from None
                raise GateError("candidate_query_compile_or_run_failed") from None
            if compile_failed:
                text=compile_log.read_text(errors="replace") if compile_log.exists() else str(exc)
                lines=[line for line in text.splitlines() if "ERROR:" in line]
                detail=("\n".join(lines) if lines else text)[:1200]
            else:
                detail=(query_log.read_text(errors="replace") if query_log.exists()
                        else str(exc))[-1200:]
            raise GateError("candidate_query_failed:"+detail) from None


def _probe_contract(roles,overlay,probe):
    base_hooks=probe.get("base_overlay_hooks") or {}
    if probe["overlay_hook"] in base_hooks:
        raise ValueError("overlapping_probe_base_hook")
    lines=["import cpp",""]
    for role in roles:
        body=(probe["overlay_body"] if overlay and role==probe["overlay_hook"] else
              base_hooks.get(role,"none()"))
        lines.append(f"predicate {role}({HOOK_SIGNATURES[role]}) {{ {body} }}")
    return "\n".join(lines)+"\n"


def _probe_delta(qll,scaffold):
    if "probe_specs" in scaffold:
        probes=list(scaffold["probe_specs"])
    elif "probe_spec" in scaffold:
        probes=[scaffold["probe_spec"]] if scaffold["probe_spec"] is not None else []
    else:
        probes=[FAMILIES["npd"].probe_spec]
    if not probes:
        return None
    ext=source_ext(scaffold.get("language","c"))
    results=[]
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        work=Path(temp)
        for idx,probe in enumerate(probes):
            probe_mode=probe.get("probe_mode","add")
            if probe_mode not in {"add","suppress"}:
                raise ValueError("invalid_probe_mode")
            probe_work=work/f"probe_{idx}"
            src_dir=probe_work/"source"
            src_dir.mkdir(parents=True)
            filename="vr_probe"+ext
            source=probe["source"]
            sink_line=probe["sink_line"]
            sink_text=probe["sink_text"]
            line=source.splitlines()[sink_line-1]
            col=line.index(sink_text)+1
            span={"begin":[sink_line,col],"end":[sink_line,col+len(sink_text)-1]}
            (src_dir/filename).write_text(source)
            db=codeql.create_database(src_dir,[filename],probe_work/"db_probe",
                                      language=scaffold.get("language","c"),
                                      std=scaffold.get("std","c11"))
            found={}
            overlay_fn_alerts=0
            overlay_gaps=0
            for label,overlay in (("probe_zero",False),("probe_overlay",True)):
                cell=probe_work/label
                pack=cell/"pack"
                pack.mkdir(parents=True)
                stem=scaffold["stem"]
                for name in ("qlpack.yml",f"generic_{stem}_qstar.ql"):
                    shutil.copy2(scaffold["root"]/name,pack/name)
                (pack/f"generic_{stem}_qstar_lib.qll").write_text(qll)
                (pack/f"generic_{stem}_contract.qll").write_text(
                    _probe_contract(scaffold["contract_roles"],overlay,probe))
                kw={"timeout":120} if scaffold.get("language")=="c++" else {}
                _,rows=_compile_and_run(pack,pack/f"generic_{stem}_qstar.ql",db,cell/"logs",**kw)
                allowed_slots=scaffold.get("declared_slots",DECLARED_SLOTS)
                if any(row["slot"] not in allowed_slots for row in rows):
                    raise GateError("undeclared_slot")
                found[label]=_alerts(rows,filename,probe["entry_fn"],[span])
                if overlay:
                    overlay_fn_alerts=len(_alerts(rows,filename,probe["entry_fn"]))
                    overlay_gaps=sum(1 for r in rows if r["kind"]=="gap" and
                                     r["path"]==filename and r["function"]==probe["entry_fn"])
            zero=found["probe_zero"]
            overlay=found["probe_overlay"]
            contract_slots=scaffold.get("contract_slots",CONTRACT_SLOTS)
            if probe_mode=="add":
                key=lambda row:(row["path"],row["sl"],row["sc"],row["el"],row["ec"],
                                row["source_call"],row["slot"])
                zero_keys={key(r) for r in zero}
                added=[r for r in overlay if key(r) not in zero_keys]
                if not added or not any(r["slot"] in contract_slots for r in added):
                    expected_slots=",".join(sorted(contract_slots))
                    overlay_slots=",".join(sorted({r.get("slot") or "?" for r in overlay})) or "none"
                    raise GateError(
                        f"contract_probe_no_increment;expected_slots={expected_slots}"
                        f";zero_alerts={len(zero)}"
                        f";overlay_alerts={len(overlay)}"
                        f";overlay_slots={overlay_slots}"
                        f";overlay_fn_alerts={overlay_fn_alerts}"
                        f";overlay_gaps={overlay_gaps}"
                        " (Gate 5 requires alert(source,sink), not gap, on expected_slots when the imported contract hook matches, with zero_alerts=0 when hooks are none())"
                    )
                if zero:
                    raise GateError("contract_probe_nonzero_baseline")
                delta=len(added)
            else:
                if not zero or not any(r["slot"] in contract_slots for r in zero):
                    raise GateError(f"contract_probe_suppress_zero_baseline;zero_alerts={len(zero)};overlay_alerts={len(overlay)}")
                if overlay:
                    raise GateError(f"contract_probe_suppress_failed;zero_alerts={len(zero)};overlay_alerts={len(overlay)}")
                delta=len(zero)-len(overlay)
            results.append({"overlay_hook":probe["overlay_hook"],"probe_mode":probe_mode,
                            "zero_alerts":len(zero),"overlay_alerts":len(overlay),"delta":delta})
    first=results[0]
    summary={"zero_alerts":first["zero_alerts"],"overlay_alerts":first["overlay_alerts"],
             "delta":first["delta"]}
    if len(results)!=1 or first["probe_mode"]!="add":
        summary["probes"]=results
    return summary


def run_gates(mode,qll,scaffold,context,*,gate5=True,check_w_neg=True):
    if mode not in {"q0_baseline","qstar_calibrated"}:
        raise ValueError("invalid_gate_mode")
    stem=scaffold["stem"]
    plain=_without_comments(qll)
    roles=scaffold.get("contract_roles",())
    if roles and f"import generic_{stem}_contract" not in plain:
        raise GateError("missing_contract_reference")
    for role in roles:
        if re.search(rf"\bpredicate\s+{re.escape(role)}\s*\(",plain):
            raise GateError(f"redefined_contract_hook:{role} (do not define {role} locally; call the imported predicate from generic_{stem}_contract)")
    for role in roles:
        if not re.search(rf"\b{re.escape(role)}\s*\(",plain):
            raise GateError("missing_contract_reference:"+role)
    _check_antipatterns(qll,language=scaffold.get("language","c"))
    receipt,rows=_candidate_cell(mode,qll,scaffold,context["db_train"],
                                 forbidden_literals=context["forbidden_literals"])
    wall_limit=90.0 if scaffold.get("language")=="c++" else 15.0
    peak=receipt.get("memory_peak_bytes")
    if peak is None:
        raise GateError("infra_memory_unmeasured")
    if receipt["wall_seconds"]>=wall_limit or peak>=1024**3:
        raise GateError("training_resource_limit")
    check_training_rows(mode,rows,context,check_w_neg=check_w_neg)
    check_static_candidate(qll,context["forbidden_literals"])
    probe=_probe_delta(qll,scaffold) if mode=="qstar_calibrated" and gate5 else None
    return {"receipt":receipt,"rows":rows,"gate5_probe":probe}
