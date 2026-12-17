"""B2: isolated dynamic oracle with dispatched family AST proofs."""
from pathlib import Path
from tempfile import TemporaryDirectory
from varyroot_v2.core.config import TMP_ROOT
from varyroot_v2.core.sandbox import (dump_ast_json, compile_sanitizer, run_isolated,
    symbolize_sanitizer_log, measure_coverage_regions)
from .proofs import get_proof
from varyroot_v2.core.families import get_family, crash_kind_matches_family

def adjudicate(witness_id, source_path, execution, target_function, *, language="c", std="c11", seen_ast=None, family="npd"):
    """Every call requires a previously locked preregistration or Stage A seed receipt."""
    family_proof=get_proof(family)
    source_path=Path(source_path)
    source=source_path.read_text()
    result={"witness_id":witness_id,"target_function":target_function,
            "target_sink_spans":[],"dynamic_verdict":"unobserved_or_invalid",
            "static_expectation":"undetermined","proof_kind":"outside_narrow_whitelist",
            "sink_match":False,"sink_count":0,"mechanical_axis":"unclassified",
            "counts_for_axis_gate":False}
    if execution.get("mode","argv")!="argv":
        result["reason"]="unsupported_execution_mode"
        return result
    try:
        tree=dump_ast_json(source_path,language=language,std=std,
                           target_function=target_function)
        fn=family_proof._function(tree,target_function)
        fp=family_proof._fingerprint(fn)
        result["ast_sha256"]=fp
        if seen_ast is not None:
            if fp in seen_ast:
                result["reason"]="duplicate_ast"
                return result
            seen_ast.add(fp)
        sinks=(family_proof.find_sinks(fn,source) if hasattr(family_proof,"find_sinks")
               else [n for n in family_proof._walk(fn) if family_proof._sink(n)])
        result["target_sink_spans"]=[{"begin":list(span[0]),"end":list(span[1])}
                                     for sink in sinks for span in [family_proof._span(sink,source)] if span]
        result["sink_count"]=len(sinks)
        spans=[family_proof._span(n,source) for sink in sinks for n in family_proof._walk(sink)]
        spans=[s for s in spans if s]
        if not sinks:
            result["reason"]="missing_target_sink"
            return result
        proof=family_proof._static_proof(fn,sinks[0],source,language,tree=tree)
        result["mechanical_axis"]=family_proof._axis(fn,proof,sinks=sinks)
        result["counts_for_axis_gate"]=result["mechanical_axis"]!="unclassified"
        TMP_ROOT.mkdir(exist_ok=True)
        with TemporaryDirectory(dir=TMP_ROOT) as directory:
            work=Path(directory)
            src=work/("witness.cpp" if language=="c++" else "witness.c")
            src.write_text(source)
            binary=work/"witness.bin"
            compile_sanitizer(src,binary,language=language,std=std,
                              sanitizer_flags=get_family(family).sanitizer_flags)
            trigger=[str(x) for x in execution["trigger_args"]]
            benign=[[str(x) for x in row] for row in execution["benign_args"]]
            crash_run=run_isolated(binary,trigger)
            crash=symbolize_sanitizer_log(crash_run.stderr,binary)
            result["crash"]=crash
            result["sanitizer_stderr"]=crash_run.stderr[-4000:]
            pos=(crash.get("crash_line"),crash.get("crash_col"))
            result["sink_match"]=(Path(crash.get("crash_file") or "").resolve()==src.resolve()
                                  and None not in pos and any(a<=pos<=b for a,b in spans))
            result["sanitizer_exit_code"]=crash_run.returncode
            family_match=(crash_kind_matches_family(family,crash["crash_kind"])
                          if crash_run.returncode and crash.get("crash_kind") else False)
            if (crash_run.returncode and crash.get("crash_kind")
                and result["sink_match"] and family_match and len(sinks)>1):
                matched_sinks=[sink for sink in sinks if any(
                    span[0]<=pos<=span[1] for node in family_proof._walk(sink)
                    for span in [family_proof._span(node,source)] if span)]
                if matched_sinks:
                    result["target_sink_spans"]=[
                        {"begin":list(span[0]),"end":list(span[1])}
                        for sink in matched_sinks
                        for span in [family_proof._span(sink,source)] if span]
                    result["sink_count"]=len(matched_sinks)
                    result["mechanical_axis"]=family_proof._axis(fn,proof,sinks=matched_sinks)
                    result["counts_for_axis_gate"]=result["mechanical_axis"]!="unclassified"
            if crash_run.returncode and crash.get("crash_kind"):
                result["dynamic_verdict"]="confirmed_trigger"
                if result["sink_match"] and family_match:
                    result["static_expectation"]="alert"
                    result["proof_kind"]="sanitizer_sink_match"
                elif result["sink_match"]:
                    result["counts_for_axis_gate"]=False
                    result["reason"]="crash_kind_family_mismatch"
                return result
            if crash_run.returncode or "runtime error:" in crash_run.stderr or "AddressSanitizer" in crash_run.stderr:
                return result
            benign_runs=[run_isolated(binary,args) for args in benign]
            if any(r.returncode or "runtime error:" in r.stderr or "AddressSanitizer" in r.stderr for r in benign_runs):
                result["reason"]="benign_failed_or_crashed"
                return result
            if "VR_RET=" not in crash_run.stdout or any("VR_RET=" not in r.stdout for r in benign_runs):
                result["reason"]="missing_vr_ret"
                return result
            tc=measure_coverage_regions(src,trigger,language=language,std=std,target_function=target_function)["regions"]
            bc=measure_coverage_regions(src,benign[0],language=language,std=std,target_function=target_function)["regions"]
            sink_line=family_proof._span(sinks[0],source)[0][0]
            benign_sink=family_proof._count(bc,sink_line)
            benign_by_span={tuple(r[:4]):r[4] for r in bc if r[7]==0}
            split=any(r[4]>=1 and benign_by_span.get(tuple(r[:4]))==0 for r in tc if r[7]==0)
            if benign_sink is None or benign_sink<1:
                result["reason"]="benign_did_not_reach_sink"
                return result
            if not split:
                result["reason"]="no_trigger_exclusive_coverage"
                return result
            result["dynamic_verdict"]="verified_guarded"
            result["scope_note"]="fixed_input_and_executed_path_only"
            result["trigger_exclusive_region"]=True
            result["benign_sink_count"]=benign_sink
            if proof!="outside_narrow_whitelist":
                result["static_expectation"]="quiet"
                result["proof_kind"]=proof
            return result
    except (ValueError,RuntimeError,KeyError,IndexError,TypeError) as exc:
        result["reason"]=type(exc).__name__+":"+str(exc)[:200]
        return result
