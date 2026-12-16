import json
from pathlib import Path
import pytest
from varyroot_v2.core.sandbox import dump_ast_json
from varyroot_v2.stage_b.adjudicator import adjudicate
from varyroot_v2.stage_b.witness_gen import generate_and_preregister
from varyroot_v2.stage_b.calibrator import apply_round, converged, split_observations, assemble_s_star

def source(guard, ident="x", prefix=""):
    return (prefix+"""
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
struct hdr { int len; };
struct hdr *alloc_hdr(const char *raw);
void log_err(const char *msg);
int case_"""+ident+"""(const char *raw) {
    struct hdr *h = alloc_hdr(raw);
"""+guard+"""
    return h->len;
}
struct hdr *alloc_hdr(const char *raw) {
    static struct hdr obj = {5};
    return strcmp(raw,"null")==0 ? NULL : &obj;
}
void log_err(const char *msg) { (void)msg; }
int main(int argc,char **argv) {
    const char *raw = argc > 1 ? argv[1] : "null";
    int value = case_"""+ident+"""(raw);
    printf("VR_RET=%d\\n",value);
    return 0;
}
""")

EXEC={"mode":"argv","trigger_args":["null"],"benign_args":[["ok"]],"target_op":"case_x","oracle":"ubsan_asan"}

def adjudicate_source(tmp_path, body, ident="x", prefix=""):
    path=tmp_path/(ident+".c")
    path.write_text(source(body,ident,prefix))
    return adjudicate("w_"+ident,path,{**EXEC,"target_op":"case_"+ident},"case_"+ident)

def test_early_return_with_logging_is_quiet(tmp_path):
    result=adjudicate_source(tmp_path,'if (!h) { log_err("bad"); return -1; }')
    assert result["dynamic_verdict"]=="verified_guarded"
    assert result["static_expectation"]=="quiet"
    assert result["proof_kind"]=="narrow_ast_dom_early_return"
    assert result["target_function"]=="case_x"
    assert result["target_sink_spans"]
    assert all(span["begin"][0]>0 and span["end"][1]>0 for span in result["target_sink_spans"])

def test_reversed_guard_args_report_benign_sink_not_reached(tmp_path):
    path=tmp_path/"guard.c"
    path.write_text(source('if (!h) { return -1; }'))
    execution={**EXEC,"trigger_args":["ok"],"benign_args":[["null"]]}
    result=adjudicate("w",path,execution,"case_x")
    assert result["dynamic_verdict"]=="unobserved_or_invalid"
    assert result["reason"]=="benign_did_not_reach_sink"


def test_reversed_fault_args_report_benign_crash(tmp_path):
    path=tmp_path/"fault.c"
    path.write_text(source(''))
    execution={**EXEC,"trigger_args":["ok"],"benign_args":[["null"]]}
    result=adjudicate("w",path,execution,"case_x")
    assert result["dynamic_verdict"]=="unobserved_or_invalid"
    assert result["reason"]=="benign_failed_or_crashed"


def test_standard_null_macro_is_quiet(tmp_path):
    result=adjudicate_source(tmp_path,'if (h == NULL) { return -1; }')
    assert result["static_expectation"]=="quiet"
    assert result["proof_kind"]=="narrow_ast_dom_early_return"

def test_outer_rebind_still_executes_sink_and_is_quiet(tmp_path):
    result=adjudicate_source(tmp_path,'static struct hdr fallback = {9};\n    if (!h) { h = &fallback; }')
    assert result["dynamic_verdict"]=="verified_guarded"
    assert result["benign_sink_count"]>=1
    assert result["static_expectation"]=="quiet"
    assert result["proof_kind"]=="narrow_ast_dom_outer_rebind"

@pytest.mark.parametrize("guard,prefix",[
    ('if (!h) { if (raw[0]) return -1; }',''),
    ('if (!h) { struct hdr tmp = {0}; h = &tmp; }',''),
    ('if (h == USER_NULL) { return -1; }','#define USER_NULL NULL\n'),
    ('while (!h) { return -1; }',''),
    ('if (!h) { goto done; } done: ;',''),
])
def test_complex_guard_never_gets_quiet(tmp_path,guard,prefix):
    result=adjudicate_source(tmp_path,guard,prefix=prefix)
    assert result["static_expectation"]!="quiet"

def test_sink_match_uses_child_span_not_function_name(tmp_path,monkeypatch):
    from varyroot_v2.stage_b import adjudicator as module
    path=tmp_path/"x.c"
    path.write_text(source(""))
    actual=module.symbolize_sanitizer_log
    def wrong_line(raw,binary):
        info=actual(raw,binary)
        info["crash_line"]=11
        info["crash_col"]=5
        return info
    monkeypatch.setattr(module,"symbolize_sanitizer_log",wrong_line)
    result=module.adjudicate("w",path,EXEC,"case_x")
    assert result["dynamic_verdict"]=="confirmed_trigger"
    assert result["sink_match"] is False
    assert result["static_expectation"]=="undetermined"

def test_duplicate_ast_is_not_executed(tmp_path,monkeypatch):
    from varyroot_v2.stage_b import adjudicator as module
    path=tmp_path/"x.c"
    path.write_text(source('if (!h) return -1;'))
    seen=set()
    first=module.adjudicate("w1",path,EXEC,"case_x",seen_ast=seen)
    assert first["ast_sha256"] in seen
    monkeypatch.setattr(module,"compile_sanitizer",lambda *a,**k: pytest.fail("duplicate compiled"))
    second=module.adjudicate("w2",path,EXEC,"case_x",seen_ast=seen)
    assert second["reason"]=="duplicate_ast"
    assert second["dynamic_verdict"]=="unobserved_or_invalid"

class CandidateClient:
    def __init__(self,versions):
        self.versions=versions
        self.calls=0
    def ask(self,messages,*,max_tokens):
        self.calls+=1
        witnesses=[]
        for ident,guard in (("a",'if (!h) return -1;'),("b",'')):
            predictions=[{"hypothesis_id":v["id"],"hypothesis_sha256":v["sha256"],
                          "cited_clause_id":v["clauses"][0]["clause_id"],
                          "verdict":"safe" if i==0 else "vulnerable"}
                         for i,v in enumerate(self.versions)]
            witnesses.append({"id":ident,"scenario_tag":"tag_"+ident,"source":source(guard,ident),
                              "execution":{**EXEC,"target_op":"case_"+ident},
                              "predictions":predictions,"model_hints":{"target_sink_expr":"h->len"}})
        return {"witnesses":witnesses}

def versions():
    return [{"id":f"H{i}@v1","scope":"C NPD","sha256":f"sha{i}","clauses":[{"clause_id":f"c{i}","text":"x"}]}
            for i in (1,2)]

def test_prereg_is_exclusive_and_precedes_any_toolchain_call(tmp_path,monkeypatch):
    from varyroot_v2.core import sandbox
    calls={"compile":0,"ast":0}
    monkeypatch.setattr(sandbox,"compile_sanitizer",lambda *a,**k:calls.__setitem__("compile",calls["compile"]+1))
    monkeypatch.setattr(sandbox,"dump_ast_json",lambda *a,**k:calls.__setitem__("ast",calls["ast"]+1))
    vs=versions()
    client=CandidateClient(vs)
    seed={"assumptions":[],"harness_before":"","harness_after":""}
    result=generate_and_preregister(client,1,tmp_path,vs,{v["id"] for v in vs},seed,set(),set(),1024)
    assert (tmp_path/"round_1_prereg.json").is_file()
    assert result["prereg_sha256"]
    assert calls=={"compile":0,"ast":0}
    with pytest.raises(FileExistsError):
        generate_and_preregister(client,1,tmp_path,vs,{v["id"] for v in vs},seed,set(),set(),1024)

def test_falsification_and_convergence():
    vs=versions()
    alive={v["id"] for v in vs}
    prereg={"prereg_sha256":"locked","witnesses":[{"id":"w","predictions":[
        {"hypothesis_id":"H1@v1","hypothesis_sha256":"sha1","cited_clause_id":"c1","verdict":"safe"},
        {"hypothesis_id":"H2@v1","hypothesis_sha256":"sha2","cited_clause_id":"c2","verdict":"vulnerable"}]}]}
    current=[{"witness_id":"w","static_expectation":"alert","mechanical_axis":"direct_unguarded","scenario_tag":"a","counts_for_axis_gate":True}]
    log=[]
    assert apply_round(prereg,current,alive,log)==["H1@v1"]
    assert alive=={"H2@v1"} and log[0]["event"]=="prediction_falsified"
    observations=current+[
        {"witness_id":"p2","static_expectation":"alert","mechanical_axis":"non_exiting_check","scenario_tag":"b","counts_for_axis_gate":True},
        {"witness_id":"n1","static_expectation":"quiet","mechanical_axis":"early_return_guard","scenario_tag":"c","counts_for_axis_gate":True},
        {"witness_id":"n2","static_expectation":"quiet","mechanical_axis":"dominating_outer_rebind","scenario_tag":"d","counts_for_axis_gate":True},
        {"witness_id":"u","static_expectation":"undetermined","mechanical_axis":"unclassified","scenario_tag":"e","counts_for_axis_gate":False}]
    assert not converged(alive,observations,False)
    assert converged(alive,observations,True)
    assert split_observations(observations)["undetermined_ids"]==["u"]
    star=assemble_s_star(vs[1],observations,log)
    assert star["temporal_state"] is None and star["contract_roles"]

def test_stage_a_disk_handoff_and_seed_reverification(tmp_path):
    import runpy
    from varyroot_v2.stage_a.pipeline import run as run_stage_a
    from varyroot_v2.stage_b.intake import load_intake
    stage_a=runpy.run_path(str(Path(__file__).with_name("test_stage_a_pipeline.py")))
    out=tmp_path/"stage_a"
    bundle=run_stage_a(stage_a["SEED"],out,stage_a["FakeClient"](),max_tokens=512)
    assert bundle["seed_id"]=="npd_seed01"
    assert bundle["toolchain"]["compiler"]=="/usr/bin/clang-18"
    context=load_intake(out/"seed_bundle.json")
    assert len(context["alive"])==2
    assert {o["static_expectation"] for o in context["observations"]}=={"alert","quiet"}
    assert all(o["origin"]=="seed_intake" and o["prereg_sha256"]==bundle["source_sha256"]
               for o in context["observations"])

def test_stage_b_unresolved_at_round_limit(tmp_path):
    import runpy
    from varyroot_v2.stage_a.pipeline import run as run_stage_a
    from varyroot_v2.stage_b.pipeline import run as run_stage_b
    stage_a=runpy.run_path(str(Path(__file__).with_name("test_stage_a_pipeline.py")))
    source_dir=tmp_path/"a"
    run_stage_a(stage_a["SEED"],source_dir,stage_a["FakeClient"](),max_tokens=512)
    class NoCalls:
        calls=0
        spent=0.0
        def ask(self,*a,**k):
            pytest.fail("LLM called after round limit")
    result=run_stage_b(source_dir/"seed_bundle.json",tmp_path/"b",NoCalls(),max_rounds=0)
    assert result["status"]=="unresolved"
    assert result["static_proofs_and_split"]["stage_c_split"]["w_pos_ids"]==["w_seed_pos"]
    assert result["static_proofs_and_split"]["stage_c_split"]["w_neg_ids"]==["w_seed_neg"]
    assert (tmp_path/"b"/"calibration_bundle.json").is_file()

@pytest.mark.parametrize("first_revision_invalid",[False,True])
def test_full_extinction_revision_and_postfreeze_stress(tmp_path,monkeypatch,first_revision_invalid):
    import runpy
    from varyroot_v2.stage_a.pipeline import run as run_stage_a
    from varyroot_v2.stage_b import pipeline as module
    stage_a=runpy.run_path(str(Path(__file__).with_name("test_stage_a_pipeline.py")))
    source_dir=tmp_path/"a"
    run_stage_a(stage_a["SEED"],source_dir,stage_a["FakeClient"](),max_tokens=512)
    def fake_adjudicate(ident,*args,**kwargs):
        expectation={"w1":"alert","w2":"quiet","w3":"alert","w4":"quiet"}[ident]
        axis={"w1":"direct_unguarded","w2":"early_return_guard",
              "w3":"non_exiting_check","w4":"dominating_outer_rebind"}[ident]
        return {"witness_id":ident,"dynamic_verdict":"confirmed_trigger" if expectation=="alert" else "verified_guarded",
                "static_expectation":expectation,"proof_kind":"test_proof",
                "mechanical_axis":axis,"counts_for_axis_gate":True}
    monkeypatch.setattr(module,"adjudicate",fake_adjudicate)
    class Client:
        def __init__(self):
            self.calls=0
            self.spent=0.0
            self.revision_prompts=[]
        def ask(self,messages,*,max_tokens):
            self.calls+=1
            prompt=messages[0]["content"]
            if "Return JSON object with hypothesis:" in prompt:
                self.revision_prompts.append(prompt)
                evidence=json.loads(prompt.split("Local evidence=",1)[1].split(". JSON only.",1)[0])
                predictions=[{"witness_id":e["witness_id"],"verdict":e["truth"]} for e in evidence]
                if first_revision_invalid and len(self.revision_prompts)==1:
                    predictions=[]
                return {"hypothesis":{"id":"H_rev","scope":"C NPD",
                        "clauses":[{"clause_id":"rev.c1","text":"Revised null guard rule"}],
                        "predictions":predictions}}
            active=json.loads(prompt.split("; active=",1)[1].split("; covered_axes=",1)[0])
            round_two=len(active)==1
            identifiers=("w3","w4") if round_two else ("w1","w2")
            witnesses=[]
            for ident in identifiers:
                preds=[]
                for i,v in enumerate(active):
                    verdict=(("safe" if i==0 else "vulnerable") if ident in {"w1","w2"}
                             else ("vulnerable" if ident=="w3" else "safe"))
                    preds.append({"hypothesis_id":v["id"],
                                  "cited_clause_id":v["clauses"][0]["clause_id"],"verdict":verdict})
                witnesses.append({"id":ident,"scenario_tag":"scenario_"+ident,
                                  "source":source('if (!h) return -1;' if ident in {"w2","w4"} else "",ident),
                                  "execution":{**EXEC,"target_op":"case_"+ident},
                                  "predictions":preds,"model_hints":{}})
            return {"witnesses":witnesses}
    client=Client()
    result=module.run(source_dir/"seed_bundle.json",tmp_path/"b",client,max_rounds=2,max_tokens=1024)
    if first_revision_invalid:
        assert len(client.revision_prompts)==2
        assert "previous_error=revision_replay_failed:missing=" in client.revision_prompts[1]
    assert result["status"]=="calibrated"
    assert result["hypotheses_and_predictions"]["alive_ids"]==["H_rev@v1"]
    assert len(result["hypotheses_and_predictions"]["falsification_log"])==2
    assert result["hypotheses_and_predictions"]["rounds"][1]["mode"]=="stress_survivor"
    assert result["static_proofs_and_split"]["s_star"]["temporal_state"] is None
    by_id={o["witness_id"]:o for o in result["dynamic_observations"]}
    for ident in ("w_seed_pos","w_seed_neg","w1","w2","w3","w4"):
        assert by_id[ident]["source_relpath"]==f"witnesses/{ident}.c"
        assert (tmp_path/"b"/by_id[ident]["source_relpath"]).is_file()

def test_prereg_rejects_duplicate_witness_ids(tmp_path):
    vs=versions()
    client=CandidateClient(vs)
    original=client.ask
    def duplicate(*args,**kwargs):
        answer=original(*args,**kwargs)
        answer["witnesses"][1]["id"]="a"
        answer["witnesses"][1]["source"]=source("", "a")
        answer["witnesses"][1]["execution"]["target_op"]="case_a"
        return answer
    client.ask=duplicate
    with pytest.raises(ValueError):
        generate_and_preregister(client,1,tmp_path,vs,{v["id"] for v in vs},
                                 {"assumptions":[],"harness_before":"","harness_after":""},
                                 set(),set(),1024)
    assert not (tmp_path/"round_1_prereg.json").exists()

def test_sink_match_rejects_another_source_file(tmp_path,monkeypatch):
    from varyroot_v2.stage_b import adjudicator as module
    path=tmp_path/"x.c"
    path.write_text(source(""))
    actual=module.symbolize_sanitizer_log
    def wrong_file(raw,binary):
        info=actual(raw,binary)
        info["crash_file"]="/tmp/other.c"
        return info
    monkeypatch.setattr(module,"symbolize_sanitizer_log",wrong_file)
    result=module.adjudicate("w",path,EXEC,"case_x")
    assert result["dynamic_verdict"]=="confirmed_trigger"
    assert result["static_expectation"]=="undetermined"

def test_static_branch_fallback_is_quiet(tmp_path):
    result=adjudicate_source(tmp_path,'if (!h) { static struct hdr fallback = {9}; h = &fallback; }')
    assert result["dynamic_verdict"]=="verified_guarded"
    assert result["static_expectation"]=="quiet"
    assert result["proof_kind"]=="narrow_ast_dom_outer_rebind"

def test_b0_deduplicates_s0_equivalent_hypothesis(tmp_path):
    import runpy
    from varyroot_v2.stage_a.pipeline import run as run_stage_a
    from varyroot_v2.stage_b.intake import load_intake
    stage_a=runpy.run_path(str(Path(__file__).with_name("test_stage_a_pipeline.py")))
    out=tmp_path/"a"
    run_stage_a(stage_a["SEED"],out,stage_a["FakeClient"](),max_tokens=512)
    path=out/"seed_bundle.json"
    bundle=json.loads(path.read_text())
    bundle["hypotheses"][0]["clauses"]=[dict(c) for c in bundle["s0"]["clauses"]]
    path.write_text(json.dumps(bundle))
    context=load_intake(path)
    assert context["alive"]=={"H2@v1"}
    assert len(context["versions"])==2

def test_duplicate_ast_ignores_case_function_name(tmp_path):
    seen=set()
    a=tmp_path/"a.c"
    b=tmp_path/"b.c"
    a.write_text(source('if (!h) return -1;',ident="a"))
    b.write_text(source('if (!h) return -1;',ident="b"))
    first=adjudicate("a",a,{**EXEC,"target_op":"case_a"},"case_a",seen_ast=seen)
    second=adjudicate("b",b,{**EXEC,"target_op":"case_b"},"case_b",seen_ast=seen)
    assert first["ast_sha256"]==second["ast_sha256"]
    assert second["reason"]=="duplicate_ast"

@pytest.mark.parametrize("field,value", [("family","uaf"),("language","c++"),("oracle","other")])
def test_b0_rejects_unsupported_scope_before_any_execution(tmp_path,monkeypatch,field,value):
    from varyroot_v2.stage_b import intake
    bundle={"status":"ready_for_stage_b","seed_id":"s","family":"npd","language":"c",
            "std":"c11","oracle":"ubsan_asan","target_function":"case_x",
            "harness_files":{"before":"harness_before.c","after":"harness_after.c"},
            "toolchain":{},"source_sha256":"abc","assumptions":[],
            "introduced_macros_and_stubs":[],"trigger_args":["null"],"benign_args":[["ok"]],
            "oracle_observations":{"before":"confirmed_trigger","after":"guarded_on_input"},
            "s0":{"id":"S0","scope":"C NPD","clauses":[{"clause_id":"s","text":"s"}]},
            "hypotheses":[{"id":"H1","scope":"C NPD","clauses":[{"clause_id":"h","text":"h"}]}]}
    bundle[field]=value
    path=tmp_path/"seed_bundle.json"
    path.write_text(json.dumps(bundle))
    for name in bundle["harness_files"].values():
        (tmp_path/name).write_text(source('if (!h) return -1;'))
    monkeypatch.setattr(intake,"adjudicate",lambda *a,**k: pytest.fail("executed unsupported scope"))
    with pytest.raises(ValueError):
        intake.load_intake(path)

def test_prereg_defers_preprocessing_to_clang(tmp_path):
    vs=versions()
    client=CandidateClient(vs)
    original=client.ask
    def with_directive(*args,**kwargs):
        answer=original(*args,**kwargs)
        answer["witnesses"][0]["source"]='#include "local.h"\n'+answer["witnesses"][0]["source"]
        return answer
    client.ask=with_directive
    prereg=generate_and_preregister(client,1,tmp_path,vs,{v["id"] for v in vs},
                                    {"assumptions":[],"harness_before":"","harness_after":""},
                                    set(),set(),1024)
    assert prereg["witnesses"][0]["source"].startswith('#include "local.h"')


def test_guarded_run_requires_return_marker(tmp_path):
    path=tmp_path/"x.c"
    path.write_text(source('if (!h) return -1;').replace('printf("VR_RET=%d\\n",value);','puts("done");'))
    result=adjudicate("w",path,EXEC,"case_x")
    assert result["dynamic_verdict"]=="unobserved_or_invalid"
    assert result["static_expectation"]=="undetermined"

def test_b0_rejects_tampered_after_harness(tmp_path):
    import runpy
    from varyroot_v2.stage_a.pipeline import run as run_stage_a
    from varyroot_v2.stage_b.intake import load_intake
    stage_a=runpy.run_path(str(Path(__file__).with_name("test_stage_a_pipeline.py")))
    out=tmp_path/"a"
    run_stage_a(stage_a["SEED"],out,stage_a["FakeClient"](),max_tokens=512)
    path=out/"harness_after.c"
    path.write_text(path.read_text()+"\n")
    with pytest.raises(ValueError):
        load_intake(out/"seed_bundle.json")

def test_prediction_hash_is_injected_by_python(tmp_path):
    vs=versions()
    client=CandidateClient(vs)
    original=client.ask
    prompts=[]
    def without_hash(*args,**kwargs):
        prompts.append(args[0][0]["content"])
        answer=original(*args,**kwargs)
        for witness in answer["witnesses"]:
            for prediction in witness["predictions"]:
                prediction.pop("hypothesis_sha256")
        return answer
    client.ask=without_hash
    prereg=generate_and_preregister(client,1,tmp_path,vs,{v["id"] for v in vs},
                                    {"assumptions":[],"harness_before":"","harness_after":""},
                                    set(),set(),1024)
    for witness in prereg["witnesses"]:
        for prediction in witness["predictions"]:
            assert prediction["hypothesis_sha256"]==next(v["sha256"] for v in vs if v["id"]==prediction["hypothesis_id"])
    assert all(v["sha256"] not in prompts[0] for v in vs)
    assert "hypothesis_sha256" not in prompts[0]

def test_prediction_error_codes_are_precise(tmp_path):
    vs=versions()
    for field,value,expected in (("verdict","maybe","invalid_verdict"),
                                  ("cited_clause_id","missing","invalid_clause_id:missing"),
                                  ("hypothesis_sha256","wrong","invalid_hypothesis_sha256")):
        client=CandidateClient(vs)
        original=client.ask
        def bad(*args,**kwargs):
            answer=original(*args,**kwargs)
            answer["witnesses"][0]["predictions"][0][field]=value
            return answer
        client.ask=bad
        with pytest.raises(ValueError,match=expected):
            generate_and_preregister(client,1,tmp_path,vs,{v["id"] for v in vs},
                                     {"assumptions":[],"harness_before":"","harness_after":""},
                                     set(),set(),1024)

def test_non_exiting_check_axis(tmp_path):
    result=adjudicate_source(tmp_path,'if (!h) { log_err("bad"); }')
    assert result["dynamic_verdict"]=="confirmed_trigger"
    assert result["mechanical_axis"]=="non_exiting_check"

def test_format_failure_retries_same_round_with_diagnostic(tmp_path,monkeypatch):
    from varyroot_v2.stage_b import pipeline
    from varyroot_v2.stage_b import witness_gen
    before=tmp_path/"before.c"; after=tmp_path/"after.c"
    before.write_text(source("",ident="seedp"))
    after.write_text(source('if (!h) return -1;',ident="seedn"))
    vs=versions()
    context={"seed":{"seed_id":"s","assumptions":[]},"versions":vs,"alive":{v["id"] for v in vs},
             "observations":[{"witness_id":"w_seed_pos","static_expectation":"alert","mechanical_axis":"direct_unguarded","scenario_tag":"seed_before","counts_for_axis_gate":True},
                             {"witness_id":"w_seed_neg","static_expectation":"quiet","mechanical_axis":"early_return_guard","scenario_tag":"seed_after","counts_for_axis_gate":True}],
             "seen_ast":set(),"paths":{"before":before,"after":after}}
    monkeypatch.setattr(pipeline,"load_intake",lambda _:context)
    monkeypatch.setattr(pipeline,"adjudicate",lambda ident,*a,**k:
        {"witness_id":ident,"static_expectation":"undetermined","mechanical_axis":"unclassified","counts_for_axis_gate":False})
    class RetryClient(CandidateClient):
        def __init__(self,versions):
            super().__init__(versions)
            self.prompts=[]
            self.spent=0.0
        def ask(self,messages,*,max_tokens):
            self.prompts.append(messages[0]["content"])
            answer=super().ask(messages,max_tokens=max_tokens)
            if self.calls==1:
                answer["witnesses"][0]["predictions"][0]["verdict"]="maybe"
            return answer
    client=RetryClient(vs)
    result=pipeline.run(tmp_path/"seed_bundle.json",tmp_path/"out",client,max_rounds=1,max_tokens=1024)
    assert client.calls==2
    assert "invalid_verdict" in client.prompts[1]
    assert [r["round"] for r in result["hypotheses_and_predictions"]["rounds"]]==[1]
    assert (tmp_path/"out"/"round_1_prereg.json").is_file()

def test_witness_line_count_boundaries(tmp_path):
    vs=versions()
    client=CandidateClient(vs)
    original=client.ask
    ten='#include <stdio.h>\nint case_a(void) {\n int *p = 0;\n if (!p) return -1;\n return *p;\n}\nint main(void) {\n printf("VR_RET=%d\\\\n",case_a());\n return 0;\n}\n'
    def boundary(*args,**kwargs):
        answer=original(*args,**kwargs)
        answer["witnesses"][0]["source"]=ten
        other=answer["witnesses"][1]["source"]
        answer["witnesses"][1]["source"]="\n"*(60-len(other.splitlines()))+other
        return answer
    client.ask=boundary
    prereg=generate_and_preregister(client,1,tmp_path,vs,{v["id"] for v in vs},
                                    {"assumptions":[],"harness_before":"","harness_after":""},set(),set(),1024)
    assert [len(w["source"].splitlines()) for w in prereg["witnesses"]]==[10,60]
    def too_short(*args,**kwargs):
        answer=original(*args,**kwargs)
        answer["witnesses"][0]["source"]="x\n"*9
        return answer
    client.ask=too_short
    with pytest.raises(ValueError,match="wrong_line_count:9"):
        generate_and_preregister(client,2,tmp_path,vs,{v["id"] for v in vs},
                                 {"assumptions":[],"harness_before":"","harness_after":""},set(),set(),1024)


def test_pipeline_passes_separate_axis_catalog_and_prior_outcomes(tmp_path,monkeypatch):
    from varyroot_v2.stage_b import pipeline
    before=tmp_path/"before.c"; after=tmp_path/"after.c"
    before.write_text(source("",ident="seedp"))
    after.write_text(source('if (!h) return -1;',ident="seedn"))
    vs=versions()
    context={"seed":{"seed_id":"s","assumptions":[]},"versions":vs,
             "alive":{v["id"] for v in vs},
             "observations":[
                 {"witness_id":"w_seed_pos","scenario_tag":"seed_before",
                  "mechanical_axis":"direct_unguarded","static_expectation":"alert",
                  "proof_kind":"sanitizer_sink_match","dynamic_verdict":"confirmed_trigger",
                  "counts_for_axis_gate":True},
                 {"witness_id":"w_seed_neg","scenario_tag":"seed_after",
                  "mechanical_axis":"early_return_guard","static_expectation":"quiet",
                  "proof_kind":"narrow_ast_dom_early_return","dynamic_verdict":"verified_guarded",
                  "counts_for_axis_gate":True}],
             "seen_ast":set(),"paths":{"before":before,"after":after}}
    monkeypatch.setattr(pipeline,"load_intake",lambda _:context)
    monkeypatch.setattr(pipeline,"adjudicate",lambda ident,*a,**k:
        {"witness_id":ident,"dynamic_verdict":"verified_guarded",
         "static_expectation":"undetermined","proof_kind":"outside_narrow_whitelist",
         "reason":"complex_guard","mechanical_axis":"unclassified",
         "counts_for_axis_gate":False})
    class Client:
        def __init__(self):
            self.calls=0
            self.spent=0.0
            self.prompts=[]
        def ask(self,messages,*,max_tokens):
            self.calls+=1
            prompt=messages[0]["content"]
            self.prompts.append(prompt)
            ids=[("a","b"),("a","e"),("c","d")][self.calls-1]
            witnesses=[]
            for ident in ids:
                predictions=[{"hypothesis_id":v["id"],
                              "cited_clause_id":v["clauses"][0]["clause_id"],
                              "verdict":"safe" if i==0 else "vulnerable"}
                             for i,v in enumerate(vs)]
                witnesses.append({"id":ident,"scenario_tag":f"tag_{ident}_{self.calls}",
                                  "source":source("",ident),
                                  "execution":{**EXEC,"target_op":"case_"+ident},
                                  "predictions":predictions,"model_hints":{}})
            return {"witnesses":witnesses}
    client=Client()
    result=pipeline.run(tmp_path/"seed_bundle.json",tmp_path/"out",client,
                        max_rounds=2,max_tokens=1024)
    assert client.calls==3
    axes=json.loads(client.prompts[0].split("; covered_axes=",1)[1]
                    .split("; previous_validation_error=",1)[0])
    assert axes["missing_for_w_pos"]==["alias_or_branch","conditional_rebind","non_exiting_check","nonnull_lib_sink"]
    assert axes["missing_for_w_neg"]==["defensive_param_getter","dominating_outer_rebind","early_goto_guard","positive_branch_guard"]
    prior=json.loads(client.prompts[1].split("; prior_outcomes=",1)[1]
                     .split(". JSON only.",1)[0])
    assert {o["id"] for o in prior}=={"w_seed_pos","w_seed_neg","a","b"}
    assert {"id":"a","scenario_tag":"tag_a_1","mechanical_axis":"unclassified",
            "static_expectation":"undetermined","proof_kind":"outside_narrow_whitelist",
            "dynamic_verdict":"verified_guarded","reason":"complex_guard"} in prior
    assert "duplicate_witness_id" in client.prompts[2]
    assert "Avoid repeating duplicate_ast and outside_narrow_whitelist patterns" in client.prompts[1]
    assert all(text in client.prompts[1] for text in (
        "Avoid repeating duplicate_ast and outside_narrow_whitelist patterns from prior_outcomes. ",
        "do not copy project-specific wrapper helpers", "main must return 0",
        "follows a provable W+ or W- axis",
        "benign_did_not_reach_sink", "benign_failed_or_crashed"))
    assert [r["round"] for r in result["hypotheses_and_predictions"]["rounds"]]==[1,2]
    assert (tmp_path/"out"/"round_2_prereg.json").is_file()

def test_seen_ids_change_only_after_successful_preregistration(tmp_path):
    vs=versions()
    client=CandidateClient(vs)
    seed={"assumptions":[],"harness_before":"","harness_after":""}
    seen_ids={"seed"}
    seen_tags=set()
    seen_text_hashes=set()
    generate_and_preregister(client,1,tmp_path,vs,{v["id"] for v in vs},seed,
                             seen_tags,seen_text_hashes,1024,seen_ids=seen_ids)
    assert seen_ids=={"seed","a","b"}
    with pytest.raises(ValueError,match="duplicate_witness_id"):
        generate_and_preregister(client,2,tmp_path,vs,{v["id"] for v in vs},seed,
                                 seen_tags,seen_text_hashes,1024,seen_ids=seen_ids)
    assert seen_ids=={"seed","a","b"}
    assert not (tmp_path/"round_2_prereg.json").exists()

def test_revise_top_level_predictions_still_requires_exact_replay():
    from varyroot_v2.stage_b.calibrator import revise
    vs=versions()
    observations=[
        {"witness_id":"p","static_expectation":"alert","mechanical_axis":"direct_unguarded"},
        {"witness_id":"n","static_expectation":"quiet","mechanical_axis":"early_return_guard"}]
    good=[{"witness_id":"p","verdict":"vulnerable"},
          {"witness_id":"n","verdict":"safe"}]
    class Client:
        def __init__(self,predictions):
            self.predictions=predictions
            self.prompt=""
        def ask(self,messages,*,max_tokens):
            self.prompt=messages[0]["content"]
            return {"hypothesis":{"scope":"C NPD",
                    "clauses":[{"clause_id":"rev.c1","text":"rule"}]},
                    "predictions":self.predictions}
    client=Client(good)
    result=revise(client,vs,observations,1024,diagnostic="earlier_error")
    assert result["id"]=="H_rev@v1"
    assert "previous_error=earlier_error" in client.prompt
    assert '[{"witness_id": "<id>", "verdict": "vulnerable" | "safe"}]' in client.prompt
    assert client.prompt.startswith("Return JSON object with hypothesis:")
    for predictions,detail in (
        ({"p":"vulnerable","n":"safe"},"expected_list"),
        (good[:1],"missing=n"),
        (good+[{"witness_id":"extra","verdict":"safe"}],"extra=extra"),
        ([good[0],{"witness_id":"n","verdict":"vulnerable"}],"wrong=n")):
        with pytest.raises(ValueError,match="revision_replay_failed:"+detail):
            revise(Client(predictions),vs,observations,1024)


def test_revision_scope_diagnostic_retries_and_accepts_top_level_json():
    from varyroot_v2.stage_b.calibrator import revise
    from varyroot_v2.stage_b.pipeline import _revise_with_retry
    observations=[
        {"witness_id":"p","static_expectation":"alert","mechanical_axis":"direct_unguarded"},
        {"witness_id":"n","static_expectation":"quiet","mechanical_axis":"early_return_guard"}]
    predictions=[{"witness_id":"p","verdict":"vulnerable"},
                 {"witness_id":"n","verdict":"safe"}]
    clauses=[{"clause_id":"rev.c1","text":"C NPD rule"}]
    class Client:
        def __init__(self):
            self.prompts=[]
        def ask(self,messages,*,max_tokens):
            self.prompts.append(messages[0]["content"])
            if len(self.prompts)==1:
                return {"hypothesis":{"scope":"","clauses":clauses,"predictions":predictions}}
            return {"scope":"C NPD","clauses":clauses,"predictions":predictions}
    client=Client()
    revision=_revise_with_retry(client,versions(),observations,1024)
    assert revision["id"]=="H_rev@v1"
    assert "previous_error=invalid_revision:scope_must_be_nonempty_string" in client.prompts[1]
    assert "hypothesis.scope must be a non-empty plain string" in client.prompts[0]
    for scope in (None,42,"   "):
        class InvalidClient:
            def ask(self,*args,**kwargs):
                return {"hypothesis":{"scope":scope,"clauses":clauses}}
        with pytest.raises(ValueError,match="invalid_revision:scope_must_be_nonempty_string"):
            revise(InvalidClient(),versions(),observations,1024)
    class MissingClient:
        def ask(self,*args,**kwargs):
            return {}
    with pytest.raises(ValueError,match="invalid_revision:missing_hypothesis_object"):
        revise(MissingClient(),versions(),observations,1024)
    for bad_clauses,code in (
        ([], "invalid_revision:clauses_must_be_nonempty_list"),
        ([{"clause_id":"","text":"rule"}],
         "invalid_revision_clauses:each_clause_needs_clause_id_and_text")):
        class InvalidClausesClient:
            def ask(self,*args,**kwargs):
                return {"hypothesis":{"scope":"C NPD","clauses":bad_clauses}}
        with pytest.raises(ValueError,match=code):
            revise(InvalidClausesClient(),versions(),observations,1024)



def test_nonnull_lib_call_is_alert_axis(tmp_path):
    text=source("").replace("    return h->len;",
        "    struct hdr out = {0};\n    memcpy(&out, h, sizeof(out));\n    return out.len;")
    path=tmp_path/"lib.c"; path.write_text(text)
    result=adjudicate("w_lib",path,EXEC,"case_x")
    assert result["static_expectation"]=="alert",result
    assert result["proof_kind"]=="sanitizer_sink_match"
    assert result["mechanical_axis"]=="nonnull_lib_sink"
    assert result["sink_match"]


def test_early_goto_guard_requires_label_after_sink(tmp_path):
    valid=source("if (!h) { goto done; }").replace(
        "    return h->len;","    return h->len;\ndone: return -1;")
    path=tmp_path/"goto.c"; path.write_text(valid)
    result=adjudicate("w_goto",path,EXEC,"case_x")
    assert result["static_expectation"]=="quiet",result
    assert result["proof_kind"]=="narrow_ast_dom_early_goto"
    assert result["mechanical_axis"]=="early_goto_guard"
    invalid=source("if (!h) { goto done; }\ndone: return -1;")
    path.write_text(invalid)
    bad=adjudicate("w_bad_goto",path,EXEC,"case_x")
    assert bad["proof_kind"]=="outside_narrow_whitelist"


def test_positive_branch_guard_is_quiet(tmp_path):
    text=source("").replace("    return h->len;",
        "    if (h) { return h->len; }\n    return -1;")
    path=tmp_path/"positive.c"; path.write_text(text)
    result=adjudicate("w_positive",path,EXEC,"case_x")
    assert result["static_expectation"]=="quiet",result
    assert result["proof_kind"]=="narrow_ast_positive_branch"
    assert result["mechanical_axis"]=="positive_branch_guard"


def test_defensive_param_getter_requires_pointer_only_guard(tmp_path):
    text=source("").replace(
        "struct hdr *alloc_hdr(const char *raw);",
        "struct hdr *alloc_hdr(const char *raw);\n"
        "static struct hdr *unwrap_hdr(struct hdr *x) { if (!x) { return NULL; } return x; }")
    text=text.replace("    struct hdr *h = alloc_hdr(raw);",
        "    struct hdr *a = alloc_hdr(raw);\n"
        "    if (!a) { return -1; }\n"
        "    struct hdr *h = unwrap_hdr(a);")
    path=tmp_path/"getter.c"; path.write_text(text)
    result=adjudicate("w_getter",path,EXEC,"case_x")
    assert result["static_expectation"]=="quiet",result
    assert result["proof_kind"]=="narrow_ast_defensive_getter"
    assert result["mechanical_axis"]=="defensive_param_getter"
    invalid=text.replace(
        "unwrap_hdr(struct hdr *x) { if (!x) { return NULL; } return x; }",
        "unwrap_hdr(struct hdr *x, int fail) { if (!x) { return NULL; } "
        "if (fail) { return NULL; } return x; }").replace(
        "unwrap_hdr(a);","unwrap_hdr(a, 0);")
    path.write_text(invalid)
    bad=adjudicate("w_bad_getter",path,EXEC,"case_x")
    assert bad["proof_kind"]=="outside_narrow_whitelist"
    invalid=text.replace("return x; }","return (x = NULL); }")
    path.write_text(invalid)
    bad=adjudicate("w_bad_getter_assignment",path,EXEC,"case_x")
    assert bad["proof_kind"]=="outside_narrow_whitelist"


def test_base_bundle_inherits_proved_witnesses_and_covered_axes(tmp_path,monkeypatch):
    from varyroot_v2.stage_b import pipeline
    seed_paths={}
    for side,ident,guard in (("before","seedp",""),("after","seedn","if (!h) return -1;")):
        path=tmp_path/f"{side}.c";path.write_text(source(guard,ident))
        seed_paths[side]=path
    seed_obs=[{"witness_id":"w_seed_pos","scenario_tag":"seed_before",
               "mechanical_axis":"direct_unguarded","static_expectation":"alert",
               "proof_kind":"sanitizer_sink_match","dynamic_verdict":"confirmed_trigger",
               "counts_for_axis_gate":True},
              {"witness_id":"w_seed_neg","scenario_tag":"seed_after",
               "mechanical_axis":"early_return_guard","static_expectation":"quiet",
               "proof_kind":"narrow_ast_dom_early_return","dynamic_verdict":"verified_guarded",
               "counts_for_axis_gate":True}]
    vs=versions()
    monkeypatch.setattr(pipeline,"load_intake",lambda _:{
        "seed":{"seed_id":"s","family":"npd","assumptions":[]},
        "paths":seed_paths,"versions":vs,"alive":{v["id"] for v in vs},
        "observations":seed_obs,"seen_ast":set()})
    base_dir=tmp_path/"base"; (base_dir/"witnesses").mkdir(parents=True)
    old=[]
    for ident,axis,expectation,guard in (
        ("old_pos","alias_or_branch","alert","if (h) h = alloc_hdr(raw);"),
        ("old_neg","dominating_outer_rebind","quiet","if (!h) return -1;")):
        (base_dir/"witnesses"/f"{ident}.c").write_text(source(guard,ident))
        old.append({"witness_id":ident,"origin":"generated",
                    "source_relpath":f"witnesses/{ident}.c","scenario_tag":ident,
                    "ast_sha256":"sha_"+ident,"mechanical_axis":axis,
                    "static_expectation":expectation,"counts_for_axis_gate":True,
                    "dynamic_verdict":"confirmed_trigger" if expectation=="alert" else "verified_guarded",
                    "proof_kind":"proof"})
    base={"family":"npd","seed_id":"s","status":"calibrated",
          "hypotheses_and_predictions":{"versions":vs,"alive_ids":[vs[0]["id"]],
                                         "falsification_log":[]},
          "dynamic_observations":old,
          "static_proofs_and_split":{"stage_c_split":{"w_pos_ids":["old_pos"],
              "w_neg_ids":["old_neg"],"undetermined_ids":[]}}}
    base_path=base_dir/"calibration_bundle.json";base_path.write_text(json.dumps(base))
    captured={}
    def generate(*args,**kwargs):
        captured.update(kwargs)
        return {"witnesses":[],"mode":"stress_survivor","prereg_sha256":"prereg"}
    monkeypatch.setattr(pipeline,"generate_and_preregister",generate)
    class Client:
        calls=0
        spent=0.0
        def ask(self,*a,**k):pytest.fail("LLM called")
    out=tmp_path/"out"
    result=pipeline.run(tmp_path/"seed.json",out,Client(),max_rounds=1,
                        base_bundle=base_path)
    assert {o["witness_id"] for o in result["dynamic_observations"]}=={
        "w_seed_pos","w_seed_neg","old_pos","old_neg"}
    assert result["hypotheses_and_predictions"]["alive_ids"]==[vs[0]["id"]]
    assert captured["covered_axes"]["w_pos"]==["alias_or_branch","direct_unguarded"]
    assert captured["covered_axes"]["w_neg"]==["dominating_outer_rebind","early_return_guard"]
    assert "alias_or_branch" not in captured["covered_axes"]["missing_for_w_pos"]
    assert "dominating_outer_rebind" not in captured["covered_axes"]["missing_for_w_neg"]
    assert {"old_pos","old_neg"}<=captured["seen_ids"]
    assert (out/"witnesses"/"old_pos.c").read_bytes()==(base_dir/"witnesses"/"old_pos.c").read_bytes()
    assert (out/"old_pos.observation.json").is_file()


@pytest.mark.parametrize("field,bad",[("family","dbz"),("seed_id","other")])
def test_base_bundle_rejects_wrong_family_or_seed(tmp_path,monkeypatch,field,bad):
    from varyroot_v2.stage_b import pipeline
    context={"seed":{"seed_id":"s","family":"npd"},"paths":{},
             "versions":[],"alive":set(),"observations":[],"seen_ast":set()}
    monkeypatch.setattr(pipeline,"load_intake",lambda _:context)
    base={"family":"npd","seed_id":"s","status":"calibrated",
          "hypotheses_and_predictions":{"versions":[],"alive_ids":["H@v1"],
                                         "falsification_log":[]},
          "dynamic_observations":[],
          "static_proofs_and_split":{"stage_c_split":{"w_pos_ids":[],
              "w_neg_ids":[],"undetermined_ids":[]}}}
    base[field]=bad
    path=tmp_path/"base.json";path.write_text(json.dumps(base))
    with pytest.raises(ValueError,match="incompatible_base_bundle"):
        pipeline.run(tmp_path/"seed.json",tmp_path/"out",object(),base_bundle=path)


def _real_style_seed_context(tmp_path):
    before=tmp_path/'before.c'; after=tmp_path/'after.c'
    before.write_text(source('',ident='seedp'))
    after.write_text(source('if (!h) return -1;',ident='seedn'))
    vs=versions()
    observations=[
        {'witness_id':'w_seed_pos','origin':'seed_intake','scenario_tag':'seed_before',
         'mechanical_axis':'unclassified','static_expectation':'undetermined',
         'dynamic_verdict':'confirmed_trigger','sanitizer_exit_code':1,
         'sanitizer_stderr':'AddressSanitizer: heap-use-after-free',
         'proof_kind':'outside_narrow_whitelist','counts_for_axis_gate':False},
        {'witness_id':'w_seed_neg','origin':'seed_intake','scenario_tag':'seed_after',
         'mechanical_axis':'unclassified','static_expectation':'undetermined',
         'dynamic_verdict':'verified_guarded','sanitizer_exit_code':0,
         'sanitizer_stderr':'','proof_kind':'outside_narrow_whitelist',
         'counts_for_axis_gate':False}]
    return {'seed':{'seed_id':'s','family':'npd','assumptions':[],
                    'oracle_observations':{'before':'confirmed_trigger','after':'remediated_on_input'}},
            'paths':{'before':before,'after':after},'versions':vs,
            'alive':{v['id'] for v in vs},'observations':observations,'seen_ast':set()}


def test_real_seed_undetermined_enters_round_one(tmp_path,monkeypatch):
    from varyroot_v2.stage_b import pipeline
    context=_real_style_seed_context(tmp_path)
    monkeypatch.setattr(pipeline,'load_intake',lambda _:context)
    client=CandidateClient(context['versions']); client.spent=0.0
    result=pipeline.run(tmp_path/'seed.json',tmp_path/'out',client,max_rounds=1,max_tokens=1024)
    split=result['static_proofs_and_split']['stage_c_split']
    assert result['diagnostic']!='seed_intake_not_proven'
    assert client.calls>0 and (tmp_path/'out'/'round_1_prereg.json').is_file()
    assert {'w_seed_pos','w_seed_neg'}<=set(split['undetermined_ids'])
    assert not {'w_seed_pos','w_seed_neg'} & set(split['w_pos_ids']+split['w_neg_ids'])


@pytest.mark.parametrize('failure',['negative_exit','negative_stderr','positive_no_trigger','no_alive'])
def test_seed_dynamic_fail_closed(tmp_path,monkeypatch,failure):
    from varyroot_v2.stage_b import pipeline
    context=_real_style_seed_context(tmp_path)
    pos,neg=context['observations']
    if failure=='no_alive':
        context['alive']=set()
    else:
        pos['static_expectation']='alert'; neg['static_expectation']='quiet'
        if failure=='negative_exit': neg['sanitizer_exit_code']=1
        elif failure=='negative_stderr': neg['sanitizer_stderr']='runtime error: invalid access'
        else:
            pos['sanitizer_exit_code']=0
            pos['dynamic_verdict']='unobserved_or_invalid'
    monkeypatch.setattr(pipeline,'load_intake',lambda _:context)
    class NoCalls:
        calls=0; spent=0.0
        def ask(self,*args,**kwargs): pytest.fail('unexpected LLM call')
    result=pipeline.run(tmp_path/'seed.json',tmp_path/'out',NoCalls(),max_rounds=0)
    assert result['status']=='unresolved'
    assert result['diagnostic']=='seed_intake_not_proven'


def test_base_bundle_seed_contradiction_still_fails_closed(tmp_path,monkeypatch):
    from varyroot_v2.stage_b import pipeline
    context=_real_style_seed_context(tmp_path)
    pos,neg=context['observations']
    pos['static_expectation']='alert'; neg['static_expectation']='quiet'
    pos['sanitizer_exit_code']=0; pos['dynamic_verdict']='unobserved_or_invalid'
    monkeypatch.setattr(pipeline,'load_intake',lambda _:context)
    vs=context['versions']
    base={'family':'npd','seed_id':'s','status':'calibrated',
          'hypotheses_and_predictions':{'versions':vs,'alive_ids':[vs[0]['id']],
                                        'falsification_log':[]},
          'dynamic_observations':[],
          'static_proofs_and_split':{'stage_c_split':{'w_pos_ids':[],
              'w_neg_ids':[],'undetermined_ids':[]}}}
    path=tmp_path/'base.json'; path.write_text(json.dumps(base))
    class NoCalls:
        calls=0; spent=0.0
        def ask(self,*args,**kwargs): pytest.fail('unexpected LLM call')
    result=pipeline.run(tmp_path/'seed.json',tmp_path/'out',NoCalls(),max_rounds=0,base_bundle=path)
    assert result['status']=='unresolved'
    assert result['diagnostic']=='seed_intake_not_proven'
