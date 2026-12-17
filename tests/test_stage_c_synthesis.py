import hashlib
import json
from pathlib import Path
import pytest

from varyroot_v2.core.codeql import CSV_COLUMNS
from varyroot_v2.stage_d.pack_loader import load_packs


def _pack(root):
    pack=root/"demo"
    pack.mkdir()
    (pack/"qlpack.yml").write_text("name: varyroot/generic-npd\nversion: 0.0.1\ndependencies:\n  codeql/cpp-all: 12.2.0\n")
    (pack/"generic_npd_contract.qll").write_text("import cpp\npredicate customNullableReturn(FunctionCall call) { none() }\n")
    meta={"slots":["contract_nullable_return"],"slot_priorities":{"contract_nullable_return":1},
          "default_priority":9,"contract_signatures":{"customNullableReturn":"FunctionCall call"},
          "contract_file":"generic_npd_contract.qll","csv_columns":list(CSV_COLUMNS)}
    (pack/"pack.json").write_text(json.dumps(meta))
    files=sorted(p.name for p in pack.iterdir())
    (pack/"SHA256SUMS").write_text("".join(
        hashlib.sha256((pack/name).read_bytes()).hexdigest()+"  "+name+"\n" for name in files))
    return pack


def test_pack_verify_and_stage_d_share_validation(tmp_path):
    from varyroot_v2.core.pack_verify import verify_pack_dir
    pack=_pack(tmp_path)
    assert verify_pack_dir(pack)["path"]==pack.resolve()
    assert load_packs(tmp_path)[0]["path"]==pack.resolve()
    (pack/"extra.txt").write_text("unlisted")
    with pytest.raises(ValueError):
        verify_pack_dir(pack)
    with pytest.raises(ValueError):
        load_packs(tmp_path)



def test_create_database_compiles_each_c_file_without_linking(tmp_path):
    from tempfile import TemporaryDirectory
    from varyroot_v2.core.config import TMP_ROOT
    from varyroot_v2.core.codeql import create_database, rmtree_readonly
    src=tmp_path/"src"
    src.mkdir()
    (src/"one.c").write_text("int main(void) { return 1; }\n")
    (src/"two.c").write_text("int main(void) { return 2; }\n")
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as work:
        work=Path(work)
        db=create_database(src,["one.c","two.c"],work/"db")
        assert (db/"codeql-database.yml").is_file()
        cache=work/"cache"
        (cache/"nested").mkdir(parents=True)
        (cache/"nested"/"x").write_text("x")
        (cache/"nested"/"x").chmod(0o400)
        (cache/"nested").chmod(0o500)
        rmtree_readonly(cache)
        assert not cache.exists()
    assert not (work/"db").exists()



def test_c0_intake_builds_flat_training_db_and_rejects_bad_join(tmp_path):
    from tempfile import TemporaryDirectory
    from varyroot_v2.core.config import TMP_ROOT
    from varyroot_v2.stage_c.intake import load_intake
    bundle_dir=tmp_path/"stage_b"
    witness_dir=bundle_dir/"witnesses"
    witness_dir.mkdir(parents=True)
    (witness_dir/"w_seed_pos.c").write_text("int main(void) { int *p=0; return *p; }\n")
    (witness_dir/"w_seed_neg.c").write_text("int main(void) { int x=1; int *p=&x; return *p; }\n")
    witness_bytes={"w_seed_pos":b"int main(void) { int *p=0; return *p; }\n",
                   "w_seed_neg":b"int main(void) { int x=1; int *p=&x; return *p; }\n"}
    observations=[
        {"witness_id":wid,"source_relpath":f"witnesses/{wid}.c",
         "target_function":"main","target_sink_spans":[{"begin":[1,38],"end":[1,39]}],
         "static_expectation":expectation,"mechanical_axis":axis,
         "source_sha256":hashlib.sha256(witness_bytes[wid]).hexdigest()}
        for wid,expectation,axis in (
            ("w_seed_pos","alert","direct_unguarded"),
            ("w_seed_neg","quiet","early_return_guard"))]
    winner={"id":"H1@v1","scope":"C NPD","clauses":[{"clause_id":"c1","text":"rule"}]}
    winner["sha256"]=hashlib.sha256(json.dumps(winner,sort_keys=True,separators=(",",":"),
                                      ensure_ascii=False).encode("utf-8")).hexdigest()
    bundle={"seed_id":"test","status":"calibrated",
            "hypotheses_and_predictions":{"versions":[{"id":"S0@v1"},winner],
                                           "alive_ids":[winner["id"]]},
            "dynamic_observations":observations,
            "static_proofs_and_split":{"s_star":{"contract_roles":["customNullableReturn"],
                "winner_id":winner["id"],"winner_sha256":winner["sha256"],
                "scope":winner["scope"],"clauses":winner["clauses"]},
                "stage_c_split":{"w_pos_ids":["w_seed_pos"],"w_neg_ids":["w_seed_neg"],
                                 "undetermined_ids":[]}}}
    path=bundle_dir/"calibration_bundle.json"
    path.write_text(json.dumps(bundle))
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as work:
        work=Path(work)
        ctx=load_intake(path,work/"train")
        assert (ctx["db_train"]/"codeql-database.yml").is_file()
        assert ctx["witness_relpath"]=={"w_seed_pos":"w_seed_pos.c","w_seed_neg":"w_seed_neg.c"}
        bundle["dynamic_observations"].append(dict(observations[0]))
        path.write_text(json.dumps(bundle))
        with pytest.raises(ValueError,match="duplicate_witness_id"):
            load_intake(path,work/"bad1")
        bundle["dynamic_observations"].pop()
        bundle["dynamic_observations"][0].pop("target_sink_spans")
        path.write_text(json.dumps(bundle))
        with pytest.raises(ValueError,match="invalid_target_sink_spans"):
            load_intake(path,work/"bad2")



def test_scaffold_has_locked_contract_slots_and_two_14_column_entries(tmp_path):
    from varyroot_v2.stage_c.scaffold import (
        render_scaffold, DECLARED_SLOTS, CONTRACT_SLOTS, HOOK_SIGNATURES)
    result=render_scaffold(tmp_path,{"contract_roles":["customNullableReturn",
        "customNullableOutputValue","customNonnullArgument"]},stem="npd")
    assert "varyroot/generic-npd" in (tmp_path/"qlpack.yml").read_text()
    contract=(tmp_path/"generic_npd_contract.qll").read_text()
    assert contract.startswith("import cpp\n")
    assert "predicate customNullableReturn(FunctionCall call) { none() }" in contract
    assert set(CONTRACT_SLOTS)<=set(DECLARED_SLOTS)
    assert HOOK_SIGNATURES["customNonnullArgument"]=="FunctionCall call, int index"
    for mode in ("q0","qstar"):
        text=(tmp_path/f"generic_npd_{mode}.ql").read_text()
        assert f"import generic_npd_{mode}_lib" in text
        assert "sourceCallName" in text
        assert "count(Expr s | site(s, sink, _))" in text
        assert all(" as "+column in text for column in CSV_COLUMNS)
    assert "bbDominates" in result["spec_card"]
    with pytest.raises(ValueError):
        render_scaffold(tmp_path,{"contract_roles":["customNullableReturn"]},stem="bad_name")



@pytest.mark.parametrize("expression,begin,end",[
    ("*p",[4,10],[4,11]),
    ("p->field",[5,8],[5,15]),
    ("p[i]",[6,9],[6,12]),
])
def test_bounded_span_intersection_for_c_dereferences(expression,begin,end):
    from varyroot_v2.stage_c.gates import spans_intersect
    ast={"begin":begin,"end":end}
    row={"sl":str(begin[0]),"sc":str(begin[1]),"el":str(end[0]),"ec":str(end[1])}
    assert spans_intersect(row,ast)
    row["sc"]=str(end[1]+1)
    row["ec"]=str(end[1]+2)
    assert not spans_intersect(row,ast)


def test_gate4b_checks_literals_without_rejecting_predicate_names():
    from varyroot_v2.stage_c.gates import check_static_candidate, GateError
    allowed='import generic_npd_contract\npredicate early_return_guard() { true }\npredicate alias_branch() { true }\n'
    check_static_candidate(allowed,{"alloc_hdr","case_w1","w_seed_pos.c"})
    for bad in ('"alloc_hdr"','"case_*"','getStartLine() = 10'):
        with pytest.raises(GateError):
            check_static_candidate(allowed+bad,{"alloc_hdr","case_w1","w_seed_pos.c"})



def test_scaffold_entry_compiles_in_offline_container():
    from tempfile import TemporaryDirectory
    from varyroot_v2.core.config import TMP_ROOT
    from varyroot_v2.core.codeql import compile_pack, rmtree_readonly
    from varyroot_v2.stage_c.scaffold import render_scaffold
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        root=Path(temp)
        scaffold=render_scaffold(root/"pack",{"contract_roles":[
            "customNullableReturn","customNullableOutputValue","customNonnullArgument"]})
        for mode in ("q0","qstar"):
            (scaffold["root"]/f"generic_npd_{mode}_lib.qll").write_text(
                "import cpp\nimport generic_npd_contract\n"
                "predicate site(Expr source, Expr sink, string slot) { none() }\n"
                "predicate alert(Expr source, Expr sink) { none() }\n"
                "predicate gap(Expr source, Expr sink) { none() }\n")
        cache=root/"cache"
        try:
            compile_pack(scaffold["root"],list(scaffold["entries"].values()),cache,root/"logs")
        finally:
            rmtree_readonly(cache)



def test_synthesizer_keeps_q0_blind_and_retries_with_sanitized_error(monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    context={"s0":{"id":"S0@v1","scope":"C NPD","clauses":[]},
             "s_star":{"id":"S*","guards":{"true_guards":[],"false_guards":[]}},
             "sources":{"w1":"SECRET_TRAINING_SOURCE"},
             "by_id":{"w1":{"target_sink_spans":[{"begin":[1,1],"end":[1,2]}],
                             "mechanical_axis":"direct_unguarded"}},
             "w_pos_ids":["w1"],"w_neg_ids":[]}
    scaffold={"spec_card":"bbDominates","stem":"npd","contract_roles":["customNullableReturn"],
              "entries":{"q0":Path("generic_npd_q0.ql"),"qstar":Path("generic_npd_qstar.ql")}}
    attempts=[]
    def gate(mode,qll,*args,**kwargs):
        attempts.append(mode)
        if len(attempts)==1:
            raise gates.GateError("compiler said SECRET_TRAINING_SOURCE in case_w1.c")
        return {"gate5_probe":{"delta":1} if mode=="qstar_calibrated" else None}
    monkeypatch.setattr(gates,"run_gates",gate)
    class Client:
        def __init__(self):
            self.prompts=[]
        def ask(self,messages,*,max_tokens):
            self.prompts.append(messages[0]["content"])
            return {"qll":"import cpp\nimport generic_npd_contract\n","notes":"brief"}
    client=Client()
    result=synthesizer.run_synthesis(client,context,scaffold,max_rounds=2,max_tokens=1024)
    assert result["status"]=="ready_to_freeze"
    assert attempts==["q0_baseline","q0_baseline","qstar_calibrated"]
    assert all("SECRET_TRAINING_SOURCE" not in prompt for prompt in client.prompts[:2])
    assert "case_w1.c" not in client.prompts[1]
    assert "SECRET_TRAINING_SOURCE" in client.prompts[2]



def test_freeze_pack_loads_in_stage_d_and_holdout_lock_rejects_tampering(tmp_path):
    import shutil
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.packager import (
        freeze_pack, verify_holdout_dir, evaluate_holdout_once, HoldoutAlreadyEvaluatedError)
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":[
        "customNullableReturn","customNullableOutputValue","customNonnullArgument"]})
    context={"bundle":{"seed_id":"s1"},"calibration_bundle_sha256":"digest"}
    lib=("import cpp\nimport generic_npd_contract\n"
         "predicate site(Expr source, Expr sink, string slot) { none() }\n"
         "predicate alert(Expr source, Expr sink) { none() }\n"
         "predicate gap(Expr source, Expr sink) { none() }\n")
    frozen=freeze_pack(tmp_path/"pack"/"generic-npd-s1",context,scaffold,lib,lib,
                       pack_key="generic-npd-s1")
    assert len(list(frozen["path"].iterdir()))==8
    assert load_packs(tmp_path/"pack")[0]["pack_key"]=="generic-npd-s1"
    fixture=Path(__file__).parent/"fixtures"/"npd_holdout"
    holdout=tmp_path/"holdout"
    shutil.copytree(fixture,holdout)
    anchor,manifest=verify_holdout_dir(holdout)
    assert len(manifest["cases"])==4
    out=tmp_path/"holdout_eval.json"
    out.write_text("{}")
    with pytest.raises(HoldoutAlreadyEvaluatedError):
        evaluate_holdout_once(frozen["path"],holdout,anchor,out)
    out.unlink()
    (holdout/"blind_direct.c").write_text("tampered")
    with pytest.raises(ValueError):
        evaluate_holdout_once(frozen["path"],holdout,anchor,out)



def test_pipeline_locks_holdout_before_intake_and_freezes_after_synthesis(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import pipeline
    events=[]
    def verify(_):
        events.append("holdout_anchor")
        return "anchor",{"cases":[]}
    def intake(*args):
        events.append("intake")
        return {"s_star":{"contract_roles":["customNullableReturn",
            "customNullableOutputValue","customNonnullArgument"]},
            "bundle":{"seed_id":"s"},"calibration_bundle_sha256":"digest"}
    def synth(*args,**kwargs):
        events.append("synthesis")
        return {"status":"ready_to_freeze","q0_lib":"q0","qstar_lib":"qstar",
                "q0_rounds":[{"round":1,"passed":True}],
                "qstar_rounds":[{"round":1,"passed":True}],
                "gate5_probe":{"delta":1},"diagnostic":""}
    def freeze(*args,**kwargs):
        events.append("freeze")
        return {"path":tmp_path/"pack","sha256sums_hash":"packhash"}
    def evaluate(*args):
        events.append("holdout_eval")
        return {"evaluated_once":True}
    monkeypatch.setattr(pipeline,"verify_holdout_dir",verify)
    monkeypatch.setattr(pipeline,"load_intake",intake)
    monkeypatch.setattr(pipeline,"run_synthesis",synth)
    monkeypatch.setattr(pipeline,"freeze_pack",freeze)
    monkeypatch.setattr(pipeline,"evaluate_holdout_once",evaluate)
    class Client:
        calls=0
        spent=0.0
    audit=pipeline.run(tmp_path/"input.json",tmp_path/"out",Client(),
                       holdout_dir=tmp_path/"sealed")
    assert events==["holdout_anchor","intake","synthesis","freeze","holdout_eval"]
    assert audit["status"]=="frozen"
    assert (tmp_path/"out"/"synth_audit.json").is_file()



MINIMAL_NPD_Qll = """
import cpp
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import generic_npd_contract

predicate nullableSource(Expr source, string slot) {
  exists(FunctionCall call |
    source = call and
    (call.getTarget().hasName("malloc") and slot = "std_nullable_return"
     or customNullableReturn(call) and slot = "contract_nullable_return")
  )
}
private predicate declaredSecondaryHooks(Expr value) {
  exists(string slot | customNullableOutputValue(value, slot))
  or exists(FunctionCall call, int index |
    value = call and customNonnullArgument(call, index))
}
predicate site(Expr source, Expr sink, string slot) {
  nullableSource(source, slot) and
  exists(Expr pointer |
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    DataFlow::localExprFlow(source, pointer) and
    directDereferencedByOperation(sink, pointer)
  )
}
predicate guarded(Expr source, Expr sink) {
  exists(GuardCondition guard, Expr checked |
    DataFlow::localExprFlow(source, checked) and
    guard.ensuresEq(checked, 0, sink.getBasicBlock(), false)
  )
}
predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and not guarded(source, sink)
}
predicate gap(Expr source, Expr sink) { none() }
"""


def test_real_codeql_training_gates_and_contract_probe():
    from tempfile import TemporaryDirectory
    from varyroot_v2.core.config import TMP_ROOT
    from varyroot_v2.core.codeql import create_database
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.gates import run_gates
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        root=Path(temp)
        src=root/"src"
        src.mkdir()
        sources={
            "pos":"#include <stdlib.h>\nint eval_pos(void) {\n  int *p = malloc(sizeof(int));\n  return *p;\n}\n",
            "neg":"#include <stdlib.h>\nint eval_neg(void) {\n  int *p = malloc(sizeof(int));\n  if (!p) { return -1; }\n  return *p;\n}\n"}
        by_id={}
        for ident,source in sources.items():
            (src/(ident+".c")).write_text(source)
            lines=source.splitlines()
            line_no=next(i for i,line in enumerate(lines,1) if "return *p;" in line)
            col=lines[line_no-1].index("*p")+1
            by_id[ident]={"target_function":"eval_"+ident,
                          "target_sink_spans":[{"begin":[line_no,col],"end":[line_no,col+1]}]}
        db=create_database(src,["pos.c","neg.c"],root/"db")
        scaffold=render_scaffold(root/"scaffold",{"contract_roles":[
            "customNullableReturn","customNullableOutputValue","customNonnullArgument"]})
        context={"db_train":db,"w_pos_ids":["pos"],"w_neg_ids":["neg"],
                 "by_id":by_id,"witness_relpath":{"pos":"pos.c","neg":"neg.c"},
                 "forbidden_literals":{"pos.c","neg.c","eval_pos","eval_neg"}}
        baseline=run_gates("q0_baseline",MINIMAL_NPD_Qll,scaffold,context)
        assert baseline["receipt"]["found_in_cache"]
        calibrated=run_gates("qstar_calibrated",MINIMAL_NPD_Qll,scaffold,context)
        assert calibrated["gate5_probe"]["delta"]>=1



def test_multi_tu_collisions_are_localized_before_training_codeql(tmp_path):
    from tempfile import TemporaryDirectory
    from varyroot_v2.core.config import TMP_ROOT
    from varyroot_v2.stage_c.intake import load_intake
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.gates import run_gates, _alerts
    bundle_dir=tmp_path/"stage_b"
    witness_dir=bundle_dir/"witnesses"
    witness_dir.mkdir(parents=True)
    sources={}
    observations=[]
    for ident,guard,expectation in (
        ("w_seed_pos","","alert"),
        ("w_seed_neg",'  if (!h) { log_err("bad"); return -1; }\n',"quiet")):
        source=("#include <stdlib.h>\n"
                "int parse_hdr(int n);\n"
                "void log_err(const char *m) { (void)m; }\n"
                "int parse_hdr(int n) {\n"
                "  int *h = malloc(sizeof(int));\n"
                +guard+"  return *h;\n"
                "}\n")
        sources[ident]=source
        (witness_dir/f"{ident}.c").write_text(source)
        lines=source.splitlines()
        line_no=next(i for i,line in enumerate(lines,1) if "return *h;" in line)
        col=lines[line_no-1].index("*h")+1
        observations.append({"witness_id":ident,"source_relpath":f"witnesses/{ident}.c",
            "target_function":"parse_hdr",
            "target_sink_spans":[{"begin":[line_no,col],"end":[line_no,col+1]}],
            "static_expectation":expectation,"mechanical_axis":"direct_unguarded",
            "source_sha256":hashlib.sha256(source.encode("utf-8")).hexdigest()})
    winner={"id":"H1@v1","scope":"C NPD","clauses":[{"clause_id":"c1","text":"rule"}]}
    winner["sha256"]=hashlib.sha256(json.dumps(winner,sort_keys=True,separators=(",",":"),
                                      ensure_ascii=False).encode("utf-8")).hexdigest()
    bundle={"seed_id":"collision_test","status":"calibrated",
            "hypotheses_and_predictions":{"versions":[{"id":"S0@v1"},winner],
                                           "alive_ids":[winner["id"]]},
            "dynamic_observations":observations,
            "static_proofs_and_split":{"s_star":{"contract_roles":["customNullableReturn"],
                "winner_id":winner["id"],"winner_sha256":winner["sha256"],
                "scope":winner["scope"],"clauses":winner["clauses"]},
                "stage_c_split":{"w_pos_ids":["w_seed_pos"],"w_neg_ids":["w_seed_neg"],
                                 "undetermined_ids":[]}}}
    path=bundle_dir/"calibration_bundle.json"
    path.write_text(json.dumps(bundle))
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        root=Path(temp)
        context=load_intake(path,root/"train")
        for ident,source in sources.items():
            copied=(root/"train"/"db_train_src"/f"{ident}.c").read_text()
            assert "static int parse_hdr(int n);" in copied
            assert "static int parse_hdr(int n) {" in copied
            assert "static void log_err(const char *m) { (void)m; }" in copied
            assert len(copied.splitlines())==len(source.splitlines())
            sink_line=observations[0 if ident=="w_seed_pos" else 1]["target_sink_spans"][0]["begin"][0]
            assert copied.splitlines()[sink_line-1]==source.splitlines()[sink_line-1]
            assert context["sources"][ident]==source
            assert (witness_dir/f"{ident}.c").read_text()==source
        scaffold=render_scaffold(root/"scaffold",{"contract_roles":[
            "customNullableReturn","customNullableOutputValue","customNonnullArgument"]})
        result=run_gates("qstar_calibrated",MINIMAL_NPD_Qll,scaffold,context,gate5=False)
        rows=result["rows"]
        pos=observations[0]
        assert len(_alerts(rows,"w_seed_pos.c","parse_hdr",pos["target_sink_spans"]))>=1
        assert _alerts(rows,"w_seed_neg.c","parse_hdr")==[]


def test_training_gate_rejects_missing_positive_and_negative_false_alert():
    from varyroot_v2.stage_c.gates import check_training_rows, GateError
    span={"begin":[4,10],"end":[4,11]}
    context={"w_pos_ids":["p"],"w_neg_ids":["n"],
             "witness_relpath":{"p":"p.c","n":"n.c"},
             "by_id":{"p":{"target_function":"eval_p","target_sink_spans":[span]},
                      "n":{"target_function":"eval_n","target_sink_spans":[span]}}}
    positive={"path":"p.c","function":"eval_p","kind":"alert",
              "sl":"4","sc":"10","el":"4","ec":"11"}
    check_training_rows("qstar_calibrated",[positive],context)
    missed={**positive,"sc":"20","ec":"21"}
    with pytest.raises(GateError,match="missing_w_pos"):
        check_training_rows("qstar_calibrated",[missed],context)
    negative={**positive,"path":"n.c","function":"eval_n"}
    with pytest.raises(GateError,match="false_alert_w_neg"):
        check_training_rows("qstar_calibrated",[positive,negative],context)


def test_gate5_rejects_zero_contract_increment(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":[
        "customNullableReturn","customNullableOutputValue","customNonnullArgument"]})
    monkeypatch.setattr(gates.codeql,"create_database",lambda *a,**k:tmp_path/"db")
    monkeypatch.setattr(gates,"_compile_and_run",lambda *a,**k:({"exit_code":0},[]))
    with pytest.raises(gates.GateError,match="contract_probe_no_increment"):
        gates._probe_delta(MINIMAL_NPD_Qll,scaffold)



def test_real_stage_b_mock_output_is_directly_accepted_by_c0(tmp_path):
    import runpy
    from tempfile import TemporaryDirectory
    from varyroot_v2.core.config import TMP_ROOT
    from varyroot_v2.stage_a.pipeline import run as run_stage_a
    from varyroot_v2.stage_b.pipeline import run as run_stage_b
    from varyroot_v2.stage_c.intake import load_intake
    stage_a=runpy.run_path(str(Path(__file__).with_name("test_stage_a_pipeline.py")))
    stage_b=runpy.run_path(str(Path(__file__).with_name("test_stage_b_calibration.py")))
    make_source=stage_b["source"]
    seed_dir=tmp_path/"a"
    run_stage_a(stage_a["SEED"],seed_dir,stage_a["FakeClient"](),max_tokens=512)
    class Client:
        def __init__(self):
            self.calls=0
            self.spent=0.0
            self.active=[]
        def ask(self,messages,*,max_tokens):
            self.calls+=1
            prompt=messages[0]["content"]
            if "witnesses:" not in prompt:
                clauses=json.loads(prompt.split("; clauses=",1)[1].split("; source=",1)[0])
                clause_id=clauses[0]["clause_id"]
                if len(self.active)>1:
                    first=clause_id==self.active[0]["clauses"][0]["clause_id"]
                    verdict="safe" if first or "fallback" in prompt else "vulnerable"
                else:
                    verdict="safe" if "return -2" in prompt else "vulnerable"
                return {"cited_clause_id":clause_id,"verdict":verdict}
            self.active=json.loads(prompt.split("; active=",1)[1].split("; covered_axes=",1)[0])
            first=len(self.active)>1
            specs=(("nonexit",'if (!h) { log_err("bad"); }'),
                   ("rebind","static struct hdr fallback = {9};\n    if (!h) { h = &fallback; }")) if first else (
                   ("ret2","if (!h) { return -2; }"),
                   ("nonexit2",'if (!h) { log_err("again"); }'))
            witnesses=[]
            for ident,guard in specs:
                witnesses.append({"id":ident,"scenario_tag":"scenario_"+ident,
                                  "source":make_source(guard,ident),
                                  "execution":{"mode":"argv","trigger_args":["null"],
                                               "benign_args":[["ok"]],
                                               "target_op":"case_"+ident,"oracle":"ubsan_asan"},
                                  "model_hints":{}})
            return {"witnesses":witnesses}
    bundle=run_stage_b(seed_dir/"seed_bundle.json",tmp_path/"b",Client(),max_rounds=2)
    assert bundle["status"]=="calibrated"
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as work:
        context=load_intake(tmp_path/"b"/"calibration_bundle.json",Path(work)/"c")
        assert (context["db_train"]/"codeql-database.yml").is_file()
        for ident in context["w_pos_ids"]+context["w_neg_ids"]:
            assert context["by_id"][ident]["target_sink_spans"]
            assert (tmp_path/"b"/context["by_id"][ident]["source_relpath"]).is_file()



def test_holdout_manifest_matches_clang_ast_sink_spans():
    from varyroot_v2.core.sandbox import dump_ast_json
    from varyroot_v2.stage_c.packager import verify_holdout_dir
    fixture=Path(__file__).parent/"fixtures"/"npd_holdout"
    _,manifest=verify_holdout_dir(fixture)
    assert sorted(c["expected"] for c in manifest["cases"])==["alert","alert","quiet","quiet"]
    for case in manifest["cases"]:
        path=fixture/case["source_relpath"]
        source=path.read_text()
        tree=dump_ast_json(path)
        def walk(node):
            if isinstance(node,dict):
                yield node
                for child in node.get("inner",[]):
                    yield from walk(child)
        function=next(n for n in tree.get("inner",[]) if n.get("kind")=="FunctionDecl"
                      and n.get("name")==case["target_function"] and n.get("inner"))
        sink=next(n for n in walk(function) if n.get("kind")=="MemberExpr" and n.get("isArrow"))
        def point(loc,end):
            offset=loc["offset"]+(loc.get("tokLen",1)-1 if end else 0)
            return [source.count("\n",0,offset)+1,offset-source.rfind("\n",0,offset)]
        assert case["target_sink_spans"]==[{
            "begin":point(sink["range"]["begin"],False),
            "end":point(sink["range"]["end"],True)}]



def test_holdout_evaluates_frozen_pack_once_with_independent_caches(tmp_path):
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.packager import (
        freeze_pack, verify_holdout_dir, evaluate_holdout_once, HoldoutAlreadyEvaluatedError)
    fixture=Path(__file__).parent/"fixtures"/"npd_holdout"
    anchor,_=verify_holdout_dir(fixture)
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":[
        "customNullableReturn","customNullableOutputValue","customNonnullArgument"]})
    frozen=freeze_pack(tmp_path/"pack"/"generic-npd-test",
                       {"bundle":{"seed_id":"test"},"calibration_bundle_sha256":"test"},
                       scaffold,MINIMAL_NPD_Qll,MINIMAL_NPD_Qll,pack_key="generic-npd-test")
    out=tmp_path/"holdout_eval.json"
    result=evaluate_holdout_once(frozen["path"],fixture,anchor,out)
    assert result["evaluated_once"] is True
    assert result["pre_synth_holdout_sha256"]==result["post_freeze_holdout_sha256"]
    for mode in ("q0","qstar"):
        assert sum(result[mode][k] for k in ("tp","fp","fn","tn"))==4
    with pytest.raises(HoldoutAlreadyEvaluatedError):
        evaluate_holdout_once(frozen["path"],fixture,anchor,out)


def test_gate1_keeps_precise_slot_error(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":[
        "customNullableReturn","customNullableOutputValue","customNonnullArgument"]})
    monkeypatch.setattr(gates,"_compile_and_run",lambda *a,**k:
                        (_ for _ in ()).throw(gates.GateError("undeclared_slot")))
    with pytest.raises(gates.GateError,match="^undeclared_slot$"):
        gates._candidate_cell("qstar_calibrated",MINIMAL_NPD_Qll,scaffold,tmp_path/"db")



def test_scaffold_accepts_declared_hook_subset(tmp_path):
    from varyroot_v2.stage_c.scaffold import render_scaffold
    result=render_scaffold(tmp_path,{"contract_roles":["customNullableReturn"]})
    assert result["contract_roles"]==["customNullableReturn"]
    assert "customNonnullArgument" not in (tmp_path/"generic_npd_contract.qll").read_text()



def test_create_database_rejects_escaping_or_symlink_sources(tmp_path):
    from varyroot_v2.core.codeql import create_database
    src=tmp_path/"src"
    src.mkdir()
    outside=tmp_path/"outside.c"
    outside.write_text("int x;\n")
    (src/"linked.c").symlink_to(outside)
    with pytest.raises(ValueError):
        create_database(src,["../outside.c"],tmp_path/"db1")
    with pytest.raises(ValueError):
        create_database(src,["linked.c"],tmp_path/"db2")
    alias=tmp_path/"alias"
    alias.symlink_to(src,target_is_directory=True)
    with pytest.raises(ValueError):
        create_database(alias,["linked.c"],tmp_path/"db3")



def test_query_failure_preserves_container_log(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from varyroot_v2.core import codeql
    db=tmp_path/"db"
    db.mkdir()
    (db/"codeql-database.yml").write_text("name: test\n")
    query=tmp_path/"query.ql"
    query.write_text("select 1")
    cache=tmp_path/"cache"
    cache.mkdir()
    def fail(cmd,**kwargs):
        mount=next(cmd[i+1] for i,value in enumerate(cmd[:-1]) if value=="-v"
                   and cmd[i+1].endswith(":/out:rw"))
        work=Path(mount.split(":/out:rw",1)[0])
        (work/"query.log").write_text("compile diagnostic")
        return SimpleNamespace(returncode=1)
    monkeypatch.setattr(codeql.subprocess,"run",fail)
    log=tmp_path/"kept.log"
    with pytest.raises(RuntimeError,match="codeql_cell_failed"):
        codeql.run_query(db,query,cache=cache,timeout=1,log_path=log)
    assert log.read_text()=="compile diagnostic"



def test_gate2_rejects_known_codeql_antipatterns():
    from varyroot_v2.stage_c.gates import _check_antipatterns, GateError
    for qll in ("getASuccessor+(", "getAPredecessor+(",
                "bindingset[x]\npragma[noinline]"):
        with pytest.raises(GateError,match="ql_antipattern"):
            _check_antipatterns(qll)
    _check_antipatterns("predicate early_return_guard() { true }")


def test_q0_compile_feedback_is_redacted_but_run_failure_stays_generic(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":[
        "customNullableReturn","customNullableOutputValue","customNonnullArgument"]})
    forbidden={"alloc_hdr","case_long.c","case"}
    def fail_compile(pack,query,db,logs):
        logs.mkdir(parents=True)
        (logs/"compile.log").write_text(
            "noise\nERROR: unresolved alloc_hdr at case_long.c\n")
        raise RuntimeError("codeql_pack_compile_failed")
    monkeypatch.setattr(gates,"_compile_and_run",fail_compile)
    with pytest.raises(gates.GateError) as caught:
        gates._candidate_cell("q0_baseline","qll",scaffold,tmp_path/"db",
                              forbidden_literals=forbidden)
    assert str(caught.value).startswith("codeql_compile_error:")
    assert "ERROR:" in str(caught.value)
    assert "alloc_hdr" not in str(caught.value)
    assert "case_long.c" not in str(caught.value)
    def fail_run(pack,query,db,logs):
        logs.mkdir(parents=True)
        (logs/"compile.log").write_text("compile was fine")
        (logs/"query.log").write_text("query execution failed")
        raise RuntimeError("codeql_cell_failed")
    monkeypatch.setattr(gates,"_compile_and_run",fail_run)
    with pytest.raises(gates.GateError,match="^candidate_query_compile_or_run_failed$"):
        gates._candidate_cell("q0_baseline","qll",scaffold,tmp_path/"db",
                              forbidden_literals=forbidden)
    with pytest.raises(gates.GateError,match="query execution failed"):
        gates._candidate_cell("qstar_calibrated","qll",scaffold,tmp_path/"db")


def test_q0_error_rechecks_compile_diagnostic_and_screens_other_errors():
    from varyroot_v2.stage_c.synthesizer import _q0_error
    forbidden={"case_long.c","alloc_hdr"}
    message=_q0_error(ValueError("codeql_compile_error:bad case_long.c alloc_hdr"),
                      forbidden_literals=forbidden)
    assert message=="codeql_compile_error:bad <redacted> <redacted>"
    assert _q0_error(ValueError("candidate_query_failed:case_long.c"),
                     forbidden_literals=forbidden)=="candidate_query_failed"
    assert _q0_error(ValueError(
        "ql_antipattern: unanchored_guard_bbdominates"))==(
        "ql_antipattern: unanchored_guard_bbdominates")



def test_client_sends_low_reasoning_and_rejects_invalid_effort(tmp_path,monkeypatch):
    import io
    from varyroot_v2.core import llm
    key=tmp_path/"dummy.key"
    key.write_text("sk-test")
    key.chmod(0o600)
    seen={}
    payload={"choices":[{"finish_reason":"stop","message":{"content":"{}"}}],
             "usage":{"prompt_tokens":10,"completion_tokens":2,
                      "prompt_cache_hit_tokens":0,"prompt_cache_miss_tokens":10}}
    def fake_urlopen(req,timeout):
        seen["body"]=json.loads(req.data)
        seen["timeout"]=timeout
        return io.BytesIO(json.dumps(payload).encode())
    monkeypatch.setattr(llm,"urlopen",fake_urlopen)
    client=llm.Client(key,1.0,tmp_path/"ledger.json")
    assert client.ask([{"role":"user","content":"JSON only."}],reasoning_effort="low")=={}
    assert seen["body"]["reasoning_effort"]=="low"
    assert seen["timeout"]==420
    with pytest.raises(ValueError,match="^invalid_reasoning_effort$"):
        client.ask([{"role":"user","content":"JSON only."}],reasoning_effort="medium")


def test_synthesis_reasoning_levels_and_truncation_fallback(monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    assert synthesizer._q0_error(ValueError("truncated_llm_response"))=="truncated_llm_response"
    context={"s0":{"id":"S0@v1"},"s_star":{"id":"S*"},
             "sources":{},"by_id":{},"w_pos_ids":[],"w_neg_ids":[]}
    scaffold={"spec_card":"bbDominates","stem":"npd","contract_roles":[],
              "entries":{}}
    calls=[]
    class Client:
        def ask(self,messages,*,max_tokens,reasoning_effort):
            calls.append((reasoning_effort,messages[0]["content"]))
            if len(calls)==2:
                raise ValueError("truncated_llm_response")
            return {"qll":"import cpp"}
    monkeypatch.setattr(gates,"run_gates",lambda mode,*args,**kwargs:
                        {"gate5_probe":{"delta":1} if mode=="qstar_calibrated" else None})
    result=synthesizer.run_synthesis(Client(),context,scaffold,max_rounds=2,max_tokens=1024)
    assert result["status"]=="ready_to_freeze"
    assert [effort for effort,_ in calls]==["high","high","low"]
    assert "previous_error=truncated_llm_response" in calls[2][1]
    assert result["qstar_rounds"][0]["diagnostic"]=="truncated_llm_response"



def test_scaffold_card_names_cpp_1220_apis_and_private_helpers(tmp_path):
    from varyroot_v2.stage_c.scaffold import render_scaffold
    card=render_scaffold(tmp_path,{"contract_roles":["customNullableReturn"]})["spec_card"]
    for api in ("private predicate","semmle.code.cpp.controlflow.Dominance",
                "semmle.code.cpp.controlflow.Nullness","getLValue()","getRValue()",
                "getTarget()","getDeclaration()","NotExpr","AddressOfExpr",
                "getBasicBlock()","getCondition()","getThen()","getElse()",
                "getAStmt()","getStmt(int)","getLastStmt()"):
        assert api in card
    assert "A .qll library file must contain only imports and predicate definitions" in card


def test_synthesis_retries_with_own_previous_qll_through_fifth_q0_round(monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    context={"s0":{"id":"S0@v1"},"s_star":{"id":"S*"},
             "sources":{"w1":"SECRET_TRAINING_SOURCE"},
             "by_id":{"w1":{"target_sink_spans":[],"mechanical_axis":"direct_unguarded"}},
             "w_pos_ids":["w1"],"w_neg_ids":[]}
    scaffold={"spec_card":"cpp","stem":"npd","contract_roles":[],"entries":{}}
    outputs=["q0_a",ValueError("truncated_llm_response"),"q0_b","q0_c",
             "q0_d","qstar_a","qstar_b"]
    prompts=[]
    class Client:
        def ask(self,messages,*,max_tokens):
            prompts.append(messages[0]["content"])
            item=outputs[len(prompts)-1]
            if isinstance(item,Exception):
                raise item
            return {"qll":item}
    def gate(mode,qll,*args):
        if qll!="q0_d" and qll!="qstar_b":
            raise gates.GateError("compile_failed")
        return {"gate5_probe":{"delta":1} if mode=="qstar_calibrated" else None}
    monkeypatch.setattr(gates,"run_gates",gate)
    result=synthesizer.run_synthesis(Client(),context,scaffold,max_rounds=5,max_tokens=1024)
    assert result["status"]=="ready_to_freeze"
    assert result["pack_mode"]=="paired"
    assert len(result["q0_rounds"])==5
    assert [x["passed"] for x in result["q0_rounds"]]==[False]*4+[True]
    assert "previous_qll=" not in prompts[0]
    for index,prior in ((1,"q0_a"),(2,"q0_a"),(3,"q0_b"),(4,"q0_c")):
        assert "; previous_qll="+json.dumps(prior) in prompts[index]
        assert "Make minimal targeted edits" in prompts[index]
    assert all("SECRET_TRAINING_SOURCE" not in prompt for prompt in prompts[:5])
    assert "previous_qll=" not in prompts[5]
    assert "compiling_q0_baseline" not in prompts[5]
    assert "SECRET_TRAINING_SOURCE" in prompts[5]
    assert "compiling_q0_baseline" not in prompts[6]
    assert "; previous_qll="+json.dumps("qstar_a") in prompts[6]
    assert result["qstar_rounds"]==[
        {"round":1,"passed":False,"diagnostic":"compile_failed"},
        {"round":2,"passed":True}]



def test_qstar_compile_feedback_keeps_first_error_in_long_log(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":["customNullableReturn"]})
    def fail_compile(pack,query,db,logs):
        logs.mkdir(parents=True)
        (logs/"compile.log").write_text(
            "preamble\nERROR: first syntax error\n"
            +("ERROR: cascading select conflict\n"*150))
        raise RuntimeError("codeql_pack_compile_failed")
    monkeypatch.setattr(gates,"_compile_and_run",fail_compile)
    with pytest.raises(gates.GateError) as caught:
        gates._candidate_cell("qstar_calibrated","qll",scaffold,tmp_path/"db")
    message=str(caught.value)
    assert message.startswith("candidate_query_failed:ERROR: first syntax error")
    assert len(message)<=len("candidate_query_failed:")+1200


def test_training_rows_report_all_positive_misses_and_negative_alerts():
    from varyroot_v2.stage_c.gates import check_training_rows, GateError
    ids=("p1","p2","n1","n2")
    context={"w_pos_ids":["p1","p2"],"w_neg_ids":["n1","n2"],
             "witness_relpath":{ident:ident+".c" for ident in ids},
             "by_id":{ident:{"target_function":"eval_"+ident,
                              "target_sink_spans":[{"begin":[4,10],"end":[4,11]}]}
                      for ident in ids}}
    rows=[{"path":ident+".c","function":"eval_"+ident,"kind":"alert",
           "sl":"4","sc":"10","el":"4","ec":"11"} for ident in ("n1","n2")]
    with pytest.raises(GateError) as caught:
        check_training_rows("qstar_calibrated",rows,context)
    assert str(caught.value)=="missing_w_pos:p1,p2;false_alert_w_neg:n1,n2;rows(alert=2,gap=0);details=miss:p1[no_row]|miss:p2[no_row]|false:n1[?@L4]|false:n2[?@L4]"
    rows.append({"path":"p1.c","function":"eval_p1","kind":"gap",
                 "sl":"4","sc":"10","el":"4","ec":"11"})
    with pytest.raises(GateError) as caught:
        check_training_rows("qstar_calibrated",rows,context)
    assert str(caught.value)=="missing_w_pos:p1,p2;false_alert_w_neg:n1,n2;rows(alert=2,gap=1);details=miss:p1[gap:?@L4]|miss:p2[no_row]|false:n1[?@L4]|false:n2[?@L4]"




def test_training_rows_details_distinguish_wrong_span_gap_and_no_row():
    from varyroot_v2.stage_c.gates import check_training_rows, GateError
    ids=("p_wrong","p_gap","p_none","n1")
    context={"w_pos_ids":list(ids[:3]),"w_neg_ids":["n1"],
             "witness_relpath":{ident:ident+".c" for ident in ids},
             "by_id":{ident:{"target_function":"eval_"+ident,
                             "target_sink_spans":[{"begin":[4,10],"end":[4,11]}]}
                      for ident in ids}}
    def row(ident,kind,slot,line):
        return {"path":ident+".c","function":"eval_"+ident,"kind":kind,
                "slot":slot,"sl":str(line),"sc":"10","el":str(line),"ec":"11"}
    rows=[row("p_wrong","alert","other_slot",8),
          row("p_gap","gap","gap_slot",9),
          row("n1","alert","std_oob_index",10),
          row("n1","alert","std_neg_index",10),
          row("n1","alert","std_oob_index",10)]
    with pytest.raises(GateError) as caught:
        check_training_rows("qstar_calibrated",rows,context)
    assert str(caught.value)==(
        "missing_w_pos:p_wrong,p_gap,p_none;false_alert_w_neg:n1;rows(alert=4,gap=1);"
        "details=miss:p_wrong[wrong_span:other_slot@L8]|miss:p_gap[gap:gap_slot@L9]|"
        "miss:p_none[no_row]|false:n1[std_neg_index@L10,std_oob_index@L10]")


def test_qstar_repairs_recent_draft_then_rolls_back_with_matching_feedback(monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    context={"s0":{"id":"s0"},"s_star":{"id":"sstar"},"sources":{},
             "by_id":{},"w_pos_ids":[],"w_neg_ids":[]}
    scaffold={"stem":"dbz","spec_card":"card","contract_roles":[],"declared_slots":[]}
    prompts=[]
    drafts=["draft_semantic","draft_compile","draft_antipattern","draft_fixed"]
    class Client:
        def ask(self,messages,*,max_tokens,reasoning_effort):
            prompts.append((messages[0]["content"],reasoning_effort))
            return {"qll":drafts[len(prompts)-1]}
    def gate(mode,qll,*args):
        if mode=="q0_baseline":
            return {"gate5_probe":None}
        errors={"draft_semantic":"missing_w_pos:p1;rows(alert=0,gap=0);details=miss:p1[no_row]",
                "draft_compile":"codeql_compile_error:line 22",
                "draft_antipattern":"ql_antipattern"}
        if qll in errors:
            raise gates.GateError(errors[qll])
        return {"gate5_probe":{"delta":1}}
    monkeypatch.setattr(gates,"run_gates",gate)
    result=synthesizer.run_synthesis(Client(),context,scaffold,max_rounds=4,
                                      base_q0_lib="base_q0")
    assert result["status"]=="ready_to_freeze"
    assert [r.get("diagnostic") for r in result["qstar_rounds"][:3]]==[
        "missing_w_pos:p1;rows(alert=0,gap=0);details=miss:p1[no_row]",
        "codeql_compile_error:line 22","ql_antipattern"]
    assert '; previous_qll="draft_compile"' in prompts[2][0]
    assert '; previous_error=codeql_compile_error:line 22' in prompts[2][0]
    assert prompts[2][1]=="low"
    assert '; previous_qll="draft_semantic"' in prompts[3][0]
    assert '; previous_error=missing_w_pos:p1;rows(alert=0,gap=0);details=miss:p1[no_row]' in prompts[3][0]
    assert prompts[3][1]=="high"
    assert 'recent_failures=' in prompts[3][0]
    assert 'r3:ql_antipattern' in prompts[3][0]


def test_stage_c_card_and_standard_names_cover_generic_c_semantics(tmp_path):
    from varyroot_v2.stage_c.intake import _STANDARD
    from varyroot_v2.stage_c.scaffold import render_scaffold
    card=render_scaffold(tmp_path,{"contract_roles":["customNullableReturn",
        "customNonnullArgument"]})["spec_card"]
    for name in ("DataFlow::localExprFlow","GuardCondition","ensuresEq",
                 "directDereferencedByOperation","getUnconverted",
                 "Parameter","PointerType","getUnspecifiedType",
                 "customNonnullArgument"):
        assert name in card
    assert {"memmove","strcpy","strncpy","strcat"}<=_STANDARD


def test_scaffold_guidance_uses_local_values_and_condition_successors(tmp_path):
    from varyroot_v2.stage_c.scaffold import render_scaffold
    card=render_scaffold(tmp_path,{"contract_roles":["customNullableReturn"]})["spec_card"]
    for api in ("semmle.code.cpp.dataflow.new.DataFlow","DataFlow::localExprFlow",
                "semmle.code.cpp.controlflow.Guards","GuardCondition","ensuresEq",
                "semmle.code.cpp.controlflow.Dereferenced",
                "directDereferencedByOperation","LocalScopeVariable",
                "getEnclosingFunction","no FunctionType",
                "GuardCondition extends Element (not Expr)",
                "AssignExpr is an Expr",
                "Function.getDefinition() returns a FunctionDeclarationEntry",
                "f.getType().getUnspecifiedType() instanceof PointerType",
                "guard.ensuresEq(expr, k, block, areEqual)",
                "directDereferencedByOperation(op, ptr)",
                "bbDominates(BasicBlock dom, BasicBlock node)",
                "NullValue", "private predicate"):
        assert api in card
    assert "ArrayExpr, LocalScopeVariable, VariableAccess" in card
    assert "ArrayExpr, Variable, VariableAccess" not in card
    for obsolete in ("cond.getATrueSuccessor().getBasicBlock()",
                     "cond.getBasicBlock().getATrueSuccessor()",
                     "rather than verbose DataFlow boilerplate"):
        assert obsolete not in card
    for leaked in ("defensiveOnParameter","rebindGuard","outer rebind",
                   "conditional_rebind","non-exiting","memcpy",
                   "guard.ensuresEq(va, 0, r.getBasicBlock(), true)",
                   "guard.ensuresEq(checked, 0, sink.getBasicBlock(), false)"):
        assert leaked not in card
    assert "customNonnullArgument" not in card
    for module in ("semmle.code.cpp.dataflow.new.DataFlow",
                   "semmle.code.cpp.controlflow.Guards",
                   "semmle.code.cpp.controlflow.Dereferenced"):
        assert "import "+module in card


def test_gate5_rejects_nonzero_uncontracted_probe_baseline(tmp_path, monkeypatch):
    from varyroot_v2.stage_c import gates
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold = render_scaffold(tmp_path / "scaffold", {"contract_roles": [
        "customNullableReturn", "customNullableOutputValue", "customNonnullArgument"]})
    monkeypatch.setattr(gates.codeql, "create_database", lambda *a, **k: tmp_path / "db")
    baseline = {"path": "vr_probe.c", "function": "vr_probe_entry",
                "kind": "alert", "sl": "5", "sc": "10", "el": "5", "ec": "13",
                "source_call": "vr_probe_alloc", "slot": "std_nullable_return"}
    contracted = {**baseline, "slot": "contract_nullable_return"}
    def fake_query(pack, query, db, logs):
        rows = [baseline] if pack.parent.name == "probe_zero" else [baseline, contracted]
        return {"exit_code": 0}, rows
    monkeypatch.setattr(gates, "_compile_and_run", fake_query)
    with pytest.raises(gates.GateError, match="^contract_probe_nonzero_baseline$"):
        gates._probe_delta("qll", scaffold)


def test_generic_guard_api_and_shared_generalization_prompt(tmp_path, monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold = render_scaffold(tmp_path / "scaffold", {
        "contract_roles": ["customNullableReturn"]})
    card = scaffold["spec_card"]
    assert "expr must be an expression evaluated inside guard" in card
    for leaked in ("defensiveOnParameter", "rebindGuard", "outer rebind",
                   "conditional_rebind", "non-exiting", "memcpy",
                   "guard.ensuresEq(checked, 0, sink.getBasicBlock(), false)"):
        assert leaked not in card
    prompts = []
    class Client:
        def ask(self, messages, *, max_tokens):
            prompts.append(messages[0]["content"])
            return {"qll": "import cpp"}
    monkeypatch.setattr(gates, "run_gates", lambda mode, *a, **k:
                        {"gate5_probe": {"delta": 1} if mode == "qstar_calibrated" else None})
    context = {"s0": {}, "s_star": {}, "sources": {}, "by_id": {},
               "w_pos_ids": [], "w_neg_ids": []}
    result = synthesizer.run_synthesis(Client(), context, scaffold, max_rounds=1)
    assert result["status"] == "ready_to_freeze"
    assert len(prompts) == 2
    for phrase in ("Generalize cleanly across arbitrary unseen C codebases",
                   "never treat arbitrary uncontracted extern functions",
                   "Prefer GuardCondition.ensuresEq"):
        assert phrase in prompts[0]
        assert phrase in prompts[1]
    assert "training_witnesses=" not in prompts[0]
    assert "training_witnesses=" in prompts[1]


def test_entry_filters_unevaluated_sizeof_but_keeps_evaluated_deref():
    from tempfile import TemporaryDirectory
    from varyroot_v2.core.config import TMP_ROOT
    from varyroot_v2.core.codeql import create_database, compile_pack, run_query, rmtree_readonly
    from varyroot_v2.stage_c.scaffold import render_scaffold
    TMP_ROOT.mkdir(exist_ok=True)
    with TemporaryDirectory(dir=TMP_ROOT) as temp:
        root=Path(temp)
        src=root/"src"; src.mkdir()
        (src/"probe.c").write_text("int probe(int *p) {\n  int n = sizeof(*p);\n  return n + *p;\n}\n")
        db=create_database(src,["probe.c"],root/"db")
        shell=render_scaffold(root/"pack",{"contract_roles":[]},family="dbz")
        qll=("import cpp\n"
             "predicate site(Expr source, Expr sink, string slot) { "
             "exists(PointerDereferenceExpr d | sink = d and source = d.getOperand() "
             "and slot = \"std_dbz_div\") }\n"
             "predicate alert(Expr source, Expr sink) { site(source, sink, _) }\n"
             "predicate gap(Expr source, Expr sink) { none() }\n")
        (shell["root"]/"generic_dbz_q0_lib.qll").write_text(qll)
        cache=root/"cache"
        try:
            compile_pack(shell["root"],[shell["entries"]["q0"]],cache,root/"logs")
            _,rows=run_query(db,shell["entries"]["q0"],cache=cache)
        finally:
            rmtree_readonly(cache)
        assert [(r["kind"],int(r["sl"])) for r in rows]==[("alert",3)]


def test_new_antipatterns_precede_codeql_and_preserve_fast_packs(monkeypatch):
    from varyroot_v2.stage_c import gates
    bad={
      "recursive_getAChild": "private predicate walk(Expr e) { exists(Expr c | c=e.getAChild() and walk(c)) }",
      "unanchored_guard_bbdominates": (
          "private predicate guarded(Expr e, BasicBlock use) { "
          "exists(GuardCondition g, BasicBlock tb | "
          "g.ensuresLt(e, 8, tb, true) and bbDominates(tb, use)) }"),
      "unbounded_expr_identity": "private predicate same(Expr a, Expr b) { a = b or a.getEnclosingFunction() = b.getEnclosingFunction() }",
      "unbound_param_in_disjunct": (
          "private predicate unsafe(Expr idx, BasicBlock use) { "
          "isConst(idx, _) or guardBound(idx, 0, use, false) }"),
      "excessive_ifstmt_bbdominates_scans": "\n".join(
          f"private predicate scan{i}(BasicBlock b) {{ exists(IfStmt x | bbDominates(x.getBasicBlock(), b)) }}"
          for i in range(4)),
    }
    for reason,qll in bad.items():
        with pytest.raises(gates.GateError,match=reason):
            gates._check_antipatterns(qll)
    for qll in (
        "private predicate wrapped(Expr idx, BasicBlock use) { "
        "(isConst(idx, _) or guardBound(idx, 0, use, false)) }",
        "private predicate inExists(Expr idx, BasicBlock use) { "
        "exists(int k | k = 0 | isConst(idx, k) or guardBound(idx, k, use, false)) }",
    ):
        with pytest.raises(gates.GateError,match="unbound_param_in_disjunct"):
            gates._check_antipatterns(qll)
    for qll in (
        "private predicate anchored(Expr idx, BasicBlock use) { "
        "candidateUse(idx, use) and (isConst(idx, _) or guardBound(idx, 0, use, false)) }",
        "private predicate twoExists(Expr idx, BasicBlock use) { "
        "exists(int x | x = 1 and idx = idx) and "
        "exists(int y | y = 2 or use = idx.getBasicBlock()) }",
    ):
        gates._check_antipatterns(qll)
    combined="\n".join((bad["recursive_getAChild"],
                          bad["unanchored_guard_bbdominates"],
                          bad["unanchored_guard_bbdominates"],
                          bad["unbounded_expr_identity"],
                          bad["excessive_ifstmt_bbdominates_scans"]))
    with pytest.raises(gates.GateError) as exc:
        gates._check_antipatterns(combined)
    message=str(exc.value)
    assert message.startswith("ql_antipattern: recursive_getAChild[predicate=walk]; unanchored_guard_bbdominates[predicate=guarded]")
    assert message.count("unanchored_guard_bbdominates")==1
    assert message.index("unbounded_expr_identity")<message.index("excessive_ifstmt_bbdominates_scans")
    monkeypatch.setattr(gates,"_candidate_cell",lambda *a,**k: pytest.fail("CodeQL started"))
    with pytest.raises(gates.GateError,match="recursive_getAChild"):
        gates.run_gates("q0_baseline",bad["recursive_getAChild"],
                        {"stem":"dbz","contract_roles":[]},{"db_train":None,"forbidden_literals":()})
    root=Path(__file__).resolve().parents[1]/"packs"
    for dirname,stem in (("generic-npd-npd_seed01","npd"),
                         ("generic-uafdf-uaf_df_seed01","uafdf"),
                         ("generic-allocovf-alloc_ovf_seed01","allocovf"),
                         ("generic-dbz-dbz_seed01","dbz"),
                         ("generic-fmtstr-fmtstr_seed01","fmtstr"),
                         ("generic-uninitptr-uninit_ptr_seed01","uninitptr"),
                         ("generic-oob-oob_seed01","oob"),
                         ("generic-cppuam-cpp_uam_seed01","cppuam"),
                         ("generic-cppptruaf-cpp_ptr_uaf_seed01","cppptruaf"),
                         ("generic-cppdview-cpp_dangling_view_seed01","cppdview"),
                         ("generic-cppvecinv-cpp_vec_invalid_seed01","cppvecinv")):
        language="c++" if stem in ("cppuam","cppptruaf","cppdview","cppvecinv") else "c"
        for track in ("q0","qstar"):
            gates._check_antipatterns(
                (root/dirname/f"generic_{stem}_{track}_lib.qll").read_text(),
                language=language)



def test_antipattern_feedback_names_subtype_predicate_and_unbound_params():
    from varyroot_v2.stage_c.gates import _check_antipatterns, GateError
    cases=(
        ("predicate walk() { getASuccessor+() }", "ql_antipattern:transitive_successor_closure"),
        ("bindingset[x] pragma[noinline]", "ql_antipattern:bindingset_with_pragma_noinline"),
        ("predicate unsafe(Expr idx, BasicBlock use) { isConst(idx, _) or guardBound(idx, 0, use, false) }",
         "ql_antipattern: unbound_param_in_disjunct[predicate=unsafe,params=use]"),
        ("predicate inner(Expr idx, BasicBlock use) { exists(int k | k = 0 | isConst(idx, k) or guardBound(idx, k, use, false)) }",
         "ql_antipattern: unbound_param_in_disjunct[predicate=inner,params=use]"),
    )
    for qll,expected in cases:
        with pytest.raises(GateError) as caught:
            _check_antipatterns(qll)
        assert str(caught.value).startswith(expected)


def test_probe_no_increment_reports_orthogonal_counts_without_source(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":["customNullableReturn"]})
    scaffold["contract_slots"]=["contract_nullable_return"]
    monkeypatch.setattr(gates.codeql,"create_database",lambda *a,**k:tmp_path/"db")
    baseline={"path":"vr_probe.c","function":"vr_probe_entry","kind":"alert",
              "sl":"5","sc":"10","el":"5","ec":"13",
              "source_call":"vr_probe_alloc","slot":"std_nullable_return"}
    offspan={**baseline,"sl":"40","el":"40","slot":"contract_nullable_return"}
    def fake_query(pack,query,db,logs):
        rows=[baseline] if pack.parent.name=="probe_zero" else [baseline,offspan]
        return {"exit_code":0},rows
    monkeypatch.setattr(gates,"_compile_and_run",fake_query)
    with pytest.raises(gates.GateError) as caught:
        gates._probe_delta("qll",scaffold)
    message=str(caught.value)
    assert message==("contract_probe_no_increment;expected_slots=contract_nullable_return"
                     ";zero_alerts=1;overlay_alerts=1;overlay_slots=std_nullable_return"
                     ";overlay_fn_alerts=2;overlay_gaps=0"
                     " (Gate 5 requires alert(source,sink), not gap, on expected_slots when the imported contract hook matches, with zero_alerts=0 when hooks are none())")
    for leaked in ("vr_probe_entry","vr_probe.c","vr_probe_alloc"):
        assert leaked not in message


def test_contract_hook_shadowing_is_rejected_before_codeql(monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    def candidate_cell(*args, **kwargs):
        raise RuntimeError("candidate_cell_reached")
    monkeypatch.setattr(gates, "_candidate_cell", candidate_cell)
    scaffold={"stem":"uafdf", "contract_roles":["customFreeCall"]}
    context={"db_train":None, "forbidden_literals":()}
    message=("redefined_contract_hook:customFreeCall (do not define "
             "customFreeCall locally; call the imported predicate from generic_uafdf_contract)")
    for modifier in ("", "private "):
        qll=("import generic_uafdf_contract\n"
             f"{modifier}predicate customFreeCall(FunctionCall c, int argIndex) {{ none() }}\n")
        with pytest.raises(gates.GateError) as caught:
            gates.run_gates("q0_baseline", qll, scaffold, context)
        assert str(caught.value)==message
    assert synthesizer._q0_error(gates.GateError(message))==message
    assert synthesizer._is_repair_diagnostic(message)
    assert synthesizer._qstar_semantic_score(message) is None
    good="import generic_uafdf_contract\npredicate usesHook(FunctionCall c) { customFreeCall(c, 0) }\n"
    with pytest.raises(RuntimeError, match="candidate_cell_reached"):
        gates.run_gates("q0_baseline", good, scaffold, context)


def test_probe_no_increment_reports_overlay_gaps_without_source(tmp_path, monkeypatch):
    from varyroot_v2.stage_c import gates
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold=render_scaffold(tmp_path/"scaffold", {"contract_roles":["customNullableReturn"]})
    scaffold["contract_slots"]=["contract_nullable_return"]
    monkeypatch.setattr(gates.codeql, "create_database", lambda *a, **k:tmp_path/"db")
    gap={"kind":"gap", "path":"vr_probe.c", "function":"vr_probe_entry",
         "slot":"contract_nullable_return"}
    def fake_query(pack, query, db, logs):
        return {"exit_code":0}, ([gap] if pack.parent.name=="probe_overlay" else [])
    monkeypatch.setattr(gates, "_compile_and_run", fake_query)
    with pytest.raises(gates.GateError) as caught:
        gates._probe_delta("qll", scaffold)
    message=str(caught.value)
    assert "contract_probe_no_increment" in message
    assert ";overlay_gaps=1" in message
    assert ";zero_alerts=0" in message
    assert "not gap" in message
    for leaked in ("vr_probe_entry", "vr_probe.c", "vr_probe_alloc"):
        assert leaked not in message


def test_qstar_antipattern_restructure_stays_high_and_repetition_escalates(monkeypatch):
    from varyroot_v2.stage_c import gates,synthesizer
    prompts=[]
    drafts=["draft_1","draft_2","draft_3","draft_4"]
    class Client:
        def ask(self,messages,*,max_tokens,reasoning_effort):
            prompts.append((messages[0]["content"],reasoning_effort))
            return {"qll":drafts[len(prompts)-1]}
    def gate(mode,qll,*args):
        if mode=="q0_baseline":
            return {"gate5_probe":None}
        if qll in drafts[:2]:
            raise gates.GateError("ql_antipattern:unbound_param_in_disjunct")
        if qll=="draft_3":
            raise gates.GateError("candidate_query_failed:line 10")
        return {"gate5_probe":{"delta":1}}
    monkeypatch.setattr(gates,"run_gates",gate)
    context={"s0":{},"s_star":{},"sources":{},"by_id":{},"w_pos_ids":[],"w_neg_ids":[]}
    scaffold={"stem":"dbz","spec_card":"card","contract_roles":[],"declared_slots":[]}
    result=synthesizer.run_synthesis(Client(),context,scaffold,max_rounds=4,base_q0_lib="base_q0")
    assert result["status"]=="ready_to_freeze"
    assert [effort for _,effort in prompts]==["high","high","high","low"]
    assert "repeated_error=true" in prompts[2][0]
    assert "repeated_error=true" not in prompts[1][0]
    assert "previous_error=candidate_query_failed:line 10" in prompts[3][0]

def test_synthesis_warm_start_reuses_q0_and_repairs_qstar(monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    prompts=[]
    class Client:
        def ask(self,messages,*,max_tokens):
            prompts.append(messages[0]["content"])
            return {"qll":"fixed_qstar"}
    def gate(mode,qll,*args):
        if qll=="base_qstar":
            raise gates.GateError("sizeof_missing")
        return {"gate5_probe":{"delta":1} if mode=="qstar_calibrated" else None}
    monkeypatch.setattr(gates,"run_gates",gate)
    context={"s0":{"id":"s0"},"s_star":{"id":"sstar"},"sources":{},
             "by_id":{},"w_pos_ids":[],"w_neg_ids":[]}
    scaffold={"stem":"dbz","spec_card":"card","contract_roles":[],"declared_slots":[]}
    result=synthesizer.run_synthesis(Client(),context,scaffold,max_rounds=1,
                                     base_q0_lib="base_q0",base_qstar_lib="base_qstar")
    assert result["status"]=="ready_to_freeze" and result["diagnostic"]==""
    assert result["q0_rounds"]==[{"round":0,"passed":True,"reused_base_pack":True}]
    assert result["qstar_rounds"][0]=={"round":0,"passed":False,
                                        "reused_base_pack":True,"diagnostic":"sizeof_missing"}
    assert result["qstar_rounds"][1]=={"round":1,"passed":True}
    assert len(prompts)==1 and '; previous_qll="base_qstar"' in prompts[0]
    assert '; previous_error=sizeof_missing' in prompts[0]


def test_stage_c_rejects_incompatible_base_pack(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import pipeline
    root=Path(__file__).resolve().parents[1]/"packs"
    monkeypatch.setattr(pipeline,"load_intake",lambda *a:{"family":"dbz","s_star":{"contract_roles":[]}})
    monkeypatch.setattr(pipeline,"render_scaffold",lambda *a,**k:{"stem":"dbz"})
    class Client:
        calls=0
        spent=0.0
    with pytest.raises(ValueError,match="incompatible_base_pack"):
        pipeline.run(tmp_path/"input",tmp_path/"out",Client(),
                     base_pack=root/"generic-npd-npd_seed01")


def _integrity_bundle(tmp_path):
    root=tmp_path/"stage_b"
    witnesses=root/"witnesses"
    witnesses.mkdir(parents=True)
    sources={"p":"int eval(void) { return 1; }\n",
             "n":"int eval(void) { return 0; }\n"}
    observations=[]
    for ident,expectation in (("p","alert"),("n","quiet")):
        (witnesses/f"{ident}.c").write_text(sources[ident])
        observations.append({"witness_id":ident,"source_relpath":f"witnesses/{ident}.c",
                             "target_function":"eval","target_sink_spans":[{"begin":[1,1],"end":[1,2]}],
                             "static_expectation":expectation,
                             "source_sha256":hashlib.sha256(sources[ident].encode()).hexdigest()})
    observations.append({"witness_id":"u","static_expectation":"undetermined"})
    winner={"id":"H1@v1","version":1,"parent_id":None,"scope":"C NPD",
            "clauses":[{"clause_id":"c1","text":"rule"}]}
    winner["sha256"]=hashlib.sha256(json.dumps(winner,sort_keys=True,separators=(",",":"),
                                      ensure_ascii=False).encode("utf-8")).hexdigest()
    bundle={"seed_id":"test","status":"calibrated",
            "hypotheses_and_predictions":{"versions":[{"id":"S0@v1","scope":"C NPD","clauses":[{"clause_id":"s0","text":"seed"}]},winner],
                                           "alive_ids":[winner["id"]]},
            "dynamic_observations":observations,
            "static_proofs_and_split":{"s_star":{"winner_id":winner["id"],
                "winner_sha256":winner["sha256"],"scope":winner["scope"],
                "clauses":winner["clauses"],"contract_roles":["customNullableReturn"]},
                "stage_c_split":{"w_pos_ids":["p"],"w_neg_ids":["n"],
                                 "undetermined_ids":["u"]}}}
    path=root/"calibration_bundle.json"
    return bundle,path,sources


def test_c0_intake_rejects_split_expectation_mismatch(tmp_path,monkeypatch):
    import copy
    from varyroot_v2.stage_c import intake
    bundle,path,_=_integrity_bundle(tmp_path)
    monkeypatch.setattr(intake,"create_database",lambda *a,**k: tmp_path/"db")
    for ident,wrong in (("p","quiet"),("n","alert"),("u","alert")):
        bad=copy.deepcopy(bundle)
        next(o for o in bad["dynamic_observations"] if o["witness_id"]==ident)["static_expectation"]=wrong
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError,match="^split_expectation_mismatch$"):
            intake.load_intake(path,tmp_path/("work_"+ident))


def test_c0_intake_rejects_non_disjoint_or_incomplete_split(tmp_path,monkeypatch):
    import copy
    from varyroot_v2.stage_c import intake
    bundle,path,_=_integrity_bundle(tmp_path)
    monkeypatch.setattr(intake,"create_database",lambda *a,**k: tmp_path/"db")
    cases=[]
    overlap=copy.deepcopy(bundle)
    overlap["static_proofs_and_split"]["stage_c_split"]["undetermined_ids"].append("p")
    cases.append(overlap)
    duplicate=copy.deepcopy(bundle)
    duplicate["static_proofs_and_split"]["stage_c_split"]["w_pos_ids"].append("p")
    cases.append(duplicate)
    orphan=copy.deepcopy(bundle)
    orphan["dynamic_observations"].append({"witness_id":"orphan","static_expectation":"undetermined"})
    cases.append(orphan)
    for index,bad in enumerate(cases):
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError,match="^split_observation_set_mismatch$"):
            intake.load_intake(path,tmp_path/f"work_{index}")


def test_c0_intake_rejects_winner_alive_or_clauses_mismatch(tmp_path,monkeypatch):
    import copy
    from varyroot_v2.stage_b.calibrator import revise
    from varyroot_v2.stage_c import intake
    bundle,path,sources=_integrity_bundle(tmp_path)
    monkeypatch.setattr(intake,"create_database",lambda *a,**k: tmp_path/"db")
    mutations=[]
    for alive in ([],["H1@v1","H2@v1"],["S0@v1"],["other@v1"]):
        bad=copy.deepcopy(bundle)
        bad["hypotheses_and_predictions"]["alive_ids"]=alive
        mutations.append(bad)
    bad=copy.deepcopy(bundle)
    bad["hypotheses_and_predictions"]["versions"][1]["sha256"]="0"*64
    mutations.append(bad)
    for clauses in ([],[{"clause_id":"other","text":"wrong"}]):
        bad=copy.deepcopy(bundle)
        bad["static_proofs_and_split"]["s_star"]["clauses"]=clauses
        mutations.append(bad)
    for index,bad in enumerate(mutations):
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError,match="^s_star_winner_mismatch$"):
            intake.load_intake(path,tmp_path/f"bad_{index}")

    class Client:
        def ask(self,messages,*,max_tokens):
            prompt=messages[0]["content"]
            if "Return JSON object with hypothesis:" in prompt:
                return {"hypothesis":{"scope":"非 ASCII 规则",
                                      "clauses":[{"clause_id":"rev.c1","text":"指针安全"}]}}
            return {"cited_clause_id":"rev.c1",
                    "verdict":"vulnerable" if "return 1" in prompt else "safe"}
    observations=[{**o,"mechanical_axis":"direct_unguarded"}
                  for o in bundle["dynamic_observations"] if o["witness_id"] in {"p","n"}]
    winner=revise(Client(),bundle["hypotheses_and_predictions"]["versions"][:1],
                  observations,1024,sources_by_id=sources)
    good=copy.deepcopy(bundle)
    good["hypotheses_and_predictions"]["versions"][1]=winner
    good["hypotheses_and_predictions"]["alive_ids"]=[winner["id"]]
    good["static_proofs_and_split"]["s_star"].update(
        {"winner_id":winner["id"],"winner_sha256":winner["sha256"],
         "scope":winner["scope"],"clauses":winner["clauses"]})
    path.write_text(json.dumps(good,ensure_ascii=False))
    assert intake.load_intake(path,tmp_path/"non_ascii")["s_star"]["scope"]=="非 ASCII 规则"


def test_c0_intake_rejects_missing_or_tampered_witness_file_hash(tmp_path,monkeypatch):
    import copy
    from varyroot_v2.stage_c import intake
    bundle,path,sources=_integrity_bundle(tmp_path)
    monkeypatch.setattr(intake,"create_database",lambda *a,**k: tmp_path/"db")
    for hash_value in (None,"bad","A"*64):
        bad=copy.deepcopy(bundle)
        bad["dynamic_observations"][0]["source_sha256"]=hash_value
        path.write_text(json.dumps(bad))
        with pytest.raises(ValueError,match="^missing_witness_source_sha256$"):
            intake.load_intake(path,tmp_path/("bad_"+str(hash_value)[:3]))
    path.write_text(json.dumps(bundle))
    source_path=path.parent/"witnesses/p.c"
    source_path.write_text(sources["p"]+"// tampered\n")
    with pytest.raises(ValueError,match="^witness_source_hash_mismatch$"):
        intake.load_intake(path,tmp_path/"tampered")
    source_path.write_text(sources["p"])
    context=intake.load_intake(path,tmp_path/"good")
    assert context["witness_sha256s"]=={
        ident:hashlib.sha256(source.encode()).hexdigest() for ident,source in sources.items()}


def _wave5_context():
    return {"s0":{"id":"S0@v1","clauses":["S0_ONLY"]},
            "s_star":{"id":"S*","clauses":["SSTAR_ONLY"],
                      "guards":{"true_guards":["NEG_GUARD_SECRET"],
                                "false_guards":["POS_GUARD"]},
                      "unresolved_scope":["NEG_SCOPE_SECRET"],
                      "resolved_splits":[{"witness_id":"p1","axis":"pos_axis"},
                                         {"witness_id":"n1","axis":"NEG_AXIS_SECRET"}]},
            "w_pos_ids":["p1"],"w_neg_ids":["n1"],
            "sources":{"p1":"POS_SOURCE", "n1":"NEG_SOURCE_SECRET"},
            "by_id":{"p1":{"target_sink_spans":[],"mechanical_axis":"pos_axis"},
                     "n1":{"target_sink_spans":[],"mechanical_axis":"NEG_AXIS_SECRET"}},
            "forbidden_literals":["NEG_SOURCE_SECRET"]}


def _wave5_scaffold():
    return {"stem":"npd","spec_card":"card","contract_roles":[],
            "declared_slots":[],"synth_guidance":"GUIDANCE_SENTINEL"}


def test_synthesizer_rejects_unknown_ablation_mode():
    from varyroot_v2.stage_c.synthesizer import run_synthesis
    class Client:
        calls=0
        spent=0.0
        def ask(self,*args,**kwargs):
            raise AssertionError("invalid mode reached LLM")
    with pytest.raises(ValueError,match="^invalid_ablation_mode$"):
        run_synthesis(Client(),_wave5_context(),_wave5_scaffold(),ablation_mode="bogus")


def test_synthesizer_qstar_freezes_single_track_even_if_q0_fails(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.packager import freeze_pack
    from varyroot_v2.core.pack_verify import verify_pack_dir
    from varyroot_v2.core.llm import BudgetCapReached
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":["customNullableReturn"]})
    prompts=[]
    class Client:
        calls=0
        spent=0.0
        def ask(self,messages,*,max_tokens,**kwargs):
            self.calls+=1
            self.spent+=0.01
            prompts.append(messages[0]["content"])
            return {"qll":MINIMAL_NPD_Qll}
    def gate(mode,*args):
        if mode=="q0_baseline":
            raise gates.GateError("ordinary_q0_failure")
        return {"gate5_probe":{"delta":1}}
    monkeypatch.setattr(gates,"run_gates",gate)
    result=synthesizer.run_synthesis(Client(),_wave5_context(),scaffold,max_rounds=1)
    assert result["status"]=="ready_to_freeze"
    assert (result["pack_mode"],result["q0_status"],result["qstar_status"])==(
        "qstar_only","failed","passed")
    assert result["track_usage"]["q0"]["llm_calls"]==1
    assert result["track_usage"]["qstar"]["llm_calls"]==1
    assert "compiling_q0_baseline" not in prompts[-1]
    context={"bundle":{"seed_id":"w5"},"calibration_bundle_sha256":"digest"}
    frozen=freeze_pack(tmp_path/"packs"/"demo",context,scaffold,result["q0_lib"],
                       result["qstar_lib"],pack_key="demo",pack_mode=result["pack_mode"])
    meta=verify_pack_dir(frozen["path"])
    assert meta["q0_query"] is None and meta["qstar_query"].endswith(".ql")
    class BudgetClient:
        calls=0
        spent=0.0
        def ask(self,*args,**kwargs):
            self.calls+=1
            raise BudgetCapReached("cap")
    exhausted=synthesizer.run_synthesis(BudgetClient(),_wave5_context(),scaffold,max_rounds=1)
    assert (exhausted["status"],exhausted["diagnostic"],exhausted["pack_mode"])==(
        "synth_failed","budget_cap_reached",None)
    assert (exhausted["q0_status"],exhausted["qstar_status"])==(
        "budget_exhausted","skipped_budget")
    assert exhausted["qstar_rounds"]==[]


def test_ablation_budget_matched_q0_uses_high_effort_max_rounds_and_freezes_q0_only(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.packager import freeze_pack
    from varyroot_v2.core.pack_verify import verify_pack_dir
    context=_wave5_context()
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":["customNullableReturn"]})
    scaffold["synth_guidance"]="GUIDANCE_SENTINEL"
    prompts=[]
    class Client:
        calls=0
        spent=0.0
        def ask(self,messages,*,max_tokens,reasoning_effort):
            self.calls+=1
            prompts.append((reasoning_effort,messages[0]["content"]))
            return {"qll":MINIMAL_NPD_Qll}
    attempts=[]
    def gate(mode,*args):
        attempts.append(mode)
        if len(attempts)<6:
            raise gates.GateError("codeql_compile_error:NEG_SOURCE_SECRET")
        return {"gate5_probe":None}
    monkeypatch.setattr(gates,"run_gates",gate)
    result=synthesizer.run_synthesis(Client(),context,scaffold,max_rounds=6,
                                     ablation_mode="budget_matched_q0")
    assert (result["status"],result["pack_mode"],result["qstar_status"])==(
        "ready_to_freeze","q0_only","skipped_by_ablation")
    assert len(prompts)==6 and prompts[0][0]=="high"
    assert all("GUIDANCE_SENTINEL" in prompt for _,prompt in prompts)
    assert all("NEG_SOURCE_SECRET" not in prompt and "POS_SOURCE" not in prompt
               for _,prompt in prompts)
    assert "<redacted>" in prompts[1][1]
    frozen=freeze_pack(tmp_path/"packs"/"demo",
        {"bundle":{"seed_id":"w5"},"calibration_bundle_sha256":"digest"},
        scaffold,result["q0_lib"],result["qstar_lib"],pack_key="demo",
        pack_mode=result["pack_mode"])
    assert verify_pack_dir(frozen["path"])["qstar_query"] is None


def test_ablation_no_hypcal_passes_s0_not_s_star_with_witnesses(monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    prompts=[]
    class Client:
        calls=0
        spent=0.0
        def ask(self,messages,*,max_tokens,**kwargs):
            self.calls+=1
            prompts.append(messages[0]["content"])
            return {"qll":"candidate"}
    monkeypatch.setattr(gates,"run_gates",lambda mode,*args:
                        {"gate5_probe":{"delta":1}})
    result=synthesizer.run_synthesis(Client(),_wave5_context(),_wave5_scaffold(),
                                     max_rounds=1,ablation_mode="no_hypcal")
    assert (result["status"],result["pack_mode"],result["q0_status"])==(
        "ready_to_freeze","qstar_only","skipped_by_ablation")
    assert len(prompts)==1
    assert "S0_ONLY" in prompts[0] and "SSTAR_ONLY" not in prompts[0]
    assert "POS_SOURCE" in prompts[0] and "NEG_SOURCE_SECRET" in prompts[0]


def test_ablation_no_wneg_strips_w_neg_from_prompt_s_star_and_gate4(monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    prompts=[]
    gate_kwargs=[]
    class Client:
        calls=0
        spent=0.0
        def ask(self,messages,*,max_tokens,**kwargs):
            self.calls+=1
            prompts.append(messages[0]["content"])
            return {"qll":"candidate"}
    def gate(mode,qll,scaffold,context,**kwargs):
        gate_kwargs.append(kwargs)
        return {"gate5_probe":{"delta":1}}
    monkeypatch.setattr(gates,"run_gates",gate)
    result=synthesizer.run_synthesis(Client(),_wave5_context(),_wave5_scaffold(),
                                     max_rounds=1,ablation_mode="no_wneg")
    assert result["pack_mode"]=="qstar_only" and len(prompts)==1
    assert gate_kwargs==[{"check_w_neg":False}]
    for secret in ("NEG_SOURCE_SECRET","NEG_GUARD_SECRET","NEG_SCOPE_SECRET",
                   "NEG_AXIS_SECRET",'"n1"'):
        assert secret not in prompts[0]
    assert "SSTAR_ONLY" in prompts[0] and "POS_SOURCE" in prompts[0]
    context={"w_pos_ids":["p1"],"w_neg_ids":["n1"],
             "witness_relpath":{"p1":"p1.c","n1":"n1.c"},
             "by_id":{"p1":{"target_function":"case_p1","target_sink_spans":[
                         {"begin":[1,1],"end":[1,2]}]},
                      "n1":{"target_function":"case_n1","target_sink_spans":[]}}}
    rows=[{"path":"p1.c","function":"case_p1","kind":"alert",
           "sl":"1","sc":"1","el":"1","ec":"2","slot":"x"},
          {"path":"n1.c","function":"case_n1","kind":"alert",
           "sl":"1","sc":"1","el":"1","ec":"2","slot":"x"}]
    gates.check_training_rows("qstar_calibrated",rows,context,check_w_neg=False)
    with pytest.raises(gates.GateError,match="missing_w_pos"):
        gates.check_training_rows("qstar_calibrated",rows[1:],context,check_w_neg=False)


def test_evaluate_holdout_once_acquires_lock_before_query_and_enforces_external_ledger(tmp_path,monkeypatch):
    import shutil
    from varyroot_v2.stage_c import packager
    from varyroot_v2.stage_c.scaffold import render_scaffold
    fixture=Path(__file__).parent/"fixtures"/"npd_holdout"
    holdout=tmp_path/"holdout"
    shutil.copytree(fixture,holdout)
    anchor,_=packager.verify_holdout_dir(holdout)
    original=(holdout/"SHA256SUMS").read_bytes()
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":["customNullableReturn"]})
    frozen=packager.freeze_pack(tmp_path/"packs"/"demo",
        {"bundle":{"seed_id":"w5"},"calibration_bundle_sha256":"digest"},
        scaffold,None,MINIMAL_NPD_Qll,pack_key="demo",pack_mode="qstar_only")
    calls=[]
    monkeypatch.setattr(packager.codeql,"create_database",lambda *a,**k: calls.append("db") or tmp_path/"db")
    monkeypatch.setattr(packager,"_holdout_query",lambda *a,**k: calls.append("query") or [])
    ledger=tmp_path/"ledger"
    existing=tmp_path/"existing.json"
    existing.write_text("old")
    with pytest.raises(packager.HoldoutAlreadyEvaluatedError,match="holdout_already_evaluated"):
        packager.evaluate_holdout_once(frozen["path"],holdout,anchor,existing,ledger_dir=ledger)
    assert calls==[] and not ledger.exists()
    first=packager.evaluate_holdout_once(frozen["path"],holdout,anchor,
        tmp_path/"first"/"result.json",ledger_dir=ledger)
    assert first["pack_mode"]=="qstar_only" and "q0" not in first and "qstar" in first
    assert calls==["db","query"]
    calls.clear()
    with pytest.raises(packager.HoldoutAlreadyEvaluatedError,match="holdout_already_evaluated_in_ledger"):
        packager.evaluate_holdout_once(frozen["path"],holdout,anchor,
            tmp_path/"second"/"result.json",ledger_dir=ledger)
    assert calls==[] and (holdout/"SHA256SUMS").read_bytes()==original


def test_stage_c_rejects_incompatible_single_track_base_pack(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import pipeline
    base=tmp_path/"base"
    base.mkdir()
    (base/"generic_npd_q0_lib.qll").write_text("q0")
    monkeypatch.setattr(pipeline,"verify_pack_dir",lambda _: {
        "path":base,"family":"npd","pack_mode":"q0_only",
        "q0_query":"generic_npd_q0.ql","qstar_query":None})
    monkeypatch.setattr(pipeline,"load_intake",lambda *a: {
        "family":"npd","s_star":{"contract_roles":[]}})
    monkeypatch.setattr(pipeline,"render_scaffold",lambda *a,**k:{"stem":"npd"})
    class Client:
        calls=0
        spent=0.0
    for mode in ("full","no_hypcal","no_wneg"):
        with pytest.raises(ValueError,match="^incompatible_base_pack$"):
            pipeline.run(tmp_path/"input",tmp_path/("out_"+mode),Client(),
                         base_pack=base,ablation_mode=mode)
    monkeypatch.setattr(pipeline,"load_intake",lambda *a: {
        "family":"npd","s_star":{"contract_roles":[]},
        "bundle":{"seed_id":"w5"},"calibration_bundle_sha256":"digest"})
    seen={}
    def synthesis(*args,**kwargs):
        seen.update(kwargs)
        return {"status":"ready_to_freeze","q0_lib":"q0","qstar_lib":None,
                "pack_mode":"q0_only","q0_rounds":[],"qstar_rounds":[],
                "gate5_probe":None,"diagnostic":""}
    monkeypatch.setattr(pipeline,"run_synthesis",synthesis)
    monkeypatch.setattr(pipeline,"freeze_pack",lambda *a,**k: {
        "path":tmp_path/"frozen","sha256sums_hash":"digest"})
    audit=pipeline.run(tmp_path/"input",tmp_path/"out_budget",Client(),
                       base_pack=base,ablation_mode="budget_matched_q0")
    assert audit["status"]=="frozen" and seen["base_q0_lib"]=="q0"
    assert seen["base_qstar_lib"] is None


def test_stage_c_cli_forwards_ablation_mode_and_holdout_ledger_dir(tmp_path,monkeypatch,capsys):
    import sys
    import varyroot_v2.__main__ as cli
    seen=[]
    class Client:
        calls=0
        spent=0.0
        def __init__(self,*args):
            pass
    monkeypatch.setattr(cli,"Client",Client)
    monkeypatch.setattr(cli,"run_stage_c",lambda *a,**k:
                        seen.append(("stage-c",k)) or {"status":"frozen"})
    monkeypatch.setattr(sys,"argv",["rootql","stage-c","--calibration-bundle","bundle",
        "--out",str(tmp_path/"stage-c"),"--key-path","dummy",
        "--ablation-mode","no_wneg","--holdout-ledger-dir",str(tmp_path/"ledger")])
    cli.main()
    assert seen[-1][1]["ablation_mode"]=="no_wneg"
    assert seen[-1][1]["holdout_ledger_dir"]==str(tmp_path/"ledger")
    monkeypatch.setattr(cli,"run_end_to_end",lambda *a,**k:
                        seen.append(("run",k)) or {"status":"complete"})
    monkeypatch.setattr(sys,"argv",["rootql","run","--seed","seed",
        "--out",str(tmp_path/"run"),"--key-path","dummy",
        "--holdout-ledger-dir",str(tmp_path/"ledger")])
    cli.main()
    assert seen[-1][0]=="run"
    assert seen[-1][1]["holdout_ledger_dir"]==str(tmp_path/"ledger")


def test_gates_rejects_unreferenced_secondary_contract_hook(tmp_path):
    from varyroot_v2.stage_c import gates, synthesizer
    from varyroot_v2.stage_c.scaffold import render_scaffold
    scaffold=render_scaffold(tmp_path/"scaffold",
        {"contract_roles":["customFreeCall","customReallocCall"]},family="uaf_df")
    qll="import cpp\nimport generic_uafdf_contract\npredicate site(Expr a, Expr b, string s) { customFreeCall(_) }\n"
    with pytest.raises(gates.GateError,match="^missing_contract_reference:customReallocCall$") as caught:
        gates.run_gates("q0_baseline",qll,scaffold,{})
    assert synthesizer._q0_error(caught.value)=="missing_contract_reference:customReallocCall"
    assert synthesizer._is_repair_diagnostic(str(caught.value))


def test_gates_fails_closed_and_synthesizer_aborts_on_unmeasured_memory(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates, synthesizer
    scaffold={"stem":"npd","contract_roles":[],"spec_card":"card"}
    context={"db_train":tmp_path/"db","forbidden_literals":set(),
             "w_pos_ids":[],"w_neg_ids":[],"s0":{"id":"S0"},
             "s_star":{"id":"S*"},"sources":{},"by_id":{}}
    monkeypatch.setattr(gates,"_candidate_cell",lambda *a,**k:
                        ({"wall_seconds":1.0,"memory_peak_bytes":None},[]))
    with pytest.raises(gates.GateError,match="^infra_memory_unmeasured$"):
        gates.run_gates("q0_baseline","import cpp",scaffold,context)
    assert synthesizer._q0_error(gates.GateError("infra_memory_unmeasured"))=="infra_memory_unmeasured"
    class Client:
        calls=0
        spent=0.0
        def ask(self,*args,**kwargs):
            self.calls+=1
            return {"qll":"import cpp"}
    monkeypatch.setattr(gates,"run_gates",lambda *a,**k:
                        (_ for _ in ()).throw(gates.GateError("infra_memory_unmeasured")))
    client=Client()
    events=[]
    result=synthesizer.run_synthesis(client,context,scaffold,max_rounds=5,
        on_progress=lambda q0,qstar,diag,*rest: events.append((len(q0),len(qstar),diag)))
    assert (result["status"],result["pack_mode"],result["diagnostic"])==(
        "synth_failed",None,"infra_memory_unmeasured")
    assert (result["q0_status"],result["qstar_status"])==("infra_failed","skipped_infra")
    assert client.calls==1 and result["qstar_rounds"]==[]
    assert events==[(1,0,"infra_memory_unmeasured")]
    assert result["q0_rounds"]==[{"round":1,"passed":False,
                                   "diagnostic":"infra_memory_unmeasured"}]
    hot=Client()
    result=synthesizer.run_synthesis(hot,context,scaffold,max_rounds=5,base_q0_lib="base")
    assert hot.calls==0 and result["qstar_rounds"]==[]
    assert result["q0_rounds"]==[{"round":0,"passed":False,"reused_base_pack":True,
                                   "diagnostic":"infra_memory_unmeasured"}]
    assert result["q0_status"]=="infra_failed"
    def qstar_only(mode,*args,**kwargs):
        if mode=="qstar_calibrated":
            raise gates.GateError("infra_memory_unmeasured")
        return {"gate5_probe":None}
    monkeypatch.setattr(gates,"run_gates",qstar_only)
    qstar_client=Client()
    result=synthesizer.run_synthesis(qstar_client,context,scaffold,max_rounds=5)
    assert result["qstar_status"]=="infra_failed"
    assert result["status"]=="synth_failed" and result["pack_mode"] is None
    assert qstar_client.calls==2


def test_gates_runs_additive_and_suppression_probe_specs(tmp_path,monkeypatch):
    from varyroot_v2.stage_c import gates
    root=tmp_path/"scaffold"
    root.mkdir()
    (root/"qlpack.yml").write_text("name: demo\n")
    (root/"generic_npd_qstar.ql").write_text("import cpp\n")
    source="int vr_probe_entry(void) {\n  return 1;\n}\n"
    add={"source":source,"entry_fn":"vr_probe_entry","sink_text":"return 1",
         "sink_line":2,"overlay_hook":"customNullableReturn",
         "overlay_body":"none()","probe_mode":"add"}
    suppress={"source":source,"entry_fn":"vr_probe_entry","sink_text":"return 1",
              "sink_line":2,"overlay_hook":"customSafeAllocCall",
              "overlay_body":"none()","probe_mode":"suppress",
              "base_overlay_hooks":{"customNullableReturn":"none()"}}
    scaffold={"root":root,"stem":"npd","language":"c","std":"c11",
              "contract_roles":["customNullableReturn","customSafeAllocCall"],
              "contract_slots":("contract_nullable_return",),
              "declared_slots":("contract_nullable_return","std_nullable_return"),
              "probe_spec":add,"probe_specs":(add,suppress)}
    monkeypatch.setattr(gates.codeql,"create_database",lambda *a,**k:tmp_path/"db")
    scenario={"name":"success"}
    def query(pack,*args,**kwargs):
        idx=pack.parent.parent.name
        overlay=pack.parent.name=="probe_overlay"
        slot="std_nullable_return" if scenario["name"]=="wrong_slot" and idx=="probe_1" else "contract_nullable_return"
        row={"path":"vr_probe.c","function":"vr_probe_entry","kind":"alert",
             "sl":"2","sc":"3","el":"2","ec":"10","slot":slot,"source_call":"probe"}
        if idx=="probe_0":
            rows=[row] if overlay else []
        else:
            rows=([row] if scenario["name"]=="overlay_still" else []) if overlay else (
                [] if scenario["name"]=="zero_missing" else [row])
        return {},rows
    monkeypatch.setattr(gates,"_compile_and_run",query)
    result=gates._probe_delta("import cpp",scaffold)
    assert result["delta"]==1 and len(result["probes"])==2
    assert result["probes"][0]["overlay_hook"]=="customNullableReturn"
    assert result["probes"][1]=={"overlay_hook":"customSafeAllocCall",
        "probe_mode":"suppress","zero_alerts":1,"overlay_alerts":0,"delta":1}
    for case in ("zero_missing","wrong_slot","overlay_still"):
        scenario["name"]=case
        code=("contract_probe_suppress_failed" if case=="overlay_still" else
              "contract_probe_suppress_zero_baseline")
        with pytest.raises(gates.GateError,match="^"+code) as caught:
            gates._probe_delta("import cpp",scaffold)
        assert "vr_probe_" not in str(caught.value)
    scenario["name"]="success"
    with pytest.raises(ValueError,match="^invalid_probe_mode$"):
        gates._probe_delta("import cpp",{**scaffold,"probe_specs":({**add,"probe_mode":"bad"},)})
    with pytest.raises(ValueError,match="^overlapping_probe_base_hook$"):
        gates._probe_contract(scaffold["contract_roles"],False,
            {**add,"base_overlay_hooks":{"customNullableReturn":"none()"}})


def test_scaffold_filters_probe_specs_by_active_contract_roles(tmp_path):
    from varyroot_v2.stage_c.scaffold import render_scaffold
    single=render_scaffold(tmp_path/"single",{"contract_roles":["customFreeCall"]},
                           family="uaf_df")
    assert [p["overlay_hook"] for p in single["probe_specs"]]==["customFreeCall"]
    full=render_scaffold(tmp_path/"full",
        {"contract_roles":["customFreeCall","customReallocCall"]},family="uaf_df")
    assert [p["overlay_hook"] for p in full["probe_specs"]]==[
        "customFreeCall","customReallocCall"]
