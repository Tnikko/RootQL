import csv
import json
from pathlib import Path
import pytest

from varyroot_v2.core.codeql import CSV_COLUMNS


def test_stage_d_safe_names_and_baseline_argument_rules(tmp_path,monkeypatch):
    from varyroot_v2.stage_d.pack_loader import safe_name
    from varyroot_v2.stage_d.pipeline import run
    for bad in ("", ".", "..", "../escape.ql", "dir\\\\x.ql", "/abs.ql", "api.txt"):
        with pytest.raises(ValueError):
            safe_name(bad)
    for bad in ("bad/key", "bad key", "../x"):
        with pytest.raises(ValueError):
            safe_name(bad,pack_key=True)
    with pytest.raises(ValueError):
        safe_name("query.qll",query=True)
    base={"packs_dir":tmp_path/"packs","db":tmp_path/"db","out":tmp_path/"out"}
    with pytest.raises(ValueError):
        run(**base,baseline_csv=tmp_path/"x.csv",baseline_pack_dir=tmp_path/"b")
    with pytest.raises(ValueError):
        run(**base,baseline_query="x.ql")
    with pytest.raises(ValueError):
        run(**base,baseline_contract_file="x.qll")
    with pytest.raises(ValueError):
        run(**base,baseline_pack_dir=tmp_path/"b")
    from varyroot_v2.stage_d import pipeline
    pack_dir=base["packs_dir"]
    pack_dir.mkdir()
    pack_path=pack_dir/"demo"
    pack_path.mkdir()
    (pack_path/"q0.ql").write_text("x")
    (pack_path/"qstar.ql").write_text("x")
    sample={"path":pack_path,"pack_key":"demo","q0_query":"q0.ql",
            "qstar_query":"qstar.ql"}
    for field,bad in (("pack_key","../escape"),("q0_query","../escape.ql"),
                      ("qstar_query","dir/escape.ql")):
        monkeypatch.setattr(pipeline,"load_packs",lambda _, field=field,bad=bad:
                            [{**sample,field:bad}])
        with pytest.raises(ValueError):
            run(**base)


def test_stage_d_clause_count_and_baseline_signature_gate(tmp_path,monkeypatch):
    from varyroot_v2.stage_d.runner import count_overlay_clauses, run_baseline_query
    signatures={"customNullableReturn":"FunctionCall call",
                "customNonnullArgument":"FunctionCall call, int index"}
    text=("import cpp\n"
          "predicate customNullableReturn(FunctionCall call) {\n"
          "  (call.getTarget().hasName(\"a\")) or\n    (call.getTarget().hasName(\"b\"))\n}\n"
          "predicate customNonnullArgument(FunctionCall call, int index) {\n  none()\n}\n")
    assert count_overlay_clauses(text,signatures)=={
        "customNullableReturn":2,"customNonnullArgument":0}
    root=tmp_path/"baseline"
    root.mkdir()
    (root/"qlpack.yml").write_text("name: test\n")
    (root/"query.ql").write_text("import cpp\n")
    (root/"contract.qll").write_text(
        "// ignored predicate bogus(int x) {}\n"
        "predicate customNullableReturn( FunctionCall call ) { none() }\n"
        "/* predicate extra(int x) {} */\n"
        "predicate customNonnullArgument(FunctionCall call,int index) { none() }\n")
    pack={"contract_signatures":signatures}
    def compile_stub(pack_dir,queries,cache,logs):
        Path(cache).mkdir()
    def query_stub(*args,**kwargs):
        return {"wall_seconds":1,"memory_peak_bytes":100},[]
    from varyroot_v2.stage_d import runner
    monkeypatch.setattr(runner.codeql,"compile_pack",compile_stub)
    monkeypatch.setattr(runner.codeql,"run_query",query_stub)
    receipt,counts,tier=run_baseline_query(root,"query.ql",tmp_path/"db",
        tmp_path/"out.csv",pack=pack,baseline_contract_file="contract.qll",
        contract_text=text)
    assert tier=="same_run_same_db_same_contract"
    assert counts=={}
    for contract in (
        "predicate unrelatedHook(int x) { none() }",
        (root/"contract.qll").read_text()+"predicate extra(int x) { x = 1 }",
        (root/"contract.qll").read_text()+"predicate extra(int x) { nested { none() } }",
        (root/"contract.qll").read_text()+
            "predicate customNullableReturn( FunctionCall call ) { none() }",
        "predicate customNullableReturn(FunctionCall call,int x) { none() }\n"
        "predicate customNonnullArgument(FunctionCall call,int index) { none() }",
    ):
        (root/"contract.qll").write_text(contract)
        with pytest.raises(ValueError,match="baseline_contract_signature_mismatch"):
            run_baseline_query(root,"query.ql",tmp_path/"db",tmp_path/"bad.csv",
                pack=pack,baseline_contract_file="contract.qll",contract_text=text)
    (root/"contract.qll").write_text(
        "predicate customNullableReturn(FunctionCall call) { none() }\n"
        "predicate customNonnullArgument(FunctionCall call,int index) { none() }\n"
        "predicate extra(int x) { none() }\n")
    captured=[]
    def capture_compile(pack_dir,queries,cache,logs):
        captured.append((Path(pack_dir)/"contract.qll").read_text())
        Path(cache).mkdir()
    monkeypatch.setattr(runner.codeql,"compile_pack",capture_compile)
    receipt,counts,tier=run_baseline_query(root,"query.ql",tmp_path/"db",
        tmp_path/"extra.csv",pack=pack,baseline_contract_file="contract.qll",
        contract_text=text)
    assert tier=="same_run_same_db_same_contract"
    assert captured and captured[-1].endswith(
        "predicate extra(int x) { none() }\n")
    receipt,counts,tier=run_baseline_query(root,"query.ql",tmp_path/"db",
        tmp_path/"plain.csv",pack=pack,baseline_contract_file="contract.qll",
        contract_text=text,use_overlay=False)
    assert tier=="same_run_same_db_contract_unverified"



def test_stage_d_shared_contract_subset_overlay(tmp_path,monkeypatch):
    from varyroot_v2.stage_d import runner
    signatures={
        "customAllocCall":"FunctionCall call, int sizeIndex",
        "customBoundedCopyCall":"FunctionCall call, int dstIndex, int srcIndex, int lenIndex",
        "customAllocWriteSink":"FunctionCall call, int dstIndex, int lenIndex",
        "customFixedBufWriteCall":"FunctionCall call, int dstIndex, int lenIndex",
    }
    shared=("customAllocCall","customBoundedCopyCall")
    overlay=("import cpp\n\n"+ "".join(
        f"predicate {name}({signatures[name]}) {{ call.getTarget().hasName(\"{name}\") }}\n"
        for name in signatures))
    baseline=tmp_path/"baseline"
    baseline.mkdir()
    (baseline/"qlpack.yml").write_text("name: test\n")
    (baseline/"query.ql").write_text("import cpp\n")
    original=("import cpp\n\n"
        + "predicate customBoundedCopyCall(FunctionCall call, int dstIndex, int srcIndex, int lenIndex) { none() }\n"
        + "predicate customAllocCall(FunctionCall call, int sizeIndex) { none() }\n"
        + "predicate customFreeCall(FunctionCall call, int argIndex) { none() }\n"
        + "predicate customReallocCall(FunctionCall call, int ptrIndex) { none() }\n")
    (baseline/"contract.qll").write_text(original)
    captured=[]
    def compile_stub(pack_dir,queries,cache,logs):
        captured.append((Path(pack_dir)/"contract.qll").read_text())
        Path(cache).mkdir()
    monkeypatch.setattr(runner.codeql,"compile_pack",compile_stub)
    monkeypatch.setattr(runner.codeql,"run_query",lambda *args,**kwargs: ({},[]))
    args=(baseline,"query.ql",tmp_path/"db",tmp_path/"out.csv")
    kwargs={"pack":{"contract_signatures":signatures},
            "baseline_contract_file":"contract.qll","contract_text":overlay}
    _,_,tier=runner.run_baseline_query(*args,**kwargs)
    assert tier=="same_run_same_db_shared_contract_subset"
    copied=captured[-1]
    assert copied.startswith("import cpp\n\n")
    assert copied.count("predicate ")==4
    for name in shared:
        assert f'call.getTarget().hasName("{name}")' in copied
    assert "customAllocWriteSink" not in copied
    assert "customFixedBufWriteCall" not in copied
    assert copied.endswith(
        "predicate customFreeCall(FunctionCall call, int argIndex) { none() }\n"
        "predicate customReallocCall(FunctionCall call, int ptrIndex) { none() }\n")
    assert (baseline/"contract.qll").read_text()==original
    (baseline/"contract.qll").write_text(
        "import cpp\npredicate customFreeCall(FunctionCall call, int argIndex) { none() }\n")
    _,_,empty_tier=runner.run_baseline_query(*args,pack={"contract_signatures":{}},
        baseline_contract_file="contract.qll",contract_text="import cpp\n")
    assert empty_tier=="same_run_same_db_same_contract"
    for bad in (
        original.replace("predicate customFreeCall(FunctionCall call, int argIndex) { none() }",
                         "predicate customFreeCall(FunctionCall call, int argIndex) { call = call }"),
        original.replace("predicate customFreeCall(FunctionCall call, int argIndex) { none() }",
                         "predicate customFreeCall(FunctionCall call, int argIndex) { nested { none() } }"),
        original+"predicate customFreeCall(FunctionCall call, int argIndex) { none() }\n",
        original.replace("predicate customAllocCall(FunctionCall call, int sizeIndex)",
                         "predicate customAllocCall(FunctionCall call, string sizeIndex)"),
        "import cpp\npredicate unrelatedHook(int x) { none() }\n",
    ):
        (baseline/"contract.qll").write_text(bad)
        with pytest.raises(ValueError,match="baseline_contract_signature_mismatch"):
            runner.run_baseline_query(*args,**kwargs)

def test_stage_d_external_csv_tier_and_no_overlay(tmp_path,monkeypatch):
    from varyroot_v2.stage_d import pipeline
    pack_dir=tmp_path/"packs"
    pack_dir.mkdir()
    pack_path=pack_dir/"demo"
    pack_path.mkdir()
    (pack_path/"q0.ql").write_text("x")
    (pack_path/"qstar.ql").write_text("x")
    (pack_path/"contract.qll").write_text("x")
    pack={"path":pack_path,"pack_key":"demo","q0_query":"q0.ql",
          "qstar_query":"qstar.ql","contract_file":"contract.qll",
          "contract_signatures":{},"slots":[],"slot_priorities":{},
          "default_priority":9}
    monkeypatch.setattr(pipeline,"load_packs",lambda _: [pack])
    db=tmp_path/"db"
    db.mkdir()
    (db/"codeql-database.yml").write_text("database")
    baseline=tmp_path/"external.csv"
    with baseline.open("w",newline="") as f:
        csv.writer(f).writerow(CSV_COLUMNS)
    def fake_queries(pack,db,contract,out_dir,**kwargs):
        for name in ("q0.csv","qstar.csv"):
            with (out_dir/name).open("w",newline="") as f:
                csv.writer(f).writerow(CSV_COLUMNS)
        return {"wall_seconds":1},{"wall_seconds":2},{"q0":{},"qstar":{}}
    monkeypatch.setattr(pipeline,"run_pack_queries",fake_queries)
    report=pipeline.run(pack_dir,db,tmp_path/"out",use_overlay=False,
                        baseline_csv=baseline)
    assert report["discovery"]=={"status":"skipped_no_overlay"}
    assert report["packs"]["demo"]["baseline_evidence_tier"]=="external_csv_reference_only"
    assert report["packs"]["demo"]["baseline"]["alert_count"]==0
    assert report["packs"]["demo"]["q0"]["alerts_by_slot"]=={}
    assert (tmp_path/"out"/"stage_d_report.json").is_file()
    assert (tmp_path/"out"/"demo"/"paired_eval.json").is_file()



def test_stage_d_real_mini_project_overlay_and_plain(tmp_path):
    import hashlib
    from varyroot_v2.core.codeql import create_database
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.packager import freeze_pack
    from varyroot_v2.stage_d.pipeline import run
    src=tmp_path/"src"
    src.mkdir()
    (src/"mini.c").write_text(
        "#include <stdlib.h>\n"
        "struct item { int value; };\n"
        "struct item *my_alloc(int n) { return malloc(n); }\n"
        "int bad(void) { struct item *p=my_alloc(sizeof(struct item)); return p->value; }\n"
        "int good(void) { struct item *p=my_alloc(sizeof(struct item));"
        " if (!p) { return -1; } return p->value; }\n")
    db=create_database(src,["mini.c"],tmp_path/"db")
    before=hashlib.sha256((db/"codeql-database.yml").read_bytes()).digest()
    scaffold=render_scaffold(tmp_path/"scaffold",
                             {"contract_roles":["customNullableReturn"]})
    qll="""import cpp
import semmle.code.cpp.dataflow.new.DataFlow
import semmle.code.cpp.controlflow.Guards
import semmle.code.cpp.controlflow.Dereferenced
import generic_npd_contract

predicate site(Expr source, Expr sink, string slot) {
  source instanceof FunctionCall and
  customNullableReturn(source.(FunctionCall)) and
  slot = "contract_nullable_return" and
  exists(Expr pointer |
    source.getEnclosingFunction() = sink.getEnclosingFunction() and
    DataFlow::localExprFlow(source, pointer) and
    directDereferencedByOperation(sink, pointer)
  )
}
predicate alert(Expr source, Expr sink) {
  site(source, sink, _) and
  not exists(GuardCondition guard, Expr checked |
    DataFlow::localExprFlow(source, checked) and
    guard.ensuresEq(checked, 0, sink.getBasicBlock(), false))
}
predicate gap(Expr source, Expr sink) { none() }
"""
    freeze_pack(tmp_path/"packs"/"demo",
                {"bundle":{"seed_id":"mini"},"calibration_bundle_sha256":"test"},
                scaffold,qll,qll,pack_key="demo")
    over=run(tmp_path/"packs",db,tmp_path/"overlay",pack_key="demo")
    assert over["discovery"]["rows"]>0
    assert over["packs"]["demo"]["overlay_clause_counts"]["customNullableReturn"]>0
    assert over["packs"]["demo"]["qstar"]["row_counts"].get("alert",0)>0
    assert (tmp_path/"overlay"/"demo"/"paired_eval.json").is_file()
    plain=run(tmp_path/"packs",db,tmp_path/"plain",pack_key="demo",use_overlay=False)
    assert plain["discovery"]=={"status":"skipped_no_overlay"}
    assert plain["packs"]["demo"]["qstar"]["row_counts"].get("alert",0)==0
    assert (tmp_path/"plain"/"stage_d_report.json").is_file()
    assert hashlib.sha256((db/"codeql-database.yml").read_bytes()).digest()==before


def test_stage_d_cli_rejects_conflicting_baselines(tmp_path,monkeypatch):
    import sys
    from varyroot_v2.__main__ import main
    monkeypatch.setattr(sys,"argv",["varyroot_v2","stage-d",
        "--packs-dir",str(tmp_path/"packs"),"--db",str(tmp_path/"db"),
        "--out",str(tmp_path/"out"),"--baseline-csv",str(tmp_path/"a.csv"),
        "--baseline-pack-dir",str(tmp_path/"baseline")])
    with pytest.raises(ValueError,match="invalid_baseline_arguments"):
        main()


def test_pack_queries_compile_separately(tmp_path,monkeypatch):
    from varyroot_v2.stage_d import runner
    monkeypatch.setattr(runner,"TMP_ROOT",tmp_path/"tmp")
    pack_path=tmp_path/"pack"
    pack_path.mkdir()
    for name in ("qlpack.yml","contract.qll","q0.ql","qstar.ql"):
        (pack_path/name).write_text("test")
    pack={"path":pack_path,"contract_file":"contract.qll",
          "q0_query":"q0.ql","qstar_query":"qstar.ql"}
    compiled=[]
    queried=[]
    def compile_stub(pack_dir,queries,cache,logs):
        Path(cache).mkdir()
        compiled.append(([p.name for p in queries],Path(cache)))
    def query_stub(db,query,*,cache,timeout,log_path):
        assert Path(cache).is_dir()
        queried.append((query.name,Path(cache)))
        return {"exit_code":0},[]
    monkeypatch.setattr(runner.codeql,"compile_pack",compile_stub)
    monkeypatch.setattr(runner.codeql,"run_query",query_stub)
    runner.run_pack_queries(pack,tmp_path/"db","contract",tmp_path/"out")
    assert [names for names,_ in compiled]==[["q0.ql"],["qstar.ql"]]
    assert compiled[0][1]!=compiled[1][1]
    assert queried==[("q0.ql",compiled[0][1]),("qstar.ql",compiled[1][1])]
    assert all(not cache.exists() for _,cache in compiled)
    assert (tmp_path/"out"/"q0.csv").is_file()
    assert (tmp_path/"out"/"qstar.csv").is_file()


def test_stage_d_language_filter_and_explicit_pack_key(tmp_path,monkeypatch):
    from varyroot_v2.stage_d import pipeline
    packs_dir=tmp_path/"packs"
    packs_dir.mkdir()
    packs=[]
    for key,language in (("c-pack","c"),("cpp-pack","c++")):
        path=packs_dir/key
        path.mkdir()
        for name in ("q0.ql","qstar.ql","contract.qll"):
            (path/name).write_text("test")
        packs.append({"path":path,"pack_key":key,"language":language,
                      "q0_query":"q0.ql","qstar_query":"qstar.ql",
                      "contract_file":"contract.qll","contract_signatures":{},
                      "slots":[],"slot_priorities":{},"default_priority":9})
    monkeypatch.setattr(pipeline,"load_packs",lambda _: packs)
    db=tmp_path/"db"
    db.mkdir()
    (db/"codeql-database.yml").write_text("database")
    def fake_queries(pack,db,contract,out_dir,**kwargs):
        for name in ("q0.csv","qstar.csv"):
            with (out_dir/name).open("w",newline="") as stream:
                csv.writer(stream).writerow(CSV_COLUMNS)
        return {},{},{"q0":{},"qstar":{}}
    monkeypatch.setattr(pipeline,"run_pack_queries",fake_queries)
    for language,expected in (("c","c-pack"),("c++","cpp-pack")):
        report=pipeline.run(packs_dir,db,tmp_path/language,use_overlay=False,language=language)
        assert set(report["packs"])=={expected}
    report=pipeline.run(packs_dir,db,tmp_path/"selected",use_overlay=False,
                        language="c",pack_key="cpp-pack")
    assert set(report["packs"])=={"cpp-pack"}


@pytest.mark.parametrize("mode",["qstar_only","q0_only"])
def test_stage_d_and_report_handle_single_track_packs_cleanly(tmp_path,monkeypatch,mode):
    from varyroot_v2.stage_c.scaffold import render_scaffold
    from varyroot_v2.stage_c.packager import freeze_pack
    from varyroot_v2.stage_d import pipeline as stage_d
    from varyroot_v2.stage_d import runner
    from varyroot_v2.report import write_scan_reports
    scaffold=render_scaffold(tmp_path/"scaffold",{"contract_roles":["customNullableReturn"]})
    lib="import cpp\nimport generic_npd_contract\npredicate site(Expr a, Expr b, string s) { none() }\n"
    packs=tmp_path/"packs"
    freeze_pack(packs/"demo",{"bundle":{"seed_id":"w5"},
        "calibration_bundle_sha256":"digest"},scaffold,
        lib if mode=="q0_only" else None,
        lib if mode=="qstar_only" else None,pack_key="demo",pack_mode=mode)
    db=tmp_path/"db"
    db.mkdir()
    (db/"codeql-database.yml").write_text("db")
    compiled=[]
    def compile_stub(pack,queries,cache,logs):
        compiled.append(Path(queries[0]).name)
    def query_stub(*args,**kwargs):
        row=dict.fromkeys(CSV_COLUMNS,"")
        row.update(path="mini.c",sl="1",sc="1",el="1",ec="2",kind="alert",
                   slot="contract_nullable_return",function="eval")
        return {"wall_seconds":2.5,"memory_peak_bytes":1},[row]
    monkeypatch.setattr(runner.codeql,"compile_pack",compile_stub)
    monkeypatch.setattr(runner.codeql,"run_query",query_stub)
    out=tmp_path/"out"
    report=stage_d.run(packs,db,out,use_overlay=False)
    item=report["packs"]["demo"]
    assert item["pack_mode"]==mode and item["paired_eval_summary"] is None
    present="q0" if mode=="q0_only" else "qstar"
    absent="qstar" if present=="q0" else "q0"
    assert item[present]["alert_count"]==1 and item[absent] is None
    assert len(compiled)==1 and present in compiled[0]
    assert (out/"demo"/(present+".csv")).is_file()
    assert not (out/"demo"/(absent+".csv")).exists()
    payload=write_scan_reports(report,out,packs_dir=packs)
    assert payload["total_findings"]==1
    assert (out/"findings.json").is_file() and (out/"summary.md").is_file()
    assert "—" in (out/"summary.md").read_text()
    baseline=tmp_path/"baseline.csv"
    with baseline.open("w",newline="") as stream:
        csv.writer(stream).writerow(CSV_COLUMNS)
    with pytest.raises(ValueError,match="^baseline_requires_paired_pack$"):
        stage_d.run(packs,db,tmp_path/"bad",use_overlay=False,baseline_csv=baseline)
    with pytest.raises(ValueError,match="^baseline_requires_paired_pack$"):
        stage_d.run(packs,db,tmp_path/"bad_missing",use_overlay=False,
                    baseline_csv=tmp_path/"missing.csv")
