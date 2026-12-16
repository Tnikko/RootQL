import csv
import json
import shutil
import sys
from pathlib import Path

import pytest

from varyroot_v2.core.codeql import CSV_COLUMNS
from varyroot_v2.core.config import PACKS_DIR, TMP_ROOT
from varyroot_v2.core.pack_verify import verify_pack_dir
from varyroot_v2.pipeline import run_end_to_end, run_scan
from varyroot_v2.report import write_scan_reports


PACK_KEYS={
    "npd":"generic-npd-npd_seed01",
    "uaf_df":"generic-uafdf-uaf_df_seed01",
    "oob":"generic-oob-oob_seed01",
    "alloc_ovf":"generic-allocovf-alloc_ovf_seed01",
    "dbz":"generic-dbz-dbz_seed01",
    "fmtstr":"generic-fmtstr-fmtstr_seed01",
    "uninit_ptr":"generic-uninitptr-uninit_ptr_seed01",
    "cpp_uam":"generic-cppuam-cpp_uam_seed01",
    "cpp_ptr_uaf":"generic-cppptruaf-cpp_ptr_uaf_seed01",
    "cpp_dangling_view":"generic-cppdview-cpp_dangling_view_seed01",
    "cpp_vec_invalid":"generic-cppvecinv-cpp_vec_invalid_seed01",
}


def test_built_in_packs_verify():
    assert {p.name for p in PACKS_DIR.iterdir()}==set(PACK_KEYS.values())
    assert {verify_pack_dir(PACKS_DIR/key)["family"] for key in PACK_KEYS.values()}==set(PACK_KEYS)


def _mini_source(root):
    root.mkdir()
    (root/"include").mkdir()
    (root/"include/defs.h").write_text("#define MAGIC 7\nint helper(int x);\n")
    (root/"main.c").write_text(
        "#include <stdlib.h>\n#include \"defs.h\"\n"
        "int bad_dbz(int d) { return MAGIC / d; }\n"
        "int bad_npd(void) { int *p = malloc(sizeof(int)); return *p; }\n"
        "int tail(void) { return MAGIC; }\n")
    (root/"helper.c").write_text("#include \"defs.h\"\nint helper(int x) { return x + 1; }\n")


def test_real_source_scan_auto_and_custom_build(tmp_path):
    source=tmp_path/"project"
    _mini_source(source)
    selected=tmp_path/"selected-packs"
    selected.mkdir()
    for family in ("dbz","npd"):
        key=PACK_KEYS[family]
        shutil.copytree(PACKS_DIR/key,selected/key)
    for mode,build_cmd in (
        ("auto",None),
        ("custom","mkdir -p build && clang-18 -std=c11 -Iinclude -c main.c -o build/main.o"),
    ):
        out=tmp_path/mode
        result=run_scan(out,source_root=source,build_cmd=build_cmd,packs_dir=selected)
        assert result["status"]=="complete" and result["target_mode"]=="source"
        assert result["packs_scanned"]==2
        assert result["by_family"]["dbz"]>0 and result["by_family"]["npd"]>0
        findings=json.loads((out/"findings.json").read_text())
        assert findings["total_findings"]==result["total_findings"]
        assert all(len(f["snippet"].splitlines())==3 for f in findings["findings"])
        assert any(f["family"]=="dbz" and "bad_dbz" in f["snippet"] for f in findings["findings"])
        assert any(f["family"]=="npd" and "bad_npd" in f["snippet"] for f in findings["findings"])
        sarif=json.loads((out/"findings.sarif").read_text())
        assert sarif["version"]=="2.1.0"
        run=sarif["runs"][0]
        assert run["tool"]["driver"]["name"]=="VaryRoot v2"
        assert run["tool"]["driver"]["rules"] and run["results"]
        assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"]>0
                   for r in run["results"])
        assert "| dbz |" in (out/"summary.md").read_text()
        assert (out/"stage_d_report.json").is_file()
        assert not list(TMP_ROOT.iterdir())
        assert not (source/"build").exists()
        assert not list(source.rglob("*.o"))



def test_real_cpp_source_scan(tmp_path):
    source=tmp_path/"cpp-project"
    source.mkdir()
    (source/"main.cpp").write_text(
        "#include <memory>\n#include <utility>\n"
        "struct Obj { int v; };\n"
        "int bad_uam() { auto p = std::make_unique<Obj>(Obj{1}); "
        "auto q = std::move(p); return p->v; }\n"
        "int bad_uaf() { auto p = std::make_unique<Obj>(Obj{1}); "
        "auto *raw = p.get(); p.reset(); return raw->v; }\n")
    out=tmp_path/"cpp-scan"
    result=run_scan(out,source_root=source,language="c++",std="c++17",use_overlay=False)
    assert result["packs_scanned"]==4
    assert result["by_family"]["cpp_uam"]>0
    assert result["by_family"]["cpp_ptr_uaf"]>0
    assert result["by_family"].get("cpp_dangling_view",0)==0
    assert json.loads((out/"findings.sarif").read_text())["version"]=="2.1.0"
    assert not list(TMP_ROOT.iterdir())
    assert not list(source.rglob("*.o"))

def test_scan_boundaries_and_zero_q0_report(tmp_path):
    with pytest.raises(ValueError,match="require_exactly_one_target"):
        run_scan(tmp_path/"none")
    with pytest.raises(ValueError,match="require_exactly_one_target"):
        run_scan(tmp_path/"both",db=tmp_path/"db",source_root=tmp_path/"src")
    with pytest.raises(ValueError,match="build_cmd_requires_source_root"):
        run_scan(tmp_path/"bad",db=tmp_path/"db",build_cmd="make")
    source=tmp_path/"source"
    source.mkdir()
    (source/"main.c").write_text("int x(void) { return 1; }\n")
    (source/"link.c").symlink_to(source/"main.c")
    with pytest.raises(ValueError,match="unsafe_database_source"):
        run_scan(tmp_path/"symlink",source_root=source,pack_key=PACK_KEYS["dbz"])
    out=tmp_path/"report"
    cell=out/"demo"
    cell.mkdir(parents=True)
    with (cell/"qstar.csv").open("w",newline="") as stream:
        writer=csv.writer(stream)
        writer.writerow(CSV_COLUMNS)
        writer.writerow(("main.c",3,15,3,18,"alert","","std_div_zero",1,"bad_dbz",3,15,3,18))
    report={"packs":{"demo":{"q0":{"alert_count":0},
                             "qstar":{"alert_count":1,"receipt":{"wall_seconds":1.25}},
                             "overlay_clause_counts":{}}}}
    payload=write_scan_reports(report,out)
    assert payload["total_findings"]==1
    assert "snippet" not in payload["findings"][0]
    assert "\u2014" in (out/"summary.md").read_text()
    assert len(json.loads((out/"findings.sarif").read_text())["runs"][0]["results"])==1


class StubClient:
    budgets=[]
    def __init__(self,key_path,max_usd,ledger_path):
        self.budgets.append(max_usd)
        self.calls=0
        self.spent=0.0


def test_run_end_to_end_budget_and_scan(tmp_path,monkeypatch):
    from varyroot_v2 import pipeline
    StubClient.budgets=[]
    seen=[]
    seed=tmp_path/"seed"
    seed.mkdir()
    (seed/"seed.json").write_text(json.dumps({"family":"dbz"}))
    def runner(name,status,calls,usd):
        def run(stage_input,stage_out,client,**kwargs):
            seen.append(name)
            client.calls=calls
            client.spent=usd
            result={"status":status}
            if name=="stage_c":
                result["pack_dir"]=str(tmp_path/"pack"/"demo")
            return result
        return run
    monkeypatch.setattr(pipeline.stage_a,"run",runner("stage_a","ready_for_stage_b",1,.2))
    monkeypatch.setattr(pipeline.stage_b,"run",runner("stage_b","calibrated",2,.3))
    monkeypatch.setattr(pipeline.stage_c,"run",runner("stage_c","frozen",3,.4))
    def fake_scan(out,**kwargs):
        seen.append("scan")
        assert kwargs["pack_key"]=="demo"
        return {"status":"complete","total_findings":0}
    monkeypatch.setattr(pipeline,"run_scan",fake_scan)
    report=run_end_to_end(seed,tmp_path/"out",tmp_path/"key",max_usd=1.5,
                          db=tmp_path/"db",client_factory=StubClient)
    assert seen==["stage_a","stage_b","stage_c","scan"]
    assert StubClient.budgets==pytest.approx([1.5,1.3,1.0])
    assert report["status"]=="complete" and report["total_llm_calls"]==6
    assert report["total_usd"]==pytest.approx(.9)
    assert json.loads((tmp_path/"out/pipeline_report.json").read_text())==report


@pytest.mark.parametrize(("failure","expected"),[
    ("stage_a_exception","stage_a"),
    ("stage_b_unresolved","stage_b"),
    ("stage_c_failed","stage_c"),
])
def test_run_end_to_end_stops_honestly(tmp_path,monkeypatch,failure,expected):
    from varyroot_v2 import pipeline
    StubClient.budgets=[]
    seen=[]
    seed=tmp_path/"seed"
    seed.mkdir()
    (seed/"seed.json").write_text(json.dumps({"family":"dbz"}))
    def make_runner(name,status):
        def run(stage_input,stage_out,client,**kwargs):
            seen.append(name)
            client.calls=1
            client.spent=.1
            if failure=="stage_a_exception" and name=="stage_a":
                raise ValueError("truncated_llm_response")
            return {"status":status,"diagnostic":"model_failed"}
        return run
    monkeypatch.setattr(pipeline.stage_a,"run",make_runner("stage_a","ready_for_stage_b"))
    monkeypatch.setattr(pipeline.stage_b,"run",make_runner("stage_b",
                        "unresolved" if failure=="stage_b_unresolved" else "calibrated"))
    monkeypatch.setattr(pipeline.stage_c,"run",make_runner("stage_c",
                        "synth_failed" if failure=="stage_c_failed" else "frozen"))
    monkeypatch.setattr(pipeline,"run_scan",lambda *args,**kwargs: pytest.fail("scan ran after stop"))
    report=run_end_to_end(seed,tmp_path/"out",tmp_path/"key",db=tmp_path/"db",
                          client_factory=StubClient)
    assert report["status"]=="stopped" and report["stopped_at"]==expected
    assert seen[-1]==expected and len(seen)==("stage_a","stage_b","stage_c").index(expected)+1
    assert report["total_llm_calls"]==len(seen)
    assert report["total_usd"]==pytest.approx(.1*len(seen))
    assert report["diagnostic"]==("truncated_llm_response" if expected=="stage_a" else "model_failed")
    assert json.loads((tmp_path/"out/pipeline_report.json").read_text())==report


def test_unified_cli_dispatch(tmp_path,monkeypatch,capsys):
    from varyroot_v2 import __main__ as cli
    monkeypatch.setattr(cli,"run_scan",lambda *args,**kwargs: {"status":"complete","packs_scanned":7})
    monkeypatch.setattr(sys,"argv",["varyroot_v2","scan","--db","db","--out","out"])
    cli.main()
    assert json.loads(capsys.readouterr().out)["packs_scanned"]==7
    monkeypatch.setattr(cli,"run_end_to_end",lambda *args,**kwargs: {"status":"stopped"})
    monkeypatch.setattr(sys,"argv",["varyroot_v2","run","--seed","seed","--out","out",
                                  "--key-path","key"])
    with pytest.raises(SystemExit) as exc:
        cli.main()
    assert exc.value.code==1
