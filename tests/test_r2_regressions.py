import csv
import hashlib
import json
from pathlib import Path
import pytest

from varyroot_v2.core.codeql import CSV_COLUMNS, decode_csv
from varyroot_v2.stage_d.pack_loader import load_packs, validate_csv_14col
from varyroot_v2.stage_d.contract_overlay import render_overlay
from varyroot_v2.stage_d.paired_eval import paired_eval
from varyroot_v2.stage_a.hypothesis import validate_hypotheses
from varyroot_v2.stage_a.harness import assemble
from varyroot_v2.stage_a.intake import load_seed

EXPECTED = ("path","sl","sc","el","ec","kind","source_call","slot","multiplicity","function","source_sl","source_sc","source_el","source_ec")
SEED = Path(__file__).resolve().parents[1] / "seeds/npd_seed01"

def csv_file(path, columns, rows):
    with path.open("w", newline="") as f:
        w=csv.DictWriter(f, fieldnames=columns)
        w.writeheader()
        w.writerows(rows)

def pack(tmp_path, signatures=None):
    p=tmp_path/"demo"
    p.mkdir()
    (p/"contract.qll").write_text("import cpp\n")
    (p/"qlpack.yml").write_text("name: demo\ndependencies:\n  codeql/cpp-all: 12.2.0\n")
    meta={"slots":["a"],"slot_priorities":{"a":1},"default_priority":9,
          "contract_signatures":signatures or {"customNullableReturn":"FunctionCall call"},
          "contract_file":"contract.qll","csv_columns":list(EXPECTED)}
    (p/"pack.json").write_text(json.dumps(meta))
    files=["contract.qll","qlpack.yml","pack.json"]
    (p/"SHA256SUMS").write_text("".join(hashlib.sha256((p/f).read_bytes()).hexdigest()+"  "+f+"\n" for f in files))
    return p

def discovery(path, rows):
    csv_file(path, ("kind","func_name","file","line","num_params","arg_indices_spec","flags","witness"), rows)

def drow(kind, name="helper", flags="", args="", line="7", num="1"):
    return dict(kind=kind,func_name=name,file="x.c",line=line,num_params=num,arg_indices_spec=args,flags=flags,witness="malloc")

def alert(kind="alert", function="f"):
    return dict(zip(EXPECTED,["x.c","1","2","1","3",kind,"","a","",""+function,"","","",""]))

def test_standard_csv_header(tmp_path):
    assert CSV_COLUMNS == EXPECTED
    path=tmp_path/"a.csv"
    csv_file(path, EXPECTED, [alert()])
    assert validate_csv_14col(path) == 1
    assert len(decode_csv(path.read_text())) == 1
    csv_file(path, tuple(reversed(EXPECTED)), [])
    with pytest.raises(ValueError):
        validate_csv_14col(path)

def test_pack_manifest_and_contract_path(tmp_path):
    p=pack(tmp_path)
    assert load_packs(tmp_path)[0]["contract_file"] == "contract.qll"
    (p/"extra").write_text("x")
    with pytest.raises(ValueError):
        load_packs(tmp_path)
    (p/"extra").unlink()
    (p/"qlpack.yml").write_text("name: demo\ndependencies:\n  codeql/cpp-all: 12.3.0\n")
    with pytest.raises(ValueError):
        load_packs(tmp_path)

def test_pack_rejects_escape_and_symlink(tmp_path):
    p=pack(tmp_path)
    meta=json.loads((p/"pack.json").read_text())
    meta["contract_file"]="../outside.qll"
    (p/"pack.json").write_text(json.dumps(meta))
    with pytest.raises(ValueError):
        load_packs(tmp_path)
    meta["contract_file"]="contract.qll"
    (p/"pack.json").write_text(json.dumps(meta))
    (p/"contract.qll").unlink()
    (p/"contract.qll").symlink_to(tmp_path/"outside.qll")
    with pytest.raises(ValueError):
        load_packs(tmp_path)

def test_discovery_renders_declared_nullable_contract(tmp_path):
    p=pack(tmp_path)
    d=tmp_path/"d.csv"
    discovery(d,[drow("defined_symbol"),drow("allocator",args="0")])
    text=render_overlay(load_packs(tmp_path)[0],d)
    assert "predicate customNullableReturn(FunctionCall call)" in text
    assert 'call.getTarget().hasName("helper")' in text
    assert "row:" not in text

def test_discovery_filters_fatal_and_absent_symbols(tmp_path):
    p=pack(tmp_path)
    d=tmp_path/"d.csv"
    discovery(d,[drow("defined_symbol"),drow("allocator",flags="oom_fatal",args="0"),drow("nullable_resource",name="phantom")])
    text=render_overlay(load_packs(tmp_path)[0],d)
    assert "helper" not in text and "phantom" not in text

def test_discovery_member_signature_and_index(tmp_path):
    p=pack(tmp_path,{"customFreeCall":"FunctionCall call, int ptrIndex"})
    d=tmp_path/"d.csv"
    discovery(d,[drow("defined_symbol","C::release","member,psig=ptr",num="1"),
                 drow("free_wrapper","C::release","member,psig=ptr",args="0",num="1")])
    text=render_overlay(load_packs(tmp_path)[0],d)
    assert 'getQualifiedName() = "C::release"' in text
    assert "ptrIndex = 0" in text
    assert "PointerType" in text

def test_paired_eval_alerts_only_and_baseline(tmp_path):
    p=pack(tmp_path)
    csv_file(tmp_path/"q0.csv",EXPECTED,[alert(),alert("site","site_fn")])
    csv_file(tmp_path/"qs.csv",EXPECTED,[alert("site"),alert("alert","new")])
    csv_file(tmp_path/"base.csv",EXPECTED,[alert()])
    result=paired_eval(load_packs(tmp_path)[0],tmp_path/"q0.csv",tmp_path/"qs.csv",external_baseline_csv=tmp_path/"base.csv")
    assert len(result["pairs"]) == 2
    assert len(result["removed_by_calibration"]) == 1
    assert len(result["only_in_qstar"]) == 1
    assert len(result["only_in_baseline"]) == 1

def test_hypotheses_strict_binary():
    with pytest.raises(ValueError):
        validate_hypotheses({"s0":{"id":"S0","scope":"C NPD","clauses":[{"clause_id":"s","text":"s"}]},"hypotheses":[
            {"id":"H1","scope":"C NPD","clauses":[{"clause_id":"a","text":"a"}],"distinguishing_scenario":"new branch","prediction":"crashes"},
            {"id":"H2","scope":"C NPD","clauses":[{"clause_id":"b","text":"b"}],"distinguishing_scenario":"new branch","prediction":"returns"}]})
    assert validate_hypotheses({"s0":{"id":"S0","scope":"C NPD","clauses":[{"clause_id":"s","text":"s"}]},"hypotheses":[
        {"id":"H1","scope":"C NPD","clauses":[{"clause_id":"a","text":"a"}],"distinguishing_scenario":"new branch","prediction":"vulnerable"},
        {"id":"H2","scope":"C NPD","clauses":[{"clause_id":"b","text":"b"}],"distinguishing_scenario":"new branch","prediction":"safe"}]})

def test_prefix_cannot_define_body_identifier():
    seed=load_seed(SEED)
    response={"prefix":"#define h null_ptr\n","stubs":"","driver_main":"int main(){VR_RET;}",
              "trigger_args":["0"],"benign_args":[["1"]],"target_expr":"h->len","assumptions":[]}
    with pytest.raises(ValueError):
        assemble(seed,response)

def test_codeql_compile_pack_paths_and_readonly_cache(tmp_path, monkeypatch):
    from subprocess import CompletedProcess
    from varyroot_v2.core import codeql
    pack_dir=tmp_path/"pack"
    pack_dir.mkdir()
    query=pack_dir/"q.ql"
    query.write_text("select 1")
    seen=[]
    def fake_run(cmd, **kwargs):
        seen.append(cmd)
        return CompletedProcess(cmd,0,"compiled","")
    monkeypatch.setattr(codeql.subprocess,"run",fake_run)
    cache=codeql.compile_pack(pack_dir,[query],tmp_path/"cache",tmp_path/"logs")
    assert any(part.endswith("/codeql:/codeql:ro") for part in seen[0])
    assert "/codeql/codeql" in seen[0]
    assert not cache.stat().st_mode & 0o222

def test_coverage_uses_exact_c_function_name(tmp_path):
    from varyroot_v2.core.sandbox import measure_coverage_regions
    path=tmp_path/"regions.c"
    path.write_text('#include <stdio.h>\nint target(void){return 4;}\nint helper_target(void){return 8;}\nint main(void){printf("VR_RET=%d\\n",target()+helper_target());return 0;}\n')
    result=measure_coverage_regions(path,[],target_function="target")
    assert result["regions"]
    assert all(region[0] == 2 for region in result["regions"])

def test_contract_overlay_replaces_base_predicate(tmp_path):
    p=pack(tmp_path)
    (p/"contract.qll").write_text("import cpp\npredicate customNullableReturn(FunctionCall call) { none() }\n")
    (p/"SHA256SUMS").write_text("".join(hashlib.sha256((p/f).read_bytes()).hexdigest()+"  "+f+"\n" for f in ("contract.qll","qlpack.yml","pack.json")))
    d=tmp_path/"d.csv"
    discovery(d,[drow("defined_symbol"),drow("nullable_resource")])
    text=render_overlay(load_packs(tmp_path)[0],d)
    assert text.count("predicate customNullableReturn") == 1
    assert "none()" not in text

def test_pack_rejects_nested_contract_and_unlisted_directory(tmp_path):
    p=pack(tmp_path)
    meta=json.loads((p/"pack.json").read_text())
    meta["contract_file"]="nested/contract.qll"
    (p/"nested").mkdir()
    (p/"nested"/"contract.qll").write_text("import cpp\n")
    (p/"pack.json").write_text(json.dumps(meta))
    (p/"SHA256SUMS").write_text("".join(hashlib.sha256((p/f).read_bytes()).hexdigest()+"  "+f+"\n" for f in ("pack.json","qlpack.yml","contract.qll","nested/contract.qll")))
    with pytest.raises(ValueError):
        load_packs(tmp_path)

def test_pack_rejects_duplicate_manifest_entry(tmp_path):
    p=pack(tmp_path)
    sums=p/"SHA256SUMS"
    first=sums.read_text().splitlines()[0]
    sums.write_text(sums.read_text()+first+"\n")
    with pytest.raises(ValueError):
        load_packs(tmp_path)

def test_safe_format_transform_preserves_argument_index(tmp_path):
    pack(tmp_path,{"customSafeFormatTransform":"FunctionCall call, int srcArgIndex"})
    d=tmp_path/"d.csv"
    discovery(d,[drow("defined_symbol"),drow("safe_format_transform",args="0")])
    text=render_overlay(load_packs(tmp_path)[0],d)
    assert "srcArgIndex = 0" in text

def test_fixed_write_nonzero_destination_is_not_enabled(tmp_path):
    pack(tmp_path,{"customFixedBufWriteCall":"FunctionCall call, int dstIndex, int lenIndex"})
    d=tmp_path/"d.csv"
    discovery(d,[drow("defined_symbol",num="2"),drow("fixed_write",args="1,0",num="2")])
    text=render_overlay(load_packs(tmp_path)[0],d)
    assert "none()" in text

def test_ambiguous_static_symbol_is_not_enabled(tmp_path):
    pack(tmp_path)
    d=tmp_path/"d.csv"
    discovery(d,[drow("defined_symbol",flags="static"),drow("defined_symbol",line="9"),
                 drow("nullable_resource",flags="static")])
    text=render_overlay(load_packs(tmp_path)[0],d)
    assert "none()" in text

def test_system_header_inline_definition_does_not_count_as_prefix_stub(monkeypatch):
    from varyroot_v2.stage_a import harness
    seed=load_seed(SEED)
    response={"prefix":"#include <stdio.h>\n", "stubs":"", "driver_main":"int main(){VR_RET;}",
              "trigger_args":["0"],"benign_args":[["1"]],"target_expr":"h->len","assumptions":[]}
    pair=assemble(seed,response)
    def fake_ast(source, language, std, path):
        target={"kind":"FunctionDecl","name":"parse_hdr","loc":{"file":str(path),"line":2},
                "inner":[{"kind":"CompoundStmt","inner":[{"kind":"CallExpr","inner":[
                    {"kind":"DeclRefExpr","referencedDecl":{"name":"header_helper"}}]}]}]}
        header={"kind":"FunctionDecl","name":"header_helper",
                "loc":{"file":"/usr/include/header.h","line":1},
                "inner":[{"kind":"CompoundStmt"}]}
        return {"inner":[header,target]}
    monkeypatch.setattr(harness,"compile_sanitizer",lambda *args,**kwargs: None)
    monkeypatch.setattr(harness,"_ast",fake_ast)
    assert harness.check_harness(pair,seed)
