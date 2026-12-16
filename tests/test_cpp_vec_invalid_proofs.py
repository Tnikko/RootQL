"""Offline vector invalidation proofs, C++ helper discovery, and resource flags."""
import csv
import hashlib
from pathlib import Path
import pytest
from varyroot_v2.core import codeql
from varyroot_v2.core.families import get_family
from varyroot_v2.core.sandbox import dump_ast_json
from varyroot_v2.stage_a.intake import load_seed
from varyroot_v2.stage_b.adjudicator import adjudicate
from varyroot_v2.stage_b.proofs import get_proof
from varyroot_v2.stage_c.gates import _probe_contract
from varyroot_v2.stage_c.packager import verify_holdout_dir
from varyroot_v2.stage_c.scaffold import render_scaffold
from varyroot_v2.stage_d.runner import run_discovery, count_overlay_clauses
from varyroot_v2.stage_d.contract_overlay import render_overlay

ROOT = Path(__file__).resolve().parents[1]
HOLDOUT = ROOT / "tests/fixtures/cpp_vec_invalid_holdout"
PROOF = get_proof("cpp_vec_invalid")


def inspect(path, target):
    source = path.read_text()
    fn = PROOF._function(dump_ast_json(path, language="c++", std="c++17",
                                        target_function=target), target)
    return source, fn, PROOF.find_sinks(fn, source)


def test_registry_scaffold_probe(tmp_path):
    profile = get_family("cpp_vec_invalid")
    assert (profile.stem, profile.language, profile.std, profile.oracle) == (
        "cppvecinv", "c++", "c++17", "ubsan_asan")
    assert profile.contract_hooks == ("customVecMutateCall",)
    shell = render_scaffold(tmp_path, {"contract_roles": ["customVecMutateCall"]},
                            family="cpp_vec_invalid")
    assert all(term not in shell["spec_card"] for term in (
        "GuardCondition", "DataFlow", "AssignExpr"))
    probe = shell["probe_spec"]
    assert "*p" in probe["source"].splitlines()[probe["sink_line"] - 1]
    assert probe["overlay_body"] in _probe_contract(
        shell["contract_roles"], True, probe)


def test_seed_and_locked_holdout(tmp_path):
    seed = load_seed(ROOT / "seeds/cpp_vec_invalid_seed01")
    assert seed["after"] == (ROOT / "seeds/cpp_vec_invalid_seed01/after_fn.cpp").read_text()
    path = tmp_path / "seed.cpp"
    path.write_text("#include <vector>\n" + seed["after"])
    source, fn, sinks = inspect(path, "read_first_slot")
    assert len(sinks) == 1
    assert PROOF._static_proof(fn, sinks[0], source, "c++") == "narrow_ast_vecinv_early_return"
    digest, manifest = verify_holdout_dir(HOLDOUT)
    assert len(digest) == 64 and len(manifest["cases"]) == 8
    for case in manifest["cases"]:
        source, fn, sinks = inspect(HOLDOUT / case["source_relpath"], case["target_function"])
        assert len(sinks) == 1, case["case_id"]
        span = PROOF._span(sinks[0], source)
        assert case["target_sink_spans"] == [{"begin": list(span[0]), "end": list(span[1])}]
        result = PROOF._static_proof(fn, sinks[0], source, "c++")
        assert (result != "outside_narrow_whitelist") == (case["expected"] == "quiet")
        assert PROOF._axis(fn, result, sinks=sinks) == case["axis"]


@pytest.mark.parametrize("body", [
    "for(int i=0;i<flag;i++){v.push_back(3);}return *p;",
    "if(flag){v.push_back(3);p=v.data();}v.push_back(4);return *p;",
    "if(flag){v.clear();p=v.data();}return *p;",
    "touch(v);return *p;",
    "return *p+*(p+1);",
])
def test_fail_closed_pointer(tmp_path, body):
    path = tmp_path / "counter.cpp"
    path.write_text("#include <vector>\nvoid touch(std::vector<int>&);\n"
                    "int eval(int flag){std::vector<int> v={1,2};int *p=v.data();"
                    + body + "}\n")
    source, fn, sinks = inspect(path, "eval")
    if len(sinks) == 1:
        assert PROOF._static_proof(fn, sinks[0], source, "c++") == "outside_narrow_whitelist"
    else:
        assert len(sinks) > 1


@pytest.mark.parametrize("case_id,expected", [
    ("blind_data_push", "confirmed_trigger"),
    ("blind_ref_push", "confirmed_trigger"),
    ("blind_post_capture", "verified_guarded"),
])
def test_live_oracle(case_id, expected):
    _, manifest = verify_holdout_dir(HOLDOUT)
    case = next(c for c in manifest["cases"] if c["case_id"] == case_id)
    result = adjudicate(case_id, HOLDOUT / case["source_relpath"],
                        {"mode": "argv", "trigger_args": ["1"], "benign_args": [["0"]]},
                        case["target_function"], language="c++", std="c++17",
                        family="cpp_vec_invalid")
    assert result["dynamic_verdict"] == expected
    if expected == "confirmed_trigger":
        assert result["crash"]["crash_kind"] == "asan:heap-use-after-free"
        assert result["sink_match"]
    else:
        assert result["proof_kind"] == "narrow_ast_vecinv_post_capture"
        assert result["static_expectation"] == "quiet"


def test_cpp_discovery_overlay_compiles(tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "mini.cpp").write_text("""#include <string>
#include <string_view>
#include <vector>
struct Slice {
 const char *p;
 Slice() : p(nullptr) {}
 Slice(const char *s) : p(s) {}
 Slice(const std::string& s) : p(s.data()) {}
 Slice(const std::string_view& s) : p(s.data()) {}
};
struct OwningStr {
 std::string s;
 OwningStr(const std::string& value) : s(value) {}
};
void vec_grow(std::vector<int>& v, int x) { v.push_back(x); }
int sample() { std::string s(48,'a'); Slice a(s); std::string_view sv(s);
 Slice b(sv); std::vector<int> v{1,2}; vec_grow(v,3); return a.p[0]+b.p[0]+v[0]; }
""")
    db = codeql.create_database(src, ["mini.cpp"], tmp_path / "db",
                                language="c++", std="c++17")
    before = hashlib.sha256((db / "codeql-database.yml").read_bytes()).digest()
    _, count, _ = run_discovery(db, tmp_path / "discovery.csv")
    assert count == 9
    rows = list(csv.DictReader((tmp_path / "discovery.csv").open()))
    view = [r for r in rows if r["kind"] == "string_view_ctor"]
    vec = [r for r in rows if r["kind"] == "vec_mutator"]
    assert {r["flags"] for r in view} == {
        "ctor,member,psig=strref", "ctor,member,psig=sv"}
    assert len(vec) == 1 and vec[0]["func_name"] == "vec_grow"
    assert not any(r["func_name"].startswith("OwningStr::")
                   for r in rows if r["kind"] == "string_view_ctor")
    pack = tmp_path / "overlay"
    pack.mkdir()
    (pack / "qlpack.yml").write_text(
        "name: varyroot/m71-overlay-test\nversion: 0.0.1\n"
        "dependencies:\n  codeql/cpp-all: 12.2.0\n")
    (pack / "contract.qll").write_text("import cpp\n")
    signatures = {"customStringViewCtor": "FunctionCall call, int argIndex",
                  "customVecMutateCall": "FunctionCall call, int argIndex"}
    overlay = render_overlay({"path": pack, "contract_file": "contract.qll",
                              "contract_signatures": signatures}, tmp_path / "discovery.csv")
    assert count_overlay_clauses(overlay, signatures) == {
        "customStringViewCtor": 2, "customVecMutateCall": 1}
    (pack / "contract.qll").write_text(overlay)
    query = pack / "check.ql"
    query.write_text("import contract\nfrom FunctionCall c, int i\n"
                     "where customStringViewCtor(c,i) or customVecMutateCall(c,i)\n"
                     "select c,i\n")
    cache = codeql.compile_pack(pack, [query], tmp_path / "cache", tmp_path / "logs")
    codeql.rmtree_readonly(cache)
    assert hashlib.sha256((db / "codeql-database.yml").read_bytes()).digest() == before


@pytest.mark.parametrize("configured", [False, True])
def test_codeql_resource_argv(tmp_path, monkeypatch, configured):
    import os
    from types import SimpleNamespace
    for name, value in (("VARYROOT_CODEQL_CPUS", "7"),
                        ("VARYROOT_CODEQL_MEMORY", "9g"),
                        ("VARYROOT_CODEQL_RAM", "8192"),
                        ("VARYROOT_CODEQL_COMPILE_TIMEOUT", "420")):
        if configured:
            monkeypatch.setenv(name, value)
        else:
            monkeypatch.delenv(name, raising=False)
    pack = tmp_path / "pack"
    pack.mkdir()
    query = pack / "probe.ql"
    query.write_text("import cpp\nselect 1\n")
    db = tmp_path / "db"
    db.mkdir()
    (db / "codeql-database.yml").write_text("name: fake\n")
    captured = []
    def fake_run(argv, **kwargs):
        captured.append((argv, kwargs.get("timeout")))
        if argv[0] == "docker" and "/codeql/codeql" not in argv:
            mount = next(arg for arg in argv if arg.endswith(":/out:rw"))
            out = Path(mount.removesuffix(":/out:rw"))
            (out / "query.log").write_text("Found in cache\n")
            (out / "memory.peak").write_text("0\n")
            (out / "result.bqrs").write_text("")
        if argv[0] != "docker":
            return SimpleNamespace(returncode=0,
                stdout=",".join(codeql.CSV_COLUMNS) + "\n", stderr="")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(codeql.subprocess, "run", fake_run)
    cache = tmp_path / "run_cache"
    cache.mkdir()
    _, rows = codeql.run_query(db, query, cache=cache)
    assert rows == []
    compiled = codeql.compile_pack(pack, [query], tmp_path / "compile_cache",
                                   tmp_path / "logs")
    codeql.rmtree_readonly(compiled)
    docker = [item for item in captured if item[0][0] == "docker"]
    assert len(docker) == 2
    run_argv, run_timeout = docker[0]
    compile_argv, compile_timeout = docker[1]
    cpus = "7" if configured else str(min(5, os.cpu_count() or 4))
    memory = "9g" if configured else "5g"
    assert run_argv[run_argv.index("--cpus")+1] == cpus
    assert compile_argv[compile_argv.index("--cpus")+1] == cpus
    assert run_argv[run_argv.index("--memory")+1] == memory
    assert compile_argv[compile_argv.index("--memory")+1] == memory
    assert "--threads=" + cpus in run_argv[run_argv.index("-c")+1]
    assert "--ram=" + ("8192" if configured else "4096") in run_argv[run_argv.index("-c")+1]
    assert "--threads=" + cpus in compile_argv
    assert "--ram=" + ("8192" if configured else "3072") in compile_argv
    assert "/codeql/codeql" in compile_argv
    assert "timeout -k 5" in run_argv[run_argv.index("-c")+1]
    assert compile_argv[compile_argv.index("-k")+2] == ("420" if configured else "300")
    assert compile_timeout == (480 if configured else 360)
    assert run_timeout == 990


def test_reference_assignment_does_not_rebind(tmp_path):
    path = tmp_path / "reference.cpp"
    path.write_text("#include <vector>\n"
                    "int eval(int flag){std::vector<int> v={1,2};int &r=v[0];"
                    "if(flag){v.push_back(3);r=v[0];}return r;}\n")
    source, fn, sinks = inspect(path, "eval")
    assert len(sinks) == 1
    assert PROOF._static_proof(fn, sinks[0], source, "c++") == "outside_narrow_whitelist"


def test_loop_local_ref_reinit_verified(tmp_path):
    path = tmp_path / "loop_local_ref.cpp"
    path.write_text("""#include <vector>
#include <cstdio>
int eval(int flag) {
  std::vector<int> v = {1, 2};
  int acc = 0;
  for (int i = 0; i < 3; ++i) {
    int &r = v[0];
    acc += r;
    if (flag) { v.push_back(i); }
  }
  return acc;
}
int main(int argc, char **argv) {
  std::printf("VR_RET=%d\\n", eval(argv[1][0] == '1'));
}
""")
    source, fn, sinks = inspect(path, "eval")
    assert len(sinks) == 1
    proof = PROOF._static_proof(fn, sinks[0], source, "c++")
    assert proof == "narrow_ast_vecinv_loop_local_ref_reinit"
    assert PROOF._axis(fn, proof, sinks=sinks) == "loop_local_ref_reinit"
    result = adjudicate(
        "loop_local_ref", path,
        {"mode": "argv", "trigger_args": ["1"], "benign_args": [["0"]]},
        "eval", language="c++", std="c++17", family="cpp_vec_invalid")
    assert result["dynamic_verdict"] == "verified_guarded"
    assert result["static_expectation"] == "quiet"
    assert result["proof_kind"] == proof
    assert result["trigger_exclusive_region"] is True
    assert result["benign_sink_count"] >= 1


def test_loop_local_pointer_reinit_static(tmp_path):
    path = tmp_path / "loop_local_ptr.cpp"
    path.write_text("""#include <vector>
int eval(int flag) {
  std::vector<int> v = {1, 2};
  int acc = 0;
  for (int i = 0; i < 3; ++i) {
    int *p = &v[0];
    acc += *p;
    if (flag) { v.push_back(i); }
  }
  return acc;
}
""")
    source, fn, sinks = inspect(path, "eval")
    assert len(sinks) == 1
    proof = PROOF._static_proof(fn, sinks[0], source, "c++")
    assert proof == "narrow_ast_vecinv_loop_local_ref_reinit"
    assert PROOF._axis(fn, proof, sinks=sinks) == "loop_local_ref_reinit"


@pytest.mark.parametrize("body", [
    "for(int i=0;i<(flag?3:1);++i){int &r=v[0];acc+=r;v.push_back(i);}",
    "for(int i=0;i<3;++i){int &r=v[0];acc+=r;if(flag)for(int j=0;j<2;++j)v.push_back(j);}",
    "int &r=v[0];for(int i=0;i<3;++i){acc+=r;if(flag){v.push_back(i);}}",
    "for(int i=0;i<3;++i){int &r=v[0];if(flag){v.push_back(i);}acc+=r;}",
    "for(int i=0;i<3;++i){int &r=v[0];acc+=r;if(flag){v.clear();}}",
])
def test_loop_local_ref_reinit_rejects_dangerous_shapes(tmp_path, body):
    path = tmp_path / "loop_reject.cpp"
    path.write_text("#include <vector>\nint eval(int flag){"
                    "std::vector<int> v={1,2};int acc=0;"
                    + body + "return acc;}\n")
    source, fn, sinks = inspect(path, "eval")
    assert len(sinks) == 1
    assert PROOF._static_proof(fn, sinks[0], source, "c++") == "outside_narrow_whitelist"


def test_loop_local_ref_reinit_catalog_and_size():
    assert "loop_local_ref_reinit" in get_family("cpp_vec_invalid").neg_axis_catalog
    assert len(Path(PROOF.__file__).read_text().splitlines()) <= 200
